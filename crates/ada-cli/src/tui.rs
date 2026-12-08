//! The Nova-Secure workstation, drawn with ratatui.
//!
//! The screen lives here; all engagement / agent logic lives in the Python
//! controller `python -m ada.src.bridge`, spawned as a child process. The
//! protocol (JSON lines over its stdin/stdout) is documented in ada/src/bridge.py.
//!
//!   header   : title · busy spinner
//!   transcript (chat, full width, PgUp/PgDn scroll)
//!   statusbar: engagement · hosts · vulns · model · transport
//!   prompt
//!   footer   : key hints
//!
//! Overlays: approval modal (HITL gate), model picker, monitor drawer, and the
//! provider onboarding wizard (src/onboard.rs).

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use ratatui::crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers,
};
use ratatui::crossterm::execute;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Cell, Clear, List, ListItem, ListState, Padding, Paragraph, Row, Table, TableState, Tabs,
    Wrap,
};
use ratatui::Frame;
use serde_json::{json, Value};

use crate::markdown;
use crate::onboard::Onboard;

pub(crate) const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const TABS: [&str; 3] = ["Tasks", "Assets", "Findings"];

/// A single-line text input.
#[derive(Default)]
pub(crate) struct Field {
    pub text: String,
    cursor: usize, // in chars
}

impl Field {
    pub fn with(s: &str) -> Self {
        Field { text: s.to_string(), cursor: s.chars().count() }
    }

    fn byte_at(&self, char_idx: usize) -> usize {
        self.text.char_indices().nth(char_idx).map_or(self.text.len(), |(i, _)| i)
    }

    pub fn insert(&mut self, s: &str) {
        let s = s.replace(['\r', '\n'], " ");
        let i = self.byte_at(self.cursor);
        self.text.insert_str(i, &s);
        self.cursor += s.chars().count();
    }

    fn take(&mut self) -> String {
        self.cursor = 0;
        std::mem::take(&mut self.text)
    }

    /// Apply an editing key; false if the key isn't an editing key.
    pub fn edit(&mut self, k: &KeyEvent) -> bool {
        let len = self.text.chars().count();
        match k.code {
            KeyCode::Char(c) if !k.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {
                self.insert(&c.to_string())
            }
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                let i = self.byte_at(self.cursor);
                self.text.remove(i);
            }
            KeyCode::Delete if self.cursor < len => {
                let i = self.byte_at(self.cursor);
                self.text.remove(i);
            }
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(len),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = len,
            _ => return false,
        }
        true
    }

    /// The visible slice for `width` columns (scrolled to keep the cursor in
    /// view) and the cursor's column within it. `mask` hides the text.
    pub fn line(&self, width: u16, mask: bool, placeholder: &str) -> (Line<'static>, u16) {
        if self.text.is_empty() {
            return (Line::from(placeholder.to_string()).dark_gray(), 0);
        }
        let room = (width as usize).saturating_sub(1).max(1);
        let start = self.cursor.saturating_sub(room);
        let shown: String = if mask {
            "•".repeat((self.text.chars().count() - start).min(room + 1))
        } else {
            self.text.chars().skip(start).take(room + 1).collect()
        };
        (Line::raw(shown), (self.cursor - start) as u16)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum ToolState {
    Running,
    Done,
    Error,
}

#[derive(Debug)]
enum Entry {
    System { style: String, text: String },
    User(String),
    Assistant(String),
    Tool { name: String, input: String, lines: Vec<String>, state: ToolState },
}

struct Approval {
    id: u64,
    actions: Vec<Value>,
}

struct Picker {
    models: Vec<String>,
    current: String,
    state: ListState,
}

struct Drawer {
    tab: usize,
    table: TableState,
}

pub enum Msg {
    Term(Event),
    Bridge(Value),
    BridgeClosed,
}

pub struct App {
    sink: Box<dyn Write>,
    log_path: String,
    entries: Vec<Entry>,
    open_assistant: Option<usize>,
    open_tool: Option<usize>,
    tasks: Vec<(String, String, ToolState)>,
    open_task: Option<usize>,
    status: String,
    busy: u32,
    prompt: Field,
    history: Vec<String>,
    hist_pos: Option<usize>,
    scroll: u16,
    approvals: VecDeque<Approval>,
    picker: Option<Picker>,
    drawer: Option<Drawer>,
    onboard: Option<Onboard>,
    hosts: Vec<Vec<String>>,
    findings: Vec<Vec<String>>,
    bridge_alive: bool,
    tick: usize,
    pub quit: bool,
}

impl App {
    pub fn new(sink: Box<dyn Write>, log_path: String) -> Self {
        App {
            sink,
            log_path,
            entries: Vec::new(),
            open_assistant: None,
            open_tool: None,
            tasks: Vec::new(),
            open_task: None,
            status: "starting Python runtime…".into(),
            busy: 0,
            prompt: Field::default(),
            history: Vec::new(),
            hist_pos: None,
            scroll: 0,
            approvals: VecDeque::new(),
            picker: None,
            drawer: None,
            onboard: None,
            hosts: Vec::new(),
            findings: Vec::new(),
            bridge_alive: true,
            tick: 0,
            quit: false,
        }
    }

    fn send(&mut self, msg: Value) {
        // A dead bridge is reported once via BridgeClosed; write errors add nothing.
        let _ = writeln!(self.sink, "{msg}").and_then(|_| self.sink.flush());
    }

    fn say(&mut self, style: &str, text: impl Into<String>) {
        self.entries.push(Entry::System { style: style.into(), text: text.into() });
    }

    // ── inbound ──────────────────────────────────────────────────────
    pub fn on_msg(&mut self, msg: Msg) {
        match msg {
            Msg::Term(Event::Key(k)) => self.on_key(k),
            Msg::Term(Event::Paste(s)) => match &mut self.onboard {
                Some(o) => o.paste(&s),
                None => self.prompt.insert(&s),
            },
            Msg::Term(_) => {}
            Msg::Bridge(v) => self.apply(&v),
            Msg::BridgeClosed => {
                self.bridge_alive = false;
                self.busy = 0;
                let log = self.log_path.clone();
                self.say("err", format!("Python runtime exited — details in {log}. Ctrl+C to quit."));
            }
        }
    }

    fn apply(&mut self, v: &Value) {
        let s = |k: &str| clean(v.get(k).and_then(Value::as_str).unwrap_or(""));
        match v.get("ev").and_then(Value::as_str).unwrap_or("") {
            "line" => {
                let (style, text) = (s("style"), s("text"));
                self.say(&style, text);
            }
            "user" => {
                self.open_assistant = None;
                self.entries.push(Entry::User(s("text")));
            }
            "busy" => {
                if v["on"].as_bool() == Some(true) {
                    self.busy += 1;
                } else {
                    self.busy = self.busy.saturating_sub(1);
                }
            }
            "token" => match self.open_assistant {
                Some(i) => {
                    if let Some(Entry::Assistant(t)) = self.entries.get_mut(i) {
                        t.push_str(&s("text"));
                    }
                }
                None => {
                    self.entries.push(Entry::Assistant(s("text")));
                    self.open_assistant = Some(self.entries.len() - 1);
                }
            },
            "turn_end" => self.open_assistant = None,
            "tool_start" => {
                self.open_assistant = None;
                let (name, input) = (s("tool"), s("input"));
                self.tasks.push((name.clone(), input.clone(), ToolState::Running));
                self.open_task = Some(self.tasks.len() - 1);
                self.entries.push(Entry::Tool { name, input, lines: Vec::new(), state: ToolState::Running });
                self.open_tool = Some(self.entries.len() - 1);
            }
            "tool_output" => {
                if let Some(Entry::Tool { lines, .. }) = self.open_tool.and_then(|i| self.entries.get_mut(i)) {
                    lines.extend(s("text").lines().map(str::to_string));
                }
            }
            "tool_end" => {
                let state = if v["ok"].as_bool() == Some(false) { ToolState::Error } else { ToolState::Done };
                if let Some(Entry::Tool { state: st, .. }) = self.open_tool.take().and_then(|i| self.entries.get_mut(i)) {
                    *st = state;
                }
                if let Some(t) = self.open_task.take().and_then(|i| self.tasks.get_mut(i)) {
                    t.2 = state;
                }
            }
            "approval" => self.approvals.push_back(Approval {
                id: v["id"].as_u64().unwrap_or(0),
                actions: v["actions"].as_array().cloned().unwrap_or_default(),
            }),
            "status" => self.status = s("text"),
            "graph" => {
                let rows = |k: &str| -> Vec<Vec<String>> {
                    v[k].as_array()
                        .map(|a| {
                            a.iter()
                                .map(|r| {
                                    r.as_array()
                                        .map(|c| c.iter().map(|x| clean(x.as_str().unwrap_or(""))).collect())
                                        .unwrap_or_default()
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                };
                self.hosts = rows("hosts");
                self.findings = rows("findings");
            }
            "drawer" => {
                let tab = match s("tab").as_str() {
                    "assets" => 1,
                    "findings" => 2,
                    _ => 0,
                };
                self.drawer = Some(Drawer { tab, table: TableState::default().with_selected(Some(0)) });
            }
            "models" => {
                let models: Vec<String> =
                    v["models"].as_array().into_iter().flatten().filter_map(|m| m.as_str().map(clean)).collect();
                let current = s("current");
                let idx = models.iter().position(|m| *m == current).unwrap_or(0);
                self.picker = Some(Picker { models, current, state: ListState::default().with_selected(Some(idx)) });
            }
            "onboarding" => self.onboard = Some(Onboard::from_event(v)),
            "onboard_models" => {
                if let Some(o) = &mut self.onboard {
                    o.on_models(v);
                }
            }
            "onboarded" => self.onboard = None,
            "quit" => self.quit = true,
            _ => {}
        }
    }

    // ── keys ─────────────────────────────────────────────────────────
    fn on_key(&mut self, k: KeyEvent) {
        if k.kind != KeyEventKind::Press {
            return; // Windows also reports releases
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && matches!(k.code, KeyCode::Char('c') | KeyCode::Char('d')) {
            self.quit = true;
            return;
        }
        if let Some(o) = &mut self.onboard {
            if let Some(msg) = o.on_key(&k) {
                self.send(msg);
            }
            return;
        }
        if !self.approvals.is_empty() {
            match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => self.decide(true),
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => self.decide(false),
                _ => {}
            }
            return;
        }
        if let Some(p) = &mut self.picker {
            match k.code {
                KeyCode::Up => p.state.select_previous(),
                KeyCode::Down => p.state.select_next(),
                KeyCode::Enter => {
                    let pick = p.state.selected().and_then(|i| p.models.get(i)).cloned();
                    self.picker = None;
                    if let Some(name) = pick {
                        self.submit_text(&format!("/model {name}"));
                    }
                }
                KeyCode::Esc => self.picker = None,
                _ => {}
            }
            return;
        }
        if let Some(d) = &mut self.drawer {
            match k.code {
                KeyCode::Esc | KeyCode::Char('q') => self.drawer = None,
                KeyCode::Tab | KeyCode::Right => {
                    d.tab = (d.tab + 1) % TABS.len();
                    d.table.select(Some(0));
                }
                KeyCode::BackTab | KeyCode::Left => {
                    d.tab = (d.tab + TABS.len() - 1) % TABS.len();
                    d.table.select(Some(0));
                }
                KeyCode::Char(c @ '1'..='3') => {
                    d.tab = c as usize - '1' as usize;
                    d.table.select(Some(0));
                }
                KeyCode::Up => d.table.select_previous(),
                KeyCode::Down => d.table.select_next(),
                _ => {}
            }
            return;
        }
        if ctrl {
            let cmd = match k.code {
                KeyCode::Char('g') => "/monitor",
                KeyCode::Char('r') => "/report",
                KeyCode::Char('t') => "/circuit",
                KeyCode::Char('b') => "/vnc",
                _ => return,
            };
            self.submit_text(cmd);
            return;
        }
        if self.prompt.edit(&k) {
            return;
        }
        match k.code {
            KeyCode::Enter => {
                let text = self.prompt.take();
                self.submit_text(&text);
            }
            KeyCode::Up => self.recall(-1),
            KeyCode::Down => self.recall(1),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_add(10),
            KeyCode::PageDown => self.scroll = self.scroll.saturating_sub(10),
            _ => {}
        }
    }

    fn decide(&mut self, approved: bool) {
        if let Some(a) = self.approvals.pop_front() {
            self.send(json!({"op": "decision", "id": a.id, "approved": approved}));
        }
    }

    fn submit_text(&mut self, text: &str) {
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        if self.history.last().map(String::as_str) != Some(text) {
            self.history.push(text.to_string());
        }
        self.hist_pos = None;
        self.scroll = 0;
        if matches!(text, "/quit" | "/exit") {
            self.quit = true;
        } else if !self.bridge_alive {
            self.say("err", "Python runtime is not running — restart `nova-secure`.");
        } else {
            self.send(json!({"op": "input", "text": text}));
        }
    }

    fn recall(&mut self, dir: i32) {
        if self.history.is_empty() {
            return;
        }
        let pos = match (self.hist_pos, dir) {
            (None, -1) => Some(self.history.len() - 1),
            (None, _) => None,
            (Some(p), -1) => Some(p.saturating_sub(1)),
            (Some(p), _) if p + 1 < self.history.len() => Some(p + 1),
            (Some(_), _) => None,
        };
        self.hist_pos = pos;
        self.prompt = Field::with(&pos.map(|p| self.history[p].clone()).unwrap_or_default());
    }

    // ── render ───────────────────────────────────────────────────────
    pub fn render(&mut self, f: &mut Frame) {
        self.tick = self.tick.wrapping_add(1);
        let [header, body, status, prompt, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .areas(f.area());

        let mut head = vec![Span::from(" Nova-Secure ").bold().on_blue()];
        if self.busy > 0 {
            head.push(Span::from(format!("  {} Nova is working…", SPINNER[self.tick % SPINNER.len()])).yellow());
        }
        f.render_widget(Line::from(head), header);

        self.render_transcript(f, body);
        f.render_widget(Paragraph::new(format!(" {}", self.status)).dark_gray(), status);
        self.render_prompt(f, prompt);
        f.render_widget(
            Line::from(" enter send · ↑↓ history · pgup/pgdn scroll · ^g monitor · ^r report · ^t tor · ^b vnc · ^c quit")
                .dark_gray(),
            footer,
        );

        if let Some(d) = &mut self.drawer {
            render_drawer(f, d, &self.tasks, &self.hosts, &self.findings);
        }
        if let Some(p) = &mut self.picker {
            render_picker(f, p);
        }
        if let Some(a) = self.approvals.front() {
            render_approval(f, a, self.approvals.len());
        }
        if let Some(o) = &mut self.onboard {
            o.render(f, self.tick);
        }
    }

    fn transcript_lines(&self) -> Vec<Line<'static>> {
        // ponytail: rebuilt every frame; cache per entry if transcripts get huge.
        let mut out: Vec<Line<'static>> = Vec::new();
        for e in &self.entries {
            match e {
                Entry::System { style, text } => {
                    let st = line_style(style);
                    out.extend(text.lines().map(|l| Line::styled(l.to_string(), st)));
                }
                Entry::User(t) => {
                    out.push(Line::from("You").bold().magenta());
                    out.extend(t.lines().map(|l| Line::raw(l.to_string())));
                }
                Entry::Assistant(t) => {
                    out.push(Line::from("Nova").bold().green());
                    out.extend(markdown::render(t));
                }
                Entry::Tool { name, input, lines, state } => {
                    let (icon, color) = match state {
                        ToolState::Running => ("▶", Color::Yellow),
                        ToolState::Done => ("✓", Color::Green),
                        ToolState::Error => ("✗", Color::Red),
                    };
                    out.push(Line::from(vec![
                        Span::styled(format!("{icon} {name}"), Style::new().fg(color)),
                        Span::from(format!(" {input}")).dark_gray(),
                    ]));
                    let bar = if *state == ToolState::Running { Color::Cyan } else { Color::DarkGray };
                    out.extend(lines.iter().map(|l| {
                        Line::from(vec![Span::styled("│ ", Style::new().fg(bar)), Span::from(l.clone()).dark_gray()])
                    }));
                }
            }
            out.push(Line::default());
        }
        out
    }

    fn render_transcript(&mut self, f: &mut Frame, area: Rect) {
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(Color::Blue))
            .padding(Padding::horizontal(1));
        let inner = block.inner(area);
        f.render_widget(block, area);
        let para = Paragraph::new(self.transcript_lines()).wrap(Wrap { trim: false });
        let total = u16::try_from(para.line_count(inner.width)).unwrap_or(u16::MAX);
        let max_off = total.saturating_sub(inner.height);
        self.scroll = self.scroll.min(max_off);
        f.render_widget(para.scroll((max_off - self.scroll, 0)), inner);
    }

    fn render_prompt(&self, f: &mut Frame, area: Rect) {
        let block = Block::bordered().border_type(BorderType::Rounded).border_style(Style::new().fg(Color::Blue));
        let inner = block.inner(area);
        f.render_widget(block, area);
        let (text, x) = self.prompt.line(inner.width.saturating_sub(2), false, "Type a goal or /help …");
        let mut spans = vec![Span::from("> ").cyan()];
        spans.extend(text.spans);
        f.render_widget(Line::from(spans), inner);
        if self.approvals.is_empty() && self.picker.is_none() && self.drawer.is_none() && self.onboard.is_none() {
            f.set_cursor_position((inner.x + 2 + x, inner.y));
        }
    }
}

fn line_style(style: &str) -> Style {
    match style {
        "dim" => Style::new().fg(Color::DarkGray),
        "ok" => Style::new().fg(Color::Green),
        "warn" => Style::new().fg(Color::Yellow),
        "err" => Style::new().fg(Color::Red),
        "cmd" => Style::new().fg(Color::Cyan),
        "title" => Style::new().add_modifier(Modifier::BOLD),
        _ => Style::new(),
    }
}

/// Strip ANSI escape sequences and control characters tool output may carry.
fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => {
                if chars.peek() == Some(&'[') {
                    chars.next();
                    for d in chars.by_ref() {
                        if ('@'..='~').contains(&d) {
                            break;
                        }
                    }
                }
            }
            '\t' => out.push_str("    "),
            '\n' => out.push('\n'),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect::new(area.x + (area.width - w) / 2, area.y + (area.height - h) / 2, w, h)
}

fn render_approval(f: &mut Frame, a: &Approval, queued: usize) {
    let mut lines: Vec<Line> = Vec::new();
    for ar in &a.actions {
        lines.push(Line::from(clean(ar["name"].as_str().unwrap_or("?"))).bold());
        if let Some(d) = ar["description"].as_str().filter(|d| !d.is_empty()) {
            lines.extend(clean(d).lines().map(|l| Line::raw(l.to_string())));
        }
        let args = serde_json::to_string_pretty(&ar["args"]).unwrap_or_default();
        lines.extend(args.lines().map(|l| Line::from(format!("  {}", clean(l))).yellow()));
        lines.push(Line::default());
    }
    let area = f.area();
    let width = (area.width * 84 / 100).min(100);
    let height = (lines.len() as u16 + 4).min(area.height * 8 / 10).max(8);
    let rect = centered(area, width, height);
    let more = if queued > 1 { format!(" (1 of {queued})") } else { String::new() };
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(Color::Yellow))
        .title(Line::from(format!(" ⚠ Approval required — intrusive tool call{more} ")).bold().yellow())
        .title_bottom(Line::from(" y/enter approve · n/esc reject ").right_aligned())
        .padding(Padding::new(2, 2, 1, 0));
    f.render_widget(Clear, rect);
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(block), rect);
}

fn render_picker(f: &mut Frame, p: &mut Picker) {
    let height = (p.models.len() as u16 + 2).clamp(3, 20);
    let rect = centered(f.area(), 66, height);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(Color::Blue))
        .title(format!(" current model: {} ", p.current))
        .title_bottom(Line::from(" ↑↓ move · enter load · esc cancel ").dark_gray());
    let items: Vec<ListItem> = p.models.iter().map(|m| ListItem::new(m.as_str())).collect();
    let list = List::new(items).block(block).highlight_style(Style::new().reversed()).highlight_symbol("› ");
    f.render_widget(Clear, rect);
    f.render_stateful_widget(list, rect, &mut p.state);
}

fn render_drawer(
    f: &mut Frame,
    d: &mut Drawer,
    tasks: &[(String, String, ToolState)],
    hosts: &[Vec<String>],
    findings: &[Vec<String>],
) {
    let area = f.area();
    let width = (area.width * 52 / 100).clamp(30.min(area.width), 90.min(area.width));
    let rect = Rect::new(area.right() - width, area.y, width, area.height);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(Color::Blue))
        .title(Line::from(" Monitor ").bold())
        .title_bottom(Line::from(" tab/←→ switch · ↑↓ scroll · esc close ").dark_gray());
    let inner = block.inner(rect);
    f.render_widget(Clear, rect);
    f.render_widget(block, rect);
    let [tabs_area, content] = Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(inner);
    f.render_widget(Tabs::new(TABS).select(d.tab).highlight_style(Style::new().bold().cyan()), tabs_area);

    let highlight = Style::new().reversed();
    match d.tab {
        0 => {
            let rows: Vec<Row> = tasks
                .iter()
                .map(|(name, input, st)| {
                    let (icon, color) = match st {
                        ToolState::Running => ("▶", Color::Yellow),
                        ToolState::Done => ("✓", Color::Green),
                        ToolState::Error => ("✗", Color::Red),
                    };
                    Row::new(vec![
                        Cell::from(format!("{icon} {name}")).fg(color),
                        Cell::from(input.as_str()).dark_gray(),
                    ])
                })
                .collect();
            let table = Table::new(rows, [Constraint::Percentage(35), Constraint::Percentage(65)])
                .row_highlight_style(highlight);
            f.render_stateful_widget(table, content, &mut d.table);
        }
        1 => {
            let rows = hosts.iter().map(|r| Row::new(r.iter().map(String::as_str)));
            let table = Table::new(rows, [Constraint::Percentage(40), Constraint::Percentage(20), Constraint::Percentage(40)])
                .header(Row::new(["Host", "OS", "Ports"]).bold())
                .row_highlight_style(highlight);
            f.render_stateful_widget(table, content, &mut d.table);
        }
        _ => {
            let rows = findings.iter().map(|r| {
                let sev = r.first().map(String::as_str).unwrap_or("");
                let color = match sev {
                    "CRITICAL" => Color::Magenta,
                    "HIGH" => Color::Red,
                    "MEDIUM" => Color::Yellow,
                    "LOW" => Color::Blue,
                    _ => Color::DarkGray,
                };
                let mut cells = vec![Cell::from(sev).fg(color)];
                cells.extend(r.iter().skip(1).map(|c| Cell::from(c.as_str())));
                Row::new(cells)
            });
            let table = Table::new(
                rows,
                [Constraint::Length(9), Constraint::Percentage(45), Constraint::Percentage(30), Constraint::Percentage(25)],
            )
            .header(Row::new(["Sev", "Title", "Host", "CVE"]).bold())
            .row_highlight_style(highlight);
            f.render_stateful_widget(table, content, &mut d.table);
        }
    }
}

/// Spawn the Python controller and run the UI until the user quits.
/// `setup` opens the onboarding wizard even when a provider is configured.
pub fn run(python: &str, log_path: &Path, setup: bool) -> io::Result<()> {
    let log = File::create(log_path)?;
    let mut args = vec!["-m", "ada.src.bridge"];
    if setup {
        args.push("--setup");
    }
    let mut child = Command::new(python)
        .args(&args)
        .env("PYTHONIOENCODING", "utf-8")
        .env("PYTHONUNBUFFERED", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(log)
        .spawn()?;

    let (tx, rx) = mpsc::channel::<Msg>();
    let stdout = child.stdout.take().expect("piped stdout");
    let btx = tx.clone();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                if btx.send(Msg::Bridge(v)).is_err() {
                    return;
                }
            }
        }
        let _ = btx.send(Msg::BridgeClosed);
    });
    std::thread::spawn(move || {
        while let Ok(ev) = event::read() {
            if tx.send(Msg::Term(ev)).is_err() {
                break;
            }
        }
    });

    let mut app = App::new(Box::new(child.stdin.take().expect("piped stdin")), log_path.display().to_string());
    let mut terminal = ratatui::init();
    let _ = execute!(io::stdout(), EnableBracketedPaste);
    let result = (|| -> io::Result<()> {
        while !app.quit {
            terminal.draw(|f| app.render(f))?;
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(m) => app.on_msg(m),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            while let Ok(m) = rx.try_recv() {
                app.on_msg(m);
            }
        }
        Ok(())
    })();
    let _ = execute!(io::stdout(), DisableBracketedPaste);
    ratatui::restore();
    // Tools may still be running under the controller; don't wait for them.
    let _ = child.kill();
    let _ = child.wait();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Clone, Default)]
    struct Sink(Rc<RefCell<Vec<u8>>>);
    impl Write for Sink {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn key(c: KeyCode) -> Msg {
        Msg::Term(Event::Key(KeyEvent::new(c, KeyModifiers::NONE)))
    }

    #[test]
    fn turn_events_build_transcript_and_tasks() {
        let mut app = App::new(Box::new(Sink::default()), String::new());
        for ev in [
            json!({"ev": "user", "text": "scan it"}),
            json!({"ev": "token", "text": "Plan: "}),
            json!({"ev": "token", "text": "run nmap"}),
            json!({"ev": "tool_start", "tool": "run_security_tool", "input": "nmap"}),
            json!({"ev": "tool_output", "text": "\x1b[31mPORT 80\x1b[0m\topen"}),
            json!({"ev": "tool_end", "tool": "run_security_tool", "ok": true}),
            json!({"ev": "token", "text": "Done."}),
        ] {
            app.on_msg(Msg::Bridge(ev));
        }
        assert!(matches!(&app.entries[1], Entry::Assistant(t) if t == "Plan: run nmap"));
        assert!(matches!(&app.entries[2], Entry::Tool { lines, state: ToolState::Done, .. }
            if lines == &["PORT 80    open".to_string()]));
        assert!(matches!(&app.entries[3], Entry::Assistant(t) if t == "Done."));
        assert_eq!(app.tasks[0].2, ToolState::Done);
    }

    #[test]
    fn approval_and_input_go_to_bridge() {
        let sink = Sink::default();
        let mut app = App::new(Box::new(sink.clone()), String::new());
        app.on_msg(Msg::Bridge(json!({"ev": "approval", "id": 7, "actions": [{"name": "x", "args": {}}]})));
        app.on_msg(key(KeyCode::Char('n')));
        assert!(app.approvals.is_empty());
        for c in "/help".chars() {
            app.on_msg(key(KeyCode::Char(c)));
        }
        app.on_msg(key(KeyCode::Enter));
        let sent: Vec<Value> = String::from_utf8(sink.0.borrow().clone())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(sent, [
            json!({"op": "decision", "id": 7, "approved": false}),
            json!({"op": "input", "text": "/help"}),
        ]);
    }
}
