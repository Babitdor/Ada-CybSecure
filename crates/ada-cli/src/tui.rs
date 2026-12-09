//! The Nova-Secure workstation, drawn with ratatui.
//!
//! The screen lives here; all engagement / agent logic lives in the Python
//! controller `python -m ada.src.bridge`, spawned as a child process. The
//! protocol (JSON lines over its stdin/stdout) is documented in ada/src/bridge.py.
//!
//! Codex-style layout, top to bottom:
//!   transcript : borderless, `›` user / `•` agent and tool gutters (PgUp/PgDn)
//!   working    : spinner + elapsed time while the agent is busy
//!   bottom pane: the composer, or the HITL approval prompt when one is pending
//!   footer     : key hints · engagement / model status, or the slash-command
//!                popup while the composer holds `/…` (↑↓ pick, Tab fill, ⏎ run)
//!
//! Overlays: model picker, monitor drawer, and the provider onboarding wizard
//! (src/onboard.rs).

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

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
/// Rows of the slash-command popup.
const POPUP_ROWS: usize = 8;
/// Tool output lines shown before collapsing behind "… +N lines" (Ctrl+O expands).
const TOOL_PREVIEW: usize = 5;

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

struct Cmd {
    name: String,
    args: String,
    desc: String,
}

/// One row of the slash popup. `fill` is the composer text it produces;
/// `run` says whether Enter sends it or only fills it in (more input needed).
#[derive(Debug, PartialEq)]
struct Suggestion {
    fill: String,
    label: String,
    args: String,
    desc: String,
    run: bool,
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
    /// Tool run id → (entry, task) index, so parallel tool calls don't cross.
    tool_ids: HashMap<String, (usize, usize)>,
    status: String,
    busy: u32,
    busy_since: Option<Instant>,
    expand: bool,
    prompt: Field,
    commands: Vec<Cmd>,
    completions: HashMap<String, Vec<String>>,
    sel: usize,
    popup_hidden: bool,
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
    started: Instant,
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
            tool_ids: HashMap::new(),
            status: "starting Python runtime…".into(),
            busy: 0,
            busy_since: None,
            expand: false,
            prompt: Field::default(),
            commands: Vec::new(),
            completions: HashMap::new(),
            sel: 0,
            popup_hidden: false,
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
            started: Instant::now(),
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
                None => {
                    self.prompt.insert(&s);
                    self.edited();
                }
            },
            Msg::Term(_) => {}
            Msg::Bridge(v) => self.apply(&v),
            Msg::BridgeClosed => {
                self.bridge_alive = false;
                self.busy = 0;
                self.busy_since = None;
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
                    self.busy_since.get_or_insert_with(Instant::now);
                } else {
                    self.busy = self.busy.saturating_sub(1);
                    if self.busy == 0 {
                        self.busy_since = None;
                    }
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
                let id = s("id");
                if !id.is_empty() {
                    self.tool_ids.insert(id, (self.entries.len() - 1, self.tasks.len() - 1));
                }
            }
            "tool_output" => {
                let entry = self.tool_ids.get(&s("id")).map(|&(e, _)| e).or(self.open_tool);
                if let Some(Entry::Tool { lines, .. }) = entry.and_then(|i| self.entries.get_mut(i)) {
                    lines.extend(s("text").lines().map(str::to_string));
                }
            }
            "tool_end" => {
                let state = if v["ok"].as_bool() == Some(false) { ToolState::Error } else { ToolState::Done };
                let (entry, task) = match self.tool_ids.remove(&s("id")) {
                    Some((e, t)) => (Some(e), Some(t)),
                    None => (self.open_tool, self.open_task),
                };
                if self.open_tool == entry {
                    self.open_tool = None;
                    self.open_task = None;
                }
                if let Some(Entry::Tool { state: st, .. }) = entry.and_then(|i| self.entries.get_mut(i)) {
                    *st = state;
                }
                if let Some(t) = task.and_then(|i| self.tasks.get_mut(i)) {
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
            "commands" => {
                let str_of = |c: &Value, k: &str| c[k].as_str().unwrap_or("").to_string();
                self.commands = v["commands"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|c| Cmd { name: str_of(c, "name"), args: str_of(c, "args"), desc: str_of(c, "desc") })
                    .collect();
                self.completions = v["completions"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, vals)| {
                        let vals = vals.as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from);
                        (k.clone(), vals.collect())
                    })
                    .collect();
            }
            "clear" => {
                self.entries.clear();
                self.tool_ids.clear();
                self.open_assistant = None;
                self.open_tool = None;
                self.scroll = 0;
            }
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
        let sugg = self.suggestions();
        if !sugg.is_empty() {
            let pick = &sugg[self.sel.min(sugg.len() - 1)];
            match k.code {
                KeyCode::Up => self.sel = (self.sel + sugg.len() - 1) % sugg.len(),
                KeyCode::Down => self.sel = (self.sel + 1) % sugg.len(),
                KeyCode::Tab => {
                    self.prompt = Field::with(&pick.fill);
                    self.edited();
                }
                KeyCode::Enter if pick.run => {
                    let fill = pick.fill.clone();
                    self.prompt = Field::default();
                    self.edited();
                    self.submit_text(&fill);
                }
                KeyCode::Enter => {
                    self.prompt = Field::with(&pick.fill);
                    self.edited();
                }
                KeyCode::Esc => self.popup_hidden = true,
                _ => return self.compose_key(k, ctrl),
            }
            return;
        }
        self.compose_key(k, ctrl);
    }

    /// Keys for the composer itself, once no overlay or popup claimed them.
    fn compose_key(&mut self, k: KeyEvent, ctrl: bool) {
        if ctrl {
            let cmd = match k.code {
                KeyCode::Char('l') => "/clear",
                KeyCode::Char('g') => "/monitor",
                KeyCode::Char('r') => "/report",
                KeyCode::Char('t') => "/circuit",
                KeyCode::Char('b') => "/vnc",
                KeyCode::Char('o') => {
                    self.expand = !self.expand;
                    return;
                }
                _ => return,
            };
            self.submit_text(cmd);
            return;
        }
        if self.prompt.edit(&k) {
            self.edited();
            return;
        }
        match k.code {
            KeyCode::Esc if self.busy > 0 => self.send(json!({"op": "interrupt"})),
            KeyCode::Esc => {
                self.prompt = Field::default();
                self.edited();
            }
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

    /// The composer changed: reopen the popup at its first row.
    fn edited(&mut self) {
        self.sel = 0;
        self.popup_hidden = false;
    }

    /// Slash popup rows for the composer text: command names while typing the
    /// first word, then that command's argument values (from `completions`).
    fn suggestions(&self) -> Vec<Suggestion> {
        let t = self.prompt.text.as_str();
        if self.popup_hidden || !t.starts_with('/') {
            return Vec::new();
        }
        match t.split_once(' ') {
            None => {
                let q = t.to_lowercase();
                let mut hits: Vec<&Cmd> = self.commands.iter().filter(|c| c.name.starts_with(&q)).collect();
                if hits.is_empty() {
                    // Fuzzy fallback: the typed text anywhere in the name.
                    hits = self.commands.iter().filter(|c| c.name.contains(&q[1..])).collect();
                }
                hits.into_iter()
                    .map(|c| Suggestion {
                        fill: if c.args.is_empty() { c.name.clone() } else { format!("{} ", c.name) },
                        label: c.name.clone(),
                        args: c.args.clone(),
                        desc: c.desc.clone(),
                        run: c.args.is_empty() || c.args.starts_with('['),
                    })
                    .collect()
            }
            Some((cmd, rest)) if !rest.contains(' ') => {
                let q = rest.trim_start_matches('/').to_lowercase();
                self.completions
                    .get(&cmd.to_lowercase())
                    .into_iter()
                    .flatten()
                    .filter(|v| v.trim_start_matches('/').to_lowercase().starts_with(&q))
                    .map(|v| Suggestion {
                        fill: format!("{cmd} {v}"),
                        label: v.trim_end().to_string(),
                        args: String::new(),
                        desc: String::new(),
                        run: !v.ends_with(' '), // trailing space: more input needed
                    })
                    .collect()
            }
            _ => Vec::new(),
        }
    }

    /// What decides the screen's layout; a change triggers a full repaint.
    fn layout_sig(&self) -> (bool, bool, bool, bool, usize, bool) {
        (
            self.drawer.is_some(),
            self.picker.is_some(),
            self.onboard.is_some(),
            self.approvals.is_empty(),
            self.suggestions().len().min(POPUP_ROWS),
            self.entries.is_empty(),
        )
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
        let area = f.area();
        let pane_h = match self.approvals.front() {
            Some(a) => (approval_lines(a, self.approvals.len()).len() as u16 + 2).min(area.height / 2).max(5),
            None => 3,
        };
        let sugg = if self.approvals.is_empty() { self.suggestions() } else { Vec::new() };
        let popup_h = sugg.len().min(POPUP_ROWS) as u16;
        let [body, working, pane, footer] = Layout::vertical([
            Constraint::Min(1),
            Constraint::Length(1),
            Constraint::Length(pane_h),
            Constraint::Length(popup_h.max(1)),
        ])
        .areas(area);

        self.render_transcript(f, body);
        if let Some(since) = self.busy_since {
            let secs = since.elapsed().as_secs();
            let spin = SPINNER[self.tick % SPINNER.len()];
            let mut spans = vec![Span::from(format!(" {spin} ")).cyan()];
            spans.extend(shimmer("Working", self.started.elapsed().as_secs_f32()));
            spans.push(Span::from(format!(" ({secs}s • esc to interrupt)")).dark_gray());
            f.render_widget(Line::from(spans), working);
        }
        match self.approvals.front() {
            Some(a) => render_approval(f, pane, a, self.approvals.len()),
            None => self.render_prompt(f, pane),
        }
        if sugg.is_empty() {
            self.render_footer(f, footer);
        } else {
            render_popup(f, footer, &sugg, self.sel.min(sugg.len() - 1));
        }

        if let Some(d) = &mut self.drawer {
            render_drawer(f, d, &self.tasks, &self.hosts, &self.findings);
        }
        if let Some(p) = &mut self.picker {
            render_picker(f, p);
        }
        if let Some(o) = &mut self.onboard {
            o.render(f, self.tick);
        }
    }

    fn transcript_lines(&self, width: u16) -> Vec<Line<'static>> {
        // ponytail: rebuilt every frame; cache per entry if transcripts get huge.
        let mut out: Vec<Line<'static>> = Vec::new();
        for e in &self.entries {
            match e {
                Entry::System { style, text } if style == "title" => out.extend(welcome_card(text, width, self.started.elapsed().as_secs_f32())),
                Entry::System { style, text } => {
                    let st = line_style(style);
                    out.extend(text.lines().map(|l| Line::styled(l.to_string(), st)));
                }
                Entry::User(t) => {
                    out.extend(gutter(t.lines().map(|l| Line::raw(l.to_string())), Span::from("› ").bold().cyan()));
                }
                Entry::Assistant(t) => out.extend(gutter(markdown::render(t), Span::from("• ").dark_gray())),
                Entry::Tool { name, input, lines, state } => {
                    let (bullet, verb) = match state {
                        ToolState::Running => (Span::from(format!("{} ", SPINNER[self.tick % SPINNER.len()])).cyan(), "Running"),
                        ToolState::Done => (Span::from("• ").green(), "Ran"),
                        ToolState::Error => (Span::from("• ").red(), "Failed"),
                    };
                    out.push(Line::from(vec![
                        bullet,
                        Span::from(format!("{verb} ")).bold(),
                        Span::from(name.clone()).cyan(),
                        Span::from(format!(" {input}")).dark_gray(),
                    ]));
                    out.extend(tool_preview(lines, *state, self.expand));
                }
            }
            out.push(Line::default());
        }
        out
    }

    fn render_transcript(&mut self, f: &mut Frame, area: Rect) {
        let inner = area.inner(ratatui::layout::Margin::new(1, 0));
        let para = Paragraph::new(self.transcript_lines(inner.width)).wrap(Wrap { trim: false });
        let total = u16::try_from(para.line_count(inner.width)).unwrap_or(u16::MAX);
        let max_off = total.saturating_sub(inner.height);
        self.scroll = self.scroll.min(max_off);
        f.render_widget(para.scroll((max_off - self.scroll, 0)), inner);
    }

    fn render_prompt(&self, f: &mut Frame, area: Rect) {
        let block = Block::bordered().border_type(BorderType::Rounded).border_style(Style::new().dark_gray());
        let inner = block.inner(area);
        f.render_widget(block, area);
        let (text, x) = self.prompt.line(inner.width.saturating_sub(3), false, "Ask Nova to do anything, or /help");
        let mut spans = vec![Span::from(" › ").bold().cyan()];
        spans.extend(text.spans);
        f.render_widget(Line::from(spans), inner);
        if self.picker.is_none() && self.drawer.is_none() && self.onboard.is_none() {
            f.set_cursor_position((inner.x + 3 + x, inner.y));
        }
    }

    fn render_footer(&self, f: &mut Frame, area: Rect) {
        let status = format!("{} ", self.status);
        // Whole hints only: drop trailing ones that would collide with the status.
        let room = (area.width as usize).saturating_sub(status.chars().count() + 1);
        let hints: Vec<Span> = if self.scroll > 0 {
            vec![Span::from(format!(" ↑ scrolled {} lines · PgDn to follow", self.scroll)).yellow()]
        } else {
            let mut v = vec![Span::from(" ")];
            let mut used = 1;
            let first = if self.busy > 0 { ("esc", "stop") } else { ("/", "commands") };
            let expand = if self.expand { "collapse" } else { "expand" };
            for (k, w) in [first, ("^C", "quit"), ("^O", expand), ("^G", "monitor"), ("^L", "clear")] {
                let len = k.chars().count() + w.chars().count() + 4;
                if used + len > room {
                    break;
                }
                used += len;
                v.extend([Span::from(k).bold(), Span::from(format!(" {w}   ")).dark_gray()]);
            }
            v
        };
        let [left, right] =
            Layout::horizontal([Constraint::Min(0), Constraint::Length(status.chars().count() as u16)]).areas(area);
        f.render_widget(Line::from(hints), left);
        f.render_widget(Line::from(status).dark_gray().right_aligned(), right);
    }
}

/// The slash popup, Codex-style: name · args · description, selection in cyan,
/// scrolled to keep the selection visible.
fn render_popup(f: &mut Frame, area: Rect, sugg: &[Suggestion], sel: usize) {
    let rows = area.height as usize;
    let start = sel.saturating_sub(rows.saturating_sub(1));
    let name_w = sugg.iter().map(|s| s.label.chars().count()).max().unwrap_or(0) + 2;
    let args_w = sugg.iter().map(|s| s.args.chars().count()).max().unwrap_or(0) + 2;
    let lines: Vec<Line> = sugg
        .iter()
        .enumerate()
        .skip(start)
        .take(rows)
        .map(|(i, s)| {
            let name = Span::from(format!(" {:<name_w$}", s.label));
            let name = if i == sel { name.cyan().bold() } else { name };
            Line::from(vec![
                Span::from(if i == sel { "›" } else { " " }).cyan(),
                name,
                Span::from(format!("{:<args_w$}", s.args)).dark_gray(),
                Span::from(s.desc.clone()).dark_gray(),
            ])
        })
        .collect();
    f.render_widget(Paragraph::new(lines), area);
}

/// Prefix the first line with `head` and indent the rest to match.
fn gutter(lines: impl IntoIterator<Item = Line<'static>>, head: Span<'static>) -> Vec<Line<'static>> {
    let pad = " ".repeat(head.content.chars().count());
    lines
        .into_iter()
        .enumerate()
        .map(|(i, mut l)| {
            l.spans.insert(0, if i == 0 { head.clone() } else { Span::raw(pad.clone()) });
            l
        })
        .collect()
}

/// `└`-tree of tool output: the tail while running, the head once done,
/// collapsed past TOOL_PREVIEW lines unless `expand`.
fn tool_preview(lines: &[String], state: ToolState, expand: bool) -> Vec<Line<'static>> {
    let n = lines.len();
    let (shown, hidden): (&[String], usize) = if expand || n <= TOOL_PREVIEW {
        (lines, 0)
    } else if state == ToolState::Running {
        (&lines[n - TOOL_PREVIEW..], n - TOOL_PREVIEW)
    } else {
        (&lines[..TOOL_PREVIEW], n - TOOL_PREVIEW)
    };
    let mut body: Vec<Line<'static>> = shown.iter().map(|l| Line::from(l.clone()).dark_gray()).collect();
    let more = Line::from(format!("… +{hidden} lines (^O to expand)")).dark_gray().italic();
    if hidden > 0 {
        if state == ToolState::Running {
            body.insert(0, more);
        } else {
            body.push(more);
        }
    }
    gutter(body, Span::from("  └ ").dark_gray())
        .into_iter()
        .map(|mut l| {
            // gutter pads continuation lines to 4; keep them under the tree.
            if l.spans.first().is_some_and(|s| s.content.trim().is_empty()) {
                l.spans[0] = Span::raw("    ");
            }
            l
        })
        .collect()
}

/// The `>_ Nova-Secure` session card at the top of the transcript.
fn welcome_card(title: &str, width: u16, t: f32) -> Vec<Line<'static>> {
    let mut dir = std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default();
    // Keep the card inside the screen: trim the directory from the left.
    let room = (width as usize).saturating_sub(4 + "directory: ".len()).max(8);
    let n = dir.chars().count();
    if n > room {
        dir = format!("…{}", dir.chars().skip(n - room + 1).collect::<String>());
    }
    let mut rows: Vec<Vec<Span<'static>>> = Vec::new();
    if width as usize >= BANNER_W + 4 {
        // Columns sweep in over ~0.6s and the gradient settles by 1s. It then holds
        // still: recolouring every cell each frame leaves stray glyphs under ConPTY.
        let shown = ((t * 60.0) as usize).min(BANNER_W);
        for (y, row) in BANNER.iter().enumerate() {
            let mut spans: Vec<Span<'static>> =
                row.chars()
                    .enumerate()
                    .map(|(x, c)| {
                        let c = if x < shown { c } else { ' ' };
                        Span::styled(c.to_string(), Style::new().fg(gradient(x as f32 / BANNER_W as f32 + t.min(1.0) * 0.12)))
                    })
                    .collect();
            if y == 4 && shown == BANNER_W {
                spans.push(Span::from("  S E C U R E").dark_gray().bold());
            }
            rows.push(spans);
        }
        rows.push(vec![]);
    }
    rows.extend([
        vec![
            Span::from(">_ ").dark_gray(),
            Span::from(title.to_string()).bold(),
            Span::from(format!(" v{} · autonomous security agent", env!("CARGO_PKG_VERSION"))).dark_gray(),
        ],
        vec![],
        vec![Span::from("directory: ").dark_gray(), Span::from(dir)],
    ]);
    let width = rows.iter().map(|r| r.iter().map(|s| s.content.chars().count()).sum::<usize>()).max().unwrap_or(0);
    let edge = |l: &str, r: &str| Line::from(format!("{l}{}{r}", "─".repeat(width + 2))).dark_gray();
    let mut out = vec![edge("╭", "╮")];
    for mut r in rows {
        let len: usize = r.iter().map(|s| s.content.chars().count()).sum();
        r.insert(0, Span::from("│ ").dark_gray());
        r.push(Span::from(format!("{} │", " ".repeat(width - len))).dark_gray());
        out.push(Line::from(r));
    }
    out.push(edge("╰", "╯"));
    out
}

const BANNER: [&str; 6] = [
    "███╗   ██╗ ██████╗ ██╗   ██╗ █████╗ ",
    "████╗  ██║██╔═══██╗██║   ██║██╔══██╗",
    "██╔██╗ ██║██║   ██║██║   ██║███████║",
    "██║╚██╗██║██║   ██║╚██╗ ██╔╝██╔══██║",
    "██║ ╚████║╚██████╔╝ ╚████╔╝ ██║  ██║",
    "╚═╝  ╚═══╝ ╚═════╝   ╚═══╝  ╚═╝  ╚═╝",
];
const BANNER_W: usize = 36;

/// Cyan → violet → pink and back; `f` wraps, so a moving phase loops seamlessly.
fn gradient(f: f32) -> Color {
    const STOPS: [(f32, f32, f32); 3] = [(0.0, 229.0, 255.0), (124.0, 77.0, 255.0), (255.0, 64.0, 129.0)];
    let tri = 1.0 - (2.0 * f.rem_euclid(1.0) - 1.0).abs(); // 0..1..0
    let pos = tri * 2.0;
    let i = (pos as usize).min(1);
    let k = pos - i as f32;
    let (a, b) = (STOPS[i], STOPS[i + 1]);
    let mix = |x: f32, y: f32| (x + (y - x) * k) as u8;
    Color::Rgb(mix(a.0, b.0), mix(a.1, b.1), mix(a.2, b.2))
}

/// Codex-style shimmer: a bright band sweeps across dim text.
fn shimmer(text: &str, t: f32) -> Vec<Span<'static>> {
    let n = text.chars().count() as f32;
    let band = (t * 8.0).rem_euclid(n + 6.0) - 3.0; // sweep position, with a pause off-edge
    text.chars()
        .enumerate()
        .map(|(i, c)| {
            let glow = (1.0 - (i as f32 - band).abs() / 2.5).max(0.0);
            let v = (120.0 + 135.0 * glow) as u8;
            Span::styled(c.to_string(), Style::new().fg(Color::Rgb(v, v, v)).bold())
        })
        .collect()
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

fn approval_lines(a: &Approval, queued: usize) -> Vec<Line<'static>> {
    let more = if queued > 1 { format!("  (1 of {queued})") } else { String::new() };
    let mut lines = vec![Line::from(vec![
        Span::from("⚠ Approve intrusive tool call?").bold().yellow(),
        Span::from(more).dark_gray(),
    ])];
    for ar in &a.actions {
        lines.push(Line::from(vec![Span::from("  $ ").dark_gray(), Span::from(clean(ar["name"].as_str().unwrap_or("?"))).bold()]));
        // LangChain's default description just repeats the tool name and args; skip it.
        if let Some(d) = ar["description"].as_str().filter(|d| !d.is_empty() && !d.starts_with("Tool execution requires approval")) {
            lines.extend(clean(d).lines().map(|l| Line::from(format!("    {l}"))));
        }
        match ar["args"].as_object() {
            Some(args) => {
                let w = args.keys().map(|k| k.chars().count()).max().unwrap_or(0);
                lines.extend(args.iter().map(|(k, v)| {
                    let v = v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
                    Line::from(vec![Span::from(format!("    {k:<w$}  ")).dark_gray(), Span::from(clean(&v))])
                }));
            }
            None => lines.push(Line::from(format!("    {}", clean(&ar["args"].to_string()))).dark_gray()),
        }
    }
    lines.push(Line::from(vec![
        Span::from("  y").bold().green(),
        Span::from("/⏎ approve    ").dark_gray(),
        Span::from("n").bold().red(),
        Span::from("/esc reject").dark_gray(),
    ]));
    lines
}

/// The HITL prompt, drawn in place of the composer like Codex's approval pane.
fn render_approval(f: &mut Frame, area: Rect, a: &Approval, queued: usize) {
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().yellow())
        .padding(Padding::horizontal(1));
    f.render_widget(Paragraph::new(approval_lines(a, queued)).wrap(Wrap { trim: false }).block(block), area);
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
        let mut last_layout = None;
        while !app.quit {
            // Full repaint when overlays open/close: diff-only redraws can leave
            // stale glyphs behind when the terminal and our buffer disagree.
            let layout = app.layout_sig();
            if last_layout.is_some_and(|l| l != layout) {
                terminal.clear()?;
            }
            last_layout = Some(layout);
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

    #[test]
    fn tool_output_collapses_and_expands() {
        let lines: Vec<String> = (1..=8).map(|i| format!("l{i}")).collect();
        let text = |v: Vec<Line>| v.iter().map(|l| l.to_string()).collect::<Vec<_>>();
        let done = text(tool_preview(&lines, ToolState::Done, false));
        assert_eq!(done.first().unwrap(), "  └ l1");
        assert_eq!(done.last().unwrap(), "    … +3 lines (^O to expand)");
        let running = text(tool_preview(&lines, ToolState::Running, false));
        assert_eq!(running.last().unwrap(), "    l8");
        assert_eq!(tool_preview(&lines, ToolState::Done, true).len(), 8);
    }

    #[test]
    fn renders_codex_layout_and_inline_approval() {
        use ratatui::backend::TestBackend;
        let mut app = App::new(Box::new(Sink::default()), String::new());
        app.status = "acme · 3H 1V · ollama/qwen3 · direct".into();
        for ev in [
            json!({"ev": "line", "style": "title", "text": "Nova-Secure"}),
            json!({"ev": "line", "style": "dim", "text": "No engagements yet"}),
            json!({"ev": "user", "text": "scan example.com"}),
            json!({"ev": "busy", "on": true}),
            json!({"ev": "token", "text": "I'll start with an **nmap** scan."}),
            json!({"ev": "tool_start", "tool": "run_security_tool", "input": "nmap -sV example.com"}),
            json!({"ev": "tool_output", "text": "a
b
c
d
e
f
g"}),
            json!({"ev": "tool_end", "ok": true}),
            json!({"ev": "token", "text": "Found port 80."}),
        ] {
            app.on_msg(Msg::Bridge(ev));
        }
        let mut t = ratatui::Terminal::new(TestBackend::new(80, 28)).unwrap();
        t.draw(|f| app.render(f)).unwrap();
        let screen = format!("{}", t.backend());
        assert!(screen.contains("› scan example.com") && screen.contains("• Ran run_security_tool"));
        assert!(screen.contains("… +2 lines") && screen.contains("Working"));
        app.on_msg(Msg::Bridge(json!({"ev": "approval", "id": 1, "actions": [{"name": "run_security_tool", "description": "Tool execution requires approval

Tool: x", "args": {"tool": "nmap", "command": "scan"}}]})));
        t.draw(|f| app.render(f)).unwrap();
        let screen = format!("{}", t.backend());
        assert!(screen.contains("Approve intrusive tool call?") && !screen.contains("Ask Nova"));
        assert!(screen.contains("command  scan") && !screen.contains("Tool execution requires"));
    }

    #[test]
    fn banner_reveals_and_hides_when_narrow() {
        let text = |v: Vec<Line>| v.iter().map(|l| l.to_string()).collect::<Vec<_>>().join("
");
        let wide = text(welcome_card("Nova-Secure", 100, 5.0));
        assert!(wide.contains("╚████║╚██████╔╝") && wide.contains(">_ Nova-Secure v"));
        assert!(!text(welcome_card("Nova-Secure", 100, 0.0)).contains('█')); // not yet swept in
        assert!(!text(welcome_card("Nova-Secure", 30, 5.0)).contains('█'));  // no room
    }

    fn with_commands() -> (App, Sink) {
        let sink = Sink::default();
        let mut app = App::new(Box::new(sink.clone()), String::new());
        app.on_msg(Msg::Bridge(json!({"ev": "commands",
            "commands": [
                {"name": "/new", "args": "<name> [scope…]", "desc": "create"},
                {"name": "/report", "args": "[type]", "desc": "report"},
                {"name": "/clear", "args": "", "desc": "clear"},
                {"name": "/scope", "args": "[add <x> | all]", "desc": "scope"},
            ],
            "completions": {"/report": ["technical", "executive"], "/scope": ["add ", "all"]}})));
        (app, sink)
    }

    fn typed(app: &mut App, s: &str) {
        for c in s.chars() {
            app.on_msg(key(KeyCode::Char(c)));
        }
    }

    fn sent(sink: &Sink) -> Vec<Value> {
        String::from_utf8(sink.0.borrow().clone()).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    #[test]
    fn slash_popup_filters_fills_and_runs() {
        let (mut app, sink) = with_commands();
        typed(&mut app, "/");
        assert_eq!(app.suggestions().len(), 4);
        typed(&mut app, "ne");
        app.on_msg(key(KeyCode::Enter)); // needs args → fills, doesn't send
        assert_eq!(app.prompt.text, "/new ");
        assert!(sent(&sink).is_empty());

        app.prompt = Field::default();
        typed(&mut app, "/rep");
        app.on_msg(key(KeyCode::Tab));
        assert_eq!(app.prompt.text, "/report ");
        let labels: Vec<String> = app.suggestions().into_iter().map(|s| s.label).collect();
        assert_eq!(labels, ["technical", "executive"]);
        app.on_msg(key(KeyCode::Down));
        app.on_msg(key(KeyCode::Enter));
        assert_eq!(sent(&sink), [json!({"op": "input", "text": "/report executive"})]);
        assert_eq!(app.prompt.text, "");

        typed(&mut app, "/scope a");
        app.on_msg(key(KeyCode::Enter)); // "add " needs a value
        assert_eq!(app.prompt.text, "/scope add ");
        assert!(app.suggestions().is_empty());
    }

    #[test]
    fn popup_esc_hides_fuzzy_matches_and_unknown_still_sends() {
        let (mut app, sink) = with_commands();
        typed(&mut app, "/lea"); // not a prefix, but inside "/clear"
        assert_eq!(app.suggestions()[0].label, "/clear");
        app.on_msg(key(KeyCode::Esc));
        assert!(app.suggestions().is_empty());
        app.prompt = Field::default();
        typed(&mut app, "/zzz");
        app.on_msg(key(KeyCode::Enter));
        assert_eq!(sent(&sink), [json!({"op": "input", "text": "/zzz"})]);
    }

    #[test]
    fn esc_interrupts_when_busy_and_clear_wipes_transcript() {
        let (mut app, sink) = with_commands();
        app.on_msg(Msg::Bridge(json!({"ev": "user", "text": "hi"})));
        app.on_msg(Msg::Bridge(json!({"ev": "busy", "on": true})));
        app.on_msg(key(KeyCode::Esc));
        assert_eq!(sent(&sink), [json!({"op": "interrupt"})]);
        app.on_msg(Msg::Bridge(json!({"ev": "clear"})));
        assert!(app.entries.is_empty());
    }

    #[test]
    fn parallel_tool_calls_resolve_by_id() {
        let mut app = App::new(Box::new(Sink::default()), String::new());
        for ev in [
            json!({"ev": "tool_start", "tool": "read_file", "input": "a", "id": "r1"}),
            json!({"ev": "tool_start", "tool": "query_attack_graph", "input": "", "id": "r2"}),
            json!({"ev": "tool_output", "text": "file body", "id": "r1"}),
            json!({"ev": "tool_end", "tool": "read_file", "ok": true, "id": "r1"}),
            json!({"ev": "tool_output", "text": "graph", "id": "r2"}),
            json!({"ev": "tool_end", "tool": "query_attack_graph", "ok": false, "id": "r2"}),
        ] {
            app.on_msg(Msg::Bridge(ev));
        }
        assert!(matches!(&app.entries[0], Entry::Tool { lines, state: ToolState::Done, .. } if lines == &["file body"]));
        assert!(matches!(&app.entries[1], Entry::Tool { lines, state: ToolState::Error, .. } if lines == &["graph"]));
        assert_eq!((app.tasks[0].2, app.tasks[1].2), (ToolState::Done, ToolState::Error));
    }
}
