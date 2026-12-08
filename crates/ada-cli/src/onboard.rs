//! First-run / `/setup` / `nova-secure setup` onboarding: provider → endpoint → key → model.
//!
//! Pure UI. The Python bridge supplies the provider list, fetches models
//! (`list_models`) and writes `.env` (`save_config`); see ada/src/bridge.py.

use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, List, ListItem, ListState, Padding, Paragraph, Wrap};
use ratatui::Frame;
use serde_json::{json, Value};

use crate::tui::{centered, Field, SPINNER};

struct ProviderInfo {
    id: String,
    label: String,
    base_url: String,
    needs_key: bool,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Step {
    Provider,
    Url,
    Key,
    Model,
}

pub struct Onboard {
    providers: Vec<ProviderInfo>,
    list: ListState,
    step: Step,
    cur_provider: String,
    cur_url: String,
    cur_model: String,
    has_key: bool,
    url: Field,
    key: Field,
    filter: Field,
    models: Vec<String>,
    model_list: ListState,
    loading: bool,
    error: String,
}

impl Onboard {
    pub fn from_event(v: &Value) -> Self {
        let s = |x: &Value, k: &str| x[k].as_str().unwrap_or("").to_string();
        let providers: Vec<ProviderInfo> = v["providers"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|p| ProviderInfo {
                id: s(p, "id"),
                label: s(p, "label"),
                base_url: s(p, "base_url"),
                needs_key: p["needs_key"].as_bool().unwrap_or(false),
            })
            .collect();
        let cur = &v["current"];
        let cur_provider = s(cur, "provider");
        let idx = providers.iter().position(|p| p.id == cur_provider).unwrap_or(0);
        Onboard {
            providers,
            list: ListState::default().with_selected(Some(idx)),
            step: Step::Provider,
            cur_url: s(cur, "base_url"),
            cur_model: s(cur, "model"),
            has_key: cur["has_key"].as_bool().unwrap_or(false),
            cur_provider,
            url: Field::default(),
            key: Field::default(),
            filter: Field::default(),
            models: Vec::new(),
            model_list: ListState::default(),
            loading: false,
            error: String::new(),
        }
    }

    fn provider(&self) -> &ProviderInfo {
        &self.providers[self.list.selected().unwrap_or(0).min(self.providers.len() - 1)]
    }

    fn same_provider(&self) -> bool {
        self.provider().id == self.cur_provider
    }

    fn wants_key(&self) -> bool {
        let p = self.provider();
        p.needs_key || p.id == "custom"
    }

    fn filtered(&self) -> Vec<&String> {
        let f = self.filter.text.to_lowercase();
        self.models.iter().filter(|m| m.to_lowercase().contains(&f)).collect()
    }

    /// The bridge answered `list_models` (or rejected `save_config`).
    pub fn on_models(&mut self, v: &Value) {
        self.loading = false;
        self.error = v["error"].as_str().unwrap_or("").to_string();
        let models: Vec<String> =
            v["models"].as_array().into_iter().flatten().filter_map(|m| m.as_str().map(str::to_string)).collect();
        if !models.is_empty() || self.models.is_empty() {
            self.models = models;
        }
        let at = self.models.iter().position(|m| self.same_provider() && *m == self.cur_model).unwrap_or(0);
        self.model_list.select(Some(at));
    }

    pub fn paste(&mut self, s: &str) {
        match self.step {
            Step::Url => self.url.insert(s),
            Step::Key => self.key.insert(s),
            Step::Model => self.filter.insert(s),
            Step::Provider => {}
        }
    }

    fn request_models(&mut self) -> Option<Value> {
        self.step = Step::Model;
        self.loading = true;
        self.error.clear();
        self.models.clear();
        self.filter = Field::default();
        Some(json!({
            "op": "list_models",
            "provider": self.provider().id,
            "base_url": self.url.text.trim(),
            "api_key": self.key.text.trim(),
        }))
    }

    /// Handle a key; returns a message for the bridge, if any.
    pub fn on_key(&mut self, k: &KeyEvent) -> Option<Value> {
        self.error.clear();
        match self.step {
            Step::Provider => match k.code {
                KeyCode::Up => self.list.select_previous(),
                KeyCode::Down => self.list.select_next(),
                KeyCode::Enter => {
                    let url = if self.same_provider() { self.cur_url.clone() } else { self.provider().base_url.clone() };
                    self.url = Field::with(&url);
                    self.key = Field::default();
                    self.step = Step::Url;
                }
                KeyCode::Esc => return Some(json!({"op": "onboard_cancel"})),
                _ => {}
            },
            Step::Url => match k.code {
                KeyCode::Enter if self.url.text.trim().is_empty() => self.error = "A base URL is required.".into(),
                KeyCode::Enter if self.wants_key() => self.step = Step::Key,
                KeyCode::Enter => return self.request_models(),
                KeyCode::Esc => self.step = Step::Provider,
                _ => {
                    self.url.edit(k);
                }
            },
            Step::Key => match k.code {
                KeyCode::Enter => return self.request_models(),
                KeyCode::Esc => self.step = Step::Url,
                _ => {
                    self.key.edit(k);
                }
            },
            Step::Model => match k.code {
                KeyCode::Up => self.model_list.select_previous(),
                KeyCode::Down => self.model_list.select_next(),
                KeyCode::Enter => {
                    let list = self.filtered();
                    let pick = match self.model_list.selected().and_then(|i| list.get(i)) {
                        Some(m) => (*m).clone(),
                        None => self.filter.text.trim().to_string(),
                    };
                    if pick.is_empty() {
                        self.error = "Pick a model, or type a model id.".into();
                        return None;
                    }
                    return Some(json!({
                        "op": "save_config",
                        "provider": self.provider().id,
                        "base_url": self.url.text.trim(),
                        "api_key": self.key.text.trim(),
                        "model": pick,
                    }));
                }
                KeyCode::Esc => self.step = if self.wants_key() { Step::Key } else { Step::Url },
                _ => {
                    if self.filter.edit(k) {
                        self.model_list.select(Some(0));
                    }
                }
            },
        }
        None
    }

    pub fn render(&mut self, f: &mut Frame, tick: usize) {
        let rect = centered(f.area(), 84, 26);
        let hint = match self.step {
            Step::Provider => " ↑↓ choose · enter next · esc skip setup ",
            Step::Model => " type to filter · ↑↓ choose · enter save · esc back ",
            _ => " enter next · esc back ",
        };
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(Color::Cyan))
            .title(Line::from(" Nova-Secure · LLM setup ").bold().cyan())
            .title_bottom(Line::from(hint).dark_gray())
            .padding(Padding::new(2, 2, 1, 0));
        let inner = block.inner(rect);
        f.render_widget(Clear, rect);
        f.render_widget(block, rect);
        let [steps, _, body, err] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(2),
        ])
        .areas(inner);

        let names = [(Step::Provider, "Provider"), (Step::Url, "Endpoint"), (Step::Key, "API key"), (Step::Model, "Model")];
        let mut spans = Vec::new();
        for (i, (st, name)) in names.iter().enumerate() {
            if *st == Step::Key && !self.wants_key() {
                continue;
            }
            if !spans.is_empty() {
                spans.push(Span::from("  ›  ").dark_gray());
            }
            let label = format!("{} {name}", i + 1);
            spans.push(if *st == self.step { Span::from(label).bold().cyan() } else { Span::from(label).dark_gray() });
        }
        f.render_widget(Line::from(spans), steps);
        if !self.error.is_empty() {
            f.render_widget(Paragraph::new(self.error.as_str()).red().wrap(Wrap { trim: false }), err);
        }

        let label = self.provider().label.clone();
        match self.step {
            Step::Provider => {
                let items: Vec<ListItem> = self.providers.iter().map(|p| ListItem::new(p.label.as_str())).collect();
                let [intro, list] = Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(body);
                f.render_widget(Line::from("Which LLM provider should Nova-Secure use?"), intro);
                let list_widget =
                    List::new(items).highlight_style(Style::new().reversed()).highlight_symbol("› ");
                f.render_stateful_widget(list_widget, list, &mut self.list);
            }
            Step::Url => {
                let note = if self.provider().id == "custom" {
                    "Any OpenAI-compatible API (vLLM, LM Studio, OpenRouter, …), ending in /v1."
                } else {
                    "Press Enter to keep the default."
                };
                self.field_step(f, body, &format!("{label} — base URL"), note, false);
            }
            Step::Key => {
                let note = if self.same_provider() && self.has_key {
                    "Leave empty to keep the saved key."
                } else if self.provider().needs_key {
                    "Stored in .env in this directory."
                } else {
                    "Optional for this endpoint; leave empty if it needs none."
                };
                self.field_step(f, body, &format!("{label} — API key"), note, true);
            }
            Step::Model => {
                let [head, input, list] =
                    Layout::vertical([Constraint::Length(2), Constraint::Length(1), Constraint::Min(1)]).areas(body);
                f.render_widget(Line::from(format!("{label} — model")), head);
                let (line, x) = self.filter.line(input.width, false, "type to filter, or enter a model id");
                f.render_widget(line, input);
                f.set_cursor_position((input.x + x, input.y));
                if self.loading {
                    let msg = format!("{} fetching models…", SPINNER[tick % SPINNER.len()]);
                    f.render_widget(Line::from(msg).yellow(), list);
                } else {
                    let items: Vec<ListItem> =
                        self.filtered().into_iter().map(|m| ListItem::new(m.clone())).collect();
                    if items.is_empty() {
                        let msg = if self.models.is_empty() {
                            "No model list available. Type the model id and press Enter."
                        } else {
                            "No match. Press Enter to use the typed id."
                        };
                        f.render_widget(Line::from(msg).dark_gray(), list);
                    } else {
                        let w = List::new(items).highlight_style(Style::new().reversed()).highlight_symbol("› ");
                        f.render_stateful_widget(w, list, &mut self.model_list);
                    }
                }
            }
        }
    }

    fn field_step(&self, f: &mut Frame, area: ratatui::layout::Rect, title: &str, note: &str, mask: bool) {
        let [head, input, foot] =
            Layout::vertical([Constraint::Length(2), Constraint::Length(1), Constraint::Min(1)]).areas(area);
        f.render_widget(Line::from(title.to_string()), head);
        let field = if mask { &self.key } else { &self.url };
        let (line, x) = field.line(input.width, mask, "");
        f.render_widget(line, input);
        f.set_cursor_position((input.x + x, input.y));
        f.render_widget(Paragraph::new(format!("\n{note}")).dark_gray().wrap(Wrap { trim: false }), foot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::KeyModifiers;

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    fn wizard() -> Onboard {
        Onboard::from_event(&json!({
            "providers": [
                {"id": "ollama", "label": "Ollama", "base_url": "http://localhost:11434", "needs_key": false},
                {"id": "openai", "label": "OpenAI", "base_url": "https://api.openai.com/v1", "needs_key": true},
            ],
            "current": {"provider": "ollama", "model": "m", "base_url": "http://localhost:11434", "has_key": false},
        }))
    }

    #[test]
    fn keyed_provider_walks_all_steps_and_saves() {
        let mut o = wizard();
        o.on_key(&key(KeyCode::Down));
        o.on_key(&key(KeyCode::Enter)); // provider → url (prefilled)
        assert_eq!(o.url.text, "https://api.openai.com/v1");
        assert_eq!(o.on_key(&key(KeyCode::Enter)), None); // url → key
        for c in "sk-1".chars() {
            o.on_key(&key(KeyCode::Char(c)));
        }
        let req = o.on_key(&key(KeyCode::Enter)).unwrap();
        assert_eq!(req["op"], "list_models");
        assert_eq!(req["api_key"], "sk-1");
        o.on_models(&json!({"models": ["gpt-a", "gpt-b"], "error": ""}));
        o.on_key(&key(KeyCode::Char('b')));
        let save = o.on_key(&key(KeyCode::Enter)).unwrap();
        assert_eq!(save, json!({"op": "save_config", "provider": "openai",
            "base_url": "https://api.openai.com/v1", "api_key": "sk-1", "model": "gpt-b"}));
    }

    #[test]
    fn keyless_provider_skips_key_and_accepts_typed_model() {
        let mut o = wizard();
        o.on_key(&key(KeyCode::Enter));
        assert_eq!(o.on_key(&key(KeyCode::Enter)).unwrap()["op"], "list_models"); // no key step
        o.on_models(&json!({"models": [], "error": "connection refused"}));
        assert_eq!(o.error, "connection refused");
        for c in "llama3".chars() {
            o.on_key(&key(KeyCode::Char(c)));
        }
        assert_eq!(o.on_key(&key(KeyCode::Enter)).unwrap()["model"], "llama3");
        assert_eq!(o.on_key(&key(KeyCode::Esc)), None);
        assert_eq!(o.step, Step::Url);
    }
}
