//! Minimal Markdown → ratatui renderer for assistant messages.
//!
//! ponytail: covers what models actually emit (headings, emphasis, inline/fenced
//! code, nested lists, quotes, rules); tables and links render as plain text.
//! Swap in a full renderer if richer output is ever needed.

use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

pub fn render(src: &str) -> Vec<Line<'static>> {
    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut cur: Vec<Span<'static>> = Vec::new();
    let mut styles = vec![Style::default()];
    let mut lists: Vec<Option<u64>> = Vec::new();
    let mut in_code = false;

    fn flush(lines: &mut Vec<Line<'static>>, cur: &mut Vec<Span<'static>>) {
        if !cur.is_empty() {
            lines.push(Line::from(std::mem::take(cur)));
        }
    }
    fn blank(lines: &mut Vec<Line<'static>>) {
        if lines.last().is_some_and(|l| l.width() > 0) {
            lines.push(Line::default());
        }
    }
    let push_style = |styles: &mut Vec<Style>, s: Style| {
        let top = *styles.last().unwrap();
        styles.push(top.patch(s));
    };

    for ev in Parser::new_ext(src, Options::ENABLE_STRIKETHROUGH) {
        let top = *styles.last().unwrap();
        match ev {
            Event::Start(Tag::Heading { .. }) => {
                flush(&mut lines, &mut cur);
                push_style(&mut styles, Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD));
            }
            Event::End(TagEnd::Heading(_)) => {
                flush(&mut lines, &mut cur);
                styles.pop();
                lines.push(Line::default());
            }
            Event::Start(Tag::Emphasis) => push_style(&mut styles, Style::new().add_modifier(Modifier::ITALIC)),
            Event::Start(Tag::Strong) => push_style(&mut styles, Style::new().add_modifier(Modifier::BOLD)),
            Event::Start(Tag::Strikethrough) => {
                push_style(&mut styles, Style::new().add_modifier(Modifier::CROSSED_OUT))
            }
            Event::Start(Tag::BlockQuote(_)) => {
                push_style(&mut styles, Style::new().fg(Color::DarkGray).add_modifier(Modifier::ITALIC))
            }
            Event::End(TagEnd::Emphasis | TagEnd::Strong | TagEnd::Strikethrough | TagEnd::BlockQuote(_)) => {
                styles.pop();
            }
            Event::End(TagEnd::Paragraph) => {
                flush(&mut lines, &mut cur);
                if lists.is_empty() {
                    lines.push(Line::default());
                }
            }
            Event::Start(Tag::CodeBlock(_)) => {
                flush(&mut lines, &mut cur);
                in_code = true;
            }
            Event::End(TagEnd::CodeBlock) => {
                in_code = false;
                blank(&mut lines);
            }
            Event::Start(Tag::List(start)) => {
                flush(&mut lines, &mut cur);
                lists.push(start);
            }
            Event::End(TagEnd::List(_)) => {
                lists.pop();
                if lists.is_empty() {
                    blank(&mut lines);
                }
            }
            Event::Start(Tag::Item) => {
                flush(&mut lines, &mut cur);
                let depth = lists.len().saturating_sub(1);
                let bullet = match lists.last_mut() {
                    Some(Some(n)) => {
                        *n += 1;
                        format!("{}. ", *n - 1)
                    }
                    _ => "• ".to_string(),
                };
                cur.push(Span::styled(format!("{}{bullet}", "  ".repeat(depth)), Style::new().fg(Color::Cyan)));
            }
            Event::End(TagEnd::Item) => flush(&mut lines, &mut cur),
            Event::Text(t) if in_code => {
                for l in t.lines() {
                    lines.push(Line::styled(format!("  {l}"), Style::new().fg(Color::Yellow)));
                }
            }
            Event::Text(t) => cur.push(Span::styled(t.into_string(), top)),
            Event::Code(t) => cur.push(Span::styled(t.into_string(), top.fg(Color::Yellow))),
            Event::SoftBreak => cur.push(Span::raw(" ")),
            Event::HardBreak => flush(&mut lines, &mut cur),
            Event::Rule => {
                flush(&mut lines, &mut cur);
                lines.push(Line::styled("─".repeat(40), Style::new().fg(Color::DarkGray)));
            }
            _ => {}
        }
    }
    flush(&mut lines, &mut cur);
    while lines.last().is_some_and(|l| l.width() == 0) {
        lines.pop();
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::render;

    fn text(src: &str) -> Vec<String> {
        render(src).iter().map(|l| l.to_string()).collect()
    }

    #[test]
    fn renders_common_blocks() {
        let out = text("# Title\n\nSome **bold** text.\n\n- a\n- b\n  1. x\n\n```\ncode\n```\n");
        assert_eq!(out, ["Title", "", "Some bold text.", "", "• a", "• b", "  1. x", "", "  code"]);
    }

    #[test]
    fn partial_stream_does_not_panic() {
        assert_eq!(text("half **open"), ["half **open"]);
    }
}
