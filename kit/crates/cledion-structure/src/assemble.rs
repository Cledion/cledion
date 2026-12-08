//! Stage 1, no model: a session's records merged into one timeline of narration, screen text,
//! window changes and documents, capped to a token budget with the narration kept first, and
//! redacted once more as a whole.

use std::collections::HashSet;

use cledion_db::types::SessionRecords;
use cledion_redact::PrivacyLevel;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// What the timeline sent to a model may hold, in `approx_tokens`.
pub const TOKEN_BUDGET: u32 = 24_000;
/// Characters of one document's text that go into the timeline.
pub const DOCUMENT_CHARS: usize = 4_000;
/// Characters of one frame's screen text that go into the timeline.
pub const FRAME_CHARS: usize = 2_000;

/// Lower is kept first when the budget is short.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    Narration,
    Window,
    Screen,
    Document,
}

#[derive(Debug, Clone)]
pub(crate) struct Line {
    pub ms: u64,
    class: Class,
    order: u32,
    pub text: String,
}

/// The assembled session: its timeline lines and the ids a step may cite.
#[derive(Debug, Clone)]
pub(crate) struct Assembled {
    pub title: String,
    pub apps: Vec<String>,
    pub lines: Vec<Line>,
    pub frame_ids: HashSet<String>,
    pub segment_ids: HashSet<String>,
    pub document_ids: HashSet<String>,
    pub level: PrivacyLevel,
}

impl Assembled {
    /// The timeline, whole or for the lines in `[start_ms, end_ms]`, redacted again as one block.
    pub fn timeline(&self, span: Option<(u64, u64)>) -> String {
        let picked: Vec<&str> = self
            .lines
            .iter()
            .filter(|l| span.is_none_or(|(a, b)| l.ms >= a && l.ms <= b))
            .map(|l| l.text.as_str())
            .collect();
        let block = if picked.is_empty() {
            self.lines
                .iter()
                .map(|l| l.text.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            picked.join("\n")
        };
        cledion_redact::redact_text(&block, self.level).text
    }
}

fn mmss(ms: u64) -> String {
    let s = ms / 1000;
    format!("[{:02}:{:02}]", s / 60, s % 60)
}

fn one_line(s: &str, max_chars: usize) -> String {
    let joined = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if joined.chars().count() > max_chars {
        let mut cut: String = joined.chars().take(max_chars).collect();
        cut.push_str(" …");
        cut
    } else {
        joined
    }
}

fn parse(iso: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(iso, &Rfc3339).ok()
}

fn offset_ms(start: Option<OffsetDateTime>, at: &str) -> u64 {
    match (start, parse(at)) {
        (Some(s), Some(t)) => {
            let ms = (t - s).whole_milliseconds();
            if ms < 0 {
                0
            } else {
                u64::try_from(ms).unwrap_or(u64::MAX)
            }
        }
        _ => 0,
    }
}

/// Builds the timeline lines from the records (whose text is already redacted).
pub(crate) fn assemble(records: &SessionRecords, level: PrivacyLevel) -> Assembled {
    let start = parse(&records.session.started_at);
    let mut lines: Vec<Line> = Vec::new();
    let mut order = 0u32;
    let mut push = |lines: &mut Vec<Line>, ms: u64, class: Class, text: String| {
        lines.push(Line {
            ms,
            class,
            order,
            text: format!("{} {text}", mmss(ms)),
        });
        order += 1;
    };

    for s in &records.segments {
        let text = one_line(&s.text, FRAME_CHARS);
        if text.is_empty() {
            continue;
        }
        push(
            &mut lines,
            s.started_ms,
            Class::Narration,
            format!("{{seg:{}}} narration: {text}", s.id),
        );
    }

    for e in &records.events {
        let ms = offset_ms(start, &e.at);
        let app = e.app_name.as_deref().unwrap_or("unknown app");
        let title = e
            .payload
            .get("title")
            .and_then(|t| t.as_str())
            .map(|t| one_line(t, 200))
            .filter(|t| !t.is_empty());
        let text = match e.kind.as_str() {
            "app_activated" => match title {
                Some(t) => format!("switched to {app}: \"{t}\""),
                None => format!("switched to {app}"),
            },
            "title_changed" => match title {
                Some(t) => format!("title({app}): \"{t}\""),
                None => continue,
            },
            "document_opened" => format!("opened({app}): \"{}\"", title.unwrap_or_default()),
            "pause" => "recording paused".to_string(),
            "resume" => "recording resumed".to_string(),
            _ => continue,
        };
        push(&mut lines, ms, Class::Window, text);
    }

    let mut previous: Option<String> = None;
    for f in &records.frames {
        let Some(text) = f.ocr_text.as_deref().map(|t| one_line(t, FRAME_CHARS)) else {
            continue;
        };
        if text.is_empty() || previous.as_deref() == Some(text.as_str()) {
            continue;
        }
        previous = Some(text.clone());
        let app = f.app_name.as_deref().unwrap_or("unknown app");
        push(
            &mut lines,
            offset_ms(start, &f.captured_at),
            Class::Screen,
            format!("{{frame:{}}} screen({app}): {text}", f.id),
        );
    }

    for d in &records.documents {
        let Some(text) = d.text.as_deref().map(|t| one_line(t, DOCUMENT_CHARS)) else {
            continue;
        };
        if text.is_empty() {
            continue;
        }
        let title = d
            .title
            .as_deref()
            .map(|t| one_line(t, 200))
            .unwrap_or_default();
        push(
            &mut lines,
            offset_ms(start, &d.captured_at),
            Class::Document,
            format!("{{doc:{}}} document \"{title}\": {text}", d.id),
        );
    }

    let lines = within_budget(lines, TOKEN_BUDGET);

    Assembled {
        title: records.session.task_title.clone(),
        apps: records.session.apps.clone(),
        lines,
        frame_ids: records.frames.iter().map(|f| f.id.clone()).collect(),
        segment_ids: records.segments.iter().map(|s| s.id.clone()).collect(),
        document_ids: records.documents.iter().map(|d| d.id.clone()).collect(),
        level,
    }
}

/// Keeps lines by class (narration first), in time order within a class, while they fit; the
/// result is in time order.
fn within_budget(mut lines: Vec<Line>, budget: u32) -> Vec<Line> {
    lines.sort_by_key(|l| (l.class, l.ms, l.order));
    let mut used = 0u32;
    let mut kept: Vec<Line> = Vec::with_capacity(lines.len());
    for line in lines {
        let cost = cledion_llm::approx_tokens(&line.text).saturating_add(1);
        if used.saturating_add(cost) > budget {
            continue;
        }
        used += cost;
        kept.push(line);
    }
    kept.sort_by_key(|l| (l.ms, l.class, l.order));
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(ms: u64, class: Class, n: usize) -> Line {
        Line {
            ms,
            class,
            order: ms as u32,
            text: "word ".repeat(n),
        }
    }

    #[test]
    fn budget_keeps_narration_first_and_time_order() {
        let lines = vec![
            line(3000, Class::Screen, 400),
            line(1000, Class::Narration, 400),
            line(2000, Class::Document, 400),
            line(0, Class::Window, 10),
        ];
        let narration_cost = cledion_llm::approx_tokens(&lines[1].text) + 1;
        let window_cost = cledion_llm::approx_tokens(&lines[3].text) + 1;
        let kept = within_budget(lines, narration_cost + window_cost);
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].class, Class::Window);
        assert_eq!(kept[1].class, Class::Narration);
    }

    #[test]
    fn helpers() {
        assert_eq!(mmss(61_500), "[01:01]");
        assert_eq!(one_line(" a\n\n b  c ", 10), "a b c");
        assert_eq!(one_line("abcdef", 3), "abc …");
        let start = parse("2026-11-28T09:12:00Z");
        assert_eq!(offset_ms(start, "2026-11-28T09:12:01.5Z"), 1500);
        assert_eq!(offset_ms(start, "2026-11-28T09:11:00Z"), 0);
        assert_eq!(offset_ms(None, "x"), 0);
    }
}
