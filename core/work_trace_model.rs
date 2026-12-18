//! Typed read of the live run book, and a stop that names the existing interrupt.
//!
//! The book is a projection of runs and lanes the caller already holds.
//! Nothing here is a second registry. A stop of an active id asks for the
//! interrupt action. It does not delete steps. The result never carries a
//! pending review or an ask.
//!
//! `stands_down` matches the product permission check for a tool that is not
//! a web call, not a core query, and has no review-required path. YOLO stands
//! down for the mutating stop. Limited stands down only for a read. Review
//! does not. The stop itself still does not create a pending review.

pub const MAX_LIST: usize = 50;
pub const MAX_OUTPUT: usize = 8192;
pub const MAX_EVENTS: usize = 128;
pub const MAX_EVENT_BYTES: usize = 1024;
pub const MAX_HITS: usize = 32;
pub const MAX_QUERY: usize = 256;
pub const MAX_ID: usize = 128;
pub const EXCERPT: usize = 160;

/// Action name of the existing interrupt. A stop routes through this and no other verb.
pub const INTERRUPT_ACTION: &str = "interrupt";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Review,
    Limited,
    Yolo,
}

impl Mode {
    pub fn parse(value: &str) -> Self {
        match value {
            "yolo" => Self::Yolo,
            "limited" => Self::Limited,
            _ => Self::Review,
        }
    }
}

/// Same branch as the product permission check for this kind of tool.
pub fn stands_down(mode: Mode, mutating: bool) -> bool {
    match mode {
        Mode::Yolo => true,
        Mode::Limited => !mutating,
        Mode::Review => false,
    }
}

pub fn stoppable(status: &str) -> bool {
    matches!(
        status,
        "running" | "waiting" | "queued" | "active" | "ready" | "error_ready" | "interrupted"
    )
}

pub fn known_field(name: &str) -> bool {
    matches!(
        name,
        "id" | "status" | "output" | "task" | "event" | "started" | "updated"
    )
}

pub fn check_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_ID || id.chars().any(|ch| ch.is_control()) {
        return Err(format!(
            "Work id must contain 1–{MAX_ID} bytes and no control characters"
        ));
    }
    Ok(())
}

pub fn check_query(query: &str) -> Result<(), String> {
    if query.is_empty() || query.len() > MAX_QUERY || query.chars().any(|ch| ch.is_control()) {
        return Err(format!(
            "Search query must contain 1–{MAX_QUERY} bytes and no control characters"
        ));
    }
    Ok(())
}

fn clip(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_string();
    }
    let end = value.floor_char_boundary(max);
    value[..end].to_string()
}

fn clamp(limit: Option<usize>, max: usize) -> usize {
    limit.unwrap_or(max).min(max)
}

fn find_ascii(hay: &str, query: &str) -> Option<usize> {
    hay.to_ascii_lowercase().find(&query.to_ascii_lowercase())
}

fn excerpt(text: &str, query: &str) -> String {
    let Some(pos) = find_ascii(text, query) else {
        return clip(text, EXCERPT);
    };
    let start = text.floor_char_boundary(pos.saturating_sub(40));
    let mut end = (pos + query.len()).saturating_add(80).min(text.len());
    end = text.floor_char_boundary(end);
    if end.saturating_sub(start) > EXCERPT {
        end = text.floor_char_boundary(start + EXCERPT.min(text.len() - start));
    }
    text[start..end].to_string()
}

fn time_key(value: &str) -> (u8, usize, &str) {
    if value.is_empty() {
        (0, 0, "")
    } else if value.bytes().all(|byte| byte.is_ascii_digit()) {
        (1, value.len(), value)
    } else {
        (1, value.len(), value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: String,
    pub text: String,
    pub at: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Work {
    pub id: String,
    pub status: String,
    pub started: String,
    pub updated: String,
    pub output: String,
    pub output_bytes: usize,
    pub task: String,
    pub events: Vec<Event>,
    pub event_total: usize,
    pub stoppable: bool,
}

impl Work {
    pub fn new(id: &str, status: &str) -> Self {
        Self {
            id: id.to_string(),
            status: status.to_string(),
            started: String::new(),
            updated: String::new(),
            output: String::new(),
            output_bytes: 0,
            task: String::new(),
            events: Vec::new(),
            event_total: 0,
            stoppable: stoppable(status),
        }
    }

    pub fn set_output(&mut self, text: impl Into<String>) {
        let text = text.into();
        self.output_bytes = text.len();
        self.output = text;
    }

    pub fn push_event(&mut self, kind: &str, text: impl Into<String>, at: &str) {
        self.events.push(Event {
            kind: kind.to_string(),
            text: text.into(),
            at: at.to_string(),
        });
        self.event_total = self.events.len();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub id: String,
    pub status: String,
    pub started: String,
    pub updated: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListPage {
    pub works: Vec<Row>,
    pub total: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputPage {
    pub id: String,
    pub status: String,
    pub output: String,
    pub bytes: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TracePage {
    pub id: String,
    pub status: String,
    pub started: String,
    pub updated: String,
    pub events: Vec<Event>,
    pub total: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub id: String,
    pub field: String,
    pub excerpt: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchPage {
    pub hits: Vec<Hit>,
    pub total: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stop {
    pub id: String,
    pub status: String,
    pub outcome: String,
    pub via: String,
    pub pending: bool,
    pub ask: bool,
    pub stands_down: bool,
    pub mutating: bool,
    pub kept_events: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Book {
    pub works: Vec<Work>,
}

impl Book {
    fn find(&self, id: &str) -> Result<&Work, String> {
        check_id(id)?;
        self.works
            .iter()
            .find(|work| work.id == id)
            .ok_or_else(|| "Work id is not in the current book".to_string())
    }

    pub fn list(&self, limit: Option<usize>) -> ListPage {
        let limit = clamp(limit, MAX_LIST);
        let mut rows: Vec<Row> = self
            .works
            .iter()
            .map(|work| Row {
                id: work.id.clone(),
                status: work.status.clone(),
                started: work.started.clone(),
                updated: work.updated.clone(),
            })
            .collect();
        rows.sort_by(|left, right| {
            time_key(&right.updated)
                .cmp(&time_key(&left.updated))
                .then_with(|| left.id.cmp(&right.id))
        });
        let total = rows.len();
        if limit < rows.len() {
            rows.truncate(limit);
        }
        ListPage {
            works: rows,
            total,
            truncated: total > limit,
        }
    }

    pub fn output(&self, id: &str, limit: Option<usize>) -> Result<OutputPage, String> {
        let work = self.find(id)?;
        let limit = clamp(limit, MAX_OUTPUT);
        let output = clip(&work.output, limit);
        let bytes = work.output_bytes.max(work.output.len());
        let truncated = bytes > output.len();
        Ok(OutputPage {
            id: work.id.clone(),
            status: work.status.clone(),
            output,
            bytes,
            truncated,
        })
    }

    pub fn trace(&self, id: &str, limit: Option<usize>) -> Result<TracePage, String> {
        let work = self.find(id)?;
        let limit = clamp(limit, MAX_EVENTS);
        let total = work.event_total.max(work.events.len());
        let start = work.events.len().saturating_sub(limit);
        let mut cut_text = false;
        let events = work.events[start..]
            .iter()
            .map(|event| {
                let text = clip(&event.text, MAX_EVENT_BYTES);
                if text.len() < event.text.len() {
                    cut_text = true;
                }
                Event {
                    kind: event.kind.clone(),
                    text,
                    at: event.at.clone(),
                }
            })
            .collect::<Vec<_>>();
        let truncated = total > events.len() || cut_text;
        Ok(TracePage {
            id: work.id.clone(),
            status: work.status.clone(),
            started: work.started.clone(),
            updated: work.updated.clone(),
            events,
            total,
            truncated,
        })
    }

    pub fn search(
        &self,
        query: &str,
        field: Option<&str>,
        limit: Option<usize>,
    ) -> Result<SearchPage, String> {
        let query = query.trim();
        check_query(query)?;
        if let Some(name) = field {
            if !known_field(name) {
                return Err("Search field must be id, status, output, task, event, started, or updated".into());
            }
        }
        let limit = clamp(limit, MAX_HITS);
        let mut hits = Vec::new();
        for work in &self.works {
            let mut fields = Vec::new();
            if field != Some("event") {
                fields.push(("id", work.id.as_str()));
                fields.push(("status", work.status.as_str()));
                fields.push(("output", work.output.as_str()));
                fields.push(("task", work.task.as_str()));
                fields.push(("started", work.started.as_str()));
                fields.push(("updated", work.updated.as_str()));
            }
            if field.is_none() || field == Some("event") {
                for event in &work.events {
                    fields.push(("event", event.text.as_str()));
                }
            }
            for (name, text) in fields {
                if field.is_some_and(|wanted| wanted != name) {
                    continue;
                }
                if text.is_empty() || find_ascii(text, query).is_none() {
                    continue;
                }
                hits.push(Hit {
                    id: work.id.clone(),
                    field: name.to_string(),
                    excerpt: excerpt(text, query),
                });
            }
        }
        let total = hits.len();
        if limit < hits.len() {
            hits.truncate(limit);
        }
        Ok(SearchPage {
            hits,
            total,
            truncated: total > limit,
        })
    }

    pub fn kill(&self, id: &str, mode: Mode) -> Result<Stop, String> {
        let work = self.find(id)?;
        let active = work.stoppable;
        Ok(Stop {
            id: work.id.clone(),
            status: if active {
                "interrupted".to_string()
            } else {
                work.status.clone()
            },
            outcome: if active {
                INTERRUPT_ACTION.to_string()
            } else {
                "not_cancelable".to_string()
            },
            via: if active {
                INTERRUPT_ACTION.to_string()
            } else {
                String::new()
            },
            pending: false,
            ask: false,
            stands_down: stands_down(mode, true),
            mutating: true,
            kept_events: work.event_total.max(work.events.len()),
        })
    }
}

