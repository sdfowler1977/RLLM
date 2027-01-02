//! Bounded windows over an enumerated device process list.
//!
//! The device provider enumerates the complete set and offers no window of its
//! own, so the product imposes the order and the window: the enumerated
//! processes are ordered by ascending process id, the requested window is
//! taken from that order, and the answer states the full total, whether the
//! page is short, and where the next page starts.

use super::validation::Issue;
use crate::Json;
use crate::Json::*;

/// The largest integer the transport carries without loss.
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// The window a caller asked for over an enumerated list.
pub struct Window {
    limit: Option<u64>,
    offset: Option<u64>,
}

/// The outcome of applying a window to an ordered list.
pub struct Page {
    /// The entries the window selected.
    pub items: Vec<Json>,
    /// The number of entries the provider enumerated.
    pub total: u64,
    /// The offset the window started at.
    pub offset: u64,
    /// True when the window withheld at least one enumerated entry.
    pub truncated: bool,
    /// The offset the next page starts at, or None when the list is exhausted.
    pub next_offset: Option<u64>,
}

/// Read the window arguments and range-check them.
pub fn window(args: &Json) -> Result<Window, Issue> {
    Ok(Window { limit: bound(args, "limit", 1)?, offset: bound(args, "offset", 0)? })
}

impl Window {
    /// True when the caller asked for a window at all.
    pub fn requested(&self) -> bool {
        self.limit.is_some() || self.offset.is_some()
    }

    /// Take the window from an ordered list.
    ///
    /// An offset past the end of the list selects an empty page instead of
    /// failing, and the reported offset stays inside the list.
    pub fn apply(&self, items: Vec<Json>) -> Page {
        let total = items.len() as u64;
        let offset = self.offset.unwrap_or(0).min(total);
        let end = match self.limit {
            Some(limit) => offset.saturating_add(limit).min(total),
            None => total,
        };
        let start = offset as usize;
        let stop = end as usize;
        Page {
            items: items[start..stop].to_vec(),
            total,
            offset,
            truncated: (end - offset) < total,
            next_offset: (end < total).then_some(end),
        }
    }
}

/// Order the enumerated processes by ascending process id.
///
/// The provider promises no enumeration order, so consecutive windows of the
/// same list would otherwise repeat or skip an entry.
pub fn order_by_process_id(items: &mut [Json]) {
    items.sort_by_key(process_id);
}

/// The process id of one enumerated entry; entries without a usable id sort last.
fn process_id(item: &Json) -> u64 {
    match item.get("pid") {
        Ok(Num(number)) => number.parse::<u64>().unwrap_or(u64::MAX),
        _ => u64::MAX,
    }
}

/// Read one bounded integer argument.
fn bound(args: &Json, key: &str, minimum: u64) -> Result<Option<u64>, Issue> {
    let value = match args.get(key) {
        Ok(value) => value,
        Err(_) => return Ok(None),
    };
    let number = match value {
        Num(number) => number,
        _ => return Err(issue(key, format!("{key} must be an integer of at least {minimum}."))),
    };
    let parsed = match number.parse::<u64>() {
        Ok(parsed) => parsed,
        Err(_) => return Err(issue(key, format!("{key} must be an integer of at least {minimum}."))),
    };
    if parsed < minimum || parsed > MAX_SAFE_INTEGER {
        return Err(issue(key, format!("{key} must be an integer between {minimum} and {MAX_SAFE_INTEGER}.")));
    }
    Ok(Some(parsed))
}

/// The issue one refused window argument reports.
fn issue(key: &str, message: String) -> Issue {
    Issue { path: vec![key.to_owned()], reason: "invalid_value", message }
}
