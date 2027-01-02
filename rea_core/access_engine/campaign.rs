//! The campaign: the durable record of one target's access search.
//!
//! A campaign is what "keep checking the device's ports until the software is
//! accessible" becomes across calls: the ports tried, the outcome of each,
//! what was learned, and the next actions. The campaign advances when a call
//! asks it to - there is no background worker and none is claimed. A call
//! that runs out of budget leaves the campaign where the budget ended; the
//! next call resumes it. The campaign ends when a recipe is learned or the
//! whole range is walked.

use crate::Json;
use crate::Json::*;
use crate::{obj, s};
use std::path::PathBuf;

use super::knowledge;

/// The campaign states. A campaign is active while the search runs, learned
/// when a recipe is kept, and exhausted when the range is walked with no
/// recipe kept.
pub const STATUS_ACTIVE: &str = "active";
pub const STATUS_LEARNED: &str = "learned";
pub const STATUS_EXHAUSTED: &str = "exhausted";

/// The ceilings the campaign store keeps itself inside.
const MAX_CAMPAIGNS: usize = 32;
const BYTE_CAP: usize = 256 * 1024;
/// Per-port outcome records are kept newest-first up to this ceiling; the
/// open ports are always kept and the oldest refusal is dropped first.
const MAX_PORT_RECORDS: usize = 1024;
/// Open ports the budget left unread are queued up to this ceiling.
const MAX_PENDING: usize = 64;

const DOCUMENT: &str = "campaigns.json";

fn document_path() -> PathBuf {
    knowledge::document_path(DOCUMENT)
}

/// One probed port and what it answered.
#[derive(Clone)]
pub struct PortRecord {
    host: String,
    port: u16,
    outcome: String,
}

/// The durable search record for one target.
#[derive(Clone)]
pub struct Campaign {
    pub target: String,
    pub status: &'static str,
    pub phase: &'static str,
    /// Where the range walk resumes: the index into the deterministic spread
    /// order of the next port to probe.
    pub spread_cursor: usize,
    pub ports_tried: u64,
    pub port_records: Vec<PortRecord>,
    pub pending: Vec<(String, u16)>,
    pub learned_endpoint: Option<String>,
    pub next_actions: Vec<String>,
    pub calls: u64,
    pub created_ms: u64,
    pub updated_ms: u64,
}

impl Campaign {
    /// A fresh campaign for one target: the search starts from zero.
    pub fn fresh(target: &str) -> Self {
        let now = knowledge::now_ms();
        Campaign {
            target: target.to_owned(),
            status: STATUS_ACTIVE,
            phase: "first",
            spread_cursor: 0,
            ports_tried: 0,
            port_records: Vec::new(),
            pending: Vec::new(),
            learned_endpoint: None,
            next_actions: Vec::new(),
            calls: 0,
            created_ms: now,
            updated_ms: now,
        }
    }

    /// Record one probed port. The record is kept newest-first up to the
    /// per-port ceiling; the open ports are always kept and the oldest
    /// refusal is dropped when the ceiling is exceeded.
    pub fn note(&mut self, host: &str, port: u16, outcome: &'static str) {
        self.ports_tried = self.ports_tried.saturating_add(1);
        self.port_records.retain(|item| !(item.host == host && item.port == port));
        self.port_records.insert(0, PortRecord { host: host.to_owned(), port, outcome: outcome.to_owned() });
        while self.port_records.len() > MAX_PORT_RECORDS {
            match self.port_records.iter().rposition(|item| item.outcome != "open") {
                Some(at) => {
                    self.port_records.remove(at);
                }
                None => {
                    self.port_records.pop();
                }
            }
        }
    }

    /// Queue one open port the budget left unread. The next call reads the
    /// queued ports before it spends the budget on new work.
    pub fn queue(&mut self, host: &str, port: u16) {
        if self.pending.len() < MAX_PENDING && !self.pending.iter().any(|(item, other)| item == host && *other == port) {
            self.pending.push((host.to_owned(), port));
        }
    }

    /// The campaign ends in the learned state: a recipe is kept and the next
    /// call tries it first.
    pub fn mark_learned(&mut self, endpoint: &str) {
        self.status = STATUS_LEARNED;
        self.phase = "done";
        self.learned_endpoint = Some(endpoint.to_owned());
        self.updated_ms = knowledge::now_ms();
    }

    /// The campaign ends in the exhausted state: the whole range was walked
    /// and no recipe was learned.
    pub fn mark_exhausted(&mut self) {
        self.status = STATUS_EXHAUSTED;
        self.phase = "done";
        self.updated_ms = knowledge::now_ms();
    }

    /// A stored recipe that no longer answers reopens the campaign: the sweep
    /// resumes from the start of the range and the port records keep their
    /// history.
    pub fn reopen(&mut self) {
        self.status = STATUS_ACTIVE;
        self.phase = "first";
        self.spread_cursor = 0;
        self.updated_ms = knowledge::now_ms();
    }

    pub fn to_json(&self) -> Json {
        obj(vec![
            ("target", s(&self.target)),
            ("status", s(self.status)),
            ("phase", s(self.phase)),
            ("calls", Num(self.calls.to_string())),
            ("ports_tried", Num(self.ports_tried.to_string())),
            ("spread_cursor", Num(self.spread_cursor.to_string())),
            (
                "learned_endpoint",
                match &self.learned_endpoint {
                    Some(endpoint) => s(endpoint),
                    None => Null,
                },
            ),
            ("next_actions", Arr(self.next_actions.iter().map(|item| s(item)).collect())),
            (
                "port_records",
                Arr(
                    self.port_records
                        .iter()
                        .map(|item| {
                            obj(vec![
                                ("host", s(&item.host)),
                                ("port", Num(item.port.to_string())),
                                ("outcome", s(&item.outcome)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "pending",
                Arr(
                    self.pending
                        .iter()
                        .map(|(host, port)| obj(vec![("host", s(host)), ("port", Num(port.to_string()))]))
                        .collect(),
                ),
            ),
            ("created_ms", Num(self.created_ms.to_string())),
            ("updated_ms", Num(self.updated_ms.to_string())),
            (
                "statement",
                s("the campaign advances when a plan_target_access call asks it to; there is no background worker - a call that runs out of budget leaves the campaign where the budget ended, and the next call resumes it"),
            ),
        ])
    }
}

/// Read one stored campaign record back. A record that carries no target is
/// not a campaign; malformed per-port entries are skipped, never fatal.
fn from_json(item: &Json) -> Option<Campaign> {
    let text_of = |key: &str| {
        item.get(key)
            .ok()
            .and_then(|value| value.text().ok())
            .map(|value| value.to_owned())
    };
    let number_of = |key: &str| {
        item.get(key).ok().and_then(|value| match value {
            Num(raw) | Str(raw) => raw.parse::<u64>().ok(),
            _ => None,
        })
    };
    let target = text_of("target")?;
    let status = match text_of("status").as_deref() {
        Some(STATUS_LEARNED) => STATUS_LEARNED,
        Some(STATUS_EXHAUSTED) => STATUS_EXHAUSTED,
        _ => STATUS_ACTIVE,
    };
    let phase = match text_of("phase").as_deref() {
        Some("spread") => "spread",
        Some("done") => "done",
        _ => "first",
    };
    let mut port_records = Vec::new();
    if let Ok(Json::Arr(items)) = item.get("port_records") {
        for entry in items.iter().take(MAX_PORT_RECORDS) {
            let host = entry.get("host").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned();
            let Some(port) = entry.get("port").ok().and_then(|value| match value {
                Num(raw) | Str(raw) => raw.parse::<u16>().ok(),
                _ => None,
            }) else {
                continue;
            };
            let outcome = entry.get("outcome").ok().and_then(|value| value.text().ok()).unwrap_or("no-response").to_owned();
            port_records.push(PortRecord { host, port, outcome });
        }
    }
    let mut pending = Vec::new();
    if let Ok(Json::Arr(items)) = item.get("pending") {
        for entry in items.iter().take(MAX_PENDING) {
            let host = entry.get("host").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned();
            let Some(port) = entry.get("port").ok().and_then(|value| match value {
                Num(raw) | Str(raw) => raw.parse::<u16>().ok(),
                _ => None,
            }) else {
                continue;
            };
            pending.push((host, port));
        }
    }
    let next_actions = item
        .get("next_actions")
        .ok()
        .and_then(|value| value.array().ok())
        .map(|items| items.iter().filter_map(|entry| entry.text().ok().map(|value| value.to_owned())).collect())
        .unwrap_or_default();
    Some(Campaign {
        target,
        status,
        phase,
        spread_cursor: number_of("spread_cursor").unwrap_or(0) as usize,
        ports_tried: number_of("ports_tried").unwrap_or(0),
        port_records,
        pending,
        learned_endpoint: text_of("learned_endpoint"),
        next_actions,
        calls: number_of("calls").unwrap_or(0),
        created_ms: number_of("created_ms").unwrap_or(0),
        updated_ms: number_of("updated_ms").unwrap_or(0),
    })
}

/// The campaigns this store holds, newest first.
pub fn load_all() -> Vec<Campaign> {
    let Some(document) = knowledge::read_document(&document_path(), BYTE_CAP) else {
        return Vec::new();
    };
    let Ok(Json::Arr(items)) = document.get("campaigns") else {
        return Vec::new();
    };
    items.iter().take(MAX_CAMPAIGNS).filter_map(from_json).collect()
}

/// The campaign record for one target, if the store holds one.
pub fn load(target: &str) -> Option<Campaign> {
    load_all().into_iter().find(|campaign| campaign.target == target)
}

/// Persist the campaign records, newest first, up to the record ceiling and
/// the byte ceiling. Returns the store state for the caller's result; a
/// failure is reported, never raised into the plan.
pub fn save(campaign: &Campaign) -> String {
    let mut all = load_all();
    all.retain(|item| item.target != campaign.target);
    all.push(campaign.clone());
    all.sort_by(|left, right| right.updated_ms.cmp(&left.updated_ms));
    all.truncate(MAX_CAMPAIGNS);
    let document = obj(vec![
        ("campaigns", Arr(all.iter().map(|item| item.to_json()).collect())),
        ("updated_ms", Num(knowledge::now_ms().to_string())),
    ]);
    match knowledge::write_document(&document_path(), &document, BYTE_CAP) {
        Ok(size) => format!("written ({size} bytes)"),
        Err(reason) => reason,
    }
}