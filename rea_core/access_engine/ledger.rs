//! The probe record and the wait budget that bounds one run.
//!
//! Every probe writes one entry: what was tried, what came back, what was
//! learned, and what the engine decided to try next. The ledger is the
//! exploration record; it is returned with the result so a caller can see the
//! reasoning, not only the conclusion.

use crate::{obj, s, Json};
use crate::Json::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub struct Budget {
    pub start: Instant,
    pub limit: Duration,
    probes: AtomicU64,
}

impl Budget {
    pub fn new(limit_ms: u64) -> Self {
        Budget { start: Instant::now(), limit: Duration::from_millis(limit_ms.max(1)), probes: AtomicU64::new(0) }
    }

    pub fn expired(&self) -> bool {
        self.start.elapsed() >= self.limit
    }

    pub fn remaining_ms(&self) -> u64 {
        let left = self.limit.checked_sub(self.start.elapsed()).unwrap_or_default();
        left.as_millis() as u64
    }

    pub fn elapsed_ms(&self) -> u64 {
        super::probe::elapsed_ms(self.start)
    }

    pub fn count(&self) -> u64 {
        self.probes.load(Ordering::Relaxed)
    }

    pub fn charge(&self) -> u64 {
        self.probes.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn to_json(&self) -> Json {
        obj(vec![
            ("wait_budget_ms", Num(self.limit.as_millis().to_string())),
            ("elapsed_ms", Num(self.elapsed_ms().to_string())),
            ("remaining_ms", Num(self.remaining_ms().to_string())),
            ("probes", Num(self.count().to_string())),
        ])
    }
}

pub struct Entry {
    pub stage: &'static str,
    pub target: String,
    pub transport: &'static str,
    pub port: Option<u16>,
    pub path: Option<String>,
    pub probe: String,
    pub outcome: &'static str,
    pub detail: String,
    pub learned: Vec<String>,
    pub next: String,
}

impl Entry {
    pub fn new(stage: &'static str, target: &str, transport: &'static str, probe: &str) -> Self {
        Entry {
            stage,
            target: target.to_owned(),
            transport,
            port: None,
            path: None,
            probe: probe.to_owned(),
            outcome: "not-run",
            detail: String::new(),
            learned: Vec::new(),
            next: String::new(),
        }
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    pub fn with_path(mut self, path: &str) -> Self {
        self.path = Some(path.to_owned());
        self
    }

    pub fn outcome(mut self, outcome: &'static str, detail: impl Into<String>) -> Self {
        self.outcome = outcome;
        self.detail = detail.into();
        self
    }

    pub fn learned(mut self, facts: Vec<String>) -> Self {
        self.learned = facts;
        self
    }

    pub fn next(mut self, next: impl Into<String>) -> Self {
        self.next = next.into();
        self
    }

    pub fn to_json(&self) -> Json {
        let mut fields = vec![
            ("stage", s(self.stage)),
            ("target", s(&self.target)),
            ("transport", s(self.transport)),
            ("probe", s(&self.probe)),
            ("outcome", s(self.outcome)),
        ];
        if let Some(port) = self.port {
            fields.push(("port", Num(port.to_string())));
        }
        if let Some(path) = &self.path {
            fields.push(("path", s(path)));
        }
        if !self.detail.is_empty() {
            fields.push(("detail", s(&self.detail)));
        }
        if !self.learned.is_empty() {
            fields.push(("learned", Arr(self.learned.iter().map(|fact| s(fact)).collect())));
        }
        if !self.next.is_empty() {
            fields.push(("next", s(&self.next)));
        }
        obj(fields)
    }
}

pub struct Ledger {
    pub entries: Vec<Entry>,
}

impl Ledger {
    pub fn new() -> Self {
        Ledger { entries: Vec::new() }
    }

    pub fn record(&mut self, entry: Entry) {
        self.entries.push(entry);
    }

    pub fn to_json(&self) -> Json {
        Arr(self.entries.iter().map(|entry| entry.to_json()).collect())
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }
}
