//! Per-server breaker. One server opens after consecutive failures, is
//! skipped during the cooldown, half-opens for one probe, and closes on
//! success. Another server is left alone. A missing row does not block.

pub const DEFAULT_THRESHOLD: u32 = 3;
pub const DEFAULT_COOLDOWN_MS: u64 = 60_000;
pub const MAX_SERVERS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Closed,
    Open,
    HalfOpen,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Closed => "closed",
            Phase::Open => "open",
            Phase::HalfOpen => "half_open",
        }
    }

    pub fn parse(text: &str) -> Self {
        match text {
            "open" => Phase::Open,
            "half_open" => Phase::HalfOpen,
            _ => Phase::Closed,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub id: String,
    pub failures: u32,
    pub phase: Phase,
    pub until_ms: u64,
    pub probe_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Book {
    pub threshold: u32,
    pub cooldown_ms: u64,
    pub rows: Vec<Row>,
}

impl Book {
    pub fn new() -> Self {
        Self {
            threshold: DEFAULT_THRESHOLD,
            cooldown_ms: DEFAULT_COOLDOWN_MS,
            rows: Vec::new(),
        }
    }

    pub fn phase_of(&self, id: &str) -> Phase {
        self.rows.iter().find(|row| row.id == id).map(|row| row.phase).unwrap_or(Phase::Closed)
    }

    fn ensure(&mut self, id: &str) -> Option<&mut Row> {
        if let Some(index) = self.rows.iter().position(|row| row.id == id) {
            return Some(&mut self.rows[index]);
        }
        if self.rows.len() >= MAX_SERVERS {
            return None;
        }
        self.rows.push(Row {
            id: id.to_string(),
            failures: 0,
            phase: Phase::Closed,
            until_ms: 0,
            probe_ms: 0,
        });
        self.rows.last_mut()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admit {
    Call,
    Skip { retry_after_ms: u64 },
}

pub fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

pub fn skip_error(id: &str, retry_after_ms: u64) -> String {
    let id = if id.len() > 64 { &id[..64] } else { id };
    format!("Server {id} is paused after repeated failures. Retry after {retry_after_ms} ms. Other servers stay available.")
}

/// Closed servers are called. An open server is skipped until `until_ms`.
/// The first call after that is the half-open probe. A second call during
/// the probe window is skipped so one server cannot stampede.
pub fn admit(book: &mut Book, id: &str, now_ms: u64) -> Admit {
    if !valid_id(id) {
        return Admit::Call;
    }
    let cooldown = book.cooldown_ms;
    let Some(row) = book.ensure(id) else {
        return Admit::Call;
    };
    match row.phase {
        Phase::Closed => Admit::Call,
        Phase::Open if now_ms < row.until_ms => Admit::Skip { retry_after_ms: row.until_ms.saturating_sub(now_ms) },
        Phase::Open => {
            row.phase = Phase::HalfOpen;
            row.probe_ms = now_ms;
            Admit::Call
        }
        Phase::HalfOpen => {
            let elapsed = now_ms.saturating_sub(row.probe_ms);
            if elapsed > cooldown {
                row.probe_ms = now_ms;
                Admit::Call
            } else {
                Admit::Skip { retry_after_ms: cooldown.saturating_sub(elapsed) }
            }
        }
    }
}

pub fn fail(book: &mut Book, id: &str, now_ms: u64) {
    if !valid_id(id) {
        return;
    }
    let threshold = book.threshold.max(1);
    let cooldown = book.cooldown_ms;
    let Some(row) = book.ensure(id) else {
        return;
    };
    row.failures = row.failures.saturating_add(1);
    if row.phase == Phase::HalfOpen || row.failures >= threshold {
        row.phase = Phase::Open;
        row.until_ms = now_ms.saturating_add(cooldown);
        row.probe_ms = 0;
    }
}

pub fn succeed(book: &mut Book, id: &str) {
    if let Some(row) = book.rows.iter_mut().find(|row| row.id == id) {
        row.failures = 0;
        row.phase = Phase::Closed;
        row.until_ms = 0;
        row.probe_ms = 0;
    }
}

pub fn stands_down(mode: &str, read_only: bool) -> bool {
    match mode {
        "yolo" => true,
        "limited" => read_only,
        _ => false,
    }
}

pub fn prompt_count(mode: &str) -> u32 {
    let _ = mode;
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_hitting_the_failure_threshold_opens_is_skipped_during_cooldown_half_opens_and_closes_on_success() {
        let mut book = Book::new();
        let start = 1_000_000u64;
        for _ in 0..book.threshold {
            fail(&mut book, "alpha", start);
        }
        assert_eq!(book.phase_of("alpha"), Phase::Open);
        assert!(matches!(admit(&mut book, "alpha", start + 1_000), Admit::Skip { .. }));
        assert!(matches!(admit(&mut book, "beta", start + 1_000), Admit::Call));
        assert_eq!(book.phase_of("beta"), Phase::Closed);
        let opened = start + book.cooldown_ms;
        assert!(matches!(admit(&mut book, "alpha", opened), Admit::Call));
        assert_eq!(book.phase_of("alpha"), Phase::HalfOpen);
        assert!(matches!(admit(&mut book, "alpha", opened + 1), Admit::Skip { .. }));
        succeed(&mut book, "alpha");
        assert_eq!(book.phase_of("alpha"), Phase::Closed);
        assert_eq!(book.rows.iter().find(|row| row.id == "alpha").map(|row| row.failures), Some(0));
        assert!(matches!(admit(&mut book, "alpha", opened + 2), Admit::Call));
        assert!(matches!(admit(&mut book, "beta", opened + 2), Admit::Call));
        match admit(&mut book, "alpha", start + 1) {
            Admit::Call | Admit::Skip { .. } => {}
        }
        let error = skip_error("alpha", 5_000);
        assert!(!error.to_ascii_lowercase().contains("approv"));
        assert!(!error.to_ascii_lowercase().contains("dialog"));
        assert!(error.contains("Other servers stay available"));
    }

    #[test]
    fn a_failed_probe_opens_the_server_again() {
        let mut book = Book::new();
        let start = 50_000u64;
        for _ in 0..DEFAULT_THRESHOLD {
            fail(&mut book, "alpha", start);
        }
        let opened = start + DEFAULT_COOLDOWN_MS;
        assert!(matches!(admit(&mut book, "alpha", opened), Admit::Call));
        assert_eq!(book.phase_of("alpha"), Phase::HalfOpen);
        fail(&mut book, "alpha", opened + 10);
        assert_eq!(book.phase_of("alpha"), Phase::Open);
        assert!(matches!(admit(&mut book, "alpha", opened + 11), Admit::Skip { .. }));
        assert!(matches!(admit(&mut book, "beta", opened + 11), Admit::Call));
    }

    #[test]
    fn yolo_stands_down() {
        assert!(stands_down("yolo", false));
        assert_eq!(prompt_count("yolo"), 0);
        assert!(stands_down("limited", true));
        assert!(!stands_down("review", true));
        let mut book = Book::new();
        fail(&mut book, "alpha", 0);
        fail(&mut book, "alpha", 0);
        fail(&mut book, "alpha", 0);
        match admit(&mut book, "alpha", 1) {
            Admit::Skip { retry_after_ms } => {
                let error = skip_error("alpha", retry_after_ms);
                assert!(!error.to_ascii_lowercase().contains("approv"));
                assert_eq!(prompt_count("yolo"), 0);
            }
            Admit::Call => panic!("an open server must be skipped"),
        }
    }
}
