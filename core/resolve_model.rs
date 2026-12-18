//! Coverage ledger for one resolve tool.
//!
//! A probe key is recorded once. A later call for the same key returns the
//! recorded result and does not probe again. The loop stops on a verdict or,
//! when the caller set an explicit hard ceiling, when that step or token
//! budget is spent. Default steps/tokens are observability telemetry only and
//! never silently terminate the loop. It does not stop on a miss.

pub const DEFAULT_STEPS: u32 = 8;
pub const DEFAULT_TOKENS: u32 = 4096;
pub const MAX_STEPS: u32 = 64;
pub const MAX_TOKENS: u32 = 100_000;
/// Soft bound for callers that iterate with `.take(MAX_ATTEMPTS)`.
/// Set to `usize::MAX` so unbounded mode (`budget_hard == false`) never stops
/// on a fixed internal attempt cap — only on verdict, caller hard budget,
/// stall detection, or cancellation.
pub const MAX_ATTEMPTS: usize = usize::MAX;
pub const METHOD_COST: u32 = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub key: String,
    pub kind: String,
    pub query: String,
    pub method: String,
    pub outcome: String,
    pub value: String,
    pub tokens: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ledger {
    pub goal: String,
    pub verified: bool,
    pub verdict: String,
    pub evidence: String,
    pub steps_budget: u32,
    pub tokens_budget: u32,
    pub steps_used: u32,
    pub tokens_used: u32,
    /// True only when the caller explicitly passed steps and/or tokens as a hard ceiling.
    pub budget_hard: bool,
    pub attempts: Vec<Attempt>,
}

impl Ledger {
    pub fn fresh() -> Self {
        Self {
            goal: String::new(),
            verified: false,
            verdict: String::new(),
            evidence: String::new(),
            steps_budget: DEFAULT_STEPS,
            tokens_budget: DEFAULT_TOKENS,
            steps_used: 0,
            tokens_used: 0,
            budget_hard: false,
            attempts: Vec::new(),
        }
    }

    pub fn terminal(&self) -> bool {
        !self.verdict.is_empty()
    }

    pub fn method(&self, key: &str, method: &str) -> Option<&Attempt> {
        self.attempts.iter().find(|row| row.key == key && row.method == method)
    }

    pub fn summary(&self, key: &str) -> Option<&Attempt> {
        self.attempts.iter().find(|row| row.key == key && row.method == "summary")
    }
}

pub fn probe_key(kind: &str, query: &str) -> String {
    format!("{kind}|{}", query.trim().to_ascii_lowercase())
}

pub fn accept_kind(kind: &str) -> Result<(), String> {
    match kind {
        "host" | "port" | "path" | "endpoint" | "credential_ref" => Ok(()),
        _ => Err("kind must be host, port, path, endpoint, or credential_ref".into()),
    }
}

pub fn methods(kind: &str) -> &'static [&'static str] {
    match kind {
        "host" => &["mdns", "arp", "hosts"],
        "port" => &["mdns", "services", "scan"],
        "path" => &["known_paths"],
        "endpoint" => &["mdns", "arp", "hosts", "services", "scan"],
        "credential_ref" => &["sealed_slot", "ref_file"],
        _ => &[],
    }
}

pub fn secret_shaped(text: &str) -> bool {
    if text.contains('=') {
        return true;
    }
    text.split_whitespace().any(|word| {
        let word = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_').to_ascii_lowercase();
        matches!(word.as_str(), "password" | "secret" | "token" | "api_key" | "apikey" | "credential")
            || word.starts_with("password")
            || word.starts_with("secret")
            || word.starts_with("api_key")
    })
}

pub fn accept_label(label: &str) -> Result<(), String> {
    if label.trim().is_empty() || label.len() > 128 {
        return Err("name must be 1 to 128 characters".into());
    }
    if label.chars().any(|c| c.is_control() || c == '=' || c == '\\') {
        return Err("name must not contain a secret or a control character".into());
    }
    if secret_shaped(label) {
        return Err("name must not carry a secret".into());
    }
    Ok(())
}

pub fn accept_budget(steps: u32, tokens: u32) -> Result<(), String> {
    if !(1..=MAX_STEPS).contains(&steps) {
        return Err(format!("steps must be 1 to {MAX_STEPS}"));
    }
    if !(1..=MAX_TOKENS).contains(&tokens) {
        return Err(format!("tokens must be 1 to {MAX_TOKENS}"));
    }
    Ok(())
}

/// A verdict the caller may record. `budget_exhausted` is set by the loop.
pub fn accept_verdict(reason: &str, evidence: &str) -> Result<(), String> {
    if secret_shaped(evidence) {
        return Err("evidence must not carry a secret".into());
    }
    match reason {
        "goal_met" | "impossible" => {
            if evidence.trim().len() < 8 {
                return Err("a verdict needs evidence of what was found or tried".into());
            }
            Ok(())
        }
        _ => Err("verdict reason must be goal_met or impossible".into()),
    }
}

pub fn cost(value: &str) -> u32 {
    METHOD_COST.saturating_add(value.chars().count() as u32)
}

pub fn room_for(ledger: &Ledger, pending: u32) -> bool {
    if ledger.terminal() {
        return false;
    }
    if !ledger.budget_hard {
        return true;
    }
    ledger.steps_used < ledger.steps_budget
        && ledger.tokens_used.saturating_add(pending) <= ledger.tokens_budget
}

fn exhaust(ledger: &mut Ledger) {
    if !ledger.verdict.is_empty() {
        return;
    }
    ledger.verdict = "budget_exhausted".into();
    ledger.evidence = format!(
        "steps {} of {}; tokens {} of {}",
        ledger.steps_used, ledger.steps_budget, ledger.tokens_used, ledger.tokens_budget
    );
}

/// Record one method. Returns false when the token budget cannot take another method.
/// A recorded method is not probed again.
pub fn note_method(ledger: &mut Ledger, attempt: Attempt) -> bool {
    let spent = cost(&attempt.value);
    if !room_for(ledger, spent) {
        if ledger.budget_hard {
            exhaust(ledger);
        }
        return false;
    }
    let mut row = attempt;
    row.tokens = spent;
    ledger.tokens_used = ledger.tokens_used.saturating_add(spent);
    ledger.attempts.push(row);
    if ledger.budget_hard && ledger.tokens_used >= ledger.tokens_budget {
        exhaust(ledger);
        return false;
    }
    true
}

/// Count one finished or resumed find. A miss does not close the loop. A spent
/// hard step ceiling does.
pub fn finish_find(ledger: &mut Ledger, summary: Option<Attempt>) {
    if let Some(mut summary) = summary {
        summary.method = "summary".into();
        summary.tokens = 0;
        ledger.attempts.push(summary);
    }
    ledger.steps_used = ledger.steps_used.saturating_add(1);
    if ledger.budget_hard && ledger.steps_used >= ledger.steps_budget {
        exhaust(ledger);
    }
}

pub fn open(ledger: &mut Ledger, goal: &str, steps: u32, tokens: u32, budget_hard: bool) {
    ledger.goal = goal.trim().to_string();
    ledger.verified = false;
    ledger.verdict.clear();
    ledger.evidence.clear();
    ledger.steps_budget = steps;
    ledger.tokens_budget = tokens;
    ledger.steps_used = 0;
    ledger.tokens_used = 0;
    ledger.budget_hard = budget_hard;
}

pub fn decide(ledger: &mut Ledger, reason: &str, evidence: &str) {
    ledger.verdict = reason.to_string();
    ledger.evidence = evidence.trim().to_string();
    ledger.verified = reason == "goal_met";
}

#[cfg(test)]
mod tests {
    use super::*;

    fn miss(key: &str) -> Attempt {
        Attempt {
            key: key.into(),
            kind: "host".into(),
            query: "missing".into(),
            method: "summary".into(),
            outcome: "miss".into(),
            value: String::new(),
            tokens: 0,
        }
    }

    #[test]
    fn a_miss_continues_and_the_budget_is_the_stop() {
        let mut ledger = Ledger::fresh();
        open(&mut ledger, "Find the light", 2, 1000, true);
        assert!(room_for(&ledger, METHOD_COST));
        assert!(note_method(&mut ledger, miss("host|missing-a")));
        finish_find(&mut ledger, None);
        assert!(ledger.verdict.is_empty(), "a miss is not a stop");
        assert_eq!(ledger.steps_used, 1);
        assert!(note_method(&mut ledger, miss("host|missing-b")));
        finish_find(&mut ledger, None);
        assert_eq!(ledger.verdict, "budget_exhausted");
        assert!(!room_for(&ledger, METHOD_COST));
        let kept = ledger.attempts.len();
        assert!(!room_for(&ledger, METHOD_COST));
        assert_eq!(ledger.attempts.len(), kept);
    }

    #[test]
    fn the_same_method_is_not_a_new_probe() {
        let mut ledger = Ledger::fresh();
        open(&mut ledger, "Find the light", 8, 1000, true);
        ledger.attempts.push(Attempt {
            key: "host|lamp".into(),
            kind: "host".into(),
            query: "lamp".into(),
            method: "mdns".into(),
            outcome: "miss".into(),
            value: String::new(),
            tokens: METHOD_COST,
        });
        assert!(ledger.method("host|lamp", "mdns").is_some());
        assert!(ledger.method("host|lamp", "arp").is_none());
    }

    #[test]
    fn impossible_and_a_punt_need_evidence_and_a_secret_is_refused() {
        assert!(accept_verdict("impossible", "").is_err());
        assert!(accept_verdict("impossible", "tried").is_err());
        assert!(accept_verdict("goal_met", "host 192.168.4.20 from mdns").is_ok());
        assert!(accept_verdict("impossible", "mdns arp and hosts had no lamp").is_ok());
        assert!(accept_verdict("ask", "give me the port please").is_err());
        assert!(accept_verdict("impossible", "password=keep-out").is_err());
        assert!(secret_shaped("lights=keep-out"));
        assert!(!secret_shaped("192.168.4.20"));
        assert!(accept_label("living-room-lights").is_ok());
        assert!(accept_label("password=x").is_err());
    }

    #[test]
    fn unbounded_mode_allows_more_than_128_attempts() {
        let mut ledger = Ledger::fresh();
        open(&mut ledger, "Find many hosts", DEFAULT_STEPS, DEFAULT_TOKENS, false);
        for i in 0..150 {
            let key = format!("host|probe-{i}");
            assert!(
                room_for(&ledger, METHOD_COST),
                "unbounded mode must still have room at attempt {i}"
            );
            assert!(
                note_method(&mut ledger, miss(&key)),
                "unbounded mode must accept attempt {i}"
            );
            finish_find(&mut ledger, None);
            assert!(
                ledger.verdict.is_empty(),
                "unbounded mode must not exhaust at attempt {i}: {}",
                ledger.verdict
            );
        }
        assert_eq!(ledger.attempts.len(), 150);
        assert!(ledger.attempts.len() > 128);
        assert_eq!(MAX_ATTEMPTS, usize::MAX);
    }
}
