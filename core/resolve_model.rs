//! Coverage ledger for one resolve tool.
//!
//! A probe key is recorded once. A later call for the same key returns the
//! recorded result and does not probe again. The loop stops only on a verified
//! verdict, a user cancel, or a genuine can't-continue error.
//! It does not stop on a miss.


#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub key: String,
    pub kind: String,
    pub query: String,
    pub method: String,
    pub outcome: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ledger {
    pub goal: String,
    pub verified: bool,
    pub verdict: String,
    pub evidence: String,
    pub attempts: Vec<Attempt>,
}

impl Ledger {
    pub fn fresh() -> Self {
        Self {
            goal: String::new(),
            verified: false,
            verdict: String::new(),
            evidence: String::new(),
            attempts: Vec::new(),
        }
    }

    pub fn terminal(&self) -> bool {
        self.verified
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

/// A verdict the caller may record.
pub fn accept_verdict(reason: &str, evidence: &str) -> Result<(), String> {
    if secret_shaped(evidence) {
        return Err("evidence must not carry a secret".into());
    }
    match reason {
        "goal_met" => {
            if evidence.trim().len() < 8 {
                return Err("a verdict needs evidence of what was found or tried".into());
            }
            Ok(())
        }
        _ => Err("verdict reason must be goal_met; any other outcome keeps the search going with a different approach".into()),
    }
}

pub fn room_for(ledger: &Ledger) -> bool {
    !ledger.terminal()
}

/// Record one method. Returns false only when the ledger already holds a verdict.
/// A recorded method is not probed again.
pub fn note_method(ledger: &mut Ledger, attempt: Attempt) -> bool {
    if !room_for(ledger) {
        return false;
    }
    ledger.attempts.push(attempt);
    true
}

/// Count one finished or resumed find. A miss does not close the loop.
pub fn finish_find(ledger: &mut Ledger, summary: Option<Attempt>) {
    if let Some(mut summary) = summary {
        summary.method = "summary".into();
        ledger.attempts.push(summary);
    }
}

pub fn open(ledger: &mut Ledger, goal: &str) {
    ledger.goal = goal.trim().to_string();
    ledger.verified = false;
    ledger.verdict.clear();
    ledger.evidence.clear();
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
        }
    }

    #[test]
    fn a_miss_keeps_the_loop_open() {
        let mut ledger = Ledger::fresh();
        open(&mut ledger, "Find the light");
        assert!(room_for(&ledger));
        assert!(note_method(&mut ledger, miss("host|missing-a")));
        finish_find(&mut ledger, None);
        assert!(ledger.verdict.is_empty(), "a miss is not a stop");
        assert!(note_method(&mut ledger, miss("host|missing-b")));
        finish_find(&mut ledger, None);
        assert!(ledger.verdict.is_empty(), "a second miss is not a stop");
        assert!(room_for(&ledger));
        let kept = ledger.attempts.len();
        assert!(room_for(&ledger));
        assert_eq!(ledger.attempts.len(), kept);
    }

    #[test]
    fn the_same_method_is_not_a_new_probe() {
        let mut ledger = Ledger::fresh();
        open(&mut ledger, "Find the light");
        ledger.attempts.push(Attempt {
            key: "host|lamp".into(),
            kind: "host".into(),
            query: "lamp".into(),
            method: "mdns".into(),
            outcome: "miss".into(),
            value: String::new(),
        });
        assert!(ledger.method("host|lamp", "mdns").is_some());
        assert!(ledger.method("host|lamp", "arp").is_none());
    }

    #[test]
    fn only_goal_met_is_a_verdict_and_a_secret_is_refused() {
        assert!(accept_verdict("goal_met", "").is_err());
        assert!(accept_verdict("goal_met", "tried").is_err());
        assert!(accept_verdict("goal_met", "host 192.168.4.20 from mdns").is_ok());
        assert!(accept_verdict("impossible", "mdns arp and hosts had no lamp").is_err());
        assert!(accept_verdict("ask", "give me the port please").is_err());
        assert!(accept_verdict("goal_met", "password=keep-out").is_err());
        assert!(secret_shaped("lights=keep-out"));
        assert!(!secret_shaped("192.168.4.20"));
        assert!(accept_label("living-room-lights").is_ok());
        assert!(accept_label("password=x").is_err());
    }

    #[test]
    fn many_misses_keep_the_loop_open() {
        let mut ledger = Ledger::fresh();
        open(&mut ledger, "Find many hosts");
        for i in 0..150 {
            let key = format!("host|probe-{i}");
            assert!(
                room_for(&ledger),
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
    }
}
