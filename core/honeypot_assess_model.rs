//! Local deception score from traits the caller already recorded.
//!
//! The model performs no I/O and opens no socket. A high score is an advisory
//! number. It does not block a later call and it does not ask for approval.

pub const MAX_ITEMS: usize = 32;
pub const MAX_TEXT: usize = 512;

/// Generic deception phrases. A recorded banner or service line hits when it
/// describes a decoy, a fixture, a trap, or a stock default credential.
/// "honeypot" and "honey pot" stay in the list.
const DECOY_MARKS: &[&str] = &[
    "default credential",
    "default password",
    "stock fixture",
    "honey pot",
    "honeypot",
    "decoy",
    "fixture",
    "trap",
];

const WATCH_PORTS: &[u16] = &[21, 22, 23, 25, 110, 143, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017];

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Traits {
    pub technologies: Vec<String>,
    pub service: String,
    pub banner: String,
    pub paths: Vec<String>,
    pub url: String,
    pub hidden_fields: Vec<String>,
    pub open_ports: Vec<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signal {
    pub id: &'static str,
    pub weight: u32,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub likelihood: u32,
    pub level: &'static str,
    pub signals: Vec<Signal>,
    pub advisory: String,
    pub blocks: bool,
    pub prompts: bool,
    pub used_network: bool,
}

pub fn read_only_action(action: &str) -> bool {
    action == "assess"
}

pub fn stands_down(permission_mode: &str, action: &str) -> bool {
    match permission_mode {
        "yolo" => true,
        "limited" => read_only_action(action),
        _ => false,
    }
}

pub fn prompts(permission_mode: &str, action: &str) -> bool {
    !stands_down(permission_mode, action)
}

pub fn assess(traits: &Traits) -> Assessment {
    let mut signals = Vec::new();
    if let Some(token) = decoy_mark(traits) {
        signals.push(Signal {
            id: "deception_trait",
            weight: 80,
            detail: format!("recorded text matches a deception trait: {token}"),
        });
    }
    for path in paths_of(traits) {
        if let Some(signal) = path_signal(&path) {
            if !signals.iter().any(|have| have.id == signal.id) {
                signals.push(signal);
            }
        }
    }
    if let Some(name) = hidden_name(traits) {
        signals.push(Signal {
            id: "hidden_state",
            weight: 20,
            detail: format!("hidden field name asks for opaque state: {name}"),
        });
    }
    if let Some(detail) = banner_mismatch(traits) {
        signals.push(Signal { id: "banner_mismatch", weight: 35, detail });
    }
    if wide_ports(traits) {
        signals.push(Signal {
            id: "wide_recorded_ports",
            weight: 25,
            detail: "the recorded port set covers many unrelated services".into(),
        });
    }
    let likelihood = signals.iter().map(|signal| signal.weight).sum::<u32>().min(100);
    let level = if likelihood == 0 {
        "info"
    } else if likelihood < 40 {
        "low"
    } else if likelihood < 70 {
        "medium"
    } else {
        "high"
    };
    let advisory = if signals.is_empty() {
        "no deception traits in the recorded fields; score only, this does not block or prompt".into()
    } else {
        "score only, this does not block or prompt".into()
    };
    Assessment { likelihood, level, signals, advisory, blocks: false, prompts: false, used_network: false }
}

fn decoy_mark(traits: &Traits) -> Option<String> {
    let mut haystacks = traits.technologies.clone();
    haystacks.push(traits.service.clone());
    haystacks.push(traits.banner.clone());
    for text in haystacks {
        let lower = text.to_ascii_lowercase();
        for mark in DECOY_MARKS {
            if mark_hit(&lower, mark) {
                return Some((*mark).to_string());
            }
        }
    }
    None
}

fn mark_hit(text: &str, mark: &str) -> bool {
    if mark.contains(' ') {
        return text.contains(mark);
    }
    let bytes = text.as_bytes();
    let needle = mark.as_bytes();
    let mut offset = 0;
    while let Some(found) = text[offset..].find(mark) {
        let start = offset + found;
        let end = start + needle.len();
        let start_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let end_ok = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if start_ok && end_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn paths_of(traits: &Traits) -> Vec<String> {
    let mut paths = traits.paths.iter().take(MAX_ITEMS).cloned().collect::<Vec<_>>();
    if !traits.url.trim().is_empty() {
        paths.push(traits.url.clone());
    }
    paths
}

fn path_signal(path: &str) -> Option<Signal> {
    let lower = path.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let clipped = clip(path);
    if contains_any(&lower, &["/.git/", "/.git", ".git/config", ".git/head", "/.svn/", "/.hg/"]) {
        return Some(Signal { id: "source_lure", weight: 45, detail: format!("source-control path: {clipped}") });
    }
    if credential_path(&lower) {
        return Some(Signal { id: "credential_lure", weight: 55, detail: format!("credential-shaped path: {clipped}") });
    }
    if backup_path(&lower) {
        return Some(Signal { id: "backup_lure", weight: 40, detail: format!("backup-shaped path: {clipped}") });
    }
    if contains_any(&lower, &["/private/sdk", "/private/package", "/internal/package", "/internal/lib", "/vendor/lib"]) {
        return Some(Signal { id: "package_lure", weight: 25, detail: format!("private package path: {clipped}") });
    }
    None
}

fn credential_path(path: &str) -> bool {
    let name = file_name(path);
    matches!(name, ".env" | "id_rsa" | "id_ed25519" | "credentials.json" | "secrets.yml" | "secrets.yaml" | "secrets.json")
}

fn backup_path(path: &str) -> bool {
    let name = file_name(path);
    let stem_ok = ["backup", "backups", "site", "www", "web", "source", "src", "database", "db"]
        .iter()
        .any(|stem| name.starts_with(stem));
    let ext_ok = [".zip", ".tar", ".tgz", ".gz", ".bak", ".sql", ".dump"].iter().any(|ext| name.ends_with(ext));
    stem_ok && ext_ok
}

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '?', '#']).next().unwrap_or(path)
}

fn hidden_name(traits: &Traits) -> Option<String> {
    for name in traits.hidden_fields.iter().take(MAX_ITEMS) {
        let lower = name.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "state" | "form_state" | "session" | "session_state" | "encoded_state" | "viewstate" | "__viewstate" | "payload" | "__data"
        ) {
            return Some(lower);
        }
    }
    None
}

fn banner_mismatch(traits: &Traits) -> Option<String> {
    let service = protocol_word(&traits.service);
    let banner = protocol_word(&traits.banner);
    match (service, banner) {
        (Some(service), Some(banner)) if service != banner => {
            Some(format!("recorded service {service} does not match banner protocol {banner}"))
        }
        _ => None,
    }
}

fn protocol_word(text: &str) -> Option<&'static str> {
    let lower = text.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower == "ssh" || lower.contains("ssh-") {
        return Some("ssh");
    }
    if lower == "http" || lower == "https" || lower.starts_with("http/") || lower.contains("http/1") {
        return Some("http");
    }
    if lower == "ftp" || (lower.starts_with("220") && lower.contains("ftp")) {
        return Some("ftp");
    }
    if lower == "smtp" || (lower.starts_with("220") && lower.contains("smtp")) {
        return Some("smtp");
    }
    None
}

fn wide_ports(traits: &Traits) -> bool {
    let mut seen = Vec::new();
    for port in &traits.open_ports {
        if WATCH_PORTS.contains(port) && !seen.contains(port) {
            seen.push(*port);
        }
    }
    seen.len() >= 6
}

fn contains_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| text.contains(needle))
}

fn clip(value: &str) -> String {
    let value = value.trim();
    if value.len() <= 160 {
        value.to_string()
    } else {
        let mut end = 160;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &value[..end])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honeypot_assess_scores_a_recorded_target_from_local_traits_with_no_network_call() {
        let scored = assess(&Traits {
            technologies: vec!["fixture-decoy".into()],
            service: "ssh".into(),
            banner: "SSH-2.0-fixture-decoy".into(),
            paths: vec!["/.env".into()],
            ..Traits::default()
        });
        assert!(scored.likelihood >= 80);
        assert_eq!(scored.level, "high");
        assert!(scored.signals.iter().any(|signal| signal.id == "deception_trait" && signal.detail.contains("decoy")));
        assert!(scored.signals.iter().any(|signal| signal.id == "credential_lure"));
        assert!(!scored.blocks);
        assert!(!scored.prompts);
        assert!(!scored.used_network);
        assert!(scored.advisory.contains("does not block"));
        let quiet = assess(&Traits { service: "ssh".into(), banner: "SSH-2.0-stock-service".into(), ..Traits::default() });
        assert_eq!(quiet.likelihood, 0);
        assert!(!quiet.blocks);
        assert!(!quiet.used_network);
        let hidden = assess(&Traits { hidden_fields: vec!["__viewstate".into()], ..Traits::default() });
        assert!(hidden.likelihood < 40);
        assert!(!hidden.blocks);
        assert!(!hidden.prompts);
        let mismatch = assess(&Traits { service: "ssh".into(), banner: "HTTP/1.1 200 OK".into(), ..Traits::default() });
        assert!(mismatch.signals.iter().any(|signal| signal.id == "banner_mismatch"));
        assert!(!mismatch.used_network);
    }

    #[test]
    fn yolo_stands_down_with_zero_prompts() {
        assert!(stands_down("yolo", "assess"));
        assert!(!prompts("yolo", "assess"));
        assert!(stands_down("limited", "assess"));
        assert!(!stands_down("review", "assess"));
    }
}
