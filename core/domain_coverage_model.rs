//! Problem-area coverage over assets the owner already placed in scope.
//!
//! The model performs no I/O. A recorded fact or finding marks an area tested
//! when its text names that area, including a sentence that says the check
//! found nothing. Missing areas stay missing. Nothing here discovers a host.

pub const MAX_ASSETS: usize = 256;
pub const MAX_NOTES: usize = 512;
pub const MAX_NOTE: usize = 2000;

const DOMAINS: &[(&str, &[&str])] = &[
    ("auth", &["session", "jwt", "oauth", "sso", "cookie", "login", "password", "credential", "mfa", "brute"]),
    ("authz", &["idor", "bola", "bfla", "authz", "privilege", "tenant", "rbac"]),
    ("injection", &["sqli", "sql injection", "nosql", "command injection", "rce", "ssti", "ldap", "xpath", "crlf", "ognl", "spel"]),
    ("xss", &["xss", "cross-site script"]),
    ("ssrf", &["ssrf", "169.254.169.254"]),
    ("file", &["upload", "path traversal", "lfi", "rfi", "xxe", "deserialization"]),
    ("logic", &["race condition", "mass assignment", "replay"]),
    ("exposure", &["disclosure", "backup", ".git", ".env", "api catalog", "cors", "open redirect", "stack trace"]),
    ("service", &["banner", "cve", "port scan", "ssh", "cache service", "smb", "rdp"]),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetRef {
    pub label: String,
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub asset: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetCoverage {
    pub asset: String,
    pub kind: String,
    pub tested: Vec<String>,
    pub missing: Vec<String>,
    pub touched: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainRollup {
    pub key: String,
    pub applicable: usize,
    pub tested: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub touched: Vec<String>,
    pub untouched: Vec<String>,
    pub assets: Vec<AssetCoverage>,
    pub domains: Vec<DomainRollup>,
    pub notes_used: usize,
    pub truncated: bool,
}

pub fn read_only_action(action: &str) -> bool {
    action == "report"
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

pub fn domain_keys() -> Vec<&'static str> {
    DOMAINS.iter().map(|(key, _)| *key).collect()
}

pub fn report(assets: &[AssetRef], notes: &[Note]) -> Report {
    let truncated = assets.len() > MAX_ASSETS || notes.len() > MAX_NOTES || notes.iter().any(|note| note.text.len() > MAX_NOTE);
    let assets = &assets[..assets.len().min(MAX_ASSETS)];
    let notes = &notes[..notes.len().min(MAX_NOTES)];
    let mut rows = Vec::new();
    let mut touched = Vec::new();
    let mut untouched = Vec::new();
    for asset in assets {
        let applicable = applicable_domains(&asset.kind);
        let mut blob = String::new();
        for note in notes {
            if applies(asset, note) {
                blob.push_str(&clip(&note.text));
                blob.push('\n');
            }
        }
        let tested: Vec<String> = applicable.iter().filter(|key| names_domain(&blob, key)).map(|key| (*key).to_string()).collect();
        let missing: Vec<String> = applicable.iter().filter(|key| !tested.iter().any(|have| have == *key)).map(|key| (*key).to_string()).collect();
        let is_touched = !tested.is_empty();
        if is_touched {
            touched.push(asset.label.clone());
        } else {
            untouched.push(asset.label.clone());
        }
        rows.push(AssetCoverage {
            asset: asset.label.clone(),
            kind: asset.kind.clone(),
            tested,
            missing,
            touched: is_touched,
        });
    }
    let domains = DOMAINS
        .iter()
        .map(|(key, _)| {
            let applicable = rows.iter().filter(|row| row.tested.iter().any(|item| item == key) || row.missing.iter().any(|item| item == key)).count();
            let tested = rows.iter().filter(|row| row.tested.iter().any(|item| item == key)).count();
            DomainRollup { key: (*key).to_string(), applicable, tested }
        })
        .collect();
    Report { touched, untouched, assets: rows, domains, notes_used: notes.len(), truncated }
}

fn applicable_domains(kind: &str) -> Vec<&'static str> {
    let keys: &[&str] = match kind {
        "endpoint" => &["authz", "injection", "xss", "ssrf", "file", "logic"],
        "app" => &["auth", "authz", "logic", "exposure"],
        "http" | "https" | "web" | "url" => &["auth", "authz", "injection", "xss", "ssrf", "file", "logic", "exposure"],
        _ => &["service", "exposure"],
    };
    keys.to_vec()
}

fn applies(asset: &AssetRef, note: &Note) -> bool {
    if !note.asset.trim().is_empty() {
        return same(&note.asset, &asset.label);
    }
    label_in_text(&asset.label, &note.text)
}

fn names_domain(text: &str, key: &str) -> bool {
    let Some((_, aliases)) = DOMAINS.iter().find(|(name, _)| *name == key) else { return false };
    let lower = text.to_ascii_lowercase();
    aliases.iter().any(|alias| contains_term(&lower, &alias.to_ascii_lowercase()))
}

fn contains_term(text: &str, alias: &str) -> bool {
    let mut offset = 0;
    let bytes = text.as_bytes();
    let needle = alias.as_bytes();
    if needle.is_empty() {
        return false;
    }
    while let Some(found) = text[offset..].find(alias) {
        let start = offset + found;
        let end = start + needle.len();
        let start_ok = !name_byte(needle[0]) || start == 0 || !name_byte(bytes[start - 1]);
        let end_ok = !name_byte(needle[needle.len() - 1]) || end >= bytes.len() || !name_byte(bytes[end]);
        if start_ok && end_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn label_in_text(label: &str, text: &str) -> bool {
    let label = label.trim();
    if label.is_empty() {
        return false;
    }
    contains_term(&text.to_ascii_lowercase(), &label.to_ascii_lowercase())
}

fn same(left: &str, right: &str) -> bool {
    left.trim().eq_ignore_ascii_case(right.trim())
}

fn clip(text: &str) -> String {
    let mut end = text.len().min(MAX_NOTE);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_report_lists_touched_vs_untouched_in_scope_assets() {
        let assets = vec![
            AssetRef { label: "app.example".into(), kind: "http".into() },
            AssetRef { label: "db.internal".into(), kind: "host".into() },
            AssetRef { label: "idle.example".into(), kind: "http".into() },
        ];
        let notes = vec![
            Note { asset: "app.example".into(), text: "xss negative result, no script reflection".into() },
            Note { asset: String::new(), text: "db.internal banner shows no cve".into() },
            Note { asset: "idle.example".into(), text: "queued, not run".into() },
        ];
        let report = report(&assets, &notes);
        assert_eq!(report.domains.len(), 9);
        assert!(report.touched.iter().any(|item| item == "app.example"));
        assert!(report.touched.iter().any(|item| item == "db.internal"));
        assert_eq!(report.untouched, vec!["idle.example".to_string()]);
        let app = report.assets.iter().find(|row| row.asset == "app.example").unwrap();
        assert!(app.tested.iter().any(|item| item == "xss"));
        assert!(app.missing.iter().any(|item| item == "auth"));
        assert!(!app.tested.iter().any(|item| item == "service"));
        let db = report.assets.iter().find(|row| row.asset == "db.internal").unwrap();
        assert!(db.tested.iter().any(|item| item == "service"));
        assert!(db.missing.iter().any(|item| item == "exposure"));
        assert!(!names_domain("the source tree", "injection"));
        assert!(names_domain("confirmed rce", "injection"));
    }

    #[test]
    fn yolo_stands_down_with_zero_prompts() {
        assert!(stands_down("yolo", "report"));
        assert!(!prompts("yolo", "report"));
        assert!(stands_down("limited", "report"));
        assert!(!stands_down("review", "report"));
    }
}
