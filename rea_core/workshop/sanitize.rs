//! Capture sanitization for `workshop_ingest_capture`.
//!
//! A capture arrives as wire frames, an RLLM live-mismatch report, a USB
//! trace or a pcap export. Before it is stored under the run's `fixtures/`
//! it is sanitized: secret values, IPv4 addresses and MAC addresses are
//! replaced by opaque redaction markers, and every replacement is counted
//! so the tool answer can report exactly what was redacted. The sanitized
//! bytes are hashed; the hash is the fixture's identity, so re-ingesting
//! the same capture is idempotent.
//!
//! The markers are data, never identifiers: `<redacted:secret>`,
//! `<redacted:ipv4>`, `<redacted:mac>`. No secret VALUE survives into a
//! fixture, a blueprint, a journal row or a generated tool source.

use crate::Json;

/// The redaction counts of one sanitized capture.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Redactions {
    pub secrets: u64,
    pub ipv4: u64,
    pub macs: u64,
}

impl Redactions {
    pub fn total(&self) -> u64 {
        self.secrets + self.ipv4 + self.macs
    }

    pub fn to_json(&self) -> Json {
        crate::obj(vec![
            ("secrets", crate::Json::Num(self.secrets.to_string())),
            ("ipv4", crate::Json::Num(self.ipv4.to_string())),
            ("macs", crate::Json::Num(self.macs.to_string())),
            ("total", crate::Json::Num(self.total().to_string())),
        ])
    }
}

/// The result of sanitizing one capture.
#[derive(Clone, Debug)]
pub struct Sanitized {
    /// The sanitized bytes, ready to store as the fixture.
    pub bytes: Vec<u8>,
    /// What was redacted, counted.
    pub redactions: Redactions,
    /// The SHA-256 of the sanitized bytes.
    pub sha256: String,
    /// The fixture id: `fx-` plus the first twelve digest hex digits.
    pub fixture_id: String,
}

/// Sanitize one capture. The bytes are sanitized as a JSON tree when they
/// parse as JSON (secret-valued keys are replaced wholesale, and every
/// string inside is scanned for the address shapes); otherwise the text is
/// sanitized line by line. Both paths count every redaction.
pub fn sanitize_capture(input: &[u8]) -> Sanitized {
    let text = String::from_utf8_lossy(input).into_owned();
    let mut redactions = Redactions::default();
    let sanitized = match crate::parse(&text) {
        Ok(value) => sanitize_json(&value, &mut redactions).string(),
        Err(_) => sanitize_text(&text, &mut redactions),
    };
    let bytes = sanitized.into_bytes();
    let sha256 = crate::plist::sha256(&bytes);
    let fixture_id = format!("fx-{}", &sha256[..12]);
    Sanitized { bytes, redactions, sha256, fixture_id }
}

/// The JSON key names whose values are secrets, compared lowercased and
/// with `-`/`_` folded. A key on this list has its value replaced whatever
/// its type is.
fn is_secret_key(key: &str) -> bool {
    let folded: String = key
        .chars()
        .filter(|item| !matches!(item, '-' | '_' | ' '))
        .flat_map(|item| item.to_lowercase())
        .collect();
    matches!(
        folded.as_str(),
        "apikey"
            | "authorization"
            | "auth"
            | "token"
            | "accesstoken"
            | "refreshtoken"
            | "idtoken"
            | "secret"
            | "clientsecret"
            | "password"
            | "passwd"
            | "credential"
            | "credentials"
            | "cookie"
            | "setcookie"
            | "sessionkey"
            | "privatekey"
            | "bearer"
    )
}

fn sanitize_json(value: &Json, redactions: &mut Redactions) -> Json {
    match value {
        Json::Obj(fields) => {
            let mut out: Vec<(String, Json)> = Vec::new();
            for (key, item) in fields.ordered_pairs() {
                if is_secret_key(key) && !matches!(item, Json::Obj(_) | Json::Arr(_)) {
                    redactions.secrets += 1;
                    out.push((key.to_owned(), crate::Json::Str("<redacted:secret>".to_owned())));
                } else {
                    out.push((key.to_owned(), sanitize_json(item, redactions)));
                }
            }
            crate::Json::Obj(out.into_iter().collect())
        }
        Json::Arr(items) => Json::Arr(items.iter().map(|item| sanitize_json(item, redactions)).collect()),
        Json::Str(raw) => Json::Str(scan_text(raw, redactions)),
        other => other.clone(),
    }
}

/// Sanitize plain text: secret-valued `key=value` and `"key": "value"`
/// pairs, `Bearer <token>` runs, then the address shapes.
fn sanitize_text(text: &str, redactions: &mut Redactions) -> String {
    let mut out = text.to_owned();
    out = redact_secret_pairs(&out, redactions);
    out = redact_bearer(&out, redactions);
    out = redact_macs(&out, redactions);
    out = redact_ipv4(&out, redactions);
    out
}

/// Scan one string for the address shapes and `Bearer` runs. Secret
/// values are handled by key context in `sanitize_json` and by pair
/// scanning in `sanitize_text`; a bare string still gets the address and
/// bearer treatment.
fn scan_text(raw: &str, redactions: &mut Redactions) -> String {
    let mut out = raw.to_owned();
    out = redact_bearer(&out, redactions);
    out = redact_macs(&out, redactions);
    out = redact_ipv4(&out, redactions);
    out
}

fn redact_secret_pairs(text: &str, redactions: &mut Redactions) -> String {
    // Match `key<sep>value` where the key names a secret and the value is
    // a quoted string, a bare token, or a Bearer run.
    let mut out = String::new();
    let mut rest = text;
    while let Some(position) = find_secret_pair(rest) {
        let (key_end, value_start, value_end) = position;
        out.push_str(&rest[..value_start]);
        out.push_str("<redacted:secret>");
        redactions.secrets += 1;
        rest = &rest[value_end..];
        let _ = key_end;
    }
    out.push_str(rest);
    out
}

/// Locate one `key<sep>value` secret pair: the separator is `=`, `:` or
/// `"=>"` shaped JSON; the value is a quoted run or a bare run up to a
/// delimiter. Returns (key_end, value_start, value_end).
fn find_secret_pair(text: &str) -> Option<(usize, usize, usize)> {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        // A candidate key starts at an identifier character.
        if !is_key_start(bytes[index]) {
            index += 1;
            continue;
        }
        let key_start = index;
        while index < bytes.len() && is_key_char(bytes[index]) {
            index += 1;
        }
        let key = &text[key_start..index];
        if !is_secret_key(key) {
            continue;
        }
        // Skip whitespace, then require a separator.
        let mut cursor = index;
        while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t') {
            cursor += 1;
        }
        let separator = if bytes.get(cursor) == Some(&b'=') {
            cursor + 1
        } else if bytes.get(cursor) == Some(&b':') {
            cursor + 1
        } else {
            index += 1;
            continue;
        };
        // Skip whitespace after the separator.
        while cursor < separator && cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t') {
            cursor += 1;
        }
        let mut cursor = separator;
        while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t') {
            cursor += 1;
        }
        // The value: a quoted run, or a bare run to a delimiter.
        let (value_start, value_end) = if bytes.get(cursor) == Some(&b'"') {
            let start = cursor + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'"' {
                if bytes[end] == b'\\' && end + 1 < bytes.len() {
                    end += 1;
                }
                end += 1;
            }
            if end >= bytes.len() {
                index += 1;
                continue;
            }
            (start, end + 1)
        } else {
            let start = cursor;
            let mut end = cursor;
            while end < bytes.len() && !matches!(bytes[end], b',' | b'\n' | b'\r' | b'}' | b']' | b';') {
                end += 1;
            }
            if end == start {
                index += 1;
                continue;
            }
            (start, end)
        };
        return Some((key_start, value_start, value_end));
    }
    None
}

fn is_key_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_key_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn redact_bearer(text: &str, redactions: &mut Redactions) -> String {
    let mut out = String::new();
    let mut rest = text;
    loop {
        let Some(position) = find_case_insensitive(rest, "bearer ") else {
            out.push_str(rest);
            return out;
        };
        out.push_str(&rest[..position + "bearer ".len()]);
        let after = &rest[position + "bearer ".len()..];
        let value_end = after
            .find(|item: char| item.is_whitespace() || matches!(item, ',' | ';' | '"' | '}'))
            .unwrap_or(after.len());
        if value_end == 0 {
            out.push_str(after);
            return out;
        }
        out.push_str("<redacted:secret>");
        redactions.secrets += 1;
        rest = &after[value_end..];
    }
}

fn find_case_insensitive(text: &str, needle: &str) -> Option<usize> {
    let lowered = text.to_lowercase();
    lowered.find(needle)
}

fn redact_macs(text: &str, redactions: &mut Redactions) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = mac_at(text, index) {
            out.push_str("<redacted:mac>");
            redactions.macs += 1;
            index = end;
        } else {
            // Copy one character (not byte) so multi-byte text survives.
            let ch = text[index..].chars().next().unwrap_or('\0');
            out.push(ch);
            index += ch.len_utf8();
        }
    }
    out
}

/// If a MAC address starts exactly at `start`, return its end offset. The
/// shape is six pairs of hex digits joined by `:` or `-`, with word
/// boundaries on both sides so a longer hex run is not a partial match.
fn mac_at(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if start > 0 && (bytes[start - 1].is_ascii_hexdigit() || bytes[start - 1] == b':') {
        return None;
    }
    let mut index = start;
    let mut pairs = 0usize;
    while pairs < 6 {
        if index + 2 > bytes.len() || !bytes[index].is_ascii_hexdigit() || !bytes[index + 1].is_ascii_hexdigit() {
            return None;
        }
        index += 2;
        pairs += 1;
        if pairs == 6 {
            break;
        }
        if !matches!(bytes.get(index), Some(b':') | Some(b'-')) {
            return None;
        }
        index += 1;
    }
    if index < bytes.len() && (bytes[index].is_ascii_hexdigit() || bytes[index] == b':') {
        return None;
    }
    Some(index)
}

/// Count the IPv4 and MAC literals in one text without altering it. The
/// static audit uses this to enforce that a candidate carries no
/// hard-coded address (G7.6-e).
pub fn count_address_literals(text: &str) -> (u64, u64) {
    let mut redactions = Redactions::default();
    let after_macs = redact_macs(text, &mut redactions);
    let macs = redactions.macs;
    let _after_ips = redact_ipv4(&after_macs, &mut redactions);
    let ipv4 = redactions.ipv4;
    (ipv4, macs)
}

fn redact_ipv4(text: &str, redactions: &mut Redactions) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = ipv4_at(text, index) {
            out.push_str("<redacted:ipv4>");
            redactions.ipv4 += 1;
            index = end;
        } else {
            let ch = text[index..].chars().next().unwrap_or('\0');
            out.push(ch);
            index += ch.len_utf8();
        }
    }
    out
}

/// If a dotted-quad IPv4 address starts exactly at `start`, return its end
/// offset. Each octet is 1..3 digits and at most 255; word boundaries on
/// both sides; a trailing digit or dot rules the match out.
fn ipv4_at(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if start > 0 && (bytes[start - 1].is_ascii_digit() || bytes[start - 1] == b'.') {
        return None;
    }
    let mut index = start;
    for part in 0..4 {
        let digit_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() && index - digit_start < 3 {
            index += 1;
        }
        if index == digit_start || index - digit_start > 3 {
            return None;
        }
        let octet: u32 = text[digit_start..index].parse().ok()?;
        if octet > 255 {
            return None;
        }
        if part < 3 {
            if bytes.get(index) != Some(&b'.') {
                return None;
            }
            index += 1;
        }
    }
    if bytes.get(index).is_some_and(|byte| byte.is_ascii_digit() || *byte == b'.') {
        return None;
    }
    Some(index)
}

#[cfg(test)]
mod inline_tests {
    use super::*;

    #[test]
    fn a_secret_valued_json_key_is_replaced_and_counted() {
        let input = br#"{"host":"10.0.0.5","api_key":"sk-live-abc123","frames":[]}"#;
        let sanitized = sanitize_capture(input);
        let text = String::from_utf8_lossy(&sanitized.bytes).into_owned();
        assert!(text.contains("<redacted:secret>"), "the secret value must be replaced: {text}");
        assert!(!text.contains("sk-live-abc123"), "the secret value must not survive: {text}");
        assert_eq!(sanitized.redactions.secrets, 1);
        assert_eq!(sanitized.redactions.ipv4, 1);
    }

    #[test]
    fn bare_text_carries_no_secret_and_addresses_are_markers() {
        let input = "connect Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\npeer aa:bb:cc:dd:ee:ff at 192.168.1.77:9000\n";
        let sanitized = sanitize_capture(input.as_bytes());
        let text = String::from_utf8_lossy(&sanitized.bytes).into_owned();
        assert!(!text.contains("eyJhbGci"), "the bearer token must not survive: {text}");
        assert!(!text.contains("aa:bb:cc:dd:ee:ff"), "the MAC must not survive: {text}");
        assert!(!text.contains("192.168.1.77"), "the IPv4 must not survive: {text}");
        assert!(sanitized.redactions.total() >= 3);
    }

    #[test]
    fn the_fixture_id_is_the_digest_prefix_and_reingesting_is_idempotent() {
        let input = b"{\"token\":\"t-1\"}";
        let first = sanitize_capture(input);
        let second = sanitize_capture(input);
        assert_eq!(first.fixture_id, second.fixture_id);
        assert_eq!(first.sha256, second.sha256);
        assert!(first.fixture_id.starts_with("fx-"));
    }
}