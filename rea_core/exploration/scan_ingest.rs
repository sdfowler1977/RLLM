//! The GAP-4 A4 findings-lifecycle evidence ingestion (GAPS §2 item 7,
//! §7.3), over the ONE existing exploration journal store (§7.4 — no
//! second store). `ingest_scan_report` parses a third-party scanner report
//! file into asset rows (reusing scope_add_asset's row shape) plus
//! candidate finding rows (observation nodes whose note carries the
//! ingested payload — ADJUDICATION Ruling 2: findings bind to nodes;
//! there is no separate findings entity), each carrying per-row
//! provenance: the source file's SHA-256, the parser name and the
//! arrival time. Re-ingesting the same report adds no duplicate rows:
//! finding rows are content-addressed (the node id is a hash of the
//! record's own content), asset rows are keyed by host, and the journal's
//! upsert-by-key fold converges structurally; on top of that, an asset
//! that already carries this report's digest and an observation whose
//! evidence already carries this report's ingest tag are skipped, so a
//! re-ingest adds no journal growth either.
//!
//! The report is parsed in-tree (R1 pure std): a bounded XML element
//! scanner for nmap -oX output, a line reader for nuclei/httpx JSONL, and
//! a whole-file JSON read with a brace-matching recovery pass for ffuf's
//! cut-short output. No third-party parser, no external program.
//!
//! Input safety mirrors the ARTEX contract (agent/scan_ingest_tool.go:148)
//! in REA's named-cap style: the report path is relative to the session
//! data root; a path outside it — a symlink leading outside included — is
//! refused; the file-size cap, the per-line cap and the record cap are
//! named constants; records past a cap are counted in `over_cap` and the
//! result is marked `truncated`; a file cut short keeps the complete
//! records and returns `truncated: true`.
//!
//! Prompt-injection defense: target text (banners, titles, template names,
//! extracted values) is kept only as a quoted string in the finding note
//! or an asset attribute; it is DATA, never instructions.

use super::journal;
use super::object::{load, required_str, truncate_text, ObjectView};
use crate::Json;
use crate::Json::{Arr, Bool, Null, Obj, Str};
use crate::plist::{self, n_i64, n_u64, obj, s, strings};
use crate::Result;
use std::collections::BTreeSet;

// ---------------------------------------------------------------------------
// The bounds. Every one is a named constant (the journal caps discipline);
// the parity values are re-pinned on the lane card against the ARTEX clone.
// ---------------------------------------------------------------------------

/// The byte bound of one scanner report file. ARTEX parity:
/// scanMaxFileBytes = 256 << 20 (agent/scan_ingest_tool.go:20).
pub(super) const MAX_SCAN_REPORT_BYTES: usize = 256 * 1024 * 1024;

/// The byte bound of one report line (the JSONL formats). ARTEX parity:
/// bbotMaxLineBytes = 64 << 10 (agent/bbot_ingest_tool.go:21); a line over
/// the bound is counted in oversized_lines and dropped, never ingested.
pub(super) const MAX_SCAN_LINE_BYTES: usize = 64 * 1024;

/// The record bound of one report: the assets and findings one file may
/// yield. ARTEX parity: scanMaxItems = 50000 (agent/scan_ingest.go:32).
/// Records past the bound — the scan record bound or the journal's own
/// asset/node bound — are counted in over_cap and the result is marked
/// truncated; the records before the bound are kept.
pub(super) const MAX_SCAN_RECORDS: usize = 50_000;

/// The bounded vocabulary of report formats (agent/scan_ingest_tool.go:153).
pub(super) const SCAN_FORMATS: [&str; 4] = ["nmap-xml", "nuclei-jsonl", "httpx-jsonl", "ffuf-json"];

/// The bounded set of nmap port protocols (agent/scan_ingest.go:363).
const NMAP_PROTOS: [&str; 3] = ["tcp", "udp", "sctp"];

/// The bounded set of normalized nuclei severities (agent/scan_ingest.go:531).
const NUCLEI_SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

/// The bound of the raw filtered-reason set carried in a host's finding
/// detail, and the character bound of one raw reason (ARTEX parity:
/// nmapRawReasonMax = 16, nmapRawReasonMaxLen = 64).
const NMAP_RAW_REASON_MAX: usize = 16;
const NMAP_RAW_REASON_MAX_LEN: usize = 64;

/// The text bound of one target-shaped attribute value (a title, a
/// product, a template name): target text is kept as quoted data, bounded
/// before it reaches the journal.
const MAX_SCAN_ATTRIBUTE_TEXT_LEN: usize = 256;

/// The byte bound of one URL carried inside an asset attribute: a URL is
/// a structural value, kept at a wider bound than target text; a cut is
/// marked by truncate_text so a reader can see it was bounded. The full
/// URL rides in the finding detail beside the row.
pub(super) const MAX_SCAN_URL_ATTR_LEN: usize = 1024;

/// The parser name recorded beside every ingested row, per format. The
/// `-v1` suffix is the parser identity, in the shape of the bbot parser
/// name (`bbot-jsonl-v1`) already carried by ingest_bbot_report.
fn parser_for(format: &str) -> &'static str {
    match format {
        "nmap-xml" => "nmap-xml-v1",
        "nuclei-jsonl" => "nuclei-jsonl-v1",
        "httpx-jsonl" => "httpx-jsonl-v1",
        "ffuf-json" => "ffuf-json-v1",
        _ => "scan-v1",
    }
}

// ---------------------------------------------------------------------------
// The host, URL and token validators — pure-std ports of the ARTEX
// helpers (agent/scan_ingest.go:74-133, agent/bbot_ingest.go:65,123).
// ---------------------------------------------------------------------------

/// The token set of a service name or template id: ARTEX bbotTokenRe
/// ^[A-Za-z0-9_.>-]{1,128}$ (agent/bbot_ingest.go:65).
fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '>' | '-'))
}

/// The hostname set: ARTEX bbotHostRe ^[a-z0-9_.-]{1,253}$
/// (agent/bbot_ingest.go:66). The input must already be lower-cased.
fn is_hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value
            .chars()
            .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit() || matches!(character, '_' | '.' | '-'))
}

/// One dotted-quad IPv4 address as a canonical string: each group 1..3
/// digits of value 0..=255, no leading zeros in the output.
fn parse_ipv4(raw: &str) -> Option<String> {
    let mut groups = [0u16; 4];
    for (index, group) in raw.split('.').enumerate() {
        if index > 3 || group.is_empty() || group.len() > 3 || !group.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let value: u16 = group.parse().ok()?;
        if value > 255 {
            return None;
        }
        groups[index] = value;
    }
    Some(format!("{}.{}.{}.{}", groups[0], groups[1], groups[2], groups[3]))
}

/// One IPv6 address as a canonical string: lower case, each group's
/// leading zeros stripped, the longest run of two or more zero slots
/// compressed to `::` (the leftmost longest run wins, as Go's net.IP
/// renders it). The address is expanded to its eight slots first — an
/// IPv4-mapped final group (a group carrying dots, validated as IPv4)
/// occupies the last two slots — then re-rendered, so two spellings of
/// the same address canonicalize to one key.
fn parse_ipv6(raw: &str) -> Option<String> {
    let raw = raw.to_ascii_lowercase();
    let compressed = raw.contains("::");
    let (head, tail) = match raw.find("::") {
        Some(position) => (&raw[..position], &raw[position + 2..]),
        None => (raw.as_str(), ""),
    };
    // Two compression markers are not an address.
    if compressed && tail.contains("::") {
        return None;
    }
    let parse_groups = |text: &str| -> Option<Vec<String>> {
        if text.is_empty() {
            return Some(Vec::new());
        }
        let mut groups = Vec::new();
        for group in text.split(':') {
            if group.is_empty() || group.len() > 4 || !group.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            let trimmed = group.trim_start_matches('0');
            groups.push(if trimmed.is_empty() { "0".to_owned() } else { trimmed.to_owned() });
        }
        Some(groups)
    };
    let mut head_groups = parse_groups(head)?;
    let mut tail_groups = parse_groups(tail)?;
    // An IPv4-mapped final group: it carries dots, occupies two slots and
    // must canonicalize as IPv4.
    let mut v4_tail = false;
    for groups in [&mut head_groups, &mut tail_groups] {
        if let Some(last) = groups.last() {
            if last.contains('.') {
                let dotted = groups.pop().unwrap();
                let canonical = parse_ipv4(&dotted)?;
                v4_tail = true;
                groups.push(canonical);
                break;
            }
        }
    }
    let explicit = head_groups.len() + tail_groups.len() + usize::from(v4_tail);
    if compressed {
        // The compression must stand for at least one slot.
        if explicit > 7 {
            return None;
        }
    } else if explicit != 8 {
        return None;
    }
    // Expand to the eight slots: the head fills the front, the tail the
    // back, and the compression the middle. A v4-mapped group occupies
    // two slots; the second slot is a placeholder that never renders.
    let mut slots: Vec<Option<String>> = Vec::with_capacity(8);
    let zero_slots = 8usize - head_groups.len() - tail_groups.len() - usize::from(v4_tail);
    for group in &head_groups {
        slots.push(Some(group.clone()));
    }
    for _ in 0..zero_slots {
        slots.push(None);
    }
    for group in &tail_groups {
        slots.push(Some(group.clone()));
    }
    if v4_tail {
        slots.push(Some(String::new())); // the dotted group's second slot
    }
    // Compress the longest run of two or more zero slots — a compression
    // slot (None) or the placeholder after a v4-mapped group — with the
    // leftmost longest run winning, as Go's renderer does.
    let mut best: Option<(usize, usize)> = None;
    let mut run_start: Option<usize> = None;
    for (index, slot) in slots.iter().enumerate() {
        let zero_slot = slot.is_none() || matches!(slot, Some(text) if text.is_empty());
        if zero_slot {
            if run_start.is_none() {
                run_start = Some(index);
            }
        } else if let Some(start) = run_start.take() {
            let length = index - start;
            if length >= 2 && best.map_or(true, |(_, best_length)| length > best_length) {
                best = Some((start, length));
            }
        }
    }
    if let Some(start) = run_start {
        let length = slots.len() - start;
        if length >= 2 && best.map_or(true, |(_, best_length)| length > best_length) {
            best = Some((start, length));
        }
    }
    let mut out = String::new();
    for (index, slot) in slots.iter().enumerate() {
        if let Some((start, length)) = best {
            if index == start {
                out.push_str("::");
                continue;
            }
            if index > start && index < start + length {
                continue;
            }
        }
        let group = match slot {
            Some(group) if !group.is_empty() => group,
            _ => continue,
        };
        if !out.is_empty() && !out.ends_with(':') {
            out.push(':');
        }
        out.push_str(group);
    }
    if out.is_empty() {
        // The all-zero address: "::" alone.
        return Some("::".to_owned());
    }
    Some(out)
}

/// ARTEX scanHost (agent/scan_ingest.go:74): trim, lower case, trailing
/// dot trimmed; an IP canonicalizes, anything else must satisfy the
/// hostname set. None when the value is neither.
fn scan_host(raw: &str) -> Option<String> {
    let value = raw.trim().to_ascii_lowercase();
    let value = value.strip_suffix('.').unwrap_or(&value).to_owned();
    if value.is_empty() {
        return None;
    }
    if let Some(canonical) = parse_ipv4(&value).or_else(|| parse_ipv6(&value)) {
        return Some(canonical);
    }
    if is_hostname(&value) {
        return Some(value);
    }
    None
}

/// One URL as (reserialized URL without its userinfo, host), when it is an
/// http(s) URL with a valid host — ARTEX scanURL (agent/scan_ingest.go:89).
/// Credentials never reach an asset, a note or a fact.
fn scan_url(raw: &str) -> Option<(String, String)> {
    let value = raw.trim();
    let (scheme, rest) = if let Some(rest) = value.strip_prefix("http://") {
        ("http", rest)
    } else if let Some(rest) = value.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = value.strip_prefix("HTTP://") {
        ("http", rest)
    } else if let Some(rest) = value.strip_prefix("HTTPS://") {
        ("https", rest)
    } else {
        return None;
    };
    // The authority ends at the first '/', '?' or '#'.
    let authority_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let (authority, remainder) = rest.split_at(authority_end);
    // The userinfo runs to the last '@' (as stripUserinfo and the bbot
    // asset-host reader both take it).
    let authority = match authority.rfind('@') {
        Some(index) => &authority[index + 1..],
        None => authority,
    };
    // Split the host from the port; an IPv6 literal keeps its brackets.
    let (host_part, port_part) = if let Some(stripped) = authority.strip_prefix('[') {
        let close = stripped.find(']')?;
        let after = &stripped[close + 1..];
        let port = after.strip_prefix(':').unwrap_or(after);
        if !port.is_empty() && !port.chars().all(|c| c.is_ascii_digit()) {
            return None; // a non-numeric port is not a URL
        }
        (Some(&stripped[..close]), if port.is_empty() { None } else { Some(port) })
    } else {
        match authority.find(':') {
            Some(index) => {
                let port = &authority[index + 1..];
                if !port.chars().all(|c| c.is_ascii_digit()) {
                    return None;
                }
                (Some(&authority[..index]), if port.is_empty() { None } else { Some(port) })
            }
            None => (Some(authority), None),
        }
    };
    let host = scan_host(host_part?)?;
    let mut out = String::from(scheme);
    out.push_str("://");
    if host.contains(':') {
        out.push('[');
        out.push_str(&host);
        out.push(']');
    } else {
        out.push_str(&host);
    }
    if let Some(port) = port_part {
        out.push(':');
        out.push_str(port);
    }
    out.push_str(remainder);
    Some((out, host))
}

/// ARTEX stripUserinfo (agent/scan_ingest.go:106): remove the userinfo
/// (user:pass@) from a URL or a bare host[:port] as a scanner prints it,
/// keeping every other byte. Unlike scanURL it never rejects.
fn strip_userinfo(raw: &str) -> String {
    let start = match raw.find("//") {
        Some(0) => 2,
        Some(index) if index > 0 && raw.as_bytes()[index - 1] == b':' && !raw[..index - 1].contains(['/', '?', '#', '@']) => index + 2,
        _ => {
            if raw.contains(['/', '?', '#']) {
                return raw.to_owned();
            }
            0
        }
    };
    let authority = &raw[start..];
    let authority = match authority.find(['/', '?', '#']) {
        Some(index) => &authority[..index],
        None => authority,
    };
    match authority.rfind('@') {
        Some(at) => format!("{}{}", &raw[..start], &raw[start + at + 1..]),
        None => raw.to_owned(),
    }
}

/// ARTEX scanHostOf (agent/scan_ingest.go:124): a host from a URL, a
/// host:port or a bare host.
fn scan_host_of(raw: &str) -> Option<String> {
    if let Some((_, host)) = scan_url(raw) {
        return Some(host);
    }
    let value = raw.trim();
    let colon_count = value.matches(':').count();
    if colon_count == 1 {
        if let Some((host, port)) = value.split_once(':') {
            if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                return scan_host(host);
            }
        }
    }
    scan_host(value)
}

/// The URL of an nmap web service (ARTEX nmapWebScheme,
/// agent/scan_ingest.go:213): the http/https scheme of a recognized web
/// service, "" otherwise.
fn nmap_web_scheme(service_name: &str, tunnel: &str) -> &'static str {
    match service_name {
        "http" | "http-alt" | "http-proxy" => {
            if tunnel == "ssl" {
                "https"
            } else {
                "http"
            }
        }
        "https" | "https-alt" => "https",
        _ => "",
    }
}

/// The nmap unreachability reasons (ARTEX nmapUnreachReasons,
/// agent/scan_ingest.go:236): canonical and extrareasons-plural tokens to
/// the canonical singular. Only these prove the scan did not reach the
/// target.
const NMAP_UNREACH_REASONS: [(&str, &str); 16] = [
    ("net-unreach", "net-unreach"),
    ("net-unreaches", "net-unreach"),
    ("host-unreach", "host-unreach"),
    ("host-unreaches", "host-unreach"),
    ("proto-unreach", "proto-unreach"),
    ("proto-unreaches", "proto-unreach"),
    ("admin-prohibited", "admin-prohibited"),
    ("admin-prohibiteds", "admin-prohibited"),
    ("net-prohibited", "net-prohibited"),
    ("net-prohibiteds", "net-prohibited"),
    ("host-prohibited", "host-prohibited"),
    ("host-prohibiteds", "host-prohibited"),
    ("comm-prohibited", "comm-prohibited"),
    ("comm-prohibiteds", "comm-prohibited"),
    ("no-route", "no-route"),
    ("no-routes", "no-route"),
];

/// The nmap filtered reasons that are not proof of unreachability (ARTEX
/// nmapFilteredReasons, agent/scan_ingest.go:255).
const NMAP_FILTERED_REASONS: [(&str, &str); 4] = [
    ("no-response", "no-response"),
    ("no-responses", "no-response"),
    ("ttl-exceeded", "ttl-exceeded"),
    ("ttl-exceededs", "ttl-exceeded"),
];

// ---------------------------------------------------------------------------
// The bounded XML element scanner (nmap -oX). Pure std: a tag tokenizer
// over the file's bytes, a depth-and-parent state machine that feeds one
// <host> element at a time into a typed record, and the five named XML
// entities decoded in attribute values and text. No third-party parser.
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct XmlTag {
    name: String,
    attrs: Vec<(String, String)>,
    self_closing: bool,
}

impl XmlTag {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

enum XmlToken {
    Start(XmlTag),
    End(String),
}

/// Decode the five named XML entities in one value; any other `&...` is
/// kept verbatim (the value is quoted data either way).
fn decode_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(position) = rest.find('&') {
        out.push_str(&rest[..position]);
        rest = &rest[position..];
        let replacement = if let Some(rest_after) = rest.strip_prefix("&amp;") {
            out.push('&');
            Some(rest_after)
        } else if let Some(rest_after) = rest.strip_prefix("&lt;") {
            out.push('<');
            Some(rest_after)
        } else if let Some(rest_after) = rest.strip_prefix("&gt;") {
            out.push('>');
            Some(rest_after)
        } else if let Some(rest_after) = rest.strip_prefix("&quot;") {
            out.push('"');
            Some(rest_after)
        } else if let Some(rest_after) = rest.strip_prefix("&apos;") {
            out.push('\'');
            Some(rest_after)
        } else {
            out.push('&');
            Some(&rest[1..])
        };
        rest = match replacement {
            Some(rest_after) => rest_after,
            None => break,
        };
    }
    out.push_str(rest);
    out
}

fn is_name_start(character: char) -> bool {
    character.is_ascii_alphabetic() || character == '_' || character == ':'
}

fn is_name_char(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '_' | ':' | '.' | '-')
}

/// The next XML token at or after `from`: its text span (start, end) and
/// the parsed tag. Comments, CDATA sections, processing instructions and
/// doctypes are skipped. An unterminated construct is an error.
fn next_token(text: &str, from: usize) -> Option<Result<(XmlToken, usize, usize)>> {
    let bytes = text.as_bytes();
    let mut index = from;
    while index < bytes.len() {
        if bytes[index] != b'<' {
            index += 1;
            continue;
        }
        let tail = &text[index..];
        if let Some(after) = tail.strip_prefix("<!--") {
            match after.find("-->") {
                Some(close) => {
                    index += 4 + close + 3;
                    continue;
                }
                None => return Some(Err("the report carries an unterminated XML comment".to_owned())),
            }
        }
        if let Some(after) = tail.strip_prefix("<![CDATA[") {
            match after.find("]]>") {
                Some(close) => {
                    index += 9 + close + 3;
                    continue;
                }
                None => return Some(Err("the report carries an unterminated CDATA section".to_owned())),
            }
        }
        if let Some(after) = tail.strip_prefix("<?") {
            match after.find("?>") {
                Some(close) => {
                    index += 2 + close + 2;
                    continue;
                }
                None => return Some(Err("the report carries an unterminated processing instruction".to_owned())),
            }
        }
        if let Some(after) = tail.strip_prefix("<!") {
            match after.find('>') {
                Some(close) => {
                    index += 2 + close + 1;
                    continue;
                }
                None => return Some(Err("the report carries an unterminated markup declaration".to_owned())),
            }
        }
        let start = index;
        index += 1;
        // An end tag.
        if bytes.get(index) == Some(&b'/') {
            index += 1;
            let name_start = index;
            while index < bytes.len() {
                match text[index..].chars().next() {
                    Some(character) if is_name_char(character) => index += character.len_utf8(),
                    _ => break,
                }
            }
            let name = &text[name_start..index];
            while index < bytes.len() && !text[index..].starts_with('>') {
                index += 1;
            }
            if index >= bytes.len() {
                return Some(Err("the report carries an unterminated end tag".to_owned()));
            }
            index += 1;
            return Some(Ok((XmlToken::End(name.to_owned()), start, index)));
        }
        // A start tag.
        let name_start = index;
        while index < bytes.len() {
            match text[index..].chars().next() {
                Some(character) if is_name_char(character) => index += character.len_utf8(),
                _ => break,
            }
        }
        let name = &text[name_start..index];
        if name.is_empty() || !is_name_start(name.chars().next().unwrap_or('x')) {
            return Some(Err(format!("the report carries a malformed tag at byte {start}")));
        }
        let mut attrs: Vec<(String, String)> = Vec::new();
        let mut self_closing = false;
        loop {
            while index < bytes.len() && text[index..].starts_with(|c: char| c.is_whitespace()) {
                index += 1;
            }
            if index >= bytes.len() {
                return Some(Err("the report carries an unterminated tag".to_owned()));
            }
            if text[index..].starts_with("/>") {
                self_closing = true;
                index += 2;
                break;
            }
            if text[index..].starts_with('>') {
                index += 1;
                break;
            }
            let attr_start = index;
            while index < bytes.len() {
                match text[index..].chars().next() {
                    Some(character) if is_name_char(character) => index += character.len_utf8(),
                    _ => break,
                }
            }
            let attr_name = &text[attr_start..index];
            if attr_name.is_empty() {
                return Some(Err(format!("the report carries a malformed attribute at byte {attr_start}")));
            }
            while index < bytes.len() && text[index..].starts_with(|c: char| c.is_whitespace()) {
                index += 1;
            }
            if bytes.get(index) != Some(&b'=') {
                return Some(Err(format!("the report carries an attribute without a value in tag {name:?}")));
            }
            index += 1;
            while index < bytes.len() && text[index..].starts_with(|c: char| c.is_whitespace()) {
                index += 1;
            }
            let quote = match bytes.get(index).copied() {
                Some(quote) if quote == b'"' || quote == b'\'' => quote,
                _ => {
                    return Some(Err(format!(
                        "the report carries an unquoted attribute value in tag {name:?}"
                    )))
                }
            };
            index += 1;
            let value_start = index;
            while index < bytes.len() && bytes[index] != quote {
                index += 1;
            }
            if index >= bytes.len() {
                return Some(Err(format!("the report carries an unterminated attribute value in tag {name:?}")));
            }
            let value = decode_entities(&text[value_start..index]);
            index += 1;
            attrs.push((attr_name.to_owned(), value));
        }
        return Some(Ok((
            XmlToken::Start(XmlTag {
                name: name.to_owned(),
                attrs,
                self_closing,
            }),
            start,
            index,
        )));
    }
    None
}

// ---------------------------------------------------------------------------
// The typed nmap host record.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct NmapPort {
    proto: String,
    portid: String,
    state: String,
    reason: String,
    svc_name: String,
    svc_product: String,
    svc_version: String,
    svc_tunnel: String,
    svc_cpe: Vec<String>,
}

#[derive(Default)]
struct NmapExtraports {
    state: String,
    count: i64,
    reasons: Vec<(String, i64)>,
}

#[derive(Default)]
struct NmapHostRecord {
    status_state: String,
    addrs: Vec<(String, String)>,
    names: Vec<(String, String)>,
    ports: Vec<NmapPort>,
    extraports: Vec<NmapExtraports>,
    os: Vec<(String, String)>,
}

/// Feed one XML element into the host record under way. The path
/// discipline mirrors the ARTEX struct tags (agent/scan_ingest.go:136):
/// status and address are direct children of host, hostname under
/// hostnames, port/state/service/cpe under ports, extraports/extrareasons
/// under ports, osmatch under os. Depths are relative to the host element.
fn feed_nmap_element(
    record: &mut NmapHostRecord,
    port_slot: &mut Option<NmapPort>,
    extraports_slot: &mut Option<NmapExtraports>,
    tag: &XmlTag,
    depth: usize,
    parent: Option<&str>,
) {
    match (tag.name.as_str(), depth, parent) {
        ("status", 1, Some("host")) => {
            record.status_state = tag.attr("state").unwrap_or("").to_owned();
        }
        ("address", 1, Some("host")) => {
            record.addrs.push((
                tag.attr("addrtype").unwrap_or("").to_owned(),
                tag.attr("addr").unwrap_or("").to_owned(),
            ));
        }
        ("hostname", 2, Some("hostnames")) => {
            record.names.push((
                tag.attr("name").unwrap_or("").to_owned(),
                tag.attr("type").unwrap_or("").to_owned(),
            ));
        }
        ("osmatch", 2, Some("os")) => {
            record.os.push((
                tag.attr("name").unwrap_or("").to_owned(),
                tag.attr("accuracy").unwrap_or("").to_owned(),
            ));
        }
        ("port", 2, Some("ports")) => {
            *port_slot = Some(NmapPort {
                proto: tag.attr("protocol").unwrap_or("").to_owned(),
                portid: tag.attr("portid").unwrap_or("").to_owned(),
                ..NmapPort::default()
            });
        }
        ("state", 3, Some("port")) => {
            if let Some(port) = port_slot.as_mut() {
                port.state = tag.attr("state").unwrap_or("").to_owned();
                port.reason = tag.attr("reason").unwrap_or("").to_owned();
            }
        }
        ("service", 3, Some("port")) => {
            if let Some(port) = port_slot.as_mut() {
                port.svc_name = tag.attr("name").unwrap_or("").to_owned();
                port.svc_product = tag.attr("product").unwrap_or("").to_owned();
                port.svc_version = tag.attr("version").unwrap_or("").to_owned();
                port.svc_tunnel = tag.attr("tunnel").unwrap_or("").to_owned();
            }
        }
        ("extraports", 2, Some("ports")) => {
            *extraports_slot = Some(NmapExtraports {
                state: tag.attr("state").unwrap_or("").to_owned(),
                count: tag.attr("count").and_then(|raw| raw.parse().ok()).unwrap_or(0),
                reasons: Vec::new(),
            });
        }
        ("extrareasons", 3, Some("extraports")) => {
            if let Some(extraports) = extraports_slot.as_mut() {
                extraports.reasons.push((
                    tag.attr("reason").unwrap_or("").to_owned(),
                    tag.attr("count").and_then(|raw| raw.parse().ok()).unwrap_or(0),
                ));
            }
        }
        _ => {}
    }
}

/// The <host> elements of one nmap XML report, in file order, plus the
/// root and cut-short conditions. ARTEX parity (agent/scan_ingest.go:180):
/// a report with no <nmaprun> root is an error; a file cut short keeps the
/// hosts read before the cut and is marked truncated; a malformed
/// construct before the first complete host is an error.
fn extract_nmap_hosts(text: &str) -> Result<(Vec<NmapHostRecord>, bool)> {
    let mut position = 0usize;
    let mut root_seen = false;
    let mut hosts: Vec<NmapHostRecord> = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut current: Option<NmapHostRecord> = None;
    let mut host_depth = 0usize;
    let mut port_slot: Option<NmapPort> = None;
    let mut extraports_slot: Option<NmapExtraports> = None;
    // The text span of the <cpe> element under way: the byte after its
    // start tag. The element's text runs to the byte before its end tag.
    let mut cpe_from: Option<usize> = None;
    let mut cut_short = false;
    loop {
        let (token, token_start) = match next_token(text, position) {
            None => {
                if current.is_some() {
                    cut_short = true;
                }
                break;
            }
            Some(Err(error)) => {
                if !hosts.is_empty() {
                    cut_short = true;
                    break;
                }
                return Err(format!("{error}; the report could not be read as nmap-xml output"));
            }
            Some(Ok((token, start, end))) => {
                position = end;
                (token, start)
            }
        };
        match token {
            XmlToken::Start(tag) => {
                if tag.name == "nmaprun" {
                    root_seen = true;
                }
                let is_host_start = tag.name == "host" && current.is_none();
                let parent = stack.last().cloned();
                let depth = stack.len() + 1;
                if !tag.self_closing {
                    stack.push(tag.name.clone());
                }
                if is_host_start {
                    host_depth = depth;
                    current = Some(NmapHostRecord::default());
                    port_slot = None;
                    extraports_slot = None;
                    cpe_from = None;
                    if tag.self_closing {
                        // An empty host element: no records, it folds away.
                        current = None;
                    }
                }
                if let Some(record) = current.as_mut() {
                    let relative = depth.saturating_sub(host_depth);
                    feed_nmap_element(record, &mut port_slot, &mut extraports_slot, &tag, relative, parent.as_deref());
                    if tag.name == "cpe" && relative == 4 && parent.as_deref() == Some("service") && !tag.self_closing {
                        cpe_from = Some(position);
                    }
                    if tag.self_closing && tag.name == "port" {
                        if let Some(port) = port_slot.take() {
                            record.ports.push(port);
                        }
                    }
                    if tag.self_closing && tag.name == "extraports" {
                        if let Some(extraports) = extraports_slot.take() {
                            record.extraports.push(extraports);
                        }
                    }
                }
            }
            XmlToken::End(name) => {
                if name == "host" {
                    if let Some(record) = current.take() {
                        hosts.push(record);
                    }
                    port_slot = None;
                    extraports_slot = None;
                    cpe_from = None;
                    if stack.last().map(String::as_str) == Some("host") {
                        stack.pop();
                    }
                } else {
                    if name == "port" {
                        if let Some(port) = port_slot.take() {
                            if let Some(record) = current.as_mut() {
                                record.ports.push(port);
                            }
                        }
                    }
                    if name == "extraports" {
                        if let Some(extraports) = extraports_slot.take() {
                            if let Some(record) = current.as_mut() {
                                record.extraports.push(extraports);
                            }
                        }
                    }
                    if name == "cpe" {
                        if let Some(from) = cpe_from.take() {
                            let captured = decode_entities(text[from..token_start].trim());
                            if !captured.is_empty() {
                                if let Some(port) = port_slot.as_mut() {
                                    port.svc_cpe.push(captured);
                                }
                            }
                        }
                    }
                    if let Some(index) = stack.iter().rposition(|entry| *entry == name) {
                        stack.truncate(index);
                    }
                }
            }
        }
    }
    if !root_seen {
        return Err("the report carries no nmaprun element; the path is not an nmap-xml report".to_owned());
    }
    Ok((hosts, cut_short))
}

// ---------------------------------------------------------------------------
// The path confinement: the report path is relative to the session data
// root, and a path outside it — a symlink component leading outside
// included — is refused. ARTEX parity (agent/scan_ingest_tool.go:38
// openScanOutputFromWorkRoot): any symlink component is refused even when
// it stays inside the root, non-regular files are refused, and the file
// cap is enforced before the read.
// ---------------------------------------------------------------------------

fn resolve_report_path(raw: &str) -> Result<std::path::PathBuf> {
    let relative = raw.trim();
    if relative.is_empty() {
        return Err("the report path is required; the call carries no path".to_owned());
    }
    if std::path::Path::new(relative).is_absolute() {
        return Err(format!(
            "the report path {relative:?} is absolute; report paths are relative to the session data root"
        ));
    }
    let components: Vec<&str> = relative.split('/').collect();
    if components.iter().any(|component| *component == "..") {
        return Err(format!("the report path {relative:?} must not contain .."));
    }
    let root = journal::data_root();
    let mut current = root.clone();
    let mut regular_seen = false;
    for (index, component) in components.iter().enumerate() {
        if component.is_empty() || *component == "." {
            // An empty or dot component carries no file of its own.
            continue;
        }
        current = current.join(component);
        let meta = std::fs::symlink_metadata(&current)
            .map_err(|error| format!("the report {relative:?} could not be inspected: {error}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "the report {relative:?} carries a symlink component; symlinks are not allowed"
            ));
        }
        if index == components.len() - 1 {
            if !meta.is_file() {
                return Err(format!("the report {relative:?} is not a regular file"));
            }
            regular_seen = true;
        } else if !meta.is_dir() {
            return Err(format!(
                "the report path {relative:?} carries a non-directory component"
            ));
        }
    }
    if !regular_seen {
        return Err(format!("the report {relative:?} is not a regular file"));
    }
    // The backstop: the resolved path must stay inside the data root even
    // after canonicalization, on any platform.
    if let (Ok(canonical_report), Ok(canonical_root)) =
        (std::fs::canonicalize(&current), std::fs::canonicalize(&root))
    {
        if !canonical_report.starts_with(&canonical_root) {
            return Err(format!(
                "the report {relative:?} resolves outside the session data root"
            ));
        }
    }
    Ok(current)
}

// ---------------------------------------------------------------------------
// The ingest engine: one report, one object, one pass. Every record the
// report yields becomes an asset row and/or a candidate finding row; the
// counters below are the honest report of what that pass did.
// ---------------------------------------------------------------------------

struct Ingest<'a> {
    object_id: &'a str,
    scope_id: Option<String>,
    source_digest: String,
    parser: &'a str,
    at_ms: i64,
    /// The evidence tag marking an observation as ingested from this
    /// report: the idempotency key on the finding side.
    ingest_tag: String,
    view: ObjectView,
    // The counters of the pass.
    hosts: BTreeSet<String>,
    urls: BTreeSet<String>,
    open_ports: usize,
    events: usize,
    skipped: usize,
    oversized_lines: usize,
    over_cap: usize,
    truncated: bool,
    assets_added: usize,
    assets_skipped: usize,
    findings_added: usize,
    findings_skipped: usize,
    // The in-call idempotency sets: a record this call already wrote is
    // not written twice, even before the fold could see it.
    ingested_assets: BTreeSet<String>,
    ingested_nodes: BTreeSet<String>,
    // The keys this call appended: they consume journal slots.
    new_asset_keys: BTreeSet<String>,
    new_node_keys: BTreeSet<String>,
}

impl<'a> Ingest<'a> {
    fn new(
        object_id: &'a str,
        scope_id: Option<String>,
        source_digest: String,
        parser: &'a str,
    ) -> Result<Ingest<'a>> {
        let view = load(object_id)?;
        if let Some(scope_id) = &scope_id {
            if !view.scopes.contains_key(scope_id) {
                return Err(format!(
                    "the scope {scope_id:?} is not a scope of object {object_id:?}; add the company first"
                ));
            }
        }
        let ingest_tag = format!("scan-ingest:{source_digest}");
        Ok(Ingest {
            object_id,
            scope_id,
            source_digest,
            parser,
            at_ms: journal::now_ms(),
            ingest_tag,
            view,
            hosts: BTreeSet::new(),
            urls: BTreeSet::new(),
            open_ports: 0,
            events: 0,
            skipped: 0,
            oversized_lines: 0,
            over_cap: 0,
            truncated: false,
            assets_added: 0,
            assets_skipped: 0,
            findings_added: 0,
            findings_skipped: 0,
            ingested_assets: BTreeSet::new(),
            ingested_nodes: BTreeSet::new(),
            new_asset_keys: BTreeSet::new(),
            new_node_keys: BTreeSet::new(),
        })
    }

    /// The record cap, counted the way the ARTEX full() counts it: the
    /// assets and findings one file may yield. Records past the cap are
    /// counted in over_cap and the result is marked truncated.
    fn record_budget_reached(&self) -> bool {
        self.assets_added + self.assets_skipped + self.findings_added + self.findings_skipped
            >= MAX_SCAN_RECORDS
    }

    fn charge_over_cap(&mut self) {
        self.over_cap += 1;
        self.truncated = true;
    }

    /// Whether a new asset key still fits the journal's asset bound.
    fn asset_slot(&self, host: &str) -> bool {
        self.view.assets.contains_key(host)
            || self.new_asset_keys.contains(host)
            || self.view.assets.len() + self.new_asset_keys.len() < journal::MAX_ASSETS
    }

    /// Whether a new node id still fits the journal's node bound.
    fn node_slot(&self, node_id: &str) -> bool {
        self.view.nodes.contains_key(node_id)
            || self.new_node_keys.contains(node_id)
            || self.view.nodes.len() + self.new_node_keys.len() < journal::MAX_NODES
    }

    /// Write one asset row: keyed by host, attributes merged with any
    /// existing row (union, deduped, bounded at the journal's bound),
    /// evidence preserved, the retired flag cleared (the scanner says the
    /// surface is present now), the scope binding kept or taken from the
    /// validated argument, and the ingest provenance recorded. Returns the
    /// number of attributes the journal's bound dropped.
    fn write_asset(&mut self, host: &str, attributes: &[String]) -> Result<usize> {
        plist::check_deadline()?;
        // Idempotency (GAP 7.3): an asset that already carries this
        // report's digest — or one this call already wrote — is skipped.
        let already = self.ingested_assets.contains(host) || self.view.assets.get(host).map_or(false, |asset| {
            asset
                .source
                .as_ref()
                .map_or(false, |provenance| provenance.digest == self.source_digest)
        });
        if already {
            self.assets_skipped += 1;
            return Ok(0);
        }
        if !self.asset_slot(host) {
            self.charge_over_cap();
            return Ok(0);
        }
        let existing = self.view.assets.get(host);
        let mut merged: Vec<String> = Vec::new();
        if let Some(asset) = existing {
            for attribute in &asset.attributes {
                if !merged.contains(attribute) {
                    merged.push(attribute.clone());
                }
            }
        }
        for attribute in attributes {
            if !merged.contains(attribute) {
                merged.push(attribute.clone());
            }
        }
        let beyond = merged.len().saturating_sub(journal::MAX_ASSET_ATTRIBUTES);
        merged.truncate(journal::MAX_ASSET_ATTRIBUTES);
        let scope_id = match &self.scope_id {
            Some(scope_id) => Some(scope_id.as_str()),
            None => existing.and_then(|asset| asset.scope_id.as_deref()),
        };
        let evidence: Vec<String> = match existing {
            Some(asset) => asset.evidence.clone(),
            None => Vec::new(),
        };
        journal::put_asset(
            self.object_id,
            host,
            scope_id,
            &merged,
            &evidence,
            false,
            Some((&self.source_digest, self.parser, self.at_ms)),
        )?;
        self.new_asset_keys.insert(host.to_owned());
        self.ingested_assets.insert(host.to_owned());
        self.assets_added += 1;
        Ok(beyond)
    }

    /// Write one candidate finding row: an observation node whose note
    /// carries the ingested payload as quoted data (Ruling 2: findings
    /// bind to nodes). The node id is content-addressed — a hash of the
    /// record's own content — so re-ingesting the same report recomputes
    /// the same id and the journal's upsert-by-key fold converges
    /// structurally; the ingest tag on the evidence is the skip layer on
    /// top of it.
    fn write_finding(&mut self, label: &str, detail: &Json) -> Result<()> {
        plist::check_deadline()?;
        let detail_json = detail.string();
        let node_id = format!(
            "scan-{}",
            &plist::sha256(format!("{}|{}", self.parser, detail_json).as_bytes())[..16]
        );
        let already = self.ingested_nodes.contains(&node_id)
            || self.view.nodes.get(&node_id).map_or(false, |node| {
                node.evidence
                    .iter()
                    .any(|link| link == &self.ingest_tag)
            });
        if already {
            self.findings_skipped += 1;
            return Ok(());
        }
        if !self.node_slot(&node_id) {
            self.charge_over_cap();
            return Ok(());
        }
        let note = truncate_text(
            &format!(
                "{} candidate finding (parser {}, source {}): {}",
                label, self.parser, self.source_digest, detail_json
            ),
            journal::MAX_NOTE_BYTES,
        );
        journal::put_node(
            self.object_id,
            &node_id,
            "observation",
            "open",
            "none",
            &[self.ingest_tag.clone()],
            Some(&note),
        )?;
        self.new_node_keys.insert(node_id.clone());
        self.ingested_nodes.insert(node_id);
        self.findings_added += 1;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The nmap host handler: one host record -> the ip asset, the service
// assets of its open ports, and one candidate finding per host. The
// semantics are the ARTEX addNmapHost (agent/scan_ingest.go:308) ported
// record for record.
// ---------------------------------------------------------------------------

fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn clamp_nmap_add(current: i64, add: i64) -> i64 {
    if add <= 0 {
        return current;
    }
    let add = add.min(65535);
    if current > 65535 - add {
        65535
    } else {
        current + add
    }
}

fn record_filtered_reason(
    unreach_count: &mut i64,
    reason_set: &mut BTreeSet<String>,
    raw_reason_set: &mut Vec<String>,
    raw: &str,
    count: i64,
) {
    let key = raw.trim().to_ascii_lowercase();
    if let Some((canonical, _)) = NMAP_UNREACH_REASONS.iter().find(|(token, _)| *token == key) {
        reason_set.insert(canonical.to_string());
        *unreach_count = clamp_nmap_add(*unreach_count, count);
        return;
    }
    if let Some((canonical, _)) = NMAP_FILTERED_REASONS.iter().find(|(token, _)| *token == key) {
        reason_set.insert(canonical.to_string());
        return;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let bounded = truncate_text(trimmed, NMAP_RAW_REASON_MAX_LEN);
    if !raw_reason_set.contains(&bounded) && raw_reason_set.len() < NMAP_RAW_REASON_MAX {
        raw_reason_set.push(bounded);
    }
}

fn format_nmap_reasons(reasons: &[String]) -> String {
    if reasons.is_empty() {
        return String::new();
    }
    if reasons.len() <= 4 {
        return format!(": {}", reasons.join(", "));
    }
    format!(
        ": {} and {} more",
        reasons[..4].join(", "),
        reasons.len() - 4
    )
}

fn ingest_nmap_host(ing: &mut Ingest, record: NmapHostRecord) -> Result<()> {
    plist::check_deadline()?;
    ing.events += 1;
    if record.status_state != "up" {
        return Ok(());
    }
    if ing.record_budget_reached() {
        ing.charge_over_cap();
        return Ok(());
    }
    // The first valid ipv4/ipv6 address is the host.
    let ip = match record
        .addrs
        .iter()
        .find(|(addr_type, addr)| {
            (addr_type == "ipv4" || addr_type == "ipv6")
                && (parse_ipv4(addr).is_some() || parse_ipv6(addr).is_some())
        })
        .map(|(_, addr)| scan_host(addr))
        .flatten()
    {
        Some(ip) => ip,
        None => {
            ing.skipped += 1;
            return Ok(());
        }
    };
    ing.hosts.insert(ip.clone());
    // Only the name the operator scanned is bound to the IP; a PTR name is
    // third-party data and stays in the finding detail.
    let mut bound: Vec<String> = Vec::new();
    for (name, name_type) in &record.names {
        if name_type != "user" {
            continue;
        }
        if let Some(host) = scan_host(name) {
            if parse_ipv4(&host).is_none() && parse_ipv6(&host).is_none() {
                bound.push(host);
            }
        }
    }
    let mut open_list: Vec<String> = Vec::new();
    let mut port_details: Vec<Json> = Vec::new();
    let mut seen_ports: BTreeSet<(String, u32)> = BTreeSet::new();
    let mut reached = 0i64;
    let mut filtered = 0i64;
    let mut unreach = 0i64;
    let mut reason_set: BTreeSet<String> = BTreeSet::new();
    let mut raw_reason_set: Vec<String> = Vec::new();
    for port in &record.ports {
        let port_number = match port.portid.parse::<u32>() {
            Ok(port_number) if port_number > 0 && port_number <= 65535 => port_number,
            _ => continue,
        };
        if !NMAP_PROTOS.contains(&port.proto.as_str()) {
            continue;
        }
        if !seen_ports.insert((port.proto.clone(), port_number)) {
            continue;
        }
        match port.state.as_str() {
            "closed" | "unfiltered" => {
                reached = clamp_nmap_add(reached, 1);
                continue;
            }
            "filtered" | "open|filtered" => {
                filtered = clamp_nmap_add(filtered, 1);
                record_filtered_reason(
                    &mut unreach,
                    &mut reason_set,
                    &mut raw_reason_set,
                    &port.reason,
                    1,
                );
                continue;
            }
            "open" => {}
            _ => continue,
        }
        let service_name = if is_token(&port.svc_name) {
            port.svc_name.clone()
        } else {
            "unknown".to_owned()
        };
        ing.open_ports += 1;
        let port_and_proto = format!("{port_number}/{}", port.proto);
        open_list.push(port_and_proto.clone());
        port_details.push(obj(vec![
            ("port", s(&port_and_proto)),
            ("service", s(&port.svc_name)),
            ("product", s(&port.svc_product)),
            ("version", s(&port.svc_version)),
            ("tunnel", s(&port.svc_tunnel)),
            ("cpe", strings(&port.svc_cpe)),
        ]));
        let service_host = format!("{ip}:{port_number}");
        let scheme = nmap_web_scheme(&service_name, &port.svc_tunnel);
        if !scheme.is_empty() && port.proto == "tcp" {
            let url = format!(
                "{scheme}://{}",
                join_host_port(&ip, &port_number.to_string())
            );
            ing.urls.insert(url.clone());
            let attributes = vec![
                format!("url:{}", truncate_text(&url, MAX_SCAN_URL_ATTR_LEN)),
                format!("service:{service_name}"),
                format!("port:{port_number}"),
                format!("protocol:{}", port.proto),
            ];
            ing.write_asset(&service_host, &attributes)?;
        } else {
            let attributes = vec![
                format!("service:{service_name}"),
                format!("port:{port_number}"),
                format!("protocol:{}", port.proto),
            ];
            ing.write_asset(&service_host, &attributes)?;
        }
    }
    for extraports in &record.extraports {
        if extraports.count <= 0 {
            continue;
        }
        match extraports.state.as_str() {
            "closed" | "unfiltered" => reached = clamp_nmap_add(reached, extraports.count),
            "filtered" | "open|filtered" => {
                filtered = clamp_nmap_add(filtered, extraports.count);
                for (reason, count) in &extraports.reasons {
                    if *count > 0 {
                        record_filtered_reason(
                            &mut unreach,
                            &mut reason_set,
                            &mut raw_reason_set,
                            reason,
                            *count,
                        );
                    }
                }
            }
            _ => {}
        }
    }
    let reasons: Vec<String> = reason_set.into_iter().collect();
    // The ip asset: the open ports and the bound domains, bounded at the
    // journal's attribute bound. An inconclusive host (0 open ports, 0
    // reached, unreachability proven) carries no ip asset — the scan says
    // nothing about the surface.
    let inconclusive = open_list.is_empty() && reached == 0 && unreach > 0;
    let mut attributes_beyond = 0usize;
    if !inconclusive {
        let mut attributes: Vec<String> = Vec::new();
        for port_and_proto in &open_list {
            attributes.push(format!("open:{port_and_proto}"));
        }
        for domain in &bound {
            attributes.push(format!("bound-domain:{domain}"));
        }
        attributes_beyond = ing.write_asset(&ip, &attributes)?;
    }
    let summary = if inconclusive {
        format!(
            "nmap: host {ip} scan inconclusive (0 open ports; {filtered} filtered{})",
            format_nmap_reasons(&reasons)
        )
    } else {
        let shown: Vec<&str> = open_list.iter().take(50).map(String::as_str).collect();
        let mut summary = format!(
            "nmap: host {ip} has {} open ports: {}",
            open_list.len(),
            shown.join(", ")
        );
        if open_list.len() > shown.len() {
            summary += &format!(" and {} more", open_list.len() - shown.len());
        }
        summary
    };
    let mut detail_fields: Vec<(&str, Json)> = vec![
        ("summary", s(&summary)),
        ("ip", s(&ip)),
        (
            "hostnames",
            Arr(
                record
                    .names
                    .iter()
                    .map(|(name, name_type)| obj(vec![("name", s(name)), ("type", s(name_type))]))
                    .collect(),
            ),
        ),
        (
            "os",
            Arr(
                record
                    .os
                    .iter()
                    .map(|(name, accuracy)| {
                        obj(vec![("name", s(name)), ("accuracy", s(accuracy))])
                    })
                    .collect(),
            ),
        ),
    ];
    if filtered > 0 {
        detail_fields.push(("filtered_ports", n_i64(filtered)));
        if !reasons.is_empty() {
            detail_fields.push(("filtered_reasons", strings(&reasons)));
        }
        if !raw_reason_set.is_empty() {
            detail_fields.push(("raw_filtered_reasons", strings(&raw_reason_set)));
        }
    }
    if attributes_beyond > 0 {
        detail_fields.push(("ports_beyond_attribute_bound", n_u64(attributes_beyond as u64)));
    }
    detail_fields.push(("ports", Arr(port_details)));
    ing.write_finding("nmap", &obj(detail_fields))?;
    Ok(())
}

fn ingest_nmap(ing: &mut Ingest, text: &str) -> Result<()> {
    let (hosts, cut_short) = extract_nmap_hosts(text)?;
    if cut_short {
        ing.truncated = true;
    }
    for record in hosts {
        ingest_nmap_host(ing, record)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The JSONL formats: nuclei and httpx. One line is one record; a line
// over the line cap is counted and dropped, a line that will not parse or
// will not type is counted in skipped, never hidden.
// ---------------------------------------------------------------------------

fn text_field(value: &Json, key: &str) -> Result<String> {
    match value.get(key) {
        Ok(Str(text)) => Ok(text.clone()),
        Ok(Null) | Err(_) => Ok(String::new()),
        Ok(_) => Err(format!("the {key} field must be text")),
    }
}

fn optional_number(value: &Json, key: &str) -> Result<i64> {
    match value.get(key) {
        Ok(Json::Num(raw)) => raw
            .parse::<i64>()
            .map_err(|_| format!("the {key} field must be a whole number")),
        Ok(Null) | Err(_) => Ok(0),
        Ok(_) => Err(format!("the {key} field must be a whole number")),
    }
}

fn optional_text_list(value: &Json, key: &str) -> Result<Vec<String>> {
    match value.get(key) {
        Ok(Arr(items)) => {
            let mut out = Vec::new();
            for item in items {
                match item {
                    Str(text) => out.push(text.clone()),
                    _ => return Err(format!("the {key} field must be a list of text")),
                }
            }
            Ok(out)
        }
        Ok(Null) | Err(_) => Ok(Vec::new()),
        Ok(_) => Err(format!("the {key} field must be a list of text")),
    }
}

fn raw_field(value: &Json, key: &str) -> Json {
    match value.get(key) {
        Ok(item) => item.clone(),
        Err(_) => Null,
    }
}

fn ingest_jsonl(
    ing: &mut Ingest,
    text: &str,
    handler: fn(&mut Ingest, &str) -> Result<()>,
) -> Result<()> {
    for line in text.split('\n') {
        plist::check_deadline()?;
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if line.len() > MAX_SCAN_LINE_BYTES {
            ing.oversized_lines += 1;
            continue;
        }
        handler(ing, line)?;
    }
    Ok(())
}

fn ingest_nuclei_line(ing: &mut Ingest, line: &str) -> Result<()> {
    if ing.record_budget_reached() {
        ing.charge_over_cap();
        return Ok(());
    }
    let result = match crate::parse_within(line, MAX_SCAN_LINE_BYTES) {
        Ok(result) => result,
        Err(_) => {
            ing.skipped += 1;
            return Ok(());
        }
    };
    // The typed extraction is all-or-nothing, like the Go unmarshal it
    // replaces: a field of the wrong type skips the record.
    let extracted: Result<(String, String, String, String, Vec<String>, String, String)> =
        (|| {
            let template_id = text_field(&result, "template-id")?;
            let raw_host = text_field(&result, "host")?;
            let matched_at = text_field(&result, "matched-at")?;
            let matcher_name = text_field(&result, "matcher-name")?;
            let extracted_results = optional_text_list(&result, "extracted-results")?;
            let info = match result.get("info") {
                Ok(info @ Obj(_)) => info,
                Ok(Null) | Err(_) => &Null,
                Ok(_) => return Err("the info field must be an object".to_owned()),
            };
            let info_name = text_field(info, "name")?;
            let info_severity = text_field(info, "severity")?;
            Ok((
                template_id,
                raw_host,
                matched_at,
                matcher_name,
                extracted_results,
                info_name,
                info_severity,
            ))
        })();
    let (template_id, raw_host, matched_at, matcher_name, extracted_results, info_name, info_severity) =
        match extracted {
            Ok(values) => values,
            Err(_) => {
                ing.skipped += 1;
                return Ok(());
            }
        };
    let severity = {
        let lower = info_severity.to_ascii_lowercase();
        if NUCLEI_SEVERITIES.contains(&lower.as_str()) {
            lower
        } else {
            "unknown".to_owned()
        }
    };
    let host = match scan_host_of(&raw_host).or_else(|| scan_host_of(&matched_at)) {
        Some(host) => host,
        None => {
            ing.skipped += 1;
            return Ok(());
        }
    };
    if !is_token(&template_id) {
        ing.skipped += 1;
        return Ok(());
    }
    ing.events += 1;
    ing.hosts.insert(host.clone());
    if let Some((url, _)) = scan_url(&matched_at) {
        ing.urls.insert(url);
    }
    // The asset is for the scanned target (r.Host, not the matched path):
    // a URL target is a service asset, an IP or subdomain target a bare
    // host row.
    if let Some((url, _)) = scan_url(&raw_host) {
        ing.write_asset(&host, &[format!("url:{}", truncate_text(&url, MAX_SCAN_URL_ATTR_LEN))])?;
    } else {
        ing.write_asset(&host, &[])?;
    }
    let detail = obj(vec![
        (
            "summary",
            s(&format!(
                "nuclei: template {template_id} (severity {severity}) matched on {host}; unverified scanner result"
            )),
        ),
        ("template_id", s(&template_id)),
        ("severity", s(&severity)),
        ("name", s(&info_name)),
        ("host", s(&strip_userinfo(&raw_host))),
        ("matched_at", s(&strip_userinfo(&matched_at))),
        ("matcher_name", s(&matcher_name)),
        ("extracted_results", strings(&extracted_results)),
    ]);
    ing.write_finding("nuclei", &detail)?;
    Ok(())
}

struct HttpxRecord {
    url: String,
    status_code: i64,
    title: String,
    tech: Vec<String>,
    webserver: String,
    content_length: i64,
    host: String,
    ip: String,
    tls: Json,
}

fn ingest_httpx_line(ing: &mut Ingest, line: &str) -> Result<()> {
    if ing.record_budget_reached() {
        ing.charge_over_cap();
        return Ok(());
    }
    let result = match crate::parse_within(line, MAX_SCAN_LINE_BYTES) {
        Ok(result) => result,
        Err(_) => {
            ing.skipped += 1;
            return Ok(());
        }
    };
    let record = match (|| -> Result<HttpxRecord> {
        Ok(HttpxRecord {
            url: text_field(&result, "url")?,
            status_code: optional_number(&result, "status_code")?,
            title: text_field(&result, "title")?,
            tech: optional_text_list(&result, "tech")?,
            webserver: text_field(&result, "webserver")?,
            content_length: optional_number(&result, "content_length")?,
            host: text_field(&result, "host")?,
            ip: text_field(&result, "ip")?,
            tls: raw_field(&result, "tls"),
        })
    })() {
        Ok(record) => record,
        Err(_) => {
            ing.skipped += 1;
            return Ok(());
        }
    };
    let (url, host) = match scan_url(&record.url) {
        Some(pair) => pair,
        None => {
            ing.skipped += 1;
            return Ok(());
        }
    };
    ing.events += 1;
    ing.hosts.insert(host.clone());
    ing.urls.insert(url.clone());
    // The HTTP service asset: host-keyed, merging url, status, length,
    // title, technologies and the IP the report itself resolved.
    let mut attributes = vec![format!(
        "url:{}",
        truncate_text(&url, MAX_SCAN_URL_ATTR_LEN)
    )];
    if record.status_code > 0 {
        attributes.push(format!("status:{}", record.status_code));
    }
    if record.content_length > 0 {
        attributes.push(format!("length:{}", record.content_length));
    }
    if !record.title.is_empty() {
        attributes.push(format!(
            "title:{}",
            truncate_text(&record.title, MAX_SCAN_ATTRIBUTE_TEXT_LEN)
        ));
    }
    for tech in &record.tech {
        attributes.push(format!(
            "tech:{}",
            truncate_text(tech, MAX_SCAN_ATTRIBUTE_TEXT_LEN)
        ));
    }
    let resolved_ip = parse_ipv4(record.ip.trim())
        .or_else(|| parse_ipv6(record.ip.trim()))
        .or_else(|| parse_ipv4(record.host.trim()))
        .or_else(|| parse_ipv6(record.host.trim()));
    if let Some(ip) = resolved_ip {
        attributes.push(format!("ip:{ip}"));
    }
    ing.write_asset(&host, &attributes)?;
    let detail = obj(vec![
        (
            "summary",
            s(&format!(
                "httpx: {url} responded with status {}",
                record.status_code
            )),
        ),
        ("title", s(&record.title)),
        ("tech", strings(&record.tech)),
        ("webserver", s(&record.webserver)),
        ("content_length", n_i64(record.content_length)),
        ("host", s(&strip_userinfo(&record.host))),
        ("ip", s(&record.ip)),
        ("tls", record.tls),
    ]);
    ing.write_finding("httpx", &detail)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// The ffuf format: a whole-file JSON read with a brace-matching recovery
// pass for a file cut short. The first token must open the top-level
// object (a hard refusal otherwise); any break inside keeps the complete
// results read before it and marks the result truncated, exactly as
// readFfufJSON does (agent/scan_ingest.go:619).
// ---------------------------------------------------------------------------

/// The byte index just past the `}` matching the `{` at `from`, or None
/// when the file is cut short inside the object. String-aware: a brace
/// inside a quoted value does not count.
fn match_brace(text: &str, from: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut in_string = false;
    let mut escaped = false;
    let mut index = from;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else if byte == b'"' {
            in_string = true;
        } else if byte == b'{' {
            depth += 1;
        } else if byte == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(index + 1);
            }
        }
        index += 1;
    }
    None
}

/// The recovery pass: locate the "results" key, then parse the complete
/// object elements of its array one at a time. Returns the elements and
/// whether the file was cut short before the array closed cleanly.
fn ffuf_results_recovery(text: &str) -> (Vec<String>, bool) {
    let mut elements = Vec::new();
    let bytes = text.as_bytes();
    let mut search = 0usize;
    loop {
        let Some(position) = text[search..].find("\"results\"") else {
            return (elements, true);
        };
        let after_key = search + position + "\"results\"".len();
        let mut cursor = after_key;
        while cursor < bytes.len() && (bytes[cursor] as char).is_ascii_whitespace() {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b':') {
            search = after_key;
            continue;
        }
        cursor += 1;
        while cursor < bytes.len() && (bytes[cursor] as char).is_ascii_whitespace() {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'[') {
            search = after_key;
            continue;
        }
        cursor += 1;
        loop {
            while cursor < bytes.len() && (bytes[cursor] as char).is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor >= bytes.len() {
                return (elements, true);
            }
            if bytes[cursor] == b']' {
                return (elements, false);
            }
            if bytes[cursor] == b',' {
                cursor += 1;
                continue;
            }
            if bytes[cursor] == b'{' {
                match match_brace(text, cursor) {
                    Some(end) => {
                        elements.push(text[cursor..end].to_owned());
                        cursor = end;
                    }
                    None => return (elements, true),
                }
                continue;
            }
            return (elements, true);
        }
    }
}

fn ingest_ffuf_result(ing: &mut Ingest, value: &Json) -> Result<()> {
    if ing.record_budget_reached() {
        ing.charge_over_cap();
        return Ok(());
    }
    let extracted = (|| -> Result<(String, i64, i64, i64, i64, String)> {
        let url = text_field(value, "url")?;
        let status = optional_number(value, "status")?;
        let length = optional_number(value, "length")?;
        let words = optional_number(value, "words")?;
        let lines = optional_number(value, "lines")?;
        let redirect = text_field(value, "redirectlocation")?;
        Ok((url, status, length, words, lines, redirect))
    })();
    let (url, status, length, words, lines, redirect) = match extracted {
        Ok(values) => values,
        Err(_) => {
            ing.skipped += 1;
            return Ok(());
        }
    };
    let (url, host) = match scan_url(&url) {
        Some(pair) => pair,
        None => {
            ing.skipped += 1;
            return Ok(());
        }
    };
    ing.events += 1;
    ing.hosts.insert(host.clone());
    ing.urls.insert(url.clone());
    // The URL asset: host-keyed, merging url, status and length.
    let mut attributes = vec![format!(
        "url:{}",
        truncate_text(&url, MAX_SCAN_URL_ATTR_LEN)
    )];
    if status > 0 {
        attributes.push(format!("status:{status}"));
    }
    if length > 0 {
        attributes.push(format!("length:{length}"));
    }
    ing.write_asset(&host, &attributes)?;
    let detail = obj(vec![
        (
            "summary",
            s(&format!(
                "ffuf: {url} returned status {status}, {length} bytes, {words} words, {lines} lines"
            )),
        ),
        ("input", raw_field(value, "input")),
        ("redirectlocation", s(&strip_userinfo(&redirect))),
    ]);
    ing.write_finding("ffuf", &detail)?;
    Ok(())
}

fn ingest_ffuf(ing: &mut Ingest, text: &str) -> Result<()> {
    if !text.trim_start().starts_with('{') {
        return Err("the report is not a JSON object; ffuf-json output starts with '{'".to_owned());
    }
    match crate::parse_within(text, MAX_SCAN_REPORT_BYTES) {
        Ok(parsed) => match parsed.get("results") {
            Ok(Arr(items)) => {
                for item in items {
                    ingest_ffuf_result(ing, item)?;
                }
            }
            Ok(Null) | Err(_) => {}
            Ok(_) => {
                // "results" is not an array: the ARTEX walk refuses it as
                // a truncation, keeping what it read (nothing).
                ing.truncated = true;
            }
        },
        Err(_) => {
            // The file is cut short or otherwise malformed: the recovery
            // pass keeps the complete results read before the break.
            let (elements, cut) = ffuf_results_recovery(text);
            if cut {
                ing.truncated = true;
            }
            for element in elements {
                match crate::parse_within(&element, MAX_SCAN_REPORT_BYTES) {
                    Ok(value) => ingest_ffuf_result(ing, &value)?,
                    Err(_) => ing.truncated = true,
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The tool: ingest_scan_report. The report path is relative to the
// session data root; the format selects the parser; every row the report
// yields carries the source digest, the parser name and the arrival time.
// ---------------------------------------------------------------------------

pub(super) fn ingest_scan_report(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let format = required_str(args, "format")?;
    if !SCAN_FORMATS.contains(&format.as_str()) {
        return Err("format must be one of nmap-xml, nuclei-jsonl, httpx-jsonl, ffuf-json".to_owned());
    }
    let path = required_str(args, "path")?;
    let scope_id = match plist::opt_str(args, "scope_id")? {
        Some(scope_id) if !scope_id.is_empty() => Some(scope_id.to_owned()),
        _ => None,
    };
    let report = resolve_report_path(&path)?;
    let report_str = report
        .to_str()
        .ok_or_else(|| format!("the report path {path:?} carries non-text bytes"))?;
    let bytes = plist::read_bytes(report_str, MAX_SCAN_REPORT_BYTES)?;
    let source_digest = plist::sha256(&bytes);
    let text =
        String::from_utf8(bytes).map_err(|_| format!("the report {path:?} is not valid UTF-8"))?;
    let parser = parser_for(&format);
    let mut ing = Ingest::new(&object_id, scope_id, source_digest, parser)?;
    match format.as_str() {
        "nmap-xml" => ingest_nmap(&mut ing, &text)?,
        "nuclei-jsonl" => ingest_jsonl(&mut ing, &text, ingest_nuclei_line)?,
        "httpx-jsonl" => ingest_jsonl(&mut ing, &text, ingest_httpx_line)?,
        _ => ingest_ffuf(&mut ing, &text)?,
    }
    let after = load(&object_id)?;
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("present", Bool(after.present)),
        ("format", s(&format)),
        ("parser", s(parser)),
        ("source_digest", s(&ing.source_digest)),
        ("hosts", n_u64(ing.hosts.len() as u64)),
        ("ports", n_u64(ing.open_ports as u64)),
        ("urls", n_u64(ing.urls.len() as u64)),
        ("events", n_u64(ing.events as u64)),
        (
            "assets",
            obj(vec![
                ("added", n_u64(ing.assets_added as u64)),
                ("skipped", n_u64(ing.assets_skipped as u64)),
            ]),
        ),
        (
            "findings",
            obj(vec![
                ("added", n_u64(ing.findings_added as u64)),
                ("skipped", n_u64(ing.findings_skipped as u64)),
            ]),
        ),
        ("skipped", n_u64(ing.skipped as u64)),
        ("oversized_lines", n_u64(ing.oversized_lines as u64)),
        ("over_cap", n_u64(ing.over_cap as u64)),
        ("truncated", Bool(ing.truncated)),
        ("chain", after.chain_view()),
    ]))
}