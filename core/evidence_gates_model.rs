//! Typed confirmation of one finding from already captured evidence.
//!
//! A finding is accepted only when a baseline observation, a check observation,
//! and a computed response diff all hold, and each of those is stored with a
//! digest and an excerpt. The model performs no I/O. It never sends a request,
//! runs a payload, or opens a socket.

pub const MAX_ENTRIES: usize = 256;
pub const MAX_BODY: usize = 8192;
pub const MAX_EXCERPT: usize = 512;
pub const MAX_FINDING: usize = 128;
pub const MAX_CANARY: usize = 128;
pub const MAX_ID: usize = 64;
pub const MAX_LIST: usize = 100;
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const LIVE_REFUSAL: &str = "This tool records already captured evidence. It does not send requests, run a payload, open a shell, or attack a host.";

fn digest_bytes(bytes: &[u8]) -> String {
    sha256(bytes)
}

fn sha256(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h = [0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let blocks = (bytes.len() + 9 + 63) / 64;
    for block in 0..blocks {
        let mut data = [0u8; 64];
        for (i, byte) in data.iter_mut().enumerate() {
            let index = block * 64 + i;
            *byte = if index < bytes.len() {
                bytes[index]
            } else if index == bytes.len() {
                0x80
            } else if index >= blocks * 64 - 8 {
                ((bytes.len() as u64 * 8) >> ((blocks * 64 - 1 - index) * 8)) as u8
            } else {
                0
            };
        }
        let mut words = [0u32; 64];
        for i in 0..16 {
            words[i] = u32::from_be_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let small = words[i - 15].rotate_right(7) ^ words[i - 15].rotate_right(18) ^ (words[i - 15] >> 3);
            let large = words[i - 2].rotate_right(17) ^ words[i - 2].rotate_right(19) ^ (words[i - 2] >> 10);
            words[i] = words[i - 16].wrapping_add(small).wrapping_add(words[i - 7]).wrapping_add(large);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut x] = h;
        for i in 0..64 {
            let first = x
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(words[i]);
            let second = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add((a & b) ^ (a & c) ^ (b & c));
            x = g;
            g = f;
            f = e;
            e = d.wrapping_add(first);
            d = c;
            c = b;
            b = a;
            a = first.wrapping_add(second);
        }
        for (i, word) in [a, b, c, d, e, f, g, x].iter().enumerate() {
            h[i] = h[i].wrapping_add(*word);
        }
    }
    h.iter().map(|word| format!("{word:08x}")).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Confirm,
    List,
    Show,
}

pub fn parse_action(value: &str) -> Result<Action, String> {
    match value {
        "confirm" => Ok(Action::Confirm),
        "list" => Ok(Action::List),
        "show" => Ok(Action::Show),
        "send" | "fetch" | "request" | "exploit" | "shell" | "payload" | "execute" | "attack" | "replay" => Err(LIVE_REFUSAL.into()),
        _ => Err("Choose confirm, list or show.".into()),
    }
}

pub fn read_only(action: &str) -> bool {
    matches!(action, "list" | "show")
}

/// Same branch `permissions::stands_down` uses for a tool that is not web
/// search and not a catalog query, when no written review rule and no
/// per-connection ask override applies. YOLO stands down, including for a
/// mutating confirm. Limited stands down only for a read.
pub fn stands_down(mode: &str, read_only_call: bool) -> bool {
    match mode {
        "yolo" => true,
        "limited" => read_only_call,
        _ => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capture {
    pub body: String,
    pub excerpt: String,
    pub digest: String,
    pub status: Option<u16>,
    pub header_digest: String,
    pub request_digest: String,
    pub response_digest: String,
    pub traffic_id: String,
}

impl Capture {
    pub fn from_body(body: &str) -> Self {
        Self {
            body: body.to_string(),
            excerpt: String::new(),
            digest: String::new(),
            status: None,
            header_digest: String::new(),
            request_digest: String::new(),
            response_digest: String::new(),
            traffic_id: String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficRecord {
    pub id: String,
    pub request_digest: String,
    pub response_digest: String,
    pub status: Option<u16>,
    pub excerpt: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmRequest {
    pub finding: String,
    pub baseline: Option<Capture>,
    pub check: Option<Capture>,
    pub control: Option<Capture>,
    pub canary: String,
    pub claimed_diff: String,
    pub live: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub finding: String,
    pub baseline_digest: String,
    pub baseline_excerpt: String,
    pub baseline_status: String,
    pub baseline_header: String,
    pub check_digest: String,
    pub check_excerpt: String,
    pub check_status: String,
    pub check_header: String,
    pub diff_digest: String,
    pub diff_excerpt: String,
    pub attributes: Vec<String>,
    pub baseline_request: String,
    pub check_request: String,
}

impl Accepted {
    fn canonical(&self) -> String {
        [
            field(&self.finding),
            field(&self.baseline_digest),
            field(&self.baseline_excerpt),
            field(&self.baseline_status),
            field(&self.baseline_header),
            field(&self.check_digest),
            field(&self.check_excerpt),
            field(&self.check_status),
            field(&self.check_header),
            field(&self.diff_digest),
            field(&self.diff_excerpt),
            field(&self.attributes.join(",")),
            field(&self.baseline_request),
            field(&self.check_request),
        ]
        .join("\u{1}")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    pub previous: String,
    pub digest: String,
    pub accepted: Accepted,
}

impl Entry {
    pub fn compute_digest(&self) -> String {
        let material = format!("{}\u{1}{}\u{1}{}", self.seq, self.previous, self.accepted.canonical());
        digest_bytes(material.as_bytes())
    }

    pub fn id(&self) -> String {
        self.digest.chars().take(12).collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Integrity {
    pub entries: usize,
    pub verified_entries: usize,
    pub broken_at: Option<u64>,
}

impl Integrity {
    pub fn status(&self) -> &'static str {
        if self.broken_at.is_none() { "ok" } else { "broken" }
    }

    pub fn verified(&self) -> bool {
        self.broken_at.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Bound {
    body: String,
    excerpt: String,
    digest: String,
    status: Option<u16>,
    header_digest: String,
    request_digest: String,
}

pub fn push(entries: &mut Vec<Entry>, request: &ConfirmRequest, traffic: &[TrafficRecord]) -> Result<Entry, String> {
    if entries.len() >= MAX_ENTRIES {
        return Err(format!("The evidence journal already holds {MAX_ENTRIES} confirmations"));
    }
    let integrity = fold(entries).1;
    if !integrity.verified() {
        let at = integrity.broken_at.unwrap_or(0);
        return Err(format!("The evidence journal chain stops agreeing at entry {at}; the confirmation was not stored"));
    }
    let accepted = evaluate(request, traffic)?;
    let seq = entries.last().map(|entry| entry.seq + 1).unwrap_or(1);
    let previous = entries.last().map(|entry| entry.digest.clone()).unwrap_or_else(|| GENESIS.to_string());
    let mut entry = Entry { seq, previous, digest: String::new(), accepted };
    entry.digest = entry.compute_digest();
    entries.push(entry.clone());
    Ok(entry)
}

pub fn evaluate(request: &ConfirmRequest, traffic: &[TrafficRecord]) -> Result<Accepted, String> {
    if request.live {
        return Err(LIVE_REFUSAL.into());
    }
    let finding = request.finding.trim();
    if finding.is_empty() || finding.len() > MAX_FINDING || finding.chars().any(|ch| ch == '\0' || ch == '\u{1}') {
        return Err(format!("Finding must contain 1–{MAX_FINDING} bytes"));
    }
    let canary = request.canary.trim();
    if canary.len() > MAX_CANARY || canary.chars().any(|ch| ch == '\0' || ch == '\u{1}') {
        return Err(format!("Canary must contain at most {MAX_CANARY} bytes"));
    }
    let baseline = bind("Baseline", request.baseline.as_ref(), traffic)?;
    let check = bind("Check", request.check.as_ref(), traffic)?;
    let control = match &request.control {
        Some(capture) => Some(bind("Control", Some(capture), traffic)?),
        None => None,
    };
    if !canary.is_empty() && (baseline.body.contains(canary) || !check.body.contains(canary) || control.as_ref().is_some_and(|item| item.body.contains(canary))) {
        return Err("Canary was not absent from the baseline and present only in the check".into());
    }
    if same(&baseline, &check) {
        return Err("The baseline and the check are equal, so the response diff is empty".into());
    }
    let mut attributes = raw_attributes(&baseline, &check);
    if let Some(control) = &control {
        let unstable = raw_attributes(&baseline, control);
        attributes.retain(|name| !unstable.iter().any(|other| other == name));
    }
    if !canary.is_empty() {
        attributes.push("canary".into());
    }
    if attributes.is_empty() {
        return Err("Response diff is empty".into());
    }
    let diff_excerpt = attributes.join(",");
    if !request.claimed_diff.is_empty() && request.claimed_diff != diff_excerpt {
        return Err("Claimed diff does not match the captured observations".into());
    }
    let diff_digest = digest_bytes(diff_excerpt.as_bytes());
    Ok(Accepted {
        finding: finding.to_string(),
        baseline_digest: baseline.digest,
        baseline_excerpt: baseline.excerpt,
        baseline_status: status_text(baseline.status),
        baseline_header: baseline.header_digest,
        check_digest: check.digest,
        check_excerpt: check.excerpt,
        check_status: status_text(check.status),
        check_header: check.header_digest,
        diff_digest,
        diff_excerpt,
        attributes,
        baseline_request: baseline.request_digest,
        check_request: check.request_digest,
    })
}

pub fn fold(entries: &[Entry]) -> (Vec<Entry>, Integrity) {
    let mut verified = 0usize;
    let mut broken_at = None;
    let mut previous = GENESIS.to_string();
    let mut expect = 1u64;
    for entry in entries {
        let sound = entry.seq == expect
            && entry.previous == previous
            && entry.digest == entry.compute_digest()
            && is_hex64(&entry.accepted.baseline_digest)
            && is_hex64(&entry.accepted.check_digest)
            && is_hex64(&entry.accepted.diff_digest)
            && !entry.accepted.baseline_excerpt.is_empty()
            && !entry.accepted.check_excerpt.is_empty()
            && !entry.accepted.diff_excerpt.is_empty()
            && !entry.accepted.attributes.is_empty();
        if !sound {
            broken_at = Some(entry.seq);
            break;
        }
        verified += 1;
        previous = entry.digest.clone();
        expect += 1;
    }
    let kept = entries.iter().take(verified).cloned().collect();
    (kept, Integrity { entries: entries.len(), verified_entries: verified, broken_at })
}

pub fn write_entry(entry: &Entry) -> String {
    format!("{}\u{1}{}\u{1}{}\u{1}{}", entry.seq, entry.previous, entry.digest, entry.accepted.canonical())
}

pub fn read_entry(text: &str) -> Result<Entry, String> {
    let parts: Vec<&str> = text.split('\u{1}').collect();
    if parts.len() != 17 {
        return Err("Broken evidence record".into());
    }
    let seq: u64 = parts[0].parse().map_err(|_| "Broken evidence record")?;
    let previous = parts[1].to_string();
    let digest = parts[2].to_string();
    if !is_hex64(&previous) && previous != GENESIS || !is_hex64(&digest) {
        return Err("Broken evidence record".into());
    }
    let values = parts[3..].iter().map(|part| parse_field(part)).collect::<Result<Vec<_>, _>>()?;
    let attributes = if values[11].is_empty() {
        Vec::new()
    } else {
        values[11].split(',').map(str::to_string).collect()
    };
    Ok(Entry {
        seq,
        previous,
        digest,
        accepted: Accepted {
            finding: values[0].clone(),
            baseline_digest: values[1].clone(),
            baseline_excerpt: values[2].clone(),
            baseline_status: values[3].clone(),
            baseline_header: values[4].clone(),
            check_digest: values[5].clone(),
            check_excerpt: values[6].clone(),
            check_status: values[7].clone(),
            check_header: values[8].clone(),
            diff_digest: values[9].clone(),
            diff_excerpt: values[10].clone(),
            attributes,
            baseline_request: values[12].clone(),
            check_request: values[13].clone(),
        },
    })
}

fn bind(side: &str, capture: Option<&Capture>, traffic: &[TrafficRecord]) -> Result<Bound, String> {
    let Some(capture) = capture else {
        return Err(format!("{side} observation is missing"));
    };
    let traffic_id = capture.traffic_id.trim();
    let record = if traffic_id.is_empty() {
        None
    } else {
        if traffic_id.len() > MAX_ID || traffic_id.chars().any(|ch| ch == '\0' || ch == '\u{1}') {
            return Err(format!("{side} traffic id must contain 1–{MAX_ID} bytes"));
        }
        Some(traffic.iter().find(|row| row.id == traffic_id).ok_or_else(|| {
            format!("{side} observation is missing: no captured traffic has the id {traffic_id}")
        })?)
    };
    if let Some(record) = record {
        if !is_hex64(&record.response_digest) {
            return Err(format!("{side} observation is missing: the traffic record has no response digest"));
        }
    }
    let body = if !capture.body.is_empty() {
        capture.body.clone()
    } else if let Some(record) = record {
        if !record.excerpt.is_empty() {
            record.excerpt.clone()
        } else if !capture.excerpt.is_empty() {
            capture.excerpt.clone()
        } else {
            return Err(format!("{side} observation is missing: the traffic record has a digest and no excerpt"));
        }
    } else if !capture.excerpt.is_empty() {
        capture.excerpt.clone()
    } else {
        return Err(format!("{side} observation is missing"));
    };
    if body.len() > MAX_BODY || body.contains('\0') || body.contains('\u{1}') {
        return Err(format!("{side} observation must contain 1–{MAX_BODY} bytes"));
    }
    let digest = digest_bytes(body.as_bytes());
    if let Some(record) = record {
        if record.response_digest != digest {
            return Err(format!("{side} captured bytes do not match the traffic response digest"));
        }
    }
    if !capture.digest.is_empty() && (!is_hex64(&capture.digest) || capture.digest != digest) {
        return Err(format!("{side} stored digest does not match the captured bytes"));
    }
    if !capture.response_digest.is_empty() && (!is_hex64(&capture.response_digest) || capture.response_digest != digest) {
        return Err(format!("{side} response digest does not match the captured bytes"));
    }
    let excerpt = if capture.excerpt.is_empty() {
        bounded_prefix(&body, MAX_EXCERPT)
    } else if capture.excerpt.len() > MAX_EXCERPT || !body.contains(&capture.excerpt) {
        return Err(format!("{side} excerpt is not present in the captured bytes"));
    } else {
        capture.excerpt.clone()
    };
    if excerpt.is_empty() {
        return Err(format!("{side} observation is missing"));
    }
    let status = match (capture.status, record.and_then(|row| row.status)) {
        (Some(left), Some(right)) if left != right => {
            return Err(format!("{side} status does not match the traffic record"));
        }
        (Some(left), _) => Some(left),
        (None, right) => right,
    };
    if let Some(status) = status {
        if !(100..600).contains(&status) {
            return Err(format!("{side} status must be from 100 to 599"));
        }
    }
    let header_digest = if capture.header_digest.is_empty() {
        String::new()
    } else if !is_hex64(&capture.header_digest) {
        return Err(format!("{side} header digest must be 64 hex characters"));
    } else {
        capture.header_digest.clone()
    };
    let request_digest = match (capture.request_digest.as_str(), record.map(|row| row.request_digest.as_str()).unwrap_or("")) {
        ("", "") => String::new(),
        ("", stored) => {
            if !is_hex64(stored) {
                return Err(format!("{side} request digest must be 64 hex characters"));
            }
            stored.to_string()
        }
        (supplied, "") => {
            if !is_hex64(supplied) {
                return Err(format!("{side} request digest must be 64 hex characters"));
            }
            supplied.to_string()
        }
        (supplied, stored) => {
            if !is_hex64(supplied) || supplied != stored {
                return Err(format!("{side} request digest does not match the traffic record"));
            }
            supplied.to_string()
        }
    };
    Ok(Bound { body, excerpt, digest, status, header_digest, request_digest })
}

fn raw_attributes(left: &Bound, right: &Bound) -> Vec<String> {
    let mut out = Vec::new();
    if let (Some(left_status), Some(right_status)) = (left.status, right.status) {
        if left_status != right_status {
            out.push("status".into());
        }
    }
    if !left.header_digest.is_empty() && !right.header_digest.is_empty() && left.header_digest != right.header_digest {
        out.push("header".into());
    }
    if left.digest != right.digest {
        out.push("body".into());
    }
    if left.body.len() != right.body.len() {
        out.push("length".into());
    }
    out
}

fn same(left: &Bound, right: &Bound) -> bool {
    left.digest == right.digest && left.status == right.status && left.header_digest == right.header_digest
}

fn status_text(status: Option<u16>) -> String {
    status.map(|value| value.to_string()).unwrap_or_default()
}

fn is_hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn bounded_prefix(body: &str, max: usize) -> String {
    if body.len() <= max {
        return body.to_string();
    }
    let mut end = max;
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    body[..end].to_string()
}

fn field(text: &str) -> String {
    let encoded = encode(text);
    format!("{}:{}", encoded.len(), encoded)
}

fn encode(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\u{1}' => out.push_str("\\u"),
            _ => out.push(ch),
        }
    }
    out
}

fn parse_field(raw: &str) -> Result<String, String> {
    let (len_text, encoded) = raw.split_once(':').ok_or("Broken evidence record")?;
    let len: usize = len_text.parse().map_err(|_| "Broken evidence record")?;
    if encoded.len() != len {
        return Err("Broken evidence record".into());
    }
    decode(encoded)
}

fn decode(encoded: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut chars = encoded.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('u') => out.push('\u{1}'),
            _ => return Err("Broken evidence record".into()),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(baseline: &str, check: &str) -> ConfirmRequest {
        ConfirmRequest {
            finding: "gate-finding".into(),
            baseline: Some(Capture::from_body(baseline)),
            check: Some(Capture::from_body(check)),
            control: None,
            canary: String::new(),
            claimed_diff: String::new(),
            live: false,
        }
    }

    #[test]
    fn accept_when_all_three_gates_hold() {
        let mut sample = request("hello stable page", "hello stable page ERROR marker");
        sample.baseline.as_mut().unwrap().excerpt = "stable page".into();
        sample.baseline.as_mut().unwrap().status = Some(200);
        sample.check.as_mut().unwrap().excerpt = "ERROR marker".into();
        sample.check.as_mut().unwrap().status = Some(500);
        sample.baseline.as_mut().unwrap().digest = digest_bytes(b"hello stable page");
        let accepted = evaluate(&sample, &[]).unwrap();
        assert_eq!(accepted.baseline_digest, digest_bytes(b"hello stable page"));
        assert_eq!(accepted.check_digest, digest_bytes(b"hello stable page ERROR marker"));
        assert_eq!(accepted.baseline_excerpt, "stable page");
        assert_eq!(accepted.check_excerpt, "ERROR marker");
        assert!(accepted.attributes.iter().any(|item| item == "body"));
        assert!(accepted.attributes.iter().any(|item| item == "status"));
        assert_eq!(accepted.diff_digest, digest_bytes(accepted.diff_excerpt.as_bytes()));
        assert!(!accepted.diff_excerpt.is_empty());
        let mut entries = Vec::new();
        let stored = push(&mut entries, &sample, &[]).unwrap();
        assert_eq!(stored.accepted, accepted);
        let line = write_entry(&stored);
        let read = read_entry(&line).unwrap();
        assert_eq!(read.digest, stored.digest);
        assert_eq!(read.accepted.baseline_digest, accepted.baseline_digest);
        assert_eq!(read.accepted.check_excerpt, "ERROR marker");
        let (kept, integrity) = fold(&entries);
        assert!(integrity.verified());
        assert_eq!(kept.len(), 1);
    }

    #[test]
    fn reject_when_the_diff_is_empty_or_the_observations_are_equal() {
        let equal = request("same page", "same page");
        let error = evaluate(&equal, &[]).unwrap_err();
        assert!(error.contains("equal") && error.contains("empty"), "{error}");
        let mut claimed = equal.clone();
        claimed.claimed_diff = "they differ".into();
        let error = evaluate(&claimed, &[]).unwrap_err();
        assert!(error.contains("equal") || error.contains("empty"), "{error}");
        let mut moving = request("alpha", "alpha BETA");
        moving.control = Some(Capture::from_body("alpha OTHER"));
        let error = evaluate(&moving, &[]).unwrap_err();
        assert!(error.contains("empty"), "{error}");
        let mut mismatch = request("alpha", "alpha BETA");
        mismatch.claimed_diff = "no change".into();
        let error = evaluate(&mismatch, &[]).unwrap_err();
        assert!(error.contains("does not match"), "{error}");
    }

    #[test]
    fn reject_when_the_baseline_is_missing() {
        let mut missing = request("unused", "check page");
        missing.baseline = None;
        let error = evaluate(&missing, &[]).unwrap_err();
        assert!(error.contains("Baseline") && error.contains("missing"), "{error}");
        let mut empty = request("", "check page");
        empty.baseline.as_mut().unwrap().body.clear();
        let error = evaluate(&empty, &[]).unwrap_err();
        assert!(error.contains("Baseline") && error.contains("missing"), "{error}");
        let mut cited = request("check page", "check page changed");
        cited.baseline = Some(Capture { traffic_id: "missing-row".into(), ..Capture::from_body("") });
        let error = evaluate(&cited, &[]).unwrap_err();
        assert!(error.contains("Baseline") && error.contains("missing"), "{error}");
    }

    #[test]
    fn refuse_live_attack_actions() {
        for action in ["send", "fetch", "request", "exploit", "shell", "payload", "execute", "attack", "replay"] {
            let error = parse_action(action).unwrap_err();
            assert!(error.contains("does not send"), "{action}: {error}");
        }
        let mut live = request("baseline", "baseline changed");
        live.live = true;
        let error = evaluate(&live, &[]).unwrap_err();
        assert!(error.contains("does not send"), "{error}");
        assert!(parse_action("confirm").is_ok());
    }

    #[test]
    fn yolo_stands_down_is_true_for_a_mutating_confirm() {
        assert!(!read_only("confirm"));
        assert!(read_only("list"));
        assert!(stands_down("yolo", false));
        assert!(stands_down("yolo", true));
        assert!(!stands_down("review", false));
        assert!(!stands_down("limited", false));
        assert!(stands_down("limited", true));
    }

    #[test]
    fn a_status_change_remains_when_the_body_also_moves_in_the_control() {
        let mut sample = request("ok", "ok changed");
        sample.baseline.as_mut().unwrap().status = Some(200);
        sample.check.as_mut().unwrap().status = Some(500);
        let mut control = Capture::from_body("ok noise");
        control.status = Some(200);
        sample.control = Some(control);
        let accepted = evaluate(&sample, &[]).unwrap();
        assert_eq!(accepted.attributes, vec!["status".to_string()]);
    }

    #[test]
    fn a_canary_on_the_captured_bytes_confirms_when_the_body_is_unstable() {
        let mut sample = request("page", "page CANARY");
        sample.canary = "CANARY".into();
        sample.control = Some(Capture::from_body("page noise"));
        let accepted = evaluate(&sample, &[]).unwrap();
        assert_eq!(accepted.attributes, vec!["canary".to_string()]);
        sample.control = Some(Capture::from_body("page CANARY too"));
        let error = evaluate(&sample, &[]).unwrap_err();
        assert!(error.contains("Canary"), "{error}");
    }

    #[test]
    fn a_traffic_record_digest_must_match_the_captured_bytes() {
        let body = "recorded response";
        let digest = digest_bytes(body.as_bytes());
        let traffic = vec![TrafficRecord {
            id: "row-1".into(),
            request_digest: digest_bytes(b"GET /").to_string(),
            response_digest: digest.clone(),
            status: Some(200),
            excerpt: body.into(),
        }];
        let mut sample = request("recorded response", "recorded response DIFF");
        sample.baseline = Some(Capture { traffic_id: "row-1".into(), ..Capture::from_body("") });
        let accepted = evaluate(&sample, &traffic).unwrap();
        assert_eq!(accepted.baseline_digest, digest);
        assert_eq!(accepted.baseline_excerpt, body);
        let mut wrong = sample.clone();
        wrong.baseline = Some(Capture {
            traffic_id: "row-1".into(),
            body: "other bytes".into(),
            ..Capture::from_body("")
        });
        let error = evaluate(&wrong, &traffic).unwrap_err();
        assert!(error.contains("do not match"), "{error}");
    }
}
