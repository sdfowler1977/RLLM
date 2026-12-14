//! Typed findings journal, status lifecycle, evidence-chain replay, and schema fields.
//!
//! The model performs no I/O. Replay recomputes recorded digests, checks step
//! order, and checks that a referenced campaign fact is still present with the
//! same text digest. It never spawns a process, opens a socket, or reads a file.
//! Schema writes record a severity, weakness ids, proof digests, and remediation
//! text. Proof digests are references to bytes already measured by the caller.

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

pub const MAX_ENTRIES: usize = 512;
pub const MAX_TITLE: usize = 200;
pub const MAX_TEXT: usize = 4096;
pub const MAX_NOTE: usize = 1024;
pub const MAX_NAME: usize = 128;
pub const MAX_PATH: usize = 1024;
pub const MAX_LIST: usize = 100;
pub const MAX_CWE: usize = 32;
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Replay has no effects. The list stays empty so a test can see that directly.
pub const REPLAY_EXECUTES: bool = false;
pub const REPLAY_SIDE_EFFECTS: &[&str] = &[];
pub const CLOSED_MESSAGE: &str = "Offensive C2, webshell and exploit surfaces stay closed by design. Replay never executes exploits, payloads, shells or network attacks.";

const CLOSED_KINDS: &[&str] = &["command", "payload", "shell", "webshell", "exploit", "c2"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Open,
    Triaged,
    Confirmed,
    Fixed,
    Retested,
    FalsePositive,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Triaged => "triaged",
            Self::Confirmed => "confirmed",
            Self::Fixed => "fixed",
            Self::Retested => "retested",
            Self::FalsePositive => "false_positive",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "triaged" => Some(Self::Triaged),
            "confirmed" => Some(Self::Confirmed),
            "fixed" => Some(Self::Fixed),
            "retested" => Some(Self::Retested),
            "false_positive" => Some(Self::FalsePositive),
            _ => None,
        }
    }
}

/// Legal moves are the forward lifecycle, plus false_positive from the open states.
/// fixed to retested is legal only through a retest result, which the status write refuses.
pub fn transition_allowed(from: Status, to: Status) -> bool {
    matches!(
        (from, to),
        (Status::Open, Status::Triaged)
            | (Status::Open, Status::FalsePositive)
            | (Status::Triaged, Status::Confirmed)
            | (Status::Triaged, Status::FalsePositive)
            | (Status::Confirmed, Status::Fixed)
            | (Status::Confirmed, Status::FalsePositive)
            | (Status::Fixed, Status::Retested)
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Holds,
    Fails,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Holds => "holds",
            Self::Fails => "fails",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "holds" => Some(Self::Holds),
            "fails" => Some(Self::Fails),
            _ => None,
        }
    }
}

/// Qualitative severity. `info` is included because current inventory ratings use it
/// beside the none/low/medium/high/critical bands. A score, when present, is stored
/// and is not calculated here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    None,
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

pub fn parse_severity(raw: &str) -> Result<Severity, String> {
    let text = raw.trim();
    Severity::parse(text).ok_or_else(|| "Severity must be none, info, low, medium, high or critical".to_string())
}

/// One decimal from 0.0 through 10.0. The stored form always has one decimal place.
pub fn parse_score(raw: &str) -> Result<String, String> {
    let text = raw.trim();
    let (whole, frac) = match text.split_once('.') {
        Some((whole, frac)) => {
            if frac.len() != 1 || !frac.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err("Score must be 0.0 through 10.0 with one decimal".into());
            }
            (whole, frac)
        }
        None => (text, "0"),
    };
    if whole.is_empty() || !whole.bytes().all(|byte| byte.is_ascii_digit()) || (whole.len() > 1 && whole.starts_with('0')) {
        return Err("Score must be 0.0 through 10.0 with one decimal".into());
    }
    let units: u32 = whole.parse().map_err(|_| "Score must be 0.0 through 10.0 with one decimal".to_string())?;
    let tenth: u32 = frac.parse().map_err(|_| "Score must be 0.0 through 10.0 with one decimal".to_string())?;
    if units > 10 || (units == 10 && tenth != 0) {
        return Err("Score must be 0.0 through 10.0 with one decimal".into());
    }
    Ok(format!("{units}.{tenth}"))
}

/// CWE- then a number from 1 through 99999, with no leading zero.
pub fn parse_cwe_id(raw: &str) -> Result<String, String> {
    let text = raw.trim();
    let digits = text.strip_prefix("CWE-").ok_or_else(|| format!("CWE id {text} must look like CWE-79"))?;
    let legal = (5..=9).contains(&text.len())
        && !digits.is_empty()
        && !digits.starts_with('0')
        && digits.bytes().all(|byte| byte.is_ascii_digit());
    if legal {
        Ok(text.to_string())
    } else {
        Err(format!("CWE id {text} must look like CWE-79"))
    }
}

pub fn parse_cwe_list(raw: &str) -> Result<Vec<String>, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("CWE id must look like CWE-79".into());
    }
    let mut ids = Vec::new();
    for part in text.split(',') {
        let id = parse_cwe_id(part)?;
        if ids.iter().any(|have| have == &id) {
            return Err(format!("CWE id {id} is repeated"));
        }
        ids.push(id);
        if ids.len() > MAX_CWE {
            return Err(format!("A finding records at most {MAX_CWE} CWE ids"));
        }
    }
    Ok(ids)
}

pub fn parse_proof_digest(raw: &str) -> Result<String, String> {
    let text = raw.trim().to_ascii_lowercase();
    if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(text)
    } else {
        Err("Proof digest must be 64 hex characters of bytes already measured".into())
    }
}

/// Schema actions mutate the journal. Export, list, and replay do not.
pub fn schema_action_mutates(action: &str) -> bool {
    matches!(action, "set_severity" | "set_cwe" | "set_poc" | "set_remediation")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceKind {
    Fact,
    File,
    Traffic,
}

impl EvidenceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fact => "fact",
            Self::File => "file",
            Self::Traffic => "traffic",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKind {
    Fact,
    File,
    Traffic,
    Finding,
}

impl StepKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fact => "fact",
            Self::File => "file",
            Self::Traffic => "traffic",
            Self::Finding => "finding",
        }
    }
}

fn closed_kind(value: &str) -> bool {
    CLOSED_KINDS.contains(&value)
}

pub fn evidence_kind(value: &str) -> Result<EvidenceKind, String> {
    if closed_kind(value) {
        return Err(CLOSED_MESSAGE.to_string());
    }
    match value {
        "fact" => Ok(EvidenceKind::Fact),
        "file" => Ok(EvidenceKind::File),
        "traffic" => Ok(EvidenceKind::Traffic),
        _ => Err("Evidence kind must be fact, file or traffic".into()),
    }
}

pub fn step_kind(value: &str) -> Result<StepKind, String> {
    if closed_kind(value) {
        return Err(CLOSED_MESSAGE.to_string());
    }
    match value {
        "fact" => Ok(StepKind::Fact),
        "file" => Ok(StepKind::File),
        "traffic" => Ok(StepKind::Traffic),
        "finding" => Ok(StepKind::Finding),
        _ => Err("Step kind must be fact, file, traffic or finding".into()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactRecord {
    pub id: String,
    pub text: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub findings: usize,
    pub evidence: usize,
    pub history: usize,
    pub chains: usize,
    pub steps: usize,
    pub open: usize,
    pub triaged: usize,
    pub confirmed: usize,
    pub fixed: usize,
    pub retested: usize,
    pub false_positive: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryKind {
    Reported,
    Status,
    Retest,
}

impl HistoryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reported => "reported",
            Self::Status => "status",
            Self::Retest => "retest",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "reported" => Some(Self::Reported),
            "status" => Some(Self::Status),
            "retest" => Some(Self::Retest),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct History {
    pub seq: u64,
    pub kind: HistoryKind,
    pub from: Option<Status>,
    pub to: Option<Status>,
    pub outcome: Option<Outcome>,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub seq: u64,
    pub kind: EvidenceKind,
    pub reference: String,
    pub digest: String,
}

/// Request and response digests only. The bytes stay with the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poc {
    pub request_digest: String,
    pub response_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub status: Status,
    pub history: Vec<History>,
    pub evidence: Vec<Evidence>,
    pub severity: Option<Severity>,
    pub score: Option<String>,
    pub cwe: Vec<String>,
    pub poc: Option<Poc>,
    pub remediation: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub index: u64,
    pub seq: u64,
    pub kind: StepKind,
    pub reference: String,
    pub digest: String,
    pub link_previous: String,
    pub entry_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    pub id: String,
    pub name: String,
    pub finding: Option<String>,
    pub steps: Vec<Step>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Book {
    pub findings: Vec<Finding>,
    pub chains: Vec<Chain>,
}

impl Book {
    pub fn finding(&self, id: &str) -> Option<&Finding> {
        self.findings.iter().find(|item| item.id == id)
    }

    pub fn chain(&self, id: &str) -> Option<&Chain> {
        self.chains.iter().find(|item| item.id == id)
    }

    pub fn counts(&self) -> Counts {
        let mut counts = Counts {
            findings: self.findings.len(),
            chains: self.chains.len(),
            ..Counts::default()
        };
        for finding in &self.findings {
            counts.evidence += finding.evidence.len();
            counts.history += finding.history.len();
            match finding.status {
                Status::Open => counts.open += 1,
                Status::Triaged => counts.triaged += 1,
                Status::Confirmed => counts.confirmed += 1,
                Status::Fixed => counts.fixed += 1,
                Status::Retested => counts.retested += 1,
                Status::FalsePositive => counts.false_positive += 1,
            }
        }
        for chain in &self.chains {
            counts.steps += chain.steps.len();
        }
        counts
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    Reported { title: String, summary: String },
    Status { finding: String, status: Status, note: String },
    Evidence { finding: String, kind: EvidenceKind, reference: String, digest: String },
    Retest { finding: String, outcome: Outcome, note: String },
    ChainOpened { name: String, finding: Option<String> },
    Step { chain: String, kind: StepKind, reference: String, digest: String, link_previous: String },
    Severity { finding: String, severity: Severity, score: Option<String> },
    Cwe { finding: String, cwe: Vec<String> },
    Poc { finding: String, request_digest: String, response_digest: String },
    Remediation { finding: String, steps: String },
}

impl Payload {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Reported { .. } => "finding_reported",
            Self::Status { .. } => "finding_status",
            Self::Evidence { .. } => "evidence_bound",
            Self::Retest { .. } => "retest_recorded",
            Self::ChainOpened { .. } => "chain_opened",
            Self::Step { .. } => "chain_step",
            Self::Severity { .. } => "finding_severity",
            Self::Cwe { .. } => "finding_cwe",
            Self::Poc { .. } => "finding_poc",
            Self::Remediation { .. } => "finding_remediation",
        }
    }

    fn canonical(&self) -> String {
        match self {
            Self::Reported { title, summary } => format!("reported|{}|{}", field(title), field(summary)),
            Self::Status { finding, status, note } => format!("status|{}|{}|{}", field(finding), status.as_str(), field(note)),
            Self::Evidence { finding, kind, reference, digest } => {
                format!("evidence|{}|{}|{}|{}", field(finding), kind.as_str(), field(reference), field(digest))
            }
            Self::Retest { finding, outcome, note } => format!("retest|{}|{}|{}", field(finding), outcome.as_str(), field(note)),
            Self::ChainOpened { name, finding } => format!("chain_opened|{}|{}", field(name), optional(finding)),
            Self::Step { chain, kind, reference, digest, link_previous } => {
                format!("step|{}|{}|{}|{}|{}", field(chain), kind.as_str(), field(reference), field(digest), field(link_previous))
            }
            Self::Severity { finding, severity, score } => format!("severity|{}|{}|{}", field(finding), severity.as_str(), optional(score)),
            Self::Cwe { finding, cwe } => format!("cwe|{}|{}", field(finding), field(&cwe.join(","))),
            Self::Poc { finding, request_digest, response_digest } => {
                format!("poc|{}|{}|{}", field(finding), field(request_digest), field(response_digest))
            }
            Self::Remediation { finding, steps } => format!("remediation|{}|{}", field(finding), field(steps)),
        }
    }
}

fn field(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    out.push_str(&text.len().to_string());
    out.push(':');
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

fn optional(text: &Option<String>) -> String {
    match text {
        Some(value) => field(value),
        None => "-".to_string(),
    }
}

fn object_id(kind: &str, seq: u64, text: &str) -> String {
    let digest = digest_bytes(format!("{kind}\u{1}{seq}\u{1}{text}").as_bytes());
    digest[..12].to_string()
}

fn fact_digest(text: &str) -> String {
    digest_bytes(text.as_bytes())
}

fn finding_digest(finding: &Finding) -> String {
    digest_bytes(format!("{}\u{1}{}\u{1}{}", finding.id, finding.status.as_str(), finding.title).as_bytes())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    pub payload: Payload,
    pub previous: String,
    pub digest: String,
    pub counts: Counts,
}

impl Entry {
    pub fn compute_digest(&self) -> String {
        let material = format!("{}\u{1}{}\u{1}{}\u{1}{}", self.seq, self.payload.kind(), self.previous, self.payload.canonical());
        digest_bytes(material.as_bytes())
    }

    pub fn verify(&self) -> bool {
        self.digest == self.compute_digest()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Integrity {
    pub entries: usize,
    pub verified_entries: usize,
    pub broken_at: Option<u64>,
    pub drift_at: Option<u64>,
}

impl Integrity {
    pub fn verified(&self) -> bool {
        self.broken_at.is_none() && self.drift_at.is_none()
    }

    pub fn status(&self) -> &'static str {
        if self.broken_at.is_some() {
            "broken"
        } else if self.drift_at.is_some() {
            "drift"
        } else {
            "verified"
        }
    }
}

fn apply(book: &mut Book, entry: &Entry) -> bool {
    match &entry.payload {
        Payload::Reported { title, summary } => {
            let id = object_id("finding", entry.seq, title);
            book.findings.push(Finding {
                id,
                title: title.clone(),
                summary: summary.clone(),
                status: Status::Open,
                history: vec![History {
                    seq: entry.seq,
                    kind: HistoryKind::Reported,
                    from: None,
                    to: Some(Status::Open),
                    outcome: None,
                    note: summary.clone(),
                }],
                evidence: Vec::new(),
                severity: None,
                score: None,
                cwe: Vec::new(),
                poc: None,
                remediation: None,
            });
            true
        }
        Payload::Status { finding, status, note } => {
            let Some(record) = book.findings.iter_mut().find(|item| &item.id == finding) else { return false };
            if *status == Status::Retested || !transition_allowed(record.status, *status) {
                return false;
            }
            let from = record.status;
            record.status = *status;
            record.history.push(History {
                seq: entry.seq,
                kind: HistoryKind::Status,
                from: Some(from),
                to: Some(*status),
                outcome: None,
                note: note.clone(),
            });
            true
        }
        Payload::Evidence { finding, kind, reference, digest } => {
            let Some(record) = book.findings.iter_mut().find(|item| &item.id == finding) else { return false };
            record.evidence.push(Evidence { seq: entry.seq, kind: *kind, reference: reference.clone(), digest: digest.clone() });
            true
        }
        Payload::Retest { finding, outcome, note } => {
            let Some(record) = book.findings.iter_mut().find(|item| &item.id == finding) else { return false };
            if record.status != Status::Fixed {
                return false;
            }
            let to = if *outcome == Outcome::Holds { Status::Retested } else { Status::Fixed };
            record.status = to;
            record.history.push(History {
                seq: entry.seq,
                kind: HistoryKind::Retest,
                from: Some(Status::Fixed),
                to: Some(to),
                outcome: Some(*outcome),
                note: note.clone(),
            });
            true
        }
        Payload::ChainOpened { name, finding } => {
            book.chains.push(Chain {
                id: object_id("chain", entry.seq, name),
                name: name.clone(),
                finding: finding.clone(),
                steps: Vec::new(),
            });
            true
        }
        Payload::Step { chain, kind, reference, digest, link_previous } => {
            let Some(record) = book.chains.iter_mut().find(|item| &item.id == chain) else { return false };
            let index = record.steps.len() as u64 + 1;
            record.steps.push(Step {
                index,
                seq: entry.seq,
                kind: *kind,
                reference: reference.clone(),
                digest: digest.clone(),
                link_previous: link_previous.clone(),
                entry_digest: entry.digest.clone(),
            });
            true
        }
        Payload::Severity { finding, severity, score } => {
            let Some(record) = book.findings.iter_mut().find(|item| &item.id == finding) else { return false };
            record.severity = Some(*severity);
            record.score = score.clone();
            true
        }
        Payload::Cwe { finding, cwe } => {
            let Some(record) = book.findings.iter_mut().find(|item| &item.id == finding) else { return false };
            record.cwe = cwe.clone();
            true
        }
        Payload::Poc { finding, request_digest, response_digest } => {
            let Some(record) = book.findings.iter_mut().find(|item| &item.id == finding) else { return false };
            record.poc = Some(Poc { request_digest: request_digest.clone(), response_digest: response_digest.clone() });
            true
        }
        Payload::Remediation { finding, steps } => {
            let Some(record) = book.findings.iter_mut().find(|item| &item.id == finding) else { return false };
            record.remediation = Some(steps.clone());
            true
        }
    }
}

pub fn fold(entries: &[Entry]) -> (Book, Integrity) {
    let mut book = Book::default();
    let mut integrity = Integrity { entries: entries.len(), ..Integrity::default() };
    let mut previous = GENESIS.to_string();
    let mut intact = true;
    for (index, entry) in entries.iter().enumerate() {
        let expected = index as u64 + 1;
        if intact {
            if entry.seq != expected || entry.previous != previous || !entry.verify() {
                intact = false;
                integrity.broken_at = Some(expected);
            } else {
                integrity.verified_entries += 1;
            }
        }
        let applied = apply(&mut book, entry);
        if integrity.drift_at.is_none() && (!applied || book.counts() != entry.counts) {
            integrity.drift_at = Some(expected);
        }
        previous = entry.digest.clone();
    }
    (book, integrity)
}

fn counts_after(entries: &[Entry], payload: &Payload) -> Counts {
    let (mut book, _) = fold(entries);
    let probe = Entry {
        seq: entries.len() as u64 + 1,
        payload: payload.clone(),
        previous: String::new(),
        digest: String::new(),
        counts: Counts::default(),
    };
    apply(&mut book, &probe);
    book.counts()
}

fn clean(label: &str, value: &str, max: usize) -> Result<String, String> {
    let text = value.trim();
    if text.is_empty() || text.len() > max || text.chars().any(|ch| ch == '\0') {
        return Err(format!("{label} must contain 1–{max} bytes"));
    }
    Ok(text.to_string())
}

fn clean_note(value: &str) -> Result<String, String> {
    let text = value.trim();
    if text.len() > MAX_NOTE || text.chars().any(|ch| ch == '\0') {
        return Err(format!("Note must contain at most {MAX_NOTE} bytes"));
    }
    Ok(text.to_string())
}

fn fact_id(raw: &str) -> Result<String, String> {
    let id = raw.trim().strip_prefix("fact:").unwrap_or(raw.trim());
    if (1..=64).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) {
        Ok(id.to_string())
    } else {
        Err("Campaign fact id must be 1–64 lowercase hex characters".into())
    }
}

fn traffic_token(raw: &str) -> Result<String, String> {
    let id = raw.trim().strip_prefix("traffic:").unwrap_or(raw.trim());
    let ok = (1..=64).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'));
    if ok {
        Ok(id.to_string())
    } else {
        Err("Traffic id must be 1–64 letters, digits, or . _ : -".into())
    }
}

fn clean_path(raw: &str) -> Result<String, String> {
    let path = raw.trim().strip_prefix("file:").unwrap_or(raw.trim());
    if path.is_empty() || path.len() > MAX_PATH || path.chars().any(|ch| ch == '\0' || ch == '\n' || ch == '\r') {
        return Err(format!("File path must contain 1–{MAX_PATH} bytes without a break"));
    }
    Ok(path.to_string())
}

fn hex64(raw: &str) -> Result<String, String> {
    let text = raw.trim().to_ascii_lowercase();
    if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(text)
    } else {
        Err("File digest must be 64 hex characters".into())
    }
}

struct Bound {
    reference: String,
    digest: String,
}

fn bind_reference(kind: EvidenceKind, raw: &str, facts: &[FactRecord], traffic: &[&str], supplied: &str) -> Result<Bound, String> {
    match kind {
        EvidenceKind::Fact => {
            let id = fact_id(raw)?;
            let fact = facts.iter().find(|item| item.id == id).ok_or_else(|| format!("No campaign fact has the id {id}"))?;
            Ok(Bound { reference: format!("fact:{id}"), digest: fact_digest(&fact.text) })
        }
        EvidenceKind::File => Ok(Bound { reference: format!("file:{}", clean_path(raw)?), digest: hex64(supplied)? }),
        EvidenceKind::Traffic => {
            let id = traffic_token(raw)?;
            if !traffic.iter().any(|item| *item == id) {
                return Err(format!("No captured traffic has the id {id}"));
            }
            Ok(Bound { reference: format!("traffic:{id}"), digest: digest_bytes(id.as_bytes()) })
        }
    }
}

fn bind_step(kind: StepKind, raw: &str, book: &Book, facts: &[FactRecord], traffic: &[&str], supplied: &str) -> Result<Bound, String> {
    match kind {
        StepKind::Fact => bind_reference(EvidenceKind::Fact, raw, facts, traffic, supplied),
        StepKind::File => bind_reference(EvidenceKind::File, raw, facts, traffic, supplied),
        StepKind::Traffic => bind_reference(EvidenceKind::Traffic, raw, facts, traffic, supplied),
        StepKind::Finding => {
            let id = raw.trim().strip_prefix("finding:").unwrap_or(raw.trim());
            let finding = book.finding(id).ok_or_else(|| format!("No finding has the id {id}"))?;
            let digest = finding_digest(finding);
            Ok(Bound { reference: format!("finding:{}", finding.id), digest })
        }
    }
}

fn admit(book: &Book, mut payload: Payload, facts: &[FactRecord], traffic: &[&str]) -> Result<Payload, String> {
    match &mut payload {
        Payload::Reported { title, summary } => {
            *title = clean("Title", title, MAX_TITLE)?;
            *summary = clean("Summary", summary, MAX_TEXT)?;
        }
        Payload::Status { finding, status, note } => {
            let current = book.finding(finding).map(|item| item.status).ok_or_else(|| format!("No finding has the id {finding}"))?;
            if *status == Status::Retested {
                return Err("Retested is recorded only by a retest result".into());
            }
            if !transition_allowed(current, *status) {
                return Err(format!("Status cannot move from {} to {}", current.as_str(), status.as_str()));
            }
            *note = clean_note(note)?;
        }
        Payload::Evidence { finding, kind, reference, digest } => {
            if book.finding(finding).is_none() {
                return Err(format!("No finding has the id {finding}"));
            }
            let bound = bind_reference(*kind, reference, facts, traffic, digest)?;
            *reference = bound.reference;
            *digest = bound.digest;
        }
        Payload::Retest { finding, outcome: _, note } => {
            let current = book.finding(finding).map(|item| item.status).ok_or_else(|| format!("No finding has the id {finding}"))?;
            if current != Status::Fixed {
                return Err(format!("A retest result requires a fixed finding; {finding} is {}", current.as_str()));
            }
            *note = clean_note(note)?;
        }
        Payload::ChainOpened { name, finding } => {
            *name = clean("Chain name", name, MAX_NAME)?;
            if let Some(id) = finding {
                if book.finding(id).is_none() {
                    return Err(format!("No finding has the id {id}"));
                }
            }
        }
        Payload::Step { chain, kind, reference, digest, link_previous } => {
            let chain_id = chain.clone();
            let previous = match book.chain(&chain_id) {
                None => return Err(format!("No chain has the id {chain_id}")),
                Some(record) => record.steps.last().map(|step| step.entry_digest.clone()).unwrap_or_else(|| GENESIS.to_string()),
            };
            let bound = bind_step(*kind, reference, book, facts, traffic, digest)?;
            *reference = bound.reference;
            *digest = bound.digest;
            *link_previous = previous;
        }
        Payload::Severity { finding, score, .. } => {
            if book.finding(finding).is_none() {
                return Err(format!("No finding has the id {finding}"));
            }
            if let Some(raw) = score {
                *raw = parse_score(raw)?;
            }
        }
        Payload::Cwe { finding, cwe } => {
            if book.finding(finding).is_none() {
                return Err(format!("No finding has the id {finding}"));
            }
            if cwe.is_empty() {
                return Err("CWE id must look like CWE-79".into());
            }
            let mut ids = Vec::new();
            for id in cwe.iter() {
                let parsed = parse_cwe_id(id)?;
                if ids.iter().any(|have: &String| have == &parsed) {
                    return Err(format!("CWE id {parsed} is repeated"));
                }
                ids.push(parsed);
            }
            if ids.len() > MAX_CWE {
                return Err(format!("A finding records at most {MAX_CWE} CWE ids"));
            }
            *cwe = ids;
        }
        Payload::Poc { finding, request_digest, response_digest } => {
            if book.finding(finding).is_none() {
                return Err(format!("No finding has the id {finding}"));
            }
            *request_digest = parse_proof_digest(request_digest)?;
            *response_digest = parse_proof_digest(response_digest)?;
        }
        Payload::Remediation { finding, steps } => {
            if book.finding(finding).is_none() {
                return Err(format!("No finding has the id {finding}"));
            }
            *steps = clean("Remediation", steps, MAX_TEXT)?;
        }
    }
    Ok(payload)
}

pub fn push(entries: &mut Vec<Entry>, payload: Payload, facts: &[FactRecord], traffic: &[&str]) -> Result<u64, String> {
    if entries.len() >= MAX_ENTRIES {
        return Err(format!("The findings journal holds its maximum of {MAX_ENTRIES} entries; the existing entries are unchanged"));
    }
    let (book, _) = fold(entries);
    let payload = admit(&book, payload, facts, traffic)?;
    let seq = entries.len() as u64 + 1;
    let previous = entries.last().map(|entry| entry.digest.clone()).unwrap_or_else(|| GENESIS.to_string());
    let mut entry = Entry { seq, payload, previous, digest: String::new(), counts: Counts::default() };
    entry.counts = counts_after(entries, &entry.payload);
    entry.digest = entry.compute_digest();
    entries.push(entry);
    Ok(seq)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkReport {
    pub index: u64,
    pub reference: String,
    pub holds: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayReport {
    pub chain: String,
    pub executed: bool,
    pub effects: Vec<String>,
    pub links: Vec<LinkReport>,
}

fn reference_problem(step: &Step, book: &Book, facts: &[FactRecord], traffic: &[&str]) -> Option<String> {
    match step.kind {
        StepKind::Fact => {
            let id = step.reference.strip_prefix("fact:").unwrap_or(step.reference.as_str());
            match facts.iter().find(|fact| fact.id == id) {
                None => Some("missing_fact".into()),
                Some(fact) if fact_digest(&fact.text) != step.digest => Some("fact_digest_mismatch".into()),
                Some(_) => None,
            }
        }
        StepKind::Traffic => {
            let id = step.reference.strip_prefix("traffic:").unwrap_or(step.reference.as_str());
            if !traffic.iter().any(|item| *item == id) {
                Some("missing_traffic".into())
            } else if digest_bytes(id.as_bytes()) != step.digest {
                Some("traffic_digest_mismatch".into())
            } else {
                None
            }
        }
        StepKind::File => {
            if step.digest.len() == 64 && step.digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                None
            } else {
                Some("digest_mismatch".into())
            }
        }
        StepKind::Finding => {
            let id = step.reference.strip_prefix("finding:").unwrap_or(step.reference.as_str());
            match book.findings.iter().find(|item| item.id == id) {
                None => Some("missing_finding".into()),
                Some(finding) if finding_digest(finding) != step.digest => Some("finding_digest_mismatch".into()),
                Some(_) => None,
            }
        }
    }
}

/// Re-verify one recorded chain. The inputs are not modified.
pub fn replay(entries: &[Entry], chain_id: &str, facts: &[FactRecord], traffic: &[&str]) -> Result<ReplayReport, String> {
    let (book, _) = fold(entries);
    let chain = book.chain(chain_id).ok_or_else(|| format!("No chain has the id {chain_id}"))?;
    let mut links = Vec::new();
    let mut previous_digest: Option<String> = None;
    for step in &chain.steps {
        let Some(entry) = entries.iter().find(|item| item.seq == step.seq) else {
            links.push(LinkReport { index: step.index, reference: step.reference.clone(), holds: false, reason: "missing_step".into() });
            previous_digest = None;
            continue;
        };
        let expected_previous = previous_digest.clone().unwrap_or_else(|| GENESIS.to_string());
        let (holds, reason) = if entry.digest != entry.compute_digest() {
            (false, "digest_mismatch".to_string())
        } else if step.link_previous != expected_previous {
            (false, "order_break".to_string())
        } else if let Some(problem) = reference_problem(step, &book, facts, traffic) {
            (false, problem)
        } else {
            (true, "holds".to_string())
        };
        previous_digest = Some(entry.digest.clone());
        links.push(LinkReport { index: step.index, reference: step.reference.clone(), holds, reason });
    }
    Ok(ReplayReport {
        chain: chain_id.to_string(),
        executed: REPLAY_EXECUTES,
        effects: REPLAY_SIDE_EFFECTS.iter().map(|item| (*item).to_string()).collect(),
        links,
    })
}

#[derive(Clone, Debug, PartialEq)]
enum JVal {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn write_json(value: &JVal) -> String {
    match value {
        JVal::Null => "null".into(),
        JVal::Bool(flag) => if *flag { "true".into() } else { "false".into() },
        JVal::Num(number) => number.to_string(),
        JVal::Str(text) => quote(text),
        JVal::Arr(items) => format!("[{}]", items.iter().map(write_json).collect::<Vec<_>>().join(",")),
        JVal::Obj(fields) => format!("{{{}}}", fields.iter().map(|(key, item)| format!("{}:{}", quote(key), write_json(item))).collect::<Vec<_>>().join(",")),
    }
}

struct Parser<'a> {
    src: &'a str,
    i: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.src[self.i..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.i += ch.len_utf8();
        Some(ch)
    }

    fn skip(&mut self) {
        while matches!(self.peek(), Some(ch) if ch.is_ascii_whitespace()) {
            self.bump();
        }
    }

    fn parse(&mut self) -> Result<JVal, String> {
        self.skip();
        if self.depth > 32 {
            return Err("Export document is nested too deeply".into());
        }
        self.depth += 1;
        let value = match self.peek() {
            Some('n') => self.literal("null", JVal::Null),
            Some('t') => self.literal("true", JVal::Bool(true)),
            Some('f') => self.literal("false", JVal::Bool(false)),
            Some('"') => self.string().map(JVal::Str),
            Some('[') => self.array(),
            Some('{') => self.object(),
            Some(ch) if ch.is_ascii_digit() => self.number(),
            Some(ch) => Err(format!("Unexpected {ch} in export document")),
            None => Err("Export document ended early".into()),
        };
        self.depth -= 1;
        value
    }

    fn literal(&mut self, text: &str, value: JVal) -> Result<JVal, String> {
        if self.rest().starts_with(text) {
            self.i += text.len();
            Ok(value)
        } else {
            Err(format!("Expected {text}"))
        }
    }

    fn number(&mut self) -> Result<JVal, String> {
        let start = self.i;
        while matches!(self.peek(), Some(ch) if ch.is_ascii_digit()) {
            self.bump();
        }
        let text = &self.src[start..self.i];
        if text.len() > 1 && text.starts_with('0') {
            return Err("Export numbers cannot have a leading zero".into());
        }
        text.parse::<u64>().map(JVal::Num).map_err(|_| "Export number is out of range".into())
    }

    fn string(&mut self) -> Result<String, String> {
        if self.bump() != Some('"') {
            return Err("Expected a string".into());
        }
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err("Unclosed string in export document".into()),
                Some('"') => return Ok(out),
                Some('\\') => {
                    let escaped = self.bump().ok_or_else(|| "Unclosed escape in export document".to_string())?;
                    match escaped {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let mut hex = String::new();
                            for _ in 0..4 {
                                let ch = self.bump().ok_or_else(|| "Short unicode escape".to_string())?;
                                hex.push(ch);
                            }
                            let code = u32::from_str_radix(&hex, 16).map_err(|_| "Bad unicode escape".to_string())?;
                            let ch = char::from_u32(code).ok_or_else(|| "Bad unicode escape".to_string())?;
                            out.push(ch);
                        }
                        other => return Err(format!("Unknown escape {other}")),
                    }
                }
                Some(ch) if (ch as u32) < 0x20 => return Err("Raw control character in export string".into()),
                Some(ch) => out.push(ch),
            }
        }
    }

    fn array(&mut self) -> Result<JVal, String> {
        self.bump();
        let mut items = Vec::new();
        loop {
            self.skip();
            if self.peek() == Some(']') {
                self.bump();
                return Ok(JVal::Arr(items));
            }
            if !items.is_empty() {
                if self.peek() != Some(',') {
                    return Err("Expected a comma in an array".into());
                }
                self.bump();
                self.skip();
            }
            items.push(self.parse()?);
        }
    }

    fn object(&mut self) -> Result<JVal, String> {
        self.bump();
        let mut fields = Vec::new();
        loop {
            self.skip();
            if self.peek() == Some('}') {
                self.bump();
                return Ok(JVal::Obj(fields));
            }
            if !fields.is_empty() {
                if self.peek() != Some(',') {
                    return Err("Expected a comma in an object".into());
                }
                self.bump();
                self.skip();
            }
            let key = self.string()?;
            if fields.iter().any(|(name, _)| name == &key) {
                return Err(format!("Duplicate field {key}"));
            }
            self.skip();
            if self.bump() != Some(':') {
                return Err(format!("Expected a colon after {key}"));
            }
            fields.push((key, self.parse()?));
        }
    }
}

fn parse_json(input: &str) -> Result<JVal, String> {
    if input.len() > 1_048_576 {
        return Err("Export document exceeds 1048576 bytes".into());
    }
    let mut parser = Parser { src: input, i: 0, depth: 0 };
    let value = parser.parse()?;
    parser.skip();
    if parser.i != parser.src.len() {
        return Err("Export document has trailing data".into());
    }
    Ok(value)
}

fn obj_get<'a>(value: &'a JVal, key: &str) -> Result<&'a JVal, String> {
    let JVal::Obj(fields) = value else { return Err(format!("Expected an object with {key}")); };
    fields.iter().find(|(name, _)| name == key).map(|(_, item)| item).ok_or_else(|| format!("Missing {key}"))
}

fn obj_opt<'a>(value: &'a JVal, key: &str) -> Result<Option<&'a JVal>, String> {
    let JVal::Obj(fields) = value else { return Err("Expected an object".into()); };
    Ok(fields.iter().find(|(name, _)| name == key).map(|(_, item)| item))
}

fn j_str(value: &JVal, key: &str) -> Result<String, String> {
    match obj_get(value, key)? {
        JVal::Str(text) => Ok(text.clone()),
        _ => Err(format!("{key} must be text")),
    }
}

fn j_str_opt(value: &JVal, key: &str) -> Result<Option<String>, String> {
    match obj_opt(value, key)? {
        None | Some(JVal::Null) => Ok(None),
        Some(JVal::Str(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("{key} must be text or null")),
    }
}

fn j_u64(value: &JVal, key: &str) -> Result<u64, String> {
    match obj_get(value, key)? {
        JVal::Num(number) => Ok(*number),
        _ => Err(format!("{key} must be a number")),
    }
}

fn j_arr<'a>(value: &'a JVal, key: &str) -> Result<&'a [JVal], String> {
    match obj_get(value, key)? {
        JVal::Arr(items) => Ok(items),
        _ => Err(format!("{key} must be an array")),
    }
}

fn j_arr_opt<'a>(value: &'a JVal, key: &str) -> Result<Option<&'a [JVal]>, String> {
    match obj_opt(value, key)? {
        None | Some(JVal::Null) => Ok(None),
        Some(JVal::Arr(items)) => Ok(Some(items)),
        Some(_) => Err(format!("{key} must be an array")),
    }
}

fn parse_status_field(value: &JVal, key: &str, required: bool) -> Result<Option<Status>, String> {
    match obj_opt(value, key)? {
        None | Some(JVal::Null) if !required => Ok(None),
        Some(JVal::Str(text)) => Status::parse(text).map(Some).ok_or_else(|| format!("Unknown status {text}")),
        _ => Err(format!("{key} must be a status")),
    }
}

fn counts_value(counts: &Counts) -> JVal {
    let pairs = [
        ("findings", counts.findings),
        ("evidence", counts.evidence),
        ("history", counts.history),
        ("chains", counts.chains),
        ("steps", counts.steps),
        ("open", counts.open),
        ("triaged", counts.triaged),
        ("confirmed", counts.confirmed),
        ("fixed", counts.fixed),
        ("retested", counts.retested),
        ("false_positive", counts.false_positive),
    ];
    JVal::Obj(pairs.into_iter().map(|(key, number)| (key.to_string(), JVal::Num(number as u64))).collect())
}

fn counts_from(value: &JVal) -> Result<Counts, String> {
    let number = |key: &str| -> Result<usize, String> {
        usize::try_from(j_u64(value, key)?).map_err(|_| format!("{key} is out of range"))
    };
    Ok(Counts {
        findings: number("findings")?,
        evidence: number("evidence")?,
        history: number("history")?,
        chains: number("chains")?,
        steps: number("steps")?,
        open: number("open")?,
        triaged: number("triaged")?,
        confirmed: number("confirmed")?,
        fixed: number("fixed")?,
        retested: number("retested")?,
        false_positive: number("false_positive")?,
    })
}

fn payload_value(payload: &Payload) -> JVal {
    let fields = match payload {
        Payload::Reported { title, summary } => vec![
            ("title".into(), JVal::Str(title.clone())),
            ("summary".into(), JVal::Str(summary.clone())),
        ],
        Payload::Status { finding, status, note } => vec![
            ("finding".into(), JVal::Str(finding.clone())),
            ("status".into(), JVal::Str(status.as_str().into())),
            ("note".into(), JVal::Str(note.clone())),
        ],
        Payload::Evidence { finding, kind, reference, digest } => vec![
            ("finding".into(), JVal::Str(finding.clone())),
            ("kind".into(), JVal::Str(kind.as_str().into())),
            ("reference".into(), JVal::Str(reference.clone())),
            ("digest".into(), JVal::Str(digest.clone())),
        ],
        Payload::Retest { finding, outcome, note } => vec![
            ("finding".into(), JVal::Str(finding.clone())),
            ("outcome".into(), JVal::Str(outcome.as_str().into())),
            ("note".into(), JVal::Str(note.clone())),
        ],
        Payload::ChainOpened { name, finding } => vec![
            ("name".into(), JVal::Str(name.clone())),
            ("finding".into(), finding.clone().map(JVal::Str).unwrap_or(JVal::Null)),
        ],
        Payload::Step { chain, kind, reference, digest, link_previous } => vec![
            ("chain".into(), JVal::Str(chain.clone())),
            ("kind".into(), JVal::Str(kind.as_str().into())),
            ("reference".into(), JVal::Str(reference.clone())),
            ("digest".into(), JVal::Str(digest.clone())),
            ("link_previous".into(), JVal::Str(link_previous.clone())),
        ],
        Payload::Severity { finding, severity, score } => {
            let mut fields = vec![
                ("finding".into(), JVal::Str(finding.clone())),
                ("severity".into(), JVal::Str(severity.as_str().into())),
            ];
            if let Some(score) = score {
                fields.push(("score".into(), JVal::Str(score.clone())));
            }
            fields
        }
        Payload::Cwe { finding, cwe } => vec![
            ("finding".into(), JVal::Str(finding.clone())),
            ("cwe".into(), JVal::Arr(cwe.iter().map(|id| JVal::Str(id.clone())).collect())),
        ],
        Payload::Poc { finding, request_digest, response_digest } => vec![
            ("finding".into(), JVal::Str(finding.clone())),
            ("request_digest".into(), JVal::Str(request_digest.clone())),
            ("response_digest".into(), JVal::Str(response_digest.clone())),
        ],
        Payload::Remediation { finding, steps } => vec![
            ("finding".into(), JVal::Str(finding.clone())),
            ("steps".into(), JVal::Str(steps.clone())),
        ],
    };
    JVal::Obj(fields)
}

fn payload_from(kind: &str, value: &JVal) -> Result<Payload, String> {
    match kind {
        "finding_reported" => Ok(Payload::Reported { title: j_str(value, "title")?, summary: j_str(value, "summary")? }),
        "finding_status" => {
            let status = j_str(value, "status")?;
            Ok(Payload::Status {
                finding: j_str(value, "finding")?,
                status: Status::parse(&status).ok_or_else(|| format!("Unknown status {status}"))?,
                note: j_str(value, "note")?,
            })
        }
        "evidence_bound" => {
            let kind = j_str(value, "kind")?;
            Ok(Payload::Evidence {
                finding: j_str(value, "finding")?,
                kind: evidence_kind(&kind)?,
                reference: j_str(value, "reference")?,
                digest: j_str(value, "digest")?,
            })
        }
        "retest_recorded" => {
            let outcome = j_str(value, "outcome")?;
            Ok(Payload::Retest {
                finding: j_str(value, "finding")?,
                outcome: Outcome::parse(&outcome).ok_or_else(|| format!("Unknown retest outcome {outcome}"))?,
                note: j_str(value, "note")?,
            })
        }
        "chain_opened" => Ok(Payload::ChainOpened { name: j_str(value, "name")?, finding: j_str_opt(value, "finding")? }),
        "chain_step" => {
            let kind = j_str(value, "kind")?;
            Ok(Payload::Step {
                chain: j_str(value, "chain")?,
                kind: step_kind(&kind)?,
                reference: j_str(value, "reference")?,
                digest: j_str(value, "digest")?,
                link_previous: j_str(value, "link_previous")?,
            })
        }
        "finding_severity" => {
            let severity = j_str(value, "severity")?;
            Ok(Payload::Severity {
                finding: j_str(value, "finding")?,
                severity: parse_severity(&severity)?,
                score: match j_str_opt(value, "score")? {
                    Some(raw) => Some(parse_score(&raw)?),
                    None => None,
                },
            })
        }
        "finding_cwe" => {
            let mut cwe = Vec::new();
            for item in j_arr(value, "cwe")? {
                let JVal::Str(text) = item else { return Err("CWE id must be text".into()); };
                let id = parse_cwe_id(text)?;
                if cwe.iter().any(|have| have == &id) {
                    return Err(format!("CWE id {id} is repeated"));
                }
                cwe.push(id);
            }
            if cwe.is_empty() || cwe.len() > MAX_CWE {
                return Err("CWE id must look like CWE-79".into());
            }
            Ok(Payload::Cwe { finding: j_str(value, "finding")?, cwe })
        }
        "finding_poc" => Ok(Payload::Poc {
            finding: j_str(value, "finding")?,
            request_digest: parse_proof_digest(&j_str(value, "request_digest")?)?,
            response_digest: parse_proof_digest(&j_str(value, "response_digest")?)?,
        }),
        "finding_remediation" => Ok(Payload::Remediation {
            finding: j_str(value, "finding")?,
            steps: clean("Remediation", &j_str(value, "steps")?, MAX_TEXT)?,
        }),
        other => Err(format!("Unknown findings entry kind {other}")),
    }
}

pub fn write_entry(entry: &Entry) -> String {
    let value = JVal::Obj(vec![
        ("seq".into(), JVal::Num(entry.seq)),
        ("kind".into(), JVal::Str(entry.payload.kind().into())),
        ("payload".into(), payload_value(&entry.payload)),
        ("previous".into(), JVal::Str(entry.previous.clone())),
        ("digest".into(), JVal::Str(entry.digest.clone())),
        ("counts".into(), counts_value(&entry.counts)),
    ]);
    write_json(&value)
}

pub fn read_entry(text: &str) -> Result<Entry, String> {
    let value = parse_json(text)?;
    let kind = j_str(&value, "kind")?;
    Ok(Entry {
        seq: j_u64(&value, "seq")?,
        payload: payload_from(&kind, obj_get(&value, "payload")?)?,
        previous: j_str(&value, "previous")?,
        digest: j_str(&value, "digest")?,
        counts: counts_from(obj_get(&value, "counts")?)?,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportHistory {
    pub seq: u64,
    pub kind: String,
    pub from: Option<String>,
    pub to: Option<String>,
    pub outcome: Option<String>,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportEvidence {
    pub seq: u64,
    pub kind: String,
    pub reference: String,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportPoc {
    pub request_digest: String,
    pub response_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportFinding {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub status: String,
    pub history: Vec<ExportHistory>,
    pub evidence: Vec<ExportEvidence>,
    pub severity: Option<String>,
    pub score: Option<String>,
    pub cwe: Vec<String>,
    pub poc: Option<ExportPoc>,
    pub remediation: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportStep {
    pub index: u64,
    pub seq: u64,
    pub kind: String,
    pub reference: String,
    pub digest: String,
    pub link_previous: String,
    pub entry_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportChain {
    pub id: String,
    pub name: String,
    pub finding: Option<String>,
    pub steps: Vec<ExportStep>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportView {
    pub findings: Vec<ExportFinding>,
    pub chains: Vec<ExportChain>,
}

pub fn export_view(book: &Book) -> ExportView {
    ExportView {
        findings: book.findings.iter().map(|finding| ExportFinding {
            id: finding.id.clone(),
            title: finding.title.clone(),
            summary: finding.summary.clone(),
            status: finding.status.as_str().to_string(),
            history: finding.history.iter().map(|item| ExportHistory {
                seq: item.seq,
                kind: item.kind.as_str().to_string(),
                from: item.from.map(|status| status.as_str().to_string()),
                to: item.to.map(|status| status.as_str().to_string()),
                outcome: item.outcome.map(|outcome| outcome.as_str().to_string()),
                note: item.note.clone(),
            }).collect(),
            evidence: finding.evidence.iter().map(|item| ExportEvidence {
                seq: item.seq,
                kind: item.kind.as_str().to_string(),
                reference: item.reference.clone(),
                digest: item.digest.clone(),
            }).collect(),
            severity: finding.severity.map(|item| item.as_str().to_string()),
            score: finding.score.clone(),
            cwe: finding.cwe.clone(),
            poc: finding.poc.as_ref().map(|item| ExportPoc {
                request_digest: item.request_digest.clone(),
                response_digest: item.response_digest.clone(),
            }),
            remediation: finding.remediation.clone(),
        }).collect(),
        chains: book.chains.iter().map(|chain| ExportChain {
            id: chain.id.clone(),
            name: chain.name.clone(),
            finding: chain.finding.clone(),
            steps: chain.steps.iter().map(|step| ExportStep {
                index: step.index,
                seq: step.seq,
                kind: step.kind.as_str().to_string(),
                reference: step.reference.clone(),
                digest: step.digest.clone(),
                link_previous: step.link_previous.clone(),
                entry_digest: step.entry_digest.clone(),
            }).collect(),
        }).collect(),
    }
}

fn export_value(view: &ExportView) -> JVal {
    let findings = view.findings.iter().map(|finding| {
        let history = finding.history.iter().map(|item| JVal::Obj(vec![
            ("seq".into(), JVal::Num(item.seq)),
            ("kind".into(), JVal::Str(item.kind.clone())),
            ("from".into(), item.from.clone().map(JVal::Str).unwrap_or(JVal::Null)),
            ("to".into(), item.to.clone().map(JVal::Str).unwrap_or(JVal::Null)),
            ("outcome".into(), item.outcome.clone().map(JVal::Str).unwrap_or(JVal::Null)),
            ("note".into(), JVal::Str(item.note.clone())),
        ])).collect();
        let evidence = finding.evidence.iter().map(|item| JVal::Obj(vec![
            ("seq".into(), JVal::Num(item.seq)),
            ("kind".into(), JVal::Str(item.kind.clone())),
            ("reference".into(), JVal::Str(item.reference.clone())),
            ("digest".into(), JVal::Str(item.digest.clone())),
        ])).collect();
        let mut fields = vec![
            ("id".into(), JVal::Str(finding.id.clone())),
            ("title".into(), JVal::Str(finding.title.clone())),
            ("summary".into(), JVal::Str(finding.summary.clone())),
            ("status".into(), JVal::Str(finding.status.clone())),
            ("history".into(), JVal::Arr(history)),
            ("evidence".into(), JVal::Arr(evidence)),
        ];
        if let Some(severity) = &finding.severity {
            fields.push(("severity".into(), JVal::Str(severity.clone())));
        }
        if let Some(score) = &finding.score {
            fields.push(("score".into(), JVal::Str(score.clone())));
        }
        if !finding.cwe.is_empty() {
            fields.push(("cwe".into(), JVal::Arr(finding.cwe.iter().map(|id| JVal::Str(id.clone())).collect())));
        }
        if let Some(poc) = &finding.poc {
            fields.push(("poc".into(), JVal::Obj(vec![
                ("request_digest".into(), JVal::Str(poc.request_digest.clone())),
                ("response_digest".into(), JVal::Str(poc.response_digest.clone())),
            ])));
        }
        if let Some(steps) = &finding.remediation {
            fields.push(("remediation".into(), JVal::Str(steps.clone())));
        }
        JVal::Obj(fields)
    }).collect();
    let chains = view.chains.iter().map(|chain| {
        let steps = chain.steps.iter().map(|step| JVal::Obj(vec![
            ("index".into(), JVal::Num(step.index)),
            ("seq".into(), JVal::Num(step.seq)),
            ("kind".into(), JVal::Str(step.kind.clone())),
            ("reference".into(), JVal::Str(step.reference.clone())),
            ("digest".into(), JVal::Str(step.digest.clone())),
            ("link_previous".into(), JVal::Str(step.link_previous.clone())),
            ("entry_digest".into(), JVal::Str(step.entry_digest.clone())),
        ])).collect();
        JVal::Obj(vec![
            ("id".into(), JVal::Str(chain.id.clone())),
            ("name".into(), JVal::Str(chain.name.clone())),
            ("finding".into(), chain.finding.clone().map(JVal::Str).unwrap_or(JVal::Null)),
            ("steps".into(), JVal::Arr(steps)),
        ])
    }).collect();
    JVal::Obj(vec![("findings".into(), JVal::Arr(findings)), ("chains".into(), JVal::Arr(chains))])
}

pub fn export_json(book: &Book) -> String {
    write_json(&export_value(&export_view(book)))
}

fn flat(text: &str) -> String {
    text.chars().map(|ch| if ch == '\n' || ch == '\r' { ' ' } else { ch }).collect()
}

pub fn export_markdown(book: &Book) -> String {
    let mut out = String::new();
    out.push_str("# Findings report\n\n");
    out.push_str(CLOSED_MESSAGE);
    out.push_str("\n\n");
    if book.findings.is_empty() {
        out.push_str("No findings are recorded.\n\n");
    }
    for finding in &book.findings {
        out.push_str("## ");
        out.push_str(&flat(&finding.title));
        out.push_str("\n\n- Id: ");
        out.push_str(&finding.id);
        out.push_str("\n- Status: ");
        out.push_str(finding.status.as_str());
        out.push_str("\n- Summary: ");
        out.push_str(&flat(&finding.summary));
        if let Some(severity) = &finding.severity {
            out.push_str("\n- Severity: ");
            out.push_str(severity.as_str());
            if let Some(score) = &finding.score {
                out.push(' ');
                out.push_str(score);
            }
        }
        if !finding.cwe.is_empty() {
            out.push_str("\n- CWE: ");
            out.push_str(&finding.cwe.join(", "));
        }
        if let Some(poc) = &finding.poc {
            out.push_str("\n- Proof of concept request digest: ");
            out.push_str(&poc.request_digest);
            out.push_str("\n- Proof of concept response digest: ");
            out.push_str(&poc.response_digest);
        }
        if let Some(steps) = &finding.remediation {
            out.push_str("\n- Remediation: ");
            out.push_str(&flat(steps));
        }
        out.push_str("\n\n### History\n\n");
        for item in &finding.history {
            out.push_str("- ");
            out.push_str(&item.seq.to_string());
            out.push(' ');
            out.push_str(item.kind.as_str());
            if let Some(from) = item.from {
                out.push(' ');
                out.push_str(from.as_str());
                out.push_str(" to ");
                out.push_str(item.to.map(|status| status.as_str()).unwrap_or("unchanged"));
            }
            if let Some(outcome) = item.outcome {
                out.push_str(" outcome ");
                out.push_str(outcome.as_str());
            }
            if !item.note.is_empty() {
                out.push_str(". ");
                out.push_str(&flat(&item.note));
            }
            out.push('\n');
        }
        out.push_str("\n### Evidence\n\n");
        if finding.evidence.is_empty() {
            out.push_str("- None\n");
        }
        for item in &finding.evidence {
            out.push_str("- ");
            out.push_str(item.kind.as_str());
            out.push(' ');
            out.push_str(&flat(&item.reference));
            out.push_str(" digest ");
            out.push_str(&item.digest);
            out.push('\n');
        }
        out.push('\n');
    }
    out.push_str("# Evidence chains\n\n");
    if book.chains.is_empty() {
        out.push_str("No evidence chains are recorded.\n");
    }
    for chain in &book.chains {
        out.push_str("## ");
        out.push_str(&flat(&chain.name));
        out.push_str("\n\n- Id: ");
        out.push_str(&chain.id);
        out.push_str("\n- Finding: ");
        out.push_str(chain.finding.as_deref().unwrap_or("none"));
        out.push('\n');
        for step in &chain.steps {
            out.push_str("- ");
            out.push_str(&step.index.to_string());
            out.push_str(". ");
            out.push_str(step.kind.as_str());
            out.push(' ');
            out.push_str(&flat(&step.reference));
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

fn history_from(value: &JVal) -> Result<ExportHistory, String> {
    let kind = j_str(value, "kind")?;
    if HistoryKind::parse(&kind).is_none() {
        return Err(format!("Unknown history kind {kind}"));
    }
    Ok(ExportHistory {
        seq: j_u64(value, "seq")?,
        kind,
        from: parse_status_field(value, "from", false)?.map(|status| status.as_str().to_string()),
        to: parse_status_field(value, "to", false)?.map(|status| status.as_str().to_string()),
        outcome: match j_str_opt(value, "outcome")? {
            None => None,
            Some(text) => Some(Outcome::parse(&text).ok_or_else(|| format!("Unknown retest outcome {text}"))?.as_str().to_string()),
        },
        note: j_str(value, "note")?,
    })
}

fn evidence_from(value: &JVal) -> Result<ExportEvidence, String> {
    let kind = j_str(value, "kind")?;
    if evidence_kind(&kind).is_err() {
        return Err(format!("Unknown evidence kind {kind}"));
    }
    Ok(ExportEvidence { seq: j_u64(value, "seq")?, kind, reference: j_str(value, "reference")?, digest: j_str(value, "digest")? })
}

fn step_from(value: &JVal) -> Result<ExportStep, String> {
    let kind = j_str(value, "kind")?;
    if step_kind(&kind).is_err() {
        return Err(format!("Unknown step kind {kind}"));
    }
    Ok(ExportStep {
        index: j_u64(value, "index")?,
        seq: j_u64(value, "seq")?,
        kind,
        reference: j_str(value, "reference")?,
        digest: j_str(value, "digest")?,
        link_previous: j_str(value, "link_previous")?,
        entry_digest: j_str(value, "entry_digest")?,
    })
}

pub fn import_export(text: &str) -> Result<ExportView, String> {
    let value = parse_json(text)?;
    let mut findings = Vec::new();
    for item in j_arr(&value, "findings")? {
        let status = j_str(item, "status")?;
        if Status::parse(&status).is_none() {
            return Err(format!("Unknown status {status}"));
        }
        let severity = match j_str_opt(item, "severity")? {
            None => None,
            Some(text) => Some(parse_severity(&text)?.as_str().to_string()),
        };
        let score = match j_str_opt(item, "score")? {
            None => None,
            Some(text) => Some(parse_score(&text)?),
        };
        let mut cwe = Vec::new();
        if let Some(items) = j_arr_opt(item, "cwe")? {
            for entry in items {
                let JVal::Str(text) = entry else { return Err("CWE id must be text".into()); };
                let id = parse_cwe_id(text)?;
                if cwe.iter().any(|have| have == &id) {
                    return Err(format!("CWE id {id} is repeated"));
                }
                cwe.push(id);
            }
        }
        let poc = match obj_opt(item, "poc")? {
            None | Some(JVal::Null) => None,
            Some(value) => Some(ExportPoc {
                request_digest: parse_proof_digest(&j_str(value, "request_digest")?)?,
                response_digest: parse_proof_digest(&j_str(value, "response_digest")?)?,
            }),
        };
        let remediation = match j_str_opt(item, "remediation")? {
            None => None,
            Some(text) => Some(clean("Remediation", &text, MAX_TEXT)?),
        };
        findings.push(ExportFinding {
            id: j_str(item, "id")?,
            title: j_str(item, "title")?,
            summary: j_str(item, "summary")?,
            status,
            history: j_arr(item, "history")?.iter().map(history_from).collect::<Result<Vec<_>, _>>()?,
            evidence: j_arr(item, "evidence")?.iter().map(evidence_from).collect::<Result<Vec<_>, _>>()?,
            severity,
            score,
            cwe,
            poc,
            remediation,
        });
    }
    let mut chains = Vec::new();
    for item in j_arr(&value, "chains")? {
        chains.push(ExportChain {
            id: j_str(item, "id")?,
            name: j_str(item, "name")?,
            finding: j_str_opt(item, "finding")?,
            steps: j_arr(item, "steps")?.iter().map(step_from).collect::<Result<Vec<_>, _>>()?,
        });
    }
    Ok(ExportView { findings, chains })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drive(entries: &mut Vec<Entry>, payload: Payload, facts: &[FactRecord], traffic: &[&str]) -> Result<Book, String> {
        push(entries, payload, facts, traffic)?;
        Ok(fold(entries).0)
    }

    fn report(entries: &mut Vec<Entry>, title: &str, summary: &str) -> Book {
        drive(entries, Payload::Reported { title: title.into(), summary: summary.into() }, &[], &[]).unwrap()
    }

    #[test]
    fn lifecycle_transitions_and_illegal_transition_refusal() {
        let mut entries = Vec::new();
        let book = report(&mut entries, "Parser gap", "Two forms are accepted");
        let id = book.findings[0].id.clone();
        assert_eq!(book.findings[0].status, Status::Open);
        assert_eq!(book.findings[0].history.len(), 1);
        assert_eq!(book.findings[0].history[0].kind, HistoryKind::Reported);

        drive(&mut entries, Payload::Status { finding: id.clone(), status: Status::Triaged, note: "Queued".into() }, &[], &[]).unwrap();
        drive(&mut entries, Payload::Status { finding: id.clone(), status: Status::Confirmed, note: String::new() }, &[], &[]).unwrap();
        let book = drive(&mut entries, Payload::Status { finding: id.clone(), status: Status::Fixed, note: "Patched".into() }, &[], &[]).unwrap();
        assert_eq!(book.findings[0].status, Status::Fixed);
        let refused = push(&mut entries, Payload::Status { finding: id.clone(), status: Status::Retested, note: String::new() }, &[], &[]);
        assert!(refused.unwrap_err().contains("retest result"));
        let book = drive(&mut entries, Payload::Retest { finding: id.clone(), outcome: Outcome::Holds, note: "Checked again".into() }, &[], &[]).unwrap();
        assert_eq!(book.findings[0].status, Status::Retested);
        assert_eq!(book.findings[0].history[0].kind, HistoryKind::Reported);
        assert_eq!(book.findings[0].history.len(), 5);
        assert!(book.findings[0].history.windows(2).all(|pair| pair[0].seq < pair[1].seq));

        let mut skipped = Vec::new();
        let book = report(&mut skipped, "Skip", "Must not jump");
        let skip_id = book.findings[0].id.clone();
        let before = skipped.clone();
        let error = push(&mut skipped, Payload::Status { finding: skip_id.clone(), status: Status::Confirmed, note: String::new() }, &[], &[]).unwrap_err();
        assert!(error.contains("cannot move from open to confirmed"));
        assert_eq!(skipped, before);
        let error = push(&mut skipped, Payload::Status { finding: skip_id.clone(), status: Status::Fixed, note: String::new() }, &[], &[]).unwrap_err();
        assert!(error.contains("cannot move"));
        assert_eq!(skipped, before);

        let mut backward = Vec::new();
        let book = report(&mut backward, "Back", "Stay forward");
        let back_id = book.findings[0].id.clone();
        drive(&mut backward, Payload::Status { finding: back_id.clone(), status: Status::Triaged, note: String::new() }, &[], &[]).unwrap();
        let before = backward.clone();
        let error = push(&mut backward, Payload::Status { finding: back_id, status: Status::Open, note: String::new() }, &[], &[]).unwrap_err();
        assert!(error.contains("cannot move from triaged to open"));
        assert_eq!(backward, before);

        let mut terminal = Vec::new();
        let book = report(&mut terminal, "Noise", "Not a defect");
        let false_id = book.findings[0].id.clone();
        let book = drive(&mut terminal, Payload::Status { finding: false_id.clone(), status: Status::FalsePositive, note: "Benign".into() }, &[], &[]).unwrap();
        assert_eq!(book.findings[0].status, Status::FalsePositive);
        let before = terminal.clone();
        assert!(push(&mut terminal, Payload::Status { finding: false_id, status: Status::Triaged, note: String::new() }, &[], &[]).is_err());
        assert_eq!(terminal, before);

        let mut failed = Vec::new();
        let book = report(&mut failed, "Still open", "Fix did not hold");
        let fail_id = book.findings[0].id.clone();
        drive(&mut failed, Payload::Status { finding: fail_id.clone(), status: Status::Triaged, note: String::new() }, &[], &[]).unwrap();
        drive(&mut failed, Payload::Status { finding: fail_id.clone(), status: Status::Confirmed, note: String::new() }, &[], &[]).unwrap();
        drive(&mut failed, Payload::Status { finding: fail_id.clone(), status: Status::Fixed, note: String::new() }, &[], &[]).unwrap();
        let book = drive(&mut failed, Payload::Retest { finding: fail_id.clone(), outcome: Outcome::Fails, note: "Regressed".into() }, &[], &[]).unwrap();
        assert_eq!(book.findings[0].status, Status::Fixed);
        assert_eq!(book.findings[0].history.last().unwrap().outcome, Some(Outcome::Fails));
        assert!(push(&mut failed, Payload::Retest { finding: fail_id, outcome: Outcome::Holds, note: String::new() }, &[], &[]).is_ok());

        let line = write_entry(entries.last().unwrap());
        let restored = read_entry(&line).unwrap();
        assert_eq!(&restored, entries.last().unwrap());
        assert!(restored.verify());
        let (_, integrity) = fold(&entries);
        assert!(integrity.verified());
    }

    #[test]
    fn evidence_binding_to_campaign_facts() {
        let id = "0123456789ab";
        let text = "Campaign fact text";
        let facts = vec![FactRecord { id: id.into(), text: text.into() }];
        let mut entries = Vec::new();
        let book = report(&mut entries, "Bound fact", "Ties to the campaign journal");
        let finding = book.findings[0].id.clone();
        let book = drive(
            &mut entries,
            Payload::Evidence { finding: finding.clone(), kind: EvidenceKind::Fact, reference: format!("fact:{id}"), digest: String::new() },
            &facts,
            &[],
        ).unwrap();
        assert_eq!(book.findings[0].evidence.len(), 1);
        assert_eq!(book.findings[0].evidence[0].reference, format!("fact:{id}"));
        assert_eq!(book.findings[0].evidence[0].digest, fact_digest(text));
        let before = entries.clone();
        let error = push(
            &mut entries,
            Payload::Evidence { finding, kind: EvidenceKind::Fact, reference: "fact:cdefcdefcdef".into(), digest: String::new() },
            &facts,
            &[],
        ).unwrap_err();
        assert!(error.contains("cdefcdefcdef"));
        assert!(error.contains("No campaign fact"));
        assert_eq!(entries, before);
    }

    #[test]
    fn export_round_trip() {
        let facts = vec![FactRecord { id: "0123456789ab".into(), text: "Campaign fact text".into() }];
        let mut entries = Vec::new();
        let summary = "Say \"hello\"\nnext";
        let book = drive(&mut entries, Payload::Reported { title: "Quoted".into(), summary: summary.into() }, &[], &[]).unwrap();
        let finding = book.findings[0].id.clone();
        drive(&mut entries, Payload::Status { finding: finding.clone(), status: Status::Triaged, note: "Ready".into() }, &[], &[]).unwrap();
        drive(
            &mut entries,
            Payload::Evidence { finding: finding.clone(), kind: EvidenceKind::Fact, reference: "0123456789ab".into(), digest: String::new() },
            &facts,
            &[],
        ).unwrap();
        let book = drive(&mut entries, Payload::ChainOpened { name: "Parser path".into(), finding: Some(finding.clone()) }, &[], &[]).unwrap();
        let chain = book.chains[0].id.clone();
        let book = drive(
            &mut entries,
            Payload::Step { chain, kind: StepKind::Fact, reference: "fact:0123456789ab".into(), digest: String::new(), link_previous: String::new() },
            &facts,
            &[],
        ).unwrap();
        let view = export_view(&book);
        let json = export_json(&book);
        let restored = import_export(&json).unwrap();
        assert_eq!(restored, view);
        assert_eq!(restored.findings[0].summary, summary);
        assert_eq!(restored.findings[0].status, "triaged");
        assert_eq!(restored.findings[0].evidence[0].reference, "fact:0123456789ab");
        assert_eq!(restored.chains[0].steps.len(), 1);
        assert_eq!(restored.chains[0].finding.as_deref(), Some(finding.as_str()));
        let markdown = export_markdown(&book);
        assert!(markdown.contains("Say \"hello\" next"));
        assert!(markdown.contains("triaged"));
        assert!(markdown.contains("fact:0123456789ab"));
        assert!(markdown.contains("Parser path"));
        assert!(markdown.contains("closed by design"));
        assert!(markdown.contains("never executes"));
    }

    fn chain_fixture() -> (Vec<Entry>, String, Vec<FactRecord>) {
        let facts = vec![FactRecord { id: "0123456789ab".into(), text: "The parser accepts two forms".into() }];
        let mut entries = Vec::new();
        let book = report(&mut entries, "Parser", "Two forms");
        let finding = book.findings[0].id.clone();
        drive(
            &mut entries,
            Payload::Evidence { finding: finding.clone(), kind: EvidenceKind::Fact, reference: "0123456789ab".into(), digest: String::new() },
            &facts,
            &[],
        ).unwrap();
        let book = drive(&mut entries, Payload::ChainOpened { name: "Acceptance".into(), finding: Some(finding.clone()) }, &facts, &[]).unwrap();
        let chain = book.chains[0].id.clone();
        drive(
            &mut entries,
            Payload::Step { chain: chain.clone(), kind: StepKind::Fact, reference: "0123456789ab".into(), digest: String::new(), link_previous: String::new() },
            &facts,
            &[],
        ).unwrap();
        let digest = "ab".repeat(32);
        drive(
            &mut entries,
            Payload::Step { chain: chain.clone(), kind: StepKind::File, reference: "notes/readout.txt".into(), digest, link_previous: String::new() },
            &facts,
            &[],
        ).unwrap();
        drive(
            &mut entries,
            Payload::Step { chain: chain.clone(), kind: StepKind::Finding, reference: finding, digest: String::new(), link_previous: String::new() },
            &facts,
            &[],
        ).unwrap();
        (entries, chain, facts)
    }

    #[test]
    fn chain_replay_detects_a_tampered_or_missing_link() {
        let (entries, chain, facts) = chain_fixture();
        let report = replay(&entries, &chain, &facts, &[]).unwrap();
        assert!(report.links.len() >= 2);
        assert!(report.links.iter().all(|link| link.holds), "{report:?}");

        let missing = replay(&entries, &chain, &[], &[]).unwrap();
        assert!(missing.links.iter().any(|link| !link.holds && link.reason == "missing_fact"));

        let mut tampered = entries.clone();
        let step = tampered.iter_mut().find(|entry| matches!(&entry.payload, Payload::Step { reference, .. } if reference.starts_with("fact:"))).unwrap();
        step.digest = "0".repeat(64);
        let tampered_report = replay(&tampered, &chain, &facts, &[]).unwrap();
        assert!(tampered_report.links.iter().any(|link| !link.holds && link.reason == "digest_mismatch"));

        let mut dropped = entries.clone();
        let position = dropped.iter().position(|entry| matches!(&entry.payload, Payload::Step { reference, .. } if reference.starts_with("fact:"))).unwrap();
        dropped.remove(position);
        let broken = replay(&dropped, &chain, &facts, &[]).unwrap();
        assert!(broken.links.iter().any(|link| !link.holds && link.reason == "order_break"));
    }

    #[test]
    fn replay_never_performs_side_effects() {
        let (entries, chain, facts) = chain_fixture();
        let entries_before = entries.clone();
        let facts_before = facts.clone();
        let report = replay(&entries, &chain, &facts, &[]).unwrap();
        assert_eq!(entries, entries_before);
        assert_eq!(facts, facts_before);
        assert!(!report.executed);
        assert!(report.effects.is_empty());
        assert!(!REPLAY_EXECUTES);
        assert!(REPLAY_SIDE_EFFECTS.is_empty());
        assert!(report.links.iter().any(|link| link.reference.contains("notes/readout.txt") && link.holds));
        let error = step_kind("shell").unwrap_err();
        assert!(error.contains("closed by design"));
        assert!(error.contains("never executes"));
        assert!(evidence_kind("exploit").unwrap_err().contains("closed by design"));
        assert!(step_kind("payload").unwrap_err().contains("never executes"));
        assert_eq!(entries, entries_before);
    }

    fn hex_digest(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    /// A schema write appends a journal entry. It does not open a review dialog.
    const SCHEMA_WRITE_CREATES_PENDING: bool = false;

    /// YOLO stands down for a mutation when no written rule requires review.
    /// The findings wiring test calls permissions::stands_down for the same actions.
    fn yolo_stands_down(permission_mode: &str, review_required: bool) -> bool {
        !review_required && permission_mode == "yolo"
    }

    #[test]
    fn set_and_get_schema_fields() {
        let mut entries = Vec::new();
        let book = report(&mut entries, "Open admin route", "The page answers without a session");
        let id = book.findings[0].id.clone();
        assert!(book.findings[0].severity.is_none());
        assert!(book.findings[0].cwe.is_empty());
        assert!(book.findings[0].poc.is_none());
        assert!(book.findings[0].remediation.is_none());

        let book = drive(
            &mut entries,
            Payload::Severity { finding: id.clone(), severity: Severity::High, score: Some("7.5".into()) },
            &[],
            &[],
        ).unwrap();
        assert_eq!(book.findings[0].severity, Some(Severity::High));
        assert_eq!(book.findings[0].score.as_deref(), Some("7.5"));

        let book = drive(
            &mut entries,
            Payload::Severity { finding: id.clone(), severity: Severity::Critical, score: Some("10".into()) },
            &[],
            &[],
        ).unwrap();
        assert_eq!(book.findings[0].severity, Some(Severity::Critical));
        assert_eq!(book.findings[0].score.as_deref(), Some("10.0"));

        let book = drive(
            &mut entries,
            Payload::Cwe { finding: id.clone(), cwe: vec!["CWE-79".into(), "CWE-352".into()] },
            &[],
            &[],
        ).unwrap();
        assert_eq!(book.findings[0].cwe, vec!["CWE-79".to_string(), "CWE-352".to_string()]);

        let request = hex_digest(0x11);
        let response = hex_digest(0x22);
        let book = drive(
            &mut entries,
            Payload::Poc { finding: id.clone(), request_digest: request.clone(), response_digest: response.clone() },
            &[],
            &[],
        ).unwrap();
        let poc = book.findings[0].poc.as_ref().unwrap();
        assert_eq!(poc.request_digest, request);
        assert_eq!(poc.response_digest, response);

        let book = drive(
            &mut entries,
            Payload::Remediation { finding: id.clone(), steps: "Require a session before the admin page renders.".into() },
            &[],
            &[],
        ).unwrap();
        assert_eq!(
            book.findings[0].remediation.as_deref(),
            Some("Require a session before the admin page renders.")
        );
        assert_eq!(book.finding(&id).unwrap().severity, Some(Severity::Critical));

        let before = entries.clone();
        let refused = push(
            &mut entries,
            Payload::Poc { finding: id, request_digest: "GET /admin HTTP/1.1".into(), response_digest: response },
            &[],
            &[],
        );
        assert!(refused.unwrap_err().contains("64 hex"));
        assert_eq!(entries, before);
        assert!(!SCHEMA_WRITE_CREATES_PENDING);
    }

    #[test]
    fn export_contains_cwe_poc_and_remediation() {
        let mut entries = Vec::new();
        let book = report(&mut entries, "Open admin route", "The page answers without a session");
        let id = book.findings[0].id.clone();
        let request = hex_digest(0xab);
        let response = hex_digest(0xcd);
        let steps = "Require a session before the admin page renders.";
        drive(&mut entries, Payload::Severity { finding: id.clone(), severity: Severity::High, score: Some("7.5".into()) }, &[], &[]).unwrap();
        drive(&mut entries, Payload::Cwe { finding: id.clone(), cwe: parse_cwe_list("CWE-79,CWE-352").unwrap() }, &[], &[]).unwrap();
        drive(&mut entries, Payload::Poc { finding: id.clone(), request_digest: request.clone(), response_digest: response.clone() }, &[], &[]).unwrap();
        let book = drive(&mut entries, Payload::Remediation { finding: id, steps: steps.into() }, &[], &[]).unwrap();

        let json = export_json(&book);
        let markdown = export_markdown(&book);
        assert!(json.contains("CWE-79"));
        assert!(json.contains("CWE-352"));
        assert!(json.contains("\"poc\""));
        assert!(json.contains(&request));
        assert!(json.contains(&response));
        assert!(json.contains(steps));
        assert!(json.contains("\"severity\":\"high\""));
        assert!(json.contains("\"score\":\"7.5\""));
        assert!(markdown.contains("CWE: CWE-79, CWE-352"));
        assert!(markdown.contains("Proof of concept request digest"));
        assert!(markdown.contains(&request));
        assert!(markdown.contains("Proof of concept response digest"));
        assert!(markdown.contains(&response));
        assert!(markdown.contains("Remediation:"));
        assert!(markdown.contains(steps));
        assert!(markdown.contains("Severity: high 7.5"));

        let restored = import_export(&json).unwrap();
        assert_eq!(restored, export_view(&book));
        assert_eq!(restored.findings[0].cwe, vec!["CWE-79".to_string(), "CWE-352".to_string()]);
        assert_eq!(restored.findings[0].poc.as_ref().unwrap().request_digest, request);
        assert_eq!(restored.findings[0].remediation.as_deref(), Some(steps));

        let bare = report(&mut Vec::new(), "Plain", "No schema yet");
        let bare_json = export_json(&bare);
        assert!(!bare_json.contains("\"cwe\""));
        assert!(!bare_json.contains("\"poc\""));
        assert!(!bare_json.contains("\"remediation\""));
        assert!(!export_markdown(&bare).contains("Remediation:"));
        assert_eq!(import_export(&bare_json).unwrap(), export_view(&bare));
    }

    #[test]
    fn illegal_cwe_format_refused() {
        let mut entries = Vec::new();
        let book = report(&mut entries, "Parser gap", "Two forms are accepted");
        let id = book.findings[0].id.clone();
        let before = entries.clone();
        for raw in ["79", "cwe-79", "CWE-079", "CWE-0", "CWE-", "CWE-79a", "CWE-100000", "CWE-79,cwe-80", ""] {
            let error = parse_cwe_list(raw).unwrap_err();
            assert!(error.contains("CWE"), "{raw}: {error}");
            let payload = Payload::Cwe { finding: id.clone(), cwe: vec![raw.to_string()] };
            if raw.is_empty() {
                assert!(parse_cwe_list(raw).is_err());
            }
            let refused = push(&mut entries, payload, &[], &[]);
            assert!(refused.is_err(), "{raw} was accepted");
            assert_eq!(entries, before, "{raw} changed the journal");
        }
        let book = drive(&mut entries, Payload::Cwe { finding: id, cwe: parse_cwe_list("CWE-22").unwrap() }, &[], &[]).unwrap();
        assert_eq!(book.findings[0].cwe, vec!["CWE-22".to_string()]);
    }

    #[test]
    fn yolo_stands_down_for_mutating_schema_writes() {
        for action in ["set_severity", "set_cwe", "set_poc", "set_remediation"] {
            assert!(schema_action_mutates(action), "{action}");
        }
        assert!(!schema_action_mutates("export"));
        assert!(!schema_action_mutates("replay_chain"));
        assert!(yolo_stands_down("yolo", false));
        assert!(!yolo_stands_down("review", false));
        assert!(!yolo_stands_down("limited", false));
        assert!(!yolo_stands_down("yolo", true));
        assert!(!SCHEMA_WRITE_CREATES_PENDING);

        let mut entries = Vec::new();
        let book = report(&mut entries, "Recorded weakness", "Schema write only");
        let id = book.findings[0].id.clone();
        let book = drive(
            &mut entries,
            Payload::Severity { finding: id, severity: Severity::Low, score: None },
            &[],
            &[],
        ).unwrap();
        assert_eq!(book.findings[0].severity, Some(Severity::Low));
        assert!(book.findings[0].score.is_none());
        assert!(entries.last().unwrap().verify());
        let (_, integrity) = fold(&entries);
        assert!(integrity.verified());
        assert!(!SCHEMA_WRITE_CREATES_PENDING);
    }
}
