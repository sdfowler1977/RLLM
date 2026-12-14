//! Typed assessment journal: goal, acceptance criteria, surface and explore
//! nodes, a priority intent queue, and receipt digests.
//!
//! The model performs no I/O and does not run a named tool. A receipt records
//! a digest of a result the caller already holds. Pause and resume are journal
//! entries. The fold reports a broken chain; it does not hide it and it does
//! not invent a review dialog.

pub const MAX_ENTRIES: usize = 512;
pub const MAX_GOAL: usize = 1024;
pub const MAX_TEXT: usize = 1024;
pub const MAX_LABEL: usize = 256;
pub const MAX_NOTE: usize = 512;
pub const MAX_CRITERIA: usize = 16;
pub const MAX_PRIORITY: u32 = 100;
pub const MIN_DIGEST: usize = 2;
pub const MAX_DIGEST: usize = 32;
pub const MAX_DIGEST_BODY: usize = 240;
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn digest_bytes(bytes: &[u8]) -> String {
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
        for (i, slot) in data.iter_mut().enumerate() {
            let index = block * 64 + i;
            *slot = if index < bytes.len() {
                bytes[index]
            } else if index == bytes.len() {
                0x80
            } else if index >= blocks * 64 - 8 {
                ((bytes.len() as u64 * 8) >> ((blocks * 64 - 1 - index) * 8)) as u8
            } else {
                0
            };
        }
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut x] = h;
        for i in 0..64 {
            let t1 = x
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add((a & b) ^ (a & c) ^ (b & c));
            x = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (i, value) in [a, b, c, d, e, f, g, x].iter().enumerate() {
            h[i] = h[i].wrapping_add(*value);
        }
    }
    h.iter().map(|value| format!("{value:08x}")).collect()
}

pub fn bounded(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

pub fn tool_label(value: &str) -> bool {
    (1..=64).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

pub fn hex_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// List is the only read. Every other action appends to the journal.
pub fn read_only_action(action: &str) -> bool {
    action == "list_graph"
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Running,
    Paused,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Paused => "paused",
        }
    }
}

impl Default for Phase {
    fn default() -> Self {
        Self::Running
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    AttackSurface,
    Explore,
}

impl NodeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AttackSurface => "attack_surface",
            Self::Explore => "explore",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "attack_surface" => Some(Self::AttackSurface),
            "explore" => Some(Self::Explore),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Store {
    Hot,
    Cold,
}

impl Store {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Cold => "cold",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntentState {
    Open,
    Blocked,
}

impl IntentState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CriterionState {
    Open,
    Met,
}

impl CriterionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Met => "met",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Opened,
    NodeAdded,
    IntentAdded,
    ReceiptAttached,
    Paused,
    Resumed,
    NodeArchived,
    DigestFolded,
    NodeRestored,
}

impl EntryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Opened => "assessment_opened",
            Self::NodeAdded => "node_added",
            Self::IntentAdded => "intent_added",
            Self::ReceiptAttached => "receipt_attached",
            Self::Paused => "assessment_paused",
            Self::Resumed => "assessment_resumed",
            Self::NodeArchived => "node_archived",
            Self::DigestFolded => "digest_folded",
            Self::NodeRestored => "node_restored",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "assessment_opened" => Some(Self::Opened),
            "node_added" => Some(Self::NodeAdded),
            "intent_added" => Some(Self::IntentAdded),
            "receipt_attached" => Some(Self::ReceiptAttached),
            "assessment_paused" => Some(Self::Paused),
            "assessment_resumed" => Some(Self::Resumed),
            "node_archived" => Some(Self::NodeArchived),
            "digest_folded" => Some(Self::DigestFolded),
            "node_restored" => Some(Self::NodeRestored),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptDraft {
    pub tool: String,
    pub result_digest: String,
    pub note: String,
    pub node: Option<String>,
    pub intent: Option<String>,
    pub criterion: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    Opened { goal: String, criteria: Vec<String> },
    NodeAdded { kind: NodeKind, label: String, parent: Option<String> },
    IntentAdded { text: String, priority: u32, node: Option<String>, prerequisite: Option<String> },
    ReceiptAttached { draft: ReceiptDraft },
    Paused,
    Resumed,
    NodeArchived { node: String },
    DigestFolded { body: String, members: Vec<String> },
    NodeRestored { node: String },
}

impl Payload {
    pub fn kind(&self) -> EntryKind {
        match self {
            Self::Opened { .. } => EntryKind::Opened,
            Self::NodeAdded { .. } => EntryKind::NodeAdded,
            Self::IntentAdded { .. } => EntryKind::IntentAdded,
            Self::ReceiptAttached { .. } => EntryKind::ReceiptAttached,
            Self::Paused => EntryKind::Paused,
            Self::Resumed => EntryKind::Resumed,
            Self::NodeArchived { .. } => EntryKind::NodeArchived,
            Self::DigestFolded { .. } => EntryKind::DigestFolded,
            Self::NodeRestored { .. } => EntryKind::NodeRestored,
        }
    }

    pub fn canonical(&self) -> String {
        match self {
            Self::Opened { goal, criteria } => {
                format!("opened|{}|{}", field(goal), criteria.iter().map(|item| field(item)).collect::<Vec<_>>().join(";"))
            }
            Self::NodeAdded { kind, label, parent } => format!("node|{}|{}|{}", kind.as_str(), field(label), optional(parent)),
            Self::IntentAdded { text, priority, node, prerequisite } => {
                format!("intent|{}|{}|{}|{}", field(text), priority, optional(node), optional(prerequisite))
            }
            Self::ReceiptAttached { draft } => receipt_canonical(draft),
            Self::Paused => "paused".to_string(),
            Self::Resumed => "resumed".to_string(),
            Self::NodeArchived { node } => format!("archived|{}", field(node)),
            Self::DigestFolded { body, members } => format!(
                "digest|{}|{}",
                field(body),
                members.iter().map(|item| field(item)).collect::<Vec<_>>().join(";")
            ),
            Self::NodeRestored { node } => format!("restored|{}", field(node)),
        }
    }
}

fn receipt_canonical(draft: &ReceiptDraft) -> String {
    format!(
        "receipt|{}|{}|{}|{}|{}|{}",
        field(&draft.tool),
        field(&draft.result_digest),
        field(&draft.note),
        optional(&draft.node),
        optional(&draft.intent),
        optional(&draft.criterion)
    )
}

pub fn body_digest(draft: &ReceiptDraft) -> String {
    digest_bytes(receipt_canonical(draft).as_bytes())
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub nodes: usize,
    pub intents: usize,
    pub receipts: usize,
    pub criteria: usize,
    pub criteria_met: usize,
    pub cold: usize,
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
        let material = format!("{}\u{1}{}\u{1}{}\u{1}{}", self.seq, self.payload.kind().as_str(), self.previous, self.payload.canonical());
        digest_bytes(material.as_bytes())
    }

    pub fn verify(&self) -> bool {
        self.digest == self.compute_digest()
    }
}

pub fn object_id(kind: &str, seq: u64, index: usize, text: &str) -> String {
    let digest = digest_bytes(format!("{kind}\u{1}{seq}\u{1}{index}\u{1}{text}").as_bytes());
    digest[..12].to_string()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub id: String,
    pub kind: NodeKind,
    pub label: String,
    pub parent: Option<String>,
    pub store: Store,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    pub id: String,
    pub text: String,
    pub priority: u32,
    pub node: Option<String>,
    pub prerequisite: Option<String>,
    pub state: IntentState,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Criterion {
    pub id: String,
    pub text: String,
    pub state: CriterionState,
    pub receipt: Option<String>,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub id: String,
    pub tool: String,
    pub result_digest: String,
    pub note: String,
    pub node: Option<String>,
    pub intent: Option<String>,
    pub criterion: Option<String>,
    pub body_digest: String,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub kind: &'static str,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Assessment {
    pub opened: bool,
    pub goal: String,
    pub phase: Phase,
    pub criteria: Vec<Criterion>,
    pub nodes: Vec<Node>,
    pub intents: Vec<Intent>,
    pub receipts: Vec<Receipt>,
    pub digests: Vec<Digest>,
    pub restored: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Digest {
    pub id: String,
    pub body: String,
    pub members: Vec<String>,
    pub seq: u64,
}

impl Assessment {
    pub fn counts(&self) -> Counts {
        Counts {
            nodes: self.nodes.len(),
            intents: self.intents.len(),
            receipts: self.receipts.len(),
            criteria: self.criteria.len(),
            criteria_met: self.criteria.iter().filter(|item| item.state == CriterionState::Met).count(),
            cold: self.nodes.iter().filter(|item| item.store == Store::Cold).count(),
        }
    }

    pub fn phase_label(&self) -> &'static str {
        if self.opened { self.phase.as_str() } else { "none" }
    }

    pub fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|item| item.id == id)
    }

    /// A folded member stays hidden until expand marks it restored.
    pub fn hidden(&self, id: &str) -> bool {
        let covered = self.digests.iter().any(|digest| digest.members.iter().any(|member| member == id));
        let restored = self.restored.iter().any(|item| item == id);
        covered && !restored
    }

    pub fn intent(&self, id: &str) -> Option<&Intent> {
        self.intents.iter().find(|item| item.id == id)
    }

    pub fn criterion(&self, id: &str) -> Option<&Criterion> {
        self.criteria.iter().find(|item| item.id == id)
    }

    /// Ready intents come before blocked ones. Higher priority comes first.
    /// Equal priority keeps the older intent first.
    pub fn queue(&self) -> Vec<&Intent> {
        let mut items: Vec<&Intent> = self.intents.iter().collect();
        items.sort_by_key(|intent| {
            let tier = if intent.state == IntentState::Blocked { 1 } else { 0 };
            (tier, std::cmp::Reverse(intent.priority), intent.seq)
        });
        items
    }

    pub fn edges(&self) -> Vec<Edge> {
        let mut edges = Vec::new();
        for node in &self.nodes {
            if let Some(parent) = &node.parent {
                edges.push(Edge { from: node.id.clone(), to: parent.clone(), kind: "parent" });
            }
        }
        for intent in &self.intents {
            if let Some(node) = &intent.node {
                edges.push(Edge { from: intent.id.clone(), to: node.clone(), kind: "about" });
            }
            if let Some(node) = &intent.prerequisite {
                edges.push(Edge { from: intent.id.clone(), to: node.clone(), kind: "prerequisite" });
            }
        }
        for receipt in &self.receipts {
            if let Some(node) = &receipt.node {
                edges.push(Edge { from: receipt.id.clone(), to: node.clone(), kind: "receipt" });
            }
            if let Some(intent) = &receipt.intent {
                edges.push(Edge { from: receipt.id.clone(), to: intent.clone(), kind: "receipt" });
            }
            if let Some(criterion) = &receipt.criterion {
                edges.push(Edge { from: receipt.id.clone(), to: criterion.clone(), kind: "evidence" });
            }
        }
        edges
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
        if self.broken_at.is_some() { "broken" } else if self.drift_at.is_some() { "drift" } else { "verified" }
    }
}

pub fn fold(entries: &[Entry]) -> (Assessment, Integrity) {
    let mut assessment = Assessment::default();
    let mut integrity = Integrity { entries: entries.len(), ..Integrity::default() };
    let mut previous = GENESIS.to_string();
    let mut intact = true;
    for (index, entry) in entries.iter().enumerate() {
        let seq = index as u64 + 1;
        if intact {
            if entry.seq != seq || entry.previous != previous || !entry.verify() {
                intact = false;
                integrity.broken_at = Some(entry.seq);
            } else {
                integrity.verified_entries += 1;
            }
        }
        previous = entry.digest.clone();
        apply(&mut assessment, entry, seq);
        if integrity.drift_at.is_none() && assessment.counts() != entry.counts {
            integrity.drift_at = Some(entry.seq);
        }
    }
    (assessment, integrity)
}

pub fn counts_after(entries: &[Entry], payload: &Payload) -> Counts {
    let (mut assessment, _) = fold(entries);
    let seq = entries.len() as u64 + 1;
    let probe = Entry { seq, payload: payload.clone(), previous: String::new(), digest: String::new(), counts: Counts::default() };
    apply(&mut assessment, &probe, seq);
    assessment.counts()
}

fn apply(assessment: &mut Assessment, entry: &Entry, seq: u64) {
    match &entry.payload {
        Payload::Opened { goal, criteria } => {
            assessment.opened = true;
            assessment.goal = goal.clone();
            assessment.phase = Phase::Running;
            for (index, text) in criteria.iter().enumerate() {
                assessment.criteria.push(Criterion {
                    id: object_id("criterion", seq, index, text),
                    text: text.clone(),
                    state: CriterionState::Open,
                    receipt: None,
                    seq,
                });
            }
        }
        Payload::NodeAdded { kind, label, parent } => {
            assessment.nodes.push(Node {
                id: object_id("node", seq, 0, label),
                kind: *kind,
                label: label.clone(),
                parent: parent.clone(),
                store: Store::Hot,
                seq,
            });
        }
        Payload::IntentAdded { text, priority, node, prerequisite } => {
            let state = match prerequisite {
                Some(id) if assessment.node(id).is_none() => IntentState::Blocked,
                _ => IntentState::Open,
            };
            assessment.intents.push(Intent {
                id: object_id("intent", seq, 0, text),
                text: text.clone(),
                priority: *priority,
                node: node.clone(),
                prerequisite: prerequisite.clone(),
                state,
                seq,
            });
        }
        Payload::ReceiptAttached { draft } => {
            let id = object_id("receipt", seq, 0, &draft.result_digest);
            if let Some(criterion_id) = &draft.criterion {
                if let Some(criterion) = assessment.criteria.iter_mut().find(|item| &item.id == criterion_id) {
                    if criterion.state == CriterionState::Open {
                        criterion.state = CriterionState::Met;
                        criterion.receipt = Some(id.clone());
                    }
                }
            }
            assessment.receipts.push(Receipt {
                id,
                tool: draft.tool.clone(),
                result_digest: draft.result_digest.clone(),
                note: draft.note.clone(),
                node: draft.node.clone(),
                intent: draft.intent.clone(),
                criterion: draft.criterion.clone(),
                body_digest: body_digest(draft),
                seq,
            });
        }
        Payload::Paused => {
            if assessment.opened {
                assessment.phase = Phase::Paused;
            }
        }
        Payload::Resumed => {
            if assessment.opened {
                assessment.phase = Phase::Running;
            }
        }
        Payload::NodeArchived { node } => {
            if let Some(record) = assessment.nodes.iter_mut().find(|item| &item.id == node) {
                if record.kind == NodeKind::Explore {
                    record.store = Store::Cold;
                }
            }
        }
        Payload::DigestFolded { body, members } => {
            assessment.digests.push(Digest {
                id: object_id("digest", seq, 0, body),
                body: body.clone(),
                members: members.clone(),
                seq,
            });
        }
        Payload::NodeRestored { node } => {
            if let Some(record) = assessment.nodes.iter_mut().find(|item| &item.id == node) {
                if record.kind == NodeKind::Explore {
                    record.store = Store::Hot;
                }
            }
            if !assessment.restored.iter().any(|item| item == node) {
                assessment.restored.push(node.clone());
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Open { goal: String, criteria: Vec<String> },
    AddNode { kind: NodeKind, label: String, parent: Option<String> },
    AddIntent { text: String, priority: u32, node: Option<String>, prerequisite: Option<String> },
    AttachReceipt { draft: ReceiptDraft },
    Pause,
    Resume,
    List,
    ArchiveNode { node: String },
    FoldDigest { body: String, members: Vec<String> },
    RestoreNode { node: String },
}

fn require_text(value: &str, max: usize, label: &str) -> Result<(), String> {
    if bounded(value, max) { Ok(()) } else { Err(format!("Assessment {label} must contain 1–{max} bytes and no control characters")) }
}

fn require_running(assessment: &Assessment) -> Result<(), String> {
    if !assessment.opened {
        return Err("Open an assessment before writing it".into());
    }
    if assessment.phase == Phase::Paused {
        return Err("The assessment is paused; resume it before writing".into());
    }
    Ok(())
}

fn require_node<'a>(assessment: &'a Assessment, id: &str) -> Result<&'a Node, String> {
    assessment.node(id).ok_or_else(|| format!("No assessment node has the id {id}"))
}

/// Decide whether this request may append. `Ok(None)` is the read.
/// A refusal is local to this request. It does not create a pending review.
pub fn prepare(entries: &[Entry], request: Request) -> Result<Option<Payload>, String> {
    let (assessment, _) = fold(entries);
    let payload = match request {
        Request::List => return Ok(None),
        Request::Open { goal, criteria } => {
            if assessment.opened {
                return Err("The assessment is already open".into());
            }
            require_text(&goal, MAX_GOAL, "goal")?;
            if criteria.is_empty() || criteria.len() > MAX_CRITERIA {
                return Err(format!("Assessment criteria must hold 1–{MAX_CRITERIA} entries"));
            }
            for item in &criteria {
                require_text(item, MAX_TEXT, "criterion")?;
            }
            Payload::Opened { goal, criteria }
        }
        Request::AddNode { kind, label, parent } => {
            require_running(&assessment)?;
            require_text(&label, MAX_LABEL, "label")?;
            if let Some(id) = &parent {
                require_node(&assessment, id)?;
            }
            Payload::NodeAdded { kind, label, parent }
        }
        Request::AddIntent { text, priority, node, prerequisite } => {
            require_running(&assessment)?;
            require_text(&text, MAX_TEXT, "text")?;
            if priority > MAX_PRIORITY {
                return Err(format!("Assessment priority must be 0–{MAX_PRIORITY}"));
            }
            if let Some(id) = &node {
                require_node(&assessment, id)?;
            }
            if let Some(id) = &prerequisite {
                require_node(&assessment, id)?;
            }
            Payload::IntentAdded { text, priority, node, prerequisite }
        }
        Request::AttachReceipt { draft } => {
            require_running(&assessment)?;
            if !tool_label(&draft.tool) {
                return Err("Assessment tool must be 1–64 lowercase letters, digits, or underscores".into());
            }
            if !hex_digest(&draft.result_digest) {
                return Err("Assessment result_digest must be 64 lowercase hex characters".into());
            }
            if !draft.note.is_empty() {
                require_text(&draft.note, MAX_NOTE, "note")?;
            }
            if let Some(id) = &draft.node {
                require_node(&assessment, id)?;
            }
            if let Some(id) = &draft.intent {
                if assessment.intent(id).is_none() {
                    return Err(format!("No assessment intent has the id {id}"));
                }
            }
            if let Some(id) = &draft.criterion {
                if assessment.criterion(id).is_none() {
                    return Err(format!("No assessment criterion has the id {id}"));
                }
            }
            Payload::ReceiptAttached { draft }
        }
        Request::Pause => {
            if !assessment.opened {
                return Err("Open an assessment before writing it".into());
            }
            if assessment.phase == Phase::Paused {
                return Err("The assessment is already paused".into());
            }
            Payload::Paused
        }
        Request::Resume => {
            if !assessment.opened {
                return Err("Open an assessment before writing it".into());
            }
            if assessment.phase != Phase::Paused {
                return Err("The assessment is already running".into());
            }
            Payload::Resumed
        }
        Request::ArchiveNode { node } => {
            require_running(&assessment)?;
            let record = require_node(&assessment, &node)?;
            if record.kind != NodeKind::Explore {
                return Err("Attack-surface nodes stay in the shared graph".into());
            }
            if record.store == Store::Cold {
                return Err("The explore node is already cold".into());
            }
            Payload::NodeArchived { node }
        }
        Request::FoldDigest { body, members } => {
            require_running(&assessment)?;
            require_text(&body, MAX_DIGEST_BODY, "digest")?;
            if !(MIN_DIGEST..=MAX_DIGEST).contains(&members.len()) {
                return Err(format!("A digest folds {MIN_DIGEST}–{MAX_DIGEST} cold explore nodes"));
            }
            for (index, id) in members.iter().enumerate() {
                if members[..index].iter().any(|prior| prior == id) {
                    return Err(format!("Digest member {id} is repeated"));
                }
                let record = require_node(&assessment, id)?;
                if record.kind != NodeKind::Explore {
                    return Err("Only explore nodes fold into a digest".into());
                }
                if record.store != Store::Cold {
                    return Err(format!("Node {id} is not cold"));
                }
                if assessment.hidden(id) {
                    return Err(format!("Node {id} is already folded"));
                }
            }
            Payload::DigestFolded { body, members }
        }
        Request::RestoreNode { node } => {
            require_running(&assessment)?;
            let record = require_node(&assessment, &node)?;
            if !assessment.digests.iter().any(|digest| digest.members.iter().any(|member| member == &node)) {
                return Err(format!("Node {node} is not in a digest"));
            }
            if record.store != Store::Cold || assessment.restored.iter().any(|item| item == &node) {
                return Err(format!("Node {node} is already restored"));
            }
            Payload::NodeRestored { node }
        }
    };
    Ok(Some(payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append(entries: &mut Vec<Entry>, payload: Payload) -> Assessment {
        let seq = entries.len() as u64 + 1;
        let previous = entries.last().map(|item| item.digest.clone()).unwrap_or_else(|| GENESIS.to_string());
        let mut item = Entry { seq, payload, previous, digest: String::new(), counts: Counts::default() };
        item.counts = counts_after(entries, &item.payload);
        item.digest = item.compute_digest();
        entries.push(item);
        fold(entries).0
    }

    fn run(entries: &mut Vec<Entry>, request: Request) -> Result<Assessment, String> {
        match prepare(entries, request)? {
            None => Ok(fold(entries).0),
            Some(payload) => Ok(append(entries, payload)),
        }
    }

    fn opened() -> (Vec<Entry>, Assessment) {
        let mut entries = Vec::new();
        let view = run(&mut entries, Request::Open {
            goal: "Confirm the public entry points".into(),
            criteria: vec!["Each entry point has a recorded digest".into(), "The queue can be paused and resumed".into()],
        })
        .unwrap();
        (entries, view)
    }

    #[test]
    fn open_assessment() {
        assert_eq!(digest_bytes(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        let (mut entries, view) = opened();
        assert_eq!(view.goal, "Confirm the public entry points");
        assert_eq!(view.phase_label(), "running");
        assert_eq!(view.criteria.len(), 2);
        assert!(view.criteria.iter().all(|item| item.state == CriterionState::Open));
        let (_, integrity) = fold(&entries);
        assert!(integrity.verified());
        assert_eq!(integrity.entries, 1);
        let before = entries.len();
        let again = run(&mut entries, Request::Open { goal: "Other".into(), criteria: vec!["Another criterion".into()] });
        assert!(again.is_err());
        assert_eq!(entries.len(), before);
    }

    #[test]
    fn add_node_and_intent() {
        let (mut entries, _opened) = opened();
        let view = run(&mut entries, Request::AddNode { kind: NodeKind::AttackSurface, label: "Public name".into(), parent: None }).unwrap();
        let surface = view.nodes[0].id.clone();
        assert_eq!(view.nodes[0].kind, NodeKind::AttackSurface);
        assert_eq!(view.nodes[0].store, Store::Hot);
        let view = run(&mut entries, Request::AddNode { kind: NodeKind::Explore, label: "Name record".into(), parent: Some(surface.clone()) }).unwrap();
        let explore = view.nodes[1].id.clone();
        assert_eq!(view.nodes[1].parent.as_deref(), Some(surface.as_str()));
        run(&mut entries, Request::AddIntent { text: "Note the name record".into(), priority: 10, node: Some(explore.clone()), prerequisite: Some(surface.clone()) }).unwrap();
        let view = run(&mut entries, Request::AddIntent { text: "Read the published record".into(), priority: 80, node: Some(explore.clone()), prerequisite: None }).unwrap();
        let queue = view.queue();
        assert_eq!(queue[0].priority, 80);
        assert_eq!(queue[1].priority, 10);
        assert!(queue.iter().all(|item| item.state == IntentState::Open));
        let refused = run(&mut entries, Request::ArchiveNode { node: surface.clone() });
        assert!(refused.unwrap_err().contains("stay in the shared graph"));
        let view = run(&mut entries, Request::ArchiveNode { node: explore }).unwrap();
        assert_eq!(view.counts().cold, 1);
        assert_eq!(view.counts().nodes, 2);
        assert!(view.nodes.iter().any(|item| item.kind == NodeKind::Explore && item.store == Store::Cold));
        append(&mut entries, Payload::IntentAdded { text: "Wait for a missing node".into(), priority: 100, node: None, prerequisite: Some("missing".into()) });
        let (view, integrity) = fold(&entries);
        assert!(integrity.verified());
        let queue = view.queue();
        assert_eq!(queue.last().unwrap().state, IntentState::Blocked);
        assert!(queue[..queue.len() - 1].iter().all(|item| item.state == IntentState::Open));
    }

    #[test]
    fn attach_receipt() {
        let (mut entries, view) = opened();
        let criterion = view.criteria[0].id.clone();
        let view = run(&mut entries, Request::AddNode { kind: NodeKind::Explore, label: "Entry point".into(), parent: None }).unwrap();
        let node = view.nodes[0].id.clone();
        let view = run(&mut entries, Request::AddIntent { text: "Record the entry point".into(), priority: 50, node: Some(node.clone()), prerequisite: None }).unwrap();
        let intent = view.intents[0].id.clone();
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let draft = ReceiptDraft { tool: "web_read".into(), result_digest: digest.into(), note: "Published record names the entry point".into(), node: Some(node), intent: Some(intent), criterion: Some(criterion.clone()) };
        let expected_body = body_digest(&draft);
        let view = run(&mut entries, Request::AttachReceipt { draft: draft.clone() }).unwrap();
        assert_eq!(view.receipts.len(), 1);
        assert_eq!(view.receipts[0].result_digest, digest);
        assert_eq!(view.receipts[0].body_digest, expected_body);
        assert_eq!(view.receipts[0].tool, "web_read");
        let met = view.criterion(&criterion).unwrap();
        assert_eq!(met.state, CriterionState::Met);
        assert_eq!(met.receipt.as_deref(), Some(view.receipts[0].id.as_str()));
        assert_eq!(view.counts().criteria_met, 1);
        assert!(view.criteria.iter().any(|item| item.state == CriterionState::Open));
        let bad = run(&mut entries, Request::AttachReceipt { draft: ReceiptDraft { result_digest: "abc".into(), ..draft } });
        assert!(bad.is_err());
        let (_, integrity) = fold(&entries);
        assert!(integrity.verified());
    }

    #[test]
    fn pause_and_resume() {
        let (mut entries, _) = opened();
        let view = run(&mut entries, Request::AddNode { kind: NodeKind::AttackSurface, label: "Shared surface".into(), parent: None }).unwrap();
        let kept = view.nodes[0].id.clone();
        let view = run(&mut entries, Request::Pause).unwrap();
        assert_eq!(view.phase_label(), "paused");
        assert!(run(&mut entries, Request::AddNode { kind: NodeKind::Explore, label: "Blocked while paused".into(), parent: None }).is_err());
        assert!(run(&mut entries, Request::Pause).is_err());
        let during = fold(&entries).0;
        assert_eq!(during.node(&kept).map(|item| item.label.as_str()), Some("Shared surface"));
        assert_eq!(during.nodes.len(), 1);
        let view = run(&mut entries, Request::Resume).unwrap();
        assert_eq!(view.phase_label(), "running");
        assert_eq!(view.nodes.len(), 1);
        let view = run(&mut entries, Request::AddIntent { text: "Continue after resume".into(), priority: 1, node: Some(kept), prerequisite: None }).unwrap();
        assert_eq!(view.intents.len(), 1);
        assert!(run(&mut entries, Request::Resume).is_err());
        let (_, integrity) = fold(&entries);
        assert!(integrity.verified());
        assert_eq!(integrity.entries, 5);
        assert!(entries.iter().any(|item| item.payload.kind() == EntryKind::Paused));
        assert!(entries.iter().any(|item| item.payload.kind() == EntryKind::Resumed));
    }

    #[test]
    fn list_graph() {
        let (mut entries, _) = opened();
        let view = run(&mut entries, Request::AddNode { kind: NodeKind::AttackSurface, label: "Public name".into(), parent: None }).unwrap();
        let surface = view.nodes[0].id.clone();
        run(&mut entries, Request::AddNode { kind: NodeKind::Explore, label: "Name record".into(), parent: Some(surface.clone()) }).unwrap();
        run(&mut entries, Request::AddIntent { text: "Read the record".into(), priority: 40, node: Some(surface.clone()), prerequisite: None }).unwrap();
        let view = run(&mut entries, Request::List).unwrap();
        assert_eq!(view.phase_label(), "running");
        assert_eq!(view.nodes.len(), 2);
        assert!(view.nodes.iter().any(|item| item.kind == NodeKind::AttackSurface));
        assert!(view.nodes.iter().any(|item| item.kind == NodeKind::Explore));
        assert!(view.edges().iter().any(|edge| edge.kind == "parent" && edge.to == surface));
        assert_eq!(view.queue().len(), 1);
        assert_eq!(view.criteria.len(), 2);
        let (_, integrity) = fold(&entries);
        assert!(integrity.verified());
        assert_eq!(fold(&[]).0.phase_label(), "none");
    }

    /// The parent supplies the permission decision. Inside the product that
    /// function is permissions::stands_down. This tool never creates a pending
    /// review, and a paused write is an error rather than a dialog.
    #[test]
    fn yolo_stands_down() {
        assert!(super::super::yolo_probe("yolo", "add_node"));
        assert!(super::super::yolo_probe("yolo", "pause"));
        assert!(super::super::yolo_probe("yolo", "attach_receipt"));
        assert!(super::super::yolo_probe("yolo", "list_graph"));
        assert!(!super::super::yolo_probe("review", "add_node"));
        assert!(!super::super::yolo_probe("limited", "add_node"));
        assert!(super::super::yolo_probe("limited", "list_graph"));
        assert!(!read_only_action("add_node"));
        assert!(!read_only_action("attach_receipt"));
        assert!(!read_only_action("pause"));
        assert!(read_only_action("list_graph"));
        let (mut entries, _) = opened();
        run(&mut entries, Request::AddNode { kind: NodeKind::Explore, label: "Mapped edge".into(), parent: None }).unwrap();
        run(&mut entries, Request::Pause).unwrap();
        let (view, integrity) = fold(&entries);
        assert!(integrity.verified());
        assert_eq!(view.phase_label(), "paused");
        assert_ne!(view.phase_label(), "pending");
        assert_ne!(view.phase_label(), "ask");
        for entry in &entries {
            let kind = entry.payload.kind().as_str();
            assert_ne!(kind, "pending");
            assert_ne!(kind, "ask");
        }
    }
}
