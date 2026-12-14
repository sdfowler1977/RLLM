//! Typed campaign journal entries, read model and integrity checks.
//!
//! The typed model owns entry identity, ordering, object identity, goal state
//! and every published count. It performs no I/O and never reads JSON: the
//! caller converts stored state into typed entries and receives typed results.

fn digest_bytes(bytes: &[u8]) -> String {
    #[cfg(campaign_twin)]
    { return crate::harness_rules::sha256(bytes); }
    #[cfg(not(campaign_twin))]
    { super::super::harness_rules::sha256(bytes) }
}

pub const MAX_ENTRIES: usize = 512;
pub const MAX_BATCH: usize = 32;
pub const MAX_TEXT: usize = 4096;
pub const MAX_NAME: usize = 128;
pub const MAX_QUERY: usize = 128;
pub const MAX_LIST: usize = 100;
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Opened,
    IntentsAdded,
    FactsRecorded,
    GoalsSet,
    GoalProven,
    GoalMet,
    HintsAdded,
    ConstraintsSet,
}

impl EntryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Opened => "campaign_opened",
            Self::IntentsAdded => "intents_added",
            Self::FactsRecorded => "facts_recorded",
            Self::GoalsSet => "goals_set",
            Self::GoalProven => "goal_proven",
            Self::GoalMet => "goal_met",
            Self::HintsAdded => "hints_added",
            Self::ConstraintsSet => "constraints_set",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "campaign_opened" => Some(Self::Opened),
            "intents_added" => Some(Self::IntentsAdded),
            "facts_recorded" => Some(Self::FactsRecorded),
            "goals_set" => Some(Self::GoalsSet),
            "goal_proven" => Some(Self::GoalProven),
            "goal_met" => Some(Self::GoalMet),
            "hints_added" => Some(Self::HintsAdded),
            "constraints_set" => Some(Self::ConstraintsSet),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentDraft {
    pub summary: String,
    pub parent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactDraft {
    pub text: String,
    pub node: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoalDraft {
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HintDraft {
    pub text: String,
    pub node: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConstraintDraft {
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    Opened {
        name: String,
    },
    IntentsAdded {
        items: Vec<IntentDraft>,
    },
    FactsRecorded {
        items: Vec<FactDraft>,
    },
    GoalsSet {
        items: Vec<GoalDraft>,
    },
    GoalProven {
        goal: String,
        evidence: Option<String>,
    },
    GoalMet {
        goal: String,
    },
    HintsAdded {
        items: Vec<HintDraft>,
    },
    ConstraintsSet {
        items: Vec<ConstraintDraft>,
    },
}

impl Payload {
    pub fn kind(&self) -> EntryKind {
        match self {
            Self::Opened { .. } => EntryKind::Opened,
            Self::IntentsAdded { .. } => EntryKind::IntentsAdded,
            Self::FactsRecorded { .. } => EntryKind::FactsRecorded,
            Self::GoalsSet { .. } => EntryKind::GoalsSet,
            Self::GoalProven { .. } => EntryKind::GoalProven,
            Self::GoalMet { .. } => EntryKind::GoalMet,
            Self::HintsAdded { .. } => EntryKind::HintsAdded,
            Self::ConstraintsSet { .. } => EntryKind::ConstraintsSet,
        }
    }

    /// One deterministic serialization of the entry content. The digest covers
    /// this text, so two different contents can never share a digest.
    pub fn canonical(&self) -> String {
        match self {
            Self::Opened { name } => format!("opened|{}", field(name)),
            Self::IntentsAdded { items } => format!(
                "intents_added|{}",
                items.iter().map(|item| format!("{}|{}", field(&item.summary), optional(&item.parent))).collect::<Vec<_>>().join(";")
            ),
            Self::FactsRecorded { items } => format!(
                "facts_recorded|{}",
                items.iter().map(|item| format!("{}|{}", field(&item.text), optional(&item.node))).collect::<Vec<_>>().join(";")
            ),
            Self::GoalsSet { items } => format!(
                "goals_set|{}",
                items.iter().map(|item| field(&item.text)).collect::<Vec<_>>().join(";")
            ),
            Self::GoalProven { goal, evidence } => {
                format!("goal_proven|{}|{}", field(goal), optional(evidence))
            }
            Self::GoalMet { goal } => format!("goal_met|{}", field(goal)),
            Self::HintsAdded { items } => format!(
                "hints_added|{}",
                items.iter().map(|item| format!("{}|{}", field(&item.text), optional(&item.node))).collect::<Vec<_>>().join(";")
            ),
            Self::ConstraintsSet { items } => format!(
                "constraints_set|{}",
                items.iter().map(|item| field(&item.text)).collect::<Vec<_>>().join(";")
            ),
        }
    }
}

/// Length-prefixed text keeps the canonical form unambiguous for any content.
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
    pub facts: usize,
    pub goals: usize,
    pub goals_open: usize,
    pub goals_proven: usize,
    pub goals_met: usize,
    pub hints: usize,
    pub constraints: usize,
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

/// A stable identifier for one recorded object. The identity depends on the
/// entry that recorded it, so two identical texts in different entries stay
/// distinct records.
pub fn object_id(kind: &str, seq: u64, index: usize, text: &str) -> String {
    let material = format!("{}\u{1}{}\u{1}{}\u{1}{}", kind, seq, index, text);
    let digest = digest_bytes(material.as_bytes());
    digest[..12].to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoalState {
    Open,
    Proven,
    Met,
    Superseded,
}

impl GoalState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Proven => "proven",
            Self::Met => "met",
            Self::Superseded => "superseded",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    pub id: String,
    pub summary: String,
    pub parent: Option<String>,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fact {
    pub id: String,
    pub text: String,
    pub node: Option<String>,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Goal {
    pub id: String,
    pub text: String,
    pub state: GoalState,
    pub evidence: Option<String>,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hint {
    pub id: String,
    pub text: String,
    pub node: Option<String>,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Constraint {
    pub id: String,
    pub text: String,
    pub active: bool,
    pub seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeStatus {
    Open,
    Explored,
}

impl NodeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Explored => "explored",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub id: String,
    pub summary: String,
    pub parent: Option<String>,
    pub status: NodeStatus,
    pub facts: Vec<String>,
    pub hints: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CampaignStatus {
    Open,
    Complete,
}

impl CampaignStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Complete => "complete",
        }
    }
}

/// The typed read model of one campaign.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Campaign {
    pub name: String,
    pub intents: Vec<Intent>,
    pub facts: Vec<Fact>,
    pub goals: Vec<Goal>,
    pub hints: Vec<Hint>,
    pub constraints: Vec<Constraint>,
}

impl Campaign {
    /// Every published count comes from this one place.
    pub fn counts(&self) -> Counts {
        let mut counts = Counts {
            nodes: self.intents.len(),
            intents: self.intents.len(),
            facts: self.facts.len(),
            hints: self.hints.len(),
            ..Counts::default()
        };
        for goal in &self.goals {
            match goal.state {
                GoalState::Superseded => {}
                GoalState::Open => {
                    counts.goals += 1;
                    counts.goals_open += 1;
                }
                GoalState::Proven => {
                    counts.goals += 1;
                    counts.goals_proven += 1;
                }
                GoalState::Met => {
                    counts.goals += 1;
                    counts.goals_met += 1;
                }
            }
        }
        counts.constraints = self.constraints.iter().filter(|item| item.active).count();
        counts
    }

    pub fn nodes(&self) -> Vec<Node> {
        self.intents
            .iter()
            .map(|intent| {
                let facts = self
                    .facts
                    .iter()
                    .filter(|fact| fact.node.as_deref() == Some(intent.id.as_str()))
                    .map(|fact| fact.id.clone())
                    .collect::<Vec<_>>();
                let hints = self
                    .hints
                    .iter()
                    .filter(|hint| hint.node.as_deref() == Some(intent.id.as_str()))
                    .map(|hint| hint.id.clone())
                    .collect::<Vec<_>>();
                let status = if facts.is_empty() { NodeStatus::Open } else { NodeStatus::Explored };
                Node {
                    id: intent.id.clone(),
                    summary: intent.summary.clone(),
                    parent: intent.parent.clone(),
                    status,
                    facts,
                    hints,
                }
            })
            .collect()
    }

    pub fn node(&self, id: &str) -> Option<Node> {
        self.nodes().into_iter().find(|node| node.id == id)
    }

    pub fn goal(&self, id: &str) -> Option<&Goal> {
        self.goals.iter().find(|goal| goal.id == id)
    }

    pub fn fact(&self, id: &str) -> Option<&Fact> {
        self.facts.iter().find(|fact| fact.id == id)
    }

    pub fn has_node(&self, id: &str) -> bool {
        self.intents.iter().any(|intent| intent.id == id)
    }

    pub fn active_constraints(&self) -> Vec<&Constraint> {
        self.constraints.iter().filter(|item| item.active).collect()
    }

    /// A campaign is complete when it holds goals and every live goal is met.
    pub fn status(&self) -> CampaignStatus {
        let live = self.goals.iter().filter(|goal| goal.state != GoalState::Superseded).count();
        if live > 0 && self.goals.iter().filter(|goal| goal.state != GoalState::Superseded).all(|goal| goal.state == GoalState::Met) {
            CampaignStatus::Complete
        } else {
            CampaignStatus::Open
        }
    }
}

/// What the journal can prove about its own contents.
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

/// Fold the journal into the typed read model and measure the journal's own
/// integrity at the same time. The fold never refuses: a broken chain is
/// reported with the entry where the chain and the recorded counts stop
/// agreeing, so the reader sees exactly how far the record can be trusted.
pub fn fold(entries: &[Entry]) -> (Campaign, Integrity) {
    let mut campaign = Campaign::default();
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
        apply(&mut campaign, entry, seq);
        if integrity.drift_at.is_none() && campaign.counts() != entry.counts {
            integrity.drift_at = Some(entry.seq);
        }
    }
    (campaign, integrity)
}

/// The counts the journal would hold after one more entry with this payload.
pub fn counts_after(entries: &[Entry], payload: &Payload) -> Counts {
    let (mut campaign, _) = fold(entries);
    let seq = entries.len() as u64 + 1;
    let probe = Entry {
        seq,
        payload: payload.clone(),
        previous: String::new(),
        digest: String::new(),
        counts: Counts::default(),
    };
    apply(&mut campaign, &probe, seq);
    campaign.counts()
}

fn apply(campaign: &mut Campaign, entry: &Entry, seq: u64) {
    match &entry.payload {
        Payload::Opened { name } => {
            campaign.name = name.clone();
        }
        Payload::IntentsAdded { items } => {
            for (index, item) in items.iter().enumerate() {
                campaign.intents.push(Intent {
                    id: object_id("intent", seq, index, &item.summary),
                    summary: item.summary.clone(),
                    parent: item.parent.clone(),
                    seq,
                });
            }
        }
        Payload::FactsRecorded { items } => {
            for (index, item) in items.iter().enumerate() {
                campaign.facts.push(Fact {
                    id: object_id("fact", seq, index, &item.text),
                    text: item.text.clone(),
                    node: item.node.clone(),
                    seq,
                });
            }
        }
        Payload::GoalsSet { items } => {
            for goal in campaign.goals.iter_mut() {
                if goal.state == GoalState::Open {
                    goal.state = GoalState::Superseded;
                }
            }
            for (index, item) in items.iter().enumerate() {
                campaign.goals.push(Goal {
                    id: object_id("goal", seq, index, &item.text),
                    text: item.text.clone(),
                    state: GoalState::Open,
                    evidence: None,
                    seq,
                });
            }
        }
        Payload::GoalProven { goal, evidence } => {
            if let Some(record) = campaign.goals.iter_mut().find(|item| &item.id == goal) {
                if record.state != GoalState::Met {
                    record.state = GoalState::Proven;
                    record.evidence = evidence.clone();
                }
            }
        }
        Payload::GoalMet { goal } => {
            if let Some(record) = campaign.goals.iter_mut().find(|item| &item.id == goal) {
                record.state = GoalState::Met;
            }
        }
        Payload::HintsAdded { items } => {
            for (index, item) in items.iter().enumerate() {
                campaign.hints.push(Hint {
                    id: object_id("hint", seq, index, &item.text),
                    text: item.text.clone(),
                    node: item.node.clone(),
                    seq,
                });
            }
        }
        Payload::ConstraintsSet { items } => {
            for constraint in campaign.constraints.iter_mut() {
                constraint.active = false;
            }
            for (index, item) in items.iter().enumerate() {
                campaign.constraints.push(Constraint {
                    id: object_id("constraint", seq, index, &item.text),
                    text: item.text.clone(),
                    active: true,
                    seq,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(seq: u64, previous: &str, payload: Payload) -> Entry {
        let mut entry = Entry {
            seq,
            payload,
            previous: previous.to_string(),
            digest: String::new(),
            counts: Counts::default(),
        };
        entry.digest = entry.compute_digest();
        entry
    }

    fn journal() -> Vec<Entry> {
        let mut entries = Vec::new();
        append(&mut entries, Payload::Opened { name: "Ledger review".to_string() });
        append(&mut entries, Payload::IntentsAdded {
            items: vec![IntentDraft { summary: "Map the entry points".to_string(), parent: None }],
        });
        append(&mut entries, Payload::FactsRecorded {
            items: vec![FactDraft { text: "The parser accepts two forms".to_string(), node: None }],
        });
        entries
    }

    #[test]
    fn a_written_journal_folds_into_the_expected_read_model() {
        let entries = journal();
        let (campaign, integrity) = fold(&entries);
        assert!(integrity.verified());
        assert_eq!(integrity.entries, 3);
        assert_eq!(integrity.verified_entries, 3);
        assert_eq!(campaign.name, "Ledger review");
        assert_eq!(campaign.counts().intents, 1);
        assert_eq!(campaign.counts().facts, 1);
        assert_eq!(campaign.counts().nodes, 1);
        assert_eq!(campaign.status(), CampaignStatus::Open);
    }

    #[test]
    fn a_broken_chain_is_reported_at_the_entry_that_broke() {
        let mut entries = journal();
        entries[1].payload = Payload::IntentsAdded {
            items: vec![IntentDraft { summary: "A different direction".to_string(), parent: None }],
        };
        let (campaign, integrity) = fold(&entries);
        assert!(!integrity.verified());
        assert_eq!(integrity.broken_at, Some(2));
        assert_eq!(integrity.verified_entries, 1);
        assert_eq!(campaign.counts().intents, 1);
    }

    #[test]
    fn a_changed_previous_digest_is_reported_at_the_entry_that_broke() {
        let mut entries = journal();
        entries[2].previous = GENESIS.to_string();
        let (_, integrity) = fold(&entries);
        assert_eq!(integrity.broken_at, Some(3));
    }

    #[test]
    fn a_changed_recorded_count_is_reported_as_drift() {
        let mut entries = journal();
        entries[2].counts.facts += 1;
        let (_, integrity) = fold(&entries);
        assert_eq!(integrity.broken_at, None);
        assert_eq!(integrity.drift_at, Some(3));
        assert_eq!(integrity.status(), "drift");
        assert!(!integrity.verified());
    }

    /// Append one entry the way the journal writer does: the counts snapshot
    /// is taken from the fold and the digest is computed afterwards.
    fn append(entries: &mut Vec<Entry>, payload: Payload) -> Campaign {
        let seq = entries.len() as u64 + 1;
        let previous = entries.last().map(|item| item.digest.clone()).unwrap_or_else(|| GENESIS.to_string());
        let mut item = entry(seq, &previous, payload);
        let mut campaign = Campaign::default();
        for prior in entries.iter() {
            apply(&mut campaign, prior, prior.seq);
        }
        apply(&mut campaign, &item, seq);
        item.counts = campaign.counts();
        item.digest = item.compute_digest();
        entries.push(item);
        campaign
    }

    #[test]
    fn goals_move_from_open_to_proven_to_met() {
        let mut entries = Vec::new();
        let campaign = append(&mut entries, Payload::GoalsSet { items: vec![GoalDraft { text: "Every entry is accounted for".to_string() }] });
        let goal = campaign.goals[0].id.clone();
        let campaign = append(&mut entries, Payload::GoalProven { goal: goal.clone(), evidence: Some("Fact A".to_string()) });
        assert_eq!(campaign.counts().goals_proven, 1);
        let campaign = append(&mut entries, Payload::GoalMet { goal });
        assert_eq!(campaign.counts().goals, 1);
        assert_eq!(campaign.counts().goals_open, 0);
        assert_eq!(campaign.counts().goals_proven, 0);
        assert_eq!(campaign.counts().goals_met, 1);
        assert_eq!(campaign.status(), CampaignStatus::Complete);
        let (campaign, integrity) = fold(&entries);
        assert!(integrity.verified());
        assert_eq!(campaign.status(), CampaignStatus::Complete);
    }

    #[test]
    fn setting_goals_again_supersedes_the_open_ones_and_keeps_the_met_ones() {
        let mut entries = Vec::new();
        let campaign = append(&mut entries, Payload::GoalsSet { items: vec![GoalDraft { text: "First goal".to_string() }] });
        let first = campaign.goals[0].id.clone();
        append(&mut entries, Payload::GoalMet { goal: first.clone() });
        append(&mut entries, Payload::GoalsSet { items: vec![GoalDraft { text: "Second goal".to_string() }] });
        let (campaign, integrity) = fold(&entries);
        assert!(integrity.verified());
        assert_eq!(campaign.goals.len(), 2);
        assert_eq!(campaign.goals[0].state, GoalState::Met);
        assert_eq!(campaign.goals[1].state, GoalState::Open);
        assert_eq!(campaign.counts().goals, 2);
        assert_eq!(campaign.counts().goals_met, 1);
        assert_eq!(campaign.counts().goals_open, 1);
    }
}
