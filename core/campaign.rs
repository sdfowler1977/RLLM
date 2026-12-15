//! Campaign exploration graph: one append-only journal and its typed read model.
//!
//! Every write appends one journal entry that carries the digest of the entry
//! before it. The typed read model is folded from those entries, so the
//! published counts have exactly one producer. A read reports the journal
//! integrity status and the entry where the chain or the recorded counts stop
//! agreeing; it never hides that and never refuses unrelated work.

use super::*;

#[path = "campaign_model.rs"]
mod model;

use model::{
    ConstraintDraft, Counts, Entry, EntryKind, Fact, FactDraft, Goal, GoalDraft, GoalState, Hint, HintDraft,
    IntentDraft, Integrity, Node, Payload, MAX_BATCH, MAX_ENTRIES, MAX_LIST, MAX_NAME, MAX_QUERY, MAX_TEXT,
};

pub(super) const TOOL: &str = "campaign";
pub(super) const REFERENCE: &str = "campaign(action,...) keeps one exploration campaign in an append-only journal and reads it back through a typed model. action overview returns the campaign name, its counts, every node and every goal state. action add_intents takes intents:[{summary,parent?}] and records planned directions; the first write may name the campaign with name. action record_facts takes facts:[{text,node?}] and records findings, optionally against a node id. action list_facts takes limit, before and query and returns recorded facts newest first with the total and the next cursor. action node_detail takes node and returns that node with its facts and hints. action set_goals takes goals:[{text}] and replaces the open goal set; goals already proven or met are kept. action list_goals returns every goal with its state. action prove_goal takes goal and optional evidence:{fact|text}. action goal_met takes goal. action add_hints takes hints:[{text,node?}]. action set_constraints takes constraints:[{text}] and replaces the active constraint set. Each write appends one entry that carries the previous entry digest and its own digest, and never edits or removes an earlier entry. Every read reports the journal integrity status, the verified entry count and the entry where the chain or the recorded counts no longer agree.";

const KEY: &str = "campaign_journal";
const SCHEMA: &str = "1";
const LIMIT_BYTES: usize = 256 * 1024;

fn text_field(args: &Json, key: &str, max: usize) -> Result<String> {
    let raw = get(args, key).text().map_err(|_| format!("Campaign {key} must be text"))?;
    let value = raw.trim();
    if value.is_empty() || value.len() > max || value.contains('\0') {
        return Err(format!("Campaign {key} must contain 1–{max} bytes"));
    }
    Ok(value.to_string())
}

fn optional_text(args: &Json, key: &str, max: usize) -> Result<Option<String>> {
    if get(args, key) == &Null {
        return Ok(None);
    }
    Ok(Some(text_field(args, key, max)?))
}

fn rows(args: &Json, key: &str) -> Result<Vec<Json>> {
    let items = get(args, key).array().map_err(|_| format!("Campaign {key} must be an array"))?.clone();
    if items.is_empty() || items.len() > MAX_BATCH {
        return Err(format!("Campaign {key} must hold 1–{MAX_BATCH} entries"));
    }
    Ok(items)
}

fn fields_are(row: &Json, allowed: &[&str]) -> Result<()> {
    let Obj(fields) = row else { return Err("Each campaign entry must be an object".into()); };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected campaign entry fields".into());
    }
    Ok(())
}

fn intent_drafts(args: &Json) -> Result<Vec<IntentDraft>> {
    let mut drafts = Vec::new();
    for row in rows(args, "intents")? {
        fields_are(&row, &["summary", "parent"])?;
        let summary = text_field(&row, "summary", MAX_TEXT)?;
        let parent = optional_text(&row, "parent", 64)?;
        drafts.push(IntentDraft { summary, parent });
    }
    Ok(drafts)
}

fn fact_drafts(args: &Json) -> Result<Vec<FactDraft>> {
    let mut drafts = Vec::new();
    for row in rows(args, "facts")? {
        fields_are(&row, &["text", "node"])?;
        let text = text_field(&row, "text", MAX_TEXT)?;
        let node = optional_text(&row, "node", 64)?;
        drafts.push(FactDraft { text, node });
    }
    Ok(drafts)
}

fn goal_drafts(args: &Json) -> Result<Vec<GoalDraft>> {
    let mut drafts = Vec::new();
    for row in rows(args, "goals")? {
        fields_are(&row, &["text"])?;
        drafts.push(GoalDraft { text: text_field(&row, "text", MAX_TEXT)? });
    }
    Ok(drafts)
}

fn hint_drafts(args: &Json) -> Result<Vec<HintDraft>> {
    let mut drafts = Vec::new();
    for row in rows(args, "hints")? {
        fields_are(&row, &["text", "node"])?;
        let text = text_field(&row, "text", MAX_TEXT)?;
        let node = optional_text(&row, "node", 64)?;
        drafts.push(HintDraft { text, node });
    }
    Ok(drafts)
}

fn constraint_drafts(args: &Json) -> Result<Vec<ConstraintDraft>> {
    let mut drafts = Vec::new();
    for row in rows(args, "constraints")? {
        fields_are(&row, &["text"])?;
        drafts.push(ConstraintDraft { text: text_field(&row, "text", MAX_TEXT)? });
    }
    Ok(drafts)
}

fn evidence_value(args: &Json) -> Result<Option<String>> {
    let evidence = get(args, "evidence");
    if evidence == &Null {
        return Ok(None);
    }
    let Obj(fields) = evidence else { return Err("Campaign evidence must be an object".into()); };
    if fields.keys().any(|key| !matches!(key.as_str(), "fact" | "text")) {
        return Err("Unexpected campaign evidence fields".into());
    }
    if fields.contains_key("fact") {
        let id = get(evidence, "fact").text().map_err(|_| "Campaign evidence fact must be text")?.trim().to_string();
        if id.is_empty() || id.len() > 64 {
            return Err("Campaign evidence fact must be a recorded fact id".into());
        }
        return Ok(Some(format!("fact:{id}")));
    }
    if fields.contains_key("text") {
        let value = get(evidence, "text").text().map_err(|_| "Campaign evidence text must be text")?.trim().to_string();
        if value.is_empty() || value.len() > MAX_TEXT {
            return Err(format!("Campaign evidence text must contain 1–{MAX_TEXT} bytes"));
        }
        return Ok(Some(format!("text:{value}")));
    }
    Err("Campaign evidence needs a recorded fact or a text".into())
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Campaign arguments must be an object".into()); };
    let allowed: &[&str] = match text(args, "action").as_str() {
        "overview" | "list_goals" => &["action"],
        "add_intents" => {
            intent_drafts(args)?;
            if fields.contains_key("name") {
                text_field(args, "name", MAX_NAME)?;
            }
            &["action", "intents", "name"]
        }
        "record_facts" => {
            fact_drafts(args)?;
            &["action", "facts"]
        }
        "list_facts" => {
            if fields.contains_key("limit") {
                let limit = number(args, "limit");
                if limit == 0 || limit > MAX_LIST {
                    return Err(format!("Campaign limit must be 1–{MAX_LIST}"));
                }
            }
            if fields.contains_key("query") {
                text_field(args, "query", MAX_QUERY)?;
            }
            if fields.contains_key("before") {
                text_field(args, "before", 64)?;
            }
            &["action", "limit", "query", "before"]
        }
        "node_detail" => {
            text_field(args, "node", 64)?;
            &["action", "node"]
        }
        "set_goals" => {
            goal_drafts(args)?;
            &["action", "goals"]
        }
        "prove_goal" => {
            text_field(args, "goal", 64)?;
            evidence_value(args)?;
            &["action", "goal", "evidence"]
        }
        "goal_met" => {
            text_field(args, "goal", 64)?;
            &["action", "goal"]
        }
        "add_hints" => {
            hint_drafts(args)?;
            &["action", "hints"]
        }
        "set_constraints" => {
            constraint_drafts(args)?;
            &["action", "constraints"]
        }
        _ => {
            return Err("Choose overview, add_intents, record_facts, list_facts, node_detail, set_goals, list_goals, prove_goal, goal_met, add_hints or set_constraints for the campaign".into())
        }
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected campaign arguments".into());
    }
    Ok(())
}

/// The read actions do not change the campaign. Every other action appends to
/// the journal, so it is a write for the approval rules.
pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "overview" | "list_facts" | "list_goals" | "node_detail")
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

fn counts_json(counts: &Counts) -> Json {
    obj(vec![
        ("nodes", Num(counts.nodes.to_string())),
        ("intents", Num(counts.intents.to_string())),
        ("facts", Num(counts.facts.to_string())),
        ("goals", Num(counts.goals.to_string())),
        ("goals_open", Num(counts.goals_open.to_string())),
        ("goals_proven", Num(counts.goals_proven.to_string())),
        ("goals_met", Num(counts.goals_met.to_string())),
        ("hints", Num(counts.hints.to_string())),
        ("constraints", Num(counts.constraints.to_string())),
    ])
}

fn counts_text(value: &Json) -> Counts {
    Counts {
        nodes: number(value, "nodes"),
        intents: number(value, "intents"),
        facts: number(value, "facts"),
        goals: number(value, "goals"),
        goals_open: number(value, "goals_open"),
        goals_proven: number(value, "goals_proven"),
        goals_met: number(value, "goals_met"),
        hints: number(value, "hints"),
        constraints: number(value, "constraints"),
    }
}

fn payload_json(payload: &Payload) -> Json {
    match payload {
        Payload::Opened { name } => obj(vec![("name", s(name))]),
        Payload::IntentsAdded { items } => obj(vec![(
            "items",
            Arr(items
                .iter()
                .map(|item| obj(vec![("summary", s(&item.summary)), ("parent", item.parent.clone().map(|value| s(&value)).unwrap_or(Null))]))
                .collect()),
        )]),
        Payload::FactsRecorded { items } => obj(vec![(
            "items",
            Arr(items
                .iter()
                .map(|item| obj(vec![("text", s(&item.text)), ("node", item.node.clone().map(|value| s(&value)).unwrap_or(Null))]))
                .collect()),
        )]),
        Payload::GoalsSet { items } => obj(vec![(
            "items",
            Arr(items.iter().map(|item| obj(vec![("text", s(&item.text))])).collect()),
        )]),
        Payload::GoalProven { goal, evidence } => obj(vec![
            ("goal", s(goal)),
            ("evidence", evidence.clone().map(|value| s(&value)).unwrap_or(Null)),
        ]),
        Payload::GoalMet { goal } => obj(vec![("goal", s(goal))]),
        Payload::HintsAdded { items } => obj(vec![(
            "items",
            Arr(items
                .iter()
                .map(|item| obj(vec![("text", s(&item.text)), ("node", item.node.clone().map(|value| s(&value)).unwrap_or(Null))]))
                .collect()),
        )]),
        Payload::ConstraintsSet { items } => obj(vec![(
            "items",
            Arr(items.iter().map(|item| obj(vec![("text", s(&item.text))])).collect()),
        )]),
    }
}

fn entry_json(entry: &Entry) -> Json {
    obj(vec![
        ("seq", Num(entry.seq.to_string())),
        ("kind", s(entry.payload.kind().as_str())),
        ("payload", payload_json(&entry.payload)),
        ("previous", s(&entry.previous)),
        ("digest", s(&entry.digest)),
        ("counts", counts_json(&entry.counts)),
    ])
}

fn required_text(value: &Json, key: &str) -> Option<String> {
    let text = get(value, key).text().ok()?.to_string();
    if text.is_empty() { None } else { Some(text) }
}

fn payload_rows(body: &Json) -> Option<Vec<Json>> {
    match get(body, "items") {
        Arr(items) => Some(items.clone()),
        _ => None,
    }
}

fn entry_text(value: &Json) -> Option<Entry> {
    let kind = EntryKind::parse(get(value, "kind").text().ok()?)?;
    let body = get(value, "payload");
    let payload = match kind {
        EntryKind::Opened => Payload::Opened { name: required_text(body, "name")? },
        EntryKind::IntentsAdded => Payload::IntentsAdded {
            items: payload_rows(body)?
                .iter()
                .map(|item| IntentDraft {
                    summary: get(item, "summary").text().unwrap_or_default().to_string(),
                    parent: get(item, "parent").text().ok().map(|text| text.to_string()),
                })
                .collect(),
        },
        EntryKind::FactsRecorded => Payload::FactsRecorded {
            items: payload_rows(body)?
                .iter()
                .map(|item| FactDraft {
                    text: get(item, "text").text().unwrap_or_default().to_string(),
                    node: get(item, "node").text().ok().map(|text| text.to_string()),
                })
                .collect(),
        },
        EntryKind::GoalsSet => Payload::GoalsSet {
            items: payload_rows(body)?
                .iter()
                .map(|item| GoalDraft { text: get(item, "text").text().unwrap_or_default().to_string() })
                .collect(),
        },
        EntryKind::GoalProven => Payload::GoalProven {
            goal: required_text(body, "goal")?,
            evidence: get(body, "evidence").text().ok().map(|text| text.to_string()),
        },
        EntryKind::GoalMet => Payload::GoalMet { goal: required_text(body, "goal")? },
        EntryKind::HintsAdded => Payload::HintsAdded {
            items: payload_rows(body)?
                .iter()
                .map(|item| HintDraft {
                    text: get(item, "text").text().unwrap_or_default().to_string(),
                    node: get(item, "node").text().ok().map(|text| text.to_string()),
                })
                .collect(),
        },
        EntryKind::ConstraintsSet => Payload::ConstraintsSet {
            items: payload_rows(body)?
                .iter()
                .map(|item| ConstraintDraft { text: get(item, "text").text().unwrap_or_default().to_string() })
                .collect(),
        },
    };
    Some(Entry {
        seq: number(value, "seq") as u64,
        payload,
        previous: get(value, "previous").text().unwrap_or_default().to_string(),
        digest: get(value, "digest").text().unwrap_or_default().to_string(),
        counts: counts_text(get(value, "counts")),
    })
}

fn journal(st: &Json) -> Vec<Entry> {
    array(get(st, KEY), "entries").iter().filter_map(entry_text).collect()
}

/// Fact id and text pairs from the typed campaign journal. Findings bind these ids.
pub(super) fn recorded_facts(st: &Json) -> Vec<(String, String)> {
    let (campaign, _) = model::fold(&journal(st));
    campaign.facts.into_iter().map(|fact| (fact.id, fact.text)).collect()
}

fn append(st: &mut Json, payload: Payload) -> Result<Entry> {
    let mut entries = journal(st);
    if entries.len() >= MAX_ENTRIES {
        return Err(format!("The campaign journal holds its maximum of {MAX_ENTRIES} entries; the existing entries are unchanged"));
    }
    let seq = entries.len() as u64 + 1;
    let previous = entries.last().map(|entry| entry.digest.clone()).unwrap_or_else(|| model::GENESIS.to_string());
    let mut entry = Entry { seq, payload, previous, digest: String::new(), counts: Counts::default() };
    entry.counts = model::counts_after(&entries, &entry.payload);
    entry.digest = entry.compute_digest();
    let mut stored = array(get(st, KEY), "entries");
    stored.push(entry_json(&entry));
    let document = obj(vec![("schema", s(SCHEMA)), ("entries", Arr(stored))]);
    if document.string().len() > LIMIT_BYTES {
        return Err(format!("The campaign journal would pass its {LIMIT_BYTES} byte allowance; the existing entries are unchanged"));
    }
    put(st, KEY, document);
    Ok(entry)
}

fn goal_json(goal: &Goal) -> Json {
    obj(vec![
        ("id", s(&goal.id)),
        ("text", s(&goal.text)),
        ("state", s(goal.state.as_str())),
        ("evidence", evidence_json(&goal.evidence)),
        ("entry", Num(goal.seq.to_string())),
    ])
}

fn evidence_json(value: &Option<String>) -> Json {
    match value {
        None => Null,
        Some(text) => match text.split_once(':') {
            Some(("fact", id)) => obj(vec![("kind", s("fact")), ("value", s(id))]),
            Some(("text", body)) => obj(vec![("kind", s("text")), ("value", s(body))]),
            _ => obj(vec![("kind", s("text")), ("value", s(text))]),
        },
    }
}

fn fact_json(fact: &Fact) -> Json {
    obj(vec![
        ("id", s(&fact.id)),
        ("text", s(&fact.text)),
        ("node", fact.node.clone().map(|value| s(&value)).unwrap_or(Null)),
        ("entry", Num(fact.seq.to_string())),
    ])
}

fn node_json(campaign: &model::Campaign, node: &Node) -> Json {
    let facts = node
        .facts
        .iter()
        .filter_map(|id| campaign.fact(id))
        .map(fact_json)
        .collect::<Vec<_>>();
    let hints = node
        .hints
        .iter()
        .filter_map(|id| campaign.hints.iter().find(|hint| &hint.id == id))
        .map(|hint| obj(vec![("id", s(&hint.id)), ("text", s(&hint.text)), ("entry", Num(hint.seq.to_string()))]))
        .collect::<Vec<_>>();
    obj(vec![
        ("id", s(&node.id)),
        ("summary", s(&node.summary)),
        ("status", s(node.status.as_str())),
        ("parent", node.parent.clone().map(|value| s(&value)).unwrap_or(Null)),
        ("facts", Arr(facts)),
        ("hints", Arr(hints)),
    ])
}

fn journal_json(entries: &[Entry], integrity: &Integrity) -> Json {
    obj(vec![
        ("entries", Num(integrity.entries.to_string())),
        ("verified_entries", Num(integrity.verified_entries.to_string())),
        ("head", s(&entries.last().map(|entry| entry.digest.clone()).unwrap_or_else(|| model::GENESIS.to_string()))),
        ("integrity", s(integrity.status())),
        ("broken_at", integrity.broken_at.map(|seq| Num(seq.to_string())).unwrap_or(Null)),
        ("drift_at", integrity.drift_at.map(|seq| Num(seq.to_string())).unwrap_or(Null)),
    ])
}

pub(super) fn execute(st: &mut Json, args: &Json, model: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model)?;
    let action = text(args, "action");
    let entries = journal(st);
    let (campaign, integrity) = model::fold(&entries);
    match action.as_str() {
        "overview" => {
            let nodes = campaign.nodes();
            let document = obj(vec![
                ("campaign", s(&campaign.name)),
                ("status", s(campaign.status().as_str())),
                ("journal", journal_json(&entries, &integrity)),
                ("counts", counts_json(&campaign.counts())),
                (
                    "nodes",
                    Arr(nodes
                        .iter()
                        .map(|node| {
                            obj(vec![
                                ("id", s(&node.id)),
                                ("summary", s(&node.summary)),
                                ("status", s(node.status.as_str())),
                                ("facts", Num(node.facts.len().to_string())),
                                ("hints", Num(node.hints.len().to_string())),
                            ])
                        })
                        .collect()),
                ),
                ("goals", Arr(campaign.goals.iter().map(goal_json).collect())),
            ]);
            Ok(document.string())
        }
        "list_goals" => {
            let document = obj(vec![
                ("goals", Arr(campaign.goals.iter().map(goal_json).collect())),
                ("counts", counts_json(&campaign.counts())),
                ("journal", journal_json(&entries, &integrity)),
            ]);
            Ok(document.string())
        }
        "list_facts" => {
            let limit = if get(args, "limit") == &Null { 20 } else { number(args, "limit").min(MAX_LIST) };
            let query = text(args, "query").to_lowercase();
            let before = text(args, "before");
            let matched = campaign
                .facts
                .iter()
                .rev()
                .filter(|fact| query.is_empty() || fact.text.to_lowercase().contains(&query))
                .collect::<Vec<_>>();
            let total = matched.len();
            let start = if before.is_empty() {
                0
            } else {
                matched.iter().position(|fact| fact.id == before).map(|index| index + 1).unwrap_or(matched.len())
            };
            let window = &matched[start..];
            let has_more = window.len() > limit;
            let page = window.iter().take(limit).map(|fact| fact_json(fact)).collect::<Vec<_>>();
            let document = obj(vec![
                ("facts", Arr(page)),
                ("total", Num(total.to_string())),
                ("returned", Num(window.len().min(limit).to_string())),
                ("has_more", Bool(has_more)),
                ("next_before", window.get(limit.saturating_sub(1)).map(|fact| s(&fact.id)).unwrap_or(Null)),
                ("journal", journal_json(&entries, &integrity)),
            ]);
            Ok(document.string())
        }
        "node_detail" => {
            let id = text(args, "node");
            let node = campaign.node(&id).ok_or_else(|| format!("No campaign node has the id {id}"))?;
            let document = obj(vec![
                ("node", node_json(&campaign, &node)),
                ("campaign", s(&campaign.name)),
                ("status", s(campaign.status().as_str())),
                ("journal", journal_json(&entries, &integrity)),
            ]);
            Ok(document.string())
        }
        "add_intents" => {
            let drafts = intent_drafts(args)?;
            for draft in &drafts {
                if let Some(parent) = &draft.parent {
                    if !campaign.has_node(parent) {
                        return Err(format!("No campaign node has the id {parent}"));
                    }
                }
            }
            // A direction that repeats an open direction is not recorded again.
            // Two directions match when their summaries agree after trimming,
            // lowercasing, and collapsing whitespace, and either neither names a
            // parent or both name the same parent. Only open directions count: a
            // direction that already has recorded facts is explored, so the same
            // summary may be planned again. A journal whose chain does not verify
            // is not trusted for this check, so the write proceeds as before.
            if integrity.verified() {
                let normalize = |value: &str| value.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
                let nodes = campaign.nodes();
                let mut planned: Vec<(String, Option<String>)> = Vec::new();
                for draft in &drafts {
                    let key = normalize(&draft.summary);
                    let same = |summary: &str, parent: &Option<String>| {
                        normalize(summary) == key
                            && match (parent, &draft.parent) {
                                (None, None) => true,
                                (Some(a), Some(b)) => a == b,
                                _ => false,
                            }
                    };
                    let existing = campaign.intents.iter().find(|intent| {
                        let open = nodes.iter().any(|node| node.id == intent.id && node.status == model::NodeStatus::Open);
                        open && same(&intent.summary, &intent.parent)
                    });
                    if let Some(intent) = existing {
                        return Err(format!(
                            "Direction '{}' repeats the open direction {} already in this campaign; nothing was recorded",
                            draft.summary, intent.id
                        ));
                    }
                    if planned.iter().any(|(summary, parent)| same(summary, parent)) {
                        return Err(format!(
                            "Direction '{}' is listed twice in this request; nothing was recorded",
                            draft.summary
                        ));
                    }
                    planned.push((draft.summary.clone(), draft.parent.clone()));
                }
            }            if entries.is_empty() {
                let name = if get(args, "name") == &Null { "Campaign".to_string() } else { text_field(args, "name", MAX_NAME)? };
                append(st, Payload::Opened { name })?;
            } else if get(args, "name") != &Null {
                return Err("The campaign already has a name; name applies to the first write only".into());
            }
            let entry = append(st, Payload::IntentsAdded { items: drafts })?;
            let (campaign, integrity) = model::fold(&journal(st));
            let added = campaign
                .intents
                .iter()
                .filter(|intent| intent.seq == entry.seq)
                .map(|intent| obj(vec![("id", s(&intent.id)), ("summary", s(&intent.summary))]))
                .collect::<Vec<_>>();
            let document = obj(vec![
                ("added", Arr(added)),
                ("campaign", s(&campaign.name)),
                ("counts", counts_json(&campaign.counts())),
                ("journal", journal_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "record_facts" => {
            let drafts = fact_drafts(args)?;
            for draft in &drafts {
                if let Some(node) = &draft.node {
                    if !campaign.has_node(node) {
                        return Err(format!("No campaign node has the id {node}"));
                    }
                }
            }
            let entry = append(st, Payload::FactsRecorded { items: drafts })?;
            let (campaign, integrity) = model::fold(&journal(st));
            let recorded = campaign
                .facts
                .iter()
                .filter(|fact| fact.seq == entry.seq)
                .map(|fact| obj(vec![("id", s(&fact.id)), ("text", s(&fact.text))]))
                .collect::<Vec<_>>();
            let document = obj(vec![
                ("recorded", Arr(recorded)),
                ("counts", counts_json(&campaign.counts())),
                ("journal", journal_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "add_hints" => {
            let drafts = hint_drafts(args)?;
            for draft in &drafts {
                if let Some(node) = &draft.node {
                    if !campaign.has_node(node) {
                        return Err(format!("No campaign node has the id {node}"));
                    }
                }
            }
            let entry = append(st, Payload::HintsAdded { items: drafts })?;
            let (campaign, integrity) = model::fold(&journal(st));
            let added = campaign
                .hints
                .iter()
                .filter(|hint| hint.seq == entry.seq)
                .map(|hint| obj(vec![("id", s(&hint.id)), ("text", s(&hint.text))]))
                .collect::<Vec<_>>();
            let document = obj(vec![
                ("added", Arr(added)),
                ("counts", counts_json(&campaign.counts())),
                ("journal", journal_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "set_goals" => {
            let drafts = goal_drafts(args)?;
            let superseded = campaign
                .goals
                .iter()
                .filter(|goal| goal.state == GoalState::Open)
                .map(|goal| goal.id.clone())
                .collect::<Vec<_>>();
            append(st, Payload::GoalsSet { items: drafts })?;
            let (campaign, integrity) = model::fold(&journal(st));
            let document = obj(vec![
                ("goals", Arr(campaign.goals.iter().map(goal_json).collect())),
                ("superseded", Arr(superseded.into_iter().map(|id| s(&id)).collect())),
                ("counts", counts_json(&campaign.counts())),
                ("journal", journal_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "prove_goal" => {
            let goal = text(args, "goal");
            if campaign.goal(&goal).is_none() {
                return Err(format!("No campaign goal has the id {goal}"));
            }
            let evidence = evidence_value(args)?;
            if let Some(id) = evidence.as_deref().and_then(|value| value.strip_prefix("fact:")) {
                if campaign.fact(id).is_none() {
                    return Err(format!("No campaign fact has the id {id}"));
                }
            }
            append(st, Payload::GoalProven { goal: goal.clone(), evidence })?;
            let (campaign, integrity) = model::fold(&journal(st));
            let record = campaign.goal(&goal).map(goal_json).unwrap_or(Null);
            let document = obj(vec![
                ("goal", record),
                ("campaign_status", s(campaign.status().as_str())),
                ("counts", counts_json(&campaign.counts())),
                ("journal", journal_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "goal_met" => {
            let goal = text(args, "goal");
            if campaign.goal(&goal).is_none() {
                return Err(format!("No campaign goal has the id {goal}"));
            }
            append(st, Payload::GoalMet { goal: goal.clone() })?;
            let (campaign, integrity) = model::fold(&journal(st));
            let record = campaign.goal(&goal).map(goal_json).unwrap_or(Null);
            let document = obj(vec![
                ("goal", record),
                ("campaign_status", s(campaign.status().as_str())),
                ("counts", counts_json(&campaign.counts())),
                ("journal", journal_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "set_constraints" => {
            let drafts = constraint_drafts(args)?;
            append(st, Payload::ConstraintsSet { items: drafts })?;
            let (campaign, integrity) = model::fold(&journal(st));
            let constraints = campaign
                .active_constraints()
                .iter()
                .map(|constraint| obj(vec![("id", s(&constraint.id)), ("text", s(&constraint.text))]))
                .collect::<Vec<_>>();
            let document = obj(vec![
                ("constraints", Arr(constraints)),
                ("counts", counts_json(&campaign.counts())),
                ("journal", journal_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        _ => Err("Choose overview, add_intents, record_facts, list_facts, node_detail, set_goals, list_goals, prove_goal, goal_met, add_hints or set_constraints for the campaign".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Json {
        obj(vec![])
    }

    fn call(st: &mut Json, action: &str, fields: Vec<(&str, Json)>) -> Result<String> {
        let mut args = vec![("action", s(action))];
        args.extend(fields);
        execute(st, &obj(args), false)
    }

    #[test]
    fn a_written_campaign_is_read_back_through_the_typed_model() {
        let mut st = state();
        let opened = call(&mut st, "add_intents", vec![("intents", Arr(vec![obj(vec![("summary", s("Map the entry points"))])])), ("name", s("Ledger review"))]).unwrap();
        assert!(opened.contains("Map the entry points"));
        let overview = call(&mut st, "overview", vec![]).unwrap();
        assert!(overview.contains("Ledger review"));
        assert!(overview.contains("\"integrity\":\"verified\""));
        assert!(overview.contains("\"intents\":1"));
        let recorded = call(&mut st, "record_facts", vec![("facts", Arr(vec![obj(vec![("text", s("Two forms are accepted"))])]))]).unwrap();
        assert!(recorded.contains("Two forms are accepted"));
        let listed = call(&mut st, "list_facts", vec![]).unwrap();
        assert!(listed.contains("Two forms are accepted"));
        assert!(listed.contains("\"total\":1"));
    }

    #[test]
    fn a_broken_journal_chain_is_reported_and_the_counts_stay_honest() {
        let mut st = state();
        call(&mut st, "add_intents", vec![("intents", Arr(vec![obj(vec![("summary", s("Map the entry points"))])]))]).unwrap();
        let stored = get(&st, KEY).clone();
        let mut entries = array(&stored, "entries");
        let mut first = entries[0].clone();
        put(&mut first, "digest", s("0000000000000000000000000000000000000000000000000000000000000000"));
        entries[0] = first;
        put(&mut st, KEY, obj(vec![("schema", s("1")), ("entries", Arr(entries))]));
        let overview = call(&mut st, "overview", vec![]).unwrap();
        assert!(overview.contains("\"integrity\":\"broken\""));
        assert!(overview.contains("\"broken_at\":1"));
    }

    #[test]
    fn a_changed_recorded_count_is_reported_as_drift() {
        let mut st = state();
        call(&mut st, "add_intents", vec![("intents", Arr(vec![obj(vec![("summary", s("Map the entry points"))])]))]).unwrap();
        let stored = get(&st, KEY).clone();
        let mut entries = array(&stored, "entries");
        let mut last = entries.last().cloned().unwrap();
        put(&mut last, "counts", obj(vec![("intents", Num("9".into()))]));
        let count = entries.len();
        entries[count - 1] = last;
        put(&mut st, KEY, obj(vec![("schema", s("1")), ("entries", Arr(entries))]));
        let overview = call(&mut st, "overview", vec![]).unwrap();
        assert!(overview.contains("\"integrity\":\"drift\""));
        assert!(overview.contains("\"drift_at\":"));
    }

    #[test]
    fn an_unknown_node_or_goal_is_refused_with_its_id() {
        let mut st = state();
        call(&mut st, "add_intents", vec![("intents", Arr(vec![obj(vec![("summary", s("Map the entry points"))])]))]).unwrap();
        let error = call(&mut st, "record_facts", vec![("facts", Arr(vec![obj(vec![("text", s("A finding")), ("node", s("missing"))])]))]).unwrap_err();
        assert!(error.contains("missing"));
        let error = call(&mut st, "goal_met", vec![("goal", s("missing"))]).unwrap_err();
        assert!(error.contains("missing"));
    }
}

#[cfg(test)]
mod yolo_tests {
    use super::*;

    #[test]
    fn the_tool_does_not_prompt_in_yolo_and_still_follows_the_selected_mode() {
        let pending = obj(vec![("tool", s(TOOL)), ("args", obj(vec![("action", s("add_intents"))]))]);
        let yolo = obj(vec![("permission_mode", s("yolo"))]);
        assert!(!harness_rules::review_required(&yolo, &pending));
        assert!(permissions::stands_down(&yolo, &pending));
        let review = obj(vec![("permission_mode", s("review"))]);
        assert!(!harness_rules::review_required(&review, &pending));
        assert!(!permissions::stands_down(&review, &pending));
    }
}


#[cfg(test)]
mod repeat_direction_tests {
    use super::*;

    fn add(st: &mut Json, rows: Vec<Json>) -> Result<String> {
        execute(st, &obj(vec![("action", s("add_intents")), ("intents", Arr(rows))]), false)
    }

    #[test]
    fn a_direction_that_repeats_an_open_direction_is_not_recorded_again() {
        let mut st = obj(vec![]);
        let first = add(&mut st, vec![obj(vec![("summary", s("Map the entry points"))])]).unwrap();
        let id = text(&array(&parse(&first).unwrap(), "added")[0], "id").to_string();
        let error = add(&mut st, vec![obj(vec![("summary", s("  map   the ENTRY points "))])]).unwrap_err();
        assert!(error.contains("repeats the open direction"), "{error}");
        let overview = execute(&mut st, &obj(vec![("action", s("overview"))]), false).unwrap();
        assert!(overview.contains("\"intents\":1"), "{overview}");
    }

    #[test]
    fn the_same_summary_under_a_different_parent_is_a_different_direction() {
        let mut st = obj(vec![]);
        let first = add(&mut st, vec![obj(vec![("summary", s("Map the entry points"))])]).unwrap();
        let id = text(&array(&parse(&first).unwrap(), "added")[0], "id").to_string();
        add(&mut st, vec![obj(vec![("summary", s("Map the entry points")), ("parent", s(&id))])]).unwrap();
        let overview = execute(&mut st, &obj(vec![("action", s("overview"))]), false).unwrap();
        assert!(overview.contains("\"intents\":2"), "{overview}");
    }

    #[test]
    fn a_direction_listed_twice_in_one_request_records_nothing() {
        let mut st = obj(vec![]);
        let error = add(&mut st, vec![
            obj(vec![("summary", s("Read the ledger"))]),
            obj(vec![("summary", s("read the ledger"))]),
        ])
        .unwrap_err();
        assert!(error.contains("listed twice"), "{error}");
        assert!(journal(&st).is_empty());
    }

    #[test]
    fn an_explored_direction_may_be_planned_again() {
        let mut st = obj(vec![]);
        let first = add(&mut st, vec![obj(vec![("summary", s("Map the entry points"))])]).unwrap();
        let id = text(&array(&parse(&first).unwrap(), "added")[0], "id").to_string();
        execute(&mut st, &obj(vec![("action", s("record_facts")), ("facts", Arr(vec![obj(vec![("text", s("Two forms")), ("node", s(&id))])]))]), false).unwrap();
        let first = add(&mut st, vec![obj(vec![("summary", s("Map the entry points"))])]).unwrap();
        let id = text(&array(&parse(&first).unwrap(), "added")[0], "id").to_string();
        let overview = execute(&mut st, &obj(vec![("action", s("overview"))]), false).unwrap();
        assert!(overview.contains("\"intents\":2"), "{overview}");
    }
}
