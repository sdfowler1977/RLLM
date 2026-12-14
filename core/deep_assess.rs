//! Evidence-only assessment journal. Writes append one digest-chained entry.
//! The tool records nodes, intents, and receipt digests. It does not run tools.

use super::*;

#[path = "deep_assess_model.rs"]
mod model;

use model::{
    Counts, Criterion, Edge, Entry, EntryKind, Intent, Node, NodeKind, Payload, Receipt, ReceiptDraft,
    MAX_CRITERIA, MAX_GOAL, MAX_LABEL, MAX_NOTE, MAX_PRIORITY, MAX_TEXT,
};

pub(super) use model::{Assessment, Integrity, Request, Store};

pub(super) const TOOL: &str = "deep_assess";
pub(super) const REFERENCE: &str = "deep_assess(action,...) keeps one evidence-only assessment in an append-only journal and reads it back through a typed model. The journal records a goal, acceptance criteria, attack-surface nodes, explore nodes, a priority intent queue, and receipt digests. It does not run tools or open a session. action open takes goal and criteria:[{text}] and starts the assessment; a second open is refused. action add_node takes kind attack_surface or explore, label, and optional parent node id. action add_intent takes text, priority 0-100 (higher is first; equal priority keeps the older intent first), and optional node and prerequisite node ids. action attach_receipt takes tool, result_digest (64 lowercase hex characters of a result that already exists), optional note, and optional node, intent, and criterion ids. A receipt that names an open criterion marks that criterion met. action archive_node takes node and moves an explore node to cold storage; the node stays in the graph. Attack-surface nodes stay hot. action pause freezes writes. action resume continues them. action list_graph returns the goal, phase, nodes, edges, priority queue, criteria, receipts, counts, and journal integrity. Pause and resume append journal entries and do not drop earlier entries. Every read reports journal integrity, the verified entry count, and the entry where the chain or the recorded counts no longer agree.";

const KEY: &str = "deep_assess_journal";
const SCHEMA: &str = "1";
const LIMIT_BYTES: usize = 256 * 1024;

fn text_field(args: &Json, key: &str, max: usize) -> Result<String> {
    let raw = get(args, key).text().map_err(|_| format!("Assessment {key} must be text"))?;
    let value = raw.trim();
    if !model::bounded(value, max) {
        return Err(format!("Assessment {key} must contain 1–{max} bytes and no control characters"));
    }
    Ok(value.to_string())
}

fn optional_text(args: &Json, key: &str) -> Result<Option<String>> {
    if get(args, key) == &Null {
        return Ok(None);
    }
    Ok(Some(text_field(args, key, 64)?))
}

fn fields_are(row: &Json, allowed: &[&str]) -> Result<()> {
    let Obj(fields) = row else { return Err("Each assessment criterion must be an object".into()); };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected assessment criterion fields".into());
    }
    Ok(())
}

fn criteria_of(args: &Json) -> Result<Vec<String>> {
    let items = get(args, "criteria").array().map_err(|_| "Assessment criteria must be an array".to_string())?.clone();
    if items.is_empty() || items.len() > MAX_CRITERIA {
        return Err(format!("Assessment criteria must hold 1–{MAX_CRITERIA} entries"));
    }
    let mut out = Vec::new();
    for row in items {
        fields_are(&row, &["text"])?;
        out.push(text_field(&row, "text", MAX_TEXT)?);
    }
    Ok(out)
}

fn priority_of(args: &Json) -> Result<u32> {
    let raw = get(args, "priority");
    let text = match raw {
        Num(value) | Str(value) => value.as_str(),
        _ => return Err("Assessment priority must be an integer".into()),
    };
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("Assessment priority must be an integer".into());
    }
    let value: u32 = text.parse().map_err(|_| "Assessment priority must be an integer".to_string())?;
    if value > MAX_PRIORITY {
        return Err(format!("Assessment priority must be 0–{MAX_PRIORITY}"));
    }
    Ok(value)
}

fn kind_of(args: &Json) -> Result<NodeKind> {
    NodeKind::parse(&text(args, "kind")).ok_or_else(|| "Assessment kind must be attack_surface or explore".to_string())
}

fn note_of(args: &Json) -> Result<String> {
    if get(args, "note") == &Null {
        return Ok(String::new());
    }
    text_field(args, "note", MAX_NOTE)
}

fn digest_of(args: &Json) -> Result<String> {
    let value = text_field(args, "result_digest", 64)?;
    if !model::hex_digest(&value) {
        return Err("Assessment result_digest must be 64 lowercase hex characters".into());
    }
    Ok(value)
}

fn tool_of(args: &Json) -> Result<String> {
    let value = text_field(args, "tool", 64)?;
    if !model::tool_label(&value) {
        return Err("Assessment tool must be 1–64 lowercase letters, digits, or underscores".into());
    }
    Ok(value)
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "list_graph" | "pause" | "resume" => &["action"],
        "open" => &["action", "goal", "criteria"],
        "add_node" => &["action", "kind", "label", "parent"],
        "add_intent" => &["action", "text", "priority", "node", "prerequisite"],
        "attach_receipt" => &["action", "tool", "result_digest", "note", "node", "intent", "criterion"],
        "archive_node" => &["action", "node"],
        _ => return Err("Choose open, add_node, add_intent, attach_receipt, archive_node, pause, resume, or list_graph for the assessment".into()),
    })
}

fn parsed(args: &Json) -> Result<Request> {
    let Obj(fields) = args else { return Err("Assessment arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected assessment arguments".into());
    }
    Ok(match action.as_str() {
        "list_graph" => Request::List,
        "pause" => Request::Pause,
        "resume" => Request::Resume,
        "open" => Request::Open { goal: text_field(args, "goal", MAX_GOAL)?, criteria: criteria_of(args)? },
        "add_node" => Request::AddNode { kind: kind_of(args)?, label: text_field(args, "label", MAX_LABEL)?, parent: optional_text(args, "parent")? },
        "add_intent" => Request::AddIntent {
            text: text_field(args, "text", MAX_TEXT)?,
            priority: priority_of(args)?,
            node: optional_text(args, "node")?,
            prerequisite: optional_text(args, "prerequisite")?,
        },
        "attach_receipt" => Request::AttachReceipt {
            draft: ReceiptDraft {
                tool: tool_of(args)?,
                result_digest: digest_of(args)?,
                note: note_of(args)?,
                node: optional_text(args, "node")?,
                intent: optional_text(args, "intent")?,
                criterion: optional_text(args, "criterion")?,
            },
        },
        "archive_node" => Request::ArchiveNode { node: text_field(args, "node", 64)? },
        _ => return Err("Choose open, add_node, add_intent, attach_receipt, archive_node, pause, resume, or list_graph for the assessment".into()),
    })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    parsed(args)?;
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    model::read_only_action(&text(args, "action"))
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

fn opt_json(value: &Option<String>) -> Json {
    match value {
        Some(text) => s(text),
        None => Null,
    }
}

fn counts_json(counts: &Counts) -> Json {
    obj(vec![
        ("nodes", Num(counts.nodes.to_string())),
        ("intents", Num(counts.intents.to_string())),
        ("receipts", Num(counts.receipts.to_string())),
        ("criteria", Num(counts.criteria.to_string())),
        ("criteria_met", Num(counts.criteria_met.to_string())),
        ("cold", Num(counts.cold.to_string())),
    ])
}

fn counts_text(value: &Json) -> Counts {
    Counts {
        nodes: number(value, "nodes"),
        intents: number(value, "intents"),
        receipts: number(value, "receipts"),
        criteria: number(value, "criteria"),
        criteria_met: number(value, "criteria_met"),
        cold: number(value, "cold"),
    }
}

fn payload_json(payload: &Payload) -> Json {
    match payload {
        Payload::Opened { goal, criteria } => obj(vec![("goal", s(goal)), ("criteria", Arr(criteria.iter().map(|item| s(item)).collect()))]),
        Payload::NodeAdded { kind, label, parent } => obj(vec![("kind", s(kind.as_str())), ("label", s(label)), ("parent", opt_json(parent))]),
        Payload::IntentAdded { text, priority, node, prerequisite } => obj(vec![
            ("text", s(text)),
            ("priority", Num(priority.to_string())),
            ("node", opt_json(node)),
            ("prerequisite", opt_json(prerequisite)),
        ]),
        Payload::ReceiptAttached { draft } => obj(vec![
            ("tool", s(&draft.tool)),
            ("result_digest", s(&draft.result_digest)),
            ("note", s(&draft.note)),
            ("node", opt_json(&draft.node)),
            ("intent", opt_json(&draft.intent)),
            ("criterion", opt_json(&draft.criterion)),
        ]),
        Payload::Paused | Payload::Resumed => obj(vec![]),
        Payload::NodeArchived { node } => obj(vec![("node", s(node))]),
        Payload::DigestFolded { body, members } => obj(vec![
            ("body", s(body)),
            ("members", Arr(members.iter().map(|item| s(item)).collect())),
        ]),
        Payload::NodeRestored { node } => obj(vec![("node", s(node))]),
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

fn stored_text(value: &Json, key: &str) -> Option<String> {
    match get(value, key) {
        Null => None,
        other => other.text().ok().map(|text| text.to_string()).filter(|text| !text.is_empty()),
    }
}

fn entry_text(value: &Json) -> Option<Entry> {
    let kind = EntryKind::parse(get(value, "kind").text().ok()?)?;
    let body = get(value, "payload");
    let payload = match kind {
        EntryKind::Opened => {
            let goal = stored_text(body, "goal")?;
            let criteria = get(body, "criteria").array().ok()?.iter().filter_map(|item| item.text().ok().map(|text| text.to_string())).collect::<Vec<_>>();
            if criteria.is_empty() { return None; }
            Payload::Opened { goal, criteria }
        }
        EntryKind::NodeAdded => Payload::NodeAdded {
            kind: NodeKind::parse(get(body, "kind").text().ok()?)?,
            label: stored_text(body, "label")?,
            parent: stored_text(body, "parent"),
        },
        EntryKind::IntentAdded => Payload::IntentAdded {
            text: stored_text(body, "text")?,
            priority: number(body, "priority") as u32,
            node: stored_text(body, "node"),
            prerequisite: stored_text(body, "prerequisite"),
        },
        EntryKind::ReceiptAttached => Payload::ReceiptAttached {
            draft: ReceiptDraft {
                tool: stored_text(body, "tool")?,
                result_digest: stored_text(body, "result_digest")?,
                note: get(body, "note").text().ok().unwrap_or("").to_string(),
                node: stored_text(body, "node"),
                intent: stored_text(body, "intent"),
                criterion: stored_text(body, "criterion"),
            },
        },
        EntryKind::Paused => Payload::Paused,
        EntryKind::Resumed => Payload::Resumed,
        EntryKind::NodeArchived => Payload::NodeArchived { node: stored_text(body, "node")? },
        EntryKind::DigestFolded => {
            let text = stored_text(body, "body")?;
            let members = get(body, "members").array().ok()?.iter().filter_map(|item| item.text().ok().map(|text| text.to_string())).collect::<Vec<_>>();
            if members.len() < 2 {
                return None;
            }
            Payload::DigestFolded { body: text, members }
        }
        EntryKind::NodeRestored => Payload::NodeRestored { node: stored_text(body, "node")? },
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

fn append(st: &mut Json, payload: Payload) -> Result<Entry> {
    let entries = journal(st);
    if entries.len() >= model::MAX_ENTRIES {
        return Err(format!("The assessment journal holds its maximum of {} entries; the existing entries are unchanged", model::MAX_ENTRIES));
    }
    let seq = entries.len() as u64 + 1;
    let previous = entries.last().map(|entry| entry.digest.clone()).unwrap_or_else(|| model::GENESIS.to_string());
    let mut entry = Entry { seq, payload, previous, digest: String::new(), counts: model::Counts::default() };
    entry.counts = model::counts_after(&entries, &entry.payload);
    entry.digest = entry.compute_digest();
    let mut stored = array(get(st, KEY), "entries");
    stored.push(entry_json(&entry));
    let document = obj(vec![("schema", s(SCHEMA)), ("entries", Arr(stored))]);
    if document.string().len() > LIMIT_BYTES {
        return Err(format!("The assessment journal would pass its {LIMIT_BYTES} byte allowance; the existing entries are unchanged"));
    }
    put(st, KEY, document);
    Ok(entry)
}

fn journal_json(entries: &[Entry], integrity: &model::Integrity) -> Json {
    obj(vec![
        ("entries", Num(integrity.entries.to_string())),
        ("verified_entries", Num(integrity.verified_entries.to_string())),
        ("head", s(&entries.last().map(|entry| entry.digest.clone()).unwrap_or_else(|| model::GENESIS.to_string()))),
        ("integrity", s(integrity.status())),
        ("broken_at", integrity.broken_at.map(|seq| Num(seq.to_string())).unwrap_or(Null)),
        ("drift_at", integrity.drift_at.map(|seq| Num(seq.to_string())).unwrap_or(Null)),
    ])
}

fn clip_label(value: &str) -> String {
    const MAX: usize = 24;
    if value.len() <= MAX {
        return value.to_string();
    }
    let end = value.floor_char_boundary(MAX);
    value[..end].to_string()
}

fn node_json(node: &Node, hidden: bool) -> Json {
    let label = if hidden { clip_label(&node.label) } else { node.label.clone() };
    obj(vec![
        ("id", s(&node.id)),
        ("kind", s(node.kind.as_str())),
        ("label", s(&label)),
        ("parent", opt_json(&node.parent)),
        ("store", s(node.store.as_str())),
        ("folded", Bool(hidden)),
        ("entry", Num(node.seq.to_string())),
    ])
}

fn digest_json(digest: &model::Digest) -> Json {
    obj(vec![
        ("id", s(&digest.id)),
        ("body", s(&digest.body)),
        ("member_count", Num(digest.members.len().to_string())),
        ("entry", Num(digest.seq.to_string())),
    ])
}

fn intent_json(intent: &Intent) -> Json {
    obj(vec![
        ("id", s(&intent.id)),
        ("text", s(&intent.text)),
        ("priority", Num(intent.priority.to_string())),
        ("state", s(intent.state.as_str())),
        ("node", opt_json(&intent.node)),
        ("prerequisite", opt_json(&intent.prerequisite)),
        ("entry", Num(intent.seq.to_string())),
    ])
}

fn criterion_json(criterion: &Criterion) -> Json {
    obj(vec![
        ("id", s(&criterion.id)),
        ("text", s(&criterion.text)),
        ("state", s(criterion.state.as_str())),
        ("receipt", opt_json(&criterion.receipt)),
        ("entry", Num(criterion.seq.to_string())),
    ])
}

fn receipt_json(receipt: &Receipt) -> Json {
    obj(vec![
        ("id", s(&receipt.id)),
        ("tool", s(&receipt.tool)),
        ("result_digest", s(&receipt.result_digest)),
        ("body_digest", s(&receipt.body_digest)),
        ("note", s(&receipt.note)),
        ("node", opt_json(&receipt.node)),
        ("intent", opt_json(&receipt.intent)),
        ("criterion", opt_json(&receipt.criterion)),
        ("entry", Num(receipt.seq.to_string())),
    ])
}

fn edge_json(edge: &Edge) -> Json {
    obj(vec![("from", s(&edge.from)), ("to", s(&edge.to)), ("kind", s(edge.kind))])
}

fn graph_json(entries: &[Entry]) -> Json {
    let (view, integrity) = model::fold(entries);
    obj(vec![
        ("goal", s(&view.goal)),
        ("phase", s(view.phase_label())),
        ("nodes", Arr(view.nodes.iter().map(|node| node_json(node, view.hidden(&node.id))).collect())),
        ("digests", Arr(view.digests.iter().map(digest_json).collect())),
        ("edges", Arr(view.edges().iter().map(edge_json).collect())),
        ("queue", Arr(view.queue().iter().map(|intent| intent_json(intent)).collect())),
        ("criteria", Arr(view.criteria.iter().map(criterion_json).collect())),
        ("receipts", Arr(view.receipts.iter().map(receipt_json).collect())),
        ("counts", counts_json(&view.counts())),
        ("journal", journal_json(entries, &integrity)),
    ])
}

pub(super) fn folded(st: &Json) -> (Assessment, Integrity) {
    model::fold(&journal(st))
}

pub(super) fn commit(st: &mut Json, request: Request) -> Result<()> {
    if let Some(payload) = model::prepare(&journal(st), request)? {
        append(st, payload)?;
    }
    Ok(())
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let request = parsed(args)?;
    let payload = model::prepare(&journal(st), request)?;
    let entry = match payload {
        None => None,
        Some(payload) => Some(append(st, payload)?),
    };
    let entries = journal(st);
    let (view, _) = model::fold(&entries);
    let mut document = graph_json(&entries);
    if let Some(entry) = entry {
        let added = match entry.payload.kind() {
            EntryKind::Opened => obj(vec![("criteria", Arr(view.criteria.iter().filter(|item| item.seq == entry.seq).map(criterion_json).collect()))]),
            EntryKind::NodeAdded => view.nodes.iter().find(|item| item.seq == entry.seq).map(|node| node_json(node, view.hidden(&node.id))).unwrap_or(Null),
            EntryKind::IntentAdded => view.intents.iter().find(|item| item.seq == entry.seq).map(intent_json).unwrap_or(Null),
            EntryKind::ReceiptAttached => view.receipts.iter().find(|item| item.seq == entry.seq).map(receipt_json).unwrap_or(Null),
            EntryKind::NodeArchived => view.nodes.iter().find(|item| item.store == Store::Cold && item.id == match &entry.payload { Payload::NodeArchived { node } => node.clone(), _ => String::new() }).map(|node| node_json(node, view.hidden(&node.id))).unwrap_or(Null),
            EntryKind::DigestFolded => view.digests.iter().find(|item| item.seq == entry.seq).map(digest_json).unwrap_or(Null),
            EntryKind::NodeRestored => view.nodes.iter().find(|item| item.id == match &entry.payload { Payload::NodeRestored { node } => node.clone(), _ => String::new() }).map(|node| node_json(node, view.hidden(&node.id))).unwrap_or(Null),
            EntryKind::Paused | EntryKind::Resumed => s(view.phase_label()),
        };
        put(&mut document, "wrote", added);
    }
    Ok(document.string())
}

/// Client tests call the real permission decision. The twin supplies the same
/// branch for a tool that does not add a review-required path.
#[cfg(test)]
fn yolo_probe(permission_mode: &str, action: &str) -> bool {
    let args = match action {
        "list_graph" => obj(vec![("action", s("list_graph"))]),
        "pause" | "resume" => obj(vec![("action", s(action))]),
        "attach_receipt" => obj(vec![
            ("action", s("attach_receipt")),
            ("tool", s("web_read")),
            ("result_digest", s("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")),
        ]),
        _ => obj(vec![("action", s(action)), ("kind", s("explore")), ("label", s("edge"))]),
    };
    let state = obj(vec![("permission_mode", s(permission_mode))]);
    let proposal = obj(vec![("tool", s(TOOL)), ("args", args)]);
    super::stands_down(&state, &proposal)
}
