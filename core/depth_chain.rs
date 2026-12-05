//! Nested contrast passes on one frozen evidence set.
//! `nest_depth` is how many trees this chain holds before the chain is complete.
//! It is the horizon of this chain, the same role a cosine horizon has for an edit
//! count. It does not stop a later round when the goal is still unmet, and a saved
//! refinement count is not read here.
use super::*;

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Obj(fields) => fields.get(key).unwrap_or(&Null),
        _ => &Null,
    }
}
fn text(value: &Json, key: &str) -> String {
    get(value, key).text().unwrap_or("").to_string()
}
fn put(value: &mut Json, key: &str, item: Json) {
    if let Obj(fields) = value {
        fields.insert(key.into(), item);
    }
}
fn array(value: &Json, key: &str) -> Vec<Json> {
    get(value, key).array().cloned().unwrap_or_default()
}
fn kept(value: &Json) -> bool {
    get(value, "incumbent_kept") == &Bool(true) || text(value, "incumbent_kept") == "true"
}

fn digest_bytes(bytes: &[u8]) -> String {
    super::application::workspace_digest(bytes)
}

fn positive_whole(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if trimmed.len() > 1 && trimmed.starts_with('0') {
        return None;
    }
    trimmed.parse::<u64>().ok().filter(|value| *value > 0)
}

/// Read an optional nest horizon from the refine action. Absent, null, or blank
/// leaves the field unset. A present value that is not a positive whole number
/// is refused. This function does not read a saved refinement count.
pub(crate) fn open_nest(inputs: &Json, run: &mut Json) -> Result<()> {
    match get(inputs, "nest_depth") {
        Null => Ok(()),
        Str(value) if value.trim().is_empty() => Ok(()),
        Num(value) | Str(value) => {
            let depth = positive_whole(value).ok_or("Enter a positive nest depth")?;
            put(run, "nest_depth", Num(depth.to_string()));
            Ok(())
        }
        _ => Err("Enter a positive nest depth".into()),
    }
}

fn evidence_material(run: &Json) -> Vec<u8> {
    let task = text(run, "task");
    let checks = get(run, "response_checks").string();
    let baseline = text(run, "baseline");
    let mut bytes = Vec::with_capacity(task.len() + checks.len() + baseline.len() + 2);
    bytes.extend_from_slice(task.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(checks.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(baseline.as_bytes());
    bytes
}

fn stored_digest(run: &Json) -> Option<String> {
    let stored = text(run, "evidence_digest");
    (stored.len() == 64 && stored.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()))
        .then_some(stored)
}

/// The evidence digest is a pure function of the task text, the response checks
/// text, and the baseline reply already stored. The first seal stores it. Later
/// passes reuse that field so the chain keeps one digest. `run_digest` is untouched.
fn evidence_digest(run: &mut Json) -> Result<String> {
    if let Some(stored) = stored_digest(run) {
        return Ok(stored);
    }
    if text(run, "task").is_empty() || text(run, "baseline").is_empty() {
        return Err("evidence digest needs the stored task and baseline reply".into());
    }
    let digest = digest_bytes(&evidence_material(run));
    put(run, "evidence_digest", s(&digest));
    Ok(digest)
}

pub(crate) fn chain_open(run: &Json) -> bool {
    array(run, "chain").iter().any(|pass| !text(pass, "successor").is_empty())
}

pub(crate) fn prior_successor(run: &Json) -> Option<String> {
    array(run, "chain").iter().rev().find_map(|pass| {
        let successor = text(pass, "successor");
        (!successor.is_empty()).then_some(successor)
    })
}

/// Instructions the round kept. A nested successor is not this text.
pub(crate) fn kept_instructions(run: &Json) -> String {
    let first = get(run, "first_refinement");
    if first != &Null {
        let instructions = text(first, "instructions");
        if !instructions.is_empty() {
            return instructions;
        }
    }
    let agent = text(get(run, "agent"), "instructions");
    if !agent.is_empty() {
        return agent;
    }
    text(run, "composition")
}

/// True when the caller supplied a nest horizon and the stored chain is still
/// shorter than that horizon. No stored horizon leaves this false, so a strict
/// goal still finishes as it does today.
pub(crate) fn horizon_unfinished(run: &Json) -> bool {
    let raw = match get(run, "nest_depth") {
        Num(value) | Str(value) => value.clone(),
        _ => return false,
    };
    let Some(depth) = positive_whole(&raw) else {
        return false;
    };
    let stored = array(run, "chain").len() as u64;
    stored > 0 && stored < depth
}

fn last_pass(run: &Json) -> Option<Json> {
    array(run, "chain").into_iter().rev().find(|pass| !text(pass, "tree_id").is_empty() && !text(pass, "successor").is_empty())
}

/// The next pass starts from the prior successor, names that pass as its parent,
/// and keeps the evidence digest. Invariant and domain scope stay as they are.
/// Probe, replay, and score scratch are this pass's measurements and are not
/// this function's to clear. Composition is left alone so a kept incumbent is
/// not overwritten by the child.
pub(crate) fn next_pass(run: &mut Json) -> Result<()> {
    let Some(prior) = last_pass(run) else {
        return Err("A nested pass needs a sealed parent on this evidence".into());
    };
    let successor = text(&prior, "successor");
    let parent = text(&prior, "tree_id");
    put(run, "pass_start", s(&successor));
    put(run, "pass_parent", s(&parent));
    let _ = evidence_digest(run)?;
    Ok(())
}

fn tree_id(evidence: &str, parent: &str, index: usize, successor: &str) -> String {
    let mut bytes = Vec::with_capacity(evidence.len() + parent.len() + successor.len() + 24);
    bytes.extend_from_slice(evidence.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(parent.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(index.to_string().as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(successor.as_bytes());
    digest_bytes(&bytes)
}

/// Append one sealed pass. The caller runs this only after contrast succeeded.
/// A failure of contrast does not call this, so a failed step appends nothing.
pub(crate) fn seal_pass(run: &mut Json) -> Result<()> {
    let successor = {
        let sealed = text(run, "contrast_successor");
        if !sealed.is_empty() { sealed } else { text(run, "composition") }
    };
    if successor.is_empty() {
        return Ok(());
    }
    let evidence = evidence_digest(run)?;
    let chain = array(run, "chain");
    let index = chain.len();
    let pending_parent = text(run, "pass_parent");
    let pending_start = text(run, "pass_start");
    let parent = if !pending_parent.is_empty() {
        pending_parent
    } else if let Some(prior) = chain.last() {
        text(prior, "tree_id")
    } else {
        String::new()
    };
    let start = if !pending_start.is_empty() {
        pending_start
    } else if let Some(prior) = chain.iter().rev().find(|pass| !text(pass, "successor").is_empty()) {
        text(prior, "successor")
    } else {
        text(get(run, "agent"), "instructions")
    };
    let id = tree_id(&evidence, &parent, index, &successor);
    let mut chain = chain;
    chain.push(obj(vec![
        ("tree_id", s(&id)),
        ("parent_id", s(&parent)),
        ("evidence_digest", s(&evidence)),
        ("successor", s(&successor)),
        ("start", s(&start)),
        ("replaces_incumbent", Bool(!kept(run))),
    ]));
    put(run, "chain", Arr(chain));
    put(run, "pass_parent", Null);
    put(run, "pass_start", Null);
    mark_kept(run);
    Ok(())
}

/// When the incumbent was kept, no nested child is the replacement.
pub(crate) fn mark_kept(run: &mut Json) {
    if !kept(run) {
        return;
    }
    let mut chain = array(run, "chain");
    let mut changed = false;
    for pass in &mut chain {
        if get(pass, "replaces_incumbent") != &Bool(false) {
            put(pass, "replaces_incumbent", Bool(false));
            changed = true;
        }
    }
    if changed {
        put(run, "chain", Arr(chain));
    }
}
