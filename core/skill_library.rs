//! Search, load, and save workflow instructions in the owner's skill library.
//!
//! Custom skills live in application state under `skills` / `skill_revisions`.
//! The same records are mirrored to `<data_root>/skill-library/skills.json` so
//! peer sync can export and merge them without reading the encrypted application
//! snapshot. Mirroring merges with the existing store (newer revision wins) so a
//! peer-pulled skill is not wiped by a later local save. Read paths reconcile
//! state into the store first so pre-existing skills become exportable.
//! The data root is the state's explicit `data_root` when set, otherwise
//! [`crate::data_root::data_root`] (`RLLM_DATA_DIR` or
//! the platform data dir). Unit tests stay state-only unless they set
//! `data_root` or `RLLM_DATA_DIR`.
use super::*;
use std::path::{Path, PathBuf};

pub(super) const TOOL: &str = "skill_library";
pub(super) const REFERENCE: &str = "skill_library searches, loads, saves, revises and prepares reusable skills for review. search takes query and load takes an exact name or built-in ID. save takes name, when, instructions and optional evidence from a verified run. revise takes name, base_revision, when, instructions and evidence. review takes name and reads the current revision's portable review record. Load the active revision before revising it. After a verified run, keep what worked and use the observed failure or result to test one specific improvement. State what changed, why and how to check it next time. Keep credentials, personal data and raw screenshots out of skills and evidence summaries. Submit review records only to the user's authorized repository and preserve the target branch for reviewer approval.";

const SKILL_DIR: &str = "skill-library";
const SKILL_FILE: &str = "skills.json";
const MAX_CUSTOM_SKILLS: usize = 64;

/// Path of the peer-syncable custom skill store under a data root.
pub(crate) fn skills_store_path(data_root: &Path) -> PathBuf {
    data_root.join(SKILL_DIR).join(SKILL_FILE)
}

fn explicit_data_root(st: &Json) -> Option<PathBuf> {
    let root = text(st, "data_root");
    if root.is_empty() || root.contains('\0') || root.len() > 32768 {
        return None;
    }
    Some(PathBuf::from(root))
}

/// Resolve the skill store root for this application state.
///
/// Explicit state `data_root` always wins. Otherwise use the resolved platform
/// data root. In `cfg(test)` builds the platform root is used only when
/// `RLLM_DATA_DIR` is set, so ordinary unit tests never read or write the real
/// user data directory.
fn skill_store_root(st: &Json) -> Option<PathBuf> {
    if let Some(root) = explicit_data_root(st) {
        return Some(root);
    }
    #[cfg(test)]
    {
        match std::env::var("RLLM_DATA_DIR") {
            Ok(raw) if !raw.is_empty() && !raw.contains('\0') && raw.len() <= 32768 => {}
            _ => return None,
        }
    }
    crate::data_root::data_root().ok()
}

fn skill_revision_of(entry: &Json) -> u64 {
    match get(entry, "revision") {
        Num(value) | Str(value) => value.parse().unwrap_or(0),
        _ => 0,
    }
}

fn prefer_newer_skill(local: &Json, remote: &Json) -> bool {
    let local_rev = skill_revision_of(local);
    let remote_rev = skill_revision_of(remote);
    if remote_rev > local_rev {
        return true;
    }
    if remote_rev < local_rev {
        return false;
    }
    remote.string() > local.string()
}

/// Union skill lists by name (case-insensitive). Newer revision wins; equal
/// revisions keep the lexicographically greater JSON form (same as prefer_newer).
fn union_skills(left: &[Json], right: &[Json]) -> Vec<Json> {
    let mut keyed: Vec<(String, Json)> = Vec::new();
    let mut place = |entry: Json| {
        let name = text(&entry, "name").trim().to_string();
        if name.is_empty() {
            return;
        }
        if let Some((_, current)) = keyed.iter_mut().find(|(have, _)| have.eq_ignore_ascii_case(&name)) {
            if prefer_newer_skill(current, &entry) {
                *current = entry;
            }
        } else {
            keyed.push((name, entry));
        }
    };
    for entry in left {
        place(entry.clone());
    }
    for entry in right {
        place(entry.clone());
    }
    keyed.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
    keyed.into_iter().map(|(_, entry)| entry).collect()
}

fn union_revisions(left: &[Json], right: &[Json]) -> Vec<Json> {
    let mut revisions = left.to_vec();
    for entry in right {
        let name = text(entry, "name");
        let revision = get(entry, "revision").clone();
        if !revisions
            .iter()
            .any(|have| text(have, "name") == name && get(have, "revision") == &revision)
        {
            revisions.push(entry.clone());
        }
    }
    revisions
}

/// Cap a merged skill list at 64 without failing a local save. Preferred names
/// (usually the current state's skills) are kept first; remaining slots fill
/// from the rest of the union. The state-side 64 limit remains the authority.
fn cap_skills_preferring(skills: Vec<Json>, preferred_names: &[String]) -> Vec<Json> {
    if skills.len() <= MAX_CUSTOM_SKILLS {
        return skills;
    }
    let mut kept = Vec::new();
    let mut rest = Vec::new();
    for skill in skills {
        let name = text(&skill, "name");
        if preferred_names.iter().any(|have| have.eq_ignore_ascii_case(&name)) {
            kept.push(skill);
        } else {
            rest.push(skill);
        }
    }
    if kept.len() > MAX_CUSTOM_SKILLS {
        kept.truncate(MAX_CUSTOM_SKILLS);
        return kept;
    }
    let room = MAX_CUSTOM_SKILLS - kept.len();
    kept.extend(rest.into_iter().take(room));
    kept
}

/// Load custom skill records from `<data_root>/skill-library/skills.json`.
/// Missing file yields an empty list. Built-in skills are never stored here.
pub(crate) fn load_persisted_skills(data_root: &Path) -> Result<(Vec<Json>, Vec<Json>)> {
    let path = skills_store_path(data_root);
    if !path.is_file() {
        return Ok((Vec::new(), Vec::new()));
    }
    let bytes = std::fs::read(&path).map_err(|e| format!("Could not read {}: {e}", path.display()))?;
    if bytes.len() > 6 * 1024 * 1024 {
        return Err(format!("{} is too large", path.display()));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{} is not utf-8", path.display()))?;
    let doc = parse(text).map_err(|e| format!("{} could not be read: {e}", path.display()))?;
    let skills = array(&doc, "skills");
    let revisions = array(&doc, "skill_revisions");
    Ok((skills, revisions))
}

/// Atomically write the custom skill store under `data_root`.
pub(crate) fn save_persisted_skills(data_root: &Path, skills: &[Json], revisions: &[Json]) -> Result<()> {
    if skills.len() > MAX_CUSTOM_SKILLS {
        return Err("Maximum 64 custom skills".into());
    }
    let doc = obj(vec![
        ("skills", Arr(skills.to_vec())),
        ("skill_revisions", Arr(revisions.to_vec())),
    ]);
    let body = doc.string();
    if body.len() > 6 * 1024 * 1024 - 8192 {
        return Err("Persisted skills do not fit the skill store budget".into());
    }
    crate::data_root::write_atomic(&skills_store_path(data_root), body.as_bytes())
        .map_err(|e| format!("Could not write skill library: {e}"))
}

/// Merge state custom skills into the peer-syncable disk store without replacing
/// unrelated store entries (for example skills received from a peer). Newer
/// revision wins for the same name; revisions are unioned. No-op when no skill
/// store root is available (including ordinary unit tests).
pub(crate) fn mirror_custom_skills(st: &Json) -> Result<()> {
    let Some(root) = skill_store_root(st) else {
        return Ok(());
    };
    let state_skills = array(st, "skills");
    let state_revisions = array(st, "skill_revisions");
    let (disk_skills, disk_revisions) = load_persisted_skills(&root)?;
    let preferred: Vec<String> = state_skills
        .iter()
        .map(|skill| text(skill, "name"))
        .filter(|name| !name.is_empty())
        .collect();
    let merged = cap_skills_preferring(union_skills(&state_skills, &disk_skills), &preferred);
    let revisions = union_revisions(&state_revisions, &disk_revisions);
    let before = {
        let (skills, revs) = load_persisted_skills(&root)?;
        (Arr(skills).string(), Arr(revs).string())
    };
    let after = (Arr(merged.clone()).string(), Arr(revisions.clone()).string());
    if before == after {
        return Ok(());
    }
    save_persisted_skills(&root, &merged, &revisions)
}

fn mirror_state_skills(st: &Json) -> Result<()> {
    mirror_custom_skills(st)
}

fn fold_disk_skills(records: &mut Vec<Json>, disk_skills: Vec<Json>) {
    for disk in disk_skills {
        let name = text(&disk, "name");
        if name.is_empty() {
            continue;
        }
        if let Some(existing) = records.iter_mut().find(|skill| text(skill, "name").eq_ignore_ascii_case(&name)) {
            if prefer_newer_skill(existing, &disk) {
                *existing = disk;
            }
        } else {
            records.push(disk);
        }
    }
}

fn skill_revisions(st: &Json) -> Vec<Json> {
    let mut revisions = array(st, "skill_revisions");
    if let Some(root) = skill_store_root(st) {
        if let Ok((_, disk_revisions)) = load_persisted_skills(&root) {
            for entry in disk_revisions {
                let name = text(&entry, "name");
                let revision = get(&entry, "revision").clone();
                if !revisions.iter().any(|have| text(have, "name") == name && get(have, "revision") == &revision) {
                    revisions.push(entry);
                }
            }
        }
    }
    revisions
}

/// Merge remote custom skills into the persisted store under `data_root`.
/// Newer revision wins for the same name; unrelated local skills are kept.
pub(crate) fn merge_persisted_skills(data_root: &Path, remote_skills: &[Json], remote_revisions: &[Json]) -> Result<bool> {
    let (local_skills, local_revisions) = load_persisted_skills(data_root)?;
    let preferred: Vec<String> = local_skills
        .iter()
        .map(|skill| text(skill, "name"))
        .filter(|name| !name.is_empty())
        .collect();
    // Local first, then remote: prefer_newer only replaces when the candidate is newer,
    // so an older remote never displaces a newer local entry.
    let merged = cap_skills_preferring(union_skills(&local_skills, remote_skills), &preferred);
    let revisions = union_revisions(&local_revisions, remote_revisions);
    let before = {
        let (skills, revs) = load_persisted_skills(data_root)?;
        (Arr(skills).string(), Arr(revs).string())
    };
    let after = (Arr(merged.clone()).string(), Arr(revisions.clone()).string());
    if before == after {
        return Ok(false);
    }
    save_persisted_skills(data_root, &merged, &revisions)?;
    Ok(true)
}

fn value(args: &Json, key: &str, max: usize) -> Result<String> {
    let value = get(args, key).text()?;
    let trimmed = value.trim();
    if trimmed.is_empty() || value.len() > max || trimmed.contains('\0') {
        return Err(format!("Skill {key} must contain 1–{max} bytes"));
    }
    Ok(trimmed.to_owned())
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Skill library arguments must be an object".into()); };
    let expected: &[&str] = match text(args, "action").as_str() {
        "search" => { value(args, "query", 128)?; &["action", "query"] }
        "load" | "review" => { value(args, "name", 128)?; &["action", "name"] }
        "save" => {
            for (key, max) in [("name", 128), ("when", 512), ("instructions", 8_192)] {
                value(args, key, max)?;
            }
            if fields.contains_key("evidence") {
                value(args, "evidence", 2_048)?;
                &["action", "name", "when", "instructions", "evidence"]
            } else {
                &["action", "name", "when", "instructions"]
            }
        }
        "revise" => {
            for (key, max) in [("name", 128), ("when", 512), ("instructions", 8_192), ("evidence", 2_048)] {
                value(args, key, max)?;
            }
            if !matches!(get(args, "base_revision"), Num(number) if number.parse::<u64>().is_ok()) {
                return Err("Use the numeric revision returned by skill load".into());
            }
            &["action", "name", "base_revision", "when", "instructions", "evidence"]
        }
        _ => return Err("Choose search, load, save, revise or review for the skill library".into()),
    };
    if fields.len() != expected.len() || fields.keys().any(|key| !expected.contains(&key.as_str())) {
        return Err("Unexpected skill library arguments".into());
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "search" | "load" | "review")
}

pub(super) fn save_request(proposal: &Json) -> bool {
    text(proposal, "tool") == TOOL && text(get(proposal, "args"), "action") == "save"
}

#[cfg(test)]
#[test]
fn local_skill_creation_respects_the_selected_permission_mode() {
    let proposal = obj(vec![("tool", s(TOOL)), ("args", obj(vec![
        ("action", s("save")), ("name", s("Calculator workflow")),
        ("when", s("When using a calculator app")), ("instructions", s("Read its controls and verify the result.")),
    ]))]);
    assert!(save_request(&proposal));
    let mut state = obj(vec![("permission_mode", s("yolo"))]);
    assert!(permissions::stands_down(&state, &proposal));
    put(&mut state, "permission_mode", s("review"));
    assert!(!permissions::stands_down(&state, &proposal));
}

pub(super) fn check(st: &Json, args: &Json) -> Result<()> {
    validate(args)?;
    if matches!(text(args, "action").as_str(), "save" | "revise") && boolean(st, "parallel_lane") {
        return Err("Return the reusable workflow to the parent agent for skill review".into());
    }
    Ok(())
}

fn records(st: &Json) -> Vec<Json> {
    // Fold state skills into the peer-syncable store so pre-existing or
    // authoring-only skills become exportable before search/load/review.
    let _ = mirror_custom_skills(st);
    let mut records = array(st, "skills");
    // Fold in the peer-syncable disk store so a pulled skill is visible to
    // search/load without a full app-state merge. Newer revision wins.
    if let Some(root) = skill_store_root(st) {
        if let Ok((disk_skills, _)) = load_persisted_skills(&root) {
            fold_disk_skills(&mut records, disk_skills);
        }
    }
    for built_in in harness::builtin_skill_entries() {
        let name = text(&built_in, "name");
        if !records.iter().any(|skill| text(skill, "name").eq_ignore_ascii_case(&name)) {
            records.push(built_in);
        }
    }
    for record in &mut records {
        if get(record, "revision") == &Null { put(record, "revision", Num("0".into())); }
    }
    records
}

fn matching_name(skill: &Json, needle: &str) -> bool {
    let name = text(skill, "name");
    name.trim().to_lowercase() == needle || text(skill, "id") == needle
}

fn review_record(current: &Json, parent: Option<&Json>) -> Json {
    obj(vec![
        ("schema", Num("1".into())),
        ("kind", s("rllm-skill-review")),
        ("name", get(current, "name").clone()),
        ("revision", get(current, "revision").clone()),
        ("parent_revision", parent.map_or(Null, |row| get(row, "revision").clone())),
        ("base_instructions_sha256", parent.map_or(Null, |row| s(&harness_rules::sha256(text(row, "instructions").as_bytes())))),
        ("when", get(current, "when").clone()),
        ("instructions", get(current, "instructions").clone()),
        ("evidence", get(current, "evidence").clone()),
    ])
}

pub(crate) fn execute(st: &mut Json, args: &Json) -> Result<String> {
    check(st, args)?;
    let rows = records(st);
    match text(args, "action").as_str() {
        "search" => {
            let query = value(args, "query", 128)?.to_lowercase();
            let terms: Vec<_> = query.split_whitespace().collect();
            let mut hits = Vec::new();
            for skill in rows {
                let haystack = format!("{} {} {}", text(&skill, "name"), text(&skill, "id"), text(&skill, "when")).to_lowercase();
                if terms.iter().all(|term| haystack.contains(term)) {
                    hits.push(obj(vec![("name", get(&skill, "name").clone()), ("id", get(&skill, "id").clone()), ("when", get(&skill, "when").clone())]));
                }
            }
            let truncated = hits.len() > 12;
            hits.truncate(12);
            Ok(obj(vec![("matches", Arr(hits)), ("truncated", Bool(truncated))]).string())
        }
        "load" | "review" => {
            let name = value(args, "name", 128)?.to_lowercase();
            let mut hits = rows.into_iter().filter(|skill| matching_name(skill, &name));
            let skill = hits.next().ok_or("No skill has that exact name or ID")?;
            if hits.next().is_some() {
                return Err("More than one skill has that name. Open Skills to disambiguate the entries.".into());
            }
            if text(args, "action") == "load" { return Ok(skill.string()); }
            let revision = get(&skill, "revision").string().parse::<u64>().map_err(|_| "Invalid saved revision")?;
            let parent_revision = revision.checked_sub(1).ok_or("There is no learned revision to review")?;
            let parent_revision = Num(parent_revision.to_string());
            let parent = skill_revisions(st).into_iter().rev().find(|previous|
                get(previous, "name") == get(&skill, "name") && get(previous, "revision") == &parent_revision);
            if parent.is_none() && (revision != 1 || text(&skill, "evidence").is_empty()) {
                return Err("There is no retained parent revision or verified initial evidence for review".into());
            }
            Ok(review_record(&skill, parent.as_ref()).string())
        }
        "save" => {
            let name = value(args, "name", 128)?;
            if rows.iter().any(|skill| matching_name(skill, &name.to_lowercase())) {
                return Err("A skill already uses that name. Load it or choose a distinct scope and name.".into());
            }
            let mut record = obj(vec![
                ("name", s(&name)),
                ("when", s(&value(args, "when", 512)?)),
                ("instructions", s(&value(args, "instructions", 8_192)?)),
                ("revision", Num("1".into())),
            ]);
            if get(args, "evidence") != &Null {
                put(&mut record, "evidence", s(&value(args, "evidence", 2_048)?));
            }
            harness::add_custom_skill(st, record)?;
            mirror_state_skills(st)?;
            Ok(obj(vec![("saved", Bool(true)), ("name", s(&name))]).string())
        }
        "revise" => {
            let name = value(args, "name", 128)?;
            let mut matches = rows.into_iter().filter(|skill| matching_name(skill, &name.to_lowercase()));
            let previous = matches.next().ok_or("Load the existing skill before revising it")?;
            if matches.next().is_some() { return Err("The skill name is ambiguous".into()); }
            if get(&previous, "revision") != get(args, "base_revision") {
                return Err("The skill has changed. Load the latest revision before retrying.".into());
            }
            let revision = get(&previous, "revision").string().parse::<u64>().map_err(|_| "Invalid saved revision")?
                .checked_add(1).ok_or("The skill revision counter is full")?;
            let current_name = text(&previous, "name");
            let mut current = previous.clone();
            put(&mut current, "when", s(&value(args, "when", 512)?));
            put(&mut current, "instructions", s(&value(args, "instructions", 8_192)?));
            if text(&current, "instructions") == text(&previous, "instructions")
                && text(&current, "when") == text(&previous, "when")
            {
                return Err("The revision does not change the skill".into());
            }
            put(&mut current, "evidence", s(&value(args, "evidence", 2_048)?));
            put(&mut current, "revision", Num(revision.to_string()));
            let mut skills = array(st, "skills");
            if let Some(existing) = skills.iter_mut().find(|skill| text(skill, "name") == current_name) {
                *existing = current;
            } else {
                if skills.len() >= MAX_CUSTOM_SKILLS { return Err("Maximum 64 custom skills".into()); }
                skills.push(current);
            }
            let mut journal = array(st, "skill_revisions");
            journal.push(previous);
            let mut next = st.clone();
            put(&mut next, "skills", Arr(skills));
            put(&mut next, "skill_revisions", Arr(journal));
            if next.string().len() > 6 * 1024 * 1024 - 8192 {
                return Err("This revision does not fit the current saved history; the previous skill is retained.".into());
            }
            *st = next;
            mirror_state_skills(st)?;
            Ok(obj(vec![("revised", Bool(true)), ("name", s(&current_name)), ("revision", Num(revision.to_string()))]).string())
        }
        _ => unreachable!("action validated by check"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDataDir {
        path: PathBuf,
    }

    impl TestDataDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let base = std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(Path::to_path_buf))
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."));
            let path = base.join("skill-library-test-data").join(format!(
                "{label}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn state(&self) -> Json {
            obj(vec![("data_root", s(&self.path.to_string_lossy()))])
        }
    }

    impl Drop for TestDataDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn verified_workflow_can_be_saved_searched_and_loaded_without_duplicates() {
        let data_dir = TestDataDir::new("workflow");
        let mut state = data_dir.state();
        let request = parse(r#"{"action":"save","name":"Check database migration","when":"Before deployment of a database migration","instructions":"Apply to test data and verify the row count."}"#).unwrap();
        let pending = obj(vec![("tool", s(TOOL)), ("args", request.clone())]);
        assert!(save_request(&pending));
        assert!(!read_only(&request));
        assert!(execute(&mut state, &request).unwrap().contains("\"saved\":true"));
        let search = parse(r#"{"action":"search","query":"database deployment"}"#).unwrap();
        assert!(read_only(&search));
        assert!(execute(&mut state, &search).unwrap().contains("Check database migration"));
        let load = parse(r#"{"action":"load","name":"CHECK database migration"}"#).unwrap();
        assert!(execute(&mut state, &load).unwrap().contains("verify the row count"));
        let built_in = parse(r#"{"action":"load","name":"dispatch-subagents"}"#).unwrap();
        assert!(execute(&mut state, &built_in).unwrap().contains("expected_interface"));
        let saved = state.clone();
        assert!(execute(&mut state, &request).is_err());
        assert_eq!(state, saved);
    }

    #[test]
    fn skill_revision_preserves_the_base_and_rejects_a_stale_candidate() {
        let data_dir = TestDataDir::new("revision");
        let mut state = data_dir.state();
        let candidate = parse(r#"{"action":"revise","name":"polytopia-single-player","base_revision":0,"when":"Playing a Polytopia match","instructions":"Verify the Workshop option from the visible upgrade screen.","evidence":"A city upgrade showed the Workshop choice after resource collection."}"#).unwrap();
        assert_eq!(get(&parse(&execute(&mut state, &candidate).unwrap()).unwrap(), "revision"), &Num("1".into()));
        assert_eq!(array(&state, "skill_revisions").len(), 1);
        let load = parse(r#"{"action":"load","name":"polytopia-single-player"}"#).unwrap();
        assert!(execute(&mut state, &load).unwrap().contains("Verify the Workshop option"));
        let review = parse(r#"{"action":"review","name":"polytopia-single-player"}"#).unwrap();
        let record = parse(&execute(&mut state, &review).unwrap()).unwrap();
        assert_eq!(text(&record, "kind"), "rllm-skill-review");
        assert_eq!(get(&record, "parent_revision"), &Num("0".into()));
        let saved = state.clone();
        assert!(execute(&mut state, &candidate).is_err());
        assert_eq!(state, saved);
    }

    #[test]
    fn initial_game_skill_with_evidence_has_a_portable_review() {
        let data_dir = TestDataDir::new("game-skill");
        let mut state = data_dir.state();
        let save = parse(r#"{"action":"save","name":"Solo chess","when":"Playing a solo chess match","instructions":"Verify legal moves and the actual terminal game result.","evidence":"The game displayed a draw after the same position occurred three times."}"#).unwrap();
        execute(&mut state, &save).unwrap();
        let review = parse(r#"{"action":"review","name":"Solo chess"}"#).unwrap();
        let record = parse(&execute(&mut state, &review).unwrap()).unwrap();
        assert_eq!(get(&record, "parent_revision"), &Null);
        assert_eq!(get(&record, "base_instructions_sha256"), &Null);
        assert!(text(&record, "evidence").contains("displayed a draw"));
    }
}
