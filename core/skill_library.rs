//! Search, load, and save workflow instructions in the owner's skill library.
use super::*;

pub(super) const TOOL: &str = "skill_library";
pub(super) const REFERENCE: &str = "skill_library(action, ...) searches, loads, or proposes a reusable skill. search takes query, load takes an exact name or built-in ID, and save takes name, when, and instructions. Save only a verified workflow for recurring, difficult, or specialized work. Record the applicability, steps, and a completion check. Omit credentials, personal data, and run-specific paths. Search first to avoid duplicates. Saving requires review and never changes agent permissions.";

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
        "load" => { value(args, "name", 128)?; &["action", "name"] }
        "save" => {
            for (key, max) in [("name", 128), ("when", 512), ("instructions", 8_192)] {
                value(args, key, max)?;
            }
            &["action", "name", "when", "instructions"]
        }
        _ => return Err("Choose search, load, or save for the skill library".into()),
    };
    if fields.len() != expected.len() || fields.keys().any(|key| !expected.contains(&key.as_str())) {
        return Err("Unexpected skill library arguments".into());
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "search" | "load")
}

pub(super) fn requires_review(proposal: &Json) -> bool {
    text(proposal, "tool") == TOOL && text(get(proposal, "args"), "action") == "save"
}

pub(super) fn check(st: &Json, args: &Json) -> Result<()> {
    validate(args)?;
    if text(args, "action") == "save" && boolean(st, "parallel_lane") {
        return Err("Return the reusable workflow to the parent agent for skill review".into());
    }
    Ok(())
}

fn records(st: &Json) -> Vec<Json> {
    let mut records = array(st, "skills");
    records.extend(harness::builtin_skill_entries());
    records
}

fn matching_name(skill: &Json, needle: &str) -> bool {
    let name = text(skill, "name");
    name.trim().to_lowercase() == needle || text(skill, "id") == needle
}

pub(super) fn execute(st: &mut Json, args: &Json) -> Result<String> {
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
        "load" => {
            let name = value(args, "name", 128)?.to_lowercase();
            let mut hits = rows.into_iter().filter(|skill| matching_name(skill, &name));
            let skill = hits.next().ok_or("No skill has that exact name or ID")?;
            if hits.next().is_some() {
                return Err("More than one skill has that name. Open Skills to disambiguate the entries.".into());
            }
            Ok(skill.string())
        }
        "save" => {
            let name = value(args, "name", 128)?;
            if rows.iter().any(|skill| matching_name(skill, &name.to_lowercase())) {
                return Err("A skill already uses that name. Load it or choose a distinct scope and name.".into());
            }
            let record = obj(vec![
                ("name", s(&name)),
                ("when", s(&value(args, "when", 512)?)),
                ("instructions", s(&value(args, "instructions", 8_192)?)),
            ]);
            harness::add_custom_skill(st, record)?;
            Ok(obj(vec![("saved", Bool(true)), ("name", s(&name))]).string())
        }
        _ => unreachable!("action validated by check"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_workflow_can_be_saved_searched_and_loaded_without_duplicates() {
        let mut state = obj(vec![]);
        let request = parse(r#"{"action":"save","name":"Check database migration","when":"Before deployment of a database migration","instructions":"Apply to test data and verify the row count."}"#).unwrap();
        let pending = obj(vec![("tool", s(TOOL)), ("args", request.clone())]);
        assert!(requires_review(&pending));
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
}
