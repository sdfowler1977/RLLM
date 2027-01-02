//! The feedback half: reading a recorded skill back.
//!
//! The agent records the rendered skill where REA can read it — canonically
//! the in-repo harness store `.qwen/skills/<skill_name>/SKILL.md` (ruling
//! 3) — and `verify_recorded_skill` resolves that record, validates its
//! frontmatter, and compares the recorded bytes against the digest manifest
//! REA issued. A verified record becomes product knowledge: the
//! device-class link is recorded and the next plan for that class names the
//! skill instead of re-deriving it. The link's in-lane consumer is
//! `read_build_spec`, which surfaces it (R10).
//!
//! A missing, stale, or failed record is discarded — any recorded link for
//! the skill is removed, the result carries `discard_and_rederive`, and the
//! class is re-derived on the next plan. Informational, never a gate
//! (R5, R8). An agent-private record stays private: the missing result says
//! so honestly (ruling 5). The curator record is read when present and its
//! state and use count are reported; it never gates.

use crate::{Json, Result};
use std::path::{Path, PathBuf};

use super::skill;
use super::store;

/// The bounded-walk depth: at most this many directory levels are checked
/// from each base, matching the crate's bounded-walk precedent.
const WALK_DEPTH: usize = 8;

/// The source names the recorded link carries.
const SOURCE_HARNESS_STORE: &str = "in_repo_harness_store";
const SOURCE_AGENTS_HOME: &str = "agents_skills_home";

/// One resolved recorded-skill record.
struct Resolved {
    path: PathBuf,
    source: &'static str,
    /// The .qwen directory the canonical record answered from, when it did;
    /// the curator record is read from there.
    harness_dir: Option<PathBuf>,
}

/// Verify the skill the agent recorded against the manifest REA issued.
pub fn verify(args: &Json) -> Result<Json> {
    let spec_id_arg = crate::text(args, "spec_id");
    let skill_name_arg = crate::text(args, "skill_name");
    if spec_id_arg.is_empty() && skill_name_arg.is_empty() {
        return Err("spec_id or skill_name is required".to_owned());
    }

    // Which skill is this call about? The stored spec document answers when
    // the caller names a spec id.
    let skill_name = if !skill_name_arg.is_empty() {
        skill_name_arg
    } else {
        let document_text = store::spec_get(&spec_id_arg)
            .ok_or_else(|| format!("no build spec is stored for {spec_id_arg:?}"))?;
        let document = crate::parse(&document_text)
            .map_err(|error| format!("the stored spec for {spec_id_arg} could not be parsed: {error}"))?;
        let name = crate::text(crate::get(&document, "skill"), "name");
        if name.is_empty() {
            return Err(format!("the stored spec for {spec_id_arg} carries no skill name"));
        }
        name
    };

    // The manifest REA issued is a required input: with nothing issued the
    // caller must emit first. This scopes the call; it gates nothing.
    let manifest = store::manifest_get(&skill_name)
        .ok_or_else(|| format!("nothing was issued for the skill {skill_name:?}; emit the build spec first"))?;
    let mut spec_id = spec_id_arg;
    if spec_id.is_empty() {
        spec_id = crate::text(&manifest, "spec_id");
    }

    // The tool and the device class come from the spec document when it is
    // stored; the link records them so the next plan can name the skill.
    let (tool_name, device_class) = match store::spec_get(&spec_id) {
        Some(text) => crate::parse(&text)
            .ok()
            .map(|document| {
                (
                    crate::text(crate::get(&document, "tool"), "name"),
                    crate::text(&document, "device_class"),
                )
            })
            .unwrap_or_default(),
        None => (String::new(), String::new()),
    };

    let files = match crate::get(&manifest, "files") {
        Json::Arr(items) => items.clone(),
        _ => return Err("the issued manifest carries no file list".to_owned()),
    };
    let Some(row) = files.iter().find(|item| crate::text(item, "path") == "SKILL.md") else {
        return Err("the issued manifest carries no SKILL.md row".to_owned());
    };
    let issued_digest = crate::text(row, "sha256");
    let issued_bytes = crate::number(row, "bytes").max(0) as usize;

    // Resolve the recorded skill: the canonical in-repo harness store first,
    // the agent home skills directory second (ruling 3).
    let Some(found) = resolve_recorded(&skill_name) else {
        let removed = store::recorded_remove(&skill_name);
        return Ok(verify_answer(
            &skill_name,
            &spec_id,
            "missing",
            vec![
                (
                    "note",
                    crate::s(
                        "no recorded skill was found in the harness store or the \
                         agent skills directory; the class is re-derived on the \
                         next plan, and a record the agent keeps somewhere REA \
                         cannot read stays private — that is not a failure",
                    ),
                ),
                ("link_removed", Json::Bool(removed)),
            ],
        ));
    };

    let bytes = std::fs::read(&found.path)
        .map_err(|error| format!("the recorded skill at {} could not be read: {error}", found.path.display()))?;
    let recorded_text = String::from_utf8(bytes.clone())
        .map_err(|_| format!("the recorded skill at {} is not valid UTF-8", found.path.display()))?;
    let recorded_path = found.path.display().to_string();

    // Frontmatter first: a record whose frontmatter does not conform fails
    // verification and the class is re-derived.
    let issues = skill::frontmatter_issues(&recorded_text);
    if !issues.is_empty() {
        let removed = store::recorded_remove(&skill_name);
        return Ok(verify_answer(
            &skill_name,
            &spec_id,
            "failed_verification",
            vec![
                ("findings", Json::Arr(issues.iter().map(|issue| crate::s(issue)).collect())),
                ("recorded_path", crate::s(&recorded_path)),
                ("link_removed", Json::Bool(removed)),
            ],
        ));
    }

    // Then integrity: the recorded bytes must match the manifest REA issued.
    let recorded_digest = crate::cdp_client::sha256_hex(&bytes);
    let recorded_bytes = bytes.len();
    if recorded_digest != issued_digest || recorded_bytes != issued_bytes {
        let removed = store::recorded_remove(&skill_name);
        return Ok(verify_answer(
            &skill_name,
            &spec_id,
            "stale",
            vec![
                ("issued_digest", crate::s(&issued_digest)),
                ("recorded_digest", crate::s(&recorded_digest)),
                ("issued_bytes", Json::Num(issued_bytes.to_string())),
                ("recorded_bytes", Json::Num(recorded_bytes.to_string())),
                ("recorded_path", crate::s(&recorded_path)),
                ("link_removed", Json::Bool(removed)),
            ],
        ));
    }

    // Every check passed: record the device-class link and report. The
    // curator record is read when present and reported, never gating.
    let curator = curator_state(found.harness_dir.as_deref(), &skill_name);
    let link = crate::obj(vec![
        ("device_class", crate::s(&device_class)),
        ("skill_name", crate::s(&skill_name)),
        ("tool_name", crate::s(&tool_name)),
        ("spec_id", crate::s(&spec_id)),
        ("source", crate::s(found.source)),
        ("canonical_path", crate::s(&recorded_path)),
        ("digest", crate::s(&recorded_digest)),
        ("verified_at_utc", crate::s(&super::spec::utc_now())),
        ("curator_state", crate::s(&curator)),
    ]);
    let mut note = String::new();
    let link_recorded = match store::recorded_put(&link) {
        Ok(()) => true,
        Err(error) => {
            note = format!("the skill verified but the link could not be recorded: {error}");
            false
        }
    };
    let mut detail = vec![
        ("link", link),
        ("recorded_path", crate::s(&recorded_path)),
        ("link_recorded", Json::Bool(link_recorded)),
    ];
    if !note.is_empty() {
        detail.push(("note", crate::s(&note)));
    }
    Ok(verify_answer(&skill_name, &spec_id, "verified", detail))
}

/// The answer shape every state shares: the skill, the spec, the state, the
/// action for the non-verified states, and the state's detail fields.
fn verify_answer(skill_name: &str, spec_id: &str, state: &str, detail: Vec<(&str, Json)>) -> Json {
    let mut fields = vec![
        ("skill", crate::s(skill_name)),
        ("spec_id", crate::s(spec_id)),
        ("state", crate::s(state)),
    ];
    if state != "verified" {
        fields.push(("action", crate::s("discard_and_rederive")));
    }
    fields.extend(detail);
    crate::obj(fields)
}

fn skill_file_in(skills_dir: &Path, skill_name: &str) -> Option<PathBuf> {
    let path = skills_dir.join(skill_name).join("SKILL.md");
    path.is_file().then_some(path)
}

/// Resolve the recorded skill: the environment override first, then the
/// canonical in-repo harness store through bounded upward walks from the
/// bound data root, the process cwd, and the executable directory, then the
/// best-effort secondary at the agent home (ruling 3).
fn resolve_recorded(skill_name: &str) -> Option<Resolved> {
    if let Ok(override_path) = std::env::var("REA_SKILL_STORE") {
        let override_path = PathBuf::from(override_path);
        if override_path.is_absolute() {
            let skills_dir = if override_path.file_name().is_some_and(|name| name == "skills") {
                override_path.clone()
            } else {
                override_path.join("skills")
            };
            if let Some(path) = skill_file_in(&skills_dir, skill_name) {
                let harness_dir = skills_dir.parent().map(Path::to_path_buf);
                return Some(Resolved { path, source: SOURCE_HARNESS_STORE, harness_dir });
            }
        }
    }
    let mut bases: Vec<PathBuf> = Vec::new();
    if let Some(parent) = store::handoff_root().parent() {
        bases.push(parent.to_path_buf());
    }
    if let Ok(cwd) = std::env::current_dir() {
        bases.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            bases.push(parent.to_path_buf());
        }
    }
    for base in bases {
        let mut cursor = Some(base.as_path());
        for _ in 0..WALK_DEPTH {
            let Some(directory) = cursor else { break };
            if let Some(path) = skill_file_in(&directory.join(".qwen").join("skills"), skill_name) {
                return Some(Resolved {
                    path,
                    source: SOURCE_HARNESS_STORE,
                    harness_dir: Some(directory.join(".qwen")),
                });
            }
            cursor = directory.parent();
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if let Some(path) = skill_file_in(&Path::new(&home).join(".agents").join("skills"), skill_name) {
            return Some(Resolved { path, source: SOURCE_AGENTS_HOME, harness_dir: None });
        }
    }
    None
}

/// The curator record for one skill, read when the canonical harness store
/// answered: its state and use count are reported, never gating (R5, R8).
fn curator_state(harness_dir: Option<&Path>, skill_name: &str) -> String {
    let Some(directory) = harness_dir else {
        return "unrecorded".to_owned();
    };
    let Ok(text) = std::fs::read_to_string(directory.join("skill-curator.json")) else {
        return "unrecorded".to_owned();
    };
    let Ok(document) = crate::parse(&text) else {
        return "unreadable".to_owned();
    };
    if let Json::Obj(object) = crate::get(&document, "skills") {
        for (key, value) in object.ordered_pairs() {
            if crate::text(value, "skillName") == skill_name || key == skill_name {
                let state = crate::text(value, "state");
                let use_count = crate::number(value, "useCount");
                return format!("state={state} use_count={use_count}");
            }
        }
    }
    "unrecorded".to_owned()
}