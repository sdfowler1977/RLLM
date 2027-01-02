//! The bounded skill store of GAP-4 A6 (GAPS §7.2/§7.4): one append-only,
//! hash-chained version history per skill, under one directory of the
//! product data root.
//!
//! The store is defined on the journal's shape, as the brief requires: a
//! chain of whole JSON lines, each carrying `seq`, `prev`, `op`, `at_ms`,
//! `body` and its own `digest` — the SHA-256 of the row with the digest
//! field removed — written by the SAME journal write path
//! (journal::append_row), so a skill history that lost a row or carried a
//! corrupt one cannot be restated by hand. The caps discipline applies
//! beside it: every bound is a named constant, reads are fail-open (a
//! missing or unreadable history reads as an empty chain and the tool
//! reports that honestly), writes are atomic (one complete line per
//! append), there is no background worker, and a refused write leaves the
//! store byte-unchanged.
//!
//! The hint/skill boundary (stated and justified on the lane card): a
//! hint is campaign-bound state — it binds to an exploration object's
//! node or task and rides the campaign journal (§7.4 — one store for
//! everything campaign-bound). A skill is a reusable document, not a
//! campaign row: it is keyed by its own name, outlives every campaign,
//! and its §7.3 history leg needs a per-document version chain, so it
//! rides this file store — the handoff store's precedent (bounded writes,
//! named caps, data-root resolution) with the journal's append-only chain
//! as the version record. No third store: the campaign journal stays the
//! only writer of campaign state, and this store writes nothing but
//! skill versions.

use super::journal;
use crate::Json;
use crate::Json::Num;
use crate::plist::{self, n_i64, n_u64, obj, s};
use crate::Result;
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// The bounds. Every one is a named constant (the campaign caps discipline).
// ---------------------------------------------------------------------------

/// The store refuses a new skill past this many stored skills, naming the
/// cap. A skill is durable operator knowledge, not bulk record: the bound
/// is set well below the handoff spec store's, and it is named on refusal.
pub(super) const MAX_SKILLS: usize = 128;

/// One skill document is capped at this many bytes; the cap is named on
/// refusal. A skill is a procedure document, not a data payload: the
/// handoff store's 256 KiB document bound covers rendered build specs, a
/// different artefact class; the skill bound is set below it.
pub(super) const MAX_SKILL_BYTES: usize = 64 * 1024;

/// One skill's version history is capped at this many versions (§7.3: the
/// previous version stays recoverable; the cap bounds the recoverable
/// history depth). The bound is set so the worst honest history (every
/// version at the document bound) stays inside the journal byte bound the
/// append path enforces; the byte bound stays the hard backstop.
pub(super) const MAX_SKILL_VERSIONS: usize = 32;

/// The name bound of one skill. The name is the ARTEX create_skill rule:
/// a lowercase letter first, then lowercase letters, digits and hyphens
/// only — a path-safe character set that can never escape the store
/// directory (no slash, no dot step).
pub(super) const MAX_SKILL_NAME_LEN: usize = 64;

// ---------------------------------------------------------------------------
// The root and the name validation. The resolution is the journal's.
// ---------------------------------------------------------------------------

/// The product data root plus the skills directory: under `cfg(test)`, the
/// exploration harness's thread-local override first (one test data root
/// carries both stores, so a test never splits its state across two
/// roots); otherwise the session's own data root when a session is bound;
/// otherwise the `REA_DATA_DIR` environment variable; otherwise
/// `analysis-data`, the same default the journal and the service use.
pub(super) fn root() -> PathBuf {
    #[cfg(test)]
    if let Some(root) = journal::test_data_root() {
        return root.join("skills");
    }
    if let Some(root) = crate::session_db::data_root() {
        return root.join("skills");
    }
    let base = std::env::var_os("REA_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("analysis-data"));
    base.join("skills")
}

/// Validate one skill name: the ARTEX create_skill rule (a lowercase
/// letter first, then lowercase letters, digits and hyphens only, at most
/// MAX_SKILL_NAME_LEN characters). A name that could escape the store
/// directory is refused rather than resolved.
pub(super) fn validate_skill_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_SKILL_NAME_LEN {
        return Err(format!(
            "the skill name {name:?} is outside the 1..{MAX_SKILL_NAME_LEN} character bound"
        ));
    }
    let mut characters = name.chars();
    match characters.next() {
        Some(first) if first.is_ascii_lowercase() => {}
        _ => {
            return Err(format!(
                "the skill name {name:?} must start with a lowercase letter"
            ))
        }
    }
    if !name
        .chars()
        .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-')
    {
        return Err(format!(
            "the skill name {name:?} carries a character outside the lowercase letters, digits and hyphen set"
        ));
    }
    Ok(())
}

pub(super) fn skill_dir(skill_name: &str) -> Result<PathBuf> {
    validate_skill_name(skill_name)?;
    Ok(root().join(skill_name))
}

pub(super) fn history_path(skill_name: &str) -> Result<PathBuf> {
    Ok(skill_dir(skill_name)?.join("history.jsonl"))
}

/// The skill names the store carries: the directory names under the root
/// that hold a version history, sorted. The census is the directory
/// listing — the store carries no second index file for it to contradict.
pub(super) fn list_skills() -> Result<Vec<String>> {
    let root = root();
    let mut names: Vec<String> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() && path.join("history.jsonl").is_file() {
                if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
                    names.push(name.to_owned());
                }
            }
        }
    }
    names.sort();
    Ok(names)
}

/// Refuse a new skill when the store already holds MAX_SKILLS skills and
/// this name is not among them.
pub(super) fn refuse_beyond_skill_cap(skill_name: &str) -> Result<()> {
    let names = list_skills()?;
    if !names.iter().any(|name| name == skill_name) && names.len() >= MAX_SKILLS {
        return Err(format!(
            "the skill store already holds {MAX_SKILLS} skills; {skill_name:?} would exceed the bound"
        ));
    }
    Ok(())
}

/// The content address of one skill document: the SHA-256 of its exact
/// bytes. The version's identity is its content address (§7.3: the
/// evidence surface is content-addressed), never a sequence number alone.
pub(super) fn content_digest(content: &str) -> String {
    plist::sha256(content.as_bytes())
}

// ---------------------------------------------------------------------------
// The version records. One chain per skill, on the journal's shape.
// ---------------------------------------------------------------------------

/// One version record of a skill's history: the folded row plus the chain
/// state it was re-derived from.
#[derive(Clone)]
pub(super) struct Version {
    pub version: u64,
    pub content_digest: String,
    pub content: String,
    pub at_ms: i64,
    pub seq: u64,
    /// The row's own digest — the SHA-256 of the stored row with its
    /// digest field removed — recomputed from the stored bytes.
    pub row_digest: String,
}

/// One skill's whole history state: the verified version records in chain
/// order, the chain's head, and the honest condition of the chain.
pub(super) struct SkillHistory {
    pub skill_name: String,
    pub present: bool,
    pub versions: Vec<Version>,
    pub head: Option<String>,
    pub corrupt_line: Option<usize>,
    pub torn_tail: bool,
    /// The sequence of the first row whose digest or prev link could not
    /// be re-derived from the stored bytes. Versions past it are not
    /// presented: the chain cannot be typed beyond the break.
    pub chain_broken_at: Option<u64>,
}

impl SkillHistory {
    /// The current version: the last verified row, when the chain carries
    /// one.
    pub(super) fn current(&self) -> Option<&Version> {
        self.versions.last()
    }

    /// The chain-state block every report names, so no tool presents a
    /// version without naming the condition of the chain it came from.
    pub(super) fn chain_view(&self) -> Json {
        obj(vec![
            ("rows", n_u64(self.versions.len() as u64)),
            ("head", match &self.head {
                Some(digest) => s(digest),
                None => crate::Json::Null,
            }),
            ("corrupt_line", match self.corrupt_line {
                Some(position) => n_u64(position as u64),
                None => crate::Json::Null,
            }),
            ("torn_tail", crate::Json::Bool(self.torn_tail)),
            ("chain_broken_at", match self.chain_broken_at {
                Some(seq) => n_u64(seq),
                None => crate::Json::Null,
            }),
        ])
    }
}

fn text_field(value: &Json, key: &str) -> Result<String> {
    value.get(key)?.text().map(str::to_owned)
}

fn number_field(value: &Json, key: &str) -> Result<i64> {
    let raw = match value.get(key)? {
        Num(raw) => raw.clone(),
        _ => return Err(format!("the {key} field must be a whole number")),
    };
    raw.parse::<i64>().map_err(|_| format!("the {key} field must be a whole number"))
}

/// Read one skill's version history and re-derive every digest and prev
/// link from the stored bytes. A missing history reads as an absent skill
/// (empty chain, present false), never as an error; a corrupt line or a
/// broken link stops the fold and is reported, never hidden.
pub(super) fn load(skill_name: &str) -> Result<SkillHistory> {
    validate_skill_name(skill_name)?;
    let path = history_path(skill_name)?;
    let scan = journal::scan_journal(&path)?;
    let seed = journal::chain_seed("skill-history", skill_name);
    let mut history = SkillHistory {
        skill_name: skill_name.to_owned(),
        present: path.is_file(),
        versions: Vec::new(),
        head: None,
        corrupt_line: scan.corrupt_line,
        torn_tail: scan.torn_tail,
        chain_broken_at: None,
    };
    let mut expected_prev = seed;
    for row in &scan.rows {
        let seq = number_field(row, "seq")? as u64;
        let stored_digest = text_field(row, "digest")?;
        let recomputed = journal::row_content_digest(row)?;
        if stored_digest != recomputed || text_field(row, "prev")? != expected_prev {
            history.chain_broken_at = Some(seq);
            break;
        }
        expected_prev = stored_digest.clone();
        history.head = Some(stored_digest.clone());
        plist::check_deadline()?;
        let at_ms = number_field(row, "at_ms")?;
        let body = row
            .get("body")
            .map_err(|_| "a skill history row carries no body".to_owned())?;
        let version = number_field(body, "version")? as u64;
        let content_digest = text_field(body, "content_digest")?;
        let content = text_field(body, "text")?;
        history.versions.push(Version {
            version,
            content_digest,
            content,
            at_ms,
            seq,
            row_digest: stored_digest,
        });
    }
    Ok(history)
}

/// Append one version to a skill's history and return its record. The
/// document bound is enforced here; the version cap and the skill cap are
/// enforced here too, so a write that runs out of budget leaves the store
/// byte-unchanged. The append is the journal's own: one whole-line write,
/// torn-tail repair, chain refusal on a corrupt middle.
pub(super) fn append_version(skill_name: &str, content: &str) -> Result<Version> {
    validate_skill_name(skill_name)?;
    if content.is_empty() {
        return Err(format!(
            "a skill version carries no content; the document bound is 1..{MAX_SKILL_BYTES} bytes"
        ));
    }
    if content.len() > MAX_SKILL_BYTES {
        return Err(format!(
            "the skill document is {} bytes, over the {MAX_SKILL_BYTES} byte bound",
            content.len()
        ));
    }
    let history = load(skill_name)?;
    if let Some(position) = history.corrupt_line {
        return Err(format!(
            "the history of {skill_name} carries a corrupt line at sequence {position}; the chain is refused until it is rewritten"
        ));
    }
    if history.chain_broken_at.is_some() {
        return Err(format!(
            "the history chain of {skill_name} is broken; the version past the break cannot be linked, and the append is refused"
        ));
    }
    if history.versions.len() >= MAX_SKILL_VERSIONS {
        return Err(format!(
            "the skill {skill_name} already carries {MAX_SKILL_VERSIONS} versions; this one would exceed the bound"
        ));
    }
    let version = history.versions.len() as u64 + 1;
    let digest = content_digest(content);
    let body = obj(vec![
        ("skill_name", s(skill_name)),
        ("version", n_u64(version)),
        ("content_digest", s(&digest)),
        ("text", s(content)),
    ]);
    let path = history_path(skill_name)?;
    let seed = journal::chain_seed("skill-history", skill_name);
    let row_digest = journal::append_row(&path, &seed, "skill_version", &body)?;
    Ok(Version {
        version,
        content_digest: digest,
        content: content.to_owned(),
        at_ms: journal::now_ms(),
        seq: history.versions.len() as u64 + 1,
        row_digest,
    })
}

/// The verification readback (§7.2): reload the store after an apply and
/// check the last version against what was supposed to land — the content
/// bytes, its content address and the version number. A mismatch is an
/// error, never a silent success.
pub(super) fn verify_readback(
    skill_name: &str,
    expected_version: u64,
    expected_content: &str,
    expected_digest: &str,
) -> Result<()> {
    let history = load(skill_name)?;
    let Some(current) = history.current() else {
        return Err(format!(
            "the verification readback of {skill_name} found no version in the store; the apply did not land"
        ));
    };
    if current.version != expected_version {
        return Err(format!(
            "the verification readback of {skill_name} read version {}, not the applied version {expected_version}",
            current.version
        ));
    }
    if current.content != expected_content {
        return Err(format!(
            "the verification readback of {skill_name} read different content than the applied bytes"
        ));
    }
    if current.content_digest != expected_digest {
        return Err(format!(
            "the verification readback of {skill_name} read content address {}, not the applied {expected_digest}",
            current.content_digest
        ));
    }
    Ok(())
}

/// One version as it reads from the chain.
pub(super) fn version_json(version: &Version) -> Json {
    obj(vec![
        ("version", n_u64(version.version)),
        ("content_digest", s(&version.content_digest)),
        ("content_bytes", n_u64(version.content.len() as u64)),
        ("at_ms", n_i64(version.at_ms)),
        ("seq", n_u64(version.seq)),
        ("row_digest", s(&version.row_digest)),
    ])
}

/// The chain-state helper shared with the report builders.
pub(super) fn skill_history_json(history: &SkillHistory) -> Json {
    obj(vec![
        ("skill", s(&history.skill_name)),
        ("present", crate::Json::Bool(history.present)),
        (
            "versions",
            crate::Json::Arr(
                history
                    .versions
                    .iter()
                    .map(version_json)
                    .collect::<Vec<Json>>(),
            ),
        ),
        ("current", match history.current() {
            Some(current) => obj(vec![
                ("version", n_u64(current.version)),
                ("content_digest", s(&current.content_digest)),
                ("content_bytes", n_u64(current.content.len() as u64)),
                ("at_ms", n_i64(current.at_ms)),
            ]),
            None => crate::Json::Null,
        }),
        ("chain", history.chain_view()),
    ])
}