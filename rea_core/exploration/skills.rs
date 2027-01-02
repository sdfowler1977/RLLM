//! The GAP-4 A6 skill family (GAPS §7.2/§7.3): `skill_create` and
//! `skill_update` over the bounded skill store of skill_store.rs, in the
//! propose-then-apply form §7.2 binds.
//!
//! §7.2: REA's MCP surface is fixed at build time (the HOT_TOOLS/TOOLS
//! consts) and its guidance bundle is a shipped, read-only artefact set —
//! a skill write NEVER mutates the live surface mid-session without the
//! safe form. The safe form implemented here is the bounded-mutation
//! pattern GAPS.md:371 names: a proposal token, an explicit apply, a
//! verification readback, and a content-addressed record of what changed.
//!
//! The proposal registry is process-local bounded memory — a proposal is
//! an intent, not a state: the durable record is the applied version
//! chain in the store. That keeps the family at two stores (§7.4): the
//! campaign journal (hints) and this file store (skills) — the registry
//! is not a third store because it persists nothing and is never read
//! back as product state. The token is the SHA-256 of the canonical
//! proposal record (tool, skill name, content address, timestamp, issue
//! sequence), so a token is a content address of the very proposal it
//! carries, and an unknown or already-consumed token is refused, never
//! silently re-issued. A refused or unapplied proposal leaves the store
//! byte-unchanged: nothing reaches the store before an explicit apply,
//! and an apply that fails its verification readback reports the failure
//! instead of a success-shaped zero.
//!
//! §7.3: the store is an append-only hash-chained version history, so
//! `skill_update` never destroys: the rewrite appends a version and the
//! previous version stays recoverable — its content address and its
//! stored bytes remain in the chain. The apply report names the previous
//! version and its content address beside the new one, so recoverability
//! is measured, not asserted in a doc.
//!
//! The ARTEX anchors this family ports (re-pinned against the live
//! clone, v0.7.2 1418228f): `create_skill` (server/platform_tools.go:84,
//! the registration text at :85 — "Create a new skill (writes SKILL.md,
//! agentskills.io spec). name is lowercase letters/digits/hyphens.") and
//! `update_skill_file` (server/platform_tools.go:130, the registration
//! text at :131 — "Write/overwrite one file inside a skill (SKILL.md by
//! default). Used to modify skill content or add scripts/references.").
//! ARTEX writes the file in place; REA's §7.3 form appends the version.
//! ARTEX's create_skill requires a description and writes a "1. 2. 3."
//! skeleton when instructions are absent; REA keeps the required
//! description and, for absent instructions, stores the frontmatter-only
//! document rather than fabricating steps.

use super::journal;
use super::object::required_str;
use super::skill_store;
use crate::Json;
use crate::plist::{self, n_u64, obj, s};
use crate::Result;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// The proposal registry: bounded process-local memory, insertion ordered.
// ---------------------------------------------------------------------------

/// The registry holds at most this many live proposals; past the bound the
/// oldest is evicted (a proposal is an intent, not durable state — an
/// evicted proposal simply has to be proposed again). The bound is named
/// here in the caps discipline's style.
const MAX_SKILL_PROPOSALS: usize = 64;

/// The bounded vocabulary of the write mode argument.
const PROPOSAL_MODES: [&str; 2] = ["propose", "apply"];

/// One live proposal: the write it carries, in the store's own terms.
#[derive(Clone)]
struct Proposal {
    tool: &'static str,
    skill_name: String,
    content: String,
    content_digest: String,
    created_ms: i64,
}

/// The live proposals, in issue order. A Vec, not a map: the eviction
/// order is the issue order, the registry holds at most MAX_SKILL_PROPOSALS
/// entries, and a linear scan of sixty-four tokens is the honest bound.
static PROPOSALS: Mutex<Vec<(String, Proposal)>> = Mutex::new(Vec::new());

/// The issue sequence folded into every token, so two identical proposals
/// issued in the same millisecond still carry distinct content addresses.
static PROPOSAL_SEQ: AtomicU64 = AtomicU64::new(0);

fn registry() -> std::sync::MutexGuard<'static, Vec<(String, Proposal)>> {
    PROPOSALS.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// Issue one proposal and return its token — the SHA-256 of the canonical
/// proposal record, so the token is a content address of what it carries.
fn issue_proposal(tool: &'static str, skill_name: &str, content: &str) -> String {
    let seq = PROPOSAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let created_ms = journal::now_ms();
    let content_digest = skill_store::content_digest(content);
    let token = plist::sha256(
        format!("skill-proposal|{tool}|{skill_name}|{content_digest}|{created_ms}|{seq}")
            .as_bytes(),
    );
    let proposal = Proposal {
        tool,
        skill_name: skill_name.to_owned(),
        content: content.to_owned(),
        content_digest,
        created_ms,
    };
    let mut proposals = registry();
    while proposals.len() >= MAX_SKILL_PROPOSALS {
        proposals.remove(0);
    }
    proposals.push((token.clone(), proposal));
    token
}

/// Find the live proposal a token names and verify it carries this
/// tool's write for this skill. The proposal is NOT consumed here: a
/// refused apply leaves it live, so the caller can retry once the store
/// condition is fixed.
fn find_proposal(token: &str, tool: &'static str, skill_name: &str) -> Result<Proposal> {
    let proposals = registry();
    let Some((_, proposal)) = proposals.iter().find(|(candidate, _)| candidate == token) else {
        return Err(format!(
            "the proposal token {token:?} is unknown or already consumed; the store is unchanged"
        ));
    };
    if proposal.tool != tool {
        return Err(format!(
            "the proposal token {token:?} carries a {:?} proposal; this call is {tool}",
            proposal.tool
        ));
    }
    if proposal.skill_name != skill_name {
        return Err(format!(
            "the proposal token {token:?} carries the proposal for skill {:?}; this call names {:?}",
            proposal.skill_name, skill_name
        ));
    }
    Ok(proposal.clone())
}

/// Consume the token after its apply succeeded: the proposal is spent,
/// and a second apply of the same token is refused as unknown.
fn consume_proposal(token: &str) {
    let mut proposals = registry();
    if let Some(position) = proposals.iter().position(|(candidate, _)| candidate == token) {
        proposals.remove(position);
    }
}

/// The write mode argument: absent reads as propose (the safe default —
/// a call that names no mode never writes), present is a bounded
/// vocabulary term.
fn write_mode(args: &Json) -> Result<&'static str> {
    let Some(value) = plist::opt_str(args, "mode")? else {
        return Ok("propose");
    };
    journal::vocabulary("skill write mode", &PROPOSAL_MODES, value)?;
    if value == "apply" {
        Ok("apply")
    } else {
        Ok("propose")
    }
}

/// Refuse the write when the skill's history carries a condition the
/// append path would refuse anyway — naming it at propose time, so no
/// proposal is ever issued for a store the apply could not land in.
fn refuse_broken_history(skill_name: &str, history: &skill_store::SkillHistory) -> Result<()> {
    if let Some(position) = history.corrupt_line {
        return Err(format!(
            "the history of {skill_name} carries a corrupt line at sequence {position}; the store is refused until it is rewritten"
        ));
    }
    if history.chain_broken_at.is_some() {
        return Err(format!(
            "the history chain of {skill_name} is broken; the store is refused until it is rewritten"
        ));
    }
    Ok(())
}

/// The skill document of a new skill, in the ARTEX SKILL.md form: a
/// frontmatter block carrying the name and the required description,
/// then the instructions when the call carries them. With no
/// instructions the document is the frontmatter block alone — ARTEX
/// fabricates a "1. 2. 3." skeleton there; REA stores what was given
/// rather than a placeholder (the lane card records the deviation).
fn render_skill_document(skill_name: &str, description: &str, instructions: &str) -> String {
    let mut document = String::new();
    document.push_str("---\n");
    document.push_str(&format!("name: {skill_name}\n"));
    document.push_str(&format!("description: {description}\n"));
    document.push_str("---\n");
    if !instructions.is_empty() {
        document.push('\n');
        document.push_str(instructions);
    }
    document
}

// ---------------------------------------------------------------------------
// The tools. One per obligation; the names are the TOOLS const of the lane.
// ---------------------------------------------------------------------------

/// skill_create (GAPS §7.2 GAP-4 A6; ARTEX create_skill): open a new skill
/// in REA's own skill store, through the propose-then-apply form. The
/// propose call validates the skill name (the ARTEX rule: a lowercase
/// letter first, then lowercase letters, digits and hyphens only), the
/// required description, and the document bounds, then returns a proposal
/// token without touching the store. The apply call — the same tool with
/// mode "apply" and the token — writes the first version, verifies the
/// readback against the applied content, and returns the content-addressed
/// version record beside the store's history. A skill the store already
/// carries is refused: skill_create opens, skill_update rewrites.
pub(super) fn skill_create(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let skill_name = required_str(args, "skill_name")?;
    skill_store::validate_skill_name(&skill_name)?;
    let mode = write_mode(args)?;
    let description = required_str(args, "description")?;
    if description.trim().is_empty() {
        return Err(format!(
            "the skill description is required; a description of only whitespace is not a description"
        ));
    }
    if description.contains('\n') || description.contains('\r') {
        return Err(
            "the skill description must be a single line; the skill document renders it into a frontmatter field".to_owned()
        );
    }
    let instructions = match plist::opt_str(args, "instructions")? {
        Some(value) => value.to_owned(),
        None => String::new(),
    };
    let document = render_skill_document(&skill_name, &description, &instructions);
    if document.len() > skill_store::MAX_SKILL_BYTES {
        return Err(format!(
            "the skill document is {} bytes, over the {} byte bound",
            document.len(),
            skill_store::MAX_SKILL_BYTES
        ));
    }
    let history = skill_store::load(&skill_name)?;
    refuse_broken_history(&skill_name, &history)?;
    if let Some(current) = history.current() {
        return Err(format!(
            "the skill {skill_name:?} already exists in the store at version {}; skill_create opens a new skill, skill_update rewrites an existing one",
            current.version
        ));
    }
    skill_store::refuse_beyond_skill_cap(&skill_name)?;
    if mode == "propose" {
        let token = issue_proposal("skill_create", &skill_name, &document);
        return Ok(obj(vec![
            ("mode", s("propose")),
            ("skill", s(&skill_name)),
            ("content_digest", s(&skill_store::content_digest(&document))),
            ("content_bytes", n_u64(document.len() as u64)),
            ("proposal_token", s(&token)),
            ("store", skill_store::skill_history_json(&history)),
        ]));
    }
    // Apply: the token must name this tool's live proposal for this skill.
    let token = required_str(args, "proposal_token")?;
    let proposal = find_proposal(&token, "skill_create", &skill_name)?;
    // The world may have moved since the proposal: re-check the store at
    // apply time, so a skill created while the proposal waited is refused
    // instead of overwritten.
    let history = skill_store::load(&skill_name)?;
    if let Some(current) = history.current() {
        return Err(format!(
            "the skill {skill_name:?} was created while its proposal waited; the store now carries version {}; the apply is refused",
            current.version
        ));
    }
    skill_store::refuse_beyond_skill_cap(&skill_name)?;
    let version = skill_store::append_version(&skill_name, &proposal.content)?;
    // The verification readback (§7.2): the store is reloaded and the
    // landed version checked against the applied content, its content
    // address and its version number. A mismatch is an error, never a
    // silent success.
    skill_store::verify_readback(
        &skill_name,
        version.version,
        &proposal.content,
        &proposal.content_digest,
    )?;
    consume_proposal(&token);
    let after = skill_store::load(&skill_name)?;
    Ok(obj(vec![
        ("mode", s("apply")),
        ("skill", s(&skill_name)),
        ("version", n_u64(version.version)),
        ("content_digest", s(&version.content_digest)),
        ("content_bytes", n_u64(version.content.len() as u64)),
        ("row_digest", s(&version.row_digest)),
        ("proposal_token", s(&token)),
        ("store", skill_store::skill_history_json(&after)),
    ]))
}

/// skill_update (GAPS §7.2/§7.3 GAP-4 A6; ARTEX update_skill_file):
/// rewrite an existing skill document through the same propose-then-apply
/// form. The propose call validates the skill, the required content and
/// the bounds, refuses an update that carries the current content (an
/// update that changes nothing is refused rather than recorded as a
/// version), and returns a proposal token without touching the store. The
/// apply call writes the new version, verifies the readback, and returns
/// the content-addressed version record beside the previous version and
/// its content address — §7.3's recoverability leg, measured: the
/// previous version's stored bytes stay in the hash chain and remain
/// recoverable from the store after the rewrite.
pub(super) fn skill_update(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let skill_name = required_str(args, "skill_name")?;
    skill_store::validate_skill_name(&skill_name)?;
    let mode = write_mode(args)?;
    let content = required_str(args, "content")?;
    if content.trim().is_empty() {
        return Err(format!(
            "a skill update carries no content; the document bound is 1..{} bytes",
            skill_store::MAX_SKILL_BYTES
        ));
    }
    if content.len() > skill_store::MAX_SKILL_BYTES {
        return Err(format!(
            "the skill document is {} bytes, over the {} byte bound",
            content.len(),
            skill_store::MAX_SKILL_BYTES
        ));
    }
    let history = skill_store::load(&skill_name)?;
    refuse_broken_history(&skill_name, &history)?;
    let Some(current) = history.current() else {
        return Err(format!(
            "the skill {skill_name:?} does not exist in the store; skill_create opens one, skill_update rewrites an existing skill"
        ));
    };
    if content == current.content {
        return Err(format!(
            "the update carries the current content of {skill_name} (version {}, content address {}); an update that changes nothing is refused rather than recorded as a version",
            current.version, current.content_digest
        ));
    }
    if history.versions.len() >= skill_store::MAX_SKILL_VERSIONS {
        return Err(format!(
            "the skill {skill_name} already carries {} versions; the update would exceed the recoverable-history bound of {}",
            skill_store::MAX_SKILL_VERSIONS, skill_store::MAX_SKILL_VERSIONS
        ));
    }
    if mode == "propose" {
        let token = issue_proposal("skill_update", &skill_name, &content);
        return Ok(obj(vec![
            ("mode", s("propose")),
            ("skill", s(&skill_name)),
            ("previous_version", n_u64(current.version)),
            ("previous_content_digest", s(&current.content_digest)),
            ("content_digest", s(&skill_store::content_digest(&content))),
            ("content_bytes", n_u64(content.len() as u64)),
            ("proposal_token", s(&token)),
            ("store", skill_store::skill_history_json(&history)),
        ]));
    }
    // Apply: the token must name this tool's live proposal for this skill.
    let token = required_str(args, "proposal_token")?;
    let proposal = find_proposal(&token, "skill_update", &skill_name)?;
    // The world may have moved since the proposal: re-check the store at
    // apply time, so a rewrite that landed in the meantime is measured
    // against the proposal instead of silently stacking.
    let history = skill_store::load(&skill_name)?;
    let Some(current) = history.current() else {
        return Err(format!(
            "the skill {skill_name:?} is gone from the store; the update proposal cannot land"
        ));
    };
    if proposal.content == current.content {
        return Err(format!(
            "the store already carries the proposed content as version {}; the update is refused",
            current.version
        ));
    }
    if history.versions.len() >= skill_store::MAX_SKILL_VERSIONS {
        return Err(format!(
            "the skill {skill_name} reached the recoverable-history bound of {} versions while its proposal waited; the apply is refused",
            skill_store::MAX_SKILL_VERSIONS
        ));
    }
    let previous_version = current.version;
    let previous_content_digest = current.content_digest.clone();
    let version = skill_store::append_version(&skill_name, &proposal.content)?;
    // The verification readback (§7.2), as in skill_create.
    skill_store::verify_readback(
        &skill_name,
        version.version,
        &proposal.content,
        &proposal.content_digest,
    )?;
    consume_proposal(&token);
    let after = skill_store::load(&skill_name)?;
    Ok(obj(vec![
        ("mode", s("apply")),
        ("skill", s(&skill_name)),
        ("version", n_u64(version.version)),
        ("previous_version", n_u64(previous_version)),
        ("previous_content_digest", s(&previous_content_digest)),
        ("content_digest", s(&version.content_digest)),
        ("content_bytes", n_u64(version.content.len() as u64)),
        ("row_digest", s(&version.row_digest)),
        ("proposal_token", s(&token)),
        ("store", skill_store::skill_history_json(&after)),
    ]))
}