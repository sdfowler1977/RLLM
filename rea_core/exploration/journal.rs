//! The exploration journal store: one append-only SHA-256 hash-chained
//! journal per campaign object, and one lease journal, all under one
//! directory of the product data root.
//!
//! The shape is the sweep store's: a chain of whole JSON lines, each
//! carrying `seq`, `prev`, `op`, `at_ms`, `body` and its own `digest` —
//! the SHA-256 of the row with the digest field removed — so a chain that
//! lost a row or carried a corrupt one cannot be restated by hand. The
//! campaign caps discipline applies beside it: every bound is a named
//! constant, reads are fail-open (a missing, unreadable or over-cap
//! journal reads as an empty chain and the tool reports that honestly),
//! writes are atomic (one complete line per append; whole-file rewrites go
//! through a sibling temporary file and a rename), there is no background
//! worker, and a call that runs out of budget leaves the object where the
//! budget ended.
//!
//! The store is keyed by one product object: the campaign/exploration
//! object of GAP-A1. It is not the source program graph — the explore_*
//! tools read this journal; the program-graph tools read symbols.

use crate::evidence_bundle::canonical_digest;
use crate::Json;
use crate::Json::{Num, Obj, Str};
use crate::plist::{self, obj, s};
use crate::Result;
#[cfg(test)]
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Serialize journal append/rewrite so concurrent writers cannot interleave
/// a read-scan-append on the same file and corrupt the hash chain.
fn journal_write_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

#[cfg(test)]
thread_local! {
    /// Per-test-thread data-root override. Consulted before the bound session
    /// root and `REA_DATA_DIR`, so parallel exploration harnesses do not share
    /// journals through the process-wide environment variable.
    static TEST_DATA_ROOT: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// Bind this test thread's exploration data root. `None` clears the override.
#[cfg(test)]
pub(super) fn set_test_data_root(root: Option<PathBuf>) {
    TEST_DATA_ROOT.with(|slot| {
        *slot.borrow_mut() = root;
    });
}

#[cfg(test)]
pub(super) fn test_data_root() -> Option<PathBuf> {
    TEST_DATA_ROOT.with(|slot| slot.borrow().clone())
}

// ---------------------------------------------------------------------------
// The bounds. Every one is a named constant (the campaign.rs discipline).
// ---------------------------------------------------------------------------

/// The number of campaign objects the store keeps. The campaign sibling
/// (core/access_engine/campaign.rs) caps at 32; this store caps the same.
pub(super) const MAX_OBJECTS: usize = 32;

/// The node rows one object's journal may carry.
pub(super) const MAX_NODES: usize = 4096;

/// The edge rows one object's journal may carry.
pub(super) const MAX_EDGES: usize = 8192;

/// The byte bound of one journal line.
pub(super) const MAX_LINE_BYTES: usize = 256 * 1024;

/// The byte bound of one journal file. The node cap (4096 rows at the
/// worst honest row size) must fit under it: the caps bound the same
/// store, so the byte bound is set above the row bound, not below.
pub(super) const MAX_JOURNAL_BYTES: usize = 4 * 1024 * 1024;

/// The default and the bound of one paged read.
pub(super) const DEFAULT_PAGE_ROWS: i64 = 32;
pub(super) const MAX_PAGE_ROWS: i64 = 256;

/// The default frontier and continuation page, and its bound.
pub(super) const DEFAULT_FRONTIER_ROWS: i64 = 64;

/// The default lease term, its bound, the default lease_wait budget and
/// the bound of one lease_wait call.
pub(super) const DEFAULT_LEASE_TTL_MS: i64 = 120_000;
pub(super) const MAX_LEASE_TTL_MS: i64 = 3_600_000;
pub(super) const DEFAULT_WAIT_MS: i64 = 30_000;
pub(super) const MAX_WAIT_MS: i64 = 600_000;

/// The wake cadence of a blocked lease waiter (the build_computer
/// precedent: a waiter polls, it never parks unbounded).
pub(super) const CANCEL_POLL_MS: u64 = 25;

/// The character bound of an object id and of a lease target.
pub(super) const MAX_KEY_LEN: usize = 128;

/// The text bound of a goal, an intent, a holder, a scope, a node id and
/// an edge endpoint.
pub(super) const MAX_TEXT_LEN: usize = 4096;

/// The evidence links one node may carry and the constraints one campaign
/// header may carry.
pub(super) const MAX_EVIDENCE_LINKS: usize = 64;
pub(super) const MAX_CONSTRAINTS: usize = 64;

/// The byte bound of one node note — the field that carries a blocking
/// condition and an ingested finding payload (ADJUDICATION Ruling 2).
pub(super) const MAX_NOTE_BYTES: usize = 4096;

/// The GAP-4 A2/A5 caps (GAPS §7.3/§7.4): the scope, asset, goals,
/// intent and planning-wait rows bind to the object through the SAME
/// journal, so their growth is capped here too — named constants, the
/// campaign caps discipline.
pub(super) const MAX_SCOPES: usize = 64;
pub(super) const MAX_SCOPE_ENTRIES: usize = 64;
pub(super) const MAX_ASSETS: usize = 1024;
pub(super) const MAX_ASSET_ATTRIBUTES: usize = 32;
pub(super) const MAX_GOALS: usize = 32;
pub(super) const MAX_GOAL_CRITERIA: usize = 8;
pub(super) const MAX_WAIT_PREREQUISITES: usize = 32;

/// The GAP-4 A6 caps (GAPS §7.2): the hint rows bind to the object through
/// the SAME journal — hints accumulate, every row is distinct (no upsert
/// key; the digest of the appended row is the hint's identity) — so their
/// growth is capped here too: named constants, the campaign caps discipline.
/// The bounds are set so the two hint families' worst honest size (256 rows
/// at the text bound) stays inside the journal byte bound beside the other
/// families, and the byte bound stays the hard backstop.
pub(super) const MAX_HINTS: usize = 256;
pub(super) const MAX_TASK_HINTS: usize = 256;

/// The byte bounds of one ingest_bbot_report file and of one line of it.
pub(super) const MAX_INGEST_BYTES: usize = 1024 * 1024;
pub(super) const MAX_INGEST_LINE_BYTES: usize = 64 * 1024;

/// The GAP-4 A3 caps (GAPS §7.1/§7.2/§7.4): the egress, shell-session,
/// MCP-registration, tool-spec and scope-bind rows bind to the object
/// through the SAME journal, so their growth is capped here too — named
/// constants, the campaign caps discipline. No existing cap is raised.
pub(super) const MAX_EGRESS_ALLOWLIST: usize = 64;
pub(super) const MAX_PROXY_CHAIN: usize = 8;
pub(super) const MAX_EGRESS_DECISIONS: usize = 256;
pub(super) const MAX_SHELL_SESSIONS: usize = 16;
pub(super) const MAX_SHELL_ARGUMENTS: usize = 32;

/// The default and the bound of one shell session's byte budget: the
/// byte budget stops the reader stream at the budget (§7.1).
pub(super) const DEFAULT_SHELL_BYTE_BUDGET: i64 = 1024 * 1024;
pub(super) const MAX_SHELL_BYTE_BUDGET: i64 = 16 * 1024 * 1024;

/// The default and the bound of one shell session's wall-clock budget:
/// the deadline of the session (§7.1). A session with a deadline, not an
/// unbounded exec.
pub(super) const DEFAULT_SHELL_WALL_CLOCK_MS: i64 = 600_000;
pub(super) const MAX_SHELL_WALL_CLOCK_MS: i64 = 3_600_000;

/// The default and the bound of one shell session's transcript: the
/// record cap of the session (§7.1). The bound stays below the journal
/// line bound so a closed session row always fits one line.
pub(super) const DEFAULT_SHELL_TRANSCRIPT_BYTES: i64 = 64 * 1024;
pub(super) const MAX_SHELL_TRANSCRIPT_BYTES: i64 = 192 * 1024;

/// The bounded settle of one shell interaction and the bounded wait of
/// the reader threads at close (the build_computer precedent: a bounded
/// poll, never an unbounded park).
pub(super) const SHELL_SETTLE_MS: u64 = 150;
pub(super) const SHELL_READER_JOIN_MS: u64 = 1_000;

pub(super) const MAX_MCP_SERVERS: usize = 32;
pub(super) const MAX_MCP_ENVIRONMENT: usize = 32;
pub(super) const MAX_TOOL_SPECS: usize = 64;
pub(super) const MAX_SCOPE_BINDS: usize = 32;
pub(super) const MAX_SCOPE_BIND_TARGETS: usize = 64;

// ---------------------------------------------------------------------------
// The root and the key validation. The resolution is the sweep store's.
// ---------------------------------------------------------------------------

/// The product data root plus the exploration directory: under `cfg(test)`, a
/// thread-local harness override first; otherwise the session's own data root
/// when a session is bound — the same root the service was started with,
/// including a `--data-dir` override — otherwise the `REA_DATA_DIR`
/// environment variable, otherwise `analysis-data`, the same default the
/// service itself uses.
pub(super) fn root() -> PathBuf {
    #[cfg(test)]
    if let Some(root) = test_data_root() {
        return root.join("exploration");
    }
    if let Some(root) = crate::session_db::data_root() {
        return root.join("exploration");
    }
    let base = std::env::var_os("REA_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("analysis-data"));
    base.join("exploration")
}

/// The session data root itself — the same resolution as `root()` minus
/// the exploration directory. This is the confinement root for ingested
/// report files: an ingest report path is relative to it, and a path that
/// resolves outside it is refused (ingest_scan_report).
pub(super) fn data_root() -> PathBuf {
    #[cfg(test)]
    if let Some(root) = test_data_root() {
        return root;
    }
    if let Some(root) = crate::session_db::data_root() {
        return root;
    }
    std::env::var_os("REA_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("analysis-data"))
}

/// Validate one object id or lease target: the sweep job-id character set
/// and bounds. A key that could escape the root — a slash, a parent step,
/// a NUL — is refused rather than resolved.
pub(super) fn validate_key(kind: &str, key: &str) -> Result<()> {
    if key.is_empty() || key.len() > MAX_KEY_LEN {
        return Err(format!(
            "the {kind} {key:?} is outside the 1..{MAX_KEY_LEN} character bound"
        ));
    }
    if !key
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'))
    {
        return Err(format!(
            "the {kind} {key:?} carries a character outside the letters, digits, dot, underscore and hyphen set"
        ));
    }
    if key.starts_with('.') {
        return Err(format!("the {kind} {key:?} starts with a dot"));
    }
    Ok(())
}

/// Validate one asset host: the key character set plus the colon, so an
/// IPv6 literal can key an asset. Like every key here, the host is
/// bounded and never used as a path.
pub(super) fn validate_host(kind: &str, host: &str) -> Result<()> {
    if host.is_empty() || host.len() > MAX_KEY_LEN {
        return Err(format!(
            "the {kind} {host:?} is outside the 1..{MAX_KEY_LEN} character bound"
        ));
    }
    if !host.chars().all(|character| {
        character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.' | ':')
    }) {
        return Err(format!(
            "the {kind} {host:?} carries a character outside the letters, digits, dot, underscore, hyphen and colon set"
        ));
    }
    if host.starts_with('.') {
        return Err(format!("the {kind} {host:?} starts with a dot"));
    }
    Ok(())
}

/// Validate one free-text field (a goal, an intent, a holder, a scope, a
/// node id, an edge endpoint): bounded, and never used as a path.
pub(super) fn validate_text(kind: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_TEXT_LEN {
        return Err(format!(
            "the {kind} is outside the 1..{MAX_TEXT_LEN} character bound"
        ));
    }
    Ok(())
}

pub(super) fn object_dir(object_id: &str) -> Result<PathBuf> {
    validate_key("exploration object id", object_id)?;
    Ok(root().join(object_id))
}

pub(super) fn journal_path(object_id: &str) -> Result<PathBuf> {
    Ok(object_dir(object_id)?.join("journal.jsonl"))
}

pub(super) fn lease_journal_path() -> PathBuf {
    root().join("lease-journal.jsonl")
}

/// The durable cancellation flag of one lease target. The flag is the
/// cancellation channel of lease_wait: a writer drops the file, the
/// blocked waiter observes it at its next wake and consumes it, so one
/// cancel serves one wait.
pub(super) fn cancel_flag_path(target: &str) -> Result<PathBuf> {
    validate_key("lease target", target)?;
    Ok(root().join("cancel").join(format!("{target}.flag")))
}

// ---------------------------------------------------------------------------
// The lease wait queue (the build_computer precedent: a blocked waiter
// parks on a condvar with a bounded timeout, and the store's only lease
// writer wakes it after every lease append, so a same-process release
// frees a blocked waiter at once instead of at its next poll).
// ---------------------------------------------------------------------------

pub(super) struct LeaseWaitQueue {
    pub(super) gate: Mutex<()>,
    pub(super) wake: Condvar,
}

static LEASE_WAIT_QUEUE: OnceLock<LeaseWaitQueue> = OnceLock::new();

/// The one lease wait queue. A waiter locks the gate and parks on the
/// condvar with a CANCEL_POLL_MS timeout; the queue outlives every wait.
pub(super) fn lease_wait_queue() -> &'static LeaseWaitQueue {
    LEASE_WAIT_QUEUE.get_or_init(|| LeaseWaitQueue {
        gate: Mutex::new(()),
        wake: Condvar::new(),
    })
}

/// Wake every blocked lease waiter after a lease append. The writer is
/// the only noticer: a release appended in this process frees the waiters
/// at once; a release in another process arrives at the next poll.
pub(super) fn notify_lease_waiters() {
    if let Some(queue) = LEASE_WAIT_QUEUE.get() {
        queue.wake.notify_all();
    }
}

pub(super) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_millis() as i64)
        .unwrap_or(0)
}

/// The chain seed of one journal: the SHA-256 over a domain tag and the
/// key, so no two journals share a genesis link and a chain that lost its
/// first row cannot be re-linked from the record alone.
pub(super) fn chain_seed(domain: &str, key: &str) -> String {
    plist::sha256(format!("{domain}|{key}").as_bytes())
}

// ---------------------------------------------------------------------------
// The chain scan. The sweep shape: a scan never rewrites anything; the
// caller decides what a torn tail or a corrupt line means.
// ---------------------------------------------------------------------------

pub(super) struct Scan {
    /// The rows that parsed into a well-shaped line, in file order.
    pub rows: Vec<Json>,
    /// The digest of the last valid row, when there is one.
    pub head: Option<String>,
    /// Whether the file ends in a partial line — a process that died
    /// mid-append. The valid rows are still the chain; the tail is ignored
    /// and can be rewritten away.
    pub torn_tail: bool,
    /// The one-based index of an unparseable line that is not the tail: a
    /// chain broken in the middle, which writes refuse.
    pub corrupt_line: Option<usize>,
}

/// One row's shape: the six chain fields, each of the type the chain
/// requires. A line that parses but carries the wrong shape is corrupt,
/// not a row.
fn row_shape_ok(row: &Json) -> bool {
    let Obj(fields) = row else {
        return false;
    };
    let Some(seq) = fields.get("seq") else { return false };
    let Some(prev) = fields.get("prev") else { return false };
    let Some(op) = fields.get("op") else { return false };
    let Some(at_ms) = fields.get("at_ms") else { return false };
    let Some(body) = fields.get("body") else { return false };
    let Some(digest) = fields.get("digest") else { return false };
    matches!(
        (seq, prev, op, at_ms, body, digest),
        (Num(_), Str(_), Str(_), Num(_), Obj(_), Str(_))
    )
}

/// Scan one journal. Blank lines carry no row and are skipped; the
/// sequence counts non-empty lines only. A line over the byte bound is an
/// error; a line that will not parse is a torn tail at the end and a
/// corrupt line everywhere else.
pub(super) fn scan_journal(path: &Path) -> Result<Scan> {
    let mut scan = Scan {
        rows: Vec::new(),
        head: None,
        torn_tail: false,
        corrupt_line: None,
    };
    if !path.is_file() {
        return Ok(scan);
    }
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("{} could not be read: {error}", path.display()))?;
    let content: Vec<&str> = text
        .split('\n')
        .map(|raw| raw.trim_end_matches('\r'))
        .filter(|line| !line.is_empty())
        .collect();
    let last = content.len();
    let mut position = 0usize;
    for line in content {
        position += 1;
        if line.len() > MAX_LINE_BYTES {
            return Err(format!(
                "the journal line at sequence {position} exceeds the {MAX_LINE_BYTES} byte line bound"
            ));
        }
        let parsed = crate::parse_within(line, MAX_LINE_BYTES).ok().filter(|value| row_shape_ok(value));
        match parsed {
            Some(value) => {
                scan.head = field_text(&value, "digest").ok();
                scan.rows.push(value);
            }
            None => {
                if position == last {
                    scan.torn_tail = true;
                } else {
                    scan.corrupt_line = Some(position);
                }
            }
        }
    }
    Ok(scan)
}

pub(super) fn field_text(value: &Json, key: &str) -> Result<String> {
    value.get(key)?.text().map(str::to_owned)
}

/// The canonical digest of one row: the digest of the row with its own
/// `digest` field removed. A verifier recomputes exactly this from the
/// stored bytes, so the digest cannot be restated by hand.
pub(super) fn row_content_digest(row: &Json) -> Result<String> {
    let Obj(fields) = row else {
        return Err("a journal row is not an object".into());
    };
    let mut stripped: Vec<(&str, Json)> = Vec::new();
    for (key, value) in fields.ordered_pairs() {
        if key != "digest" {
            stripped.push((key, value.clone()));
        }
    }
    Ok(canonical_digest(&obj(stripped)))
}

fn set_field(row: &mut Json, key: &str, value: Json) {
    if let Obj(fields) = row {
        fields.insert(key.to_owned(), value);
    }
}

/// Append one row to a journal and return its digest. The append is one
/// whole-line write, so a reader sees the complete line or nothing. The
/// write is refused when the chain is corrupt in the middle, when the file
/// would exceed the byte bound, or when the line itself is over the line
/// bound. A torn tail is rewritten away first: the repair and the append
/// leave the journal a clean chain.
pub(super) fn append_row(path: &Path, seed: &str, op: &str, body: &Json) -> Result<String> {
    let _write = journal_write_lock();
    append_row_locked(path, seed, op, body)
}

fn append_row_locked(path: &Path, seed: &str, op: &str, body: &Json) -> Result<String> {
    let mut scan = scan_journal(path)?;
    if let Some(position) = scan.corrupt_line {
        return Err(format!(
            "{} carries a corrupt line at sequence {position}; the chain is refused until it is rewritten",
            path.display()
        ));
    }
    if scan.torn_tail {
        rewrite_journal_locked(path, &scan.rows)?;
        scan = scan_journal(path)?;
        if let Some(position) = scan.corrupt_line {
            return Err(format!(
                "{} carries a corrupt line at sequence {position} after the torn-tail repair",
                path.display()
            ));
        }
    }
    let head = scan.head.unwrap_or_else(|| seed.to_string());
    let seq = scan.rows.len() as u64 + 1;
    let row = obj(vec![
        ("seq", Num(seq.to_string())),
        ("prev", s(&head)),
        ("op", s(op)),
        ("at_ms", Num(now_ms().to_string())),
        ("body", body.clone()),
    ]);
    let digest = row_content_digest(&row)?;
    let mut line = row;
    set_field(&mut line, "digest", s(&digest));
    let text = line.string();
    if text.len() > MAX_LINE_BYTES {
        return Err(format!(
            "the journal line for {op} is {} bytes, over the {MAX_LINE_BYTES} byte line bound",
            text.len()
        ));
    }
    let current = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
    if current + text.len() as u64 + 1 > MAX_JOURNAL_BYTES as u64 {
        return Err(format!(
            "appending {op} would take {} past the {MAX_JOURNAL_BYTES} byte journal bound",
            path.display()
        ));
    }
    std::fs::create_dir_all(
        path.parent()
            .ok_or_else(|| format!("{} has no directory", path.display()))?,
    )
    .map_err(|error| format!("cannot create the journal directory: {error}"))?;
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| format!("{} could not be opened: {error}", path.display()))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|error| format!("{} could not be appended: {error}", path.display()))?;
    Ok(digest)
}

/// Rewrite a journal from the valid rows alone. The rewrite is atomic: the
/// bytes land in a sibling temporary file first and are renamed over the
/// target, so a reader never sees a half written journal.
pub(super) fn rewrite_journal(path: &Path, rows: &[Json]) -> Result<()> {
    let _write = journal_write_lock();
    rewrite_journal_locked(path, rows)
}

fn rewrite_journal_locked(path: &Path, rows: &[Json]) -> Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| format!("{} has no directory", path.display()))?;
    std::fs::create_dir_all(directory)
        .map_err(|error| format!("cannot create {}: {error}", directory.display()))?;
    let mut text = String::new();
    for row in rows {
        text.push_str(&row.string());
        text.push('\n');
    }
    let temporary = PathBuf::from(format!("{}.tmp", path.display()));
    std::fs::write(&temporary, text.as_bytes())
        .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
    std::fs::rename(&temporary, path)
        .map_err(|error| format!("cannot rename into {}: {error}", path.display()))?;
    Ok(())
}

/// The object ids the store carries: the directory names under the root
/// that hold a journal, sorted. The lease journal, the cancel directory
/// and any other entry are not object ids.
pub(super) fn list_objects() -> Result<Vec<String>> {
    let root = root();
    let mut ids: Vec<String> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() && path.join("journal.jsonl").is_file() {
                if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
                    ids.push(name.to_owned());
                }
            }
        }
    }
    ids.sort();
    Ok(ids)
}

/// Refuse growth when the store already holds MAX_OBJECTS objects and
/// this id is not among them.
pub(super) fn refuse_beyond_object_cap(object_id: &str) -> Result<()> {
    let ids = list_objects()?;
    if !ids.iter().any(|id| id == object_id) && ids.len() >= MAX_OBJECTS {
        return Err(format!(
            "the store already holds {MAX_OBJECTS} exploration objects; {object_id:?} would exceed the bound"
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The write API. These are the only writers of the object journals; the
// explore_* tools read through the typed read model in object.rs, and the
// obligation families (assets, scopes, goals, intent, hints, planning
// waits) bind to the object through the same rows. The skill files of
// GAP-4 A6 are the one exception: a skill is a reusable document, not a
// campaign row, so it rides the bounded file store in skill_store.rs.
// ---------------------------------------------------------------------------

/// The vocabulary of the object model, bounded and named. A row carrying
/// a term outside a vocabulary is refused, never stored and guessed at.
pub(super) const NODE_KINDS: [&str; 5] = ["objective", "task", "branch", "step", "observation"];
pub(super) const NODE_STATES: [&str; 6] = ["open", "active", "paused", "blocked", "done", "dropped"];
pub(super) const COVERAGES: [&str; 3] = ["none", "partial", "covered"];
pub(super) const RELATIONS: [&str; 3] = ["spawns", "derived_from", "yields"];
pub(super) const CAMPAIGN_STATES: [&str; 3] = ["open", "paused", "closed"];
/// The goal states (GAPS §7.3 A5 goals): a goal is open until the fold
/// records it done. The vocabulary is bounded and named like every other.
pub(super) const GOAL_STATES: [&str; 2] = ["open", "done"];
/// The intent classes (GAPS §7.3 A5 intent): the bounded vocabulary of
/// what an intent is FOR. A class outside it is refused, never stored.
pub(super) const INTENT_CLASSES: [&str; 3] = ["exploration", "verification", "exploitation"];

/// The GAP-4 A3 vocabularies. Every one is bounded and named like the
/// rest: a term outside it is refused at the journal boundary, never
/// stored and guessed at.
///
/// The egress proxy classes are the two the register names for the
/// campaign egress chain (GAPS §2 GAP-A3: "ALL_PROXY + SOCKS5").
pub(super) const EGRESS_PROXY_CLASSES: [&str; 2] = ["all_proxy", "socks5"];
/// The outcomes one recorded egress decision may carry.
pub(super) const EGRESS_DECISION_OUTCOMES: [&str; 3] = ["allow", "deny", "observe"];
/// The states a shell session row may carry. `open` is live; `exhausted`
/// is the byte budget having stopped the stream; `expired` is the
/// wall-clock deadline having stopped the session; `closed` is the
/// evidence-recorded end (§7.1).
pub(super) const SHELL_SESSION_STATES: [&str; 4] = ["open", "exhausted", "expired", "closed"];
/// The MCP server transports. REA's wire surface is fixed at build time
/// (§7.2), so a registered server is a recorded configuration, never a
/// live registry mutation.
pub(super) const MCP_TRANSPORTS: [&str; 3] = ["stdio", "http", "sse"];
/// The states a registration row may carry: `proposed` until the
/// explicit apply promotes it, `applied` after (§7.2 propose-then-apply).
pub(super) const REGISTRATION_STATES: [&str; 2] = ["proposed", "applied"];
/// The target kinds of a scope bind (GAPS §2 GAP-A3 add_task_scope;
/// the ARTEX kinds re-derived for REA, one device class added).
pub(super) const SCOPE_BIND_KINDS: [&str; 7] = [
    "company",
    "root_domain",
    "subdomain",
    "ip",
    "cidr",
    "keyword",
    "device_class",
];
/// Live lease states. `working` and `input_required` occupy the target
/// until the term lapses. `completed`, `failed` and `cancelled` end the
/// hold at once.
pub(super) const LEASE_STATUSES: [&str; 5] = [
    "working",
    "input_required",
    "completed",
    "failed",
    "cancelled",
];

/// Retired persisted tokens and the live state each one reads as.
/// New writes do not emit these tokens. The journal line stays as stored
/// because its digest covers those bytes. The read path maps them.
///
/// `held` occupies the target until the term lapses: the lease is active
/// until now_ms >= expires_ms, and a lapsed term reads as free with no
/// further row. That occupying state is `working`.
///
/// `released` frees the target immediately, including while the term is
/// still in the future. The cancel flag is a separate channel and does
/// not write a lease row, and no row records a failure, so this explicit
/// end of a hold is `completed`.
pub(super) const LEASE_STATUS_MIGRATION: [(&str, &str); 2] = [("held", "working"), ("released", "completed")];

pub(super) fn vocabulary(label: &str, allowed: &[&str], value: &str) -> Result<()> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "the {label} {value:?} is outside the vocabulary {}",
            allowed.join(", ")
        ))
    }
}

/// Read one persisted lease status. A retired token maps to its live
/// state. A live token passes through. Anything else is refused.
pub(super) fn migrate_persisted_lease_status(raw: &str) -> Result<String> {
    if let Some((_, canonical)) = LEASE_STATUS_MIGRATION.iter().find(|(retired, _)| *retired == raw) {
        return Ok((*canonical).to_owned());
    }
    vocabulary("lease status", &LEASE_STATUSES, raw)?;
    Ok(raw.to_owned())
}

/// An occupying lease holds the target until its term lapses.
pub(super) fn lease_occupies(status: &str) -> bool {
    matches!(status, "working" | "input_required")
}

/// A terminal lease frees the target at once, whether or not the term
/// has lapsed.
pub(super) fn lease_terminal(status: &str) -> bool {
    matches!(status, "completed" | "failed" | "cancelled")
}

fn bounded_list(label: &str, cap: usize, items: &[String]) -> Result<Json> {
    if items.len() > cap {
        return Err(format!(
            "the {label} list carries {} items, over the {cap} item bound",
            items.len()
        ));
    }
    let mut out = Vec::new();
    for item in items {
        validate_text(label, item)?;
        out.push(s(item));
    }
    Ok(crate::Json::Arr(out))
}

/// Set the campaign header of one object: goal, intent, state and
/// constraints. The header is a row like every other; the last campaign
/// row wins (the read model folds it).
pub(super) fn set_campaign(
    object_id: &str,
    goal: &str,
    intent: &str,
    state: &str,
    constraints: &[String],
) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    validate_text("campaign goal", goal)?;
    validate_text("campaign intent", intent)?;
    vocabulary("campaign state", &CAMPAIGN_STATES, state)?;
    let body = obj(vec![
        ("goal", s(goal)),
        ("intent", s(intent)),
        ("state", s(state)),
        ("constraints", bounded_list("campaign constraint", MAX_CONSTRAINTS, constraints)?),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "campaign", &body)
}

/// One node row: id, kind, state, coverage, evidence links and the note —
/// the field that carries a blocking condition and an ingested finding
/// payload (ADJUDICATION Ruling 2: findings bind to nodes; there is no
/// separate findings entity). The last row for a node id wins.
pub(super) fn put_node(
    object_id: &str,
    node_id: &str,
    kind: &str,
    state: &str,
    coverage: &str,
    evidence: &[String],
    note: Option<&str>,
) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    validate_text("node id", node_id)?;
    vocabulary("node kind", &NODE_KINDS, kind)?;
    vocabulary("node state", &NODE_STATES, state)?;
    vocabulary("node coverage", &COVERAGES, coverage)?;
    let scan = scan_journal(&journal_path(object_id)?)?;
    if let Some(position) = scan.corrupt_line {
        return Err(format!(
            "the journal of {object_id} carries a corrupt line at sequence {position}; the chain is refused until it is rewritten"
        ));
    }
    let mut known: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for row in &scan.rows {
        if row.get("op").ok().and_then(|value| value.text().ok()).as_deref() == Some("node") {
            if let Ok(body) = row.get("body") {
                if let Some(id) = body.get("node_id").ok().and_then(|value| value.text().ok()) {
                    known.insert(id.to_owned());
                }
            }
        }
    }
    if !known.contains(node_id) && known.len() >= MAX_NODES {
        return Err(format!(
            "the journal of {object_id} already carries {MAX_NODES} nodes; {node_id:?} would exceed the bound"
        ));
    }
    let mut body_fields: Vec<(&str, Json)> = vec![
        ("node_id", s(node_id)),
        ("kind", s(kind)),
        ("state", s(state)),
        ("coverage", s(coverage)),
        ("evidence", bounded_list("evidence link", MAX_EVIDENCE_LINKS, evidence)?),
    ];
    match note {
        Some(text) => {
            if text.len() > MAX_NOTE_BYTES {
                return Err(format!(
                    "the node note of {node_id:?} is {} bytes, over the {MAX_NOTE_BYTES} byte bound",
                    text.len()
                ));
            }
            body_fields.push(("note", s(text)));
        }
        None => body_fields.push(("note", crate::Json::Null)),
    }
    let body = obj(body_fields);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "node", &body)
}

/// One edge row: from, to and the relation. The relation vocabulary is
/// the locked one: spawns, derived_from, yields.
pub(super) fn add_edge(object_id: &str, from: &str, to: &str, relation: &str) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    validate_text("edge endpoint", from)?;
    validate_text("edge endpoint", to)?;
    vocabulary("edge relation", &RELATIONS, relation)?;
    let scan = scan_journal(&journal_path(object_id)?)?;
    if let Some(position) = scan.corrupt_line {
        return Err(format!(
            "the journal of {object_id} carries a corrupt line at sequence {position}; the chain is refused until it is rewritten"
        ));
    }
    let mut known: std::collections::BTreeSet<(String, String, String)> = std::collections::BTreeSet::new();
    for row in &scan.rows {
        if row.get("op").ok().and_then(|value| value.text().ok()).as_deref() == Some("edge") {
            if let Ok(body) = row.get("body") {
                let endpoint = |key: &str| -> Option<String> {
                    body.get(key).ok().and_then(|value| value.text().ok()).map(str::to_owned)
                };
                if let (Some(from), Some(to), Some(relation)) =
                    (endpoint("from"), endpoint("to"), endpoint("relation"))
                {
                    known.insert((from, to, relation));
                }
            }
        }
    }
    let triple = (from.to_owned(), to.to_owned(), relation.to_owned());
    if !known.contains(&triple) && known.len() >= MAX_EDGES {
        return Err(format!(
            "the journal of {object_id} already carries {MAX_EDGES} edges; this one would exceed the bound"
        ));
    }
    let body = obj(vec![
        ("from", s(from)),
        ("to", s(to)),
        ("relation", s(relation)),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "edge", &body)
}

/// Append one lease row to the store's lease journal. The lease journal
/// is keyed by target alone: a lease needs no campaign object (GAPS §6 —
/// A8 lands early as a standalone).
pub(super) fn append_lease_row(
    target: &str,
    holder: &str,
    scope: Option<&str>,
    status: &str,
    acquired_ms: i64,
    expires_ms: i64,
) -> Result<String> {
    validate_key("lease target", target)?;
    validate_text("lease holder", holder)?;
    if let Some(scope) = scope {
        validate_text("lease scope", scope)?;
    }
    vocabulary("lease status", &LEASE_STATUSES, status)?;
    let body = obj(vec![
        ("target", s(target)),
        ("holder", s(holder)),
        (
            "scope",
            match scope {
                Some(text) => s(text),
                None => crate::Json::Null,
            },
        ),
        ("status", s(status)),
        ("acquired_ms", Num(acquired_ms.to_string())),
        ("expires_ms", Num(expires_ms.to_string())),
    ]);
    let path = lease_journal_path();
    let seed = chain_seed("exploration-lease-journal", "leases");
    let digest = append_row(&path, &seed, "lease", &body)?;
    notify_lease_waiters();
    Ok(digest)
}

// ---------------------------------------------------------------------------
// The GAP-4 A2/A5 write API (GAPS §7.3/§7.4). The scope, asset, goals,
// intent and planning-wait rows bind to the object through the SAME
// journal: one store, one chain, one fold. Every writer validates at the
// journal boundary — the vocabulary, the caps and the key sets are
// enforced here, never in the tool layer — and returns the appended row's
// digest, so the tool layer reads the result back from the chain instead
// of restating the append.
// ---------------------------------------------------------------------------

/// Scan the object journal once and collect the keys one op's rows carry,
/// refusing a corrupt chain. The cap checks below count distinct keys, so
/// an upsert of a known key never trips the cap.
fn known_keys(object_id: &str, op: &str, key: &str) -> Result<std::collections::BTreeSet<String>> {
    let scan = scan_journal(&journal_path(object_id)?)?;
    if let Some(position) = scan.corrupt_line {
        return Err(format!(
            "the journal of {object_id} carries a corrupt line at sequence {position}; the chain is refused until it is rewritten"
        ));
    }
    let mut keys = std::collections::BTreeSet::new();
    for row in &scan.rows {
        if row.get("op").ok().and_then(|value| value.text().ok()).as_deref() == Some(op) {
            if let Ok(body) = row.get("body") {
                if let Some(id) = body.get(key).ok().and_then(|value| value.text().ok()) {
                    keys.insert(id.to_owned());
                }
            }
        }
    }
    Ok(keys)
}

fn refuse_beyond_cap(
    label: &str,
    cap: usize,
    known: &std::collections::BTreeSet<String>,
    id: &str,
) -> Result<()> {
    if !known.contains(id) && known.len() >= cap {
        return Err(format!(
            "the journal already carries {cap} {label}s; {id:?} would exceed the bound"
        ));
    }
    Ok(())
}

/// One scope row: a company and the entries (domains, CIDRs) bound to it,
/// with the reason the scope is attributed. The last row for a scope id
/// wins (the fold upserts); the scope id is the normalized company name,
/// so re-adding a company merges entries rather than forking the row.
pub(super) fn put_scope(
    object_id: &str,
    scope_id: &str,
    company: &str,
    entries: &[String],
    reason: &str,
) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    validate_key("exploration scope id", scope_id)?;
    validate_text("company name", company)?;
    validate_text("scope attribution reason", reason)?;
    let known = known_keys(object_id, "scope", "scope_id")?;
    refuse_beyond_cap("scope", MAX_SCOPES, &known, scope_id)?;
    let body = obj(vec![
        ("scope_id", s(scope_id)),
        ("company", s(company)),
        ("entries", bounded_list("scope entry", MAX_SCOPE_ENTRIES, entries)?),
        ("reason", s(reason)),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "scope", &body)
}

/// One asset row: the host, the scope it is bound to (null when unbound),
/// its attributes, the evidence links that mark it tested, the retired
/// flag, and the ingest provenance when the row arrived through
/// ingest_bbot_report. The last row for a host wins (the fold upserts);
/// a delete appends a retired row, never rewrites (GAPS §7.3 tombstone
/// deletes — the journal keeps history, the fold presents the current
/// state).
pub(super) fn put_asset(
    object_id: &str,
    host: &str,
    scope_id: Option<&str>,
    attributes: &[String],
    evidence: &[String],
    retired: bool,
    source: Option<(&str, &str, i64)>,
) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    validate_host("asset host", host)?;
    if let Some(scope_id) = scope_id {
        validate_key("exploration scope id", scope_id)?;
    }
    let known = known_keys(object_id, "asset", "host")?;
    refuse_beyond_cap("asset", MAX_ASSETS, &known, host)?;
    let body = obj(vec![
        ("host", s(host)),
        (
            "scope_id",
            match scope_id {
                Some(scope_id) => s(scope_id),
                None => crate::Json::Null,
            },
        ),
        ("attributes", bounded_list("asset attribute", MAX_ASSET_ATTRIBUTES, attributes)?),
        ("evidence", bounded_list("asset evidence link", MAX_EVIDENCE_LINKS, evidence)?),
        ("retired", crate::Json::Bool(retired)),
        (
            "source",
            match source {
                Some((digest, parser, at_ms)) => obj(vec![
                    ("digest", s(digest)),
                    ("parser", s(parser)),
                    ("at_ms", Num(at_ms.to_string())),
                ]),
                None => crate::Json::Null,
            },
        ),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "asset", &body)
}

/// One goal of a goals row (GAPS §7.3 A5 goals): the text, the acceptance
/// criteria that carry the verification bar, the state and the evidence
/// links. Built by the tool layer, validated here.
pub(super) struct GoalRow {
    pub text: String,
    pub acceptance: Vec<String>,
    pub state: String,
    pub evidence: Vec<String>,
}

/// The goals row: the whole goal list in ONE row, last row wins. A goal
/// set replaces the prior list — the journal keeps the history, the fold
/// presents the current list.
pub(super) fn put_goals(object_id: &str, goals: &[GoalRow]) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    if goals.is_empty() {
        return Err("a goals row carries no goals; goal_set needs at least one goal".to_owned());
    }
    if goals.len() > MAX_GOALS {
        return Err(format!(
            "the goals row carries {} goals, over the {MAX_GOALS} goal bound",
            goals.len()
        ));
    }
    let mut items = Vec::new();
    for goal in goals {
        validate_text("goal text", &goal.text)?;
        vocabulary("goal state", &GOAL_STATES, &goal.state)?;
        if goal.acceptance.len() > MAX_GOAL_CRITERIA {
            return Err(format!(
                "the goal {:?} carries {} acceptance criteria, over the {MAX_GOAL_CRITERIA} criterion bound",
                goal.text,
                goal.acceptance.len()
            ));
        }
        for criterion in &goal.acceptance {
            validate_text("goal acceptance criterion", criterion)?;
        }
        items.push(obj(vec![
            ("text", s(&goal.text)),
            (
                "acceptance",
                bounded_list("goal acceptance criterion", MAX_GOAL_CRITERIA, &goal.acceptance)?,
            ),
            ("state", s(&goal.state)),
            (
                "evidence",
                bounded_list("goal evidence link", MAX_EVIDENCE_LINKS, &goal.evidence)?,
            ),
        ]));
    }
    let body = obj(vec![("goals", crate::Json::Arr(items))]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "goals", &body)
}

/// The intent row (GAPS §7.3 A5 intent): the declared goal, the intent
/// class and the anchor node ids. The anchors are referential: the tool
/// layer checks them against the folded node set before the row is
/// appended; the journal bounds and keys them.
pub(super) fn put_intent(
    object_id: &str,
    goal: &str,
    class: &str,
    anchors: &[String],
) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    validate_text("intent goal", goal)?;
    validate_text("intent class", class)?;
    if anchors.len() > MAX_EVIDENCE_LINKS {
        return Err(format!(
            "the intent carries {} anchors, over the {MAX_EVIDENCE_LINKS} anchor bound",
            anchors.len()
        ));
    }
    for anchor in anchors {
        validate_key("intent anchor node id", anchor)?;
    }
    let body = obj(vec![
        ("goal", s(goal)),
        ("class", s(class)),
        (
            "anchors",
            bounded_list("intent anchor node id", MAX_EVIDENCE_LINKS, anchors)?,
        ),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "intent", &body)
}

/// The planning-wait row (GAPS §7.3 A5 planning wait): the prerequisite
/// node ids the orchestrator waits on, the reason, and the optional
/// revisit condition. Last row wins: the orchestrator republishes the
/// wait as its prerequisites move, and the journal keeps the history.
pub(super) fn put_planning_wait(
    object_id: &str,
    prerequisites: &[String],
    reason: &str,
    revisit_condition: Option<&str>,
) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    if prerequisites.is_empty() {
        return Err("a planning wait must cite at least one prerequisite node".to_owned());
    }
    if prerequisites.len() > MAX_WAIT_PREREQUISITES {
        return Err(format!(
            "the planning wait cites {} prerequisites, over the {MAX_WAIT_PREREQUISITES} prerequisite bound",
            prerequisites.len()
        ));
    }
    for prerequisite in prerequisites {
        validate_key("planning-wait prerequisite node id", prerequisite)?;
    }
    validate_text("planning-wait reason", reason)?;
    if let Some(condition) = revisit_condition {
        validate_text("planning-wait revisit condition", condition)?;
    }
    let body = obj(vec![
        (
            "prerequisites",
            bounded_list(
                "planning-wait prerequisite node id",
                MAX_WAIT_PREREQUISITES,
                prerequisites,
            )?,
        ),
        ("reason", s(reason)),
        (
            "revisit_condition",
            match revisit_condition {
                Some(condition) => s(condition),
                None => crate::Json::Null,
            },
        ),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "planning_wait", &body)
}

// ---------------------------------------------------------------------------
// The GAP-4 write API (GAPS §7.1/§7.2/§7.4). The A3 network-control rows
// (egress, shell-session, MCP-registration, tool-spec, scope-bind) and the
// A6 hint rows bind to the object through the SAME journal: one store, one
// chain, one fold. Every writer validates at the journal boundary and
// returns the appended row's digest, so the tool layer reads the result
// back from the chain instead of restating the append.
// ---------------------------------------------------------------------------

/// Count the rows one op carries in the object journal, refusing a corrupt
/// chain. The append-only growth checks below count rows, not distinct
/// keys; the A6 hint families have no upsert key — every hint row is a
/// distinct append — so their cap counts rows, not distinct keys.
fn count_rows(object_id: &str, op: &str) -> Result<usize> {
    let scan = scan_journal(&journal_path(object_id)?)?;
    if let Some(position) = scan.corrupt_line {
        return Err(format!(
            "the journal of {object_id} carries a corrupt line at sequence {position}; the chain is refused until it is rewritten"
        ));
    }
    Ok(scan
        .rows
        .iter()
        .filter(|row| {
            row.get("op").ok().and_then(|value| value.text().ok()).as_deref() == Some(op)
        })
        .count())
}

fn refuse_beyond_row_cap(label: &str, cap: usize, object_id: &str, op: &str) -> Result<()> {
    let count = count_rows(object_id, op)?;
    if count >= cap {
        return Err(format!(
            "the journal already carries {cap} {label} rows; another would exceed the bound"
        ));
    }
    Ok(())
}

/// The proxy chain of one egress row: (class, endpoint) pairs. Built by
/// the tool layer, validated here.
pub(super) struct ProxyHop {
    pub class: String,
    pub endpoint: String,
}

/// The egress policy row of one object (GAPS §7.4): the allowlist, the
/// proxy chain and the attribution reason. One policy per object: the
/// last egress row wins (the fold upserts); the journal keeps the history.
pub(super) fn put_egress(
    object_id: &str,
    allowlist: &[String],
    proxy_chain: &[ProxyHop],
    reason: &str,
) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    validate_text("egress attribution reason", reason)?;
    let mut hops = Vec::new();
    for hop in proxy_chain {
        vocabulary("egress proxy class", &EGRESS_PROXY_CLASSES, &hop.class)?;
        validate_text("egress proxy endpoint", &hop.endpoint)?;
        hops.push(obj(vec![
            ("class", s(&hop.class)),
            ("endpoint", s(&hop.endpoint)),
        ]));
    }
    let body = obj(vec![
        (
            "allowlist",
            bounded_list("egress allowlist entry", MAX_EGRESS_ALLOWLIST, allowlist)?,
        ),
        ("proxy_chain", crate::Json::Arr(hops)),
        ("reason", s(reason)),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "egress", &body)
}

/// One recorded egress decision (GAPS §7.4): the target it was recorded
/// against, the outcome and the reason. Append-only — decisions
/// accumulate; the report pages them and the cap bounds the growth.
pub(super) fn append_egress_decision(
    object_id: &str,
    target: &str,
    outcome: &str,
    reason: &str,
) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    refuse_beyond_row_cap("egress decision", MAX_EGRESS_DECISIONS, object_id, "egress_decision")?;
    validate_text("egress decision target", target)?;
    vocabulary("egress decision outcome", &EGRESS_DECISION_OUTCOMES, outcome)?;
    validate_text("egress decision reason", reason)?;
    let body = obj(vec![
        ("target", s(target)),
        ("outcome", s(outcome)),
        ("reason", s(reason)),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "egress_decision", &body)
}

/// One shell session row (GAPS §7.1): the handle the session is
/// addressed by, the command it runs, its three budgets, its state, the
/// bounded transcript, the bytes consumed, the evidence links of a close
/// and the exit record. The last row for a session id wins (the fold
/// upserts): the journal keeps the history, the fold presents the current
/// state.
pub(super) struct ShellSessionRow {
    pub session_id: String,
    pub command: String,
    pub arguments: Vec<String>,
    pub byte_budget: i64,
    pub wall_clock_ms: i64,
    pub transcript_bytes: i64,
    pub opened_at_ms: i64,
    pub state: String,
    pub transcript: String,
    pub bytes_read: i64,
    pub evidence: Vec<String>,
    pub exit_state: Option<String>,
    pub exit_code: Option<i64>,
}

pub(super) fn put_shell_session(object_id: &str, session: &ShellSessionRow) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    validate_key("shell session id", &session.session_id)?;
    validate_text("shell session command", &session.command)?;
    if session.arguments.len() > MAX_SHELL_ARGUMENTS {
        return Err(format!(
            "the shell session carries {} arguments, over the {MAX_SHELL_ARGUMENTS} argument bound",
            session.arguments.len()
        ));
    }
    for argument in &session.arguments {
        validate_text("shell session argument", argument)?;
    }
    if session.byte_budget < 1 || session.byte_budget > MAX_SHELL_BYTE_BUDGET {
        return Err(format!(
            "the shell byte budget {} is outside the 1..{MAX_SHELL_BYTE_BUDGET} byte bound",
            session.byte_budget
        ));
    }
    if session.wall_clock_ms < 1 || session.wall_clock_ms > MAX_SHELL_WALL_CLOCK_MS {
        return Err(format!(
            "the shell wall-clock budget {} is outside the 1..{MAX_SHELL_WALL_CLOCK_MS} millisecond bound",
            session.wall_clock_ms
        ));
    }
    if session.transcript_bytes < 1 || session.transcript_bytes > MAX_SHELL_TRANSCRIPT_BYTES {
        return Err(format!(
            "the shell transcript bound {} is outside the 1..{MAX_SHELL_TRANSCRIPT_BYTES} byte bound",
            session.transcript_bytes
        ));
    }
    vocabulary("shell session state", &SHELL_SESSION_STATES, &session.state)?;
    if session.transcript.len() > session.transcript_bytes as usize {
        return Err(format!(
            "the shell transcript is {} bytes, over its own {} byte bound",
            session.transcript.len(),
            session.transcript_bytes
        ));
    }
    let known = known_keys(object_id, "shell_session", "session_id")?;
    refuse_beyond_cap("shell session", MAX_SHELL_SESSIONS, &known, &session.session_id)?;
    let body = obj(vec![
        ("session_id", s(&session.session_id)),
        ("command", s(&session.command)),
        ("arguments", bounded_list("shell session argument", MAX_SHELL_ARGUMENTS, &session.arguments)?),
        ("byte_budget", Num(session.byte_budget.to_string())),
        ("wall_clock_ms", Num(session.wall_clock_ms.to_string())),
        ("transcript_bytes", Num(session.transcript_bytes.to_string())),
        ("opened_at_ms", Num(session.opened_at_ms.to_string())),
        ("state", s(&session.state)),
        ("transcript", s(&session.transcript)),
        ("bytes_read", Num(session.bytes_read.to_string())),
        ("evidence", bounded_list("shell session evidence link", MAX_EVIDENCE_LINKS, &session.evidence)?),
        (
            "exit",
            match (&session.exit_state, session.exit_code) {
                (Some(state), _) => obj(vec![
                    ("state", s(state)),
                    (
                        "code",
                        match session.exit_code {
                            Some(code) => Num(code.to_string()),
                            None => crate::Json::Null,
                        },
                    ),
                ]),
                (None, _) => crate::Json::Null,
            },
        ),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "shell_session", &body)
}

/// One registered MCP server row (GAPS §7.2): the server id, the
/// transport, the stdio command and arguments or the http/sse url, the
/// environment, the enabled flag, the proposal token that carries the
/// change and the registration state. The last row for a server id wins
/// (the fold upserts); a `proposed` row becomes `applied` only through
/// the explicit apply, and the applied row clears the pending proposal.
#[allow(clippy::too_many_arguments)]
pub(super) fn put_mcp_server(
    object_id: &str,
    server_id: &str,
    transport: &str,
    command: Option<&str>,
    arguments: &[String],
    url: Option<&str>,
    environment: &[String],
    enabled: bool,
    proposal_token: &str,
    state: &str,
) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    validate_key("mcp server id", server_id)?;
    vocabulary("mcp transport", &MCP_TRANSPORTS, transport)?;
    vocabulary("registration state", &REGISTRATION_STATES, state)?;
    match transport {
        "stdio" => {
            let command = command.ok_or("a stdio MCP server carries no command")?;
            validate_text("mcp server command", command)?;
            if url.is_some() {
                return Err("a stdio MCP server carries no url; the transport decides the endpoint".to_owned());
            }
        }
        _ => {
            let url = url.ok_or("an http/sse MCP server carries no url")?;
            validate_text("mcp server url", url)?;
            if command.is_some() {
                return Err("an http/sse MCP server carries no command; the transport decides the endpoint".to_owned());
            }
        }
    }
    for entry in environment {
        validate_text("mcp environment entry", entry)?;
    }
    validate_text("mcp proposal token", proposal_token)?;
    let known = known_keys(object_id, "mcp_server", "server_id")?;
    refuse_beyond_cap("mcp server", MAX_MCP_SERVERS, &known, server_id)?;
    let body = obj(vec![
        ("server_id", s(server_id)),
        ("transport", s(transport)),
        (
            "command",
            match command {
                Some(command) => s(command),
                None => crate::Json::Null,
            },
        ),
        ("arguments", bounded_list("mcp server argument", MAX_SHELL_ARGUMENTS, arguments)?),
        (
            "url",
            match url {
                Some(url) => s(url),
                None => crate::Json::Null,
            },
        ),
        ("environment", bounded_list("mcp environment entry", MAX_MCP_ENVIRONMENT, environment)?),
        ("enabled", crate::Json::Bool(enabled)),
        ("proposal_token", s(proposal_token)),
        ("state", s(state)),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "mcp_server", &body)
}

/// One registered tool-spec row (GAPS §7.2): the tool id the spec is
/// keyed by, the persisted spec document, the proposal token that
/// carries the change and the registration state. The last row for a
/// tool id wins (the fold upserts).
pub(super) fn put_tool_spec(
    object_id: &str,
    tool_id: &str,
    spec: &crate::Json,
    proposal_token: &str,
    state: &str,
) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    validate_key("custom tool id", tool_id)?;
    vocabulary("registration state", &REGISTRATION_STATES, state)?;
    validate_text("custom tool proposal token", proposal_token)?;
    let known = known_keys(object_id, "tool_spec", "tool_id")?;
    refuse_beyond_cap("tool spec", MAX_TOOL_SPECS, &known, tool_id)?;
    let body = obj(vec![
        ("tool_id", s(tool_id)),
        ("spec", spec.clone()),
        ("proposal_token", s(proposal_token)),
        ("state", s(state)),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "tool_spec", &body)
}

/// One scope-bind row (GAPS §7.4): the bind id it is keyed by, the
/// target kind, the bounded target set, the attribution reason and the
/// plan evidence links that compose with the plan tools. The last row
/// for a bind id wins (the fold upserts).
pub(super) fn put_scope_bind(
    object_id: &str,
    bind_id: &str,
    kind: &str,
    targets: &[String],
    reason: &str,
    plan_evidence: &[String],
) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    validate_key("scope bind id", bind_id)?;
    vocabulary("scope bind kind", &SCOPE_BIND_KINDS, kind)?;
    validate_text("scope bind reason", reason)?;
    let known = known_keys(object_id, "scope_bind", "bind_id")?;
    refuse_beyond_cap("scope bind", MAX_SCOPE_BINDS, &known, bind_id)?;
    let body = obj(vec![
        ("bind_id", s(bind_id)),
        ("kind", s(kind)),
        ("targets", bounded_list("scope bind target", MAX_SCOPE_BIND_TARGETS, targets)?),
        ("reason", s(reason)),
        ("plan_evidence", bounded_list("scope bind plan evidence link", MAX_EVIDENCE_LINKS, plan_evidence)?),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "scope_bind", &body)
}

/// One hint row (GAPS §7.2 GAP-4 A6): the operator correction bound to an
/// exploration node. Hints accumulate — the planner reads them on the next
/// generation — so every row is a distinct append and the digest of the
/// appended row is the hint's identity; there is no upsert key. The origin
/// names who gave the correction (the ARTEX add_hint anchor stores the
/// calling agent as the origin); an absent origin reads as null, never as
/// a fabricated one. The evidence links are the REA-native form of the
/// ARTEX hint's asset/traffic anchors.
pub(super) fn put_hint(
    object_id: &str,
    node_id: &str,
    text: &str,
    origin: Option<&str>,
    evidence: &[String],
) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    validate_text("node id", node_id)?;
    validate_text("hint text", text)?;
    if let Some(origin) = origin {
        validate_text("hint origin", origin)?;
    }
    if count_rows(object_id, "hint")? >= MAX_HINTS {
        return Err(format!(
            "the journal of {object_id} already carries {MAX_HINTS} hints; this one would exceed the bound"
        ));
    }
    let body = obj(vec![
        ("node_id", s(node_id)),
        ("text", s(text)),
        (
            "origin",
            match origin {
                Some(origin) => s(origin),
                None => crate::Json::Null,
            },
        ),
        ("evidence", bounded_list("hint evidence link", MAX_EVIDENCE_LINKS, evidence)?),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "hint", &body)
}

/// One task-hint row (GAPS §7.2 GAP-4 A6): the strategic hint injected
/// into one task's planning scope. Like every hint it accumulates and is
/// identified by its appended row's digest; the task scope is the node id
/// the task's next planning read (explore_brief) is taken through.
pub(super) fn put_task_hint(
    object_id: &str,
    task_id: &str,
    text: &str,
    origin: Option<&str>,
    evidence: &[String],
) -> Result<String> {
    refuse_beyond_object_cap(object_id)?;
    validate_text("task id", task_id)?;
    validate_text("hint text", text)?;
    if let Some(origin) = origin {
        validate_text("hint origin", origin)?;
    }
    if count_rows(object_id, "task_hint")? >= MAX_TASK_HINTS {
        return Err(format!(
            "the journal of {object_id} already carries {MAX_TASK_HINTS} task hints; this one would exceed the bound"
        ));
    }
    let body = obj(vec![
        ("task_id", s(task_id)),
        ("text", s(text)),
        (
            "origin",
            match origin {
                Some(origin) => s(origin),
                None => crate::Json::Null,
            },
        ),
        ("evidence", bounded_list("hint evidence link", MAX_EVIDENCE_LINKS, evidence)?),
    ]);
    let path = journal_path(object_id)?;
    let seed = chain_seed("exploration-object", object_id);
    append_row(&path, &seed, "task_hint", &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Json::Num;
    use crate::plist::{obj, s};

    struct TestDataRoot {
        dir: std::path::PathBuf,
    }

    impl Drop for TestDataRoot {
        fn drop(&mut self) {
            super::set_test_data_root(None);
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn ensure_root() -> TestDataRoot {
        let dir = crate::root_hygiene::test_fixture_root("rea-lease-vocabulary");
        // Thread-local only: avoid process-wide REA_DATA_DIR clobbering lattice.
        super::set_test_data_root(Some(dir.clone()));
        TestDataRoot { dir }
    }

    fn plant_retired(target: &str, status: &str, acquired_ms: i64, expires_ms: i64) {
        let body = obj(vec![
            ("target", s(target)),
            ("holder", s("lane-a")),
            ("scope", crate::Json::Null),
            ("status", s(status)),
            ("acquired_ms", Num(acquired_ms.to_string())),
            ("expires_ms", Num(expires_ms.to_string())),
        ]);
        let path = lease_journal_path();
        let seed = chain_seed("exploration-lease-journal", "leases");
        append_row(&path, &seed, "lease", &body).expect("an old lease row could not be planted");
    }

    #[test]
    fn each_new_lease_state_is_accepted_and_enforced_by_the_journal_vocabulary_check() {
        let _root = ensure_root();
        let now = now_ms();
        for status in LEASE_STATUSES {
            vocabulary("lease status", &LEASE_STATUSES, status)
                .unwrap_or_else(|error| panic!("{status} must pass the vocabulary check: {error}"));
            assert_ne!(
                lease_occupies(status),
                lease_terminal(status),
                "{status} must be occupying or terminal, not both and not neither"
            );
            let target = format!("lease-state-{status}");
            append_lease_row(&target, "lane-a", None, status, now, now + 60_000)
                .unwrap_or_else(|error| panic!("{status} must be stored: {error}"));
            let view = super::super::lease::load(&target).unwrap();
            let record = view.history.last().expect("the appended row must fold");
            assert_eq!(record.status, status);
            let out = super::super::call("lease_status", &obj(vec![("target", s(&target))])).unwrap();
            let current = out.get("current").unwrap();
            assert_eq!(current.get("status").unwrap().text().unwrap(), status);
            let active = matches!(current.get("active").unwrap(), crate::Json::Bool(true));
            let expired = matches!(current.get("expired").unwrap(), crate::Json::Bool(true));
            assert_eq!(active, lease_occupies(status), "{status} occupancy must show as active");
            assert!(!expired, "{status} with a future term must not read as expired");
        }
    }

    #[test]
    fn old_held_and_released_persisted_records_read_back_through_the_migration_map() {
        let _root = ensure_root();
        assert_eq!(migrate_persisted_lease_status("held").unwrap(), "working");
        assert_eq!(migrate_persisted_lease_status("released").unwrap(), "completed");
        let now = now_ms();
        plant_retired("mig-held", "held", now, now + 60_000);
        plant_retired("mig-released", "released", now, now + 60_000);
        let stored = std::fs::read_to_string(lease_journal_path()).unwrap();
        assert!(stored.contains("\"held\""), "the old held token stays in the journal bytes");
        assert!(stored.contains("\"released\""), "the old released token stays in the journal bytes");

        let held = super::super::lease::load("mig-held").unwrap();
        assert_eq!(held.history.len(), 1);
        assert_eq!(held.history[0].status, "working");
        assert_eq!(held.history[0].holder, "lane-a");
        let released = super::super::lease::load("mig-released").unwrap();
        assert_eq!(released.history.len(), 1);
        assert_eq!(released.history[0].status, "completed");

        let held_out = super::super::call("lease_status", &obj(vec![("target", s("mig-held"))])).unwrap();
        let held_current = held_out.get("current").unwrap();
        assert_eq!(held_current.get("status").unwrap().text().unwrap(), "working");
        assert!(matches!(held_current.get("active").unwrap(), crate::Json::Bool(true)));
        let released_out = super::super::call("lease_status", &obj(vec![("target", s("mig-released"))])).unwrap();
        let released_current = released_out.get("current").unwrap();
        assert_eq!(released_current.get("status").unwrap().text().unwrap(), "completed");
        assert!(matches!(released_current.get("active").unwrap(), crate::Json::Bool(false)));
    }

    #[test]
    fn a_retired_lease_state_is_rejected_at_the_journal_vocabulary_check() {
        let _root = ensure_root();
        let error = vocabulary("lease status", &LEASE_STATUSES, "held").unwrap_err();
        assert!(error.contains("held"), "{error}");
        assert!(error.contains("working"), "{error}");
        let error = vocabulary("lease status", &LEASE_STATUSES, "released").unwrap_err();
        assert!(error.contains("released"), "{error}");
        assert!(error.contains("completed"), "{error}");
        let error = append_lease_row("lease-retired", "lane-a", None, "held", 1, 2).unwrap_err();
        assert!(error.contains("held"), "{error}");
        assert!(migrate_persisted_lease_status("paused").is_err(), "a token outside the map and the live vocabulary is refused");
    }
}