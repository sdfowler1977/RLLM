//! G8.5: the persistent disk layout and the crash-safe resume primitives.
//!
//! Every persistent workshop byte lives strictly under
//! `<data root>/workshop/` — never `/tmp`, never a hard-coded home path:
//!
//! ```text
//! workshop/
//! ├── llm_routing.json                  # optional non-secret routing config
//! ├── blueprints/<class_slug>/
//! │   ├── blueprint.json                # secret-free 6-part blueprint (GAP-7.6)
//! │   ├── usage.md                      # part 5 usage knowledge
//! │   └── artifact/
//! │       ├── tool.rs                   # verified white-room harness source
//! │       ├── manifest.json             # --describe manifest, secret_ref slots
//! │       └── tool-bin                  # compiled verified binary
//! ├── memory/
//! │   ├── proposal_memory.json          # per-(class, pattern) outcomes
//! │   └── repair_rules.json             # ranked rules, demoted on failure
//! ├── runs/<run_id>/
//! │   ├── state.json                    # run header
//! │   ├── ledger.ndjson                 # hash-chained append-only round log
//! │   ├── STOP                          # stop sentinel
//! │   ├── fixtures/                     # sanitized replay captures
//! │   ├── lkg/                          # last-known-good candidate snapshot
//! │   └── candidate/                    # the active round's working candidate
//! └── scratch/<run_id>/                 # rustc build outputs (never /tmp)
//! ```
//!
//! Writes follow two disciplines mirrored from the shipped modules: every
//! whole-file write is atomic (`<file>.tmp.<pid>` + `sync_all()` + rename),
//! and `ledger.ndjson` is an append-only SHA-256 hash chain in the exact
//! shape `core/exploration/journal.rs` uses — one whole JSON line per round,
//! `prev_sha256` and `row_sha256`, a torn trailing line detected on resume
//! and cleanly quarantined, never silently corrupting prior rows.

use crate::Json;
use crate::Json::{Arr, Num, Obj, Str};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The text of one scalar whether it was written as a number or as a
/// string. The store writes its header numbers, learned counters, rule
/// weights and round stamps as `Num`; a numeric field must never read
/// back as absent, or a run cannot resume and a learned counter resets.
fn scalar_text(value: &Json) -> Option<String> {
    match value {
        Num(raw) | Str(raw) => Some(raw.clone()),
        _ => None,
    }
}

/// The bound on one ledger line, matching the exploration journal's bound.
pub const MAX_LEDGER_LINE_BYTES: usize = 256 * 1024;

/// The bound on the whole ledger. A round row is bounded by construction,
/// so this bound only ever fires on a genuinely unbounded run.
pub const MAX_LEDGER_BYTES: usize = 8 * 1024 * 1024;

/// One write lock guards every ledger and state write in the process, the
/// same discipline the exploration journal keeps (its `journal_write_lock`).
fn write_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

// ---------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------

/// Create every directory the layout names (idempotent). The root and its
/// two shared directories are created; per-run and per-class directories
/// are created by their own entry points.
pub fn ensure_layout(root: &Path) -> crate::Result<()> {
    create_dir_all(root)?;
    create_dir_all(&root.join("blueprints"))?;
    create_dir_all(&root.join("memory"))?;
    create_dir_all(&root.join("runs"))?;
    create_dir_all(&root.join("scratch"))?;
    Ok(())
}

fn create_dir_all(path: &Path) -> crate::Result<()> {
    std::fs::create_dir_all(path)
        .map_err(|error| format!("{} could not be created: {error}", path.display()))
}

pub fn runs_root(root: &Path) -> PathBuf {
    root.join("runs")
}

pub fn run_dir(root: &Path, run_id: &str) -> PathBuf {
    runs_root(root).join(run_id)
}

pub fn state_path(root: &Path, run_id: &str) -> PathBuf {
    run_dir(root, run_id).join("state.json")
}

pub fn ledger_path(root: &Path, run_id: &str) -> PathBuf {
    run_dir(root, run_id).join("ledger.ndjson")
}

pub fn stop_path(root: &Path, run_id: &str) -> PathBuf {
    run_dir(root, run_id).join("STOP")
}

pub fn fixtures_dir(root: &Path, run_id: &str) -> PathBuf {
    run_dir(root, run_id).join("fixtures")
}

pub fn lkg_dir(root: &Path, run_id: &str) -> PathBuf {
    run_dir(root, run_id).join("lkg")
}

pub fn candidate_dir(root: &Path, run_id: &str) -> PathBuf {
    run_dir(root, run_id).join("candidate")
}

/// The scratch directory for one run: rustc build outputs and the mock
/// replay sockets. This is the `$REA_DATA_DIR/workshop/scratch/<run_id>/`
/// the spec names; nothing here is ever `/tmp`.
pub fn scratch_dir(root: &Path, run_id: &str) -> PathBuf {
    root.join("scratch").join(run_id)
}

pub fn blueprints_root(root: &Path) -> PathBuf {
    root.join("blueprints")
}

pub fn blueprint_class_dir(root: &Path, class_slug: &str) -> PathBuf {
    blueprints_root(root).join(class_slug)
}

pub fn blueprint_path(root: &Path, class_slug: &str) -> PathBuf {
    blueprint_class_dir(root, class_slug).join("blueprint.json")
}

pub fn usage_path(root: &Path, class_slug: &str) -> PathBuf {
    blueprint_class_dir(root, class_slug).join("usage.md")
}

pub fn artifact_dir(root: &Path, class_slug: &str) -> PathBuf {
    blueprint_class_dir(root, class_slug).join("artifact")
}

pub fn memory_root(root: &Path) -> PathBuf {
    root.join("memory")
}

pub fn proposal_memory_path(root: &Path) -> PathBuf {
    memory_root(root).join("proposal_memory.json")
}

pub fn repair_rules_path(root: &Path) -> PathBuf {
    memory_root(root).join("repair_rules.json")
}

pub fn routing_config_path(root: &Path) -> PathBuf {
    root.join("llm_routing.json")
}

// ---------------------------------------------------------------------------
// Atomic writes
// ---------------------------------------------------------------------------

/// Write `bytes` to `path` atomically: a sibling temporary file named
/// `<file>.tmp.<pid>`, `sync_all()`, then a rename over the target. A
/// reader sees the complete file or the previous one, never a half write.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> crate::Result<()> {
    let _write = write_lock();
    atomic_write_bytes_locked(path, bytes)
}

fn atomic_write_bytes_locked(path: &Path, bytes: &[u8]) -> crate::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| format!("{} has no directory", path.display()))?;
    create_dir_all(directory)?;
    let temporary = format!("{}.tmp.{}", path.display(), std::process::id());
    use std::io::Write;
    let mut file = std::fs::File::create(&temporary)
        .map_err(|error| format!("{temporary} could not be opened: {error}"))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("{temporary} could not be written: {error}"))?;
    drop(file);
    std::fs::rename(&temporary, path)
        .map_err(|error| format!("{temporary} could not be renamed over {}: {error}", path.display()))
}

/// Write one JSON value to `path` atomically.
pub fn atomic_write_json(path: &Path, value: &Json) -> crate::Result<()> {
    atomic_write_bytes(path, value.string().as_bytes())
}

// ---------------------------------------------------------------------------
// Run state
// ---------------------------------------------------------------------------

/// The run status vocabulary. `created` is the first status after
/// `workshop_start`; `running` while a resume loop is active;
/// `awaiting_capture` when the exact missing wire evidence is known;
/// `verified_complete` after a promotion; `stopped` after `workshop_stop`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunStatus {
    Created,
    Running,
    AwaitingCapture,
    VerifiedComplete,
    Stopped,
}

impl RunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            RunStatus::Created => "created",
            RunStatus::Running => "running",
            RunStatus::AwaitingCapture => "awaiting_capture",
            RunStatus::VerifiedComplete => "verified_complete",
            RunStatus::Stopped => "stopped",
        }
    }

    pub fn parse(value: &str) -> crate::Result<RunStatus> {
        match value {
            "created" => Ok(RunStatus::Created),
            "running" => Ok(RunStatus::Running),
            "awaiting_capture" => Ok(RunStatus::AwaitingCapture),
            "verified_complete" => Ok(RunStatus::VerifiedComplete),
            "stopped" => Ok(RunStatus::Stopped),
            other => Err(format!("unknown run status '{other}'")),
        }
    }
}

/// The run header: everything `state.json` carries. The revision counter
/// and the state digest derived from it are the optimistic-concurrency
/// token (G8.3 item 5): a caller that resumes against an old revision is
/// refused with the structured `REA-WORKSHOP-STALE` error, never merged
/// silently.
#[derive(Clone, Debug)]
pub struct RunHeader {
    pub run_id: String,
    pub class_slug: String,
    pub goal: String,
    pub revision: u64,
    pub status: RunStatus,
    pub best_score: f64,
    pub lkg_round: u64,
    pub next_round: u64,
    pub routing_mode: String,
    pub active_provider: String,
    pub await_reason: String,
    pub stop_reason: String,
    pub lkg_digest: String,
    pub created_at: String,
    pub updated_at: String,
}

impl RunHeader {
    /// The canonical JSON of the header. Field order is fixed by the
    /// constructor, so the digest of a given header is stable.
    pub fn to_json(&self) -> Json {
        crate::obj(vec![
            ("run_id", Str(self.run_id.clone())),
            ("class_slug", Str(self.class_slug.clone())),
            ("goal", Str(self.goal.clone())),
            ("revision", Num(self.revision.to_string())),
            ("status", Str(self.status.as_str().to_owned())),
            ("best_score", Num(format_score(self.best_score))),
            ("lkg_round", Num(self.lkg_round.to_string())),
            ("next_round", Num(self.next_round.to_string())),
            ("routing_mode", Str(self.routing_mode.clone())),
            ("active_provider", Str(self.active_provider.clone())),
            ("await_reason", Str(self.await_reason.clone())),
            ("stop_reason", Str(self.stop_reason.clone())),
            ("lkg_digest", Str(self.lkg_digest.clone())),
            ("created_at", Str(self.created_at.clone())),
            ("updated_at", Str(self.updated_at.clone())),
        ])
    }

    pub fn from_json(value: &Json) -> crate::Result<RunHeader> {
        let text_of = |key: &str| -> crate::Result<String> {
            value.get(key)?.text().map(str::to_owned).or(Err(format!("Missing {key}")))
        };
        let number_of = |key: &str| -> crate::Result<u64> {
            let raw = value
                .get(key)
                .ok()
                .and_then(scalar_text)
                .ok_or_else(|| format!("Missing {key}"))?;
            raw.parse::<u64>().map_err(|_| format!("Missing or unparseable {key}"))
        };
        Ok(RunHeader {
            run_id: text_of("run_id")?,
            class_slug: text_of("class_slug")?,
            goal: text_of("goal")?,
            revision: number_of("revision")?,
            status: RunStatus::parse(&text_of("status")?)?,
            best_score: value
                .get("best_score")
                .ok()
                .and_then(scalar_text)
                .and_then(|raw| raw.parse::<f64>().ok())
                .unwrap_or(0.0),
            lkg_round: value.get("lkg_round").ok().and_then(scalar_text).and_then(|raw| raw.parse::<u64>().ok()).unwrap_or(0),
            next_round: value.get("next_round").ok().and_then(scalar_text).and_then(|raw| raw.parse::<u64>().ok()).unwrap_or(1),
            routing_mode: value.get("routing_mode").ok().and_then(|item| item.text().ok()).unwrap_or("schedule").to_owned(),
            active_provider: value.get("active_provider").ok().and_then(|item| item.text().ok()).unwrap_or("").to_owned(),
            await_reason: value.get("await_reason").ok().and_then(|item| item.text().ok()).unwrap_or("").to_owned(),
            stop_reason: value.get("stop_reason").ok().and_then(|item| item.text().ok()).unwrap_or("").to_owned(),
            lkg_digest: value.get("lkg_digest").ok().and_then(|item| item.text().ok()).unwrap_or("").to_owned(),
            created_at: text_of("created_at")?,
            updated_at: text_of("updated_at")?,
        })
    }

    /// The state digest: the canonical SHA-256 of the header JSON. This is
    /// the token a caller echoes back on a later write to prove it saw the
    /// state it is writing against.
    pub fn state_digest(&self) -> String {
        crate::evidence_bundle::canonical_digest(&self.to_json())
    }
}

/// Format one score for the ledger and state: Rust's f64 Display round-trips
/// exactly, so the value survives a resume without drift.
pub fn format_score(score: f64) -> String {
    if score.is_finite() {
        format!("{score}")
    } else {
        "0".to_owned()
    }
}

/// Read `state.json`, or `None` when the run does not exist or its header
/// is unreadable.
pub fn read_state(root: &Path, run_id: &str) -> Option<RunHeader> {
    let value = super::read_json(&state_path(root, run_id))?;
    RunHeader::from_json(&value).ok()
}

/// Write `state.json` atomically. The caller has already bumped the revision.
pub fn write_state(root: &Path, header: &RunHeader) -> crate::Result<()> {
    let _write = write_lock();
    create_dir_all(&run_dir(root, &header.run_id))?;
    atomic_write_bytes_locked(&state_path(root, &header.run_id), header.to_json().string().as_bytes())
}

// ---------------------------------------------------------------------------
// The hash-chained ledger
// ---------------------------------------------------------------------------

/// The result of scanning one ledger: the parsed rows, the chain head, a
/// torn tail (an unparseable LAST line — a mid-write crash), and a corrupt
/// line (an unparseable line that is not the tail — a chain broken in the
/// middle, which writes refuse).
#[derive(Debug, Default)]
pub struct LedgerScan {
    pub rows: Vec<Json>,
    pub head: Option<String>,
    pub torn_tail: bool,
    pub corrupt_line: Option<usize>,
}

/// One row's shape: the chain fields, each of the type the chain requires.
/// A line that parses but carries the wrong shape is corrupt, not a row.
fn row_shape_ok(row: &Json) -> bool {
    let Obj(fields) = row else {
        return false;
    };
    let Some(seq) = fields.get("seq") else { return false };
    let Some(prev) = fields.get("prev_sha256") else { return false };
    let Some(at_ms) = fields.get("at_ms") else { return false };
    let Some(body) = fields.get("body") else { return false };
    let Some(digest) = fields.get("row_sha256") else { return false };
    matches!(
        (seq, prev, at_ms, body, digest),
        (Num(_), Str(_), Num(_), Obj(_), Str(_))
    )
}

/// Scan one ledger. Blank lines carry no row and are skipped; the sequence
/// counts non-empty lines only. A line over the byte bound is an error; a
/// line that will not parse is a torn tail at the end and a corrupt line
/// everywhere else.
pub fn scan_ledger(path: &Path) -> crate::Result<LedgerScan> {
    let mut scan = LedgerScan::default();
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
        if line.len() > MAX_LEDGER_LINE_BYTES {
            return Err(format!(
                "the ledger line at sequence {position} exceeds the {MAX_LEDGER_LINE_BYTES} byte line bound"
            ));
        }
        let parsed = crate::parse_within(line, MAX_LEDGER_LINE_BYTES)
            .ok()
            .filter(|value| row_shape_ok(value));
        match parsed {
            Some(value) => {
                if let Obj(fields) = &value {
                    if let Some(Str(digest)) = fields.get("row_sha256") {
                        scan.head = Some(digest.clone());
                    }
                }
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

/// The canonical digest of one row: the digest of the row with its own
/// `row_sha256` field removed. A verifier recomputes exactly this from the
/// stored bytes, so the digest cannot be restated by hand.
pub fn row_content_digest(row: &Json) -> crate::Result<String> {
    let Obj(fields) = row else {
        return Err("a ledger row is not an object".into());
    };
    let mut stripped: Vec<(&str, Json)> = Vec::new();
    for (key, value) in fields.ordered_pairs() {
        if key != "row_sha256" {
            stripped.push((key, value.clone()));
        }
    }
    Ok(crate::evidence_bundle::canonical_digest(&crate::obj(stripped)))
}

fn set_field(row: &mut Json, key: &str, value: Json) {
    if let Obj(fields) = row {
        fields.insert(key.to_owned(), value);
    }
}

/// The chain seed of one run: the SHA-256 of the run id, so the first row's
/// `prev_sha256` is pinned to the run itself and the chain is verifiable
/// from nothing.
pub fn ledger_seed(run_id: &str) -> String {
    crate::plist::sha256(run_id.as_bytes())
}

/// Append one round row to the ledger and return its `row_sha256`. The row
/// is built in the fixed chain shape — `seq`, `prev_sha256`, `at_ms`, the
/// caller's `body` object — then digested and written as one whole line,
/// flushed and synced, so a reader sees the complete line or nothing. The
/// append is refused when the chain is corrupt in the middle or a bound is
/// exceeded; a torn tail is quarantined first so the repair and the append
/// leave the ledger a clean chain.
pub fn append_ledger_row(path: &Path, run_id: &str, body: &Json) -> crate::Result<String> {
    let _write = write_lock();
    let mut scan = scan_ledger(path)?;
    if let Some(position) = scan.corrupt_line {
        return Err(format!(
            "{} carries a corrupt line at sequence {position}; the chain is refused until it is rewritten",
            path.display()
        ));
    }
    if scan.torn_tail {
        let torn = torn_tail_text(path)?;
        rewrite_ledger_locked(path, &scan.rows, Some(&torn))?;
        scan = scan_ledger(path)?;
        if let Some(position) = scan.corrupt_line {
            return Err(format!(
                "{} carries a corrupt line at sequence {position} after the torn-tail repair",
                path.display()
            ));
        }
    }
    let head = scan.head.clone().unwrap_or_else(|| ledger_seed(run_id));
    let seq = scan.rows.len() as u64 + 1;
    let row = crate::obj(vec![
        ("seq", Num(seq.to_string())),
        ("prev_sha256", Str(head)),
        ("at_ms", Num(super::now_ms().to_string())),
        ("body", body.clone()),
    ]);
    let digest = row_content_digest(&row)?;
    let mut line = row;
    set_field(&mut line, "row_sha256", Str(digest.clone()));
    let text = line.string();
    if text.len() > MAX_LEDGER_LINE_BYTES {
        return Err(format!(
            "the ledger line for sequence {seq} is {} bytes, over the {MAX_LEDGER_LINE_BYTES} byte line bound",
            text.len()
        ));
    }
    let current = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
    if current + text.len() as u64 + 1 > MAX_LEDGER_BYTES as u64 {
        return Err(format!(
            "appending sequence {seq} would take {} past the {MAX_LEDGER_BYTES} byte ledger bound",
            path.display()
        ));
    }
    create_dir_all(
        path.parent()
            .ok_or_else(|| format!("{} has no directory", path.display()))?,
    )?;
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| format!("{} could not be opened: {error}", path.display()))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.flush())
        .map_err(|error| format!("{} could not be appended: {error}", path.display()))?;
    drop(file);
    sync_data_best_effort(path);
    Ok(digest)
}

/// Best-effort `sync_data` on the ledger after an append. The file data is
/// durable on the next sync anyway; this only narrows the crash window.
fn sync_data_best_effort(path: &Path) {
    if let Ok(file) = std::fs::OpenOptions::new().read(true).open(path) {
        let _ = file.sync_data();
    }
}

fn torn_tail_text(path: &Path) -> crate::Result<String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("{} could not be read: {error}", path.display()))
        .map(|text| {
            let kept: Vec<&str> = text
                .split('\n')
                .map(|raw| raw.trim_end_matches('\r'))
                .filter(|line| !line.is_empty())
                .collect();
            let mut torn = String::new();
            for line in &kept {
                if crate::parse_within(line, MAX_LEDGER_LINE_BYTES)
                    .ok()
                    .is_none_or(|value| !row_shape_ok(&value))
                {
                    torn.push_str(line);
                    torn.push('\n');
                }
            }
            torn
        })
}

/// Rewrite the ledger from the valid rows alone, atomically, and — when a
/// torn tail is handed in — preserve the torn bytes in a quarantine sibling
/// `ledger.ndjson.torn.<pid>.<counter>` so a crash leaves evidence and never
/// silently drops a row. Returns the quarantine path when one was written.
fn rewrite_ledger_locked(
    path: &Path,
    rows: &[Json],
    torn: Option<&str>,
) -> crate::Result<Option<PathBuf>> {
    let mut quarantine = None;
    if let Some(torn_text) = torn.filter(|text| !text.is_empty()) {
        let target = format!("{}.torn.{}.{}", path.display(), std::process::id(), next_quarantine_slot());
        std::fs::write(&target, torn_text)
            .map_err(|error| format!("{target} could not be written: {error}"))?;
        quarantine = Some(PathBuf::from(target));
    }
    let mut joined = String::new();
    for row in rows {
        joined.push_str(&row.string());
        joined.push('\n');
    }
    atomic_write_bytes_locked(path, joined.as_bytes())?;
    Ok(quarantine)
}

static QUARANTINE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_quarantine_slot() -> u64 {
    use std::sync::atomic::Ordering;
    QUARANTINE_COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Quarantine the torn tail of `path` on resume: detect, preserve the torn
/// bytes in a quarantine sibling, rewrite the ledger from the valid rows
/// alone, and return the quarantine path when one was written. A ledger
/// with no torn tail is returned unchanged and nothing is written.
pub fn quarantine_torn_tail(path: &Path) -> crate::Result<Option<PathBuf>> {
    let _write = write_lock();
    let scan = scan_ledger(path)?;
    if let Some(position) = scan.corrupt_line {
        return Err(format!(
            "{} carries a corrupt line at sequence {position}; the chain is refused until it is rewritten",
            path.display()
        ));
    }
    if !scan.torn_tail {
        return Ok(None);
    }
    let torn = torn_tail_text(path)?;
    let quarantine = rewrite_ledger_locked(path, &scan.rows, Some(&torn))?;
    let repaired = scan_ledger(path)?;
    if let Some(position) = repaired.corrupt_line {
        return Err(format!(
            "{} carries a corrupt line at sequence {position} after the torn-tail repair",
            path.display()
        ));
    }
    Ok(quarantine)
}

/// Verify the whole chain of one ledger from its seed: every row digest
/// recomputed from the stored bytes, every `prev_sha256` linked to the row
/// before it, the first row linked to the run's seed. Returns the number of
/// rows verified. This is what `workshop_resume` runs before it continues.
pub fn verify_ledger_chain(path: &Path, run_id: &str) -> crate::Result<usize> {
    let scan = scan_ledger(path)?;
    if let Some(position) = scan.corrupt_line {
        return Err(format!(
            "{} carries a corrupt line at sequence {position}",
            path.display()
        ));
    }
    let mut expected_head = ledger_seed(run_id);
    for (index, row) in scan.rows.iter().enumerate() {
        let Obj(fields) = row else {
            return Err(format!("the ledger row at sequence {} is not an object", index + 1));
        };
        let stored_prev = fields
            .get("prev_sha256")
            .and_then(|value| value.text().ok())
            .unwrap_or("");
        if stored_prev != expected_head {
            return Err(format!(
                "the ledger row at sequence {} links prev_sha256 {} but the chain head is {}",
                index + 1,
                stored_prev,
                expected_head
            ));
        }
        let stored_digest = fields
            .get("row_sha256")
            .and_then(|value| value.text().ok())
            .unwrap_or("");
        let recomputed = row_content_digest(row)?;
        if stored_digest != recomputed {
            return Err(format!(
                "the ledger row at sequence {} carries row_sha256 {} but its bytes digest to {}",
                index + 1,
                stored_digest,
                recomputed
            ));
        }
        expected_head = stored_digest.to_owned();
    }
    Ok(scan.rows.len())
}

// ---------------------------------------------------------------------------
// Directory digests: the lkg verification token
// ---------------------------------------------------------------------------

/// The deterministic digest of one directory tree: the SHA-256 of the
/// canonical JSON of every file's relative path and content digest, sorted
/// by path. Two identical trees digest equal; a drifted tree does not. An
/// absent or empty tree digests to the empty string.
pub fn dir_digest(dir: &Path) -> crate::Result<String> {
    let mut entries: Vec<(String, String)> = Vec::new();
    collect_file_digests(dir, dir, &mut entries)?;
    entries.sort();
    if entries.is_empty() {
        return Ok(String::new());
    }
    let pairs: Vec<Json> = entries
        .iter()
        .map(|(path, digest)| {
            crate::obj(vec![("path", Str(path.clone())), ("sha256", Str(digest.clone()))])
        })
        .collect();
    Ok(crate::plist::sha256(
        crate::evidence_bundle::canonical_digest(&Arr(pairs)).as_bytes(),
    ))
}

fn collect_file_digests(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, String)>,
) -> crate::Result<()> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let read = match std::fs::read_dir(&current) {
            Ok(read) => read,
            Err(error) if dir == root && current == root && error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(());
            }
            Err(error) => {
                return Err(format!("{} could not be listed: {error}", current.display()));
            }
        };
        let mut children: Vec<std::fs::DirEntry> = read.flatten().collect();
        children.sort_by_key(|entry| entry.path());
        for entry in children {
            let path = entry.path();
            let meta = std::fs::metadata(&path)
                .map_err(|error| format!("{} could not be stat'ed: {error}", path.display()))?;
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let bytes = std::fs::read(&path)
                    .map_err(|error| format!("{} could not be read: {error}", path.display()))?;
                let relative = path
                    .strip_prefix(root)
                    .map(|rest| rest.display().to_string().replace('\\', "/"))
                    .unwrap_or_else(|_| path.display().to_string());
                out.push((relative, crate::plist::sha256(&bytes)));
            }
        }
    }
    Ok(())
}

/// The total size of one directory tree in bytes (files only). This is the
/// measured byte count the real `delta_c` is computed from.
pub fn dir_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&current) else { continue };
        for entry in read.flatten() {
            let path = entry.path();
            if let Ok(meta) = std::fs::metadata(&path) {
                if meta.is_dir() {
                    stack.push(path);
                } else if meta.is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    total
}

// ---------------------------------------------------------------------------
// Copy: candidate <-> lkg
// ---------------------------------------------------------------------------

/// Remove every entry inside `dir` (the directory itself survives).
pub fn clear_dir(dir: &Path) -> crate::Result<()> {
    if !dir.is_dir() {
        create_dir_all(dir)?;
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)
        .map_err(|error| format!("{} could not be listed: {error}", dir.display()))?
        .flatten()
    {
        let path = entry.path();
        let outcome = if path.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        outcome.map_err(|error| format!("{} could not be removed: {error}", path.display()))?;
    }
    Ok(())
}

/// Copy the tree at `from` over the tree at `to`, replacing it. Returns the
/// number of files copied. This is the candidate->lkg KEEP copy and the
/// lkg->candidate restore on REVERT and on resume.
pub fn copy_tree(from: &Path, to: &Path) -> crate::Result<usize> {
    clear_dir(to)?;
    if !from.is_dir() {
        return Ok(0);
    }
    let mut copied = 0usize;
    let mut stack = vec![(from.to_path_buf(), to.to_path_buf())];
    while let Some((source, target)) = stack.pop() {
        let read = std::fs::read_dir(&source)
            .map_err(|error| format!("{} could not be listed: {error}", source.display()))?;
        create_dir_all(&target)?;
        for entry in read.flatten() {
            let source_path = entry.path();
            let target_path = target.join(entry.file_name());
            if source_path.is_dir() {
                stack.push((source_path, target_path));
            } else if source_path.is_file() {
                std::fs::copy(&source_path, &target_path).map_err(|error| {
                    format!("{} could not be copied to {}: {error}", source_path.display(), target_path.display())
                })?;
                copied += 1;
            }
        }
    }
    Ok(copied)
}

// ---------------------------------------------------------------------------
// Fixtures, the STOP sentinel, the routing config
// ---------------------------------------------------------------------------

/// Store one sanitized fixture under the run's fixtures directory and
/// return its id. The id is the content digest prefix, so re-ingesting the
/// same bytes is idempotent.
pub fn store_fixture(root: &Path, run_id: &str, fixture_id: &str, bytes: &[u8]) -> crate::Result<()> {
    let directory = fixtures_dir(root, run_id);
    create_dir_all(&directory)?;
    atomic_write_bytes(&directory.join(format!("{fixture_id}.json")), bytes)
}

/// Write the STOP sentinel atomically. Any active loop checks for it and
/// exits cleanly at the end of the current step.
pub fn write_stop(root: &Path, run_id: &str) -> crate::Result<()> {
    let _write = write_lock();
    create_dir_all(&run_dir(root, run_id))?;
    atomic_write_bytes_locked(
        &stop_path(root, run_id),
        format!("{}\n", crate::study::provenance::utc_timestamp()).as_bytes(),
    )
}

pub fn stop_sentinel_present(root: &Path, run_id: &str) -> bool {
    stop_path(root, run_id).is_file()
}

/// Read the run's optional `llm_routing.json` (env var NAMES only — the
/// config never carries a secret value).
pub fn read_routing_config(root: &Path) -> Option<Json> {
    super::read_json(&routing_config_path(root))
}

// ---------------------------------------------------------------------------
// Proposal memory
// ---------------------------------------------------------------------------

/// Read `proposal_memory.json` as the empty shape when absent.
pub fn read_proposal_memory(root: &Path) -> Json {
    super::read_json(&proposal_memory_path(root)).unwrap_or_else(|| Obj(crate::JsonObject::new()))
}

fn memory_key(class_slug: &str, pattern: &str) -> String {
    format!("{class_slug}\u{1f}{pattern}")
}

/// Record one round outcome in the proposal memory: the per-(class,
/// pattern) counters `{accepted, rejected, undone, last_reason,
/// last_round}`. The write is atomic and under the shared write lock.
pub fn record_outcome(root: &Path, class_slug: &str, pattern: &str, outcome: &str, reason: &str, round: u64) -> crate::Result<()> {
    let _write = write_lock();
    ensure_layout(root)?;
    let mut memory = match read_proposal_memory(root) {
        Obj(value) => value,
        other => {
            return Err(format!(
                "proposal memory is {} where an object was required",
                describe(&other)
            ))
        }
    };
    let key = memory_key(class_slug, pattern);
    let mut record = match memory.get(&key) {
        Some(Json::Obj(fields)) => Obj(fields.clone()),
        _ => {
            let mut fresh = crate::JsonObject::new();
            fresh.insert("accepted".to_owned(), Num("0".to_owned()));
            fresh.insert("rejected".to_owned(), Num("0".to_owned()));
            fresh.insert("undone".to_owned(), Num("0".to_owned()));
            fresh.insert("last_reason".to_owned(), Str(String::new()));
            fresh.insert("last_round".to_owned(), Num("0".to_owned()));
            Obj(fresh)
        }
    };
    bump_counter(&mut record, outcome);
    set_field(&mut record, "last_reason", Str(reason.to_owned()));
    set_field(&mut record, "last_round", Num(round.to_string()));
    memory.insert(key, record);
    atomic_write_bytes_locked(&proposal_memory_path(root), Obj(memory).string().as_bytes())
}

fn bump_counter(record: &mut Json, outcome: &str) {
    let field = match outcome {
        "accepted" => "accepted",
        "rejected" => "rejected",
        "undone" => "undone",
        _ => return,
    };
    if let Obj(fields) = record {
        let current = fields
            .get(field)
            .and_then(scalar_text)
            .and_then(|raw| raw.parse::<u64>().ok())
            .unwrap_or(0);
        fields.insert(field.to_owned(), Num((current + 1).to_string()));
    }
}

/// The summary `workshop_status` reports: per-key accepted/rejected counts
/// and the last reason, bounded to the ten most recently touched keys.
pub fn proposal_memory_summary(root: &Path) -> Json {
    let memory = read_proposal_memory(root);
    let Obj(fields) = &memory else {
        return Arr(Vec::new());
    };
    let mut rows: Vec<(u64, Json)> = Vec::new();
    for (key, record) in fields.ordered_pairs() {
        let (class_slug, pattern) = key
            .split_once('\u{1f}')
            .unwrap_or((key, ""));
        let round = record
            .get("last_round")
            .ok()
            .and_then(scalar_text)
            .and_then(|raw| raw.parse::<u64>().ok())
            .unwrap_or(0);
        rows.push((
            round,
            crate::obj(vec![
                ("class_slug", Str(class_slug.to_owned())),
                ("pattern", Str(pattern.to_owned())),
                ("accepted", record.get("accepted").cloned().unwrap_or(Num("0".to_owned()))),
                ("rejected", record.get("rejected").cloned().unwrap_or(Num("0".to_owned()))),
                ("undone", record.get("undone").cloned().unwrap_or(Num("0".to_owned()))),
                ("last_reason", record.get("last_reason").cloned().unwrap_or(Str(String::new()))),
                ("last_round", record.get("last_round").cloned().unwrap_or(Num("0".to_owned()))),
            ]),
        ));
    }
    rows.sort_by(|left, right| right.0.cmp(&left.0));
    Arr(rows.into_iter().take(10).map(|(_, row)| row).collect())
}

// ---------------------------------------------------------------------------
// Repair rules
// ---------------------------------------------------------------------------

/// One ranked repair/strategy rule. Rules are demoted on measured failure
/// and promoted on measured success; the engine picks the highest-ranked
/// rule it has not already tried at the current score level.
#[derive(Clone, Debug)]
pub struct RepairRule {
    pub rule: String,
    pub weight: i64,
    pub failures: u64,
}

/// The built-in ranked strategy catalog, seeded into `repair_rules.json`
/// on first use. Ordered by the default weight: contract tightening first,
/// honest failure paths second, simplification third, regeneration fourth,
/// evidence request last.
pub fn default_repair_rules() -> Vec<RepairRule> {
    vec![
        RepairRule { rule: "tighten the harness contract: parameters, types, defaults and the required call sequence in usage.md".to_owned(), weight: 5, failures: 0 },
        RepairRule { rule: "make every negative fixture fail honestly: structured JSON error, non-zero exit, no panic".to_owned(), weight: 4, failures: 0 },
        RepairRule { rule: "simplify the candidate: one transport path, one frame decoder, fewer types".to_owned(), weight: 3, failures: 0 },
        RepairRule { rule: "regenerate the candidate from the blueprint discovery signature".to_owned(), weight: 2, failures: 0 },
        RepairRule { rule: "request the missing wire evidence and transition to awaiting_capture".to_owned(), weight: 1, failures: 0 },
    ]
}

pub fn read_repair_rules(root: &Path) -> Vec<RepairRule> {
    let Some(value) = super::read_json(&repair_rules_path(root)) else {
        return default_repair_rules();
    };
    let Json::Arr(items) = &value else {
        return default_repair_rules();
    };
    let mut rules: Vec<RepairRule> = items
        .iter()
        .filter_map(|item| {
            let rule = item.get("rule").ok().and_then(|value| value.text().ok())?.to_owned();
            let weight = item
                .get("weight")
                .ok()
                .and_then(scalar_text)
                .and_then(|raw| raw.parse::<i64>().ok())
                .unwrap_or(0);
            let failures = item
                .get("failures")
                .ok()
                .and_then(scalar_text)
                .and_then(|raw| raw.parse::<u64>().ok())
                .unwrap_or(0);
            Some(RepairRule { rule, weight, failures })
        })
        .collect();
    if rules.is_empty() {
        return default_repair_rules();
    }
    rules.sort_by(|left, right| right.weight.cmp(&left.weight));
    rules
}

pub fn write_repair_rules(root: &Path, rules: &[RepairRule]) -> crate::Result<()> {
    let _write = write_lock();
    ensure_layout(root)?;
    let rows: Vec<Json> = rules
        .iter()
        .map(|rule| {
            crate::obj(vec![
                ("rule", Str(rule.rule.clone())),
                ("weight", Num(rule.weight.to_string())),
                ("failures", Num(rule.failures.to_string())),
            ])
        })
        .collect();
    let mut sorted = rows.clone();
    sorted.sort_by(|left, right| {
        let weight_of = |row: &Json| {
            row.get("weight")
                .ok()
                .and_then(scalar_text)
                .and_then(|raw| raw.parse::<i64>().ok())
                .unwrap_or(0)
        };
        weight_of(right).cmp(&weight_of(left))
    });
    // The write lock is already held above, so this takes the locked
    // variant: the mutex is not reentrant and the locking variant would
    // deadlock the round loop on the very first keep decision.
    atomic_write_bytes_locked(&repair_rules_path(root), Arr(sorted).string().as_bytes())
}

/// Demote one rule after a measured failure: its weight drops by one and
/// its failure count rises. A rule at weight zero stays in the file for the
/// record but is never picked again ahead of a heavier rule.
pub fn demote_rule(root: &Path, rule: &str) -> crate::Result<()> {
    let mut rules = read_repair_rules(root);
    if let Some(found) = rules.iter_mut().find(|item| item.rule == rule) {
        found.weight -= 1;
        found.failures += 1;
    } else {
        rules.push(RepairRule { rule: rule.to_owned(), weight: 0, failures: 1 });
    }
    write_repair_rules(root, &rules)
}

/// Promote one rule after a measured success: its weight rises by one.
pub fn promote_rule(root: &Path, rule: &str) -> crate::Result<()> {
    let mut rules = read_repair_rules(root);
    if let Some(found) = rules.iter_mut().find(|item| item.rule == rule) {
        found.weight += 1;
    } else {
        rules.push(RepairRule { rule: rule.to_owned(), weight: 1, failures: 0 });
    }
    write_repair_rules(root, &rules)
}

fn describe(value: &Json) -> &'static str {
    match value {
        crate::Json::Null => "null",
        crate::Json::Bool(_) => "a boolean",
        crate::Json::Num(_) => "a number",
        crate::Json::Str(_) => "text",
        crate::Json::Arr(_) => "an array",
        crate::Json::Obj(_) => "an object",
    }
}

/// Build an object from owned string keys (the crate-root `obj` takes
/// `&'static str` pairs; the memory and rules code builds keys at runtime).
pub fn owned_object(fields: Vec<(String, Json)>) -> Json {
    Obj(fields.into_iter().collect())
}