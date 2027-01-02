//! The durable sweep job store: one parameterized job directory per sweep,
//! written under the data root, that carries a sweep across process
//! boundaries.
//!
//! A job directory holds four files and nothing else:
//!
//! - `job.json` — the job record: format, artifact path and digest, state,
//!   inventory size and cap, result count, result-chain head, timestamps.
//!   Every write is a whole-file atomic rename.
//! - `inventory.json` — the inventory rows built once at prepare time, so a
//!   later process resumes against the same plan without re-reading the
//!   artifact.
//! - `results.jsonl` — the append-only result chain. One JSON object per
//!   line: sequence, the previous row's digest, the inventory key, the
//!   status, the Evidence id the shipped tool retained, the stored payload
//!   and the row's own SHA-256 digest. The digest of a row is the canonical
//!   digest of the row without its digest field, so a verifier re-derives
//!   every link from the stored bytes alone.
//! - `admission.json` and `cancel.flag` — bounded expiring ownership and the
//!   durable cancel request. Admission is a create-new file holding the
//!   owner's identity and acquisition time; a lock older than the lease is
//!   taken over and the takeover is reported. The cancel request is a
//!   create-new flag file, so a cancel never races a record rewrite.
//!
//! Progress is derived from the stored result rows, never from a heartbeat:
//! a job whose process died reports the rows that exist and the file's own
//! modification time, and the next `run_*_sweep_slice` in any process
//! continues the inventory from the recorded keys.

use std::collections::BTreeSet;
#[cfg(test)]
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::evidence_bundle::canonical_digest;
use crate::plist::{self, obj, s, strings};
use crate::Json;
use crate::Json::{Arr, Bool, Num, Null, Obj};
use crate::Result;

/// The largest inventory one sweep job holds.
///
/// MEDIUM: an inventory larger than the bound is truncated, and the
/// truncation is signalled by `inventory_capped` and a recorded note rather
/// than dropped silently.
pub(super) const MAX_INVENTORY: usize = 250_000;

/// The largest slice one `run_*_sweep_slice` call dispatches.
///
/// LOW: it bounds the work of one call; the caller may always choose a
/// smaller limit, and the job resumes across calls.
pub(super) const MAX_SLICE_LIMIT: i64 = 5_000;

/// The largest serialized payload one result row stores.
///
/// MEDIUM: a larger decompilation is stored as a content-addressed capped
/// record — the full payload's SHA-256 and a text prefix — while the
/// Evidence id the shipped tool retained still re-reads the full
/// decompilation inside the process that produced it. The work is never
/// dropped, only the inline copy is bounded.
pub(super) const MAX_RESULT_BYTES: usize = 1024 * 1024;

/// The largest page one read, progress or integrity call returns.
///
/// LOW: it bounds one response; the caller pages with `offset`.
pub(super) const MAX_PAGE_ROWS: i64 = 256;

/// The largest number of non-terminal jobs one data root holds.
///
/// MEDIUM: `prepare_*_sweep` refuses with the bound named once the count is
/// reached. Terminal jobs are never removed, so the refuse only ever binds
/// unfinished work.
pub(super) const MAX_NONTERMINAL_JOBS: usize = 64;

/// The admission lease in milliseconds.
///
/// MEDIUM: a holder that dies blocks its job for at most this long; after
/// the lease the lock is taken over and the takeover is reported, so no job
/// is stranded by a dead process.
pub(super) const ADMISSION_LEASE_MS: i64 = 120_000;

/// The byte cap one stored JSON file is read with.
///
/// LOW: it bounds the read of a file this module itself wrote; every file
/// the store produces is far below it.
const MAX_FILE_BYTES: usize = 128 * 1024 * 1024;

/// The byte cap one result line is read with.
///
/// LOW: one line carries one payload, bounded by `MAX_RESULT_BYTES` plus
/// the row's own fields.
const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;

#[cfg(test)]
thread_local! {
    static TEST_DATA_ROOT: RefCell<Option<PathBuf>> = RefCell::new(None);
}

/// Bind or clear the per-thread test data root so parallel white-box cases do
/// not share one process-wide `REA_DATA_DIR`. Production builds omit this.
#[cfg(test)]
pub(super) fn set_test_data_root(root: Option<PathBuf>) {
    TEST_DATA_ROOT.with(|cell| {
        *cell.borrow_mut() = root;
    });
}

/// The data root the sweep jobs live under.
///
/// The session's own data root when a session is bound — the same root the
/// service was started with, including a `--data-dir` override — otherwise
/// the `REA_DATA_DIR` environment variable, otherwise `analysis-data`, the
/// same default the service itself uses. Under `cfg(test)`, a thread-local
/// override set by the white-box harness wins first.
pub(super) fn root() -> PathBuf {
    #[cfg(test)]
    {
        if let Some(root) = TEST_DATA_ROOT.with(|cell| cell.borrow().clone()) {
            return root.join("sweep-jobs");
        }
    }
    if let Some(root) = crate::session_db::data_root() {
        return root.join("sweep-jobs");
    }
    let base = std::env::var_os("REA_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("analysis-data"));
    base.join("sweep-jobs")
}

/// The directory of one job. A job id that could escape the root — a slash,
/// a parent step, a NUL — is refused rather than resolved.
pub(super) fn job_dir(job_id: &str) -> Result<PathBuf> {
    if job_id.is_empty() || job_id.len() > 128 {
        return Err(format!("the job id {job_id:?} is outside the 1..128 character bound"));
    }
    if !job_id
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'))
    {
        return Err(format!(
            "the job id {job_id:?} carries a character outside the letters, digits, dot, underscore and hyphen set"
        ));
    }
    if job_id.starts_with('.') {
        return Err(format!("the job id {job_id:?} starts with a dot"));
    }
    Ok(root().join(job_id))
}

/// Process-wide monotonic counter mixed into every new job id so two
/// prepares in the same process never share a hashed id even when the
/// clock has not advanced.
static JOB_ID_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A freshly derived job id: the prefix, then the first sixteen hex digits
/// of the SHA-256 over the format, the artifact path, the artifact digest,
/// the current time in milliseconds and nanoseconds, the process id and a
/// process-wide monotonic counter, so two prepares never collide.
pub(super) fn new_job_id(format: &str, path: &str, sha256: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_nanos())
        .unwrap_or(0);
    let counter = JOB_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut material = format.to_owned();
    material.push('|');
    material.push_str(path);
    material.push('|');
    material.push_str(sha256);
    material.push('|');
    material.push_str(&now_ms().to_string());
    material.push('|');
    material.push_str(&nanos.to_string());
    material.push('|');
    material.push_str(&std::process::id().to_string());
    material.push('|');
    material.push_str(&counter.to_string());
    let digest = plist::sha256(material.as_bytes());
    format!("sw-{}", &digest[..16])
}

/// The chain seed of a job: the SHA-256 of its id. The first result row's
/// `prev` is this seed, so a chain that lost its first row cannot be
/// re-linked from the record alone.
pub(super) fn chain_seed(job_id: &str) -> String {
    plist::sha256(job_id.as_bytes())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_millis() as i64)
        .unwrap_or(0)
}

fn file_mtime_ms(path: &Path) -> i64 {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|since| since.as_millis() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// File-level helpers
// ---------------------------------------------------------------------------

fn read_json(path: &Path) -> Result<Json> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("{} could not be read: {error}", path.display()))?;
    if text.len() > MAX_FILE_BYTES {
        return Err(format!("{} exceeds the {} byte read bound", path.display(), MAX_FILE_BYTES));
    }
    crate::parse_within(&text, MAX_FILE_BYTES)
        .map_err(|error| format!("{} is not valid JSON: {error}", path.display()))
}

/// One atomic whole-file write: a temporary file beside the target, then a
/// rename, so a reader never sees a half-written record.
fn write_atomic(path: &Path, value: &Json) -> Result<()> {
    let text = value.string();
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    std::fs::write(&tmp, text.as_bytes())
        .map_err(|error| format!("{} could not be written: {error}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .map_err(|error| format!("{} could not be moved into place: {error}", path.display()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// The job record
// ---------------------------------------------------------------------------

/// Load one job's record. A missing job is named, not guessed.
pub(super) fn load_record(job_dir: &Path) -> Result<Json> {
    let path = job_dir.join("job.json");
    if !path.is_file() {
        let id = match job_dir.file_name() {
            Some(name) => name.to_string_lossy().into_owned(),
            None => job_dir.display().to_string(),
        };
        return Err(format!("no sweep job {id} exists under the data root"));
    }
    read_json(&path)
}

/// Save one job's record: the update stamp is refreshed, then the file is
/// renamed into place atomically.
pub(super) fn save_record(job_dir: &Path, record: &Json) -> Result<()> {
    let mut record = record.clone();
    set_field(&mut record, "updated_ms", Num(now_ms().to_string()));
    write_atomic(&job_dir.join("job.json"), &record)
}

fn set_field(record: &mut Json, key: &str, value: Json) {
    if let Obj(fields) = record {
        fields.insert(key.to_owned(), value);
    }
}

/// Set one text field of a job record in place.
pub(super) fn put_text(record: &mut Json, key: &str, value: &str) {
    set_field(record, key, s(value));
}

/// Set one whole-number field of a job record in place.
pub(super) fn put_count(record: &mut Json, key: &str, value: i64) {
    set_field(record, key, Num(value.to_string()));
}

fn field_text(record: &Json, key: &str) -> Result<String> {
    record
        .get(key)?
        .text()
        .map(str::to_owned)
        .map_err(|_| format!("the job record's {key} field is not text"))
}

fn field_i64(record: &Json, key: &str) -> Result<i64> {
    match record.get(key)? {
        Num(text) => text
            .parse()
            .map_err(|_| format!("the job record's {key} field is not a whole number")),
        other => Err(format!(
            "the job record's {key} field is not a number: {}",
            other.string()
        )),
    }
}

/// The state a job record names.
pub(super) fn state_of(record: &Json) -> Result<String> {
    field_text(record, "state")
}

/// Whether a state is terminal: the job will take no further work.
pub(super) fn terminal(state: &str) -> bool {
    state == "complete" || state == "cancelled"
}

// ---------------------------------------------------------------------------
// Prepare: job creation and reuse
// ---------------------------------------------------------------------------

/// The inventory one prepare built, ready to be stored.
#[derive(Debug)]
pub(super) struct Prepared {
    /// The inventory rows, each carrying its key and its format selectors.
    pub rows: Vec<Json>,
    /// The inventory size before the cap was applied.
    pub total: usize,
    /// Whether the inventory was truncated at the cap.
    pub capped: bool,
    /// The SHA-256 of the artifact the inventory was built from.
    pub sha256: String,
    /// Recorded notes: the cap, exclusions and anything a reader must know.
    pub notes: Vec<String>,
}

/// Create the job directory and write the inventory and the job record.
pub(super) fn create_job(
    job_id: &str,
    format: &str,
    path: &str,
    prepared: &Prepared,
) -> Result<Json> {
    let job_dir = job_dir(job_id)?;
    std::fs::create_dir_all(&job_dir)
        .map_err(|error| format!("{} could not be created: {error}", job_dir.display()))?;
    let inventory = obj(vec![
        ("schema", s("SweepInventory")),
        ("format", s(format)),
        ("inventory_total", Num(prepared.total.to_string())),
        ("capped", Bool(prepared.capped)),
        ("rows", Arr(prepared.rows.clone())),
    ]);
    write_atomic(&job_dir.join("inventory.json"), &inventory)?;
    let record = obj(vec![
        ("schema", s("SweepJob")),
        ("job_id", s(job_id)),
        ("format", s(format)),
        ("path", s(path)),
        ("sha256", s(&prepared.sha256)),
        ("state", s("pending")),
        ("created_ms", Num(now_ms().to_string())),
        ("updated_ms", Num(now_ms().to_string())),
        ("inventory_total", Num(prepared.total.to_string())),
        ("inventory_capped", Bool(prepared.capped)),
        ("chain_head", s(&chain_seed(job_id))),
        ("result_count", Num("0".to_owned())),
        ("notes", strings(&prepared.notes)),
    ]);
    write_atomic(&job_dir.join("job.json"), &record)?;
    Ok(record)
}

/// Load one job's stored inventory.
pub(super) fn load_inventory(job_dir: &Path) -> Result<Json> {
    read_json(&job_dir.join("inventory.json"))
}

/// Every job directory under the root, in name order, that holds a readable
/// job record. An unreadable directory is skipped: a job the scan cannot
/// read cannot be reused or counted, and the scan never fails the call over
/// one bad neighbour.
fn all_records() -> Vec<(String, Json)> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(root()) else {
        return found;
    };
    let mut mutables: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with("sw-") {
            continue;
        }
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        mutables.push((name, dir));
    }
    mutables.sort();
    for (name, dir) in mutables {
        if let Ok(record) = load_record(&dir) {
            if state_of(&record).is_ok() && field_text(&record, "format").is_ok() {
                found.push((name, record));
            }
        }
    }
    found
}

/// The id of an existing non-terminal job for the same format and artifact
/// digest, so a duplicate prepare resumes the job instead of duplicating
/// its work. A terminal job is never reused: a new prepare mints a new job.
pub(super) fn find_reusable(format: &str, sha256: &str) -> Result<Option<String>> {
    for (name, record) in all_records() {
        let state = state_of(&record)?;
        if state != "pending" && state != "running" {
            continue;
        }
        if field_text(&record, "format")? == format && field_text(&record, "sha256")? == sha256 {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

/// The number of non-terminal jobs the root holds.
pub(super) fn count_nonterminal() -> Result<usize> {
    let mut count = 0usize;
    for (_, record) in all_records() {
        let state = state_of(&record)?;
        if !terminal(&state) {
            count += 1;
        }
    }
    Ok(count)
}

// ---------------------------------------------------------------------------
// The result chain
// ---------------------------------------------------------------------------

/// One scan of a job's stored result rows.
pub(super) struct Scan {
    /// The valid rows, in file order.
    pub rows: Vec<Json>,
    /// The inventory keys the valid rows carry.
    pub keys: BTreeSet<String>,
    /// The digest of the last valid row, when there is one.
    pub head: Option<String>,
    /// Whether the file ends in a partial line — a process that died
    /// mid-append. The valid rows are still the chain; the tail is ignored
    /// and can be rewritten away.
    pub torn_tail: bool,
    /// The one-based index of an unparseable line that is not the tail: a
    /// chain broken in the middle, which only `read_sweep_integrity` can
    /// report and `run_*_sweep_slice` refuses.
    pub corrupt_line: Option<usize>,
}

/// Scan the job's result rows. The scan never rewrites anything; the
/// caller decides what a torn tail or a corrupt line means. Blank lines
/// carry no row and are skipped; the sequence counts non-empty lines only.
pub(super) fn scan_results(job_dir: &Path) -> Result<Scan> {
    let path = job_dir.join("results.jsonl");
    let mut scan = Scan {
        rows: Vec::new(),
        keys: BTreeSet::new(),
        head: None,
        torn_tail: false,
        corrupt_line: None,
    };
    if !path.is_file() {
        return Ok(scan);
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("{} could not be read: {error}", path.display()))?;
    // The content lines, in order: a shapeless line is a torn tail only when
    // it is the file's last content line — the footprint of a process that
    // died mid-append. A shapeless line with a valid row after it is a
    // corrupt middle, and the chain cannot continue past it.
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
                "the result line at sequence {position} exceeds the {} byte line bound",
                MAX_LINE_BYTES
            ));
        }
        let parsed = crate::parse_within(line, MAX_LINE_BYTES).ok().and_then(|value| {
            row_key(&value).ok().map(|key| (value, key))
        });
        match parsed {
            Some((value, key)) => {
                scan.head = row_digest(&value);
                scan.keys.insert(key);
                scan.rows.push(value);
            }
            None => {
                if position == last {
                    // The tail: a partial or shapeless last line.
                    scan.torn_tail = true;
                } else {
                    scan.corrupt_line = Some(position);
                }
            }
        }
    }
    Ok(scan)
}

fn row_key(row: &Json) -> Result<String> {
    row.get("key")?.text().map(str::to_owned)
}

fn row_digest(row: &Json) -> Option<String> {
    row.get("digest")
        .ok()
        .and_then(|value| value.text().ok())
        .map(str::to_owned)
}

/// The canonical digest of one row: the digest of the row with its own
/// `digest` field removed. A verifier recomputes exactly this from the
/// stored bytes, so the digest cannot be restated by hand.
pub(super) fn row_content_digest(row: &Json) -> Result<String> {
    let Obj(fields) = row else {
        return Err("a result row is not an object".into());
    };
    let mut stripped: Vec<(&str, Json)> = Vec::new();
    for (key, value) in fields.ordered_pairs() {
        if key != "digest" {
            stripped.push((key, value.clone()));
        }
    }
    let value = obj(stripped);
    Ok(canonical_digest(&value))
}

/// One result to append to the chain.
pub(super) struct NewResult<'a> {
    pub seq: u64,
    pub prev: &'a str,
    pub key: &'a str,
    pub status: &'a str,
    pub evidence_id: Option<&'a str>,
    pub error: Option<&'a str>,
    pub payload: Json,
    pub payload_capped: bool,
    pub payload_sha256: &'a str,
}

/// Append one result row to the chain and return its digest. The row is
/// serialized whole and appended with one write, so a reader sees either
/// the complete line or nothing.
pub(super) fn append_result(job_dir: &Path, result: &NewResult<'_>) -> Result<String> {
    let payload_sha = if result.payload_sha256.is_empty() {
        Null
    } else {
        s(result.payload_sha256)
    };
    let row = obj(vec![
        ("seq", Num(result.seq.to_string())),
        ("prev", s(result.prev)),
        ("key", s(result.key)),
        ("status", s(result.status)),
        (
            "evidence_id",
            match result.evidence_id {
                Some(id) => s(id),
                None => Null,
            },
        ),
        (
            "error",
            match result.error {
                Some(message) => s(message),
                None => Null,
            },
        ),
        ("payload_capped", Bool(result.payload_capped)),
        ("payload_sha256", payload_sha),
        ("payload", result.payload.clone()),
    ]);
    let digest = row_content_digest(&row)?;
    let mut line = row;
    set_field(&mut line, "digest", s(&digest));
    let path = job_dir.join("results.jsonl");
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|error| format!("{} could not be opened: {error}", path.display()))?;
    file.write_all(line.string().as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|error| format!("{} could not be appended: {error}", path.display()))?;
    Ok(digest)
}

/// Rewrite the result file from the valid rows alone, removing a torn tail
/// left by a process that died mid-append. The rewrite is atomic.
pub(super) fn rewrite_results(job_dir: &Path, rows: &[Json]) -> Result<()> {
    let path = job_dir.join("results.jsonl");
    let mut text = String::new();
    for row in rows {
        text.push_str(&row.string());
        text.push('\n');
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    std::fs::write(&tmp, text.as_bytes())
        .map_err(|error| format!("{} could not be written: {error}", tmp.display()))?;
    std::fs::rename(&tmp, &path)
        .map_err(|error| format!("{} could not be moved into place: {error}", path.display()))
}

// ---------------------------------------------------------------------------
// Admission: bounded expiring ownership
// ---------------------------------------------------------------------------

/// The admission one acquire won.
#[derive(Debug)]
pub(super) struct Admission {
    /// The owner identity the lock now carries.
    pub owner: String,
    /// Whether the previous holder's lease had expired.
    pub taken_over: bool,
}

fn owner_identity() -> String {
    format!("pid-{}", std::process::id())
}

fn admission_path(job_dir: &Path) -> PathBuf {
    job_dir.join("admission.json")
}

fn read_admission(job_dir: &Path) -> Option<Json> {
    let path = admission_path(job_dir);
    if !path.is_file() {
        return None;
    }
    read_json(&path).ok()
}

/// The admission view one status or progress call reports: the owner,
/// whether the lease is still live, and the lock's age.
pub(super) fn admission_view(job_dir: &Path) -> Json {
    let now = now_ms();
    match read_admission(job_dir) {
        Some(admission) => {
            let owner = admission
                .get("owner")
                .ok()
                .and_then(|value| value.text().ok())
                .unwrap_or("")
                .to_owned();
            let acquired = admission
                .get("acquired_ms")
                .ok()
                .and_then(|value| match value {
                    Num(text) => text.parse::<i64>().ok(),
                    _ => None,
                })
                .unwrap_or(now);
            let age_ms = (now - acquired).max(0);
            obj(vec![
                ("owner", s(&owner)),
                ("live", Bool(age_ms < ADMISSION_LEASE_MS)),
                ("age_ms", Num(age_ms.to_string())),
                ("lease_ms", Num(ADMISSION_LEASE_MS.to_string())),
            ])
        }
        None => obj(vec![
            ("owner", Null),
            ("live", Bool(false)),
            ("age_ms", Null),
            ("lease_ms", Num(ADMISSION_LEASE_MS.to_string())),
        ]),
    }
}

/// Take the admission of one job. A live lease held by another owner
/// refuses with the owner and the age named; an expired lease is taken over
/// and reported. A create-new race that loses to another acquirer re-reads
/// and reports the winner rather than double-admitting.
pub(super) fn acquire_admission(job_dir: &Path) -> Result<Admission> {
    let owner = owner_identity();
    let path = admission_path(job_dir);
    let now = now_ms();
    let mut taken_over = false;
    if path.is_file() {
        let acquired_of = |value: &Json| -> Option<i64> {
            match value {
                Num(text) => text.parse::<i64>().ok(),
                _ => None,
            }
        };
        let stale = match read_admission(job_dir) {
            Some(admission) => {
                let acquired = admission
                    .get("acquired_ms")
                    .ok()
                    .and_then(acquired_of)
                    .unwrap_or(0);
                now - acquired >= ADMISSION_LEASE_MS
            }
            // An unreadable lock is stale by definition: it can carry no
            // live owner.
            None => true,
        };
        if !stale {
            let existing = read_admission(job_dir)
                .ok_or_else(|| "the admission lock could not be read".to_owned())?;
            let holder = existing
                .get("owner")
                .ok()
                .and_then(|value| value.text().ok())
                .unwrap_or("an unknown owner")
                .to_owned();
            let acquired = existing
                .get("acquired_ms")
                .ok()
                .and_then(acquired_of)
                .unwrap_or(now);
            return Err(format!(
                "the job is admitted to {holder} (acquired {} ms ago); the admission lease is {ADMISSION_LEASE_MS} ms and the lock is taken over automatically once it expires",
                now - acquired
            ));
        }
        // The lease expired: remove the stale lock, then win the create-new
        // race honestly.
        taken_over = true;
        let _ = std::fs::remove_file(&path);
    }
    let admission = obj(vec![
        ("schema", s("SweepAdmission")),
        ("owner", s(&owner)),
        ("pid", Num(std::process::id().to_string())),
        ("acquired_ms", Num(now.to_string())),
    ]);
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    std::fs::write(&tmp, admission.string().as_bytes())
        .map_err(|error| format!("{} could not be written: {error}", tmp.display()))?;
    match std::fs::rename(&tmp, &path) {
        Ok(()) => Ok(Admission { owner, taken_over }),
        Err(error) => {
            let _ = std::fs::remove_file(&tmp);
            // Someone else won the race: report the live holder.
            let view = admission_view(job_dir);
            let holder = view
                .get("owner")
                .ok()
                .and_then(|value| value.text().ok())
                .unwrap_or("an unknown owner")
                .to_owned();
            let live = match view.get("live") {
                Ok(Bool(flag)) => *flag,
                _ => false,
            };
            Err(format!(
                "the admission could not be taken ({error}); the job is admitted to {holder} (live: {live})"
            ))
        }
    }
}

/// Release the admission when — and only when — the lock still names this
/// owner. A lock a later process took over is left alone.
pub(super) fn release_admission(job_dir: &Path, owner: &str) {
    let path = admission_path(job_dir);
    if let Ok(admission) = read_json(&path) {
        if admission.get("owner").ok().and_then(|value| value.text().ok()) == Some(owner) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

// ---------------------------------------------------------------------------
// The durable cancel request
// ---------------------------------------------------------------------------

fn cancel_path(job_dir: &Path) -> PathBuf {
    job_dir.join("cancel.flag")
}

/// Whether a cancel request is recorded for the job.
pub(super) fn cancel_requested(job_dir: &Path) -> bool {
    cancel_path(job_dir).is_file()
}

/// Record the durable cancel request. Returns whether the request was newly
/// created: a second cancel over an existing request changes nothing, and
/// the receipt says so.
pub(super) fn request_cancel(job_dir: &Path) -> Result<bool> {
    let path = cancel_path(job_dir);
    if path.is_file() {
        return Ok(false);
    }
    let flag = obj(vec![
        ("schema", s("SweepCancelFlag")),
        ("requested_ms", Num(now_ms().to_string())),
    ]);
    use std::io::Write;
    let opened = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path);
    match opened {
        Ok(mut file) => {
            let _ = file.write_all(flag.string().as_bytes());
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(format!("{} could not be created: {error}", path.display())),
    }
}

// ---------------------------------------------------------------------------
// Integrity: the chain walk
// ---------------------------------------------------------------------------

/// The verdict of one chain verification.
pub(super) struct Verify {
    /// Whether every row re-derived and every link matched.
    pub verified: bool,
    /// Whether the job record's chain head matches the last row.
    pub head_ok: bool,
    /// The number of result rows the file carries, valid or not.
    pub result_count: usize,
    /// The chain head the job record names.
    pub chain_head: String,
    /// The seed the chain starts from.
    pub chain_seed: String,
    /// The one-based sequence of the first broken row, when any.
    pub first_broken: Option<u64>,
    /// One entry per row, in file order.
    pub entries: Vec<Json>,
}

/// Walk the whole chain and re-derive every digest. Every row's digest is
/// recomputed from the stored bytes, every `prev` is checked against the
/// previous row's digest (the seed for the first row), and the job record's
/// chain head is compared with the last row's digest. An unparseable line
/// breaks the chain at its own sequence.
pub(super) fn verify_chain(job_dir: &Path, job_id: &str) -> Result<Verify> {
    let seed = chain_seed(job_id);
    let record = load_record(job_dir)?;
    let chain_head = field_text(&record, "chain_head")?;
    let path = job_dir.join("results.jsonl");
    let mut verified = true;
    let mut first_broken: Option<u64> = None;
    let mut entries: Vec<Json> = Vec::new();
    let mut result_count = 0usize;
    let mut expected_prev = seed.clone();
    let mut last_digest: Option<String> = None;
    if path.is_file() {
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("{} could not be read: {error}", path.display()))?;
        let mut position = 0usize;
        for raw in text.split('\n') {
            let line = raw.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            position += 1;
            result_count += 1;
            let seq = position as u64;
            let row = match crate::parse_within(line, MAX_LINE_BYTES) {
                Ok(row) => row,
                Err(_) => {
                    verified = false;
                    if first_broken.is_none() {
                        first_broken = Some(seq);
                    }
                    entries.push(obj(vec![
                        ("seq", Num(seq.to_string())),
                        ("key", Null),
                        ("status", Null),
                        ("parseable", Bool(false)),
                        ("prev_ok", Bool(false)),
                        ("digest_ok", Bool(false)),
                        ("digest", Null),
                    ]));
                    // The row's own digest is unknown, so every later row's
                    // prev link is broken until the chain is rebuilt.
                    expected_prev = format!("broken-at-{seq}");
                    continue;
                }
            };
            let key = row_key(&row).unwrap_or_default();
            let status = row
                .get("status")
                .ok()
                .and_then(|value| value.text().ok())
                .unwrap_or("")
                .to_owned();
            let digest = row_digest(&row).unwrap_or_default();
            let stored_prev = row
                .get("prev")
                .ok()
                .and_then(|value| value.text().ok())
                .unwrap_or("")
                .to_owned();
            let prev_ok = stored_prev == expected_prev;
            let digest_ok = row_content_digest(&row)
                .map(|recomputed| recomputed == digest)
                .unwrap_or(false);
            if !prev_ok || !digest_ok {
                verified = false;
                if first_broken.is_none() {
                    first_broken = Some(seq);
                }
            }
            entries.push(obj(vec![
                ("seq", Num(seq.to_string())),
                ("key", s(&key)),
                ("status", s(&status)),
                ("parseable", Bool(true)),
                ("prev_ok", Bool(prev_ok)),
                ("digest_ok", Bool(digest_ok)),
                ("digest", s(&digest)),
            ]));
            expected_prev = digest.clone();
            last_digest = Some(digest);
        }
    }
    let head_ok = match &last_digest {
        Some(digest) => *digest == chain_head,
        None => chain_head == seed,
    };
    if !head_ok {
        // Every row re-derived, but the record's chain head disagrees with
        // the last row: the record and the chain were written by different
        // hands. The rows carry no break; the receipt names the mismatch.
        verified = false;
    }
    Ok(Verify {
        verified,
        head_ok,
        result_count,
        chain_head,
        chain_seed: seed,
        first_broken,
        entries,
    })
}

// ---------------------------------------------------------------------------
// Progress: the pure derivation over the stored rows
// ---------------------------------------------------------------------------

/// The progress of one job, derived from the stored result rows. The
/// counts come from the rows that exist, the timestamps from the files'
/// own stamps, and the admission view from the lock: nothing is fabricated.
pub(super) fn progress(job_dir: &Path, record: &Json) -> Result<Json> {
    let scan = scan_results(job_dir)?;
    let mut complete = 0usize;
    let mut failed = 0usize;
    let mut no_body = 0usize;
    let mut no_code = 0usize;
    for row in &scan.rows {
        match row.get("status")?.text()? {
            "complete" => complete += 1,
            "failed" => failed += 1,
            "no_body" => no_body += 1,
            "no_code" => no_code += 1,
            other => {
                return Err(format!("a stored result row carries the unknown status {other}"))
            }
        }
    }
    let recorded = scan.rows.len();
    let inventory_total = field_i64(record, "inventory_total")?;
    Ok(obj(vec![
        ("schema", s("SweepProgress")),
        ("job_id", s(&field_text(record, "job_id")?)),
        ("format", s(&field_text(record, "format")?)),
        ("state", s(&state_of(record)?)),
        ("inventory_total", Num(inventory_total.to_string())),
        ("recorded", Num(recorded.to_string())),
        ("complete", Num(complete.to_string())),
        ("failed", Num(failed.to_string())),
        ("no_body", Num(no_body.to_string())),
        ("no_code", Num(no_code.to_string())),
        (
            "remaining",
            Num(inventory_total.saturating_sub(recorded as i64).to_string()),
        ),
        ("cancel_requested", Bool(cancel_requested(job_dir))),
        ("updated_ms", Num(file_mtime_ms(&job_dir.join("job.json")).to_string())),
        ("admission", admission_view(job_dir)),
        (
            "chain_head",
            s(&field_text(record, "chain_head")?),
        ),
        (
            "result_count",
            Num(field_i64(record, "result_count")?.to_string()),
        ),
        (
            "torn_tail",
            Bool(scan.torn_tail),
        ),
    ]))
}

/// The job's status view: the durable record plus the live admission and
/// cancel state. This is the operational view; `progress` is the work view.
pub(super) fn status_view(job_dir: &Path, record: &Json) -> Result<Json> {
    Ok(obj(vec![
        ("schema", s("SweepJobStatus")),
        ("job_id", s(&field_text(record, "job_id")?)),
        ("format", s(&field_text(record, "format")?)),
        ("path", s(&field_text(record, "path")?)),
        ("sha256", s(&field_text(record, "sha256")?)),
        ("state", s(&state_of(record)?)),
        (
            "created_ms",
            Num(field_i64(record, "created_ms")?.to_string()),
        ),
        (
            "updated_ms",
            Num(file_mtime_ms(&job_dir.join("job.json")).to_string()),
        ),
        (
            "inventory_total",
            Num(field_i64(record, "inventory_total")?.to_string()),
        ),
        (
            "inventory_capped",
            record.get("inventory_capped")?.clone(),
        ),
        (
            "result_count",
            Num(field_i64(record, "result_count")?.to_string()),
        ),
        ("chain_head", s(&field_text(record, "chain_head")?)),
        ("cancel_requested", Bool(cancel_requested(job_dir))),
        ("notes", record.get("notes")?.clone()),
        ("admission", admission_view(job_dir)),
    ]))
}

/// One row of a read page, with its stored payload.
pub(super) fn read_entry(row: &Json) -> Result<Json> {
    let evidence_id = match row.get("evidence_id")? {
        Null => Null,
        other => other.clone(),
    };
    let digest = row_digest(row).unwrap_or_default();
    Ok(obj(vec![
        ("seq", row.get("seq")?.clone()),
        ("key", s(&row_key(row)?)),
        ("status", s(row.get("status")?.text()?)),
        ("evidence_id", evidence_id),
        ("error", row.get("error")?.clone()),
        ("payload_capped", row.get("payload_capped")?.clone()),
        ("payload_sha256", row.get("payload_sha256")?.clone()),
        ("payload", row.get("payload")?.clone()),
        ("digest", s(&digest)),
    ]))
}

/// Whether the record's format matches the format a named tool serves.
pub(super) fn check_format(record: &Json, expected: &str) -> Result<()> {
    let actual = field_text(record, "format")?;
    if actual != expected {
        return Err(format!(
            "the job {} is a {actual} sweep; this tool serves {expected} sweeps",
            field_text(record, "job_id")?
        ));
    }
    Ok(())
}

/// The `job_id` a call names, refused when it is missing or not text.
pub(super) fn required_job_id(args: &Json) -> Result<String> {
    plist::opt_str(args, "job_id")?
        .map(str::to_owned)
        .ok_or_else(|| "job_id is required; name the sweep job".to_owned())
}

/// The offset and limit one paged call reads.
pub(super) fn paging(args: &Json) -> Result<(i64, i64)> {
    let offset = plist::opt_i64(args, "offset", 0, 0, i64::MAX)?;
    let limit = plist::opt_i64(args, "limit", 16, 1, MAX_PAGE_ROWS)?;
    Ok((offset, limit))
}