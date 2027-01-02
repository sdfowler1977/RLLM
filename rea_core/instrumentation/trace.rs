//! The persisted execution timeline of an instrumented target.
//!
//! A trace is an append-only event log. Every event carries a sequence
//! number, so a reader can hold a cursor and ask for what came after it
//! without reading again what it already saw. The log is written under the
//! service's data root, one directory per trace, and it stays re-readable
//! after the session that produced it has closed: the timeline is product
//! output, not a live view of a running target.
//!
//! The store is bounded on every axis. The number of traces in the working
//! set, the number of events in one trace, the size of one event and the
//! size of one trace are all capped, and a write past a cap is refused with
//! a message that names the cap. Nothing is evicted silently and nothing is
//! deleted (R2): a trace that leaves the working set is retired into the
//! retired area of the data root, where it stays readable, and the move is
//! recorded in the trace's own directory. The footprint the store keeps is
//! reported with the listing, so what the service holds is visible rather
//! than discovered from a refusal.
//!
//! The store never claims more than it observed. A trace that holds no
//! events answers with an empty page, not with an invented one; a line that
//! cannot be parsed is counted as damaged and skipped, and the count is
//! reported with the page that skipped it (R21). A line that is intact but
//! carries no sequence number, or one another event already claimed, is
//! still an event: it is kept, the store gives it the next free number,
//! and the count of the lines the store had to number itself is reported
//! with the page as well.
use crate::Json;
use crate::Json::{Arr, Num, Obj, Str};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// The store refuses a new trace past this many traces in its working set.
///
/// A trace that leaves the working set is retired, not deleted, and stays
/// readable in the retired area of the data root.
pub const MAX_TRACES: usize = 64;
/// The store refuses a new event past this many events in one trace.
pub const MAX_EVENTS: usize = 250_000;
/// One event is capped at this many bytes.
pub const MAX_EVENT_BYTES: usize = 64 * 1024;
/// One trace is capped at this many bytes.
pub const MAX_TRACE_BYTES: u64 = 256 * 1024 * 1024;
/// The number of events one read returns when the caller names no limit.
pub const DEFAULT_PAGE: usize = 256;
/// The largest page one read may return.
pub const MAX_PAGE: usize = 4096;

/// The kind of event that records the start of a traced session.
pub const KIND_SESSION_STARTED: &str = "session_started";
/// The kind of event that records a breakpoint the analyst armed.
pub const KIND_BREAKPOINT_ARMED: &str = "breakpoint_armed";
/// The kind of event that records a breakpoint the analyst removed.
pub const KIND_BREAKPOINT_REMOVED: &str = "breakpoint_removed";
/// The kind of event that records an instruction the target executed.
pub const KIND_STEP: &str = "step";
/// The kind of event that records a stop at a breakpoint.
pub const KIND_BREAKPOINT_HIT: &str = "breakpoint_hit";
/// The kind of event that records a register the analyst wrote.
pub const KIND_REGISTER_WRITE: &str = "register_write";
/// The kind of event that records a memory range the analyst wrote.
pub const KIND_MEMORY_WRITE: &str = "memory_write";
/// The kind of event that records a write-back into the target.
pub const KIND_WRITE_BACK: &str = "write_back";

static ROOT: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

fn slot() -> &'static Mutex<Option<PathBuf>> {
    ROOT.get_or_init(|| Mutex::new(None))
}

/// Bind the data root the trace store writes under.
///
/// Called once per session from the MCP server's shared state, beside the
/// handoff store's own binding.
pub(crate) fn bind_root(root: &Path) {
    let mut guard = slot().lock().unwrap_or_else(|poison| poison.into_inner());
    *guard = Some(root.to_path_buf());
}

/// The bound data root; falls back to the environment or the service's own
/// default so a store call outside a bound session still tells the truth.
fn root() -> PathBuf {
    let bound = {
        let guard = slot().lock().unwrap_or_else(|poison| poison.into_inner());
        guard.clone()
    };
    if let Some(path) = bound {
        return path;
    }
    std::env::var_os("REA_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("analysis-data"))
}

/// The directory the traces live under.
pub fn traces_root() -> PathBuf {
    root().join("traces")
}

/// The directory the retired traces live under.
///
/// A trace that leaves the working set is moved here rather than deleted:
/// it stays re-readable and the store never loses a recorded timeline (R2).
pub fn retired_root() -> PathBuf {
    root().join("retired-traces")
}

/// Refuse a trace identifier that does not name one trace.
///
/// A trace identifier names one directory under the data root. An
/// identifier that carries a path separator, a parent step or a control
/// character names something else, and the store refuses it rather than
/// reading or writing outside the root it owns.
///
/// This is the store's own contract for a trace identifier, and it is
/// public so that a caller that accepts a trace identifier from the
/// outside can refuse the same names the store refuses, before the call
/// reaches the disk.
pub fn validate_trace_id(trace_id: &str) -> Result<(), String> {
    if trace_id.is_empty() {
        return Err("The trace identifier is empty.".into());
    }
    if trace_id == "." || trace_id == ".." {
        return Err(format!("The trace identifier {trace_id} does not name a trace."));
    }
    if trace_id.contains('/') || trace_id.contains('\\') {
        return Err(format!(
            "The trace identifier {trace_id} is not one trace name; it must not name a path."
        ));
    }
    if trace_id.chars().any(|character| character.is_control()) {
        return Err(format!(
            "The trace identifier {trace_id} is not one trace name; it must not carry control characters."
        ));
    }
    Ok(())
}

/// The directory one trace lives in, wherever it now sits.
///
/// A trace that was retired is read from the retired area, so a timeline
/// stays re-readable after it left the working set.
fn locate(trace_id: &str) -> Result<Option<PathBuf>, String> {
    validate_trace_id(trace_id)?;
    let working = traces_root().join(trace_id);
    if working.is_dir() {
        return Ok(Some(working));
    }
    let retired = retired_root().join(trace_id);
    if retired.is_dir() {
        return Ok(Some(retired));
    }
    Ok(None)
}

fn trace_directory(trace_id: &str) -> Result<PathBuf, String> {
    validate_trace_id(trace_id)?;
    Ok(traces_root().join(trace_id))
}

fn events_path(trace_id: &str) -> Result<PathBuf, String> {
    Ok(trace_directory(trace_id)?.join("events.jsonl"))
}

fn meta_path(trace_id: &str) -> Result<PathBuf, String> {
    Ok(trace_directory(trace_id)?.join("meta.json"))
}

/// One recorded event of the timeline.
#[derive(Clone)]
pub struct TraceEvent {
    pub seq: u64,
    pub kind: String,
    pub at_utc: String,
    pub fields: Vec<(String, Json)>,
}

impl TraceEvent {
    /// The event as the reader sees it: the sequence number, the kind, the
    /// time it was recorded and the fields the producer attached.
    pub fn json(&self) -> Json {
        let mut fields = crate::JsonObject::new();
        fields.insert("seq".into(), Num(self.seq.to_string()));
        fields.insert("kind".into(), Str(self.kind.clone()));
        fields.insert("at_utc".into(), Str(self.at_utc.clone()));
        for (key, value) in &self.fields {
            fields.insert(key.clone(), value.clone());
        }
        Obj(fields)
    }

    /// The value of one field of the event.
    pub fn field(&self, key: &str) -> Option<&Json> {
        self.fields.iter().find(|(name, _)| name == key).map(|(_, value)| value)
    }
}

/// One page of the timeline.
pub struct TracePage {
    pub trace_id: String,
    pub events: Vec<TraceEvent>,
    /// The cursor the next read starts after.
    pub next_cursor: u64,
    /// The number of events the trace holds in total.
    pub total_events: u64,
    /// Whether the trace holds events the page did not carry.
    pub has_more: bool,
    /// The number of lines of the log that could not be parsed.
    pub damaged_lines: u64,
    /// The number of events the store had to number itself.
    ///
    /// A line of the log that carries no sequence number, or one that
    /// carries a number another event already claimed, is still an event:
    /// it is kept and it is given the next free number, so it stays
    /// visible and stays addressable. The count is reported with the page,
    /// so a reader knows that those numbers are the store's and not the
    /// log's.
    pub numbered_lines: u64,
}

/// One stored trace, as the store lists it.
#[derive(Clone)]
pub struct TraceSummary {
    pub trace_id: String,
    pub label: String,
    pub pid: u32,
    pub created_at_utc: String,
    pub events: u64,
    pub bytes: u64,
    /// Where the trace sits: `working` while it belongs to the working set
    /// of the store, `retired` once it left it.
    ///
    /// A retired trace is not gone: it stays in the retired area of the data
    /// root and reads exactly as it did before it left the working set.
    pub state: String,
}

/// What the store holds on the disk.
///
/// The working set is bounded; the retired area is the archive of the
/// timelines that left it. Both are reported, so the operator sees the
/// footprint the service takes rather than discovering it from a refusal.
#[derive(Clone, Copy)]
pub struct TraceFootprint {
    /// The number of traces in the working set.
    pub working: usize,
    /// The number of traces in the retired area.
    pub retired: usize,
    /// The bytes the stored logs take.
    pub bytes: u64,
}

/// One open trace: its files, its writer and the index of what it holds.
struct Trace {
    id: String,
    label: String,
    pid: u32,
    directory: PathBuf,
    writer: File,
    reader: File,
    /// The sequence number the next event takes.
    ///
    /// The numbers are the ones the events were recorded with, so they
    /// never repeat: a log that lost a line to damage leaves a hole in the
    /// numbering, never two events that claim one number. A cursor of zero
    /// therefore means "the reader has seen nothing yet", and the first
    /// event of the log is never the one that cannot be asked for.
    next_seq: u64,
    bytes: u64,
    /// The sequence number of every event and the byte offset it starts at.
    index: Vec<(u64, u64)>,
    damaged_lines: u64,
    /// The number of events the store had to number itself.
    numbered_lines: u64,
}

impl Trace {
    /// Read the line that starts at one offset.
    fn read_line_at(&mut self, offset: u64) -> std::io::Result<String> {
        self.reader.seek(SeekFrom::Start(offset))?;
        let mut line = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let read = self.reader.read(&mut buffer)?;
            if read == 0 { break; }
            for byte in &buffer[..read] {
                if *byte == b'\n' {
                    return Ok(String::from_utf8_lossy(&line).into_owned());
                }
                line.push(*byte);
                if line.len() >= MAX_EVENT_BYTES {
                    return Ok(String::from_utf8_lossy(&line).into_owned());
                }
            }
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    /// Read the whole log and rebuild the index of what it holds.
    ///
    /// A line that cannot be parsed is counted and skipped: the log is
    /// re-readable as far as it is intact, and the damage is reported.
    ///
    /// The sequence number of an event is the number the event was recorded
    /// with, so the index and the log carry one set of numbers. A line
    /// whose number does not follow the numbers before it is still an
    /// event: it is kept, it is given the next free number, and the count
    /// of the lines the store had to number itself is reported with the
    /// page. A cursor has to name one event, and two events that claim one
    /// number cannot both be addressed by it.
    fn reindex(&mut self) -> std::io::Result<()> {
        self.index.clear();
        self.damaged_lines = 0;
        self.numbered_lines = 0;
        self.bytes = 0;
        let mut contents = Vec::new();
        self.reader.seek(SeekFrom::Start(0))?;
        self.reader.read_to_end(&mut contents)?;
        let mut offset = 0usize;
        let mut highest = 0u64;
        while offset < contents.len() {
            let end = contents[offset..]
                .iter()
                .position(|byte| *byte == b'\n')
                .map(|position| offset + position)
                .unwrap_or(contents.len());
            let line = &contents[offset..end];
            if !line.is_empty() {
                match crate::parse(&String::from_utf8_lossy(line)) {
                    Ok(value) => {
                        let carried = value.get("seq").ok().and_then(persisted_sequence);
                        match carried {
                            Some(seq) if seq > highest => {
                                highest = seq;
                                self.index.push((seq, offset as u64));
                            }
                            _ => {
                                // The line carries no number, or one that
                                // another event already claimed. The event
                                // stays in the timeline and takes the next
                                // free number, so it stays addressable.
                                let number = highest.saturating_add(1);
                                highest = number;
                                self.numbered_lines = self.numbered_lines.saturating_add(1);
                                self.index.push((number, offset as u64));
                            }
                        }
                    }
                    Err(_) => self.damaged_lines = self.damaged_lines.saturating_add(1),
                }
            }
            offset = end + 1;
        }
        self.next_seq = highest.saturating_add(1);
        self.bytes = contents.len() as u64;
        Ok(())
    }
}

/// The persisted execution timelines of this service.
#[derive(Default)]
pub struct TraceStore {
    traces: BTreeMap<String, Trace>,
}

/// The store this service keeps its execution timelines in.
///
/// The store belongs to the service, not to one session: a timeline stays
/// re-readable after the session that recorded it has closed.
pub fn store() -> std::sync::MutexGuard<'static, TraceStore> {
    static STORE: OnceLock<Mutex<TraceStore>> = OnceLock::new();
    let store = STORE.get_or_init(|| Mutex::new(TraceStore::new()));
    store.lock().unwrap_or_else(|poison| poison.into_inner())
}

impl TraceStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open a trace that is already on the disk, so a timeline an earlier run
    /// of the service recorded can be read again.
    ///
    /// A trace that is not on the disk is refused with the reason: the store
    /// never invents a timeline.
    ///
    /// The identifier has to name one trace inside the data root. An
    /// identifier that names a path is refused rather than followed, so the
    /// store never reads or writes outside the root it owns.
    pub fn ensure_open(&mut self, trace_id: &str) -> Result<(), String> {
        if self.traces.contains_key(trace_id) {
            return Ok(());
        }
        let Some(directory) = locate(trace_id)? else {
            return Err(format!("No trace {trace_id} is stored under the data root."));
        };
        let path = directory.join("events.jsonl");
        let writer = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|error| format!("The trace log {} could not be opened: {error}", path.display()))?;
        let reader = File::open(&path)
            .map_err(|error| format!("The trace log {} could not be read: {error}", path.display()))?;
        let (label, pid) = match std::fs::read_to_string(directory.join("meta.json")).ok()
            .and_then(|text| crate::parse(&text).ok())
        {
            Some(value) => (
                value.get("label").and_then(Json::text).unwrap_or_default().to_owned(),
                value.get("pid").and_then(Json::text).ok()
                    .and_then(|raw| raw.parse::<u32>().ok()).unwrap_or(0),
            ),
            None => (String::new(), 0),
        };
        let mut trace = Trace {
            id: trace_id.to_owned(),
            label,
            pid,
            directory,
            writer,
            reader,
            next_seq: 0,
            bytes: 0,
            index: Vec::new(),
            damaged_lines: 0,
            numbered_lines: 0,
        };
        trace.reindex().map_err(|error| {
            format!("The trace log {} could not be indexed: {error}", path.display())
        })?;
        self.traces.insert(trace_id.to_owned(), trace);
        Ok(())
    }

    /// Open a trace, creating its directory when it is not there yet.
    ///
    /// A trace that already exists is reopened and its index rebuilt, so a
    /// service that restarts reads the timeline the earlier run recorded.
    ///
    /// The working set holds at most `MAX_TRACES` traces. When it is full,
    /// the oldest trace that no live session holds is retired into the
    /// retired area, where it stays readable, and the new trace takes its
    /// place. When every trace of the working set belongs to a live
    /// session, the store refuses the new trace and names the release that
    /// makes room: closing an instrumentation session.
    pub fn open(&mut self, trace_id: &str, label: &str, pid: u32) -> Result<(), String> {
        if let Some(trace) = self.traces.get_mut(trace_id) {
            trace.label = label.to_owned();
            return Ok(());
        }
        let directory = trace_directory(trace_id)?;
        if !directory.is_dir() {
            // A name the retired area already carries belongs to the
            // timeline that was retired under it. Opening it again would
            // put a second, empty timeline under the same name and the
            // reader would no longer know which one it reads.
            if retired_root().join(trace_id).is_dir() {
                return Err(format!(
                    "The retired area already carries a trace named {trace_id}; its timeline stays readable under that name."
                ));
            }
            if self.working_set().len() >= MAX_TRACES {
                match self.oldest_retirable() {
                    Some(candidate) => { self.retire(&candidate)?; }
                    None => return Err(format!(
                        "The trace store holds the maximum {MAX_TRACES} traces and every one of them belongs to a live session; close an instrumentation session with close_instrumentation_session so its timeline can be retired, then open another."
                    )),
                }
            }
        }
        std::fs::create_dir_all(&directory).map_err(|error| {
            format!("The trace directory {} could not be created: {error}", directory.display())
        })?;
        let path = directory.join("events.jsonl");
        let writer = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|error| format!("The trace log {} could not be opened: {error}", path.display()))?;
        let reader = File::open(&path)
            .map_err(|error| format!("The trace log {} could not be read: {error}", path.display()))?;
        let mut trace = Trace {
            id: trace_id.to_owned(),
            label: label.to_owned(),
            pid,
            directory: directory.clone(),
            writer,
            reader,
            next_seq: 0,
            bytes: 0,
            index: Vec::new(),
            damaged_lines: 0,
            numbered_lines: 0,
        };
        trace.reindex().map_err(|error| {
            format!("The trace log {} could not be indexed: {error}", path.display())
        })?;
        // A trace that was opened before keeps the time it was created: the
        // timeline began then, and the retirement order counts from there.
        let created = std::fs::read_to_string(directory.join("meta.json")).ok()
            .and_then(|text| crate::parse(&text).ok())
            .and_then(|value| value.get("created_at_utc").and_then(Json::text).ok().map(str::to_owned))
            .unwrap_or_else(|| utc_now());
        let meta = crate::obj(vec![
            ("trace_id", crate::s(trace_id)),
            ("label", crate::s(label)),
            ("pid", Num(pid.to_string())),
            ("created_at_utc", crate::s(&created)),
            ("kind", crate::s("execution-timeline")),
        ]);
        std::fs::write(directory.join("meta.json"), meta.string()).map_err(|error| {
            format!("The trace record {} could not be written: {error}", directory.join("meta.json").display())
        })?;
        self.traces.insert(trace_id.to_owned(), trace);
        Ok(())
    }

    /// The traces of the working set, read from the data root.
    fn working_set(&self) -> Vec<String> {
        let mut names = Vec::new();
        let Ok(entries) = std::fs::read_dir(traces_root()) else { return names; };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() { continue; }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else { continue; };
            names.push(name.to_owned());
        }
        names.sort();
        names
    }

    /// The oldest trace of the working set that no live session holds.
    ///
    /// A trace that a live session still holds is never retired: that
    /// session would lose the timeline it is writing to.
    fn oldest_retirable(&self) -> Option<String> {
        let mut candidates: Vec<(String, String)> = Vec::new();
        for name in self.working_set() {
            if self.traces.contains_key(&name) { continue; }
            candidates.push((self.created_at(&name), name));
        }
        candidates.sort();
        candidates.into_iter().next().map(|(_, name)| name)
    }

    /// When one trace was recorded, as its own record states it.
    fn created_at(&self, trace_id: &str) -> String {
        std::fs::read_to_string(traces_root().join(trace_id).join("meta.json")).ok()
            .and_then(|text| crate::parse(&text).ok())
            .and_then(|value| value.get("created_at_utc").ok().and_then(|item| item.text().ok()).map(str::to_owned))
            .unwrap_or_default()
    }

    /// Retire one trace from the working set.
    ///
    /// The trace is moved into the retired area of the data root, where it
    /// stays readable: nothing is deleted (R2). The move is recorded in the
    /// trace's own directory, so a reader that finds the trace knows that
    /// it left the working set and when.
    pub fn retire(&mut self, trace_id: &str) -> Result<bool, String> {
        let directory = trace_directory(trace_id)?;
        if !directory.is_dir() {
            return Ok(false);
        }
        let area = retired_root();
        std::fs::create_dir_all(&area).map_err(|error| {
            format!("The retired trace area {} could not be created: {error}", area.display())
        })?;
        let target = area.join(trace_id);
        if target.exists() {
            return Err(format!(
                "A retired trace already carries the name {trace_id}; this trace was not retired."
            ));
        }
        std::fs::rename(&directory, &target).map_err(|error| {
            format!("The trace {} could not be retired into {}: {error}", directory.display(), target.display())
        })?;
        let record = crate::obj(vec![
            ("trace_id", crate::s(trace_id)),
            ("retired_at_utc", crate::s(&utc_now())),
            ("reason", crate::s("This trace left the working set of the trace store; it stays readable in the retired area.")),
            ("retired_to", crate::s(&target.display().to_string())),
        ]);
        std::fs::write(target.join("retired.json"), record.string()).map_err(|error| {
            format!("The retirement record {} could not be written: {error}", target.join("retired.json").display())
        })?;
        self.traces.remove(trace_id);
        Ok(true)
    }

    /// Append one event to a trace and report the sequence number it took.
    ///
    /// A trace that was never opened is refused: the store never invents a
    /// timeline for a target it did not observe.
    pub fn append(&mut self, trace_id: &str, kind: &str, fields: Vec<(String, Json)>) -> Result<u64, String> {
        let mut collector = crate::health_receipt::Collector::open("execution_timeline");
        let Some(trace) = self.traces.get_mut(trace_id) else {
            return Err(format!("No trace {trace_id} is open in this store."));
        };
        if trace.index.len() >= MAX_EVENTS {
            return Err(format!(
                "The trace {trace_id} holds the maximum {MAX_EVENTS} events; no further event is recorded."
            ));
        }
        if trace.bytes >= MAX_TRACE_BYTES {
            return Err(format!(
                "The trace {trace_id} holds the maximum {MAX_TRACE_BYTES} bytes; no further event is recorded."
            ));
        }
        let seq = trace.next_seq;
        let event = TraceEvent {
            seq,
            kind: kind.to_owned(),
            at_utc: utc_now(),
            fields,
        };
        let mut line = event.json().string();
        line.push('\n');
        if line.len() > MAX_EVENT_BYTES {
            return Err(format!(
                "The event exceeds the {MAX_EVENT_BYTES} byte trace event cap and was not recorded."
            ));
        }
        let offset = trace.bytes;
        let path = events_path(trace_id)?;
        trace.writer.write_all(line.as_bytes()).map_err(|error| {
            format!("The trace log {} could not be written: {error}", path.display())
        })?;
        trace.writer.flush().map_err(|error| {
            format!("The trace log {} could not be flushed: {error}", path.display())
        })?;
        trace.bytes = trace.bytes.saturating_add(line.len() as u64);
        trace.next_seq = seq.saturating_add(1);
        trace.index.push((seq, offset));
        if let Some(collector) = collector.as_mut() {
            collector.set_events(1);
            collector.set_bytes(line.len() as u64);
            collector.set_exit_code(0);
        }
        Ok(seq)
    }

    /// Read the events of a trace that came after the cursor.
    ///
    /// The cursor is the sequence number of the last event the caller has
    /// seen. The page reports the cursor the next read starts after, so a
    /// reader that keeps the cursor never reads the same event twice.
    pub fn read(&mut self, trace_id: &str, since: u64, limit: usize) -> Result<TracePage, String> {
        let limit = limit.clamp(1, MAX_PAGE);
        self.ensure_open(trace_id)?;
        let Some(trace) = self.traces.get_mut(trace_id) else {
            return Err(format!("No trace {trace_id} is open in this store."));
        };
        let total_events = trace.index.len() as u64;
        let offsets: Vec<(u64, u64)> = trace.index.iter().copied()
            .filter(|(seq, _)| *seq > since)
            .take(limit + 1)
            .collect();
        let mut events = Vec::new();
        let mut next_cursor = since;
        let mut has_more = false;
        for (seq, offset) in offsets {
            if events.len() >= limit {
                has_more = true;
                break;
            }
            let line = match trace.read_line_at(offset) {
                Ok(line) => line,
                Err(_) => {
                    trace.damaged_lines = trace.damaged_lines.saturating_add(1);
                    continue;
                }
            };
            match crate::parse(&line) {
                Ok(value) => {
                    let mut event = event_from_json(value);
                    event.seq = seq;
                    next_cursor = seq;
                    events.push(event);
                }
                Err(_) => {
                    trace.damaged_lines = trace.damaged_lines.saturating_add(1);
                }
            }
        }
        Ok(TracePage {
            trace_id: trace_id.to_owned(),
            events,
            next_cursor,
            total_events,
            has_more,
            damaged_lines: trace.damaged_lines,
            numbered_lines: trace.numbered_lines,
        })
    }

    /// The last event at or before the cursor that wrote one register.
    ///
    /// Two kinds of event write a register: an instruction the target
    /// executed, recorded by a step, and a write the analyst made, recorded
    /// as a register write. The event that is found names which one it was,
    /// so a caller never rewinds to the wrong place.
    pub fn last_register_write(&mut self, trace_id: &str, register: &str, at_or_before: u64) -> Result<Option<TraceEvent>, String> {
        self.ensure_open(trace_id)?;
        let Some(trace) = self.traces.get_mut(trace_id) else {
            return Err(format!("No trace {trace_id} is open in this store."));
        };
        let offsets: Vec<(u64, u64)> = trace.index.iter().copied()
            .filter(|(seq, _)| *seq <= at_or_before)
            .collect();
        for (seq, offset) in offsets.into_iter().rev() {
            let line = match trace.read_line_at(offset) {
                Ok(line) => line,
                Err(_) => {
                    trace.damaged_lines = trace.damaged_lines.saturating_add(1);
                    continue;
                }
            };
            let Ok(value) = crate::parse(&line) else {
                trace.damaged_lines = trace.damaged_lines.saturating_add(1);
                continue;
            };
            let kind = value.get("kind").and_then(Json::text).unwrap_or_default().to_owned();
            if kind == KIND_REGISTER_WRITE {
                let name = value.get("register").and_then(Json::text).unwrap_or_default();
                if name.eq_ignore_ascii_case(register) {
                    let mut event = event_from_json(value);
                    event.seq = seq;
                    return Ok(Some(event));
                }
                continue;
            }
            if kind == KIND_STEP {
                let changed = value.get("changed").ok()
                    .and_then(|item| item.array().ok())
                    .map(|items| items.to_vec())
                    .unwrap_or_default();
                let wrote = changed.iter().any(|item| {
                    item.get("register").ok().and_then(|name| name.text().ok()).map_or(false, |name| name.eq_ignore_ascii_case(register))
                });
                if wrote {
                    let mut event = event_from_json(value);
                    event.seq = seq;
                    return Ok(Some(event));
                }
                continue;
            }
            if kind == KIND_WRITE_BACK {
                let name = value.get("register").and_then(Json::text).unwrap_or_default();
                if name.eq_ignore_ascii_case(register) {
                    let mut event = event_from_json(value);
                    event.seq = seq;
                    return Ok(Some(event));
                }
            }
        }
        Ok(None)
    }

    /// Whether one trace is stored under the data root.
    ///
    /// A trace that left the working set is still stored: it sits in the
    /// retired area and it is still a trace the store holds. The answer
    /// lets a caller tell a name that names no trace from a trace that
    /// cannot be read: the first is an argument the caller got wrong, the
    /// second is a capability that is unavailable.
    pub fn exists(&self, trace_id: &str) -> bool {
        matches!(locate(trace_id), Ok(Some(_)))
    }

    /// The number of events one trace holds.
    ///
    /// A trace that is open in this store answers from its own index. A
    /// trace that an earlier run of the service recorded is counted from
    /// the log on the disk, so a listing never reports an empty timeline
    /// beside a log that holds events.
    pub fn event_count(&self, trace_id: &str) -> u64 {
        if let Some(trace) = self.traces.get(trace_id) {
            return trace.index.len() as u64;
        }
        match locate(trace_id) {
            Ok(Some(directory)) => count_events_on_disk(&directory.join("events.jsonl")).0,
            _ => 0,
        }
    }

    /// The sequence number of the last event one trace holds.
    ///
    /// A trace that is not open yet is opened first, so the last event of a
    /// timeline an earlier run recorded is found the same way. A trace that
    /// holds no event answers with zero, which is the cursor that stands
    /// for "nothing has been seen yet".
    pub fn last_seq(&mut self, trace_id: &str) -> Result<u64, String> {
        self.ensure_open(trace_id)?;
        Ok(self.traces.get(trace_id)
            .and_then(|trace| trace.index.last().map(|(seq, _)| *seq))
            .unwrap_or(0))
    }

    /// The traces this store holds, read from the data root.
    ///
    /// The list is read from disk, so a trace recorded by an earlier run of
    /// the service is listed too, and a trace that left the working set is
    /// listed from the retired area. The number of events a trace holds is
    /// counted from the log on the disk, not from an index that only a live
    /// session holds.
    pub fn list(&self) -> Vec<TraceSummary> {
        let mut listed = Vec::new();
        for (directory, state) in trace_directories() {
            let Some(name) = directory.file_name().and_then(|name| name.to_str()) else { continue; };
            let meta = std::fs::read_to_string(directory.join("meta.json")).ok();
            let (label, pid, created) = match meta.as_deref().and_then(|text| crate::parse(text).ok()) {
                Some(value) => (
                    value.get("label").and_then(Json::text).unwrap_or_default().to_owned(),
                    value.get("pid").and_then(Json::text).ok().and_then(|raw| raw.parse::<u32>().ok()).unwrap_or(0),
                    value.get("created_at_utc").and_then(Json::text).unwrap_or_default().to_owned(),
                ),
                None => (String::new(), 0, String::new()),
            };
            let bytes = std::fs::metadata(directory.join("events.jsonl")).map(|meta| meta.len()).unwrap_or(0);
            let events = self.event_count(name);
            listed.push(TraceSummary {
                trace_id: name.to_owned(),
                label,
                pid,
                created_at_utc: created,
                events,
                bytes,
                state: state.to_owned(),
            });
        }
        listed.sort_by(|left, right| left.trace_id.cmp(&right.trace_id));
        listed
    }

    /// What the store holds on the disk.
    ///
    /// The working set is bounded by `MAX_TRACES`; the retired area is the
    /// archive of the timelines that left it. The footprint is reported so
    /// the operator sees what the service keeps rather than discovering it
    /// from a refusal.
    pub fn footprint(&self) -> TraceFootprint {
        let mut footprint = TraceFootprint { working: 0, retired: 0, bytes: 0 };
        for (directory, state) in trace_directories() {
            if state == "working" { footprint.working = footprint.working.saturating_add(1); }
            else { footprint.retired = footprint.retired.saturating_add(1); }
            let bytes = std::fs::metadata(directory.join("events.jsonl")).map(|meta| meta.len()).unwrap_or(0);
            footprint.bytes = footprint.bytes.saturating_add(bytes);
        }
        footprint
    }

    /// Let go of one open trace. The recorded log stays where it is.
    ///
    /// The trace leaves the store's memory and its files are closed; the
    /// timeline itself stays on the disk, and it is read again from there
    /// when a caller asks for it.
    pub fn close(&mut self, trace_id: &str) {
        self.traces.remove(trace_id);
    }
}

/// Every trace directory of the data root: the working set and the retired
/// area, each with the state it sits in.
fn trace_directories() -> Vec<(PathBuf, &'static str)> {
    let mut directories = Vec::new();
    for (root, state) in [(traces_root(), "working"), (retired_root(), "retired")] {
        let Ok(entries) = std::fs::read_dir(&root) else { continue; };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                directories.push((path, state));
            }
        }
    }
    directories
}

/// Count the events one log holds, and the lines that could not be parsed.
///
/// The log is read in bounded chunks, and a line longer than the event cap
/// is counted as damaged and skipped rather than held in memory, so a large
/// log cannot exhaust the store. The count matches the count an open trace
/// reports from its own index: a line is an event when it parses.
fn count_events_on_disk(path: &Path) -> (u64, u64) {
    let Ok(mut file) = File::open(path) else { return (0, 0) };
    let mut events = 0u64;
    let mut damaged = 0u64;
    let mut buffer = vec![0u8; 64 * 1024];
    let mut line: Vec<u8> = Vec::new();
    let mut overflowed = false;
    loop {
        let read = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(_) => break,
        };
        for byte in &buffer[..read] {
            if *byte != b'\n' {
                if overflowed { continue; }
                if line.len() >= MAX_EVENT_BYTES {
                    overflowed = true;
                    line.clear();
                } else {
                    line.push(*byte);
                }
                continue;
            }
            if overflowed {
                damaged = damaged.saturating_add(1);
            } else if !line.is_empty() {
                match crate::parse(&String::from_utf8_lossy(&line)) {
                    Ok(_) => events = events.saturating_add(1),
                    Err(_) => damaged = damaged.saturating_add(1),
                }
            }
            line.clear();
            overflowed = false;
        }
    }
    if overflowed {
        damaged = damaged.saturating_add(1);
    } else if !line.is_empty() {
        match crate::parse(&String::from_utf8_lossy(&line)) {
            Ok(_) => events = events.saturating_add(1),
            Err(_) => damaged = damaged.saturating_add(1),
        }
    }
    (events, damaged)
}

/// The sequence number one persisted line carries.
///
/// The event log writes the sequence number as a number, and a log written by
/// hand may carry it as text. Both are read here, so a reindex reads the
/// number the event was recorded with: the sequence numbers of a reopened
/// trace are the ones the log holds, and the number the next event takes
/// follows the highest of them.
fn persisted_sequence(value: &Json) -> Option<u64> {
    match value {
        Num(raw) => raw.trim().parse::<u64>().ok(),
        Str(raw) => raw.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// One event as it is read back from the log.
fn event_from_json(value: Json) -> TraceEvent {
    let seq = value.get("seq").ok().and_then(persisted_sequence).unwrap_or(0);
    let kind = value.get("kind").and_then(Json::text).unwrap_or_default().to_owned();
    let at_utc = value.get("at_utc").and_then(Json::text).unwrap_or_default().to_owned();
    let mut fields = Vec::new();
    if let Obj(map) = &value {
        for (key, item) in map.ordered_pairs() {
            if matches!(key, "seq" | "kind" | "at_utc") { continue; }
            fields.push((key.to_owned(), item.clone()));
        }
    }
    TraceEvent { seq, kind, at_utc, fields }
}

/// The current UTC time, as the trace log records it.
///
/// The calendar arithmetic is the standard era conversion, so the stamp is
/// the real time of the event and not a counter.
fn utc_now() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let (year, month, day) = civil_from_days((seconds / 86400) as i64);
    let clock = seconds % 86400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        clock / 3600,
        (clock / 60) % 60,
        clock % 60
    )
}

/// Days since the Unix epoch to a civil date.
fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let shifted = days + 719468;
    let era = if shifted >= 0 { shifted } else { shifted - 146096 } / 146097;
    let day_of_era = (shifted - era * 146097) as u64;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (year_of_era * 365 + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// The page of a timeline, as the reader receives it.
pub fn page_json(page: &TracePage) -> Json {
    crate::obj(vec![
        ("trace_id", crate::s(&page.trace_id)),
        ("events", Arr(page.events.iter().map(|event| event.json()).collect())),
        ("event_count", Num(page.events.len().to_string())),
        ("total_events", Num(page.total_events.to_string())),
        ("next_cursor", Num(page.next_cursor.to_string())),
        ("has_more", Json::Bool(page.has_more)),
        ("damaged_lines", Num(page.damaged_lines.to_string())),
        ("numbered_lines", Num(page.numbered_lines.to_string())),
    ])
}

/// The list of stored traces, as the reader receives it.
pub fn list_json(listed: &[TraceSummary]) -> Json {
    Arr(listed.iter().map(|item| crate::obj(vec![
        ("trace_id", crate::s(&item.trace_id)),
        ("label", crate::s(&item.label)),
        ("pid", Num(item.pid.to_string())),
        ("created_at_utc", crate::s(&item.created_at_utc)),
        ("events", Num(item.events.to_string())),
        ("bytes", Num(item.bytes.to_string())),
        ("state", crate::s(&item.state)),
    ])).collect())
}

/// The footprint of the store, as the reader receives it.
pub fn footprint_json(footprint: &TraceFootprint) -> Json {
    crate::obj(vec![
        ("working_traces", Num(footprint.working.to_string())),
        ("retired_traces", Num(footprint.retired.to_string())),
        ("stored_bytes", Num(footprint.bytes.to_string())),
        ("working_set_limit", Num(MAX_TRACES.to_string())),
    ])
}
