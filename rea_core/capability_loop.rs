//! The loop that carries out a task, and adds a tool when the catalog cannot.
use crate::{boolean, obj, parse, s, text, Json, Result};
use crate::Json::{Arr, Bool, Num};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const PARTS: &[&str] = &[
    "instructions", "control", "tool_guidance", "memory", "context", "skill", "script", "delegation",
];

const OPERATIONS: &[&str] = &[
    "span", "byte_length", "line_count", "content_digest", "prefix", "suffix", "rebuild",
];

/// The meta-capability tool: served by the loop itself and never stored
/// as an added tool. This is the single place the module names it; every
/// dispatch, storage, and listing test goes through is_meta_tool().
const META_TOOL: &str = "figure_out";

fn is_meta_tool(name: &str) -> bool {
    name == META_TOOL
}

struct AddedTool {
    name: String,
    title: String,
    description: String,
    operation: String,
    /// True when the spec was pulled from its catalog row at load time;
    /// those specs live in the catalog and write_source() leaves them there.
    catalog: bool,
    /// The spec's own inputSchema, captured verbatim from its source row at
    /// load time. A catalog-derived spec carries its catalog row's schema
    /// here, so to_json() serves the row's schema as the literal runtime
    /// source rather than a checked mirror. A spec that brings no inputSchema
    /// of its own leaves this None and to_json() falls back to the template.
    schema: Option<Json>,
}

struct HarnessText {
    slots: [String; PARTS.len()],
}

struct Registry {
    root: Option<PathBuf>,
    loaded: bool,
    tools: Vec<AddedTool>,
    falsified: BTreeSet<String>,
    exercised: BTreeSet<String>,
    text: HarnessText,
}

struct Candidate {
    operation: String,
    hypothesis: String,
    component: String,
}

struct Probe {
    operation: String,
    hypothesis: String,
    component: String,
    gain: i64,
    leakage: bool,
    measurement: Json,
}

thread_local! {
    /// Per-thread count of live REGISTRY guards. The self-deadlock class
    /// this canary catches is a guard held across a re-lock on the SAME
    /// thread: std Mutex is non-reentrant, so the second lock blocks that
    /// thread forever and catch_unwind cannot help, because the wedge is
    /// a blocking lock, not a panic. Counting the holds turns the wedge
    /// into a panic the serve path can answer with a frame.
    static HELD_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0usize) };
}

/// Marker carried by the canary panic, so a test can prove the trip came
/// from the registry re-entry check and not from some other panic.
const REGISTRY_REENTRY_MARKER: &str = "capability_loop REGISTRY re-entry";

/// Guard wrapper that decrements HELD_DEPTH when the caller drops it.
/// Deref/DerefMut forward every use the production lock sites make of a
/// plain MutexGuard, so no call site changes.
struct RegistryGuard<'a>(std::sync::MutexGuard<'a, Registry>);

impl<'a> std::ops::Deref for RegistryGuard<'a> {
    type Target = Registry;

    fn deref(&self) -> &Registry {
        &self.0
    }
}

impl<'a> std::ops::DerefMut for RegistryGuard<'a> {
    fn deref_mut(&mut self) -> &mut Registry {
        &mut self.0
    }
}

impl<'a> Drop for RegistryGuard<'a> {
    fn drop(&mut self) {
        HELD_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

fn lock() -> RegistryGuard<'static> {
    static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
        root: None,
        loaded: false,
        tools: Vec::new(),
        falsified: BTreeSet::new(),
        exercised: BTreeSet::new(),
        text: HarnessText::blank(),
    });
    let held = HELD_DEPTH.with(|depth| {
        let now = depth.get() + 1;
        depth.set(now);
        now
    });
    if held != 1 {
        // Re-entry on this thread while a guard is still held: the old
        // `if let` REGISTRY-scrutinee pattern blocked here forever.
        // Restore the depth, then panic (a String payload, so the serve
        // path's panic detail downcast finds it) before re-locking, so
        // the panicking call never blocks on REGISTRY itself.
        HELD_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
        panic!(
            "{}: lock() re-entered on this thread while a REGISTRY guard was still held",
            REGISTRY_REENTRY_MARKER
        );
    }
    RegistryGuard(REGISTRY.lock().unwrap_or_else(|poison| poison.into_inner()))
}

/// The one shared lock for every test whose compound operation spans more
/// than one REGISTRY guard: reset, then bind, then inspect. A module-private
/// lock serializes a module's tests against each other only, but the
/// REGISTRY is process-global: one module's reset can clear another module's
/// bound tools between its bind and its inspection. Every test module in
/// this file serializes on this lock. The mcp_server listing tests reach
/// the same registry through reset_for_listing_test and must hold this lock
/// across their reset-and-inspect window as well.
#[cfg(test)]
pub(crate) static REGISTRY_TEST_LOCK: Mutex<()> = Mutex::new(());

// Set on the thread that holds REGISTRY_TEST_LOCK for the lifetime of its
// RegistryTestGuard. bind_root() consults it: a rebinder already inside a
// test window on its own thread binds directly, because re-acquiring the
// non-reentrant lock would deadlock, while a rebinder from any other thread
// takes the lock and so serializes behind the window. This closes the hole
// where a concurrent Shared::new()/exchange() rebound the registry root
// between a test's bind and its journal read, sending remember()'s journal
// to the wrong root and turning the round-trip proof red.
#[cfg(test)]
thread_local! {
    static IN_TEST_WINDOW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// REGISTRY_TEST_LOCK plus the same-thread window marker. Every holder of
/// REGISTRY_TEST_LOCK acquires it through this guard so the marker always
/// matches lock ownership.
#[cfg(test)]
pub(crate) struct RegistryTestGuard {
    mutex: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl RegistryTestGuard {
    pub(crate) fn acquire() -> Self {
        let mutex = REGISTRY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        IN_TEST_WINDOW.with(|cell| cell.set(true));
        RegistryTestGuard { mutex }
    }
}

#[cfg(test)]
impl Drop for RegistryTestGuard {
    fn drop(&mut self) {
        IN_TEST_WINDOW.with(|cell| cell.set(false));
    }
}

#[cfg(test)]
pub fn bind_root(root: &Path) {
    if IN_TEST_WINDOW.with(|cell| cell.get()) {
        bind_root_inner(root);
    } else {
        let _window = RegistryTestGuard::acquire();
        bind_root_inner(root);
    }
}

#[cfg(not(test))]
pub fn bind_root(root: &Path) {
    bind_root_inner(root);
}

fn bind_root_inner(root: &Path) {
    let mut registry = lock();
    registry.root = Some(root.to_path_buf());
    if !registry.loaded {
        load_disk(&mut registry);
        registry.loaded = true;
    }
}

/// Test-only: reset the registry to a catalog-only state bound to a fresh
/// empty root, so listed_values() deterministically yields the meta head
/// plus the catalog operation tool and nothing from disk. The hot-cold
/// listing pin uses this to reproduce the duplication scenario independent
/// of test order. A caller that goes on to inspect the registry must hold
/// REGISTRY_TEST_LOCK across its reset-and-inspect window; this function
/// does not take the lock itself so such a caller never double-acquires.
#[cfg(test)]
pub fn reset_for_listing_test() {
    // Process-scoped: the GAP-7.2 parallel bar runs three concurrent suite
    // processes, and the listing tests inspect this registry in-process.
    let root = crate::root_hygiene::designated_scratch(
        &std::env::current_dir().expect("current dir"),
    )
    .join("t1-fixtures")
    .join(format!("hot-cold-listing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("fixture root");
    {
        let mut registry = lock();
        registry.tools.clear();
        registry.falsified.clear();
        registry.exercised.clear();
        registry.loaded = false;
    }
    bind_root(&root);
}

static DOCUMENT: Mutex<Option<PathBuf>> = Mutex::new(None);

pub fn bind_document(path: &Path) {
    *DOCUMENT.lock().unwrap_or_else(|poison| poison.into_inner()) = Some(path.to_path_buf());
}

fn bound_document() -> Option<PathBuf> {
    DOCUMENT.lock().unwrap_or_else(|poison| poison.into_inner()).clone()
}

pub fn handles(name: &str) -> bool {
    is_meta_tool(name) || lock().tools.iter().any(|tool| tool.name == name)
}

pub fn call(root: &Path, name: &str, args: &Json) -> Result<Json> {
    bind_root(root);
    if is_meta_tool(name) {
        return figure_out(args);
    }
    let operation = {
        let registry = lock();
        registry.tools.iter().find(|tool| tool.name == name).map(|tool| tool.operation.clone())
    };
    let Some(operation) = operation else {
        return Err(format!("{name} is not in the added tool set"));
    };
    run_operation(&operation, args, root)
}

pub fn extend_tools_json(base: &str) -> String {
    let extras: Vec<String> = listed_objects().into_iter().filter(|object| {
        let Ok(value) = parse(object) else { return false };
        let Ok(name) = value.get("name").and_then(Json::text) else { return false };
        !base.contains(&format!("\"name\":\"{name}\""))
    }).collect();
    if extras.is_empty() {
        return base.to_owned();
    }
    let trimmed = base.trim_end();
    let Some(head) = trimmed.strip_suffix(']') else {
        return base.to_owned();
    };
    let mut out = head.to_owned();
    if !head.trim_end().ends_with('[') {
        out.push(',');
    }
    out.push_str(&extras.join(","));
    out.push(']');
    out
}

pub fn tool_json(name: &str) -> Option<String> {
    listed_objects().into_iter().find(|object| {
        parse(object).ok().and_then(|value| value.get("name").ok().and_then(|item| item.text().ok()).map(str::to_owned)).as_deref() == Some(name)
    })
}

pub fn listed_values() -> Vec<Json> {
    listed_objects().into_iter().filter_map(|object| parse(&object).ok()).collect()
}

fn listed_objects() -> Vec<String> {
    // The meta tool's advertisement derives from its catalog row, the same
    // single source the catalog-driven dispatch advertises from.
    let mut out = Vec::new();
    if let Some(object) = crate::mcp_server::catalog_tool_slices().get(META_TOOL) {
        out.push((*object).to_owned());
    }
    let registry = lock();
    for tool in &registry.tools {
        out.push(tool.to_json().string());
    }
    out
}

fn figure_out(args: &Json) -> Result<Json> {
    // GAP-8.1, Phase-1 lockdown: figure_out ends by persisting harness state
    // and rewriting the program source tree, so a live main checkout is
    // refused before any step runs. The refusal is machine-readable JSON
    // naming workshop_start / workshop_resume as the future route; the Layer
    // 1 workshop under $REA_DATA_DIR/workshop/ replaces direct source
    // mutation. A linked worktree (a `.git` FILE) is not the main checkout
    // and the write path keeps working there.
    if let Some(source) = source_root() {
        if live_checkout(&source) {
            return Err(live_checkout_refusal(
                "figure_out",
                &format!(
                    "Phase 1 lockdown: refusing figure_out against a live REA checkout ({}); \
                     live self-modification is disabled in Phase 1.",
                    source.display()
                ),
                &source,
                &source.join("core").join("added_handlers.rs"),
            ));
        }
    }
    let task = text(args, "task");
    if task.trim().is_empty() {
        return Err("task is required".into());
    }
    let names = capability_names(args, &task)?;
    let parallel = text(args, "mode") == "parallel";
    let component = requested_component(args);
    let mut steps = Vec::new();
    for name in names {
        steps.push(one_capability(args, &task, &name, &component, parallel)?);
    }
    // Persist only what the loop changed. A round in which every capability was
    // falsified, or answered by a tool that already serves the name, added no
    // tool, no harness lesson and no source line, so there is nothing to write
    // — and a refused write must not swallow the diagnosis the round produced,
    // which is the falsified candidates plus the exploration hand-off that
    // rides with them.
    let adopted = steps
        .iter()
        .any(|step| matches!(step.get("adopted"), Ok(Bool(true))));
    let source_note = if adopted {
        persist_all()?
    } else {
        "nothing was adopted; no source or harness state was written".to_owned()
    };
    Ok(obj(vec![
        ("task", s(&task)),
        ("mode", s(if parallel { "parallel" } else { "sequential" })),
        ("adopted", Bool(adopted)),
        ("steps", Arr(steps)),
        ("source_updated", Bool(adopted)),
        ("source_note", s(&source_note)),
        ("experience_recorded", Bool(adopted)),
    ]))
}

fn one_capability(args: &Json, task: &str, name: &str, component: &str, parallel: bool) -> Result<Json> {
    // A catalog entry describes a tool, it does not replace one the added tool set serves.
    if crate::mcp_server::catalog_contains(name) && !handles(name) {
        return Ok(obj(vec![
            ("capability", s(name)),
            ("adopted", Bool(false)),
            ("called", Bool(false)),
            ("reason", s("the catalog already has this tool")),
        ]));
    }
    // The measurement path re-locks the registry, so the guard is dropped before it runs.
    let existing = {
        let registry = lock();
        registry
            .tools
            .iter()
            .find(|tool| tool.name == name)
            .map(|tool| tool.operation.clone())
    };
    if let Some(existing) = existing {
        let measurement = run_operation(&existing, args, &bound_root())?;
        return Ok(obj(vec![
            ("capability", s(name)),
            ("adopted", Bool(false)),
            ("called", Bool(true)),
            ("tool", s(name)),
            ("measurement", measurement),
        ]));
    }
    let operation = infer_operation(task, &text(args, "operation"));
    if operation == "rebuild" {
        let measurement = run_operation("rebuild", args, &bound_root())?;
        return Ok(obj(vec![
            ("capability", s(name)),
            ("adopted", Bool(false)),
            ("called", Bool(true)),
            ("measurement", measurement),
        ]));
    }
    let evidence = recorded_evidence();
    let candidates = propose(name, task, &operation, component, parallel, &evidence);
    let probes = probe_candidates(args, task, &candidates, parallel);
    let Some(winner) = compose(&probes, &evidence) else {
        for probe in &probes {
            lock().falsified.insert(hypothesis_key(&probe.component, &probe.hypothesis));
        }
        journal_falsified(task, name, &probes);
        let why = if probes.is_empty() {
            "no candidate changed the outcome".to_owned()
        } else {
            "every candidate was already shown not to help, copied an expected answer, or produced no measured gain".to_owned()
        };
        // Phase 6 no-give-up: zero candidates is not an ending. The
        // exploration graph's next concrete step rides with the falsified
        // diagnosis; it names an existing tool, passes the abandons_goal gate,
        // never names figure_out itself, and never asks the caller to take
        // over.
        let continuation = crate::access_engine::explore::figure_out_continuation();
        let next_tool = text(&continuation, "tool");
        let next_step = text(&continuation, "instruction");
        return Ok(obj(vec![
            ("task", s(task)),
            ("capability", s(name)),
            ("adopted", Bool(false)),
            ("called", Bool(false)),
            ("reason", s(&why)),
            ("candidates", Num(probes.len().to_string())),
            ("next_tool", s(&next_tool)),
            ("next_step", s(&next_step)),
            ("exploration", continuation),
            (
                "statement",
                s("no candidate changed the outcome; the next concrete step names an existing tool and the exploration does not stop here"),
            ),
        ]));
    };
    adopt(name, &winner.operation, task);
    let measurement = run_operation(&winner.operation, args, &bound_root())?;
    remember(task, name, &winner);
    let probe_rows = probes.iter().map(|probe| obj(vec![
        ("operation", s(&probe.operation)),
        ("hypothesis", s(&probe.hypothesis)),
        ("baseline", s("absent")),
        ("gain", Num(probe.gain.to_string())),
        ("leakage", Bool(probe.leakage)),
        ("kept", Bool(probe.operation == winner.operation && probe.hypothesis == winner.hypothesis)),
    ])).collect();
    Ok(obj(vec![
        ("capability", s(name)),
        ("adopted", Bool(true)),
        ("called", Bool(true)),
        ("tool", s(name)),
        ("operation", s(&winner.operation)),
        ("component", s(&winner.component)),
        ("baseline", s("absent")),
        ("gain", Num(winner.gain.to_string())),
        ("measurement", measurement),
        ("probes", Arr(probe_rows)),
    ]))
}

fn capability_names(args: &Json, task: &str) -> Result<Vec<String>> {
    let mut names = Vec::new();
    if let Ok(Arr(items)) = args.get("capabilities") {
        for item in items {
            if let Ok(name) = item.text() {
                if !name.trim().is_empty() {
                    names.push(clean_name(name)?);
                }
            }
        }
    }
    let one = text(args, "capability");
    if !one.trim().is_empty() {
        let cleaned = clean_name(&one)?;
        if !names.iter().any(|name| name == &cleaned) {
            names.push(cleaned);
        }
    }
    if names.is_empty() {
        names.push(clean_name(&infer_name(task))?);
    }
    Ok(names)
}

fn clean_name(raw: &str) -> Result<String> {
    let mut out = String::new();
    for character in raw.chars() {
        if character.is_ascii_alphanumeric() {
            out.push(character.to_ascii_lowercase());
        } else if character == '_' || character == '-' || character == ' ' {
            out.push('_');
        }
    }
    while out.contains("__") {
        out = out.replace("__", "_");
    }
    let out = out.trim_matches('_').to_string();
    if out.is_empty() || !out.chars().next().is_some_and(|character| character.is_ascii_lowercase()) {
        return Err("a capability name must start with a letter".into());
    }
    if out.len() > 64 {
        return Err("a capability name is too long".into());
    }
    Ok(out)
}

fn infer_name(task: &str) -> String {
    let lower = task.to_lowercase();
    for marker in ["named ", "tool "] {
        if let Some(rest) = lower.split(marker).nth(1) {
            let token = rest.split_whitespace().next().unwrap_or("");
            if let Ok(name) = clean_name(token) {
                return name;
            }
        }
    }
    "span_measure".into()
}

fn requested_component(args: &Json) -> String {
    let raw = text(args, "component");
    if PARTS.contains(&raw.as_str()) || raw == "tool" {
        raw
    } else {
        "tool".into()
    }
}

fn infer_operation(task: &str, explicit: &str) -> String {
    if OPERATIONS.contains(&explicit) {
        return explicit.to_owned();
    }
    let task = task.to_lowercase();
    let length = task.contains("length") || task.contains("byte");
    let lines = task.contains("line");
    let digest = task.contains("digest") || task.contains("hash") || task.contains("sha");
    let marked = [length, lines, digest].into_iter().filter(|flag| *flag).count();
    if task.contains("rebuild the program") {
        return "rebuild".into();
    }
    if marked > 1 || task.contains("span") {
        return "span".into();
    }
    if digest {
        return "content_digest".into();
    }
    if lines {
        return "line_count".into();
    }
    if length {
        return "byte_length".into();
    }
    if task.contains("prefix") {
        return "prefix".into();
    }
    if task.contains("suffix") {
        return "suffix".into();
    }
    "span".into()
}

fn propose(name: &str, task: &str, operation: &str, component: &str, parallel: bool, evidence: &RecordedEvidence) -> Vec<Candidate> {
    let mut operations = vec![operation.to_owned()];
    if parallel {
        for extra in ["span", "byte_length", "line_count", "content_digest"] {
            if extra != operation && task_wants(task, extra) && !operations.iter().any(|item| item == extra) {
                operations.push(extra.to_owned());
            }
        }
    } else {
        for extra in ["span", "byte_length", "line_count", "content_digest", "prefix", "suffix"] {
            if extra != operation && task_wants(task, extra) && !operations.iter().any(|item| item == extra) {
                operations.push(extra.to_owned());
            }
        }
    }
    let falsified = lock().falsified.clone();
    let mut candidates: Vec<Candidate> = operations.into_iter().filter_map(|operation| {
        let hypothesis = format!("a reusable {operation} tool covers {name}");
        let component = if component.is_empty() { "tool".into() } else { component.to_owned() };
        let key = hypothesis_key(&component, &hypothesis);
        if falsified.contains(&key) {
            None
        } else {
            Some(Candidate { operation, hypothesis, component })
        }
    }).collect();
    candidates.sort_by(|left, right| {
        recorded_weight(&right.operation, evidence).cmp(&recorded_weight(&left.operation, evidence))
    });
    candidates
}

fn task_wants(task: &str, operation: &str) -> bool {
    let task = task.to_lowercase();
    match operation {
        "span" => task.contains("span") || ((task.contains("length") || task.contains("byte")) && (task.contains("line") || task.contains("digest") || task.contains("hash"))),
        "byte_length" => task.contains("length") || task.contains("byte"),
        "line_count" => task.contains("line"),
        "content_digest" => task.contains("digest") || task.contains("hash") || task.contains("sha"),
        "prefix" => task.contains("prefix"),
        "suffix" => task.contains("suffix"),
        _ => false,
    }
}

const LESSON_ADOPTED: &str = "Adopted ";
const LESSON_GAIN: &str = " gain was ";

struct Recorded {
    uses: u64,
    gain: i64,
}

type RecordedEvidence = BTreeMap<String, Recorded>;

fn recorded_evidence() -> RecordedEvidence {
    let registry = lock();
    recorded_lessons(&registry.text)
}

fn recorded_lessons(text: &HarnessText) -> RecordedEvidence {
    let mut out = RecordedEvidence::new();
    for slot in &text.slots {
        for line in slot.lines() {
            let Some((operation, gain)) = lesson_record(line) else { continue };
            let entry = out.entry(operation).or_insert(Recorded { uses: 0, gain: 0 });
            entry.uses += 1;
            entry.gain += gain;
        }
    }
    out
}

fn lesson_record(line: &str) -> Option<(String, i64)> {
    if !line.starts_with(LESSON_ADOPTED) {
        return None;
    }
    let (head, tail) = line.split_once(LESSON_GAIN)?;
    let operation = head.rsplit(|character: char| !(character.is_ascii_alphanumeric() || character == '_')).next()?;
    if !OPERATIONS.contains(&operation) {
        return None;
    }
    let gain = tail.split('.').next()?.trim().parse::<i64>().ok()?;
    Some((operation.to_owned(), gain))
}

fn recorded_weight(operation: &str, evidence: &RecordedEvidence) -> (u64, i64) {
    evidence.get(operation).map(|record| (record.uses, record.gain)).unwrap_or((0, 0))
}

fn probe_candidates(args: &Json, task: &str, candidates: &[Candidate], parallel: bool) -> Vec<Probe> {
    let expected = text(args, "expected");
    let measure_one = |candidate: &Candidate| -> Probe {
        let measurement = run_operation(&candidate.operation, args, Path::new(""));
        let measured = measurement.is_ok();
        let leakage = !expected.is_empty() && measurement.as_ref().ok().is_some_and(|value| value.string().contains(&expected));
        let gain = if measured && !leakage { coverage(&candidate.operation, task) } else { 0 };
        Probe {
            operation: candidate.operation.clone(),
            hypothesis: candidate.hypothesis.clone(),
            component: candidate.component.clone(),
            gain,
            leakage,
            measurement: measurement.unwrap_or(s("absent")),
        }
    };
    if !parallel || candidates.len() <= 1 {
        let mut out = Vec::new();
        for candidate in candidates {
            let probe = measure_one(candidate);
            let kept = probe.gain > 0 && !probe.leakage;
            out.push(probe);
            if !parallel && kept {
                break;
            }
        }
        return out;
    }
    let jobs: Vec<Candidate> = candidates.iter().map(|candidate| Candidate {
        operation: candidate.operation.clone(),
        hypothesis: candidate.hypothesis.clone(),
        component: candidate.component.clone(),
    }).collect();
    std::thread::scope(|scope| {
        let mut joins = Vec::new();
        for job in &jobs {
            joins.push(scope.spawn(|| measure_one(job)));
        }
        joins.into_iter().map(|join| join.join().unwrap_or_else(|_| Probe {
            operation: String::new(),
            hypothesis: String::new(),
            component: String::new(),
            gain: 0,
            leakage: false,
            measurement: s("absent"),
        })).collect()
    })
}

fn coverage(operation: &str, task: &str) -> i64 {
    let task = task.to_lowercase();
    let mut score = 0i64;
    if matches!(operation, "span" | "byte_length") && (task.contains("length") || task.contains("byte")) {
        score += 1;
    }
    if matches!(operation, "span" | "line_count") && task.contains("line") {
        score += 1;
    }
    if matches!(operation, "span" | "content_digest") && (task.contains("digest") || task.contains("hash") || task.contains("sha")) {
        score += 1;
    }
    if matches!(operation, "prefix") && task.contains("prefix") {
        score += 1;
    }
    if matches!(operation, "suffix") && task.contains("suffix") {
        score += 1;
    }
    if score == 0 { 1 } else { score }
}

fn compose(probes: &[Probe], evidence: &RecordedEvidence) -> Option<Probe> {
    probes.iter().filter(|probe| probe.gain > 0 && !probe.leakage && !probe.operation.is_empty()).max_by(|left, right| {
        left.gain.cmp(&right.gain).then_with(|| operation_rank(&left.operation, evidence).cmp(&operation_rank(&right.operation, evidence)))
    }).map(|probe| Probe {
        operation: probe.operation.clone(),
        hypothesis: probe.hypothesis.clone(),
        component: probe.component.clone(),
        gain: probe.gain,
        leakage: probe.leakage,
        measurement: probe.measurement.clone(),
    })
}

fn operation_rank(operation: &str, evidence: &RecordedEvidence) -> ((u64, i64), i64) {
    (recorded_weight(operation, evidence), compiled_rank(operation))
}

fn compiled_rank(operation: &str) -> i64 {
    match operation {
        "span" => 5,
        "content_digest" => 4,
        "byte_length" => 3,
        "line_count" => 2,
        "prefix" | "suffix" => 1,
        _ => 0,
    }
}

fn adopt(name: &str, operation: &str, task: &str) {
    let description = format!("Measure {operation} for text supplied by the caller or for the exact bytes of a local file. Added while figuring out: {task}");
    let tool = AddedTool {
        name: name.to_owned(),
        title: title_for(name),
        description,
        operation: operation.to_owned(),
        catalog: false,
        schema: None,
    };
    let mut registry = lock();
    if registry.tools.iter().any(|item| item.name == tool.name) {
        return;
    }
    registry.tools.push(tool);
    registry.exercised.insert("tool".into());
}

fn title_for(name: &str) -> String {
    name.split('_').filter(|part| !part.is_empty()).map(|part| {
        let mut characters = part.chars();
        match characters.next() {
            Some(first) => first.to_ascii_uppercase().to_string() + characters.as_str(),
            None => String::new(),
        }
    }).collect::<Vec<_>>().join(" ")
}

fn journal_falsified(task: &str, name: &str, probes: &[Probe]) {
    let root = lock().root.clone();
    let Some(root) = root else { return };
    let dir = root.join("harness");
    let _ = fs::create_dir_all(&dir);
    let path = dir.join("experience.jsonl");
    for probe in probes {
        let line = obj(vec![
            ("task", s(task)),
            ("tool", s(name)),
            ("kind", s("falsified")),
            ("component", s(&probe.component)),
            ("hypothesis", s(&probe.hypothesis)),
        ]).string();
        let mut file = fs::OpenOptions::new().create(true).append(true).open(&path);
        if let Ok(handle) = file.as_mut() {
            use std::io::Write;
            let _ = writeln!(handle, "{line}");
        }
    }
}

fn remember(task: &str, name: &str, winner: &Probe) {
    let lesson = format!(
        "Adopted {name} after the catalog had no tool for it. Baseline was absent and {operation} gain was {gain}. {hypothesis}",
        operation = winner.operation,
        gain = winner.gain,
        hypothesis = winner.hypothesis,
    );
    let mut registry = lock();
    let part = lesson_slot(&winner.component, &registry.exercised);
    set_part(&mut registry.text, &part, &lesson);
    registry.exercised.insert(part.clone());
    registry.exercised.insert(winner.component.clone());
    let root = registry.root.clone();
    drop(registry);
    if let Some(root) = root {
        let dir = root.join("harness");
        let _ = fs::create_dir_all(&dir);
        let line = obj(vec![
            ("task", s(task)),
            ("tool", s(name)),
            ("part", s(&part)),
            ("component", s(&winner.component)),
            ("lesson", s(&lesson)),
        ]).string();
        let path = dir.join("experience.jsonl");
        let mut file = fs::OpenOptions::new().create(true).append(true).open(path);
        if let Ok(handle) = file.as_mut() {
            use std::io::Write;
            let _ = writeln!(handle, "{line}");
        }
    }
}

fn lesson_slot(component: &str, exercised: &BTreeSet<String>) -> String {
    if PARTS.contains(&component) {
        component.to_owned()
    } else {
        next_part(exercised)
    }
}

fn next_part(exercised: &BTreeSet<String>) -> String {
    PARTS.iter().copied().find(|part| !exercised.contains(*part)).unwrap_or("memory").to_owned()
}

fn set_part(text: &mut HarnessText, part: &str, lesson: &str) {
    let Some(index) = PARTS.iter().position(|item| *item == part) else { return };
    let slot = &mut text.slots[index];
    if !slot.is_empty() {
        slot.push('\n');
    }
    slot.push_str(lesson);
}

fn hypothesis_key(component: &str, hypothesis: &str) -> String {
    format!("{component}|{hypothesis}")
}

struct Measured {
    bytes: Vec<u8>,
    source: String,
    location: Option<String>,
}

const MEASURED_EDGE: usize = 64;
const HEX: &[u8; 16] = b"0123456789abcdef";

fn measure_input(args: &Json) -> Result<Measured> {
    if let Ok(value) = args.get("body") {
        return Ok(Measured {
            bytes: value.text()?.as_bytes().to_vec(),
            source: "caller text".to_owned(),
            location: None,
        });
    }
    for key in ["path", "document"] {
        if let Ok(value) = args.get(key) {
            let location = value.text()?;
            let bytes = fs::read(location).map_err(|error| format!("{location} could not be read: {error}"))?;
            return Ok(Measured { bytes, source: "file".to_owned(), location: Some(location.to_owned()) });
        }
    }
    if let Some(location) = bound_document() {
        let shown = location.to_string_lossy().into_owned();
        let bytes = fs::read(&location).map_err(|error| format!("{shown} could not be read: {error}"))?;
        return Ok(Measured { bytes, source: "session document".to_owned(), location: Some(shown) });
    }
    Err("body is required".into())
}

fn report(operation: &str, measured: &Measured, rows: Vec<(&str, Json)>) -> Json {
    let mut fields: Vec<(&str, Json)> = vec![("operation", s(operation))];
    if let Some(location) = &measured.location {
        fields.push(("source", s(&measured.source)));
        fields.push(("path", s(location)));
    }
    fields.extend(rows);
    obj(fields)
}

fn line_total(bytes: &[u8]) -> u64 {
    if bytes.is_empty() {
        return 0;
    }
    let breaks = bytes.iter().filter(|byte| **byte == b'\n').count() as u64;
    if bytes.last() == Some(&b'\n') { breaks } else { breaks + 1 }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn measured_edge(bytes: &[u8], front: bool) -> &[u8] {
    let count = MEASURED_EDGE.min(bytes.len());
    if front {
        &bytes[..count]
    } else {
        &bytes[bytes.len() - count..]
    }
}

fn run_operation(operation: &str, args: &Json, root: &Path) -> Result<Json> {
    if operation == "rebuild" {
        return rebuild(boolean(args, "reexec"), root);
    }
    let measured = measure_input(args)?;
    let bytes = &measured.bytes;
    let length = bytes.len() as u64;
    let lines = line_total(bytes);
    let digest = crate::cdp_client::sha256_hex(bytes);
    match operation {
        "byte_length" => Ok(report("byte_length", &measured, vec![("byte_length", Num(length.to_string()))])),
        "line_count" => Ok(report("line_count", &measured, vec![("line_count", Num(lines.to_string()))])),
        "content_digest" => Ok(report("content_digest", &measured, vec![("content_digest", s(&digest))])),
        "prefix" | "suffix" => {
            let (value, encoding) = match std::str::from_utf8(bytes) {
                Ok(value) => (take_end(value, operation == "prefix"), "text"),
                Err(_) => (hex_bytes(measured_edge(bytes, operation == "prefix")), "hex"),
            };
            Ok(report(operation, &measured, vec![
                (operation, s(&value)),
                ("encoding", s(encoding)),
                ("byte_length", Num((value.len() as u64).to_string())),
            ]))
        }
        "span" => Ok(report("span", &measured, vec![
            ("byte_length", Num(length.to_string())),
            ("line_count", Num(lines.to_string())),
            ("content_digest", s(&digest)),
        ])),
        other => Err(format!("no measurement is defined for {other}")),
    }
}

fn take_end(body: &str, front: bool) -> String {
    let count = body.chars().count();
    if count <= 64 {
        return body.to_owned();
    }
    if front {
        body.chars().take(64).collect()
    } else {
        body.chars().skip(count - 64).collect()
    }
}

fn bound_root() -> PathBuf {
    lock().root.clone().unwrap_or_else(|| PathBuf::from("analysis-data"))
}

fn rebuild(reexec: bool, root: &Path) -> Result<Json> {
    let source = source_root().ok_or("The program source tree was not found.")?;
    // GAP-8.1, Phase-1 lockdown: compiling the live tree and re-executing
    // it as a child --mcp daemon is live self-modification. Phase 1 refuses
    // both from the live main checkout, so rebuild() answers with the
    // structured lockdown error instead. The sanctioned route the error
    // names is workshop_start / workshop_resume; the Layer 1 workshop under
    // $REA_DATA_DIR/workshop/ is the replacement. A linked worktree keeps
    // the rebuild-and-reexec path exactly as today.
    if live_checkout(&source) {
        return Err(live_checkout_refusal(
            "rebuild",
            &format!(
                "Phase 1 lockdown: live self-modification is disabled in Phase 1; \
                 refusing to rebuild {} from a live REA checkout and to spawn a \
                 child --mcp daemon.",
                source.display()
            ),
            &source,
            &source.join("core").join("service.rs"),
        ));
    }
    let rustc = std::env::var_os("RUSTC").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("rustc"));
    let out_dir = source.join("build");
    fs::create_dir_all(&out_dir).map_err(|error| error.to_string())?;
    let exe = out_dir.join(format!("subject-inspect{}", std::env::consts::EXE_SUFFIX));
    let output = std::process::Command::new(&rustc)
        .arg("--edition").arg("2021")
        .arg("--crate-name").arg("subject_inspect")
        .arg("--crate-type").arg("bin")
        .arg("-o").arg(&exe)
        .arg(source.join("core").join("service.rs"))
        .current_dir(&source)
        .output()
        .map_err(|error| format!("rustc could not start: {error}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        let start = err.len().saturating_sub(2000);
        return Err(format!("rebuild failed: {}", &err[start..]));
    }
    let mut fields = vec![
        ("operation", s("rebuild")),
        ("rebuilt", Bool(true)),
        ("executable", s(&exe.to_string_lossy())),
    ];
    if reexec {
        let data = if root.as_os_str().is_empty() {
            source.join("analysis-data")
        } else {
            root.to_path_buf()
        };
        let child = std::process::Command::new(&exe)
            .arg("--mcp")
            .arg("--data-dir")
            .arg(&data)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|error| format!("re-exec failed: {error}"))?;
        fields.push(("process", Num(child.id().to_string())));
    }
    Ok(obj(fields))
}

fn persist_all() -> Result<String> {
    // GAP-8.1, Phase-1 lockdown: persisting harness state is part of the
    // capability loop's live-checkout mutation, so refuse before writing any
    // harness file or calling write_source(). The refusal is machine-readable
    // JSON naming workshop_start / workshop_resume as the future route; a
    // linked worktree keeps the persist path exactly as today.
    if let Some(source) = source_root() {
        if live_checkout(&source) {
            return Err(live_checkout_refusal(
                "persist_all",
                &format!(
                    "Phase 1 lockdown: refusing to persist harness state for a live REA \
                     checkout ({}); live self-modification is disabled in Phase 1.",
                    source.display()
                ),
                &source,
                &source.join("core").join("added_handlers.rs"),
            ));
        }
    }
    let registry = lock();
    let root = registry.root.clone();
    let tools: Vec<Json> = registry.tools.iter().map(AddedTool::to_json).collect();
    let exercised = registry.exercised.clone();
    let falsified = registry.falsified.clone();
    let text = registry.text.to_json(&exercised, &falsified);
    drop(registry);
    if let Some(root) = root.as_ref() {
        let dir = root.join("harness");
        fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        fs::write(dir.join("added_tools.json"), Arr(tools).string()).map_err(|error| error.to_string())?;
        fs::write(dir.join("state.json"), text.string()).map_err(|error| error.to_string())?;
    }
    write_source()?;
    Ok("source and harness state were written".into())
}

fn write_source() -> Result<()> {
    let source = source_root().ok_or("The program source tree was not found.")?;
    let path = source.join("core").join("added_handlers.rs");
    // GAP-8.1, Phase-1 lockdown: the live main checkout is the running
    // program's own tree. Rewriting core/added_handlers.rs inside it is
    // live self-modification, which Phase 1 refuses with the structured
    // lockdown error naming workshop_start / workshop_resume. A linked
    // worktree (a `.git` FILE) keeps the rewrite exactly as today.
    if live_checkout(&source) {
        return Err(live_checkout_refusal(
            "write_source",
            &format!(
                "Phase 1 lockdown: refusing to rewrite {} inside a live REA checkout. \
                 Live-checkout mutation of the program source tree is disabled in \
                 Phase 1.",
                path.display()
            ),
            &source,
            &path,
        ));
    }
    let tools: Vec<String> = lock().tools.iter().filter(|tool| !tool.catalog).map(|tool| tool.to_json().string()).collect();
    for spec in &tools {
        if spec.contains("\"#") {
            return Err("a tool specification cannot be stored in source".into());
        }
    }
    let mut body = String::from("//! Tool specifications the program wrote while adding a missing capability.\n");
    body.push_str("pub fn specs() -> &'static [&'static str] {\n    &[\n");
    for spec in &tools {
        body.push_str("        r#\"");
        body.push_str(spec);
        body.push_str("\"#,\n");
    }
    body.push_str("    ]\n}\n");
    let temporary = path.with_extension("rs.tmp");
    fs::write(&temporary, body).map_err(|error| error.to_string())?;
    fs::rename(&temporary, &path).map_err(|error| error.to_string())?;
    Ok(())
}

/// True when the directory is a live MAIN checkout: the program source tree
/// the running service itself was built from. GAP-8.1 Phase 1 refuses every
/// mutation of such a tree; the Layer 1 workshop under
/// $REA_DATA_DIR/workshop/ replaces direct source mutation.
///
/// The discriminator is the git shape, not the presence of the source tree:
/// a linked worktree also carries core/service.rs, and the lane write path
/// must keep working there, so only a `.git` DIRECTORY (the real git
/// directory) marks the main checkout. A linked worktree's `.git` is a FILE
/// (the gitdir pointer), and a tree with no `.git` entry at all is by
/// definition not a git main checkout. fs::metadata follows symlinks, so a
/// symlinked `.git` classifies by its target. Pure std: no external program
/// on the decision path (R1).
fn live_checkout(root: &Path) -> bool {
    matches!(
        fs::metadata(root.join(".git")).map(|meta| meta.is_dir()),
        Ok(true)
    )
}

/// The `.git` shape measured at a root, named in the refusal's details so
/// the error carries the fact that decided the refusal: "main_checkout" (a
/// `.git` directory), "linked_worktree" (a `.git` file), or "none" (no
/// `.git` entry).
fn git_shape(root: &Path) -> &'static str {
    match fs::metadata(root.join(".git")) {
        Ok(meta) if meta.is_dir() => "main_checkout",
        Ok(meta) if meta.is_file() => "linked_worktree",
        _ => "none",
    }
}

/// The GAP-8.1 lockdown refusal, machine-readable JSON in the product's
/// structured-error vocabulary (the same envelope structured_tool_error
/// emits), so a caller parses `error.remediation.tools` — workshop_start
/// and workshop_resume, the sanctioned route — instead of reading prose.
/// The serve path passes an Err string that parses as an object carrying an
/// "error" key through untouched (structured_tool_error), so no new error
/// channel is invented: capability_loop still answers crate::Result<_, String>.
fn live_checkout_refusal(operation: &str, message: &str, root: &Path, source_file: &Path) -> String {
    let action = format!(
        "{message} Live self-modification of the program source tree is disabled in \
         Phase 1. Start a Layer 1 workshop with workshop_start, or continue the \
         existing one with workshop_resume, under $REA_DATA_DIR/workshop/ instead of \
         rewriting the checkout directly."
    );
    obj(vec![("error", obj(vec![
        ("code", s("live_checkout_lockdown")),
        ("category", s("refused")),
        ("message", s(message)),
        ("retryable", Bool(false)),
        ("remediation", obj(vec![
            ("action", s(&action)),
            ("tools", Arr(vec![s("workshop_start"), s("workshop_resume")])),
        ])),
        ("details", obj(vec![
            ("operation", s(operation)),
            ("root", s(&root.display().to_string())),
            ("git_shape", s(git_shape(root))),
            ("source_file", s(&source_file.display().to_string())),
        ])),
    ]))]).string()
}

fn source_root() -> Option<PathBuf> {
    let mut starts = Vec::new();
    if let Ok(current) = std::env::current_dir() {
        starts.push(current);
    }
    if let Ok(executable) = std::env::current_exe() {
        if let Some(parent) = executable.parent() {
            starts.push(parent.to_path_buf());
        }
    }
    for start in starts {
        let mut dir = start;
        for _ in 0..6 {
            if dir.join("core").join("service.rs").is_file() {
                return Some(dir);
            }
            let Some(parent) = dir.parent() else { break };
            if parent == dir {
                break;
            }
            dir = parent.to_path_buf();
        }
    }
    None
}

fn load_disk(registry: &mut Registry) {
    registry.text = default_text();
    // Catalog-first: a catalog row that carries an operation field is the
    // durable spec for the tool it names. push_tool() keeps the first
    // copy, so the catalog wins over any later literal or disk copy.
    for (name, slice) in crate::mcp_server::catalog_tool_slices() {
        if is_meta_tool(name) {
            continue;
        }
        let Ok(value) = parse(slice) else { continue };
        if text(&value, "operation").is_empty() {
            continue;
        }
        if let Some(tool) = AddedTool::from_json(&value, true) {
            push_tool(registry, tool);
        }
    }
    for spec in crate::added_handlers::specs() {
        if let Ok(value) = parse(spec) {
            if let Some(tool) = AddedTool::from_json(&value, false) {
                push_tool(registry, tool);
            }
        }
    }
    let Some(root) = registry.root.clone() else { return };
    let tools_path = root.join("harness").join("added_tools.json");
    if let Ok(document) = fs::read_to_string(&tools_path) {
        if let Ok(Arr(items)) = parse(&document) {
            for item in items {
                if let Some(tool) = AddedTool::from_json(&item, false) {
                    push_tool(registry, tool);
                }
            }
        }
    }
    let mut journal_filled = [false; PARTS.len()];
    let journal_path = root.join("harness").join("experience.jsonl");
    if let Ok(document) = fs::read_to_string(&journal_path) {
        for line in document.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Ok(value) = parse(line) else { continue };
            if text(&value, "kind") == "falsified" {
                let key = hypothesis_key(&text(&value, "component"), &text(&value, "hypothesis"));
                registry.falsified.insert(key);
                continue;
            }
            let lesson = text(&value, "lesson");
            if lesson.is_empty() {
                continue;
            }
            let part_field = text(&value, "part");
            let part = if PARTS.contains(&part_field.as_str()) {
                part_field.clone()
            } else {
                next_part(&registry.exercised)
            };
            let component = text(&value, "component");
            if let Some(index) = PARTS.iter().position(|item| *item == part.as_str()) {
                set_part(&mut registry.text, &part, &lesson);
                journal_filled[index] = true;
                registry.exercised.insert(part.clone());
            }
            if !component.is_empty() {
                registry.exercised.insert(component);
            }
        }
    }
    let state_path = root.join("harness").join("state.json");
    if let Ok(document) = fs::read_to_string(state_path) {
        if let Ok(value) = parse(&document) {
            for (index, part) in PARTS.iter().enumerate() {
                if journal_filled[index] {
                    continue;
                }
                let stored = text(&value, part);
                let current = registry.text.slots[index].clone();
                registry.text.slots[index] = prefer(&current, &stored);
            }
            if let Ok(Arr(items)) = value.get("exercised") {
                for item in items {
                    if let Ok(name) = item.text() {
                        registry.exercised.insert(name.to_owned());
                    }
                }
            }
            if let Ok(Arr(items)) = value.get("falsified") {
                for item in items {
                    if let Ok(name) = item.text() {
                        registry.falsified.insert(name.to_owned());
                    }
                }
            }
        }
    }
}

fn prefer(current: &str, stored: &str) -> String {
    if stored.trim().is_empty() { current.to_owned() } else { stored.to_owned() }
}

fn push_tool(registry: &mut Registry, tool: AddedTool) {
    if !is_meta_tool(&tool.name) && !registry.tools.iter().any(|item| item.name == tool.name) {
        registry.tools.push(tool);
    }
}

fn default_text() -> HarnessText {
    HarnessText {
        slots: [
            "Figure out the task from the catalog. If a capability is missing, add a tool and call it. Devices reached over the network and devices plugged in over USB are in scope. A device that is not present on this host is a host limit.".to_owned(),
            "Keep an edit when the contrast against the current behavior shows a measured gain. Do not redraw a hypothesis that produced no gain.".to_owned(),
            "Prefer one reusable tool over a bundle of unrelated edits.".to_owned(),
            String::new(),
            "Carry the task text, the catalog, and the lesson list into the next step.".to_owned(),
            String::new(),
            String::new(),
            "Split a task into one capability at a time and finish each capability before the next.".to_owned(),
        ],
    }
}

impl AddedTool {
    fn to_json(&self) -> Json {
        // The spec's own inputSchema is the literal runtime source whenever
        // its source row carried one — every catalog-derived spec does — so
        // the served schema IS the catalog row, not a template that a per-tool
        // pin merely checks. The fixed template is the fallback only for a
        // spec that brought no inputSchema of its own.
        let input_schema = self.schema.clone().unwrap_or_else(|| obj(vec![
            ("type", s("object")),
            ("properties", obj(vec![
                ("body", obj(vec![
                    ("type", s("string")),
                    ("description", s("Text to measure. Measured when supplied; otherwise the exact bytes of path, document, or the session document are measured.")),
                ])),
                ("path", obj(vec![
                    ("type", s("string")),
                    ("description", s("Local file whose exact bytes are measured when body is absent.")),
                ])),
                ("document", obj(vec![
                    ("type", s("string")),
                    ("description", s("Same as path. When body and both path keys are absent the session document is measured.")),
                ])),
            ])),
            ("required", Arr(vec![])),
            ("additionalProperties", Bool(true)),
        ]));
        obj(vec![
            ("name", s(&self.name)),
            ("title", s(&self.title)),
            ("description", s(&self.description)),
            ("operation", s(&self.operation)),
            ("inputSchema", input_schema),
        ])
    }

    /// Builds the stored spec from a serialized tool object. `catalog`
    /// marks a spec whose durable home is its catalog row; the literal
    /// sources (added_handlers.rs, added_tools.json) always pass false.
    fn from_json(value: &Json, catalog: bool) -> Option<Self> {
        let name = value.get("name").ok()?.text().ok()?.to_owned();
        if name.is_empty() || is_meta_tool(&name) {
            return None;
        }
        let operation = text(value, "operation");
        let operation = if OPERATIONS.contains(&operation.as_str()) { operation } else { "span".into() };
        let stored_title = text(value, "title");
        let title = if stored_title.is_empty() { title_for(&name) } else { stored_title };
        let stored_description = text(value, "description");
        let description = if stored_description.is_empty() { format!("Measure {operation}") } else { stored_description };
        let schema = value.get("inputSchema").ok().cloned();
        Some(Self { name, title, description, operation, catalog, schema })
    }
}

impl HarnessText {
    const fn blank() -> Self {
        Self { slots: [const { String::new() }; PARTS.len()] }
    }

    fn to_json(&self, exercised: &BTreeSet<String>, falsified: &BTreeSet<String>) -> Json {
        let exercised: Vec<Json> = exercised.iter().map(|item| s(item)).collect();
        let falsified: Vec<Json> = falsified.iter().map(|item| s(item)).collect();
        let mut fields: Vec<(&str, Json)> = PARTS.iter()
            .zip(self.slots.iter())
            .map(|(part, slot)| (*part, s(slot)))
            .collect();
        fields.push(("exercised", Arr(exercised)));
        fields.push(("falsified", Arr(falsified)));
        obj(fields)
    }
}

/// Journal-as-truth: experience.jsonl is the durable record. A fresh
/// registry rebuilds lessons, falsifications, and legacy rows from the
/// journal alone; state.json fills only journal-untouched slots.
#[cfg(test)]
mod journal_as_truth {
    use super::{bind_root, hypothesis_key, journal_falsified, lock, remember, HarnessText, PARTS, Probe};
    use crate::{obj, s, Json};
    use std::fs;
    use std::path::PathBuf;

    fn serialize<T>(body: impl FnOnce() -> T) -> T {
        let _guard = super::RegistryTestGuard::acquire();
        body()
    }

    // Process-scoped: the GAP-7.2 parallel bar runs three concurrent suite
    // processes, and REGISTRY_TEST_LOCK only serializes inside one.
    fn fixture_root(tag: &str) -> PathBuf {
        let root = crate::root_hygiene::designated_scratch(
            &std::env::current_dir().expect("current dir"),
        )
        .join("t1-fixtures")
        .join(format!("{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("fixture root");
        root
    }

    fn reset_registry(root: PathBuf) {
        let mut registry = lock();
        registry.root = Some(root);
        registry.loaded = false;
        registry.tools.clear();
        registry.falsified.clear();
        registry.exercised.clear();
        registry.text = HarnessText::blank();
    }

    /// A remembered lesson survives a full registry reset and comes back
    /// from the journal alone: state.json is never written, so the replay
    /// proof is journal-only. The lesson text keeps its machine-readable
    /// "Adopted <tool> ... gain was <n>" form for lesson_record().
    #[test]
    fn lesson_round_trips() {
        serialize(|| {
            let root = fixture_root("lesson-round-trip");
            reset_registry(root.clone());
            bind_root(&root);
            let probe = Probe {
                operation: "span".to_owned(),
                hypothesis: "hypothesis-one".to_owned(),
                component: "memory".to_owned(),
                gain: 5,
                leakage: false,
                measurement: Json::Null,
            };
            remember("task-one", "probe_tool", &probe);
            let journal = fs::read_to_string(root.join("harness").join("experience.jsonl"))
                .expect("journal written");
            assert!(journal.contains("\"part\""), "journal row carries the slot field");
            assert!(journal.contains("\"component\""), "journal row carries the component field");
            assert!(journal.contains("\"lesson\""), "journal row carries the lesson");
            assert!(journal.contains("probe_tool"), "journal row carries the tool name");
            reset_registry(root.clone());
            bind_root(&root);
            assert!(
                !root.join("harness").join("state.json").exists(),
                "state.json absent: the round-trip is proved journal-only"
            );
            let registry = lock();
            let memory_index = PARTS.iter().position(|item| *item == "memory").expect("memory slot");
            assert!(
                registry.text.slots[memory_index].contains("Adopted probe_tool"),
                "lesson rebuilt from the journal alone"
            );
            assert!(
                registry.exercised.contains("memory"),
                "exercised set rebuilt from the journal"
            );
        });
    }

    /// The rebind race the GAP74-2B battery exposed: a lesson's remember()
    /// row was found inside the stdio test's rc-grok-26-repro fixture root,
    /// because a concurrent Shared::new()/exchange() rebind repointed the
    /// process-global registry root between the test's bind and its journal
    /// read. bind_root() now serializes cross-thread rebinds behind the
    /// window holder: the rebinder thread here must not complete while the
    /// window is held, and must complete once the window drops. Against an
    /// unlocked bind_root the rebinder finishes inside the sleep and the
    /// first assertion goes red.
    #[test]
    fn bind_root_from_another_thread_serializes_behind_the_test_window() {
        let root = fixture_root("bind-root-window");
        let rebinder_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&rebinder_ran);
        let rebinder;
        {
            let _window = super::RegistryTestGuard::acquire();
            rebinder = std::thread::spawn(move || {
                bind_root(&root);
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert!(
                !rebinder_ran.load(std::sync::atomic::Ordering::SeqCst),
                "a bind_root from a thread with no test window outran the window holder"
            );
        }
        rebinder.join().expect("the rebinder thread completes once the window drops");
        assert!(rebinder_ran.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// A torn or unparseable journal line is skipped without losing the
    /// valid lines around it.
    #[test]
    fn torn_lines_are_skipped() {
        serialize(|| {
            let root = fixture_root("torn-lines");
            fs::create_dir_all(root.join("harness")).expect("harness dir");
            let first = obj(vec![
                ("task", s("task-b")),
                ("tool", s("tool-b")),
                ("part", s("memory")),
                ("component", s("memory")),
                ("lesson", s("lesson-one")),
            ]).string();
            let third = obj(vec![
                ("task", s("task-d")),
                ("tool", s("tool-d")),
                ("part", s("skill")),
                ("component", s("skill")),
                ("lesson", s("lesson-two")),
            ]).string();
            let torn = "{\"task\": \"task-c\", \"tool\": \"tool-c\", \"lesson\": \"trun";
            fs::write(
                root.join("harness").join("experience.jsonl"),
                format!("{first}\n{torn}\n{third}\n"),
            ).expect("journal written");
            reset_registry(root.clone());
            bind_root(&root);
            let registry = lock();
            let memory_index = PARTS.iter().position(|item| *item == "memory").expect("memory slot");
            let skill_index = PARTS.iter().position(|item| *item == "skill").expect("skill slot");
            assert!(
                registry.text.slots[memory_index].contains("lesson-one"),
                "line before the tear replays"
            );
            assert!(
                registry.text.slots[skill_index].contains("lesson-two"),
                "line after the tear replays"
            );
        });
    }

    /// Falsified probes journal their own rows and re-arm the falsified
    /// set across a restart.
    #[test]
    fn falsified_round_trips() {
        serialize(|| {
            let root = fixture_root("falsified-round-trip");
            reset_registry(root.clone());
            bind_root(&root);
            let probe = Probe {
                operation: "span".to_owned(),
                hypothesis: "hypothesis-x".to_owned(),
                component: "control".to_owned(),
                gain: 0,
                leakage: false,
                measurement: Json::Null,
            };
            journal_falsified("task-x", "tool-x", &[probe]);
            let journal = fs::read_to_string(root.join("harness").join("experience.jsonl"))
                .expect("journal written");
            assert!(journal.contains("falsified"), "falsified row journaled");
            reset_registry(root.clone());
            bind_root(&root);
            let registry = lock();
            assert!(
                registry.falsified.contains(&hypothesis_key("control", "hypothesis-x")),
                "falsified set rebuilt from the journal"
            );
        });
    }

    /// Legacy rows written before the part field existed replay through
    /// next_part() over the rebuilt exercised set. Fidelity gap, recorded
    /// not hidden: a legacy row whose component was a PARTS name cannot be
    /// recovered to that slot because the row never carried the component;
    /// it lands on next_part() over the rebuilt exercised set instead.
    #[test]
    fn legacy_rows_replay() {
        serialize(|| {
            let root = fixture_root("legacy-rows");
            fs::create_dir_all(root.join("harness")).expect("harness dir");
            let legacy = obj(vec![
                ("task", s("task-legacy")),
                ("tool", s("tool-legacy")),
                ("lesson", s("legacy-lesson")),
            ]).string();
            fs::write(
                root.join("harness").join("experience.jsonl"),
                format!("{legacy}\n"),
            ).expect("journal written");
            reset_registry(root.clone());
            bind_root(&root);
            let registry = lock();
            assert!(
                registry.text.slots[0].contains("legacy-lesson"),
                "legacy row replays through next_part() over the empty exercised set"
            );
        });
    }
}

/// GAP-CAND-3 cleanup pins: the catalog is the single source for both
/// advertised artifacts. The meta tool's listing head is its catalog row,
/// the operation tool's registry spec is pulled from its catalog row, and
/// the full-profile wire listing never carries a tool twice.
#[cfg(test)]
mod catalog_single_source {
    use super::{bind_root, HarnessText, lock};
    use crate::mcp_server::{catalog_tool_slices, catalog_tools_json};
    use crate::{parse, text, Json};
    use std::fs;
    use std::path::PathBuf;

    fn serialize<T>(body: impl FnOnce() -> T) -> T {
        let _guard = super::RegistryTestGuard::acquire();
        body()
    }

    // Process-scoped: the GAP-7.2 parallel bar runs three concurrent suite
    // processes, and REGISTRY_TEST_LOCK only serializes inside one.
    fn fixture_root(tag: &str) -> PathBuf {
        let root = crate::root_hygiene::designated_scratch(
            &std::env::current_dir().expect("current dir"),
        )
        .join("t1-fixtures")
        .join(format!("{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("fixture root");
        root
    }

    fn reset_registry(root: PathBuf) {
        let mut registry = lock();
        registry.root = Some(root);
        registry.loaded = false;
        registry.tools.clear();
        registry.falsified.clear();
        registry.exercised.clear();
        registry.text = HarnessText::blank();
    }

    fn listed_name(object: &str) -> String {
        parse(object).ok()
            .and_then(|value| value.get("name").ok().and_then(|name| name.text().ok()).map(str::to_owned))
            .unwrap_or_default()
    }

    /// The meta tool's listing head IS its catalog row, byte for byte, and
    /// the meta tool is listed exactly once. A hand-kept second schema
    /// that drifts from the catalog fails here.
    #[test]
    fn meta_tool_listing_head_is_the_catalog_row() {
        let slice = *catalog_tool_slices()
            .get(super::META_TOOL)
            .expect("the catalog carries a meta tool row");
        let objects = super::listed_objects();
        let head = objects.first().expect("the listing carries the meta tool");
        assert_eq!(head, slice, "the listing head is the catalog row text, byte for byte");
        let count = objects.iter().filter(|object| listed_name(object) == super::META_TOOL).count();
        assert_eq!(count, 1, "the meta tool is listed exactly once");
    }

    /// The operation tool's registry spec IS pulled from its catalog row:
    /// after a bind against a fresh data dir the registry carries the
    /// catalog's title, description, and operation, and the spec is
    /// marked catalog-derived so write_source() leaves it in the catalog.
    #[test]
    fn operation_tool_registry_spec_is_the_catalog_row() {
        serialize(|| {
            let root = fixture_root("catalog-single-source");
            reset_registry(root.clone());
            bind_root(&root);
            let slice = catalog_tool_slices()
                .get("span_measure")
                .expect("the catalog carries the operation tool row");
            let row = parse(slice).expect("the catalog row parses");
            let registry = lock();
            let tool = registry.tools.iter()
                .find(|tool| tool.name == "span_measure")
                .expect("the catalog operation tool is pulled into the registry");
            assert!(tool.catalog, "the pulled spec is marked catalog-derived");
            assert_eq!(tool.title, text(&row, "title"), "the title derives from the catalog row");
            assert_eq!(tool.description, text(&row, "description"), "the description derives from the catalog row");
            assert_eq!(tool.operation, text(&row, "operation"), "the operation derives from the catalog row");
            assert_eq!(
                tool.to_json().get("inputSchema").ok().map(Json::string),
                row.get("inputSchema").ok().map(Json::string),
                "the executed schema derives from the catalog row"
            );
        });
    }

    /// The full-profile wire listing carries no tool twice: every listed
    /// object the catalog already names is filtered out of the extension,
    /// including the catalog-derived operation tool spec.
    #[test]
    fn full_profile_listing_carries_no_tool_twice() {
        let extended = super::extend_tools_json(catalog_tools_json());
        let parsed = parse(&extended).expect("the extended listing parses");
        let items = parsed.array().expect("the extended listing is an array");
        let names: Vec<String> = items.iter().map(|item| text(item, "name")).collect();
        let mut unique = names.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(names.len(), unique.len(), "no tool appears twice in the full-profile listing");
        let meta_count = names.iter().filter(|name| **name == super::META_TOOL).count();
        assert_eq!(meta_count, 1, "the meta tool is carried exactly once");
        let operation_count = names.iter().filter(|name| **name == "span_measure").count();
        assert_eq!(operation_count, 1, "the operation tool is carried exactly once");
    }
}

/// The served inputSchema is the spec's OWN captured schema, not a fixed
/// template that a per-tool pin merely checks. A catalog-derived spec
/// carries its row's schema and to_json() serves it byte for byte; a spec
/// that brings no schema falls back to the template. These pins turn the
/// P2 structural gap into a red the moment from_json stops capturing the
/// row's schema or to_json stops serving it.
#[cfg(test)]
mod schema_carry {
    use super::AddedTool;
    use crate::parse;

    #[test]
    fn a_catalog_row_schema_is_carried_and_served_verbatim() {
        let row = parse("{\"name\":\"carry_probe\",\"title\":\"Carry Probe\",\"description\":\"d\",\"operation\":\"span\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"unique_marker\":{\"type\":\"integer\"}},\"required\":[\"unique_marker\"],\"additionalProperties\":false}}").expect("the row parses");
        let tool = AddedTool::from_json(&row, true).expect("from_json builds the spec");
        assert!(tool.schema.is_some(), "the row's inputSchema is captured at load time");
        let served = tool.to_json().get("inputSchema").expect("to_json emits a schema").string();
        let row_schema = row.get("inputSchema").expect("the row carries a schema").string();
        assert_eq!(served, row_schema, "the served schema IS the catalog row's schema, byte for byte");
        assert!(served.contains("unique_marker"), "the row's distinctive key survives to the wire");
    }

    #[test]
    fn a_spec_without_a_schema_falls_back_to_the_template() {
        let bare = parse("{\"name\":\"bare_probe\",\"operation\":\"span\"}").expect("the bare spec parses");
        let tool = AddedTool::from_json(&bare, false).expect("from_json builds the spec");
        assert!(tool.schema.is_none(), "a schema-less spec carries no schema");
        let served = tool.to_json().get("inputSchema").expect("to_json emits a schema").string();
        assert!(served.contains("\"body\"") && served.contains("\"path\"") && served.contains("\"document\""), "the fallback is the body/path/document template");
    }
}

/// T3 wedge canary: the serve path completes a frame OR returns a typed
/// error — never hangs silently. The registry self-deadlock CLASS is
/// guard-held-across-re-lock on one thread; 4f479a2 already fixed the one
/// site, so this canary catches the class: an injected same-thread re-lock
/// must trip the HELD_DEPTH check into a panic the serve path can answer,
/// and a normal serve must still return complete frames.
#[cfg(test)]
mod wedge_canary {
    use super::{lock, HarnessText, REGISTRY_REENTRY_MARKER};
    use crate::{parse, Json};
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    fn serialize<T>(body: impl FnOnce() -> T) -> T {
        let _guard = super::RegistryTestGuard::acquire();
        body()
    }

    // Process-scoped: the GAP-7.2 parallel bar runs three concurrent suite
    // processes, and REGISTRY_TEST_LOCK only serializes inside one.
    fn fixture_root(tag: &str) -> PathBuf {
        let root = crate::root_hygiene::designated_scratch(
            &std::env::current_dir().expect("current dir"),
        )
        .join("t1-fixtures")
        .join(format!("{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("fixture root");
        root
    }

    fn reset_registry(root: PathBuf) {
        let mut registry = lock();
        registry.root = Some(root);
        registry.loaded = false;
        registry.tools.clear();
        registry.falsified.clear();
        registry.exercised.clear();
        registry.text = HarnessText::blank();
    }

    /// The canary trips on an injected registry self-deadlock: a second
    /// lock() on the same thread while the first guard is still held must
    /// panic with the re-entry marker instead of blocking forever. After
    /// the trip the held depth is restored and REGISTRY is usable again.
    #[test]
    fn canary_trips_on_injected_registry_self_deadlock() {
        serialize(|| {
            let root = fixture_root("wedge-canary");
            reset_registry(root.clone());
            let tripped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _held = lock();
                let _reentered = lock();
            }));
            let payload = tripped.expect_err(
                "an injected same-thread re-lock must trip the canary, not block forever",
            );
            let detail = payload
                .downcast_ref::<&str>()
                .map(|text| text.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            assert!(
                detail.contains(REGISTRY_REENTRY_MARKER),
                "the canary panic must carry the re-entry marker, got: {detail}"
            );
            let after = lock();
            assert!(
                after.root.is_some(),
                "the registry must still be usable after the trip"
            );
            assert_eq!(
                super::HELD_DEPTH.with(|depth| depth.get()),
                1,
                "exactly the re-locked guard remains held"
            );
            drop(after);
            assert_eq!(
                super::HELD_DEPTH.with(|depth| depth.get()),
                0,
                "the held depth must fully drain after the guard drops"
            );
        });
    }

    /// A normal serve returns complete frames: the spawned binary answers
    /// initialize and ping with well-formed jsonrpc frames, each echoing
    /// the request id. The reader runs on a bounded channel, so a wedge
    /// fails as a timeout instead of hanging the test.
    #[test]
    fn normal_serve_returns_complete_frames() {
        let root = fixture_root("wedge-canary-frames");
        let binary = super::source_root()
            .expect("the worktree root holding core/service.rs")
            .join("build")
            .join("rea-service-linux-x86_64-gnu");
        assert!(
            binary.is_file(),
            "the frame test drives the built service binary, missing: {}",
            binary.display()
        );
        let mut child = Command::new(&binary)
            .arg("mcp")
            .env("REA_DATA_DIR", &root)
            .env("REA_MCP_TOOL_CATALOG_PROFILE", "full")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the built service binary");
        let stdout = child.stdout.take().expect("child stdout");
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                if let Ok(line) = line {
                    if sender.send(line).is_err() {
                        break;
                    }
                }
            }
        });
        let mut stdin = child.stdin.take().expect("child stdin");
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{\"protocolVersion\":\"2025-11-25\"}}}}"
        )
        .expect("write the initialize frame");
        writeln!(stdin, "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}")
            .expect("write the ping frame");
        stdin.flush().expect("flush the child stdin");

        for expected_id in ["1", "2"] {
            let line = receiver
                .recv_timeout(Duration::from_secs(30))
                .unwrap_or_else(|error| {
                    panic!(
                        "a complete frame must arrive within 30s, the serve path wedged instead: {error}"
                    )
                });
            let frame = parse(&line).unwrap_or_else(|error| {
                panic!("every response line must parse as json, got {line:?}: {error}")
            });
            assert!(
                matches!(frame, Json::Obj(_)),
                "every response frame must be a json object, got {line:?}"
            );
            let version = frame
                .get("jsonrpc")
                .expect("the jsonrpc key")
                .text()
                .unwrap_or_default();
            assert_eq!(version, "2.0", "every frame must declare jsonrpc 2.0");
            let id = frame.get("id").expect("the id key");
            let id_text = match id {
                Json::Num(text) => text.clone(),
                other => panic!("the response id must be a number, got {other:?}"),
            };
            assert_eq!(
                id_text, expected_id,
                "the frame must echo the request id {expected_id}"
            );
            let has_result = frame.get("result").is_ok();
            let has_error = frame.get("error").is_ok();
            assert!(
                has_result || has_error,
                "the frame must carry result or error, got {line:?}"
            );
            assert!(
                has_result,
                "initialize and ping must succeed, got an error frame: {line:?}"
            );
            if expected_id == "2" {
                let result = frame.get("result").expect("the result key");
                let result_type = result
                    .get("resultType")
                    .expect("the resultType key")
                    .text()
                    .unwrap_or_default();
                assert_eq!(
                    result_type, "complete",
                    "ping must answer the complete result marker"
                );
            }
        }

        drop(stdin);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    assert!(
                        status.success(),
                        "the service child must exit cleanly after stdin closes, got {status:?}"
                    );
                    break;
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        panic!("the service child must exit after stdin closes; killed it instead");
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => panic!("waiting on the service child failed: {error}"),
            }
        }
    }
}

/// GAP-8.1 Phase-1 lockdown, GAP-8.7 test 6: inside the live MAIN checkout
/// (a tree whose `.git` is a directory) the capability loop must refuse to
/// rewrite core/added_handlers.rs and refuse to spawn a child --mcp daemon,
/// and in a linked worktree (a `.git` FILE) the write path must keep working
/// exactly as today. Every refusal is machine-readable JSON naming
/// workshop_start / workshop_resume as the sanctioned route.
///
/// Hermeticity: every mutation-driving call runs at a fixture whose shape is
/// built per test (the GAP-7.4 test_fixture_root convention, under the
/// project's designated scratch), with the process working directory moved
/// into the fixture inside a child copy of this test binary (the loop_guard
/// pattern): the parent's cwd never moves, no parallel relative-path reader
/// races, and source_root() resolves the fixture because the walk finds the
/// fixture's core/service.rs first. The real checkout is never mutated from
/// tests. A test that switches process env does so inside its child, whose
/// environment is private to it - the REA_DATA_DIR_TEST_LOCK contract
/// (core/perf.rs) exempts child-process bodies.
#[cfg(test)]
mod capability_loop_live_checkout_lockdown {
    use super::{
        figure_out, lock, persist_all, rebuild, source_root, write_source, AddedTool,
        HarnessText,
    };
    use crate::{obj, parse, s};
    use crate::Json::Bool;
    use std::fs;
    use std::path::{Path, PathBuf};

    /// The private marker that tells a re-executed child it is running the
    /// fixture-driven body instead of the parent's spawn-and-assert branch.
    const CHILD_MARKER: &str = "REA_GAP81LOCK_CHILD";
    /// The fixture path the parent hands the child through the environment.
    const FIXTURE_ENV: &str = "REA_GAP81LOCK_FIXTURE";
    /// The byte marker of a fixture's added_handlers.rs: a refused write
    /// leaves it byte-for-byte; a performed write replaces it.
    const SENTINEL: &str =
        "// GAP81LOCK sentinel: a rewritten added_handlers.rs must not contain this line\n";

    fn serialize<T>(body: impl FnOnce() -> T) -> T {
        let _guard = super::RegistryTestGuard::acquire();
        body()
    }

    fn reset_registry(root: PathBuf) {
        let mut registry = lock();
        registry.root = Some(root);
        registry.loaded = false;
        registry.tools.clear();
        registry.falsified.clear();
        registry.exercised.clear();
        registry.text = HarnessText::blank();
    }

    /// A non-catalog tool the worktree write path must store, so a performed
    /// write is observably different from the sentinel.
    fn probe_tool() -> AddedTool {
        AddedTool {
            name: "gap81lock_probe_tool".into(),
            title: "Gap 8.1 probe".into(),
            description: "A tool the worktree write path stores.".into(),
            operation: "span".into(),
            catalog: false,
            schema: None,
        }
    }

    fn fixture_core(fixture: &Path) {
        fs::create_dir_all(fixture.join("core")).expect("fixture core dir");
        fs::write(
            fixture.join("core").join("service.rs"),
            "fn main() {}\n",
        )
        .expect("fixture service.rs");
        fs::write(
            fixture.join("core").join("added_handlers.rs"),
            SENTINEL,
        )
        .expect("fixture added_handlers.rs");
    }

    /// The main-checkout shape: the program source tree plus a `.git`
    /// DIRECTORY in the minimal real-gitdir layout (HEAD + objects + refs).
    /// This is the shape of the live main tree, where Phase 1 refuses.
    fn main_checkout_fixture(tag: &str) -> PathBuf {
        let fixture = crate::root_hygiene::test_fixture_root(tag);
        fixture_core(&fixture);
        let git = fixture.join(".git");
        fs::create_dir_all(git.join("objects")).expect("fixture git objects");
        fs::create_dir_all(git.join("refs").join("heads")).expect("fixture git refs");
        fs::write(git.join("HEAD"), "ref: refs/heads/master\n").expect("fixture HEAD");
        fixture
    }

    /// The linked-worktree shape: the same source tree plus a `.git` FILE
    /// whose content is the gitdir pointer, naming a real (minimal) gitdir.
    /// This is the shape of the lane worktrees under bloat/lanes/, where the
    /// write path must keep working.
    fn worktree_fixture(tag: &str) -> PathBuf {
        let fixture = crate::root_hygiene::test_fixture_root(tag);
        fixture_core(&fixture);
        let gitdir = fixture.join("gitdir");
        fs::create_dir_all(gitdir.join("objects")).expect("fixture gitdir objects");
        fs::create_dir_all(gitdir.join("refs").join("heads")).expect("fixture gitdir refs");
        fs::write(gitdir.join("HEAD"), "ref: refs/heads/master\n").expect("fixture gitdir HEAD");
        fs::write(
            fixture.join(".git"),
            format!("gitdir: {}\n", gitdir.display()),
        )
        .expect("fixture .git pointer");
        fixture
    }

    /// The no-.git shape: the source tree with no `.git` entry at all. Not a
    /// git main checkout, so the write path keeps working.
    fn plain_tree_fixture(tag: &str) -> PathBuf {
        let fixture = crate::root_hygiene::test_fixture_root(tag);
        fixture_core(&fixture);
        fixture
    }

    /// Run one production call's check at a fixture in a child copy of this
    /// test binary: the child's working directory is the fixture, so
    /// source_root() resolves the fixture, and the parent's cwd never moves.
    /// The child re-executes exactly this test by name, with the fixture path
    /// handed over through the environment; the parent asserts the child ran
    /// and passed.
    fn drive_in_child(test_name: &str, fixture: &Path) {
        let exe = std::env::current_exe().expect("test binary path");
        let output = std::process::Command::new(exe)
            .args(["--exact", test_name, "--nocapture", "--test-threads=1"])
            .env(CHILD_MARKER, "1")
            .env(FIXTURE_ENV, fixture)
            .current_dir(fixture)
            .output()
            .expect("the child test binary ran");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "the lockdown check failed in its child process:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn fixture_from_child() -> PathBuf {
        std::env::var_os(FIXTURE_ENV)
            .map(PathBuf::from)
            .expect("the child test binary was handed its fixture")
    }

    /// The libtest path of one of this module's tests. libtest names are
    /// relative to the crate root, while module_path!() carries the crate
    /// name as its first component, so the prefix is named explicitly here -
    /// the same shape as the loop_guard child-process precedent.
    fn libtest_path(name: &str) -> String {
        format!("capability_loop::capability_loop_live_checkout_lockdown::{name}")
    }

    fn added_handlers_of(fixture: &Path) -> PathBuf {
        fixture.join("core").join("added_handlers.rs")
    }

    /// The refusal is machine-readable JSON in the product's structured-error
    /// envelope: code live_checkout_lockdown, category refused, retryable
    /// false, the remediation naming workshop_start and workshop_resume, and
    /// the details carrying the operation, root, git shape and source file
    /// that decided the refusal.
    fn assert_lockdown_envelope(error: &str, operation: &str, root: &Path, source_file: &Path) {
        let parsed = parse(error).expect("the refusal must be machine-readable JSON");
        let envelope = parsed.get("error").expect("the error envelope");
        assert_eq!(
            envelope.get("code").expect("code").text().expect("code text"),
            "live_checkout_lockdown"
        );
        assert_eq!(
            envelope.get("category").expect("category").text().expect("category text"),
            "refused"
        );
        assert_eq!(envelope.get("retryable").expect("retryable"), &Bool(false));
        let remediation = envelope.get("remediation").expect("remediation");
        let action = remediation.get("action").expect("action").text().expect("action text");
        assert!(
            action.contains("workshop_start") && action.contains("workshop_resume"),
            "the remediation names both workshop tools: {action}"
        );
        let tools: Vec<&str> = remediation
            .get("tools")
            .expect("tools")
            .array()
            .expect("tools array")
            .iter()
            .map(|item| item.text().expect("tool name"))
            .collect();
        assert_eq!(tools, vec!["workshop_start", "workshop_resume"]);
        let details = envelope.get("details").expect("details");
        assert_eq!(
            details.get("operation").expect("operation").text().expect("operation text"),
            operation
        );
        assert_eq!(
            details.get("git_shape").expect("git_shape").text().expect("git_shape text"),
            "main_checkout"
        );
        assert_eq!(
            details.get("root").expect("root").text().expect("root text"),
            root.to_string_lossy().as_ref()
        );
        assert_eq!(
            details
                .get("source_file")
                .expect("source_file")
                .text()
                .expect("source_file text"),
            source_file.to_string_lossy().as_ref()
        );
        let message = envelope.get("message").expect("message").text().expect("message text");
        assert!(
            message.contains("Phase 1 lockdown"),
            "the message states the current refusal: {message}"
        );
    }

    #[test]
    fn figure_out_refuses_the_live_main_checkout_with_a_structured_error() {
        const NAME: &str = "figure_out_refuses_the_live_main_checkout_with_a_structured_error";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let fixture = main_checkout_fixture("gap81lock-figure-out");
            drive_in_child(&libtest_path(NAME), &fixture);
            return;
        }
        let fixture = fixture_from_child();
        serialize(|| {
            reset_registry(fixture.clone());
            let empty = figure_out(&obj(vec![("task", s(""))]))
                .expect_err("figure_out must refuse the live main checkout even with an empty task");
            assert!(
                !empty.contains("task is required"),
                "the lockdown guard fires before task validation: {empty}"
            );
            assert_lockdown_envelope(
                &empty,
                "figure_out",
                &fixture,
                &added_handlers_of(&fixture),
            );
            assert!(
                empty.contains(&fixture.display().to_string()),
                "the refusal names the checkout: {empty}"
            );
            let named = figure_out(&obj(vec![("task", s("add a tool that measures spans"))]))
                .expect_err("figure_out must refuse the live main checkout");
            assert_lockdown_envelope(
                &named,
                "figure_out",
                &fixture,
                &added_handlers_of(&fixture),
            );
            let after = fs::read(added_handlers_of(&fixture)).expect("read the fixture sentinel");
            assert_eq!(
                after,
                SENTINEL.as_bytes(),
                "a refused figure_out leaves core/added_handlers.rs byte-for-byte unchanged"
            );
        });
    }

    #[test]
    fn write_source_refuses_the_live_main_checkout_and_leaves_added_handlers_unchanged() {
        const NAME: &str =
            "write_source_refuses_the_live_main_checkout_and_leaves_added_handlers_unchanged";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let fixture = main_checkout_fixture("gap81lock-write-source");
            drive_in_child(&libtest_path(NAME), &fixture);
            return;
        }
        let fixture = fixture_from_child();
        serialize(|| {
            reset_registry(fixture.clone());
            lock().tools.push(probe_tool());
            let path = added_handlers_of(&fixture);
            let temporary = path.with_extension("rs.tmp");
            let error = write_source().expect_err("write_source must refuse the live main checkout");
            assert_lockdown_envelope(&error, "write_source", &fixture, &path);
            assert!(
                error.contains(&path.display().to_string()),
                "the refusal names core/added_handlers.rs: {error}"
            );
            let after = fs::read(&path).expect("re-read the fixture added_handlers.rs");
            assert_eq!(
                after,
                SENTINEL.as_bytes(),
                "a refused write leaves core/added_handlers.rs byte-for-byte unchanged"
            );
            assert!(
                !temporary.exists(),
                "a refused write leaves no temporary file behind"
            );
        });
    }

    #[test]
    fn persist_all_refuses_the_live_main_checkout_before_writing_harness_state() {
        const NAME: &str =
            "persist_all_refuses_the_live_main_checkout_before_writing_harness_state";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let fixture = main_checkout_fixture("gap81lock-persist-all");
            drive_in_child(&libtest_path(NAME), &fixture);
            return;
        }
        let fixture = fixture_from_child();
        serialize(|| {
            reset_registry(fixture.clone());
            lock().tools.push(probe_tool());
            let error = persist_all().expect_err("persist_all must refuse the live main checkout");
            assert_lockdown_envelope(
                &error,
                "persist_all",
                &fixture,
                &added_handlers_of(&fixture),
            );
            assert!(
                !fixture.join("harness").exists(),
                "a refused persist writes no harness directory"
            );
            let after = fs::read(added_handlers_of(&fixture)).expect("read the fixture sentinel");
            assert_eq!(
                after,
                SENTINEL.as_bytes(),
                "a refused persist leaves core/added_handlers.rs byte-for-byte unchanged"
            );
        });
    }

    #[test]
    fn rebuild_refuses_the_live_main_checkout_and_spawns_no_child_daemon() {
        const NAME: &str =
            "rebuild_refuses_the_live_main_checkout_and_spawns_no_child_daemon";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let fixture = main_checkout_fixture("gap81lock-rebuild");
            drive_in_child(&libtest_path(NAME), &fixture);
            return;
        }
        let fixture = fixture_from_child();
        serialize(|| {
            reset_registry(fixture.clone());
            // The guard must fire before rustc is consulted; a sentinel
            // compiler turns any slip-through into a named "rustc could not
            // start" failure. The switch is process env inside this child,
            // private to it, so the shared data-dir lock is not held.
            let previous = std::env::var_os("RUSTC");
            std::env::set_var("RUSTC", "/nonexistent/rea-lockdown-sentinel-rustc");
            let refused = rebuild(false, Path::new(""));
            let refused_reexec = rebuild(true, Path::new(""));
            match previous {
                Some(value) => std::env::set_var("RUSTC", value),
                None => std::env::remove_var("RUSTC"),
            }
            let error = refused.expect_err("rebuild must refuse the live main checkout");
            assert!(
                error.contains("child --mcp daemon"),
                "the refusal names the refused child daemon: {error}"
            );
            assert_lockdown_envelope(
                &error,
                "rebuild",
                &fixture,
                &fixture.join("core").join("service.rs"),
            );
            assert!(
                !error.contains("rustc could not start") && !error.contains("rebuild failed"),
                "the guard fires before rustc runs: {error}"
            );
            let reexec_error =
                refused_reexec.expect_err("rebuild(true) must refuse the live main checkout");
            assert!(
                reexec_error.contains("child --mcp daemon"),
                "the reexec refusal names the refused child daemon: {reexec_error}"
            );
            assert_lockdown_envelope(
                &reexec_error,
                "rebuild",
                &fixture,
                &fixture.join("core").join("service.rs"),
            );
            assert!(
                !fixture.join("build").exists(),
                "a refused rebuild writes no build directory and spawns no child daemon"
            );
        });
    }

    #[test]
    fn write_source_writes_added_handlers_in_a_linked_worktree() {
        const NAME: &str = "write_source_writes_added_handlers_in_a_linked_worktree";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let fixture = worktree_fixture("gap81lock-worktree-write");
            drive_in_child(&libtest_path(NAME), &fixture);
            return;
        }
        let fixture = fixture_from_child();
        serialize(|| {
            reset_registry(fixture.clone());
            lock().tools.push(probe_tool());
            // The fixture's shape decides the routing: source_root() walks
            // the working directory, which is the fixture.
            assert_eq!(source_root().as_deref(), Some(fixture.as_path()));
            write_source().expect("the linked-worktree write path works exactly as today");
            let written =
                fs::read_to_string(added_handlers_of(&fixture)).expect("read the rewritten file");
            assert!(
                written.contains("gap81lock_probe_tool"),
                "the worktree write stores the registry's tool: {written}"
            );
            assert!(
                !written.contains("GAP81LOCK sentinel"),
                "the sentinel was replaced by the written source"
            );
            assert!(
                !added_handlers_of(&fixture).with_extension("rs.tmp").exists(),
                "the temporary file was renamed into place"
            );
        });
    }

    #[test]
    fn persist_all_writes_harness_state_in_a_linked_worktree() {
        const NAME: &str = "persist_all_writes_harness_state_in_a_linked_worktree";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let fixture = worktree_fixture("gap81lock-worktree-persist");
            drive_in_child(&libtest_path(NAME), &fixture);
            return;
        }
        let fixture = fixture_from_child();
        serialize(|| {
            reset_registry(fixture.clone());
            lock().tools.push(probe_tool());
            let outcome = persist_all()
                .expect("the linked-worktree persist path works exactly as today");
            assert!(
                outcome.contains("written"),
                "the persist reports what it wrote: {outcome}"
            );
            let tools_file = fixture.join("harness").join("added_tools.json");
            let stored = fs::read_to_string(&tools_file).expect("read harness/added_tools.json");
            assert!(
                stored.contains("gap81lock_probe_tool"),
                "the harness state carries the tool: {stored}"
            );
            assert!(
                fixture.join("harness").join("state.json").exists(),
                "the harness state file was written"
            );
            let written =
                fs::read_to_string(added_handlers_of(&fixture)).expect("read the rewritten file");
            assert!(
                written.contains("gap81lock_probe_tool"),
                "persist_all drives write_source in the worktree: {written}"
            );
            assert!(
                !written.contains("GAP81LOCK sentinel"),
                "the sentinel was replaced by the written source"
            );
        });
    }

    #[test]
    fn rebuild_compiles_and_spawns_the_child_daemon_in_a_linked_worktree() {
        const NAME: &str = "rebuild_compiles_and_spawns_the_child_daemon_in_a_linked_worktree";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let fixture = worktree_fixture("gap81lock-worktree-rebuild");
            drive_in_child(&libtest_path(NAME), &fixture);
            return;
        }
        let fixture = fixture_from_child();
        serialize(|| {
            reset_registry(fixture.clone());
            // The locked-down default refuses the reexec at the main
            // checkout; the linked worktree keeps today's behaviour: the
            // fixture's core/service.rs compiles and the child --mcp daemon
            // spawns. RUSTC stays the real compiler found on PATH.
            let outcome = rebuild(true, Path::new(""))
                .expect("the linked-worktree rebuild-and-reexec path works exactly as today");
            assert_eq!(
                outcome.get("operation").expect("operation").text().expect("operation text"),
                "rebuild"
            );
            assert_eq!(outcome.get("rebuilt").expect("rebuilt"), &Bool(true));
            let executable = outcome
                .get("executable")
                .expect("executable")
                .text()
                .expect("executable text");
            assert!(
                Path::new(executable).exists(),
                "the rebuilt executable exists: {executable}"
            );
            assert!(
                matches!(outcome.get("process"), Ok(crate::Json::Num(_))),
                "the child daemon's process id is reported"
            );
        });
    }

    #[test]
    fn write_source_writes_a_tree_with_no_git_at_all() {
        const NAME: &str = "write_source_writes_a_tree_with_no_git_at_all";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let fixture = plain_tree_fixture("gap81lock-plain");
            drive_in_child(&libtest_path(NAME), &fixture);
            return;
        }
        let fixture = fixture_from_child();
        serialize(|| {
            reset_registry(fixture.clone());
            lock().tools.push(probe_tool());
            write_source()
                .expect("a tree with no .git is not the live main checkout; the write path works");
            let written =
                fs::read_to_string(added_handlers_of(&fixture)).expect("read the rewritten file");
            assert!(
                written.contains("gap81lock_probe_tool"),
                "the write stores the registry's tool: {written}"
            );
            assert!(
                !written.contains("GAP81LOCK sentinel"),
                "the sentinel was replaced by the written source"
            );
        });
    }
}

/// Phase 6 no-give-up: a round in which every capability candidate was
/// falsified is a diagnosis, not a dead end. The exploration graph's next
/// concrete step rides with it, it names an existing offense tool, it passes
/// the abandons_goal gate, and it never names figure_out itself.
#[cfg(test)]
mod exploration_handoff {
    use super::{lock, one_capability, HarnessText};
    use crate::Json::Bool;
    use crate::{obj, s, Json};
    use std::ffi::OsString;
    use std::fs;
    use std::path::PathBuf;

    /// The two process globals a round of this module moves: REA_DATA_DIR
    /// (the exploration graph the fixture points at) and the REGISTRY (the
    /// fixture's root binding and candidate sets). A module-private lock
    /// serializes this module against itself only: a concurrent p3, explore,
    /// lattice or perf switcher repoints the graph mid-round, and a
    /// concurrent REGISTRY_TEST_LOCK window rebinds the registry between the
    /// fixture's reset and the round's inspection. The acquisition order is
    /// the global one — env first, then registry; no other test takes these
    /// in the reverse order, so no cycle is possible.
    fn serialize<T>(body: impl FnOnce() -> T) -> T {
        let _env = crate::perf::REA_DATA_DIR_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _registry = super::RegistryTestGuard::acquire();
        body()
    }

    /// One round's own fixture: a fresh harness root and a fresh product data
    /// root, so the exploration graph this round reads is only ever its own.
    struct Fixture {
        previous: Option<OsString>,
        _root: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => std::env::set_var("REA_DATA_DIR", value),
                None => std::env::remove_var("REA_DATA_DIR"),
            }
        }
    }

    fn fixture(tag: &str) -> Fixture {
        // Process-scoped: the GAP-7.2 parallel bar runs three concurrent
        // suite processes, and REGISTRY_TEST_LOCK only serializes inside one.
        let root = crate::root_hygiene::designated_scratch(
            &std::env::current_dir().expect("current dir"),
        )
        .join("t1-fixtures")
        .join(format!("{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("fixture root");
        {
            let mut registry = lock();
            registry.root = Some(root.clone());
            registry.loaded = false;
            registry.tools.clear();
            registry.falsified.clear();
            registry.exercised.clear();
            registry.text = HarnessText::blank();
        }
        let previous = std::env::var_os("REA_DATA_DIR");
        std::env::set_var("REA_DATA_DIR", &root);
        Fixture { previous, _root: root }
    }

    fn text_of(value: &Json, key: &str) -> String {
        value
            .get(key)
            .ok()
            .and_then(|item| item.text().ok())
            .unwrap_or_default()
            .to_owned()
    }

    fn flag(value: &Json, key: &str) -> bool {
        matches!(value.get(key), Ok(Bool(true)))
    }

    /// A task the loop can measure at all (it needs a body), asked for an
    /// answer that already appears in the measurement report: every candidate
    /// copies the expected answer, so every candidate is falsified.
    const TASK: &str = "measure the span of the back yard light status page";
    const NAME: &str = "back_yard_light_status_span";

    fn falsified_round() -> Json {
        let args = obj(vec![
            ("task", s(TASK)),
            ("capability", s(NAME)),
            ("body", s("GET /status HTTP/1.1\nhost: back-yard-light.local\n")),
            ("expected", s("byte_length")),
        ]);
        one_capability(&args, TASK, NAME, "tool", false).expect("a falsified round answers")
    }

    #[test]
    fn a_falsified_round_hands_back_the_goal_step_and_never_a_punt() {
        serialize(|| {
            let _fixture = fixture("explore-handoff-none");

            // No goal is open: the continuation opens one.
            let step = falsified_round();
            assert!(!flag(&step, "adopted"), "no candidate was adopted");
            assert!(!flag(&step, "called"), "no tool was called");
            assert_eq!(text_of(&step, "next_tool"), "exploration_set_goal");
            assert!(
                text_of(&step, "next_step").contains("exploration_set_goal"),
                "the hand-off names the tool it asks for: {}",
                text_of(&step, "next_step")
            );
            assert!(!crate::access_engine::explore::abandons_goal(&text_of(&step, "next_step")));
            let exploration = step.get("exploration").expect("the continuation rides with the diagnosis");
            assert_eq!(text_of(exploration, "source"), "open_goal");

            // A goal is open: the continuation is that goal's next step.
            let opened = crate::access_engine::explore::exploration_set_goal(&obj(vec![(
                "text",
                s("turn the back yard light off"),
            )]))
            .expect("the goal opens");
            let goal = text_of(&opened, "goal");
            let step = falsified_round();
            let tool = text_of(&step, "next_tool");
            assert_eq!(text_of(&step, "reason"), "no candidate changed the outcome");
            assert!(
                crate::access_engine::explore::OFFENSE_TOOLS.contains(&tool.as_str()),
                "the hand-off named {tool}, which is not an offense tool"
            );
            assert_ne!(tool, "figure_out", "the hand-off must never name figure_out itself");
            assert!(crate::mcp_server::catalog_contains(&tool));
            assert!(!crate::access_engine::explore::abandons_goal(&text_of(&step, "next_step")));
            let exploration = step.get("exploration").expect("the continuation rides with the diagnosis");
            assert_eq!(text_of(exploration, "goal"), goal);
            assert_eq!(text_of(exploration, "tool"), tool);

            // Frontier and pivot consumed: the hand-off asks for a fresh goal
            // rather than looping back into figure_out.
            for _ in 0..12 {
                crate::access_engine::explore::exploration_next(&obj(vec![])).expect("a step");
            }
            let step = falsified_round();
            assert_eq!(text_of(&step, "next_tool"), "exploration_set_goal");
            let exploration = step.get("exploration").expect("the continuation rides with the diagnosis");
            assert!(flag(exploration, "frontier_exhausted"));
            assert!(flag(exploration, "companion_pivot_tried"));
            assert!(!crate::access_engine::explore::abandons_goal(&text_of(&step, "next_step")));
        });
    }

    #[test]
    fn a_falsified_round_persists_nothing_and_says_so() {
        serialize(|| {
            let fixture = fixture("explore-handoff-nothing-written");
            let step = falsified_round();
            assert!(!flag(&step, "adopted"));
            assert!(
                fixture._root.join("harness").join("experience.jsonl").is_file(),
                "the falsified candidates are journaled as experience"
            );
            assert!(
                !fixture._root.join("harness").join("state.json").exists(),
                "a round that adopted nothing writes no harness state"
            );
            assert!(
                !fixture._root.join("core").exists(),
                "a round that adopted nothing writes no source"
            );
        });
    }
}
