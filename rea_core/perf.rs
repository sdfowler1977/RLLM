//! Process measurement and bench cards.
//!
//! Wall time comes from `std::time::Instant`. CPU time and page faults come
//! from an `extern "C"` `getrusage(RUSAGE_SELF)` whose `struct rusage` matches
//! the platform LP64 layout (144 bytes: two `timeval`s, then fourteen `long`s).
//! Peak resident memory is `VmHWM` in `/proc/self/status`, converted from kB
//! to bytes. Hardware counters use the `perf_event_open` syscall behind a
//! probe; a refused or missing counter is omitted and is never fatal.

use crate::{obj, s, Json};
use std::path::Path;
use std::time::Instant;

pub const MIN_RUNS: usize = 1;
pub const MAX_RUNS: usize = 30;
const LOOPGUARD_KEYS_PER_RUN: usize = 64;
const RUSAGE_SELF: i32 = 0;
const PERF_TYPE_HARDWARE: u32 = 0;
const PERF_COUNT_HW_CPU_CYCLES: u64 = 0;
const PERF_COUNT_HW_INSTRUCTIONS: u64 = 1;
const PERF_FLAG_FD_CLOEXEC: i64 = 8;
const PERF_ATTR_SIZE: u32 = 64;

#[derive(Clone, Debug)]
pub struct PerfAvailability {
    pub instructions: bool,
    pub cpu_cycles: bool,
    pub detail: String,
}

#[derive(Clone, Copy, Debug)]
pub struct CpuSample {
    user_us: i128,
    system_us: i128,
    pub minor_faults: i64,
    pub major_faults: i64,
}

impl CpuSample {
    pub fn user_seconds(self) -> f64 {
        self.user_us as f64 / 1_000_000.0
    }

    pub fn system_seconds(self) -> f64 {
        self.system_us as f64 / 1_000_000.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Workload {
    Cand3Dedupe,
    LoopguardKeying,
    LeaseWait,
}

impl Workload {
    pub fn name(self) -> &'static str {
        match self {
            Workload::Cand3Dedupe => "cand3_dedupe",
            Workload::LoopguardKeying => "loopguard_keying",
            Workload::LeaseWait => "lease_wait",
        }
    }

    fn command(self) -> String {
        match self {
            Workload::Cand3Dedupe => "cand3_dedupe extend_tools_json listed_values".to_owned(),
            Workload::LoopguardKeying => {
                format!("loopguard_keying prepare bench_key_probe x{LOOPGUARD_KEYS_PER_RUN}")
            }
            Workload::LeaseWait => "lease_wait grant".to_owned(),
        }
    }
}

struct RunMeasure {
    wall: f64,
    cpu: f64,
    user: f64,
    system: f64,
    minor: u64,
    major: u64,
    rss: u64,
    instructions: Option<u64>,
    cycles: Option<u64>,
    exit_code: i32,
}

struct WorkloadResult {
    workload: Workload,
    runs: Vec<RunMeasure>,
}

pub fn cpu_sample() -> Result<CpuSample, String> {
    #[cfg(all(target_os = "linux", target_pointer_width = "64", target_endian = "little"))]
    {
        let sample = linux_cpu_sample()?;
        let user = sample.user_seconds();
        let system = sample.system_seconds();
        if !user.is_finite() || user < 0.0 || !system.is_finite() || system < 0.0 {
            return Err("cpu time was not a finite non-negative number".into());
        }
        Ok(sample)
    }
    #[cfg(not(all(target_os = "linux", target_pointer_width = "64", target_endian = "little")))]
    {
        Err("cpu sample is not available for this platform layout".into())
    }
}

pub fn peak_rss_bytes() -> Result<u64, String> {
    let text = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("reading /proc/self/status failed: {error}"))?;
    parse_vmhwm_text(&text)
}

pub fn parse_vmhwm_text(text: &str) -> Result<u64, String> {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("VmHWM:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let number = parts.next().ok_or("VmHWM has no value")?;
        let unit = parts.next().ok_or("VmHWM has no unit")?;
        if parts.next().is_some() {
            return Err("VmHWM has trailing fields".into());
        }
        if unit != "kB" {
            return Err(format!("VmHWM unit is {unit}, expected kB"));
        }
        let kb: u64 = number
            .parse()
            .map_err(|_| format!("VmHWM value {number} is not an integer"))?;
        return Ok(kb.saturating_mul(1024));
    }
    Err("VmHWM is absent from /proc/self/status".into())
}

pub fn probe_perf_event_open() -> PerfAvailability {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        linux_probe()
    }
    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        PerfAvailability {
            instructions: false,
            cpu_cycles: false,
            detail: "perf_event_open is not available on this platform".into(),
        }
    }
}

/// Opens one event and closes it. A refused type or a missing syscall
/// returns false. This never panics.
pub fn hardware_event_opens(type_: u32, config: u64) -> bool {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        match open_event(type_, config) {
            Some(fd) => {
                unsafe { libc_close(fd) };
                true
            }
            None => false,
        }
    }
    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        let _ = (type_, config);
        false
    }
}

pub fn bench_card(
    workloads: &[Workload],
    runs: usize,
    tier: Option<&PerfAvailability>,
    lease_root: Option<&Path>,
) -> Result<Json, String> {
    if workloads.is_empty() {
        return Err("a bench card needs at least one workload".into());
    }
    if !(MIN_RUNS..=MAX_RUNS).contains(&runs) {
        return Err(format!("runs must be from {MIN_RUNS} to {MAX_RUNS}"));
    }
    let probed = match tier {
        Some(given) => given.clone(),
        None => probe_perf_event_open(),
    };
    let (mut used, counters) = activate(&probed);
    let mut measured = Vec::with_capacity(workloads.len());
    for workload in workloads {
        measured.push(measure_workload(*workload, runs, &counters, lease_root)?);
    }
    let instructions_ok = used.instructions
        && measured.iter().all(|item| item.runs.iter().all(|run| run.instructions.is_some()));
    let cycles_ok = used.cpu_cycles
        && measured.iter().all(|item| item.runs.iter().all(|run| run.cycles.is_some()));
    if used.instructions && !instructions_ok {
        used.instructions = false;
        used.detail.push_str("; instructions were not read for every run");
    }
    if used.cpu_cycles && !cycles_ok {
        used.cpu_cycles = false;
        used.detail.push_str("; cpu cycles were not read for every run");
    }
    if !instructions_ok || !cycles_ok {
        for item in &mut measured {
            for run in &mut item.runs {
                if !instructions_ok {
                    run.instructions = None;
                }
                if !cycles_ok {
                    run.cycles = None;
                }
            }
        }
    }
    render_card(&measured, &used)
}

fn activate(tier: &PerfAvailability) -> (PerfAvailability, OpenCounters) {
    if !tier.instructions && !tier.cpu_cycles {
        return (tier.clone(), OpenCounters::empty());
    }
    let instructions = if tier.instructions {
        open_event(PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS).map(EventFd)
    } else {
        None
    };
    let cycles = if tier.cpu_cycles {
        open_event(PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES).map(EventFd)
    } else {
        None
    };
    let mut detail = tier.detail.clone();
    if tier.instructions && instructions.is_none() {
        detail.push_str("; instructions open failed on the measured process");
    }
    if tier.cpu_cycles && cycles.is_none() {
        detail.push_str("; cpu_cycles open failed on the measured process");
    }
    let used = PerfAvailability {
        instructions: instructions.is_some(),
        cpu_cycles: cycles.is_some(),
        detail,
    };
    (used, OpenCounters { instructions, cycles })
}

fn measure_workload(
    workload: Workload,
    runs: usize,
    counters: &OpenCounters,
    lease_root: Option<&Path>,
) -> Result<WorkloadResult, String> {
    if matches!(workload, Workload::LeaseWait) {
        if let Some(root) = lease_root {
            return with_data_dir(root, || measure_runs(workload, runs, counters));
        }
    }
    measure_runs(workload, runs, counters)
}

fn measure_runs(workload: Workload, runs: usize, counters: &OpenCounters) -> Result<WorkloadResult, String> {
    run_workload(workload)?;
    let mut runs_out = Vec::with_capacity(runs);
    for _ in 0..runs {
        runs_out.push(time_once(counters, workload)?);
    }
    Ok(WorkloadResult { workload, runs: runs_out })
}

fn time_once(counters: &OpenCounters, workload: Workload) -> Result<RunMeasure, String> {
    let before = cpu_sample()?;
    let ins_before = counters.sample_instructions();
    let cyc_before = counters.sample_cycles();
    let start = Instant::now();
    run_workload(workload)?;
    let wall = start.elapsed().as_secs_f64();
    let ins_after = counters.sample_instructions();
    let cyc_after = counters.sample_cycles();
    let after = cpu_sample()?;
    let rss = peak_rss_bytes()?;
    if !wall.is_finite() || wall < 0.0 {
        return Err("wall time was not a finite non-negative number".into());
    }
    let user = delta_us(after.user_us, before.user_us)?;
    let system = delta_us(after.system_us, before.system_us)?;
    Ok(RunMeasure {
        wall,
        cpu: user + system,
        user,
        system,
        minor: delta_i64(after.minor_faults, before.minor_faults, "minor page faults")?,
        major: delta_i64(after.major_faults, before.major_faults, "major page faults")?,
        rss,
        instructions: delta_opt(ins_before, ins_after),
        cycles: delta_opt(cyc_before, cyc_after),
        exit_code: 0,
    })
}

fn run_workload(workload: Workload) -> Result<(), String> {
    match workload {
        Workload::Cand3Dedupe => cand3_dedupe_once(),
        Workload::LoopguardKeying => loopguard_keying_once(),
        Workload::LeaseWait => lease_wait_once(),
    }
}

fn cand3_dedupe_once() -> Result<(), String> {
    let base = std::hint::black_box(crate::mcp_server::catalog_tools_json());
    if !base.contains("\"name\"") {
        return Err("catalog tool list has no names to dedupe".into());
    }
    let extended = crate::capability_loop::extend_tools_json(base);
    let listed = crate::capability_loop::listed_values();
    let mut already = 0usize;
    for item in &listed {
        let Ok(name) = item.get("name").and_then(|value| value.text()) else {
            continue;
        };
        if base.contains(&format!("\"name\":\"{name}\"")) {
            already += 1;
        }
    }
    std::hint::black_box((extended.len(), already, listed.len()));
    if extended.is_empty() {
        return Err("catalog tool list extension was empty".into());
    }
    Ok(())
}

fn loopguard_keying_once() -> Result<(), String> {
    // The bench key is a fixture path, never a real file: build the same JSON
    // parameter shape on the product scratch root instead of bare /tmp.
    let key_path = crate::root_hygiene::runtime_scratch_root()
        .join("bench-key.bin")
        .display()
        .to_string()
        .replace('\\', "/");
    let params = format!(
        "{{\"path\":\"{key_path}\",\"offset\":0,\"limit\":64,\"kind\":\"all\",\"document\":\"\"}}"
    );
    let mut bytes = 0usize;
    for _ in 0..LOOPGUARD_KEYS_PER_RUN {
        let tool = std::hint::black_box("bench_key_probe");
        let params = std::hint::black_box(params.as_str());
        let text = crate::loop_guard::prepare(tool, params);
        bytes = bytes.saturating_add(std::hint::black_box(text).len());
    }
    if bytes == 0 {
        return Err("loop guard prepare returned an empty body".into());
    }
    Ok(())
}

fn lease_wait_once() -> Result<(), String> {
    let seq = NEXT_LEASE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let target = format!("perf-lease-{}-{seq}", std::process::id());
    let args = obj(vec![
        ("target", s(&target)),
        ("holder", s("perf-holder")),
        ("wait_ms", Json::Num("200".into())),
        ("ttl_ms", Json::Num("1000".into())),
    ]);
    let out = crate::exploration::call("lease_wait", &args)?;
    let granted = out.get("granted")?;
    if !matches!(granted, Json::Bool(true)) {
        return Err(format!("lease_wait did not grant a free target {target}: {}", granted.string()));
    }
    std::hint::black_box(out.string().len());
    Ok(())
}

fn with_data_dir<T>(dir: &Path, body: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    std::fs::create_dir_all(dir).map_err(|error| format!("lease data directory: {error}"))?;
    let previous = std::env::var_os("REA_DATA_DIR");
    std::env::set_var("REA_DATA_DIR", dir);
    let guard = DataDirGuard { previous };
    let result = body();
    drop(guard);
    result
}

struct DataDirGuard {
    previous: Option<std::ffi::OsString>,
}

impl Drop for DataDirGuard {
    fn drop(&mut self) {
        match self.previous.take() {
            Some(value) => std::env::set_var("REA_DATA_DIR", value),
            None => std::env::remove_var("REA_DATA_DIR"),
        }
    }
}

/// The one shared lock for every test that switches or inspects the
/// process-wide REA_DATA_DIR. REA_DATA_DIR is process-global: one test's
/// data root is another test's open app, and a module-private lock
/// serializes only that module's tests. Every test whose compound operation
/// spans a REA_DATA_DIR switch holds this lock across the whole
/// switch-and-inspect window. Tests that run their body in a child process
/// (core/cli/seven_command_parity.rs) are exempt: a child's environment is
/// private to it.
#[cfg(test)]
pub(crate) static REA_DATA_DIR_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

static NEXT_LEASE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn render_card(measured: &[WorkloadResult], tier: &PerfAvailability) -> Result<Json, String> {
    let mut results = Vec::with_capacity(measured.len());
    for item in measured {
        results.push(render_result(item)?);
    }
    Ok(obj(vec![
        ("schema_version", Json::Num("2".into())),
        ("primary_metric", s("time_wall_clock")),
        ("metadata", obj(vec![
            ("start_time", s(&utc_now())),
            ("platform", obj(vec![
                ("os", s(std::env::consts::OS)),
                ("architecture", s(std::env::consts::ARCH)),
            ])),
            ("perf_event_open", obj(vec![
                ("instructions", Json::Bool(tier.instructions)),
                ("cpu_cycles", Json::Bool(tier.cpu_cycles)),
                ("detail", s(&tier.detail)),
            ])),
        ])),
        ("results", Json::Arr(results)),
    ]))
}

fn render_result(item: &WorkloadResult) -> Result<Json, String> {
    let mut measurements = Vec::with_capacity(item.runs.len());
    for run in &item.runs {
        measurements.push(render_run(run)?);
    }
    let wall = column(&item.runs, |run| run.wall);
    let cpu = column(&item.runs, |run| run.cpu);
    let user = column(&item.runs, |run| run.user);
    let system = column(&item.runs, |run| run.system);
    let rss = column(&item.runs, |run| run.rss as f64);
    let minor = column(&item.runs, |run| run.minor as f64);
    let major = column(&item.runs, |run| run.major as f64);
    let mut summary = vec![
        ("time_wall_clock", summarize(&wall, Some("second"))?),
        ("time_cpu", summarize(&cpu, Some("second"))?),
        ("time_user", summarize(&user, Some("second"))?),
        ("time_system", summarize(&system, Some("second"))?),
        ("memory_peak_resident", summarize(&rss, Some("byte"))?),
        ("page_faults_minor", summarize(&minor, None)?),
        ("page_faults_major", summarize(&major, None)?),
    ];
    if item.runs.iter().all(|run| run.instructions.is_some()) {
        let values = column(&item.runs, |run| run.instructions.unwrap_or(0) as f64);
        summary.push(("instructions", summarize(&values, None)?));
    }
    if item.runs.iter().all(|run| run.cycles.is_some()) {
        let values = column(&item.runs, |run| run.cycles.unwrap_or(0) as f64);
        summary.push(("cpu_cycles", summarize(&values, None)?));
    }
    Ok(obj(vec![
        ("command", s(&item.workload.command())),
        ("name", s(item.workload.name())),
        ("measurements", Json::Arr(measurements)),
        ("summary", obj(summary)),
    ]))
}

fn render_run(run: &RunMeasure) -> Result<Json, String> {
    finite("time_wall_clock", run.wall)?;
    finite("time_cpu", run.cpu)?;
    finite("time_user", run.user)?;
    finite("time_system", run.system)?;
    let mut fields = vec![
        ("time_wall_clock", seconds(run.wall)?),
        ("time_cpu", seconds(run.cpu)?),
        ("time_user", seconds(run.user)?),
        ("time_system", seconds(run.system)?),
        ("memory_peak_resident", bytes(run.rss)),
        ("page_faults_minor", count(run.minor)),
        ("page_faults_major", count(run.major)),
    ];
    if let Some(value) = run.cycles {
        fields.push(("cpu_cycles", count(value)));
    }
    if let Some(value) = run.instructions {
        fields.push(("instructions", count(value)));
    }
    fields.push(("exit_code", Json::Num(run.exit_code.to_string())));
    Ok(obj(fields))
}

fn column(runs: &[RunMeasure], pick: impl Fn(&RunMeasure) -> f64) -> Vec<f64> {
    runs.iter().map(pick).collect()
}

fn summarize(values: &[f64], unit: Option<&str>) -> Result<Json, String> {
    if values.is_empty() {
        return Err("a summary needs at least one measurement".into());
    }
    for value in values {
        if !value.is_finite() {
            return Err("a measurement was not finite".into());
        }
    }
    let mean = values.iter().sum::<f64>() / values.len() as f64;
    let stddev = sample_stddev(values, mean);
    let mut sorted = values.to_vec();
    sorted.sort_by(|left, right| left.partial_cmp(right).unwrap_or(std::cmp::Ordering::Equal));
    let median = if sorted.len() % 2 == 1 {
        sorted[sorted.len() / 2]
    } else {
        (sorted[sorted.len() / 2 - 1] + sorted[sorted.len() / 2]) / 2.0
    };
    let min = sorted[0];
    let max = sorted[sorted.len() - 1];
    let mut fields = Vec::new();
    if let Some(unit) = unit {
        fields.push(("unit", s(unit)));
    }
    fields.push(("count", n_u64(values.len() as u64)));
    fields.push(("mean", n_f64(mean)?));
    fields.push(("stddev", n_f64(stddev)?));
    fields.push(("median", n_f64(median)?));
    fields.push(("min", n_f64(min)?));
    fields.push(("max", n_f64(max)?));
    Ok(obj(fields))
}

fn sample_stddev(values: &[f64], mean: f64) -> f64 {
    if values.len() < 2 {
        return 0.0;
    }
    let mut acc = 0.0;
    for value in values {
        let delta = value - mean;
        acc += delta * delta;
    }
    (acc / (values.len() - 1) as f64).sqrt()
}

fn seconds(value: f64) -> Result<Json, String> {
    Ok(obj(vec![("value", n_f64(value)?), ("unit", s("second"))]))
}

fn bytes(value: u64) -> Json {
    obj(vec![("value", n_u64(value)), ("unit", s("byte"))])
}

fn count(value: u64) -> Json {
    obj(vec![("value", n_u64(value))])
}

fn n_u64(value: u64) -> Json {
    Json::Num(value.to_string())
}

fn n_f64(value: f64) -> Result<Json, String> {
    finite("number", value)?;
    let mut text = format!("{value:.12}");
    if text.contains('.') {
        while text.ends_with('0') {
            text.pop();
        }
        if text.ends_with('.') {
            text.push('0');
        }
    }
    Ok(Json::Num(text))
}

fn finite(name: &str, value: f64) -> Result<(), String> {
    if value.is_finite() {
        Ok(())
    } else {
        Err(format!("{name} was not finite"))
    }
}

fn delta_us(after: i128, before: i128) -> Result<f64, String> {
    if after < before {
        return Err(format!("cpu time went backwards: {before} us to {after} us"));
    }
    let seconds = (after - before) as f64 / 1_000_000.0;
    finite("cpu time", seconds)?;
    Ok(seconds)
}

fn delta_i64(after: i64, before: i64, name: &str) -> Result<u64, String> {
    if after < before {
        return Err(format!("{name} went backwards: {before} to {after}"));
    }
    Ok((after - before) as u64)
}

fn delta_opt(before: Option<u64>, after: Option<u64>) -> Option<u64> {
    match (before, after) {
        (Some(before), Some(after)) if after >= before => Some(after - before),
        _ => None,
    }
}

fn utc_now() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let days = (seconds / 86_400) as i64;
    let tod = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

struct OpenCounters {
    instructions: Option<EventFd>,
    cycles: Option<EventFd>,
}

impl OpenCounters {
    fn empty() -> Self {
        Self { instructions: None, cycles: None }
    }

    fn sample_instructions(&self) -> Option<u64> {
        self.instructions.as_ref().and_then(EventFd::read_value)
    }

    fn sample_cycles(&self) -> Option<u64> {
        self.cycles.as_ref().and_then(EventFd::read_value)
    }
}

struct EventFd(i32);

impl EventFd {
    fn read_value(&self) -> Option<u64> {
        read_counter(self.0)
    }
}

impl Drop for EventFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            #[cfg(all(target_os = "linux", target_pointer_width = "64", target_endian = "little"))]
            unsafe { libc_close(self.0) };
            self.0 = -1;
        }
    }
}

#[cfg(all(target_os = "linux", target_pointer_width = "64", target_endian = "little"))]
fn linux_cpu_sample() -> Result<CpuSample, String> {
    let mut usage = RawRusage::zero();
    let rc = unsafe { getrusage(RUSAGE_SELF, &mut usage) };
    if rc != 0 {
        return Err(format!("getrusage failed: {}", os_error_text()));
    }
    if !(0..1_000_000).contains(&usage.utime_usec) || !(0..1_000_000).contains(&usage.stime_usec) {
        return Err(format!(
            "getrusage timeval usec is out of range: user {} system {}",
            usage.utime_usec, usage.stime_usec
        ));
    }
    if usage.utime_sec < 0 || usage.stime_sec < 0 || usage.minflt < 0 || usage.majflt < 0 {
        return Err("getrusage returned a negative time or fault count".into());
    }
    Ok(CpuSample {
        user_us: usage.utime_sec as i128 * 1_000_000 + usage.utime_usec as i128,
        system_us: usage.stime_sec as i128 * 1_000_000 + usage.stime_usec as i128,
        minor_faults: usage.minflt,
        major_faults: usage.majflt,
    })
}

#[cfg(all(target_os = "linux", target_pointer_width = "64", target_endian = "little"))]
#[repr(C)]
struct RawRusage {
    utime_sec: i64,
    utime_usec: i64,
    stime_sec: i64,
    stime_usec: i64,
    maxrss: i64,
    ixrss: i64,
    idrss: i64,
    isrss: i64,
    minflt: i64,
    majflt: i64,
    nswap: i64,
    inblock: i64,
    oublock: i64,
    msgsnd: i64,
    msgrcv: i64,
    nsignals: i64,
    nvcsw: i64,
    nivcsw: i64,
}

#[cfg(all(target_os = "linux", target_pointer_width = "64", target_endian = "little"))]
impl RawRusage {
    fn zero() -> Self {
        Self {
            utime_sec: 0,
            utime_usec: 0,
            stime_sec: 0,
            stime_usec: 0,
            maxrss: 0,
            ixrss: 0,
            idrss: 0,
            isrss: 0,
            minflt: 0,
            majflt: 0,
            nswap: 0,
            inblock: 0,
            oublock: 0,
            msgsnd: 0,
            msgrcv: 0,
            nsignals: 0,
            nvcsw: 0,
            nivcsw: 0,
        }
    }
}

#[cfg(all(target_os = "linux", target_pointer_width = "64", target_endian = "little"))]
const _: () = assert!(std::mem::size_of::<RawRusage>() == 144);

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn linux_probe() -> PerfAvailability {
    let instructions = hardware_event_opens(PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS);
    let cycles = hardware_event_opens(PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES);
    let detail = match (instructions, cycles) {
        (true, true) => "hardware counters opened".to_owned(),
        (true, false) => format!("instructions opened; cpu_cycles unavailable: {}", last_probe_error()),
        (false, true) => format!("cpu_cycles opened; instructions unavailable: {}", last_probe_error()),
        (false, false) => format!("hardware counters unavailable: {}", last_probe_error()),
    };
    PerfAvailability { instructions, cpu_cycles: cycles, detail }
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn last_probe_error() -> String {
    os_error_text()
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn open_event(type_: u32, config: u64) -> Option<i32> {
    let mut attr = PerfEventAttr {
        type_,
        size: PERF_ATTR_SIZE,
        config,
        sample_period: 0,
        sample_type: 0,
        read_format: 0,
        flags: 0,
        wakeup: 0,
        bp_type: 0,
        bp_addr: 0,
    };
    let rc = unsafe {
        syscall(
            SYS_PERF_EVENT_OPEN,
            &mut attr as *mut PerfEventAttr,
            0i64,
            -1i64,
            -1i64,
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if rc < 0 || rc > i32::MAX as i64 {
        None
    } else {
        Some(rc as i32)
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn read_counter(fd: i32) -> Option<u64> {
    let mut buf = [0u8; 8];
    let n = unsafe { libc_read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n == 8 {
        Some(u64::from_le_bytes(buf))
    } else {
        None
    }
}

#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
fn open_event(_type: u32, _config: u64) -> Option<i32> {
    None
}

#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
fn read_counter(_fd: i32) -> Option<u64> {
    None
}

#[cfg(target_arch = "x86_64")]
const SYS_PERF_EVENT_OPEN: i64 = 298;
#[cfg(target_arch = "aarch64")]
const SYS_PERF_EVENT_OPEN: i64 = 241;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
#[repr(C)]
struct PerfEventAttr {
    type_: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup: u32,
    bp_type: u32,
    bp_addr: u64,
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const _: () = assert!(std::mem::size_of::<PerfEventAttr>() == 64);

#[cfg(target_os = "linux")]
fn os_error_text() -> String {
    let error = std::io::Error::last_os_error();
    match error.raw_os_error() {
        Some(code) => format!("{code} {error}"),
        None => error.to_string(),
    }
}

#[cfg(target_os = "linux")]
#[link(name = "c")]
extern "C" {
    fn getrusage(who: i32, usage: *mut RawRusage) -> i32;
    fn syscall(number: i64, ...) -> i64;
    #[link_name = "read"]
    fn libc_read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
}

// close(2) is provided by both glibc (linux) and Bionic (android). The
// EventFd Drop impl above is not cfg-gated, so this declaration must cover
// every target that compiles it. The getrusage/syscall/read trio stays
// linux-only: its callers are linux-gated and it references the linux-only
// RawRusage layout, neither of which exists on android.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[link(name = "c")]
extern "C" {
    #[link_name = "close"]
    fn libc_close(fd: i32) -> i32;
}

#[cfg(test)]
mod tests {
    use super::{
        bench_card, cpu_sample, hardware_event_opens, parse_vmhwm_text, peak_rss_bytes,
        probe_perf_event_open, PerfAvailability, Workload,
    };
    use crate::Json;
    use std::time::{Duration, Instant};

    fn absent() -> PerfAvailability {
        PerfAvailability {
            instructions: false,
            cpu_cycles: false,
            detail: "absent".into(),
        }
    }

    fn burn_and_fault() {
        let start = Instant::now();
        let mut acc = 0u64;
        while start.elapsed() < Duration::from_millis(30) {
            for step in 0..10_000u64 {
                acc = acc.wrapping_add(step ^ acc.rotate_left(3));
            }
            std::hint::black_box(acc);
        }
        // Fault fresh memory every run: the allocator may hand back pages
        // this process has already touched, which lets the minor-fault
        // delta read zero. An anonymous mapping is always untouched, so
        // writing one byte per page guarantees at least one minor fault.
        let pages = 4usize << 20;
        let ptr = unsafe { mmap(std::ptr::null_mut(), pages, 0x3, 0x22, -1, 0) };
        assert_ne!(ptr as isize, -1, "memory map failed");
        let bytes = unsafe { std::slice::from_raw_parts_mut(ptr, pages) };
        for chunk in bytes.chunks_mut(4096) {
            chunk[0] = 1;
        }
        std::hint::black_box(bytes[0]);
        let released = unsafe { munmap(ptr, pages) };
        assert_eq!(released, 0, "memory unmap failed");
    }

    #[link(name = "c")]
    extern "C" {
        fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
        fn munmap(addr: *mut u8, len: usize) -> i32;
    }

    fn f64_of(value: &Json) -> f64 {
        match value {
            Json::Num(text) => text.parse().unwrap_or_else(|_| panic!("not a number: {text}")),
            other => panic!("expected a number, got {}", other.string()),
        }
    }

    fn metric(run: &Json, name: &str) -> f64 {
        f64_of(run.get(name).unwrap().get("value").unwrap())
    }

    fn assert_card(card: &Json, name: &str, runs: usize) {
        assert_eq!(f64_of(card.get("schema_version").unwrap()), 2.0);
        assert_eq!(card.get("primary_metric").unwrap().text().unwrap(), "time_wall_clock");
        let started = card.get("metadata").unwrap().get("start_time").unwrap().text().unwrap();
        assert_eq!(started.len(), 20, "{started}");
        assert!(started.ends_with('Z') && started.as_bytes()[10] == b'T', "{started}");
        let results = card.get("results").unwrap().array().unwrap();
        assert_eq!(results.len(), 1);
        let result = &results[0];
        assert_eq!(result.get("name").unwrap().text().unwrap(), name);
        assert!(result.get("command").unwrap().text().unwrap().contains(name));
        let measurements = result.get("measurements").unwrap().array().unwrap();
        assert_eq!(measurements.len(), runs);
        let mut walls = Vec::new();
        for run in measurements {
            let wall = metric(run, "time_wall_clock");
            assert!(wall.is_finite() && wall >= 0.0);
            assert_eq!(run.get("time_wall_clock").unwrap().get("unit").unwrap().text().unwrap(), "second");
            assert!(metric(run, "time_user") >= 0.0);
            assert!(metric(run, "time_system") >= 0.0);
            assert!(metric(run, "time_cpu") >= 0.0);
            assert!(metric(run, "memory_peak_resident") > 0.0);
            assert_eq!(run.get("memory_peak_resident").unwrap().get("unit").unwrap().text().unwrap(), "byte");
            assert!(metric(run, "page_faults_minor") >= 0.0);
            assert!(metric(run, "page_faults_major") >= 0.0);
            assert_eq!(f64_of(run.get("exit_code").unwrap()), 0.0);
            walls.push(wall);
        }
        let summary = result.get("summary").unwrap().get("time_wall_clock").unwrap();
        assert_eq!(f64_of(summary.get("count").unwrap()) as usize, runs);
        assert_eq!(summary.get("unit").unwrap().text().unwrap(), "second");
        let mean = f64_of(summary.get("mean").unwrap());
        let expected = walls.iter().sum::<f64>() / walls.len() as f64;
        assert!((mean - expected).abs() < 1e-6, "mean {mean} expected {expected}");
        let min = f64_of(summary.get("min").unwrap());
        let max = f64_of(summary.get("max").unwrap());
        let median = f64_of(summary.get("median").unwrap());
        let stddev = f64_of(summary.get("stddev").unwrap());
        assert!(min <= median && median <= max);
        assert!(min - 1e-9 <= mean && mean <= max + 1e-9);
        assert!(stddev >= 0.0);
        assert!(result.get("summary").unwrap().get("page_faults_minor").unwrap().get("mean").is_ok());
    }

    #[test]
    fn getrusage_self_returns_sane_cpu_time_and_page_faults() {
        let before = cpu_sample().expect("getrusage before");
        assert!(before.user_seconds() >= 0.0);
        assert!(before.system_seconds() >= 0.0);
        assert!(before.minor_faults >= 0);
        assert!(before.major_faults >= 0);
        burn_and_fault();
        let after = cpu_sample().expect("getrusage after");
        let user = after.user_seconds() - before.user_seconds();
        let system = after.system_seconds() - before.system_seconds();
        assert!(user > 0.0 && user < 2.0, "user delta {user}");
        assert!(system >= 0.0 && system < 2.0, "system delta {system}");
        let minor = after.minor_faults - before.minor_faults;
        let major = after.major_faults - before.major_faults;
        assert!(minor >= 1 && minor < 1_000_000, "minor delta {minor}");
        assert!(major >= 0 && major < 1_000_000, "major delta {major}");
    }

    #[test]
    fn vmhwm_parses_from_proc_self_status() {
        let text = std::fs::read_to_string("/proc/self/status").expect("status");
        let parsed = parse_vmhwm_text(&text).expect("parse live status");
        let line = text.lines().find(|line| line.starts_with("VmHWM:")).expect("VmHWM line");
        let kb: u64 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
        assert_eq!(line.split_whitespace().nth(2), Some("kB"));
        assert_eq!(parsed, kb * 1024);
        assert!(parsed > 0);
        assert_eq!(parse_vmhwm_text("Name:\tproc\nVmHWM:\t   42 kB\nVmRSS:\t 1 kB\n").unwrap(), 42 * 1024);
        assert!(parse_vmhwm_text("VmRSS:\t1 kB\n").is_err());
        assert!(parse_vmhwm_text("VmHWM:\t42 MB\n").is_err());
        let live = peak_rss_bytes().expect("peak");
        assert!(live > 0);
        assert!(live + 1024 >= parsed);
    }

    #[test]
    fn bench_card_has_per_run_measurements_and_summary() {
        let card = bench_card(&[Workload::Cand3Dedupe], 3, Some(&absent()), None).expect("card");
        assert_card(&card, "cand3_dedupe", 3);
        let run = &card.get("results").unwrap().array().unwrap()[0]
            .get("measurements").unwrap().array().unwrap()[0];
        assert!(run.get("instructions").is_err());
        assert!(run.get("cpu_cycles").is_err());
    }

    #[test]
    fn bench_card_cand3_dedupe() {
        let card = bench_card(&[Workload::Cand3Dedupe], 3, None, None).expect("card");
        assert_card(&card, "cand3_dedupe", 3);
    }

    #[test]
    fn bench_card_loopguard_keying() {
        let card = bench_card(&[Workload::LoopguardKeying], 3, Some(&absent()), None).expect("card");
        assert_card(&card, "loopguard_keying", 3);
        let command = card.get("results").unwrap().array().unwrap()[0].get("command").unwrap().text().unwrap();
        assert!(command.contains("prepare"));
        assert!(command.contains("x64"));
    }

    #[test]
    fn bench_card_lease_wait() {
        let _env = super::REA_DATA_DIR_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let previous = std::env::var_os("REA_DATA_DIR");
        let dir = crate::root_hygiene::test_fixture_root("perf-lease");
        let card = bench_card(&[Workload::LeaseWait], 3, Some(&absent()), Some(&dir)).expect("card");
        assert_eq!(std::env::var_os("REA_DATA_DIR"), previous);
        assert_card(&card, "lease_wait", 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn perf_event_open_tier_degrades_when_absent() {
        let card = bench_card(&[Workload::Cand3Dedupe], 2, Some(&absent()), None).expect("card");
        let result = &card.get("results").unwrap().array().unwrap()[0];
        for run in result.get("measurements").unwrap().array().unwrap() {
            assert!(run.get("instructions").is_err());
            assert!(run.get("cpu_cycles").is_err());
            assert!(run.get("time_wall_clock").is_ok());
            assert!(run.get("page_faults_minor").is_ok());
        }
        assert!(result.get("summary").unwrap().get("instructions").is_err());
        assert!(result.get("summary").unwrap().get("cpu_cycles").is_err());
        assert!(result.get("summary").unwrap().get("time_wall_clock").is_ok());
        let probe = probe_perf_event_open();
        assert!(!probe.detail.is_empty());
        assert!(!hardware_event_opens(u32::MAX, 0));
        let _ = probe.instructions;
        let _ = probe.cpu_cycles;
    }
}
