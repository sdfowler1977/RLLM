//! Health receipt for one capture.
//!
//! Wall time comes from `std::time::Instant`. CPU time and page faults come
//! from `perf::cpu_sample`. Peak resident memory is the VmHWM delta from
//! `perf::peak_rss_bytes`. Instruction and cycle counts are included only
//! when `perf::probe_perf_event_open` says the counter opened and a before
//! and after read both succeed. A refused or unreadable counter is omitted.
//! Nothing here invents a measurement.

use crate::perf::{self, PerfAvailability};
use crate::{obj, s, Json};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Instant;

const PERF_TYPE_HARDWARE: u32 = 0;
const PERF_COUNT_HW_CPU_CYCLES: u64 = 0;
const PERF_COUNT_HW_INSTRUCTIONS: u64 = 1;
const PERF_FLAG_FD_CLOEXEC: i64 = 8;
const PERF_ATTR_SIZE: u32 = 64;

#[derive(Clone, Copy, Debug, Default)]
pub struct CaptureCounts {
    pub frames: Option<u64>,
    pub operations: Option<u64>,
    pub bytes: Option<u64>,
    pub events: Option<u64>,
}

struct StoredReceipt {
    card: Json,
    generation: u64,
}

fn store() -> &'static Mutex<BTreeMap<String, StoredReceipt>> {
    static STORE: Mutex<BTreeMap<String, StoredReceipt>> = Mutex::new(BTreeMap::new());
    &STORE
}

fn remember(shape: &str, card: Json) {
    let mut guard = store().lock().unwrap_or_else(|poison| poison.into_inner());
    let generation = guard.get(shape).map(|item| item.generation).unwrap_or(0).saturating_add(1);
    guard.insert(shape.to_owned(), StoredReceipt { card, generation });
}

/// The latest receipt published for `shape`, if a capture has finished one.
pub fn latest(shape: &str) -> Option<Json> {
    let guard = store().lock().unwrap_or_else(|poison| poison.into_inner());
    guard.get(shape).map(|item| item.card.clone())
}

/// How many receipts `shape` has published in this process.
pub fn generation(shape: &str) -> u64 {
    let guard = store().lock().unwrap_or_else(|poison| poison.into_inner());
    guard.get(shape).map(|item| item.generation).unwrap_or(0)
}

/// Measures one capture. Drop publishes the receipt when `finish` was not called.
pub struct Collector {
    shape: String,
    started_utc: String,
    started_wall: Instant,
    started_cpu: perf::CpuSample,
    started_rss: u64,
    tier: PerfAvailability,
    ins_fd: Option<i32>,
    cyc_fd: Option<i32>,
    ins_before: Option<u64>,
    cyc_before: Option<u64>,
    counts: CaptureCounts,
    exit_code: Option<i32>,
    published: bool,
}

impl Collector {
    pub fn open(shape: &str) -> Option<Self> {
        Self::open_with(shape, perf::probe_perf_event_open())
    }

    pub fn open_with(shape: &str, mut tier: PerfAvailability) -> Option<Self> {
        let started_cpu = perf::cpu_sample().ok()?;
        let started_rss = perf::peak_rss_bytes().ok()?;
        let (ins_fd, ins_before) = if tier.instructions {
            open_counter(PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS)
        } else {
            (None, None)
        };
        let (cyc_fd, cyc_before) = if tier.cpu_cycles {
            open_counter(PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES)
        } else {
            (None, None)
        };
        if tier.instructions && ins_fd.is_none() {
            tier.instructions = false;
            tier.detail.push_str("; instructions open failed on the measured process");
        }
        if tier.cpu_cycles && cyc_fd.is_none() {
            tier.cpu_cycles = false;
            tier.detail.push_str("; cpu_cycles open failed on the measured process");
        }
        Some(Self {
            shape: shape.to_owned(),
            started_utc: utc_now(),
            started_wall: Instant::now(),
            started_cpu,
            started_rss,
            tier,
            ins_fd,
            cyc_fd,
            ins_before,
            cyc_before,
            counts: CaptureCounts::default(),
            exit_code: None,
            published: false,
        })
    }

    pub fn set_counts(&mut self, counts: CaptureCounts) {
        self.counts = counts;
    }

    pub fn set_frames(&mut self, value: u64) {
        self.counts.frames = Some(value);
    }

    pub fn set_operations(&mut self, value: u64) {
        self.counts.operations = Some(value);
    }

    pub fn set_bytes(&mut self, value: u64) {
        self.counts.bytes = Some(value);
    }

    pub fn set_events(&mut self, value: u64) {
        self.counts.events = Some(value);
    }

    pub fn set_exit_code(&mut self, code: i32) {
        self.exit_code = Some(code);
    }

    pub fn finish(mut self) -> Result<Json, String> {
        self.published = true;
        let card = self.render()?;
        remember(&self.shape, card.clone());
        Ok(card)
    }

    fn render(&mut self) -> Result<Json, String> {
        let after_cpu = perf::cpu_sample()?;
        let after_rss = perf::peak_rss_bytes()?;
        let wall = self.started_wall.elapsed().as_secs_f64();
        finite("time_wall_clock", wall)?;
        if wall < 0.0 {
            return Err("time_wall_clock was negative".into());
        }
        let user = delta_seconds(after_cpu.user_seconds(), self.started_cpu.user_seconds(), "time_user")?;
        let system = delta_seconds(after_cpu.system_seconds(), self.started_cpu.system_seconds(), "time_system")?;
        let cpu = user + system;
        finite("time_cpu", cpu)?;
        if after_rss < self.started_rss {
            return Err(format!(
                "peak resident memory went backwards: {} to {}",
                self.started_rss, after_rss
            ));
        }
        let rss = after_rss - self.started_rss;
        let minor = delta_faults(after_cpu.minor_faults, self.started_cpu.minor_faults, "minor page faults")?;
        let major = delta_faults(after_cpu.major_faults, self.started_cpu.major_faults, "major page faults")?;
        let instructions = self.counter_delta(true);
        let cycles = self.counter_delta(false);
        let mut tier = self.tier.clone();
        if tier.instructions && instructions.is_none() {
            tier.instructions = false;
            tier.detail.push_str("; instructions were not read");
        }
        if tier.cpu_cycles && cycles.is_none() {
            tier.cpu_cycles = false;
            tier.detail.push_str("; cpu cycles were not read");
        }
        let mut fields = vec![
            ("time_wall_clock", seconds(wall)?),
            ("time_cpu", seconds(cpu)?),
            ("time_user", seconds(user)?),
            ("time_system", seconds(system)?),
            ("memory_peak_resident", bytes_value(rss)),
            ("page_faults_minor", count(minor)),
            ("page_faults_major", count(major)),
        ];
        if let Some(value) = self.counts.frames {
            fields.push(("frames", count(value)));
        }
        if let Some(value) = self.counts.operations {
            fields.push(("operations", count(value)));
        }
        if let Some(value) = self.counts.bytes {
            fields.push(("bytes", bytes_value(value)));
        }
        if let Some(value) = self.counts.events {
            fields.push(("events", count(value)));
        }
        if let Some(value) = cycles {
            fields.push(("cpu_cycles", count(value)));
        }
        if let Some(value) = instructions {
            fields.push(("instructions", count(value)));
        }
        if let Some(code) = self.exit_code {
            fields.push(("exit_code", Json::Num(code.to_string())));
        }
        let measurement = obj(fields);
        let mut summary = vec![
            ("time_wall_clock", summarize(&[wall], Some("second"))?),
            ("time_cpu", summarize(&[cpu], Some("second"))?),
            ("time_user", summarize(&[user], Some("second"))?),
            ("time_system", summarize(&[system], Some("second"))?),
            ("memory_peak_resident", summarize(&[rss as f64], Some("byte"))?),
            ("page_faults_minor", summarize(&[minor as f64], None)?),
            ("page_faults_major", summarize(&[major as f64], None)?),
        ];
        if let Some(value) = self.counts.frames {
            summary.push(("frames", summarize(&[value as f64], None)?));
        }
        if let Some(value) = self.counts.operations {
            summary.push(("operations", summarize(&[value as f64], None)?));
        }
        if let Some(value) = self.counts.bytes {
            summary.push(("bytes", summarize(&[value as f64], Some("byte"))?));
        }
        if let Some(value) = self.counts.events {
            summary.push(("events", summarize(&[value as f64], None)?));
        }
        if let Some(value) = cycles {
            summary.push(("cpu_cycles", summarize(&[value as f64], None)?));
        }
        if let Some(value) = instructions {
            summary.push(("instructions", summarize(&[value as f64], None)?));
        }
        Ok(obj(vec![
            ("schema_version", Json::Num("2".into())),
            ("primary_metric", s("time_wall_clock")),
            ("metadata", obj(vec![
                ("start_time", s(&self.started_utc)),
                ("platform", obj(vec![
                    ("os", s(std::env::consts::OS)),
                    ("architecture", s(std::env::consts::ARCH)),
                ])),
                ("perf_event_open", obj(vec![
                    ("instructions", Json::Bool(tier.instructions)),
                    ("cpu_cycles", Json::Bool(tier.cpu_cycles)),
                    ("detail", s(&tier.detail)),
                ])),
                ("memory_peak_resident_basis", s("vmhwm_delta")),
                ("capture_shape", s(&self.shape)),
            ])),
            ("results", Json::Arr(vec![obj(vec![
                ("command", s(&self.shape)),
                ("name", s(&self.shape)),
                ("measurements", Json::Arr(vec![measurement])),
                ("summary", obj(summary)),
            ])])),
        ]))
    }

    fn counter_delta(&mut self, instructions: bool) -> Option<u64> {
        let (slot, before) = if instructions {
            (self.ins_fd.take(), self.ins_before)
        } else {
            (self.cyc_fd.take(), self.cyc_before)
        };
        let fd = slot?;
        let after = read_counter(fd);
        close_fd(fd);
        match (before, after) {
            (Some(before), Some(after)) if after >= before => Some(after - before),
            _ => None,
        }
    }

    fn close_fds(&mut self) {
        if let Some(fd) = self.ins_fd.take() {
            close_fd(fd);
        }
        if let Some(fd) = self.cyc_fd.take() {
            close_fd(fd);
        }
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        if self.published {
            self.close_fds();
            return;
        }
        self.published = true;
        if let Ok(card) = self.render() {
            remember(&self.shape, card);
        }
        self.close_fds();
    }
}

fn delta_seconds(after: f64, before: f64, name: &str) -> Result<f64, String> {
    if !after.is_finite() || !before.is_finite() || after < before {
        return Err(format!("{name} went backwards or was not finite"));
    }
    let delta = after - before;
    finite(name, delta)?;
    if delta < 0.0 {
        return Err(format!("{name} was negative"));
    }
    Ok(delta)
}

fn delta_faults(after: i64, before: i64, name: &str) -> Result<u64, String> {
    if after < before {
        return Err(format!("{name} went backwards: {before} to {after}"));
    }
    Ok((after - before) as u64)
}

fn finite(name: &str, value: f64) -> Result<(), String> {
    if value.is_finite() {
        Ok(())
    } else {
        Err(format!("{name} was not finite"))
    }
}

fn seconds(value: f64) -> Result<Json, String> {
    Ok(obj(vec![("value", n_f64(value)?), ("unit", s("second"))]))
}

fn bytes_value(value: u64) -> Json {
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
    let stddev = if values.len() < 2 {
        0.0
    } else {
        let mut acc = 0.0;
        for value in values {
            let delta = value - mean;
            acc += delta * delta;
        }
        (acc / (values.len() - 1) as f64).sqrt()
    };
    let mut sorted = values.to_vec();
    sorted.sort_by(|left, right| left.partial_cmp(right).unwrap_or(std::cmp::Ordering::Equal));
    let median = if sorted.len() % 2 == 1 {
        sorted[sorted.len() / 2]
    } else {
        (sorted[sorted.len() / 2 - 1] + sorted[sorted.len() / 2]) / 2.0
    };
    let mut fields = Vec::new();
    if let Some(unit) = unit {
        fields.push(("unit", s(unit)));
    }
    fields.push(("count", n_u64(values.len() as u64)));
    fields.push(("mean", n_f64(mean)?));
    fields.push(("stddev", n_f64(stddev)?));
    fields.push(("median", n_f64(median)?));
    fields.push(("min", n_f64(sorted[0])?));
    fields.push(("max", n_f64(sorted[sorted.len() - 1])?));
    Ok(obj(fields))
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

fn open_counter(type_: u32, config: u64) -> (Option<i32>, Option<u64>) {
    match open_event(type_, config) {
        Some(fd) => {
            let sample = read_counter(fd);
            if sample.is_none() {
                close_fd(fd);
                (None, None)
            } else {
                (Some(fd), sample)
            }
        }
        None => (None, None),
    }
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

#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
fn open_event(_type: u32, _config: u64) -> Option<i32> {
    None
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
fn read_counter(_fd: i32) -> Option<u64> {
    None
}

fn close_fd(fd: i32) {
    if fd >= 0 {
        unsafe { libc_close(fd) };
    }
}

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

#[cfg(target_arch = "x86_64")]
const SYS_PERF_EVENT_OPEN: i64 = 298;
#[cfg(target_arch = "aarch64")]
const SYS_PERF_EVENT_OPEN: i64 = 241;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
#[link(name = "c")]
extern "C" {
    fn syscall(number: i64, ...) -> i64;
    #[link_name = "read"]
    fn libc_read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
    #[link_name = "close"]
    fn libc_close(fd: i32) -> i32;
}

#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
unsafe fn libc_close(_fd: i32) -> i32 {
    0
}

#[cfg(test)]
mod tests {
    use super::{generation, latest, Collector};
    use crate::perf::{self, PerfAvailability};
    use crate::Json;
    use std::time::{Duration, Instant};

    fn refused() -> PerfAvailability {
        PerfAvailability {
            instructions: false,
            cpu_cycles: false,
            detail: "hardware counters unavailable: 13 Permission denied".into(),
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
        // Anonymous mappings are released with munmap so the pages do not
        // stay in the process heap for a later test's fresh allocation.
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

    fn measurement<'a>(card: &'a Json) -> &'a Json {
        &card.get("results").unwrap().array().unwrap()[0]
            .get("measurements")
            .unwrap()
            .array()
            .unwrap()[0]
    }

    #[test]
    fn receipt_renders_measured_wall_cpu_rss_and_counts() {
        let outer = Instant::now();
        let mut collector = Collector::open_with("known_workload", refused()).expect("collector");
        collector.set_frames(1);
        collector.set_operations(7);
        collector.set_bytes(4096);
        collector.set_events(3);
        collector.set_exit_code(0);
        burn_and_fault();
        let card = collector.finish().expect("receipt");
        let outer_elapsed = outer.elapsed().as_secs_f64();
        assert_eq!(f64_of(card.get("schema_version").unwrap()), 2.0);
        assert_eq!(card.get("primary_metric").unwrap().text().unwrap(), "time_wall_clock");
        let started = card.get("metadata").unwrap().get("start_time").unwrap().text().unwrap();
        assert_eq!(started.len(), 20, "{started}");
        assert!(started.ends_with('Z') && started.as_bytes()[10] == b'T', "{started}");
        assert_eq!(
            card.get("metadata").unwrap().get("memory_peak_resident_basis").unwrap().text().unwrap(),
            "vmhwm_delta"
        );
        let result = &card.get("results").unwrap().array().unwrap()[0];
        assert_eq!(result.get("name").unwrap().text().unwrap(), "known_workload");
        let run = measurement(&card);
        let wall = metric(run, "time_wall_clock");
        assert!(wall >= 0.02 && wall <= outer_elapsed + 0.05, "wall {wall} outer {outer_elapsed}");
        assert_eq!(run.get("time_wall_clock").unwrap().get("unit").unwrap().text().unwrap(), "second");
        let cpu = metric(run, "time_cpu");
        assert!(cpu >= 0.0 && cpu < 2.0, "cpu {cpu}");
        assert!(metric(run, "time_user") > 0.0, "user {}", metric(run, "time_user"));
        assert!(metric(run, "time_system") >= 0.0);
        let rss = metric(run, "memory_peak_resident");
        assert!(rss >= 0.0 && rss < (8u64 << 30) as f64, "rss delta {rss}");
        assert_eq!(run.get("memory_peak_resident").unwrap().get("unit").unwrap().text().unwrap(), "byte");
        assert_eq!(metric(run, "frames"), 1.0);
        assert_eq!(metric(run, "operations"), 7.0);
        assert_eq!(metric(run, "bytes"), 4096.0);
        assert_eq!(run.get("bytes").unwrap().get("unit").unwrap().text().unwrap(), "byte");
        assert_eq!(metric(run, "events"), 3.0);
        assert_eq!(f64_of(run.get("exit_code").unwrap()), 0.0);
        let summary = result.get("summary").unwrap().get("time_wall_clock").unwrap();
        assert_eq!(f64_of(summary.get("count").unwrap()), 1.0);
        assert!((f64_of(summary.get("mean").unwrap()) - wall).abs() < 1e-9);
        assert!(run.get("instructions").is_err());
        assert!(run.get("cpu_cycles").is_err());
    }

    #[test]
    fn cpu_delta_non_negative_and_page_faults_sane_for_memory_touch() {
        let mut collector = Collector::open_with("memory_touch", refused()).expect("collector");
        collector.set_exit_code(0);
        burn_and_fault();
        let card = collector.finish().expect("receipt");
        let run = measurement(&card);
        let user = metric(run, "time_user");
        let system = metric(run, "time_system");
        let cpu = metric(run, "time_cpu");
        assert!(user > 0.0 && user < 2.0, "user {user}");
        assert!(system >= 0.0 && system < 2.0, "system {system}");
        assert!(cpu >= user && cpu < 2.0, "cpu {cpu}");
        let minor = metric(run, "page_faults_minor");
        let major = metric(run, "page_faults_major");
        assert!(minor >= 1.0 && minor < 1_000_000.0, "minor {minor}");
        assert!(major >= 0.0 && major < 1_000_000.0, "major {major}");
        let rss = metric(run, "memory_peak_resident");
        assert!(rss >= 0.0 && rss < (8u64 << 30) as f64, "rss {rss}");
    }

    #[test]
    fn probe_gated_fields_absent_when_probe_refused() {
        let live = perf::probe_perf_event_open();
        assert!(!live.instructions, "instructions probe opened: {}", live.detail);
        assert!(!live.cpu_cycles, "cpu_cycles probe opened: {}", live.detail);
        assert!(
            live.detail.contains("13") && live.detail.contains("Permission denied"),
            "probe detail {}",
            live.detail
        );
        let mut injected = Collector::open_with("refused_probe", refused()).expect("injected collector");
        injected.set_operations(1);
        injected.set_exit_code(0);
        let injected_card = injected.finish().expect("injected receipt");
        assert_omitted(&injected_card);
        let mut live_collector = Collector::open("live_probe").expect("live collector");
        live_collector.set_operations(1);
        live_collector.set_exit_code(0);
        let live_card = live_collector.finish().expect("live receipt");
        assert_omitted(&live_card);
        let probe = live_card.get("metadata").unwrap().get("perf_event_open").unwrap();
        assert_eq!(probe.get("instructions").unwrap(), &Json::Bool(false));
        assert_eq!(probe.get("cpu_cycles").unwrap(), &Json::Bool(false));
        assert!(probe.get("detail").unwrap().text().unwrap().contains("13"));
    }

    fn assert_omitted(card: &Json) {
        assert_eq!(f64_of(card.get("schema_version").unwrap()), 2.0);
        let result = &card.get("results").unwrap().array().unwrap()[0];
        let run = &result.get("measurements").unwrap().array().unwrap()[0];
        assert!(run.get("instructions").is_err());
        assert!(run.get("cpu_cycles").is_err());
        assert!(run.get("time_wall_clock").is_ok());
        assert!(run.get("time_cpu").is_ok());
        assert!(run.get("memory_peak_resident").is_ok());
        assert!(run.get("page_faults_minor").is_ok());
        assert!(result.get("summary").unwrap().get("instructions").is_err());
        assert!(result.get("summary").unwrap().get("cpu_cycles").is_err());
        assert!(result.get("summary").unwrap().get("time_wall_clock").is_ok());
        assert!(metric(run, "time_wall_clock") >= 0.0);
        assert!(metric(run, "time_cpu") >= 0.0);
    }

    #[test]
    fn capture_path_invokes_receipt_collector() {
        let shape = "inspect_adb_client";
        let before = generation(shape);
        let value = crate::adb_client::call(shape, &crate::obj(vec![])).expect("inspect client");
        let after = generation(shape);
        assert_eq!(after, before.saturating_add(1), "production call did not publish one receipt");
        let card = latest(shape).expect("published receipt");
        assert_eq!(f64_of(card.get("schema_version").unwrap()), 2.0);
        let result = &card.get("results").unwrap().array().unwrap()[0];
        assert_eq!(result.get("name").unwrap().text().unwrap(), shape);
        let run = measurement(&card);
        assert!(metric(run, "time_wall_clock") >= 0.0);
        assert!(metric(run, "time_cpu") >= 0.0);
        assert!(metric(run, "memory_peak_resident") >= 0.0);
        let capabilities = value.get("capabilities").unwrap().array().unwrap().len() as f64;
        assert!(capabilities >= 1.0);
        assert_eq!(metric(run, "operations"), capabilities);
        assert_eq!(f64_of(run.get("exit_code").unwrap()), 0.0);
        assert!(run.get("frames").is_err());
        assert!(run.get("bytes").is_err());
    }
}
