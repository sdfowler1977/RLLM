//! Bounded read-only Windows process sampling and telemetry aggregation.
//!
//! Ports the observable contract of:
//! - `src/domain/native/windowsProcessSampling.ts`
//!
//! On Windows (`#[cfg(windows)]`), opens the explicitly selected PID read-only
//! via Win32 (`OpenProcess`, `QueryFullProcessImageNameW`, `GetProcessTimes`,
//! `K32GetProcessMemoryInfo`, `GetProcessHandleCount`, `GetGuiResources`, and
//! `CreateToolhelp32Snapshot` for threads/modules) and aggregates interval
//! samples into memory, CPU, handle/GDI/USER, thread-delta, and classified
//! module-delta summaries.
//!
//! On non-Windows hosts (such as Linux), live Win32 sampling is honestly
//! reported as host-capability-gated unless an offline `snapshot_path` JSON
//! fixture is supplied for deterministic cross-platform aggregation and replay.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use crate::Json;

use super::{flag, n_i64, n_u64, null, obj, opt_bool, opt_i64, opt_text, require_i64, s, strings};

const MAX_DURATION_MS: i64 = 180_000;
const MIN_INTERVAL_MS: i64 = 50;
const MAX_INTERVAL_MS: i64 = 60_000;
const MAX_SAMPLES: i64 = 1_000;
const MAX_THREADS: i64 = 4_096;
const MAX_MODULES: i64 = 4_096;

#[derive(Clone)]
struct SamplingInput {
    pid: u32,
    duration_ms: u64,
    interval_ms: u64,
    max_samples: usize,
    max_threads: usize,
    max_modules: usize,
    include_threads: bool,
    include_modules: bool,
}

#[derive(Clone)]
struct MemoryCounters {
    private_usage_bytes: u64,
    working_set_bytes: u64,
    peak_working_set_bytes: u64,
    pagefile_usage_bytes: u64,
    page_fault_count: u64,
}

#[derive(Clone)]
struct CpuTimes {
    kernel_time_ms: f64,
    user_time_ms: f64,
}

#[derive(Clone)]
struct ObservedThread {
    tid: u64,
    creation_time: Option<u64>,
    kernel_time_ms: Option<f64>,
    user_time_ms: Option<f64>,
    name: Option<String>,
}

#[derive(Clone)]
struct ObservedModule {
    path: Option<String>,
    base_address: String,
    size_bytes: Option<u64>,
}

#[derive(Clone)]
struct SampleObservation {
    pid: u32,
    executable: String,
    launch_time: f64,
    windows_directory: Option<String>,
    memory: Option<MemoryCounters>,
    cpu: Option<CpuTimes>,
    handle_count: Option<u64>,
    gdi_object_count: Option<u64>,
    user_object_count: Option<u64>,
    total_threads: Option<u64>,
    threads_truncated: bool,
    threads: Vec<ObservedThread>,
    modules_available: bool,
    total_modules: Option<u64>,
    modules_truncated: bool,
    modules: Vec<ObservedModule>,
    process_exited: bool,
    truncated: bool,
    gaps: Vec<String>,
}

#[derive(Clone)]
struct TimedObservation {
    elapsed_ms: f64,
    observation: SampleObservation,
}

pub fn run(args: &Json) -> super::Out {
    let pid_i64 = require_i64(args, "pid")?;
    if pid_i64 < 1 || pid_i64 > u32::MAX as i64 {
        return Err(format!("pid must be in 1..=4294967295, got {pid_i64}"));
    }
    let input = SamplingInput {
        pid: pid_i64 as u32,
        duration_ms: opt_i64(args, "duration_ms", 2_000, 0, MAX_DURATION_MS)? as u64,
        interval_ms: opt_i64(args, "interval_ms", 250, MIN_INTERVAL_MS, MAX_INTERVAL_MS)? as u64,
        max_samples: opt_i64(args, "max_samples", 100, 1, MAX_SAMPLES)? as usize,
        max_threads: opt_i64(args, "max_threads", 256, 1, MAX_THREADS)? as usize,
        max_modules: opt_i64(args, "max_modules", 512, 1, MAX_MODULES)? as usize,
        include_threads: opt_bool(args, "include_threads", true)?,
        include_modules: opt_bool(args, "include_modules", true)?,
    };

    if let Some(snapshot_path) = opt_text(args, "snapshot_path")? {
        let (target_sha256, timed) = load_snapshot_fixture(&snapshot_path, input.pid)?;
        return Ok(aggregate_observations(&target_sha256, &input, &timed));
    }

    sample_live_platform(&input)
}

#[cfg(not(windows))]
fn sample_live_platform(input: &SamplingInput) -> super::Out {
    Ok(obj(vec![
        ("platform", s(std::env::consts::OS)),
        ("supported_on_host", flag(false)),
        (
            "reason",
            s("Live Windows process sampling requires a Windows host with Win32 process/Toolhelp APIs; supply snapshot_path for offline fixture replay."),
        ),
        (
            "requested",
            obj(vec![
                ("pid", n_u64(input.pid as u64)),
                ("duration_ms", n_u64(input.duration_ms)),
                ("interval_ms", n_u64(input.interval_ms)),
                ("max_samples", n_u64(input.max_samples as u64)),
                ("max_threads", n_u64(input.max_threads as u64)),
                ("max_modules", n_u64(input.max_modules as u64)),
                ("include_threads", flag(input.include_threads)),
                ("include_modules", flag(input.include_modules)),
            ]),
        ),
        ("coverage", s("unavailable")),
        (
            "limitations",
            strings(&[
                "Host operating system is not Windows; Win32 OpenProcess, GetProcessMemoryInfo, GetProcessTimes, and CreateToolhelp32Snapshot are unavailable on this platform.".to_string(),
                "Pass snapshot_path pointing to a recorded Windows process snapshot JSON fixture to run full interval, thread, and module aggregation offline.".to_string(),
            ]),
        ),
    ]))
}

#[cfg(windows)]
fn sample_live_platform(input: &SamplingInput) -> super::Out {
    use std::time::{Duration, Instant};

    let start = Instant::now();
    let mut timed = Vec::new();
    let mut target_sha = String::new();
    let mut idx = 0usize;

    loop {
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let (obs, maybe_sha) = win32_probe::probe_once(input)?;
        if target_sha.is_empty() {
            target_sha = maybe_sha;
        }
        let exited = obs.process_exited;
        timed.push(TimedObservation {
            elapsed_ms,
            observation: obs,
        });
        idx += 1;
        if exited
            || input.duration_ms == 0
            || idx >= input.max_samples
            || elapsed_ms >= input.duration_ms as f64
        {
            break;
        }
        let remaining = (input.duration_ms as f64 - elapsed_ms).max(0.0);
        let sleep_ms = remaining.min(input.interval_ms as f64) as u64;
        if sleep_ms == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(sleep_ms));
    }

    Ok(aggregate_observations(&target_sha, input, &timed))
}

#[cfg(windows)]
mod win32_probe {
    use super::*;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};

    type Handle = *mut c_void;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_VM_READ: u32 = 0x0010;
    const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
    const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
    const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;
    const GR_GDIOBJECTS: u32 = 0;
    const GR_USEROBJECTS: u32 = 1;
    const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct ProcessMemoryCountersEx {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }

    #[repr(C)]
    struct ThreadEntry32 {
        dw_size: u32,
        cnt_usage: u32,
        th32_thread_id: u32,
        th32_owner_process_id: u32,
        tp_base_pri: i32,
        tp_delta_pri: i32,
        dw_flags: u32,
    }

    #[repr(C)]
    struct ModuleEntry32W {
        dw_size: u32,
        th32_module_id: u32,
        th32_process_id: u32,
        glbl_cnt_usage: u32,
        proc_cnt_usage: u32,
        mod_base_addr: *mut u8,
        mod_base_size: u32,
        h_module: Handle,
        sz_module: [u16; 256],
        sz_exe_path: [u16; 260],
    }

    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn OpenThread(access: u32, inherit: i32, tid: u32) -> Handle;
        fn CloseHandle(h: Handle) -> i32;
        fn QueryFullProcessImageNameW(h: Handle, flags: u32, buf: *mut u16, size: *mut u32) -> i32;
        fn GetProcessTimes(
            h: Handle,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn GetThreadTimes(
            h: Handle,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn K32GetProcessMemoryInfo(h: Handle, pps: *mut ProcessMemoryCountersEx, cb: u32) -> i32;
        fn GetProcessHandleCount(h: Handle, count: *mut u32) -> i32;
        fn GetGuiResources(h: Handle, flags: u32) -> u32;
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
        fn Thread32First(snap: Handle, entry: *mut ThreadEntry32) -> i32;
        fn Thread32Next(snap: Handle, entry: *mut ThreadEntry32) -> i32;
        fn Module32FirstW(snap: Handle, entry: *mut ModuleEntry32W) -> i32;
        fn Module32NextW(snap: Handle, entry: *mut ModuleEntry32W) -> i32;
    }

    fn ft_to_u64(ft: &FileTime) -> u64 {
        ((ft.high as u64) << 32) | (ft.low as u64)
    }

    fn ft_to_ms(ft: &FileTime) -> f64 {
        ft_to_u64(ft) as f64 / 10_000.0
    }

    fn utf16z(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    pub fn probe_once(input: &SamplingInput) -> Result<(SampleObservation, String), String> {
        let handle = unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, input.pid);
            if h.is_null() {
                OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, input.pid)
            } else {
                h
            }
        };
        if handle.is_null() {
            return Err(format!("OpenProcess failed for PID {}", input.pid));
        }

        let mut exe_buf = [0u16; 1024];
        let mut exe_len = exe_buf.len() as u32;
        let executable = if unsafe {
            QueryFullProcessImageNameW(handle, 0, exe_buf.as_mut_ptr(), &mut exe_len)
        } != 0
        {
            String::from_utf16_lossy(&exe_buf[..exe_len as usize])
        } else {
            String::new()
        };

        let target_sha = fs::read(&executable)
            .map(|b| crate::plist::sha256(&b))
            .unwrap_or_default();

        let mut creation: FileTime = unsafe { zeroed() };
        let mut exit_t: FileTime = unsafe { zeroed() };
        let mut kernel: FileTime = unsafe { zeroed() };
        let mut user: FileTime = unsafe { zeroed() };
        let (launch_time, cpu, exited) =
            if unsafe { GetProcessTimes(handle, &mut creation, &mut exit_t, &mut kernel, &mut user) }
                != 0
            {
                (
                    ft_to_ms(&creation),
                    Some(CpuTimes {
                        kernel_time_ms: ft_to_ms(&kernel),
                        user_time_ms: ft_to_ms(&user),
                    }),
                    ft_to_u64(&exit_t) != 0,
                )
            } else {
                (0.0, None, false)
            };

        let mut pmc: ProcessMemoryCountersEx = unsafe { zeroed() };
        pmc.cb = size_of::<ProcessMemoryCountersEx>() as u32;
        let memory = if unsafe { K32GetProcessMemoryInfo(handle, &mut pmc, pmc.cb) } != 0 {
            Some(MemoryCounters {
                private_usage_bytes: pmc.private_usage as u64,
                working_set_bytes: pmc.working_set_size as u64,
                peak_working_set_bytes: pmc.peak_working_set_size as u64,
                pagefile_usage_bytes: pmc.pagefile_usage as u64,
                page_fault_count: pmc.page_fault_count as u64,
            })
        } else {
            None
        };

        let mut handles = 0u32;
        let handle_count = if unsafe { GetProcessHandleCount(handle, &mut handles) } != 0 {
            Some(handles as u64)
        } else {
            None
        };
        let gdi_object_count = Some(unsafe { GetGuiResources(handle, GR_GDIOBJECTS) } as u64);
        let user_object_count = Some(unsafe { GetGuiResources(handle, GR_USEROBJECTS) } as u64);

        unsafe { CloseHandle(handle) };

        let mut threads = Vec::new();
        let mut total_threads = None;
        let mut threads_truncated = false;
        if input.include_threads {
            let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
            if !snap.is_null() && snap as isize != -1 {
                let mut te: ThreadEntry32 = unsafe { zeroed() };
                te.dw_size = size_of::<ThreadEntry32>() as u32;
                let mut count = 0u64;
                if unsafe { Thread32First(snap, &mut te) } != 0 {
                    loop {
                        if te.th32_owner_process_id == input.pid {
                            count += 1;
                            if threads.len() < input.max_threads {
                                let th = unsafe {
                                    OpenThread(
                                        THREAD_QUERY_LIMITED_INFORMATION,
                                        0,
                                        te.th32_thread_id,
                                    )
                                };
                                let (ct, kt, ut) = if !th.is_null() {
                                    let mut tc: FileTime = unsafe { zeroed() };
                                    let mut tx: FileTime = unsafe { zeroed() };
                                    let mut tk: FileTime = unsafe { zeroed() };
                                    let mut tu: FileTime = unsafe { zeroed() };
                                    let ok = unsafe {
                                        GetThreadTimes(th, &mut tc, &mut tx, &mut tk, &mut tu)
                                    } != 0;
                                    unsafe { CloseHandle(th) };
                                    if ok {
                                        (
                                            Some(ft_to_u64(&tc)),
                                            Some(ft_to_ms(&tk)),
                                            Some(ft_to_ms(&tu)),
                                        )
                                    } else {
                                        (None, None, None)
                                    }
                                } else {
                                    (None, None, None)
                                };
                                threads.push(ObservedThread {
                                    tid: te.th32_thread_id as u64,
                                    creation_time: ct,
                                    kernel_time_ms: kt,
                                    user_time_ms: ut,
                                    name: None,
                                });
                            } else {
                                threads_truncated = true;
                            }
                        }
                        if unsafe { Thread32Next(snap, &mut te) } == 0 {
                            break;
                        }
                    }
                }
                total_threads = Some(count);
                unsafe { CloseHandle(snap) };
            }
        }

        let mut modules = Vec::new();
        let mut modules_available = false;
        let mut total_modules = None;
        let mut modules_truncated = false;
        if input.include_modules {
            let snap = unsafe {
                CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, input.pid)
            };
            if !snap.is_null() && snap as isize != -1 {
                modules_available = true;
                let mut me: ModuleEntry32W = unsafe { zeroed() };
                me.dw_size = size_of::<ModuleEntry32W>() as u32;
                let mut count = 0u64;
                if unsafe { Module32FirstW(snap, &mut me) } != 0 {
                    loop {
                        count += 1;
                        if modules.len() < input.max_modules {
                            modules.push(ObservedModule {
                                path: Some(utf16z(&me.sz_exe_path)),
                                base_address: format!("0x{:x}", me.mod_base_addr as usize),
                                size_bytes: Some(me.mod_base_size as u64),
                            });
                        } else {
                            modules_truncated = true;
                        }
                        if unsafe { Module32NextW(snap, &mut me) } == 0 {
                            break;
                        }
                    }
                }
                total_modules = Some(count);
                unsafe { CloseHandle(snap) };
            }
        }

        let windows_directory = std::env::var("SystemRoot").ok();
        Ok((
            SampleObservation {
                pid: input.pid,
                executable,
                launch_time,
                windows_directory,
                memory,
                cpu,
                handle_count,
                gdi_object_count,
                user_object_count,
                total_threads,
                threads_truncated,
                threads,
                modules_available,
                total_modules,
                modules_truncated,
                modules,
                process_exited: exited,
                truncated: threads_truncated || modules_truncated,
                gaps: Vec::new(),
            },
            target_sha,
        ))
    }
}

// ---------------------------------------------------------------------------
// Offline fixture loader for cross-platform aggregation
// ---------------------------------------------------------------------------

fn json_u64(v: &Json, key: &str) -> Option<u64> {
    match v.get(key) {
        Ok(Json::Num(raw)) => raw.parse::<u64>().ok(),
        _ => None,
    }
}

fn json_f64(v: &Json, key: &str) -> Option<f64> {
    match v.get(key) {
        Ok(Json::Num(raw)) => raw.parse::<f64>().ok(),
        _ => None,
    }
}

fn json_str(v: &Json, key: &str) -> Option<String> {
    v.get(key).ok().and_then(|x| x.text().ok()).map(|s| s.to_string())
}

fn json_bool(v: &Json, key: &str) -> bool {
    matches!(v.get(key), Ok(Json::Bool(true)))
}

fn load_snapshot_fixture(
    path: &str,
    expected_pid: u32,
) -> Result<(String, Vec<TimedObservation>), String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let doc = crate::parse(&raw).map_err(|e| format!("invalid snapshot JSON in {path}: {e}"))?;
    let target_sha256 = json_str(&doc, "target_sha256")
        .unwrap_or_else(|| crate::plist::sha256(raw.as_bytes()));
    let arr = doc
        .get("observations")
        .and_then(Json::array)
        .map_err(|_| "snapshot fixture must contain an observations array".to_string())?;
    if arr.is_empty() {
        return Err("snapshot fixture observations array must be non-empty".to_string());
    }

    let mut timed = Vec::with_capacity(arr.len());
    for entry in arr {
        let elapsed_ms = json_f64(entry, "elapsed_ms").unwrap_or(0.0);
        let pid = json_u64(entry, "pid").unwrap_or(expected_pid as u64) as u32;
        if pid != expected_pid {
            return Err(format!(
                "snapshot observation pid {pid} does not match requested pid {expected_pid}"
            ));
        }
        let executable = json_str(entry, "executable").unwrap_or_default();
        let launch_time = json_f64(entry, "launch_time").unwrap_or(0.0);
        let windows_directory = json_str(entry, "windows_directory");

        let memory = entry.get("memory").ok().and_then(|m| {
            if matches!(m, Json::Null) {
                return None;
            }
            Some(MemoryCounters {
                private_usage_bytes: json_u64(m, "private_usage_bytes").unwrap_or(0),
                working_set_bytes: json_u64(m, "working_set_bytes").unwrap_or(0),
                peak_working_set_bytes: json_u64(m, "peak_working_set_bytes").unwrap_or(0),
                pagefile_usage_bytes: json_u64(m, "pagefile_usage_bytes").unwrap_or(0),
                page_fault_count: json_u64(m, "page_fault_count").unwrap_or(0),
            })
        });
        let cpu = entry.get("cpu").ok().and_then(|c| {
            if matches!(c, Json::Null) {
                return None;
            }
            Some(CpuTimes {
                kernel_time_ms: json_f64(c, "kernel_time_ms").unwrap_or(0.0),
                user_time_ms: json_f64(c, "user_time_ms").unwrap_or(0.0),
            })
        });

        let threads = entry
            .get("threads")
            .and_then(Json::array)
            .map(|list| {
                list.iter()
                    .map(|t| ObservedThread {
                        tid: json_u64(t, "tid").unwrap_or(0),
                        creation_time: json_u64(t, "creation_time"),
                        kernel_time_ms: json_f64(t, "kernel_time_ms"),
                        user_time_ms: json_f64(t, "user_time_ms"),
                        name: json_str(t, "name"),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let modules = entry
            .get("modules")
            .and_then(Json::array)
            .map(|list| {
                list.iter()
                    .map(|m| ObservedModule {
                        path: json_str(m, "path"),
                        base_address: json_str(m, "base_address")
                            .unwrap_or_else(|| "0x0".to_string()),
                        size_bytes: json_u64(m, "size_bytes"),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let gaps = entry
            .get("gaps")
            .and_then(Json::array)
            .map(|list| {
                list.iter()
                    .filter_map(|x| x.text().ok().map(|v| v.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        timed.push(TimedObservation {
            elapsed_ms,
            observation: SampleObservation {
                pid,
                executable,
                launch_time,
                windows_directory,
                memory,
                cpu,
                handle_count: json_u64(entry, "handle_count"),
                gdi_object_count: json_u64(entry, "gdi_object_count"),
                user_object_count: json_u64(entry, "user_object_count"),
                total_threads: json_u64(entry, "total_threads"),
                threads_truncated: json_bool(entry, "threads_truncated"),
                threads,
                modules_available: entry
                    .get("modules_available")
                    .ok()
                    .map(|v| matches!(v, Json::Bool(true)))
                    .unwrap_or(true),
                total_modules: json_u64(entry, "total_modules"),
                modules_truncated: json_bool(entry, "modules_truncated"),
                modules,
                process_exited: json_bool(entry, "process_exited"),
                truncated: json_bool(entry, "truncated"),
                gaps,
            },
        });
    }

    Ok((target_sha256, timed))
}

// ---------------------------------------------------------------------------
// Pure-Rust interval, thread, and module aggregator (matches upstream contract)
// ---------------------------------------------------------------------------

fn n_f64(value: f64) -> Json {
    let rounded = (value * 1000.0).round() / 1000.0;
    Json::Num(format!("{rounded}"))
}

fn opt_u64_json(v: Option<u64>) -> Json {
    v.map(n_u64).unwrap_or_else(null)
}
fn opt_i64_json(v: Option<i64>) -> Json {
    v.map(n_i64).unwrap_or_else(null)
}
fn opt_f64_json(v: Option<f64>) -> Json {
    v.map(n_f64).unwrap_or_else(null)
}

struct SeriesStats {
    initial: Option<u64>,
    peak: Option<u64>,
    final_val: Option<u64>,
    delta: Option<i64>,
    receded_from_peak: Option<u64>,
}

fn compute_series(values: &[Option<u64>]) -> SeriesStats {
    let mut initial = None;
    let mut peak: Option<u64> = None;
    let mut last = None;
    for &opt in values {
        if let Some(v) = opt {
            if initial.is_none() {
                initial = Some(v);
            }
            peak = Some(peak.map_or(v, |p| p.max(v)));
            last = Some(v);
        }
    }
    let delta = match (initial, last) {
        (Some(a), Some(b)) => Some(b as i64 - a as i64),
        _ => None,
    };
    let receded = match (peak, last) {
        (Some(p), Some(l)) => Some(p.saturating_sub(l)),
        _ => None,
    };
    SeriesStats {
        initial,
        peak,
        final_val: last,
        delta,
        receded_from_peak: receded,
    }
}

fn normalize_windows_path(raw: &str) -> String {
    let mut normalized = raw.trim().replace('/', "\\");
    if let Some(rest) = normalized.strip_prefix("\\\\?\\UNC\\") {
        normalized = format!("\\\\{rest}");
    } else if let Some(rest) = normalized.strip_prefix("\\\\?\\") {
        normalized = rest.to_string();
    }
    normalized.to_ascii_lowercase()
}

fn directory_prefix(raw: &str) -> Option<String> {
    let norm = normalize_windows_path(raw);
    let idx = norm.rfind('\\')?;
    Some(norm[..=idx].to_string())
}

fn classify_module(
    path: Option<&str>,
    win_dir_prefix: Option<&str>,
    target_dir_prefix: Option<&str>,
) -> &'static str {
    let Some(raw) = path else {
        return "unknown";
    };
    if raw.trim().is_empty() {
        return "unknown";
    }
    let norm = normalize_windows_path(raw);
    if let Some(wd) = win_dir_prefix {
        if norm.starts_with(wd) {
            return "system";
        }
    }
    if let Some(td) = target_dir_prefix {
        if norm.starts_with(td) {
            return "target-directory";
        }
    }
    "third-party"
}

fn classified_module_json(
    m: &ObservedModule,
    win_prefix: Option<&str>,
    target_prefix: Option<&str>,
) -> (Json, &'static str) {
    let class = classify_module(m.path.as_deref(), win_prefix, target_prefix);
    let j = obj(vec![
        ("path", m.path.as_deref().map(s).unwrap_or_else(null)),
        ("base_address", s(&m.base_address.to_ascii_lowercase())),
        ("size_bytes", opt_u64_json(m.size_bytes)),
        ("classification", s(class)),
    ]);
    (j, class)
}

fn aggregate_observations(
    target_sha256: &str,
    input: &SamplingInput,
    raw_timed: &[TimedObservation],
) -> Json {
    let retained_count = raw_timed.len().min(input.max_samples);
    let timed = &raw_timed[..retained_count];
    let first = &timed[0];
    let last = &timed[timed.len() - 1];
    let elapsed_ms = (last.elapsed_ms - first.elapsed_ms).max(0.0);
    let observed_exit = timed.iter().any(|t| t.observation.process_exited);

    let priv_vals: Vec<Option<u64>> = timed
        .iter()
        .map(|t| t.observation.memory.as_ref().map(|m| m.private_usage_bytes))
        .collect();
    let ws_vals: Vec<Option<u64>> = timed
        .iter()
        .map(|t| t.observation.memory.as_ref().map(|m| m.working_set_bytes))
        .collect();
    let peak_reported_ws = timed
        .iter()
        .filter_map(|t| {
            t.observation
                .memory
                .as_ref()
                .map(|m| m.peak_working_set_bytes)
        })
        .max();

    let priv_stats = compute_series(&priv_vals);
    let ws_stats = compute_series(&ws_vals);

    let first_cpu = timed.iter().find_map(|t| t.observation.cpu.as_ref());
    let last_cpu = timed.iter().rev().find_map(|t| t.observation.cpu.as_ref());
    let (kernel_delta, user_delta, total_cpu_delta, avg_cpu_pct) = match (first_cpu, last_cpu) {
        (Some(a), Some(b)) => {
            let kd = (b.kernel_time_ms - a.kernel_time_ms).max(0.0);
            let ud = (b.user_time_ms - a.user_time_ms).max(0.0);
            let tot = kd + ud;
            let pct = if elapsed_ms > 0.0 {
                Some((tot / elapsed_ms) * 100.0)
            } else {
                None
            };
            (Some(kd), Some(ud), Some(tot), pct)
        }
        _ => (None, None, None, None),
    };

    let handle_stats = compute_series(
        &timed
            .iter()
            .map(|t| t.observation.handle_count)
            .collect::<Vec<_>>(),
    );
    let gdi_stats = compute_series(
        &timed
            .iter()
            .map(|t| t.observation.gdi_object_count)
            .collect::<Vec<_>>(),
    );
    let user_stats = compute_series(
        &timed
            .iter()
            .map(|t| t.observation.user_object_count)
            .collect::<Vec<_>>(),
    );
    let thread_stats = compute_series(
        &timed
            .iter()
            .map(|t| t.observation.total_threads)
            .collect::<Vec<_>>(),
    );

    // Per-thread delta aggregation
    struct ThreadTrack {
        tid: u64,
        name: Option<String>,
        first_seen_ms: f64,
        last_seen_ms: f64,
        first_kernel: Option<f64>,
        first_user: Option<f64>,
        last_kernel: Option<f64>,
        last_user: Option<f64>,
        last_sample_idx: usize,
    }
    let mut thread_map: BTreeMap<(u64, Option<u64>), ThreadTrack> = BTreeMap::new();
    let mut threads_truncated = false;
    if input.include_threads {
        for (sidx, entry) in timed.iter().enumerate() {
            if entry.observation.threads_truncated {
                threads_truncated = true;
            }
            for th in &entry.observation.threads {
                let key = (th.tid, th.creation_time);
                let rec = thread_map.entry(key).or_insert_with(|| ThreadTrack {
                    tid: th.tid,
                    name: th.name.clone(),
                    first_seen_ms: entry.elapsed_ms,
                    last_seen_ms: entry.elapsed_ms,
                    first_kernel: th.kernel_time_ms,
                    first_user: th.user_time_ms,
                    last_kernel: th.kernel_time_ms,
                    last_user: th.user_time_ms,
                    last_sample_idx: sidx,
                });
                rec.last_seen_ms = entry.elapsed_ms;
                rec.last_sample_idx = sidx;
                if rec.name.is_none() && th.name.is_some() {
                    rec.name = th.name.clone();
                }
                if th.kernel_time_ms.is_some() {
                    rec.last_kernel = th.kernel_time_ms;
                }
                if th.user_time_ms.is_some() {
                    rec.last_user = th.user_time_ms;
                }
            }
        }
    }
    let observed_thread_keys = thread_map.len() as u64;
    if thread_map.len() > input.max_threads {
        threads_truncated = true;
    }
    let last_idx = timed.len() - 1;
    let thread_items: Vec<Json> = thread_map
        .into_values()
        .take(input.max_threads)
        .map(|tr| {
            let kd = match (tr.first_kernel, tr.last_kernel) {
                (Some(a), Some(b)) => Some((b - a).max(0.0)),
                _ => None,
            };
            let ud = match (tr.first_user, tr.last_user) {
                (Some(a), Some(b)) => Some((b - a).max(0.0)),
                _ => None,
            };
            let tot_delta = match (kd, ud) {
                (Some(k), Some(u)) => Some(k + u),
                _ => None,
            };
            let tot_end = match (tr.last_kernel, tr.last_user) {
                (Some(k), Some(u)) => Some(k + u),
                _ => None,
            };
            let span = (tr.last_seen_ms - tr.first_seen_ms).max(0.0);
            let cpu_pct = match tot_delta {
                Some(d) if span > 0.0 => Some((d / span) * 100.0),
                _ => None,
            };
            obj(vec![
                ("tid", n_u64(tr.tid)),
                ("name", tr.name.as_deref().map(s).unwrap_or_else(null)),
                ("first_seen_ms", n_f64(tr.first_seen_ms)),
                ("last_seen_ms", n_f64(tr.last_seen_ms)),
                ("alive_at_end", flag(tr.last_sample_idx == last_idx && !observed_exit)),
                ("kernel_delta_ms", opt_f64_json(kd)),
                ("user_delta_ms", opt_f64_json(ud)),
                ("total_cpu_delta_ms", opt_f64_json(tot_delta)),
                ("total_cpu_end_ms", opt_f64_json(tot_end)),
                ("cpu_percent", opt_f64_json(cpu_pct)),
            ])
        })
        .collect();

    // Module classification & start/end deltas
    let win_prefix = first
        .observation
        .windows_directory
        .as_deref()
        .map(|w| {
            let mut n = normalize_windows_path(w);
            if !n.ends_with('\\') {
                n.push('\\');
            }
            n
        });
    let target_prefix = directory_prefix(&first.observation.executable);

    let modules_available =
        input.include_modules && (first.observation.modules_available || last.observation.modules_available);
    let mut end_modules = Vec::new();
    let mut third_party_count = 0u64;
    let mut loaded_during = Vec::new();
    let mut unloaded_during = Vec::new();
    let mut modules_truncated = first.observation.modules_truncated || last.observation.modules_truncated;

    if input.include_modules {
        if last.observation.modules.len() > input.max_modules {
            modules_truncated = true;
        }
        let start_keys: BTreeSet<(String, String)> = first
            .observation
            .modules
            .iter()
            .map(|m| {
                (
                    m.base_address.to_ascii_lowercase(),
                    m.path.as_deref().map(normalize_windows_path).unwrap_or_default(),
                )
            })
            .collect();
        let end_keys: BTreeSet<(String, String)> = last
            .observation
            .modules
            .iter()
            .map(|m| {
                (
                    m.base_address.to_ascii_lowercase(),
                    m.path.as_deref().map(normalize_windows_path).unwrap_or_default(),
                )
            })
            .collect();

        for m in last.observation.modules.iter().take(input.max_modules) {
            let (j, class) = classified_module_json(m, win_prefix.as_deref(), target_prefix.as_deref());
            if class == "third-party" {
                third_party_count += 1;
            }
            let key = (
                m.base_address.to_ascii_lowercase(),
                m.path.as_deref().map(normalize_windows_path).unwrap_or_default(),
            );
            if !start_keys.contains(&key) {
                loaded_during.push(j.clone());
            }
            end_modules.push(j);
        }
        for m in &first.observation.modules {
            let key = (
                m.base_address.to_ascii_lowercase(),
                m.path.as_deref().map(normalize_windows_path).unwrap_or_default(),
            );
            if !end_keys.contains(&key) {
                let (j, _) = classified_module_json(m, win_prefix.as_deref(), target_prefix.as_deref());
                unloaded_during.push(j);
            }
        }
    }

    let samples: Vec<Json> = timed
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let mem_json = entry
                .observation
                .memory
                .as_ref()
                .map(|m| {
                    obj(vec![
                        ("private_usage_bytes", n_u64(m.private_usage_bytes)),
                        ("working_set_bytes", n_u64(m.working_set_bytes)),
                        ("peak_working_set_bytes", n_u64(m.peak_working_set_bytes)),
                        ("pagefile_usage_bytes", n_u64(m.pagefile_usage_bytes)),
                        ("page_fault_count", n_u64(m.page_fault_count)),
                    ])
                })
                .unwrap_or_else(null);
            let cpu_json = entry
                .observation
                .cpu
                .as_ref()
                .map(|c| {
                    obj(vec![
                        ("kernel_time_ms", n_f64(c.kernel_time_ms)),
                        ("user_time_ms", n_f64(c.user_time_ms)),
                    ])
                })
                .unwrap_or_else(null);
            obj(vec![
                ("index", n_u64(index as u64)),
                ("elapsed_ms", n_f64(entry.elapsed_ms)),
                ("memory", mem_json),
                ("cpu", cpu_json),
                ("handle_count", opt_u64_json(entry.observation.handle_count)),
                (
                    "gdi_object_count",
                    opt_u64_json(entry.observation.gdi_object_count),
                ),
                (
                    "user_object_count",
                    opt_u64_json(entry.observation.user_object_count),
                ),
                ("thread_count", opt_u64_json(entry.observation.total_threads)),
            ])
        })
        .collect();

    let mut gaps = Vec::new();
    for entry in timed {
        for g in &entry.observation.gaps {
            if !gaps.contains(g) {
                gaps.push(g.clone());
            }
        }
    }
    let truncated = raw_timed.len() > input.max_samples
        || threads_truncated
        || modules_truncated
        || timed.iter().any(|t| t.observation.truncated);
    let coverage = if truncated || !gaps.is_empty() {
        "partial"
    } else {
        "complete"
    };

    let limitations = vec![
        "Read-only observation of one explicitly selected already-running Windows process; REA starts no target process, injects no DLL or code, and requests no elevation.".to_string(),
        "Per-thread CPU deltas attribute time only across intervals where a thread was observed in both snapshots (keyed by TID and creation time).".to_string(),
        "Module classification marks paths under Windows (%SystemRoot%) as system, paths under the target executable directory as target-directory, and other loaded modules as third-party; module deltas compare the first and last snapshots.".to_string(),
        format!(
            "Sampling is bounded by duration_ms ({} ms), interval_ms ({} ms), max_samples ({}), max_threads ({}), and max_modules ({}).",
            input.duration_ms, input.interval_ms, input.max_samples, input.max_threads, input.max_modules
        ),
    ];

    obj(vec![
        ("target_sha256", s(target_sha256)),
        (
            "process",
            obj(vec![
                ("pid", n_u64(first.observation.pid as u64)),
                ("executable", s(&first.observation.executable)),
                ("launch_time", n_f64(first.observation.launch_time)),
                ("exited_during_sampling", flag(observed_exit)),
            ]),
        ),
        (
            "sampling",
            obj(vec![
                ("requested_duration_ms", n_u64(input.duration_ms)),
                ("interval_ms", n_u64(input.interval_ms)),
                ("elapsed_ms", n_f64(elapsed_ms)),
                ("sample_count", n_u64(timed.len() as u64)),
                ("max_samples", n_u64(input.max_samples as u64)),
                ("max_threads", n_u64(input.max_threads as u64)),
                ("max_modules", n_u64(input.max_modules as u64)),
            ]),
        ),
        (
            "memory_summary",
            obj(vec![
                ("initial_private_bytes", opt_u64_json(priv_stats.initial)),
                ("peak_private_bytes", opt_u64_json(priv_stats.peak)),
                ("final_private_bytes", opt_u64_json(priv_stats.final_val)),
                ("private_delta_bytes", opt_i64_json(priv_stats.delta)),
                (
                    "private_receded_from_peak_bytes",
                    opt_u64_json(priv_stats.receded_from_peak),
                ),
                ("initial_working_set_bytes", opt_u64_json(ws_stats.initial)),
                ("peak_working_set_bytes", opt_u64_json(ws_stats.peak)),
                ("final_working_set_bytes", opt_u64_json(ws_stats.final_val)),
                ("working_set_delta_bytes", opt_i64_json(ws_stats.delta)),
                (
                    "working_set_receded_from_peak_bytes",
                    opt_u64_json(ws_stats.receded_from_peak),
                ),
                (
                    "peak_reported_working_set_bytes",
                    opt_u64_json(peak_reported_ws),
                ),
            ]),
        ),
        (
            "cpu_summary",
            obj(vec![
                ("kernel_delta_ms", opt_f64_json(kernel_delta)),
                ("user_delta_ms", opt_f64_json(user_delta)),
                ("total_cpu_delta_ms", opt_f64_json(total_cpu_delta)),
                ("average_cpu_percent", opt_f64_json(avg_cpu_pct)),
            ]),
        ),
        (
            "resource_summary",
            obj(vec![
                ("initial_handles", opt_u64_json(handle_stats.initial)),
                ("peak_handles", opt_u64_json(handle_stats.peak)),
                ("final_handles", opt_u64_json(handle_stats.final_val)),
                ("handles_delta", opt_i64_json(handle_stats.delta)),
                ("initial_gdi_objects", opt_u64_json(gdi_stats.initial)),
                ("peak_gdi_objects", opt_u64_json(gdi_stats.peak)),
                ("final_gdi_objects", opt_u64_json(gdi_stats.final_val)),
                ("gdi_objects_delta", opt_i64_json(gdi_stats.delta)),
                ("initial_user_objects", opt_u64_json(user_stats.initial)),
                ("peak_user_objects", opt_u64_json(user_stats.peak)),
                ("final_user_objects", opt_u64_json(user_stats.final_val)),
                ("user_objects_delta", opt_i64_json(user_stats.delta)),
                ("initial_threads", opt_u64_json(thread_stats.initial)),
                ("peak_threads", opt_u64_json(thread_stats.peak)),
                ("final_threads", opt_u64_json(thread_stats.final_val)),
                ("threads_delta", opt_i64_json(thread_stats.delta)),
                (
                    "threads_receded_from_peak",
                    opt_u64_json(thread_stats.receded_from_peak),
                ),
            ]),
        ),
        (
            "threads",
            obj(vec![
                ("enabled", flag(input.include_threads)),
                (
                    "total_observed",
                    if input.include_threads {
                        n_u64(observed_thread_keys.max(thread_stats.peak.unwrap_or(0)))
                    } else {
                        null()
                    },
                ),
                ("retained", n_u64(thread_items.len() as u64)),
                ("truncated", flag(threads_truncated)),
                ("items", Json::Arr(thread_items)),
            ]),
        ),
        (
            "modules",
            obj(vec![
                ("enabled", flag(input.include_modules)),
                ("available", flag(modules_available)),
                ("initial_total", opt_u64_json(first.observation.total_modules)),
                ("final_total", opt_u64_json(last.observation.total_modules)),
                ("retained", n_u64(end_modules.len() as u64)),
                ("truncated", flag(modules_truncated)),
                ("third_party_count", n_u64(third_party_count)),
                ("items", Json::Arr(end_modules)),
                ("loaded_during_sampling", Json::Arr(loaded_during)),
                ("unloaded_during_sampling", Json::Arr(unloaded_during)),
            ]),
        ),
        ("samples", Json::Arr(samples)),
        ("coverage", s(coverage)),
        ("truncated", flag(truncated)),
        ("gaps", strings(&gaps)),
        ("limitations", strings(&limitations)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_process_aggregates_snapshot_fixture_and_reports_linux_capability_honestly() {
        let dir = crate::root_hygiene::test_fixture_root("c81-win-process");
        let snap_path = dir.join("win_proc_snapshot.json");
        let fixture = r#"{
  "target_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "observations": [
    {
      "elapsed_ms": 0,
      "pid": 4242,
      "executable": "C:\\Program Files\\VendorApp\\app.exe",
      "launch_time": 1735000000000,
      "windows_directory": "C:\\Windows",
      "memory": {
        "private_usage_bytes": 10485760,
        "working_set_bytes": 16777216,
        "peak_working_set_bytes": 16777216,
        "pagefile_usage_bytes": 10485760,
        "page_fault_count": 1200
      },
      "cpu": { "kernel_time_ms": 10.0, "user_time_ms": 40.0 },
      "handle_count": 120,
      "gdi_object_count": 18,
      "user_object_count": 12,
      "total_threads": 2,
      "threads": [
        { "tid": 100, "creation_time": 1, "kernel_time_ms": 5.0, "user_time_ms": 20.0, "name": "main" },
        { "tid": 101, "creation_time": 2, "kernel_time_ms": 5.0, "user_time_ms": 20.0, "name": "worker" }
      ],
      "modules_available": true,
      "total_modules": 2,
      "modules": [
        { "path": "C:\\Windows\\System32\\ntdll.dll", "base_address": "0x7ff800000000", "size_bytes": 2097152 },
        { "path": "C:\\Program Files\\VendorApp\\core.dll", "base_address": "0x7ff700100000", "size_bytes": 524288 }
      ]
    },
    {
      "elapsed_ms": 500,
      "pid": 4242,
      "executable": "C:\\Program Files\\VendorApp\\app.exe",
      "launch_time": 1735000000000,
      "windows_directory": "C:\\Windows",
      "memory": {
        "private_usage_bytes": 12582912,
        "working_set_bytes": 18874368,
        "peak_working_set_bytes": 20971520,
        "pagefile_usage_bytes": 12582912,
        "page_fault_count": 1450
      },
      "cpu": { "kernel_time_ms": 25.0, "user_time_ms": 95.0 },
      "handle_count": 135,
      "gdi_object_count": 20,
      "user_object_count": 14,
      "total_threads": 2,
      "threads": [
        { "tid": 100, "creation_time": 1, "kernel_time_ms": 15.0, "user_time_ms": 60.0, "name": "main" },
        { "tid": 101, "creation_time": 2, "kernel_time_ms": 10.0, "user_time_ms": 35.0, "name": "worker" }
      ],
      "modules_available": true,
      "total_modules": 3,
      "modules": [
        { "path": "C:\\Windows\\System32\\ntdll.dll", "base_address": "0x7ff800000000", "size_bytes": 2097152 },
        { "path": "C:\\Program Files\\VendorApp\\core.dll", "base_address": "0x7ff700100000", "size_bytes": 524288 },
        { "path": "C:\\ThirdParty\\plugin.dll", "base_address": "0x7ff600200000", "size_bytes": 131072 }
      ]
    }
  ]
}"#;
        fs::write(&snap_path, fixture).expect("write snapshot fixture");

        let out = super::super::call(
            "sample_windows_process",
            &obj(vec![
                ("pid", n_u64(4242)),
                ("duration_ms", n_u64(500)),
                ("interval_ms", n_u64(250)),
                ("snapshot_path", s(snap_path.to_str().unwrap())),
            ]),
        )
        .expect("sample_windows_process snapshot replay");

        assert_eq!(out.get("coverage").unwrap().text().unwrap(), "complete");
        assert_eq!(
            out.get("memory_summary")
                .unwrap()
                .get("private_delta_bytes")
                .unwrap(),
            &n_i64(2_097_152)
        );
        assert_eq!(
            out.get("modules")
                .unwrap()
                .get("third_party_count")
                .unwrap(),
            &n_u64(1)
        );
        let loaded = out
            .get("modules")
            .unwrap()
            .get("loaded_during_sampling")
            .unwrap()
            .array()
            .unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(
            loaded[0].get("classification").unwrap().text().unwrap(),
            "third-party"
        );
        let threads = out
            .get("threads")
            .unwrap()
            .get("items")
            .unwrap()
            .array()
            .unwrap();
        assert_eq!(threads.len(), 2);

        // Live call on Linux without snapshot_path returns honest capability report
        #[cfg(not(windows))]
        {
            let cap = super::super::call(
                "sample_windows_process",
                &obj(vec![("pid", n_u64(4242))]),
            )
            .expect("capability report");
            assert_eq!(cap.get("supported_on_host").unwrap(), &flag(false));
            assert_eq!(cap.get("coverage").unwrap().text().unwrap(), "unavailable");
        }
    }
}
