use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

/// The memory budget every product admission check reads (R16). `policy()`
/// publishes it from the measured host and the configured mode and percentage,
/// and the archive, project store, workspace, compression and host readers take
/// this number instead of measuring memory a second time.
static PUBLISHED_BUDGET: AtomicU64 = AtomicU64::new(0);

const STANDARD_PERCENT: u64 = 50;

fn query_measured_memory() -> u64 {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct Memory { length: u32, load: u32, total: u64, avail: u64, page: u64, page_avail: u64, virt: u64, virt_avail: u64, ext: u64 }
        #[link(name = "kernel32")]
        unsafe extern "system" { fn GlobalMemoryStatusEx(memory: *mut Memory) -> i32; }
        let mut memory = Memory { length: std::mem::size_of::<Memory>() as u32, load: 0, total: 0, avail: 0, page: 0, page_avail: 0, virt: 0, virt_avail: 0, ext: 0 };
        if unsafe { GlobalMemoryStatusEx(&mut memory) } != 0 && memory.total > 0 { return memory.total; }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    if let Ok(kb) = rest.split_whitespace().next().unwrap_or("0").parse::<u64>() {
                        if kb > 0 { return kb.saturating_mul(1024); }
                    }
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" { fn sysconf(name: i32) -> i64; }
        let page = unsafe { sysconf(29) };
        let pages = unsafe { sysconf(200) };
        if page > 0 && pages > 0 { return (page as u64).saturating_mul(pages as u64); }
    }
    32 << 30
}
/// Installed memory, measured once for the process.
pub(crate) fn measured_memory() -> u64 {
    static CACHED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *CACHED.get_or_init(query_measured_memory)
}
/// A percentage of measured memory.
fn budget_of(percent: u64, measured: u64) -> u64 { measured.saturating_mul(percent) / 100 }
/// The product's one memory budget. Until a policy is published the measured
/// Standard-mode budget answers, so a reader never meets an absent budget and
/// never measures memory again.
pub(crate) fn published_budget() -> u64 {
    let published = PUBLISHED_BUDGET.load(Ordering::Relaxed);
    if published > 0 { return published; }
    budget_of(STANDARD_PERCENT, measured_memory())
}
fn integer(j: &Json, k: &str) -> u64 {
    match j.get(k) {
        Ok(Num(n)) | Ok(Str(n)) => n.parse().unwrap_or(0),
        _ => 0,
    }
}
/// Current platform measurement takes precedence; absent metadata discovers the
/// usable host topology rather than silently selecting a single CPU.
pub(crate) fn workers(device:&Json)->usize{
    let measured=integer(device,"cores");
    let cores=if measured>0{measured}else{std::thread::available_parallelism().map(|n|n.get()as u64).unwrap_or(1)};
    cores.clamp(1,4)as usize
}
pub fn policy(device: &Json, config: &Json, state_bytes: usize) -> Json {
    let measured_heap = integer(device, "heap_bytes");
    let measured_system = integer(device, "memory_bytes");
    let cores = integer(device, "cores");
    let performance = config.get("performance") == Ok(&Bool(true));
    let percent = if performance {
        integer(config, "percent").clamp(50, 95)
    } else {
        STANDARD_PERCENT
    };
    // An absent measurement chooses a bounded conservative policy, never an offline state.
    let heap = if measured_heap > 0 {
        measured_heap
    } else {
        128 * 1024 * 1024
    };
    let system = if measured_system > 0 {
        measured_system
    } else {
        heap
    };
    let budget = budget_of(percent, heap);
    let budget = budget.min(budget_of(percent, system));
    // Every admission check in the product reads the published budget, so the
    // control the user configures reaches the limits and not only the panel.
    PUBLISHED_BUDGET.store(budget, Ordering::Relaxed);
    // Reserve space for JSON/base64 copies, persisted state, controls and platform allocations.
    let native_room = (8 * 1024 * 1024usize)
        .saturating_sub(state_bytes + 262144)
        .saturating_mul(3)
        / 4;
    let response = (budget / 32).min(4 * 1024 * 1024).min(native_room as u64);
    obj(vec![
        (
            "mode",
            s(if performance {
                "Performance"
            } else {
                "Standard"
            }),
        ),
        ("percent", Num(percent.to_string())),
        ("budget_bytes", Num(budget.to_string())),
        ("response_bytes", Num(response.to_string())),
        ("workers", Num(workers(device).to_string())),
        (
            "measured",
            Bool(measured_heap > 0 && measured_system > 0 && cores > 0),
        ),
    ])
}
