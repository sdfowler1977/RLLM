//! Native local-page inspection and user-directed Electron scenario capture.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{Ipv4Addr, TcpListener};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_TIMEOUT_MS: u64 = 10_000;

#[path = "scenario.rs"]
mod scenario;
pub use scenario::capture_electron_scenario;

struct OwnedScenarioChild {
    child: Child,
    run_token: String,
    baseline: BTreeMap<u32, Option<String>>,
    tracked: BTreeMap<u32, (u32, String, Option<String>)>,
    cleaned: bool,
}

struct ProcessCleanupEvidence {
    root_exit_status: Option<String>,
    ended_at: String,
}

impl OwnedScenarioChild {
    fn new(child: Child, run_token: String, baseline: BTreeMap<u32, Option<String>>) -> Self {
        Self { child, run_token, baseline, tracked: BTreeMap::new(), cleaned: false }
    }

    fn id(&self) -> u32 { self.child.id() }

    fn track_rows(&mut self, rows: &BTreeMap<u32, ProcessObservation>) {
        for row in rows.values() {
            self.tracked.insert(row.process_id, (row.parent_process_id, row.image_name.clone(), row.identity.clone()));
        }
    }

    fn cleanup_tree(&mut self) -> std::result::Result<ProcessCleanupEvidence, String> {
        if self.cleaned {
            return Ok(ProcessCleanupEvidence { root_exit_status: None, ended_at: now_iso() });
        }
        let root_pid = self.child.id();
        let before_termination = match system_process_snapshot() {
            Ok(processes) => processes,
            Err(error) => {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return Err(format!("cannot take the final pre-cleanup process snapshot: {error}"));
            }
        };
        let initially_owned = match self.find_owned_processes(&before_termination) {
            Ok(processes) => processes,
            Err(error) => {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return Err(error);
            }
        };
        let mut cleanup_diagnostics = Vec::new();
        for (process_id, identity) in initially_owned.iter().rev() {
            if *process_id != root_pid {
                if let Err(error) = terminate_process_if_identity(*process_id, identity) {
                    cleanup_diagnostics.push(format!("cannot terminate owned process {process_id}: {error}"));
                }
            }
        }
        let root_exit_status = match self.child.try_wait() {
            Ok(Some(status)) => Some(status.to_string()),
            Ok(None) => {
                self.child.kill().map_err(|error| format!("cannot terminate the launched Electron process: {error}"))?;
                Some(self.child.wait().map_err(|error| format!("cannot wait for the launched Electron process: {error}"))?.to_string())
            }
            Err(error) => return Err(format!("cannot inspect the launched Electron process handle: {error}")),
        };

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let processes = system_process_snapshot().map_err(|error| format!("cannot inspect processes while verifying token-owned Electron cleanup: {error}"))?;
            let owned = self.find_owned_processes(&processes)?;
            if owned.is_empty() {
                self.cleaned = true;
                return Ok(ProcessCleanupEvidence { root_exit_status, ended_at: now_iso() });
            }
            let mut signal_failures = cleanup_diagnostics.clone();
            for (process_id, identity) in owned.iter().rev() {
                if *process_id == root_pid { continue; }
                if let Err(error) = terminate_process_if_identity(*process_id, identity) {
                    signal_failures.push(format!("cannot terminate owned process {process_id}: {error}"));
                }
            }
            if Instant::now() >= deadline {
                let remaining = owned.iter().map(|(pid, _)| pid.to_string()).collect::<Vec<_>>().join(", ");
                return Err(format!("run-token-owned Electron processes remained after cleanup ({remaining}){}", if signal_failures.is_empty() { String::new() } else { format!("; {}", signal_failures.join("; ")) }));
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn find_owned_processes(&mut self, processes: &[OsProcess]) -> std::result::Result<Vec<(u32, String)>, String> {
        let root_pid = self.child.id();
        let root_handle_running = match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) => false,
            Err(error) => return Err(format!("cannot verify launched process handle during token-owned cleanup: {error}")),
        };
        let root_is_same_generation = self.tracked.get(&root_pid).and_then(|(_, _, identity)| identity.as_ref()).is_some_and(|identity| {
            processes.iter().any(|process| process.process_id == root_pid && process.identity.as_ref() == Some(identity))
        });
        let mut descendants: BTreeSet<u32> = if root_is_same_generation { BTreeSet::from([root_pid]) } else { BTreeSet::new() };
        loop {
            let before = descendants.len();
            for process in processes {
                if descendants.contains(&process.parent_process_id) { descendants.insert(process.process_id); }
            }
            if descendants.len() == before { break; }
        }
        let mut owned = BTreeMap::new();
        for process in processes {
            let tracked_identity = self.tracked.get(&process.process_id).and_then(|(_, _, identity)| identity.as_ref());
            let tracked_matches = tracked_identity.is_some() && tracked_identity == process.identity.as_ref();
            let direct_root = root_handle_running && process.process_id == root_pid;
            let related = direct_root || descendants.contains(&process.process_id) || tracked_matches;
            if let (Some(baseline_identity), Some(current_identity)) = (self.baseline.get(&process.process_id).and_then(Option::as_ref), process.identity.as_ref()) {
                // This same process generation existed before launch and is not
                // in the captured lineage, so native evidence proves it unrelated.
                if baseline_identity == current_identity && !related { continue; }
            }
            let observation = match inspect_process_run_token(process.process_id) {
                Ok(Some(observation)) => observation,
                Ok(None) => continue,
                Err(error) if related => {
                    if let Some(identity) = process.identity.as_ref() {
                        owned.insert(process.process_id, identity.clone());
                        self.tracked.insert(process.process_id, (process.parent_process_id, process.image_name.clone(), Some(identity.clone())));
                    }
                    else { return Err(format!("process {} is related to the launched application but its identity and run token could not be verified: {error}", process.process_id)); }
                    continue;
                }
                Err(error) => {
                    return Err(format!("live process {} has an unreadable run token and native process evidence does not prove it unrelated: {error}", process.process_id));
                }
            };
            if direct_root && self.tracked.get(&root_pid).and_then(|(_, _, identity)| identity.as_ref()).is_some_and(|identity| &observation.identity != identity) { continue; }
            if self.baseline.get(&process.process_id).and_then(Option::as_ref) == Some(&observation.identity) && !related { continue; }
            if process.identity.as_ref().is_some_and(|identity| identity != &observation.identity) { continue; }
            if observation.run_token.as_deref() == Some(self.run_token.as_str()) || related {
                let identity = observation.identity;
                owned.insert(process.process_id, identity.clone());
                self.tracked.insert(process.process_id, (process.parent_process_id, process.image_name.clone(), Some(identity)));
            }
        }
        Ok(owned.into_iter().collect())
    }
}

impl Drop for OwnedScenarioChild {
    fn drop(&mut self) { if !self.cleaned { let _ = self.cleanup_tree(); } }
}

struct HookFile { path: std::path::PathBuf }

impl HookFile {
    fn create() -> std::result::Result<Self, String> {
        let directory = crate::root_hygiene::runtime_scratch_root();
        std::fs::create_dir_all(&directory).map_err(|error| format!("cannot create the scratch folder for the preloaded Electron active hook: {error}"))?;
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        for attempt in 0..100u32 {
            let path = directory.join(format!("rea-electron-active-hook-{}-{nonce}-{attempt}.cjs", std::process::id()));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    if let Err(error) = file.write_all(include_str!("electron-active-hook.cjs").as_bytes()) {
                        let _ = std::fs::remove_file(&path);
                        return Err(format!("cannot write the preloaded Electron active hook: {error}"));
                    }
                    return Ok(Self { path });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(format!("cannot create the preloaded Electron active hook: {error}")),
            }
        }
        Err("cannot allocate a unique preloaded Electron active hook path".into())
    }
}

impl Drop for HookFile {
    fn drop(&mut self) { let _ = std::fs::remove_file(&self.path); }
}

fn number(value: &Json) -> Option<u64> {
    match value { Num(raw) | Str(raw) => raw.parse().ok(), _ => None }
}

fn optional_bool(value: &Json, key: &str) -> Option<bool> {
    match get(value, key) { Bool(selected) => Some(*selected), _ => None }
}

fn now_iso() -> String {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    let seconds = (millis / 1000) as i64;
    let day = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let z = day + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day_of_month = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day_of_month:02}T{:02}:{:02}:{:02}.{:03}Z", day_seconds / 3600, day_seconds % 3600 / 60, day_seconds % 60, millis % 1000)
}

fn cdp_request(link: &mut crate::cdp_client::DebugLink, method: &str, params: Json, timeout: u64) -> std::result::Result<Json, String> {
    link.request(method, &params, timeout).map_err(|error| format!("{method}: {error}"))
}

fn selected_args(value: &Json, key: &str) -> std::result::Result<Vec<String>, String> {
    match get(value, key) {
        Null => Ok(Vec::new()),
        Arr(items) => items.iter().map(|item| match item { Str(text) if !text.contains('\0') => Ok(text.clone()), _ => Err(format!("{key} entries must be text and contain no NUL")) }).collect(),
        _ => Err(format!("{key} must be an array")),
    }
}

fn target_window(target: &crate::cdp_client::DebugTarget) -> Json {
    let path = if target.url.starts_with("file:") { crate::cdp_client::file_location(&target.url).1.map(|p| json_string(&p)).unwrap_or(Null) } else { Null };
    json_obj(vec![("target_id", json_string(&target.target_id)), ("type", json_string(&target.kind)), ("title", json_string(&target.title)), ("url", json_string(&target.url)), ("file_path", path)])
}

#[derive(Clone)]
struct OsProcess {
    process_id: u32,
    parent_process_id: u32,
    process_group_id: Option<u32>,
    user_id: Option<String>,
    state: Option<String>,
    image_name: String,
    command_line: String,
    identity: Option<String>,
}

#[derive(Clone)]
struct ProcessRoot {
    process_id: u32,
    parent_process_id: u32,
    image_name: String,
    identity: Option<String>,
    role: String,
}

#[derive(Clone)]
struct ProcessObservation {
    process_id: u32,
    parent_process_id: u32,
    image_name: String,
    identity: Option<String>,
    role: String,
    first_observed_at: String,
    last_observed_at: String,
    snapshot_count: u64,
}

struct ProcessRunTokenObservation {
    identity: String,
    run_token: Option<String>,
}

#[cfg(windows)]
fn read_process_identity(process_id: u32) -> std::result::Result<Option<String>, String> {
    use std::mem::zeroed;
    #[repr(C)]
    struct FileTime { low: u32, high: u32 }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> isize;
        fn GetProcessTimes(process: isize, creation: *mut FileTime, exit: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn GetLastError() -> u32;
    }
    let handle = unsafe { OpenProcess(0x0400, 0, process_id) };
    if handle == 0 { return Ok(None); }
    let mut creation: FileTime = unsafe { zeroed() };
    let mut exit: FileTime = unsafe { zeroed() };
    let mut kernel: FileTime = unsafe { zeroed() };
    let mut user: FileTime = unsafe { zeroed() };
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    let error = if ok == 0 { unsafe { GetLastError() } } else { 0 };
    unsafe { CloseHandle(handle); }
    if ok == 0 { return Err(format!("GetProcessTimes failed for process {process_id} with Windows error {error}")); }
    let ticks = ((creation.high as u64) << 32) | creation.low as u64;
    Ok(Some(format!("windows-creation-filetime:{ticks}")))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn proc_stat_identity(process_id: u32) -> std::result::Result<Option<(String, String, u32, u32, String)>, String> {
    let path = format!("/proc/{process_id}/stat");
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot read process identity for {process_id}: {error}")),
    };
    let text = String::from_utf8_lossy(&bytes);
    let Some(open) = text.find('(') else { return Err(format!("process {process_id} stat record has no command start")); };
    let Some(close) = text.rfind(')') else { return Err(format!("process {process_id} stat record has no command terminator")); };
    if close <= open { return Err(format!("process {process_id} stat record has an invalid command field")); }
    let image_name = text[open + 1..close].to_string();
    let fields: Vec<_> = text[close + 1..].split_whitespace().collect();
    let Some(state) = fields.first() else { return Err(format!("process {process_id} stat record has no state field")); };
    let Some(parent) = fields.get(1).and_then(|value| value.parse::<u32>().ok()) else { return Err(format!("process {process_id} stat record has no valid parent id")); };
    let Some(process_group) = fields.get(2).and_then(|value| value.parse::<u32>().ok()) else { return Err(format!("process {process_id} stat record has no valid process group id")); };
    let Some(start_time) = fields.get(19) else { return Err(format!("process {process_id} stat record has no start-time field")); };
    Ok(Some((format!("linux-start-ticks:{start_time}"), image_name, parent, process_group, (*state).to_string())))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_process_identity(process_id: u32) -> std::result::Result<Option<String>, String> {
    Ok(proc_stat_identity(process_id)?.map(|(identity, _, _, _, _)| identity))
}

#[cfg(target_os = "macos")]
mod mac_process_api {
    use super::OsProcess;
    use std::ffi::{c_char, c_int, c_void};
    use std::io;
    use std::mem::{size_of, zeroed};

    const PROC_ALL_PIDS: u32 = 1;
    const PROC_PIDTBSDINFO: c_int = 3;
    const CTL_KERN: c_int = 1;
    const KERN_PROCARGS2: c_int = 49;

    #[repr(C)]
    struct ProcBsdInfo {
        flags: u32,
        status: u32,
        exit_status: u32,
        process_id: u32,
        parent_process_id: u32,
        uid: u32,
        gid: u32,
        real_uid: u32,
        real_gid: u32,
        saved_uid: u32,
        saved_gid: u32,
        reserved: u32,
        command: [c_char; 16],
        name: [c_char; 32],
        file_count: u32,
        process_group_id: u32,
        job_control_count: u32,
        terminal_device: u32,
        terminal_process_group_id: u32,
        nice: i32,
        start_seconds: u64,
        start_microseconds: u64,
    }

    #[link(name = "proc")]
    extern "C" {
        fn proc_listpids(kind: u32, type_info: u32, buffer: *mut c_void, buffer_size: i32) -> i32;
        fn proc_pidinfo(process_id: c_int, flavor: c_int, argument: u64, buffer: *mut c_void, buffer_size: i32) -> i32;
    }

    #[link(name = "c")]
    extern "C" {
        fn sysctl(name: *mut c_int, name_length: u32, old_value: *mut c_void, old_length: *mut usize, new_value: *mut c_void, new_length: usize) -> c_int;
    }

    fn bsd_info(process_id: u32) -> std::result::Result<Option<ProcBsdInfo>, String> {
        let pid = c_int::try_from(process_id).map_err(|_| format!("process id {process_id} is out of range"))?;
        let mut info: ProcBsdInfo = unsafe { zeroed() };
        let count = unsafe { proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &mut info as *mut ProcBsdInfo as *mut c_void, size_of::<ProcBsdInfo>() as i32) };
        if count == 0 { return Ok(None); }
        if count < 0 { return Err(format!("proc_pidinfo failed for process {process_id}: {}", io::Error::last_os_error())); }
        if count as usize != size_of::<ProcBsdInfo>() { return Err(format!("proc_pidinfo returned {count} bytes for process {process_id}, expected {}", size_of::<ProcBsdInfo>())); }
        Ok(Some(info))
    }

    fn c_string(value: &[c_char]) -> String {
        let bytes: Vec<u8> = value.iter().take_while(|byte| **byte != 0).map(|byte| *byte as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub fn identity(process_id: u32) -> std::result::Result<Option<String>, String> {
        Ok(bsd_info(process_id)?.map(|info| format!("macos-start:{}:{}", info.start_seconds, info.start_microseconds)))
    }

    fn process_arguments(process_id: u32) -> std::result::Result<Option<Vec<u8>>, String> {
        let pid = c_int::try_from(process_id).map_err(|_| format!("process id {process_id} is out of range"))?;
        let mut mib = [CTL_KERN, KERN_PROCARGS2, pid];
        let mut length = 0usize;
        if unsafe { sysctl(mib.as_mut_ptr(), mib.len() as u32, std::ptr::null_mut(), &mut length, std::ptr::null_mut(), 0) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(3) { return Ok(None); }
            return Err(format!("cannot size process arguments for {process_id}: {error}"));
        }
        if length == 0 || length > 16 * 1024 * 1024 { return Ok(None); }
        let mut bytes = vec![0u8; length];
        let mut actual = bytes.len();
        if unsafe { sysctl(mib.as_mut_ptr(), mib.len() as u32, bytes.as_mut_ptr() as *mut c_void, &mut actual, std::ptr::null_mut(), 0) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(3) { return Ok(None); }
            return Err(format!("cannot read process arguments for {process_id}: {error}"));
        }
        bytes.truncate(actual.min(bytes.len()));
        Ok(Some(bytes))
    }

    fn display_arguments(bytes: &[u8]) -> String {
        if bytes.len() < size_of::<i32>() { return String::new(); }
        let argc = i32::from_ne_bytes(bytes[..4].try_into().unwrap()).max(0) as usize;
        let Some(exec_end) = bytes[4..].iter().position(|byte| *byte == 0) else { return String::new(); };
        let mut cursor = 4 + exec_end + 1;
        while cursor < bytes.len() && bytes[cursor] == 0 { cursor += 1; }
        let mut arguments = Vec::new();
        for _ in 0..argc {
            if cursor >= bytes.len() { break; }
            let end = bytes[cursor..].iter().position(|byte| *byte == 0).map(|offset| cursor + offset).unwrap_or(bytes.len());
            if end == cursor { break; }
            arguments.push(String::from_utf8_lossy(&bytes[cursor..end]).into_owned());
            cursor = end.saturating_add(1);
        }
        arguments.join(" ")
    }

    pub fn run_token(process_id: u32) -> std::result::Result<Option<(String, Option<String>)>, String> {
        let Some(process_identity) = identity(process_id)? else { return Ok(None); };
        let Some(bytes) = process_arguments(process_id)? else { return Ok(Some((process_identity, None))); };
        let run_token = bytes.split(|byte| *byte == 0).find_map(|entry| {
            let marker = b"REA_PROCESS_RUN_ID=";
            let value = entry.strip_prefix(marker)?;
            Some(String::from_utf8_lossy(value).into_owned())
        });
        if identity(process_id)?.as_deref() != Some(process_identity.as_str()) { return Ok(None); }
        Ok(Some((process_identity, run_token)))
    }

    pub fn snapshot() -> std::result::Result<Vec<OsProcess>, String> {
        for _ in 0..4 {
            let required = unsafe { proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
            if required < 0 { return Err(format!("proc_listpids failed: {}", io::Error::last_os_error())); }
            if required == 0 { return Err("proc_listpids returned 0 while sizing the process inventory".into()); }
            let mut pids = vec![0i32; (required as usize / size_of::<i32>()).saturating_add(64)];
            let bytes = unsafe { proc_listpids(PROC_ALL_PIDS, 0, pids.as_mut_ptr() as *mut c_void, (pids.len() * size_of::<i32>()) as i32) };
            if bytes < 0 { return Err(format!("proc_listpids failed: {}", io::Error::last_os_error())); }
            if bytes == 0 { return Err("proc_listpids returned 0 while reading the process inventory".into()); }
            if bytes as usize >= pids.len() * size_of::<i32>() { continue; }
            pids.truncate(bytes as usize / size_of::<i32>());
            let mut processes = Vec::new();
            for raw_pid in pids.into_iter().filter(|pid| *pid > 0) {
                let process_id = raw_pid as u32;
                let Some(info) = bsd_info(process_id)? else { continue };
                let identity = format!("macos-start:{}:{}", info.start_seconds, info.start_microseconds);
                let arguments = process_arguments(process_id).ok().flatten().unwrap_or_default();
                let command_line = display_arguments(&arguments);
                processes.push(OsProcess {
                    process_id,
                    parent_process_id: info.parent_process_id,
                    process_group_id: Some(info.process_group_id),
                    user_id: Some(info.uid.to_string()),
                    state: Some(info.status.to_string()),
                    image_name: { let name = c_string(&info.command); if name.is_empty() { c_string(&info.name) } else { name } },
                    command_line,
                    identity: Some(identity),
                });
            }
            return Ok(processes);
        }
        Err("process inventory changed repeatedly while using proc_listpids".into())
    }
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
mod bsd_process_api {
    use super::OsProcess;
    use std::ffi::{c_char, c_int, c_long, c_uint, c_void, CStr};
    use std::io;
    use std::mem::size_of;

    const CTL_KERN: c_int = 1;
    const KERN_PROC_ALL: c_int = 0;
    const KERN_PROC_PID: c_int = 1;
    const MAX_PROCESS_TABLE_BYTES: usize = 64 * 1024 * 1024;
    const MAX_PROCESS_ENV_BYTES: usize = 4 * 1024 * 1024;

    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    const KERN_PROC: c_int = 14;
    #[cfg(target_os = "openbsd")]
    const KERN_PROC: c_int = 66;
    #[cfg(target_os = "netbsd")]
    const KERN_PROC2: c_int = 47;

    #[cfg(target_os = "freebsd")]
    const KERN_PROC_ENV: c_int = 35;
    #[cfg(target_os = "freebsd")]
    const KERN_PROC_ARGS: c_int = 7;
    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    const KERN_PROC_ARGS: c_int = if cfg!(target_os = "openbsd") { 55 } else { 48 };
    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    const KERN_PROC_ENV: c_int = 3;
    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    const KERN_PROC_ARGV: c_int = 1;

    #[link(name = "c")]
    extern "C" {
        fn sysctl(
            name: *const c_int,
            name_length: c_uint,
            old_value: *mut c_void,
            old_length: *mut usize,
            new_value: *const c_void,
            new_length: usize,
        ) -> c_int;
    }

    #[cfg(target_os = "dragonfly")]
    #[link(name = "kvm")]
    extern "C" {
        fn kvm_openfiles(
            executable: *const c_char,
            core_file: *const c_char,
            swap_file: *const c_char,
            flags: c_int,
            error_buffer: *mut c_char,
        ) -> *mut c_void;
        fn kvm_close(handle: *mut c_void) -> c_int;
        fn kvm_getprocs(handle: *mut c_void, selector: c_int, process_id: c_int, count: *mut c_int) -> *mut c_void;
        fn kvm_getenvv(handle: *mut c_void, process: *const c_void, max_chars: c_int) -> *mut *mut c_char;
        fn kvm_getargv(handle: *mut c_void, process: *const c_void, max_chars: c_int) -> *mut *mut c_char;
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Timeval {
        seconds: c_long,
        microseconds: c_long,
    }

    #[cfg(target_os = "freebsd")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KinfoProcPrefix {
        struct_size: c_int,
        layout: c_int,
        pointers: [*mut c_void; 8],
        process_id: c_int,
        parent_process_id: c_int,
        process_group_id: c_int,
        terminal_process_group_id: c_int,
        session_id: c_int,
        terminal_session_id: c_int,
        job_count: i16,
        spare_short1: i16,
        terminal_device_freebsd11: u32,
        signal_list: [u32; 4],
        signal_mask: [u32; 4],
        signal_ignore: [u32; 4],
        signal_catch: [u32; 4],
        uid: u32,
        real_uid: u32,
        saved_uid: u32,
        real_gid: u32,
        saved_gid: u32,
        group_count: i16,
        spare_short2: i16,
        groups: [u32; 16],
        size: usize,
        resident_size: usize,
        swapped_resident_size: usize,
        text_size: usize,
        data_size: usize,
        stack_size: usize,
        exit_status: u16,
        accounting_flags: u16,
        cpu_percent: i32,
        estimated_cpu: c_uint,
        sleep_time: c_uint,
        swap_time: c_uint,
        copy_on_write_faults: c_uint,
        runtime_microseconds: u64,
        start: Timeval,
        child_time: Timeval,
        flags: c_long,
        info_flags: c_long,
        trace_flags: c_int,
        status: c_char,
        nice: i8,
        lock_count: c_char,
        run_queue_index: c_char,
        on_cpu: u8,
        last_cpu: u8,
        thread_name: [c_char; 17],
        wait_message: [c_char; 9],
        login: [c_char; 18],
        lock_name: [c_char; 9],
        command: [c_char; 20],
    }

    #[cfg(target_os = "dragonfly")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KinfoProcPrefix {
        process_address: usize,
        flags: c_int,
        status: c_int,
        lock_count: c_int,
        accounting_flags: c_int,
        trace_flags: c_int,
        file_descriptor_table: usize,
        signal_list: [u32; 4],
        signal_ignore: [u32; 4],
        signal_catch: [u32; 4],
        signal_flags: c_int,
        start: Timeval,
        command: [c_char; 17],
        uid: u32,
        group_count: i16,
        groups: [u32; 16],
        real_uid: u32,
        saved_uid: u32,
        real_gid: u32,
        saved_gid: u32,
        process_id: c_int,
        parent_process_id: c_int,
        process_group_id: c_int,
    }

    #[cfg(target_os = "openbsd")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KinfoProcPrefix {
        pointers: [u64; 12],
        extra_flags: i32,
        exit_signal: i32,
        flags: i32,
        process_id: i32,
        parent_process_id: i32,
        session_id: i32,
        process_group_id: i32,
        terminal_process_group_id: i32,
        uid: u32,
        real_uid: u32,
        gid: u32,
        real_gid: u32,
        groups: [u32; 16],
        group_count: i16,
        job_count: i16,
        terminal_device: u32,
        estimated_cpu: u32,
        real_time_seconds: u32,
        real_time_microseconds: u32,
        cpu_ticks: i32,
        cpu_percent: u32,
        swap_time: u32,
        sleep_time: u32,
        scheduler_flags: i32,
        user_ticks: u64,
        system_ticks: u64,
        interrupt_ticks: u64,
        trace_address: u64,
        trace_flags: i32,
        hold_count: i32,
        signal_list: i32,
        signal_mask: u32,
        signal_ignore: u32,
        signal_catch: u32,
        status: i8,
        priority: u8,
        user_priority: u8,
        nice: u8,
        exit_status: u16,
        spare: u16,
        command: [c_char; 24],
        wait_message: [c_char; 8],
        wait_channel: u64,
        login: [c_char; 32],
        resident_size: i32,
        text_size: i32,
        data_size: i32,
        stack_size: i32,
        user_fields_valid: i64,
        start_seconds: u64,
        start_microseconds: u32,
    }

    #[cfg(target_os = "netbsd")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KinfoProcPrefix {
        pointers: [u64; 13],
        extra_flags: i32,
        exit_signal: i32,
        flags: i32,
        process_id: i32,
        parent_process_id: i32,
        session_id: i32,
        process_group_id: i32,
        terminal_process_group_id: i32,
        uid: u32,
        real_uid: u32,
        gid: u32,
        real_gid: u32,
        groups: [u32; 16],
        group_count: i16,
        job_count: i16,
        terminal_device: u32,
        estimated_cpu: u32,
        runtime_seconds: u32,
        runtime_microseconds: u32,
        cpu_ticks: i32,
        cpu_percent: u32,
        swap_time: u32,
        sleep_time: u32,
        scheduler_flags: i32,
        user_ticks: u64,
        system_ticks: u64,
        interrupt_ticks: u64,
        trace_address: u64,
        trace_flags: i32,
        hold_count: i32,
        signal_list: [u32; 4],
        signal_mask: [u32; 4],
        signal_ignore: [u32; 4],
        signal_catch: [u32; 4],
        status: i8,
        priority: u8,
        user_priority: u8,
        nice: u8,
        exit_status: u16,
        accounting_flags: u16,
        command: [c_char; 24],
        wait_message: [c_char; 8],
        wait_channel: u64,
        login: [c_char; 24],
        resident_size: i32,
        text_size: i32,
        data_size: i32,
        stack_size: i32,
        user_fields_valid: i64,
        start_seconds: u32,
        start_microseconds: u32,
    }

    #[derive(Clone)]
    struct ProcessData {
        process_id: u32,
        parent_process_id: u32,
        process_group_id: Option<u32>,
        user_id: Option<String>,
        state: Option<String>,
        image_name: String,
        identity: String,
    }

    fn sysctl_call(mib: &[c_int], output: Option<&mut [u8]>) -> std::result::Result<usize, i32> {
        let mut length = output.as_ref().map_or(0, |buffer| buffer.len());
        let pointer = output.map_or(std::ptr::null_mut(), |buffer| buffer.as_mut_ptr() as *mut c_void);
        let result = unsafe {
            sysctl(
                mib.as_ptr(),
                mib.len() as c_uint,
                pointer,
                &mut length,
                std::ptr::null(),
                0,
            )
        };
        if result == 0 { Ok(length) } else { Err(io::Error::last_os_error().raw_os_error().unwrap_or(-1)) }
    }

    fn read_sized(mib: &[c_int], byte_limit: usize, label: &str) -> std::result::Result<Vec<u8>, String> {
        for _ in 0..4 {
            let needed = match sysctl_call(mib, None) {
                Ok(length) => length,
                Err(errno) => return Err(format!("cannot size {label}: {}", io::Error::from_raw_os_error(errno))),
            };
            if needed == 0 { return Ok(Vec::new()); }
            if needed > byte_limit { return Err(format!("{label} requires {needed} bytes, exceeding the {byte_limit}-byte limit")); }
            let mut bytes = vec![0u8; needed];
            match sysctl_call(mib, Some(&mut bytes)) {
                Ok(actual) if actual <= bytes.len() => { bytes.truncate(actual); return Ok(bytes); }
                Ok(_) => continue,
                Err(12) => continue,
                Err(errno) => return Err(format!("cannot read {label}: {}", io::Error::from_raw_os_error(errno))),
            }
        }
        Err(format!("{label} changed repeatedly while being read"))
    }

    unsafe fn read_prefix<T: Copy>(bytes: &[u8]) -> std::result::Result<T, String> {
        if bytes.len() < size_of::<T>() { return Err(format!("process record has {} bytes, expected at least {}", bytes.len(), size_of::<T>())); }
        Ok(std::ptr::read_unaligned(bytes.as_ptr() as *const T))
    }

    fn c_string(bytes: &[c_char]) -> String {
        let bytes: Vec<u8> = bytes.iter().take_while(|byte| **byte != 0).map(|byte| *byte as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn process_data(
        process_id: c_int,
        parent_process_id: c_int,
        process_group_id: Option<c_int>,
        user_id: Option<String>,
        state: Option<String>,
        image_name: &[c_char],
        identity: String,
    ) -> Option<ProcessData> {
        if process_id <= 0 { return None; }
        let image_name = c_string(image_name);
        Some(ProcessData {
            process_id: process_id as u32,
            parent_process_id: parent_process_id.max(0) as u32,
            process_group_id: process_group_id.map(|value| value.max(0) as u32),
            user_id,
            state,
            image_name: if image_name.is_empty() { format!("process-{process_id}") } else { image_name },
            identity,
        })
    }

    #[cfg(target_os = "freebsd")]
    fn decode_record(bytes: &[u8]) -> std::result::Result<Option<ProcessData>, String> {
        let record: KinfoProcPrefix = unsafe { read_prefix(bytes)? };
        Ok(process_data(
            record.process_id,
            record.parent_process_id,
            Some(record.process_group_id),
            Some(record.uid.to_string()),
            Some((record.status as u8 as char).to_string()),
            &record.command,
            format!("freebsd-start:{}:{}", record.start.seconds, record.start.microseconds),
        ))
    }

    #[cfg(target_os = "dragonfly")]
    fn decode_record(bytes: &[u8]) -> std::result::Result<Option<ProcessData>, String> {
        let record: KinfoProcPrefix = unsafe { read_prefix(bytes)? };
        Ok(process_data(
            record.process_id,
            record.parent_process_id,
            Some(record.process_group_id),
            Some(record.uid.to_string()),
            Some(record.status.to_string()),
            &record.command,
            format!("dragonfly-start:{}:{}", record.start.seconds, record.start.microseconds),
        ))
    }

    #[cfg(target_os = "openbsd")]
    fn decode_record(bytes: &[u8]) -> std::result::Result<Option<ProcessData>, String> {
        let record: KinfoProcPrefix = unsafe { read_prefix(bytes)? };
        if record.user_fields_valid == 0 { return Ok(None); }
        Ok(process_data(
            record.process_id,
            record.parent_process_id,
            Some(record.process_group_id),
            Some(record.uid.to_string()),
            Some(openbsd_state(record.status)),
            &record.command,
            format!("openbsd-start:{}:{}", record.start_seconds, record.start_microseconds),
        ))
    }

    #[cfg(target_os = "openbsd")]
    fn openbsd_state(status: i8) -> String {
        let letter = match status {
            1 => 'I',
            2 => 'R',
            3 => 'S',
            4 => 'T',
            5 => 'Z',
            6 => 'S',
            7 => 'R',
            _ => 'S',
        };
        letter.to_string()
    }

    #[cfg(target_os = "netbsd")]
    fn decode_record(bytes: &[u8]) -> std::result::Result<Option<ProcessData>, String> {
        let record: KinfoProcPrefix = unsafe { read_prefix(bytes)? };
        if record.user_fields_valid == 0 { return Ok(None); }
        Ok(process_data(
            record.process_id,
            record.parent_process_id,
            Some(record.process_group_id),
            Some(record.uid.to_string()),
            Some(record.status.to_string()),
            &record.command,
            format!("netbsd-start:{}:{}", record.start_seconds, record.start_microseconds),
        ))
    }

    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    fn process_mib(operation: c_int, argument: c_int) -> [c_int; 4] {
        [CTL_KERN, KERN_PROC, operation, argument]
    }

    #[cfg(target_os = "openbsd")]
    fn process_mib(operation: c_int, argument: c_int, record_count: c_int) -> [c_int; 6] {
        [CTL_KERN, KERN_PROC, operation, argument, size_of::<KinfoProcPrefix>() as c_int, record_count]
    }

    #[cfg(target_os = "netbsd")]
    fn process_mib(operation: c_int, argument: c_int, record_count: c_int) -> [c_int; 6] {
        [CTL_KERN, KERN_PROC2, operation, argument, size_of::<KinfoProcPrefix>() as c_int, record_count]
    }

    #[cfg(target_os = "freebsd")]
    fn snapshot_data() -> std::result::Result<Vec<ProcessData>, String> {
        let bytes = read_sized(&process_mib(KERN_PROC_ALL, 0), MAX_PROCESS_TABLE_BYTES, "FreeBSD KERN_PROC process table")?;
        let mut processes = Vec::new();
        let mut offset = 0usize;
        while offset < bytes.len() {
            let remaining = &bytes[offset..];
            let record: KinfoProcPrefix = unsafe { read_prefix(remaining)? };
            let record_size = usize::try_from(record.struct_size).map_err(|_| "FreeBSD kinfo_proc has a negative structure size")?;
            if record_size < size_of::<KinfoProcPrefix>() || record_size > remaining.len() {
                return Err(format!("FreeBSD kinfo_proc structure size {record_size} is inconsistent with {} remaining bytes", remaining.len()));
            }
            if let Some(process) = decode_record(&remaining[..record_size])? { processes.push(process); }
            offset += record_size;
        }
        Ok(processes)
    }

    #[cfg(target_os = "dragonfly")]
    fn snapshot_data() -> std::result::Result<Vec<ProcessData>, String> {
        let own_pid = c_int::try_from(std::process::id()).map_err(|_| "current process id is out of DragonFly range")?;
        let own_record = read_sized(&process_mib(KERN_PROC_PID, own_pid), MAX_PROCESS_TABLE_BYTES, "DragonFly current-process record")?;
        if own_record.len() < size_of::<KinfoProcPrefix>() { return Err("DragonFly returned an incomplete current-process kinfo_proc".into()); }
        let record_size = own_record.len();
        let bytes = read_sized(&process_mib(KERN_PROC_ALL, 0), MAX_PROCESS_TABLE_BYTES, "DragonFly KERN_PROC process table")?;
        if bytes.len() % record_size != 0 { return Err(format!("DragonFly process table length {} is not divisible by kinfo_proc size {record_size}", bytes.len())); }
        let mut processes = Vec::new();
        for record in bytes.chunks_exact(record_size) {
            if let Some(process) = decode_record(record)? { processes.push(process); }
        }
        Ok(processes)
    }

    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    fn indexed_table(operation: c_int, argument: c_int) -> std::result::Result<Vec<u8>, String> {
        let record_size = size_of::<KinfoProcPrefix>();
        let mut mib = process_mib(operation, argument, 0);
        for _ in 0..4 {
            let needed = match sysctl_call(&mib, None) {
                Ok(length) => length,
                Err(errno) => return Err(format!("cannot size native BSD process table: {}", io::Error::from_raw_os_error(errno))),
            };
            if needed == 0 { return Ok(Vec::new()); }
            if needed > MAX_PROCESS_TABLE_BYTES { return Err(format!("native BSD process table requires {needed} bytes, exceeding the {MAX_PROCESS_TABLE_BYTES}-byte limit")); }
            let count = needed.div_ceil(record_size);
            let count_i32 = c_int::try_from(count).map_err(|_| "native BSD process count is out of range")?;
            mib[5] = count_i32;
            let mut bytes = vec![0u8; count.saturating_mul(record_size)];
            match sysctl_call(&mib, Some(&mut bytes)) {
                Ok(actual) if actual <= bytes.len() && actual % record_size == 0 => { bytes.truncate(actual); return Ok(bytes); }
                Ok(actual) if actual <= bytes.len() => return Err(format!("native BSD process table returned a partial record ({actual} bytes)")),
                Ok(_) | Err(12) => continue,
                Err(errno) => return Err(format!("cannot read native BSD process table: {}", io::Error::from_raw_os_error(errno))),
            }
        }
        Err("native BSD process table changed repeatedly while being read".into())
    }

    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    fn snapshot_data() -> std::result::Result<Vec<ProcessData>, String> {
        let bytes = indexed_table(KERN_PROC_ALL, 0)?;
        let record_size = size_of::<KinfoProcPrefix>();
        let mut processes = Vec::new();
        for record in bytes.chunks_exact(record_size) {
            if let Some(process) = decode_record(record)? { processes.push(process); }
        }
        Ok(processes)
    }

    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    fn one_process(process_id: u32) -> std::result::Result<Option<ProcessData>, String> {
        let pid = c_int::try_from(process_id).map_err(|_| format!("process id {process_id} is out of BSD range"))?;
        let mut bytes = vec![0u8; 64 * 1024];
        let length = match sysctl_call(&process_mib(KERN_PROC_PID, pid), Some(&mut bytes)) {
            Ok(length) => length,
            Err(3 | 22) => return Ok(None),
            Err(errno) => return Err(format!("cannot inspect process {process_id}: {}", io::Error::from_raw_os_error(errno))),
        };
        if length == 0 { return Ok(None); }
        if length > bytes.len() { return Err(format!("native BSD process record for {process_id} exceeded the 64 KiB buffer")); }
        bytes.truncate(length);
        decode_record(&bytes)
    }

    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    fn one_process(process_id: u32) -> std::result::Result<Option<ProcessData>, String> {
        let pid = c_int::try_from(process_id).map_err(|_| format!("process id {process_id} is out of BSD range"))?;
        let mib = process_mib(KERN_PROC_PID, pid, 1);
        let mut bytes = vec![0u8; size_of::<KinfoProcPrefix>()];
        match sysctl_call(&mib, Some(&mut bytes)) {
            Ok(0) => Ok(None),
            Ok(length) if length == bytes.len() => decode_record(&bytes),
            Ok(length) => Err(format!("native BSD process query returned {length} bytes, expected {}", bytes.len())),
            Err(3 | 22) => Ok(None),
            Err(errno) => Err(format!("cannot inspect process {process_id}: {}", io::Error::from_raw_os_error(errno))),
        }
    }

    pub fn identity(process_id: u32) -> std::result::Result<Option<String>, String> {
        Ok(one_process(process_id)?.map(|process| process.identity))
    }

    #[cfg(target_os = "freebsd")]
    fn process_environment_mib(process_id: c_int) -> [c_int; 4] {
        [CTL_KERN, KERN_PROC, KERN_PROC_ENV, process_id]
    }

    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    fn process_environment_mib(process_id: c_int) -> [c_int; 4] {
        [CTL_KERN, KERN_PROC_ARGS, process_id, KERN_PROC_ENV]
    }

    #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    fn process_environment(process_id: u32) -> std::result::Result<Option<Vec<u8>>, String> {
        let pid = c_int::try_from(process_id).map_err(|_| format!("process id {process_id} is out of BSD range"))?;
        let bytes = read_sized(&process_environment_mib(pid), MAX_PROCESS_ENV_BYTES, "process environment")?;
        Ok((!bytes.is_empty()).then_some(bytes))
    }

    #[cfg(target_os = "dragonfly")]
    fn process_environment(process_id: u32) -> std::result::Result<Option<Vec<u8>>, String> {
        const KERN_PROC_PID: c_int = 1;
        let pid = c_int::try_from(process_id).map_err(|_| format!("process id {process_id} is out of DragonFly range"))?;
        let mut open_error = [0 as c_char; 1024];
        let raw_handle = unsafe {
            kvm_openfiles(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                open_error.as_mut_ptr(),
            )
        };
        if raw_handle.is_null() {
            let message = unsafe { CStr::from_ptr(open_error.as_ptr()) }.to_string_lossy();
            return Err(format!("cannot open DragonFly process environment reader for {process_id}: {message}"));
        }
        struct KvmHandle(*mut c_void);
        impl Drop for KvmHandle {
            fn drop(&mut self) { unsafe { kvm_close(self.0); } }
        }
        let handle = KvmHandle(raw_handle);
        let mut count = 0;
        let process = unsafe { kvm_getprocs(handle.0, KERN_PROC_PID, pid, &mut count) };
        if process.is_null() || count <= 0 {
            return Err(format!("DragonFly process record is unavailable for {process_id}"));
        }
        let environment = unsafe { kvm_getenvv(handle.0, process, 0) };
        if environment.is_null() {
            return Err(format!("DragonFly process environment is unavailable for {process_id}"));
        }
        let mut bytes = Vec::new();
        let mut index = 0usize;
        loop {
            let entry = unsafe { *environment.add(index) };
            if entry.is_null() { break; }
            let entry = unsafe { CStr::from_ptr(entry) }.to_bytes();
            if bytes.len().saturating_add(entry.len()).saturating_add(1) > MAX_PROCESS_ENV_BYTES {
                return Err(format!("DragonFly process environment for {process_id} exceeds {MAX_PROCESS_ENV_BYTES} bytes"));
            }
            bytes.extend_from_slice(entry);
            bytes.push(0);
            index = index.checked_add(1).ok_or_else(|| format!("DragonFly process environment for {process_id} has too many entries"))?;
        }
        Ok(Some(bytes))
    }

    #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    fn split_nul_strings(bytes: &[u8]) -> Vec<String> {
        bytes
            .split(|byte| *byte == 0)
            .filter(|entry| !entry.is_empty())
            .map(|entry| String::from_utf8_lossy(entry).into_owned())
            .collect()
    }

    #[cfg(target_os = "freebsd")]
    fn process_arguments_mib(process_id: c_int) -> [c_int; 4] {
        [CTL_KERN, KERN_PROC, KERN_PROC_ARGS, process_id]
    }

    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    fn process_arguments_mib(process_id: c_int) -> [c_int; 4] {
        [CTL_KERN, KERN_PROC_ARGS, process_id, KERN_PROC_ARGV]
    }

    #[cfg(target_os = "openbsd")]
    fn parse_openbsd_argv(bytes: &[u8]) -> Vec<String> {
        const POINTER_SIZE: usize = size_of::<usize>();
        if bytes.len() < POINTER_SIZE {
            return Vec::new();
        }
        let mut pointer_bytes = [0u8; POINTER_SIZE];
        pointer_bytes.copy_from_slice(&bytes[..POINTER_SIZE]);
        let first = usize::from_ne_bytes(pointer_bytes);
        if first == 0 {
            return Vec::new();
        }
        let Some(offset) = first.checked_sub(bytes.as_ptr() as usize) else {
            return Vec::new();
        };
        if offset >= bytes.len() {
            return Vec::new();
        }
        split_nul_strings(&bytes[offset..])
    }

    #[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
    fn process_arguments(process_id: u32) -> std::result::Result<Vec<String>, String> {
        let pid = c_int::try_from(process_id).map_err(|_| format!("process id {process_id} is out of BSD range"))?;
        let bytes = read_sized(&process_arguments_mib(pid), MAX_PROCESS_ENV_BYTES, "process arguments")?;
        Ok(split_nul_strings(&bytes))
    }

    #[cfg(target_os = "openbsd")]
    fn process_arguments(process_id: u32) -> std::result::Result<Vec<String>, String> {
        let pid = c_int::try_from(process_id).map_err(|_| format!("process id {process_id} is out of BSD range"))?;
        let bytes = read_sized(&process_arguments_mib(pid), MAX_PROCESS_ENV_BYTES, "process arguments")?;
        Ok(parse_openbsd_argv(&bytes))
    }

    #[cfg(target_os = "dragonfly")]
    fn process_arguments(process_id: u32) -> std::result::Result<Vec<String>, String> {
        const KERN_PROC_PID: c_int = 1;
        let pid = c_int::try_from(process_id).map_err(|_| format!("process id {process_id} is out of DragonFly range"))?;
        let mut open_error = [0 as c_char; 1024];
        let raw_handle = unsafe {
            kvm_openfiles(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                open_error.as_mut_ptr(),
            )
        };
        if raw_handle.is_null() {
            let message = unsafe { CStr::from_ptr(open_error.as_ptr()) }.to_string_lossy();
            return Err(format!("cannot open DragonFly process argument reader for {process_id}: {message}"));
        }
        struct KvmHandle(*mut c_void);
        impl Drop for KvmHandle {
            fn drop(&mut self) { unsafe { kvm_close(self.0); } }
        }
        let handle = KvmHandle(raw_handle);
        let mut count = 0;
        let process = unsafe { kvm_getprocs(handle.0, KERN_PROC_PID, pid, &mut count) };
        if process.is_null() || count <= 0 {
            return Ok(Vec::new());
        }
        let arguments = unsafe { kvm_getargv(handle.0, process, 0) };
        if arguments.is_null() {
            return Ok(Vec::new());
        }
        let mut result = Vec::new();
        let mut index = 0usize;
        loop {
            let entry = unsafe { *arguments.add(index) };
            if entry.is_null() { break; }
            result.push(unsafe { CStr::from_ptr(entry) }.to_string_lossy().into_owned());
            index = index
                .checked_add(1)
                .ok_or_else(|| format!("DragonFly process arguments for {process_id} have too many entries"))?;
        }
        Ok(result)
    }

    pub fn run_token(process_id: u32) -> std::result::Result<Option<(String, Option<String>)>, String> {
        let Some(first) = one_process(process_id)? else { return Ok(None); };
        let environment = process_environment(process_id);
        let run_token = environment.as_ref().ok().and_then(|environment| environment.as_ref()).and_then(|bytes| {
            bytes.split(|byte| *byte == 0).find_map(|entry| {
                let value = entry.strip_prefix(b"REA_PROCESS_RUN_ID=")?;
                Some(String::from_utf8_lossy(value).into_owned())
            })
        });
        let Some(current) = one_process(process_id)? else { return Ok(None); };
        if current.identity != first.identity { return Ok(None); }
        environment?;
        Ok(Some((first.identity, run_token)))
    }

    pub fn snapshot() -> std::result::Result<Vec<OsProcess>, String> {
        let mut processes = Vec::new();
        for process in snapshot_data()? {
            let command_line = match process_arguments(process.process_id) {
                Ok(argv) if !argv.is_empty() => argv.join(" "),
                Ok(_) => process.image_name.clone(),
                Err(_) => {
                    if one_process(process.process_id)?.is_some_and(|current| current.identity == process.identity) {
                        process.image_name.clone()
                    } else {
                        continue;
                    }
                }
            };
            processes.push(OsProcess {
                process_id: process.process_id,
                parent_process_id: process.parent_process_id,
                process_group_id: process.process_group_id,
                user_id: process.user_id,
                state: process.state,
                image_name: process.image_name.clone(),
                command_line,
                identity: Some(process.identity),
            });
        }
        Ok(processes)
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))))]
mod illumos_process_api {
    use super::{OsProcess, ProcessRunTokenObservation};
    use std::io::Read;
    use std::os::unix::fs::FileExt;

    const MAX_ENVIRONMENT_BYTES: usize = 4 * 1024 * 1024;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TimeSpec {
        tv_sec: i64,
        tv_nsec: i64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct LwpsInfoPrefix {
        pr_flag: i32,
        pr_lwpid: i32,
        pr_addr: u64,
        pr_wchan: u64,
        pr_stype: i8,
        pr_state: i8,
        pr_sname: i8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PsInfo {
        pr_flag: i32,
        pr_nlwp: i32,
        pr_pid: i32,
        pr_ppid: i32,
        pr_pgid: i32,
        pr_sid: i32,
        pr_uid: u32,
        pr_euid: u32,
        pr_gid: u32,
        pr_egid: u32,
        pr_addr: u64,
        pr_size: u64,
        pr_rssize: u64,
        pr_pad1: u64,
        pr_ttydev: u64,
        pr_pctcpu: u16,
        pr_pctmem: u16,
        pr_start: TimeSpec,
        pr_time: TimeSpec,
        pr_ctime: TimeSpec,
        pr_fname: [i8; 16],
        pr_psargs: [i8; 80],
        pr_wstat: i32,
        pr_argc: i32,
        pr_argv: u64,
        pr_envp: u64,
        pr_dmodel: i8,
        pr_pad2: [i8; 3],
        pr_taskid: i32,
        pr_projid: i32,
        pr_nzomb: i32,
        pr_poolid: i32,
        pr_zoneid: i32,
        pr_contract: i32,
        pr_filler: [i32; 1],
        pr_lwp: LwpsInfoPrefix,
    }

    fn c_string(bytes: &[i8]) -> String {
        let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
        let mut output = Vec::with_capacity(end);
        for byte in &bytes[..end] {
            output.push(*byte as u8);
        }
        String::from_utf8_lossy(&output).into_owned()
    }

    fn read_psinfo(process_id: u32) -> std::result::Result<Option<PsInfo>, String> {
        let path = format!("/proc/{process_id}/psinfo");
        let mut file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("cannot open {path}: {error}")),
        };
        let mut bytes = [0u8; std::mem::size_of::<PsInfo>()];
        file.read_exact(&mut bytes).map_err(|error| format!("cannot read {path}: {error}"))?;
        Ok(Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<PsInfo>()) }))
    }

    fn start_identity(record: &PsInfo) -> String {
        format!("unix-start:{}:{}", record.pr_start.tv_sec, record.pr_start.tv_nsec)
    }

    pub fn identity(process_id: u32) -> std::result::Result<Option<String>, String> {
        Ok(read_psinfo(process_id)?.map(|record| start_identity(&record)))
    }

    fn read_environment(process_id: u32, record: &PsInfo) -> std::result::Result<Option<Vec<String>>, String> {
        if record.pr_envp == 0 {
            return Ok(None);
        }
        let path = format!("/proc/{process_id}/as");
        let file = std::fs::File::open(&path).map_err(|error| format!("cannot open {path}: {error}"))?;
        let mut entries = Vec::new();
        let mut total = 0usize;
        let mut table = record.pr_envp;
        while total < MAX_ENVIRONMENT_BYTES {
            let mut pointer_bytes = [0u8; 8];
            if file.read_at(&mut pointer_bytes, table).map_err(|error| format!("cannot read the process environment table for {process_id}: {error}"))? < 8 {
                break;
            }
            let pointer = u64::from_ne_bytes(pointer_bytes);
            if pointer == 0 {
                break;
            }
            let mut string = Vec::new();
            let mut address = pointer;
            while total < MAX_ENVIRONMENT_BYTES {
                let mut byte = [0u8; 1];
                if file.read_at(&mut byte, address).map_err(|error| format!("cannot read a process environment string for {process_id}: {error}"))? == 0 {
                    break;
                }
                if byte[0] == 0 {
                    break;
                }
                string.push(byte[0]);
                total += 1;
                address = address.wrapping_add(1);
            }
            if !string.is_empty() {
                entries.push(String::from_utf8_lossy(&string).into_owned());
            }
            table = table.wrapping_add(8);
        }
        Ok(Some(entries))
    }

    pub fn run_token(process_id: u32) -> std::result::Result<Option<ProcessRunTokenObservation>, String> {
        let Some(record) = read_psinfo(process_id)? else { return Ok(None); };
        let identity = start_identity(&record);
        let run_token = match read_environment(process_id, &record) {
            Ok(Some(entries)) => entries.iter().find_map(|entry| entry.strip_prefix("REA_PROCESS_RUN_ID=").map(str::to_string)),
            Ok(None) | Err(_) => None,
        };
        let Some(current) = read_psinfo(process_id)? else { return Ok(None); };
        if start_identity(&current) != identity {
            return Ok(None);
        }
        Ok(Some(ProcessRunTokenObservation { identity, run_token }))
    }

    pub fn snapshot() -> std::result::Result<Vec<OsProcess>, String> {
        let mut processes = Vec::new();
        let entries = std::fs::read_dir("/proc").map_err(|error| format!("cannot enumerate /proc process entries: {error}"))?;
        for entry in entries {
            let entry = match entry { Ok(entry) => entry, Err(_) => continue };
            let Some(pid_text) = entry.file_name().to_str().map(str::to_string) else { continue };
            let Ok(process_id) = pid_text.parse::<u32>() else { continue };
            let record = match read_psinfo(process_id) {
                Ok(Some(record)) => record,
                Ok(None) | Err(_) => continue,
            };
            let arguments = c_string(&record.pr_psargs);
            let image_name = {
                let named = c_string(&record.pr_fname);
                if !named.is_empty() {
                    named
                } else {
                    let basename = arguments.split_whitespace().next().unwrap_or("").rsplit('/').next().unwrap_or("");
                    if basename.is_empty() { format!("process-{process_id}") } else { basename.to_string() }
                }
            };
            let command_line = if arguments.is_empty() { image_name.clone() } else { arguments };
            processes.push(OsProcess {
                process_id,
                parent_process_id: record.pr_ppid.max(0) as u32,
                process_group_id: Some(record.pr_pgid.max(0) as u32),
                user_id: Some(record.pr_uid.to_string()),
                state: Some((record.pr_lwp.pr_sname as u8 as char).to_string()),
                image_name,
                command_line,
                identity: Some(start_identity(&record)),
            });
        }
        Ok(processes)
    }
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
fn read_process_identity(process_id: u32) -> std::result::Result<Option<String>, String> {
    bsd_process_api::identity(process_id)
}

#[cfg(target_os = "macos")]
fn read_process_identity(process_id: u32) -> std::result::Result<Option<String>, String> {
    mac_process_api::identity(process_id)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))))]
fn read_process_identity(process_id: u32) -> std::result::Result<Option<String>, String> {
    illumos_process_api::identity(process_id)
}

#[cfg(windows)]
fn inspect_process_run_token(process_id: u32) -> std::result::Result<Option<ProcessRunTokenObservation>, String> {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    #[repr(C)]
    struct FileTime { low: u32, high: u32 }
    #[repr(C)]
    struct ProcessBasicInformation { exit_status: i32, peb_base_address: *mut c_void, affinity_mask: usize, base_priority: i32, unique_process_id: usize, inherited_from_unique_process_id: usize }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> isize;
        fn GetProcessTimes(process: isize, creation: *mut FileTime, exit: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
        fn ReadProcessMemory(process: isize, address: *const c_void, buffer: *mut c_void, size: usize, read: *mut usize) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn GetLastError() -> u32;
    }
    #[link(name = "ntdll")]
    extern "system" { fn NtQueryInformationProcess(process: isize, class: u32, info: *mut c_void, length: u32, returned: *mut u32) -> i32; }
    struct Handle(isize);
    impl Drop for Handle { fn drop(&mut self) { unsafe { CloseHandle(self.0); } } }
    fn read_memory(handle: isize, address: usize, size: usize) -> std::result::Result<Vec<u8>, String> {
        let mut bytes = vec![0u8; size];
        let mut read = 0usize;
        let ok = unsafe { ReadProcessMemory(handle, address as *const c_void, bytes.as_mut_ptr() as *mut c_void, size, &mut read) };
        if ok == 0 || read != size { return Err(format!("ReadProcessMemory at 0x{address:X} returned {read} of {size} bytes (Windows error {})", unsafe { GetLastError() })); }
        Ok(bytes)
    }
    fn read_remote_pointer(handle: isize, address: usize, is_32_bit: bool) -> std::result::Result<usize, String> {
        let bytes = read_memory(handle, address, if is_32_bit { 4 } else { 8 })?;
        if is_32_bit { Ok(u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize) }
        else { Ok(u64::from_le_bytes(bytes[..8].try_into().unwrap()) as usize) }
    }
    let raw = unsafe { OpenProcess(0x0410, 0, process_id) };
    if raw == 0 {
        let error = unsafe { GetLastError() };
        if error == 87 { return Ok(None); }
        return Err(format!("OpenProcess failed for {process_id} with Windows error {error}"));
    }
    let handle = Handle(raw);
    let mut creation: FileTime = unsafe { zeroed() };
    let mut exit: FileTime = unsafe { zeroed() };
    let mut kernel: FileTime = unsafe { zeroed() };
    let mut user: FileTime = unsafe { zeroed() };
    if unsafe { GetProcessTimes(raw, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(format!("GetProcessTimes failed for process {process_id} with Windows error {}", unsafe { GetLastError() }));
    }
    let ticks = ((creation.high as u64) << 32) | creation.low as u64;
    let mut wow64_peb = 0usize;
    let mut returned = 0u32;
    let wow64_status = unsafe { NtQueryInformationProcess(raw, 26, &mut wow64_peb as *mut usize as *mut c_void, size_of::<usize>() as u32, &mut returned) };
    let is_32_bit = cfg!(target_pointer_width = "32") || (wow64_status >= 0 && wow64_peb != 0);
    let mut basic: ProcessBasicInformation = unsafe { zeroed() };
    let status = unsafe { NtQueryInformationProcess(raw, 0, &mut basic as *mut ProcessBasicInformation as *mut c_void, size_of::<ProcessBasicInformation>() as u32, &mut returned) };
    if status < 0 { return Err(format!("NtQueryInformationProcess failed for {process_id} with status 0x{:08X}", status as u32)); }
    let peb = if is_32_bit && wow64_peb != 0 { wow64_peb } else { basic.peb_base_address as usize };
    let params_offset = if is_32_bit { 0x10 } else { 0x20 };
    let params = read_remote_pointer(raw, peb + params_offset, is_32_bit)?;
    let environment_offset = if is_32_bit { 0x48 } else { 0x80 };
    let environment = read_remote_pointer(raw, params + environment_offset, is_32_bit)?;
    if environment == 0 { return Err(format!("process {process_id} has no readable environment block")); }
    let mut units = Vec::<u16>::new();
    let mut terminated = false;
    for offset in (0..1_048_576usize).step_by(4096) {
        let bytes = read_memory(raw, environment + offset, 4096)?;
        let chunk: Vec<u16> = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
        units.extend(chunk);
        if units.windows(2).any(|pair| pair[0] == 0 && pair[1] == 0) { terminated = true; break; }
    }
    if !terminated { return Err(format!("process {process_id} environment block exceeded the 1 MiB inspection limit")); }
    let identity = format!("windows-creation-filetime:{ticks}");
    let mut run_token = None;
    for entry in units.split(|unit| *unit == 0) {
        if entry.is_empty() { continue; }
        let value = String::from_utf16_lossy(entry);
        if let Some((name, value)) = value.split_once('=') {
            if name.eq_ignore_ascii_case("REA_PROCESS_RUN_ID") { run_token = Some(value.to_string()); break; }
        }
    }
    drop(handle);
    Ok(Some(ProcessRunTokenObservation { identity, run_token }))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn inspect_process_run_token(process_id: u32) -> std::result::Result<Option<ProcessRunTokenObservation>, String> {
    let Some(identity) = read_process_identity(process_id)? else { return Ok(None); };
    let path = format!("/proc/{process_id}/environ");
    let environment = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot read process environment for {process_id}: {error}")),
    };
    if environment.len() > 4 * 1024 * 1024 { return Err(format!("process {process_id} environment exceeded the 4 MiB inspection limit")); }
    let run_token = environment.split(|byte| *byte == 0).find_map(|entry| {
        let split = entry.iter().position(|byte| *byte == b'=')?;
        if &entry[..split] != b"REA_PROCESS_RUN_ID" { return None; }
        Some(String::from_utf8_lossy(&entry[split + 1..]).into_owned())
    });
    if read_process_identity(process_id)?.as_deref() != Some(identity.as_str()) { return Ok(None); }
    Ok(Some(ProcessRunTokenObservation { identity, run_token }))
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
fn inspect_process_run_token(process_id: u32) -> std::result::Result<Option<ProcessRunTokenObservation>, String> {
    Ok(bsd_process_api::run_token(process_id)?.map(|(identity, run_token)| ProcessRunTokenObservation { identity, run_token }))
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))))]
fn inspect_process_run_token(process_id: u32) -> std::result::Result<Option<ProcessRunTokenObservation>, String> {
    illumos_process_api::run_token(process_id)
}

#[cfg(target_os = "macos")]
fn inspect_process_run_token(process_id: u32) -> std::result::Result<Option<ProcessRunTokenObservation>, String> {
    Ok(mac_process_api::run_token(process_id)?.map(|(identity, run_token)| ProcessRunTokenObservation { identity, run_token }))
}

#[cfg(windows)]
fn terminate_process_if_identity(process_id: u32, expected_identity: &str) -> std::result::Result<(), String> {
    use std::mem::zeroed;
    #[repr(C)]
    struct FileTime { low: u32, high: u32 }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> isize;
        fn GetProcessTimes(process: isize, creation: *mut FileTime, exit: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
        fn TerminateProcess(process: isize, exit_code: u32) -> i32;
        fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
        fn CloseHandle(handle: isize) -> i32;
        fn GetLastError() -> u32;
    }
    let handle = unsafe { OpenProcess(0x0401, 0, process_id) };
    if handle == 0 {
        let error = unsafe { GetLastError() };
        if error == 87 { return Ok(()); }
        return Err(format!("OpenProcess for termination failed with Windows error {error}"));
    }
    let mut creation: FileTime = unsafe { zeroed() };
    let mut exit: FileTime = unsafe { zeroed() };
    let mut kernel: FileTime = unsafe { zeroed() };
    let mut user: FileTime = unsafe { zeroed() };
    if unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        let error = unsafe { GetLastError() }; unsafe { CloseHandle(handle); }
        return Err(format!("GetProcessTimes before termination failed with Windows error {error}"));
    }
    let ticks = ((creation.high as u64) << 32) | creation.low as u64;
    if format!("windows-creation-filetime:{ticks}") != expected_identity { unsafe { CloseHandle(handle); } return Ok(()); }
    let ok = unsafe { TerminateProcess(handle, 1) };
    let error = if ok == 0 { unsafe { GetLastError() } } else { 0 };
    if ok != 0 { unsafe { WaitForSingleObject(handle, 2_000); } }
    unsafe { CloseHandle(handle); }
    if ok == 0 && error != 5 { return Err(format!("TerminateProcess failed with Windows error {error}")); }
    Ok(())
}

#[cfg(target_os = "linux")]
fn terminate_process_if_identity(process_id: u32, expected_identity: &str) -> std::result::Result<(), String> {
    use std::ffi::c_void;
    use std::os::raw::c_long;
    const SYS_PIDFD_SEND_SIGNAL: c_long = 424;
    const SYS_PIDFD_OPEN: c_long = 434;
    let pid = i32::try_from(process_id).map_err(|_| format!("process id {process_id} is out of range for pidfd_open(2)"))?;
    let descriptor = unsafe { syscall(SYS_PIDFD_OPEN, pid, 0u32) };
    if descriptor < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(3) { return Ok(()); }
        return Err(format!("pidfd_open(2) failed for process {process_id}: {error}"));
    }
    struct PidFd(i32);
    impl Drop for PidFd { fn drop(&mut self) { unsafe { close(self.0); } } }
    let pidfd = PidFd(descriptor as i32);
    if read_process_identity(process_id)?.as_deref() != Some(expected_identity) { return Ok(()); }
    let result = unsafe { syscall(SYS_PIDFD_SEND_SIGNAL, pidfd.0, 9i32, std::ptr::null::<c_void>(), 0u32) };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(3) { return Ok(()); }
        return Err(format!("pidfd_send_signal(2) failed for process {process_id}: {error}"));
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn terminate_process_if_identity(process_id: u32, expected_identity: &str) -> std::result::Result<(), String> {
    if read_process_identity(process_id)?.as_deref() != Some(expected_identity) { return Ok(()); }
    let pid = i32::try_from(process_id).map_err(|_| format!("process id {process_id} is out of range for kill(2)"))?;
    let result = unsafe { kill(pid, 9) };
    if result != 0 && read_process_identity(process_id)?.as_deref() == Some(expected_identity) {
        return Err(format!("kill(2) failed for process {process_id}: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(unix)]
#[link(name = "c")]
extern "C" {
    fn kill(process_id: i32, signal: i32) -> i32;
    fn close(file_descriptor: i32) -> i32;
    #[cfg(target_os = "linux")]
    fn syscall(number: std::os::raw::c_long, ...) -> std::os::raw::c_long;
}

#[cfg(windows)]
fn system_process_snapshot() -> std::result::Result<Vec<OsProcess>, String> {
    use std::mem::{size_of, zeroed};
    type Handle = isize;
    const TH32CS_SNAPPROCESS: u32 = 0x00000002;
    #[repr(C)]
    struct ProcessEntry32W {
        size: u32,
        usage: u32,
        process_id: u32,
        default_heap_id: usize,
        module_id: u32,
        thread_count: u32,
        parent_process_id: u32,
        base_priority: i32,
        flags: u32,
        image_name: [u16; 260],
    }
    #[link(name = "kernel32")]
    #[allow(clashing_extern_declarations)]
    extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
        fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
    }
    struct SnapshotHandle(Handle);
    impl Drop for SnapshotHandle {
        fn drop(&mut self) { unsafe { CloseHandle(self.0); } }
    }

    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == -1 { return Err(format!("CreateToolhelp32Snapshot failed with Windows error {}", unsafe { GetLastError() })); }
    let snapshot = SnapshotHandle(raw);
    let mut entry: ProcessEntry32W = unsafe { zeroed() };
    entry.size = size_of::<ProcessEntry32W>() as u32;
    if unsafe { Process32FirstW(snapshot.0, &mut entry) } == 0 {
        let error = unsafe { GetLastError() };
        if error == 18 { return Ok(Vec::new()); }
        return Err(format!("Process32FirstW failed with Windows error {error}"));
    }
    let mut processes = Vec::new();
    loop {
        let end = entry.image_name.iter().position(|unit| *unit == 0).unwrap_or(entry.image_name.len());
        let image_name = String::from_utf16_lossy(&entry.image_name[..end]);
        let identity = read_process_identity(entry.process_id).ok().flatten();
        let command_line = windows_process_command_line(entry.process_id).unwrap_or_default();
        let user_id = windows_process_owner(entry.process_id);
        let state = windows_process_state(entry.process_id);
        processes.push(OsProcess {
            process_id: entry.process_id,
            parent_process_id: entry.parent_process_id,
            process_group_id: None,
            user_id,
            state,
            image_name,
            command_line,
            identity,
        });
        entry.size = size_of::<ProcessEntry32W>() as u32;
        if unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 {
            let error = unsafe { GetLastError() };
            if error != 18 { return Err(format!("Process32NextW failed with Windows error {error}")); }
            break;
        }
    }
    Ok(processes)
}

#[cfg(windows)]
fn windows_process_command_line(process_id: u32) -> Option<String> {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    #[repr(C)]
    struct ProcessBasicInformation { exit_status: i32, peb_base_address: *mut c_void, affinity_mask: usize, base_priority: i32, unique_process_id: usize, inherited_from_unique_process_id: usize }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> isize;
        fn ReadProcessMemory(process: isize, address: *const c_void, buffer: *mut c_void, size: usize, read: *mut usize) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }
    #[link(name = "ntdll")]
    extern "system" { fn NtQueryInformationProcess(process: isize, class: u32, info: *mut c_void, length: u32, returned: *mut u32) -> i32; }
    let handle = unsafe { OpenProcess(0x0410, 0, process_id) };
    if handle == 0 { return None; }
    let read_memory = |address: usize, length: usize| -> Option<Vec<u8>> {
        let mut bytes = vec![0u8; length];
        let mut read = 0usize;
        let ok = unsafe { ReadProcessMemory(handle, address as *const c_void, bytes.as_mut_ptr() as *mut c_void, length, &mut read) };
        (ok != 0 && read == length).then_some(bytes)
    };
    let read_pointer = |address: usize, is_32_bit: bool| -> Option<usize> {
        let bytes = read_memory(address, if is_32_bit { 4 } else { 8 })?;
        Some(if is_32_bit { u32::from_le_bytes(bytes[..4].try_into().ok()?) as usize } else { u64::from_le_bytes(bytes[..8].try_into().ok()?) as usize })
    };
    let result = (|| {
        let mut wow64_peb = 0usize;
        let mut returned = 0u32;
        let wow64_status = unsafe { NtQueryInformationProcess(handle, 26, &mut wow64_peb as *mut usize as *mut c_void, size_of::<usize>() as u32, &mut returned) };
        let mut basic: ProcessBasicInformation = unsafe { zeroed() };
        let status = unsafe { NtQueryInformationProcess(handle, 0, &mut basic as *mut ProcessBasicInformation as *mut c_void, size_of::<ProcessBasicInformation>() as u32, &mut returned) };
        if status < 0 { return None; }
        let is_32_bit = cfg!(target_pointer_width = "32") || (wow64_status >= 0 && wow64_peb != 0);
        let peb = if is_32_bit && wow64_peb != 0 { wow64_peb } else { basic.peb_base_address as usize };
        if peb == 0 { return None; }
        let parameters = read_pointer(peb + if is_32_bit { 0x10 } else { 0x20 }, is_32_bit)?;
        if parameters == 0 { return None; }
        let command_line = parameters + if is_32_bit { 0x40 } else { 0x70 };
        let header = read_memory(command_line, if is_32_bit { 8 } else { 16 })?;
        let length = u16::from_le_bytes([header[0], header[1]]) as usize;
        let buffer_offset = if is_32_bit { 4 } else { 8 };
        let buffer = read_pointer(command_line + buffer_offset, is_32_bit)?;
        if length > 1024 * 1024 || length % 2 != 0 || (length != 0 && buffer == 0) { return None; }
        let bytes = if length == 0 { Vec::new() } else { read_memory(buffer, length)? };
        let units: Vec<u16> = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
        Some(String::from_utf16_lossy(&units))
    })();
    unsafe { CloseHandle(handle); }
    result
}

#[cfg(windows)]
fn windows_process_owner(process_id: u32) -> Option<String> {
    use std::ffi::c_void;
    #[repr(C)]
    struct SidAndAttributes { sid: *mut c_void, attributes: u32 }
    #[repr(C)]
    struct TokenUser { user: SidAndAttributes }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> isize;
        fn OpenProcessToken(process: isize, access: u32, token: *mut isize) -> i32;
        fn GetTokenInformation(token: isize, class: u32, information: *mut c_void, length: u32, returned: *mut u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }
    #[link(name = "advapi32")]
    extern "system" { fn ConvertSidToStringSidW(sid: *mut c_void, string: *mut *mut u16) -> i32; }
    let process = unsafe { OpenProcess(0x1000, 0, process_id) };
    if process == 0 { return None; }
    let mut token = 0isize;
    let opened = unsafe { OpenProcessToken(process, 0x0008, &mut token) };
    unsafe { CloseHandle(process); }
    if opened == 0 { return None; }
    let mut required = 0u32;
    unsafe { GetTokenInformation(token, 1, std::ptr::null_mut(), 0, &mut required); }
    if required < std::mem::size_of::<TokenUser>() as u32 { unsafe { CloseHandle(token); } return None; }
    let mut bytes = vec![0u8; required as usize];
    let ok = unsafe { GetTokenInformation(token, 1, bytes.as_mut_ptr() as *mut c_void, required, &mut required) };
    unsafe { CloseHandle(token); }
    if ok == 0 || bytes.len() < std::mem::size_of::<TokenUser>() { return None; }
    let user = unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const TokenUser) };
    if user.user.sid.is_null() { return None; }
    let mut sid_text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.user.sid, &mut sid_text) } == 0 || sid_text.is_null() { return None; }
    let mut length = 0usize;
    unsafe { while *sid_text.add(length) != 0 { length += 1; } }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_text, length) });
    unsafe { LocalFree(sid_text as *mut c_void); }
    Some(text)
}

#[cfg(windows)]
fn windows_process_state(process_id: u32) -> Option<String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> isize;
        fn GetExitCodeProcess(process: isize, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }
    let process = unsafe { OpenProcess(0x1000, 0, process_id) };
    if process == 0 { return None; }
    let mut exit_code = 0u32;
    let ok = unsafe { GetExitCodeProcess(process, &mut exit_code) };
    unsafe { CloseHandle(process); }
    if ok == 0 { return None; }
    Some(if exit_code == 259 { "Running" } else { "Exited" }.into())
}

#[cfg(target_os = "macos")]
fn system_process_snapshot() -> std::result::Result<Vec<OsProcess>, String> {
    mac_process_api::snapshot()
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
fn system_process_snapshot() -> std::result::Result<Vec<OsProcess>, String> {
    bsd_process_api::snapshot()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn system_process_snapshot() -> std::result::Result<Vec<OsProcess>, String> {
    let mut processes = Vec::new();
    let entries = std::fs::read_dir("/proc").map_err(|error| format!("cannot enumerate /proc process entries: {error}"))?;
    for entry in entries {
        let entry = match entry { Ok(entry) => entry, Err(_) => continue };
        let Some(pid_text) = entry.file_name().to_str().map(str::to_string) else { continue };
        let Ok(process_id) = pid_text.parse::<u32>() else { continue };
        let Some((identity, stat_name, parent_from_stat, process_group_id, state)) = (match proc_stat_identity(process_id) { Ok(info) => info, Err(_) => None }) else { continue };
        let status_path = format!("/proc/{process_id}/status");
        let status = match std::fs::read(status_path) { Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(), Err(_) => continue };
        let mut parent_process_id = Some(parent_from_stat);
        let mut image_name = None;
        let mut user_id = None;
        for line in status.lines() {
            if let Some(value) = line.strip_prefix("PPid:") { parent_process_id = value.trim().parse::<u32>().ok(); }
            else if let Some(value) = line.strip_prefix("Name:") { image_name = Some(value.trim().to_string()); }
            else if let Some(value) = line.strip_prefix("Uid:") { user_id = value.split_whitespace().next().and_then(|uid| uid.parse::<u32>().ok()).map(|uid| uid.to_string()); }
        }
        let Some(parent_process_id) = parent_process_id else { continue };
        let image_name = image_name.filter(|name| !name.is_empty()).unwrap_or(stat_name);
        let command_line = std::fs::read(format!("/proc/{process_id}/cmdline")).ok().map(|bytes| {
            String::from_utf8_lossy(&bytes).split('\0').filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" ")
        }).unwrap_or_default();
        processes.push(OsProcess { process_id, parent_process_id, process_group_id: Some(process_group_id), user_id, state: Some(state), image_name, command_line, identity: Some(identity) });
    }
    Ok(processes)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))))]
fn system_process_snapshot() -> std::result::Result<Vec<OsProcess>, String> {
    illumos_process_api::snapshot()
}

fn note_process_launch(root: &ProcessRoot, rows: &mut BTreeMap<u32, ProcessObservation>) {
    let now = now_iso();
    rows.insert(root.process_id, ProcessObservation {
        process_id: root.process_id,
        parent_process_id: root.parent_process_id,
        image_name: root.image_name.clone(),
        identity: root.identity.clone(),
        role: root.role.clone(),
        first_observed_at: now.clone(),
        last_observed_at: now,
        snapshot_count: 0,
    });
}

fn observe_process_tree(roots: &[ProcessRoot], rows: &mut BTreeMap<u32, ProcessObservation>, snapshots: &mut u64) -> std::result::Result<(), String> {
    if roots.is_empty() { return Ok(()); }
    let processes = system_process_snapshot()?;
    *snapshots = (*snapshots).saturating_add(1);
    let by_pid: BTreeMap<u32, &OsProcess> = processes.iter().map(|process| (process.process_id, process)).collect();
    let root_by_pid: BTreeMap<u32, &ProcessRoot> = roots.iter().map(|root| (root.process_id, root)).collect();
    let mut descendants: BTreeSet<u32> = roots.iter().map(|root| root.process_id).collect();
    loop {
        let before = descendants.len();
        for process in &processes {
            if descendants.contains(&process.parent_process_id) { descendants.insert(process.process_id); }
        }
        if descendants.len() == before { break; }
    }
    let now = now_iso();
    for process_id in descendants {
        let Some(process) = by_pid.get(&process_id).copied() else { continue };
        let parent_process_id = process.parent_process_id;
        let image_name = process.image_name.clone();
        let role = root_by_pid.get(&process_id).map(|root| root.role.clone()).unwrap_or_else(|| "descendant-process".into());
        match rows.get_mut(&process_id) {
            Some(row) if row.parent_process_id == parent_process_id && row.image_name == image_name && (process.identity.is_none() || row.identity == process.identity) && row.role == role => {
                row.last_observed_at = now.clone();
                row.snapshot_count = row.snapshot_count.saturating_add(1);
                if process.identity.is_some() { row.identity = process.identity.clone(); }
            }
            _ => {
                rows.insert(process_id, ProcessObservation {
                    process_id,
                    parent_process_id,
                    image_name,
                    identity: process.identity.clone(),
                    role,
                    first_observed_at: now.clone(),
                    last_observed_at: now.clone(),
                    snapshot_count: 1,
                });
            }
        }
    }
    Ok(())
}

fn process_rows(rows: &BTreeMap<u32, ProcessObservation>) -> Vec<Json> {
    rows.values().map(|row| json_obj(vec![
        ("process_id", json_num(row.process_id)),
        ("parent_process_id", json_num(row.parent_process_id)),
        ("image_name", json_string(&row.image_name)),
        ("role", json_string(&row.role)),
        ("presence_source", json_string(if row.snapshot_count > 0 { "os-process-snapshot" } else { "process-launch-returned" })),
        ("first_observed_at", json_string(&row.first_observed_at)),
        ("last_observed_at", json_string(&row.last_observed_at)),
        ("snapshot_count", json_num(row.snapshot_count)),
    ])).collect()
}

fn reserve_loopback_ports() -> std::result::Result<(u16, u16), String> {
    let debug_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|error| format!("cannot reserve a loopback debug port: {error}"))?;
    let inspector_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|error| format!("cannot reserve a loopback Node inspector port: {error}"))?;
    let debug_port = debug_listener.local_addr().map_err(|error| error.to_string())?.port();
    let inspector_port = inspector_listener.local_addr().map_err(|error| error.to_string())?.port();
    drop(inspector_listener);
    drop(debug_listener);
    Ok((debug_port, inspector_port))
}

fn node_inspector_link(endpoint: &str, process_id: u32, timeout: u64, deadline: Instant) -> Option<crate::cdp_client::DebugLink> {
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now()).as_millis().max(1).min(u64::MAX as u128) as u64;
        let probe_timeout = timeout.min(remaining).max(1);
        if let Ok(targets) = crate::cdp_client::list_debug_targets(endpoint, probe_timeout.min(500).max(1)) {
            for target in targets.iter().filter(|target| matches!(target.kind.as_str(), "node" | "page")) {
                let remaining = deadline.saturating_duration_since(Instant::now()).as_millis().max(1).min(u64::MAX as u128) as u64;
                let probe_timeout = timeout.min(remaining).max(1);
                let Ok(mut link) = crate::cdp_client::connect_debug(&target.websocket, probe_timeout) else { continue };
                if link.request("Runtime.enable", &json_obj(Vec::new()), probe_timeout).is_err() { continue; }
                let identity = link.request("Runtime.evaluate", &json_obj(vec![
                    ("expression", json_string("JSON.stringify({pid:process.pid,electronVersion:process.versions.electron||null})")),
                    ("returnByValue", Bool(true)),
                ]), probe_timeout);
                let Ok(identity) = identity else { continue };
                let Some(encoded) = get(get(&identity, "result"), "value").text().ok() else { continue };
                let Ok(identity) = crate::cdp_client::parse_json(encoded) else { continue };
                if number(get(&identity, "pid")) == Some(process_id as u64) && get(&identity, "electronVersion").text().is_ok() { return Some(link); }
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    None
}

fn read_active_application_state(link: &mut crate::cdp_client::DebugLink, timeout: u64) -> std::result::Result<Json, String> {
    let expression = r#"JSON.stringify((()=>{const e=require('electron'),a=e.app;const ws=e.BrowserWindow.getAllWindows().map(w=>({window_id:'window:'+String(w.id),web_contents_id:'webContents:'+String(w.webContents.id),url:w.webContents.getURL(),title:w.webContents.getTitle(),visible:w.isDestroyed()?null:w.isVisible(),destroyed:w.isDestroyed()}));return{electron_version:process.versions.electron||null,windows:ws,processes:a.getAppMetrics().map(m=>({pid:m.pid,type:m.type,name:m.name||null,service_name:m.serviceName||null})),hook:typeof globalThis.__reaElectronActiveSnapshot==='function'?globalThis.__reaElectronActiveSnapshot():null}})())"#;
    let response = link.request("Runtime.evaluate", &json_obj(vec![("expression", json_string(expression)), ("returnByValue", Bool(true))]), timeout)
        .map_err(|error| format!("Cannot read the Electron application snapshot: {error}"))?;
    if get(&response, "exceptionDetails") != &Null { return Err("Electron application snapshot evaluation raised an exception".into()); }
    let encoded = get(get(&response, "result"), "value").text().map_err(|_| "Electron application snapshot returned no serialized value")?;
    crate::cdp_client::parse_json(encoded).map_err(|error| format!("Cannot parse the Electron application snapshot: {error}"))
}

fn watch_single_instance_lock_refusal(link: &mut crate::cdp_client::DebugLink, timeout: u64) -> std::result::Result<(), String> {
    // The hook sets the snapshot flag and resolves this promise synchronously
    // when the lock is refused. Polling it keeps the sync capture path
    // cancellable without sharing the inspector socket with the renderer.
    let expression = "(()=>{const refusal=globalThis.__reaElectronSingleInstanceLockRefusal;return refusal instanceof Promise&&globalThis.__reaElectronActiveSnapshot?.().single_instance_lock_refused===true})()";
    let response = link.request("Runtime.evaluate", &json_obj(vec![
        ("expression", json_string(expression)),
        ("returnByValue", Bool(true)),
    ]), timeout.max(1)).map_err(|error| format!("Cannot watch Electron single-instance-lock refusal: {error}"))?;
    if get(&response, "exceptionDetails") != &Null {
        return Err("Electron single-instance-lock refusal watcher raised an exception".into());
    }
    if get(get(&response, "result"), "value") == &Bool(true) {
        Err(scenario::handed_off_instance_error())
    } else {
        Ok(())
    }
}

fn wait_for_application_ready(link: &mut crate::cdp_client::DebugLink, child: &mut OwnedScenarioChild, deadline: Instant, timeout: u64) -> std::result::Result<Json, String> {
    let expression = "(()=>{try{const a=require('electron').app;if(globalThis.__reaElectronActiveSnapshot?.().single_instance_lock_refused===true)return 'refused';return !!a&&a.isReady()?'ready':'waiting'}catch(_){return 'waiting'}})()";
    loop {
        if let Some(status) = child.child.try_wait().map_err(|error| format!("capture_electron_scenario: cannot inspect launched process: {error}"))? {
            return Err(format!("capture_electron_scenario: selected executable exited before Electron became ready (status {status})"));
        }
        if let Ok(response) = link.request("Runtime.evaluate", &json_obj(vec![("expression", json_string(expression)), ("returnByValue", Bool(true))]), timeout.min(500).max(1)) {
            if get(get(&response, "result"), "value").text().ok() == Some("refused") {
                return Err(scenario::handed_off_instance_error());
            }
            if get(get(&response, "result"), "value").text().ok() == Some("ready") {
                return read_active_application_state(link, timeout);
            }
        }
        if Instant::now() >= deadline {
            return Err("capture_electron_scenario: Electron did not become ready within the 60-second startup deadline".into());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_window_state(link: &mut crate::cdp_client::DebugLink, child: &mut OwnedScenarioChild, window_index: usize, timeout: u64) -> std::result::Result<Json, String> {
    loop {
        if let Some(status) = child.child.try_wait().map_err(|error| format!("capture_electron_scenario: cannot inspect launched process: {error}"))? {
            return Err(format!("capture_electron_scenario: selected application exited while waiting for window {window_index} (status {status})"));
        }
        let state = read_active_application_state(link, timeout)?;
        scenario::reject_handed_off_instance(&state)?;
        if get(&state, "windows").array().map(|windows| window_index < windows.len()).unwrap_or(false) { return Ok(state); }
        thread::sleep(Duration::from_millis(25));
    }
}

fn window_page_target(endpoint: &str, windows: &[Json], window: &Json, window_index: usize, timeout: u64, link: &mut crate::cdp_client::DebugLink, child: &mut OwnedScenarioChild) -> std::result::Result<crate::cdp_client::DebugTarget, String> {
    loop {
        watch_single_instance_lock_refusal(link, timeout)?;
        if let Some(status) = child.child.try_wait().map_err(|error| format!("capture_electron_scenario: cannot inspect launched process: {error}"))? {
            return Err(format!("capture_electron_scenario: selected application exited while waiting for renderer page (status {status})"));
        }
        if let Ok(targets) = crate::cdp_client::list_debug_targets(endpoint, timeout.min(500).max(1)) {
            let pages: Vec<_> = targets.iter().filter(|target| target.kind == "page").collect();
            let url = get(window, "url").text().unwrap_or("");
            let title = get(window, "title").text().unwrap_or("");
            let occurrence = windows.iter().take(window_index + 1).filter(|item| get(item, "url").text().ok() == Some(url) && get(item, "title").text().ok() == Some(title)).count().saturating_sub(1);
            if let Some(target) = pages.iter().filter(|target| target.url == url && target.title == title).nth(occurrence) { return Ok((*target).clone()); }
            if let Some(target) = pages.get(window_index) { return Ok((**target).clone()); }
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn click_actionable(link: &mut crate::cdp_client::DebugLink, selector: &str, timeout: u64, inspector: &mut crate::cdp_client::DebugLink, child: &mut OwnedScenarioChild) -> std::result::Result<(), String> {
    let expression = format!(r#"(()=>{{const s={};let a=[];try{{if(s.startsWith('css='))a=Array.from(document.querySelectorAll(s.slice(4)));else if(s.startsWith('xpath=')){{const r=document.evaluate(s.slice(6),document,null,XPathResult.ORDERED_NODE_SNAPSHOT_TYPE,null);for(let i=0;i<r.snapshotLength;i++)a.push(r.snapshotItem(i))}}else if(s.startsWith('text=')){{const q=s.slice(5).trim();a=Array.from(document.querySelectorAll('body *')).filter(e=>e.children.length===0&&e.textContent.trim().includes(q))}}else a=Array.from(document.querySelectorAll(s))}}catch(e){{return JSON.stringify({{state:'invalid',message:String(e)}})}}if(a.length===0)return JSON.stringify({{state:'missing'}});if(a.length!==1)return JSON.stringify({{state:'multiple',count:a.length}});const e=a[0];e.scrollIntoView({{block:'center',inline:'center',behavior:'instant'}});const r=e.getBoundingClientRect(),c=getComputedStyle(e),x=r.left+r.width/2,y=r.top+r.height/2;const hit=document.elementFromPoint(x,y);const visible=r.width>0&&r.height>0&&c.display!=='none'&&c.visibility!=='hidden'&&Number(c.opacity)>0&&(typeof e.checkVisibility!=='function'||e.checkVisibility({{checkOpacity:true,checkVisibilityCSS:true}}));const enabled=!(e.matches(':disabled')||e.getAttribute('aria-disabled')==='true'||e.closest('[inert]'));const receives=!!hit&&(hit===e||e.contains(hit));return JSON.stringify({{state:visible&&enabled&&receives?'ready':'waiting',x,y}})}})()"#, json_string(selector).string());
    let mut previous: Option<(f64, f64)> = None;
    loop {
        watch_single_instance_lock_refusal(inspector, timeout)?;
        if let Some(status) = child.child.try_wait().map_err(|error| format!("capture_electron_scenario: cannot inspect launched process: {error}"))? {
            return Err(format!("capture_electron_scenario: selected application exited while waiting for actionable selector (status {status})"));
        }
        let response = link.request("Runtime.evaluate", &json_obj(vec![("expression", json_string(&expression)), ("returnByValue", Bool(true))]), timeout)
            .map_err(|error| format!("Playwright-style click action failed: {error}"))?;
        if get(&response, "exceptionDetails") != &Null { return Err("Playwright-style click selector evaluation raised an exception".into()); }
        let encoded = get(get(&response, "result"), "value").text().map_err(|_| "Playwright-style click action returned no state")?;
        let result = crate::cdp_client::parse_json(encoded).map_err(|error| format!("Cannot parse click action state: {error}"))?;
        match get(&result, "state").text().unwrap_or("") {
            "multiple" => return Err(format!("Playwright locator click requires exactly one matching element; the selector matched {} elements", number(get(&result, "count")).unwrap_or(0))),
            "invalid" => return Err(format!("Invalid click selector: {}", get(&result, "message").text().unwrap_or("selector evaluation failed"))),
            "ready" => {
                let (Some(Num(x)), Some(Num(y))) = (Some(get(&result, "x")), Some(get(&result, "y"))) else { thread::sleep(Duration::from_millis(50)); continue };
                let (Some(x), Some(y)) = (x.parse::<f64>().ok(), y.parse::<f64>().ok()) else { thread::sleep(Duration::from_millis(50)); continue };
                if let Some((last_x, last_y)) = previous {
                    if (x-last_x).abs() < 0.5 && (y-last_y).abs() < 0.5 {
                        watch_single_instance_lock_refusal(inspector, timeout)?;
                        cdp_request(link, "Input.dispatchMouseEvent", json_obj(vec![("type", json_string("mouseMoved")), ("x", Num(x.to_string())), ("y", Num(y.to_string()))]), timeout)?;
                        watch_single_instance_lock_refusal(inspector, timeout)?;
                        cdp_request(link, "Input.dispatchMouseEvent", json_obj(vec![("type", json_string("mousePressed")), ("x", Num(x.to_string())), ("y", Num(y.to_string())), ("button", json_string("left")), ("clickCount", json_num(1))]), timeout)?;
                        cdp_request(link, "Input.dispatchMouseEvent", json_obj(vec![("type", json_string("mouseReleased")), ("x", Num(x.to_string())), ("y", Num(y.to_string())), ("button", json_string("left")), ("clickCount", json_num(1))]), timeout)?;
                        watch_single_instance_lock_refusal(inspector, timeout)?;
                        return Ok(());
                    }
                }
                previous = Some((x, y));
            }
            _ => previous = None,
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn send_deep_link(link: &mut crate::cdp_client::DebugLink, delivery: &str, url: &str, timeout: u64) -> std::result::Result<(), String> {
    let event = if delivery == "open-url" { "open-url" } else { "second-instance" };
    let expression = if delivery == "open-url" {
        format!("(()=>{{const e={{preventDefault(){{}}}};require('electron').app.emit('open-url',e,{})}})()", json_string(url).string())
    } else {
        format!("(()=>require('electron').app.emit('second-instance',{{}},[{}],'',{{}}))()", json_string(url).string())
    };
    let response = link.request("Runtime.evaluate", &json_obj(vec![("expression", json_string(&expression)), ("returnByValue", Bool(true)), ("awaitPromise", Bool(true))]), timeout)
        .map_err(|error| format!("Could not deliver {event} to the running Electron instance: {error}"))?;
    if get(&response, "exceptionDetails") != &Null { return Err(format!("The running Electron instance raised an exception while receiving {event}")); }
    Ok(())
}
