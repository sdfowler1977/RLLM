use super::*;
use std::collections::BTreeMap;
use std::{
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    sync::{Arc, Mutex, OnceLock, Weak},
    time::{Duration, Instant},
};
#[cfg(unix)]
use std::os::unix::{io::AsRawFd, process::CommandExt};
static CANCEL: AtomicBool = AtomicBool::new(false);
/// UI/host stop mirrored from desktop `CANCEL` (window, MCP, task_host) so
/// `runtime_loop` can observe Cancel on every build that links this module,
/// including Android/headless where the desktop static does not exist.
static HOST_STOP: AtomicBool = AtomicBool::new(false);
// A new worker may reset the legacy flag; it cannot revive an older owner.
static CANCEL_GENERATION: AtomicU64 = AtomicU64::new(0);
const SCOPED_BIT:u64=1<<63;
static SCOPED_SERIAL:AtomicU64=AtomicU64::new(SCOPED_BIT);
static SCOPES:OnceLock<Mutex<BTreeMap<u64,Weak<AtomicBool>>>>=OnceLock::new();
fn scopes()->&'static Mutex<BTreeMap<u64,Weak<AtomicBool>>>{SCOPES.get_or_init(||Mutex::new(BTreeMap::new()))}
pub(crate) fn scoped_token(token:u64)->bool{token!=u64::MAX&&token&SCOPED_BIT!=0}
/// An independent read operation never cancels or resets another operation.
pub(crate) struct CancellationScope{token:u64,_flag:Arc<AtomicBool>}
impl CancellationScope{
 pub(crate) fn new(flag:Arc<AtomicBool>)->Result<Self>{
  let mut held=scopes().lock().map_err(|_|"Operation cancellation unavailable")?;
  held.retain(|_,v|v.strong_count()>0);
  if held.len()>=64{return Err("Concurrent operation capacity reached".into());}
  let token=SCOPED_SERIAL.try_update(Ordering::SeqCst,Ordering::SeqCst,|v|v.checked_add(1).filter(|n|*n<u64::MAX)).map_err(|_|"Operation identity capacity reached")?;
  held.insert(token,Arc::downgrade(&flag));Ok(Self{token,_flag:flag})
 }
 pub(crate) fn token(&self)->u64{self.token}
}
impl Drop for CancellationScope{fn drop(&mut self){if let Ok(mut held)=scopes().lock(){held.remove(&self.token);}}}
pub fn cancellation_token() -> u64 { CANCEL_GENERATION.load(Ordering::SeqCst) }
pub fn token_cancelled(token:u64) -> bool {
    if scoped_token(token){return scopes().lock().ok().and_then(|held|held.get(&token).and_then(Weak::upgrade)).map(|flag|flag.load(Ordering::SeqCst)).unwrap_or(true);}
    token==u64::MAX || CANCEL_GENERATION.load(Ordering::SeqCst)!=token || cancelled()
}
#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
}
#[cfg(unix)]
struct Group(i32);
#[cfg(unix)]
impl Drop for Group {
    fn drop(&mut self) {
        unsafe {
            kill(-self.0, 9);
        }
    }
}
#[cfg(test)]
thread_local! {
    // The process-wide flag is the product signal. Parallel tests each set it,
    // so a test thread keeps its own view and does not observe another test's cancel.
    static CANCEL_LOCAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    // Cross-thread stop for workshop-poll tests: the poll thread installs an
    // Arc, a helper thread stores true into it. Isolated from other tests.
    static TEST_STOP: std::cell::RefCell<Option<std::sync::Arc<AtomicBool>>> =
        const { std::cell::RefCell::new(None) };
}
/// Mirror desktop UI/host Cancel into a flag visible from lib.rs builds.
pub fn set_host_stop(stop: bool) {
    HOST_STOP.store(stop, Ordering::SeqCst);
}
pub fn host_stopped() -> bool {
    HOST_STOP.load(Ordering::SeqCst)
}
/// True when the user cancel path, mirrored desktop Cancel, or a test stop flag is set.
pub fn stop_requested() -> bool {
    if cancelled() {
        return true;
    }
    #[cfg(test)]
    {
        // Ignore process-wide HOST_STOP in tests (parallel suites share the process).
        // Cross-thread poll stops use install_test_stop_flag instead.
        return TEST_STOP.with(|slot| {
            slot.borrow()
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
        });
    }
    #[cfg(not(test))]
    {
        host_stopped()
    }
}
pub fn reset() {
    CANCEL.store(false, Ordering::SeqCst);
    HOST_STOP.store(false, Ordering::SeqCst);
    #[cfg(test)]
    {
        CANCEL_LOCAL.with(|slot| slot.set(false));
        TEST_STOP.with(|slot| *slot.borrow_mut() = None);
    }
}
pub fn cancelled() -> bool {
    #[cfg(test)]
    { return CANCEL_LOCAL.with(|slot| slot.get()); }
    #[cfg(not(test))]
    { CANCEL.load(Ordering::SeqCst) }
}
pub fn cancel() {
    let _=CANCEL_GENERATION.try_update(Ordering::SeqCst,Ordering::SeqCst,|n|Some(if n<SCOPED_BIT-1{n+1}else{u64::MAX}));
    CANCEL.store(true, Ordering::SeqCst);
    HOST_STOP.store(true, Ordering::SeqCst);
    #[cfg(test)]
    CANCEL_LOCAL.with(|slot| slot.set(true));
}
#[cfg(test)]
pub(crate) fn clear_thread_cancel() {
    CANCEL_LOCAL.with(|slot| slot.set(false));
}
#[cfg(test)]
pub(crate) fn install_test_stop_flag(flag: std::sync::Arc<AtomicBool>) {
    TEST_STOP.with(|slot| *slot.borrow_mut() = Some(flag));
}
#[cfg(test)]
pub(crate) fn clear_test_stop_flag() {
    TEST_STOP.with(|slot| *slot.borrow_mut() = None);
}
const PROCESS_IDLE: Duration = Duration::from_secs(120);
const SCRIPT_CAPTURE: usize = 32 * 1024 * 1024;
const CHILD_CAPTURE: usize = 65536;

struct Capture {
    bytes: Vec<u8>,
    limit: usize,
    truncated: bool,
}

impl Capture {
    fn new(limit: usize) -> Self { Self { bytes: Vec::new(), limit, truncated: false } }
    fn push(&mut self, chunk: &[u8]) -> bool {
        if chunk.is_empty() { return false; }
        if self.bytes.len() >= self.limit {
            self.truncated = true;
            return true;
        }
        let room = self.limit - self.bytes.len();
        let take = chunk.len().min(room);
        self.bytes.extend_from_slice(&chunk[..take]);
        if take < chunk.len() { self.truncated = true; }
        true
    }
}

fn drain(input: &mut impl Read, out: &mut Capture) -> Result<bool> {
    let mut buffer = [0; 4096];
    let mut grew = false;
    // Yield back to the deadline/cancellation checks even for continuously ready pipes.
    for _ in 0..32 {
        match input.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => grew |= out.push(&buffer[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(grew)
}

fn idle_stop(program: &str) -> String {
    format!("{program} produced no output for two minutes and was stopped. The command was still running.")
}

#[cfg(unix)]
pub fn run(v: &Json) -> Result<Json> {
    CANCEL.store(false, Ordering::SeqCst);
    HOST_STOP.store(false, Ordering::SeqCst);
    let source = field(v, "source")?;
    if source.len() > 128 * 1024 {
        return Err("Shell program exceeds 128 KiB".into());
    }
    let check = v.get("check")? == &Bool(true);
    let mut command = Command::new("/system/bin/sh");
    command
        .arg(if check { "-n" } else { "-s" })
        .process_group(0)
        .env_clear()
        .env("PATH", "/system/bin")
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| format!("System shell unavailable: {e}"))?;
    let _group = Group(child.id() as i32);
    let mut stdin = child.stdin.take().unwrap();
    let source = source.to_string();
    let writer = std::thread::spawn(move || stdin.write_all(source.as_bytes()));
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
        let flags = unsafe { fcntl(fd, 3) };
        if flags < 0 || unsafe { fcntl(fd, 4, flags | 2048) } < 0 {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Unable to configure bounded output".into());
        }
    }
    let mut out = Capture::new(SCRIPT_CAPTURE);
    let mut err = Capture::new(SCRIPT_CAPTURE);
    let start = Instant::now();
    let mut last_output = Instant::now();
    let status = loop {
        let grew_out = drain(&mut stdout, &mut out)?;
        let grew_err = drain(&mut stderr, &mut err)?;
        let grew = grew_out || grew_err;
        if grew { last_output = Instant::now(); }
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if CANCEL.load(Ordering::SeqCst) || start.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Program cancelled or exceeded its 30-second limit".into());
        }
        if last_output.elapsed() >= PROCESS_IDLE {
            let _ = child.kill();
            let _ = child.wait();
            return Err(idle_stop("script"));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(_group);
    let _ = drain(&mut stdout, &mut out);
    let _ = drain(&mut stderr, &mut err);
    drop(writer);
    let note = if out.truncated || err.truncated { "\nOutput capture stopped at 32 MiB." } else { "" };
    Ok(s(&format!(
        "{}: exit {}\n{}\n{}{note}",
        if check { "Syntax check" } else { "Execution" },
        status
            .code()
            .map(|c| c.to_string())
            .unwrap_or("signal".into()),
        String::from_utf8_lossy(&out.bytes),
        String::from_utf8_lossy(&err.bytes)
    )))
}

pub(super) struct BoundedOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

/// Run one child in its own process group and stop it when the time limit or cancellation hits.
/// The caller keeps any bytes it needs; this function does not remove files.
#[cfg(unix)]
pub(super) fn bounded_process(
    program: &str,
    args: &[String],
    cwd: &Path,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<BoundedOutput> {
    if timeout.is_zero() || timeout > Duration::from_secs(900) {
        return Err("Child process limit must be from 1 millisecond through 900 seconds".into());
    }
    let mut command = Command::new(program);
    command
        .args(args)
        .process_group(0)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::application::shell_env::strip_child(&mut command);
    let mut child = command
        .spawn()
        .map_err(|e| format!("Cannot start {program}: {e}"))?;
    let group = Group(child.id() as i32);
    let mut stdout = child.stdout.take().ok_or("Child output is unavailable")?;
    let mut stderr = child.stderr.take().ok_or("Child error output is unavailable")?;
    for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
        let flags = unsafe { fcntl(fd, 3) };
        if flags < 0 || unsafe { fcntl(fd, 4, flags | 2048) } < 0 {
            let _ = child.kill();
            let _ = child.wait();
            drop(group);
            return Err("Unable to configure bounded output".into());
        }
    }
    let mut out = Capture::new(CHILD_CAPTURE);
    let mut err = Capture::new(CHILD_CAPTURE);
    let start = Instant::now();
    let mut last_output = Instant::now();
    let status = loop {
        let grew_out = drain(&mut stdout, &mut out)?;
        let grew_err = drain(&mut stderr, &mut err)?;
        let grew = grew_out || grew_err;
        if grew { last_output = Instant::now(); }
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if cancelled() || start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            drop(group);
            return Err("Child process exceeded its time limit or was cancelled".into());
        }
        if last_output.elapsed() >= PROCESS_IDLE {
            let _ = child.kill();
            let _ = child.wait();
            drop(group);
            return Err(idle_stop(program));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(group);
    let _ = drain(&mut stdout, &mut out);
    let _ = drain(&mut stderr, &mut err);
    Ok(BoundedOutput {
        code: status.code(),
        stdout: String::from_utf8_lossy(&out.bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err.bytes).into_owned(),
        truncated: out.truncated || err.truncated,
    })
}

#[cfg(windows)]
struct PipeCapture {
    bytes: Vec<u8>,
    truncated: bool,
    seen: u64,
}

#[cfg(windows)]
fn capture_pipe(mut input: impl Read, slot: Arc<Mutex<PipeCapture>>, limit: usize) {
    let mut buffer = [0u8; 4096];
    loop {
        match input.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if let Ok(mut held) = slot.lock() {
                    held.seen = held.seen.saturating_add(n as u64);
                    let room = limit.saturating_sub(held.bytes.len());
                    if n > room { held.truncated = true; }
                    let retain = n.min(room);
                    if retain > 0 { held.bytes.extend_from_slice(&buffer[..retain]); }
                }
            }
        }
    }
}

/// One Windows child in a job so a timeout stops that child. The job is
/// assigned immediately after the process starts.
#[cfg(windows)]
pub(super) fn spawn_bounded(program: &str, mut command: Command, timeout: Duration, cancelled: &dyn Fn() -> bool, capture_limit: usize) -> Result<BoundedOutput> {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct BasicLimit {
        per_process: i64,
        per_job: i64,
        limit_flags: u32,
        min_ws: usize,
        max_ws: usize,
        active_process: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }
    unsafe extern "system" {
        fn CreateJobObjectW(attrs: *const u8, name: *const u16) -> isize;
        fn SetInformationJobObject(job: isize, class: i32, info: *const u8, len: u32) -> i32;
        fn AssignProcessToJobObject(job: isize, process: isize) -> i32;
        fn TerminateJobObject(job: isize, code: u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job == 0 {
        return Err(format!("Cannot start {program}: process job unavailable"));
    }
    let info = BasicLimit {
        per_process: 0,
        per_job: 0,
        limit_flags: 0x2000,
        min_ws: 0,
        max_ws: 0,
        active_process: 0,
        affinity: 0,
        priority_class: 0,
        scheduling_class: 0,
    };
    if unsafe { SetInformationJobObject(job, 2, &info as *const BasicLimit as *const u8, std::mem::size_of::<BasicLimit>() as u32) } == 0 {
        unsafe { CloseHandle(job); }
        return Err(format!("Cannot start {program}: process job unavailable"));
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            unsafe { CloseHandle(job); }
            return Err(format!("Cannot start {program}: {error}"));
        }
    };
    if unsafe { AssignProcessToJobObject(job, child.as_raw_handle() as isize) } == 0 {
        let _ = child.kill();
        let _ = child.wait();
        unsafe { CloseHandle(job); }
        return Err(format!("Cannot start {program}: process job unavailable"));
    }
    let stdout = child.stdout.take().ok_or("Child output is unavailable")?;
    let stderr = child.stderr.take().ok_or("Child error output is unavailable")?;
    let fresh = || Arc::new(Mutex::new(PipeCapture { bytes: Vec::new(), truncated: false, seen: 0 }));
    let out = fresh();
    let err = fresh();
    let out_slot = Arc::clone(&out);
    let err_slot = Arc::clone(&err);
    let out_limit = capture_limit;
    let err_limit = capture_limit;
    let out_thread = std::thread::spawn(move || capture_pipe(stdout, out_slot, out_limit));
    let err_thread = std::thread::spawn(move || capture_pipe(stderr, err_slot, err_limit));
    let start = Instant::now();
    let mut last_output = Instant::now();
    let mut seen = 0u64;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|error| error.to_string())? {
            break status;
        }
        let current = out.lock().map(|held| held.seen).unwrap_or(0).saturating_add(err.lock().map(|held| held.seen).unwrap_or(0));
        if current != seen {
            seen = current;
            last_output = Instant::now();
        }
        if cancelled() || start.elapsed() > timeout {
            unsafe { TerminateJobObject(job, 1); }
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_thread.join();
            let _ = err_thread.join();
            unsafe { CloseHandle(job); }
            return Err("Child process exceeded its time limit or was cancelled".into());
        }
        if last_output.elapsed() >= PROCESS_IDLE {
            unsafe { TerminateJobObject(job, 1); }
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_thread.join();
            let _ = err_thread.join();
            unsafe { CloseHandle(job); }
            return Err(idle_stop(program));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let _ = out_thread.join();
    let _ = err_thread.join();
    unsafe { CloseHandle(job); }
    let stdout = out.lock().map(|held| held.bytes.clone()).unwrap_or_default();
    let stderr = err.lock().map(|held| held.bytes.clone()).unwrap_or_default();
    let truncated = out.lock().map(|held| held.truncated).unwrap_or(false) || err.lock().map(|held| held.truncated).unwrap_or(false);
    Ok(BoundedOutput {
        code: status.code(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        truncated,
    })
}

#[cfg(windows)]
pub fn run(v: &Json) -> Result<Json> {
    let source = field(v, "source")?;
    if source.len() > 128 * 1024 {
        return Err("Shell program exceeds 128 KiB".into());
    }
    let check = v.get("check")? == &Bool(true);
    if check {
        return Err("The Windows command processor has no separate syntax-check mode".into());
    }
    let system = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let command_path = Path::new(&system).join("System32").join("cmd.exe");
    let directory = std::env::temp_dir().join("rllm-shell");
    std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    let script = directory.join(format!("script-{}-{}.cmd", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|value| value.as_nanos()).unwrap_or(0)));
    std::fs::write(&script, source.as_bytes()).map_err(|error| error.to_string())?;
    let mut command = Command::new(&command_path);
    command
        .arg("/d")
        .arg("/s")
        .arg("/c")
        .arg(&script)
        .env_clear()
        .env("SystemRoot", &system)
        .env("PATH", Path::new(&system).join("System32"))
        .current_dir(&directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = spawn_bounded("cmd.exe", command, Duration::from_secs(30), &cancelled, SCRIPT_CAPTURE)?;
    let _ = std::fs::remove_file(&script);
    let note = if output.truncated { "\nOutput capture stopped at 32 MiB." } else { "" };
    Ok(s(&format!(
        "Execution: exit {}\n{}\n{}{note}",
        output.code.map(|code| code.to_string()).unwrap_or_else(|| "signal".into()),
        output.stdout,
        output.stderr
    )))
}

#[cfg(windows)]
pub(super) fn bounded_process(
    program: &str,
    args: &[String],
    cwd: &Path,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<BoundedOutput> {
    if timeout.is_zero() || timeout > Duration::from_secs(900) {
        return Err("Child process limit must be from 1 millisecond through 900 seconds".into());
    }
    let mut command = Command::new(program);
    command.args(args).current_dir(cwd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    crate::application::shell_env::strip_child(&mut command);
    spawn_bounded(program, command, timeout, cancelled, CHILD_CAPTURE)
}

/// Replace this process with the successor image. Returns only when exec fails.
pub(super) fn exec_replace(program: &Path, args: &[String], cwd: &Path, env: &[(&str, &str)]) -> Result<()> {
    let mut command = Command::new(program);
    command.args(args).current_dir(cwd);
    for (key, value) in env {
        command.env(key, value);
    }
    #[cfg(unix)]
    {
        let error = command.exec();
        return Err(format!("Successor exec failed: {error}"));
    }
    #[cfg(windows)]
    {
        let mut child = command.spawn().map_err(|error| format!("Successor exec failed: {error}"))?;
        let status = child.wait().map_err(|error| format!("Successor exec failed: {error}"))?;
        std::process::exit(status.code().unwrap_or(1));
    }
}
