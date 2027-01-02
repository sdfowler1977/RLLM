use super::*;
use std::collections::BTreeMap;
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    sync::{Arc, Mutex, OnceLock, Weak},
    time::{Duration, Instant},
};
#[cfg(unix)]
use std::os::unix::{io::AsRawFd, process::CommandExt};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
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
            {
        host_stopped()
    }
}
pub fn reset() {
    CANCEL.store(false, Ordering::SeqCst);
    HOST_STOP.store(false, Ordering::SeqCst);
    }
pub fn cancelled() -> bool {
            { CANCEL.load(Ordering::SeqCst) }
}
pub fn cancel() {
    let _=CANCEL_GENERATION.try_update(Ordering::SeqCst,Ordering::SeqCst,|n|Some(if n<SCOPED_BIT-1{n+1}else{u64::MAX}));
    CANCEL.store(true, Ordering::SeqCst);
    HOST_STOP.store(true, Ordering::SeqCst);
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
    idle_stop_output(program, b"", b"")
}

fn idle_stop_output(program: &str, stdout: &[u8], stderr: &[u8]) -> String {
    let mut message = format!("{program} produced no output for two minutes and was stopped. The command was still running.");
    let stdout = String::from_utf8_lossy(stdout);
    let stderr = String::from_utf8_lossy(stderr);
    if stdout.is_empty() && stderr.is_empty() {
        message.push_str(" stdout: (empty) stderr: (empty)");
    } else {
        if !stdout.is_empty() {
            message.push_str(" stdout: ");
            message.push_str(&stdout);
        }
        if !stderr.is_empty() {
            message.push_str(" stderr: ");
            message.push_str(&stderr);
        }
    }
    message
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
    let shell_bin = if cfg!(target_os = "android") { "/system/bin/sh" } else { "/bin/sh" };
    let shell_path = if cfg!(target_os = "android") { "/system/bin" } else { "/usr/local/bin:/usr/bin:/bin" };
    let mut command = Command::new(shell_bin);
    command
        .arg(if check { "-n" } else { "-s" })
        .process_group(0)
        .env_clear()
        .env("PATH", shell_path)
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
            return Err(idle_stop_output("script", &out.bytes, &err.bytes));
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
fn spawn_unix_bounded(
    program: &str,
    mut command: Command,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
    capture_limit: usize,
) -> Result<BoundedOutput> {
    command
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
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
    let mut out = Capture::new(capture_limit);
    let mut err = Capture::new(capture_limit);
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
        let is_cancelled = cancelled() || stop_requested();
        if is_cancelled || start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            drop(group);
            return Err(if is_cancelled {
                "Child process was cancelled".into()
            } else {
                "Child process exceeded its time limit".into()
            });
        }
        if last_output.elapsed() >= PROCESS_IDLE {
            let _ = child.kill();
            let _ = child.wait();
            drop(group);
            return Err(idle_stop_output(program, &out.bytes, &err.bytes));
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
    command.args(args).current_dir(cwd);
    crate::application::shell_env::strip_child(&mut command);
    spawn_unix_bounded(program, command, timeout, cancelled, CHILD_CAPTURE)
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
    #[repr(C)]
    struct ExtendedLimit {
        basic: BasicLimit,
        io: [u64; 6],
        memory: [usize; 4],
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
    let mut info: ExtendedLimit = unsafe { std::mem::zeroed() };
    info.basic.limit_flags = 0x2000;
    if unsafe { SetInformationJobObject(job, 9, &info as *const ExtendedLimit as *const u8, std::mem::size_of::<ExtendedLimit>() as u32) } == 0 {
        unsafe { CloseHandle(job); }
        return Err(format!("Cannot start {program}: process job unavailable"));
    }
    command.creation_flags(0x0800_0000);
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
        let is_cancelled = cancelled() || stop_requested();
        if is_cancelled || start.elapsed() > timeout {
            unsafe { TerminateJobObject(job, 1); }
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_thread.join();
            let _ = err_thread.join();
            unsafe { CloseHandle(job); }
            return Err(if is_cancelled {
                "Child process was cancelled".into()
            } else {
                "Child process exceeded its time limit".into()
            });
        }
        if last_output.elapsed() >= PROCESS_IDLE {
            unsafe { TerminateJobObject(job, 1); }
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_thread.join();
            let _ = err_thread.join();
            unsafe { CloseHandle(job); }
            let stdout = out.lock().map(|held| held.bytes.clone()).unwrap_or_default();
            let stderr = err.lock().map(|held| held.bytes.clone()).unwrap_or_default();
            return Err(idle_stop_output(program, &stdout, &stderr));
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

#[cfg(not(target_os = "android"))]
enum DesktopScriptKind {
    PowerShell,
    Batch,
    Python,
    Node,
    Shell(String),
    Shebang(String, Option<String>),
}

#[cfg(not(target_os = "android"))]
fn clean_desktop_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    if let Some(raw) = path.to_str() {
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
        return PathBuf::from(stripped.replace('/', "\\"));
    }
    path.to_path_buf()
}

#[cfg(not(target_os = "android"))]
fn detect_desktop_script_kind(script: &Path, source: &str) -> DesktopScriptKind {
    let ext = script
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "ps1" => return DesktopScriptKind::PowerShell,
        "bat" | "cmd" => return DesktopScriptKind::Batch,
        "py" | "pyw" => return DesktopScriptKind::Python,
        "js" | "mjs" | "cjs" => return DesktopScriptKind::Node,
        "bash" => return DesktopScriptKind::Shell("bash".into()),
        "zsh" => return DesktopScriptKind::Shell("zsh".into()),
        "ksh" => return DesktopScriptKind::Shell("ksh".into()),
        "dash" => return DesktopScriptKind::Shell("dash".into()),
        "sh" => return DesktopScriptKind::Shell(if cfg!(windows) { "sh".into() } else { "/bin/sh".into() }),
        _ => {}
    }
    if let Some(first) = source.lines().next().and_then(|line| line.strip_prefix("#!")) {
        let mut parts = first.trim().split_whitespace();
        if let Some(first_token) = parts.next() {
            let base = Path::new(first_token)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(first_token)
                .to_ascii_lowercase();
            let (interp, extra) = if base == "env" {
                let mut next = parts.next();
                while let Some(tok) = next {
                    if tok.starts_with('-') {
                        next = parts.next();
                    } else {
                        break;
                    }
                }
                match next {
                    Some(prog) => (prog.to_string(), parts.next().map(str::to_string)),
                    None => (first_token.to_string(), None),
                }
            } else {
                (first_token.to_string(), parts.next().map(str::to_string))
            };
            let name = Path::new(&interp)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&interp)
                .to_ascii_lowercase();
            if name.starts_with("python") {
                return DesktopScriptKind::Python;
            }
            if name == "node" || name == "nodejs" {
                return DesktopScriptKind::Node;
            }
            if name == "pwsh" || name == "powershell" || name == "powershell.exe" {
                return DesktopScriptKind::PowerShell;
            }
            if matches!(name.as_str(), "sh" | "bash" | "dash" | "zsh" | "ksh") {
                return DesktopScriptKind::Shell(interp);
            }
            return DesktopScriptKind::Shebang(interp, extra);
        }
    }
    if cfg!(windows) {
        DesktopScriptKind::Batch
    } else {
        DesktopScriptKind::Shell("/bin/sh".into())
    }
}

#[cfg(not(target_os = "android"))]
pub(crate) fn check_batch_syntax(source: &str) -> String {
    let mut errors = Vec::new();
    if source.contains('\0') {
        errors.push("Line 1: script contains NUL byte".to_string());
    }
    let mut labels = std::collections::BTreeSet::new();
    let mut gotos: Vec<(usize, String)> = Vec::new();
    let mut paren_depth: i32 = 0;
    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with("::") {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower == "rem" || lower.starts_with("rem ") || lower.starts_with("rem\t") {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix(':') {
            let label = rest.split_whitespace().next().unwrap_or("");
            if !label.is_empty() {
                labels.insert(label.to_ascii_lowercase());
            }
            continue;
        }
        let mut in_quotes = false;
        let mut escaped = false;
        let bytes = trimmed.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if escaped {
                escaped = false;
                i += 1;
                continue;
            }
            if b == b'^' && !in_quotes {
                escaped = true;
                i += 1;
                continue;
            }
            if b == b'"' {
                in_quotes = !in_quotes;
            } else if !in_quotes {
                if b == b'(' {
                    paren_depth += 1;
                } else if b == b')' {
                    paren_depth -= 1;
                    if paren_depth < 0 {
                        errors.push(format!("Line {line_no}: unmatched closing ')'"));
                        paren_depth = 0;
                    }
                }
            }
            i += 1;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        for pair in tokens.windows(2) {
            if pair[0].eq_ignore_ascii_case("goto") {
                let target = pair[1].trim_start_matches(':').trim_end_matches(&[')', '&', '|'][..]);
                if !target.is_empty()
                    && !target.eq_ignore_ascii_case("eof")
                    && !target.contains('%')
                    && !target.contains('!')
                {
                    gotos.push((line_no, target.to_ascii_lowercase()));
                }
            }
        }
        if let Some(first) = tokens.first() {
            if first.eq_ignore_ascii_case("for")
                && !tokens.iter().any(|tok| tok.eq_ignore_ascii_case("do"))
            {
                errors.push(format!("Line {line_no}: FOR statement is missing DO"));
            }
        }
    }
    if paren_depth > 0 {
        errors.push(format!("Unclosed '(' block ({paren_depth} unclosed)"));
    }
    for (line_no, target) in gotos {
        if !labels.contains(&target) {
            errors.push(format!("Line {line_no}: goto target ':{target}' is not defined"));
        }
    }
    if errors.is_empty() {
        "Syntax check: exit 0\n\n".into()
    } else {
        format!("Syntax check: exit 1\n\n{}\n", errors.join("\n"))
    }
}

#[cfg(not(target_os = "android"))]
fn spawn_desktop_script_command(
    program: &str,
    command: Command,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<BoundedOutput> {
    #[cfg(unix)]
    {
        spawn_unix_bounded(program, command, timeout, cancelled, SCRIPT_CAPTURE)
    }
    #[cfg(windows)]
    {
        spawn_bounded(program, command, timeout, cancelled, SCRIPT_CAPTURE)
    }
}

#[cfg(not(target_os = "android"))]
fn run_desktop_candidates(
    candidates: &[(&str, Vec<String>, Vec<(&str, String)>)],
    cwd: &Path,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<BoundedOutput> {
    let mut last_error = String::new();
    for (program, args, extra_env) in candidates {
        let mut command = Command::new(program);
        command.args(args).current_dir(cwd);
        #[cfg(windows)]
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        crate::application::shell_env::strip_child(&mut command);
        #[cfg(windows)]
        {
            let system = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            let system32 = Path::new(&system).join("System32");
            let powershell = system32.join("WindowsPowerShell").join("v1.0");
            let mut path_value = system32.into_os_string();
            path_value.push(";");
            path_value.push(powershell.into_os_string());
            if let Some(existing) = std::env::var_os("PATH") {
                path_value.push(";");
                path_value.push(existing);
            }
            command.env("PATH", path_value);
        }
        for (k, v) in extra_env {
            command.env(k, v);
        }
        match spawn_desktop_script_command(program, command, timeout, cancelled) {
            Ok(output) => return Ok(output),
            Err(error) => {
                let not_found = error.contains("No such file or directory")
                    || error.contains("The system cannot find the file specified")
                    || error.contains("program not found")
                    || error.contains("os error 2");
                last_error = error;
                if !not_found {
                    return Err(last_error);
                }
            }
        }
    }
    Err(if last_error.is_empty() {
        "No matching script interpreter is available on this host".into()
    } else {
        last_error
    })
}

/// Execute or syntax-check a reviewed workspace script on the desktop host
/// (Windows and Linux/macOS), inside the workspace root, with bounded output,
/// idle watchdog, wall timeout, and live cancellation.
#[cfg(not(target_os = "android"))]
pub(crate) fn run_desktop_script(
    root: &Path,
    script: &Path,
    source: &str,
    check: bool,
    cancelled: &dyn Fn() -> bool,
) -> Result<String> {
    if source.len() > 128 * 1024 {
        return Err("Shell program exceeds 128 KiB".into());
    }
    if cancelled() || stop_requested() {
        return Err("Script execution cancelled".into());
    }
    let work_root = clean_desktop_path(root);
    let script_path = clean_desktop_path(script);
    let script_str = script_path
        .to_str()
        .ok_or("Script path must be representable as UTF-8 text")?
        .to_string();
    let timeout = if check {
        Duration::from_secs(30)
    } else {
        Duration::from_secs(1200).min(crate::application::tool_bound::wall())
    };
    let kind = detect_desktop_script_kind(&script_path, source);
    let output = match kind {
        DesktopScriptKind::Batch => {
            if check {
                return Ok(check_batch_syntax(source));
            }
            #[cfg(windows)]
            {
                let system = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
                let cmd_exe = Path::new(&system)
                    .join("System32")
                    .join("cmd.exe")
                    .to_string_lossy()
                    .into_owned();
                let candidates = vec![(
                    cmd_exe.as_str(),
                    vec!["/d".into(), "/c".into(), script_str.clone()],
                    vec![],
                )];
                run_desktop_candidates(&candidates, &work_root, timeout, cancelled)?
            }
            #[cfg(not(windows))]
            {
                return Err("Windows batch scripts (.bat/.cmd) require Windows to execute".into());
            }
        }
        DesktopScriptKind::PowerShell => {
            let args: Vec<String> = if check {
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($env:RLLM_SCRIPT_CHECK_PATH, [ref]$null, [ref]$e); if ($e.Count -gt 0) { $e | ForEach-Object { [Console]::Error.WriteLine($_.ToString()) }; exit 1 }".into(),
                ]
            } else {
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-ExecutionPolicy".into(),
                    "Bypass".into(),
                    "-File".into(),
                    script_str.clone(),
                ]
            };
            let env = if check {
                vec![("RLLM_SCRIPT_CHECK_PATH", script_str.clone())]
            } else {
                vec![]
            };
            #[cfg(windows)]
            let win_ps = {
                let system = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
                Path::new(&system)
                    .join("System32")
                    .join("WindowsPowerShell")
                    .join("v1.0")
                    .join("powershell.exe")
                    .to_string_lossy()
                    .into_owned()
            };
            #[cfg(windows)]
            let candidates = vec![
                (win_ps.as_str(), args.clone(), env.clone()),
                ("pwsh.exe", args, env),
            ];
            #[cfg(not(windows))]
            let candidates = vec![("pwsh", args, env)];
            run_desktop_candidates(&candidates, &work_root, timeout, cancelled)?
        }
        DesktopScriptKind::Python => {
            let args: Vec<String> = if check {
                vec![
                    "-B".into(),
                    "-c".into(),
                    "import ast, os; p = os.environ['RLLM_SCRIPT_CHECK_PATH']; ast.parse(open(p, 'rb').read(), filename=p)".into(),
                ]
            } else {
                vec!["-B".into(), script_str.clone()]
            };
            let env = if check {
                vec![("RLLM_SCRIPT_CHECK_PATH", script_str.clone())]
            } else {
                vec![]
            };
            #[cfg(windows)]
            let candidates = vec![
                ("python.exe", args.clone(), env.clone()),
                ("python3.exe", args.clone(), env.clone()),
                ("py.exe", args, env),
            ];
            #[cfg(not(windows))]
            let candidates = vec![
                ("python3", args.clone(), env.clone()),
                ("python", args, env),
            ];
            run_desktop_candidates(&candidates, &work_root, timeout, cancelled)?
        }
        DesktopScriptKind::Node => {
            let args = if check {
                vec!["--check".into(), script_str.clone()]
            } else {
                vec![script_str.clone()]
            };
            let candidates = vec![("node", args, vec![])];
            run_desktop_candidates(&candidates, &work_root, timeout, cancelled)?
        }
        DesktopScriptKind::Shell(shell) => {
            let args = if check {
                vec!["-n".into(), script_str.clone()]
            } else {
                vec![script_str.clone()]
            };
            let candidates = vec![(shell.as_str(), args, vec![])];
            run_desktop_candidates(&candidates, &work_root, timeout, cancelled)?
        }
        DesktopScriptKind::Shebang(interp, extra) => {
            let base = Path::new(&interp)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&interp)
                .to_ascii_lowercase();
            let mut args = Vec::new();
            if check {
                match base.as_str() {
                    "perl" => args.push("-c".into()),
                    "ruby" => args.push("-c".into()),
                    "php" => args.push("-l".into()),
                    _ => return Err(format!("Syntax check is not supported for interpreter {interp}")),
                }
            } else if let Some(arg) = extra {
                args.push(arg);
            }
            args.push(script_str.clone());
            let candidates = vec![(interp.as_str(), args, vec![])];
            run_desktop_candidates(&candidates, &work_root, timeout, cancelled)?
        }
    };
    let note = if output.truncated {
        "\nOutput capture stopped at 32 MiB."
    } else {
        ""
    };
    Ok(format!(
        "{}: exit {}\n{}\n{}{note}",
        if check { "Syntax check" } else { "Execution" },
        output
            .code
            .map(|code| code.to_string())
            .unwrap_or_else(|| "signal".into()),
        output.stdout,
        output.stderr
    ))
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
