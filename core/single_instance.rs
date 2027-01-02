//! Single-instance guard for the RLLM desktop GUI scoped per canonical state
//! directory.
//!
//! Ensures at most one GUI process opens a given `state.bin` directory at a
//! time across equivalent path spellings (relative paths, trailing slashes,
//! `.`/`..`, symlinks, and Windows drive/case/verbatim prefixes). Uses
//! kernel-enforced locks (`flock` on Unix; named `CreateMutexW` plus
//! high-offset `LockFileEx` on Windows) so normal exits and hard crashes
//! release ownership automatically without stale lockfiles wedging startup.
//!
//! When a second GUI launches on the same state directory, it hands off a
//! focus request over loopback using a per-instance random token written to
//! the lock record. If the running GUI acknowledges focus, the second launch
//! exits cleanly; otherwise it refuses startup with a clear error naming the
//! state directory and owning PID.

use super::{obj, parse, s, text, Json, Num, Result};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const LOCK_FILE_NAME: &str = ".rllm-gui.lock";
const FOCUS_HANDOFF_TIMEOUT: Duration = Duration::from_millis(500);
const METADATA_WAIT_LIMIT: Duration = Duration::from_millis(400);

#[cfg(windows)]
const WINDOWS_LOCK_SENTINEL_OFFSET: u32 = 0x7FFF_0000;

/// Active exclusive ownership of a canonical state directory's GUI instance.
/// Dropping the guard stops the focus listener and releases the OS lock.
pub(crate) struct SingleInstanceGuard {
    #[cfg(test)]
    state_dir: PathBuf,
    lock_file: Option<File>,
    #[cfg(windows)]
    mutex_handle: isize,
    stop: Arc<AtomicBool>,
    focus_thread: Option<std::thread::JoinHandle<()>>,
}

impl SingleInstanceGuard {
    #[cfg(test)]
    pub(crate) fn state_dir(&self) -> &Path {
        &self.state_dir
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.focus_thread.take() {
            let _ = handle.join();
        }
        // Clear focus metadata while still holding the exclusive lock, then
        // release the file lock before closing the Windows mutex handle. Do not
        // unlink the lock file so concurrent openers always lock the same inode.
        if let Some(mut file) = self.lock_file.take() {
            let _ = file.seek(SeekFrom::Start(0));
            let _ = file.set_len(0);
            let _ = file.flush();
            drop(file);
        }
        #[cfg(windows)]
        {
            if self.mutex_handle != 0 {
                #[link(name = "kernel32")]
                unsafe extern "system" {
                    fn CloseHandle(handle: isize) -> i32;
                }
                unsafe {
                    CloseHandle(self.mutex_handle);
                }
                self.mutex_handle = 0;
            }
        }
    }
}

pub(crate) enum AcquireOutcome {
    Acquired(SingleInstanceGuard),
    FocusedExisting {
        state_dir: PathBuf,
        owner_pid: u32,
    },
    AlreadyRunning {
        message: String,
    },
}

fn looks_windows_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    raw.starts_with("\\\\?\\")
        || raw.starts_with("\\\\")
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// Normalize a canonical directory path into a stable identity key across
/// slash differences, trailing slashes, verbatim prefixes, and (on Windows)
/// ASCII case.
pub(crate) fn normalize_identity_key(raw: &str, case_insensitive: bool) -> String {
    let mut cleaned = raw.trim().to_string();
    if let Some(unc) = cleaned.strip_prefix("\\\\?\\UNC\\") {
        cleaned = format!("\\\\{unc}");
    } else if let Some(rest) = cleaned.strip_prefix("\\\\?\\") {
        cleaned = rest.to_string();
    }
    let windows_style = case_insensitive || looks_windows_path(&cleaned);
    if windows_style {
        cleaned = cleaned.replace('\\', "/");
        while cleaned.contains("//") && !cleaned.starts_with("//") {
            cleaned = cleaned.replace("//", "/");
        }
        if cleaned.starts_with("//") {
            let tail = cleaned[2..].to_string();
            let mut collapsed = tail;
            while collapsed.contains("//") {
                collapsed = collapsed.replace("//", "/");
            }
            cleaned = format!("//{collapsed}");
        }
        while cleaned.len() > 3 && cleaned.ends_with('/') {
            cleaned.pop();
        }
        cleaned.to_ascii_lowercase()
    } else {
        while cleaned.len() > 1 && cleaned.ends_with('/') {
            cleaned.pop();
        }
        cleaned
    }
}

/// Resolve the effective state directory for `state_path`, creating it if
/// missing, and return `(canonical_dir, normalized_identity_key)`.
pub(crate) fn canonical_state_dir(state_path: &Path) -> Result<(PathBuf, String)> {
    let parent = match state_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("State directory {}: {error}", parent.display()))?;
    let canonical = std::fs::canonicalize(parent)
        .map_err(|error| format!("State directory {}: {error}", parent.display()))?;
    let key = normalize_identity_key(&canonical.to_string_lossy(), cfg!(windows));
    Ok((canonical, key))
}

fn generate_token() -> String {
    if let Ok(bytes) = super::state_crypto::random_bytes(16) {
        let mut hex = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        return hex;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    super::self_build::sha256(format!("{}:{nanos}", std::process::id()).as_bytes())
}

fn write_lock_metadata(file: &mut File, state_dir: &Path, focus_port: u16, token: &str) -> Result<()> {
    let payload = obj(vec![
        ("pid", Num(std::process::id().to_string())),
        ("state_dir", s(&state_dir.to_string_lossy())),
        ("focus_port", Num(focus_port.to_string())),
        ("token", s(token)),
    ])
    .string();
    file.seek(SeekFrom::Start(0))
        .map_err(|error| format!("Single-instance lock seek failed: {error}"))?;
    file.set_len(0)
        .map_err(|error| format!("Single-instance lock truncate failed: {error}"))?;
    file.write_all(payload.as_bytes())
        .and_then(|_| file.flush())
        .map_err(|error| format!("Single-instance lock write failed: {error}"))
}

fn read_lock_metadata(lock_path: &Path) -> Option<(u32, u16, String)> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(1 | 2 | 4);
    }
    let mut file = opts.open(lock_path).ok()?;
    let mut raw = Vec::new();
    let mut limited = (&mut file).take(4096);
    limited.read_to_end(&mut raw).ok()?;
    let text_body = std::str::from_utf8(&raw).ok()?.trim();
    if text_body.is_empty() {
        return None;
    }
    let parsed: Json = parse(text_body).ok()?;
    let pid = match parsed.get("pid").ok() {
        Some(Num(v)) | Some(super::Str(v)) => v.parse::<u32>().unwrap_or(0),
        _ => 0,
    };
    let port = match parsed.get("focus_port").ok() {
        Some(Num(v)) | Some(super::Str(v)) => v.parse::<u16>().unwrap_or(0),
        _ => 0,
    };
    let token = text(&parsed, "token");
    if pid == 0 && port == 0 && token.is_empty() {
        return None;
    }
    Some((pid, port, token))
}

#[cfg(windows)]
fn allow_foreground_for_pid(pid: u32) {
    if pid == 0 {
        return;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn AllowSetForegroundWindow(process_id: u32) -> i32;
    }
    unsafe {
        AllowSetForegroundWindow(pid);
    }
}

fn try_focus_existing(lock_path: &Path) -> (Option<u32>, bool) {
    let deadline = Instant::now() + METADATA_WAIT_LIMIT;
    let mut last_pid = None;
    loop {
        if let Some((pid, port, token)) = read_lock_metadata(lock_path) {
            if pid != 0 {
                last_pid = Some(pid);
            }
            if port != 0 && !token.is_empty() {
                #[cfg(windows)]
                allow_foreground_for_pid(pid);
                let addr = SocketAddr::from(([127, 0, 0, 1], port));
                let connect_budget = deadline
                    .saturating_duration_since(Instant::now())
                    .clamp(Duration::from_millis(50), FOCUS_HANDOFF_TIMEOUT);
                if let Ok(mut stream) = TcpStream::connect_timeout(&addr, connect_budget) {
                    let _ = stream.set_read_timeout(Some(FOCUS_HANDOFF_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(FOCUS_HANDOFF_TIMEOUT));
                    let request = format!("FOCUS {token}\n");
                    if stream.write_all(request.as_bytes()).is_ok() && stream.flush().is_ok() {
                        let mut reply = [0u8; 32];
                        if let Ok(read) = stream.read(&mut reply) {
                            if std::str::from_utf8(&reply[..read])
                                .map(|body| body.trim() == "OK")
                                .unwrap_or(false)
                            {
                                return (last_pid, true);
                            }
                        }
                    }
                }
            }
        }
        if Instant::now() >= deadline {
            return (last_pid, false);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn start_focus_listener(
    token: String,
    stop: Arc<AtomicBool>,
    on_focus: Arc<dyn Fn() + Send + Sync>,
) -> (u16, Option<std::thread::JoinHandle<()>>) {
    let Ok(listener) = TcpListener::bind(("127.0.0.1", 0)) else {
        return (0, None);
    };
    if listener.set_nonblocking(true).is_err() {
        return (0, None);
    }
    let Ok(addr) = listener.local_addr() else {
        return (0, None);
    };
    let port = addr.port();
    let expected = format!("FOCUS {token}");
    let handle = std::thread::Builder::new()
        .name("rllm-instance-focus".into())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(FOCUS_HANDOFF_TIMEOUT));
                        let _ = stream.set_write_timeout(Some(FOCUS_HANDOFF_TIMEOUT));
                        let mut buf = [0u8; 256];
                        if let Ok(read) = stream.read(&mut buf) {
                            if let Ok(line) = std::str::from_utf8(&buf[..read]) {
                                if line.trim() == expected {
                                    on_focus();
                                    let _ = stream.write_all(b"OK\n");
                                    let _ = stream.flush();
                                }
                            }
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
        })
        .ok();
    (port, handle)
}

#[cfg(unix)]
fn try_acquire_os_lock(lock_path: &Path, _identity_key: &str) -> Result<Option<File>> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    const LOCK_EX_NB: i32 = 2 | 4;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .open(lock_path)
        .map_err(|error| format!("Single-instance lock {}: {error}", lock_path.display()))?;
    if unsafe { flock(file.as_raw_fd(), LOCK_EX_NB) } == 0 {
        return Ok(Some(file));
    }
    let os_err = std::io::Error::last_os_error();
    if os_err.kind() == std::io::ErrorKind::WouldBlock || matches!(os_err.raw_os_error(), Some(11 | 35)) {
        return Ok(None);
    }
    Err(format!("Single-instance lock {}: {os_err}", lock_path.display()))
}

#[cfg(windows)]
fn try_acquire_os_lock(lock_path: &Path, identity_key: &str) -> Result<Option<(File, isize)>> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: isize,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateMutexW(attrs: *mut std::ffi::c_void, initial_owner: i32, name: *const u16) -> isize;
        fn GetLastError() -> u32;
        fn CloseHandle(handle: isize) -> i32;
        fn LockFileEx(
            file: *mut std::ffi::c_void,
            flags: u32,
            reserved: u32,
            low: u32,
            high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 1;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 2;

    let digest = super::self_build::sha256(identity_key.as_bytes());
    let mutex_name = format!("Local\\RLLM-GUI-{digest}");
    let wide: Vec<u16> = std::ffi::OsStr::new(&mutex_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mutex_handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, wide.as_ptr()) };
    if mutex_handle == 0 {
        let code = unsafe { GetLastError() };
        return Err(format!("Single-instance mutex failed ({code})"));
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(mutex_handle); }
        return Ok(None);
    }

    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .share_mode(1 | 2 | 4)
        .open(lock_path)
    {
        Ok(file) => file,
        Err(error) => {
            unsafe { CloseHandle(mutex_handle); }
            return Err(format!("Single-instance lock {}: {error}", lock_path.display()));
        }
    };
    let mut overlapped = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: WINDOWS_LOCK_SENTINEL_OFFSET,
        offset_high: 0,
        event: 0,
    };
    let locked = unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if locked == 0 {
        unsafe { CloseHandle(mutex_handle); }
        return Ok(None);
    }
    Ok(Some((file, mutex_handle)))
}

/// Acquire single-instance GUI ownership for the state directory containing
/// `state_path`. If another GUI already owns the same canonical state
/// directory, attempts to focus it; if focus succeeds, returns
/// `FocusedExisting`, otherwise returns `AlreadyRunning` with a clear refusal.
pub(crate) fn acquire_for_state_path(
    state_path: &Path,
    on_focus: Arc<dyn Fn() + Send + Sync>,
) -> Result<AcquireOutcome> {
    let (canonical_dir, identity_key) = canonical_state_dir(state_path)?;
    let lock_path = canonical_dir.join(LOCK_FILE_NAME);

    #[cfg(unix)]
    let acquired = try_acquire_os_lock(&lock_path, &identity_key)?;
    #[cfg(windows)]
    let acquired = try_acquire_os_lock(&lock_path, &identity_key)?;

    let Some(lock_owned) = acquired else {
        let (owner_pid, focused) = try_focus_existing(&lock_path);
        if focused {
            return Ok(AcquireOutcome::FocusedExisting {
                state_dir: canonical_dir,
                owner_pid: owner_pid.unwrap_or(0),
            });
        }
        let message = match owner_pid {
            Some(pid) if pid != 0 => format!(
                "RLLM is already running for state directory {} (PID {pid}). Switch to the running window or launch with a separate --state-dir.",
                canonical_dir.display()
            ),
            _ => format!(
                "RLLM is already running for state directory {}. Switch to the running window or launch with a separate --state-dir.",
                canonical_dir.display()
            ),
        };
        return Ok(AcquireOutcome::AlreadyRunning { message });
    };

    #[cfg(unix)]
    let mut lock_file = lock_owned;
    #[cfg(windows)]
    let (mut lock_file, mutex_handle) = lock_owned;

    let token = generate_token();
    let stop = Arc::new(AtomicBool::new(false));
    let (focus_port, focus_thread) = start_focus_listener(token.clone(), Arc::clone(&stop), on_focus);
    write_lock_metadata(&mut lock_file, &canonical_dir, focus_port, &token)?;

    Ok(AcquireOutcome::Acquired(SingleInstanceGuard {
        #[cfg(test)]
        state_dir: canonical_dir,
        lock_file: Some(lock_file),
        #[cfg(windows)]
        mutex_handle,
        stop,
        focus_thread,
    }))
}
