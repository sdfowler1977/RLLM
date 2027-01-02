//! Workspace shell execution. The selected directory is a starting location;
//! commands run with the operating-system permissions of the application.
use super::*;
use std::{
    io::{self, Read},
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

pub(super) const TOOL: &str = "run_shell_command";
pub(super) const DEFAULT_TIMEOUT: u64 = 1200;
pub(super) const MAX_TIMEOUT: u64 = 3600;
const VIEW_BYTES: usize = 64 * 1024;
const CAPTURE_BYTES: usize = 32 * 1024 * 1024;
const STDOUT_PREVIEW: usize = 16 * 1024;
const STDERR_PREVIEW: usize = 4 * 1024;
const IDLE_OUTPUT: Duration = Duration::from_secs(120);

struct Arguments<'a> {
    command: &'a str,
    directory: &'a str,
    timeout: Duration,
}

fn arguments(args: &Json) -> Result<Arguments<'_>> {
    let Obj(fields) = args else { return Err("Shell arguments must be an object".into()); };
    if fields.keys().any(|key| !["command", "working_directory", "timeout_seconds"].contains(&key.as_str())) {
        return Err("Unexpected shell argument".into());
    }
    let command = field(args, "command")?;
    if command.trim().is_empty() || command.contains('\0') || command.len() > 8192 {
        return Err("Enter a command line of up to 8192 bytes without NUL characters".into());
    }
    let directory = match fields.get("working_directory") {
        None => ".",
        Some(value) => value.text()?,
    };
    let path = Path::new(directory);
    if directory.len() > 1024 || directory.chars().any(char::is_control)
        || (!path.is_absolute() && path.components().any(|part| matches!(part, Component::Prefix(_) | Component::RootDir)))
    {
        return Err("Use a task-root-relative path or an absolute working directory inside the task root".into());
    }
    let seconds = match fields.get("timeout_seconds") {
        None => DEFAULT_TIMEOUT,
        Some(Num(value)) => value.parse().unwrap_or(0),
        _ => 0,
    };
    if !(1..=MAX_TIMEOUT).contains(&seconds) {
        return Err(format!("Shell timeout must be an integer from 1 through {MAX_TIMEOUT} seconds"));
    }
    Ok(Arguments { command, directory, timeout: Duration::from_secs(seconds) })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    arguments(args).map(|_| ())
}

pub(super) fn directory(root: &Path, args: &Json) -> Result<PathBuf> {
    let root = root.canonicalize().map_err(|error| format!("Task root unavailable: {error}"))?;
    let raw = arguments(args)?.directory;
    let relative = crate::application::workspace_relative_path(&root, raw)
        .map_err(|_| "Working directory must be an existing directory inside the task root".to_string())?;
    let target = root.join(relative).canonicalize()
        .map_err(|error| format!("Working directory unavailable: {error}"))?;
    if !target.starts_with(&root) || !target.is_dir() {
        return Err("Working directory must be an existing directory inside the task root".into());
    }
    Ok(target)
}

#[derive(Default)]
struct Capture {
    bytes: Vec<u8>,
    total: u64,
    stopped: bool,
}

impl Capture {
    fn push(&mut self, chunk: &[u8]) -> bool {
        if chunk.is_empty() { return false; }
        self.total = self.total.saturating_add(chunk.len() as u64);
        self.bytes.extend_from_slice(chunk);
        true
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

struct TempScriptGuard(Option<PathBuf>);

impl Drop for TempScriptGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub(super) fn run(root: &Path, args: &Json, expected_dir: &str, cancelled: impl Fn() -> bool) -> Result<String> {
    let args_parsed = arguments(args)?;
    let working_dir = directory(root, args)?;
    if working_dir.as_os_str() != std::ffi::OsStr::new(expected_dir) {
        return Err("The working directory changed after review".into());
    }
    if cancelled() {
        return Err("Shell command cancelled before starting".into());
    }
    let (mut command, temp_script) = platform::shell(args_parsed.command)?;
    let _temp_script = TempScriptGuard(temp_script);
    command.current_dir(platform::working_directory(&working_dir)?)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    crate::application::shell_env::strip_child(&mut command);
    let (mut child, tree) = platform::spawn(command)?;
    let outcome = (|| {
        let mut stdout = child.stdout.take().ok_or("Shell stdout unavailable")?;
        let mut stderr = child.stderr.take().ok_or("Shell stderr unavailable")?;
        platform::prepare(&stdout)?;
        platform::prepare(&stderr)?;
        let started = Instant::now();
        let mut last_output = Instant::now();
        let mut out = Capture::default();
        let mut err = Capture::default();
        let (status, reason) = loop {
            if cancelled() {
                break (None, "cancelled");
            }
            if started.elapsed() >= crate::application::tool_bound::wall() {
                break (None, "bounded");
            }
            if started.elapsed() >= args_parsed.timeout {
                break (None, "timed_out");
            }
            let grew_out = drain(&mut stdout, &mut out)?;
            let grew_err = drain(&mut stderr, &mut err)?;
            let grew = grew_out || grew_err;
            if grew { last_output = Instant::now(); }
            if let Some(status) = child.try_wait().map_err(|error| error.to_string())? {
                break (Some(status), "exited");
            }
            if !grew && last_output.elapsed() >= IDLE_OUTPUT {
                break (None, "idle");
            }
            if !grew {
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        tree.stop()?;
        let status = match status {
            Some(status) => status,
            None => child.wait().map_err(|error| error.to_string())?,
        };
        while !cancelled() && started.elapsed() < args_parsed.timeout && drain(&mut stdout, &mut out).unwrap_or(false) {}
        while !cancelled() && started.elapsed() < args_parsed.timeout && drain(&mut stderr, &mut err).unwrap_or(false) {}
        if reason == "bounded" {
            return Err(crate::application::tool_bound::stop_error());
        }
        if reason == "idle" {
            let mut message = format!(
                "run_shell_command produced no output for two minutes and was stopped. The command was still running. Captured {} stdout bytes and {} stderr bytes before it stalled.",
                out.total, err.total
            );
            if out.total > 0 || err.total > 0 {
                match shell_transcript(root, &out, &err) {
                    Ok(path) => message.push_str(&format!(" Captured output is at {path}.")),
                    Err(error) => message.push_str(&format!(" Captured output could not be saved ({error}).")),
                }
            }
            let stdout = out.text();
            let stderr = err.text();
            if !stdout.is_empty() {
                message.push_str("
stdout:
");
                message.push_str(&stdout);
            }
            if !stderr.is_empty() {
                message.push_str("
stderr:
");
                message.push_str(&stderr);
            }
            if stdout.is_empty() && stderr.is_empty() {
                message.push_str("
stdout: (empty)
stderr: (empty)");
            }
            return Err(message);
        }
        Ok(crate::application::tool_bound::cap_text(&shell_result(root, reason, status.code(), &out, &err)?))
    })();
    if outcome.is_err() {
        let _ = tree.stop();
        let _ = child.kill();
        let _ = child.wait();
    }
    outcome
}

fn drain(pipe: &mut (impl Read + platform::Pipe), capture: &mut Capture) -> Result<bool> {
    read_available(pipe, |chunk| { capture.push(chunk); Ok(()) })
}

fn read_available(pipe: &mut (impl Read + platform::Pipe), mut consume: impl FnMut(&[u8]) -> Result<()>) -> Result<bool> {
    let mut buffer = [0; 4096];
    let mut grew = false;
    for _ in 0..32 {
        let available = platform::available(pipe)?.min(buffer.len());
        if available == 0 { break; }
        match pipe.read(&mut buffer[..available]) {
            Ok(0) => break,
            Ok(count) => { consume(&buffer[..count])?; grew = true; }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(format!("Reading shell output: {error}")),
        }
    }
    Ok(grew)
}

/// Collect a diagnostic child's exact bytes. Partial or failed output cannot be accepted as evidence.
pub(crate) fn checked_output(mut command: Command, deadline: Instant, remaining: &mut usize) -> Result<(Vec<u8>, Vec<u8>)> {
    let program = command.get_program().to_string_lossy().into_owned();
    let token = super::execution::cancellation_token();
    let check = || {
        if Instant::now() >= deadline { return Err(format!("{program}: collection deadline exceeded")); }
        if super::execution::token_cancelled(token) { return Err(format!("{program}: collection cancelled")); }
        Ok(())
    };
    check()?;
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let (mut child, tree) = platform::spawn(command)?;
    let result = (|| {
        let mut stdout = child.stdout.take().ok_or("Missing diagnostic stdout")?;
        let mut stderr = child.stderr.take().ok_or("Missing diagnostic stderr")?;
        platform::prepare(&stdout)?;
        platform::prepare(&stderr)?;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut append = |dest: &mut Vec<u8>, chunk: &[u8]| {
            *remaining = remaining.checked_sub(chunk.len()).ok_or_else(|| format!("{program}: collection output budget exceeded"))?;
            dest.try_reserve(chunk.len()).map_err(|e| format!("{program}: {e}"))?;
            dest.extend_from_slice(chunk);
            Ok(())
        };
        let mut exited = false;
        loop {
            check()?;
            let grew_out = read_available(&mut stdout, |chunk| append(&mut out, chunk))?;
            let grew_err = read_available(&mut stderr, |chunk| append(&mut err, chunk))?;
            if exited {
                if !grew_out && !grew_err { break; }
            } else if let Some(exit) = child.try_wait().map_err(|e| e.to_string())? {
                if !exit.success() { return Err(format!("{program}: {exit}")); }
                tree.stop()?;
                exited = true;
            }
            if !grew_out && !grew_err && !exited { std::thread::sleep(Duration::from_millis(10)); }
        };
        Ok((out, err))
    })();
    if result.is_err() {
        let _ = tree.stop();
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn preview(text: &str, max: usize) -> &str {
    if text.len() <= max { return text; }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) { end -= 1; }
    &text[..end]
}

fn shell_transcript(root: &Path, out: &Capture, err: &Capture) -> Result<String> {
    let mut body = format!(
        "stdout_bytes_seen: {}\nstdout_bytes_saved: {}\nstdout_capture_stopped: {}\nstderr_bytes_seen: {}\nstderr_bytes_saved: {}\nstderr_capture_stopped: {}\n--- stdout ---\n",
        out.total, out.bytes.len(), out.stopped, err.total, err.bytes.len(), err.stopped
    ).into_bytes();
    body.extend_from_slice(&out.bytes);
    body.extend_from_slice(b"\n--- stderr ---\n");
    body.extend_from_slice(&err.bytes);
    super::application::spill_shell_output(root, &body)
}

fn shell_result(root: &Path, reason: &str, code: Option<i32>, out: &Capture, err: &Capture) -> Result<String> {
    let stdout = out.text();
    let stderr = err.text();
    let large = out.total > VIEW_BYTES as u64 || err.total > VIEW_BYTES as u64 || out.stopped || err.stopped;
    let (stdout_view, stderr_view, path) = if large {
        let path = shell_transcript(root, out, err)?;
        (preview(&stdout, STDOUT_PREVIEW).to_owned(), preview(&stderr, STDERR_PREVIEW).to_owned(), Some(path))
    } else {
        (stdout, stderr, None)
    };
    let mut fields = vec![
        ("status", s(reason)),
        ("exit_code", code.map(|code| Num(code.to_string())).unwrap_or(Null)),
        ("stdout", s(&stdout_view)),
        ("stderr", s(&stderr_view)),
        ("stdout_truncated", Bool(out.total > stdout_view.len() as u64 || out.stopped)),
        ("stderr_truncated", Bool(err.total > stderr_view.len() as u64 || err.stopped)),
        ("stdout_bytes", Num(out.total.to_string())),
        ("stderr_bytes", Num(err.total.to_string())),
    ];
    if out.stopped || err.stopped {
        fields.push(("capture_stopped", s("capture stopped after 33554432 bytes")));
    }
    if let Some(path) = path {
        fields.push(("full_output", s(&path)));
        fields.push(("paging", s(&format!("Full output is at {path}. Page it with read path, offset, and limit. limit is at most 65536. offset 0 is the first byte."))));
    }
    Ok(obj(fields).string())
}

#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum WindowsShellPlan {
    PowerShellEncoded {
        executable: Option<String>,
        use_pwsh: bool,
        flags: Vec<String>,
        encoded: String,
    },
    PowerShellFile {
        executable: Option<String>,
        use_pwsh: bool,
        flags: Vec<String>,
        script: String,
    },
    BatchFile {
        script: String,
    },
    CmdInline {
        line: String,
    },
}

#[cfg(any(windows, test))]
pub(super) fn encode_powershell_utf16le_base64(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    network::b64(&bytes)
}

#[cfg(any(windows, test))]
fn consume_win_token(input: &str) -> Option<(String, &str)> {
    let trimmed = input.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes[0] == b'"' {
        let mut out = String::new();
        let mut i = 1usize;
        while i < bytes.len() {
            if bytes[i] == b'"' {
                return Some((out, &trimmed[i + 1..]));
            }
            let ch = trimmed[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
        None
    } else {
        let end = trimmed
            .find(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'))
            .unwrap_or(trimmed.len());
        Some((trimmed[..end].to_string(), &trimmed[end..]))
    }
}

#[cfg(any(windows, test))]
fn decode_win32_double_quoted(input: &str) -> Option<(String, &str)> {
    let rest = input.strip_prefix('"')?;
    let bytes = rest.as_bytes();
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'\\' {
                i += 1;
            }
            let count = i - start;
            if i < bytes.len() && bytes[i] == b'"' {
                for _ in 0..(count / 2) {
                    out.push('\\');
                }
                if count % 2 == 1 {
                    out.push('"');
                    i += 1;
                } else {
                    return Some((out, &rest[i + 1..]));
                }
            } else {
                for _ in 0..count {
                    out.push('\\');
                }
            }
        } else if bytes[i] == b'"' {
            return Some((out, &rest[i + 1..]));
        } else {
            let ch = rest[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

#[cfg(any(windows, test))]
fn decode_single_quoted_powershell(input: &str) -> Option<String> {
    let trimmed = input.trim_end();
    let inner = trimmed.strip_prefix('\'')?.strip_suffix('\'')?;
    let bytes = inner.as_bytes();
    let mut depth = 0usize;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => in_double = !in_double,
            b'{' | b'(' if !in_double => depth += 1,
            b'}' | b')' if !in_double => depth = depth.saturating_sub(1),
            b'\'' if !in_double && depth == 0 => {
                let tail = inner[i + 1..].trim_start();
                if tail.starts_with('&')
                    || tail.starts_with('|')
                    || tail.starts_with('>')
                    || tail.starts_with('<')
                {
                    return None;
                }
            }
            _ => {}
        }
        i += 1;
    }
    Some(inner.to_string())
}

#[cfg(any(windows, test))]
fn has_cmd_chaining_operator(input: &str) -> bool {
    let bytes = input.as_bytes();
    let mut quote: u8 = 0;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == b'`' && quote == b'"' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == quote {
                quote = 0;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = b,
                b'{' | b'(' => depth += 1,
                b'}' | b')' => depth = depth.saturating_sub(1),
                b'&' | b'>' | b'<' if depth == 0 => return true,
                b'|' if depth == 0 && bytes.get(i + 1) == Some(&b'|') => return true,
                _ => {}
            }
        }
        i += 1;
    }
    false
}

#[cfg(any(windows, test))]
fn parse_standalone_powershell_command(line: &str) -> Option<(Option<String>, bool, Vec<String>, String)> {
    let trimmed = line.trim_start();
    let (exe, mut rest) = consume_win_token(trimmed)?;
    let base = exe
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&exe)
        .to_ascii_lowercase();
    let use_pwsh = match base.as_str() {
        "powershell" | "powershell.exe" => false,
        "pwsh" | "pwsh.exe" => true,
        _ => return None,
    };
    let explicit_exe = if exe.contains('\\') || exe.contains('/') {
        Some(exe)
    } else {
        None
    };
    let mut flags = Vec::new();
    loop {
        let (tok, after) = consume_win_token(rest)?;
        let stripped = tok
            .strip_prefix('-')
            .or_else(|| tok.strip_prefix('/'))
            .unwrap_or("");
        let lower = stripped.to_ascii_lowercase();
        if matches!(lower.as_str(), "c" | "command") {
            let body = after.trim_start_matches([' ', '\t']);
            if body.is_empty() || body.trim() == "-" {
                return None;
            }
            let script = if body.starts_with('"') {
                let (decoded, tail) = decode_win32_double_quoted(body)?;
                if !tail.trim().is_empty() {
                    return None;
                }
                decoded
            } else if body.starts_with('\'') {
                decode_single_quoted_powershell(body)?
            } else {
                // Unquoted multi-line commands belong to cmd.exe batch scripts
                // (e.g. `powershell -Command Get-Date\ndir /b`).
                if body.contains('\n') || body.contains('\r') || has_cmd_chaining_operator(body) {
                    return None;
                }
                body.to_string()
            };
            if script.trim().is_empty() {
                return None;
            }
            return Some((explicit_exe, use_pwsh, flags, script));
        }
        if matches!(
            lower.as_str(),
            "noprofile" | "nop" | "noninteractive" | "noni" | "nologo" | "nol" | "sta" | "mta"
        ) {
            flags.push(tok);
            rest = after;
            continue;
        }
        if matches!(
            lower.as_str(),
            "executionpolicy" | "ep" | "windowstyle" | "w" | "inputformat" | "if" | "outputformat" | "of"
        ) {
            let (val, after_val) = consume_win_token(after)?;
            flags.push(tok);
            flags.push(val);
            rest = after_val;
            continue;
        }
        return None;
    }
}

#[cfg(any(windows, test))]
pub(super) fn prepare_windows_shell_plan(line: &str) -> WindowsShellPlan {
    if let Some((executable, use_pwsh, flags, script)) = parse_standalone_powershell_command(line) {
        let encoded = encode_powershell_utf16le_base64(&script);
        // CreateProcessW limits the full command line to 32,767 UTF-16 code units.
        if encoded.len() > 28_000 {
            return WindowsShellPlan::PowerShellFile {
                executable,
                use_pwsh,
                flags,
                script,
            };
        }
        return WindowsShellPlan::PowerShellEncoded {
            executable,
            use_pwsh,
            flags,
            encoded,
        };
    }
    if line.contains('\n') || line.contains('\r') {
        let mut script = String::from("@echo off\r\n");
        let normalized = line.replace("\r\n", "\n").replace('\r', "\n");
        for part in normalized.split('\n') {
            script.push_str(part);
            script.push_str("\r\n");
        }
        return WindowsShellPlan::BatchFile { script };
    }
    WindowsShellPlan::CmdInline {
        line: line.to_string(),
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::{io::AsRawFd, process::CommandExt};
    pub(super) use std::os::unix::io::AsRawFd as Pipe;

    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
        fn fcntl(fd: i32, request: i32, ...) -> i32;
    }

    pub(super) fn shell(line: &str) -> Result<(Command, Option<PathBuf>)> {
        let mut command = Command::new(if cfg!(target_os = "android") { "/system/bin/sh" } else { "/bin/sh" });
        command.arg("-c").arg(line);
        Ok((command, None))
    }

    pub(super) fn working_directory(path: &Path) -> Result<&Path> { Ok(path) }

    pub(super) struct Tree(i32);

    impl Tree {
        pub(super) fn stop(&self) -> Result<()> {
            if unsafe { kill(-self.0, 9) } < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(3) {
                    return Err(format!("Stopping shell process group: {error}"));
                }
            }
            Ok(())
        }
    }

    pub(super) fn spawn(mut command: Command) -> Result<(Child, Tree)> {
        let child = command.process_group(0).spawn().map_err(|error| format!("Starting system shell: {error}"))?;
        let tree = Tree(child.id() as i32);
        Ok((child, tree))
    }

    pub(super) fn prepare(pipe: &impl AsRawFd) -> Result<()> {
        let fd = pipe.as_raw_fd();
        let flags = unsafe { fcntl(fd, 3) };
        let nonblocking = if cfg!(any(target_os = "linux", target_os = "android")) { 2048 } else { 4 };
        if flags < 0 || unsafe { fcntl(fd, 4, flags | nonblocking) } < 0 {
            return Err(format!("Setting shell pipe mode: {}", io::Error::last_os_error()));
        }
        Ok(())
    }

    pub(super) fn available(_: &impl AsRawFd) -> Result<usize> { Ok(4096) }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::os::windows::{ffi::OsStringExt, io::AsRawHandle, process::CommandExt};
    pub(super) use std::os::windows::io::AsRawHandle as Pipe;

    static TEMP_CMD_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

    type Handle = isize;

    #[repr(C)]
    struct BasicLimits {
        process_time: i64,
        job_time: i64,
        flags: u32,
        min_working_set: usize,
        max_working_set: usize,
        active_processes: u32,
        affinity: usize,
        priority: u32,
        scheduling: u32,
    }

    #[repr(C)]
    struct ExtendedLimits {
        basic: BasicLimits,
        io: [u64; 6],
        memory: [usize; 4],
    }

    #[repr(C)]
    struct ThreadEntry {
        size: u32,
        usage: u32,
        id: u32,
        process: u32,
        priority: i32,
        priority_delta: i32,
        flags: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(path: *mut u16, size: u32) -> u32;
        fn CreateJobObjectW(attributes: *const u8, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: i32, info: *const u8, size: u32) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn TerminateJobObject(job: Handle, code: u32) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, process: u32) -> Handle;
        fn Thread32First(snapshot: Handle, entry: *mut ThreadEntry) -> i32;
        fn Thread32Next(snapshot: Handle, entry: *mut ThreadEntry) -> i32;
        fn OpenThread(access: u32, inherit: i32, id: u32) -> Handle;
        fn ResumeThread(thread: Handle) -> u32;
        fn CloseHandle(handle: Handle) -> i32;
        fn PeekNamedPipe(pipe: Handle, buffer: *mut u8, size: u32, read: *mut u32, available: *mut u32, left: *mut u32) -> i32;
    }

    struct Owned(Handle);

    impl Drop for Owned {
        fn drop(&mut self) { unsafe { CloseHandle(self.0); } }
    }

    pub(super) struct Tree(Owned);

    impl Tree {
        pub(super) fn stop(&self) -> Result<()> {
            if unsafe { TerminateJobObject(self.0.0, 1) } == 0 {
                return Err(format!("Stopping shell process job: {}", io::Error::last_os_error()));
            }
            Ok(())
        }
    }

    fn create_temp_script(ext: &str, bytes: &[u8]) -> Result<PathBuf> {
        use std::io::Write;
        for _ in 0..64 {
            let seq = TEMP_CMD_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let temp_path = std::env::temp_dir().join(format!(
                "rllm-shell-{}-{seq}.{ext}",
                std::process::id()
            ));
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&temp_path) {
                Ok(mut file) => {
                    file.write_all(bytes)
                        .map_err(|error| format!("Preparing shell script: {error}"))?;
                    return Ok(temp_path);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(format!("Preparing shell script: {error}")),
            }
        }
        Err("Preparing shell script: could not allocate temporary script path".into())
    }

    pub(super) fn shell(line: &str) -> Result<(Command, Option<PathBuf>)> {
        let mut path = [0u16; 1024];
        let length = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
        if length == 0 || length >= path.len() {
            return Err("System shell directory unavailable".into());
        }
        let system32 = PathBuf::from(std::ffi::OsString::from_wide(&path[..length]));
        let powershell_dir = system32.join("WindowsPowerShell").join("v1.0");
        let (mut command, temp_script) = match prepare_windows_shell_plan(line) {
            WindowsShellPlan::PowerShellEncoded {
                executable,
                use_pwsh,
                flags,
                encoded,
            } => {
                let mut cmd = if let Some(explicit) = executable {
                    Command::new(explicit)
                } else if use_pwsh {
                    Command::new("pwsh.exe")
                } else {
                    Command::new(powershell_dir.join("powershell.exe"))
                };
                cmd.args(&flags);
                cmd.arg("-EncodedCommand").arg(&encoded);
                (cmd, None)
            }
            WindowsShellPlan::PowerShellFile {
                executable,
                use_pwsh,
                flags,
                script,
            } => {
                let mut bytes = Vec::with_capacity(3 + script.len());
                bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
                bytes.extend_from_slice(script.as_bytes());
                let temp_path = create_temp_script("ps1", &bytes)?;
                let mut cmd = if let Some(explicit) = executable {
                    Command::new(explicit)
                } else if use_pwsh {
                    Command::new("pwsh.exe")
                } else {
                    Command::new(powershell_dir.join("powershell.exe"))
                };
                cmd.args(&flags);
                cmd.arg("-File").arg(&temp_path);
                (cmd, Some(temp_path))
            }
            WindowsShellPlan::BatchFile { script } => {
                let temp_path = create_temp_script("cmd", script.as_bytes())?;
                let mut cmd = Command::new(system32.join("cmd.exe"));
                cmd.args(["/d", "/c"]).arg(&temp_path);
                (cmd, Some(temp_path))
            }
            WindowsShellPlan::CmdInline { line } => {
                let mut cmd = Command::new(system32.join("cmd.exe"));
                // Pass the command exactly once through the shell's quote parser.
                cmd.args(["/d", "/s", "/c"]).raw_arg(format!("\"{line}\""));
                (cmd, None)
            }
        };
        // Bare cmd/powershell inside the line must not resolve to an MSYS copy earlier on PATH.
        let mut path_value = system32.as_os_str().to_os_string();
        path_value.push(";");
        path_value.push(powershell_dir.as_os_str());
        if let Some(existing) = std::env::var_os("PATH") {
            path_value.push(";");
            path_value.push(existing);
        }
        command.env("PATH", path_value);
        Ok((command, temp_script))
    }

    pub(super) fn working_directory(path: &Path) -> Result<&Path> {
        let path = path.to_str().ok_or("Shell working directory must be representable as text")?;
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        if !matches!(Path::new(path).components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), std::path::Prefix::Disk(_))) {
            return Err("The system shell requires a drive-letter working directory".into());
        }
        Ok(Path::new(path))
    }

    pub(super) fn spawn(mut command: Command) -> Result<(Child, Tree)> {
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job == 0 { return Err(format!("Creating shell process job: {}", io::Error::last_os_error())); }
        let job = Owned(job);
        let mut limits: ExtendedLimits = unsafe { std::mem::zeroed() };
        limits.basic.flags = 0x2000; // Kill on job close.
        if unsafe { SetInformationJobObject(job.0, 9, std::ptr::from_ref(&limits).cast(), std::mem::size_of_val(&limits) as u32) } == 0 {
            return Err(format!("Configuring shell process job: {}", io::Error::last_os_error()));
        }
        // Suspend the initial thread until the job owns the process. This
        // closes the race where the shell could launch a child before assignment.
        let mut child = command.creation_flags(0x0800_0004).spawn()
            .map_err(|error| format!("Starting system shell: {error}"))?;
        let started = if unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle() as Handle) } == 0 {
            Err(format!("Assigning shell process job: {}", io::Error::last_os_error()))
        } else {
            resume(child.id())
        };
        if let Err(error) = started {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok((child, Tree(job)))
    }

    fn resume(process: u32) -> Result<()> {
        let snapshot = unsafe { CreateToolhelp32Snapshot(4, 0) };
        if snapshot == -1 { return Err(format!("Finding shell thread: {}", io::Error::last_os_error())); }
        let snapshot = Owned(snapshot);
        let mut entry: ThreadEntry = unsafe { std::mem::zeroed() };
        entry.size = std::mem::size_of_val(&entry) as u32;
        let mut found = unsafe { Thread32First(snapshot.0, &mut entry) };
        while found != 0 {
            if entry.process == process {
                let thread = unsafe { OpenThread(2, 0, entry.id) };
                if thread != 0 {
                    let thread = Owned(thread);
                    if unsafe { ResumeThread(thread.0) } == 1 { return Ok(()); }
                }
                break;
            }
            entry.size = std::mem::size_of_val(&entry) as u32;
            found = unsafe { Thread32Next(snapshot.0, &mut entry) };
        }
        Err("Could not resume the shell's initial thread".into())
    }

    pub(super) fn prepare(_: &impl AsRawHandle) -> Result<()> { Ok(()) }

    pub(super) fn available(pipe: &impl AsRawHandle) -> Result<usize> {
        let mut bytes = 0;
        let ok = unsafe { PeekNamedPipe(pipe.as_raw_handle() as Handle, std::ptr::null_mut(), 0,
            std::ptr::null_mut(), &mut bytes, std::ptr::null_mut()) };
        if ok != 0 { return Ok(bytes as usize); }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::BrokenPipe { return Ok(0); }
        Err(format!("Reading shell pipe state: {error}"))
    }
}

