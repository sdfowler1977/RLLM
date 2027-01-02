//! Persistent GNU GDB/MI command transport used when a compatible runtime is available.

use std::collections::{BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const RECENT_RECORDS: usize = 256;
const COMMAND_RECORD_LIMIT: usize = 16_384;
const COMMAND_BYTE_LIMIT: usize = 4 * 1024 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub state: String,
    pub process_id: Option<u32>,
    pub attached: bool,
    pub thread_ids: Vec<u32>,
    pub current_thread: Option<u32>,
    pub program_counter: Option<String>,
    pub stop_reason: Option<String>,
    pub exit_code: Option<u32>,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            state: "none_observed".into(),
            process_id: None,
            attached: false,
            thread_ids: Vec::new(),
            current_thread: None,
            program_counter: None,
            stop_reason: None,
            exit_code: None,
        }
    }
}

pub struct Observation {
    pub mi: String,
    pub records: Vec<String>,
    pub console: String,
    pub target: String,
    pub log: String,
    pub error: bool,
    pub output_truncated: bool,
}

#[derive(Default)]
struct CommandCapture {
    records: Vec<String>,
    bytes: usize,
    accounted_records: usize,
    truncated: bool,
}

impl CommandCapture {
    fn push(&mut self, line: &str) {
        if line.is_empty() {
            return;
        }
        let Some(line_bytes) = line.len().checked_add(1) else {
            self.truncated = true;
            return;
        };
        let Some(bytes) = self.bytes.checked_add(line_bytes) else {
            self.truncated = true;
            return;
        };
        if self.accounted_records >= COMMAND_RECORD_LIMIT || bytes > COMMAND_BYTE_LIMIT {
            self.truncated = true;
            return;
        }
        self.bytes = bytes;
        self.accounted_records += 1;
        self.records.push(line.to_owned());
    }
}

pub struct Runtime {
    child: Child,
    input: ChildStdin,
    output: Receiver<String>,
    stderr: Arc<Mutex<StderrCapture>>,
    invalid_utf8: Arc<AtomicBool>,
    next_token: u64,
    recent: VecDeque<String>,
    unreported: VecDeque<String>,
    pending_prompt: bool,
    snapshot: Snapshot,
    attached_hint: bool,
    exited: bool,
    mi_version: String,
}

#[derive(Default)]
struct StderrCapture {
    text: String,
    observed_bytes: u64,
    invalid_utf8: bool,
    truncated: bool,
}

enum StartupFailure {
    Missing,
    Launch(String),
    Retryable(String),
    Settled(String),
}

impl Runtime {
    pub fn mi_version(&self) -> &str {
        &self.mi_version
    }

    pub fn start(executable: Option<&str>, inferior_tty: Option<&str>) -> Result<Option<Self>, String> {
        // MI3 is preferred. A dialect failure retries MI2. A missing executable,
        // a refused launch, and any failure after -file-exec-and-symbols starts
        // do not. The original sets loadAttempted before that request and then
        // leaves retryDialect false, so one rejected file is not loaded twice.
        match Self::start_with(executable, inferior_tty, "mi3") {
            Ok(runtime) => Ok(Some(runtime)),
            Err(StartupFailure::Missing) => Ok(None),
            Err(StartupFailure::Launch(error) | StartupFailure::Settled(error)) => Err(error),
            Err(StartupFailure::Retryable(_)) => match Self::start_with(executable, inferior_tty, "mi2") {
                Ok(runtime) => Ok(Some(runtime)),
                Err(StartupFailure::Missing) => Ok(None),
                Err(StartupFailure::Launch(error) | StartupFailure::Retryable(error) | StartupFailure::Settled(error)) => Err(error),
            },
        }
    }

    fn start_with(executable: Option<&str>, inferior_tty: Option<&str>, interpreter: &str) -> Result<Self, StartupFailure> {
        let command = std::env::var_os("REA_GDB_COMMAND")
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "gdb".into());
        let command_label = command.to_string_lossy().into_owned();
        let mut process = Command::new(command);
        process
            .args(["--nx", "--quiet"])
            .arg(format!("--interpreter={interpreter}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            process.creation_flags(0x0800_0000);
        }
        let mut child = match process.spawn() {
            Ok(child) => child,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(StartupFailure::Missing),
            Err(error) => {
                let code = match error.kind() {
                    std::io::ErrorKind::PermissionDenied => "EACCES",
                    _ => "no system code",
                };
                return Err(StartupFailure::Launch(format!("Could not launch the selected GDB executable \"{command_label}\" ({code}).")));
            }
        };
        let input = child.stdin.take().ok_or_else(|| StartupFailure::Retryable("GDB stdin was not piped".to_owned()))?;
        let stdout = child.stdout.take().ok_or_else(|| StartupFailure::Retryable("GDB stdout was not piped".to_owned()))?;
        let stderr = child.stderr.take().ok_or_else(|| StartupFailure::Retryable("GDB stderr was not piped".to_owned()))?;
        let (sender, output) = mpsc::channel();
        let invalid_utf8 = Arc::new(AtomicBool::new(false));
        let stdout_invalid_utf8 = invalid_utf8.clone();
        thread::spawn(move || read_lines(stdout, sender, stdout_invalid_utf8));
        let stderr_capture = Arc::new(Mutex::new(StderrCapture::default()));
        let stderr_writer = stderr_capture.clone();
        thread::spawn(move || capture_stderr(stderr, stderr_writer));

        let mut runtime = Self {
            child,
            input,
            output,
            stderr: stderr_capture,
            invalid_utf8,
            next_token: 1,
            recent: VecDeque::new(),
            unreported: VecDeque::new(),
            pending_prompt: false,
            snapshot: Snapshot::default(),
            attached_hint: false,
            exited: false,
            mi_version: interpreter.to_owned(),
        };
        if let Err(error) = runtime.wait_for_prompt(STARTUP_TIMEOUT) {
            let _ = runtime.child.kill();
            let _ = runtime.child.wait();
            return Err(StartupFailure::Retryable(error));
        }
        if let Err(error) = runtime.request("-gdb-version", COMMAND_TIMEOUT) {
            let _ = runtime.shutdown();
            return Err(StartupFailure::Retryable(error));
        }
        let auto_load = match runtime.request("-gdb-set auto-load off", COMMAND_TIMEOUT) {
            Ok(value) => value,
            Err(error) => { let _ = runtime.shutdown(); return Err(StartupFailure::Retryable(error)); }
        };
        if !auto_load.contains("^done") {
            let _ = runtime.shutdown();
            return Err(StartupFailure::Retryable(format!("GDB rejected the required automatic-loading disable command ({auto_load}); the session was not started.")));
        }
        if let Some(tty) = inferior_tty {
            let response = match runtime.request(&format!("-inferior-tty-set {}", mi_quote(tty)), COMMAND_TIMEOUT) {
                Ok(value) => value,
                Err(error) => { let _ = runtime.shutdown(); return Err(StartupFailure::Retryable(error)); }
            };
            if !response.contains("^done") {
                let _ = runtime.shutdown();
                return Err(StartupFailure::Retryable("GDB did not confirm the inferior TTY configuration.".into()));
            }
            let shown = match runtime.request("-inferior-tty-show", COMMAND_TIMEOUT) {
                Ok(value) => value,
                Err(error) => { let _ = runtime.shutdown(); return Err(StartupFailure::Retryable(error)); }
            };
            let reported = mi_field(&shown, "inferior_tty_terminal");
            if !shown.contains("^done") || reported.as_deref() != Some(tty) {
                let _ = runtime.shutdown();
                return Err(StartupFailure::Retryable("GDB did not report the exact caller-selected inferior TTY after configuration.".into()));
            }
        }
        if let Some(executable) = executable {
            let path = debugger_path(executable);
            // loadAttempted is set before the request. A rejected file, or any
            // later startup error, must not start a second interpreter.
            let response = match runtime.request(&format!("-file-exec-and-symbols {}", mi_quote(&path)), COMMAND_TIMEOUT) {
                Ok(value) => value,
                Err(error) => { let _ = runtime.shutdown(); return Err(StartupFailure::Settled(error)); }
            };
            if !response.contains("^done") {
                let _ = runtime.shutdown();
                return Err(StartupFailure::Settled(format!("GDB did not confirm loading the selected executable ({response}). Check the selected file and GDB's load diagnostic before retrying start_gdb_session.")));
            }
        }
        runtime.pump_available();
        Ok(runtime)
    }

    pub fn execute(&mut self, command: &str) -> Result<Observation, String> {
        if self.exited || self.child.try_wait().ok().flatten().is_some() {
            self.exited = true;
            return Err("The GDB session has exited.".into());
        }
        let mi_command = format!("-interpreter-exec console {}", mi_quote(command));
        let mut captured = CommandCapture::default();
        let response = self.request_prompt(&mi_command, COMMAND_TIMEOUT, &mut captured)?;
        if response.contains("^exit") {
            self.exited = true;
        } else {
            self.pump_for(Duration::from_millis(12));
        }
        let console = stream_records(&captured.records, '~');
        let target = stream_records(&captured.records, '@');
        let log = stream_records(&captured.records, '&');
        let observation = Observation {
            mi: response.clone(),
            records: captured.records,
            console,
            target,
            log,
            error: response.contains("^error"),
            output_truncated: captured.truncated,
        };
        let trimmed = command.trim_start();
        let first = trimmed.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        if matches!(first.as_str(), "run" | "r" | "start" | "starti") {
            self.attached_hint = false;
        }
        if observation.console.contains("Attaching to process") {
            self.attached_hint = true;
        }
        if matches!(first.as_str(), "detach" | "det") && !observation.error {
            self.attached_hint = false;
            self.snapshot.state = "detached".into();
            self.snapshot.attached = false;
        }
        if matches!(first.as_str(), "kill" | "k") && !observation.error {
            self.snapshot.state = "exited".into();
            self.snapshot.process_id = None;
            self.snapshot.attached = false;
            self.snapshot.thread_ids.clear();
        }
        if response.contains("^exit") {
            self.exited = true;
            self.snapshot.state = "closed".into();
        }
        Ok(observation)
    }

    pub fn snapshot(&mut self) -> Snapshot {
        self.pump_for(Duration::from_millis(15));
        if self.child.try_wait().ok().flatten().is_some() {
            self.exited = true;
            self.snapshot.state = "closed".into();
        }
        self.snapshot.attached = self.attached_hint;
        self.snapshot.clone()
    }

    pub fn take_recent(&mut self) -> Vec<String> {
        self.unreported.drain(..).collect()
    }

    pub fn stderr(&self) -> (String, u64, bool, bool) {
        let capture = self.stderr.lock().unwrap_or_else(|poison| poison.into_inner());
        (capture.text.clone(), capture.observed_bytes, capture.invalid_utf8, capture.truncated)
    }

    pub fn invalid_utf8(&self) -> bool { self.invalid_utf8.load(Ordering::Relaxed) }

    pub fn shutdown(&mut self) -> Result<&'static str, String> {
        let prior = self.snapshot();
        let attached = prior.attached;
        let had_process = prior.process_id.is_some();
        if !self.exited {
            let _ = self.request("-gdb-exit", Duration::from_secs(5));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                Ok(None) => {
                    self.child.kill().map_err(|error| format!("Could not stop GDB: {error}"))?;
                    let _ = self.child.wait();
                    break;
                }
                Err(error) => return Err(format!("Could not inspect GDB shutdown: {error}")),
            }
        }
        self.exited = true;
        Ok(if attached { "detached" } else if had_process { "terminated" } else if prior.state == "exited" { "exited" } else { "none_observed" })
    }

    fn wait_for_prompt(&mut self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() { return Err("GDB did not reach its MI prompt before the startup deadline.".into()); }
            match self.output.recv_timeout(remaining) {
                Ok(line) => {
                    self.record(line.clone());
                    if is_prompt_line(&line) { return Ok(()); }
                }
                Err(RecvTimeoutError::Timeout) => return Err("GDB did not reach its MI prompt before the startup deadline.".into()),
                Err(RecvTimeoutError::Disconnected) => return Err("GDB exited before its MI prompt.".into()),
            }
        }
    }

    fn request(&mut self, command: &str, timeout: Duration) -> Result<String, String> {
        let lines = self.request_lines(command, timeout)?;
        Ok(lines.into_iter().find(|line| is_result_record(line)).unwrap_or_default())
    }

    fn request_prompt(&mut self, command: &str, timeout: Duration, capture: &mut CommandCapture) -> Result<String, String> {
        if self.exited { return Err("The GDB session has exited.".into()); }
        self.synchronize_prompt(timeout)?;
        let token = self.next_token;
        self.next_token = self.next_token.saturating_add(1);
        writeln!(self.input, "{token}{command}").and_then(|_| self.input.flush())
            .map_err(|error| format!("Could not send a command to GDB: {error}"))?;
        let deadline = Instant::now() + timeout;
        let mut result = String::new();
        let mut completion_token = None;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(format!("GDB did not reach its MI prompt after command {command} before the command deadline."));
            }
            match self.output.recv_timeout(remaining) {
                Ok(line) => {
                    capture.push(&line);
                    let (record, prompt) = split_prompt(&line);
                    if prompt { self.pending_prompt = false; }
                    if !record.trim().is_empty() {
                        self.apply_record(record);
                        self.record(record.to_owned());
                        if let Some(response) = result_for_token(record, token) {
                            result = response;
                            if completion_token.is_none() {
                                if result_header(record).is_some_and(|(_, class)| class == "running") {
                                    completion_token = Some(self.send_completion_probe()?);
                                } else {
                                    if result.contains("^exit") {
                                        self.exited = true;
                                    } else {
                                        self.pending_prompt = true;
                                    }
                                    return Ok(result);
                                }
                            }
                        }
                        if let Some(probe_token) = completion_token {
                            if result_for_token(record, probe_token).is_some() {
                                if !result_header(record).is_some_and(|(_, class)| class == "done") {
                                    return Err("GDB command completion query failed.".into());
                                }
                                if result.contains("^exit") {
                                    self.exited = true;
                                } else {
                                    self.pending_prompt = true;
                                }
                                return Ok(result);
                            }
                        }
                    }
                    if prompt && completion_token.is_none() {
                        completion_token = Some(self.send_completion_probe()?);
                    }
                    thread::yield_now();
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err(format!("GDB did not reach its MI prompt after command {command} before the command deadline."));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.exited = true;
                    return Err("GDB exited before returning to its MI prompt.".into());
                }
            }
        }
    }

    fn send_completion_probe(&mut self) -> Result<u64, String> {
        let token = self.next_token;
        self.next_token = self.next_token.saturating_add(1);
        writeln!(self.input, "{token}-gdb-show mi-async").and_then(|_| self.input.flush())
            .map_err(|error| format!("Could not send the GDB command completion probe: {error}"))?;
        Ok(token)
    }

    fn request_lines(&mut self, command: &str, timeout: Duration) -> Result<Vec<String>, String> {
        if self.exited { return Err("The GDB session has exited.".into()); }
        self.synchronize_prompt(timeout)?;
        let token = self.next_token;
        self.next_token = self.next_token.saturating_add(1);
        writeln!(self.input, "{token}{command}").and_then(|_| self.input.flush())
            .map_err(|error| format!("Could not send a command to GDB: {error}"))?;
        let deadline = Instant::now() + timeout;
        let mut lines = Vec::new();
        let mut completed = false;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() { return Err(format!("GDB did not complete command {command} and return to its MI prompt before the command deadline.")); }
            match self.output.recv_timeout(remaining) {
                Ok(line) => {
                    let (record, prompt) = split_prompt(&line);
                    if prompt { self.pending_prompt = false; }
                    if !record.trim().is_empty() {
                        self.apply_record(record);
                        self.record(record.to_owned());
                        let done = result_for_token(record, token).is_some();
                        if result_for_token(record, token).is_some_and(|result| result.contains("^exit")) {
                            self.exited = true;
                            lines.push(record.to_owned());
                            return Ok(lines);
                        }
                        lines.push(record.to_owned());
                        completed |= done;
                    }
                    if prompt && completed {
                        thread::yield_now();
                        return Ok(lines);
                    }
                    thread::yield_now();
                }
                Err(RecvTimeoutError::Timeout) => return Err(format!("GDB did not complete command {command} and return to its MI prompt before the command deadline.")),
                Err(RecvTimeoutError::Disconnected) => {
                    self.exited = true;
                    return Err("GDB exited before returning the command result.".into());
                }
            }
        }
    }

    fn pump_available(&mut self) {
        loop {
            match self.output.try_recv() {
                Ok(line) => {
                    if is_prompt_line(&line) { self.pending_prompt = false; }
                    self.apply_record(&line);
                    self.record(line);
                }
                Err(_) => break,
            }
        }
    }

    fn pump_for(&mut self, duration: Duration) {
        match self.output.recv_timeout(duration) {
            Ok(line) => {
                if is_prompt_line(&line) { self.pending_prompt = false; }
                self.apply_record(&line);
                self.record(line);
                self.pump_available();
            }
            Err(_) => {}
        }
    }

    fn synchronize_prompt(&mut self, timeout: Duration) -> Result<(), String> {
        if !self.pending_prompt { return Ok(()); }
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("GDB did not return to its MI prompt before the command deadline.".into());
            }
            match self.output.recv_timeout(remaining) {
                Ok(line) => {
                    let (record, prompt) = split_prompt(&line);
                    if !record.trim().is_empty() {
                        self.apply_record(record);
                        self.record(record.to_owned());
                    }
                    if prompt {
                        self.pending_prompt = false;
                        return Ok(());
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err("GDB did not return to its MI prompt before the command deadline.".into());
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.exited = true;
                    return Err("GDB exited before returning to its MI prompt.".into());
                }
            }
        }
    }

    fn apply_record(&mut self, line: &str) {
        if line.starts_with("=thread-group-started") {
            self.snapshot.process_id = mi_field(line, "pid").and_then(|value| value.parse().ok());
            self.snapshot.state = "running".into();
        } else if line.starts_with("=thread-group-exited") {
            self.snapshot.exit_code = mi_field(line, "exit-code").and_then(|value| u32::from_str_radix(value.trim_start_matches("0x"), if value.starts_with("0x") { 16 } else { 10 }).ok());
            self.snapshot.process_id = None;
            self.snapshot.attached = false;
            self.attached_hint = false;
            self.snapshot.thread_ids.clear();
            self.snapshot.state = "exited".into();
        } else if line.starts_with("*running") {
            self.snapshot.state = "running".into();
        } else if line.starts_with("*stopped") {
            self.snapshot.stop_reason = mi_field(line, "reason");
            self.snapshot.program_counter = mi_field(line, "addr");
            self.snapshot.current_thread = mi_field(line, "thread-id").and_then(|value| value.parse().ok());
            if self.snapshot.stop_reason.as_deref().is_some_and(|reason| reason.starts_with("exited")) {
                self.snapshot.state = "exited".into();
                self.snapshot.process_id = None;
                self.snapshot.attached = false;
                self.attached_hint = false;
            } else {
                self.snapshot.state = "stopped".into();
            }
        } else if line.starts_with("=thread-created") {
            if let Some(id) = mi_field(line, "id").and_then(|value| value.parse().ok()) {
                let mut threads: BTreeSet<u32> = self.snapshot.thread_ids.iter().copied().collect();
                threads.insert(id);
                self.snapshot.thread_ids = threads.into_iter().collect();
            }
        } else if line.starts_with("=thread-exited") {
            if let Some(id) = mi_field(line, "id").and_then(|value| value.parse().ok()) {
                self.snapshot.thread_ids.retain(|thread| *thread != id);
            }
        }
    }

    fn record(&mut self, line: String) {
        if line.trim().is_empty() || line.trim() == "(gdb)" { return; }
        if self.recent.len() == RECENT_RECORDS { self.recent.pop_front(); }
        self.recent.push_back(line.clone());
        self.unreported.push_back(line);
        while self.unreported.len() > RECENT_RECORDS { self.unreported.pop_front(); }
    }
}

pub(super) fn debugger_path(path: &str) -> String {
    let path = path.replace('\\', "/");
    if let Some(unc) = path.strip_prefix("//?/UNC/") {
        format!("//{unc}")
    } else if let Some(path) = path.strip_prefix("//?/") {
        path.to_owned()
    } else {
        path
    }
}

impl Drop for Runtime {
    fn drop(&mut self) { let _ = self.shutdown(); }
}

fn read_lines<R: Read>(reader: R, sender: mpsc::Sender<String>, invalid_utf8: Arc<AtomicBool>) {
    let mut reader = reader;
    let mut buffer = [0u8; 8192];
    let mut line = Vec::new();
    loop {
        let count = match reader.read(&mut buffer) { Ok(0) | Err(_) => break, Ok(count) => count };
        for byte in &buffer[..count] {
            if *byte == b'\n' {
                if line.last() == Some(&b'\r') { line.pop(); }
                let text = match String::from_utf8(line.clone()) {
                    Ok(text) => text,
                    Err(_) => { invalid_utf8.store(true, Ordering::Relaxed); String::from_utf8_lossy(&line).into_owned() }
                };
                line.clear();
                if sender.send(text).is_err() { return; }
            } else {
                line.push(*byte);
            }
        }
    }
    if !line.is_empty() {
        let text = match String::from_utf8(line.clone()) {
            Ok(text) => text,
            Err(_) => { invalid_utf8.store(true, Ordering::Relaxed); String::from_utf8_lossy(&line).into_owned() }
        };
        let _ = sender.send(text);
    }
}

fn capture_stderr<R: Read>(mut reader: R, capture: Arc<Mutex<StderrCapture>>) {
    let mut buffer = [0u8; 4096];
    loop {
        let count = match reader.read(&mut buffer) { Ok(0) | Err(_) => break, Ok(count) => count };
        let mut target = capture.lock().unwrap_or_else(|poison| poison.into_inner());
        target.observed_bytes = target.observed_bytes.saturating_add(count as u64);
        let text = String::from_utf8_lossy(&buffer[..count]);
        if text.contains('\u{fffd}') { target.invalid_utf8 = true; }
        if target.text.len() < 64 * 1024 {
            let remaining = 64 * 1024 - target.text.len();
            target.text.push_str(&text.chars().take(remaining).collect::<String>());
            if text.len() > remaining { target.truncated = true; }
        } else {
            target.truncated = true;
        }
    }
}

const OUTPUT_LINE_LIMIT: usize = 4096;

/// Stdout of a process this session already launched, assembled by `read_lines`.
///
/// The receiver stays on the collector thread. The session mutex requires the
/// pump itself to be shareable, and a raw line channel is not.
pub struct OutputPump {
    lines: Arc<Mutex<Vec<String>>>,
    invalid_utf8: Arc<AtomicBool>,
    truncated: Arc<AtomicBool>,
}

impl OutputPump {
    pub fn spawn<R: Read + Send + 'static>(reader: R) -> Self {
        let (sender, receiver) = mpsc::channel();
        let invalid_utf8 = Arc::new(AtomicBool::new(false));
        let flag = invalid_utf8.clone();
        thread::spawn(move || read_lines(reader, sender, flag));
        let lines = Arc::new(Mutex::new(Vec::new()));
        let truncated = Arc::new(AtomicBool::new(false));
        let buffer = lines.clone();
        let truncated_flag = truncated.clone();
        thread::spawn(move || {
            while let Ok(line) = receiver.recv() {
                let mut guard = buffer.lock().unwrap_or_else(|poison| poison.into_inner());
                if guard.len() < OUTPUT_LINE_LIMIT {
                    guard.push(line);
                } else {
                    truncated_flag.store(true, Ordering::Relaxed);
                }
            }
        });
        Self { lines, invalid_utf8, truncated }
    }

    pub fn drain(&self) -> Vec<String> {
        let mut guard = self.lines.lock().unwrap_or_else(|poison| poison.into_inner());
        std::mem::take(&mut *guard)
    }

    pub fn invalid_utf8(&self) -> bool {
        self.invalid_utf8.load(Ordering::Relaxed)
    }

    pub fn truncated(&self) -> bool {
        self.truncated.load(Ordering::Relaxed)
    }
}

/// Stderr of a process this session already launched, retained by `capture_stderr`.
pub struct ErrorPump {
    capture: Arc<Mutex<StderrCapture>>,
}

impl ErrorPump {
    pub fn spawn<R: Read + Send + 'static>(reader: R) -> Self {
        let capture = Arc::new(Mutex::new(StderrCapture::default()));
        let writer = capture.clone();
        thread::spawn(move || capture_stderr(reader, writer));
        Self { capture }
    }

    /// Bytes observed since the previous take. The reader keeps running.
    pub fn take(&self) -> (String, u64, bool, bool) {
        let mut guard = self.capture.lock().unwrap_or_else(|poison| poison.into_inner());
        (
            std::mem::take(&mut guard.text),
            std::mem::replace(&mut guard.observed_bytes, 0),
            std::mem::take(&mut guard.invalid_utf8),
            std::mem::take(&mut guard.truncated),
        )
    }
}

fn mi_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => out.push(' '),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn is_result_record(line: &str) -> bool {
    result_header(line).is_some()
}

fn result_for_token(line: &str, token: u64) -> Option<String> {
    let (record_token, _) = result_header(line)?;
    (record_token == token.to_string()).then(|| line.to_owned())
}

fn result_header(line: &str) -> Option<(&str, &str)> {
    let caret = line.find('^')?;
    let token = &line[..caret];
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let after = &line[caret + 1..];
    let class_end = after.find(',').unwrap_or(after.len());
    let result_class = &after[..class_end];
    if !matches!(result_class, "done" | "running" | "connected" | "error" | "exit") {
        return None;
    }
    Some((token, result_class))
}

fn split_prompt(line: &str) -> (&str, bool) {
    if is_prompt_line(line) { ("", true) } else { (line, false) }
}

fn is_prompt_line(line: &str) -> bool {
    line == "(gdb)" || line == "(gdb) "
}

fn stream_records(records: &[String], channel: char) -> String {
    records
        .iter()
        .filter(|record| record.starts_with(channel))
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join("\n")
}

fn decode_mi_string(source: &str) -> Option<String> {
    let bytes = source.as_bytes();
    if bytes.first() != Some(&b'"') { return None; }
    let mut output = Vec::new();
    let mut index = 1;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                if index + 1 != bytes.len() { return None; }
                return String::from_utf8(output).ok();
            }
            b'\\' if index + 1 < bytes.len() => {
                index += 1;
                match bytes[index] {
                    b'a' => output.push(7),
                    b'e' => output.push(27),
                    b'n' => output.push(b'\n'),
                    b'r' => output.push(b'\r'),
                    b't' => output.push(b'\t'),
                    b'b' => output.push(8),
                    b'f' => output.push(12),
                    b'v' => output.push(11),
                    b'\\' => output.push(b'\\'),
                    b'"' => output.push(b'"'),
                    b'\'' => output.push(b'\''),
                    b'?' => output.push(b'?'),
                    b'x' => {
                        index += 1;
                        let start = index;
                        while index < bytes.len() && bytes[index].is_ascii_hexdigit() { index += 1; }
                        if start == index { return None; }
                        let final_digits = &bytes[index.saturating_sub(2).max(start)..index];
                        let value = u8::from_str_radix(std::str::from_utf8(final_digits).ok()?, 16).ok()?;
                        output.push(value);
                        continue;
                    }
                    b'0'..=b'7' => {
                        let start = index;
                        let mut end = index + 1;
                        while end < bytes.len() && end - start < 3 && (b'0'..=b'7').contains(&bytes[end]) { end += 1; }
                        if let Ok(octal) = std::str::from_utf8(&bytes[start..end]) { if let Ok(value) = u8::from_str_radix(octal, 8) { output.push(value); } }
                        index = end - 1;
                    }
                    _ => return None,
                }
            }
            b'\\' => return None,
            byte => output.push(byte),
        }
        index += 1;
    }
    None
}

fn mi_field(record: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=\"");
    let start = record.find(&needle)? + needle.len();
    let bytes = record.as_bytes();
    let mut index = start;
    while index < bytes.len() {
        if bytes[index] == b'\\' { index = (index + 2).min(bytes.len()); continue; }
        if bytes[index] == b'"' { return decode_mi_string(&record[start - 1..=index]); }
        index += 1;
    }
    None
}
