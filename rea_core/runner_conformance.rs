//! REA's runner-conformance checker (census P-05-S1, roadmap A4).
//!
//! Mechanically validates a candidate REA build runner against the published
//! runner contract: docs/runner-contract.md and its machine-readable form
//! core/runner_contract_schema.json, embedded below. The checker observes
//! runtime behavior — real invocations of the candidate — because published
//! catalog input schemas have been found looser than the runtime validators:
//! a runner's self-report alone is never sufficient.
//!
//! The gate is wired into the build computer's program resolution
//! (build_computer::build_programs), so start_build_computer and
//! measure_build_task both refuse a runner that fails conformance and answer
//! with the capability document that names this contract. Receipts bind the
//! verdict to the subject (the program's SHA-256) and to the work (checker and
//! contract versions, UTC timestamp, per-check results) under
//! $XDG_CONFIG_HOME/rea/runner-conformance/<sha256>.json.
//!
//! The probe rules duplicate the production handshake rules on purpose: the
//! checker observes with the contract's rules (contract section 4 and 9-10)
//! while the production path keeps its own parsers. Neither shares mutable
//! state with the other.

use std::io::{BufRead, Read};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{obj, parse, s, Json, Result};
use crate::Json::*;

/// The contract this checker validates against.
pub const CONTRACT: &str = "rea-runner-contract/1";

/// This checker's version; receipts bind to it, so a checker change invalidates
/// every receipt produced by an earlier version.
pub const CHECKER: &str = "rea-runner-conformance/1";

/// The build-in-Rust handoff REA emits when no conformant runner exists (B4
/// pattern; the template follows docs/a8-engine-integrations.md section 3).
pub const HANDOFF: &str = "Build in Rust: a sandbox executor that satisfies the REA runner contract. The contract is published in this tree at docs/runner-contract.md with its machine-readable schema at core/runner_contract_schema.json: the run and conformance verbs and their argv shapes, the local-sandbox handshake line (sandbox_id token local-*, MCP URL token http://.../mcp), the JSON result report (outcome, seconds, checks), exit-code semantics (0 clean, 2 teardown confirmed, 1 reported failure), and the conformance verb rea-build-runner conformance. The runner runs inside the container sandbox REA's build computer supervises. Verify a build: set REA_BUILD_RUNNER_COMMAND to its absolute path and start a build computer; REA answers with the runner-conformance findings.";

/// The machine-readable contract; the checker validates against this file.
const SCHEMA_JSON: &str = include_str!("runner_contract_schema.json");

/// The conformance task the checker's probes ask for (contract section 9).
const CONFORMANCE_TASK: &str = "conformance";

/// The probe bundle's task file, written by the checker itself.
const CONFORMANCE_TASK_STEPS: &str = "[\n  {\n    \"id\": \"conformance\",\n    \"type\": \"conformance\"\n  }\n]\n";

const CONFORMANCE_VERB_BUDGET: Duration = Duration::from_secs(60);
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(120);
const RESULT_BUDGET: Duration = Duration::from_secs(300);
const TEARDOWN_BUDGET: Duration = Duration::from_secs(120);
const TCP_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const DIAGNOSTIC_TAIL: usize = 4096;

// ---------------------------------------------------------------------------
// Public surface
// ---------------------------------------------------------------------------

/// The capability document REA answers with when no runner resolves at all.
/// The message is the build path's own missing-runner sentence; the remediation
/// carries the build-in-Rust handoff naming this contract.
pub fn missing_runner_document(operation: &str, message: &str) -> String {
    capability_document(operation, message, "rea-build-runner", "", &[])
}

/// The conformance gate. Returns Ok(()) when `program` passes every check —
/// writing a receipt that binds the verdict to the program's digest and to this
/// checker's version — or Err with the structured capability document naming
/// the failing checks when it does not. A receipt already on disk for the
/// program's current digest short-circuits the probes.
pub fn ensure_conformant(program: &Path, operation: &str) -> Result<()> {
    let digest = match file_digest(program) {
        Ok(digest) => digest,
        Err(error) => {
            return Err(capability_document(
                operation,
                &format!("REA's build runner at {} cannot be read: {error}.", program.display()),
                "rea-build-runner",
                "",
                &[],
            ))
        }
    };
    let receipt_path = receipt_root().join(format!("{digest}.json"));
    if let Ok(text) = std::fs::read_to_string(&receipt_path) {
        if let Ok(receipt) = parse(&text) {
            if receipt_is_current(&receipt, &digest) {
                return Ok(());
            }
        }
    }
    let schema = match parse(SCHEMA_JSON) {
        Ok(schema) => schema,
        Err(error) => return Err(format!("REA's runner-conformance schema could not be read: {error}.")),
    };
    let (outcomes, probe_directory) = run_checks(program, &schema);
    if outcomes.iter().all(|outcome| outcome.passed) {
        write_receipt(&receipt_path, program, &digest, &outcomes);
        if let Some(directory) = probe_directory {
            let _ = std::fs::remove_dir_all(directory);
        }
        return Ok(());
    }
    let failed = outcomes
        .iter()
        .filter(|outcome| !outcome.passed)
        .map(|outcome| format!("{}: {}", outcome.id, outcome.detail))
        .collect::<Vec<_>>()
        .join("; ");
    let message = format!(
        "REA's build runner at {} did not pass the runner-conformance check ({failed}).",
        program.display()
    );
    if let Some(directory) = probe_directory {
        let _ = std::fs::remove_dir_all(directory);
    }
    Err(capability_document(operation, &message, "rea-build-runner", &digest, &outcomes))
}

// ---------------------------------------------------------------------------
// The check set (contract section 10)
// ---------------------------------------------------------------------------

struct CheckOutcome {
    id: &'static str,
    passed: bool,
    detail: String,
}

/// Runs every check in order and returns the outcomes plus the synthesized
/// probe bundle directory (None when the bundle could not be written, in which
/// case the probes report that).
fn run_checks(program: &Path, schema: &Json) -> (Vec<CheckOutcome>, Option<PathBuf>) {
    let mut outcomes = Vec::new();

    // CHK-1 — the program resolves and is an executable regular file.
    let digest = match executable_identity(program) {
        Ok(digest) => digest,
        Err(error) => {
            outcomes.push(CheckOutcome { id: "CHK-1", passed: false, detail: error });
            return (outcomes, None);
        }
    };
    outcomes.push(CheckOutcome {
        id: "CHK-1",
        passed: true,
        detail: format!("the program at {} is an executable regular file (sha256 {})", program.display(), digest),
    });

    let probe_directory = match write_probe_bundle() {
        Ok(directory) => Some(directory),
        Err(error) => {
            outcomes.push(CheckOutcome { id: "CHK-2", passed: false, detail: format!("the probe bundle could not be written: {error}") });
            return (outcomes, None);
        }
    };
    let bundle = probe_directory.clone().expect("written above");

    // CHK-2 — the conformance verb exits 0 within budget and prints a report.
    let verb = run_capturing(program, &["conformance"], CONFORMANCE_VERB_BUDGET);
    let report_line = verb.stdout.lines().rev().find(|line| {
        let trimmed = line.trim();
        trimmed.starts_with('{') && parse(trimmed).is_ok()
    });
    let mut report = None;
    if verb.timed_out {
        outcomes.push(CheckOutcome { id: "CHK-2", passed: false, detail: format!("the conformance verb did not finish within {}s", CONFORMANCE_VERB_BUDGET.as_secs()) });
    } else if verb.code != Some(0) {
        outcomes.push(CheckOutcome { id: "CHK-2", passed: false, detail: format!("the conformance verb exited with {}", exit_text(verb.code)) });
    } else if let Some(line) = report_line {
        report = parse(line.trim()).ok();
        outcomes.push(CheckOutcome { id: "CHK-2", passed: true, detail: "the conformance verb exited 0 and printed a JSON report".into() });
    } else {
        outcomes.push(CheckOutcome { id: "CHK-2", passed: false, detail: format!("the conformance verb printed no JSON report (exit {}); stderr: {}", exit_text(verb.code), tail(&verb.stderr)) });
    }

    // CHK-3 — the conformance report validates against the published schema.
    let conformance_schema = schema.get("conformance_report").and_then(|entry| entry.get("schema")).ok();
    match (&report, conformance_schema) {
        (Some(report), Some(conformance_schema)) => {
            let mut findings = Vec::new();
            validate(report, conformance_schema, "conformance report", &mut findings);
            if findings.is_empty() {
                outcomes.push(CheckOutcome { id: "CHK-3", passed: true, detail: "the conformance report validates against the published schema".into() });
            } else {
                outcomes.push(CheckOutcome { id: "CHK-3", passed: false, detail: findings.join("; ") });
            }
        }
        (None, _) => outcomes.push(CheckOutcome { id: "CHK-3", passed: false, detail: "no conformance report to validate".into() }),
        (_, None) => outcomes.push(CheckOutcome { id: "CHK-3", passed: false, detail: "the published schema carries no conformance_report schema".into() }),
    }

    // CHK-4 + CHK-6 — the start-shape probe: handshake tokens, TCP reachability
    // of the MCP URL, and the teardown exit code.
    let handshake = run_handshake_probe(program, &bundle);
    let mut handshake_findings = Vec::new();
    match &handshake.sandbox_id {
        Some(id) => handshake_findings.push(format!("sandbox_id {id}")),
        None => handshake_findings.push("no sandbox_id token".into()),
    }
    match &handshake.mcp_url {
        Some(url) => handshake_findings.push(format!("mcp_url {url}")),
        None => handshake_findings.push("no mcp_url token".into()),
    }
    let handshake_passed = handshake.sandbox_id.is_some() && handshake.mcp_url.is_some() && handshake.tcp_reachable;
    outcomes.push(CheckOutcome {
        id: "CHK-4",
        passed: handshake_passed,
        detail: if handshake_passed {
            format!("{}; the mcp_url is TCP-reachable", handshake_findings.join("; "))
        } else {
            format!("{}; mcp_url TCP-reachable: {}; stderr: {}", handshake_findings.join("; "), handshake.tcp_reachable, tail(&handshake.stderr_tail))
        },
    });
    let teardown_passed = !handshake.timed_out && matches!(handshake.teardown_code, Some(0) | Some(2));
    outcomes.push(CheckOutcome {
        id: "CHK-6",
        passed: teardown_passed,
        detail: if teardown_passed {
            format!("stdin EOF tore the runner down with exit {}", exit_text(handshake.teardown_code))
        } else if handshake.timed_out {
            format!("the runner did not exit within the {}s teardown budget after stdin EOF", TEARDOWN_BUDGET.as_secs())
        } else {
            format!("the runner exited with {} after stdin EOF; the contract confirms only 0 and 2", exit_text(handshake.teardown_code))
        },
    });

    // CHK-5 — the result-shape probe: exit 0 and a valid result report.
    let result_path = bundle.join("result.json");
    let result = run_capturing(
        program,
        &["run", &bundle.to_string_lossy(), "--task", CONFORMANCE_TASK, "--result-file", &result_path.to_string_lossy()],
        RESULT_BUDGET,
    );
    let result_text = std::fs::read_to_string(&result_path).ok();
    let mut result_findings = Vec::new();
    let result_report = result_text.as_deref().and_then(|text| parse(text).ok());
    let result_schema = schema.get("result_report").and_then(|entry| entry.get("schema")).ok();
    let mut passed = true;
    if result.timed_out {
        passed = false;
        result_findings.push(format!("the result probe did not finish within {}s", RESULT_BUDGET.as_secs()));
    } else if result.code != Some(0) {
        passed = false;
        result_findings.push(format!("the result probe exited with {}", exit_text(result.code)));
    }
    match (&result_report, result_schema) {
        (Some(report), Some(result_schema)) => {
            validate(report, result_schema, "result report", &mut result_findings);
            match report.get("outcome").and_then(Json::text) {
                Ok("passed") => {}
                Ok(other) => {
                    passed = false;
                    result_findings.push(format!("the conformance task reported outcome {other:?}, expected \"passed\""));
                }
                Err(_) => {
                    passed = false;
                    result_findings.push("the result report carries no outcome".into());
                }
            }
        }
        (None, _) => {
            passed = false;
            result_findings.push(format!("the result probe wrote no readable result report at {}", result_path.display()));
        }
        (_, None) => {
            passed = false;
            result_findings.push("the published schema carries no result_report schema".into());
        }
    }
    outcomes.push(CheckOutcome {
        id: "CHK-5",
        passed,
        detail: if passed {
            "the result probe exited 0 and wrote a result report that validates with outcome passed".into()
        } else {
            format!("{}; stderr: {}", result_findings.join("; "), tail(&result.stderr))
        },
    });

    (outcomes, probe_directory)
}

/// CHK-1: the program is an executable regular file; returns its SHA-256.
fn executable_identity(program: &Path) -> Result<String> {
    let canonical = std::fs::canonicalize(program)
        .map_err(|error| format!("{} cannot be read: {error}.", program.display()))?;
    let metadata = std::fs::metadata(&canonical)
        .map_err(|error| format!("{} cannot be inspected: {error}.", canonical.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file.", canonical.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(format!("{} is not executable on this host.", canonical.display()));
        }
    }
    let bytes = std::fs::read(&canonical)
        .map_err(|error| format!("{} cannot be read: {error}.", canonical.display()))?;
    Ok(crate::tls_keylog::sha256_hex(&bytes))
}

fn file_digest(program: &Path) -> Result<String> {
    let bytes = std::fs::read(program)
        .map_err(|error| format!("{} cannot be read: {error}.", program.display()))?;
    Ok(crate::tls_keylog::sha256_hex(&bytes))
}

// ---------------------------------------------------------------------------
// The conformance bundle (contract section 9)
// ---------------------------------------------------------------------------

fn write_probe_bundle() -> Result<PathBuf> {
    let unique = format!(
        "rea-runner-conformance-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_nanos()).unwrap_or(0)
    );
    let directory = crate::root_hygiene::runtime_scratch_root().join(unique);
    std::fs::create_dir_all(directory.join("tasks"))
        .map_err(|error| format!("{} could not be created: {error}.", directory.display()))?;
    std::fs::write(directory.join("tasks").join("conformance.json"), CONFORMANCE_TASK_STEPS)
        .map_err(|error| format!("the probe task file could not be written: {error}."))?;
    Ok(directory)
}

// ---------------------------------------------------------------------------
// The probes
// ---------------------------------------------------------------------------

struct ProbeRun {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    timed_out: bool,
}

/// Runs the program to completion within `budget`, capturing both streams.
fn run_capturing(program: &Path, args: &[&str], budget: Duration) -> ProbeRun {
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            return ProbeRun { code: None, stdout: String::new(), stderr: error.to_string(), timed_out: false };
        }
    };
    drain_capturing(&mut child, budget)
}

fn drain_capturing(child: &mut Child, budget: Duration) -> ProbeRun {
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (sender, receiver) = mpsc::channel::<StreamBytes>();
    if let Some(stream) = stdout {
        let sender = sender.clone();
        std::thread::spawn(move || drain_stream_tagged(stream, sender, 0));
    }
    if let Some(stream) = stderr {
        let sender = sender.clone();
        std::thread::spawn(move || drain_stream_tagged(stream, sender, 1));
    }
    drop(sender);
    let deadline = Instant::now() + budget;
    let mut timed_out = false;
    let code = loop {
        if let Ok(Some(status)) = child.try_wait() {
            break status.code();
        }
        if Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(POLL_INTERVAL);
    };
    let (stdout, stderr) = collect(receiver);
    ProbeRun { code, stdout, stderr, timed_out }
}

struct StreamBytes {
    /// 0 for the runner's stdout, 1 for its stderr.
    stream: u8,
    bytes: Vec<u8>,
}

fn drain_stream_tagged<R: Read + Send + 'static>(stream: R, sender: mpsc::Sender<StreamBytes>, tag: u8) {
    let mut reader = std::io::BufReader::new(stream);
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        match reader.read_until(b'\n', &mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if sender.send(StreamBytes { stream: tag, bytes: buffer.clone() }).is_err() {
                    break;
                }
            }
        }
    }
}

fn collect(receiver: mpsc::Receiver<StreamBytes>) -> (String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    // Waits for both drain threads to finish (the channel disconnects when
    // their senders drop at stream end), so no captured line is lost.
    while let Ok(chunk) = receiver.recv() {
        if chunk.stream == 1 {
            stderr.extend_from_slice(&chunk.bytes);
        } else {
            stdout.extend_from_slice(&chunk.bytes);
        }
    }
    (String::from_utf8_lossy(&stdout).into_owned(), String::from_utf8_lossy(&stderr).into_owned())
}

struct HandshakeProbe {
    sandbox_id: Option<String>,
    mcp_url: Option<String>,
    tcp_reachable: bool,
    teardown_code: Option<i32>,
    timed_out: bool,
    stderr_tail: String,
}

/// The start-shape probe (contract sections 3, 4, 6): spawn with the start
/// shape, scan both streams for the handshake tokens, TCP-probe the MCP URL
/// while the runner is alive, then drop stdin and wait for the teardown exit.
fn run_handshake_probe(program: &Path, bundle: &Path) -> HandshakeProbe {
    let mut command = Command::new(program);
    command
        .arg("run")
        .arg(bundle)
        .args(["--task", CONFORMANCE_TASK, "--keep", "--env-sandbox", "local", "--no-emulate"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            return HandshakeProbe {
                sandbox_id: None,
                mcp_url: None,
                tcp_reachable: false,
                teardown_code: None,
                timed_out: false,
                stderr_tail: error.to_string(),
            }
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdin = child.stdin.take();
    let (sender, receiver) = mpsc::channel::<StreamBytes>();
    let mut readers = Vec::new();
    if let Some(stream) = stdout {
        let sender = sender.clone();
        readers.push(std::thread::spawn(move || drain_stream_tagged(stream, sender, 0)));
    }
    if let Some(stream) = stderr {
        let sender = sender.clone();
        readers.push(std::thread::spawn(move || drain_stream_tagged(stream, sender, 1)));
    }
    drop(sender);

    let mut sandbox_id = String::new();
    let mut mcp_url = String::new();
    let mut stderr_tail = String::new();
    let mut tcp_reachable = false;
    let deadline = Instant::now() + HANDSHAKE_BUDGET;
    while Instant::now() < deadline {
        while let Ok(chunk) = receiver.try_recv() {
            let line = String::from_utf8_lossy(&chunk.bytes).into_owned();
            if chunk.stream == 1 {
                stderr_tail.push_str(&line);
                if stderr_tail.len() > DIAGNOSTIC_TAIL {
                    let excess = stderr_tail.len() - DIAGNOSTIC_TAIL;
                    stderr_tail.drain(..excess);
                }
            }
            if sandbox_id.is_empty() {
                if let Some(id) = scan_sandbox_id(&line) {
                    sandbox_id = id;
                }
            }
            if mcp_url.is_empty() {
                if let Some(url) = scan_mcp_url(&line) {
                    mcp_url = url;
                }
            }
        }
        if !sandbox_id.is_empty() && !mcp_url.is_empty() {
            tcp_reachable = mcp_url_reachable(&mcp_url);
            break;
        }
        if let Ok(Some(_)) = child.try_wait() {
            // Drain whatever remains before declaring the handshake short.
            while let Ok(chunk) = receiver.try_recv() {
                let line = String::from_utf8_lossy(&chunk.bytes).into_owned();
                if chunk.stream == 1 {
                    stderr_tail.push_str(&line);
                }
                if sandbox_id.is_empty() {
                    if let Some(id) = scan_sandbox_id(&line) {
                        sandbox_id = id;
                    }
                }
                if mcp_url.is_empty() {
                    if let Some(url) = scan_mcp_url(&line) {
                        mcp_url = url;
                    }
                }
            }
            break;
        }
        std::thread::sleep(POLL_INTERVAL);
    }

    // Teardown (contract section 6): drop stdin, signal, wait the budget.
    drop(stdin);
    let mut signalled = false;
    let teardown_deadline = Instant::now() + TEARDOWN_BUDGET;
    let mut timed_out = false;
    let teardown_code = loop {
        if let Ok(Some(status)) = child.try_wait() {
            break status.code();
        }
        if !signalled {
            signalled = true;
            #[cfg(unix)]
            {
                if let Ok(pid) = i32::try_from(child.id()) {
                    let _ = unsafe { kill(pid, SIGINT) };
                }
            }
            #[cfg(windows)]
            {
                // The production path terminates the tree on Windows; the
                // probe relies on the timeout kill below for the same duty.
            }
        }
        if Instant::now() >= teardown_deadline {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(POLL_INTERVAL);
    };

    // The process is reaped, so both drain threads finish at stream end; join
    // them, then take whatever lines were still in flight for the report.
    for reader in readers {
        let _ = reader.join();
    }
    while let Ok(chunk) = receiver.try_recv() {
        if chunk.stream == 1 {
            stderr_tail.push_str(&String::from_utf8_lossy(&chunk.bytes));
        }
    }
    if stderr_tail.len() > DIAGNOSTIC_TAIL {
        let excess = stderr_tail.len() - DIAGNOSTIC_TAIL;
        stderr_tail.drain(..excess);
    }

    HandshakeProbe {
        sandbox_id: if sandbox_id.is_empty() { None } else { Some(sandbox_id) },
        mcp_url: if mcp_url.is_empty() { None } else { Some(mcp_url) },
        tcp_reachable,
        teardown_code,
        timed_out,
        stderr_tail,
    }
}

#[cfg(unix)]
const SIGINT: i32 = 2;

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
}

/// Whether the handshake's MCP URL answers a TCP connection within the probe
/// timeout (contract section 4: the runner serves an MCP endpoint there).
fn mcp_url_reachable(url: &str) -> bool {
    let rest = url.strip_prefix("http://").unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().unwrap_or(80)),
        None => (authority, 80),
    };
    let host = host.trim_matches(|character: char| matches!(character, '[' | ']'));
    if host.is_empty() {
        return false;
    }
    let address = format!("{host}:{port}");
    let Ok(mut addresses) = address.to_socket_addrs() else { return false };
    addresses.any(|address| TcpStream::connect_timeout(&address, TCP_PROBE_TIMEOUT).is_ok())
}

// ---------------------------------------------------------------------------
// The handshake token rules (contract section 4; the production parsers at
// build_computer.rs:2175-2210 apply the same rules to the same streams)
// ---------------------------------------------------------------------------

fn strip_terminal_control(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '\u{1b}' {
            if chars.next() == Some('[') {
                for code in chars.by_ref() {
                    if code.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else if chars.peek().is_some() {
                chars.next();
            }
        } else if !character.is_control() || character == '\t' {
            output.push(character);
        }
    }
    output
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && name.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'))
}

fn scan_sandbox_id(line: &str) -> Option<String> {
    strip_terminal_control(line).split_whitespace().find_map(|token| {
        let token = token.trim_matches(|character: char| !character.is_ascii_alphanumeric() && !matches!(character, '-' | '_' | '.'));
        if token.starts_with("local-") && safe_name(token) {
            Some(token.to_owned())
        } else {
            None
        }
    })
}

fn scan_mcp_url(line: &str) -> Option<String> {
    strip_terminal_control(line).split_whitespace().find_map(|token| {
        let token = token.trim_matches(|character: char| matches!(character, '\'' | '"' | ',' | ')' | ']' | '}'));
        if !token.starts_with("http://") {
            return None;
        }
        let path = token.split(['?', '#']).next().unwrap_or(token);
        if path.ends_with("/mcp") {
            Some(token.to_owned())
        } else {
            None
        }
    })
}

// ---------------------------------------------------------------------------
// The restricted schema validator (type / required / properties / enum — the
// subset the published schema uses, so schema and validator cannot drift)
// ---------------------------------------------------------------------------

fn type_matches(value: &Json, spec: &Json) -> bool {
    let specs: Vec<&str> = match spec {
        Str(one) => vec![one.as_str()],
        Arr(items) => items.iter().filter_map(|item| item.text().ok()).collect(),
        _ => return true,
    };
    specs.iter().any(|name| match (*name, value) {
        ("object", Obj(_)) => true,
        ("string", Str(_)) => true,
        ("number", Num(text)) => text.parse::<f64>().is_ok(),
        ("integer", Num(text)) => text.parse::<i64>().is_ok(),
        ("boolean", Bool(_)) => true,
        ("array", Arr(_)) => true,
        ("null", Null) => true,
        _ => false,
    })
}

fn type_text(spec: &Json) -> String {
    match spec {
        Str(one) => one.clone(),
        Arr(items) => items
            .iter()
            .filter_map(|item| item.text().ok())
            .collect::<Vec<_>>()
            .join(" or "),
        _ => "any".into(),
    }
}

fn validate(value: &Json, schema: &Json, at: &str, findings: &mut Vec<String>) {
    let Obj(fields) = schema else { return };
    if let Some(spec) = fields.map.get("type") {
        if !type_matches(value, spec) {
            findings.push(format!("{at}: expected {}", type_text(spec)));
            return;
        }
    }
    if let Some(required) = fields.map.get("required") {
        if let (Arr(keys), Obj(_)) = (required, value) {
            for key in keys {
                if let Ok(name) = key.text() {
                    if value.get(name).is_err() {
                        findings.push(format!("{at}: missing required field {name}"));
                    }
                }
            }
        }
    }
    if let Some(Obj(properties)) = fields.map.get("properties") {
        if let Obj(object) = value {
            for (name, sub) in &properties.map {
                if let Some(child) = object.get(name) {
                    validate(child, sub, &format!("{at}.{name}"), findings);
                }
            }
        }
    }
    if let Some(enum_values) = fields.map.get("enum") {
        if let Arr(values) = enum_values {
            let allowed: Vec<&str> = values.iter().filter_map(|item| item.text().ok()).collect();
            match value {
                Str(text) => {
                    if !allowed.contains(&text.as_str()) {
                        findings.push(format!("{at}: {text:?} is not one of the allowed values"));
                    }
                }
                Null => {}
                _ => findings.push(format!("{at}: expected a string value for the enumerated field")),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Receipts (trust evidence bound to the subject and the work)
// ---------------------------------------------------------------------------

fn receipt_root() -> PathBuf {
    let root = match std::env::var_os("XDG_CONFIG_HOME") {
        // The XDG Base Directory Specification says these variables name
        // absolute paths, and a relative one is ignored: the same rule the
        // build path's secret folder applies.
        Some(base) if !base.is_empty() && Path::new(&base).is_absolute() => PathBuf::from(base),
        _ => home_directory().join(".config"),
    };
    root.join("rea").join("runner-conformance")
}

fn home_directory() -> PathBuf {
    for name in ["HOME", "USERPROFILE"] {
        if let Some(value) = std::env::var_os(name) {
            if !value.is_empty() {
                return PathBuf::from(value);
            }
        }
    }
    PathBuf::from(".")
}

fn write_receipt(path: &Path, program: &Path, digest: &str, outcomes: &[CheckOutcome]) {
    let receipt = obj(vec![
        ("verdict", s("conformant")),
        ("subject", obj(vec![
            ("program", s(&program.to_string_lossy())),
            ("sha256", s(digest)),
        ])),
        ("work", obj(vec![
            ("checker", s(CHECKER)),
            ("contract", s(CONTRACT)),
            ("checked_at_utc", s(&utc_now())),
            ("checks", Arr(outcomes.iter().map(|outcome| obj(vec![
                ("id", s(outcome.id)),
                ("passed", Bool(outcome.passed)),
                ("detail", s(&outcome.detail)),
            ])).collect())),
        ])),
    ]);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, receipt.string());
}

fn receipt_is_current(receipt: &Json, digest: &str) -> bool {
    let verdict = receipt.get("verdict").and_then(Json::text).unwrap_or("");
    if verdict != "conformant" {
        return false;
    }
    let work = match receipt.get("work") {
        Ok(work) => work,
        Err(_) => return false,
    };
    if work.get("checker").and_then(Json::text).unwrap_or("") != CHECKER {
        return false;
    }
    if work.get("contract").and_then(Json::text).unwrap_or("") != CONTRACT {
        return false;
    }
    let subject = match receipt.get("subject") {
        Ok(subject) => subject,
        Err(_) => return false,
    };
    if subject.get("sha256").and_then(Json::text).unwrap_or("") != digest {
        return false;
    }
    match work.get("checks").and_then(Json::array) {
        Ok(checks) => checks.iter().all(|check| {
            matches!(check.get("passed"), Ok(Bool(true)))
        }),
        Err(_) => false,
    }
}

fn utc_now() -> String {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_secs()).unwrap_or(0);
    let (year, month, day) = civil_from_days((seconds / 86400) as i64);
    let clock = seconds % 86400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        clock / 3600,
        (clock / 60) % 60,
        clock % 60
    )
}

/// Days since the Unix epoch to a civil date (the standard era arithmetic).
fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let shifted = days + 719468;
    let era = if shifted >= 0 { shifted } else { shifted - 146096 } / 146097;
    let day_of_era = (shifted - era * 146097) as u64;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

// ---------------------------------------------------------------------------
// The capability document
// ---------------------------------------------------------------------------

fn capability_document(operation: &str, message: &str, provider_id: &str, digest: &str, outcomes: &[CheckOutcome]) -> String {
    let mut details = vec![
        ("provider_id", s(provider_id)),
        ("operation", s(operation)),
        ("reason", s(message)),
        ("contract", s(CONTRACT)),
        ("contract_document", s("docs/runner-contract.md")),
        ("contract_schema", s("core/runner_contract_schema.json")),
    ];
    if !digest.is_empty() {
        details.push(("program_digest", s(digest)));
    }
    if !outcomes.is_empty() {
        details.push((
            "conformance",
            obj(vec![
                ("verdict", s("non_conformant")),
                ("checker", s(CHECKER)),
                ("checks", Arr(outcomes.iter().map(|outcome| obj(vec![
                    ("id", s(outcome.id)),
                    ("passed", Bool(outcome.passed)),
                    ("detail", s(&outcome.detail)),
                ])).collect())),
            ]),
        ));
    }
    obj(vec![
        ("error", obj(vec![
            ("code", s("capability_unavailable")),
            ("category", s("unsupported_provider")),
            ("message", s(message)),
            ("retryable", Bool(false)),
            ("remediation", obj(vec![("action", s(HANDOFF))])),
            ("details", obj(details)),
        ])),
    ])
    .string()
}

fn exit_text(code: Option<i32>) -> String {
    match code {
        Some(code) => code.to_string(),
        None => "an unknown status".into(),
    }
}

fn tail(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return "nothing".into();
    }
    let taken: String = trimmed.chars().take(DIAGNOSTIC_TAIL).collect();
    taken
}