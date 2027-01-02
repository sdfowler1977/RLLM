//! In-process native image and debugger-session engine.

#[path = "../incremental_digest.rs"]
mod digest;
mod debug_runtime;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
pub(crate) mod linux;

use crate::Json;
use crate::Json::{Arr, Bool, Null, Num, Obj, Str};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
// The first-party shell executor below imports Command in its own scope;
// the only remaining top-level user is the non-windows inferior spawn.
#[cfg(not(windows))]
use std::process::Command;
#[cfg(not(windows))]
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
#[path = "windows.rs"]
mod windows;

const RECENT_RECORDS: usize = 256;

#[derive(Clone)]
struct Function {
    name: String,
    address: u64,
    size: u64,
}

struct CodeSegment {
    address: u64,
    bytes: Vec<u8>,
}

#[derive(Clone, Copy)]
enum HybridCodeKind {
    Arm64,
    X64,
}

#[derive(Clone, Copy)]
struct HybridCodeRange {
    start_rva: u64,
    length: u64,
    kind: HybridCodeKind,
}

struct Target {
    path: String,
    bytes: Vec<u8>,
    sha256: String,
    format: String,
    architecture: String,
    image_base: u64,
    image_size: u64,
    entry: Option<u64>,
    code: Option<crate::x86_decode::CodeImage>,
    arm_code: Vec<CodeSegment>,
    hybrid_code_ranges: Vec<HybridCodeRange>,
    functions: Vec<Function>,
    code_error: Option<String>,
}

struct Breakpoint {
    number: u64,
    address: u64,
    enabled: bool,
    expression: String,
    kind: BreakpointKind,
}

#[derive(Clone, Copy)]
enum BreakpointKind {
    Software,
    Watch { size: u8, access: WatchAccessKind },
}

#[derive(Clone, Copy)]
enum WatchAccessKind { Read, Write, ReadWrite }

struct Session {
    id: String,
    target: Option<Target>,
    inferior_tty: Option<String>,
    inferior_tty_verified: bool,
    records: Vec<String>,
    records_truncated: bool,
    stderr: String,
    stderr_observed_bytes: u64,
    stderr_invalid_utf8: bool,
    stderr_truncated: bool,
    closed_reason: Option<String>,
    closed_reason_code: Option<&'static str>,
    args: Vec<String>,
    cwd: Option<PathBuf>,
    pagination: bool,
    confirmation: bool,
    disassembly_flavor: String,
    breakpoints: Vec<Breakpoint>,
    next_breakpoint: u64,
    last_exit: Option<(u32, Option<i32>)>,
    output_truncated: bool,
    live_status: Arc<Mutex<SessionStatusData>>,
    gdb: Option<debug_runtime::Runtime>,
    console_gdb: Option<debug_runtime::Runtime>,
    #[cfg(windows)]
    debugger: windows::Debugger,
    #[cfg(target_os = "linux")]
    debugger: linux::Debugger,
}

#[derive(Clone)]
struct TargetEvidence {
    path: String,
    sha256: String,
    format: String,
    architecture: String,
}

impl TargetEvidence {
    fn from_target(target: &Target) -> Self {
        Self {
            path: target.path.clone(),
            sha256: target.sha256.clone(),
            format: target.format.clone(),
            architecture: target.architecture.clone(),
        }
    }
}

#[derive(Clone)]
struct SessionStatusData {
    target: Option<TargetEvidence>,
    records: Vec<String>,
    records_truncated: bool,
    stderr: String,
    stderr_observed_bytes: u64,
    stderr_invalid_utf8: bool,
    stderr_truncated: bool,
    inferior_tty: Option<String>,
    inferior_tty_verified: bool,
    closed_reason: Option<String>,
    closed_reason_code: Option<String>,
}

fn sessions() -> &'static Mutex<BTreeMap<String, Arc<Mutex<Session>>>> {
    static SESSIONS: OnceLock<Mutex<BTreeMap<String, Arc<Mutex<Session>>>>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(windows)]
fn session_interruptors() -> &'static Mutex<BTreeMap<String, windows::Interrupter>> {
    static INTERRUPTORS: OnceLock<Mutex<BTreeMap<String, windows::Interrupter>>> = OnceLock::new();
    INTERRUPTORS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn session_statuses() -> &'static Mutex<BTreeMap<String, Arc<Mutex<SessionStatusData>>>> {
    static STATUSES: OnceLock<Mutex<BTreeMap<String, Arc<Mutex<SessionStatusData>>>>> = OnceLock::new();
    STATUSES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "start_gdb_session" => start(args),
        "gdb_console" => console(args),
        "gdb_session_status" => status(args),
        "close_gdb_session" => close(args),
        _ => Err(format!("{tool} is not implemented in this build")),
    }
}

#[cfg(windows)]
pub(crate) fn observe_calls(args: &Json) -> Result<Json, String> {
    let document = crate::session_db::active_document().ok_or("No binary is open")?;
    let target = load_target(&document.path.to_string_lossy())?;
    let operation = "observe_native_calls";
    let limit = |key: &str, default: u64| args.get(key).ok().and_then(|v| match v { Num(n) => n.parse().ok(), _ => None }).unwrap_or(default);
    let capture_limit = |key: &str, default: usize| args.get("capture_limits").ok().and_then(|v| v.get(key).ok()).and_then(|v| match v { Num(n) => n.parse().ok(), _ => None }).unwrap_or(default);
    let duration = limit("duration_ms", 5000);
    let max_events = limit("max_events", 1000);
    let register_count = limit("argument_registers", 8) as usize;
    let frames = limit("backtrace_frames", 0).min(capture_limit("trace_frames", 64) as u64) as usize;
    let trace_limit = capture_limit("trace_bytes", 4 * 1024 * 1024);
    let output_limit = capture_limit("output_bytes", 1024 * 1024);
    let other_limit = capture_limit("other_stops", 1000);
    let mut points = Vec::new();
    let breaks = args.get("breakpoints")?.array()?;
    for (index, point) in breaks.iter().enumerate() {
        if crate::field(point,"kind")? != "function" {
            return Err(crate::evidence_bundle::admission::capability(operation,"native-debugger","Objective-C method tracing requires a macOS target and runtime","This Windows process has no Objective-C runtime",None));
        }
        let name = crate::field(point,"name")?;
        if let Ok(module) = crate::field(point,"module") {
            if !Path::new(&target.path).file_name().is_some_and(|file| file.to_string_lossy().eq_ignore_ascii_case(module)) {
                return Err(format!("Selected module {module} is not the opened executable"));
            }
        }
        let address = target.functions.iter().find(|f|f.name==name).map(|f|f.address)
            .or_else(||name.strip_prefix("0x").and_then(|value|u64::from_str_radix(value,16).ok()))
            .ok_or_else(||format!("Function {name} has no address in the selected executable"))?;
        points.push(windows::Point { number:index as u64+1,address,enabled:true,expression:name.to_owned(),kind:windows::PointKind::Software });
    }
    let arguments = match args.get("arguments") { Ok(Arr(values))=>values.iter().map(|v|v.text().map(str::to_owned)).collect::<Result<Vec<_>,_>>()?, _=>Vec::new() };
    let cwd = args.get("working_directory").ok().and_then(|v|v.text().ok()).map(PathBuf::from);
    let mut environment = BTreeMap::new();
    if let Ok(Obj(values))=args.get("environment") {
        for (key,value) in values {
            let value=value.text()?;
            if key.is_empty() || key.contains(['=','\0']) || value.contains('\0') { return Err("Invalid environment override".into()); }
            environment.insert(key.clone(),value.to_owned());
        }
    }
    let debugger = windows::Debugger::new();
    let interrupter = debugger.interrupter();
    let (cancel,wait) = std::sync::mpsc::channel();
    let deadline_reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let timer_deadline = deadline_reached.clone();
    let timer = std::thread::spawn(move || {
        if wait.recv_timeout(std::time::Duration::from_millis(duration)).is_ok() { return; }
        timer_deadline.store(true, Ordering::Release);
        // Launch can still be creating the process when the deadline expires.
        // Keep checking until its handle is published or capture is cleaned up.
        loop {
            let _ = interrupter.terminate();
            match wait.recv_timeout(std::time::Duration::from_millis(10)) {
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {},
                _ => break,
            }
        }
    });
    let observed = (|| -> Result<Json,String> {
        let started=std::time::Instant::now();
        let mut outcome=debugger.launch_environment(target.path.clone(),arguments,cwd,target.image_base,target.image_size,points.clone(),native_code_ranges(&target),environment)?;
        let mut events=Vec::new(); let mut other_stops=Vec::new(); let mut trace_bytes=0usize;
        let mut stdout=String::new(); let mut stderr=String::new(); let mut truncated=false;
        let mut stopped_by="process-exited";
        loop {
            for (output,source) in [(&mut stdout,&outcome.stdout),(&mut stderr,&outcome.stderr)] {
                let mut count=source.len().min(output_limit.saturating_sub(output.len()));
                while !source.is_char_boundary(count) {count-=1;}
                output.push_str(&source[..count]); truncated|=count<source.len();
            }
            truncated|=outcome.truncated;
            if deadline_reached.load(Ordering::Acquire) || started.elapsed().as_millis()>=duration as u128 {stopped_by="duration";break;}
            if outcome.exit_code.is_some() {break;}
            let reason=outcome.stop_reason.as_deref().unwrap_or("unknown");
            if let Some(point)=points.iter().find(|point|reason==format!("breakpoint {}",point.number)) {
                let registers=debugger.registers()?;
                let names:Vec<String>=if target.architecture=="aarch64" {(0..register_count).map(|i|format!("x{i}")).collect()}else{["rcx","rdx","r8","r9"].iter().take(register_count).map(|r|r.to_string()).collect()};
                let selected=registers.lines().filter(|line|line.split_whitespace().next().is_some_and(|name|names.iter().any(|n|n==name))).map(|line|Str(line.to_owned())).collect();
                let event=object(vec![("kind",Str("function-entry".into())),("symbol",Str(point.expression.clone())),("module",Str(target.path.clone())),("address",Str(format!("0x{:x}",outcome.pc.unwrap_or(0)))),("thread_id",outcome.thread_id.map(|id|Num(id.to_string())).unwrap_or(Null)),("argument_registers",Arr(selected)),("frames",if frames>0{Str(debugger.stack(frames)?)}else{Null})]);
                trace_bytes=trace_bytes.saturating_add(event.string().len());
                if trace_bytes>trace_limit {truncated=true;stopped_by="trace-bytes";break;}
                events.push(event);
                if events.len() as u64>=max_events {stopped_by="max-events";break;}
            } else {
                if other_stops.len()>=other_limit {truncated=true;stopped_by="other-stops";break;}
                other_stops.push(Str(reason.to_owned()));
            }
            outcome=debugger.resume(windows::ResumeKind::Continue,None)?;
        }
        Ok(object(vec![("events",Arr(events)),("other_stops",Arr(other_stops)),("stdout",Str(stdout)),("stderr",Str(stderr)),("truncated",Bool(truncated)),("stopped_by",Str(stopped_by.into())),("process_id",outcome.pid.map(|id|Num(id.to_string())).unwrap_or(Null)),("exit_code",outcome.exit_code.map(|code|Num(code.to_string())).unwrap_or(Null))]))
    })();
    let cleanup=debugger.terminate();
    let _=cancel.send(());let _=timer.join();debugger.close();
    let cleanup = cleanup?;
    let mut result=observed?;
    if let Obj(fields)=&mut result {
        for (key, tail) in [("stdout", cleanup.stdout), ("stderr", cleanup.stderr)] {
            if let Some(Str(output)) = fields.get_mut(key) {
                let mut count = tail.len().min(output_limit.saturating_sub(output.len()));
                while !tail.is_char_boundary(count) { count -= 1; }
                output.push_str(&tail[..count]);
                if count < tail.len() { fields.insert("truncated".into(), Bool(true)); }
            }
        }
        if cleanup.truncated { fields.insert("truncated".into(), Bool(true)); }
        fields.insert("exit_code".into(), cleanup.exit_code.map(|code|Num(code.to_string())).unwrap_or(Null));
        fields.insert("cleanup".into(),Str("terminated".into()));
    }
    let subject=object(vec![("identity",object(vec![("kind",Str("file".into())),("sha256",Str(target.sha256)),("format",Str(target.format)),("architecture",Str(target.architecture)),("selection",Null)])),("name",Str(document.path.file_name().unwrap_or_default().to_string_lossy().into_owned())),("local_path",Str(target.path))]);
    crate::desktop_app::evidence_envelope_with_metadata(operation,args.clone(),subject,result,"observed","controlled-replay",vec!["Windows function entries use native software breakpoints; frames are bounded native stack observations. Objective-C selectors are unavailable on this host.".into()],Vec::new(),Vec::new(),Null,"native-debugger","Native debugger","rea.native-call-observation")
}

#[cfg(windows)]
fn native_windows_is_arm64() -> bool {
    std::env::var("PROCESSOR_ARCHITEW6432")
        .or_else(|_| std::env::var("PROCESSOR_ARCHITECTURE"))
        .is_ok_and(|architecture| architecture.to_ascii_uppercase().contains("ARM64"))
}

#[cfg(not(windows))]
fn native_windows_is_arm64() -> bool { false }

fn start(args: &Json) -> Result<Json, String> {
    let fields = fields(args)?;
    only_keys(fields, &["executable", "inferior_tty"])?;
    let selected = optional_text(fields, "executable")?;
    let tty = optional_text(fields, "inferior_tty")?;
    if selected.is_some_and(|value| value.is_empty() || value.contains('\0')) {
        return Err(input_error(
            "start_gdb_session",
            "executable",
            "The executable path must be non-empty and must not contain NUL.",
        ));
    }
    if tty.is_some_and(|value| value.is_empty() || value.contains('\0')) {
        return Err(input_error(
            "start_gdb_session",
            "inferior_tty",
            "The inferior TTY path must be non-empty and must not contain NUL.",
        ));
    }
    // The original catalog rejects a relative executable or TTY before this
    // tool runs. The clone catalog still advertises only a NUL check, so the
    // same rejection is applied here, ahead of the host capability refusal.
    if let Some(error) = absolute_path_schema_error("start_gdb_session", &[
        ("executable", selected),
        ("inferior_tty", tty),
    ]) {
        return Err(error);
    }
    // Windows uses the native debug API; Linux uses ptrace. Other hosts
    // require an external debugger with a verified transport.
    #[cfg(not(any(target_os = "linux", windows)))]
    { return Err(persistent_debugger_unavailable()); }
    let target = match selected {
        Some(path) => Some(load_target(path)?),
        None => None,
    };
    let tty_path = match tty {
        Some(path) => {
            let path_buf = PathBuf::from(path);
            if !path_buf.is_absolute() {
                return Err(input_error(
                    "start_gdb_session",
                    "inferior_tty",
                    "The inferior TTY path must be absolute.",
                ));
            }
            Some(path.to_owned())
        }
        None => None,
    };
    let verified = tty_path.as_deref().is_some_and(verify_terminal_path);
    #[cfg(target_os = "linux")]
    let (gdb, console_gdb, native_debugger) = {
        let launch_path = target.as_ref().map(|target| debug_runtime::debugger_path(&target.path));
        let debugger = linux::Debugger::launch(launch_path.as_deref(), tty_path.as_deref())
            .map_err(|error| native_linux_unavailable("start_gdb_session", &error))?;
        (None, None, debugger)
    };
    #[cfg(not(target_os = "linux"))]
    let (gdb, console_gdb) = {
    let use_debug_runtime = target.as_ref().map_or(true, |target| {
        target.hybrid_code_ranges.is_empty()
            && (target.architecture == "x86_64"
                || (target.architecture == "i386" && !native_windows_is_arm64())
                || (target.architecture == "aarch64" && native_windows_is_arm64()))
    });
    let mut console_gdb = None;
    let gdb = if use_debug_runtime {
        match debug_runtime::Runtime::start(
            target.as_ref().map(|target| target.path.as_str()),
            tty_path.as_deref(),
        ) {
            Ok(runtime) => runtime,
            Err(error) => return Err(debug_runtime_failure(&error)),
        }
    } else {
        console_gdb = target.as_ref().and_then(|target| {
            debug_runtime::Runtime::start(Some(&target.path), tty_path.as_deref()).ok().flatten()
        });
        None
    };
    (gdb, console_gdb)
    };
    let id = fresh_uuid();
    let target_evidence = target.as_ref().map(TargetEvidence::from_target);
    let mut session = Session {
        id: id.clone(),
        target,
        inferior_tty: tty_path.clone(),
        inferior_tty_verified: verified,
        records: vec!["=thread-group-added,id=\"i1\"".into()],
        records_truncated: false,
        stderr: String::new(),
        stderr_observed_bytes: 0,
        stderr_invalid_utf8: false,
        stderr_truncated: false,
        closed_reason: None,
        closed_reason_code: None,
        args: Vec::new(),
        cwd: None,
        pagination: false,
        confirmation: false,
        disassembly_flavor: "intel".into(),
        breakpoints: Vec::new(),
        next_breakpoint: 1,
        last_exit: None,
        output_truncated: false,
        live_status: Arc::new(Mutex::new(SessionStatusData {
            target: target_evidence,
            records: vec!["=thread-group-added,id=\"i1\"".into()],
            records_truncated: false,
            stderr: String::new(),
            stderr_observed_bytes: 0,
            stderr_invalid_utf8: false,
            stderr_truncated: false,
            inferior_tty: tty_path.clone(),
            inferior_tty_verified: verified,
            closed_reason: None,
            closed_reason_code: None,
        })),
        gdb,
        console_gdb,
        #[cfg(windows)]
        debugger: windows::Debugger::new(),
        #[cfg(target_os = "linux")]
        debugger: native_debugger,
    };
    if let Some(path) = session.target.as_ref().map(|target| target.path.clone()) {
        append_record(
            &mut session,
            format!("=library-loaded,id=\"{}\",target-name=\"{}\"", mi_escape(&path), mi_escape(&path)),
        );
    }
    if let Some(provider) = session.gdb.as_mut() {
        for record in provider.take_recent() {
            append_record(&mut session, record);
        }
    }
    if let Some(provider) = session.console_gdb.as_mut() {
        let records = provider.take_recent();
        for record in records {
            append_record(&mut session, record);
        }
    }
    #[cfg(target_os = "linux")]
    publish_inferior_output(&mut session);
    #[cfg(windows)]
    let interrupter = session.debugger.interrupter();
    let live_status = session.live_status.clone();
    let mi_version = session_mi_version(&session);
    let handle = Arc::new(Mutex::new(session));
    sessions()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .insert(id.clone(), handle);
    #[cfg(windows)]
    session_interruptors().lock().unwrap_or_else(|poison| poison.into_inner()).insert(id.clone(), interrupter);
    session_statuses().lock().unwrap_or_else(|poison| poison.into_inner()).insert(id.clone(), live_status);
    Ok(object(vec![("session_id", Str(id)), ("mi_version", Str(mi_version))]))
}

fn console(args: &Json) -> Result<Json, String> {
    let fields = fields(args)?;
    only_keys(fields, &["session_id", "command", "detail"])?;
    let id = required_text(fields, "session_id")?;
    let command = required_text(fields, "command")?;
    let detail = optional_text(fields, "detail")?.unwrap_or("complete");
    if command.is_empty() {
        return Err(input_error(
            "gdb_console",
            "command",
            "String must contain at least 1 character(s).",
        ));
    }
    if !matches!(detail, "complete" | "summary") {
        return Err(input_error("gdb_console", "detail", "Expected complete or summary."));
    }
    let handle = session_handle(id, "gdb_console")?;
    let mut session = handle.lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(reason) = &session.closed_reason {
        return Err(stopped_error("gdb_console", session.closed_reason_code.unwrap_or("stopped"), reason));
    }
    #[cfg(target_os = "linux")]
    if session.gdb.is_none() && !native_linux_command_supported(command) {
        let required = native_linux_command_requirement(command);
        let message = "This console command is not implemented by the native Linux debugger.";
        return Err(capability_error(
            "gdb-native-linux",
            "gdb_console",
            "unsupported_console_command",
            Some(message),
            Some(message),
            Some(object(vec![("command", Str(command.to_owned())), ("required_capability", Str(required.into()))])),
        ));
    }
    #[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
    if session.gdb.is_none() && native_linux_register_command(command) {
        return Err(native_linux_unavailable("gdb_console", "register_snapshot_architecture_unsupported"));
    }
    #[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
    if session.gdb.is_none() && native_linux_x86_command(command) {
        return Err(native_linux_unavailable("gdb_console", "x86_64_ptrace_register_and_instruction_access_required"));
    }
    #[cfg(windows)]
    if command.trim() == "interrupt" && session.gdb.is_none() {
        drop(session);
        return interrupt_console_response(id, command, detail);
    }

    session.output_truncated = false;
    if let Some(provider) = session.gdb.as_mut() {
        let observation = provider.execute(command)?;
        let output_invalid_utf8 = provider.invalid_utf8();
        return debug_observation_response(&mut session, command, detail, observation, output_invalid_utf8);
    }
    if session.console_gdb.is_some() {
        if native_console_command(&session, command) {
            if native_configuration_command(command) {
                let records = session.console_gdb.as_mut().and_then(|provider| {
                    provider.execute(command).ok().map(|observation| observation.records)
                });
                if let Some(records) = records {
                    for record in records { append_record(&mut session, record); }
                }
            }
        } else {
            let (observation, output_invalid_utf8) = {
                let provider = session.console_gdb.as_mut().unwrap();
                let observation = provider.execute(command)?;
                let invalid_utf8 = provider.invalid_utf8();
                (observation, invalid_utf8)
            };
            return debug_observation_response(&mut session, command, detail, observation, output_invalid_utf8);
        }
    }
    let (console_text, target_text, log_text, result_class) = execute_commands(&mut session, command);
    #[cfg(target_os = "linux")]
    publish_inferior_output(&mut session);
    let records = records_for_command(&console_text, &target_text, &log_text, result_class);
    for record in &records {
        append_record(&mut session, record.clone());
    }
    let mi = if result_class == "error" {
        format!("^error,msg=\"{}\"", mi_escape(console_text.trim()))
    } else {
        "^done".to_owned()
    };
    append_record(&mut session, mi.clone());
    let mut record_list = records;
    record_list.push(mi.clone());
    let result_fields = vec![
        ("command", Str(command.to_owned())),
        ("mi", Str(mi)),
        ("records", Arr(record_list.iter().cloned().map(Str).collect())),
        ("console", Str(console_text.clone())),
        ("target", Str(target_text.clone())),
        ("log", Str(log_text.clone())),
        ("output_truncated", Bool(session.output_truncated)),
        ("completion_status", Str("complete".into())),
    ];
    let result = object(result_fields);
    let evidence = evidence_for(&session, "gdb_console", command, result.clone());
    if detail == "summary" {
        Ok(object(vec![
            ("result", summary_result(&result, &evidence)),
            ("evidence", evidence),
        ]))
    } else {
        Ok(object(vec![("result", result), ("evidence", evidence)]))
    }
}

#[cfg(windows)]
fn interrupt_console_response(id: &str, command: &str, detail: &str) -> Result<Json, String> {
    let _handle = session_handle(id, "gdb_console")?;
    let status_handle = session_statuses().lock().unwrap_or_else(|poison| poison.into_inner())
        .get(id).cloned().ok_or_else(|| unknown_session_error("gdb_console"))?;
    let interrupter = session_interruptors().lock().unwrap_or_else(|poison| poison.into_inner())
        .get(id).cloned().ok_or_else(|| unknown_session_error("gdb_console"))?;
    let prior = status_handle.lock().unwrap_or_else(|poison| poison.into_inner()).clone();
    if let Some(reason) = prior.closed_reason.as_deref() {
        return Err(stopped_error("gdb_console", prior.closed_reason_code.as_deref().unwrap_or("stopped"), reason));
    }

    let (console_text, result_class) = match interrupter.interrupt() {
        Ok(()) => ("Interrupt requested.\n".to_owned(), "done"),
        Err(error) => (format!("{error}\n"), "error"),
    };
    let records = records_for_command(&console_text, "", "", result_class);
    let mi = if result_class == "error" {
        format!("^error,msg=\"{}\"", mi_escape(console_text.trim()))
    } else {
        "^done".to_owned()
    };
    {
        let mut live = status_handle.lock().unwrap_or_else(|poison| poison.into_inner());
        for record in &records { append_status_record(&mut live, record.clone()); }
        append_status_record(&mut live, mi.clone());
    }
    let mut record_list = records;
    record_list.push(mi.clone());
    let result = object(vec![
        ("command", Str(command.to_owned())),
        ("mi", Str(mi)),
        ("records", Arr(record_list.iter().cloned().map(Str).collect())),
        ("console", Str(console_text)),
        ("target", Str(String::new())),
        ("log", Str(String::new())),
        ("output_truncated", Bool(false)),
        ("completion_status", Str("complete".into())),
    ]);
    let has_live_process = interrupter.snapshot().process_id.is_some();
    let evidence = evidence_for_metadata(id, prior.target.as_ref(), has_live_process, "gdb_console", command, result.clone());
    if detail == "summary" {
        Ok(object(vec![
            ("result", summary_result(&result, &evidence)),
            ("evidence", evidence),
        ]))
    } else {
        Ok(object(vec![("result", result), ("evidence", evidence)]))
    }
}

fn debug_observation_response(
    session: &mut Session,
    command: &str,
    detail: &str,
    observation: debug_runtime::Observation,
    output_invalid_utf8: bool,
) -> Result<Json, String> {
    let output_truncated = observation.output_truncated;
    for record in &observation.records {
        append_record(session, record.clone());
    }
    if observation.mi.contains("^exit") {
        session.closed_reason = Some("The debugger session exited after a quit command.".into());
        session.closed_reason_code = Some("debugger-exited");
        let mut live = session.live_status.lock().unwrap_or_else(|poison| poison.into_inner());
        live.closed_reason = session.closed_reason.clone();
        live.closed_reason_code = session.closed_reason_code.map(str::to_owned);
    }
    let mut result_fields = vec![
        ("command", Str(command.to_owned())),
        ("mi", Str(observation.mi)),
        ("records", Arr(observation.records.into_iter().map(Str).collect())),
        ("console", Str(observation.console)),
        ("target", Str(observation.target)),
        ("log", Str(observation.log)),
        ("output_truncated", Bool(output_truncated)),
        ("completion_status", Str("complete".into())),
    ];
    if output_invalid_utf8 { result_fields.push(("output_invalid_utf8", Bool(true))); }
    let result = object(result_fields);
    let evidence = evidence_for(session, "gdb_console", command, result.clone());
    if detail == "summary" {
        Ok(object(vec![
            ("result", summary_result(&result, &evidence)),
            ("evidence", evidence),
        ]))
    } else {
        Ok(object(vec![("result", result), ("evidence", evidence)]))
    }
}

fn native_console_command(session: &Session, source: &str) -> bool {
    #[cfg(windows)]
    let native_process = session.debugger.snapshot().process_id.is_some();
    #[cfg(not(windows))]
    let native_process = false;
    let hybrid_target = session.target.as_ref().is_some_and(|target| !target.hybrid_code_ranges.is_empty());
    let commands = split_commands(source);
    !commands.is_empty() && commands.iter().any(|command| {
        let (input_name, rest) = split_word(command.trim());
        let name = match canonical_command(input_name) {
            Ok(Some(name)) => name,
            _ => return false,
        };
        let arg = rest.trim();
        match name {
            "file" | "exec-file" | "break" | "watch" | "awatch" | "rwatch" | "delete"
            | "enable" | "disable" | "run" | "attach" | "continue" | "step" | "stepi"
            | "next" | "nexti" | "finish" | "interrupt" | "detach" | "kill" | "frame"
            | "backtrace" | "thread" | "quit" | "cd" => true,
            "set" => native_configuration_command(command),
            "info" => {
                let (topic, _) = split_word(arg);
                matches!(topic.to_ascii_lowercase().as_str(),
                    "b" | "break" | "breakpoints" | "r" | "reg" | "regs" | "registers"
                    | "all-registers" | "th" | "threads" | "prog" | "program" | "fr"
                    | "frame" | "stk" | "stack")
            }
            "disassemble" | "disas" => native_process || hybrid_target,
            "x" | "print" | "whatis" => native_process,
            _ => false,
        }
    })
}

fn native_configuration_command(source: &str) -> bool {
    let commands = split_commands(source);
    !commands.is_empty() && commands.iter().all(|command| {
        let (input_name, rest) = split_word(command.trim());
        if canonical_command(input_name) != Ok(Some("set")) { return false; }
        let arg = rest.trim();
        if arg.starts_with('{') { return false; }
        let (setting, _) = split_word(arg);
        matches!(setting.to_ascii_lowercase().as_str(),
            "args" | "pagination" | "confirm" | "auto-load" | "disassembly-flavor"
            | "working-directory" | "cwd")
    })
}

#[cfg(target_os = "linux")]
fn native_linux_command_supported(source: &str) -> bool {
    let commands = split_commands(source);
    !commands.is_empty() && commands.iter().all(|command| {
        let trimmed = command.trim();
        // The engine's own first-party shell executor runs the `!` shell
        // statement and the GDB `shell` statement itself; neither needs the
        // native debugger, so the gate admits both.
        if trimmed.starts_with('!') {
            return true;
        }
        let (input, rest) = split_word(trimmed);
        match canonical_command(input) {
            Ok(Some("continue")) => rest.trim().is_empty(),
            Ok(Some("attach")) => !rest.trim().is_empty(),
            Ok(Some("break")) => !rest.trim().is_empty(),
            Ok(Some("delete")) => rest.trim().is_empty() || rest.trim().parse::<u64>().is_ok(),
            Ok(Some("enable" | "disable")) => rest.trim().parse::<u64>().is_ok(),
            Ok(Some("step" | "stepi" | "next" | "nexti")) => rest.trim().is_empty(),
            Ok(Some("backtrace")) => true,
            Ok(Some("shell")) => true,
            Ok(Some("x")) => !rest.trim().is_empty(),
            Ok(Some("info")) => {
                let (topic, _) = split_word(rest.trim());
                matches!(topic.to_ascii_lowercase().as_str(), "r" | "reg" | "regs" | "registers" | "all-registers" | "b" | "break" | "breakpoints")
            }
            // The file and network statements run in this process. Their
            // own argument checks name the reason a statement is refused.
            Ok(Some("pwd" | "cd" | "ls" | "cat" | "stat" | "http" | "tcp" | "dns")) => true,
            // The console reports its own command set.
            Ok(Some("help")) => rest.trim().is_empty(),
            _ => false,
        }
    })
}

#[cfg(target_os = "linux")]
fn native_linux_command_requirement(source: &str) -> &'static str {
    for command in split_commands(source) {
        let (input, rest) = split_word(command.trim());
        match canonical_command(input) {
            Ok(Some("watch" | "awatch" | "rwatch")) => return "hardware_watchpoints",
            Ok(Some("print" | "whatis")) => return "expression_evaluation",
            Ok(Some("disassemble")) => return "native_disassembly_for_live_process",
            Ok(Some("finish")) => return "return_address_unwinding",
            Ok(Some("frame")) => return "frame_selection",
            Ok(Some("run")) => return "native_ptrace_launch_and_restart",
            Ok(Some("info")) => {
                let (topic, _) = split_word(rest.trim());
                if matches!(topic.to_ascii_lowercase().as_str(), "threads" | "th") { return "thread_enumeration"; }
            }
            _ => {}
        }
    }
    "additional_native_linux_console_command_implementation"
}

#[cfg(target_os = "linux")]
fn native_linux_register_command(source: &str) -> bool {
    split_commands(source).iter().any(|command| {
        let (input, rest) = split_word(command.trim());
        if canonical_command(input) != Ok(Some("info")) { return false; }
        let (topic, _) = split_word(rest.trim());
        matches!(topic.to_ascii_lowercase().as_str(), "r" | "reg" | "regs" | "registers" | "all-registers")
    })
}

#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
fn native_linux_x86_command(source: &str) -> bool {
    split_commands(source).iter().any(|command| {
        let (input, rest) = split_word(command.trim());
        match canonical_command(input) {
            Ok(Some("break" | "step" | "stepi" | "next" | "nexti" | "backtrace" | "x")) => true,
            Ok(Some("info")) => {
                let (topic, _) = split_word(rest.trim());
                matches!(topic.to_ascii_lowercase().as_str(), "b" | "break" | "breakpoints")
            }
            _ => false,
        }
    })
}

fn append_status_record(status: &mut SessionStatusData, record: String) {
    status.records.push(record);
    if status.records.len() > RECENT_RECORDS {
        let excess = status.records.len() - RECENT_RECORDS;
        status.records.drain(0..excess);
        status.records_truncated = true;
    }
}

fn status(args: &Json) -> Result<Json, String> {
    let fields = fields(args)?;
    only_keys(fields, &["session_id"])?;
    let id = required_text(fields, "session_id")?;
    let handle = session_handle(id, "gdb_session_status")?;
    let mut session = handle.lock().unwrap_or_else(|poison| poison.into_inner());
    #[cfg(target_os = "linux")]
    publish_inferior_output(&mut session);
    let mut gdb_snapshot = if let Some(provider) = session.gdb.as_mut() {
        let snapshot = provider.snapshot();
        let records = provider.take_recent();
        let (stderr, stderr_observed_bytes, stderr_invalid_utf8, stderr_truncated) = provider.stderr();
        let mi_invalid_utf8 = provider.invalid_utf8();
        {
            let mut live = session.live_status.lock().unwrap_or_else(|poison| poison.into_inner());
            live.stderr = stderr;
            live.stderr_observed_bytes = stderr_observed_bytes;
            live.stderr_invalid_utf8 = stderr_invalid_utf8;
            live.stderr_truncated = stderr_truncated;
        }
        for record in records { append_record(&mut session, record); }
        Some((snapshot, mi_invalid_utf8))
    } else {
        None
    };
    if gdb_snapshot.is_none() {
        let secondary = session.console_gdb.as_mut().map(|provider| {
            let snapshot = provider.snapshot();
            let active = snapshot.process_id.is_some() || snapshot.attached || snapshot.state != "none_observed";
            let records = provider.take_recent();
            let (stderr, stderr_observed_bytes, stderr_invalid_utf8, stderr_truncated) = provider.stderr();
            let mi_invalid_utf8 = provider.invalid_utf8();
            (snapshot, active, records, stderr, stderr_observed_bytes, stderr_invalid_utf8, stderr_truncated, mi_invalid_utf8)
        });
        if let Some((snapshot, active, records, stderr, stderr_observed_bytes, stderr_invalid_utf8, stderr_truncated, mi_invalid_utf8)) = secondary {
            for record in records { append_record(&mut session, record); }
            if active {
                let mut live = session.live_status.lock().unwrap_or_else(|poison| poison.into_inner());
                live.stderr = stderr;
                live.stderr_observed_bytes = stderr_observed_bytes;
                live.stderr_invalid_utf8 = stderr_invalid_utf8;
                live.stderr_truncated = stderr_truncated;
                gdb_snapshot = Some((snapshot, mi_invalid_utf8));
            }
        }
    }
    let summary = session_statuses().lock().unwrap_or_else(|poison| poison.into_inner()).get(id).cloned().ok_or_else(|| unknown_session_error("gdb_session_status"))?;
    let summary = summary.lock().unwrap_or_else(|poison| poison.into_inner()).clone();
    let mi_version = session_mi_version(&session);
    let mut out = vec![
        ("session_id", Str(id.to_owned())),
        ("mi_version", Str(mi_version)),
        ("state", Str(if summary.closed_reason.is_some() || gdb_snapshot.as_ref().is_some_and(|(snapshot, _)| snapshot.state == "closed") { "closed" } else { "ready" }.into())),
        ("recent_mi_records", Arr(summary.records.into_iter().map(Str).collect())),
        ("recent_mi_records_truncated", Bool(summary.records_truncated)),
        ("mi_invalid_utf8", Bool(gdb_snapshot.as_ref().is_some_and(|(_, invalid)| *invalid))),
        ("stderr", Str(summary.stderr)),
        ("stderr_observed_bytes", Num(summary.stderr_observed_bytes.to_string())),
        ("stderr_truncated", Bool(summary.stderr_truncated)),
        ("stderr_invalid_utf8", Bool(summary.stderr_invalid_utf8)),
        ("diagnostics_truncated", Bool(false)),
        ("inferior_tty", summary.inferior_tty.map_or(Null, Str)),
        ("inferior_tty_verified", Bool(summary.inferior_tty_verified)),
    ];
    if let Some((snapshot, _)) = gdb_snapshot {
        out.push(("inferior_state", Str(snapshot.state)));
        out.push(("process_id", snapshot.process_id.map_or(Null, |value| Num(value.to_string()))));
        out.push(("attached", Bool(snapshot.attached)));
        out.push(("thread_ids", Arr(snapshot.thread_ids.into_iter().map(|value| Num(value.to_string())).collect())));
        out.push(("current_thread", snapshot.current_thread.map_or(Null, |value| Num(value.to_string()))));
        out.push(("program_counter", snapshot.program_counter.map_or(Null, Str)));
        out.push(("stop_reason", snapshot.stop_reason.map_or(Null, Str)));
        out.push(("inferior_exit_code", snapshot.exit_code.map_or(Null, |value| Num(value.to_string()))));
    } else {
        #[cfg(target_os = "linux")]
        {
            let view = session.debugger.snapshot();
            out.push(("inferior_state", Str(view.state.into())));
            out.push(("process_id", view.pid.map_or(Null, |value| Num(value.to_string()))));
            out.push(("attached", Bool(view.attached)));
            out.push(("thread_ids", Arr(view.pid.map(|pid| vec![Num(pid.to_string())]).unwrap_or_default())));
            out.push(("current_thread", view.pid.map_or(Null, |pid| Num(pid.to_string()))));
            out.push(("program_counter", view.pc.map_or(Null, |value| Str(format!("0x{value:x}")))));
            out.push(("stop_reason", Null));
            out.push(("inferior_exit_code", view.exit_code.map_or(Null, |value| Num(value.to_string()))));
        }
        #[cfg(windows)]
        if let Some(interrupter) = session_interruptors().lock().unwrap_or_else(|poison| poison.into_inner()).get(id).cloned() {
        let view = interrupter.snapshot();
        out.push(("inferior_state", Str(view.inferior_state)));
        out.push(("process_id", view.process_id.map_or(Null, |value| Num(value.to_string()))));
        out.push(("attached", Bool(view.attached)));
        out.push(("thread_ids", Arr(view.thread_ids.into_iter().map(|value| Num(value.to_string())).collect())));
        out.push(("current_thread", view.current_thread.map_or(Null, |value| Num(value.to_string()))));
        out.push(("program_counter", view.program_counter.map_or(Null, |value| Str(format!("0x{value:x}")))));
        out.push(("stop_reason", view.stop_reason.map_or(Null, Str)));
        out.push(("inferior_exit_code", view.exit_code.map_or(Null, |value| Num(value.to_string()))));
        }
    }
    if let Some(reason) = summary.closed_reason { out.push(("closed_reason", Str(reason))); }
    if let Some(code) = summary.closed_reason_code { out.push(("closed_reason_code", Str(code))); }
    drop(session);
    Ok(object(out))
}

fn close(args: &Json) -> Result<Json, String> {
    let fields = fields(args)?;
    only_keys(fields, &["session_id"])?;
    let id = required_text(fields, "session_id")?;
    let handle = sessions().lock().unwrap_or_else(|poison| poison.into_inner()).get(id).cloned()
        .ok_or_else(|| unknown_session_error("close_gdb_session"))?;
    let mut session = handle.lock().unwrap_or_else(|poison| poison.into_inner());
    let durable_tty = session_statuses().lock().unwrap_or_else(|poison| poison.into_inner()).get(id)
        .map(|summary| summary.lock().unwrap_or_else(|poison| poison.into_inner()).inferior_tty_verified)
        .unwrap_or(false);
    #[cfg(windows)]
    let before_close = session.debugger.snapshot();
    let gdb_before = session.gdb.as_mut().map(debug_runtime::Runtime::snapshot);
    let console_gdb_before = session.console_gdb.as_mut().map(debug_runtime::Runtime::snapshot);
    let mut attached = gdb_before.as_ref().is_some_and(|view| view.attached);
    if gdb_before.is_none() {
        attached |= console_gdb_before.as_ref().is_some_and(|view| view.attached);
    }
    #[cfg(windows)]
    if gdb_before.is_none() { attached |= before_close.attached; }
    let mut attached_pid = gdb_before.as_ref().and_then(|view| view.process_id);
    if attached_pid.is_none() { attached_pid = console_gdb_before.as_ref().and_then(|view| view.process_id); }
    #[cfg(windows)]
    if attached_pid.is_none() { attached_pid = before_close.process_id; }
    #[cfg(target_os = "linux")]
    if session.gdb.is_none() {
        let view = session.debugger.snapshot();
        attached |= view.attached;
        attached_pid = view.pid;
    }
    if attached && !durable_tty && !cfg!(target_os = "linux") {
        return Ok(object(vec![
            ("target_state", Str("attached".into())),
            ("close_status", Str("retained".into())),
            ("process_id", attached_pid.map_or(Null, |value| Num(value.to_string()))),
            ("reason", Str("The attached inferior has no verified durable output TTY; run detach explicitly before closing the session.".into())),
        ]));
    }
    let mut gdb_target_state = None;
    if session.gdb.is_none() && console_gdb_before.as_ref().is_some_and(|view| view.attached) {
        let detach = session.console_gdb.as_mut().unwrap().execute("detach");
        match detach {
            Ok(observation) if !observation.error => { attached = false; }
            Ok(observation) => return Ok(object(vec![
                ("target_state", Str("attached".into())),
                ("close_status", Str("failed".into())),
                ("attached", Bool(true)),
                ("process_id", attached_pid.map_or(Null, |value| Num(value.to_string()))),
                ("error", Str(if observation.console.is_empty() { observation.mi } else { observation.console })),
            ])),
            Err(error) => return Ok(object(vec![
                ("target_state", Str("attached".into())),
                ("close_status", Str("failed".into())),
                ("attached", Bool(true)),
                ("process_id", attached_pid.map_or(Null, |value| Num(value.to_string()))),
                ("error", Str(error)),
            ])),
        }
    }
    if session.gdb.is_some() {
        if attached {
            let detach = session.gdb.as_mut().unwrap().execute("detach");
            match detach {
                Ok(observation) if !observation.error => { attached = false; }
                Ok(observation) => return Ok(object(vec![
                    ("target_state", Str("attached".into())),
                    ("close_status", Str("failed".into())),
                    ("attached", Bool(true)),
                    ("process_id", attached_pid.map_or(Null, |value| Num(value.to_string()))),
                    ("error", Str(if observation.console.is_empty() { observation.mi } else { observation.console })),
                ])),
                Err(error) => return Ok(object(vec![
                    ("target_state", Str("attached".into())),
                    ("close_status", Str("failed".into())),
                    ("attached", Bool(true)),
                    ("process_id", attached_pid.map_or(Null, |value| Num(value.to_string()))),
                    ("error", Str(error)),
                ])),
            }
        }
        match session.gdb.as_mut().unwrap().shutdown() {
            Ok(state) => gdb_target_state = Some(state),
            Err(error) => return Ok(object(vec![
                ("target_state", Str(if attached { "attached" } else { "unknown" }.into())),
                ("close_status", Str("failed".into())),
                ("attached", Bool(attached)),
                ("process_id", attached_pid.map_or(Null, |value| Num(value.to_string()))),
                ("error", Str(error)),
            ])),
        }
    }
    #[cfg(windows)]
    if session.gdb.is_none() {
        if before_close.attached {
            if let Err(error) = session.debugger.detach() {
                let view = session.debugger.snapshot();
                return Ok(object(vec![
                    ("target_state", Str(if view.inferior_state == "running" { "running" } else { "attached" }.into())),
                    ("close_status", Str("failed".into())),
                    ("attached", Bool(true)),
                    ("process_id", view.process_id.map_or(Null, |value| Num(value.to_string()))),
                    ("error", Str(error)),
                ]));
            }
        } else if let Err(error) = session.debugger.terminate() {
            let view = session.debugger.snapshot();
            return Ok(object(vec![
                ("target_state", Str(view.inferior_state)),
                ("close_status", Str("failed".into())),
                ("attached", Bool(false)),
                ("process_id", view.process_id.map_or(Null, |value| Num(value.to_string()))),
                ("error", Str(error)),
            ]));
        }
    }
    #[cfg(target_os = "linux")]
    let linux_target_state = if session.gdb.is_none() {
        match session.debugger.close() {
            Ok(state) => Some(state),
            Err(error) => return Ok(object(vec![
                ("target_state", Str("unknown".into())), ("close_status", Str("failed".into())),
                ("attached", Bool(attached)), ("process_id", attached_pid.map_or(Null, |value| Num(value.to_string()))), ("error", Str(error)),
            ])),
        }
    } else { None };
    #[cfg(windows)]
    let native_target_state = {
        let view = session.debugger.snapshot();
        if view.inferior_state == "detached" { "detached" }
        else if view.inferior_state == "exited" && !before_close.attached && before_close.inferior_state != "exited" { "terminated" }
        else if view.inferior_state == "exited" { "exited" }
        else if view.process_id.is_some() { "unknown" }
        else { "none_observed" }
    };
    #[cfg(not(any(windows, target_os = "linux")))]
    let native_target_state = if session.closed_reason.is_some() {
        "unknown"
    } else {
        "none_observed"
    };
    #[cfg(target_os = "linux")]
    let native_target_state = linux_target_state.unwrap_or(if session.closed_reason.is_some() { "unknown" } else { "none_observed" });
    let console_gdb_had_process = console_gdb_before.as_ref().is_some_and(|view| {
        view.process_id.is_some() || view.attached || view.state != "none_observed"
    });
    let mut console_gdb_target_state = None;
    if let Some(provider) = session.console_gdb.as_mut() {
        match provider.shutdown() {
            Ok(state) => console_gdb_target_state = Some(state),
            Err(error) => return Ok(object(vec![
                ("target_state", Str(if attached { "attached" } else { "unknown" }.into())),
                ("close_status", Str("failed".into())),
                ("attached", Bool(attached)),
                ("process_id", attached_pid.map_or(Null, |value| Num(value.to_string()))),
                ("error", Str(error)),
            ])),
        }
    }
    let target_state = gdb_target_state
        .or_else(|| console_gdb_had_process.then_some(console_gdb_target_state).flatten())
        .unwrap_or(native_target_state);
    #[cfg(windows)]
    session.debugger.close();
    drop(session);
    sessions().lock().unwrap_or_else(|poison| poison.into_inner()).remove(id);
    #[cfg(windows)]
    session_interruptors().lock().unwrap_or_else(|poison| poison.into_inner()).remove(id);
    session_statuses().lock().unwrap_or_else(|poison| poison.into_inner()).remove(id);
    Ok(object(vec![("target_state", Str(target_state.into())), ("close_status", Str("complete".into()))]))
}

fn execute_commands(session: &mut Session, source: &str) -> (String, String, String, &'static str) {
    let mut console = String::new();
    let mut target = String::new();
    let mut log = String::new();
    let mut final_class = "done";
    let commands = split_commands(source);
    if commands.is_empty() {
        return (String::new(), target, log, "error");
    }
    for command in commands {
        let (text, channel, class) = execute_one(session, &command);
        if !text.is_empty() {
            match channel {
                't' => target.push_str(&text),
                'l' => log.push_str(&text),
                _ => console.push_str(&text),
            }
        }
        if class != "done" {
            final_class = class;
            break;
        }
    }
    (console, target, log, final_class)
}

fn execute_one(session: &mut Session, command: &str) -> (String, char, &'static str) {
    let command = command.trim();
    if command.is_empty() {
        return (String::new(), 'c', "done");
    }
    if let Some(shell) = command.strip_prefix('!') {
        return shell_command(session, shell);
    }
    let (input_name, rest) = split_word(command);
    let arg = rest.trim();
    if input_name.starts_with("x/") {
        return examine_command(session, &format!("{} {arg}", &input_name[1..]));
    }
    let name = match canonical_command(input_name) {
        Ok(Some(name)) => name,
        Ok(None) => return (format!("Undefined command: \"{}\". Try \"help\".\n", command), 'c', "error"),
        Err(()) => return (format!("Ambiguous command: \"{}\". Try \"help\".\n", input_name), 'c', "error"),
    };
    match name {
        "help" => {
            let mut text = String::from(
                "List of commands:\nfile exec-file info show set disassemble x break watch rwatch awatch delete enable disable run attach continue interrupt step stepi next nexti finish detach kill thread frame backtrace print whatis list apropos pwd cd shell quit\n",
            );
            text.push_str("File and network statements, run in this process without starting a program:\n");
            text.push_str(&crate::debug_console::statement_help());
            text.push_str("A listing shows at most 512 entries, a read at most 65536 bytes and a name resolution at most 32 addresses, each reporting the true total it saw; a fetch is refused past 65536 bytes or 5 redirects and a connection attempt past 10 seconds.\n");
            text.push_str("Common aliases: b break, c/cont continue, d delete, f frame, h help, i info, l list, n next, ni nexti, p print, q quit, r run, s step, si stepi, t thread, where/bt backtrace.\nCommands may be abbreviated when the abbreviation is unambiguous.\n");
            (text, 'c', "done")
        }
        "file" | "exec-file" => {
            if arg.is_empty() {
                #[cfg(windows)]
                if session.debugger.snapshot().process_id.is_some() { return no_inferior("Cannot unload the executable file while an inferior exists."); }
                session.target = None;
                session.breakpoints.clear();
                return ("No executable file now.\n".into(), 'c', "done");
            }
            let path = unquote(arg);
            match load_target(&path) {
                Ok(target) => {
                    let text = format!("Reading symbols from {}...\n(No debugging symbols found in {})\n", target.path, target.path);
                    session.target = Some(target);
                    session.breakpoints.clear();
                    session.last_exit = None;
                    (text, 'c', "done")
                }
                Err(error) => (format!("{error}\n"), 'c', "error"),
            }
        }
        "info" => info_command(session, arg),
        "show" => show_command(session, arg),
        "set" => set_command(session, arg),
        "apropos" => apropos_command(arg),
        "disassemble" | "disas" => disassemble_command(session, arg),
        "x" => examine_command(session, arg),
        "break" | "b" => breakpoint_command(session, arg),
        "watch" => watchpoint_command(session, arg, WatchAccessKind::Write),
        "awatch" => watchpoint_command(session, arg, WatchAccessKind::ReadWrite),
        "rwatch" => watchpoint_command(session, arg, WatchAccessKind::Read),
        "delete" | "d" => delete_breakpoint(session, arg),
        "enable" => toggle_breakpoint(session, arg, true),
        "disable" => toggle_breakpoint(session, arg, false),
        "run" | "r" => run_command(session, arg),
        #[cfg(windows)]
        "attach" => attach_command(session, arg),
        #[cfg(target_os = "linux")]
        "attach" => match linux::parse_pid(arg).and_then(|pid| session.debugger.attach(pid)) {
            Ok(()) => (format!("Attached to process {}.\n", arg.trim()), 'c', "done"),
            Err(error) => (format!("{error}\n"), 'c', "error"),
        },
        #[cfg(not(windows))]
        #[cfg(not(target_os = "linux"))]
        "attach" => no_inferior("Native process attachment is unavailable on this operating system."),
        #[cfg(windows)]
        "continue" | "c" => resume_command(session, windows_resume_kind(false), None),
        #[cfg(target_os = "linux")]
        "continue" | "c" => match session.debugger.continue_execution() { Ok(text) => (text, 'c', "done"), Err(error) => (format!("{error}\n"), 'c', "error") },
        #[cfg(not(any(windows, target_os = "linux")))]
        "continue" | "c" => no_inferior("The program is not being run."),
        #[cfg(windows)]
        "step" | "stepi" => resume_command(session, windows_resume_kind(true), None),
        #[cfg(all(not(windows), not(target_os = "linux")))]
        "step" | "stepi" => no_inferior("The program is not being run."),
        #[cfg(target_os = "linux")]
        "step" | "stepi" => match session.debugger.step() { Ok(text) => (text, 'c', "done"), Err(error) => (format!("{error}\n"), 'c', "error") },
        #[cfg(windows)]
        "next" => next_command(session),
        #[cfg(all(not(windows), not(target_os = "linux")))]
        "next" => no_inferior("The program is not being run."),
        #[cfg(target_os = "linux")]
        "next" => match session.debugger.next() { Ok(text) => (text, 'c', "done"), Err(error) => (format!("{error}\n"), 'c', "error") },
        #[cfg(windows)]
        "nexti" => resume_command(session, windows_resume_kind(true), None),
        #[cfg(all(not(windows), not(target_os = "linux")))]
        "nexti" => no_inferior("The program is not being run."),
        #[cfg(target_os = "linux")]
        "nexti" => match session.debugger.step() { Ok(text) => (text, 'c', "done"), Err(error) => (format!("{error}\n"), 'c', "error") },
        #[cfg(windows)]
        "finish" => finish_command(session),
        #[cfg(not(windows))]
        "finish" => no_inferior("The program is not being run."),
        #[cfg(windows)]
        "interrupt" => interrupt_command(session),
        #[cfg(not(windows))]
        "interrupt" => no_inferior("The program is not being run."),
        #[cfg(windows)]
        "detach" => detach_command(session),
        #[cfg(not(windows))]
        "detach" => no_inferior("The program is not being run."),
        #[cfg(windows)]
        "kill" => terminate_command(session),
        #[cfg(not(windows))]
        "kill" => no_inferior("The program is not being run."),
        #[cfg(windows)]
        "frame" => frame_command(session),
        #[cfg(not(windows))]
        "frame" => no_inferior("No stack."),
        #[cfg(windows)]
        "backtrace" | "bt" => backtrace_command(session, arg),
        #[cfg(all(not(windows), not(target_os = "linux")))]
        "backtrace" | "bt" => no_inferior("No stack."),
        #[cfg(target_os = "linux")]
        "backtrace" | "bt" => match session.debugger.backtrace(64) { Ok(text) => (text, 'c', "done"), Err(error) => (format!("{error}\n"), 'c', "error") },
        #[cfg(windows)]
        "thread" => thread_command(session, arg),
        #[cfg(not(windows))]
        "thread" => ("No threads.\n".into(), 'c', "done"),
        "print" | "p" | "whatis" => print_command(session, arg),
        "list" => list_command(session, arg),
        "pwd" | "ls" | "cat" | "stat" | "http" | "tcp" | "dns" => {
            match crate::debug_console::run(name, arg, &mut session.cwd) {
                Ok(text) => (crate::debug_console::terminate(text), 'c', "done"),
                Err(error) => (format!("{error}\n"), 'c', "error"),
            }
        }
        "cd" => change_directory(session, arg),
        "quit" | "q" => {
            #[cfg(windows)]
            { let _ = session.debugger.terminate(); }
            session.closed_reason = Some("The debugger session exited after a quit command.".into());
            session.closed_reason_code = Some("process-exited");
            let mut live = session.live_status.lock().unwrap_or_else(|poison| poison.into_inner());
            live.closed_reason = session.closed_reason.clone();
            live.closed_reason_code = session.closed_reason_code.map(str::to_owned);
            ("\n".into(), 'c', "done")
        }
        "shell" => shell_command(session, arg),
        _ => (
            format!("Undefined command: \"{}\". Try \"help\".\n", command),
            'c',
            "error",
        ),
    }
}

fn canonical_command(input: &str) -> Result<Option<&'static str>, ()> {
    let input = input.to_ascii_lowercase();
    let alias = match input.as_str() {
        "b" => Some("break"),
        "c" | "cont" => Some("continue"),
        "d" => Some("delete"),
        "f" => Some("frame"),
        "h" => Some("help"),
        "i" => Some("info"),
        "l" => Some("list"),
        "n" => Some("next"),
        "ni" => Some("nexti"),
        "p" => Some("print"),
        "q" => Some("quit"),
        "r" => Some("run"),
        "s" => Some("step"),
        "si" => Some("stepi"),
        "t" => Some("thread"),
        "bt" | "where" => Some("backtrace"),
        "fin" => Some("finish"),
        _ => None,
    };
    if alias.is_some() { return Ok(alias); }
    const COMMANDS: &[&str] = &[
        "apropos", "attach", "awatch", "backtrace", "break", "cat", "cd", "continue", "delete",
        "detach", "disable", "disassemble", "dns", "enable", "exec-file", "file", "finish",
        "frame", "help", "http", "info", "interrupt", "kill", "list", "ls", "next", "nexti",
        "print", "pwd", "quit", "run", "rwatch", "set", "shell", "show", "stat", "step",
        "stepi", "tcp", "thread", "watch", "whatis", "x",
    ];
    if let Some(exact) = COMMANDS.iter().copied().find(|name| *name == input) { return Ok(Some(exact)); }
    let mut candidates = COMMANDS.iter().copied().filter(|name| name.starts_with(&input));
    let Some(first) = candidates.next() else { return Ok(None); };
    if candidates.next().is_some() { Err(()) } else { Ok(Some(first)) }
}

fn shell_command(session: &Session, command: &str) -> (String, char, &'static str) {
    let command = command.trim();
    if command.is_empty() {
        return ("A shell command is required.\n".into(), 'c', "error");
    }
    // The first-party executor below runs the contracted shell syntax
    // natively; this statement starts no sh and no cmd.exe process.
    let text = shell_executor::run(command, session.cwd.as_deref());
    (text, 'c', "done")
}

pub(crate) mod shell_executor {
    //! A first-party executor for the shell syntax the gdb_console contract
    //! promises. The contract states that a session command can "run shell";
    //! this module executes that syntax natively - no sh, no cmd.exe - over
    //! the promised surface: pipes, redirection, globs, quoting, variable
    //! expansion and chaining (`;`, `&&`, `||`, `&`).
    //!
    //! Recorded scope bounds (RC-P08-1 card):
    //!  - no shell builtins run as builtins; every word resolves as a program
    //!    (cd, echo, export resolve through the OS loader);
    //!  - subshells, function definitions, heredocs, tilde expansion,
    //!    positional and special parameters ($?, $1, $$), command
    //!    substitution and word splitting of expansion results are not
    //!    promised; they are treated as ordinary word text;
    //!  - globs expand one path component at a time; a directory component
    //!    that itself contains a glob is matched literally;
    //!  - an unset variable expands to the empty string;
    //!  - on Windows, %NAME% additionally expands from the environment;
    //!  - background (&) jobs run detached with null stdio and are not
    //!    waited for;
    //!  - a stage that fails to spawn reports "Could not start <program>:
    //!    <error>" and the line continues (internal status 127); a
    //!    redirection whose file cannot be opened reports "Could not open
    //!    <target>: <error>" (internal status 2). Statuses never surface;
    //!    they only gate `&&` and `||`.

    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};
    use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
    use std::sync::{Arc, Mutex};
    use std::thread;

    // ------------------------------------------------------------------ lex

    #[derive(Clone, Copy, PartialEq)]
    enum Op {
        Pipe,
        Semicolon,
        AndAnd,
        OrOr,
        Background,
        Redirect { fd: Option<u32>, input: bool, append: bool },
        Dup { from: u32, to: u32 },
    }

    #[derive(Clone)]
    enum Part {
        /// A literal run of characters. `globbable` marks unquoted,
        /// unescaped text, whose characters may act as glob metacharacters.
        Literal { text: String, globbable: bool },
        /// An environment variable reference. `globbable` marks an unquoted
        /// reference, whose expansion result may act as a glob.
        Variable { name: String, globbable: bool },
    }

    #[derive(Clone)]
    enum Token {
        Word(Vec<Part>),
        Op(Op),
    }

    fn lex(source: &str) -> Result<Vec<Token>, String> {
        let chars: Vec<char> = source.chars().collect();
        let mut tokens: Vec<Token> = Vec::new();
        let mut word: Vec<Part> = Vec::new();
        let mut index = 0usize;
        while index < chars.len() {
            let c = chars[index];
            if c.is_whitespace() {
                if !word.is_empty() {
                    tokens.push(Token::Word(std::mem::take(&mut word)));
                }
                index += 1;
                continue;
            }
            // A digit run at the start of a word may prefix a file-descriptor
            // redirection (`2>file`, `2>>file`, `2>&1`).
            if word.is_empty() && c.is_ascii_digit() {
                let mut digits = String::new();
                let mut scan = index;
                while scan < chars.len() && chars[scan].is_ascii_digit() {
                    digits.push(chars[scan]);
                    scan += 1;
                }
                if scan < chars.len() && chars[scan] == '>' {
                    let fd: u32 = digits.parse().unwrap_or(u32::MAX);
                    let mut append = false;
                    scan += 1;
                    if scan < chars.len() && chars[scan] == '>' {
                        append = true;
                        scan += 1;
                    }
                    if scan < chars.len() && chars[scan] == '&' {
                        scan += 1;
                        let mut target = String::new();
                        while scan < chars.len() && chars[scan].is_ascii_digit() {
                            target.push(chars[scan]);
                            scan += 1;
                        }
                        let to: u32 = target.parse().unwrap_or(u32::MAX);
                        tokens.push(Token::Op(Op::Dup { from: fd, to }));
                    } else {
                        tokens.push(Token::Op(Op::Redirect { fd: Some(fd), input: false, append }));
                    }
                    index = scan;
                    continue;
                }
            }
            match c {
                '|' => {
                    if !word.is_empty() {
                        tokens.push(Token::Word(std::mem::take(&mut word)));
                    }
                    if chars.get(index + 1) == Some(&'|') {
                        tokens.push(Token::Op(Op::OrOr));
                        index += 2;
                    } else {
                        tokens.push(Token::Op(Op::Pipe));
                        index += 1;
                    }
                }
                '&' => {
                    if !word.is_empty() {
                        tokens.push(Token::Word(std::mem::take(&mut word)));
                    }
                    if chars.get(index + 1) == Some(&'&') {
                        tokens.push(Token::Op(Op::AndAnd));
                        index += 2;
                    } else {
                        tokens.push(Token::Op(Op::Background));
                        index += 1;
                    }
                }
                ';' => {
                    if !word.is_empty() {
                        tokens.push(Token::Word(std::mem::take(&mut word)));
                    }
                    tokens.push(Token::Op(Op::Semicolon));
                    index += 1;
                }
                '<' => {
                    if !word.is_empty() {
                        tokens.push(Token::Word(std::mem::take(&mut word)));
                    }
                    tokens.push(Token::Op(Op::Redirect { fd: None, input: true, append: false }));
                    index += 1;
                }
                '>' => {
                    if !word.is_empty() {
                        tokens.push(Token::Word(std::mem::take(&mut word)));
                    }
                    if chars.get(index + 1) == Some(&'>') {
                        tokens.push(Token::Op(Op::Redirect { fd: None, input: false, append: true }));
                        index += 2;
                    } else if chars.get(index + 1) == Some(&'&')
                        && chars.get(index + 2).is_some_and(|next| next.is_ascii_digit())
                    {
                        let mut target = String::new();
                        let mut scan = index + 2;
                        while scan < chars.len() && chars[scan].is_ascii_digit() {
                            target.push(chars[scan]);
                            scan += 1;
                        }
                        let to: u32 = target.parse().unwrap_or(u32::MAX);
                        tokens.push(Token::Op(Op::Dup { from: 1, to }));
                        index = scan;
                    } else {
                        tokens.push(Token::Op(Op::Redirect { fd: None, input: false, append: false }));
                        index += 1;
                    }
                }
                '\'' => {
                    index += 1;
                    let mut text = String::new();
                    let mut closed = false;
                    while index < chars.len() {
                        if chars[index] == '\'' {
                            closed = true;
                            index += 1;
                            break;
                        }
                        text.push(chars[index]);
                        index += 1;
                    }
                    if !closed {
                        return Err("syntax error: unterminated quote\n".into());
                    }
                    word.push(Part::Literal { text, globbable: false });
                }
                '"' => {
                    index += 1;
                    loop {
                        if index >= chars.len() {
                            return Err("syntax error: unterminated quote\n".into());
                        }
                        match chars[index] {
                            '"' => {
                                index += 1;
                                break;
                            }
                            '\\' => {
                                let next = chars.get(index + 1).copied();
                                match next {
                                    Some(c) if matches!(c, '$' | '"' | '\\' | '\n' | '`') => {
                                        word.push(Part::Literal { text: c.to_string(), globbable: false });
                                        index += 2;
                                    }
                                    _ => {
                                        word.push(Part::Literal { text: "\\".into(), globbable: false });
                                        index += 1;
                                    }
                                }
                            }
                            '$' => {
                                index += 1;
                                if chars.get(index) == Some(&'{') {
                                    index += 1;
                                    let mut name = String::new();
                                    let mut closed = false;
                                    while index < chars.len() {
                                        if chars[index] == '}' {
                                            closed = true;
                                            index += 1;
                                            break;
                                        }
                                        name.push(chars[index]);
                                        index += 1;
                                    }
                                    if closed && valid_var_name(&name) {
                                        word.push(Part::Variable { name, globbable: false });
                                    } else {
                                        word.push(Part::Literal { text: format!("${{{name}}}"), globbable: false });
                                    }
                                } else {
                                    let (name, next) = take_var_name(&chars, index);
                                    if name.is_empty() {
                                        word.push(Part::Literal { text: "$".into(), globbable: false });
                                    } else {
                                        word.push(Part::Variable { name, globbable: false });
                                        index = next;
                                    }
                                }
                            }
                            other => {
                                word.push(Part::Literal { text: other.to_string(), globbable: false });
                                index += 1;
                            }
                        }
                    }
                }
                '$' => {
                    index += 1;
                    if chars.get(index) == Some(&'{') {
                        index += 1;
                        let mut name = String::new();
                        let mut closed = false;
                        while index < chars.len() {
                            if chars[index] == '}' {
                                closed = true;
                                index += 1;
                                break;
                            }
                            name.push(chars[index]);
                            index += 1;
                        }
                        if closed && valid_var_name(&name) {
                            word.push(Part::Variable { name, globbable: true });
                        } else {
                            word.push(Part::Literal { text: format!("${{{name}}}"), globbable: true });
                        }
                    } else {
                        let (name, next) = take_var_name(&chars, index);
                        if name.is_empty() {
                            word.push(Part::Literal { text: "$".into(), globbable: true });
                        } else {
                            word.push(Part::Variable { name, globbable: true });
                            index = next;
                        }
                    }
                }
                '\\' => {
                    match chars.get(index + 1).copied() {
                        Some(next) => {
                            word.push(Part::Literal { text: next.to_string(), globbable: false });
                            index += 2;
                        }
                        None => {
                            word.push(Part::Literal { text: "\\".into(), globbable: false });
                            index += 1;
                        }
                    }
                }
                other => {
                    word.push(Part::Literal { text: other.to_string(), globbable: true });
                    index += 1;
                }
            }
        }
        if !word.is_empty() {
            tokens.push(Token::Word(word));
        }
        Ok(tokens)
    }

    fn valid_var_name(name: &str) -> bool {
        !name.is_empty()
            && name
                .chars()
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    }

    fn take_var_name(chars: &[char], index: usize) -> (String, usize) {
        let mut name = String::new();
        let mut scan = index;
        if scan < chars.len() && (chars[scan].is_ascii_alphabetic() || chars[scan] == '_') {
            name.push(chars[scan]);
            scan += 1;
            while scan < chars.len() && (chars[scan].is_ascii_alphanumeric() || chars[scan] == '_') {
                name.push(chars[scan]);
                scan += 1;
            }
        }
        (name, scan)
    }

    // ---------------------------------------------------------------- parse

    #[derive(Clone, Copy, PartialEq)]
    enum Control {
        Run,
        And,
        Or,
    }

    struct RedirectSpec {
        input: bool,
        append: bool,
        stream: u32,
        target: Vec<Part>,
    }

    struct StageSpec {
        words: Vec<Vec<Part>>,
        redirects: Vec<RedirectSpec>,
        err_to_out: bool,
        out_to_err: bool,
    }

    struct Segment {
        stages: Vec<StageSpec>,
        control: Control,
        background: bool,
    }

    struct Parser {
        segments: Vec<Segment>,
        stages: Vec<StageSpec>,
        words: Vec<Vec<Part>>,
        redirects: Vec<RedirectSpec>,
        err_to_out: bool,
        out_to_err: bool,
        control: Control,
        background: bool,
        pipe_pending: bool,
    }

    impl Parser {
        fn new() -> Parser {
            Parser {
                segments: Vec::new(),
                stages: Vec::new(),
                words: Vec::new(),
                redirects: Vec::new(),
                err_to_out: false,
                out_to_err: false,
                control: Control::Run,
                background: false,
                pipe_pending: false,
            }
        }

        fn close_stage(&mut self) -> Result<(), String> {
            if self.words.is_empty() && self.redirects.is_empty() {
                if !self.stages.is_empty() || self.pipe_pending {
                    return Err("syntax error: empty pipeline stage\n".into());
                }
                self.pipe_pending = false;
                return Ok(());
            }
            self.stages.push(StageSpec {
                words: std::mem::take(&mut self.words),
                redirects: std::mem::take(&mut self.redirects),
                err_to_out: self.err_to_out,
                out_to_err: self.out_to_err,
            });
            self.err_to_out = false;
            self.out_to_err = false;
            self.pipe_pending = false;
            Ok(())
        }

        fn finalize_segment(&mut self) {
            if !self.stages.is_empty() {
                self.segments.push(Segment {
                    stages: std::mem::take(&mut self.stages),
                    control: self.control,
                    background: self.background,
                });
            }
            self.control = Control::Run;
            self.background = false;
        }
    }

    fn parse(source: &str) -> Result<Vec<Segment>, String> {
        let tokens = lex(source)?;
        let mut parser = Parser::new();
        let mut index = 0usize;
        while index < tokens.len() {
            let token = tokens[index].clone();
            match token {
                Token::Word(parts) => {
                    // A redirection takes the word that follows its operator
                    // as its target; later words are ordinary arguments.
                    if let Some(last) = parser.redirects.last_mut() {
                        if last.target.is_empty() {
                            last.target = parts;
                            index += 1;
                            continue;
                        }
                    }
                    parser.words.push(parts);
                    index += 1;
                }
                Token::Op(op) => {
                    match op {
                        Op::Pipe => {
                            parser.close_stage()?;
                            parser.pipe_pending = true;
                        }
                        Op::Semicolon => {
                            parser.close_stage()?;
                            parser.finalize_segment();
                        }
                        Op::AndAnd => {
                            parser.close_stage()?;
                            parser.finalize_segment();
                            parser.control = Control::And;
                        }
                        Op::OrOr => {
                            parser.close_stage()?;
                            parser.finalize_segment();
                            parser.control = Control::Or;
                        }
                        Op::Background => {
                            parser.close_stage()?;
                            parser.background = true;
                            parser.finalize_segment();
                        }
                        Op::Redirect { fd, input, append } => {
                            let stream = if input {
                                match fd {
                                    None | Some(0) | Some(1) => 0,
                                    _ => {
                                        return Err("syntax error: unsupported file descriptor redirection\n".into())
                                    }
                                }
                            } else {
                                match fd {
                                    None | Some(1) => 1,
                                    Some(2) => 2,
                                    _ => {
                                        return Err("syntax error: unsupported file descriptor redirection\n".into())
                                    }
                                }
                            };
                            parser.redirects.push(RedirectSpec { input, append, stream, target: Vec::new() });
                        }
                        Op::Dup { from, to } => {
                            match (from, to) {
                                (2, 1) => parser.err_to_out = true,
                                (1, 2) => parser.out_to_err = true,
                                (1, 1) | (2, 2) => {}
                                _ => {
                                    return Err("syntax error: unsupported file descriptor redirection\n".into())
                                }
                            }
                        }
                    }
                    index += 1;
                }
            }
        }
        parser.close_stage()?;
        parser.finalize_segment();
        for segment in &parser.segments {
            for stage in &segment.stages {
                for redirect in &stage.redirects {
                    if redirect.target.is_empty() {
                        return Err("syntax error: redirection target missing\n".into());
                    }
                }
            }
        }
        Ok(parser.segments)
    }

    // ------------------------------------------------------------ expansion

    fn expand_word(parts: &[Part], cwd: Option<&Path>) -> Vec<String> {
        let mut pattern: Vec<(char, bool)> = Vec::new();
        let mut globbable = false;
        for part in parts {
            let text = match part {
                Part::Literal { text, .. } => expand_literal(text),
                Part::Variable { name, .. } => std::env::var(name).unwrap_or_default(),
            };
            let part_globbable = match part {
                Part::Literal { globbable, .. } | Part::Variable { globbable, .. } => *globbable,
            };
            for c in text.chars() {
                let special = part_globbable && matches!(c, '*' | '?' | '[');
                globbable |= special;
                pattern.push((c, special));
            }
        }
        let text: String = pattern.iter().map(|(c, _)| *c).collect();
        if !globbable {
            return vec![text];
        }
        match glob_expand(&pattern, cwd) {
            Some(matches) if !matches.is_empty() => matches,
            _ => vec![text],
        }
    }

    fn expand_parts(parts: &[Part]) -> String {
        let mut text = String::new();
        for part in parts {
            let value = match part {
                Part::Literal { text, .. } => expand_literal(text),
                Part::Variable { name, .. } => std::env::var(name).unwrap_or_default(),
            };
            text.push_str(&value);
        }
        text
    }

    fn expand_literal(literal: &str) -> String {
        #[cfg(windows)]
        {
            expand_windows_percents(literal)
        }
        #[cfg(not(windows))]
        {
            literal.to_owned()
        }
    }

    #[cfg(windows)]
    fn expand_windows_percents(literal: &str) -> String {
        let mut result = String::new();
        let mut chars = literal.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '%' {
                result.push(c);
                continue;
            }
            let mut name = String::new();
            let mut closed = false;
            while let Some(next) = chars.next() {
                if next == '%' {
                    closed = true;
                    break;
                }
                name.push(next);
            }
            let named = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if closed && named {
                if let Ok(value) = std::env::var(&name) {
                    result.push_str(&value);
                    continue;
                }
            }
            result.push('%');
            result.push_str(&name);
            if closed {
                result.push('%');
            }
        }
        result
    }

    // ----------------------------------------------------------------- glob

    fn glob_expand(pattern: &[(char, bool)], cwd: Option<&Path>) -> Option<Vec<String>> {
        // The directory part is everything up to and including the last
        // slash; the rest is the file-name pattern. A directory part that
        // itself contains a glob is matched literally (recorded bound).
        let (dir_prefix, file_pattern) = match pattern.iter().rposition(|(c, _)| *c == '/') {
            Some(position) => (&pattern[..position + 1], &pattern[position + 1..]),
            None => (&pattern[..0], pattern),
        };
        let dir_prefix: String = dir_prefix.iter().map(|(c, _)| *c).collect();
        let directory: PathBuf = if dir_prefix.is_empty() {
            match cwd {
                Some(path) => path.to_path_buf(),
                None => std::env::current_dir().ok()?,
            }
        } else if Path::new(&dir_prefix).is_absolute() {
            PathBuf::from(&dir_prefix)
        } else {
            match cwd {
                Some(path) => path.join(&dir_prefix),
                None => PathBuf::from(&dir_prefix),
            }
        };
        let entries = std::fs::read_dir(&directory).ok()?;
        let hidden_explicit = file_pattern.first().is_some_and(|(c, _)| *c == '.');
        let mut matches: Vec<String> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !hidden_explicit && name.starts_with('.') {
                continue;
            }
            let name_chars: Vec<char> = name.chars().collect();
            if glob_match(file_pattern, &name_chars) {
                matches.push(format!("{dir_prefix}{name}"));
            }
        }
        matches.sort();
        if matches.is_empty() {
            None
        } else {
            Some(matches)
        }
    }

    fn glob_match(pattern: &[(char, bool)], text: &[char]) -> bool {
        let mut p = 0usize;
        let mut t = 0usize;
        let mut star: Option<usize> = None;
        let mut star_t = 0usize;
        loop {
            if p < pattern.len() {
                let (pc, special) = pattern[p];
                if special && pc == '*' {
                    // The star first tries to match nothing; on a later
                    // mismatch it consumes one more character at a time.
                    star = Some(p);
                    star_t = t;
                    p += 1;
                    continue;
                }
                if special && pc == '?' {
                    if t < text.len() {
                        p += 1;
                        t += 1;
                        continue;
                    }
                } else if special && pc == '[' {
                    if let Some(end) = class_span(pattern, p) {
                        let (negated, members) = parse_class_members(&pattern[p + 1..end]);
                        if t < text.len() && class_covers(&members, negated, text[t]) {
                            p = end + 1;
                            t += 1;
                            continue;
                        }
                    } else if t < text.len() && pc == text[t] {
                        // An unterminated '[' behaves as a literal.
                        p += 1;
                        t += 1;
                        continue;
                    }
                } else if t < text.len() && pc == text[t] {
                    p += 1;
                    t += 1;
                    continue;
                }
                // Mismatch: let the last star consume one more character.
                match star {
                    Some(star_p) if star_t < text.len() => {
                        p = star_p + 1;
                        star_t += 1;
                        t = star_t;
                        continue;
                    }
                    _ => return false,
                }
            }
            if t == text.len() {
                return true;
            }
            // The pattern is exhausted with text remaining: the last star
            // must consume the rest.
            match star {
                Some(star_p) if star_t < text.len() => {
                    p = star_p + 1;
                    star_t += 1;
                    t = star_t;
                    continue;
                }
                _ => return false,
            }
        }
    }

    fn class_span(pattern: &[(char, bool)], start: usize) -> Option<usize> {
        let mut index = start + 1;
        if index < pattern.len() && (pattern[index].0 == '!' || pattern[index].0 == '^') {
            index += 1;
        }
        if index < pattern.len() && pattern[index].0 == ']' {
            index += 1;
        }
        while index < pattern.len() {
            if pattern[index].0 == ']' {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    enum ClassMember {
        Char(char),
        Range(char, char),
    }

    fn parse_class_members(members: &[(char, bool)]) -> (bool, Vec<ClassMember>) {
        let mut index = 0usize;
        let mut negated = false;
        if index < members.len() && (members[index].0 == '!' || members[index].0 == '^') {
            negated = true;
            index += 1;
        }
        let mut result: Vec<ClassMember> = Vec::new();
        while index < members.len() {
            if index + 2 < members.len() && members[index + 1].0 == '-' {
                result.push(ClassMember::Range(members[index].0, members[index + 2].0));
                index += 3;
            } else {
                result.push(ClassMember::Char(members[index].0));
                index += 1;
            }
        }
        (negated, result)
    }

    fn class_covers(members: &[ClassMember], negated: bool, c: char) -> bool {
        let covered = members.iter().any(|member| match member {
            ClassMember::Char(value) => *value == c,
            ClassMember::Range(first, last) => *first <= c && c <= *last,
        });
        covered != negated
    }

    // ------------------------------------------------------------ execution

    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Dead,
        File,
        Pipe,
        Collect,
    }

    struct OpenedFiles {
        stdin: Option<File>,
        stdout: Option<File>,
        stderr: Option<File>,
        error: Option<String>,
    }

    struct Execution {
        cwd: Option<PathBuf>,
    }

    fn pump_shared<R: Read + Send + 'static>(mut reader: R, shared: Arc<Mutex<Option<ChildStdin>>>) {
        let mut buffer = [0u8; 8192];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    let mut guard = shared.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    if let Some(writer) = guard.as_mut() {
                        if writer.write_all(&buffer[..count]).is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    fn pump_writer<R: Read + Send + 'static>(mut reader: R, mut writer: Option<ChildStdin>) {
        let mut buffer = [0u8; 8192];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    let failed = match writer.as_mut() {
                        Some(writer) => writer.write_all(&buffer[..count]).is_err(),
                        None => false,
                    };
                    if failed {
                        break;
                    }
                }
            }
        }
    }

    fn pump_buffer<R: Read + Send + 'static>(mut reader: R, buffer: Arc<Mutex<Vec<u8>>>) {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    let mut guard = buffer.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.extend_from_slice(&chunk[..count]);
                }
            }
        }
    }

    pub fn run(command: &str, cwd: Option<&Path>) -> String {
        let segments = match parse(command) {
            Ok(segments) => segments,
            Err(message) => return message,
        };
        if segments.is_empty() {
            return String::new();
        }
        let effective_cwd = match cwd {
            Some(path) => Some(path.to_path_buf()),
            None => std::env::current_dir().ok(),
        };
        let execution = Execution { cwd: effective_cwd };
        let mut output = String::new();
        let mut last_status = 0;
        for segment in &segments {
            let runs = match segment.control {
                Control::Run => true,
                Control::And => last_status == 0,
                Control::Or => last_status != 0,
            };
            if !runs {
                continue;
            }
            let (text, status) = if segment.background {
                execution.run_background(segment)
            } else {
                execution.run_pipeline(segment)
            };
            output.push_str(&text);
            last_status = status;
        }
        output
    }

    impl Execution {
        fn resolve_path(&self, target: &str) -> PathBuf {
            let path = PathBuf::from(target);
            if path.is_absolute() {
                path
            } else if let Some(cwd) = self.cwd.as_ref() {
                cwd.join(path)
            } else {
                path
            }
        }

        fn open_stage(&self, stage: &StageSpec) -> OpenedFiles {
            let mut opened = OpenedFiles {
                stdin: None,
                stdout: None,
                stderr: None,
                error: None,
            };
            for redirect in &stage.redirects {
                let target = expand_parts(&redirect.target);
                let path = self.resolve_path(&target);
                if redirect.input {
                    match File::open(&path) {
                        Ok(file) => opened.stdin = Some(file),
                        Err(error) => {
                            opened.error = Some(format!("Could not open {target} for input: {error}\n"));
                            return opened;
                        }
                    }
                } else {
                    let mut options = OpenOptions::new();
                    options.write(true).append(redirect.append).create(true).truncate(!redirect.append);
                    let opened_file = match options.open(&path) {
                        Ok(file) => file,
                        Err(error) => {
                            opened.error = Some(format!("Could not open {target} for output: {error}\n"));
                            return opened;
                        }
                    };
                    if redirect.stream == 1 {
                        opened.stdout = Some(opened_file);
                    } else {
                        opened.stderr = Some(opened_file);
                    }
                }
            }
            if stage.err_to_out {
                if let Some(stdout_file) = opened.stdout.as_ref() {
                    match stdout_file.try_clone() {
                        Ok(clone) => opened.stderr = Some(clone),
                        Err(error) => {
                            opened.error = Some(format!("Could not duplicate the output file: {error}\n"));
                            return opened;
                        }
                    }
                }
            }
            if stage.out_to_err {
                if let Some(stderr_file) = opened.stderr.as_ref() {
                    match stderr_file.try_clone() {
                        Ok(clone) => opened.stdout = Some(clone),
                        Err(error) => {
                            opened.error = Some(format!("Could not duplicate the error file: {error}\n"));
                            return opened;
                        }
                    }
                }
            }
            opened
        }

        fn spawn_command(&self, program: &str, args: &[String]) -> Command {
            let mut command = Command::new(program);
            command.args(args);
            if let Some(cwd) = self.cwd.as_ref() {
                command.current_dir(cwd);
            }
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                // Headless parity with the cmd.exe arm this module replaces.
                command.creation_flags(0x0800_0000);
            }
            command
        }

        fn run_background(&self, segment: &Segment) -> (String, i32) {
            let mut text = String::new();
            let mut status = 0;
            for stage in &segment.stages {
                let opened = self.open_stage(stage);
                if let Some(message) = opened.error {
                    text.push_str(&message);
                    status = 2;
                    continue;
                }
                let words: Vec<String> = stage
                    .words
                    .iter()
                    .flat_map(|parts| expand_word(parts, self.cwd.as_deref()))
                    .collect();
                let Some(program) = words.first().cloned() else {
                    continue;
                };
                let mut command = self.spawn_command(&program, &words[1..]);
                command.stdin(match opened.stdin {
                    Some(file) => Stdio::from(file),
                    None => Stdio::null(),
                });
                command.stdout(match opened.stdout {
                    Some(file) => Stdio::from(file),
                    None => Stdio::null(),
                });
                command.stderr(match opened.stderr {
                    Some(file) => Stdio::from(file),
                    None => Stdio::null(),
                });
                match command.spawn() {
                    Ok(_child) => {
                        status = 0;
                    }
                    Err(error) => {
                        text.push_str(&format!("Could not start {program}: {error}\n"));
                        status = 127;
                    }
                }
            }
            (text, status)
        }

        fn run_pipeline(&self, segment: &Segment) -> (String, i32) {
            let stages = &segment.stages;
            let count = stages.len();

            let mut opened: Vec<OpenedFiles> = Vec::with_capacity(count);
            for stage in stages {
                opened.push(self.open_stage(stage));
            }

            // Resolve each stream's destination before spawning anything.
            let mut stdout_kinds = Vec::with_capacity(count);
            let mut stderr_kinds = Vec::with_capacity(count);
            for index in 0..count {
                let stdout_kind = if opened[index].error.is_some() {
                    Kind::Dead
                } else if opened[index].stdout.is_some() {
                    Kind::File
                } else if index + 1 < count {
                    Kind::Pipe
                } else {
                    Kind::Collect
                };
                let stderr_kind = if opened[index].error.is_some() {
                    Kind::Dead
                } else if stages[index].err_to_out {
                    stdout_kind
                } else if opened[index].stderr.is_some() {
                    Kind::File
                } else {
                    Kind::Collect
                };
                let stdout_kind = if stages[index].out_to_err { stderr_kind } else { stdout_kind };
                stdout_kinds.push(stdout_kind);
                stderr_kinds.push(stderr_kind);
            }

            let mut children: Vec<Option<Child>> = (0..count).map(|_| None).collect();
            let mut statuses = vec![0; count];
            let mut stage_texts = vec![String::new(); count];
            let mut stdout_buffers: Vec<Option<Arc<Mutex<Vec<u8>>>>> = (0..count).map(|_| None).collect();
            let mut stderr_buffers: Vec<Option<Arc<Mutex<Vec<u8>>>>> = (0..count).map(|_| None).collect();
            let mut child_out: Vec<Option<ChildStdout>> = (0..count).map(|_| None).collect();
            let mut child_in: Vec<Option<ChildStdin>> = (0..count).map(|_| None).collect();
            let mut child_err: Vec<Option<ChildStderr>> = (0..count).map(|_| None).collect();
            let mut threads: Vec<thread::JoinHandle<()>> = Vec::new();

            for index in 0..count {
                if let Some(message) = opened[index].error.take() {
                    statuses[index] = 2;
                    stage_texts[index] = message;
                    continue;
                }
                let words: Vec<String> = stages[index]
                    .words
                    .iter()
                    .flat_map(|parts| expand_word(parts, self.cwd.as_deref()))
                    .collect();
                let Some(program) = words.first().cloned() else {
                    // A redirection-only stage: the files above were opened,
                    // their side effects stand, and the stage succeeds.
                    statuses[index] = 0;
                    continue;
                };
                let mut command = self.spawn_command(&program, &words[1..]);
                if index == 0 {
                    command.stdin(match opened[index].stdin.take() {
                        Some(file) => Stdio::from(file),
                        None => Stdio::null(),
                    });
                } else if children[index - 1].is_some() && stdout_kinds[index - 1] == Kind::Pipe {
                    command.stdin(Stdio::piped());
                } else {
                    command.stdin(Stdio::null());
                }
                command.stdout(match stdout_kinds[index] {
                    Kind::File => match opened[index].stdout.take() {
                        Some(file) => Stdio::from(file),
                        None => Stdio::null(),
                    },
                    Kind::Pipe | Kind::Collect => Stdio::piped(),
                    Kind::Dead => Stdio::null(),
                });
                command.stderr(match stderr_kinds[index] {
                    Kind::File => match opened[index].stderr.take() {
                        Some(file) => Stdio::from(file),
                        None => Stdio::null(),
                    },
                    Kind::Pipe | Kind::Collect => Stdio::piped(),
                    Kind::Dead => Stdio::null(),
                });
                match command.spawn() {
                    Ok(child) => {
                        children[index] = Some(child);
                    }
                    Err(error) => {
                        statuses[index] = 127;
                        stage_texts[index] = format!("Could not start {program}: {error}\n");
                        continue;
                    }
                }
            }

            for index in 0..count {
                if let Some(child) = children[index].as_mut() {
                    child_out[index] = child.stdout.take();
                    child_in[index] = child.stdin.take();
                    child_err[index] = child.stderr.take();
                }
            }

            for index in 0..count {
                // The stdout stream: a pipe boundary or a capture buffer.
                if let Some(reader) = child_out[index].take() {
                    match stdout_kinds[index] {
                        Kind::Pipe => {
                            let writer = if index + 1 < count { child_in[index + 1].take() } else { None };
                            if stages[index].err_to_out && child_err[index].is_some() {
                                // 2>&1 into a pipe: this stage's stdout and
                                // stderr share the next stage's stdin.
                                let shared = Arc::new(Mutex::new(writer));
                                let shared_out = Arc::clone(&shared);
                                let err_reader = child_err[index]
                                    .take()
                                    .expect("stderr was piped for the shared boundary");
                                threads.push(thread::spawn(move || {
                                    pump_shared(reader, shared_out);
                                }));
                                threads.push(thread::spawn(move || {
                                    pump_shared(err_reader, shared);
                                }));
                            } else {
                                threads.push(thread::spawn(move || {
                                    pump_writer(reader, writer);
                                }));
                            }
                        }
                        Kind::Collect => {
                            let buffer = Arc::new(Mutex::new(Vec::new()));
                            stdout_buffers[index] = Some(Arc::clone(&buffer));
                            let err_reader = if stages[index].err_to_out {
                                child_err[index].take()
                            } else {
                                None
                            };
                            let buffer_out = Arc::clone(&buffer);
                            let buffer_err = Arc::clone(&buffer);
                            threads.push(thread::spawn(move || {
                                pump_buffer(reader, buffer_out);
                            }));
                            if let Some(err_reader) = err_reader {
                                threads.push(thread::spawn(move || {
                                    pump_buffer(err_reader, buffer_err);
                                }));
                            }
                        }
                        Kind::Dead | Kind::File => {}
                    }
                }
                // The stderr stream, when a shared 2>&1 boundary did not
                // already consume it.
                if let Some(reader) = child_err[index].take() {
                    match stderr_kinds[index] {
                        Kind::Collect => {
                            let buffer = Arc::new(Mutex::new(Vec::new()));
                            stderr_buffers[index] = Some(Arc::clone(&buffer));
                            threads.push(thread::spawn(move || {
                                pump_buffer(reader, buffer);
                            }));
                        }
                        Kind::Dead | Kind::File | Kind::Pipe => {}
                    }
                }
            }

            // Wait for the children in stage order; the pipeline's status is
            // the last stage's status, as a shell reports it.
            for index in 0..count {
                if let Some(child) = children[index].as_mut() {
                    statuses[index] = match child.wait() {
                        Ok(status) => status.code().unwrap_or(1),
                        Err(_) => 1,
                    };
                }
            }

            for handle in threads {
                let _ = handle.join();
            }

            let mut text = String::new();
            for index in 0..count {
                text.push_str(&stage_texts[index]);
                if let Some(buffer) = stdout_buffers[index].as_ref() {
                    let guard = buffer.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    text.push_str(&String::from_utf8_lossy(&guard));
                }
                if let Some(buffer) = stderr_buffers[index].as_ref() {
                    let guard = buffer.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    text.push_str(&String::from_utf8_lossy(&guard));
                }
            }
            let pipeline_status = if count > 0 { statuses[count - 1] } else { 0 };
            (text, pipeline_status)
        }
    }
}

fn info_command(session: &mut Session, arg: &str) -> (String, char, &'static str) {
    let (input_topic, filter) = split_word(arg);
    let topic = match input_topic.to_ascii_lowercase().as_str() {
        "file" => "files",
        "func" => "functions",
        "b" | "break" => "breakpoints",
        "r" | "reg" | "regs" => "registers",
        "th" => "threads",
        "prog" => "program",
        "fr" => "frame",
        "sym" => "symbol",
        "tar" => "target",
        "src" => "source",
        "loc" => "locals",
        "arg" => "args",
        "stk" => "stack",
        _ => input_topic,
    };
    match topic {
        "files" => match session.target.as_ref() {
            None => ("No executable file now.\n".into(), 'c', "error"),
            Some(target) => {
                let entry = target.entry.map_or_else(|| "not recorded".into(), |value| format!("0x{value:x}"));
                let text = format!(
                    "Symbols from \"{}\".\nLocal exec file:\n\t`{}', file type {}.\n\tEntry point: {}\n\t{} executable code sections; {} function symbols.\n",
                    target.path,
                    target.path,
                    target.format,
                    entry,
                    if target.architecture == "aarch64" {
                        target.arm_code.len()
                    } else {
                        target.code.as_ref().map_or(0, |code| code.sections.len())
                    },
                    target.functions.len(),
                );
                (text, 'c', "done")
            }
        },
        "functions" => match session.target.as_ref() {
            None => ("No symbol table is loaded. Use the \"file\" command.\n".into(), 'c', "error"),
            Some(target) => {
                let mut text = String::from("All defined functions:\n");
                let needle = filter.trim_matches('"').to_ascii_lowercase();
                let mut found = 0usize;
                for function in &target.functions {
                    if !needle.is_empty() && !function.name.to_ascii_lowercase().contains(&needle) {
                        continue;
                    }
                    text.push_str(&format!("0x{:x}\t{}\n", function.address, function.name));
                    found += 1;
                }
                if found == 0 && needle.is_empty() {
                    text.push_str("Non-debugging symbols:\n");
                    for function in &target.functions {
                        text.push_str(&format!("0x{:x}\t{}\n", function.address, function.name));
                    }
                }
                (text, 'c', "done")
            }
        },
        "breakpoints" | "break" => {
            if session.breakpoints.is_empty() {
                return ("No breakpoints or watchpoints.\n".into(), 'c', "done");
            }
            let mut text = String::from("Num Type           Disp Enb Address            What\n");
            for point in &session.breakpoints {
                let kind = match point.kind { BreakpointKind::Software => "breakpoint", BreakpointKind::Watch { .. } => "hw watchpoint" };
                text.push_str(&format!("{}   {:<14} keep {}   0x{:x} in {}\n", point.number, kind, if point.enabled { 'y' } else { 'n' }, point.address, point.expression));
            }
            (text, 'c', "done")
        }
        "registers" | "all-registers" => {
            #[cfg(windows)]
            { match session.debugger.registers() { Ok(text) => match select_registers(&text, filter) { Ok(text) => (text, 'c', "done"), Err(error) => (format!("{error}\n"), 'c', "error") }, Err(error) => (format!("{error}\n"), 'c', "error") } }
            #[cfg(target_os = "linux")]
            { match session.debugger.registers() { Ok(text) => match select_registers(&text, filter) { Ok(text) => (text, 'c', "done"), Err(error) => (format!("{error}\n"), 'c', "error") }, Err(error) => (format!("{error}\n"), 'c', "error") } }
            #[cfg(not(any(windows, target_os = "linux")))]
            { no_inferior("The program has no registers now.") }
        }
        "threads" => {
            #[cfg(windows)]
            {
                let view = session.debugger.snapshot();
                if view.thread_ids.is_empty() { ("No threads.\n".into(), 'c', "done") }
                else {
                    let mut text = String::from("  Id   Target Id         Frame\n");
                    for id in view.thread_ids { text.push_str(&format!("{} {:<4} process {} thread {}  0x{:x} in ?? ()\n", if view.current_thread == Some(id) { '*' } else { ' ' }, id, view.process_id.unwrap_or(0), id, if view.current_thread == Some(id) { view.program_counter.unwrap_or(0) } else { 0 })); }
                    (text, 'c', "done")
                }
            }
            #[cfg(not(windows))]
            { ("No threads.\n".into(), 'c', "done") }
        }
        "program" => match session.last_exit {
            Some((pid, code)) => (
                format!("Program {} has terminated with {}.\n", pid, code.map_or_else(|| "unknown status".into(), |v| format!("code {v}"))),
                'c',
                "done",
            ),
            None => {
                #[cfg(windows)]
                { let view = session.debugger.snapshot(); if let Some(pid) = view.process_id { (format!("The program being debugged is running as process {pid}.\n"), 'c', "done") } else { ("The program being debugged is not being run.\n".into(), 'c', "done") } }
                #[cfg(not(windows))]
                { ("The program being debugged is not being run.\n".into(), 'c', "done") }
            },
        },
        "frame" => {
            #[cfg(windows)]
            { match session.debugger.stack(1) { Ok(text) => (text, 'c', "done"), Err(error) => (format!("{error}\n"), 'c', "error") } }
            #[cfg(not(windows))]
            { no_inferior("No stack.") }
        }
        "stack" => {
            #[cfg(windows)]
            { backtrace_command(session, "") }
            #[cfg(not(windows))]
            { no_inferior("No stack.") }
        }
        "source" => match session.target.as_ref() {
            Some(target) => (format!("Current source file is {}.\nNo line number information is available.\n", target.path), 'c', "done"),
            None => ("No executable file now.\n".into(), 'c', "error"),
        },
        "args" | "locals" => ("No symbol table info available for the current frame.\n".into(), 'c', "done"),
        "line" => {
            if filter.trim().is_empty() {
                ("Argument required (address or function name).\n".into(), 'c', "error")
            } else if let Some(address) = resolve_session_address(session, session.target.as_ref(), filter.trim()) {
                (format!("No line number information available for address 0x{address:x}.\n"), 'c', "done")
            } else {
                (format!("No symbol \"{}\" in current context.\n", filter.trim()), 'c', "error")
            }
        }
        "address" => {
            let name = filter.trim().trim_matches('"');
            match session.target.as_ref().and_then(|target| find_function(target, name)) {
                Some(function) => (format!("Symbol \"{}\" is at 0x{:x} in a file compiled without debugging.\n", function.name, function.address), 'c', "done"),
                None => (format!("No symbol \"{name}\" in current context.\n"), 'c', "error"),
            }
        }
        "symbol" => symbol_command(session, filter),
        "target" => (
            "The current target uses the native Windows process debugging API and the executable image reader.\n".into(),
            'c',
            "done",
        ),
        _ => (
            format!("Undefined info command: \"{arg}\". Try \"help info\".\n"),
            'c',
            "error",
        ),
    }
}

fn show_command(session: &Session, arg: &str) -> (String, char, &'static str) {
    let lower = arg.trim().to_ascii_lowercase();
    if lower == "version" {
        return ("In-process native debugger, MI protocol version 3.\n".into(), 'c', "done");
    }
    if lower == "architecture" {
        let architecture = session.target.as_ref().map_or("auto", |target| target.architecture.as_str());
        return (format!("The target architecture is set to \"{architecture}\".\n"), 'c', "done");
    }
    if lower == "endian" {
        return ("The target endianness is set automatically (currently little endian).\n".into(), 'c', "done");
    }
    if lower == "args" {
        return (format!("Argument list to give program being debugged when it is started is \"{}\".\n", session.args.join(" ")), 'c', "done");
    }
    if lower == "directories" || lower == "directory" {
        return ("Source directories searched: $cdir:$cwd\n".into(), 'c', "done");
    }
    if lower == "pagination" {
        return (format!("State of pagination is {}.\n", if session.pagination { "on" } else { "off" }), 'c', "done");
    }
    if lower == "confirm" {
        return (format!("Whether to confirm potentially dangerous operations is {}.\n", if session.confirmation { "on" } else { "off" }), 'c', "done");
    }
    if lower == "disassembly-flavor" {
        return (format!("The disassembly flavor is set to \"{}\".\n", session.disassembly_flavor), 'c', "done");
    }
    if lower == "prompt" {
        return ("GDB's prompt is \"(gdb) \".\n".into(), 'c', "done");
    }
    (
        format!("This setting is not available in the in-process debugger: {arg}\n"),
        'c',
        "error",
    )
}

fn select_registers(text: &str, requested: &str) -> Result<String, String> {
    let names = shell_words(requested.trim());
    if names.is_empty() { return Ok(text.to_owned()); }
    let names = names.into_iter().map(|name| name.to_ascii_lowercase()).collect::<Vec<_>>();
    let mut found = vec![false; names.len()];
    let mut output = String::new();
    for line in text.lines() {
        let (name, _) = split_word(line);
        if let Some(index) = names.iter().position(|requested| requested == &name.to_ascii_lowercase()) {
            output.push_str(line);
            output.push('\n');
            found[index] = true;
        }
    }
    if let Some(index) = found.iter().position(|present| !present) {
        return Err(format!("Invalid register name: {}", names[index]));
    }
    Ok(output)
}

fn set_command(session: &mut Session, arg: &str) -> (String, char, &'static str) {
    if arg.trim_start().starts_with('{') {
        return set_memory_command(session, arg.trim());
    }
    let (setting, value) = split_word(arg);
    let value = value.trim();
    match setting.to_ascii_lowercase().as_str() {
        "args" => {
            session.args = shell_words(value);
            (String::new(), 'c', "done")
        }
        "pagination" => match value.to_ascii_lowercase().as_str() {
            "on" | "1" => { session.pagination = true; (String::new(), 'c', "done") }
            "off" | "0" => { session.pagination = false; (String::new(), 'c', "done") }
            _ => ("Expected on or off.\n".into(), 'c', "error"),
        },
        "confirm" => match value.to_ascii_lowercase().as_str() {
            "on" | "1" => { session.confirmation = true; (String::new(), 'c', "done") }
            "off" | "0" => { session.confirmation = false; (String::new(), 'c', "done") }
            _ => ("Expected on or off.\n".into(), 'c', "error"),
        },
        "auto-load" if value.eq_ignore_ascii_case("off") => (String::new(), 'c', "done"),
        "disassembly-flavor" if value.eq_ignore_ascii_case("intel") => {
            session.disassembly_flavor = "intel".into();
            (String::new(), 'c', "done")
        }
        "working-directory" | "cwd" => {
            let path = PathBuf::from(unquote(value));
            if !path.is_dir() {
                return (format!("No such file or directory: {}\n", path.display()), 'c', "error");
            }
            session.cwd = Some(path);
            (String::new(), 'c', "done")
        }
        _ => (format!("This setting is not available in the in-process debugger: {arg}\n"), 'c', "error"),
    }
}

fn apropos_command(phrase: &str) -> (String, char, &'static str) {
    let phrase = phrase.trim().trim_matches('"').to_ascii_lowercase();
    if phrase.is_empty() {
        return ("An apropos keyword is required.\n".into(), 'c', "error");
    }
    const ENTRIES: &[(&str, &str)] = &[
        ("apropos", "Search command names"), ("attach", "Attach to a running process"),
        ("backtrace", "Print the stack of frames"), ("break", "Set a breakpoint"),
        ("continue", "Continue execution"), ("delete", "Delete breakpoints"),
        ("disassemble", "Disassemble a code range"), ("finish", "Continue until the current frame returns"),
        ("info", "Generic command for showing things about the program"),
        ("list", "List source lines"), ("next", "Step over a source line"),
        ("print", "Print an expression"), ("run", "Start the executable"),
        ("set", "Set a debugger or target setting"), ("show", "Show debugger settings"),
        ("step", "Step one instruction or source line"), ("thread", "Select or show the current thread"),
        ("watch", "Set a write watchpoint"), ("x", "Examine memory"),
    ];
    let mut output = String::new();
    for (name, description) in ENTRIES {
        if name.contains(&phrase.to_string()) || description.to_ascii_lowercase().contains(&phrase) {
            output.push_str(&format!("{name:<16} {description}\n"));
        }
    }
    if output.is_empty() { (format!("No commands match \"{phrase}\".\n"), 'c', "done") }
    else { (output, 'c', "done") }
}

fn list_command(session: &Session, arg: &str) -> (String, char, &'static str) {
    if session.target.is_none() { return ("No executable file now.\n".into(), 'c', "error"); }
    let query = arg.trim();
    if query.is_empty() {
        #[cfg(windows)]
        {
            let pc = session.debugger.snapshot().program_counter;
            if let Some(pc) = pc { return (format!("No line number information available for address 0x{pc:x}.\n"), 'c', "done"); }
        }
        return ("No source file is available for listing.\n".into(), 'c', "done");
    }
    let address_text = query.strip_prefix('*').unwrap_or(query).trim();
    if let Some(address) = resolve_session_address(session, session.target.as_ref(), address_text) {
        (format!("No line number information available for address 0x{address:x}.\n"), 'c', "done")
    } else {
        (format!("No source file or line number information is available for \"{query}\".\n"), 'c', "done")
    }
}

#[cfg(windows)]
fn thread_command(session: &mut Session, arg: &str) -> (String, char, &'static str) {
    let view = session.debugger.snapshot();
    if arg.trim().is_empty() {
        return match (view.current_thread, view.program_counter) {
            (Some(thread), Some(pc)) => (format!("[Current thread is {thread} (process {})]\n#0  0x{pc:x} in ?? ()\n", view.process_id.unwrap_or(0)), 'c', "done"),
            (Some(thread), None) => (format!("[Current thread is {thread} (process {})]\n", view.process_id.unwrap_or(0)), 'c', "done"),
            _ => ("No threads.\n".into(), 'c', "done"),
        };
    }
    let Ok(id) = arg.trim().parse::<u32>() else { return ("Argument must be a thread ID.\n".into(), 'c', "error"); };
    match session.debugger.select_thread(id) {
        Ok(()) => {
            let view = session.debugger.snapshot();
            (format!("[Switching to thread {id} (process {})]\n#0  0x{:x} in ?? ()\n", view.process_id.unwrap_or(0), view.program_counter.unwrap_or(0)), 'c', "done")
        }
        Err(error) => (format!("{error}\n"), 'c', "error"),
    }
}

fn set_memory_command(session: &mut Session, arg: &str) -> (String, char, &'static str) {
    let Some((type_part, expression)) = arg.split_once('}') else { return ("A memory type in braces is required.\n".into(), 'c', "error"); };
    let value_type = type_part.trim_start_matches('{').trim().to_ascii_lowercase();
    let Some((address_part, value_part)) = expression.trim().split_once('=') else { return ("Expected an address and value separated by '='.\n".into(), 'c', "error"); };
    let Some(address) = resolve_session_address(session, session.target.as_ref(), address_part.trim()) else { return (format!("Invalid address: {}\n", address_part.trim()), 'c', "error"); };
    let width = match value_type.as_str() {
        "char" | "signed char" | "unsigned char" | "int8_t" | "uint8_t" => 1,
        "short" | "short int" | "unsigned short" | "unsigned short int" | "int16_t" | "uint16_t" => 2,
        "int" | "unsigned" | "unsigned int" | "long" | "unsigned long" | "int32_t" | "uint32_t" | "float" => 4,
        "long long" | "long long int" | "unsigned long long" | "unsigned long long int" | "int64_t" | "uint64_t" | "double" => 8,
        _ => return (format!("Unsupported memory type: {value_type}\n"), 'c', "error"),
    };
    let value = value_part.trim();
    let raw = if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if value_type == "float" {
        value.parse::<f32>().ok().map(|number| u64::from(number.to_bits()))
    } else if value_type == "double" {
        value.parse::<f64>().ok().map(f64::to_bits)
    } else {
        value.parse::<i64>().ok().map(|number| number as u64).or_else(|| value.parse::<u64>().ok())
    };
    let Some(raw) = raw else { return (format!("Invalid value: {value}\n"), 'c', "error"); };
    let bytes = raw.to_le_bytes();
    // The Windows snapshot type is not available on Linux. Returning from a
    // cfg block left `view` with no type (E0282) when the Linux target compiled.
    #[cfg(windows)]
    {
        let view = session.debugger.snapshot();
        if view.process_id.is_none() || matches!(view.inferior_state.as_str(), "exited" | "detached" | "none") {
            return no_inferior("The program is not being run.");
        }
        return match session.debugger.write_memory(runtime_address(session, address), bytes[..width].to_vec()) {
            Ok(()) => (String::new(), 'c', "done"),
            Err(error) => (format!("Cannot write memory at 0x{address:x}: {error}\n"), 'c', "error"),
        };
    }
    #[cfg(not(windows))]
    {
        let _ = (bytes, width, address);
        no_inferior("The program is not being run.")
    }
}

fn disassemble_command(session: &Session, arg: &str) -> (String, char, &'static str) {
    let Some(target) = session.target.as_ref() else {
        return ("No executable file specified. Use the \"file\" or \"exec-file\" command.\n".into(), 'c', "error");
    };
    let expression = arg.trim();
    let (start, label, function_size, range_end) = if expression.is_empty() {
        let Some(entry) = target.entry
            .or_else(|| target.code.as_ref().and_then(|code| code.sections.first().map(|section| section.address)))
            .or_else(|| target.arm_code.first().map(|section| section.address))
        else {
            return ("No executable code address is available.\n".into(), 'c', "error");
        };
        (entry, format!("0x{entry:x}"), None, None)
    } else if let Some((left, right)) = expression.split_once(',') {
        let Some(start) = resolve_session_address(session, Some(target), left.trim()) else {
            return (format!("Invalid start address: {}\n", left.trim()), 'c', "error");
        };
        let Some(end) = resolve_session_address(session, Some(target), right.trim()) else {
            return (format!("Invalid end address: {}\n", right.trim()), 'c', "error");
        };
        if end <= start {
            return ("The end address must be greater than the start address.\n".into(), 'c', "error");
        }
        (start, format!("0x{start:x}, 0x{end:x}"), None, Some(end))
    } else if let Some(function) = find_function(target, expression) {
        (function.address, function.name.clone(), Some(function.size), None)
    } else if let Some(address) = resolve_session_address(session, Some(target), expression) {
        (address, format!("0x{address:x}"), None, None)
    } else {
        return (format!("No function contains the specified name: {expression}\n"), 'c', "error");
    };
    #[cfg(windows)]
    let live = {
        let view = session.debugger.snapshot();
        view.process_id.is_some() && !matches!(view.inferior_state.as_str(), "exited" | "detached" | "none")
    };
    #[cfg(windows)]
    let start = if live { runtime_address(session, start) } else { start };
    #[cfg(windows)]
    let range_end = range_end.map(|end| if live { runtime_address(session, end) } else { end });
    #[cfg(windows)]
    let live_bytes = if live {
        let amount = range_end.map(|end| end.saturating_sub(start) as usize).or(function_size.map(|size| size.min(65_536) as usize)).unwrap_or(512).min(65_536);
        match session.debugger.read_memory(start, amount) { Ok(bytes) => Some(bytes), Err(error) => return (format!("Cannot disassemble 0x{start:x}: {error}\n"), 'c', "error") }
    } else { None };
    if target.code.is_none() && target.arm_code.is_empty() {
        let reason = target.code_error.as_deref().unwrap_or("no supported executable code view was loaded");
        return (format!("Cannot disassemble {}: {reason}.\n", target.path), 'c', "error");
    }
    let mut text = format!("Dump of assembler code for function {label}:\n");
    let mut pc = start;
    let mut decoded_any = false;
    loop {
        if range_end.is_some_and(|end| pc >= end) {
            break;
        }
        if function_size.is_some_and(|size| size > 0 && pc.saturating_sub(start) >= size) {
            break;
        }
        #[cfg(windows)]
        let section = live_bytes.as_ref().and_then(|bytes| {
            let offset = usize::try_from(pc.checked_sub(start)?).ok()?;
            (offset < bytes.len()).then_some((bytes.as_slice(), offset))
        }).or_else(|| section_bytes(target, pc));
        #[cfg(not(windows))]
        let section = section_bytes(target, pc);
        let Some((bytes, offset)) = section else {
            if !decoded_any {
                return (format!("Address 0x{pc:x} is not in a loaded executable section.\n"), 'c', "error");
            }
            break;
        };
        let bytes = &bytes[offset..];
        match decode_at(target, bytes, pc) {
            Some((length, instruction)) if length > 0 => {
                text.push_str(&format!("0x{pc:x} <+{}>:\t{}\n", pc.saturating_sub(start), instruction));
                pc = match pc.checked_add(length as u64) {
                    Some(next) => next,
                    None => break,
                };
            }
            _ => {
                text.push_str(&format!("0x{pc:x} <+{}>:\t.byte 0x{:02x}\n", pc.saturating_sub(start), bytes[0]));
                pc = match pc.checked_add(1) {
                    Some(next) => next,
                    None => break,
                };
            }
        }
        decoded_any = true;
    }
    text.push_str("End of assembler dump.\n");
    (text, 'c', "done")
}

fn examine_command(session: &mut Session, arg: &str) -> (String, char, &'static str) {
    let (spec, address_text) = arg.split_once(' ').unwrap_or(("/16xb", arg));
    let count = spec
        .trim_start_matches('/')
        .chars()
        .take_while(|character| character.is_ascii_digit())
        .collect::<String>()
        .parse::<usize>()
        .unwrap_or(16);
    #[cfg(windows)]
    let live = {
        let view = session.debugger.snapshot();
        view.process_id.is_some() && !matches!(view.inferior_state.as_str(), "exited" | "detached" | "none")
    };
    #[cfg(not(windows))]
    let live = false;
    let target = session.target.as_ref();
    if target.is_none() && !live { return ("No executable file specified. Use the \"file\" or \"exec-file\" command.\n".into(), 'c', "error"); }
    let address = resolve_session_address(session, target, address_text.trim());
    let Some(address) = address else {
        return (format!("Invalid address: {}\n", address_text.trim()), 'c', "error");
    };
    #[cfg(target_os = "linux")]
    if session.debugger.process_id().is_some() {
        let live_address = runtime_address(session, address);
        return match session.debugger.read_memory(live_address, count) {
            Ok(bytes) => {
                let mut text = String::new();
                for (row, chunk) in bytes.chunks(16).enumerate() {
                    text.push_str(&format!("0x{:x}:\t", live_address + (row * 16) as u64));
                    for byte in chunk { text.push_str(&format!("0x{byte:02x}\t")); }
                    text.push('\n');
                }
                (text, 'c', "done")
            }
            Err(error) => (format!("{error}\n"), 'c', "error"),
        };
    }
    if !live && target.is_some_and(|target| target.code.is_none() && target.arm_code.is_empty()) {
        return (format!("Cannot examine 0x{address:x}: {}\n", target.and_then(|target| target.code_error.as_deref()).unwrap_or("no file-backed code view is available")), 'c', "error");
    }
    #[cfg(windows)]
    let live_address = if live { runtime_address(session, address) } else { address };
    #[cfg(windows)]
    let display_address = live_address;
    #[cfg(not(windows))]
    let display_address = address;
    #[cfg(windows)]
    let live_data = if live {
        match session.debugger.read_memory(live_address, count) { Ok(bytes) => Some(bytes), Err(error) => return (format!("{error}\n"), 'c', "error") }
    } else { None };
    #[cfg(windows)]
    let owned_bytes;
    #[cfg(windows)]
    let bytes = if let Some(value) = live_data.as_ref() { value.as_slice() } else {
        let Some((file_bytes, offset)) = target.and_then(|target| section_bytes(target, address)) else { return (format!("Cannot access memory at address 0x{address:x}\n"), 'c', "error"); };
        owned_bytes = file_bytes[offset..].to_vec();
        owned_bytes.as_slice()
    };
    #[cfg(not(windows))]
    let bytes = {
        let Some((file_bytes, offset)) = target.and_then(|target| section_bytes(target, address)) else { return (format!("Cannot access memory at address 0x{address:x}\n"), 'c', "error"); };
        &file_bytes[offset..]
    };
    let mut text = String::new();
    let rows = count / 16 + usize::from(count % 16 != 0);
    for (row, chunk) in bytes.chunks(16).take(rows).enumerate() {
        text.push_str(&format!("0x{:x}:\t", display_address + (row * 16) as u64));
        for byte in chunk.iter().take(count.saturating_sub(row * 16)) {
            text.push_str(&format!("0x{byte:02x}\t"));
        }
        text.push('\n');
    }
    (text, 'c', "done")
}

fn breakpoint_command(session: &mut Session, expression: &str) -> (String, char, &'static str) {
    let expression = expression.trim();
    if expression.is_empty() {
        return ("Argument required (one or more locations).\n".into(), 'c', "error");
    }
    let address = resolve_session_address(session, session.target.as_ref(), expression);
    let Some(address) = address else {
        return (format!("Function \"{expression}\" not defined.\n"), 'c', "error");
    };
    let number = session.next_breakpoint;
    session.next_breakpoint = session.next_breakpoint.saturating_add(1);
    session.breakpoints.push(Breakpoint {
        number,
        address,
        enabled: true,
        expression: expression.to_owned(),
        kind: BreakpointKind::Software,
    });
    #[cfg(target_os = "linux")]
    if session.debugger.process_id().is_some() {
        if let Err(error) = session.debugger.set_breakpoint(runtime_address(session, address)) {
            session.breakpoints.pop();
            return (format!("Could not insert breakpoint at 0x{address:x}: {error}\n"), 'c', "error");
        }
    }
    #[cfg(windows)]
    if let Err(error) = session.debugger.set_points(native_points(&session)) {
        session.breakpoints.pop();
        return (format!("Could not insert breakpoint at 0x{address:x}: {error}\n"), 'c', "error");
    }
    (format!("Breakpoint {number} at 0x{:x}\n", runtime_address(session, address)), 'c', "done")
}

fn watchpoint_command(session: &mut Session, expression: &str, access: WatchAccessKind) -> (String, char, &'static str) {
    let (size, address_expression) = if let Some(rest) = expression.strip_prefix("-l ") {
        let (size, expression) = split_word(rest.trim());
        match size.parse::<u8>() { Ok(size) => (size, expression.trim()), Err(_) => return ("Watchpoint size must be 1, 2, 4, or 8 bytes.\n".into(), 'c', "error") }
    } else { (4, expression.trim()) };
    if !matches!(size, 1 | 2 | 4 | 8) { return ("Watchpoint size must be 1, 2, 4, or 8 bytes.\n".into(), 'c', "error"); }
    let address = match resolve_session_address(session, session.target.as_ref(), address_expression) {
        Some(address) => address,
        None => return (format!("No symbol or address matches {address_expression}.\n"), 'c', "error"),
    };
    if address % u64::from(size) != 0 { return (format!("Watchpoint address 0x{address:x} is not aligned to {size} bytes.\n"), 'c', "error"); }
    let number = session.next_breakpoint;
    session.next_breakpoint = session.next_breakpoint.saturating_add(1);
    session.breakpoints.push(Breakpoint {
        number,
        address,
        enabled: true,
        expression: address_expression.to_owned(),
        kind: BreakpointKind::Watch { size, access },
    });
    #[cfg(windows)]
    if let Err(error) = session.debugger.set_points(native_points(session)) {
        session.breakpoints.pop();
        return (format!("Could not insert hardware watchpoint: {error}\n"), 'c', "error");
    }
    let kind = match access {
        WatchAccessKind::Read => "Hardware read watchpoint",
        WatchAccessKind::Write => "Hardware watchpoint",
        WatchAccessKind::ReadWrite => "Hardware access watchpoint",
    };
    (format!("{kind} {number}: {address_expression}\n"), 'c', "done")
}

fn delete_breakpoint(session: &mut Session, arg: &str) -> (String, char, &'static str) {
    if arg.is_empty() {
        #[cfg(target_os = "linux")]
        for point in session.breakpoints.iter().filter(|point| point.enabled && matches!(point.kind, BreakpointKind::Software)) {
            if let Err(error) = session.debugger.remove_breakpoint(runtime_address(session, point.address)) { return (format!("Could not remove breakpoint at 0x{:x}: {error}\n", point.address), 'c', "error"); }
        }
        session.breakpoints.clear();
        #[cfg(windows)]
        if let Err(error) = session.debugger.set_points(native_points(session)) { return (format!("Could not update breakpoints: {error}\n"), 'c', "error"); }
        return ("Deleted all breakpoints.\n".into(), 'c', "done");
    }
    match arg.parse::<u64>() {
        Ok(number) => {
            let before = session.breakpoints.len();
            #[cfg(target_os = "linux")]
            if let Some(point) = session.breakpoints.iter().find(|point| point.number == number && point.enabled && matches!(point.kind, BreakpointKind::Software)) {
                if let Err(error) = session.debugger.remove_breakpoint(runtime_address(session, point.address)) { return (format!("Could not remove breakpoint: {error}\n"), 'c', "error"); }
            }
            session.breakpoints.retain(|point| point.number != number);
            if before == session.breakpoints.len() {
                (format!("No breakpoint number {number}.\n"), 'c', "error")
            } else {
                #[cfg(windows)]
                if let Err(error) = session.debugger.set_points(native_points(session)) { return (format!("Could not update breakpoints: {error}\n"), 'c', "error"); }
                (format!("Deleted breakpoint {number}.\n"), 'c', "done")
            }
        }
        Err(_) => (format!("Invalid breakpoint number: {arg}\n"), 'c', "error"),
    }
}

fn toggle_breakpoint(session: &mut Session, arg: &str, enabled: bool) -> (String, char, &'static str) {
    let Ok(number) = arg.parse::<u64>() else {
        return (format!("Invalid breakpoint number: {arg}\n"), 'c', "error");
    };
    let current = session.breakpoints.iter().find(|point| point.number == number).map(|point| (point.address, point.enabled, matches!(point.kind, BreakpointKind::Software)));
    match current {
        Some((point_address, was_enabled, software)) => {
            #[cfg(target_os = "linux")]
            if software && was_enabled != enabled {
                let address = runtime_address(session, point_address);
                let result = if enabled && session.debugger.process_id().is_none() { Ok(()) } else if enabled { session.debugger.set_breakpoint(address) } else { session.debugger.remove_breakpoint(address) };
                if let Err(error) = result { return (format!("Could not update breakpoint: {error}\n"), 'c', "error"); }
            }
            if let Some(point) = session.breakpoints.iter_mut().find(|point| point.number == number) { point.enabled = enabled; }
            #[cfg(windows)]
            if let Err(error) = session.debugger.set_points(native_points(session)) { return (format!("Could not update breakpoints: {error}\n"), 'c', "error"); }
            (format!("{} breakpoint {number}.\n", if enabled { "Enabled" } else { "Disabled" }), 'c', "done")
        }
        None => (format!("No breakpoint number {number}.\n"), 'c', "error"),
    }
}

fn run_command(session: &mut Session, inline_args: &str) -> (String, char, &'static str) {
    #[cfg(windows)]
    {
        let Some(target) = session.target.as_ref() else {
            return ("No executable file specified. Use the \"file\" or \"exec-file\" command.\n".into(), 'c', "error");
        };
        let path = target.path.clone();
        let preferred_base = target.image_base;
        let image_size = target.image_size;
        let code_ranges = native_code_ranges(target);
        let arguments = if inline_args.is_empty() { session.args.clone() } else { shell_words(inline_args) };
        session.last_exit = None;
        match session.debugger.launch(path.clone(), arguments.clone(), session.cwd.clone(), session.inferior_tty.clone(), preferred_base, image_size, native_points(session), code_ranges) {
            Ok(outcome) => {
                if let Some(code) = outcome.exit_code { session.last_exit = outcome.pid.map(|pid| (pid, Some(code as i32))); }
                session.output_truncated = outcome.truncated;
                if !outcome.stderr.is_empty() { append_stderr(session, &outcome.stderr, outcome.stderr_observed_bytes, outcome.stderr_invalid_utf8, outcome.stderr_truncated); }
                let mut output = format!("Starting program: {} {}\n", path, arguments.join(" "));
                output.push_str(&outcome.stdout);
                if !outcome.stdout.ends_with('\n') && !outcome.stdout.is_empty() { output.push('\n'); }
                if !outcome.stderr.is_empty() {
                    output.push_str("[inferior stderr]\n");
                    output.push_str(&outcome.stderr);
                    if !outcome.stderr.ends_with('\n') { output.push('\n'); }
                }
                if let Some(code) = outcome.exit_code {
                    output.push_str(&format!("[Inferior 1 (process {}) exited with code {code}]\n", outcome.pid.unwrap_or(0)));
                } else if outcome.stopped {
                    let reason = outcome.stop_reason.as_deref().unwrap_or("stopped");
                    output.push_str(&format!("[Inferior 1 (process {}) stopped: {reason} at 0x{:x}]\n", outcome.pid.unwrap_or(0), outcome.pc.unwrap_or(0)));
                }
                (output, 't', "done")
            }
            Err(error) => (format!("Starting program: {}\n{error}\n", path), 'c', "error"),
        }
    }
    #[cfg(not(windows))]
    {
    let Some(target) = session.target.as_ref() else {
        return ("No executable file specified. Use the \"file\" or \"exec-file\" command.\n".into(), 'c', "error");
    };
    let program = target.path.clone();
    let arguments = if inline_args.is_empty() { session.args.clone() } else { shell_words(inline_args) };
    let mut command = Command::new(&program);
    command
        .args(&arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(cwd) = &session.cwd {
        command.current_dir(cwd);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return (format!("Starting program: {}\n{error}\n", program), 'c', "error"),
    };
    let pid = child.id();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_reader = stdout.map(read_stream);
    let stderr_reader = stderr.map(read_stream);
    let status = child.wait().ok();
    let out = stdout_reader.map(join_stream).unwrap_or_default();
    let err = stderr_reader.map(join_stream).unwrap_or_default();
    let out_text = String::from_utf8_lossy(&out).into_owned();
    let err_text = String::from_utf8_lossy(&err).into_owned();
    if !err.is_empty() {
        append_stderr(session, &err_text, err.len() as u64, std::str::from_utf8(&err).is_err(), false);
    }
    let code = status.and_then(|value| value.code());
    session.last_exit = Some((pid, code));
    let mut output = format!("Starting program: {} {}\n", program, arguments.join(" "));
    output.push_str(&out_text);
    if !out_text.ends_with('\n') && !out_text.is_empty() {
        output.push('\n');
    }
    if !err_text.is_empty() {
        output.push_str(&format!("[inferior stderr]\n{err_text}"));
        if !err_text.ends_with('\n') {
            output.push('\n');
        }
    }
    if let Some(code) = code {
        output.push_str(&format!("[Inferior 1 (process {pid}) exited with code {code}]\n"));
    } else {
        output.push_str(&format!("[Inferior 1 (process {pid}) exited without a numeric status]\n"));
    }
    if !session.breakpoints.is_empty() {
        output.push_str("Configured image-map breakpoints were retained as metadata; this run used the operating system process launcher and did not patch instructions.\n");
    }
    (output, 't', "done")
    }
}

#[cfg(windows)]
fn windows_resume_kind(step: bool) -> windows::ResumeKind {
    if step { windows::ResumeKind::Step } else { windows::ResumeKind::Continue }
}

#[cfg(windows)]
fn native_points(session: &Session) -> Vec<windows::Point> {
    session.breakpoints.iter().map(|point| windows::Point {
        number: point.number,
        address: point.address,
        enabled: point.enabled,
        expression: point.expression.clone(),
        kind: match point.kind {
            BreakpointKind::Software => windows::PointKind::Software,
            BreakpointKind::Watch { size, access } => windows::PointKind::Watch {
                size,
                access: match access {
                    WatchAccessKind::Read => windows::WatchAccess::Read,
                    WatchAccessKind::Write => windows::WatchAccess::Write,
                    WatchAccessKind::ReadWrite => windows::WatchAccess::ReadWrite,
                },
            },
        },
    }).collect()
}

#[cfg(windows)]
fn native_code_ranges(target: &Target) -> Vec<windows::CodeRange> {
    target.hybrid_code_ranges.iter().map(|range| windows::CodeRange {
        start_rva: range.start_rva,
        length: range.length,
        kind: match range.kind {
            HybridCodeKind::Arm64 => windows::CodeRangeKind::Arm64,
            HybridCodeKind::X64 => windows::CodeRangeKind::X64,
        },
    }).collect()
}

#[cfg(windows)]
fn runtime_address(session: &Session, address: u64) -> u64 {
    let Some(target) = session.target.as_ref() else { return address; };
    let view = session.debugger.snapshot();
    if let Some(base) = view.runtime_base {
        if target.image_base != 0 && target.image_size != 0 && address >= target.image_base && address - target.image_base < target.image_size {
            return base.saturating_add(address - target.image_base);
        }
    }
    address
}

#[cfg(target_os = "linux")]
fn runtime_address(session: &Session, address: u64) -> u64 {
    let Some(target) = session.target.as_ref() else { return address; };
    let Some(pid) = session.debugger.process_id() else { return address; };
    let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) else { return address; };
    let expected = fs::canonicalize(&target.path).ok();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let Some(range) = fields.next() else { continue; };
        let _permissions = fields.next();
        let Some(offset) = fields.next().and_then(|value| u64::from_str_radix(value, 16).ok()) else { continue; };
        let _device = fields.next();
        let _inode = fields.next();
        let Some(mapped) = fields.next() else { continue; };
        if offset != 0 { continue; }
        let mapped_path = Path::new(mapped);
        let same_file = expected.as_ref().is_some_and(|path| fs::canonicalize(mapped_path).ok().as_ref() == Some(path));
        if !same_file { continue; }
        let Some(base) = range.split_once('-').and_then(|(start, _)| u64::from_str_radix(start, 16).ok()) else { continue; };
        if target.image_base != 0 && target.image_size != 0 && address >= target.image_base && address - target.image_base < target.image_size {
            return base.saturating_add(address - target.image_base);
        }
    }
    address
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn runtime_address(_session: &Session, address: u64) -> u64 { address }

#[cfg(windows)]
fn outcome_text(session: &mut Session, outcome: windows::Outcome) -> (String, char, &'static str) {
    if let (Some(pid), Some(code)) = (outcome.pid, outcome.exit_code) { session.last_exit = Some((pid, Some(code as i32))); }
    session.output_truncated = outcome.truncated;
    if !outcome.stderr.is_empty() { append_stderr(session, &outcome.stderr, outcome.stderr_observed_bytes, outcome.stderr_invalid_utf8, outcome.stderr_truncated); }
    let mut text = outcome.stdout;
    if let Some(code) = outcome.exit_code {
        text.push_str(&format!("[Inferior 1 (process {}) exited with code {code}]\n", outcome.pid.unwrap_or(0)));
    } else if outcome.stopped {
        let reason = outcome.stop_reason.as_deref().unwrap_or("stopped");
        text.push_str(&format!("[Inferior 1 (process {}) stopped: {reason} at 0x{:x}]\n", outcome.pid.unwrap_or(0), outcome.pc.unwrap_or(0)));
    }
    (text, 't', "done")
}

#[cfg(windows)]
fn resume_command(session: &mut Session, kind: windows::ResumeKind, temporary: Option<u64>) -> (String, char, &'static str) {
    let view = session.debugger.snapshot();
    if view.process_id.is_none() || matches!(view.inferior_state.as_str(), "exited" | "detached" | "none") { return no_inferior("The program is not being run."); }
    match session.debugger.resume(kind, temporary) {
        Ok(outcome) => outcome_text(session, outcome),
        Err(error) => (format!("{error}\n"), 'c', "error"),
    }
}

#[cfg(windows)]
fn next_command(session: &mut Session) -> (String, char, &'static str) {
    let view = session.debugger.snapshot();
    let Some(pc) = view.program_counter else { return no_inferior("The program is not being run."); };
    let bytes = match session.debugger.read_memory(pc, 16) { Ok(bytes) => bytes, Err(error) => return (format!("{error}\n"), 'c', "error") };
    let mut temporary = None;
    if let Some(target) = session.target.as_ref() {
        if let Some((length, instruction)) = decode_at(target, &bytes, pc) {
            let mnemonic = instruction.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
            if matches!(mnemonic.as_str(), "call" | "callq" | "bl" | "blr") { temporary = pc.checked_add(length as u64); }
        }
    }
    match session.debugger.resume(windows::ResumeKind::Step, temporary) {
        Ok(outcome) => outcome_text(session, outcome),
        Err(error) => (format!("{error}\n"), 'c', "error"),
    }
}

#[cfg(windows)]
fn finish_command(session: &mut Session) -> (String, char, &'static str) {
    let address = match session.debugger.finish_address() { Ok(Some(address)) => address, Ok(None) => return no_inferior("Cannot determine the current frame's return address."), Err(error) => return (format!("{error}\n"), 'c', "error") };
    match session.debugger.resume(windows::ResumeKind::Finish, Some(address)) {
        Ok(outcome) => outcome_text(session, outcome),
        Err(error) => (format!("{error}\n"), 'c', "error"),
    }
}

#[cfg(windows)]
fn interrupt_command(session: &mut Session) -> (String, char, &'static str) {
    match session.debugger.interrupt() {
        Ok(()) => ("Interrupt requested.\n".into(), 'c', "done"),
        Err(error) => (format!("{error}\n"), 'c', "error"),
    }
}

#[cfg(windows)]
fn detach_command(session: &mut Session) -> (String, char, &'static str) {
    match session.debugger.detach() {
        Ok(outcome) => { let (text, channel, class) = outcome_text(session, outcome); if text.is_empty() { ("Detached from the process.\n".into(), 'c', "done") } else { (text, channel, class) } }
        Err(error) => (format!("{error}\n"), 'c', "error"),
    }
}

#[cfg(windows)]
fn terminate_command(session: &mut Session) -> (String, char, &'static str) {
    match session.debugger.terminate() {
        Ok(outcome) => { let (text, channel, class) = outcome_text(session, outcome); (if text.is_empty() { "The inferior was terminated.\n".into() } else { text }, channel, class) }
        Err(error) => (format!("{error}\n"), 'c', "error"),
    }
}

#[cfg(windows)]
fn attach_command(session: &mut Session, arg: &str) -> (String, char, &'static str) {
    let process_id = match arg.trim().parse::<u32>() { Ok(value) if value != 0 => value, _ => return ("Argument required (process id).\n".into(), 'c', "error") };
    session.last_exit = None;
    let (path, preferred_base, image_size, code_ranges) = session.target.as_ref().map(|target| (
        Some(target.path.clone()),
        target.image_base,
        target.image_size,
        native_code_ranges(target),
    )).unwrap_or((None, 0, 0, Vec::new()));
    match session.debugger.attach(process_id, path, preferred_base, image_size, native_points(session), code_ranges) {
        Ok(outcome) => {
            if let Some(path) = outcome.path.as_deref() {
                let same = session.target.as_ref().is_some_and(|target| target.path.eq_ignore_ascii_case(path));
                if !same {
                    if let Ok(target) = load_target(path) { session.target = Some(target); }
                }
                if let Some(target) = session.target.as_ref() {
                    if let Err(error) = session.debugger.set_image(target.image_base, target.image_size)
                        .and_then(|_| session.debugger.set_code_ranges(native_code_ranges(target)))
                        .and_then(|_| session.debugger.set_points(native_points(session))) {
                        return (format!("Attached to process {process_id}, but could not synchronize target breakpoints: {error}\n"), 'c', "error");
                    }
                }
            }
            let mut text = format!("Attached to process {process_id}.\n");
            if let Some(pc) = outcome.pc { text.push_str(&format!("Stopped at 0x{pc:x}.\n")); }
            (text, 'c', "done")
        }
        Err(error) => (format!("Could not attach to process {process_id}: {error}\n"), 'c', "error"),
    }
}

#[cfg(windows)]
fn frame_command(session: &Session) -> (String, char, &'static str) {
    match session.debugger.stack(1) { Ok(text) => (text, 'c', "done"), Err(error) => (format!("{error}\n"), 'c', "error") }
}

#[cfg(windows)]
fn backtrace_command(session: &Session, arg: &str) -> (String, char, &'static str) {
    let requested = if arg.trim().is_empty() {
        64isize
    } else {
        match arg.trim().parse::<isize>() {
            Ok(value) => value,
            Err(_) => return (format!("Invalid backtrace frame count: {}\n", arg.trim()), 'c', "error"),
        }
    };
    if requested == 0 {
        return (String::new(), 'c', "done");
    }
    let count = requested.unsigned_abs().min(256).max(1);
    match session.debugger.stack(if requested < 0 { 256 } else { count }) {
        Ok(text) if requested < 0 => {
            let mut frames = text.lines().collect::<Vec<_>>();
            if frames.len() > count { frames.drain(..frames.len() - count); }
            let output = if frames.is_empty() { String::new() } else { format!("{}\n", frames.join("\n")) };
            (output, 'c', "done")
        }
        Ok(text) => (text, 'c', "done"),
        Err(error) => (format!("{error}\n"), 'c', "error"),
    }
}

fn read_stream<R: Read + Send + 'static>(mut stream: R) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stream.read_to_end(&mut bytes);
        bytes
    })
}

fn join_stream(reader: thread::JoinHandle<Vec<u8>>) -> Vec<u8> {
    reader.join().unwrap_or_default()
}

fn print_command(session: &Session, expression: &str) -> (String, char, &'static str) {
    let expression = expression.trim();
    if let Some(function) = session.target.as_ref().and_then(|target| find_function(target, expression)) {
        return (format!("$1 = (void (*)()) 0x{:x} <{}>\n", runtime_address(session, function.address), function.name), 'c', "done");
    }
    if let Some(value) = resolve_session_address(session, session.target.as_ref(), expression) {
        return (format!("$1 = 0x{value:x}\n"), 'c', "done");
    }
    (format!("No symbol \"{expression}\" in current context.\n"), 'c', "error")
}

fn symbol_command(session: &Session, expression: &str) -> (String, char, &'static str) {
    let Some(target) = session.target.as_ref() else {
        return ("No symbol table is loaded.\n".into(), 'c', "error");
    };
    let Some(address) = parse_address(expression) else {
        return (format!("Invalid address: {expression}\n"), 'c', "error");
    };
    match target.functions.iter().filter(|function| {
        address == function.address || (function.size > 0 && address > function.address && address - function.address < function.size)
    }).collect::<Vec<_>>().as_slice() {
        [function] => (
            format!("{} + {} in section .text of {}\n", function.name, format!("0x{:x}", address - function.address), target.path),
            'c',
            "done",
        ),
        [] => (format!("No symbol matches 0x{address:x}.\n"), 'c', "done"),
        _ => (format!("Multiple symbols match 0x{address:x}; the address is ambiguous.\n"), 'c', "done"),
    }
}

fn change_directory(session: &mut Session, arg: &str) -> (String, char, &'static str) {
    match crate::debug_console::run("cd", arg, &mut session.cwd) {
        Ok(text) => (crate::debug_console::terminate(text), 'c', "done"),
        Err(error) => (format!("{error}\n"), 'c', "error"),
    }
}

fn no_inferior(message: &str) -> (String, char, &'static str) {
    (format!("{message}\n"), 'c', "error")
}

fn load_target(path: &str) -> Result<Target, String> {
    let requested = Path::new(path);
    if !requested.is_absolute() {
        return Err(format!("{path}: executable path must be absolute"));
    }
    let canonical = requested.canonicalize().map_err(|error| format!("{path}: {error}"))?;
    if !fs::metadata(&canonical).map_err(|error| format!("{}: {error}", canonical.display()))?.is_file() {
        return Err(format!("{}: not a regular file", canonical.display()));
    }
    let bytes = fs::read(&canonical).map_err(|error| format!("{}: {error}", canonical.display()))?;
    let path = canonical.to_string_lossy().into_owned();
    let format = detect_format(&bytes).ok_or_else(|| format!("{}: unrecognized executable format", canonical.display()))?;
    let (architecture, image_base, entry, image_size) = metadata(&bytes, &format);
    let hybrid_code_ranges = hybrid_code_ranges(&bytes, &format, image_base);
    let mut sha = digest::Digest::new();
    sha.update(&bytes)?;
    let sha256 = sha.finish();
    let (code, code_error) = match crate::x86_decode::load_executable(&path) {
        Ok(image) => (Some(image), None),
        Err(error) => (None, Some(error)),
    };
    let arm_code = if architecture == "aarch64" {
        arm_code_segments(&bytes, &format, image_base)
    } else {
        Vec::new()
    };
    let mut functions = match format.as_str() {
        "PE" => pe_functions(&bytes, image_base),
        "ELF" => elf_functions(&bytes),
        _ => Vec::new(),
    };
    functions.sort_by(|left, right| left.address.cmp(&right.address).then_with(|| left.name.cmp(&right.name)));
    functions.dedup_by(|left, right| left.address == right.address && left.name == right.name);
    for index in 0..functions.len() {
        if functions[index].size == 0 {
            if let Some(next) = functions[index + 1..].iter().map(|function| function.address).find(|address| *address > functions[index].address) {
                functions[index].size = next.saturating_sub(functions[index].address);
            }
        }
    }
    Ok(Target {
        path,
        bytes,
        sha256,
        format,
        architecture,
        image_base,
        image_size,
        entry,
        code,
        arm_code,
        hybrid_code_ranges,
        functions,
        code_error,
    })
}

fn detect_format(data: &[u8]) -> Option<String> {
    if data.starts_with(b"MZ") {
        Some("PE".into())
    } else if data.starts_with(b"\x7fELF") {
        Some("ELF".into())
    } else if data.get(..4).is_some_and(|bytes| matches!(bytes, [0xfe, 0xed, 0xfa, 0xce] | [0xce, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xcf] | [0xcf, 0xfa, 0xed, 0xfe] | [0xca, 0xfe, 0xba, 0xbe] | [0xbe, 0xba, 0xfe, 0xca])) {
        Some("Mach-O".into())
    } else {
        None
    }
}

fn metadata(data: &[u8], format: &str) -> (String, u64, Option<u64>, u64) {
    if format == "PE" {
        let pe = read_u32(data, 0x3c).unwrap_or(0) as usize;
        let machine = read_u16(data, pe + 4).unwrap_or(0);
        let opt = pe.saturating_add(24);
        let magic = read_u16(data, opt).unwrap_or(0);
        let base = if magic == 0x20b { read_u64(data, opt + 24).unwrap_or(0) } else { read_u32(data, opt + 28).unwrap_or(0) as u64 };
        let entry_rva = read_u32(data, opt + 16).unwrap_or(0) as u64;
        let image_size = read_u32(data, opt + 56).unwrap_or(0) as u64;
        let arch = match machine {
            0x14c => "i386",
            0x8664 => "x86_64",
            0x1c0 | 0x1c4 => "arm",
            0xaa64 => "aarch64",
            _ => "unknown",
        };
        (arch.into(), base, (entry_rva != 0).then_some(base.saturating_add(entry_rva)), image_size)
    } else if format == "ELF" && data.len() >= 20 {
        let class = data[4];
        let machine = read_u16(data, 18).unwrap_or(0);
        let entry = if class == 2 { read_u64(data, 24) } else { read_u32(data, 24).map(u64::from) };
        let arch = match machine {
            3 => "i386",
            62 => "x86_64",
            40 => "arm",
            183 => "aarch64",
            243 => "riscv",
            _ => "unknown",
        };
        (arch.into(), 0, entry.filter(|value| *value != 0), 0)
    } else {
        ("unknown".into(), 0, None, 0)
    }
}

fn arm_code_segments(data: &[u8], format: &str, image_base: u64) -> Vec<CodeSegment> {
    let mut result = Vec::new();
    if format == "PE" {
        let pe = read_u32(data, 0x3c).unwrap_or(0) as usize;
        if data.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0") {
            return result;
        }
        let section_count = read_u16(data, pe + 6).unwrap_or(0) as usize;
        let optional_size = read_u16(data, pe + 20).unwrap_or(0) as usize;
        let table = pe.saturating_add(24).saturating_add(optional_size);
        for index in 0..section_count {
            let at = table.saturating_add(index.saturating_mul(40));
            let flags = read_u32(data, at + 36).unwrap_or(0);
            let rva = read_u32(data, at + 12).unwrap_or(0) as u64;
            let size = read_u32(data, at + 16).unwrap_or(0) as usize;
            let offset = read_u32(data, at + 20).unwrap_or(0) as usize;
            if flags & 0x2000_0000 == 0 || size == 0 {
                continue;
            }
            if let Some(bytes) = data.get(offset..offset.saturating_add(size)) {
                result.push(CodeSegment { address: image_base.saturating_add(rva), bytes: bytes.to_vec() });
            }
        }
    } else if format == "ELF" && data.get(4) == Some(&2) && read_u16(data, 18) == Some(183) {
        let table = read_u64(data, 40).unwrap_or(0) as usize;
        let entry_size = read_u16(data, 58).unwrap_or(0) as usize;
        let count = read_u16(data, 60).unwrap_or(0) as usize;
        if entry_size < 64 {
            return result;
        }
        for index in 0..count {
            let at = table.saturating_add(index.saturating_mul(entry_size));
            let Some(section) = data.get(at..at.saturating_add(64)) else { break };
            let kind = u32::from_le_bytes(section[4..8].try_into().unwrap());
            let flags = u64::from_le_bytes(section[8..16].try_into().unwrap());
            let address = u64::from_le_bytes(section[16..24].try_into().unwrap());
            let offset = u64::from_le_bytes(section[24..32].try_into().unwrap()) as usize;
            let size = u64::from_le_bytes(section[32..40].try_into().unwrap()) as usize;
            if flags & 4 == 0 || kind == 8 || size == 0 {
                continue;
            }
            if let Some(bytes) = data.get(offset..offset.saturating_add(size)) {
                result.push(CodeSegment { address, bytes: bytes.to_vec() });
            }
        }
    }
    result.sort_by_key(|section| section.address);
    result
}

fn hybrid_code_ranges(data: &[u8], format: &str, image_base: u64) -> Vec<HybridCodeRange> {
    if format != "PE" {
        return Vec::new();
    }
    let Some(pe) = read_u32(data, 0x3c).map(|value| value as usize) else { return Vec::new(); };
    if data.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0") {
        return Vec::new();
    }
    let optional = pe.saturating_add(24);
    if read_u16(data, optional) != Some(0x20b) {
        return Vec::new();
    }
    let optional_size = read_u16(data, pe.saturating_add(20)).unwrap_or(0) as usize;
    let directories = read_u32(data, optional.saturating_add(108)).unwrap_or(0);
    if directories <= 10 || optional_size < 112 + 11 * 8 {
        return Vec::new();
    }
    let image_size = read_u32(data, optional.saturating_add(56)).unwrap_or(0) as u64;
    let load_config_rva = read_u32(data, optional.saturating_add(112 + 10 * 8)).unwrap_or(0);
    let load_config_size = read_u32(data, optional.saturating_add(112 + 10 * 8 + 4)).unwrap_or(0) as usize;
    let Some(load_config) = pe_rva_to_file_offset(data, pe, optional, load_config_rva) else { return Vec::new(); };
    let chpe_pointer_offset = 200usize;
    let minimum_config_size = chpe_pointer_offset + 8;
    if load_config_size < minimum_config_size
        || (read_u32(data, load_config).unwrap_or(0) as usize) < minimum_config_size
        || data.get(load_config..load_config.saturating_add(minimum_config_size)).is_none()
    {
        return Vec::new();
    }
    let Some(metadata_va) = read_u64(data, load_config.saturating_add(chpe_pointer_offset)) else { return Vec::new(); };
    let Some(metadata_rva) = metadata_va.checked_sub(image_base).and_then(|value| u32::try_from(value).ok()) else { return Vec::new(); };
    let Some(metadata) = pe_rva_to_file_offset(data, pe, optional, metadata_rva) else { return Vec::new(); };
    let Some(code_map_rva) = read_u32(data, metadata.saturating_add(4)) else { return Vec::new(); };
    let Some(code_map_count) = read_u32(data, metadata.saturating_add(8)).map(|value| value as usize) else { return Vec::new(); };
    if code_map_count == 0 || code_map_count > 1_000_000 {
        return Vec::new();
    }
    let Some(code_map) = pe_rva_to_file_offset(data, pe, optional, code_map_rva) else { return Vec::new(); };
    let Some(code_map_bytes) = code_map_count.checked_mul(8) else { return Vec::new(); };
    if data.get(code_map..code_map.saturating_add(code_map_bytes)).is_none() {
        return Vec::new();
    }
    let mut ranges = Vec::with_capacity(code_map_count);
    for index in 0..code_map_count {
        let at = code_map.saturating_add(index.saturating_mul(8));
        let Some(start_and_kind) = read_u32(data, at) else { continue; };
        let Some(length) = read_u32(data, at.saturating_add(4)).map(u64::from) else { continue; };
        let start_rva = u64::from(start_and_kind & !3);
        let kind = match start_and_kind & 3 {
            0 | 1 => HybridCodeKind::Arm64,
            2 => HybridCodeKind::X64,
            _ => continue,
        };
        let Some(end_rva) = start_rva.checked_add(length) else { continue; };
        if length == 0 || end_rva > image_size {
            continue;
        }
        ranges.push(HybridCodeRange { start_rva, length, kind });
    }
    ranges.sort_by_key(|range| range.start_rva);
    ranges
}

fn pe_rva_to_file_offset(data: &[u8], pe: usize, optional: usize, rva: u32) -> Option<usize> {
    let rva = rva as usize;
    let header_size = read_u32(data, optional.checked_add(60)?)? as usize;
    if rva < header_size {
        return data.get(rva).map(|_| rva);
    }
    let section_count = read_u16(data, pe.checked_add(6)?)? as usize;
    let optional_size = read_u16(data, pe.checked_add(20)?)? as usize;
    let table = pe.checked_add(24)?.checked_add(optional_size)?;
    for index in 0..section_count {
        let at = table.checked_add(index.checked_mul(40)?)?;
        let virtual_size = read_u32(data, at.checked_add(8)?)? as usize;
        let virtual_address = read_u32(data, at.checked_add(12)?)? as usize;
        let raw_size = read_u32(data, at.checked_add(16)?)? as usize;
        let raw_offset = read_u32(data, at.checked_add(20)?)? as usize;
        let span = virtual_size.max(raw_size);
        let Some(delta) = rva.checked_sub(virtual_address) else { continue; };
        if delta < span && delta < raw_size {
            let offset = raw_offset.checked_add(delta)?;
            return data.get(offset).map(|_| offset);
        }
    }
    None
}

fn pe_functions(data: &[u8], image_base: u64) -> Vec<Function> {
    let mut result = Vec::new();
    let pe = read_u32(data, 0x3c).unwrap_or(0) as usize;
    if data.get(pe..pe + 4) != Some(b"PE\0\0") {
        return result;
    }
    let section_count = read_u16(data, pe + 6).unwrap_or(0) as usize;
    let symbols_at = read_u32(data, pe + 12).unwrap_or(0) as usize;
    let symbols_count = read_u32(data, pe + 16).unwrap_or(0) as usize;
    let optional_size = read_u16(data, pe + 20).unwrap_or(0) as usize;
    let optional = pe.saturating_add(24);
    let magic = read_u16(data, optional).unwrap_or(0);
    let directory_offset = if magic == 0x20b { optional + 112 } else { optional + 96 };
    let export_rva = read_u32(data, directory_offset).unwrap_or(0);
    let export_size = read_u32(data, directory_offset + 4).unwrap_or(0);
    let section_table = optional.saturating_add(optional_size);
    let sections = (0..section_count)
        .map(|index| {
            let at = section_table.saturating_add(index.saturating_mul(40));
            (
                read_u32(data, at + 12).unwrap_or(0),
                read_u32(data, at + 8).unwrap_or(0).max(read_u32(data, at + 16).unwrap_or(0)),
                read_u32(data, at + 20).unwrap_or(0),
                read_u32(data, at + 16).unwrap_or(0),
            )
        })
        .collect::<Vec<_>>();
    let rva_file = |rva: u32| -> Option<usize> {
        if rva < read_u32(data, optional + 60).unwrap_or(0) {
            return Some(rva as usize);
        }
        sections.iter().find_map(|(va, span, raw_at, raw_size)| {
            let delta = rva.checked_sub(*va)?;
            (delta < *span && delta < *raw_size).then_some(raw_at.saturating_add(delta) as usize)
        })
    };
    if export_rva != 0 {
        if let Some(directory) = rva_file(export_rva) {
            let ordinal_base = read_u32(data, directory + 16).unwrap_or(0);
            let function_count = read_u32(data, directory + 20).unwrap_or(0).min(100_000) as usize;
            let name_count = read_u32(data, directory + 24).unwrap_or(0).min(100_000) as usize;
            let functions_rva = read_u32(data, directory + 28).unwrap_or(0);
            let names_rva = read_u32(data, directory + 32).unwrap_or(0);
            let ordinals_rva = read_u32(data, directory + 36).unwrap_or(0);
            if let (Some(functions_at), Some(names_at), Some(ordinals_at)) = (rva_file(functions_rva), rva_file(names_rva), rva_file(ordinals_rva)) {
                let mut named = BTreeMap::new();
                for index in 0..name_count {
                    let name_rva = read_u32(data, names_at.saturating_add(index * 4)).unwrap_or(0);
                    let ordinal = read_u16(data, ordinals_at.saturating_add(index * 2)).unwrap_or(u16::MAX) as usize;
                    if ordinal >= function_count {
                        continue;
                    }
                    if let Some(name_at) = rva_file(name_rva) {
                        if let Some(name) = c_string(data, name_at) {
                            named.insert(ordinal, name);
                        }
                    }
                }
                for index in 0..function_count {
                    let function_rva = read_u32(data, functions_at.saturating_add(index * 4)).unwrap_or(0);
                    if function_rva == 0 || (function_rva >= export_rva && function_rva < export_rva.saturating_add(export_size)) {
                        continue;
                    }
                    let name = named.get(&index).cloned().unwrap_or_else(|| format!("ordinal_{}", ordinal_base.saturating_add(index as u32)));
                    result.push(Function { name, address: image_base.saturating_add(function_rva as u64), size: 0 });
                }
            }
        }
    }
    if symbols_at != 0 && symbols_count > 0 {
        let string_table = symbols_at.saturating_add(symbols_count.saturating_mul(18));
        let string_size = read_u32(data, string_table).unwrap_or(0) as usize;
        let string_end = string_table.saturating_add(string_size).min(data.len());
        let mut index = 0usize;
        while index < symbols_count {
            let at = symbols_at.saturating_add(index.saturating_mul(18));
            let Some(row) = data.get(at..at.saturating_add(18)) else { break };
            let name = if row[..4] == [0, 0, 0, 0] {
                let offset = u32::from_le_bytes(row[4..8].try_into().unwrap()) as usize;
                let start = string_table.saturating_add(offset);
                (start < string_end).then(|| c_string(&data[..string_end], start)).flatten()
            } else {
                Some(String::from_utf8_lossy(&row[..8].split(|byte| *byte == 0).next().unwrap_or(&[])).into_owned())
            };
            let value = u32::from_le_bytes(row[8..12].try_into().unwrap()) as u64;
            let section_number = i16::from_le_bytes(row[12..14].try_into().unwrap());
            let kind = u16::from_le_bytes(row[14..16].try_into().unwrap());
            let storage = row[16];
            let aux = row[17] as usize;
            if let (Some(name), true, true) = (name, section_number > 0 && (kind & 0x20 != 0 || storage == 2), (storage == 2 || storage == 3)) {
                if let Some((section_rva, _, _, _)) = sections.get(section_number as usize - 1) {
                    result.push(Function { name, address: image_base.saturating_add(*section_rva as u64).saturating_add(value), size: 0 });
                }
            }
            index = index.saturating_add(1).saturating_add(aux);
        }
    }
    result
}

fn elf_functions(data: &[u8]) -> Vec<Function> {
    let mut result = Vec::new();
    if data.len() < 52 || !data.starts_with(b"\x7fELF") {
        return result;
    }
    let is_64 = data[4] == 2;
    let section_offset = if is_64 { read_u64(data, 40).unwrap_or(0) as usize } else { read_u32(data, 32).unwrap_or(0) as usize };
    let section_size = read_u16(data, if is_64 { 58 } else { 46 }).unwrap_or(0) as usize;
    let section_count = read_u16(data, if is_64 { 60 } else { 48 }).unwrap_or(0) as usize;
    let needed = if is_64 { 64 } else { 40 };
    if section_size < needed || section_count > 65_535 {
        return result;
    }
    let mut sections = Vec::new();
    for index in 0..section_count {
        let at = section_offset.saturating_add(index.saturating_mul(section_size));
        let Some(row) = data.get(at..at.saturating_add(needed)) else { break };
        let section_type = u32::from_le_bytes(row[4..8].try_into().unwrap());
        let (file_at, size, link, entry_size) = if is_64 {
            (
                u64::from_le_bytes(row[24..32].try_into().unwrap()) as usize,
                u64::from_le_bytes(row[32..40].try_into().unwrap()) as usize,
                u32::from_le_bytes(row[40..44].try_into().unwrap()) as usize,
                u64::from_le_bytes(row[56..64].try_into().unwrap()) as usize,
            )
        } else {
            (
                u32::from_le_bytes(row[16..20].try_into().unwrap()) as usize,
                u32::from_le_bytes(row[20..24].try_into().unwrap()) as usize,
                u32::from_le_bytes(row[24..28].try_into().unwrap()) as usize,
                u32::from_le_bytes(row[36..40].try_into().unwrap()) as usize,
            )
        };
        let address = if is_64 { u64::from_le_bytes(row[16..24].try_into().unwrap()) } else { u32::from_le_bytes(row[12..16].try_into().unwrap()) as u64 };
        sections.push((section_type, file_at, size, link, entry_size, address));
    }
    for (section_type, file_at, size, link, entry_size, _) in &sections {
        if !matches!(*section_type, 2 | 11) || *entry_size == 0 || *link >= sections.len() {
            continue;
        }
        let (_, strings_at, strings_size, _, _, _) = sections[*link];
        let Some(strings) = data.get(strings_at..strings_at.saturating_add(strings_size).min(data.len())) else { continue };
        let Some(symbols) = data.get(*file_at..file_at.saturating_add(*size).min(data.len())) else { continue };
        for row in symbols.chunks_exact(*entry_size) {
            if is_64 && row.len() >= 24 {
                let name_offset = u32::from_le_bytes(row[0..4].try_into().unwrap()) as usize;
                let info = row[4];
                let section_index = u16::from_le_bytes(row[6..8].try_into().unwrap());
                if info & 0x0f != 2 || section_index == 0 || name_offset >= strings.len() {
                    continue;
                }
                let name = c_string(strings, name_offset).unwrap_or_default();
                let address = u64::from_le_bytes(row[8..16].try_into().unwrap());
                let size = u64::from_le_bytes(row[16..24].try_into().unwrap());
                if !name.is_empty() {
                    result.push(Function { name, address, size });
                }
            } else if !is_64 && row.len() >= 16 {
                let name_offset = u32::from_le_bytes(row[0..4].try_into().unwrap()) as usize;
                let value = u32::from_le_bytes(row[4..8].try_into().unwrap()) as u64;
                let size = u32::from_le_bytes(row[8..12].try_into().unwrap()) as u64;
                let info = row[12];
                let section_index = u16::from_le_bytes(row[14..16].try_into().unwrap());
                if info & 0x0f != 2 || section_index == 0 || name_offset >= strings.len() {
                    continue;
                }
                let name = c_string(strings, name_offset).unwrap_or_default();
                if !name.is_empty() {
                    result.push(Function { name, address: value, size });
                }
            }
        }
    }
    result
}

fn resolve_address(target: &Target, value: &str) -> Option<u64> {
    if let Some(address) = parse_address(value) {
        return Some(address);
    }
    find_function(target, value).map(|function| function.address)
}

fn resolve_session_address(_session: &Session, target: Option<&Target>, value: &str) -> Option<u64> {
    let value = value.trim();
    if let Some(_register) = value.strip_prefix('$') {
        #[cfg(windows)]
        if let Ok(address) = _session.debugger.register_value(_register) { return Some(address); }
    }
    target.and_then(|target| resolve_address(target, value)).or_else(|| parse_address(value))
}

fn section_bytes(target: &Target, address: u64) -> Option<(&[u8], usize)> {
    if target.architecture == "aarch64" {
        if let Some(found) = target.arm_code.iter().find_map(|section| {
            let offset = usize::try_from(address.checked_sub(section.address)?).ok()?;
            (offset < section.bytes.len()).then_some((section.bytes.as_slice(), offset))
        }) {
            return Some(found);
        }
    }
    if let Some(code) = target.code.as_ref() {
        if let Some(found) = code.sections.iter().find_map(|section| {
            let offset = usize::try_from(address.checked_sub(section.address)?).ok()?;
            (offset < section.bytes.len()).then_some((section.bytes.as_slice(), offset))
        }) {
            return Some(found);
        }
    }
    target.arm_code.iter().find_map(|section| {
        let offset = usize::try_from(address.checked_sub(section.address)?).ok()?;
        (offset < section.bytes.len()).then_some((section.bytes.as_slice(), offset))
    })
}

fn decode_at(target: &Target, bytes: &[u8], address: u64) -> Option<(usize, String)> {
    if target.architecture == "aarch64" && bytes.len() >= 4 {
        let word = u32::from_le_bytes(bytes[..4].try_into().ok()?);
        let instruction = crate::a64_decode::decode(word, address);
        return Some((4, instruction.text));
    }
    if let Some(code) = target.code.as_ref() {
        if let Ok(instruction) = crate::x86_decode::decode(bytes, code.machine, address) {
            return Some((instruction.length, instruction.text));
        }
    }
    if bytes.len() >= 4 {
        let word = u32::from_le_bytes(bytes[..4].try_into().ok()?);
        let instruction = crate::a64_decode::decode(word, address);
        return Some((4, instruction.text));
    }
    None
}

fn find_function<'a>(target: &'a Target, expression: &str) -> Option<&'a Function> {
    let expression = expression.trim().trim_matches('"');
    let matches = target.functions.iter().filter(|function| function.name == expression).collect::<Vec<_>>();
    if matches.len() == 1 { return matches.first().copied(); }
    if matches.len() > 1 { return None; }
    None
}

fn parse_address(text: &str) -> Option<u64> {
    let text = text.trim();
    let text = text.strip_prefix('*').unwrap_or(text);
    let text = text.trim_matches('"');
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if text.starts_with('$') {
        u64::from_str_radix(text.trim_start_matches('$'), 16).ok()
    } else {
        text.parse().ok()
    }
}

fn split_commands(source: &str) -> Vec<String> {
    let mut output = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    for character in source.chars() {
        if escaped {
            current.push(character);
            escaped = false;
        } else if character == '\\' && quote.is_some() {
            current.push(character);
            escaped = true;
        } else if Some(character) == quote {
            current.push(character);
            quote = None;
        } else if quote.is_none() && (character == '\'' || character == '"') {
            current.push(character);
            quote = Some(character);
        } else if quote.is_none() && (character == ';' || character == '\n') {
            if !current.trim().is_empty() { output.push(current.trim().to_owned()); }
            current.clear();
        } else {
            current.push(character);
        }
    }
    if !current.trim().is_empty() { output.push(current.trim().to_owned()); }
    output
}

fn split_word(source: &str) -> (&str, &str) {
    let source = source.trim_start();
    match source.find(char::is_whitespace) {
        Some(index) => (&source[..index], &source[index..]),
        None => (source, ""),
    }
}

fn shell_words(source: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut escaped = false;
    for character in source.chars() {
        if escaped {
            word.push(character);
            escaped = false;
        } else if character == '\\' && quote != Some('\'') {
            escaped = true;
        } else if Some(character) == quote {
            quote = None;
        } else if quote.is_none() && (character == '\'' || character == '"') {
            quote = Some(character);
        } else if quote.is_none() && character.is_whitespace() {
            if !word.is_empty() { result.push(std::mem::take(&mut word)); }
        } else {
            word.push(character);
        }
    }
    if escaped { word.push('\\'); }
    if !word.is_empty() { result.push(word); }
    result
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    if value.len() >= 2 && ((value.starts_with('"') && value.ends_with('"')) || (value.starts_with('\'') && value.ends_with('\''))) {
        value[1..value.len() - 1].to_owned()
    } else {
        value.to_owned()
    }
}

fn records_for_command(console: &str, target: &str, log: &str, _class: &str) -> Vec<String> {
    let mut records = Vec::new();
    for line in console.split_inclusive('\n') {
        records.push(format!("~\"{}\"", mi_escape(line)));
    }
    for line in target.split_inclusive('\n') {
        records.push(format!("@\"{}\"", mi_escape(line)));
    }
    for line in log.split_inclusive('\n') {
        records.push(format!("&\"{}\"", mi_escape(line)));
    }
    records
}

fn append_record(session: &mut Session, record: String) {
    session.records.push(record);
    if session.records.len() > RECENT_RECORDS {
        let excess = session.records.len() - RECENT_RECORDS;
        session.records.drain(0..excess);
        session.records_truncated = true;
    }
    let mut live = session.live_status.lock().unwrap_or_else(|poison| poison.into_inner());
    live.records.clone_from(&session.records);
    live.records_truncated = session.records_truncated;
}

#[cfg(target_os = "linux")]
fn publish_inferior_output(session: &mut Session) {
    let observed = session.debugger.drain_stdout();
    if observed.truncated {
        session.output_truncated = true;
        session.records_truncated = true;
    }
    for line in observed.lines {
        append_record(session, format!("@\"{}\"", mi_escape(&format!("{line}\n"))));
    }
    if observed.invalid_utf8 {
        append_record(session, format!("&\"{}\"", mi_escape("inferior output contained bytes that are not UTF-8\n")));
    }
    if let Some((text, observed_bytes, invalid_utf8, truncated)) = session.debugger.take_stderr() {
        append_stderr(session, &text, observed_bytes, invalid_utf8, truncated);
    }
}

fn append_stderr(session: &mut Session, text: &str, observed_bytes: u64, invalid_utf8: bool, truncated: bool) {
    session.stderr_observed_bytes = session.stderr_observed_bytes.saturating_add(observed_bytes);
    session.stderr_invalid_utf8 |= invalid_utf8;
    session.stderr_truncated |= truncated;
    let mut live = session.live_status.lock().unwrap_or_else(|poison| poison.into_inner());
    live.stderr_truncated = session.stderr_truncated;
    live.stderr_observed_bytes = session.stderr_observed_bytes;
    live.stderr_invalid_utf8 = session.stderr_invalid_utf8;
    session.stderr.push_str(text);
    live.stderr.clone_from(&session.stderr);
}

fn mi_escape(value: &str) -> String {
    let mut output = String::new();
    for character in value.chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            '"' => output.push_str("\\\""),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character.is_control() => output.push('�'),
            character => output.push(character),
        }
    }
    output
}

fn evidence_for(session: &Session, operation: &str, command: &str, result: Json) -> Json {
    let target = session.target.as_ref().map(TargetEvidence::from_target);
    #[cfg(windows)]
    let has_live_process = session.debugger.snapshot().process_id.is_some();
    #[cfg(not(windows))]
    let has_live_process = false;
    evidence_for_metadata(&session.id, target.as_ref(), has_live_process, operation, command, result)
}

fn evidence_for_metadata(id: &str, target: Option<&TargetEvidence>, _has_live_process: bool, operation: &str, command: &str, result: Json) -> Json {
    let target_identity = target.map(|target| {
        object(vec![
            ("kind", Str("file".into())),
            ("sha256", Str(target.sha256.clone())),
            ("format", Str(target.format.clone())),
            ("architecture", Str(target.architecture.clone())),
            ("selection", Null),
        ])
    }).unwrap_or_else(|| object(vec![("kind", Str("unknown".into())), ("reason", Str("not-observed".into()))]));
    let identity = object(vec![
        ("kind", Str("session".into())),
        ("session_kind", Str("gdb".into())),
        ("id", Str(id.into())),
        ("target", target_identity),
    ]);
    let subject = match target {
        Some(target) => object(vec![
            ("identity", identity.clone()),
            ("name", Str(Path::new(&target.path).file_name().unwrap_or_default().to_string_lossy().into_owned())),
            ("local_path", Str(target.path.clone())),
        ]),
        None => object(vec![("identity", identity.clone()), ("name", Null), ("local_path", Null)]),
    };
    let provider = object(vec![
        ("id", Str("gdb".into())),
        ("name", Str("GDB".into())),
        ("version", Null),
    ]);
    let parameters = object(vec![("session_id", Str(id.into())), ("command", Str(command.into()))]);
    let mut limitation_items = Vec::new();
    #[cfg(windows)]
    {
        if !_has_live_process { limitation_items.push(Str("No live process is attached to this session yet.".into())); }
        limitation_items.push(Str("Source-level debug information and metadata-driven optimized stack unwinding are not loaded.".into()));
    }
    #[cfg(not(windows))]
    limitation_items.push(Str("Native process debugging is available only on Windows in this build.".into()));
    let limitations = Arr(limitation_items);
    let semantic = object(vec![
        ("subject", identity),
        ("provider", provider.clone()),
        ("analysis_profile", Null),
        ("predicate_type", Str("rea.debugger.console-observation".into())),
        ("operation", Str(operation.into())),
        ("parameters", parameters.clone()),
        ("raw_result", result.clone()),
        ("normalized_result", result.clone()),
        ("confidence", Str("observed".into())),
        ("authority", Str("analyst-inference".into())),
        ("environment", Null),
        ("limitations", limitations.clone()),
        ("relationship_coverage", Null),
        ("locations", Arr(Vec::new())),
        ("evidence_links", Arr(Vec::new())),
    ]);
    let mut evidence_fields = match semantic {
        Obj(fields) => fields,
        _ => BTreeMap::new().into(),
    };
    evidence_fields.insert("subject".into(), subject);
    evidence_fields.insert("evidence_format".into(), Num("2".into()));
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // that reads the record back on one derivation, so the record this
    // producer publishes is a record the canonical verifier accepts.
    crate::evidence_bundle::seal_evidence_record(Obj(evidence_fields))
}

fn summary_result(result: &Json, evidence: &Json) -> Json {
    let result_fields = match result { Obj(fields) => fields, _ => return Null };
    let evidence_id = evidence.get("evidence_id").and_then(Json::text).unwrap_or("ev_");
    let source_provider = object(vec![
        ("id", Str("gdb".into())),
        ("name", Str("GDB".into())),
        ("version", Null),
    ]);
    let summary = object(vec![
        ("command", result_fields.get("command").cloned().unwrap_or(Null)),
        ("mi", result_fields.get("mi").cloned().unwrap_or(Null)),
        ("records", result_fields.get("records").cloned().unwrap_or(Arr(Vec::new()))),
        ("output_truncated", Bool(result_fields.get("output_truncated").is_some_and(|value| matches!(value, Bool(true))))),
        ("completion_status", result_fields.get("completion_status").cloned().unwrap_or_else(|| Str("complete".into()))),
        (
            "available_counts",
            object(vec![
                ("records", Num(result_fields.get("records").and_then(|value| value.array().ok()).map_or(0, Vec::len).to_string())),
                ("console_utf16_units", Num(result_fields.get("console").and_then(|value| value.text().ok()).map_or(0, |value| value.encode_utf16().count()).to_string())),
                ("target_utf16_units", Num(result_fields.get("target").and_then(|value| value.text().ok()).map_or(0, |value| value.encode_utf16().count()).to_string())),
                ("log_utf16_units", Num(result_fields.get("log").and_then(|value| value.text().ok()).map_or(0, |value| value.encode_utf16().count()).to_string())),
            ]),
        ),
    ]);
    let evidence_subject = evidence.get("subject").ok();
    let artifact = evidence_subject.and_then(|subject| subject.get("local_path").ok()).and_then(|value| value.text().ok()).map(|path| {
        let sha = evidence_subject
            .and_then(|subject| subject.get("identity").ok())
            .and_then(|identity| identity.get("target").ok())
            .and_then(|target| target.get("sha256").ok())
            .and_then(|value| value.text().ok())
            .unwrap_or("");
        object(vec![("path", Str(path.into())), ("sha256", Str(sha.into()))])
    }).unwrap_or(Null);
    let source_parameters = evidence.get("parameters").cloned().unwrap_or_else(|_| object(Vec::new()));
    let limitations = evidence.get("limitations").cloned().unwrap_or(Arr(Vec::new()));
    object(vec![
        ("kind", Str("summary".into())),
        ("view", object(vec![("kind", Str("summary".into()))])),
        ("parent_evidence_id", Str(evidence_id.into())),
        ("parent_digest", Str(evidence_id.strip_prefix("ev_").unwrap_or("").into())),
        ("artifact", artifact),
        ("source_provider", source_provider),
        ("source_analysis_profile_digest", Null),
        ("source_parameters", source_parameters),
        ("coverage", object(vec![
            ("status", Str("complete-within-view".into())),
            ("examined", Num("1".into())),
            ("total", Num("1".into())),
            ("next_offset", Null),
            ("exhausted", Bool(true)),
        ])),
        ("limitations", limitations),
        ("unknowns", Arr(vec![Str("This retained command observation does not establish current target state or global analysis coverage.".into())])),
        ("parent_operation", Str("gdb_console".into())),
        ("summary", summary),
    ])
}

fn session_handle(id: &str, operation: &str) -> Result<Arc<Mutex<Session>>, String> {
    sessions()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .get(id)
        .cloned()
        .ok_or_else(|| unknown_session_error(operation))
}

fn unknown_session_error(operation: &str) -> String {
    let message = "No GDB debug session has this session_id in this REA server.";
    let remediation = "Use a session_id that start_gdb_session returned in this server process; close_gdb_session releases a session's ID. Call start_gdb_session to begin a new session.";
    let issue = object(vec![
        ("path", Arr(vec![Str("session_id".into())])),
        ("reason", Str("invalid_value".into())),
        ("message", Str(message.into())),
    ]);
    let details = object(vec![
        ("operation", Str(operation.into())),
        ("issues", Arr(vec![issue])),
    ]);
    let error = object(vec![
        ("code", Str("invalid_request".into())),
        ("category", Str("invalid_input".into())),
        ("message", Str(message.into())),
        ("retryable", Bool(false)),
        ("remediation", object(vec![("action", Str(remediation.into()))])),
        ("details", details),
    ]);
    object(vec![("error", error)]).string()
}

fn stopped_error(operation: &str, code: &str, reason: &str) -> String {
    let error = object(vec![
        ("code", Str("capability_unavailable".into())),
        ("category", Str("unsupported_provider".into())),
        ("message", Str(format!("The GDB debug session stopped and accepts no more commands. {reason}"))),
        ("retryable", Bool(false)),
        ("remediation", object(vec![("action", Str("Call close_gdb_session with this session_id to release the stopped session, then call start_gdb_session to begin a new one. Earlier commands may have changed the target, so confirm their effects before repeating them.".into()))])),
        ("details", object(vec![
            ("provider_id", Str("gdb".into())),
            ("operation", Str(operation.into())),
            ("reason", Str(reason.into())),
            ("diagnostics", object(vec![("session_stop", Str(code.into()))])),
        ])),
    ]);
    object(vec![("error", error)]).string()
}

fn persistent_debugger_unavailable() -> String {
    let reason = if cfg!(windows) {
        "Persistent Windows GDB sessions are unavailable because owned Job Object cleanup can terminate debugger inferiors."
    } else {
        "Persistent GDB sessions are available only on Linux because REA verifies live inferior output descriptors through /proc."
    };
    capability_error("gdb", "start_gdb_session", reason, None, None, None)
}

fn native_linux_unavailable(operation: &str, reason: &str) -> String {
    let message = "The requested operation is unavailable for the native Linux debugger.";
    capability_error("gdb-native-linux", operation, reason, Some(message), Some(message), None)
}

fn debug_runtime_failure(error: &str) -> String {
    if error.starts_with("Could not launch the selected GDB executable ") {
        let remediation = "Set REA_GDB_COMMAND to an installed executable GDB command, or make that command available on PATH. Check execute permission on the command and search permission on its parent directories before retrying.";
        return capability_error("gdb", "start_gdb_session", error, Some(error), Some(remediation), None);
    }
    capability_error("gdb", "start_gdb_session", error, None, None, None)
}

fn capability_error(provider: &str, operation: &str, reason: &str, message: Option<&str>, remediation: Option<&str>, diagnostics: Option<Json>) -> String {
    let generic = "This analysis is unavailable for the current target. Choose another analysis or target.";
    let mut details = vec![
        ("provider_id", Str(provider.into())),
        ("operation", Str(operation.into())),
        ("reason", Str(reason.into())),
    ];
    if let Some(diagnostics) = diagnostics {
        details.push(("diagnostics", diagnostics));
    }
    let error = object(vec![
        ("code", Str("capability_unavailable".into())),
        ("category", Str("unsupported_provider".into())),
        ("message", Str(message.unwrap_or(generic).into())),
        ("retryable", Bool(false)),
        ("remediation", object(vec![("action", Str(remediation.unwrap_or(generic).into()))])),
        ("details", object(details)),
    ]);
    object(vec![("error", error)]).string()
}

fn session_mi_version(session: &Session) -> String {
    session
        .gdb
        .as_ref()
        .or(session.console_gdb.as_ref())
        .map(|runtime| runtime.mi_version().to_owned())
        .unwrap_or_else(|| "mi3".to_owned())
}

fn absolute_local_path(value: &str) -> bool {
    // Node path.isAbsolute. Windows admits a leading '/' or '\\', including
    // root-relative /audit-tty. Rust Path::is_absolute requires a prefix there.
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    #[cfg(windows)]
    {
        bytes[0] == b'/'
            || bytes[0] == b'\\'
            || (bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && matches!(bytes[2], b'/' | b'\\'))
    }
    #[cfg(not(windows))]
    {
        bytes[0] == b'/'
    }
}

fn absolute_path_schema_error(operation: &str, fields: &[(&str, Option<&str>)]) -> Option<String> {
    let failing: Vec<&str> = fields.iter().filter_map(|(name, value)| {
        let text = (*value)?;
        if text.is_empty() || absolute_local_path(text) { None } else { Some(*name) }
    }).collect();
    if failing.is_empty() {
        return None;
    }
    let issues = failing.into_iter().map(|name| object(vec![
        ("path", Arr(vec![Str(name.into())])),
        ("reason", Str("invalid_format".into())),
        ("message", Str("must be an absolute local filesystem path".into())),
        ("expected", Str("regex".into())),
    ])).collect::<Vec<_>>();
    let remediation = format!("Read the declared input schema or CLI usage for {operation}; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.");
    let error = object(vec![
        ("code", Str("invalid_request".into())),
        ("category", Str("invalid_input".into())),
        ("message", Str(format!("The arguments for MCP tool {operation} do not match its advertised input schema."))),
        ("retryable", Bool(false)),
        ("remediation", object(vec![("action", Str(remediation))])),
        ("recovery", object(vec![
            ("kind", Str("inspect_input_contract".into())),
            ("operation", Str(operation.into())),
        ])),
        ("details", object(vec![
            ("operation", Str(operation.into())),
            ("issues", Arr(issues)),
        ])),
    ]);
    Some(object(vec![("error", error)]).string())
}

fn input_error(operation: &str, path: &str, message: &str) -> String {
    let issue = object(vec![
        ("path", Arr(vec![Str(path.into())])),
        ("reason", Str("invalid_value".into())),
        ("message", Str(message.into())),
    ]);
    let details = object(vec![
        ("operation", Str(operation.into())),
        ("issues", Arr(vec![issue])),
    ]);
    let error = object(vec![
        ("code", Str("invalid_request".into())),
        ("category", Str("invalid_input".into())),
        ("message", Str(message.into())),
        ("retryable", Bool(false)),
        ("remediation", object(vec![("action", Str(message.into()))])),
        ("details", details),
    ]);
    object(vec![("error", error)]).string()
}

fn fields(value: &Json) -> Result<&BTreeMap<String, Json>, String> {
    match value {
        Obj(fields) => Ok(fields),
        _ => Err("Expected object".into()),
    }
}

fn only_keys(fields: &BTreeMap<String, Json>, allowed: &[&str]) -> Result<(), String> {
    if let Some(key) = fields.keys().find(|key| !allowed.contains(&key.as_str())) {
        Err(format!("Unexpected argument {key}"))
    } else {
        Ok(())
    }
}

fn required_text<'a>(fields: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a str, String> {
    fields.get(key).ok_or_else(|| format!("Missing {key}"))?.text()
}

fn optional_text<'a>(fields: &'a BTreeMap<String, Json>, key: &str) -> Result<Option<&'a str>, String> {
    match fields.get(key) {
        None | Some(Null) => Ok(None),
        Some(value) => value.text().map(Some),
    }
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

fn fresh_uuid() -> String {
    static SEQUENCE: AtomicU64 = AtomicU64::new(1);
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let mut state = (time as u64) ^ ((std::process::id() as u64) << 32) ^ sequence.wrapping_mul(0x9e3779b97f4a7c15);
    let mut bytes = [0u8; 16];
    for byte in &mut bytes {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        *byte = state.wrapping_mul(0x2545f4914f6cdd1d) as u8;
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!("{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}", bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15])
}

fn verify_terminal_path(path: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        fs::metadata(path).map(|metadata| metadata.file_type().is_char_device()).unwrap_or(false)
    }
    #[cfg(windows)]
    {
        windows::verify_terminal_path(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at.checked_add(2)?)?.try_into().ok()?))
}
fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
fn read_u64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

fn c_string(bytes: &[u8], at: usize) -> Option<String> {
    let tail = bytes.get(at..)?;
    let end = tail.iter().position(|byte| *byte == 0).unwrap_or(tail.len());
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}
