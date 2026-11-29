//! Desktop gateway to the REA core binary. One long-lived stdio MCP child serves
//! the full catalog. This module does not copy REA source and does not add an
//! analysis limit of its own. The 180 second wait is only a transport deadline.
use super::{obj, parse, s, Json, JsonObject, Result};
use super::Json::{Null, Obj, Str};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

const TRANSPORT_SECS: u64 = 180;
const LINE_CAP: usize = 16 * 1024 * 1024;

fn jget<'a>(v: &'a Json, k: &str) -> &'a Json {
    match v {
        Obj(o) => o.get(k).unwrap_or(&Null),
        _ => &Null,
    }
}
fn text_of(v: &Json, k: &str) -> String {
    jget(v, k).text().unwrap_or("").to_string()
}

fn accept_path(path: &str) -> Result<PathBuf> {
    if path.is_empty() || path.contains('\0') {
        return Err("REA core path is empty".into());
    }
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return Err("REA core path must be absolute".into());
    }
    if !path.is_file() {
        return Err("REA core binary was not found".into());
    }
    Ok(path)
}

/// `hint` is the saved state path, never a model-supplied path.
/// An absolute existing file wins. Otherwise `RLLM_REA_BIN`.
pub fn resolve(hint: &str) -> Result<PathBuf> {
    let hint = hint.trim();
    if !hint.is_empty() {
        if let Ok(path) = accept_path(hint) {
            return Ok(path);
        }
    }
    match std::env::var("RLLM_REA_BIN") {
        Ok(value) => accept_path(value.trim()),
        Err(_) => Err("REA core binary is not configured".into()),
    }
}

/// A proposal does not choose the executable. `rea_binary` on `proposal` is not a launch path.
pub fn validate_proposal(proposal: &Json) -> Result<()> {
    let _ignored_path = text_of(proposal, "rea_binary");
    Ok(())
}

pub fn configured(hint: &str) -> bool {
    resolve(hint).is_ok()
}

pub fn operation(v: &Json) -> Result<Json> {
    let hint = text_of(v, "rea_binary");
    let args = if jget(v, "args") != &Null {
        jget(v, "args").clone()
    } else {
        let mut copy = v.clone();
        if let Obj(fields) = &mut copy {
            fields.remove("op");
            fields.remove("rea_binary");
        }
        copy
    };
    Ok(Str(invoke(&hint, &args)?))
}

pub fn invoke(hint: &str, args: &Json) -> Result<String> {
    let path = resolve(hint)?;
    if !matches!(args, Obj(_)) {
        return Ok("REA arguments must be an object. Use action list, action schema with name, action catalog, or name plus arguments.".into());
    }
    perform(&path, args)
}

fn perform(path: &Path, args: &Json) -> Result<String> {
    match text_of(args, "action").as_str() {
        "list" => list_tools(path),
        "schema" => schema(path, &text_of(args, "name")),
        "catalog" => cached_catalog(path),
        _ => call_named(path, args),
    }
}

fn call_named(path: &Path, args: &Json) -> Result<String> {
    let mut name = text_of(args, "name");
    if name.is_empty() {
        name = text_of(args, "tool");
    }
    if name.is_empty() {
        return Ok("REA call needs a tool name. action list returns every live name. action schema with name returns one input schema. action catalog returns the raw tools list.".into());
    }
    let arguments = match call_arguments(args) {
        Ok(value) => value,
        Err(error) => return Ok(error),
    };
    rpc(path, "tools/call", obj(vec![("name", s(&name)), ("arguments", arguments)]))
}

fn call_arguments(args: &Json) -> Result<Json> {
    let supplied = jget(args, "arguments");
    if supplied != &Null {
        if let Str(text) = supplied {
            return parse(text).map_err(|error| format!("REA arguments must be one JSON object: {error}"));
        }
        if !matches!(supplied, Obj(_)) {
            return Err("REA arguments must be an object".into());
        }
        return Ok(supplied.clone());
    }
    let Obj(fields) = args else { return Err("REA arguments must be an object".into()); };
    let mut rest = Obj(JsonObject::new());
    for (key, value) in fields {
        if matches!(key.as_str(), "action" | "name" | "tool" | "arguments") {
            continue;
        }
        if let Obj(out) = &mut rest {
            out.insert(key.clone(), value.clone());
        }
    }
    Ok(rest)
}

fn list_tools(path: &Path) -> Result<String> {
    let raw = cached_catalog(path)?;
    let parsed = match parse(&raw) {
        Ok(value) => value,
        Err(error) => return Ok(format!("REA catalog parse failed: {error}\nUse action catalog for the raw tools list.")),
    };
    let tools = match jget(&parsed, "tools").array() {
        Ok(tools) => tools,
        Err(_) => return Ok("REA catalog has no tools array. Use action catalog for the raw tools list.".into()),
    };
    let mut lines = Vec::with_capacity(tools.len());
    for tool in tools {
        let name = text_of(tool, "name");
        if name.is_empty() {
            continue;
        }
        let description = text_of(tool, "description").replace(['\n', '\r', '\t'], " ");
        let mut end = description.len().min(160);
        while !description.is_char_boundary(end) {
            end -= 1;
        }
        let short = if end < description.len() { format!("{}...", &description[..end]) } else { description };
        lines.push(format!("{name}\t{short}"));
    }
    Ok(lines.join("\n"))
}

fn schema(path: &Path, name: &str) -> Result<String> {
    if name.is_empty() {
        return Ok("REA schema needs a name. action list returns every live name.".into());
    }
    let raw = cached_catalog(path)?;
    let parsed = match parse(&raw) {
        Ok(value) => value,
        Err(error) => return Ok(format!("REA catalog parse failed: {error}\nUse action catalog for the raw tools list.")),
    };
    let tools = match jget(&parsed, "tools").array() {
        Ok(tools) => tools,
        Err(_) => return Ok("REA catalog has no tools array.".into()),
    };
    for tool in tools {
        if text_of(tool, "name") == name {
            return Ok(obj(vec![
                ("name", s(name)),
                ("description", jget(tool, "description").clone()),
                ("inputSchema", jget(tool, "inputSchema").clone()),
            ]).string());
        }
    }
    Ok(format!("REA catalog has no tool named {name}."))
}

fn cached_catalog(path: &Path) -> Result<String> {
    if let Ok(guard) = session().lock() {
        if let Some(live) = guard.as_ref() {
            if live.path == path {
                if let Some(hit) = &live.catalog {
                    return Ok(hit.clone());
                }
            }
        }
    }
    rpc(path, "tools/list", obj(vec![]))
}

fn rpc(path: &Path, method: &str, params: Json) -> Result<String> {
    let mut guard = session().lock().unwrap_or_else(|poison| poison.into_inner());
    let mut last = "REA core call failed".to_string();
    for attempt in 0..2 {
        let restart = match guard.as_mut() {
            Some(live) => live.path != path || live.exited(),
            None => true,
        };
        if restart {
            *guard = None;
            match Session::start(path) {
                Ok(live) => *guard = Some(live),
                Err(error) => return Err(error),
            }
        }
        let prepared = {
            let live = guard.as_mut().unwrap();
            if !live.ready {
                if let Err(error) = live.initialize() {
                    Err(error)
                } else {
                    Ok(())
                }
            } else {
                Ok(())
            }
        };
        if let Err(error) = prepared {
            *guard = None;
            last = error;
            if attempt == 0 { continue; }
            return Err(last);
        }
        let id = guard.as_mut().unwrap().alloc_id();
        let line = obj(vec![
            ("jsonrpc", s("2.0")),
            ("id", super::Json::Num(id.to_string())),
            ("method", s(method)),
            ("params", params.clone()),
        ]).string();
        if let Err(error) = guard.as_mut().unwrap().send(&line) {
            *guard = None;
            last = error;
            if attempt == 0 { continue; }
            return Err(last);
        }
        let waited = guard.as_mut().unwrap().wait(&id.to_string());
        match waited {
            Ok(value) => {
                if method == "tools/list" {
                    if let Some(live) = guard.as_mut() { live.catalog = Some(value.clone()); }
                }
                return Ok(value);
            }
            Err(error) => {
                *guard = None;
                // The bytes were already flushed. Resending a tools/call would run it twice
                // when only the response was lost. Sidecar startup and tools/list still retry once.
                if method == "tools/call" {
                    return Err(error);
                }
                last = error;
                if attempt == 0 { continue; }
                return Err(last);
            }
        }
    }
    Err(last)
}

fn session() -> &'static Mutex<Option<Session>> {
    static SESSION: Mutex<Option<Session>> = Mutex::new(None);
    &SESSION
}

struct Session {
    child: Child,
    stdin: Option<ChildStdin>,
    thread: Option<std::thread::JoinHandle<()>>,
    rx: mpsc::Receiver<std::result::Result<String, String>>,
    pending: Vec<(String, String)>,
    next_id: u64,
    ready: bool,
    path: PathBuf,
    catalog: Option<String>,
    #[cfg(windows)]
    _job: Option<job::Handle>,
}

impl Session {
    fn start(path: &Path) -> Result<Self> {
        let data = std::env::temp_dir().join("rllm-rea");
        std::fs::create_dir_all(&data).map_err(|error| format!("REA data directory was not created: {error}"))?;
        let mut cmd = Command::new(path);
        cmd.arg("--mcp").arg("--data-dir").arg(&data);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let mut child = cmd.spawn().map_err(|error| format!("REA core did not start: {error}"))?;
        let _ = std::fs::write(data.join("child.pid"), child.id().to_string());
        #[cfg(windows)]
        let assigned = job::attach(&child);
        let stdout = match child.stdout.take() {
            Some(stdout) => stdout,
            None => { let _ = child.kill(); let _ = child.wait(); return Err("REA core stdout is missing".into()); }
        };
        let stdin = match child.stdin.take() {
            Some(stdin) => stdin,
            None => { let _ = child.kill(); let _ = child.wait(); return Err("REA core stdin is missing".into()); }
        };
        let (tx, rx) = mpsc::channel();
        let thread = match std::thread::Builder::new().name("rea-mcp".into()).spawn(move || reader(stdout, tx)) {
            Ok(thread) => thread,
            Err(error) => { let _ = child.kill(); let _ = child.wait(); return Err(format!("REA reader did not start: {error}")); }
        };
        Ok(Session {
            child,
            stdin: Some(stdin),
            thread: Some(thread),
            rx,
            pending: Vec::new(),
            next_id: 1,
            ready: false,
            path: path.to_path_buf(),
            catalog: None,
            #[cfg(windows)]
            _job: assigned,
        })
    }

    fn exited(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn send(&mut self, line: &str) -> Result<()> {
        let stdin = self.stdin.as_mut().ok_or("REA core stdin is closed")?;
        stdin.write_all(line.as_bytes()).and_then(|_| stdin.write_all(b"\n")).and_then(|_| stdin.flush())
            .map_err(|error| format!("REA core write failed: {error}"))
    }

    fn initialize(&mut self) -> Result<()> {
        let id = self.alloc_id();
        let line = obj(vec![
            ("jsonrpc", s("2.0")),
            ("id", super::Json::Num(id.to_string())),
            ("method", s("initialize")),
            ("params", obj(vec![
                ("protocolVersion", s("2025-03-26")),
                ("capabilities", obj(vec![])),
                ("clientInfo", obj(vec![("name", s("rllm")), ("version", s("1"))])),
            ])),
        ]).string();
        self.send(&line)?;
        let raw = self.wait(&id.to_string())?;
        if raw_member(&raw, "protocolVersion").is_none() && raw_member(&raw, "serverInfo").is_none() {
            return Err(format!("REA core initialize failed: {raw}"));
        }
        self.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)?;
        self.ready = true;
        Ok(())
    }

    fn wait(&mut self, id: &str) -> Result<String> {
        if let Some(value) = self.take_pending(id) {
            return Ok(value);
        }
        let deadline = Instant::now() + Duration::from_secs(TRANSPORT_SECS);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("REA core call exceeded the 180 second transport deadline".into());
            }
            match self.rx.recv_timeout(left) {
                Ok(Ok(line)) => match classify_line(&line)? {
                    None => {}
                    Some((got, value)) if got == id => return Ok(value),
                    Some(other) => {
                        if self.pending.len() < 8 {
                            self.pending.push(other);
                        }
                    }
                },
                Ok(Err(error)) => return Err(error),
                Err(mpsc::RecvTimeoutError::Timeout) => return Err("REA core call exceeded the 180 second transport deadline".into()),
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err("REA core output closed".into()),
            }
        }
    }

    fn take_pending(&mut self, id: &str) -> Option<String> {
        let index = self.pending.iter().position(|(got, _)| got == id)?;
        Some(self.pending.remove(index).1)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn reader(stdout: std::process::ChildStdout, tx: mpsc::Sender<std::result::Result<String, String>>) {
    let mut input = std::io::BufReader::new(stdout);
    loop {
        match read_capped(&mut input, LINE_CAP) {
            Ok(Some(line)) => {
                if tx.send(Ok(line)).is_err() {
                    break;
                }
            }
            Ok(None) => {
                let _ = tx.send(Err("REA core closed its output".into()));
                break;
            }
            Err(error) => {
                let _ = tx.send(Err(format!("REA core output failed: {error}")));
                break;
            }
        }
    }
}

fn read_capped(reader: &mut impl BufRead, cap: usize) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|byte| *byte == b'\n') {
            if buf.len() + pos > cap {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "REA message exceeds 16 MiB"));
            }
            buf.extend_from_slice(&avail[..=pos]);
            reader.consume(pos + 1);
            break;
        }
        if buf.len() + avail.len() > cap {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "REA message exceeds 16 MiB"));
        }
        let n = avail.len();
        buf.extend_from_slice(avail);
        reader.consume(n);
    }
    if buf.last() == Some(&b'\n') { buf.pop(); }
    if buf.last() == Some(&b'\r') { buf.pop(); }
    String::from_utf8(buf).map(Some).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "REA message is not UTF-8"))
}

fn classify_line(line: &str) -> Result<Option<(String, String)>> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed.starts_with('{') {
        return Err("REA core sent a non-JSON line".into());
    }
    let Some(id_raw) = raw_member(trimmed, "id") else { return Ok(None); };
    let id = id_raw.trim().trim_matches('"').to_string();
    if id.is_empty() {
        return Ok(None);
    }
    if let Some(error) = raw_member(trimmed, "error") {
        if error != "null" {
            return Err(format!("REA core rejected the call: {error}"));
        }
    }
    let value = raw_member(trimmed, "result").unwrap_or_else(|| trimmed.to_string());
    Ok(Some((id, value)))
}

fn raw_member(line: &str, key: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let needle = format!("\"{key}\"");
    let needle = needle.as_bytes();
    let mut i = 0;
    let mut depth = 0i32;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if depth == 1 && i + needle.len() <= bytes.len() && &bytes[i..i + needle.len()] == needle {
                let mut j = i + needle.len();
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\n' | b'\r' | b'\t') { j += 1; }
                if j < bytes.len() && bytes[j] == b':' {
                    j += 1;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\n' | b'\r' | b'\t') { j += 1; }
                    let end = end_of_value(bytes, j)?;
                    return Some(line[j..end].to_string());
                }
            }
            i = skip_string(bytes, i)?;
            continue;
        }
        match bytes[i] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    None
}

fn skip_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if i + 1 >= bytes.len() { return None; }
                i += 2;
            }
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

fn end_of_value(bytes: &[u8], start: usize) -> Option<usize> {
    if start >= bytes.len() { return None; }
    match bytes[start] {
        b'"' => skip_string(bytes, start),
        b'{' | b'[' => {
            let open = bytes[start];
            let close = if open == b'{' { b'}' } else { b']' };
            let mut i = start + 1;
            let mut depth = 1i32;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    i = skip_string(bytes, i)?;
                    continue;
                }
                if bytes[i] == open { depth += 1; }
                else if bytes[i] == close {
                    depth -= 1;
                    if depth == 0 { return Some(i + 1); }
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = start;
            while i < bytes.len() && !matches!(bytes[i], b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t') { i += 1; }
            if i == start { None } else { Some(i) }
        }
    }
}

#[cfg(windows)]
mod job {
    use std::os::windows::io::AsRawHandle;
    extern "system" {
        fn CreateJobObjectW(attrs: *mut core::ffi::c_void, name: *const u16) -> *mut core::ffi::c_void;
        fn SetInformationJobObject(job: *mut core::ffi::c_void, class: u32, info: *const core::ffi::c_void, len: u32) -> i32;
        fn AssignProcessToJobObject(job: *mut core::ffi::c_void, process: *mut core::ffi::c_void) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }
    const CLASS: u32 = 9;
    const KILL_ON_CLOSE: u32 = 0x2000;
    #[repr(C)]
    struct Basic {
        per_process: i64,
        per_job: i64,
        flags: u32,
        _pad0: u32,
        min_ws: usize,
        max_ws: usize,
        active: u32,
        _pad1: u32,
        affinity: usize,
        priority: u32,
        scheduling: u32,
    }
    #[repr(C)]
    struct Extended {
        basic: Basic,
        io: [u64; 6],
        process_memory: usize,
        job_memory: usize,
        peak_process: usize,
        peak_job: usize,
    }
    pub struct Handle(*mut core::ffi::c_void);
    unsafe impl Send for Handle {}
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0); }
            }
        }
    }
    pub fn attach(child: &std::process::Child) -> Option<Handle> {
        unsafe {
            let job = CreateJobObjectW(core::ptr::null_mut(), core::ptr::null());
            if job.is_null() { return None; }
            let info = Extended {
                basic: Basic { per_process: 0, per_job: 0, flags: KILL_ON_CLOSE, _pad0: 0, min_ws: 0, max_ws: 0, active: 0, _pad1: 0, affinity: 0, priority: 0, scheduling: 0 },
                io: [0; 6],
                process_memory: 0,
                job_memory: 0,
                peak_process: 0,
                peak_job: 0,
            };
            if SetInformationJobObject(job, CLASS, &info as *const Extended as *const _, std::mem::size_of::<Extended>() as u32) == 0
                || AssignProcessToJobObject(job, child.as_raw_handle() as *mut _) == 0
            {
                CloseHandle(job);
                return None;
            }
            Some(Handle(job))
        }
    }
}
