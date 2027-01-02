//! Direct use of the live computer's documented control and data routes.
//!
//! The MCP action forwarder remains the authority for confirming that a
//! computer is live. The routes here are used only for the computer's own
//! file, app-state, execution, and recording operations.

use crate::{field, obj, parse, s, Json, Result};
use crate::Json::*;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const DATA_OBJECTS: &str = "urn:agentenv:data-objects/v1";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const CONTROL_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const ENVELOPE_BYTES: usize = 64 * 1024;
const EXEC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const LINUX_SINGLE_ARGUMENT_BYTES: usize = 32 * 4096 - 1;
const LINUX_ARGUMENT_VECTOR_BYTES: usize = 2 * 1024 * 1024 - 256 * 1024;
const HEADER_SLACK: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct Computer {
    pub id: String,
    base_url: String,
    token: Option<String>,
    cancellation: Arc<AtomicBool>,
}

impl Computer {
    /// Confirm the live session through the existing action route, then read
    /// the persisted endpoint used by the computer's data plane.
    pub fn open(
        root: &Path,
        computer_id: &str,
        cancellation: Arc<AtomicBool>,
        confirm_live: &impl Fn(&Path, &str) -> Result<()>,
    ) -> Result<Self> {
        confirm_live(root, computer_id)?;

        if !safe_id(computer_id) {
            return Err("A computer's id cannot name its driver record.".into());
        }
        let record_path = root
            .join("build-computers")
            .join(format!("{computer_id}.json"));
        let bytes = std::fs::read(&record_path).map_err(|error| {
            format!(
                "The computer answered its screenshot, but its driver record {} is unavailable: {error}.",
                record_path.display()
            )
        })?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| "The computer's driver record is not UTF-8 JSON.".to_owned())?;
        let record = parse(text).map_err(|_| "The computer's driver record is invalid JSON.".to_owned())?;
        let base_url = field(&record, "base_url").unwrap_or("").to_owned();
        if base_url.is_empty() {
            return Err("The computer's driver record has no data-plane address.".into());
        }
        split_url(&base_url)?;
        let token = field(&record, "control_token").ok().map(str::to_owned);
        if token.as_ref().is_some_and(|value| value.contains(['\r', '\n'])) {
            return Err("The computer's control credential cannot be used as an HTTP header.".into());
        }
        Ok(Self {
            id: computer_id.to_owned(),
            base_url,
            token,
            cancellation,
        })
    }

    /// Read the application state views returned by its `data/get` method.
    pub fn app_state(&self) -> Result<(Vec<Json>, crate::JsonObject)> {
        let card = self.request("GET", "/.well-known/agent-env.json", None)?;
        let children = match card.get("children_environments") {
            Ok(Arr(items)) => items.clone(),
            Err(_) => Vec::new(),
            Ok(_) => return Err("The computer's discovery answer does not list its apps.".into()),
        };
        if children.len() != 1 {
            return Err(format!(
                "The computer lists {} apps; REA reads a computer with one app.",
                children.len()
            ));
        }
        let child = &children[0];
        let name = field(child, "name")?;
        let fallback = format!("/svc/{name}/agentenv");
        let chosen = match field(child, "url") {
            Ok(url) => url.to_owned(),
            Err(_) => fallback,
        };
        let path = resolve_app_pathname(&self.base_url, &chosen)?;
        let answer = self.rpc_bounded(
            &path,
            "data/get",
            obj(vec![]),
            heap_quarter() as usize,
            &format!("The {name} app's data/get answer"),
        )?;
        let parts = match answer.get("parts")? {
            Arr(items) => items.clone(),
            _ => return Err("The application's data/get answer has no parts array.".into()),
        };
        let mut views = None;
        for part in &parts {
            if field(part, "kind").ok() != Some("data") {
                continue;
            }
            let Ok(data) = part.get("data") else { continue };
            let Ok(Obj(state)) = data.get("state") else { continue };
            views = Some(state.clone());
            break;
        }
        let views = views.ok_or_else(|| {
            "The application's data/get returned no state views; task checks need a bundle that serves them.".to_owned()
        })?;
        Ok((parts, views))
    }

    /// Read file bytes under the computer user's home.
    pub fn read_home_files(&self, paths: &[String]) -> Result<BTreeMap<String, Vec<u8>>> {
        let path_values = paths.iter().map(|path| s(path)).collect();
        let answer = self.rpc_bounded(
            "/agentenv",
            "data/get",
            obj(vec![("paths", Arr(path_values))]),
            guest_working_bytes() as usize,
            &format!("The computer's answer for {}", paths.join(", ")),
        )?;
        let parts = match answer.get("parts")? {
            Arr(items) => items,
            _ => return Err("The computer's data/get answer has no parts array.".into()),
        };
        let mut files = BTreeMap::new();
        for part in parts {
            let Ok(file) = part.get("file") else { continue };
            let Ok(encoded) = field(file, "bytes") else { continue };
            let metadata = part.get("metadata").ok();
            let path = metadata
                .and_then(|value| value.get(DATA_OBJECTS).ok())
                .and_then(|value| field(value, "path").ok())
                .map(str::to_owned);
            if let Some(path) = path {
                files.insert(path, base64_decode(encoded)?);
            }
        }
        Ok(files)
    }

    /// Write byte-for-byte files under the computer user's home.
    pub fn write_home_files(&self, files: &BTreeMap<String, Vec<u8>>) -> Result<()> {
        if files.keys().any(|path| !safe_home_path(path)) {
            return Err("A computer home-file path is not a contained relative path.".into());
        }
        let parts = files
            .iter()
            .map(|(path, bytes)| {
                obj(vec![
                    ("kind", s("file")),
                    ("file", obj(vec![("bytes", s(&base64_encode(bytes)))])),
                    (
                        "metadata",
                        obj(vec![(
                            DATA_OBJECTS,
                            obj(vec![("path", s(path))]),
                        )]),
                    ),
                ])
            })
            .collect();
        self.rpc(
            "/agentenv",
            "data/add",
            obj(vec![("parts", Arr(parts))]),
        )?;
        Ok(())
    }

    /// Run the requested task reader in the live computer's user session.
    pub fn exec(&self, argv: &[String], timeout_s: u64) -> Result<Json> {
        if !(1..=3600).contains(&timeout_s) {
            return Err("The computer command timeout must be from 1 through 3600 seconds.".into());
        }
        let mut response = self.request_with_timeout(
            "POST",
            "/agentenv/ext/computer-exec/run",
            Some(obj(vec![
                (
                    "argv",
                    Arr(argv.iter().map(|argument| s(argument)).collect()),
                ),
                ("request_id", s(&request_id(&self.id, argv))),
                ("timeout_s", Num(timeout_s.to_string())),
            ])),
            Duration::from_secs(timeout_s.saturating_add(30)),
            EXEC_RESPONSE_BYTES,
            &format!("The computer's answer to {}", argv.first().map(String::as_str).unwrap_or("a command")),
        )?;
        let stdout = stream_text(&response, "stdout").map(|text| self.redacted(text));
        let stderr = stream_text(&response, "stderr").map(|text| self.redacted(text));
        if let Obj(object) = &mut response {
            if let (Some(cleaned), Some(Str(slot))) = (stdout, object.get_mut("stdout")) {
                *slot = cleaned;
            }
            if let (Some(cleaned), Some(Str(slot))) = (stderr, object.get_mut("stderr")) {
                *slot = cleaned;
            }
        }
        Ok(response)
    }

    /// Invoke a native build-capture guest operation shipped in the REA binary.
    pub fn controller(&self, command: &str, arguments: Json, timeout_s: u64) -> Result<Json> {
        if !matches!(command, "start" | "mark" | "stop" | "run" | "list" | "run-begin" | "run-poll" | "run-cancel") {
            return Err("The build-computer controller command is not supported.".into());
        }
        self.native_json("build-capture-controller", command, arguments, timeout_s.saturating_add(60))
    }

    pub fn launch_application(&self, desktop_entry: &str, arguments: &[String], capture_key: &str) -> Result<Json> {
        let payload = obj(vec![
            ("desktop_entry", s(desktop_entry)),
            ("arguments", Arr(arguments.iter().map(|value| s(value)).collect())),
            ("capture_key", s(capture_key)),
        ]);
        self.native_json("launch-desktop-application", "run", payload, 45)
    }

    pub fn stop_application(&self, pid: u64, start_time: &str) -> Result<Json> {
        self.native_json("stop-desktop-application", "run", obj(vec![
            ("pid", Num(pid.to_string())), ("start_time", s(start_time)),
        ]), 20)
    }

    pub fn list_home_files(&self, roots: &[String], max_files: usize) -> Result<Vec<String>> {
        let payload = obj(vec![
            ("roots", Arr(roots.iter().map(|value| s(value)).collect())),
            ("max_files", Num(max_files.to_string())),
        ]);
        let result = self.native_json("list-home-files", "run", payload, 60)?;
        let files = result.get("files")?.array()?;
        let mut paths = Vec::with_capacity(files.len());
        for file in files {
            let path = file.text()?.to_owned();
            if !safe_home_path(&path) { return Err("The computer returned a non-contained home-file path.".into()); }
            paths.push(path);
        }
        Ok(paths)
    }

    pub fn run_isolated_reader(&self, reader: &Json, file: &[u8]) -> Result<Json> {
        let argv = reader.get("argv")?.array()?.iter().map(|value| value.text().map(str::to_owned)).collect::<Result<Vec<_>>>()?;
        let stdin = reader.get("stdin").ok().map(|value| value.text().unwrap_or("")).unwrap_or("");
        let output = field(reader, "output")?;
        let timeout_s = match reader.get("timeout_s") { Ok(Num(value)) => value.parse::<u64>().unwrap_or(30), _ => 30 };
        let payload = obj(vec![
            ("argv", Arr(argv.iter().map(|value| s(value)).collect())),
            ("stdin", s(stdin)), ("output", s(output)),
            ("timeout_s", Num(timeout_s.to_string())), ("file", s(&base64_encode(file))),
        ]);
        let answer = self.native_json("run-isolated-reader", "run", payload, timeout_s.saturating_add(15))?;
        if let Ok(error) = field(&answer, "error") {
            return Ok(obj(vec![("format", s(output_format(output))), ("error", s(error))]));
        }
        let stdout = base64_decode(field(&answer, "stdout_b64")?)?;
        let text = std::str::from_utf8(&stdout).map_err(|_| "The isolated task reader returned non-UTF-8 output.".to_owned())?;
        let view = if output == "json" { parse(text).map_err(|_| "The isolated task reader returned invalid JSON.".to_owned())? } else {
            let mut lines = text.split('\n').map(|line| s(line.strip_suffix('\r').unwrap_or(line))).collect::<Vec<_>>();
            if lines.last().is_some_and(|line| matches!(line, Str(value) if value.is_empty())) { lines.pop(); }
            obj(vec![("lines", Arr(lines))])
        };
        Ok(obj(vec![("format", s(output_format(output))), ("view", view)]))
    }

    fn native_json(&self, subcommand: &str, operation: &str, payload: Json, timeout_s: u64) -> Result<Json> {
        let pieces = argument_pieces(&payload.string());
        let mut argv = vec!["rea".to_owned(), subcommand.to_owned(), operation.to_owned()];
        argv.extend(pieces);
        let total = argv.iter().map(String::len).sum::<usize>();
        if total > LINUX_ARGUMENT_VECTOR_BYTES {
            return Err(transport_constraint(
                "The computer command does not fit in one argument vector.",
                total,
                LINUX_ARGUMENT_VECTOR_BYTES,
                "Reduce the command payload and retry.",
            ));
        }
        let response = self.exec(&argv, timeout_s)?;
        if matches!(response.get("timed_out"), Ok(Bool(true))) { return Err("The computer's bounded capture command timed out.".into()); }
        if let Ok(Num(code)) = response.get("exit_code") {
            if code.parse::<i32>().ok().is_some_and(|value| value != 0) {
                return Err(format!("The computer's native capture command exited with status {code}: {}", field(&response, "stderr").unwrap_or("")));
            }
        }
        let stdout = field(&response, "stdout")?;
        let line = stdout.trim().lines().last().unwrap_or("");
        parse(line).map_err(|_| format!("The computer's native capture command returned invalid JSON: {}", last_chars(stdout, 1024)))
    }

    pub fn start_recording(&self, request_id: &str) -> Result<Json> {
        self.request(
            "POST",
            "/agentenv/ext/computer-recording/start",
            Some(obj(vec![("request_id", s(request_id))])),
        )
    }

    pub fn end_recording(&self, recording_id: &str) -> Result<Json> {
        self.request(
            "POST",
            "/agentenv/ext/computer-recording/end",
            Some(obj(vec![("recording_id", s(recording_id))])),
        )
    }

    pub fn recording_segments(&self, manifest: &Json) -> Result<Vec<(String, Vec<u8>, String)>> {
        let recording_id = field(manifest, "recording_id")?;
        if recording_id.len() <= 4
            || !recording_id.starts_with("rec-")
            || !recording_id[4..].bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err("The recording manifest has an invalid id.".into());
        }
        let segments = manifest.get("segments")?.array()?;
        let mut declared = Vec::with_capacity(segments.len());
        let mut total = 0u64;
        for segment in segments {
            let relative = field(segment, "path")?;
            if relative.is_empty()
                || relative.starts_with('/')
                || relative.split('/').any(|part| part.is_empty() || part == "." || part == "..")
            {
                return Err("The recording manifest has an invalid segment path.".into());
            }
            let expected = field(segment, "sha256")?;
            let expected_bytes = match segment.get("bytes")? {
                Num(text) => text.parse::<u64>().ok(),
                _ => None,
            };
            let Some(bytes) = expected_bytes else {
                return Err(format!("Recording segment {relative} is missing or differs from its manifest."));
            };
            total = total.saturating_add(bytes);
            declared.push((relative.to_owned(), bytes, expected.to_owned()));
        }
        let max_bytes = heap_quarter();
        if total > max_bytes {
            return Err(format!("Recording {recording_id} holds {total} bytes, more than the {max_bytes} REA reads into memory for one recording; end recordings sooner so each stays smaller."));
        }
        let mut found = Vec::with_capacity(declared.len());
        for (relative, bytes, expected) in declared {
            let full_path = format!(".agentenv-recordings/{relative}");
            let wire = ((bytes.saturating_add(2) / 3) * 4).saturating_add(ENVELOPE_BYTES as u64);
            let answer = self.rpc_bounded(
                "/agentenv",
                "data/get",
                obj(vec![("paths", Arr(vec![s(&full_path)]))]),
                wire.min(usize::MAX as u64) as usize,
                &format!("The computer's answer for recording segment {relative}"),
            )?;
            let parts = match answer.get("parts")? {
                Arr(items) => items,
                _ => return Err("The computer's data/get answer has no parts array.".into()),
            };
            let mut payload = None;
            for part in parts {
                let metadata = part.get("metadata").ok();
                let path = metadata
                    .and_then(|value| value.get(DATA_OBJECTS).ok())
                    .and_then(|value| field(value, "path").ok());
                if path != Some(full_path.as_str()) {
                    continue;
                }
                let Ok(file) = part.get("file") else { continue };
                let Ok(encoded) = field(file, "bytes") else { continue };
                payload = Some(base64_decode(encoded)?);
                break;
            }
            let Some(payload) = payload else {
                return Err(format!("Recording segment {relative} is missing or differs from its manifest."));
            };
            if payload.len() as u64 != bytes || sha256_hex(&payload) != expected {
                return Err(format!("Recording segment {relative} is missing or differs from its manifest."));
            }
            found.push((relative, payload, expected));
        }
        Ok(found)
    }

    fn rpc(&self, path: &str, method: &str, params: Json) -> Result<Json> {
        self.rpc_bounded(path, method, params, CONTROL_RESPONSE_BYTES, &format!("The computer's answer to {path}"))
    }

    fn rpc_bounded(&self, path: &str, method: &str, params: Json, max_body: usize, what: &str) -> Result<Json> {
        let answer = self.request_with_timeout(
            "POST",
            path,
            Some(obj(vec![
                ("jsonrpc", s("2.0")),
                ("id", Num("1".into())),
                ("method", s(method)),
                ("params", params),
            ])),
            REQUEST_TIMEOUT,
            max_body,
            what,
        )?;
        if let Ok(error) = answer.get("error") {
            let message = field(error, "message").unwrap_or("the computer refused the request");
            return Err(format!("{method} failed: {}", self.redacted(message)));
        }
        answer
            .get("result")
            .cloned()
            .map_err(|_| format!("{method} returned neither a result nor an error."))
    }

    fn request(&self, method: &str, path: &str, body: Option<Json>) -> Result<Json> {
        self.request_with_timeout(
            method,
            path,
            body,
            REQUEST_TIMEOUT,
            CONTROL_RESPONSE_BYTES,
            &format!("The computer's answer to {path}"),
        )
    }

    fn request_with_timeout(
        &self,
        method: &str,
        path: &str,
        body: Option<Json>,
        timeout: Duration,
        max_body: usize,
        what: &str,
    ) -> Result<Json> {
        if self.cancellation.load(Ordering::SeqCst) {
            return Err("Request cancelled".into());
        }
        if path.contains(['\r', '\n']) || !path.starts_with('/') {
            return Err("The computer route path is invalid.".into());
        }
        let deadline = Instant::now() + timeout;
        let (authority, port, prefix) = split_url(&self.base_url)?;
        let route = if path.starts_with('/') { path.to_owned() } else { format!("/{path}") };
        let target = format!("{}{}", prefix.trim_end_matches('/'), route);
        let payload = body.as_ref().map(Json::string).unwrap_or_default();
        let mut request = format!(
            "{method} {target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nAccept: application/json\r\n"
        );
        if let Some(token) = self.token.as_ref() {
            request.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if body.is_some() {
            request.push_str("Content-Type: application/json\r\n");
            request.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        request.push_str("\r\n");
        request.push_str(&payload);

        let addresses = (authority_host(&authority), port)
            .to_socket_addrs()
            .map_err(|error| format!("The computer's data address could not be resolved: {error}."))?
            .collect::<Vec<_>>();
        let mut connected = None;
        let mut last_error = None;
        for address in addresses {
            loop {
                if self.cancellation.load(Ordering::SeqCst) {
                    return Err("Request cancelled".into());
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let poll = remaining.min(Duration::from_millis(100));
                match TcpStream::connect_timeout(&address, poll) {
                    Ok(stream) => {
                        connected = Some(stream);
                        break;
                    }
                    Err(error) if matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => {
                        last_error = Some(error);
                    }
                    Err(error) => {
                        last_error = Some(error);
                        break;
                    }
                }
            }
            if connected.is_some() {
                break;
            }
        }
        let mut stream = connected.ok_or_else(|| {
            last_error.map_or_else(
                || "The computer's data address has no usable network route.".to_owned(),
                |error| format!("Could not connect to the live computer's data route: {error}."),
            )
        })?;
        write_cancelable(&mut stream, request.as_bytes(), &self.cancellation, deadline)
            .map_err(|error| format!("Could not send a request to the live computer: {error}."))?;
        let mut response = Vec::new();
        let wire_cap = max_body.saturating_add(HEADER_SLACK);
        read_cancelable(&mut stream, &mut response, &self.cancellation, deadline, wire_cap).map_err(|error| {
            if error.kind() == std::io::ErrorKind::InvalidData {
                format!("{what} is more than {max_body} bytes.")
            } else {
                format!("Could not read the live computer's response: {error}.")
            }
        })?;
        let (status, headers, bytes) = decode_http(&response)?;
        let declared = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.parse::<usize>().ok());
        if let Some(length) = declared.filter(|length| *length > max_body) {
            return Err(transport_constraint(
                &format!("{what} is more than {max_body} bytes."),
                length,
                max_body,
                "Retry with a smaller request or a narrower read.",
            ));
        }
        let lossy_status = |raw: &[u8]| {
            let detail = String::from_utf8_lossy(raw);
            self.redacted(&detail).chars().take(512).collect::<String>()
        };
        if !(200..300).contains(&status) {
            return Err(format!(
                "The computer answered {path} with HTTP {status}: {}",
                lossy_status(bytes)
            ));
        }
        let body = if headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked"))
        {
            decode_chunked(bytes)?
        } else if let Some(length) = declared {
            if bytes.len() < length {
                return Err(format!("The computer's answer to {path} ended before its declared length."));
            }
            bytes[..length].to_vec()
        } else {
            bytes.to_vec()
        };
        if body.len() > max_body {
            return Err(transport_constraint(
                &format!("{what} is more than {max_body} bytes."),
                body.len(),
                max_body,
                "Retry with a smaller request or a narrower read.",
            ));
        }
        let text = String::from_utf8_lossy(&body);
        parse(&text).map_err(|_| {
            format!(
                "The computer answered {path} with invalid JSON: {}",
                self.redacted(&text).chars().take(512).collect::<String>()
            )
        })
    }

    pub fn redacted(&self, value: &str) -> String {
        match self.token.as_deref() {
            Some(token) if !token.is_empty() => value.replace(token, "[control token]"),
            _ => value.to_owned(),
        }
    }
}

/// A socket operation's wait is short enough for close to cancel a turn while
/// preserving the request's original end-to-end timeout.
fn io_poll_timeout(cancellation: &AtomicBool, deadline: Instant) -> std::io::Result<Duration> {
    if cancellation.load(Ordering::SeqCst) {
        return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "Request cancelled"));
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "request timed out"));
    }
    Ok(remaining.min(Duration::from_millis(100)))
}

fn write_cancelable(
    stream: &mut TcpStream,
    bytes: &[u8],
    cancellation: &AtomicBool,
    deadline: Instant,
) -> std::io::Result<()> {
    let mut written = 0;
    while written < bytes.len() {
        let poll = io_poll_timeout(cancellation, deadline)?;
        stream.set_write_timeout(Some(poll))?;
        match stream.write(&bytes[written..]) {
            Ok(0) => return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "request socket closed")),
            Ok(count) => written += count,
            Err(error) if matches!(error.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_cancelable(
    stream: &mut TcpStream,
    response: &mut Vec<u8>,
    cancellation: &AtomicBool,
    deadline: Instant,
    max_bytes: usize,
) -> std::io::Result<()> {
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let poll = io_poll_timeout(cancellation, deadline)?;
        stream.set_read_timeout(Some(poll))?;
        match stream.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(count) => {
                if response.len().saturating_add(count) > max_bytes {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "response exceeds the read ceiling"));
                }
                response.extend_from_slice(&buffer[..count]);
            }
            Err(error) if matches!(error.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => continue,
            Err(error) => return Err(error),
        }
    }
}

fn output_format(output: &str) -> &'static str {
    if output == "json" { "json" } else { "text" }
}

fn safe_home_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains(['\\', '\0'])
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn split_url(url: &str) -> Result<(String, u16, String)> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("The build computer data route must use its local HTTP address.")?;
    let split = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..split];
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains(['\r', '\n', '\t', ' ', '?', '#'])
    {
        return Err("The computer's data address is invalid.".into());
    }
    let prefix = if split == rest.len() {
        String::new()
    } else {
        rest[split..].trim_end_matches('/').to_owned()
    };
    let port = if authority.starts_with('[') {
        authority
            .split_once(']')
            .and_then(|(_, tail)| tail.strip_prefix(':'))
            .and_then(|text| text.parse::<u16>().ok())
            .unwrap_or(80)
    } else {
        authority
            .rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .unwrap_or(80)
    };
    if port == 0 {
        return Err("The computer's data address has an invalid port.".into());
    }
    Ok((authority.to_owned(), port, prefix))
}

fn authority_host(authority: &str) -> String {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_owned();
    }
    authority
        .rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|byte| byte.is_ascii_digit()))
        .map(|(host, _)| host.to_owned())
        .unwrap_or_else(|| authority.to_owned())
}

fn stream_text<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    match value.get(key) {
        Ok(Str(text)) => Some(text),
        _ => None,
    }
}

fn last_chars(text: &str, count: usize) -> String {
    let mut tail = text.chars().rev().take(count).collect::<Vec<_>>();
    tail.reverse();
    tail.into_iter().collect()
}

fn argument_pieces(text: &str) -> Vec<String> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let mut end = 0usize;
        let mut used = 0usize;
        for (index, ch) in rest.char_indices() {
            let next = used.saturating_add(ch.len_utf8());
            if next > LINUX_SINGLE_ARGUMENT_BYTES {
                break;
            }
            used = next;
            end = index + ch.len_utf8();
        }
        if end == 0 {
            end = rest.chars().next().map(|ch| ch.len_utf8()).unwrap_or(rest.len());
        }
        pieces.push(rest[..end].to_owned());
        rest = &rest[end..];
    }
    pieces
}

fn transport_constraint(reason: &str, actual: usize, max_bytes: usize, remediation: &str) -> String {
    obj(vec![
        ("error", obj(vec![
            ("code", s("resource_constraint")),
            ("category", s("resource_constraint")),
            ("message", s(reason)),
            ("retryable", Bool(false)),
            ("remediation", obj(vec![("action", s(remediation))])),
            ("details", obj(vec![
                ("operation", s("build controller")),
                ("resource", s("transport")),
                ("reason", s(reason)),
                ("reported_limits", obj(vec![
                    ("actual_bytes", Num(actual.to_string())),
                    ("max_bytes", Num(max_bytes.to_string())),
                ])),
            ])),
        ])),
    ]).string()
}

fn node_heap_size_limit() -> u64 {
    let four_gib: u64 = 4 * 1024 * 1024 * 1024;
    let physical = physical_memory_bytes().unwrap_or(four_gib.saturating_mul(2));
    let old = (physical / 2).min(four_gib);
    if old >= four_gib {
        four_gib + 192 * 1024 * 1024
    } else {
        old + old.saturating_mul(192) / 4096
    }
}

fn physical_memory_bytes() -> Option<u64> {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            length: u32,
            memory_load: u32,
            total_phys: u64,
            avail_phys: u64,
            total_page_file: u64,
            avail_page_file: u64,
            total_virtual: u64,
            avail_virtual: u64,
            avail_extended_virtual: u64,
        }
        extern "system" {
            fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
        }
        unsafe {
            let mut status = std::mem::zeroed::<MemoryStatusEx>();
            status.length = std::mem::size_of::<MemoryStatusEx>() as u32;
            if GlobalMemoryStatusEx(&mut status) == 0 {
                return None;
            }
            Some(status.total_phys)
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn heap_quarter() -> u64 {
    node_heap_size_limit() / 4
}

fn guest_working_bytes() -> u64 {
    heap_quarter() / 3
}

fn resolve_app_pathname(base_url: &str, app_url: &str) -> Result<String> {
    if let Some(path) = absolute_http_path(app_url) {
        return Ok(normalize_path(&path));
    }
    if app_url.starts_with('/') {
        return Ok(normalize_path(&url_path(app_url)?));
    }
    let base_path = base_pathname(base_url)?;
    let relative = app_url.split(['?', '#']).next().unwrap_or("");
    if relative.is_empty() {
        return Ok(normalize_path(&base_path));
    }
    let prefix = if base_path.ends_with('/') {
        base_path
    } else {
        match base_path.rfind('/') {
            Some(index) => base_path[..=index].to_owned(),
            None => "/".to_owned(),
        }
    };
    Ok(normalize_path(&format!("{prefix}{relative}")))
}

fn absolute_http_path(url: &str) -> Option<String> {
    if url.starts_with("http://") {
        return url_path(url).ok();
    }
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("//"))?;
    let mark = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if mark == rest.len() || rest.as_bytes()[mark] != b'/' {
        return Some("/".to_owned());
    }
    let end = rest[mark..].find(['?', '#']).map(|index| mark + index).unwrap_or(rest.len());
    Some(rest[mark..end].to_owned())
}

fn base_pathname(base_url: &str) -> Result<String> {
    if base_url.starts_with("http://") {
        let path = url_path(base_url)?;
        return Ok(if path.is_empty() { "/".to_owned() } else { path });
    }
    let rest = base_url.strip_prefix("https://").ok_or_else(|| "The application's data route is not a local path.".to_owned())?;
    let mark = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if mark == rest.len() || rest.as_bytes()[mark] != b'/' {
        return Ok("/".to_owned());
    }
    let end = rest[mark..].find(['?', '#']).map(|index| mark + index).unwrap_or(rest.len());
    let path = &rest[mark..end];
    if path.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(path.to_owned())
    }
}

fn normalize_path(path: &str) -> String {
    let mut parts = Vec::new();
    let mut directory = false;
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            directory = true;
            continue;
        }
        if part == ".." {
            parts.pop();
            directory = true;
            continue;
        }
        parts.push(part);
        directory = false;
    }
    if parts.is_empty() {
        return "/".to_owned();
    }
    let mut out = format!("/{}", parts.join("/"));
    if directory {
        out.push('/');
    }
    out
}

fn url_path(url: &str) -> Result<String> {
    if let Some(rest) = url.strip_prefix("http://") {
        let path_start = rest.find('/').unwrap_or(rest.len());
        if path_start == rest.len() {
            return Ok("/".into());
        }
        let end = rest[path_start..]
            .find(['?', '#'])
            .map(|index| path_start + index)
            .unwrap_or(rest.len());
        return Ok(rest[path_start..end].to_owned());
    }
    if url.starts_with('/') {
        let end = url.find(['?', '#']).unwrap_or(url.len());
        return Ok(url[..end].to_owned());
    }
    Err("The application's data route is not a local path.".into())
}

fn decode_http(response: &[u8]) -> Result<(u16, Vec<(String, String)>, &[u8])> {
    let delimiter = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("The computer returned an incomplete HTTP response.")?;
    let head = std::str::from_utf8(&response[..delimiter])
        .map_err(|_| "The computer returned invalid HTTP headers.".to_owned())?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or("The computer returned no HTTP status.")?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    Ok((status, headers, &response[delimiter + 4..]))
}

fn decode_chunked(mut bytes: &[u8]) -> Result<Vec<u8>> {
    let mut decoded = Vec::new();
    loop {
        let end = bytes
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or("The computer returned a malformed chunked response.")?;
        let line = std::str::from_utf8(&bytes[..end])
            .map_err(|_| "The computer returned malformed chunk metadata.".to_owned())?;
        let length = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "The computer returned a malformed chunk size.".to_owned())?;
        bytes = &bytes[end + 2..];
        if length == 0 {
            return Ok(decoded);
        }
        if bytes.len() < length + 2 || &bytes[length..length + 2] != b"\r\n" {
            return Err("The computer returned a truncated chunk.".into());
        }
        decoded.extend_from_slice(&bytes[..length]);
        bytes = &bytes[length + 2..];
    }
}

pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = *chunk.get(1).unwrap_or(&0);
        let c = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(a >> 2) as usize] as char);
        out.push(TABLE[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[(((b & 15) << 2) | (c >> 6)) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(c & 63) as usize] as char } else { '=' });
    }
    out
}

pub fn base64_decode(text: &str) -> Result<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        Some(match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err("The computer returned invalid base64 file bytes.".into());
    }
    let mut output = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, chunk) in bytes.chunks_exact(4).enumerate() {
        let last = index + 1 == bytes.len() / 4;
        let a = value(chunk[0]).ok_or("The computer returned invalid base64 file bytes.")?;
        let b = value(chunk[1]).ok_or("The computer returned invalid base64 file bytes.")?;
        let c = if chunk[2] == b'=' { 0 } else { value(chunk[2]).ok_or("The computer returned invalid base64 file bytes.")? };
        let d = if chunk[3] == b'=' { 0 } else { value(chunk[3]).ok_or("The computer returned invalid base64 file bytes.")? };
        if (!last && (chunk[2] == b'=' || chunk[3] == b'='))
            || (chunk[2] == b'=' && chunk[3] != b'=')
        {
            return Err("The computer returned invalid base64 padding.".into());
        }
        if chunk[2] == b'=' && chunk[3] == b'=' && !matches!(chunk[1], b'A' | b'Q' | b'g' | b'w') {
            return Err("The computer returned invalid base64 file bytes.".into());
        }
        if chunk[3] == b'=' && chunk[2] != b'=' && value(chunk[2]).is_none_or(|bits| bits & 3 != 0) {
            return Err("The computer returned invalid base64 file bytes.".into());
        }
        output.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            output.push((b << 4) | (c >> 2));
        }
        if chunk[3] != b'=' {
            output.push((c << 6) | d);
        }
    }
    Ok(output)
}

fn request_id(computer_id: &str, argv: &[String]) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    format!("capture-{computer_id}-{now}-{}", argv.len())
}

pub fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    let mut state = [
        0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_length = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 { padded.push(0); }
    padded.extend_from_slice(&bit_length.to_be_bytes());
    for block in padded.chunks_exact(64) {
        let mut words = [0u32; 64];
        for (index, chunk) in block.chunks_exact(4).take(16).enumerate() {
            words[index] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for index in 16..64 {
            let x = words[index - 15];
            let y = words[index - 2];
            let small0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let small1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            words[index] = words[index - 16]
                .wrapping_add(small0)
                .wrapping_add(words[index - 7])
                .wrapping_add(small1);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];
        for index in 0..64 {
            let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(sum1)
                .wrapping_add(choose)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t2 = sum0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    state.iter().map(|word| format!("{word:08x}")).collect()
}

pub fn root_path() -> PathBuf {
    if let Some(root) = std::env::var_os("REA_DATA_DIR") {
        return PathBuf::from(root);
    }
    let mut arguments = std::env::args_os().skip(1);
    while let Some(argument) = arguments.next() {
        if argument == std::ffi::OsStr::new("--data-dir") {
            if let Some(root) = arguments.next() {
                return PathBuf::from(root);
            }
        }
    }
    PathBuf::from("analysis-data")
}
