use super::clients::{CLIENT_IDS, DOCTOR_REGISTRATION_IDS};
use super::{output, Command};
use crate::{Json, JsonObject};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(target_os = "linux")]
mod x11_client {
    //! Native X11 wire-protocol client for the private Xvfb Hopper probe. It speaks
    //! the core protocol and the XTEST extension directly over the display socket, so
    //! REA needs neither libX11 nor libXtst and links into fully static binaries.
    use std::ffi::{OsString, c_int, c_ulong, c_void};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    const IS_VIEWABLE: u8 = 2;
    const DIALOG_TITLES: &[&str] = &["Registration", "Registration — Hopper Disassembler"];
    const ENGINE_WINDOW_TITLE: &str = "Hopper Disassembler";
    const DEMO_CLICK_LEFT: c_int = 116;
    const DEMO_CLICK_BOTTOM: c_int = 22;
    const ATOM_WM_NAME: u32 = 39;
    const ATOM_WM_TRANSIENT_FOR: u32 = 68;
    const MAX_REPLY_BYTES: usize = 16 << 20;
    const IO_TIMEOUT: Duration = Duration::from_secs(5);

    #[link(name = "c")]
    unsafe extern "C" {
        fn kill(pid: c_int, signal: c_int) -> c_int;
    }

    trait Wire: Read + Write {}
    impl<T: Read + Write> Wire for T {}

    /// One display connection. The probe holds it behind the opaque pointer that
    /// `open_display` returns and `close_display` releases.
    struct Connection {
        stream: Box<dyn Wire>,
        sequence: u16,
        root: u32,
        width: u16,
        height: u16,
        xtest_opcode: Option<u8>,
        failed_requests: Vec<u16>,
        rejected: bool,
    }

    enum Packet { Reply(Vec<u8>), Error(u16) }

    impl Connection {
        fn send(&mut self, request: &[u8]) -> Option<u16> {
            self.stream.write_all(request).ok()?;
            self.sequence = self.sequence.wrapping_add(1);
            Some(self.sequence)
        }

        fn next_packet(&mut self) -> Option<(u16, Packet)> {
            loop {
                let mut head = [0u8; 32];
                self.stream.read_exact(&mut head).ok()?;
                let sequence = u16::from_le_bytes([head[2], head[3]]);
                match head[0] {
                    0 => return Some((sequence, Packet::Error(sequence))),
                    1 => {
                        let extra = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize * 4;
                        if extra > MAX_REPLY_BYTES { return None; }
                        let mut reply = head.to_vec();
                        reply.resize(32 + extra, 0);
                        self.stream.read_exact(&mut reply[32..]).ok()?;
                        return Some((sequence, Packet::Reply(reply)));
                    }
                    kind if kind & 0x7f == 35 => {
                        let extra = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize * 4;
                        if extra > MAX_REPLY_BYTES { return None; }
                        let mut skip = vec![0u8; extra];
                        self.stream.read_exact(&mut skip).ok()?;
                    }
                    _ => {}
                }
            }
        }

        /// Sends a request that has a reply and returns that reply, or None on an X error.
        fn round_trip(&mut self, request: &[u8]) -> Option<Vec<u8>> {
            let wanted = self.send(request)?;
            loop {
                let (sequence, packet) = self.next_packet()?;
                match packet {
                    Packet::Error(_) if sequence == wanted => return None,
                    Packet::Error(_) => {
                        if self.failed_requests.contains(&sequence) { self.rejected = true; }
                    }
                    Packet::Reply(reply) if sequence == wanted => return Some(reply),
                    Packet::Reply(_) => {}
                }
            }
        }

        /// GetInputFocus as a barrier: every earlier request has been processed when it returns.
        fn sync(&mut self) -> bool {
            self.round_trip(&request(43, 0, &[])).is_some()
        }
    }

    fn request(opcode: u8, data: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + body.len() + 3);
        out.push(opcode);
        out.push(data);
        let padded = (body.len() + 3) / 4 * 4;
        out.extend_from_slice(&(((4 + padded) / 4) as u16).to_le_bytes());
        out.extend_from_slice(body);
        out.resize(4 + padded, 0);
        out
    }

    fn u16_at(bytes: &[u8], at: usize) -> u16 { u16::from_le_bytes([bytes[at], bytes[at + 1]]) }
    fn i16_at(bytes: &[u8], at: usize) -> i16 { i16::from_le_bytes([bytes[at], bytes[at + 1]]) }
    fn u32_at(bytes: &[u8], at: usize) -> u32 { u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) }

    struct Target { host: String, display: String }

    fn parse_display(name: &str) -> Option<Target> {
        let (host, rest) = name.rsplit_once(':')?;
        let display = rest.split('.').next()?.to_owned();
        if display.is_empty() || !display.bytes().all(|b| b.is_ascii_digit()) { return None; }
        Some(Target { host: host.trim_start_matches("unix/").to_owned(), display })
    }

    fn connect(target: &Target) -> Option<Box<dyn Wire>> {
        if target.host.is_empty() || target.host == "unix" {
            let path = format!("/tmp/.X11-unix/X{}", target.display);
            if let Ok(stream) = UnixStream::connect(&path) {
                let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                return Some(Box::new(stream));
            }
            use std::os::linux::net::SocketAddrExt;
            let address = std::os::unix::net::SocketAddr::from_abstract_name(path.as_bytes()).ok()?;
            let stream = UnixStream::connect_addr(&address).ok()?;
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            return Some(Box::new(stream));
        }
        let port = 6000u16.checked_add(target.display.parse().ok()?)?;
        let stream = std::net::TcpStream::connect((target.host.as_str(), port)).ok()?;
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_nodelay(true);
        Some(Box::new(stream))
    }

    /// MIT-MAGIC-COOKIE-1 for the display from $XAUTHORITY (or ~/.Xauthority).
    fn cookie(target: &Target) -> Option<Vec<u8>> {
        let path = std::env::var_os("XAUTHORITY")
            .filter(|value| !value.is_empty())
            .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".Xauthority").into_os_string()))?;
        let data = std::fs::read(path).ok()?;
        let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_owned();
        let mut at = 0usize;
        let field = |at: &mut usize| -> Option<Vec<u8>> {
            let len = u16::from_be_bytes([*data.get(*at)?, *data.get(*at + 1)?]) as usize;
            let value = data.get(*at + 2..*at + 2 + len)?.to_vec();
            *at += 2 + len;
            Some(value)
        };
        let mut fallback = None;
        while at + 2 <= data.len() {
            let family = u16::from_be_bytes([data[at], data[at + 1]]);
            at += 2;
            let (Some(address), Some(number), Some(name), Some(secret)) = (field(&mut at), field(&mut at), field(&mut at), field(&mut at)) else { break };
            if name != b"MIT-MAGIC-COOKIE-1" { continue; }
            if !number.is_empty() && number != target.display.as_bytes() { continue; }
            let local = family == 256 && (address == hostname.as_bytes() || target.host.is_empty());
            if family == 65535 || local { return Some(secret); }
            fallback.get_or_insert(secret);
        }
        fallback
    }

    fn handshake(target: &Target) -> Option<Connection> {
        let mut stream = connect(target)?;
        let secret = cookie(target);
        let (name, data): (&[u8], &[u8]) = match &secret { Some(secret) => (b"MIT-MAGIC-COOKIE-1", secret), None => (b"", b"") };
        let mut setup = vec![b'l', 0];
        setup.extend_from_slice(&11u16.to_le_bytes());
        setup.extend_from_slice(&0u16.to_le_bytes());
        setup.extend_from_slice(&(name.len() as u16).to_le_bytes());
        setup.extend_from_slice(&(data.len() as u16).to_le_bytes());
        setup.extend_from_slice(&[0, 0]);
        for part in [name, data] {
            setup.extend_from_slice(part);
            setup.resize((setup.len() + 3) / 4 * 4, 0);
        }
        stream.write_all(&setup).ok()?;
        let mut head = [0u8; 8];
        stream.read_exact(&mut head).ok()?;
        let extra = u16_at(&head, 6) as usize * 4;
        let mut body = vec![0u8; extra];
        stream.read_exact(&mut body).ok()?;
        if head[0] != 1 || body.len() < 32 { return None; }
        let vendor_len = u16_at(&body, 16) as usize;
        let formats = body[21] as usize;
        let screen = 32 + (vendor_len + 3) / 4 * 4 + formats * 8;
        if body.len() < screen + 40 { return None; }
        let mut connection = Connection {
            stream,
            sequence: 0,
            root: u32_at(&body, screen),
            width: u16_at(&body, screen + 20),
            height: u16_at(&body, screen + 22),
            xtest_opcode: None,
            failed_requests: Vec::new(),
            rejected: false,
        };
        let extension = b"XTEST";
        let mut query = Vec::new();
        query.extend_from_slice(&(extension.len() as u16).to_le_bytes());
        query.extend_from_slice(&[0, 0]);
        query.extend_from_slice(extension);
        if let Some(reply) = connection.round_trip(&request(98, 0, &query)) {
            if reply[8] != 0 {
                let opcode = reply[9];
                let mut version = vec![2, 0];
                version.extend_from_slice(&2u16.to_le_bytes());
                if connection.round_trip(&request(opcode, 0, &version)).is_some() {
                    connection.xtest_opcode = Some(opcode);
                }
            }
        }
        Some(connection)
    }

    unsafe fn connection<'a>(display: *mut c_void) -> &'a mut Connection {
        unsafe { &mut *display.cast::<Connection>() }
    }

    pub struct XAuthorityGuard(Option<OsString>);

    impl XAuthorityGuard {
        pub fn set(path: &Path) -> Self {
            let previous = std::env::var_os("XAUTHORITY");
            std::env::set_var("XAUTHORITY", path);
            Self(previous)
        }
    }

    impl Drop for XAuthorityGuard {
        fn drop(&mut self) {
            if let Some(previous) = self.0.take() {
                std::env::set_var("XAUTHORITY", previous);
            } else {
                std::env::remove_var("XAUTHORITY");
            }
        }
    }

    pub struct WindowCandidate {
        pub id: c_ulong,
        pub width: c_int,
        pub height: c_int,
    }

    /// Opens the display; null when it is unreachable or refuses the connection.
    pub unsafe fn open_display(name: &std::ffi::CString) -> *mut c_void {
        let Ok(name) = name.to_str() else { return std::ptr::null_mut() };
        let Some(target) = parse_display(name) else { return std::ptr::null_mut() };
        match handshake(&target) {
            Some(connection) => Box::into_raw(Box::new(connection)).cast(),
            None => std::ptr::null_mut(),
        }
    }

    pub unsafe fn close_display(display: *mut c_void) {
        if !display.is_null() {
            drop(unsafe { Box::from_raw(display.cast::<Connection>()) });
        }
    }

    pub unsafe fn root_window(display: *mut c_void) -> c_ulong {
        unsafe { connection(display) }.root as c_ulong
    }

    pub unsafe fn dimensions(display: *mut c_void) -> (c_int, c_int) {
        let connection = unsafe { connection(display) };
        (c_int::from(connection.width), c_int::from(connection.height))
    }

    pub unsafe fn supports_xtest(display: *mut c_void) -> bool {
        unsafe { connection(display) }.xtest_opcode.is_some()
    }

    fn property(connection: &mut Connection, window: u32, atom: u32) -> Option<(u8, Vec<u8>)> {
        let mut body = Vec::with_capacity(20);
        for value in [window, atom, 0, 0, 1 << 20] { body.extend_from_slice(&value.to_le_bytes()); }
        let reply = connection.round_trip(&request(20, 0, &body))?;
        let format = reply[1];
        if format == 0 { return None; }
        let units = u32_at(&reply, 16) as usize;
        let bytes = units.checked_mul(usize::from(format / 8))?;
        Some((format, reply.get(32..32 + bytes)?.to_vec()))
    }

    unsafe fn title(display: *mut c_void, window: c_ulong) -> Option<String> {
        let (format, value) = property(unsafe { connection(display) }, window as u32, ATOM_WM_NAME)?;
        (format == 8).then(|| String::from_utf8_lossy(&value).into_owned())
    }

    pub unsafe fn mapped_windows(display: *mut c_void, root: c_ulong) -> Vec<WindowCandidate> {
        let connection = unsafe { connection(display) };
        let mut found = Vec::new();
        let mut pending = vec![root as u32];
        while let Some(window) = pending.pop() {
            let id = window.to_le_bytes();
            if let Some(attributes) = connection.round_trip(&request(3, 0, &id)) {
                if attributes[26] == IS_VIEWABLE {
                    if let Some(geometry) = connection.round_trip(&request(14, 0, &id)) {
                        found.push(WindowCandidate {
                            id: window as c_ulong,
                            width: c_int::from(u16_at(&geometry, 16)),
                            height: c_int::from(u16_at(&geometry, 18)),
                        });
                    }
                }
            }
            if let Some(tree) = connection.round_trip(&request(15, 0, &id)) {
                let count = usize::from(u16_at(&tree, 16));
                for index in 0..count {
                    let at = 32 + index * 4;
                    if at + 4 <= tree.len() { pending.push(u32_at(&tree, at)); }
                }
            }
        }
        found
    }

    pub unsafe fn window_seen(display: *mut c_void, windows: &[WindowCandidate]) -> bool {
        windows.iter().any(|window| unsafe {
            title(display, window.id).as_deref() == Some(ENGINE_WINDOW_TITLE)
        })
    }

    unsafe fn transient_for(display: *mut c_void, window: c_ulong) -> Option<c_ulong> {
        let (format, value) = property(unsafe { connection(display) }, window as u32, ATOM_WM_TRANSIENT_FOR)?;
        (format == 32 && value.len() >= 4).then(|| u32_at(&value, 0) as c_ulong)
    }

    pub unsafe fn registration_dialog<'a>(
        display: *mut c_void,
        windows: &'a [WindowCandidate],
    ) -> Option<&'a WindowCandidate> {
        windows.iter().find(|candidate| unsafe {
            let Some(dialog_title) = title(display, candidate.id) else { return false; };
            if !DIALOG_TITLES.contains(&dialog_title.as_str()) {
                return false;
            }
            transient_for(display, candidate.id)
                .is_some_and(|parent| title(display, parent).as_deref() == Some(ENGINE_WINDOW_TITLE))
        })
    }

    fn fake_input(connection: &mut Connection, opcode: u8, kind: u8, detail: u8, x: i16, y: i16) -> bool {
        let mut body = [0u8; 32];
        body[0] = kind;
        body[1] = detail;
        body[20..22].copy_from_slice(&x.to_le_bytes());
        body[22..24].copy_from_slice(&y.to_le_bytes());
        match connection.send(&request(opcode, 2, &body)) {
            Some(sequence) => { connection.failed_requests.push(sequence); true }
            None => false,
        }
    }

    pub unsafe fn click_demo_control(
        display: *mut c_void,
        root: c_ulong,
        dialog: &WindowCandidate,
    ) -> Result<(), String> {
        if dialog.width <= DEMO_CLICK_LEFT || dialog.height <= DEMO_CLICK_BOTTOM {
            return Err("The Hopper Registration dialog is too small for its demo control.".into());
        }
        let connection = unsafe { connection(display) };
        let mut body = Vec::with_capacity(12);
        body.extend_from_slice(&(dialog.id as u32).to_le_bytes());
        body.extend_from_slice(&(root as u32).to_le_bytes());
        body.extend_from_slice(&(DEMO_CLICK_LEFT as i16).to_le_bytes());
        body.extend_from_slice(&((dialog.height - DEMO_CLICK_BOTTOM) as i16).to_le_bytes());
        let Some(translated) = connection.round_trip(&request(40, 0, &body)) else {
            return Err("Could not translate the Hopper demo-control position to the private display.".into());
        };
        if translated[1] == 0 {
            return Err("Could not translate the Hopper demo-control position to the private display.".into());
        }
        let (x, y) = (i16_at(&translated, 12), i16_at(&translated, 14));
        let Some(opcode) = connection.xtest_opcode else {
            return Err("The private Xvfb display does not provide XTEST mouse input.".into());
        };
        connection.failed_requests.clear();
        connection.rejected = false;
        let sent = fake_input(connection, opcode, 6, 0, x, y)
            && fake_input(connection, opcode, 4, 1, 0, 0)
            && fake_input(connection, opcode, 5, 1, 0, 0);
        if !sent || !connection.sync() || connection.rejected {
            return Err("The private X11 server rejected demo-control mouse input.".into());
        }
        Ok(())
    }

    pub fn terminate_process_group(process_id: u32) {
        let process_id = process_id as c_int;
        unsafe { kill(-process_id, 15); }
    }

    pub fn force_terminate_process_group(process_id: u32) {
        let process_id = process_id as c_int;
        unsafe { kill(-process_id, 9); }
    }
}

const VERSION: &str = crate::mcp_server::PACKAGE_VERSION;
const MCP_DOCTOR_SCOPE: &str =
    "Checks this REA adapter using the current runtime; does not verify a client's registered command or launch environment.";
const ADD_HELP: &str = "rea mcp add — Register exact stdio launcher arguments in selected client settings, with backups and verified publication.\n\nUsage: rea mcp add [options]\n\nOptions:\n  --agent <array>         Select client IDs or documented aliases; repeat --agent to select more than one.\n  --command, -c <string>  Stdio launcher text: space-separated words, single/double quote fragments, literal backslashes. Empty quoted arguments are preserved; NUL is rejected. HTTP(S) URL sources are unsupported; configure remote transports in client settings.\n  --no-global             Write only project-scoped client settings; reject selections requiring global writes.\n\nNo package acquisition or server execution. --no-global never writes global settings.\n\nGlobal Options:\n  --filter-output <keys>              Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl>  Output format\n  --full-output                       Show full output envelope\n  --help                              Show help\n  --json                              Shorthand for --format json\n  --llms, --llms-full                 Print LLM-readable manifest\n  --schema                            Show JSON Schema for command\n  --token-count                       Print token count of output (instead of output)\n  --token-limit <n>                   Limit output to n tokens\n  --token-offset <n>                  Skip first n tokens of output";
const DOCTOR_HELP: &str = "rea mcp doctor — Validate MCP adapter startup and tool listing\n\nUsage: rea mcp doctor [options]\n\nOptions:\n  --format <toon|json|yaml|md|jsonl>  Output format\n  --json                              Emit the report as JSON\n  --full-output                       Show the full output envelope\n  --help, -h                          Show help\n\nChecks this REA adapter using the current runtime; does not verify a client's registered command or launch environment. This entry accepts only the options above.";
const JSON_CLIENTS: &[&str] = &[
    "claude_code", "claude_desktop", "cursor", "codebuddy", "cline", "gemini_cli", "windsurf",
    "devin", "antigravity", "qwen_code", "kimi", "trae", "workbuddy", "qoder", "droid",
    "freebuff", "cline_vscode", "cline_vscode_insiders", "cline_vscodium", "cline_cursor",
    "cline_windsurf", "kiro", "mastracode", "junie",
];
const ANALYST_SUPPLIED_CONTRACT: &str = "Hopper is an analyst-supplied tool: REA does not download, install, or update it. The analyst's engine must satisfy REA's analysis-tool contract: disassembly, control-flow graph, type recovery, and patch-and-diff.";
const ENGINE_BUILD_HANDOFF_REMEDIATION: &str = "Build in Rust: a disassembly and analysis engine that satisfies the REA analysis-tool contract. Required outputs per input artifact: instruction listing with virtual addresses and byte encodings; basic-block and control-flow-graph edges; function boundaries with symbol and cross-reference names; type-recovery results with a confidence per recovered type; patch-and-diff deltas between two artifact revisions. Required: the engine must expose the results as the JSON objects REA's analysis tools already consume, must not require a graphical session, and must run on the analyst's machine beside REA rather than inside it. Set HOPPER_LAUNCHER_PATH to the absolute path of the analyst's Hopper launcher; the full build contract is published in the guidance section 'External engine build specifications', subsection Hopper, and is readable with read_guidance_section.";

#[path = "../incremental_digest.rs"]
mod digest;
#[path = "source_import.rs"]
mod source_import;
#[path = "build_archive.rs"]
mod build_archive;
#[path = "updater.rs"]
mod updater;

pub fn is_builtin(args: &[String]) -> bool {
    args.first().map(String::as_str) == Some("mcp")
        && matches!(args.get(1).map(String::as_str), Some("add" | "doctor"))
}

pub fn run_operation(command: &Command, arguments: &Json) -> Option<Result<Json, String>> {
    let result = match command.name {
        "setup" => setup(arguments),
        "doctor" => Ok(doctor(arguments)),
        "uninstall" => uninstall(arguments),
        "update" => update(),
        "import-reference-source" => import_reference_source(arguments),
        _ => return None,
    };
    Some(result)
}

pub fn run_builtin(arguments: Vec<String>) -> i32 {
    let subcommand = arguments.get(1).map(String::as_str).unwrap_or("");
    let started = Instant::now();
    let mut controls = BuiltinControls::default();
    let mut agents = Vec::new();
    let mut command_text = None;
    let mut no_global = false;
    let mut index = 2usize;
    while index < arguments.len() {
        let token = &arguments[index];
        if token == "--help" || token == "-h" {
            return write_stdout(if subcommand == "add" { ADD_HELP } else { DOCTOR_HELP });
        }
        if token == "--version" {
            return write_stdout(VERSION);
        }
        if token == "--schema" || token == "--llms" || token == "--llms-full" {
            let text = if subcommand == "add" {
                "{\"name\":\"rea mcp add\",\"options\":{\"agent\":{\"type\":\"array\"},\"command\":{\"type\":\"string\"},\"noGlobal\":{\"type\":\"boolean\"}}}"
            } else {
                "{\"name\":\"rea mcp doctor\",\"options\":{\"format\":{\"type\":\"string\"},\"json\":{\"type\":\"boolean\"},\"fullOutput\":{\"type\":\"boolean\"}}}"
            };
            return write_stdout(text);
        }
        if token == "--json" {
            controls.format = "json".into();
            index += 1;
            continue;
        }
        if token == "--full-output" {
            controls.full = true;
            index += 1;
            continue;
        }
        if token == "--timings" {
            controls.timings = true;
            index += 1;
            continue;
        }
        if token == "--token-count" {
            controls.token_count = true;
            index += 1;
            continue;
        }
        if token == "--format" || token.starts_with("--format=") {
            match valued_argument(token, "--format", &arguments, index) {
                Ok((value, consumed)) => {
                    if !["toon", "json", "yaml", "md", "jsonl"].contains(&value.as_str()) {
                        return write_error(&format!("Invalid format: {value}"));
                    }
                    controls.format = value;
                    index += consumed;
                    continue;
                }
                Err(error) => return write_error(&error),
            }
        }
        if token == "--filter-output" || token.starts_with("--filter-output=") {
            match valued_argument(token, "--filter-output", &arguments, index) {
                Ok((value, consumed)) => {
                    controls.filter = Some(value);
                    index += consumed;
                    continue;
                }
                Err(error) => return write_error(&error),
            }
        }
        if token == "--token-limit" || token.starts_with("--token-limit=") {
            match valued_argument(token, "--token-limit", &arguments, index) {
                Ok((value, consumed)) => {
                    controls.token_limit = match value.parse::<usize>() {
                        Ok(value) => Some(value),
                        Err(_) => return write_error("--token-limit requires a nonnegative integer"),
                    };
                    index += consumed;
                    continue;
                }
                Err(error) => return write_error(&error),
            }
        }
        if token == "--token-offset" || token.starts_with("--token-offset=") {
            match valued_argument(token, "--token-offset", &arguments, index) {
                Ok((value, consumed)) => {
                    controls.token_offset = match value.parse::<usize>() {
                        Ok(value) => value,
                        Err(_) => return write_error("--token-offset requires a nonnegative integer"),
                    };
                    index += consumed;
                    continue;
                }
                Err(error) => return write_error(&error),
            }
        }
        if subcommand == "add" {
            if token == "--agent" || token.starts_with("--agent=") {
                match valued_argument(token, "--agent", &arguments, index) {
                    Ok((value, consumed)) => {
                        agents.push(value);
                        index += consumed;
                        continue;
                    }
                    Err(error) => return write_error(&error),
                }
            }
            if token == "--command" || token == "-c" || token.starts_with("--command=") || token.starts_with("-c=") {
                let flag = if token.starts_with("-c") { "-c" } else { "--command" };
                match valued_argument(token, flag, &arguments, index) {
                    Ok((value, consumed)) => {
                        command_text = Some(value);
                        index += consumed;
                        continue;
                    }
                    Err(error) => return write_error(&error),
                }
            }
            if token == "--no-global" {
                no_global = true;
                index += 1;
                continue;
            }
        }
        return write_error(&format!("Unknown mcp {subcommand} argument: {token}"));
    }

    let result = match subcommand {
        "add" => mcp_add(&agents, command_text.as_deref(), no_global),
        "doctor" => Ok(mcp_doctor()),
        _ => Err("Use mcp add or mcp doctor.".into()),
    };
    let (value, failed) = match result {
        Ok(value) => {
            let failed = builtin_failed(subcommand, &value);
            (value, failed)
        }
        Err(message) => (error_object(&message, "MCP_COMMAND_FAILED"), true),
    };
    let document = if controls.full {
        object(vec![
            ("ok", Json::Bool(!failed)),
            (if failed { "error" } else { "data" }, value),
            ("meta", object(vec![
                ("command", Json::Str(format!("rea mcp {subcommand}"))),
                ("duration", Json::Str(format!("{}ms", started.elapsed().as_millis()))),
            ])),
        ])
    } else {
        value
    };
    let document = match controls.filter.as_deref() {
        Some(spec) => match output::filter(&document, spec) {
            Ok(value) => value,
            Err(message) => return write_error(&message),
        },
        None => document,
    };
    let (rendered, format_failed) = if controls.format == "jsonl" {
        match output::render_jsonl(&document, &format!("mcp {subcommand}"), controls.filter.as_deref()) {
            Ok(rendered) => (rendered, false),
            Err(error) => (output::render(&error, "json", None, false), true),
        }
    } else {
        (output::render(&document, &controls.format, None, io::stdout().is_terminal()), false)
    };
    let rendered = if controls.token_count {
        output::count_text(&rendered).to_string()
    } else if controls.token_limit.is_some() || controls.token_offset > 0 {
        output::window_text(&rendered, controls.token_offset, controls.token_limit)
    } else {
        rendered
    };
    let status = write_stdout(&rendered);
    if controls.timings {
        let _ = writeln!(
            io::stderr(),
            "{{\"rea_timings\":{{\"version\":1,\"command_ms\":{}}}}}",
            started.elapsed().as_millis()
        );
    }
    if status != 0 {
        status
    } else if failed || format_failed {
        1
    } else {
        0
    }
}

struct BuiltinControls {
    format: String,
    full: bool,
    filter: Option<String>,
    token_count: bool,
    token_limit: Option<usize>,
    token_offset: usize,
    timings: bool,
}

impl Default for BuiltinControls {
    fn default() -> Self {
        Self {
            format: "toon".into(),
            full: false,
            filter: None,
            token_count: false,
            token_limit: None,
            token_offset: 0,
            timings: false,
        }
    }
}

fn valued_argument(token: &str, flag: &str, arguments: &[String], index: usize) -> Result<(String, usize), String> {
    if let Some(value) = token.strip_prefix(&format!("{flag}=")) {
        return Ok((value.to_owned(), 1));
    }
    let value = arguments.get(index + 1).ok_or_else(|| format!("Missing value for {flag}"))?;
    Ok((value.clone(), 2))
}

fn write_stdout(text: &str) -> i32 {
    let mut output = io::stdout().lock();
    if output.write_all(text.as_bytes()).and_then(|_| output.write_all(b"\n")).is_err() {
        return 1;
    }
    0
}

fn write_error(message: &str) -> i32 {
    eprintln!("{message}");
    1
}

fn builtin_failed(command: &str, value: &Json) -> bool {
    if command == "doctor" {
        return matches!(value.get("healthy"), Ok(Json::Bool(false)));
    }
    value.get("error").is_ok()
}

fn setup(arguments: &Json) -> Result<Json, String> {
    let dry_run = boolean(arguments, "dry_run").unwrap_or(false);
    let approved = boolean(arguments, "yes").unwrap_or(false) && !dry_run;
    let all_detected = boolean(arguments, "all_detected").unwrap_or(false);
    let mut selected = string_array(arguments, "client");
    if all_detected {
        for client in CLIENT_IDS {
            if client_state(client).is_ok_and(|(_, detected, _)| detected)
                && !selected.iter().any(|existing| existing == client)
            {
                selected.push((*client).to_owned());
            }
        }
    }
    for client in &selected {
        if !CLIENT_IDS.contains(&client.as_str()) {
            return Ok(operation_failure(&format!("Unsupported client: {client}")));
        }
    }
    let client_states = CLIENT_IDS.iter().filter_map(|client| client_state(client).ok().map(|(state, _, _)| state)).collect::<Vec<_>>();
    let mut planned = Vec::new();
    for client in &selected {
        let path = match client_config_path(client, false) {
            Ok(path) => path,
            Err(error) => return Ok(operation_failure(&error)),
        };
        planned.push(object(vec![
            ("client", Json::Str(client.clone())),
            ("config_path", Json::Str(path.to_string_lossy().into_owned())),
            ("action", Json::Str("register".into())),
        ]));
    }
    let desktop_build = boolean(arguments, "desktop_build").unwrap_or(false);
    let skill = boolean(arguments, "skill").unwrap_or(false);
    let install_skill = skill
        || !selected.is_empty()
        || value_text(&skill_identity(), "state").is_some_and(|state| state != "aligned");
    let archive = desktop_build_archive();
    let archive_ready = archive.as_ref().is_some_and(|path| path.is_file());
    let archive_source = (desktop_build && !archive_ready).then(build_archive::find_source).flatten();
    let mut planned_remediation = Vec::<String>::new();
    if desktop_build && !archive_ready {
        if let (Some(path), Some(_)) = (archive.as_ref(), archive_source.as_ref()) {
            planned.push(setup_action(
                "pack_build_runtime",
                "pack_build_runtime",
                "REA build-computer runtime",
                &path.to_string_lossy(),
                "Pack this REA release with its production dependencies as rea-prod, then write its versioned .tar.xz archive.",
                true,
                "create",
            ));
        } else {
            planned_remediation.push("Packing REA's build-computer runtime needs a REA checkout: run rea setup --desktop-build from one (see docs/getting-started/installation.md#run-rea-from-a-checkout), or pack an archive yourself and set REA_BUILD_COMPUTER_REA_ARCHIVE.".into());
        }
    }
    if install_skill {
        let destination = skill_destination().map_or_else(|| "user skill directory".into(), |path| path.to_string_lossy().into_owned());
        planned.push(setup_action(
            "install_skill",
            "install_skill",
            "REA reverse-engineering skill",
            &destination,
            "Install or update the bundled REA skill and its on-demand references.",
            false,
            "install",
        ));
    }
    let has_provider_action = desktop_build || install_skill;
    if !approved || (selected.is_empty() && !has_provider_action) {
        let status = if planned_remediation.is_empty() { "planned" } else { "needs_human" };
        let mut report = object(vec![
            ("status", Json::Str(status.into())),
            ("plannedActions", Json::Arr(planned)),
            ("appliedActions", Json::Arr(Vec::new())),
            ("clients", object(Vec::new())),
            ("doctor", doctor(&object(Vec::new()))),
            ("clientStates", Json::Arr(client_states)),
        ]);
        if desktop_build && !boolean(arguments, "yes").unwrap_or(false) {
            set_member(&mut report, "approval_required", Json::Bool(true));
        }
        if !planned_remediation.is_empty() {
            set_member(&mut report, "remediation", Json::Str(planned_remediation.join(" ")));
        }
        return Ok(report);
    }
    let mut applied = Vec::new();
    let mut results = Vec::new();
    let mut failures = Vec::new();
    let remediation = planned_remediation;
    let mut skill_result = None;

    // Independent approved work is applied even when another provider is
    // blocked by this host or by a missing checkout artifact.
    if install_skill {
        match install_skill_payload() {
            Ok((status, path)) => {
                skill_result = Some(object(vec![
                    ("status", Json::Str(status.into())),
                    ("path", Json::Str(path.to_string_lossy().into_owned())),
                ]));
                if status == "installed" {
                    applied.push(Json::Str("installed_skill".into()));
                }
            }
            Err(error) => failures.push(format!("Installing the REA skill failed: {error}")),
        }
    }
    if desktop_build && !archive_ready {
        if let (Some(path), Some(source)) = (archive.as_ref(), archive_source.as_ref()) {
            match build_archive::pack(source, path) {
                Ok(bytes) => {
                    applied.push(Json::Str("pack_build_runtime".into()));
                    results.push(object(vec![
                        ("action", Json::Str("pack_build_runtime".into())),
                        ("status", Json::Str("packed".into())),
                        ("path", Json::Str(path.to_string_lossy().into_owned())),
                        ("bytes", Json::Num(bytes.to_string())),
                    ]));
                }
                Err(error) => failures.push(format!("Packing REA's build-computer runtime failed: {error}")),
            }
        }
    }
    for client in &selected {
        match register_client(client, false, None) {
            Ok(result) => {
                results.push(result);
                applied.push(Json::Str(format!("configure_client:{client}")));
            }
            Err(error) => {
                failures.push(format!("Configuring {client} failed: {error}"));
            }
        }
    }
    let status = if !failures.is_empty() { "failed" } else if !remediation.is_empty() { "needs_human" } else { "completed" };
    let mut report = object(vec![
        ("status", Json::Str(status.into())),
        ("plannedActions", Json::Arr(planned)),
        ("appliedActions", Json::Arr(applied)),
        ("clients", object(vec![("results", Json::Arr(results))])),
        ("doctor", doctor(&object(Vec::new()))),
        ("clientStates", Json::Arr(client_states)),
    ]);
    if let Some(skill_result) = skill_result {
        set_member(&mut report, "skill", skill_result);
    }
    if !failures.is_empty() {
        set_member(&mut report, "error", Json::Str(failures.join(" ")));
    }
    if !remediation.is_empty() {
        set_member(&mut report, "remediation", Json::Str(remediation.join(" ")));
    }
    Ok(report)
}

fn setup_action(id: &str, kind: &str, label: &str, target: &str, detail: &str, external: bool, operation: &str) -> Json {
    object(vec![
        ("id", Json::Str(id.into())),
        ("kind", Json::Str(kind.into())),
        ("label", Json::Str(label.into())),
        ("target", Json::Str(target.into())),
        ("detail", Json::Str(detail.into())),
        ("external", Json::Bool(external)),
        ("operation", Json::Str(operation.into())),
    ])
}

fn desktop_build_archive() -> Option<PathBuf> {
    let configured = std::env::var_os("REA_BUILD_COMPUTER_REA_ARCHIVE")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let path = if let Some(configured) = configured {
        if configured.is_absolute() { configured } else { std::env::current_dir().ok()?.join(configured) }
    } else {
        let home = home_directory()?;
        let cache = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from).filter(|path| path.is_absolute())
            .unwrap_or_else(|| home.join(".cache"));
        cache.join("rea").join("build-computer").join(format!("rea-{VERSION}.tar.xz"))
    };
    if !path.to_string_lossy().ends_with(".tar.xz") {
        return None;
    }
    Some(path)
}

fn launcher_candidates(home: &Path) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(path) = std::env::var_os("HOPPER_LAUNCHER_PATH").map(PathBuf::from) {
        candidates.push(path);
    }
    if cfg!(target_os = "macos") {
        candidates.push(PathBuf::from("/Applications/Hopper Disassembler.app/Contents/MacOS/hopper"));
        candidates.push(home.join("Applications").join("Hopper Disassembler.app").join("Contents").join("MacOS").join("hopper"));
        #[cfg(target_os = "macos")]
        {
            candidates.extend(mac_renamed_launchers(home));
            if let Some(path) = registered_launcher() { candidates.push(path); }
        }
    } else if cfg!(target_os = "linux") {
        let mut data_homes = vec![home.join(".local").join("share")];
        if let Some(path) = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).filter(|path| path.is_absolute()) {
            if !data_homes.contains(&path) { data_homes.insert(0, path); }
        }
        candidates.extend([
            PathBuf::from("/opt/hopper/bin/Hopper"),
            PathBuf::from("/opt/hopper/Hopper"),
            PathBuf::from("/opt/Hopper/Hopper"),
        ]);
        candidates.extend(data_homes.into_iter().map(|data_home| data_home.join("rea").join("hopper").join("bin").join("Hopper")));
        candidates.extend([
            PathBuf::from("/opt/hopper-v4/bin/hopper"),
            PathBuf::from("/usr/bin/hopper"),
        ]);
        candidates.push(local_application_data(home).join("rea-runtime").join("hopper").join("Hopper"));
    }
    candidates
}

#[cfg(target_os = "macos")]
fn mac_renamed_launchers(home: &Path) -> Vec<PathBuf> {
    let roots = [PathBuf::from("/Applications"), home.join("Applications")];
    let mut bundles = Vec::new();
    for root in roots {
        let Ok(entries) = fs::read_dir(&root) else { continue; };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let normalized = name.to_ascii_lowercase();
            if normalized.starts_with("hopper") && normalized.ends_with(".app")
                && entry.file_type().is_ok_and(|kind| kind.is_dir() || kind.is_symlink()) {
                bundles.push(entry.path().join("Contents").join("MacOS").join("hopper"));
            }
        }
    }
    bundles.sort();
    bundles
}

#[cfg(target_os = "macos")]
fn registered_launcher() -> Option<PathBuf> {
    use std::ffi::{CStr, c_char, c_void};
    type Id = *mut c_void;
    type Selector = *mut c_void;
    type Send0 = unsafe extern "C" fn(Id, Selector) -> Id;
    #[link(name = "objc")]
    unsafe extern "C" {
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
    }
    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {
        #[link_name = "_OBJC_CLASS_$_NSWorkspace"]
        static NSWorkspaceClass: Id;
    }
    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {
        #[link_name = "_OBJC_CLASS_$_NSString"]
        static NSStringClass: Id;
        #[link_name = "_OBJC_CLASS_$_NSAutoreleasePool"]
        static NSAutoreleasePoolClass: Id;
    }
    type Send1Object = unsafe extern "C" fn(Id, Selector, Id) -> Id;
    type Send1CString = unsafe extern "C" fn(Id, Selector, *const c_char) -> Id;
    type SendCString = unsafe extern "C" fn(Id, Selector) -> *const c_char;
    unsafe {
        let send0: Send0 = std::mem::transmute(objc_msgSend as *const ());
        let send1_object: Send1Object = std::mem::transmute(objc_msgSend as *const ());
        let send1_cstring: Send1CString = std::mem::transmute(objc_msgSend as *const ());
        let send_cstring: SendCString = std::mem::transmute(objc_msgSend as *const ());
        let selector = |name: &'static [u8]| sel_registerName(name.as_ptr().cast());
        let pool = send0(send0(NSAutoreleasePoolClass, selector(b"alloc\0")), selector(b"init\0"));
        if pool.is_null() { return None; }
        struct DrainPool(Id, Send0, Selector);
        impl Drop for DrainPool {
            fn drop(&mut self) { unsafe { (self.1)(self.0, self.2); } }
        }
        let _pool = DrainPool(pool, send0, selector(b"drain\0"));
        let workspace = send0(NSWorkspaceClass, selector(b"sharedWorkspace\0"));
        if workspace.is_null() { return None; }
        let bundle_id = send1_cstring(NSStringClass, selector(b"stringWithUTF8String:\0"), b"com.cryptic-apps.hopper-web-4\0".as_ptr().cast());
        if bundle_id.is_null() { return None; }
        let url = send1_object(workspace, selector(b"URLForApplicationWithBundleIdentifier:\0"), bundle_id);
        if url.is_null() { return None; }
        let path = send0(url, selector(b"path\0"));
        if path.is_null() { return None; }
        let utf8 = send_cstring(path, selector(b"UTF8String\0"));
        if utf8.is_null() { return None; }
        let bundle = PathBuf::from(CStr::from_ptr(utf8).to_string_lossy().into_owned());
        Some(bundle.join("Contents").join("MacOS").join("hopper"))
    }
}

/// The root-clean doctor check (SOTA audit S10 idea 1 / H-F1): strays in
/// the project root are moved into the designated scratch directory, and
/// the root is clean when none remain. The root is located by its tracked
/// marker file from the current directory; when no root is found the check
/// is green and marked not-applicable rather than failing an unrelated
/// working directory.
fn root_clean_check() -> Json {
    let current = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let Some(root) = crate::root_hygiene::find_project_root(&current) else {
        return check("root-clean", true, "not_applicable",
            "no project root (PARITY.txt marker) found from the current directory; root-clean not applicable");
    };
    let before = crate::root_hygiene::stray_names(&root);
    if before.is_empty() {
        return check("root-clean", true, "healthy",
            &format!("project root {} is clean of stray runtime artifacts", root.display()));
    }
    let scratch = crate::root_hygiene::designated_scratch(&root);
    match crate::root_hygiene::relocate_strays(&root) {
        Ok(moved) => {
            let left = crate::root_hygiene::stray_names(&root);
            if left.is_empty() {
                check("root-clean", true, "healthy",
                    &format!("{moved} stray runtime artifact(s) moved from {} into {}: {}", root.display(), scratch.display(), before.join(", ")))
            } else {
                check("root-clean", false, "root_strays",
                    &format!("{moved} stray runtime artifact(s) moved into {} but {} remain in {}: {}", scratch.display(), left.len(), root.display(), left.join(", ")))
            }
        }
        Err(error) => {
            let left = crate::root_hygiene::stray_names(&root);
            check("root-clean", false, "root_strays",
                &format!("{error}; {} stray runtime artifact(s) remain in {}: {}", left.len(), root.display(), left.join(", ")))
        }
    }
}

fn doctor(arguments: &Json) -> Json {
    let clients = string_array(arguments, "client");
    let providers = string_array(arguments, "provider");
    let target = text(arguments, "target");
    let requested_skill = boolean(arguments, "skill").unwrap_or(false);
    let scope = object(vec![
        ("mode", Json::Str(if clients.is_empty() && providers.is_empty() && !requested_skill { "audit-wide" } else { "selected" }.into())),
        ("clients", strings(&clients)),
        ("providers", strings(&providers)),
        ("skill", Json::Bool(requested_skill)),
        ("target", target.as_ref().map_or(Json::Null, |value| Json::Str(value.clone()))),
    ]);
    let (platform, architecture) = host_identity();
    let host_supported = !cfg!(windows) || std::env::consts::ARCH == "x86_64";
    let mut checks = vec![
        check("node", true, "not_required", "Native Rust adapter; Node.js is not launched."),
        check("host", host_supported, if host_supported { "healthy" } else { "unsupported_host" }, &format!("{platform} {architecture}")),
    ];
    if let Some(target) = &target {
        let exists = Path::new(target).exists();
        checks.push(check("target", exists, if exists { "healthy" } else { "missing_target" }, target));
    }
    let (gui_check, runtime_checks) = doctor_checks();
    checks.push(gui_check);
    checks.extend(runtime_checks);
    checks.push(root_clean_check());
    let _ = CLIENT_IDS.iter().filter_map(|client| client_state(client).ok().map(|(state, detected, configured)| (client.to_string(), state, detected, configured))).collect::<Vec<_>>();
    let selected_clients = if clients.is_empty() {
        DOCTOR_REGISTRATION_IDS.iter().map(|client| (*client).to_owned()).collect::<Vec<_>>()
    } else { clients.clone() };
    let registrations = selected_clients.iter().map(|client| registration_identity(client)).collect::<Vec<_>>();
    let provider_ids = ["ghidra", "ida", "jadx", "kuna"];
    let inspect_ids = if providers.is_empty() {
        provider_ids.to_vec()
    } else {
        providers.iter().map(String::as_str).filter(|provider| *provider != "hopper" && *provider != "desktop_build").collect::<Vec<_>>()
    };
    let (provider_inspections, provider_checks) = provider_inventory(&inspect_ids);
    checks.extend(provider_checks);
    let installed_skill = skill_identity();
    let skill_state = value_text(&installed_skill, "state").unwrap_or_else(|| "missing".into());
    let skill_ok = skill_state == "aligned";
    checks.push(check(
        "skill:identity",
        skill_ok,
        if skill_ok { "healthy" } else { "config_drift" },
        if skill_ok {
            "Installed REA skill identity is aligned."
        } else {
            // GAP-7.3(c): an installed skill that lags the catalog is drift of an
            // installed artifact, not an operating defect. The drift stays fully
            // reported; it does not gate the healthy verdict (R5/R8).
            "Installed REA skill identity is missing or stale; run rea setup to refresh it. REA serves the full catalog regardless."
        },
    ));
    for registration in &registrations {
        let client = value_text(registration, "client").unwrap_or_default();
        let state = value_text(registration, "state").unwrap_or_default();
        if state == "aligned" || state == "manual" {
            continue;
        }
        // GAP-7.3(c): a registration that points at another install, is stale, or
        // is unparseable is client-side drift. REA operates regardless, so the
        // drift is reported with its remediation and does not gate the healthy
        // verdict. The per-state remediation travels with the entry.
        let config_path = value_text(registration, "config_path").unwrap_or_default();
        let remediation = value_text(registration, "remediation").unwrap_or_default();
        checks.push(check(
            &format!("registration:{client}"),
            false,
            "config_drift",
            &format!("{config_path}; {remediation}"),
        ));
    }
    let mut scope_checks = Vec::new();
    let mut informational_checks = Vec::new();
    for entry in &checks {
        let name = value_text(entry, "name").unwrap_or_default();
        let okay = matches!(entry.get("ok"), Ok(Json::Bool(true)));
        if !okay && (is_engine_family_check(&name) || is_installation_drift_check(&name)) {
            informational_checks.push(entry.clone());
        } else {
            scope_checks.push(entry.clone());
        }
    }
    let healthy = scope_checks.iter().all(|check| matches!(check.get("ok"), Ok(Json::Bool(true))));
    let environment_healthy = host_supported && target.as_ref().map_or(true, |path| Path::new(path).exists());
    let registrations_json = Json::Arr(registrations);
    let available_providers = provider_inspections.iter().filter(|item| matches!(item.get("available"), Ok(Json::Bool(true))))
        .filter_map(|item| item.get("id").ok().cloned()).collect::<Vec<_>>();
    let identity = object(vec![
        ("cli_package_version", Json::Str(VERSION.into())),
        ("expected_skill_version", Json::Num("63".into())),
        ("sdk", object(vec![("server", Json::Str("2.3.1".into())), ("client_test", Json::Str("2.3.1".into())), ("core", Json::Str("2.3.1".into()))])),
        ("catalog", catalog_identity()),
        ("live_server", object(vec![("state", Json::Str("unknown".into())), ("remediation", Json::Str("Call binary_session in the active client to inspect the running server identity.".into()))])),
        ("installations", object(vec![("paths", strings(&std::env::current_exe().ok().map(|path| vec![path.to_string_lossy().into_owned()]).unwrap_or_default())), ("state", Json::Str("single".into()))])),
        ("skill", installed_skill),
        ("registrations", registrations_json),
    ]);
    object(vec![
        ("healthy", Json::Bool(healthy)),
        ("environment_healthy", Json::Bool(environment_healthy)),
        ("scope", scope),
        ("scope_checks", Json::Arr(scope_checks)),
        ("informational_checks", Json::Arr(informational_checks)),
        ("availableProviders", Json::Arr(available_providers)),
        ("providerInspections", Json::Arr(provider_inspections)),
        ("checks", Json::Arr(checks)),
        ("identity", identity),
    ])
}

fn is_engine_family_check(name: &str) -> bool {
    ["hopper", "ghidra", "ida", "jadx", "kuna"].iter().any(|engine| {
        name == *engine
            || name.strip_prefix(engine).is_some_and(|rest| rest.starts_with('-'))
    })
}

/// GAP-7.3(c): installation drift — client registrations that point at another
/// REA install (or are stale or unparseable) and an installed REA skill that
/// lags the catalog. Both are drift of installed artifacts around the product,
/// not operating defects of it: REA serves its full catalog and every workflow
/// regardless of either. The drift stays visible as an informational check and
/// in identity.registrations / identity.skill; it never flips the healthy
/// verdict. The healthy verdict covers the operating surface: host, target,
/// runtime checks, root cleanliness, and provider availability.
fn is_installation_drift_check(name: &str) -> bool {
    name == "skill:identity" || name.starts_with("registration:")
}

fn host_identity() -> (String, String) {
    let platform = match std::env::consts::OS {
        "windows" => "win32",
        "macos" => "darwin",
        other => other,
    };
    let architecture = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        other => other,
    };
    (platform.into(), architecture.into())
}

fn client_state(client: &str) -> Result<(Json, bool, bool), String> {
    let path = client_config_path(client, false)?;
    let marker = client_marker_path(client, &path);
    let detected = marker.exists() || path.exists()
        || client_discovery_paths(client).iter().any(|candidate| candidate.exists());
    let identity = registration_identity_data(client, &path);
    let configured = identity.owned;
    let format = client_format(client);
    let descriptor = client_descriptor(client, &path, &marker, format);
    let status = match identity.state.as_str() {
        "invalid" => "invalid",
        "unknown" => "unknown",
        "aligned" if configured => "configured",
        "stale" if configured => "needs_configuration",
        _ if detected => "needs_configuration",
        _ => "missing",
    };
    let state = object(vec![
        ("client", descriptor),
        ("detected", Json::Bool(detected)),
        ("configured", Json::Bool(configured)),
        ("status", Json::Str(status.into())),
    ]);
    Ok((state, detected, configured))
}

fn registration_identity(client: &str) -> Json {
    let path = client_config_path(client, false).ok();
    let config_path = path.as_ref().map(|value| value.to_string_lossy().into_owned()).unwrap_or_default();
    if client == "grok_bot" {
        return object(vec![
            ("client", Json::Str(client.into())),
            ("config_path", Json::Str(config_path)),
            ("command", Json::Arr(Vec::new())),
            ("command_identity", Json::Str("unknown".into())),
            ("state", Json::Str("manual".into())),
            ("remediation", Json::Str("Grok Bot keeps connectors in its signed-in account. Add a custom MCP server named rea in the Bot chat; setup does not write the hosted account store.".into())),
        ]);
    }
    let data = path.as_ref().map_or_else(
        || RegistrationIdentity::missing(PathBuf::new()),
        |path| registration_identity_data(client, path),
    );
    let state = data.state.as_str();
    let identity = data.command_identity.as_str();
    let remediation = if state == "stale" {
        format!("The existing \"rea\" registration read from {config_path} has foreign ownership and was not changed. Review its launcher and manually rename or remove that registration before rerunning setup. A different installation path does not prove REA ownership.")
    } else if state == "invalid" {
        format!("The existing REA registration in {config_path} could not be inspected. Repair the client configuration before rerunning setup.")
    } else {
        "Run rea setup to refresh this registration, then restart the client.".into()
    };
    object(vec![
        ("client", Json::Str(client.into())),
        ("config_path", Json::Str(config_path)),
        ("command", data.command),
        ("command_identity", Json::Str(identity.into())),
        ("state", Json::Str(state.into())),
        ("remediation", Json::Str(remediation)),
    ])
}

struct RegistrationIdentity {
    state: String,
    command_identity: String,
    command: Json,
    owned: bool,
}

impl RegistrationIdentity {
    fn missing(_path: PathBuf) -> Self {
        Self {
            state: "missing".into(),
            command_identity: "unknown".into(),
            command: Json::Arr(Vec::new()),
            owned: false,
        }
    }
}

fn registration_identity_data(client: &str, path: &Path) -> RegistrationIdentity {
    if client == "grok_bot" {
        return RegistrationIdentity {
            state: "manual".into(),
            command_identity: "unknown".into(),
            command: Json::Arr(Vec::new()),
            owned: false,
        };
    }
    if !path.is_file() {
        return RegistrationIdentity::missing(path.to_path_buf());
    }
    let document = match read_client_registration(client, path) {
        Ok(document) => document,
        Err(_) => {
            return RegistrationIdentity {
                state: "invalid".into(),
                command_identity: "unknown".into(),
                command: Json::Arr(Vec::new()),
                owned: false,
            }
        }
    };
    let entry = document.get("entry").ok().cloned().unwrap_or(Json::Null);
    if matches!(entry, Json::Null) {
        return RegistrationIdentity::missing(path.to_path_buf());
    }
    let command_identity = if is_rea_registration(&entry) {
        "owned"
    } else if entry.get("command").ok().and_then(|value| value.text().ok()).is_some() {
        "foreign"
    } else {
        "unknown"
    };
    let command = registration_command_argv(&entry);
    let state = if command_identity == "owned" && registration_aligned(&entry) { "aligned" } else { "stale" };
    RegistrationIdentity {
        state: state.into(),
        command_identity: command_identity.into(),
        command,
        owned: command_identity == "owned",
    }
}

fn registration_command_argv(entry: &Json) -> Json {
    let mut values = Vec::<String>::new();
    if let Some(command) = entry.get("command").ok().and_then(|value| value.text().ok()) {
        values.push(command.to_owned());
    }
    if let Some(args) = entry.get("args").ok().and_then(|value| value.array().ok()) {
        for argument in args.iter().filter_map(|value| value.text().ok()) {
            values.push(argument.to_owned());
        }
    }
    let mut redact_next = false;
    for value in &mut values {
        if redact_next {
            *value = "<redacted>".into();
            redact_next = false;
            continue;
        }
        let lower = value.to_ascii_lowercase();
        if ["--token", "--api-key", "--password", "--secret", "--credential", "--access-key"].contains(&lower.as_str()) {
            redact_next = true;
        } else if ["token=", "api_key=", "apikey=", "password=", "secret=", "credential="].iter().any(|pattern| lower.contains(pattern)) {
            *value = "<redacted>".into();
        }
    }
    strings(&values)
}

fn registration_aligned(entry: &Json) -> bool {
    let Some(command) = entry.get("command").ok().and_then(|value| value.text().ok()) else { return false };
    let Some(expected) = std::env::current_exe().ok() else { return false };
    let actual = fs::canonicalize(command).unwrap_or_else(|_| PathBuf::from(command));
    let expected = fs::canonicalize(expected).unwrap_or_else(|_| std::env::current_exe().unwrap_or_default());
    let command_matches = if cfg!(windows) {
        actual.to_string_lossy().eq_ignore_ascii_case(&expected.to_string_lossy())
    } else {
        actual == expected
    };
    (command_matches
        && entry.get("args").ok().and_then(|value| value.array().ok()).is_some_and(|items| {
            items.len() == 1 && items[0].text().ok() == Some("mcp")
        })) || installed_npm_launcher_matches(entry)
}

fn installed_npm_launcher_matches(entry: &Json) -> bool {
    let Some(command) = entry.get("command").ok().and_then(|value| value.text().ok()) else { return false };
    let Some(args) = entry.get("args").ok().and_then(|value| value.array().ok()) else { return false };
    if args.len() != 2 || args[1].text().ok() != Some("mcp") { return false; }
    let executable = Path::new(command).file_name().and_then(|value| value.to_str()).unwrap_or("").to_ascii_lowercase();
    if !matches!(executable.as_str(), "node" | "node.exe") { return false; }
    let Some(script) = args[0].text().ok().map(PathBuf::from) else { return false };
    if !script.file_name().and_then(|value| value.to_str()).is_some_and(|name| name.eq_ignore_ascii_case("rea.mjs"))
        || !script.parent().and_then(Path::file_name).and_then(|value| value.to_str()).is_some_and(|name| name.eq_ignore_ascii_case("scripts"))
    { return false; }
    let Some(root) = script.parent().and_then(Path::parent) else { return false };
    if !root.file_name().and_then(|value| value.to_str()).is_some_and(|name| name.eq_ignore_ascii_case("rea-agents")) { return false; }
    let Ok(bytes) = fs::read(root.join("package.json")) else { return false };
    let Ok(text) = std::str::from_utf8(&bytes) else { return false };
    let Ok(manifest) = crate::parse(text) else { return false };
    manifest.get("name").ok().and_then(|value| value.text().ok()) == Some("rea-agents")
        && manifest.get("version").ok().and_then(|value| value.text().ok()) == Some(VERSION)
}

fn client_descriptor(client: &str, path: &Path, marker: &Path, format: &str) -> Json {
    let home = home_directory().unwrap_or_else(|| PathBuf::from("."));
    let mut fields = vec![
        ("name", Json::Str(client.into())),
        ("registrationProfile", registration_profile(client)),
        ("displayName", Json::Str(client_display_name(client).into())),
        ("configPath", Json::Str(path.to_string_lossy().into_owned())),
    ];
    match client {
        "claude_desktop" => fields.push(("quitBeforeSetup", Json::Bool(true))),
        "gemini_cli" => fields.push(("geminiSettings", gemini_settings(&home))),
        "opencode" => fields.push(("configPaths", strings(&client_config_paths(client)))),
        "zcode" => fields.push(("zcodeFallbackPath", Json::Str(home.join(".agents").join("mcp.json").to_string_lossy().into_owned()))),
        "junie" => fields.push(("junieSettings", object(vec![("userConfigPath", Json::Str(home.join(".junie").join("config.json").to_string_lossy().into_owned()))]))),
        "goose" => fields.push(("configPaths", strings(&client_config_paths(client)))),
        "kilo" => fields.push(("configPaths", strings(&client_config_paths(client)))),
        _ => {}
    }
    fields.push(("markerPath", Json::Str(marker.to_string_lossy().into_owned())));
    match client {
        "gemini_cli" | "zcode" | "kilo" => fields.push(("discoveryPaths", path_strings(&client_discovery_paths(client)))),
        "freebuff" => {
            fields.push(("discoveryPaths", path_strings(&client_discovery_paths(client))));
            fields.push(("sharedRegistration", Json::Bool(true)));
        }
        "goose" => fields.push(("readOnlyLowerLayers", Json::Bool(true))),
        "mcporter" => fields.push(("registrationApplicability", Json::Bool(true))),
        "fx" => fields.push(("privateProfile", object(vec![("home", Json::Str(home.to_string_lossy().into_owned()))]))),
        _ => {}
    }
    fields.push(("format", Json::Str(format.into())));
    Json::Obj(fields.into_iter().fold(JsonObject::new(), |mut target, (key, value)| {
        target.insert(key.into(), value);
        target
    }))
}

fn registration_profile(client: &str) -> Json {
    let connection = match client {
        "claude_code" | "cursor" | "freebuff" | "droid" | "kiro" | "zcode" =>
            r#"{"kind":"flat","fields":["type","url"],"stdio":[{"kind":"optional-enum","field":"type","values":["stdio"]},{"kind":"present","field":"url"}]}"#,
        "claude_desktop" =>
            r#"{"kind":"flat","fields":["type"],"stdio":[{"kind":"optional-enum","field":"type","values":["stdio"]}]}"#,
        "codex" | "grok_build" =>
            r#"{"kind":"flat","fields":["url"],"stdio":[{"kind":"non-nullish","field":"url"}]}"#,
        "devin" =>
            r#"{"kind":"flat","fields":["url","transport"],"stdio":[{"kind":"optional-enum","field":"transport","values":["stdio"]},{"kind":"present","field":"url"}]}"#,
        "goose" =>
            r#"{"kind":"flat","fields":["uri"],"stdio":[{"kind":"required-enum","field":"type","values":["stdio"]}]}"#,
        "zed" | "junie" | "amp" | "lm_studio" | "trae" =>
            r#"{"kind":"flat","fields":["url"],"stdio":[{"kind":"present","field":"url"}]}"#,
        "fx" =>
            r#"{"kind":"flat","fields":["url","args"],"stdio":[{"kind":"optional-enum","field":"type","values":["local","stdio"]},{"kind":"all","conditions":[{"kind":"missing","field":"type"},{"kind":"present","field":"url"}]}]}"#,
        "opencode" | "kilo" =>
            r#"{"kind":"flat","fields":["url"],"stdio":[{"kind":"required-enum","field":"type","values":["local"]}]}"#,
        "workbuddy" =>
            r#"{"kind":"stdio-only","documentedFields":["env"]}"#,
        "codebuddy" =>
            r#"{"kind":"stdio-only","documentedFields":["env","type"]}"#,
        "dsh" =>
            r#"{"kind":"flat","fields":["url"],"stdio":[{"kind":"required-enum","field":"transport","values":["stdio"]}]}"#,
        "mastracode" =>
            r#"{"kind":"flat","fields":["url"],"stdio":[{"kind":"string","field":"url"}]}"#,
        "mcporter" =>
            r#"{"kind":"flat","fields":["baseUrl","base_url","url","serverUrl","server_url","executable"],"stdio":[{"kind":"invalid-string","field":"baseUrl"},{"kind":"invalid-string","field":"base_url"},{"kind":"invalid-string","field":"url"},{"kind":"invalid-string","field":"serverUrl"},{"kind":"invalid-string","field":"server_url"},{"kind":"truthy","field":"baseUrl"},{"kind":"all","conditions":[{"kind":"nullish","field":"baseUrl"},{"kind":"truthy","field":"base_url"}]},{"kind":"all","conditions":[{"kind":"nullish","field":"baseUrl"},{"kind":"nullish","field":"base_url"},{"kind":"truthy","field":"url"}]},{"kind":"all","conditions":[{"kind":"nullish","field":"baseUrl"},{"kind":"nullish","field":"base_url"},{"kind":"nullish","field":"url"},{"kind":"truthy","field":"serverUrl"}]},{"kind":"all","conditions":[{"kind":"nullish","field":"baseUrl"},{"kind":"nullish","field":"base_url"},{"kind":"nullish","field":"url"},{"kind":"nullish","field":"serverUrl"},{"kind":"truthy","field":"server_url"}]}]}"#,
        "qoder" =>
            r#"{"kind":"flat","fields":["type","url","qoder_url","tcp"],"stdio":[{"kind":"optional-enum","field":"type","values":["stdio"]},{"kind":"present","field":"url"},{"kind":"present","field":"qoder_url"},{"kind":"present","field":"tcp"}]}"#,
        "qwen_code" =>
            r#"{"kind":"flat","fields":["type","httpUrl","url"],"stdio":[{"kind":"truthy","field":"httpUrl"},{"kind":"truthy","field":"url"},{"kind":"equals","field":"type","value":"sdk"}]}"#,
        "gemini_cli" =>
            r#"{"kind":"flat","fields":["type","url","httpUrl"],"stdio":[{"kind":"truthy","field":"httpUrl"},{"kind":"truthy","field":"url"}]}"#,
        "commandcode" =>
            r#"{"kind":"commandcode"}"#,
        "copilot_cli" =>
            r#"{"kind":"flat","fields":["url"],"stdio":[{"kind":"optional-enum","field":"type","values":["stdio","local"]},{"kind":"present","field":"url"}]}"#,
        "windsurf" | "antigravity" =>
            r#"{"kind":"flat","fields":["serverUrl","url"],"stdio":[{"kind":"present","field":"serverUrl"},{"kind":"present","field":"url"}]}"#,
        "kimi" =>
            r#"{"kind":"flat","fields":["type","url","transport"],"stdio":[{"kind":"optional-enum","field":"type","values":["stdio"]},{"kind":"optional-enum","field":"transport","values":["stdio"]},{"kind":"present","field":"url"}]}"#,
        "hermes" =>
            r#"{"kind":"flat","fields":["url","transport"],"stdio":[{"kind":"optional-enum","field":"transport","values":["stdio"]},{"kind":"present","field":"url"}]}"#,
        "vscode" =>
            r#"{"kind":"flat","fields":["url","transport"],"stdio":[{"kind":"required-enum","field":"type","values":["stdio"]},{"kind":"optional-enum","field":"transport","values":["stdio"]},{"kind":"present","field":"url"}]}"#,
        "pi" =>
            r#"{"kind":"flat","fields":["url"],"stdio":[{"kind":"optional-enum","field":"type","values":["stdio"]},{"kind":"all","conditions":[{"kind":"missing","field":"type"},{"kind":"string","field":"url"}]}]}"#,
        "omp" =>
            r#"{"kind":"flat","fields":["url"],"stdio":[{"kind":"optional-enum","field":"type","values":["stdio"]}]}"#,
        "grok_bot" =>
            r#"{"kind":"unavailable","reason":"Grok Bot has no supported configuration writer. Configure its MCP connection manually."}"#,
        "cline" | "cline_vscode" | "cline_vscode_insiders" | "cline_vscodium" | "cline_cursor" | "cline_windsurf" =>
            r#"{"kind":"cline"}"#,
        _ => r#"{"kind":"stdio-only","documentedFields":[]}"#,
    };
    let connection = crate::parse(connection).unwrap_or(Json::Null);
    object(vec![
        ("nativeClient", Json::Str(client.into())),
        ("connection", connection),
    ])
}

fn gemini_settings(home: &Path) -> Json {
    let program_data = std::env::var_os("PROGRAMDATA").map(PathBuf::from).unwrap_or_else(|| {
        if cfg!(windows) { PathBuf::from(r"C:\ProgramData") } else { PathBuf::from("/etc") }
    });
    let settings_root = if cfg!(windows) {
        program_data.join("gemini-cli")
    } else {
        program_data.join("gemini-cli")
    };
    object(vec![
        ("systemPath", Json::Str(settings_root.join("settings.json").to_string_lossy().into_owned())),
        ("defaultsPath", Json::Str(settings_root.join("system-defaults.json").to_string_lossy().into_owned())),
        ("workspaceDirectory", Json::Str(std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).to_string_lossy().into_owned())),
        ("trustedFoldersPath", Json::Str(home.join(".gemini").join("trustedFolders.json").to_string_lossy().into_owned())),
        ("platform", Json::Str(platform_name().into())),
    ])
}

fn client_config_paths(client: &str) -> Vec<String> {
    let home = home_directory().unwrap_or_else(|| PathBuf::from("."));
    let config = config_home(&home);
    let appdata = application_data(&home);
    match client {
        "opencode" => ["config.json", "opencode.json", "opencode.jsonc"].iter()
            .map(|name| config.join("opencode").join(name).to_string_lossy().into_owned()).collect(),
        "goose" => {
            let system = std::env::var_os("PROGRAMDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
            vec![
                system.join("goose").join("config.yaml").to_string_lossy().into_owned(),
                appdata.join("Block").join("goose").join("config").join("config.yaml").to_string_lossy().into_owned(),
            ]
        }
        "kilo" => vec![config.join("kilo").join("kilo.json").to_string_lossy().into_owned()],
        _ => Vec::new(),
    }
}

fn client_discovery_paths(client: &str) -> Vec<PathBuf> {
    let home = home_directory().unwrap_or_else(|| PathBuf::from("."));
    let config = config_home(&home);
    let appdata = application_data(&home);
    match client {
        "gemini_cli" => {
            vec![
                home.join(".gemini").join("settings.json"),
                home.join(".gemini").join("trustedFolders.json"),
                home.join(".gemini").join("tmp"),
            ]
        }
        "zcode" => vec![home.join(".zcode").join("cli")],
        "freebuff" => vec![config.join("freebuff-desktop")],
        "kilo" => vec![
            config.join("kilo"),
            home.join(".kilocode"),
            home.join(".kilo"),
            appdata.join("Code").join("User").join("globalStorage").join("kilocode.kilo-code"),
        ],
        _ => Vec::new(),
    }
}

const EXPECTED_SKILL_VERSION: &str = "63";

fn skill_destination() -> Option<PathBuf> {
    home_directory().map(|home| home.join(".agents").join("skills").join("reverse-engineer-anything"))
}

fn skill_identity() -> Json {
    let Some(destination) = skill_destination() else {
        return object(vec![
            ("installed_version", Json::Null),
            ("installed_tool_count", Json::Null),
            ("state", Json::Str("missing".into())),
            ("remediation", Json::Str("A user home directory is unavailable; run rea setup from a user account.".into())),
        ]);
    };
    let manifest = destination.join("SKILL.md");
    let (version, tool_count) = skill_manifest_identity(&manifest);
    let state = if version.as_deref() == Some(EXPECTED_SKILL_VERSION)
        && tool_count == Some(crate::mcp_server::catalog_tool_count())
    {
        "aligned"
    } else if manifest.is_file() {
        "stale"
    } else {
        "missing"
    };
    let mut fields = vec![
        ("installed_version", version.map_or(Json::Null, Json::Str)),
        ("installed_tool_count", tool_count.map_or(Json::Null, |value| Json::Num(value.to_string()))),
        ("state", Json::Str(state.into())),
    ];
    if state != "aligned" {
        fields.push(("remediation", Json::Str("Run rea setup to update the installed REA skill.".into())));
    }
    object(fields)
}

fn skill_manifest_identity(path: &Path) -> (Option<String>, Option<usize>) {
    let Ok(contents) = fs::read_to_string(path) else { return (None, None) };
    let mut delimiters = 0usize;
    let mut in_metadata = false;
    let mut version = None;
    let mut tool_count = None;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed == "---" {
            delimiters += 1;
            if delimiters >= 2 { break; }
            continue;
        }
        if delimiters != 1 { continue; }
        if trimmed == "metadata:" {
            in_metadata = true;
            continue;
        }
        if line.starts_with(' ') && in_metadata {
            if let Some(value) = trimmed.strip_prefix("version:") {
                version = parse_config_scalar(value);
            } else if let Some(value) = trimmed.strip_prefix("tool_count:") {
                tool_count = value.trim().parse::<usize>().ok();
            }
        } else if !line.starts_with(' ') {
            in_metadata = false;
        }
    }
    (version, tool_count)
}

fn find_skill_source() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(source) = std::env::var_os("REA_SKILL_SOURCE").map(PathBuf::from) {
        candidates.push(source);
    }
    if let Some(root) = std::env::var_os("REA_PACKAGE_ROOT").map(PathBuf::from) {
        candidates.push(root.join("skills").join("reverse-engineer-anything"));
        candidates.push(root);
    }
    for root in [std::env::current_exe().ok().and_then(|path| path.parent().map(Path::to_path_buf)),
                 std::env::current_dir().ok()] {
        if let Some(root) = root {
            candidates.push(root.join("skills").join("reverse-engineer-anything"));
            candidates.push(root.join("..").join("skills").join("reverse-engineer-anything"));
        }
    }
    if let Some(home) = home_directory() {
        let local = local_application_data(&home);
        candidates.push(local.join("rea-runtime").join("npm-global").join("node_modules").join("rea-agents").join("skills").join("reverse-engineer-anything"));
        candidates.push(home.join(".npm-global").join("lib").join("node_modules").join("rea-agents").join("skills").join("reverse-engineer-anything"));
        candidates.push(home.join(".local").join("share").join("npm").join("node_modules").join("rea-agents").join("skills").join("reverse-engineer-anything"));
    }
    if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
        candidates.push(appdata.join("npm").join("node_modules").join("rea-agents").join("skills").join("reverse-engineer-anything"));
    }
    candidates.into_iter().find(|candidate| candidate.join("SKILL.md").is_file())
}

fn install_skill_payload() -> Result<(&'static str, PathBuf), String> {
    let source = find_skill_source().ok_or_else(|| "The bundled REA skill tree could not be located. Set REA_PACKAGE_ROOT to the installed REA package directory.".to_owned())?;
    let (version, tool_count) = skill_manifest_identity(&source.join("SKILL.md"));
    let catalog_tool_count = crate::mcp_server::catalog_tool_count();
    if version.as_deref() != Some(EXPECTED_SKILL_VERSION) || tool_count != Some(catalog_tool_count) {
        return Err(format!("The bundled REA skill identity is not version {EXPECTED_SKILL_VERSION} with the catalog's {catalog_tool_count} tools."));
    }
    let destination = skill_destination().ok_or("A user home directory is unavailable.")?;
    if skill_tree_matches(&source, &destination)? {
        return Ok(("unchanged", destination));
    }
    let parent = destination.parent().ok_or("The REA skill destination has no parent directory.")?;
    fs::create_dir_all(parent).map_err(|error| format!("Cannot create skill directory {}: {error}", parent.display()))?;
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_nanos();
    let name = destination.file_name().and_then(|value| value.to_str()).unwrap_or("reverse-engineer-anything");
    let stage = parent.join(format!(".{name}.rea-stage-{}-{nonce}", std::process::id()));
    let backup = parent.join(format!(".{name}.rea-backup-{}-{nonce}", std::process::id()));
    if let Err(error) = copy_skill_tree(&source, &stage) {
        let _ = fs::remove_dir_all(&stage);
        return Err(error);
    }
    let had_destination = fs::symlink_metadata(&destination).is_ok();
    if had_destination {
        let metadata = fs::symlink_metadata(&destination).map_err(|error| format!("Cannot inspect existing skill {}: {error}", destination.display()))?;
        if metadata.file_type().is_symlink() {
            let _ = fs::remove_dir_all(&stage);
            return Err(format!("The existing skill destination {} is a symbolic link and was left unchanged.", destination.display()));
        }
        if let Err(error) = fs::rename(&destination, &backup) {
            let _ = fs::remove_dir_all(&stage);
            return Err(format!("Cannot preserve the existing skill at {}: {error}", backup.display()));
        }
    }
    if let Err(error) = fs::rename(&stage, &destination) {
        let restore = if had_destination {
            fs::rename(&backup, &destination).err().map(|restore| format!(" Restoring the previous skill also failed: {restore}."))
        } else {
            None
        };
        let _ = fs::remove_dir_all(&stage);
        return Err(format!("Cannot publish the bundled skill at {}: {error}.{}", destination.display(), restore.unwrap_or_default()));
    }
    Ok(("installed", destination))
}

fn skill_tree_matches(source: &Path, destination: &Path) -> Result<bool, String> {
    let source_meta = match fs::symlink_metadata(source) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => metadata,
        _ => return Ok(false),
    };
    let destination_meta = match fs::symlink_metadata(destination) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => metadata,
        _ => return Ok(false),
    };
    let _ = (source_meta, destination_meta);
    let mut source_entries = fs::read_dir(source).map_err(|error| format!("Cannot read bundled skill {}: {error}", source.display()))?
        .map(|item| item.map(|entry| entry.file_name()).map_err(|error| error.to_string())).collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("Cannot enumerate bundled skill {}: {error}", source.display()))?;
    let mut destination_entries = fs::read_dir(destination).map_err(|error| format!("Cannot read installed skill {}: {error}", destination.display()))?
        .map(|item| item.map(|entry| entry.file_name()).map_err(|error| error.to_string())).collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("Cannot enumerate installed skill {}: {error}", destination.display()))?;
    source_entries.sort();
    destination_entries.sort();
    if source_entries != destination_entries {
        return Ok(false);
    }
    for name in source_entries {
        let from = source.join(&name);
        let to = destination.join(&name);
        let from_meta = fs::symlink_metadata(&from).map_err(|error| format!("Cannot inspect bundled skill path {}: {error}", from.display()))?;
        let to_meta = match fs::symlink_metadata(&to) {
            Ok(metadata) => metadata,
            Err(_) => return Ok(false),
        };
        if from_meta.file_type().is_symlink() || to_meta.file_type().is_symlink() {
            return Ok(false);
        }
        if from_meta.is_dir() != to_meta.is_dir() || from_meta.is_file() != to_meta.is_file() {
            return Ok(false);
        }
        if from_meta.is_dir() {
            if !skill_tree_matches(&from, &to)? { return Ok(false); }
        } else if from_meta.is_file() && fs::read(&from).ok() != fs::read(&to).ok() {
            return Ok(false);
        }
    }
    Ok(true)
}

fn copy_skill_tree(source: &Path, destination: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(source).map_err(|error| format!("Cannot inspect bundled skill {}: {error}", source.display()))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!("The bundled skill source {} is not a real directory.", source.display()));
    }
    fs::create_dir(destination).map_err(|error| format!("Cannot create skill stage {}: {error}", destination.display()))?;
    for item in fs::read_dir(source).map_err(|error| format!("Cannot enumerate bundled skill {}: {error}", source.display()))? {
        let item = item.map_err(|error| format!("Cannot enumerate bundled skill {}: {error}", source.display()))?;
        let from = item.path();
        let to = destination.join(item.file_name());
        let metadata = fs::symlink_metadata(&from).map_err(|error| format!("Cannot inspect bundled skill file {}: {error}", from.display()))?;
        if metadata.file_type().is_symlink() {
            return Err(format!("The bundled skill contains a symbolic link at {}.", from.display()));
        }
        if metadata.is_dir() {
            copy_skill_tree(&from, &to)?;
        } else if metadata.is_file() {
            fs::copy(&from, &to).map_err(|error| format!("Cannot copy bundled skill file {}: {error}", from.display()))?;
        } else {
            return Err(format!("The bundled skill contains an unsupported file at {}.", from.display()));
        }
    }
    Ok(())
}

fn doctor_checks() -> (Json, Vec<Json>) {
    let home = home_directory().unwrap_or_else(|| PathBuf::from("."));
    let Some(path) = launcher_candidates(&home).into_iter().find(|path| path.is_file() && is_executable_path(path)) else {
        return (
            detailed_check(
                "hopper", false, Some("not_configured"),
                ANALYST_SUPPLIED_CONTRACT.into(),
                Some(ENGINE_BUILD_HANDOFF_REMEDIATION),
                "missing_analysis_engine",
            ),
            Vec::new(),
        );
    };
    let mut runtime_checks = Vec::new();
    #[cfg(target_os = "linux")]
    {
        runtime_checks.push(demo_runtime_check(&path));
    }
    (check("hopper", true, "healthy", &path.to_string_lossy()), runtime_checks)
}

#[cfg(target_os = "linux")]
fn private_display_cookie_secret(length: usize) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut file = std::fs::File::open("/dev/urandom")?;
    let mut secret = vec![0u8; length];
    file.read_exact(&mut secret)?;
    Ok(secret)
}

#[cfg(target_os = "linux")]
fn select_free_display_number() -> Option<u32> {
    for number in 0u32..1024 {
        let socket = format!("/tmp/.X11-unix/X{number}");
        let lock = format!("/tmp/.X{number}-lock");
        if Path::new(&socket).exists() || Path::new(&lock).exists() {
            continue;
        }
        return Some(number);
    }
    None
}

#[cfg(target_os = "linux")]
fn private_xvfb_accepting(display_number: u32) -> bool {
    use std::os::unix::net::UnixStream;
    let path = format!("/tmp/.X11-unix/X{display_number}");
    if UnixStream::connect(&path).is_ok() {
        return true;
    }
    use std::os::linux::net::SocketAddrExt;
    match std::os::unix::net::SocketAddr::from_abstract_name(path.as_bytes()) {
        Ok(address) => UnixStream::connect_addr(&address).is_ok(),
        Err(_) => false,
    }
}

#[cfg(target_os = "linux")]
fn wait_for_private_xvfb(display_number: u32, xvfb: &mut std::process::Child) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = xvfb
            .try_wait()
            .map_err(|error| format!("Cannot inspect the private Xvfb display server: {error}"))?
        {
            return Err(format!(
                "The private Xvfb display server exited with status {} before it accepted connections.",
                status.code().map_or_else(|| "unknown".into(), |code| code.to_string())
            ));
        }
        if private_xvfb_accepting(display_number) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("The private Xvfb display server did not accept connections within ten seconds.".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(target_os = "linux")]
fn push_xauth_field(entry: &mut Vec<u8>, field: &[u8]) {
    entry.extend_from_slice(&(field.len() as u16).to_be_bytes());
    entry.extend_from_slice(field);
}

#[cfg(target_os = "linux")]
fn write_private_xauthority(path: &Path, display_number: u32, hostname: &str, secret: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let number = display_number.to_string();
    let mut entry = Vec::new();
    // FamilyLocal (256), the local hostname, the ASCII screen number, and the
    // MIT-MAGIC-COOKIE-1 secret: the exact binary layout that x11_client::cookie()
    // and Xvfb's -auth reader both parse. REA writes it itself now that it owns the
    // display, so the xauth program is no longer a prerequisite.
    entry.extend_from_slice(&256u16.to_be_bytes());
    push_xauth_field(&mut entry, hostname.as_bytes());
    push_xauth_field(&mut entry, number.as_bytes());
    push_xauth_field(&mut entry, b"MIT-MAGIC-COOKIE-1");
    push_xauth_field(&mut entry, secret);
    let mut file = OpenOptions::new().write(true).create(true).truncate(true).open(path)?;
    file.write_all(&entry)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn write_private_session_file(path: &Path, display_name: &str, authority_path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut file = OpenOptions::new().write(true).create(true).truncate(true).open(path)?;
    file.write_all(format!("{display_name}\n{}\n", authority_path.display()).as_bytes())?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn display_probe(path: &Path, private_home: &Path) -> Result<String, String> {
    use std::ffi::CString;
    use std::os::unix::process::CommandExt;

    let session_file = private_home.join("x11-session");
    let authority_file = private_home.join("x11-authority");
    let started = Instant::now();

    // REA owns the whole launch chain that `timeout + xvfb-run + sh -c` used to run:
    // it picks the display number, mints the MIT-MAGIC-COOKIE-1 secret, writes the
    // authority file, starts Xvfb with -auth, writes the two-line session file, and
    // execs the Hopper binary directly with DISPLAY and XAUTHORITY already in its
    // environment. Xvfb itself remains an installed prerequisite.
    let secret = private_display_cookie_secret(16)
        .map_err(|error| format!("Cannot read the private X11 authorization secret: {error}"))?;
    let display_number = select_free_display_number()
        .ok_or_else(|| "No free private X display number is available.".to_owned())?;
    let display_name = format!(":{display_number}");
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap_or_default()
        .trim()
        .to_owned();
    write_private_xauthority(&authority_file, display_number, &hostname, &secret)
        .map_err(|error| format!("Cannot write the private X11 authorization file: {error}"))?;

    let mut xvfb = ProcessCommand::new("Xvfb")
        .arg(&display_name)
        .arg("-screen")
        .arg("0")
        .arg("1280x1024x24")
        .arg("-nolisten")
        .arg("tcp")
        .arg("-auth")
        .arg(&authority_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|error| format!("Cannot start the private Xvfb display server: {error}"))?;

    if let Err(error) = wait_for_private_xvfb(display_number, &mut xvfb) {
        stop_probe_process(&mut xvfb);
        return Err(error);
    }

    write_private_session_file(&session_file, &display_name, &authority_file).map_err(|error| {
        stop_probe_process(&mut xvfb);
        format!("Cannot write the private Xvfb session file: {error}")
    })?;

    let mut process = ProcessCommand::new(path)
        .env("DISPLAY", &display_name)
        .env("XAUTHORITY", &authority_file)
        .env("HOME", private_home)
        .env("XDG_CONFIG_HOME", private_home.join("config"))
        .env("XDG_CACHE_HOME", private_home.join("cache"))
        .env("XDG_DATA_HOME", private_home.join("data"))
        .env("GDK_BACKEND", "x11")
        .env("QT_QPA_PLATFORM", "xcb")
        .env("XDG_SESSION_TYPE", "x11")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WAYLAND_SOCKET")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|error| {
            stop_probe_process(&mut xvfb);
            format!("Cannot start Hopper on a private Xvfb display: {error}")
        })?;

    let mut display: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut root = 0;
    let mut authority_guard = None;
    let probe = (|| {
        let dialog_deadline = Instant::now() + Duration::from_secs(10);
        let mut window_observed = false;
        let mut deadline_sent = false;
        let mut kill_sent = false;
        loop {
            // Rust replacement for `timeout --signal=TERM --kill-after=1s 12s`: at
            // twelve seconds send TERM to both child process groups and, one second
            // later, KILL anything still alive. The probe's own try_wait loop below
            // keeps supervising both children after that.
            let elapsed = started.elapsed();
            if elapsed >= Duration::from_secs(13) && !kill_sent {
                kill_sent = true;
                x11_client::force_terminate_process_group(process.id());
                x11_client::force_terminate_process_group(xvfb.id());
            } else if elapsed >= Duration::from_secs(12) && !deadline_sent {
                deadline_sent = true;
                x11_client::terminate_process_group(process.id());
                x11_client::terminate_process_group(xvfb.id());
            }

            if let Some(status) = process
                .try_wait()
                .map_err(|error| format!("Cannot inspect the private Hopper probe process: {error}"))?
            {
                return Err(format!(
                    "Hopper's private Xvfb probe exited with status {} before its Registration demo dialog appeared.",
                    status.code().map_or_else(|| "unknown".into(), |code| code.to_string())
                ));
            }

            if let Some(status) = xvfb
                .try_wait()
                .map_err(|error| format!("Cannot inspect the private Xvfb display server: {error}"))?
            {
                return Err(format!(
                    "The private Xvfb display server exited with status {} during the Hopper probe.",
                    status.code().map_or_else(|| "unknown".into(), |code| code.to_string())
                ));
            }

            if display.is_null() {
                match fs::read_to_string(&session_file) {
                    Ok(session) => {
                        let fields = session.lines().collect::<Vec<_>>();
                        if fields.len() != 2 || !fields[0].starts_with(':') || fields[1].is_empty() {
                            return Err("The private Xvfb launcher returned invalid display authorization details.".into());
                        }
                        let authority = PathBuf::from(fields[1]);
                        if !authority.is_file() {
                            return Err("The private Xvfb authorization file is unavailable.".into());
                        }
                        authority_guard = Some(x11_client::XAuthorityGuard::set(&authority));
                        let display_name = CString::new(fields[0])
                            .map_err(|_| "The private Xvfb display name contains a NUL byte.".to_owned())?;
                        display = unsafe { x11_client::open_display(&display_name) };
                        if display.is_null() {
                            return Err("Cannot connect to Hopper's private Xvfb display.".into());
                        }
                        let dimensions = unsafe { x11_client::dimensions(display) };
                        if dimensions != (1280, 1024) {
                            return Err(format!(
                                "The private Hopper display has unexpected geometry {}x{}.",
                                dimensions.0, dimensions.1
                            ));
                        }
                        if !unsafe { x11_client::supports_xtest(display) } {
                            return Err("The private Xvfb display does not provide XTEST mouse input.".into());
                        }
                        root = unsafe { x11_client::root_window(display) };
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(format!("Cannot read private Xvfb session details: {error}")),
                }
            }

            if !display.is_null() {
                let windows = unsafe { x11_client::mapped_windows(display, root) };
                window_observed |= unsafe { x11_client::window_seen(display, &windows) };
                if let Some(dialog) = unsafe { x11_client::registration_dialog(display, &windows) } {
                    unsafe { x11_client::click_demo_control(display, root, dialog)?; }
                    let startup_deadline = started + Duration::from_secs(3);
                    if let Some(status) = process.try_wait().map_err(|error| {
                        format!("Cannot inspect Hopper after selecting its demo control: {error}")
                    })? {
                        if status.success() {
                            return Ok("Hopper's Registration dialog was found on the private Xvfb display and its demo control was selected; Hopper then exited cleanly.".into());
                        }
                        return Err(format!(
                            "Hopper exited with status {} after its demo control was selected.",
                            status.code().map_or_else(|| "unknown".into(), |code| code.to_string())
                        ));
                    }
                    while Instant::now() < startup_deadline {
                        if let Some(status) = process.try_wait().map_err(|error| {
                            format!("Cannot inspect Hopper after selecting its demo control: {error}")
                        })? {
                            if status.success() {
                                return Ok("Hopper's Registration dialog was found on the private Xvfb display and its demo control was selected; Hopper then exited cleanly.".into());
                            }
                            return Err(format!(
                                "Hopper exited with status {} after its demo control was selected.",
                                status.code().map_or_else(|| "unknown".into(), |code| code.to_string())
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    if let Some(status) = process.try_wait().map_err(|error| {
                        format!("Cannot inspect Hopper after its startup liveness interval: {error}")
                    })? {
                        if status.success() {
                            return Ok("Hopper's Registration dialog was found on the private Xvfb display and its demo control was selected; Hopper then exited cleanly.".into());
                        }
                        return Err(format!(
                            "Hopper exited with status {} after its demo control was selected.",
                            status.code().map_or_else(|| "unknown".into(), |code| code.to_string())
                        ));
                    }
                    return Ok("Hopper's Registration dialog was found on the private Xvfb display and its demo control was selected; Hopper remained alive through the three-second startup probe.".into());
                }
            }

            if Instant::now() >= dialog_deadline {
                return Err(if window_observed {
                    "Hopper opened on the private Xvfb display but did not present a supported Registration demo dialog.".into()
                } else {
                    "Hopper did not present its Registration demo dialog on the private Xvfb display.".into()
                });
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    })();

    if !display.is_null() {
        unsafe { x11_client::close_display(display); }
    }
    drop(authority_guard);
    stop_probe_process(&mut process);
    stop_probe_process(&mut xvfb);
    probe
}

#[cfg(target_os = "linux")]
fn stop_probe_process(process: &mut std::process::Child) {
    if process.try_wait().ok().flatten().is_some() {
        return;
    }
    let process_id = process.id();
    x11_client::terminate_process_group(process_id);
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline {
        if process.try_wait().ok().flatten().is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    x11_client::force_terminate_process_group(process_id);
    let _ = process.wait();
}

#[cfg(target_os = "linux")]
fn shared_library_listing() -> (String, Option<String>) {
    match fs::read("/etc/ld.so.cache") {
        Ok(cache) => (ld_so_cache_listing(&cache), None),
        Err(cache_error) => {
            let mut lines = Vec::new();
            for directory in ["/lib", "/lib64", "/usr/lib", "/usr/lib64", "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu"] {
                if let Ok(entries) = fs::read_dir(directory) {
                    for entry in entries.flatten() {
                        let Ok(name) = entry.file_name().into_string() else { continue };
                        if name.starts_with("lib") && name.contains(".so") {
                            lines.push(format!("{name} => {directory}/{name}"));
                        }
                    }
                }
            }
            if lines.is_empty() {
                (String::new(), Some(format!("Cannot inspect the shared-library cache: {cache_error}")))
            } else {
                (lines.join("\n"), None)
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn ld_so_cache_listing(cache: &[u8]) -> String {
    let mut lines = Vec::new();
    let mut start = None;
    for (index, byte) in cache.iter().enumerate() {
        if byte.is_ascii_graphic() {
            if start.is_none() { start = Some(index); }
        } else if let Some(begin) = start.take() {
            if index - begin >= 4 {
                lines.push(String::from_utf8_lossy(&cache[begin..index]).into_owned());
            }
        }
    }
    if let Some(begin) = start {
        if cache.len() - begin >= 4 {
            lines.push(String::from_utf8_lossy(&cache[begin..]).into_owned());
        }
    }
    lines.join("\n")
}

#[cfg(target_os = "linux")]
fn demo_runtime_check(path: &Path) -> Json {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    let path_has = |name: &str| std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|directory| is_executable_path(&directory.join(name)))
    });
    let xvfb = path_has("Xvfb");
    let (library_listing, listing_error) = shared_library_listing();
    let x11 = library_listing.lines().any(|line| line.contains("libX11.so"));
    let xtst = library_listing.lines().any(|line| line.contains("libXtst.so"));
    let prerequisites = xvfb && x11 && xtst && listing_error.is_none();
    let mut missing = Vec::new();
    if !xvfb { missing.push("Xvfb"); }
    if !x11 { missing.push("libX11"); }
    if !xtst { missing.push("libXtst"); }
    if !prerequisites {
        let mut detail = format!("Missing headless Hopper demo prerequisites: {}.", missing.join(", "));
        if let Some(error) = listing_error { detail.push(' '); detail.push_str(&error); }
        return detailed_check("hopper-demo-runtime", false, Some("missing_dependency"), detail,
            Some("Install Xvfb, libX11, and libXtst, then rerun rea doctor --provider hopper."), "missing_dependency");
    }
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let private_home = crate::root_hygiene::runtime_scratch_root()
        .join(format!(".rea-hopper-doctor-{}-{nonce}", std::process::id()));
    if let Err(error) = fs::create_dir_all(&private_home) {
        return detailed_check("hopper-demo-runtime", false, Some("runtime_failure"),
            format!("Cannot create an isolated home for the headless Hopper probe: {error}"),
            Some("Make the scratch location writable, then rerun rea doctor --provider hopper."), "runtime_failure");
    }
    #[cfg(unix)]
    if let Err(error) = fs::set_permissions(&private_home, fs::Permissions::from_mode(0o700)) {
        let cleanup = fs::remove_dir_all(&private_home);
        return detailed_check("hopper-demo-runtime", false, Some("runtime_failure"),
            format!("Cannot restrict the isolated Hopper probe home permissions: {error}{}", cleanup.err().map_or_else(String::new, |error| format!("; cleanup failed: {error}"))),
            Some("Make the scratch location writable, then rerun rea doctor --provider hopper."), "runtime_failure");
    }
    let outcome = display_probe(path, &private_home);
    let cleanup = fs::remove_dir_all(&private_home);
    match (outcome, cleanup) {
        (Ok(detail), Ok(())) => detailed_check("hopper-demo-runtime", true, None, detail, None, "healthy"),
        (Err(error), Ok(())) => detailed_check("hopper-demo-runtime", false, Some("runtime_failure"),
            format!("The private Xvfb Hopper demo-dialog probe failed: {error}"),
            Some("Check that Xvfb, libX11, and libXtst are available, then rerun rea doctor --provider hopper."), "runtime_failure"),
        (outcome, Err(cleanup_error)) => {
            let outcome = match outcome {
                Ok(detail) => format!("probe succeeded ({detail})"),
                Err(error) => format!("probe failed ({error})"),
            };
            detailed_check("hopper-demo-runtime", false, Some("cleanup_failed"),
            format!("The private Hopper demo-dialog probe did not complete cleanly and its isolated home {} could not be removed: {cleanup_error}; {outcome}.", private_home.display()),
            Some("Remove the reported isolated probe directory and rerun rea doctor --provider hopper."), "runtime_failure")
        }
    }
}

fn is_executable_path(path: &Path) -> bool {
    if !path.is_file() { return false; }
    #[cfg(windows)]
    {
        matches!(path.extension().and_then(|extension| extension.to_str()).map(str::to_ascii_lowercase).as_deref(), Some("exe" | "com" | "cmd" | "bat"))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0)
    }
}

fn read_client_registration(client: &str, path: &Path) -> Result<Json, String> {
    match client_format(client) {
        "json" | "claude_code" | "opencode" | "vscode" | "copilot_cli" | "commandcode" | "lm_studio" | "zed" | "amp" | "omp" | "pi" | "zcode" | "fx" | "kilo" | "mcporter" | "kimi" => {
            let document = read_registration(path)?;
            let entry = find_rea_entry(&document).cloned().unwrap_or(Json::Null);
            Ok(object(vec![("entry", entry)]))
        }
        "toml" | "grok" => read_toml_client_registration(path),
        "dsh" | "hermes" | "goose" => read_yaml_client_registration(path),
        _ => {
            Ok(object(vec![("entry", Json::Null)]))
        }
    }
}

fn read_toml_client_registration(path: &Path) -> Result<Json, String> {
    let contents = fs::read_to_string(path).map_err(|error| format!("Cannot read {}: {error}", path.display()))?;
    let mut in_rea = false;
    let mut found = false;
    let mut command = None;
    let mut args = Vec::new();
    for raw in contents.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            let section = line.trim_matches(|character| character == '[' || character == ']').replace(['"', '\''], "");
            let pieces = section.split('.').collect::<Vec<_>>();
            in_rea = pieces.len() >= 2
                && matches!(pieces[0], "mcp_servers" | "mcpServers" | "servers")
                && pieces.last() == Some(&"rea");
            found |= in_rea;
            continue;
        }
        if !in_rea {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        match key.trim() {
            "command" => command = parse_config_scalar(value.trim()),
            "args" => args = parse_config_string_array(value.trim()),
            _ => {}
        }
    }
    if !found {
        return Ok(object(vec![("entry", Json::Null)]));
    }
    let mut fields = Vec::new();
    if let Some(command) = command { fields.push(("command", Json::Str(command))); }
    fields.push(("args", Json::Arr(args.into_iter().map(Json::Str).collect())));
    Ok(object(vec![("entry", object(fields))]))
}

fn read_yaml_client_registration(path: &Path) -> Result<Json, String> {
    let contents = fs::read_to_string(path).map_err(|error| format!("Cannot read {}: {error}", path.display()))?;
    let mut in_servers = false;
    let mut in_rea = false;
    let mut in_args = false;
    let mut server_indent = 0usize;
    let mut rea_indent = 0usize;
    let mut command = None;
    let mut args = Vec::new();
    let mut found = false;
    for raw in contents.lines() {
        let without_comment = raw.split('#').next().unwrap_or("");
        let indent = without_comment.chars().take_while(|character| *character == ' ').count();
        let line = without_comment.trim();
        if line.is_empty() || line == "---" || line == "..." {
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim().trim_matches(['"', '\'']);
            let value = value.trim();
            if matches!(key, "mcpServers" | "mcp_servers" | "servers") && value.is_empty() {
                in_servers = true;
                in_rea = false;
                server_indent = indent;
                in_args = false;
                continue;
            }
            if in_servers && indent > server_indent && key == "rea" && value.is_empty() {
                in_rea = true;
                found = true;
                rea_indent = indent;
                in_args = false;
                continue;
            }
            if in_rea && indent <= rea_indent {
                in_rea = false;
                in_args = false;
            }
            if in_rea {
                match key {
                    "command" => command = parse_config_scalar(value),
                    "args" if value.is_empty() || value == "[]" => in_args = value.is_empty(),
                    _ if in_args && indent > rea_indent => {
                        if let Some(argument) = parse_config_scalar(line.strip_prefix("- ").unwrap_or(value)) {
                            args.push(argument);
                        }
                    }
                    _ => {}
                }
            }
        } else if in_rea && in_args && indent > rea_indent {
            if let Some(argument) = parse_config_scalar(line.strip_prefix("- ").unwrap_or(line)) {
                args.push(argument);
            }
        }
    }
    if !found {
        return Ok(object(vec![("entry", Json::Null)]));
    }
    let mut fields = Vec::new();
    if let Some(command) = command { fields.push(("command", Json::Str(command))); }
    fields.push(("args", Json::Arr(args.into_iter().map(Json::Str).collect())));
    Ok(object(vec![("entry", object(fields))]))
}

fn parse_config_scalar(value: &str) -> Option<String> {
    let value = value.trim().trim_end_matches(',');
    if value.is_empty() || matches!(value, "null" | "~") {
        return None;
    }
    if let Ok(Json::Str(value)) = crate::parse(value) {
        return Some(value);
    }
    Some(value.trim_matches(['"', '\'']).to_owned())
}

fn parse_config_string_array(value: &str) -> Vec<String> {
    if let Ok(Json::Arr(items)) = crate::parse(value) {
        return items.into_iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect();
    }
    Vec::new()
}

fn find_rea_entry(value: &Json) -> Option<&Json> {
    match value {
        Json::Obj(object) => {
            for (key, child) in object.iter_insertion_order() {
                if key == "rea" { return Some(child); }
                if let Some(found) = find_rea_entry(child) { return Some(found); }
            }
            None
        }
        Json::Arr(items) => items.iter().find_map(find_rea_entry),
        _ => None,
    }
}

fn client_marker_path(client: &str, config: &Path) -> PathBuf {
    if client == "grok_bot" { return config.to_path_buf(); }
    config.parent().map(Path::to_path_buf).unwrap_or_else(|| config.to_path_buf())
}

fn client_display_name(client: &str) -> &'static str {
    match client {
        "claude_code" => "Claude Code", "claude_desktop" => "Claude Desktop", "codex" => "Codex", "cursor" => "Cursor",
        "codebuddy" => "CodeBuddy", "cline" => "Cline CLI", "gemini_cli" => "Gemini CLI", "windsurf" => "Windsurf",
        "devin" => "Devin", "opencode" => "OpenCode", "antigravity" => "Antigravity", "copilot_cli" => "GitHub Copilot CLI",
        "commandcode" => "Command Code", "qwen_code" => "Qwen Code", "kimi" => "Kimi Code", "vscode" => "VS Code",
        "trae" => "Trae", "workbuddy" => "WorkBuddy", "lm_studio" => "LM Studio", "grok_build" => "Grok Build",
        "omp" => "OMP", "pi" => "Pi", "hermes" => "Hermes", "qoder" => "Qoder", "droid" => "Factory Droid",
        "zcode" => "ZCode", "dsh" => "DeepSeek Harness", "freebuff" => "FreeBuff", "cline_vscode" => "Cline VS Code extension",
        "cline_vscode_insiders" => "Cline in VS Code Insiders", "cline_vscodium" => "Cline in VSCodium", "cline_cursor" => "Cline in Cursor",
        "cline_windsurf" => "Cline in Windsurf", "kiro" => "Kiro", "mastracode" => "Mastra Code", "zed" => "Zed", "amp" => "Amp",
        "mcporter" => "MCPorter", "fx" => "fx", "junie" => "Junie", "goose" => "Goose", "kilo" => "Kilo Code", "grok_bot" => "Grok Bot",
        _ => "Unknown client",
    }
}

fn client_format(client: &str) -> &'static str {
    match client {
        "claude_code" => "claude_code",
        "codex" => "toml",
        "grok_build" => "grok",
        "dsh" => "dsh",
        "hermes" => "hermes",
        "goose" => "goose",
        "pi" => "pi",
        "copilot_cli" => "copilot_cli",
        "omp" => "omp",
        "opencode" => "opencode", "vscode" => "vscode", "commandcode" => "commandcode",
        "lm_studio" => "lm_studio", "zed" => "zed", "amp" => "amp", "zcode" => "zcode",
        "fx" => "fx", "kilo" => "kilo", "mcporter" => "mcporter", "grok_bot" => "unsupported", "kimi" => "kimi",
        _ => "json",
    }
}

fn application_data(home: &Path) -> PathBuf {
    std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| if cfg!(windows) { home.join("AppData").join("Roaming") } else { home.join(".config") })
}

fn local_application_data(home: &Path) -> PathBuf {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(|| if cfg!(windows) { home.join("AppData").join("Local") } else { home.join(".local").join("share") })
}

fn config_home(home: &Path) -> PathBuf { std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".config")) }

fn check(name: &str, okay: bool, classification: &str, detail: &str) -> Json {
    object(vec![
        ("name", Json::Str(name.into())),
        ("ok", Json::Bool(okay)),
        ("classification", Json::Str(classification.into())),
        ("detail", Json::Str(detail.into())),
    ])
}

fn detailed_check(name: &str, okay: bool, code: Option<&str>, detail: String, remediation: Option<&str>, classification: &str) -> Json {
    let classification = if okay { "healthy" } else { classification };
    object(vec![
        ("name", Json::Str(name.into())),
        ("ok", Json::Bool(okay)),
        ("code", code.map_or(Json::Null, |value| Json::Str(value.into()))),
        ("detail", Json::Str(detail)),
        ("remediation", remediation.map_or(Json::Null, |value| Json::Str(value.into()))),
        ("classification", Json::Str(classification.into())),
    ])
}

fn provider_inventory(ids: &[&str]) -> (Vec<Json>, Vec<Json>) {
    let mut inspections = Vec::new();
    let mut top_checks = Vec::new();
    for provider in ids {
        let (inspection, checks) = inspect_provider(provider);
        for (index, provider_check) in checks.iter().enumerate() {
            let name = value_text(provider_check, "name").unwrap_or_default();
            let top_name = match (*provider, name.as_str()) {
                ("ida", "registration") => "ida-registration".to_owned(),
                ("kuna", "installation") => "kuna-installation".to_owned(),
                (_, _) if index == 0 => (*provider).to_owned(),
                _ => format!("{provider}-{name}"),
            };
            let okay = matches!(provider_check.get("ok"), Ok(Json::Bool(true)));
            let class = value_text(provider_check, "classification").unwrap_or_else(|| if okay { "healthy".into() } else { "missing_analysis_engine".into() });
            let detail = value_text(provider_check, "detail").unwrap_or_default();
            top_checks.push(check(&top_name, okay, &class, &detail));
        }
        inspections.push(inspection);
    }
    (inspections, top_checks)
}

fn inspect_provider(provider: &str) -> (Json, Vec<Json>) {
    let mut checks = Vec::new();
    let mut configured = false;
    let mut version = Json::Null;
    match provider {
        "hopper" => {
            let home = home_directory().unwrap_or_else(|| PathBuf::from("."));
            let candidate = launcher_candidates(&home).into_iter().find(|path| is_executable_path(path));
            configured = candidate.is_some();
            checks.push(detailed_check("installation", configured, if configured { None } else { Some("not_configured") }, candidate.map_or_else(|| ANALYST_SUPPLIED_CONTRACT.into(), |path| path.to_string_lossy().into_owned()), (!configured).then_some(ENGINE_BUILD_HANDOFF_REMEDIATION), if configured { "healthy" } else { "missing_analysis_engine" }));
        }
        "ghidra" => {
            let home = home_directory().unwrap_or_else(|| PathBuf::from("."));
            let root = std::env::var_os("GHIDRA_INSTALL_DIR").or_else(|| std::env::var_os("GHIDRA_HOME")).map(PathBuf::from)
                .unwrap_or_else(|| local_application_data(&home).join("rea-runtime").join("ghidra_12.2_PUBLIC"));
            let properties = root.join("Ghidra").join("application.properties");
            configured = root.exists();
            let platform = std::env::consts::OS;
            let architecture_ok = !cfg!(windows) || std::env::consts::ARCH == "x86_64";
            let version_text = fs::read_to_string(&properties).ok().and_then(|contents| contents.lines().find_map(|line| line.strip_prefix("application.version=").map(str::to_owned)));
            version = version_text.clone().map_or(Json::Null, Json::Str);
            let headless = root.join("support").join(if cfg!(windows) { "analyzeHeadless.bat" } else { "analyzeHeadless" });
            let arch_dir = match (platform, std::env::consts::ARCH) { ("windows", "x86_64") => "win_x86_64", ("linux", "x86_64") => "linux_x86_64", ("linux", "aarch64") => "linux_aarch64", ("macos", "x86_64") => "mac_x86_64", ("macos", "aarch64") => "mac_arm_64", _ => "unknown" };
            let decompiler = [root.join("Ghidra/Features/Decompiler/os").join(arch_dir).join(if cfg!(windows) { "decompile.exe" } else { "decompile" }), root.join("Ghidra/Features/Decompiler/build/os").join(arch_dir).join(if cfg!(windows) { "decompile.exe" } else { "decompile" })].iter().find(|path| path.is_file()).cloned();
            let java_resolution = java_home_path(&home);
            let java = java_resolution.as_ref().map(|(_, root)| root.join("bin").join(java_binary_name()));
            let decompiler_available = decompiler.is_some();
            let decompiler_detail = decompiler.map_or_else(|| format!("Matching native decompiler for {platform}/{arch_dir} was not found"), |path| path.to_string_lossy().into_owned());
            let java_available = java.as_ref().is_some_and(|path| path.is_file()) && architecture_ok;
            let java_detail = match &java_resolution {
                Some((link, root)) => format!("{} (found via {})", root.join("bin").join(java_binary_name()).to_string_lossy(), link),
                None => "No Java runtime found. Set REA_JAVA_HOME or JAVA_HOME, place java on PATH, or install a JDK under a standard location.".into(),
            };
            checks.extend([
                detailed_check("configuration", configured, if configured { None } else { Some("not_configured") }, root.to_string_lossy().into_owned(), (!configured).then_some("Set GHIDRA_INSTALL_DIR to a Ghidra installation."), if configured { "healthy" } else { "missing_analysis_engine" }),
                detailed_check("platform", true, None, platform_name().into(), None, "healthy"),
                detailed_check("architecture", architecture_ok, (!architecture_ok).then_some("unsupported_host"), std::env::consts::ARCH.into(), (!architecture_ok).then_some("Use x64/arm64 on Linux or macOS, or x64 on Windows."), if architecture_ok { "healthy" } else { "unsupported_host" }),
                detailed_check("installation", properties.is_file(), (!properties.is_file()).then_some("installation_missing"), properties.to_string_lossy().into_owned(), (!properties.is_file()).then_some("Provide a complete Ghidra installation."), if properties.is_file() { "healthy" } else { "config_drift" }),
                detailed_check("version", version_text.is_some(), version_text.as_ref().is_none().then_some("version_missing"), version_text.clone().unwrap_or_else(|| "Ghidra version was not found.".into()), version_text.as_ref().is_none().then_some("Use a complete supported Ghidra release."), if version_text.is_some() { "healthy" } else { "config_drift" }),
                detailed_check("headless", headless.is_file(), (!headless.is_file()).then_some("executable_missing"), headless.to_string_lossy().into_owned(), (!headless.is_file()).then_some("Provide Ghidra's analyzeHeadless launcher."), if headless.is_file() { "healthy" } else { "config_drift" }),
                detailed_check("native_decompiler", decompiler_available, (!decompiler_available).then_some("executable_missing"), decompiler_detail, None, if decompiler_available { "healthy" } else { "config_drift" }),
                detailed_check("java", java_available, (!java_available).then_some("runtime_unavailable"), java_detail, Some("Set REA_JAVA_HOME or JAVA_HOME to a root containing a full JDK, or install a JDK."), if java_available { "healthy" } else { "runtime_failure" }),
                native_authority_check(),
                temp_directory_check(),
            ]);
        }
        "ida" => {
            let env = std::env::var("REA_IDA_MCP_CONFIG").ok();
            configured = env.as_ref().is_some_and(|path| Path::new(path).is_absolute() && Path::new(path).is_file());
            checks.push(detailed_check("registration", configured, (!configured).then_some("not_configured"), env.unwrap_or_else(|| "IDA MCP registration is not configured.".into()), (!configured).then_some("Set REA_IDA_MCP_CONFIG to the upstream IDA MCP registration JSON; see docs/providers/ida-provider.md."), if configured { "healthy" } else { "missing_analysis_engine" }));
        }
        "jadx" => {
            let host_ok = !cfg!(windows) || std::env::consts::ARCH == "x86_64";
            let jar = bridge_path();
            configured = host_ok && jar.as_ref().is_some_and(|path| path.is_file());
            let detail = if !host_ok {
                format!("Android JADX subprocess ownership is unsupported on {}/{}; use Linux, macOS, or Windows x64 with its bundled native controls.", platform_name(), std::env::consts::ARCH)
            } else if let Some(path) = jar.as_ref().filter(|path| path.is_file()) {
                format!("JADX MCP bridge JAR validated at {}; its path is recorded for agent registrations. This checks configuration, not whether a selected APK fits in the worker's memory.", path.display())
            } else {
                "JADX MCP bridge JAR is not configured.".into()
            };
            checks.push(detailed_check("configuration", configured, (!host_ok).then_some("unsupported_host"), detail, (!configured).then_some("Set REA_JADX_MCP_JAR to a supported JADX bridge JAR."), if !host_ok { "unsupported_host" } else if configured { "healthy" } else { "missing_analysis_engine" }));
        }
        "kuna" => {
            let command = std::env::var_os("REA_KUNA_COMMAND").map(PathBuf::from);
            configured = command.as_ref().is_some_and(|path| path.is_absolute() && is_executable_path(path));
            let detail = command.as_ref().map_or_else(
                || "Set REA_KUNA_COMMAND to the absolute path of a caller-supplied kuna executable. REA does not download, install or update Kuna.".into(),
                |path| path.to_string_lossy().into_owned(),
            );
            let remediation = (!configured).then_some("Set REA_KUNA_COMMAND to the absolute path of a caller-supplied executable.");
            checks.push(detailed_check("installation", configured, (!configured).then_some("not_configured"), detail, remediation, if configured { "healthy" } else { "missing_analysis_engine" }));
        }
        _ => checks.push(detailed_check("installation", false, Some("unsupported_provider"), format!("No native inspector exists for provider {provider}."), None, "missing_analysis_engine")),
    }
    let available = !checks.is_empty() && checks.iter().all(|item| matches!(item.get("ok"), Ok(Json::Bool(true))));
    let inspection = object(vec![
        ("id", Json::Str((*provider).into())),
        ("configured", Json::Bool(configured)),
        ("available", Json::Bool(available)),
        ("providerVersion", version),
        ("registrationEnvironment", provider_registration_environment(provider)),
        ("checks", Json::Arr(checks.clone())),
    ]);
    (inspection, checks)
}

fn java_binary_name() -> &'static str { if cfg!(windows) { "java.exe" } else { "java" } }

fn java_home_path(home: &Path) -> Option<(String, PathBuf)> {
    if let Some(configured) = std::env::var_os("REA_JAVA_HOME").map(PathBuf::from) {
        if configured.is_dir() && configured.join("bin").join(java_binary_name()).is_file() { return Some(("REA_JAVA_HOME".into(), configured)); }
    }
    if let Some(configured) = std::env::var_os("JAVA_HOME").map(PathBuf::from) {
        if configured.is_dir() { return Some(("JAVA_HOME".into(), configured)); }
    }
    if let Some(resolved) = java_from_path() { return Some(resolved); }
    if let Some(resolved) = jvm_scan() { return Some(resolved); }
    let root = local_application_data(home).join("rea-runtime");
    let mut candidates = fs::read_dir(root).ok()?.filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir() && path.file_name().and_then(|name| name.to_str()).is_some_and(|name| name.starts_with("jdk-")))
        .collect::<Vec<_>>();
    candidates.sort();
    candidates.pop().map(|path| ("rea-runtime".into(), path))
}

fn java_from_path() -> Option<(String, PathBuf)> {
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(java_binary_name());
        if !candidate.is_file() { continue; }
        if let Ok(resolved) = candidate.canonicalize() {
            if let Some(root) = resolved.parent().and_then(|bin| bin.parent()) {
                return Some(("PATH java".into(), root.to_path_buf()));
            }
        }
    }
    None
}

fn jvm_scan() -> Option<(String, PathBuf)> {
    let mut candidates: Vec<(u32, u32, u32, usize, String, String, PathBuf)> = Vec::new();
    for root in jvm_scan_roots() {
        let entries = match fs::read_dir(&root) { Ok(entries) => entries, Err(_) => continue };
        let mut directories: Vec<PathBuf> = entries.filter_map(Result::ok).map(|entry| entry.path()).collect();
        directories.sort();
        for directory in directories {
            if !directory.is_dir() { continue; }
            if !directory.join("bin").join(java_binary_name()).is_file() { continue; }
            let name = directory.file_name().and_then(|name| name.to_str()).unwrap_or_default().to_owned();
            let version = jvm_version(&name);
            let alias = usize::from(directory.is_symlink());
            candidates.push((version.0, version.1, version.2, alias, name, root.to_string_lossy().into_owned(), directory));
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(b.2.cmp(&a.2)).then(a.3.cmp(&b.3)).then_with(|| a.4.cmp(&b.4)).then_with(|| a.5.cmp(&b.5)).then_with(|| a.6.cmp(&b.6)));
    candidates.first().map(|candidate| (candidate.5.clone(), candidate.6.clone()))
}

fn jvm_scan_roots() -> Vec<PathBuf> {
    if let Ok(search) = std::env::var("REA_JVM_SEARCH_PATH") {
        return std::env::split_paths(&search).collect();
    }
    let mut roots: Vec<PathBuf> = vec![PathBuf::from("/usr/lib/jvm")];
    if cfg!(target_os = "macos") { roots.push(PathBuf::from("/Library/Java/JavaVirtualMachines")); }
    if cfg!(windows) {
        roots.push(PathBuf::from(std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".into())).join("Java"));
        roots.push(PathBuf::from(std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| "C:\\Program Files (x86)".into())).join("Java"));
    }
    roots
}

fn jvm_version(name: &str) -> (u32, u32, u32) {
    let bytes = name.as_bytes();
    let start = bytes.iter().position(|byte| byte.is_ascii_digit()).unwrap_or(usize::MAX);
    if start == usize::MAX { return (0, 0, 0); }
    let mut end = start;
    while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.' || bytes[end] == b'_' || bytes[end] == b'+') { end += 1; }
    let version = std::str::from_utf8(&bytes[start..end]).unwrap_or_default();
    let mut parts: Vec<u32> = version.split(|c| c == '.' || c == '_' || c == '+').filter_map(|part| part.parse::<u32>().ok()).collect();
    while parts.len() < 3 { parts.push(0); }
    let major = parts[0]; let minor = parts[1]; let patch = parts[2];
    if major == 1 && (minor > 0 || patch > 0) { (minor, patch, 0) } else { (major, minor, patch) }
}

fn native_authority_check() -> Json {
    let architecture = std::env::consts::ARCH;
    let supported = if cfg!(windows) {
        architecture == "x86_64"
    } else {
        matches!(architecture, "x86_64" | "aarch64")
    };
    let detail = if cfg!(windows) && supported {
        "Windows x64 native process containment and reparse-safe file controls are available; local NTFS/ReFS only.".to_owned()
    } else if supported {
        format!("Native process and filesystem controls are compiled for {}/{}.", platform_name(), architecture)
    } else {
        format!("Native process and filesystem controls are unavailable for {}/{}.", platform_name(), architecture)
    };
    detailed_check(
        "native_authority",
        supported,
        (!supported).then_some("unsupported_host"),
        detail,
        (!supported).then_some("Use a supported x64/arm64 Linux or macOS host, or Windows x64."),
        if supported { "unsupported_host" } else { "unsupported_host" },
    )
}

fn temp_directory_check() -> Json {
    let path = std::env::temp_dir();
    if !path.is_dir() {
        return detailed_check(
            "temp_directory", false, Some("directory_missing"),
            format!("Temporary directory {} is missing or is not a directory.", path.display()),
            Some("Set TEMP/TMP to an existing directory available to the current user."),
            "runtime_failure",
        );
    }
    let mut probe = None;
    let mut creation_error = None;
    for attempt in 0..8u32 {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let probe_path = path.join(format!(".rea-ghidra-session-probe-{}-{nonce}-{attempt}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&probe_path) {
            Ok(file) => { probe = Some((probe_path, file)); break; }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => { creation_error = Some((probe_path, error)); break; }
        }
    }
    let Some((probe_path, mut file)) = probe else {
        let detail = creation_error.map_or_else(
            || format!("Could not create a unique write probe under Ghidra's session root {} after 8 attempts.", path.display()),
            |(probe_path, error)| format!("Could not create a probe file under Ghidra's session root {} at {}: {error}", path.display(), probe_path.display()),
        );
        return detailed_check("temp_directory", false, Some("temp_directory_unwritable"), detail,
            Some("Set TEMP/TMP to an existing directory available to the current user."), "runtime_failure");
    };
    let write_result = file.write_all(b"rea-ghidra-session-probe");
    drop(file);
    let cleanup_result = fs::remove_file(&probe_path);
    match (write_result, cleanup_result) {
        (Ok(()), Ok(())) => detailed_check(
            "temp_directory", true, None,
            format!("REA created and removed a probe file under Ghidra's session root {}; this does not test writes by Ghidra's child JVM.", path.display()),
            None, "runtime_failure",
        ),
        (Err(write_error), Ok(())) => detailed_check(
            "temp_directory", false, Some("temp_directory_unwritable"),
            format!("Could not write a probe file under Ghidra's session root {}: {write_error}", path.display()),
            Some("Set TEMP/TMP to an existing directory available to the current user."), "runtime_failure",
        ),
        (Ok(()), Err(cleanup_error)) => detailed_check(
            "temp_directory", false, Some("temp_directory_unwritable"),
            format!("Could not remove probe file {} under Ghidra's session root: {cleanup_error}", probe_path.display()),
            Some("Remove the retained probe file and set TEMP/TMP to a directory available to the current user."), "runtime_failure",
        ),
        (Err(write_error), Err(cleanup_error)) => detailed_check(
            "temp_directory", false, Some("temp_directory_unwritable"),
            format!("Could not write a probe file under Ghidra's session root {}: {write_error}; cleanup also failed for {}: {cleanup_error}", path.display(), probe_path.display()),
            Some("Remove the retained probe file and set TEMP/TMP to a directory available to the current user."), "runtime_failure",
        ),
    }
}

fn bridge_path() -> Option<PathBuf> {
    if let Some(configured) = std::env::var_os("REA_JADX_MCP_JAR").map(PathBuf::from) {
        return Some(configured);
    }
    let home = home_directory()?;
    Some(local_application_data(&home).join("rea-runtime").join("jadx").join("jadx-headless-mcp-0.7.1-all.jar"))
}

fn provider_registration_environment(provider: &str) -> Json {
    let home = home_directory().unwrap_or_else(|| PathBuf::from("."));
    let mut entries = Vec::<(String, String)>::new();
    match provider {
        "ghidra" => {
            let root = std::env::var_os("GHIDRA_INSTALL_DIR").or_else(|| std::env::var_os("GHIDRA_HOME")).map(PathBuf::from)
                .unwrap_or_else(|| local_application_data(&home).join("rea-runtime").join("ghidra_12.2_PUBLIC"));
            if root.exists() { entries.push(("GHIDRA_INSTALL_DIR".into(), root.to_string_lossy().into_owned())); }
            if let Some((_, java_root)) = java_home_path(&home) {
                entries.push(("JAVA_HOME".into(), java_root.to_string_lossy().into_owned()));
            }
        }
        "jadx" => {
            if let Some(jar) = bridge_path().filter(|path| path.is_file()) {
                entries.push(("REA_JADX_MCP_JAR".into(), jar.to_string_lossy().into_owned()));
            }
            if let Some((_, java_root)) = java_home_path(&home) {
                entries.push(("JAVA_HOME".into(), java_root.to_string_lossy().into_owned()));
            }
        }
        "ida" => {
            if let Some(path) = std::env::var_os("REA_IDA_MCP_CONFIG") {
                entries.push(("REA_IDA_MCP_CONFIG".into(), path.to_string_lossy().into_owned()));
            }
        }
        "kuna" => {
            if let Some(path) = std::env::var_os("REA_KUNA_COMMAND") {
                entries.push(("REA_KUNA_COMMAND".into(), path.to_string_lossy().into_owned()));
            }
        }
        _ => {}
    }
    let mut map = JsonObject::new();
    for (key, value) in entries { map.insert(key, Json::Str(value)); }
    Json::Obj(map)
}

fn platform_name() -> &'static str { match std::env::consts::OS { "windows" => "win32", "macos" => "darwin", other => other } }

fn catalog_identity() -> Json {
    let catalog = crate::parse(include_str!("../mcp_catalog.json")).unwrap_or(Json::Null);
    let tool_count = catalog.get("tools").ok().and_then(|value| value.array().ok()).map_or(0, Vec::len);
    let prompt_count = catalog.get("prompts").ok().and_then(|value| value.array().ok()).map_or(0, Vec::len);
    object(vec![
        ("counts", object(vec![("cli_commands", Json::Num("204".into())), ("mcp_tools", Json::Num(tool_count.to_string())), ("mcp_prompts", Json::Num(prompt_count.to_string()))])),
        ("digests", object(vec![("tools_sha256", Json::Null), ("prompts_sha256", Json::Null), ("combined_sha256", Json::Null)])),
    ])
}

fn value_text(value: &Json, key: &str) -> Option<String> { value.get(key).ok()?.text().ok().map(str::to_owned) }

fn set_member(value: &mut Json, key: &str, member: Json) {
    if let Json::Obj(object) = value { object.insert(key.into(), member); }
}

fn update() -> Result<Json, String> {
    updater::update()
}

fn import_reference_source(arguments: &Json) -> Result<Json, String> {
    match source_import::import(arguments) {
        Ok(graph) => Ok(graph),
        Err(message) if cfg!(windows) => Ok(object(vec![
            ("error", Json::Str("Import failed".into())),
            ("code", Json::Str("capability_unavailable".into())),
            ("category", Json::Str("unsupported_provider".into())),
            ("message", Json::Str("Safe no-follow file opens are unavailable Safe no-follow file opens are unavailable on this host. Import the source tree with REA on Linux (including WSL) or macOS.".into())),
            ("retryable", Json::Bool(false)),
            ("remediation", object(vec![("action", Json::Str("Safe no-follow file opens are unavailable on this host. Import the source tree with REA on Linux (including WSL) or macOS.".into()))])),
            ("details", object(vec![
                ("provider_id", Json::Str("filesystem".into())),
                ("operation", Json::Str("import_reference_source".into())),
                ("reason", Json::Str("Safe no-follow file opens are unavailable".into())),
                ("diagnostics", object(vec![("reference_source_code", Json::Str("unsupported".into())), ("native_detail", Json::Str(message))])),
            ])),
        ])),
        Err(message) => Ok(object(vec![
            ("error", Json::Str("Import failed".into())),
            ("code", Json::Str("reference_source_import_failed".into())),
            ("category", Json::Str("execution_failure".into())),
            ("message", Json::Str(message.clone())),
            ("retryable", Json::Bool(false)),
            ("remediation", object(vec![("action", Json::Str("Check the selected source tree and rerun the native importer.".into()))])),
            ("details", object(vec![
                ("provider_id", Json::Str("filesystem".into())),
                ("operation", Json::Str("import_reference_source".into())),
                ("reason", Json::Str(message)),
                ("diagnostics", object(vec![("reference_source_code", Json::Str("io".into()))])),
            ])),
        ])),
    }
}

fn operation_failure(message: &str) -> Json {
    object(vec![
        ("status", Json::Str("failed".into())),
        ("error", Json::Str(message.into())),
    ])
}

fn uninstall(arguments: &Json) -> Result<Json, String> {
    let purge_data = boolean(arguments, "purge_data").unwrap_or(false);
    let mut removed = Vec::new();
    let mut skipped = Vec::new();
    let mut backups = Vec::new();
    let mut errors = Vec::new();
    for client in JSON_CLIENTS {
        let path = match client_config_path(client, false) {
            Ok(path) if path.exists() => path,
            _ => continue,
        };
        let mut document = match read_registration(&path) {
            Ok(document) => document,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        if !registration_owned_by_rea(&document) {
            skipped.push(Json::Str((*client).into()));
            continue;
        }
        let backup = match backup_file(&path) {
            Ok(backup) => backup,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        if let Json::Obj(root) = &mut document {
            if let Some(Json::Obj(servers)) = root.get_mut("mcpServers") {
                servers.remove("rea");
            }
        }
        if let Err(error) = atomic_write(&path, document.string().as_bytes()) {
            errors.push(error);
            continue;
        }
        if let Some(backup) = backup {
            backups.push(Json::Str(backup.to_string_lossy().into_owned()));
        }
        removed.push(Json::Str((*client).into()));
    }
    if purge_data {
        if let Some(path) = std::env::var_os("REA_DATA_DIR").map(PathBuf::from) {
            if path.exists() {
                if let Err(error) = remove_data_directory(&path) {
                    errors.push(error);
                }
            }
        }
    }
    let failed = !errors.is_empty();
    Ok(object(vec![
        ("status", Json::Str(if failed { "failed" } else { "completed" }.into())),
        ("removed", Json::Arr(removed)),
        ("skipped_foreign", Json::Arr(skipped)),
        ("backups", Json::Arr(backups)),
        ("purged_data", Json::Bool(purge_data)),
        ("errors", Json::Arr(errors.into_iter().map(Json::Str).collect())),
    ]))
}

fn remove_data_directory(path: &Path) -> Result<(), String> {
    let target = fs::canonicalize(path).map_err(|error| format!("Cannot resolve REA_DATA_DIR: {error}"))?;
    let current = fs::canonicalize(std::env::current_dir().map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    if target == current || target.parent().is_none() {
        return Err("Refusing to purge the current directory or a filesystem root.".into());
    }
    if let Some(home) = home_directory() {
        if fs::canonicalize(home).ok().as_ref() == Some(&target) {
            return Err("Refusing to purge the user home directory.".into());
        }
    }
    fs::remove_dir_all(&target).map_err(|error| format!("Cannot purge REA_DATA_DIR: {error}"))
}

fn mcp_add(agents: &[String], command_text: Option<&str>, no_global: bool) -> Result<Json, String> {
    if agents.is_empty() {
        return Err("Select at least one client with --agent. Interactive client selection is unavailable in this native entry.".into());
    }
    let argv = match command_text {
        Some(command) => split_command(command)?,
        None => {
            let executable = std::env::current_exe().map_err(|error| format!("Cannot resolve this executable: {error}"))?;
            vec![executable.to_string_lossy().into_owned(), "mcp".into()]
        }
    };
    if argv.is_empty() || argv[0].starts_with("http://") || argv[0].starts_with("https://") {
        return Err("MCP add requires a local stdio launcher; HTTP(S) URL sources are unsupported.".into());
    }
    let mut results = Vec::new();
    let mut seen = BTreeSet::new();
    for client in agents {
        if !seen.insert(client) {
            continue;
        }
        if !JSON_CLIENTS.contains(&client.as_str()) {
            return Err(format!("No native registration adapter is available for {client}. Supported clients: {}.", JSON_CLIENTS.join(", ")));
        }
        results.push(register_client(client, no_global, Some(&argv))?);
    }
    Ok(object(vec![
        ("status", Json::Str("registered".into())),
        ("results", Json::Arr(results)),
    ]))
}

fn split_command(command: &str) -> Result<Vec<String>, String> {
    if command.contains('\0') {
        return Err("The launcher command contains a NUL character.".into());
    }
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    for character in command.chars() {
        match (quote, character) {
            (Some(active), value) if active == value => quote = None,
            (Some(_), value) => word.push(value),
            (None, '\'' | '"') => {
                quote = Some(character);
                started = true;
            }
            (None, value) if value.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (None, value) => {
                word.push(value);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return Err("The launcher command has an unterminated quote.".into());
    }
    if started {
        words.push(word);
    }
    if words.is_empty() {
        return Err("The launcher command is empty.".into());
    }
    Ok(words)
}

fn register_client(client: &str, no_global: bool, argv: Option<&[String]>) -> Result<Json, String> {
    let path = client_config_path(client, no_global)?;
    let command = argv.map(|items| items[0].clone()).unwrap_or_else(|| {
        std::env::current_exe().map(|path| path.to_string_lossy().into_owned()).unwrap_or_default()
    });
    let args = argv.map(|items| items[1..].to_vec()).unwrap_or_else(|| vec!["mcp".into()]);
    let server = object(vec![
        ("command", Json::Str(command)),
        ("args", strings(&args)),
    ]);
    match client_format(client) {
        "toml" | "grok" => return register_toml_client(client, &path, &server),
        "dsh" | "hermes" | "goose" => return register_yaml_client(client, &path, &server),
        _ => {}
    }
    let mut document = if path.exists() {
        read_registration(&path)?
    } else {
        object(Vec::new())
    };
    let servers = match &mut document {
        Json::Obj(root) => match root.get_mut("mcpServers") {
            Some(Json::Obj(servers)) => servers,
            Some(_) => return Err(format!("{} has a non-object mcpServers value.", path.display())),
            None => {
                root.insert("mcpServers".into(), object(Vec::new()));
                match root.get_mut("mcpServers") {
                    Some(Json::Obj(servers)) => servers,
                    _ => return Err("Could not prepare the client server settings.".into()),
                }
            }
        },
        _ => return Err(format!("{} must contain a JSON object.", path.display())),
    };
    if let Some(existing) = servers.get("rea") {
        if registration_matches(existing, &server) {
            return Ok(registration_result(client, &path, "unchanged", None));
        }
        return Err(format!(
            "The existing REA registration in {} does not match this launcher; it was left unchanged.",
            path.display()
        ));
    }
    servers.insert("rea".into(), server.clone());
    let backup = backup_file(&path)?;
    atomic_write(&path, document.string().as_bytes())?;
    let verified = read_registration(&path)?;
    let matches = verified.get("mcpServers").ok()
        .and_then(|value| value.get("rea").ok())
        .is_some_and(|value| registration_matches(value, &server));
    if !matches {
        if let Some(backup) = &backup {
            let _ = fs::copy(backup, &path);
        } else {
            let _ = fs::remove_file(&path);
        }
        return Err(format!("Could not verify the REA registration written to {}.", path.display()));
    }
    Ok(registration_result(client, &path, "registered", backup.as_deref()))
}

fn registration_result(client: &str, path: &Path, status: &str, backup: Option<&Path>) -> Json {
    let mut fields = vec![
        ("client", Json::Str(client.into())),
        ("status", Json::Str(status.into())),
        ("config_path", Json::Str(path.to_string_lossy().into_owned())),
    ];
    if let Some(backup) = backup {
        fields.push(("backup_path", Json::Str(backup.to_string_lossy().into_owned())));
    }
    object(fields)
}

fn registration_matches(left: &Json, right: &Json) -> bool {
    left.get("command").ok() == right.get("command").ok()
        && left.get("args").ok() == right.get("args").ok()
}

fn registration_owned_by_rea(document: &Json) -> bool {
    let Some(entry) = document.get("mcpServers").ok().and_then(|servers| servers.get("rea").ok()) else {
        return false;
    };
    is_rea_registration(entry)
}

fn is_rea_registration(entry: &Json) -> bool {
    let command = entry.get("command").ok().and_then(|value| value.text().ok()).unwrap_or("").to_ascii_lowercase();
    let args = entry.get("args").ok().and_then(|value| value.array().ok());
    let basename = Path::new(&command).file_name().and_then(|value| value.to_str()).unwrap_or(&command);
    matches!(basename, "rea" | "rea.exe" | "rea.cmd" | "rea-service" | "rea-service.exe" | "subject-inspect" | "subject-inspect.exe")
        || command.contains("subject-inspect")
        || installed_npm_launcher_matches(entry)
        || args.is_some_and(|items| items.iter().filter_map(|value| value.text().ok()).any(|value| {
            value.to_ascii_lowercase().contains("subject-inspect")
        }))
}

fn read_registration(path: &Path) -> Result<Json, String> {
    let bytes = fs::read(path).map_err(|error| format!("Cannot read {}: {error}", path.display()))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{} is not UTF-8 JSON.", path.display()))?;
    crate::parse(text).map_err(|error| format!("Cannot parse {}: {error}", path.display()))
}

fn registration_command_text(server: &Json) -> Result<String, String> {
    server.get("command").ok().and_then(|value| value.text().ok()).map(str::to_owned)
        .ok_or_else(|| "The REA registration has no launcher command to write.".to_owned())
}

fn registration_argument_texts(server: &Json) -> Vec<String> {
    server.get("args").ok().and_then(|value| value.array().ok())
        .map(|items| items.iter().filter_map(|item| item.text().ok()).map(str::to_owned).collect())
        .unwrap_or_default()
}

fn config_text_representable(value: &str) -> bool {
    !value.contains('#') && !value.contains('\n') && !value.contains('\r')
}

fn read_config_text(path: &Path) -> Result<String, String> {
    if !path.exists() { return Ok(String::new()); }
    fs::read_to_string(path).map_err(|error| format!("Cannot read {}: {error}", path.display()))
}

fn existing_registration(client: &str, path: &Path) -> Result<Option<Json>, String> {
    if !path.exists() { return Ok(None); }
    let document = read_client_registration(client, path)?;
    match document.get("entry").ok() {
        Some(&Json::Null) | None => Ok(None),
        Some(entry) => Ok(Some(entry.clone())),
    }
}

fn verified_registration(client: &str, path: &Path, server: &Json) -> bool {
    match read_client_registration(client, path) {
        Ok(document) => document.get("entry").ok().is_some_and(|entry| registration_matches(entry, server)),
        Err(_) => false,
    }
}

fn register_toml_client(client: &str, path: &Path, server: &Json) -> Result<Json, String> {
    if let Some(entry) = existing_registration(client, path)? {
        if registration_matches(&entry, server) {
            return Ok(registration_result(client, path, "unchanged", None));
        }
        return Err(format!(
            "The existing REA registration in {} does not match this launcher; it was left unchanged.",
            path.display()
        ));
    }
    let contents = read_config_text(path)?;
    let text = splice_toml_registration(&contents, server)?;
    let backup = backup_file(path)?;
    atomic_write(path, text.as_bytes())?;
    if !verified_registration(client, path, server) {
        if let Some(backup) = &backup {
            let _ = fs::copy(backup, path);
        } else {
            let _ = fs::remove_file(path);
        }
        return Err(format!("Could not verify the REA registration written to {}.", path.display()));
    }
    Ok(registration_result(client, path, "registered", backup.as_deref()))
}

fn register_yaml_client(client: &str, path: &Path, server: &Json) -> Result<Json, String> {
    if let Some(entry) = existing_registration(client, path)? {
        if registration_matches(&entry, server) {
            return Ok(registration_result(client, path, "unchanged", None));
        }
        return Err(format!(
            "The existing REA registration in {} does not match this launcher; it was left unchanged.",
            path.display()
        ));
    }
    let contents = read_config_text(path)?;
    let text = splice_yaml_registration(&contents, server)?;
    let backup = backup_file(path)?;
    atomic_write(path, text.as_bytes())?;
    if !verified_registration(client, path, server) {
        if let Some(backup) = &backup {
            let _ = fs::copy(backup, path);
        } else {
            let _ = fs::remove_file(path);
        }
        return Err(format!("Could not verify the REA registration written to {}.", path.display()));
    }
    Ok(registration_result(client, path, "registered", backup.as_deref()))
}

fn splice_toml_registration(contents: &str, server: &Json) -> Result<String, String> {
    let command = registration_command_text(server)?;
    let args = registration_argument_texts(server);
    if !config_text_representable(&command) || args.iter().any(|value| !config_text_representable(value)) {
        return Err("The launcher cannot be written to a TOML configuration: a value holds a character the REA TOML reader cannot represent.".into());
    }
    for raw in contents.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        let Some((key, _)) = line.split_once('=') else { continue; };
        let key = key.trim();
        if key.starts_with("mcp_servers.rea.") || key.starts_with("mcpServers.rea.") || key.starts_with("servers.rea.") {
            return Err("The existing TOML configuration declares the REA server with a dotted key, which this writer will not rewrite.".into());
        }
    }
    let rendered = args.iter().map(|value| Json::Str(value.clone()).string()).collect::<Vec<_>>().join(", ");
    let mut text = contents.to_owned();
    if !text.is_empty() {
        if !text.ends_with('\n') { text.push('\n'); }
        text.push('\n');
    }
    text.push_str("[mcp_servers.rea]\n");
    text.push_str(&format!("command = {}\n", Json::Str(command).string()));
    text.push_str(&format!("args = [{rendered}]\n"));
    Ok(text)
}

fn yaml_registration_block(base: usize, command: &str, args: &[String]) -> String {
    let mut block = String::new();
    block.push_str(&" ".repeat(base));
    block.push_str("rea:\n");
    block.push_str(&" ".repeat(base + 2));
    block.push_str(&format!("command: {}\n", Json::Str(command.to_owned()).string()));
    block.push_str(&" ".repeat(base + 2));
    block.push_str("args:\n");
    for value in args {
        block.push_str(&" ".repeat(base + 4));
        block.push_str(&format!("- {}\n", Json::Str(value.clone()).string()));
    }
    block
}

fn splice_yaml_registration(contents: &str, server: &Json) -> Result<String, String> {
    let command = registration_command_text(server)?;
    let args = registration_argument_texts(server);
    if !config_text_representable(&command) || args.iter().any(|value| !config_text_representable(value)) {
        return Err("The launcher cannot be written to a YAML configuration: a value holds a character the REA YAML reader cannot represent.".into());
    }
    let lines: Vec<&str> = contents.lines().collect();
    let mut servers_at: Option<usize> = None;
    let mut server_indent = 0usize;
    let mut servers_key_seen = false;
    let mut root_is_sequence = false;
    let mut first_visible = true;
    for (index, raw) in lines.iter().enumerate() {
        let without_comment = raw.split('#').next().unwrap_or("");
        let indent = without_comment.chars().take_while(|character| *character == ' ').count();
        let line = without_comment.trim();
        if line.is_empty() || line == "---" || line == "..." { continue; }
        if first_visible {
            first_visible = false;
            if indent == 0 && (line.starts_with("- ") || line == "-") { root_is_sequence = true; }
        }
        let Some((key, value)) = line.split_once(':') else { continue; };
        let key = key.trim().trim_matches(['"', '\'']);
        let value = value.trim();
        if !matches!(key, "mcpServers" | "mcp_servers" | "servers") { continue; }
        servers_key_seen = true;
        if value.is_empty() && servers_at.is_none() {
            servers_at = Some(index);
            server_indent = indent;
        }
    }
    if root_is_sequence {
        return Err("The existing YAML configuration is a sequence, which this writer will not extend.".into());
    }
    if servers_key_seen && servers_at.is_none() {
        return Err("The existing YAML configuration declares its servers mapping with a value, which this writer will not extend.".into());
    }
    let mut text = String::new();
    if let Some(index) = servers_at {
        let block = yaml_registration_block(server_indent + 2, &command, &args);
        for (position, raw) in lines.iter().enumerate() {
            text.push_str(raw);
            text.push('\n');
            if position == index { text.push_str(&block); }
        }
    } else {
        for raw in lines.iter() {
            text.push_str(raw);
            text.push('\n');
        }
        if !text.is_empty() { text.push('\n'); }
        text.push_str("mcpServers:\n");
        text.push_str(&yaml_registration_block(2, &command, &args));
    }
    Ok(text)
}

fn backup_file(path: &Path) -> Result<Option<PathBuf>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let parent = path.parent().ok_or_else(|| format!("{} has no parent directory.", path.display()))?;
    let name = path.file_name().and_then(|value| value.to_str()).unwrap_or("settings.json");
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_secs();
    let backup = parent.join(format!("{name}.rea-backup-{timestamp}-{}", std::process::id()));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&backup)
        .map_err(|error| format!("Cannot create backup {}: {error}", backup.display()))?;
    let mut source = fs::File::open(path).map_err(|error| format!("Cannot open {}: {error}", path.display()))?;
    io::copy(&mut source, &mut file).map_err(|error| format!("Cannot copy {} to its backup: {error}", path.display()))?;
    file.sync_all().map_err(|error| format!("Cannot flush backup {}: {error}", backup.display()))?;
    Ok(Some(backup))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or_else(|| format!("{} has no parent directory.", path.display()))?;
    fs::create_dir_all(parent).map_err(|error| format!("Cannot create {}: {error}", parent.display()))?;
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_nanos();
    let name = path.file_name().and_then(|value| value.to_str()).unwrap_or("settings.json");
    let temporary = parent.join(format!(".{name}.rea-{}-{nonce}.tmp", std::process::id()));
    let result = (|| {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&temporary)
            .map_err(|error| format!("Cannot create {}: {error}", temporary.display()))?;
        file.write_all(bytes).map_err(|error| format!("Cannot write {}: {error}", temporary.display()))?;
        file.sync_all().map_err(|error| format!("Cannot flush {}: {error}", temporary.display()))?;
        fs::rename(&temporary, path).map_err(|error| format!("Cannot publish {}: {error}", path.display()))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn client_config_path(client: &str, no_global: bool) -> Result<PathBuf, String> {
    let home = home_directory().ok_or("A user home directory is unavailable")?;
    if !CLIENT_IDS.contains(&client) { return Err(format!("Unsupported client: {client}")); }
    if no_global {
        let current = std::env::current_dir().map_err(|error| error.to_string())?;
        return match client {
            "cursor" => Ok(current.join(".cursor").join("mcp.json")),
            "claude_code" => Ok(current.join(".mcp.json")),
            "gemini_cli" => Ok(current.join(".gemini").join("settings.json")),
            "claude_desktop" => Err("Claude Desktop does not support project-scoped registration.".into()),
            _ => Err(format!("{client} does not have a native project-scoped registration adapter.")),
        };
    }
    let appdata = application_data(&home);
    let local = local_application_data(&home);
    let config = config_home(&home);
    let app = |name: &str| appdata.join(name);
    let path = match client {
        "claude_code" => home.join(".claude.json"),
        "claude_desktop" => app("Claude").join("claude_desktop_config.json"),
        "codex" => home.join(".codex").join("config.toml"),
        "cursor" => home.join(".cursor").join("mcp.json"),
        "codebuddy" => home.join(".codebuddy").join("mcp.json"),
        "cline" => home.join(".cline").join("data").join("settings").join("cline_mcp_settings.json"),
        "gemini_cli" => home.join(".gemini").join("settings.json"),
        "windsurf" => home.join(".codeium").join("windsurf").join("mcp_config.json"),
        "devin" => if cfg!(windows) { app("devin").join("mcp_config.json") } else { config.join("devin").join("mcp_config.json") },
        "opencode" => config.join("opencode").join("opencode.json"),
        "antigravity" => home.join(".gemini").join("config").join("mcp_config.json"),
        "copilot_cli" => home.join(".copilot").join("mcp-config.json"),
        "commandcode" => home.join(".commandcode").join("mcp.json"),
        "qwen_code" => home.join(".qwen").join("settings.json"),
        "kimi" => home.join(".kimi-code").join("mcp.json"),
        "vscode" => app("Code").join("User").join("mcp.json"),
        "trae" => app("Trae").join("User").join("mcp.json"),
        "workbuddy" => home.join(".workbuddy").join("mcp.json"),
        "lm_studio" => home.join(".lmstudio").join("mcp.json"),
        "grok_build" => home.join(".grok").join("config.toml"),
        "omp" => home.join(".omp").join("agent").join("mcp.json"),
        "pi" => home.join(".pi").join("agent").join("mcp.json"),
        "hermes" => local.join("hermes").join("config.yaml"),
        "qoder" => home.join(".qoder").join("settings.json"),
        "droid" => home.join(".factory").join("mcp.json"),
        "zcode" => home.join(".zcode").join("cli").join("config.json"),
        "dsh" => home.join(".dsh").join("cordis.patch.yml"),
        "freebuff" => home.join(".agents").join("mcp.json"),
        "cline_vscode" => app("Code").join("User").join("globalStorage").join("saoudrizwan.claude-dev").join("settings").join("cline_mcp_settings.json"),
        "cline_vscode_insiders" => app("Code - Insiders").join("User").join("globalStorage").join("saoudrizwan.claude-dev").join("settings").join("cline_mcp_settings.json"),
        "cline_vscodium" => app("VSCodium").join("User").join("globalStorage").join("saoudrizwan.claude-dev").join("settings").join("cline_mcp_settings.json"),
        "cline_cursor" => app("Cursor").join("User").join("globalStorage").join("saoudrizwan.claude-dev").join("settings").join("cline_mcp_settings.json"),
        "cline_windsurf" => app("Windsurf").join("User").join("globalStorage").join("saoudrizwan.claude-dev").join("settings").join("cline_mcp_settings.json"),
        "kiro" => home.join(".kiro").join("settings").join("mcp.json"),
        "mastracode" => home.join(".mastracode").join("mcp.json"),
        "zed" => app("Zed").join("settings.json"),
        "amp" => config.join("amp").join("settings.json"),
        "mcporter" => home.join(".mcporter").join("mcporter.json"),
        "fx" => home.join(".fx").join("mcp.json"),
        "junie" => home.join(".junie").join("mcp").join("mcp.json"),
        "goose" => app("Block").join("goose").join("config").join("config.yaml"),
        "kilo" => config.join("kilo").join("kilo.json"),
        "grok_bot" => home.join(".grokbot"),
        _ => return Err(format!("Unsupported client: {client}")),
    };
    Ok(path)
}

fn home_directory() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
}

fn mcp_doctor() -> Json {
    if cfg!(windows) && std::env::consts::ARCH != "x86_64" {
        return object(vec![
            ("healthy", Json::Bool(false)),
            ("adapter", Json::Str("production-stdio".into())),
            ("server", Json::Null),
            ("inventory", Json::Null),
            ("identity", Json::Null),
            ("request_flow", object(vec![
                ("tool", Json::Str("binary_session".into())),
                ("ok", Json::Bool(false)),
            ])),
            ("checks", Json::Arr(vec![object(vec![
                ("name", Json::Str("transport".into())),
                ("ok", Json::Bool(false)),
                ("detail", Json::Str("REA Windows native controls require a Windows x64 host.".into())),
            ])])),
            ("diagnostics", object(vec![
                ("stderr", Json::Str(String::new())),
                ("stderr_bytes", Json::Num("0".into())),
                ("stderr_truncated", Json::Bool(false)),
            ])),
            ("scope", Json::Str(MCP_DOCTOR_SCOPE.into())),
        ]);
    }
    match inspect_mcp_adapter() {
        Ok(value) => value,
        Err(error) => object(vec![
            ("healthy", Json::Bool(false)),
            ("adapter", Json::Str("production-stdio".into())),
            ("server", Json::Null),
            ("inventory", Json::Null),
            ("identity", Json::Null),
            ("request_flow", object(vec![
                ("tool", Json::Str("binary_session".into())),
                ("ok", Json::Bool(false)),
            ])),
            ("checks", Json::Arr(vec![object(vec![
                ("name", Json::Str("transport".into())),
                ("ok", Json::Bool(false)),
                ("detail", Json::Str(error)),
            ])])),
            ("scope", Json::Str(MCP_DOCTOR_SCOPE.into())),
        ]),
    }
}

// Same declaration as decompiler_client/mcp_transport.rs. Those modules are private, so they cannot share one const.
const ANNOUNCED_PROTOCOL_VERSION: &str = "2025-11-25";

fn doctor_initialize_params() -> Json {
    object(vec![
        ("protocolVersion", Json::Str(ANNOUNCED_PROTOCOL_VERSION.into())),
        ("capabilities", object(Vec::new())),
        ("clientInfo", object(vec![
            ("name", Json::Str("subject-inspect".into())),
            ("version", Json::Str(VERSION.into())),
        ])),
    ])
}

fn inspect_mcp_adapter() -> Result<Json, String> {
    let initialized = exchange("initialize", doctor_initialize_params(), 1)?;
    let tools = exchange("tools/list", object(Vec::new()), 2)?;
    let prompts = exchange("prompts/list", object(Vec::new()), 3)
        .unwrap_or_else(|_| object(vec![("prompts", Json::Arr(Vec::new()))]));
    let request = exchange("tools/call", object(vec![
        ("name", Json::Str("binary_session".into())),
        ("arguments", object(Vec::new())),
    ]), 4);
    let server_info = initialized.get("serverInfo").cloned().unwrap_or(Json::Null);
    let protocol = initialized.get("protocolVersion").cloned().unwrap_or(Json::Null);
    let tool_names = array_names(&tools, "tools");
    let prompt_names = array_names(&prompts, "prompts");
    let (expected_tools, expected_prompts) = expected_inventory();
    let observed_identity = match &request {
        Ok(result) => {
            let structured = result.get("structuredContent").cloned().unwrap_or(Json::Null);
            // Session tools nest their payload in a "result" envelope.
            match structured.get("result") {
                Ok(inner) => inner.clone(),
                Err(_) => structured,
            }
        }
        Err(_) => Json::Null,
    };
    let tool_comparison = compare_names(&expected_tools, &tool_names);
    let prompt_comparison = compare_names(&expected_prompts, &prompt_names);
    let flow_ok = request.as_ref().is_ok_and(|result| !matches!(result.get("isError"), Ok(Json::Bool(true))));
    let server_name = server_info.get("name").cloned().unwrap_or(Json::Null);
    let server_version = server_info.get("version").cloned().unwrap_or(Json::Null);
    let initialized_ok = matches!(server_name, Json::Str(_)) && matches!(server_version, Json::Str(_)) && !matches!(protocol, Json::Null);
    let identity_version = observed_identity.get("package_version").cloned().unwrap_or(Json::Null);
    let catalog_digest = observed_identity.get("catalog_digest").cloned().unwrap_or(Json::Null);
    let checks = vec![
        object(vec![
            ("name", Json::Str("initialize".into())),
            ("ok", Json::Bool(initialized_ok)),
            ("detail", Json::Str(format!("{}@{}; protocol={}", json_text(&server_name), json_text(&server_version), json_text(&protocol)))),
        ]),
        inventory_check("tools", &tool_comparison),
        inventory_check("prompts", &prompt_comparison),
        object(vec![
            ("name", Json::Str("server-identity".into())),
            ("ok", Json::Bool(matches!(identity_version, Json::Str(_)) && matches!(catalog_digest, Json::Str(_)))),
            ("detail", Json::Str(format!("package={}; catalog={}", json_text(&identity_version), json_text(&catalog_digest)))),
        ]),
        object(vec![
            ("name", Json::Str("request-flow".into())),
            ("ok", Json::Bool(flow_ok)),
            ("detail", Json::Str(if flow_ok { "binary_session target-free request".into() } else { "binary_session request failed".into() })),
        ]),
    ];
    let healthy = checks.iter().all(|check| matches!(check.get("ok"), Ok(Json::Bool(true))));
    Ok(object(vec![
        ("healthy", Json::Bool(healthy)),
        ("adapter", Json::Str("production-stdio".into())),
        ("server", object(vec![
            ("name", server_name),
            ("version", server_version),
            ("protocol_version", protocol),
        ])),
        ("inventory", object(vec![
            ("tools", tool_comparison),
            ("prompts", prompt_comparison),
        ])),
        ("identity", object(vec![
            ("expected_package_version", Json::Str(VERSION.into())),
            ("observed_package_version", identity_version),
            ("expected_catalog_digest", Json::Str(crate::mcp_server::catalog_digest())),
            ("observed_catalog_digest", catalog_digest),
        ])),
        ("request_flow", object(vec![
            ("tool", Json::Str("binary_session".into())),
            ("ok", Json::Bool(flow_ok)),
        ])),
        ("checks", Json::Arr(checks)),
        ("scope", Json::Str(MCP_DOCTOR_SCOPE.into())),
    ]))
}

fn exchange(method: &str, params: Json, id: u64) -> Result<Json, String> {
    let request = object(vec![
        ("jsonrpc", Json::Str("2.0".into())),
        ("id", Json::Num(id.to_string())),
        ("method", Json::Str(method.into())),
        ("params", params),
    ]);
    let root = std::env::var_os("REA_DATA_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("analysis-data"));
    let response = crate::mcp_server::exchange(&root, &request.string());
    let parsed = crate::parse(&response).map_err(|error| format!("Invalid in-process MCP response: {error}"))?;
    if let Ok(error) = parsed.get("error") {
        return Err(error.get("message").ok().and_then(|value| value.text().ok()).unwrap_or("MCP request failed").into());
    }
    parsed.get("result").cloned().map_err(|_| "MCP request returned no result".into())
}

fn expected_inventory() -> (Vec<String>, Vec<String>) {
    let Ok(catalog) = crate::parse(include_str!("../mcp_catalog.json")) else {
        return (Vec::new(), Vec::new());
    };
    (array_names(&catalog, "tools"), array_names(&catalog, "prompts"))
}

fn array_names(value: &Json, key: &str) -> Vec<String> {
    value.get(key).ok().and_then(|item| item.array().ok()).into_iter().flatten()
        .filter_map(|entry| entry.get("name").ok().and_then(|item| item.text().ok()).map(str::to_owned))
        .collect()
}

fn compare_names(expected: &[String], observed: &[String]) -> Json {
    let expected_set: BTreeSet<_> = expected.iter().collect();
    let observed_set: BTreeSet<_> = observed.iter().collect();
    let duplicates: BTreeSet<_> = observed.iter()
        .filter(|name| observed.iter().filter(|candidate| *candidate == *name).count() > 1)
        .collect();
    object(vec![
        ("expected", Json::Num(expected.len().to_string())),
        ("observed", Json::Num(observed.len().to_string())),
        ("missing", strings(&expected_set.difference(&observed_set).map(|name| (**name).clone()).collect::<Vec<_>>())),
        ("unexpected", strings(&observed_set.difference(&expected_set).map(|name| (**name).clone()).collect::<Vec<_>>())),
        ("duplicates", strings(&duplicates.into_iter().map(|name| (*name).clone()).collect::<Vec<_>>())),
    ])
}

fn inventory_check(name: &str, comparison: &Json) -> Json {
    let okay = comparison.get("expected").ok() == comparison.get("observed").ok()
        && comparison.get("missing").ok().and_then(|item| item.array().ok()).is_some_and(Vec::is_empty)
        && comparison.get("unexpected").ok().and_then(|item| item.array().ok()).is_some_and(Vec::is_empty)
        && comparison.get("duplicates").ok().and_then(|item| item.array().ok()).is_some_and(Vec::is_empty);
    object(vec![
        ("name", Json::Str(format!("inventory:{name}"))),
        ("ok", Json::Bool(okay)),
        ("detail", Json::Str(format!(
            "expected {}; observed {}",
            json_text(&comparison.get("expected").cloned().unwrap_or(Json::Null)),
            json_text(&comparison.get("observed").cloned().unwrap_or(Json::Null))
        ))),
    ])
}

fn json_text(value: &Json) -> String {
    match value {
        Json::Str(value) => value.clone(),
        Json::Null => "unknown".into(),
        _ => value.string(),
    }
}

fn error_object(message: &str, code: &str) -> Json {
    object(vec![
        ("code", Json::Str(code.into())),
        ("message", Json::Str(message.into())),
    ])
}

fn strings(items: &[String]) -> Json {
    Json::Arr(items.iter().cloned().map(Json::Str).collect())
}

fn path_strings(items: &[PathBuf]) -> Json {
    Json::Arr(items.iter().map(|path| Json::Str(path.to_string_lossy().into_owned())).collect())
}

fn boolean(object: &Json, key: &str) -> Option<bool> {
    match object.get(key).ok()? {
        Json::Bool(value) => Some(*value),
        _ => None,
    }
}

fn text(object: &Json, key: &str) -> Option<String> {
    object.get(key).ok()?.text().ok().map(str::to_owned)
}

fn string_array(object: &Json, key: &str) -> Vec<String> {
    object.get(key).ok().and_then(|value| value.array().ok()).into_iter().flatten()
        .filter_map(|value| value.text().ok().map(str::to_owned))
        .collect()
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    let mut object = JsonObject::new();
    for (key, value) in fields {
        object.insert(key.into(), value);
    }
    Json::Obj(object)
}

#[cfg(test)]
mod protocol_version_tests {
    use super::{doctor_initialize_params, ANNOUNCED_PROTOCOL_VERSION};

    #[test]
    fn doctor_initialize_announces_mcp_spec_revision() {
        const MCP_SPEC_REVISION: &str = "2025-11-25";
        assert_eq!(ANNOUNCED_PROTOCOL_VERSION, MCP_SPEC_REVISION);
        let params = doctor_initialize_params();
        let announced = params.get("protocolVersion").ok().and_then(|value| value.text().ok());
        assert_eq!(announced, Some(MCP_SPEC_REVISION));
    }

    #[test]
    fn doctor_and_jeb_mcp_announced_protocol_versions_agree() {
        let transport = include_str!("../decompiler_client/mcp_transport.rs");
        let declaration = format!("const ANNOUNCED_PROTOCOL_VERSION: &str = \"{ANNOUNCED_PROTOCOL_VERSION}\";");
        assert!(
            transport.contains(&declaration),
            "JEB MCP transport announced protocol version diverged from the doctor"
        );
    }
}

#[cfg(test)]
mod doctor_installation_drift_tests {
    use super::{doctor, object, Json};
    use std::sync::Mutex;

    // doctor() resolves the user home from the process environment, so the one
    // test that moves HOME holds the lock that serialises environment-moving
    // tests; the private lock also keeps repeat runs of this module ordered.
    static HOME_LOCK: Mutex<()> = Mutex::new(());

    // GAP-7.3(c): client registrations that point at another REA install or are
    // absent, and an installed REA skill that lags the catalog, are drift of
    // installed artifacts around the product, not operating defects of it. The
    // drift stays fully reported (informational checks + identity), and the
    // healthy verdict covers the operating surface. At the base tree the same
    // drift-only home produced healthy:false; this test fails there and passes
    // here.
    #[test]
    fn doctor_reports_healthy_when_only_installation_drift_is_present() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = crate::root_hygiene::test_fixture_root("doctor-drift-home");
        let previous_home = std::env::var_os("HOME");
        std::env::set_var("HOME", &dir);
        let result = std::panic::catch_unwind(|| doctor(&object(Vec::new())));
        match previous_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
        let result = result.expect("doctor must not panic on a drift-only home");

        let healthy = result.get("healthy");
        assert!(
            matches!(healthy, Ok(Json::Bool(true))),
            "installation drift must not make the doctor surface unhealthy"
        );

        let informational = result
            .get("informational_checks")
            .expect("informational_checks present")
            .array()
            .expect("informational_checks is an array");
        let names: Vec<String> = informational
            .iter()
            .filter_map(|entry| {
                entry
                    .get("name")
                    .ok()
                    .and_then(|name| name.text().ok())
                    .map(str::to_owned)
            })
            .collect();
        assert!(
            names.iter().any(|name| name == "skill:identity"),
            "skill drift must appear in informational_checks: {names:?}"
        );
        assert!(
            names.iter().any(|name| name.starts_with("registration:")),
            "registration drift must appear in informational_checks: {names:?}"
        );

        // The drift is reported honestly, not hidden: identity.skill names the
        // installed state, and every audited registration stays in
        // identity.registrations with its remediation.
        let skill_state = result
            .get("identity")
            .ok()
            .and_then(|identity| identity.get("skill").ok())
            .and_then(|skill| skill.get("state").ok())
            .and_then(|state| state.text().ok());
        assert_eq!(
            skill_state,
            Some("missing"),
            "a drift-only home has no installed skill"
        );
        let registration_count = result
            .get("identity")
            .ok()
            .and_then(|identity| identity.get("registrations").ok())
            .and_then(|registrations| registrations.array().ok())
            .map(|items| items.len())
            .unwrap_or(0);
        assert!(
            registration_count >= 5,
            "every audited registration stays reported in identity.registrations: {registration_count}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
