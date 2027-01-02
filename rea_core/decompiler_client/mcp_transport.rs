//! JEB operations served by a caller-started MCP engine. REA does not launch JEB.
use super::{object, parse_json, text, Result};
use crate::Json;
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const DEFAULT_ENDPOINT: &str = "http://127.0.0.1:8425/mcp";
const DEFAULT_TIMEOUT_MS: u64 = 60_000;
const MAX_TIMEOUT_MS: u64 = 2_147_483_647;
const CONNECTION_REMEDIATION: &str = "Start a JEB client serving MCP (default http://127.0.0.1:8425/mcp) or set REA_JEB_MCP_URL to the running endpoint.";
const UNREADABLE: &str = "Analysis returned a result REA could not read. Review the reported details; repeating the unchanged request is not expected to succeed.";
const HOST_CONSTRAINT: &str = "JEB MCP endpoint must use a literal loopback host (127.0.0.1 or ::1)";
const ROUTE_CONSTRAINT: &str = "JEB MCP endpoint must use the /mcp route";
const QUERY_CONSTRAINT: &str = "JEB MCP endpoint query strings and fragments are not supported";
const CREDENTIAL_CONSTRAINT: &str = "Embedding credentials in the JEB MCP endpoint is not supported; configure authentication with the engine";
const ABSOLUTE_CONSTRAINT: &str = "Expected an absolute http(s) URL";
const TIMEOUT_INTEGER: &str = "must be a positive decimal integer";
const BODY_LIMIT: usize = 32 * 1024 * 1024;
const ENGINE_TOOLS: [&str; 4] = ["get_client_information", "open_project", "list_units", "decompile_code_item"];
// Same declaration as cli/builtin.rs. Those modules are private, so they cannot share one const.
const ANNOUNCED_PROTOCOL_VERSION: &str = "2025-11-25";

struct Budget {
    ms: u64,
    source: &'static str,
}

struct Endpoint {
    https: bool,
    address: SocketAddr,
    path: String,
}

struct Prepared {
    parameters: Json,
    engine_tool: &'static str,
    arguments: Json,
}

pub(super) fn call(tool: &str, args: &Json) -> Result<Json> {
    let budget = match budget() {
        Ok(budget) => budget,
        Err(error) => return Err(error),
    };
    let (spelling, endpoint) = match selected_endpoint() {
        Ok(endpoint) => endpoint,
        Err(error) => return Err(error),
    };
    let prepared = prepare(tool, args)?;
    exchange(tool, &prepared, &endpoint, &spelling, &budget)
}

fn budget() -> std::result::Result<Budget, String> {
    if let Some(ms) = runtime_override_ms() {
        return Ok(Budget { ms, source: "runtime" });
    }
    match std::env::var("REA_JEB_MCP_TIMEOUT_MS") {
        Err(_) => Ok(Budget { ms: DEFAULT_TIMEOUT_MS, source: "default" }),
        Ok(value) => match parse_timeout(&value) {
            Ok(ms) => Ok(Budget { ms, source: "setting" }),
            Err(constraint) => Err(config_error("REA_JEB_MCP_TIMEOUT_MS", &constraint)),
        },
    }
}

/// The original reads `currentAnalysisOperationSnapshot().overrides["jeb.mcp_timeout_ms"]`.
/// This process stores that override in the analysis-settings table. `inspect_analysis_settings`
/// is the public reader. A runtime row wins over the launch environment, including an invalid one.
fn runtime_override_ms() -> Option<u64> {
    let request = object(vec![("settings", Json::Arr(vec![text("jeb.mcp_timeout_ms")]))]);
    let report = crate::procedures::call("inspect_analysis_settings", &request).ok()?;
    let row = field(&report, "settings").and_then(array_of)?.first()?;
    if field(row, "source").and_then(text_of) != Some("runtime") {
        return None;
    }
    match field(row, "value") {
        Some(Json::Num(value)) => value.parse::<u64>().ok().filter(|ms| (1..=MAX_TIMEOUT_MS).contains(ms)),
        _ => None,
    }
}

fn parse_timeout(value: &str) -> std::result::Result<u64, String> {
    let digits = value.len() >= 1 && value.as_bytes()[0].is_ascii_digit() && value.as_bytes()[0] != b'0' && value.bytes().all(|byte| byte.is_ascii_digit());
    if !digits {
        return Err(TIMEOUT_INTEGER.into());
    }
    let parsed = value.parse::<u128>().unwrap_or(u128::MAX);
    if parsed == 0 || parsed > u128::from(MAX_TIMEOUT_MS) {
        return Err(format!("Too big: expected number to be <={MAX_TIMEOUT_MS}"));
    }
    Ok(parsed as u64)
}

fn selected_endpoint() -> std::result::Result<(String, Endpoint), String> {
    let raw = std::env::var("REA_JEB_MCP_URL").ok();
    let spelling = match raw.as_deref() {
        None | Some("") => DEFAULT_ENDPOINT.to_string(),
        Some(value) => value.to_string(),
    };
    let candidate = match raw.as_deref() {
        None | Some("") => DEFAULT_ENDPOINT,
        Some(value) => value,
    };
    match parse_endpoint(candidate) {
        Ok(endpoint) => Ok((spelling, endpoint)),
        Err(constraint) => Err(config_error("REA_JEB_MCP_URL", &constraint)),
    }
}

fn parse_endpoint(raw: &str) -> std::result::Result<Endpoint, &'static str> {
    let Some(scheme_at) = raw.find("://") else { return Err(ABSOLUTE_CONSTRAINT) };
    let scheme = &raw[..scheme_at];
    let https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else if scheme.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err("Only http and https JEB MCP endpoints are supported");
    } else {
        return Err(ABSOLUTE_CONSTRAINT);
    };
    let rest = &raw[scheme_at + 3..];
    if rest.is_empty() {
        return Err(ABSOLUTE_CONSTRAINT);
    }
    let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..cut];
    let remainder = &rest[cut..];
    if authority.is_empty() {
        return Err(HOST_CONSTRAINT);
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, authority),
    };
    let (host, port) = split_host_port(hostport, https)?;
    if host != "127.0.0.1" && host != "[::1]" {
        return Err(HOST_CONSTRAINT);
    }
    if userinfo.is_some_and(|value| !value.is_empty() && value != ":") {
        return Err(CREDENTIAL_CONSTRAINT);
    }
    let (path, marked) = split_path(remainder);
    if path != "/mcp" && path != "/mcp/" {
        return Err(ROUTE_CONSTRAINT);
    }
    if marked {
        return Err(QUERY_CONSTRAINT);
    }
    let address = SocketAddr::new(host_addr(host)?, port);
    Ok(Endpoint { https, address, path: path.to_string() })
}

fn split_host_port(hostport: &str, https: bool) -> std::result::Result<(&str, u16), &'static str> {
    if let Some(host) = hostport.strip_prefix('[') {
        let Some(end) = host.find(']') else { return Err(ABSOLUTE_CONSTRAINT) };
        let literal = &host[..end];
        let after = &host[end + 1..];
        if literal != "::1" {
            return Err(HOST_CONSTRAINT);
        }
        let port = if let Some(port) = after.strip_prefix(':') {
            parse_port(port)?
        } else if after.is_empty() {
            if https { 443 } else { 80 }
        } else {
            return Err(ABSOLUTE_CONSTRAINT);
        };
        return Ok((&hostport[..=end + 1], port));
    }
    if let Some((host, port)) = hostport.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Ok((host, parse_port(port)?));
        }
        return Err(ABSOLUTE_CONSTRAINT);
    }
    Ok((hostport, if https { 443 } else { 80 }))
}

fn parse_port(value: &str) -> std::result::Result<u16, &'static str> {
    if value.is_empty() || value.len() > 5 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ABSOLUTE_CONSTRAINT);
    }
    value.parse::<u16>().map_err(|_| ABSOLUTE_CONSTRAINT)
}

fn host_addr(host: &str) -> std::result::Result<IpAddr, &'static str> {
    if host == "127.0.0.1" {
        Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
    } else if host == "[::1]" {
        Ok(IpAddr::V6(Ipv6Addr::LOCALHOST))
    } else {
        Err(HOST_CONSTRAINT)
    }
}

fn split_path(remainder: &str) -> (&str, bool) {
    if remainder.is_empty() {
        return ("/", false);
    }
    match remainder.find(['?', '#']) {
        Some(index) => (&remainder[..index], true),
        None => (remainder, false),
    }
}

fn prepare(tool: &str, args: &Json) -> Result<Prepared> {
    match tool {
        "open_jeb_project" => {
            let path = required_string(args, "path")?;
            Ok(Prepared {
                parameters: object(vec![("path", text(path))]),
                engine_tool: "open_project",
                arguments: object(vec![("file_path", text(path))]),
            })
        }
        "list_jeb_units" => {
            let index = optional_u64(args, "index")?.unwrap_or(0);
            let count = optional_u64(args, "count")?.unwrap_or(100);
            let filter = optional_string(args, "filter")?;
            let parent = optional_string(args, "parent_unit_path")?;
            let mut parameters = vec![("index", Json::Num(index.to_string())), ("count", Json::Num(count.to_string()))];
            let mut arguments = parameters.clone();
            if let Some(filter) = filter {
                parameters.push(("filter", text(filter)));
                arguments.push(("filter", text(filter)));
            }
            if let Some(parent) = parent {
                parameters.push(("parent_unit_path", text(parent)));
                arguments.push(("parent_unit_path", text(parent)));
            }
            Ok(Prepared {
                parameters: object_owned(parameters),
                engine_tool: "list_units",
                arguments: object_owned(arguments),
            })
        }
        "decompile_jeb_item" => {
            let item_address = required_string(args, "item_address")?;
            let item_kind = required_string(args, "item_kind")?;
            let unit_path = optional_string(args, "unit_path")?;
            let mut parameters = vec![
                ("item_address", text(item_address)),
                ("item_kind", text(item_kind)),
            ];
            let mut arguments = parameters.clone();
            if let Some(unit_path) = unit_path {
                parameters.push(("unit_path", text(unit_path)));
                arguments.push(("unit_path", text(unit_path)));
            }
            Ok(Prepared {
                parameters: object_owned(parameters),
                engine_tool: "decompile_code_item",
                arguments: object_owned(arguments),
            })
        }
        other => Err(format!("unknown operation {other}")),
    }
}

fn required_string<'a>(value: &'a Json, key: &str) -> Result<&'a str> {
    match field(value, key) {
        Some(Json::Str(text)) if !text.is_empty() => Ok(text),
        _ => Err(input_error(key)),
    }
}

fn optional_string<'a>(value: &'a Json, key: &str) -> Result<Option<&'a str>> {
    match field(value, key) {
        None => Ok(None),
        Some(Json::Str(text)) if !text.is_empty() => Ok(Some(text)),
        _ => Err(input_error(key)),
    }
}

fn optional_u64(value: &Json, key: &str) -> Result<Option<u64>> {
    match field(value, key) {
        None => Ok(None),
        Some(Json::Num(text)) => text.parse::<u64>().map(Some).map_err(|_| input_error(key)),
        _ => Err(input_error(key)),
    }
}

fn field<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
    match value {
        Json::Obj(fields) => fields.get(key),
        _ => None,
    }
}

fn text_of(value: &Json) -> Option<&str> {
    value.text().ok()
}

fn array_of(value: &Json) -> Option<&Vec<Json>> {
    value.array().ok()
}

fn object_owned(fields: Vec<(&str, Json)>) -> Json {
    object(fields)
}

enum Conn {
    Plain(TcpStream),
    Tls(crate::tls_transport::TlsStream),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(stream) => stream.read(buf),
            Conn::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(stream) => stream.write(buf),
            Conn::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Plain(stream) => stream.flush(),
            Conn::Tls(stream) => stream.flush(),
        }
    }
}

struct Clock {
    start: Instant,
    ms: u64,
}

impl Clock {
    fn start(ms: u64) -> Self {
        Self { start: Instant::now(), ms }
    }

    fn remaining(&self) -> Option<Duration> {
        Duration::from_millis(self.ms).checked_sub(self.start.elapsed()).filter(|left| !left.is_zero())
    }
}

fn initialize_announcement() -> (&'static str, Json) {
    let version = ANNOUNCED_PROTOCOL_VERSION;
    let params = object(vec![
        ("protocolVersion", text(version)),
        ("capabilities", object(Vec::new())),
        ("clientInfo", object(vec![("name", text("rea-jeb")), ("version", text("0.0.0"))])),
    ]);
    (version, params)
}

fn exchange(operation: &str, prepared: &Prepared, endpoint: &Endpoint, spelling: &str, budget: &Budget) -> Result<Json> {
    let discovery = Clock::start(budget.ms);
    let mut session = None;
    let (version, params) = initialize_announcement();
    let mut protocol = version.to_string();
    let mut next_id = 1i64;
    let initialized = rpc_owned(endpoint, spelling, budget, operation, &discovery, "discovery", next_id, "initialize", Some(params), &mut session, &protocol)?;
    next_id += 1;
    if let Some(value) = field(&initialized, "protocolVersion").and_then(text_of) {
        protocol = value.to_string();
    }
    rpc_owned(endpoint, spelling, budget, operation, &discovery, "discovery", 0, "notifications/initialized", None, &mut session, &protocol)?;
    list_engine_tools(endpoint, spelling, budget, operation, &discovery, &mut next_id, &mut session, &protocol)?;
    let call = Clock::start(budget.ms);
    let payload = rpc_owned(endpoint, spelling, budget, operation, &call, "tools/call", next_id, "tools/call", Some(object(vec![
        ("name", text(prepared.engine_tool)),
        ("arguments", prepared.arguments.clone()),
    ])), &mut session, &protocol)?;
    next_id += 1;
    let decoded = decode_tool_result(operation, spelling, &prepared.parameters, &payload)?;
    let observation = require_success(operation, spelling, &prepared.parameters, &decoded)?;
    let info = Clock::start(budget.ms);
    let info_payload = rpc_owned(endpoint, spelling, budget, operation, &info, "tools/call", next_id, "tools/call", Some(object(vec![
        ("name", text("get_client_information")),
        ("arguments", object(Vec::new())),
    ])), &mut session, &protocol)?;
    let info_decoded = decode_tool_result(operation, spelling, &object(Vec::new()), &info_payload)?;
    let information = require_success(operation, spelling, &object(Vec::new()), &info_decoded)?;
    let version = match field(&information, "version") {
        None => None,
        Some(Json::Str(value)) => Some(value.clone()),
        _ => return Err(protocol_error(operation, spelling, "JEB omitted or malformed required observation fields", &information)),
    };
    let gui_client = match field(&information, "gui_client") {
        None => Json::Null,
        Some(Json::Bool(value)) => Json::Bool(*value),
        _ => return Err(protocol_error(operation, spelling, "JEB omitted or malformed required observation fields", &information)),
    };
    let engine = object(vec![
        ("name", text("jeb")),
        ("version", version.clone().map(text).unwrap_or(Json::Null)),
        ("endpoint", text(spelling)),
        ("gui_client", gui_client),
    ]);
    let (normalized, limitations) = normalize(operation, prepared, &observation, engine)?;
    Ok(decompiler_evidence(operation, prepared.parameters.clone(), decoded, normalized, version, limitations))
}

fn list_engine_tools(endpoint: &Endpoint, spelling: &str, budget: &Budget, operation: &str, clock: &Clock, next_id: &mut i64, session: &mut Option<String>, protocol: &str) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut cursor: Option<String> = None;
    loop {
        if clock.remaining().is_none() {
            return Err(timeout_error(operation, "discovery", spelling, budget));
        }
        let params = cursor.as_ref().map(|value| object(vec![("cursor", text(value))]));
        let id = *next_id;
        *next_id += 1;
        let page = rpc_owned(endpoint, spelling, budget, operation, clock, "discovery", id, "tools/list", params, session, protocol)?;
        let Some(tools) = field(&page, "tools").and_then(array_of) else {
            return Err(protocol_error(operation, spelling, "JEB MCP omitted or malformed its observation envelope", &page));
        };
        for tool in tools {
            if let Some(name) = field(tool, "name").and_then(text_of) {
                if let Some(known) = ENGINE_TOOLS.iter().find(|known| **known == name) {
                    seen.insert(*known);
                }
            }
        }
        let next = match field(&page, "nextCursor") {
            None => None,
            Some(Json::Str(value)) => Some(value.clone()),
            Some(_) => return Err(protocol_error(operation, spelling, "JEB MCP omitted or malformed its observation envelope", &page)),
        };
        if next.as_ref().is_some_and(|value| cursor.as_ref() == Some(value)) {
            return Err(protocol_error(operation, spelling, "JEB MCP repeated a tool catalog cursor", &page));
        }
        if seen.len() == ENGINE_TOOLS.len() {
            return Ok(());
        }
        match next {
            Some(value) => cursor = Some(value),
            None => return Ok(()),
        }
    }
}

fn connect(endpoint: &Endpoint, timeout: Duration) -> std::io::Result<Conn> {
    let stream = connect_tcp(&endpoint.address, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.set_nodelay(true).ok();
    if endpoint.https {
        let name = match endpoint.address.ip() {
            IpAddr::V4(_) => "127.0.0.1",
            IpAddr::V6(_) => "::1",
        };
        Ok(Conn::Tls(crate::tls_transport::wrap(stream, name)?))
    } else {
        Ok(Conn::Plain(stream))
    }
}

#[cfg(not(windows))]
fn connect_tcp(address: &SocketAddr, timeout: Duration) -> std::io::Result<TcpStream> {
    TcpStream::connect_timeout(address, timeout)
}

// Windows retransmits a refused loopback SYN for about 2s. Node disables those
// retransmissions with SIO_TCP_INITIAL_RTO, so a closed port reports refusal
// before a budget shorter than that delay elapses.
#[cfg(windows)]
fn connect_tcp(address: &SocketAddr, timeout: Duration) -> std::io::Result<TcpStream> {
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::{FromRawSocket, RawSocket};
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAStartup(version: u16, data: *mut WsaData) -> i32;
        fn socket(family: i32, kind: i32, protocol: i32) -> usize;
        fn connect(socket: usize, addr: *const u8, len: i32) -> i32;
        fn closesocket(socket: usize) -> i32;
        fn ioctlsocket(socket: usize, cmd: i32, arg: *mut u32) -> i32;
        fn getsockopt(socket: usize, level: i32, name: i32, value: *mut i32, len: *mut i32) -> i32;
        fn WSAGetLastError() -> i32;
        fn WSAIoctl(socket: usize, code: u32, input: *const u8, input_len: u32, output: *mut u8, output_len: u32, returned: *mut u32, overlapped: *mut u8, completion: *mut u8) -> i32;
        fn select(nfds: i32, read: *mut u8, write: *mut FdSet, except: *mut FdSet, timeout: *const Timeval) -> i32;
    }
    #[repr(C)]
    struct WsaData { word: u16, high: u16, description: [u8; 257], status: [u8; 129], max_sockets: u16, max_udp: u16, vendor: *mut u8 }
    #[repr(C)]
    struct Rto { rtt: u16, max_syn: u8 }
    #[repr(C)]
    struct FdSet { count: u32, sockets: [usize; 64] }
    #[repr(C)]
    struct Timeval { sec: i32, usec: i32 }
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 23;
    const SOCK_STREAM: i32 = 1;
    const SOL_SOCKET: i32 = 0xffff;
    const SO_ERROR: i32 = 0x1007;
    const FIONBIO: i32 = 0x8004667Eu32 as i32;
    const SIO_TCP_INITIAL_RTO: u32 = 0x98000011;
    const WSAEWOULDBLOCK: i32 = 10035;
    const INVALID: usize = usize::MAX;
    struct Owned(usize);
    impl Owned {
        fn fail(&self) -> std::io::Error { std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }) }
    }
    impl Drop for Owned {
        fn drop(&mut self) { if self.0 != INVALID { unsafe { closesocket(self.0) }; } }
    }
    static STARTED: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    let started = *STARTED.get_or_init(|| unsafe { WSAStartup(0x0202, &mut zeroed::<WsaData>()) });
    if started != 0 { return Err(std::io::Error::from_raw_os_error(started)); }
    let family = if address.is_ipv4() { AF_INET } else { AF_INET6 };
    let raw = unsafe { socket(family, SOCK_STREAM, 0) };
    if raw == INVALID { return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() })); }
    let owned = Owned(raw);
    if address.ip().is_loopback() {
        let mut rto = Rto { rtt: 254, max_syn: 254 };
        let mut returned = 0u32;
        unsafe {
            WSAIoctl(owned.0, SIO_TCP_INITIAL_RTO, &mut rto as *mut Rto as *const u8, size_of::<Rto>() as u32, std::ptr::null_mut(), 0, &mut returned, std::ptr::null_mut(), std::ptr::null_mut());
        }
    }
    let mut nonblocking = 1u32;
    if unsafe { ioctlsocket(owned.0, FIONBIO, &mut nonblocking) } != 0 { return Err(owned.fail()); }
    let bytes = socket_address(address);
    let code = unsafe { connect(owned.0, bytes.as_ptr(), bytes.len() as i32) };
    if code != 0 {
        let error = unsafe { WSAGetLastError() };
        if error != WSAEWOULDBLOCK { return Err(std::io::Error::from_raw_os_error(error)); }
        let mut write = FdSet { count: 1, sockets: [0; 64] };
        let mut except = FdSet { count: 1, sockets: [0; 64] };
        write.sockets[0] = owned.0;
        except.sockets[0] = owned.0;
        let wait = Timeval { sec: i32::try_from(timeout.as_secs()).unwrap_or(i32::MAX), usec: timeout.subsec_micros() as i32 };
        let selected = unsafe { select(0, std::ptr::null_mut(), &mut write, &mut except, &wait) };
        if selected == 0 { return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "connection timed out")); }
        if selected < 0 { return Err(owned.fail()); }
        let mut so = 0i32;
        let mut so_len = size_of::<i32>() as i32;
        if unsafe { getsockopt(owned.0, SOL_SOCKET, SO_ERROR, &mut so, &mut so_len) } != 0 { return Err(owned.fail()); }
        if so != 0 { return Err(std::io::Error::from_raw_os_error(so)); }
    }
    let mut blocking = 0u32;
    if unsafe { ioctlsocket(owned.0, FIONBIO, &mut blocking) } != 0 { return Err(owned.fail()); }
    let socket = owned.0;
    std::mem::forget(owned);
    Ok(unsafe { TcpStream::from_raw_socket(socket as RawSocket) })
}

#[cfg(windows)]
fn socket_address(address: &SocketAddr) -> Vec<u8> {
    match address {
        SocketAddr::V4(value) => {
            let mut bytes = vec![0u8; 16];
            bytes[0] = 2;
            let port = value.port();
            bytes[2] = (port >> 8) as u8;
            bytes[3] = port as u8;
            bytes[4..8].copy_from_slice(&value.ip().octets());
            bytes
        }
        SocketAddr::V6(value) => {
            let mut bytes = vec![0u8; 28];
            bytes[0] = 23;
            let port = value.port();
            bytes[2] = (port >> 8) as u8;
            bytes[3] = port as u8;
            bytes[8..24].copy_from_slice(&value.ip().octets());
            bytes[24..28].copy_from_slice(&value.scope_id().to_ne_bytes());
            bytes
        }
    }
}

fn rpc_owned(endpoint: &Endpoint, spelling: &str, budget: &Budget, operation: &str, clock: &Clock, phase: &str, id: i64, method: &str, params: Option<Json>, session: &mut Option<String>, protocol: &str) -> Result<Json> {
    let Some(timeout) = clock.remaining() else {
        return Err(timeout_error(operation, phase, spelling, budget));
    };
    let mut stream = connect(endpoint, timeout).map_err(|error| io_error(operation, phase, spelling, budget, error))?;
    rpc(&mut stream, endpoint, spelling, budget, operation, phase, if id == 0 { None } else { Some(id) }, method, params, session, protocol)
}

fn rpc(stream: &mut Conn, endpoint: &Endpoint, spelling: &str, budget: &Budget, operation: &str, phase: &str, id: Option<i64>, method: &str, params: Option<Json>, session: &mut Option<String>, protocol: &str) -> Result<Json> {
    let mut message = Vec::new();
    message.push(("jsonrpc".to_string(), text("2.0")));
    if let Some(id) = id {
        message.push(("id".to_string(), Json::Num(id.to_string())));
    }
    message.push(("method".to_string(), text(method)));
    if let Some(params) = params {
        message.push(("params".to_string(), params));
    }
    let body = Json::Obj(message.into_iter().collect()).string().into_bytes();
    let host = match endpoint.address.ip() {
        IpAddr::V4(ip) => format!("{ip}:{}", endpoint.address.port()),
        IpAddr::V6(ip) => format!("[{ip}]:{}", endpoint.address.port()),
    };
    let mut headers = format!(
        "POST {} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\nMCP-Protocol-Version: {protocol}\r\n",
        endpoint.path,
        body.len()
    );
    if let Some(value) = session.as_deref() {
        headers.push_str("Mcp-Session-Id: ");
        headers.push_str(value);
        headers.push_str("\r\n");
    }
    headers.push_str("\r\n");
    stream.write_all(headers.as_bytes()).and_then(|_| stream.write_all(&body)).map_err(|error| io_error(operation, phase, spelling, budget, error))?;
    let response = read_response(stream).map_err(|error| io_error(operation, phase, spelling, budget, error))?;
    if let Some(value) = response.headers.iter().find(|(name, _)| name == "mcp-session-id").map(|(_, value)| value.clone()) {
        *session = Some(value);
    }
    if id.is_none() {
        return Ok(Json::Null);
    }
    if !(200..300).contains(&response.status) {
        return Err(protocol_error(operation, spelling, "JEB MCP omitted or malformed its observation envelope", &text(format!("HTTP {}", response.status))));
    }
    let payload = decode_http_body(&response).map_err(|reason| protocol_error(operation, spelling, &reason, &text(reason.clone())))?;
    if field(&payload, "error").is_some() {
        return Err(protocol_error(operation, spelling, "JEB MCP omitted or malformed its observation envelope", &payload));
    }
    match field(&payload, "result") {
        Some(result) => Ok(result.clone()),
        None => Err(protocol_error(operation, spelling, "JEB MCP omitted or malformed its observation envelope", &payload)),
    }
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn read_response(stream: &mut Conn) -> std::io::Result<HttpResponse> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if raw.len() > 65_536 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "JEB MCP response headers exceeded 64 KiB"));
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "JEB MCP closed the connection"));
        }
        raw.extend_from_slice(&chunk[..read]);
        if let Some(index) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break index;
        }
    };
    let header_bytes = raw[..header_end].to_vec();
    let mut body = raw[header_end + 4..].to_vec();
    let header_text = String::from_utf8_lossy(&header_bytes);
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line.split_whitespace().nth(1).and_then(|value| value.parse().ok()).unwrap_or(0);
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let length = headers.iter().find(|(name, _)| name == "content-length").and_then(|(_, value)| value.parse::<usize>().ok());
    let chunked = headers.iter().any(|(name, value)| name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked"));
    if let Some(length) = length {
        if length > BODY_LIMIT {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "JEB MCP response exceeded 32 MiB"));
        }
        while body.len() < length {
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "JEB MCP closed the connection"));
            }
            body.extend_from_slice(&chunk[..read]);
            if body.len() > BODY_LIMIT {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "JEB MCP response exceeded 32 MiB"));
            }
        }
        body.truncate(length);
    } else if chunked {
        body = read_chunked(stream, body)?;
    } else if status != 202 && status != 204 {
        loop {
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
            if body.len() > BODY_LIMIT {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "JEB MCP response exceeded 32 MiB"));
            }
        }
    }
    Ok(HttpResponse { status, headers, body })
}

fn read_chunked(stream: &mut Conn, mut buffered: Vec<u8>) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let line = loop {
            if let Some(index) = buffered.windows(2).position(|window| window == b"\r\n") {
                let line = buffered[..index].to_vec();
                buffered.drain(..index + 2);
                break line;
            }
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "JEB MCP closed the connection"));
            }
            buffered.extend_from_slice(&chunk[..read]);
        };
        let size_text = String::from_utf8_lossy(&line);
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16).map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        if size == 0 {
            return Ok(output);
        }
        if output.len().saturating_add(size) > BODY_LIMIT {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "JEB MCP response exceeded 32 MiB"));
        }
        while buffered.len() < size + 2 {
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "JEB MCP closed the connection"));
            }
            buffered.extend_from_slice(&chunk[..read]);
        }
        output.extend_from_slice(&buffered[..size]);
        buffered.drain(..size + 2);
    }
}

fn decode_http_body(response: &HttpResponse) -> std::result::Result<Json, String> {
    if response.body.is_empty() {
        return Ok(object(Vec::new()));
    }
    let content_type = response.headers.iter().find(|(name, _)| name == "content-type").map(|(_, value)| value.as_str()).unwrap_or("");
    let text = std::str::from_utf8(&response.body).map_err(|_| "JEB MCP returned malformed JSON text".to_string())?;
    if content_type.contains("text/event-stream") {
        let mut data = String::new();
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("data:") {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(value.trim_start());
            }
        }
        return parse_json(data.trim()).map_err(|_| "JEB MCP returned malformed JSON text".to_string());
    }
    parse_json(text.trim()).map_err(|_| "JEB MCP returned malformed JSON text".to_string())
}

fn decode_tool_result(operation: &str, spelling: &str, input: &Json, result: &Json) -> Result<Json> {
    if let Some(structured) = field(result, "structuredContent") {
        if matches!(structured, Json::Obj(_)) {
            return finish_tool_result(operation, spelling, input, result, structured.clone());
        }
    }
    let content = field(result, "content").and_then(array_of);
    let texts: Vec<&str> = content.into_iter().flatten().filter_map(|block| {
        if field(block, "type").and_then(text_of) == Some("text") {
            field(block, "text").and_then(text_of)
        } else {
            None
        }
    }).collect();
    if texts.len() != 1 {
        return Err(protocol_error(operation, spelling, "JEB MCP omitted a single structured or text result; unsupported content cannot establish an empty observation.", result));
    }
    match parse_json(texts[0]) {
        Ok(value) if matches!(value, Json::Obj(_)) => finish_tool_result(operation, spelling, input, result, value),
        Ok(_) if flag(result, "isError") => finish_tool_result(operation, spelling, input, result, text(texts[0])),
        _ if flag(result, "isError") => finish_tool_result(operation, spelling, input, result, text(texts[0])),
        _ => Err(protocol_error(operation, spelling, "JEB MCP returned malformed JSON text", result)),
    }
}

fn finish_tool_result(operation: &str, spelling: &str, input: &Json, result: &Json, decoded: Json) -> Result<Json> {
    // A tool-level isError is a failure at the transport boundary whatever
    // the content looks like: a structured failure envelope supplies the
    // message the refusal carries, a plain-text result supplies its own text,
    // and an error-marked result never travels on as Ok.
    if flag(result, "isError") {
        if is_failure_envelope(&decoded) {
            return Err(refusal(operation, spelling, input, &decoded));
        }
        let message = match &decoded {
            Json::Str(value) => value.clone(),
            _ => field(&decoded, "text").and_then(text_of).unwrap_or("error-marked result without a JEB failure envelope").to_owned(),
        };
        return Err(protocol_error(operation, spelling, &format!("JEB MCP tool failed: {message}"), result));
    }
    let _ = input;
    Ok(decoded)
}

fn is_failure_envelope(value: &Json) -> bool {
    matches!(field(value, "success"), Some(Json::Bool(false)))
}

fn flag(value: &Json, key: &str) -> bool {
    matches!(field(value, key), Some(Json::Bool(true)))
}

fn require_success(operation: &str, spelling: &str, input: &Json, payload: &Json) -> Result<Json> {
    match field(payload, "success") {
        Some(Json::Bool(true)) => Ok(payload.clone()),
        Some(Json::Bool(false)) => Err(refusal(operation, spelling, input, payload)),
        _ => Err(protocol_error(operation, spelling, "JEB MCP omitted or malformed its observation envelope", payload)),
    }
}

fn refusal(operation: &str, spelling: &str, input: &Json, payload: &Json) -> String {
    let error = field(payload, "error");
    let candidates = [
        error.and_then(|value| field(value, "message")).and_then(text_of),
        field(payload, "message").and_then(text_of),
        error.and_then(|value| field(value, "code")).and_then(text_of),
    ];
    let line = candidates.into_iter().flatten().find(|value| !value.trim().is_empty()).unwrap_or("");
    if line.contains("java.lang.OutOfMemoryError") {
        return exhaustion(operation, spelling, input, payload, line);
    }
    let message = if line.is_empty() { "The engine refused the request" } else { line };
    let diagnostics = object(vec![
        ("endpoint", text(spelling)),
        ("upstream_response", payload.clone()),
        ("input", input.clone()),
    ]);
    adapter_error(operation, message, diagnostics)
}

fn exhaustion(operation: &str, spelling: &str, input: &Json, payload: &Json, line: &str) -> String {
    let area = if line.contains("Java heap space") {
        "heap"
    } else if line.contains("GC overhead limit exceeded") {
        "gc-overhead"
    } else if line.contains("Metaspace") {
        "metaspace"
    } else if line.contains("Requested array size exceeds VM limit") {
        "array-size"
    } else if line.contains("unable to create native thread") {
        "native-thread"
    } else {
        ""
    };
    let threads = area == "native-thread";
    let message = format!(
        "JEB reported that its Java virtual machine ran out of memory{}. This is the engine's report and does not prove the exact allocation failure.",
        if threads { " (unable to create a native thread)" } else { "" }
    );
    let remediation = match area {
        "heap" => "REA does not set JEB's Java heap. Restart the JEB client with a larger maximum heap (-Xmx), or select a smaller input.",
        "gc-overhead" => "REA does not set JEB's Java heap. The engine JVM spent nearly all its time collecting garbage; restart the JEB client with a larger maximum heap (-Xmx), or select a smaller input.",
        "metaspace" => "REA does not set JEB's class metadata limit. Restart the JEB client with a larger -XX:MaxMetaspaceSize; a larger heap (-Xmx) does not raise it.",
        "array-size" => "The engine requested an array larger than the JVM allows; a larger heap (-Xmx) does not lift this limit. Select a smaller input.",
        "native-thread" => "The engine JVM could not create a native thread. Reduce concurrent work in the JEB client or review the engine host's thread and process limits; a larger heap (-Xmx) does not help.",
        _ => "REA does not set the memory limits of JEB's JVM. Review the reported out-of-memory line and the JEB client's JVM memory settings, or select a smaller input.",
    };
    let diagnostics = object(vec![
        ("endpoint", text(spelling)),
        ("upstream_response", payload.clone()),
        ("input", input.clone()),
        ("jvm_exhaustion_area", if area.is_empty() { Json::Null } else { text(area) }),
    ]);
    error_envelope(
        "resource_constraint",
        "resource_constraint",
        &message,
        threads,
        remediation,
        None,
        object(vec![
            ("operation", text(operation)),
            ("resource", text(if threads { "capacity" } else { "memory" })),
            ("reason", text(&message)),
            ("reported_limits", Json::Null),
            ("diagnostics", diagnostics),
        ]),
    )
}

fn normalize(operation: &str, prepared: &Prepared, observation: &Json, engine: Json) -> Result<(Json, Vec<String>)> {
    match operation {
        "open_jeb_project" => {
            let input_files = units_or_files(observation, "input_files", true)?;
            let units = units_or_files(observation, "units", false)?;
            let normalized = object(vec![
                ("engine", engine),
                ("project_name", nullish(observation, "name")),
                ("creation_datetime", nullish(observation, "creation_datetime")),
                ("input_files", input_files),
                ("units", units),
            ]);
            Ok((normalized, vec!["JEB resolves and analyzes the artifact on the engine host; REA did not open the target itself.".into()]))
        }
        "list_jeb_units" => {
            let units = units_or_files(observation, "units", false)?;
            let count = field(&prepared.parameters, "count").and_then(|value| match value { Json::Num(text) => text.parse::<u64>().ok(), _ => None }).unwrap_or(100);
            let length = field(&units, "length").map(|_| 0).unwrap_or_else(|| match &units { Json::Arr(values) => values.len() as u64, _ => 0 });
            let coverage = if length < count { "complete" } else { "partial" };
            let normalized = object(vec![
                ("engine", engine),
                ("filter", nullish(&prepared.parameters, "filter")),
                ("parent_unit_path", nullish(&prepared.parameters, "parent_unit_path")),
                ("index", field(&prepared.parameters, "index").cloned().unwrap_or(Json::Num("0".into()))),
                ("count", field(&prepared.parameters, "count").cloned().unwrap_or(Json::Num("100".into()))),
                ("units", units),
                ("coverage", text(coverage)),
            ]);
            Ok((normalized, vec!["The engine caps unit pages at 100; a full page means more units may exist.".into()]))
        }
        "decompile_jeb_item" => {
            let decompiled = match field(observation, "text").and_then(text_of) {
                Some(value) => value.to_string(),
                None => return Err("decompile text".into()),
            };
            let unit_path = field(&prepared.parameters, "unit_path").cloned();
            let normalized = object(vec![
                ("engine", engine),
                ("unit_path", unit_path.clone().unwrap_or(Json::Null)),
                ("item_address", field(&prepared.parameters, "item_address").cloned().unwrap_or(Json::Null)),
                ("item_kind", field(&prepared.parameters, "item_kind").cloned().unwrap_or(Json::Null)),
                ("text", text(decompiled)),
            ]);
            let limitations = if unit_path.is_none() {
                vec!["The engine selected the project's first code unit implicitly; the effective unit identity is unknown.".into()]
            } else {
                Vec::new()
            };
            Ok((normalized, limitations))
        }
        _ => Err(format!("unknown operation {operation}")),
    }
}

fn units_or_files(observation: &Json, key: &str, files: bool) -> Result<Json> {
    let Some(Json::Arr(values)) = field(observation, key) else {
        return Err(format!("missing {key}"));
    };
    let mut rows = Vec::new();
    for value in values {
        if files {
            let name = field(value, "file_name").and_then(text_of).ok_or_else(|| format!("missing file_name"))?;
            let size = match field(value, "file_size") {
                Some(Json::Num(text)) if text.parse::<u64>().is_ok() => text.clone(),
                _ => return Err("missing file_size".into()),
            };
            let hash = field(value, "contents_sha256_hash").and_then(text_of).ok_or_else(|| "missing contents_sha256_hash".to_string())?;
            rows.push(object(vec![
                ("file_name", text(name)),
                ("file_size", Json::Num(size)),
                ("contents_sha256_hash", text(hash)),
            ]));
        } else {
            let path = field(value, "unit_path").and_then(text_of).ok_or_else(|| "missing unit_path".to_string())?;
            let kind = field(value, "unit_type").and_then(text_of).ok_or_else(|| "missing unit_type".to_string())?;
            rows.push(object(vec![("unit_path", text(path)), ("unit_type", text(kind))]));
        }
    }
    Ok(Json::Arr(rows))
}

fn nullish(value: &Json, key: &str) -> Json {
    match field(value, key) {
        None | Some(Json::Null) => Json::Null,
        Some(Json::Str(text)) => Json::Str(text.clone()),
        Some(other) => other.clone(),
    }
}

fn decompiler_evidence(tool: &str, parameters: Json, raw: Json, normalized: Json, version: Option<String>, limitations: Vec<String>) -> Json {
    let provider = object(vec![
        ("id", text("jeb")),
        ("name", text("JEB")),
        ("version", version.map(text).unwrap_or(Json::Null)),
    ]);
    let identity = object(vec![("kind", text("unknown")), ("reason", text("not-observed"))]);
    let subject = object(vec![
        ("identity", identity.clone()),
        ("name", Json::Null),
        ("local_path", Json::Null),
    ]);
    let confidence = if tool == "decompile_jeb_item" { "derived" } else { "observed" };
    let limit_json = Json::Arr(limitations.iter().map(|value| text(value.as_str())).collect());
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // that reads the record back on one derivation, so the record this
    // producer publishes is a record the canonical verifier accepts.
    crate::evidence_bundle::seal_evidence_record(object(vec![
        ("evidence_format", Json::Num("2".into())),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Json::Null),
        ("predicate_type", text("rea.analysis")),
        ("operation", text(tool)),
        ("parameters", parameters),
        ("raw_result", raw),
        ("normalized_result", normalized),
        ("confidence", text(confidence)),
        ("authority", text("analyst-inference")),
        ("environment", Json::Null),
        ("limitations", limit_json),
        ("relationship_coverage", Json::Null),
        ("locations", Json::Arr(Vec::new())),
        ("evidence_links", Json::Arr(Vec::new())),
    ]))
}

fn io_error(operation: &str, phase: &str, spelling: &str, budget: &Budget, error: std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::TimedOut || error.kind() == std::io::ErrorKind::WouldBlock {
        return timeout_error(operation, phase, spelling, budget);
    }
    fetch_failed(operation, spelling)
}

fn fetch_failed(operation: &str, spelling: &str) -> String {
    error_envelope(
        "capability_unavailable",
        "unsupported_provider",
        CONNECTION_REMEDIATION,
        false,
        CONNECTION_REMEDIATION,
        None,
        object(vec![
            ("provider_id", text("jeb")),
            ("operation", text(operation)),
            ("reason", text("fetch failed")),
            ("diagnostics", object(vec![("endpoint", text(spelling))])),
        ]),
    )
}

fn timeout_error(operation: &str, phase: &str, spelling: &str, budget: &Budget) -> String {
    let phase_name = if phase == "discovery" { "catalog discovery" } else { phase };
    let message = format!("This request reached REA's configured JEB {phase_name} deadline of {} ms (deadlineExpired).", budget.ms);
    let remediation = format!(
        "jeb.mcp_timeout_ms is {} ms (source {}; default {DEFAULT_TIMEOUT_MS} ms, floor 1 ms, maximum {MAX_TIMEOUT_MS} ms). It can be changed at runtime with update_analysis_settings. The launch seed is REA_JEB_MCP_TIMEOUT_MS. The same setting raises catalog discovery and each tools/call. Allow execution, cleanup and delivery headroom in the outer MCP client deadline. Confirm outstanding work and cleanup before retrying.",
        budget.ms, budget.source
    );
    let limit = object(vec![
        ("setting", text("jeb.mcp_timeout_ms")),
        ("effective_value", Json::Num(budget.ms.to_string())),
        ("source", text(budget.source)),
        ("unit", text("ms")),
        ("minimum", Json::Num("1".into())),
        ("maximum", Json::Num(MAX_TIMEOUT_MS.to_string())),
        ("applies_at", text("next_operation")),
        ("agent_editable", Json::Bool(true)),
        ("scope", text("rea-runtime")),
        ("update_mode", text("runtime")),
        ("pending_restart", Json::Bool(false)),
    ]);
    error_envelope(
        "provider_timeout",
        "timeout",
        &message,
        true,
        &remediation,
        Some(object(vec![
            ("kind", text("inspect_timeout_state")),
            ("operation", text(operation)),
            ("timeout_ms", Json::Num(budget.ms.to_string())),
        ])),
        object(vec![
            ("operation", text(operation)),
            ("timeout_ms", Json::Num(budget.ms.to_string())),
            ("limit", limit),
            ("diagnostics", object(vec![("endpoint", text(spelling))])),
        ]),
    )
}

fn protocol_error(_operation: &str, spelling: &str, reason: &str, upstream: &Json) -> String {
    error_envelope(
        "unreadable_output",
        "execution_failure",
        UNREADABLE,
        false,
        UNREADABLE,
        None,
        object(vec![
            ("diagnostics", object(vec![
                ("endpoint", text(spelling)),
                ("reason", text(reason)),
                ("upstream_response", upstream.clone()),
            ])),
        ]),
    )
}

fn adapter_error(operation: &str, message: &str, diagnostics: Json) -> String {
    let text_message = format!("The jeb provider could not complete {operation}, and REA did not classify the failure. Any reason the provider reported is in details.diagnostics.");
    let _ = text_message;
    error_envelope(
        "execution_failure",
        "execution_failure",
        message,
        false,
        message,
        None,
        object(vec![
            ("provider_id", text("jeb")),
            ("operation", text(operation)),
            ("diagnostics", diagnostics),
        ]),
    )
}

fn config_error(setting: &str, constraint: &str) -> String {
    let message = format!("REA configuration is invalid: {setting}: {constraint}.");
    let remediation = format!("Correct {setting} in the environment that starts REA (your shell or the MCP client's registration), then rerun.");
    error_envelope(
        "configuration_invalid",
        "invalid_input",
        &message,
        false,
        &remediation,
        None,
        object(vec![("settings", Json::Arr(vec![object(vec![("setting", text(setting)), ("constraint", text(constraint))])]))]),
    )
}

fn input_error(key: &str) -> String {
    format!("missing {key}")
}

fn error_envelope(code: &str, category: &str, message: &str, retryable: bool, remediation: &str, recovery: Option<Json>, details: Json) -> String {
    let mut fields = vec![
        ("code", text(code)),
        ("category", text(category)),
        ("message", text(message)),
        ("retryable", Json::Bool(retryable)),
        ("remediation", object(vec![("action", text(remediation))])),
    ];
    if let Some(recovery) = recovery {
        fields.push(("recovery", recovery));
    }
    fields.push(("details", details));
    object(vec![("error", object(fields))]).string()
}

#[cfg(test)]
mod protocol_version_tests {
    use super::{field, initialize_announcement, text_of, ANNOUNCED_PROTOCOL_VERSION};

    #[test]
    fn jeb_mcp_initialize_announces_mcp_spec_revision() {
        const MCP_SPEC_REVISION: &str = "2025-11-25";
        let (version, params) = initialize_announcement();
        assert_eq!(version, ANNOUNCED_PROTOCOL_VERSION);
        assert_eq!(version, MCP_SPEC_REVISION);
        assert_eq!(field(&params, "protocolVersion").and_then(text_of), Some(MCP_SPEC_REVISION));
    }
}

#[cfg(test)]
mod error_marked_result_tests {
    use super::{decode_tool_result, object, text, Json};

    /// A tool-level isError becomes an Err whatever the content shape: a
    /// structured failure envelope supplies the message the refusal carries.
    /// The base behavior returned Ok for an error-marked result whose text
    /// parsed into a failure envelope, because the envelope read as a
    /// success-shape observation.
    #[test]
    fn tool_level_is_error_with_failure_envelope_is_err() {
        let envelope = object(vec![
            ("success", Json::Bool(false)),
            ("error", object(vec![("message", text("device refused the operation"))])),
        ]);
        let result = object(vec![
            ("content", Json::Arr(vec![object(vec![("type", text("text")), ("text", text(envelope.string()))])])),
            ("isError", Json::Bool(true)),
        ]);
        let decoded = decode_tool_result("decompile", "test-endpoint", &object(Vec::new()), &result);
        match decoded {
            Err(reason) => assert!(
                reason.contains("device refused the operation"),
                "the envelope's own message must reach the error: {reason}"
            ),
            Ok(value) => panic!("an error-marked result must be an Err, not Ok: {}", value.string()),
        }
    }

    /// An error-marked result whose text is not JSON at all is an error that
    /// carries the raw text, not a malformed-output protocol error that
    /// drops it.
    #[test]
    fn tool_level_is_error_without_envelope_is_err() {
        let result = object(vec![
            ("content", Json::Arr(vec![object(vec![
                ("type", text("text")),
                ("text", text("the device dropped the connection")),
            ])])),
            ("isError", Json::Bool(true)),
        ]);
        let decoded = decode_tool_result("decompile", "test-endpoint", &object(Vec::new()), &result);
        match decoded {
            Err(reason) => assert!(
                reason.contains("the device dropped the connection"),
                "the raw error text must reach the error: {reason}"
            ),
            Ok(value) => panic!("an error-marked result must be an Err, not Ok: {}", value.string()),
        }
    }
}
