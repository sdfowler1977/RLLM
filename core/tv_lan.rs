//! Shared LAN television helpers.
//!
//! Pairing tokens, client keys and pinned leaves live in the app's private
//! data directory. Nothing here writes the working directory on Android, and
//! nothing here is a device secret checked into the tree.

use super::{Json, Json::*, Result, obj, parse, s};
use super::rea_owned::{digest, get, hex, n, text};
use super::websocket::ByteStream;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(test)]
thread_local! {
    static TEST_DIR: std::cell::RefCell<Option<PathBuf>> = std::cell::RefCell::new(None);
}

#[cfg(test)]
static TEST_DIR_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[cfg(test)]
pub struct TestDir {
    path: PathBuf,
    previous: Option<PathBuf>,
}

#[cfg(test)]
impl TestDir {
    pub fn enter() -> Self {
        let n = TEST_DIR_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("rllm-tv-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("tv test dir");
        let previous = TEST_DIR.with(|cell| cell.replace(Some(path.clone())));
        Self { path, previous }
    }
}

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        TEST_DIR.with(|cell| *cell.borrow_mut() = self.previous.clone());
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
fn test_override() -> Option<PathBuf> {
    TEST_DIR.with(|cell| cell.borrow().clone())
}

#[cfg(not(test))]
fn test_override() -> Option<PathBuf> {
    None
}

fn env_absolute(key: &str) -> Option<PathBuf> {
    let value = std::env::var(key).ok()?;
    if value.is_empty() || value.contains('\0') {
        return None;
    }
    let path = PathBuf::from(&value);
    if path.is_absolute() { Some(path) } else { None }
}

fn non_empty_env(key: &str) -> Option<String> {
    let value = std::env::var(key).ok()?;
    if value.is_empty() || value.contains('\0') { None } else { Some(value) }
}

/// Directory for TV tokens, client keys and certificate pins.
pub fn private_tv_dir() -> Result<PathBuf> {
    if let Some(dir) = test_override() {
        std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        return Ok(dir);
    }
    if let Some(dir) = env_absolute("RLLM_TV_DATA_DIR") {
        std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        return Ok(dir);
    }
    // The Android app sets REA_DATA_DIR to its private files/rea directory.
    if let Some(root) = env_absolute("REA_DATA_DIR") {
        let dir = root.join("tv");
        std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        return Ok(dir);
    }
    if let Some(root) = env_absolute("RLLM_APP_FILES").or_else(|| env_absolute("RLLM_FILES_DIR")) {
        let dir = root.join("rllm").join("tv");
        std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        return Ok(dir);
    }
    if let Some(base) = non_empty_env("XDG_DATA_HOME") {
        let dir = PathBuf::from(base).join("rllm").join("tv");
        std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        return Ok(dir);
    }
    if let Some(base) = non_empty_env("LOCALAPPDATA") {
        let dir = PathBuf::from(base).join("rllm").join("tv");
        std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        return Ok(dir);
    }
    if let Some(home) = non_empty_env("HOME") {
        if home != "." && Path::new(&home).is_absolute() {
            let dir = PathBuf::from(home).join(".local").join("share").join("rllm").join("tv");
            std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
            return Ok(dir);
        }
    }
    #[cfg(target_os = "android")]
    {
        for candidate in [
            "/data/user/0/com.local.client/files",
            "/data/user/0/com.local.client.lab/files",
            "/data/data/com.local.client/files",
            "/data/data/com.local.client.lab/files",
        ] {
            let root = Path::new(candidate);
            if root.is_dir() {
                let dir = root.join("rllm").join("tv");
                std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
                return Ok(dir);
            }
        }
        return Err("TV data directory is not available in the app files directory".into());
    }
    #[cfg(not(target_os = "android"))]
    {
        Err("TV data directory is not available".into())
    }
}

fn store_file() -> Result<PathBuf> {
    Ok(private_tv_dir()?.join("tv-devices.json"))
}

struct Device {
    kind: String,
    host: String,
    pin: String,
    token: String,
    client_key: String,
    mac: String,
    secure: bool,
    port: u64,
}

fn load_devices() -> Vec<Device> {
    let Ok(path) = store_file() else { return Vec::new() };
    let Ok(raw) = std::fs::read_to_string(path) else { return Vec::new() };
    let Ok(parsed) = parse(&raw) else { return Vec::new() };
    let Ok(Arr(rows)) = parsed.get("devices") else { return Vec::new() };
    rows.iter().filter_map(|row| {
        let kind = text(row, "kind").trim().to_string();
        let host = text(row, "host").trim().to_string();
        if kind.is_empty() || host.is_empty() { return None; }
        Some(Device {
            kind,
            host,
            pin: text(row, "pin").to_string(),
            token: text(row, "token").to_string(),
            client_key: text(row, "client_key").to_string(),
            mac: text(row, "mac").to_string(),
            secure: matches!(get(row, "secure"), Bool(true)),
            port: super::rea_owned::num(row, "port"),
        })
    }).collect()
}

fn device_json(row: &Device) -> Json {
    let mut fields = vec![
        ("host", s(&row.host)),
        ("kind", s(&row.kind)),
    ];
    if !row.client_key.is_empty() { fields.push(("client_key", s(&row.client_key))); }
    if !row.mac.is_empty() { fields.push(("mac", s(&row.mac))); }
    if !row.pin.is_empty() { fields.push(("pin", s(&row.pin))); }
    if row.port != 0 { fields.push(("port", n(row.port))); }
    if row.secure { fields.push(("secure", Bool(true))); }
    if !row.token.is_empty() { fields.push(("token", s(&row.token))); }
    obj(fields)
}

fn write_private(path: &Path, body: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|error| error.to_string())?;
        file.write_all(body.as_bytes()).map_err(|error| error.to_string())?;
        return Ok(());
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, body).map_err(|error| error.to_string())
    }
}

fn save_devices(rows: &[Device]) -> Result<()> {
    let path = store_file()?;
    let body = obj(vec![("devices", Arr(rows.iter().map(device_json).collect()))]).string();
    write_private(&path, &body)
}

fn update_device(kind: &str, host: &str, change: impl FnOnce(&mut Device)) -> Result<()> {
    let host = host.trim();
    if kind.is_empty() || host.is_empty() {
        return Err("TV record needs a kind and a host".into());
    }
    let mut rows = load_devices();
    if let Some(row) = rows.iter_mut().find(|row| row.kind == kind && row.host == host) {
        change(row);
    } else {
        let mut row = Device {
            kind: kind.to_string(),
            host: host.to_string(),
            pin: String::new(),
            token: String::new(),
            client_key: String::new(),
            mac: String::new(),
            secure: false,
            port: 0,
        };
        change(&mut row);
        rows.push(row);
    }
    save_devices(&rows)
}

fn find_device(kind: &str, host: &str) -> Option<Device> {
    let host = host.trim();
    load_devices().into_iter().find(|row| row.kind == kind && row.host == host)
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    if text.len() % 2 != 0 {
        return Err("Stored TV certificate pin is not usable".into());
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut index = 0;
    while index < bytes.len() {
        let high = hex_value(bytes[index])?;
        let low = hex_value(bytes[index + 1])?;
        out.push((high << 4) | low);
        index += 2;
    }
    Ok(out)
}

fn hex_value(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("Stored TV certificate pin is not usable".into()),
    }
}

pub fn saved_pin(kind: &str, host: &str) -> Result<Option<Vec<u8>>> {
    let Some(row) = find_device(kind, host) else { return Ok(None) };
    if row.pin.is_empty() { return Ok(None) }
    Ok(Some(unhex(&row.pin)?))
}

pub fn save_pin(kind: &str, host: &str, der: &[u8]) -> Result<()> {
    let encoded = hex(der);
    update_device(kind, host, |row| row.pin = encoded)
}

pub fn saved_token(kind: &str, host: &str) -> String {
    find_device(kind, host).map(|row| row.token).unwrap_or_default()
}

pub fn save_token(kind: &str, host: &str, token: &str) -> Result<()> {
    let token = token.to_string();
    update_device(kind, host, |row| row.token = token)
}

pub fn saved_client_key(kind: &str, host: &str) -> String {
    find_device(kind, host).map(|row| row.client_key).unwrap_or_default()
}

pub fn save_client_key(kind: &str, host: &str, key: &str) -> Result<()> {
    let key = key.to_string();
    update_device(kind, host, |row| row.client_key = key)
}

pub fn saved_mac(kind: &str, host: &str) -> String {
    find_device(kind, host).map(|row| row.mac).unwrap_or_default()
}

pub fn save_mac(kind: &str, host: &str, mac: &[u8; 6]) -> Result<()> {
    let text = mac_text(mac);
    update_device(kind, host, |row| row.mac = text)
}

pub fn saved_mode(kind: &str, host: &str) -> Option<(bool, u16)> {
    let row = find_device(kind, host)?;
    if row.port == 0 || row.port > 65535 { return None; }
    Some((row.secure, row.port as u16))
}

pub fn save_mode(kind: &str, host: &str, secure: bool, port: u16) -> Result<()> {
    update_device(kind, host, |row| {
        row.secure = secure;
        row.port = port as u64;
    })
}

pub fn parse_mac(value: &str) -> Result<[u8; 6]> {
    let hex_only: String = value.chars().filter(|c| *c != ':' && *c != '-' && !c.is_whitespace()).collect();
    if hex_only.len() != 12 || !hex_only.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("mac must be 6 bytes as hex, with optional : or - separators".into());
    }
    let bytes = unhex(&hex_only).map_err(|_| "mac must be 6 bytes as hex, with optional : or - separators".to_string())?;
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&bytes);
    Ok(mac)
}

fn mac_text(mac: &[u8; 6]) -> String {
    mac.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(":")
}

pub fn magic_packet(mac: &[u8; 6]) -> [u8; 102] {
    let mut packet = [0xffu8; 102];
    for copy in 0..16 {
        packet[6 + copy * 6..12 + copy * 6].copy_from_slice(mac);
    }
    packet
}

pub fn transmit(packet: &[u8], destinations: &[String]) -> Result<Vec<Json>> {
    if destinations.is_empty() {
        return Err("Wake-on-LAN needs a destination".into());
    }
    let socket = UdpSocket::bind("0.0.0.0:0").or_else(|_| UdpSocket::bind("127.0.0.1:0")).map_err(|error| format!("Wake-on-LAN socket: {error}"))?;
    socket.set_broadcast(true).map_err(|error| format!("Wake-on-LAN broadcast: {error}"))?;
    let mut sent = Vec::new();
    for destination in destinations {
        let bytes = socket.send_to(packet, destination.as_str()).map_err(|error| format!("{destination}: {error}"))?;
        sent.push(obj(vec![("bytes", n(bytes)), ("destination", s(destination))]));
    }
    Ok(sent)
}

fn wake_destinations(a: &Json) -> Result<Vec<String>> {
    let udp_port = super::rea_owned::num(a, "udp_port");
    if udp_port > 65535 {
        return Err("udp_port is not usable".into());
    }
    if udp_port > 0 {
        let host = text(a, "udp_host").trim();
        let host = if host.is_empty() { "127.0.0.1" } else { host };
        if host.len() > 253 || host.chars().any(|c| c.is_control() || c == ' ') {
            return Err("udp_host is not usable".into());
        }
        return Ok(vec![format!("{host}:{udp_port}")]);
    }
    Ok(vec!["255.255.255.255:9".to_string(), "255.255.255.255:7".to_string()])
}

/// Send one magic packet. A mac argument wins; otherwise the saved record for target is used.
pub fn wake(kind: &str, a: &Json) -> Result<Json> {
    let supplied = text(a, "mac").trim().to_string();
    let host = text(a, "target").trim().to_string();
    let mac = if !supplied.is_empty() {
        parse_mac(&supplied)?
    } else if host.is_empty() {
        return Err("mac is required, or target with a MAC saved for that television".into());
    } else {
        let saved = saved_mac(kind, &host);
        if saved.is_empty() {
            return Err("mac is required: no MAC is saved for this television".into());
        }
        parse_mac(&saved)?
    };
    let mut mac_saved = false;
    if !supplied.is_empty() && !host.is_empty() {
        mac_saved = save_mac(kind, &host, &mac).is_ok();
    }
    let packet = magic_packet(&mac);
    let destinations = wake_destinations(a)?;
    let sent = transmit(&packet, &destinations)?;
    Ok(obj(vec![
        ("kind", s(kind)),
        ("mac", s(&mac_text(&mac))),
        ("mac_saved", Bool(mac_saved)),
        ("packet_bytes", n(packet.len())),
        ("packet_sha256", s(&digest(&packet))),
        ("sent", Arr(sent)),
    ]))
}

struct TvTls {
    client: crate::tls_client::Client,
    pause: TcpStream,
}

impl Read for TvTls {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.client.read(buf)
    }
}

impl Write for TvTls {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.client.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.client.flush()
    }
}

impl ByteStream for TvTls {
    fn set_pause(&self, timeout: Option<Duration>) {
        self.client.set_read_timeout(timeout);
        self.pause.set_write_timeout(timeout).ok();
    }
}

pub struct TlsWrap {
    pub io: Box<dyn ByteStream>,
    pub pin_saved: bool,
    pub pin_reused: bool,
    pub save_error: String,
}

/// Pin the leaf on first use. A later leaf that does not match the pin is refused
/// and the stored pin is left unchanged.
pub fn wrap_tls(stream: TcpStream, host: &str, kind: &str) -> Result<TlsWrap> {
    let pause = stream.try_clone().map_err(|error| format!("TLS socket: {error}"))?;
    stream.set_nodelay(true).ok();
    pause.set_nodelay(true).ok();
    if let Some(pin) = saved_pin(kind, host)? {
        let client = crate::tls_client::Client::open_pinned_leaf(stream, host, &pin).map_err(|error| format!("TLS pin: {error}"))?;
        return Ok(TlsWrap {
            io: Box::new(TvTls { client, pause }),
            pin_saved: false,
            pin_reused: true,
            save_error: String::new(),
        });
    }
    let captured = crate::tls_client::Client::open_capture_leaf(stream, host).map_err(|error| format!("TLS leaf: {error}"))?;
    let (pin_saved, save_error) = match save_pin(kind, host, &captured.leaf_der) {
        Ok(()) => (true, String::new()),
        Err(error) => (false, error),
    };
    Ok(TlsWrap {
        io: Box::new(TvTls { client: captured.client, pause }),
        pin_saved,
        pin_reused: false,
        save_error,
    })
}

#[cfg(test)]
pub struct MockLog {
    pub paths: Vec<String>,
    pub frames: Vec<String>,
    pub leaves: Vec<Vec<u8>>,
}

#[cfg(test)]
pub struct MockServer {
    pub port: u16,
    pub log: std::sync::Arc<std::sync::Mutex<MockLog>>,
    pub cn: std::sync::Arc<std::sync::Mutex<String>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

#[cfg(test)]
impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub enum MockScript { Samsung, Lg }

#[cfg(test)]
pub fn mock_server(script: MockScript, tls: bool) -> MockServer {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("mock listener");
    listener.set_nonblocking(true).expect("mock listener");
    let port = listener.local_addr().expect("port").port();
    let log = std::sync::Arc::new(std::sync::Mutex::new(MockLog { paths: Vec::new(), frames: Vec::new(), leaves: Vec::new() }));
    let cn = std::sync::Arc::new(std::sync::Mutex::new("SyntheticLanTvA".to_string()));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let log_thread = log.clone();
    let cn_thread = cn.clone();
    let stop_thread = stop.clone();
    let join = std::thread::spawn(move || {
        while !stop_thread.load(std::sync::atomic::Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    // Windows hands the listener's nonblocking mode to the accepted socket.
                    // The handshake must wait for the peer, so the accepted socket blocks.
                    let _ = stream.set_nonblocking(false);
                    let log = log_thread.clone();
                    let cn = cn_thread.clone();
                    std::thread::spawn(move || {
                        let _ = handle_connection(stream, script, tls, cn, log);
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock || error.kind() == std::io::ErrorKind::TimedOut => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    MockServer { port, log, cn, stop, join: Some(join) }
}

#[cfg(test)]
fn handle_connection(stream: TcpStream, script: MockScript, tls: bool, cn: std::sync::Arc<std::sync::Mutex<String>>, log: std::sync::Arc<std::sync::Mutex<MockLog>>) -> Result<()> {
    stream.set_nodelay(true).ok();
    if tls {
        let name = cn.lock().map_err(|_| "cn".to_string())?.clone();
        let mut conn = crate::tls_client::tests::accept_server(stream, &name)?;
        let leaf = conn.leaf.clone();
        log.lock().map_err(|_| "log".to_string())?.leaves.push(leaf);
        conn.set_read_timeout(Some(Duration::from_millis(1200)));
        speak(&mut conn, script, log)
    } else {
        stream.set_read_timeout(Some(Duration::from_millis(1200))).ok();
        speak(&mut stream.try_clone().map_err(|error| error.to_string())?, script, log)
    }
}

#[cfg(test)]
fn speak<S: Read + Write>(mut io: S, script: MockScript, log: std::sync::Arc<std::sync::Mutex<MockLog>>) -> Result<()> {
    let (path, key) = read_http(&mut io)?;
    if let Ok(mut log) = log.lock() {
        log.paths.push(path.clone());
    }
    write_http(&mut io, &key)?;
    match script {
        MockScript::Samsung => {
            let greeting = br#"{"data":{"token":"synthetic-token-1"},"event":"ms.channel.connect"}"#;
            write_frame(&mut io, 0x1, greeting)?;
            loop {
                match read_frame(&mut io) {
                    Ok(frame) => {
                        if let Ok(mut log) = log.lock() {
                            log.frames.push(String::from_utf8_lossy(&frame).to_string());
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        MockScript::Lg => {
            if path.contains("pointer") {
                loop {
                    match read_frame(&mut io) {
                        Ok(frame) => {
                            if let Ok(mut log) = log.lock() {
                                log.frames.push(format!("pointer:{}", String::from_utf8_lossy(&frame)));
                            }
                        }
                        Err(_) => break,
                    }
                }
                return Ok(());
            }
            let register = read_frame(&mut io)?;
            let register_text = String::from_utf8_lossy(&register).to_string();
            if let Ok(mut log) = log.lock() {
                log.frames.push(format!("register:{register_text}"));
            }
            let has_key = register_text.contains("\"client-key\"");
            if !has_key {
                let prompt = br#"{"id":"register_0","payload":{"pairingType":"PROMPT","returnValue":true},"type":"response"}"#;
                write_frame(&mut io, 0x1, prompt)?;
            }
            let registered = br#"{"id":"register_0","payload":{"client-key":"synthetic-client-key"},"type":"registered"}"#;
            write_frame(&mut io, 0x1, registered)?;
            loop {
                let frame = match read_frame(&mut io) {
                    Ok(frame) => frame,
                    Err(_) => break,
                };
                let body = String::from_utf8_lossy(&frame).to_string();
                if let Ok(mut log) = log.lock() {
                    log.frames.push(body.clone());
                }
                let parsed = parse(&body).unwrap_or(Null);
                let id = text(&parsed, "id");
                let uri = text(&parsed, "uri");
                let payload = if uri.contains("getPointerInputSocket") {
                    obj(vec![("returnValue", Bool(true)), ("socketPath", s("/pointer"))])
                } else if uri.contains("getSystemInfo") {
                    obj(vec![("modelName", s("SyntheticWebOs")), ("returnValue", Bool(true))])
                } else if uri.contains("getCurrentSWInformation") {
                    obj(vec![("product_name", s("synthetic")), ("returnValue", Bool(true))])
                } else if uri.contains("getPowerState") {
                    obj(vec![("returnValue", Bool(true)), ("state", s("Active"))])
                } else if uri.contains("getForegroundAppInfo") {
                    obj(vec![("appId", s("synthetic.app")), ("returnValue", Bool(true))])
                } else if uri.contains("getVolume") {
                    obj(vec![("returnValue", Bool(true)), ("volume", n(4))])
                } else {
                    obj(vec![("returnValue", Bool(true))])
                };
                let response = obj(vec![
                    ("id", s(id)),
                    ("payload", payload),
                    ("type", s("response")),
                ]).string();
                write_frame(&mut io, 0x1, response.as_bytes())?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn read_http<S: Read>(io: &mut S) -> Result<(String, String)> {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
        if raw.len() > 8192 {
            return Err("websocket handshake is too large".into());
        }
        io.read_exact(&mut byte).map_err(|error| error.to_string())?;
        raw.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&raw).to_string();
    let mut lines = text.split("\r\n");
    let path = lines.next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/").to_string();
    let mut key = String::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("sec-websocket-key") {
                key = value.trim().to_string();
            }
        }
    }
    Ok((path, key))
}

#[cfg(test)]
fn write_http<S: Write>(io: &mut S, key: &str) -> Result<()> {
    let accept = super::websocket::accept_key(key);
    let response = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
    io.write_all(response.as_bytes()).map_err(|error| error.to_string())?;
    io.flush().map_err(|error| error.to_string())
}

#[cfg(test)]
fn read_frame<S: Read>(io: &mut S) -> Result<Vec<u8>> {
    let mut header = [0u8; 2];
    io.read_exact(&mut header).map_err(|error| error.to_string())?;
    let masked = header[1] & 0x80 != 0;
    let mut len = (header[1] & 0x7f) as usize;
    if len == 126 {
        let mut extra = [0u8; 2];
        io.read_exact(&mut extra).map_err(|error| error.to_string())?;
        len = u16::from_be_bytes(extra) as usize;
    } else if len == 127 {
        let mut extra = [0u8; 8];
        io.read_exact(&mut extra).map_err(|error| error.to_string())?;
        len = u64::from_be_bytes(extra) as usize;
    }
    if len > 256 * 1024 {
        return Err("websocket frame is too large".into());
    }
    let mut mask = [0u8; 4];
    if masked {
        io.read_exact(&mut mask).map_err(|error| error.to_string())?;
    }
    let mut data = vec![0u8; len];
    io.read_exact(&mut data).map_err(|error| error.to_string())?;
    if masked {
        for (index, byte) in data.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Ok(data)
}

#[cfg(test)]
fn write_frame<S: Write>(io: &mut S, opcode: u8, data: &[u8]) -> Result<()> {
    let mut frame = vec![0x80 | opcode];
    if data.len() < 126 {
        frame.push(data.len() as u8);
    } else {
        frame.push(126);
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(data);
    io.write_all(&frame).map_err(|error| error.to_string())?;
    io.flush().map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_packet_is_six_ff_and_sixteen_macs() {
        let mac = parse_mac("02:00:00:00:00:01").expect("mac");
        let packet = magic_packet(&mac);
        assert_eq!(packet.len(), 102);
        assert_eq!(&packet[..6], &[0xff; 6]);
        for copy in 0..16 {
            assert_eq!(&packet[6 + copy * 6..12 + copy * 6], &mac);
        }
    }

    #[test]
    fn mac_parsing_accepts_colon_dash_and_bare_hex() {
        let colon = parse_mac("02:00:00:00:00:0A").expect("colon");
        let dash = parse_mac("02-00-00-00-00-0a").expect("dash");
        let bare = parse_mac("02000000000a").expect("bare");
        assert_eq!(colon, dash);
        assert_eq!(colon, bare);
        assert!(parse_mac("02:00").is_err());
        assert!(parse_mac("02:00:00:00:00:zz").is_err());
    }

    #[test]
    fn wake_packet_arrives_on_a_local_udp_socket() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("udp");
        let port = socket.local_addr().expect("addr").port();
        socket.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
        let mac = parse_mac("02:00:00:00:00:01").expect("mac");
        let packet = magic_packet(&mac);
        let sent = transmit(&packet, &[format!("127.0.0.1:{port}")]).expect("send");
        assert_eq!(get(&sent[0], "bytes"), &n(102));
        let mut buf = [0u8; 128];
        let (n, _) = socket.recv_from(&mut buf).expect("recv");
        assert_eq!(&buf[..n], &packet);
    }

    #[test]
    fn token_round_trip_stays_inside_the_test_directory() {
        let dir = TestDir::enter();
        save_token("samsung", "127.0.0.1", "synthetic-token-1").expect("save");
        assert_eq!(saved_token("samsung", "127.0.0.1"), "synthetic-token-1");
        assert!(saved_token("lg", "127.0.0.1").is_empty());
        let file = std::fs::read_to_string(dir.path.join("tv-devices.json")).expect("file");
        assert!(file.contains("synthetic-token-1"));
        assert!(dir.path.starts_with(std::env::temp_dir()));
    }
}
