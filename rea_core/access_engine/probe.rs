//! Transport probes and the protocol facts read from their answers.
//!
//! Every probe here is short lived: a socket is opened, a bounded exchange
//! runs, and the socket closes before the result is returned. Nothing here
//! keeps a connection to a target alive.

use crate::Json::*;
use crate::{obj, s, Json};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use crate::tls_transport;

pub const MAX_REPLY: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub enum Connect {
    Open,
    Refused,
    TimedOut,
    Failed(String),
}

impl Connect {
    pub fn label(&self) -> &'static str {
        match self {
            Connect::Open => "open",
            Connect::Refused => "closed",
            Connect::TimedOut => "no-response",
            Connect::Failed(_) => "error",
        }
    }

    /// A closed port still proves the host answered at the network layer.
    pub fn host_reachable(&self) -> bool {
        matches!(self, Connect::Open | Connect::Refused)
    }

    pub fn detail(&self) -> String {
        match self {
            Connect::Open => "the connection was accepted".to_owned(),
            Connect::Refused => "the host answered with a refusal".to_owned(),
            Connect::TimedOut => "the host did not answer before the deadline".to_owned(),
            Connect::Failed(reason) => reason.clone(),
        }
    }
}

pub fn resolve(host: &str, port: u16) -> Result<SocketAddr, String> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(address, port));
    }
    (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("host name resolution failed for {host}:{port}: {error}"))?
        .next()
        .ok_or_else(|| format!("host name {host} has no address for port {port}"))
}

pub fn connect(host: &str, port: u16, timeout_ms: u64) -> Connect {
    let address = match resolve(host, port) {
        Ok(address) => address,
        Err(reason) => return Connect::Failed(reason),
    };
    match TcpStream::connect_timeout(&address, Duration::from_millis(timeout_ms.max(1))) {
        Ok(_) => Connect::Open,
        Err(error) => match error.kind() {
            std::io::ErrorKind::ConnectionRefused => Connect::Refused,
            std::io::ErrorKind::TimedOut => Connect::TimedOut,
            _ => Connect::Failed(format!("connection to {host}:{port} failed: {error}")),
        },
    }
}

/// Read whatever a service sends before it waits for a request.
pub fn banner(host: &str, port: u16, timeout_ms: u64) -> Option<Vec<u8>> {
    let address = resolve(host, port).ok()?;
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(timeout_ms.max(1))).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms.max(1))));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(timeout_ms.max(1))));
    let mut buffer = vec![0u8; 4096];
    let count = stream.read(&mut buffer).ok()?;
    if count == 0 {
        return None;
    }
    buffer.truncate(count);
    Some(buffer)
}

pub struct HttpReply {
    pub version: String,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub body_truncated: bool,
    pub bytes_read: usize,
}

impl HttpReply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn server_banner(&self) -> Option<&str> {
        self.header("server")
    }

    pub fn location(&self) -> Option<&str> {
        self.header("location")
    }

    pub fn to_json(&self) -> Json {
        let mut fields = vec![
            ("version", s(&self.version)),
            ("status", Num(self.status.to_string())),
            ("reason", s(&self.reason)),
            ("bytes_read", Num(self.bytes_read.to_string())),
        ];
        if self.body_truncated {
            fields.push(("body_truncated", Bool(true)));
        }
        let mut headers = crate::JsonObject::new();
        for (key, value) in self.headers.iter() {
            headers.insert(key.clone(), s(value));
        }
        fields.push(("headers", Obj(headers)));
        fields.push(("body", s(&self.body)));
        obj(fields)
    }
}

pub fn parse_http(bytes: &[u8]) -> Option<HttpReply> {
    let text = String::from_utf8_lossy(bytes);
    let split = text.find("\r\n\r\n").or_else(|| text.find("\n\n"))?;
    let separator = if text[split..].starts_with("\r\n\r\n") { 4 } else { 2 };
    let head = &text[..split];
    let body = text[split + separator..].to_owned();
    let mut lines = head.lines();
    let status_line = lines.next()?.trim().to_owned();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next()?.to_owned();
    if !version.starts_with("HTTP/") {
        return None;
    }
    let status: u16 = parts.next()?.parse().ok()?;
    let reason = parts.next().unwrap_or("").trim().to_owned();
    let mut headers = Vec::new();
    for line in lines {
        let Some((key, value)) = line.split_once(':') else { continue };
        headers.push((key.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    Some(HttpReply {
        version,
        status,
        reason,
        headers,
        body,
        body_truncated: bytes.len() >= MAX_REPLY,
        bytes_read: bytes.len(),
    })
}

/// Send one request over TCP and read the answer.
pub fn http_exchange(
    host: &str,
    port: u16,
    path: &str,
    secure: bool,
    timeout_ms: u64,
) -> Result<HttpReply, String> {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: rea-access-engine\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    let bytes = if secure {
        // The product's own TLS client resolves the host and connects by
        // name. The deadline bounds the handshake and every record this
        // exchange reads and writes; a write past it is refused with a
        // timeout rather than blocking.
        let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms.max(1));
        let mut tls = tls_transport::wrap_host(host, port, host, Some(deadline))
            .map_err(|error| format!("tls handshake with {host}:{port} failed: {error}"))?;
        tls.write_all(request.as_bytes()).map_err(|error| format!("tls write to {host}:{port} failed: {error}"))?;
        let _ = tls.flush();
        let mut buffer = Vec::new();
        let _ = tls.take((MAX_REPLY + 1) as u64).read_to_end(&mut buffer);
        buffer
    } else {
        let address = resolve(host, port)?;
        let stream = TcpStream::connect_timeout(&address, Duration::from_millis(timeout_ms.max(1)))
            .map_err(|error| format!("connection to {host}:{port} failed: {error}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms.max(1))));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(timeout_ms.max(1))));
        let mut plain = stream;
        plain.write_all(request.as_bytes()).map_err(|error| format!("write to {host}:{port} failed: {error}"))?;
        let _ = plain.flush();
        let mut buffer = Vec::new();
        let _ = plain.take((MAX_REPLY + 1) as u64).read_to_end(&mut buffer);
        buffer
    };
    if bytes.is_empty() {
        return Err(format!("GET {path} on {host}:{port}: the service accepted the connection but returned no bytes"));
    }
    parse_http(&bytes).ok_or_else(|| format!("GET {path} on {host}:{port}: the answer was not an HTTP response"))
}

pub struct TlsProbe {
    pub present: bool,
    pub version: String,
    pub cipher: Option<String>,
    pub cipher_id: Option<u16>,
    pub detail: String,
}

fn cipher_name(id: u16) -> Option<String> {
    let name = match id {
        0x002f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        0x003c => "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0xc013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        _ => return None,
    };
    Some(name.to_owned())
}

/// Offer a client hello and read what the service answers. A record that starts
/// with the handshake or alert type proves the service speaks TLS.
pub fn tls_probe(host: &str, port: u16, timeout_ms: u64) -> TlsProbe {
    let address = match resolve(host, port) {
        Ok(address) => address,
        Err(reason) => {
            return TlsProbe { present: false, version: String::new(), cipher: None, cipher_id: None, detail: reason }
        }
    };
    let mut stream = match TcpStream::connect_timeout(&address, Duration::from_millis(timeout_ms.max(1))) {
        Ok(stream) => stream,
        Err(error) => {
            return TlsProbe {
                present: false,
                version: String::new(),
                cipher: None,
                cipher_id: None,
                detail: format!("connection to {host}:{port} failed: {error}"),
            }
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms.max(1))));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(timeout_ms.max(1))));
    let mut hello: Vec<u8> = vec![
        0x16, 0x03, 0x01, 0x00, 0x2d, 0x01, 0x00, 0x00, 0x29, 0x03, 0x03,
    ];
    hello.extend_from_slice(&[0x5a; 32]);
    hello.extend_from_slice(&[0x00, 0x00, 0x02, 0x00, 0x2f, 0x01, 0x00]);
    if stream.write_all(&hello).is_err() {
        return TlsProbe { present: false, version: String::new(), cipher: None, cipher_id: None, detail: "the client hello could not be sent".to_owned() };
    }
    let _ = stream.flush();
    let mut buffer = vec![0u8; 4096];
    let count = match stream.read(&mut buffer) {
        Ok(count) => count,
        Err(error) => {
            return TlsProbe {
                present: false,
                version: String::new(),
                cipher: None,
                cipher_id: None,
                detail: format!("no answer to the client hello: {error}"),
            }
        }
    };
    if count == 0 {
        return TlsProbe { present: false, version: String::new(), cipher: None, cipher_id: None, detail: "the service closed the connection".to_owned() };
    }
    let answer = &buffer[..count];
    match answer[0] {
        0x16 => {
            let mut version = String::new();
            let mut cipher_id = None;
            if count >= 11 && answer[5] == 0x02 {
                let raw = u16::from_be_bytes([answer[9], answer[10]]);
                version = match raw {
                    0x0301 => "TLS 1.0".to_owned(),
                    0x0302 => "TLS 1.1".to_owned(),
                    0x0303 => "TLS 1.2".to_owned(),
                    0x0304 => "TLS 1.3".to_owned(),
                    other => format!("TLS record version {other:#06x}"),
                };
                let session = *answer.get(43).unwrap_or(&0) as usize;
                let at = 44 + session;
                if count >= at + 2 {
                    let id = u16::from_be_bytes([answer[at], answer[at + 1]]);
                    cipher_id = Some(id);
                }
            }
            let cipher = cipher_id.and_then(cipher_name);
            let detail = match (version.is_empty(), cipher_id) {
                (true, Some(id)) => format!("a tls server hello offered cipher suite {id:#06x}"),
                (true, None) => "a tls server hello was received".to_owned(),
                (false, Some(id)) => match &cipher {
                    Some(name) => format!("{version} with {name}"),
                    None => format!("{version} with cipher suite {id:#06x}"),
                },
                (false, None) => version.clone(),
            };
            TlsProbe { present: true, version, cipher, cipher_id, detail }
        }
        0x15 => TlsProbe {
            present: true,
            version: String::new(),
            cipher: None,
            cipher_id: None,
            detail: format!("the service answered the client hello with a tls alert ({:#04x})", answer.get(5).copied().unwrap_or(0)),
        },
        0x14 => TlsProbe {
            present: true,
            version: String::new(),
            cipher: None,
            cipher_id: None,
            detail: "the service answered with a tls change cipher spec".to_owned(),
        },
        other => TlsProbe {
            present: false,
            version: String::new(),
            cipher: None,
            cipher_id: None,
            detail: format!("the service answered in clear text ({other:#04x})"),
        },
    }
}

/// Send a datagram and wait for an answer. A reply is strong evidence of a live service.
pub fn udp_probe(host: &str, port: u16, payload: &[u8], timeout_ms: u64) -> Option<Vec<u8>> {
    let address = resolve(host, port).ok()?;
    let bind = if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(bind).ok()?;
    let _ = socket.set_read_timeout(Some(Duration::from_millis(timeout_ms.max(1))));
    socket.send_to(payload, address).ok()?;
    let mut buffer = vec![0u8; 8192];
    let (count, _) = socket.recv_from(&mut buffer).ok()?;
    if count == 0 {
        return None;
    }
    buffer.truncate(count);
    Some(buffer)
}

pub fn rtsp_exchange(host: &str, port: u16, timeout_ms: u64) -> Option<HttpReply> {
    let address = resolve(host, port).ok()?;
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(timeout_ms.max(1))).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms.max(1))));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(timeout_ms.max(1))));
    let request = format!("OPTIONS rtsp://{host}:{port}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: rea-access-engine\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let _ = stream.flush();
    let mut buffer = Vec::new();
    let _ = stream.take((MAX_REPLY + 1) as u64).read_to_end(&mut buffer);
    parse_http(&buffer)
}

/// Collect the paths a service names in its own answer.
pub fn extract_paths(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut started = false;
    for character in text.chars() {
        let keep = character.is_ascii_alphanumeric()
            || matches!(character, '/' | '.' | '-' | '_' | '~' | ':' | '%' | '+' | '=' | '&' | '?' | '*' | '!' | '$' | '\'' | '(' | ')' | ',' | ';' | '@');
        if keep {
            if character == '/' && !started {
                started = true;
                current.clear();
            }
            if started {
                current.push(character);
            }
        } else {
            if started && current.len() > 1 && current.contains('/') {
                let trimmed = current.trim_end_matches(['.', ',', ':', ';']).to_owned();
                if trimmed.len() <= 96 && trimmed.chars().any(|item| item.is_ascii_alphabetic()) {
                    if !found.iter().any(|item| item == &trimmed) {
                        found.push(trimmed);
                    }
                }
            }
            current.clear();
            started = false;
        }
        if found.len() >= 96 {
            break;
        }
    }
    if started && current.len() > 1 && current.contains('/') {
        let trimmed = current.trim_end_matches(['.', ',', ':', ';']).to_owned();
        if trimmed.len() <= 96 && trimmed.chars().any(|item| item.is_ascii_alphabetic()) && !found.iter().any(|item| item == &trimmed) {
            found.push(trimmed);
        }
    }
    found
}

const IDENTITY_KEYS: &[&str] = &[
    "friendlyName",
    "friendly_name",
    "manufacturer",
    "manufacturerName",
    "modelName",
    "model",
    "modelNumber",
    "modelDescription",
    "deviceName",
    "device_type",
    "deviceType",
    "productName",
    "serialNumber",
    "udn",
    "server",
    "device",
];

/// Read the identity a service states about itself. The key names are the
/// common field names of a device description; no product is named here.
pub fn extract_identity(text: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for key in IDENTITY_KEYS {
        if let Some(value) = element_value(text, key) {
            if !value.is_empty() && value.len() <= 200 && !found.iter().any(|(name, _)| name == key) {
                found.push(((*key).to_owned(), value));
            }
        }
    }
    found
}

fn element_value(text: &str, key: &str) -> Option<String> {
    let open = format!("<{key}>");
    let close = format!("</{key}>");
    if let (Some(start), Some(end)) = (text.find(&open), text.find(&close)) {
        if end > start + open.len() {
            return Some(text_content(&text[start + open.len()..end]));
        }
    }
    let quoted = format!("\"{key}\"");
    if let Some(at) = text.find(&quoted) {
        let rest = &text[at + quoted.len()..];
        let Some(colon) = rest.find(':') else { return None };
        let rest = rest[colon + 1..].trim_start();
        let Some(stripped) = rest.strip_prefix('"') else { return None };
        let Some(end) = stripped.find('"') else { return None };
        return Some(stripped[..end].to_owned());
    }
    None
}

/// The text of an element body, without the markup it may carry.
fn text_content(body: &str) -> String {
    let trimmed = body.trim();
    if !trimmed.contains('<') {
        return trimmed.to_owned();
    }
    let mut out = String::new();
    let mut inside = false;
    for character in trimmed.chars() {
        match character {
            '<' => inside = true,
            '>' => inside = false,
            other if !inside => out.push(other),
            _ => {}
        }
    }
    out.trim().to_owned()
}

/// Report how long a stage took so the caller can see where the budget went.
pub fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

/// The ports the keyed-LAN frame protocol listens on: 6666 for its datagram
/// transport and 6668 for its stream transport, with 6667 the one port left
/// between them. A service found on one of these ports is a keyed-lan
/// candidate: the runtime reaches the keyed_lan codec through it, so the
/// engine names the candidate instead of leaving the port unclassified. The
/// ports are protocol facts from the study grammar, not a product list.
pub fn keyed_lan_candidate(port: u16) -> bool {
    (6666..=6668).contains(&port)
}

#[cfg(test)]
mod error_naming_tests {
    use super::{keyed_lan_candidate, resolve};

    /// A resolution failure names the host and the port that failed, so the
    /// error points at the arguments the caller has to fix. The base error
    /// named neither.
    #[test]
    fn resolution_errors_name_the_host_and_port() {
        let error = resolve("no-such-host.invalid", 8080).expect_err("an unresolvable name fails");
        assert!(error.contains("no-such-host.invalid"), "the error must name the host: {error}");
        assert!(error.contains("8080"), "the error must name the port: {error}");
    }

    /// The keyed-LAN ports are classified as candidates; the ports around
    /// them are not. The base had no classification at all.
    #[test]
    fn keyed_lan_ports_are_classified_as_candidates() {
        assert!(keyed_lan_candidate(6666));
        assert!(keyed_lan_candidate(6667));
        assert!(keyed_lan_candidate(6668));
        assert!(!keyed_lan_candidate(6665));
        assert!(!keyed_lan_candidate(6669));
        assert!(!keyed_lan_candidate(8008));
    }
}
