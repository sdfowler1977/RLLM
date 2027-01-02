#![allow(dead_code)]
//! core/wss.rs — general LAN ws:// and wss:// transport for device surfaces.
//!
//! One named tool, `wss_exchange`, opens a websocket connection to a ws://
//! or wss:// url, performs the RFC 6455 client handshake, sends an optional
//! text payload, and reads messages until the peer closes, the deadline
//! passes, or the message cap is reached. Over wss:// the peer certificate
//! chain is reported as rows through the existing TLS client.
//!
//! Pure std only (R1). Protocol constants are data; no vendor vocabulary
//! appears in identifiers (R15).

use crate::{obj, s, Json, Result};
use crate::Json::*;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// The RFC 6455 §1.3 accept key. Data, not code vocabulary (R15).
const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Largest single frame accepted from the peer.
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Largest reassembled message accepted from the peer.
const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
/// Largest upgrade response head accepted before a 101 or a refusal.
const MAX_HANDSHAKE_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Hash and nonce helpers (re-implemented in-module; pure std, R1)
// ---------------------------------------------------------------------------

fn nonce_bytes(count: usize) -> Vec<u8> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|item| item.as_nanos()).unwrap_or(0);
    let mut state = nanos ^ ((seq as u128) << 48) ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        state = state.wrapping_mul(0x6C62_272E_07BB_0142).wrapping_add(0xA076_1D64_78BD_642F);
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(count);
    out
}

fn sha1(message: &[u8]) -> [u8; 20] {
    let mut state = [0x67452301u32, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut data = message.to_vec();
    let bits = (message.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bits.to_be_bytes());
    for chunk in data.chunks(64) {
        let mut words = [0u32; 80];
        for index in 0..16 {
            words[index] = u32::from_be_bytes([chunk[index * 4], chunk[index * 4 + 1], chunk[index * 4 + 2], chunk[index * 4 + 3]]);
        }
        for index in 16..80 {
            words[index] = (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16]).rotate_left(1);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        for index in 0..80 {
            let (f, k) = match index {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(words[index]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// RFC 6455 §1.3: Sec-WebSocket-Accept = base64(sha1(key + GUID)).
fn accept_value(key: &str) -> String {
    let mut material = key.as_bytes().to_vec();
    material.extend_from_slice(WEBSOCKET_GUID.as_bytes());
    let digest = sha1(&material);
    crate::tls_client::encoding::base64_encode(&digest)
}

// ---------------------------------------------------------------------------
// Endpoint parsing
// ---------------------------------------------------------------------------

struct Endpoint {
    secure: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_endpoint(url: &str) -> Result<Endpoint> {
    let lower = url.to_ascii_lowercase();
    let (secure, rest) = if let Some(_rest) = lower.strip_prefix("ws://") {
        (false, &url[5..])
    } else if let Some(_rest) = lower.strip_prefix("wss://") {
        (true, &url[6..])
    } else {
        return Err(format!("url must start with ws:// or wss:// (got {url})"));
    };
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(format!("url is missing a host (got {url})"));
    }
    if authority.contains('@') {
        return Err(format!("websocket authority does not carry userinfo (got {authority})"));
    }
    let (host, port) = split_authority(authority)?;
    let port = port.unwrap_or(if secure { 443 } else { 80 });
    if host.is_empty() {
        return Err(format!("url is missing a host (got {url})"));
    }
    Ok(Endpoint {
        secure,
        host,
        port,
        path: path.to_string(),
    })
}

fn split_authority(authority: &str) -> Result<(String, Option<u16>)> {
    if let Some(stripped) = authority.strip_prefix('[') {
        let close = stripped
            .find(']')
            .ok_or_else(|| format!("unclosed bracket in host {authority}"))?;
        let host = &stripped[..close];
        let tail = &stripped[close + 1..];
        match tail.strip_prefix(':') {
            Some(port_text) => Ok((host.to_string(), Some(parse_port(port_text)?))),
            None if tail.is_empty() => Ok((host.to_string(), None)),
            None => Err(format!("trailing text after the bracketed host in {authority}")),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port_text)) => Ok((host.to_string(), Some(parse_port(port_text)?))),
            None => Ok((authority.to_string(), None)),
        }
    }
}

fn parse_port(text: &str) -> Result<u16> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("port must be digits (got {text})"));
    }
    text.parse::<u16>()
        .map_err(|error| format!("port out of range: {error}"))
}

// ---------------------------------------------------------------------------
// Handshake
// ---------------------------------------------------------------------------

fn build_request(endpoint: &Endpoint, key: &str) -> String {
    let host_header = if endpoint.host.contains(':') {
        format!("[{}]", endpoint.host)
    } else {
        endpoint.host.clone()
    };
    let default_port = if endpoint.secure { 443 } else { 80 };
    let port_note = if endpoint.port == default_port {
        String::new()
    } else {
        format!(":{}", endpoint.port)
    };
    format!(
        "GET {} HTTP/1.1\r\nHost: {}{port_note}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        endpoint.path, host_header
    )
}

struct HandshakeResponse {
    status: u16,
    headers: Vec<(String, String)>,
}

fn parse_handshake_response(head: &[u8]) -> std::io::Result<HandshakeResponse> {
    let text = std::str::from_utf8(head)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "empty response"))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("not an HTTP status line: {status_line}"),
        ));
    }
    let status: u16 = parts
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "missing status code"))?
        .parse()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    Ok(HandshakeResponse { status, headers })
}

fn header<'a>(response: &'a HandshakeResponse, name: &str) -> Option<&'a str> {
    response
        .headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn verify_handshake(response: &HandshakeResponse, key: &str) -> Result<()> {
    if response.status != 101 {
        return Err(format!("peer refused the upgrade with status {}", response.status));
    }
    let upgrade = header(response, "upgrade").unwrap_or("");
    let offered = upgrade
        .split(',')
        .any(|token| token.trim().eq_ignore_ascii_case("websocket"));
    if !offered {
        return Err(format!(
            "upgrade response is missing the websocket upgrade token (got {})",
            upgrade
        ));
    }
    let accept = header(response, "sec-websocket-accept")
        .ok_or_else(|| "upgrade response is missing the sec-websocket-accept header".to_string())?;
    let expected = accept_value(key);
    if accept != expected {
        return Err(format!(
            "sec-websocket-accept mismatch: peer sent {accept}, expected {expected}"
        ));
    }
    Ok(())
}

/// Byte-at-a-time read of the upgrade response head. A chunked read could
/// consume frame bytes that belong to the stream after the blank line, so
/// each byte is inspected before the next read.
fn handshake(transport: &mut Transport, endpoint: &Endpoint) -> Result<u16> {
    let key = {
        let bytes = nonce_bytes(16);
        crate::tls_client::encoding::base64_encode(&bytes)
    };
    let request = build_request(endpoint, &key);
    transport
        .write_all(request.as_bytes())
        .map_err(|error| format!("sending the upgrade request failed: {error}"))?;

    let mut head: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() >= MAX_HANDSHAKE_BYTES {
            return Err(format!(
                "upgrade response exceeds the {} byte bound",
                MAX_HANDSHAKE_BYTES
            ));
        }
        let read = transport
            .read(&mut byte)
            .map_err(|error| format!("reading the upgrade response failed: {error}"))?;
        if read == 0 {
            return Err("connection closed by the peer during the upgrade".to_string());
        }
        head.push(byte[0]);
    }
    let response = parse_handshake_response(&head)
        .map_err(|error| format!("malformed upgrade response: {error}"))?;
    verify_handshake(&response, &key)?;
    Ok(response.status)
}

// ---------------------------------------------------------------------------
// Frame codec (RFC 6455 §5)
// ---------------------------------------------------------------------------

struct Frame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

fn frame_wire(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let len = payload.len();
    let mut out: Vec<u8> = Vec::with_capacity(14 + len);
    out.push(0x80 | opcode);
    let flag = if mask { 0x80 } else { 0x00 };
    if len < 126 {
        out.push((len as u8) | flag);
    } else if len < 65536 {
        out.push(126u8 | flag);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127u8 | flag);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if mask {
        let nonce = nonce_bytes(4);
        out.extend_from_slice(&nonce);
        for (index, byte) in payload.iter().enumerate() {
            out.push(byte ^ nonce[index % 4]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

fn encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    frame_wire(opcode, payload, true)
}

fn read_frame<R: Read>(stream: &mut R) -> std::io::Result<Frame> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header)?;
    let fin = header[0] & 0x80 != 0;
    let reserved = header[0] & 0x70;
    if reserved != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("reserved frame bits {reserved:#04x} are set"),
        ));
    }
    let opcode = header[0] & 0x0f;
    if opcode != OP_TEXT
        && opcode != OP_BINARY
        && opcode != OP_CONTINUATION
        && opcode != OP_CLOSE
        && opcode != OP_PING
        && opcode != OP_PONG
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown frame opcode {opcode:#04x}"),
        ));
    }
    let masked = header[1] & 0x80 != 0;
    let mut len = (header[1] & 0x7f) as u64;
    if len == 126 {
        let mut extended = [0u8; 2];
        stream.read_exact(&mut extended)?;
        len = u16::from_be_bytes(extended) as u64;
        if len < 126 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "frame length uses a non-minimal 16-bit encoding",
            ));
        }
    } else if len == 127 {
        let mut extended = [0u8; 8];
        stream.read_exact(&mut extended)?;
        len = u64::from_be_bytes(extended);
        if len < 65536 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "frame length uses a non-minimal 64-bit encoding",
            ));
        }
    }
    if len > MAX_FRAME_BYTES as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "frame length {len} exceeds the {} byte bound",
                MAX_FRAME_BYTES
            ),
        ));
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask)?;
    }
    let mut payload = vec![0u8; len as usize];
    if !payload.is_empty() {
        stream.read_exact(&mut payload)?;
    }
    if masked {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Ok(Frame { fin, opcode, payload })
}

fn close_details(payload: &[u8]) -> (Option<u16>, Option<String>) {
    let code = if payload.len() >= 2 {
        Some(u16::from_be_bytes([payload[0], payload[1]]))
    } else {
        None
    };
    let reason = if payload.len() > 2 {
        Some(String::from_utf8_lossy(&payload[2..]).into_owned())
    } else {
        None
    };
    (code, reason)
}

// ---------------------------------------------------------------------------
// Fragmentation and reassembly (RFC 6455 §5.4)
// ---------------------------------------------------------------------------

struct MessageBuilder {
    payload: Vec<u8>,
    open: Option<(u8, bool)>,
}

impl MessageBuilder {
    fn new() -> Self {
        MessageBuilder {
            payload: Vec::new(),
            open: None,
        }
    }

    /// Feed one frame to the assembler. Returns the completed message as
    /// (opcode, payload, fragmented) when a message finishes.
    fn push(&mut self, frame: &Frame) -> Result<Option<(u8, Vec<u8>, bool)>> {
        if frame.opcode == OP_CONTINUATION {
            let (opcode, mut multiple) = match self.open.take() {
                Some(pair) => pair,
                None => return Err("continuation frame with no message open".to_string()),
            };
            if self.payload.len().saturating_add(frame.payload.len()) > MAX_MESSAGE_BYTES {
                self.open = Some((opcode, multiple));
                return Err(format!(
                    "message exceeds the {} byte bound",
                    MAX_MESSAGE_BYTES
                ));
            }
            self.payload.extend_from_slice(&frame.payload);
            if frame.fin {
                return Ok(Some((opcode, std::mem::take(&mut self.payload), multiple)));
            }
            multiple = true;
            self.open = Some((opcode, multiple));
            return Ok(None);
        }
        if frame.opcode == OP_PING || frame.opcode == OP_PONG || frame.opcode == OP_CLOSE {
            return Err(format!(
                "control opcode {:#04x} reached message assembly",
                frame.opcode
            ));
        }
        if self.open.is_some() {
            return Err(format!(
                "data opcode {:#04x} arrived inside an open message",
                frame.opcode
            ));
        }
        if frame.payload.len() > MAX_MESSAGE_BYTES {
            return Err(format!(
                "message exceeds the {} byte bound",
                MAX_MESSAGE_BYTES
            ));
        }
        self.payload.clear();
        self.payload.extend_from_slice(&frame.payload);
        if frame.fin {
            return Ok(Some((frame.opcode, std::mem::take(&mut self.payload), false)));
        }
        self.open = Some((frame.opcode, false));
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

enum Transport {
    Plain(std::net::TcpStream),
    Secure(crate::tls_client::TlsStream),
}

impl Transport {
    fn name(&self) -> &'static str {
        match self {
            Transport::Plain(_) => "tcp",
            Transport::Secure(_) => "tls",
        }
    }

    fn arm_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        match self {
            Transport::Plain(stream) => stream.set_read_timeout(timeout),
            Transport::Secure(_) => Ok(()),
        }
    }

    fn arm_write_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        match self {
            Transport::Plain(stream) => stream.set_write_timeout(timeout),
            Transport::Secure(_) => Ok(()),
        }
    }
}

impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Transport::Plain(stream) => stream.read(buf),
            Transport::Secure(stream) => stream.read(buf),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Transport::Plain(stream) => stream.write(buf),
            Transport::Secure(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Transport::Plain(stream) => stream.flush(),
            Transport::Secure(stream) => stream.flush(),
        }
    }
}

// ---------------------------------------------------------------------------
// Exchange loop
// ---------------------------------------------------------------------------

struct ExchangeOutcome {
    messages: Vec<Json>,
    stop_reason: &'static str,
    close: (Option<u16>, Option<String>),
    exchange_error: Option<String>,
}

fn exchange(transport: &mut Transport, deadline: Instant, max_messages: u64) -> ExchangeOutcome {
    let mut builder = MessageBuilder::new();
    let mut outcome = ExchangeOutcome {
        messages: Vec::new(),
        stop_reason: "deadline",
        close: (None, None),
        exchange_error: None,
    };
    loop {
        if Instant::now() >= deadline {
            outcome.stop_reason = "deadline";
            break;
        }
        // Re-arm the plain socket deadline each iteration so the absolute
        // deadline is honoured across reads and writes. The TLS transport
        // carries its deadline inside the record layer instead.
        if matches!(transport, Transport::Plain(_)) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if transport.arm_read_timeout(Some(remaining)).is_err() {
                outcome.stop_reason = "connection_lost";
                outcome.exchange_error = Some("arming the read deadline failed".to_string());
                break;
            }
            if transport.arm_write_timeout(Some(remaining)).is_err() {
                outcome.stop_reason = "connection_lost";
                outcome.exchange_error = Some("arming the write deadline failed".to_string());
                break;
            }
        }
        let frame = match read_frame(transport) {
            Ok(frame) => frame,
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                outcome.stop_reason = "deadline";
                break;
            }
            Err(error) => {
                outcome.stop_reason = "connection_lost";
                outcome.exchange_error = Some(error.to_string());
                break;
            }
        };
        if frame.opcode == OP_CLOSE {
            outcome.stop_reason = "close_frame";
            outcome.close = close_details(&frame.payload);
            let code = outcome.close.0.unwrap_or(1000);
            let echo = frame_wire(OP_CLOSE, &code.to_be_bytes(), true);
            let _ = transport.write_all(&echo);
            break;
        }
        if frame.opcode == OP_PING {
            let pong = encode_frame(OP_PONG, &frame.payload);
            let _ = transport.write_all(&pong);
            continue;
        }
        if frame.opcode == OP_PONG {
            continue;
        }
        match builder.push(&frame) {
            Ok(Some((opcode, payload, fragmented))) => {
                let mut row: Vec<(&str, Json)> = vec![("kind", s(if opcode == OP_TEXT { "text" } else { "binary" }))];
                if opcode == OP_TEXT {
                    row.push(("value", s(&String::from_utf8_lossy(&payload))));
                } else {
                    row.push(("bytes", Num(payload.len().to_string())));
                }
                if fragmented {
                    row.push(("fragmented", Json::Bool(true)));
                }
                outcome.messages.push(obj(row));
                if max_messages > 0 && outcome.messages.len() as u64 >= max_messages {
                    outcome.stop_reason = "max_messages";
                    break;
                }
            }
            Ok(None) => {}
            Err(error) => {
                outcome.stop_reason = "reassembly_error";
                outcome.exchange_error = Some(error);
                break;
            }
        }
    }
    outcome
}

// ---------------------------------------------------------------------------
// Tool entry
// ---------------------------------------------------------------------------

fn number_arg(args: &Json, key: &str, default: u64, minimum: u64, maximum: u64) -> u64 {
    let raw = match args.get(key) {
        Ok(Json::Num(text)) => text.trim().to_string(),
        Ok(Json::Str(text)) => text.trim().to_string(),
        _ => return default,
    };
    raw.parse::<f64>()
        .ok()
        .filter(|value| value.is_finite() && *value >= 0.0)
        .map(|value| (value as u64).clamp(minimum, maximum))
        .unwrap_or(default)
}

pub(super) fn report(args: &Json) -> Result<String> {
    let url = args.get("url")?.text()?.to_string();
    let endpoint = parse_endpoint(&url)?;
    let payload = match args.get("payload") {
        Ok(value) => Some(value.text()?.to_string()),
        Err(_) => None,
    };
    let pinned_cert_pem = match args.get("pinned_cert_pem") {
        Ok(value) => Some(value.text()?.to_string()),
        Err(_) => None,
    };
    let timeout_ms = number_arg(args, "timeout_ms", 15_000, 100, 120_000);
    let max_messages = number_arg(args, "max_messages", 0, 0, 100_000);

    // Bounded conversion of the caller's duration into an absolute deadline.
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(timeout_ms))
        .unwrap_or_else(Instant::now);

    let tcp = crate::tls_client::open_tcp(
        &endpoint.host,
        endpoint.port,
        Some(deadline.saturating_duration_since(Instant::now())),
    )
    .map_err(|error| format!("connect to {}:{} failed: {error}", endpoint.host, endpoint.port))?;

    let mut peer_certificates: Option<Json> = None;
    let mut transport = if endpoint.secure {
        // With no pin supplied, TLS verification stays at the system default:
        // the system trust anchors. When the caller supplies a pin, the first
        // certificate in the PEM becomes the sole anchor for this connection;
        // the handshake still verifies the signature and the server name.
        let tls = match pinned_cert_pem.as_deref() {
            Some(pem) => {
                let certificates = crate::tls_client::certificate::parse_pem_certificates(pem)
                    .map_err(|error| format!("pinned_cert_pem parse failed: {error}"))?;
                let leaf = match certificates.first() {
                    Some(cert) => cert,
                    None => return Err("pinned_cert_pem contains no certificate".to_string()),
                };
                crate::tls_client::connect_with_pinned_cert(
                    tcp,
                    &endpoint.host,
                    &leaf.der,
                    Some(deadline),
                )
            }
            None => {
                crate::tls_client::connect_with_deadline(tcp, &endpoint.host, Some(deadline))
            }
        }
        .map_err(|error| format!("tls handshake with {} failed: {error}", endpoint.host))?;
        peer_certificates =
            Some(Json::Arr(crate::tls_client::peer_certificate_rows(tls.peer_certificates())));
        Transport::Secure(tls)
    } else {
        Transport::Plain(tcp)
    };

    // Arm the plain socket before the handshake so a stalled server cannot
    // hold the exchange open beyond the deadline.
    if matches!(transport, Transport::Plain(_)) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let _ = transport.arm_read_timeout(Some(remaining));
        let _ = transport.arm_write_timeout(Some(remaining));
    }

    let status = handshake(&mut transport, &endpoint)?;

    if let Some(payload) = payload {
        transport
            .write_all(&encode_frame(OP_TEXT, payload.as_bytes()))
            .map_err(|error| format!("sending the payload frame failed: {error}"))?;
    }

    let outcome = exchange(&mut transport, deadline, max_messages);

    let mut fields: Vec<(&str, Json)> = vec![
        ("url", s(&url)),
        ("handshake", s("ok")),
        ("status", Num(status.to_string())),
        ("transport", s(transport.name())),
        ("stop_reason", s(outcome.stop_reason)),
    ];
    let (code, reason) = outcome.close;
    if let Some(code) = code {
        let mut close_fields: Vec<(&str, Json)> = vec![("code", Num(code.to_string()))];
        if let Some(reason) = reason {
            close_fields.push(("reason", s(&reason)));
        }
        fields.push(("close", obj(close_fields)));
    } else if let Some(reason) = reason {
        fields.push(("close", obj(vec![("reason", s(&reason))])));
    }
    if !outcome.messages.is_empty() {
        fields.push(("messages", Json::Arr(outcome.messages)));
    }
    if let Some(error) = outcome.exchange_error {
        fields.push(("error", s(&error)));
    }
    if let Some(certificates) = peer_certificates {
        fields.push(("peer_certificates", certificates));
    }
    Ok(obj(fields).string())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn rfc6455_section_1_3_accept_vector() {
        assert_eq!(
            accept_value("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn frame_codec_round_trips_every_length_class() {
        let cases: Vec<(u8, Vec<u8>)> = vec![
            (OP_TEXT, b"hello".to_vec()),
            (OP_TEXT, Vec::new()),
            (OP_BINARY, (0u32..200).map(|n| n as u8).collect()),
            (OP_BINARY, (0u32..70_000).map(|n| (n % 251) as u8).collect()),
        ];
        for (opcode, payload) in cases {
            let wire = encode_frame(opcode, &payload);
            let mut cursor = std::io::Cursor::new(wire);
            let frame = read_frame(&mut cursor).expect("frame decodes");
            assert!(frame.fin);
            assert_eq!(frame.opcode, opcode);
            assert_eq!(frame.payload, payload);
        }
    }

    #[test]
    fn handshake_error_classification() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let good_accept = accept_value(key);

        let refused = parse_handshake_response(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        )
        .expect("parses");
        let error = verify_handshake(&refused, key).expect_err("404 refuses");
        assert!(error.contains("404"), "{error}");

        let wrong_accept = parse_handshake_response(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: not-the-right-value\r\n\r\n",
        )
        .expect("parses");
        let error = verify_handshake(&wrong_accept, key).expect_err("wrong accept refuses");
        assert!(error.contains("mismatch"), "{error}");

        let missing_accept = parse_handshake_response(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
        )
        .expect("parses");
        let error = verify_handshake(&missing_accept, key).expect_err("missing accept refuses");
        assert!(error.contains("missing"), "{error}");

        let missing_upgrade = parse_handshake_response(format!(
            "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: {good_accept}\r\n\r\n"
        ).as_bytes())
        .expect("parses");
        let error = verify_handshake(&missing_upgrade, key).expect_err("missing upgrade refuses");
        assert!(error.contains("upgrade"), "{error}");

        let listed = parse_handshake_response(format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: keep-alive, websocket\r\nSec-WebSocket-Accept: {good_accept}\r\n\r\n"
        ).as_bytes())
        .expect("parses");
        verify_handshake(&listed, key).expect("upgrade inside a token list verifies");

        assert!(parse_handshake_response(b"not-a-status-line\r\n\r\n").is_err());

        let accepted = parse_handshake_response(format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {good_accept}\r\n\r\n"
        ).as_bytes())
        .expect("parses");
        assert_eq!(accepted.status, 101);
        verify_handshake(&accepted, key).expect("correct handshake verifies");
    }

    #[test]
    fn endpoint_parsing_covers_defaults_ports_and_ipv6() {
        let plain = parse_endpoint("ws://lan.example/chat").expect("parses");
        assert!(!plain.secure);
        assert_eq!(plain.host, "lan.example");
        assert_eq!(plain.port, 80);
        assert_eq!(plain.path, "/chat");

        let secure = parse_endpoint("wss://lan.example:8443/").expect("parses");
        assert!(secure.secure);
        assert_eq!(secure.port, 8443);

        let bare = parse_endpoint("ws://192.168.4.34").expect("parses");
        assert_eq!(bare.port, 80);
        assert_eq!(bare.path, "/");

        let ipv6 = parse_endpoint("ws://[fd00::1]:9001/x").expect("parses");
        assert_eq!(ipv6.host, "fd00::1");
        assert_eq!(ipv6.port, 9001);

        assert!(parse_endpoint("http://lan.example/").is_err());
        assert!(parse_endpoint("ws://user@host/").is_err());
    }

    #[test]
    fn fragmented_message_reassembly_is_bounded_and_ordered() {
        let mut builder = MessageBuilder::new();
        let start = Frame {
            fin: false,
            opcode: OP_TEXT,
            payload: b"abc".to_vec(),
        };
        let middle = Frame {
            fin: false,
            opcode: OP_CONTINUATION,
            payload: b"def".to_vec(),
        };
        let end = Frame {
            fin: true,
            opcode: OP_CONTINUATION,
            payload: b"ghi".to_vec(),
        };
        assert!(builder.push(&start).expect("start accepted").is_none());
        assert!(builder.push(&middle).expect("continuation accepted").is_none());
        let (opcode, payload, fragmented) = builder.push(&end).expect("end accepted").expect("completes");
        assert_eq!(opcode, OP_TEXT);
        assert_eq!(payload, b"abcdefghi");
        assert!(fragmented);

        let mut lonely = MessageBuilder::new();
        assert!(lonely.push(&middle).is_err());

        let mut open = MessageBuilder::new();
        assert!(open.push(&start).expect("start accepted").is_none());
        assert!(open.push(&start).is_err());
    }

    #[test]
    fn loopback_exchange_completes_handshake_payload_and_close() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("timeout");
            let mut head: Vec<u8> = Vec::new();
            let mut byte = [0u8; 1];
            while head.len() < MAX_HANDSHAKE_BYTES && !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).expect("server read") == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            let key = text
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.trim().eq_ignore_ascii_case("sec-websocket-key") {
                        Some(value.trim().to_string())
                    } else {
                        None
                    }
                })
                .expect("client sent a key");
            let accept = accept_value(&key);
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            stream.write_all(response.as_bytes()).expect("server writes 101");
            let frame = read_frame(&mut stream).expect("server reads the payload frame");
            assert_eq!(frame.opcode, OP_TEXT);
            assert_eq!(frame.payload, b"ping");
            stream
                .write_all(&frame_wire(OP_TEXT, b"pong", false))
                .expect("server writes pong");
            stream
                .write_all(&frame_wire(OP_CLOSE, &1000u16.to_be_bytes(), false))
                .expect("server writes close");
        });

        let args = obj(vec![
            ("url", s(&format!("ws://127.0.0.1:{port}/echo"))),
            ("payload", s("ping")),
            ("timeout_ms", Num("2000".to_string())),
        ]);
        let receipt = report(&args).expect("exchange succeeds");
        server.join().expect("mock server completed");

        assert!(receipt.contains("\"handshake\":\"ok\""), "{receipt}");
        assert!(receipt.contains("\"stop_reason\":\"close_frame\""), "{receipt}");
        assert!(receipt.contains("\"kind\":\"text\""), "{receipt}");
        assert!(receipt.contains("\"value\":\"pong\""), "{receipt}");
        assert!(receipt.contains("\"code\":1000"), "{receipt}");
        assert!(receipt.contains("\"transport\":\"tcp\""), "{receipt}");
    }
}