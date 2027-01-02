//! Roadmap B2: the television write path. Two surfaces x two encodings, four
//! tools, all white-room novel Rust against the resolved message envelope
//! `{"id":N,"method":"...","args":{...}}` (the P2 OUTER-LOOP RULING resolved
//! the envelope into this bounded empirical task; the PARITY rows flip only
//! after live confirmation, never a guess).
//!
//! Documentary baseline for the device (Dec-3 live-probed audit): the HTTP
//! surface (documented port 8008) answers 204 / 400 / 404; the channel
//! surface (documented port 8009) is TCP with no banner. The channel framing
//! is live-verified: the surface answers only inside a completed TLS 1.3
//! session with the pinned device certificate, and only after it has seen
//! the CastV2 CONNECT (options.md, EVIDENCE.md). The device's own method
//! vocabulary is data: the published
//! set (LAUNCH, LOAD, PLAY, PAUSE, SEEK, STOP, GET_STATUS) is cited in tool
//! descriptions, never coded as an enum, and the method string passes through
//! uninterpreted. The receiver error answer convention (an envelope whose
//! method is ERROR and whose args carry code and message) belongs to the
//! responder; the product passes any answer through verbatim.

use crate::{obj, s, Json, Result};
use crate::Json::*;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};

#[path = "tv_control/message.rs"]
mod message;
#[path = "tv_control/channel.rs"]
mod channel;
#[path = "tv_control/http.rs"]
mod http;
#[path = "tv_control/cast_connect.rs"]
mod cast_connect;

pub const TOOLS: &[&str] = &[
    "tv_channel_send",
    "tv_channel_send_json",
    "tv_http_send",
    "tv_http_send_json",
];

/// The device's documented ports, as argument defaults only; the sweep table
/// (KNOWN_PORTS) is shared surface owned elsewhere and stays untouched.
const CHANNEL_DEFAULT_PORT: u16 = 8009;
const HTTP_DEFAULT_PORT: u16 = 8008;
const DEFAULT_TIMEOUT_MS: u64 = 10_000;
const TIMEOUT_MIN_MS: u64 = 100;
const TIMEOUT_MAX_MS: u64 = 60_000;

/// One envelope id per message for the lifetime of the process: the counter
/// starts at 1 and only a caller-supplied id overrides it.
static NEXT_MESSAGE_ID: AtomicU64 = AtomicU64::new(1);

fn next_message_id() -> u64 {
    NEXT_MESSAGE_ID.fetch_add(1, Ordering::Relaxed)
}

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "tv_channel_send" => channel_send(args),
        "tv_channel_send_json" => channel_send_json(args),
        "tv_http_send" => http_send(args),
        "tv_http_send_json" => http_send_json(args),
        _ => Err(format!("Unknown tool {tool}")),
    }
}

fn channel_send(args: &Json) -> Result<Json> {
    let host = host_arg(args)?;
    let method = method_arg(args)?;
    let arguments = args_arg(args)?;
    let id = id_arg(args)?;
    let port = port_arg(args, CHANNEL_DEFAULT_PORT)?;
    let timeout_ms = timeout_arg(args);
    let envelope = message::Envelope::new(id, &method, arguments)?;
    let bytes = envelope.to_bytes()?;
    let answer = channel::exchange(&host, port, &bytes, timeout_ms)?;
    Ok(channel_report(&host, port, &answer, &bytes, timeout_ms, id))
}

fn channel_send_json(args: &Json) -> Result<Json> {
    let host = host_arg(args)?;
    let (id, envelope_text) = message::validate_forwarded(text(args, "envelope_json"))?;
    let port = port_arg(args, CHANNEL_DEFAULT_PORT)?;
    let timeout_ms = timeout_arg(args);
    let bytes = envelope_text.as_bytes();
    let answer = channel::exchange(&host, port, bytes, timeout_ms)?;
    Ok(channel_report(&host, port, &answer, bytes, timeout_ms, id))
}

fn http_send(args: &Json) -> Result<Json> {
    let host = host_arg(args)?;
    let method = method_arg(args)?;
    let arguments = args_arg(args)?;
    let id = id_arg(args)?;
    let port = port_arg(args, HTTP_DEFAULT_PORT)?;
    let path = path_arg(args)?;
    let timeout_ms = timeout_arg(args);
    let envelope = message::Envelope::new(id, &method, arguments)?;
    let bytes = envelope.to_bytes()?;
    let answer = http::exchange(&host, port, &path, &bytes, timeout_ms)?;
    Ok(http_report(&host, port, &path, &answer, &bytes, timeout_ms))
}

fn http_send_json(args: &Json) -> Result<Json> {
    let host = host_arg(args)?;
    let (_id, envelope_text) = message::validate_forwarded(text(args, "envelope_json"))?;
    let port = port_arg(args, HTTP_DEFAULT_PORT)?;
    let path = path_arg(args)?;
    let timeout_ms = timeout_arg(args);
    let bytes = envelope_text.as_bytes();
    let answer = http::exchange(&host, port, &path, &bytes, timeout_ms)?;
    Ok(http_report(&host, port, &path, &answer, &bytes, timeout_ms))
}

fn channel_report(
    host: &str,
    port: u16,
    answer: &channel::ChannelAnswer,
    envelope: &[u8],
    timeout_ms: u64,
    sent_id: u64,
) -> Json {
    let response_text = String::from_utf8_lossy(&answer.payload);
    let response = if answer.answered {
        crate::parse_within(&response_text, channel::FRAME_MAX_BYTES).ok()
    } else {
        None
    };
    // Correlation is a fact, not an interpretation: does the answer carry the
    // id the sender put on the wire? A missing or unparseable answer reports
    // no verdict (null) rather than a false one.
    let answer_id_matches = match &response {
        Some(parsed) => Json::Bool(
            parsed
                .get("id")
                .ok()
                .and_then(|field| match field {
                    Num(raw) | Str(raw) => raw.trim().parse::<u64>().ok(),
                    _ => None,
                })
                .map(|answer_id| answer_id == sent_id)
                .unwrap_or(false),
        ),
        None => Json::Null,
    };
    obj(vec![
        ("host", s(host)),
        ("port", Num(port.to_string())),
        ("transport", s("tls")),
        ("address", s(&answer.address)),
        ("envelope", s(&String::from_utf8_lossy(envelope))),
        ("sent_bytes", Num(envelope.len().to_string())),
        ("frame_bytes", Num((envelope.len() + 4).to_string())),
        ("payload_bytes", Num(answer.payload.len().to_string())),
        ("answered", Json::Bool(answer.answered)),
        ("answer_state", s(answer.state.as_str())),
        ("response", response.unwrap_or(Json::Null)),
        ("response_utf8", s(&response_text)),
        ("response_hex", s(&hex(&answer.payload))),
        ("answer_id_matches", answer_id_matches),
        ("timeout_ms", Num(timeout_ms.to_string())),
    ])
}

fn http_report(
    host: &str,
    port: u16,
    path: &str,
    answer: &http::HttpAnswer,
    envelope: &[u8],
    timeout_ms: u64,
) -> Json {
    let headers: Vec<Json> = answer
        .headers
        .iter()
        .take(http::HEADER_REPORT_LIMIT)
        .map(|(name, value)| s(&format!("{name}: {value}")))
        .collect();
    obj(vec![
        ("host", s(host)),
        ("port", Num(port.to_string())),
        ("path", s(path)),
        ("transport", s("http")),
        ("address", s(&answer.address)),
        ("envelope", s(&String::from_utf8_lossy(envelope))),
        ("sent_bytes", Num(envelope.len().to_string())),
        ("request_bytes", Num(answer.request_bytes.to_string())),
        ("status_code", Num(answer.status_code.to_string())),
        ("status_text", s(&answer.status_text)),
        ("headers", Json::Arr(headers)),
        ("header_line_count", Num(answer.header_line_count.to_string())),
        ("status_reading", s(http::status_reading(answer.status_code))),
        ("body_utf8", s(&String::from_utf8_lossy(&answer.body))),
        ("body_hex", s(&hex(&answer.body))),
        ("body_bytes", Num(answer.body.len().to_string())),
        ("body_chunked", Json::Bool(answer.body_chunked)),
        ("response_state", s(answer.read_state)),
        ("timeout_ms", Num(timeout_ms.to_string())),
    ])
}

fn value<'a>(args: &'a Json, key: &str) -> Option<&'a Json> {
    match args {
        Obj(map) => map.get(key),
        _ => None,
    }
}
fn text<'a>(args: &'a Json, key: &str) -> &'a str {
    value(args, key).and_then(|v| v.text().ok()).unwrap_or("")
}
fn number_arg(args: &Json, key: &str, default: u64) -> u64 {
    value(args, key)
        .and_then(|v| match v { Json::Num(n) | Json::Str(n) => n.parse::<u64>().ok(), _ => None })
        .unwrap_or(default)
}

/// Read an optional port; the advertised schemas declare it as an integer, so
/// a JSON number is the shape a conforming client sends; a decimal string is
/// accepted as well. Absent takes the surface's documented default.
fn port_arg(args: &Json, default: u16) -> Result<u16> {
    match value(args, "port") {
        None => Ok(default),
        Some(v) => match v {
            Json::Num(n) | Json::Str(n) => n
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|port| (1..=65535).contains(port))
                .map(|port| port as u16)
                .ok_or_else(|| "port must be a number from 1 to 65535".to_string()),
            _ => Err("port must be a number from 1 to 65535".into()),
        },
    }
}

/// The method string passes through uninterpreted: the device's vocabulary is
/// data, and this lane does not own it.
fn method_arg(args: &Json) -> Result<String> {
    let method = text(args, "method").trim();
    if method.is_empty() {
        return Err("method must be non-empty text.".into());
    }
    Ok(method.to_owned())
}

/// The arguments object: required to be an object when present, empty by
/// default. The contents are forwarded verbatim.
fn args_arg(args: &Json) -> Result<Json> {
    match value(args, "args") {
        None => Ok(obj(vec![])),
        Some(field) => match field {
            Json::Obj(_) => Ok(field.clone()),
            _ => Err("args must be a JSON object.".into()),
        },
    }
}

/// The envelope id: a caller-supplied positive integer, or the process
/// counter, which starts at 1 and rises per message.
fn id_arg(args: &Json) -> Result<u64> {
    match value(args, "id") {
        None => Ok(next_message_id()),
        Some(v) => match v {
            Json::Num(n) | Json::Str(n) => Ok(n
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|id| *id >= 1)
                .ok_or("id must be a positive integer")?),
            _ => Err("id must be a positive integer.".into()),
        },
    }
}

fn timeout_arg(args: &Json) -> u64 {
    number_arg(args, "timeout_ms", DEFAULT_TIMEOUT_MS).clamp(TIMEOUT_MIN_MS, TIMEOUT_MAX_MS)
}

/// The HTTP request path: an absolute path, defaulting to the root.
fn path_arg(args: &Json) -> Result<String> {
    let path = text(args, "path");
    if path.is_empty() {
        return Ok("/".into());
    }
    if !path.starts_with('/') || path.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("path must be an absolute path without whitespace or control characters.".into());
    }
    Ok(path.to_owned())
}

fn host_arg(args: &Json) -> Result<String> {
    normalize_host(text(args, "host").trim())
}

fn normalize_host(host: &str) -> Result<String> {
    let raw = host
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(host);
    if raw.is_empty()
        || raw.chars().any(|c| c.is_control() || matches!(c, '@' | '/' | '\\' | '\r' | '\n'))
        || (raw.contains(':') && raw.parse::<std::net::Ipv6Addr>().is_err())
    {
        return Err("Provide a host name or IP address.".into());
    }
    Ok(raw.to_owned())
}
fn authority_host(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}
fn resolve(host: &str, port: u16) -> Result<SocketAddr> {
    (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("device address resolution failed: {e}"))?
        .next()
        .ok_or_else(|| "device host has no address".into())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}