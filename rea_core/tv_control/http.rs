//! The HTTP-surface client: the device's HTTP listener (documented port
//! 8008). One resolved envelope is POSTed per call; the status line, header
//! block, and body are read bounded. The Dec-3 documentary baseline records
//! HTTP/1.1 204 / 400 / 404; those three statuses read against the documented
//! baseline and anything else reports not-in-baseline rather than being
//! interpreted.
//!
//! Bounds (R16): the whole response is capped at 4 MiB (the product's
//! existing device HTTP ceiling), the header block at 16 KiB, and every read
//! is re-armed to the remaining deadline so no phase outlasts the exchange.

use crate::Result;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use super::{authority_host, resolve};

pub const RESPONSE_MAX_BYTES: usize = 4 * 1024 * 1024;
pub const HEADER_BLOCK_MAX_BYTES: usize = 16 * 1024;
/// The report carries at most this many header rows; `header_line_count`
/// reports the true count so truncation stays visible.
pub const HEADER_REPORT_LIMIT: usize = 64;

/// The outcome of one bounded HTTP exchange.
pub struct HttpAnswer {
    pub address: String,
    pub status_code: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub header_line_count: usize,
    pub body: Vec<u8>,
    pub body_chunked: bool,
    pub request_bytes: usize,
    /// How the read ended: "complete" (the message's own length was
    /// satisfied), "peer_closed" (the peer ended the stream), or "deadline".
    pub read_state: &'static str,
}

/// Read the Dec-3 documented statuses against the documentary baseline;
/// anything else is reported as not-in-baseline, never interpreted.
pub fn status_reading(code: u16) -> &'static str {
    match code {
        204 => "accepted_no_content",
        400 => "rejected_malformed",
        404 => "unknown_path",
        _ => "not_in_documented_baseline",
    }
}

/// Connect to the HTTP surface, POST one envelope, and read the answer
/// bounded. Connection, write, and malformed-status failures are structured
/// errors; a deadline or peer close is reported through `read_state`.
pub fn exchange(
    host: &str,
    port: u16,
    path: &str,
    envelope: &[u8],
    timeout_ms: u64,
) -> Result<HttpAnswer> {
    let addr = resolve(host, port)?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms))
        .map_err(|e| format!("device connection failed: {e}"))?;
    let _ = stream.set_write_timeout(Some(Duration::from_millis(timeout_ms)));
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        envelope.len(),
        authority = authority_host(host),
    );
    let request_bytes = request.len() + envelope.len();
    request.push_str(&String::from_utf8_lossy(envelope));
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| format!("device request failed: {e}"))?;

    let mut response: Vec<u8> = Vec::new();
    let mut buf = [0u8; 16384];
    let mut read_state = "deadline";
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut buf) {
            Ok(0) => {
                read_state = "peer_closed";
                break;
            }
            Ok(count) => {
                response.extend_from_slice(&buf[..count]);
                if response.len() > RESPONSE_MAX_BYTES {
                    return Err("HTTP response exceeds 4 MiB.".into());
                }
                if let Some(need) = message_length(&response) {
                    if response.len() >= need {
                        read_state = "complete";
                        break;
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => continue,
            Err(error) => {
                if response.is_empty() {
                    return Err(format!("HTTP response failed: {error}"));
                }
                read_state = "peer_closed";
                break;
            }
        }
    }

    if response.is_empty() {
        return Err(if read_state == "deadline" {
            "HTTP exchange timed out before any answer byte.".into()
        } else {
            "HTTP response is empty.".into()
        });
    }
    let (status_code, status_text, headers_start) = parse_status_line(&response)?;
    let (headers, header_line_count, body_start, header_truncated) =
        parse_header_block(&response, headers_start)?;
    if header_truncated {
        return Err(format!("HTTP header block exceeds {HEADER_BLOCK_MAX_BYTES} bytes."));
    }
    let mut body = response[body_start..].to_vec();
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked")
    });
    if chunked {
        match decode_chunked(&body) {
            Ok(decoded) => body = decoded,
            Err(error) => {
                if read_state == "complete" {
                    return Err(format!("HTTP chunked body framing malformed: {error}"));
                }
                // The exchange ended early: report the raw chunk-framed bytes
                // and the state rather than losing the status line.
            }
        }
    } else if let Some((_, value)) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
    {
        if let Ok(declared) = value.trim().parse::<usize>() {
            body.truncate(declared.min(body.len()));
        }
    }
    Ok(HttpAnswer {
        address: addr.to_string(),
        status_code,
        status_text,
        headers,
        header_line_count,
        body,
        body_chunked: chunked,
        request_bytes,
        read_state,
    })
}

/// The total length once the message's own framing is satisfied: the product's
/// existing device HTTP rule (content-length, or the chunked terminator),
/// applied to the buffered response.
fn message_length(response: &[u8]) -> Option<usize> {
    let end = response.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
    let headers = String::from_utf8_lossy(&response[..end]).to_ascii_lowercase();
    if let Some(value) = headers
        .lines()
        .skip(1)
        .find_map(|line| line.trim_start().strip_prefix("content-length:").map(|v| v.trim()))
    {
        return value.parse::<usize>().ok().map(|length| end + length);
    }
    if headers
        .lines()
        .skip(1)
        .any(|line| line.trim_start().starts_with("transfer-encoding:") && line.contains("chunked"))
    {
        return if response.len() >= 5 && response[response.len() - 5..] == *b"0\r\n\r\n" {
            Some(response.len())
        } else {
            None
        };
    }
    None
}

/// Parse the status line: "HTTP/1.x NNN reason". Returns the code, the reason
/// text (possibly empty), and the byte offset where headers begin.
fn parse_status_line(response: &[u8]) -> Result<(u16, String, usize)> {
    let scan = response.len().min(HEADER_BLOCK_MAX_BYTES);
    let end = (0..scan)
        .find(|i| {
            response[*i] == b'\n' || (response[*i] == b'\r' && response.get(*i + 1) == Some(&b'\n'))
        })
        .ok_or("HTTP response status line missing or malformed.")?;
    let width = if response[end] == b'\r' { 2 } else { 1 };
    let line = String::from_utf8_lossy(&response[..end]);
    let mut split = line.splitn(2, ' ');
    let version = split.next().unwrap_or("");
    let rest = split.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err("HTTP response status line missing or malformed.".into());
    }
    let mut code_split = rest.splitn(2, ' ');
    let code_text = code_split.next().unwrap_or("");
    let status_text = code_split.next().unwrap_or("").trim().to_owned();
    if code_text.len() != 3 || !code_text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("HTTP response status line missing or malformed.".into());
    }
    let status_code: u16 = code_text
        .parse()
        .map_err(|_| "HTTP response status line missing or malformed.".to_string())?;
    Ok((status_code, status_text, end + width))
}

/// Parse the header block up to the blank line, inside the header cap. Returns
/// the rows, the true line count, the body offset, and whether the cap cut the
/// block short.
fn parse_header_block(response: &[u8], headers_start: usize) -> Result<(Vec<(String, String)>, usize, usize, bool)> {
    let window = response.len().min(HEADER_BLOCK_MAX_BYTES);
    let block_end = response[headers_start..window]
        .windows(4)
        .position(|pair| pair == b"\r\n\r\n")
        .map(|found| headers_start + found + 4);
    let (headers, header_line_count, body_start, truncated) = match block_end {
        Some(end) => {
            let rows = header_rows(&String::from_utf8_lossy(&response[headers_start..end]));
            let count = rows.1;
            (rows.0, count, end, false)
        }
        None => {
            if response.len() > HEADER_BLOCK_MAX_BYTES {
                let rows = header_rows(&String::from_utf8_lossy(&response[headers_start..HEADER_BLOCK_MAX_BYTES]));
                (rows.0, rows.1, response.len(), true)
            } else {
                // The peer sent a status line (and maybe headers) without the
                // terminating blank line; report what is there, body empty.
                let rows = header_rows(&String::from_utf8_lossy(&response[headers_start..]));
                (rows.0, rows.1, response.len(), false)
            }
        }
    };
    Ok((headers, header_line_count, body_start, truncated))
}

fn header_rows(block: &str) -> (Vec<(String, String)>, usize) {
    let mut rows = Vec::new();
    let mut count = 0usize;
    for line in block.lines() {
        if line.trim().is_empty() {
            continue;
        }
        count += 1;
        if let Some((name, value)) = line.split_once(':') {
            rows.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    (rows, count)
}

/// Decode a chunked body inside its bounded buffer: a size line, the chunk
/// bytes, and the chunk terminator. Malformed framing is an error.
fn decode_chunked(body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    loop {
        let line_end = (cursor..body.len())
            .find(|i| body[*i] == b'\n')
            .ok_or("chunked body framing malformed: size line unterminated")?;
        let raw = String::from_utf8_lossy(&body[cursor..line_end]);
        let size_text = raw.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| format!("chunked body framing malformed: size {size_text:?}"))?;
        cursor = line_end + 1;
        if size == 0 {
            break;
        }
        if cursor + size > body.len() {
            return Err("chunked body framing malformed: chunk truncated".into());
        }
        out.extend_from_slice(&body[cursor..cursor + size]);
        cursor += size;
        // The chunk terminator CRLF is required framing.
        match body.get(cursor..cursor + 2) {
            Some(&[b'\r', b'\n']) => cursor += 2,
            Some(&[b'\n', ..]) => cursor += 1,
            _ => return Err("chunked body framing malformed: chunk terminator missing".into()),
        }
    }
    Ok(out)
}