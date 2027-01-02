//! The HTTP/1.1 client (RFC 9110, RFC 9112).
//!
//! The module writes a request and reads a response over any byte stream,
//! and it stops reading as soon as the caller's byte limit is reached so
//! that a large body is never held in memory past the limit.

use std::io::{self, Read, Write};

/// The parts of a URL that this client understands.
#[derive(Clone, Debug)]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// The path and query of the request target.
    pub target: String,
}

impl std::fmt::Display for Url {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}://{}:{}{}", self.scheme, self.host, self.port, self.target)
    }
}

/// Parse an absolute URL.
pub fn parse_url(url: &str) -> Result<Url, String> {
    let (scheme, rest) = match url.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => return Err(format!("The URL {url} does not name a scheme.")),
    };
    if scheme != "https" && scheme != "http" {
        return Err(format!("The URL {url} names the unsupported scheme {scheme}."));
    }
    let (authority, target) = match rest.find(['/', '?', '#']) {
        Some(position) => (&rest[..position], &rest[position..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err(format!("The URL {url} carries credentials, which this client does not send."));
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // A bracketed host is an address literal.
        let end = stripped
            .find(']')
            .ok_or_else(|| format!("The URL {url} has an unterminated address literal."))?;
        let host = &stripped[..end];
        let remainder = &stripped[end + 1..];
        let port = match remainder.strip_prefix(':') {
            Some(port) => port
                .parse::<u16>()
                .map_err(|_| format!("The URL {url} has a malformed port."))?,
            None => default_port(&scheme),
        };
        (host.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (
                host.to_owned(),
                port.parse::<u16>()
                    .map_err(|_| format!("The URL {url} has a malformed port."))?,
            ),
            None => (authority.to_owned(), default_port(&scheme)),
        }
    };
    if host.is_empty() {
        return Err(format!("The URL {url} names no host."));
    }
    let target = match target.find('#') {
        Some(position) => &target[..position],
        None => target,
    };
    let target = if target.is_empty() { "/".to_owned() } else { target.to_owned() };
    Ok(Url { scheme, host, port, target })
}

fn default_port(scheme: &str) -> u16 {
    if scheme == "https" {
        443
    } else {
        80
    }
}

/// The response of an HTTP request.
pub struct Response {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// The value of a header, matched without regard to case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// A reader that keeps the bytes it has read but not yet handed out.
struct Buffered<'a, S: Read> {
    stream: &'a mut S,
    buffer: Vec<u8>,
    position: usize,
    /// The stream has ended and holds no more bytes.
    ended: bool,
}

impl<'a, S: Read> Buffered<'a, S> {
    fn new(stream: &'a mut S) -> Self {
        Buffered { stream, buffer: Vec::new(), position: 0, ended: false }
    }

    /// Make sure at least `wanted` bytes are buffered.
    ///
    /// The number of bytes that are available is returned. Zero means the
    /// stream has ended and holds nothing further. A stream that ends
    /// still hands out the bytes it already holds, so a response that
    /// arrives without a length is read to its end.
    fn fill(&mut self, wanted: usize) -> io::Result<usize> {
        while !self.ended && self.buffer.len() - self.position < wanted {
            if self.position > 0 {
                self.buffer.drain(..self.position);
                self.position = 0;
            }
            let mut chunk = [0u8; 8192];
            let count = self.stream.read(&mut chunk)?;
            if count == 0 {
                self.ended = true;
                break;
            }
            self.buffer.extend_from_slice(&chunk[..count]);
        }
        Ok(self.buffer.len() - self.position)
    }

    /// Read one line without its line ending.
    fn read_line(&mut self) -> io::Result<String> {
        loop {
            if let Some(position) = self.buffer[self.position..].iter().position(|byte| *byte == b'\n') {
                let end = self.position + position;
                let mut line = self.buffer[self.position..end].to_vec();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.position = end + 1;
                return String::from_utf8(line).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "The server sent a header line that is not text.")
                });
            }
            if self.ended {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "The server closed the connection early."));
            }
            self.fill(8192)?;
        }
    }

    /// Read exactly `count` bytes.
    fn read_exact_bytes(&mut self, count: usize) -> io::Result<Vec<u8>> {
        while self.buffer.len() - self.position < count {
            if self.ended {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "The server closed the connection early."));
            }
            self.fill(count)?;
        }
        let out = self.buffer[self.position..self.position + count].to_vec();
        self.position += count;
        Ok(out)
    }

    /// Read the body that ends at the end of the stream.
    ///
    /// A body that is longer than the limit is an error rather than a
    /// silent truncation.
    fn read_capped(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            if out.len() > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("The response body is longer than the limit of {limit} bytes."),
                ));
            }
            let available = self.fill(1)?;
            if available == 0 {
                return Ok(out);
            }
            let wanted = available.min(limit.saturating_add(1) - out.len());
            out.extend_from_slice(&self.buffer[self.position..self.position + wanted]);
            self.position += wanted;
        }
    }
}

/// Send a GET request and read the response.
///
/// The `authority` is the value of the Host header, the host with its port
/// when the port is not the default for the scheme. The body is never read
/// past `max_bytes`. A body that is longer than the limit is an error
/// rather than a silent truncation.
pub fn send_get<S: Read + Write>(stream: &mut S, authority: &str, target: &str, max_bytes: u64, agent: &str) -> io::Result<Response> {
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {agent}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    read_response(stream, max_bytes)
}

/// Send a JSON POST request and read the response.
///
/// The `authority` is the value of the Host header, the host with its port
/// when the port is not the default for the scheme. The `body` is the
/// request JSON and is written after the headers with its exact
/// Content-Length. The `authorization` is the full value of the
/// Authorization header — the caller resolves it from the environment and
/// this module never stores, logs or persists it; `None` omits the header
/// for unauthenticated loopback endpoints. The response body is never read
/// past `max_bytes`, and a chunked body (a streamed SSE answer included)
/// is read to its terminating chunk.
pub fn send_post_json<S: Read + Write>(
    stream: &mut S,
    authority: &str,
    target: &str,
    body: &[u8],
    authorization: Option<&str>,
    max_bytes: u64,
    agent: &str,
) -> io::Result<Response> {
    let mut request = format!(
        "POST {target} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {agent}\r\nContent-Type: application/json\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(value) = authorization {
        request.push_str("Authorization: ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    stream.write_all(request.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    read_response(stream, max_bytes)
}

/// Read one HTTP response from the stream: the status line, the headers,
/// and the body bounded by `max_bytes` (chunked, content-length, or
/// end-of-stream). GET and POST share this reader.
fn read_response<S: Read>(stream: &mut S, max_bytes: u64) -> io::Result<Response> {
    let mut reader = Buffered::new(stream);
    let status_line = reader.read_line()?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("The server answered with the status line {status_line:?}."),
        ));
    }
    let status = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "The server sent a status line without a status code."))?;
    let reason = parts.next().unwrap_or_default().to_owned();

    let mut headers = Vec::new();
    loop {
        let line = reader.read_line()?;
        if line.is_empty() {
            break;
        }
        if headers.len() > 128 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "The server sent more headers than this client accepts."));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "The server sent a header line without a name."))?;
        headers.push((name.trim().to_owned(), value.trim().to_owned()));
    }

    let chunked = headers
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked"));
    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.parse::<u64>().ok())
        .unwrap_or(None);

    let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let body = if chunked {
        read_chunked(&mut reader, limit)?
    } else if let Some(length) = content_length {
        if length > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("The response body is {length} bytes and the limit is {max_bytes}."),
            ));
        }
        reader.read_exact_bytes(length as usize)?
    } else {
        reader.read_capped(limit)?
    };

    Ok(Response { status, reason, headers, body })
}

/// Read a chunked body, stopping at the caller's limit.
fn read_chunked<S: Read>(reader: &mut Buffered<'_, S>, limit: usize) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = reader.read_line()?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "The server sent a malformed chunk size."))?;
        if size == 0 {
            // The trailer ends the body.
            loop {
                let trailer = reader.read_line()?;
                if trailer.is_empty() {
                    break;
                }
            }
            break;
        }
        if body.len() + size > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("The response body is longer than the limit of {limit} bytes."),
            ));
        }
        body.extend_from_slice(&reader.read_exact_bytes(size)?);
        let terminator = reader.read_line()?;
        if !terminator.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "The server sent a malformed chunk terminator."));
        }
    }
    Ok(body)
}

/// Resolve a redirect target against the URL that produced it.
pub fn resolve_redirect(base: &Url, location: &str) -> Result<Url, String> {
    if location.contains("://") {
        return parse_url(location);
    }
    let mut target = location.to_owned();
    if target.starts_with('/') {
        let scheme = if base.scheme == "https" { "https" } else { "http" };
        let authority = if (base.scheme == "https" && base.port == 443) || (base.scheme == "http" && base.port == 80) {
            base.host.clone()
        } else {
            format!("{}:{}", base.host, base.port)
        };
        target = format!("{scheme}://{authority}{target}");
    } else {
        let path = match base.target.rsplit_once('/') {
            Some((head, _)) => head.to_owned(),
            None => String::new(),
        };
        target = format!("{}://{}:{}{}/{}", base.scheme, base.host, base.port, path.trim_start_matches('/'), target);
    }
    parse_url(&target)
}
