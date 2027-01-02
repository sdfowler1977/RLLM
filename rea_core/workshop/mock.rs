//! The in-process loopback mocks the workshop audits and tests drive.
//!
//! Two deterministic servers, both bound to 127.0.0.1 on an ephemeral
//! port — never `/tmp`, never a live device:
//!
//! - `MockServer`: a scripted OpenAI-compatible HTTP endpoint. Each
//!   scripted behavior answers one request in order (a JSON completion,
//!   an SSE stream, a bare status, a delayed answer, a truncated
//!   answer), and every request is recorded with its headers and body so
//!   a test can assert what the client actually sent — including that the
//!   API key value never leaked into a recorded byte.
//! - `WireMockServer`: a scripted byte-stream endpoint for the offline
//!   wire-replay audit. Each connection receives one scripted response
//!   and records the bytes the tool sent, which is the exact shape the
//!   replay audit compares against the sanitized fixtures.
//!
//! Both are pure std: `TcpListener`, one accept thread each, `Arc<Mutex>`
//! state, and a stop flag. No third-party code, no external program.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// One scripted answer of the HTTP mock.
#[derive(Clone, Debug)]
pub enum MockBehavior {
    /// 200 with the given JSON body.
    Json(String),
    /// 200 `text/event-stream`, one SSE event per entry, chunked.
    Sse(Vec<String>),
    /// The given status with an empty body.
    Status(u16),
    /// The given status plus a `Retry-After` header in seconds.
    StatusWithRetryAfter(u16, u64),
    /// 200 JSON after the given delay (drives the idle/total timeouts).
    Delayed(String, u64),
    /// 200 with an empty body (the empty-response fallback trigger).
    EmptyBody,
    /// Accept the connection, write a partial response, close (the torn
    /// answer / reset trigger).
    Truncated,
}

/// One request the HTTP mock received.
#[derive(Clone, Debug)]
pub struct RecordedRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl RecordedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// The scripted HTTP mock.
pub struct MockServer {
    pub port: u16,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    stop: Arc<AtomicBool>,
    served: Arc<AtomicUsize>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MockServer {
    /// Bind an ephemeral loopback port and serve `behaviors` in order.
    /// Once the script is exhausted every further request gets the last
    /// scripted behavior, so a test that over-drives the script still
    /// gets a deterministic answer.
    pub fn start(behaviors: Vec<MockBehavior>) -> MockServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("the loopback mock must bind");
        let port = listener.local_addr().expect("the bound address").port();
        let requests: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let served = Arc::new(AtomicUsize::new(0));
        let behaviors = Arc::new(Mutex::new(behaviors));
        let thread = {
            let requests = Arc::clone(&requests);
            let stop = Arc::clone(&stop);
            let served = Arc::clone(&served);
            let behaviors = Arc::clone(&behaviors);
            std::thread::spawn(move || {
                listener
                    .set_nonblocking(true)
                    .expect("the mock listener must go nonblocking");
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let index = served.fetch_add(1, Ordering::Relaxed);
                            let script = behaviors.lock().expect("the script lock");
                            let behavior = script.get(index.min(script.len().saturating_sub(1))).cloned();
                            drop(script);
                            if let Some(behavior) = behavior {
                                serve_one(stream, &behavior, &requests);
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        MockServer { port, requests, stop, served, thread: Some(thread) }
    }

    /// The base URL a provider config points at this mock.
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}/v1", self.port)
    }

    /// Every request received so far, in arrival order.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().expect("the request lock").clone()
    }

    /// Stop the accept thread.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve_one(stream: TcpStream, behavior: &MockBehavior, requests: &Arc<Mutex<Vec<RecordedRequest>>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let recorded = read_request(stream.try_clone().expect("the mock stream must clone"));
    if let Some(recorded) = recorded {
        requests.lock().expect("the request lock").push(recorded);
    }
    let mut stream = match stream.set_read_timeout(Some(Duration::from_secs(5))) {
        Ok(()) => stream,
        Err(_) => return,
    };
    match behavior {
        MockBehavior::Json(body) => {
            let _ = write_response(&mut stream, 200, "application/json", Some(body.as_bytes()));
        }
        MockBehavior::Sse(events) => {
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            );
            for event in events {
                let line = format!("data: {event}\n\n");
                let _ = stream.write_all(format!("{:x}\r\n{}\r\n", line.len(), line).as_bytes());
            }
            let _ = stream.write_all(b"0\r\n\r\n");
            let _ = stream.flush();
        }
        MockBehavior::Status(code) => {
            let _ = write_response(&mut stream, *code, "application/json", Some(b"{}"));
        }
        MockBehavior::StatusWithRetryAfter(code, seconds) => {
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 {code} Retry\r\nRetry-After: {seconds}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                )
                .as_bytes(),
            );
            let _ = stream.flush();
        }
        MockBehavior::Delayed(body, millis) => {
            std::thread::sleep(Duration::from_millis(*millis));
            let _ = write_response(&mut stream, 200, "application/json", Some(body.as_bytes()));
        }
        MockBehavior::EmptyBody => {
            let _ = write_response(&mut stream, 200, "application/json", Some(b""));
        }
        MockBehavior::Truncated => {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 400\r\n\r\n{\"partial\":");
            let _ = stream.flush();
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn write_response(stream: &mut TcpStream, status: u16, content_type: &str, body: Option<&[u8]>) -> std::io::Result<()> {
    let body = body.unwrap_or(b"");
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    };
    stream.write_all(
        format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    )?;
    stream.write_all(body)?;
    stream.flush()
}

/// Read one HTTP request: the request line, the headers up to the blank
/// line, and the body named by Content-Length. The read is bounded so a
/// misbehaving client cannot wedge the mock thread.
fn read_request(mut stream: TcpStream) -> Option<RecordedRequest> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(count) => {
                buffer.extend_from_slice(&chunk[..count]);
                if let Some(position) = find_double_crlf(&buffer) {
                    break position;
                }
                if buffer.len() > 64 * 1024 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("").to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buffer[header_end + 4..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => body.extend_from_slice(&chunk[..count]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);
    let mut parts = request_line.splitn(3, ' ');
    Some(RecordedRequest {
        method: parts.next().unwrap_or("").to_owned(),
        target: parts.next().unwrap_or("").to_owned(),
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn find_double_crlf(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
}

// ---------------------------------------------------------------------------
// The scripted wire mock (offline replay)
// ---------------------------------------------------------------------------

/// The scripted byte-stream mock for the offline wire-replay audit: each
/// connection records the bytes the peer sent, then receives one scripted
/// response and closes. The recorded bytes are the outbound wire bytes
/// the audit compares against the fixture's expected framing.
pub struct WireMockServer {
    pub port: u16,
    recorded: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl WireMockServer {
    /// Bind an ephemeral loopback port; connection `i` receives
    /// `responses[i]` (the last response repeats once the script is
    /// exhausted) and records what the peer sent.
    pub fn start(responses: Vec<Vec<u8>>) -> WireMockServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("the wire mock must bind");
        let port = listener.local_addr().expect("the bound address").port();
        let recorded: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let served = Arc::new(AtomicUsize::new(0));
        let responses = Arc::new(Mutex::new(responses));
        let thread = {
            let recorded = Arc::clone(&recorded);
            let stop = Arc::clone(&stop);
            let served = Arc::clone(&served);
            let responses = Arc::clone(&responses);
            std::thread::spawn(move || {
                listener
                    .set_nonblocking(true)
                    .expect("the wire mock listener must go nonblocking");
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let index = served.fetch_add(1, Ordering::Relaxed);
                            let script = responses.lock().expect("the response lock");
                            let response = script
                                .get(index.min(script.len().saturating_sub(1)))
                                .cloned()
                                .unwrap_or_default();
                            drop(script);
                            serve_wire(stream, &response, &recorded);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        WireMockServer { port, recorded, stop, thread: Some(thread) }
    }

    /// The bytes every connection sent, in arrival order.
    pub fn requests(&self) -> Vec<Vec<u8>> {
        self.recorded.lock().expect("the recorded lock").clone()
    }

    /// Stop the accept thread.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve_wire(mut stream: TcpStream, response: &[u8], recorded: &Arc<Mutex<Vec<Vec<u8>>>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let mut incoming: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let started = Instant::now();
    // Read until the peer stops sending or a bounded idle elapses, so the
    // mock never wedges on a client that keeps the connection open.
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                incoming.extend_from_slice(&chunk[..count]);
                break;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if started.elapsed() > Duration::from_millis(600) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
    recorded.lock().expect("the recorded lock").push(incoming);
    let mut stream = stream;
    let _ = stream.write_all(response);
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Both);
}