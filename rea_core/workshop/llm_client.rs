//! G8.4 §1: the native Rust OpenAI-compatible chat client.
//!
//! The client is built directly on the product's own zero-dependency
//! TLS + HTTP/1.1 stack — `core/tls_client::open_tcp`,
//! `connect_with_deadline` and `tls_client::http::send_post_json` — for
//! both `http://` loopback/LAN endpoints and `https://` remote APIs with
//! full system trust-anchor verification. No Python, no curl, no external
//! HTTP code.
//!
//! The retry ladder is the spec's: retry 429/500/502/503/504, TCP reset
//! and idle timeout with exponential backoff `1s -> 2s -> 4s` (a
//! `Retry-After` header is respected, capped at 30s), up to
//! `retry_attempts` per provider; non-retryable 400/401/403/404 advance
//! immediately to the next provider in the chain. Empty responses,
//! invalid JSON and timeouts are deterministic fallback triggers. The
//! API key value is resolved from the environment at call time, placed
//! in the Authorization header, and never logged or persisted — every
//! recorded detail carries a status code or an error kind, never the key.

use crate::Json;
use crate::Json::{Bool, Num, Str};
use crate::tls_client::http;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use super::routing::{LlmEnvelope, ProviderConfig};

/// The response body bound: a chat answer is bounded, never unbounded.
pub const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;

/// The endpoint path rule: trim trailing `/` from the base URL; if it
/// ends with `/chat/completions` use it as-is, otherwise append
/// `/chat/completions`.
pub fn chat_completions_endpoint(base_url: &str) -> Result<String, String> {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(format!("the base URL '{base_url}' names no endpoint"));
    }
    if trimmed.ends_with("/chat/completions") {
        return Ok(trimmed.to_owned());
    }
    Ok(format!("{trimmed}/chat/completions"))
}

/// One parsed tool call of a model answer.
#[derive(Clone, Debug)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

/// One parsed chat completion.
#[derive(Clone, Debug)]
pub struct ChatResponse {
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
    pub finish_reason: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}

impl ChatResponse {
    /// An empty response: content empty AND tool calls empty. The spec
    /// rejects this as a retryable/fallback-triggering failure.
    pub fn is_empty(&self) -> bool {
        self.content.trim().is_empty() && self.tool_calls.is_empty()
    }
}

/// One attempt's record for the round ledger. The `detail` carries a
/// status code or an error kind — never the key value.
#[derive(Clone, Debug)]
pub struct AttemptRecord {
    pub provider: String,
    pub outcome: &'static str,
    pub detail: String,
    pub latency_ms: u64,
}

/// The outcome of one provider chain walk: the answer that came back,
/// which provider and model produced it, why the chain moved off the
/// primary, the token counts, the latency, and every attempt's record.
#[derive(Clone, Debug)]
pub struct ChainOutcome {
    pub response: Option<ChatResponse>,
    pub provider_used: String,
    pub model_used: String,
    pub fallback_reason: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub latency_ms: u64,
    pub attempts: Vec<AttemptRecord>,
}

/// One failure of one attempt, classified the way the ladder requires.
enum Failure {
    /// Retry on the same provider after a backoff.
    Retryable { detail: String, retry_after_ms: Option<u64> },
    /// Advance to the next provider immediately.
    Terminal { detail: String },
}

/// The whole chain walk. `messages` and `tools` are already-built JSON
/// arrays in the request shape; `stream` selects the SSE answer form.
/// Returns the first answer that came back, or the record of every
/// attempt that failed.
pub fn run_chain(
    chain: &[String],
    providers: &[ProviderConfig],
    envelope: &LlmEnvelope,
    messages: &Json,
    tools: &Json,
    stream: bool,
) -> ChainOutcome {
    let mut attempts: Vec<AttemptRecord> = Vec::new();
    let started = Instant::now();
    let mut last_failure = String::new();
    let mut last_provider = String::new();
    let mut last_model = String::new();
    for (position, provider_id) in chain.iter().enumerate() {
        let Some(provider) = providers.iter().find(|item| &item.id == provider_id) else {
            last_failure = format!("provider {provider_id} is not configured");
            attempts.push(AttemptRecord {
                provider: provider_id.clone(),
                outcome: "terminal",
                detail: last_failure.clone(),
                latency_ms: 0,
            });
            continue;
        };
        last_provider = provider.id.clone();
        last_model = provider.model.clone();
        match attempt_provider(provider, envelope, messages, tools, stream) {
            Ok(response) => {
                let latency = elapsed_ms(started);
                let fallback_reason = if position == 0 {
                    String::new()
                } else {
                    last_failure.clone()
                };
                return ChainOutcome {
                    prompt_tokens: response.prompt_tokens,
                    completion_tokens: response.completion_tokens,
                    total_tokens: response.total_tokens,
                    latency_ms: latency,
                    response: Some(response),
                    provider_used: provider.id.clone(),
                    model_used: provider.model.clone(),
                    fallback_reason,
                    attempts,
                };
            }
            Err(failure) => {
                let (detail, retry_after) = match &failure {
                    Failure::Retryable { detail, retry_after_ms } => {
                        (detail.clone(), *retry_after_ms)
                    }
                    Failure::Terminal { detail } => (detail.clone(), None),
                };
                attempts.push(AttemptRecord {
                    provider: provider.id.clone(),
                    outcome: match &failure {
                        Failure::Retryable { .. } => "retryable",
                        Failure::Terminal { .. } => "terminal",
                    },
                    detail: detail.clone(),
                    latency_ms: elapsed_ms(started),
                });
                last_failure = format!("{}: {detail}", provider.id);
                // Non-retryable statuses advance to the next provider
                // immediately (the spec records the status code and moves
                // on); a Retryable failure here means the per-provider
                // retry ladder inside attempt_provider was exhausted, so
                // the chain advances too. Either way the walk continues.
                let _ = retry_after;
            }
        }
    }
    ChainOutcome {
        response: None,
        provider_used: last_provider,
        model_used: last_model,
        fallback_reason: if last_failure.is_empty() { "the chain was empty".to_owned() } else { last_failure },
        prompt_tokens: 0,
        completion_tokens: 0,
        total_tokens: 0,
        latency_ms: elapsed_ms(started),
        attempts,
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

/// Walk one provider's retry ladder: the first attempt plus up to
/// `retry_attempts` retries with exponential backoff. Returns the first
/// answer, or the classified failure that ends the provider.
fn attempt_provider(
    provider: &ProviderConfig,
    envelope: &LlmEnvelope,
    messages: &Json,
    tools: &Json,
    stream: bool,
) -> Result<ChatResponse, Failure> {
    let endpoint = match chat_completions_endpoint(&provider.base_url) {
        Ok(endpoint) => endpoint,
        Err(error) => return Err(Failure::Terminal { detail: error }),
    };
    let mut last = Failure::Retryable { detail: "no attempt ran".to_owned(), retry_after_ms: None };
    let mut last_retry_after: Option<u64> = None;
    for attempt in 0..=envelope.retry_attempts {
        if attempt > 0 {
            let delay = backoff_delay(envelope, attempt - 1, last_retry_after.take());
            std::thread::sleep(Duration::from_millis(delay));
        }
        match attempt_once(provider, &endpoint, envelope, messages, tools, stream) {
            Ok(response) => return Ok(response),
            Err(failure) => {
                if let Failure::Retryable { retry_after_ms, .. } = &failure {
                    last_retry_after = *retry_after_ms;
                }
                last = failure;
                if matches!(last, Failure::Terminal { .. }) {
                    return Err(last);
                }
            }
        }
    }
    Err(last)
}

/// The backoff of retry number `index` (zero-based): exponential from the
/// configured base, capped at the retry-after cap. A `Retry-After` the
/// server stated is respected when present, capped at the same bound.
fn backoff_delay(envelope: &LlmEnvelope, index: u64, retry_after_ms: Option<u64>) -> u64 {
    match retry_after_ms {
        Some(stated) => stated.min(envelope.retry_after_cap_ms),
        None => {
            let exponent = index.min(16);
            envelope
                .retry_backoff_base_ms
                .saturating_mul(1u64 << exponent)
                .min(envelope.retry_after_cap_ms)
        }
    }
}

/// One HTTP attempt at one provider.
fn attempt_once(
    provider: &ProviderConfig,
    endpoint: &str,
    envelope: &LlmEnvelope,
    messages: &Json,
    tools: &Json,
    stream: bool,
) -> Result<ChatResponse, Failure> {
    let parsed = http::parse_url(endpoint).map_err(|error| Failure::Terminal { detail: error })?;
    let authority = if (parsed.scheme == "https" && parsed.port == 443) || (parsed.scheme == "http" && parsed.port == 80) {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let total_deadline = Instant::now() + Duration::from_millis(envelope.total_timeout_ms);
    let transport = connect_transport(&parsed, envelope, &total_deadline)?;
    let request = build_request(provider, messages, tools, stream);
    let authorization = provider.resolve_api_key().map(|value| format!("Bearer {value}"));
    let mut bounded = BoundedStream {
        transport,
        total_deadline,
        idle_timeout: Duration::from_millis(envelope.read_idle_timeout_ms),
        last_activity: Instant::now(),
    };
    let response = http::send_post_json(
        &mut bounded,
        &authority,
        &parsed.target,
        request.string().as_bytes(),
        authorization.as_deref(),
        MAX_RESPONSE_BYTES,
        "rea-workshop/1",
    )
    .map_err(classify_io)?;
    if response.status == 200 {
        let body = String::from_utf8_lossy(&response.body).into_owned();
        let parsed = if response
            .header("content-type")
            .is_some_and(|value| value.to_ascii_lowercase().contains("text/event-stream"))
            || stream
        {
            parse_sse(&body)
                .ok_or_else(|| Failure::Retryable { detail: "the streamed answer carried no completion".to_owned(), retry_after_ms: None })?
        } else {
            parse_completion(
                &crate::parse(&body).map_err(|_| {
                    Failure::Retryable { detail: "the answer was not valid JSON".to_owned(), retry_after_ms: None }
                })?,
            )?
        };
        if parsed.is_empty() {
            return Err(Failure::Retryable { detail: "the answer was empty".to_owned(), retry_after_ms: None });
        }
        return Ok(parsed);
    }
    let retry_after = response
        .header("retry-after")
        .and_then(|value| parse_retry_after(value))
        .map(|seconds| seconds.saturating_mul(1000));
    match response.status {
        429 | 500 | 502 | 503 | 504 | 408 => Err(Failure::Retryable {
            detail: format!("HTTP {}", response.status),
            retry_after_ms: retry_after,
        }),
        400 | 401 | 403 | 404 => Err(Failure::Terminal { detail: format!("HTTP {}", response.status) }),
        other => Err(Failure::Terminal { detail: format!("HTTP {other}") }),
    }
}

fn parse_retry_after(value: &str) -> Option<u64> {
    value.trim().parse::<u64>().ok()
}

fn classify_io(error: io::Error) -> Failure {
    let detail = error.to_string();
    match error.kind() {
        io::ErrorKind::TimedOut
        | io::ErrorKind::WouldBlock
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::UnexpectedEof => Failure::Retryable { detail, retry_after_ms: None },
        _ => Failure::Terminal { detail },
    }
}

/// The request JSON in the spec's exact shape.
fn build_request(provider: &ProviderConfig, messages: &Json, tools: &Json, stream: bool) -> Json {
    crate::obj(vec![
        ("model", Str(provider.model.clone())),
        ("messages", messages.clone()),
        ("tools", tools.clone()),
        ("tool_choice", Str("auto".to_owned())),
        ("temperature", Num("0.2".to_owned())),
        ("stream", Bool(stream)),
    ])
}

/// The text of one scalar whether the provider wrote it as a JSON number
/// or as a string: usage counts and tool-call indexes arrive as numbers
/// on the wire, and a numeric field must never read back as absent.
fn scalar_text(value: &Json) -> Option<String> {
    match value {
        Num(raw) | Str(raw) => Some(raw.clone()),
        _ => None,
    }
}

/// Parse one chat completion envelope: `choices[0].message` plus
/// `usage`. A missing choices array is a retryable failure.
fn parse_completion(value: &Json) -> Result<ChatResponse, Failure> {
    let choices = value
        .get("choices")
        .and_then(|item| item.array())
        .map_err(|_| Failure::Retryable { detail: "the answer carried no choices".to_owned(), retry_after_ms: None })?;
    let Some(first) = choices.first() else {
        return Err(Failure::Retryable { detail: "the answer carried an empty choices array".to_owned(), retry_after_ms: None });
    };
    let message = first.get("message").map_err(|_| {
        Failure::Retryable { detail: "the first choice carried no message".to_owned(), retry_after_ms: None }
    })?;
    let content = message.get("content").ok().and_then(|item| item.text().ok()).unwrap_or("").to_owned();
    let tool_calls = message
        .get("tool_calls")
        .and_then(|item| item.array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let id = item.get("id").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned();
                    let name = item
                        .get("function")
                        .ok()
                        .and_then(|function| function.get("name").ok())
                        .and_then(|value| value.text().ok())
                        .unwrap_or("")
                        .to_owned();
                    let arguments = item
                        .get("function")
                        .ok()
                        .and_then(|function| function.get("arguments").ok())
                        .and_then(|value| value.text().ok())
                        .unwrap_or("")
                        .to_owned();
                    if name.is_empty() {
                        return None;
                    }
                    Some(ToolCall { id, name, arguments })
                })
                .collect()
        })
        .unwrap_or_default();
    let finish_reason = first
        .get("finish_reason")
        .ok()
        .and_then(|item| item.text().ok())
        .unwrap_or("")
        .to_owned();
    let (prompt_tokens, completion_tokens, total_tokens) = value
        .get("usage")
        .map(|usage| {
            let read = |key: &str| {
                usage
                    .get(key)
                    .ok()
                    .and_then(scalar_text)
                    .and_then(|raw| raw.parse::<u64>().ok())
                    .unwrap_or(0)
            };
            (read("prompt_tokens"), read("completion_tokens"), read("total_tokens"))
        })
        .unwrap_or((0, 0, 0));
    Ok(ChatResponse {
        content,
        tool_calls,
        finish_reason,
        prompt_tokens,
        completion_tokens,
        total_tokens,
    })
}

/// Parse a streamed SSE answer: the `data:` lines carry
/// `chat.completion.chunk` objects; content deltas accumulate, tool-call
/// deltas merge by index, and the usage of the last chunk that states one
/// is kept. `[DONE]` ends the stream.
pub fn parse_sse(body: &str) -> Option<ChatResponse> {
    let mut content = String::new();
    let mut finish_reason = String::new();
    let mut tool_calls: Vec<ToolCall> = Vec::new();
    let mut prompt_tokens = 0u64;
    let mut completion_tokens = 0u64;
    let mut total_tokens = 0u64;
    let mut saw_chunk = false;
    for line in body.lines() {
        let Some(data) = line.strip_prefix("data:").map(str::trim) else {
            continue;
        };
        if data == "[DONE]" {
            break;
        }
        let Ok(value) = crate::parse(data) else {
            continue;
        };
        let Ok(choices) = value.get("choices").and_then(|item| item.array()) else {
            continue;
        };
        let Some(first) = choices.first() else { continue };
        saw_chunk = true;
        if let Ok(reason) = first.get("finish_reason").and_then(|item| item.text()) {
            if !reason.is_empty() {
                finish_reason = reason.to_owned();
            }
        }
        if let Ok(delta) = first.get("delta") {
            if let Ok(text) = delta.get("content").and_then(|item| item.text()) {
                content.push_str(text);
            }
            if let Ok(calls) = delta.get("tool_calls").and_then(|item| item.array()) {
                for call in calls {
                    let index = call
                        .get("index")
                        .ok()
                        .and_then(scalar_text)
                        .and_then(|raw| raw.parse::<usize>().ok())
                        .unwrap_or(0);
                    let name = call
                        .get("function")
                        .ok()
                        .and_then(|function| function.get("name").ok())
                        .and_then(|value| value.text().ok())
                        .unwrap_or("");
                    let arguments = call
                        .get("function")
                        .ok()
                        .and_then(|function| function.get("arguments").ok())
                        .and_then(|value| value.text().ok())
                        .unwrap_or("");
                    let id = call.get("id").ok().and_then(|value| value.text().ok()).unwrap_or("");
                    while tool_calls.len() <= index {
                        tool_calls.push(ToolCall { id: String::new(), name: String::new(), arguments: String::new() });
                    }
                    if !id.is_empty() {
                        tool_calls[index].id = id.to_owned();
                    }
                    if !name.is_empty() {
                        tool_calls[index].name = name.to_owned();
                    }
                    tool_calls[index].arguments.push_str(arguments);
                }
            }
        }
        if let Ok(usage) = value.get("usage") {
            let read = |key: &str| {
                usage
                    .get(key)
                    .ok()
                    .and_then(scalar_text)
                    .and_then(|raw| raw.parse::<u64>().ok())
                    .unwrap_or(0)
            };
            prompt_tokens = read("prompt_tokens");
            completion_tokens = read("completion_tokens");
            total_tokens = read("total_tokens");
        }
    }
    if !saw_chunk {
        return None;
    }
    Some(ChatResponse {
        content,
        tool_calls,
        finish_reason,
        prompt_tokens,
        completion_tokens,
        total_tokens,
    })
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

/// The transport of one endpoint: a plain TCP stream for `http://`
/// endpoints (loopback and LAN), a TLS stream with full system
/// trust-anchor verification for `https://` endpoints. TLS is never
/// weakened. The caller wraps the result in the bounded stream that
/// enforces the connect/read/total timeout envelope.
enum Transport {
    Plain(TcpStream),
    Tls(crate::tls_client::TlsStream),
}

fn connect_transport(parsed: &http::Url, envelope: &LlmEnvelope, total_deadline: &Instant) -> Result<Transport, Failure> {
    let connect_timeout = Some(Duration::from_millis(envelope.connect_timeout_ms));
    let tcp = crate::tls_client::open_tcp(&parsed.host, parsed.port, connect_timeout).map_err(classify_io)?;
    // The socket read timeout is the read-idle timeout: a blocked read
    // past it returns an error instead of hanging the ladder, and every
    // successful read resets the envelope's idle clock.
    let _ = tcp.set_read_timeout(Some(Duration::from_millis(envelope.read_idle_timeout_ms)));
    if parsed.scheme == "https" {
        let tls = crate::tls_client::connect_with_deadline(tcp, &parsed.host, Some(*total_deadline)).map_err(classify_io)?;
        Ok(Transport::Tls(tls))
    } else {
        Ok(Transport::Plain(tcp))
    }
}

/// A stream bounded by a total deadline and a read-idle timeout. The
/// idle clock resets on every successful read, so a streamed SSE answer
/// keeps resetting it on each chunk — the behaviour the spec requires.
struct BoundedStream<S> {
    transport: S,
    total_deadline: Instant,
    idle_timeout: Duration,
    last_activity: Instant,
}

impl<S> BoundedStream<S> {
    fn check(&mut self) -> io::Result<()> {
        let now = Instant::now();
        if now >= self.total_deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "the request reached its total deadline"));
        }
        if now.duration_since(self.last_activity) > self.idle_timeout {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "the stream was idle past its read-idle timeout"));
        }
        Ok(())
    }

    fn touched(&mut self) {
        self.last_activity = Instant::now();
    }
}

impl<S: Read> Read for BoundedStream<S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        let count = self.transport.read(buffer)?;
        self.touched();
        Ok(count)
    }
}

impl<S: Write> Write for BoundedStream<S> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.check()?;
        let count = self.transport.write(buffer)?;
        self.touched();
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        self.transport.flush()
    }
}

// The two Transport variants forward Read/Write to their inner streams;
// the single BoundedStream wrapping the Transport in attempt_once is the
// one that enforces the envelope, and the TLS records keep their own
// deadline in step so a record past the deadline is refused too.
impl Read for Transport {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Transport::Plain(inner) => inner.read(buffer),
            Transport::Tls(inner) => inner.read(buffer),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Transport::Plain(inner) => inner.write(buffer),
            Transport::Tls(inner) => inner.write(buffer),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Transport::Plain(inner) => inner.flush(),
            Transport::Tls(inner) => inner.flush(),
        }
    }
}