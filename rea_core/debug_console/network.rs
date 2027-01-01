//! The network statements of the shared debug console command set.
//!
//! The statements reach the network through the product's own TCP and TLS
//! client. No program is launched and no hosted service is required. Every
//! transfer is bounded in bytes, in redirects and in time, and every
//! failure names the bound or the cause that broke it.

use super::decode;
use crate::tls_client::{self, http};
use std::net::ToSocketAddrs;
use std::time::{Duration, Instant};

/// The most response bytes one fetch reports.
const BODY_LIMIT: u64 = 65_536;
/// The most header fields one fetch reports.
const HEADER_LIMIT: usize = 32;
/// The time one connection attempt may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The time one whole transfer may take.
const TRANSFER_DEADLINE: Duration = Duration::from_secs(30);
/// The most redirects one fetch follows.
const REDIRECT_LIMIT: usize = 5;
/// The most addresses one resolution reports.
const ADDRESS_LIMIT: usize = 32;
/// The agent the product's client presents.
const AGENT: &str = "rea debug console";

/// Whether a status code names a redirect.
fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Refuse an argument that carries a control character.
///
/// A URL, a host name and a port travel into a request line and into the
/// console's own lines. A control character in one of them would travel
/// with them, so such an argument is refused by name instead of being
/// carried.
fn refuse_control_characters(statement: &str, value: &str) -> Result<(), String> {
    if value.chars().any(char::is_control) {
        return Err(format!(
            "the {statement} statement refuses an argument that carries a control character"
        ));
    }
    Ok(())
}

/// Fetch one URL.
///
/// The URL names an HTTP or HTTPS address. A redirect is followed up to
/// `REDIRECT_LIMIT` times, and the body is never read past `BODY_LIMIT`
/// bytes.
pub(crate) fn fetch(argument: &str) -> Result<String, String> {
    let text = argument.trim();
    if text.is_empty() {
        return Err("the http statement requires a URL".into());
    }
    refuse_control_characters("http", text)?;
    let mut current = text.to_owned();
    for _ in 0..=REDIRECT_LIMIT {
        let url = http::parse_url(&current)
            .map_err(|reason| format!("the URL {current} could not be read: {reason}"))?;
        refuse_control_characters("http", &url.host)?;
        refuse_control_characters("http", &url.target)?;
        let authority = if (url.scheme == "https" && url.port == 443) || (url.scheme == "http" && url.port == 80)
        {
            url.host.clone()
        } else {
            format!("{}:{}", url.host, url.port)
        };
        let deadline = Instant::now() + TRANSFER_DEADLINE;
        let response = if url.scheme == "https" {
            let tcp = tls_client::open_tcp(&url.host, url.port, Some(CONNECT_TIMEOUT)).map_err(|error| {
                format!("the connection to {}:{} could not be opened: {error}", url.host, url.port)
            })?;
            let mut stream = tls_client::connect_with_deadline(tcp, &url.host, Some(deadline)).map_err(
                |error| format!("the TLS handshake with {} could not be completed: {error}", url.host),
            )?;
            http::send_get(&mut stream, &authority, &url.target, BODY_LIMIT, AGENT).map_err(|error| {
                format!("the request to {current} could not be completed: {error}")
            })?
        } else {
            let mut stream = tls_client::open_tcp(&url.host, url.port, Some(CONNECT_TIMEOUT)).map_err(|error| {
                format!("the connection to {}:{} could not be opened: {error}", url.host, url.port)
            })?;
            let _ = stream.set_read_timeout(Some(TRANSFER_DEADLINE));
            let _ = stream.set_write_timeout(Some(TRANSFER_DEADLINE));
            http::send_get(&mut stream, &authority, &url.target, BODY_LIMIT, AGENT).map_err(|error| {
                format!("the request to {current} could not be completed: {error}")
            })?
        };
        if !is_redirect(response.status) {
            return Ok(render(&current, &response));
        }
        let Some(location) = response.header("location") else {
            return Ok(render(&current, &response));
        };
        let next = http::resolve_redirect(&url, location)
            .map_err(|reason| format!("the redirect from {current} could not be resolved: {reason}"))?;
        refuse_control_characters("http", location)?;
        refuse_control_characters("http", &next.host)?;
        refuse_control_characters("http", &next.target)?;
        current = next.to_string();
    }
    Err(format!(
        "the server at {text} redirected more than {REDIRECT_LIMIT} times"
    ))
}

/// Report one response.
fn render(url: &str, response: &http::Response) -> String {
    let mut text = format!("url {url}\nstatus {} {}\n", response.status, response.reason);
    text.push_str(&format!(
        "bytes {} read, limit {BODY_LIMIT}\n",
        response.body.len()
    ));
    for (name, value) in response.headers.iter().take(HEADER_LIMIT) {
        text.push_str(&format!("header {}: {value}\n", name.to_ascii_lowercase()));
    }
    let (content, invalid) = decode(&response.body);
    if invalid > 0 {
        text.push_str(&format!(
            "text {invalid} invalid byte sequences replaced\n"
        ));
    }
    text.push_str(&content);
    text
}

/// Open one TCP connection and report it.
pub(crate) fn probe(argument: &str) -> Result<String, String> {
    let (host, port) = split_host_port(argument)?;
    let started = Instant::now();
    let stream = tls_client::open_tcp(&host, port, Some(CONNECT_TIMEOUT)).map_err(|error| {
        format!("the connection to {host}:{port} could not be opened: {error}")
    })?;
    let elapsed = started.elapsed().as_millis();
    let peer = stream
        .peer_addr()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| "unknown".to_owned());
    drop(stream);
    Ok(format!(
        "host {host}\nport {port}\npeer {peer}\nconnected in {elapsed} ms"
    ))
}

/// Resolve one host name.
pub(crate) fn resolve_host(argument: &str) -> Result<String, String> {
    let host = argument.trim();
    if host.is_empty() {
        return Err("the dns statement requires a host name".into());
    }
    refuse_control_characters("dns", host)?;
    let addresses = (host, 0u16)
        .to_socket_addrs()
        .map_err(|error| format!("the host {host} could not be resolved: {error}"))?;
    let mut rows: Vec<String> = Vec::new();
    let mut total = 0usize;
    for address in addresses {
        total += 1;
        if rows.len() < ADDRESS_LIMIT {
            rows.push(address.ip().to_string());
        }
    }
    if rows.is_empty() {
        return Err(format!("the host {host} has no address"));
    }
    let mut text = format!("host {host}\naddresses {} of {total}\n", rows.len());
    for address in &rows {
        text.push_str(&format!("address {address}\n"));
    }
    Ok(text)
}

/// Split one host and port argument.
fn split_host_port(argument: &str) -> Result<(String, u16), String> {
    let text = argument.trim();
    if text.is_empty() {
        return Err("the tcp statement requires a host and a port".into());
    }
    refuse_control_characters("tcp", text)?;
    let mut parts = text.split_whitespace();
    let host = parts.next().unwrap_or_default().to_owned();
    let port_text = parts
        .next()
        .ok_or_else(|| "the tcp statement requires a host and a port".to_owned())?;
    if parts.next().is_some() {
        return Err("the tcp statement takes one host and one port".into());
    }
    let port: u16 = port_text
        .parse()
        .map_err(|_| format!("the port {port_text} is not a number between 0 and 65535"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']').to_owned();
    if host.is_empty() {
        return Err("the tcp statement requires a host and a port".into());
    }
    Ok((host, port))
}
