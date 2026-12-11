//! Streaming HTTPS reader for the public release feed and its GitHub asset redirects.
use crate::Result;
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    time::Duration,
};
fn line(reader: &mut impl BufRead) -> Result<String> {
    let mut line = String::new();
    reader
        .take(16 * 1024)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    line.strip_suffix("\r\n")
        .map(str::to_owned)
        .ok_or_else(|| "Invalid update response header".into())
}
fn transfer(reader: &mut impl Read, output: &mut dyn Write, size: u64) -> Result<()> {
    let n = io::copy(&mut reader.take(size), output).map_err(|e| e.to_string())?;
    if n != size {
        return Err("Incomplete update download".into());
    }
    Ok(())
}
pub fn download(url: &str, limit: u64, output: &mut dyn Write) -> Result<()> {
    let mut url = url.to_owned();
    for _ in 0..6 {
        let (host, path) = url
            .strip_prefix("https://")
            .and_then(|s| s.split_once('/'))
            .ok_or("Invalid update URL")?;
        if !matches!(
            host,
            "api.github.com"
                | "github.com"
                | "release-assets.githubusercontent.com"
                | "objects.githubusercontent.com"
        ) || path.bytes().any(|b| b <= 32 || b == 127)
        {
            return Err("Invalid release asset origin".into());
        }
        let raw = (host, 443)
            .to_socket_addrs()
            .map_err(|e| e.to_string())?
            .find_map(|a| TcpStream::connect_timeout(&a, Duration::from_secs(10)).ok())
            .ok_or("Update server unreachable")?;
        raw.set_read_timeout(Some(Duration::from_secs(45)))
            .map_err(|e| e.to_string())?;
        raw.set_write_timeout(Some(Duration::from_secs(15)))
            .map_err(|e| e.to_string())?;
        #[cfg(windows)]
        let mut tls = crate::secure::Secure::open(raw, host)?;
        #[cfg(not(windows))]
        let mut tls = crate::tls_client::Client::open(raw, host)?;
        write!(tls,"GET /{path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: RLLM-Updater\r\nAccept: */*\r\nConnection: close\r\n\r\n").map_err(|e|e.to_string())?;
        tls.flush().map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(tls);
        let status = line(&mut reader)?
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or("Invalid HTTP status")?;
        let (mut length, mut chunked, mut location) = (None, false, None);
        let mut header_size = 0;
        loop {
            let row = line(&mut reader)?;
            if row.is_empty() {
                break;
            }
            header_size += row.len() + 2;
            if header_size > 65536 {
                return Err("Oversized update response headers".into());
            }
            let (name, value) = row.split_once(':').ok_or("Invalid HTTP header")?;
            let value = value.trim();
            if name.eq_ignore_ascii_case("location") {
                location = Some(value.to_owned())
            }
            if name.eq_ignore_ascii_case("transfer-encoding") {
                if !value.eq_ignore_ascii_case("chunked") {
                    return Err("Unsupported update encoding".into());
                }
                chunked = true;
            }
            if name.eq_ignore_ascii_case("content-length") {
                length = Some(value.parse::<u64>().map_err(|_| "Invalid content length")?)
            }
        }
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            url = location.ok_or("Missing update redirect")?;
            continue;
        }
        if status != 200 {
            return Err(format!("Update server returned HTTP {status}"));
        }
        if chunked {
            let mut remaining = limit;
            loop {
                let hex = line(&mut reader)?;
                let n = u64::from_str_radix(hex.split(';').next().unwrap_or(""), 16)
                    .map_err(|_| "Invalid download chunk")?;
                if n == 0 {
                    break;
                }
                if n > remaining {
                    return Err("Release download exceeded its expected size".into());
                }
                remaining -= n;
                transfer(&mut reader, output, n)?;
                if !line(&mut reader)?.is_empty() {
                    return Err("Invalid download chunk ending".into());
                }
            }
        } else if let Some(n) = length {
            if n > limit {
                return Err("Release download exceeded its expected size".into());
            }
            transfer(&mut reader, output, n)?;
        } else if io::copy(&mut reader.take(limit + 1), output).map_err(|e| e.to_string())? > limit
        {
            return Err("Oversized release download".into());
        }
        return Ok(());
    }
    Err("Too many release redirects".into())
}
