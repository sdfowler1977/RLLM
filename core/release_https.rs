//! Streaming HTTPS reader for the public release feed and its GitHub asset redirects.
use crate::Result;
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    net::{TcpStream, ToSocketAddrs},
    path::Path,
    time::{Duration, Instant},
};

pub const CHECK_TIMEOUT: Duration = Duration::from_secs(60);
pub const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);

fn check_deadline(deadline: Instant, label: &str) -> Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return Err(format!("{label} timed out"));
    }
    Ok(deadline.saturating_duration_since(now))
}

fn map_io_error(error: io::Error, deadline: Instant, label: &str) -> String {
    if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
        || Instant::now() >= deadline
    {
        return format!("{label} timed out");
    }
    error.to_string()
}

fn line(reader: &mut impl BufRead, deadline: Instant, label: &str) -> Result<String> {
    check_deadline(deadline, label)?;
    let mut line = String::new();
    reader
        .take(16 * 1024)
        .read_line(&mut line)
        .map_err(|e| map_io_error(e, deadline, label))?;
    line.strip_suffix("\r\n")
        .map(str::to_owned)
        .ok_or_else(|| "Invalid update response header".into())
}

trait TransferSink {
    fn prepare(&mut self, resume_offset: Option<u64>) -> Result<()>;
    fn write_all(&mut self, bytes: &[u8]) -> Result<()>;
}

struct WriteSink<'a>(&'a mut dyn Write);

impl TransferSink for WriteSink<'_> {
    fn prepare(&mut self, _resume_offset: Option<u64>) -> Result<()> {
        Ok(())
    }
    fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        self.0.write_all(bytes).map_err(|e| e.to_string())
    }
}

struct FileSink<'a>(&'a mut fs::File);

impl TransferSink for FileSink<'_> {
    fn prepare(&mut self, resume_offset: Option<u64>) -> Result<()> {
        if let Some(offset) = resume_offset {
            self.0.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
        } else {
            self.0.set_len(0).map_err(|e| e.to_string())?;
            self.0.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        self.0.write_all(bytes).map_err(|e| e.to_string())
    }
}

fn copy_exact(
    reader: &mut impl Read,
    output: &mut dyn TransferSink,
    size: u64,
    deadline: Instant,
    label: &str,
) -> Result<()> {
    let mut remaining = size;
    let mut buffer = [0u8; 65536];
    while remaining > 0 {
        check_deadline(deadline, label)?;
        let want = (remaining as usize).min(buffer.len());
        let n = reader
            .read(&mut buffer[..want])
            .map_err(|e| map_io_error(e, deadline, label))?;
        if n == 0 {
            return Err("Incomplete update download".into());
        }
        output.write_all(&buffer[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

fn copy_bounded(
    reader: &mut impl Read,
    output: &mut dyn TransferSink,
    limit: u64,
    deadline: Instant,
    label: &str,
) -> Result<u64> {
    let mut total = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        check_deadline(deadline, label)?;
        let n = reader
            .read(&mut buffer)
            .map_err(|e| map_io_error(e, deadline, label))?;
        if n == 0 {
            return Ok(total);
        }
        total = total.saturating_add(n as u64);
        if total > limit {
            return Err("Oversized release download".into());
        }
        output.write_all(&buffer[..n])?;
    }
}

fn parse_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let rest = value.trim().strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let start: u64 = start.parse().ok()?;
    let end: u64 = end.parse().ok()?;
    let total: u64 = total.parse().ok()?;
    (start <= end && end < total).then_some((start, end, total))
}

enum HttpOutcome {
    Complete,
    Redirect(String),
    RestartFromZero,
}

fn read_http_response<R: Read>(
    reader: &mut BufReader<R>,
    limit: u64,
    resume_from: u64,
    deadline: Instant,
    label: &str,
    output: &mut dyn TransferSink,
) -> Result<HttpOutcome> {
    let status = line(reader, deadline, label)?
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("Invalid HTTP status")?;
    let (mut length, mut chunked, mut location, mut content_range) = (None, false, None, None);
    let mut header_size = 0usize;
    loop {
        let row = line(reader, deadline, label)?;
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
            location = Some(value.to_owned());
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err("Unsupported update encoding".into());
            }
            chunked = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.parse::<u64>().map_err(|_| "Invalid content length")?);
        }
        if name.eq_ignore_ascii_case("content-range") {
            content_range = Some(value.to_owned());
        }
    }
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Ok(HttpOutcome::Redirect(
            location.ok_or("Missing update redirect")?,
        ));
    }
    if status == 416 && resume_from > 0 {
        return Ok(HttpOutcome::RestartFromZero);
    }
    let (resume_offset, body_limit) = if status == 206 && resume_from > 0 {
        let range = content_range
            .as_deref()
            .and_then(parse_content_range)
            .ok_or("Update server returned an invalid Content-Range")?;
        if range.0 != resume_from || range.2 != limit {
            return Ok(HttpOutcome::RestartFromZero);
        }
        let expected_part = range.1.saturating_sub(range.0).saturating_add(1);
        if let Some(n) = length {
            if n != expected_part {
                return Err("Update partial response length mismatch".into());
            }
        }
        (Some(resume_from), expected_part)
    } else if status == 200 {
        (None, limit)
    } else {
        return Err(format!("Update server returned HTTP {status}"));
    };
    output.prepare(resume_offset)?;
    if chunked {
        let mut remaining = body_limit;
        loop {
            let hex = line(reader, deadline, label)?;
            let n = u64::from_str_radix(hex.split(';').next().unwrap_or(""), 16)
                .map_err(|_| "Invalid download chunk")?;
            if n == 0 {
                break;
            }
            if n > remaining {
                return Err("Release download exceeded its expected size".into());
            }
            remaining -= n;
            copy_exact(reader, output, n, deadline, label)?;
            if !line(reader, deadline, label)?.is_empty() {
                return Err("Invalid download chunk ending".into());
            }
        }
    } else if let Some(n) = length {
        if n > body_limit {
            return Err("Release download exceeded its expected size".into());
        }
        copy_exact(reader, output, n, deadline, label)?;
    } else {
        copy_bounded(reader, output, body_limit, deadline, label)?;
    }
    Ok(HttpOutcome::Complete)
}

fn fetch_https(
    initial_url: &str,
    limit: u64,
    mut resume_from: u64,
    timeout: Duration,
    label: &str,
    output: &mut dyn TransferSink,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut url = initial_url.to_owned();
    let mut restarted = false;
    for _ in 0..8 {
        let remaining = check_deadline(deadline, label)?;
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
        let addrs: Vec<_> = (host, 443)
            .to_socket_addrs()
            .map_err(|e| e.to_string())?
            .collect();
        let mut connected = None;
        for addr in addrs {
            let left = check_deadline(deadline, label)?;
            let step = CONNECT_TIMEOUT.min(left);
            if let Ok(stream) = TcpStream::connect_timeout(&addr, step) {
                connected = Some(stream);
                break;
            }
        }
        let raw = connected.ok_or("Update server unreachable")?;
        let read_wait = READ_IDLE_TIMEOUT.min(remaining).max(Duration::from_millis(1));
        let write_wait = WRITE_TIMEOUT.min(remaining).max(Duration::from_millis(1));
        raw.set_read_timeout(Some(read_wait))
            .map_err(|e| e.to_string())?;
        raw.set_write_timeout(Some(write_wait))
            .map_err(|e| e.to_string())?;
        #[cfg(windows)]
        let mut tls = {
            let mut client = crate::secure::Secure::open(raw, host)?;
            client.set_read_deadline(Some(deadline));
            client
        };
        #[cfg(not(windows))]
        let mut tls = {
            let mut client = crate::tls_client::Client::open(raw, host)?;
            client.set_read_deadline(Some(deadline));
            client
        };
        if resume_from > 0 {
            write!(
                tls,
                "GET /{path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: RLLM-Updater\r\nAccept: */*\r\nRange: bytes={resume_from}-\r\nConnection: close\r\n\r\n"
            )
            .map_err(|e| map_io_error(e, deadline, label))?;
        } else {
            write!(
                tls,
                "GET /{path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: RLLM-Updater\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            )
            .map_err(|e| map_io_error(e, deadline, label))?;
        }
        tls.flush().map_err(|e| map_io_error(e, deadline, label))?;
        let mut reader = BufReader::new(tls);
        match read_http_response(&mut reader, limit, resume_from, deadline, label, output)? {
            HttpOutcome::Complete => return Ok(()),
            HttpOutcome::Redirect(next) => {
                url = next;
                continue;
            }
            HttpOutcome::RestartFromZero if !restarted => {
                restarted = true;
                resume_from = 0;
                url = initial_url.to_owned();
                continue;
            }
            HttpOutcome::RestartFromZero => {
                return Err("Update server rejected byte-range resume".into());
            }
        }
    }
    Err("Too many release redirects".into())
}

pub fn download(url: &str, limit: u64, output: &mut dyn Write) -> Result<()> {
    let (timeout, label) = if limit <= 4 * 1024 * 1024 {
        (CHECK_TIMEOUT, "Update check")
    } else {
        (DOWNLOAD_TIMEOUT, "Update download")
    };
    let mut sink = WriteSink(output);
    fetch_https(url, limit, 0, timeout, label, &mut sink)
}

pub fn download_resumable(
    url: &str,
    expected_size: u64,
    partial: &Path,
    timeout: Duration,
) -> Result<()> {
    let existing = fs::metadata(partial)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .unwrap_or(0);
    let resume_from = if existing > 0 && existing < expected_size {
        existing
    } else {
        0
    };
    let mut file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(partial)
        .map_err(|e| e.to_string())?;
    {
        let mut sink = FileSink(&mut file);
        fetch_https(
            url,
            expected_size,
            resume_from,
            timeout,
            "Update download",
            &mut sink,
        )?;
    }
    file.sync_all().map_err(|e| e.to_string())
}

#[cfg(test)]
pub(crate) fn download_plain_http_resumable_for_test(
    addr: &str,
    path: &str,
    expected_size: u64,
    partial: &Path,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let existing = fs::metadata(partial)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .unwrap_or(0);
    let mut resume_from = if existing > 0 && existing < expected_size {
        existing
    } else {
        0
    };
    let mut file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(partial)
        .map_err(|e| e.to_string())?;
    let mut restarted = false;
    loop {
        let remaining = check_deadline(deadline, "Update download")?;
        let sock: std::net::SocketAddr = addr.parse().map_err(|e: std::net::AddrParseError| e.to_string())?;
        let mut raw = TcpStream::connect_timeout(&sock, CONNECT_TIMEOUT.min(remaining))
            .map_err(|e| map_io_error(e, deadline, "Update download"))?;
        let wait = READ_IDLE_TIMEOUT.min(remaining).max(Duration::from_millis(1));
        raw.set_read_timeout(Some(wait)).map_err(|e| e.to_string())?;
        raw.set_write_timeout(Some(WRITE_TIMEOUT.min(remaining).max(Duration::from_millis(1))))
            .map_err(|e| e.to_string())?;
        if resume_from > 0 {
            write!(
                raw,
                "GET {path} HTTP/1.1\r\nHost: {addr}\r\nRange: bytes={resume_from}-\r\nConnection: close\r\n\r\n"
            )
            .map_err(|e| map_io_error(e, deadline, "Update download"))?;
        } else {
            write!(
                raw,
                "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            )
            .map_err(|e| map_io_error(e, deadline, "Update download"))?;
        }
        raw.flush().map_err(|e| map_io_error(e, deadline, "Update download"))?;
        let mut reader = BufReader::new(raw);
        let outcome = {
            let mut sink = FileSink(&mut file);
            read_http_response(
                &mut reader,
                expected_size,
                resume_from,
                deadline,
                "Update download",
                &mut sink,
            )?
        };
        match outcome {
            HttpOutcome::Complete => {
                file.sync_all().map_err(|e| e.to_string())?;
                return Ok(());
            }
            HttpOutcome::RestartFromZero if !restarted => {
                restarted = true;
                resume_from = 0;
                continue;
            }
            _ => return Err("Unexpected test HTTP response".into()),
        }
    }
}

