//! Bounded, read-only model previews. The complete selected binary stays in the workspace.
use super::{archive, compression, Result};
use std::fmt::Write as _;
use std::path::Path;

pub const FILE_LIMIT: usize = 32 * 1024 * 1024;
const PREVIEW: usize = 16 * 1024;
fn prefix(text: &str, bytes: usize) -> &str {
    let mut n = bytes.min(text.len());
    while !text.is_char_boundary(n) {
        n -= 1;
    }
    &text[..n]
}
fn plain(bytes: &[u8]) -> Option<&str> {
    if bytes.contains(&0) {
        return None;
    }
    std::str::from_utf8(bytes)
        .ok()
        .filter(|s| !s.chars().any(|c| c.is_control() && !c.is_whitespace()))
}
pub fn inline(bytes: &[u8]) -> Option<&str> {
    if bytes.len() > 1024 * 1024 || bytes.starts_with(b"%PDF-") || zip(bytes) {
        return None;
    }
    plain(bytes)
}
fn zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06")
}
/// Classify a selected document from its bytes and filename. The original
/// bytes are staged unchanged; this name only selects the transport format.
pub fn mime(name: &str, bytes: &[u8]) -> String {
    if bytes.starts_with(b"%PDF-") { return "application/pdf".into(); }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") { return "image/png".into(); }
    if bytes.starts_with(b"\xff\xd8") { return "image/jpeg".into(); }
    if bytes.starts_with(b"GIF8") { return "image/gif".into(); }
    if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") { return "image/webp".into(); }
    let lower = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let by_extension = match lower.as_str() {
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "odp" => "application/vnd.oasis.opendocument.presentation",
        "rtf" => "application/rtf",
        "epub" => "application/epub+zip",
        "zip" => "application/zip",
        "json" => "application/json",
        "xml" => "application/xml",
        "html" | "htm" => "text/html",
        "csv" => "text/csv",
        "md" | "markdown" => "text/markdown",
        "txt" | "text" | "log" | "ini" | "cfg" | "conf" | "yaml" | "yml" | "toml" | "sql" | "css" | "js" | "ts" | "rs" | "py" | "java" | "c" | "h" | "cpp" | "hpp" | "go" | "rb" | "php" | "sh" | "ps1" | "bat" | "cmd" => "text/plain",
        _ => { if zip(bytes) { "application/zip" } else { "application/octet-stream" } }
    };
    by_extension.into()
}

fn text_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(b"\xfe\xff") || bytes.starts_with(b"\xff\xfe") {
        let big = bytes[0] == 0xfe;
        let words = bytes[2..].chunks_exact(2).map(|x| {
            if big {
                u16::from_be_bytes([x[0], x[1]])
            } else {
                u16::from_le_bytes([x[0], x[1]])
            }
        });
        return char::decode_utf16(words)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
    }
    String::from_utf8_lossy(bytes).into_owned()
}
fn find(bytes: &[u8], token: &[u8]) -> Option<usize> {
    bytes.windows(token.len()).position(|w| w == token)
}
fn literal(bytes: &[u8], pos: &mut usize) -> Vec<u8> {
    let mut level = 1;
    let mut data = Vec::new();
    while let Some(&byte) = bytes.get(*pos) {
        *pos += 1;
        let value = match byte {
            b'(' => {
                level += 1;
                byte
            }
            b')' => {
                level -= 1;
                if level == 0 {
                    break;
                }
                byte
            }
            b'\\' => {
                let Some(&esc) = bytes.get(*pos) else { break };
                *pos += 1;
                match esc {
                    b'0'..=b'7' => {
                        let mut n = esc - b'0';
                        for _ in 0..2 {
                            match bytes.get(*pos) {
                                Some(d @ b'0'..=b'7') => {
                                    n = n.wrapping_mul(8) + (d - b'0');
                                    *pos += 1
                                }
                                _ => break,
                            }
                        }
                        n
                    }
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'b' => 8,
                    b'f' => 12,
                    b'\n' => continue,
                    b'\r' => {
                        if bytes.get(*pos) == Some(&b'\n') {
                            *pos += 1;
                        }
                        continue;
                    }
                    _ => esc,
                }
            }
            _ => byte,
        };
        if data.len() < PREVIEW {
            data.push(value);
        }
    }
    data
}
fn pdf_operators(bytes: &[u8], out: &mut String) {
    let mut i = 0;
    let mut text = false;
    let mut operands = String::new();
    while i < bytes.len() && out.len() < PREVIEW {
        let start = i;
        let ch = bytes[i];
        i += 1;
        match ch {
            b'%' => {
                while i < bytes.len() && !matches!(bytes[i], b'\r' | b'\n') {
                    i += 1;
                }
            }
            b'(' => {
                let s = literal(bytes, &mut i);
                if text {
                    operands.push_str(prefix(
                        &text_bytes(&s),
                        PREVIEW.saturating_sub(operands.len()),
                    ));
                }
            }
            b'<' if bytes.get(i) != Some(&b'<') => {
                let mut decoded = Vec::new();
                let mut high = None;
                while i < bytes.len() && bytes[i] != b'>' {
                    if let Some(d) = (bytes[i] as char).to_digit(16) {
                        if let Some(h) = high.take() {
                            if decoded.len() < PREVIEW {
                                decoded.push(h * 16 + d as u8);
                            }
                        } else {
                            high = Some(d as u8)
                        }
                    }
                    i += 1;
                }
                i = (i + 1).min(bytes.len());
                if let Some(h) = high {
                    decoded.push(h * 16);
                }
                if text {
                    operands.push_str(prefix(
                        &text_bytes(&decoded),
                        PREVIEW.saturating_sub(operands.len()),
                    ));
                }
            }
            b'<' if bytes.get(i) == Some(&b'<') => i += 1,
            b'A'..=b'Z' | b'a'..=b'z' | b'\'' | b'"' => {
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                match &bytes[start..i] {
                    b"BT" => {
                        text = true;
                        operands.clear();
                    }
                    b"ET" => {
                        text = false;
                        operands.clear();
                    }
                    b"Tj" | b"TJ" | b"'" | b"\"" if text => {
                        out.push_str(prefix(operands.trim(), PREVIEW.saturating_sub(out.len())));
                        out.push('\n');
                        operands.clear();
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}
fn pdf(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut pos = 0;
    let mut remaining = 8 * 1024 * 1024;
    for _ in 0..2048 {
        let Some(offset) = find(&bytes[pos..], b"stream") else {
            break;
        };
        let start = pos + offset;
        let tail = &bytes[start + 6..];
        let Some(body) = tail
            .strip_prefix(b"\r\n")
            .or_else(|| tail.strip_prefix(b"\n"))
            .or_else(|| tail.strip_prefix(b"\r"))
        else {
            pos = start + 6;
            continue;
        };
        let Some(end) = find(body, b"endstream") else {
            break;
        };
        let payload = &body[..end];
        pos = bytes.len() - body.len() + end + 9;
        let payload = payload
            .strip_suffix(b"\r\n")
            .or_else(|| payload.strip_suffix(b"\n"))
            .or_else(|| payload.strip_suffix(b"\r"))
            .unwrap_or(payload);
        let before = &bytes[start.saturating_sub(1024)..start];
        let dict = before
            .windows(2)
            .rposition(|s| s == b"<<")
            .map(|i| &before[i..])
            .unwrap_or(before);
        if find(dict, b"/Image").is_some() {
            continue;
        }
        if find(dict, b"/FlateDecode").is_some() {
            if payload.len() >= 6
                && payload[0] & 15 == 8
                && u16::from_be_bytes([payload[0], payload[1]]) % 31 == 0
                && payload[1] & 32 == 0
            {
                let limit = remaining.min(2 * 1024 * 1024);
                if let Ok(decoded) =
                    compression::inflate_bounded(&payload[2..payload.len() - 4], limit)
                {
                    remaining -= decoded.len();
                    pdf_operators(&decoded, &mut out);
                } else {
                    remaining = remaining.saturating_sub(limit);
                }
            }
        } else if find(dict, b"/Filter").is_none() {
            let n = payload.len().min(remaining);
            remaining -= n;
            pdf_operators(&payload[..n], &mut out);
        }
        if remaining == 0 || out.len() >= PREVIEW {
            break;
        }
    }
    if out.trim().is_empty() {
        "No readable text layer was extracted. The original PDF is available for page rendering or OCR.".into()
    } else {
        format!("PDF text preview:\n{out}")
    }
}
pub fn preview(name: &str, stored: &str, bytes: &[u8], page_text: &str) -> String {
    let mut out = format!(
        "File: {name} ({} bytes)\nOriginal file in this workspace: {stored}\n",
        bytes.len()
    );
    let content = if bytes.starts_with(b"%PDF-") {
        if page_text.trim().is_empty() {
            pdf(bytes)
        } else {
            format!("PDF page text:\n{}", prefix(page_text, PREVIEW))
        }
    } else if zip(bytes) {
        match archive::unpack_for_attachment(bytes) {
            Ok(entries) => {
                let mut view = format!("ZIP archive, {} files:\n", entries.len());
                for (name, data) in entries {
                    if view.len() >= PREVIEW {
                        view.push_str("\nFurther members omitted from preview.");
                        break;
                    }
                    let _ = writeln!(view, "\n{name} ({} bytes)", data.len());
                    if let Some(t) = plain(&data) {
                        view.push_str(prefix(t, PREVIEW.saturating_sub(view.len()).min(4096)));
                        view.push('\n');
                    } else if data.starts_with(b"%PDF-") {
                        view.push_str(prefix(
                            &pdf(&data),
                            PREVIEW.saturating_sub(view.len()).min(4096),
                        ));
                    }
                }
                view
            }
            Err(error) => format!("ZIP member preview unavailable: {error}."),
        }
    } else if let Some(t) = plain(bytes) {
        prefix(t, PREVIEW).to_owned()
    } else if bytes.starts_with(b"\xff\xfe") || bytes.starts_with(b"\xfe\xff") {
        text_bytes(&bytes[..bytes.len().min(PREVIEW * 2)])
    } else {
        let mut view = String::from("Binary preview, first bytes (hex):");
        for b in bytes.iter().take(64) {
            let _ = write!(view, " {b:02x}");
        }
        view
    };
    out.push_str(prefix(&content, PREVIEW));
    out
}
#[cfg(target_os = "android")]
pub fn android_preview(v: &super::Json) -> Result<super::Json> {
    use std::io::Read;
    let name = super::field(v, "stored")?;
    if !name.starts_with("rllm-attachment-")
        || name.len() > 96
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
    {
        return Err("Invalid staged attachment name".into());
    }
    let path = Path::new(super::field(v, "root")?).join(name);
    let meta = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > FILE_LIMIT as u64 {
        return Err("Invalid staged attachment file".into());
    }
    let mut data = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(FILE_LIMIT as u64 + 1).read_to_end(&mut data))
        .map_err(|e| e.to_string())?;
    if data.len() > FILE_LIMIT {
        return Err("Attachment exceeds 32 MiB".into());
    }
    Ok(super::s(&preview(
        super::field(v, "name")?,
        name,
        &data,
        super::field(v, "page_text")?,
    )))
}
