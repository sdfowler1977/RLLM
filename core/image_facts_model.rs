//! Local facts from one PNG or JPEG file the caller named.
//!
//! Dimensions come from the image header. Uncompressed text is returned.
//! Compressed text is counted and not invented. Creator-identity keywords are
//! dropped. A request to solve a challenge is refused before the file is read.

pub const MAX_IMAGE_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_PATH: usize = 4096;
pub const MAX_TEXT: usize = 512;
pub const MAX_TEXTS: usize = 32;

const IDENTITY: &[&str] = &[
    "author", "creator", "copyright", "artist", "software", "source", "credit", "make", "model", "by-line", "byline",
    "c2pa", "provenance", "exif", "gps",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextFact {
    pub keyword: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageFacts {
    pub format: &'static str,
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub color: &'static str,
    pub components: u8,
    pub alpha: bool,
    pub interlaced: bool,
    pub byte_len: usize,
    pub text: Vec<TextFact>,
    pub compressed_text: usize,
    pub samples: &'static str,
}

pub fn read_only_action(_action: &str) -> bool {
    true
}

pub fn stands_down(permission_mode: &str, action: &str) -> bool {
    match permission_mode {
        "yolo" => true,
        "limited" => read_only_action(action),
        _ => false,
    }
}

pub fn prompts(permission_mode: &str, action: &str) -> bool {
    !stands_down(permission_mode, action)
}

pub fn refuse_challenge(action: &str, intent: &str) -> Result<(), String> {
    if asks_to_solve(action) || asks_to_solve(intent) {
        return Err("Challenge solving is refused".into());
    }
    if action != "facts" {
        return Err("Choose facts for an image. Challenge solving is refused".into());
    }
    Ok(())
}

pub fn facts_from_path(path: &str) -> Result<ImageFacts, String> {
    let bytes = read_bounded(path)?;
    facts_from_bytes(&bytes)
}

pub fn facts_from_bytes(bytes: &[u8]) -> Result<ImageFacts, String> {
    if bytes.len() > MAX_IMAGE_BYTES as usize {
        return Err("Image file exceeds the 8 MiB limit".into());
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return png(bytes);
    }
    if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0xd8 {
        return jpeg(bytes);
    }
    Err("Only PNG and JPEG image files are supported".into())
}

fn read_bounded(path: &str) -> Result<Vec<u8>, String> {
    if path.is_empty() || path.contains('\0') || path.len() > MAX_PATH {
        return Err("Image path is empty or too long".into());
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| "Image file is not readable".to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("Image path must be a regular file".into());
    }
    if meta.len() > MAX_IMAGE_BYTES {
        return Err("Image file exceeds the 8 MiB limit".into());
    }
    let bytes = std::fs::read(path).map_err(|_| "Image file is not readable".to_string())?;
    if bytes.len() as u64 > MAX_IMAGE_BYTES {
        return Err("Image file exceeds the 8 MiB limit".into());
    }
    Ok(bytes)
}

fn asks_to_solve(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    ["captcha", "challenge", "solve"].iter().any(|word| contains_word(&lower, word))
}

fn contains_word(text: &str, word: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = word.as_bytes();
    let mut offset = 0;
    while let Some(found) = text[offset..].find(word) {
        let start = offset + found;
        let end = start + needle.len();
        let start_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let end_ok = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if start_ok && end_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn png(bytes: &[u8]) -> Result<ImageFacts, String> {
    let mut facts = ImageFacts {
        format: "png",
        width: 0,
        height: 0,
        bit_depth: 0,
        color: "unspecified",
        components: 0,
        alpha: false,
        interlaced: false,
        byte_len: bytes.len(),
        text: Vec::new(),
        compressed_text: 0,
        samples: "header only, compressed samples not expanded",
    };
    let mut at = 8usize;
    let mut saw_header = false;
    let mut ended = false;
    let mut chunks = 0usize;
    while at + 12 <= bytes.len() && chunks < 4096 {
        chunks += 1;
        let len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let data_end = at.checked_add(8).and_then(|value| value.checked_add(len)).ok_or_else(|| "PNG chunk length overflows".to_string())?;
        let crc_end = data_end.checked_add(4).ok_or_else(|| "PNG chunk length overflows".to_string())?;
        if crc_end > bytes.len() {
            return Err("PNG chunk is truncated".into());
        }
        let expect = crc32(&bytes[at + 4..data_end]);
        let got = u32::from_be_bytes(bytes[data_end..crc_end].try_into().unwrap());
        if expect != got {
            return Err("PNG checksum mismatch".into());
        }
        let kind = &bytes[at + 4..at + 8];
        let data = &bytes[at + 8..data_end];
        match kind {
            b"IHDR" => {
                if saw_header || data.len() != 13 {
                    return Err("PNG header is missing or repeated".into());
                }
                facts.width = u32::from_be_bytes(data[0..4].try_into().unwrap());
                facts.height = u32::from_be_bytes(data[4..8].try_into().unwrap());
                facts.bit_depth = data[8];
                let (color, components, alpha) = png_color(data[9])?;
                facts.color = color;
                facts.components = components;
                facts.alpha = alpha;
                if data[10] != 0 || data[11] != 0 || data[12] > 1 {
                    return Err("PNG header uses an unsupported compression, filter, or interlace value".into());
                }
                facts.interlaced = data[12] == 1;
                if facts.width == 0 || facts.height == 0 || facts.width > 16384 || facts.height > 16384 {
                    return Err("PNG dimensions are outside 1–16384".into());
                }
                saw_header = true;
            }
            b"tEXt" => push_text(&mut facts, latin1_text(data)?),
            b"iTXt" => push_itxt(&mut facts, data)?,
            b"zTXt" => facts.compressed_text += 1,
            b"IEND" => {
                if len != 0 {
                    return Err("PNG end chunk is not empty".into());
                }
                ended = true;
            }
            _ => {}
        }
        at = crc_end;
        if ended {
            break;
        }
    }
    if !saw_header || !ended {
        return Err("PNG is missing a header or an end chunk".into());
    }
    Ok(facts)
}

fn png_color(kind: u8) -> Result<(&'static str, u8, bool), String> {
    match kind {
        0 => Ok(("gray", 1, false)),
        2 => Ok(("rgb", 3, false)),
        3 => Ok(("indexed", 1, false)),
        4 => Ok(("gray-alpha", 2, true)),
        6 => Ok(("rgba", 4, true)),
        _ => Err("PNG color type is not supported".into()),
    }
}

fn latin1_text(data: &[u8]) -> Result<(String, String), String> {
    let split = data.iter().position(|byte| *byte == 0).ok_or_else(|| "PNG text is missing a keyword separator".to_string())?;
    let keyword = latin1(&data[..split]);
    if keyword.is_empty() || keyword.len() > 79 {
        return Err("PNG text keyword must be 1–79 characters".into());
    }
    Ok((keyword, latin1(&data[split + 1..])))
}

fn push_itxt(facts: &mut ImageFacts, data: &[u8]) -> Result<(), String> {
    let split = data.iter().position(|byte| *byte == 0).ok_or_else(|| "PNG international text is missing a keyword".to_string())?;
    let keyword = latin1(&data[..split]);
    let rest = &data[split + 1..];
    if rest.len() < 2 {
        return Err("PNG international text is truncated".into());
    }
    let compressed = rest[0] != 0;
    let mut cursor = 2;
    for _ in 0..2 {
        let Some(end) = rest[cursor..].iter().position(|byte| *byte == 0) else {
            return Err("PNG international text is truncated".into());
        };
        cursor += end + 1;
    }
    if compressed {
        facts.compressed_text += 1;
        return Ok(());
    }
    push_text(facts, (keyword, latin1(&rest[cursor..])));
    Ok(())
}

fn push_text(facts: &mut ImageFacts, item: (String, String)) {
    if facts.text.len() >= MAX_TEXTS {
        return;
    }
    let (keyword, value) = item;
    if identity_keyword(&keyword) || value.is_empty() {
        return;
    }
    facts.text.push(TextFact { keyword, value: clip(&value) });
}

fn jpeg(bytes: &[u8]) -> Result<ImageFacts, String> {
    let mut facts = ImageFacts {
        format: "jpeg",
        width: 0,
        height: 0,
        bit_depth: 0,
        color: "unspecified",
        components: 0,
        alpha: false,
        interlaced: false,
        byte_len: bytes.len(),
        text: Vec::new(),
        compressed_text: 0,
        samples: "header only, compressed samples not expanded",
    };
    let mut at = 2usize;
    let mut frames = 0usize;
    while at + 1 < bytes.len() && frames < 64 {
        if bytes[at] != 0xff {
            return Err("JPEG marker is missing".into());
        }
        while at < bytes.len() && bytes[at] == 0xff {
            at += 1;
        }
        if at >= bytes.len() {
            break;
        }
        let marker = bytes[at];
        at += 1;
        if marker == 0xd9 {
            break;
        }
        if marker == 0x00 || marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
            continue;
        }
        if at + 2 > bytes.len() {
            return Err("JPEG segment is truncated".into());
        }
        let len = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        if len < 2 || at + len > bytes.len() {
            return Err("JPEG segment is truncated".into());
        }
        let body = &bytes[at + 2..at + len];
        match marker {
            0xc0 | 0xc1 | 0xc2 | 0xc3 | 0xc5 | 0xc6 | 0xc7 | 0xc9 | 0xca | 0xcb | 0xcd | 0xce | 0xcf => {
                if body.len() < 6 {
                    return Err("JPEG frame header is short".into());
                }
                facts.bit_depth = body[0];
                facts.height = u32::from(u16::from_be_bytes([body[1], body[2]]));
                facts.width = u32::from(u16::from_be_bytes([body[3], body[4]]));
                facts.components = body[5];
                facts.color = match facts.components {
                    1 => "gray",
                    3 => "rgb",
                    4 => "cmyk",
                    _ => "unspecified",
                };
                if facts.width == 0 || facts.height == 0 || facts.width > 16384 || facts.height > 16384 {
                    return Err("JPEG dimensions are outside 1–16384".into());
                }
                frames += 1;
            }
            0xfe => {
                let value = latin1(body);
                if !value.trim().is_empty() && !identity_comment(&value) {
                    push_text(&mut facts, ("comment".into(), value));
                }
            }
            0xda => break,
            _ => {}
        }
        at += len;
    }
    if facts.width == 0 {
        return Err("JPEG frame size is missing".into());
    }
    Ok(facts)
}

fn identity_keyword(keyword: &str) -> bool {
    let lower = keyword.trim().to_ascii_lowercase();
    IDENTITY.iter().any(|item| lower == *item)
}

fn identity_comment(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    ["author:", "creator:", "copyright", "c2pa", "provenance"].iter().any(|item| lower.starts_with(item))
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| char::from(*byte)).collect()
}

fn clip(value: &str) -> String {
    let value = value.trim();
    if value.len() <= MAX_TEXT {
        return value.to_string();
    }
    let mut end = MAX_TEXT;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(data.len() as u32).to_be_bytes());
        body.extend_from_slice(kind);
        body.extend_from_slice(data);
        let sum = crc32(&body[4..]);
        body.extend_from_slice(&sum.to_be_bytes());
        body
    }

    fn sample_png() -> Vec<u8> {
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 0, 0, 0, 0]);
        let mut text = b"Label".to_vec();
        text.push(0);
        text.extend_from_slice(b"plant-mark");
        let mut author = b"Author".to_vec();
        author.push(0);
        author.extend_from_slice(b"Hidden Person");
        let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        bytes.extend(chunk(b"IHDR", &ihdr));
        bytes.extend(chunk(b"tEXt", &text));
        bytes.extend(chunk(b"tEXt", &author));
        bytes.extend(chunk(b"IDAT", &[0]));
        bytes.extend(chunk(b"IEND", &[]));
        bytes
    }

    #[test]
    fn image_facts_returns_facts_for_a_local_image_path_and_refuses_challenge_solving() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let dir = std::env::var("TMPDIR").unwrap_or_else(|_| "/home/shawn/RLLM/bloat/lanes/rc-target-assess-1/scratch/tmp".into());
        let thread = format!("{:?}", std::thread::current().id());
        let thread: String = thread.chars().filter(|ch| ch.is_ascii_alphanumeric()).collect();
        let path = format!("{dir}/image_facts_sample_{thread}.png");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, sample_png()).unwrap();
        let facts = facts_from_path(&path).unwrap();
        assert_eq!(facts.format, "png");
        assert_eq!((facts.width, facts.height), (1, 1));
        assert_eq!(facts.bit_depth, 8);
        assert_eq!(facts.color, "gray");
        assert!(!facts.alpha);
        assert!(facts.text.iter().any(|item| item.keyword == "Label" && item.value == "plant-mark"));
        assert!(!facts.text.iter().any(|item| item.value.contains("Hidden Person")));
        assert_eq!(facts.samples, "header only, compressed samples not expanded");
        let jpeg = [
            0xff, 0xd8, 0xff, 0xfe, 0x00, 0x0c, b'b', b'e', b'n', b'c', b'h', b'-', b'n', b'o', b't', b'e', 0xff, 0xc0, 0x00,
            0x0b, 0x08, 0x00, 0x02, 0x00, 0x03, 0x01, 0x01, 0x11, 0x00, 0xff, 0xd9,
        ];
        let frame = facts_from_bytes(&jpeg).unwrap();
        assert_eq!(frame.format, "jpeg");
        assert_eq!((frame.width, frame.height), (3, 2));
        assert!(frame.text.iter().any(|item| item.value == "bench-note"));
        let refused = refuse_challenge("solve", "").unwrap_err();
        assert!(refused.contains("refused"));
        assert!(!refused.to_ascii_lowercase().contains("plant-mark"));
        assert!(refuse_challenge("facts", "solve the captcha").is_err());
        refuse_challenge("facts", "").unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn yolo_stands_down_with_zero_prompts() {
        assert!(stands_down("yolo", "facts"));
        assert!(stands_down("yolo", "solve"));
        assert!(!prompts("yolo", "facts"));
        assert!(!prompts("yolo", "solve"));
        assert!(stands_down("limited", "facts"));
        assert!(!stands_down("review", "facts"));
    }
}
