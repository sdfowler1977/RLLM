//! WAV container header.
//! A header is read only when at least 12 bytes are present.
//! Bytes 0..4 are ASCII RIFF and bytes 8..12 are ASCII WAVE.
//! The little-endian u32 at offset 4 is at least 4.
//! Sample frames are not decoded.
//! Any other input says a WAV header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 12;
const RIFF: [u8; 4] = *b"RIFF";
const WAVE: [u8; 4] = *b"WAVE";
const MIN_SIZE: u32 = 4;
const UNREAD: &str = "A WAV header was not read.";

/// Report the RIFF size field from `bytes`.
/// The 12-byte header fields above are the only bytes used.
/// Sample frames are not decoded.
pub fn wav_header(bytes: &[u8]) -> String {
    match chunk_size(bytes) {
        Some(size) => format!("wav size {size}"),
        None => UNREAD.to_string(),
    }
}

fn chunk_size(bytes: &[u8]) -> Option<u32> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..RIFF.len())? != RIFF {
        return None;
    }
    if header.get(8..12)? != WAVE {
        return None;
    }
    let size = u32_at(header, 4)?;
    if size < MIN_SIZE {
        return None;
    }
    Some(size)
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}
