//! PSD header.
//! A header is read only when at least 14 bytes are present.
//! Bytes 0..4 are ASCII 8BPS.
//! The big-endian u16 version at offset 4 is 1.
//! Bytes 6..12 are six zero bytes.
//! The big-endian u16 channel count at offset 12 is from 1 through 56.
//! Layers are not parsed.
//! Any other input says a PSD header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 14;
const SIGNATURE: [u8; 4] = *b"8BPS";
const VERSION: u16 = 1;
const RESERVED: [u8; 6] = [0; 6];
const MIN_CHANNELS: u16 = 1;
const MAX_CHANNELS: u16 = 56;
const UNREAD: &str = "A PSD header was not read.";

/// Report the channel count from `bytes`.
/// The 14-byte header fields above are the only bytes used.
/// Layers are not parsed.
pub fn psd_header(bytes: &[u8]) -> String {
    match channel_count(bytes) {
        Some(count) => format!("psd channels {count}"),
        None => UNREAD.to_string(),
    }
}

fn channel_count(bytes: &[u8]) -> Option<u16> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..SIGNATURE.len())? != SIGNATURE {
        return None;
    }
    let version = u16_at(header, 4)?;
    if version != VERSION {
        return None;
    }
    if header.get(6..12)? != RESERVED {
        return None;
    }
    let count = u16_at(header, 12)?;
    if !(MIN_CHANNELS..=MAX_CHANNELS).contains(&count) {
        return None;
    }
    Some(count)
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([raw[0], raw[1]]))
}
