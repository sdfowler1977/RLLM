//! MIDI header.
//! A header is read only when at least 14 bytes are present.
//! Bytes 0..4 are ASCII MThd.
//! The big-endian u32 at offset 4 is 6.
//! The big-endian u16 format at offset 8 is 0, 1, or 2.
//! The big-endian u16 track count at offset 10 is at least 1.
//! The big-endian u16 at offset 12 is the division and may be any value.
//! Events are not parsed.
//! Any other input says a MIDI header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 14;
const MAGIC: [u8; 4] = *b"MThd";
const CHUNK_LEN: u32 = 6;
const MAX_FORMAT: u16 = 2;
const MIN_TRACKS: u16 = 1;
const UNREAD: &str = "A MIDI header was not read.";

/// Report the format and track count from `bytes`.
/// The 14-byte header fields above are the only bytes used.
/// Events are not parsed.
pub fn midi_header(bytes: &[u8]) -> String {
    match header_fields(bytes) {
        Some((format, tracks)) => format!("midi format {format} tracks {tracks}"),
        None => UNREAD.to_string(),
    }
}

fn header_fields(bytes: &[u8]) -> Option<(u16, u16)> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..MAGIC.len())? != MAGIC {
        return None;
    }
    if u32_at(header, 4)? != CHUNK_LEN {
        return None;
    }
    let format = u16_at(header, 8)?;
    if format > MAX_FORMAT {
        return None;
    }
    let tracks = u16_at(header, 10)?;
    if tracks < MIN_TRACKS {
        return None;
    }
    let _division = u16_at(header, 12)?;
    Some((format, tracks))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([raw[0], raw[1]]))
}
