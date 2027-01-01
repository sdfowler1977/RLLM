//! SFNT font header.
//! The first 4 bytes name the scaler.
//! The next big-endian u16 is the table count, from 1 through 64.
//! A header is read only when at least 12 bytes are present.
//! Glyphs and table bodies are not parsed.
//! Any other input says a font header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 12;
const MIN_TABLES: u16 = 1;
const MAX_TABLES: u16 = 64;
const UNREAD: &str = "A font header was not read.";

const TRUETYPE: [u8; 4] = [0x00, 0x01, 0x00, 0x00];
const CFF: [u8; 4] = *b"OTTO";
const TRUE_SCALER: [u8; 4] = *b"true";
const TYP1: [u8; 4] = *b"typ1";

/// Report an SFNT scaler and table count from `bytes`.
/// The scaler and table count are the only fields used.
/// Glyphs and table bodies are not parsed.
pub fn font_sfnt(bytes: &[u8]) -> String {
    match scaler_and_count(bytes) {
        Some((scaler, count)) => format!("sfnt {scaler} tables {count}."),
        None => UNREAD.to_string(),
    }
}

fn scaler_and_count(bytes: &[u8]) -> Option<(&'static str, u16)> {
    let head = bytes.get(..HEADER_LEN)?;
    let tag: [u8; 4] = head.get(..4)?.try_into().ok()?;
    let scaler = if tag == TRUETYPE {
        "TrueType"
    } else if tag == CFF {
        "CFF"
    } else if tag == TRUE_SCALER {
        "true"
    } else if tag == TYP1 {
        "typ1"
    } else {
        return None;
    };
    let count = u16::from_be_bytes([head[4], head[5]]);
    if !(MIN_TABLES..=MAX_TABLES).contains(&count) {
        return None;
    }
    Some((scaler, count))
}
