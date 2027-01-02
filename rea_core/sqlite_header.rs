//! SQLite database header.
//! A header is read only when at least 16 bytes are present.
//! Bytes 0..16 are the ASCII bytes of SQLite format 3 followed by a NUL byte.
//! Pages are not walked.
//! Any other input says a SQLite header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 16;
const SIGNATURE: [u8; HEADER_LEN] = *b"SQLite format 3\0";
const READ: &str = "sqlite";
const UNREAD: &str = "A SQLite header was not read.";

/// Report `sqlite` when bytes 0..16 are ASCII SQLite format 3 and a NUL byte.
/// Those sixteen bytes are the only bytes used.
/// Pages are not walked.
pub fn sqlite_header(bytes: &[u8]) -> String {
    match database_marker(bytes) {
        Some(label) => label.to_string(),
        None => UNREAD.to_string(),
    }
}

fn database_marker(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    if header != SIGNATURE {
        return None;
    }
    Some(READ)
}
