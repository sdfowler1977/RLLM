//! PE Rich marker.
//! The ASCII bytes Rich are searched in the first 1024 bytes.
//! The file offset of the first marker is reported.
//! Preceding entries are not decrypted.
//! Any other input says a Rich marker was not read.
#![cfg_attr(not(test), allow(dead_code))]

const WINDOW: usize = 1024;
const MARKER: &[u8; 4] = b"Rich";
const UNREAD: &str = "A Rich marker was not read.";

/// Report the first Rich marker in the first 1024 bytes of `bytes`.
/// The offset is the file position of the ASCII marker.
/// Preceding entries are not decrypted.
pub fn rich_mark(bytes: &[u8]) -> String {
    match marker_offset(bytes) {
        Some(offset) => format!(
            "Rich marker at offset {offset}. Preceding entries were not decrypted."
        ),
        None => UNREAD.to_string(),
    }
}

fn marker_offset(bytes: &[u8]) -> Option<usize> {
    let end = WINDOW.min(bytes.len());
    let window = bytes.get(..end)?;
    window
        .windows(MARKER.len())
        .position(|slice| slice == MARKER.as_slice())
}
