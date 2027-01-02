//! Mach-O LC_LINKER_OPTION payload.
//! Little-endian u32 count, then that many NUL-terminated strings.
//! At most 32 strings are listed. Each string stops at NUL or 128 bytes.
//! The captured options are not passed to a linker.

use std::fmt::Write as _;

const SHOWN: u32 = 32;
const STRING_LIMIT: usize = 128;
const UNPASSED: &str = "The options were not passed to a linker.";

/// List linker options from an LC_LINKER_OPTION payload.
pub fn linker_option(payload: &[u8]) -> String {
    if payload.len() < 4 {
        return format!("No linker options were captured.\n{UNPASSED}");
    }

    let count = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let mut out = String::new();
    let _ = writeln!(out, "linker option count {count}");

    let mut offset = 4usize;
    let mut unfinished = false;
    for index in 0..count.min(SHOWN) {
        match next_option(payload, offset) {
            Ok((text, next)) => {
                let _ = writeln!(out, "linker option {index} {text}");
                offset = next;
            }
            Err(()) => {
                unfinished = true;
                break;
            }
        }
    }
    if unfinished {
        let _ = writeln!(out, "A linker option string did not finish.");
    }
    if count > SHOWN {
        let _ = writeln!(out, "Later linker options were not listed.");
    }
    out.push_str(UNPASSED);
    out
}

/// Read one option. `Err` means the string ran past the payload without a NUL.
/// A string with no NUL inside 128 bytes, and with payload still remaining, stops at 128 bytes.
fn next_option(payload: &[u8], offset: usize) -> Result<(String, usize), ()> {
    if offset >= payload.len() {
        return Err(());
    }
    let end = offset.saturating_add(STRING_LIMIT).min(payload.len());
    let window = &payload[offset..end];
    if let Some(nul) = window.iter().position(|byte| *byte == 0) {
        let text = String::from_utf8_lossy(&window[..nul]).into_owned();
        return Ok((text, offset + nul + 1));
    }
    if end < payload.len() {
        let text = String::from_utf8_lossy(window).into_owned();
        return Ok((text, end));
    }
    Err(())
}
