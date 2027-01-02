//! ELF comment section.
//! A sequence of NUL-terminated strings.
//! At most 8 strings are listed. Each string stops at NUL or 128 bytes.
//! Empty strings are skipped.
//! The captured text is not treated as a build identity.
#![cfg_attr(not(test), allow(dead_code))]

use std::fmt::Write as _;

const SHOWN: usize = 8;
const STRING_LIMIT: usize = 128;
const UNTREATED: &str = "The comment was not treated as a build identity.";

/// List strings from an ELF comment section.
pub fn comment_section(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut index = 0usize;
    let mut offset = 0usize;
    while offset < bytes.len() && index < SHOWN {
        let end = offset.saturating_add(STRING_LIMIT).min(bytes.len());
        let window = &bytes[offset..end];
        if let Some(nul) = window.iter().position(|byte| *byte == 0) {
            if nul > 0 {
                let _ = writeln!(
                    out,
                    "comment {index} {}",
                    String::from_utf8_lossy(&window[..nul])
                );
                index += 1;
            }
            offset += nul + 1;
        } else if !window.is_empty() {
            let _ = writeln!(out, "comment {index} {}", String::from_utf8_lossy(window));
            index += 1;
            offset = end;
        } else {
            break;
        }
    }
    if index == 0 {
        return format!("No comment strings were captured.\n{UNTREATED}");
    }
    out.push_str(UNTREATED);
    out
}
