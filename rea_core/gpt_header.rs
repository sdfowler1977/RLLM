//! GPT header.
//! A header is read only when at least 520 bytes are present.
//! Bytes 512..520 are ASCII EFI PART.
//! Partition entries are not walked.
//! Any other input says a GPT header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 520;
const SIG_OFF: usize = 512;
const SIGNATURE: &[u8; 8] = b"EFI PART";
const READ: &str = "gpt";
const UNREAD: &str = "A GPT header was not read.";

/// Report a GPT header from `bytes`.
/// Only bytes 512..520 are read, and only from a buffer of at least 520 bytes.
/// Partition entries are not walked.
pub fn gpt_header(bytes: &[u8]) -> String {
    if signature(bytes) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn signature(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_LEN {
        return false;
    }
    bytes.get(SIG_OFF..SIG_OFF + SIGNATURE.len()) == Some(SIGNATURE.as_slice())
}
