//! APM header.
//! A header is read only when at least 514 bytes are present.
//! Bytes 512..514 are ASCII PM.
//! Partition entries are not walked.
//! Any other input says an APM header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 514;
const SIG_OFF: usize = 512;
const SIGNATURE: &[u8; 2] = b"PM";
const READ: &str = "apm";
const UNREAD: &str = "An APM header was not read.";

/// Report an APM header from `bytes`.
/// Only bytes 512..514 are read, and only from a buffer of at least 514 bytes.
/// Partition entries are not walked.
pub fn apm_header(bytes: &[u8]) -> String {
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
