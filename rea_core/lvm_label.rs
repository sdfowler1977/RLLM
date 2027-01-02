//! LVM physical volume label.
//! A label is read only when at least 520 bytes are present.
//! Bytes 512..520 are ASCII LABELONE.
//! The volume is not activated.
//! Any other input says an LVM header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 520;
const LABEL_OFF: usize = 512;
const LABEL: &[u8; 8] = b"LABELONE";
const READ: &str = "lvm. The volume is not activated.";
const UNREAD: &str = "An LVM header was not read.";

/// Report an LVM label from `bytes`.
/// Bytes 512..520 are the only bytes used.
/// The volume is not activated.
pub fn lvm_label(bytes: &[u8]) -> String {
    match label_one(bytes) {
        Some(text) => text.to_string(),
        None => UNREAD.to_string(),
    }
}

fn label_one(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < MIN_LEN {
        return None;
    }
    if bytes.get(LABEL_OFF..LABEL_OFF + LABEL.len())? != LABEL.as_slice() {
        return None;
    }
    Some(READ)
}
