//! MBR boot signature.
//! A signature is read only when at least 512 bytes are present.
//! Byte 510 is 0x55 and byte 511 is 0xAA.
//! Partition entries are not walked.
//! Any other input says an MBR header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MIN_LEN: usize = 512;
const SIG_LO: usize = 510;
const SIG_HI: usize = 511;
const SIG_55: u8 = 0x55;
const SIG_AA: u8 = 0xAA;
const READ: &str = "mbr. Partition entries are not walked.";
const UNREAD: &str = "An MBR header was not read.";

/// Report an MBR boot signature from `bytes`.
/// Bytes 510 and 511 are the only bytes used.
/// Partition entries are not walked.
pub fn mbr_signature(bytes: &[u8]) -> String {
    if boot_signature(bytes) {
        READ.to_string()
    } else {
        UNREAD.to_string()
    }
}

fn boot_signature(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_LEN {
        return false;
    }
    bytes.get(SIG_LO) == Some(&SIG_55) && bytes.get(SIG_HI) == Some(&SIG_AA)
}
