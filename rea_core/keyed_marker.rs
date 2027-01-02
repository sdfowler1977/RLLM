//! Keyed archive marker.
//! A binary property list begins with ASCII bplist00.
//! The eight-byte prefix is reported. Objects are not instantiated.
//! Any other input says a keyed archive was not read.
//! The object table is not walked.
#![cfg_attr(not(test), allow(dead_code))]

const PREFIX: [u8; 8] = [0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30];
const UNREAD: &str = "A keyed archive was not read.";
const REPORTED: &str =
    "Binary property list prefix bplist00 62 70 6c 69 73 74 30 30. Objects were not instantiated.";

/// Report a binary property list prefix from `bytes`.
/// The prefix is the leading eight bytes bplist00.
/// Objects are not instantiated.
/// The object table is not walked.
pub fn keyed_marker(bytes: &[u8]) -> String {
    if bytes.starts_with(&PREFIX) {
        REPORTED.to_string()
    } else {
        UNREAD.to_string()
    }
}
