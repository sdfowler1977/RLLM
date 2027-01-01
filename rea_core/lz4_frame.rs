//! LZ4 frame magic.
//! A frame is read only when at least 4 bytes are present.
//! Bytes 0..4 are 04 22 4D 18.
//! The frame is not decompressed.
//! Any other input says an LZ4 header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MAGIC: [u8; 4] = [0x04, 0x22, 0x4D, 0x18];
const HEADER_LEN: usize = 4;
const UNREAD: &str = "An LZ4 header was not read.";

/// Report an LZ4 frame when `bytes` begins with the frame magic.
/// The 4-byte magic is the only field used.
/// The frame is not decompressed.
pub fn lz4_frame(bytes: &[u8]) -> String {
    if frame_magic(bytes) {
        "lz4 frame".to_string()
    } else {
        UNREAD.to_string()
    }
}

fn frame_magic(bytes: &[u8]) -> bool {
    match bytes.get(..HEADER_LEN) {
        Some(head) => head == MAGIC,
        None => false,
    }
}
