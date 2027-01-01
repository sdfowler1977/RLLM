//! Zstd frame header descriptor.
//! The first 4 bytes are the magic 28 B5 2F FD.
//! Byte 4 is the descriptor.
//! Bit 5 is the single-segment flag.
//! Bits 7-6 are the content-size flag.
//! Bits 2-0 are the dictionary flag.
//! Bit 4 and bit 3 must be clear.
//! A frame is read only when at least 5 bytes are present.
//! The frame is not decompressed.
//! Any other input says a zstd frame was not read.
#![cfg_attr(not(test), allow(dead_code))]

const MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const HEADER_LEN: usize = 5;
const RESERVED_MASK: u8 = (1 << 4) | (1 << 3);
const UNREAD: &str = "A zstd frame was not read.";

/// Report single-segment, content-size, and dictionary flags from `bytes`.
/// The magic and descriptor byte are the only fields used.
/// The frame is not decompressed.
pub fn zstd_frame(bytes: &[u8]) -> String {
    match descriptor_flags(bytes) {
        Some((single, size_flag, dict_flag)) => format!(
            "zstd frame single {single} content-size-flag {size_flag} dictionary-flag {dict_flag}"
        ),
        None => UNREAD.to_string(),
    }
}

fn descriptor_flags(bytes: &[u8]) -> Option<(u8, u8, u8)> {
    let head = bytes.get(..HEADER_LEN)?;
    let magic: [u8; 4] = head.get(..4)?.try_into().ok()?;
    if magic != MAGIC {
        return None;
    }
    let descriptor = head.get(4).copied()?;
    if descriptor & RESERVED_MASK != 0 {
        return None;
    }
    let single = (descriptor >> 5) & 1;
    let size_flag = descriptor >> 6;
    let dict_flag = descriptor & 0b0000_0111;
    Some((single, size_flag, dict_flag))
}
