//! Mach-O export trie file offset and size.
//! Offset is lowercase hex with no forced width. Size is decimal.
//! Zero values are still printed.
//! The trie was not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O export trie span without decoding the trie.
/// `offset` is the file offset. `size` is the byte length.
pub fn mach_export_trie(offset: u32, size: u32) -> String {
    format!(
        "Mach-O export trie file {offset:#x} size {size} bytes. The trie was not decoded."
    )
}
