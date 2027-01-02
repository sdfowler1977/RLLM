//! Code-cache header.
//! The first four bytes are the magic number 0xC0DE0000.
//! The next four bytes are the version word in the same integer order.
//! Little-endian is used when it matches. Big-endian is used only then.
//! A short prefix, or any other magic, has no header.
//! Bytes after the version word are not read.
//! The version word is not mapped to a runtime. Bytecode is not executed.
#![cfg_attr(not(test), allow(dead_code))]

const MAGIC: u32 = 0xC0DE_0000;
const WORD: usize = 4;

/// Report a code-cache magic and version from static header bytes.
/// The remaining bytes are not read and bytecode is not executed.
pub fn code_cache(bytes: &[u8]) -> String {
    match header(bytes) {
        Some((magic, Some(version))) => format!(
            "code cache magic 0x{magic:08x} version 0x{version:08x}. The bytecode was not executed."
        ),
        Some((magic, None)) => format!(
            "code cache magic 0x{magic:08x}. The version field was not present. The bytecode was not executed."
        ),
        None => "No code cache header was captured. The bytecode was not executed.".to_string(),
    }
}

fn header(bytes: &[u8]) -> Option<(u32, Option<u32>)> {
    let little = word(bytes, 0, true) == Some(MAGIC);
    let big = word(bytes, 0, false) == Some(MAGIC);
    if !little && !big {
        return None;
    }
    Some((MAGIC, word(bytes, WORD, little)))
}

fn word(bytes: &[u8], at: usize, little: bool) -> Option<u32> {
    let end = at.checked_add(WORD)?;
    let raw = bytes.get(at..end)?;
    let block = [raw[0], raw[1], raw[2], raw[3]];
    Some(if little {
        u32::from_le_bytes(block)
    } else {
        u32::from_be_bytes(block)
    })
}
