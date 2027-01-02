//! PE Rich header.
//! `Rich` is four ASCII bytes. The next little-endian u32 is the clear XOR key.
//! Preceding little-endian u32 values are XORed with that key while walking
//! backward, until a decoded dword equals `0x536E6144` (`DanS`).
//! Decoded dwords after `DanS` and before `Rich` are product-id, count pairs.
//! A leading run of decoded dwords equal to the key is skipped.
//! At most 16 pairs are reported. The header is not used to name a compiler.

const DANS: u32 = 0x536E6144;
const PAIRS: usize = 16;
const UNUSED: &str = "The Rich header was not used to identify a compiler.";

/// List Rich-header product ids and counts.
/// Returns a fixed note when `Rich` is absent or `DanS` cannot be recovered.
pub fn rich_header(bytes: &[u8]) -> String {
    let mut start = 0usize;
    while let Some(relative) = bytes[start..].windows(4).position(|window| window == b"Rich") {
        let rich_at = start + relative;
        if let Some(text) = pairs_from(bytes, rich_at) {
            return text;
        }
        start = rich_at.saturating_add(1);
    }
    format!("No Rich header was captured.\n{UNUSED}")
}

fn pairs_from(bytes: &[u8], rich_at: usize) -> Option<String> {
    let key = read_u32(bytes, rich_at.checked_add(4)?)?;
    let mut decoded = Vec::new();
    let mut at = rich_at;
    while at >= 4 {
        at -= 4;
        let value = read_u32(bytes, at)? ^ key;
        if value == DANS {
            decoded.reverse();
            return Some(format_pairs(&decoded, key));
        }
        decoded.push(value);
    }
    None
}

fn format_pairs(decoded: &[u32], key: u32) -> String {
    let mut index = 0usize;
    while index < decoded.len() && decoded[index] == key {
        index += 1;
    }
    let mut lines = Vec::new();
    let mut shown = 0usize;
    while shown < PAIRS && index.saturating_add(1) < decoded.len() {
        let product = decoded[index];
        let count = decoded[index + 1];
        lines.push(format!("rich product {product:#x} count {count}"));
        index += 2;
        shown += 1;
    }
    lines.push(UNUSED.to_string());
    lines.join("\n")
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}
