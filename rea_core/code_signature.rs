//! Mach-O embedded code-signature SuperBlob.
//! The blob is big-endian. Magic 0xfade0cc0 is a SuperBlob:
//! magic, length, count, then count index entries of type and offset.
//! This report names the index. It does not check the signature.

const MAGIC: u32 = 0xfade_0cc0;
const HEADER: usize = 12;
const INDEX_ENTRY: usize = 8;
const SHOWN: usize = 8;
const UNCHECKED: &str = "The signature was not checked.";

/// Report a Mach-O code-signature SuperBlob index.
/// At most eight index entries are listed. The signature itself is not checked.
pub fn code_signature(blob: &[u8]) -> String {
    if blob.len() < HEADER {
        return format!("No code-signature SuperBlob was captured.\n{UNCHECKED}");
    }
    let magic = read_u32(blob, 0);
    if magic != MAGIC {
        return format!("No code-signature SuperBlob was captured.\n{UNCHECKED}");
    }

    let length = read_u32(blob, 4);
    let count = read_u32(blob, 8);
    let available = blob.len().saturating_sub(HEADER) / INDEX_ENTRY;
    let listed = (count as usize).min(SHOWN).min(available);

    let mut lines = Vec::with_capacity(listed + 3);
    lines.push(format!(
        "code signature SuperBlob length {length} count {count}"
    ));
    for index in 0..listed {
        let at = HEADER + index * INDEX_ENTRY;
        let blob_type = read_u32(blob, at);
        let offset = read_u32(blob, at + 4);
        lines.push(format!(
            "blob index {index} type {blob_type:#x} offset {offset:#x}"
        ));
    }
    if count > SHOWN as u32 {
        lines.push("Later signature blobs were not listed.".to_string());
    }
    lines.push(UNCHECKED.to_string());
    lines.join("\n")
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}
