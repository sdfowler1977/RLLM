//! Mach-O LC_FUNCTION_STARTS payload.
//! The payload is a sequence of unsigned LEB128 deltas added to a base address.
//! Each emitted address is declared by that payload, not a recovered procedure.

const DECLARED: &str = "These are declared addresses, not recovered procedures.";

/// Decode up to 32 function-start addresses from an LC_FUNCTION_STARTS payload.
pub fn function_starts(payload: &[u8], base: u64) -> String {
    if payload.is_empty() {
        return format!("No function-start deltas were captured.\n{DECLARED}");
    }

    let mut lines = Vec::new();
    let mut address = base;
    let mut offset = 0usize;
    let mut unfinished = false;

    while lines.len() < 32 && offset < payload.len() {
        let Some((delta, used)) = read_uleb128(&payload[offset..]) else {
            unfinished = true;
            break;
        };
        if delta == 0 {
            break;
        }
        let Some(next) = address.checked_add(delta) else {
            break;
        };
        address = next;
        lines.push(format!("function start {address:#x}"));
        offset += used;
    }

    if unfinished {
        lines.push("A later function-start delta did not finish.".to_string());
    }
    lines.push(DECLARED.to_string());
    lines.join("\n")
}

/// Read one unsigned LEB128 delta.
/// `None` means the encoding does not finish in the remaining bytes or needs more than 4 bytes.
fn read_uleb128(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for index in 0..4 {
        let byte = *bytes.get(index)?;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
        shift += 7;
    }
    None
}
