//! PE bound-import directory.
//! Each descriptor is eight little-endian bytes: a u32 timestamp, a u16 name
//! offset from the start of the directory, and a u16 forwarder count.
//! Eight zero bytes end the list. Forwarder-module records that follow a
//! descriptor are stepped over; their names are not read. The image is not loaded.

const DESCRIPTOR: usize = 8;
const LIMIT: usize = 16;
const NAME_BYTES: usize = 64;
const UNLOADED: &str = "The bound imports were not loaded.";

/// Report bound-import descriptors from a directory.
/// At most 16 descriptors are listed. Forwarder modules are not followed.
pub fn bound_import(directory: &[u8]) -> String {
    if directory.len() < DESCRIPTOR {
        return format!("No bound-import descriptors were captured.\n{UNLOADED}");
    }

    let mut lines = Vec::new();
    let mut at = 0usize;
    while lines.len() < LIMIT {
        let Some(raw) = directory.get(at..at + DESCRIPTOR) else {
            break;
        };
        if raw.iter().all(|byte| *byte == 0) {
            break;
        }
        let timestamp = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let name_at = usize::from(u16::from_le_bytes([raw[4], raw[5]]));
        let forwarders = u16::from_le_bytes([raw[6], raw[7]]);
        let name = module_name(directory, name_at);
        lines.push(format!(
            "bound import {name} timestamp {timestamp:#x} forwarders {forwarders}"
        ));
        let stride = DESCRIPTOR.saturating_add(usize::from(forwarders).saturating_mul(DESCRIPTOR));
        let Some(next) = at.checked_add(stride) else {
            break;
        };
        if next > directory.len() {
            break;
        }
        at = next;
    }
    lines.push(UNLOADED.to_string());
    lines.join("\n")
}

fn module_name(directory: &[u8], offset: usize) -> String {
    if offset >= directory.len() {
        return "(name outside)".to_string();
    }
    let tail = &directory[offset..];
    let window = &tail[..tail.len().min(NAME_BYTES)];
    let end = window.iter().position(|byte| *byte == 0).unwrap_or(window.len());
    String::from_utf8_lossy(&window[..end]).into_owned()
}
