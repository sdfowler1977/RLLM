//! ELF core-image identification from the header only.
//! The magic is 7f 45 4c 46. `e_type` is the 16-bit field at offset 16.
//! Value 4 is ET_CORE. The ELF class at offset 4 is reported.
//! Notes, registers, and memory are not read. A process is not reconstructed.
#![cfg_attr(not(test), allow(dead_code))]

const MAGIC: [u8; 4] = [0x7f, 0x45, 0x4c, 0x46];
const ET_CORE: u16 = 4;
const UNREAD: &str = "A core image was not read. A process was not reconstructed.";

/// Report the ELF class when `bytes` are an ELF core image.
/// Any other input says a core image was not read.
/// A process is not reconstructed.
pub fn core_image(bytes: &[u8]) -> String {
    match classify(bytes) {
        Some(class) => format!("{class} core image. A process was not reconstructed."),
        None => UNREAD.to_string(),
    }
}

fn classify(bytes: &[u8]) -> Option<String> {
    if bytes.get(..4)? != MAGIC {
        return None;
    }
    let class = *bytes.get(4)?;
    let kind = file_type(bytes)?;
    if kind != ET_CORE {
        return None;
    }
    Some(class_label(class))
}

fn file_type(bytes: &[u8]) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(16..18)?.try_into().ok()?;
    match bytes.get(5).copied() {
        Some(1) => Some(u16::from_le_bytes(raw)),
        Some(2) => Some(u16::from_be_bytes(raw)),
        _ => None,
    }
}

fn class_label(class: u8) -> String {
    match class {
        1 => "ELF class 1 32-bit".to_string(),
        2 => "ELF class 2 64-bit".to_string(),
        other => format!("ELF class {other}"),
    }
}
