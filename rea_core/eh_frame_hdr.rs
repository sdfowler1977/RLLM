//! ELF exception-frame header.
//! Four leading bytes: version, eh_frame pointer encoding, FDE count encoding, table encoding.
//! udata4 pointer and count encodings yield a file offset and an FDE count.
//! The binary search table is not decoded.

/// Read an ELF exception-frame header prefix.
pub fn eh_frame_hdr(bytes: &[u8]) -> String {
    if bytes.len() < 4 {
        return "The exception-frame header is shorter than four bytes. The frame table was not decoded."
            .to_string();
    }
    let version = bytes[0];
    if version != 1 {
        return format!(
            "Exception-frame header version {version} is not version 1. The frame table was not decoded."
        );
    }
    let pointer_encoding = bytes[1];
    let count_encoding = bytes[2];
    if pointer_encoding == 0x03 && count_encoding == 0x03 && bytes.len() >= 12 {
        let file_offset = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let count = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        return format!(
            "exception-frame header eh_frame file {file_offset:#x} count {count}. The binary search table was not decoded."
        );
    }
    "Exception-frame header version 1 uses encodings that were not decoded. The frame table was not decoded."
        .to_string()
}
