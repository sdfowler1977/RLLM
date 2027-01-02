//! IMAGE_COR20_HEADER prefix.
//! Sixteen little-endian bytes: header size (`cb`) as u32, major runtime as
//! u16, minor runtime as u16, metadata RVA as u32, and metadata size as u32.
//! Later header fields are not read. The image is not executed.

const PREFIX: usize = 16;

/// Format the CLR header prefix.
/// Returns `None` when `header` is shorter than 16 bytes.
pub fn com_descriptor(header: &[u8]) -> Option<String> {
    if header.len() < PREFIX {
        return None;
    }
    let size = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let major = u16::from_le_bytes([header[4], header[5]]);
    let minor = u16::from_le_bytes([header[6], header[7]]);
    let rva = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    let meta = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
    Some(format!(
        "CLR header size {size} runtime {major}.{minor} metadata RVA {rva:#x} size {meta}. The CLR image was not executed. Metadata streams were not decoded."
    ))
}
