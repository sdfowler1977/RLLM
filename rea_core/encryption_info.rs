//! Declared encryption range from a load-command cryptoff, cryptsize, and cryptid.
//! A zero cryptid is a clear range. A nonzero cryptid names an encryption id.
//! This report never decrypts the covered bytes.

/// Report one encryption range. The covered bytes stay unread.
pub fn encryption_info(cryptoff: u32, cryptsize: u32, cryptid: u32) -> String {
    let state = if cryptid == 0 { "clear" } else { "encrypted" };
    format!(
        "{state} range file {cryptoff:#x} size {cryptsize} cryptid {cryptid}. The bytes were not decrypted."
    )
}
