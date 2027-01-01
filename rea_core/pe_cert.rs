//! PE certificate record.
//! Revision 0x0100 is 1.0 and revision 0x0200 is 2.0.
//! Any other revision is lowercase hex with no forced width.
//! Type 1 is X.509 and type 2 is PKCS. Any other type is decimal.
//! The length is decimal. The certificate was not checked.
#![cfg_attr(not(test), allow(dead_code))]

/// Report one PE certificate record without checking the certificate.
pub fn pe_cert(length: u32, revision: u16, kind: u16) -> String {
    let revision_name = match revision {
        0x0100 => "1.0".to_string(),
        0x0200 => "2.0".to_string(),
        other => format!("{other:#x}"),
    };
    let type_name = match kind {
        1 => "X.509".to_string(),
        2 => "PKCS".to_string(),
        other => other.to_string(),
    };
    format!(
        "PE certificate length {length} revision {revision_name} type {type_name}. The certificate was not checked."
    )
}
