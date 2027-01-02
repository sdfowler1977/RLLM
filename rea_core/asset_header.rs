//! Compiled asset catalog header.
//! A catalog begins with ASCII CAR\0, the four bytes 43 41 52 00.
//! The signature is reported. Images are not rendered.
//! Any other input says an asset catalog was not read.
#![cfg_attr(not(test), allow(dead_code))]

const SIGNATURE: [u8; 4] = [0x43, 0x41, 0x52, 0x00];
const UNREAD: &str = "An asset catalog was not read.";
const REPORTED: &str = "Asset catalog signature CAR\\0 43 41 52 00. Images were not rendered.";

/// Report a compiled asset catalog signature from `bytes`.
/// The signature is the leading ASCII bytes CAR\0.
/// Images are not rendered.
pub fn asset_header(bytes: &[u8]) -> String {
    if bytes.starts_with(&SIGNATURE) {
        REPORTED.to_string()
    } else {
        UNREAD.to_string()
    }
}
