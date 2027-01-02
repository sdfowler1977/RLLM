//! Classic pcap header.
//! A header is read only when at least 8 bytes are present.
//! Bytes 0..4 are D4 C3 B2 A1 for little-endian or A1 B2 C3 D4 for big-endian.
//! The following u16 major version, in that endianness, is 2, and the following u16 minor version is 4.
//! Packets are not decoded.
//! Any other input says a pcap header was not read.
#![cfg_attr(not(test), allow(dead_code))]

const HEADER_LEN: usize = 8;
const LITTLE: [u8; 4] = [0xD4, 0xC3, 0xB2, 0xA1];
const BIG: [u8; 4] = [0xA1, 0xB2, 0xC3, 0xD4];
const MAJOR: u16 = 2;
const MINOR: u16 = 4;
const UNREAD: &str = "A pcap header was not read.";

/// Report `pcap little.` or `pcap big.` when the classic versions are 2 and 4.
/// Those eight bytes are the only bytes used.
/// Packets are not decoded.
pub fn pcap_header(bytes: &[u8]) -> String {
    match byte_order(bytes) {
        Some(order) => format!("pcap {order}."),
        None => UNREAD.to_string(),
    }
}

fn byte_order(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..HEADER_LEN)?;
    let mark = header.get(..4)?;
    let (order, little) = if mark == LITTLE {
        ("little", true)
    } else if mark == BIG {
        ("big", false)
    } else {
        return None;
    };
    if u16_at(header, 4, little)? != MAJOR {
        return None;
    }
    if u16_at(header, 6, little)? != MINOR {
        return None;
    }
    Some(order)
}

fn u16_at(bytes: &[u8], at: usize, little: bool) -> Option<u16> {
    let raw = bytes.get(at..at + 2)?;
    let pair = [raw[0], raw[1]];
    Some(if little {
        u16::from_le_bytes(pair)
    } else {
        u16::from_be_bytes(pair)
    })
}
