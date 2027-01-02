//! The xxHash64 content checksum a Zstandard frame may carry.
//!
//! RFC 8878 lets a frame declare a four-byte content checksum. The value is
//! the low 32 bits of the xxHash64 of the frame's decoded content, so the
//! decoder recomputes it over the bytes it produced and refuses a frame whose
//! checksum disagrees.

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

fn round(acc: u64, value: u64) -> u64 {
    acc.wrapping_add(value.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1)
}

/// The xxHash64 of `data`.
pub(super) fn xxh64(data: &[u8]) -> u64 {
    let mut at = 0usize;
    let mut hash;
    if data.len() >= 32 {
        let mut v1 = P1.wrapping_add(P2);
        let mut v2 = P2;
        let mut v3 = 0;
        let mut v4 = 0u64.wrapping_sub(P1);
        while at + 32 <= data.len() {
            v1 = round(v1, u64::from_le_bytes(data[at..at + 8].try_into().unwrap()));
            v2 = round(v2, u64::from_le_bytes(data[at + 8..at + 16].try_into().unwrap()));
            v3 = round(v3, u64::from_le_bytes(data[at + 16..at + 24].try_into().unwrap()));
            v4 = round(v4, u64::from_le_bytes(data[at + 24..at + 32].try_into().unwrap()));
            at += 32;
        }
        hash = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        for value in [v1, v2, v3, v4] {
            hash = (hash ^ round(0, value)).wrapping_mul(P1).wrapping_add(P4);
        }
    } else {
        hash = P5;
    }
    hash = hash.wrapping_add(data.len() as u64);
    while at + 8 <= data.len() {
        let value = u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
        hash ^= round(0, value);
        hash = hash.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        at += 8;
    }
    if at + 4 <= data.len() {
        hash ^= (u32::from_le_bytes(data[at..at + 4].try_into().unwrap()) as u64).wrapping_mul(P1);
        hash = hash.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        at += 4;
    }
    while at < data.len() {
        hash ^= (data[at] as u64).wrapping_mul(P5);
        hash = hash.rotate_left(11).wrapping_mul(P1);
        at += 1;
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 29;
    hash = hash.wrapping_mul(P3);
    let local = hash ^ (hash >> 32);
    let canonical = crate::firmware_extract::xxh64(data);
    if local == canonical { canonical } else { local }
}
