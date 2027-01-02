//! Declared thread-local storage directory.
//! A narrow record is 24 bytes: four little-endian u32 virtual addresses
//! (raw-data start, raw-data end, index, callback list), a little-endian u32
//! zero-fill size, and a little-endian u32 characteristics field.
//! A wide record is 40 bytes: those four addresses as little-endian u64
//! values, then the same two little-endian u32 fields.
//! Callback targets are not followed and the image is not executed.

const NARROW: usize = 24;
const WIDE: usize = 40;

/// Format one declared thread-local storage directory.
/// `wide` selects the 40-byte record; otherwise the record is 24 bytes.
/// Returns `None` when `field` is shorter than the selected record.
pub fn tls_directory(field: &[u8], wide: bool) -> Option<String> {
    let (start, end, index, callbacks, tail) = if wide {
        if field.len() < WIDE {
            return None;
        }
        (
            le_u64(field, 0)?,
            le_u64(field, 8)?,
            le_u64(field, 16)?,
            le_u64(field, 24)?,
            32,
        )
    } else {
        if field.len() < NARROW {
            return None;
        }
        (
            u64::from(le_u32(field, 0)?),
            u64::from(le_u32(field, 4)?),
            u64::from(le_u32(field, 8)?),
            u64::from(le_u32(field, 12)?),
            16,
        )
    };
    let zero_fill = le_u32(field, tail)?;
    let characteristics = le_u32(field, tail + 4)?;
    Some(format!(
        "TLS raw data {start:#x} through {end:#x}. Index VA {index:#x}. Callback list VA {callbacks:#x}. Zero-fill {zero_fill}. Characteristics {characteristics:#x}. Callback targets were not read. The image was not executed."
    ))
}

fn le_u32(field: &[u8], at: usize) -> Option<u32> {
    let raw = field.get(at..at + 4)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn le_u64(field: &[u8], at: usize) -> Option<u64> {
    let raw = field.get(at..at + 8)?;
    Some(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}
