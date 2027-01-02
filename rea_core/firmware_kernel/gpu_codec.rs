//! Bounded raw-block LZ4 and Zstandard frame decoding for GPU payloads.

/// The largest window a GPU payload frame may declare.
const ZSTD_WINDOW_MAXIMUM: usize = 128 * 1024 * 1024;

pub(super) fn decode_lz4_block(bytes: &[u8], expected: usize, maximum: usize) -> Result<Vec<u8>, String> {
    if expected > maximum || maximum > 512 * 1024 * 1024 {
        return Err("LZ4 decoded size exceeds the GPU payload limit".into());
    }
    if bytes.is_empty() {
        return Err("LZ4 block is empty".into());
    }
    let mut output = Vec::new();
    output.try_reserve_exact(expected).map_err(|_| "LZ4 output allocation failed")?;
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        let token = bytes[cursor];
        cursor += 1;
        let mut literal_length = usize::from(token >> 4);
        if literal_length == 15 {
            loop {
                let value = *bytes.get(cursor).ok_or("LZ4 literal length is truncated")?;
                cursor += 1;
                literal_length = literal_length.checked_add(value as usize).ok_or("LZ4 literal length overflows")?;
                if value != 255 { break; }
            }
        }
        let literal_end = cursor.checked_add(literal_length).ok_or("LZ4 literal extent overflows")?;
        let literals = bytes.get(cursor..literal_end).ok_or("LZ4 literal bytes are truncated")?;
        if output.len().checked_add(literals.len()).filter(|end| *end <= expected).is_none() {
            return Err("LZ4 block exceeds its declared decoded size".into());
        }
        output.extend_from_slice(literals);
        cursor = literal_end;
        if cursor == bytes.len() { break; }

        let offset_end = cursor.checked_add(2).ok_or("LZ4 match offset overflows")?;
        let offset_bytes: [u8; 2] = bytes.get(cursor..offset_end).ok_or("LZ4 match offset is truncated")?
            .try_into().map_err(|_| "LZ4 match offset is truncated")?;
        let offset = u16::from_le_bytes(offset_bytes) as usize;
        cursor = offset_end;
        if offset == 0 || offset > output.len() {
            return Err("LZ4 match offset is outside the decoded prefix".into());
        }
        let mut match_length = usize::from(token & 0x0f) + 4;
        if token & 0x0f == 15 {
            loop {
                let value = *bytes.get(cursor).ok_or("LZ4 match length is truncated")?;
                cursor += 1;
                match_length = match_length.checked_add(value as usize).ok_or("LZ4 match length overflows")?;
                if value != 255 { break; }
            }
        }
        if output.len().checked_add(match_length).filter(|end| *end <= expected).is_none() {
            return Err("LZ4 block exceeds its declared decoded size".into());
        }
        for _ in 0..match_length {
            let value = output[output.len() - offset];
            output.push(value);
        }
    }
    if cursor != bytes.len() || output.len() != expected {
        return Err("LZ4 block size disagrees with its declaration".into());
    }
    Ok(output)
}

/// Decode the frames at the front of a GPU payload.
///
/// The payload may carry bytes after its last complete frame; the decode stops
/// there and reports how many bytes it consumed.
pub(super) fn decode_zstd_prefix(bytes: &[u8], expected: usize, maximum: usize) -> Result<(Vec<u8>, usize), String> {
    if expected > maximum || maximum > 512 * 1024 * 1024 {
        return Err("Zstandard decoded size exceeds the GPU payload limit".into());
    }
    if bytes.is_empty() { return Err("Zstandard payload is empty".into()); }
    let budget = crate::zstd_codec::Budget::new(expected).with_window(ZSTD_WINDOW_MAXIMUM);
    let (decoded, consumed) = crate::zstd_codec::decode_prefix(bytes, budget)
        .map_err(|error| format!("Zstandard decompression failed: {error}"))?;
    if decoded.len() != expected {
        return Err(format!("Zstandard decoded {} bytes; its header declares {expected}", decoded.len()));
    }
    Ok((decoded, consumed))
}

/// Decode every frame of a GPU payload, which may carry no trailing bytes.
pub(super) fn decode_zstd_exact(bytes: &[u8], expected: usize, maximum: usize) -> Result<Vec<u8>, String> {
    if expected > maximum || maximum > 512 * 1024 * 1024 {
        return Err("Zstandard decoded size exceeds the GPU payload limit".into());
    }
    if bytes.is_empty() { return Err("Zstandard payload is empty".into()); }
    let budget = crate::zstd_codec::Budget::new(expected).with_window(ZSTD_WINDOW_MAXIMUM);
    let decoded = crate::zstd_codec::decode_all(bytes, budget)
        .map_err(|error| format!("Zstandard decompression failed: {error}"))?;
    if decoded.len() != expected {
        return Err(format!("Zstandard decoded {} bytes; its header declares {expected}", decoded.len()));
    }
    Ok(decoded)
}
