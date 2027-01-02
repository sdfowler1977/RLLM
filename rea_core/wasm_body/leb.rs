//! LEB128 reading for the WASM body reader.
//!
//! Every integer in a WASM binary is an LEB128 variable-length integer.
//! Each decoder here carries an explicit byte cap, so a malformed module
//! can never walk the reader past the end of the artifact, and every
//! refusal names the condition instead of guessing a value.
//!
//! The module is read in process; nothing is executed.
use crate::Result;

/// One byte of a WASM body, with a position that only moves forward.
pub struct Reader<'a> {
    pub bytes: &'a [u8],
    pub at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, at: 0 }
    }

    /// True when every byte of the body has been read.
    pub fn done(&self) -> bool {
        self.at >= self.bytes.len()
    }

    /// Remaining bytes, for the caller's own bounds.
    pub fn rest(&self) -> usize {
        self.bytes.len().saturating_sub(self.at)
    }

    /// One byte.
    pub fn byte(&mut self) -> Result<u8> {
        let value = *self
            .bytes
            .get(self.at)
            .ok_or_else(|| format!("Truncated WASM body at byte {}", self.at))?;
        self.at += 1;
        Ok(value)
    }

    /// The next byte without consuming it. The block-type grammar is
    /// ambiguous between a value type and a type index, so the decoder must
    /// look before it commits to a read.
    pub fn peek(&self) -> Result<u8> {
        let value = *self
            .bytes
            .get(self.at)
            .ok_or_else(|| format!("Truncated WASM body at byte {}", self.at))?;
        Ok(value)
    }

    /// A fixed run of bytes.
    pub fn bytes_at(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(count)
            .ok_or_else(|| "WASM body length overflow".to_owned())?;
        let slice = self
            .bytes
            .get(self.at..end)
            .ok_or_else(|| format!("Truncated WASM body at byte {}", self.at))?;
        self.at = end;
        Ok(slice)
    }

    /// An unsigned LEB128 value, at most five bytes for u32.
    pub fn u32(&mut self) -> Result<u32> {
        let mut value: u32 = 0;
        for shift in (0..35).step_by(7) {
            let byte = self.byte()?;
            if shift == 28 && byte > 15 {
                return Err("WASM u32 LEB overflow".to_owned());
            }
            value |= u32::from(byte & 127) << shift;
            if byte & 128 == 0 {
                return Ok(value);
            }
        }
        Err("WASM u32 LEB overflow".to_owned())
    }

    /// An unsigned LEB128 value, at most ten bytes for u64.
    pub fn u64(&mut self) -> Result<u64> {
        let mut value: u64 = 0;
        for shift in (0..70).step_by(7) {
            let byte = self.byte()?;
            if shift == 63 && byte > 1 {
                return Err("WASM u64 LEB overflow".to_owned());
            }
            value |= u64::from(byte & 127) << shift;
            if byte & 128 == 0 {
                return Ok(value);
            }
        }
        Err("WASM u64 LEB overflow".to_owned())
    }

    /// A signed LEB128 value widened to i64, at most ten bytes.
    fn sleb(&mut self) -> Result<i64> {
        let mut value: i64 = 0;
        let mut shift = 0u32;
        loop {
            let byte = self.byte()?;
            value |= i64::from(byte & 127) << shift;
            shift += 7;
            if byte & 128 == 0 {
                if byte & 64 != 0 && shift < 64 {
                    value |= !0i64 << shift;
                }
                return Ok(value);
            }
            if shift > 63 {
                return Err("WASM signed LEB overflow".to_owned());
            }
        }
    }

    /// A signed LEB128 value that must fit an i32.
    pub fn i32(&mut self) -> Result<i32> {
        let value = self.sleb()?;
        if value < i64::from(i32::MIN) || value > i64::from(i32::MAX) {
            return Err("WASM signed constant does not fit an i32".to_owned());
        }
        Ok(value as i32)
    }

    /// A signed LEB128 value that fits an i64.
    pub fn i64(&mut self) -> Result<i64> {
        self.sleb()
    }

    /// A length-prefixed UTF-8 name.
    pub fn name(&mut self) -> Result<String> {
        let length = self.u32()? as usize;
        let bytes = self.bytes_at(length)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| "Invalid WASM name UTF-8".to_owned())
    }
}

/// Decode the little-endian f32 bits carried by an f32.const.
pub fn f32_bits(bytes: &[u8; 4]) -> u32 {
    u32::from_le_bytes(*bytes)
}

/// Decode the little-endian f64 bits carried by an f64.const.
pub fn f64_bits(bytes: &[u8; 8]) -> u64 {
    u64::from_le_bytes(*bytes)
}