//! Bit readers for the RFC 8878 bitstreams.
//!
//! Three kinds of bit-packed data appear in a Zstandard frame and each has its
//! own order. The FSE table description is a forward bitstream: it starts at
//! the least significant bit of the first byte and moves up. The Huffman
//! weight stream and the sequence bitstream are reverse bitstreams: they start
//! at the most significant bit of the last byte and move down, and they are
//! terminated by a final set bit that marks the end of the stream.

/// A forward bitstream over a byte slice, least significant bit first.
pub(super) struct ForwardBits<'a> {
    data: &'a [u8],
    bit: usize,
}

impl<'a> ForwardBits<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data, bit: 0 }
    }

    /// Read `count` bits, least significant bit first.
    pub(super) fn read(&mut self, count: u8) -> Result<usize, String> {
        if count > usize::BITS as u8
            || self
                .bit
                .checked_add(count as usize)
                .map(|end| end > self.data.len().saturating_mul(8))
                .unwrap_or(true)
        {
            return Err("Zstandard FSE description is truncated".into());
        }
        let mut value = 0usize;
        for index in 0..count as usize {
            value |= (((self.data[self.bit / 8] >> (self.bit & 7)) & 1) as usize) << index;
            self.bit += 1;
        }
        Ok(value)
    }

    /// Give back `count` bits that were read but turned out to belong to the
    /// next field. The FSE table description uses a short form for small
    /// probability values that is one bit shorter than the long form.
    pub(super) fn rewind(&mut self, count: u8) -> Result<(), String> {
        self.bit = self.bit.checked_sub(count as usize).ok_or("invalid Zstandard FSE bit rewind")?;
        Ok(())
    }

    /// The number of whole bytes the description has reached so far.
    pub(super) fn byte_len(&self) -> usize {
        self.bit.div_ceil(8)
    }
}

/// A reverse bitstream over a byte slice, most significant bit first.
pub(super) struct ReverseBits<'a> {
    data: &'a [u8],
    remaining: isize,
}

impl<'a> ReverseBits<'a> {
    /// Start a reverse bitstream. The last byte must carry the end marker: a
    /// set bit with every bit below it clear.
    pub(super) fn new(data: &'a [u8]) -> Result<Self, String> {
        let last = *data.last().ok_or("Zstandard bitstream is empty")?;
        if last == 0 {
            return Err("Zstandard bitstream has no end marker".into());
        }
        let marker = 7usize - last.leading_zeros() as usize;
        let remaining = (data.len() - 1)
            .checked_mul(8)
            .and_then(|count| count.checked_add(marker))
            .ok_or("Zstandard bitstream size overflows")?;
        Ok(Self {
            data,
            remaining: isize::try_from(remaining).map_err(|_| "Zstandard bitstream size overflows")?,
        })
    }

    /// Bits still available in the stream.
    pub(super) fn remaining(&self) -> isize {
        self.remaining
    }

    /// Read `count` bits. Reading past the end of the stream is an error.
    pub(super) fn read(&mut self, count: u8) -> Result<usize, String> {
        if count as isize > self.remaining {
            return Err("Zstandard reverse bitstream is truncated".into());
        }
        let mut value = 0usize;
        for _ in 0..count as usize {
            let bit_at = (self.remaining - 1) as usize;
            value = (value << 1) | (((self.data[bit_at / 8] >> (bit_at & 7)) & 1) as usize);
            self.remaining -= 1;
        }
        Ok(value)
    }

    /// Read `count` bits, padding with zeros past the end of the stream. The
    /// Huffman and FSE decoders read the last state of a stream, which may
    /// need bits the encoder did not write.
    pub(super) fn read_padded(&mut self, count: u8) -> Result<usize, String> {
        if count as isize <= self.remaining {
            return self.read(count);
        }
        let mut value = 0usize;
        for _ in 0..count {
            value <<= 1;
            if self.remaining > 0 {
                let bit_at = (self.remaining - 1) as usize;
                value |= ((self.data[bit_at / 8] >> (bit_at & 7)) & 1) as usize;
            }
            self.remaining -= 1;
        }
        Ok(value)
    }
}
