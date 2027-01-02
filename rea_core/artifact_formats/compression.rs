//! Bounded DEFLATE decoders used by embedded artifact readers.
//!
//! This intentionally implements only the RFC 1951/1950 framing needed by
//! artifact members. It never allocates from an untrusted length without
//! checking the caller's decoded-byte ceiling first.

use std::fmt;

#[path = "codec_lzma.rs"] mod lzma_codec;
#[path = "codec_bzip2.rs"] mod bzip2_codec;
#[path = "codec_brotli.rs"] mod brotli_codec;
#[path = "codec_hash.rs"] mod hash_codec;

#[derive(Debug)]
struct DecodeError(String);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

struct BitReader<'a> {
    bytes: &'a [u8],
    bit: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self { Self { bytes, bit: 0 } }

    fn bits(&mut self, count: usize) -> Result<u32, DecodeError> {
        if count > 24 { return Err(DecodeError("invalid DEFLATE bit count".into())); }
        let end = self.bit.checked_add(count).ok_or_else(|| DecodeError("DEFLATE bit cursor overflow".into()))?;
        if end > self.bytes.len().saturating_mul(8) { return Err(DecodeError("truncated DEFLATE bitstream".into())); }
        let mut value = 0u32;
        for shift in 0..count {
            let byte = self.bytes[self.bit >> 3];
            value |= u32::from((byte >> (self.bit & 7)) & 1) << shift;
            self.bit += 1;
        }
        Ok(value)
    }

    fn align_byte(&mut self) {
        self.bit = self.bit.saturating_add(7) & !7;
    }

    fn byte_position(&self) -> usize { self.bit >> 3 }
}

struct Huffman {
    max_bits: usize,
    tables: Vec<Vec<i16>>,
}

impl Huffman {
    fn from_lengths(lengths: &[u8], label: &str) -> Result<Self, DecodeError> {
        let max_bits = lengths.iter().copied().max().unwrap_or(0) as usize;
        if max_bits == 0 || max_bits > 15 {
            return Err(DecodeError(format!("invalid {label} Huffman code lengths")));
        }
        let mut counts = [0i32; 16];
        for &length in lengths {
            if length > 15 { return Err(DecodeError(format!("invalid {label} Huffman code length"))); }
            if length != 0 { counts[length as usize] += 1; }
        }
        let mut remaining = 1i32;
        for bits in 1..=max_bits {
            remaining = (remaining << 1) - counts[bits];
            if remaining < 0 { return Err(DecodeError(format!("oversubscribed {label} Huffman tree"))); }
        }
        let mut next_code = [0u32; 16];
        let mut code = 0u32;
        for bits in 1..=max_bits {
            code = (code + counts[bits - 1] as u32) << 1;
            next_code[bits] = code;
        }
        let mut tables = vec![Vec::new(); max_bits + 1];
        for bits in 1..=max_bits { tables[bits] = vec![-1; 1usize << bits]; }
        for (symbol, &length) in lengths.iter().enumerate() {
            let bits = length as usize;
            if bits == 0 { continue; }
            let canonical = next_code[bits];
            next_code[bits] += 1;
            tables[bits][canonical as usize] = i16::try_from(symbol).map_err(|_| DecodeError("Huffman symbol is too large".into()))?;
        }
        Ok(Self { max_bits, tables })
    }

    fn symbol(&self, input: &mut BitReader<'_>) -> Result<usize, DecodeError> {
        // RFC 1951 packs Huffman codes most-significant bit first. Other
        // DEFLATE elements stay least-significant bit first in `bits`.
        let mut code = 0usize;
        for bits in 1..=self.max_bits {
            code = (code << 1) | input.bits(1)? as usize;
            let symbol = self.tables[bits][code];
            if symbol >= 0 { return Ok(symbol as usize); }
        }
        Err(DecodeError("invalid DEFLATE Huffman symbol".into()))
    }
}

fn fixed_trees() -> Result<(Huffman, Huffman), DecodeError> {
    let mut literals = vec![8u8; 288];
    literals[144..256].fill(9);
    literals[256..280].fill(7);
    literals[280..].fill(8);
    Ok((Huffman::from_lengths(&literals, "fixed literal")?, Huffman::from_lengths(&[5u8; 32], "fixed distance")?))
}

fn dynamic_trees(input: &mut BitReader<'_>) -> Result<(Huffman, Huffman), DecodeError> {
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let literal_count = input.bits(5)? as usize + 257;
    let distance_count = input.bits(5)? as usize + 1;
    let code_count = input.bits(4)? as usize + 4;
    if literal_count > 286 || distance_count > 32 { return Err(DecodeError("DEFLATE dynamic tree dimensions are out of range".into())); }
    let mut code_lengths = [0u8; 19];
    for &slot in &ORDER[..code_count] { code_lengths[slot] = input.bits(3)? as u8; }
    let code_tree = Huffman::from_lengths(&code_lengths, "code-length")?;
    let total = literal_count + distance_count;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        match code_tree.symbol(input)? {
            symbol @ 0..=15 => lengths.push(symbol as u8),
            16 => {
                let previous = *lengths.last().ok_or_else(|| DecodeError("DEFLATE repeat has no previous code length".into()))?;
                let count = input.bits(2)? as usize + 3;
                if lengths.len() + count > total { return Err(DecodeError("DEFLATE code-length repeat exceeds its table".into())); }
                lengths.extend(std::iter::repeat(previous).take(count));
            }
            17 => {
                let count = input.bits(3)? as usize + 3;
                if lengths.len() + count > total { return Err(DecodeError("DEFLATE zero repeat exceeds its table".into())); }
                lengths.extend(std::iter::repeat(0).take(count));
            }
            18 => {
                let count = input.bits(7)? as usize + 11;
                if lengths.len() + count > total { return Err(DecodeError("DEFLATE long zero repeat exceeds its table".into())); }
                lengths.extend(std::iter::repeat(0).take(count));
            }
            _ => return Err(DecodeError("invalid DEFLATE code-length symbol".into())),
        }
    }
    let literal = Huffman::from_lengths(&lengths[..literal_count], "literal/length")?;
    if lengths[256] == 0 { return Err(DecodeError("DEFLATE literal tree has no end-of-block code".into())); }
    let distance = Huffman::from_lengths(&lengths[literal_count..], "distance")?;
    Ok((literal, distance))
}

const LENGTH_BASE: [usize; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_EXTRA: [usize; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DISTANCE_BASE: [usize; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DISTANCE_EXTRA: [usize; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

fn emit_literal_block(input: &mut BitReader<'_>, output: &mut Vec<u8>, limit: usize) -> Result<(), DecodeError> {
    let length = input.bits(16)? as usize;
    let inverse = input.bits(16)? as u16;
    if (length as u16) != !inverse { return Err(DecodeError("DEFLATE stored block length complement is invalid".into())); }
    if output.len().checked_add(length).filter(|end| *end <= limit).is_none() { return Err(DecodeError("DEFLATE output exceeds the decoded-byte ceiling".into())); }
    for _ in 0..length { output.push(input.bits(8)? as u8); }
    Ok(())
}

fn inflate_codes(input: &mut BitReader<'_>, literal: &Huffman, distance: &Huffman, output: &mut Vec<u8>, limit: usize) -> Result<(), DecodeError> {
    loop {
        match literal.symbol(input)? {
            value @ 0..=255 => {
                if output.len() >= limit { return Err(DecodeError("DEFLATE output exceeds the decoded-byte ceiling".into())); }
                output.push(value as u8);
            }
            256 => return Ok(()),
            symbol @ 257..=285 => {
                let slot = symbol - 257;
                let length = LENGTH_BASE[slot] + input.bits(LENGTH_EXTRA[slot])? as usize;
                let distance_symbol = distance.symbol(input)?;
                if distance_symbol >= 30 { return Err(DecodeError("reserved DEFLATE distance code".into())); }
                let back = DISTANCE_BASE[distance_symbol] + input.bits(DISTANCE_EXTRA[distance_symbol])? as usize;
                if back == 0 || back > output.len() { return Err(DecodeError("DEFLATE distance points before the output".into())); }
                if output.len().checked_add(length).filter(|end| *end <= limit).is_none() { return Err(DecodeError("DEFLATE output exceeds the decoded-byte ceiling".into())); }
                for _ in 0..length {
                    let byte = output[output.len() - back];
                    output.push(byte);
                }
            }
            _ => return Err(DecodeError("reserved DEFLATE literal/length code".into())),
        }
    }
}

fn inflate_raw_inner(encoded: &[u8], expected: Option<usize>, limit: usize) -> Result<(Vec<u8>, usize), DecodeError> {
    if expected.is_some_and(|size| size > limit) { return Err(DecodeError("declared DEFLATE output exceeds the decoded-byte ceiling".into())); }
    let mut input = BitReader::new(encoded);
    let mut output = Vec::with_capacity(expected.unwrap_or(encoded.len().saturating_mul(2)).min(limit));
    loop {
        let final_block = input.bits(1)? != 0;
        match input.bits(2)? {
            0 => {
                input.align_byte();
                emit_literal_block(&mut input, &mut output, limit)?;
            }
            1 => {
                let (literal, distance) = fixed_trees()?;
                inflate_codes(&mut input, &literal, &distance, &mut output, limit)?;
            }
            2 => {
                let (literal, distance) = dynamic_trees(&mut input)?;
                inflate_codes(&mut input, &literal, &distance, &mut output, limit)?;
            }
            _ => return Err(DecodeError("reserved DEFLATE block type".into())),
        }
        if final_block { break; }
    }
    if let Some(size) = expected {
        if output.len() != size { return Err(DecodeError(format!("decoded DEFLATE member has {} bytes; its table declares {size}", output.len()))); }
    }
    Ok((output, input.bit.div_ceil(8)))
}

pub(super) fn inflate_raw(encoded: &[u8], expected: usize, limit: usize) -> Result<Vec<u8>, String> {
    inflate_raw_inner(encoded, Some(expected), limit).map(|(output, _)| output).map_err(|error| error.to_string())
}

pub(super) fn inflate_zlib(encoded: &[u8], expected: Option<usize>, limit: usize) -> Result<Vec<u8>, String> {
    if encoded.len() < 6 { return Err("truncated zlib stream".into()); }
    let cmf = encoded[0];
    let flg = encoded[1];
    if cmf & 0x0f != 8 || cmf >> 4 > 7 || (u16::from(cmf) * 256 + u16::from(flg)) % 31 != 0 || flg & 0x20 != 0 {
        return Err("invalid or unsupported zlib header".into());
    }
    let end = encoded.len() - 4;
    let (output, _) = inflate_raw_inner(&encoded[2..end], expected, limit).map_err(|error| error.to_string())?;
    let observed = u32::from_be_bytes(encoded[end..].try_into().map_err(|_| "truncated zlib Adler-32")?);
    let mut a = 1u32;
    let mut b = 0u32;
    for byte in &output {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    if observed != (b << 16 | a) { return Err("zlib Adler-32 does not match decoded bytes".into()); }
    Ok(output)
}

pub(super) fn zlib_wrapped(encoded: &[u8]) -> bool {
    encoded.get(..2).is_some_and(|head| head[0] & 0x0f == 8 && (u16::from(head[0]) * 256 + u16::from(head[1])) % 31 == 0)
}

pub(super) fn inflate_auto(encoded: &[u8], expected: usize, limit: usize) -> Result<Vec<u8>, String> {
    if zlib_wrapped(encoded) {
        inflate_zlib(encoded, Some(expected), limit)
    } else {
        inflate_raw(encoded, expected, limit)
    }
}

struct EfiBitReader<'a> {
    bytes: &'a [u8],
    cursor: usize,
    remaining: usize,
    bit_count: u16,
    bit_buffer: u32,
    sub_bit_buffer: u32,
}

impl<'a> EfiBitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        let mut reader = Self { bytes, cursor: 0, remaining: bytes.len(), bit_count: 0, bit_buffer: 0, sub_bit_buffer: 0 };
        reader.fill(32);
        reader
    }

    fn fill(&mut self, mut count: u16) {
        if count == 0 { return; }
        self.bit_buffer = ((u64::from(self.bit_buffer)) << count) as u32;
        while count > self.bit_count {
            count -= self.bit_count;
            self.bit_buffer |= ((u64::from(self.sub_bit_buffer)) << count) as u32;
            if self.remaining > 0 {
                self.sub_bit_buffer = u32::from(self.bytes[self.cursor]);
                self.cursor += 1;
                self.remaining -= 1;
                self.bit_count = 8;
            } else {
                self.sub_bit_buffer = 0;
                self.bit_count = 8;
            }
        }
        self.bit_count -= count;
        self.bit_buffer |= self.sub_bit_buffer >> self.bit_count;
    }

    fn bits(&mut self, count: u16) -> u32 {
        if count == 0 { return 0; }
        let value = self.bit_buffer >> (32 - count);
        self.fill(count);
        value
    }
}

struct EfiHuffman {
    tables: Vec<Vec<i16>>,
    max_bits: usize,
    constant: Option<usize>,
}

impl EfiHuffman {
    fn constant(symbol: usize) -> Self {
        Self { tables: vec![Vec::new()], max_bits: 0, constant: Some(symbol) }
    }

    fn from_lengths(lengths: &[u8], label: &str) -> Result<Self, String> {
        let max_bits = lengths.iter().copied().max().unwrap_or(0) as usize;
        if max_bits == 0 { return Ok(Self::constant(0)); }
        if max_bits > 16 { return Err(format!("UEFI {label} Huffman code exceeds 16 bits")); }
        let mut counts = [0i32; 17];
        for &length in lengths {
            if length > 16 { return Err(format!("UEFI {label} Huffman code length is invalid")); }
            if length != 0 { counts[length as usize] += 1; }
        }
        let mut remaining = 1i32;
        for bits in 1..=16 {
            remaining = (remaining << 1) - counts[bits];
            if remaining < 0 { return Err(format!("UEFI {label} Huffman tree is oversubscribed")); }
        }
        let mut next_code = [0u32; 17];
        let mut code = 0u32;
        for bits in 1..=16 {
            code = (code + counts[bits - 1] as u32) << 1;
            next_code[bits] = code;
        }
        let mut tables = vec![Vec::new(); max_bits + 1];
        for bits in 1..=max_bits { tables[bits] = vec![-1; 1usize << bits]; }
        for (symbol, &length) in lengths.iter().enumerate() {
            let bits = length as usize;
            if bits == 0 { continue; }
            let canonical = next_code[bits];
            next_code[bits] += 1;
            let slot = tables[bits].get_mut(canonical as usize)
                .ok_or_else(|| format!("UEFI {label} Huffman code is out of range"))?;
            if *slot != -1 { return Err(format!("UEFI {label} Huffman code is duplicated")); }
            *slot = i16::try_from(symbol).map_err(|_| format!("UEFI {label} Huffman symbol is out of range"))?;
        }
        Ok(Self { tables, max_bits, constant: None })
    }

    fn symbol(&self, input: &mut EfiBitReader<'_>) -> Result<usize, String> {
        if let Some(value) = self.constant { return Ok(value); }
        let mut code = 0usize;
        for bits in 1..=self.max_bits {
            code = (code << 1) | input.bits(1) as usize;
            if let Some(symbol) = self.tables[bits].get(code).copied().filter(|value| *value >= 0) {
                return Ok(symbol as usize);
            }
        }
        Err("UEFI compression stream contains an invalid Huffman code".into())
    }
}

struct EfiDecoder<'a> {
    input: EfiBitReader<'a>,
    block_remaining: usize,
    literal_huffman: Option<EfiHuffman>,
    position_huffman: Option<EfiHuffman>,
}

impl<'a> EfiDecoder<'a> {
    const NC: usize = 510;
    const NT: usize = 19;
    const MAX_NP: usize = 31;

    fn new(bytes: &'a [u8]) -> Self {
        Self { input: EfiBitReader::new(bytes), block_remaining: 0, literal_huffman: None, position_huffman: None }
    }

    fn read_position_lengths(&mut self, count: usize, width: u16, special: Option<usize>) -> Result<EfiHuffman, String> {
        let encoded_count = self.input.bits(width) as usize;
        if encoded_count == 0 {
            let symbol = self.input.bits(width) as usize;
            if symbol >= count { return Err("UEFI compression stream has an out-of-range constant Huffman symbol".into()); }
            return Ok(EfiHuffman::constant(symbol));
        }
        if encoded_count > count { return Err("UEFI compression stream has too many position Huffman lengths".into()); }
        let mut lengths = vec![0u8; count];
        let mut index = 0usize;
        while index < encoded_count {
            let mut length = (self.input.bit_buffer >> 29) as usize;
            if length == 7 {
                let mut mask = 1u32 << 28;
                while mask != 0 && self.input.bit_buffer & mask != 0 {
                    mask >>= 1;
                    length += 1;
                }
            }
            self.input.fill(if length < 7 { 3 } else { (length - 3) as u16 });
            if length > 16 { return Err("UEFI compression stream declares an invalid Huffman length".into()); }
            lengths[index] = length as u8;
            index += 1;
            if special == Some(index) {
                let run = self.input.bits(2) as usize;
                if index.checked_add(run).is_none_or(|end| end > count) {
                    return Err("UEFI compression stream position-length run exceeds its table".into());
                }
                index += run;
            }
        }
        EfiHuffman::from_lengths(&lengths, "position")
    }

    fn read_literal_lengths(&mut self, position_huffman: &EfiHuffman) -> Result<EfiHuffman, String> {
        let encoded_count = self.input.bits(9) as usize;
        if encoded_count == 0 {
            let symbol = self.input.bits(9) as usize;
            if symbol >= Self::NC { return Err("UEFI compression stream has an out-of-range constant literal symbol".into()); }
            return Ok(EfiHuffman::constant(symbol));
        }
        if encoded_count > Self::NC { return Err("UEFI compression stream has too many literal Huffman lengths".into()); }
        let mut lengths = vec![0u8; Self::NC];
        let mut index = 0usize;
        while index < encoded_count {
            let symbol = position_huffman.symbol(&mut self.input)?;
            if symbol <= 2 {
                let run = match symbol {
                    0 => 1,
                    1 => self.input.bits(4) as usize + 3,
                    _ => self.input.bits(9) as usize + 20,
                };
                if index.checked_add(run).is_none_or(|end| end > Self::NC) {
                    return Err("UEFI compression stream literal-length run exceeds its table".into());
                }
                index += run;
            } else {
                let length = symbol - 2;
                if length > 16 || index >= Self::NC { return Err("UEFI compression stream literal Huffman length is invalid".into()); }
                lengths[index] = length as u8;
                index += 1;
            }
        }
        EfiHuffman::from_lengths(&lengths, "literal")
    }

    fn begin_block(&mut self) -> Result<(), String> {
        self.block_remaining = self.input.bits(16) as usize;
        if self.block_remaining == 0 { return Err("UEFI compression stream declares an empty block".into()); }
        let position = self.read_position_lengths(Self::NT, 5, Some(3))?;
        let literal = self.read_literal_lengths(&position)?;
        let distance = self.read_position_lengths(Self::MAX_NP, 4, None)?;
        self.literal_huffman = Some(literal);
        self.position_huffman = Some(distance);
        Ok(())
    }

    fn next_symbol(&mut self) -> Result<usize, String> {
        if self.block_remaining == 0 { self.begin_block()?; }
        self.block_remaining -= 1;
        self.literal_huffman.as_ref().ok_or("UEFI literal Huffman table is missing")?.symbol(&mut self.input)
    }

    fn next_position(&mut self) -> Result<usize, String> {
        let symbol = self.position_huffman.as_ref().ok_or("UEFI position Huffman table is missing")?.symbol(&mut self.input)?;
        if symbol == 0 { return Ok(0); }
        if symbol > 31 { return Err("UEFI compression stream position is out of range".into()); }
        Ok((1usize << (symbol - 1)) + self.input.bits((symbol - 1) as u16) as usize)
    }
}

/// Decode an EFI_STANDARD_COMPRESSION payload, including its eight-byte
/// compressed-size/uncompressed-size header.
pub(super) fn decode_uefi_standard(encoded: &[u8], expected: usize, limit: usize) -> Result<Vec<u8>, String> {
    if expected > limit { return Err("UEFI section output exceeds the decoded-byte ceiling".into()); }
    if encoded.len() < 8 { return Err("UEFI standard-compression stream is truncated".into()); }
    let compressed = u32::from_le_bytes(encoded[..4].try_into().map_err(|_| "UEFI compressed-size header is truncated")?) as usize;
    let declared = u32::from_le_bytes(encoded[4..8].try_into().map_err(|_| "UEFI uncompressed-size header is truncated")?) as usize;
    if declared != expected { return Err(format!("UEFI compression section declares {expected} output bytes but the stream declares {declared}")); }
    let end = 8usize.checked_add(compressed).filter(|end| *end <= encoded.len())
        .ok_or("UEFI standard-compression stream exceeds its containing section")?;
    if expected == 0 {
        if compressed != 0 { return Err("UEFI empty output has a nonempty compressed stream".into()); }
        return Ok(Vec::new());
    }
    let mut decoder = EfiDecoder::new(&encoded[8..end]);
    let mut output = Vec::with_capacity(expected);
    while output.len() < expected {
        let symbol = decoder.next_symbol()?;
        if symbol < 256 {
            output.push(symbol as u8);
            continue;
        }
        if !(256..EfiDecoder::NC).contains(&symbol) {
            return Err("UEFI compression stream literal/length symbol is out of range".into());
        }
        let length = symbol - (256 - 3);
        let distance = decoder.next_position()?.checked_add(1).ok_or("UEFI match distance overflows")?;
        if distance > output.len() { return Err("UEFI compression stream match points before decoded output".into()); }
        let copy_length = length.min(expected - output.len());
        for _ in 0..copy_length {
            let byte = output[output.len() - distance];
            output.push(byte);
        }
    }
    Ok(output)
}

/// Decode Unity's five-byte LZMA property prefix and raw LZMA1 block stream.
pub(super) fn decode_unity_lzma(encoded: &[u8], expected: usize, limit: usize) -> Result<Vec<u8>, String> {
    lzma_codec::decode_unity(encoded, expected, limit)
}

/// Decode a raw LZMA1-alone stream and report how many input bytes the
/// decoder consumed. The firmware lane's UEFI reader uses this for
/// lzma-custom and lzmaf86 section payloads; the artifact lane owns the
/// single compiled copy of the decoder.
pub(crate) fn decode_alone(encoded: &[u8], limit: usize) -> Result<(Vec<u8>, usize), String> {
    lzma_codec::decode_alone(encoded, limit)
}

/// Decode an OTA operation whose protobuf declares Brotli compression.
pub(super) fn decode_brotli(encoded: &[u8], expected: usize, limit: usize) -> Result<Vec<u8>, String> {
    brotli_codec::decode(encoded, Some(expected), limit)
}

pub(super) fn decode_brotli_bounded(encoded: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    // The operation declares no output length. One pass learns the length the
    // stream produced. The exact-size reader then owns the bytes that are returned.
    let decoded = brotli_codec::decode(encoded, None, limit)?;
    let exact = decode_brotli(encoded, decoded.len(), limit)?;
    if exact != decoded {
        return Err("Brotli exact-size decode disagrees with the bounded decode".into());
    }
    Ok(exact)
}

pub(super) fn decode_bzip2(encoded: &[u8], expected: Option<usize>, limit: usize) -> Result<Vec<u8>, String> {
    bzip2_codec::decode(encoded, expected, limit)
}

pub(crate) fn decode_xz(encoded: &[u8], expected: Option<usize>, limit: usize) -> Result<Vec<u8>, String> {
    lzma_codec::decode_xz(encoded, expected, limit)
}

pub(super) fn decode_zstd(encoded: &[u8], expected: usize, limit: usize) -> Result<Vec<u8>, String> {
    decode_zstd_with_dictionary(encoded, expected, limit, None)
}

pub(super) fn decode_zstd_with_dictionary(
    encoded: &[u8], expected: usize, limit: usize, dictionary: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    decode_zstd_with_options(encoded, expected, limit, dictionary, crate::zstd_codec::WINDOW_LIMIT)
}

/// Decode a Zstandard frame that must produce exactly `expected` bytes.
///
/// `limit` is the caller's decoded-byte ceiling and `window_limit` is the
/// largest window the frame may declare. The frame may not produce fewer or
/// more bytes than it declares.
pub(super) fn decode_zstd_with_options(
    encoded: &[u8], expected: usize, limit: usize, dictionary: Option<&[u8]>, window_limit: usize,
) -> Result<Vec<u8>, String> {
    if expected > limit { return Err("Zstandard output exceeds its decoded-byte ceiling".into()); }
    let budget = crate::zstd_codec::Budget::new(expected).with_window(window_limit);
    crate::zstd_codec::decode_exact_with_dictionary(encoded, expected, budget, dictionary)
}

pub(super) fn md5_hex(bytes: &[u8]) -> Result<String, String> {
    hash_codec::md5_hex(bytes)
}

pub(super) fn decode_xz_allowance(encoded: &[u8], limit: usize, dict_max: u64) -> Result<Vec<u8>, String> {
    lzma_codec::decode_xz_allowance(encoded, limit, dict_max)
}

/// Decode a Zstandard frame that may produce fewer bytes than its ceiling.
pub(super) fn decode_zstd_bounded(encoded: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    if limit == 0 { return Err("Zstandard output exceeds its decoded-byte ceiling".into()); }
    crate::zstd_codec::decode_all(encoded, crate::zstd_codec::Budget::new(limit))
}

/// One or more RFC 1952 members. `limit` is the joined output ceiling.
/// `Err("too_large")` when inflation would pass it. Any other error is `Err("unreadable")`.
pub(super) fn gzip_decode_bounded(data: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    if data.len() < 10 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err("unreadable".into());
    }
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos + 10 <= data.len() && data[pos] == 0x1f && data[pos + 1] == 0x8b {
        if data[pos + 2] != 8 || data[pos + 3] & 0xe0 != 0 { return Err("unreadable".into()); }
        let flags = data[pos + 3];
        let member = pos;
        pos += 10;
        if flags & 4 != 0 {
            if pos + 2 > data.len() { return Err("unreadable".into()); }
            let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
            pos = pos.checked_add(2 + xlen).ok_or_else(|| "unreadable".to_string())?;
        }
        if flags & 8 != 0 {
            let end = data[pos..].iter().position(|byte| *byte == 0).ok_or_else(|| "unreadable".to_string())?;
            pos = pos.checked_add(end + 1).ok_or_else(|| "unreadable".to_string())?;
        }
        if flags & 16 != 0 {
            let end = data[pos..].iter().position(|byte| *byte == 0).ok_or_else(|| "unreadable".to_string())?;
            pos = pos.checked_add(end + 1).ok_or_else(|| "unreadable".to_string())?;
        }
        if flags & 2 != 0 {
            if pos + 2 > data.len() { return Err("unreadable".into()); }
            let stored = u16::from_le_bytes([data[pos], data[pos + 1]]);
            let expect = (gzip_crc32(&data[member..pos]) & 0xffff) as u16;
            if stored != expect { return Err("unreadable".into()); }
            pos += 2;
        }
        if pos > data.len() { return Err("unreadable".into()); }
        let (chunk, used) = inflate_raw_inner(&data[pos..], None, limit.saturating_sub(out.len())).map_err(|error| {
            if error.to_string().contains("ceiling") { "too_large".to_string() } else { "unreadable".to_string() }
        })?;
        pos = pos.checked_add(used).ok_or_else(|| "unreadable".to_string())?;
        if pos + 8 > data.len() { return Err("unreadable".into()); }
        let expect_crc = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        let expect_size = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap());
        if gzip_crc32(&chunk) != expect_crc || (chunk.len() as u32) != expect_size { return Err("unreadable".into()); }
        pos += 8;
        if out.len().checked_add(chunk.len()).is_none_or(|end| end > limit) { return Err("too_large".into()); }
        out.extend(chunk);
        if pos >= data.len() { break; }
        if data[pos] != 0x1f { return Err("unreadable".into()); }
    }
    if pos != data.len() { return Err("unreadable".into()); }
    Ok(out)
}

fn gzip_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}
