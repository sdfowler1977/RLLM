//! RFC 7932 Brotli stream decoder.

include!("codec_brotli_data.rs");

struct Bits<'a> {
    data: &'a [u8],
    bit: usize,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self { Self { data, bit: 0 } }

    fn read(&mut self, count: usize) -> Result<u32, String> {
        if count > 24 || self.bit.checked_add(count).is_none_or(|end| end > self.data.len().saturating_mul(8)) {
            return Err("Brotli stream is truncated".into());
        }
        let mut value = 0u32;
        for shift in 0..count {
            value |= u32::from((self.data[self.bit >> 3] >> (self.bit & 7)) & 1) << shift;
            self.bit += 1;
        }
        Ok(value)
    }

    fn align_zero(&mut self) -> Result<(), String> {
        while self.bit & 7 != 0 {
            if self.read(1)? != 0 { return Err("Brotli alignment bits are nonzero".into()); }
        }
        Ok(())
    }

    fn align_skip(&mut self) { self.bit = self.bit.div_ceil(8) * 8; }

    fn aligned_bytes(&mut self, count: usize) -> Result<&'a [u8], String> {
        if self.bit & 7 != 0 { return Err("Brotli byte read is not aligned".into()); }
        let start = self.bit >> 3;
        let end = start.checked_add(count).ok_or("Brotli byte range overflows")?;
        let bytes = self.data.get(start..end).ok_or("Brotli meta-block is truncated")?;
        self.bit = end.checked_mul(8).ok_or("Brotli bit cursor overflows")?;
        Ok(bytes)
    }

    fn finish(&mut self) -> Result<(), String> {
        let end = self.bit.div_ceil(8);
        if end != self.data.len() { return Err("Brotli stream has trailing bytes".into()); }
        while self.bit < end * 8 {
            if self.read(1)? != 0 { return Err("Brotli final padding is nonzero".into()); }
        }
        Ok(())
    }
}

fn window_bits(input: &mut Bits<'_>) -> Result<u32, String> {
    if input.read(1)? == 0 { return Ok(16); }
    let short = input.read(3)? as usize;
    if short != 0 { return Ok(17 + short as u32); }
    let long = 1 | (input.read(3)? << 4);
    match long {
        1 => Ok(17),
        33 => Ok(10),
        49 => Ok(11),
        65 => Ok(12),
        81 => Ok(13),
        97 => Ok(14),
        113 => Ok(15),
        _ => Err("Brotli window size code is invalid".into()),
    }
}

fn append_limited(output: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<(), String> {
    let end = output.len().checked_add(bytes.len()).ok_or("Brotli output size overflows")?;
    if end > limit { return Err("Brotli output exceeds its decoded-byte ceiling".into()); }
    output.extend_from_slice(bytes);
    Ok(())
}

pub(super) fn decode(encoded: &[u8], expected: Option<usize>, limit: usize) -> Result<Vec<u8>, String> {
    if expected.is_some_and(|size| size > limit) { return Err("Brotli output exceeds its decoded-byte ceiling".into()); }
    let mut input = Bits::new(encoded);
    let window = window_bits(&mut input)?;
    if !(10..=24).contains(&window) { return Err("Brotli window size is outside the format range".into()); }
    let mut output = Vec::new();
    let window_size = (1usize << window).checked_sub(16).ok_or("Brotli window size is invalid")?;
    let mut last_distances = [4usize, 11, 15, 16];
    loop {
        let is_last = input.read(1)? != 0;
        if is_last && input.read(1)? != 0 {
            input.finish()?;
            break;
        }
        let encoded_nibbles = input.read(2)? as usize;
        let nibbles = match encoded_nibbles { 0 => 4, 1 => 5, 2 => 6, _ => 0 };
        if nibbles == 0 {
            if input.read(1)? != 0 { return Err("Brotli empty meta-block reserved bit is set".into()); }
            let skip_bytes = input.read(2)? as usize;
            let skip_length = if skip_bytes == 0 { 0 } else {
                let raw = input.read(skip_bytes * 8)? as usize;
                if skip_bytes > 1 && raw >> (8 * (skip_bytes - 1)) == 0 { return Err("Brotli metadata length is not minimally encoded".into()); }
                raw.checked_add(1).ok_or("Brotli metadata length overflows")?
            };
            input.align_zero()?;
            let _ = input.aligned_bytes(skip_length)?;
            if is_last { input.finish()?; break; }
            continue;
        }
        let mut length_minus_one = 0usize;
        for nibble in 0..nibbles {
            length_minus_one |= (input.read(4)? as usize) << (nibble * 4);
        }
        if nibbles > 4 && length_minus_one >> ((nibbles - 1) * 4) == 0 {
            return Err("Brotli meta-block length is not minimally encoded".into());
        }
        let length = length_minus_one.checked_add(1).ok_or("Brotli meta-block length overflows")?;
        if !is_last {
            let uncompressed = input.read(1)? != 0;
            if uncompressed {
                input.align_skip();
                let bytes = input.aligned_bytes(length)?;
                append_limited(&mut output, bytes, limit)?;
                continue;
            }
        }
        decode_compressed_meta_block(&mut input, &mut output, length, window_size, limit, &mut last_distances)?;
        if is_last { input.finish()?; break; }
    }
    if expected.is_some_and(|size| output.len() != size) { return Err(format!("Brotli stream decoded to {} bytes, expected {}", output.len(), expected.unwrap())); }
    Ok(output)
}

#[derive(Clone)]
struct Huffman { codes: Vec<(u16, u8, u16)>, single: Option<u16>, max_bits: u8 }

impl Huffman {
    fn from_lengths(lengths: &[u8]) -> Result<Self, String> {
        let active = lengths.iter().filter(|&&length| length != 0).count();
        if active == 0 { return Err("Brotli Huffman tree has no symbols".into()); }
        if active == 1 {
            return Ok(Self { codes: Vec::new(), single: Some(lengths.iter().position(|&length| length != 0).unwrap() as u16), max_bits: 0 });
        }
        let maximum = lengths.iter().copied().max().unwrap_or(0);
        if maximum == 0 || maximum > 15 { return Err("Brotli Huffman code length is invalid".into()); }
        let mut counts = vec![0usize; maximum as usize + 1];
        for &length in lengths {
            if length > maximum { return Err("Brotli Huffman code length is invalid".into()); }
            if length > 0 { counts[length as usize] += 1; }
        }
        let mut left = 1isize;
        for (_, &count) in counts.iter().enumerate().skip(1) {
            left = (left << 1) - count as isize;
                if left < 0 { return Err("Brotli Huffman tree is oversubscribed".into()); }
        }
        if left != 0 { return Err("Brotli Huffman tree is incomplete".into()); }
        let mut next = vec![0u16; maximum as usize + 1];
        let mut code = 0u16;
        for length in 1..=maximum as usize {
            code = (code + counts[length - 1] as u16) << 1;
            next[length] = code;
        }
        let mut codes = Vec::with_capacity(active);
        for (symbol, &length) in lengths.iter().enumerate() {
            if length == 0 { continue; }
            let value = next[length as usize];
            next[length as usize] = value.checked_add(1).ok_or("Brotli Huffman code overflows")?;
            codes.push((value, length, symbol as u16));
        }
        Ok(Self { codes, single: None, max_bits: maximum })
    }

    fn read_symbol(&self, input: &mut Bits<'_>) -> Result<usize, String> {
        if let Some(symbol) = self.single { return Ok(symbol as usize); }
        let mut code = 0u16;
        for length in 1..=self.max_bits {
            code = (code << 1) | input.read(1)? as u16;
            if let Some(&(_, _, symbol)) = self.codes.iter().find(|&&(candidate, size, _)| size == length && candidate == code) {
                return Ok(symbol as usize);
            }
        }
        Err("Brotli stream contains an invalid Huffman code".into())
    }

    fn read(input: &mut Bits<'_>, alphabet: usize) -> Result<Self, String> {
        let hskip = input.read(2)? as usize;
        if hskip == 1 {
            let count = input.read(2)? as usize + 1;
            let alphabet_bits = (usize::BITS - (alphabet.saturating_sub(1)).leading_zeros()) as usize;
            let mut lengths = vec![0u8; alphabet];
            let mut seen = vec![false; alphabet];
            let mut symbols = Vec::with_capacity(count);
            for _ in 0..count {
                let symbol = input.read(alphabet_bits)? as usize;
                if symbol >= alphabet || seen[symbol] { return Err("Brotli simple Huffman symbol is invalid or repeated".into()); }
                seen[symbol] = true;
                symbols.push(symbol);
            }
            let code_lengths: Vec<u8> = match count {
                1 => vec![0],
                2 => vec![1, 1],
                3 => vec![1, 2, 2],
                4 if input.read(1)? == 0 => vec![2, 2, 2, 2],
                4 => vec![1, 2, 3, 3],
                _ => return Err("Brotli simple Huffman symbol count is invalid".into()),
            };
            if count == 1 { return Ok(Self { codes: Vec::new(), single: Some(symbols[0] as u16), max_bits: 0 }); }
            for (symbol, length) in symbols.into_iter().zip(code_lengths) { lengths[symbol] = length; }
            return Self::from_lengths(&lengths);
        }
        if !matches!(hskip, 0 | 2 | 3) { return Err("Brotli Huffman skip count is invalid".into()); }

        const ORDER: [usize; 18] = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let mut code_lengths = [0u8; 18];
        let mut at = if hskip == 0 { 0 } else { hskip };
        let mut space = 32i32;
        let mut nonzero = 0usize;
        while at < ORDER.len() {
            let code_length = read_code_length_code(input)?;
            code_lengths[ORDER[at]] = code_length;
            if code_length != 0 {
                space -= 32 >> code_length;
                nonzero += 1;
                if space <= 0 { break; }
            }
            at += 1;
        }
        if space != 0 && nonzero != 1 { return Err("Brotli code-length-code tree is incomplete".into()); }
        let code_tree = Self::from_lengths(&code_lengths)?;
        let mut lengths = Vec::with_capacity(alphabet);
        let mut previous = 8u8;
        let mut repeat = 0usize;
        let mut repeat_value = 0u8;
        let mut space = 32768i32;
        let mut last_symbol = None;
        while lengths.len() < alphabet && space > 0 {
            let symbol = code_tree.read_symbol(input)?;
            if symbol <= 15 {
                lengths.push(symbol as u8);
                if symbol != 0 {
                    previous = symbol as u8;
                    space -= 32768 >> symbol;
                }
                repeat = 0;
            } else if symbol == 16 || symbol == 17 {
                let width = if symbol == 16 { 2 } else { 3 };
                let value = if symbol == 16 { previous } else { 0 };
                if repeat_value != value { repeat = 0; repeat_value = value; }
                let old_repeat = repeat;
                if repeat > 0 { repeat = (repeat - 2).checked_shl(width as u32).ok_or("Brotli Huffman repeat count overflows")?; }
                repeat = repeat.checked_add(input.read(width)? as usize + 3).ok_or("Brotli Huffman repeat count overflows")?;
                let delta = repeat.checked_sub(old_repeat).ok_or("Brotli Huffman repeat count is invalid")?;
                if lengths.len().checked_add(delta).is_none_or(|end| end > alphabet) { return Err("Brotli Huffman code-length repeat exceeds its alphabet".into()); }
                lengths.extend(std::iter::repeat(value).take(delta));
                if value != 0 { space -= (delta as i32) << (15 - value); }
            } else {
                return Err("Brotli code-length symbol is invalid".into());
            }
            last_symbol = Some(symbol);
        }
        if space != 0 { return Err("Brotli Huffman code lengths do not fill their tree".into()); }
        if matches!(last_symbol, Some(0 | 17)) { return Err("Brotli code-length sequence has an invalid final symbol".into()); }
        lengths.resize(alphabet, 0);
        Self::from_lengths(&lengths)
    }
}

fn read_code_length_code(input: &mut Bits<'_>) -> Result<u8, String> {
    let mut value = 0u8;
    for length in 1..=4 {
        value |= (input.read(1)? as u8) << (length - 1);
        let symbol = match (length, value) {
            (2, 0b00) => Some(0), (4, 0b0111) => Some(1), (3, 0b011) => Some(2),
            (2, 0b10) => Some(3), (2, 0b01) => Some(4), (4, 0b1111) => Some(5), _ => None,
        };
        if let Some(symbol) = symbol { return Ok(symbol as u8); }
    }
    Err("Brotli code-length-code symbol is invalid".into())
}

fn read_varlen(input: &mut Bits<'_>) -> Result<usize, String> {
    if input.read(1)? == 0 { return Ok(1); }
    let mut pattern = 1usize;
    for index in 1..4 { pattern |= (input.read(1)? as usize) << index; }
    let (base, extra): (usize, usize) = match pattern { 1 => (2, 0), 3 => (3, 1), 5 => (5, 2), 7 => (9, 3), 9 => (17, 4), 11 => (33, 5), 13 => (65, 6), 15 => (129, 7), _ => return Err("Brotli variable-length integer is invalid".into()) };
    base.checked_add(input.read(extra)? as usize).ok_or_else(|| "Brotli variable-length integer overflows".into())
}

fn decode_block_count(input: &mut Bits<'_>, tree: &Huffman) -> Result<usize, String> {
    const BASE: [usize; 26] = [1,5,9,13,17,25,33,41,49,65,81,97,113,145,177,209,241,305,369,497,753,1265,2289,4337,8433,16625];
    const EXTRA: [usize; 26] = [2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,6,6,7,8,9,10,11,12,13,24];
    let code = tree.read_symbol(input)?;
    if code >= BASE.len() { return Err("Brotli block count code is out of range".into()); }
    BASE[code].checked_add(input.read(EXTRA[code])? as usize).ok_or_else(|| "Brotli block count overflows".into())
}

struct BlockCategory { count: usize, current: usize, previous: usize, remaining: usize, type_tree: Option<Huffman>, count_tree: Option<Huffman> }
impl BlockCategory {
    fn read(input: &mut Bits<'_>, count: usize) -> Result<Self, String> {
        if count == 0 || count > 256 { return Err("Brotli block type count is invalid".into()); }
        if count == 1 { return Ok(Self { count, current: 0, previous: 1, remaining: 1 << 24, type_tree: None, count_tree: None }); }
        let type_tree = Huffman::read(input, count + 2).map_err(|error| format!("Brotli block-type tree: {error}"))?;
        let count_tree = Huffman::read(input, 26).map_err(|error| format!("Brotli block-count tree: {error}"))?;
        let remaining = decode_block_count(input, &count_tree)?;
        Ok(Self { count, current: 0, previous: 1, remaining, type_tree: Some(type_tree), count_tree: Some(count_tree) })
    }

    fn take(&mut self, input: &mut Bits<'_>) -> Result<usize, String> {
        if self.remaining == 0 {
            let symbol = self.type_tree.as_ref().ok_or("Brotli block type tree is missing")?.read_symbol(input)?;
            let next = match symbol {
                0 => self.previous,
                1 => (self.current + 1) % self.count,
                value if value >= 2 && value < self.count + 2 => value - 2,
                _ => return Err("Brotli block type code is out of range".into()),
            };
            self.previous = self.current;
            self.current = next;
            self.remaining = decode_block_count(input, self.count_tree.as_ref().ok_or("Brotli block count tree is missing")?)?;
        }
        if self.remaining == 0 { return Err("Brotli block count is zero".into()); }
        self.remaining -= 1;
        Ok(self.current)
    }
}

fn decode_context_map(input: &mut Bits<'_>, size: usize, trees: usize) -> Result<Vec<u8>, String> {
    let rle_max = if input.read(1)? == 0 { 0 } else { input.read(4)? as usize + 1 };
    if rle_max > 16 || trees + rle_max > 272 { return Err("Brotli context-map alphabet is out of range".into()); }
    let tree = Huffman::read(input, trees + rle_max).map_err(|error| format!("Brotli context-map tree: {error}"))?;
    let mut result = Vec::with_capacity(size);
    while result.len() < size {
        let symbol = tree.read_symbol(input)?;
        if symbol > rle_max {
            let value = symbol - rle_max;
            if value >= trees { return Err("Brotli context-map tree index is out of range".into()); }
            result.push(value as u8);
        } else if symbol == 0 {
            result.push(0);
        } else {
            let run = (1usize << symbol).checked_add(input.read(symbol as usize)? as usize).ok_or("Brotli context-map run overflows")?;
            if result.len().checked_add(run).is_none_or(|end| end > size) { return Err("Brotli context-map zero run exceeds its size".into()); }
            result.resize(result.len() + run, 0);
        }
    }
    if input.read(1)? != 0 {
        let mut mtf: Vec<u8> = (0..=255).collect();
        for value in &mut result {
            let index = *value as usize;
            let decoded = *mtf.get(index).ok_or("Brotli context-map MTF index is invalid")?;
            *value = decoded;
            for position in (1..=index).rev() { mtf[position] = mtf[position - 1]; }
            mtf[0] = decoded;
        }
    }
    if result.iter().any(|&value| value as usize >= trees) { return Err("Brotli context map references an absent prefix tree".into()); }
    let mut seen = vec![false; trees];
    for &value in &result { seen[value as usize] = true; }
    if seen.iter().any(|&present| !present) { return Err("Brotli context-map tree indexes are not dense".into()); }
    Ok(result)
}

fn decode_compressed_meta_block(input: &mut Bits<'_>, output: &mut Vec<u8>, length: usize, window: usize, limit: usize, last_distances: &mut [usize; 4]) -> Result<(), String> {
    let literal_types = read_varlen(input)?;
    let mut literals = BlockCategory::read(input, literal_types)?;
    let command_types = read_varlen(input)?;
    let mut commands = BlockCategory::read(input, command_types)?;
    let distance_types = read_varlen(input)?;
    let mut distances = BlockCategory::read(input, distance_types)?;
    let postfix = input.read(2)? as usize;
    let direct = (input.read(4)? as usize) << postfix;
    let distance_alphabet = 16 + direct + (48 << postfix);
    let mut modes = Vec::with_capacity(literal_types);
    for _ in 0..literal_types { modes.push(input.read(2)? as u8); }
    let literal_trees = read_varlen(input)?;
    let literal_map = if literal_trees >= 2 { decode_context_map(input, 64 * literal_types, literal_trees)? } else { vec![0; 64 * literal_types] };
    let distance_trees = read_varlen(input)?;
    let distance_map = if distance_trees >= 2 { decode_context_map(input, 4 * distance_types, distance_trees)? } else { vec![0; 4 * distance_types] };
    let mut literal_codes = Vec::with_capacity(literal_trees);
    for _ in 0..literal_trees { literal_codes.push(Huffman::read(input, 256).map_err(|error| format!("Brotli literal tree: {error}"))?); }
    let mut command_codes = Vec::with_capacity(command_types);
    for _ in 0..command_types { command_codes.push(Huffman::read(input, 704).map_err(|error| format!("Brotli command tree: {error}"))?); }
    let mut distance_codes = Vec::with_capacity(distance_trees);
    for _ in 0..distance_trees { distance_codes.push(Huffman::read(input, distance_alphabet).map_err(|error| format!("Brotli distance tree: {error}"))?); }
    let start = output.len();
    const INSERT_BASE: [usize; 24] = [0,1,2,3,4,5,6,8,10,14,18,26,34,50,66,98,130,194,322,578,1090,2114,6210,22594];
    const INSERT_EXTRA: [u8; 24] = [0,0,0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,7,8,9,10,12,14,24];
    const COPY_BASE: [usize; 24] = [2,3,4,5,6,7,8,9,10,12,14,18,22,30,38,54,70,102,134,198,326,582,1094,2118];
    const COPY_EXTRA: [u8; 24] = [0,0,0,0,0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,7,8,9,10,24];
    const COMBO: [(usize, usize); 11] = [(0,0),(0,8),(0,0),(0,8),(8,0),(8,8),(0,16),(16,0),(8,16),(16,8),(16,16)];
    let mut produced = 0usize;
    while produced < length {
        let command_type = commands.take(input)?;
        let code = command_codes.get(command_type).ok_or("Brotli command tree index is invalid")?.read_symbol(input)?;
        let group = code / 64;
        let &(insert_group, copy_group) = COMBO.get(group).ok_or("Brotli insert-and-copy length code is out of range")?;
        let insert_code = insert_group + ((code >> 3) & 7);
        let copy_code = copy_group + (code & 7);
        if insert_code >= INSERT_BASE.len() || copy_code >= COPY_BASE.len() { return Err("Brotli insert-and-copy subcode is out of range".into()); }
        let insert_length = INSERT_BASE[insert_code].checked_add(input.read(INSERT_EXTRA[insert_code] as usize)? as usize).ok_or("Brotli insert length overflows")?;
        let copy_length = COPY_BASE[copy_code].checked_add(input.read(COPY_EXTRA[copy_code] as usize)? as usize).ok_or("Brotli copy length overflows")?;
        if produced.checked_add(insert_length).is_none_or(|end| end > length) { return Err("Brotli insert length exceeds its meta-block".into()); }
        for _ in 0..insert_length {
            let block_type = literals.take(input)?;
            let p1 = output.last().copied().unwrap_or(0) as usize;
            let p2 = if output.len() < 2 { 0 } else { output[output.len() - 2] as usize };
            let context = match modes[block_type] {
                0 => p1 & 63,
                1 => p1 >> 2,
                2 => BROTLI_LUT0[p1] as usize | BROTLI_LUT1[p2] as usize,
                3 => ((BROTLI_LUT2[p1] as usize) << 3) | BROTLI_LUT2[p2] as usize,
                _ => return Err("Brotli literal context mode is invalid".into()),
            };
            let tree_index = literal_map[64 * block_type + context] as usize;
            let symbol = literal_codes.get(tree_index).ok_or("Brotli literal context-map index is invalid")?.read_symbol(input)?;
            append_limited(output, &[symbol as u8], limit)?;
            produced += 1;
        }
        if produced == length { break; }
        let distance_code = if code < 128 { 0 } else {
            let context = match copy_length { 2 => 0, 3 => 1, 4 => 2, _ => 3 };
            let block_type = distances.take(input)?;
            let tree_index = distance_map[4 * block_type + context] as usize;
            distance_codes.get(tree_index).ok_or("Brotli distance context-map index is invalid")?.read_symbol(input)?
        };
        let backward = decode_distance(distance_code, input, postfix, direct, last_distances)?;
        let available = output.len().min(window);
        if backward <= available {
            if distance_code != 0 { push_distance(last_distances, backward); }
            if produced.checked_add(copy_length).is_none_or(|end| end > length) { return Err("Brotli copy length exceeds its meta-block".into()); }
            for _ in 0..copy_length {
                let at = output.len().checked_sub(backward).ok_or("Brotli backward distance is invalid")?;
                let byte = *output.get(at).ok_or("Brotli backward reference precedes the stream")?;
                append_limited(output, &[byte], limit)?;
                produced += 1;
            }
        } else {
            let word = dictionary_word(backward, available, copy_length)?;
            if produced.checked_add(word.len()).is_none_or(|end| end > length) { return Err("Brotli dictionary word exceeds its meta-block".into()); }
            append_limited(output, &word, limit)?;
            produced += word.len();
        }
    }
    if produced != length || output.len() - start != length { return Err("Brotli compressed meta-block decoded to an unexpected size".into()); }
    Ok(())
}

fn push_distance(distances: &mut [usize; 4], distance: usize) {
    distances.copy_within(0..3, 1);
    distances[0] = distance;
}

fn decode_distance(code: usize, input: &mut Bits<'_>, postfix: usize, direct: usize, last: &[usize; 4]) -> Result<usize, String> {
    if code < 16 {
        const SLOT: [usize; 16] = [0,1,2,3,0,0,0,0,0,0,1,1,1,1,1,1];
        const DELTA: [isize; 16] = [0,0,0,0,-1,1,-2,2,-3,3,-1,1,-2,2,-3,3];
        let base = last[SLOT[code]] as isize;
        let distance = base.checked_add(DELTA[code]).ok_or("Brotli short distance overflows")?;
        if distance <= 0 { return Err("Brotli short distance is zero or negative".into()); }
        return Ok(distance as usize);
    }
    if code < 16 + direct { return Ok(code - 15); }
    let value = code - direct - 16;
    let bits = 1 + (value >> (postfix + 1));
    if bits > 24 { return Err("Brotli distance extra-bit count exceeds 24".into()); }
    let hcode = value >> postfix;
    let lcode = value & ((1 << postfix) - 1);
    let offset = ((2 + (hcode & 1)) << bits) - 4;
    offset.checked_add(input.read(bits)? as usize).and_then(|n| n.checked_shl(postfix as u32)).and_then(|n| n.checked_add(lcode + direct + 1)).ok_or_else(|| "Brotli distance overflows".into())
}

const DICTIONARY_BITS: [u8; 25] = [0,0,0,0,10,10,11,11,10,10,10,10,10,9,9,8,7,7,8,7,7,6,6,5,5];
fn dictionary_word(distance: usize, available: usize, length: usize) -> Result<Vec<u8>, String> {
    if !(4..=24).contains(&length) { return Err("Brotli static dictionary reference has an invalid copy length".into()); }
    let word_id = distance.checked_sub(available.checked_add(1).ok_or("Brotli dictionary distance overflows")?).ok_or("Brotli dictionary distance is invalid")?;
    let bits = DICTIONARY_BITS[length] as usize;
    let words = 1usize << bits;
    let index = word_id & (words - 1);
    let transform_id = word_id >> bits;
    if transform_id > 120 { return Err("Brotli static dictionary transform index is invalid".into()); }
    let mut offset = 0usize;
    for n in 4..length { offset = offset.checked_add(n.checked_mul(1usize << DICTIONARY_BITS[n]).ok_or("Brotli dictionary offset overflows")?).ok_or("Brotli dictionary offset overflows")?; }
    offset = offset.checked_add(index.checked_mul(length).ok_or("Brotli dictionary word offset overflows")?).ok_or("Brotli dictionary word offset overflows")?;
    let end = offset.checked_add(length).ok_or("Brotli dictionary word extent overflows")?;
    let source = BROTLI_DICTIONARY.get(offset..end).ok_or("Brotli dictionary word is outside the dictionary")?;
    let (prefix, operation, suffix) = dictionary_transform(transform_id)?;
    let mut word = source.to_vec();
    match operation {
        0 => {},
        1 => ferment(&mut word, false),
        2 => ferment(&mut word, true),
        3..=11 => { let count = operation as usize - 2; if count >= word.len() { word.clear(); } else { word.drain(..count); } },
        12..=20 => { let count = operation as usize - 11; if count >= word.len() { word.clear(); } else { word.truncate(word.len() - count); } },
        _ => return Err("Brotli dictionary transform operation is invalid".into()),
    }
    let mut transformed = Vec::with_capacity(prefix.len() + word.len() + suffix.len());
    transformed.extend_from_slice(prefix); transformed.extend_from_slice(&word); transformed.extend_from_slice(suffix);
    Ok(transformed)
}

fn dictionary_transform(id: usize) -> Result<(&'static [u8], u8, &'static [u8]), String> {
    let mut at = 0usize;
    for current in 0..=id {
        let prefix_start = at;
        while BROTLI_TRANSFORMS.get(at).copied().ok_or("Brotli transform table is truncated")? != 0 { at += 1; }
        let prefix_end = at; at += 1;
        let operation = *BROTLI_TRANSFORMS.get(at).ok_or("Brotli transform table is truncated")?; at += 1;
        let suffix_start = at;
        while BROTLI_TRANSFORMS.get(at).copied().ok_or("Brotli transform table is truncated")? != 0 { at += 1; }
        let suffix_end = at; at += 1;
        if current == id { return Ok((&BROTLI_TRANSFORMS[prefix_start..prefix_end], operation, &BROTLI_TRANSFORMS[suffix_start..suffix_end])); }
    }
    Err("Brotli transform index is out of range".into())
}

fn ferment(word: &mut [u8], all: bool) {
    let mut at = 0usize;
    while at < word.len() {
        let first = word[at];
        let step = if first < 192 {
            if (97..=122).contains(&first) { word[at] ^= 32; }
            1
        } else if first < 224 {
            if at + 1 < word.len() { word[at + 1] ^= 32; }
            2
        } else {
            if at + 2 < word.len() { word[at + 2] ^= 5; }
            3
        };
        if !all { break; }
        at += step;
    }
}
