//! Native BZip2 stream decoder.

struct Bits<'a> {
    data: &'a [u8],
    bit: usize,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self { Self { data, bit: 0 } }

    fn read(&mut self, count: usize) -> Result<u32, String> {
        if count > 32 || self.bit.checked_add(count).is_none_or(|end| end > self.data.len().saturating_mul(8)) {
            return Err("BZip2 bitstream is truncated".into());
        }
        let mut value = 0u32;
        for _ in 0..count {
            value = (value << 1) | u32::from((self.data[self.bit >> 3] >> (7 - (self.bit & 7))) & 1);
            self.bit += 1;
        }
        Ok(value)
    }

    fn finish_stream(&self) -> Result<usize, String> {
        let end = self.bit.div_ceil(8);
        if end > self.data.len() { return Err("BZip2 stream extent is invalid".into()); }
        for bit in self.bit..end * 8 {
            if (self.data[bit >> 3] >> (7 - (bit & 7))) & 1 != 0 { return Err("BZip2 stream padding is nonzero".into()); }
        }
        Ok(end)
    }
}

struct Huffman {
    counts: Vec<u32>,
    first_code: Vec<u32>,
    first_symbol: Vec<usize>,
    symbols: Vec<usize>,
    maximum: usize,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self, String> {
        let maximum = lengths.iter().copied().max().unwrap_or(0) as usize;
        let minimum = lengths.iter().copied().filter(|length| *length != 0).min().unwrap_or(0) as usize;
        if minimum == 0 || maximum > 20 { return Err("BZip2 Huffman code lengths are invalid".into()); }
        let mut counts = vec![0u32; maximum + 1];
        for &length in lengths {
            if length as usize > maximum { return Err("BZip2 Huffman code length is invalid".into()); }
            if length != 0 { counts[length as usize] += 1; }
        }
        let mut symbols: Vec<usize> = (0..lengths.len()).filter(|&symbol| lengths[symbol] != 0).collect();
        symbols.sort_by_key(|&symbol| (lengths[symbol], symbol));
        let mut first_code = vec![0u32; maximum + 1];
        let mut first_symbol = vec![0usize; maximum + 1];
        let mut code = 0u32;
        let mut index = 0usize;
        for length in 1..=maximum {
            first_code[length] = code;
            first_symbol[length] = index;
            let count = counts[length];
            if code.checked_add(count).is_none_or(|end| end > (1u32 << length)) {
                return Err("BZip2 Huffman tree is oversubscribed".into());
            }
            code = (code + count) << 1;
            index += count as usize;
        }
        Ok(Self { counts, first_code, first_symbol, symbols, maximum })
    }

    fn symbol(&self, input: &mut Bits<'_>) -> Result<usize, String> {
        let mut code = 0u32;
        for length in 1..=self.maximum {
            code = (code << 1) | input.read(1)?;
            let first = self.first_code[length];
            let count = self.counts[length];
            if code >= first && code - first < count {
                let index = self.first_symbol[length] + (code - first) as usize;
                return self.symbols.get(index).copied().ok_or_else(|| "BZip2 Huffman symbol is invalid".into());
            }
        }
        Err("BZip2 block contains an invalid Huffman code".into())
    }
}

const RANDOM_NUMBERS: [u16; 512] = [
    619, 720, 127, 481, 931, 816, 813, 233,
    566, 247, 985, 724, 205, 454, 863, 491,
    741, 242, 949, 214, 733, 859, 335, 708,
    621, 574, 73, 654, 730, 472, 419, 436,
    278, 496, 867, 210, 399, 680, 480, 51,
    878, 465, 811, 169, 869, 675, 611, 697,
    867, 561, 862, 687, 507, 283, 482, 129,
    807, 591, 733, 623, 150, 238, 59, 379,
    684, 877, 625, 169, 643, 105, 170, 607,
    520, 932, 727, 476, 693, 425, 174, 647,
    73, 122, 335, 530, 442, 853, 695, 249,
    445, 515, 909, 545, 703, 919, 874, 474,
    882, 500, 594, 612, 641, 801, 220, 162,
    819, 984, 589, 513, 495, 799, 161, 604,
    958, 533, 221, 400, 386, 867, 600, 782,
    382, 596, 414, 171, 516, 375, 682, 485,
    911, 276, 98, 553, 163, 354, 666, 933,
    424, 341, 533, 870, 227, 730, 475, 186,
    263, 647, 537, 686, 600, 224, 469, 68,
    770, 919, 190, 373, 294, 822, 808, 206,
    184, 943, 795, 384, 383, 461, 404, 758,
    839, 887, 715, 67, 618, 276, 204, 918,
    873, 777, 604, 560, 951, 160, 578, 722,
    79, 804, 96, 409, 713, 940, 652, 934,
    970, 447, 318, 353, 859, 672, 112, 785,
    645, 863, 803, 350, 139, 93, 354, 99,
    820, 908, 609, 772, 154, 274, 580, 184,
    79, 626, 630, 742, 653, 282, 762, 623,
    680, 81, 927, 626, 789, 125, 411, 521,
    938, 300, 821, 78, 343, 175, 128, 250,
    170, 774, 972, 275, 999, 639, 495, 78,
    352, 126, 857, 956, 358, 619, 580, 124,
    737, 594, 701, 612, 669, 112, 134, 694,
    363, 992, 809, 743, 168, 974, 944, 375,
    748, 52, 600, 747, 642, 182, 862, 81,
    344, 805, 988, 739, 511, 655, 814, 334,
    249, 515, 897, 955, 664, 981, 649, 113,
    974, 459, 893, 228, 433, 837, 553, 268,
    926, 240, 102, 654, 459, 51, 686, 754,
    806, 760, 493, 403, 415, 394, 687, 700,
    946, 670, 656, 610, 738, 392, 760, 799,
    887, 653, 978, 321, 576, 617, 626, 502,
    894, 679, 243, 440, 680, 879, 194, 572,
    640, 724, 926, 56, 204, 700, 707, 151,
    457, 449, 797, 195, 791, 558, 945, 679,
    297, 59, 87, 824, 713, 663, 412, 693,
    342, 606, 134, 108, 571, 364, 631, 212,
    174, 643, 304, 329, 343, 97, 430, 751,
    497, 314, 983, 374, 822, 928, 140, 206,
    73, 263, 980, 736, 876, 478, 430, 305,
    170, 514, 364, 692, 829, 82, 855, 953,
    676, 246, 369, 970, 294, 750, 807, 827,
    150, 790, 288, 923, 804, 378, 215, 828,
    592, 281, 565, 555, 710, 82, 896, 831,
    547, 261, 524, 462, 293, 465, 502, 56,
    661, 821, 976, 991, 658, 869, 905, 758,
    745, 193, 768, 550, 608, 933, 378, 286,
    215, 979, 792, 961, 61, 688, 793, 644,
    986, 403, 106, 366, 905, 644, 372, 567,
    466, 434, 645, 210, 389, 550, 919, 135,
    780, 773, 635, 389, 707, 100, 626, 958,
    165, 504, 920, 176, 193, 713, 857, 265,
    203, 50, 668, 108, 645, 990, 626, 197,
    510, 357, 358, 850, 858, 364, 936, 638,
];

fn block_crc(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte) << 24;
        for _ in 0..8 { crc = if crc & 0x8000_0000 != 0 { (crc << 1) ^ 0x04C1_1DB7 } else { crc << 1 }; }
    }
    !crc
}

fn block(input: &mut Bits<'_>, block_capacity: usize, output_limit: usize) -> Result<(Vec<u8>, u32), String> {
    let expected_crc = input.read(32)?;
    let randomized = input.read(1)? != 0;
    let original_pointer = input.read(24)? as usize;
    let mut in_use = [false; 256];
    let mut groups = [false; 16];
    for value in &mut groups { *value = input.read(1)? != 0; }
    for group in 0..16 {
        if groups[group] {
            for offset in 0..16 { in_use[group * 16 + offset] = input.read(1)? != 0; }
        }
    }
    let sequence: Vec<u8> = in_use.iter().enumerate().filter_map(|(byte, used)| used.then_some(byte as u8)).collect();
    if sequence.is_empty() { return Err("BZip2 block has no symbols".into()); }
    let alphabet = sequence.len() + 2;
    let group_count = input.read(3)? as usize;
    let selector_count = input.read(15)? as usize;
    if !(2..=6).contains(&group_count) || selector_count == 0 || selector_count > 32767 {
        return Err("BZip2 Huffman table dimensions are invalid".into());
    }
    let mut positions: Vec<usize> = (0..group_count).collect();
    let mut selectors = Vec::with_capacity(selector_count);
    for _ in 0..selector_count {
        let mut index = 0usize;
        while input.read(1)? != 0 {
            index += 1;
            if index >= group_count { return Err("BZip2 selector exceeds its table".into()); }
        }
        let selected = positions.remove(index);
        positions.insert(0, selected);
        selectors.push(selected);
    }
    let mut tables = Vec::with_capacity(group_count);
    for _ in 0..group_count {
        let mut length = input.read(5)? as i32;
        let mut lengths = vec![0u8; alphabet];
        for slot in &mut lengths {
            while input.read(1)? != 0 {
                length += if input.read(1)? == 0 { 1 } else { -1 };
                if !(1..=20).contains(&length) { return Err("BZip2 Huffman code length is invalid".into()); }
            }
            *slot = length as u8;
        }
        tables.push(Huffman::new(&lengths)?);
    }
    let mut selector_at = 0usize;
    let mut within_group = 0usize;
    let mut active_table = 0usize;
    let mut next_symbol = |input: &mut Bits<'_>| -> Result<usize, String> {
        if within_group == 0 {
            active_table = *selectors.get(selector_at).ok_or("BZip2 selector list is exhausted")?;
            selector_at += 1;
        }
        let symbol = tables[active_table].symbol(input)?;
        within_group = (within_group + 1) % 50;
        Ok(symbol)
    };
    let mut mtf: Vec<usize> = (0..sequence.len()).collect();
    let end_symbol = alphabet - 1;
    let mut transformed = Vec::with_capacity(block_capacity.min(64 * 1024));
    loop {
        let mut symbol = next_symbol(input)?;
        if symbol == end_symbol { break; }
        if symbol == 0 || symbol == 1 {
            let mut run = 0usize;
            let mut weight = 1usize;
            loop {
                run = run.checked_add(weight.checked_mul(if symbol == 0 { 1 } else { 2 }).ok_or("BZip2 run length overflows")?).ok_or("BZip2 run length overflows")?;
                if run > block_capacity { return Err("BZip2 block exceeds its declared block size".into()); }
                weight = weight.checked_mul(2).ok_or("BZip2 run length overflows")?;
                symbol = next_symbol(input)?;
                if symbol > 1 { break; }
            }
            let byte = *sequence.get(*mtf.first().ok_or("BZip2 move-to-front list is empty")?).ok_or("BZip2 run byte is invalid")?;
            if transformed.len().checked_add(run).is_none_or(|end| end > block_capacity) { return Err("BZip2 block exceeds its declared block size".into()); }
            transformed.extend(std::iter::repeat(byte).take(run));
        }
        if symbol == end_symbol { break; }
        let index = symbol.checked_sub(1).ok_or("BZip2 move-to-front symbol is invalid")?;
        let value = *mtf.get(index).ok_or("BZip2 move-to-front symbol is out of range")?;
        mtf.remove(index);
        mtf.insert(0, value);
        let byte = *sequence.get(value).ok_or("BZip2 decoded byte is invalid")?;
        if transformed.len() >= block_capacity { return Err("BZip2 block exceeds its declared block size".into()); }
        transformed.push(byte);
    }
    if transformed.is_empty() || original_pointer >= transformed.len() { return Err("BZip2 inverse transform pointer is invalid".into()); }
    let mut counts = [0usize; 256];
    for &byte in &transformed { counts[byte as usize] += 1; }
    let mut starts = [0usize; 257];
    for byte in 0..256 { starts[byte + 1] = starts[byte] + counts[byte]; }
    let mut next = starts[..256].to_vec();
    let mut links = vec![0usize; transformed.len()];
    for (index, &byte) in transformed.iter().enumerate() {
        let slot = &mut next[byte as usize];
        links[*slot] = index;
        *slot += 1;
    }
    let mut row = original_pointer;
    let mut rle = Vec::with_capacity(transformed.len());
    for _ in 0..transformed.len() {
        row = *links.get(row).ok_or("BZip2 inverse transform pointer is out of range")?;
        rle.push(transformed[row]);
    }
    if randomized {
        let mut remaining = 0usize;
        let mut table_index = 0usize;
        for byte in &mut rle {
            if remaining == 0 {
                remaining = usize::from(RANDOM_NUMBERS[table_index]);
                table_index = (table_index + 1) & 511;
            }
            remaining -= 1;
            if remaining == 1 { *byte ^= 1; }
        }
    }
    let mut decoded = Vec::with_capacity(rle.len());
    let mut cursor = 0usize;
    while cursor < rle.len() {
        let byte = rle[cursor];
        cursor += 1;
        if decoded.len() >= output_limit { return Err("BZip2 output exceeds its decoded-byte ceiling".into()); }
        decoded.push(byte);
        let mut repeated = 1usize;
        while repeated < 4 && cursor < rle.len() && rle[cursor] == byte {
            decoded.push(byte);
            cursor += 1;
            repeated += 1;
            if decoded.len() > output_limit { return Err("BZip2 output exceeds its decoded-byte ceiling".into()); }
        }
        if repeated == 4 {
            let extra = *rle.get(cursor).ok_or("BZip2 run-length count is missing")? as usize;
            cursor += 1;
            if decoded.len().checked_add(extra).is_none_or(|end| end > output_limit) { return Err("BZip2 output exceeds its decoded-byte ceiling".into()); }
            decoded.extend(std::iter::repeat(byte).take(extra));
        }
    }
    let actual_crc = block_crc(&decoded);
    if actual_crc != expected_crc { return Err("BZip2 block checksum does not match".into()); }
    Ok((decoded, actual_crc))
}

pub(super) fn decode(encoded: &[u8], expected: Option<usize>, limit: usize) -> Result<Vec<u8>, String> {
    if expected.is_some_and(|size| size > limit) { return Err("BZip2 output exceeds its decoded-byte ceiling".into()); }
    let output_limit = expected.unwrap_or(limit).min(limit);
    let mut output = Vec::new();
    let mut stream_start = 0usize;
    loop {
        if encoded.len().saturating_sub(stream_start) < 4 || &encoded[stream_start..stream_start + 3] != b"BZh" || !(b'1'..=b'9').contains(&encoded[stream_start + 3]) {
            return Err("BZip2 stream header is invalid or trailing data is not a complete stream".into());
        }
        let block_capacity = usize::from(encoded[stream_start + 3] - b'0') * 100_000;
        let mut input = Bits::new(&encoded[stream_start + 4..]);
        let mut combined_crc = 0u32;
        loop {
            let marker = (u64::from(input.read(32)?) << 16) | u64::from(input.read(16)?);
            if marker == 0x1772_4538_5090 {
                let declared = input.read(32)?;
                if declared != combined_crc { return Err("BZip2 combined checksum does not match".into()); }
                let consumed = input.finish_stream()?;
                stream_start = stream_start.checked_add(4).and_then(|start| start.checked_add(consumed)).ok_or("BZip2 stream extent overflows")?;
                break;
            }
            if marker != 0x3141_5926_5359 { return Err("BZip2 block marker is invalid".into()); }
            let remaining = output_limit.saturating_sub(output.len());
            let (decoded, crc) = block(&mut input, block_capacity, remaining)?;
            if output.len().checked_add(decoded.len()).is_none_or(|end| end > output_limit) { return Err("BZip2 output exceeds its decoded-byte ceiling".into()); }
            output.extend_from_slice(&decoded);
            combined_crc = combined_crc.rotate_left(1) ^ crc;
        }
        if stream_start == encoded.len() { break; }
    }
    if expected.is_some_and(|size| output.len() != size) { return Err("BZip2 output length differs from the declaration".into()); }
    Ok(output)
}
