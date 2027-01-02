//! Native LZMA1/LZMA2 and XZ decoders shared by artifact and firmware readers.

const MAX_CODEC_MEMORY: usize = 512 * 1024 * 1024;

struct LzmaProps { lc: u32, lp: u32, pb: u32, dict: u32, size: Option<u64> }

fn split_props(props: u8) -> Option<(u32, u32, u32)> {
    if props >= 225 { return None; }
    let pb = u32::from(props) / 45;
    let rest = u32::from(props) % 45;
    let lp = rest / 9;
    let lc = rest % 9;
    if pb > 4 || lp > 4 || lc > 8 { None } else { Some((lc, lp, pb)) }
}

fn lzma_header(data: &[u8]) -> Option<LzmaProps> {
    if data.len() < 18 { return None; }
    let (lc, lp, pb) = split_props(data[0])?;
    let dict = u32::from_le_bytes(data[1..5].try_into().ok()?);
    if dict as usize > MAX_CODEC_MEMORY { return None; }
    let raw = u64::from_le_bytes(data[5..13].try_into().ok()?);
    let size = if raw == u64::MAX { None } else if raw <= MAX_CODEC_MEMORY as u64 { Some(raw) } else { return None };
    Some(LzmaProps { lc, lp, pb, dict: dict.max(4096), size })
}

fn lzma_alone_parts(data: &[u8], limit: usize, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize), String> {
    let header = lzma_header(data).ok_or("lzma header is invalid")?;
    let (out, used) = lzma_decode(&data[13..], header.lc, header.lp, header.pb, header.dict, header.size, limit, &[], tick)?;
    Ok((out, 13 + used))
}

struct RangeIn<'a> { data: &'a [u8], pos: usize, range: u32, code: u32 }

impl<'a> RangeIn<'a> {
    fn start(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < 5 { return Err("lzma initialization is truncated".into()); }
        let code = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
        Ok(Self { data, pos: 5, range: 0xFFFF_FFFF, code })
    }
    fn norm(&mut self) -> Result<(), String> {
        if self.range < 0x0100_0000 {
            let byte = *self.data.get(self.pos).ok_or("lzma stream ended early")?;
            self.pos += 1;
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(byte);
        }
        Ok(())
    }
    fn bit(&mut self, prob: &mut u16) -> Result<u32, String> {
        self.norm()?;
        let bound = (self.range >> 11) * u32::from(*prob);
        let bit = if self.code < bound {
            self.range = bound;
            *prob += (2048 - *prob) >> 5;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob -= *prob >> 5;
            1
        };
        Ok(bit)
    }
    fn direct(&mut self, n: u32) -> Result<u32, String> {
        let mut symbol = 0u32;
        for _ in 0..n {
            self.norm()?;
            self.range >>= 1;
            let bit = u32::from(self.code >= self.range);
            if bit == 1 { self.code -= self.range; }
            symbol = (symbol << 1) | bit;
        }
        Ok(symbol)
    }
}

fn bit_tree(rc: &mut RangeIn, probs: &mut [u16], bits: u32) -> Result<u32, String> {
    let mut m = 1u32;
    for _ in 0..bits {
        let bit = rc.bit(&mut probs[m as usize])?;
        m = (m << 1) | bit;
    }
    Ok(m - (1 << bits))
}

fn rev_tree(rc: &mut RangeIn, probs: &mut [u16], bits: u32) -> Result<u32, String> {
    let mut m = 1u32;
    let mut symbol = 0u32;
    for i in 0..bits {
        let bit = rc.bit(&mut probs[m as usize])?;
        m = (m << 1) | bit;
        symbol |= bit << i;
    }
    Ok(symbol)
}

fn rev_tree_at(rc: &mut RangeIn, probs: &mut [u16], bits: u32, base: isize) -> Result<u32, String> {
    let mut node = 1isize;
    let mut symbol = 0u32;
    for i in 0..bits {
        let at = base + node;
        if at < 0 || at as usize >= probs.len() {
            return Err("lzma distance probability is outside the table".into());
        }
        let bit = rc.bit(&mut probs[at as usize])?;
        node = (node << 1) | bit as isize;
        symbol |= bit << i;
    }
    Ok(symbol)
}

struct LzmaCoder {
    lc: u32,
    lp: u32,
    pb: u32,
    dict: u32,
    is_match: Vec<u16>,
    is_rep: Vec<u16>,
    is_rep_g0: Vec<u16>,
    is_rep_g1: Vec<u16>,
    is_rep_g2: Vec<u16>,
    is_rep0_long: Vec<u16>,
    pos_slot: Vec<u16>,
    spec: Vec<u16>,
    align: Vec<u16>,
    literal: Vec<u16>,
    choice: [u16; 2],
    choice2: [u16; 2],
    low: Vec<u16>,
    mid: Vec<u16>,
    high: Vec<u16>,
    state: usize,
    rep: [u32; 4],
}

impl LzmaCoder {
    fn new(lc: u32, lp: u32, pb: u32, dict: u32) -> Self {
        let mut coder = Self {
            lc,
            lp,
            pb,
            dict,
            is_match: Vec::new(),
            is_rep: Vec::new(),
            is_rep_g0: Vec::new(),
            is_rep_g1: Vec::new(),
            is_rep_g2: Vec::new(),
            is_rep0_long: Vec::new(),
            pos_slot: Vec::new(),
            spec: Vec::new(),
            align: Vec::new(),
            literal: Vec::new(),
            choice: [1024; 2],
            choice2: [1024; 2],
            low: Vec::new(),
            mid: Vec::new(),
            high: Vec::new(),
            state: 0,
            rep: [0; 4],
        };
        coder.reset();
        coder
    }

    fn reset(&mut self) {
        let pos_states = 1usize << self.pb;
        self.is_match = vec![1024u16; 12 * pos_states];
        self.is_rep = vec![1024u16; 12];
        self.is_rep_g0 = vec![1024u16; 12];
        self.is_rep_g1 = vec![1024u16; 12];
        self.is_rep_g2 = vec![1024u16; 12];
        self.is_rep0_long = vec![1024u16; 12 * pos_states];
        self.pos_slot = vec![1024u16; 4 * 64];
        self.spec = vec![1024u16; 128];
        self.align = vec![1024u16; 16];
        self.literal = vec![1024u16; 0x300usize << (self.lc + self.lp)];
        self.choice = [1024u16; 2];
        self.choice2 = [1024u16; 2];
        self.low = vec![1024u16; 2 * pos_states * 8];
        self.mid = vec![1024u16; 2 * pos_states * 8];
        self.high = vec![1024u16; 2 * 256];
        self.state = 0;
        self.rep = [0; 4];
    }
}

fn lzma_decode(data: &[u8], lc: u32, lp: u32, pb: u32, dict: u32, expect: Option<u64>, limit: usize, prefix: &[u8], tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize), String> {
    let mut coder = LzmaCoder::new(lc, lp, pb, dict);
    lzma_decode_with(&mut coder, data, expect, limit, prefix, tick)
}

fn lzma_decode_with(coder: &mut LzmaCoder, data: &[u8], expect: Option<u64>, limit: usize, prefix: &[u8], tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize), String> {
    let mut rc = RangeIn::start(data)?;
    let lc = coder.lc;
    let lp = coder.lp;
    let dict = coder.dict;
    let pos_states = 1usize << coder.pb;
    let LzmaCoder { is_match, is_rep, is_rep_g0, is_rep_g1, is_rep_g2, is_rep0_long, pos_slot, spec, align, literal, choice, choice2, low, mid, high, state, rep, .. } = coder;
    let mut out = prefix.to_vec();
    let floor = prefix.len();
    let produced = |len: usize| len.saturating_sub(floor);
    let over_budget = || if expect.is_none() { "lzma output stopped before the end marker".to_string() } else { "lzma output exceeds the budget".to_string() };
    let mut saw_end = false;
    let mut spins = 0u32;
    loop {
        spins = spins.wrapping_add(1);
        if spins % 4096 == 0 { tick()?; }
        let count = produced(out.len());
        if count > limit { return Err(over_budget()); }
        if expect.is_some_and(|n| count as u64 >= n) { break; }
        let at_cap = count >= limit;
        let pos_state = out.len() & (pos_states - 1);
        if rc.bit(&mut is_match[*state * pos_states + pos_state])? == 0 {
            if at_cap { return Err(over_budget()); }
            decode_literal(&mut rc, literal, lc, lp, *state, rep[0], &mut out)?;
            *state = if *state < 4 { 0 } else if *state < 10 { *state - 3 } else { *state - 6 };
            continue;
        }
        let len;
        if rc.bit(&mut is_rep[*state])? == 1 {
            if rc.bit(&mut is_rep_g0[*state])? == 0 {
                if rc.bit(&mut is_rep0_long[*state * pos_states + pos_state])? == 0 {
                    if at_cap { return Err(over_budget()); }
                    if (rep[0] as usize) >= out.len() || u64::from(rep[0]) >= u64::from(dict) { return Err("lzma repeat is outside the dictionary".into()); }
                    let byte = out[out.len() - rep[0] as usize - 1];
                    out.push(byte);
                    *state = if *state < 7 { 9 } else { 11 };
                    continue;
                }
            } else if rc.bit(&mut is_rep_g1[*state])? == 0 {
                rep.swap(0, 1);
            } else if rc.bit(&mut is_rep_g2[*state])? == 0 {
                let saved = rep[2];
                rep[2] = rep[1];
                rep[1] = rep[0];
                rep[0] = saved;
            } else {
                let saved = rep[3];
                rep[3] = rep[2];
                rep[2] = rep[1];
                rep[1] = rep[0];
                rep[0] = saved;
            }
            len = decode_len(&mut rc, &mut choice[1], &mut choice2[1], &mut low[pos_states * 8..], &mut mid[pos_states * 8..], &mut high[256..], pos_state)?;
            *state = if *state < 7 { 8 } else { 11 };
        } else {
            rep[3] = rep[2];
            rep[2] = rep[1];
            rep[1] = rep[0];
            len = decode_len(&mut rc, &mut choice[0], &mut choice2[0], &mut low[..], &mut mid[..], &mut high[..], pos_state)?;
            *state = if *state < 7 { 7 } else { 10 };
            let len_state = (len - 2).min(3) as usize;
            let slot = bit_tree(&mut rc, &mut pos_slot[len_state * 64..], 6)?;
            rep[0] = if slot < 4 {
                slot
            } else {
                let direct = (slot >> 1) - 1;
                let mut dist = (2 | (slot & 1)) << direct;
                if slot < 14 {
                    // Node 1 is the first probability read, so a base of -1 is the short distance slot.
                    let base = dist as isize - slot as isize - 1;
                    dist += rev_tree_at(&mut rc, spec, direct, base)?;
                } else {
                    dist += rc.direct(direct - 4)? << 4;
                    dist += rev_tree(&mut rc, align, 4)?;
                }
                dist
            };
            if expect.is_none() && rep[0] == 0xFFFF_FFFF {
                saw_end = true;
                break;
            }
        }
        if rep[0] == 0xFFFF_FFFF || u64::from(rep[0]) >= u64::from(dict) || (rep[0] as usize) >= out.len() {
            return Err("lzma distance is outside the dictionary".into());
        }
        for _ in 0..len {
            if expect.is_some_and(|n| produced(out.len()) as u64 >= n) { break; }
            if produced(out.len()) >= limit { return Err(over_budget()); }
            if produced(out.len()) % 4096 == 0 { tick()?; }
            let at = out.len() - rep[0] as usize - 1;
            out.push(out[at]);
        }
    }
    if let Some(size) = expect {
        if produced(out.len()) != size as usize { return Err("lzma output size does not match".into()); }
    } else if !saw_end {
        return Err("lzma output stopped before the end marker".into());
    }
    let produced = out.split_off(floor);
    Ok((produced, rc.pos))
}

fn decode_literal(rc: &mut RangeIn, literal: &mut [u16], lc: u32, lp: u32, state: usize, rep0: u32, out: &mut Vec<u8>) -> Result<(), String> {
    let prev = out.last().copied().unwrap_or(0);
    let lit_state = ((out.len() & ((1usize << lp) - 1)) << lc) + (prev as usize >> (8 - lc));
    let probs = &mut literal[lit_state * 0x300..(lit_state + 1) * 0x300];
    let mut symbol = 1u32;
    let match_at = out.len().wrapping_sub(rep0 as usize).wrapping_sub(1);
    if state >= 7 && match_at < out.len() {
        let mut match_byte = out[match_at];
        while symbol < 0x100 {
            let match_bit = u32::from((match_byte >> 7) & 1);
            match_byte <<= 1;
            let bit = rc.bit(&mut probs[((1 + match_bit) << 8) as usize + symbol as usize])?;
            symbol = (symbol << 1) | bit;
            if match_bit != bit {
                while symbol < 0x100 {
                    let bit = rc.bit(&mut probs[symbol as usize])?;
                    symbol = (symbol << 1) | bit;
                }
                break;
            }
        }
    } else {
        while symbol < 0x100 {
            let bit = rc.bit(&mut probs[symbol as usize])?;
            symbol = (symbol << 1) | bit;
        }
    }
    out.push(symbol as u8);
    Ok(())
}

fn decode_len(rc: &mut RangeIn, choice: &mut u16, choice2: &mut u16, low: &mut [u16], mid: &mut [u16], high: &mut [u16], pos_state: usize) -> Result<usize, String> {
    if rc.bit(choice)? == 0 {
        Ok(bit_tree(rc, &mut low[pos_state * 8..], 3)? as usize + 2)
    } else if rc.bit(choice2)? == 0 {
        Ok(bit_tree(rc, &mut mid[pos_state * 8..], 3)? as usize + 10)
    } else {
        Ok(bit_tree(rc, high, 8)? as usize + 18)
    }
}
fn read_header_vlq(header: &[u8], at: &mut usize) -> Result<(u64, usize), String> {
    if *at >= header.len() { return Err("xz block header is truncated".into()); }
    let (value, n) = read_vlq(&header[*at..])?;
    *at = at.checked_add(n).ok_or("xz block header is truncated")?;
    if *at > header.len() { return Err("xz filter properties are invalid".into()); }
    Ok((value, n))
}

fn read_vlq(data: &[u8]) -> Result<(u64, usize), String> {
    let mut value = 0u64;
    for i in 0..9 {
        let byte = *data.get(i).ok_or("variable-length integer is truncated")?;
        value |= u64::from(byte & 0x7F) << (7 * i);
        if byte & 0x80 == 0 { return Ok((value, i + 1)); }
    }
    Err("variable-length integer is too long".into())
}

fn xz_parts(data: &[u8], limit: usize, dict_max: u64, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize), String> {
    if data.len() < 12 || !data.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) { return Err("xz header is invalid".into()); }
    if data[6] != 0 || data[7] & 0xF0 != 0 { return Err("xz stream flags are invalid".into()); }
    let check_id = data[7] & 0x0F;
    let check_len = match check_id { 0 => 0, 1 => 4, 4 => 8, 10 => 32, _ => return Err(format!("xz check type {check_id} is not implemented")) };
    if crc32(&data[6..8]) != u32::from_le_bytes([data[8], data[9], data[10], data[11]]) { return Err("xz header checksum does not match".into()); }
    let mut pos = 12usize;
    let mut out = Vec::new();
    let mut records = Vec::new();
    while data.get(pos) != Some(&0) {
        tick()?;
        let (block, consumed, unpadded, uncompressed) = xz_block(&data[pos..], check_id, check_len, limit.saturating_sub(out.len()), dict_max, tick)?;
        pos += consumed;
        out.extend(block);
        records.push((unpadded, uncompressed));
    }
    let index_at = pos;
    pos += 1;
    let (count, used) = read_vlq(&data[pos..])?;
    pos += used;
    if count as usize != records.len() { return Err("xz index record count does not match".into()); }
    for (unpadded, uncompressed) in &records {
        let (got_u, u1) = read_vlq(&data[pos..])?;
        pos += u1;
        let (got_n, u2) = read_vlq(&data[pos..])?;
        pos += u2;
        if got_u != *unpadded || got_n != *uncompressed { return Err("xz index does not match the blocks".into()); }
    }
    while pos % 4 != 0 { if data.get(pos) != Some(&0) { return Err("xz index padding is invalid".into()); } pos += 1; }
    let index_crc = u32::from_le_bytes(data.get(pos..pos + 4).ok_or("xz index checksum is missing")?.try_into().map_err(|_| "xz index checksum is missing")?);
    if crc32(&data[index_at..pos]) != index_crc { return Err("xz index checksum does not match".into()); }
    pos += 4;
    let index_size = pos - index_at;
    let footer = data.get(pos..pos + 12).ok_or("xz footer is missing")?;
    let backward = u32::from_le_bytes([footer[4], footer[5], footer[6], footer[7]]);
    if backward as usize != index_size / 4 - 1 { return Err("xz backward size does not match".into()); }
    if footer[8] != data[6] || footer[9] != data[7] || footer[10] != b'Y' || footer[11] != b'Z' { return Err("xz footer flags do not match".into()); }
    if crc32(&footer[4..10]) != u32::from_le_bytes([footer[0], footer[1], footer[2], footer[3]]) { return Err("xz footer checksum does not match".into()); }
    Ok((out, pos + 12))
}

fn xz_block(data: &[u8], check_id: u8, check_len: usize, limit: usize, dict_max: u64, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize, u64, u64), String> {
    let size_byte = *data.first().ok_or("xz block is truncated")? as usize;
    let header_size = (size_byte + 1) * 4;
    if header_size < 8 || data.len() < header_size { return Err("xz block header is truncated".into()); }
    let header_crc = u32::from_le_bytes([data[header_size - 4], data[header_size - 3], data[header_size - 2], data[header_size - 1]]);
    if crc32(&data[..header_size - 4]) != header_crc { return Err("xz block header checksum does not match".into()); }
    let header_end = header_size - 4;
    let fields = data.get(..header_end).ok_or("xz block header is truncated")?;
    let flags = *fields.get(1).ok_or("xz block header is truncated")?;
    if flags & 0x3C != 0 { return Err("xz block flags are reserved".into()); }
    let filters = (flags & 3) as usize + 1;
    let mut at = 2usize;
    if flags & 0x40 != 0 { read_header_vlq(fields, &mut at)?; }
    if flags & 0x80 != 0 { read_header_vlq(fields, &mut at)?; }
    let mut chain = Vec::with_capacity(filters);
    for _ in 0..filters {
        let (filter, _) = read_header_vlq(fields, &mut at)?;
        let (prop_size, _) = read_header_vlq(fields, &mut at)?;
        if prop_size > 64 { return Err("xz filter properties are invalid".into()); }
        let prop_len = prop_size as usize;
        let prop_end = at.checked_add(prop_len).ok_or("xz filter properties are invalid")?;
        if prop_end > fields.len() { return Err("xz filter properties are invalid".into()); }
        let props = fields[at..prop_end].to_vec();
        at = prop_end;
        chain.push((filter, props));
    }
    if at > fields.len() || fields[at..].iter().any(|b| *b != 0) { return Err("xz block header padding is invalid".into()); }
    let (last_id, last_props) = chain.last().ok_or("xz block has no filter")?;
    if *last_id != 0x21 { return Err("xz final filter is not the dictionary filter".into()); }
    if last_props.len() != 1 { return Err("xz filter properties are invalid".into()); }
    let prop = last_props[0];
    let dict = lzma2_dict(prop)?;
    if u64::from(dict) > dict_max {
        return Err(format!("xz dictionary {dict} exceeds fixed allowance {dict_max}"));
    }
    let (mut decoded, comp_used) = lzma2_decode(&data[header_size..], prop, limit, tick)?;
    for (id, props) in chain[..chain.len() - 1].iter().rev() {
        decoded = apply_xz_filter(*id, props, &decoded)?;
    }
    let body = header_size + comp_used;
    let padded = (body + 3) & !3;
    if data.get(body..padded).ok_or("xz block padding is truncated")?.iter().any(|b| *b != 0) { return Err("xz block padding is invalid".into()); }
    let total = padded + check_len;
    let check = data.get(padded..total).ok_or("xz block check is truncated")?;
    match check_id {
        0 => {}
        1 => { if u32::from_le_bytes(check.try_into().map_err(|_| "xz check is truncated")?) != crc32(&decoded) { return Err("xz block checksum does not match".into()); } }
        4 => { if u64::from_le_bytes(check.try_into().map_err(|_| "xz check is truncated")?) != crc64(&decoded) { return Err("xz block checksum does not match".into()); } }
        10 => { if check != sha256_bytes(&decoded) { return Err("xz block checksum does not match".into()); } }
        _ => return Err("xz check type is not implemented".into()),
    }
    let unpadded = (header_size + comp_used + check_len) as u64;
    let uncompressed = decoded.len() as u64;
    Ok((decoded, total, unpadded, uncompressed))
}

fn lzma2_decode(data: &[u8], prop: u8, limit: usize, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize), String> {
    let dict = lzma2_dict(prop)?;
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut saw_dict_reset = false;
    let mut history_from = 0usize;
    let mut props = (3u32, 0u32, 2u32);
    let mut coder: Option<LzmaCoder> = None;
    while pos < data.len() {
        tick()?;
        let control = data[pos];
        pos += 1;
        if control == 0 { return Ok((out, pos)); }
        if control == 1 || control == 2 {
            if control == 1 {
                saw_dict_reset = true;
                history_from = out.len();
            }
            if !saw_dict_reset { return Err("lzma2 chunk does not reset the dictionary".into()); }
            if pos.checked_add(2).map(|n| n > data.len()).unwrap_or(true) { return Err("lzma2 uncompressed chunk is truncated".into()); }
            let size = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize + 1;
            pos += 2;
            let chunk_end = pos.checked_add(size).ok_or("lzma2 uncompressed chunk is truncated")?;
            let chunk = data.get(pos..chunk_end).ok_or("lzma2 uncompressed chunk is truncated")?;
            pos = chunk_end;
            if out.len().checked_add(chunk.len()).map(|n| n > limit).unwrap_or(true) { return Err("decompressed output exceeds the budget".into()); }
            out.extend(chunk);
            continue;
        }
        if control < 0x80 { return Err("lzma2 control byte is invalid".into()); }
        // 0x80 keeps coder state, 0xA0 resets it, 0xC0 also takes new properties, 0xE0 also clears the dictionary.
        if control >= 0xE0 {
            saw_dict_reset = true;
            history_from = out.len();
        }
        if !saw_dict_reset { return Err("lzma2 chunk does not reset the dictionary".into()); }
        if pos.checked_add(4).map(|n| n > data.len()).unwrap_or(true) { return Err("lzma2 chunk is truncated".into()); }
        let unpacked = ((((control & 0x1F) as usize) << 16) | (u16::from_be_bytes([data[pos], data[pos + 1]]) as usize)).checked_add(1).ok_or("lzma2 chunk is truncated")?;
        let packed = (u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize).checked_add(1).ok_or("lzma2 chunk is truncated")?;
        pos += 4;
        if control >= 0xC0 {
            let byte = *data.get(pos).ok_or("lzma2 properties are missing")?;
            pos += 1;
            let (lc, lp, pb) = split_props(byte).ok_or("lzma2 properties are invalid")?;
            props = (lc, lp, pb);
        }
        let packed_end = pos.checked_add(packed).ok_or("lzma2 chunk is truncated")?;
        let chunk = data.get(pos..packed_end).ok_or("lzma2 chunk is truncated")?;
        pos = packed_end;
        let reset_state = control >= 0xA0;
        let props_changed = match coder.as_ref() {
            Some(existing) => (existing.lc, existing.lp, existing.pb) != props,
            None => true,
        };
        if props_changed {
            coder = Some(LzmaCoder::new(props.0, props.1, props.2, dict));
        } else if reset_state {
            coder.as_mut().unwrap().reset();
        }
        let hist_end = out.len();
        let hist_start = history_from.min(hist_end);
        let keep = (hist_end - hist_start).min(dict as usize);
        let prefix = out[hist_end - keep..].to_vec();
        let (decoded, used) = lzma_decode_with(coder.as_mut().unwrap(), chunk, Some(unpacked as u64), limit.saturating_sub(out.len()), &prefix, tick)?;
        // A chunk's compressed size also carries the range coder's trailing flush
        // bytes, which the decoder never reads, so a short read is not a mismatch.
        // The decoded size is already checked against the chunk's declared size and
        // the xz block check covers the decoded bytes.
        if used > chunk.len() { return Err("lzma2 chunk decode overran its compressed size".into()); }
        out.extend(decoded);
    }
    Err("lzma2 stream has no end marker".into())
}

fn lzma2_dict(prop: u8) -> Result<u32, String> {
    if prop > 40 { return Err("lzma2 dictionary property is invalid".into()); }
    if prop == 40 { return Ok(u32::MAX); }
    let base = 2u32 | u32::from(prop & 1);
    Ok(base << (u32::from(prop) / 2 + 11))
}

fn crc64(data: &[u8]) -> u64 {
    let mut crc = !0u64;
    for &byte in data {
        crc ^= u64::from(byte);
        for _ in 0..8 { crc = if crc & 1 == 1 { (crc >> 1) ^ 0xC96C5795D7870F42 } else { crc >> 1 }; }
    }
    !crc
}

pub(super) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let text = sha256(data);
    let mut out = [0u8; 32];
    for i in 0..32 { out[i] = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap_or(0); }
    out
}

fn apply_xz_filter(id: u64, props: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    match id {
        0x03 => delta_decode(props, data),
        0x04 => Ok(bcj_x86(data, branch_origin(props)?)),
        0x05 => Ok(bcj_powerpc(data, branch_origin(props)?)),
        0x07 => Ok(bcj_arm(data, branch_origin(props)?)),
        0x08 => Ok(bcj_armthumb(data, branch_origin(props)?)),
        0x09 => Ok(bcj_sparc(data, branch_origin(props)?)),
        0x0A => Ok(bcj_arm64(data, branch_origin(props)?)),
        0x0B => Ok(bcj_riscv(data, branch_origin(props)?)),
        other => Err(format!("xz filter {other} is not implemented")),
    }
}

fn branch_origin(props: &[u8]) -> Result<u32, String> {
    match props {
        [] => Ok(0),
        [a, b, c, d] => Ok(u32::from_le_bytes([*a, *b, *c, *d])),
        _ => Err("xz branch filter properties are invalid".into()),
    }
}

fn delta_decode(props: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let distance = usize::from(*props.first().ok_or("xz delta properties are invalid")?) + 1;
    if props.len() != 1 || distance == 0 || distance > 256 { return Err("xz delta properties are invalid".into()); }
    let mut history = vec![0u8; distance];
    let mut out = Vec::with_capacity(data.len());
    for (index, byte) in data.iter().enumerate() {
        let slot = index % distance;
        let value = byte.wrapping_add(history[slot]);
        history[slot] = value;
        out.push(value);
    }
    Ok(out)
}

fn bcj_x86(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    if buf.len() <= 4 { return buf; }
    const ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
    const BITNUM: [u8; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    let mut prev_pos: isize = -1;
    let mut prev_mask = 0u32;
    let size = buf.len() - 4;
    let mut i = 0usize;
    while i < size {
        if buf[i] & 0xFE != 0xE8 {
            i += 1;
            continue;
        }
        let gap = i as isize - prev_pos;
        if gap > 3 {
            prev_mask = 0;
        } else {
            prev_mask = (prev_mask << (gap as u32 - 1)) & 7;
            if prev_mask != 0 {
                let probe = buf[i + 4 - usize::from(BITNUM[prev_mask as usize])];
                if !ALLOWED[prev_mask as usize] || probe == 0 || probe == 0xFF {
                    prev_pos = i as isize;
                    prev_mask = (prev_mask << 1) | 1;
                    i += 1;
                    continue;
                }
            }
        }
        prev_pos = i as isize;
        if buf[i + 4] == 0 || buf[i + 4] == 0xFF {
            let mut src = u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let dest = loop {
                let dest = src.wrapping_sub(origin.wrapping_add(i as u32).wrapping_add(5));
                if prev_mask == 0 { break dest; }
                let j = u32::from(BITNUM[prev_mask as usize]) * 8;
                let ms = (dest >> (24 - j)) as u8;
                if ms != 0 && ms != 0xFF { break dest; }
                src = dest ^ ((1u32 << (32 - j)) - 1);
            };
            let dest = (dest & 0x01FF_FFFF) | 0u32.wrapping_sub(dest & 0x0100_0000);
            buf[i + 1..i + 5].copy_from_slice(&dest.to_le_bytes());
            i += 5;
        } else {
            prev_mask = (prev_mask << 1) | 1;
            i += 1;
        }
    }
    buf
}

fn bcj_powerpc(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    let size = buf.len() & !3;
    let mut i = 0usize;
    while i < size {
        let mut instr = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        if instr & 0xFC00_0003 == 0x4800_0001 {
            instr &= 0x03FF_FFFC;
            instr = instr.wrapping_sub(origin.wrapping_add(i as u32)) & 0x03FF_FFFC;
            instr |= 0x4800_0001;
            buf[i..i + 4].copy_from_slice(&instr.to_be_bytes());
        }
        i += 4;
    }
    buf
}

fn bcj_arm(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    let size = buf.len() & !3;
    let mut i = 0usize;
    while i < size {
        if buf[i + 3] == 0xEB {
            let mut addr = u32::from(buf[i]) | (u32::from(buf[i + 1]) << 8) | (u32::from(buf[i + 2]) << 16);
            addr <<= 2;
            addr = addr.wrapping_sub(origin.wrapping_add(i as u32).wrapping_add(8));
            addr >>= 2;
            buf[i] = addr as u8;
            buf[i + 1] = (addr >> 8) as u8;
            buf[i + 2] = (addr >> 16) as u8;
        }
        i += 4;
    }
    buf
}

fn bcj_armthumb(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    if buf.len() < 4 { return buf; }
    let size = buf.len() - 4;
    let mut i = 0usize;
    while i <= size {
        if buf[i + 1] & 0xF8 == 0xF0 && buf[i + 3] & 0xF8 == 0xF8 {
            let mut addr = ((u32::from(buf[i + 1]) & 0x07) << 19) | (u32::from(buf[i]) << 11) | ((u32::from(buf[i + 3]) & 0x07) << 8) | u32::from(buf[i + 2]);
            addr <<= 1;
            addr = addr.wrapping_sub(origin.wrapping_add(i as u32).wrapping_add(4));
            addr >>= 1;
            buf[i + 1] = 0xF0 | ((addr >> 19) as u8 & 0x07);
            buf[i] = (addr >> 11) as u8;
            buf[i + 3] = 0xF8 | ((addr >> 8) as u8 & 0x07);
            buf[i + 2] = addr as u8;
            i += 4;
        } else {
            i += 2;
        }
    }
    buf
}

fn bcj_sparc(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    let size = buf.len() & !3;
    let mut i = 0usize;
    while i < size {
        let mut instr = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        let op = instr >> 22;
        if op == 0x100 || op == 0x1FF {
            instr <<= 2;
            instr = instr.wrapping_sub(origin.wrapping_add(i as u32));
            instr >>= 2;
            instr = (0x4000_0000u32.wrapping_sub(instr & 0x400_000)) | 0x4000_0000 | (instr & 0x3F_FFFF);
            buf[i..i + 4].copy_from_slice(&instr.to_be_bytes());
        }
        i += 4;
    }
    buf
}

fn bcj_arm64(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    let size = buf.len() & !3;
    let mut i = 0usize;
    while i < size {
        let mut instr = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        if instr >> 26 == 0x25 {
            let addr = instr.wrapping_sub(origin.wrapping_add(i as u32) >> 2);
            instr = 0x9400_0000 | (addr & 0x03FF_FFFF);
            buf[i..i + 4].copy_from_slice(&instr.to_le_bytes());
        } else if instr & 0x9F00_0000 == 0x9000_0000 {
            let mut addr = ((instr >> 29) & 3) | ((instr >> 3) & 0x1F_FFFC);
            if (addr.wrapping_add(0x020_000)) & 0x1C_0000 == 0 {
                addr = addr.wrapping_sub(origin.wrapping_add(i as u32) >> 12);
                instr &= 0x9000_001F;
                instr |= (addr & 3) << 29;
                instr |= (addr & 0x03_FFFC) << 3;
                instr |= 0u32.wrapping_sub(addr & 0x020_000) & 0xE0_0000;
                buf[i..i + 4].copy_from_slice(&instr.to_le_bytes());
            }
        }
        i += 4;
    }
    buf
}

fn bcj_riscv(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    if buf.len() < 8 { return buf; }
    let size = buf.len() - 8;
    let mut i = 0usize;
    while i <= size {
        let op = buf[i];
        if op == 0xEF {
            let b1 = buf[i + 1];
            if b1 & 0x0D != 0 {
                i += 2;
                continue;
            }
            let b2 = u32::from(buf[i + 2]);
            let b3 = u32::from(buf[i + 3]);
            let mut addr = ((u32::from(b1) & 0xF0) << 13) | (b2 << 9) | (b3 << 1);
            addr = addr.wrapping_sub(origin.wrapping_add(i as u32));
            buf[i + 1] = (b1 & 0x0F) | ((addr >> 8) as u8 & 0xF0);
            buf[i + 2] = (((addr >> 16) as u8) & 0x0F) | (((addr >> 7) as u8) & 0x10) | (((addr << 4) as u8) & 0xE0);
            buf[i + 3] = ((addr >> 4) as u8 & 0x7F) | ((addr >> 13) as u8 & 0x80);
            i += 4;
        } else if op & 0x7F == 0x17 {
            let mut instr = u32::from(op) | (u32::from(buf[i + 1]) << 8) | (u32::from(buf[i + 2]) << 16) | (u32::from(buf[i + 3]) << 24);
            let instr2 = if instr & 0xE80 != 0 {
                let next = u32::from_le_bytes([buf[i + 4], buf[i + 5], buf[i + 6], buf[i + 7]]);
                if ((instr << 8) ^ (next.wrapping_sub(3))) & 0xF_8003 != 0 {
                    i += 6;
                    continue;
                }
                let addr = (instr & 0xFFFF_F000).wrapping_add(next >> 20);
                instr = 0x17 | (2 << 7) | (next << 12);
                addr
            } else {
                let rs1 = instr >> 27;
                if ((instr.wrapping_sub(0x3117)) << 18) >= (rs1 & 0x1D) {
                    i += 4;
                    continue;
                }
                let mut addr = u32::from_be_bytes([buf[i + 4], buf[i + 5], buf[i + 6], buf[i + 7]]);
                addr = addr.wrapping_sub(origin.wrapping_add(i as u32));
                let written = (instr >> 12) | (addr << 20);
                instr = 0x17 | (rs1 << 7) | (addr.wrapping_add(0x800) & 0xFFFF_F000);
                written
            };
            buf[i..i + 4].copy_from_slice(&instr.to_le_bytes());
            buf[i + 4..i + 8].copy_from_slice(&instr2.to_le_bytes());
            i += 8;
        } else {
            i += 2;
        }
    }
    buf
}
fn sha256(data: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(data);
    hash.hex()
}

struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    filled: usize,
    bits: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self { state: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], block: [0; 64], filled: 0, bits: 0 }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.bits = self.bits.wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.filled > 0 {
            let n = (64 - self.filled).min(data.len());
            self.block[self.filled..self.filled + n].copy_from_slice(&data[..n]);
            self.filled += n;
            data = &data[n..];
            if self.filled == 64 {
                let block = self.block;
                self.compress(&block);
                self.filled = 0;
            }
        }
        while data.len() >= 64 {
            self.compress(&data[..64]);
            data = &data[64..];
        }
        self.block[..data.len()].copy_from_slice(data);
        self.filled = data.len();
    }
    fn hex(mut self) -> String {
        let filled = self.filled;
        self.block[filled] = 0x80;
        if filled + 1 > 56 {
            for b in &mut self.block[filled + 1..] { *b = 0; }
            let block = self.block;
            self.compress(&block);
            self.block = [0; 64];
        } else {
            for b in &mut self.block[filled + 1..56] { *b = 0; }
        }
        self.block[56..].copy_from_slice(&self.bits.to_be_bytes());
        let block = self.block;
        self.compress(&block);
        let mut out = String::with_capacity(64);
        for word in self.state { out.push_str(&format!("{word:08x}")); }
        out
    }
    fn compress(&mut self, block: &[u8]) {
        const K: [u32; 64] = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]); }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut a = self.state;
        for i in 0..64 {
            let s1 = a[4].rotate_right(6) ^ a[4].rotate_right(11) ^ a[4].rotate_right(25);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let t1 = a[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a[0].rotate_right(2) ^ a[0].rotate_right(13) ^ a[0].rotate_right(22);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            let t2 = s0.wrapping_add(maj);
            a[7] = a[6]; a[6] = a[5]; a[5] = a[4]; a[4] = a[3].wrapping_add(t1); a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 { self.state[i] = self.state[i].wrapping_add(a[i]); }
    }
}
fn crc32(data: &[u8]) -> u32 {
    crc32_at(0, data)
}

fn crc32_at(init: u32, data: &[u8]) -> u32 {
    let mut crc = !init;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 { crc = if crc & 1 == 1 { (crc >> 1) ^ 0xEDB88320 } else { crc >> 1 }; }
    }
    !crc
}

pub(super) fn decode_alone(data: &[u8], limit: usize) -> Result<(Vec<u8>, usize), String> {
    if limit == 0 || limit > MAX_CODEC_MEMORY { return Err("LZMA output limit is outside the decoder budget".into()); }
    if data.len() < 18 { return Err("LZMA-Alone stream header is truncated".into()); }
    if data[13] != 0 { return Err("LZMA range-coder initialization byte is invalid".into()); }
    let header = lzma_header(data).ok_or("LZMA-Alone stream header is invalid")?;
    if header.size.is_some_and(|size| size > limit as u64) { return Err("Declared LZMA output exceeds the decoder budget".into()); }
    let (output, used) = lzma_decode(&data[13..], header.lc, header.lp, header.pb, header.dict, None, limit, &[], &mut || Ok(()))?;
    if header.size.is_some_and(|size| size != output.len() as u64) { return Err("LZMA decoded size disagrees with its declaration".into()); }
    let consumed = 13usize.checked_add(used).ok_or("LZMA consumed extent overflows")?;
    if consumed > data.len() { return Err("LZMA decoder returned an invalid consumed extent".into()); }
    Ok((output, consumed))
}

pub(super) fn decode_unity(encoded: &[u8], expected: usize, limit: usize) -> Result<Vec<u8>, String> {
    if encoded.len() < 5 { return Err("UnityFS LZMA block is shorter than its property header".into()); }
    if expected > limit || limit > MAX_CODEC_MEMORY { return Err("UnityFS LZMA output exceeds its decoded-byte ceiling".into()); }
    let (lc, lp, pb) = split_props(encoded[0]).ok_or("UnityFS LZMA property byte is invalid")?;
    let dictionary = u32::from_le_bytes(encoded[1..5].try_into().map_err(|_| "UnityFS LZMA dictionary is truncated")?);
    if dictionary as usize > MAX_CODEC_MEMORY { return Err("UnityFS LZMA dictionary exceeds the decoder budget".into()); }
    let (output, _) = lzma_decode(&encoded[5..], lc, lp, pb, dictionary.max(4096), Some(expected as u64), limit, &[], &mut || Ok(()))?;
    if output.len() != expected { return Err(format!("UnityFS LZMA block decoded to {} bytes, expected {expected}", output.len())); }
    Ok(output)
}

pub(super) fn decode_xz(encoded: &[u8], expected: Option<usize>, limit: usize) -> Result<Vec<u8>, String> {
    if expected.is_some_and(|size| size > limit) { return Err("XZ output exceeds its decoded-byte ceiling".into()); }
    let (output, consumed) = xz_parts(encoded, limit, u64::MAX, &mut || Ok(()))?;
    if consumed != encoded.len() { return Err("XZ stream has trailing data".into()); }
    if expected.is_some_and(|size| output.len() != size) { return Err("XZ output length differs from the declaration".into()); }
    Ok(output)
}

/// Decode one xz stream and refuse an LZMA2 dictionary above `dict_max` bytes.
pub(super) fn decode_xz_allowance(encoded: &[u8], limit: usize, dict_max: u64) -> Result<Vec<u8>, String> {
    let (output, consumed) = xz_parts(encoded, limit, dict_max, &mut || Ok(()))?;
    if consumed != encoded.len() { return Err("XZ stream has trailing data".into()); }
    Ok(output)
}
