#[derive(Clone)]
struct Found {
    hits: Vec<Hit>,
    gap: Option<String>,
}

fn decode_base64(text: &str) -> Result<Vec<u8>, String> {
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
    if bytes.len() % 4 == 1 {
        return Err("bytes is not valid base64".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut index = 0;
    while index < bytes.len() {
        let chunk: Vec<u8> = bytes[index..].iter().copied().take(4).collect();
        index += chunk.len();
        if chunk.iter().any(|byte| *byte == b'=') && index != bytes.len() {
            return Err("bytes is not valid base64".into());
        }
        let padded = chunk.iter().filter(|byte| **byte == b'=').count();
        if padded > 2 || chunk.iter().any(|byte| *byte != b'=' && value(*byte).is_none()) {
            return Err("bytes is not valid base64".into());
        }
        let mut sextet = [0u8; 4];
        for (slot, byte) in chunk.iter().enumerate() {
            if *byte != b'=' {
                sextet[slot] = value(*byte).unwrap_or(0);
            }
        }
        if chunk.len() >= 2 && padded < 3 {
            out.push((sextet[0] << 2) | (sextet[1] >> 4));
        }
        if chunk.len() >= 3 && padded < 2 {
            out.push((sextet[1] << 4) | (sextet[2] >> 2));
        }
        if chunk.len() >= 4 && padded < 1 {
            out.push((sextet[2] << 6) | sextet[3]);
        }
    }
    Ok(out)
}

fn widen(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(*byte);
        out.push(0);
    }
    out
}

fn base64_encode(src: &[u8], alphabet: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut index = 0;
    while index + 3 <= src.len() {
        out.push(alphabet[(src[index] >> 2) as usize]);
        out.push(alphabet[(((src[index] & 0x03) << 4) | (src[index + 1] >> 4)) as usize]);
        out.push(alphabet[(((src[index + 1] & 0x0f) << 2) | (src[index + 2] >> 6)) as usize]);
        out.push(alphabet[(src[index + 2] & 0x3f) as usize]);
        index += 3;
    }
    if index < src.len() {
        out.push(alphabet[(src[index] >> 2) as usize]);
        if src.len() - index == 1 {
            out.push(alphabet[((src[index] & 0x03) << 4) as usize]);
            out.push(b'=');
        } else {
            out.push(alphabet[(((src[index] & 0x03) << 4) | (src[index + 1] >> 4)) as usize]);
            out.push(alphabet[((src[index + 1] & 0x0f) << 2) as usize]);
        }
        out.push(b'=');
    }
    out
}

fn base64_permutations(input: &[u8], alphabet: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for lead in 0..=2 {
        if lead == 1 && input.len() == 1 {
            continue;
        }
        let mut padded = vec![b'A'; lead];
        padded.extend_from_slice(input);
        let encoded = base64_encode(&padded, alphabet);
        let remainder = (lead + input.len()) % 3;
        let pad = if remainder == 0 { 0 } else { 3 - remainder };
        let trailing = if pad == 0 { 0 } else { pad + 1 };
        let leading = if lead == 0 { 0 } else { lead + 1 };
        if leading + trailing > encoded.len() {
            continue;
        }
        let body = encoded[leading..encoded.len() - trailing].to_vec();
        if !body.is_empty() {
            out.push(body);
        }
    }
    out
}

fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn fullword_ok(data: &[u8], start: usize, len: usize) -> bool {
    if start > 0 && word_byte(data[start - 1]) {
        return false;
    }
    let end = start + len;
    end >= data.len() || !word_byte(data[end])
}

fn ascii_fold(byte: u8) -> u8 {
    if byte.is_ascii_uppercase() { byte + 32 } else { byte }
}

fn dedup_hits(hits: &mut Vec<Hit>) {
    hits.sort_by(|left, right| left.offset.cmp(&right.offset).then(left.length.cmp(&right.length)).then(left.hex.cmp(&right.hex)));
    hits.dedup_by(|left, right| left.offset == right.offset && left.length == right.length && left.hex == right.hex);
}

fn find_bytes(data: &[u8], pattern: &[u8], nocase: bool, fullword: bool, fast: bool, hex: bool, budget: &Budget) -> Result<Vec<Hit>, String> {
    let mut hits = Vec::new();
    if pattern.is_empty() || pattern.len() > data.len() {
        return Ok(hits);
    }
    let folded: Vec<u8> = if nocase { pattern.iter().copied().map(ascii_fold).collect() } else { Vec::new() };
    let mut shift = [pattern.len(); 256];
    if !nocase && pattern.len() > 1 {
        for index in 0..pattern.len() - 1 {
            shift[pattern[index] as usize] = pattern.len() - 1 - index;
        }
    }
    let mut index = 0usize;
    let mut steps = 0u32;
    while index + pattern.len() <= data.len() {
        steps += 1;
        if steps % 4096 == 0 {
            budget.check()?;
        }
        let matched = if nocase {
            folded.iter().enumerate().all(|(offset, byte)| ascii_fold(data[index + offset]) == *byte)
        } else {
            data[index..index + pattern.len()] == *pattern
        };
        if matched && (!fullword || fullword_ok(data, index, pattern.len())) {
            hits.push(Hit { offset: index as u64, length: pattern.len() as u64, hex });
            if fast {
                break;
            }
            index += 1;
            continue;
        }
        if nocase || pattern.len() == 1 {
            index += 1;
        } else {
            let skip = shift[data[index + pattern.len() - 1] as usize];
            index += if matched { 1 } else { skip.max(1) };
        }
    }
    Ok(hits)
}

fn search_text(data: &[u8], raw: &[u8], ascii: bool, wide: bool, nocase: bool, fullword: bool, xor: Option<(u8, u8)>, base64: bool, base64wide: bool, alphabet: &[u8], fast: bool, budget: &Budget) -> Result<Found, String> {
    let mut forms = Vec::new();
    if ascii {
        forms.push(raw.to_vec());
    }
    if wide {
        forms.push(widen(raw));
    }
    let mut patterns = Vec::new();
    if base64 || base64wide {
        for form in &forms {
            if base64 {
                patterns.extend(base64_permutations(form, alphabet));
            }
            if base64wide {
                for item in base64_permutations(form, alphabet) {
                    patterns.push(widen(&item));
                }
            }
        }
    } else if let Some((low, high)) = xor {
        for form in &forms {
            let mut key = low;
            loop {
                let mut encoded = form.clone();
                for byte in &mut encoded {
                    *byte ^= key;
                }
                patterns.push(encoded);
                if key == high {
                    break;
                }
                key = key.saturating_add(1);
            }
        }
    } else {
        patterns = forms;
    }
    let mut hits = Vec::new();
    for pattern in &patterns {
        budget.check()?;
        hits.extend(find_bytes(data, pattern, nocase && !(base64 || base64wide), fullword, fast, false, budget)?);
        if fast && !hits.is_empty() {
            break;
        }
    }
    dedup_hits(&mut hits);
    if fast && hits.len() > 1 {
        hits.truncate(1);
    }
    Ok(Found { hits, gap: None })
}

struct HexRun<'a> {
    data: &'a [u8],
    steps: u32,
    budget: &'a Budget,
    timed_out: bool,
    capped: bool,
}

fn search_hex(data: &[u8], items: &[HItem], fullword: bool, fast: bool, budget: &Budget) -> Result<Found, String> {
    let mut run = HexRun { data, steps: 0, budget, timed_out: false, capped: false };
    let mut hits = Vec::new();
    let mut index = 0usize;
    while index < data.len() {
        if run.steps % 2048 == 0 {
            budget.check()?;
        }
        if let Some(end) = hex_at(&mut run, items, 0, index) {
            let length = end.saturating_sub(index);
            if length > 0 && (!fullword || fullword_ok(data, index, length)) {
                hits.push(Hit { offset: index as u64, length: length as u64, hex: true });
                if fast {
                    break;
                }
                index += length;
                continue;
            }
        }
        if run.timed_out {
            return Err(budget.timeout_json.clone());
        }
        if run.capped {
            return Ok(Found { hits, gap: Some("hex evaluation budget".into()) });
        }
        index += 1;
    }
    Ok(Found { hits, gap: None })
}

fn hex_at(run: &mut HexRun, items: &[HItem], index: usize, pos: usize) -> Option<usize> {
    run.steps += 1;
    if run.steps > 2_000_000 {
        run.capped = true;
        return None;
    }
    if run.steps % 8192 == 0 && run.budget.check().is_err() {
        run.timed_out = true;
        return None;
    }
    if index >= items.len() {
        return Some(pos);
    }
    match &items[index] {
        HItem::Byte { value, mask } => {
            let byte = *run.data.get(pos)?;
            if byte & mask != *value {
                return None;
            }
            hex_at(run, items, index + 1, pos + 1)
        }
        HItem::Jump { min, max } => {
            let room = run.data.len().saturating_sub(pos);
            if (*min as usize) > room {
                return None;
            }
            let high = if *max == u32::MAX { room } else { (*max as usize).min(room) };
            let low = *min as usize;
            for len in low..=high {
                if let Some(end) = hex_at(run, items, index + 1, pos + len) {
                    return Some(end);
                }
                if run.timed_out || run.capped {
                    return None;
                }
            }
            None
        }
        HItem::Alt(options) => {
            for option in options {
                if let Some(mid) = hex_at(run, option, 0, pos) {
                    if let Some(end) = hex_at(run, items, index + 1, mid) {
                        return Some(end);
                    }
                }
                if run.timed_out || run.capped {
                    return None;
                }
            }
            None
        }
    }
}

fn merge_gap(job: &Job, mut found: Found) -> Found {
    found.gap = match (&job.gap, found.gap) {
        (Some(left), Some(right)) if left != &right => Some(format!("{left}; {right}")),
        (Some(left), _) => Some(left.clone()),
        (None, right) => right,
    };
    found
}

fn search_one(data: &[u8], job: &Job, fast: bool, budget: &Budget) -> Result<Found, String> {
    budget.check()?;
    let found = match &job.needle {
        Needle::None => Found { hits: Vec::new(), gap: None },
        Needle::Text { raw, ascii, wide, nocase, xor, base64, base64wide, alphabet, .. } => {
            search_text(data, raw, *ascii, *wide, *nocase, job.fullword, *xor, *base64, *base64wide, alphabet, fast, budget)?
        }
        Needle::Hex(items) => search_hex(data, items, job.fullword, fast, budget)?,
        Needle::Regex { source, nocase, dotall } => search_regex(data, source, *nocase, *dotall, job.fullword, fast, budget)?,
    };
    Ok(merge_gap(job, found))
}

fn xor_key_span(job: &Job) -> u32 {
    match &job.needle {
        Needle::Text { xor: Some((low, high)), base64: false, base64wide: false, .. } => high.saturating_sub(*low) as u32 + 1,
        _ => 0,
    }
}

fn worker_failed() -> String {
    error_object("provider_timeout", "resource", "The scan stopped while matching strings.", true, "Retry the scan.", vec![])
}

fn search_jobs(bytes: &[u8], jobs: &[Job], fast_scan: bool, budget: &Budget) -> Result<Vec<Found>, String> {
    if jobs.is_empty() {
        return Ok(Vec::new());
    }
    let cores = std::thread::available_parallelism().map(|value| value.get()).unwrap_or(1);
    if cores > 1 && jobs.len() == 1 && xor_key_span(&jobs[0]) >= 16 && bytes.len() >= 4096 {
        return search_xor_split(bytes, &jobs[0], fast_scan, budget, cores);
    }
    if cores <= 1 || jobs.len() == 1 {
        let mut found = Vec::with_capacity(jobs.len());
        for job in jobs {
            found.push(search_one(bytes, job, fast_scan, budget)?);
        }
        return Ok(found);
    }
    let workers = cores.min(jobs.len());
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for worker in 0..workers {
            let start = worker * jobs.len() / workers;
            let end = (worker + 1) * jobs.len() / workers;
            handles.push(scope.spawn(move || {
                let mut part = Vec::with_capacity(end - start);
                for job in &jobs[start..end] {
                    part.push(search_one(bytes, job, fast_scan, budget));
                }
                part
            }));
        }
        let mut found = Vec::with_capacity(jobs.len());
        for handle in handles {
            let part = handle.join().map_err(|_| worker_failed())?;
            for item in part {
                found.push(item?);
            }
        }
        Ok(found)
    })
}

fn search_xor_split(data: &[u8], job: &Job, fast: bool, budget: &Budget, cores: usize) -> Result<Vec<Found>, String> {
    let Needle::Text { raw, ascii, wide, nocase, xor: Some((low, high)), alphabet, .. } = &job.needle else {
        return Ok(vec![search_one(data, job, fast, budget)?]);
    };
    let workers = cores.min((*high as usize - *low as usize) + 1).max(1);
    let span = (*high as usize - *low as usize) + 1;
    let found = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for worker in 0..workers {
            let key_lo = *low as usize + worker * span / workers;
            let key_hi = *low as usize + (worker + 1) * span / workers - 1;
            let raw = raw.clone();
            let alphabet = alphabet.clone();
            let ascii = *ascii;
            let wide = *wide;
            let nocase = *nocase;
            handles.push(scope.spawn(move || {
                search_text(data, &raw, ascii, wide, nocase, job.fullword, Some((key_lo as u8, key_hi as u8)), false, false, &alphabet, fast, budget)
            }));
        }
        let mut hits = Vec::new();
        let mut gap = None;
        for handle in handles {
            let part = handle.join().map_err(|_| worker_failed())??;
            if gap.is_none() {
                gap = part.gap;
            }
            hits.extend(part.hits);
            if fast && !hits.is_empty() {
                break;
            }
        }
        dedup_hits(&mut hits);
        if fast && hits.len() > 1 {
            hits.truncate(1);
        }
        Ok::<Found, String>(Found { hits, gap })
    })?;
    Ok(vec![merge_gap(job, found)])
}

fn file_entrypoint(bytes: &[u8]) -> Option<u64> {
    pe_entrypoint(bytes).or_else(|| elf_entrypoint(bytes)).or_else(|| macho_entrypoint(bytes))
}

fn read_u16(bytes: &[u8], offset: usize, big: bool) -> Option<u16> {
    let pair = bytes.get(offset..offset + 2)?;
    Some(if big { u16::from_be_bytes([pair[0], pair[1]]) } else { u16::from_le_bytes([pair[0], pair[1]]) })
}

fn read_u32(bytes: &[u8], offset: usize, big: bool) -> Option<u32> {
    let word = bytes.get(offset..offset + 4)?;
    Some(if big { u32::from_be_bytes([word[0], word[1], word[2], word[3]]) } else { u32::from_le_bytes([word[0], word[1], word[2], word[3]]) })
}

fn read_u64(bytes: &[u8], offset: usize, big: bool) -> Option<u64> {
    let word = bytes.get(offset..offset + 8)?;
    Some(if big { u64::from_be_bytes(word.try_into().ok()?) } else { u64::from_le_bytes(word.try_into().ok()?) })
}

fn pe_entrypoint(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let lfanew = read_u32(bytes, 0x3c, false)? as usize;
    if bytes.get(lfanew..lfanew + 4) != Some(&b"PE\0\0"[..]) {
        return None;
    }
    let sections = read_u16(bytes, lfanew + 6, false)? as usize;
    let optional_size = read_u16(bytes, lfanew + 20, false)? as usize;
    let optional = lfanew + 24;
    let magic = read_u16(bytes, optional, false)?;
    if magic != 0x10b && magic != 0x20b {
        return None;
    }
    let entry = read_u32(bytes, optional + 16, false)? as u64;
    let table = optional + optional_size;
    for index in 0..sections {
        let section = table + index * 40;
        let virtual_size = read_u32(bytes, section + 8, false)? as u64;
        let virtual_address = read_u32(bytes, section + 12, false)? as u64;
        let raw_size = read_u32(bytes, section + 16, false)? as u64;
        let raw_pointer = read_u32(bytes, section + 20, false)? as u64;
        let span = virtual_size.max(raw_size);
        if entry >= virtual_address && entry < virtual_address.saturating_add(span) {
            let delta = entry - virtual_address;
            if delta < raw_size {
                return Some(raw_pointer + delta);
            }
        }
    }
    if (entry as usize) < bytes.len() { Some(entry) } else { None }
}

fn elf_entrypoint(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return None;
    }
    let class = bytes[4];
    let big = bytes[5] == 2;
    if bytes[5] != 1 && bytes[5] != 2 {
        return None;
    }
    let (entry, phoff, phentsize, phnum) = if class == 1 {
        (read_u32(bytes, 24, big)? as u64, read_u32(bytes, 28, big)? as u64, read_u16(bytes, 42, big)? as u64, read_u16(bytes, 44, big)? as u64)
    } else if class == 2 {
        (read_u64(bytes, 24, big)?, read_u64(bytes, 32, big)?, read_u16(bytes, 54, big)? as u64, read_u16(bytes, 56, big)? as u64)
    } else {
        return None;
    };
    for index in 0..phnum {
        let header = phoff + index * phentsize;
        let kind = read_u32(bytes, header as usize, big)?;
        if kind != 1 {
            continue;
        }
        let (offset, vaddr, filesz) = if class == 1 {
            (read_u32(bytes, header as usize + 4, big)? as u64, read_u32(bytes, header as usize + 8, big)? as u64, read_u32(bytes, header as usize + 16, big)? as u64)
        } else {
            (read_u64(bytes, header as usize + 8, big)?, read_u64(bytes, header as usize + 16, big)?, read_u64(bytes, header as usize + 32, big)?)
        };
        if entry >= vaddr && entry < vaddr.saturating_add(filesz) {
            return Some(offset + (entry - vaddr));
        }
    }
    None
}

fn macho_entrypoint(bytes: &[u8]) -> Option<u64> {
    let magic = read_u32(bytes, 0, false)?;
    let (big, wide) = match magic {
        0xfeedface => (false, false),
        0xfeedfacf => (false, true),
        0xcefaedfe => (true, false),
        0xcffaedfe => (true, true),
        _ => return None,
    };
    let header = if wide { 32 } else { 28 };
    let ncmds = read_u32(bytes, 16, big)? as usize;
    let mut offset = header;
    for _ in 0..ncmds {
        let cmd = read_u32(bytes, offset, big)?;
        let size = read_u32(bytes, offset + 4, big)? as usize;
        if size < 8 || offset + size > bytes.len() {
            return None;
        }
        if cmd == 0x80000028 {
            return read_u64(bytes, offset + 8, big);
        }
        offset += size;
    }
    None
}

fn bit_set(set: &[u64; 4], byte: u8) -> bool {
    set[(byte >> 6) as usize] & (1u64 << (byte & 63)) != 0
}

fn bit_add(set: &mut [u64; 4], byte: u8) {
    set[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

fn bit_add_folded(set: &mut [u64; 4], byte: u8, nocase: bool) {
    bit_add(set, byte);
    if nocase && byte.is_ascii_lowercase() {
        bit_add(set, byte - 32);
    } else if nocase && byte.is_ascii_uppercase() {
        bit_add(set, byte + 32);
    }
}

struct Rp<'a> {
    bytes: &'a [u8],
    index: usize,
    nocase: bool,
    dotall: bool,
}

fn compile_regex(source: &str, nocase: bool, dotall: bool) -> Result<Re, String> {
    let bytes: Vec<u8> = source.chars().map(|ch| ch as u8).collect();
    let mut parser = Rp { bytes: &bytes, index: 0, nocase, dotall };
    let expression = parser.parse_alt()?;
    if parser.index != parser.bytes.len() {
        return Err("syntax: invalid regular expression".into());
    }
    Ok(expression)
}

impl Rp<'_> {
    fn parse_alt(&mut self) -> Result<Re, String> {
        let mut items = vec![self.parse_concat()?];
        while self.eat(b'|') {
            items.push(self.parse_concat()?);
        }
        if items.len() == 1 { Ok(items.pop().unwrap()) } else { Ok(Re::Alt(items)) }
    }
    fn parse_concat(&mut self) -> Result<Re, String> {
        let mut items = Vec::new();
        while self.index < self.bytes.len() && !matches!(self.bytes[self.index], b'|' | b')') {
            items.push(self.parse_quant()?);
        }
        if items.is_empty() { Ok(Re::Empty) } else if items.len() == 1 { Ok(items.pop().unwrap()) } else { Ok(Re::Cat(items)) }
    }
    fn parse_quant(&mut self) -> Result<Re, String> {
        let atom = self.parse_atom()?;
        let Some(mark) = self.bytes.get(self.index).copied() else { return Ok(atom); };
        let (min, max) = match mark {
            b'*' => { self.index += 1; (0, u32::MAX) }
            b'+' => { self.index += 1; (1, u32::MAX) }
            b'?' => { self.index += 1; (0, 1) }
            b'{' => self.parse_brace()?,
            _ => return Ok(atom),
        };
        let greedy = !self.eat(b'?');
        Ok(Re::Rep { inner: Box::new(atom), min, max, greedy })
    }
    fn parse_brace(&mut self) -> Result<(u32, u32), String> {
        self.index += 1;
        let low = self.read_dec()?;
        let high = if self.eat(b',') {
            if self.bytes.get(self.index) == Some(&b'}') { u32::MAX } else { self.read_dec()? }
        } else {
            low
        };
        if !self.eat(b'}') {
            return Err("syntax: incomplete quantifier".into());
        }
        if high != u32::MAX && low > high {
            return Err("syntax: reversed quantifier".into());
        }
        Ok((low, high))
    }
    fn parse_atom(&mut self) -> Result<Re, String> {
        let byte = self.bytes.get(self.index).copied().ok_or_else(|| "syntax: incomplete regular expression".to_string())?;
        self.index += 1;
        match byte {
            b'.' => Ok(Re::Any(self.dotall)),
            b'^' => Ok(Re::Bol),
            b'$' => Ok(Re::Eol),
            b'[' => self.parse_class(),
            b'\\' => self.parse_escape(false),
            b'(' => self.parse_group(),
            b'*' | b'+' | b'?' | b'{' | b')' | b'|' => Err("syntax: unexpected regular expression token".into()),
            other => Ok(self.literal(other)),
        }
    }
    fn literal(&self, byte: u8) -> Re {
        if self.nocase && byte.is_ascii_alphabetic() {
            let mut set = [0u64; 4];
            bit_add_folded(&mut set, byte, true);
            Re::Set(Box::new(set))
        } else {
            Re::Byte(byte)
        }
    }
    fn parse_group(&mut self) -> Result<Re, String> {
        if self.eat(b'?') {
            if self.eat(b':') {
                let inner = self.parse_alt()?;
                if !self.eat(b')') { return Err("syntax: unclosed group".into()); }
                return Ok(inner);
            }
            if self.eat(b'=') || self.peek(b'!') {
                return Err("regex lookahead".into());
            }
            if self.peek(b'<') {
                return Err("regex lookbehind".into());
            }
            if self.peek(b'P') || self.peek(b'\'') {
                return Err("regex named group".into());
            }
            if self.peek(b'R') {
                return Err("regex recursion".into());
            }
            return Err("regex inline flag".into());
        }
        let inner = self.parse_alt()?;
        if !self.eat(b')') { return Err("syntax: unclosed group".into()); }
        Ok(inner)
    }
    fn parse_escape(&mut self, class: bool) -> Result<Re, String> {
        let byte = self.bytes.get(self.index).copied().ok_or_else(|| "syntax: incomplete escape".to_string())?;
        self.index += 1;
        if byte == b'p' || byte == b'P' {
            return Err("regex unicode property".into());
        }
        if byte.is_ascii_digit() {
            return Err("regex backreference".into());
        }
        if !class && (byte == b'b' || byte == b'B') {
            return Ok(Re::Bound(byte == b'b'));
        }
        if matches!(byte, b'w' | b'W' | b'd' | b'D' | b's' | b'S') {
            let mut set = class_set(byte);
            if self.nocase && matches!(byte, b'w' | b'W' | b's' | b'S') {
                // word and space classes already contain both cases
            }
            if matches!(byte, b'W' | b'D' | b'S') {
                let mut inverted = [u64::MAX; 4];
                for slot in 0..4 {
                    inverted[slot] &= !set[slot];
                }
                set = inverted;
            }
            return Ok(Re::Set(Box::new(set)));
        }
        let value = match byte {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'f' => 0x0c,
            b'a' => 0x07,
            b'x' => {
                let high = self.bytes.get(self.index).copied().ok_or_else(|| "syntax: bad hex escape".to_string())?;
                let low = self.bytes.get(self.index + 1).copied().ok_or_else(|| "syntax: bad hex escape".to_string())?;
                if !high.is_ascii_hexdigit() || !low.is_ascii_hexdigit() {
                    return Err("syntax: bad hex escape".into());
                }
                self.index += 2;
                (hex_val(high) << 4) | hex_val(low)
            }
            other => other,
        };
        if class {
            Ok(Re::Byte(value))
        } else {
            Ok(self.literal(value))
        }
    }
    fn parse_class(&mut self) -> Result<Re, String> {
        let negated = self.eat(b'^');
        let mut set = [0u64; 4];
        let mut first = true;
        loop {
            let Some(byte) = self.bytes.get(self.index).copied() else {
                return Err("syntax: unclosed character class".into());
            };
            if byte == b']' && !first {
                self.index += 1;
                break;
            }
            first = false;
            let start = if byte == b'\\' {
                self.index += 1;
                match self.parse_escape(true)? {
                    Re::Byte(value) => value,
                    Re::Set(wide) => {
                        for slot in 0..4 { set[slot] |= wide[slot]; }
                        continue;
                    }
                    _ => return Err("syntax: invalid class escape".into()),
                }
            } else {
                self.index += 1;
                byte
            };
            if self.bytes.get(self.index) == Some(&b'-') && self.bytes.get(self.index + 1).is_some_and(|next| *next != b']') {
                self.index += 1;
                let end_byte = self.bytes[self.index];
                self.index += 1;
                let end = if end_byte == b'\\' {
                    match self.parse_escape(true)? {
                        Re::Byte(value) => value,
                        _ => return Err("syntax: invalid class range".into()),
                    }
                } else {
                    end_byte
                };
                if end < start {
                    return Err("syntax: reversed character class".into());
                }
                for value in start..=end {
                    bit_add_folded(&mut set, value, self.nocase);
                }
            } else {
                bit_add_folded(&mut set, start, self.nocase);
            }
        }
        if negated {
            for slot in &mut set {
                *slot = !*slot;
            }
        }
        Ok(Re::Set(Box::new(set)))
    }
    fn eat(&mut self, byte: u8) -> bool {
        if self.bytes.get(self.index) == Some(&byte) {
            self.index += 1;
            true
        } else {
            false
        }
    }
    fn peek(&self, byte: u8) -> bool { self.bytes.get(self.index) == Some(&byte) }
    fn read_dec(&mut self) -> Result<u32, String> {
        let start = self.index;
        while self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) {
            self.index += 1;
        }
        if start == self.index {
            return Err("syntax: quantifier needs a number".into());
        }
        let text = std::str::from_utf8(&self.bytes[start..self.index]).unwrap_or("0");
        text.parse::<u32>().map_err(|_| "syntax: quantifier is out of range".to_string())
    }
}

fn class_set(kind: u8) -> [u64; 4] {
    let mut set = [0u64; 4];
    let fill = |set: &mut [u64; 4], bytes: &[u8]| {
        for byte in bytes { bit_add(set, *byte); }
    };
    match kind {
        b'w' | b'W' => {
            for byte in b'0'..=b'9' { bit_add(&mut set, byte); }
            for byte in b'A'..=b'Z' { bit_add(&mut set, byte); }
            for byte in b'a'..=b'z' { bit_add(&mut set, byte); }
            bit_add(&mut set, b'_');
        }
        b'd' | b'D' => {
            for byte in b'0'..=b'9' { bit_add(&mut set, byte); }
        }
        _ => fill(&mut set, b" \t\n\r\x0c"),
    }
    set
}

#[derive(Clone, Copy)]
enum Atom { Byte(u8), Set([u64; 4]), Any(bool) }

#[derive(Clone, Copy)]
enum Ins {
    Byte(u8),
    Set([u64; 4]),
    Any(bool),
    Bol,
    Eol,
    Bound(bool),
    Split { prefer: usize, alt: usize },
    Jump(usize),
    Repeat { atom: Atom, min: u32, max: u32 },
    Match,
}

fn as_atom(expression: &Re) -> Option<Atom> {
    match expression {
        Re::Byte(byte) => Some(Atom::Byte(*byte)),
        Re::Set(set) => Some(Atom::Set(**set)),
        Re::Any(dotall) => Some(Atom::Any(*dotall)),
        _ => None,
    }
}

fn lower(expression: &Re) -> Result<Vec<Ins>, String> {
    let mut code = Vec::new();
    emit(expression, &mut code)?;
    code.push(Ins::Match);
    Ok(code)
}

fn emit(expression: &Re, code: &mut Vec<Ins>) -> Result<(), String> {
    match expression {
        Re::Empty => Ok(()),
        Re::Byte(byte) => { code.push(Ins::Byte(*byte)); Ok(()) }
        Re::Set(set) => { code.push(Ins::Set(**set)); Ok(()) }
        Re::Any(dotall) => { code.push(Ins::Any(*dotall)); Ok(()) }
        Re::Bol => { code.push(Ins::Bol); Ok(()) }
        Re::Eol => { code.push(Ins::Eol); Ok(()) }
        Re::Bound(word) => { code.push(Ins::Bound(*word)); Ok(()) }
        Re::Cat(items) => {
            for item in items { emit(item, code)?; }
            Ok(())
        }
        Re::Alt(items) => emit_alt(items, code),
        Re::Rep { inner, min, max, greedy } => emit_rep(inner, *min, *max, *greedy, code),
    }
}

fn emit_alt(items: &[Re], code: &mut Vec<Ins>) -> Result<(), String> {
    if items.is_empty() {
        return Ok(());
    }
    if items.len() == 1 {
        return emit(&items[0], code);
    }
    let split_at = code.len();
    code.push(Ins::Split { prefer: 0, alt: 0 });
    let prefer = code.len();
    emit(&items[0], code)?;
    let jump_at = code.len();
    code.push(Ins::Jump(0));
    let alt = code.len();
    emit_alt(&items[1..], code)?;
    let end = code.len();
    code[split_at] = Ins::Split { prefer, alt };
    code[jump_at] = Ins::Jump(end);
    Ok(())
}

fn emit_rep(inner: &Re, min: u32, max: u32, greedy: bool, code: &mut Vec<Ins>) -> Result<(), String> {
    if matches!(inner, Re::Empty) {
        return Ok(());
    }
    if let Some(atom) = as_atom(inner) {
        if greedy {
            code.push(Ins::Repeat { atom, min, max });
            return Ok(());
        }
    }
    let extra = if max == u32::MAX { u32::MAX } else { max.saturating_sub(min) };
    if as_atom(inner).is_none() && extra != u32::MAX && extra > 64 {
        return Err("regex bounded repeat".into());
    }
    for _ in 0..min {
        emit(inner, code)?;
    }
    if extra == 0 {
        return Ok(());
    }
    if extra == u32::MAX {
        emit_star(inner, greedy, code)
    } else if as_atom(inner).is_some() && !greedy {
        for _ in 0..extra {
            emit_optional(inner, false, code)?;
        }
        Ok(())
    } else {
        for _ in 0..extra {
            emit_optional(inner, greedy, code)?;
        }
        Ok(())
    }
}

fn emit_optional(inner: &Re, greedy: bool, code: &mut Vec<Ins>) -> Result<(), String> {
    let split_at = code.len();
    code.push(Ins::Split { prefer: 0, alt: 0 });
    let body = code.len();
    emit(inner, code)?;
    let jump_at = code.len();
    code.push(Ins::Jump(0));
    let after = code.len();
    code[jump_at] = Ins::Jump(after);
    code[split_at] = if greedy { Ins::Split { prefer: body, alt: after } } else { Ins::Split { prefer: after, alt: body } };
    Ok(())
}

fn emit_star(inner: &Re, greedy: bool, code: &mut Vec<Ins>) -> Result<(), String> {
    let split_at = code.len();
    code.push(Ins::Split { prefer: 0, alt: 0 });
    let body = code.len();
    emit(inner, code)?;
    code.push(Ins::Jump(split_at));
    let after = code.len();
    code[split_at] = if greedy { Ins::Split { prefer: body, alt: after } } else { Ins::Split { prefer: after, alt: body } };
    Ok(())
}

#[derive(Clone)]
struct RepFrame { next: usize, origin: usize, min: u32, cur: u32 }

#[derive(Clone)]
struct VmThread { pc: usize, sp: usize, stuck: u16, reps: Vec<RepFrame> }

struct VmRun { steps: u32, budget: bool }

fn atom_hit(atom: Atom, data: &[u8], sp: usize) -> bool {
    match atom {
        Atom::Byte(byte) => data.get(sp) == Some(&byte),
        Atom::Set(set) => data.get(sp).is_some_and(|byte| bit_set(&set, *byte)),
        Atom::Any(dotall) => data.get(sp).is_some_and(|byte| dotall || *byte != b'\n'),
    }
}

fn retreat(thread: &mut VmThread) -> bool {
    while let Some(frame) = thread.reps.last_mut() {
        if frame.cur > frame.min {
            frame.cur -= 1;
            thread.sp = frame.origin + frame.cur as usize;
            thread.pc = frame.next;
            thread.stuck = 0;
            return true;
        }
        thread.reps.pop();
    }
    false
}

fn vm_match(code: &[Ins], data: &[u8], start: usize, fullword: bool, run: &mut VmRun) -> Option<usize> {
    let mut stack = vec![VmThread { pc: 0, sp: start, stuck: 0, reps: Vec::new() }];
    while let Some(mut thread) = stack.pop() {
        if stack.len() > 100_000 {
            run.budget = true;
            return None;
        }
        loop {
            run.steps += 1;
            if run.steps > 2_000_000 {
                run.budget = true;
                return None;
            }
            if thread.pc >= code.len() {
                break;
            }
            let before = thread.sp;
            match code[thread.pc] {
                Ins::Match => {
                    let length = thread.sp.saturating_sub(start);
                    if length > 0 && (!fullword || fullword_ok(data, start, length)) {
                        return Some(thread.sp);
                    }
                    if !retreat(&mut thread) { break; }
                    continue;
                }
                Ins::Byte(byte) => {
                    if data.get(thread.sp) == Some(&byte) {
                        thread.sp += 1;
                        thread.pc += 1;
                    } else if !retreat(&mut thread) {
                        break;
                    }
                }
                Ins::Set(set) => {
                    if data.get(thread.sp).is_some_and(|value| bit_set(&set, *value)) {
                        thread.sp += 1;
                        thread.pc += 1;
                    } else if !retreat(&mut thread) {
                        break;
                    }
                }
                Ins::Any(dotall) => {
                    if data.get(thread.sp).is_some_and(|value| dotall || *value != b'\n') {
                        thread.sp += 1;
                        thread.pc += 1;
                    } else if !retreat(&mut thread) {
                        break;
                    }
                }
                Ins::Bol => {
                    if thread.sp == 0 { thread.pc += 1; } else if !retreat(&mut thread) { break; }
                }
                Ins::Eol => {
                    if thread.sp == data.len() { thread.pc += 1; } else if !retreat(&mut thread) { break; }
                }
                Ins::Bound(want) => {
                    let left = thread.sp > 0 && word_byte(data[thread.sp - 1]);
                    let right = thread.sp < data.len() && word_byte(data[thread.sp]);
                    if (left != right) == want { thread.pc += 1; } else if !retreat(&mut thread) { break; }
                }
                Ins::Jump(target) => { thread.pc = target; }
                Ins::Split { prefer, alt } => {
                    let mut other = thread.clone();
                    other.pc = alt;
                    stack.push(other);
                    thread.pc = prefer;
                }
                Ins::Repeat { atom, min, max } => {
                    let origin = thread.sp;
                    let mut count = 0u32;
                    let mut cursor = origin;
                    while count < max && atom_hit(atom, data, cursor) {
                        cursor += 1;
                        count += 1;
                    }
                    if count < min {
                        if !retreat(&mut thread) { break; }
                    } else {
                        thread.reps.push(RepFrame { next: thread.pc + 1, origin, min, cur: count });
                        thread.sp = origin + count as usize;
                        thread.pc += 1;
                    }
                }
            }
            if thread.sp == before { thread.stuck = thread.stuck.saturating_add(1); } else { thread.stuck = 0; }
            if thread.stuck > 1024 {
                run.budget = true;
                return None;
            }
        }
    }
    None
}

fn search_regex(data: &[u8], source: &str, nocase: bool, dotall: bool, fullword: bool, fast: bool, budget: &Budget) -> Result<Found, String> {
    let expression = match compile_regex(source, nocase, dotall) {
        Ok(expression) => expression,
        Err(reason) => return Ok(Found { hits: Vec::new(), gap: Some(reason.trim_start_matches("syntax: ").to_string()) }),
    };
    let code = match lower(&expression) {
        Ok(code) => code,
        Err(reason) => return Ok(Found { hits: Vec::new(), gap: Some(reason) }),
    };
    let mut hits = Vec::new();
    let mut pos = 0usize;
    while pos <= data.len() {
        if pos % 1024 == 0 {
            budget.check()?;
        }
        let mut run = VmRun { steps: 0, budget: false };
        if let Some(end) = vm_match(&code, data, pos, fullword, &mut run) {
            let length = end.saturating_sub(pos);
            if length > 0 {
                hits.push(Hit { offset: pos as u64, length: length as u64, hex: false });
                if fast {
                    break;
                }
                pos += length;
                continue;
            }
        } else if run.budget {
            return Ok(Found { hits, gap: Some("regex evaluation budget".into()) });
        }
        if pos == data.len() {
            break;
        }
        pos += 1;
    }
    Ok(Found { hits, gap: None })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tri { Match, Miss, Unhandled }

enum Val {
    Undef,
    Unh(String),
    Bool(bool),
    Int(i128),
    Bytes(Vec<u8>),
}

struct Ctx<'a> {
    bytes: &'a [u8],
    rules: &'a [Rule],
    found: &'a [Found],
    entry: Option<u64>,
    budget: &'a Budget,
    memo: Vec<Memo>,
    bindings: Vec<(String, i128)>,
    current: Option<usize>,
    rule_index: usize,
    seen: BTreeSet<String>,
    reasons: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Memo { Empty, Busy, Done(Tri) }

fn note(ctx: &mut Ctx, reason: &str) {
    if reason.is_empty() {
        return;
    }
    if ctx.seen.insert(reason.to_string()) {
        ctx.reasons.push(reason.to_string());
    }
}

fn is_false(value: &Val) -> bool {
    match value {
        Val::Bool(false) | Val::Int(0) => true,
        Val::Bytes(bytes) => bytes.is_empty(),
        _ => false,
    }
}

fn is_true(value: &Val) -> bool {
    match value {
        Val::Bool(flag) => *flag,
        Val::Int(number) => *number != 0,
        Val::Bytes(bytes) => !bytes.is_empty(),
        _ => false,
    }
}

fn coerce_int(value: Val) -> Val {
    match value {
        Val::Bool(true) => Val::Int(1),
        Val::Bool(false) => Val::Int(0),
        other => other,
    }
}

fn eval_rule(ctx: &mut Ctx, index: usize) -> Result<Tri, String> {
    ctx.budget.check()?;
    match ctx.memo[index] {
        Memo::Done(tri) => return Ok(tri),
        Memo::Busy => {
            note(ctx, "circular rule reference");
            return Ok(Tri::Unhandled);
        }
        Memo::Empty => {}
    }
    ctx.memo[index] = Memo::Busy;
    let saved_rule = ctx.rule_index;
    let saved_current = ctx.current;
    ctx.rule_index = index;
    ctx.current = None;
    let condition = ctx.rules[index].condition.clone();
    let value = eval_expr(ctx, &condition)?;
    let tri = match value {
        Val::Unh(reason) => {
            note(ctx, &reason);
            Tri::Unhandled
        }
        Val::Bool(true) => Tri::Match,
        Val::Int(number) if number != 0 => Tri::Match,
        Val::Bytes(bytes) if !bytes.is_empty() => Tri::Match,
        _ => Tri::Miss,
    };
    ctx.rule_index = saved_rule;
    ctx.current = saved_current;
    ctx.memo[index] = Memo::Done(tri);
    Ok(tri)
}

fn eval_expr(ctx: &mut Ctx, expression: &Expr) -> Result<Val, String> {
    ctx.budget.check()?;
    match expression {
        Expr::Bool(flag) => Ok(Val::Bool(*flag)),
        Expr::Num(number) => Ok(Val::Int(*number)),
        Expr::Filesize => Ok(Val::Int(ctx.bytes.len() as i128)),
        Expr::Entrypoint => Ok(ctx.entry.map(|value| Val::Int(value as i128)).unwrap_or(Val::Undef)),
        Expr::Literal(bytes) => Ok(Val::Bytes(bytes.clone())),
        Expr::RegexLit(_, _, _) => Ok(Val::Unh("regular expression used as a value".into())),
        Expr::Gap(name) => Ok(Val::Unh(name.clone())),
        Expr::Module(path) => Ok(Val::Unh(format!("module {}", path.first().map(String::as_str).unwrap_or("unknown")))),
        Expr::Name(name) => eval_name(ctx, name),
        Expr::Defined(inner) => match eval_expr(ctx, inner)? {
            Val::Undef => Ok(Val::Bool(false)),
            other @ Val::Unh(_) => Ok(other),
            _ => Ok(Val::Bool(true)),
        },
        Expr::Not(inner) => {
            let value = eval_expr(ctx, inner)?;
            if is_true(&value) { Ok(Val::Bool(false)) } else if is_false(&value) { Ok(Val::Bool(true)) } else { Ok(value) }
        }
        Expr::Neg(inner) => match coerce_int(eval_expr(ctx, inner)?) {
            Val::Int(number) => Ok(Val::Int(-(number as i64) as i128)),
            other => Ok(other),
        },
        Expr::BitNot(inner) => match coerce_int(eval_expr(ctx, inner)?) {
            Val::Int(number) => Ok(Val::Int((!(number as i64)) as i128)),
            other => Ok(other),
        },
        Expr::And(left, right) => {
            let left = eval_expr(ctx, left)?;
            if is_false(&left) { return Ok(Val::Bool(false)); }
            let right = eval_expr(ctx, right)?;
            if is_false(&right) { return Ok(Val::Bool(false)); }
            if let Val::Unh(reason) = left { return Ok(Val::Unh(reason)); }
            if let Val::Unh(reason) = right { return Ok(Val::Unh(reason)); }
            if matches!(left, Val::Undef) || matches!(right, Val::Undef) { return Ok(Val::Undef); }
            Ok(Val::Bool(true))
        }
        Expr::Or(left, right) => {
            let left = eval_expr(ctx, left)?;
            if is_true(&left) { return Ok(Val::Bool(true)); }
            let right = eval_expr(ctx, right)?;
            if is_true(&right) { return Ok(Val::Bool(true)); }
            if let Val::Unh(reason) = left { return Ok(Val::Unh(reason)); }
            if let Val::Unh(reason) = right { return Ok(Val::Unh(reason)); }
            if matches!(left, Val::Undef) || matches!(right, Val::Undef) { return Ok(Val::Undef); }
            Ok(Val::Bool(false))
        }
        Expr::Cmp(op, left, right) => eval_cmp(ctx, *op, left, right),
        Expr::Arith(op, left, right) => eval_arith(ctx, *op, left, right),
        Expr::StrBool(name) => string_bool(ctx, name, None),
        Expr::StrAt(name, offset) => {
            let offset = eval_expr(ctx, offset)?;
            string_bool(ctx, name, Some(offset))
        }
        Expr::StrIn(name, low, high) => {
            let low = eval_expr(ctx, low)?;
            let high = eval_expr(ctx, high)?;
            string_in(ctx, name, low, high)
        }
        Expr::Count(name) => string_count(ctx, name),
        Expr::Offset(name, index) => string_slot(ctx, name, index.as_deref(), true),
        Expr::Length(name, index) => string_slot(ctx, name, index.as_deref(), false),
        Expr::Of { quant, set, range } => eval_of(ctx, quant, set, range.as_ref()),
        Expr::For { quant, var, iter, body } => eval_for(ctx, quant, var.as_deref(), iter, body),
        Expr::Read(kind, offset) => match coerce_int(eval_expr(ctx, offset)?) {
            Val::Int(offset) => Ok(read_integer(ctx.bytes, offset, *kind)),
            other => Ok(other),
        },
    }
}

fn eval_name(ctx: &mut Ctx, name: &str) -> Result<Val, String> {
    if let Some((_, value)) = ctx.bindings.iter().rev().find(|(bound, _)| bound == name) {
        return Ok(Val::Int(*value));
    }
    let found = ctx.rules.iter().position(|rule| rule.name == name);
    if let Some(index) = found {
        return Ok(match eval_rule(ctx, index)? {
            Tri::Match => Val::Bool(true),
            Tri::Miss => Val::Bool(false),
            Tri::Unhandled => Val::Unh(String::new()),
        });
    }
    Ok(Val::Unh(format!("external variable {name}")))
}

fn selected_strings(ctx: &Ctx, name: &str) -> Vec<usize> {
    let rule = &ctx.rules[ctx.rule_index];
    if name.is_empty() {
        if let Some(current) = ctx.current {
            return vec![current];
        }
        return rule.strings.iter().enumerate().filter(|(_, item)| item.anonymous).map(|(index, _)| index).collect();
    }
    rule.strings.iter().enumerate().filter(|(_, item)| item.ident == name).map(|(index, _)| index).collect()
}

fn string_gap(ctx: &Ctx, indexes: &[usize]) -> Option<String> {
    for index in indexes {
        let job = ctx.rules[ctx.rule_index].strings[*index].job;
        if let Some(gap) = &ctx.found[job].gap {
            return Some(gap.clone());
        }
    }
    None
}

fn string_hits(ctx: &Ctx, index: usize) -> Vec<Hit> {
    let job = ctx.rules[ctx.rule_index].strings[index].job;
    ctx.found[job].hits.clone()
}

fn string_bool(ctx: &Ctx, name: &str, at: Option<Val>) -> Result<Val, String> {
    let indexes = selected_strings(ctx, name);
    if let Some(gap) = string_gap(ctx, &indexes) {
        return Ok(Val::Unh(gap));
    }
    let at = match at {
        Some(Val::Int(number)) => Some(number),
        Some(Val::Bool(flag)) => Some(if flag { 1 } else { 0 }),
        Some(Val::Unh(reason)) => return Ok(Val::Unh(reason)),
        Some(Val::Undef) => return Ok(Val::Bool(false)),
        Some(Val::Bytes(_)) => return Ok(Val::Unh("string offset is not an integer".into())),
        None => None,
    };
    let mut any = false;
    for index in indexes {
        for hit in string_hits(ctx, index) {
            if at.map(|offset| hit.offset as i128 == offset).unwrap_or(true) {
                any = true;
            }
        }
    }
    Ok(Val::Bool(any))
}

fn string_in(ctx: &Ctx, name: &str, low: Val, high: Val) -> Result<Val, String> {
    let (low, high) = match (coerce_int(low), coerce_int(high)) {
        (Val::Int(low), Val::Int(high)) => (low, high),
        (Val::Unh(reason), _) | (_, Val::Unh(reason)) => return Ok(Val::Unh(reason)),
        _ => return Ok(Val::Bool(false)),
    };
    if low > high {
        return Ok(Val::Bool(false));
    }
    let indexes = selected_strings(ctx, name);
    if let Some(gap) = string_gap(ctx, &indexes) {
        return Ok(Val::Unh(gap));
    }
    for index in indexes {
        for hit in string_hits(ctx, index) {
            let offset = hit.offset as i128;
            if offset >= low && offset <= high {
                return Ok(Val::Bool(true));
            }
        }
    }
    Ok(Val::Bool(false))
}

fn string_count(ctx: &Ctx, name: &str) -> Result<Val, String> {
    let indexes = selected_strings(ctx, name);
    if let Some(gap) = string_gap(ctx, &indexes) {
        return Ok(Val::Unh(gap));
    }
    let mut count = 0i128;
    for index in indexes {
        count += string_hits(ctx, index).len() as i128;
    }
    Ok(Val::Int(count))
}

fn string_slot(ctx: &mut Ctx, name: &str, index: Option<&Expr>, offset: bool) -> Result<Val, String> {
    let indexes = selected_strings(ctx, name);
    if let Some(gap) = string_gap(ctx, &indexes) {
        return Ok(Val::Unh(gap));
    }
    let slot = if let Some(index) = index {
        match coerce_int(eval_expr(ctx, index)?) {
            Val::Int(number) => number,
            Val::Unh(reason) => return Ok(Val::Unh(reason)),
            _ => return Ok(Val::Undef),
        }
    } else {
        1
    };
    if slot <= 0 {
        return Ok(Val::Undef);
    }
    let mut hits = Vec::new();
    for index in indexes {
        hits.extend(string_hits(ctx, index));
    }
    hits.sort_by(|left, right| left.offset.cmp(&right.offset).then(left.length.cmp(&right.length)));
    match hits.get((slot as usize) - 1) {
        Some(hit) if offset => Ok(Val::Int(hit.offset as i128)),
        Some(hit) => Ok(Val::Int(hit.length as i128)),
        None => Ok(Val::Undef),
    }
}

fn expand_set(rule: &Rule, set: &StringSet) -> Vec<usize> {
    match set {
        StringSet::Them => (0..rule.strings.len()).collect(),
        StringSet::List(items) => {
            let mut out = Vec::new();
            for item in items {
                for (index, string) in rule.strings.iter().enumerate() {
                    let ok = match item {
                        StrPat::All => true,
                        StrPat::Exact(name) => if name.is_empty() { string.anonymous } else { &string.ident == name },
                        StrPat::Prefix(name) => string.ident.starts_with(name.as_str()),
                    };
                    if ok && !out.contains(&index) {
                        out.push(index);
                    }
                }
            }
            out
        }
    }
}

struct Tally {
    yes: u128,
    no: u128,
    undef: u128,
    unh: Option<String>,
}

fn tally_quant(kind: &Quant, need: Option<i128>, tally: &Tally) -> Val {
    if let Some(reason) = &tally.unh {
        let definite = match kind {
            Quant::Any | Quant::Num(_) => tally.yes > 0 && need.map(|need| tally.yes as i128 >= need).unwrap_or(true) && !matches!(kind, Quant::Num(_)),
            Quant::All => tally.no > 0,
            Quant::None => tally.yes > 0,
        };
        if matches!(kind, Quant::Any) && tally.yes > 0 {
            return Val::Bool(true);
        }
        if matches!(kind, Quant::None) && tally.yes > 0 {
            return Val::Bool(false);
        }
        if matches!(kind, Quant::All) && tally.no > 0 {
            return Val::Bool(false);
        }
        if matches!(kind, Quant::Num(_)) {
            if let Some(need) = need {
                if tally.yes as i128 >= need {
                    return Val::Bool(true);
                }
            }
        }
        let _ = definite;
        return Val::Unh(reason.clone());
    }
    if tally.undef > 0 {
        match kind {
            Quant::Any if tally.yes > 0 => return Val::Bool(true),
            Quant::None if tally.yes > 0 => return Val::Bool(false),
            Quant::All if tally.no > 0 => return Val::Bool(false),
            Quant::Num(_) if need.is_some_and(|need| tally.yes as i128 >= need) => return Val::Bool(true),
            _ => return Val::Undef,
        }
    }
    match kind {
        Quant::Any => Val::Bool(tally.yes > 0),
        Quant::All => Val::Bool(tally.no == 0),
        Quant::None => Val::Bool(tally.yes == 0),
        Quant::Num(_) => Val::Bool(need.is_some_and(|need| need >= 0 && tally.yes as i128 >= need)),
    }
}

fn record_bool(tally: &mut Tally, value: Val) {
    match value {
        Val::Unh(reason) => {
            if tally.unh.is_none() { tally.unh = Some(reason); }
        }
        Val::Undef => tally.undef += 1,
        value if is_true(&value) => tally.yes += 1,
        value if is_false(&value) => tally.no += 1,
        _ => tally.undef += 1,
    }
}

fn quant_need(ctx: &mut Ctx, quant: &Quant) -> Result<Option<i128>, String> {
    match quant {
        Quant::Num(expression) => match coerce_int(eval_expr(ctx, expression)?) {
            Val::Int(number) => Ok(Some(number)),
            Val::Unh(reason) => Err(reason),
            _ => Ok(None),
        },
        _ => Ok(None),
    }
}

fn eval_of(ctx: &mut Ctx, quant: &Quant, set: &StringSet, range: Option<&(Box<Expr>, Box<Expr>)>) -> Result<Val, String> {
    let need = match quant_need(ctx, quant) {
        Ok(need) => need,
        Err(reason) if reason.starts_with('{') => return Err(reason),
        Err(reason) => return Ok(Val::Unh(reason)),
    };
    if matches!(quant, Quant::Num(_)) && need.is_none() {
        return Ok(Val::Undef);
    }
    let indexes = expand_set(&ctx.rules[ctx.rule_index], set);
    let bounds = if let Some((low, high)) = range {
        let low = eval_expr(ctx, low)?;
        let high = eval_expr(ctx, high)?;
        match (coerce_int(low), coerce_int(high)) {
            (Val::Int(low), Val::Int(high)) => Some((low, high)),
            (Val::Unh(reason), _) | (_, Val::Unh(reason)) => return Ok(Val::Unh(reason)),
            _ => return Ok(Val::Undef),
        }
    } else {
        None
    };
    let mut tally = Tally { yes: 0, no: 0, undef: 0, unh: None };
    for index in indexes {
        let job = ctx.rules[ctx.rule_index].strings[index].job;
        if let Some(gap) = &ctx.found[job].gap {
            record_bool(&mut tally, Val::Unh(gap.clone()));
            continue;
        }
        let hits = string_hits(ctx, index);
        let yes = if let Some((low, high)) = bounds {
            low <= high && hits.iter().any(|hit| {
                let offset = hit.offset as i128;
                offset >= low && offset <= high
            })
        } else {
            !hits.is_empty()
        };
        record_bool(&mut tally, Val::Bool(yes));
    }
    Ok(tally_quant(quant, need, &tally))
}

fn eval_for(ctx: &mut Ctx, quant: &Quant, var: Option<&str>, iter: &Iter, body: &Expr) -> Result<Val, String> {
    let need = match quant_need(ctx, quant) {
        Ok(need) => need,
        Err(reason) if reason.starts_with('{') => return Err(reason),
        Err(reason) => return Ok(Val::Unh(reason)),
    };
    if matches!(quant, Quant::Num(_)) && need.is_none() {
        return Ok(Val::Undef);
    }
    let mut tally = Tally { yes: 0, no: 0, undef: 0, unh: None };
    match iter {
        Iter::Strings(set) => {
            let indexes = expand_set(&ctx.rules[ctx.rule_index], set);
            for index in indexes {
                let saved = ctx.current;
                ctx.current = Some(index);
                let value = eval_expr(ctx, body)?;
                ctx.current = saved;
                record_bool(&mut tally, value);
                if short_quant(quant, need, &tally) { break; }
            }
        }
        Iter::List(items) => {
            for item in items {
                match coerce_int(eval_expr(ctx, item)?) {
                    Val::Int(number) => tally = push_binding(ctx, var, number, body, tally)?,
                    Val::Unh(reason) => record_bool(&mut tally, Val::Unh(reason)),
                    _ => record_bool(&mut tally, Val::Undef),
                }
                if short_quant(quant, need, &tally) { break; }
            }
        }
        Iter::Range(low, high) => {
            let low = eval_expr(ctx, low)?;
            let high = eval_expr(ctx, high)?;
            match (coerce_int(low), coerce_int(high)) {
                (Val::Int(low), Val::Int(high)) => {
                    if low <= high {
                        let mut cursor = low;
                        let mut steps = 0u32;
                        loop {
                            steps += 1;
                            if steps % 64 == 0 { ctx.budget.check()?; }
                            tally = push_binding(ctx, var, cursor, body, tally)?;
                            if short_quant(quant, need, &tally) || cursor == high || cursor == i128::MAX {
                                break;
                            }
                            cursor += 1;
                        }
                    }
                }
                (Val::Unh(reason), _) | (_, Val::Unh(reason)) => return Ok(Val::Unh(reason)),
                _ => return Ok(Val::Undef),
            }
        }
    }
    Ok(tally_quant(quant, need, &tally))
}

fn short_quant(quant: &Quant, need: Option<i128>, tally: &Tally) -> bool {
    match quant {
        Quant::Any => tally.yes > 0,
        Quant::None => false,
        Quant::All => tally.no > 0,
        Quant::Num(_) => need.is_some_and(|need| tally.yes as i128 >= need),
    }
}

fn push_binding(ctx: &mut Ctx, var: Option<&str>, number: i128, body: &Expr, mut tally: Tally) -> Result<Tally, String> {
    if let Some(var) = var {
        ctx.bindings.push((var.to_string(), number));
    }
    let value = eval_expr(ctx, body)?;
    if var.is_some() {
        ctx.bindings.pop();
    }
    record_bool(&mut tally, value);
    Ok(tally)
}

fn eval_cmp(ctx: &mut Ctx, op: Cmp, left: &Expr, right: &Expr) -> Result<Val, String> {
    if op == Cmp::Matches {
        let left = eval_expr(ctx, left)?;
        let Expr::RegexLit(source, nocase, dotall) = right else {
            return Ok(Val::Unh("matches requires a regular expression".into()));
        };
        let bytes = match left {
            Val::Bytes(bytes) => bytes,
            Val::Unh(reason) => return Ok(Val::Unh(reason)),
            Val::Undef => return Ok(Val::Bool(false)),
            _ => return Ok(Val::Unh("matches requires text".into())),
        };
        return match search_regex(&bytes, source, *nocase, *dotall, false, true, ctx.budget)? {
            Found { gap: Some(gap), .. } => Ok(Val::Unh(gap)),
            Found { hits, .. } => Ok(Val::Bool(!hits.is_empty())),
        };
    }
    let left = eval_expr(ctx, left)?;
    let right = eval_expr(ctx, right)?;
    if let Val::Unh(reason) = left { return Ok(Val::Unh(reason)); }
    if let Val::Unh(reason) = right { return Ok(Val::Unh(reason)); }
    if matches!(left, Val::Undef) || matches!(right, Val::Undef) {
        return Ok(Val::Bool(false));
    }
    if matches!(op, Cmp::Contains | Cmp::IContains | Cmp::Starts | Cmp::Ends | Cmp::IStarts | Cmp::IEnds | Cmp::IEq) {
        let (Some(left), Some(right)) = (as_bytes(left), as_bytes(right)) else {
            return Ok(Val::Unh("text operator requires text".into()));
        };
        let ignore = matches!(op, Cmp::IContains | Cmp::IStarts | Cmp::IEnds | Cmp::IEq);
        let left = if ignore { left.iter().copied().map(ascii_fold).collect() } else { left };
        let right = if ignore { right.iter().copied().map(ascii_fold).collect() } else { right };
        let flag = match op {
            Cmp::Contains | Cmp::IContains => left.windows(right.len()).any(|window| window == right.as_slice()) || right.is_empty(),
            Cmp::Starts | Cmp::IStarts => left.starts_with(&right),
            Cmp::Ends | Cmp::IEnds => left.ends_with(&right),
            _ => left == right,
        };
        return Ok(Val::Bool(flag));
    }
    match (coerce_int(left), coerce_int(right)) {
        (Val::Int(left), Val::Int(right)) => Ok(Val::Bool(match op {
            Cmp::Eq => left == right,
            Cmp::Ne => left != right,
            Cmp::Lt => left < right,
            Cmp::Le => left <= right,
            Cmp::Gt => left > right,
            Cmp::Ge => left >= right,
            _ => false,
        })),
        (Val::Bytes(left), Val::Bytes(right)) if matches!(op, Cmp::Eq | Cmp::Ne) => Ok(Val::Bool(if op == Cmp::Eq { left == right } else { left != right })),
        _ => Ok(Val::Unh("comparison operands are not integers".into())),
    }
}

fn as_bytes(value: Val) -> Option<Vec<u8>> {
    match value {
        Val::Bytes(bytes) => Some(bytes),
        _ => None,
    }
}

fn eval_arith(ctx: &mut Ctx, op: Arith, left: &Expr, right: &Expr) -> Result<Val, String> {
    let left = coerce_int(eval_expr(ctx, left)?);
    let right = coerce_int(eval_expr(ctx, right)?);
    match (left, right) {
        (Val::Unh(reason), _) | (_, Val::Unh(reason)) => Ok(Val::Unh(reason)),
        (Val::Int(left), Val::Int(right)) => {
            let left = left as i64;
            let right = right as i64;
            let value = match op {
                Arith::Add => left.wrapping_add(right),
                Arith::Sub => left.wrapping_sub(right),
                Arith::Mul => left.wrapping_mul(right),
                Arith::BitAnd => left & right,
                Arith::BitOr => left | right,
                Arith::BitXor => left ^ right,
                Arith::Shl => {
                    if !(0..64).contains(&right) { return Ok(Val::Undef); }
                    left.wrapping_shl(right as u32)
                }
                Arith::Shr => {
                    if !(0..64).contains(&right) { return Ok(Val::Undef); }
                    left.wrapping_shr(right as u32)
                }
                Arith::Div => return Ok(left.checked_div(right).map(|value| Val::Int(value as i128)).unwrap_or(Val::Undef)),
                Arith::Mod => return Ok(left.checked_rem(right).map(|value| Val::Int(value as i128)).unwrap_or(Val::Undef)),
            };
            Ok(Val::Int(value as i128))
        }
        (Val::Undef, _) | (_, Val::Undef) => Ok(Val::Undef),
        _ => Ok(Val::Unh("arithmetic requires integers".into())),
    }
}

fn read_integer(bytes: &[u8], offset: i128, kind: IntKind) -> Val {
    if offset < 0 {
        return Val::Undef;
    }
    let offset = offset as usize;
    let (width, signed, big) = match kind {
        IntKind::I8 => (1, true, false),
        IntKind::U8 => (1, false, false),
        IntKind::I16 => (2, true, false),
        IntKind::U16 => (2, false, false),
        IntKind::I16Be => (2, true, true),
        IntKind::U16Be => (2, false, true),
        IntKind::I32 => (4, true, false),
        IntKind::U32 => (4, false, false),
        IntKind::I32Be => (4, true, true),
        IntKind::U32Be => (4, false, true),
    };
    if offset.saturating_add(width) > bytes.len() {
        return Val::Undef;
    }
    let slice = &bytes[offset..offset + width];
    let mut raw = 0i128;
    if big {
        for byte in slice { raw = (raw << 8) | *byte as i128; }
    } else {
        for (index, byte) in slice.iter().enumerate() { raw |= (*byte as i128) << (8 * index); }
    }
    if signed {
        let sign = 1i128 << (width * 8 - 1);
        if raw & sign != 0 { raw -= sign << 1; }
    }
    Val::Int(raw)
}

fn display_text(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        if (0x20..0x7f).contains(byte) && *byte != b'\\' {
            out.push(*byte as char);
        } else if *byte == b'\\' {
            out.push_str("\\\\");
        } else {
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    out
}

fn display_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect::<Vec<_>>().join(" ")
}

fn display_hit(data: &[u8], hit: &Hit) -> String {
    let start = hit.offset as usize;
    if start >= data.len() {
        return String::new();
    }
    let end = start.saturating_add(hit.length as usize).min(data.len());
    let slice = &data[start..end];
    let truncated = slice.len() > DISPLAY_CAP;
    let shown = if truncated { &slice[..DISPLAY_CAP] } else { slice };
    let mut text = if hit.hex { display_hex(shown) } else { display_text(shown) };
    if truncated {
        text.push_str("...");
    }
    text
}

struct OutRule {
    name: String,
    tags: Vec<String>,
    meta: Vec<Json>,
    count: u64,
    strings: Vec<Json>,
}

fn build_report(target: &Loaded, sources: &[Loaded], rules: &[Rule], _jobs: &[Job], found: &[Found], fast_scan: bool, entry: Option<u64>, warnings: &[String], max_matches: &Limit, max_output_bytes: &Limit, command_timeout_ms: Limit, max_file_bytes: u64, budget: &Budget) -> Result<Json, String> {
    let mut ctx = Ctx {
        bytes: &target.bytes,
        rules,
        found,
        entry,
        budget,
        memo: vec![Memo::Empty; rules.len()],
        bindings: Vec::new(),
        current: None,
        rule_index: 0,
        seen: BTreeSet::new(),
        reasons: Vec::new(),
    };
    let mut decisions = Vec::with_capacity(rules.len());
    for index in 0..rules.len() {
        decisions.push(eval_rule(&mut ctx, index)?);
    }
    let global_miss = rules.iter().zip(&decisions).any(|(rule, tri)| rule.global && *tri == Tri::Miss);
    let global_unhandled = rules.iter().zip(&decisions).any(|(rule, tri)| rule.global && *tri == Tri::Unhandled);
    let mut private_hit = false;
    for rule in rules {
        for string in &rule.strings {
            if string.private && !found[string.job].hits.is_empty() {
                private_hit = true;
            }
        }
    }
    let mut listed_rules = Vec::new();
    let mut string_matches = 0u64;
    if !global_miss && !global_unhandled {
        for (rule, tri) in rules.iter().zip(&decisions) {
            if rule.private || *tri != Tri::Match {
                continue;
            }
            let mut count = 0u64;
            let mut strings = Vec::new();
            for string in &rule.strings {
                if string.private {
                    continue;
                }
                let hits = &found[string.job].hits;
                count += hits.len() as u64;
                for hit in hits {
                    strings.push(obj(vec![
                        ("identifier", s(&format!("${}", string.ident))),
                        ("file_offset", n_u64(hit.offset)),
                        ("length", n_u64(hit.length)),
                        ("data", s(&display_hit(&target.bytes, hit))),
                    ]));
                }
            }
            string_matches += count;
            listed_rules.push(OutRule {
                name: rule.name.clone(),
                tags: rule.tags.clone(),
                meta: rule.meta.iter().map(|item| obj(vec![
                    ("identifier", s(&item.identifier)),
                    ("type", s(item.type_name)),
                    ("value", item.value.clone()),
                ])).collect(),
                count,
                strings,
            });
        }
    }
    let listed_cap = max_matches.value;
    let mut listed_total = 0u64;
    for rule in &mut listed_rules {
        if listed_total >= listed_cap {
            rule.strings.clear();
            continue;
        }
        let room = listed_cap - listed_total;
        if rule.strings.len() as u64 > room {
            rule.strings.truncate(room as usize);
        }
        listed_total += rule.strings.len() as u64;
    }
    let mut limitations = vec!["Rules were matched in this process against the file bytes. The file was not executed and an external yara program was not started.".to_string()];
    if fast_scan {
        limitations.push("fast_scan kept the first match of each string, so string_match_count values are lower bounds.".into());
    }
    if private_hit {
        limitations.push("Private string matches are omitted from strings and from the string match counts.".into());
    }
    if global_miss {
        limitations.push("A global rule did not match, so no rules are reported.".into());
    }
    if global_unhandled {
        limitations.push("A global rule depends on a construct this scanner does not evaluate, so no rules are reported.".into());
    }
    if !ctx.reasons.is_empty() {
        limitations.push(format!("These constructs are not evaluated: {}.", ctx.reasons.join(", ")));
    }
    let mut unlisted = string_matches.saturating_sub(listed_total);
    if unlisted > 0 {
        limitations.push(format!("{unlisted} string matches are counted and not listed because max_matches is {}.", max_matches.value));
    }
    let mut partial = fast_scan || !ctx.reasons.is_empty() || unlisted > 0 || global_unhandled;
    let render = |rules: &[OutRule], limitations: &[String], reasons: &[String], listed: u64, partial: bool| {
        let matches = rules.iter().map(|rule| obj(vec![
            ("rule", s(&rule.name)),
            ("tags", Arr(rule.tags.iter().map(|tag| s(tag)).collect())),
            ("meta", Arr(rule.meta.clone())),
            ("string_match_count", n_u64(rule.count)),
            ("strings", Arr(rule.strings.clone())),
        ])).collect();
        let status = if partial { "partial" } else { "complete" };
        obj(vec![
            ("artifact", obj(vec![("path", s(&target.path)), ("sha256", s(&target.sha256)), ("bytes", n_u64(target.bytes.len() as u64))])),
            ("rule_files", Arr(sources.iter().map(|source| obj(vec![("path", s(&source.path)), ("sha256", s(&source.sha256)), ("bytes", n_u64(source.bytes.len() as u64))])).collect())),
            ("fast_scan", Bool(fast_scan)),
            ("matches", Arr(matches)),
            ("coverage", obj(vec![
                ("status", s(status)),
                ("matched_rules", n_u64(rules.len() as u64)),
                ("string_matches", n_u64(string_matches)),
                ("listed_string_matches", n_u64(listed)),
            ])),
            ("limits", obj(vec![
                ("command_timeout_ms", obj(vec![("value", n_u64(command_timeout_ms.value)), ("source", s(command_timeout_ms.source))])),
                ("max_output_bytes", obj(vec![("value", n_u64(max_output_bytes.value)), ("source", s(max_output_bytes.source))])),
                ("max_matches", obj(vec![("value", n_u64(max_matches.value)), ("source", s(max_matches.source))])),
                ("max_file_bytes", n_u64(max_file_bytes)),
            ])),
            ("warnings", Arr(warnings.iter().map(|line| s(line)).collect())),
            ("limitations", Arr(limitations.iter().map(|line| s(line)).collect())),
            ("unhandled", Arr(reasons.iter().map(|line| s(line)).collect())),
        ])
    };
    let mut rendered = render(&listed_rules, &limitations, &ctx.reasons, listed_total, partial);
    while rendered.string().len() as u64 > max_output_bytes.value {
        let listed_now: usize = listed_rules.iter().map(|rule| rule.strings.len()).sum();
        if listed_now == 0 {
            return Err(error_object(
                "resource_exhausted",
                "resource",
                &format!("The result exceeds max_output_bytes ({} bytes).", max_output_bytes.value),
                false,
                "Raise max_output_bytes or lower max_matches, then retry.",
                vec![("max_output_bytes", n_u64(max_output_bytes.value))],
            ));
        }
        let over = rendered.string().len() as u64 - max_output_bytes.value;
        let drop_count = ((over / 48).max(1) as usize).min(listed_now);
        let mut remaining = drop_count;
        for rule in listed_rules.iter_mut().rev() {
            while remaining > 0 && !rule.strings.is_empty() {
                rule.strings.pop();
                remaining -= 1;
                listed_total = listed_total.saturating_sub(1);
            }
        }
        unlisted = string_matches.saturating_sub(listed_total);
        limitations.retain(|line| !line.contains("max_output_bytes"));
        limitations.push(format!("The result was shortened to max_output_bytes; {unlisted} counted string matches are not listed."));
        partial = true;
        rendered = render(&listed_rules, &limitations, &ctx.reasons, listed_total, partial);
    }
    Ok(rendered)
}
