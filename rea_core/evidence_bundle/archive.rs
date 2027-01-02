use crate::Json;
use crate::Json::*;
use std::collections::BTreeSet;

const MEMBER_LIMIT: usize = 64 * 1024 * 1024;
const ARCHIVE_MEMBER_LIMIT: usize = 65_536;

pub(super) struct Member {
    pub(super) name: String,
    pub(super) data: Vec<u8>,
    pub(super) depth: usize,
}

pub(super) fn kind(name: &str, bytes: &[u8]) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".asar") { return Some("asar"); }
    if lower.ends_with(".zip") || lower.ends_with(".apk") || lower.ends_with(".ipa") || lower.ends_with(".appx") || lower.ends_with(".msix") || lower.ends_with(".jar") || lower.ends_with(".nupkg") || lower.ends_with(".vsix") || lower.ends_with(".whl") || lower.ends_with(".crx") || bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") { return Some("zip"); }
    None
}

pub(super) fn extract(name: &str, bytes: &[u8], depth: usize) -> Result<Vec<Member>, String> {
    match kind(name, bytes) {
        Some("asar") => extract_asar(bytes, depth),
        Some("zip") => extract_zip(bytes, depth),
        _ => Err("Unrecognized package format".into()),
    }
}

fn extract_asar(bytes: &[u8], depth: usize) -> Result<Vec<Member>, String> {
    if u32_at(bytes,0)?!=4 { return Err("ASAR size pickle is invalid".into()); }
    let header_size = u32_at(bytes, 4)? as usize;
    if header_size < 8 || header_size > 16 * 1024 * 1024 { return Err("ASAR header size is outside the reader allowance".into()); }
    let pickle_start=8usize;
    let pickle_end = pickle_start.checked_add(header_size).ok_or("ASAR header length overflows")?;
    let pickle = bytes.get(pickle_start..pickle_end).ok_or("ASAR header is truncated")?;
    let padded_string_size = u32_at(pickle, 0)? as usize;
    let json_length = u32_at(pickle, 4)? as usize;
    let json_start = 8usize;
    let json_end = json_start.checked_add(json_length).ok_or("ASAR JSON length overflows")?;
    if padded_string_size != 4usize.checked_add((json_length + 3) & !3).ok_or("ASAR string size overflows")? || json_end > pickle.len() { return Err("ASAR Pickle string length is inconsistent".into()); }
    let header_json = std::str::from_utf8(pickle.get(json_start..json_end).ok_or("ASAR JSON header is truncated")?).map_err(|_| "ASAR JSON header is not UTF-8")?;
    let parsed = crate::parse(header_json).map_err(|_| "ASAR JSON header is invalid")?;
    let files = field(&parsed, "files").ok_or("ASAR root has no files object")?;
    let payload_at = pickle_end;
    let mut members = Vec::new();
    let mut seen = BTreeSet::new();
    let mut expanded_total = 0usize;
    walk_asar(files, "", payload_at, bytes, depth, &mut members, &mut seen, &mut expanded_total)?;
    Ok(members)
}

fn walk_asar(tree: &Json, parent: &str, payload_at: usize, bytes: &[u8], depth: usize, out: &mut Vec<Member>, seen: &mut BTreeSet<String>, expanded_total: &mut usize) -> Result<(), String> {
    let Obj(entries) = tree else { return Err("ASAR files entry is not an object".into()); };
    for (name, entry) in entries {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') || name.contains('\0') { return Err("ASAR contains an unsafe member name".into()); }
        let path = if parent.is_empty() { name.clone() } else { format!("{parent}/{name}") };
        if !seen.insert(path.clone()) { return Err("ASAR contains a duplicate path".into()); }
        if seen.len() > ARCHIVE_MEMBER_LIMIT { return Err("ASAR member allowance was reached".into()); }
        if field(entry, "files").is_some() {
            walk_asar(field(entry, "files").unwrap(), &path, payload_at, bytes, depth, out, seen, expanded_total)?;
            continue;
        }
        if field(entry, "unpacked").is_some_and(|v| *v == Bool(true)) || field(entry, "link").is_some() { return Err("ASAR contains an unpacked or linked member".into()); }
        let size = number(field(entry, "size").ok_or("ASAR member has no size")?)?;
        if size > MEMBER_LIMIT { return Err("ASAR member exceeds the scan allowance".into()); }
        let offset = field(entry, "offset").and_then(string).ok_or("ASAR member has no data offset")?.parse::<usize>().map_err(|_| "ASAR member offset is invalid")?;
        let start = payload_at.checked_add(offset).ok_or("ASAR data offset overflows")?;
        let end = start.checked_add(size).ok_or("ASAR member length overflows")?;
        let data = bytes.get(start..end).ok_or("ASAR member extends beyond the archive")?.to_vec();
        *expanded_total = expanded_total.saturating_add(data.len());
        if *expanded_total > 536_870_912 { return Err("ASAR expanded data exceeds the package scan allowance".into()); }
        out.push(Member { name: path, data, depth });
    }
    Ok(())
}

fn extract_zip(bytes: &[u8], depth: usize) -> Result<Vec<Member>, String> {
    if bytes.len() > 1_073_741_824 { return Err("ZIP exceeds the archive scan allowance".into()); }
    let eocd = bytes.windows(4).rposition(|window| window == b"PK\x05\x06").ok_or("ZIP end record is missing")?;
    if eocd + 22 > bytes.len() { return Err("ZIP end record is truncated".into()); }
    let comment_len = u16_at(bytes, eocd + 20)? as usize;
    if eocd.checked_add(22 + comment_len).is_none_or(|end| end != bytes.len()) { return Err("ZIP end record length is inconsistent".into()); }
    let disk = u16_at(bytes, eocd + 4)?;
    let directory_disk = u16_at(bytes, eocd + 6)?;
    let count_disk = u16_at(bytes, eocd + 8)? as usize;
    let count = u16_at(bytes, eocd + 10)? as usize;
    let directory_size = u32_at(bytes, eocd + 12)? as usize;
    let directory_at = u32_at(bytes, eocd + 16)? as usize;
    if disk != 0 || directory_disk != 0 || count_disk != count || count == u16::MAX as usize || directory_size == u32::MAX as usize || directory_at == u32::MAX as usize { return Err("Multi-disk and ZIP64 archives are not decoded".into()); }
    if count > ARCHIVE_MEMBER_LIMIT { return Err("ZIP member allowance was reached".into()); }
    let directory_end = directory_at.checked_add(directory_size).ok_or("ZIP directory overflows")?;
    if directory_end > eocd { return Err("ZIP directory is outside the archive".into()); }
    let mut at = directory_at;
    let mut out = Vec::new();
    let mut expanded_total = 0usize;
    let mut names = BTreeSet::new();
    for _ in 0..count {
        if bytes.get(at..at + 4) != Some(b"PK\x01\x02") { return Err("ZIP directory entry is truncated or invalid".into()); }
        let flags = u16_at(bytes, at + 8)?;
        let method = u16_at(bytes, at + 10)?;
        let crc = u32_at(bytes, at + 16)?;
        let compressed = u32_at(bytes, at + 20)? as usize;
        let uncompressed = u32_at(bytes, at + 24)? as usize;
        let name_len = u16_at(bytes, at + 28)? as usize;
        let extra_len = u16_at(bytes, at + 30)? as usize;
        let note_len = u16_at(bytes, at + 32)? as usize;
        let local_at = u32_at(bytes, at + 42)? as usize;
        let name_start = at + 46;
        let name_end = name_start.checked_add(name_len).ok_or("ZIP name length overflows")?;
        let entry_end = name_end.checked_add(extra_len).and_then(|v| v.checked_add(note_len)).ok_or("ZIP entry length overflows")?;
        if entry_end > directory_end { return Err("ZIP directory entry exceeds its bounds".into()); }
        let name = std::str::from_utf8(bytes.get(name_start..name_end).ok_or("ZIP name is truncated")?).map_err(|_| "ZIP member name is not UTF-8")?.replace('\\', "/");
        at = entry_end;
        if name.ends_with('/') { continue; }
        if !safe_zip_path(&name) { return Err("ZIP contains an unsafe member path".into()); }
        if !names.insert(name.clone()) { return Err("ZIP contains duplicate member paths".into()); }
        if flags & 1 != 0 { return Err("ZIP member is encrypted".into()); }
        if uncompressed > MEMBER_LIMIT || compressed > MEMBER_LIMIT { return Err("ZIP member exceeds the scan allowance".into()); }
        if bytes.get(local_at..local_at + 4) != Some(b"PK\x03\x04") { return Err("ZIP local header is missing".into()); }
        let local_flags = u16_at(bytes, local_at + 6)?;
        let local_method = u16_at(bytes, local_at + 8)?;
        let local_name_len = u16_at(bytes, local_at + 26)? as usize;
        let local_extra_len = u16_at(bytes, local_at + 28)? as usize;
        let data_at = local_at.checked_add(30 + local_name_len + local_extra_len).ok_or("ZIP data offset overflows")?;
        let local_name = std::str::from_utf8(bytes.get(local_at + 30..local_at + 30 + local_name_len).ok_or("ZIP local name is truncated")?).map_err(|_| "ZIP local member name is not UTF-8")?.replace('\\', "/");
        if local_name != name || local_method != method || (local_flags ^ flags) & !8 != 0 { return Err("ZIP local and central headers disagree".into()); }
        let data_end = data_at.checked_add(compressed).ok_or("ZIP compressed length overflows")?;
        let compressed_bytes = bytes.get(data_at..data_end).ok_or("ZIP member data is truncated")?;
        let data = match method {
            0 if compressed == uncompressed => compressed_bytes.to_vec(),
            8 => inflate(compressed_bytes, uncompressed)?,
            _ => return Err("ZIP member compression method is unsupported".into()),
        };
        if crc32(&data) != crc { return Err("ZIP member checksum does not match".into()); }
        expanded_total = expanded_total.saturating_add(data.len());
        if expanded_total > 536_870_912 { return Err("ZIP expanded data exceeds the package scan allowance".into()); }
        out.push(Member { name, data, depth });
    }
    if at != directory_end { return Err("ZIP directory size does not match its entries".into()); }
    Ok(out)
}

fn safe_zip_path(name: &str) -> bool { !name.is_empty() && !name.starts_with('/') && !name.split('/').any(|part| part.is_empty() || part == "." || part == "..") }
fn field<'a>(value: &'a Json, key: &str) -> Option<&'a Json> { match value { Obj(map) => map.get(key), _ => None } }
fn string(value: &Json) -> Option<&str> { value.text().ok() }
fn number(value: &Json) -> Result<usize, String> { match value { Num(raw) => raw.parse::<usize>().map_err(|_| "ASAR member size is invalid".into()), _ => Err("ASAR member size is invalid".into()) } }
fn u16_at(bytes: &[u8], at: usize) -> Result<u16, String> { let raw = bytes.get(at..at.checked_add(2).ok_or("ZIP offset overflows")?).ok_or("ZIP field is truncated")?; Ok(u16::from_le_bytes([raw[0], raw[1]])) }
fn u32_at(bytes: &[u8], at: usize) -> Result<u32, String> { let raw = bytes.get(at..at.checked_add(4).ok_or("archive offset overflows")?).ok_or("archive field is truncated")?; Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])) }

struct Bits<'a> { bytes: &'a [u8], at: usize }
impl Bits<'_> {
    fn take(&mut self, count: usize) -> Result<usize, String> {
        let end = self.at.checked_add(count).ok_or("deflate stream is truncated")?;
        if count > 16 || end > self.bytes.len().saturating_mul(8) { return Err("deflate stream is truncated".into()); }
        let mut value = 0usize;
        for shift in 0..count { value |= usize::from((self.bytes[self.at / 8] >> (self.at % 8)) & 1) << shift; self.at += 1; }
        Ok(value)
    }
}

struct Codes { counts: [usize; 16], first: [usize; 16], offsets: [usize; 16], symbols: Vec<usize> }
impl Codes {
    fn new(lengths: &[usize], allow_single: bool, allow_empty: bool) -> Result<Self, String> {
        let mut counts = [0usize; 16];
        for &length in lengths { if length > 15 { return Err("deflate code length is invalid".into()); } if length != 0 { counts[length] += 1; } }
        let size = counts.iter().sum::<usize>();
        let mut left = 1isize;
        for count in &counts[1..] { left = (left << 1) - *count as isize; if left < 0 { return Err("deflate codes are oversubscribed".into()); } }
        if left != 0 && !(allow_single && size == 1 && counts[1] == 1) && !(allow_empty && size == 0) { return Err("deflate codes are incomplete".into()); }
        let mut first = [0usize; 16]; let mut offsets = [0usize; 16];
        for length in 1..16 { first[length] = first[length - 1].checked_add(counts[length - 1]).ok_or("deflate code table overflows")?.checked_shl(1).ok_or("deflate code table overflows")?; offsets[length] = offsets[length - 1].checked_add(counts[length - 1]).ok_or("deflate code table overflows")?; }
        let mut symbols = vec![0; size]; let mut next = offsets;
        for (symbol, &length) in lengths.iter().enumerate() { if length != 0 { let slot = next[length]; *symbols.get_mut(slot).ok_or("deflate symbol table is invalid")? = symbol; next[length] += 1; } }
        Ok(Self { counts, first, offsets, symbols })
    }
    fn symbol(&self, bits: &mut Bits<'_>) -> Result<usize, String> {
        let mut code = 0usize;
        for length in 1..16 { code = (code << 1) | bits.take(1)?; if code >= self.first[length] { let index = code - self.first[length]; if index < self.counts[length] { return self.symbols.get(self.offsets[length] + index).copied().ok_or_else(|| "deflate symbol is invalid".into()); } } }
        Err("deflate symbol is invalid".into())
    }
}

fn inflate(bytes: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    if expected > MEMBER_LIMIT || bytes.len() > MEMBER_LIMIT { return Err("deflate member exceeds its allowance".into()); }
    let mut bits = Bits { bytes, at: 0 }; let mut output = Vec::with_capacity(expected.min(1_048_576));
    let mut fixed_literals = [8usize; 288]; fixed_literals[144..256].fill(9); fixed_literals[256..280].fill(7);
    let fixed = (Codes::new(&fixed_literals, false, false)?, Codes::new(&[5; 32], false, false)?);
    loop {
        let final_block = bits.take(1)? != 0;
        match bits.take(2)? {
            0 => { bits.at = bits.at.checked_add(7).ok_or("deflate offset overflows")? & !7; let length = bits.take(16)?; if length ^ bits.take(16)? != 0xffff { return Err("stored deflate length is inconsistent".into()); } let start = bits.at / 8; let end = start.checked_add(length).ok_or("stored block length overflows")?; if output.len().checked_add(length).is_none_or(|size| size > expected) { return Err("deflate output exceeds declared size".into()); } output.extend_from_slice(bytes.get(start..end).ok_or("stored deflate data is truncated")?); bits.at = bits.at.checked_add(length * 8).ok_or("deflate offset overflows")?; }
            kind @ (1 | 2) => {
                let dynamic; let (literal, distance) = if kind == 1 { (&fixed.0, &fixed.1) } else { dynamic = dynamic_codes(&mut bits)?; (&dynamic.0, &dynamic.1) };
                loop { match literal.symbol(&mut bits)? {
                    symbol @ 0..=255 => { if output.len() == expected { return Err("deflate output exceeds declared size".into()); } output.push(symbol as u8); },
                    256 => break,
                    symbol @ 257..=285 => { const BASE: [usize;29]=[3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258]; const EXTRA: [usize;29]=[0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0]; let length=BASE[symbol-257].checked_add(bits.take(EXTRA[symbol-257])?).ok_or("deflate length overflows")?; let ds=distance.symbol(&mut bits)?; if ds>29{return Err("deflate distance symbol is reserved".into());} let extra=if ds<4{0}else{ds/2-1}; let factor=1usize.checked_shl(extra as u32).ok_or("deflate distance overflows")?; let base=if ds<4{ds+1}else{(2+ds%2)*factor+1}; let back=base.checked_add(bits.take(extra)?).ok_or("deflate distance overflows")?; if back==0||back>output.len()||output.len().checked_add(length).is_none_or(|size|size>expected){return Err("deflate back-reference is outside output".into());} for _ in 0..length {let byte=output[output.len()-back];output.push(byte);} },
                    _ => return Err("deflate literal symbol is reserved".into()),
                } }
            }
            _ => return Err("deflate block type is reserved".into()),
        }
        if final_block { break; }
    }
    if output.len() != expected || bits.at.saturating_add(7)/8 != bytes.len() { return Err("deflate output size or trailing data is inconsistent".into()); }
    Ok(output)
}

fn dynamic_codes(bits: &mut Bits<'_>) -> Result<(Codes, Codes), String> {
    let literal_count = bits.take(5)?.checked_add(257).ok_or("deflate table size overflows")?;
    let distance_count = bits.take(5)?.checked_add(1).ok_or("deflate table size overflows")?;
    if literal_count > 286 { return Err("deflate literal count is reserved".into()); }
    let code_count = bits.take(4)?.checked_add(4).ok_or("deflate table size overflows")?;
    let order = [16usize,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];
    if code_count > order.len() { return Err("deflate code length count is reserved".into()); }
    let mut lengths = [0usize;19]; for &symbol in &order[..code_count] { lengths[symbol] = bits.take(3)?; }
    let code = Codes::new(&lengths, false, false)?; let alphabet = literal_count.checked_add(distance_count).ok_or("deflate table size overflows")?; let mut all = Vec::new();
    while all.len() < alphabet { let symbol=code.symbol(bits)?; let (value, repeat)=match symbol {0..=15=>(symbol,1),16=>(*all.last().ok_or("deflate repeat has no preceding code")?,bits.take(2)?.checked_add(3).ok_or("deflate repeat overflows")?),17=>(0,bits.take(3)?.checked_add(3).ok_or("deflate repeat overflows")?),18=>(0,bits.take(7)?.checked_add(11).ok_or("deflate repeat overflows")?),_=>return Err("deflate repeat code is invalid".into())}; let next=all.len().checked_add(repeat).ok_or("deflate repeat overflows")?; if next>alphabet{return Err("deflate repeat exceeds alphabet".into());} all.resize(next,value); }
    if all[256]==0{return Err("deflate end symbol is absent".into());}
    Ok((Codes::new(&all[..literal_count],true,false)?,Codes::new(&all[literal_count..],true,true)?))
}

fn crc32(bytes: &[u8]) -> u32 { let mut crc=0xffff_ffffu32; for byte in bytes {crc^=u32::from(*byte);for _ in 0..8{crc=if crc&1!=0{(crc>>1)^0xedb8_8320}else{crc>>1};}}!crc }
