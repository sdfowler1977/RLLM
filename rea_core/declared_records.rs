//! Declared archive, database, property-list, and build-info fields.
//! Lengths come from the published record layouts. Signatures are not checked
//! against a trust store, and stored bytes are not executed.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub(crate) fn sqlite_report(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 100 || &bytes[..16] != b"SQLite format 3\0" {
        return None;
    }
    let page = u16_be(bytes, 16);
    let page = if page == 1 { 65536 } else { page as u32 };
    let encoding = match u32_be(bytes, 56) {
        1 => "UTF-8",
        2 => "UTF-16 little-endian",
        3 => "UTF-16 big-endian",
        other => return Some(format!("SQLite header: text encoding {other} is not 1, 2, or 3. Pages were not read.\n")),
    };
    Some(format!(
        "SQLite header: page size {page}; write version {}; read version {}; reserved tail {}; schema cookie {}; schema format {}; text {encoding}; user version {}; application id {:#x}. Rows were not read.\n",
        bytes[18], bytes[19], bytes[20], u32_be(bytes, 40), u32_be(bytes, 44), u32_be(bytes, 60), u32_be(bytes, 68)
    ))
}

pub(crate) fn property_list(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 40 || &bytes[..8] != b"bplist00" {
        return None;
    }
    let trailer = bytes.len() - 32;
    let offset_size = bytes[trailer + 6] as usize;
    let ref_size = bytes[trailer + 7] as usize;
    let count = u64_be(bytes, trailer + 8);
    let top = u64_be(bytes, trailer + 16);
    let table = u64_be(bytes, trailer + 24);
    if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) || count == 0 || count > 4096 || top >= count {
        return Some("Property list trailer is present, and its object table was not walked because a size or count is outside the supported range.\n".into());
    }
    let table_at = table as usize;
    let table_bytes = count as usize * offset_size;
    if table_at.checked_add(table_bytes).is_none_or(|end| end > bytes.len()) {
        return Some("Property list offset table continues past the examined bytes.\n".into());
    }
    let Some(at_top) = object_offset(bytes, table_at, offset_size, top as usize) else {
        return Some("Property list offset for the top object is outside the examined bytes.\n".into());
    };
    if let Some(text) = ascii_string(bytes, at_top) {
        return Some(format!("Property list: one top string {text}.\n"));
    }
    if let Some(entries) = dict_entries(bytes, at_top, ref_size) {
        let mut keys = Vec::new();
        for (key_ref, _value_ref) in entries {
            if key_ref >= count {
                return Some("Property list key reference is outside the object table.\n".into());
            }
            let Some(key_at) = object_offset(bytes, table_at, offset_size, key_ref as usize) else {
                return Some("Property list key offset is outside the examined bytes.\n".into());
            };
            if let Some(text) = ascii_string(bytes, key_at) {
                keys.push(text);
            }
        }
        let keyed = keys.iter().any(|key| key == "$objects" || key == "$version" || key == "$archiver");
        return Some(format!(
            "Property list: {count} objects; top object is a dictionary; string keys: {}.{}\n",
            if keys.is_empty() { "none in the examined entries".into() } else { keys.join(", ") },
            if keyed { " The dictionary keys are those of a keyed archive. Object values were not expanded." } else { "" }
        ));
    }
    Some(format!("Property list: {count} objects; the top object is not a short ASCII string or a dictionary of references. Values were not expanded.\n"))
}

pub(crate) fn code_header(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 16 || bytes[2] != b'\r' || bytes[3] != b'\n' {
        return None;
    }
    let magic = u16::from_le_bytes([bytes[0], bytes[1]]);
    let flags = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
    let kind = if flags & 1 != 0 { "hash" } else { "timestamp" };
    Some(format!("Code-object header: magic {magic}; flags {flags:#x}; {kind}-based header. The object body was not decoded, and the magic was not mapped to an interpreter version.\n"))
}

pub(crate) fn go_buildinfo(path: &Path) -> Result<Option<String>, String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let mut window = Vec::new();
    let mut carried = [0u8; 32];
    let mut carry = 0usize;
    let mut file_at = 0u64;
    let magic: &[u8] = b"\xff Go buildinf:";
    loop {
        let mut chunk = [0u8; 65536];
        let n = file.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(None);
        }
        window.clear();
        window.extend_from_slice(&carried[..carry]);
        window.extend_from_slice(&chunk[..n]);
        if let Some(index) = window.windows(magic.len()).position(|part| part == magic) {
            let at = file_at - carry as u64 + index as u64;
            return Ok(Some(go_text(&window[index..], at)));
        }
        // A read shorter than the carry leaves fewer tail bytes than the carry
        // length; carry what exists and the next window stays aligned.
        carry = (magic.len() - 1).min(window.len());
        carried[..carry].copy_from_slice(&window[window.len() - carry..]);
        file_at += n as u64;
    }
}

pub(crate) fn zip_report(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let len = file.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
    let tail_len = len.min(22 + 65535);
    file.seek(SeekFrom::Start(len - tail_len)).map_err(|e| e.to_string())?;
    let mut tail = vec![0u8; tail_len as usize];
    file.read_exact(&mut tail).map_err(|e| e.to_string())?;
    let Some(local) = find_eocd(&tail) else {
        return Ok("A local archive header was seen, and no end-of-directory record was found in the last 64 KiB.\n".into());
    };
    let eocd_at = len - tail_len + local as u64;
    let mut entries = u16_le(&tail[local + 10..]) as u64;
    let mut cd_size = u32_le(&tail[local + 12..]) as u64;
    let mut cd_offset = u32_le(&tail[local + 16..]) as u64;
    if entries == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        if let Some(wide) = zip64(&mut file, eocd_at)? {
            entries = wide.0;
            cd_size = wide.1;
            cd_offset = wide.2;
        }
    }
    let mut out = format!("Archive directory: {entries} members; directory at {cd_offset:#x}, {cd_size} bytes.\n");
    let read_len = cd_size.min(1024 * 1024) as usize;
    if cd_offset.checked_add(read_len as u64).is_none_or(|end| end > len) {
        out.push_str("The directory offset is outside the file.\n");
        return Ok(out);
    }
    file.seek(SeekFrom::Start(cd_offset)).map_err(|e| e.to_string())?;
    let mut directory = vec![0u8; read_len];
    file.read_exact(&mut directory).map_err(|e| e.to_string())?;
    let mut at = 0usize;
    let mut shown = 0usize;
    let mut android = false;
    while at + 46 <= directory.len() && shown < entries as usize {
        if &directory[at..at + 4] != b"PK\x01\x02" {
            out.push_str("The directory stopped at a header that is not a member record.\n");
            break;
        }
        let method = u16_le(&directory[at + 10..]);
        let compressed = u32_le(&directory[at + 20..]) as u64;
        let plain = u32_le(&directory[at + 24..]) as u64;
        let name_len = u16_le(&directory[at + 28..]) as usize;
        let extra_len = u16_le(&directory[at + 30..]) as usize;
        let comment_len = u16_le(&directory[at + 32..]) as usize;
        let next = at + 46 + name_len + extra_len + comment_len;
        if next > directory.len() {
            out.push_str("A member name continues past the examined directory bytes.\n");
            break;
        }
        let name = String::from_utf8_lossy(&directory[at + 46..at + 46 + name_len]).into_owned();
        if name == "AndroidManifest.xml" || name.starts_with("classes") && name.ends_with(".dex") {
            android = true;
        }
        if shown < 64 {
            out.push_str(&format!("member {name} method {method} stored {plain} compressed {compressed}\n"));
        }
        shown += 1;
        at = next;
    }
    if entries > shown as u64 {
        out.push_str(&format!("Listed {shown} of {entries} members.\n"));
    }
    if android {
        out.push_str("The member names include an Android manifest or a classes file.\n");
    }
    if let Some(block) = signing_block(&mut file, cd_offset)? {
        out.push_str(&block);
    }
    Ok(out)
}

#[derive(Debug)]
pub(crate) enum MemberBody {
    Missing,
    Body { method: u16, expected: u64, bytes: Vec<u8> },
    Unread(String),
}

pub(crate) fn classes_body(path: &Path) -> Result<MemberBody, String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let len = file.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
    let tail_len = len.min(22 + 65535);
    file.seek(SeekFrom::Start(len - tail_len)).map_err(|e| e.to_string())?;
    let mut tail = vec![0u8; tail_len as usize];
    file.read_exact(&mut tail).map_err(|e| e.to_string())?;
    let Some(local) = find_eocd(&tail) else { return Ok(MemberBody::Missing); };
    let eocd_at = len - tail_len + local as u64;
    let mut entries = u16_le(&tail[local + 10..]) as u64;
    let mut cd_size = u32_le(&tail[local + 12..]) as u64;
    let mut cd_offset = u32_le(&tail[local + 16..]) as u64;
    if entries == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        if let Some(wide) = zip64(&mut file, eocd_at)? {
            entries = wide.0;
            cd_size = wide.1;
            cd_offset = wide.2;
        }
    }
    let read_len = cd_size.min(1024 * 1024) as usize;
    if cd_offset.checked_add(read_len as u64).is_none_or(|end| end > len) {
        return Ok(MemberBody::Missing);
    }
    file.seek(SeekFrom::Start(cd_offset)).map_err(|e| e.to_string())?;
    let mut directory = vec![0u8; read_len];
    file.read_exact(&mut directory).map_err(|e| e.to_string())?;
    let mut at = 0usize;
    let mut seen = 0usize;
    while at + 46 <= directory.len() && seen < entries as usize {
        if &directory[at..at + 4] != b"PK\x01\x02" { break; }
        let flags = u16_le(&directory[at + 8..]);
        let method = u16_le(&directory[at + 10..]);
        let compressed = u32_le(&directory[at + 20..]) as u64;
        let plain = u32_le(&directory[at + 24..]) as u64;
        let name_len = u16_le(&directory[at + 28..]) as usize;
        let extra_len = u16_le(&directory[at + 30..]) as usize;
        let comment_len = u16_le(&directory[at + 32..]) as usize;
        let local_offset = u32_le(&directory[at + 42..]) as u64;
        let next = at + 46 + name_len + extra_len + comment_len;
        if next > directory.len() { break; }
        let name = String::from_utf8_lossy(&directory[at + 46..at + 46 + name_len]);
        seen += 1;
        if is_classes(&name) {
            return read_member(&mut file, len, flags, method, compressed, plain, local_offset);
        }
        at = next;
    }
    Ok(MemberBody::Missing)
}

fn is_classes(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("classes") else { return false; };
    let Some(rest) = rest.strip_suffix(".dex") else { return false; };
    rest.is_empty() || rest.chars().all(|ch| ch.is_ascii_digit())
}

fn read_member(file: &mut File, len: u64, flags: u16, method: u16, compressed: u64, plain: u64, local_offset: u64) -> Result<MemberBody, String> {
    if flags & 1 != 0 {
        return Ok(MemberBody::Unread("classes.dex is marked encrypted and was not read.\n".into()));
    }
    if compressed == 0xffff_ffff || plain == 0xffff_ffff {
        return Ok(MemberBody::Unread("classes.dex uses a wide size record and was not copied.\n".into()));
    }
    if plain > 4 * 1024 * 1024 {
        return Ok(MemberBody::Unread(format!("classes.dex declares {plain} bytes, which is past the 4 MiB structure prefix, so the member was not copied.\n")));
    }
    if method == 8 && (plain > 1024 * 1024 || compressed > 5 * 1024 * 1024) {
        return Ok(MemberBody::Unread("classes.dex is compressed past the 1 MiB expander bound and was not expanded.\n".into()));
    }
    if method != 0 && method != 8 {
        return Ok(MemberBody::Unread(format!("classes.dex method {method} was not expanded.\n")));
    }
    if local_offset + 30 > len {
        return Ok(MemberBody::Unread("The classes.dex local header is outside the file.\n".into()));
    }
    let mut header = [0u8; 30];
    file.seek(SeekFrom::Start(local_offset)).map_err(|e| e.to_string())?;
    file.read_exact(&mut header).map_err(|e| e.to_string())?;
    if &header[..4] != b"PK\x03\x04" {
        return Ok(MemberBody::Unread("The classes.dex local header is not an archive member header.\n".into()));
    }
    let name_len = u16::from_le_bytes([header[26], header[27]]) as u64;
    let extra_len = u16::from_le_bytes([header[28], header[29]]) as u64;
    let data_at = local_offset + 30 + name_len + extra_len;
    let stored = if method == 0 { plain } else { compressed };
    if data_at.checked_add(stored).is_none_or(|end| end > len) {
        return Ok(MemberBody::Unread("The classes.dex bytes continue past the end of the file.\n".into()));
    }
    let mut bytes = vec![0u8; stored as usize];
    file.seek(SeekFrom::Start(data_at)).map_err(|e| e.to_string())?;
    file.read_exact(&mut bytes).map_err(|e| e.to_string())?;
    Ok(MemberBody::Body { method, expected: plain, bytes })
}

fn signing_block(file: &mut File, cd_offset: u64) -> Result<Option<String>, String> {
    if cd_offset < 32 {
        return Ok(None);
    }
    let mut magic = [0u8; 16];
    file.seek(SeekFrom::Start(cd_offset - 16)).map_err(|e| e.to_string())?;
    file.read_exact(&mut magic).map_err(|e| e.to_string())?;
    if &magic != b"APK Sig Block 42" {
        return Ok(None);
    }
    let mut size_bytes = [0u8; 8];
    file.seek(SeekFrom::Start(cd_offset - 24)).map_err(|e| e.to_string())?;
    file.read_exact(&mut size_bytes).map_err(|e| e.to_string())?;
    let size = u64::from_le_bytes(size_bytes);
    if size < 24 || cd_offset < size {
        return Ok(Some("An archive signing-block marker is present, and its size does not fit before the directory.\n".into()));
    }
    let pairs_len = (size - 24) as usize;
    if pairs_len > 1024 * 1024 {
        return Ok(Some(format!("Archive signing block: {size} bytes. Its id pairs were not read because they exceed 1 MiB.\n")));
    }
    let mut pairs = vec![0u8; pairs_len];
    file.seek(SeekFrom::Start(cd_offset - size)).map_err(|e| e.to_string())?;
    file.read_exact(&mut pairs).map_err(|e| e.to_string())?;
    let mut out = format!("Archive signing block: {size} bytes. The block was not checked against a trust store.\n");
    let mut at = 0usize;
    let mut count = 0usize;
    while at + 12 <= pairs.len() && count < 32 {
        let pair = u64::from_le_bytes(pairs[at..at + 8].try_into().unwrap()) as usize;
        if pair < 4 || at + 8 + pair > pairs.len() {
            out.push_str("A signing-block pair continues past the block.\n");
            break;
        }
        let id = u32::from_le_bytes(pairs[at + 8..at + 12].try_into().unwrap());
        out.push_str(&format!("signing id {id:#x} value {} bytes\n", pair - 4));
        at += 8 + pair;
        count += 1;
    }
    Ok(Some(out))
}

fn zip64(file: &mut File, eocd_at: u64) -> Result<Option<(u64, u64, u64)>, String> {
    if eocd_at < 20 {
        return Ok(None);
    }
    let mut locator = [0u8; 20];
    file.seek(SeekFrom::Start(eocd_at - 20)).map_err(|e| e.to_string())?;
    file.read_exact(&mut locator).map_err(|e| e.to_string())?;
    if &locator[..4] != b"PK\x06\x07" {
        return Ok(None);
    }
    let record_at = u64::from_le_bytes(locator[8..16].try_into().unwrap());
    let mut header = [0u8; 56];
    file.seek(SeekFrom::Start(record_at)).map_err(|e| e.to_string())?;
    file.read_exact(&mut header).map_err(|e| e.to_string())?;
    if &header[..4] != b"PK\x06\x06" {
        return Ok(None);
    }
    let entries = u64::from_le_bytes(header[32..40].try_into().unwrap());
    let size = u64::from_le_bytes(header[40..48].try_into().unwrap());
    let offset = u64::from_le_bytes(header[48..56].try_into().unwrap());
    Ok(Some((entries, size, offset)))
}

fn find_eocd(tail: &[u8]) -> Option<usize> {
    if tail.len() < 22 {
        return None;
    }
    let mut index = tail.len() - 22;
    loop {
        if &tail[index..index + 4] == b"PK\x05\x06" {
            let comment = u16_le(&tail[index + 20..]) as usize;
            if index + 22 + comment == tail.len() {
                return Some(index);
            }
        }
        if index == 0 {
            break;
        }
        index -= 1;
    }
    None
}

fn go_text(bytes: &[u8], at: u64) -> String {
    if bytes.len() < 16 {
        return format!("Go build info at {at:#x} is shorter than its header.\n");
    }
    let pointer = bytes[14];
    let flags = bytes[15];
    if pointer != 4 && pointer != 8 {
        return format!("Go build info at {at:#x} declares pointer size {pointer}. The text was not read.\n");
    }
    if flags & 2 == 0 {
        return format!("Go build info at {at:#x}: pointer size {pointer}; the version is a pointer and was not followed.\n");
    }
    let (length, used) = match uvarint(&bytes[16..]) {
        Some(value) => value,
        None => return format!("Go build info at {at:#x} has an inline marker and no length.\n"),
    };
    if length > 4096 {
        return format!("Go build info at {at:#x} declares {length} inline bytes, above the 4096 byte read.\n");
    }
    let start = 16 + used;
    let end = start + length as usize;
    if end > bytes.len() {
        return format!("Go build info at {at:#x} continues past the read window.\n");
    }
    let text = String::from_utf8_lossy(&bytes[start..end]);
    format!("Go build info at {at:#x}: pointer size {pointer}; endian flag {flags:#x}; inline text:\n{text}\n")
}

fn uvarint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for i in 0..10 {
        let byte = *bytes.get(i)?;
        if i == 9 && byte > 1 {
            return None;
        }
        value |= ((byte & 0x7f) as u64) << (i * 7);
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

fn object_offset(bytes: &[u8], table: usize, size: usize, index: usize) -> Option<usize> {
    let at = table + index * size;
    let raw = bytes.get(at..at + size)?;
    let mut value = 0u64;
    for byte in raw {
        value = (value << 8) | *byte as u64;
    }
    usize::try_from(value).ok()
}

fn ascii_string(bytes: &[u8], at: usize) -> Option<String> {
    let marker = *bytes.get(at)?;
    if marker >> 4 != 5 {
        return None;
    }
    let (len, used) = object_length(bytes, at, marker)?;
    let start = at + used;
    let text = bytes.get(start..start + len)?;
    if text.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        Some(String::from_utf8_lossy(text).into_owned())
    } else {
        None
    }
}

fn dict_entries(bytes: &[u8], at: usize, ref_size: usize) -> Option<Vec<(u64, u64)>> {
    let marker = *bytes.get(at)?;
    if marker >> 4 != 0xd {
        return None;
    }
    let (len, used) = object_length(bytes, at, marker)?;
    if len > 64 {
        return None;
    }
    let start = at + used;
    let width = ref_size * 2 * len;
    let raw = bytes.get(start..start + width)?;
    let mut entries = Vec::with_capacity(len);
    for index in 0..len {
        let key = read_ref(raw, index * ref_size, ref_size)?;
        let value = read_ref(raw, len * ref_size + index * ref_size, ref_size)?;
        entries.push((key, value));
    }
    Some(entries)
}

fn object_length(bytes: &[u8], at: usize, marker: u8) -> Option<(usize, usize)> {
    let low = (marker & 0x0f) as usize;
    if low != 0x0f {
        return Some((low, 1));
    }
    let (value, used) = integer_after(bytes, at + 1)?;
    Some((usize::try_from(value).ok()?, 1 + used))
}

fn integer_after(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    let marker = *bytes.get(at)?;
    let size = 1usize << (marker & 0x0f);
    if marker >> 4 != 1 || size > 8 {
        return None;
    }
    let raw = bytes.get(at + 1..at + 1 + size)?;
    let mut value = 0u64;
    for byte in raw {
        value = (value << 8) | *byte as u64;
    }
    Some((value, 1 + size))
}

fn read_ref(bytes: &[u8], at: usize, size: usize) -> Option<u64> {
    let raw = bytes.get(at..at + size)?;
    let mut value = 0u64;
    for byte in raw {
        value = (value << 8) | *byte as u64;
    }
    Some(value)
}

fn u16_le(bytes: &[u8]) -> u16 { u16::from_le_bytes(bytes[..2].try_into().unwrap()) }
fn u16_be(bytes: &[u8], at: usize) -> u16 { u16::from_be_bytes(bytes[at..at + 2].try_into().unwrap()) }
fn u32_le(bytes: &[u8]) -> u32 { u32::from_le_bytes(bytes[..4].try_into().unwrap()) }
fn u32_be(bytes: &[u8], at: usize) -> u32 { u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) }
fn u64_be(bytes: &[u8], at: usize) -> u64 { u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap()) }
