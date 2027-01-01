//! Declared fields for class files, shortcuts, firmware volumes, notes, and
//! byte entropy. Record layouts come from the published formats. Method bodies
//! are not decoded, and no signature is checked against a trust store.

use std::fs::File;
use std::io::Read;
use std::path::Path;

pub(crate) fn class_file(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 10 || &bytes[..4] != b"\xca\xfe\xba\xbe" {
        return None;
    }
    let minor = u16::from_be_bytes([bytes[4], bytes[5]]);
    let major = u16::from_be_bytes([bytes[6], bytes[7]]);
    if !(45..=69).contains(&major) {
        return None;
    }
    let pool_count = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    if pool_count == 0 {
        return Some(format!("Class file version {major}.{minor}. The constant-pool count is zero, so names were not read.\n"));
    }
    let mut cursor = Cursor { bytes, at: 10 };
    let mut pool = vec![Pool::Skip; pool_count];
    let mut index = 1usize;
    while index < pool_count {
        let Some(tag) = cursor.u8() else {
            return Some(format!("Class file version {major}.{minor}. The constant pool continues past the examined bytes.\n"));
        };
        let entry = match tag {
            1 => {
                let Some(len) = cursor.u16() else { return Some(truncated(major, minor)); };
                let Some(raw) = cursor.take(len as usize) else { return Some(truncated(major, minor)); };
                Pool::Text(String::from_utf8_lossy(raw).into_owned())
            }
            3 | 4 => {
                if cursor.u32().is_none() { return Some(truncated(major, minor)); }
                Pool::Skip
            }
            5 | 6 => {
                if cursor.u32().is_none() || cursor.u32().is_none() { return Some(truncated(major, minor)); }
                if index + 1 >= pool_count { return Some(truncated(major, minor)); }
                pool[index] = Pool::Wide;
                index += 1;
                Pool::Wide
            }
            7 => match cursor.u16() {
                Some(name) => Pool::Class(name),
                None => return Some(truncated(major, minor)),
            },
            8 | 16 | 19 | 20 => {
                if cursor.u16().is_none() { return Some(truncated(major, minor)); }
                Pool::Skip
            }
            9 | 10 | 11 | 12 | 17 | 18 => {
                if cursor.u16().is_none() || cursor.u16().is_none() { return Some(truncated(major, minor)); }
                Pool::Skip
            }
            15 => {
                if cursor.u8().is_none() || cursor.u16().is_none() { return Some(truncated(major, minor)); }
                Pool::Skip
            }
            _ => return Some(format!("Class file version {major}.{minor}. Constant-pool tag {tag} is not part of the handled set, so later names were not read.\n")),
        };
        pool[index] = entry;
        index += 1;
    }
    let (access, this_class, super_class) = match (cursor.u16(), cursor.u16(), cursor.u16()) {
        (Some(access), Some(this_class), Some(super_class)) => (access, this_class, super_class),
        _ => return Some(truncated(major, minor)),
    };
    let mut out = format!(
        "Class file version {major}.{minor}; access {access:#x}; this {}; super {}.\n",
        class_name(&pool, this_class),
        class_name(&pool, super_class)
    );
    let Some(interfaces) = cursor.u16() else { return Some(finish_short(out)); };
    for _ in 0..interfaces {
        if cursor.u16().is_none() { return Some(finish_short(out)); }
    }
    let Some(fields) = cursor.u16() else { return Some(finish_short(out)); };
    for _ in 0..fields {
        if !skip_member(&mut cursor) { return Some(finish_short(out)); }
    }
    let Some(methods) = cursor.u16() else { return Some(finish_short(out)); };
    let mut shown = 0usize;
    for _ in 0..methods {
        let Some(name_index) = member_name(&mut cursor) else { return Some(finish_short(out)); };
        if shown < 32 {
            out.push_str(&format!("defined method {}\n", pool_text(&pool, name_index)));
            shown += 1;
        }
    }
    if methods as usize > shown {
        out.push_str(&format!("Listed {shown} of {methods} defined methods.\n"));
    }
    out.push_str("Method bodies were not decoded.\n");
    Some(out)
}

pub(crate) fn shortcut(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 0x4c {
        return None;
    }
    let header = u32::from_le_bytes(bytes[0..4].try_into().ok()?) as usize;
    if header < 0x4c || header > bytes.len() || bytes[4..20] != SHORTCUT_ID {
        return None;
    }
    let flags = u32::from_le_bytes(bytes[0x14..0x18].try_into().ok()?);
    let file_size = u32::from_le_bytes(bytes[0x34..0x38].try_into().ok()?);
    let mut out = format!("Shortcut header: {header} bytes; flags {flags:#x}; declared file size {file_size}.\n");
    let mut at = header;
    if flags & 0x1 != 0 {
        if at + 2 > bytes.len() {
            out.push_str("The item-id list continues past the examined bytes.\n");
            return Some(out);
        }
        let size = u16::from_le_bytes(bytes[at..at + 2].try_into().ok()?) as usize;
        at += 2;
        if at + size > bytes.len() {
            out.push_str("The item-id list continues past the examined bytes.\n");
            return Some(out);
        }
        out.push_str(&format!("Item-id list: {size} bytes. The items were not expanded.\n"));
        at += size;
    }
    if flags & 0x2 != 0 {
        if at + 4 > bytes.len() {
            out.push_str("The link-info block continues past the examined bytes.\n");
            return Some(out);
        }
        let size = u32::from_le_bytes(bytes[at..at + 4].try_into().ok()?) as usize;
        if size < 4 || at + size > bytes.len() {
            out.push_str("The link-info size does not fit in the examined bytes.\n");
            return Some(out);
        }
        out.push_str(&format!("Link-info block: {size} bytes. Its volume and local path were not expanded.\n"));
        at += size;
    }
    if flags & 0x80 == 0 {
        out.push_str("String data is not marked as wide characters, so the counted strings were not decoded.\n");
        return Some(out);
    }
    for (bit, label) in [(0x4u32, "name"), (0x8, "relative path"), (0x10, "working directory"), (0x20, "arguments"), (0x40, "icon")] {
        if flags & bit == 0 {
            continue;
        }
        if at + 2 > bytes.len() {
            out.push_str(&format!("The {label} string continues past the examined bytes.\n"));
            return Some(out);
        }
        let chars = u16::from_le_bytes(bytes[at..at + 2].try_into().ok()?) as usize;
        at += 2;
        let bytes_len = chars.saturating_mul(2);
        if at + bytes_len > bytes.len() {
            out.push_str(&format!("The {label} string continues past the examined bytes.\n"));
            return Some(out);
        }
        let units: Vec<u16> = bytes[at..at + bytes_len].chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
        out.push_str(&format!("{label}: {}\n", show(&String::from_utf16_lossy(&units))));
        at += bytes_len;
    }
    Some(out)
}

pub(crate) fn firmware_volume(bytes: &[u8]) -> Option<String> {
    let window = bytes.len().min(4096);
    let signature = bytes[..window].windows(4).position(|part| part == b"_FVH")?;
    if signature < 40 {
        return None;
    }
    let header = signature - 40;
    if header + 56 > bytes.len() {
        return Some("A firmware-volume signature is present, and its header continues past the examined bytes.\n".into());
    }
    let length = u64::from_le_bytes(bytes[header + 32..header + 40].try_into().ok()?);
    let attributes = u32::from_le_bytes(bytes[header + 44..header + 48].try_into().ok()?);
    let header_len = u16::from_le_bytes(bytes[header + 48..header + 50].try_into().ok()?) as usize;
    let revision = bytes[header + 55];
    let mut out = format!(
        "Firmware volume at {header:#x}: declared length {length}; attributes {attributes:#x}; header {header_len} bytes; revision {revision}; guid {}.\n",
        hex(&bytes[header + 16..header + 32])
    );
    if header_len < 56 || header + header_len > bytes.len() {
        out.push_str("The declared header length does not fit in the examined bytes, so files were not listed.\n");
        return Some(out);
    }
    let volume_end = header.saturating_add(length.min(bytes.len() as u64) as usize).min(bytes.len());
    if length > (bytes.len() - header) as u64 {
        out.push_str("The volume continues past the examined bytes. Only the prefix was listed.\n");
    }
    let mut at = header + align8(header_len);
    let mut files = 0usize;
    while at + 24 <= volume_end && files < 24 {
        let kind = bytes[at + 18];
        let attr = bytes[at + 19];
        let state = bytes[at + 23];
        let (size, header_size) = if attr & 0x01 != 0 {
            if at + 32 > volume_end {
                out.push_str("A large-file header continues past the examined volume prefix.\n");
                break;
            }
            (u64::from_le_bytes(bytes[at + 24..at + 32].try_into().ok()?), 32usize)
        } else {
            let raw = u32::from_le_bytes([bytes[at + 20], bytes[at + 21], bytes[at + 22], 0]) as u64;
            (raw, 24usize)
        };
        if size < header_size as u64 {
            out.push_str("A file declares a size smaller than its header. The file list stops.\n");
            break;
        }
        out.push_str(&format!(
            "file {files}: type {} ({kind:#x}); attributes {attr:#x}; state {state:#x}; {size} bytes; guid {}.\n",
            ffs_type(kind),
            hex(&bytes[at..at + 16])
        ));
        files += 1;
        let next = at.saturating_add(size as usize);
        if next <= at || next > volume_end {
            out.push_str("The next file would pass the examined volume prefix.\n");
            break;
        }
        at = align8(next);
    }
    if files == 24 {
        out.push_str("Listed 24 files. Later files were not listed.\n");
    }
    Some(out)
}

pub(crate) fn elf_fields(bytes: &[u8]) -> String {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return String::new();
    }
    let class = bytes[4];
    let data = bytes[5];
    let little = match data {
        1 => true,
        2 => false,
        _ => return "ELF identification data is neither little-endian nor big-endian, so notes and sections were not read.\n".into(),
    };
    let wide = match class {
        1 => false,
        2 => true,
        _ => return "ELF class is neither 32-bit nor 64-bit, so notes and sections were not read.\n".into(),
    };
    let words = Elf { bytes, little, wide };
    let mut out = String::new();
    let kind = words.u16(16).unwrap_or(0);
    out.push_str(&format!("ELF file type {kind}.\n"));
    let phoff = words.word(if wide { 32 } else { 28 }).unwrap_or(0);
    let shoff = words.word(if wide { 40 } else { 32 }).unwrap_or(0);
    let phentsize = words.u16(if wide { 54 } else { 42 }).unwrap_or(0) as usize;
    let phnum = words.u16(if wide { 56 } else { 44 }).unwrap_or(0) as usize;
    let shentsize = words.u16(if wide { 58 } else { 46 }).unwrap_or(0) as usize;
    let shnum = words.u16(if wide { 60 } else { 48 }).unwrap_or(0) as usize;
    let shstr = words.u16(if wide { 62 } else { 50 }).unwrap_or(0) as usize;
    let expect_ph = if wide { 56 } else { 32 };
    let expect_sh = if wide { 64 } else { 40 };
    if phnum > 0 && phentsize == expect_ph {
        let mut notes = 0usize;
        for index in 0..phnum.min(64) {
            let at = phoff as usize + index * phentsize;
            let Some(kind) = words.u32(at) else { break };
            let (offset, filesz, flags) = if wide {
                (words.u64(at + 8).unwrap_or(0), words.u64(at + 32).unwrap_or(0), words.u32(at + 4).unwrap_or(0))
            } else {
                (words.u32(at + 4).unwrap_or(0) as u64, words.u32(at + 16).unwrap_or(0) as u64, words.u32(at + 24).unwrap_or(0))
            };
            if kind == 4 && notes < 8 {
                notes += note_segment(&words, offset, filesz, &mut out);
            } else if kind == 0x6474_e551 {
                out.push_str(&format!(
                    "Stack segment flags {flags:#x}: executable flag {}.\n",
                    if flags & 1 == 0 { "clear" } else { "set" }
                ));
            } else if kind == 0x6474_e552 {
                out.push_str("A relocation segment with the read-only marker is declared. Whether bindings are resolved before start was not decided.\n");
            }
        }
    } else if phnum > 0 {
        out.push_str("Program-header size is not the class size, so note and stack segments were not read.\n");
    }
    if shnum == 0 || shentsize != expect_sh || shoff == 0 {
        out.push_str("No usable section table was read.\n");
        return out;
    }
    let names = section_names(&words, shoff, shentsize, shnum, shstr);
    let mut debug_info = None;
    let mut frame = None;
    let mut debug_link = None;
    for index in 0..shnum.min(48) {
        let at = shoff as usize + index * shentsize;
        let Some(name_at) = words.u32(at) else { break };
        let kind = words.u32(at + 4).unwrap_or(0);
        let (offset, size) = if wide {
            (words.u64(at + 24).unwrap_or(0), words.u64(at + 32).unwrap_or(0))
        } else {
            (words.u32(at + 16).unwrap_or(0) as u64, words.u32(at + 20).unwrap_or(0) as u64)
        };
        let name = names.as_ref().and_then(|table| c_string(table, name_at as usize)).unwrap_or_else(|| format!("name+{name_at}"));
        if index < 48 {
            out.push_str(&format!("section {name} type {kind} file {offset:#x} size {size:#x}\n"));
        }
        if name == ".debug_info" { debug_info = Some((offset, size)); }
        if name == ".eh_frame" { frame = Some((offset, size)); }
        if name == ".gnu_debuglink" { debug_link = Some((offset, size)); }
        if kind == 7 && notes_left(&out) {
            note_segment(&words, offset, size, &mut out);
        }
    }
    if shnum > 48 {
        out.push_str(&format!("Listed 48 of {shnum} sections.\n"));
    }
    if let Some((offset, size)) = debug_info {
        out.push_str(&dwarf_unit(&words, offset, size));
    }
    if let Some((offset, size)) = frame {
        out.push_str(&frame_records(&words, offset, size));
    }
    if let Some((offset, size)) = debug_link {
        out.push_str(&debug_link_line(&words, offset, size));
    }
    out
}

pub(crate) fn wasm_names(bytes: &[u8]) -> String {
    if bytes.len() < 8 || &bytes[..4] != b"\0asm" || bytes[4..8] != [1, 0, 0, 0] {
        return String::new();
    }
    let mut at = 8usize;
    let mut out = String::from("Module names\n");
    let mut imports = 0usize;
    let mut exports = 0usize;
    while at < bytes.len() && imports < 64 && exports < 64 {
        let id = bytes[at];
        at += 1;
        let Some((len, used)) = leb_u32(bytes, at) else {
            out.push_str("A section length continues past the examined bytes.\n");
            break;
        };
        at += used;
        let len = len as usize;
        if at + len > bytes.len() {
            out.push_str("A section payload continues past the examined bytes.\n");
            break;
        }
        let payload = &bytes[at..at + len];
        if id == 2 {
            imports += import_names(payload, &mut out);
        } else if id == 7 {
            exports += export_names(payload, &mut out);
        }
        at += len;
    }
    if imports == 0 && exports == 0 {
        out.push_str("No import or export name was read from the examined sections.\n");
    }
    out
}

pub(crate) fn sqlite_schema(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 100 || &bytes[..16] != b"SQLite format 3\0" {
        return None;
    }
    let page = match u16::from_be_bytes([bytes[16], bytes[17]]) {
        1 => 65536u32,
        value => value as u32,
    };
    if page < 512 || page > 65536 || !page.is_power_of_two() {
        return Some(format!("Schema page size {page} is outside the supported range, so records were not read.\n"));
    }
    if (bytes.len() as u32) < page {
        return Some("Schema page 1 is not complete in the examined bytes, so records were not read.\n".into());
    }
    let mut out = String::new();
    let mut seen = vec![false; 8];
    let mut rows = 0usize;
    if !read_page(bytes, page as usize, 0, 0, &mut seen, &mut rows, &mut out) && rows == 0 && !out.contains("page") {
        out.push_str("Schema page 1 was not a table page, so records were not read.\n");
    }
    if rows == 32 {
        out.push_str("Listed 32 schema records. Later records were not listed.\n");
    }
    Some(out)
}

pub(crate) fn entropy_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("Cannot read the named file: {e}"))?;
    let workers = std::thread::available_parallelism().map(|value| value.get()).unwrap_or(1).min(4).max(1);
    let mut total = 0u64;
    let mut counts = [0u64; 256];
    let mut best: Vec<(u64, u64, f64)> = Vec::new();
    let mut windows = 0u64;
    loop {
        let mut batch = Vec::new();
        for _ in 0..workers {
            let mut window = vec![0u8; 65536];
            let mut filled = 0usize;
            while filled < window.len() {
                let n = file.read(&mut window[filled..]).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            window.truncate(filled);
            batch.push((total, window));
            total += filled as u64;
        }
        if batch.is_empty() {
            break;
        }
        let histograms = if batch.len() == 1 {
            vec![histogram(&batch[0].1)]
        } else {
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for (_, window) in &batch {
                    match std::thread::Builder::new().spawn_scoped(scope, || histogram(window)) {
                        Ok(handle) => handles.push(Some(handle)),
                        Err(_) => handles.push(None),
                    }
                }
                handles.into_iter().enumerate().map(|(index, handle)| match handle {
                    Some(handle) => handle.join().unwrap_or_else(|_| histogram(&batch[index].1)),
                    None => histogram(&batch[index].1),
                }).collect()
            })
        };
        for ((offset, window), counts_window) in batch.iter().zip(histograms) {
            for (index, count) in counts_window.iter().enumerate() {
                counts[index] += count;
            }
            windows += 1;
            keep_window(&mut best, *offset, window.len() as u64, entropy(&counts_window, window.len() as u64));
        }
    }
    let mut out = format!("bytes {total}\nbyte entropy {:.4}\nwindows {windows}\n", entropy(&counts, total));
    best.sort_by(|left, right| right.2.partial_cmp(&left.2).unwrap_or(std::cmp::Ordering::Equal).then(left.0.cmp(&right.0)));
    for (offset, len, value) in best {
        out.push_str(&format!("window {offset:#x} length {len} entropy {value:.4}\n"));
    }
    Ok(out)
}

fn truncated(major: u16, minor: u16) -> String {
    format!("Class file version {major}.{minor}. The constant pool continues past the examined bytes.\n")
}

fn finish_short(mut out: String) -> String {
    out.push_str("The class structure continues past the examined bytes. Method bodies were not decoded.\n");
    out
}

fn class_name(pool: &[Pool], index: u16) -> String {
    match pool.get(index as usize) {
        Some(Pool::Class(name)) => pool_text(pool, *name),
        Some(_) => "not a class entry".into(),
        None => "unresolved".into(),
    }
}

fn pool_text(pool: &[Pool], index: u16) -> String {
    match pool.get(index as usize) {
        Some(Pool::Text(text)) => show(text),
        Some(Pool::Wide) => "wide-entry slot".into(),
        Some(_) => "not text".into(),
        None => "unresolved".into(),
    }
}

fn skip_member(cursor: &mut Cursor<'_>) -> bool {
    member_name(cursor).is_some()
}

fn member_name(cursor: &mut Cursor<'_>) -> Option<u16> {
    cursor.u16()?;
    let name = cursor.u16()?;
    cursor.u16()?;
    let attributes = cursor.u16()?;
    for _ in 0..attributes {
        cursor.u16()?;
        let len = cursor.u32()? as usize;
        cursor.take(len)?;
    }
    Some(name)
}

fn show(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars().take(80) {
        if ch.is_control() { out.push('?'); } else { out.push(ch); }
    }
    if text.chars().count() > 80 { out.push('…'); }
    out
}

struct Cursor<'a> { bytes: &'a [u8], at: usize }

impl Cursor<'_> {
    fn u8(&mut self) -> Option<u8> {
        let value = *self.bytes.get(self.at)?;
        self.at += 1;
        Some(value)
    }
    fn u16(&mut self) -> Option<u16> {
        let raw = self.take(2)?;
        Some(u16::from_be_bytes([raw[0], raw[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        let raw = self.take(4)?;
        Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }
    fn take(&mut self, len: usize) -> Option<&[u8]> {
        let end = self.at.checked_add(len)?;
        let raw = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(raw)
    }
}

#[derive(Clone)]
enum Pool {
    Skip,
    Wide,
    Text(String),
    Class(u16),
}

const SHORTCUT_ID: [u8; 16] = [0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];

fn align8(value: usize) -> usize { (value + 7) & !7 }

fn ffs_type(kind: u8) -> &'static str {
    match kind {
        0x01 => "raw",
        0x02 => "freeform",
        0x03 => "security core",
        0x04 => "early core",
        0x05 => "driver core",
        0x06 => "early module",
        0x07 => "driver",
        0x08 => "combined early driver",
        0x09 => "application",
        0x0a => "management module",
        0x0b => "firmware volume image",
        0x0c => "combined management driver",
        0x0d => "management core",
        0x0e => "standalone management module",
        0x0f => "standalone management core",
        0xf0 => "padding",
        _ => "unclassified",
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    out
}

struct Elf<'a> { bytes: &'a [u8], little: bool, wide: bool }

impl Elf<'_> {
    fn u16(&self, at: usize) -> Option<u16> {
        let raw: [u8; 2] = self.bytes.get(at..at + 2)?.try_into().ok()?;
        Some(if self.little { u16::from_le_bytes(raw) } else { u16::from_be_bytes(raw) })
    }
    fn u32(&self, at: usize) -> Option<u32> {
        let raw: [u8; 4] = self.bytes.get(at..at + 4)?.try_into().ok()?;
        Some(if self.little { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) })
    }
    fn u64(&self, at: usize) -> Option<u64> {
        let raw: [u8; 8] = self.bytes.get(at..at + 8)?.try_into().ok()?;
        Some(if self.little { u64::from_le_bytes(raw) } else { u64::from_be_bytes(raw) })
    }
    fn word(&self, at: usize) -> Option<u64> {
        if self.wide { self.u64(at) } else { self.u32(at).map(|value| value as u64) }
    }
}

fn note_segment(words: &Elf<'_>, offset: u64, size: u64, out: &mut String) -> usize {
    let start = offset as usize;
    let end = start.saturating_add(size as usize).min(words.bytes.len());
    if start >= words.bytes.len() || size == 0 {
        out.push_str("A note segment is outside the examined bytes.\n");
        return 0;
    }
    if end - start < size as usize {
        out.push_str("A note segment continues past the examined bytes.\n");
    }
    let mut at = start;
    let mut count = 0usize;
    while at + 12 <= end && count < 8 {
        let namesz = words.u32(at).unwrap_or(0) as usize;
        let descsz = words.u32(at + 4).unwrap_or(0) as usize;
        let kind = words.u32(at + 8).unwrap_or(0);
        let name_at = at + 12;
        let name_end = name_at.saturating_add(namesz);
        if name_end > end {
            out.push_str("A note name continues past the examined segment.\n");
            break;
        }
        let name = String::from_utf8_lossy(&words.bytes[name_at..name_end]);
        let desc_at = name_at + align4(namesz);
        if desc_at + descsz > end {
            out.push_str("A note descriptor continues past the examined segment.\n");
            break;
        }
        out.push_str(&format!("note \"{}\" type {kind} name {namesz} bytes descriptor {descsz} bytes\n", show(name.trim_end_matches('\0'))));
        count += 1;
        at = desc_at + align4(descsz);
    }
    count
}

fn align4(value: usize) -> usize { (value + 3) & !3 }

fn notes_left(text: &str) -> bool { text.matches("note \"").count() < 8 }

fn section_names(words: &Elf<'_>, shoff: u64, entsize: usize, count: usize, index: usize) -> Option<Vec<u8>> {
    if index == 0 || index >= count { return None; }
    let at = shoff as usize + index * entsize;
    let (offset, size) = if words.wide {
        (words.u64(at + 24)?, words.u64(at + 32)?)
    } else {
        (words.u32(at + 16)? as u64, words.u32(at + 20)? as u64)
    };
    if size > 65536 { return None; }
    let start = offset as usize;
    let end = start.checked_add(size as usize)?;
    words.bytes.get(start..end).map(|raw| raw.to_vec())
}

fn c_string(table: &[u8], at: usize) -> Option<String> {
    let raw = table.get(at..)?;
    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len().min(64));
    Some(show(&String::from_utf8_lossy(&raw[..end.min(64)])))
}

fn dwarf_unit(words: &Elf<'_>, offset: u64, size: u64) -> String {
    let at = offset as usize;
    if at + 4 > words.bytes.len() || size < 4 {
        return "Debug-info section does not contain a unit header in the examined bytes.\n".into();
    }
    let initial = words.u32(at).unwrap_or(0);
    if initial == 0xffff_ffff {
        if at + 16 > words.bytes.len() {
            return "A 64-bit debug-info unit header continues past the examined bytes.\n".into();
        }
        let length = words.u64(at + 4).unwrap_or(0);
        let version = words.u16(at + 12).unwrap_or(0);
        return format!("Debug-info unit: 64-bit length {length}; version {version}. Abbreviations and line rows were not decoded.\n");
    }
    if at + 11 > words.bytes.len() {
        return "A debug-info unit header continues past the examined bytes.\n".into();
    }
    let version = words.u16(at + 4).unwrap_or(0);
    if version >= 5 {
        let unit = words.bytes.get(at + 6).copied().unwrap_or(0);
        let address = words.bytes.get(at + 7).copied().unwrap_or(0);
        return format!("Debug-info unit: 32-bit length {initial}; version {version}; unit type {unit}; address size {address}. Abbreviations and line rows were not decoded.\n");
    }
    let address = words.bytes.get(at + 10).copied().unwrap_or(0);
    format!("Debug-info unit: 32-bit length {initial}; version {version}; address size {address}. Abbreviations and line rows were not decoded.\n")
}

fn frame_records(words: &Elf<'_>, offset: u64, size: u64) -> String {
    let start = offset as usize;
    let end = start.saturating_add(size as usize).min(words.bytes.len());
    let mut at = start;
    let mut out = String::from("Frame records, by length. Instruction ranges were not decoded.\n");
    let mut count = 0usize;
    while at + 4 <= end && count < 8 {
        let initial = words.u32(at).unwrap_or(0);
        if initial == 0 {
            out.push_str("A zero-length frame record ends the prefix.\n");
            break;
        }
        if initial == 0xffff_ffff {
            out.push_str("A 64-bit frame record was seen. Its range was not decoded.\n");
            break;
        }
        let id_at = at + 4;
        if id_at + 4 > end {
            out.push_str("A frame record continues past the examined bytes.\n");
            break;
        }
        let id = words.u32(id_at).unwrap_or(0);
        out.push_str(&format!("frame record {count}: length {initial}; id {id:#x}\n"));
        count += 1;
        let next = at.saturating_add(4 + initial as usize);
        if next <= at || next > end {
            out.push_str("The next frame record is outside the examined bytes.\n");
            break;
        }
        at = next;
    }
    out
}

fn debug_link_line(words: &Elf<'_>, offset: u64, size: u64) -> String {
    let start = offset as usize;
    let end = start.saturating_add(size as usize).min(words.bytes.len());
    if start >= end {
        return "A separate debug-link section is outside the examined bytes.\n".into();
    }
    let raw = &words.bytes[start..end];
    let name_end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    let name = show(&String::from_utf8_lossy(&raw[..name_end]));
    let crc_at = align4(name_end + 1);
    let crc = if crc_at + 4 <= raw.len() {
        format!("{:#x}", u32::from_le_bytes(raw[crc_at..crc_at + 4].try_into().unwrap()))
    } else {
        "unavailable".into()
    };
    format!("Separate debug link name {name}; checksum {crc}. The checksum was not compared with another file.\n")
}

fn leb_u32(bytes: &[u8], at: usize) -> Option<(u32, usize)> {
    let mut value = 0u32;
    for index in 0..5 {
        let byte = *bytes.get(at + index)?;
        if index == 4 && byte > 0x0f { return None; }
        value |= u32::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 { return Some((value, index + 1)); }
    }
    None
}

fn wasm_name<'a>(bytes: &'a [u8], at: &mut usize) -> Option<&'a str> {
    let (len, used) = leb_u32(bytes, *at)?;
    *at += used;
    let len = len as usize;
    let raw = bytes.get(*at..*at + len)?;
    *at += len;
    std::str::from_utf8(raw).ok()
}

fn import_names(bytes: &[u8], out: &mut String) -> usize {
    let mut at = 0usize;
    let Some((count, used)) = leb_u32(bytes, at) else {
        out.push_str("The import count continues past the examined section.\n");
        return 0;
    };
    at += used;
    let mut shown = 0usize;
    for _ in 0..count {
        if shown >= 64 { break; }
        let (Some(module), Some(name)) = (wasm_name(bytes, &mut at), wasm_name(bytes, &mut at)) else {
            out.push_str("An import name continues past the examined section.\n");
            return shown;
        };
        let Some(kind) = bytes.get(at).copied() else { return shown; };
        at += 1;
        if !skip_import(bytes, &mut at, kind) {
            out.push_str("An import type continues past the examined section.\n");
            return shown;
        }
        out.push_str(&format!("import {module} {name} kind {kind}\n"));
        shown += 1;
    }
    shown
}

fn skip_import(bytes: &[u8], at: &mut usize, kind: u8) -> bool {
    match kind {
        0 => leb_u32(bytes, *at).map(|(_, used)| *at += used).is_some(),
        1 | 3 => {
            if bytes.get(*at).is_none() { return false; }
            *at += 1;
            if kind == 1 { skip_limits(bytes, at) } else { bytes.get(*at).map(|_| *at += 1).is_some() }
        }
        2 => skip_limits(bytes, at),
        _ => false,
    }
}

fn skip_limits(bytes: &[u8], at: &mut usize) -> bool {
    let Some(flags) = bytes.get(*at).copied() else { return false; };
    *at += 1;
    if flags > 3 { return false; }
    let Some((_, used)) = leb_u32(bytes, *at) else { return false; };
    *at += used;
    if flags & 1 != 0 {
        let Some((_, used)) = leb_u32(bytes, *at) else { return false; };
        *at += used;
    }
    true
}

fn export_names(bytes: &[u8], out: &mut String) -> usize {
    let mut at = 0usize;
    let Some((count, used)) = leb_u32(bytes, at) else {
        out.push_str("The export count continues past the examined section.\n");
        return 0;
    };
    at += used;
    let mut shown = 0usize;
    for _ in 0..count {
        if shown >= 64 { break; }
        let Some(name) = wasm_name(bytes, &mut at) else {
            out.push_str("An export name continues past the examined section.\n");
            return shown;
        };
        let (Some(kind), Some((_, used))) = (bytes.get(at).copied(), leb_u32(bytes, at + 1)) else {
            out.push_str("An export index continues past the examined section.\n");
            return shown;
        };
        at += 1 + used;
        out.push_str(&format!("export {name} kind {kind}\n"));
        shown += 1;
    }
    shown
}

fn read_page(bytes: &[u8], page: usize, index: usize, depth: usize, seen: &mut [bool], rows: &mut usize, out: &mut String) -> bool {
    if depth > 3 || index >= seen.len() || seen[index] || *rows >= 32 {
        return false;
    }
    seen[index] = true;
    let base = index * page;
    if base + page > bytes.len() {
        out.push_str("A schema page is outside the examined bytes.\n");
        return true;
    }
    let header = if index == 0 { 100 } else { 0 };
    let kind = bytes[base + header];
    if kind == 0x05 {
        let right = u32::from_be_bytes(bytes[base + header + 8..base + header + 12].try_into().unwrap()) as usize;
        let cells = u16::from_be_bytes(bytes[base + header + 3..base + header + 5].try_into().unwrap()) as usize;
        let pointers = base + header + 12;
        for cell in 0..cells.min(64) {
            let slot = pointers + cell * 2;
            if slot + 2 > base + page { break; }
            let pointer = u16::from_be_bytes(bytes[slot..slot + 2].try_into().unwrap()) as usize;
            if base + pointer + 4 > base + page { continue; }
            let child = u32::from_be_bytes(bytes[base + pointer..base + pointer + 4].try_into().unwrap()) as usize;
            read_page(bytes, page, child.saturating_sub(1), depth + 1, seen, rows, out);
        }
        read_page(bytes, page, right.saturating_sub(1), depth + 1, seen, rows, out);
        return true;
    }
    if kind != 0x0d {
        return false;
    }
    let cells = u16::from_be_bytes(bytes[base + header + 3..base + header + 5].try_into().unwrap()) as usize;
    let pointers = base + header + 8;
    for cell in 0..cells.min(64) {
        if *rows >= 32 { break; }
        let slot = pointers + cell * 2;
        if slot + 2 > base + page { break; }
        let pointer = u16::from_be_bytes(bytes[slot..slot + 2].try_into().unwrap()) as usize;
        match leaf_record(&bytes[base..base + page], pointer) {
            Some(values) => {
                *rows += 1;
                out.push_str(&format!("schema record {rows}: {}\n", schema_line(&values)));
            }
            None => out.push_str("A schema record does not fit on its page and was not joined from another page.\n"),
        }
    }
    true
}

fn schema_line(values: &[Value]) -> String {
    let text = |index: usize| match values.get(index) {
        Some(Value::Text(text)) => show(text),
        Some(Value::Int(value)) => value.to_string(),
        Some(Value::Other) => "other".into(),
        None => "absent".into(),
    };
    format!("type {}; name {}; table {}; root {}; statement {}", text(0), text(1), text(2), text(3), text(4))
}

fn leaf_record(page: &[u8], pointer: usize) -> Option<Vec<Value>> {
    let (payload_len, first) = varint(page, pointer)?;
    let (_row, second) = varint(page, pointer + first)?;
    let start = pointer + first + second;
    let payload = page.get(start..start + payload_len as usize)?;
    record(payload)
}

fn record(payload: &[u8]) -> Option<Vec<Value>> {
    let (header, used) = varint(payload, 0)?;
    let header = header as usize;
    if header < used || header > payload.len() { return None; }
    let mut at = used;
    let mut kinds = Vec::new();
    while at < header {
        let (serial, size) = varint(payload, at)?;
        at += size;
        kinds.push(serial);
    }
    if at != header { return None; }
    let mut body = header;
    let mut values = Vec::new();
    for serial in kinds {
        let (value, size) = serial_value(payload, body, serial)?;
        body += size;
        values.push(value);
    }
    Some(values)
}

fn varint(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for index in 0..8 {
        let byte = *bytes.get(at + index)?;
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 { return Some((value, index + 1)); }
    }
    let last = *bytes.get(at + 8)?;
    Some(((value << 8) | u64::from(last), 9))
}

enum Value { Int(i64), Text(String), Other }

fn serial_value(bytes: &[u8], at: usize, serial: u64) -> Option<(Value, usize)> {
    let take = |len: usize| bytes.get(at..at + len).map(|raw| (raw, len));
    let be = |raw: &[u8]| raw.iter().fold(0i64, |value, byte| (value << 8) | i64::from(*byte));
    match serial {
        0 => Some((Value::Other, 0)),
        1 => take(1).map(|(raw, len)| (Value::Int(raw[0] as i8 as i64), len)),
        2 => take(2).map(|(raw, len)| (Value::Int(i16::from_be_bytes([raw[0], raw[1]]) as i64), len)),
        3 => take(3).map(|(raw, len)| (Value::Int(be(raw) << 40 >> 40), len)),
        4 => take(4).map(|(raw, len)| (Value::Int(i32::from_be_bytes(raw.try_into().unwrap()) as i64), len)),
        5 => take(6).map(|(raw, len)| (Value::Int(be(raw) << 16 >> 16), len)),
        6 => take(8).map(|(raw, len)| (Value::Int(i64::from_be_bytes(raw.try_into().unwrap())), len)),
        7 => take(8).map(|(_, len)| (Value::Other, len)),
        8 => Some((Value::Int(0), 0)),
        9 => Some((Value::Int(1), 0)),
        serial if serial >= 12 && serial % 2 == 0 => {
            let len = ((serial - 12) / 2) as usize;
            take(len).map(|(_, len)| (Value::Other, len))
        }
        serial if serial >= 13 => {
            let len = ((serial - 13) / 2) as usize;
            take(len).map(|(raw, len)| (Value::Text(String::from_utf8_lossy(raw).into_owned()), len))
        }
        _ => None,
    }
}

fn histogram(bytes: &[u8]) -> [u64; 256] {
    let mut counts = [0u64; 256];
    for byte in bytes { counts[*byte as usize] += 1; }
    counts
}

fn entropy(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 { return 0.0; }
    let mut value = 0.0;
    for count in counts {
        if *count == 0 { continue; }
        let probability = *count as f64 / total as f64;
        value -= probability * probability.log2();
    }
    value
}

fn keep_window(best: &mut Vec<(u64, u64, f64)>, offset: u64, len: u64, value: f64) {
    if best.len() < 8 {
        best.push((offset, len, value));
        return;
    }
    let weakest = best.iter().enumerate().min_by(|(_, left), (_, right)| {
        left.2.partial_cmp(&right.2).unwrap_or(std::cmp::Ordering::Equal).then(right.0.cmp(&left.0))
    }).map(|(index, _)| index);
    if let Some(index) = weakest {
        if value > best[index].2 {
            best[index] = (offset, len, value);
        }
    }
}
