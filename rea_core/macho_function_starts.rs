//! Mach-O LC_FUNCTION_STARTS and LC_DATA_IN_CODE decoding.
//! White-room implementation from the documented Mach-O load-command layout
//! and the inspect_macho_function_starts contract. No execution, no
//! disassembler. A universal (fat) file requires an architecture selection.
#![cfg_attr(not(test), allow(dead_code))]

const LC_SEGMENT_64: u32 = 0x19;
const LC_SEGMENT_32: u32 = 0x01;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_DATA_IN_CODE: u32 = 0x29;

fn u32le(b: &[u8], at: usize) -> Option<u32> { Some(u32::from_le_bytes(b.get(at..at+4)?.try_into().ok()?)) }
fn u64le(b: &[u8], at: usize) -> Option<u64> { Some(u64::from_le_bytes(b.get(at..at+8)?.try_into().ok()?)) }
fn u32be(b: &[u8], at: usize) -> Option<u32> { Some(u32::from_be_bytes(b.get(at..at+4)?.try_into().ok()?)) }

fn cpu_for(arch: &str) -> Option<u32> {
    Some(match arch {
        "x86" => 7,
        "x86_64" => 0x0100_0007,
        "arm" => 12,
        "arm64" | "arm64e" | "arm64e.x1" => 0x0100_000c,
        _ => return None,
    })
}

fn opt_u64(args: &crate::Json, key: &str, default: u64) -> u64 {
    match args.get(key).ok() {
        Some(crate::Json::Num(v)) => v.parse().unwrap_or(default),
        Some(crate::Json::Str(v)) => v.parse().unwrap_or(default),
        _ => default,
    }
}
fn opt_text<'a>(args: &'a crate::Json, key: &str) -> Option<&'a str> {
    match args.get(key).ok()? { crate::Json::Str(v) => Some(v.as_str()), _ => None }
}

fn uleb128(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    loop {
        let byte = *bytes.get(*at)?;
        *at += 1;
        result |= ((byte & 0x7f) as u64).checked_shl(shift)?;
        if byte & 0x80 == 0 { break; }
        shift += 7;
        if shift >= 64 { return None; }
    }
    Some(result)
}

struct Slice<'a> { bytes: &'a [u8], is64: bool }

fn select_slice<'a>(bytes: &'a [u8], arch: Option<&str>) -> Result<Slice<'a>, String> {
    let magic = u32le(bytes, 0).ok_or("File is too small for a Mach-O header.")?;
    match magic {
        0xfeedfacf => Ok(Slice { bytes, is64: true }),
        0xfeedface => Ok(Slice { bytes, is64: false }),
        _ => {
            // Fat/universal header is big-endian.
            let fat = u32be(bytes, 0).ok_or("Not a Mach-O or universal image.")?;
            if fat != 0xcafebabe && fat != 0xcafebabf {
                return Err("Not a Mach-O or universal image.".into());
            }
            let arch = arch.ok_or("A universal file requires an architecture selection.")?;
            let want = cpu_for(arch).ok_or("Unsupported architecture selection.")?;
            let nfat = u32be(bytes, 4).ok_or("Truncated fat header.")? as usize;
            let wide = fat == 0xcafebabf;
            let step = if wide { 32 } else { 20 };
            for i in 0..nfat {
                let base = 8 + i * step;
                let cputype = u32be(bytes, base).ok_or("Truncated fat arch entry.")?;
                let (off, size) = if wide {
                    (u64::from_be_bytes(bytes.get(base+8..base+16).ok_or("trunc")?.try_into().unwrap()) as usize,
                     u64::from_be_bytes(bytes.get(base+16..base+24).ok_or("trunc")?.try_into().unwrap()) as usize)
                } else {
                    (u32be(bytes, base+8).ok_or("trunc")? as usize, u32be(bytes, base+12).ok_or("trunc")? as usize)
                };
                if cputype == want {
                    let slice = bytes.get(off..off+size).ok_or("Fat slice leaves the file.")?;
                    let m = u32le(slice, 0).ok_or("Slice too small.")?;
                    return Ok(Slice { bytes: slice, is64: m == 0xfeedfacf });
                }
            }
            Err(format!("The universal file has no slice for architecture {arch}."))
        }
    }
}

pub fn report(bytes: &[u8], args: &crate::Json) -> Result<String, String> {
    let arch = opt_text(args, "architecture");
    let slice = select_slice(bytes, arch)?;
    let b = slice.bytes;
    let (ncmds, mut at) = if slice.is64 {
        (u32le(b, 16).ok_or("Truncated header.")? as usize, 32usize)
    } else {
        (u32le(b, 16).ok_or("Truncated header.")? as usize, 28usize)
    };
    let sizeofcmds = u32le(b, 20).ok_or("Truncated header.")? as usize;
    let max_entries = opt_u64(args, "max_entries", 2_097_152).clamp(1, 16_777_216) as usize;
    let max_structure_bytes = opt_u64(args, "max_structure_bytes", 16 * 1024 * 1024).clamp(64, 536_870_912) as usize;
    let kind = opt_text(args, "kind").unwrap_or("all");
    let page_offset = opt_u64(args, "offset", 0) as usize;
    let limit = opt_u64(args, "limit", 64).min(4096) as usize;

    if sizeofcmds > max_structure_bytes {
        return Err(format!("Mach-O load commands are {sizeofcmds} bytes, over max_structure_bytes {max_structure_bytes}; no partial report."));
    }

    let mut text_vmaddr: Option<u64> = None;
    let mut text_vmsize: u64 = 0;
    let mut linkedit: Option<(u64, u64)> = None;
    let mut fstarts: Option<(usize, usize)> = None;
    let mut dic: Option<(usize, usize)> = None;
    let mut fstarts_seen = 0;
    let mut dic_seen = 0;
    let mut limitations = Vec::new();

    for _ in 0..ncmds {
        let cmd = u32le(b, at).ok_or("Truncated load command.")?;
        let cmdsize = u32le(b, at + 4).ok_or("Truncated load command.")? as usize;
        if cmdsize < 8 || at.checked_add(cmdsize).map(|end| end > b.len()).unwrap_or(true) {
            return Err("Malformed load command size.".into());
        }
        match cmd {
            LC_SEGMENT_64 => {
                if cmdsize >= 56 {
                    let name = String::from_utf8_lossy(b.get(at + 8..at + 24).unwrap_or(&[]));
                    let vmaddr = u64le(b, at + 24);
                    let vmsize = u64le(b, at + 32).unwrap_or(0);
                    let fileoff = u64le(b, at + 40).unwrap_or(0);
                    let filesize = u64le(b, at + 48).unwrap_or(0);
                    if name.starts_with("__TEXT") && text_vmaddr.is_none() { text_vmaddr = vmaddr; text_vmsize = vmsize; }
                    if name.starts_with("__LINKEDIT") && linkedit.is_none() { linkedit = Some((fileoff, filesize)); }
                } else { limitations.push("undersized LC_SEGMENT_64".to_string()); }
            }
            LC_SEGMENT_32 => {
                if cmdsize >= 40 {
                    let name = String::from_utf8_lossy(b.get(at + 8..at + 24).unwrap_or(&[]));
                    let vmaddr = u32le(b, at + 24).map(|v| v as u64);
                    let vmsize = u32le(b, at + 28).unwrap_or(0) as u64;
                    let fileoff = u32le(b, at + 32).unwrap_or(0) as u64;
                    let filesize = u32le(b, at + 36).unwrap_or(0) as u64;
                    if name.starts_with("__TEXT") && text_vmaddr.is_none() { text_vmaddr = vmaddr; text_vmsize = vmsize; }
                    if name.starts_with("__LINKEDIT") && linkedit.is_none() { linkedit = Some((fileoff, filesize)); }
                } else { limitations.push("undersized LC_SEGMENT_32".to_string()); }
            }
            LC_FUNCTION_STARTS => {
                fstarts_seen += 1;
                if cmdsize != 16 { limitations.push("LC_FUNCTION_STARTS cmdsize is not 16".to_string()); }
                if fstarts.is_none() && cmdsize >= 16 {
                    fstarts = Some((u32le(b, at + 8).unwrap_or(0) as usize, u32le(b, at + 12).unwrap_or(0) as usize));
                }
            }
            LC_DATA_IN_CODE => {
                dic_seen += 1;
                if cmdsize != 16 { limitations.push("LC_DATA_IN_CODE cmdsize is not 16".to_string()); }
                if dic.is_none() && cmdsize >= 16 {
                    dic = Some((u32le(b, at + 8).unwrap_or(0) as usize, u32le(b, at + 12).unwrap_or(0) as usize));
                }
            }
            _ => {}
        }
        at += cmdsize;
    }
    if fstarts_seen > 1 { limitations.push("duplicate LC_FUNCTION_STARTS commands; used the first".to_string()); }
    if dic_seen > 1 { limitations.push("duplicate LC_DATA_IN_CODE commands; used the first".to_string()); }

    let in_linkedit = |off: usize, size: usize| -> bool {
        match linkedit {
            Some((fo, fs)) => (off as u64) >= fo && (off as u64).saturating_add(size as u64) <= fo.saturating_add(fs),
            None => false,
        }
    };

    let text_base = text_vmaddr.unwrap_or(0);
    if text_vmaddr.is_none() { limitations.push("LC_FUNCTION_STARTS has no __TEXT segment to anchor its deltas".to_string()); }
    let text_lo = text_base;
    let text_hi = text_base.saturating_add(text_vmsize);
    let mut lines = Vec::new();
    lines.push(format!("Mach-O function starts. is64 {} __TEXT vmaddr {text_base:#x} vmsize {text_vmsize:#x}.", slice.is64));

    // Decode function starts.
    let mut starts: Vec<u64> = Vec::new();
    let mut starts_total = 0usize;
    let mut out_of_text = 0usize;
    match fstarts {
        Some((off, size)) if size > 0 => {
            if size > max_structure_bytes {
                return Err(format!("LC_FUNCTION_STARTS table is {size} bytes, over max_structure_bytes {max_structure_bytes}; no partial report."));
            }
            if !in_linkedit(off, size) { limitations.push("LC_FUNCTION_STARTS data is not in the __LINKEDIT segment".to_string()); }
            let table = b.get(off..off.checked_add(size).ok_or("LC_FUNCTION_STARTS range overflows.")?).ok_or("LC_FUNCTION_STARTS table leaves the file.")?;
            let mut p = 0usize;
            let mut addr = text_base;
            let mut first = true;
            while p < table.len() {
                match uleb128(table, &mut p) {
                    Some(delta) => {
                        if delta == 0 && !first { break; }
                        addr = addr.wrapping_add(delta);
                        if starts_total >= max_entries {
                            return Err(format!("function-starts table exceeds max_entries {max_entries}; no partial success."));
                        }
                        if text_vmaddr.is_some() && (addr < text_lo || addr >= text_hi) { out_of_text += 1; }
                        starts.push(addr);
                        starts_total += 1;
                        first = false;
                    }
                    None => { limitations.push("truncated ULEB128 in function-starts table".into()); break; }
                }
            }
            if out_of_text > 0 { limitations.push(format!("{out_of_text} function start(s) outside the __TEXT segment")); }
            lines.push(format!("LC_FUNCTION_STARTS dataoff {off} datasize {size} starts {starts_total} in_linkedit {}.", in_linkedit(off, size)));
        }
        _ => lines.push("LC_FUNCTION_STARTS absent (observed absence).".into()),
    }

    // Decode data-in-code.
    let mut dic_entries: Vec<(u32, u16, u16)> = Vec::new();
    let mut dic_out_of_text = 0usize;
    match dic {
        Some((off, size)) if size > 0 => {
            if size > max_structure_bytes {
                return Err(format!("LC_DATA_IN_CODE table is {size} bytes, over max_structure_bytes {max_structure_bytes}; no partial report."));
            }
            if !in_linkedit(off, size) { limitations.push("LC_DATA_IN_CODE data is not in the __LINKEDIT segment".to_string()); }
            let table = b.get(off..off.checked_add(size).ok_or("LC_DATA_IN_CODE range overflows.")?).ok_or("LC_DATA_IN_CODE table leaves the file.")?;
            let count = table.len() / 8;
            if table.len() % 8 != 0 { limitations.push("LC_DATA_IN_CODE has trailing bytes shorter than one 8-byte entry".to_string()); }
            for i in 0..count {
                if starts_total + dic_entries.len() >= max_entries {
                    return Err(format!("function starts plus data-in-code entries exceed max_entries {max_entries}; no partial success."));
                }
                let o = u32le(table, i * 8).unwrap_or(0);
                let l = u16::from_le_bytes(table.get(i * 8 + 4..i * 8 + 6).and_then(|s| s.try_into().ok()).unwrap_or([0, 0]));
                let k = u16::from_le_bytes(table.get(i * 8 + 6..i * 8 + 8).and_then(|s| s.try_into().ok()).unwrap_or([0, 0]));
                let vaddr = text_base.wrapping_add(o as u64);
                if text_vmaddr.is_some() && (vaddr < text_lo || vaddr >= text_hi) { dic_out_of_text += 1; }
                dic_entries.push((o, l, k));
            }
            if dic_out_of_text > 0 { limitations.push(format!("{dic_out_of_text} data-in-code entr(y/ies) outside the __TEXT segment/section")); }
            lines.push(format!("LC_DATA_IN_CODE dataoff {off} datasize {size} entries {} in_linkedit {}.", dic_entries.len(), in_linkedit(off, size)));
        }
        _ => lines.push("LC_DATA_IN_CODE absent (observed absence).".into()),
    }

    // Monotonic check.
    if starts.windows(2).any(|w| w[1] <= w[0]) {
        limitations.push("non-monotonic function-start addresses".into());
    }

    if kind == "all" || kind == "starts" {
        let page: Vec<&u64> = starts.iter().skip(page_offset).take(limit).collect();
        lines.push(format!("function_starts page offset {page_offset} limit {limit} returned {}:", page.len()));
        for a in page { lines.push(format!("start vmaddr {a:#x}")); }
    }
    if kind == "all" || kind == "data" {
        let page: Vec<&(u32, u16, u16)> = dic_entries.iter().skip(page_offset).take(limit).collect();
        lines.push(format!("data_in_code page offset {page_offset} limit {limit} returned {}:", page.len()));
        for (o, l, k) in page {
            // Binary search: greatest decoded start at or before the entry address.
            let target = text_base.wrapping_add(*o as u64);
            let idx = starts.partition_point(|&s| s <= target);
            let owner = if idx > 0 { format!("{:#x}", starts[idx - 1]) } else { "none".to_string() };
            lines.push(format!("data offset {o} length {l} kind {k} owning_start {owner}"));
        }
    }
    for lim in &limitations { lines.push(format!("limitation {lim}")); }
    Ok(lines.join("\n"))
}
