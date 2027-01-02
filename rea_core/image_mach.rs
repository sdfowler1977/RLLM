//! Declared Mach-O and universal-image fields from the published header layout.

pub(crate) fn recognized(bytes: &[u8]) -> bool {
    kind(bytes).is_some()
}

pub(crate) fn map_address(bytes: &[u8], address: u64) -> Option<String> {
    match kind(bytes)? {
        Kind::Thin { little, wide } => Some(map_thin(bytes, little, wide, 0, address)),
        Kind::Fat { little, wide } => Some(map_fat(bytes, little, wide, address)),
    }
}

fn map_thin(bytes: &[u8], little: bool, wide: bool, origin: u64, address: u64) -> String {
    let words = Words { bytes, little };
    let header: usize = if wide { 32 } else { 28 };
    let Some(commands) = words.u32(16) else {
        return format!("Mach-O at {origin:#x} does not contain a command count.\n");
    };
    let Some(command_bytes) = words.u32(20) else {
        return format!("Mach-O at {origin:#x} does not contain a command size.\n");
    };
    let mut at = header;
    let declared_end = header.saturating_add(command_bytes as usize);
    let mut lines = Vec::new();
    let mut hit = None;
    let mut examined_all = true;
    for _ in 0..commands {
        if at + 8 > bytes.len() || at + 8 > declared_end {
            examined_all = false;
            break;
        }
        let Some(cmd) = words.u32(at) else { examined_all = false; break };
        let Some(size) = words.u32(at + 4) else { examined_all = false; break };
        let size = size as usize;
        if size < 8 || at + size > bytes.len() || at + size > declared_end {
            examined_all = false;
            break;
        }
        let base = cmd & 0x7fff_ffff;
        if base == 0x1 || base == 0x19 {
            let wide_seg = base == 0x19;
            let need = if wide_seg { 72 } else { 56 };
            if size >= need {
                let name = words.text(at + 8, 16);
                let (vmaddr, fileoff, filesize) = if wide_seg {
                    (words.u64(at + 24).unwrap_or(0), words.u64(at + 40).unwrap_or(0), words.u64(at + 48).unwrap_or(0))
                } else {
                    (words.u32(at + 24).unwrap_or(0) as u64, words.u32(at + 32).unwrap_or(0) as u64, words.u32(at + 36).unwrap_or(0) as u64)
                };
                let end = vmaddr.saturating_add(filesize);
                lines.push(format!("segment {name} vm {vmaddr:#x} file {fileoff:#x}+{filesize:#x} slice {origin:#x}"));
                if address >= vmaddr && address < end {
                    hit = Some(origin.saturating_add(fileoff).saturating_add(address - vmaddr));
                }
            }
        }
        at += size;
    }
    match hit {
        Some(offset) => lines.push(format!("address {address:#x} file_offset {offset:#x}")),
        None if !examined_all && header.saturating_add(command_bytes as usize) > bytes.len() => {
            lines.push(format!("address {address:#x} was not examined: the command list continues past the examined prefix"));
        }
        None => lines.push(format!("address {address:#x} is not inside a mapped file range")),
    }
    lines.join("\n")
}

fn map_fat(bytes: &[u8], little: bool, wide: bool, address: u64) -> String {
    let words = Words { bytes, little };
    let Some(count) = words.u32(4) else {
        return "Universal image header is shorter than its count.\n".into();
    };
    let stride = if wide { 32 } else { 20 };
    let mut lines = Vec::new();
    let mut examined_all = true;
    for index in 0..count.min(16) {
        let at = 8 + index as usize * stride;
        if at + stride > bytes.len() {
            examined_all = false;
            break;
        }
        let (offset, size) = if wide {
            (words.u64(at + 8).unwrap_or(0), words.u64(at + 16).unwrap_or(0))
        } else {
            (words.u32(at + 8).unwrap_or(0) as u64, words.u32(at + 12).unwrap_or(0) as u64)
        };
        let end = offset.saturating_add(size);
        if end > bytes.len() as u64 {
            lines.push(format!("architecture {index} is outside the examined prefix"));
            continue;
        }
        let slice = &bytes[offset as usize..end as usize];
        if let Some(Kind::Thin { little, wide }) = kind(slice) {
            lines.push(map_thin(slice, little, wide, offset, address));
        }
    }
    if lines.is_empty() {
        if examined_all {
            lines.push(format!("address {address:#x} is not inside a mapped file range"));
        } else {
            lines.push(format!("address {address:#x} was not examined: universal-image architecture entries continue past the examined prefix"));
        }
    } else if !examined_all {
        lines.push("Later universal-image architectures continue past the examined prefix and were not examined.".into());
    }
    lines.join("\n")
}

pub(crate) fn symbol_text(bytes: &[u8]) -> Option<String> {
    match kind(bytes)? {
        Kind::Thin { little, wide } => Some(thin_symbols(bytes, little, wide)),
        Kind::Fat { .. } => Some("This is a universal image. Symbol names are read from one thin image.\n".into()),
    }
}

fn thin_symbols(bytes: &[u8], little: bool, wide: bool) -> String {
    let words = Words { bytes, little };
    let header: usize = if wide { 32 } else { 28 };
    let Some(commands) = words.u32(16) else {
        return "Mach-O header does not contain a command count.\n".into();
    };
    let Some(command_bytes) = words.u32(20) else {
        return "Mach-O header does not contain a command size.\n".into();
    };
    let mut at = header;
    let declared_end = header.saturating_add(command_bytes as usize);
    let mut examined_all = true;
    for _ in 0..commands {
        if at + 8 > bytes.len() || at + 8 > declared_end {
            examined_all = false;
            break;
        }
        let Some(cmd) = words.u32(at) else { examined_all = false; break };
        let Some(size) = words.u32(at + 4) else { examined_all = false; break };
        let size = size as usize;
        if size < 8 || at + size > bytes.len() || at + size > declared_end {
            examined_all = false;
            break;
        }
        if cmd & 0x7fff_ffff == 0x2 && size >= 24 {
            let symoff = words.u32(at + 8).unwrap_or(0) as usize;
            let nsyms = words.u32(at + 12).unwrap_or(0) as usize;
            let stroff = words.u32(at + 16).unwrap_or(0) as usize;
            let strsize = words.u32(at + 20).unwrap_or(0) as usize;
            let step = if wide { 16 } else { 12 };
            let mut lines = vec!["Mach-O symbol command. These are declared names, not recovered procedures.".to_string()];
            let mut shown = 0usize;
            for index in 0..nsyms.min(64) {
                let entry = symoff + index * step;
                if entry + step > bytes.len() {
                    lines.push("A symbol record was outside the captured bytes.".into());
                    break;
                }
                let name_off = words.u32(entry).unwrap_or(0) as usize;
                let value = if wide { words.u64(entry + 8).unwrap_or(0) } else { words.u32(entry + 8).unwrap_or(0) as u64 };
                if name_off != 0 && name_off < strsize {
                    let start = stroff + name_off;
                    let end = (stroff + strsize).min(bytes.len());
                    if start < end {
                        let stop = bytes[start..end].iter().position(|byte| *byte == 0).map(|n| start + n).unwrap_or(end);
                        let name = String::from_utf8_lossy(&bytes[start..stop]);
                        lines.push(format!("symbol {name} value {value:#x}"));
                        shown += 1;
                    }
                }
            }
            if shown == 0 {
                lines.push("No named symbols were captured.".into());
            } else if nsyms > 64 {
                lines.push("Later symbols were not listed.".into());
            }
            return lines.join("\n");
        }
        at += size;
    }
    if !examined_all && header.saturating_add(command_bytes as usize) > bytes.len() {
        return "The Mach-O command list continues past the examined prefix, so the symbol command was not examined.\n".into();
    }
    "No symbol command was in the captured commands.\n".into()
}

pub(crate) fn report(bytes: &[u8]) -> String {
    let Some(kind) = kind(bytes) else {
        return "No Mach-O or universal-image magic was identified.\n".into();
    };
    match kind {
        Kind::Thin { little, wide } => thin(bytes, little, wide, 0),
        Kind::Fat { little, wide } => fat(bytes, little, wide),
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Thin { little: bool, wide: bool },
    Fat { little: bool, wide: bool },
}

fn kind(bytes: &[u8]) -> Option<Kind> {
    let magic = bytes.get(..4)?;
    let value = u32::from_be_bytes(magic.try_into().ok()?);
    Some(match value {
        0xFEEDFACE => Kind::Thin { little: false, wide: false },
        0xCEFAEDFE => Kind::Thin { little: true, wide: false },
        0xFEEDFACF => Kind::Thin { little: false, wide: true },
        0xCFFAEDFE => Kind::Thin { little: true, wide: true },
        0xCAFEBABE => Kind::Fat { little: false, wide: false },
        0xBEBAFECA => Kind::Fat { little: true, wide: false },
        0xCAFEBABF => Kind::Fat { little: false, wide: true },
        0xBFBAFECA => Kind::Fat { little: true, wide: true },
        _ => return None,
    })
}

struct Words<'a> {
    bytes: &'a [u8],
    little: bool,
}

impl Words<'_> {
    fn u32(&self, at: usize) -> Option<u32> {
        let raw = self.bytes.get(at..at + 4)?;
        let raw: [u8; 4] = raw.try_into().ok()?;
        Some(if self.little { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) })
    }

    fn u64(&self, at: usize) -> Option<u64> {
        let raw = self.bytes.get(at..at + 8)?;
        let raw: [u8; 8] = raw.try_into().ok()?;
        Some(if self.little { u64::from_le_bytes(raw) } else { u64::from_be_bytes(raw) })
    }

    fn text(&self, at: usize, len: usize) -> String {
        let raw = self.bytes.get(at..at + len).unwrap_or(&[]);
        let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..end]).into_owned()
    }
}

fn thin(bytes: &[u8], little: bool, wide: bool, origin: usize) -> String {
    let words = Words { bytes, little };
    let header = if wide { 32 } else { 28 };
    let mut out = String::new();
    let Some(cpu) = words.u32(4) else {
        return format!("Mach-O header at {origin:#x} is shorter than its declared header.\n");
    };
    let Some(subtype) = words.u32(8) else {
        return format!("Mach-O header at {origin:#x} is shorter than its declared header.\n");
    };
    let Some(filetype) = words.u32(12) else {
        return format!("Mach-O header at {origin:#x} is shorter than its declared header.\n");
    };
    let Some(commands) = words.u32(16) else {
        return format!("Mach-O header at {origin:#x} is shorter than its declared header.\n");
    };
    let Some(command_bytes) = words.u32(20) else {
        return format!("Mach-O header at {origin:#x} is shorter than its declared header.\n");
    };
    let Some(flags) = words.u32(24) else {
        return format!("Mach-O header at {origin:#x} is shorter than its declared header.\n");
    };
    if bytes.len() < header {
        return format!("Mach-O header at {origin:#x} is shorter than its declared header.\n");
    }
    let endian = if little { "little" } else { "big" };
    let width = if wide { 64 } else { 32 };
    out.push_str(&format!(
        "Mach-O {width}-bit {endian}-endian header at {origin:#x}: cpu {} ({cpu:#x}); subtype {subtype:#x} ({}); file type {} ({filetype}); commands {commands}; command bytes {command_bytes}; flags {flags:#x} ({}).\n",
        cpu_name(cpu),
        subtype_name(cpu, subtype),
        file_type(filetype),
        flag_names(flags)
    ));
    let mut at = header;
    let declared_end = header.saturating_add(command_bytes as usize);
    for index in 0..commands {
        if at + 8 > bytes.len() || at + 8 > declared_end {
            out.push_str(&format!("Command {index} continues past the examined prefix.\n"));
            break;
        }
        let Some(cmd) = words.u32(at) else { break };
        let Some(size) = words.u32(at + 4) else { break };
        let size = size as usize;
        let align = if wide { 8 } else { 4 };
        if size < 8 || size % align != 0 {
            out.push_str(&format!("Command {index} declares size {size}, which is not a multiple of {align} and is at least 8. The command list stops.\n"));
            break;
        }
        if at + size > bytes.len() || at + size > declared_end {
            out.push_str(&format!("Command {index} ({}) declares {size} bytes that continue past the examined prefix.\n", command_name(cmd)));
            break;
        }
        out.push_str(&command_line(&words, at, cmd, size));
        at += size;
    }
    if at < declared_end && declared_end <= bytes.len() && at == header + command_bytes as usize {
        // The walk consumed the declared command bytes.
    } else if commands > 0 && at < declared_end.min(bytes.len()) && at >= header {
        let consumed = at - header;
        if consumed < command_bytes as usize && !out.contains("continues past") && !out.contains("command list stops") {
            out.push_str(&format!("Declared command bytes are {command_bytes}; the walk consumed {consumed}.\n"));
        }
    }
    out
}

pub(crate) fn function_start_text(bytes: &[u8]) -> Option<String> {
    let Kind::Thin { little, wide } = kind(bytes)? else {
        return Some("A universal image was not opened to read function starts.\n".into());
    };
    let words = Words { bytes, little };
    let header: usize = if wide { 32 } else { 28 };
    let commands = words.u32(16)?;
    let command_bytes = words.u32(20)? as usize;
    let declared_end = header.saturating_add(command_bytes).min(bytes.len());
    let mut at = header;
    let mut base = None;
    let mut payload: Option<&[u8]> = None;
    let mut command_seen = false;
    let mut examined_all = true;
    for _ in 0..commands {
        if at + 8 > declared_end {
            examined_all = false;
            break;
        }
        let cmd = words.u32(at)?;
        let size = words.u32(at + 4)? as usize;
        if size < 8 || at + size > declared_end {
            examined_all = false;
            break;
        }
        let name = cmd & 0x7fff_ffff;
        if name == 0x1 || name == 0x19 {
            let segment = words.text(at + 8, 16);
            let address = if wide { words.u64(at + 24) } else { words.u32(at + 24).map(u64::from) };
            if base.is_none() || segment == "__TEXT" {
                base = address;
            }
        } else if name == 0x26 {
            command_seen = true;
            if let (Some(offset), Some(span)) = (words.u32(at + 8), words.u32(at + 12)) {
                let start = offset as usize;
                let end = start.saturating_add(span as usize).min(bytes.len());
                if start < bytes.len() {
                    payload = Some(&bytes[start..end]);
                }
            }
        }
        at += size;
    }
    let Some(payload) = payload else {
        if command_seen {
            return Some("The Mach-O function-start command was captured, but its data lies outside the captured bytes. The function starts were not decoded.\n".into());
        }
        if !examined_all && header.saturating_add(command_bytes) > bytes.len() {
            return Some("The Mach-O command list continues past the examined prefix, so the function-start command was not examined.\n".into());
        }
        return None;
    };
    Some(super::function_starts::function_starts(payload, base.unwrap_or(0)))
}

pub(crate) fn data_in_code_text(bytes: &[u8]) -> Option<String> {
    let Kind::Thin { little, wide } = kind(bytes)? else {
        return Some("A universal image was not opened to read data-in-code entries.\n".into());
    };
    let words = Words { bytes, little };
    let header: usize = if wide { 32 } else { 28 };
    let commands = words.u32(16)?;
    let command_bytes = words.u32(20)? as usize;
    let declared_end = header.saturating_add(command_bytes).min(bytes.len());
    let mut at = header;
    let mut payload: Option<&[u8]> = None;
    let mut command_seen = false;
    let mut examined_all = true;
    for _ in 0..commands {
        if at + 8 > declared_end {
            examined_all = false;
            break;
        }
        let cmd = words.u32(at)?;
        let size = words.u32(at + 4)? as usize;
        if size < 8 || at + size > declared_end {
            examined_all = false;
            break;
        }
        if cmd & 0x7fff_ffff == 0x29 {
            command_seen = true;
            if let (Some(offset), Some(span)) = (words.u32(at + 8), words.u32(at + 12)) {
                let start = offset as usize;
                let end = start.saturating_add(span as usize).min(bytes.len());
                if start < bytes.len() {
                    payload = Some(&bytes[start..end]);
                }
            }
        }
        at += size;
    }
    let Some(payload) = payload else {
        if command_seen {
            return Some("The Mach-O data-in-code command was captured, but its data lies outside the captured bytes. The entries were not decoded.\n".into());
        }
        if !examined_all && header.saturating_add(command_bytes) > bytes.len() {
            return Some("The Mach-O command list continues past the examined prefix, so the data-in-code command was not examined.\n".into());
        }
        return None;
    };
    Some(super::data_in_code::data_in_code(payload))
}

pub(crate) fn dyld_info_text(bytes: &[u8]) -> Option<String> {
    let Kind::Thin { little, wide } = kind(bytes)? else {
        return Some("A universal image was not opened to read dynamic-linker ranges.\n".into());
    };
    let words = Words { bytes, little };
    let header: usize = if wide { 32 } else { 28 };
    let commands = words.u32(16)?;
    let command_bytes = words.u32(20)? as usize;
    let declared_end = header.saturating_add(command_bytes).min(bytes.len());
    let mut at = header;
    let mut report = None;
    let mut examined_all = true;
    for _ in 0..commands {
        if at + 8 > declared_end {
            examined_all = false;
            break;
        }
        let cmd = words.u32(at)?;
        let size = words.u32(at + 4)? as usize;
        if size < 8 || at + size > declared_end {
            examined_all = false;
            break;
        }
        if cmd & 0x7fff_ffff == 0x22 {
            report = Some(if size < 48 {
                "The dynamic-linker command is shorter than its six ranges.\n".to_string()
            } else {
                match (
                    words.u32(at + 8), words.u32(at + 12),
                    words.u32(at + 16), words.u32(at + 20),
                    words.u32(at + 24), words.u32(at + 28),
                    words.u32(at + 32), words.u32(at + 36),
                    words.u32(at + 40), words.u32(at + 44),
                ) {
                    (Some(rebase_off), Some(rebase_size), Some(bind_off), Some(bind_size), Some(weak_off), Some(weak_size), Some(lazy_off), Some(lazy_size), Some(export_off), Some(export_size)) => {
                        super::dyld_info::dyld_info((rebase_off, rebase_size), (bind_off, bind_size), (weak_off, weak_size), (lazy_off, lazy_size), (export_off, export_size))
                    }
                    _ => "The dynamic-linker command is shorter than its six ranges.\n".to_string(),
                }
            });
        }
        at += size;
    }
    let Some(report) = report else {
        if !examined_all && header.saturating_add(command_bytes) > bytes.len() {
            return Some("The Mach-O command list continues past the examined prefix, so the dynamic-linker info command was not examined.\n".into());
        }
        return None;
    };
    Some(report)
}

pub(crate) fn dysymtab_text(bytes: &[u8]) -> Option<String> {
    let Kind::Thin { little, wide } = kind(bytes)? else {
        return Some("A universal image was not opened to read the dynamic symbol table.\n".into());
    };
    let words = Words { bytes, little };
    let header: usize = if wide { 32 } else { 28 };
    let commands = words.u32(16)?;
    let command_bytes = words.u32(20)? as usize;
    let declared_end = header.saturating_add(command_bytes).min(bytes.len());
    let mut at = header;
    let mut report = None;
    let mut examined_all = true;
    for _ in 0..commands {
        if at + 8 > declared_end {
            examined_all = false;
            break;
        }
        let cmd = words.u32(at)?;
        let size = words.u32(at + 4)? as usize;
        if size < 8 || at + size > declared_end {
            examined_all = false;
            break;
        }
        if cmd & 0x7fff_ffff == 0xb {
            report = Some(if size < 64 {
                "The dynamic symbol table command is shorter than its symbol groups.\n".to_string()
            } else {
                match (
                    words.u32(at + 8), words.u32(at + 12),
                    words.u32(at + 16), words.u32(at + 20),
                    words.u32(at + 24), words.u32(at + 28),
                    words.u32(at + 56), words.u32(at + 60),
                ) {
                    (Some(local_index), Some(local_count), Some(external_index), Some(external_count), Some(undefined_index), Some(undefined_count), Some(indirect_offset), Some(indirect_count)) => {
                        super::dysymtab::dysymtab((local_index, local_count), (external_index, external_count), (undefined_index, undefined_count), (indirect_offset, indirect_count))
                    }
                    _ => "The dynamic symbol table command is shorter than its symbol groups.\n".to_string(),
                }
            });
        }
        at += size;
    }
    let Some(report) = report else {
        if !examined_all && header.saturating_add(command_bytes) > bytes.len() {
            return Some("The Mach-O command list continues past the examined prefix, so the dynamic symbol table command was not examined.\n".into());
        }
        return None;
    };
    Some(report)
}

pub(crate) fn encryption_text(bytes: &[u8]) -> Option<String> {
    let Kind::Thin { little, wide } = kind(bytes)? else {
        return Some("A universal image was not opened to read encryption info.\n".into());
    };
    let words = Words { bytes, little };
    let header: usize = if wide { 32 } else { 28 };
    let commands = words.u32(16)?;
    let command_bytes = words.u32(20)? as usize;
    let declared_end = header.saturating_add(command_bytes).min(bytes.len());
    let mut at = header;
    let mut report = None;
    let mut examined_all = true;
    for _ in 0..commands {
        if at + 8 > declared_end {
            examined_all = false;
            break;
        }
        let cmd = words.u32(at)?;
        let size = words.u32(at + 4)? as usize;
        if size < 8 || at + size > declared_end {
            examined_all = false;
            break;
        }
        let name = cmd & 0x7fff_ffff;
        if name == 0x21 || name == 0x2c {
            report = Some(if size < 20 {
                "The encryption command is shorter than its range.\n".to_string()
            } else {
                match (words.u32(at + 8), words.u32(at + 12), words.u32(at + 16)) {
                    (Some(offset), Some(span), Some(ident)) => super::encryption_info::encryption_info(offset, span, ident),
                    _ => "The encryption command is shorter than its range.\n".to_string(),
                }
            });
        }
        at += size;
    }
    let Some(report) = report else {
        if !examined_all && header.saturating_add(command_bytes) > bytes.len() {
            return Some("The Mach-O command list continues past the examined prefix, so the encryption command was not examined.\n".into());
        }
        return None;
    };
    Some(report)
}

fn first_hit<'a>(bytes: &'a [u8], names: &[u32]) -> Result<Option<(Words<'a>, usize, usize)>, &'static str> {
    let Kind::Thin { little, wide } = kind(bytes).ok_or("not")? else {
        return Err("fat");
    };
    let words = Words { bytes, little };
    let header: usize = if wide { 32 } else { 28 };
    let commands = words.u32(16).ok_or("not")?;
    let command_bytes = words.u32(20).ok_or("not")? as usize;
    let declared_end = header.saturating_add(command_bytes).min(bytes.len());
    let mut at = header;
    let mut examined_all = true;
    for _ in 0..commands {
        if at + 8 > declared_end {
            examined_all = false;
            break;
        }
        let cmd = words.u32(at).ok_or("not")?;
        let size = words.u32(at + 4).ok_or("not")? as usize;
        if size < 8 || at + size > declared_end {
            examined_all = false;
            break;
        }
        if names.contains(&(cmd & 0x7fff_ffff)) {
            return Ok(Some((words, at, size)));
        }
        at += size;
    }
    // The walk stopped before the declared command list ended and the
    // declared list extends past the captured bytes: the target command may
    // lie beyond the examined prefix, so absence was not proven.
    if !examined_all && header.saturating_add(command_bytes) > bytes.len() {
        return Err("truncated");
    }
    Ok(None)
}

pub(crate) fn source_version_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x2a]) {
        Err("fat") => Some("A universal image was not opened to read the source version.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the source-version command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 16 {
            "The source-version command is shorter than its version.\n".into()
        } else {
            match words.u64(at + 8) {
                Some(packed) => super::source_version::source_version(packed),
                None => "The source-version command is shorter than its version.\n".into(),
            }
        }),
    }
}

pub(crate) fn segment_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x1, 0x19]) {
        Err("fat") => Some("A universal image was not opened to read the segment.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the segment command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => {
            let wide = (words.u32(at).unwrap_or(0) & 0x7fff_ffff) == 0x19;
            let need = if wide { 56 } else { 40 };
            Some(if size < need {
                "The segment command is shorter than its span.\n".into()
            } else {
                let name = words.text(at + 8, 16);
                let fields = if wide {
                    match (words.u64(at + 24), words.u64(at + 32), words.u64(at + 40), words.u64(at + 48)) {
                        (Some(vm), Some(vmsize), Some(file), Some(filesize)) => Some((vm, vmsize, file, filesize)),
                        _ => None,
                    }
                } else {
                    match (words.u32(at + 24), words.u32(at + 28), words.u32(at + 32), words.u32(at + 36)) {
                        (Some(vm), Some(vmsize), Some(file), Some(filesize)) => Some((vm as u64, vmsize as u64, file as u64, filesize as u64)),
                        _ => None,
                    }
                };
                match fields {
                    Some((vm, vmsize, file, filesize)) => super::mach_segment::mach_segment(&name, vm, vmsize, file, filesize),
                    None => "The segment command is shorter than its span.\n".into(),
                }
            })
        }
    }
}

pub(crate) fn segment_prot_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x1, 0x19]) {
        Err("fat") => Some("A universal image was not opened to read the segment protection.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the segment command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => {
            let wide = (words.u32(at).unwrap_or(0) & 0x7fff_ffff) == 0x19;
            let need = if wide { 64 } else { 48 };
            Some(if size < need {
                "The segment command is shorter than its protection.\n".into()
            } else {
                let pair = if wide {
                    match (words.u32(at + 56), words.u32(at + 60)) {
                        (Some(maximum), Some(initial)) => Some((maximum, initial)),
                        _ => None,
                    }
                } else {
                    match (words.u32(at + 40), words.u32(at + 44)) {
                        (Some(maximum), Some(initial)) => Some((maximum, initial)),
                        _ => None,
                    }
                };
                match pair {
                    Some((maximum, initial)) => super::mach_prot::mach_prot(maximum, initial),
                    None => "The segment command is shorter than its protection.\n".into(),
                }
            })
        }
    }
}

pub(crate) fn mach_section_count_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x1, 0x19]) {
        Err("fat") => Some("A universal image was not opened to read the section count.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the segment command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => {
            let wide = (words.u32(at).unwrap_or(0) & 0x7fff_ffff) == 0x19;
            let need = if wide { 72 } else { 56 };
            Some(if size < need {
                "The segment command is shorter than its section count.\n".into()
            } else {
                let pair = if wide {
                    match (words.u32(at + 64), words.u32(at + 68)) {
                        (Some(count), Some(flags)) => Some((count, flags)),
                        _ => None,
                    }
                } else {
                    match (words.u32(at + 48), words.u32(at + 52)) {
                        (Some(count), Some(flags)) => Some((count, flags)),
                        _ => None,
                    }
                };
                match pair {
                    Some((count, flags)) => super::mach_sect_count::mach_sect_count(count, flags),
                    None => "The segment command is shorter than its section count.\n".into(),
                }
            })
        }
    }
}

pub(crate) fn mach_section_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x1, 0x19]) {
        Err("fat") => Some("A universal image was not opened to read a section.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the segment command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => {
            let wide = (words.u32(at).unwrap_or(0) & 0x7fff_ffff) == 0x19;
            let (count_at, sect_at, sect_len) = if wide { (64usize, 72usize, 80usize) } else { (48, 56, 68) };
            let Some(count) = words.u32(at + count_at) else {
                return Some("The segment command is shorter than its section count.\n".into());
            };
            if count == 0 {
                return Some("No Mach-O section was declared. The section was not decoded.\n".into());
            }
            if size < sect_at + sect_len {
                return Some("The segment command is shorter than its first section.\n".into());
            }
            let sec = at + sect_at;
            let section = words.text(sec, 16);
            let segment = words.text(sec + 16, 16);
            let fields = if wide {
                match (words.u64(sec + 32), words.u64(sec + 40), words.u32(sec + 48)) {
                    (Some(address), Some(span), Some(offset)) => Some((address, span, offset)),
                    _ => None,
                }
            } else {
                match (words.u32(sec + 32), words.u32(sec + 36), words.u32(sec + 40)) {
                    (Some(address), Some(span), Some(offset)) => Some((u64::from(address), u64::from(span), offset)),
                    _ => None,
                }
            };
            Some(match fields {
                Some((address, span, offset)) => super::mach_section::mach_section(&section, &segment, address, span, offset),
                None => "The segment command is shorter than its first section.\n".into(),
            })
        }
    }
}

fn first_section_fields(bytes: &[u8], unread: &str) -> Option<Result<(u32, u32, u32, u32), String>> {
    match first_hit(bytes, &[0x1, 0x19]) {
        Err("fat") => Some(Err(format!("A universal image was not opened to read a section. {unread}"))),
        Err("truncated") => Some(Err(format!("The Mach-O command list continues past the examined prefix, so the segment command was not examined. {unread}"))),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => {
            let wide = (words.u32(at).unwrap_or(0) & 0x7fff_ffff) == 0x19;
            let (count_at, sect_at, sect_len) = if wide { (64usize, 72usize, 80usize) } else { (48, 56, 68) };
            let Some(count) = words.u32(at + count_at) else {
                return Some(Err(format!("The segment command is shorter than its section count. {unread}")));
            };
            if count == 0 {
                return Some(Err(format!("No Mach-O section was declared. {unread}")));
            }
            if size < sect_at + sect_len {
                return Some(Err(format!("The segment command is shorter than its first section. {unread}")));
            }
            let sec = at + sect_at;
            let fields = if wide {
                match (words.u32(sec + 52), words.u32(sec + 56), words.u32(sec + 60), words.u32(sec + 64)) {
                    (Some(align), Some(reloff), Some(nreloc), Some(flags)) => Some((align, reloff, nreloc, flags)),
                    _ => None,
                }
            } else {
                match (words.u32(sec + 44), words.u32(sec + 48), words.u32(sec + 52), words.u32(sec + 56)) {
                    (Some(align), Some(reloff), Some(nreloc), Some(flags)) => Some((align, reloff, nreloc, flags)),
                    _ => None,
                }
            };
            Some(match fields {
                Some(values) => Ok(values),
                None => Err(format!("The segment command is shorter than its first section. {unread}")),
            })
        }
    }
}

pub(crate) fn mach_section_align_text(bytes: &[u8]) -> Option<String> {
    match first_section_fields(bytes, "The alignment was not used.\n")? {
        Err(text) => Some(text),
        Ok((align, _, _, flags)) => Some(super::mach_sect_align::mach_sect_align(align, flags)),
    }
}

pub(crate) fn mach_section_reloc_text(bytes: &[u8]) -> Option<String> {
    match first_section_fields(bytes, "Relocations were not decoded.\n")? {
        Err(text) => Some(text),
        Ok((_, reloff, count, _)) => Some(super::mach_sect_reloc::mach_sect_reloc(reloff, count)),
    }
}

pub(crate) fn mach_reloc_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x1, 0x19]) {
        Err("fat") => Some("A universal image was not opened to read a relocation. The relocation was not applied.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the segment command was not examined. The relocation was not applied.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => {
            let wide = (words.u32(at).unwrap_or(0) & 0x7fff_ffff) == 0x19;
            let (count_at, sect_at, sect_len, reloff_at, nreloc_at) = if wide {
                (64usize, 72usize, 80usize, 56usize, 60usize)
            } else {
                (48, 56, 68, 48, 52)
            };
            let Some(count) = words.u32(at + count_at) else {
                return Some("The segment command is shorter than its section count. The relocation was not applied.\n".into());
            };
            if count == 0 {
                return Some("No Mach-O section was declared. The relocation was not applied.\n".into());
            }
            if size < sect_at + sect_len {
                return Some("The segment command is shorter than its first section. The relocation was not applied.\n".into());
            }
            let sec = at + sect_at;
            let Some(reloff) = words.u32(sec + reloff_at) else {
                return Some("The segment command is shorter than its first section. The relocation was not applied.\n".into());
            };
            let Some(nreloc) = words.u32(sec + nreloc_at) else {
                return Some("The segment command is shorter than its first section. The relocation was not applied.\n".into());
            };
            if nreloc == 0 {
                return Some("No Mach-O relocation was declared. The relocation was not applied.\n".into());
            }
            let start = reloff as usize;
            if reloff == 0 || start.saturating_add(8) > bytes.len() {
                return Some("The Mach-O relocation record is outside the captured bytes. The relocation was not applied.\n".into());
            }
            match (words.u32(start), words.u32(start + 4)) {
                (Some(address), Some(info)) => Some(super::mach_reloc::mach_reloc(address, info)),
                _ => Some("The Mach-O relocation record is outside the captured bytes. The relocation was not applied.\n".into()),
            }
        }
    }
}

pub(crate) fn mach_indirect_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x1, 0x19]) {
        Err("fat") => Some("A universal image was not opened to read a section index. The index was not resolved.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the segment command was not examined. The index was not resolved.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => {
            let wide = (words.u32(at).unwrap_or(0) & 0x7fff_ffff) == 0x19;
            let (count_at, sect_at, sect_len, index_at, extra_at) = if wide {
                (64usize, 72usize, 80usize, 68usize, 72usize)
            } else {
                (48, 56, 68, 60, 64)
            };
            let Some(count) = words.u32(at + count_at) else {
                return Some("The segment command is shorter than its section count. The index was not resolved.\n".into());
            };
            if count == 0 {
                return Some("No Mach-O section was declared. The index was not resolved.\n".into());
            }
            if size < sect_at + sect_len {
                return Some("The segment command is shorter than its first section. The index was not resolved.\n".into());
            }
            let sec = at + sect_at;
            match (words.u32(sec + index_at), words.u32(sec + extra_at)) {
                (Some(index), Some(extra)) => Some(super::mach_reserved_sect::mach_reserved_sect(index, extra)),
                _ => Some("The segment command is shorter than its first section. The index was not resolved.\n".into()),
            }
        }
    }
}

pub(crate) fn mach_section_kind_text(bytes: &[u8]) -> Option<String> {
    match first_section_fields(bytes, "The section was not decoded.\n")? {
        Err(text) => Some(text),
        Ok((_, _, _, flags)) => Some(super::mach_sect_kind::mach_sect_kind(flags)),
    }
}

pub(crate) fn sub_path_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x12, 0x13, 0x14, 0x15]) {
        Err("fat") => Some("A universal image was not opened to read a subframework path.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the subframework command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 12 {
            "The subframework command is shorter than its path offset.\n".into()
        } else {
            match (words.u32(at), words.u32(at + 8)) {
                (Some(cmd), Some(name_off)) => {
                    let kind = match cmd & 0x7fff_ffff {
                        0x12 => "subframework",
                        0x13 => "subumbrella",
                        0x14 => "subclient",
                        _ => "sublibrary",
                    };
                    let name_at = at.saturating_add(name_off as usize);
                    let end = at.saturating_add(size).min(bytes.len());
                    if (name_off as usize) < 12 || name_at >= end {
                        "The subframework command does not contain its path.\n".into()
                    } else {
                        let raw = words.bytes.get(name_at..end).unwrap_or(&[]);
                        let stop = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
                        let path = String::from_utf8_lossy(&raw[..stop]);
                        super::mach_sub::mach_sub(kind, &path)
                    }
                }
                _ => "The subframework command is shorter than its path offset.\n".into(),
            }
        }),
    }
}

pub(crate) fn thread_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x4, 0x5]) {
        Err("fat") => Some("A universal image was not opened to read the thread state.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the thread command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 16 {
            "The thread command is shorter than its flavor.\n".into()
        } else {
            match (words.u32(at + 8), words.u32(at + 12)) {
                (Some(flavor), Some(count)) => super::mach_thread::mach_thread(flavor, count),
                _ => "The thread command is shorter than its flavor.\n".into(),
            }
        }),
    }
}

pub(crate) fn symtab_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x2]) {
        Err("fat") => Some("A universal image was not opened to read the symbol table.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the symbol-table command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 24 {
            "The symbol-table command is shorter than its ranges.\n".into()
        } else {
            match (words.u32(at + 8), words.u32(at + 12), words.u32(at + 16), words.u32(at + 20)) {
                (Some(symoff), Some(nsyms), Some(stroff), Some(strsize)) => super::mach_symtab::mach_symtab(symoff, nsyms, stroff, strsize),
                _ => "The symbol-table command is shorter than its ranges.\n".into(),
            }
        }),
    }
}

pub(crate) fn nlist_text(bytes: &[u8]) -> Option<String> {
    let wide = match kind(bytes) {
        Some(Kind::Thin { wide, .. }) => wide,
        Some(Kind::Fat { .. }) => return Some("A universal image was not opened to read a symbol.\n".into()),
        None => return None,
    };
    match first_hit(bytes, &[0x2]) {
        Err("fat") => Some("A universal image was not opened to read a symbol.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the symbol-table command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => {
            if size < 24 {
                return Some("The symbol-table command is shorter than its ranges. The symbol was not resolved.\n".into());
            }
            let Some(symoff) = words.u32(at + 8) else {
                return Some("The symbol-table command is shorter than its ranges. The symbol was not resolved.\n".into());
            };
            let Some(nsyms) = words.u32(at + 12) else {
                return Some("The symbol-table command is shorter than its ranges. The symbol was not resolved.\n".into());
            };
            if nsyms == 0 {
                return Some("No Mach-O symbol was declared. The symbol was not resolved.\n".into());
            }
            let need = if wide { 16 } else { 12 };
            let start = symoff as usize;
            if symoff == 0 || start.saturating_add(need) > bytes.len() {
                return Some("The Mach-O symbol record is outside the captured bytes. The symbol was not resolved.\n".into());
            }
            let Some(index) = words.u32(start) else {
                return Some("The Mach-O symbol record is outside the captured bytes. The symbol was not resolved.\n".into());
            };
            let Some(kind_byte) = words.bytes.get(start + 4).copied() else {
                return Some("The Mach-O symbol record is outside the captured bytes. The symbol was not resolved.\n".into());
            };
            let Some(section) = words.bytes.get(start + 5).copied() else {
                return Some("The Mach-O symbol record is outside the captured bytes. The symbol was not resolved.\n".into());
            };
            let Some(desc_raw) = words.bytes.get(start + 6..start + 8) else {
                return Some("The Mach-O symbol record is outside the captured bytes. The symbol was not resolved.\n".into());
            };
            let desc = if words.little { u16::from_le_bytes([desc_raw[0], desc_raw[1]]) } else { u16::from_be_bytes([desc_raw[0], desc_raw[1]]) };
            let value = if wide { words.u64(start + 8) } else { words.u32(start + 8).map(u64::from) };
            match value {
                Some(value) => Some(super::mach_nlist::mach_nlist(index, kind_byte, section, desc, value)),
                None => Some("The Mach-O symbol record is outside the captured bytes. The symbol was not resolved.\n".into()),
            }
        }
    }
}

pub(crate) fn sym_name_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x2]) {
        Err("fat") => Some("A universal image was not opened to read a symbol name.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the symbol-table command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => {
            if size < 24 {
                return Some("The symbol-table command is shorter than its ranges. The symbol was not called.\n".into());
            }
            let Some(symoff) = words.u32(at + 8) else {
                return Some("The symbol-table command is shorter than its ranges. The symbol was not called.\n".into());
            };
            let Some(nsyms) = words.u32(at + 12) else {
                return Some("The symbol-table command is shorter than its ranges. The symbol was not called.\n".into());
            };
            let Some(stroff) = words.u32(at + 16) else {
                return Some("The symbol-table command is shorter than its ranges. The symbol was not called.\n".into());
            };
            let Some(strsize) = words.u32(at + 20) else {
                return Some("The symbol-table command is shorter than its ranges. The symbol was not called.\n".into());
            };
            if nsyms == 0 {
                return Some("No Mach-O symbol was declared. The symbol was not called.\n".into());
            }
            let start = symoff as usize;
            if symoff == 0 || start.saturating_add(4) > bytes.len() {
                return Some("The Mach-O symbol record is outside the captured bytes. The symbol was not called.\n".into());
            }
            let Some(index) = words.u32(start) else {
                return Some("The Mach-O symbol record is outside the captured bytes. The symbol was not called.\n".into());
            };
            if index == 0 {
                return Some(super::mach_sym_name::mach_sym_name(""));
            }
            let name_at = (stroff as usize).saturating_add(index as usize);
            if (index as usize) >= strsize as usize || name_at >= bytes.len() {
                return Some("The Mach-O symbol name is outside the captured bytes. The symbol was not called.\n".into());
            }
            let room = (strsize as usize) - index as usize;
            let take = room.min(128);
            let raw = words.bytes.get(name_at..name_at.saturating_add(take).min(bytes.len())).unwrap_or(&[]);
            let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
            let name = String::from_utf8_lossy(&raw[..end]);
            Some(super::mach_sym_name::mach_sym_name(&name))
        }
    }
}

fn linkedit_pair(bytes: &[u8], cmd: u32, fat_note: &str, truncated_note: &str, short_note: &str) -> Option<Result<(u32, u32), String>> {
    match first_hit(bytes, &[cmd]) {
        Err("fat") => Some(Err(fat_note.into())),
        Err("truncated") => Some(Err(truncated_note.into())),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 16 {
            Err(short_note.into())
        } else {
            match (words.u32(at + 8), words.u32(at + 12)) {
                (Some(offset), Some(span)) => Ok((offset, span)),
                _ => Err(short_note.into()),
            }
        }),
    }
}

pub(crate) fn fixup_text(bytes: &[u8]) -> Option<String> {
    match linkedit_pair(bytes, 0x34, "A universal image was not opened to read chained fixups.\n", "The Mach-O command list continues past the examined prefix, so the chained-fixup command was not examined.\n", "The chained-fixup command is shorter than its range.\n")? {
        Err(text) => Some(text),
        Ok((offset, size)) => Some(super::mach_fixup::mach_fixup(offset, size)),
    }
}

pub(crate) fn export_trie_text(bytes: &[u8]) -> Option<String> {
    match linkedit_pair(bytes, 0x33, "A universal image was not opened to read the export trie.\n", "The Mach-O command list continues past the examined prefix, so the export-trie command was not examined.\n", "The export-trie command is shorter than its range.\n")? {
        Err(text) => Some(text),
        Ok((offset, size)) => Some(super::mach_export_trie::mach_export_trie(offset, size)),
    }
}

pub(crate) fn uuid_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x1b]) {
        Err("fat") => Some("A universal image was not opened to read the uuid.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the uuid command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 24 {
            "The uuid command is shorter than 16 bytes.\n".into()
        } else {
            match words.bytes.get(at + 8..at + 24) {
                Some(uuid) => super::mach_uuid::mach_uuid(uuid),
                None => "The uuid command is shorter than 16 bytes.\n".into(),
            }
        }),
    }
}

pub(crate) fn rpath_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x1c]) {
        Err("fat") => Some("A universal image was not opened to read the run path.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the run-path command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 12 {
            "The run-path command is shorter than its path offset.\n".into()
        } else {
            match words.u32(at + 8) {
                Some(name_off) => {
                    let name_at = at.saturating_add(name_off as usize);
                    let end = at.saturating_add(size).min(bytes.len());
                    if (name_off as usize) < 12 || name_at >= end {
                        "The run-path command does not contain its path.\n".into()
                    } else {
                        super::mach_rpath::mach_rpath(&words.text(name_at, end - name_at))
                    }
                }
                None => "The run-path command is shorter than its path offset.\n".into(),
            }
        }),
    }
}

pub(crate) fn main_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x28]) {
        Err("fat") => Some("A universal image was not opened to read the entry offset.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the entry command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 24 {
            "The entry command is shorter than its offset.\n".into()
        } else {
            match (words.u64(at + 8), words.u64(at + 16)) {
                (Some(entry), Some(stack)) => super::mach_main::mach_main(entry, stack),
                _ => "The entry command is shorter than its offset.\n".into(),
            }
        }),
    }
}

pub(crate) fn dylinker_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0xe, 0xf]) {
        Err("fat") => Some("A universal image was not opened to read the dynamic linker.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the dynamic-linker command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 12 {
            "The dynamic-linker command is shorter than its path offset.\n".into()
        } else {
            match words.u32(at + 8) {
                Some(name_off) => {
                    let name_at = at.saturating_add(name_off as usize);
                    let end = at.saturating_add(size).min(bytes.len());
                    if (name_off as usize) < 12 || name_at >= end {
                        "The dynamic-linker command does not contain its path.\n".into()
                    } else {
                        super::mach_dylinker::mach_dylinker(&words.text(name_at, end - name_at))
                    }
                }
                None => "The dynamic-linker command is shorter than its path offset.\n".into(),
            }
        }),
    }
}

pub(crate) fn env_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x27]) {
        Err("fat") => Some("A universal image was not opened to read an environment variable.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the environment command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 12 {
            "The environment command is shorter than its name offset.\n".into()
        } else {
            match words.u32(at + 8) {
                Some(name_off) => {
                    let name_at = at.saturating_add(name_off as usize);
                    let end = at.saturating_add(size).min(bytes.len());
                    if (name_off as usize) < 12 || name_at >= end {
                        "The environment command does not contain its name.\n".into()
                    } else {
                        super::mach_env::mach_env(&words.text(name_at, end - name_at))
                    }
                }
                None => "The environment command is shorter than its name offset.\n".into(),
            }
        }),
    }
}

pub(crate) fn build_version_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x32]) {
        Err("fat") => Some("A universal image was not opened to read the build version.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the build-version command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 24 {
            "The build-version command is shorter than its versions.\n".into()
        } else {
            match (words.u32(at + 8), words.u32(at + 12), words.u32(at + 16), words.u32(at + 20)) {
                (Some(platform), Some(minimum), Some(sdk), Some(tools)) => super::mach_build::mach_build(platform, minimum, sdk, tools),
                _ => "The build-version command is shorter than its versions.\n".into(),
            }
        }),
    }
}

pub(crate) fn code_signature_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x1d]) {
        Err("fat") => Some("A universal image was not opened to read the code signature.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the code-signature command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 16 {
            "The code-signature command is shorter than its link-edit range.\n".into()
        } else {
            match (words.u32(at + 8), words.u32(at + 12)) {
                (Some(offset), Some(span)) => {
                    let start = offset as usize;
                    let end = start.saturating_add(span as usize).min(bytes.len());
                    if start >= bytes.len() {
                        "The code-signature blob is outside the captured bytes.\n".into()
                    } else {
                        super::code_signature::code_signature(&bytes[start..end])
                    }
                }
                _ => "The code-signature command is shorter than its link-edit range.\n".into(),
            }
        }),
    }
}

pub(crate) fn linker_option_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x2d]) {
        Err("fat") => Some("A universal image was not opened to read linker options.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the linker-option command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((_, at, size))) => {
            let end = at.saturating_add(size).min(bytes.len());
            let payload = if at + 8 <= end { &bytes[at + 8..end] } else { &[] };
            Some(super::linker_option::linker_option(payload))
        }
    }
}

pub(crate) fn version_min_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x24, 0x25, 0x2f, 0x30]) {
        Err("fat") => Some("A universal image was not opened to read the minimum version.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the minimum-version command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 16 {
            "The minimum-version command is shorter than its versions.\n".into()
        } else {
            match (words.u32(at), words.u32(at + 8), words.u32(at + 12)) {
                (Some(cmd), Some(minimum), Some(sdk)) => {
                    let platform = match cmd & 0x7fff_ffff {
                        0x24 => "macOS",
                        0x25 => "iPhoneOS",
                        0x2f => "tvOS",
                        _ => "watchOS",
                    };
                    super::version_min::version_min(platform, minimum, sdk)
                }
                _ => "The minimum-version command is shorter than its versions.\n".into(),
            }
        }),
    }
}

pub(crate) fn indirect_symbol_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0xb]) {
        Err("fat") => Some("A universal image was not opened to read indirect symbols.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the indirect symbol table was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 64 {
            "The dynamic symbol table command is shorter than its indirect table.\n".into()
        } else {
            match (words.u32(at + 56), words.u32(at + 60)) {
                (Some(offset), Some(count)) => {
                    let start = offset as usize;
                    let bytes_needed = (count as usize).saturating_mul(4).min(32 * 4);
                    let end = start.saturating_add(bytes_needed).min(bytes.len());
                    if start >= bytes.len() {
                        "The indirect symbol table is outside the captured bytes.\n".into()
                    } else {
                        super::indirect_symbols::indirect_symbols(&bytes[start..end])
                    }
                }
                _ => "The dynamic symbol table command is shorter than its indirect table.\n".into(),
            }
        }),
    }
}

pub(crate) fn twolevel_hint_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x16]) {
        Err("fat") => Some("A universal image was not opened to read two-level hints.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the two-level hint command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 16 {
            "The two-level hint command is shorter than its table range.\n".into()
        } else {
            match (words.u32(at + 8), words.u32(at + 12)) {
                (Some(offset), Some(count)) => {
                    let start = offset as usize;
                    let end = start.saturating_add((count as usize).saturating_mul(4).min(32 * 4)).min(bytes.len());
                    if start >= bytes.len() {
                        "The two-level hint table is outside the captured bytes.\n".into()
                    } else {
                        super::twolevel_hints::twolevel_hints(&bytes[start..end])
                    }
                }
                _ => "The two-level hint command is shorter than its table range.\n".into(),
            }
        }),
    }
}

pub(crate) fn routines_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0x11, 0x1a]) {
        Err("fat") => Some("A universal image was not opened to read the routine initializer.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the routine command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => {
            let wide = words.u32(at).unwrap_or(0) & 0x7fff_ffff == 0x1a;
            let need = if wide { 24 } else { 16 };
            Some(if size < need {
                "The routine command is shorter than its initializer.\n".into()
            } else if wide {
                match (words.u64(at + 8), words.u64(at + 16)) {
                    (Some(address), Some(module)) => super::routines::routines(address, module, true),
                    _ => "The routine command is shorter than its initializer.\n".into(),
                }
            } else {
                match (words.u32(at + 8), words.u32(at + 12)) {
                    (Some(address), Some(module)) => super::routines::routines(u64::from(address), u64::from(module), false),
                    _ => "The routine command is shorter than its initializer.\n".into(),
                }
            })
        }
    }
}

pub(crate) fn dylib_text(bytes: &[u8]) -> Option<String> {
    match first_hit(bytes, &[0xc, 0xd, 0x18, 0x1f, 0x20]) {
        Err("fat") => Some("A universal image was not opened to read a library version.\n".into()),
        Err("truncated") => Some("The Mach-O command list continues past the examined prefix, so the library command was not examined.\n".into()),
        Err(_) => None,
        Ok(None) => None,
        Ok(Some((words, at, size))) => Some(if size < 24 {
            "The library command is shorter than its versions.\n".into()
        } else {
            match (words.u32(at + 8), words.u32(at + 16), words.u32(at + 20)) {
                (Some(name_off), Some(current), Some(compatibility)) => {
                    let name_at = at.saturating_add(name_off as usize);
                    let name = if name_at < bytes.len() { words.text(name_at, bytes.len() - name_at) } else { String::new() };
                    super::dylib_version::dylib_version(&name, current, compatibility)
                }
                _ => "The library command is shorter than its versions.\n".into(),
            }
        }),
    }
}

pub(crate) fn fat_slice_text(bytes: &[u8]) -> Option<String> {
    match kind(bytes)? {
        Kind::Thin { .. } => Some("A thin Mach-O image has no universal slice list.\n".into()),
        Kind::Fat { little, wide } => {
            if wide {
                return Some("A 64-bit universal slice was not decoded.\n".into());
            }
            let words = Words { bytes, little };
            let count = words.u32(4)?;
            if count == 0 {
                return Some("The universal image declares no slices.\n".into());
            }
            let (cpu, subtype, offset, size) = (words.u32(8)?, words.u32(12)?, words.u32(16)?, words.u32(20)?);
            Some(super::fat_arch::fat_arch(count, cpu, subtype, offset, size))
        }
    }
}

pub(crate) fn header_flags_text(bytes: &[u8]) -> Option<String> {
    match kind(bytes)? {
        Kind::Fat { .. } => Some("A universal image was not opened to read Mach-O header flags.\n".into()),
        Kind::Thin { little, .. } => {
            let words = Words { bytes, little };
            Some(super::mach_flags::mach_flags(words.u32(24)?))
        }
    }
}

pub(crate) fn file_type_text(bytes: &[u8]) -> Option<String> {
    match kind(bytes)? {
        Kind::Fat { .. } => Some("A universal image was not opened to read the Mach-O file type.\n".into()),
        Kind::Thin { little, .. } => {
            let words = Words { bytes, little };
            Some(super::mach_filetype::mach_filetype(words.u32(12)?))
        }
    }
}

pub(crate) fn cpu_text(bytes: &[u8]) -> Option<String> {
    match kind(bytes)? {
        Kind::Fat { .. } => Some("A universal image was not opened to read the Mach-O CPU type.\n".into()),
        Kind::Thin { little, .. } => {
            let words = Words { bytes, little };
            Some(super::mach_cpu::mach_cpu(words.u32(4)?))
        }
    }
}

pub(crate) fn command_count_text(bytes: &[u8]) -> Option<String> {
    match kind(bytes)? {
        Kind::Fat { .. } => Some("A universal image was not opened to read the Mach-O command count.\n".into()),
        Kind::Thin { little, .. } => {
            let words = Words { bytes, little };
            Some(super::mach_commands::mach_commands(words.u32(16)?, words.u32(20)?))
        }
    }
}

pub(crate) fn subtype_text(bytes: &[u8]) -> Option<String> {
    match kind(bytes)? {
        Kind::Fat { .. } => Some("A universal image was not opened to read the Mach-O CPU subtype.\n".into()),
        Kind::Thin { little, .. } => {
            let words = Words { bytes, little };
            Some(super::mach_subtype::mach_subtype(words.u32(8)?))
        }
    }
}

pub(crate) fn reserved_text(bytes: &[u8]) -> Option<String> {
    match kind(bytes)? {
        Kind::Fat { .. } => Some("A universal image was not opened to read the Mach-O reserved field.\n".into()),
        Kind::Thin { little, wide } => {
            if !wide {
                return Some("A 32-bit Mach-O header has no reserved field.\n".into());
            }
            let words = Words { bytes, little };
            Some(super::mach_reserved::mach_reserved(words.u32(28)?))
        }
    }
}

pub(crate) fn magic_text(bytes: &[u8]) -> Option<String> {
    let little = match kind(bytes)? {
        Kind::Thin { little, .. } | Kind::Fat { little, .. } => little,
    };
    let words = Words { bytes, little };
    Some(super::mach_magic::mach_magic(words.u32(0)?))
}

fn command_line(words: &Words, at: usize, cmd: u32, size: usize) -> String {
    let base = cmd & 0x7fff_ffff;
    let required = if cmd & 0x8000_0000 != 0 { "; the dynamic linker requires this command" } else { "" };
    let mut line = format!("command {at:#x} {} ({base:#x}) size {size}{required}", command_name(cmd));
    match base {
        0x1 | 0x19 => {
            let wide = base == 0x19;
            let header = if wide { 72 } else { 56 };
            if size < header {
                line.push_str("\n  command is shorter than a segment header");
            } else {
            let name = words.text(at + 8, 16);
            let (vmaddr, vmsize, fileoff, filesize, prot_at, sect_at, sect_size) = if wide {
                (
                    words.u64(at + 24).unwrap_or(0),
                    words.u64(at + 32).unwrap_or(0),
                    words.u64(at + 40).unwrap_or(0),
                    words.u64(at + 48).unwrap_or(0),
                    at + 56,
                    at + 72,
                    80,
                )
            } else {
                (
                    words.u32(at + 24).unwrap_or(0) as u64,
                    words.u32(at + 28).unwrap_or(0) as u64,
                    words.u32(at + 32).unwrap_or(0) as u64,
                    words.u32(at + 36).unwrap_or(0) as u64,
                    at + 40,
                    at + 56,
                    68,
                )
            };
            let maxprot = words.u32(prot_at).unwrap_or(0);
            let initprot = words.u32(prot_at + 4).unwrap_or(0);
            let nsects = words.u32(prot_at + 8).unwrap_or(0);
            let flags = words.u32(prot_at + 12).unwrap_or(0);
            line.push_str(&format!(
                "\n  segment {name} vm {vmaddr:#x}+{vmsize:#x} file {fileoff:#x}+{filesize:#x} max {} init {} flags {flags:#x} sections {nsects}",
                prot_names(maxprot),
                prot_names(initprot)
            ));
            let mut sect = sect_at;
            for index in 0..nsects {
                if sect + sect_size > at + size {
                    line.push_str(&format!("\n  section {index} does not fit in the command"));
                    break;
                }
                let sectname = words.text(sect, 16);
                let segname = words.text(sect + 16, 16);
                let (addr, span, offset, flags) = if wide {
                    (
                        words.u64(sect + 32).unwrap_or(0),
                        words.u64(sect + 40).unwrap_or(0),
                        words.u32(sect + 48).unwrap_or(0),
                        words.u32(sect + 64).unwrap_or(0),
                    )
                } else {
                    (
                        words.u32(sect + 32).unwrap_or(0) as u64,
                        words.u32(sect + 36).unwrap_or(0) as u64,
                        words.u32(sect + 40).unwrap_or(0),
                        words.u32(sect + 56).unwrap_or(0),
                    )
                };
                line.push_str(&format!(
                    "\n  section {sectname} in {segname} address {addr:#x} size {span:#x} file {offset:#x} {}",
                    section_flags(flags)
                ));
                sect += sect_size;
            }
            }
        }
        0xc | 0xd | 0xe | 0xf | 0x10 | 0x18 | 0x1c | 0x1f | 0x20 | 0x23 | 0x27 => {
            if let Some(offset) = words.u32(at + 8) {
                let start = at + offset as usize;
                if offset >= 8 && start < at + size {
                    let end = bytes_end(words.bytes, start, at + size);
                    let name = String::from_utf8_lossy(&words.bytes[start..end]);
                    line.push_str(&format!("\n  path {name}"));
                }
            }
        }
        0x1b if size >= 24 => {
            let uuid = &words.bytes[at + 8..at + 24];
            line.push_str(&format!("\n  uuid {}", hex(uuid)));
        }
        0x28 if size >= 24 => {
            if let (Some(entry), Some(stack)) = (words.u64(at + 8), words.u64(at + 16)) {
                line.push_str(&format!("\n  entry file offset {entry:#x}; stack {stack:#x}"));
            }
        }
        0x1d | 0x1e | 0x26 | 0x29 | 0x2b | 0x2e | 0x33 | 0x34 if size >= 16 => {
            if let (Some(offset), Some(span)) = (words.u32(at + 8), words.u32(at + 12)) {
                line.push_str(&format!("\n  link-edit data file {offset:#x} size {span:#x}"));
            }
        }
        0x32 if size >= 24 => {
            if let (Some(platform), Some(min), Some(sdk)) = (words.u32(at + 8), words.u32(at + 12), words.u32(at + 16)) {
                line.push_str(&format!("\n  platform {platform} minimum {} sdk {}", packed_version(min), packed_version(sdk)));
            }
        }
        _ => {}
    }
    line.push('\n');
    line
}

fn fat(bytes: &[u8], little: bool, wide: bool) -> String {
    let words = Words { bytes, little };
    let Some(count) = words.u32(4) else {
        return "Universal image header is shorter than its count.\n".into();
    };
    let stride = if wide { 32 } else { 20 };
    let mut out = format!(
        "Universal Mach-O image, {}-endian, {} architectures, {}-byte records.\n",
        if little { "little" } else { "big" },
        count,
        stride
    );
    for index in 0..count {
        let at = 8 + index as usize * stride;
        if at + stride > bytes.len() {
            out.push_str(&format!("Architecture {index} continues past the examined prefix.\n"));
            break;
        }
        let cpu = words.u32(at).unwrap_or(0);
        let subtype = words.u32(at + 4).unwrap_or(0);
        let (offset, size) = if wide {
            (words.u64(at + 8).unwrap_or(0), words.u64(at + 16).unwrap_or(0))
        } else {
            (words.u32(at + 8).unwrap_or(0) as u64, words.u32(at + 12).unwrap_or(0) as u64)
        };
        let align = if wide { words.u32(at + 24).unwrap_or(0) } else { words.u32(at + 16).unwrap_or(0) };
        out.push_str(&format!(
            "architecture {index}: cpu {} ({cpu:#x}); subtype {subtype:#x}; file {offset:#x}+{size:#x}; align 2^{align}.\n",
            cpu_name(cpu)
        ));
        let end = offset.saturating_add(size);
        if offset > usize::MAX as u64 || end > bytes.len() as u64 {
            out.push_str("  slice is outside the examined prefix.\n");
            continue;
        }
        let slice = &bytes[offset as usize..end as usize];
        if recognized(slice) {
            out.push_str(&thin_or_note(slice, offset as usize));
        } else {
            out.push_str("  slice does not start with a Mach-O magic.\n");
        }
    }
    out
}

fn thin_or_note(bytes: &[u8], origin: usize) -> String {
    match kind(bytes) {
        Some(Kind::Thin { little, wide }) => thin(bytes, little, wide, origin),
        _ => "  nested image is not a thin Mach-O header.\n".into(),
    }
}

fn bytes_end(bytes: &[u8], start: usize, limit: usize) -> usize {
    let limit = limit.min(bytes.len());
    bytes[start..limit].iter().position(|byte| *byte == 0).map(|at| start + at).unwrap_or(limit)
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

fn cpu_name(cpu: u32) -> &'static str {
    match cpu {
        7 => "x86",
        0x0100_0007 => "x86-64",
        12 => "Arm",
        0x0100_000c => "Arm64",
        0x0200_000c => "Arm64_32",
        18 => "PowerPC",
        0x0100_0012 => "PowerPC64",
        _ => "unclassified cpu",
    }
}

fn subtype_name(cpu: u32, subtype: u32) -> &'static str {
    let value = subtype & 0x00ff_ffff;
    match (cpu, value) {
        (0x0100_0007, 3) | (7, 3) => "all",
        (0x0100_000c, 0) => "all",
        (0x0100_000c, 1) => "v8",
        (0x0100_000c, 2) => "e",
        _ => "unclassified subtype",
    }
}

fn file_type(value: u32) -> &'static str {
    match value {
        1 => "object",
        2 => "execute",
        3 => "fixed virtual-memory library",
        4 => "core",
        5 => "preload",
        6 => "dynamic library",
        7 => "dynamic linker",
        8 => "bundle",
        9 => "dynamic library stub",
        10 => "debug symbols",
        11 => "kernel extension bundle",
        12 => "file set",
        _ => "unclassified file type",
    }
}

fn flag_names(flags: u32) -> String {
    const BITS: &[(u32, &str)] = &[
        (0x1, "no undefined symbols"),
        (0x2, "incremental link"),
        (0x4, "dynamic link"),
        (0x8, "bind at load"),
        (0x10, "prebound"),
        (0x20, "split segments"),
        (0x40, "lazy init"),
        (0x80, "two-level namespace"),
        (0x100, "force flat"),
        (0x200, "no multiple definitions"),
        (0x400, "no fixed prebinding"),
        (0x800, "prebindable"),
        (0x1000, "all modules bound"),
        (0x2000, "subsections via symbols"),
        (0x4000, "canonical"),
        (0x8000, "weak defines"),
        (0x10000, "binds to weak"),
        (0x20000, "allow stack execution"),
        (0x40000, "root safe"),
        (0x80000, "setuid safe"),
        (0x100000, "no reexported libraries"),
        (0x200000, "position independent"),
        (0x400000, "dead-strippable library"),
        (0x800000, "thread-local descriptors"),
        (0x1000000, "no heap execution"),
        (0x0200_0000, "application-extension safe"),
        (0x0400_0000, "symbol table out of sync with dynamic info"),
        (0x0800_0000, "simulator support"),
        (0x8000_0000, "library in shared cache"),
    ];
    let mut names = Vec::new();
    let mut seen = 0u32;
    for (bit, name) in BITS {
        if flags & bit != 0 {
            names.push(*name);
            seen |= bit;
        }
    }
    let rest = flags & !seen;
    if rest != 0 {
        names.push("unclassified flag bits remain");
    }
    if names.is_empty() { "none".into() } else { names.join(", ") }
}

fn prot_names(value: u32) -> String {
    let mut names = Vec::new();
    if value & 1 != 0 { names.push("read"); }
    if value & 2 != 0 { names.push("write"); }
    if value & 4 != 0 { names.push("execute"); }
    if value & !7 != 0 { names.push("unclassified"); }
    if names.is_empty() { "none".into() } else { names.join("|") }
}

fn section_flags(flags: u32) -> String {
    let kind = match flags & 0xff {
        0 => "regular",
        1 => "zero-fill",
        2 => "c strings",
        3 => "4-byte literals",
        4 => "8-byte literals",
        5 => "literal pointers",
        6 => "non-lazy symbol pointers",
        7 => "lazy symbol pointers",
        8 => "symbol stubs",
        9 => "module init",
        10 => "module term",
        11 => "coalesced",
        12 => "zero-fill 16-byte",
        13 => "interposing",
        14 => "16-byte literals",
        15 => "dtrace",
        _ => "unclassified section type",
    };
    let mut extra = Vec::new();
    if flags & 0x8000_0000 != 0 { extra.push("pure instructions"); }
    if flags & 0x400 != 0 { extra.push("some instructions"); }
    if flags & 0x200 != 0 { extra.push("external relocations"); }
    if flags & 0x100 != 0 { extra.push("local relocations"); }
    if extra.is_empty() { kind.into() } else { format!("{kind}; {}", extra.join(", ")) }
}

fn command_name(cmd: u32) -> &'static str {
    match cmd & 0x7fff_ffff {
        0x1 => "segment",
        0x2 => "symbol table",
        0xb => "dynamic symbol table",
        0xc => "load dynamic library",
        0xd => "identify dynamic library",
        0xe => "load dynamic linker",
        0xf => "identify dynamic linker",
        0x19 => "segment",
        0x1b => "uuid",
        0x1c => "run path",
        0x1d => "code signature",
        0x1e => "split segment info",
        0x1f => "reexport dynamic library",
        0x20 => "lazy load dynamic library",
        0x21 => "encryption info",
        0x22 => "dynamic linker info",
        0x23 => "load upward dynamic library",
        0x24 => "minimum macOS version",
        0x25 => "minimum iPhone version",
        0x26 => "function starts",
        0x27 => "dynamic linker environment",
        0x28 => "entry point",
        0x29 => "data in code",
        0x2a => "source version",
        0x2b => "code-signing data",
        0x2c => "encryption info",
        0x2d => "linker option",
        0x2e => "linker optimization hint",
        0x2f => "minimum tvOS version",
        0x30 => "minimum watchOS version",
        0x31 => "note",
        0x32 => "build version",
        0x33 => "export trie",
        0x34 => "chained fixups",
        0x35 => "file-set entry",
        _ => "unclassified command",
    }
}

fn packed_version(value: u32) -> String {
    format!("{}.{}.{}", value >> 16, (value >> 8) & 0xff, value & 0xff)
}
