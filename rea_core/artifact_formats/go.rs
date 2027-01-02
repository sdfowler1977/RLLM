use super::*;
use crate::Json::{Arr, Bool, Null};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};

const MAGIC: &[u8; 14] = b"\xff Go buildinf:";
const MODULE_START: &[u8; 16] = b"0w\xaf\x0c\x92t\x08\x02A\xe1\xc1\x07\xe6\xd6\x18\xe6";
const MODULE_END: &[u8; 16] = b"\xf92C1\x86\x18 r\x00\x82B\x10A\x16\xd8\xf2";
const MAX_RETAINED_BYTES: usize = 64 * 1024 * 1024;
const MAX_RETAINED_RECORD: usize = 8 * 1024 * 1024;

struct RetainedEvidence {
    records: BTreeMap<String, Json>,
    order: Vec<String>,
    bytes: usize,
}

fn retained_evidence() -> &'static Mutex<RetainedEvidence> {
    static STORE: OnceLock<Mutex<RetainedEvidence>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(RetainedEvidence { records: BTreeMap::new(), order: Vec::new(), bytes: 0 }))
}

fn retain(id: &str, value: &Json, bytes: usize) -> bool {
    if bytes > MAX_RETAINED_RECORD { return false; }
    let mut store = retained_evidence().lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(previous) = store.records.remove(id) {
        store.bytes = store.bytes.saturating_sub(previous.string().len());
        store.order.retain(|value| value != id);
    }
    while store.bytes.saturating_add(bytes) > MAX_RETAINED_BYTES {
        if store.order.is_empty() { break; }
        let oldest = store.order.remove(0);
        if let Some(previous) = store.records.remove(&oldest) {
            store.bytes = store.bytes.saturating_sub(previous.string().len());
        }
    }
    if store.bytes.saturating_add(bytes) > MAX_RETAINED_BYTES { return false; }
    store.records.insert(id.to_string(), value.clone());
    store.order.push(id.to_string());
    store.bytes = store.bytes.saturating_add(bytes);
    true
}

pub fn retained_evidence_by_id(id: &str) -> Result<Json, String> {
    retained_evidence().lock().unwrap_or_else(|poison| poison.into_inner())
        .records.get(id).cloned().ok_or_else(|| format!("retained Go Evidence {id} is not present in this process"))
}

#[derive(Clone)]
struct Region { address: u64, offset: usize, size: usize, read: bool, write: bool, execute: bool }

#[derive(Clone)]
struct Literal { offset: usize, bytes: Vec<u8>, first_header: usize, references: usize }

fn budget(args: &Json, name: &str, default: usize) -> Result<usize, String> {
    super::optional_number(args, name, default)
}

fn word(bytes: &[u8], at: usize, size: usize, little: bool) -> Option<u64> {
    let slice = bytes.get(at..at.checked_add(size)?)?;
    match size {
        4 => Some(if little { u32::from_le_bytes(slice.try_into().ok()?) } else { u32::from_be_bytes(slice.try_into().ok()?) } as u64),
        8 => Some(if little { u64::from_le_bytes(slice.try_into().ok()?) } else { u64::from_be_bytes(slice.try_into().ok()?) }),
        _ => None,
    }
}

fn map_address(regions: &[Region], address: u64, size: usize, want_readonly: bool) -> Option<usize> {
    if size == 0 { return None; }
    for region in regions {
        if !region.read || region.execute || (want_readonly && region.write) { continue; }
        let Some(delta) = address.checked_sub(region.address) else { continue };
        if delta <= region.size as u64 && size <= region.size.saturating_sub(delta as usize) {
            return region.offset.checked_add(delta as usize);
        }
    }
    None
}

fn regions(bytes: &[u8], layout: &super::ImageLayout) -> Vec<Region> {
    match layout.format {
        "elf" => elf_regions(bytes, layout),
        "pe" => pe_regions(bytes),
        "macho" => macho_regions(bytes, layout),
        _ => Vec::new(),
    }
}

fn elf_regions(bytes: &[u8], layout: &super::ImageLayout) -> Vec<Region> {
    let little = layout.byte_order == "little";
    let wide = layout.bits == 64;
    let (Some(offset), Some(entry), Some(count)) = (if wide { super::read_u64(bytes, 32, little) } else { super::read_u32(bytes, 28, little).map(u64::from) },
        super::read_u16(bytes, if wide { 54 } else { 42 }, little).map(usize::from),
        super::read_u16(bytes, if wide { 56 } else { 44 }, little).map(usize::from)) else { return Vec::new() };
    if entry < if wide { 56 } else { 32 } || count > 65536 { return Vec::new(); }
    let mut result = Vec::new();
    for index in 0..count {
        let Some(at) = usize::try_from(offset).ok().and_then(|base| base.checked_add(index.checked_mul(entry)?)) else { break };
        if super::read_u32(bytes, at, little) != Some(1) { continue; }
        let (file, address, size, flags) = if wide {
            (super::read_u64(bytes, at + 8, little), super::read_u64(bytes, at + 16, little), super::read_u64(bytes, at + 32, little), super::read_u32(bytes, at + 4, little))
        } else {
            (super::read_u32(bytes, at + 4, little).map(u64::from), super::read_u32(bytes, at + 8, little).map(u64::from), super::read_u32(bytes, at + 16, little).map(u64::from), super::read_u32(bytes, at + 24, little))
        };
        let (Some(file), Some(address), Some(size), Some(flags)) = (file, address, size, flags) else { continue };
        let (Ok(file), Ok(size)) = (usize::try_from(file), usize::try_from(size)) else { continue };
        if file.checked_add(size).map(|end| end <= bytes.len()) != Some(true) { continue; }
        result.push(Region { address, offset: file, size, read: flags & 4 != 0, write: flags & 2 != 0, execute: flags & 1 != 0 });
    }
    result
}

fn pe_regions(bytes: &[u8]) -> Vec<Region> {
    let Some(pe) = super::read_u32(bytes, 0x3c, true).map(|value| value as usize) else { return Vec::new() };
    if bytes.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0") { return Vec::new(); }
    let (Some(section_count), Some(optional_size)) = (super::read_u16(bytes, pe + 6, true).map(usize::from), super::read_u16(bytes, pe + 20, true).map(usize::from)) else { return Vec::new() };
    let optional = pe.saturating_add(24);
    let Some(magic) = super::read_u16(bytes, optional, true) else { return Vec::new() };
    let image_base = if magic == 0x10b { super::read_u32(bytes, optional + 28, true).map(u64::from) }
        else if magic == 0x20b { super::read_u64(bytes, optional + 24, true) } else { None };
    let Some(image_base) = image_base else { return Vec::new() };
    let table = optional.saturating_add(optional_size);
    let mut result = Vec::new();
    for index in 0..section_count.min(65536) {
        let Some(at) = table.checked_add(index.saturating_mul(40)) else { break };
        let (Some(virtual_size), Some(virtual_address), Some(raw_size), Some(raw_offset), Some(flags)) = (
            super::read_u32(bytes, at + 8, true), super::read_u32(bytes, at + 12, true), super::read_u32(bytes, at + 16, true),
            super::read_u32(bytes, at + 20, true), super::read_u32(bytes, at + 36, true)) else { continue };
        let size = raw_size as usize;
        let offset = raw_offset as usize;
        if offset.checked_add(size).map(|end| end <= bytes.len()) != Some(true) { continue; }
        result.push(Region { address: image_base.saturating_add(u64::from(virtual_address)), offset, size: size.min(virtual_size.max(raw_size) as usize),
            read: flags & 0x4000_0000 != 0, write: flags & 0x8000_0000 != 0, execute: flags & 0x2000_0000 != 0 });
    }
    result
}

fn macho_regions(bytes: &[u8], layout: &super::ImageLayout) -> Vec<Region> {
    let little = layout.byte_order == "little";
    let wide = layout.bits == 64;
    let header = if wide { 32 } else { 28 };
    let (Some(count), Some(command_bytes)) = (super::read_u32(bytes, 16, little).map(|value| value as usize), super::read_u32(bytes, 20, little).map(|value| value as usize)) else { return Vec::new() };
    let mut cursor: usize = header;
    let command_end = cursor.saturating_add(command_bytes).min(bytes.len());
    let mut result = Vec::new();
    for _ in 0..count.min(65536) {
        let (Some(command), Some(size)) = (super::read_u32(bytes, cursor, little), super::read_u32(bytes, cursor + 4, little).map(|value| value as usize)) else { break };
        if size < 8 || cursor.checked_add(size).map(|end| end <= command_end) != Some(true) { break; }
        if (wide && command == 0x19) || (!wide && command == 1) {
            let (vm, file, file_size, protection) = if wide {
                (super::read_u64(bytes, cursor + 24, little), super::read_u64(bytes, cursor + 40, little), super::read_u64(bytes, cursor + 48, little), super::read_u32(bytes, cursor + 60, little))
            } else {
                (super::read_u32(bytes, cursor + 24, little).map(u64::from), super::read_u32(bytes, cursor + 32, little).map(u64::from), super::read_u32(bytes, cursor + 36, little).map(u64::from), super::read_u32(bytes, cursor + 44, little))
            };
            if let (Some(address), Some(file), Some(file_size), Some(protection)) = (vm, file, file_size, protection) {
                if let (Ok(offset), Ok(length)) = (usize::try_from(file), usize::try_from(file_size)) {
                    if offset.checked_add(length).map(|end| end <= bytes.len()) == Some(true) {
                        result.push(Region { address, offset, size: length, read: protection & 1 != 0, write: protection & 2 != 0, execute: protection & 4 != 0 });
                    }
                }
            }
        }
        cursor += size;
    }
    result
}

fn select_image<'a>(bytes: &'a [u8], requested: Option<&str>) -> Result<(&'a [u8], usize, Option<Json>, Vec<String>), String> {
    let fat = match bytes.get(..4) {
        Some([0xca, 0xfe, 0xba, 0xbe]) => Some((false, false)),
        Some([0xbe, 0xba, 0xfe, 0xca]) => Some((true, false)),
        Some([0xca, 0xfe, 0xba, 0xbf]) => Some((false, true)),
        Some([0xbf, 0xba, 0xfe, 0xca]) => Some((true, true)),
        _ => None,
    };
    let Some((little, wide)) = fat else {
        if requested.is_some() { return Err("architecture selects a slice only in a universal Mach-O file".into()); }
        let _layout = super::image_layout(bytes)?;
        return Ok((bytes, 0, None, Vec::new()));
    };
    let count = super::read_u32(bytes, 4, little).ok_or("Truncated universal Mach-O header")? as usize;
    let entry_size = if wide { 32 } else { 20 };
    if count == 0 || count > 4096 { return Err("Malformed universal Mach-O slice table".into()); }
    let table_end = 8usize.checked_add(count.checked_mul(entry_size).ok_or("Universal Mach-O table overflow")?).ok_or("Universal Mach-O table overflow")?;
    if table_end > bytes.len() { return Err("Truncated universal Mach-O slice table".into()); }
    let mut candidates = Vec::new();
    let mut choices = Vec::new();
    for index in 0..count {
        let at = 8 + index * entry_size;
        let cpu = super::read_u32(bytes, at, little).ok_or("Truncated universal Mach-O CPU field")?;
        let subtype = super::read_u32(bytes, at + 4, little).ok_or("Truncated universal Mach-O subtype field")?;
        let (offset, length) = if wide {
            (super::read_u64(bytes, at + 8, little), super::read_u64(bytes, at + 16, little))
        } else {
            (super::read_u32(bytes, at + 8, little).map(u64::from), super::read_u32(bytes, at + 12, little).map(u64::from))
        };
        let (Some(offset), Some(length)) = (offset, length) else { return Err("Malformed universal Mach-O slice extent".into()) };
        let (Ok(offset), Ok(length)) = (usize::try_from(offset), usize::try_from(length)) else { return Err("Universal Mach-O slice extent is too large".into()) };
        let end = offset.checked_add(length).ok_or("Universal Mach-O slice extent overflow")?;
        if offset < table_end || end > bytes.len() || length == 0 { return Err("Universal Mach-O slice lies outside the container".into()); }
        let architecture = match (cpu, subtype & 0x00ff_ffff) {
            (7, _) => "x86", (0x0100_0007, _) => "x86_64", (12, _) => "arm", (0x0100_000c, 2) => "arm64e", (0x0100_000c, _) => "arm64", _ => "unknown",
        };
        let slice_layout = super::image_layout(&bytes[offset..end]).map_err(|error| format!("Invalid {architecture} Mach-O slice: {error}"))?;
        let expected_cpu = match slice_layout.architecture { "x86" => 7u32, "x86_64" => 0x0100_0007, "arm" => 12, "arm64" => 0x0100_000c, _ => cpu };
        if expected_cpu != cpu { return Err("Universal Mach-O slice CPU metadata disagrees with its image header".into()); }
        if requested == Some(architecture) || (requested == Some("arm64") && architecture == "arm64e") { candidates.push((architecture, offset, length, cpu, subtype)); }
        choices.push(architecture.to_string());
    }
    let Some(requested) = requested else { return Err(format!("Universal Mach-O contains {}; select architecture", choices.join(", "))) };
    if requested == "arm64" && candidates.iter().any(|candidate| candidate.0 == "arm64e") && candidates.iter().any(|candidate| candidate.0 == "arm64") {
        return Err("Universal Mach-O contains both arm64 and arm64e; select an exact architecture".into());
    }
    if candidates.len() != 1 { return Err(format!("Universal Mach-O contains {}; requested architecture {requested} is not uniquely available", choices.join(", "))); }
    let (arch, offset, length, cpu, subtype) = candidates[0];
    let slice = &bytes[offset..offset + length];
    let selection = super::object(vec![
        ("kind", super::text("macho-selected-image-v1")), ("container", super::text("fat")),
        ("offset", super::integer(offset)), ("byte_length", super::integer(length)),
        ("cpu_type", super::integer(cpu as usize)), ("cpu_subtype", super::integer(subtype as usize)),
        ("container_table_sha256", super::text(&super::sha256(&bytes[..table_end]))),
    ]);
    let limitations = vec![format!("Only the selected {arch} universal Mach-O slice at file offset {offset} was read.")];
    Ok((slice, offset, Some(selection), limitations))
}

fn find_build_header(bytes: &[u8], regions: &[Region], maximum_search: usize) -> Result<Option<usize>, String> {
    let mut spans: Vec<&Region> = regions.iter().filter(|region| region.read && !region.execute && region.size > 0).collect();
    spans.sort_by_key(|region| region.offset);
    let mut searched = 0usize;
    for region in spans {
        searched = searched.checked_add(region.size).ok_or("Go header search extent overflow")?;
        if searched > maximum_search {
            return Err(format!("Go build-info discovery exceeds max_header_search_bytes={maximum_search}"));
        }
        let Some(region_end) = region.offset.checked_add(region.size).filter(|end| *end <= bytes.len()) else { continue };
        let mut cursor = region.offset;
        while cursor.checked_add(MAGIC.len()).is_some_and(|last| last <= region_end) {
            let Some(relative) = bytes[cursor..region_end].windows(MAGIC.len()).position(|window| window == MAGIC) else { break };
            let found = cursor + relative;
            if ((region.address + (found - region.offset) as u64) & 15) == 0 {
                if found.checked_add(32).map(|header_end| header_end <= region_end) != Some(true) { return Err("Go build-info header is truncated".into()); }
                return Ok(Some(found));
            }
            cursor = found + 1;
        }
    }
    Ok(None)
}

fn pointer_string(bytes: &[u8], regions: &[Region], field: usize, width: usize, little: bool, maximum: usize, optional: bool) -> Result<(Vec<u8>, usize), String> {
    let pointer = word(bytes, field, width, little).ok_or("Truncated Go build-info pointer")?;
    if optional && pointer == 0 { return Ok((Vec::new(), field)); }
    let header = map_address(regions, pointer, width.saturating_mul(2), false).ok_or("Go build-info string header does not map to file-backed image data")?;
    let value_pointer = word(bytes, header, width, little).ok_or("Truncated Go string pointer")?;
    let length = word(bytes, header + width, width, little).ok_or("Truncated Go string length")?;
    let size = usize::try_from(length).map_err(|_| "Go build-info string length is unrepresentable")?;
    if size > maximum { return Err(format!("Go build-info strings exceed max_build_info_bytes={maximum}")); }
    if size == 0 && value_pointer == 0 { return Ok((Vec::new(), header)); }
    let offset = map_address(regions, value_pointer, size.max(1), false).ok_or("Go build-info string bytes do not map to file-backed image data")?;
    let range = bytes.get(offset..offset.checked_add(size).ok_or("Go string range overflow")?).ok_or("Go build-info string extends outside the file")?;
    Ok((range.to_vec(), offset))
}

fn module_body(bytes: &[u8]) -> Result<&[u8], String> {
    if bytes.is_empty() { return Ok(bytes); }
    if bytes.len() < 33 || bytes.get(..16) != Some(MODULE_START) || bytes.get(bytes.len() - 16..) != Some(MODULE_END) || bytes[bytes.len() - 17] != b'\n' {
        return Err("Go module string framing is malformed".into());
    }
    Ok(&bytes[16..bytes.len() - 16])
}

fn parse_module_bytes(raw: &[u8]) -> Json {
    if let Ok(text) = std::str::from_utf8(raw) {
        return super::parse_go_module(Some(text), raw);
    }
    let mut path = None;
    let mut main: Option<(String, String, Option<String>, Option<(String, String, Option<String>)>)> = None;
    let mut dependencies: Vec<(String, String, Option<String>, Option<(String, String, Option<String>)>)> = Vec::new();
    let mut settings = Vec::new();
    let mut unparsed = Vec::new();
    let mut invalid = Vec::new();
    let mut complete = true;
    for raw_line in raw.split(|byte| *byte == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() { continue; }
        let Ok(text_line) = std::str::from_utf8(line) else {
            invalid.push(super::base64(line)); complete = false; continue;
        };
        let fields: Vec<&str> = text_line.split('\t').collect();
        match fields.first().copied().unwrap_or("") {
            "path" if fields.len() >= 2 => path = Some(fields[1].to_string()),
            "mod" | "dep" if fields.len() >= 3 => {
                let checksum = fields.get(3).filter(|v| !v.is_empty()).map(|v| v.to_string());
                let record = (fields[1].to_string(), fields[2].to_string(), checksum, None);
                if fields[0] == "mod" { main = Some(record); } else { dependencies.push(record); }
            }
            "=>" if fields.len() >= 3 => {
                let replacement = (fields[1].to_string(), fields[2].to_string(), fields.get(3).filter(|v| !v.is_empty()).map(|v| v.to_string()));
                if let Some(previous) = dependencies.last_mut() { previous.3 = Some(replacement); }
                else if let Some(previous) = main.as_mut() { previous.3 = Some(replacement); }
                else { unparsed.push(text_line.to_string()); complete = false; }
            }
            "build" if fields.len() >= 2 => {
                if let Some((key, value)) = fields[1].split_once('=') { settings.push(super::object(vec![("key", super::text(key)), ("value", super::text(value))])); }
                else { unparsed.push(text_line.to_string()); complete = false; }
            }
            _ => { unparsed.push(text_line.to_string()); complete = false; }
        }
    }
    let module = |item: &(String, String, Option<String>, Option<(String, String, Option<String>)>)| super::object(vec![
        ("path", super::text(&item.0)), ("version", super::text(&item.1)), ("sum", super::optional_text(item.2.as_deref())),
        ("replacement", item.3.as_ref().map(|replacement| super::object(vec![
            ("path", super::text(&replacement.0)), ("version", super::text(&replacement.1)), ("sum", super::optional_text(replacement.2.as_deref())),
        ])).unwrap_or(Null)),
    ]);
    super::object(vec![
        ("path", super::optional_text(path.as_deref())), ("main", main.as_ref().map(module).unwrap_or(Null)),
        ("dependencies", Arr(dependencies.iter().map(module).collect())), ("settings", Arr(settings)),
        ("unparsed_lines", super::strings(unparsed)), ("unparsed_line_bytes_base64", super::strings(invalid)), ("complete", Bool(complete)),
    ])
}

fn json_usize(value: &Json, key: &str) -> Option<usize> {
    match value.get(key).ok()? {
        crate::Json::Num(text) => text.parse::<usize>().ok(),
        _ => None,
    }
}

fn location_offset(value: &Json, key: &str) -> Option<usize> {
    json_usize(value.get(key).ok()?, "offset")
}

fn parse_build_info(bytes: &[u8], regions: &[Region], layout: &super::ImageLayout, header: usize, maximum: usize) -> Result<Json, String> {
    let ptr_size = *bytes.get(header + 14).ok_or("Truncated Go build-info header")? as usize;
    let flags = *bytes.get(header + 15).ok_or("Truncated Go build-info flags")?;
    if flags & !3 != 0 { return Err("Go build-info flags contain unsupported format bits".into()); }
    let little = layout.byte_order == "little";
    if flags & 2 == 0 && (flags & 1 != 0) != !little { return Err("Go build-info byte order disagrees with its image".into()); }
    let (version, version_offset, module, module_offset, encoding) = if flags & 2 != 0 {
        if !matches!(ptr_size, 4 | 8) { return Err("Go build-info pointer width must be 4 or 8".into()); }
        if let Some(inline) = super::find_inline_go_build_info(bytes).filter(|info| json_usize(info, "header_offset") == Some(header)) {
            let version = super::base64_decode(inline.get("go_version_bytes_base64")?.text()?)?;
            let module = super::base64_decode(inline.get("module_bytes_base64")?.text()?)?;
            let version_at = location_offset(&inline, "version_location").ok_or("Go build-info version string is malformed or truncated")?;
            let module_at = location_offset(&inline, "module_location").ok_or("Go build-info module string is malformed or truncated")?;
            if version.len() > maximum { return Err(format!("Go build-info strings exceed max_build_info_bytes={maximum}")); }
            if version.len().saturating_add(module.len()) > maximum { return Err(format!("Go build-info strings exceed max_build_info_bytes={maximum}")); }
            if module_at.checked_add(module.len()).is_none_or(|end| end > bytes.len()) {
                return Err("Go build-info module string extends outside the image".into());
            }
            (version, version_at, module, module_at, "inline")
        } else {
            let (version, version_at, version_end) = super::read_go_string(bytes, header + 32).ok_or("Go build-info version string is malformed or truncated")?;
            if version.len() > maximum { return Err(format!("Go build-info strings exceed max_build_info_bytes={maximum}")); }
            let (module, module_at, module_end) = super::read_go_string(bytes, version_end).ok_or("Go build-info module string is malformed or truncated")?;
            if version.len().saturating_add(module.len()) > maximum { return Err(format!("Go build-info strings exceed max_build_info_bytes={maximum}")); }
            if module_end > bytes.len() { return Err("Go build-info module string extends outside the image".into()); }
            (version, version_at, module, module_at, "inline")
        }
    } else {
        if !matches!(ptr_size, 4 | 8) { return Err("Go build-info pointer width must be 4 or 8".into()); }
        let (version, version_at) = pointer_string(bytes, regions, header + 16, ptr_size, little, maximum, false)?;
        let module_field = header + 16 + ptr_size;
        let (module, module_at) = pointer_string(bytes, regions, module_field, ptr_size, little, maximum, true)?;
        if version.len().saturating_add(module.len()) > maximum { return Err(format!("Go build-info strings exceed max_build_info_bytes={maximum}")); }
        (version, version_at, module, module_at, "pointer")
    };
    if version.is_empty() { return Err("Go build-info compiler version is empty".into()); }
    let body = module_body(&module)?;
    let version_text = std::str::from_utf8(&version).ok().map(str::to_string);
    let module_text = std::str::from_utf8(body).ok().map(str::to_string);
    Ok(super::object(vec![
        ("header_offset", super::integer(header)), ("encoding", super::text(encoding)),
        ("go_version", super::optional_text(version_text.as_deref())),
        ("go_version_bytes_base64", super::text(&super::base64(&version))),
        ("module_text", super::optional_text(module_text.as_deref())),
        ("module_bytes_base64", super::text(&super::base64(&module))),
        ("version_location", super::object(vec![("offset", super::integer(version_offset)), ("bytes", super::integer(version.len()))])),
        ("module_location", super::object(vec![("offset", super::integer(module_offset)), ("bytes", super::integer(module.len()))])),
        ("module", parse_module_bytes(body)),
    ]))
}

fn printable_utf8(bytes: &[u8]) -> Option<String> {
    let value = std::str::from_utf8(bytes).ok()?;
    if value.is_empty() || value.chars().any(|ch| ch.is_control() && !matches!(ch, '\t' | '\n' | '\r')) { return None; }
    Some(value.to_string())
}

fn scan_string_literals(bytes: &[u8], regions: &[Region], layout: &super::ImageLayout, budgets: &BTreeMap<&str, usize>) -> Json {
    let width = layout.bits / 8;
    let little = layout.byte_order == "little";
    let mut seen = BTreeMap::<(usize, usize), Literal>::new();
    let mut scanned = 0usize;
    let mut steps = 0usize;
    let mut limits = BTreeSet::<&str>::new();
    'regions: for region in regions.iter().filter(|region| region.read && !region.execute) {
        let bytes_to_scan = region.size;
        if scanned.saturating_add(bytes_to_scan) > budgets["max_string_header_scan_bytes"] {
            limits.insert("max_string_header_scan_bytes"); break;
        }
        scanned += bytes_to_scan;
        let mut offset = region.offset;
        let alignment = ((width as u64 - region.address % width as u64) % width as u64) as usize;
        offset = offset.saturating_add(alignment);
        let end = region.offset.saturating_add(region.size).min(bytes.len());
        while offset.checked_add(width.saturating_mul(2)).is_some_and(|last| last <= end) {
            steps = steps.saturating_add(1);
            if steps > budgets["max_string_candidates"] { limits.insert("max_string_candidates"); break 'regions; }
            let (Some(pointer), Some(length)) = (word(bytes, offset, width, little), word(bytes, offset + width, width, little)) else { break };
            let Ok(size) = usize::try_from(length) else { offset += width; continue };
            if size == 0 || size > budgets["max_string_literal_bytes"] { offset += width; continue; }
            let Some(target) = map_address(regions, pointer, size, true) else { offset += width; continue };
            let Some(raw) = bytes.get(target..target.saturating_add(size)) else { offset += width; continue };
            if printable_utf8(raw).is_none() { offset += width; continue; }
            let key = (target, size);
            let header = offset;
            if let Some(existing) = seen.get_mut(&key) {
                existing.references = existing.references.saturating_add(1);
                existing.first_header = existing.first_header.min(header);
            } else {
                seen.insert(key, Literal { offset: target, bytes: raw.to_vec(), first_header: header, references: 1 });
            }
            offset += width;
        }
    }
    let discovered = seen.len();
    let mut items = Vec::new();
    let mut total_bytes = 0usize;
    for item in seen.values() {
        if items.len() >= budgets["max_string_literals"] { limits.insert("max_string_literals"); break; }
        if total_bytes.saturating_add(item.bytes.len()) > budgets["max_string_bytes"] { limits.insert("max_string_bytes"); break; }
        let Some(value) = printable_utf8(&item.bytes) else { continue };
        total_bytes = total_bytes.saturating_add(item.bytes.len());
        items.push(super::object(vec![
            ("value", super::text(&value)),
            ("location", super::object(vec![("offset", super::integer(item.offset)), ("bytes", super::integer(item.bytes.len()))])),
            ("first_header_offset", super::integer(item.first_header)),
            ("reference_count", super::integer(item.references)),
        ]));
    }
    let truncated = !limits.is_empty();
    let mut fields = vec![
        ("evidence_kind", super::text("inferred")),
        ("items", Arr(items)),
        ("discovered_count", super::integer(discovered)),
        ("aggregate_bytes", super::integer(total_bytes)),
        ("max_items", super::integer(budgets["max_string_literals"])),
        ("truncated", Bool(truncated)),
    ];
    if !limits.is_empty() { fields.push(("limits_reached", super::strings(limits.into_iter().map(str::to_string)))); }
    let _ = width;
    super::object(fields)
}

fn recover_inline_build_info(args: &Json, image: &[u8], maximum: usize) -> Result<Option<(usize, Json)>, String> {
    let partial = match super::inspect_go_binary(args) {
        Ok(value) => value,
        Err(_) => return Ok(None),
    };
    let normalized = partial.get("normalized_result")?;
    let artifact = normalized.get("artifact")?;
    if artifact.get("sha256")?.text()? != super::sha256(image) {
        return Ok(None);
    }
    let info = normalized.get("build_info")?;
    if matches!(info, Null) {
        return Ok(None);
    }
    let header = json_usize(info, "header_offset").ok_or("Invalid Go source offset")?;
    if header >= image.len() {
        return Ok(None);
    }
    let version = super::base64_decode(info.get("go_version_bytes_base64")?.text()?)?;
    let module = super::base64_decode(info.get("module_bytes_base64")?.text()?)?;
    if version.is_empty() {
        return Ok(None);
    }
    if version.len() > maximum || version.len().saturating_add(module.len()) > maximum {
        return Err(format!("Go build-info strings exceed max_build_info_bytes={maximum}"));
    }
    let Ok(body) = module_body(&module) else { return Ok(None) };
    let body = body.to_vec();
    let version_offset = location_offset(info, "version_location").ok_or("Invalid Go source range")?;
    let module_offset = location_offset(info, "module_location").ok_or("Invalid Go source range")?;
    let version_text = std::str::from_utf8(&version).ok().map(str::to_string);
    let module_text = std::str::from_utf8(&body).ok().map(str::to_string);
    Ok(Some((header, super::object(vec![
        ("header_offset", super::integer(header)),
        ("encoding", super::text("inline")),
        ("go_version", super::optional_text(version_text.as_deref())),
        ("go_version_bytes_base64", super::text(&super::base64(&version))),
        ("module_text", super::optional_text(module_text.as_deref())),
        ("module_bytes_base64", super::text(&super::base64(&module))),
        ("version_location", super::object(vec![("offset", super::integer(version_offset)), ("bytes", super::integer(version.len()))])),
        ("module_location", super::object(vec![("offset", super::integer(module_offset)), ("bytes", super::integer(module.len()))])),
        ("module", parse_module_bytes(&body)),
    ]))))
}

pub(super) fn inspect(args: &Json) -> Result<Json, String> {
    let path = super::field_text(args, "path")?;
    let include_strings = matches!(args.get("include_string_literals"), Ok(Bool(true)));
    let max_input = budget(args, "max_input_bytes", 256 * 1024 * 1024)?;
    let max_report = budget(args, "max_report_bytes", 8 * 1024 * 1024)?;
    let max_build = budget(args, "max_build_info_bytes", 1024 * 1024)?;
    let max_search = budget(args, "max_header_search_bytes", 256 * 1024 * 1024)?;
    let mut string_budgets = BTreeMap::new();
    for (name, default) in [
        ("max_string_literals", 2000), ("max_string_literal_bytes", 4096), ("max_string_bytes", 512 * 1024),
        ("max_string_header_scan_bytes", 64 * 1024 * 1024), ("max_string_candidates", 100_000),
    ] {
        let selected = budget(args, name, default)?;
        if !include_strings && args.get(name).is_ok() { return Err(format!("{name} requires include_string_literals to be true")); }
        string_budgets.insert(name, selected);
    }
    let original = super::read_regular_file(path, max_input)?;
    let (image, file_offset, selected_slice, selection_limitations) = select_image(&original, super::optional_string(args, "architecture"))?;
    let layout = super::image_layout(image)?;
    let regions = regions(image, &layout);
    let mut header = find_build_header(image, &regions, max_search)?;
    let mut limitations = vec![
        "Embedded build metadata is observed file content, not proof of compiler identity, dependency authenticity or runtime behavior.".into(),
        if include_strings { "Only Go build information and inferred static (ptr, len) string-header candidates are inspected; function names, source mappings, type metadata and decompiled code are not recovered.".into() }
            else { "Only Go build information is inspected; function names, source mappings, type metadata and decompiled code are not recovered.".into() },
        format!("Resource guards use max_input_bytes={max_input}, max_header_search_bytes={max_search}, max_build_info_bytes={max_build} and max_report_bytes={max_report}; increase the named per-call budget for the next inspection when needed. Native structural table decoding retains its separate 16 MiB bound. These are not operating-system memory or CPU limits."),
    ];
    if header.is_none() { limitations.push("No recognized Go build-info record was found in the inspected image; absent metadata does not establish that the binary is not Go.".into()); }
    let summary_requested = super::optional_string(args, "detail") == Some("summary");
    let mut build_info = header.map(|at| parse_build_info(image, &regions, &layout, at, max_build)).transpose()?;
    if let Some(info) = &mut build_info {
        let header_value = match info.get("header_offset")? {
            crate::Json::Num(value) => value.parse::<usize>().map_err(|_| "Invalid Go source offset")?,
            _ => return Err("Invalid Go source offset".into()),
        };
        if let crate::Json::Obj(fields) = info { fields.insert("header_offset".into(), super::integer(header_value.saturating_add(file_offset))); }
        if let crate::Json::Obj(fields) = info {
            for key in ["version_location", "module_location"] {
                if let Some(crate::Json::Obj(range)) = fields.get_mut(key) {
                    let offset = match range.get("offset") {
                        Some(crate::Json::Num(value)) => value.parse::<usize>().map_err(|_| "Invalid Go source range")?,
                        _ => return Err("Invalid Go source range".into()),
                    };
                    range.insert("offset".into(), super::integer(offset.saturating_add(file_offset)));
                }
            }
        }
    }
    if build_info.is_none() && file_offset == 0 {
        if let Some((at, info)) = recover_inline_build_info(args, image, max_build)? {
            header = Some(at);
            build_info = Some(info);
            let absence = "No recognized Go build-info record was found in the inspected image; absent metadata does not establish that the binary is not Go.";
            limitations.retain(|item| item != absence);
        }
    }
    let mut literals = include_strings.then(|| scan_string_literals(image, &regions, &layout, &string_budgets));
    if file_offset > 0 {
        if let Some(crate::Json::Arr(items)) = literals.as_mut().and_then(|value| match value { crate::Json::Obj(fields) => fields.get_mut("items"), _ => None }) {
            for item in items {
                if let crate::Json::Obj(fields) = item {
                    if let Some(crate::Json::Obj(location)) = fields.get_mut("location") {
                        let offset = match location.get("offset") { Some(crate::Json::Num(value)) => value.parse::<usize>().ok(), _ => None };
                        if let Some(offset) = offset { location.insert("offset".into(), super::integer(offset.saturating_add(file_offset))); }
                    }
                    let header = match fields.get("first_header_offset") { Some(crate::Json::Num(value)) => value.parse::<usize>().ok(), _ => None };
                    if let Some(header) = header { fields.insert("first_header_offset".into(), super::integer(header.saturating_add(file_offset))); }
                }
            }
        }
    }
    if literals.as_ref().is_some_and(|value| matches!(value.get("truncated"), Ok(Bool(true)))) {
        limitations.push("Static string literal collection reached one or more configured per-call budgets; increase the named controls to extend the observation.".into());
    }
    limitations.extend(selection_limitations);
    let mut fields = vec![
        ("artifact", super::object(vec![
            ("path", super::text(path)),
            ("file_name", super::text(Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or("artifact"))),
            ("sha256", super::text(&super::sha256(&original))),
            ("bytes", super::integer(original.len())),
        ])),
        ("format", super::text(layout.format)),
        ("architecture", super::text(layout.architecture)),
        ("bits", super::integer(layout.bits)),
        ("byte_order", super::text(layout.byte_order)),
    ];
    if let Some(selection) = selected_slice { fields.push(("selected_slice", selection)); }
    fields.push(("build_info", build_info.unwrap_or(Null)));
    if let Some(literals) = literals { fields.push(("string_literals", literals)); }
    fields.push(("limitations", super::strings(limitations.iter().cloned())));
    let normalized = super::object(fields);
    if normalized.string().len() > max_report { return Err(format!("Complete Go report exceeds max_report_bytes={max_report}")); }
    let digest = super::sha256(&original);
    let mut locations = vec![super::object(vec![("kind", super::text("artifact-path")), ("path", super::text(path))])];
    if let Some(start) = header { locations.push(super::object(vec![
        ("kind", super::text("file-offset-range")), ("start", super::integer(start.saturating_add(file_offset))),
        ("end", super::integer(start.saturating_add(file_offset).saturating_add(32))),
    ])); }
    let complete = super::evidence(
        path, layout.format, Some(layout.architecture), &digest,
        "go-build-info", "Local Go build-information reader", super::text("1"),
        "inspect_go_binary", super::parameter_copy(args, &["detail"]), normalized, limitations, locations,
    );
    if !summary_requested { return Ok(complete); }
    let evidence_id = complete.get("evidence_id")?.text()?.to_string();
    let retained_bytes = complete.string().len();
    if !retain(&evidence_id, &complete, retained_bytes) { return Ok(complete); }
    let normalized = complete.get("normalized_result")?;
    let artifact = normalized.get("artifact")?.clone();
    let build_info = normalized.get("build_info")?;
    let module = build_info.get("module").ok();
    let dependency_count = module.and_then(|value| value.get("dependencies").ok()).and_then(|value| value.array().ok()).map_or(0, Vec::len);
    let setting_count = module.and_then(|value| value.get("settings").ok()).and_then(|value| value.array().ok()).map_or(0, Vec::len);
    let literal_count = normalized.get("string_literals").ok()
        .and_then(|value| value.get("items").ok()).and_then(|value| value.array().ok()).map_or(0, Vec::len);
    let mut summary_fields = vec![
        ("kind", super::text("summary")),
        ("view", super::object(vec![("kind", super::text("go"))])),
        ("parent_operation", super::text("inspect_go_binary")),
        ("parent_evidence_id", super::text(&evidence_id)),
        ("artifact", artifact),
        ("format", normalized.get("format")?.clone()),
        ("architecture", normalized.get("architecture")?.clone()),
        ("bits", normalized.get("bits")?.clone()),
        ("byte_order", normalized.get("byte_order")?.clone()),
        ("build_info_present", super::Bool(!matches!(build_info, Null))),
        ("dependency_count", super::integer(dependency_count)),
        ("setting_count", super::integer(setting_count)),
        ("string_literal_count", super::integer(literal_count)),
        ("limitations", normalized.get("limitations")?.clone()),
    ];
    if !matches!(build_info, Null) {
        summary_fields.push(("go_version", build_info.get("go_version")?.clone()));
        summary_fields.push(("module_path", module.and_then(|value| value.get("path").ok()).cloned().unwrap_or(Null)));
    }
    if let Ok(selected) = normalized.get("selected_slice") { summary_fields.push(("selected_slice", selected.clone())); }
    if let Ok(literals) = normalized.get("string_literals") {
        summary_fields.push(("string_literals", super::object(vec![
            ("discovered_count", literals.get("discovered_count")?.clone()),
            ("aggregate_bytes", literals.get("aggregate_bytes")?.clone()),
            ("truncated", literals.get("truncated")?.clone()),
        ])));
    }
    let summary = super::object(summary_fields);
    let summary_limitations = complete.get("limitations")?.clone();
    Ok(super::evidence(
        path, layout.format, Some(layout.architecture), &digest,
        "go-build-info", "Local Go build-information reader", super::text("1"),
        "inspect_go_binary", super::parameter_copy(args, &["detail"]), summary,
        summary_limitations.array()?.iter().filter_map(|item| item.text().ok().map(str::to_string)).collect(),
        vec![super::object(vec![("kind", super::text("artifact-path")), ("path", super::text(path))])],
    ))
}

