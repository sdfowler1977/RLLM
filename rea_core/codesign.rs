//! Mach-O image and embedded signature reader.
//! Load commands, linkage, segments, export tries, chained imports, and the
//! embedded signature blob are read from the file.
#![allow(dead_code)]

use crate::plist::{self, coverage, flag, n_i64, n_u64, obj, s, strings};
use crate::Json;
use crate::Json::{Arr, Null, Obj};
use std::collections::BTreeMap;

pub const TOOLS: &[&str] = &["inspect_macho", "inspect_signature"];
const SAFE: u64 = 9_007_199_254_740_991;
const ROW_LIMIT: usize = 24_576;
const WALK_LIMIT: usize = 1_048_576;
const BIND_ACCOUNT_LIMIT: u64 = 100_000;
const LIST_ROWS: usize = 8_192;

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "inspect_macho" | "inspect_signature" => {
            use crate::evidence_bundle::admission;
            if admission::missing_path(args) {
                return Err(admission::no_app());
            }
            match tool {
                "inspect_macho" => inspect_macho(args),
                "inspect_signature" => inspect_signature(args),
                _ => unreachable!(),
            }
        }
        other => Err(format!("{other} is not provided by the Mach-O reader")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

pub fn inspect_macho(args: &Json) -> Result<Json, String> {
    let _deadline = plist::begin_deadline(args)?;
    let summary = match plist::opt_str(args, "detail")? {
        None | Some("complete") => false,
        Some("summary") => true,
        Some(other) => return Err(format!("detail must be complete or summary; received {other}")),
    };
    let image = load(args)?;
    let selected = select(&image, plist::opt_str(args, "architecture")?)?;
    let mut projected = project_macho(&image, &selected)?;
    if summary {
        projected = summarize_macho(projected);
    }
    Ok(projected)
}

pub fn inspect_signature(args: &Json) -> Result<Json, String> {
    let _deadline = plist::begin_deadline(args)?;
    let image = load(args)?;
    let selected = select(&image, plist::opt_str(args, "architecture")?)?;
    project_signature(&image, &selected)
}

fn summarize_macho(value: Json) -> Json {
    let Obj(mut map) = value else { return value };
    for key in ["imports", "exports"] {
        if let Some(coverage) = map.get_mut(key) {
            *coverage = withhold_rows(coverage.clone());
        }
    }
    let mut notes = match map.get("limitations").cloned() {
        Some(Arr(items)) => items,
        _ => Vec::new(),
    };
    notes.push(s("Summary omits inline import and export rows. Totals still count decoded symbols. This reader does not keep a session evidence record."));
    map.insert("limitations".into(), Arr(notes));
    map.insert("detail".into(), s("summary"));
    Obj(map)
}

fn withhold_rows(value: Json) -> Json {
    let Obj(mut map) = value else { return value };
    map.insert("items".into(), Arr(Vec::new()));
    map.insert("exhaustive".into(), flag(false));
    let mut notes = match map.get("limitations").cloned() {
        Some(Arr(items)) => items,
        _ => Vec::new(),
    };
    notes.push(s("Inline rows were omitted from the summary."));
    map.insert("limitations".into(), Arr(notes));
    Obj(map)
}

#[derive(Debug)]
struct Image {
    slices: Vec<Slice>,
    universal: bool,
}

#[derive(Debug)]
struct Slice {
    name: String,
    offset: u64,
    size: u64,
    align: Option<u64>,
    bytes: Vec<u8>,
    little: bool,
    wide: bool,
}

fn load(args: &Json) -> Result<Image, String> {
    let path = plist::require_path(args)?;
    let bytes = plist::read_bytes(path, 256 * 1024 * 1024)?;
    parse_owned(bytes)
}

fn parse_image(bytes: &[u8]) -> Result<Image, String> {
    parse_owned(bytes.to_vec())
}

fn parse_owned(bytes: Vec<u8>) -> Result<Image, String> {
    if bytes.len() < 8 {
        return Err("File is too small to be a Mach-O image".into());
    }
    let magic = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    match magic {
        0xCAFEBABE => parse_fat(bytes, false, false),
        0xCAFEBABF => parse_fat(bytes, true, false),
        0xBEBAFECA => parse_fat(bytes, false, true),
        0xBFBAFECA => parse_fat(bytes, true, true),
        _ => {
            let slice = finish_slice(bytes, 0)?;
            Ok(Image { slices: vec![slice], universal: false })
        }
    }
}

fn parse_fat(bytes: Vec<u8>, fat64: bool, little: bool) -> Result<Image, String> {
    let count = read_u32(&bytes, 4, little)?;
    if count > 64 {
        return Err("Universal image has too many architectures".into());
    }
    let stride = if fat64 { 32 } else { 20 };
    let mut described: Vec<(u32, u64, u64, u32, u32)> = Vec::new();
    for index in 0..count {
        let at = (index as usize).checked_mul(stride).and_then(|value| value.checked_add(8)).ok_or("Universal architecture header is truncated")?;
        let header_end = at.checked_add(stride).ok_or("Universal architecture header is truncated")?;
        if header_end > bytes.len() {
            return Err("Universal architecture header is truncated".into());
        }
        let cpu = read_u32(&bytes, at, little)?;
        let sub = read_u32(&bytes, at + 4, little)?;
        let (offset, size, align) = if fat64 {
            (read_u64(&bytes, at + 8, little)?, read_u64(&bytes, at + 16, little)?, read_u32(&bytes, at + 24, little)?)
        } else {
            (read_u32(&bytes, at + 8, little)? as u64, read_u32(&bytes, at + 12, little)? as u64, read_u32(&bytes, at + 16, little)?)
        };
        let end = offset.checked_add(size).ok_or("Architecture extent overflows")?;
        if end > bytes.len() as u64 {
            return Err("Architecture slice extends outside the file".into());
        }
        if described.iter().any(|item| offset < item.1.saturating_add(item.2) && end > item.1) {
            return Err("Universal architecture slices overlap".into());
        }
        described.push((cpu, offset, size, align, sub));
    }
    let mut slices = Vec::new();
    for (cpu, offset, size, align, sub) in described {
        let end = offset + size;
        let owned = bytes[offset as usize..end as usize].to_vec();
        let mut slice = finish_slice(owned, offset)?;
        let inner_cpu = read_u32(&slice.bytes, 4, slice.little)?;
        let inner_sub = read_u32(&slice.bytes, 8, slice.little)?;
        if !cpu_matches(cpu, sub, inner_cpu, inner_sub) {
            return Err(format!(
                "Universal architecture cpu {cpu:#x} subtype {sub:#x} does not match the Mach-O header cpu {inner_cpu:#x} subtype {inner_sub:#x}"
            ));
        }
        slice.name = arch_name(cpu, sub);
        slice.align = if align < 63 { Some(1u64 << align) } else { None };
        slices.push(slice);
    }
    if slices.is_empty() {
        return Err("Universal image contains no architectures".into());
    }
    Ok(Image { slices, universal: true })
}

fn finish_slice(bytes: Vec<u8>, offset: u64) -> Result<Slice, String> {
    if bytes.len() < 4 {
        return Err("Mach-O header is truncated".into());
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let (little, wide) = match magic {
        0xFEEDFACE => (true, false),
        0xFEEDFACF => (true, true),
        0xCEFAEDFE => (false, false),
        0xCFFAEDFE => (false, true),
        _ => return Err("Selected bytes are not a Mach-O slice".into()),
    };
    let header = if wide { 32 } else { 28 };
    if bytes.len() < header {
        return Err("Mach-O header is truncated".into());
    }
    let cpu = read_u32(&bytes, 4, little)?;
    let sub = read_u32(&bytes, 8, little)?;
    let size = bytes.len() as u64;
    Ok(Slice {
        name: arch_name(cpu, sub),
        offset,
        size,
        align: None,
        bytes,
        little,
        wide,
    })
}

struct Budget {
    rows_left: usize,
    walks_left: usize,
    row_capped: bool,
    walk_capped: bool,
}

impl Budget {
    fn new() -> Self {
        Self { rows_left: ROW_LIMIT, walks_left: WALK_LIMIT, row_capped: false, walk_capped: false }
    }

    fn walk(&mut self) -> Result<bool, String> {
        plist::check_deadline()?;
        if self.walks_left == 0 {
            self.walk_capped = true;
            return Ok(false);
        }
        self.walks_left -= 1;
        Ok(true)
    }

    fn row(&mut self) -> bool {
        if self.rows_left == 0 {
            self.row_capped = true;
            return false;
        }
        self.rows_left -= 1;
        true
    }
}

fn timed_out(error: &str) -> bool {
    error.starts_with("native_command_timeout_ms")
}

struct RawCommand {
    at: usize,
    cmd: u32,
    size: usize,
}

fn command_span(header: usize, sizeofcmds: usize, len: usize) -> (usize, Option<&'static str>) {
    match header.checked_add(sizeofcmds) {
        Some(end) if end <= len => (end, None),
        Some(_) => (len, Some("Declared load-command region extends outside the slice.")),
        None => (len, Some("Declared load-command region overflows.")),
    }
}

fn read_command(bytes: &[u8], index: u32, at: usize, end: usize, wide: bool, little: bool) -> Result<RawCommand, String> {
    if at.checked_add(8).map(|next| next > end).unwrap_or(true) {
        return Err(format!("Load command {index} is outside the command region"));
    }
    let cmd = read_u32(bytes, at, little).map_err(|_| format!("Load command {index} is outside the command region"))?;
    let size = read_u32(bytes, at + 4, little).map_err(|_| format!("Load command {index} is outside the command region"))? as usize;
    let align = if wide { 8 } else { 4 };
    let next = at.checked_add(size).ok_or_else(|| format!("Load command {index} size is outside the command region"))?;
    if size < 8 || size % align != 0 || next > end {
        return Err(format!("Load command {index} size is outside the command region"));
    }
    if let Some(min) = minimum_command_size(cmd & 0x7fff_ffff) {
        if size < min {
            return Err(format!("Load command {index} is smaller than its defined size"));
        }
    }
    Ok(RawCommand { at, cmd, size })
}

fn select<'a>(image: &'a Image, architecture: Option<&str>) -> Result<&'a Slice, String> {
    if let Some(name) = architecture {
        return image.slices.iter().find(|slice| slice.name == name).ok_or_else(|| {
            let known = image.slices.iter().map(|slice| slice.name.as_str()).collect::<Vec<_>>().join(", ");
            format!("Architecture {name} is not in this image. Available: {known}")
        });
    }
    Ok(&image.slices[0])
}

fn project_macho(image: &Image, selected: &Slice) -> Result<Json, String> {
    let mut budget = Budget::new();
    let words = Words { bytes: &selected.bytes, little: selected.little };
    let header = if selected.wide { 32usize } else { 28 };
    let file_type = words.u32(12).ok();
    let ncmds = words.u32(16).unwrap_or(0);
    let sizeofcmds = words.u32(20).unwrap_or(0) as usize;
    let flags = words.u32(24).unwrap_or(0);
    let mut limitations = vec!["Image fields were read from the file. No external command was run.".to_string()];
    let mut commands = Vec::new();
    let mut seen_commands = 0u64;
    let mut segments = Vec::new();
    let mut dependencies = Vec::new();
    let mut install_name = None;
    let mut uuids = Vec::new();
    let mut entries = Vec::new();
    let mut entry_total = 0u64;
    let mut entry_notes = Vec::new();
    let mut builds = Vec::new();
    let mut symtab = None;
    let mut export_trie = None;
    let mut binds = Vec::new();
    let mut chained = None;
    let mut text_base = None;
    let mut dysymtab = false;
    let mut symbols_partial = false;
    let mut at = header;
    let (end, mut region_note) = command_span(header, sizeofcmds, selected.bytes.len());
    let mut malformed = None;
    for index in 0..ncmds {
        if !budget.walk()? {
            limitations.push("Load-command walk stopped at the inspection budget.".into());
            break;
        }
        let command = match read_command(&selected.bytes, index, at, end, selected.wide, selected.little) {
            Ok(command) => command,
            Err(error) => {
                malformed = Some(error);
                break;
            }
        };
        let body = &selected.bytes[command.at..command.at + command.size];
        let kind = command_name(command.cmd);
        let mut fields = BTreeMap::new();
        fields.insert("cmd".into(), n_u64(command.cmd as u64));
        fields.insert("cmdsize".into(), n_u64(command.size as u64));
        let masked = command.cmd & 0x7fff_ffff;
        match masked {
            0x1 | 0x19 => match read_segment(body, selected.wide, selected.little, &mut budget)? {
                Some(segment) => {
                    if segment.name.as_deref() == Some("__TEXT") && text_base.is_none() {
                        text_base = Some(segment.vmaddr);
                    }
                    if !segment.sections_complete {
                        symbols_partial = true;
                        if budget.walk_capped {
                            limitations.push("Segment section walk stopped at the inspection budget.".into());
                        }
                    }
                    if budget.row() {
                        segments.push(segment.row);
                    } else {
                        symbols_partial = true;
                    }
                }
                None => {
                    malformed = Some(format!("Load command {index} segment is truncated"));
                    break;
                }
            },
            0x2 => {
                symtab = Some((
                    read_u32(body, 8, selected.little).unwrap_or(0),
                    read_u32(body, 12, selected.little).unwrap_or(0),
                    read_u32(body, 16, selected.little).unwrap_or(0),
                    read_u32(body, 20, selected.little).unwrap_or(0),
                ));
            }
            0xb => dysymtab = true,
            0xd => match read_dylib(body, selected.little, command.cmd) {
                Some(row) => {
                    if install_name.is_none() {
                        install_name = Some(row);
                    } else {
                        limitations.push("An additional identity command was not recorded.".into());
                    }
                }
                None => {
                    malformed = Some(format!("Load command {index} identity name is outside the command"));
                    break;
                }
            },
            0xc | 0x18 | 0x1f | 0x20 | 0x23 => match read_dylib(body, selected.little, command.cmd) {
                Some(row) => {
                    if budget.row() {
                        dependencies.push(row);
                    } else {
                        symbols_partial = true;
                    }
                }
                None => {
                    malformed = Some(format!("Load command {index} dependency name is outside the command"));
                    break;
                }
            },
            0x22 => {
                for (off_at, size_at, lazy) in [(16usize, 20usize, false), (24, 28, false), (32, 36, true)] {
                    let off = read_u32(body, off_at, selected.little).unwrap_or(0);
                    let span = read_u32(body, size_at, selected.little).unwrap_or(0);
                    if span > 0 {
                        if binds.len() < 16 {
                            binds.push((off, span, lazy));
                        } else {
                            symbols_partial = true;
                        }
                    }
                }
                let export_off = read_u32(body, 40, selected.little).unwrap_or(0);
                let export_size = read_u32(body, 44, selected.little).unwrap_or(0);
                if export_trie.is_none() && export_size > 0 {
                    export_trie = Some((export_off, export_size));
                }
            }
            0x34 => {
                chained = Some((
                    read_u32(body, 8, selected.little).unwrap_or(0),
                    read_u32(body, 12, selected.little).unwrap_or(0),
                ));
            }
            0x1b => {
                if uuids.is_empty() {
                    uuids.push(uuid_text(&body[8..24]));
                }
            }
            0x1d | 0x33 => {
                let dataoff = read_u32(body, 8, selected.little).unwrap_or(0);
                let datasize = read_u32(body, 12, selected.little).unwrap_or(0);
                fields.insert("dataoff".into(), n_u64(dataoff as u64));
                fields.insert("datasize".into(), n_u64(datasize as u64));
                if masked == 0x33 {
                    export_trie = Some((dataoff, datasize));
                }
            }
            0x21 | 0x2c => {}
            0x24 | 0x25 | 0x2f | 0x30 => {
                let row = version_min(command.cmd, read_u32(body, 8, selected.little).unwrap_or(0), read_u32(body, 12, selected.little).unwrap_or(0));
                if budget.row() {
                    builds.push(row);
                } else {
                    symbols_partial = true;
                }
            }
            0x28 => match read_u64(body, 8, selected.little) {
                Ok(entry) => {
                    entry_total += 1;
                    if entry > SAFE {
                        entry_notes.push(format!("LC_MAIN entry offset {entry} exceeds the safe integer range and is reported as text"));
                    }
                    if budget.row() {
                        entries.push(obj(vec![("file_offset", fit(entry))]));
                    } else {
                        symbols_partial = true;
                    }
                }
                Err(_) => {
                    malformed = Some(format!("Load command {index} entry offset is truncated"));
                    break;
                }
            },
            0x32 => match build_version(body, selected.little, &mut budget)? {
                Some(row) => {
                    if budget.row() {
                        builds.push(row);
                    } else {
                        symbols_partial = true;
                    }
                }
                None => {
                    malformed = Some(format!("Load command {index} build tool list is truncated"));
                    break;
                }
            },
            _ => {}
        }
        if malformed.is_some() {
            break;
        }
        seen_commands += 1;
        if budget.row() {
            commands.push(obj(vec![
                ("index", n_u64(index as u64)),
                ("kind", s(kind)),
                ("fields", Obj(fields.into())),
            ]));
        }
        at = command.at + command.size;
        if budget.walk_capped {
            limitations.push("Load-command walk stopped at the inspection budget.".into());
            break;
        }
    }
    let walk_complete = !budget.walk_capped && malformed.is_none();
    let rows_complete = !budget.row_capped && !symbols_partial && seen_commands == commands.len() as u64;
    if region_note.is_none() && walk_complete && at != end {
        region_note = Some("Declared load-command bytes were not consumed.");
    }
    let intact = malformed.is_none() && walk_complete && !symbols_partial && region_note.is_none();
    if let Some(reason) = malformed {
        limitations.push(reason);
    }
    if let Some(note) = region_note {
        limitations.push(note.to_string());
    }
    if budget.row_capped || seen_commands != commands.len() as u64 {
        limitations.push("Decoded rows stopped at the output budget.".into());
    }
    if dysymtab {
        limitations.push("LC_DYSYMTAB indexes the symbol table and is not a linked library. Indirect symbols are not emitted as a separate dependency.".into());
    }
    let (imports, exports, symbol_notes) = symbols(
        &selected.bytes,
        selected.little,
        selected.wide,
        symtab,
        export_trie,
        &binds,
        chained,
        intact,
        text_base.unwrap_or(0),
        &mut budget,
    )?;
    limitations.extend(symbol_notes);
    let (encryption_rows, encryption_exhaustive) = encryption_coverage(image, &mut budget)?;
    let arch_rows: Vec<Json> = image.slices.iter().map(|slice| {
        obj(vec![
            ("name", s(&slice.name)),
            ("cpu_type", Null),
            ("cpu_subtype", Null),
            ("file_offset", fit(slice.offset)),
            ("size", fit(slice.size)),
            ("alignment", slice.align.map(fit).unwrap_or(Null)),
        ])
    }).collect();
    let mut command_limits = if rows_complete { Vec::new() } else { vec!["Load-command rows are partial.".to_string()] };
    if let Some(note) = region_note {
        command_limits.push(note.to_string());
    }
    let structure_ok = intact && rows_complete;
    let build_count = builds.len() as u64;
    let dependency_count = dependencies.len() as u64;
    let segment_count = segments.len() as u64;
    Ok(obj(vec![
        ("format", s(if image.universal { "mach-o-universal" } else { "mach-o" })),
        ("selected_architecture", obj(vec![
            ("name", s(&selected.name)),
            ("container_file_offset", fit(selected.offset)),
        ])),
        ("endian", s(if selected.little { "little" } else { "big" })),
        ("word_size", n_u64(if selected.wide { 64 } else { 32 })),
        ("file_type", file_type.map(|value| s(file_type_name(value))).unwrap_or(Null)),
        ("flags", Arr(flag_names(flags).into_iter().map(|item| s(item)).collect())),
        ("uuid", uuids.first().cloned().map(|value| s(&value)).unwrap_or(Null)),
        ("install_name", install_name.unwrap_or(Null)),
        ("entrypoints", coverage(entries, Some(entry_total), structure_ok, entry_notes)),
        ("architectures", coverage(arch_rows, Some(image.slices.len() as u64), true, Vec::new())),
        ("build_metadata", coverage(builds, Some(build_count), intact && rows_complete, command_limits.clone())),
        ("load_commands", coverage(commands, Some(seen_commands), intact && rows_complete, command_limits.clone())),
        ("dependencies", coverage(dependencies, Some(dependency_count), intact && rows_complete, command_limits)),
        ("imports", imports),
        ("exports", exports),
        ("segments", coverage(segments, Some(segment_count), intact && rows_complete, Vec::new())),
        ("encryption", coverage(encryption_rows, Some(image.slices.len() as u64), encryption_exhaustive, Vec::new())),
        ("provenance", Arr(vec![obj(vec![
            ("reader", s("mach-o")),
            ("external_command", flag(false)),
            ("session_evidence", flag(false)),
        ])])),
        ("limitations", strings(&limitations)),
    ]))
}

fn project_signature(image: &Image, selected: &Slice) -> Result<Json, String> {
    let mut checked = Vec::new();
    let mut unsigned = Vec::new();
    let mut described = None;
    for slice in &image.slices {
        checked.push(s(&slice.name));
        let signed = signature_of(slice)?;
        if slice.offset == selected.offset && slice.name == selected.name {
            described = Some(signed);
        } else if !signed.signed {
            unsigned.push(s(&slice.name));
        }
    }
    let described = match described {
        Some(value) => value,
        None => signature_of(selected)?,
    };
    if !described.signed {
        unsigned.insert(0, s(&selected.name));
    }
    let format = if image.universal {
        format!("Mach-O universal ({})", selected.name)
    } else {
        format!("Mach-O thin ({})", selected.name)
    };
    let mut limitations = described.limitations;
    if !described.signed {
        limitations.push("Artifact is not signed.".into());
    }
    limitations.push("Image fields were read from the embedded signature blob. No external command was run.".into());
    Ok(obj(vec![
        ("signed", flag(described.signed)),
        ("identifier", described.identifier.map(|value| s(&value)).unwrap_or(Null)),
        ("team_identifier", described.team.map(|value| s(&value)).unwrap_or(Null)),
        ("format", s(&format)),
        ("cdhashes", Arr(described.cdhashes.into_iter().map(|value| s(&value)).collect())),
        ("cdhash_full", Arr(described.cdhash_full.into_iter().map(|value| s(&value)).collect())),
        ("hash_algorithms", Arr(described.algorithms.into_iter().map(|value| s(&value)).collect())),
        ("authorities", Arr(described.authorities)),
        ("designated_requirement", described.requirement.map(|value| s(&value)).unwrap_or(Null)),
        ("entitlements", described.entitlements.unwrap_or(Null)),
        ("timestamp", described.timestamp.map(|value| s(&value)).unwrap_or(Null)),
        ("hardened_runtime", described.hardened.map(flag).unwrap_or(Null)),
        ("slices", obj(vec![
            ("described", s(&selected.name)),
            ("architectures", Arr(image.slices.iter().map(|slice| s(&slice.name)).collect())),
            ("unmapped", flag(false)),
            ("checked", Arr(checked)),
            ("unsigned", Arr(unsigned)),
        ])),
        ("verification", obj(vec![
            ("status", s(if described.signed {
                "verified"
            } else if described.saw_directory || described.cms_der.is_some() {
                "partial"
            } else {
                "unsigned"
            })),
            ("ad_hoc", flag(described.ad_hoc)),
            ("cms_signature", flag(described.cms_verified)),
            ("page_hashes", flag(described.pages_verified)),
            ("session_evidence", flag(false)),
            ("external_command", flag(false)),
        ])),
        ("provenance", Arr(vec![obj(vec![
            ("reader", s("embedded-signature")),
            ("external_command", flag(false)),
            ("session_evidence", flag(false)),
            ("cms_signature", flag(described.cms_verified)),
            ("page_hashes", flag(described.pages_verified)),
        ])])),
        ("limitations", strings(&limitations)),
    ]))
}

#[derive(Clone)]
struct CodeDirectory {
    bytes: Vec<u8>,
    flags: u32,
    hash_offset: usize,
    hash_size: usize,
    hash_type: u8,
    n_special: usize,
    n_code: usize,
    code_limit: u64,
    page_shift: u8,
    scatter: Option<Vec<ScatterRun>>,
    primary: bool,
}

#[derive(Clone)]
struct ScatterRun {
    count: u32,
    base: u32,
    target_offset: u64,
}

struct SignatureFacts {
    signed: bool,
    identifier: Option<String>,
    team: Option<String>,
    cdhashes: Vec<String>,
    cdhash_full: Vec<String>,
    algorithms: Vec<String>,
    authorities: Vec<Json>,
    requirement: Option<String>,
    entitlements: Option<Json>,
    timestamp: Option<String>,
    hardened: Option<bool>,
    limitations: Vec<String>,
    directories: Vec<CodeDirectory>,
    cms_der: Option<Vec<u8>>,
    cms_verified: bool,
    pages_verified: bool,
    ad_hoc: bool,
    saw_directory: bool,
    directories_incomplete: bool,
}

fn signature_of(slice: &Slice) -> Result<SignatureFacts, String> {
    let mut facts = SignatureFacts {
        signed: false,
        identifier: None,
        team: None,
        cdhashes: Vec::new(),
        cdhash_full: Vec::new(),
        algorithms: Vec::new(),
        authorities: Vec::new(),
        requirement: None,
        entitlements: None,
        timestamp: None,
        hardened: None,
        limitations: Vec::new(),
        directories: Vec::new(),
        cms_der: None,
        cms_verified: false,
        pages_verified: false,
        ad_hoc: false,
        saw_directory: false,
        directories_incomplete: false,
    };
    let Some((dataoff, datasize)) = code_signature_range(slice)? else {
        return Ok(facts);
    };
    let end = dataoff.saturating_add(datasize);
    if end > slice.bytes.len() {
        facts.limitations.push("Code signature extends outside the slice".into());
        return Ok(facts);
    }
    let blob = &slice.bytes[dataoff..end];
    if blob.len() < 12 || be32(blob, 0) != 0xFADE0CC0 {
        facts.limitations.push("Code signature superblob magic was not found".into());
        return Ok(facts);
    }
    let length = be32(blob, 4) as usize;
    let count = be32(blob, 8) as usize;
    let index_bytes = match count.checked_mul(8).and_then(|value| value.checked_add(12)) {
        Some(value) if value <= length && length <= blob.len() => value,
        _ => {
            facts.limitations.push("Code signature superblob is truncated".into());
            return Ok(facts);
        }
    };
    let _ = index_bytes;
    let examine = count.min(256);
    let mut retained_directory_bytes = 0usize;
    let mut seen_offsets = Vec::new();
    let mut directory_at: Vec<(usize, usize)> = Vec::new();
    if count > examine {
        facts.limitations.push("Signature slot walk stopped at the slot budget.".into());
    }
    for index in 0..examine {
        plist::check_deadline()?;
        let at = match 12usize.checked_add(index.checked_mul(8).unwrap_or(usize::MAX)) {
            Some(value) if value + 8 <= length => value,
            _ => {
                facts.limitations.push(format!("Signature slot {index} is outside the superblob"));
                continue;
            }
        };
        let kind = be32(blob, at);
        let offset = be32(blob, at + 4) as usize;
        if offset.checked_add(8).map(|next| next > length).unwrap_or(true) {
            facts.limitations.push(format!("Signature slot {index} is outside the superblob"));
            continue;
        }
        let slot_len = be32(blob, offset + 4) as usize;
        if offset.checked_add(slot_len).map(|next| next > length).unwrap_or(true) {
            facts.limitations.push(format!("Signature slot {index} length is outside the superblob"));
            continue;
        }
        let slot = &blob[offset..offset + slot_len];
        let magic = be32(slot, 0);
        if seen_offsets.contains(&offset) {
            if kind == 0 {
                if let Some((_, dir_index)) = directory_at.iter().find(|(at, _)| *at == offset) {
                    if let Some(dir) = facts.directories.get_mut(*dir_index) {
                        dir.primary = true;
                    }
                }
            }
            continue;
        }
        seen_offsets.push(offset);
        let code_directory_slot = kind != 0x10000 && (kind == 0 || kind >= 0x1000) && magic == 0xFADE_0C02;
        if code_directory_slot && retained_directory_bytes.saturating_add(slot_len) > blob.len() {
            if !facts.directories_incomplete {
                facts.limitations.push("Code directory retention stopped at the signature byte budget.".into());
            }
            facts.directories_incomplete = true;
            continue;
        }
        if kind == 0x10000 {
            if facts.cms_der.is_none() {
                facts.cms_der = cms_payload(slot);
            }
            match read_signer_facts(slot) {
                Ok(read) => {
                    facts.authorities.extend(read.authorities);
                    if facts.timestamp.is_none() {
                        facts.timestamp = read.timestamp;
                    }
                    facts.limitations.extend(read.notes);
                }
                Err(error) => facts.limitations.push(error),
            }
        } else if kind == 0 || kind >= 0x1000 {
            if magic == 0xFADE0C02 {
                let before = facts.directories.len();
                read_code_directory(slot, &mut facts, kind == 0);
                if facts.directories.len() > before {
                    let copied = facts.directories.last().map(|item| item.bytes.len()).unwrap_or(0);
                    retained_directory_bytes = retained_directory_bytes.saturating_add(copied);
                    directory_at.push((offset, facts.directories.len() - 1));
                }
            }
        } else if kind == 2 && magic == 0xFADE0C01 {
            facts.requirement = read_requirements(slot);
            if facts.requirement.is_none() {
                facts.limitations.push("A requirement opcode was not rendered".into());
            }
        } else if kind == 5 && magic == 0xFADE7171 {
            if let Ok(parsed) = plist::parse_plist(&slot[8..]) {
                facts.entitlements = Some(parsed.value);
                facts.limitations.extend(parsed.limitations);
            } else {
                facts.limitations.push("Entitlement blob was not a property list".into());
            }
        }
    }
    conclude_signature(slice, blob, &mut facts)?;
    Ok(facts)
}

fn cms_payload(slot: &[u8]) -> Option<Vec<u8>> {
    if slot.len() < 8 || be32(slot, 0) != 0xFADE_0B01 {
        return None;
    }
    let declared = be32(slot, 4) as usize;
    if declared < 8 || declared > slot.len() {
        return None;
    }
    Some(slot[8..declared].to_vec())
}

fn conclude_signature(slice: &Slice, blob: &[u8], facts: &mut SignatureFacts) -> Result<(), String> {
    if facts.directories_incomplete {
        facts.signed = false;
        facts.pages_verified = false;
        return Ok(());
    }
    let Some(directory) = facts.directories.iter().find(|item| item.primary).cloned() else {
        if !facts.directories.is_empty() {
            facts.limitations.push("No primary code directory slot is present.".into());
        }
        return Ok(());
    };
    facts.ad_hoc = directory.flags & 0x2 != 0;
    let mut budget = Budget::new();
    let pages = match verify_code_pages(slice, blob, &directory, &mut budget) {
        Ok(Check::Passed) => true,
        Ok(Check::Failed(reason)) => {
            facts.limitations.push(reason);
            false
        }
        Err(error) => return Err(error),
    };
    facts.pages_verified = pages;
    let cms = match facts.cms_der.clone() {
        Some(der) => match verify_cms(&der, &directory.bytes) {
            Ok(Check::Passed) => Ok(()),
            Ok(Check::Failed(reason)) => Err(reason),
            Err(error) => return Err(error),
        },
        None => Err("No CMS signature slot is present.".into()),
    };
    match cms {
        Ok(()) if pages => {
            facts.cms_verified = true;
            facts.signed = true;
            facts.limitations.push("CMS signature matches the code directory and the covered pages.".into());
        }
        Ok(()) => {
            facts.cms_verified = true;
            facts.signed = false;
            facts.limitations.push("CMS signature matches the code directory, but the page hashes do not.".into());
        }
        Err(reason) if pages && facts.ad_hoc && facts.cms_der.is_none() => {
            facts.signed = true;
            facts.limitations.push("Ad hoc signature matches the covered pages.".into());
            let _ = reason;
        }
        Err(reason) => {
            facts.signed = false;
            if facts.cms_der.is_some() {
                facts.limitations.push(reason);
            } else if facts.ad_hoc {
                facts.limitations.push("Ad hoc flag is set, but the page hashes do not match.".into());
            } else {
                facts.limitations.push("Code directory structure is present, but there is no CMS signature slot and the ad hoc flag is not set.".into());
            }
        }
    }
    Ok(())
}

fn read_code_directory(slot: &[u8], facts: &mut SignatureFacts, primary: bool) {
    if slot.len() < 8 {
        facts.limitations.push("Code directory is truncated".into());
        return;
    }
    let declared = be32(slot, 4) as usize;
    if declared < 44 || declared > slot.len() {
        facts.limitations.push("Code directory length does not cover the directory.".into());
        return;
    }
    let slot = &slot[..declared];
    let version = be32(slot, 8);
    let Some(header) = code_directory_header_size(version) else {
        facts.saw_directory = true;
        facts.limitations.push("Code directory version is not recognized.".into());
        return;
    };
    if slot.len() < header {
        facts.limitations.push("Code directory version header does not fit in the declared length.".into());
        return;
    }
    let flags = be32(slot, 12);
    let hash_offset = be32(slot, 16) as usize;
    let ident_offset = be32(slot, 20) as usize;
    let n_special = be32(slot, 24) as usize;
    let n_code = be32(slot, 28) as usize;
    let hash_size = slot[36] as usize;
    let hash_type = slot[37];
    let Some(expected) = hash_size_for_type(hash_type) else {
        facts.limitations.push("Code directory hash type is not recognized.".into());
        return;
    };
    if hash_size != expected {
        facts.limitations.push("Code directory hash size does not match the hash type.".into());
        return;
    }
    if let Err(error) = code_directory_spans(slot.len(), header, hash_offset, hash_size, n_special, n_code) {
        facts.limitations.push(error);
        return;
    }
    if ident_offset != 0 && !identifier_fits(slot, ident_offset) {
        facts.limitations.push("Code directory identifier offset is outside the directory.".into());
        return;
    }
    let mut code_limit = be32(slot, 32) as u64;
    if version >= 0x20300 {
        let wide = u64::from_be_bytes(slot[56..64].try_into().unwrap());
        if wide != 0 {
            code_limit = wide;
        }
    }
    let scatter = if version >= 0x20100 {
        match read_scatter(slot, header) {
            Ok(value) => value,
            Err(error) => {
                facts.limitations.push(error);
                return;
            }
        }
    } else {
        None
    };
    facts.saw_directory = true;
    facts.directories.push(CodeDirectory {
        bytes: slot.to_vec(),
        flags,
        hash_offset,
        hash_size,
        hash_type,
        n_special,
        n_code,
        code_limit,
        page_shift: slot[39],
        scatter,
        primary,
    });
    facts.hardened = Some(flags & 0x10000 != 0);
    if ident_offset != 0 {
        facts.identifier = cstring(slot, ident_offset);
    }
    if version >= 0x20200 {
        let team_offset = be32(slot, 48) as usize;
        if team_offset != 0 {
            facts.team = cstring(slot, team_offset);
        }
    }
    let algorithm = match hash_type {
        1 => "sha1",
        2 => "sha256",
        3 => "sha256-truncated",
        4 => "sha384",
        _ => "unknown",
    };
    if !facts.algorithms.iter().any(|item| item == algorithm) {
        facts.algorithms.push(algorithm.into());
    }
    let digest = match hash_type {
        1 => Some(sha1(slot)),
        2 | 3 => Some(plist::sha256(slot)),
        4 => Some(sha384(slot)),
        _ => None,
    };
    if let Some(digest) = digest {
        facts.cdhash_full.push(digest.clone());
        facts.cdhashes.push(digest.chars().take(40).collect());
    }
}

const CODE_DIRECTORY_VERSION_MIN: u32 = 0x20001;
const CODE_DIRECTORY_VERSION_MAX: u32 = 0x2F000;

fn code_directory_header_size(version: u32) -> Option<usize> {
    if version < CODE_DIRECTORY_VERSION_MIN || version > CODE_DIRECTORY_VERSION_MAX {
        return None;
    }
    Some(if version >= 0x20600 {
        108
    } else if version >= 0x20500 {
        96
    } else if version >= 0x20400 {
        88
    } else if version >= 0x20300 {
        64
    } else if version >= 0x20200 {
        52
    } else if version >= 0x20100 {
        48
    } else {
        44
    })
}

fn hash_size_for_type(hash_type: u8) -> Option<usize> {
    match hash_type {
        1 | 3 => Some(20),
        2 => Some(32),
        4 => Some(48),
        _ => None,
    }
}

fn code_directory_spans(length: usize, header: usize, hash_offset: usize, hash_size: usize, n_special: usize, n_code: usize) -> Result<(), String> {
    if n_special == 0 && n_code == 0 {
        if hash_offset > length {
            return Err("Code directory hash offset is outside the directory.".into());
        }
        return Ok(());
    }
    let special_bytes = n_special.checked_mul(hash_size).ok_or("Code directory special-slot span overflows.")?;
    let special_start = hash_offset.checked_sub(special_bytes).ok_or("Code directory special slots overflow the hash offset.")?;
    if special_start < header {
        return Err("Code directory hash slots overlap the header.".into());
    }
    let code_bytes = n_code.checked_mul(hash_size).ok_or("Code directory code-slot span overflows.")?;
    let code_end = hash_offset.checked_add(code_bytes).ok_or("Code directory code-slot span overflows.")?;
    if code_end > length {
        return Err("Code directory code-slot span is outside the directory.".into());
    }
    Ok(())
}

fn identifier_fits(bytes: &[u8], offset: usize) -> bool {
    bytes.get(offset..).map(|rest| rest.contains(&0)).unwrap_or(false)
}

fn read_scatter(slot: &[u8], header: usize) -> Result<Option<Vec<ScatterRun>>, String> {
    let scatter_offset = be32(slot, 44) as usize;
    if scatter_offset == 0 {
        return Ok(None);
    }
    if scatter_offset < header || scatter_offset >= slot.len() {
        return Err("Code directory scatter offset is outside the directory.".into());
    }
    let mut runs = Vec::new();
    let mut at = scatter_offset;
    let mut guard = 0usize;
    loop {
        plist::check_deadline()?;
        guard += 1;
        if guard > 4_096 {
            return Err("Code directory scatter vector exceeds the entry budget.".into());
        }
        let end = at.checked_add(24).ok_or("Code directory scatter vector is truncated")?;
        if end > slot.len() {
            return Err("Code directory scatter vector is truncated.".into());
        }
        let count = be32(slot, at);
        let base = be32(slot, at + 4);
        let target_offset = u64::from_be_bytes(slot[at + 8..at + 16].try_into().unwrap());
        if count == 0 {
            return Ok(Some(runs));
        }
        let base_end = (base as u64).checked_add(count as u64).ok_or("Code directory scatter range overflows.")?;
        for prior in &runs {
            let prior_end = (prior.base as u64).saturating_add(prior.count as u64);
            if (base as u64) < prior_end && base_end > prior.base as u64 {
                return Err("Code directory scatter ranges overlap.".into());
            }
        }
        runs.push(ScatterRun { count, base, target_offset });
        at = end;
    }
}

fn cpu_matches(cpu: u32, sub: u32, inner_cpu: u32, inner_sub: u32) -> bool {
    const CPU_SUBTYPE_MASK: u32 = 0xff00_0000;
    cpu == inner_cpu && (sub & !CPU_SUBTYPE_MASK) == (inner_sub & !CPU_SUBTYPE_MASK)
}

const SIGNED_DATA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const SIGNING_TIME_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];

struct SignerRead {
    authorities: Vec<Json>,
    timestamp: Option<String>,
    notes: Vec<String>,
}

fn read_signer_facts(slot: &[u8]) -> Result<SignerRead, String> {
    if slot.len() < 8 || be32(slot, 0) != 0xFADE_0B01 {
        return Err("Signature slot is not a wrapped signature.".into());
    }
    let declared = be32(slot, 4) as usize;
    if declared < 8 || declared > slot.len() {
        return Err("Signature slot length is outside the blob.".into());
    }
    parse_signed_data(&slot[8..declared])
}

fn parse_signed_data(der: &[u8]) -> Result<SignerRead, String> {
    let (tag, body, rest) = der_next(der).ok_or("Signature encoding is truncated")?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("Signature encoding is not a single structure.".into());
    }
    let (tag, oid, rest) = der_next(body).ok_or("Signature content type is truncated")?;
    if tag != 0x06 || oid != SIGNED_DATA_OID {
        return Err("Signature content type is not signed data.".into());
    }
    let (tag, explicit_body, rest) = der_next(rest).ok_or("Signed data is truncated")?;
    if tag != 0xA0 || !rest.is_empty() {
        return Err("Signed data wrapper is truncated.".into());
    }
    let (tag, signed, rest) = der_next(explicit_body).ok_or("Signed data is truncated")?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("Signed data is truncated.".into());
    }
    let mut fields = Vec::new();
    let mut cursor = signed;
    while !cursor.is_empty() {
        if fields.len() >= 8 {
            return Err("Signed data has too many fields.".into());
        }
        let (tag, content, next) = der_next(cursor).ok_or("Signed data field is truncated")?;
        fields.push((tag, content));
        cursor = next;
    }
    if fields.len() < 4 || fields[0].0 != 0x02 || fields[1].0 != 0x31 || fields[2].0 != 0x30 {
        return Err("Signed data header was not recognized.".into());
    }
    let mut authorities = Vec::new();
    let mut notes = Vec::new();
    let mut timestamp = None;
    let mut saw_signers = false;
    for (tag, content) in fields.into_iter().skip(3) {
        match tag {
            0xA0 => collect_authorities(content, &mut authorities, &mut notes)?,
            0xA1 => {}
            0x31 => {
                saw_signers = true;
                match signing_time_from_infos(content, &mut notes) {
                    Ok(Some(value)) if timestamp.is_none() => timestamp = Some(value),
                    Ok(_) => {}
                    Err(error) => notes.push(error),
                }
            }
            _ => return Err("Signed data field was not recognized.".into()),
        }
    }
    if !saw_signers {
        return Err("Signed data is missing signer information.".into());
    }
    if authorities.is_empty() && timestamp.is_none() && notes.is_empty() {
        notes.push("The signature blob did not include certificate names or a signing time.".into());
    }
    Ok(SignerRead { authorities, timestamp, notes })
}

fn collect_authorities(body: &[u8], authorities: &mut Vec<Json>, notes: &mut Vec<String>) -> Result<(), String> {
    let mut cursor = body;
    let mut seen = 0usize;
    while !cursor.is_empty() {
        if seen >= 64 {
            notes.push("Certificate list stopped after 64 certificates.".into());
            break;
        }
        let (tag, content, next) = der_next(cursor).ok_or("Certificate encoding is truncated")?;
        cursor = next;
        seen += 1;
        if tag != 0x30 {
            continue;
        }
        match certificate_authority(content) {
            Some(row) => authorities.push(row),
            None => notes.push("A certificate subject was not decoded.".into()),
        }
    }
    Ok(())
}

fn certificate_authority(body: &[u8]) -> Option<Json> {
    let (tag, tbs, _) = der_next(body)?;
    if tag != 0x30 {
        return None;
    }
    let (subject, common) = subject_of(tbs)?;
    Some(obj(vec![
        ("subject", s(&subject)),
        ("common_name", common.map(|value| s(&value)).unwrap_or(Null)),
    ]))
}

fn subject_of(mut tbs: &[u8]) -> Option<(String, Option<String>)> {
    if tbs.first().copied() == Some(0xA0) {
        let (_, _, next) = der_next(tbs)?;
        tbs = next;
    }
    for _ in 0..4 {
        let (_, _, next) = der_next(tbs)?;
        tbs = next;
    }
    let (tag, name, _) = der_next(tbs)?;
    if tag != 0x30 {
        return None;
    }
    format_name(name)
}

fn format_name(mut name: &[u8]) -> Option<(String, Option<String>)> {
    let mut parts = Vec::new();
    let mut common = None;
    while !name.is_empty() {
        let (tag, rdn, next) = der_next(name)?;
        if tag != 0x31 {
            return None;
        }
        name = next;
        let mut values = Vec::new();
        let mut body = rdn;
        while !body.is_empty() {
            let (tag, atv, next) = der_next(body)?;
            if tag != 0x30 {
                return None;
            }
            body = next;
            let (tag, oid, rest) = der_next(atv)?;
            if tag != 0x06 {
                return None;
            }
            let (tag, raw, _) = der_next(rest)?;
            let text = decode_directory_string(tag, raw)?;
            if oid == [0x55, 0x04, 0x03] && common.is_none() {
                common = Some(text.clone());
            }
            values.push(format!("{}={}", oid_label(oid), escape_dn(&text)));
        }
        if values.is_empty() {
            return None;
        }
        parts.push(values.join("+"));
    }
    if parts.is_empty() {
        return None;
    }
    Some((parts.join(", "), common))
}

fn oid_label(oid: &[u8]) -> String {
    match oid {
        [0x55, 0x04, 0x03] => "CN".into(),
        [0x55, 0x04, 0x06] => "C".into(),
        [0x55, 0x04, 0x07] => "L".into(),
        [0x55, 0x04, 0x08] => "ST".into(),
        [0x55, 0x04, 0x0a] => "O".into(),
        [0x55, 0x04, 0x0b] => "OU".into(),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01] => "emailAddress".into(),
        _ => {
            let dotted = oid_dotted(oid);
            if dotted.is_empty() { "OID".into() } else { dotted }
        }
    }
}

fn oid_dotted(oid: &[u8]) -> String {
    if oid.is_empty() {
        return String::new();
    }
    let mut parts = vec![(oid[0] / 40).to_string(), (oid[0] % 40).to_string()];
    let mut value = 0u64;
    let mut open = false;
    for &byte in &oid[1..] {
        let Some(shifted) = value.checked_shl(7) else { return String::new(); };
        value = shifted | (byte & 0x7f) as u64;
        open = true;
        if byte & 0x80 == 0 {
            parts.push(value.to_string());
            value = 0;
            open = false;
        }
    }
    if open {
        return String::new();
    }
    parts.join(".")
}

fn decode_directory_string(tag: u8, raw: &[u8]) -> Option<String> {
    if raw.len() > 4_096 {
        return None;
    }
    match tag {
        0x0c | 0x12 | 0x13 | 0x16 | 0x1a => std::str::from_utf8(raw).ok().map(str::to_string),
        0x14 => Some(raw.iter().map(|byte| *byte as char).collect()),
        0x1e => {
            if raw.len() % 2 != 0 {
                return None;
            }
            let units: Vec<u16> = raw.chunks(2).map(|pair| u16::from_be_bytes([pair[0], pair[1]])).collect();
            String::from_utf16(&units).ok()
        }
        0x1c => {
            if raw.len() % 4 != 0 {
                return None;
            }
            let mut text = String::new();
            for chunk in raw.chunks(4) {
                let value = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                text.push(char::from_u32(value)?);
            }
            Some(text)
        }
        _ => None,
    }
}

fn escape_dn(value: &str) -> String {
    let special = value.chars().any(|ch| matches!(ch, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '#'))
        || value.starts_with(' ')
        || value.ends_with(' ');
    if !special {
        return value.to_string();
    }
    let mut out = String::from("\"");
    for ch in value.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn signing_time_from_infos(body: &[u8], notes: &mut Vec<String>) -> Result<Option<String>, String> {
    let mut cursor = body;
    let mut found = None;
    let mut count = 0usize;
    while !cursor.is_empty() {
        if count >= 32 {
            notes.push("Signer list stopped after 32 signers.".into());
            break;
        }
        count += 1;
        let (tag, content, next) = der_next(cursor).ok_or("Signer information is truncated")?;
        cursor = next;
        if tag != 0x30 {
            return Err("Signer information was not recognized".into());
        }
        if found.is_none() {
            found = signing_time_of_signer(content)?;
        }
    }
    Ok(found)
}

fn signing_time_of_signer(body: &[u8]) -> Result<Option<String>, String> {
    let mut cursor = body;
    let (tag, _, next) = der_next(cursor).ok_or("Signer version is truncated")?;
    if tag != 0x02 {
        return Err("Signer version was not recognized".into());
    }
    cursor = next;
    let (tag, _, next) = der_next(cursor).ok_or("Signer identifier is truncated")?;
    if tag != 0x30 && tag != 0x80 {
        return Err("Signer identifier was not recognized".into());
    }
    cursor = next;
    let (tag, _, next) = der_next(cursor).ok_or("Signer digest algorithm is truncated")?;
    if tag != 0x30 {
        return Err("Signer digest algorithm was not recognized".into());
    }
    cursor = next;
    if cursor.is_empty() {
        return Ok(None);
    }
    let (tag, content, _) = der_next(cursor).ok_or("Signer attributes are truncated")?;
    if tag != 0xA0 {
        return Ok(None);
    }
    signing_time_in_attributes(content)
}

fn signing_time_in_attributes(body: &[u8]) -> Result<Option<String>, String> {
    let mut cursor = body;
    while !cursor.is_empty() {
        let (tag, content, next) = der_next(cursor).ok_or("Signed attribute is truncated")?;
        cursor = next;
        if tag != 0x30 {
            return Err("Signed attribute was not recognized".into());
        }
        let (tag, oid, rest) = der_next(content).ok_or("Signed attribute type is truncated")?;
        if tag != 0x06 {
            return Err("Signed attribute type was not recognized".into());
        }
        if oid != SIGNING_TIME_OID {
            continue;
        }
        let (tag, values, _) = der_next(rest).ok_or("Signing time is truncated")?;
        if tag != 0x31 {
            return Err("Signing time was not recognized".into());
        }
        let (tag, raw, _) = der_next(values).ok_or("Signing time value is truncated")?;
        return match normalize_time(tag, raw) {
            Some(text) => Ok(Some(text)),
            None => Err("Signing time value was not recognized".into()),
        };
    }
    Ok(None)
}

fn normalize_time(tag: u8, raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let (year, rest) = if tag == 0x17 {
        if text.len() < 10 {
            return None;
        }
        let yy = text.get(0..2)?.parse::<u32>().ok()?;
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        (year, &text[2..])
    } else if tag == 0x18 {
        if text.len() < 12 {
            return None;
        }
        let year = text.get(0..4)?.parse::<u32>().ok()?;
        (year, &text[4..])
    } else {
        return None;
    };
    if rest.len() < 8 {
        return None;
    }
    let month: u32 = rest.get(0..2)?.parse().ok()?;
    let day: u32 = rest.get(2..4)?.parse().ok()?;
    let hour: u32 = rest.get(4..6)?.parse().ok()?;
    let minute: u32 = rest.get(6..8)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    let bytes = rest.as_bytes();
    let (second, zone) = if bytes.len() >= 10 && bytes[8].is_ascii_digit() && bytes[9].is_ascii_digit() {
        let second = rest.get(8..10)?.parse::<u32>().ok()?;
        if second > 60 {
            return None;
        }
        (second, rest.get(10..)?)
    } else {
        (0, rest.get(8..)?)
    };
    let zone = if zone.is_empty() || zone == "Z" {
        "Z".to_string()
    } else if (zone.starts_with('+') || zone.starts_with('-')) && zone.len() == 5 {
        let hour_off: u32 = zone.get(1..3)?.parse().ok()?;
        let minute_off: u32 = zone.get(3..5)?.parse().ok()?;
        if hour_off > 23 || minute_off > 59 {
            return None;
        }
        format!("{}{}:{}", &zone[0..1], &zone[1..3], &zone[3..5])
    } else {
        return None;
    };
    Some(format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{zone}"))
}

fn der_next(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (len, used) = der_length(input.get(1..)?)?;
    let start = 1 + used;
    let end = start.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[start..end], &input[end..]))
}

fn der_length(input: &[u8]) -> Option<(usize, usize)> {
    let first = *input.first()?;
    if first < 0x80 {
        return Some((first as usize, 1));
    }
    if first == 0x80 {
        return None;
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || input.len() < 1 + count {
        return None;
    }
    let mut value = 0usize;
    for byte in &input[1..1 + count] {
        value = value.checked_shl(8)?.checked_add(*byte as usize)?;
    }
    Some((value, 1 + count))
}

enum Check {
    Passed,
    Failed(String),
}

fn verify_code_pages(slice: &Slice, blob: &[u8], directory: &CodeDirectory, budget: &mut Budget) -> Result<Check, String> {
    if directory.n_code == 0 {
        if slice.bytes.is_empty() && directory.code_limit == 0 {
            return verify_special_slots(blob, directory, budget);
        }
        let reason = if directory.code_limit == 0 {
            "Code directory covers no code bytes of a nonempty image."
        } else {
            "Code directory code limit is not covered by any page hash."
        };
        return Ok(Check::Failed(reason.into()));
    }
    if directory.page_shift >= 63 {
        return Ok(Check::Failed("Code directory page size is not representable.".into()));
    }
    if directory.code_limit > slice.bytes.len() as u64 {
        return Ok(Check::Failed("Code directory code limit extends outside the slice.".into()));
    }
    if directory.page_shift == 0 {
        if directory.scatter.is_some() {
            return Ok(Check::Failed("Code directory scatter vector is not defined for an infinite page size.".into()));
        }
        if directory.n_code != 1 || directory.code_limit == 0 {
            return Ok(Check::Failed("Code directory code-slot count does not cover the code limit.".into()));
        }
        if !budget.walk()? {
            return Ok(Check::Failed("Code directory page hash verification stopped at the inspection budget.".into()));
        }
        let span = directory.code_limit as usize;
        let Some(page_bytes) = slice.bytes.get(..span) else {
            return Ok(Check::Failed("Code directory page 0 extends outside the slice".into()));
        };
        return match stored_page_hash_matches(directory, 0, page_bytes) {
            Check::Passed => verify_special_slots(blob, directory, budget),
            failed => Ok(failed),
        };
    }
    let page = 1u64 << directory.page_shift;
    if directory.scatter.is_none() {
        let expected = if directory.code_limit == 0 {
            0
        } else {
            match directory.code_limit.checked_add(page - 1) {
                Some(sum) => sum / page,
                None => return Ok(Check::Failed("Code directory page count overflows.".into())),
            }
        };
        if directory.n_code as u64 != expected {
            return Ok(Check::Failed("Code directory code-slot count does not cover the code limit.".into()));
        }
    } else if directory.code_limit == 0 {
        return Ok(Check::Failed("Code directory scatter vector has no code limit.".into()));
    }
    for index in 0..directory.n_code {
        if !budget.walk()? {
            return Ok(Check::Failed("Code directory page hash verification stopped at the inspection budget.".into()));
        }
        let offset = match mapped_page_offset(directory, index as u64, page) {
            Ok(value) => value,
            Err(reason) => return Ok(Check::Failed(reason)),
        };
        if offset >= directory.code_limit {
            return Ok(Check::Failed(format!("Code directory page {index} is outside the code limit")));
        }
        let span = page.min(directory.code_limit - offset) as usize;
        let start = offset as usize;
        let Some(end) = start.checked_add(span) else {
            return Ok(Check::Failed(format!("Code directory page {index} extends outside the slice")));
        };
        let Some(page_bytes) = slice.bytes.get(start..end) else {
            return Ok(Check::Failed(format!("Code directory page {index} extends outside the slice")));
        };
        if page_bytes.len() != span {
            return Ok(Check::Failed(format!("Code directory page {index} extends outside the slice")));
        }
        match stored_page_hash_matches(directory, index, page_bytes) {
            Check::Passed => {}
            failed => return Ok(failed),
        }
    }
    verify_special_slots(blob, directory, budget)
}

fn mapped_page_offset(directory: &CodeDirectory, index: u64, page: u64) -> Result<u64, String> {
    match &directory.scatter {
        None => index.checked_mul(page).ok_or_else(|| "Code directory page offset overflows.".to_string()),
        Some(runs) => {
            for run in runs {
                let start = run.base as u64;
                let end = start + run.count as u64;
                if index >= start && index < end {
                    let delta = index - start;
                    let bytes = delta.checked_mul(page).ok_or_else(|| "Code directory scatter offset overflows.".to_string())?;
                    return run.target_offset.checked_add(bytes).ok_or_else(|| "Code directory scatter offset overflows.".to_string());
                }
            }
            Err(format!("Code directory page {index} is not covered by the scatter vector"))
        }
    }
}

fn stored_page_hash_matches(directory: &CodeDirectory, index: usize, page_bytes: &[u8]) -> Check {
    let Some(digest) = digest_bytes(directory.hash_type, page_bytes) else {
        return Check::Failed("Code directory hash could not be computed.".into());
    };
    let Some(range) = code_hash_range(directory, index) else {
        return Check::Failed(format!("Code directory page {index} hash is outside the directory"));
    };
    if digest.as_slice() != &directory.bytes[range] {
        return Check::Failed(format!("Code directory page {index} hash does not match the file"));
    }
    Check::Passed
}

fn code_hash_range(directory: &CodeDirectory, index: usize) -> Option<std::ops::Range<usize>> {
    let at = directory.hash_offset.checked_add(index.checked_mul(directory.hash_size)?)?;
    let end = at.checked_add(directory.hash_size)?;
    if end > directory.bytes.len() { None } else { Some(at..end) }
}

fn special_hash_range(directory: &CodeDirectory, index: usize) -> Option<std::ops::Range<usize>> {
    let back = index.checked_mul(directory.hash_size)?;
    let at = directory.hash_offset.checked_sub(back)?;
    let end = at.checked_add(directory.hash_size)?;
    if end > directory.bytes.len() { None } else { Some(at..end) }
}

fn verify_special_slots(blob: &[u8], directory: &CodeDirectory, budget: &mut Budget) -> Result<Check, String> {
    if directory.n_special == 0 {
        return Ok(Check::Passed);
    }
    let slots = superblob_index(blob);
    for index in 1..=directory.n_special {
        if !budget.walk()? {
            return Ok(Check::Failed("Code directory special-slot verification stopped at the inspection budget.".into()));
        }
        let Some(range) = special_hash_range(directory, index) else {
            return Ok(Check::Failed(format!("Code directory special slot {index} is outside the directory")));
        };
        let stored = &directory.bytes[range];
        let kind = index as u32;
        match slots.iter().find(|item| item.0 == kind).and_then(|item| blob.get(item.1..item.2)) {
            Some(data) => {
                let Some(digest) = digest_bytes(directory.hash_type, data) else {
                    return Ok(Check::Failed("Code directory hash could not be computed.".into()));
                };
                if digest.as_slice() != stored {
                    return Ok(Check::Failed(format!("Code directory special slot {index} hash does not match")));
                }
            }
            None => {
                if stored.iter().any(|byte| *byte != 0) {
                    return Ok(Check::Failed(format!("Code directory special slot {index} is absent and its hash is not zero")));
                }
            }
        }
    }
    Ok(Check::Passed)
}

fn superblob_index(blob: &[u8]) -> Vec<(u32, usize, usize)> {
    if blob.len() < 12 || be32(blob, 0) != 0xFADE0CC0 {
        return Vec::new();
    }
    let length = be32(blob, 4) as usize;
    let count = be32(blob, 8) as usize;
    if length > blob.len() {
        return Vec::new();
    }
    let mut slots = Vec::new();
    for index in 0..count {
        let Some(at) = 12usize.checked_add(index.saturating_mul(8)) else { break };
        if at.checked_add(8).map(|next| next > length).unwrap_or(true) {
            break;
        }
        let kind = be32(blob, at);
        let offset = be32(blob, at + 4) as usize;
        if offset.checked_add(8).map(|next| next > length).unwrap_or(true) {
            continue;
        }
        let slot_len = be32(blob, offset + 4) as usize;
        let Some(end) = offset.checked_add(slot_len) else { continue };
        if end > length {
            continue;
        }
        slots.push((kind, offset, end));
    }
    slots
}

fn digest_bytes(hash_type: u8, data: &[u8]) -> Option<Vec<u8>> {
    let kind = if hash_type == 3 { 2 } else { hash_type };
    let mut raw = digest_full(kind, data)?;
    let size = hash_size_for_type(hash_type)?;
    if raw.len() < size {
        return None;
    }
    raw.truncate(size);
    Some(raw)
}

fn digest_full(hash_type: u8, data: &[u8]) -> Option<Vec<u8>> {
    if data.len() > (u64::MAX / 8) as usize {
        return None;
    }
    let hex = match hash_type {
        1 => sha1(data),
        2 => plist::sha256(data),
        4 => sha384(data),
        _ => return None,
    };
    decode_hex(&hex)
}

fn digest_prefix(hash_type: u8) -> Option<&'static [u8]> {
    match hash_type {
        1 => Some(&[0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14]),
        2 => Some(&[0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20]),
        4 => Some(&[0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30]),
        _ => None,
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut index = 0;
    while index < bytes.len() {
        let hi = hex_val(bytes[index])?;
        let lo = hex_val(bytes[index + 1])?;
        out.push((hi << 4) | lo);
        index += 2;
    }
    Some(out)
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSA_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const OID_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];

struct EmbeddedKey {
    modulus: Vec<u8>,
    exponent: Vec<u8>,
    serial: Vec<u8>,
    issuer: Vec<u8>,
    subject_key_id: Option<Vec<u8>>,
}

enum SignerId {
    IssuerSerial { issuer: Vec<u8>, serial: Vec<u8> },
    SubjectKey(Vec<u8>),
}

struct CmsParts {
    keys: Vec<EmbeddedKey>,
    signers: Vec<Vec<u8>>,
    content_type: Vec<u8>,
}

fn verify_cms(der: &[u8], content: &[u8]) -> Result<Check, String> {
    plist::check_deadline()?;
    let parsed = match cms_parts(der) {
        Ok(parts) => parts,
        Err(error) => return Ok(Check::Failed(format!("CMS signature was not verified: {error}"))),
    };
    if parsed.keys.is_empty() {
        return Ok(Check::Failed("CMS signature was not verified: signer key was not available.".into()));
    }
    if parsed.signers.is_empty() {
        return Ok(Check::Failed("CMS signature was not verified: signer information is missing.".into()));
    }
    if parsed.content_type.as_slice() != OID_DATA {
        return Ok(Check::Failed("CMS signature was not verified: encapsulated content type is not data.".into()));
    }
    let mut attempted = false;
    let mut identifier_miss = false;
    for signer_body in &parsed.signers {
        let material = match read_signer_material(signer_body) {
            Ok(material) => material,
            Err(error) => return Ok(Check::Failed(format!("CMS signature was not verified: {error}"))),
        };
        let mut saw_candidate = false;
        for key in parsed.keys.iter().filter(|key| signer_id_matches(&material.sid, key)) {
            saw_candidate = true;
            attempted = true;
            match signer_matches(&material, content, &key.modulus, &key.exponent, &parsed.content_type) {
                Ok(true) => return Ok(Check::Passed),
                Ok(false) => {}
                Err(error) => return Ok(Check::Failed(format!("CMS signature was not verified: {error}"))),
            }
        }
        if !saw_candidate {
            identifier_miss = true;
        }
    }
    let reason = if identifier_miss && !attempted {
        "CMS signature was not verified: signer identifier does not match an embedded certificate."
    } else if attempted {
        "CMS signature was not verified: the signature does not match the code directory."
    } else {
        "CMS signature was not verified: signer key was not available."
    };
    Ok(Check::Failed(reason.into()))
}

fn cms_parts(der: &[u8]) -> Result<CmsParts, String> {
    let (tag, body, rest) = der_next(der).ok_or("encoding is truncated")?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("encoding is not a single structure.".into());
    }
    let (tag, oid, rest) = der_next(body).ok_or("content type is truncated")?;
    if tag != 0x06 || oid != SIGNED_DATA_OID {
        return Err("content type is not signed data.".into());
    }
    let (tag, explicit_body, rest) = der_next(rest).ok_or("signed data is truncated")?;
    if tag != 0xA0 || !rest.is_empty() {
        return Err("signed data wrapper is truncated.".into());
    }
    let (tag, signed, rest) = der_next(explicit_body).ok_or("signed data is truncated")?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("signed data is truncated.".into());
    }
    let mut cursor = signed;
    let mut fields = Vec::new();
    while !cursor.is_empty() {
        if fields.len() >= 8 {
            return Err("signed data has too many fields.".into());
        }
        let (tag, content, next) = der_next(cursor).ok_or("signed data field is truncated")?;
        fields.push((tag, content.to_vec()));
        cursor = next;
    }
    if fields.len() < 4 || fields[0].0 != 0x02 || fields[1].0 != 0x31 || fields[2].0 != 0x30 {
        return Err("signed data header was not recognized.".into());
    }
    let content_type = encapsulated_content_type(&fields[2].1)?;
    let mut keys = Vec::new();
    let mut signers = Vec::new();
    for (tag, content) in fields.into_iter().skip(3) {
        match tag {
            0xA0 => keys.extend(rsa_keys_from_certificates(&content)),
            0xA1 => {}
            0x31 => {
                let mut signer_cursor = content.as_slice();
                while !signer_cursor.is_empty() {
                    if signers.len() >= 4 {
                        return Err("signer list exceeds the signer budget.".into());
                    }
                    let (tag, body, next) = der_next(signer_cursor).ok_or("signer information is truncated")?;
                    if tag != 0x30 {
                        return Err("signer information was not recognized.".into());
                    }
                    signers.push(body.to_vec());
                    signer_cursor = next;
                }
            }
            _ => return Err("signed data field was not recognized.".into()),
        }
    }
    Ok(CmsParts { keys, signers, content_type })
}

fn encapsulated_content_type(body: &[u8]) -> Result<Vec<u8>, String> {
    let (tag, oid, rest) = der_next(body).ok_or("encapsulated content type is truncated")?;
    if tag != 0x06 || oid.is_empty() {
        return Err("encapsulated content type was not recognized.".into());
    }
    if !rest.is_empty() {
        let (tag, _, trailing) = der_next(rest).ok_or("encapsulated content is truncated")?;
        if tag != 0xA0 || !trailing.is_empty() {
            return Err("encapsulated content was not recognized.".into());
        }
    }
    Ok(oid.to_vec())
}

fn rsa_keys_from_certificates(body: &[u8]) -> Vec<EmbeddedKey> {
    let mut keys = Vec::new();
    let mut cursor = body;
    let mut seen = 0usize;
    while !cursor.is_empty() && seen < 8 {
        let Some((tag, content, next)) = der_next(cursor) else { break };
        cursor = next;
        seen += 1;
        if tag == 0x30 {
            if let Some(key) = rsa_key_from_certificate(content) {
                keys.push(key);
            }
        }
    }
    keys
}

fn rsa_key_from_certificate(body: &[u8]) -> Option<EmbeddedKey> {
    let (tag, tbs, _) = der_next(body)?;
    if tag != 0x30 {
        return None;
    }
    let mut cursor = tbs;
    if cursor.first() == Some(&0xA0) {
        let (_, _, _, next) = der_span(cursor)?;
        cursor = next;
    }
    let (tag, serial_body, _, next) = der_span(cursor)?;
    if tag != 0x02 {
        return None;
    }
    let serial = unsigned_integer(serial_body)?;
    if serial.len() > 64 {
        return None;
    }
    cursor = next;
    let (_, _, _, next) = der_span(cursor)?;
    cursor = next;
    let (tag, _, issuer, next) = der_span(cursor)?;
    if tag != 0x30 || issuer.len() > 8_192 {
        return None;
    }
    let issuer = issuer.to_vec();
    cursor = next;
    let (_, _, _, next) = der_span(cursor)?;
    cursor = next;
    let (_, _, _, next) = der_span(cursor)?;
    cursor = next;
    let (tag, spki, _, next) = der_span(cursor)?;
    if tag != 0x30 {
        return None;
    }
    let (modulus, exponent) = rsa_key_from_spki(spki)?;
    let subject_key_id = subject_key_identifier(next);
    Some(EmbeddedKey { modulus, exponent, serial, issuer, subject_key_id })
}

fn subject_key_identifier(mut cursor: &[u8]) -> Option<Vec<u8>> {
    let mut fields = 0usize;
    while !cursor.is_empty() {
        fields += 1;
        if fields > 4 {
            return None;
        }
        let (tag, content, _, next) = der_span(cursor)?;
        cursor = next;
        if tag != 0xA3 {
            continue;
        }
        let (tag, extensions, rest) = der_next(content)?;
        if tag != 0x30 || !rest.is_empty() {
            return None;
        }
        let mut extensions = extensions;
        let mut found = None;
        let mut count = 0usize;
        while !extensions.is_empty() {
            count += 1;
            if count > 32 {
                return None;
            }
            let (tag, extension, next) = der_next(extensions)?;
            extensions = next;
            if tag != 0x30 {
                return None;
            }
            let (tag, oid, rest) = der_next(extension)?;
            if tag != 0x06 {
                return None;
            }
            let mut rest = rest;
            if rest.first().copied() == Some(0x01) {
                let (_, _, next) = der_next(rest)?;
                rest = next;
            }
            let (tag, value, trailing) = der_next(rest)?;
            if tag != 0x04 || !trailing.is_empty() {
                return None;
            }
            if oid == [0x55, 0x1d, 0x0e] {
                if found.is_some() {
                    return None;
                }
                let (tag, id, id_rest) = der_next(value)?;
                if tag != 0x04 || !id_rest.is_empty() || id.is_empty() || id.len() > 256 {
                    return None;
                }
                found = Some(id.to_vec());
            }
        }
        return found;
    }
    None
}

fn signer_id_matches(id: &SignerId, key: &EmbeddedKey) -> bool {
    match id {
        SignerId::IssuerSerial { issuer, serial } => key.issuer.as_slice() == issuer.as_slice() && key.serial.as_slice() == serial.as_slice(),
        SignerId::SubjectKey(id) => key.subject_key_id.as_deref() == Some(id.as_slice()),
    }
}

fn signer_identifier(tag: u8, body: &[u8]) -> Result<SignerId, String> {
    if tag == 0x30 {
        let (name_tag, _, issuer, next) = der_span(body).ok_or("signer identifier is truncated")?;
        if name_tag != 0x30 || issuer.len() > 8_192 {
            return Err("signer identifier was not recognized.".into());
        }
        let (serial_tag, serial_body, rest) = der_next(next).ok_or("signer serial is truncated")?;
        if serial_tag != 0x02 || !rest.is_empty() {
            return Err("signer identifier was not recognized.".into());
        }
        let serial = unsigned_integer(serial_body).ok_or("signer serial was not recognized.")?;
        if serial.len() > 64 {
            return Err("signer serial was not recognized.".into());
        }
        return Ok(SignerId::IssuerSerial { issuer: issuer.to_vec(), serial });
    }
    if tag == 0x80 && !body.is_empty() && body.len() <= 256 {
        return Ok(SignerId::SubjectKey(body.to_vec()));
    }
    Err("signer identifier was not recognized.".into())
}

fn rsa_key_from_spki(body: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (tag, alg, rest) = der_next(body)?;
    if tag != 0x30 {
        return None;
    }
    let oid = algorithm_oid(alg)?;
    if oid != OID_RSA {
        return None;
    }
    let (tag, bits, rest) = der_next(rest)?;
    if tag != 0x03 || !rest.is_empty() || bits.first() != Some(&0) || bits.len() < 2 {
        return None;
    }
    let (tag, key, rest) = der_next(&bits[1..])?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (tag, modulus, rest) = der_next(key)?;
    if tag != 0x02 {
        return None;
    }
    let (tag, exponent, rest) = der_next(rest)?;
    if tag != 0x02 || !rest.is_empty() {
        return None;
    }
    let modulus = unsigned_integer(modulus)?;
    let exponent = unsigned_integer(exponent)?;
    if !rsa_exponent_accepted(&modulus, &exponent) {
        return None;
    }
    Some((modulus, exponent))
}

fn canonical_be(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

fn rsa_exponent_accepted(modulus: &[u8], exponent: &[u8]) -> bool {
    let modulus = canonical_be(modulus);
    let exponent = canonical_be(exponent);
    if modulus.is_empty() || modulus.len() > 512 || exponent.is_empty() || exponent.len() > 8 {
        return false;
    }
    if exponent.last().copied().unwrap_or(0) % 2 == 0 {
        return false;
    }
    if exponent.len() == 1 && exponent[0] < 3 {
        return false;
    }
    match exponent.len().cmp(&modulus.len()) {
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Equal => exponent < modulus,
    }
}

fn unsigned_integer(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.is_empty() || bytes[0] & 0x80 != 0 {
        return None;
    }
    let mut body = bytes;
    if body.len() > 1 && body[0] == 0 {
        body = &body[1..];
    }
    if body.is_empty() || body.iter().all(|byte| *byte == 0) {
        return None;
    }
    Some(body.to_vec())
}

struct SignerMaterial<'a> {
    digest: u8,
    attrs: Option<&'a [u8]>,
    signature: &'a [u8],
    sid: SignerId,
}

fn read_signer_material(body: &[u8]) -> Result<SignerMaterial<'_>, String> {
    let mut cursor = body;
    let (tag, _, next) = der_next(cursor).ok_or("signer version is truncated")?;
    if tag != 0x02 {
        return Err("signer version was not recognized.".into());
    }
    cursor = next;
    let (tag, identifier, next) = der_next(cursor).ok_or("signer identifier is truncated")?;
    if tag != 0x30 && tag != 0x80 {
        return Err("signer identifier was not recognized.".into());
    }
    let sid = signer_identifier(tag, identifier)?;
    cursor = next;
    let (tag, digest_body, next) = der_next(cursor).ok_or("digest algorithm is truncated")?;
    if tag != 0x30 {
        return Err("digest algorithm was not recognized.".into());
    }
    let digest = hash_kind(digest_body).ok_or("digest algorithm is not supported.")?;
    cursor = next;
    let mut attrs = None;
    if cursor.first() == Some(&0xA0) {
        let (tag, _, tlv, next) = der_span(cursor).ok_or("signed attributes are truncated")?;
        if tag != 0xA0 {
            return Err("signed attributes were not recognized.".into());
        }
        attrs = Some(tlv);
        cursor = next;
    }
    let (tag, sig_alg, next) = der_next(cursor).ok_or("signature algorithm is truncated")?;
    if tag != 0x30 {
        return Err("signature algorithm was not recognized.".into());
    }
    let sig_kind = rsa_signature_kind(sig_alg).ok_or("signature algorithm is not an RSA signature.")?;
    if sig_kind != digest {
        return Err("signature algorithm does not match the digest algorithm.".into());
    }
    cursor = next;
    let (tag, signature, _) = der_next(cursor).ok_or("signature value is truncated")?;
    if tag != 0x04 || signature.is_empty() {
        return Err("signature value was not recognized.".into());
    }
    Ok(SignerMaterial { digest, attrs, signature, sid })
}

fn algorithm_oid(body: &[u8]) -> Option<&[u8]> {
    let (tag, oid, _) = der_next(body)?;
    if tag == 0x06 { Some(oid) } else { None }
}

fn hash_kind(body: &[u8]) -> Option<u8> {
    match algorithm_oid(body)? {
        oid if oid == OID_SHA1 => Some(1),
        oid if oid == OID_SHA256 => Some(2),
        oid if oid == OID_SHA384 => Some(4),
        _ => None,
    }
}

fn rsa_signature_kind(body: &[u8]) -> Option<u8> {
    match algorithm_oid(body)? {
        oid if oid == OID_RSA_SHA1 => Some(1),
        oid if oid == OID_RSA_SHA256 => Some(2),
        oid if oid == OID_RSA_SHA384 => Some(4),
        _ => None,
    }
}

fn der_span(input: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let (tag, content, rest) = der_next(input)?;
    let tlv_len = input.len() - rest.len();
    Some((tag, content, &input[..tlv_len], rest))
}

fn signer_matches(material: &SignerMaterial, content: &[u8], modulus: &[u8], exponent: &[u8], content_type: &[u8]) -> Result<bool, String> {
    plist::check_deadline()?;
    let content_hash = match digest_full(material.digest, content) {
        Some(hash) => hash,
        None => return Ok(false),
    };
    let signed_hash = if let Some(attrs) = material.attrs {
        let Some(values) = attribute_value(attrs, OID_CONTENT_TYPE)? else {
            return Err("signed attributes omit the content type.".into());
        };
        let (tag, oid) = single_value(values)?;
        if tag != 0x06 || oid != content_type {
            return Err("signed content type does not match the encapsulated content.".into());
        }
        let Some(values) = attribute_value(attrs, OID_MESSAGE_DIGEST)? else {
            return Ok(false);
        };
        let (tag, digest) = single_value(values)?;
        if tag != 0x04 || digest != content_hash.as_slice() {
            return Ok(false);
        }
        let mut encoded = attrs.to_vec();
        if encoded.first().copied() != Some(0xA0) {
            return Ok(false);
        }
        encoded[0] = 0x31;
        match digest_full(material.digest, &encoded) {
            Some(hash) => hash,
            None => return Ok(false),
        }
    } else {
        content_hash
    };
    let Some(prefix) = digest_prefix(material.digest) else {
        return Ok(false);
    };
    pkcs1_verify(modulus, exponent, material.signature, prefix, &signed_hash)
}

fn attribute_value<'a>(attrs_tlv: &'a [u8], oid: &[u8]) -> Result<Option<&'a [u8]>, String> {
    let (tag, content, _) = der_next(attrs_tlv).ok_or("signed attributes are truncated")?;
    if tag != 0xA0 {
        return Err("signed attributes were not recognized.".into());
    }
    let mut cursor = content;
    let mut found = None;
    let mut count = 0usize;
    while !cursor.is_empty() {
        if count >= 32 {
            return Err("signed attributes exceed the attribute budget.".into());
        }
        count += 1;
        let (tag, body, next) = der_next(cursor).ok_or("signed attribute is truncated")?;
        cursor = next;
        if tag != 0x30 {
            return Err("signed attribute was not recognized.".into());
        }
        let (tag, attr_oid, rest) = der_next(body).ok_or("signed attribute type is truncated")?;
        if tag != 0x06 {
            return Err("signed attribute type was not recognized.".into());
        }
        if attr_oid != oid {
            continue;
        }
        if found.is_some() {
            return Err("signed attribute is repeated.".into());
        }
        let (tag, values, _) = der_next(rest).ok_or("signed attribute value is truncated")?;
        if tag != 0x31 {
            return Err("signed attribute value was not recognized.".into());
        }
        found = Some(values);
    }
    Ok(found)
}

fn single_value(set_body: &[u8]) -> Result<(u8, &[u8]), String> {
    let (tag, value, rest) = der_next(set_body).ok_or("attribute value is truncated")?;
    if !rest.is_empty() {
        return Err("attribute value is not a single value.".into());
    }
    Ok((tag, value))
}

fn pkcs1_verify(modulus: &[u8], exponent: &[u8], signature: &[u8], prefix: &[u8], hash: &[u8]) -> Result<bool, String> {
    plist::check_deadline()?;
    if !rsa_exponent_accepted(modulus, exponent) || signature.len() != modulus.len() {
        return Ok(false);
    }
    let n = Nat::from_be(modulus);
    let e = Nat::from_be(exponent);
    let s = Nat::from_be(signature);
    if n.is_zero() || e.is_zero() || s.cmp(&n) != std::cmp::Ordering::Less {
        return Ok(false);
    }
    let encoded = s.modexp(&e, &n).to_be(modulus.len());
    Ok(pkcs1_matches(&encoded, prefix, hash))
}

fn pkcs1_matches(encoded: &[u8], prefix: &[u8], hash: &[u8]) -> bool {
    let tail = prefix.len().saturating_add(hash.len());
    if encoded.len() < tail.saturating_add(11) {
        return false;
    }
    if encoded[0] != 0x00 || encoded[1] != 0x01 {
        return false;
    }
    let separator = encoded.len() - tail - 1;
    if separator < 10 || encoded[separator] != 0x00 {
        return false;
    }
    if encoded[2..separator].iter().any(|byte| *byte != 0xff) {
        return false;
    }
    let digest_info = &encoded[separator + 1..];
    digest_info.len() == tail && &digest_info[..prefix.len()] == prefix && &digest_info[prefix.len()..] == hash
}

#[derive(Clone)]
struct Nat {
    limb: Vec<u32>,
}

impl Nat {
    fn zero() -> Self {
        Self { limb: vec![0] }
    }

    fn from_u32(value: u32) -> Self {
        Self { limb: vec![value] }
    }

    fn is_zero(&self) -> bool {
        self.limb.iter().all(|limb| *limb == 0)
    }

    fn normalized(mut self) -> Self {
        while self.limb.len() > 1 && self.limb.last() == Some(&0) {
            self.limb.pop();
        }
        if self.limb.is_empty() {
            self.limb.push(0);
        }
        self
    }

    fn from_be(bytes: &[u8]) -> Self {
        let mut limb = Vec::new();
        let mut acc = 0u32;
        let mut shift = 0u32;
        for &byte in bytes.iter().rev() {
            acc |= (byte as u32) << shift;
            shift += 8;
            if shift == 32 {
                limb.push(acc);
                acc = 0;
                shift = 0;
            }
        }
        if shift != 0 {
            limb.push(acc);
        }
        if limb.is_empty() {
            limb.push(0);
        }
        Self { limb }.normalized()
    }

    fn to_be(&self, width: usize) -> Vec<u8> {
        let mut out = vec![0u8; width];
        for (index, limb) in self.limb.iter().enumerate() {
            for byte in 0..4 {
                let at = index * 4 + byte;
                if at < width {
                    out[width - 1 - at] = (*limb >> (8 * byte)) as u8;
                }
            }
        }
        out
    }

    fn significant(&self) -> usize {
        self.limb.iter().rposition(|limb| *limb != 0).map(|index| index + 1).unwrap_or(0)
    }

    fn cmp(&self, other: &Nat) -> std::cmp::Ordering {
        let left = self.significant();
        let right = other.significant();
        if left != right {
            return left.cmp(&right);
        }
        for index in (0..left).rev() {
            let av = self.limb[index];
            let bv = other.limb[index];
            if av != bv {
                return av.cmp(&bv);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn bit_len(&self) -> usize {
        let sig = self.significant();
        if sig == 0 {
            return 0;
        }
        let top = self.limb[sig - 1];
        (sig - 1) * 32 + (32 - top.leading_zeros() as usize)
    }

    fn bit(&self, index: usize) -> bool {
        let limb = index / 32;
        let offset = index % 32;
        self.limb.get(limb).map(|value| value & (1u32 << offset) != 0).unwrap_or(false)
    }

    fn add(&self, other: &Nat) -> Nat {
        let count = self.limb.len().max(other.limb.len());
        let mut limb = Vec::with_capacity(count + 1);
        let mut carry = 0u64;
        for index in 0..count {
            let left = self.limb.get(index).copied().unwrap_or(0) as u64;
            let right = other.limb.get(index).copied().unwrap_or(0) as u64;
            let cur = left + right + carry;
            limb.push(cur as u32);
            carry = cur >> 32;
        }
        if carry != 0 {
            limb.push(carry as u32);
        }
        Nat { limb }.normalized()
    }

    fn add_u32(&self, value: u32) -> Nat {
        self.add(&Nat::from_u32(value))
    }

    fn sub(&self, other: &Nat) -> Nat {
        let mut limb = self.limb.clone();
        let mut borrow = 0i64;
        for index in 0..limb.len() {
            let right = other.limb.get(index).copied().unwrap_or(0) as i64;
            let cur = limb[index] as i64 - right - borrow;
            if cur < 0 {
                limb[index] = (cur + (1i64 << 32)) as u32;
                borrow = 1;
            } else {
                limb[index] = cur as u32;
                borrow = 0;
            }
        }
        Nat { limb }.normalized()
    }

    fn mul(&self, other: &Nat) -> Nat {
        if self.is_zero() || other.is_zero() {
            return Nat::zero();
        }
        let mut limb = vec![0u32; self.limb.len() + other.limb.len() + 1];
        for i in 0..self.limb.len() {
            let mut carry = 0u64;
            for j in 0..other.limb.len() {
                let cur = limb[i + j] as u64 + (self.limb[i] as u64) * (other.limb[j] as u64) + carry;
                limb[i + j] = cur as u32;
                carry = cur >> 32;
            }
            let mut k = i + other.limb.len();
            while carry != 0 {
                let cur = limb[k] as u64 + carry;
                limb[k] = cur as u32;
                carry = cur >> 32;
                k += 1;
            }
        }
        Nat { limb }.normalized()
    }

    fn shl1(&self) -> Nat {
        if self.is_zero() {
            return Nat::zero();
        }
        let mut limb = Vec::with_capacity(self.limb.len() + 1);
        let mut carry = 0u32;
        for value in &self.limb {
            limb.push((value << 1) | carry);
            carry = value >> 31;
        }
        if carry != 0 {
            limb.push(carry);
        }
        Nat { limb }.normalized()
    }

    fn modulo(&self, modulus: &Nat) -> Nat {
        if modulus.is_zero() || self.cmp(modulus) == std::cmp::Ordering::Less {
            return self.clone().normalized();
        }
        let mut rem = Nat::zero();
        for index in (0..self.bit_len()).rev() {
            rem = rem.shl1();
            if self.bit(index) {
                rem = rem.add_u32(1);
            }
            if rem.cmp(modulus) != std::cmp::Ordering::Less {
                rem = rem.sub(modulus);
            }
        }
        rem.normalized()
    }

    fn modexp(&self, exp: &Nat, modulus: &Nat) -> Nat {
        if modulus.is_zero() {
            return Nat::zero();
        }
        if exp.is_zero() {
            return if modulus.cmp(&Nat::from_u32(1)) == std::cmp::Ordering::Equal { Nat::zero() } else { Nat::from_u32(1) };
        }
        let mut result = Nat::from_u32(1);
        let base = self.modulo(modulus);
        for index in (0..exp.bit_len()).rev() {
            result = result.mul(&result).modulo(modulus);
            if exp.bit(index) {
                result = result.mul(&base).modulo(modulus);
            }
        }
        result
    }
}

fn read_requirements(blob: &[u8]) -> Option<String> {
    if blob.len() < 12 {
        return None;
    }
    let count = be32(blob, 8) as usize;
    if count > 4_096 {
        return None;
    }
    let index_end = count.checked_mul(8)?.checked_add(12)?;
    if index_end > blob.len() {
        return None;
    }
    let mut designated = None;
    for index in 0..count {
        let at = 12usize.checked_add(index.checked_mul(8)?)?;
        let kind = be32(blob, at);
        let offset = be32(blob, at.checked_add(4)?) as usize;
        if kind == 3 {
            designated = Some(offset);
        }
    }
    let offset = designated?;
    let header_end = offset.checked_add(8)?;
    if header_end > blob.len() || be32(blob, offset) != 0xFADE0C00 {
        return None;
    }
    let length = be32(blob, offset.checked_add(4)?) as usize;
    let body_end = offset.checked_add(length)?;
    if body_end > blob.len() || length < 8 {
        return None;
    }
    let mut cursor = header_end;
    render_expr(blob, &mut cursor, body_end)
}

fn render_expr(blob: &[u8], cursor: &mut usize, end: usize) -> Option<String> {
    render_expr_at(blob, cursor, end, 0, &mut 0)
}

fn render_expr_at(blob: &[u8], cursor: &mut usize, end: usize, depth: usize, nodes: &mut usize) -> Option<String> {
    if depth > 64 || *nodes >= 4_096 {
        return None;
    }
    *nodes += 1;
    let next = (*cursor).checked_add(4)?;
    if next > end {
        return None;
    }
    let op = be32(blob, *cursor);
    *cursor = next;
    match op {
        0 => Some("false".into()),
        1 => Some("true".into()),
        2 => {
            let text = expr_string(blob, cursor, end)?;
            Some(format!("identifier \"{text}\""))
        }
        3 => Some("anchor apple".into()),
        6 | 7 => {
            let left = render_expr_at(blob, cursor, end, depth + 1, nodes)?;
            let right = render_expr_at(blob, cursor, end, depth + 1, nodes)?;
            if left.len().saturating_add(right.len()) > 65_536 {
                return None;
            }
            Some(format!("({left}) {} ({right})", if op == 6 { "and" } else { "or" }))
        }
        9 => {
            let inner = render_expr_at(blob, cursor, end, depth + 1, nodes)?;
            if inner.len() > 65_536 {
                return None;
            }
            Some(format!("!({inner})"))
        }
        15 => Some("anchor apple generic".into()),
        _ => None,
    }
}

fn expr_string(blob: &[u8], cursor: &mut usize, end: usize) -> Option<String> {
    let len_at = (*cursor).checked_add(4)?;
    if len_at > end {
        return None;
    }
    let length = be32(blob, *cursor) as usize;
    *cursor = len_at;
    if length > 4_096 {
        return None;
    }
    let text_end = (*cursor).checked_add(length)?;
    if text_end > end {
        return None;
    }
    let text = std::str::from_utf8(&blob[*cursor..text_end]).ok()?.trim_end_matches('\0').to_string();
    let padded = (*cursor).checked_add(length.saturating_add(3) & !3)?;
    if padded > end {
        return None;
    }
    *cursor = padded;
    Some(text)
}

fn code_signature_range(slice: &Slice) -> Result<Option<(usize, usize)>, String> {
    let header = if slice.wide { 32usize } else { 28 };
    let Ok(ncmds) = read_u32(&slice.bytes, 16, slice.little) else {
        return Ok(None);
    };
    let Ok(sizeofcmds) = read_u32(&slice.bytes, 20, slice.little) else {
        return Ok(None);
    };
    let mut at = header;
    let end = header.saturating_add(sizeofcmds as usize).min(slice.bytes.len());
    let mut walked = 0usize;
    for index in 0..ncmds {
        plist::check_deadline()?;
        walked += 1;
        if walked > WALK_LIMIT {
            return Ok(None);
        }
        let command = match read_command(&slice.bytes, index, at, end, slice.wide, slice.little) {
            Ok(command) => command,
            Err(_) => return Ok(None),
        };
        if command.cmd & 0x7fff_ffff == 0x1d {
            let dataoff = read_u32(&slice.bytes, command.at + 8, slice.little).map(|value| value as usize).unwrap_or(0);
            let datasize = read_u32(&slice.bytes, command.at + 12, slice.little).map(|value| value as usize).unwrap_or(0);
            return Ok(Some((dataoff, datasize)));
        }
        at = command.at + command.size;
    }
    Ok(None)
}

struct SegmentDecoded {
    row: Json,
    name: Option<String>,
    vmaddr: u64,
    sections_complete: bool,
}

fn read_segment(body: &[u8], wide: bool, little: bool, budget: &mut Budget) -> Result<Option<SegmentDecoded>, String> {
    let need = if wide { 72 } else { 56 };
    if body.len() < need {
        return Ok(None);
    }
    let (name, name_hex) = fixed_name(body, 8, 16);
    let (vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects) = if wide {
        (
            read_u64(body, 24, little).map_err(|_| "Segment address is truncated".to_string())?,
            read_u64(body, 32, little).map_err(|_| "Segment size is truncated".to_string())?,
            read_u64(body, 40, little).map_err(|_| "Segment file offset is truncated".to_string())?,
            read_u64(body, 48, little).map_err(|_| "Segment file size is truncated".to_string())?,
            read_u32(body, 56, little).map_err(|_| "Segment permissions are truncated".to_string())?,
            read_u32(body, 60, little).map_err(|_| "Segment permissions are truncated".to_string())?,
            read_u32(body, 64, little).map_err(|_| "Segment section count is truncated".to_string())?,
        )
    } else {
        (
            read_u32(body, 24, little).map_err(|_| "Segment address is truncated".to_string())? as u64,
            read_u32(body, 28, little).map_err(|_| "Segment size is truncated".to_string())? as u64,
            read_u32(body, 32, little).map_err(|_| "Segment file offset is truncated".to_string())? as u64,
            read_u32(body, 36, little).map_err(|_| "Segment file size is truncated".to_string())? as u64,
            read_u32(body, 40, little).map_err(|_| "Segment permissions are truncated".to_string())?,
            read_u32(body, 44, little).map_err(|_| "Segment permissions are truncated".to_string())?,
            read_u32(body, 48, little).map_err(|_| "Segment section count is truncated".to_string())?,
        )
    };
    let section_size = if wide { 80 } else { 68 };
    let declared = nsects as u64;
    let mut sections = Vec::new();
    let mut at = need;
    let mut sections_complete = true;
    for _ in 0..nsects {
        let next = match at.checked_add(section_size) {
            Some(value) if value <= body.len() => value,
            _ => return Ok(None),
        };
        if !budget.walk()? || !budget.row() {
            sections_complete = false;
            break;
        }
        let Some(section) = read_section(&body[at..next], wide, little) else {
            return Ok(None);
        };
        sections.push(section);
        at = next;
    }
    if sections.len() as u64 != declared {
        sections_complete = false;
    }
    let notes = if sections_complete {
        Vec::new()
    } else {
        vec!["Section rows stopped before the declared count.".to_string()]
    };
    let mut fields = vec![
        ("name", name.as_ref().map(|value| s(value)).unwrap_or(Null)),
        ("vm_address", s(&format!("0x{vmaddr:x}"))),
        ("vm_size", fit(vmsize)),
        ("file_offset", fit(fileoff)),
        ("file_size", fit(filesize)),
        ("maximum_permissions", prot(maxprot)),
        ("initial_permissions", prot(initprot)),
        ("sections", coverage(sections, Some(declared), sections_complete, notes)),
    ];
    if let Some(hex) = name_hex {
        fields.push(("name_bytes_hex", s(&hex)));
    }
    Ok(Some(SegmentDecoded { row: obj(fields), name, vmaddr, sections_complete }))
}

fn read_section(body: &[u8], wide: bool, little: bool) -> Option<Json> {
    let (name, name_hex) = fixed_name(body, 0, 16);
    let (segment, segment_hex) = fixed_name(body, 16, 16);
    let (address, size, file_offset, align, flags) = if wide {
        (
            read_u64(body, 32, little).ok()?,
            read_u64(body, 40, little).ok()?,
            read_u32(body, 48, little).ok()? as u64,
            read_u32(body, 52, little).ok()?,
            read_u32(body, 64, little).ok()?,
        )
    } else {
        (
            read_u32(body, 32, little).ok()? as u64,
            read_u32(body, 36, little).ok()? as u64,
            read_u32(body, 40, little).ok()? as u64,
            read_u32(body, 44, little).ok()?,
            read_u32(body, 56, little).ok()?,
        )
    };
    let mut fields = vec![
        ("segment", segment.map(|value| s(&value)).unwrap_or(Null)),
        ("name", name.map(|value| s(&value)).unwrap_or(Null)),
        ("address", s(&format!("0x{address:x}"))),
        ("size", fit(size)),
        ("file_offset", fit(file_offset)),
        ("alignment", if align < 63 { fit(1u64 << align) } else { Null }),
        ("flags", Arr(section_flags(flags).into_iter().map(|item| s(item)).collect())),
    ];
    if let Some(hex) = name_hex {
        fields.push(("name_bytes_hex", s(&hex)));
    }
    if let Some(hex) = segment_hex {
        fields.push(("segment_bytes_hex", s(&hex)));
    }
    Some(obj(fields))
}

fn read_dylib(body: &[u8], little: bool, cmd: u32) -> Option<Json> {
    let name_offset = read_u32(body, 8, little).ok()? as usize;
    if name_offset >= body.len() {
        return None;
    }
    let path = cstring(body, name_offset)?;
    let current = read_u32(body, 16, little).ok()?;
    let compat = read_u32(body, 20, little).ok()?;
    Some(obj(vec![
        ("path", s(&path)),
        ("kind", s(command_name(cmd))),
        ("current_version", s(&packed_version(current))),
        ("compatibility_version", s(&packed_version(compat))),
    ]))
}

fn symbols(
    bytes: &[u8],
    little: bool,
    wide: bool,
    symtab: Option<(u32, u32, u32, u32)>,
    export_trie: Option<(u32, u32)>,
    binds: &[(u32, u32, bool)],
    chained: Option<(u32, u32)>,
    commands_intact: bool,
    image_base: u64,
    budget: &mut Budget,
) -> Result<(Json, Json, Vec<String>), String> {
    let mut notes = Vec::new();
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut import_total = 0usize;
    let mut export_total = 0usize;
    let mut kept_imports = 0usize;
    let mut kept_exports = 0usize;
    let mut saw_structure = false;
    let mut incomplete = false;
    if let Some((off, count, stroff, strsize)) = symtab {
        saw_structure = true;
        let step = if wide { 16 } else { 12 };
        let table_end = (stroff as usize).saturating_add(strsize as usize).min(bytes.len());
        for index in 0..count as usize {
            if index >= 1_000_000 || !budget.walk()? {
                incomplete = true;
                notes.push("Symbol-table decoding stopped at the inspection budget.".into());
                break;
            }
            let entry = (off as usize).checked_add(index.saturating_mul(step)).unwrap_or(usize::MAX);
            if entry.checked_add(step).map(|next| next > bytes.len()).unwrap_or(true) {
                notes.push("A symbol record was outside the slice.".into());
                incomplete = true;
                break;
            }
            let name_off = read_u32(bytes, entry, little).unwrap_or(0) as u64;
            let n_type = bytes.get(entry + 4).copied().unwrap_or(0);
            let n_desc = read_u16(bytes, entry + 6, little).unwrap_or(0);
            let value = if wide { read_u64(bytes, entry + 8, little).unwrap_or(0) } else { read_u32(bytes, entry + 8, little).unwrap_or(0) as u64 };
            let name = match table_name(bytes, stroff as usize, strsize as usize, name_off, table_end) {
                TableName::Text(text) => text,
                TableName::Empty => continue,
                TableName::Invalid => {
                    if !incomplete {
                        notes.push("A symbol name is outside the string table.".into());
                    }
                    incomplete = true;
                    continue;
                }
            };
            let external = n_type & 0x01 != 0;
            let kind = n_type & 0x0e;
            if !external {
                continue;
            }
            let weak = n_desc & 0x80 != 0 || n_desc & 0x40 != 0;
            let ordinal = sign_extend_ordinal((n_desc >> 8) as u64, 8);
            if kind == 0 && value != 0 {
                import_total += 1;
                if kept_imports < LIST_ROWS && budget.row() {
                    imports.push(import_row(&name, None, weak, "symbol-table", None, ordinal, Some(value)));
                    kept_imports += 1;
                }
            } else if kind == 0 || kind == 0x0c {
                import_total += 1;
                if kept_imports < LIST_ROWS && budget.row() {
                    imports.push(import_row(&name, Some(value), weak, "symbol-table", None, ordinal, None));
                    kept_imports += 1;
                }
            } else if kind == 0x0a {
                match table_name(bytes, stroff as usize, strsize as usize, value, table_end) {
                    TableName::Text(target) => {
                        export_total += 1;
                        if kept_exports < LIST_ROWS && budget.row() {
                            exports.push(symbol_row(&name, None, weak, Null, "symbol-table", None, Some(&target)));
                            kept_exports += 1;
                        }
                    }
                    TableName::Empty | TableName::Invalid => {
                        if !incomplete {
                            notes.push("An indirect symbol target is outside the string table.".into());
                        }
                        incomplete = true;
                    }
                }
            } else if kind == 0x02 || kind == 0x0e {
                export_total += 1;
                if kept_exports < LIST_ROWS && budget.row() {
                    exports.push(symbol_row(&name, Some(value), weak, Null, "symbol-table", None, None));
                    kept_exports += 1;
                }
            } else {
                if !incomplete {
                    notes.push("A symbol type is not recognized.".into());
                }
                incomplete = true;
            }
        }
    }
    if let Some((off, size)) = export_trie {
        saw_structure = true;
        match decode_export_trie(bytes, off, size, image_base, budget) {
            Ok((rows, total, full)) => {
                export_total += total;
                for row in rows {
                    if kept_exports < LIST_ROWS && budget.row() {
                        exports.push(row);
                        kept_exports += 1;
                    }
                }
                if !full {
                    incomplete = true;
                }
            }
            Err(error) if timed_out(&error) => return Err(error),
            Err(error) => {
                incomplete = true;
                notes.push(error);
            }
        }
    }
    for (off, size, lazy) in binds {
        saw_structure = true;
        match decode_bind(bytes, *off, *size, *lazy, budget) {
            Ok((rows, total, full)) => {
                import_total += total;
                for row in rows {
                    if kept_imports < LIST_ROWS && budget.row() {
                        imports.push(row);
                        kept_imports += 1;
                    }
                }
                if !full {
                    incomplete = true;
                    notes.push("Bind stream decoding stopped before every entry was read.".into());
                }
            }
            Err(error) if timed_out(&error) => return Err(error),
            Err(error) => {
                incomplete = true;
                notes.push(error);
            }
        }
    }
    if let Some((off, size)) = chained {
        saw_structure = true;
        match decode_chained_imports(bytes, off, size, little, budget) {
            Ok((rows, total, full)) => {
                import_total += total;
                for row in rows {
                    if kept_imports < LIST_ROWS && budget.row() {
                        imports.push(row);
                        kept_imports += 1;
                    }
                }
                if !full {
                    incomplete = true;
                    notes.push("Chained fixup import names were not fully decoded.".into());
                }
                notes.push("Chained fixup imports were read. Pointer chains themselves were not expanded.".into());
            }
            Err(error) if timed_out(&error) => return Err(error),
            Err(error) => {
                incomplete = true;
                notes.push(error);
            }
        }
    }
    let mut coverage_limits = Vec::new();
    if !commands_intact {
        incomplete = true;
        let note = "Load commands were malformed, so symbol coverage is incomplete.".to_string();
        notes.push(note.clone());
        coverage_limits.push(note);
    }
    if !saw_structure {
        return Ok((
            coverage(Vec::new(), Some(0), commands_intact, coverage_limits.clone()),
            coverage(Vec::new(), Some(0), commands_intact, coverage_limits),
            notes,
        ));
    }
    let import_cover = coverage(imports, Some(import_total as u64), !incomplete && kept_imports == import_total, coverage_limits.clone());
    let export_cover = coverage(exports, Some(export_total as u64), !incomplete && kept_exports == export_total, coverage_limits);
    Ok((import_cover, export_cover, notes))
}

fn decode_export_trie(bytes: &[u8], off: u32, size: u32, image_base: u64, budget: &mut Budget) -> Result<(Vec<Json>, usize, bool), String> {
    let start = off as usize;
    let end = start.checked_add(size as usize).ok_or("Export trie extent overflows")?;
    if end > bytes.len() {
        return Err("Export trie extends outside the slice".into());
    }
    let trie = &bytes[start..end];
    let mut rows = Vec::new();
    let mut total = 0usize;
    let mut full = true;
    let mut stack = vec![(0usize, String::new())];
    let mut seen = std::collections::BTreeSet::new();
    let mut visits = 0usize;
    while let Some((node, prefix)) = stack.pop() {
        if !budget.walk()? {
            full = false;
            break;
        }
        visits += 1;
        if visits > 100_000 || stack.len() > 4_096 || !seen.insert(node) {
            full = false;
            break;
        }
        let mut cursor = node;
        let terminal = uleb(trie, &mut cursor).ok_or("Export trie terminal size is truncated")?;
        if terminal > 0 {
            if terminal > trie.len() as u64 || cursor.saturating_add(terminal as usize) > trie.len() {
                return Err("Export trie terminal extends outside the trie".into());
            }
            let info_end = cursor + terminal as usize;
            let info = &trie[cursor..info_end];
            cursor = info_end;
            let terminal = parse_export_terminal(info)?;
            if terminal.partial {
                full = false;
            }
            let place = |value: u64, full: &mut bool, absolute: bool| -> Option<u64> {
                if absolute {
                    Some(value)
                } else {
                    match image_base.checked_add(value) {
                        Some(sum) => Some(sum),
                        None => {
                            *full = false;
                            None
                        }
                    }
                }
            };
            let address = terminal.address.and_then(|value| place(value, &mut full, terminal.absolute));
            let resolver = terminal.resolver.and_then(|value| place(value, &mut full, terminal.absolute));
            if terminal.address.is_some() && address.is_none() || terminal.resolver.is_some() && resolver.is_none() {
                full = false;
            }
            total += 1;
            if rows.len() < LIST_ROWS {
                rows.push(symbol_row(&prefix, address, terminal.weak, terminal.reexport, "export-trie", resolver, None));
            }
        }
        if cursor >= trie.len() {
            return Err("Export trie child count is truncated".into());
        }
        let children = trie[cursor] as usize;
        cursor += 1;
        for _ in 0..children {
            let edge_end = trie[cursor..].iter().position(|byte| *byte == 0).ok_or("Export trie edge is truncated")?;
            let edge = std::str::from_utf8(&trie[cursor..cursor + edge_end]).map_err(|_| "Export trie edge is not UTF-8")?;
            cursor += edge_end + 1;
            let child_off = uleb(trie, &mut cursor).ok_or("Export trie child offset is truncated")?;
            if child_off >= trie.len() as u64 {
                return Err("Export trie child is outside the trie".into());
            }
            let child = child_off as usize;
            let mut name = prefix.clone();
            name.push_str(edge);
            if name.len() > 2_048 || stack.len() >= 4_096 {
                full = false;
                continue;
            }
            stack.push((child, name));
        }
    }
    let complete = full && rows.len() == total;
    Ok((rows, total, complete))
}

fn decode_bind(bytes: &[u8], off: u32, size: u32, lazy: bool, budget: &mut Budget) -> Result<(Vec<Json>, usize, bool), String> {
    let start = off as usize;
    let end = start.checked_add(size as usize).ok_or("Bind stream extent overflows")?;
    let stream = bytes.get(start..end).ok_or("Bind stream extends outside the slice")?;
    let mut cursor = 0usize;
    let mut symbol = String::new();
    let mut weak = false;
    let mut ordinal = 0i64;
    let mut rows = Vec::new();
    let mut total = 0usize;
    let mut full = true;
    let mut steps = 0usize;
    while cursor < stream.len() {
        if !budget.walk()? {
            full = false;
            break;
        }
        steps += 1;
        if steps > 1_000_000 {
            full = false;
            break;
        }
        let opcode = stream[cursor] & 0xF0;
        let immediate = stream[cursor] & 0x0F;
        cursor += 1;
        if opcode == 0x00 {
            if lazy {
                symbol.clear();
                weak = false;
                ordinal = 0;
                continue;
            }
            if stream[cursor..].iter().any(|byte| *byte != 0) {
                full = false;
            }
            break;
        }
        let continue_stream = match opcode {
            0x40 => {
                weak = immediate & 0x1 != 0;
                let end_at = stream[cursor..].iter().position(|byte| *byte == 0).ok_or("Bind symbol is truncated")?;
                if end_at > 2_048 {
                    full = false;
                    cursor += end_at + 1;
                    symbol.clear();
                } else {
                    symbol = std::str::from_utf8(&stream[cursor..cursor + end_at]).map_err(|_| "Bind symbol is not UTF-8")?.to_string();
                    cursor += end_at + 1;
                }
                true
            }
            0x10 => {
                ordinal = immediate as i64;
                true
            }
            0x30 => {
                ordinal = if immediate == 0 { 0 } else { (0xf0u8 | immediate) as i8 as i64 };
                true
            }
            0x50 => true,
            0x20 => {
                let raw = uleb(stream, &mut cursor).ok_or("Bind ULEB is truncated")?;
                if raw > i64::MAX as u64 {
                    full = false;
                    false
                } else {
                    ordinal = raw as i64;
                    true
                }
            }
            0x80 | 0x70 => {
                uleb(stream, &mut cursor).ok_or("Bind ULEB is truncated")?;
                true
            }
            0x60 => {
                sleb(stream, &mut cursor).ok_or("Bind SLEB is truncated")?;
                true
            }
            0x90 | 0xB0 => {
                if symbol.is_empty() {
                    return Err("Bind opcode applies without a symbol".into());
                }
                account_bind(&symbol, weak, ordinal, 1, &mut rows, &mut total)
            }
            0xA0 => {
                uleb(stream, &mut cursor).ok_or("Bind ULEB is truncated")?;
                if symbol.is_empty() {
                    return Err("Bind opcode applies without a symbol".into());
                }
                account_bind(&symbol, weak, ordinal, 1, &mut rows, &mut total)
            }
            0xC0 => {
                let count = uleb(stream, &mut cursor).ok_or("Bind count is truncated")?;
                let _skip = uleb(stream, &mut cursor).ok_or("Bind skip is truncated")?;
                if symbol.is_empty() {
                    return Err("Bind opcode applies without a symbol".into());
                }
                let proceed = account_bind(&symbol, weak, ordinal, count, &mut rows, &mut total);
                if count > BIND_ACCOUNT_LIMIT || (total as u64) >= BIND_ACCOUNT_LIMIT {
                    full = false;
                }
                proceed && (total as u64) < BIND_ACCOUNT_LIMIT
            }
            _ => return Err("Bind opcode was not recognized".into()),
        };
        if !continue_stream {
            full = false;
            break;
        }
    }
    let complete = full && rows.len() == total;
    Ok((rows, total, complete))
}

fn account_bind(symbol: &str, weak: bool, ordinal: i64, count: u64, rows: &mut Vec<Json>, total: &mut usize) -> bool {
    if symbol.is_empty() {
        return false;
    }
    if count == 0 {
        return true;
    }
    let room = BIND_ACCOUNT_LIMIT.saturating_sub(*total as u64);
    if room == 0 {
        return false;
    }
    let applied = count.min(room);
    let keep = LIST_ROWS.saturating_sub(rows.len()).min(applied as usize);
    for _ in 0..keep {
        rows.push(import_row(symbol, None, weak, "dyld-bind", None, ordinal, None));
    }
    *total += applied as usize;
    applied == count && (*total as u64) < BIND_ACCOUNT_LIMIT
}

const SYMBOL_POOL_LIMIT: usize = 1 << 20;

fn pool_add(left: usize, right: usize) -> Result<usize, String> {
    left.checked_add(right).ok_or_else(|| "compressed symbol pool length overflows".into())
}

fn adler32(bytes: &[u8]) -> Result<u32, String> {
    let mut a = 1u32;
    let mut b = 0u32;
    for (index, &byte) in bytes.iter().enumerate() {
        if index % 65536 == 0 {
            plist::check_deadline()?;
        }
        a += u32::from(byte);
        if a >= 65521 {
            a -= 65521;
        }
        b += a;
        if b >= 65521 {
            b -= 65521;
        }
    }
    Ok((b << 16) | a)
}

fn inflate_symbol_pool(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() < 6 || bytes.len() > SYMBOL_POOL_LIMIT {
        return Err("compressed symbol pool is truncated".into());
    }
    let cmf = bytes[0];
    let flg = bytes[1];
    if cmf & 0x0f != 8 || cmf >> 4 > 7 {
        return Err("compressed symbol pool method is not recognized".into());
    }
    if (u16::from(cmf) * 256 + u16::from(flg)) % 31 != 0 || flg & 0x20 != 0 {
        return Err("compressed symbol pool header is not valid".into());
    }
    let mut bits = PoolBits { bytes, at: 16 };
    let out = inflate_pool(&mut bits)?;
    let consumed = pool_add(bits.at, 7)? / 8;
    let trailer_end = consumed.checked_add(4).ok_or("compressed symbol pool checksum is truncated")?;
    let trailer = bytes.get(consumed..trailer_end).ok_or("compressed symbol pool checksum is truncated")?;
    let expected = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    if adler32(&out)? != expected {
        return Err("compressed symbol pool checksum does not match".into());
    }
    Ok(out)
}

fn inflate_pool(bits: &mut PoolBits<'_>) -> Result<Vec<u8>, String> {
    let mut lengths = [8usize; 288];
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    let fixed = (PoolCodes::new(&lengths, false, false)?, PoolCodes::new(&[5; 32], false, false)?);
    let mut out = Vec::new();
    let mut blocks = 0usize;
    loop {
        plist::check_deadline()?;
        blocks += 1;
        if blocks > 100_000 {
            return Err("compressed symbol pool exceeds the decode budget".into());
        }
        let final_block = bits.take(1)? != 0;
        match bits.take(2)? {
            0 => {
                bits.at = pool_add(bits.at, 7)? & !7;
                let length = bits.take(16)?;
                if length ^ bits.take(16)? != 0xffff {
                    return Err("compressed symbol pool stored length does not match its complement".into());
                }
                let produced = pool_add(out.len(), length)?;
                if produced > SYMBOL_POOL_LIMIT {
                    return Err("compressed symbol pool exceeds the decode budget".into());
                }
                let start = bits.at / 8;
                let data_end = pool_add(start, length)?;
                let data = bits.bytes.get(start..data_end).ok_or("compressed symbol pool stored block is truncated")?;
                out.extend_from_slice(data);
                bits.at = pool_add(bits.at, length.checked_mul(8).ok_or("compressed symbol pool stored block overflows")?)?;
            }
            kind @ (1 | 2) => {
                let dynamic;
                let (literal, distance) = if kind == 1 {
                    (&fixed.0, &fixed.1)
                } else {
                    dynamic = pool_tables(bits)?;
                    (&dynamic.0, &dynamic.1)
                };
                let mut symbols_read = 0usize;
                loop {
                    if symbols_read % 1024 == 0 {
                        plist::check_deadline()?;
                    }
                    symbols_read += 1;
                    if symbols_read > SYMBOL_POOL_LIMIT {
                        return Err("compressed symbol pool exceeds the decode budget".into());
                    }
                    match literal.symbol(bits)? {
                        symbol @ 0..=255 => {
                            if out.len() == SYMBOL_POOL_LIMIT {
                                return Err("compressed symbol pool exceeds the decode budget".into());
                            }
                            out.push(symbol as u8);
                        }
                        256 => break,
                        symbol @ 257..=285 => {
                            const BASE: [usize; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
                            const EXTRA: [usize; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
                            let length = pool_add(BASE[symbol - 257], bits.take(EXTRA[symbol - 257])?)?;
                            let symbol = distance.symbol(bits)?;
                            if symbol > 29 {
                                return Err("compressed symbol pool distance symbol is reserved".into());
                            }
                            let extra = if symbol < 4 { 0 } else { symbol / 2 - 1 };
                            let factor = 1usize.checked_shl(extra as u32).ok_or("compressed symbol pool distance symbol is reserved")?;
                            let base = if symbol < 4 {
                                symbol + 1
                            } else {
                                (2 + symbol % 2).checked_mul(factor).and_then(|value| value.checked_add(1)).ok_or("compressed symbol pool distance overflows")?
                            };
                            let offset = pool_add(base, bits.take(extra)?)?;
                            let produced = pool_add(out.len(), length)?;
                            if offset == 0 || offset > out.len() || produced > SYMBOL_POOL_LIMIT {
                                return Err("compressed symbol pool back-reference is outside the output".into());
                            }
                            for _ in 0..length {
                                let at = out.len() - offset;
                                out.push(out[at]);
                            }
                        }
                        _ => return Err("compressed symbol pool literal symbol is reserved".into()),
                    }
                }
            }
            _ => return Err("compressed symbol pool block type is reserved".into()),
        }
        if final_block {
            break;
        }
    }
    Ok(out)
}

struct PoolBits<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl PoolBits<'_> {
    fn take(&mut self, count: usize) -> Result<usize, String> {
        let bit_len = self.bytes.len().checked_mul(8).ok_or("compressed symbol pool is truncated")?;
        let end = self.at.checked_add(count).ok_or("compressed symbol pool is truncated")?;
        if count > 16 || end > bit_len {
            return Err("compressed symbol pool is truncated".into());
        }
        let mut value = 0usize;
        for shift in 0..count {
            value |= usize::from((self.bytes[self.at / 8] >> (self.at % 8)) & 1) << shift;
            self.at += 1;
        }
        Ok(value)
    }
}

struct PoolCodes {
    counts: [usize; 16],
    first: [usize; 16],
    offsets: [usize; 16],
    symbols: Vec<usize>,
}

impl PoolCodes {
    fn new(lengths: &[usize], single: bool, empty: bool) -> Result<Self, String> {
        let mut counts = [0usize; 16];
        for &length in lengths {
            if length > 15 {
                return Err("compressed symbol pool code length is invalid".into());
            }
            if length != 0 {
                counts[length] += 1;
            }
        }
        let size = counts.iter().sum();
        let mut left = 1isize;
        for &count in &counts[1..] {
            left = (left << 1) - count as isize;
            if left < 0 {
                return Err("compressed symbol pool codes are oversubscribed".into());
            }
        }
        if left != 0 && !(single && size == 1 && counts[1] == 1) && !(empty && size == 0) {
            return Err("compressed symbol pool codes are incomplete".into());
        }
        let mut first = [0usize; 16];
        let mut offsets = [0usize; 16];
        for length in 1..16 {
            let sum = first[length - 1].checked_add(counts[length - 1]).ok_or("compressed symbol pool codes are oversubscribed")?;
            first[length] = sum.checked_shl(1).ok_or("compressed symbol pool codes are oversubscribed")?;
            offsets[length] = offsets[length - 1].checked_add(counts[length - 1]).ok_or("compressed symbol pool codes are oversubscribed")?;
        }
        let mut symbols = vec![0; size];
        let mut next = offsets;
        for (symbol, &length) in lengths.iter().enumerate() {
            if length != 0 {
                let slot = next[length];
                let Some(place) = symbols.get_mut(slot) else {
                    return Err("compressed symbol pool code length is invalid".into());
                };
                *place = symbol;
                next[length] = slot.checked_add(1).ok_or("compressed symbol pool code length is invalid")?;
            }
        }
        Ok(Self { counts, first, offsets, symbols })
    }

    fn symbol(&self, bits: &mut PoolBits<'_>) -> Result<usize, String> {
        let mut code = 0usize;
        for length in 1..16 {
            code = (code << 1) | bits.take(1)?;
            if code >= self.first[length] {
                let index = code - self.first[length];
                if index < self.counts[length] {
                    let at = self.offsets[length].checked_add(index).ok_or("compressed symbol pool symbol is invalid")?;
                    return self.symbols.get(at).copied().ok_or_else(|| "compressed symbol pool symbol is invalid".into());
                }
            }
        }
        Err("compressed symbol pool symbol is invalid".into())
    }
}

fn pool_tables(bits: &mut PoolBits<'_>) -> Result<(PoolCodes, PoolCodes), String> {
    let literals = pool_add(bits.take(5)?, 257)?;
    let distances = pool_add(bits.take(5)?, 1)?;
    if literals > 286 {
        return Err("compressed symbol pool literal count is reserved".into());
    }
    let count = pool_add(bits.take(4)?, 4)?;
    let order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    if count > order.len() {
        return Err("compressed symbol pool code length count is reserved".into());
    }
    let mut lengths = [0usize; 19];
    for &symbol in &order[..count] {
        lengths[symbol] = bits.take(3)?;
    }
    let code = PoolCodes::new(&lengths, false, false)?;
    let mut lengths = Vec::new();
    let alphabet = literals.checked_add(distances).ok_or("compressed symbol pool length repeat overflows")?;
    while lengths.len() < alphabet {
        let symbol = code.symbol(bits)?;
        let (value, repeat) = match symbol {
            0..=15 => (symbol, 1),
            16 => (*lengths.last().ok_or("compressed symbol pool repeat has no previous length")?, pool_add(bits.take(2)?, 3)?),
            17 => (0, pool_add(bits.take(3)?, 3)?),
            18 => (0, pool_add(bits.take(7)?, 11)?),
            _ => return Err("compressed symbol pool length symbol is invalid".into()),
        };
        let next_len = lengths.len().checked_add(repeat).ok_or("compressed symbol pool length repeat overflows")?;
        if next_len > alphabet {
            return Err("compressed symbol pool length repeat overflows".into());
        }
        lengths.resize(next_len, value);
    }
    if lengths[256] == 0 {
        return Err("compressed symbol pool codes omit the end symbol".into());
    }
    Ok((PoolCodes::new(&lengths[..literals], true, false)?, PoolCodes::new(&lengths[literals..], true, true)?))
}

fn decode_chained_imports(bytes: &[u8], off: u32, size: u32, little: bool, budget: &mut Budget) -> Result<(Vec<Json>, usize, bool), String> {
    let start = off as usize;
    let end = start.checked_add(size as usize).ok_or("Chained fixup extent overflows")?;
    let blob = bytes.get(start..end).ok_or("Chained fixups extend outside the slice")?;
    if blob.len() < 28 {
        return Err("Chained fixup header is truncated".into());
    }
    let fixups_version = read_u32(blob, 0, little).map_err(|_| "Chained fixup version is truncated")?;
    if fixups_version != 0 {
        return Err(format!("Chained fixup version {fixups_version} is not recognized"));
    }
    let imports_offset = read_u32(blob, 8, little).map_err(|_| "Chained fixup imports are truncated")? as usize;
    let symbols_offset = read_u32(blob, 12, little).map_err(|_| "Chained fixup symbols are truncated")? as usize;
    let imports_count = read_u32(blob, 16, little).map_err(|_| "Chained fixup imports are truncated")? as usize;
    let imports_format = read_u32(blob, 20, little).map_err(|_| "Chained fixup imports are truncated")?;
    let symbols_format = read_u32(blob, 24, little).map_err(|_| "Chained fixup symbol format is truncated")?;
    let stride = match imports_format {
        1 => 4usize,
        2 => 8,
        3 => 16,
        _ => return Err("Chained fixup import format is not recognized".into()),
    };
    if imports_count > 1_000_000 {
        return Err("Chained fixup import count is too large".into());
    }
    let table_bytes = imports_count.checked_mul(stride).ok_or("Chained fixup import table overflows")?;
    let table_end = imports_offset.checked_add(table_bytes).ok_or("Chained fixup import table overflows")?;
    if table_end > blob.len() {
        return Err("Chained fixup imports extend outside the blob".into());
    }
    if symbols_offset > blob.len() {
        return Err("Chained fixup symbols extend outside the blob".into());
    }
    let inflated;
    let pool: &[u8] = if symbols_format == 1 {
        inflated = inflate_symbol_pool(&blob[symbols_offset..])?;
        inflated.as_slice()
    } else if symbols_format == 0 {
        &blob[symbols_offset..]
    } else {
        return Err("Chained fixup symbol format is not recognized".into());
    };
    let mut rows = Vec::new();
    let mut full = true;
    for index in 0..imports_count {
        if !budget.walk()? {
            full = false;
            break;
        }
        let at = imports_offset.checked_add(index.checked_mul(stride).unwrap_or(usize::MAX)).unwrap_or(usize::MAX);
        let (name_off, weak, addend, ordinal) = if imports_format == 3 {
            let word = read_u64(blob, at, little).map_err(|_| "Chained fixup import is truncated".to_string())?;
            let ordinal = sign_extend_ordinal(word & 0xffff, 16);
            let weak = word & 0x1_0000 != 0;
            let name_off = (word >> 32) as usize;
            let addend = read_u64(blob, at + 8, little).map_err(|_| "Chained fixup addend is truncated".to_string())? as i64;
            (name_off, weak, Some(addend), ordinal)
        } else {
            let word = read_u32(blob, at, little).map_err(|_| "Chained fixup import is truncated".to_string())?;
            let ordinal = sign_extend_ordinal((word & 0xff) as u64, 8);
            let name_off = ((word >> 9) & 0x007f_ffff) as usize;
            let weak = word & 0x100 != 0;
            let addend = if imports_format == 2 {
                Some(read_u32(blob, at + 4, little).map_err(|_| "Chained fixup addend is truncated".to_string())? as i32 as i64)
            } else {
                None
            };
            (name_off, weak, addend, ordinal)
        };
        let window = pool.len().min(name_off.saturating_add(2_048));
        let Some(name) = cstring_within(pool, name_off, window) else {
            full = false;
            continue;
        };
        if rows.len() < LIST_ROWS {
            rows.push(import_row(&name, None, weak, "chained-fixup", addend, ordinal, None));
        }
    }
    let complete = full && rows.len() == imports_count;
    Ok((rows, imports_count, complete))
}

fn uleb(bytes: &[u8], cursor: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *bytes.get(*cursor)?;
        *cursor += 1;
        let piece = (byte & 0x7f) as u64;
        if shift >= 64 {
            return None;
        }
        let shifted = piece << shift;
        if shifted >> shift != piece {
            return None;
        }
        value = value.checked_add(shifted)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift = shift.checked_add(7)?;
    }
    None
}

fn sleb(bytes: &[u8], cursor: &mut usize) -> Option<i64> {
    let mut value = 0i64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *bytes.get(*cursor)?;
        *cursor += 1;
        if shift >= 64 {
            return None;
        }
        let piece = (byte & 0x7f) as i64;
        let shifted = piece.checked_shl(shift)?;
        if shift < 63 && ((shifted >> shift) & 0x7f) != piece {
            return None;
        }
        if shift >= 63 && piece > 1 {
            return None;
        }
        value |= shifted;
        let done = byte & 0x80 == 0;
        shift = shift.checked_add(7)?;
        if done {
            if shift < 64 && byte & 0x40 != 0 {
                value |= (!0i64).checked_shl(shift)?;
            }
            return Some(value);
        }
        if shift >= 64 {
            return None;
        }
    }
    None
}

struct ExportTerminal {
    address: Option<u64>,
    resolver: Option<u64>,
    absolute: bool,
    weak: bool,
    reexport: Json,
    partial: bool,
}

fn parse_export_terminal(info: &[u8]) -> Result<ExportTerminal, String> {
    let mut cursor = 0usize;
    let flags = uleb(info, &mut cursor).ok_or("Export trie terminal flags are truncated")?;
    let weak = flags & 0x04 != 0;
    let kind = flags & 0x03;
    if kind == 0x03 {
        return Err("Export trie symbol kind is not recognized".into());
    }
    let partial_flags = flags & !0x1f != 0;
    if flags & 0x08 != 0 {
        let ordinal = uleb(info, &mut cursor).ok_or("Export trie reexport ordinal is truncated")?;
        if cursor >= info.len() {
            return Err("Export trie reexport name is truncated".into());
        }
        let end = info[cursor..].iter().position(|byte| *byte == 0).ok_or("Export trie reexport name is truncated")?;
        let raw = &info[cursor..cursor + end];
        let import_name = if raw.is_empty() {
            Null
        } else {
            s(std::str::from_utf8(raw).map_err(|_| "Export trie reexport name is not UTF-8".to_string())?)
        };
        cursor += end + 1;
        let reexport = obj(vec![
            ("library_ordinal", fit(ordinal)),
            ("import_name", import_name),
        ]);
        return Ok(ExportTerminal {
            address: None,
            resolver: None,
            absolute: kind == 0x02,
            weak,
            reexport,
            partial: partial_flags || cursor != info.len(),
        });
    }
    let address = uleb(info, &mut cursor).ok_or("Export trie address is truncated")?;
    let resolver = if flags & 0x10 != 0 {
        Some(uleb(info, &mut cursor).ok_or("Export trie resolver is truncated")?)
    } else {
        None
    };
    Ok(ExportTerminal {
        address: Some(address),
        resolver,
        absolute: kind == 0x02,
        weak,
        reexport: Null,
        partial: partial_flags || cursor != info.len(),
    })
}

fn symbol_row(name: &str, value: Option<u64>, weak: bool, reexport: Json, source: &str, resolver: Option<u64>, indirect: Option<&str>) -> Json {
    obj(vec![
        ("name", s(name)),
        ("runtime_name", runtime_name(name).map(|item| s(&item)).unwrap_or(Null)),
        ("address", value.map(|item| s(&format!("0x{item:x}"))).unwrap_or(Null)),
        ("resolver", resolver.map(|item| s(&format!("0x{item:x}"))).unwrap_or(Null)),
        ("indirect", indirect.map(s).unwrap_or(Null)),
        ("weak", flag(weak)),
        ("reexport", reexport),
        ("source", s(source)),
    ])
}

fn sign_extend_ordinal(raw: u64, bits: u32) -> i64 {
    let threshold = match bits {
        8 => 0xF0u64,
        16 => 0xFFF0,
        _ => return raw.min(i64::MAX as u64) as i64,
    };
    if raw > threshold {
        let span = 1i64 << bits;
        (raw as i64).wrapping_sub(span)
    } else {
        raw as i64
    }
}

enum TableName {
    Text(String),
    Empty,
    Invalid,
}

fn table_name(bytes: &[u8], stroff: usize, strsize: usize, index: u64, table_end: usize) -> TableName {
    if index >= strsize as u64 {
        return TableName::Invalid;
    }
    let Some(at) = stroff.checked_add(index as usize) else {
        return TableName::Invalid;
    };
    if at >= table_end || at >= bytes.len() {
        return TableName::Invalid;
    }
    let window_end = table_end.min(at.saturating_add(2_048)).min(bytes.len());
    let Some(rest) = bytes.get(at..window_end) else {
        return TableName::Invalid;
    };
    let Some(stop) = rest.iter().position(|byte| *byte == 0) else {
        return TableName::Invalid;
    };
    match std::str::from_utf8(&rest[..stop]) {
        Ok("") => TableName::Empty,
        Ok(text) => TableName::Text(text.to_string()),
        Err(_) => TableName::Invalid,
    }
}

fn import_row(name: &str, address: Option<u64>, weak: bool, source: &str, addend: Option<i64>, ordinal: i64, size: Option<u64>) -> Json {
    obj(vec![
        ("name", s(name)),
        ("runtime_name", runtime_name(name).map(|item| s(&item)).unwrap_or(Null)),
        ("raw_name", Null),
        ("name_status", s("exact")),
        ("addend", addend.map(n_i64).unwrap_or(Null)),
        ("library_ordinal", n_i64(ordinal)),
        ("address", address.map(|value| s(&format!("0x{value:x}"))).unwrap_or(Null)),
        ("size", size.map(fit).unwrap_or(Null)),
        ("weak", flag(weak)),
        ("reexport", Null),
        ("source", s(source)),
    ])
}

fn runtime_name(name: &str) -> Option<String> {
    let stripped = name.strip_prefix('_').filter(|item| !item.is_empty());
    Some(stripped.unwrap_or(name).to_string()).filter(|item| !item.is_empty())
}

fn encryption_coverage(image: &Image, budget: &mut Budget) -> Result<(Vec<Json>, bool), String> {
    let mut rows = Vec::new();
    let mut exhaustive = true;
    for slice in &image.slices {
        match encryption_for_slice(slice, budget) {
            Ok(row) => rows.push(row),
            Err(error) if timed_out(&error) => return Err(error),
            Err(error) => {
                exhaustive = false;
                rows.push(obj(vec![
                    ("architecture", s(&slice.name)),
                    ("status", s("malformed")),
                    ("malformed_kind", s("structure")),
                    ("reason", s(&error)),
                    ("commands", Arr(Vec::new())),
                    ("range", Null),
                ]));
            }
        }
    }
    Ok((rows, exhaustive))
}

fn encryption_for_slice(slice: &Slice, budget: &mut Budget) -> Result<Json, String> {
    let header = if slice.wide { 32usize } else { 28 };
    let ncmds = read_u32(&slice.bytes, 16, slice.little).map_err(|_| "load commands could not be walked".to_string())?;
    let sizeofcmds = read_u32(&slice.bytes, 20, slice.little).map_err(|_| "load commands could not be walked".to_string())? as usize;
    let mut at = header;
    let (end, region_note) = command_span(header, sizeofcmds, slice.bytes.len());
    if let Some(note) = region_note {
        return Err(note.into());
    }
    let mut found = None;
    for index in 0..ncmds {
        if !budget.walk()? {
            return Err("load command walk stopped at the inspection budget".into());
        }
        let command = read_command(&slice.bytes, index, at, end, slice.wide, slice.little)?;
        let masked = command.cmd & 0x7fff_ffff;
        if masked == 0x21 || masked == 0x2c {
            found = Some(encryption_row(index as u64, &slice.bytes[command.at..command.at + command.size], slice, command.cmd));
        }
        at = command.at + command.size;
    }
    if at != end {
        return Err("Declared load-command bytes were not consumed.".into());
    }
    Ok(found.unwrap_or_else(|| absent_encryption(slice)))
}

fn encryption_row(index: u64, body: &[u8], slice: &Slice, cmd: u32) -> Json {
    let wide = cmd & 0x7fff_ffff == 0x2c;
    let cryptoff = if body.len() >= 12 { read_u32(body, 8, slice.little).ok() } else { None };
    let cryptsize = if body.len() >= 16 { read_u32(body, 12, slice.little).ok() } else { None };
    let cryptid = if body.len() >= 20 { read_u32(body, 16, slice.little).ok() } else { None };
    let status = match cryptid {
        Some(0) => "not-encrypted",
        Some(_) => "encrypted",
        None => "malformed",
    };
    obj(vec![
        ("architecture", s(&slice.name)),
        ("cpu_type", Null),
        ("cpu_subtype", Null),
        ("container_file_offset", fit(slice.offset)),
        ("size", fit(slice.size)),
        ("status", s(status)),
        ("malformed_kind", if status == "malformed" { s("structure") } else { Null }),
        ("reason", Null),
        ("commands", Arr(vec![obj(vec![
            ("kind", s(if wide { "LC_ENCRYPTION_INFO_64" } else { "LC_ENCRYPTION_INFO" })),
            ("index", n_u64(index)),
            ("cmdsize", n_u64(body.len() as u64)),
            ("cryptoff", cryptoff.map(|value| n_u64(value as u64)).unwrap_or(Null)),
            ("cryptsize", cryptsize.map(|value| n_u64(value as u64)).unwrap_or(Null)),
            ("cryptid", cryptid.map(|value| n_u64(value as u64)).unwrap_or(Null)),
            ("pad", if wide { n_u64(0) } else { Null }),
        ])])),
        ("range", Null),
    ])
}

fn absent_encryption(slice: &Slice) -> Json {
    obj(vec![
        ("architecture", s(&slice.name)),
        ("cpu_type", Null),
        ("cpu_subtype", Null),
        ("container_file_offset", fit(slice.offset)),
        ("size", fit(slice.size)),
        ("status", s("absent")),
        ("malformed_kind", Null),
        ("reason", Null),
        ("commands", Arr(Vec::new())),
        ("range", Null),
    ])
}

fn version_min(cmd: u32, minos: u32, sdk: u32) -> Json {
    let platform = match cmd & 0x7fff_ffff {
        0x24 => "macos",
        0x25 => "ios",
        0x2f => "tvos",
        0x30 => "watchos",
        _ => "unknown",
    };
    obj(vec![
        ("platform", s(platform)),
        ("minimum_os", s(&packed_version(minos))),
        ("sdk", s(&packed_version(sdk))),
        ("tools", Arr(Vec::new())),
    ])
}

fn build_version(body: &[u8], little: bool, budget: &mut Budget) -> Result<Option<Json>, String> {
    let platform = platform_name(read_u32(body, 8, little).unwrap_or(0));
    let minos = read_u32(body, 12, little).unwrap_or(0);
    let sdk = read_u32(body, 16, little).unwrap_or(0);
    let ntools = read_u32(body, 20, little).unwrap_or(0) as u64;
    let tool_bytes = match ntools.checked_mul(8).and_then(|value| value.checked_add(24)) {
        Some(value) => value,
        None => return Ok(None),
    };
    if tool_bytes > body.len() as u64 {
        return Ok(None);
    }
    let mut tools = Vec::new();
    let mut at = 24usize;
    for _ in 0..ntools {
        if !budget.walk()? || !budget.row() {
            break;
        }
        let next = match at.checked_add(8) {
            Some(value) if value <= body.len() => value,
            _ => return Ok(None),
        };
        let tool = read_u32(body, at, little).unwrap_or(0);
        let version = read_u32(body, at + 4, little).unwrap_or(0);
        tools.push(obj(vec![("name", s(tool_name(tool))), ("version", s(&packed_version(version)))]));
        at = next;
    }
    Ok(Some(obj(vec![
        ("platform", s(platform)),
        ("minimum_os", s(&packed_version(minos))),
        ("sdk", s(&packed_version(sdk))),
        ("tools", Arr(tools)),
    ])))
}

fn prot(value: u32) -> Json {
    obj(vec![
        ("read", flag(value & 1 != 0)),
        ("write", flag(value & 2 != 0)),
        ("execute", flag(value & 4 != 0)),
        ("raw", s(&format!("0x{value:x}"))),
    ])
}

fn fit(value: u64) -> Json {
    if value <= SAFE { n_u64(value) } else { s(&value.to_string()) }
}

fn packed_version(value: u32) -> String {
    format!("{}.{}.{}", value >> 16, (value >> 8) & 0xff, value & 0xff)
}

fn fixed_name(bytes: &[u8], at: usize, len: usize) -> (Option<String>, Option<String>) {
    let raw = &bytes[at..at + len];
    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    match std::str::from_utf8(&raw[..end]) {
        Ok(text) => (Some(text.to_string()), None),
        Err(_) => (None, Some(plist::hex(&raw[..end]))),
    }
}

fn cstring(bytes: &[u8], offset: usize) -> Option<String> {
    cstring_within(bytes, offset, bytes.len().min(offset.saturating_add(4_096)))
}

fn cstring_within(bytes: &[u8], offset: usize, end: usize) -> Option<String> {
    if offset >= end {
        return None;
    }
    let rest = bytes.get(offset..end.min(bytes.len()))?;
    let stop = rest.iter().position(|byte| *byte == 0)?;
    let text = std::str::from_utf8(&rest[..stop]).ok()?;
    if text.is_empty() { None } else { Some(text.to_string()) }
}

fn uuid_text(bytes: &[u8]) -> String {
    format!(
        "{}-{}-{}-{}-{}",
        plist::hex(&bytes[0..4]),
        plist::hex(&bytes[4..6]),
        plist::hex(&bytes[6..8]),
        plist::hex(&bytes[8..10]),
        plist::hex(&bytes[10..16])
    )
}

struct Words<'a> {
    bytes: &'a [u8],
    little: bool,
}

impl Words<'_> {
    fn u32(&self, at: usize) -> Result<u32, String> {
        read_u32(self.bytes, at, self.little)
    }
}

fn read_u16(bytes: &[u8], at: usize, little: bool) -> Result<u16, String> {
    let raw = bytes.get(at..at + 2).ok_or("Truncated field")?;
    Ok(if little { u16::from_le_bytes([raw[0], raw[1]]) } else { u16::from_be_bytes([raw[0], raw[1]]) })
}

fn read_u32(bytes: &[u8], at: usize, little: bool) -> Result<u32, String> {
    let raw = bytes.get(at..at + 4).ok_or("Truncated field")?;
    Ok(if little { u32::from_le_bytes(raw.try_into().unwrap()) } else { u32::from_be_bytes(raw.try_into().unwrap()) })
}

fn read_u64(bytes: &[u8], at: usize, little: bool) -> Result<u64, String> {
    let raw = bytes.get(at..at + 8).ok_or("Truncated field")?;
    Ok(if little { u64::from_le_bytes(raw.try_into().unwrap()) } else { u64::from_be_bytes(raw.try_into().unwrap()) })
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes.get(at..at + 4).unwrap_or(&[0, 0, 0, 0]).try_into().unwrap_or([0, 0, 0, 0]))
}

fn arch_name(cpu: u32, sub: u32) -> String {
    let base = sub & 0x00ff_ffff;
    match cpu {
        0x0100_000c => match base {
            0 => "arm64".into(),
            1 => "arm64v8".into(),
            2 => "arm64e".into(),
            _ => "arm64".into(),
        },
        0x0200_000c => "arm64_32".into(),
        0x0100_0007 => match base {
            8 => "x86_64h".into(),
            _ => "x86_64".into(),
        },
        7 => "i386".into(),
        12 => "arm".into(),
        other => format!("cpu-{other:x}"),
    }
}

fn file_type_name(value: u32) -> &'static str {
    match value {
        1 => "MH_OBJECT",
        2 => "MH_EXECUTE",
        3 => "MH_FVMLIB",
        4 => "MH_CORE",
        5 => "MH_PRELOAD",
        6 => "MH_DYLIB",
        7 => "MH_DYLINKER",
        8 => "MH_BUNDLE",
        9 => "MH_DYLIB_STUB",
        10 => "MH_DSYM",
        11 => "MH_KEXT_BUNDLE",
        12 => "MH_FILESET",
        _ => "MH_UNKNOWN",
    }
}

fn minimum_command_size(cmd: u32) -> Option<usize> {
    Some(match cmd {
        0x1 => 56,
        0x2 => 24,
        0xb => 80,
        0xc | 0xd | 0x18 | 0x1f | 0x20 | 0x23 => 24,
        0xe | 0x1c => 12,
        0x19 => 72,
        0x1b => 24,
        0x1d | 0x33 | 0x34 => 16,
        0x21 => 20,
        0x22 => 48,
        0x24 | 0x25 | 0x2f | 0x30 => 16,
        0x28 => 24,
        0x2c => 24,
        0x32 => 24,
        _ => return None,
    })
}

fn command_name(cmd: u32) -> &'static str {
    match cmd {
        0x1 => "LC_SEGMENT",
        0x2 => "LC_SYMTAB",
        0xb => "LC_DYSYMTAB",
        0xc => "LC_LOAD_DYLIB",
        0xd => "LC_ID_DYLIB",
        0xe => "LC_LOAD_DYLINKER",
        0x19 => "LC_SEGMENT_64",
        0x1b => "LC_UUID",
        0x1d => "LC_CODE_SIGNATURE",
        0x8000_0018 => "LC_LOAD_WEAK_DYLIB",
        0x8000_001c => "LC_RPATH",
        0x8000_001f => "LC_REEXPORT_DYLIB",
        0x20 => "LC_LAZY_LOAD_DYLIB",
        0x21 => "LC_ENCRYPTION_INFO",
        0x22 => "LC_DYLD_INFO",
        0x8000_0022 => "LC_DYLD_INFO_ONLY",
        0x8000_0023 => "LC_LOAD_UPWARD_DYLIB",
        0x24 => "LC_VERSION_MIN_MACOSX",
        0x25 => "LC_VERSION_MIN_IPHONEOS",
        0x2c => "LC_ENCRYPTION_INFO_64",
        0x8000_0028 => "LC_MAIN",
        0x2f => "LC_VERSION_MIN_TVOS",
        0x30 => "LC_VERSION_MIN_WATCHOS",
        0x32 => "LC_BUILD_VERSION",
        0x8000_0033 => "LC_DYLD_EXPORTS_TRIE",
        0x8000_0034 => "LC_DYLD_CHAINED_FIXUPS",
        _ => "LC_UNKNOWN",
    }
}

fn flag_names(flags: u32) -> Vec<&'static str> {
    const FLAGS: &[(u32, &str)] = &[
        (0x1, "MH_NOUNDEFS"),
        (0x2, "MH_INCRLINK"),
        (0x4, "MH_DYLDLINK"),
        (0x8, "MH_BINDATLOAD"),
        (0x10, "MH_PREBOUND"),
        (0x20, "MH_SPLIT_SEGS"),
        (0x40, "MH_LAZY_INIT"),
        (0x80, "MH_TWOLEVEL"),
        (0x100, "MH_FORCE_FLAT"),
        (0x200, "MH_NOMULTIDEFS"),
        (0x400, "MH_NOFIXPREBINDING"),
        (0x800, "MH_PREBINDABLE"),
        (0x1000, "MH_ALLMODSBOUND"),
        (0x2000, "MH_SUBSECTIONS_VIA_SYMBOLS"),
        (0x4000, "MH_CANONICAL"),
        (0x8000, "MH_WEAK_DEFINES"),
        (0x10000, "MH_BINDS_TO_WEAK"),
        (0x20000, "MH_ALLOW_STACK_EXECUTION"),
        (0x40000, "MH_ROOT_SAFE"),
        (0x80000, "MH_SETUID_SAFE"),
        (0x100000, "MH_NO_REEXPORTED_DYLIBS"),
        (0x200000, "MH_PIE"),
        (0x400000, "MH_DEAD_STRIPPABLE_DYLIB"),
        (0x800000, "MH_HAS_TLV_DESCRIPTORS"),
        (0x1000000, "MH_NO_HEAP_EXECUTION"),
        (0x02000000, "MH_APP_EXTENSION_SAFE"),
    ];
    FLAGS.iter().filter(|(bit, _)| flags & bit != 0).map(|(_, name)| *name).collect()
}

fn section_flags(flags: u32) -> Vec<&'static str> {
    let mut names = Vec::new();
    let kind = match flags & 0xff {
        0 => "S_REGULAR",
        1 => "S_ZEROFILL",
        2 => "S_CSTRING_LITERALS",
        3 => "S_4BYTE_LITERALS",
        4 => "S_8BYTE_LITERALS",
        5 => "S_LITERAL_POINTERS",
        6 => "S_NON_LAZY_SYMBOL_POINTERS",
        7 => "S_LAZY_SYMBOL_POINTERS",
        8 => "S_SYMBOL_STUBS",
        9 => "S_MOD_INIT_FUNC_POINTERS",
        0xa => "S_MOD_TERM_FUNC_POINTERS",
        0xb => "S_COALESCED",
        _ => "S_UNKNOWN",
    };
    names.push(kind);
    for (bit, name) in [
        (0x80000000, "S_ATTR_PURE_INSTRUCTIONS"),
        (0x40000000, "S_ATTR_NO_TOC"),
        (0x20000000, "S_ATTR_STRIP_STATIC_SYMS"),
        (0x10000000, "S_ATTR_NO_DEAD_STRIP"),
        (0x08000000, "S_ATTR_LIVE_SUPPORT"),
        (0x04000000, "S_ATTR_SELF_MODIFYING_CODE"),
        (0x02000000, "S_ATTR_DEBUG"),
        (0x00000400, "S_ATTR_SOME_INSTRUCTIONS"),
        (0x00000200, "S_ATTR_EXT_RELOC"),
        (0x00000100, "S_ATTR_LOC_RELOC"),
    ] {
        if flags & bit != 0 {
            names.push(name);
        }
    }
    names
}

fn platform_name(value: u32) -> &'static str {
    match value {
        1 => "macos",
        2 => "ios",
        3 => "tvos",
        4 => "watchos",
        6 => "maccatalyst",
        7 => "ios-simulator",
        _ => "unknown",
    }
}

fn tool_name(value: u32) -> &'static str {
    match value {
        1 => "c_frontend",
        2 => "language_frontend",
        3 => "object_linker",
        _ => "unknown",
    }
}

fn sha384(data: &[u8]) -> String {
    let mut state = [
        0xcbbb9d5dc1059ed8u64, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
        0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
    ];
    const K: [u64; 80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ];
    let mut message = data.to_vec();
    let bits = (data.len() as u128).saturating_mul(8);
    message.push(0x80);
    while message.len() % 128 != 112 {
        message.push(0);
    }
    message.extend(bits.to_be_bytes());
    for chunk in message.chunks(128) {
        let mut words = [0u64; 80];
        for index in 0..16 {
            words[index] = u64::from_be_bytes(chunk[index * 8..index * 8 + 8].try_into().unwrap());
        }
        for index in 16..80 {
            let s0 = words[index - 15].rotate_right(1) ^ words[index - 15].rotate_right(8) ^ (words[index - 15] >> 7);
            let s1 = words[index - 2].rotate_right(19) ^ words[index - 2].rotate_right(61) ^ (words[index - 2] >> 6);
            words[index] = words[index - 16].wrapping_add(s0).wrapping_add(words[index - 7]).wrapping_add(s1);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];
        for index in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[index]).wrapping_add(words[index]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    let mut out = [0u8; 48];
    for (index, word) in state.iter().take(6).enumerate() {
        out[index * 8..index * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    plist::hex(&out)
}

fn sha1(data: &[u8]) -> String {
    let mut state = [0x67452301u32, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut message = data.to_vec();
    let bits = (data.len() as u64).saturating_mul(8);
    message.push(0x80);
    while (message.len() % 64) != 56 {
        message.push(0);
    }
    message.extend(bits.to_be_bytes());
    for chunk in message.chunks(64) {
        let mut words = [0u32; 80];
        for index in 0..16 {
            words[index] = u32::from_be_bytes(chunk[index * 4..index * 4 + 4].try_into().unwrap());
        }
        for index in 16..80 {
            words[index] = (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16]).rotate_left(1);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        for index in 0..80 {
            let (f, k) = match index {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(words[index]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    plist::hex(&out)
}
