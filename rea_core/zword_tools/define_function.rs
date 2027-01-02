//! The `define_function` tool: user-stated function starts for the session's
//! open binary, checked against the image and saved under the session's data
//! root, keyed by the document's SHA-256.
//!
//! Provenance: upstream zword `src/function_definitions.rs` (reference clone
//! at commit 026c080), with the name rules of `src/annotations.rs` and
//! `src/ident.rs` ported verbatim, for lane RC-GAP71C-1. Each entry is
//! checked on its own in the upstream order: the hexadecimal address, the
//! ARM32 Thumb bit, the 32-bit address space, an executable segment, the
//! code discovery ranges, the architecture's instruction boundary, then the
//! name rules; a start the image already names is reported, never redefined;
//! a start inside a decoded instruction is refused with the instruction's
//! address; a start inside a named function's extent is saved as a conflict
//! that says what it stands in. Refused entries are listed with their
//! reasons; the accepted ones are saved together as one revision.
//!
//! The store is this lane's only write:
//! `<data root>/function-definitions/<sha256>.json`, written atomically as
//! a `.tmp` sibling and renamed into place. A definition is an annotation
//! over the image: it never changes the image, and REA's function listing
//! keeps its own discovery beside it.
//!
//! Honest limits, stated in the output where they apply: the
//! enclosing-function body check decodes x86/x86_64 linearly and treats
//! ARM and ARM64 words as fixed-width, so alignment alone settles their
//! boundary. REA ships no public ARM32, Thumb or RISC-V decoder to lane
//! code, so those starts are reported as not checked rather than silently
//! passed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::Json;
use crate::Json::{Arr, Bool, Num, Null, Obj, Str};

use super::{n_u64, obj, s, strings, Out};

/// Entries one request defines or removes.
const MAX_BATCH: usize = 4096;
/// Rows of each kind a reply lists; the counts cover every entry.
const MAX_LISTED_ROWS: usize = 256;
/// The bound of one stored definition name, as upstream.
const MAX_NAME_BYTES: usize = 128;
/// The image read allowance: the session's own documents stay far below it.
const MAX_IMAGE_BYTES: usize = 512 * 1024 * 1024;
/// The instructions one linear decode walk may consume.
const MAX_BOUNDARY_INSTRUCTIONS: u64 = 100_000;
/// The longest x86 instruction the boundary decode reads.
const MAX_INSTRUCTION_WINDOW: usize = 16;

// ------------------------------------------------------------------
// Request parsing
// ------------------------------------------------------------------

/// One entry of a request: an address (hexadecimal; bit 0 set selects
/// Thumb on ARM32) and an optional name.
struct Requested {
    address: String,
    name: Option<String>,
}

/// Read the `functions` argument: a list, a text blob, or an object whose
/// `functions` field carries either.
fn parse_requests(args: &Json) -> Result<Vec<Requested>, String> {
    let functions = match args.get("functions") {
        Ok(functions) => functions,
        Err(_) => match args {
            Obj(_) => return Err("functions is required: a list of the starts to define".into()),
            _ => return Err("Expected object".into()),
        },
    };
    match functions {
        Str(text) => parse_list(text),
        Arr(_) => parse_json_list(functions),
        Obj(_) => match functions.get("functions") {
            Ok(Str(text)) => parse_list(text),
            Ok(items) => parse_json_list(items),
            Err(_) => Err("a JSON object list holds a functions array".into()),
        },
        _ => Err("functions must be a list, text or an object with a functions list".into()),
    }
}

/// Read a list of entries from a JSON array.
fn parse_json_list(list: &Json) -> Result<Vec<Requested>, String> {
    let Ok(items) = list.array() else {
        return Err("functions must be a list of starts".into());
    };
    let mut requests = Vec::new();
    for item in items {
        requests.push(requested_of_json(item)?);
    }
    Ok(requests)
}

/// One entry of a JSON list: an address string, or an object with `address`
/// and, at most, `name`.
fn requested_of_json(row: &Json) -> Result<Requested, String> {
    match row {
        Str(address) => Ok(Requested { address: address.clone(), name: None }),
        Obj(map) => {
            for key in map.keys() {
                if key != "address" && key != "name" {
                    return Err(format!("unknown field {key}: an entry has address and name"));
                }
            }
            let address = match map.get("address") {
                Some(Str(address)) => address.clone(),
                _ => return Err("an entry needs an address string".into()),
            };
            let name = match map.get("name") {
                None | Some(Null) => None,
                Some(Str(name)) => Some(name.clone()),
                Some(_) => return Err("name must be a string".into()),
            };
            Ok(Requested { address, name })
        }
        _ => Err("an entry is an address string or an object with address and name".into()),
    }
}

/// Read a text blob: one entry per non-blank, non-comment line, an address
/// and, separated by whitespace, an optional name. A blob that opens as JSON
/// is read as JSON.
fn parse_list(text: &str) -> Result<Vec<Requested>, String> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let parsed = crate::parse(text)
            .map_err(|error| format!("the functions list does not parse: {error}"))?;
        return match parsed {
            Arr(_) => parse_json_list(&parsed),
            Obj(_) => match parsed.get("functions") {
                Ok(value) => parse_json_list(value),
                Err(_) => Err("a JSON object list holds a functions array".into()),
            },
            _ => Err("the functions list is not a list".into()),
        };
    }
    let mut requests = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let address = parts.next().unwrap_or("").to_owned();
        let name = parts
            .next()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned);
        requests.push(Requested { address, name });
    }
    Ok(requests)
}

/// Parse a hexadecimal address, with or without the `0x` prefix.
fn parse_hex(text: &str) -> Result<u64, String> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if digits.is_empty()
        || digits.len() > 16
        || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("the address must be 1 to 16 hexadecimal digits, as 0x401000".to_owned());
    }
    u64::from_str_radix(digits, 16).map_err(|error| error.to_string())
}

fn hex(address: u64) -> String {
    format!("0x{address:x}")
}

// ------------------------------------------------------------------
// Name rules, ported from upstream annotations.rs and ident.rs
// ------------------------------------------------------------------

/// Check a definition name: 1 to 128 bytes of letters, digits and
/// `_ $ . : @ ? ~ < >`, not starting with a digit, and not one of the
/// names REA's own analysis generates.
fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(format!("a name must be 1 to {MAX_NAME_BYTES} bytes"));
    }
    if name.chars().next().is_some_and(|first| first.is_ascii_digit()) {
        return Err("a name must not start with a digit".to_owned());
    }
    if let Some(bad) = name.chars().find(|&c| !(c.is_alphanumeric() || "_$.:@?~<>".contains(c))) {
        return Err(format!(
            "a name holds letters, digits and _ $ . : @ ? ~ < > only, not {bad:?}"
        ));
    }
    if is_generated_name(name) {
        return Err(format!(
            "{name} has the form of a name REA generates (sub_<hex>, v<n>, stack_<hex>, unknown_, undefined_, __)"
        ));
    }
    Ok(())
}

/// Names REA's own analysis makes itself. An annotation that used one would
/// read as REA's statement about another address.
fn is_generated_name(name: &str) -> bool {
    let digits = |text: &str, hexadecimal: bool| {
        !text.is_empty()
            && text.bytes().all(|byte| {
                if hexadecimal {
                    byte.is_ascii_hexdigit()
                } else {
                    byte.is_ascii_digit()
                }
            })
    };
    name.strip_prefix("sub_").is_some_and(|rest| digits(rest, true))
        || name
            .strip_prefix('v')
            .is_some_and(|rest| digits(rest, false))
        || name
            .strip_prefix("stack_")
            .is_some_and(|rest| digits(rest, true))
        || name.starts_with("unknown_")
        || name.starts_with("undefined_")
        || name.starts_with("__")
}

/// Whether `name` prints as itself: ASCII letters, digits and
/// `_ $ @ . :`, with C++ template arguments (`<`, `>`, `,`, `*`, `&` and
/// spaces, inside balanced angle brackets only) and `~` at the start or
/// after `::` (a destructor). Not empty, and not starting with a digit.
fn is_plain(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes[0].is_ascii_digit() {
        return false;
    }
    let mut depth = 0_usize;
    for (at, &byte) in bytes.iter().enumerate() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'$' | b'@' | b'.' | b':' => {}
            b'<' => depth += 1,
            b'>' => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            b',' | b'*' | b'&' | b' ' if depth > 0 => {}
            b'~' if at == 0 || bytes[..at].ends_with(b"::") => {}
            _ => return false,
        }
    }
    depth == 0
}

/// Whether a name may be given as a definition name: it prints as itself
/// and does not start with `~`, which alone reads as the bitwise
/// complement.
fn is_plain_annotation(name: &str) -> bool {
    is_plain(name) && !name.starts_with('~')
}

// ------------------------------------------------------------------
// The image model
// ------------------------------------------------------------------

/// Read one header word, exactly as the session's own identity parsers do.
fn word(bytes: &[u8], at: usize, width: usize, little: bool) -> Result<u64, String> {
    let bytes = bytes
        .get(at..at.checked_add(width).ok_or("Binary header offset overflow")?)
        .ok_or("Truncated binary header")?;
    let mut padded = [0u8; 8];
    if little {
        padded[..width].copy_from_slice(bytes);
        Ok(u64::from_le_bytes(padded))
    } else {
        padded[8 - width..].copy_from_slice(bytes);
        Ok(u64::from_be_bytes(padded))
    }
}

/// The architecture and byte order of an ELF image, from the same fields
/// the session's own reader takes (the caller matched the ELF magic).
fn elf_identity(bytes: &[u8]) -> Result<&'static str, String> {
    let little = match bytes.get(5) {
        Some(1) => true,
        Some(2) => false,
        _ => return Err("Invalid ELF byte order".into()),
    };
    let architecture = match word(bytes, 18, 2, little)? {
        3 => "x86",
        62 => "x86_64",
        40 => "arm",
        183 => "arm64",
        8 => "mips",
        243 => "riscv",
        20 | 21 => "powerpc",
        164 => "hexagon",
        94 => "xtensa",
        _ => return Err("Unsupported ELF machine".into()),
    };
    match bytes.get(4) {
        Some(1) | Some(2) => Ok(architecture),
        _ => Err("Invalid ELF class".into()),
    }
}

/// The architecture and image base of a PE image, from the same fields the
/// session's own reader takes (the caller matched the MZ magic).
fn pe_identity(bytes: &[u8]) -> Result<(&'static str, u64), String> {
    let header = word(bytes, 0x3c, 4, true)? as usize;
    if bytes.get(header..header.saturating_add(4)) != Some(b"PE\0\0") {
        return Err("Invalid PE signature".into());
    }
    let architecture = match word(bytes, header + 4, 2, true)? {
        0x14c => "x86",
        0x8664 => "x86_64",
        0x1c0 | 0x1c2 | 0x1c4 => "arm",
        0xaa64 | 0xa641 | 0xa64e => "arm64",
        _ => return Err("Unsupported PE machine".into()),
    };
    let optional = header.checked_add(24).ok_or("Invalid PE optional header offset")?;
    let optional_magic = word(bytes, optional, 2, true)?;
    let image_base = match optional_magic {
        0x10b => word(
            bytes,
            optional.checked_add(28).ok_or("PE image-base offset overflow")?,
            4,
            true,
        )?,
        0x20b => word(
            bytes,
            optional.checked_add(24).ok_or("PE image-base offset overflow")?,
            8,
            true,
        )?,
        _ => return Err("Invalid PE optional-header format".into()),
    };
    Ok((architecture, image_base))
}

/// The image facts the checks read: the architecture, the mapped regions,
/// the code discovery ranges and the named symbols, built from the
/// document's bytes with the same parsers the session opens with.
struct ImageModel {
    architecture: &'static str,
    regions: Vec<crate::application::LoadRegion>,
    code_ranges: Vec<(u64, u64)>,
    symbols: Vec<crate::application::LoadSymbol>,
}

/// Build the image model from the document's bytes.
fn image_model(bytes: &[u8], total: u64) -> Result<ImageModel, String> {
    let complete = bytes.len() as u64 == total;
    let cancelled = || false;
    if bytes.starts_with(b"\x7fELF") {
        let architecture = elf_identity(bytes)?;
        let mapped = crate::application::elf_regions(bytes, complete, total, &cancelled)?;
        let code_ranges = merge_ranges(executable_region_ranges(&mapped.regions));
        let symbols = crate::application::image_symbols(bytes).symbols;
        return Ok(ImageModel {
            architecture,
            regions: mapped.regions,
            code_ranges,
            symbols,
        });
    }
    if bytes.starts_with(b"MZ") {
        let (architecture, image_base) = pe_identity(bytes)?;
        let mut mapped = crate::application::pe_regions(bytes, complete, total, &cancelled)?;
        for region in &mut mapped.regions {
            region.address = image_base
                .checked_add(region.address)
                .ok_or("PE mapped address overflow")?;
        }
        let code_ranges = merge_ranges(executable_region_ranges(&mapped.regions));
        let symbols = crate::application::image_symbols(bytes).symbols;
        return Ok(ImageModel {
            architecture,
            regions: mapped.regions,
            code_ranges,
            symbols,
        });
    }
    if crate::application::macho_recognized(bytes) {
        let mut model = mach_model(bytes)?;
        model.symbols = crate::application::image_symbols(bytes).symbols;
        return Ok(model);
    }
    Err("No supported binary format was identified".into())
}

/// The file-backed executable ranges of a mapped image.
fn executable_region_ranges(regions: &[crate::application::LoadRegion]) -> Vec<(u64, u64)> {
    regions
        .iter()
        .filter(|region| region.executable && region.file_size > 0)
        .map(|region| (region.address, region.address + region.file_size))
        .collect()
}

/// Sort and merge address ranges so they are disjoint and ordered.
fn merge_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// Remove the overlap of one range from a set of ranges.
fn exclude_range(ranges: Vec<(u64, u64)>, header: (u64, u64)) -> Vec<(u64, u64)> {
    let (header_start, header_end) = header;
    let mut out = Vec::new();
    for (start, end) in ranges {
        if end <= header_start || start >= header_end {
            out.push((start, end));
        } else {
            if start < header_start {
                out.push((start, header_start));
            }
            if end > header_end {
                out.push((header_end, end));
            }
        }
    }
    out
}

/// A Mach-O image: its architecture, its load regions and its code
/// discovery ranges — the pure-instruction sections when the load commands
/// carry them, otherwise the executable segments with the load-command
/// header excluded — parsed from the same load commands the session's
/// reader walks.
fn mach_model(bytes: &[u8]) -> Result<ImageModel, String> {
    let (little, header) = match word(bytes, 0, 4, false)? {
        0xfeedface => (false, 28usize),
        0xfeedfacf => (false, 32),
        0xcefaedfe => (true, 28),
        0xcffaedfe => (true, 32),
        _ => return Err("Open an individual Mach-O slice for address navigation".into()),
    };
    let architecture = match word(bytes, 4, 4, little)? {
        7 => "x86",
        0x01000007 => "x86_64",
        12 => "arm",
        0x0100000c => "arm64",
        0x0200000c => "arm64_32",
        _ => return Err("Unsupported Mach-O CPU".into()),
    };
    let count = word(bytes, 16, 4, little)?;
    let end = header
        .checked_add(word(bytes, 20, 4, little)? as usize)
        .filter(|end| *end <= bytes.len())
        .ok_or("Mach-O load commands exceed the examined bytes")?;
    let confirmed = crate::application::macho_file_segments(bytes);
    let mut regions = Vec::new();
    let mut sections: Vec<(u64, u64)> = Vec::new();
    let mut cursor = header;
    for _ in 0..count {
        let cmd = word(bytes, cursor, 4, little)? & 0x7fff_ffff;
        let size = word(bytes, cursor + 4, 4, little)? as usize;
        let next = cursor
            .checked_add(size)
            .filter(|next| size >= 8 && *next <= end)
            .ok_or("Invalid Mach-O load command size")?;
        if (cmd == 1 && size >= 56) || (cmd == 0x19 && size >= 72) {
            let width = if cmd == 1 { 4 } else { 8 };
            let at = cursor + 24;
            let address = word(bytes, at, width, little)?;
            let memory_size = word(bytes, at + width, width, little)?;
            let offset = word(bytes, at + 2 * width, width, little)?;
            let file_size = word(bytes, at + 3 * width, width, little)?;
            let protection = word(bytes, at + 4 * width + 4, 4, little)?;
            if protection != 0
                && (file_size == 0
                    || confirmed
                        .iter()
                        .any(|&(virtual_address, file_offset, segment_size)| {
                            virtual_address == address
                                && file_offset == offset
                                && segment_size == file_size
                        }))
            {
                regions.push(crate::application::LoadRegion {
                    offset,
                    address,
                    file_size,
                    memory_size,
                    executable: protection & 4 != 0,
                });
                // The pure-instruction sections of this segment: they, and
                // only they, carry the code discovery reads for a Mach-O.
                let sections_count = word(bytes, at + 4 * width + 8, 4, little)?;
                let section_width = if cmd == 1 { 68 } else { 80 };
                let mut section_at = at + 4 * width + 16;
                for _ in 0..sections_count {
                    if section_at
                        .checked_add(section_width)
                        .is_none_or(|section_end| section_end > next)
                    {
                        break;
                    }
                    let section_address = word(bytes, section_at, width, little)?;
                    let section_size = word(bytes, section_at + width, width, little)?;
                    let flags = word(bytes, section_at + 2 * width + 16, 4, little)?;
                    // S_ATTR_PURE_INSTRUCTIONS.
                    if section_size > 0 && flags & 0x8000_0000 != 0 {
                        sections.push((section_address, section_address + section_size));
                    }
                    section_at += section_width;
                }
            }
        }
        cursor = next;
    }
    let code_ranges = if sections.is_empty() {
        // No instruction sections: every executable segment, with the
        // load-command header excluded when a segment maps file offset 0.
        let mut ranges = executable_region_ranges(&regions);
        if let Some(header_region) = regions
            .iter()
            .find(|region| region.offset == 0 && region.file_size > 0)
        {
            let header = (
                header_region.address,
                header_region.address.saturating_add(end as u64),
            );
            ranges = exclude_range(ranges, header);
        }
        merge_ranges(ranges)
    } else {
        merge_ranges(sections)
    };
    Ok(ImageModel {
        architecture,
        regions,
        code_ranges,
        symbols: Vec::new(),
    })
}

// ------------------------------------------------------------------
// The checks
// ------------------------------------------------------------------

/// A start that passed every check.
#[derive(Debug)]
struct Accepted {
    index: usize,
    address: u64,
    arm_mode: Option<String>,
    name: Option<String>,
    /// Checks that could not be made, with why.
    not_checked: Vec<String>,
    /// What the image knew at the address before this request.
    known: Option<Json>,
    /// The named function whose extent holds the address.
    conflict: Option<Json>,
}

/// Whether every instruction of the architecture has one width, so that
/// alignment alone puts a start on an instruction boundary (upstream
/// `function_definitions::fixed_width`).
fn fixed_width(architecture: &'static str, arm_mode: Option<&str>) -> bool {
    match (architecture, arm_mode) {
        ("arm64", _) | ("arm64_32", _) => true,
        ("arm", Some("arm")) => true,
        ("mips", _) | ("powerpc", _) | ("hexagon", _) => true,
        _ => false,
    }
}

/// What a request checks its starts against: the image model and the
/// document's bytes as they were before the request.
struct Checker<'a> {
    model: &'a ImageModel,
    bytes: &'a [u8],
}

/// The record of one named symbol: its start, its declared extent, its
/// name, and an optional note about a definition that stands in it.
fn symbol_record(symbol: &crate::application::LoadSymbol, note: Option<&str>) -> Json {
    let mut fields: Vec<(&str, Json)> = vec![
        ("start", s(&hex(symbol.value))),
        ("name", s(&symbol.name_display)),
        ("extent", s("declared")),
        ("source", s("symbol_table")),
    ];
    if symbol.size > 0 {
        fields.push(("end", s(&hex(symbol.value + symbol.size))));
    }
    if let Some(note) = note {
        fields.push(("note", s(note)));
    }
    obj(fields)
}

/// Up to sixteen file-backed bytes at `at`, read through the mapped region
/// that holds it. `None` when no region holds the address. The window never
/// reaches past the region's file extent or past the document's own bytes:
/// the last instructions of a small segment decode over the bytes that
/// remain, and a walk that would read past the document stops.
fn file_window<'a>(
    bytes: &'a [u8],
    regions: &'a [crate::application::LoadRegion],
    at: u64,
) -> Option<&'a [u8]> {
    for region in regions {
        if region.address <= at && at < region.address.saturating_add(region.file_size) {
            let start = region.offset as usize + (at - region.address) as usize;
            let end = start
                .saturating_add(MAX_INSTRUCTION_WINDOW)
                .min(region.offset as usize + region.file_size as usize)
                .min(bytes.len());
            let window = bytes.get(start..end)?;
            return (!window.is_empty()).then_some(window);
        }
    }
    None
}

/// Linearly decode instruction spans from `from` up to `to`, bounded by
/// MAX_BOUNDARY_INSTRUCTIONS. A decode failure or the bound ends the walk;
/// the spans collected so far are what the caller reads.
fn decode_spans(model: &ImageModel, regions: &[crate::application::LoadRegion], bytes: &[u8], from: u64, to: u64) -> Vec<(u64, u64)> {
    let machine = match model.architecture {
        "x86" => crate::x86_decode::Machine::Bits32,
        "x86_64" => crate::x86_decode::Machine::Bits64,
        _ => return Vec::new(),
    };
    let mut spans = Vec::new();
    let mut cursor = from;
    while cursor < to
        && u64::try_from(spans.len()).unwrap_or(u64::MAX) < MAX_BOUNDARY_INSTRUCTIONS
    {
        let Some(window) = file_window(bytes, regions, cursor) else {
            break;
        };
        let Ok(insn) = crate::x86_decode::decode(window, machine, cursor) else {
            break;
        };
        if insn.length == 0 {
            break;
        }
        spans.push((cursor, cursor + insn.length as u64));
        cursor += insn.length as u64;
    }
    spans
}

impl Checker<'_> {
    /// Check one requested start. `Err` is the reason it is refused.
    fn check(&self, requested: &Requested, position: usize) -> Result<Accepted, String> {
        let given = parse_hex(requested.address.trim())?;
        let (address, arm_mode) = match self.model.architecture {
            // Bit 0 selects Thumb, as in an ARM function symbol.
            "arm" if given & 1 == 1 => (given & !1, Some("thumb")),
            "arm" => (given, Some("arm")),
            _ => (given, None),
        };
        let space_end = match self.model.architecture {
            "x86" | "arm" | "mips" | "riscv" | "xtensa" => 1u64 << 32,
            _ => u64::MAX,
        };
        if address >= space_end {
            return Err(format!(
                "{} is outside the 32-bit address space of this image",
                hex(address)
            ));
        }
        if !self.model.regions.iter().any(|region| {
            region.executable
                && region.file_size > 0
                && region.address <= address
                && address < region.address + region.file_size
        }) {
            return Err(format!(
                "{} is not inside an executable segment of this image",
                hex(address)
            ));
        }
        if !self
            .model
            .code_ranges
            .iter()
            .any(|&(start, end)| start <= address && address < end)
        {
            return Err(format!(
                "{} is executable but outside the code discovery reads (for a Mach-O, its \
                 instruction sections; never its header)",
                hex(address)
            ));
        }
        let aligned = match (self.model.architecture, arm_mode) {
            ("arm64", _)
            | ("arm64_32", _)
            | ("arm", Some("arm"))
            | ("mips", _)
            | ("powerpc", _)
            | ("hexagon", _) => address % 4 == 0,
            ("arm", Some("thumb")) | ("riscv", _) => address % 2 == 0,
            _ => true,
        };
        if !aligned {
            let boundary = match (self.model.architecture, arm_mode) {
                ("arm", Some("thumb")) => "Thumb (2 bytes)",
                ("arm", Some("arm")) => {
                    "ARM (4 bytes; set bit 0 of the address for a Thumb start)"
                }
                _ => "this architecture",
            };
            return Err(format!(
                "{} is not aligned to an instruction boundary of {}",
                hex(given),
                boundary
            ));
        }
        if let Some(name) = &requested.name {
            validate_name(name)?;
            if !is_plain_annotation(name) {
                return Err(format!(
                    "{name:?} is not a plain name: use ASCII letters, digits and _ $ @ . :, \
                     with < > , * & and spaces only inside a balanced C++ template list"
                ));
            }
        }
        let mut accepted = Accepted {
            index: position,
            address,
            arm_mode: arm_mode.map(str::to_owned),
            name: requested.name.clone(),
            not_checked: Vec::new(),
            known: None,
            conflict: None,
        };
        // A start the image already names is reported, never redefined.
        if let Some(symbol) = self.model.symbols.iter().find(|symbol| symbol.value == address) {
            accepted.known = Some(symbol_record(symbol, None));
            return Ok(accepted);
        }
        let boundary_checked = fixed_width(self.model.architecture, arm_mode);
        // The named function whose declared extent holds the address.
        if let Some(function) = self.model.symbols.iter().find(|symbol| {
            symbol.size > 0
                && symbol.value < address
                && address < symbol.value.saturating_add(symbol.size)
        }) {
            let mut on_body = false;
            match (self.model.architecture, arm_mode) {
                ("x86", _) | ("x86_64", _) => {
                    let spans = decode_spans(
                        self.model,
                        &self.model.regions,
                        self.bytes,
                        function.value,
                        function.value.saturating_add(function.size),
                    );
                    if let Some(&(start, _)) =
                        spans.iter().find(|&&(start, end)| start <= address && address < end)
                    {
                        if start < address {
                            return Err(format!(
                                "{} is inside the instruction at {} of the function at {}",
                                hex(address),
                                hex(start),
                                hex(function.value)
                            ));
                        }
                        on_body = true;
                    }
                }
                ("arm64", _) | ("arm64_32", _) | ("arm", Some("arm")) => on_body = true,
                _ => {
                    accepted.not_checked.push(
                        "enclosing_function: REA has no public decoder for this architecture, \
                         so the enclosing function's instruction body was not checked"
                            .to_owned(),
                    );
                }
            }
            let note = if on_body {
                "The start is an instruction of this function's decoded body. The definition \
                 makes it a function start; the enclosing function keeps its start and body."
            } else {
                "The start is inside this function's declared extent. The definition makes it \
                 a function start; the declared extent is not shortened."
            };
            accepted.conflict = Some(symbol_record(function, Some(note)));
        }
        // The instruction-boundary check for variable-width architectures.
        if !boundary_checked {
            match self.model.architecture {
                "x86" | "x86_64" => {
                    let Some(&(range_start, _)) = self
                        .model
                        .code_ranges
                        .iter()
                        .find(|&&(start, end)| start <= address && address < end)
                    else {
                        unreachable!("the code discovery check above already passed");
                    };
                    let spans =
                        decode_spans(self.model, &self.model.regions, self.bytes, range_start, address);
                    let interior = spans
                        .iter()
                        .find(|&&(start, end)| start <= address && address < end);
                    match interior {
                        Some(&(start, _)) if start < address => {
                            return Err(format!(
                                "{} is inside the decoded instruction at {}",
                                hex(address),
                                hex(start)
                            ));
                        }
                        // A start exactly on a decoded instruction's first
                        // byte is on the boundary; there is nothing left to
                        // check and nothing to report.
                        Some(&(start, _)) if start == address => {}
                        _ => {
                            let reached = spans.last().map(|&(_, end)| end).unwrap_or(range_start);
                            if reached != address {
                                accepted.not_checked.push(format!(
                                    "boundary: the linear decode from {range_start:#x} stopped \
                                     before this address, so the instruction boundary is not \
                                     checked"
                                ));
                            }
                        }
                    }
                }
                _ => {
                    accepted.not_checked.push(
                        "boundary: REA has no public decoder for this architecture, so the \
                         instruction boundary is not checked"
                            .to_owned(),
                    );
                }
            }
        }
        Ok(accepted)
    }
}

// ------------------------------------------------------------------
// The store
// ------------------------------------------------------------------

/// One stored definition: an address, the ARM mode when the image is ARM32,
/// and the user's name when the request carried one.
#[derive(Clone, PartialEq, Eq)]
struct Definition {
    address: u64,
    arm_mode: Option<String>,
    name: Option<String>,
}

/// The stored definition set of one binary.
struct StoredSet {
    revision: u64,
    definitions: Vec<Definition>,
}

impl StoredSet {
    fn empty() -> Self {
        StoredSet {
            revision: 0,
            definitions: Vec::new(),
        }
    }

    fn find(&self, address: u64) -> Option<&Definition> {
        self.definitions.iter().find(|definition| definition.address == address)
    }
}

/// The directory this lane writes under the session's data root.
fn definitions_root(root: &Path) -> PathBuf {
    root.join("function-definitions")
}

fn definitions_path(root: &Path, digest: &str) -> PathBuf {
    definitions_root(root).join(format!("{digest}.json"))
}

/// Read one stored set. A missing file is an empty set at revision zero; a
/// file that does not parse is a real refusal.
fn load_store(path: &Path) -> Result<Option<StoredSet>, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let text =
        String::from_utf8(bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    let value = crate::parse(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    let revision = match value.get("revision") {
        Ok(Num(revision)) => revision
            .parse::<u64>()
            .map_err(|_| format!("{}: the stored revision is not a number", path.display()))?,
        _ => return Err(format!("{}: the store carries no revision", path.display())),
    };
    let rows = match value.get("definitions") {
        Ok(Arr(rows)) => rows,
        _ => return Err(format!("{}: the store holds no definition list", path.display())),
    };
    let mut definitions = Vec::new();
    for row in rows {
        let (address, arm_mode, name) = match row {
            Obj(map) => {
                let address = match map.get("address") {
                    Some(Str(address)) => address.clone(),
                    _ => {
                        return Err(format!(
                            "{}: a stored entry carries no address",
                            path.display()
                        ))
                    }
                };
                let address = parse_hex(&address)?;
                let arm_mode = match map.get("arm_mode") {
                    None | Some(Null) => None,
                    Some(Str(mode)) => Some(mode.clone()),
                    Some(_) => {
                        return Err(format!(
                            "{}: a stored entry's arm mode is not text",
                            path.display()
                        ))
                    }
                };
                let name = match map.get("name") {
                    None | Some(Null) => None,
                    Some(Str(name)) => Some(name.clone()),
                    Some(_) => {
                        return Err(format!(
                            "{}: a stored entry's name is not text",
                            path.display()
                        ))
                    }
                };
                (address, arm_mode, name)
            }
            _ => {
                return Err(format!(
                    "{}: a stored entry is not an object",
                    path.display()
                ))
            }
        };
        definitions.push(Definition {
            address,
            arm_mode,
            name,
        });
    }
    definitions.sort_by_key(|definition| definition.address);
    Ok(Some(StoredSet { revision, definitions }))
}

/// Render one stored set as the JSON text this lane saves.
fn render_store(set: &StoredSet, digest: &str, binary: &str) -> String {
    let definitions: Vec<Json> = set
        .definitions
        .iter()
        .map(|definition| {
            let mut fields: Vec<(&str, Json)> = vec![("address", s(&hex(definition.address)))];
            if let Some(mode) = &definition.arm_mode {
                fields.push(("arm_mode", s(mode)));
            }
            if let Some(name) = &definition.name {
                fields.push(("name", s(name)));
            }
            obj(fields)
        })
        .collect();
    obj(vec![
        ("sha256", s(digest)),
        ("binary", s(binary)),
        ("revision", n_u64(set.revision)),
        ("definitions", Arr(definitions)),
    ])
    .string()
}

/// Save one stored set: write the staged sibling, then rename it into
/// place, so a reader never sees a half-written store.
fn save_store(path: &Path, contents: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("{}: {error}", parent.display()))?;
    }
    let staged = PathBuf::from(format!("{}.tmp", path.display()));
    std::fs::write(&staged, contents.as_bytes())
        .map_err(|error| format!("{}: {error}", staged.display()))?;
    std::fs::rename(&staged, path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(())
}

// ------------------------------------------------------------------
// The tool
// ------------------------------------------------------------------

fn rejected(position: usize, address: &str, reason: String) -> Json {
    obj(vec![
        ("index", n_u64(position as u64)),
        ("address", s(address)),
        ("reason", s(&reason)),
    ])
}

fn row(accepted: &Accepted, outcome: &str) -> Json {
    let mut fields: Vec<(&str, Json)> = vec![
        ("index", n_u64(accepted.index as u64)),
        ("address", s(&hex(accepted.address))),
        ("outcome", s(outcome)),
        ("provenance", s("user")),
    ];
    if let Some(mode) = &accepted.arm_mode {
        fields.push(("arm_mode", s(mode)));
    }
    if let Some(name) = &accepted.name {
        fields.push(("name", s(name)));
    }
    if let Some(known) = &accepted.known {
        fields.push(("already_indexed", known.clone()));
    }
    if let Some(conflict) = &accepted.conflict {
        fields.push(("inside_function", conflict.clone()));
    }
    if !accepted.not_checked.is_empty() {
        fields.push(("not_checked", strings(&accepted.not_checked)));
    }
    obj(fields)
}

fn outcome_object(counts: &BTreeMap<&'static str, usize>) -> Json {
    obj(
        counts
            .iter()
            .map(|(outcome, count)| (*outcome, n_u64(*count as u64)))
            .collect(),
    )
}

/// The tool entry: define or remove the requested function starts for the
/// session's open binary.
pub fn run(args: &Json) -> Out {
    let remove = match args.get("remove") {
        Ok(Bool(value)) => *value,
        Ok(_) => return Err("remove must be a boolean".into()),
        Err(_) => false,
    };
    let requests = parse_requests(args)?;
    if !(1..=MAX_BATCH).contains(&requests.len()) {
        return Err(format!("a request defines 1 to {MAX_BATCH} function starts"));
    }
    let active = match crate::session_db::active_document() {
        Some(active) => active,
        None => return Err("No binary is open".into()),
    };
    let path = active.path.to_string_lossy().into_owned();
    let binary_id = active.name;
    let total = std::fs::metadata(&path)
        .map_err(|error| format!("{path}: {error}"))?
        .len();
    let bytes = crate::plist::read_bytes(&path, MAX_IMAGE_BYTES)?;
    let digest = crate::plist::sha256(&bytes);
    let root = match crate::session_db::data_root() {
        Some(root) => root,
        None => {
            return Err("The session has no data root to store definitions under".into())
        }
    };
    let store_path = definitions_path(&root, &digest);
    if remove {
        remove_definitions(&requests, &store_path, &binary_id, &digest)
    } else {
        define_definitions(&requests, &bytes, total, &store_path, &binary_id, &digest)
    }
}

/// Define the requested starts: check each on its own, save the accepted
/// ones together as one revision, and list every refusal.
fn define_definitions(
    requests: &[Requested],
    bytes: &[u8],
    total: u64,
    store_path: &Path,
    binary_id: &str,
    digest: &str,
) -> Out {
    let model = match image_model(bytes, total) {
        Ok(model) => model,
        Err(message) => {
            return Ok(obj(vec![
                ("status", s("unsupported")),
                ("binary_id", s(binary_id)),
                ("sha256", s(digest)),
                ("message", s(&message)),
            ]));
        }
    };
    let checker = Checker {
        model: &model,
        bytes,
    };
    let mut refused = Vec::new();
    let mut accepted: Vec<Accepted> = Vec::new();
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    for (position, requested) in requests.iter().enumerate() {
        match checker.check(requested, position) {
            Ok(entry) if !seen.insert(entry.address) => refused.push(rejected(
                position,
                &requested.address,
                format!("{} is listed twice", hex(entry.address)),
            )),
            Ok(entry) => accepted.push(entry),
            Err(reason) => refused.push(rejected(position, &requested.address, reason)),
        }
    }
    if accepted.is_empty() {
        return Ok(obj(vec![
            ("status", s("failed")),
            ("binary_id", s(binary_id)),
            ("sha256", s(digest)),
            ("defined", n_u64(0)),
            ("refused_count", n_u64(refused.len() as u64)),
            (
                "refused",
                Arr(refused.iter().take(MAX_LISTED_ROWS).cloned().collect()),
            ),
            ("message", s("No start was defined: every entry was refused. Each refused entry says why.")),
        ]));
    }
    // Merge the accepted starts into the stored set and save the revision.
    let stored = match load_store(store_path)? {
        Some(stored) => stored,
        None => StoredSet::empty(),
    };
    let mut definitions = stored.definitions.clone();
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut rows: Vec<Json> = Vec::new();
    let mut conflicts = 0usize;
    let mut saved = false;
    for entry in &accepted {
        let existing = definitions
            .iter_mut()
            .find(|definition| definition.address == entry.address);
        let outcome = match existing {
            Some(definition) => {
                if definition.arm_mode == entry.arm_mode && definition.name == entry.name {
                    "unchanged"
                } else {
                    definition.arm_mode = entry.arm_mode.clone();
                    definition.name = entry.name.clone();
                    "changed"
                }
            }
            None => {
                definitions.push(Definition {
                    address: entry.address,
                    arm_mode: entry.arm_mode.clone(),
                    name: entry.name.clone(),
                });
                "defined"
            }
        };
        *counts.entry(outcome).or_insert(0) += 1;
        saved |= outcome != "unchanged";
        conflicts += usize::from(entry.conflict.is_some());
        if rows.len() < MAX_LISTED_ROWS {
            rows.push(row(entry, outcome));
        }
    }
    definitions.sort_by_key(|definition| definition.address);
    let revision = if saved {
        let next = StoredSet {
            revision: stored.revision + 1,
            definitions,
        };
        save_store(store_path, &render_store(&next, digest, binary_id))?;
        next.revision
    } else {
        stored.revision
    };
    Ok(obj(vec![
        ("status", s(if saved { "applied" } else { "unchanged" })),
        ("binary_id", s(binary_id)),
        ("sha256", s(digest)),
        ("revision", n_u64(revision)),
        ("defined", n_u64(accepted.len() as u64)),
        ("outcomes", outcome_object(&counts)),
        ("conflict_count", n_u64(conflicts as u64)),
        ("refused_count", n_u64(refused.len() as u64)),
        ("functions", Arr(rows)),
        (
            "refused",
            Arr(refused.iter().take(MAX_LISTED_ROWS).cloned().collect()),
        ),
        ("provenance", s("user: each start is your statement, neither observed in the image nor inferred by REA")),
        ("next", s("The definitions are annotations over this image: REA's function listing keeps its own discovery beside them, and the definitions file is listed under the session data root. Remove one with remove true.")),
    ]))
}

/// Remove the requested starts from the stored set. A Thumb start is saved
/// at its even address, so an odd address resolves to it when the store
/// holds that and not the given one.
fn remove_definitions(
    requests: &[Requested],
    store_path: &Path,
    binary_id: &str,
    digest: &str,
) -> Out {
    let stored = match load_store(store_path)? {
        Some(stored) => stored,
        None => StoredSet::empty(),
    };
    let mut refused = Vec::new();
    let mut keys: Vec<(usize, u64)> = Vec::new();
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    for (position, requested) in requests.iter().enumerate() {
        let given = match parse_hex(requested.address.trim()) {
            Ok(address) => address,
            Err(reason) => {
                refused.push(rejected(position, &requested.address, reason));
                continue;
            }
        };
        // A Thumb start is saved at its even address.
        let address = if stored.find(given).is_none() && given & 1 == 1 && stored.find(given & !1).is_some() {
            given & !1
        } else {
            given
        };
        if seen.insert(address) {
            keys.push((position, address));
        }
    }
    if keys.is_empty() {
        return Ok(obj(vec![
            ("status", s("failed")),
            ("binary_id", s(binary_id)),
            ("sha256", s(digest)),
            ("removed", n_u64(0)),
            (
                "refused",
                Arr(refused.iter().take(MAX_LISTED_ROWS).cloned().collect()),
            ),
            ("message", s("No definition was removed: every entry was refused.")),
        ]));
    }
    let mut definitions = stored.definitions.clone();
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut rows: Vec<Json> = Vec::new();
    let mut removed = 0usize;
    for (position, address) in &keys {
        let before = definitions.len();
        definitions.retain(|definition| definition.address != *address);
        let outcome = if definitions.len() < before {
            removed += 1;
            "removed"
        } else {
            "absent"
        };
        *counts.entry(outcome).or_insert(0) += 1;
        if rows.len() < MAX_LISTED_ROWS {
            rows.push(obj(vec![
                ("index", n_u64(*position as u64)),
                ("address", s(&hex(*address))),
                ("outcome", s(outcome)),
            ]));
        }
    }
    let revision = if removed > 0 {
        let next = StoredSet {
            revision: stored.revision + 1,
            definitions,
        };
        save_store(store_path, &render_store(&next, digest, binary_id))?;
        next.revision
    } else {
        stored.revision
    };
    Ok(obj(vec![
        ("status", s(if removed > 0 { "applied" } else { "unchanged" })),
        ("binary_id", s(binary_id)),
        ("sha256", s(digest)),
        ("revision", n_u64(revision)),
        ("removed", n_u64(removed as u64)),
        ("outcomes", outcome_object(&counts)),
        ("functions", Arr(rows)),
        (
            "refused",
            Arr(refused.iter().take(MAX_LISTED_ROWS).cloned().collect()),
        ),
        ("next", s("The definitions file loses these starts, and a name saved with a definition goes with it. Define one again with remove false.")),
    ]))
}

// ------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::{LoadRegion, LoadSymbol};
    use std::sync::Mutex;

    /// A minimal x86_64 ELF: one file-backed PT_LOAD segment, readable and
    /// executable, carrying five bytes at 0x1000 — `push rbp`,
    /// `mov rbp, rsp` and `ret`. The header is 64 bytes, one program header
    /// 56, so the code starts at file offset 120 and the segment's file
    /// extent is [120, 125). The alignment congruence holds: offset % 8 ==
    /// address % 8 == 0.
    fn elf_fixture() -> Vec<u8> {
        let code: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0xc3];
        let mut bytes = vec![0u8; 64 + 56 + code.len()];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // ELFCLASS64
        bytes[5] = 1; // ELFDATA2LSB
        bytes[6] = 1; // EV_CURRENT
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        bytes[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // e_entry
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        bytes[40..48].copy_from_slice(&0u64.to_le_bytes()); // e_shoff
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let ph = 64;
        bytes[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // p_type PT_LOAD
        bytes[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // p_flags PF_R|PF_X
        bytes[ph + 8..ph + 16].copy_from_slice(&120u64.to_le_bytes()); // p_offset
        bytes[ph + 16..ph + 24].copy_from_slice(&0x1000u64.to_le_bytes()); // p_vaddr
        bytes[ph + 24..ph + 32].copy_from_slice(&0x1000u64.to_le_bytes()); // p_paddr
        bytes[ph + 32..ph + 40].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_filesz
        bytes[ph + 40..ph + 48].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_memsz
        bytes[ph + 48..ph + 56].copy_from_slice(&8u64.to_le_bytes()); // p_align
        bytes[120..].copy_from_slice(code);
        bytes
    }

    /// Open the fixture through the real session-database path and bind it
    /// as the dispatch session, so the tool reads the document exactly as
    /// the wire dispatch does.
    fn session(
        tag: &str,
        sample: &[u8],
    ) -> (PathBuf, Mutex<crate::session_db::SessionDb>) {
        let root = crate::root_hygiene::test_fixture_root(&format!("gap71c-{tag}"));
        let sample_path = root.join("sample_x86_64");
        std::fs::write(&sample_path, sample).expect("write the fixture");
        let db = Mutex::new(crate::session_db::SessionDb::new(root.clone()));
        let args = obj(vec![("path", s(&sample_path.to_string_lossy()))]);
        let mut progress = |_: u64, _: u64| {};
        db.lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .call("open_binary", &args, &|| false, &mut progress)
            .unwrap_or_else(|error| panic!("open_binary must accept the fixture: {error}"));
        (root, db)
    }

    /// One tool call over the bound session.
    fn call_tool(db: &Mutex<crate::session_db::SessionDb>, functions: Json, remove: bool) -> Json {
        let _bound = crate::session_db::bind_dispatch_session(db);
        let args = obj(vec![
            ("functions", functions),
            ("remove", crate::plist::flag(remove)),
        ]);
        super::run(&args).unwrap_or_else(|error| panic!("define_function must answer: {error}"))
    }

    fn field_text(value: &Json, key: &str) -> String {
        value
            .get(key)
            .unwrap_or_else(|error| panic!("the answer has no {key}: {error}"))
            .text()
            .unwrap_or_else(|error| panic!("{key} is not text: {error}"))
            .to_owned()
    }

    /// Read one text field through a dotted path; a numeric segment indexes
    /// into a list.
    fn field_path(value: &Json, path: &str) -> String {
        let mut current = value;
        for part in path.split('.') {
            current = if let Ok(index) = part.parse::<usize>() {
                let items = current
                    .array()
                    .unwrap_or_else(|error| panic!("{path}: not a list at {part}: {error}"));
                items
                    .get(index)
                    .unwrap_or_else(|| panic!("{path}: no entry {index}"))
            } else {
                current
                    .get(part)
                    .unwrap_or_else(|error| panic!("{path}: no {part}: {error}"))
            };
        }
        current
            .text()
            .unwrap_or_else(|error| panic!("{path} is not text: {error}"))
            .to_owned()
    }

    fn field_number(value: &Json, key: &str) -> u64 {
        value
            .get(key)
            .unwrap_or_else(|error| panic!("the answer has no {key}: {error}"))
            .string()
            .parse()
            .unwrap_or_else(|error| panic!("{key} is not a number: {error}"))
    }

    fn refused_rows(value: &Json) -> Vec<Json> {
        value
            .get("refused")
            .unwrap_or_else(|error| panic!("the answer has no refused list: {error}"))
            .array()
            .expect("refused is a list")
            .clone()
    }

    fn refused_reason(value: &Json, index: usize) -> String {
        refused_rows(value)[index]
            .get("reason")
            .unwrap_or_else(|error| panic!("refused entry {index} has no reason: {error}"))
            .text()
            .expect("the reason is text")
            .to_owned()
    }

    /// The entry builder the lifecycle tests use.
    fn entry(address: &str, name: Option<&str>) -> Json {
        let mut fields: Vec<(&str, Json)> = vec![("address", s(address))];
        if let Some(name) = name {
            fields.push(("name", s(name)));
        }
        obj(fields)
    }

    #[test]
    fn define_function_checks_a_start_and_saves_it_over_the_real_session_path() {
        let (root, db) = session("define-lifecycle", &elf_fixture());
        // A new start is defined and saved.
        let first = call_tool(&db, Arr(vec![entry("0x1000", Some("parse_header"))]), false);
        assert_eq!(field_text(&first, "status"), "applied");
        assert_eq!(field_number(&first, "defined"), 1);
        assert_eq!(field_number(&first, "revision"), 1);
        assert_eq!(field_path(&first, "functions.0.outcome"), "defined");
        // The store file exists under the data root, keyed by the digest.
        let store_root = definitions_root(&root);
        let store_files: Vec<String> = std::fs::read_dir(&store_root)
            .expect("the definitions directory exists")
            .map(|entry| entry.expect("a store entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(store_files.len(), 1, "exactly one store file: {store_files:?}");
        let stored = std::fs::read_to_string(store_root.join(&store_files[0]))
            .expect("the store file reads");
        let parsed = crate::parse(&stored).expect("the store parses");
        assert_eq!(parsed.get("sha256").and_then(|value| value.text()).ok(), Some(store_files[0].trim_end_matches(".json")));
        let definitions = parsed.get("definitions").and_then(|value| value.array()).expect("definitions");
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0].get("address").and_then(|value| value.text()).ok(), Some("0x1000"));
        assert_eq!(definitions[0].get("name").and_then(|value| value.text()).ok(), Some("parse_header"));
        // The same start again is unchanged, and saves nothing.
        let again = call_tool(&db, Arr(vec![entry("0x1000", Some("parse_header"))]), false);
        assert_eq!(field_text(&again, "status"), "unchanged");
        assert_eq!(field_number(&again, "revision"), 1);
        // A new name is a changed definition, one revision on.
        let renamed = call_tool(&db, Arr(vec![entry("0x1000", Some("parse_header_v2"))]), false);
        assert_eq!(field_text(&renamed, "status"), "applied");
        assert_eq!(field_path(&renamed, "functions.0.outcome"), "changed");
        assert_eq!(field_number(&renamed, "revision"), 2);
        // Removing takes the start out.
        let removed = call_tool(&db, Arr(vec![entry("0x1000", None)]), true);
        assert_eq!(field_text(&removed, "status"), "applied");
        assert_eq!(field_number(&removed, "removed"), 1);
        assert_eq!(field_number(&removed, "revision"), 3);
        let stored = std::fs::read_to_string(store_root.join(&store_files[0])).expect("the store reads");
        let parsed = crate::parse(&stored).expect("the store parses");
        let definitions = parsed.get("definitions").and_then(|value| value.array()).expect("definitions");
        assert_eq!(definitions.len(), 0, "the store holds no definitions after removal");
        // Removing an absent start reports absent and saves nothing.
        let absent = call_tool(&db, Arr(vec![entry("0x1000", None)]), true);
        assert_eq!(field_text(&absent, "status"), "unchanged");
        assert_eq!(field_path(&absent, "functions.0.outcome"), "absent");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn define_function_refuses_the_starts_the_image_contradicts() {
        let (root, db) = session("define-refusals", &elf_fixture());
        // 0x1002 sits inside the three-byte instruction at 0x1001; 0x2000
        // sits outside the segment; "sub_1000" is the form of a generated
        // name; "0xzz" is not hexadecimal; the last two entries both carry
        // the generated name "v3", so nothing is accepted.
        let answer = call_tool(
            &db,
            Arr(vec![
                entry("0x1002", None),
                entry("0x2000", None),
                entry("0x1001", Some("sub_1000")),
                entry("0xzz", None),
                entry("0x1004", Some("v3")),
                entry("0x1004", Some("v4")),
            ]),
            false,
        );
        assert_eq!(field_text(&answer, "status"), "failed");
        assert_eq!(field_number(&answer, "refused_count"), 6);
        assert_eq!(
            field_text(&answer, "message"),
            "No start was defined: every entry was refused. Each refused entry says why."
        );
        assert!(
            refused_reason(&answer, 0).contains("is inside the decoded instruction at 0x1001"),
            "{}",
            refused_reason(&answer, 0)
        );
        assert!(
            refused_reason(&answer, 1).contains("is not inside an executable segment"),
            "{}",
            refused_reason(&answer, 1)
        );
        assert!(
            refused_reason(&answer, 2).contains("has the form of a name REA generates"),
            "{}",
            refused_reason(&answer, 2)
        );
        assert!(
            refused_reason(&answer, 3).contains("1 to 16 hexadecimal digits"),
            "{}",
            refused_reason(&answer, 3)
        );
        assert!(
            refused_reason(&answer, 4).contains("has the form of a name REA generates"),
            "{}",
            refused_reason(&answer, 4)
        );
        // Nothing was accepted, so nothing was saved.
        assert!(!definitions_root(&root).exists(), "a fully refused batch saves nothing");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn define_function_refuses_a_start_listed_twice_and_saves_the_rest() {
        let (root, db) = session("define-twice", &elf_fixture());
        let answer = call_tool(
            &db,
            Arr(vec![
                entry("0x1001", Some("entry_point")),
                entry("0x1001", None),
                entry("0x1004", None),
            ]),
            false,
        );
        assert_eq!(field_text(&answer, "status"), "applied");
        assert_eq!(field_number(&answer, "defined"), 2);
        assert_eq!(field_number(&answer, "refused_count"), 1);
        assert!(
            refused_reason(&answer, 0).contains("0x1001 is listed twice"),
            "{}",
            refused_reason(&answer, 0)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A synthetic image model with one named function, driving the
    /// known-start, containing-function, interior and on-body branches
    /// without a session.
    #[test]
    fn a_start_the_image_already_names_is_reported_and_conflicts_are_recorded() {
        let model = ImageModel {
            architecture: "x86_64",
            regions: vec![LoadRegion {
                offset: 120,
                address: 0x1000,
                file_size: 5,
                memory_size: 5,
                executable: true,
            }],
            code_ranges: vec![(0x1000, 0x1005)],
            symbols: vec![LoadSymbol {
                name_display: "known_function".into(),
                value: 0x1001,
                size: 4,
                kind: "function",
            }],
        };
        let bytes = elf_fixture();
        let checker = Checker {
            model: &model,
            bytes: &bytes,
        };
        // The known start is reported, not redefined.
        let known = checker
            .check(&Requested { address: "0x1001".into(), name: None }, 0)
            .expect("the known start passes every check");
        let record = known.known.expect("the known record is reported");
        assert_eq!(record.get("name").and_then(|value| value.text()).ok(), Some("known_function"));
        assert_eq!(record.get("start").and_then(|value| value.text()).ok(), Some("0x1001"));
        // 0x1002 is inside the decoded instruction at 0x1001 of the named
        // function, so it is refused with both addresses named.
        let reason = checker
            .check(&Requested { address: "0x1002".into(), name: None }, 0)
            .expect_err("the interior of a decoded instruction is refused");
        assert!(
            reason.contains("0x1002 is inside the instruction at 0x1001 of the function at 0x1001"),
            "{reason}"
        );
        // 0x1004 is an instruction start of the named function's body: a
        // conflict that keeps the enclosing function, not a refusal.
        let conflict = checker
            .check(&Requested { address: "0x1004".into(), name: None }, 0)
            .expect("the on-body start passes every check");
        let inside = conflict.conflict.expect("the conflict is recorded");
        assert_eq!(inside.get("start").and_then(|value| value.text()).ok(), Some("0x1001"));
        assert!(
            inside
                .get("note")
                .and_then(|value| value.text())
                .unwrap_or("")
                .contains("decoded body"),
            "the on-body note says the body: {inside:?}"
        );
    }

    #[test]
    fn text_and_json_lists_read_the_same_starts() {
        let text = "# from a symbol list\n0x1000\tparse_header\n\n0X2000  helper\n0x3000\n";
        let requests = parse_list(text).expect("the text list reads");
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].address, "0x1000");
        assert_eq!(requests[0].name.as_deref(), Some("parse_header"));
        assert_eq!(requests[1].address, "0X2000");
        assert_eq!(requests[1].name.as_deref(), Some("helper"));
        assert_eq!(requests[2].address, "0x3000");
        assert_eq!(requests[2].name, None);
        let json = parse_list(r#"[{"address":"0x10","name":"a"},"0x20"]"#).expect("the JSON list reads");
        assert_eq!(json.len(), 2);
        let wrapped = parse_list(r#"{"functions":[{"address":"0x10"}]}"#).expect("the wrapped list reads");
        assert_eq!(wrapped[0].address, "0x10");
        assert!(parse_list(r#"[{"address":"0x10","size":4}]"#).is_err());
        assert!(parse_list(r#"[7]"#).is_err());
        assert_eq!(parse_hex("0x1f"), Ok(0x1f));
        assert!(parse_hex("0x").is_err() && parse_hex("0x12345678901234567").is_err());
    }

    #[test]
    fn names_follow_the_upstream_rules() {
        assert!(validate_name("parse_header").is_ok());
        assert!(validate_name("main").is_ok());
        assert!(validate_name("std::vector<int>::push_back").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name(&"a".repeat(MAX_NAME_BYTES + 1)).is_err());
        assert!(validate_name("1st").unwrap_err().contains("must not start with a digit"));
        assert!(validate_name("sub_1000").unwrap_err().contains("has the form of a name REA generates"));
        assert!(validate_name("v3").unwrap_err().contains("has the form of a name REA generates"));
        assert!(validate_name("stack_1f4").unwrap_err().contains("has the form of a name REA generates"));
        assert!(validate_name("unknown_40").unwrap_err().contains("has the form of a name REA generates"));
        assert!(validate_name("__hidden").unwrap_err().contains("has the form of a name REA generates"));
        assert!(validate_name("a name with spaces").unwrap_err().contains("holds letters, digits"));
        // A plain C++ template list prints as itself; an unbalanced angle
        // bracket, a top-level operator and a bare space do not.
        assert!(is_plain("std::vector<int, char>"));
        assert!(is_plain_annotation("std::map<int, std::string>"));
        // A destructor name prints plain but is not an annotation name:
        // a leading `~` alone reads as the bitwise complement.
        assert!(is_plain("~destructor"));
        assert!(!is_plain_annotation("~destructor"));
        assert!(is_plain("Foo<int>::Bar<char>"));
        assert!(!is_plain("Foo<int"));
        assert!(!is_plain("a+b"));
        assert!(!is_plain("a b"));
    }
}