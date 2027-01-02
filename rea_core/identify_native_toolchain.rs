//! Native toolchain identifier. ELF, PE and Mach-O images are searched for
//! the runtime symbols, runtime messages, mangled names, source paths and
//! producer strings that name the compiler family that built them. The image is
//! never executed and no compiler is needed.
//!
//! The verdict comes from markers only. A language is identified when two
//! distinct markers were observed in two distinct text regions and at least
//! one of them is strong. More than one supported language, too few markers or
//! no marker leaves the verdict unknown. A version is reported only when a
//! marker states it.
#![allow(dead_code)]

use crate::plist::{self, flag, n_u64, obj, s, strings};
use crate::Json;
use crate::Json::{Arr, Null};

pub const TOOLS: &[&str] = &["identify_native_toolchain"];

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "identify_native_toolchain" => inspect(args),
        other => Err(format!("{other} is not provided by the native toolchain reader")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

const DEFAULT_MAX_FILE_BYTES: i64 = 536_870_912;
const DEFAULT_MAX_STRUCTURE_BYTES: i64 = 536_870_912;
const DEFAULT_MAX_SCAN_BYTES: i64 = 67_108_864;
const DEFAULT_MAX_VERSION_BYTES: i64 = 65_536;
const MAX_FILE_BYTES_LIMIT: i64 = 536_870_912;
const MAX_STRUCTURE_BYTES_LIMIT: i64 = 536_870_912;
const MAX_SCAN_BYTES_LIMIT: i64 = 536_870_912;
const MAX_VERSION_BYTES_LIMIT: i64 = 16_777_216;

/// The shortest printable run that can carry a marker.
const MIN_RUN: usize = 4;
/// The longest matched context kept for a marker.
const MAX_CONTEXT: usize = 240;
/// Runs examined between two deadline checks.
const DEADLINE_STRIDE: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Exact,
    Prefix,
    Contains,
}

struct Marker {
    language: &'static str,
    kind: &'static str,
    mode: Mode,
    needle: &'static str,
    strong: bool,
}

/// The supported toolchains and the markers that name them.
const MARKERS: &[Marker] = &[
    // Nim.
    Marker { language: "nim", kind: "runtime_symbol", mode: Mode::Prefix, needle: "nimGC", strong: true },
    Marker { language: "nim", kind: "runtime_symbol", mode: Mode::Prefix, needle: "NimMain", strong: true },
    Marker { language: "nim", kind: "runtime_message", mode: Mode::Contains, needle: "Nim runtime", strong: true },
    Marker { language: "nim", kind: "runtime_message", mode: Mode::Contains, needle: "Nim Error:", strong: true },
    Marker { language: "nim", kind: "producer_string", mode: Mode::Contains, needle: "Nim compiler", strong: true },
    Marker { language: "nim", kind: "producer_string", mode: Mode::Contains, needle: "Nim version ", strong: true },
    Marker { language: "nim", kind: "source_path", mode: Mode::Contains, needle: ".nim", strong: true },
    Marker { language: "nim", kind: "producer_string", mode: Mode::Prefix, needle: "nim-", strong: false },
    // Zig.
    Marker { language: "zig", kind: "producer_string", mode: Mode::Contains, needle: "zig version ", strong: true },
    Marker { language: "zig", kind: "producer_string", mode: Mode::Contains, needle: "Zig compiler", strong: true },
    Marker { language: "zig", kind: "source_path", mode: Mode::Contains, needle: ".zig", strong: true },
    Marker { language: "zig", kind: "runtime_message", mode: Mode::Contains, needle: "error: unrecoverable error", strong: true },
    Marker { language: "zig", kind: "runtime_symbol", mode: Mode::Prefix, needle: "std.debug.", strong: true },
    Marker { language: "zig", kind: "mangled_name", mode: Mode::Prefix, needle: "anon.", strong: true },
    Marker { language: "zig", kind: "runtime_message", mode: Mode::Contains, needle: "panic: ", strong: false },
    // Haskell, built by GHC.
    Marker { language: "ghc", kind: "runtime_symbol", mode: Mode::Prefix, needle: "ghc_", strong: true },
    Marker { language: "ghc", kind: "runtime_symbol", mode: Mode::Prefix, needle: "GHCzi", strong: true },
    Marker { language: "ghc", kind: "runtime_symbol", mode: Mode::Prefix, needle: "rts_", strong: true },
    Marker { language: "ghc", kind: "producer_string", mode: Mode::Contains, needle: "GHC ", strong: true },
    Marker { language: "ghc", kind: "producer_string", mode: Mode::Prefix, needle: "ghc-", strong: true },
    Marker { language: "ghc", kind: "source_path", mode: Mode::Contains, needle: ".hs", strong: true },
    Marker { language: "ghc", kind: "runtime_message", mode: Mode::Contains, needle: "Prelude.", strong: true },
    Marker { language: "ghc", kind: "runtime_message", mode: Mode::Contains, needle: "<<loop>>", strong: true },
    Marker { language: "ghc", kind: "runtime_symbol", mode: Mode::Prefix, needle: "stg_", strong: false },
    // OCaml.
    Marker { language: "ocaml", kind: "runtime_symbol", mode: Mode::Prefix, needle: "caml_", strong: true },
    Marker { language: "ocaml", kind: "runtime_symbol", mode: Mode::Prefix, needle: "Camlinternal", strong: true },
    Marker { language: "ocaml", kind: "runtime_symbol", mode: Mode::Prefix, needle: "Stdlib__", strong: true },
    Marker { language: "ocaml", kind: "producer_string", mode: Mode::Contains, needle: "OCaml", strong: true },
    Marker { language: "ocaml", kind: "source_path", mode: Mode::Contains, needle: ".ml", strong: true },
    Marker { language: "ocaml", kind: "runtime_message", mode: Mode::Contains, needle: "Fatal error: exception", strong: true },
    Marker { language: "ocaml", kind: "runtime_symbol", mode: Mode::Prefix, needle: "stakemachine", strong: false },
    // D.
    Marker { language: "d", kind: "runtime_symbol", mode: Mode::Prefix, needle: "_Dmain", strong: true },
    Marker { language: "d", kind: "runtime_symbol", mode: Mode::Contains, needle: "ModuleInfo", strong: true },
    Marker { language: "d", kind: "producer_string", mode: Mode::Contains, needle: "DMD v", strong: true },
    Marker { language: "d", kind: "producer_string", mode: Mode::Contains, needle: "LDC - the LLVM D compiler", strong: true },
    Marker { language: "d", kind: "runtime_message", mode: Mode::Contains, needle: "core.exception", strong: true },
];

/// The version prefixes that a marker may carry, per language.
const VERSION_PREFIXES: &[(&str, &str)] = &[
    ("nim", "Nim version "),
    ("nim", "Nim v"),
    ("nim", "nim-"),
    ("nim", "Nim "),
    ("zig", "zig version "),
    ("zig", "Zig version "),
    ("zig", "Zig "),
    ("ghc", "GHC "),
    ("ghc", "ghc-"),
    ("ocaml", "OCaml version "),
    ("ocaml", "OCaml "),
    ("ocaml", "ocaml-"),
    ("d", "DMD v"),
    ("d", "LDC - the LLVM D compiler ("),
];

/// The supported languages, in report order.
const LANGUAGES: &[&str] = &["nim", "zig", "ghc", "ocaml", "d"];

fn language_name(key: &str) -> &'static str {
    match key {
        "nim" => "Nim",
        "zig" => "Zig",
        "ghc" => "Haskell (GHC)",
        "ocaml" => "OCaml",
        "d" => "D",
        _ => "unknown",
    }
}

#[derive(Clone)]
struct Region {
    name: String,
    kind: &'static str,
    offset: usize,
    size: usize,
    executable: bool,
}

struct Image {
    format: &'static str,
    bits: u32,
    little_endian: bool,
    architecture: Option<String>,
    architecture_source: &'static str,
    regions: Vec<Region>,
    limitations: Vec<String>,
}

#[derive(Clone)]
struct Observation {
    marker: usize,
    offset: usize,
    run_start: usize,
    region_name: String,
    region_kind: &'static str,
    context: String,
    context_truncated: bool,
}

fn inspect(args: &Json) -> Result<Json, String> {
    let _deadline = plist::begin_deadline(args)?;
    let path = plist::require_path(args)?;
    let max_file_bytes = plist::opt_i64(args, "max_file_bytes", DEFAULT_MAX_FILE_BYTES, 64, MAX_FILE_BYTES_LIMIT)?;
    let max_structure_bytes = plist::opt_i64(args, "max_structure_bytes", DEFAULT_MAX_STRUCTURE_BYTES, 64, MAX_STRUCTURE_BYTES_LIMIT)?;
    let max_scan_bytes = plist::opt_i64(args, "max_scan_bytes", DEFAULT_MAX_SCAN_BYTES, 4096, MAX_SCAN_BYTES_LIMIT)?;
    let max_version_bytes = plist::opt_i64(args, "max_version_bytes", DEFAULT_MAX_VERSION_BYTES, 1024, MAX_VERSION_BYTES_LIMIT)?;
    let requested = plist::opt_str(args, "architecture")?.map(str::to_string);
    if let Some(name) = &requested {
        if !matches!(name.as_str(), "x86" | "x86_64" | "arm" | "arm64" | "arm64e" | "arm64e.x1") {
            return Err(format!(
                "architecture must be one of x86, x86_64, arm, arm64, arm64e or arm64e.x1; received {name}"
            ));
        }
    }
    let bytes = plist::read_bytes(path, max_file_bytes as usize)?;
    let image = parse_image(&bytes, requested.as_deref(), max_structure_bytes as usize)?;
    let (observations, examined, scan_stopped) = scan_regions(&bytes, &image, max_scan_bytes as usize)?;
    let (versions, version_examined, version_stopped) = find_versions(&observations, max_version_bytes as usize);
    let verdict = classify(&observations, &versions);
    let mut limitations = image.limitations.clone();
    if scan_stopped {
        limitations.push(format!("the marker scan stopped at the {max_scan_bytes}-byte max_scan_bytes allowance"));
    }
    if version_stopped {
        limitations.push(format!(
            "the version search stopped at the {max_version_bytes}-byte max_version_bytes allowance"
        ));
    }
    let mut stopped: Vec<String> = Vec::new();
    if scan_stopped {
        stopped.push("max_scan_bytes".to_string());
    }
    if version_stopped {
        stopped.push("max_version_bytes".to_string());
    }
    let partial = scan_stopped || version_stopped;

    let marker_items: Vec<Json> = observations
        .iter()
        .map(|observation| {
            let marker = &MARKERS[observation.marker];
            obj(vec![
                ("language", s(marker.language)),
                ("language_name", s(language_name(marker.language))),
                ("kind", s(marker.kind)),
                ("marker", s(marker.needle)),
                ("strong", flag(marker.strong)),
                ("offset", n_u64(observation.offset as u64)),
                ("section", s(&observation.region_name)),
                ("section_kind", s(observation.region_kind)),
                ("matched_text", s(marker.needle)),
                ("context", s(&observation.context)),
                ("context_truncated", flag(observation.context_truncated)),
            ])
        })
        .collect();
    let total_markers = marker_items.len() as u64;

    let mut counts: Vec<(&str, Json)> = Vec::new();
    for language in LANGUAGES {
        let count = observations
            .iter()
            .filter(|observation| MARKERS[observation.marker].language == *language)
            .count();
        counts.push((language, n_u64(count as u64)));
    }

    let region_items: Vec<Json> = image
        .regions
        .iter()
        .map(|region| {
            obj(vec![
                ("name", s(&region.name)),
                ("kind", s(region.kind)),
                ("offset", n_u64(region.offset as u64)),
                ("size", n_u64(region.size as u64)),
                ("executable", flag(region.executable)),
            ])
        })
        .collect();

    Ok(obj(vec![
        ("path", s(path)),
        ("format", s(image.format)),
        ("bits", n_u64(image.bits as u64)),
        ("byte_order", s(if image.little_endian { "little" } else { "big" })),
        (
            "architecture",
            image.architecture.clone().map(|value| s(&value)).unwrap_or(Null),
        ),
        ("architecture_source", s(image.architecture_source)),
        ("regions", Arr(region_items)),
        ("examined_bytes", n_u64(examined as u64)),
        ("version_bytes_examined", n_u64(version_examined as u64)),
        ("partial_coverage", flag(partial)),
        ("stopped_by", strings(&stopped)),
        ("marker_counts", obj(counts)),
        ("languages", Arr(language_summaries(&observations, &versions))),
        ("verdict", verdict),
        (
            "markers",
            plist::coverage(marker_items, Some(total_markers), !partial, limitations),
        ),
    ]))
}

/// One summary row per language that produced at least one marker.
fn language_summaries(observations: &[Observation], versions: &[(&'static str, String)]) -> Vec<Json> {
    let mut rows: Vec<Json> = Vec::new();
    for language in LANGUAGES {
        let own: Vec<&Observation> = observations
            .iter()
            .filter(|observation| MARKERS[observation.marker].language == *language)
            .collect();
        if own.is_empty() {
            continue;
        }
        let mut regions: Vec<u64> = own.iter().map(|observation| observation.run_start as u64).collect();
        regions.sort_unstable();
        regions.dedup();
        let strong = own
            .iter()
            .filter(|observation| MARKERS[observation.marker].strong)
            .count();
        let version = versions
            .iter()
            .find(|(name, _)| name == language)
            .map(|(_, value)| s(value));
        rows.push(obj(vec![
            ("language", s(language)),
            ("language_name", s(language_name(language))),
            ("marker_count", n_u64(own.len() as u64)),
            ("strong_marker_count", n_u64(strong as u64)),
            ("text_regions", n_u64(regions.len() as u64)),
            ("version", version.unwrap_or(Null)),
        ]));
    }
    rows
}

/// The verdict is derived from the markers alone.
fn classify(observations: &[Observation], versions: &[(&'static str, String)]) -> Json {
    let mut candidates: Vec<&'static str> = Vec::new();
    let mut reason = String::new();
    for language in LANGUAGES {
        let own: Vec<&Observation> = observations
            .iter()
            .filter(|observation| MARKERS[observation.marker].language == *language)
            .collect();
        if own.is_empty() {
            continue;
        }
        let strong = own
            .iter()
            .filter(|observation| MARKERS[observation.marker].strong)
            .count();
        let mut regions: Vec<u64> = own.iter().map(|observation| observation.run_start as u64).collect();
        regions.sort_unstable();
        regions.dedup();
        if own.len() >= 2 && strong >= 1 && regions.len() >= 2 {
            candidates.push(language);
        } else if reason.is_empty() {
            reason = format!(
                "{} carried {} marker(s), {} strong, in {} text region(s); two distinct markers in two text regions with one strong are required",
                language_name(language),
                own.len(),
                strong,
                regions.len()
            );
        }
    }
    if candidates.len() == 1 {
        let language = candidates[0];
        let version = versions
            .iter()
            .find(|(name, _)| *name == language)
            .map(|(_, value)| value.clone());
        return obj(vec![
            ("status", s("identified")),
            ("language", s(language)),
            ("language_name", s(language_name(language))),
            (
                "version",
                version.clone().map(|value| s(&value)).unwrap_or(Null),
            ),
            (
                "reason",
                s("two distinct markers in two text regions name this toolchain, one of them strong"),
            ),
        ]);
    }
    if candidates.len() > 1 {
        let names: Vec<String> = candidates
            .iter()
            .map(|language| language_name(language).to_string())
            .collect();
        reason = format!("more than one supported toolchain matched: {}", names.join(", "));
    }
    if reason.is_empty() {
        reason = "no supported toolchain marker was observed in the examined bytes".to_string();
    }
    obj(vec![
        ("status", s("unknown")),
        ("language", Null),
        ("language_name", Null),
        ("version", Null),
        ("reason", s(&reason)),
    ])
}

/// Scan the ordered regions, data before code, within the byte allowance.
fn scan_regions(bytes: &[u8], image: &Image, budget: usize) -> Result<(Vec<Observation>, usize, bool), String> {
    let buckets = marker_buckets();
    let mut observed: Vec<Option<Observation>> = vec![None; MARKERS.len()];
    let mut order: Vec<usize> = Vec::new();
    let mut regions = image.regions.clone();
    regions.sort_by_key(|region| (region.executable, region.offset));
    let mut examined = 0usize;
    let mut remaining = budget;
    let mut stopped = false;
    for region in &regions {
        if remaining == 0 {
            stopped = true;
            break;
        }
        let start = region.offset.min(bytes.len());
        let end = (region.offset.saturating_add(region.size)).min(bytes.len()).max(start);
        let take = (end - start).min(remaining);
        let slice = &bytes[start..start + take];
        scan_slice(slice, start, region, take < end - start, &buckets, &mut observed, &mut order)?;
        examined += take;
        remaining -= take;
        if remaining == 0 {
            stopped = true;
            break;
        }
    }
    let mut observations: Vec<Observation> = Vec::new();
    for index in order {
        if let Some(observation) = observed[index].take() {
            observations.push(observation);
        }
    }
    Ok((observations, examined, stopped))
}

/// Walk the printable runs of one slice and record every marker they carry.
fn scan_slice(
    slice: &[u8],
    base: usize,
    region: &Region,
    cut_region: bool,
    buckets: &[Vec<usize>],
    observed: &mut [Option<Observation>],
    order: &mut Vec<usize>,
) -> Result<(), String> {
    let mut index = 0usize;
    let mut runs = 0usize;
    while index < slice.len() {
        if !is_printable(slice[index]) {
            index += 1;
            continue;
        }
        let start = index;
        while index < slice.len() && is_printable(slice[index]) {
            index += 1;
        }
        let end = index;
        if end - start < MIN_RUN {
            continue;
        }
        runs += 1;
        if runs % DEADLINE_STRIDE == 0 {
            plist::check_deadline()?;
        }
        let run = &slice[start..end];
        let cut = cut_region && end == slice.len();
        let mut position = 0usize;
        while position < run.len() {
            let bucket = &buckets[run[position] as usize];
            for candidate in bucket {
                let marker_index = *candidate;
                if observed[marker_index].is_some() {
                    continue;
                }
                let marker = &MARKERS[marker_index];
                let hit = match marker.mode {
                    Mode::Exact => position == 0 && run.len() == marker.needle.len() && !cut,
                    Mode::Prefix => {
                        position == 0
                            && (run.starts_with(marker.needle.as_bytes())
                                || unprefixed(run, marker.needle))
                    }
                    Mode::Contains => run[position..].starts_with(marker.needle.as_bytes()),
                };
                if !hit {
                    continue;
                }
                let context_full = String::from_utf8_lossy(run).to_string();
                let (context, context_truncated) = if context_full.len() > MAX_CONTEXT {
                    (context_full[..MAX_CONTEXT].to_string(), true)
                } else {
                    (context_full, false)
                };
                observed[marker_index] = Some(Observation {
                    marker: marker_index,
                    offset: base + start + position,
                    run_start: base + start,
                    region_name: region.name.clone(),
                    region_kind: region.kind,
                    context,
                    context_truncated,
                });
                order.push(marker_index);
            }
            position += 1;
        }
    }
    Ok(())
}

/// Group the markers by their first byte so a run is matched in one pass.
fn marker_buckets() -> Vec<Vec<usize>> {
    let mut buckets: Vec<Vec<usize>> = vec![Vec::new(); 256];
    for (index, marker) in MARKERS.iter().enumerate() {
        let first = marker.needle.as_bytes()[0] as usize;
        buckets[first].push(index);
    }
    buckets
}

fn is_printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

/// A symbol that lost its platform underscore still names the same marker.
fn unprefixed(run: &[u8], needle: &str) -> bool {
    match run.strip_prefix(b"_") {
        Some(rest) => rest.starts_with(needle.as_bytes()),
        None => false,
    }
}

/// Read the version a marker states, within the version allowance.
fn find_versions(
    observations: &[Observation],
    max_version_bytes: usize,
) -> (Vec<(&'static str, String)>, usize, bool) {
    let mut versions: Vec<(&'static str, String)> = Vec::new();
    let mut budget = max_version_bytes;
    let mut examined = 0usize;
    let mut stopped = false;
    let mut order: Vec<usize> = (0..observations.len()).collect();
    order.sort_by_key(|index| {
        if MARKERS[observations[*index].marker].kind == "producer_string" {
            0
        } else {
            1
        }
    });
    for index in order {
        let observation = &observations[index];
        let marker = &MARKERS[observation.marker];
        if versions.iter().any(|(language, _)| *language == marker.language) {
            continue;
        }
        if budget == 0 {
            stopped = true;
            break;
        }
        let take = observation.context.len().min(budget);
        let window = &observation.context[..take];
        examined += take;
        budget -= take;
        if take < observation.context.len() {
            stopped = true;
        }
        if let Some(version) = extract_version(marker.language, window) {
            versions.push((marker.language, version));
        }
    }
    (versions, examined, stopped)
}

/// The version token that follows a version prefix.
fn extract_version(language: &str, context: &str) -> Option<String> {
    for (prefix_language, prefix) in VERSION_PREFIXES {
        if *prefix_language != language {
            continue;
        }
        let Some(at) = context.find(prefix) else {
            continue;
        };
        let rest = &context[at + prefix.len()..];
        let token: String = rest
            .chars()
            .take_while(|character| character.is_ascii_alphanumeric() || *character == '.' || *character == '+')
            .collect();
        if !token.starts_with(|character: char| character.is_ascii_digit()) {
            continue;
        }
        let trimmed = token.trim_end_matches(|character: char| !character.is_ascii_alphanumeric());
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Parse the image container and the regions that carry its content.
fn parse_image(bytes: &[u8], requested: Option<&str>, structure_limit: usize) -> Result<Image, String> {
    if bytes.len() < 4 {
        return Err("the image is too short to carry a container header".into());
    }
    if bytes[0..4] == [0x7f, b'E', b'L', b'F'] {
        return parse_elf(bytes, structure_limit);
    }
    if bytes[0..2] == *b"MZ" {
        return parse_pe(bytes, structure_limit);
    }
    let magic = u32_at(bytes, 0, true).unwrap_or(0);
    match magic {
        0xfeedface | 0xfeedfacf | 0xcefaedfe | 0xcffaedfe => parse_macho(bytes, requested, structure_limit),
        0xcafebabe | 0xbebafeca => parse_fat_macho(bytes, requested, structure_limit),
        _ => Err("the image is not an ELF, PE or Mach-O container".into()),
    }
}

/// ELF header, section table and section names.
fn parse_elf(bytes: &[u8], structure_limit: usize) -> Result<Image, String> {
    if bytes.len() < 64 {
        return Err("the ELF header is truncated".into());
    }
    let bits = match bytes[4] {
        1 => 32,
        2 => 64,
        _ => return Err("the ELF class is neither 32-bit nor 64-bit".into()),
    };
    let little_endian = match bytes[5] {
        1 => true,
        2 => false,
        _ => return Err("the ELF data encoding is neither little-endian nor big-endian".into()),
    };
    let machine = u16_at(bytes, 18, little_endian).unwrap_or(0);
    let architecture = elf_machine_name(machine);
    let mut limitations: Vec<String> = Vec::new();
    let mut regions: Vec<Region> = Vec::new();

    let (section_offset, entry_size, section_count, string_index) = if bits == 64 {
        (
            u64_at(bytes, 0x28, little_endian).unwrap_or(0) as usize,
            u16_at(bytes, 0x3a, little_endian).unwrap_or(0) as usize,
            u16_at(bytes, 0x3c, little_endian).unwrap_or(0) as usize,
            u16_at(bytes, 0x3e, little_endian).unwrap_or(0) as usize,
        )
    } else {
        (
            u32_at(bytes, 0x20, little_endian).unwrap_or(0) as usize,
            u16_at(bytes, 0x2e, little_endian).unwrap_or(0) as usize,
            u16_at(bytes, 0x30, little_endian).unwrap_or(0) as usize,
            u16_at(bytes, 0x32, little_endian).unwrap_or(0) as usize,
        )
    };

    if section_offset != 0 && entry_size >= 40 {
        let table_end = section_offset.saturating_add(entry_size.saturating_mul(section_count.max(1)));
        if table_end > bytes.len() || table_end > structure_limit {
            limitations.push(
                "the section table was not read because it extends past the structure allowance or the image"
                    .to_string(),
            );
        } else {
            let mut count = section_count;
            let mut strings_index = string_index;
            if count == 0 {
                count = u64_at(bytes, section_offset + 0x20, little_endian).unwrap_or(0) as usize;
                if bits == 32 {
                    count = u32_at(bytes, section_offset + 0x14, little_endian).unwrap_or(0) as usize;
                }
            }
            if strings_index == 0xffff {
                strings_index = u32_at(bytes, section_offset + 0x28, little_endian).unwrap_or(0) as usize;
            }
            let string_table = if strings_index < count {
                let header = section_offset + strings_index * entry_size;
                let offset = section_value_u64(bytes, header, entry_size, little_endian, 0x18) as usize;
                let size = section_value_u64(bytes, header, entry_size, little_endian, 0x20) as usize;
                Some((offset, size))
            } else {
                None
            };
            for index in 0..count.min(4096) {
                let header = section_offset + index * entry_size;
                if header + entry_size > bytes.len() {
                    break;
                }
                let name_offset = u32_at(bytes, header, little_endian).unwrap_or(0) as usize;
                let section_type = u32_at(bytes, header + 4, little_endian).unwrap_or(0);
                let flags = section_value_u64(bytes, header, entry_size, little_endian, 0x08);
                let offset = section_value_u64(bytes, header, entry_size, little_endian, 0x18) as usize;
                let size = section_value_u64(bytes, header, entry_size, little_endian, 0x20) as usize;
                if section_type == 8 || size == 0 {
                    continue;
                }
                if offset >= bytes.len() {
                    continue;
                }
                let name = match string_table {
                    Some((table_offset, table_size)) => read_section_name(
                        bytes,
                        table_offset,
                        table_size,
                        name_offset,
                    ),
                    None => format!("section {index}"),
                };
                regions.push(Region {
                    name,
                    kind: "section",
                    offset,
                    size: size.min(bytes.len() - offset),
                    executable: flags & 0x4 != 0,
                });
            }
        }
    }

    if regions.is_empty() {
        limitations.push("no section was read; the whole image was scanned as one region".to_string());
        regions.push(Region {
            name: "<image>".to_string(),
            kind: "image",
            offset: 0,
            size: bytes.len(),
            executable: false,
        });
    }

    Ok(Image {
        format: "elf",
        bits,
        little_endian,
        architecture,
        architecture_source: "image",
        regions,
        limitations,
    })
}

/// One field of an ELF section header, for both class widths.
fn section_value_u64(bytes: &[u8], header: usize, entry_size: usize, little_endian: bool, field: usize) -> u64 {
    if entry_size >= 64 {
        u64_at(bytes, header + field, little_endian).unwrap_or(0)
    } else {
        u32_at(bytes, header + field, little_endian).unwrap_or(0) as u64
    }
}

fn read_section_name(bytes: &[u8], table_offset: usize, table_size: usize, name_offset: usize) -> String {
    if table_offset == 0 || name_offset >= table_size {
        return format!("section+{name_offset}");
    }
    let start = table_offset + name_offset;
    if start >= bytes.len() {
        return format!("section+{name_offset}");
    }
    let end = (start + 256).min(bytes.len()).min(table_offset + table_size);
    let slice = &bytes[start..end];
    let stop = slice.iter().position(|byte| *byte == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..stop]).to_string()
}

fn elf_machine_name(machine: u16) -> Option<String> {
    let name = match machine {
        0x03 => "x86",
        0x3e => "x86_64",
        0x28 => "arm",
        0xb7 => "arm64",
        _ => return None,
    };
    Some(name.to_string())
}

/// PE header, section table and section names.
fn parse_pe(bytes: &[u8], structure_limit: usize) -> Result<Image, String> {
    if bytes.len() < 0x40 {
        return Err("the PE DOS header is truncated".into());
    }
    let header_offset = u32_at(bytes, 0x3c, true).unwrap_or(0) as usize;
    let header = header_offset;
    if header + 24 > bytes.len() || header + 24 > structure_limit {
        return Err("the PE header lies outside the image".into());
    }
    if bytes[header..header + 4] != *b"PE\0\0" {
        return Err("the PE signature is missing".into());
    }
    let machine = u16_at(bytes, header + 4, true).unwrap_or(0);
    let section_count = u16_at(bytes, header + 6, true).unwrap_or(0) as usize;
    let optional_size = u16_at(bytes, header + 20, true).unwrap_or(0) as usize;
    let optional = header + 24;
    let bits = match u16_at(bytes, optional, true).unwrap_or(0) {
        0x10b => 32,
        0x20b => 64,
        _ => 0,
    };
    let table = optional + optional_size;
    let mut limitations: Vec<String> = Vec::new();
    let mut regions: Vec<Region> = Vec::new();
    if table + 40 * section_count.min(4096) > bytes.len() || table + 40 > structure_limit {
        limitations.push("the section table was not read because it lies past the structure allowance".to_string());
    } else {
        for index in 0..section_count.min(4096) {
            let entry = table + index * 40;
            if entry + 40 > bytes.len() {
                break;
            }
            let raw_name = &bytes[entry..entry + 8];
            let stop = raw_name.iter().position(|byte| *byte == 0).unwrap_or(raw_name.len());
            let name = String::from_utf8_lossy(&raw_name[..stop]).to_string();
            let size = u32_at(bytes, entry + 16, true).unwrap_or(0) as usize;
            let pointer = u32_at(bytes, entry + 20, true).unwrap_or(0) as usize;
            let characteristics = u32_at(bytes, entry + 36, true).unwrap_or(0);
            if size == 0 || pointer >= bytes.len() {
                continue;
            }
            regions.push(Region {
                name,
                kind: "section",
                offset: pointer,
                size: size.min(bytes.len() - pointer),
                executable: characteristics & 0x2000_0000 != 0,
            });
        }
    }
    if regions.is_empty() {
        limitations.push("no section was read; the whole image was scanned as one region".to_string());
        regions.push(Region {
            name: "<image>".to_string(),
            kind: "image",
            offset: 0,
            size: bytes.len(),
            executable: false,
        });
    }
    Ok(Image {
        format: "pe",
        bits,
        little_endian: true,
        architecture: pe_machine_name(machine),
        architecture_source: "image",
        regions,
        limitations,
    })
}

fn pe_machine_name(machine: u16) -> Option<String> {
    let name = match machine {
        0x014c => "x86",
        0x8664 => "x86_64",
        0x01c0 | 0x01c4 => "arm",
        0xaa64 => "arm64",
        _ => return None,
    };
    Some(name.to_string())
}

/// A thin Mach-O image and its segments.
fn parse_macho(bytes: &[u8], requested: Option<&str>, structure_limit: usize) -> Result<Image, String> {
    let magic = u32_at(bytes, 0, true).unwrap_or(0);
    let (bits, little_endian) = match magic {
        0xfeedface => (32, true),
        0xfeedfacf => (64, true),
        0xcefaedfe => (32, false),
        0xcffaedfe => (64, false),
        _ => return Err("the Mach-O magic is not a thin image magic".into()),
    };
    let cputype = u32_at(bytes, 4, little_endian).unwrap_or(0);
    let subtype = u32_at(bytes, 8, little_endian).unwrap_or(0);
    let header_size: usize = if bits == 64 { 32 } else { 28 };
    let command_count = u32_at(bytes, 16, little_endian).unwrap_or(0) as usize;
    let command_bytes = u32_at(bytes, 20, little_endian).unwrap_or(0) as usize;
    let mut limitations: Vec<String> = Vec::new();
    let mut regions: Vec<Region> = Vec::new();
    let mut offset = header_size;
    let command_end = header_size.saturating_add(command_bytes).min(bytes.len()).min(structure_limit);
    for _ in 0..command_count.min(4096) {
        if offset + 8 > command_end {
            break;
        }
        let command = u32_at(bytes, offset, little_endian).unwrap_or(0);
        let size = u32_at(bytes, offset + 4, little_endian).unwrap_or(0) as usize;
        if size < 8 || offset + size > bytes.len() {
            break;
        }
        if command == 0x1 || command == 0x19 {
            let name = read_fixed_name(bytes, offset + 8, 16);
            let (file_offset, file_size, init_prot) = if command == 0x19 {
                (
                    u64_at(bytes, offset + 40, little_endian).unwrap_or(0) as usize,
                    u64_at(bytes, offset + 48, little_endian).unwrap_or(0) as usize,
                    u32_at(bytes, offset + 60, little_endian).unwrap_or(0),
                )
            } else {
                (
                    u32_at(bytes, offset + 32, little_endian).unwrap_or(0) as usize,
                    u32_at(bytes, offset + 36, little_endian).unwrap_or(0) as usize,
                    u32_at(bytes, offset + 44, little_endian).unwrap_or(0),
                )
            };
            if file_size > 0 && file_offset < bytes.len() {
                regions.push(Region {
                    name,
                    kind: "segment",
                    offset: file_offset,
                    size: file_size.min(bytes.len() - file_offset),
                    executable: init_prot & 0x4 != 0,
                });
            }
        }
        offset += size;
    }
    if regions.is_empty() {
        limitations.push("no segment was read; the whole image was scanned as one region".to_string());
        regions.push(Region {
            name: "<image>".to_string(),
            kind: "image",
            offset: 0,
            size: bytes.len(),
            executable: false,
        });
    }
    let architecture = macho_architecture_name(cputype, subtype);
    let mut source = "image";
    if let Some(wanted) = requested {
        if let Some(found) = &architecture {
            if found != wanted && !(wanted == "arm64e.x1" && found == "arm64") {
                limitations.push(format!(
                    "the requested architecture {wanted} does not match the image architecture {found}"
                ));
            }
        }
        source = "image";
    }
    Ok(Image {
        format: "macho",
        bits,
        little_endian,
        architecture,
        architecture_source: source,
        regions,
        limitations,
    })
}

/// A universal Mach-O image needs the architecture of the slice to read.
fn parse_fat_macho(bytes: &[u8], requested: Option<&str>, structure_limit: usize) -> Result<Image, String> {
    let count = u32_at(bytes, 4, false).unwrap_or(0) as usize;
    let Some(wanted) = requested else {
        return Err(
            "architecture is required for a universal Mach-O image; supply one of x86, x86_64, arm, arm64, arm64e or arm64e.x1"
                .into(),
        );
    };
    for index in 0..count.min(4096) {
        let entry = 8 + index * 20;
        if entry + 20 > bytes.len() || entry + 20 > structure_limit {
            break;
        }
        let cputype = u32_at(bytes, entry, false).unwrap_or(0);
        let subtype = u32_at(bytes, entry + 4, false).unwrap_or(0);
        let slice_offset = u32_at(bytes, entry + 8, false).unwrap_or(0) as usize;
        let slice_size = u32_at(bytes, entry + 12, false).unwrap_or(0) as usize;
        let architecture = macho_architecture_name(cputype, subtype);
        let Some(architecture) = architecture else {
            continue;
        };
        let wanted_match = architecture == wanted
            || (wanted == "arm64e.x1" && architecture == "arm64")
            || (wanted == "arm64e" && architecture == "arm64");
        if !wanted_match {
            continue;
        }
        if slice_offset >= bytes.len() {
            break;
        }
        let slice = &bytes[slice_offset..(slice_offset + slice_size).min(bytes.len())];
        let mut image = parse_macho(slice, Some(wanted), structure_limit)?;
        image.format = "fat_macho";
        image.architecture_source = "requested";
        image.limitations.push(format!(
            "the universal Mach-O image was read as its {wanted} slice"
        ));
        let shift = slice_offset;
        for region in &mut image.regions {
            region.offset += shift;
        }
        return Ok(image);
    }
    Err(format!("the universal Mach-O image carries no {wanted} slice"))
}

fn macho_architecture_name(cputype: u32, subtype: u32) -> Option<String> {
    let name = match cputype {
        7 => "x86",
        0x0100_0007 => "x86_64",
        12 => "arm",
        0x0100_000c => {
            if subtype & 0x00ff_ffff == 2 {
                "arm64e"
            } else {
                "arm64"
            }
        }
        _ => return None,
    };
    Some(name.to_string())
}

fn read_fixed_name(bytes: &[u8], offset: usize, length: usize) -> String {
    let Some(slice) = bytes.get(offset..offset + length) else {
        return "<unnamed>".to_string();
    };
    let stop = slice.iter().position(|byte| *byte == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..stop]).to_string()
}

fn u16_at(bytes: &[u8], offset: usize, little_endian: bool) -> Option<u16> {
    let raw = bytes.get(offset..offset + 2)?;
    let raw: [u8; 2] = [raw[0], raw[1]];
    Some(if little_endian { u16::from_le_bytes(raw) } else { u16::from_be_bytes(raw) })
}

fn u32_at(bytes: &[u8], offset: usize, little_endian: bool) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    let raw: [u8; 4] = [raw[0], raw[1], raw[2], raw[3]];
    Some(if little_endian { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) })
}

fn u64_at(bytes: &[u8], offset: usize, little_endian: bool) -> Option<u64> {
    let raw = bytes.get(offset..offset + 8)?;
    let raw: [u8; 8] = [
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ];
    Some(if little_endian { u64::from_le_bytes(raw) } else { u64::from_be_bytes(raw) })
}
