//! Load ELF, PE, and Mach-O images and answer the image-inspection tools.
//! Integer layout follows the published ELF, COFF/PE, and Mach-O headers.
//! Multi-byte integers use the endianness declared by each image.

#[path = "incremental_digest.rs"]
mod file_digest;

use crate::Json;
use crate::Json::{Arr, Bool, Null, Num, Obj, Str};
use file_digest::Digest;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const TOOLS: &[&str] = &[
    "inspect_native_load_image",
    "list_segments",
    "list_names",
    "list_architectures",
    "address_to_file_offset",
    "read_bytes",
];

const MAX_SAFE: u64 = 9_007_199_254_740_991;
const READ_BUDGET: u64 = 64 * 1024 * 1024;
#[allow(dead_code)]
const NAME_BUDGET: usize = 64 * 1024;
const IMAGE_BUDGET: u64 = 256 * 1024 * 1024;
const IMPORT_BUDGET: usize = 100_000;
const OUTPUT_BUDGET: usize = IMPORT_BUDGET;
const SYMBOL_BUDGET: usize = IMPORT_BUDGET;
const NAME_TEXT_BUDGET: usize = 32 * 1024 * 1024;
const SECTION_BUDGET: usize = 4_096;
const REGION_BUDGET: usize = 4_096;
const MAX_RETAINED_RECORDS: usize = 8;
const MAX_RETAINED_BYTES: usize = 16 * 1024 * 1024;

thread_local! {
    static WORK_DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
    static WORK_INSIDE: Cell<bool> = const { Cell::new(false) };
    static NAME_USED: Cell<usize> = const { Cell::new(0) };
}

struct WorkScope;

impl Drop for WorkScope {
    fn drop(&mut self) {
        WORK_INSIDE.with(|flag| flag.set(false));
    }
}

fn begin_work(timeout_ms: Option<u64>) -> WorkScope {
    let ms = timeout_ms.unwrap_or(30_000);
    WORK_DEADLINE.with(|slot| slot.set(Some(Instant::now() + Duration::from_millis(ms))));
    WORK_INSIDE.with(|flag| flag.set(true));
    reset_name_budget();
    WorkScope
}

fn ensure_parse_clock() {
    if !WORK_INSIDE.with(|flag| flag.get()) {
        WORK_DEADLINE.with(|slot| slot.set(Some(Instant::now() + Duration::from_millis(30_000))));
        reset_name_budget();
    }
}

fn reset_name_budget() {
    NAME_USED.with(|used| used.set(0));
}

fn note_once(limitations: &mut Vec<String>, note: &str) {
    if !limitations.iter().any(|item| item == note) {
        limitations.push(note.to_string());
    }
}

fn work_expired(limitations: &mut Vec<String>) -> bool {
    let expired = WORK_DEADLINE.with(|slot| slot.get().is_some_and(|deadline| Instant::now() >= deadline));
    if expired {
        note_once(
            limitations,
            "Decoding stopped because the operation deadline was reached.",
        );
    }
    expired
}

fn section_budget_hit(count: usize, limitations: &mut Vec<String>) -> bool {
    if count >= SECTION_BUDGET {
        note_once(limitations, "Section decoding stopped after the section budget.");
        true
    } else {
        false
    }
}

fn region_budget_hit(count: usize, limitations: &mut Vec<String>) -> bool {
    if count >= REGION_BUDGET {
        note_once(limitations, "Region decoding stopped after the region budget.");
        true
    } else {
        false
    }
}

fn output_region_count(regions: &[Region]) -> usize {
    regions.iter().map(|region| 1 + region.sections.len()).sum()
}

fn charge_name(len: usize, limitations: &mut Vec<String>) -> bool {
    NAME_USED.with(|used| {
        let next = used.get().saturating_add(len);
        if next > NAME_TEXT_BUDGET {
            note_once(limitations, "Symbol decoding stopped after the name budget.");
            false
        } else {
            used.set(next);
            true
        }
    })
}

#[derive(Clone)]
struct OpenImage {
    path: String,
    byte_len: u64,
    sha256: String,
}

fn open_image() -> &'static Mutex<Option<OpenImage>> {
    static OPEN: Mutex<Option<OpenImage>> = Mutex::new(None);
    &OPEN
}

pub fn bind_open_image(path: &str) -> Result<(), String> {
    let stored = verified_path(path)?;
    let bytes = read_regular_bytes(&stored)?;
    let digest = sha256(&bytes)?;
    *open_image().lock().unwrap_or_else(|poison| poison.into_inner()) = Some(OpenImage {
        path: stored,
        byte_len: bytes.len() as u64,
        sha256: digest,
    });
    Ok(())
}

pub fn clear_open_image() {
    *open_image().lock().unwrap_or_else(|poison| poison.into_inner()) = None;
}

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    let allowed: &[&str] = match tool {
        "inspect_native_load_image" => &["detail"],
        "list_segments" => &["document"],
        "list_names" => &["document", "address", "detail"],
        "list_architectures" => &["native_command_timeout_ms"],
        "address_to_file_offset" => &["document", "address"],
        "read_bytes" => &["document", "address", "length"],
        other => return Err(format!("{other} is not implemented by the image loader")),
    };
    let fields = object(args)?;
    for key in fields.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("Unexpected argument {key}"));
        }
    }
    let mut operation_timeout = None;
    if let Some(value) = fields.get("native_command_timeout_ms") {
        operation_timeout = Some(json_integer(value, "native_command_timeout_ms", 1, 2_147_483_647)?);
    }
    if let Some(value) = fields.get("address") {
        let raw = text(value)?;
        if raw.is_empty() {
            return Err("address must be at least 1 character".into());
        }
    }
    if let Some(value) = fields.get("document") {
        let _document = text(value)?;
    }
    if matches!(tool, "address_to_file_offset" | "read_bytes") && fields.get("address").is_none() {
        return Err("address is required".into());
    }
    if let Some(value) = fields.get("length") {
        let _length = json_integer(value, "length", 1, MAX_SAFE)?;
    }
    let complete = if allowed.contains(&"detail") {
        match fields.get("detail") {
            None => true,
            Some(value) => match text(value)? {
                "complete" => true,
                "summary" => false,
                other => return Err(format!("detail must be complete or summary; received {other}")),
            },
        }
    } else {
        true
    };
    let _work = begin_work(operation_timeout);
    let path = resolve_image(fields)?;
    let bytes = read_regular_bytes(&path)?;
    let digest = sha256(&bytes)?;
    ensure_open_digest(&path, bytes.len() as u64, &digest)?;
    let mut image = parse_image(&bytes)?;
    image.sha256 = digest;
    let space_count = image.slices.len();
    let mut limits = image.limitations.clone();
    for slice in &image.slices {
        limits.extend(slice.limitations.iter().cloned());
    }
    if tool == "list_architectures" {
        limits.push(
            "Architectures were read from the image header. No external architecture command ran."
                .into(),
        );
    }
    let (payload, rich, locations) = match tool {
        "list_segments" => segments_result(&image, &mut limits),
        "list_names" => names_result(&image, fields, &mut limits)?,
        "list_architectures" => architectures_result(&image, &bytes, &mut limits, operation_timeout),
        "address_to_file_offset" => offset_result(&image, &path, fields, &mut limits)?,
        "read_bytes" => read_result(&image, &bytes, fields, &mut limits)?,
        "inspect_native_load_image" => inspect_result(&image, &bytes, &path, &mut limits)?,
        _ => unreachable!(),
    };
    if space_count > 1 {
        limits.push(
            "Multiple architecture slices are in this container. Prefixed addresses select a slice."
                .into(),
        );
    }
    let mappings_complete = (tool == "list_segments").then(|| mapping_inventory_complete(&limits));
    let reported_symbols = (tool == "list_names").then(|| names_coverage(&image));
    let mut result = enclose(tool, args, &path, &image, payload, rich, limits, locations, complete)?;
    if let Some(flag) = mappings_complete {
        insert(&mut result, "mappings_complete", Bool(flag));
    }
    if let Some((flag, coverage)) = reported_symbols {
        insert(&mut result, "symbols_complete", Bool(flag));
        insert(&mut result, "coverage", Str(coverage));
    }
    Ok(result)
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

fn resolve_image(fields: &BTreeMap<String, Json>) -> Result<String, String> {
    let bound = open_image()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone();
    if let Some(value) = fields.get("document") {
        let document = text(value)?;
        if let Some(bound) = bound.as_ref() {
            let name = Path::new(&bound.path)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            let same = document == bound.path
                || document == name
                || verified_path(document).ok().as_deref() == Some(bound.path.as_str());
            if same {
                return Ok(bound.path.clone());
            }
            return Err(format!("Document is not open: {document}"));
        }
        if !document.is_empty() && Path::new(document).exists() {
            bind_open_image(document)?;
            return open_image()
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .as_ref()
                .map(|item| item.path.clone())
                .ok_or_else(|| "No binary is open".to_string());
        }
        return Err(format!("Document is not open: {document}"));
    }
    bound
        .map(|item| item.path)
        .ok_or_else(|| "No binary is open".to_string())
}

fn ensure_open_digest(path: &str, len: u64, digest: &str) -> Result<(), String> {
    let open = open_image()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone();
    let Some(open) = open else {
        return Err("No binary is open".into());
    };
    if open.path != path {
        return Err("No binary is open".into());
    }
    if open.byte_len != len || open.sha256 != digest {
        return Err("digest mismatch: the file no longer matches the opened artifact digest".into());
    }
    Ok(())
}

fn verified_path(path: &str) -> Result<String, String> {
    let candidate = PathBuf::from(path);
    let meta = fs::metadata(&candidate).map_err(|error| format!("Cannot read {path}: {error}"))?;
    if !is_regular_file(&meta.file_type()) {
        return Err(format!("{path} is not a regular file"));
    }
    if meta.len() > IMAGE_BUDGET {
        return Err(format!(
            "{path} exceeds the {IMAGE_BUDGET}-byte resident budget"
        ));
    }
    let canonical = fs::canonicalize(&candidate).unwrap_or(candidate);
    Ok(canonical.to_string_lossy().to_string())
}

fn read_regular_bytes(path: &str) -> Result<Vec<u8>, String> {
    let stored = verified_path(path)?;
    let file = File::open(&stored).map_err(|error| format!("Cannot read {path}: {error}"))?;
    let mut limited = file.take(IMAGE_BUDGET.saturating_add(1));
    let mut bytes = Vec::new();
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| format!("Cannot read {path}: {error}"))?;
    if bytes.len() as u64 > IMAGE_BUDGET {
        return Err(format!(
            "{path} exceeds the {IMAGE_BUDGET}-byte resident budget"
        ));
    }
    Ok(bytes)
}

fn is_regular_file(kind: &std::fs::FileType) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        kind.is_file()
            && !kind.is_fifo()
            && !kind.is_socket()
            && !kind.is_block_device()
            && !kind.is_char_device()
    }
    #[cfg(not(unix))]
    {
        kind.is_file()
    }
}

fn segments_result(image: &Image, limits: &mut Vec<String>) -> (Json, Json, Json) {
    let mut rows = Vec::new();
    let mut rich_rows = Vec::new();
    for slice in &image.slices {
        let space = address_space(image, slice);
        for region in &slice.regions {
            let mut sections = Vec::new();
            for section in &region.sections {
                sections.push(memory_json(section, &space, slice.image_base, limits));
            }
            let mut top = memory_json(region, &space, slice.image_base, limits);
            insert(&mut top, "sections", Arr(sections));
            rows.push(top);
            rich_rows.push(region_file_json(region, &space));
        }
    }
    let payload = Arr(rows);
    let rich = obj(vec![
        ("normalized_result", payload.clone()),
        ("regions", Arr(rich_rows)),
        ("mappings_complete", Bool(mapping_inventory_complete(limits))),
    ]);
    (payload, rich, Arr(vec![artifact_location("")]))
}

fn mapping_inventory_complete(limits: &[String]) -> bool {
    !limits.iter().any(|item| {
        item.contains("end address that overflows")
            || item.contains("safe integer")
            || item.contains("program header table is truncated")
            || item.contains("program header entry size is shorter")
            || item.contains("PE header is truncated")
            || item.contains("section header table is truncated")
            || item.contains("section table is truncated")
            || item.contains("section table could not be read")
            || item.contains("shorter on disk")
            || item.contains("was not parsed")
            || item.contains("does not fit this address width")
            || item.contains("load command is truncated")
            || item.contains("load command size is outside")
            || item.contains("segment command is shorter")
            || item.contains("section budget")
            || item.contains("region budget")
            || item.contains("operation deadline")
    })
}

fn symbol_report(image: &Image) -> (bool, String) {
    if image.slices.is_empty() {
        return (false, "No image slice was decoded.".into());
    }
    let skipped = image.limitations.iter().any(|item| item.contains("was not parsed"));
    let complete = !skipped && image.slices.iter().all(|slice| slice.symbols_complete);
    let coverage = image
        .slices
        .iter()
        .map(|slice| slice.symbol_coverage.as_str())
        .filter(|item| !item.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    (
        complete,
        if coverage.is_empty() {
            "No symbol coverage was recorded.".into()
        } else {
            coverage
        },
    )
}

fn names_in_scope(slice: &Slice) -> bool {
    let detail = slice.format_detail.as_str();
    detail.starts_with("elf") || detail.starts_with("pe") || detail == "coff" || detail == "mach-o"
}

fn names_coverage(image: &Image) -> (bool, String) {
    let (mut complete, coverage) = symbol_report(image);
    let rows = image.slices.iter().map(|slice| slice.symbols.len()).sum::<usize>();
    if rows > OUTPUT_BUDGET {
        let note = "Symbol decoding stopped after the symbol budget.";
        if !coverage.contains("symbol budget") {
            return (false, format!("{coverage} {note}"));
        }
        complete = false;
    }
    (complete, coverage)
}

fn names_result(
    image: &Image,
    fields: &BTreeMap<String, Json>,
    limits: &mut Vec<String>,
) -> Result<(Json, Json, Json), String> {
    let filter = match fields.get("address") {
        Some(value) => Some(parse_address(text(value)?)?),
        None => None,
    };
    let mut rows = Vec::new();
    let mut capped = false;
    for slice in &image.slices {
        if capped || !names_in_scope(slice) {
            continue;
        }
        let space = address_space(image, slice);
        for symbol in &slice.symbols {
            if rows.len() >= OUTPUT_BUDGET {
                note_once(limits, "Symbol decoding stopped after the symbol budget.");
                capped = true;
                break;
            }
            if let Some((wanted_space, address)) = &filter {
                if symbol.address != *address {
                    continue;
                }
                if let Some(wanted_space) = wanted_space {
                    if wanted_space != &space && wanted_space != "ram" {
                        continue;
                    }
                } else if image.slices.len() > 1 && space != image.slices[0].name {
                    continue;
                }
            }
            let mut row = vec![
                ("address", Str(addr(&space, symbol.address, image.slices.len() > 1))),
                ("value", Str(symbol.value.clone())),
                (
                    "symbol",
                    obj(vec![
                        ("primary", Bool(symbol.primary)),
                        ("dynamic", Bool(symbol.dynamic)),
                        ("external", Bool(symbol.external)),
                        ("type", Str(symbol.kind.clone())),
                        ("source", Str(if symbol.external { "imported" } else { "default" }.into())),
                    ]),
                ),
            ];
            if let Some(library) = &symbol.library {
                row.push(("library", Str(library.clone())));
            }
            rows.push(obj(row));
        }
    }
    let payload = Arr(rows);
    let (symbols_complete, coverage) = names_coverage(image);
    let rich = obj(vec![
        ("normalized_result", payload.clone()),
        ("symbols_complete", Bool(symbols_complete)),
        ("coverage", Str(coverage)),
    ]);
    Ok((payload, rich, Arr(vec![artifact_location("")])))
}

fn architectures_result(
    image: &Image,
    bytes: &[u8],
    limits: &mut Vec<String>,
    timeout_ms: Option<u64>,
) -> (Json, Json, Json) {
    let mut items = Vec::new();
    for slice in &image.slices {
        let mut fields = vec![
            ("name", Str(slice.name.clone())),
            ("cpu_type", slice.cpu_type.map(|value| Num(value.to_string())).unwrap_or(Null)),
            (
                "cpu_subtype",
                slice.cpu_subtype.map(|value| Num(value.to_string())).unwrap_or(Null),
            ),
            ("file_offset", json_safe(slice.container_offset, limits)),
            ("size", json_safe(slice.size, limits)),
            ("alignment", slice.alignment.map(|value| Num(value.to_string())).unwrap_or(Null)),
        ];
        if slice.hidden {
            fields.push(("hidden", Bool(true)));
        }
        items.push(obj(fields));
    }
    let exhaustive = !limits.iter().any(|item| item.contains("slice was not parsed"));
    let coverage = obj(vec![
        ("items", Arr(items.clone())),
        ("total", Num(items.len().to_string())),
        ("exhaustive", Bool(exhaustive)),
        ("limitations", Arr(Vec::new())),
    ]);
    let payload = obj(vec![
        ("architectures", coverage),
        (
            "provenance",
            Arr(vec![obj(vec![
                ("source", Str("image-header".into())),
                ("decoder", Str("image-load".into())),
                ("external_command", Bool(false)),
                ("operation_timeout_ms", Num(timeout_ms.unwrap_or(30_000).to_string())),
            ])]),
        ),
        ("limitations", strings(limits)),
    ]);
    let rich = obj(vec![
        ("normalized_result", payload.clone()),
        ("endian", Str(if image.slices.first().is_some_and(|slice| slice.little) { "little" } else { "big" }.into())),
        ("bytes", Num(bytes.len().to_string())),
    ]);
    (payload, rich, Arr(vec![artifact_location("")]))
}

fn offset_result(
    image: &Image,
    path: &str,
    fields: &BTreeMap<String, Json>,
    limits: &mut Vec<String>,
) -> Result<(Json, Json, Json), String> {
    let raw = text(fields.get("address").ok_or("address is required")?)?;
    let (space, address) = parse_address(raw)?;
    let (file_offset, slice_offset, resolved_space) = map_address(image, space.as_deref(), address)?;
    if file_offset > MAX_SAFE || slice_offset > MAX_SAFE {
        return Err(format!("File offset {file_offset} does not fit in a safe integer"));
    }
    let shown = addr(&resolved_space, address, image.slices.len() > 1);
    let payload = obj(vec![
        ("address", Str(shown.clone())),
        ("file_offset", Num(file_offset.to_string())),
        ("provider_file_offset", Num(file_offset.to_string())),
        ("image_base_file_offset", Num(slice_offset.to_string())),
        ("source_path", Str(path.into())),
    ]);
    limits.push(
        "The file offset is the container offset of the file-backed byte. Relocations were not applied."
            .into(),
    );
    let rich = obj(vec![("normalized_result", payload.clone())]);
    Ok((
        payload,
        rich,
        Arr(vec![obj(vec![("kind", Str("address".into())), ("address", Str(shown))])]),
    ))
}

fn read_result(
    image: &Image,
    bytes: &[u8],
    fields: &BTreeMap<String, Json>,
    limits: &mut Vec<String>,
) -> Result<(Json, Json, Json), String> {
    let raw = text(fields.get("address").ok_or("address is required")?)?;
    let (space, address) = parse_address(raw)?;
    let requested = match fields.get("length") {
        None => 256,
        Some(value) => {
            let length = json_u64(value)?;
            if length == 0 || length > MAX_SAFE {
                return Err(format!(
                    "length must be an integer from 1 to {MAX_SAFE}; received {length}"
                ));
            }
            length
        }
    };
    let (start_offset, _, resolved_space) = map_address(image, space.as_deref(), address)?;
    let mut collected = Vec::new();
    let mut cursor = address;
    let mut budget_hit = false;
    let mut address_end = false;
    let mut deadline_hit = false;
    while (collected.len() as u64) < requested {
        if collected.len() as u64 >= READ_BUDGET {
            budget_hit = true;
            break;
        }
        if work_expired(limits) {
            deadline_hit = true;
            break;
        }
        let Ok((offset, _, _)) = map_address(image, Some(resolved_space.as_str()).filter(|value| !value.is_empty()), cursor)
            .or_else(|_| map_address(image, space.as_deref(), cursor))
        else {
            break;
        };
        let span = backed_span(image, space.as_deref(), &resolved_space, cursor, offset);
        let room = requested.saturating_sub(collected.len() as u64);
        let budget_room = READ_BUDGET.saturating_sub(collected.len() as u64);
        let want = span.min(room).min(budget_room);
        if want == 0 {
            break;
        }
        let Some(start) = usize::try_from(offset).ok().filter(|slot| *slot < bytes.len()) else {
            break;
        };
        let available = (bytes.len() - start) as u64;
        let take = want.min(available);
        if take == 0 {
            break;
        }
        let take_usize = take as usize;
        collected.extend_from_slice(&bytes[start..start + take_usize]);
        if take < want {
            break;
        }
        match cursor.checked_add(take) {
            Some(next) => cursor = next,
            None => {
                address_end = true;
                break;
            }
        }
    }
    let _ = start_offset;
    if collected.is_empty() {
        if deadline_hit {
            return Err("Decoding stopped because the operation deadline was reached.".into());
        }
        return Err(format!("Address {raw} is outside file-backed mappings"));
    }
    let returned = collected.len() as u64;
    let complete = returned == requested;
    if budget_hit {
        limits.push(format!(
            "The read stopped after {READ_BUDGET} bytes, the budget for this operation."
        ));
    }
    if deadline_hit && !complete {
        // work_expired already recorded the deadline.
    } else if address_end && !complete {
        limits.push("The read stopped at the end of the 64-bit address space.".into());
    } else if !complete && !budget_hit {
        limits.push("The read stopped at the end of the contiguous file-backed range.".into());
    }
    limits.push("Bytes are the file image. Relocations were not applied.".into());
    let shown = addr(&resolved_space, address, image.slices.len() > 1);
    let payload = obj(vec![
        ("address", Str(shown.clone())),
        ("requested_bytes", Num(requested.to_string())),
        ("returned_bytes", Num(returned.to_string())),
        ("bytes_hex", Str(hex_encode(&collected))),
        ("complete", Bool(complete)),
    ]);
    let rich = obj(vec![("normalized_result", payload.clone())]);
    Ok((
        payload,
        rich,
        Arr(vec![obj(vec![("kind", Str("address".into())), ("address", Str(shown))])]),
    ))
}

fn inspect_result(
    image: &Image,
    bytes: &[u8],
    path: &str,
    limits: &mut Vec<String>,
) -> Result<(Json, Json, Json), String> {
    let file_name = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(path)
        .to_string();
    let digest = image.sha256.clone();
    let source = obj(vec![
        ("name", Str(file_name)),
        ("size", json_safe(bytes.len() as u64, limits)),
        ("original_sha256", Str(digest.clone())),
        ("modified_sha256", Str(digest)),
    ]);
    let mut mappings = Vec::new();
    let mut relocations = Vec::new();
    let mut entries = Vec::new();
    let mut entry_context = Vec::new();
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    for slice in &image.slices {
        let space = address_space(image, slice);
        let prefixed = image.slices.len() > 1;
        if let Some(entry) = slice.entry {
            let shown = addr(&space, entry, prefixed);
            entries.push(Str(shown.clone()));
            if !slice.entry_registers.is_empty() {
                entry_context.push(obj(vec![
                    ("address", Str(shown)),
                    (
                        "registers",
                        Arr(slice
                            .entry_registers
                            .iter()
                            .map(|(name, value)| {
                                obj(vec![
                                    ("name", Str(name.clone())),
                                    ("value_hex", Str(format!("0x{value:x}"))),
                                ])
                            })
                            .collect()),
                    ),
                ]));
            }
        }
        for region in &slice.regions {
            if region.memory_size == 0 {
                continue;
            }
            let end = match region.start.checked_add(region.memory_size) {
                Some(end) => end,
                None => {
                    limits.push(format!("Region {} has an end address that overflows.", region.name));
                    continue;
                }
            };
            let backed = region.file_size > 0;
            let file_end = region.file_offset.saturating_add(region.file_size).min(bytes.len() as u64);
            let file_bytes = if backed && (region.file_offset as usize) < bytes.len() {
                &bytes[region.file_offset as usize..file_end as usize]
            } else {
                &[]
            };
            mappings.push(obj(vec![
                ("block", Str(region.name.clone())),
                ("start", Str(addr(&space, region.start, prefixed))),
                ("end", Str(addr(&space, end, prefixed))),
                ("address_space", Str(if space.is_empty() { "ram".into() } else { space.clone() })),
                ("initialized", Bool(backed && !file_bytes.is_empty())),
                ("loaded", Bool(true)),
                ("overlay", Bool(false)),
                ("readable", Bool(region.readable)),
                ("writable", Bool(region.writable)),
                ("executable", Bool(region.executable)),
                ("length", json_safe(region.memory_size, limits)),
                ("source_file_index", if file_bytes.is_empty() { Null } else { Num("0".into()) }),
                (
                    "file_offset",
                    if file_bytes.is_empty() { Null } else { json_safe(region.file_offset, limits) },
                ),
                (
                    "sha256",
                    if file_bytes.is_empty() { Null } else { Str(sha256(file_bytes)?) },
                ),
            ]));
        }
        for reloc in &slice.relocations {
            relocations.push(obj(vec![
                ("address", Str(addr(&space, reloc.address, prefixed))),
                ("segment", reloc.segment.map(|value| Num(value.to_string())).unwrap_or(Null)),
                ("offset", reloc.offset.map(|value| Num(value.to_string())).unwrap_or(Null)),
                ("status", Str(reloc.status.clone())),
                ("type", Num(reloc.type_code.to_string())),
                ("symbol", reloc.symbol.clone().map(Str).unwrap_or(Null)),
                ("values", Arr(reloc.values.iter().copied().map(|value| Num(value.to_string())).collect())),
                (
                    "original_bytes_hex",
                    reloc.original.as_ref().map(|bytes| Str(hex_encode(bytes))).unwrap_or(Null),
                ),
                ("memory_bytes_hex", Null),
            ]));
        }
        for symbol in &slice.symbols {
            let row = obj(vec![
                ("name", Str(symbol.value.clone())),
                ("address", Str(addr(&space, symbol.address, prefixed))),
                ("library", symbol.library.clone().map(Str).unwrap_or(Null)),
                ("dynamic", Bool(symbol.dynamic)),
            ]);
            if symbol.external {
                imports.push(row);
            } else if symbol.dynamic || symbol.bind == 1 || symbol.bind == 2 {
                exports.push(row);
            }
        }
    }
    limits.push(
        "Snapshot comparison is declared for dos-mz, dos-com, raw-binary, and gamecube-dol. This image was measured from its load headers."
            .into(),
    );
    limits.push("Relocation entries are recorded from the file and were not applied.".into());
    if entry_context.is_empty() {
        limits.push("The image records an entry address and does not record initial registers.".into());
    }
    if image.slices.iter().any(|slice| slice.regions.iter().any(|region| region.file_size < region.memory_size))
    {
        limits.push("A region whose file size is shorter than its memory size has an uninitialized tail.".into());
    }
    let base = image.slices.first().map(|slice| slice.image_base).unwrap_or(0);
    let space = image
        .slices
        .first()
        .map(|slice| address_space(image, slice))
        .unwrap_or_default();
    // The container-mark scan reports the published container signatures the
    // image bytes carry, so the image answer names the containers it holds.
    let mut marks_cancelled = || {
        WORK_DEADLINE.with(|slot| slot.get().is_some_and(|deadline| Instant::now() >= deadline))
    };
    let marks = crate::application::image_marks::find(bytes, &mut marks_cancelled)
        .map_err(|_| "The container-mark scan reached its deadline.".to_string())?;
    let container_marks: Vec<Json> = marks
        .iter()
        .map(|hit| obj(vec![("offset", Str(hit.offset.to_string())), ("name", Str(hit.name.to_owned()))]))
        .collect();
    let container_marks_report = crate::application::image_marks::report(&marks);
    let observations = obj(vec![
        ("executable_format", Str(image.observation_format.clone())),
        ("language_id", Str("unknown".into())),
        ("compiler_spec_id", Str("unknown".into())),
        ("image_base", Str(addr(&space, base, image.slices.len() > 1))),
        ("default_address_space", Str(if image.slices.len() > 1 { space } else { "ram".into() })),
        ("source_files", Arr(vec![source])),
        ("mappings", Arr(mappings)),
        ("relocations", Arr(relocations)),
        ("entry_points", Arr(entries)),
        ("entry_context", Arr(entry_context)),
        ("container_marks", Arr(container_marks)),
        ("container_marks_report", Str(container_marks_report)),
    ]);
    let reason = "Snapshot comparison is declared for dos-mz, dos-com, raw-binary, and gamecube-dol. This image was measured from its load headers.";
    let payload = obj(vec![
        ("status", Str("unsupported".into())),
        ("reason", Str(reason.into())),
        ("observations", observations.clone()),
        ("limitations", strings(limits)),
    ]);
    let mut rich_fields = vec![
        ("normalized_result", payload.clone()),
        ("imports", Arr(imports)),
        ("exports", Arr(exports)),
        ("needed", strings(&image.needed)),
        ("class_bits", Num(image.slices.first().map(|slice| slice.bits).unwrap_or(0).to_string())),
        ("endian", Str(if image.slices.first().is_some_and(|slice| slice.little) { "little" } else { "big" }.into())),
    ];
    if let Some(interpreter) = &image.interpreter {
        rich_fields.push(("interpreter", Str(interpreter.clone())));
    }
    Ok((payload, obj(rich_fields), Arr(vec![artifact_location("")])))
}

fn memory_json(region: &Region, space: &str, image_base: u64, limits: &mut Vec<String>) -> Json {
    let end = region.start.checked_add(region.memory_size);
    if end.is_none() {
        limits.push(format!("Region {} has an end address that overflows.", region.name));
    }
    if region.memory_size > MAX_SAFE {
        limits.push(format!(
            "Region {} has a memory size outside the safe integer range.",
            region.name
        ));
    }
    let prefixed = !space.is_empty() && space != "ram";
    let end_json = match end {
        Some(end) => Str(addr(if prefixed { space } else { "" }, end, prefixed)),
        None => Null,
    };
    obj(vec![
        ("name", Str(region.name.clone())),
        ("start", Str(addr(if prefixed { space } else { "" }, region.start, prefixed))),
        ("end", end_json),
        ("size", json_safe(region.memory_size, limits)),
        ("file_offset", json_safe(region.file_offset, limits)),
        ("file_size", json_safe(region.file_size, limits)),
        ("readable", Bool(region.readable)),
        ("writable", Bool(region.writable)),
        ("executable", Bool(region.executable)),
        (
            "permissions",
            obj(vec![
                ("available", Bool(true)),
                ("source", Str("image-header".into())),
            ]),
        ),
        ("provenance", Str("image-header".into())),
        ("address_space", Str(if space.is_empty() { "ram".into() } else { space.into() })),
        ("image_base", Str(format!("0x{image_base:x}"))),
        ("initialized", Bool(region.file_size > 0)),
        ("overlay", Bool(false)),
    ])
}

fn region_file_json(region: &Region, space: &str) -> Json {
    obj(vec![
        ("name", Str(region.name.clone())),
        ("address_space", Str(if space.is_empty() { "ram".into() } else { space.into() })),
        ("start", Str(format!("0x{:x}", region.start))),
        ("memory_size", Num(region.memory_size.to_string())),
        ("file_offset", Num(region.file_offset.to_string())),
        ("file_size", Num(region.file_size.to_string())),
        ("readable", Bool(region.readable)),
        ("writable", Bool(region.writable)),
        ("executable", Bool(region.executable)),
        (
            "sections",
            Arr(region.sections.iter().map(|section| region_file_json(section, space)).collect()),
        ),
    ])
}

struct RetainedImageEvidence {
    records: BTreeMap<String, Json>,
    order: Vec<String>,
    bytes: usize,
}

fn retained_image_store() -> &'static Mutex<RetainedImageEvidence> {
    static STORE: OnceLock<Mutex<RetainedImageEvidence>> = OnceLock::new();
    STORE.get_or_init(|| {
        Mutex::new(RetainedImageEvidence {
            records: BTreeMap::new(),
            order: Vec::new(),
            bytes: 0,
        })
    })
}

fn evidence_size(value: &Json) -> usize {
    canonical(value).len()
}

fn remember_evidence(id: &str, record: &Json) -> bool {
    let size = evidence_size(record);
    if size == 0 || size > MAX_RETAINED_BYTES {
        return false;
    }
    let mut guard = retained_image_store()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if guard.records.contains_key(id) {
        if let Some(previous) = guard.records.remove(id) {
            guard.bytes = guard.bytes.saturating_sub(evidence_size(&previous));
        }
        guard.records.insert(id.to_string(), record.clone());
        guard.bytes = guard.bytes.saturating_add(size);
        if !guard.order.iter().any(|item| item == id) {
            guard.order.push(id.to_string());
        }
        return true;
    }
    while !guard.order.is_empty()
        && (guard.order.len() >= MAX_RETAINED_RECORDS || guard.bytes.saturating_add(size) > MAX_RETAINED_BYTES)
    {
        let old = guard.order.remove(0);
        if let Some(previous) = guard.records.remove(&old) {
            guard.bytes = guard.bytes.saturating_sub(evidence_size(&previous));
        }
    }
    if guard.order.len() >= MAX_RETAINED_RECORDS || guard.bytes.saturating_add(size) > MAX_RETAINED_BYTES {
        return false;
    }
    guard.order.push(id.to_string());
    guard.records.insert(id.to_string(), record.clone());
    guard.bytes = guard.bytes.saturating_add(size);
    true
}

pub fn retained_image_evidence(id: &str) -> Result<Json, String> {
    let guard = retained_image_store()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    guard
        .records
        .get(id)
        .cloned()
        .ok_or_else(|| format!("retained image evidence {id} is not loaded in this process"))
}

fn enclose(
    operation: &str,
    args: &Json,
    path: &str,
    image: &Image,
    payload: Json,
    rich: Json,
    mut limitations: Vec<String>,
    locations: Json,
    complete: bool,
) -> Result<Json, String> {
    let name = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(path)
        .to_string();
    let architecture = shared_architecture(image);
    let identity = obj(vec![
        ("kind", Str("file".into())),
        ("sha256", Str(image.sha256.clone())),
        ("format", Str(image.format.into())),
        ("architecture", architecture.map(|value| Str(value.to_string())).unwrap_or(Null)),
        ("selection", Null),
    ]);
    let subject = obj(vec![
        ("identity", identity),
        ("name", Str(name)),
        ("local_path", Str(path.into())),
    ]);
    let provider = obj(vec![
        ("id", Str("image-load".into())),
        ("name", Str("image-load".into())),
        ("version", Null),
    ]);
    let coverage = obj(vec![
        ("status", Str("unknown".into())),
        ("reason", Str("This operation does not observe caller or callee relationships.".into())),
    ]);
    // The complete record is the record this route publishes when the caller
    // asked for the complete detail, and the record a summary keeps as its
    // parent. It is sealed here, so the identifier the summary names as its
    // parent is the identifier of a record the canonical verifier accepts.
    let complete_record = crate::evidence_bundle::seal_evidence_record(obj(vec![
        ("evidence_format", Num("2".into())),
        ("subject", subject.clone()),
        ("provider", provider.clone()),
        ("analysis_profile", Null),
        ("predicate_type", Str("rea.analysis".into())),
        ("operation", Str(operation.into())),
        ("parameters", args.clone()),
        ("caller_input_path", Str(path.into())),
        ("raw_result", rich.clone()),
        ("normalized_result", payload.clone()),
        ("confidence", Str("observed".into())),
        ("authority", Str("shipped-artifact".into())),
        ("environment", Null),
        ("limitations", strings(&limitations)),
        ("relationship_coverage", coverage.clone()),
        ("locations", locations.clone()),
        ("evidence_links", Arr(Vec::new())),
    ]));
    let parent_id = complete_record
        .get("evidence_id")
        .ok()
        .and_then(|value| value.text().ok())
        .unwrap_or_default()
        .to_string();
    let normalized = if complete {
        payload
    } else {
        let kept = remember_evidence(&parent_id, &complete_record);
        let parent = if kept {
            note_once(
                &mut limitations,
                "Summary keeps the complete result for parent_evidence_id in this process.",
            );
            Some(parent_id.as_str())
        } else {
            note_once(
                &mut limitations,
                "The complete result was not kept for parent_evidence_id.",
            );
            None
        };
        summary_view(operation, parent, path, image, args, &payload, &limitations)?
    };
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // that reads the record back on one derivation.
    Ok(crate::evidence_bundle::seal_evidence_record(obj(vec![
        ("evidence_format", Num("2".into())),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", Str("rea.analysis".into())),
        ("operation", Str(operation.into())),
        ("parameters", args.clone()),
        ("caller_input_path", Str(path.into())),
        ("raw_result", rich),
        ("normalized_result", normalized),
        ("confidence", Str("observed".into())),
        ("authority", Str("shipped-artifact".into())),
        ("environment", Null),
        ("limitations", strings(&limitations)),
        ("relationship_coverage", coverage),
        ("locations", locations),
        ("evidence_links", Arr(Vec::new())),
    ])))
}

fn summary_view(
    operation: &str,
    parent_id: Option<&str>,
    path: &str,
    image: &Image,
    args: &Json,
    payload: &Json,
    limitations: &[String],
) -> Result<Json, String> {
    let parent_digest = parent_id.unwrap_or("").trim_start_matches("ev_").to_string();
    let view = obj(vec![("kind", Str("summary".into()))]);
    let view_digest = sha256(canonical(&view).as_bytes())?;
    let row_count = match payload {
        Arr(rows) => rows.len(),
        Obj(map) => match map.get("observations") {
            Some(Obj(observations)) => observations
                .get("mappings")
                .and_then(|value| match value {
                    Arr(rows) => Some(rows.len()),
                    _ => None,
                })
                .unwrap_or(0),
            _ => 0,
        },
        _ => 0,
    };
    let preview = match payload {
        Arr(rows) => rows.iter().take(32).cloned().collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    let summary = if operation == "list_names" {
        obj(vec![
            ("collection", Str("names".into())),
            ("row_count", Num(row_count.to_string())),
            ("rows", Arr(preview)),
            ("discovery_coverage", Str("unknown".into())),
            (
                "selectable_fields",
                strings_owned(&[
                    "address",
                    "matched_aliases",
                    "objc_class_label",
                    "procedure",
                    "string",
                    "symbol",
                    "value",
                ]),
            ),
        ])
    } else {
        let observations = match payload {
            Obj(map) => map.get("observations").cloned().unwrap_or(Null),
            _ => Null,
        };
        let counts = obj(vec![
            ("source_files", Num(count_field(&observations, "source_files").to_string())),
            ("mappings", Num(count_field(&observations, "mappings").to_string())),
            ("relocations", Num(count_field(&observations, "relocations").to_string())),
            ("entry_points", Num(count_field(&observations, "entry_points").to_string())),
            ("entry_context", Num(count_field(&observations, "entry_context").to_string())),
            ("metadata_recovery", Null),
            ("checks", Null),
            ("sections", Null),
        ]);
        let verification = obj(vec![
            ("status", Str("unsupported".into())),
            (
                "reason",
                Str(
                    "Snapshot comparison is declared for dos-mz, dos-com, raw-binary, and gamecube-dol. This image was measured from its load headers."
                        .into(),
                ),
            ),
        ]);
        let observation = obj(vec![
            ("executable_format", field_of(&observations, "executable_format")),
            ("language_id", field_of(&observations, "language_id")),
            ("compiler_spec_id", field_of(&observations, "compiler_spec_id")),
            ("image_base", field_of(&observations, "image_base")),
            ("default_address_space", field_of(&observations, "default_address_space")),
        ]);
        obj(vec![
            ("verification", verification),
            ("observation", observation),
            ("counts", counts),
        ])
    };
    let examined = if operation == "list_names" { row_count.min(32) } else { 1 };
    let total = if operation == "list_names" { row_count } else { examined };
    let exhausted = examined >= total;
    let next_offset = if operation == "list_names" && row_count > 32 {
        Num("32".into())
    } else {
        Null
    };
    Ok(obj(vec![
        ("kind", Str("summary".into())),
        ("view", view),
        ("parent_evidence_id", parent_id.map(|value| Str(value.to_string())).unwrap_or(Null)),
        ("parent_operation", Str(operation.into())),
        ("parent_digest", Str(parent_digest)),
        ("view_digest", Str(view_digest)),
        (
            "artifact",
            obj(vec![
                ("path", Str(path.into())),
                ("sha256", Str(image.sha256.clone())),
            ]),
        ),
        (
            "coverage",
            obj(vec![
                ("status", Str(if exhausted { "complete-within-view" } else { "partial" }.into())),
                ("examined", Num(examined.to_string())),
                ("total", Num(total.to_string())),
                ("next_offset", next_offset),
                ("exhausted", Bool(exhausted)),
            ]),
        ),
        ("limitations", strings(limitations)),
        (
            "unknowns",
            strings_owned(&[
                "Counts describe the rows read from this image, not a proof that every possible name was recovered.",
            ]),
        ),
        (
            "source_provider",
            obj(vec![
                ("id", Str("image-load".into())),
                ("name", Str("image-load".into())),
                ("version", Null),
            ]),
        ),
        ("source_analysis_profile_digest", Null),
        ("source_parameters", args.clone()),
        ("summary", summary),
    ]))
}

struct Image {
    format: &'static str,
    observation_format: String,
    sha256: String,
    slices: Vec<Slice>,
    limitations: Vec<String>,
    interpreter: Option<String>,
    needed: Vec<String>,
}

struct Slice {
    name: String,
    format_detail: String,
    subject_architecture: Option<&'static str>,
    cpu_type: Option<i64>,
    cpu_subtype: Option<i64>,
    container_offset: u64,
    size: u64,
    alignment: Option<u64>,
    little: bool,
    bits: u8,
    image_base: u64,
    entry: Option<u64>,
    entry_registers: Vec<(String, u64)>,
    regions: Vec<Region>,
    symbols: Vec<Symbol>,
    relocations: Vec<Reloc>,
    limitations: Vec<String>,
    symbols_complete: bool,
    symbol_coverage: String,
    hidden: bool,
}

struct Region {
    name: String,
    start: u64,
    memory_size: u64,
    file_offset: u64,
    file_size: u64,
    readable: bool,
    writable: bool,
    executable: bool,
    mapped: bool,
    sections: Vec<Region>,
}

struct Symbol {
    address: u64,
    value: String,
    primary: bool,
    dynamic: bool,
    external: bool,
    kind: String,
    bind: u8,
    library: Option<String>,
}

struct Reloc {
    address: u64,
    segment: Option<u64>,
    offset: Option<u64>,
    status: String,
    type_code: i64,
    symbol: Option<String>,
    values: Vec<i64>,
    original: Option<Vec<u8>>,
}

fn parse_image(bytes: &[u8]) -> Result<Image, String> {
    ensure_parse_clock();
    if bytes.len() >= 4 && bytes.starts_with(&[0x7f, b'E', b'L', b'F']) {
        let slice = parse_elf(bytes)?;
        let observation = slice.format_detail.clone();
        return Ok(Image {
            format: "elf",
            observation_format: observation,
            sha256: String::new(),
            needed: slice.limitations.iter().filter_map(|item| item.strip_prefix("needed ").map(str::to_string)).collect(),
            interpreter: slice.limitations.iter().find_map(|item| item.strip_prefix("interpreter ").map(str::to_string)),
            limitations: Vec::new(),
            slices: vec![strip_notes(slice)],
        });
    }
    if bytes.len() >= 0x40 && bytes.starts_with(b"MZ") {
        let slice = parse_pe(bytes)?;
        return Ok(Image {
            format: "pe",
            observation_format: slice.format_detail.clone(),
            sha256: String::new(),
            slices: vec![slice],
            limitations: Vec::new(),
            interpreter: None,
            needed: Vec::new(),
        });
    }
    if let Some((little, wide)) = macho_magic(bytes) {
        let slice = parse_macho(bytes, 0, little, wide)?;
        return Ok(Image {
            format: "mach-o",
            observation_format: "mach-o".into(),
            sha256: String::new(),
            slices: vec![slice],
            limitations: Vec::new(),
            interpreter: None,
            needed: Vec::new(),
        });
    }
    if let Some(image) = parse_fat(bytes)? {
        return Ok(image);
    }
    Err("The file is not an ELF, PE, or Mach-O image".into())
}

fn strip_notes(mut slice: Slice) -> Slice {
    slice.limitations.retain(|item| !item.starts_with("needed ") && !item.starts_with("interpreter "));
    slice
}

fn parse_elf(bytes: &[u8]) -> Result<Slice, String> {
    if bytes.len() < 16 {
        return Err("ELF header is truncated".into());
    }
    let wide = match bytes[4] {
        1 => false,
        2 => true,
        _ => return Err("ELF class is not 32-bit or 64-bit".into()),
    };
    let header_len = if wide { 64 } else { 52 };
    if bytes.len() < header_len {
        return Err(if wide {
            "ELF64 header is truncated".into()
        } else {
            "ELF header is truncated".into()
        });
    }
    let little = match bytes[5] {
        1 => true,
        2 => false,
        _ => return Err("ELF data encoding is not little or big endian".into()),
    };
    if bytes[6] != 1 {
        return Err("ELF version is not 1".into());
    }
    let width = if wide { 8 } else { 4 };
    let machine = word(bytes, 18, 2, little).ok_or("ELF machine field is truncated")? as u16;
    let (name, subject) = elf_arch(machine);
    let entry = word(bytes, 24, width, little).ok_or("ELF entry is truncated")?;
    let phoff = word(bytes, 24 + width, width, little).ok_or("ELF program header offset is truncated")?;
    let shoff = word(bytes, 24 + 2 * width, width, little).ok_or("ELF section header offset is truncated")?;
    let half = 24 + 3 * width + 4;
    let phentsize = word(bytes, half + 2, 2, little).unwrap_or(0) as usize;
    let mut phnum = word(bytes, half + 4, 2, little).unwrap_or(0) as usize;
    let shentsize = word(bytes, half + 6, 2, little).unwrap_or(0) as usize;
    let mut shnum = word(bytes, half + 8, 2, little).unwrap_or(0) as usize;
    let mut shstrndx = word(bytes, half + 10, 2, little).unwrap_or(0) as usize;
    let mut limitations = Vec::new();
    let mut regions = Vec::new();
    let mut dynamic_files: Vec<(u64, u64)> = Vec::new();
    let mut load_index = 0usize;
    let min_ph = if wide { 56 } else { 32 };
    if phnum == 0xffff {
        let info_at = usize::try_from(shoff).ok().and_then(|at| at.checked_add(if wide { 44 } else { 28 }));
        match info_at.and_then(|at| word(bytes, at, 4, little)) {
            Some(info) if info > 0 && info < 0xffff => phnum = info as usize,
            _ => limitations.push("The program header count is stored in section 0 and that field is not readable.".into()),
        }
    }
    let phoff_at = usize::try_from(phoff).ok();
    if phentsize != 0 && phnum > 0 && phentsize >= min_ph {
        if phoff_at.is_none() {
            limitations.push("The program header offset does not fit this address width.".into());
        }
        for index in 0..phnum {
            if work_expired(&mut limitations) {
                break;
            }
            let Some(base) = phoff_at else { break };
            let at = match index.checked_mul(phentsize).and_then(|span| base.checked_add(span)) {
                Some(at) => at,
                None => {
                    limitations.push(format!("The program header table is truncated after {index} entries."));
                    break;
                }
            };
            if at.checked_add(min_ph).map(|end| end <= bytes.len()).unwrap_or(false) == false {
                limitations.push(format!("The program header table is truncated after {index} entries."));
                break;
            }
            let (kind, offset, vaddr, filesz, memsz, flags) = if wide {
                (
                    word(bytes, at, 4, little).unwrap_or(0),
                    word(bytes, at + 8, 8, little).unwrap_or(0),
                    word(bytes, at + 16, 8, little).unwrap_or(0),
                    word(bytes, at + 32, 8, little).unwrap_or(0),
                    word(bytes, at + 40, 8, little).unwrap_or(0),
                    word(bytes, at + 4, 4, little).unwrap_or(0),
                )
            } else {
                (
                    word(bytes, at, 4, little).unwrap_or(0),
                    word(bytes, at + 4, 4, little).unwrap_or(0),
                    word(bytes, at + 8, 4, little).unwrap_or(0),
                    word(bytes, at + 16, 4, little).unwrap_or(0),
                    word(bytes, at + 20, 4, little).unwrap_or(0),
                    word(bytes, at + 24, 4, little).unwrap_or(0),
                )
            };
            if kind == 2 && filesz > 0 {
                dynamic_files.push((offset, filesz));
            }
            if kind == 3 {
                if let Some(text) = ranged_bytes(bytes, offset, filesz) {
                    limitations.push(format!("interpreter {}", cstr(text, 0, text.len()).0));
                }
            }
            if kind == 1 {
                if region_budget_hit(output_region_count(&regions), &mut limitations) {
                    break;
                }
                let available = filesz.min(bytes.len().saturating_sub(offset as usize) as u64);
                if available < filesz {
                    limitations.push(format!("Load segment {load_index} is shorter on disk than its file size."));
                }
                regions.push(Region {
                    name: format!("PT_LOAD#{load_index}"),
                    start: vaddr,
                    memory_size: memsz,
                    file_offset: offset,
                    file_size: available,
                    readable: flags & 4 != 0,
                    writable: flags & 2 != 0,
                    executable: flags & 1 != 0,
                    mapped: true,
                    sections: Vec::new(),
                });
                load_index += 1;
            }
        }
    } else if phnum > 0 {
        limitations.push("The program header entry size is shorter than the ELF layout.".into());
    }
    let mut sections = Vec::new();
    let min_sh = if wide { 64 } else { 40 };
    if shentsize < min_sh && (shoff > 0 || shnum > 0 || shentsize > 0) {
        limitations.push("The section table could not be read.".into());
    }
    let shoff_at = usize::try_from(shoff).ok();
    let mut sections_partial = false;
    if shentsize >= min_sh && shoff > 0 {
        if shoff_at.is_none() {
            limitations.push("The section header offset does not fit this address width.".into());
        }
    }
    if shentsize >= min_sh && shoff > 0 && shoff_at.is_some() {
        let shoff_at = shoff_at.unwrap_or(0);
        if shnum == 0 {
            if let Some(size) = shoff_at.checked_add(if wide { 32 } else { 20 }).and_then(|at| word(bytes, at, width, little)) {
                shnum = size as usize;
            }
        }
        if shstrndx == 0xffff {
            if let Some(link) = shoff_at.checked_add(if wide { 40 } else { 24 }).and_then(|at| word(bytes, at, 4, little)) {
                shstrndx = link as usize;
            }
        }
        for index in 0..shnum {
            if work_expired(&mut limitations) {
                sections_partial = true;
                break;
            }
            if section_budget_hit(sections.len(), &mut limitations) {
                sections_partial = true;
                break;
            }
            let at = match index.checked_mul(shentsize).and_then(|span| shoff_at.checked_add(span)) {
                Some(at) if at.checked_add(min_sh).is_some_and(|end| end <= bytes.len()) => at,
                _ => {
                    limitations.push(format!("The section header table is truncated after {index} entries."));
                    sections_partial = true;
                    break;
                }
            };
            let name_off = word(bytes, at, 4, little).unwrap_or(0) as usize;
            let kind = word(bytes, at + 4, 4, little).unwrap_or(0);
            let (flags, addr, offset, size, link, info, entsize) = if wide {
                (
                    word(bytes, at + 8, 8, little).unwrap_or(0),
                    word(bytes, at + 16, 8, little).unwrap_or(0),
                    word(bytes, at + 24, 8, little).unwrap_or(0),
                    word(bytes, at + 32, 8, little).unwrap_or(0),
                    word(bytes, at + 40, 4, little).unwrap_or(0) as usize,
                    word(bytes, at + 44, 4, little).unwrap_or(0) as usize,
                    word(bytes, at + 56, 8, little).unwrap_or(0),
                )
            } else {
                (
                    word(bytes, at + 8, 4, little).unwrap_or(0),
                    word(bytes, at + 12, 4, little).unwrap_or(0),
                    word(bytes, at + 16, 4, little).unwrap_or(0),
                    word(bytes, at + 20, 4, little).unwrap_or(0),
                    word(bytes, at + 24, 4, little).unwrap_or(0) as usize,
                    word(bytes, at + 28, 4, little).unwrap_or(0) as usize,
                    word(bytes, at + 36, 4, little).unwrap_or(0),
                )
            };
            sections.push(ElfSection {
                name_off,
                kind,
                flags,
                addr,
                offset,
                size,
                link,
                info,
                entsize,
            });
        }
    }
    let shstr = sections.get(shstrndx).and_then(|section| slice_bytes(bytes, section.offset, section.size));
    for (index, section) in sections.iter().enumerate() {
        if work_expired(&mut limitations) {
            break;
        }
        if index == 0 {
            continue;
        }
        let name = shstr
            .and_then(|table| Some(cstr(table, section.name_off, table.len()).0))
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| format!("section-{index}"));
        let allocated = section.flags & 2 != 0;
        let nobits = section.kind == 8;
        let available = match usize::try_from(section.offset) {
            Ok(start) if start <= bytes.len() => (bytes.len() - start) as u64,
            _ => 0,
        };
        let file_size = if nobits { 0 } else { section.size.min(available) };
        if !nobits && section.size > file_size {
            limitations.push(format!("Section {name} is shorter on disk than its declared size."));
        }
        let region = Region {
            name,
            start: section.addr,
            memory_size: section.size,
            file_offset: section.offset,
            file_size,
            readable: true,
            writable: section.flags & 1 != 0,
            executable: section.flags & 4 != 0,
            mapped: allocated,
            sections: Vec::new(),
        };
        if !allocated {
            if nobits {
                continue;
            }
            if region_budget_hit(output_region_count(&regions), &mut limitations) {
                break;
            }
            let offset = region.file_offset;
            if let Some(load) = regions.iter_mut().find(|load| file_offset_inside(load, offset)) {
                load.sections.push(region);
            } else {
                regions.push(region);
            }
            continue;
        }
        let nest = regions.iter().any(|load| contains(load, section.addr, section.size));
        if !nest && nobits {
            continue;
        }
        if region_budget_hit(output_region_count(&regions), &mut limitations) {
            break;
        }
        if nest {
            if let Some(load) = regions.iter_mut().find(|load| contains(load, section.addr, section.size)) {
                load.sections.push(region);
            }
        } else {
            regions.push(region);
        }
    }
    let mut symbols = Vec::new();
    let mut relocations = Vec::new();
    let mut symbol_tables = vec![Vec::<String>::new(); sections.len()];
    let mut saw_dynamic_section = false;
    let mut symbols_complete = true;
    let mut symbol_entries = 0usize;
    let mut reloc_entries = 0usize;
    let e_type = word(bytes, 16, 2, little).unwrap_or(0);
    for (section_index, section) in sections.iter().enumerate() {
        if section.kind == 2 || section.kind == 11 {
            let table = match slice_bytes(bytes, section.offset, section.size) {
                Some(table) if table.len() as u64 >= section.size => table,
                _ => {
                    limitations.push("A symbol table extends past the file.".into());
                    symbols_complete = false;
                    continue;
                }
            };
            let strings: &[u8] = if section.link == 0 {
                b""
            } else if let Some(item) = sections.get(section.link) {
                match fits_range(bytes, item.offset, item.size) {
                    Some(table) => table,
                    None => {
                        limitations.push("A symbol string table extends past the file.".into());
                        symbols_complete = false;
                        b""
                    }
                }
            } else {
                limitations.push("A symbol table string section is outside the section table.".into());
                symbols_complete = false;
                b""
            };
            let step = if section.entsize == 0 { if wide { 24 } else { 16 } } else { section.entsize as usize };
            if step < 16 {
                limitations.push("A symbol table entry is shorter than the ELF layout.".into());
                symbols_complete = false;
                continue;
            }
            let mut names = Vec::new();
            let mut at = 0;
            while at + step <= table.len() {
                if work_expired(&mut limitations) {
                    symbols_complete = false;
                    break;
                }
                if symbol_entries >= SYMBOL_BUDGET || symbols.len() >= SYMBOL_BUDGET {
                    note_once(&mut limitations, "Symbol decoding stopped after the symbol budget.");
                    symbols_complete = false;
                    break;
                }
                symbol_entries += 1;
                let (name_off, value, size, info, shndx) = if wide {
                    (
                        word(table, at, 4, little).unwrap_or(0) as usize,
                        word(table, at + 8, 8, little).unwrap_or(0),
                        word(table, at + 16, 8, little).unwrap_or(0),
                        table.get(at + 4).copied().unwrap_or(0),
                        word(table, at + 6, 2, little).unwrap_or(0) as u16,
                    )
                } else {
                    (
                        word(table, at, 4, little).unwrap_or(0) as usize,
                        word(table, at + 4, 4, little).unwrap_or(0),
                        word(table, at + 8, 4, little).unwrap_or(0),
                        table.get(at + 12).copied().unwrap_or(0),
                        word(table, at + 14, 2, little).unwrap_or(0) as u16,
                    )
                };
                at += step;
                let kind_code = info & 0xf;
                let (symbol_name, valid, in_table) = recover_symbol_name(strings, name_off, &mut limitations);
                if !charge_name(symbol_name.len(), &mut limitations) {
                    symbols_complete = false;
                    break;
                }
                names.push(symbol_name.clone());
                if !in_table {
                    symbols_complete = false;
                    continue;
                }
                if kind_code == 4 || symbol_name.is_empty() {
                    continue;
                }
                if !charge_name(symbol_name.len(), &mut limitations) {
                    symbols_complete = false;
                    break;
                }
                if !valid {
                    limitations.push(format!("Symbol name bytes are not UTF-8 and are shown as {symbol_name}."));
                }
                let bind = info >> 4;
                let external = shndx == 0;
                let address = if external {
                    0
                } else if e_type == 1 {
                    sections.get(shndx as usize).map(|item| item.addr.saturating_add(value)).unwrap_or(value)
                } else {
                    value
                };
                let kind = match kind_code {
                    1 => "object",
                    2 => "function",
                    3 => "section",
                    5 => "common",
                    6 => "tls",
                    _ => "notype",
                };
                let _ = size;
                symbols.push(Symbol {
                    address,
                    value: symbol_name,
                    primary: false,
                    dynamic: section.kind == 11,
                    external,
                    kind: kind.into(),
                    bind: if bind == 2 { 2 } else if bind == 1 { 1 } else { 0 },
                    library: None,
                });
            }
            symbol_tables[section_index] = names;
        }
        if section.kind == 6 {
            saw_dynamic_section = true;
            let (_found, needed_complete) = read_elf_needed(bytes, &regions, section.offset, section.size, width, little, &mut limitations);
            if !needed_complete {
                symbols_complete = false;
            }
        }
        if section.kind == 4 || section.kind == 9 {
            let table = match slice_bytes(bytes, section.offset, section.size) {
                Some(table) => table,
                None => continue,
            };
            let rela = section.kind == 4;
            let step = if wide { if rela { 24 } else { 16 } } else if rela { 12 } else { 8 };
            let symbol_names = symbol_tables.get(section.link).cloned().unwrap_or_default();
            let mut at = 0;
            while at + step <= table.len() {
                if work_expired(&mut limitations) {
                    symbols_complete = false;
                    break;
                }
                if reloc_entries >= OUTPUT_BUDGET {
                    note_once(
                        &mut limitations,
                        "Relocation decoding stopped after the output record budget.",
                    );
                    symbols_complete = false;
                    break;
                }
                reloc_entries += 1;
                let offset = word(table, at, width, little).unwrap_or(0);
                let info = word(table, at + width, width, little).unwrap_or(0);
                let addend = if rela {
                    let raw = word(table, at + 2 * width, width, little).unwrap_or(0);
                    Some(sign_extend(raw, width))
                } else {
                    None
                };
                at += step;
                let (symbol_index, type_code) = if wide {
                    ((info >> 32) as usize, (info & 0xffff_ffff) as i64)
                } else {
                    ((info >> 8) as usize, (info & 0xff) as i64)
                };
                let address = if e_type == 1 {
                    sections.get(section.info).map(|item| item.addr.saturating_add(offset)).unwrap_or(offset)
                } else {
                    offset
                };
                let width_bytes = elf_reloc_width(machine, type_code);
                let original = width_bytes.and_then(|count| read_va(bytes, &regions, address, count));
                let symbol = symbol_names.get(symbol_index).cloned().filter(|item| !item.is_empty());
                if let Some(name) = &symbol {
                    if !charge_name(name.len(), &mut limitations) {
                        symbols_complete = false;
                        break;
                    }
                }
                relocations.push(Reloc {
                    address,
                    segment: None,
                    offset: None,
                    status: "file".into(),
                    type_code,
                    symbol,
                    values: addend.into_iter().filter_map(safe_i64).collect(),
                    original,
                });
            }
        }
    }
    if !saw_dynamic_section && !dynamic_files.is_empty() {
        let mut recovered = false;
        for (offset, size) in &dynamic_files {
            let (found, needed_complete) = read_elf_needed(bytes, &regions, *offset, *size, width, little, &mut limitations);
            if found {
                recovered = true;
            }
            if !needed_complete {
                symbols_complete = false;
            }
        }
        if !recovered && !limitations.iter().any(|item| item.starts_with("needed ") || item.contains("DT_")) {
            limitations.push("A PT_DYNAMIC segment was present and its DT_NEEDED entries were not recovered.".into());
        }
    }
    let had_section_symbols = sections.iter().any(|section| section.kind == 2 || section.kind == 11);
    let mut symbol_coverage = if had_section_symbols {
        "Named symbols were read from the section headers.".to_string()
    } else {
        "This image has no section symbol table.".to_string()
    };
    if !sections.iter().any(|section| section.kind == 11) {
        let sources: Vec<(u64, u64)> = if saw_dynamic_section {
            sections.iter().filter(|section| section.kind == 6).map(|section| (section.offset, section.size)).collect()
        } else {
            dynamic_files.clone()
        };
        if let Some((offset, size)) = sources.first().copied() {
            let (dyn_complete, dyn_coverage) = decode_elf_dynamic_symbols(
                bytes,
                &regions,
                &sections,
                offset,
                size,
                width,
                little,
                wide,
                e_type,
                &mut symbols,
                &mut limitations,
                &mut symbol_entries,
            );
            if !dyn_coverage.starts_with("No DT_SYMTAB") {
                symbol_coverage = dyn_coverage;
                symbols_complete = symbols_complete && dyn_complete;
            } else if !had_section_symbols {
                symbol_coverage = "This image has no symbol table.".into();
            }
        } else if !had_section_symbols {
            symbol_coverage = "This image has no symbol table.".into();
        }
    }
    if sections_partial
        || limitations.iter().any(|item| {
            item.contains("operation deadline")
                || item.contains("section budget")
                || item.contains("cut by the end of the string table")
        })
    {
        symbols_complete = false;
    }
    if !symbols_complete && !symbol_coverage.contains("incomplete") && !symbol_coverage.contains("stopped") {
        symbol_coverage = "Symbol recovery stopped before the symbol, relocation, or dynamic tables were finished.".into();
    }
    finish_symbols(&mut symbols);
    let image_base = regions.iter().filter(|region| region.name.starts_with("PT_LOAD")).map(|region| region.start).min().unwrap_or(0);
    if load_index == 1 {
        if let Some(region) = regions.iter_mut().find(|region| region.name == "PT_LOAD#0") {
            region.name = "PT_LOAD".into();
        }
    }
    Ok(Slice {
        name,
        format_detail: format!("elf{}", if wide { 64 } else { 32 }),
        subject_architecture: subject,
        cpu_type: Some(machine as i64),
        cpu_subtype: None,
        container_offset: 0,
        size: bytes.len() as u64,
        alignment: None,
        little,
        bits: if wide { 64 } else { 32 },
        image_base,
        entry: Some(entry),
        entry_registers: Vec::new(),
        regions,
        symbols,
        relocations,
        limitations,
        symbols_complete,
        symbol_coverage,
        hidden: false,
    })
}

fn ranged_bytes(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = usize::try_from(offset.saturating_add(size)).ok()?;
    if start > end {
        return None;
    }
    bytes.get(start..end.min(bytes.len()))
}

fn read_elf_needed(
    bytes: &[u8],
    regions: &[Region],
    offset: u64,
    size: u64,
    width: usize,
    little: bool,
    limitations: &mut Vec<String>,
) -> (bool, bool) {
    let Some(dynamic) = slice_bytes(bytes, offset, size) else {
        limitations.push("The dynamic table extends past the file.".into());
        return (false, false);
    };
    let step = width.saturating_mul(2);
    if step == 0 {
        return (false, false);
    }
    let mut tags = Vec::new();
    let mut at = 0usize;
    let mut tags_complete = true;
    let mut saw_terminator = false;
    while at.checked_add(step).is_some_and(|end| end <= dynamic.len()) {
        if tags.len() % 64 == 0 && work_expired(limitations) {
            tags_complete = false;
            break;
        }
        let tag = word(dynamic, at, width, little).unwrap_or(0);
        let value = word(dynamic, at + width, width, little).unwrap_or(0);
        at += step;
        if tag == 0 {
            saw_terminator = true;
            break;
        }
        tags.push((tag, value));
    }
    if !saw_terminator {
        tags_complete = false;
    }
    let Some(str_addr) = tags.iter().find(|(tag, _)| *tag == 5).map(|(_, value)| *value) else {
        if tags.iter().any(|(tag, _)| *tag == 1) {
            limitations.push("DT_NEEDED is present but DT_STRTAB is missing.".into());
            return (false, false);
        }
        return (false, tags_complete);
    };
    let str_size = tags.iter().find(|(tag, _)| *tag == 10).map(|(_, value)| *value).unwrap_or(0);
    let Some(str_off) = map_va(regions, str_addr) else {
        limitations.push("DT_STRTAB is not inside a loaded segment, so DT_NEEDED names were not read.".into());
        return (false, false);
    };
    let Some(table) = fits_range(bytes, str_off, str_size) else {
        limitations.push("DT_STRTAB extends past the file.".into());
        return (false, false);
    };
    let mut found = false;
    let mut complete = tags_complete;
    let mut seen = BTreeSet::new();
    let mut records = 0usize;
    for (tag, value) in tags {
        if tag != 1 {
            continue;
        }
        if work_expired(limitations) {
            complete = false;
            break;
        }
        if !seen.insert(value) {
            continue;
        }
        if records >= OUTPUT_BUDGET {
            note_once(limitations, "Needed library decoding stopped after the output record budget.");
            complete = false;
            break;
        }
        let name_at = usize::try_from(value).unwrap_or(usize::MAX);
        if name_at >= table.len() {
            note_once(limitations, "A DT_NEEDED offset is outside DT_STRTAB.");
            complete = false;
            continue;
        }
        let (needed, _) = cstr(table, name_at, table.len());
        note_cut_name(table, name_at, table.len(), limitations);
        if name_at < table.len() && !table[name_at..].contains(&0) {
            complete = false;
        }
        if needed.is_empty() {
            continue;
        }
        let stored = format!("needed {needed}");
        if !charge_name(stored.len(), limitations) {
            complete = false;
            break;
        }
        limitations.push(stored);
        records += 1;
        found = true;
    }
    (found, complete)
}

struct ElfSection {
    name_off: usize,
    kind: u64,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: usize,
    info: usize,
    entsize: u64,
}

fn decode_elf_dynamic_symbols(
    bytes: &[u8],
    regions: &[Region],
    sections: &[ElfSection],
    offset: u64,
    size: u64,
    width: usize,
    little: bool,
    wide: bool,
    e_type: u64,
    symbols: &mut Vec<Symbol>,
    limitations: &mut Vec<String>,
    symbol_entries: &mut usize,
) -> (bool, String) {
    let Some(dynamic) = slice_bytes(bytes, offset, size) else {
        limitations.push("The dynamic table extends past the file.".into());
        return (false, "DT_SYMTAB was not read because the dynamic table extends past the file.".into());
    };
    let step = width.saturating_mul(2);
    if step == 0 {
        return (false, "The dynamic tag width is not usable.".into());
    }
    let mut tags = Vec::new();
    let mut at = 0usize;
    let mut scanned = 0usize;
    while at.checked_add(step).is_some_and(|end| end <= dynamic.len()) {
        scanned += 1;
        if scanned % 64 == 0 && work_expired(limitations) {
            return (
                false,
                "Dynamic tag decoding stopped because the operation deadline was reached.".into(),
            );
        }
        let tag = word(dynamic, at, width, little).unwrap_or(0);
        let value = word(dynamic, at + width, width, little).unwrap_or(0);
        at += step;
        if tag == 0 {
            break;
        }
        tags.push((tag, value));
    }
    let Some(sym_addr) = tags.iter().find(|(tag, _)| *tag == 6).map(|(_, value)| *value) else {
        return (true, "No DT_SYMTAB was present.".into());
    };
    let Some(sym_off) = map_va(regions, sym_addr) else {
        limitations.push("DT_SYMTAB is not inside a loaded segment.".into());
        return (false, "DT_SYMTAB is not inside a loaded segment.".into());
    };
    let str_addr = tags.iter().find(|(tag, _)| *tag == 5).map(|(_, value)| *value).unwrap_or(0);
    let str_size = tags.iter().find(|(tag, _)| *tag == 10).map(|(_, value)| *value).unwrap_or(0);
    let syment = tags.iter().find(|(tag, _)| *tag == 11).map(|(_, value)| *value).unwrap_or(if wide { 24 } else { 16 });
    let Some(str_off) = map_va(regions, str_addr) else {
        limitations.push("DT_STRTAB is not inside a loaded segment, so dynamic symbol names were not read.".into());
        return (false, "DT_STRTAB is not inside a loaded segment.".into());
    };
    let Some(strings) = fits_range(bytes, str_off, str_size) else {
        limitations.push("DT_STRTAB extends past the file.".into());
        return (false, "DT_STRTAB extends past the file.".into());
    };
    let entry = syment as usize;
    let min_entry = if wide { 24 } else { 16 };
    if entry < min_entry {
        limitations.push("DT_SYMENT is shorter than the ELF symbol layout.".into());
        return (false, "DT_SYMENT is shorter than the ELF symbol layout.".into());
    }
    let (count, exact) = dynamic_symbol_count(bytes, regions, &tags, little, wide, limitations);
    let Some(count) = count else {
        limitations.push("DT_SYMTAB is present without a readable symbol count.".into());
        return (
            false,
            "DT_SYMTAB is present without DT_HASH or DT_GNU_HASH, so the symbol count is unknown.".into(),
        );
    };
    let mut complete = exact;
    let room = SYMBOL_BUDGET.saturating_sub((*symbol_entries).max(symbols.len()));
    let capped = count.min(room);
    if capped < count {
        complete = false;
        note_once(limitations, "Symbol decoding stopped after the symbol budget.");
    }
    for index in 0..capped {
        if *symbol_entries >= SYMBOL_BUDGET || symbols.len() >= SYMBOL_BUDGET {
            complete = false;
            note_once(limitations, "Symbol decoding stopped after the symbol budget.");
            break;
        }
        *symbol_entries += 1;
        let Some(at) = sym_off.checked_add((index.saturating_mul(entry)) as u64) else {
            complete = false;
            limitations.push("A dynamic symbol offset overflows.".into());
            break;
        };
        let Some(slot) = slice_bytes(bytes, at, entry as u64).filter(|slot| slot.len() >= entry) else {
            complete = false;
            limitations.push("A dynamic symbol extends past the file.".into());
            break;
        };
        let (name_off, value, info, shndx) = if wide {
            (
                word(slot, 0, 4, little).unwrap_or(0) as usize,
                word(slot, 8, 8, little).unwrap_or(0),
                slot.get(4).copied().unwrap_or(0),
                word(slot, 6, 2, little).unwrap_or(0) as u16,
            )
        } else {
            (
                word(slot, 0, 4, little).unwrap_or(0) as usize,
                word(slot, 4, 4, little).unwrap_or(0),
                slot.get(12).copied().unwrap_or(0),
                word(slot, 14, 2, little).unwrap_or(0) as u16,
            )
        };
        let kind_code = info & 0xf;
        let (symbol_name, valid, in_table) = recover_symbol_name(strings, name_off, limitations);
        if !in_table {
            complete = false;
            continue;
        }
        if kind_code == 4 || symbol_name.is_empty() {
            continue;
        }
        if !charge_name(symbol_name.len(), limitations) {
            complete = false;
            break;
        }
        if work_expired(limitations) {
            complete = false;
            break;
        }
        if !valid {
            limitations.push(format!("Symbol name bytes are not UTF-8 and are shown as {symbol_name}."));
        }
        let bind = info >> 4;
        let external = shndx == 0;
        let address = if external {
            0
        } else if e_type == 1 {
            sections.get(shndx as usize).map(|item| item.addr.saturating_add(value)).unwrap_or(value)
        } else {
            value
        };
        let kind = match kind_code {
            1 => "object",
            2 => "function",
            3 => "section",
            5 => "common",
            6 => "tls",
            _ => "notype",
        };
        symbols.push(Symbol {
            address,
            value: symbol_name,
            primary: false,
            dynamic: true,
            external,
            kind: kind.into(),
            bind: if bind == 2 { 2 } else if bind == 1 { 1 } else { 0 },
            library: None,
        });
    }
    let coverage = if complete {
        "Dynamic symbols were read from DT_SYMTAB.".into()
    } else {
        "Dynamic symbols from DT_SYMTAB are incomplete.".into()
    };
    (complete, coverage)
}

fn dynamic_symbol_count(
    bytes: &[u8],
    regions: &[Region],
    tags: &[(u64, u64)],
    little: bool,
    wide: bool,
    limitations: &mut Vec<String>,
) -> (Option<usize>, bool) {
    if let Some(hash_addr) = tags.iter().find(|(tag, _)| *tag == 4).map(|(_, value)| *value) {
        let Some(off) = map_va(regions, hash_addr) else {
            return (None, false);
        };
        let Some(header) = slice_bytes(bytes, off, 8).filter(|header| header.len() >= 8) else {
            return (None, false);
        };
        return (Some(word(header, 4, 4, little).unwrap_or(0) as usize), true);
    }
    if let Some(hash_addr) = tags.iter().find(|(tag, _)| *tag == 0x6fff_fef5).map(|(_, value)| *value) {
        return gnu_hash_symbol_count(bytes, regions, hash_addr, little, wide, limitations);
    }
    (None, false)
}

fn gnu_hash_symbol_count(
    bytes: &[u8],
    regions: &[Region],
    addr: u64,
    little: bool,
    wide: bool,
    limitations: &mut Vec<String>,
) -> (Option<usize>, bool) {
    let Some(off) = map_va(regions, addr) else {
        return (None, false);
    };
    let Some(base) = usize::try_from(off).ok() else {
        return (None, false);
    };
    let Some(header) = slice_bytes(bytes, off, 16).filter(|header| header.len() >= 16) else {
        return (None, false);
    };
    let nbuckets = word(header, 0, 4, little).unwrap_or(0) as usize;
    let symoffset = word(header, 4, 4, little).unwrap_or(0) as usize;
    let bloom_size = word(header, 8, 4, little).unwrap_or(0) as usize;
    if nbuckets > SYMBOL_BUDGET || bloom_size > SYMBOL_BUDGET {
        note_once(limitations, "Symbol decoding stopped after the symbol budget.");
        return (Some(SYMBOL_BUDGET), false);
    }
    let bloom_bytes = bloom_size.saturating_mul(if wide { 8 } else { 4 });
    let buckets_at = base.saturating_add(16).saturating_add(bloom_bytes);
    let mut max_index = symoffset;
    let mut complete = true;
    let mut chain_steps = 0usize;
    for bucket in 0..nbuckets {
        if work_expired(limitations) {
            return (Some(max_index.min(SYMBOL_BUDGET)), false);
        }
        let Some(start) = word(bytes, buckets_at.saturating_add(bucket.saturating_mul(4)), 4, little) else {
            complete = false;
            break;
        };
        let mut index = start as usize;
        if index == 0 {
            continue;
        }
        let mut steps = 0usize;
        loop {
            chain_steps += 1;
            if chain_steps > SYMBOL_BUDGET {
                note_once(limitations, "Symbol decoding stopped after the symbol budget.");
                return (Some(max_index.min(SYMBOL_BUDGET)), false);
            }
            if work_expired(limitations) {
                return (Some(max_index.min(SYMBOL_BUDGET)), false);
            }
            if index < symoffset || steps > SYMBOL_BUDGET {
                complete = false;
                break;
            }
            max_index = max_index.max(index.saturating_add(1));
            if max_index > SYMBOL_BUDGET {
                note_once(limitations, "Symbol decoding stopped after the symbol budget.");
                return (Some(SYMBOL_BUDGET), false);
            }
            let chain_index = index - symoffset;
            let chain_at = buckets_at.saturating_add(nbuckets.saturating_mul(4)).saturating_add(chain_index.saturating_mul(4));
            let Some(chain) = word(bytes, chain_at, 4, little) else {
                complete = false;
                break;
            };
            if chain & 1 == 1 {
                break;
            }
            index = index.saturating_add(1);
            steps += 1;
        }
    }
    (Some(max_index), complete)
}

fn parse_pe(bytes: &[u8]) -> Result<Slice, String> {
    let lfanew = word(bytes, 0x3c, 4, true).ok_or("PE header offset is truncated")? as usize;
    if bytes.get(lfanew..lfanew + 4) != Some(b"PE\0\0") {
        return Err("The MZ file does not contain a PE signature".into());
    }
    let coff = lfanew + 4;
    let machine = word(bytes, coff, 2, true).ok_or("PE machine is truncated")? as u16;
    let section_count_field = word(bytes, coff + 2, 2, true);
    let symbol_pointer_field = word(bytes, coff + 8, 4, true);
    let symbol_count_field = word(bytes, coff + 12, 4, true);
    let optional_size_field = word(bytes, coff + 16, 2, true);
    let header_truncated = section_count_field.is_none()
        || symbol_pointer_field.is_none()
        || symbol_count_field.is_none()
        || optional_size_field.is_none();
    let section_count = section_count_field.unwrap_or(0) as usize;
    let symbol_pointer = symbol_pointer_field.unwrap_or(0) as usize;
    let symbol_count = symbol_count_field.unwrap_or(0) as usize;
    let optional_size = optional_size_field.unwrap_or(0) as usize;
    let (name, subject) = pe_arch(machine);
    let mut limitations = Vec::new();
    if header_truncated {
        limitations.push("The PE header is truncated.".into());
    }
    let mut image_base = 0u64;
    let mut entry = None;
    let mut directories = Vec::new();
    let mut wide = false;
    let mut size_of_headers = 0u64;
    let optional = coff.checked_add(20).ok_or("PE optional header is outside the file")?;
    if optional_size > 0 {
        let declared_end = optional.checked_add(optional_size).ok_or("PE optional header is outside the file")?;
        if declared_end > bytes.len() || optional_size < 2 {
            return Err("PE optional header is truncated".into());
        }
        let magic = word(bytes, optional, 2, true).unwrap_or(0);
        let (is_wide, minimum, layout) = match magic {
            0x10b => (false, 96usize, "PE32"),
            0x20b => (true, 112usize, "PE32+"),
            _ => return Err(format!("PE optional magic {magic:#x} is not PE32 or PE32+")),
        };
        wide = is_wide;
        if optional_size < minimum {
            return Err(format!("PE optional header is shorter than the {layout} layout"));
        }
        let entry_rva = word(bytes, optional + 16, 4, true).unwrap_or(0);
        image_base = if wide {
            word(bytes, optional + 24, 8, true).unwrap_or(0)
        } else {
            word(bytes, optional + 28, 4, true).unwrap_or(0)
        };
        size_of_headers = word(bytes, optional + 60, 4, true).unwrap_or(0);
        if entry_rva != 0 {
            entry = Some(image_base.saturating_add(entry_rva));
        } else {
            limitations.push("The optional header entry RVA is 0.".into());
        }
        let directory_at = if wide { optional + 112 } else { optional + 96 };
        let directory_count = word(bytes, directory_at - 4, 4, true).unwrap_or(0) as usize;
        let room = declared_end.saturating_sub(directory_at) / 8;
        if directory_count > room {
            limitations.push("Data directories extend past the declared optional header.".into());
        }
        for index in 0..directory_count.min(16).min(room) {
            let at = directory_at + index * 8;
            if at.checked_add(8).map(|end| end > bytes.len()).unwrap_or(true) {
                limitations.push("A data directory is outside the file.".into());
                break;
            }
            directories.push((
                word(bytes, at, 4, true).unwrap_or(0),
                word(bytes, at + 4, 4, true).unwrap_or(0),
            ));
        }
    }
    let section_at = optional.checked_add(optional_size).ok_or("PE section table is outside the file")?;
    let mut sections = Vec::new();
    for index in 0..section_count {
        if work_expired(&mut limitations) {
            break;
        }
        if section_budget_hit(sections.len(), &mut limitations) {
            break;
        }
        let Some(at) = index.checked_mul(40).and_then(|span| section_at.checked_add(span)) else {
            limitations.push(format!("The section table is truncated after {index} entries."));
            break;
        };
        if at.checked_add(40).map(|end| end > bytes.len()).unwrap_or(true) {
            limitations.push(format!("The section table is truncated after {index} entries."));
            break;
        }
        let section_name = fixed_name(&bytes[at..at + 8]);
        let virtual_size = word(bytes, at + 8, 4, true).unwrap_or(0);
        let virtual_address = word(bytes, at + 12, 4, true).unwrap_or(0);
        let raw_size = word(bytes, at + 16, 4, true).unwrap_or(0);
        let raw_pointer = word(bytes, at + 20, 4, true).unwrap_or(0);
        let reloc_pointer = word(bytes, at + 24, 4, true).unwrap_or(0) as usize;
        let reloc_count = word(bytes, at + 32, 2, true).unwrap_or(0) as usize;
        let characteristics = word(bytes, at + 36, 4, true).unwrap_or(0);
        let memory_size = if virtual_size == 0 { raw_size } else { virtual_size };
        let available = match usize::try_from(raw_pointer) {
            Ok(start) if start <= bytes.len() => raw_size.min((bytes.len() - start) as u64),
            _ => 0,
        };
        if raw_size > available {
            let label = if section_name.is_empty() {
                format!("section-{index}")
            } else {
                section_name.clone()
            };
            limitations.push(format!("Section {label} is shorter on disk than its declared size."));
        }
        sections.push(PeSection {
            name: if section_name.is_empty() { format!("section-{index}") } else { section_name },
            virtual_address,
            virtual_size: memory_size,
            raw_pointer,
            raw_size: available,
            characteristics,
            reloc_pointer,
            reloc_count,
        });
    }
    let mut regions = Vec::new();
    if size_of_headers > 0 && sections.iter().all(|section| section.virtual_address != 0) {
        let available = size_of_headers.min(bytes.len() as u64);
        if size_of_headers > bytes.len() as u64 {
            limitations.push("The header span is shorter on disk than its declared size.".into());
        }
        regions.push(Region {
            name: "headers".into(),
            start: image_base,
            memory_size: size_of_headers,
            file_offset: 0,
            file_size: available,
            readable: true,
            writable: false,
            executable: false,
            mapped: true,
            sections: Vec::new(),
        });
    }
    for section in &sections {
        if region_budget_hit(regions.len(), &mut limitations) {
            break;
        }
        regions.push(Region {
            name: section.name.clone(),
            start: image_base.saturating_add(section.virtual_address),
            memory_size: section.virtual_size,
            file_offset: section.raw_pointer,
            file_size: section.raw_size,
            readable: section.characteristics & 0x4000_0000 != 0,
            writable: section.characteristics & 0x8000_0000 != 0,
            executable: section.characteristics & 0x2000_0000 != 0,
            mapped: true,
            sections: Vec::new(),
        });
    }
    let mut symbols = Vec::new();
    let mut relocations = Vec::new();
    if let Some((export_rva, export_size)) = directories.get(0).copied().filter(|(rva, size)| *rva != 0 && *size != 0) {
        if let Some(at) = rva_to_offset(&sections, size_of_headers, export_rva) {
            if at + 40 <= bytes.len() {
                let base = word(bytes, at + 16, 4, true).unwrap_or(1);
                let function_count = word(bytes, at + 20, 4, true).unwrap_or(0) as usize;
                let name_count = word(bytes, at + 24, 4, true).unwrap_or(0) as usize;
                let functions = word(bytes, at + 28, 4, true).unwrap_or(0);
                let names = word(bytes, at + 32, 4, true).unwrap_or(0);
                let ordinals = word(bytes, at + 36, 4, true).unwrap_or(0);
                let export_cap = name_count.min(SYMBOL_BUDGET);
                if name_count > export_cap {
                    note_once(&mut limitations, "Symbol decoding stopped after the symbol budget.");
                }
                for index in 0..export_cap {
                    if work_expired(&mut limitations) {
                        break;
                    }
                    let Some(name_slot) = rva_to_offset(&sections, size_of_headers, names.saturating_add((index * 4) as u64)) else {
                        note_once(&mut limitations, "An export name RVA is not mapped into the image.");
                        break;
                    };
                    let Some(ordinal_slot) = rva_to_offset(&sections, size_of_headers, ordinals.saturating_add((index * 2) as u64)) else {
                        note_once(&mut limitations, "An export ordinal RVA is not mapped into the image.");
                        break;
                    };
                    let name_rva = word(bytes, name_slot, 4, true).unwrap_or(0);
                    let ordinal_index = word(bytes, ordinal_slot, 2, true).unwrap_or(0) as usize;
                    if ordinal_index >= function_count {
                        note_once(&mut limitations, "An export ordinal is outside the export address table.");
                        continue;
                    }
                    let Some(function_rva_base) = functions.checked_add((ordinal_index as u64).saturating_mul(4)) else {
                        note_once(&mut limitations, "An export ordinal is outside the export address table.");
                        continue;
                    };
                    let Some(function_slot) = rva_to_offset(&sections, size_of_headers, function_rva_base) else {
                        note_once(&mut limitations, "An export address RVA is not mapped into the image.");
                        continue;
                    };
                    let function_rva = word(bytes, function_slot, 4, true).unwrap_or(0);
                    let Some(name_at) = rva_to_offset(&sections, size_of_headers, name_rva) else {
                        note_once(&mut limitations, "An export name RVA is not mapped into the image.");
                        continue;
                    };
                    if name_at >= bytes.len() {
                        note_once(&mut limitations, "An export name offset is outside the string table.");
                        continue;
                    }
                    note_cut_name(bytes, name_at, bytes.len(), &mut limitations);
                    let export_name = cstr(bytes, name_at, bytes.len()).0;
                    if export_name.is_empty() {
                        continue;
                    }
                    if !charge_name(export_name.len(), &mut limitations) {
                        break;
                    }
                    let forwarder = function_rva >= export_rva && function_rva < export_rva.saturating_add(export_size);
                    let library = if forwarder {
                        rva_to_offset(&sections, size_of_headers, function_rva).map(|slot| {
                            note_cut_name(bytes, slot, bytes.len(), &mut limitations);
                            format!("forwarder:{}", cstr(bytes, slot, bytes.len()).0)
                        })
                    } else {
                        None
                    };
                    if symbols.len() >= SYMBOL_BUDGET {
                        note_once(&mut limitations, "Symbol decoding stopped after the symbol budget.");
                        break;
                    }
                    symbols.push(Symbol {
                        address: image_base.saturating_add(function_rva),
                        value: export_name,
                        primary: false,
                        dynamic: true,
                        external: false,
                        kind: "unknown".into(),
                        bind: 1,
                        library,
                    });
                    let _ = base;
                }
            } else {
                note_once(&mut limitations, "The export directory is truncated.");
            }
        } else {
            note_once(&mut limitations, "The export directory RVA is not mapped into the image.");
        }
    }
    let mut import_remaining = IMPORT_BUDGET;
    if let Some((import_rva, _)) = directories.get(1).copied().filter(|(rva, _)| *rva != 0) {
        parse_pe_imports(bytes, &sections, size_of_headers, image_base, import_rva, wide, false, &mut symbols, &mut limitations, &mut import_remaining);
    }
    if let Some((delay_rva, _)) = directories.get(13).copied().filter(|(rva, _)| *rva != 0) {
        let mut at_rva = delay_rva;
        loop {
            if import_exhausted(&mut import_remaining, &mut limitations) {
                break;
            }
            let Some(at) = rva_to_offset(&sections, size_of_headers, at_rva) else {
                note_once(&mut limitations, "The delay-import directory RVA is not mapped into the image.");
                break;
            };
            if at.checked_add(32).map(|end| end > bytes.len()).unwrap_or(true) {
                note_once(&mut limitations, "The delay-import directory is truncated.");
                break;
            }
            let attributes = word(bytes, at, 4, true).unwrap_or(0);
            let mut name_rva = word(bytes, at + 4, 4, true).unwrap_or(0);
            let mut int_rva = word(bytes, at + 16, 4, true).unwrap_or(0);
            let mut iat_rva = word(bytes, at + 12, 4, true).unwrap_or(0);
            if name_rva == 0 && int_rva == 0 && iat_rva == 0 {
                break;
            }
            // Bit 0 clear: the slots are virtual addresses. Subtract the image base before resolving.
            if attributes & 1 == 0 {
                name_rva = name_rva.saturating_sub(image_base);
                int_rva = int_rva.saturating_sub(image_base);
                iat_rva = iat_rva.saturating_sub(image_base);
            }
            parse_pe_import_table(bytes, &sections, size_of_headers, image_base, name_rva, if int_rva == 0 { iat_rva } else { int_rva }, iat_rva, wide, true, &mut symbols, &mut limitations, &mut import_remaining);
            match at_rva.checked_add(32) {
                Some(next) => at_rva = next,
                None => break,
            }
        }
    }
    if let Some((reloc_rva, reloc_size)) = directories.get(5).copied().filter(|(rva, size)| *rva != 0 && *size != 0) {
        let mut consumed = 0u64;
        let mut reloc_entries = 0usize;
        while consumed + 8 <= reloc_size {
            if work_expired(&mut limitations) {
                break;
            }
            if reloc_entries >= OUTPUT_BUDGET {
                note_once(&mut limitations, "Relocation decoding stopped after the output record budget.");
                break;
            }
            let Some(at) = rva_to_offset(&sections, size_of_headers, reloc_rva + consumed) else {
                note_once(&mut limitations, "A base relocation RVA is not mapped into the image.");
                break;
            };
            let page = word(bytes, at, 4, true).unwrap_or(0);
            let block = word(bytes, at + 4, 4, true).unwrap_or(0);
            if block < 8 || consumed.saturating_add(block) > reloc_size {
                limitations.push("A base relocation block is truncated.".into());
                break;
            }
            let mut entry = 8u64;
            while entry + 2 <= block {
                let Some(slot) = rva_to_offset(&sections, size_of_headers, reloc_rva + consumed + entry) else {
                    note_once(&mut limitations, "A base relocation RVA is not mapped into the image.");
                    break;
                };
                let raw = word(bytes, slot, 2, true).unwrap_or(0) as u16;
                let kind = raw >> 12;
                let offset = (raw & 0x0fff) as u64;
                entry += 2;
                if kind == 0 {
                    continue;
                }
                if reloc_entries >= OUTPUT_BUDGET {
                    note_once(&mut limitations, "Relocation decoding stopped after the output record budget.");
                    break;
                }
                reloc_entries += 1;
                let address = image_base.saturating_add(page).saturating_add(offset);
                let width = match kind {
                    1 | 2 => Some(2),
                    3 | 4 | 5 => Some(4),
                    10 => Some(8),
                    _ => None,
                };
                relocations.push(Reloc {
                    address,
                    segment: None,
                    offset: Some(offset),
                    status: "file".into(),
                    type_code: kind as i64,
                    symbol: None,
                    values: Vec::new(),
                    original: width.and_then(|count| read_va_pe(bytes, &sections, size_of_headers, page + offset, count)),
                });
            }
            consumed += block;
        }
    }
    if optional_size == 0 {
        let mut coff_relocs = 0usize;
        for section in &sections {
            let mut at = section.reloc_pointer;
            for _ in 0..section.reloc_count {
                if coff_relocs >= OUTPUT_BUDGET {
                    note_once(&mut limitations, "Relocation decoding stopped after the output record budget.");
                    break;
                }
                if at + 10 > bytes.len() {
                    limitations.push("A COFF relocation is truncated.".into());
                    break;
                }
                let offset = word(bytes, at, 4, true).unwrap_or(0);
                let symbol_index = word(bytes, at + 4, 4, true).unwrap_or(0);
                let kind = word(bytes, at + 8, 2, true).unwrap_or(0) as i64;
                at += 10;
                coff_relocs += 1;
                relocations.push(Reloc {
                    address: image_base.saturating_add(section.virtual_address).saturating_add(offset),
                    segment: None,
                    offset: Some(offset),
                    status: "file".into(),
                    type_code: kind,
                    symbol: Some(format!("symbol-index-{symbol_index}")),
                    values: Vec::new(),
                    original: None,
                });
            }
        }
    }
    if symbol_count > 0 && symbol_pointer > 0 {
        let string_at = symbol_pointer.saturating_add(symbol_count.saturating_mul(18));
        let mut index = 0usize;
        let mut seen_symbols = 0usize;
        while index < symbol_count {
            if work_expired(&mut limitations) {
                break;
            }
            if seen_symbols >= SYMBOL_BUDGET {
                note_once(&mut limitations, "Symbol decoding stopped after the symbol budget.");
                break;
            }
            seen_symbols += 1;
            let Some(at) = index.checked_mul(18).and_then(|span| symbol_pointer.checked_add(span)) else {
                limitations.push("The COFF symbol table is truncated.".into());
                break;
            };
            if at + 18 > bytes.len() {
                limitations.push("The COFF symbol table is truncated.".into());
                break;
            }
            let aux = bytes[at + 17] as usize;
            let storage = bytes[at + 16];
            let section_number = word(bytes, at + 12, 2, true).unwrap_or(0) as i16;
            let value = word(bytes, at + 8, 4, true).unwrap_or(0);
            let symbol_name = coff_name(bytes, &bytes[at..at + 8], string_at, &mut limitations);
            index += 1 + aux;
            if symbol_name.is_empty() || section_number == -2 {
                continue;
            }
            if !charge_name(symbol_name.len(), &mut limitations) {
                break;
            }
            let external = section_number == 0;
            let address = if external {
                0
            } else if section_number > 0 {
                sections.get((section_number as usize).wrapping_sub(1)).map(|section| image_base.saturating_add(section.virtual_address).saturating_add(value)).unwrap_or(value)
            } else {
                value
            };
            if symbols.len() >= SYMBOL_BUDGET {
                note_once(&mut limitations, "Symbol decoding stopped after the symbol budget.");
                break;
            }
            symbols.push(Symbol {
                address,
                value: symbol_name,
                primary: false,
                dynamic: false,
                external,
                kind: if storage == 2 { "unknown" } else { "notype" }.into(),
                bind: if storage == 2 { 1 } else { 0 },
                library: None,
            });
        }
    }
    finish_symbols(&mut symbols);
    let observation = if optional_size == 0 {
        "coff"
    } else if wide {
        "pe32+"
    } else {
        "pe32"
    };
    let symbols_complete = !limitations.iter().any(|item| {
        item.contains("truncated")
            || item.contains("import entry budget")
            || item.contains("symbol budget")
            || item.contains("name budget")
            || item.contains("section budget")
            || item.contains("output record budget")
            || item.contains("not mapped")
            || item.contains("operation deadline")
            || item.contains("export address table")
            || item.contains("declared optional header")
            || item.contains("data directory")
            || item.contains("string table")
    });
    let symbol_coverage = if symbols_complete {
        "Symbols were read from the symbol table, export directory, and import tables.".to_string()
    } else {
        "Symbol recovery stopped before the symbol, export, or import tables were finished.".to_string()
    };
    Ok(Slice {
        name,
        format_detail: observation.into(),
        subject_architecture: subject,
        cpu_type: Some(machine as i64),
        cpu_subtype: None,
        container_offset: 0,
        size: bytes.len() as u64,
        alignment: None,
        little: true,
        bits: if wide { 64 } else { 32 },
        image_base,
        entry,
        entry_registers: Vec::new(),
        regions,
        symbols,
        relocations,
        limitations,
        symbols_complete,
        symbol_coverage,
        hidden: false,
    })
}

struct PeSection {
    name: String,
    virtual_address: u64,
    virtual_size: u64,
    raw_pointer: u64,
    raw_size: u64,
    characteristics: u64,
    reloc_pointer: usize,
    reloc_count: usize,
}

fn import_exhausted(remaining: &mut usize, limitations: &mut Vec<String>) -> bool {
    if *remaining == 0 {
        let note = "Import decoding stopped after the import entry budget.";
        if !limitations.iter().any(|item| item == note) {
            limitations.push(note.into());
        }
        return true;
    }
    false
}

fn parse_pe_imports(
    bytes: &[u8],
    sections: &[PeSection],
    headers: u64,
    image_base: u64,
    import_rva: u64,
    wide: bool,
    delay: bool,
    symbols: &mut Vec<Symbol>,
    limitations: &mut Vec<String>,
    remaining: &mut usize,
) {
    let mut at_rva = import_rva;
    loop {
        if import_exhausted(remaining, limitations) {
            break;
        }
        let Some(at) = rva_to_offset(sections, headers, at_rva) else {
            note_once(limitations, "The import directory RVA is not mapped into the image.");
            break;
        };
        if at.checked_add(20).map(|end| end > bytes.len()).unwrap_or(true) {
            note_once(limitations, "The import directory is truncated.");
            break;
        }
        let original = word(bytes, at, 4, true).unwrap_or(0);
        let name_rva = word(bytes, at + 12, 4, true).unwrap_or(0);
        let first = word(bytes, at + 16, 4, true).unwrap_or(0);
        if original == 0 && name_rva == 0 && first == 0 {
            break;
        }
        parse_pe_import_table(bytes, sections, headers, image_base, name_rva, if original == 0 { first } else { original }, first, wide, delay, symbols, limitations, remaining);
        match at_rva.checked_add(20) {
            Some(next) => at_rva = next,
            None => break,
        }
    }
}

fn parse_pe_import_table(
    bytes: &[u8],
    sections: &[PeSection],
    headers: u64,
    image_base: u64,
    name_rva: u64,
    lookup_rva: u64,
    iat_rva: u64,
    wide: bool,
    delay: bool,
    symbols: &mut Vec<Symbol>,
    limitations: &mut Vec<String>,
    remaining: &mut usize,
) {
    let library = rva_to_offset(sections, headers, name_rva).and_then(|at| {
        note_cut_name(bytes, at, bytes.len(), limitations);
        let name = cstr(bytes, at, bytes.len()).0;
        (!name.is_empty()).then_some(name)
    });
    let step = if wide { 8u64 } else { 4 };
    let ordinal_bit = if wide { 1u64 << 63 } else { 1u64 << 31 };
    for index in 0..100_000u64 {
        if import_exhausted(remaining, limitations) {
            break;
        }
        let Some(slot) = rva_to_offset(sections, headers, lookup_rva.saturating_add(index.saturating_mul(step))) else {
            note_once(limitations, "An import lookup RVA is not mapped into the image.");
            break;
        };
        let raw = word(bytes, slot, step as usize, true).unwrap_or(0);
        if raw == 0 {
            break;
        }
        *remaining = remaining.saturating_sub(1);
        let import_name = if raw & ordinal_bit != 0 {
            format!("#{}", raw & 0xffff)
        } else if let Some(name_at) = rva_to_offset(sections, headers, (raw & 0xffff_ffff) + 2) {
            if name_at >= bytes.len() {
                note_once(limitations, "An import name offset is outside the string table.");
                String::new()
            } else {
                note_cut_name(bytes, name_at, bytes.len(), limitations);
                let (value, valid) = cstr(bytes, name_at, bytes.len());
                if !valid {
                    limitations.push(format!("An import name is not UTF-8 and is shown as {value}."));
                }
                value
            }
        } else {
            note_once(limitations, "An import name RVA is not mapped into the image.");
            let name_rva = raw & 0xffff_ffff;
            match rva_to_offset(sections, headers, name_rva).filter(|at| at.saturating_add(2) <= bytes.len()) {
                Some(hint_at) => {
                    let hint = u16::from_le_bytes([bytes[hint_at], bytes[hint_at + 1]]);
                    format!("hint {hint} name unknown")
                }
                None => "name unknown".into(),
            }
        };
        if import_name.is_empty() {
            continue;
        }
        if symbols.len() >= SYMBOL_BUDGET {
            note_once(limitations, "Symbol decoding stopped after the symbol budget.");
            break;
        }
        if let Some(item) = &library {
            if !charge_name(item.len(), limitations) {
                break;
            }
        }
        if !charge_name(import_name.len(), limitations) {
            break;
        }
        symbols.push(Symbol {
            address: image_base.saturating_add(iat_rva.saturating_add(index.saturating_mul(step))),
            value: import_name,
            primary: false,
            dynamic: true,
            external: true,
            kind: "unknown".into(),
            bind: 1,
            library: library.clone().map(|name| if delay { format!("delay:{name}") } else { name }),
        });
    }
}

fn parse_fat(bytes: &[u8]) -> Result<Option<Image>, String> {
    let (little, wide) = match word(bytes, 0, 4, false) {
        Some(0xcafebabe) => (false, false),
        Some(0xbebafeca) => (true, false),
        Some(0xcafebabf) => (false, true),
        Some(0xbfbafeca) => (true, true),
        _ => return Ok(None),
    };
    let count = word(bytes, 4, 4, little).unwrap_or(0) as usize;
    if count == 0 || count > 64 {
        return Ok(None);
    }
    let stride = if wide { 32 } else { 20 };
    let mut slices = Vec::new();
    let mut limitations = Vec::new();
    for index in 0..count {
        let at = 8 + index * stride;
        if at + stride > bytes.len() {
            limitations.push(format!("Architecture slice {index} was not parsed because its header is truncated."));
            break;
        }
        let cpu = sign32(word(bytes, at, 4, little).unwrap_or(0));
        let sub = sign32(word(bytes, at + 4, 4, little).unwrap_or(0));
        let (offset, size, align) = if wide {
            (
                word(bytes, at + 8, 8, little).unwrap_or(0),
                word(bytes, at + 16, 8, little).unwrap_or(0),
                word(bytes, at + 24, 4, little).unwrap_or(0),
            )
        } else {
            (
                word(bytes, at + 8, 4, little).unwrap_or(0),
                word(bytes, at + 12, 4, little).unwrap_or(0),
                word(bytes, at + 16, 4, little).unwrap_or(0),
            )
        };
        let end = match offset.checked_add(size) {
            Some(end) if end <= bytes.len() as u64 && size > 0 => end,
            _ => {
                limitations.push(format!("Architecture slice {index} was not parsed because its range is outside the file."));
                continue;
            }
        };
        let slice_bytes = &bytes[offset as usize..end as usize];
        let Some((slice_little, slice_wide)) = macho_magic(slice_bytes) else {
            limitations.push(format!("Architecture slice {index} was not parsed because it is not a Mach-O image."));
            continue;
        };
        match parse_macho(slice_bytes, offset, slice_little, slice_wide) {
            Ok(mut slice) => {
                let header_cpu = sign32(word(slice_bytes, 4, 4, slice_little).unwrap_or(0));
                let header_sub = sign32(word(slice_bytes, 8, 4, slice_little).unwrap_or(0));
                if header_cpu != cpu || (header_sub & 0x00ff_ffff) != (sub & 0x00ff_ffff) {
                    limitations.push(format!(
                        "Architecture slice {index} CPU type or subtype disagrees with its Mach-O header."
                    ));
                }
                slice.container_offset = offset;
                slice.size = size;
                slice.cpu_type = Some(cpu as i64);
                slice.cpu_subtype = Some((sub & 0x00ff_ffff) as i64);
                slice.alignment = if align < 63 { Some(1u64 << align) } else { None };
                let (label, subject) = macho_arch(cpu, sub);
                slice.name = label;
                slice.subject_architecture = subject;
                slices.push(slice);
            }
            Err(error) => limitations.push(format!("Architecture slice {index} was not parsed: {error}")),
        }
    }
    if slices.is_empty() {
        return Ok(None);
    }
    Ok(Some(Image {
        format: "mach-o-universal",
        observation_format: "mach-o-universal".into(),
        sha256: String::new(),
        slices,
        limitations,
        interpreter: None,
        needed: Vec::new(),
    }))
}

fn parse_macho(bytes: &[u8], origin: u64, little: bool, wide: bool) -> Result<Slice, String> {
    let header = if wide { 32 } else { 28 };
    if bytes.len() < header {
        return Err("Mach-O header is truncated".into());
    }
    let cputype = sign32(word(bytes, 4, 4, little).unwrap_or(0));
    let subtype = sign32(word(bytes, 8, 4, little).unwrap_or(0));
    let (name, subject) = macho_arch(cputype, subtype);
    let ncmds = word(bytes, 16, 4, little).unwrap_or(0) as usize;
    let sizeofcmds = word(bytes, 20, 4, little).unwrap_or(0) as usize;
    let command_end = header.saturating_add(sizeofcmds);
    if command_end > bytes.len() {
        return Err("Mach-O load commands extend past the slice".into());
    }
    let mut limitations = Vec::new();
    let mut regions = Vec::new();
    let mut section_ranges = Vec::new();
    let mut commands = Vec::new();
    let mut cursor = header;
    for _ in 0..ncmds {
        if work_expired(&mut limitations) {
            break;
        }
        if cursor.checked_add(8).map(|end| end > command_end).unwrap_or(true) {
            limitations.push("A Mach-O load command is truncated.".into());
            break;
        }
        let cmd = word(bytes, cursor, 4, little).unwrap_or(0) as u32;
        let size = word(bytes, cursor + 4, 4, little).unwrap_or(0) as usize;
        let Some(command_stop) = cursor.checked_add(size) else {
            limitations.push("A Mach-O load command size is outside the command area.".into());
            break;
        };
        if size < 8 || command_stop > command_end {
            limitations.push("A Mach-O load command size is outside the command area.".into());
            break;
        }
        let base = cmd & 0x7fff_ffff;
        if base == 0x1 || base == 0x19 {
            let segment_wide = base == 0x19;
            let need = if segment_wide { 72 } else { 56 };
            if size < need {
                limitations.push("A Mach-O segment command is shorter than the segment layout.".into());
            } else if region_budget_hit(output_region_count(&regions), &mut limitations) {
            } else {
                let segment_name = fixed_name(&bytes[cursor + 8..cursor + 24]);
                let (vmaddr, vmsize, fileoff, filesize, initprot, nsects) = if segment_wide {
                    (
                        word(bytes, cursor + 24, 8, little).unwrap_or(0),
                        word(bytes, cursor + 32, 8, little).unwrap_or(0),
                        word(bytes, cursor + 40, 8, little).unwrap_or(0),
                        word(bytes, cursor + 48, 8, little).unwrap_or(0),
                        word(bytes, cursor + 60, 4, little).unwrap_or(0),
                        word(bytes, cursor + 64, 4, little).unwrap_or(0) as usize,
                    )
                } else {
                    (
                        word(bytes, cursor + 24, 4, little).unwrap_or(0),
                        word(bytes, cursor + 28, 4, little).unwrap_or(0),
                        word(bytes, cursor + 32, 4, little).unwrap_or(0),
                        word(bytes, cursor + 36, 4, little).unwrap_or(0),
                        word(bytes, cursor + 44, 4, little).unwrap_or(0),
                        word(bytes, cursor + 48, 4, little).unwrap_or(0) as usize,
                    )
                };
                let section_size = if segment_wide { 80 } else { 68 };
                let mut sections = Vec::new();
                let Some(mut section_at) = cursor.checked_add(need) else {
                    limitations.push(format!("Segment {segment_name} section table is truncated."));
                    commands.push((cmd, cursor, size));
                    cursor = command_stop;
                    continue;
                };
                for section_index in 0..nsects {
                    if work_expired(&mut limitations) {
                        break;
                    }
                    if section_budget_hit(sections.len(), &mut limitations) {
                        break;
                    }
                    if region_budget_hit(output_region_count(&regions) + 1 + sections.len(), &mut limitations) {
                        break;
                    }
                    let Some(section_end) = section_at.checked_add(section_size) else {
                        limitations.push(format!("Segment {segment_name} section table is truncated."));
                        break;
                    };
                    if section_end > command_stop {
                        limitations.push(format!("Segment {segment_name} section table is truncated."));
                        break;
                    }
                    let section_name = fixed_name(&bytes[section_at..section_at + 16]);
                    let addr = word(bytes, section_at + 32, if segment_wide { 8 } else { 4 }, little).unwrap_or(0);
                    let section_memory = word(bytes, section_at + 32 + if segment_wide { 8 } else { 4 }, if segment_wide { 8 } else { 4 }, little).unwrap_or(0);
                    let offset = word(bytes, section_at + 32 + if segment_wide { 16 } else { 8 }, 4, little).unwrap_or(0);
                    let flags = word(bytes, section_at + if segment_wide { 64 } else { 56 }, 4, little).unwrap_or(0);
                    let reloff = word(bytes, section_at + 32 + if segment_wide { 24 } else { 16 }, 4, little).unwrap_or(0) as usize;
                    let nreloc = word(bytes, section_at + 36 + if segment_wide { 24 } else { 16 }, 4, little).unwrap_or(0) as usize;
                    let section_label = if section_name.is_empty() {
                        format!("section-{section_index}")
                    } else {
                        section_name
                    };
                    // Types 1, 12, and 18 are zero-fill: they occupy memory and have no file bytes.
                    let zerofill = matches!(flags & 0xff, 1 | 0xc | 0x12);
                    let file_size = if zerofill {
                        0
                    } else {
                        match usize::try_from(offset) {
                            Ok(start) if start < bytes.len() => {
                                let available = (bytes.len() - start) as u64;
                                if available < section_memory {
                                    limitations.push(format!(
                                        "Section {section_label} is shorter on disk than its declared size."
                                    ));
                                }
                                section_memory.min(available)
                            }
                            _ => {
                                if section_memory > 0 {
                                    limitations.push(format!(
                                        "Section {section_label} is shorter on disk than its declared size."
                                    ));
                                }
                                0
                            }
                        }
                    };
                    sections.push(Region {
                        name: section_label,
                        start: addr,
                        memory_size: section_memory,
                        file_offset: origin.saturating_add(offset),
                        file_size,
                        readable: initprot & 1 != 0,
                        writable: initprot & 2 != 0,
                        executable: initprot & 4 != 0 || flags & 0x8000_0000 != 0,
                        mapped: true,
                        sections: Vec::new(),
                    });
                    section_ranges.push((reloff, nreloc, addr));
                    section_at = section_at.saturating_add(section_size);
                }
                let available = match usize::try_from(fileoff) {
                    Ok(start) if start <= bytes.len() => filesize.min((bytes.len() - start) as u64),
                    _ => 0,
                };
                if filesize > available {
                    let label = if segment_name.is_empty() {
                        format!("segment-{}", regions.len())
                    } else {
                        segment_name.clone()
                    };
                    limitations.push(format!("Segment {label} is shorter on disk than its file size."));
                }
                regions.push(Region {
                    name: if segment_name.is_empty() { format!("segment-{}", regions.len()) } else { segment_name },
                    start: vmaddr,
                    memory_size: vmsize,
                    file_offset: origin.saturating_add(fileoff),
                    file_size: available,
                    readable: initprot & 1 != 0,
                    writable: initprot & 2 != 0,
                    executable: initprot & 4 != 0,
                    mapped: true,
                    sections,
                });
            }
        }
        commands.push((cmd, cursor, size));
        cursor = command_stop;
    }
    let mut symbols = Vec::new();
    let mut symbol_names = Vec::new();
    let mut relocations = Vec::new();
    let mut entry = None;
    let mut entry_registers = Vec::new();
    let mut dylibs = Vec::new();
    let pointer = if wide { 8 } else { 4 };
    for &(cmd, at, size) in &commands {
        let base = cmd & 0x7fff_ffff;
        if base == 0x2 {
            if size < 24 {
                limitations.push("A Mach-O symbol table command is shorter than the symbol table layout.".into());
            } else {
            let symoff = word(bytes, at + 8, 4, little).unwrap_or(0) as usize;
            let nsyms = word(bytes, at + 12, 4, little).unwrap_or(0) as usize;
            let stroff = word(bytes, at + 16, 4, little).unwrap_or(0) as usize;
            let strsize = word(bytes, at + 20, 4, little).unwrap_or(0) as usize;
            let strings: &[u8] = if strsize == 0 {
                b""
            } else {
                match exact_bytes(bytes, stroff, strsize) {
                    Some(table) => table,
                    None => {
                        limitations.push("The symbol string table does not fit in the file.".into());
                        b""
                    }
                }
            };
            let step = if wide { 16 } else { 12 };
            let symbol_cap = nsyms.min(SYMBOL_BUDGET);
            if nsyms > symbol_cap {
                note_once(&mut limitations, "Symbol decoding stopped after the symbol budget.");
            }
            for index in 0..symbol_cap {
                if symbols.len() >= SYMBOL_BUDGET {
                    note_once(&mut limitations, "Symbol decoding stopped after the symbol budget.");
                    break;
                }
                if work_expired(&mut limitations) {
                    break;
                }
                let slot = match index.checked_mul(step).and_then(|span| symoff.checked_add(span)) {
                    Some(slot) if slot.checked_add(step).is_some_and(|end| end <= bytes.len()) => slot,
                    _ => {
                        limitations.push("The symbol table is truncated.".into());
                        break;
                    }
                };
                let name_off = word(bytes, slot, 4, little).unwrap_or(0) as usize;
                let n_type = bytes[slot + 4];
                let n_sect = bytes[slot + 5];
                let n_value = word(bytes, slot + 8, pointer, little).unwrap_or(0);
                let (symbol_name, _, in_table) = recover_symbol_name(strings, name_off, &mut limitations);
                if !charge_name(symbol_name.len(), &mut limitations) {
                    break;
                }
                symbol_names.push(symbol_name.clone());
                if !in_table {
                    continue;
                }
                if n_type & 0xe0 == 0xe0 || symbol_name.is_empty() {
                    continue;
                }
                if !charge_name(symbol_name.len(), &mut limitations) {
                    break;
                }
                let kind_bits = n_type & 0x0e;
                let external = kind_bits == 0 || kind_bits == 0xc;
                let address = if external { 0 } else { n_value };
                let executable = n_sect > 0 && section_ranges.get(n_sect as usize - 1).is_some();
                let kind = if kind_bits == 0 && n_value != 0 {
                    "common"
                } else if executable && (n_type & 0x0e) == 0x0e {
                    "function"
                } else if kind_bits == 0x0e {
                    "object"
                } else if kind_bits == 0x2 {
                    "notype"
                } else {
                    "unknown"
                };
                symbols.push(Symbol {
                    address,
                    value: symbol_name,
                    primary: false,
                    dynamic: external,
                    external,
                    kind: kind.into(),
                    bind: if n_type & 1 != 0 { 1 } else { 0 },
                    library: None,
                });
            }
            }
        }
        if base == 0xc || base == 0x18 || base == 0x1f || base == 0x20 || base == 0x23 {
            let name_off = word(bytes, at + 8, 4, little).unwrap_or(0) as usize;
            if let Some(start) = at.checked_add(name_off).filter(|start| *start < bytes.len()) {
                let stop = at.saturating_add(size).min(bytes.len());
                if dylibs.len() >= SYMBOL_BUDGET {
                    note_once(&mut limitations, "Symbol decoding stopped after the symbol budget.");
                } else {
                    let library = cstr(bytes, start, stop).0;
                    if charge_name(library.len(), &mut limitations) {
                        dylibs.push(library);
                    }
                }
            }
        }
        if cmd == 0x8000_0028 && size >= 16 {
            let entryoff = word(bytes, at + 8, 8, little).unwrap_or(0);
            entry = macho_file_to_va(&regions, origin, entryoff);
        }
        if base == 0x5 && size >= 16 {
            let flavor = word(bytes, at + 8, 4, little).unwrap_or(0);
            let state = at + 16;
            let (register, value) = if wide && flavor == 4 && state + 136 <= bytes.len() {
                ("rip", word(bytes, state + 128, 8, little))
            } else if wide && flavor == 6 && state + 264 <= bytes.len() {
                ("pc", word(bytes, state + 256, 8, little))
            } else if !wide && flavor == 1 && cputype == 7 && state + 44 <= bytes.len() {
                ("eip", word(bytes, state + 40, 4, little))
            } else if !wide && flavor == 1 && state + 64 <= bytes.len() {
                ("pc", word(bytes, state + 60, 4, little))
            } else {
                ("", None)
            };
            if let Some(value) = value {
                entry = Some(value);
                if !register.is_empty() {
                    entry_registers.push((register.into(), value));
                }
            } else {
                limitations.push(format!("Thread state flavor {flavor} was not decoded."));
            }
        }
    }
    let mut output_remaining = OUTPUT_BUDGET.saturating_sub(symbols.len().min(OUTPUT_BUDGET));
    for &(reloff, nreloc, section_addr) in &section_ranges {
        decode_mach_relocs(bytes, little, wide, reloff, nreloc, Some(section_addr), &symbol_names, &mut relocations, &mut limitations, &mut output_remaining);
    }
    for &(cmd, at, size) in &commands {
        if (cmd & 0x7fff_ffff) == 0xb && size >= 80 {
            let extreloff = word(bytes, at + 48, 4, little).unwrap_or(0) as usize;
            let nextrel = word(bytes, at + 52, 4, little).unwrap_or(0) as usize;
            let locreloff = word(bytes, at + 56, 4, little).unwrap_or(0) as usize;
            let nlocrel = word(bytes, at + 60, 4, little).unwrap_or(0) as usize;
            decode_mach_relocs(bytes, little, wide, extreloff, nextrel, None, &symbol_names, &mut relocations, &mut limitations, &mut output_remaining);
            decode_mach_relocs(bytes, little, wide, locreloff, nlocrel, None, &symbol_names, &mut relocations, &mut limitations, &mut output_remaining);
        }
        if (cmd & 0x7fff_ffff) == 0x22 && size >= 48 {
            let rebase_off = word(bytes, at + 8, 4, little).unwrap_or(0) as usize;
            let rebase_size = word(bytes, at + 12, 4, little).unwrap_or(0) as usize;
            let bind_off = word(bytes, at + 16, 4, little).unwrap_or(0) as usize;
            let bind_size = word(bytes, at + 20, 4, little).unwrap_or(0) as usize;
            let weak_off = word(bytes, at + 24, 4, little).unwrap_or(0) as usize;
            let weak_size = word(bytes, at + 28, 4, little).unwrap_or(0) as usize;
            let lazy_off = word(bytes, at + 32, 4, little).unwrap_or(0) as usize;
            let lazy_size = word(bytes, at + 36, 4, little).unwrap_or(0) as usize;
            let export_off = word(bytes, at + 40, 4, little).unwrap_or(0) as usize;
            let export_size = word(bytes, at + 44, 4, little).unwrap_or(0) as usize;
            walk_rebase(bytes, rebase_off, rebase_size, &regions, pointer, &mut relocations, &mut limitations, &mut output_remaining);
            walk_bind(bytes, bind_off, bind_size, &regions, &dylibs, pointer, origin, false, &mut symbols, &mut relocations, &mut limitations, &mut output_remaining);
            walk_bind(bytes, weak_off, weak_size, &regions, &dylibs, pointer, origin, false, &mut symbols, &mut relocations, &mut limitations, &mut output_remaining);
            walk_bind(bytes, lazy_off, lazy_size, &regions, &dylibs, pointer, origin, true, &mut symbols, &mut relocations, &mut limitations, &mut output_remaining);
            walk_export_trie(bytes, export_off, export_size, &regions, origin, &mut symbols, &mut limitations, &mut output_remaining);
        } else if (cmd & 0x7fff_ffff) == 0x22 {
            limitations.push("Bind information was not decoded because the command is shorter than its layout.".into());
        }
        if cmd == 0x8000_0033 && size >= 16 {
            let off = word(bytes, at + 8, 4, little).unwrap_or(0) as usize;
            let size = word(bytes, at + 12, 4, little).unwrap_or(0) as usize;
            walk_export_trie(bytes, off, size, &regions, origin, &mut symbols, &mut limitations, &mut output_remaining);
        } else if cmd == 0x8000_0033 {
            limitations.push("The export trie command is shorter than its layout.".into());
        }
        if cmd == 0x8000_0034 && size >= 16 {
            let off = word(bytes, at + 8, 4, little).unwrap_or(0) as usize;
            let size = word(bytes, at + 12, 4, little).unwrap_or(0) as usize;
            walk_chains(bytes, off, size, little, &regions, origin, &mut symbols, &mut relocations, &mut limitations, &mut output_remaining);
        } else if cmd == 0x8000_0034 {
            limitations.push("A chained fixup command is shorter than its layout.".into());
        }
    }
    finish_symbols(&mut symbols);
    let symbols_complete = !limitations.iter().any(|item| {
        let item = item.to_ascii_lowercase();
        item.contains("output record budget")
            || item.contains("symbol table is truncated")
            || item.contains("symbol table command is shorter")
            || item.contains("string table")
            || item.contains("export trie")
            || item.contains("symbol budget")
            || item.contains("name budget")
            || item.contains("chained")
            || item.contains("bind information was not decoded")
            || item.contains("rebase information was not decoded")
            || item.contains("load command is truncated")
            || item.contains("load command size is outside")
            || item.contains("outside the slice")
            || item.contains("not mapped")
            || item.contains("operation deadline")
            || item.contains("bind symbol name has no terminator")
            || item.contains("file-backed region")
    });
    let symbol_coverage = if symbols_complete {
        "Symbols were read from the symbol table, bind opcodes, and export trie.".to_string()
    } else {
        "Symbol recovery stopped before the symbol table, bind opcodes, or export trie were finished.".to_string()
    };
    let image_base = regions.iter().map(|region| region.start).min().unwrap_or(0);
    Ok(Slice {
        name,
        format_detail: "mach-o".into(),
        subject_architecture: subject,
        cpu_type: Some(cputype as i64),
        cpu_subtype: Some((subtype & 0x00ff_ffff) as i64),
        container_offset: origin,
        size: bytes.len() as u64,
        alignment: None,
        little,
        bits: if wide { 64 } else { 32 },
        image_base,
        entry,
        entry_registers,
        regions,
        symbols,
        relocations,
        limitations,
        symbols_complete,
        symbol_coverage,
        hidden: false,
    })
}

fn take_output(remaining: &mut usize, limitations: &mut Vec<String>) -> bool {
    if *remaining == 0 {
        let note = "Relocation and symbol decoding stopped after the output record budget.";
        if !limitations.iter().any(|item| item == note) {
            limitations.push(note.into());
        }
        return false;
    }
    *remaining -= 1;
    true
}

fn decode_mach_relocs(
    bytes: &[u8],
    little: bool,
    wide: bool,
    reloff: usize,
    count: usize,
    section_addr: Option<u64>,
    names: &[String],
    relocations: &mut Vec<Reloc>,
    limitations: &mut Vec<String>,
    remaining: &mut usize,
) {
    if count == 0 || reloff == 0 {
        return;
    }
    for index in 0..count {
        let at = match reloff.checked_add(index * 8) {
            Some(at) if at + 8 <= bytes.len() => at,
            _ => {
                limitations.push("A Mach-O relocation is truncated.".into());
                break;
            }
        };
        let first = word(bytes, at, 4, little).unwrap_or(0) as u32;
        let second = word(bytes, at + 4, 4, little).unwrap_or(0) as u32;
        let scattered = !wide && first & 0x8000_0000 != 0;
        let (address_offset, type_code, symbol, length) = if scattered {
            (
                (first & 0x00ff_ffff) as u64,
                ((first >> 24) & 0xf) as i64,
                None,
                1usize << ((first >> 28) & 3),
            )
        } else {
            let symbolnum = (second & 0x00ff_ffff) as usize;
            let extern_bit = (second >> 27) & 1 == 1;
            (
                first as i32 as u64,
                ((second >> 28) & 0xf) as i64,
                if extern_bit { names.get(symbolnum).cloned() } else { None },
                1usize << ((second >> 25) & 3),
            )
        };
        let address = section_addr.map(|base| base.saturating_add(address_offset)).unwrap_or(address_offset);
        if !take_output(remaining, limitations) {
            return;
        }
        relocations.push(Reloc {
            address,
            segment: None,
            offset: if address_offset <= u16::MAX as u64 { Some(address_offset) } else { None },
            status: "file".into(),
            type_code,
            symbol,
            values: Vec::new(),
            original: None,
        });
        let _ = length;
    }
}

fn walk_rebase(
    bytes: &[u8],
    offset: usize,
    size: usize,
    regions: &[Region],
    pointer: usize,
    relocations: &mut Vec<Reloc>,
    limitations: &mut Vec<String>,
    remaining: &mut usize,
) {
    if size == 0 {
        return;
    }
    let Some(data) = exact_bytes(bytes, offset, size) else {
        limitations.push("The rebase opcode stream is outside the slice.".into());
        return;
    };
    let mut index = 0usize;
    let mut segment = 0usize;
    let mut segment_offset = 0u64;
    let mut kind = 1i64;
    while index < data.len() {
        if work_expired(limitations) {
            return;
        }
        let opcode = data[index] & 0xf0;
        let imm = data[index] & 0x0f;
        index += 1;
        match opcode {
            0x00 => break,
            0x10 => kind = imm as i64,
            0x20 => {
                segment = imm as usize;
                segment_offset = match uleb_checked(data, &mut index, limitations, "Rebase information was not decoded because an integer was malformed.") {
                    Some(value) => value,
                    None => return,
                };
            }
            0x30 => {
                segment_offset = segment_offset.saturating_add(match uleb_checked(data, &mut index, limitations, "Rebase information was not decoded because an integer was malformed.") {
                    Some(value) => value,
                    None => return,
                });
            }
            0x40 => segment_offset = segment_offset.saturating_add(imm as u64 * pointer as u64),
            0x50 | 0x60 | 0x70 | 0x80 => {
                let (times, skip) = if opcode == 0x50 {
                    (imm as u64, 0)
                } else if opcode == 0x60 || opcode == 0x70 {
                    (match uleb_checked(data, &mut index, limitations, "Rebase information was not decoded because an integer was malformed.") {
                        Some(value) => value,
                        None => return,
                    }, 0)
                } else {
                    let times = match uleb_checked(data, &mut index, limitations, "Rebase information was not decoded because an integer was malformed.") {
                        Some(value) => value,
                        None => return,
                    };
                    let skip = match uleb_checked(data, &mut index, limitations, "Rebase information was not decoded because an integer was malformed.") {
                        Some(value) => value,
                        None => return,
                    };
                    (times, skip)
                };
                let capped = times.min(1_000_000);
                for _ in 0..capped {
                    if work_expired(limitations) || !take_output(remaining, limitations) {
                        return;
                    }
                    if let Some(region) = regions.get(segment) {
                        relocations.push(Reloc {
                            address: region.start.saturating_add(segment_offset),
                            segment: Some(segment as u64),
                            offset: None,
                            status: "file".into(),
                            type_code: kind,
                            symbol: None,
                            values: Vec::new(),
                            original: None,
                        });
                    }
                    segment_offset = segment_offset.saturating_add(pointer as u64);
                    if opcode == 0x70 {
                        segment_offset = segment_offset.saturating_add(match uleb_checked(data, &mut index, limitations, "Rebase information was not decoded because an integer was malformed.") {
                            Some(value) => value,
                            None => return,
                        });
                    }
                    segment_offset = segment_offset.saturating_add(skip);
                }
            }
            _ => {
                limitations.push(format!("Rebase opcode {opcode:#x} was not decoded."));
                break;
            }
        }
    }
}

fn walk_bind(
    bytes: &[u8],
    offset: usize,
    size: usize,
    regions: &[Region],
    dylibs: &[String],
    pointer: usize,
    _origin: u64,
    lazy: bool,
    symbols: &mut Vec<Symbol>,
    relocations: &mut Vec<Reloc>,
    limitations: &mut Vec<String>,
    remaining: &mut usize,
) {
    if size == 0 {
        return;
    }
    let Some(data) = exact_bytes(bytes, offset, size) else {
        limitations.push("The bind opcode stream is outside the slice.".into());
        return;
    };
    let mut index = 0usize;
    let mut segment = 0usize;
    let mut segment_offset = 0u64;
    let mut symbol_name = String::new();
    let mut library = None;
    let mut addend = 0i64;
    let mut ordinal = 0i64;
    while index < data.len() {
        if work_expired(limitations) {
            return;
        }
        let opcode = data[index] & 0xf0;
        let imm = data[index] & 0x0f;
        index += 1;
        match opcode {
            // Opcode 0 ends a normal or weak bind stream. A lazy bind stream uses it to separate entries.
            0x00 => {
                if !lazy {
                    break;
                }
            }
            0x10 => ordinal = imm as i64,
            0x20 => {
                ordinal = match uleb_checked(data, &mut index, limitations, "Bind information was not decoded because an integer was malformed.") {
                    Some(value) => value as i64,
                    None => return,
                }
            }
            0x30 => {
                let mut special = imm as i8;
                if special == 0 {
                    ordinal = 0;
                } else {
                    special |= !0x0f;
                    ordinal = special as i64;
                }
            }
            0x40 => {
                let name_at = index;
                let (name, _) = cstr(data, name_at, data.len());
                let name_end = bind_name_end(data, name_at);
                let terminated = name_end > name_at && data[name_end - 1] == 0;
                symbol_name = name;
                index = name_end;
                if !terminated {
                    note_once(limitations, "A bind symbol name has no terminator.");
                }
            }
            0x50 => {}
            0x60 => {
                addend = match sleb_checked(data, &mut index, limitations, "Bind information was not decoded because an integer was malformed.") {
                    Some(value) => value,
                    None => return,
                }
            }
            0x70 => {
                segment = imm as usize;
                segment_offset = match uleb_checked(data, &mut index, limitations, "Bind information was not decoded because an integer was malformed.") {
                    Some(value) => value,
                    None => return,
                };
            }
            0x80 => {
                segment_offset = segment_offset.saturating_add(match uleb_checked(data, &mut index, limitations, "Bind information was not decoded because an integer was malformed.") {
                    Some(value) => value,
                    None => return,
                });
            }
            0xd0 => {
                limitations.push("Threaded bind opcodes are not expanded.".into());
                break;
            }
            0x90 | 0xa0 | 0xb0 | 0xc0 => {
                let times = if opcode == 0xc0 {
                    match uleb_checked(data, &mut index, limitations, "Bind information was not decoded because an integer was malformed.") {
                        Some(value) => value,
                        None => return,
                    }
                } else {
                    1
                };
                let skip = if opcode == 0xc0 {
                    match uleb_checked(data, &mut index, limitations, "Bind information was not decoded because an integer was malformed.") {
                        Some(value) => value,
                        None => return,
                    }
                } else {
                    0
                };
                let capped = times.max(1).min(1_000_000);
                for _ in 0..capped {
                    if work_expired(limitations) {
                        return;
                    }
                    library = if ordinal > 0 {
                        dylibs.get((ordinal as usize).wrapping_sub(1)).cloned()
                    } else {
                        None
                    };
                    let address = regions.get(segment).map(|region| region.start.saturating_add(segment_offset)).unwrap_or(segment_offset);
                    if !symbol_name.is_empty() {
                        if !take_output(remaining, limitations) {
                            return;
                        }
                        if !charge_name(symbol_name.len(), limitations) {
                            return;
                        }
                        if let Some(item) = &library {
                            if !charge_name(item.len(), limitations) {
                                return;
                            }
                        }
                        symbols.push(Symbol {
                            address,
                            value: symbol_name.clone(),
                            primary: false,
                            dynamic: true,
                            external: true,
                            kind: "unknown".into(),
                            bind: 1,
                            library: library.clone(),
                        });
                        if !take_output(remaining, limitations) {
                            return;
                        }
                        if !charge_name(symbol_name.len(), limitations) {
                            return;
                        }
                        relocations.push(Reloc {
                            address,
                            segment: Some(segment as u64),
                            offset: None,
                            status: "file".into(),
                            type_code: 0,
                            symbol: Some(symbol_name.clone()),
                            values: safe_i64(addend).into_iter().collect(),
                            original: None,
                        });
                    }
                    let advance = match opcode {
                        0xa0 => match uleb_checked(data, &mut index, limitations, "Bind information was not decoded because an integer was malformed.") {
                            Some(value) => value,
                            None => return,
                        },
                        0xb0 => imm as u64 * pointer as u64,
                        _ => 0,
                    };
                    segment_offset = segment_offset.saturating_add(pointer as u64).saturating_add(advance).saturating_add(skip);
                }
            }
            _ => {
                limitations.push(format!("Bind opcode {opcode:#x} was not decoded."));
                break;
            }
        }
        let _ = library;
    }
}

fn bind_name_end(data: &[u8], start: usize) -> usize {
    bind_name_end_within(data, start, data.len())
}

fn bind_name_end_within(data: &[u8], start: usize, end: usize) -> usize {
    let mut index = start;
    let stop = end.min(data.len());
    while index < stop && data[index] != 0 {
        index += 1;
    }
    if index < stop && data[index] == 0 {
        index + 1
    } else {
        index
    }
}

fn uleb_bounded(bytes: &[u8], index: &mut usize, end: usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    let stop = end.min(bytes.len());
    loop {
        if *index >= stop || shift > 63 {
            return None;
        }
        let byte = bytes[*index];
        *index += 1;
        let bits = u64::from(byte & 0x7f);
        if shift == 63 && bits > 1 {
            return None;
        }
        value |= bits << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
    }
}

fn walk_export_trie(
    bytes: &[u8],
    offset: usize,
    size: usize,
    regions: &[Region],
    _origin: u64,
    symbols: &mut Vec<Symbol>,
    limitations: &mut Vec<String>,
    remaining: &mut usize,
) {
    if size == 0 {
        return;
    }
    let Some(data) = exact_bytes(bytes, offset, size) else {
        limitations.push("The export trie is outside the slice.".into());
        return;
    };
    let mut stack = vec![(0usize, String::new())];
    let mut seen = BTreeMap::new();
    while let Some((node, prefix)) = stack.pop() {
        if seen.insert(node, ()).is_some() {
            continue;
        }
        if work_expired(limitations) {
            return;
        }
        if node >= data.len() {
            limitations.push("An export trie node is outside the trie.".into());
            break;
        }
        if seen.len() > OUTPUT_BUDGET {
            limitations.push("The export trie walk stopped after the output record budget.".into());
            break;
        }
        let mut index = node;
        let Some(terminal) = uleb(data, &mut index) else {
            limitations.push("The export trie node is truncated.".into());
            break;
        };
        if terminal > 0 {
            let Some(terminal_len) = usize::try_from(terminal).ok() else {
                limitations.push("An export trie terminal size does not fit this address width.".into());
                break;
            };
            let Some(terminal_end) = index.checked_add(terminal_len) else {
                limitations.push("An export trie terminal size overflows.".into());
                break;
            };
            if terminal_end > data.len() {
                limitations.push("An export trie terminal extends outside the trie.".into());
                break;
            }
            let mut cursor = index;
            let Some(flags) = uleb_bounded(data, &mut cursor, terminal_end) else {
                limitations.push("An export trie terminal is truncated.".into());
                break;
            };
            let mut resolver_offset = None;
            let mut reexport = None;
            let address = if flags & 0x08 != 0 {
                match uleb_bounded(data, &mut cursor, terminal_end) {
                    Some(ordinal) => {
                        let name_at = cursor;
                        let (import, _) = cstr(data, name_at, terminal_end);
                        let name_end = bind_name_end_within(data, name_at, terminal_end);
                        let terminated = name_end > name_at && data[name_end - 1] == 0;
                        cursor = name_end;
                        if !terminated {
                            note_once(limitations, "An export trie re-export import name has no terminator.");
                        }
                        reexport = Some((ordinal, import));
                        None
                    }
                    None => {
                        limitations.push("An export trie terminal is truncated.".into());
                        break;
                    }
                }
            } else if flags & 0x10 != 0 {
                match (
                    uleb_bounded(data, &mut cursor, terminal_end),
                    uleb_bounded(data, &mut cursor, terminal_end),
                ) {
                    (Some(stub), Some(resolver)) => {
                        resolver_offset = Some(resolver);
                        Some(stub)
                    }
                    _ => {
                        limitations.push("An export trie terminal is truncated.".into());
                        break;
                    }
                }
            } else {
                match uleb_bounded(data, &mut cursor, terminal_end) {
                    Some(value) => Some(value),
                    None => {
                        limitations.push("An export trie terminal is truncated.".into());
                        break;
                    }
                }
            };
            if cursor > terminal_end {
                limitations.push("An export trie terminal extends outside its declared size.".into());
                break;
            }
            index = terminal_end;
            let export_kind = if flags & 0x03 == 0x01 { "tls" } else { "function" };
            if let Some((ordinal, import)) = reexport {
                if prefix.is_empty() {
                    limitations.push("An export trie terminal has an empty name.".into());
                } else {
                    let shown = format!("{prefix} [reexport ordinal={ordinal} import={import}]");
                    if !charge_name(shown.len(), limitations) || !take_output(remaining, limitations) {
                        return;
                    }
                    symbols.push(Symbol {
                        address: 0,
                        value: shown,
                        primary: false,
                        dynamic: true,
                        external: true,
                        kind: export_kind.into(),
                        bind: if flags & 0x04 != 0 { 2 } else { 1 },
                        library: Some(format!("ordinal {ordinal}")),
                    });
                }
            } else if let Some(image_offset) = address {
                let resolved = if flags & 0x03 == 0x02 {
                    Some(image_offset)
                } else {
                    macho_export_address(regions, image_offset)
                };
                match resolved {
                    Some(value) if !prefix.is_empty() => {
                        let shown = match resolver_offset {
                            Some(resolver) => format!("{prefix} [resolver=0x{resolver:x}]"),
                            None => prefix.clone(),
                        };
                        if !charge_name(shown.len(), limitations) || !take_output(remaining, limitations) {
                            return;
                        }
                        symbols.push(Symbol {
                            address: value,
                            value: shown,
                            primary: false,
                            dynamic: true,
                            external: false,
                            kind: export_kind.into(),
                            bind: if flags & 0x04 != 0 { 2 } else { 1 },
                            library: None,
                        });
                    }
                    Some(_) => {
                        limitations.push("An export trie terminal has an empty name.".into());
                    }
                    None => {
                        limitations.push("An export trie address is outside a file-backed region.".into());
                    }
                }
            }
        }
        if index >= data.len() {
            limitations.push("The export trie node is truncated.".into());
            break;
        }
        let children = data[index] as usize;
        index += 1;
        for _ in 0..children {
            if index >= data.len() {
                limitations.push("The export trie edge is truncated.".into());
                return;
            }
            let (edge, _) = cstr(data, index, data.len());
            let edge_end = bind_name_end(data, index);
            let terminated = edge_end > index && data.get(edge_end - 1) == Some(&0);
            if !terminated {
                limitations.push("The export trie edge is truncated.".into());
                return;
            }
            index = edge_end;
            let Some(child) = uleb(data, &mut index) else {
                limitations.push("The export trie edge is truncated.".into());
                return;
            };
            let Ok(child_at) = usize::try_from(child) else {
                limitations.push("An export trie node is outside the trie.".into());
                return;
            };
            let child_name = format!("{prefix}{edge}");
            if !charge_name(child_name.len(), limitations) {
                return;
            }
            stack.push((child_at, child_name));
        }
    }
}

fn walk_chains(
    bytes: &[u8],
    offset: usize,
    size: usize,
    little: bool,
    regions: &[Region],
    origin: u64,
    symbols: &mut Vec<Symbol>,
    relocations: &mut Vec<Reloc>,
    limitations: &mut Vec<String>,
    remaining: &mut usize,
) {
    if size < 28 || !little {
        if size > 0 && !little {
            limitations.push("Big-endian chained fixups were not decoded.".into());
        } else if size > 0 && size < 28 {
            limitations.push("Chained fixups are shorter than the header.".into());
        }
        return;
    }
    let Some(data) = exact_bytes(bytes, offset, size) else {
        limitations.push("Chained fixups are outside the slice.".into());
        return;
    };
    let starts_offset = word(data, 4, 4, true).unwrap_or(0) as usize;
    let imports_offset = word(data, 8, 4, true).unwrap_or(0) as usize;
    let symbols_offset = word(data, 12, 4, true).unwrap_or(0) as usize;
    let imports_count = word(data, 16, 4, true).unwrap_or(0) as usize;
    let imports_format = word(data, 20, 4, true).unwrap_or(0);
    if starts_offset + 4 > data.len() {
        limitations.push("Chained fixup starts are outside the recorded range.".into());
        return;
    }
    let Some(seg_count_raw) = word(data, starts_offset, 4, true) else {
        limitations.push("Chained fixup segment count is truncated.".into());
        return;
    };
    let seg_count_raw = usize::try_from(seg_count_raw).unwrap_or(usize::MAX);
    let available = data.len().saturating_sub(starts_offset.saturating_add(4)) / 4;
    if seg_count_raw > available {
        limitations.push("Chained fixup segment count exceeds the recorded starts table.".into());
    }
    let seg_count = seg_count_raw.min(available);
    let import_cap = imports_count.min(SYMBOL_BUDGET);
    if imports_count > import_cap {
        limitations.push("Chained fixup import decoding stopped after the symbol budget.".into());
    }
    let mut imports = Vec::new();
    for index in 0..import_cap {
        if work_expired(limitations) {
            return;
        }
        let name = match imports_format {
            1 | 2 => {
                let width = if imports_format == 1 { 4 } else { 8 };
                let Some(slot) = index.checked_mul(width).and_then(|span| imports_offset.checked_add(span)) else {
                    limitations.push("A chained fixup import is truncated.".into());
                    break;
                };
                let Some(raw) = word(data, slot, 4, true) else {
                    limitations.push("A chained fixup import is truncated.".into());
                    break;
                };
                let name_off = ((raw >> 9) & 0x7f_ffff) as usize;
                let Some(at) = symbols_offset.checked_add(name_off) else {
                    limitations.push("A chained fixup import name is outside the recorded range.".into());
                    break;
                };
                if at >= data.len() {
                    limitations.push("A chained fixup import name is outside the recorded range.".into());
                    break;
                }
                cstr(data, at, data.len()).0
            }
            3 => {
                let Some(slot) = index.checked_mul(16).and_then(|span| imports_offset.checked_add(span)) else {
                    limitations.push("A chained fixup import is truncated.".into());
                    break;
                };
                let Some(name_off) = word(data, slot + 4, 4, true) else {
                    limitations.push("A chained fixup import is truncated.".into());
                    break;
                };
                let Some(at) = symbols_offset.checked_add(name_off as usize) else {
                    limitations.push("A chained fixup import name is outside the recorded range.".into());
                    break;
                };
                if at >= data.len() {
                    limitations.push("A chained fixup import name is outside the recorded range.".into());
                    break;
                }
                cstr(data, at, data.len()).0
            }
            _ => {
                limitations.push(format!("Chained fixup import format {imports_format} was not decoded."));
                break;
            }
        };
        if !charge_name(name.len(), limitations) {
            break;
        }
        imports.push(name);
    }
    for seg_index in 0..seg_count {
        if work_expired(limitations) {
            return;
        }
        let Some(info_slot) = seg_index.checked_mul(4).and_then(|span| starts_offset.saturating_add(4).checked_add(span)) else {
            limitations.push("A chained fixup starts entry is truncated.".into());
            break;
        };
        let Some(info_off) = word(data, info_slot, 4, true) else {
            limitations.push("A chained fixup starts entry is truncated.".into());
            break;
        };
        let Ok(info_off) = usize::try_from(info_off) else {
            limitations.push("A chained fixup starts entry is truncated.".into());
            break;
        };
        if info_off == 0 {
            continue;
        }
        let Some(info) = starts_offset.checked_add(info_off) else {
            limitations.push("A chained segment start is truncated.".into());
            continue;
        };
        if info.checked_add(22).map(|end| end > data.len()).unwrap_or(true) {
            limitations.push("A chained segment start is truncated.".into());
            continue;
        }
        let page_size = word(data, info + 4, 2, true).unwrap_or(0) as u64;
        let format = word(data, info + 6, 2, true).unwrap_or(0);
        let segment_offset = word(data, info + 8, 8, true).unwrap_or(0);
        let page_count = word(data, info + 20, 2, true).unwrap_or(0) as usize;
        let region = regions.iter().find(|region| region.start == segment_offset || region.file_offset == segment_offset || region.start.saturating_sub(regions.first().map(|item| item.start).unwrap_or(0)) == segment_offset);
        let segment_base = region.map(|region| region.start).unwrap_or(segment_offset);
        let stride = if matches!(format, 1 | 7 | 9 | 10 | 12) { 8 } else { 4 };
        for page in 0..page_count {
            if work_expired(limitations) {
                return;
            }
            let Some(start_slot) = page.checked_mul(2).and_then(|span| info.checked_add(22).and_then(|base| base.checked_add(span))) else {
                limitations.push("A chained page start is truncated.".into());
                return;
            };
            let Some(start) = word(data, start_slot, 2, true) else {
                limitations.push("A chained page start is truncated.".into());
                return;
            };
            let start = start as u16;
            if start == 0xffff {
                continue;
            }
            let mut offsets = Vec::new();
            if start & 0x8000 != 0 {
                let mut list = info + (start & 0x7fff) as usize;
                for _ in 0..page_size.max(1) {
                    let Some(value) = word(data, list, 2, true) else {
                        limitations.push("A chained page offset list is truncated.".into());
                        break;
                    };
                    let value = value as u16;
                    offsets.push((value & 0x7fff) as u64);
                    list += 2;
                    if value & 0x8000 != 0 {
                        break;
                    }
                }
            } else {
                offsets.push(start as u64);
            }
            for page_offset in offsets {
                let mut delta = page_offset;
                for _ in 0..page_size.max(1) {
                    if page_size != 0 && delta >= page_size {
                        break;
                    }
                    let address = segment_base.saturating_add(page as u64 * page_size.max(1)).saturating_add(delta);
                    let Some(file_at) = regions.iter().find_map(|region| {
                        let distance = address.checked_sub(region.start)?;
                        if distance >= region.file_size {
                            return None;
                        }
                        let local = region.file_offset.checked_sub(origin)?.checked_add(distance)?;
                        usize::try_from(local).ok()
                    }) else {
                        break;
                    };
                    let Some(raw) = word(bytes, file_at, 8, true) else {
                        limitations.push("A chained pointer is truncated.".into());
                        break;
                    };
                    let (bind, next, target, ordinal) = match format {
                        2 | 6 => {
                            let bind = (raw >> 63) & 1 == 1;
                            let next = (raw >> 51) & 0xfff;
                            if bind {
                                (true, next, 0, raw & 0xff_ffff)
                            } else {
                                (false, next, raw & 0xf_ffff_ffff, 0)
                            }
                        }
                        1 | 7 | 9 | 10 | 12 => {
                            let bind = (raw >> 62) & 1 == 1;
                            let next = (raw >> 51) & 0x7ff;
                            if bind {
                                (true, next, 0, raw & 0xffff)
                            } else {
                                (false, next, raw & 0x7ff_ffff_ffff, 0)
                            }
                        }
                        other => {
                            limitations.push(format!("Chained pointer format {other} was not decoded."));
                            break;
                        }
                    };
                    if bind {
                        let import = imports.get(ordinal as usize).cloned().unwrap_or_default();
                        if !import.is_empty() && !charge_name(import.len(), limitations) {
                            return;
                        }
                        if !import.is_empty() {
                            if !take_output(remaining, limitations) {
                                return;
                            }
                            if !charge_name(import.len(), limitations) {
                                return;
                            }
                            symbols.push(Symbol {
                                address,
                                value: import.clone(),
                                primary: false,
                                dynamic: true,
                                external: true,
                                kind: "unknown".into(),
                                bind: 1,
                                library: None,
                            });
                        }
                        if !take_output(remaining, limitations) {
                            return;
                        }
                        relocations.push(Reloc {
                            address,
                            segment: Some(seg_index as u64),
                            offset: None,
                            status: "file".into(),
                            type_code: format as i64,
                            symbol: if import.is_empty() { None } else { Some(import) },
                            values: Vec::new(),
                            original: Some(raw.to_le_bytes().to_vec()),
                        });
                    } else {
                        if !take_output(remaining, limitations) {
                            return;
                        }
                        relocations.push(Reloc {
                            address,
                            segment: Some(seg_index as u64),
                            offset: None,
                            status: "file".into(),
                            type_code: format as i64,
                            symbol: None,
                            values: safe_i64(target as i64).into_iter().collect(),
                            original: Some(raw.to_le_bytes().to_vec()),
                        });
                    }
                    if next == 0 {
                        break;
                    }
                    delta = delta.saturating_add(next * stride);
                }
            }
        }
    }
}

fn macho_export_address(regions: &[Region], image_offset: u64) -> Option<u64> {
    let image_base = regions
        .iter()
        .find(|region| region.name == "__TEXT")
        .map(|region| region.start)
        .or_else(|| regions.iter().map(|region| region.start).min())?;
    let value = image_base.checked_add(image_offset)?;
    let mapped = regions.iter().any(|region| {
        value
            .checked_sub(region.start)
            .is_some_and(|distance| distance < region.memory_size)
    });
    mapped.then_some(value)
}

fn macho_file_to_va(regions: &[Region], origin: u64, file_offset: u64) -> Option<u64> {
    let absolute = origin.saturating_add(file_offset);
    for region in regions {
        let distance = absolute.checked_sub(region.file_offset)?;
        if distance < region.file_size {
            return Some(region.start.saturating_add(distance));
        }
    }
    None
}

fn macho_magic(bytes: &[u8]) -> Option<(bool, bool)> {
    match word(bytes, 0, 4, false)? {
        0xfeedface => Some((false, false)),
        0xcefaedfe => Some((true, false)),
        0xfeedfacf => Some((false, true)),
        0xcffaedfe => Some((true, true)),
        _ => None,
    }
}

fn finish_symbols(symbols: &mut Vec<Symbol>) {
    let mut kept = Vec::new();
    let mut index_of = BTreeMap::new();
    for symbol in symbols.drain(..) {
        let key = (symbol.address, symbol.external, symbol.value.clone());
        if let Some(&index) = index_of.get(&key) {
            let existing: &mut Symbol = &mut kept[index];
            existing.dynamic |= symbol.dynamic;
            if symbol.library.is_some() {
                existing.library = symbol.library;
            }
            if symbol.bind < existing.bind {
                existing.bind = symbol.bind;
            }
            continue;
        }
        index_of.insert(key, kept.len());
        kept.push(symbol);
    }
    let mut primary_at: BTreeMap<u64, usize> = BTreeMap::new();
    for (index, symbol) in kept.iter().enumerate() {
        if symbol.external {
            continue;
        }
        match primary_at.get(&symbol.address).copied() {
            None => {
                primary_at.insert(symbol.address, index);
            }
            Some(previous) if kept[index].bind != 0 && (kept[previous].bind == 0 || kept[index].bind < kept[previous].bind) => {
                primary_at.insert(symbol.address, index);
            }
            _ => {}
        }
    }
    let primary_flags: Vec<bool> = kept
        .iter()
        .enumerate()
        .map(|(index, symbol)| symbol.external || primary_at.get(&symbol.address).copied() == Some(index))
        .collect();
    for (symbol, primary) in kept.iter_mut().zip(primary_flags) {
        symbol.primary = primary;
    }
    *symbols = kept;
}

fn backed_span(image: &Image, requested: Option<&str>, resolved: &str, address: u64, file_offset: u64) -> u64 {
    let mut bounds = vec![address];
    for slice in &image.slices {
        for region in &slice.regions {
            if region.mapped {
                push_span_bound(&mut bounds, region, address);
            }
            for section in &region.sections {
                if section.mapped {
                    push_span_bound(&mut bounds, section, address);
                }
            }
        }
    }
    bounds.sort_unstable();
    bounds.dedup();
    let mut cursor = address;
    let mut covered = 0u64;
    for bound in bounds {
        if bound <= cursor {
            continue;
        }
        let mapped = map_address(image, Some(resolved).filter(|value| !value.is_empty()), cursor)
            .or_else(|_| map_address(image, requested, cursor));
        let Ok((offset, _, _)) = mapped else {
            break;
        };
        let Some(expected) = file_offset.checked_add(covered) else {
            break;
        };
        if offset != expected {
            break;
        }
        covered = covered.saturating_add(bound - cursor);
        if bound == u64::MAX {
            break;
        }
        cursor = bound;
    }
    if covered == 0 { 1 } else { covered }
}

fn push_span_bound(bounds: &mut Vec<u64>, region: &Region, address: u64) {
    if region.file_size == 0 {
        return;
    }
    if region.start > address {
        bounds.push(region.start);
    }
    match region.start.checked_add(region.file_size) {
        Some(end) if end > address => bounds.push(end),
        None if region.start <= address => bounds.push(u64::MAX),
        _ => {}
    }
}

fn map_address(image: &Image, space: Option<&str>, address: u64) -> Result<(u64, u64, String), String> {
    let mut matches = Vec::new();
    for slice in &image.slices {
        let slice_space = address_space(image, slice);
        if let Some(space) = space {
            if space != slice_space && space != slice.name && !(space == "ram" && image.slices.len() == 1) {
                continue;
            }
        }
        for region in &slice.regions {
            if region.mapped {
                if let Some(offset) = region_offset(region, address) {
                    matches.push((offset, slice.container_offset, slice_space.clone()));
                }
            }
            for section in &region.sections {
                if section.mapped {
                    if let Some(offset) = region_offset(section, address) {
                        matches.push((offset, slice.container_offset, slice_space.clone()));
                    }
                }
            }
        }
    }
    if matches.is_empty() && space.is_none() {
        return Err(format!("Address {address:#x} is outside file-backed mappings"));
    }
    if matches.is_empty() {
        return Err(format!("Address {address:#x} is outside file-backed mappings"));
    }
    matches.sort_by_key(|item| (item.0, item.1));
    matches.dedup();
    let first = matches[0].clone();
    if matches.iter().any(|item| item.0 != first.0) {
        let spaces: Vec<_> = matches.iter().map(|item| item.2.as_str()).collect();
        return Err(format!(
            "Address {address:#x} has more than one file offset; select a slice with a prefixed address ({})",
            spaces.join(", ")
        ));
    }
    Ok(first)
}

fn region_offset(region: &Region, address: u64) -> Option<u64> {
    let distance = address.checked_sub(region.start)?;
    (distance < region.file_size).then(|| region.file_offset.saturating_add(distance))
}

fn map_va(regions: &[Region], address: u64) -> Option<u64> {
    regions.iter().filter(|region| region.mapped).find_map(|region| region_offset(region, address))
}

fn file_offset_inside(region: &Region, offset: u64) -> bool {
    let Some(end) = region.file_offset.checked_add(region.file_size) else {
        return false;
    };
    region.file_size > 0 && offset >= region.file_offset && offset < end
}

fn contains(region: &Region, address: u64, size: u64) -> bool {
    let end = address.saturating_add(size);
    address >= region.start && end <= region.start.saturating_add(region.memory_size.max(1))
}

fn read_va(bytes: &[u8], regions: &[Region], address: u64, count: usize) -> Option<Vec<u8>> {
    let offset = map_va(regions, address)? as usize;
    bytes.get(offset..offset.checked_add(count)?).map(|item| item.to_vec())
}

fn read_va_pe(bytes: &[u8], sections: &[PeSection], headers: u64, rva: u64, count: usize) -> Option<Vec<u8>> {
    let offset = rva_to_offset(sections, headers, rva)? as usize;
    bytes.get(offset..offset.checked_add(count)?).map(|item| item.to_vec())
}

fn rva_to_offset(sections: &[PeSection], headers: u64, rva: u64) -> Option<usize> {
    if headers > 0 && rva < headers {
        return Some(rva as usize);
    }
    for section in sections {
        let distance = rva.checked_sub(section.virtual_address)?;
        if distance < section.raw_size {
            return Some(section.raw_pointer.saturating_add(distance) as usize);
        }
    }
    None
}

fn elf_arch(machine: u16) -> (String, Option<&'static str>) {
    match machine {
        3 => ("x86".into(), Some("x86")),
        62 => ("x86_64".into(), Some("x86_64")),
        40 => ("arm".into(), Some("arm")),
        183 => ("arm64".into(), Some("arm64")),
        8 | 10 => ("mips".into(), Some("mips")),
        243 => ("riscv".into(), Some("riscv")),
        20 => ("powerpc".into(), Some("powerpc")),
        21 => ("powerpc64".into(), Some("powerpc")),
        164 => ("hexagon".into(), Some("hexagon")),
        94 => ("xtensa".into(), Some("xtensa")),
        4 => ("m68k".into(), None),
        other => (format!("machine-{other}"), None),
    }
}

fn pe_arch(machine: u16) -> (String, Option<&'static str>) {
    match machine {
        0x14c => ("x86".into(), Some("x86")),
        0x8664 => ("x86_64".into(), Some("x86_64")),
        0x1c0 | 0x1c2 | 0x1c4 => ("arm".into(), Some("arm")),
        0xaa64 => ("arm64".into(), Some("arm64")),
        0x166 => ("mips".into(), Some("mips")),
        0x5032 | 0x5064 => ("riscv".into(), Some("riscv")),
        0x1f0 | 0x1f1 => ("powerpc".into(), Some("powerpc")),
        other => (format!("machine-{other:x}"), None),
    }
}

fn macho_arch(cputype: i32, subtype: i32) -> (String, Option<&'static str>) {
    let sub = subtype & 0x00ff_ffff;
    match cputype as u32 {
        7 => ("x86".into(), Some("x86")),
        0x0100_0007 if sub == 8 => ("x86_64h".into(), Some("x86_64")),
        0x0100_0007 => ("x86_64".into(), Some("x86_64")),
        12 => ("arm".into(), Some("arm")),
        0x0100_000c if sub == 2 => ("arm64e".into(), Some("arm64")),
        0x0100_000c => ("arm64".into(), Some("arm64")),
        0x0200_000c => ("arm64_32".into(), Some("arm64_32")),
        18 => ("powerpc".into(), Some("powerpc")),
        0x0100_0012 => ("powerpc64".into(), Some("powerpc")),
        other => (format!("cpu-{other}"), None),
    }
}

fn elf_reloc_width(machine: u16, kind: i64) -> Option<usize> {
    match (machine, kind) {
        (3, 1 | 2) => Some(4),
        (62, 1 | 8) => Some(8),
        (62, 2) => Some(4),
        (183, 257 | 1027) => Some(8),
        _ => None,
    }
}

fn address_space(image: &Image, slice: &Slice) -> String {
    if image.slices.len() > 1 {
        slice.name.clone()
    } else {
        String::new()
    }
}

fn shared_architecture(image: &Image) -> Option<&'static str> {
    let mut values = image.slices.iter().filter_map(|slice| slice.subject_architecture);
    let first = values.next()?;
    values.all(|value| value == first).then_some(first)
}

fn addr(space: &str, value: u64, prefix: bool) -> String {
    if prefix && !space.is_empty() {
        format!("{space}:0x{value:x}")
    } else {
        format!("0x{value:x}")
    }
}

fn parse_address(value: &str) -> Result<(Option<String>, u64), String> {
    let value = value.trim();
    let (space, digits) = if let Some((space, rest)) = value.rsplit_once(':') {
        if rest.starts_with("0x") || rest.starts_with("0X") {
            (Some(space.to_string()), rest)
        } else {
            (None, value)
        }
    } else {
        (None, value)
    };
    let hex = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .ok_or_else(|| format!("Address {value} is not 0x-prefixed hexadecimal"))?;
    if hex.is_empty() || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(format!("Address {value} is not hexadecimal"));
    }
    let number = u64::from_str_radix(hex, 16).map_err(|_| format!("Address {value} does not fit in 64 bits"))?;
    Ok((space, number))
}

fn word(bytes: &[u8], at: usize, width: usize, little: bool) -> Option<u64> {
    if width == 0 || width > 8 {
        return None;
    }
    let slice = bytes.get(at..at.checked_add(width)?)?;
    let mut padded = [0u8; 8];
    if little {
        padded[..width].copy_from_slice(slice);
        Some(u64::from_le_bytes(padded))
    } else {
        padded[8 - width..].copy_from_slice(slice);
        Some(u64::from_be_bytes(padded))
    }
}

fn sign32(value: u64) -> i32 {
    value as u32 as i32
}

fn sign_extend(value: u64, width: usize) -> i64 {
    let bits = width * 8;
    if bits == 0 || bits >= 64 {
        value as i64
    } else {
        let shift = 64 - bits;
        ((value << shift) as i64) >> shift
    }
}

fn safe_i64(value: i64) -> Option<i64> {
    let max = MAX_SAFE as i64;
    (-max..=max).contains(&value).then_some(value)
}

fn json_safe(value: u64, limits: &mut Vec<String>) -> Json {
    if value <= MAX_SAFE {
        Num(value.to_string())
    } else {
        limits.push(format!("Value {value} does not fit in a safe integer and was omitted."));
        Null
    }
}

fn fits_range(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let span = usize::try_from(size).ok()?;
    let end = start.checked_add(span)?;
    bytes.get(start..end)
}

fn exact_bytes(bytes: &[u8], offset: usize, size: usize) -> Option<&[u8]> {
    let end = offset.checked_add(size)?;
    bytes.get(offset..end)
}

fn slice_bytes(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    if start >= bytes.len() {
        return None;
    }
    let end = match usize::try_from(size) {
        Ok(span) => start.checked_add(span).unwrap_or(bytes.len()).min(bytes.len()),
        Err(_) => bytes.len(),
    };
    Some(&bytes[start..end])
}

fn recover_symbol_name(bytes: &[u8], at: usize, limitations: &mut Vec<String>) -> (String, bool, bool) {
    if at >= bytes.len() {
        note_once(limitations, "A symbol name offset is outside the string table.");
        return (String::new(), false, false);
    }
    let (text, utf8) = cstr(bytes, at, bytes.len());
    note_cut_name(bytes, at, bytes.len(), limitations);
    (text, utf8, true)
}

fn cstr(bytes: &[u8], at: usize, end: usize) -> (String, bool) {
    let limit = end.min(bytes.len());
    if at >= limit {
        return (String::new(), false);
    }
    let mut cursor = at;
    while cursor < limit && bytes[cursor] != 0 {
        cursor += 1;
    }
    let raw = &bytes[at..cursor];
    match std::str::from_utf8(raw) {
        Ok(text) => (text.to_string(), true),
        Err(_) => (format!("hex:{}", hex_encode(raw)), false),
    }
}

fn note_cut_name(bytes: &[u8], at: usize, end: usize, limitations: &mut Vec<String>) {
    let limit = end.min(bytes.len());
    if at < limit && !bytes[at..limit].contains(&0) {
        note_once(limitations, "A symbol name is cut by the end of the string table.");
    }
}

fn fixed_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    cstr(bytes, 0, end).0
}

fn coff_name(bytes: &[u8], field: &[u8], string_at: usize, limitations: &mut Vec<String>) -> String {
    if field.len() >= 8 && field[..4] == [0, 0, 0, 0] {
        let offset = u32::from_le_bytes(field[4..8].try_into().unwrap_or([0; 4])) as usize;
        let Some(at) = string_at.checked_add(offset) else {
            note_once(limitations, "A symbol name offset is outside the string table.");
            return String::new();
        };
        if at >= bytes.len() {
            note_once(limitations, "A symbol name offset is outside the string table.");
            return String::new();
        }
        note_cut_name(bytes, at, bytes.len(), limitations);
        return cstr(bytes, at, bytes.len()).0;
    }
    fixed_name(field)
}

fn uleb(bytes: &[u8], index: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        if *index >= bytes.len() || shift >= 64 {
            return None;
        }
        let byte = bytes[*index];
        *index += 1;
        let slice = u64::from(byte & 0x7f);
        if (slice << shift) >> shift != slice {
            return None;
        }
        value |= slice << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

fn sleb(bytes: &[u8], index: &mut usize) -> Option<i64> {
    let mut value = 0i64;
    let mut shift = 0u32;
    let byte = loop {
        if *index >= bytes.len() || shift >= 64 {
            return None;
        }
        let byte = bytes[*index];
        *index += 1;
        let slice = i64::from(byte & 0x7f);
        if (slice << shift) >> shift != slice {
            return None;
        }
        value |= slice << shift;
        if byte & 0x80 == 0 {
            break byte;
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    };
    if shift < 64 && (byte & 0x40) != 0 {
        value |= (!0i64) << shift;
    }
    Some(value)
}

fn uleb_checked(bytes: &[u8], index: &mut usize, limitations: &mut Vec<String>, note: &str) -> Option<u64> {
    match uleb(bytes, index) {
        Some(value) => Some(value),
        None => {
            note_once(limitations, note);
            None
        }
    }
}

fn sleb_checked(bytes: &[u8], index: &mut usize, limitations: &mut Vec<String>, note: &str) -> Option<i64> {
    match sleb(bytes, index) {
        Some(value) => Some(value),
        None => {
            note_once(limitations, note);
            None
        }
    }
}

fn sha256(bytes: &[u8]) -> Result<String, String> {
    let mut digest = Digest::new();
    digest.update(bytes)?;
    Ok(digest.finish())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

fn object(value: &Json) -> Result<&BTreeMap<String, Json>, String> {
    match value {
        Obj(map) => Ok(map),
        _ => Err("Expected an object".into()),
    }
}

fn text(value: &Json) -> Result<&str, String> {
    match value {
        Str(value) => Ok(value),
        _ => Err("Expected text".into()),
    }
}

fn json_u64(value: &Json) -> Result<u64, String> {
    let raw = match value {
        Num(value) | Str(value) => value.as_str(),
        _ => return Err("Expected an integer".into()),
    };
    if raw.starts_with('-') || raw.contains(['.', 'e', 'E']) {
        return Err(format!("Expected an integer; received {raw}"));
    }
    raw.parse::<u64>().map_err(|_| format!("Expected an integer; received {raw}"))
}

fn json_integer(value: &Json, key: &str, min: u64, max: u64) -> Result<u64, String> {
    let Num(raw) = value else {
        return Err(format!("{key} must be an integer from {min} to {max}"));
    };
    if raw.starts_with(['-', '+']) || raw.contains(['.', 'e', 'E']) {
        return Err(format!("{key} must be an integer from {min} to {max}; received {raw}"));
    }
    let parsed = raw
        .parse::<u64>()
        .map_err(|_| format!("{key} must be an integer from {min} to {max}; received {raw}"))?;
    if !(min..=max).contains(&parsed) {
        return Err(format!("{key} must be an integer from {min} to {max}; received {parsed}"));
    }
    Ok(parsed)
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

fn insert(value: &mut Json, key: &str, field: Json) {
    if let Obj(map) = value {
        map.insert(key.to_string(), field);
    }
}

fn strings(values: &[String]) -> Json {
    Arr(values.iter().cloned().map(Str).collect())
}

fn strings_owned(values: &[&str]) -> Json {
    Arr(values.iter().map(|value| Str((*value).to_string())).collect())
}

fn artifact_location(path: &str) -> Json {
    obj(vec![
        ("kind", Str("artifact-path".into())),
        ("path", Str(if path.is_empty() { "image".into() } else { path.into() })),
    ])
}

fn field_of(value: &Json, key: &str) -> Json {
    match value {
        Obj(map) => map.get(key).cloned().unwrap_or(Null),
        _ => Null,
    }
}

fn count_field(value: &Json, key: &str) -> usize {
    match field_of(value, key) {
        Arr(rows) => rows.len(),
        _ => 0,
    }
}

fn semantic_field(value: &Json, key: &str) -> Json {
    field_of(value, key)
}

fn canonical(value: &Json) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Json, out: &mut String) {
    match value {
        Null => out.push_str("null"),
        Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Num(raw) => out.push_str(raw),
        Str(text) => out.push_str(&escape(text)),
        Arr(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Obj(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
            out.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&escape(key));
                out.push(':');
                write_canonical(&map[*key], out);
            }
            out.push('}');
        }
    }
}

fn escape(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{2028}' || c == '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
