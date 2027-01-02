//! Candidate function starts and the chain that produced each one.
//!
//! The procedure index records, for every start it found, which declaration
//! named it: a symbol table entry, an exception table entry, the image entry
//! point, a call site, an unconditional branch, or the shape of the
//! instruction at the address. This module reads that chain, adds the
//! declarations that live outside the index (an ELF unwind frame record, an
//! initializer table, a library signature match), and ranks the candidates by
//! the weight of the families that observed them.
//!
//! A family that observed nothing is reported as not observed. It does not
//! count as agreement and it does not drag the score of the families that did
//! observe the candidate down: the support score is the weight of the
//! families that observed the candidate, and the confidence says how many
//! independent declarations agreed.

use super::{Discovery, EdgeKind, Index};
use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// The signal families the ranker reads, the weight each family carries in a
/// candidate's support score, and what the family means. The weights sum to
/// one, so a support score is a share of the model and two candidates
/// observed by the same families carry the same support.
const FAMILIES: &[(&str, f64, &str)] = &[
    ("symbol_entry", 0.14, "a symbol table entry names the start"),
    ("pdata_exception_table", 0.16, "an exception table entry names the start"),
    ("elf_unwind_table", 0.12, "an unwind frame record names the start"),
    ("init_fini_array", 0.10, "an initializer table names the start"),
    ("image_entry", 0.06, "the image entry point is the start"),
    ("call_target", 0.14, "a direct call site reaches the start"),
    ("jump_target", 0.04, "an unconditional branch reaches the start"),
    ("code_shape", 0.12, "the instruction shape reads as a function entry"),
    ("signature_hit", 0.08, "the bytes at the start match a known library routine"),
    ("string_constant_xref", 0.04, "the body references text or a known cryptographic constant"),
];

/// The families the ranker reads outside the procedure index.
const OUTSIDE_FAMILIES: &[&str] = &["elf_unwind_table", "init_fini_array", "signature_hit", "string_constant_xref"];

/// The default and the ceiling on the number of candidates a ranking returns.
const DEFAULT_LIMIT: usize = 32;
const MAX_LIMIT: usize = 128;

/// The ceiling on the number of library files a signature match reads.
const MAX_LIBRARY_FILES: usize = 32;

/// The number of bytes read at a referenced data address when the ranker
/// looks for text and for a known constant.
const DATA_WINDOW: usize = 256;

/// The well known cryptographic constants the ranker looks for at a
/// referenced data address. Each entry is the leading bytes of a published
/// constant table.
const KNOWN_CONSTANTS: &[(&str, &[u8])] = &[
    ("the AES round constants", &[0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]),
    ("the AES substitution box", &[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76]),
    ("the SHA-256 initial hash", &[0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85, 0x3c, 0x6e, 0xf3, 0x72, 0xa5, 0x4f, 0xf5, 0x3a]),
    ("the SHA-256 round constants", &[0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91, 0xb5, 0x0f, 0xc0, 0x65, 0x5b, 0xe9, 0x29, 0xc6]),
    ("the MD5 initial hash", &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10]),
    ("the CRC-32 table", &[0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77, 0x2c, 0x61, 0x0e, 0xee, 0xba, 0x51, 0x09, 0x99]),
    ("the ChaCha state constant", &[0x65, 0x70, 0x78, 0x61, 0x6e, 0x64, 0x20, 0x33, 0x32, 0x64, 0x6e, 0x79, 0x32, 0x2d, 0x76, 0x74]),
    ("the TEA delta", &[0xb9, 0x79, 0x37, 0x9e]),
];

/// One family of signals, read across the whole image.
struct FamilyRow {
    signal: &'static str,
    weight: f64,
    status: &'static str,
    detail: String,
    candidates: usize,
}

/// One candidate start and the chain that produced it.
struct Ranked {
    address: u64,
    name: String,
    analyzed: bool,
    steps: Vec<Discovery>,
    support: f64,
}

/// Rank the candidate function starts of the opened binary and report the
/// chain that produced each one.
pub(super) fn rank(args: &Json) -> Result<Json, String> {
    let index = super::load_index(args)?;
    let limit = read_limit(args)?;
    let libraries = read_libraries(args)?;
    let bytes: &[u8] = &index.image.bytes[..];

    let mut limitations: Vec<String> = Vec::new();
    let mut outside: BTreeMap<u64, Vec<Discovery>> = BTreeMap::new();
    let mut outside_rows: BTreeMap<&'static str, FamilyRow> = BTreeMap::new();

    // The unwind frame records of an ELF image.
    let (unwind_addresses, unwind_detail) = match crate::application::stdio_service::library_signatures::unwind_function_starts(bytes) {
        Ok((starts, skipped)) => {
            for start in &starts {
                outside.entry(*start).or_default().push(Discovery { signal: "elf_unwind_table", detail: "an unwind frame record names this start".into(), count: None });
            }
            let detail = if skipped > 0 {
                format!("{} unwind frame records name a start; {} records use an address encoding this build does not decode", starts.len(), skipped)
            } else {
                format!("{} unwind frame records name a start", starts.len())
            };
            (starts.len(), detail)
        }
        Err(reason) => {
            limitations.push(format!("The unwind frame records were not read: {reason}"));
            (0, format!("the image declares no unwind frame records this build could read ({reason})"))
        }
    };
    outside_rows.insert("elf_unwind_table", FamilyRow { signal: "elf_unwind_table", weight: 0.12, status: if unwind_addresses > 0 { "observed" } else { "not-observed" }, detail: unwind_detail, candidates: unwind_addresses });

    // The initializer and finalizer tables of the image.
    let (init_count, init_detail) = match initializer_addresses(&index, &mut outside) {
        Ok((count, detail)) => (count, detail),
        Err(reason) => {
            limitations.push(format!("The initializer tables were not read: {reason}"));
            (0, format!("the image declares no initializer table this build could read ({reason})"))
        }
    };
    outside_rows.insert("init_fini_array", FamilyRow { signal: "init_fini_array", weight: 0.10, status: if init_count > 0 { "observed" } else { "not-observed" }, detail: init_detail, candidates: init_count });

    // The library signature matches. They need library files to match
    // against, so without them the family stays unobserved.
    let (signature_count, signature_detail) = if libraries.is_empty() {
        (0, "no library image was supplied, so no signature could be matched".to_owned())
    } else {
        match crate::application::stdio_service::library_signatures::matched_starts(bytes, &libraries) {
            Ok(rows) => {
                for (address, name, confidence) in &rows {
                    outside.entry(*address).or_default().push(Discovery { signal: "signature_hit", detail: format!("the bytes at this start match the known routine {name} at {confidence} confidence"), count: None });
                }
                (rows.len(), format!("{} starts match a known library routine", rows.len()))
            }
            Err(reason) => {
                limitations.push(format!("The library signature match did not run: {reason}"));
                (0, format!("the supplied library images produced no usable signature set ({reason})"))
            }
        }
    };
    outside_rows.insert("signature_hit", FamilyRow { signal: "signature_hit", weight: 0.08, status: if signature_count > 0 { "observed" } else { "not-observed" }, detail: signature_detail, candidates: signature_count });

    // The candidate universe: every start the index recorded, plus every start
    // an outside declaration table names.
    let mut universe: BTreeSet<u64> = index.discovery.keys().copied().collect();
    universe.extend(outside.keys().copied());

    let mut rows: Vec<Ranked> = Vec::new();
    let mut outside_code = 0usize;
    for address in universe {
        if !in_executable(&index, address) { outside_code += 1; continue; }
        let mut steps = index.discovery.get(&address).cloned().unwrap_or_default();
        if let Some(external) = outside.get(&address) { steps.extend(external.iter().cloned()); }
        steps.sort_by_key(|step| family_rank(step.signal));
        let name = index.function_names.get(&address).cloned().unwrap_or_else(|| format!("sub_{address:x}"));
        let analyzed = index.function_names.contains_key(&address);
        let support = support_of(&steps);
        rows.push(Ranked { address, name, analyzed, steps, support });
    }
    rows.sort_by(|left, right| {
        right.support.total_cmp(&left.support)
            .then_with(|| right.steps.len().cmp(&left.steps.len()))
            .then_with(|| left.address.cmp(&right.address))
    });
    let candidate_count = rows.len();
    if outside_code > 0 {
        limitations.push(format!("{outside_code} declared start{} lie outside executable code and were not ranked", if outside_code == 1 { "" } else { "s" }));
    }
    if candidate_count > limit {
        limitations.push(format!("{candidate_count} candidates were found and the {limit} with the strongest support were returned"));
    }

    // The family census of the whole image, read before the returned window
    // is cut, so a family row counts every candidate that observed it and not
    // only the ones the limit returned.
    let mut observed: BTreeMap<&'static str, usize> = BTreeMap::new();
    for row in &rows {
        for step in &row.steps { *observed.entry(step.signal).or_insert(0) += 1; }
    }

    // The text and constant references are read for the returned candidates
    // only, because each one needs the body of the candidate decoded.
    let mut constant_candidates = 0usize;
    for row in rows.iter_mut().take(limit) {
        let Some(detail) = reference_detail(&index, row.address) else { continue; };
        row.steps.push(Discovery { signal: "string_constant_xref", detail, count: None });
        row.support = support_of(&row.steps);
        constant_candidates += 1;
    }
    rows.truncate(limit);
    rows.sort_by(|left, right| {
        right.support.total_cmp(&left.support)
            .then_with(|| right.steps.len().cmp(&left.steps.len()))
            .then_with(|| left.address.cmp(&right.address))
    });

    // The family rows of the whole image.
    let mut family_rows: Vec<FamilyRow> = Vec::new();
    for (signal, weight, description) in FAMILIES {
        if OUTSIDE_FAMILIES.contains(signal) {
            if *signal == "string_constant_xref" {
                family_rows.push(FamilyRow { signal, weight: *weight, status: if constant_candidates > 0 { "observed" } else { "not-observed" }, detail: format!("{description}; the references were read for the {} returned candidates only, and {constant_candidates} of them referenced text or a known constant", rows.len()), candidates: constant_candidates });
                continue;
            }
            if let Some(row) = outside_rows.get(signal) { family_rows.push(FamilyRow { signal, weight: *weight, status: row.status, detail: row.detail.clone(), candidates: row.candidates }); }
            continue;
        }
        let count = observed.get(signal).copied().unwrap_or(0);
        family_rows.push(FamilyRow { signal, weight: *weight, status: if count > 0 { "observed" } else { "not-observed" }, detail: format!("{description}; {count} of the {candidate_count} candidate{} observed it", if candidate_count == 1 { "" } else { "s" }), candidates: count });
    }

    let observed_families = family_rows.iter().filter(|row| row.status == "observed").count();
    let status = if observed_families == family_rows.len() { "complete" } else if observed_families == 0 { "unknown" } else { "partial" };

    let candidate_json: Vec<Json> = rows.iter().enumerate().map(|(number, row)| {
        let provenance: Vec<Json> = row.steps.iter().map(|step| super::object(vec![
            ("signal", Str(step.signal.into())),
            ("detail", Str(step.detail.clone())),
            ("count", step.count.map(|count| Num(count.to_string())).unwrap_or(Null)),
            ("weight", Num(weight_text(weight_of(step.signal)))),
        ])).collect();
        let families: Vec<Json> = row.steps.iter().map(|step| Str(step.signal.into())).collect();
        super::object(vec![
            ("rank", Num((number + 1).to_string())),
            ("address", Str(super::address(row.address))),
            ("value", Str(row.name.clone())),
            ("analyzed", Bool(row.analyzed)),
            ("support", Num(weight_text(row.support))),
            ("confidence", Str(confidence_of(row.steps.len()).into())),
            ("families", Arr(families)),
            ("provenance", Arr(provenance)),
            ("chain", Str(chain_text(&row.steps))),
        ])
    }).collect();

    let family_json: Vec<Json> = family_rows.iter().map(|row| super::object(vec![
        ("signal", Str(row.signal.into())),
        ("weight", Num(weight_text(row.weight))),
        ("status", Str(row.status.into())),
        ("candidates", Num(row.candidates.to_string())),
        ("detail", Str(row.detail.clone())),
    ])).collect();

    limitations.sort();
    limitations.dedup();
    let mut limitations = limitations;
    limitations.push("A candidate's support score is the weight of the declarations that named it, not a proof that the address begins a function.".to_owned());
    limitations.push("The families that did not observe a candidate are reported as not observed; they are not counted as disagreement.".to_owned());

    Ok(super::object(vec![
        ("artifact", super::object(vec![
            ("path", Str(index.image.path.clone())),
            ("sha256", Str(index.image.digest.clone())),
            ("format", Str(index.image.format.into())),
            ("architecture", Str(index.image.architecture.name().into())),
        ])),
        ("status", Str(status.into())),
        ("candidate_count", Num(candidate_count.to_string())),
        ("returned_count", Num(rows.len().to_string())),
        ("limit", Num(limit.to_string())),
        ("families", Arr(family_json)),
        ("candidates", Arr(candidate_json)),
        ("limitations", super::strings(&limitations)),
    ]))
}

/// The initializer and finalizer addresses the image declares, with the table
/// that declared them.
fn initializer_addresses(index: &Index, outside: &mut BTreeMap<u64, Vec<Discovery>>) -> Result<(usize, String), String> {
    let path = std::fs::canonicalize(&index.image.path).map(|resolved| resolved.to_string_lossy().into_owned()).unwrap_or_else(|_| index.image.path.clone());
    let request = super::object(vec![
        ("path", Str(path)),
        ("limit", Num("4096".to_owned())),
    ]);
    let record = crate::calls::initializers::call(&request)?;
    let entries = record.get("normalized_result").and_then(|value| value.get("entries")).and_then(|value| value.array()).map(|rows| rows.to_vec()).unwrap_or_default();
    let mut declared: BTreeMap<u64, String> = BTreeMap::new();
    for entry in &entries {
        let kind = entry.get("kind").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned();
        let Some(raw) = entry.get("value_va").ok().and_then(|value| value.text().ok()) else { continue; };
        let Some(address) = parse_address(raw) else { continue; };
        declared.entry(address).or_insert_with(|| kind.clone());
    }
    let count = declared.len();
    for (address, kind) in &declared {
        outside.entry(*address).or_default().push(Discovery { signal: "init_fini_array", detail: format!("an {kind} table entry names this start"), count: None });
    }
    Ok((count, format!("{count} initializer table entries name a start")))
}

/// The text and the known constants the body of a candidate references.
fn reference_detail(index: &Index, address: u64) -> Option<String> {
    let procedure = index.procedure(address).ok()?;
    let mut texts = 0usize;
    let mut constants: Vec<&'static str> = Vec::new();
    for edge in procedure.edges.iter().filter(|edge| edge.kind == EdgeKind::Data) {
        let Some(window) = data_window(index, edge.target) else { continue; };
        if is_text(&window) { texts += 1; continue; }
        if let Some(name) = known_constant(&window) {
            if !constants.contains(&name) { constants.push(name); }
        }
    }
    if texts == 0 && constants.is_empty() { return None; }
    let mut parts: Vec<String> = Vec::new();
    if texts > 0 { parts.push(format!("{texts} reference{} reach text", if texts == 1 { "" } else { "s" })); }
    if !constants.is_empty() {
        parts.push(format!("{} reference{} reach {}", constants.len(), if constants.len() == 1 { "" } else { "s" }, constants.join(" and ")));
    }
    Some(parts.join(" and "))
}

/// The bytes a data address holds, read from the image.
fn data_window(index: &Index, address: u64) -> Option<Vec<u8>> {
    let segment = index.image.segments.iter().find(|segment| !segment.executable && address >= segment.start && address < segment.start.saturating_add(segment.memory_size))?;
    let delta = address.checked_sub(segment.start)?;
    if delta >= segment.file_size { return None; }
    let offset = usize::try_from(segment.file_offset).ok()?.checked_add(usize::try_from(delta).ok()?)?;
    let available = usize::try_from(segment.file_size).ok()?.saturating_sub(usize::try_from(delta).ok()?);
    let length = available.min(DATA_WINDOW);
    index.image.bytes.get(offset..offset.checked_add(length)?).map(|bytes| bytes.to_vec())
}

/// Whether the bytes at a referenced data address are text.
fn is_text(window: &[u8]) -> bool {
    let end = window.iter().position(|byte| *byte == 0).unwrap_or(window.len());
    let text = &window[..end];
    text.len() >= 4 && text.iter().all(|byte| (0x20..0x7f).contains(byte))
}

/// The known cryptographic constant the bytes at a referenced data address
/// hold, if any.
fn known_constant(window: &[u8]) -> Option<&'static str> {
    KNOWN_CONSTANTS.iter()
        .find(|(_, bytes)| contains(window, bytes))
        .map(|(name, _)| *name)
}

fn contains(window: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > window.len() { return false; }
    window.windows(needle.len()).any(|slice| slice == needle)
}

/// Whether the address lies in executable code.
fn in_executable(index: &Index, address: u64) -> bool {
    index.image.segments.iter().any(|segment| segment.executable && address >= segment.start && address < segment.start.saturating_add(segment.file_size))
}

/// The position of a family in the chain order.
fn family_rank(signal: &str) -> usize {
    FAMILIES.iter().position(|family| family.0 == signal).unwrap_or(FAMILIES.len())
}

/// The weight a family carries.
fn weight_of(signal: &str) -> f64 {
    FAMILIES.iter().find(|family| family.0 == signal).map(|family| family.1).unwrap_or(0.0)
}

/// The support score of a candidate: the weight of the families that observed
/// it.
fn support_of(steps: &[Discovery]) -> f64 {
    steps.iter().map(|step| weight_of(step.signal)).sum()
}

/// The confidence that follows from how many independent declarations
/// agreed.
fn confidence_of(families: usize) -> &'static str {
    if families == 0 { "none" } else if families == 1 { "low" } else if families == 2 { "medium" } else { "high" }
}

/// The provenance chain of a candidate, in the order the families are read.
fn chain_text(steps: &[Discovery]) -> String {
    let phrases: Vec<String> = steps.iter().map(|step| phrase_for(step.signal, step.count)).collect();
    if phrases.is_empty() { return "no declaration named this start".to_owned(); }
    let mut text = String::from("discovered by: ");
    for (number, phrase) in phrases.iter().enumerate() {
        if number > 0 { text.push_str(", then "); }
        text.push_str(phrase);
    }
    text
}

/// The phrase a family contributes to the provenance chain.
fn phrase_for(signal: &str, count: Option<usize>) -> String {
    match signal {
        "symbol_entry" => "an entry in the symbol table".to_owned(),
        "pdata_exception_table" => "an entry in the exception table".to_owned(),
        "elf_unwind_table" => "an entry in the unwind frame records".to_owned(),
        "init_fini_array" => "an entry in an initializer table".to_owned(),
        "image_entry" => "the image entry point".to_owned(),
        "call_target" => match count {
            Some(1) => "1 call site".to_owned(),
            Some(number) => format!("{number} call sites"),
            None => "a call site".to_owned(),
        },
        "jump_target" => match count {
            Some(1) => "1 unconditional branch".to_owned(),
            Some(number) => format!("{number} unconditional branches"),
            None => "an unconditional branch".to_owned(),
        },
        "code_shape" => "a code shape match".to_owned(),
        "signature_hit" => "a library signature match".to_owned(),
        "string_constant_xref" => "a reference to text or a known constant".to_owned(),
        _ => "an unrecorded declaration".to_owned(),
    }
}

/// A weight is reported with six decimals and the trailing zeros trimmed, so
/// the same observation always produces the same text.
fn weight_text(value: f64) -> String {
    let rounded = (value * 1_000_000.0).round() / 1_000_000.0;
    let text = format!("{rounded:.6}");
    let trimmed = text.trim_end_matches('0').trim_end_matches('.');
    if trimmed.is_empty() { "0".to_owned() } else { trimmed.to_owned() }
}

/// The number of candidates a ranking returns.
fn read_limit(args: &Json) -> Result<usize, String> {
    match args.get("limit") {
        Err(_) => Ok(DEFAULT_LIMIT),
        Ok(Num(raw)) => {
            let value = raw.parse::<usize>().map_err(|_| "limit must be a whole number".to_owned())?;
            if value == 0 || value > MAX_LIMIT { return Err(format!("limit must be from 1 through {MAX_LIMIT}")); }
            Ok(value)
        }
        Ok(_) => Err("limit must be a whole number".to_owned()),
    }
}

/// The library files a signature match reads.
fn read_libraries(args: &Json) -> Result<Vec<PathBuf>, String> {
    match args.get("libraries") {
        Err(_) => Ok(Vec::new()),
        Ok(Arr(items)) => {
            if items.len() > MAX_LIBRARY_FILES { return Err(format!("libraries holds at most {MAX_LIBRARY_FILES} paths")); }
            let mut paths = Vec::new();
            for item in items.iter() {
                let text = item.text().map_err(|_| "a libraries entry must be a file path".to_owned())?;
                if text.is_empty() { return Err("a libraries entry is empty".to_owned()); }
                paths.push(PathBuf::from(text));
            }
            Ok(paths)
        }
        Ok(_) => Err("libraries must be an array of file paths".to_owned()),
    }
}

/// An address written the way the image tables write it.
fn parse_address(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let digits = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")).unwrap_or(trimmed);
    u64::from_str_radix(digits, 16).ok()
}
