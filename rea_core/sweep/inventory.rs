//! The per-format inventory builders: the enumeration one prepare runs
//! over the artifact's bytes, producing the sweep plan the job stores.
//!
//! Every builder reads the artifact once, hashes it, and enumerates the
//! units the shipped format tools can select — nothing more and nothing
//! less, so a slice item always names something the shipped tool accepts:
//!
//! - CIL: every MethodDef row of the image, keyed by its 0x06xxxxxx token.
//! - DEX: every method of every class the package's DEX images define, with
//!   the overload selector `decompile_dex_method` needs. A class defined
//!   more than once across the images is excluded, because that tool has no
//!   dex selector and would refuse it; the exclusion is recorded.
//! - JVM: every method of every class member of a .jar/.zip archive, or of
//!   a direct .class file.
//! - WASM: every defined function of the module, keyed by its global
//!   function index. Imports are excluded — they have no body to decompile —
//!   and the exclusion is recorded.
//!
//! The inventory is capped at `store::MAX_INVENTORY` rows; a cap is
//! recorded as `capped` plus a note, never dropped silently.

use std::io::Read;
use std::path::Path;

use super::store::{Prepared, MAX_INVENTORY};
use crate::Json;
use crate::Json::{Bool, Null};
use crate::Result;

/// Build the inventory of one format over one artifact.
pub(super) fn build(format: &str, path: &str) -> Result<Prepared> {
    if path.contains('\0') {
        return Err("path contains a NUL byte.".into());
    }
    if !Path::new(path).is_file() {
        return Err(format!("the sweep target is not a file: {path}"));
    }
    match format {
        "cil" => cil(path),
        "dex" => dex(path),
        "jvm" => jvm(path),
        "wasm" => wasm(path),
        other => Err(format!(
            "{other} is not a sweep format; the formats are cil, dex, jvm and wasm"
        )),
    }
}

/// Read one artifact up to the bound its shipped reader enforces.
fn read_bounded(path: &str, limit: usize) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path)
        .map_err(|error| format!("{path} could not be opened: {error}"))?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{path} could not be read: {error}"))?;
    if bytes.len() > limit {
        return Err(format!(
            "{path} is larger than the reader bound of {limit} bytes."
        ));
    }
    Ok(bytes)
}

/// One inventory row set, capped at the bound; the cap is reported, never
/// dropped silently.
fn cap(mut rows: Vec<Json>) -> (Vec<Json>, bool) {
    if rows.len() > MAX_INVENTORY {
        rows.truncate(MAX_INVENTORY);
        (rows, true)
    } else {
        (rows, false)
    }
}

// ---------------------------------------------------------------------------
// CIL
// ---------------------------------------------------------------------------

fn cil(path: &str) -> Result<Prepared> {
    let bytes = read_bounded(path, crate::cil::image::MAX_IMAGE_BYTES)?;
    let sha256 = crate::plist::sha256(&bytes);
    let image = crate::cil::image::Image::parse(bytes.clone())
        .map_err(|error| format!("the image could not be parsed: {error}"))?;
    let total = image.method_count();
    let take = total.min(MAX_INVENTORY);
    let mut rows: Vec<Json> = Vec::new();
    for rid in 1..=take {
        let token = 0x0600_0000u32 | rid as u32;
        let Some(method) = image.method_by_token(token) else {
            continue;
        };
        let key = format!("{token:#010x}");
        rows.push(crate::plist::obj(vec![
            ("key", crate::plist::s(&key)),
            ("method_token", crate::plist::s(&key)),
            ("name", crate::plist::s(&method.name)),
            (
                "declaring_type",
                match image.declaring_type(rid) {
                    Some(declaring) => crate::plist::s(&declaring),
                    None => Null,
                },
            ),
            ("has_body", Bool(method.rva != 0)),
        ]));
    }
    let (rows, capped) = cap(rows);
    let mut notes = Vec::new();
    if capped {
        notes.push(format!(
            "the image holds {total} MethodDef rows; the inventory is capped at {MAX_INVENTORY} and the sweep covers the first {MAX_INVENTORY} in row order"
        ));
    }
    Ok(Prepared {
        rows,
        total,
        capped,
        sha256,
        notes,
    })
}

// ---------------------------------------------------------------------------
// DEX
// ---------------------------------------------------------------------------

fn dex(path: &str) -> Result<Prepared> {
    let (rows, sha256, mut notes) = crate::apk::sweep_dex_inventory(path)?;
    let total = rows.len();
    let (rows, capped) = cap(rows);
    if capped {
        notes.push(format!(
            "the package defines {total} sweepable methods; the inventory is capped at {MAX_INVENTORY}"
        ));
    }
    Ok(Prepared {
        rows,
        total,
        capped,
        sha256,
        notes,
    })
}

// ---------------------------------------------------------------------------
// JVM
// ---------------------------------------------------------------------------

fn jvm(path: &str) -> Result<Prepared> {
    use crate::jvm::{archive, class_file};
    let bytes = read_bounded(path, crate::jvm::MAX_ARCHIVE_BYTES)?;
    let sha256 = crate::plist::sha256(&bytes);
    let mut notes = Vec::new();
    // One plan: either the archive's class members or the single class file.
    let direct = bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]);
    let entries: Vec<(Option<String>, String)> = if direct {
        vec![(None, path.to_owned())]
    } else if archive::looks_like_archive(&bytes) {
        let listed = archive::class_entries(&bytes)?;
        if listed.is_empty() {
            return Err("the archive holds no class member.".into());
        }
        listed
            .into_iter()
            .map(|name| (Some(name.clone()), name))
            .collect()
    } else {
        return Err("the file is neither a Java class file nor a ZIP-family archive.".into());
    };
    let total_hint: usize = entries.len();
    let mut rows: Vec<Json> = Vec::new();
    let mut total = 0usize;
    for (entry, label) in &entries {
        let class_bytes = match entry {
            Some(name) => archive::extract(&bytes, name)?,
            None => bytes.clone(),
        };
        let class = class_file::parse(&class_bytes)
            .map_err(|error| format!("the class {label} could not be parsed: {error}"))?;
        for (index, method) in class.methods.iter().enumerate() {
            total += 1;
            if rows.len() >= MAX_INVENTORY {
                continue;
            }
            let key = format!("{label}|{index}");
            rows.push(crate::plist::obj(vec![
                ("key", crate::plist::s(&key)),
                (
                    "entry",
                    match entry {
                        Some(name) => crate::plist::s(name),
                        None => Null,
                    },
                ),
                ("class_label", crate::plist::s(label)),
                ("method_name", crate::plist::s(&method.name)),
                ("descriptor", crate::plist::s(&method.descriptor)),
                ("method_index", crate::plist::n_u64(index as u64)),
                ("has_code", Bool(method.code.is_some())),
            ]));
        }
    }
    let capped = total > MAX_INVENTORY;
    if capped {
        notes.push(format!(
            "the archive holds {total} methods across {total_hint} class members; the inventory is capped at {MAX_INVENTORY}"
        ));
    }
    Ok(Prepared {
        rows,
        total,
        capped,
        sha256,
        notes,
    })
}

// ---------------------------------------------------------------------------
// WASM
// ---------------------------------------------------------------------------

fn wasm(path: &str) -> Result<Prepared> {
    let bytes = read_bounded(path, crate::wasm_body::MAX_WASM_BYTES)?;
    let sha256 = crate::plist::sha256(&bytes);
    let module = crate::wasm_body::module::parse(&bytes)
        .map_err(|error| format!("the module could not be parsed: {error}"))?;
    let imports = module.imports.len();
    let defined = module.defined_count();
    let total = defined;
    let take = defined.min(MAX_INVENTORY);
    let mut rows: Vec<Json> = Vec::new();
    for defined_index in 0..take {
        let global = (imports + defined_index) as u32;
        let key = global.to_string();
        rows.push(crate::plist::obj(vec![
            ("key", crate::plist::s(&key)),
            ("function_index", crate::plist::n_u64(global as u64)),
            (
                "name",
                match module.name_of_global(global) {
                    Some(name) => crate::plist::s(name),
                    None => Null,
                },
            ),
            (
                "has_signature",
                Bool(module.signature_of_global(global).is_some()),
            ),
        ]));
    }
    let mut notes = Vec::new();
    if imports > 0 {
        notes.push(format!(
            "the module imports {imports} functions; imports have no body, so the sweep covers the {defined} defined functions only"
        ));
    }
    if defined > MAX_INVENTORY {
        notes.push(format!(
            "the module defines {defined} functions; the inventory is capped at {MAX_INVENTORY}"
        ));
    }
    Ok(Prepared {
        rows,
        total,
        capped: defined > MAX_INVENTORY,
        sha256,
        notes,
    })
}

