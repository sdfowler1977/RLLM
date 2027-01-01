//! Per-artifact navigation and analysis notes. Artifact files are read-only.
use crate::application::{self, incremental_digest::Digest, LoadRegion, LoadSymbol, MappedImage};
use crate::x86_decode::{self, Flow, Machine};
use crate::{field, obj, parse, s, Json, Result};
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet};
use std::cell::Cell;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

pub const TOOLS: &[&str] = &[
    "binary_session", "binary_overview", "open_binary", "close_binary", "current_document", "current_address",
    "current_procedure", "set_current_document", "goto_address", "next_address", "prev_address",
    "list_documents", "address_name", "set_address_name", "set_addresses_names",
    "comment", "inline_comment", "set_comment", "set_inline_comment",     "list_bookmarks",
    "set_bookmark", "unset_bookmark", "get_navigation_context", "address_to_file_offset",
    "list_segments", "read_bytes", "list_names", "list_procedures", "procedure_address",
    "inspect_native_load_image", "list_architectures",
];

const PREFIX_LIMIT: usize = 4 * 1024 * 1024;
const STORE_LIMIT: u64 = 8 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub struct SessionDb {
    root: PathBuf,
    active: Option<Document>,
    evidence_records: BTreeMap<String, Json>,
    unknown_revisions: BTreeMap<(String, u64), Json>,
}

thread_local! {
    static DISPATCH_SESSION: Cell<*const Mutex<SessionDb>> = const { Cell::new(std::ptr::null()) };
}

/// The active document made available to a lane call.
#[derive(Clone, Debug)]
pub struct ActiveDocument {
    pub path: PathBuf,
    pub name: String,
}

/// Bind the connection's session database while a lane handler runs.
pub(crate) struct DispatchSessionBinding {
    previous: *const Mutex<SessionDb>,
}

pub(crate) fn bind_dispatch_session(db: &Mutex<SessionDb>) -> DispatchSessionBinding {
    let previous = DISPATCH_SESSION.with(|current| current.replace(db as *const Mutex<SessionDb>));
    DispatchSessionBinding { previous }
}

impl Drop for DispatchSessionBinding {
    fn drop(&mut self) {
        DISPATCH_SESSION.with(|current| current.set(self.previous));
    }
}

/// Access the current connection's SessionDb within a dispatched lane call.
/// The callback's result cannot borrow from the database past the call.
pub fn with_current_session<T>(call: impl for<'a> FnOnce(&'a Mutex<SessionDb>) -> T) -> Option<T> {
    DISPATCH_SESSION.with(|current| {
        let db = current.get();
        if db.is_null() {
            None
        } else {
            // The dispatcher keeps the owning connection alive until the lane
            // call returns, and the binding guard is scoped to that call.
            Some(call(unsafe { &*db }))
        }
    })
}

/// Return the selected document for the current dispatched lane call.
pub fn active_document() -> Option<ActiveDocument> {
    with_current_session(|db| {
        let db = db.lock().unwrap_or_else(|poison| poison.into_inner());
        db.active.as_ref().map(|document| ActiveDocument {
            path: document.path.clone(),
            name: document.name().to_owned(),
        })
    }).flatten()
}

/// The connection's own data root for the current dispatched lane call —
/// the directory the service was started with, including a `--data-dir`
/// override. `None` when no session is bound, so a caller can fall back to
/// its own default. Lanes that write durable state off the connection root
/// (the sweep job store) root off this, so their files land where the
/// service's own documents do.
pub fn data_root() -> Option<PathBuf> {
    with_current_session(|db| {
        let db = db.lock().unwrap_or_else(|poison| poison.into_inner());
        db.root.clone()
    })
}

struct Document {
    path: PathBuf,
    caller_path: String,
    sha256: String,
    format: &'static str,
    architecture: &'static str,
    byte_len: u64,
    regions: Vec<LoadRegion>,
    ranges: Vec<Range<u64>>,
    mappings_complete: bool,
    symbols: Vec<LoadSymbol>,
    symbol_refusal: Option<String>,
    symbol_coverage: String,
    symbols_reconciled: bool,
    entry: u64,
    address: u64,
}

#[derive(Clone, Default)]
struct Note {
    name: Option<String>,
    comment: Option<String>,
    inline: Option<String>,
    bookmark: Option<Option<String>>,
}

type Notes = BTreeMap<u64, Note>;

impl SessionDb {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            active: None,
            evidence_records: BTreeMap::new(),
            unknown_revisions: BTreeMap::new(),
        }
    }
}

impl Drop for SessionDb {
    fn drop(&mut self) {
        if let Some(path) = self.active.as_ref().map(|doc| doc.path.to_string_lossy().into_owned()) {
            self.active = None;
            publish_close(&path);
            bind_open_document(&self.root, None);
        }
    }
}

impl SessionDb {

    /// Export all authenticated Evidence and residual-unknown revisions owned
    /// by this connection, in deterministic identity and revision order.
    pub fn export_evidence_bundle(&self) -> Json {
        obj(vec![
            ("records", Arr(self.evidence_records.values().cloned().collect())),
            ("unknowns", Arr(self.unknown_revisions.values().cloned().collect())),
        ])
    }

    /// Merge bundle values that have already passed Evidence authentication.
    /// Unknown revisions with the same identity and revision must agree.
    pub(crate) fn merge_evidence_bundle(&mut self, records: Vec<Json>, unknowns: Vec<Json>) -> Result<(usize, usize)> {
        let mut pending_unknowns = Vec::new();
        for unknown in &unknowns {
            let id = unknown.get("unknown_id")?.text()?.to_owned();
            let revision = unknown.get("revision")?.text().ok()
                .and_then(|raw| raw.parse::<u64>().ok())
                .or_else(|| match unknown.get("revision") { Ok(Json::Num(raw)) => raw.parse::<u64>().ok(), _ => None })
                .ok_or("Residual unknown revision number is invalid")?;
            let key = (id, revision);
            if let Some(previous) = self.unknown_revisions.get(&key) {
                if previous.get("revision_digest")? != unknown.get("revision_digest")? {
                    return Err("Residual unknown registry mutation failed: integrity".into());
                }
            } else {
                pending_unknowns.push((key, unknown.clone()));
            }
        }
        let records_added = records.iter().filter(|record| {
            record.get("evidence_id").and_then(Json::text).ok().is_some_and(|id| !self.evidence_records.contains_key(id))
        }).count();
        let unknowns_added = pending_unknowns.len();
        for record in records {
            let id = record.get("evidence_id")?.text()?.to_owned();
            self.evidence_records.entry(id).or_insert(record);
        }
        for (key, unknown) in pending_unknowns {
            self.unknown_revisions.entry(key).or_insert(unknown);
        }
        Ok((records_added, unknowns_added))
    }

    /// Clear only portable investigation values; target navigation remains open.
    pub(crate) fn clear_evidence_bundle(&mut self) -> (usize, usize) {
        let counts = (self.evidence_records.len(), self.unknown_revisions.len());
        self.evidence_records.clear();
        self.unknown_revisions.clear();
        counts
    }

    pub fn has_tool(name: &str) -> bool {
        TOOLS.contains(&name)
    }

    pub fn path(&self) -> Result<&Path> {
        self.active.as_ref().map(|doc| doc.path.as_path()).ok_or("No binary is open".into())
    }

    pub fn call(
        &mut self, tool: &str, args: &Json,
        cancelled: &impl Fn() -> bool, progress: &mut impl FnMut(u64, u64),
    ) -> Result<Json> {
        match tool {
            "binary_session" => return self.binary_session(args, cancelled, progress),
            "open_binary" => {
                let doc = Document::open(args, cancelled, progress)?;
                check_cancelled(cancelled)?;
                let path = doc.path.to_string_lossy().into_owned();
                let previous = self.active.as_ref().map(|active| active.path.to_string_lossy().into_owned());
                if previous.as_deref() == Some(path.as_str()) {
                    refresh_binding(&path)?;
                } else {
                    self.active = None;
                    if let Some(previous) = previous {
                        publish_close(&previous);
                    }
                    if let Err(error) = publish_open(&path) {
                        return Err(error);
                    }
                }
                let identity = doc.identity();
                self.active = Some(doc);
                bind_open_document(&self.root, Some(path.as_str()));
                return Ok(wrapped(identity));
            }
            "close_binary" => {
                if args.get("snapshot_path").is_ok() {
                    return Err("Evidence snapshots are not supported by the local session provider".into());
                }
                if let Some(path) = self.active.as_ref().map(|doc| doc.path.to_string_lossy().into_owned()) {
                    publish_close(&path);
                }
                self.active = None;
                bind_open_document(&self.root, None);
                return Ok(wrapped(Null));
            }
            "inspect_native_load_image" | "list_architectures" => {
                let doc = self.active.as_ref().ok_or("No binary is open")?;
                if let Some(name) = optional(args, "document")? {
                    if name != doc.name() && name != doc.path.to_string_lossy() && name != doc.caller_path {
                        return Err(format!("Document is not open: {name}"));
                    }
                }
                let path = doc.path.to_string_lossy().into_owned();
                return publish_and_inspect(&path, tool, args, cancelled);
            }
            "list_documents" if self.active.is_none() => {
                return Ok(obj(vec![("normalized_result", Arr(Vec::new()))]));
            }
            _ => {}
        }

        let doc = self.active.as_mut().ok_or("No binary is open")?;
        if let Some(name) = optional(args, "document")? {
            if name != doc.name() && name != doc.path.to_string_lossy() && name != doc.caller_path {
                return Err(format!("Document is not open: {name}"));
            }
        }

        let value = match tool {
            "list_documents" => Arr(vec![s(doc.name())]),
            "current_document" | "set_current_document" => s(doc.name()),
            "current_address" => address(doc.address),
            "current_procedure" => s(doc.procedure().ok_or("No containing procedure is known at the current address")?),
            "get_navigation_context" => return Ok(wrapped(obj(vec![
                ("document", s(doc.name())),
                ("address", address(doc.address)),
                ("procedure", doc.procedure().map_or(Null, s)),
            ]))),
            "goto_address" => {
                let selected = doc.resolve(field(args, "address")?)?;
                doc.address = selected;
                address(selected)
            }
            "next_address" | "prev_address" => {
                let at = doc.selected_address(args)?;
                let notes = load_notes(&self.root.join(format!("{}.json", doc.sha256)))?;
                let next = doc.adjacent_object(tool == "next_address", at, &notes)?;
                doc.address = next;
                address(next)
            }
            "address_to_file_offset" => {
                let at = doc.selected_address(args)?;
                Num(doc.file_offset(at)?.to_string())
            }
            "read_bytes" => return read_mapped(doc, args, cancelled, progress),
            "list_names" | "list_procedures" => {
                let notes = load_notes(&self.root.join(format!("{}.json", doc.sha256)))?;
                return symbol_rows(doc, tool, args, &notes);
            }
            "procedure_address" => {
                let selected = doc.resolve(field(args, "procedure")?)?;
                address(selected)
            }
            "binary_overview" => return binary_overview(doc, args),
            "list_segments" => {
                let mut range_overflow = false;
                let segments = doc.regions.iter().map(|region| {
                    let end = match region.address.checked_add(region.memory_size) {
                        Some(end) => address(end),
                        None => {
                            range_overflow = true;
                            Null
                        }
                    };
                    if region.offset.checked_add(region.file_size).is_none() {
                        range_overflow = true;
                    }
                    obj(vec![
                        ("address", address(region.address)),
                        ("end", end),
                        ("size", Num(region.memory_size.to_string())),
                        ("file_offset", Num(region.offset.to_string())),
                        ("file_size", Num(region.file_size.to_string())),
                        ("executable", Bool(region.executable)),
                    ])
                }).collect();
                let complete = doc.mappings_complete && !range_overflow;
                obj(vec![
                    ("segments", Arr(segments)),
                    ("mappings_complete", Bool(complete)),
                    ("limitations", if complete {
                        Arr(Vec::new())
                    } else if range_overflow {
                        Arr(vec![s("A mapped range overflowed and was not treated as a complete address span.")])
                    } else {
                        Arr(vec![s("Mapped regions are incomplete. Addresses outside the examined image are not listed.")])
                    }),
                ])
            },
            "address_name" | "comment" | "inline_comment" | "list_bookmarks" |
            "set_address_name" | "set_addresses_names" | "set_comment" |
            "set_inline_comment" | "set_bookmark" | "unset_bookmark" => {
                return notes_call(&self.root, doc, tool, args, cancelled);
            }
            _ => return Err(format!("{tool} is not implemented in this build")),
        };
        Ok(doc.observation(tool, args, value.clone(), value))
    }
}


impl Document {
    fn open(args: &Json, cancelled: &impl Fn() -> bool, progress: &mut impl FnMut(u64, u64)) -> Result<Self> {
        for key in ["snapshot_path", "flash_offset", "partition_table_offset"] {
            if args.get(key).is_ok() {
                return Err(format!("{key} is not supported by the local binary reader"));
            }
        }
        if !matches!(optional(args, "provider_id")?, None | Some("auto" | "local")) {
            return Err("The selected provider is unavailable in this build".into());
        }
        let caller_path = field(args, "path")?.to_owned();
        let path = match PathBuf::from(&caller_path).canonicalize() {
            Ok(path) => plain_extended_path(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(missing_target_error(&caller_path));
            }
            Err(error) => return Err(io_error(error)),
        };
        if !fs::metadata(&path).map_err(io_error)?.is_file() {
            return Err("Expected a regular binary file".into());
        }
        let mut file = File::open(&path).map_err(io_error)?;
        let original = file.metadata().map_err(io_error)?;
        let total = original.len();
        let mut prefix = Vec::new();
        let mut digest = Digest::new();
        let mut examined = 0u64;
        let mut buffer = [0; 64 * 1024];
        let mut reported = 0;
        while examined < total {
            check_cancelled(cancelled)?;
            let count = (total - examined).min(buffer.len() as u64) as usize;
            let read = file.read(&mut buffer[..count]).map_err(io_error)?;
            if read == 0 {
                return Err("Binary length changed while opening".into());
            }
            digest.update(&buffer[..read])?;
            let keep = read.min(PREFIX_LIMIT.saturating_sub(prefix.len()));
            prefix.extend_from_slice(&buffer[..keep]);
            examined += read as u64;
            let stride = (total / 128).max(1024 * 1024);
            if examined < total && stride > 0 && examined / stride > reported {
                reported = examined / stride;
                progress(examined, total);
            }
        }
        let final_metadata = file.metadata().map_err(io_error)?;
        if total != final_metadata.len() || original.modified().ok() != final_metadata.modified().ok() {
            return Err("Binary changed while opening".into());
        }

        let complete = total == prefix.len() as u64;
        let format_arg = optional(args, "format")?;
        let architecture_arg = optional(args, "architecture")?;
        let entry_arg = optional(args, "entry_point")?.map(parse_address).transpose()?;
        let (format, architecture, entry, mapped) = match format_arg {
            Some("raw-binary") => {
                let architecture = match architecture_arg {
                    Some("6502") => "6502", Some("x86") => "x86", Some("x86_64") => "x86_64",
                    Some("arm") => "arm", Some("arm64") => "arm64", Some("m68k") => "m68k",
                    _ => return Err("Raw binary requires a supported architecture".into()),
                };
                let entry = entry_arg.ok_or("Raw binary requires entry_point")?;
                ("raw-binary", architecture, Some(entry), MappedImage {
                    regions: vec![LoadRegion {
                        address: entry, offset: 0, file_size: total, memory_size: total, executable: true,
                    }],
                    mappings_complete: true,
                })
            }
            Some(other) => return Err(format!("The local binary reader does not support explicit format {other}")),
            None if prefix.starts_with(b"\x7fELF") => {
                let (architecture, entry) = elf_identity(&prefix)?;
                let mapped = application::elf_regions(&prefix, complete, total, cancelled)?;
                ("elf", architecture, Some(entry), mapped)
            }
            None if prefix.starts_with(b"MZ") => {
                let (architecture, image_base, entry_rva) = pe_identity(&prefix)?;
                let mut mapped = application::pe_regions(&prefix, complete, total, cancelled)?;
                for region in &mut mapped.regions {
                    region.address = image_base.checked_add(region.address)
                        .ok_or("PE mapped address overflow")?;
                }
                let entry = image_base.checked_add(entry_rva)
                    .ok_or("PE entry address overflow")?;
                ("pe", architecture, Some(entry), mapped)
            }
            None if application::macho_recognized(&prefix) => {
                let (architecture, entry, regions) = mach_layout(&prefix)?;
                let mappings_complete = regions_fit(&regions, complete, total);
                ("mach-o", architecture, entry, MappedImage { regions, mappings_complete })
            }
            None if prefix.starts_with(b"PK\x03\x04")
                || prefix.starts_with(b"PK\x05\x06")
                || prefix.starts_with(b"PK\x07\x08") => {
                check_cancelled(cancelled)?;
                if total != 0 {
                    progress(total, total);
                }
                return Ok(Self {
                    path,
                    caller_path,
                    sha256: digest.finish(),
                    byte_len: total,
                    format: "zip",
                    architecture: "",
                    regions: Vec::new(),
                    ranges: Vec::new(),
                    mappings_complete: false,
                    symbols: Vec::new(),
                    symbol_refusal: None,
                    symbol_coverage: String::new(),
                    symbols_reconciled: false,
                    entry: 0,
                    address: 0,
                });
            }
            None => return Err("No supported binary format was identified".into()),
        };
        let regions = mapped.regions;
        let mappings_complete = mapped.mappings_complete && regions_fit(&regions, true, total);
        if architecture_arg.is_some_and(|requested| requested != architecture) {
            return Err("Requested architecture does not match the binary".into());
        }

        let mut dropped_range = false;
        let mut spans: Vec<_> = regions.iter().filter_map(|region| {
            if region.memory_size == 0 {
                return None;
            }
            match region.address.checked_add(region.memory_size) {
                Some(end) if end > region.address => Some(region.address..end),
                _ => {
                    dropped_range = true;
                    None
                }
            }
        }).collect();
        spans.sort_by_key(|range| range.start);
        let mut ranges: Vec<Range<u64>> = Vec::new();
        for span in spans {
            if let Some(last) = ranges.last_mut().filter(|last| span.start <= last.end) {
                last.end = last.end.max(span.end);
            } else {
                ranges.push(span);
            }
        }

        let initial = entry_arg.or(entry).filter(|at| ranges.iter().any(|r| r.contains(at)));
        if entry_arg.is_some() && initial.is_none() {
            return Err("Requested entry point is outside mapped regions".into());
        }
        let entry = initial.or_else(|| regions.iter().find(|r| r.executable && r.memory_size > 0).map(|r| r.address))
            .or_else(|| ranges.first().map(|r| r.start)).ok_or("No mapped addresses were observed")?;
        let (symbols, symbol_refusal, symbol_coverage, symbols_reconciled) = if format == "raw-binary" {
            raw_x86_inventory(&prefix, entry, architecture, complete, cancelled)?
        } else {
            let inventory = application::image_symbols(&prefix);
            let mut symbols = inventory.symbols;
            let mut symbol_refusal = inventory.refusal;
            let mut symbol_coverage = inventory.coverage;
            let mut symbols_reconciled = false;
            let mut native_functions_observed = false;
            if format == "pe" && architecture == "arm64" {
                match pe_arm64_native_functions(&path) {
                    Ok(found) if !found.is_empty() => {
                        for discovered in found {
                            if let Some(existing) = symbols.iter_mut().find(|symbol| symbol.value == discovered.value) {
                                if existing.size == 0 {
                                    existing.size = discovered.size;
                                }
                                if existing.name_display.starts_with("sub_") {
                                    existing.name_display = discovered.name_display;
                                }
                            } else {
                                symbols.push(discovered);
                            }
                        }
                        symbols.sort_by_key(|symbol| (symbol.value, symbol.name_display.clone()));
                        native_functions_observed = true;
                        symbol_refusal = None;
                        symbol_coverage = "PE ARM64 procedure entries were collected from the local exception metadata and decoded executable code; discovery coverage is unknown.".into();
                        symbols_reconciled = true;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        symbol_coverage.push_str(" Native PE procedure discovery was unavailable: ");
                        symbol_coverage.push_str(&error);
                    }
                }
            }
            if !native_functions_observed && symbol_refusal.is_none() {
                let gap = match format {
                    "pe" => pe_export_gap(&prefix, symbols.len()),
                    "elf" => elf_symbol_gap(&prefix),
                    _ => None,
                };
                if let Some(reason) = gap {
                    symbol_refusal = Some(reason.clone());
                    if !symbol_coverage.to_ascii_lowercase().contains("partial") {
                        symbol_coverage.push_str(" Partial: ");
                        symbol_coverage.push_str(&reason);
                    }
                } else if format != "mach-o" {
                    symbols_reconciled = true;
                }
            }
            (symbols, symbol_refusal, symbol_coverage, symbols_reconciled)
        };
        check_cancelled(cancelled)?;
        if total != 0 {
            progress(total, total);
        }
        Ok(Self {
            path, caller_path, sha256: digest.finish(), byte_len: total, format, architecture,
            regions, ranges, mappings_complete: mappings_complete && !dropped_range, symbols, symbol_refusal, symbol_coverage, symbols_reconciled, entry, address: entry,
        })
    }

    fn name(&self) -> &str {
        self.path.file_name().and_then(|name| name.to_str()).unwrap_or(&self.caller_path)
    }

    fn identity(&self) -> Json {
        if self.format == "zip" {
            return obj(vec![
                ("path", s(&self.path.to_string_lossy())),
                ("sha256", s(&self.sha256)),
                ("kind", s("archive")),
                ("format", s("zip")),
                ("architecture", Null),
            ]);
        }
        let mut fields = vec![
            ("path", s(&self.path.to_string_lossy())),
            ("caller_input_path", s(&self.caller_path)),
            ("sha256", s(&self.sha256)),
            ("kind", s("binary")),
            ("format", s(self.format)),
            ("architecture", s(self.architecture)),
        ];
        if self.format == "raw-binary" {
            fields.push(("entry_point", address(self.entry)));
        }
        obj(fields)
    }

    fn resolve(&self, value: &str) -> Result<u64> {
        let at = parse_address(value).or_else(|_| {
            let mut symbols = self.symbols.iter().filter(|symbol| symbol.name_display == value);
            let at = symbols.next().ok_or("Expected a numeric address or known symbol")?.value;
            if symbols.any(|symbol| symbol.value != at) {
                return Err::<u64, String>("Symbol resolves to multiple addresses".into());
            }
            Ok(at)
        })?;
        if !self.ranges.iter().any(|range| range.contains(&at)) {
            return Err(format!("Address {at:#x} is outside mapped regions"));
        }
        Ok(at)
    }

    fn selected_address(&self, args: &Json) -> Result<u64> {
        optional(args, "address")?.map_or(Ok(self.address), |value| self.resolve(value))
    }

    fn file_offset(&self, at: u64) -> Result<u64> {
        let mut offsets = self.regions.iter().filter_map(|region| {
            let delta = at.checked_sub(region.address)?;
            (delta < region.file_size).then(|| region.offset.checked_add(delta)).flatten()
        });
        let offset = offsets.next().ok_or("Address has no file-backed mapping")?;
        if offsets.any(|other| other != offset) {
            return Err("Address has ambiguous file-backed mappings".into());
        }
        Ok(offset)
    }

    /// Bytes that stay inside one file-contiguous virtual mapping.
    /// A later file byte that belongs to another virtual section is not included.
    fn contiguous_file_bytes(&self, at: u64, requested: u64) -> Result<(u64, u64)> {
        let start = self.file_offset(at)?;
        let mut covered = 0u64;
        while covered < requested {
            let va = at.checked_add(covered).ok_or("Read range overflows")?;
            let expected = start.checked_add(covered).ok_or("Read range overflows")?;
            let mut agreed: Option<u64> = None;
            for region in &self.regions {
                let Some(delta) = va.checked_sub(region.address) else { continue };
                if delta >= region.file_size {
                    continue;
                }
                let Some(off) = region.offset.checked_add(delta) else {
                    return Err("Mapped file offset overflows".into());
                };
                if off != expected {
                    if covered == 0 {
                        return Err("Address has ambiguous file-backed mappings".into());
                    }
                    agreed = None;
                    break;
                }
                let remain = region.file_size - delta;
                agreed = Some(agreed.map_or(remain, |current| current.min(remain)));
            }
            let Some(step) = agreed.filter(|step| *step > 0) else { break };
            let room = requested - covered;
            covered = covered.saturating_add(step.min(room));
        }
        if covered == 0 {
            return Err("Address has no file bytes".into());
        }
        Ok((start, covered))
    }

    fn procedure(&self) -> Option<&str> {
        self.symbols.iter().filter(|symbol| {
            self.address.checked_sub(symbol.value).is_some_and(|delta| delta < symbol.size.max(1))
        }).max_by_key(|symbol| symbol.value).map(|symbol| symbol.name_display.as_str())
    }

    fn observation(&self, tool: &str, args: &Json, raw: Json, normalized: Json) -> Json {
        obj(vec![
            ("operation", s(tool)),
            ("parameters", args.clone()),
            ("document", s(self.name())),
            ("artifact_sha256", s(&self.sha256)),
            ("raw_result", raw),
            ("normalized_result", normalized),
        ])
    }
}

impl SessionDb {
    fn binary_session(
        &mut self, args: &Json, cancelled: &impl Fn() -> bool, progress: &mut impl FnMut(u64, u64),
    ) -> Result<Json> {
        for key in ["expected_package_version", "expected_catalog_digest", "expected_server_path"] {
            if args.get(key).is_ok() {
                return Err(format!("{key} is not supported by the local session provider"));
            }
        }
        let detail = match optional(args, "detail")? {
            None | Some("summary") => "summary",
            Some("complete") => "complete",
            Some(other) => return Err(format!("detail must be summary or complete, not {other}")),
        };
        let refresh = match args.get("refresh_candidates") {
            Err(_) => false,
            Ok(Bool(value)) => *value,
            Ok(_) => return Err("refresh_candidates must be a boolean".into()),
        };
        let mut fields = vec![
            ("open", Bool(self.active.is_some())),
            ("binding", self.active.as_ref().map_or(Null, Document::identity)),
            ("provider", s("local")),
            ("package_version", s(crate::mcp_server::PACKAGE_VERSION)),
            ("catalog_digest", s(&crate::mcp_server::catalog_digest())),
            ("data_directory", s(&self.root.to_string_lossy())),
            ("detail", s(detail)),
            ("capabilities", obj(vec![(
                "shared_limitations",
                Arr(vec![s("The local reader is the only provider. It does not select a separate analysis engine or checkpoint mode.")]),
            )])),
            ("analysis_provider_candidates_observed", Bool(refresh)),
            ("omitted_fields", if detail == "summary" {
                Arr(vec![s("diagnostics"), s("candidate_capabilities"), s("tool_flags")])
            } else {
                Arr(Vec::new())
            }),
        ];
        if refresh {
            check_cancelled(cancelled)?;
            let refresh_result = if let Some(doc) = &self.active {
                match confirm_artifact(doc, cancelled, progress) {
                    Ok(()) => obj(vec![
                        ("provider", s("local")),
                        ("available", Bool(true)),
                        ("artifact_matches_open_digest", Bool(true)),
                    ]),
                    Err(error) => obj(vec![
                        ("provider", s("local")),
                        ("available", Bool(true)),
                        ("artifact_matches_open_digest", Bool(false)),
                        ("reason", s(&error)),
                    ]),
                }
            } else {
                obj(vec![
                    ("provider", s("local")),
                    ("available", Bool(true)),
                    ("artifact_matches_open_digest", Null),
                    ("reason", s("No binary is open")),
                ])
            };
            fields.push(("candidate_refresh", refresh_result));
        }
        if detail == "complete" {
            let doc = self.active.as_ref();
            fields.push(("diagnostics", obj(vec![
                ("format", doc.map(|doc| s(doc.format)).unwrap_or(Null)),
                ("architecture", doc.map(|doc| s(doc.architecture)).unwrap_or(Null)),
                ("byte_length", doc.map(|doc| Num(doc.byte_len.to_string())).unwrap_or(Null)),
                ("mappings_complete", doc.map(|doc| Bool(doc.mappings_complete)).unwrap_or(Null)),
                ("symbol_coverage", doc.map(|doc| s(&doc.symbol_coverage)).unwrap_or(Null)),
                ("symbol_refusal", doc.and_then(|doc| doc.symbol_refusal.clone()).map(|text| s(&text)).unwrap_or(Null)),
                ("symbol_count", doc.map(|doc| Num(doc.symbols.len().to_string())).unwrap_or(Num("0".into()))),
            ])));
            fields.push(("candidates", Arr(vec![obj(vec![
                ("id", s("local")),
                ("available", Bool(true)),
                ("selection_source", s("built-in")),
                ("target_support", s("raw-binary, ELF, PE, and thin Mach-O opened from a local path")),
            ])])));
            fields.push(("tool_flags", obj(vec![
                ("session_tools", Num(TOOLS.len().to_string())),
                ("effect", s("reads local files and the session note store")),
            ])));
            fields.push(("tool_availability", obj(vec![
                ("local_reader", Bool(true)),
                ("separate_engine", Bool(false)),
                ("session_tools", Num(TOOLS.len().to_string())),
                ("reason", s("Session tools run in this process. A name with no handler fails only that call.")),
            ])));
            fields.push(("candidate_capabilities", Arr(vec![obj(vec![
                ("id", s("local")),
                ("accepted", Bool(true)),
                ("capabilities", Arr(vec![
                    s("open a local ELF, PE, or thin Mach-O path"),
                    s("navigate mapped addresses"),
                    s("store names, comments, and bookmarks"),
                ])),
            ])])));
            fields.push(("candidate_rejections", Arr(Vec::new())));
            fields.push(("remediation", Arr(vec![
                s("Pass a local file path to open_binary. This reader does not select a separate analysis engine."),
            ])));
        }
        Ok(wrapped(obj(fields)))
    }
}

impl Document {
    fn adjacent_object(&self, forward: bool, at: u64, notes: &Notes) -> Result<u64> {
        let mut starts = Vec::new();
        starts.push(self.entry);
        for region in &self.regions {
            if region.memory_size > 0 {
                starts.push(region.address);
            }
        }
        for symbol in &self.symbols {
            starts.push(symbol.value);
        }
        for &noted in notes.keys() {
            starts.push(noted);
        }
        starts.sort_unstable();
        starts.dedup();
        starts.retain(|start| self.ranges.iter().any(|range| range.contains(start)));
        let selected = if forward {
            starts.into_iter().find(|start| *start > at)
        } else {
            starts.into_iter().rev().find(|start| *start < at)
        };
        selected.ok_or_else(|| {
            if forward { "No later analyzed object" } else { "No earlier analyzed object" }.into()
        })
    }
}

fn notes_call(
    root: &Path, doc: &Document, tool: &str, args: &Json, cancelled: &impl Fn() -> bool,
) -> Result<Json> {
    let path = root.join(format!("{}.json", doc.sha256));
    let mutation = tool.starts_with("set_") || tool == "unset_bookmark";
    let lock = if mutation || root.exists() {
        fs::create_dir_all(root).map_err(io_error)?;
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(root.join(format!("{}.lock", doc.sha256))).map_err(io_error)?;
        // Lock the stable sidecar because writes replace the database file atomically.
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {
                    check_cancelled(cancelled)?;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => return Err(error.to_string()),
            }
        }
        Some(file)
    } else {
        None
    };
    let mut notes = load_notes(&path)?;

    if tool == "list_bookmarks" {
        let mut raw = Vec::new();
        let mut normalized = Vec::new();
        for (&at, note) in &notes {
            let Some(name) = &note.bookmark else { continue };
            let name = name.as_deref().map_or(Null, s);
            normalized.push(obj(vec![("address", address(at)), ("name", name.clone())]));
            raw.push(obj(vec![
                ("address", address(at)), ("name", name),
                ("comment", note.comment.as_deref().map_or(Null, s)),
                ("inline_comment", note.inline.as_deref().map_or(Null, s)),
            ]));
        }
        return Ok(doc.observation(tool, args, Arr(raw), Arr(normalized)));
    }

    if tool == "set_addresses_names" {
        let Obj(names) = args.get("names")? else { return Err("names must be an object".into()) };
        let mut resolved = BTreeMap::new();
        for (key, value) in names {
            let at = doc.resolve(key)?;
            let text = value.text().map_err(|_| format!("Name at {key} must be text"))?;
            if resolved.insert(at, nonempty(text)).is_some() {
                return Err(format!("Multiple names target address {at:#x}"));
            }
        }
        for (&at, name) in &resolved {
            notes.entry(at).or_default().name = name.clone();
        }
        check_cancelled(cancelled)?;
        store_notes(&path, notes)?;
        drop(lock);
        let stored = load_notes(&path)?;
        let results = Arr(resolved.into_iter().map(|(at, name)| {
            let read_back = stored.get(&at).and_then(|note| note.name.clone());
            let ok = read_back == name;
            obj(vec![
                ("address", address(at)),
                ("name", name.as_deref().map_or(Null, s)),
                ("read_back", read_back.as_deref().map_or(Null, s)),
                ("ok", Bool(ok)),
            ])
        }).collect());
        return Ok(doc.observation(tool, args, results.clone(), results));
    }
    let at = doc.selected_address(args)?;
    let note = notes.entry(at).or_default();
    if !mutation {
        let value = match tool {
            "address_name" => note.name.as_deref().or_else(|| {
                doc.symbols.iter().find(|symbol| symbol.value == at).map(|symbol| symbol.name_display.as_str())
            }).map_or(Null, s),
            "comment" => note.comment.as_deref().map_or(Null, s),
            "inline_comment" => note.inline.as_deref().map_or(Null, s),
            _ => unreachable!(),
        };
        return Ok(doc.observation(tool, args, value.clone(), value));
    }
    let expected = match tool {
        "set_address_name" => {
            let name = nonempty(field(args, "name")?);
            note.name = name.clone();
            ("name", name.map_or(Null, |value| s(&value)))
        }
        "set_comment" => {
            let comment = nonempty(field(args, "comment")?);
            note.comment = comment.clone();
            ("comment", comment.map_or(Null, |value| s(&value)))
        }
        "set_inline_comment" => {
            let comment = nonempty(field(args, "comment")?);
            note.inline = comment.clone();
            ("inline_comment", comment.map_or(Null, |value| s(&value)))
        }
        "set_bookmark" => {
            let name = optional(args, "name")?.map(str::to_owned);
            if name.as_deref().is_some_and(|text| text.is_empty()) {
                note.bookmark = Some(None);
                ("bookmark", Null)
            } else {
                note.bookmark = Some(name.clone());
                ("bookmark", name.as_deref().map_or(Null, s))
            }
        }
        "unset_bookmark" => {
            let removed = note.bookmark.take().is_some();
            ("removed", Bool(removed))
        }
        _ => unreachable!(),
    };
    check_cancelled(cancelled)?;
    store_notes(&path, notes)?;
    drop(lock);
    let stored = load_notes(&path)?;
    let saved = stored.get(&at);
    let read_back = match tool {
        "set_address_name" => saved.and_then(|note| note.name.clone()).map_or(Null, |value| s(&value)),
        "set_comment" => saved.and_then(|note| note.comment.clone()).map_or(Null, |value| s(&value)),
        "set_inline_comment" => saved.and_then(|note| note.inline.clone()).map_or(Null, |value| s(&value)),
        "set_bookmark" => saved.and_then(|note| note.bookmark.clone()).map_or(Null, |value| value.map_or(Null, |text| s(&text))),
        "unset_bookmark" => Bool(saved.and_then(|note| note.bookmark.as_ref()).is_none()),
        _ => unreachable!(),
    };
    let ok = read_back == expected.1 || (tool == "unset_bookmark" && read_back == Bool(true));
    let value = obj(vec![
        ("address", address(at)),
        (expected.0, expected.1),
        ("read_back", read_back),
        ("ok", Bool(ok)),
    ]);
    Ok(doc.observation(tool, args, value.clone(), value))
}

fn load_notes(path: &Path) -> Result<Notes> {
    if !path.is_file() {
        recover_aside(path)?;
    }
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Notes::new()),
        Err(error) => return Err(io_error(error)),
    };
    let mut data = String::new();
    file.take(STORE_LIMIT + 1).read_to_string(&mut data).map_err(io_error)?;
    let Obj(records) = parse(&data)? else { return Err("Expected a session database object".into()) };
    records.into_iter().map(|(at, record)| {
        if !matches!(record, Obj(_)) {
            return Err("Expected a session database record".into());
        }
        let bookmark = match record.get("bookmark") {
            Err(_) => None,
            Ok(Null) => Some(None),
            Ok(name) => Some(Some(name.text()?.to_owned())),
        };
        Ok((parse_address(&at)?, Note {
            name: optional(&record, "name")?.map(str::to_owned),
            comment: optional(&record, "comment")?.map(str::to_owned),
            inline: optional(&record, "inline")?.map(str::to_owned),
            bookmark,
        }))
    }).collect()
}

fn store_notes(path: &Path, notes: Notes) -> Result<()> {
    let records = Obj(notes.into_iter().filter_map(|(at, record)| {
        let mut fields = Vec::new();
        for (key, value) in [("name", record.name), ("comment", record.comment), ("inline", record.inline)] {
            if let Some(value) = value {
                fields.push((key, Str(value)));
            }
        }
        if let Some(value) = record.bookmark {
            fields.push(("bookmark", value.map_or(Null, Str)));
        }
        (!fields.is_empty()).then(|| (format!("{at:#x}"), obj(fields)))
    }).collect()).string();
    if records.len() as u64 > STORE_LIMIT {
        return Err("Session database exceeds 8 MiB".into());
    }
    let (mut file, pending) = loop {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let pending = path.with_extension(format!("pending-{}-{sequence}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&pending) {
            Ok(file) => break (file, pending),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(io_error(error)),
        }
    };
    file.write_all(records.as_bytes()).map_err(io_error)?;
    file.sync_all().map_err(io_error)?;
    drop(file);
    replace_file(&pending, path)
}

fn replace_file(pending: &Path, path: &Path) -> Result<()> {
    if replace_in_place(pending, path).is_ok() && path.is_file() {
        return Ok(());
    }
    let previous = path.with_extension(format!("replaced-{}", std::process::id()));
    let had = match fs::metadata(path) {
        Ok(meta) if meta.is_file() => true,
        Ok(_) => return Err("Session database path is not a file".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(io_error(error)),
    };
    if had {
        let _ = fs::remove_file(&previous);
        fs::rename(path, &previous).map_err(io_error)?;
    }
    if let Err(error) = fs::rename(pending, path) {
        if had {
            let _ = fs::rename(&previous, path);
        }
        return Err(io_error(error));
    }
    if had {
        let _ = fs::remove_file(&previous);
    }
    Ok(())
}

fn replace_in_place(pending: &Path, path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
        }
        fn wide(path: &Path) -> Vec<u16> {
            path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
        }
        let from = wide(pending);
        let to = wide(path);
        let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0x1 | 0x8) };
        if ok == 0 {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(pending, path).map_err(io_error)
    }
}

fn recover_aside(path: &Path) -> Result<()> {
    let Some(parent) = path.parent() else { return Ok(()) };
    let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else { return Ok(()) };
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io_error(error)),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let aside = name.starts_with(&format!("{stem}.replaced-")) || name.starts_with(&format!("{stem}.pending-"));
        if !aside {
            continue;
        }
        let modified = entry.metadata().ok().and_then(|meta| meta.modified().ok()).unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        if best.as_ref().is_none_or(|(when, _)| modified >= *when) {
            best = Some((modified, entry.path()));
        }
    }
    if let Some((_, aside)) = best {
        if !path.exists() {
            let _ = replace_in_place(&aside, path);
        }
    }
    Ok(())
}

fn regions_fit(regions: &[LoadRegion], complete: bool, total: u64) -> bool {
    complete && regions.iter().all(|region| {
        region.offset.checked_add(region.file_size).is_some_and(|end| end <= total)
            && (region.memory_size == 0 || region.address.checked_add(region.memory_size).is_some_and(|end| end > region.address))
    })
}


fn elf_identity(bytes: &[u8]) -> Result<(&'static str, u64)> {
    let little = match bytes.get(5) { Some(1) => true, Some(2) => false, _ => return Err("Invalid ELF byte order".into()) };
    let architecture = match word(bytes, 18, 2, little)? {
        3 => "x86", 62 => "x86_64", 40 => "arm", 183 => "arm64", 8 => "mips",
        243 => "riscv", 20 | 21 => "powerpc", 164 => "hexagon", 94 => "xtensa",
        _ => return Err("Unsupported ELF machine".into()),
    };
    let width = match bytes.get(4) { Some(1) => 4, Some(2) => 8, _ => return Err("Invalid ELF class".into()) };
    Ok((architecture, word(bytes, 24, width, little)?))
}

fn pe_identity(bytes: &[u8]) -> Result<(&'static str, u64, u64)> {
    let header = word(bytes, 0x3c, 4, true)? as usize;
    if bytes.get(header..header.saturating_add(4)) != Some(b"PE\0\0") {
        return Err("Invalid PE signature".into());
    }
    let architecture = match word(bytes, header + 4, 2, true)? {
        0x14c => "x86", 0x8664 => "x86_64", 0x1c0 | 0x1c2 | 0x1c4 => "arm",
        0xaa64 | 0xa641 | 0xa64e => "arm64",
        _ => return Err("Unsupported PE machine".into()),
    };
    let optional = header.checked_add(24).ok_or("Invalid PE optional header offset")?;
    let optional_magic = word(bytes, optional, 2, true)?;
    let image_base = match optional_magic {
        0x10b => word(bytes, optional.checked_add(28).ok_or("PE image-base offset overflow")?, 4, true)?,
        0x20b => word(bytes, optional.checked_add(24).ok_or("PE image-base offset overflow")?, 8, true)?,
        _ => return Err("Invalid PE optional-header format".into()),
    };
    Ok((architecture, image_base, word(bytes, optional.checked_add(16).ok_or("PE entry-point offset overflow")?, 4, true)?))
}

fn pe_arm64_native_functions(path: &Path) -> Result<Vec<LoadSymbol>> {
    let rows = crate::procedures::call("search_procedures", &obj(vec![
        ("path", s(&path.to_string_lossy())),
        ("pattern", s(".")),
        ("mode", s("regex")),
        ("case_sensitive", Bool(true)),
    ]))?;
    let mut symbols = Vec::new();
    for row in rows.array()? {
        let address = row.get("address")?.text()?;
        let value = parse_address(address)?;
        let name = row.get("value")?.text()?.to_owned();
        if name.is_empty() {
            continue;
        }
        symbols.push(LoadSymbol {
            name_display: name,
            value,
            size: 0,
            kind: "function",
        });
    }
    symbols.sort_by_key(|symbol| (symbol.value, symbol.name_display.clone()));
    symbols.dedup_by(|left, right| left.value == right.value);
    Ok(symbols)
}

fn mach_layout(bytes: &[u8]) -> Result<(&'static str, Option<u64>, Vec<LoadRegion>)> {
    let (little, header) = match word(bytes, 0, 4, false)? {
        0xfeedface => (false, 28usize), 0xfeedfacf => (false, 32),
        0xcefaedfe => (true, 28), 0xcffaedfe => (true, 32),
        _ => return Err("Open an individual Mach-O slice for address navigation".into()),
    };
    let architecture = match word(bytes, 4, 4, little)? {
        7 => "x86", 0x01000007 => "x86_64", 12 => "arm",
        0x0100000c => "arm64", 0x0200000c => "arm64_32",
        _ => return Err("Unsupported Mach-O CPU".into()),
    };
    let count = word(bytes, 16, 4, little)?;
    let end = header.checked_add(word(bytes, 20, 4, little)? as usize)
        .filter(|end| *end <= bytes.len()).ok_or("Mach-O load commands exceed the examined bytes")?;
    let mut cursor = header;
    let mut regions = Vec::new();
    let mut entry_offset = None;
    let confirmed = application::macho_file_segments(bytes);
    for _ in 0..count {
        let cmd = word(bytes, cursor, 4, little)? & 0x7fff_ffff;
        let size = word(bytes, cursor + 4, 4, little)? as usize;
        let next = cursor.checked_add(size).filter(|next| size >= 8 && *next <= end)
            .ok_or("Invalid Mach-O load command size")?;
        if cmd == 0x28 && size >= 24 {
            entry_offset = Some(word(bytes, cursor + 8, 8, little)?);
        }
        if (cmd == 1 && size >= 56) || (cmd == 0x19 && size >= 72) {
            let width = if cmd == 1 { 4 } else { 8 };
            let at = cursor + 24;
            let address = word(bytes, at, width, little)?;
            let memory_size = word(bytes, at + width, width, little)?;
            let offset = word(bytes, at + 2 * width, width, little)?;
            let file_size = word(bytes, at + 3 * width, width, little)?;
            let protection = word(bytes, at + 4 * width + 4, 4, little)?;
            if protection != 0 && (file_size == 0 || confirmed.iter().any(|&(virtual_address, file_offset, size)| {
                virtual_address == address && file_offset == offset && size == file_size
            })) {
                regions.push(LoadRegion { offset, address, file_size, memory_size, executable: protection & 4 != 0 });
            }
        }
        cursor = next;
    }
    let entry = entry_offset.and_then(|offset| regions.iter().find_map(|region| {
        let delta = offset.checked_sub(region.offset)?;
        (delta < region.file_size).then(|| region.address.checked_add(delta)).flatten()
    }));
    Ok((architecture, entry, regions))
}

fn word(bytes: &[u8], at: usize, width: usize, little: bool) -> Result<u64> {
    let bytes = bytes.get(at..at.checked_add(width).ok_or("Binary header offset overflow")?)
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

fn parse_address(value: &str) -> Result<u64> {
    let value = value.trim();
    if let Some(digits) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        u64::from_str_radix(digits, 16)
    } else {
        value.parse()
    }.map_err(|_| format!("Invalid address: {value}"))
}

fn optional<'a>(value: &'a Json, key: &str) -> Result<Option<&'a str>> {
    match value.get(key) {
        Ok(field) => field.text().map(Some),
        Err(_) => Ok(None),
    }
}

fn nonempty(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_owned())
}

fn check_cancelled(cancelled: &impl Fn() -> bool) -> Result<()> {
    if cancelled() { Err("Request cancelled".into()) } else { Ok(()) }
}

fn raw_x86_inventory(
    bytes: &[u8],
    entry: u64,
    architecture: &str,
    input_complete: bool,
    cancelled: &impl Fn() -> bool,
) -> Result<(Vec<LoadSymbol>, Option<String>, String, bool)> {
    let machine = match architecture {
        "x86" => Machine::Bits32,
        "x86_64" => Machine::Bits64,
        _ => {
            let reason = format!("Recursive procedure discovery is unavailable for raw {architecture} input.");
            return Ok((Vec::new(), Some(reason.clone()), format!("Partial: {reason}"), false));
        }
    };
    let byte_len = u64::try_from(bytes.len()).map_err(|_| "Raw binary is too large")?;
    let end = entry.checked_add(byte_len).ok_or("Raw binary address range overflows")?;
    if bytes.is_empty() || entry >= end {
        let reason = "The raw binary has no executable bytes at its entry point.".to_string();
        return Ok((Vec::new(), Some(reason.clone()), format!("Partial: {reason}"), false));
    }

    let mut pending_procedures = vec![entry];
    let mut queued_procedures = BTreeSet::from([entry]);
    let mut procedures = BTreeMap::<u64, u64>::new();
    let mut decoded = BTreeMap::<u64, (usize, Flow)>::new();
    let mut gap = if input_complete {
        None
    } else {
        Some("Only the examined prefix was available for recursive disassembly.".to_string())
    };
    let mut steps = 0usize;

    while let Some(start) = pending_procedures.pop() {
        check_cancelled(cancelled)?;
        if start < entry || start >= end {
            if gap.is_none() {
                gap = Some(format!("A procedure target at {start:#x} lies outside the raw input."));
            }
            continue;
        }
        if procedures.contains_key(&start) {
            continue;
        }
        let mut pending_blocks = vec![start];
        let mut visited = BTreeSet::new();
        let mut max_end = start;
        let mut decoded_any = false;

        while let Some(mut at) = pending_blocks.pop() {
            loop {
                steps = steps.saturating_add(1);
                if steps % 1024 == 0 {
                    check_cancelled(cancelled)?;
                }
                if at < entry || at >= end {
                    if gap.is_none() {
                        gap = Some(format!("A control-flow target at {at:#x} lies outside the raw input."));
                    }
                    break;
                }
                if !visited.insert(at) {
                    break;
                }
                let (length, flow) = if let Some((length, flow)) = decoded.get(&at) {
                    (*length, flow.clone())
                } else {
                    let offset = usize::try_from(at - entry).map_err(|_| "Raw instruction offset overflows")?;
                    match x86_decode::decode(&bytes[offset..], machine, at) {
                        Ok(instruction) if instruction.length > 0 && instruction.length <= 15 => {
                            let length = instruction.length;
                            let flow = instruction.flow;
                            decoded.insert(at, (length, flow.clone()));
                            (length, flow)
                        }
                        Ok(_) => {
                            if gap.is_none() {
                                gap = Some(format!("The decoder returned an invalid instruction length at {at:#x}."));
                            }
                            break;
                        }
                        Err(error) => {
                            if gap.is_none() {
                                gap = Some(format!("Recursive disassembly stopped at {at:#x}: {error}."));
                            }
                            break;
                        }
                    }
                };
                let Some(next) = at.checked_add(length as u64) else {
                    if gap.is_none() {
                        gap = Some(format!("An instruction end overflowed at {at:#x}."));
                    }
                    break;
                };
                max_end = max_end.max(next);
                decoded_any = true;

                match flow {
                    Flow::Call { indirect, target } => {
                        if let Some(target) = target {
                            if target >= entry && target < end {
                                if queued_procedures.insert(target) {
                                    pending_procedures.push(target);
                                }
                            } else if gap.is_none() {
                                gap = Some(format!("A direct call target at {target:#x} lies outside the raw input."));
                            }
                        } else if !indirect && gap.is_none() {
                            gap = Some(format!("A direct call target at {at:#x} could not be resolved."));
                        } else if indirect && gap.is_none() {
                            gap = Some(format!("An indirect call target at {at:#x} could not be enumerated."));
                        }
                        at = next;
                    }
                    Flow::Jump { indirect, conditional, target } => {
                        match target {
                            Some(target) if target >= entry && target < end => {
                                if conditional {
                                    pending_blocks.push(target);
                                    at = next;
                                } else {
                                    at = target;
                                }
                            }
                            Some(target) => {
                                if gap.is_none() {
                                    gap = Some(format!("A direct branch target at {target:#x} lies outside the raw input."));
                                }
                                if conditional {
                                    at = next;
                                } else {
                                    break;
                                }
                            }
                            None => {
                                if gap.is_none() {
                                    let kind = if indirect { "indirect" } else { "unresolved" };
                                    gap = Some(format!("An {kind} branch at {at:#x} could not be enumerated."));
                                }
                                if conditional {
                                    at = next;
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                    Flow::Return | Flow::Terminal => break,
                    Flow::Fallthrough => {
                        if next >= end {
                            if gap.is_none() {
                                gap = Some(format!("Reachable code falls off the end of the raw input at {next:#x}."));
                            }
                            break;
                        }
                        at = next;
                    }
                }
            }
        }
        if decoded_any {
            procedures.insert(start, max_end.saturating_sub(start).max(1));
        }
    }

    if procedures.is_empty() && gap.is_none() {
        gap = Some("Recursive disassembly did not produce a procedure at the entry point.".into());
    }
    let reconciled = gap.is_none() && !procedures.is_empty();
    let coverage = match &gap {
        Some(reason) => format!("Partial: recursive {architecture} disassembly from {entry:#x}: {reason}"),
        None => format!("Complete: recursively decoded {architecture} procedures reachable from {entry:#x}."),
    };
    let symbols = procedures.into_iter().map(|(value, size)| LoadSymbol {
        name_display: format!("sub_{value:x}"),
        value,
        size,
        kind: "function",
    }).collect();
    Ok((symbols, gap, coverage, reconciled))
}

fn binary_overview(doc: &Document, args: &Json) -> Result<Json> {
    let procedures = doc.symbols.iter().filter(|symbol| symbol.kind == "function").count();
    let mut range_overflow = false;
    let mut segments = Vec::new();
    let mut lowest: Option<u64> = None;
    for region in &doc.regions {
        let end = match region.address.checked_add(region.memory_size) {
            Some(end) => address(end),
            None => {
                range_overflow = true;
                Null
            }
        };
        if region.offset.checked_add(region.file_size).is_none() {
            range_overflow = true;
        }
        lowest = Some(lowest.map_or(region.address, |base| base.min(region.address)));
        segments.push(obj(vec![
            ("address", address(region.address)),
            ("end", end),
            ("size", Num(region.memory_size.to_string())),
            ("file_offset", Num(region.offset.to_string())),
            ("file_size", Num(region.file_size.to_string())),
            ("executable", Bool(region.executable)),
        ]));
    }
    let segments_complete = doc.mappings_complete && !range_overflow;
    let coverage_text = doc.symbol_coverage.to_ascii_lowercase();
    let blocked = [
        "not enumerated", "not listed", "were not", "was not", "absent", "does not match",
        "malformed", "outside", "stopped", "partial", "shortened", "not published", "not stored",
    ];
    let procedures_complete = doc.symbol_refusal.is_none()
        && doc.symbols_reconciled
        && !blocked.iter().any(|phrase| coverage_text.contains(phrase));
    let mut gaps = Vec::new();
    if !segments_complete {
        gaps.push("Segment coverage is incomplete.".to_string());
    }
    if !procedures_complete {
        let reason = doc.symbol_refusal.clone().unwrap_or_else(|| doc.symbol_coverage.clone());
        gaps.push(if reason.is_empty() || reason.to_ascii_lowercase().contains("not implemented") {
            "Procedure inventory is incomplete.".to_string()
        } else {
            reason
        });
    }
    let string_args = obj(vec![
        ("path", s(&doc.path.to_string_lossy())),
        ("detail", s("complete")),
    ]);
    let mut string_count = None;
    let mut image_base = None;
    match crate::strings_index::call("list_strings", &string_args) {
        Ok(scanned) => {
            match crate::get(&scanned, "normalized_result").array() {
                Ok(rows) => string_count = Some(rows.len()),
                Err(_) => gaps.push("String row count was not available.".into()),
            }
            let scan = crate::text(&scanned, "scan_coverage");
            if scan != "complete" {
                gaps.push(if scan.is_empty() || scan.to_ascii_lowercase().contains("not implemented") {
                    "String inventory coverage is incomplete.".into()
                } else {
                    format!("String inventory coverage is {scan}.")
                });
            }
            let reported = crate::text(&scanned, "image_base");
            if let Some(base) = lowest {
                let agreed = format!("{base:#x}");
                if !reported.is_empty() && reported == agreed && segments_complete {
                    image_base = Some(agreed);
                } else if !segments_complete {
                    gaps.push("image_base was omitted because segment coverage is incomplete.".into());
                } else if reported != agreed {
                    gaps.push("image_base was omitted because observed segment bases do not agree.".into());
                }
            }
        }
        Err(error) => gaps.push(if error.to_ascii_lowercase().contains("not implemented") {
            "String inventory is unavailable for this document.".into()
        } else {
            error
        }),
    }
    let mut fields = vec![
        ("document", s(doc.name())),
        ("path", s(&doc.path.to_string_lossy())),
        ("format", s(doc.format)),
        ("architecture", s(doc.architecture)),
        ("byte_length", Num(doc.byte_len.to_string())),
        ("procedure_count", Num(procedures.to_string())),
        ("procedures_complete", Bool(procedures_complete)),
        ("segments", Arr(segments)),
        ("segments_complete", Bool(segments_complete)),
    ];
    if let Some(count) = string_count {
        fields.push(("string_count", Num(count.to_string())));
    }
    if let Some(base) = image_base {
        fields.push(("image_base", s(&base)));
    }
    let coverage = if gaps.is_empty() { "complete" } else { "partial" };
    fields.push(("coverage", s(coverage)));
    if !gaps.is_empty() {
        fields.push(("partial_reason", s(&gaps.join(" "))));
    }
    let value = obj(fields);
    Ok(doc.observation("binary_overview", args, value.clone(), value))
}

fn symbol_rows(doc: &Document, tool: &str, args: &Json, notes: &Notes) -> Result<Json> {
    let detail = match optional(args, "detail")? {
        None | Some("complete") => "complete",
        Some("summary") => "summary",
        Some(other) => return Err(format!("detail must be summary or complete, not {other}")),
    };
    let mut rows = Vec::new();
    for symbol in &doc.symbols {
        if tool == "list_procedures" && symbol.kind != "function" {
            continue;
        }
        if let Some(filter) = optional(args, "address")? {
            if parse_address(filter)? != symbol.value {
                continue;
            }
        }
        rows.push(obj(vec![
            ("address", address(symbol.value)),
            ("name", s(&symbol.name_display)),
            ("size", Num(symbol.size.to_string())),
            ("kind", s(symbol.kind)),
            ("source", s("image")),
        ]));
    }
    if tool == "list_names" {
        for (&at, note) in notes {
            let Some(name) = &note.name else { continue };
            if rows.iter().any(|row| crate::get(row, "address") == &address(at) && crate::get(row, "name") == &s(name)) {
                continue;
            }
            if let Some(filter) = optional(args, "address")? {
                if parse_address(filter)? != at {
                    continue;
                }
            }
            rows.push(obj(vec![
                ("address", address(at)),
                ("name", s(name)),
                ("size", Num("0".into())),
                ("kind", s("analyst")),
                ("source", s("session")),
            ]));
        }
    }
    let total = rows.len();
    let shown = if detail == "summary" { rows.into_iter().take(32).collect::<Vec<_>>() } else { rows };
    let coverage = doc.symbol_coverage.to_ascii_lowercase();
    let blocked = [
        "not enumerated", "not listed", "were not", "was not", "absent", "does not match",
        "malformed", "outside", "stopped", "partial", "shortened", "not published", "not stored",
    ];
    let complete = doc.symbol_refusal.is_none()
        && doc.symbols_reconciled
        && shown.len() == total
        && !blocked.iter().any(|phrase| coverage.contains(phrase));
    let value = obj(vec![
        ("symbols", Arr(shown)),
        ("count", Num(total.to_string())),
        ("symbols_complete", Bool(complete)),
        ("coverage", s(&doc.symbol_coverage)),
        ("refusal", doc.symbol_refusal.as_deref().map_or(Null, s)),
        ("detail", s(detail)),
    ]);
    Ok(doc.observation(tool, args, value.clone(), value))
}

fn confirm_artifact(doc: &Document, cancelled: &impl Fn() -> bool, progress: &mut impl FnMut(u64, u64)) -> Result<()> {
    let mut file = File::open(&doc.path).map_err(io_error)?;
    let length = file.metadata().map_err(io_error)?.len();
    if length != doc.byte_len {
        return Err("The file no longer matches the opened artifact".into());
    }
    let mut digest = Digest::new();
    let mut examined = 0u64;
    let mut buffer = [0u8; 65536];
    let mut reported = 0u64;
    let stride = (doc.byte_len / 128).max(1024 * 1024);
    while examined < doc.byte_len {
        check_cancelled(cancelled)?;
        let count = ((doc.byte_len - examined) as usize).min(buffer.len());
        let read = file.read(&mut buffer[..count]).map_err(io_error)?;
        if read == 0 {
            return Err("The file ended before the opened length".into());
        }
        digest.update(&buffer[..read])?;
        examined += read as u64;
        if stride > 0 && examined / stride > reported {
            reported = examined / stride;
            progress(examined, doc.byte_len);
        }
    }
    if file.metadata().map_err(io_error)?.len() != doc.byte_len || digest.finish() != doc.sha256 {
        return Err("The file no longer matches the opened artifact digest".into());
    }
    Ok(())
}

fn read_mapped(
    doc: &Document, args: &Json, cancelled: &impl Fn() -> bool, progress: &mut impl FnMut(u64, u64),
) -> Result<Json> {
    let at = doc.resolve(field(args, "address")?)?;
    let requested = match args.get("length") {
        Err(_) => 16u64,
        Ok(Num(raw)) => raw.parse::<u64>().map_err(|_| "length is not an integer".to_string())?,
        Ok(Null) => 16u64,
        Ok(_) => return Err("length is not an integer".into()),
    };
    if requested == 0 || requested > 1024 * 1024 {
        return Err("length must be from 1 to 1048576".into());
    }
    let (offset, readable) = doc.contiguous_file_bytes(at, requested)?;
    let end = offset.checked_add(readable).ok_or("Read range overflows")?;
    let mut file = File::open(&doc.path).map_err(io_error)?;
    let length = file.metadata().map_err(io_error)?.len();
    if length != doc.byte_len {
        return Err("The file no longer matches the opened artifact".into());
    }
    let mut digest = Digest::new();
    let mut captured = Vec::new();
    let mut examined = 0u64;
    let mut buffer = [0u8; 65536];
    let mut reported = 0u64;
    let stride = (doc.byte_len / 128).max(1024 * 1024);
    while examined < doc.byte_len {
        check_cancelled(cancelled)?;
        let count = ((doc.byte_len - examined) as usize).min(buffer.len());
        let read = file.read(&mut buffer[..count]).map_err(io_error)?;
        if read == 0 {
            return Err("The file ended before the opened length".into());
        }
        let chunk_end = examined.checked_add(read as u64).ok_or("Read cursor overflowed")?;
        if chunk_end > offset && examined < end {
            let from = offset.saturating_sub(examined) as usize;
            let to = end.min(chunk_end).saturating_sub(examined) as usize;
            if from < read && from < to {
                captured.extend_from_slice(&buffer[from..to.min(read)]);
            }
        }
        digest.update(&buffer[..read])?;
        examined = chunk_end;
        if stride > 0 && examined / stride > reported {
            reported = examined / stride;
            progress(examined, doc.byte_len);
        }
    }
    let matched = file.metadata().map_err(io_error)?.len() == doc.byte_len && digest.finish() == doc.sha256;
    if !matched {
        return Err("The file no longer matches the opened artifact digest".into());
    }
    if captured.is_empty() {
        return Err("Address has no file bytes".into());
    }
    let hex: String = captured.iter().map(|byte| format!("{byte:02x}")).collect();
    let incomplete = (captured.len() as u64) < requested;
    let incomplete_reason = if !incomplete {
        Null
    } else if (captured.len() as u64) < readable {
        s("The file ended inside the mapped range. The read is partial.")
    } else {
        s("The requested length crosses the end of the contiguous file-backed mapping. Bytes from a later file range or another virtual section were not included. The read is partial.")
    };
    let value = obj(vec![
        ("address", address(at)),
        ("file_offset", Num(offset.to_string())),
        ("length", Num(captured.len().to_string())),
        ("bytes", s(&hex)),
        ("artifact_matches_opened_digest", Bool(true)),
        ("incomplete", Bool(incomplete)),
        ("incomplete_reason", incomplete_reason),
    ]);
    Ok(doc.observation("read_bytes", args, value.clone(), value))
}

fn wrapped(value: Json) -> Json { obj(vec![("result", value)]) }

/// `canonicalize` on Windows stores the `\\?\` extended form. The original
/// returns the plain path the caller can pass back.
fn plain_extended_path(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path
}
fn address(value: u64) -> Json { Str(format!("{value:#x}")) }
fn io_error(error: std::io::Error) -> String { error.to_string() }

fn missing_target_error(path: &str) -> String {
    let detail = format!("ENOENT: no such file or directory, access '{path}'");
    let reason = format!("target does not exist or a path component is not a directory: {detail}");
    let message = format!("Cannot open artifact: {reason}. Check that the path exists, is readable, and points to a supported file.");
    obj(vec![
        ("error", obj(vec![
            ("code", s("target_unavailable")),
            ("category", s("unavailable")),
            ("message", s(&message)),
            ("retryable", Bool(false)),
            ("remediation", obj(vec![("action", s(&message))])),
            ("details", obj(vec![
                ("path", s(path)),
                ("reason", s(&reason)),
                ("selection_at_failure", obj(vec![("kind", s("none"))])),
                ("target_at_open_completion", Null),
                ("provider_id_at_open_completion", Null),
            ])),
        ])),
    ]).string()
}

struct ImageGate {
    bound_path: Option<String>,
    open_counts: BTreeMap<String, usize>,
}

fn image_gate() -> &'static Mutex<ImageGate> {
    static GATE: Mutex<ImageGate> = Mutex::new(ImageGate {
        bound_path: None,
        open_counts: BTreeMap::new(),
    });
    &GATE
}

fn gate_lock() -> std::sync::MutexGuard<'static, ImageGate> {
    image_gate().lock().unwrap_or_else(|poison| poison.into_inner())
}

fn loader_bound() -> Option<String> {
    gate_lock().bound_path.clone()
}

fn release_count(gate: &mut ImageGate, path: &str) {
    let next = gate.open_counts.get(path).copied().unwrap_or(0).saturating_sub(1);
    if next == 0 {
        gate.open_counts.remove(path);
    } else {
        gate.open_counts.insert(path.to_owned(), next);
    }
}

fn publish_open(path: &str) -> Result<()> {
    let mut gate = gate_lock();
    let next = gate.open_counts.get(path).copied().unwrap_or(0).saturating_add(1);
    gate.open_counts.insert(path.to_owned(), next);
    Ok(())
}

/// Bind the open document into the session-document consumers: the two
/// instruction decoders and the keyed-archive bundle slot. `None` clears the
/// binding. This is the producer side beside `active_document()`: every
/// change of the active document is published here, and a decoder answers a
/// call that carries no `document` argument from the bound path.
fn bind_open_document(root: &std::path::Path, path: Option<&str>) {
    crate::x86_decode::bind_session_document(path.map(str::to_owned));
    crate::a64_decode::bind_session_document(path);
    let bundle = match path {
        Some(path) => crate::keyed_archive::enclosing_app_bundle(path).ok().flatten(),
        None => None,
    };
    let _ = crate::keyed_archive::bind_app_bundle(bundle.as_deref());
    // The device lane's session binding follows the open document's data
    // directory; with no document open it releases and falls back to the
    // environment, exactly like the other session bindings above.
    crate::adb_client::bind_session(path.map(|_| root.to_path_buf()), None, None);
}

fn refresh_binding(path: &str) -> Result<()> {
    let mut gate = gate_lock();
    if gate.bound_path.as_deref() != Some(path) || !loader_reports_path(path) {
        if gate.bound_path.as_deref() == Some(path) {
            gate.bound_path = None;
        }
        return Ok(());
    }
    crate::image_load::bind_open_image(path)?;
    Ok(())
}

fn publish_close(path: &str) {
    let mut gate = gate_lock();
    release_count(&mut gate, path);
    if gate.bound_path.as_deref() == Some(path) && gate.open_counts.get(path).copied().unwrap_or(0) == 0 {
        gate.bound_path = None;
    }
}

fn loader_reports_path(path: &str) -> bool {
    loader_path().as_deref() == Some(path)
}

fn loader_path() -> Option<String> {
    let value = crate::image_load::call("inspect_native_load_image", &obj(vec![])).ok()?;
    value.get("caller_input_path").ok()?.text().ok().map(str::to_owned)
}

fn publish_and_inspect(
    path: &str, tool: &str, args: &Json, cancelled: &impl Fn() -> bool,
) -> Result<Json> {
    check_cancelled(cancelled)?;
    let mut gate = gate_lock();
    let previous = loader_path();
    crate::image_load::bind_open_image(path)?;
    let owned = loader_path().unwrap_or_else(|| path.to_owned());
    gate.bound_path = Some(owned.clone());
    check_cancelled(cancelled)?;
    let result = crate::image_load::call(tool, args);
    let restore = previous.filter(|current| current != &owned);
    if let Some(restore) = restore {
        if crate::image_load::bind_open_image(&restore).is_ok() {
            gate.bound_path = Some(restore);
            return result;
        }
    }
    if loader_path().as_deref() == Some(owned.as_str()) {
        crate::image_load::clear_open_image();
    }
    gate.bound_path = None;
    result
}

fn pe_export_gap(bytes: &[u8], published: usize) -> Option<String> {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return None;
    }
    let lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().ok()?) as usize;
    let pe = bytes.get(lfanew..)?;
    if pe.len() < 24 || &pe[..4] != b"PE\0\0" {
        return None;
    }
    let sections = u16::from_le_bytes([pe[6], pe[7]]) as usize;
    let optional = u16::from_le_bytes([pe[20], pe[21]]) as usize;
    let magic = u16::from_le_bytes(pe.get(24..26)?.try_into().ok()?);
    let data_at = match magic {
        0x10b => 96usize,
        0x20b => 112usize,
        _ => return None,
    };
    let opt_end = 24usize.checked_add(optional)?;
    let opt = pe.get(24..opt_end)?;
    if opt.len() < data_at.checked_add(8)? {
        return None;
    }
    let export_rva = u32::from_le_bytes(opt[data_at..data_at + 4].try_into().ok()?);
    let export_size = u32::from_le_bytes(opt[data_at + 4..data_at + 8].try_into().ok()?);
    if export_rva == 0 || export_size < 40 {
        return None;
    }
    let Some(section_table) = 24usize.checked_add(optional) else {
        return Some("PE section table offset overflowed. The symbol listing is partial.".into());
    };
    let section_count = sections.min(96);
    if sections > section_count {
        return Some(format!(
            "PE section count {sections} exceeds 96. Export names were not fully checked. The symbol listing is partial."
        ));
    }
    let mut mapped = Vec::new();
    for index in 0..section_count {
        let Some(at) = section_table.checked_add(index.saturating_mul(40)) else {
            return Some("PE section table offset overflowed. The symbol listing is partial.".into());
        };
        let Some(row) = pe.get(at..at.saturating_add(40)) else {
            return Some("PE section table is shorter than declared, so export names were not fully checked. The symbol listing is partial.".into());
        };
        if row.len() < 24 {
            return Some("PE section table is shorter than declared, so export names were not fully checked. The symbol listing is partial.".into());
        }
        let virtual_size = u32::from_le_bytes(row[8..12].try_into().ok()?) as u64;
        let rva = u32::from_le_bytes(row[12..16].try_into().ok()?) as u64;
        let raw_size = u32::from_le_bytes(row[16..20].try_into().ok()?) as u64;
        let raw = u32::from_le_bytes(row[20..24].try_into().ok()?) as u64;
        mapped.push((rva, virtual_size.max(raw_size), raw, raw_size));
    }
    let Some(dir) = rva_slice(bytes, &mapped, u64::from(export_rva), 40) else {
        return Some("The PE export directory was declared but is not inside the examined sections. The symbol listing is partial.".into());
    };
    let functions = u32::from_le_bytes(dir[20..24].try_into().ok()?);
    let names = u32::from_le_bytes(dir[24..28].try_into().ok()?) as usize;
    let fn_rva = u32::from_le_bytes(dir[28..32].try_into().ok()?) as u64;
    let name_rva = u32::from_le_bytes(dir[32..36].try_into().ok()?) as u64;
    let ord_rva = u32::from_le_bytes(dir[36..40].try_into().ok()?) as u64;
    let listed = names.min(16_384);
    let mut skipped = 0usize;
    let mut unique: Vec<(String, u64)> = Vec::new();
    for index in 0..listed {
        let Some(ord_at) = ord_rva.checked_add((index as u64).saturating_mul(2)) else {
            return Some("PE export name ordinal table offset overflowed. The symbol listing is partial.".into());
        };
        let Some(ord_bytes) = rva_slice(bytes, &mapped, ord_at, 2) else {
            skipped += 1;
            continue;
        };
        let ordinal = u16::from_le_bytes([ord_bytes[0], ord_bytes[1]]) as u64;
        if ordinal >= u64::from(functions) {
            skipped += 1;
            continue;
        }
        let Some(name_at) = name_rva.checked_add((index as u64).saturating_mul(4)) else {
            return Some("PE export name pointer table offset overflowed. The symbol listing is partial.".into());
        };
        let Some(name_ptr_bytes) = rva_slice(bytes, &mapped, name_at, 4) else {
            skipped += 1;
            continue;
        };
        let name_ptr = u32::from_le_bytes(name_ptr_bytes[0..4].try_into().ok()?) as u64;
        let Some(name) = rva_c_string(bytes, &mapped, name_ptr) else {
            skipped += 1;
            continue;
        };
        let target_at = fn_rva.saturating_add(ordinal.saturating_mul(4));
        let Some(raw) = rva_slice(bytes, &mapped, target_at, 4) else {
            skipped += 1;
            continue;
        };
        let target = u32::from_le_bytes(raw[0..4].try_into().ok()?) as u64;
        if !unique.iter().any(|(existing, value)| existing == &name && *value == target) {
            unique.push((name, target));
        }
    }
    if names > listed {
        return Some(format!(
            "PE export name count {names} exceeds 16384. Later names were not published. The symbol listing is partial."
        ));
    }
    if skipped > 0 || unique.len() != published {
        return Some(format!(
            "PE export name table declares {names} names; {skipped} declared names were outside the examined sections or were not published. The symbol listing is partial."
        ));
    }
    None
}

fn rva_slice<'a>(bytes: &'a [u8], sections: &[(u64, u64, u64, u64)], rva: u64, len: u64) -> Option<&'a [u8]> {
    for &(start, span, raw, raw_size) in sections {
        if rva < start || rva - start >= span.min(raw_size) {
            continue;
        }
        let delta = rva - start;
        if delta >= raw_size || len > raw_size - delta {
            continue;
        }
        let Some(at) = raw.checked_add(delta).and_then(|value| usize::try_from(value).ok()) else {
            continue;
        };
        let Some(len) = usize::try_from(len).ok() else { continue };
        let Some(end) = at.checked_add(len) else { continue };
        return bytes.get(at..end);
    }
    None
}

fn rva_c_string(bytes: &[u8], sections: &[(u64, u64, u64, u64)], rva: u64) -> Option<String> {
    let raw = rva_slice(bytes, sections, rva, 512)?;
    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len().min(256));
    let text = String::from_utf8_lossy(&raw[..end]).trim().to_string();
    (!text.is_empty() && !text.contains('\0')).then_some(text)
}

fn elf_symbol_gap(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    let little = match bytes[5] {
        1 => true,
        2 => false,
        _ => return None,
    };
    let (wide, header) = match bytes[4] {
        1 => (false, 52usize),
        2 => (true, 64usize),
        _ => return None,
    };
    if bytes.len() < header {
        return None;
    }
    let shoff = elf_field(bytes, if wide { 40 } else { 32 }, if wide { 8 } else { 4 }, little)?;
    let shentsize = elf_field(bytes, if wide { 58 } else { 46 }, 2, little)? as usize;
    let shnum = elf_field(bytes, if wide { 60 } else { 48 }, 2, little)? as usize;
    if shoff == 0 || shnum == 0 || shentsize < 40 {
        return None;
    }
    let expected = if wide { 64 } else { 40 };
    if shentsize != expected || shnum > 4096 {
        return Some("The ELF section table is not a supported size, so symbol names were not fully checked. The symbol listing is partial.".into());
    }
    let Some(table) = usize::try_from(shoff).ok() else {
        return Some("The ELF section table offset does not fit, so symbol names were not fully checked. The symbol listing is partial.".into());
    };
    let mut sections = Vec::new();
    for index in 0..shnum {
        let Some(at) = table.checked_add(index.saturating_mul(shentsize)) else {
            return Some("The ELF section table offset overflowed. The symbol listing is partial.".into());
        };
        if at.checked_add(shentsize).map(|end| end > bytes.len()).unwrap_or(true) {
            return Some("The ELF section table is shorter than declared, so symbol names were not fully checked. The symbol listing is partial.".into());
        }
        let Some(kind_raw) = elf_field(bytes, at + 4, 4, little) else {
            return Some("An ELF section header could not be read. The symbol listing is partial.".into());
        };
        let kind = kind_raw as u32;
        let Some(offset) = elf_field(bytes, at + if wide { 24 } else { 16 }, if wide { 8 } else { 4 }, little) else {
            return Some("An ELF section header could not be read. The symbol listing is partial.".into());
        };
        let Some(size) = elf_field(bytes, at + if wide { 32 } else { 20 }, if wide { 8 } else { 4 }, little) else {
            return Some("An ELF section header could not be read. The symbol listing is partial.".into());
        };
        let Some(link_raw) = elf_field(bytes, at + if wide { 40 } else { 24 }, 4, little) else {
            return Some("An ELF section header could not be read. The symbol listing is partial.".into());
        };
        let link = link_raw as usize;
        let Some(entsize) = elf_field(bytes, at + if wide { 56 } else { 36 }, if wide { 8 } else { 4 }, little) else {
            return Some("An ELF section header could not be read. The symbol listing is partial.".into());
        };
        sections.push((kind, offset, size, link, entsize));
    }
    let step = if wide { 24u64 } else { 16 };
    for &(kind, offset, size, link, entsize) in &sections {
        if matches!(kind, 2 | 11) && (entsize != step || size % step != 0) {
            return Some("An ELF symbol table entry size is not the standard width, so names were not fully checked. The symbol listing is partial.".into());
        }
        if !matches!(kind, 2 | 11) {
            continue;
        }
        let Some(&(3, string_offset, string_size, _, _)) = sections.get(link) else {
            return Some("An ELF symbol table does not link to a string table inside the examined sections. The symbol listing is partial.".into());
        };
        let Some(strings) = slice_file(bytes, string_offset, string_size) else {
            return Some("An ELF symbol string table was outside the examined bytes. The symbol listing is partial.".into());
        };
        let count = (size / step) as usize;
        let scan = count.min(16_384);
        for index in 0..scan {
            let Some(delta) = (index as u64).checked_mul(step) else {
                return Some("ELF symbol offset overflowed. The symbol listing is partial.".into());
            };
            let Some(at) = offset.checked_add(delta) else {
                return Some("ELF symbol offset overflowed. The symbol listing is partial.".into());
            };
            let Some(entry) = slice_file(bytes, at, step) else {
                return Some("An ELF symbol entry was outside the examined bytes, so later entries were not published. The symbol listing is partial.".into());
            };
            let name_off = u32::from_le_bytes(if little {
                [entry[0], entry[1], entry[2], entry[3]]
            } else {
                [entry[3], entry[2], entry[1], entry[0]]
            }) as usize;
            let info = if wide { entry[4] } else { entry[12] };
            if matches!(info & 0xf, 3 | 4) || name_off == 0 {
                continue;
            }
            if elf_c_name(strings, name_off).is_none() {
                return Some(format!(
                    "An ELF symbol name at string offset {name_off} was outside the string table or empty, so that declared symbol was not published. The symbol listing is partial."
                ));
            }
        }
        if count > scan {
            return Some(format!(
                "ELF symbol table declares {count} entries. Scanning stopped at {scan}. The symbol listing is partial."
            ));
        }
    }
    None
}

fn elf_field(bytes: &[u8], at: usize, width: usize, little: bool) -> Option<u64> {
    let raw = bytes.get(at..at.checked_add(width)?)?;
    let mut padded = [0u8; 8];
    if little {
        padded[..width].copy_from_slice(raw);
        Some(u64::from_le_bytes(padded))
    } else {
        padded[8 - width..].copy_from_slice(raw);
        Some(u64::from_be_bytes(padded))
    }
}

fn slice_file(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    bytes.get(start..start.checked_add(len)?)
}

fn elf_c_name(bytes: &[u8], offset: usize) -> Option<String> {
    const CAP: usize = 256;
    let raw = bytes.get(offset..)?;
    let nul = raw.iter().position(|byte| *byte == 0);
    let end = nul.unwrap_or(raw.len()).min(CAP);
    let text = String::from_utf8_lossy(&raw[..end]).trim().to_string();
    (!text.is_empty()).then_some(text)
}
