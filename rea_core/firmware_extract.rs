//! Native firmware region scan and extraction.
//!
//! Research references implemented from the published descriptions:
//! RFC 1950, RFC 1951, RFC 1952, RFC 8878;
//! the xz stream layout and LZMA2 chunk layout;
//! the LZMA range-coder description;
//! newc, crc, and odc cpio headers;
//! squash filesystem version 4 on-disk layout;
//! jffs2 node layout, ubifs node layout, and ubi volume headers.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn note_scan_worker() {
}

fn worker_count() -> u64 {
    std::thread::available_parallelism().map(|n| n.get() as u64).unwrap_or(1).max(1)
}

use crate::Json::{self, Arr, Bool, Null, Num, Obj, Str};

pub const TOOLS: &[&str] = &["inspect_firmware_regions", "extract_firmware"];

const DEFAULT_TIMEOUT_MS: u64 = 120_000;
const MAX_TIMEOUT_MS: u64 = 2_147_483_647;
const MAX_INSPECT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_EXTRACT_INPUT: u64 = 512 * 1024 * 1024;
const DEFAULT_DEPTH: u64 = 3;
const MAX_DEPTH: u64 = 10;
const DEFAULT_OUTPUT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_OUTPUT_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_OUTPUT_FILES: u64 = 10_000;
const MAX_OUTPUT_FILES: u64 = 100_000;
const MAX_SAFE: u64 = 9_007_199_254_740_991;

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "inspect_firmware_regions" => inspect_firmware_regions(args),
        "extract_firmware" => extract_firmware(args),
        other => Err(format!("Unknown firmware tool {other}")),
    }
}

fn inspect_firmware_regions(args: &Json) -> Result<Json, String> {
    let map = object(args)?;
    require_keys(map, &["path", "analysis_timeout_ms"])?;
    let path = required_text(map, "path")?;
    require_absolute(path)?;
    let timeout = optional_u64(map, "analysis_timeout_ms", DEFAULT_TIMEOUT_MS, 1, MAX_TIMEOUT_MS)?;
    let deadline = Instant::now() + Duration::from_millis(timeout);
    let bytes = read_regular(path, MAX_INSPECT_BYTES, &deadline)?;
    let regions = scan_regions(&bytes, &deadline)?;
    let mut listed = Vec::new();
    for region in regions {
        let mut fields = vec![
            ("description", Str(region.description)),
            ("offset", num(region.offset)),
            ("provider_id", Str(region.provider_id)),
            ("reported_confidence", num(u64::from(region.confidence))),
            ("reported_size", num(region.size)),
            ("signature", Str(region.signature)),
            ("size_basis", Str("provider_reported_validation_unknown".into())),
        ];
        if region.handler == "devicetree" {
            // A device tree attached to the image is rendered here, bounded by
            // the record walker's node, property, depth, and byte limits.
            let start = usize::try_from(region.offset).ok();
            let size = usize::try_from(region.size).ok();
            if let (Some(start), Some(size)) = (start, size) {
                if let Some(end) = start.checked_add(size) {
                    if let Some(slice) = bytes.get(start..end) {
                        if let Some(tree) = crate::application::format_records::device_tree(slice) {
                            fields.push(("device_tree", Str(tree)));
                        }
                    }
                }
            }
        }
        listed.push(obj_owned(fields));
    }
    Ok(obj([
        ("analysis_timeout_ms", num(timeout)),
        ("coverage", Str("signature_scan".into())),
        ("engine", engine()),
        ("input_size", num(bytes.len() as u64)),
        ("regions", Arr(listed)),
    ]))
}

fn extract_firmware(args: &Json) -> Result<Json, String> {
    let map = object(args)?;
    require_keys(
        map,
        &[
            "path",
            "analysis_timeout_ms",
            "output_directory",
            "range",
            "max_depth",
            "max_output_bytes",
            "max_output_files",
            "publication_timeout_ms",
        ],
    )?;
    let path = required_text(map, "path")?;
    require_absolute(path)?;
    let output = required_text(map, "output_directory")?;
    require_absolute(output)?;
    let timeout = optional_u64(map, "analysis_timeout_ms", DEFAULT_TIMEOUT_MS, 1, MAX_TIMEOUT_MS)?;
    let publish_ms = optional_u64(map, "publication_timeout_ms", DEFAULT_TIMEOUT_MS, 1, MAX_TIMEOUT_MS)?;
    let max_depth = optional_u64(map, "max_depth", DEFAULT_DEPTH, 1, MAX_DEPTH)?;
    let max_bytes = optional_u64(map, "max_output_bytes", DEFAULT_OUTPUT_BYTES, 1, MAX_OUTPUT_BYTES)?;
    let max_files = optional_u64(map, "max_output_files", DEFAULT_OUTPUT_FILES, 1, MAX_OUTPUT_FILES)?;
    let out_path = PathBuf::from(output);
    let parent = out_path.parent().filter(|p| !p.as_os_str().is_empty()).ok_or("output directory parent must exist")?;
    if !parent.is_dir() {
        return Err("output directory parent must exist".into());
    }
    if out_path.exists() {
        use crate::evidence_bundle::admission;
        return Err(admission::invalid_input(
            "extract_firmware",
            "Output root already exists",
            vec![admission::issue(
                admission::text_path(&["output_directory"]),
                "invalid_value",
                Some("Output root already exists"),
                None,
                None,
            )],
            None,
        ));
    }
    if out_path.to_str().is_none() {
        return Err("output directory is not Unicode".into());
    }
    let deadline = Instant::now() + Duration::from_millis(timeout);
    let file_bytes = read_regular(path, MAX_EXTRACT_INPUT, &deadline)?;
    let (offset, length) = match map.get("range") {
        None => (0u64, file_bytes.len() as u64),
        Some(value) => parse_range(value, file_bytes.len() as u64)?,
    };
    let end = offset.checked_add(length).ok_or("range exceeds the file")?;
    let selected = file_bytes.get(offset as usize..end as usize).ok_or("range exceeds the file")?;
    let selection_hash = sha256(selected);
    let mut job = Job {
        deadline,
        max_depth: max_depth as u32,
        bytes_left: max_bytes,
        files_left: max_files,
        files: Vec::new(),
        unpublished: Vec::new(),
        chunks: Vec::new(),
        derivations: Vec::new(),
        gaps: Vec::new(),
        depth_limited: Vec::new(),
        diagnostics: Vec::new(),
        directories: Vec::new(),
        input_path: path.to_string(),
        next_blob: 1,
    };
    job.carve(selected, offset)?;
    job.cover_unclassified(selected.len() as u64, offset)?;
    let engine_info = engine();
    let publish_deadline = Instant::now() + Duration::from_millis(publish_ms);
    fs::create_dir(&out_path).map_err(|e| e.to_string())?;
    for relative in &job.directories {
        let disk = sanitize_rel(relative);
        if disk.is_empty() {
            continue;
        }
        let dest = safe_join(&out_path, &disk)?;
        fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
    }
    let mut published_bytes = 0u64;
    let mut file_json = Vec::new();
    let mut missed = Vec::new();
    for file in &job.files {
        if Instant::now() > publish_deadline {
            return Err("Publication budget exhausted".into());
        }
        let disk = sanitize_rel(&file.relative);
        let dest = safe_join(&out_path, &disk)?;
        let stored = if reserved_device_path(&disk) {
            match publish_reserved_file(&dest, &file.bytes)? {
                Some(path) => path,
                None => {
                    missed.push(file.relative.clone());
                    continue;
                }
            }
        } else {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let mut handle = File::create_new(&dest).map_err(|e| e.to_string())?;
            handle.write_all(&file.bytes).map_err(|e| e.to_string())?;
            dest
        };
        published_bytes = published_bytes.saturating_add(file.bytes.len() as u64);
        let full = stored.to_str().ok_or("published path is not Unicode")?.to_string();
        file_json.push(obj([
            ("analysis_depth", num(file.depth)),
            ("mime_type", Null),
            ("original_file_range", Null),
            ("path", Str(full)),
            ("relative_path", Str(file.relative.clone())),
            ("reported_sha256", Null),
            ("runtime_address", Null),
            ("sha256", Str(sha256(&file.bytes))),
            ("size", num(file.bytes.len() as u64)),
        ]));
    }
    let unpublished_file = !missed.is_empty();
    for relative in missed {
        job.unpublished.push(Unpublished { relative, kind: "file", target: None, hex: None });
    }
    let coverage = if !unpublished_file && job.gaps.is_empty() && job.depth_limited.is_empty() && job.chunks.iter().all(|c| !c.failed) {
        "complete"
    } else {
        "partial"
    };
    let continuations = continuation_table(&job.gaps);
    Ok(obj([
        ("analysis_timeout_ms", num(timeout)),
        ("chunks", Arr(job.chunks.iter().map(Chunk::json).collect())),
        ("coverage", Str(coverage.into())),
        ("depth_limited_paths", Arr(job.depth_limited.into_iter().map(Str).collect())),
        ("derivations", Arr(job.derivations.iter().map(Derivation::json).collect())),
        ("diagnostics", Arr(job.diagnostics)),
        ("engine", engine_info),
        ("extraction_continuations", Arr(continuations)),
        ("extraction_gaps", Arr(job.gaps.iter().map(Gap::json).collect())),
        ("files", Arr(file_json)),
        ("output_directory", Str(output.to_string())),
        ("published_bytes", num(published_bytes)),
        ("selection", obj([
            ("length", num(length)),
            ("offset", num(offset)),
            ("sha256", Str(selection_hash)),
        ])),
        ("unpublished_entries", Arr(job.unpublished.iter().map(Unpublished::json).collect())),
    ]))
}

struct Job {
    deadline: Instant,
    max_depth: u32,
    bytes_left: u64,
    files_left: u64,
    files: Vec<Planned>,
    unpublished: Vec<Unpublished>,
    chunks: Vec<Chunk>,
    derivations: Vec<Derivation>,
    gaps: Vec<Gap>,
    depth_limited: Vec<String>,
    diagnostics: Vec<Json>,
    directories: Vec<String>,
    input_path: String,
    next_blob: u64,
}

struct Planned {
    relative: String,
    bytes: Vec<u8>,
    depth: u64,
}

struct Chunk {
    input_path: String,
    provider_id: String,
    offset: u64,
    length: u64,
    handler: String,
    root: Option<(u64, u64)>,
    failed: bool,
    encrypted: Option<bool>,
}

struct Derivation {
    parent: String,
    child: String,
    blob: String,
    handler: Option<String>,
    range: Option<(u64, u64)>,
}

struct Gap {
    kind: &'static str,
    input_path: String,
    relative: Option<String>,
    handler: Option<String>,
    provider_id: Option<String>,
    range: Option<(u64, u64)>,
    root: Option<(u64, u64)>,
    dependencies: Vec<String>,
    continuation: &'static str,
}

struct Unpublished {
    relative: String,
    kind: &'static str,
    target: Option<String>,
    hex: Option<String>,
}

impl Chunk {
    fn json(&self) -> Json {
        obj([
            ("encrypted", opt_bool(self.encrypted)),
            ("extraction_failed", Bool(self.failed)),
            ("handler", Str(self.handler.clone())),
            ("input_path", Str(self.input_path.clone())),
            ("provider_id", Str(self.provider_id.clone())),
            ("range", range_json(self.offset, self.length)),
            ("root_file_range", opt_range(self.root)),
        ])
    }
}

impl Derivation {
    fn json(&self) -> Json {
        obj([
            ("child_path", Str(self.child.clone())),
            ("handler", opt_str(self.handler.clone())),
            ("parent_file_range", opt_range(self.range)),
            ("parent_path", Str(self.parent.clone())),
            ("provider_blob_id", Str(self.blob.clone())),
        ])
    }
}

impl Gap {
    fn json(&self) -> Json {
        obj([
            ("continuation_id", Str(self.continuation.into())),
            ("dependencies", Arr(self.dependencies.iter().cloned().map(Str).collect())),
            ("handler", opt_str(self.handler.clone())),
            ("input_path", Str(self.input_path.clone())),
            ("kind", Str(self.kind.into())),
            ("provider_id", opt_str(self.provider_id.clone())),
            ("range", opt_range(self.range)),
            ("relative_path", opt_str(self.relative.clone())),
            ("root_file_range", opt_range(self.root)),
        ])
    }
}

impl Unpublished {
    fn json(&self) -> Json {
        let mut fields = vec![
            ("kind", Str(self.kind.into())),
            ("link_target", opt_str(self.target.clone())),
            ("relative_path", Str(self.relative.clone())),
        ];
        if let Some(hex) = &self.hex {
            fields.push(("link_target_hex", Str(hex.clone())));
        }
        obj_owned(fields)
    }
}

impl Job {
    fn tick(&self) -> Result<(), String> {
        if Instant::now() > self.deadline {
            Err("Analysis budget exhausted".into())
        } else {
            Ok(())
        }
    }

    fn blob(&mut self) -> String {
        let id = self.next_blob;
        self.next_blob += 1;
        format!("blob-{id}")
    }

    fn charge_file(&mut self, nbytes: u64) -> Result<(), String> {
        if self.files_left == 0 {
            self.diagnostics.push(obj([("budget", Str("output files".into()))]));
            return Err("output file budget exhausted".into());
        }
        if nbytes > self.bytes_left {
            self.diagnostics.push(obj([("budget", Str("output bytes".into()))]));
            return Err("output byte budget exhausted".into());
        }
        self.files_left -= 1;
        self.bytes_left -= nbytes;
        Ok(())
    }

    fn publish(&mut self, relative: String, bytes: &[u8], depth: u32) -> Result<(), String> {
        self.charge_file(bytes.len() as u64)?;
        self.files.push(Planned { relative, bytes: bytes.to_vec(), depth: u64::from(depth) });
        Ok(())
    }

    fn store_tree(&mut self, entries: Vec<Entry>, note: Option<String>, name: &Option<String>, depth: u32, blob: String, handler: &str, id: &str, region_offset: u64, region_size: u64, root: Option<(u64, u64)>) -> Result<(), String> {
        if let Some(reason) = note {
            self.gaps.push(Gap {
                kind: "incomplete-member",
                input_path: self.input_path.clone(),
                relative: name.clone(),
                handler: Some(handler.to_string()),
                provider_id: Some(id.to_string()),
                range: Some((region_offset, region_size)),
                root,
                dependencies: Vec::new(),
                continuation: "partial",
            });
            self.diagnostics.push(obj([("error", Str(reason))]));
        }
        for entry in entries {
            let child = match name {
                Some(prefix) => join_rel(prefix, &entry.path),
                None => entry.path.clone(),
            };
            self.derivations.push(Derivation {
                parent: name.clone().unwrap_or_else(|| self.input_path.clone()),
                child: child.clone(),
                blob: blob.clone(),
                handler: Some(handler.to_string()),
                range: root,
            });
            match entry.body {
                Body::File(bytes) => self.expand(bytes.as_ref(), Some(child), depth + 1, None)?,
                Body::Link { text, raw } => {
                    self.charge_file(0)?;
                    let hex = raw.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
                    self.unpublished.push(Unpublished {
                        relative: child,
                        kind: "symlink",
                        target: Some(text),
                        hex: Some(hex),
                    });
                }
                Body::Special => {
                    self.charge_file(0)?;
                    self.unpublished.push(Unpublished {
                        relative: child,
                        kind: "special",
                        target: None,
                        hex: None,
                    });
                }
                Body::Dir => {
                    self.charge_file(0)?;
                    if !child.is_empty() {
                        self.directories.push(child);
                    }
                }
            }
        }
        Ok(())
    }

    fn carve(&mut self, data: &[u8], base: u64) -> Result<(), String> {
        self.tick()?;
        let regions = scan_regions(data, &self.deadline)?;
        if regions.len() == 1 && regions[0].offset == 0 && regions[0].size == data.len() as u64 {
            return self.expand(data, None, 0, Some(base));
        }
        for region in regions {
            let start = usize::try_from(region.offset).map_err(|_| "region exceeds input".to_string())?;
            let end = start.checked_add(usize::try_from(region.size).map_err(|_| "region exceeds input".to_string())?).ok_or("region exceeds input")?;
            let slice = data.get(start..end).ok_or("region exceeds input")?;
            let name = format!("offset-{}", base + region.offset);
            self.expand(slice, Some(name), 0, Some(base + region.offset))?;
        }
        Ok(())
    }

    fn expand(&mut self, data: &[u8], name: Option<String>, depth: u32, origin: Option<u64>) -> Result<(), String> {
        self.tick()?;
        let rooted = |region: &Found| origin.map(|at| (at + region.offset, region.size));
        if let Some(region) = full_container(data, &self.deadline)? {
            if depth >= self.max_depth {
                let shown = name.clone().unwrap_or_else(|| "payload".into());
                self.depth_limited.push(shown.clone());
                self.gaps.push(Gap {
                    kind: "depth-limited",
                    input_path: self.input_path.clone(),
                    relative: Some(shown.clone()),
                    handler: Some(region.handler.to_string()),
                    provider_id: Some(region.provider_id.clone()),
                    range: Some((region.offset, region.size)),
                    root: rooted(&region),
                    dependencies: Vec::new(),
                    continuation: "depth",
                });
                return self.publish(shown, data, depth);
            }
            let id = region.provider_id.clone();
            let handler = region.handler.to_string();
            match decode_container(&region, data, self.bytes_left, &mut || self.tick()) {
                Ok(payload) => {
                    self.chunks.push(Chunk {
                        input_path: name.clone().unwrap_or_else(|| self.input_path.clone()),
                        provider_id: id.clone(),
                        offset: rooted(&region).map(|(at, _)| at).unwrap_or(region.offset),
                        length: region.size,
                        handler: handler.clone(),
                        root: rooted(&region),
                        failed: false,
                        encrypted: encryption_status(&handler, data, false),
                    });
                    let blob = self.blob();
                    let root = rooted(&region);
                    match payload {
                        Payload::Transparent { data: inner, name: inner_name } => {
                            let next = name.clone().or(inner_name);
                            let child = next.clone().unwrap_or_else(|| "payload".into());
                            self.derivations.push(Derivation {
                                parent: name.clone().unwrap_or_else(|| self.input_path.clone()),
                                child: child.clone(),
                                blob: blob.clone(),
                                handler: Some(handler),
                                range: root,
                            });
                            self.expand(&inner, next, depth + 1, None)
                        }
                        Payload::Tree(entries) => self.store_tree(entries, None, &name, depth, blob, &handler, &id, region.offset, region.size, root),
                        Payload::Noted { entries, reason } => self.store_tree(entries, Some(reason), &name, depth, blob, &handler, &id, region.offset, region.size, root),
                    }
                }
                Err(error) => {
                    let missing = error.contains("is not implemented");
                    self.chunks.push(Chunk {
                        input_path: name.clone().unwrap_or_else(|| self.input_path.clone()),
                        provider_id: id.clone(),
                        offset: rooted(&region).map(|(at, _)| at).unwrap_or(region.offset),
                        length: region.size,
                        handler: handler.clone(),
                        root: rooted(&region),
                        failed: true,
                        encrypted: encryption_status(&handler, data, true),
                    });
                    self.gaps.push(Gap {
                        kind: if missing { "unknown-chunk-handler" } else { "extractor-failure" },
                        input_path: self.input_path.clone(),
                        relative: name.clone(),
                        handler: Some(handler),
                        provider_id: Some(id),
                        range: Some((region.offset, region.size)),
                        root: rooted(&region),
                        dependencies: Vec::new(),
                        continuation: if missing { "handler" } else { "failed" },
                    });
                    self.diagnostics.push(obj([("error", Str(error))]));
                    if let Some(shown) = name.clone() {
                        self.publish(shown, data, depth)?;
                    }
                    Ok(())
                }
            }
        } else if let Some(shown) = name {
            self.publish(shown, data, depth)
        } else {
            self.publish("payload".into(), data, depth)
        }
    }

    fn cover_unclassified(&mut self, length: u64, base: u64) -> Result<(), String> {
        if length == 0 {
            return Ok(());
        }
        let mut covered = vec![false; length as usize];
        for chunk in &self.chunks {
            let Some((file_off, len)) = chunk.root else { continue };
            if file_off < base || len == 0 {
                continue;
            }
            let start = (file_off - base) as usize;
            let end = start.saturating_add(len as usize).min(covered.len());
            if start >= covered.len() {
                continue;
            }
            for slot in &mut covered[start..end] {
                *slot = true;
            }
        }
        let mut index = 0usize;
        while index < covered.len() {
            if covered[index] {
                index += 1;
                continue;
            }
            let start = index;
            while index < covered.len() && !covered[index] {
                index += 1;
            }
            self.gaps.push(Gap {
                kind: "unclassified-range",
                input_path: self.input_path.clone(),
                relative: None,
                handler: None,
                provider_id: None,
                range: Some((base + start as u64, (index - start) as u64)),
                root: Some((base + start as u64, (index - start) as u64)),
                dependencies: Vec::new(),
                continuation: "unclassified",
            });
        }
        Ok(())
    }
}

fn continuation_table(gaps: &[Gap]) -> Vec<Json> {
    let mut seen = BTreeMap::<&str, &str>::new();
    for gap in gaps {
        seen.entry(gap.continuation).or_insert(match gap.continuation {
            "depth" => "Increase max_depth and extract this member again. The depth limit stopped before the nested container was unpacked.",
            "handler" => "This compression or filesystem handler is not implemented. Extract the published bytes with a handler that understands them.",
            "failed" => "The handler recognized the container and stopped on a structural or integrity error. The diagnostic records the reason.",
            "partial" => "A member was published from the blocks that were present. Its length was not fully determined, so coverage stays partial.",
            "unclassified" => "These bytes did not validate as one of the implemented filesystems or compressed streams.",
            other => other,
        });
    }
    seen.into_iter().map(|(id, instruction)| obj([("id", Str(id.into())), ("instruction", Str(instruction.into()))])).collect()
}

enum Payload {
    Transparent { data: Vec<u8>, name: Option<String> },
    Tree(Vec<Entry>),
    Noted { entries: Vec<Entry>, reason: String },
}

struct Entry {
    path: String,
    body: Body,
}

enum Body {
    File(Arc<[u8]>),
    Link { text: String, raw: Arc<[u8]> },
    Special,
    Dir,
}

fn file_body(bytes: Vec<u8>) -> Body {
    Body::File(Arc::<[u8]>::from(bytes))
}

fn link_body(payload: &[u8]) -> Body {
    let end = payload.iter().rposition(|byte| *byte != 0).map(|index| index + 1).unwrap_or(0);
    let raw = &payload[..end];
    Body::Link { text: String::from_utf8_lossy(raw).into_owned(), raw: Arc::<[u8]>::from(raw) }
}

fn pack_tree(entries: Vec<Entry>, note: Option<String>) -> Payload {
    match note {
        Some(reason) => Payload::Noted { entries, reason },
        None => Payload::Tree(entries),
    }
}

struct Found {
    offset: u64,
    size: u64,
    signature: String,
    description: String,
    confidence: u8,
    handler: &'static str,
    provider_id: String,
}

fn full_container(data: &[u8], deadline: &Instant) -> Result<Option<Found>, String> {
    let region = probe(data, 0, deadline)?;
    Ok(region.filter(|region| region.size == data.len() as u64))
}

fn scan_regions(data: &[u8], deadline: &Instant) -> Result<Vec<Found>, String> {
    let workers = worker_count() as usize;
    let parallel = workers > 1 && data.len() >= 256 * 1024;
    let found = if !parallel {
        scan_span(data, 0, data.len(), deadline)?
    } else {
        let chunk = data.len().div_ceil(workers).max(1);
        let mut found = Vec::new();
        std::thread::scope(|scope| {
            let mut joins = Vec::new();
            let mut start = 0usize;
            while start < data.len() {
                let end = (start + chunk).min(data.len());
                let begin = start;
                joins.push(scope.spawn(move || scan_span(data, begin, end, deadline)));
                start = end;
            }
            for join in joins {
                found.extend(join.join().map_err(|_| "firmware scan worker failed".to_string())??);
            }
            Ok::<(), String>(())
        })?;
        found
    };
    Ok(merge_regions(found, data.len() as u64))
}

fn scan_span(data: &[u8], start: usize, end: usize, deadline: &Instant) -> Result<Vec<Found>, String> {
    note_scan_worker();
    let mut found = Vec::new();
    let mut index = start;
    while index < end {
        if index % 65536 == 0 && Instant::now() > *deadline {
            return Err("Analysis budget exhausted".into());
        }
        if let Some(region) = probe(data, index, deadline)? {
            let next = index.saturating_add(region.size as usize).max(index + 1);
            found.push(region);
            index = next;
        } else {
            index += 1;
        }
    }
    Ok(found)
}

fn merge_regions(mut found: Vec<Found>, len: u64) -> Vec<Found> {
    found.sort_by(|a, b| a.offset.cmp(&b.offset).then(b.size.cmp(&a.size)));
    let mut kept = Vec::new();
    let mut cursor = 0u64;
    for region in found {
        if region.offset >= cursor && region.offset.saturating_add(region.size) <= len {
            cursor = region.offset + region.size;
            kept.push(region);
        }
    }
    kept
}

fn probe(data: &[u8], offset: usize, deadline: &Instant) -> Result<Option<Found>, String> {
    let Some(slice) = data.get(offset..) else { return Ok(None) };
    let mut best: Option<Found> = None;
    let mut consider = |region: Result<Option<Found>, String>| -> Result<(), String> {
        if let Some(region) = region? {
            if best.as_ref().map(|b| region.size > b.size).unwrap_or(true) {
                best = Some(region);
            }
        }
        Ok(())
    };
    consider(probe_gzip(slice, offset, deadline))?;
    consider(probe_xz(slice, offset, deadline))?;
    consider(probe_lzma(slice, offset, deadline))?;
    consider(probe_zstd(slice, offset, deadline))?;
    consider(probe_cpio(slice, offset, deadline))?;
    consider(Ok(probe_squash(slice, offset)))?;
    consider(probe_jffs2(slice, offset, deadline))?;
    consider(Ok(probe_ubi(slice, offset)))?;
    consider(Ok(probe_ubifs(slice, offset)))?;
    consider(Ok(probe_device_tree(slice, offset)))?;
    Ok(best)
}

/// A flattened device tree is a leaf artifact, not a container of further
/// members. The magic, a sane totalsize inside the remaining bytes, and a
/// plausible version identify it; the record-model walker renders it.
fn probe_device_tree(data: &[u8], offset: usize) -> Option<Found> {
    let slice = data.get(offset..)?;
    if slice.len() < 40 {
        return None;
    }
    let magic = u32::from_be_bytes(slice[0..4].try_into().ok()?);
    if magic != 0xd00d_feed {
        return None;
    }
    let totalsize = u32::from_be_bytes(slice[4..8].try_into().ok()?) as usize;
    if totalsize < 40 || totalsize > slice.len() {
        return None;
    }
    let version = u32::from_be_bytes(slice[20..24].try_into().ok()?);
    if version > 17 {
        return None;
    }
    Some(found(offset, totalsize, "dtb", "flat device tree", 255, "devicetree"))
}

fn observe(deadline: &Instant) -> Result<(), String> {
    if Instant::now() > *deadline { Err("Analysis budget exhausted".into()) } else { Ok(()) }
}

fn opt_bool(value: Option<bool>) -> Json {
    match value {
        Some(flag) => Bool(flag),
        None => Null,
    }
}

fn encryption_status(handler: &str, data: &[u8], failed: bool) -> Option<bool> {
    if encrypted_container(handler, data) {
        return Some(true);
    }
    if failed { None } else { Some(false) }
}

fn encrypted_container(handler: &str, data: &[u8]) -> bool {
    match handler {
        "ubifs" => ubifs_contains_encrypted_inode(data),
        "ubi" => ubi_contains_encrypted_inode(data),
        _ => false,
    }
}

fn found(offset: usize, size: usize, signature: &str, description: &str, confidence: u8, handler: &'static str) -> Found {
    Found {
        offset: offset as u64,
        size: size as u64,
        signature: signature.into(),
        description: description.into(),
        confidence,
        handler,
        provider_id: format!("{signature}:{offset:x}"),
    }
}

fn output_cap(limit: u64) -> usize {
    usize::try_from(limit.min(MAX_OUTPUT_BYTES)).unwrap_or(usize::MAX)
}

fn decode_container(region: &Found, data: &[u8], output_limit: u64, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<Payload, String> {
    let start = usize::try_from(region.offset).map_err(|_| "region exceeds input".to_string())?;
    let span = usize::try_from(region.size).map_err(|_| "region exceeds input".to_string())?;
    let end = start.checked_add(span).ok_or("region exceeds input")?;
    let slice = data.get(start..end).ok_or("region exceeds input")?;
    let cap = output_cap(output_limit);
    match region.handler {
        "gzip" => gzip_decode_tick(slice, cap, tick).map(|(bytes, name, _)| Payload::Transparent { data: bytes, name }),
        "xz" => xz_parts(slice, cap, tick).map(|(bytes, _)| Payload::Transparent { data: bytes, name: None }),
        "lzma" => lzma_alone_parts(slice, cap, tick).map(|(bytes, _)| Payload::Transparent { data: bytes, name: None }),
        "zstd" => zstd_parts(slice, cap, tick).map(|(bytes, _)| Payload::Transparent { data: bytes, name: None }),
        "cpio" => cpio_decode(slice, output_limit, tick).map(Payload::Tree),
        "squash" => squash_decode(slice, output_limit, tick).map(Payload::Tree),
        "jffs2" => jffs2_decode(slice, output_limit, tick).map(|(entries, note)| pack_tree(entries, note)),
        "ubi" => ubi_decode(slice, output_limit, tick).map(|(entries, note)| pack_tree(entries, note)),
        "ubifs" => ubifs_decode(slice, output_limit, tick).map(|(entries, note)| pack_tree(entries, note)),
        "devicetree" => Ok(Payload::Transparent { data: slice.to_vec(), name: None }),
        other => Err(format!("{other} is not implemented")),
    }
}

fn engine_record(path: Option<PathBuf>) -> Json {
    let hash = path.as_ref().and_then(|item| fs::read(item).ok()).map(|bytes| sha256(&bytes));
    let text = path.as_ref().and_then(|item| item.to_str().map(str::to_string));
    obj([
        ("executable_path", opt_str(text)),
        ("executable_sha256", opt_str(hash)),
        ("name", Str("native-firmware".into())),
        ("source_revision", Null),
        ("version", Str("1".into())),
        ("worker_count", num(worker_count())),
    ])
}

fn engine() -> Json {
    engine_record(std::env::current_exe().ok())
}

fn object<'a>(value: &'a Json) -> Result<&'a BTreeMap<String, Json>, String> {
    match value {
        Obj(map) => Ok(map),
        _ => Err("Expected object".into()),
    }
}

fn require_keys(map: &BTreeMap<String, Json>, allowed: &[&str]) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("Unexpected field {key}"));
        }
    }
    Ok(())
}

fn required_text<'a>(map: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a str, String> {
    match map.get(key) {
        Some(Str(text)) if !text.is_empty() => Ok(text),
        Some(_) => Err(format!("{key} must be text")),
        None => Err(format!("Missing {key}")),
    }
}

fn optional_u64(map: &BTreeMap<String, Json>, key: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    match map.get(key) {
        None => Ok(default),
        Some(value) => {
            let number = json_u64(value).map_err(|_| format!("{key} must be an integer"))?;
            if number < min || number > max {
                Err(format!("{key} is outside {min}..={max}"))
            } else {
                Ok(number)
            }
        }
    }
}

fn json_u64(value: &Json) -> Result<u64, String> {
    let Num(text) = value else { return Err("Expected an integer".into()) };
    if text == "0" {
        return Ok(0);
    }
    if text.starts_with('-') || text.starts_with('0') || text.chars().any(|c| !c.is_ascii_digit()) {
        return Err("Expected an integer".into());
    }
    let number = text.parse::<u64>().map_err(|_| "Expected an integer".to_string())?;
    if number > MAX_SAFE {
        return Err("Integer exceeds the safe range".into());
    }
    Ok(number)
}

fn parse_range(value: &Json, file_len: u64) -> Result<(u64, u64), String> {
    let map = object(value)?;
    require_keys(map, &["offset", "length"])?;
    if !map.contains_key("offset") || !map.contains_key("length") {
        return Err("range requires offset and length".into());
    }
    let offset = json_u64(map.get("offset").unwrap()).map_err(|_| "range offset must be an integer".to_string())?;
    let length = json_u64(map.get("length").unwrap()).map_err(|_| "range length must be an integer".to_string())?;
    if length == 0 {
        return Err("range length must be positive".into());
    }
    let end = offset.checked_add(length).ok_or("range exceeds the file")?;
    if end > file_len {
        return Err("range exceeds the file".into());
    }
    Ok((offset, length))
}

fn require_absolute(path: &str) -> Result<(), String> {
    if path.contains('\0') {
        return Err("Local filesystem paths cannot contain NUL".into());
    }
    if !Path::new(path).is_absolute() {
        return Err("must be an absolute local filesystem path".into());
    }
    Ok(())
}

fn read_regular(path: &str, limit: u64, deadline: &Instant) -> Result<Vec<u8>, String> {
    if Instant::now() > *deadline {
        return Err("Analysis budget exhausted".into());
    }
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("Expected a regular file".into());
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if Instant::now() > *deadline {
            return Err("Analysis budget exhausted".into());
        }
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let next = (out.len() as u64).checked_add(n as u64).ok_or_else(|| format!("input exceeds {limit} bytes"))?;
        if next > limit {
            return Err(format!("input exceeds {limit} bytes"));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn num(value: u64) -> Json {
    Num(value.to_string())
}

fn obj<const N: usize>(pairs: [(&str, Json); N]) -> Json {
    Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn obj_owned(pairs: Vec<(&str, Json)>) -> Json {
    Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn opt_str(value: Option<String>) -> Json {
    value.map(Str).unwrap_or(Null)
}

fn opt_range(value: Option<(u64, u64)>) -> Json {
    value.map(|(offset, length)| range_json(offset, length)).unwrap_or(Null)
}

fn range_json(offset: u64, length: u64) -> Json {
    obj([("length", num(length)), ("offset", num(offset))])
}

fn join_rel(prefix: &str, name: &str) -> String {
    if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") }
}

fn sanitize_rel(path: &str) -> String {
    path.split(['/', '\\']).filter(|p| !p.is_empty() && *p != "." && *p != "..").map(|part| {
        let cleaned: String = part.chars().map(|c| if "<>:\"|?*".contains(c) || c.is_control() { '_' } else { c }).collect();
        if cleaned.is_empty() { "_".into() } else { cleaned }
    }).collect::<Vec<_>>().join("/")
}

fn safe_join(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let mut out = root.to_path_buf();
    if rel.is_empty() {
        return Err("empty relative path".into());
    }
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err("relative path escapes the output directory".into());
        }
        out.push(part);
    }
    Ok(out)
}

fn reserved_device_path(rel: &str) -> bool {
    #[cfg(windows)]
    {
        return rel.split('/').any(reserved_device_name);
    }
    #[cfg(not(windows))]
    {
        let _ = rel;
        false
    }
}

#[cfg(windows)]
fn reserved_device_name(part: &str) -> bool {
    let trimmed = part.trim_end_matches([' ', '.']);
    if trimmed.is_empty() {
        return false;
    }
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") || numbered_device(&upper)
}

#[cfg(windows)]
fn numbered_device(upper: &str) -> bool {
    let bytes = upper.as_bytes();
    if bytes.len() == 4 && (upper.starts_with("COM") || upper.starts_with("LPT")) {
        return matches!(bytes[3], b'1'..=b'9');
    }
    matches!(upper, "COM\u{00B9}" | "COM\u{00B2}" | "COM\u{00B3}" | "LPT\u{00B9}" | "LPT\u{00B2}" | "LPT\u{00B3}")
}

fn verbatim_absolute(path: &Path) -> Result<PathBuf, String> {
    let text = path.to_str().ok_or("published path is not Unicode")?;
    let normalized = text.replace('/', "\\");
    if normalized.starts_with(r"\\?\") {
        return Ok(PathBuf::from(normalized));
    }
    if let Some(rest) = normalized.strip_prefix(r"\\") {
        return Ok(PathBuf::from(format!(r"\\?\UNC\{rest}")));
    }
    Ok(PathBuf::from(format!(r"\\?\{normalized}")))
}

fn publish_reserved_file(dest: &Path, bytes: &[u8]) -> Result<Option<PathBuf>, String> {
    let extended = verbatim_absolute(dest)?;
    if let Some(parent) = extended.parent() {
        if fs::create_dir_all(parent).is_err() {
            return Ok(None);
        }
    }
    {
        let mut handle = match File::create_new(&extended) {
            Ok(handle) => handle,
            Err(_) => return Ok(None),
        };
        if handle.write_all(bytes).is_err() {
            return Ok(None);
        }
    }
    if reserved_file_is_real(&extended, bytes) { Ok(Some(extended)) } else { Ok(None) }
}

fn reserved_file_is_real(path: &Path, bytes: &[u8]) -> bool {
    let Some(parent) = path.parent() else { return false };
    let Some(name) = path.file_name() else { return false };
    let Ok(listing) = fs::read_dir(parent) else { return false };
    let listed = listing.flatten().any(|entry| {
        entry.file_name() == name && entry.metadata().map(|meta| meta.is_file() && meta.len() == bytes.len() as u64).unwrap_or(false)
    });
    listed && fs::read(path).ok().as_deref() == Some(bytes)
}

fn sha256(data: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(data);
    hash.hex()
}

struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    filled: usize,
    bits: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self { state: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], block: [0; 64], filled: 0, bits: 0 }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.bits = self.bits.wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.filled > 0 {
            let n = (64 - self.filled).min(data.len());
            self.block[self.filled..self.filled + n].copy_from_slice(&data[..n]);
            self.filled += n;
            data = &data[n..];
            if self.filled == 64 {
                let block = self.block;
                self.compress(&block);
                self.filled = 0;
            }
        }
        while data.len() >= 64 {
            self.compress(&data[..64]);
            data = &data[64..];
        }
        self.block[..data.len()].copy_from_slice(data);
        self.filled = data.len();
    }
    fn hex(mut self) -> String {
        let filled = self.filled;
        self.block[filled] = 0x80;
        if filled + 1 > 56 {
            for b in &mut self.block[filled + 1..] { *b = 0; }
            let block = self.block;
            self.compress(&block);
            self.block = [0; 64];
        } else {
            for b in &mut self.block[filled + 1..56] { *b = 0; }
        }
        self.block[56..].copy_from_slice(&self.bits.to_be_bytes());
        let block = self.block;
        self.compress(&block);
        let mut out = String::with_capacity(64);
        for word in self.state { out.push_str(&format!("{word:08x}")); }
        out
    }
    fn compress(&mut self, block: &[u8]) {
        const K: [u32; 64] = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]); }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut a = self.state;
        for i in 0..64 {
            let s1 = a[4].rotate_right(6) ^ a[4].rotate_right(11) ^ a[4].rotate_right(25);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let t1 = a[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a[0].rotate_right(2) ^ a[0].rotate_right(13) ^ a[0].rotate_right(22);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            let t2 = s0.wrapping_add(maj);
            a[7] = a[6]; a[6] = a[5]; a[5] = a[4]; a[4] = a[3].wrapping_add(t1); a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 { self.state[i] = self.state[i].wrapping_add(a[i]); }
    }
}

fn crc32(data: &[u8]) -> u32 {
    crc32_at(0, data)
}

fn crc32_at(init: u32, data: &[u8]) -> u32 {
    let mut crc = !init;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 { crc = if crc & 1 == 1 { (crc >> 1) ^ 0xEDB88320 } else { crc >> 1 }; }
    }
    !crc
}

fn crc32_le(seed: u32, data: &[u8]) -> u32 {
    let mut crc = seed;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 { crc = if crc & 1 == 1 { (crc >> 1) ^ 0xEDB88320 } else { crc >> 1 }; }
    }
    crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    acc: u32,
    have: u32,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self { Self { data, pos: 0, acc: 0, have: 0 } }
    fn pull(&mut self) -> Result<(), String> {
        let byte = *self.data.get(self.pos).ok_or("compressed stream ended early")?;
        self.pos += 1;
        self.acc |= u32::from(byte) << self.have;
        self.have += 8;
        Ok(())
    }
    fn bits(&mut self, n: u32) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        if n > 31 {
            return Err("bit request is invalid".into());
        }
        while self.have < n { self.pull()?; }
        let value = self.acc & ((1u32 << n) - 1);
        self.acc >>= n;
        self.have -= n;
        Ok(value)
    }
    fn align(&mut self) {
        let drop_bits = self.have % 8;
        self.acc >>= drop_bits;
        self.have -= drop_bits;
    }
}

struct Huff {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huff {
    fn from_lengths(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 { return Err("deflate code length is invalid".into()); }
            if len > 0 { counts[len as usize] = counts[len as usize].checked_add(1).ok_or("deflate code lengths overflow")?; }
        }
        let mut left = 1i32;
        for len in 1..=15 {
            left <<= 1;
            left -= i32::from(counts[len]);
            if left < 0 { return Err("deflate Huffman table is oversubscribed".into()); }
        }
        let mut next = [0u16; 16];
        let mut cursor = 0u16;
        for len in 1..=15 {
            next[len] = cursor;
            cursor = cursor.saturating_add(counts[len]);
        }
        let mut symbols = vec![0u16; cursor as usize];
        let mut offsets = next;
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let at = offsets[len as usize] as usize;
                symbols[at] = sym as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }
    fn symbol(&self, bits: &mut Bits) -> Result<u16, String> {
        let mut code = 0u32;
        let mut first = 0u32;
        let mut index = 0u32;
        for len in 1..=15 {
            code |= bits.bits(1)?;
            let count = u32::from(self.counts[len]);
            if code < first + count {
                return self.symbols.get((index + code - first) as usize).copied().ok_or("deflate symbol missing".to_string());
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid deflate code".into())
    }
}

fn fixed_tables() -> Result<(Huff, Huff), String> {
    let mut lit = vec![8u8; 288];
    for item in &mut lit[144..256] { *item = 9; }
    for item in &mut lit[256..280] { *item = 7; }
    for item in &mut lit[280..288] { *item = 8; }
    Ok((Huff::from_lengths(&lit)?, Huff::from_lengths(&[5u8; 32])?))
}

fn inflate(data: &[u8], limit: usize) -> Result<(Vec<u8>, usize), String> {
    inflate_tick(data, limit, &mut || Ok(()))
}

fn inflate_tick(data: &[u8], limit: usize, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize), String> {
    let mut bits = Bits::new(data);
    let mut out = Vec::new();
    let (fixed_lit, fixed_dist) = fixed_tables()?;
    loop {
        tick()?;
        let final_block = bits.bits(1)?;
        let kind = bits.bits(2)?;
        match kind {
            0 => {
                bits.align();
                let len = bits.bits(16)? as usize;
                let nlen = bits.bits(16)? as usize;
                if len ^ 0xFFFF != nlen { return Err("stored deflate length is inconsistent".into()); }
                for _ in 0..len {
                    if out.len() >= limit { return Err("decompressed output exceeds the budget".into()); }
                    out.push(bits.bits(8)? as u8);
                }
            }
            1 => inflate_codes(&mut bits, &fixed_lit, &fixed_dist, &mut out, limit)?,
            2 => {
                let (lit, dist) = dynamic_tables(&mut bits)?;
                inflate_codes(&mut bits, &lit, &dist, &mut out, limit)?;
            }
            _ => return Err("reserved deflate block".into()),
        }
        if final_block == 1 { break; }
    }
    bits.align();
    Ok((out, bits.pos))
}

fn dynamic_tables(bits: &mut Bits) -> Result<(Huff, Huff), String> {
    let hlit = bits.bits(5)? as usize + 257;
    let hdist = bits.bits(5)? as usize + 1;
    let hclen = bits.bits(4)? as usize + 4;
    if hlit > 286 || hdist > 32 { return Err("dynamic deflate header is invalid".into()); }
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let mut clen = [0u8; 19];
    for i in 0..hclen { clen[ORDER[i]] = bits.bits(3)? as u8; }
    let code_huff = Huff::from_lengths(&clen)?;
    let mut lengths = vec![0u8; hlit + hdist];
    let mut index = 0;
    while index < lengths.len() {
        let sym = code_huff.symbol(bits)? as usize;
        match sym {
            0..=15 => { lengths[index] = sym as u8; index += 1; }
            16 => {
                if index == 0 { return Err("deflate repeat has no previous length".into()); }
                let prev = lengths[index - 1];
                let n = bits.bits(2)? as usize + 3;
                if index + n > lengths.len() { return Err("deflate repeat exceeds the table".into()); }
                for _ in 0..n { lengths[index] = prev; index += 1; }
            }
            17 => {
                let n = bits.bits(3)? as usize + 3;
                if index + n > lengths.len() { return Err("deflate zero-repeat exceeds the table".into()); }
                index += n;
            }
            18 => {
                let n = bits.bits(7)? as usize + 11;
                if index + n > lengths.len() { return Err("deflate zero-repeat exceeds the table".into()); }
                index += n;
            }
            _ => return Err("invalid deflate code-length symbol".into()),
        }
    }
    Ok((Huff::from_lengths(&lengths[..hlit])?, Huff::from_lengths(&lengths[hlit..])?))
}

fn inflate_codes(bits: &mut Bits, lit: &Huff, dist: &Huff, out: &mut Vec<u8>, limit: usize) -> Result<(), String> {
    const LEN_BASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const LEN_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DIST_BASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    const DIST_EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    loop {
        let symbol = lit.symbol(bits)?;
        match symbol {
            0..=255 => {
                if out.len() >= limit { return Err("decompressed output exceeds the budget".into()); }
                out.push(symbol as u8);
            }
            256 => return Ok(()),
            257..=285 => {
                let idx = (symbol - 257) as usize;
                let mut length = usize::from(LEN_BASE[idx]) + bits.bits(u32::from(LEN_EXTRA[idx]))? as usize;
                let dsym = dist.symbol(bits)? as usize;
                if dsym >= 30 { return Err("deflate distance symbol is invalid".into()); }
                let distance = usize::from(DIST_BASE[dsym]) + bits.bits(u32::from(DIST_EXTRA[dsym]))? as usize;
                if distance == 0 || distance > out.len() { return Err("deflate distance is outside the output".into()); }
                if out.len().checked_add(length).map(|n| n > limit).unwrap_or(true) { return Err("decompressed output exceeds the budget".into()); }
                while length > 0 {
                    out.push(out[out.len() - distance]);
                    length -= 1;
                }
            }
            _ => return Err("deflate literal symbol is invalid".into()),
        }
    }
}

fn zlib_decode(data: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    if data.len() < 6 { return Err("zlib stream is too short".into()); }
    let cmf = data[0];
    let flg = data[1];
    if cmf & 0x0F != 8 || (u16::from(cmf) * 256 + u16::from(flg)) % 31 != 0 || flg & 0x20 != 0 {
        return Err("zlib header is invalid".into());
    }
    let (out, used) = inflate(&data[2..], limit)?;
    let end = 2 + used;
    let check_end = end.checked_add(4).ok_or("zlib checksum is missing")?;
    let check = data.get(end..check_end).ok_or("zlib checksum is missing")?;
    let expect = u32::from_be_bytes([check[0], check[1], check[2], check[3]]);
    if adler32(&out) != expect { return Err("zlib checksum does not match".into()); }
    Ok(out)
}

fn gzip_decode(data: &[u8], limit: usize) -> Result<(Vec<u8>, Option<String>, usize), String> {
    gzip_decode_tick(data, limit, &mut || Ok(()))
}

fn gzip_decode_tick(data: &[u8], limit: usize, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, Option<String>, usize), String> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut name = None;
    if data.len() < 10 || data[0] != 0x1F || data[1] != 0x8B || data[2] != 8 {
        return Err("deflate member header is invalid".into());
    }
    while pos.checked_add(10).is_some_and(|end| end <= data.len()) && data[pos] == 0x1F && data[pos + 1] == 0x8B {
        if data[pos + 2] != 8 || data[pos + 3] & 0xE0 != 0 { return Err("deflate member header is invalid".into()); }
        let flags = data[pos + 3];
        pos += 10;
        if flags & 4 != 0 {
            let xlen = u16::from_le_bytes([*data.get(pos).ok_or("gzip extra is truncated")?, *data.get(pos + 1).ok_or("gzip extra is truncated")?]) as usize;
            pos = pos.checked_add(2 + xlen).ok_or("gzip extra is truncated")?;
        }
        if flags & 8 != 0 {
            let start = pos;
            while pos < data.len() && data[pos] != 0 {
                if pos % 65536 == 0 { tick()?; }
                pos += 1;
            }
            if pos >= data.len() { return Err("gzip name is truncated".into()); }
            if name.is_none() { name = Some(String::from_utf8_lossy(&data[start..pos]).into_owned()); }
            pos += 1;
        }
        if flags & 16 != 0 {
            while pos < data.len() && data[pos] != 0 {
                if pos % 65536 == 0 { tick()?; }
                pos += 1;
            }
            if pos >= data.len() { return Err("gzip comment is truncated".into()); }
            pos += 1;
        }
        if flags & 2 != 0 { pos = pos.checked_add(2).ok_or("gzip header checksum is truncated")?; }
        let (chunk, used) = inflate_tick(data.get(pos..).ok_or("gzip body is missing")?, limit.saturating_sub(out.len()), tick)?;
        pos = pos.checked_add(used).ok_or("gzip body is truncated")?;
        let trailer_end = pos.checked_add(8).ok_or("gzip trailer is missing")?;
        let trailer = data.get(pos..trailer_end).ok_or("gzip trailer is missing")?;
        let expect_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let expect_size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        if crc32(&chunk) != expect_crc || (chunk.len() as u32) != expect_size { return Err("gzip trailer does not match".into()); }
        pos = trailer_end;
        out.extend(chunk);
        if pos >= data.len() || data.get(pos) != Some(&0x1F) { break; }
    }
    if out.is_empty() && pos == 0 { return Err("deflate member was not decoded".into()); }
    if name.as_deref().map(|n| n.is_empty() || n.contains('\0') || n.contains('/') || n.contains('\\')).unwrap_or(false) { name = None; }
    Ok((out, name, pos))
}

fn probe_gzip(data: &[u8], offset: usize, deadline: &Instant) -> Result<Option<Found>, String> {
    if data.len() < 10 || data[0] != 0x1F || data[1] != 0x8B || data[2] != 8 || data[3] & 0xE0 != 0 { return Ok(None); }
    let mut tick = || observe(deadline);
    match gzip_decode_tick(data, 32 * 1024 * 1024, &mut tick) {
        Ok((_out, _name, consumed)) if consumed > 0 && consumed <= data.len() => Ok(Some(found(offset, consumed, "deflate-member", "deflate member", 255, "gzip"))),
        Err(error) if error == "Analysis budget exhausted" => Err(error),
        _ => Ok(None),
    }
}

fn cpio_decode(data: &[u8], limit: u64, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<Vec<Entry>, String> {
    if data.starts_with(b"070707") { return cpio_odc(data, limit, tick); }
    if data.starts_with(b"070701") || data.starts_with(b"070702") { return cpio_newc(data, limit, tick); }
    Err("cpio magic was not recognized".into())
}

fn cpio_newc(data: &[u8], limit: u64, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<Vec<Entry>, String> {
    let mut pos = 0usize;
    let mut entries = Vec::new();
    let mut seen: BTreeMap<(u32, u32, u32), Arc<[u8]>> = BTreeMap::new();
    let mut pending: BTreeMap<(u32, u32, u32), Vec<usize>> = BTreeMap::new();
    let mut accounted = 0u64;
    while pos + 110 <= data.len() {
        tick()?;
        let magic = data.get(pos..pos + 6).ok_or("cpio header is truncated")?;
        let crc_mode = if magic == b"070701" { false } else if magic == b"070702" { true } else { break };
        let fields = parse_hex_fields(&data[pos + 6..pos + 110], 13)?;
        let ino = fields[0];
        let mode = fields[1];
        let dev_major = fields[7];
        let dev_minor = fields[8];
        let filesize = fields[6] as usize;
        let namesize = fields[11] as usize;
        if namesize == 0 || namesize > 4096 { return Err("cpio name length is invalid".into()); }
        let name_at = pos.checked_add(110).ok_or("cpio name is truncated")?;
        let name_end = name_at.checked_add(namesize).ok_or("cpio name is truncated")?;
        let name_bytes = data.get(name_at..name_end).ok_or("cpio name is truncated")?;
        if name_bytes.last() != Some(&0) { return Err("cpio name is not terminated".into()); }
        let end = name_bytes.iter().rposition(|byte| *byte != 0).map(|index| index + 1).unwrap_or(0);
        let name = String::from_utf8_lossy(&name_bytes[..end]).into_owned();
        let data_at = align4(name_end)?;
        let data_end = data_at.checked_add(filesize).ok_or("cpio payload is truncated")?;
        if filesize as u64 > limit { return Err("output byte budget exhausted".into()); }
        let payload = data.get(data_at..data_end).ok_or("cpio payload is truncated")?.to_vec();
        if crc_mode {
            let sum = payload.iter().fold(0u32, |acc, byte| acc.wrapping_add(u32::from(*byte)));
            if sum != fields[12] { return Err(format!("cpio checksum does not match for {name}")); }
        }
        pos = align4(data_end)?;
        if name == "TRAILER!!!" { break; }
        push_cpio(&mut entries, &mut seen, &mut pending, &mut accounted, limit, (dev_major, dev_minor, ino), mode, &name, payload)?;
    }
    if entries.is_empty() && seen.is_empty() && pending.is_empty() && !data.windows(10).any(|w| w == b"TRAILER!!!") {
        return Err("cpio archive has no trailer".into());
    }
    Ok(entries)
}

fn cpio_odc(data: &[u8], limit: u64, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<Vec<Entry>, String> {
    let mut pos = 0usize;
    let mut entries = Vec::new();
    let mut seen: BTreeMap<(u32, u32, u32), Arc<[u8]>> = BTreeMap::new();
    let mut pending: BTreeMap<(u32, u32, u32), Vec<usize>> = BTreeMap::new();
    let mut accounted = 0u64;
    while pos + 76 <= data.len() && data.get(pos..pos + 6) == Some(b"070707") {
        tick()?;
        let dev = octal(&data[pos + 6..pos + 12])?;
        let ino = octal(&data[pos + 12..pos + 18])?;
        let mode = octal(&data[pos + 18..pos + 24])?;
        let namesize = octal(&data[pos + 59..pos + 65])? as usize;
        let filesize = octal(&data[pos + 65..pos + 76])? as usize;
        if namesize == 0 || namesize > 4096 { return Err("cpio name length is invalid".into()); }
        let name_at = pos.checked_add(76).ok_or("cpio name is truncated")?;
        let name_end = name_at.checked_add(namesize).ok_or("cpio name is truncated")?;
        let name_bytes = data.get(name_at..name_end).ok_or("cpio name is truncated")?;
        let terminated = name_bytes.last() == Some(&0);
        let name = if terminated {
            String::from_utf8_lossy(&name_bytes[..name_bytes.len() - 1]).into_owned()
        } else {
            String::from_utf8_lossy(name_bytes).into_owned()
        };
        let data_end = name_end.checked_add(filesize).ok_or("cpio payload is truncated")?;
        if filesize as u64 > limit { return Err("output byte budget exhausted".into()); }
        let payload = data.get(name_end..data_end).ok_or("cpio payload is truncated")?.to_vec();
        pos = data_end;
        if terminated && name == "TRAILER!!!" { break; }
        push_cpio(&mut entries, &mut seen, &mut pending, &mut accounted, limit, (dev, 0, ino), mode, &name, payload)?;
    }
    Ok(entries)
}

fn push_cpio(entries: &mut Vec<Entry>, seen: &mut BTreeMap<(u32, u32, u32), Arc<[u8]>>, pending: &mut BTreeMap<(u32, u32, u32), Vec<usize>>, accounted: &mut u64, limit: u64, id: (u32, u32, u32), mode: u32, name: &str, payload: Vec<u8>) -> Result<(), String> {
    if name.is_empty() || name.split('/').any(|p| p == ".." || p.is_empty()) && name != "." {
        if name.split('/').any(|p| p == "..") { return Err("cpio name escapes its archive".into()); }
    }
    let kind = mode & 0o170000;
    if kind == 0o040000 {
        entries.push(Entry { path: name.trim_end_matches('/').to_string(), body: Body::Dir });
        return Ok(());
    }
    if kind == 0o120000 {
        entries.push(Entry { path: name.into(), body: link_body(&payload) });
        return Ok(());
    }
    if kind == 0o020000 || kind == 0o060000 || kind == 0o010000 || kind == 0o140000 {
        entries.push(Entry { path: name.into(), body: Body::Special });
        return Ok(());
    }
    if payload.is_empty() {
        if let Some(saved) = seen.get(&id) {
            let logical = saved.len() as u64;
            if accounted.saturating_add(logical) > limit { return Err("output byte budget exhausted".into()); }
            *accounted += logical;
            entries.push(Entry { path: name.into(), body: Body::File(Arc::clone(saved)) });
        } else {
            let index = entries.len();
            entries.push(Entry { path: name.into(), body: Body::File(Arc::from([])) });
            pending.entry(id).or_default().push(index);
        }
        return Ok(());
    }
    let logical = payload.len() as u64;
    if accounted.saturating_add(logical) > limit { return Err("output byte budget exhausted".into()); }
    *accounted += logical;
    let shared: Arc<[u8]> = Arc::from(payload);
    if let std::collections::btree_map::Entry::Vacant(slot) = seen.entry(id) {
        if let Some(indexes) = pending.remove(&id) {
            for index in indexes {
                let alias = shared.len() as u64;
                if accounted.saturating_add(alias) > limit { return Err("output byte budget exhausted".into()); }
                *accounted += alias;
                entries[index].body = Body::File(Arc::clone(&shared));
            }
        }
        slot.insert(Arc::clone(&shared));
    }
    entries.push(Entry { path: name.into(), body: Body::File(shared) });
    Ok(())
}

fn parse_hex_fields(data: &[u8], count: usize) -> Result<Vec<u32>, String> {
    if data.len() < count * 8 { return Err("cpio header is truncated".into()); }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let text = std::str::from_utf8(&data[i * 8..i * 8 + 8]).map_err(|_| "cpio header is not hexadecimal")?;
        out.push(u32::from_str_radix(text, 16).map_err(|_| "cpio header is not hexadecimal".to_string())?);
    }
    Ok(out)
}

fn octal(data: &[u8]) -> Result<u32, String> {
    let text = std::str::from_utf8(data).map_err(|_| "cpio header is not octal")?;
    u32::from_str_radix(text.trim_start_matches('0').is_empty().then_some("0").unwrap_or(text.trim_start_matches('0')), 8).map_err(|_| "cpio header is not octal".to_string())
}

fn align4(value: usize) -> Result<usize, String> {
    value.checked_add(3).map(|n| n & !3).ok_or_else(|| "cpio alignment overflowed".to_string())
}

fn probe_cpio(data: &[u8], offset: usize, deadline: &Instant) -> Result<Option<Found>, String> {
    if !(data.starts_with(b"070701") || data.starts_with(b"070702") || data.starts_with(b"070707")) { return Ok(None); }
    let mut tick = || observe(deadline);
    let entries = match cpio_decode(data, MAX_OUTPUT_BYTES, &mut tick) {
        Ok(entries) => entries,
        Err(error) if error == "Analysis budget exhausted" => return Err(error),
        Err(_) => return Ok(None),
    };
    let consumed = match cpio_span(data, deadline) {
        Ok(Some(consumed)) if consumed > 0 => consumed,
        Ok(_) => return Ok(None),
        Err(error) => return Err(error),
    };
    let _ = entries;
    let signature = if data.starts_with(b"070702") { "cpio-crc" } else if data.starts_with(b"070707") { "cpio-odc" } else { "cpio-newc" };
    Ok(Some(found(offset, consumed, signature, "cpio archive", 255, "cpio")))
}

fn cpio_span(data: &[u8], deadline: &Instant) -> Result<Option<usize>, String> {
    let mut steps = 0u32;
    let mut step = || -> Result<(), String> {
        steps += 1;
        if steps % 32 == 0 { observe(deadline)?; }
        Ok(())
    };
    if data.starts_with(b"070707") {
        let mut pos = 0usize;
        while pos + 76 <= data.len() && data.get(pos..pos + 6) == Some(b"070707") {
            step()?;
            let Some(namesize) = octal(&data[pos + 59..pos + 65]).ok().map(|n| n as usize) else { return Ok(None) };
            let Some(filesize) = octal(&data[pos + 65..pos + 76]).ok().map(|n| n as usize) else { return Ok(None) };
            let Some(name_at) = pos.checked_add(76) else { return Ok(None) };
            let Some(name_end) = name_at.checked_add(namesize) else { return Ok(None) };
            let Some(name) = data.get(name_at..name_end) else { return Ok(None) };
            let Some(next) = name_end.checked_add(filesize) else { return Ok(None) };
            if name == b"TRAILER!!!\0" { return Ok(Some(next)); }
            pos = next;
        }
        return Ok(None);
    }
    let mut pos = 0usize;
    while pos + 110 <= data.len() {
        step()?;
        let Some(magic) = data.get(pos..pos + 6) else { return Ok(None) };
        if magic != b"070701" && magic != b"070702" { return Ok(None); }
        let Ok(fields) = parse_hex_fields(&data[pos + 6..pos + 110], 13) else { return Ok(None) };
        let namesize = fields[11] as usize;
        let filesize = fields[6] as usize;
        let Some(name_at) = pos.checked_add(110) else { return Ok(None) };
        let Some(name_end) = name_at.checked_add(namesize) else { return Ok(None) };
        let Some(name) = data.get(name_at..name_end) else { return Ok(None) };
        let Some(aligned_name) = align4(name_end).ok() else { return Ok(None) };
        let Some(data_end) = aligned_name.checked_add(filesize) else { return Ok(None) };
        let Some(next) = align4(data_end).ok() else { return Ok(None) };
        if namesize == 11 && name == b"TRAILER!!!\0" { return Ok(Some(next)); }
        pos = next;
    }
    Ok(None)
}

pub(crate) fn xxh64(data: &[u8]) -> u64 {
    const P1: u64 = 0x9E3779B185EBCA87;
    const P2: u64 = 0xC2B2AE3D27D4EB4F;
    const P3: u64 = 0x165667B19E3779F9;
    const P4: u64 = 0x85EBCA77C2B2AE63;
    const P5: u64 = 0x27D4EB2F165667C5;
    let mut pos = 0usize;
    let mut acc = if data.len() >= 32 {
        let mut a1 = P1.wrapping_add(P2);
        let mut a2 = P2;
        let mut a3 = 0u64;
        let mut a4 = 0u64.wrapping_sub(P1);
        while pos + 32 <= data.len() {
            a1 = round64(a1, rd64(data, pos));
            a2 = round64(a2, rd64(data, pos + 8));
            a3 = round64(a3, rd64(data, pos + 16));
            a4 = round64(a4, rd64(data, pos + 24));
            pos += 32;
        }
        {
            let mut folded = a1.rotate_left(1).wrapping_add(a2.rotate_left(7)).wrapping_add(a3.rotate_left(12)).wrapping_add(a4.rotate_left(18));
            folded = mix64(folded, a1);
            folded = mix64(folded, a2);
            folded = mix64(folded, a3);
            folded = mix64(folded, a4);
            folded
        }
    } else {
        P5
    };
    acc = acc.wrapping_add(data.len() as u64);
    while pos + 8 <= data.len() {
        acc ^= round64(0, rd64(data, pos));
        acc = acc.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        pos += 8;
    }
    if pos + 4 <= data.len() {
        acc ^= u64::from(u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap())).wrapping_mul(P1);
        acc = acc.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        pos += 4;
    }
    while pos < data.len() {
        acc ^= u64::from(data[pos]).wrapping_mul(P5);
        acc = acc.rotate_left(11).wrapping_mul(P1);
        pos += 1;
    }
    acc ^= acc >> 33;
    acc = acc.wrapping_mul(P2);
    acc ^= acc >> 29;
    acc = acc.wrapping_mul(P3);
    acc ^= acc >> 32;
    acc
}

fn rd64(data: &[u8], pos: usize) -> u64 {
    u64::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
}
fn round64(acc: u64, lane: u64) -> u64 { acc.wrapping_add(lane.wrapping_mul(0xC2B2AE3D27D4EB4F)).rotate_left(31).wrapping_mul(0x9E3779B185EBCA87) }
fn mix64(mut acc: u64, lane: u64) -> u64 {
    acc ^= round64(0, lane);
    acc.wrapping_mul(0x9E3779B185EBCA87).wrapping_add(0x85EBCA77C2B2AE63)
}

fn probe_lzma(data: &[u8], offset: usize, deadline: &Instant) -> Result<Option<Found>, String> {
    let consumed = lzma_span(data, deadline)?;
    Ok(consumed.map(|n| found(offset, n, "lzma", "lzma stream", 240, "lzma")))
}

fn probe_xz(data: &[u8], offset: usize, deadline: &Instant) -> Result<Option<Found>, String> {
    let consumed = xz_span(data, deadline)?;
    Ok(consumed.map(|n| found(offset, n, "xz", "xz stream", 255, "xz")))
}

fn probe_zstd(data: &[u8], offset: usize, deadline: &Instant) -> Result<Option<Found>, String> {
    let consumed = zstd_span(data, deadline)?;
    Ok(consumed.map(|n| found(offset, n, "zstd", "zstd frame", 255, "zstd")))
}

fn probe_squash(data: &[u8], offset: usize) -> Option<Found> {
    let (size, be) = squash_span(data)?;
    let signature = if be { "squash-be" } else { "squash-le" };
    let description = if be { "squash filesystem big-endian" } else { "squash filesystem little-endian" };
    Some(found(offset, size, signature, description, 255, "squash"))
}

fn probe_jffs2(data: &[u8], offset: usize, deadline: &Instant) -> Result<Option<Found>, String> {
    let size = jffs2_span(data, deadline)?;
    Ok(size.map(|n| found(offset, n, "jffs2", "jffs2 node span", 255, "jffs2")))
}

fn probe_ubifs(data: &[u8], offset: usize) -> Option<Found> {
    let size = ubifs_span(data)?;
    Some(found(offset, size, "ubifs", "ubifs image", 255, "ubifs"))
}

fn probe_ubi(data: &[u8], offset: usize) -> Option<Found> {
    let size = ubi_span(data)?;
    Some(found(offset, size, "ubi", "ubi volume image", 255, "ubi"))
}

fn span_or_budget(result: Result<(Vec<u8>, usize), String>, len: usize) -> Result<Option<usize>, String> {
    match result {
        Ok((_, n)) if n > 0 && n <= len => Ok(Some(n)),
        Err(error) if error == "Analysis budget exhausted" => Err(error),
        _ => Ok(None),
    }
}

fn lzma_span(data: &[u8], deadline: &Instant) -> Result<Option<usize>, String> {
    let mut tick = || observe(deadline);
    span_or_budget(lzma_alone_parts(data, 8 * 1024 * 1024, &mut tick), data.len())
}
fn xz_span(data: &[u8], deadline: &Instant) -> Result<Option<usize>, String> {
    let mut tick = || observe(deadline);
    span_or_budget(xz_parts(data, 16 * 1024 * 1024, &mut tick), data.len())
}
fn zstd_span(data: &[u8], deadline: &Instant) -> Result<Option<usize>, String> {
    let mut tick = || observe(deadline);
    span_or_budget(zstd_parts(data, 16 * 1024 * 1024, &mut tick), data.len())
}
fn squash_span(data: &[u8]) -> Option<(usize, bool)> { squash_super_span(data) }
fn jffs2_span(data: &[u8], deadline: &Instant) -> Result<Option<usize>, String> { jffs2_region_size(data, deadline) }
fn ubifs_span(data: &[u8]) -> Option<usize> { ubifs_region_size(data) }
fn ubi_span(data: &[u8]) -> Option<usize> { ubi_region_size(data) }

fn lzma_alone_decode(data: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    lzma_alone_parts(data, limit, &mut || Ok(())).map(|(bytes, _)| bytes)
}

fn xz_decode(data: &[u8], limit: usize) -> Result<Vec<u8>, String> { xz_parts(data, limit, &mut || Ok(())).map(|(b, _)| b) }
fn zstd_decode(data: &[u8], limit: usize) -> Result<Vec<u8>, String> { zstd_parts(data, limit, &mut || Ok(())).map(|(b, _)| b) }

struct LzmaProps { lc: u32, lp: u32, pb: u32, dict: u32, size: Option<u64> }

fn split_props(props: u8) -> Option<(u32, u32, u32)> {
    if props >= 225 { return None; }
    let pb = u32::from(props) / 45;
    let rest = u32::from(props) % 45;
    let lp = rest / 9;
    let lc = rest % 9;
    if pb > 4 || lp > 4 || lc > 8 { None } else { Some((lc, lp, pb)) }
}

fn lzma_header(data: &[u8]) -> Option<LzmaProps> {
    if data.len() < 18 { return None; }
    let (lc, lp, pb) = split_props(data[0])?;
    let dict = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
    if !(4096..=67_108_864).contains(&dict) || !dict.is_power_of_two() || data[13] != 0 { return None; }
    let raw = u64::from_le_bytes([data[5], data[6], data[7], data[8], data[9], data[10], data[11], data[12]]);
    let size = if raw == u64::MAX { None } else if raw <= 67_108_864 { Some(raw) } else { return None };
    Some(LzmaProps { lc, lp, pb, dict, size })
}

fn lzma_alone_parts(data: &[u8], limit: usize, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize), String> {
    let header = lzma_header(data).ok_or("lzma header is invalid")?;
    let (out, used) = lzma_decode(&data[13..], header.lc, header.lp, header.pb, header.dict, header.size, limit, &[], tick)?;
    Ok((out, 13 + used))
}

struct RangeIn<'a> { data: &'a [u8], pos: usize, range: u32, code: u32 }

impl<'a> RangeIn<'a> {
    fn start(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < 5 { return Err("lzma initialization is truncated".into()); }
        let code = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
        Ok(Self { data, pos: 5, range: 0xFFFF_FFFF, code })
    }
    fn norm(&mut self) -> Result<(), String> {
        if self.range < 0x0100_0000 {
            let byte = *self.data.get(self.pos).ok_or("lzma stream ended early")?;
            self.pos += 1;
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(byte);
        }
        Ok(())
    }
    fn bit(&mut self, prob: &mut u16) -> Result<u32, String> {
        self.norm()?;
        let bound = (self.range >> 11) * u32::from(*prob);
        let bit = if self.code < bound {
            self.range = bound;
            *prob += (2048 - *prob) >> 5;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob -= *prob >> 5;
            1
        };
        Ok(bit)
    }
    fn direct(&mut self, n: u32) -> Result<u32, String> {
        let mut symbol = 0u32;
        for _ in 0..n {
            self.norm()?;
            self.range >>= 1;
            let bit = u32::from(self.code >= self.range);
            if bit == 1 { self.code -= self.range; }
            symbol = (symbol << 1) | bit;
        }
        Ok(symbol)
    }
}

fn bit_tree(rc: &mut RangeIn, probs: &mut [u16], bits: u32) -> Result<u32, String> {
    let mut m = 1u32;
    for _ in 0..bits {
        let bit = rc.bit(&mut probs[m as usize])?;
        m = (m << 1) | bit;
    }
    Ok(m - (1 << bits))
}

fn rev_tree(rc: &mut RangeIn, probs: &mut [u16], bits: u32) -> Result<u32, String> {
    let mut m = 1u32;
    let mut symbol = 0u32;
    for i in 0..bits {
        let bit = rc.bit(&mut probs[m as usize])?;
        m = (m << 1) | bit;
        symbol |= bit << i;
    }
    Ok(symbol)
}

fn rev_tree_at(rc: &mut RangeIn, probs: &mut [u16], bits: u32, base: isize) -> Result<u32, String> {
    let mut node = 1isize;
    let mut symbol = 0u32;
    for i in 0..bits {
        let at = base + node;
        if at < 0 || at as usize >= probs.len() {
            return Err("lzma distance probability is outside the table".into());
        }
        let bit = rc.bit(&mut probs[at as usize])?;
        node = (node << 1) | bit as isize;
        symbol |= bit << i;
    }
    Ok(symbol)
}

struct LzmaCoder {
    lc: u32,
    lp: u32,
    pb: u32,
    dict: u32,
    is_match: Vec<u16>,
    is_rep: Vec<u16>,
    is_rep_g0: Vec<u16>,
    is_rep_g1: Vec<u16>,
    is_rep_g2: Vec<u16>,
    is_rep0_long: Vec<u16>,
    pos_slot: Vec<u16>,
    spec: Vec<u16>,
    align: Vec<u16>,
    literal: Vec<u16>,
    choice: [u16; 2],
    choice2: [u16; 2],
    low: Vec<u16>,
    mid: Vec<u16>,
    high: Vec<u16>,
    state: usize,
    rep: [u32; 4],
}

impl LzmaCoder {
    fn new(lc: u32, lp: u32, pb: u32, dict: u32) -> Self {
        let mut coder = Self {
            lc,
            lp,
            pb,
            dict,
            is_match: Vec::new(),
            is_rep: Vec::new(),
            is_rep_g0: Vec::new(),
            is_rep_g1: Vec::new(),
            is_rep_g2: Vec::new(),
            is_rep0_long: Vec::new(),
            pos_slot: Vec::new(),
            spec: Vec::new(),
            align: Vec::new(),
            literal: Vec::new(),
            choice: [1024; 2],
            choice2: [1024; 2],
            low: Vec::new(),
            mid: Vec::new(),
            high: Vec::new(),
            state: 0,
            rep: [0; 4],
        };
        coder.reset();
        coder
    }

    fn reset(&mut self) {
        let pos_states = 1usize << self.pb;
        self.is_match = vec![1024u16; 12 * pos_states];
        self.is_rep = vec![1024u16; 12];
        self.is_rep_g0 = vec![1024u16; 12];
        self.is_rep_g1 = vec![1024u16; 12];
        self.is_rep_g2 = vec![1024u16; 12];
        self.is_rep0_long = vec![1024u16; 12 * pos_states];
        self.pos_slot = vec![1024u16; 4 * 64];
        self.spec = vec![1024u16; 128];
        self.align = vec![1024u16; 16];
        self.literal = vec![1024u16; 0x300usize << (self.lc + self.lp)];
        self.choice = [1024u16; 2];
        self.choice2 = [1024u16; 2];
        self.low = vec![1024u16; 2 * pos_states * 8];
        self.mid = vec![1024u16; 2 * pos_states * 8];
        self.high = vec![1024u16; 2 * 256];
        self.state = 0;
        self.rep = [0; 4];
    }
}

fn lzma_decode(data: &[u8], lc: u32, lp: u32, pb: u32, dict: u32, expect: Option<u64>, limit: usize, prefix: &[u8], tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize), String> {
    let mut coder = LzmaCoder::new(lc, lp, pb, dict);
    lzma_decode_with(&mut coder, data, expect, limit, prefix, tick)
}

fn lzma_decode_with(coder: &mut LzmaCoder, data: &[u8], expect: Option<u64>, limit: usize, prefix: &[u8], tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize), String> {
    let mut rc = RangeIn::start(data)?;
    let lc = coder.lc;
    let lp = coder.lp;
    let dict = coder.dict;
    let pos_states = 1usize << coder.pb;
    let LzmaCoder { is_match, is_rep, is_rep_g0, is_rep_g1, is_rep_g2, is_rep0_long, pos_slot, spec, align, literal, choice, choice2, low, mid, high, state, rep, .. } = coder;
    let mut out = prefix.to_vec();
    let floor = prefix.len();
    let produced = |len: usize| len.saturating_sub(floor);
    let over_budget = || if expect.is_none() { "lzma output stopped before the end marker".to_string() } else { "lzma output exceeds the budget".to_string() };
    let mut saw_end = false;
    let mut spins = 0u32;
    loop {
        spins = spins.wrapping_add(1);
        if spins % 4096 == 0 { tick()?; }
        let count = produced(out.len());
        if count > limit { return Err(over_budget()); }
        if expect.is_some_and(|n| count as u64 >= n) { break; }
        let at_cap = count >= limit;
        let pos_state = out.len() & (pos_states - 1);
        if rc.bit(&mut is_match[*state * pos_states + pos_state])? == 0 {
            if at_cap { return Err(over_budget()); }
            decode_literal(&mut rc, literal, lc, lp, *state, rep[0], &mut out)?;
            *state = if *state < 4 { 0 } else if *state < 10 { *state - 3 } else { *state - 6 };
            continue;
        }
        let len;
        if rc.bit(&mut is_rep[*state])? == 1 {
            if rc.bit(&mut is_rep_g0[*state])? == 0 {
                if rc.bit(&mut is_rep0_long[*state * pos_states + pos_state])? == 0 {
                    if at_cap { return Err(over_budget()); }
                    if (rep[0] as usize) >= out.len() || u64::from(rep[0]) >= u64::from(dict) { return Err("lzma repeat is outside the dictionary".into()); }
                    let byte = out[out.len() - rep[0] as usize - 1];
                    out.push(byte);
                    *state = if *state < 7 { 9 } else { 11 };
                    continue;
                }
            } else if rc.bit(&mut is_rep_g1[*state])? == 0 {
                rep.swap(0, 1);
            } else if rc.bit(&mut is_rep_g2[*state])? == 0 {
                let saved = rep[2];
                rep[2] = rep[1];
                rep[1] = rep[0];
                rep[0] = saved;
            } else {
                let saved = rep[3];
                rep[3] = rep[2];
                rep[2] = rep[1];
                rep[1] = rep[0];
                rep[0] = saved;
            }
            len = decode_len(&mut rc, &mut choice[1], &mut choice2[1], &mut low[pos_states * 8..], &mut mid[pos_states * 8..], &mut high[256..], pos_state)?;
            *state = if *state < 7 { 8 } else { 11 };
        } else {
            rep[3] = rep[2];
            rep[2] = rep[1];
            rep[1] = rep[0];
            len = decode_len(&mut rc, &mut choice[0], &mut choice2[0], &mut low[..], &mut mid[..], &mut high[..], pos_state)?;
            *state = if *state < 7 { 7 } else { 10 };
            let len_state = (len - 2).min(3) as usize;
            let slot = bit_tree(&mut rc, &mut pos_slot[len_state * 64..], 6)?;
            rep[0] = if slot < 4 {
                slot
            } else {
                let direct = (slot >> 1) - 1;
                let mut dist = (2 | (slot & 1)) << direct;
                if slot < 14 {
                    // Node 1 is the first probability read, so a base of -1 is the short distance slot.
                    let base = dist as isize - slot as isize - 1;
                    dist += rev_tree_at(&mut rc, spec, direct, base)?;
                } else {
                    dist += rc.direct(direct - 4)? << 4;
                    dist += rev_tree(&mut rc, align, 4)?;
                }
                dist
            };
            if expect.is_none() && rep[0] == 0xFFFF_FFFF {
                saw_end = true;
                break;
            }
        }
        if rep[0] == 0xFFFF_FFFF || u64::from(rep[0]) >= u64::from(dict) || (rep[0] as usize) >= out.len() {
            return Err("lzma distance is outside the dictionary".into());
        }
        for _ in 0..len {
            if expect.is_some_and(|n| produced(out.len()) as u64 >= n) { break; }
            if produced(out.len()) >= limit { return Err(over_budget()); }
            if produced(out.len()) % 4096 == 0 { tick()?; }
            let at = out.len() - rep[0] as usize - 1;
            out.push(out[at]);
        }
    }
    if let Some(size) = expect {
        if produced(out.len()) != size as usize { return Err("lzma output size does not match".into()); }
    } else if !saw_end {
        return Err("lzma output stopped before the end marker".into());
    }
    let produced = out.split_off(floor);
    Ok((produced, rc.pos))
}

fn decode_literal(rc: &mut RangeIn, literal: &mut [u16], lc: u32, lp: u32, state: usize, rep0: u32, out: &mut Vec<u8>) -> Result<(), String> {
    let prev = out.last().copied().unwrap_or(0);
    let lit_state = ((out.len() & ((1usize << lp) - 1)) << lc) + (prev as usize >> (8 - lc));
    let probs = &mut literal[lit_state * 0x300..(lit_state + 1) * 0x300];
    let mut symbol = 1u32;
    let match_at = out.len().wrapping_sub(rep0 as usize).wrapping_sub(1);
    if state >= 7 && match_at < out.len() {
        let mut match_byte = out[match_at];
        while symbol < 0x100 {
            let match_bit = u32::from((match_byte >> 7) & 1);
            match_byte <<= 1;
            let bit = rc.bit(&mut probs[((1 + match_bit) << 8) as usize + symbol as usize])?;
            symbol = (symbol << 1) | bit;
            if match_bit != bit {
                while symbol < 0x100 {
                    let bit = rc.bit(&mut probs[symbol as usize])?;
                    symbol = (symbol << 1) | bit;
                }
                break;
            }
        }
    } else {
        while symbol < 0x100 {
            let bit = rc.bit(&mut probs[symbol as usize])?;
            symbol = (symbol << 1) | bit;
        }
    }
    out.push(symbol as u8);
    Ok(())
}

fn decode_len(rc: &mut RangeIn, choice: &mut u16, choice2: &mut u16, low: &mut [u16], mid: &mut [u16], high: &mut [u16], pos_state: usize) -> Result<usize, String> {
    if rc.bit(choice)? == 0 {
        Ok(bit_tree(rc, &mut low[pos_state * 8..], 3)? as usize + 2)
    } else if rc.bit(choice2)? == 0 {
        Ok(bit_tree(rc, &mut mid[pos_state * 8..], 3)? as usize + 10)
    } else {
        Ok(bit_tree(rc, high, 8)? as usize + 18)
    }
}

fn read_header_vlq(header: &[u8], at: &mut usize) -> Result<(u64, usize), String> {
    if *at >= header.len() { return Err("xz block header is truncated".into()); }
    let (value, n) = read_vlq(&header[*at..])?;
    *at = at.checked_add(n).ok_or("xz block header is truncated")?;
    if *at > header.len() { return Err("xz filter properties are invalid".into()); }
    Ok((value, n))
}

fn read_vlq(data: &[u8]) -> Result<(u64, usize), String> {
    let mut value = 0u64;
    for i in 0..9 {
        let byte = *data.get(i).ok_or("variable-length integer is truncated")?;
        value |= u64::from(byte & 0x7F) << (7 * i);
        if byte & 0x80 == 0 { return Ok((value, i + 1)); }
    }
    Err("variable-length integer is too long".into())
}

fn xz_parts(data: &[u8], limit: usize, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize), String> {
    if data.len() < 12 || !data.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) { return Err("xz header is invalid".into()); }
    if data[6] != 0 || data[7] & 0xF0 != 0 { return Err("xz stream flags are invalid".into()); }
    let check_id = data[7] & 0x0F;
    let check_len = match check_id { 0 => 0, 1 => 4, 4 => 8, 10 => 32, _ => return Err(format!("xz check type {check_id} is not implemented")) };
    if crc32(&data[6..8]) != u32::from_le_bytes([data[8], data[9], data[10], data[11]]) { return Err("xz header checksum does not match".into()); }
    let mut pos = 12usize;
    let mut out = Vec::new();
    let mut records = Vec::new();
    while data.get(pos) != Some(&0) {
        tick()?;
        let (block, consumed, unpadded, uncompressed) = xz_block(&data[pos..], check_id, check_len, limit.saturating_sub(out.len()), tick)?;
        pos += consumed;
        out.extend(block);
        records.push((unpadded, uncompressed));
    }
    let index_at = pos;
    pos += 1;
    let (count, used) = read_vlq(&data[pos..])?;
    pos += used;
    if count as usize != records.len() { return Err("xz index record count does not match".into()); }
    for (unpadded, uncompressed) in &records {
        let (got_u, u1) = read_vlq(&data[pos..])?;
        pos += u1;
        let (got_n, u2) = read_vlq(&data[pos..])?;
        pos += u2;
        if got_u != *unpadded || got_n != *uncompressed { return Err("xz index does not match the blocks".into()); }
    }
    while pos % 4 != 0 { if data.get(pos) != Some(&0) { return Err("xz index padding is invalid".into()); } pos += 1; }
    let index_crc = u32::from_le_bytes(data.get(pos..pos + 4).ok_or("xz index checksum is missing")?.try_into().map_err(|_| "xz index checksum is missing")?);
    if crc32(&data[index_at..pos]) != index_crc { return Err("xz index checksum does not match".into()); }
    pos += 4;
    let index_size = pos - index_at;
    let footer = data.get(pos..pos + 12).ok_or("xz footer is missing")?;
    let backward = u32::from_le_bytes([footer[4], footer[5], footer[6], footer[7]]);
    if backward as usize != index_size / 4 - 1 { return Err("xz backward size does not match".into()); }
    if footer[8] != data[6] || footer[9] != data[7] || footer[10] != b'Y' || footer[11] != b'Z' { return Err("xz footer flags do not match".into()); }
    if crc32(&footer[4..10]) != u32::from_le_bytes([footer[0], footer[1], footer[2], footer[3]]) { return Err("xz footer checksum does not match".into()); }
    Ok((out, pos + 12))
}

fn xz_block(data: &[u8], check_id: u8, check_len: usize, limit: usize, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize, u64, u64), String> {
    let size_byte = *data.first().ok_or("xz block is truncated")? as usize;
    let header_size = (size_byte + 1) * 4;
    if header_size < 8 || data.len() < header_size { return Err("xz block header is truncated".into()); }
    let header_crc = u32::from_le_bytes([data[header_size - 4], data[header_size - 3], data[header_size - 2], data[header_size - 1]]);
    if crc32(&data[..header_size - 4]) != header_crc { return Err("xz block header checksum does not match".into()); }
    let header_end = header_size - 4;
    let fields = data.get(..header_end).ok_or("xz block header is truncated")?;
    let flags = *fields.get(1).ok_or("xz block header is truncated")?;
    if flags & 0x3C != 0 { return Err("xz block flags are reserved".into()); }
    let filters = (flags & 3) as usize + 1;
    let mut at = 2usize;
    if flags & 0x40 != 0 { read_header_vlq(fields, &mut at)?; }
    if flags & 0x80 != 0 { read_header_vlq(fields, &mut at)?; }
    let mut chain = Vec::with_capacity(filters);
    for _ in 0..filters {
        let (filter, _) = read_header_vlq(fields, &mut at)?;
        let (prop_size, _) = read_header_vlq(fields, &mut at)?;
        if prop_size > 64 { return Err("xz filter properties are invalid".into()); }
        let prop_len = prop_size as usize;
        let prop_end = at.checked_add(prop_len).ok_or("xz filter properties are invalid")?;
        if prop_end > fields.len() { return Err("xz filter properties are invalid".into()); }
        let props = fields[at..prop_end].to_vec();
        at = prop_end;
        chain.push((filter, props));
    }
    if at > fields.len() || fields[at..].iter().any(|b| *b != 0) { return Err("xz block header padding is invalid".into()); }
    let (last_id, last_props) = chain.last().ok_or("xz block has no filter")?;
    if *last_id != 0x21 { return Err("xz final filter is not the dictionary filter".into()); }
    if last_props.len() != 1 { return Err("xz filter properties are invalid".into()); }
    let prop = last_props[0];
    let (mut decoded, comp_used) = lzma2_decode(&data[header_size..], prop, limit, tick)?;
    for (id, props) in chain[..chain.len() - 1].iter().rev() {
        decoded = apply_xz_filter(*id, props, &decoded)?;
    }
    let body = header_size + comp_used;
    let padded = (body + 3) & !3;
    if data.get(body..padded).ok_or("xz block padding is truncated")?.iter().any(|b| *b != 0) { return Err("xz block padding is invalid".into()); }
    let total = padded + check_len;
    let check = data.get(padded..total).ok_or("xz block check is truncated")?;
    match check_id {
        0 => {}
        1 => { if u32::from_le_bytes(check.try_into().map_err(|_| "xz check is truncated")?) != crc32(&decoded) { return Err("xz block checksum does not match".into()); } }
        4 => { if u64::from_le_bytes(check.try_into().map_err(|_| "xz check is truncated")?) != crc64(&decoded) { return Err("xz block checksum does not match".into()); } }
        10 => { if check != sha256_bytes(&decoded) { return Err("xz block checksum does not match".into()); } }
        _ => return Err("xz check type is not implemented".into()),
    }
    let unpadded = (header_size + comp_used + check_len) as u64;
    let uncompressed = decoded.len() as u64;
    Ok((decoded, total, unpadded, uncompressed))
}

fn lzma2_decode(data: &[u8], prop: u8, limit: usize, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize), String> {
    let dict = lzma2_dict(prop)?;
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut saw_dict_reset = false;
    let mut history_from = 0usize;
    let mut props = (3u32, 0u32, 2u32);
    let mut coder: Option<LzmaCoder> = None;
    while pos < data.len() {
        tick()?;
        let control = data[pos];
        pos += 1;
        if control == 0 { return Ok((out, pos)); }
        if control == 1 || control == 2 {
            if control == 1 {
                saw_dict_reset = true;
                history_from = out.len();
            }
            if !saw_dict_reset { return Err("lzma2 chunk does not reset the dictionary".into()); }
            if pos.checked_add(2).map(|n| n > data.len()).unwrap_or(true) { return Err("lzma2 uncompressed chunk is truncated".into()); }
            let size = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize + 1;
            pos += 2;
            let chunk_end = pos.checked_add(size).ok_or("lzma2 uncompressed chunk is truncated")?;
            let chunk = data.get(pos..chunk_end).ok_or("lzma2 uncompressed chunk is truncated")?;
            pos = chunk_end;
            if out.len().checked_add(chunk.len()).map(|n| n > limit).unwrap_or(true) { return Err("decompressed output exceeds the budget".into()); }
            out.extend(chunk);
            continue;
        }
        if control < 0x80 { return Err("lzma2 control byte is invalid".into()); }
        // 0x80 keeps coder state, 0xA0 resets it, 0xC0 also takes new properties, 0xE0 also clears the dictionary.
        if control >= 0xE0 {
            saw_dict_reset = true;
            history_from = out.len();
        }
        if !saw_dict_reset { return Err("lzma2 chunk does not reset the dictionary".into()); }
        if pos.checked_add(4).map(|n| n > data.len()).unwrap_or(true) { return Err("lzma2 chunk is truncated".into()); }
        let unpacked = ((((control & 0x1F) as usize) << 16) | (u16::from_be_bytes([data[pos], data[pos + 1]]) as usize)).checked_add(1).ok_or("lzma2 chunk is truncated")?;
        let packed = (u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize).checked_add(1).ok_or("lzma2 chunk is truncated")?;
        pos += 4;
        if control >= 0xC0 {
            let byte = *data.get(pos).ok_or("lzma2 properties are missing")?;
            pos += 1;
            let (lc, lp, pb) = split_props(byte).ok_or("lzma2 properties are invalid")?;
            props = (lc, lp, pb);
        }
        let packed_end = pos.checked_add(packed).ok_or("lzma2 chunk is truncated")?;
        let chunk = data.get(pos..packed_end).ok_or("lzma2 chunk is truncated")?;
        pos = packed_end;
        let reset_state = control >= 0xA0;
        let props_changed = match coder.as_ref() {
            Some(existing) => (existing.lc, existing.lp, existing.pb) != props,
            None => true,
        };
        if props_changed {
            coder = Some(LzmaCoder::new(props.0, props.1, props.2, dict));
        } else if reset_state {
            coder.as_mut().unwrap().reset();
        }
        let hist_end = out.len();
        let hist_start = history_from.min(hist_end);
        let keep = (hist_end - hist_start).min(dict as usize);
        let prefix = out[hist_end - keep..].to_vec();
        let (decoded, used) = lzma_decode_with(coder.as_mut().unwrap(), chunk, Some(unpacked as u64), limit.saturating_sub(out.len()), &prefix, tick)?;
        // A chunk's compressed size also carries the range coder's trailing flush
        // bytes, which the decoder never reads, so a short read is not a mismatch.
        // The decoded size is already checked against the chunk's declared size and
        // the xz block check covers the decoded bytes.
        if used > chunk.len() { return Err("lzma2 chunk decode overran its compressed size".into()); }
        out.extend(decoded);
    }
    Err("lzma2 stream has no end marker".into())
}

fn lzma2_dict(prop: u8) -> Result<u32, String> {
    if prop > 40 { return Err("lzma2 dictionary property is invalid".into()); }
    if prop == 40 { return Ok(u32::MAX); }
    let base = 2u32 | u32::from(prop & 1);
    Ok(base << (u32::from(prop) / 2 + 11))
}

fn crc64(data: &[u8]) -> u64 {
    let mut crc = !0u64;
    for &byte in data {
        crc ^= u64::from(byte);
        for _ in 0..8 { crc = if crc & 1 == 1 { (crc >> 1) ^ 0xC96C5795D7870F42 } else { crc >> 1 }; }
    }
    !crc
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let text = sha256(data);
    let mut out = [0u8; 32];
    for i in 0..32 { out[i] = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap_or(0); }
    out
}

fn apply_xz_filter(id: u64, props: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    match id {
        0x03 => delta_decode(props, data),
        0x04 => Ok(bcj_x86(data, branch_origin(props)?)),
        0x05 => Ok(bcj_powerpc(data, branch_origin(props)?)),
        0x07 => Ok(bcj_arm(data, branch_origin(props)?)),
        0x08 => Ok(bcj_armthumb(data, branch_origin(props)?)),
        0x09 => Ok(bcj_sparc(data, branch_origin(props)?)),
        0x0A => Ok(bcj_arm64(data, branch_origin(props)?)),
        0x0B => Ok(bcj_riscv(data, branch_origin(props)?)),
        other => Err(format!("xz filter {other} is not implemented")),
    }
}

fn branch_origin(props: &[u8]) -> Result<u32, String> {
    match props {
        [] => Ok(0),
        [a, b, c, d] => Ok(u32::from_le_bytes([*a, *b, *c, *d])),
        _ => Err("xz branch filter properties are invalid".into()),
    }
}

fn delta_decode(props: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let distance = usize::from(*props.first().ok_or("xz delta properties are invalid")?) + 1;
    if props.len() != 1 || distance == 0 || distance > 256 { return Err("xz delta properties are invalid".into()); }
    let mut history = vec![0u8; distance];
    let mut out = Vec::with_capacity(data.len());
    for (index, byte) in data.iter().enumerate() {
        let slot = index % distance;
        let value = byte.wrapping_add(history[slot]);
        history[slot] = value;
        out.push(value);
    }
    Ok(out)
}

fn bcj_x86(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    if buf.len() <= 4 { return buf; }
    const ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
    const BITNUM: [u8; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    let mut prev_pos: isize = -1;
    let mut prev_mask = 0u32;
    let size = buf.len() - 4;
    let mut i = 0usize;
    while i < size {
        if buf[i] & 0xFE != 0xE8 {
            i += 1;
            continue;
        }
        let gap = i as isize - prev_pos;
        if gap > 3 {
            prev_mask = 0;
        } else {
            prev_mask = (prev_mask << (gap as u32 - 1)) & 7;
            if prev_mask != 0 {
                let probe = buf[i + 4 - usize::from(BITNUM[prev_mask as usize])];
                if !ALLOWED[prev_mask as usize] || probe == 0 || probe == 0xFF {
                    prev_pos = i as isize;
                    prev_mask = (prev_mask << 1) | 1;
                    i += 1;
                    continue;
                }
            }
        }
        prev_pos = i as isize;
        if buf[i + 4] == 0 || buf[i + 4] == 0xFF {
            let mut src = u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let dest = loop {
                let dest = src.wrapping_sub(origin.wrapping_add(i as u32).wrapping_add(5));
                if prev_mask == 0 { break dest; }
                let j = u32::from(BITNUM[prev_mask as usize]) * 8;
                let ms = (dest >> (24 - j)) as u8;
                if ms != 0 && ms != 0xFF { break dest; }
                src = dest ^ ((1u32 << (32 - j)) - 1);
            };
            let dest = (dest & 0x01FF_FFFF) | 0u32.wrapping_sub(dest & 0x0100_0000);
            buf[i + 1..i + 5].copy_from_slice(&dest.to_le_bytes());
            i += 5;
        } else {
            prev_mask = (prev_mask << 1) | 1;
            i += 1;
        }
    }
    buf
}

fn bcj_powerpc(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    let size = buf.len() & !3;
    let mut i = 0usize;
    while i < size {
        let mut instr = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        if instr & 0xFC00_0003 == 0x4800_0001 {
            instr &= 0x03FF_FFFC;
            instr = instr.wrapping_sub(origin.wrapping_add(i as u32)) & 0x03FF_FFFC;
            instr |= 0x4800_0001;
            buf[i..i + 4].copy_from_slice(&instr.to_be_bytes());
        }
        i += 4;
    }
    buf
}

fn bcj_arm(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    let size = buf.len() & !3;
    let mut i = 0usize;
    while i < size {
        if buf[i + 3] == 0xEB {
            let mut addr = u32::from(buf[i]) | (u32::from(buf[i + 1]) << 8) | (u32::from(buf[i + 2]) << 16);
            addr <<= 2;
            addr = addr.wrapping_sub(origin.wrapping_add(i as u32).wrapping_add(8));
            addr >>= 2;
            buf[i] = addr as u8;
            buf[i + 1] = (addr >> 8) as u8;
            buf[i + 2] = (addr >> 16) as u8;
        }
        i += 4;
    }
    buf
}

fn bcj_armthumb(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    if buf.len() < 4 { return buf; }
    let size = buf.len() - 4;
    let mut i = 0usize;
    while i <= size {
        if buf[i + 1] & 0xF8 == 0xF0 && buf[i + 3] & 0xF8 == 0xF8 {
            let mut addr = ((u32::from(buf[i + 1]) & 0x07) << 19) | (u32::from(buf[i]) << 11) | ((u32::from(buf[i + 3]) & 0x07) << 8) | u32::from(buf[i + 2]);
            addr <<= 1;
            addr = addr.wrapping_sub(origin.wrapping_add(i as u32).wrapping_add(4));
            addr >>= 1;
            buf[i + 1] = 0xF0 | ((addr >> 19) as u8 & 0x07);
            buf[i] = (addr >> 11) as u8;
            buf[i + 3] = 0xF8 | ((addr >> 8) as u8 & 0x07);
            buf[i + 2] = addr as u8;
            i += 4;
        } else {
            i += 2;
        }
    }
    buf
}

fn bcj_sparc(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    let size = buf.len() & !3;
    let mut i = 0usize;
    while i < size {
        let mut instr = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        let op = instr >> 22;
        if op == 0x100 || op == 0x1FF {
            instr <<= 2;
            instr = instr.wrapping_sub(origin.wrapping_add(i as u32));
            instr >>= 2;
            instr = (0x4000_0000u32.wrapping_sub(instr & 0x400_000)) | 0x4000_0000 | (instr & 0x3F_FFFF);
            buf[i..i + 4].copy_from_slice(&instr.to_be_bytes());
        }
        i += 4;
    }
    buf
}

fn bcj_arm64(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    let size = buf.len() & !3;
    let mut i = 0usize;
    while i < size {
        let mut instr = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        if instr >> 26 == 0x25 {
            let addr = instr.wrapping_sub(origin.wrapping_add(i as u32) >> 2);
            instr = 0x9400_0000 | (addr & 0x03FF_FFFF);
            buf[i..i + 4].copy_from_slice(&instr.to_le_bytes());
        } else if instr & 0x9F00_0000 == 0x9000_0000 {
            let mut addr = ((instr >> 29) & 3) | ((instr >> 3) & 0x1F_FFFC);
            if (addr.wrapping_add(0x020_000)) & 0x1C_0000 == 0 {
                addr = addr.wrapping_sub(origin.wrapping_add(i as u32) >> 12);
                instr &= 0x9000_001F;
                instr |= (addr & 3) << 29;
                instr |= (addr & 0x03_FFFC) << 3;
                instr |= 0u32.wrapping_sub(addr & 0x020_000) & 0xE0_0000;
                buf[i..i + 4].copy_from_slice(&instr.to_le_bytes());
            }
        }
        i += 4;
    }
    buf
}

fn bcj_riscv(input: &[u8], origin: u32) -> Vec<u8> {
    let mut buf = input.to_vec();
    if buf.len() < 8 { return buf; }
    let size = buf.len() - 8;
    let mut i = 0usize;
    while i <= size {
        let op = buf[i];
        if op == 0xEF {
            let b1 = buf[i + 1];
            if b1 & 0x0D != 0 {
                i += 2;
                continue;
            }
            let b2 = u32::from(buf[i + 2]);
            let b3 = u32::from(buf[i + 3]);
            let mut addr = ((u32::from(b1) & 0xF0) << 13) | (b2 << 9) | (b3 << 1);
            addr = addr.wrapping_sub(origin.wrapping_add(i as u32));
            buf[i + 1] = (b1 & 0x0F) | ((addr >> 8) as u8 & 0xF0);
            buf[i + 2] = (((addr >> 16) as u8) & 0x0F) | (((addr >> 7) as u8) & 0x10) | (((addr << 4) as u8) & 0xE0);
            buf[i + 3] = ((addr >> 4) as u8 & 0x7F) | ((addr >> 13) as u8 & 0x80);
            i += 4;
        } else if op & 0x7F == 0x17 {
            let mut instr = u32::from(op) | (u32::from(buf[i + 1]) << 8) | (u32::from(buf[i + 2]) << 16) | (u32::from(buf[i + 3]) << 24);
            let instr2 = if instr & 0xE80 != 0 {
                let next = u32::from_le_bytes([buf[i + 4], buf[i + 5], buf[i + 6], buf[i + 7]]);
                if ((instr << 8) ^ (next.wrapping_sub(3))) & 0xF_8003 != 0 {
                    i += 6;
                    continue;
                }
                let addr = (instr & 0xFFFF_F000).wrapping_add(next >> 20);
                instr = 0x17 | (2 << 7) | (next << 12);
                addr
            } else {
                let rs1 = instr >> 27;
                if ((instr.wrapping_sub(0x3117)) << 18) >= (rs1 & 0x1D) {
                    i += 4;
                    continue;
                }
                let mut addr = u32::from_be_bytes([buf[i + 4], buf[i + 5], buf[i + 6], buf[i + 7]]);
                addr = addr.wrapping_sub(origin.wrapping_add(i as u32));
                let written = (instr >> 12) | (addr << 20);
                instr = 0x17 | (rs1 << 7) | (addr.wrapping_add(0x800) & 0xFFFF_F000);
                written
            };
            buf[i..i + 4].copy_from_slice(&instr.to_le_bytes());
            buf[i + 4..i + 8].copy_from_slice(&instr2.to_le_bytes());
            i += 8;
        } else {
            i += 2;
        }
    }
    buf
}

/// The largest window a firmware payload frame may declare.
const ZSTD_WINDOW_MAXIMUM: usize = 64 * 1024 * 1024;

/// Decode the frames at the front of a Zstandard payload.
///
/// The payload may carry bytes after its last complete frame; the decode stops
/// there and reports how many bytes it consumed.
fn zstd_parts(data: &[u8], limit: usize, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<u8>, usize), String> {
    if data.len() < 4 { return Err("zstd frame is truncated".into()); }
    let budget = crate::zstd_codec::Budget::new(limit).with_window(ZSTD_WINDOW_MAXIMUM);
    crate::zstd_codec::decode_prefix_tick(data, budget, tick)
}

fn u16e(data: &[u8], be: bool) -> u16 { if be { u16::from_be_bytes([data[0], data[1]]) } else { u16::from_le_bytes([data[0], data[1]]) } }
fn u32e(data: &[u8], be: bool) -> u32 { if be { u32::from_be_bytes([data[0], data[1], data[2], data[3]]) } else { u32::from_le_bytes([data[0], data[1], data[2], data[3]]) } }
fn u64e(data: &[u8], be: bool) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&data[..8]);
    if be { u64::from_be_bytes(buf) } else { u64::from_le_bytes(buf) }
}

struct Squash { be: bool, comp: u16, block: u32, inodes: u64, dir: u64, root: u64, bytes: u64, fragments: u32, frag_table: u64 }

fn squash_super_span(data: &[u8]) -> Option<(usize, bool)> {
    let sb = squash_super(data).ok()?;
    if sb.bytes == 0 || sb.bytes > data.len() as u64 { return None; }
    Some((sb.bytes as usize, sb.be))
}

fn squash_super(data: &[u8]) -> Result<Squash, String> {
    if data.len() < 96 { return Err("squash header is truncated".into()); }
    let be = if data.starts_with(b"hsqs") { false } else if data.starts_with(b"sqsh") { true } else { return Err("squash magic is invalid".into()) };
    let block = u32e(&data[12..], be);
    let log = u16e(&data[22..], be);
    let major = u16e(&data[28..], be);
    let bytes = u64e(&data[40..], be);
    let shifted = 1u32.checked_shl(u32::from(log)).ok_or_else(|| "squash superblock is invalid".to_string())?;
    if major != 4 || block < 4096 || block > 1_048_576 || shifted != block { return Err("squash superblock is invalid".into()); }
    Ok(Squash {
        be,
        comp: u16e(&data[20..], be),
        block,
        inodes: u64e(&data[64..], be),
        dir: u64e(&data[72..], be),
        root: u64e(&data[32..], be),
        bytes,
        fragments: u32e(&data[16..], be),
        frag_table: u64e(&data[80..], be),
    })
}

fn squash_table_at(image: &[u8], at: u64) -> Result<usize, String> {
    let at = usize::try_from(at).map_err(|_| "squash metadata offset is outside the image".to_string())?;
    if at > image.len() { return Err("squash metadata offset is outside the image".into()); }
    Ok(at)
}

fn squash_decode(data: &[u8], limit: u64, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<Vec<Entry>, String> {
    let sb = squash_super(data)?;
    let bytes = usize::try_from(sb.bytes).map_err(|_| "squash image exceeds the input".to_string())?;
    if bytes > data.len() { return Err("squash image exceeds the input".into()); }
    let image = &data[..bytes];
    let inode_at = squash_table_at(image, sb.inodes)?;
    let dir_at = squash_table_at(image, sb.dir)?;
    let frag_at = usize::try_from(sb.frag_table).unwrap_or(image.len()).min(image.len());
    let dir_end = if sb.frag_table > sb.dir { frag_at } else { image.len() };
    let inodes = meta_blocks(image, inode_at, dir_at, sb.be, sb.comp, tick)?;
    let dirs = meta_blocks(image, dir_at, dir_end, sb.be, sb.comp, tick)?;
    let mut entries = Vec::new();
    let mut accounted = 0u64;
    walk_squash(image, &sb, &inodes, &dirs, (sb.root >> 16) as usize, (sb.root & 0xFFFF) as usize, "", &mut entries, tick, 0, limit, &mut accounted)?;
    Ok(entries)
}

fn meta_blocks(image: &[u8], mut at: usize, end: usize, be: bool, comp: u16, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<Vec<Vec<u8>>, String> {
    let mut blocks = Vec::new();
    let limit = end.min(image.len());
    while blocks.len() < 100_000 {
        let Some(header_end) = at.checked_add(2).filter(|header_end| *header_end <= limit) else { break };
        tick()?;
        let raw_len = u16e(&image[at..header_end], be);
        let stored = raw_len & 0x7FFF;
        if stored == 0 { break; }
        let next = header_end.checked_add(stored as usize).ok_or("squash metadata block is truncated")?;
        if next > image.len() { return Err("squash metadata block is truncated".into()); }
        let raw = &image[header_end..next];
        let plain = if raw_len & 0x8000 != 0 { raw.to_vec() } else { expand_block(comp, raw, 8192)? };
        if plain.len() > 8192 { return Err("squash metadata block is too large".into()); }
        blocks.push(plain);
        at = next;
    }
    Ok(blocks)
}

fn lz4_block_decode(src: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut ip = 0usize;
    let mut out = Vec::new();
    while ip < src.len() {
        let token = *src.get(ip).ok_or("lz4 block is truncated")?;
        ip += 1;
        let mut lit = usize::from(token >> 4);
        if token >> 4 == 15 {
            loop {
                let extra = usize::from(*src.get(ip).ok_or("lz4 literal length is truncated")?);
                ip += 1;
                lit = lit.checked_add(extra).ok_or("lz4 literal length is invalid")?;
                if lit > limit { return Err("decompressed output exceeds the budget".into()); }
                if extra != 255 { break; }
            }
        }
        if out.len().saturating_add(lit) > limit { return Err("decompressed output exceeds the budget".into()); }
        let lit_end = ip.checked_add(lit).ok_or("lz4 literals are truncated")?;
        let literals = src.get(ip..lit_end).ok_or("lz4 literals are truncated")?;
        ip = lit_end;
        out.extend_from_slice(literals);
        if ip >= src.len() { break; }
        if ip.checked_add(2).map(|n| n > src.len()).unwrap_or(true) { return Err("lz4 offset is truncated".into()); }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > out.len() { return Err("lz4 offset is invalid".into()); }
        let mut match_len = usize::from(token & 0x0F) + 4;
        if token & 0x0F == 15 {
            loop {
                let extra = usize::from(*src.get(ip).ok_or("lz4 match length is truncated")?);
                ip += 1;
                match_len = match_len.checked_add(extra).ok_or("lz4 match length is invalid")?;
                if match_len > limit { return Err("decompressed output exceeds the budget".into()); }
                if extra != 255 { break; }
            }
        }
        if out.len().saturating_add(match_len) > limit { return Err("decompressed output exceeds the budget".into()); }
        for _ in 0..match_len {
            let byte = out[out.len() - offset];
            out.push(byte);
        }
    }
    Ok(out)
}

fn lzo1x_decode(src: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    lzo1x_decode_exact(src, limit, true)
}

fn lzo1x_decode_exact(src: &[u8], limit: usize, exact: bool) -> Result<Vec<u8>, String> {
    const M2_MAX_OFFSET: usize = 0x800;
    const MAX_255: usize = (usize::MAX / 255).saturating_sub(2);
    if src.len() < 3 { return Err("lzo input is truncated".into()); }
    let mut ip = 0usize;
    let mut out = Vec::new();
    let bitstream = if src.len() >= 5 && src[0] == 17 {
        ip = 2;
        src[1]
    } else {
        0
    };
    let mut state = 0usize;
    let copy_lits = |ip: &mut usize, out: &mut Vec<u8>, n: usize| -> Result<(), String> {
        if n == 0 { return Ok(()); }
        if out.len().saturating_add(n) > limit { return Err("decompressed output exceeds the budget".into()); }
        let bytes = src.get(*ip..*ip + n).ok_or("lzo literals are truncated")?;
        *ip += n;
        out.extend_from_slice(bytes);
        Ok(())
    };
    let copy_match = |out: &mut Vec<u8>, distance: usize, length: usize| -> Result<(), String> {
        if distance == 0 || distance > out.len() { return Err("lzo match is outside the output".into()); }
        if out.len().saturating_add(length) > limit { return Err("decompressed output exceeds the budget".into()); }
        for _ in 0..length {
            let byte = out[out.len() - distance];
            out.push(byte);
        }
        Ok(())
    };
    let extend_len = |ip: &mut usize, base: usize, add: usize| -> Result<usize, String> {
        let mut zeros = 0usize;
        while src.get(*ip) == Some(&0) {
            zeros += 1;
            *ip += 1;
            if zeros > MAX_255 { return Err("lzo length is invalid".into()); }
            if *ip >= src.len() { return Err("lzo length is truncated".into()); }
        }
        let extra = usize::from(*src.get(*ip).ok_or("lzo length is truncated")?);
        *ip += 1;
        base.checked_add(zeros.checked_mul(255).ok_or("lzo length is invalid")?).and_then(|n| n.checked_add(add)).and_then(|n| n.checked_add(extra)).ok_or("lzo length is invalid".to_string())
    };
    if *src.get(ip).ok_or("lzo input is truncated")? > 17 {
        let t = usize::from(src[ip]) - 17;
        ip += 1;
        copy_lits(&mut ip, &mut out, t)?;
        state = if t < 4 { t } else { 4 };
    }
    loop {
        let instr = usize::from(*src.get(ip).ok_or("lzo input is truncated")?);
        ip += 1;
        let (length, distance, next) = if instr < 16 {
            if state == 0 {
                let mut t = instr;
                if t == 0 { t = extend_len(&mut ip, t, 15)?; }
                t += 3;
                copy_lits(&mut ip, &mut out, t)?;
                state = 4;
                continue;
            } else if state != 4 {
                let next = instr & 3;
                let byte = usize::from(*src.get(ip).ok_or("lzo match is truncated")?);
                ip += 1;
                let distance = 1 + (instr >> 2) + (byte << 2);
                copy_match(&mut out, distance, 2)?;
                state = next;
                copy_lits(&mut ip, &mut out, next)?;
                continue;
            } else {
                let next = instr & 3;
                let byte = usize::from(*src.get(ip).ok_or("lzo match is truncated")?);
                ip += 1;
                (3usize, 1 + M2_MAX_OFFSET + (instr >> 2) + (byte << 2), next)
            }
        } else if instr >= 64 {
            let next = instr & 3;
            let byte = usize::from(*src.get(ip).ok_or("lzo match is truncated")?);
            ip += 1;
            ((instr >> 5) + 1, 1 + ((instr >> 2) & 7) + (byte << 3), next)
        } else if instr >= 32 {
            let mut t = (instr & 31) + 2;
            if t == 2 { t = extend_len(&mut ip, t, 31)?; }
            if ip.checked_add(2).map(|n| n > src.len()).unwrap_or(true) { return Err("lzo match is truncated".into()); }
            let word = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
            ip += 2;
            (t, 1 + (word >> 2), word & 3)
        } else if ip.checked_add(2).is_some_and(|end| end <= src.len()) && (u16::from_le_bytes([src[ip], src[ip + 1]]) & 0xFFFC) == 0xFFFC && (instr & 0xF8) == 0x18 && bitstream != 0 {
            if ip.checked_add(3).map(|end| end > src.len()).unwrap_or(true) { return Err("lzo match is truncated".into()); }
            let mut t = instr & 7;
            t |= usize::from(src[ip + 2]) << 3;
            t += 4;
            if out.len().saturating_add(t) > limit { return Err("decompressed output exceeds the budget".into()); }
            out.extend(std::iter::repeat(0).take(t));
            let next = usize::from(src[ip]) & 3;
            ip += 3;
            state = next;
            copy_lits(&mut ip, &mut out, next)?;
            continue;
        } else {
            if ip.checked_add(2).map(|n| n > src.len()).unwrap_or(true) { return Err("lzo match is truncated".into()); }
            let far = if instr & 8 != 0 { 0x4000 } else { 0 };
            let mut t = (instr & 7) + 2;
            let word = if t == 2 {
                t = extend_len(&mut ip, t, 7)?;
                if ip.checked_add(2).map(|n| n > src.len()).unwrap_or(true) { return Err("lzo match is truncated".into()); }
                u16::from_le_bytes([src[ip], src[ip + 1]]) as usize
            } else {
                u16::from_le_bytes([src[ip], src[ip + 1]]) as usize
            };
            ip += 2;
            let near = far + (word >> 2);
            if near == 0 {
                if t != 3 { return Err("lzo end marker is invalid".into()); }
                if exact && ip != src.len() { return Err("lzo input was not fully consumed".into()); }
                return Ok(out);
            }
            (t, near + 0x4000, word & 3)
        };
        copy_match(&mut out, distance, length)?;
        state = next;
        copy_lits(&mut ip, &mut out, next)?;
    }
}

fn expand_block(comp: u16, raw: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    match comp {
        1 => zlib_decode(raw, limit),
        2 => lzma_alone_decode(raw, limit),
        3 => lzo1x_decode(raw, limit),
        4 => xz_decode(raw, limit),
        5 => lz4_block_decode(raw, limit),
        6 => zstd_decode(raw, limit),
        other => Err(format!("squash compression {other} is not implemented")),
    }
}

fn meta_bytes(blocks: &[Vec<u8>], mut block: usize, mut offset: usize, len: usize) -> Result<Vec<u8>, String> {
    if len as u64 > MAX_OUTPUT_BYTES { return Err("output byte budget exhausted".into()); }
    let mut out = Vec::new();
    while out.len() < len {
        let chunk = blocks.get(block).ok_or("squash metadata ended early")?;
        if offset > chunk.len() { return Err("squash metadata offset is outside the block".into()); }
        let take = (chunk.len() - offset).min(len - out.len());
        if take == 0 {
            block = block.checked_add(1).ok_or("squash metadata ended early")?;
            offset = 0;
            continue;
        }
        let end = offset.checked_add(take).ok_or("squash metadata offset is outside the block")?;
        out.extend_from_slice(chunk.get(offset..end).ok_or("squash metadata offset is outside the block")?);
        offset = 0;
        block = block.checked_add(1).ok_or("squash metadata ended early")?;
    }
    Ok(out)
}

fn walk_squash(image: &[u8], sb: &Squash, inodes: &[Vec<u8>], dirs: &[Vec<u8>], block: usize, offset: usize, prefix: &str, out: &mut Vec<Entry>, tick: &mut dyn FnMut() -> Result<(), String>, depth: usize, limit: u64, accounted: &mut u64) -> Result<(), String> {
    tick()?;
    if depth > 64 { return Err("squash directory nesting is too deep".into()); }
    let header = meta_bytes(inodes, block, offset, 16)?;
    let kind = u16e(&header, sb.be);
    let body_len = match kind { 1 | 2 | 3 => 16, 8 | 9 | 10 => 40, _ => 0 };
    let body_at = offset.checked_add(16).ok_or("squash inode offset is invalid")?;
    let body = if body_len == 0 { Vec::new() } else { meta_bytes(inodes, block, body_at, body_len)? };
    match kind {
        1 | 8 => {
            if !prefix.is_empty() {
                out.push(Entry { path: prefix.to_string(), body: Body::Dir });
            }
            let (start, dir_off, file_size) = if kind == 1 {
                (u32e(&body, sb.be) as usize, u16e(&body[10..], sb.be) as usize, u16e(&body[8..], sb.be) as usize)
            } else {
                (u32e(&body[8..], sb.be) as usize, u16e(&body[18..], sb.be) as usize, u32e(&body[4..], sb.be) as usize)
            };
            if file_size < 3 { return Ok(()); }
            let listing_len = file_size - 3;
            if listing_len as u64 > limit { return Err("output byte budget exhausted".into()); }
            let listing = meta_bytes(dirs, start, dir_off, listing_len)?;
            let mut at = 0usize;
            while at.checked_add(12).is_some_and(|end| end <= listing.len()) {
                tick()?;
                let count = (u32e(&listing[at..], sb.be) as usize).checked_add(1).ok_or("squash directory count is invalid")?;
                let inode_block = u32e(&listing[at + 4..], sb.be) as usize;
                let inode_base = u32e(&listing[at + 8..], sb.be) as i64;
                at += 12;
                if count > listing.len().saturating_sub(at) / 8 { return Err("squash directory entry is truncated".into()); }
                for _ in 0..count {
                    tick()?;
                    if at.checked_add(8).map(|end| end > listing.len()).unwrap_or(true) { return Err("squash directory entry is truncated".into()); }
                    let inode_off = u16e(&listing[at..], sb.be) as usize;
                    let delta = i16::from_le_bytes(if sb.be { [listing[at + 3], listing[at + 2]] } else { [listing[at + 2], listing[at + 3]] }) as i64;
                    let entry_type = u16e(&listing[at + 4..], sb.be);
                    let name_len = u16e(&listing[at + 6..], sb.be) as usize + 1;
                    at += 8;
                    let name_end = at.checked_add(name_len).ok_or("squash name is truncated")?;
                    let name = listing.get(at..name_end).ok_or("squash name is truncated")?;
                    at = name_end;
                    let text = String::from_utf8_lossy(name).to_string();
                    if text.is_empty() || text == "." || text == ".." || text.contains('/') || text.contains('\\') { continue; }
                    let path = if prefix.is_empty() { text } else { format!("{prefix}/{text}") };
                    let _ = (inode_base, delta, entry_type);
                    walk_squash(image, sb, inodes, dirs, inode_block, inode_off, &path, out, tick, depth + 1, limit, accounted)?;
                }
            }
        }
        2 | 9 => {
            let (start, file_size, fragment, frag_off, blocks_are_u32, header_len) = if kind == 2 {
                (u64::from(u32e(&body, sb.be)), u64::from(u32e(&body[12..], sb.be)), u32e(&body[4..], sb.be), u32e(&body[8..], sb.be), false, 16usize)
            } else {
                (u64e(&body, sb.be), u64e(&body[8..], sb.be), u32e(&body[28..], sb.be), u32e(&body[32..], sb.be), true, 40usize)
            };
            if accounted.saturating_add(file_size) > limit { return Err("output byte budget exhausted".into()); }
            let list_at = offset.checked_add(16).and_then(|n| n.checked_add(header_len)).ok_or("squash block list is outside the inode")?;
            let bytes = read_squash_file(image, sb, inodes, block, list_at, start, file_size, fragment, frag_off, blocks_are_u32, limit, tick)?;
            *accounted = accounted.checked_add(bytes.len() as u64).ok_or("output byte budget exhausted")?;
            if *accounted > limit { return Err("output byte budget exhausted".into()); }
            out.push(Entry { path: prefix.into(), body: file_body(bytes) });
        }
        3 | 10 => {
            let (size, at) = if kind == 3 { (u32e(&body[4..], sb.be) as usize, 8usize) } else { (u32e(&body[4..], sb.be) as usize, 12usize) };
            if size as u64 > limit { return Err("output byte budget exhausted".into()); }
            let target_at = offset.checked_add(16).and_then(|base| base.checked_add(at)).ok_or("squash symlink offset is invalid")?;
            let target = meta_bytes(inodes, block, target_at, size)?;
            out.push(Entry { path: prefix.into(), body: link_body(&target) });
        }
        _ => out.push(Entry { path: prefix.into(), body: Body::Special }),
    }
    Ok(())
}

fn read_squash_file(image: &[u8], sb: &Squash, inodes: &[Vec<u8>], block: usize, list_at: usize, mut start: u64, file_size: u64, fragment: u32, frag_off: u32, wide: bool, limit: u64, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<Vec<u8>, String> {
    if file_size > limit { return Err("output byte budget exhausted".into()); }
    let blocks = if fragment == 0xFFFF_FFFF { file_size.div_ceil(u64::from(sb.block)) } else { file_size / u64::from(sb.block) };
    let width = if wide { 4usize } else { 2 };
    let list_len = usize::try_from(blocks).ok().and_then(|n| n.checked_mul(width)).ok_or("squash block list is too large")?;
    let list = meta_bytes(inodes, block, list_at, list_len)?;
    let mut out = Vec::new();
    for i in 0..blocks as usize {
        tick()?;
        let raw = if wide { u32e(&list[i * 4..], sb.be) } else { u32::from(u16e(&list[i * 2..], sb.be)) };
        let flag = if wide { 1u32 << 24 } else { 1u32 << 15 };
        let size = raw & !flag;
        if size == 0 {
            let n = sb.block as usize;
            let room = (file_size as usize).saturating_sub(out.len());
            if out.len().saturating_add(n.min(room)) > limit as usize { return Err("output byte budget exhausted".into()); }
            out.extend(std::iter::repeat(0).take(n.min(room)));
            continue;
        }
        let start_us = usize::try_from(start).map_err(|_| "squash data block is truncated".to_string())?;
        let end = start_us.checked_add(size as usize).ok_or("squash data block is truncated")?;
        let stored = image.get(start_us..end).ok_or("squash data block is truncated")?;
        let plain = if raw & flag != 0 { stored.to_vec() } else { expand_block(sb.comp, stored, sb.block as usize)? };
        if out.len().saturating_add(plain.len()) as u64 > limit { return Err("output byte budget exhausted".into()); }
        out.extend(plain);
        start = start.checked_add(u64::from(size)).ok_or("squash data block is truncated")?;
    }
    if out.len() as u64 > file_size { out.truncate(file_size as usize); }
    if (out.len() as u64) < file_size {
        if fragment == 0xFFFF_FFFF { return Err("squash file ended before its declared size".into()); }
        let need = (file_size as usize) - out.len();
        let tail = squash_fragment_tail(image, sb, fragment, frag_off, need, tick)?;
        if tail.len() != need { return Err("squash fragment is shorter than the file tail".into()); }
        out.extend(tail);
    }
    Ok(out)
}

fn squash_fragment_tail(image: &[u8], sb: &Squash, fragment: u32, frag_off: u32, need: usize, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<Vec<u8>, String> {
    tick()?;
    if need == 0 { return Ok(Vec::new()); }
    if sb.fragments == 0 || fragment >= sb.fragments { return Err("squash fragment index is outside the table".into()); }
    const ENTRY: usize = 16;
    const META: usize = 8192;
    let per = META / ENTRY;
    let index = fragment as usize / per;
    let within = (fragment as usize % per) * ENTRY;
    let indexes = (sb.fragments as usize).div_ceil(per);
    let table = usize::try_from(sb.frag_table).map_err(|_| "squash fragment table is truncated".to_string())?;
    let table_bytes = indexes.checked_mul(8).ok_or("squash fragment table is too large")?;
    let table_end = table.checked_add(table_bytes).ok_or("squash fragment table is truncated")?;
    if table_end > image.len() { return Err("squash fragment table is truncated".into()); }
    let block_at = usize::try_from(u64e(&image[table + index * 8..], sb.be)).map_err(|_| "squash fragment block is truncated".to_string())?;
    let header_end = match block_at.checked_add(2) {
        Some(end) if end <= image.len() => end,
        _ => return Err("squash fragment block is truncated".into()),
    };
    let raw_len = u16e(&image[block_at..header_end], sb.be);
    let stored = usize::from(raw_len & 0x7FFF);
    let next = header_end.checked_add(stored).ok_or("squash fragment block is truncated")?;
    if next > image.len() { return Err("squash fragment block is truncated".into()); }
    let raw = &image[header_end..next];
    let plain = if raw_len & 0x8000 != 0 { raw.to_vec() } else { expand_block(sb.comp, raw, META)? };
    if plain.len() > META { return Err("squash fragment metadata is too large".into()); }
    let entry = plain.get(within..within + ENTRY).ok_or("squash fragment entry is truncated")?;
    let start = usize::try_from(u64e(&entry[..8], sb.be)).map_err(|_| "squash fragment block is truncated".to_string())?;
    let size_word = u32e(&entry[8..12], sb.be);
    let flag = 1u32 << 24;
    let size = (size_word & !flag) as usize;
    let end = start.checked_add(size).ok_or("squash fragment block is truncated")?;
    if end > image.len() { return Err("squash fragment block is truncated".into()); }
    let stored_bytes = &image[start..end];
    let block_plain = if size_word & flag != 0 {
        stored_bytes.to_vec()
    } else if size == 0 {
        return Err("squash fragment block is empty".into());
    } else {
        expand_block(sb.comp, stored_bytes, sb.block as usize)?
    };
    let off = frag_off as usize;
    let tail = off.checked_add(need).ok_or("squash fragment offset is invalid")?;
    if tail > block_plain.len() { return Err("squash fragment offset is outside the block".into()); }
    Ok(block_plain[off..tail].to_vec())
}

fn jffs2_region_size(data: &[u8], deadline: &Instant) -> Result<Option<usize>, String> {
    let Some(end) = jffs2_end(data, deadline)? else { return Ok(None) };
    let mut size = end;
    let mut steps = 0u32;
    while size < data.len() && data[size] == 0xFF {
        steps += 1;
        if steps % 65536 == 0 { observe(deadline)?; }
        size += 1;
    }
    Ok(Some(size))
}

fn jffs2_end(data: &[u8], deadline: &Instant) -> Result<Option<usize>, String> {
    let mut pos = 0usize;
    let mut last = None;
    let mut steps = 0u32;
    while pos.checked_add(12).is_some_and(|end| end <= data.len()) && u16::from_le_bytes([data[pos], data[pos + 1]]) == 0x1985 {
        steps += 1;
        if steps % 64 == 0 { observe(deadline)?; }
        let totlen = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]) as usize;
        let Some(end) = pos.checked_add(totlen) else { break };
        if totlen < 12 || totlen % 4 != 0 || end > data.len() { break; }
        if crc32_le(0, &data[pos..pos + 8]) != u32::from_le_bytes([data[pos + 8], data[pos + 9], data[pos + 10], data[pos + 11]]) { break; }
        last = Some(end);
        pos = end;
    }
    Ok(last)
}

struct Jffs2File {
    version: u32,
    isize: u32,
    parts: Vec<(u32, u32, Vec<u8>)>,
}

fn jffs2_decode(data: &[u8], limit: u64, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<Entry>, Option<String>), String> {
    let mut pos = 0usize;
    let mut retained = 0u64;
    let mut short_node = false;
    let mut dirents: BTreeMap<(u32, String), (u32, u32, u8)> = BTreeMap::new();
    let mut files: BTreeMap<u32, Jffs2File> = BTreeMap::new();
    while pos.checked_add(12).is_some_and(|end| end <= data.len()) && u16::from_le_bytes([data[pos], data[pos + 1]]) == 0x1985 {
        tick()?;
        let kind = u16::from_le_bytes([data[pos + 2], data[pos + 3]]);
        let totlen = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]) as usize;
        let Some(end) = pos.checked_add(totlen) else { break };
        if totlen < 12 || end > data.len() || crc32_le(0, &data[pos..pos + 8]) != u32::from_le_bytes([data[pos + 8], data[pos + 9], data[pos + 10], data[pos + 11]]) { break; }
        let node = &data[pos..end];
        if kind == 0xE001 {
            if node.len() < 40 {
                short_node = true;
            } else {
                if crc32_le(0, &node[..32]) != u32::from_le_bytes([node[32], node[33], node[34], node[35]]) { return Err("jffs2 directory checksum does not match".into()); }
                let pino = u32::from_le_bytes([node[12], node[13], node[14], node[15]]);
                let version = u32::from_le_bytes([node[16], node[17], node[18], node[19]]);
                let ino = u32::from_le_bytes([node[20], node[21], node[22], node[23]]);
                let nsize = usize::from(node[28]);
                let ftype = node[29];
                let name_end = 40usize.checked_add(nsize).ok_or("jffs2 name is truncated")?;
                let name = node.get(40..name_end).ok_or("jffs2 name is truncated")?;
                if crc32_le(0, name) != u32::from_le_bytes([node[36], node[37], node[38], node[39]]) { return Err("jffs2 name checksum does not match".into()); }
                let text = String::from_utf8_lossy(name).into_owned();
                let key = (pino, text);
                if dirents.get(&key).map(|(v, _, _)| version >= *v).unwrap_or(true) { dirents.insert(key, (version, ino, ftype)); }
            }
        } else if kind == 0xE002 {
            if node.len() < 68 {
                short_node = true;
            } else {
                if crc32_le(0, &node[..60]) != u32::from_le_bytes([node[64], node[65], node[66], node[67]]) { return Err("jffs2 file checksum does not match".into()); }
                let ino = u32::from_le_bytes([node[12], node[13], node[14], node[15]]);
                let version = u32::from_le_bytes([node[16], node[17], node[18], node[19]]);
                let isize = u32::from_le_bytes([node[28], node[29], node[30], node[31]]);
                let offset = u32::from_le_bytes([node[44], node[45], node[46], node[47]]);
                let csize = u32::from_le_bytes([node[48], node[49], node[50], node[51]]) as usize;
                let dsize = u32::from_le_bytes([node[52], node[53], node[54], node[55]]) as usize;
                let compr = node[56];
                let payload_end = 68usize.checked_add(csize).ok_or("jffs2 payload is truncated")?;
                let payload = node.get(68..payload_end).ok_or("jffs2 payload is truncated")?;
                if crc32_le(0, payload) != u32::from_le_bytes([node[60], node[61], node[62], node[63]]) { return Err("jffs2 data checksum does not match".into()); }
                let next_retained = retained.checked_add(dsize as u64).ok_or("output byte budget exhausted")?;
                if next_retained > limit { return Err("output byte budget exhausted".into()); }
                let plain = match compr {
                    0 => payload.to_vec(),
                    1 => vec![0u8; dsize],
                    6 => zlib_decode(payload, dsize.max(1))?,
                    8 => lzma_alone_decode(payload, dsize.max(1))?,
                    other => return Err(format!("jffs2 compression {other} is not implemented")),
                };
                if plain.len() != dsize { return Err("jffs2 decompressed size does not match".into()); }
                retained = next_retained;
                let slot = files.entry(ino).or_insert_with(|| Jffs2File { version, isize, parts: Vec::new() });
                if version >= slot.version {
                    slot.version = version;
                    slot.isize = isize;
                }
                if !plain.is_empty() {
                    slot.parts.push((version, offset, plain));
                }
            }
        }
        pos = end;
    }
    let mut entries = Vec::new();
    let mut accounted = 0u64;
    jffs2_tree(&dirents, &files, 1, "", &mut entries, limit, &mut accounted, 0, &mut Vec::new())?;
    let note = if short_node {
        Some("jffs2 node is shorter than its header, so that node was skipped".to_string())
    } else {
        None
    };
    Ok((entries, note))
}

fn jffs2_tree(dirents: &BTreeMap<(u32, String), (u32, u32, u8)>, files: &BTreeMap<u32, Jffs2File>, parent: u32, prefix: &str, out: &mut Vec<Entry>, limit: u64, accounted: &mut u64, depth: usize, stack: &mut Vec<u32>) -> Result<(), String> {
    if depth > 64 { return Err("jffs2 directory nesting is too deep".into()); }
    if stack.contains(&parent) { return Err("jffs2 directory cycle".into()); }
    stack.push(parent);
    for ((pino, name), &(_, ino, kind)) in dirents {
        if *pino != parent || ino == 0 || name.is_empty() || name.contains('/') || name.contains('\\') { continue; }
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        match kind {
            4 => {
                out.push(Entry { path: path.clone(), body: Body::Dir });
                jffs2_tree(dirents, files, ino, &path, out, limit, accounted, depth + 1, stack)?;
            }
            8 | 10 => {
                let record = files.get(&ino);
                let mut parts = record.map(|item| item.parts.clone()).unwrap_or_default();
                parts.sort_by_key(|(version, offset, _)| (*version, *offset));
                let mut bytes = Vec::new();
                for (_, offset, data) in &parts {
                    let end = u64::from(*offset).checked_add(data.len() as u64).ok_or("jffs2 file offset is invalid")?;
                    if accounted.saturating_add(end) > limit { return Err("output byte budget exhausted".into()); }
                    if (bytes.len() as u64) < end {
                        bytes.resize(usize::try_from(end).map_err(|_| "jffs2 file offset is invalid".to_string())?, 0);
                    }
                    let at = usize::try_from(*offset).map_err(|_| "jffs2 file offset is invalid".to_string())?;
                    let write_end = at.checked_add(data.len()).ok_or("jffs2 file offset is invalid")?;
                    if write_end > bytes.len() { return Err("jffs2 file offset is invalid".into()); }
                    bytes[at..write_end].copy_from_slice(data);
                }
                if let Some(item) = record {
                    let file_len = u64::from(item.isize);
                    if bytes.len() as u64 > file_len {
                        bytes.truncate(file_len as usize);
                    } else if (bytes.len() as u64) < file_len {
                        if accounted.saturating_add(file_len) > limit { return Err("output byte budget exhausted".into()); }
                        bytes.resize(usize::try_from(file_len).map_err(|_| "jffs2 file offset is invalid".to_string())?, 0);
                    }
                }
                *accounted = accounted.checked_add(bytes.len() as u64).ok_or("output byte budget exhausted")?;
                if *accounted > limit { return Err("output byte budget exhausted".into()); }
                if kind == 10 { out.push(Entry { path, body: link_body(&bytes) }); }
                else { out.push(Entry { path, body: file_body(bytes) }); }
            }
            _ => out.push(Entry { path, body: Body::Special }),
        }
    }
    stack.pop();
    Ok(())
}

fn ubifs_region_size(data: &[u8]) -> Option<usize> {
    let node = ubifs_node_at(data, 0)?;
    if node.get(20) != Some(&6) { return None; }
    if node.len() < UBIFS_SB_NODE_SZ {
        return Some(data.len());
    }
    let (leb, count) = ubifs_geometry(data)?;
    let size = leb.checked_mul(count)?;
    if size <= data.len() { Some(size) } else { None }
}

fn ubifs_geometry(data: &[u8]) -> Option<(usize, usize)> {
    let node = ubifs_node_at(data, 0)?;
    if node.get(20) != Some(&6) || node.len() < UBIFS_SB_NODE_SZ { return None; }
    let leb = u32::from_le_bytes(node.get(36..40)?.try_into().ok()?) as usize;
    let count = u32::from_le_bytes(node.get(40..44)?.try_into().ok()?) as usize;
    if leb < 4096 || count == 0 || count > 1_000_000 { return None; }
    Some((leb, count))
}

fn ubifs_node_at<'a>(data: &'a [u8], at: usize) -> Option<&'a [u8]> {
    let header = at.checked_add(24)?;
    if header > data.len() || u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) != 0x2405_1905 { return None; }
    let len = u32::from_le_bytes(data.get(at + 16..at + 20)?.try_into().ok()?) as usize;
    let end = at.checked_add(len)?;
    if len < 24 || end > data.len() { return None; }
    let node = data.get(at..end)?;
    if crc32_le(0xFFFF_FFFF, &node[8..]) != u32::from_le_bytes(node.get(4..8)?.try_into().ok()?) { return None; }
    Some(node)
}

fn ubifs_take<'a>(data: &'a [u8], at: usize) -> Result<Option<&'a [u8]>, String> {
    let magic_end = match at.checked_add(4) {
        Some(end) if end <= data.len() => end,
        _ => return Ok(None),
    };
    let magic = u32::from_le_bytes(data[at..magic_end].try_into().map_err(|_| "ubifs node is truncated")?);
    if magic != 0x2405_1905 { return Ok(None); }
    if at.checked_add(24).map(|end| end > data.len()).unwrap_or(true) { return Err("ubifs node is truncated".into()); }
    let len = u32::from_le_bytes(data[at + 16..at + 20].try_into().map_err(|_| "ubifs node is truncated")?) as usize;
    let end = at.checked_add(len).ok_or("ubifs node length is invalid")?;
    if len < 24 || end > data.len() { return Err("ubifs node length is invalid".into()); }
    let node = &data[at..end];
    if crc32_le(0xFFFF_FFFF, &node[8..]) != u32::from_le_bytes(node[4..8].try_into().map_err(|_| "ubifs node is truncated")?) {
        return Err("ubifs node checksum does not match".into());
    }
    Ok(Some(node))
}

const UBIFS_BLOCK_SIZE: usize = 4096;
const UBIFS_SB_NODE_SZ: usize = 4096;
const UBIFS_INO_NODE_SZ: usize = 160;
const UBIFS_CRYPT_FL: u32 = 0x40;

fn ubifs_inode_is_encrypted(node: &[u8]) -> bool {
    if node.get(20) != Some(&0) || node.len() < UBIFS_INO_NODE_SZ { return false; }
    let flags = u32::from_le_bytes([node[108], node[109], node[110], node[111]]);
    flags & UBIFS_CRYPT_FL != 0
}

fn ubifs_contains_encrypted_inode(data: &[u8]) -> bool {
    let Some((leb, count)) = ubifs_geometry(data) else { return false };
    let Some(span) = leb.checked_mul(count) else { return false };
    if span > data.len() { return false; }
    for index in 0..count {
        let Some(base) = index.checked_mul(leb) else { return false };
        if base >= data.len() { break; }
        let mut off = 0usize;
        while off.checked_add(24).is_some_and(|end| end <= leb) {
            let Some(at) = base.checked_add(off) else { return false };
            let Some(leb_end) = base.checked_add(leb) else { return false };
            if data.get(at..leb_end.min(data.len())).unwrap_or_default().iter().all(|byte| *byte == 0xFF) { break; }
            let Ok(Some(node)) = ubifs_take(data, at) else { return false };
            if ubifs_inode_is_encrypted(node) { return true; }
            let Some(aligned) = off.checked_add(node.len()).and_then(|n| n.checked_add(7)).map(|n| n & !7) else { return false };
            if aligned <= off { return false; }
            off = aligned;
        }
    }
    false
}

fn payload_nodes_encrypted(data: &[u8]) -> bool {
    let mut at = 0usize;
    while at.checked_add(24).is_some_and(|end| end <= data.len()) {
        let Ok(Some(node)) = ubifs_take(data, at) else { return false };
        if ubifs_inode_is_encrypted(node) { return true; }
        let Some(next) = at.checked_add(node.len()).and_then(|n| n.checked_add(7)).map(|n| n & !7) else { return false };
        if next <= at { return false; }
        at = next;
    }
    false
}

fn ubi_contains_encrypted_inode(data: &[u8]) -> bool {
    let Some((peb, vid_off, data_off)) = ubi_geometry(data) else { return false };
    let mut pos = 0usize;
    while pos.checked_add(peb).is_some_and(|end| end <= data.len()) {
        if data.get(pos..pos + 4) == Some(b"UBI#") {
            let vid_at = pos.saturating_add(vid_off);
            let payload_at = pos.saturating_add(data_off);
            let payload_end = pos + peb;
            if data.get(vid_at..vid_at.saturating_add(4)) == Some(b"UBI!") {
                if let Some(payload) = data.get(payload_at..payload_end) {
                    if ubifs_contains_encrypted_inode(payload) || payload_nodes_encrypted(payload) {
                        return true;
                    }
                }
            }
        }
        pos += peb;
    }
    false
}

fn ubifs_plain(compr: u16, packed: &[u8], uncomp: usize, limit: u64) -> Result<Vec<u8>, String> {
    if uncomp as u64 > limit { return Err("output byte budget exhausted".into()); }
    let plain = match compr {
        0 => {
            if packed.len() < uncomp { return Err("ubifs data is truncated".into()); }
            packed[..uncomp].to_vec()
        }
        1 => lzo1x_decode_exact(packed, uncomp, false)?,
        2 => zlib_decode(packed, uncomp)?,
        3 => zstd_decode(packed, uncomp)?,
        other => return Err(format!("ubifs compression {other} is not implemented")),
    };
    if plain.len() != uncomp { return Err("ubifs decompressed size does not match".into()); }
    Ok(plain)
}

fn ubifs_decode(data: &[u8], limit: u64, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<Entry>, Option<String>), String> {
    let sb = ubifs_node_at(data, 0).ok_or("ubifs superblock is invalid")?;
    if sb.get(20) != Some(&6) { return Err("ubifs superblock is invalid".into()); }
    if sb.len() < UBIFS_SB_NODE_SZ {
        return Err("ubifs superblock is truncated below the 4096-byte structure".into());
    }
    let (leb, count) = ubifs_geometry(data).ok_or("ubifs superblock is invalid")?;
    match leb.checked_mul(count) {
        Some(span) if span <= data.len() => {}
        _ => return Err("ubifs image size is invalid".into()),
    }
    let fmt_bytes = sb.get(80..84).ok_or("ubifs superblock is truncated")?;
    let fmt = u32::from_le_bytes(fmt_bytes.try_into().map_err(|_| "ubifs superblock is truncated")?);
    let mut dents = Vec::new();
    let mut blobs: BTreeMap<(u32, u32), Vec<u8>> = BTreeMap::new();
    let mut sizes: BTreeMap<u32, u64> = BTreeMap::new();
    let mut encrypted: BTreeMap<u32, ()> = BTreeMap::new();
    let mut short_inode = false;
    let mut retained = 0u64;
    for index in 0..count {
        tick()?;
        let base = index.checked_mul(leb).ok_or("ubifs image size is invalid")?;
        if base >= data.len() { break; }
        let mut off = 0usize;
        while off.checked_add(24).is_some_and(|end| end <= leb) {
            tick()?;
            let at = base.checked_add(off).ok_or("ubifs node offset is invalid")?;
            let leb_end = base.checked_add(leb).ok_or("ubifs image size is invalid")?;
            if data.get(at..leb_end.min(data.len())).unwrap_or_default().iter().all(|b| *b == 0xFF) { break; }
            let Some(node) = ubifs_take(data, at)? else { return Err("ubifs node is invalid".into()); };
            let kind = *node.get(20).ok_or("ubifs node is truncated")?;
            if kind == 2 {
                if node.len() < 52 { return Err("ubifs directory entry is truncated".into()); }
                let parent = u32::from_le_bytes(node[24..28].try_into().map_err(|_| "ubifs directory entry is truncated")?);
                let inum = u32::from_le_bytes(node[40..44].try_into().map_err(|_| "ubifs directory entry is truncated")?);
                let ftype = node[49];
                let nlen = u16::from_le_bytes(node[50..52].try_into().map_err(|_| "ubifs directory entry is truncated")?) as usize;
                let name_at = if fmt >= 5 { 56usize } else { 52usize };
                let name_end = name_at.checked_add(nlen).ok_or("ubifs name is truncated")?;
                let name = node.get(name_at..name_end).ok_or("ubifs name is truncated")?;
                dents.push((parent, String::from_utf8_lossy(name).into_owned(), inum, ftype));
            } else if kind == 0 {
                if node.len() < UBIFS_INO_NODE_SZ {
                    short_inode = true;
                } else {
                    let inum = u32::from_le_bytes(node[24..28].try_into().map_err(|_| "ubifs inode is truncated")?);
                    let size = u64::from_le_bytes(node[48..56].try_into().map_err(|_| "ubifs inode is truncated")?);
                    sizes.insert(inum, size);
                    if ubifs_inode_is_encrypted(node) { encrypted.insert(inum, ()); }
                }
            } else if kind == 1 {
                if node.len() < 48 { return Err("ubifs data node is truncated".into()); }
                let inum = u32::from_le_bytes(node[24..28].try_into().map_err(|_| "ubifs data node is truncated")?);
                let key = u32::from_le_bytes(node[28..32].try_into().map_err(|_| "ubifs data node is truncated")?);
                let block = key & 0x1FFF_FFFF;
                let size = u32::from_le_bytes(node[40..44].try_into().map_err(|_| "ubifs data node is truncated")?) as usize;
                if size > UBIFS_BLOCK_SIZE { return Err("ubifs data node exceeds the block size".into()); }
                let compr = u16::from_le_bytes(node[44..46].try_into().map_err(|_| "ubifs data node is truncated")?);
                let packed = node.get(48..).ok_or("ubifs data is truncated")?;
                let previous = blobs.get(&(inum, block)).map(|bytes| bytes.len() as u64).unwrap_or(0);
                let base = retained.checked_sub(previous).ok_or("output byte budget exhausted")?;
                let next = base.checked_add(size as u64).ok_or("output byte budget exhausted")?;
                if next > limit { return Err("output byte budget exhausted".into()); }
                let plain = ubifs_plain(compr, packed, size, limit.saturating_sub(base))?;
                retained = next;
                blobs.insert((inum, block), plain);
            }
            let aligned = off.checked_add(node.len()).and_then(|n| n.checked_add(7)).ok_or("ubifs node length is invalid")? & !7;
            if aligned <= off { return Err("ubifs node length is invalid".into()); }
            off = aligned;
        }
    }
    let mut entries = Vec::new();
    let mut accounted = 0u64;
    let mut partial = None;
    if short_inode {
        partial = Some("ubifs inode is shorter than the 160-byte fixed header, so its size is not authoritative".into());
    }
    ubifs_tree(&dents, &blobs, &sizes, &encrypted, 1, "", &mut entries, limit, &mut accounted, 0, &mut Vec::new(), &mut partial)?;
    Ok((entries, partial))
}

fn ubifs_file(blobs: &BTreeMap<(u32, u32), Vec<u8>>, inum: u32, size: Option<u64>, limit: u64, accounted: u64) -> Result<(Vec<u8>, bool), String> {
    const BLOCK: u64 = UBIFS_BLOCK_SIZE as u64;
    let chunks: Vec<(u32, &[u8])> = blobs.range((inum, 0)..=(inum, u32::MAX)).map(|(&(_, block), bytes)| (block, bytes.as_slice())).collect();
    let inferred = if let Some((block, chunk)) = chunks.last() {
        u64::from(*block).checked_mul(BLOCK).and_then(|base| base.checked_add(chunk.len() as u64)).ok_or("ubifs data offset is invalid")?
    } else {
        0
    };
    let file_len = size.unwrap_or(inferred);
    if file_len > limit || accounted.saturating_add(file_len) > limit { return Err("output byte budget exhausted".into()); }
    let slots = usize::try_from(file_len).map_err(|_| "ubifs data offset is invalid".to_string())?;
    let mut bytes = vec![0u8; slots];
    for (block, chunk) in chunks {
        if chunk.len() > UBIFS_BLOCK_SIZE { return Err("ubifs data node exceeds the block size".into()); }
        let at = u64::from(block).checked_mul(BLOCK).ok_or("ubifs data offset is invalid")?;
        if at >= file_len { continue; }
        let start = usize::try_from(at).map_err(|_| "ubifs data offset is invalid".to_string())?;
        let room = usize::try_from(file_len - at).map_err(|_| "ubifs data offset is invalid".to_string())?;
        let n = chunk.len().min(room);
        let end = start.checked_add(n).ok_or("ubifs data offset is invalid")?;
        if end > bytes.len() { return Err("ubifs data offset is invalid".into()); }
        bytes[start..end].copy_from_slice(&chunk[..n]);
    }
    Ok((bytes, size.is_some()))
}

fn ubifs_tree(dents: &[(u32, String, u32, u8)], blobs: &BTreeMap<(u32, u32), Vec<u8>>, sizes: &BTreeMap<u32, u64>, encrypted: &BTreeMap<u32, ()>, parent: u32, prefix: &str, out: &mut Vec<Entry>, limit: u64, accounted: &mut u64, depth: usize, stack: &mut Vec<u32>, partial: &mut Option<String>) -> Result<(), String> {
    if depth > 64 { return Err("ubifs directory nesting is too deep".into()); }
    if stack.contains(&parent) { return Err("ubifs directory cycle".into()); }
    stack.push(parent);
    for (pino, name, inum, kind) in dents {
        if *pino != parent || name.is_empty() || name.contains('/') || name.contains('\\') { continue; }
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        match kind {
            1 => {
                out.push(Entry { path: path.clone(), body: Body::Dir });
                ubifs_tree(dents, blobs, sizes, encrypted, *inum, &path, out, limit, accounted, depth + 1, stack, partial)?;
            }
            0 | 2 => {
                if encrypted.contains_key(inum) {
                    if partial.is_none() {
                        *partial = Some("ubifs inode is encrypted".into());
                    }
                    continue;
                }
                let (bytes, known) = ubifs_file(blobs, *inum, sizes.get(inum).copied(), limit, *accounted)?;
                if !known && partial.is_none() {
                    *partial = Some("ubifs inode size is absent, so trailing sparse data or truncation cannot be ruled out".into());
                }
                *accounted = accounted.checked_add(bytes.len() as u64).ok_or("output byte budget exhausted")?;
                if *accounted > limit { return Err("output byte budget exhausted".into()); }
                if *kind == 2 { out.push(Entry { path, body: link_body(&bytes) }); }
                else { out.push(Entry { path, body: file_body(bytes) }); }
            }
            _ => out.push(Entry { path, body: Body::Special }),
        }
    }
    stack.pop();
    Ok(())
}

fn ubi_region_size(data: &[u8]) -> Option<usize> {
    let (peb, _, _) = ubi_geometry(data)?;
    if data.len().is_multiple_of(peb) { Some(data.len()) } else { None }
}

fn ubi_geometry(data: &[u8]) -> Option<(usize, usize, usize)> {
    if data.len() < 64 || data.get(..4) != Some(b"UBI#") { return None; }
    if crc32_le(0xFFFF_FFFF, &data[..60]) != u32::from_be_bytes(data.get(60..64)?.try_into().ok()?) { return None; }
    let vid = u32::from_be_bytes(data.get(16..20)?.try_into().ok()?) as usize;
    let data_off = u32::from_be_bytes(data.get(20..24)?.try_into().ok()?) as usize;
    if vid < 64 || data_off <= vid { return None; }
    for &peb in &[16 * 1024, 32 * 1024, 64 * 1024, 128 * 1024, 256 * 1024, 512 * 1024, 1024 * 1024, 2 * 1024 * 1024] {
        if peb > data_off && peb < data.len() && data.len() % peb == 0 {
            let blocks = data.len() / peb;
            let later = (1..blocks).any(|index| data.get(index * peb..index * peb + 4) == Some(b"UBI#"));
            let tiled = (1..blocks).all(|index| {
                let at = index * peb;
                data.get(at..at + 4) == Some(b"UBI#") || data.get(at..at + peb).is_some_and(|block| block.iter().all(|byte| *byte == 0xFF))
            });
            if later && tiled { return Some((peb, vid, data_off)); }
        }
    }
    if data.len() > data_off { Some((data.len(), vid, data_off)) } else { None }
}

fn header_crc_matches(header: &[u8]) -> bool {
    header.len() >= 64 && crc32_le(0xFFFF_FFFF, &header[..60]) == u32::from_be_bytes([header[60], header[61], header[62], header[63]])
}

fn published_len(entries: &[Entry]) -> Result<u64, String> {
    let mut total = 0u64;
    for entry in entries {
        let n = match &entry.body {
            Body::File(bytes) => bytes.len() as u64,
            Body::Link { raw, .. } => raw.len() as u64,
            Body::Special | Body::Dir => 0,
        };
        total = total.checked_add(n).ok_or("output byte budget exhausted")?;
    }
    Ok(total)
}

fn ubi_decode(data: &[u8], limit: u64, tick: &mut dyn FnMut() -> Result<(), String>) -> Result<(Vec<Entry>, Option<String>), String> {
    let (peb, vid_off, data_off) = ubi_geometry(data).ok_or("ubi header is invalid")?;
    let mut volume: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut pos = 0usize;
    let mut integrity_gap = false;
    while pos.checked_add(peb).is_some_and(|end| end <= data.len()) {
        tick()?;
        if data.get(pos..pos + 4) != Some(b"UBI#") {
            pos = pos.checked_add(peb).ok_or("ubi erase block is invalid")?;
            continue;
        }
        let ec_end = pos.checked_add(64).ok_or("ubi erase block is truncated")?;
        let ec = data.get(pos..ec_end).ok_or("ubi erase block is truncated")?;
        if !header_crc_matches(ec) {
            integrity_gap = true;
            pos = pos.checked_add(peb).ok_or("ubi erase block is invalid")?;
            continue;
        }
        let vid_at = pos.checked_add(vid_off).ok_or("ubi volume header is truncated")?;
        let vid_end = vid_at.checked_add(64).ok_or("ubi volume header is truncated")?;
        let vid = data.get(vid_at..vid_end).ok_or("ubi volume header is truncated")?;
        if vid.get(..4) != Some(b"UBI!") || !header_crc_matches(vid) {
            integrity_gap = true;
            pos = pos.checked_add(peb).ok_or("ubi erase block is invalid")?;
            continue;
        }
        let vol = u32::from_be_bytes([vid[8], vid[9], vid[10], vid[11]]);
        let lnum = u32::from_be_bytes([vid[12], vid[13], vid[14], vid[15]]);
        let data_at = pos.checked_add(data_off).ok_or("ubi payload is truncated")?;
        let data_end = pos.checked_add(peb).ok_or("ubi payload is truncated")?;
        let payload = data.get(data_at..data_end).ok_or("ubi payload is truncated")?;
        let blocks = u64::from(lnum).checked_add(1).ok_or("ubi logical block is invalid")?;
        let need = blocks.checked_mul(payload.len() as u64).ok_or("output byte budget exhausted")?;
        let mut others = 0u64;
        for (id, bytes) in &volume {
            if *id == vol { continue; }
            others = others.checked_add(bytes.len() as u64).ok_or("output byte budget exhausted")?;
        }
        if others.saturating_add(need) > limit { return Err("output byte budget exhausted".into()); }
        let slot = volume.entry(vol).or_default();
        let need_len = usize::try_from(need).map_err(|_| "output byte budget exhausted".to_string())?;
        if slot.len() < need_len { slot.resize(need_len, 0xFF); }
        let at = usize::try_from(u64::from(lnum).checked_mul(payload.len() as u64).ok_or("ubi logical block is invalid")?).map_err(|_| "ubi logical block is invalid".to_string())?;
        let write_end = at.checked_add(payload.len()).ok_or("ubi logical block is invalid")?;
        if write_end > slot.len() { return Err("ubi logical block is invalid".into()); }
        slot[at..write_end].copy_from_slice(payload);
        pos = data_end;
    }
    if volume.is_empty() {
        if integrity_gap {
            return Ok((Vec::new(), Some("ubi volume header failed its integrity check".into())));
        }
        return Err("ubi image has no volume".into());
    }
    let many = volume.len() > 1;
    let mut entries = Vec::new();
    let mut partial = if integrity_gap {
        Some("ubi volume header failed its integrity check".into())
    } else {
        None
    };
    let mut remaining = limit;
    for (id, bytes) in volume {
        tick()?;
        let prefix = if many { format!("vol-{id}") } else { String::new() };
        if ubifs_geometry(&bytes).is_some() {
            let (nested, note) = ubifs_decode(&bytes, remaining, tick)?;
            let used = published_len(&nested)?;
            if used > remaining { return Err("output byte budget exhausted".into()); }
            remaining -= used;
            if partial.is_none() { partial = note; }
            for entry in nested {
                let path = if prefix.is_empty() { entry.path } else if entry.path.is_empty() { prefix.clone() } else { format!("{prefix}/{}", entry.path) };
                entries.push(Entry { path, body: entry.body });
            }
        } else if bytes.iter().any(|byte| *byte != 0xFF) {
            let used = bytes.len() as u64;
            if used > remaining { return Err("output byte budget exhausted".into()); }
            remaining -= used;
            let path = if prefix.is_empty() { "volume.bin".into() } else { format!("{prefix}.bin") };
            entries.push(Entry { path, body: file_body(bytes) });
        }
    }
    Ok((entries, partial))
}
