//! Directory OCI image-layout inventory. Reads `oci-layout`, `index.json`, and
//! `blobs/<alg>/<hex>`, then reports indexes, image config facts, layers, and
//! streamed digest checks. It does not unpack tar archives, decompress layers,
//! execute an image, or contact a registry.
use crate::evidence_bundle::admission;
use crate::Json::{self, Arr, Bool, Null, Num, Obj, Str};
use crate::{obj, s};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const TOOLS: &[&str] = &["inspect_oci_image_layout"];
const OPERATION: &str = "inspect_oci_image_layout";
const JSON_DEFAULT: u64 = 1_048_576;
const JSON_MIN: u64 = 16;
const JSON_MAX: u64 = 16 * 1024 * 1024;
const BLOB_DEFAULT: u64 = 64 * 1024 * 1024;
const BLOB_MIN: u64 = 16;
const BLOB_MAX: u64 = 512 * 1024 * 1024;
const ENTRIES_DEFAULT: u64 = 4096;
const ENTRIES_MIN: u64 = 1;
const ENTRIES_MAX: u64 = 65_536;
const DESCRIPTORS_DEFAULT: u64 = 65_536;
const DESCRIPTORS_MIN: u64 = 1;
const DESCRIPTORS_MAX: u64 = 1_048_576;
const CONFIG_DEFAULT: u64 = 64 * 1024 * 1024;
const CONFIG_MIN: u64 = 16;
const CONFIG_MAX: u64 = 512 * 1024 * 1024;
const TEXT_DEFAULT: u64 = 64 * 1024 * 1024;
const TEXT_MIN: u64 = 16;
const TEXT_MAX: u64 = 512 * 1024 * 1024;
const DEPTH_DEFAULT: u64 = 4;
const DEPTH_MIN: u64 = 1;
const DEPTH_MAX: u64 = 8;
const SAFE_INT: i64 = 9_007_199_254_740_991;
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const ROOT_INDEX: &str = "root:index.json";
const LIMIT_DIRECTORY: &str = "This workflow reads an OCI image-layout directory without decompressing layers, executing the image, or contacting a registry. Tar image layouts are not inspected.";
const LIMIT_LAYERS: &str = "Layer contents are not listed; decompression is a follow-up.";
const LIMIT_ENV: &str = "Config Env values are omitted (null) because include_env_values was set to false.";
const LIMIT_GRAPH: &str = "The reference graph was not fully examined, so blobs it did not reach are listed with an unknown referenced status instead of being reported as unreferenced.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Alg { Sha256, Sha512 }
struct ParsedDigest { algorithm: Alg, hex: String }
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind { File, Dir, Symlink, Other }
#[derive(Clone)]
struct Entry { rel: String, kind: Kind, size: u64 }
struct Platform { os: Option<String>, architecture: Option<String>, variant: Option<String>, os_version: Option<String> }
struct Desc {
    media_type: String,
    digest: String,
    size: Option<i64>,
    platform: Option<Platform>,
    annotations: Vec<(String, String)>,
    dropped: usize,
    size_defect: Option<String>,
    metadata_defects: Vec<String>,
}
struct RefBlob { media_type: Option<String>, declared_size: Option<i64>, declared_sizes: Vec<i64> }
struct Hashed { sha256: String, sha512: Option<String>, bytes: u64 }
enum HashState { Done(Hashed), Oversize { maximum: u64, observed: u64 } }
#[derive(Clone)]
enum Declared { Absent, Text(String), NotString }
struct Finding { kind: &'static str, digest: Option<String>, path: Option<String>, message: String }
struct Doc { value: Json, sha256: String, bytes: u64 }
#[derive(Clone, Copy)]
struct Limits { json: u64, blob: u64, entries: u64, descriptors: u64, config: u64, text: u64, depth: u64, include_env: bool }

struct Walk {
    root: PathBuf,
    artifact_path: String,
    limits: Limits,
    entries: HashMap<String, Entry>,
    entry_order: Vec<String>,
    findings: Vec<Finding>,
    once: HashSet<String>,
    referenced: HashMap<String, RefBlob>,
    ref_order: Vec<String>,
    referenced_paths: HashSet<String>,
    indexes: Vec<Json>,
    images: Vec<Json>,
    json_bytes: u64,
    descriptors: u64,
    config_bytes: u64,
    text_bytes: u64,
    truncated: bool,
    json_skipped: bool,
    configs: HashMap<String, Option<(Json, u64)>>,
    declarations: HashMap<String, (Declared, HashSet<String>)>,
    pending: HashMap<String, Vec<String>>,
    visited: HashSet<String>,
    queued: HashSet<String>,
    index_queue: VecDeque<(String, String, u64)>,
    manifest_queue: VecDeque<(String, String, u64)>,
    draining: bool,
    layout_partial: Option<Json>,
    hashed: HashMap<String, HashState>,
    blobs_hashed: u64,
}

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "inspect_oci_image_layout" => inspect(args),
        other => Err(format!("{other} is not provided by the OCI image layout reader")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

fn inspect(args: &Json) -> Result<Json, String> {
    let raw_path = required_text(args, "path")?;
    let limits = Limits {
        json: budget(args, "max_json_bytes", JSON_DEFAULT, JSON_MIN, JSON_MAX)?,
        blob: budget(args, "max_blob_bytes", BLOB_DEFAULT, BLOB_MIN, BLOB_MAX)?,
        entries: budget(args, "max_entries", ENTRIES_DEFAULT, ENTRIES_MIN, ENTRIES_MAX)?,
        descriptors: budget(args, "max_descriptors", DESCRIPTORS_DEFAULT, DESCRIPTORS_MIN, DESCRIPTORS_MAX)?,
        config: budget(args, "max_config_bytes", CONFIG_DEFAULT, CONFIG_MIN, CONFIG_MAX)?,
        text: budget(args, "max_descriptor_bytes", TEXT_DEFAULT, TEXT_MIN, TEXT_MAX)?,
        depth: budget(args, "max_index_depth", DEPTH_DEFAULT, DEPTH_MIN, DEPTH_MAX)?,
        include_env: flag(args, "include_env_values")?,
    };
    let resolved = resolve_path(&raw_path)?;
    let artifact_path = if absolute_local(&raw_path) { raw_path.clone() } else { resolved.to_string_lossy().into_owned() };
    let report = inventory(&resolved, &artifact_path, &limits)?;
    Ok(evidence(&artifact_path, &caller_parameters(args), report))
}

fn inventory(root: &Path, artifact_path: &str, limits: &Limits) -> Result<Json, String> {
    let meta = fs::symlink_metadata(root).map_err(|_| input_error(&format!("No directory can be read at the selected path: {artifact_path}."), None))?;
    if meta.file_type().is_symlink() {
        return Err(input_error("Selected path is a symlink and was not followed. Select the OCI image-layout directory itself.", None));
    }
    if !meta.is_dir() {
        return Err(input_error(&format!("No directory can be read at the selected path: {artifact_path}."), None));
    }
    let mut walk = Walk {
        root: root.to_path_buf(), artifact_path: artifact_path.to_string(),
        limits: Limits { ..*limits },
        entries: HashMap::new(), entry_order: Vec::new(), findings: Vec::new(), once: HashSet::new(),
        referenced: HashMap::new(), ref_order: Vec::new(), referenced_paths: HashSet::new(),
        indexes: Vec::new(), images: Vec::new(), json_bytes: 0, descriptors: 0, config_bytes: 0, text_bytes: 0,
        truncated: false, json_skipped: false, configs: HashMap::new(), declarations: HashMap::new(), pending: HashMap::new(),
        visited: HashSet::new(), queued: HashSet::new(), index_queue: VecDeque::new(), manifest_queue: VecDeque::new(),
        draining: false, layout_partial: None, hashed: HashMap::new(), blobs_hashed: 0,
    };
    walk.list_tree("")?;
    walk.finish_layout()
}

impl Walk {
    fn list_tree(&mut self, rel: &str) -> Result<(), String> {
        let dir = if rel.is_empty() { self.root.clone() } else { self.root.join(rel_os(rel)) };
        let mut names = Vec::new();
        let read = fs::read_dir(&dir).map_err(|error| input_error(&format!("Selected directory could not be read: {error}"), self.layout_partial.clone()))?;
        for item in read {
            let item = item.map_err(|error| input_error(&format!("Selected directory could not be read: {error}"), self.layout_partial.clone()))?;
            names.push(item.file_name());
        }
        names.sort();
        for name in names {
            let text = name.to_string_lossy();
            if text.contains('/') || text.contains('\\') || text == "." || text == ".." { continue; }
            if self.entries.len() as u64 >= self.limits.entries {
                return Err(self.budget_error("max_entries", &format!("OCI image layout exceeds the {}-entry budget.", self.limits.entries), self.entries.len() as u64 + 1, "count", ENTRIES_MIN, ENTRIES_MAX, ENTRIES_DEFAULT));
            }
            let child = if rel.is_empty() { text.into_owned() } else { format!("{rel}/{text}") };
            let full = self.root.join(rel_os(&child));
            let Ok(meta) = fs::symlink_metadata(&full) else { continue };
            let kind = if meta.file_type().is_symlink() { Kind::Symlink } else if meta.is_dir() { Kind::Dir } else if meta.is_file() { Kind::File } else { Kind::Other };
            self.entry_order.push(child.clone());
            self.entries.insert(child.clone(), Entry { rel: child.clone(), kind, size: meta.len() });
            if kind == Kind::Dir && (child == "blobs" || child.starts_with("blobs/")) { self.list_tree(&child)?; }
        }
        Ok(())
    }

    fn finish_layout(&mut self) -> Result<Json, String> {
        let Some(layout) = self.entries.get("oci-layout").cloned() else {
            return Err(input_error("Selected directory has no oci-layout file.", None));
        };
        if layout.kind == Kind::Symlink { return Err(input_error("oci-layout is a symlink and was not followed.", None)); }
        if layout.kind != Kind::File { return Err(input_error("oci-layout is not a regular file.", None)); }
        let layout_bytes = self.read_capped(&layout, "oci-layout")?;
        let layout_sha = sha256_bytes(&layout_bytes);
        self.layout_partial = Some(snapshot_partial(&layout_sha, layout_bytes.len() as u64));
        let layout_doc = decode_document(&layout_bytes, &layout_sha, "oci-layout").map_err(|message| input_error(&message, self.layout_partial.clone()))?;
        self.json_bytes = layout_doc.bytes;
        let version = match &layout_doc.value { Obj(_) => nonempty(layout_doc.value.get("imageLayoutVersion").ok()), _ => None };
        let Some(version) = version else { return Err(input_error("oci-layout is missing imageLayoutVersion.", self.layout_partial.clone())); };
        let Some(index_entry) = self.entries.get("index.json").cloned() else {
            return Err(input_error("Selected directory has no index.json file.", self.layout_partial.clone()));
        };
        if index_entry.kind == Kind::Symlink { return Err(input_error("index.json is a symlink and was not followed.", self.layout_partial.clone())); }
        if index_entry.kind != Kind::File { return Err(input_error("index.json is not a regular file.", self.layout_partial.clone())); }
        let index_bytes = self.read_capped(&index_entry, "index.json")?;
        let index_sha = sha256_bytes(&index_bytes);
        let index_doc = decode_document(&index_bytes, &index_sha, "index.json").map_err(|message| input_error(&message, self.layout_partial.clone()))?;
        self.json_bytes = self.json_bytes.saturating_add(index_doc.bytes);
        if !matches!(index_doc.value, Obj(_)) { return Err(input_error("index.json root is not a JSON object.", self.layout_partial.clone())); }
        if !matches!(index_doc.value.get("manifests").ok(), Some(Arr(_))) {
            return Err(input_error("index.json manifests is not an array.", self.layout_partial.clone()));
        }
        let top = nonempty(index_doc.value.get("mediaType").ok()).or_else(|| nonempty(index_doc.value.get("media_type").ok())).unwrap_or_else(|| OCI_INDEX.to_string());
        let root_digest = format!("sha256:{index_sha}");
        self.walk_index(&root_digest, &top, &index_doc.value, 0, ROOT_INDEX)?;
        while let Some((digest, media, depth)) = self.index_queue.pop_front() {
            match self.read_referenced_json(&digest, &format!("index {digest}"))? {
                None => self.truncated = true,
                Some(doc) => self.walk_index(&digest, &media, &doc.value, depth, &traversal_key(&digest))?,
            }
        }
        self.report(&version, &layout_sha, &index_sha)
    }

    fn walk_index(&mut self, digest: &str, media: &str, document: &Json, depth: u64, identity: &str) -> Result<(), String> {
        if !self.visited.insert(identity.to_string()) { return Ok(()); }
        self.charge_descriptor()?;
        if depth > self.limits.depth {
            self.truncated = true;
            self.finding("nested_index_depth_exceeded", format!("Nested index {digest} exceeds max_index_depth {}.", self.limits.depth), Some(digest.to_string()), None);
            return Ok(());
        }
        let Obj(_) = document else {
            self.truncated = true;
            self.finding("malformed_blob_json", format!("Index {digest} root is not a JSON object."), Some(digest.to_string()), None);
            return Ok(());
        };
        let admitted = if identity != ROOT_INDEX || is_index(media) { media.to_string() } else { OCI_INDEX.to_string() };
        self.check_first("Index", identity, digest, &admitted, document)?;
        self.remember_subject("Index", digest, document.get("subject").ok(), depth)?;
        let schema_version = safe_int(document.get("schemaVersion").ok());
        if let Some(defect) = schema_version_defect(document.get("schemaVersion").ok()) {
            self.finding("malformed_blob_json", format!("Index {digest} {defect}; its entries are read as a version 2 index."), Some(digest.to_string()), None);
        }
        let mut manifests: Vec<Json> = Vec::new();
        match document.get("manifests").ok() {
            Some(Arr(items)) => manifests = items.clone(),
            _ => {
                self.truncated = true;
                self.finding("malformed_blob_json", format!("Index {digest} manifests is not an array; its entries are not modeled."), Some(digest.to_string()), None);
            }
        }
        let mut index_entries = Vec::new();
        for (position, item) in manifests.iter().enumerate() {
            self.charge_descriptor()?;
            let Some(parsed) = self.descriptor_of(item, true)? else {
                self.truncated = true;
                self.charge_rejected(item)?;
                self.finding("malformed_blob_json", format!("Index {digest} manifests[{position}] {}; the entry is not modeled.", descriptor_defect(item)), Some(digest.to_string()), None);
                continue;
            };
            self.charge_descriptor_text(&parsed)?;
            self.report_descriptor_defects(&format!("Index {digest} manifests[{position}]"), item, digest, &parsed);
            self.remember(&parsed.digest, &parsed.media_type, parsed.size);
            if !is_known(&parsed.media_type) {
                self.truncated = true;
                self.finding("unknown_media_type", format!("Descriptor media type {} is unknown.", quote(&parsed.media_type)), Some(parsed.digest.clone()), None);
            }
            if parse_digest(&parsed.digest).is_none() {
                self.finding("unsupported_digest_algorithm", format!("Digest {} uses an unsupported algorithm.", parsed.digest), Some(parsed.digest.clone()), None);
            }
            index_entries.push(parsed);
        }
        let entries_json = index_entries.iter().map(descriptor_json).collect();
        self.indexes.push(obj(vec![
            ("digest", s(digest)),
            ("media_type", s(media)),
            ("schema_version", schema_version.map(ni).unwrap_or(Null)),
            ("depth", n(depth)),
            ("entries", Arr(entries_json)),
        ]));
        for descriptor in &index_entries {
            if is_index(&descriptor.media_type) {
                self.enqueue_index(&descriptor.digest, &descriptor.media_type, depth + 1)?;
            } else if is_manifest(&descriptor.media_type) {
                self.walk_manifest(&descriptor.digest, &descriptor.media_type, depth)?;
            }
        }
        Ok(())
    }

    fn enqueue_index(&mut self, digest: &str, media: &str, depth: u64) -> Result<(), String> {
        let key = traversal_key(digest);
        if self.queued.contains(&key) {
            self.admit_again("Index", &key, digest, media)?;
            return Ok(());
        }
        if depth > self.limits.depth {
            self.truncated = true;
            self.finding("nested_index_depth_exceeded", format!("Nested index {digest} exceeds max_index_depth {}.", self.limits.depth), Some(digest.to_string()), None);
            return Ok(());
        }
        self.queued.insert(key);
        self.index_queue.push_back((digest.to_string(), media.to_string(), depth));
        Ok(())
    }

    fn walk_manifest(&mut self, digest: &str, media: &str, depth: u64) -> Result<(), String> {
        self.manifest_queue.push_back((digest.to_string(), media.to_string(), depth));
        if self.draining { return Ok(()); }
        self.draining = true;
        let mut cursor = 0usize;
        while cursor < self.manifest_queue.len() {
            let (digest, media, depth) = self.manifest_queue[cursor].clone();
            cursor += 1;
            self.walk_one_manifest(&digest, &media, depth)?;
        }
        self.manifest_queue.clear();
        self.draining = false;
        Ok(())
    }

    fn walk_one_manifest(&mut self, digest: &str, media: &str, depth: u64) -> Result<(), String> {
        let identity = format!("manifest:{}", traversal_key(digest));
        if self.visited.contains(&identity) {
            self.admit_again("Manifest", &identity, digest, media)?;
            return Ok(());
        }
        self.visited.insert(identity.clone());
        self.charge_descriptor()?;
        let Some(doc) = self.read_referenced_json(digest, &format!("manifest {digest}"))? else {
            self.truncated = true;
            return Ok(());
        };
        let Obj(_) = &doc.value else {
            self.truncated = true;
            self.finding("malformed_blob_json", format!("Manifest {digest} root is not a JSON object."), Some(digest.to_string()), None);
            return Ok(());
        };
        self.check_first("Manifest", &identity, digest, media, &doc.value)?;
        self.remember_subject("Manifest", digest, doc.value.get("subject").ok(), depth)?;
        if let Some(defect) = schema_version_defect(doc.value.get("schemaVersion").ok()) {
            self.finding("malformed_blob_json", format!("Manifest {digest} {defect}; its config and layers are read as a version 2 manifest."), Some(digest.to_string()), None);
        }
        let parsed_config = self.descriptor_of(doc.value.get("config").unwrap_or(&Null), false)?;
        if parsed_config.is_none() {
            self.truncated = true;
            if doc.value.get("config").is_err() {
                self.finding("malformed_blob_json", format!("Manifest {digest} lacks a config descriptor; the config is not modeled."), Some(digest.to_string()), None);
            } else if let Ok(config) = doc.value.get("config") {
                self.charge_rejected(config)?;
                self.finding("malformed_blob_json", format!("Manifest {digest} config {}; the config is not modeled.", descriptor_defect(config)), Some(digest.to_string()), None);
            }
        }
        let mut layer_items: Vec<Json> = Vec::new();
        match doc.value.get("layers").ok() {
            Some(Arr(items)) => layer_items = items.clone(),
            _ => {
                self.truncated = true;
                self.finding("malformed_blob_json", format!("Manifest {digest} layers is not an array; its layers are not modeled."), Some(digest.to_string()), None);
            }
        }
        let mut layers = Vec::new();
        for (position, item) in layer_items.iter().enumerate() {
            self.charge_descriptor()?;
            let Some(parsed) = self.descriptor_of(item, false)? else {
                self.truncated = true;
                self.charge_rejected(item)?;
                self.finding("malformed_blob_json", format!("Manifest {digest} layers[{position}] {}; the layer is not modeled.", descriptor_defect(item)), Some(digest.to_string()), None);
                continue;
            };
            self.charge_accepted(&parsed.digest, &parsed.media_type)?;
            self.report_descriptor_defects(&format!("Manifest {digest} layers[{position}]"), item, digest, &parsed);
            self.remember(&parsed.digest, &parsed.media_type, parsed.size);
            if !is_known(&parsed.media_type) {
                self.finding("unknown_media_type", format!("Layer media type {} is unknown.", quote(&parsed.media_type)), Some(parsed.digest.clone()), None);
            }
            let path = blob_path_for(&parsed.digest);
            let present = path.as_ref().and_then(|path| self.lookup(path)).is_some_and(|entry| entry.kind == Kind::File);
            layers.push(obj(vec![
                ("media_type", s(&parsed.media_type)),
                ("digest", s(&parsed.digest)),
                ("size", parsed.size.map(ni).unwrap_or(Null)),
                ("present", Bool(present)),
            ]));
        }
        let mut facts = empty_facts();
        let config_digest = if let Some(parsed) = parsed_config {
            self.charge_accepted(&parsed.digest, &parsed.media_type)?;
            if let Ok(raw) = doc.value.get("config") {
                self.report_descriptor_defects(&format!("Manifest {digest} config"), raw, digest, &parsed);
            }
            self.remember(&parsed.digest, &parsed.media_type, parsed.size);
            if !is_config(&parsed.media_type) && !is_known(&parsed.media_type) {
                self.finding("unknown_media_type", format!("Config media type {} is unknown.", quote(&parsed.media_type)), Some(parsed.digest.clone()), None);
            }
            if is_config(&parsed.media_type) {
                let key = traversal_key(&parsed.digest);
                if !self.configs.contains_key(&key) {
                    let loaded = self.load_config(&parsed.digest)?;
                    self.configs.insert(key.clone(), loaded);
                }
                if let Some(Some((body, bytes))) = self.configs.get(&key).cloned() {
                    self.charge_config(bytes)?;
                    facts = body;
                }
            }
            Some(parsed.digest)
        } else { None };
        let mut image = vec![
            ("digest", s(digest)),
            ("media_type", s(media)),
            ("config_digest", config_digest.map(|item| s(&item)).unwrap_or(Null)),
        ];
        append_facts(&mut image, &facts);
        image.push(("layers", Arr(layers)));
        self.images.push(obj(image));
        Ok(())
    }

    fn load_config(&mut self, digest: &str) -> Result<Option<(Json, u64)>, String> {
        let Some(doc) = self.read_referenced_json(digest, &format!("config {digest}"))? else { return Ok(None); };
        if !matches!(doc.value, Obj(_)) {
            self.finding("malformed_blob_json", format!("Config {digest} root is not a JSON object; its facts are not modeled."), Some(digest.to_string()), None);
            let facts = empty_facts();
            return Ok(Some((facts.clone(), facts.string().len() as u64)));
        }
        let (facts, defects) = parse_config(&doc.value, self.limits.include_env);
        for defect in defects {
            self.finding("malformed_blob_json", format!("Config {digest} {defect}."), Some(digest.to_string()), None);
        }
        let bytes = facts.string().len() as u64;
        Ok(Some((facts, bytes)))
    }

    fn remember_subject(&mut self, owner: &str, owner_digest: &str, value: Option<&Json>, owner_depth: u64) -> Result<(), String> {
        let Some(value) = value else { return Ok(()); };
        self.charge_descriptor()?;
        let Some(parsed) = self.descriptor_of(value, false)? else {
            self.truncated = true;
            self.charge_rejected(value)?;
            self.finding("malformed_blob_json", format!("{owner} {owner_digest} subject {}; the subject is not modeled.", descriptor_defect(value)), Some(owner_digest.to_string()), None);
            return Ok(());
        };
        self.charge_accepted(&parsed.digest, &parsed.media_type)?;
        self.report_descriptor_defects(&format!("{owner} {owner_digest} subject"), value, owner_digest, &parsed);
        let path = blob_path_for(&parsed.digest);
        let Some(path) = path else {
            self.truncated = true;
            self.finding("malformed_blob_json", format!("{owner} {owner_digest} subject digest {} is not a valid OCI digest; the subject is not modeled.", quote(&parsed.digest)), Some(owner_digest.to_string()), None);
            return Ok(());
        };
        let lookup = self.lookup(&path);
        if lookup.is_some_and(|entry| entry.kind == Kind::Symlink) && self.ancestor_symlink(&path).is_some() {
            self.truncated = true;
            return Ok(());
        }
        if self.lookup(&path).is_none() && self.ancestor_symlink(&path).is_some() {
            self.truncated = true;
            return Ok(());
        }
        if self.lookup(&path).is_none() { return Ok(()); }
        self.remember(&parsed.digest, &parsed.media_type, parsed.size);
        if !is_known(&parsed.media_type) {
            self.truncated = true;
            self.finding("unknown_media_type", format!("{owner} {owner_digest} subject media type {} is unknown.", quote(&parsed.media_type)), Some(parsed.digest), None);
            return Ok(());
        }
        if parse_digest(&parsed.digest).is_none() {
            if is_index(&parsed.media_type) || is_manifest(&parsed.media_type) { self.truncated = true; }
            return Ok(());
        }
        if is_index(&parsed.media_type) { self.enqueue_index(&parsed.digest, &parsed.media_type, owner_depth + 1)?; }
        else if is_manifest(&parsed.media_type) { self.walk_manifest(&parsed.digest, &parsed.media_type, owner_depth)?; }
        Ok(())
    }

    fn read_referenced_json(&mut self, digest: &str, label: &str) -> Result<Option<Doc>, String> {
        let Some(parsed) = parse_digest(digest) else {
            self.finding("unsupported_digest_algorithm", format!("Digest {digest} uses an unsupported algorithm."), Some(digest.to_string()), None);
            self.json_skipped = true;
            return Ok(None);
        };
        let path = format!("blobs/{}/{}", alg_name(parsed.algorithm), parsed.hex);
        if let Some(via) = self.ancestor_symlink(&path) {
            self.finding("symlink_blob", format!("Blob {digest} is under symlinked directory {via}, which was not followed."), Some(digest.to_string()), Some(path));
            self.json_skipped = true;
            return Ok(None);
        }
        let Some(entry) = self.lookup(&path) else {
            self.finding("missing_blob", format!("Referenced blob {digest} is missing."), Some(digest.to_string()), Some(path));
            self.json_skipped = true;
            return Ok(None);
        };
        if entry.kind == Kind::Symlink {
            self.finding("symlink_blob", format!("Referenced blob {digest} is a symlink and was not followed."), Some(digest.to_string()), Some(path));
            self.json_skipped = true;
            return Ok(None);
        }
        if entry.kind != Kind::File {
            self.finding("missing_blob", format!("Referenced blob {digest} is not a regular file."), Some(digest.to_string()), Some(path));
            self.json_skipped = true;
            return Ok(None);
        }
        let bytes = self.read_capped(&entry, label)?;
        let sha = sha256_bytes(&bytes);
        self.json_bytes = self.json_bytes.saturating_add(bytes.len() as u64);
        match decode_document(&bytes, &sha, label) {
            Ok(doc) => Ok(Some(doc)),
            Err(message) => {
                self.finding("malformed_blob_json", message, Some(digest.to_string()), Some(path));
                self.json_skipped = true;
                Ok(None)
            }
        }
    }

    fn report(&mut self, version: &str, layout_sha: &str, index_sha: &str) -> Result<Json, String> {
        let mut blobs = Vec::new();
        let order = self.ref_order.clone();
        for digest in order {
            let Some(reference) = self.referenced.get(&digest).map(|item| RefBlob { media_type: item.media_type.clone(), declared_size: item.declared_size, declared_sizes: item.declared_sizes.clone() }) else { continue };
            self.push_referenced_blob(&digest, &reference, &mut blobs)?;
        }
        for rel in &self.entry_order.clone() {
            if rel == "blobs" || !rel.starts_with("blobs/") { continue; }
            let parts: Vec<&str> = rel.split('/').collect();
            if parts.len() != 3 { continue; }
            let Some(entry) = self.entries.get(rel).cloned() else { continue };
            if entry.kind == Kind::Dir { continue; }
            let digest = format!("{}:{}", parts[1], parts[2]);
            if self.referenced.contains_key(&digest) || self.referenced_paths.contains(rel) { continue; }
            if !self.truncated {
                self.finding("unreferenced_blob", format!("Blob {rel} is not referenced by the index, manifests, or configs."), Some(digest.clone()), Some(rel.clone()));
            }
            let kind = match entry.kind { Kind::Symlink => "symlink", Kind::File => "file", _ => "other" };
            blobs.push(blob_json(&digest, rel, None, Some(entry.size), if self.truncated { None } else { Some(false) }, kind, entry.kind == Kind::File, false, None, None, if entry.kind == Kind::File { Some(entry.size) } else { None }));
        }
        for rel in &self.entry_order.clone() {
            let Some(entry) = self.entries.get(rel) else { continue };
            if entry.kind != Kind::Symlink { continue; }
            if rel == "blobs" || (rel.starts_with("blobs/") && rel.split('/').count() == 2) {
                self.finding("symlink_blob", format!("Blob directory {rel} is a symlink and was not followed; blobs under it are not inventoried."), None, Some(rel.clone()));
            }
        }
        let mut limitations = vec![s(LIMIT_DIRECTORY), s(LIMIT_LAYERS)];
        if !self.limits.include_env { limitations.push(s(LIMIT_ENV)); }
        if self.truncated { limitations.push(s(LIMIT_GRAPH)); }
        let partial = self.json_skipped || self.truncated || self.findings.iter().any(|finding| matches!(finding.kind, "missing_blob" | "symlink_blob" | "unsupported_digest_algorithm" | "nested_index_depth_exceeded" | "blob_oversize" | "malformed_blob_json"));
        let snapshot_body = obj(vec![("layout_version", s(version)), ("oci_layout_digest", s(layout_sha)), ("index_digest", s(index_sha))]);
        let snapshot = sha256_bytes(crate::evidence_bundle::canonical_json(&snapshot_body).as_bytes());
        Ok(obj(vec![
            ("artifact", obj(vec![
                ("path", s(&self.artifact_path)),
                ("format", s("directory")),
                ("snapshot_sha256", s(&snapshot)),
                ("layout_version", s(version)),
                ("oci_layout_digest", s(layout_sha)),
                ("index_digest", s(index_sha)),
            ])),
            ("indexes", Arr(self.indexes.clone())),
            ("images", Arr(self.images.clone())),
            ("blobs", Arr(blobs)),
            ("findings", Arr(self.findings.iter().map(finding_json).collect())),
            ("coverage", obj(vec![
                ("status", s(if partial { "partial" } else { "complete" })),
                ("entries_examined", n(self.entries.len() as u64)),
                ("blobs_hashed", n(self.blobs_hashed)),
                ("json_bytes_read", n(self.json_bytes)),
            ])),
            ("limitations", Arr(limitations)),
        ]))
    }

    fn push_referenced_blob(&mut self, digest: &str, reference: &RefBlob, blobs: &mut Vec<Json>) -> Result<(), String> {
        let parsed = parse_digest(digest);
        let path = blob_path_for(digest);
        if parsed.is_none() {
            self.finding_once("unsupported_digest_algorithm", format!("Digest {digest} uses an unsupported algorithm."), digest, None);
        }
        let Some(path) = path else {
            blobs.push(blob_json(digest, digest, reference.media_type.clone(), reference.declared_size.map(|size| size as u64), Some(true), "missing", false, false, None, None, None));
            return Ok(());
        };
        self.referenced_paths.insert(path.clone());
        if let Some(via) = self.ancestor_symlink(&path) {
            self.finding_once("symlink_blob", format!("Blob {digest} is under symlinked directory {via}, which was not followed."), digest, Some(&path));
            blobs.push(blob_json(digest, &path, reference.media_type.clone(), reference.declared_size.map(|size| size as u64), Some(true), "symlink", false, false, None, None, None));
            return Ok(());
        }
        let Some(entry) = self.lookup(&path).cloned() else {
            self.finding_once("missing_blob", format!("Referenced blob {digest} is missing."), digest, Some(&path));
            blobs.push(blob_json(digest, &path, reference.media_type.clone(), reference.declared_size.map(|size| size as u64), Some(true), "missing", false, false, None, None, None));
            return Ok(());
        };
        if entry.kind == Kind::Symlink {
            self.finding_once("symlink_blob", format!("Blob {digest} is a symlink and was not followed."), digest, Some(&path));
            blobs.push(blob_json(digest, &path, reference.media_type.clone(), reference.declared_size.map(|size| size as u64), Some(true), "symlink", false, false, None, None, None));
            return Ok(());
        }
        if entry.kind != Kind::File {
            self.finding_once("missing_blob", format!("Referenced blob {digest} is not a regular file."), digest, Some(&path));
            blobs.push(blob_json(digest, &path, reference.media_type.clone(), reference.declared_size.map(|size| size as u64), Some(true), "other", false, false, None, None, None));
            return Ok(());
        }
        for declared in &reference.declared_sizes {
            if *declared as u64 != entry.size {
                self.finding("size_mismatch", format!("Blob {digest} declared size {declared} disagrees with file size {}.", entry.size), Some(digest.to_string()), Some(path.clone()));
            }
        }
        let Some(parsed) = parsed else {
            blobs.push(blob_json(digest, &path, reference.media_type.clone(), reference.declared_size.map(|size| size as u64), Some(true), "file", true, false, None, None, Some(entry.size)));
            return Ok(());
        };
        if entry.size > self.limits.blob {
            self.finding("blob_oversize", format!("Blob {digest} exceeds the {}-byte hash budget.", self.limits.blob), Some(digest.to_string()), Some(path.clone()));
            blobs.push(blob_json(digest, &path, reference.media_type.clone(), reference.declared_size.map(|size| size as u64), Some(true), "file", true, false, None, None, Some(entry.size)));
            return Ok(());
        }
        let state = if let Some(state) = self.hashed.get(&path) {
            match state { HashState::Done(done) => HashState::Done(Hashed { sha256: done.sha256.clone(), sha512: done.sha512.clone(), bytes: done.bytes }), HashState::Oversize { maximum, observed } => HashState::Oversize { maximum: *maximum, observed: *observed } }
        } else {
            let computed = hash_file(&self.root.join(rel_os(&path)), self.limits.blob, parsed.algorithm)?;
            if matches!(computed, HashState::Done(_)) { self.blobs_hashed += 1; }
            self.hashed.insert(path.clone(), match &computed { HashState::Done(done) => HashState::Done(Hashed { sha256: done.sha256.clone(), sha512: done.sha512.clone(), bytes: done.bytes }), HashState::Oversize { maximum, observed } => HashState::Oversize { maximum: *maximum, observed: *observed } });
            computed
        };
        match state {
            HashState::Oversize { maximum, observed: _ } => {
                self.finding("blob_oversize", format!("Blob {digest} exceeds the {maximum}-byte hash budget."), Some(digest.to_string()), Some(path.clone()));
                blobs.push(blob_json(digest, &path, reference.media_type.clone(), reference.declared_size.map(|size| size as u64), Some(true), "file", true, false, None, None, Some(entry.size)));
            }
            HashState::Done(done) => {
                let expected = match parsed.algorithm { Alg::Sha512 => done.sha512.as_deref().unwrap_or(""), Alg::Sha256 => done.sha256.as_str() };
                if expected != parsed.hex {
                    self.finding("digest_mismatch", format!("Blob {digest} content does not match its digest."), Some(digest.to_string()), Some(path.clone()));
                }
                for declared in &reference.declared_sizes {
                    if done.bytes != *declared as u64 {
                        self.finding("size_mismatch", format!("Blob {digest} hashed {} bytes; descriptor size is {declared}.", done.bytes), Some(digest.to_string()), Some(path.clone()));
                    }
                }
                blobs.push(blob_json(digest, &path, reference.media_type.clone(), reference.declared_size.map(|size| size as u64), Some(true), "file", true, true, Some(done.sha256), done.sha512, Some(done.bytes)));
            }
        }
        Ok(())
    }

    fn lookup(&self, rel: &str) -> Option<&Entry> { self.entries.get(rel) }
    fn ancestor_symlink(&self, rel: &str) -> Option<String> {
        let parts: Vec<&str> = rel.split('/').collect();
        for depth in 1..parts.len() {
            let ancestor = parts[..depth].join("/");
            if self.entries.get(&ancestor).is_some_and(|entry| entry.kind == Kind::Symlink) { return Some(ancestor); }
        }
        None
    }
    fn remember(&mut self, digest: &str, media: &str, size: Option<i64>) {
        if let Some(existing) = self.referenced.get_mut(digest) {
            if existing.media_type.is_none() { existing.media_type = Some(media.to_string()); }
            if let Some(size) = size {
                if !existing.declared_sizes.contains(&size) {
                    if existing.declared_size.is_none() { existing.declared_size = Some(size); }
                    existing.declared_sizes.push(size);
                }
            }
            return;
        }
        self.ref_order.push(digest.to_string());
        self.referenced.insert(digest.to_string(), RefBlob {
            media_type: Some(media.to_string()),
            declared_size: size,
            declared_sizes: size.map(|size| vec![size]).unwrap_or_default(),
        });
    }
    fn charge_descriptor(&mut self) -> Result<(), String> {
        self.descriptors += 1;
        if self.descriptors > self.limits.descriptors {
            return Err(self.budget_error("max_descriptors", &format!("OCI image layout exceeds the {}-descriptor budget.", self.limits.descriptors), self.descriptors, "count", DESCRIPTORS_MIN, DESCRIPTORS_MAX, DESCRIPTORS_DEFAULT));
        }
        Ok(())
    }
    fn spend_text(&mut self, bytes: u64) -> Result<(), String> {
        self.text_bytes = self.text_bytes.saturating_add(bytes);
        if self.text_bytes > self.limits.text {
            return Err(self.budget_error("max_descriptor_bytes", &format!("OCI image layout retained descriptor text exceeds the {}-byte budget.", self.limits.text), self.text_bytes, "bytes", TEXT_MIN, TEXT_MAX, TEXT_DEFAULT));
        }
        Ok(())
    }
    fn charge_config(&mut self, bytes: u64) -> Result<(), String> {
        self.config_bytes = self.config_bytes.saturating_add(bytes);
        if self.config_bytes > self.limits.config {
            return Err(self.budget_error("max_config_bytes", &format!("OCI image layout config facts exceed the {}-byte budget.", self.limits.config), self.config_bytes, "bytes", CONFIG_MIN, CONFIG_MAX, CONFIG_DEFAULT));
        }
        Ok(())
    }
    fn charge_accepted(&mut self, digest: &str, media: &str) -> Result<(), String> {
        self.spend_text(digest.len() as u64 + media.len() as u64)
    }
    fn charge_rejected(&mut self, value: &Json) -> Result<(), String> {
        if let Some(digest) = nonempty(value.get("digest").ok()) { self.spend_text(digest.len() as u64)?; }
        Ok(())
    }
    fn charge_descriptor_text(&mut self, descriptor: &Desc) -> Result<(), String> {
        let mut bytes = descriptor.digest.len() as u64 + descriptor.media_type.len() as u64;
        if let Some(platform) = &descriptor.platform {
            for text in [&platform.os, &platform.architecture, &platform.variant, &platform.os_version] {
                if let Some(text) = text { bytes += text.len() as u64; }
            }
        }
        self.spend_text(bytes)
    }
    fn descriptor_of(&mut self, value: &Json, retain_annotations: bool) -> Result<Option<Desc>, String> {
        let Obj(fields) = value else { return Ok(None); };
        let media = nonempty(fields.get("mediaType")).or_else(|| nonempty(fields.get("media_type")));
        let digest = nonempty(fields.get("digest"));
        let (Some(media), Some(digest)) = (media, digest) else { return Ok(None); };
        let (size, size_defect) = descriptor_size(fields.get("size"));
        let platform = platform_of(fields.get("platform"));
        let (annotations, dropped, annotation_charge) = annotations_of(fields.get("annotations"), retain_annotations);
        if retain_annotations { self.spend_text(annotation_charge)?; }
        let metadata_defects = metadata_defects(value, dropped);
        Ok(Some(Desc { media_type: media, digest, size, platform, annotations, dropped, size_defect, metadata_defects }))
    }
    fn report_descriptor_defects(&mut self, where_: &str, value: &Json, owner: &str, parsed: &Desc) {
        if let Some(defect) = &parsed.size_defect {
            self.finding("malformed_blob_json", format!("{where_} {defect}; its declared size is not checked."), Some(owner.to_string()), None);
        }
        for defect in &parsed.metadata_defects {
            self.finding("malformed_blob_json", format!("{where_} {defect}."), Some(owner.to_string()), None);
        }
        let _ = value;
    }
    fn check_first(&mut self, owner: &str, identity: &str, digest: &str, admitted: &str, document: &Json) -> Result<(), String> {
        let declared = declared_of(document);
        self.check_declared(owner, digest, admitted, &declared)?;
        let checked = HashSet::from([admitted.to_string()]);
        self.declarations.insert(identity.to_string(), (declared, checked));
        let pending = self.pending.remove(identity).unwrap_or_default();
        for media in pending { self.admit_again(owner, identity, digest, &media)?; }
        Ok(())
    }
    fn admit_again(&mut self, owner: &str, identity: &str, digest: &str, admitted: &str) -> Result<(), String> {
        let Some((declared, checked)) = self.declarations.get_mut(identity) else {
            self.pending.entry(identity.to_string()).or_default().push(admitted.to_string());
            return Ok(());
        };
        if !checked.insert(admitted.to_string()) { return Ok(()); }
        let declared = declared.clone();
        self.check_declared(owner, digest, admitted, &declared)
    }
    fn check_declared(&mut self, owner: &str, digest: &str, admitted: &str, declared: &Declared) -> Result<(), String> {
        match declared {
            Declared::Absent => Ok(()),
            Declared::NotString => {
                self.finding("malformed_blob_json", format!("{owner} {digest} mediaType is not a string; the descriptor media type {} is kept.", quote(admitted)), Some(digest.to_string()), None);
                Ok(())
            }
            Declared::Text(text) if text == admitted => Ok(()),
            Declared::Text(text) => {
                let same = (is_index(text) && is_index(admitted)) || (is_manifest(text) && is_manifest(admitted));
                if !same { self.truncated = true; }
                if !is_known(text) {
                    let quoted = quote(text);
                    self.spend_text(quoted.len() as u64)?;
                    self.finding("unknown_media_type", format!("{owner} {digest} declares unknown media type {quoted}; it was referenced as {}.", quote(admitted)), Some(digest.to_string()), None);
                } else {
                    self.finding("malformed_blob_json", format!("{owner} {digest} declares media type {}, which conflicts with its descriptor media type {}.", quote(text), quote(admitted)), Some(digest.to_string()), None);
                }
                Ok(())
            }
        }
    }
    fn finding(&mut self, kind: &'static str, message: String, digest: Option<String>, path: Option<String>) {
        self.findings.push(Finding { kind, digest, path, message });
    }
    fn finding_once(&mut self, kind: &'static str, message: String, digest: &str, path: Option<&str>) {
        let key = format!("{kind}\u{0}{digest}");
        if !self.once.insert(key) { return; }
        if self.findings.iter().any(|finding| finding.kind == kind && finding.digest.as_deref() == Some(digest)) { return; }
        self.finding(kind, message, Some(digest.to_string()), path.map(str::to_string));
    }
    fn read_capped(&self, entry: &Entry, label: &str) -> Result<Vec<u8>, String> {
        if entry.size > self.limits.json {
            return Err(self.budget_error("max_json_bytes", &format!("{label} exceeds the {}-byte budget.", self.limits.json), entry.size, "bytes", JSON_MIN, JSON_MAX, JSON_DEFAULT));
        }
        let mut file = File::open(self.root.join(rel_os(&entry.rel))).map_err(|error| input_error(&format!("{label} could not be read: {error}"), self.layout_partial.clone()))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(|error| input_error(&format!("{label} could not be read: {error}"), self.layout_partial.clone()))?;
        if bytes.len() as u64 > self.limits.json {
            return Err(self.budget_error("max_json_bytes", &format!("{label} exceeds the {}-byte budget.", self.limits.json), bytes.len() as u64, "bytes", JSON_MIN, JSON_MAX, JSON_DEFAULT));
        }
        Ok(bytes)
    }
    fn budget_error(&self, parameter: &str, detail: &str, required: u64, unit: &str, minimum: u64, maximum: u64, default_value: u64) -> String {
        let message = format!("Selected artifact {}: {detail}", self.artifact_path);
        let resource = if parameter == "max_entries" || parameter == "max_descriptors" { "capacity" } else { "memory" };
        obj(vec![("error", obj(vec![
            ("code", s("resource_constraint")),
            ("category", s("resource_constraint")),
            ("message", s(&message)),
            ("retryable", Bool(false)),
            ("remediation", obj(vec![("action", s(&format!("Raise {parameter} up to its maximum of {maximum} {unit} and retry. The allowance that stopped this call is {maximum} {unit}.")))])),
            ("details", obj(vec![
                ("operation", s(OPERATION)),
                ("resource", s(resource)),
                ("reason", s(&message)),
                ("limit", obj(vec![
                    ("control_kind", s("parameter")),
                    ("parameter", s(parameter)),
                    ("effective_value", n(match parameter {
                        "max_json_bytes" => self.limits.json,
                        "max_blob_bytes" => self.limits.blob,
                        "max_entries" => self.limits.entries,
                        "max_descriptors" => self.limits.descriptors,
                        "max_config_bytes" => self.limits.config,
                        "max_descriptor_bytes" => self.limits.text,
                        _ => self.limits.depth,
                    })),
                    ("unit", s(unit)),
                    ("minimum", n(minimum)),
                    ("maximum", n(maximum)),
                    ("default_value", n(default_value)),
                    ("applies_at", s("next_call")),
                    ("required_value", n(required)),
                ])),
                ("partial_observation", self.layout_partial.clone().unwrap_or(Null)),
            ])),
        ]))]).string()
    }
}

fn hash_file(path: &Path, max: u64, algorithm: Alg) -> Result<HashState, String> {
    let meta = fs::symlink_metadata(path).map_err(|error| format!("{path:?} could not be read: {error}"))?;
    if meta.len() > max { return Ok(HashState::Oversize { maximum: max, observed: meta.len() }); }
    let mut file = File::open(path).map_err(|error| format!("{path:?} could not be read: {error}"))?;
    let mut sha256 = crate::application::incremental_digest::Digest::new();
    let mut sha512 = if algorithm == Alg::Sha512 { Some(Sha512::new()) } else { None };
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buf).map_err(|error| format!("{path:?} could not be read: {error}"))?;
        if read == 0 { break; }
        total = total.saturating_add(read as u64);
        if total > max { return Ok(HashState::Oversize { maximum: max, observed: total }); }
        sha256.update(&buf[..read]).map_err(|error| error)?;
        if let Some(hasher) = sha512.as_mut() { hasher.update(&buf[..read]); }
    }
    Ok(HashState::Done(Hashed { sha256: sha256.finish(), sha512: sha512.map(Sha512::finish), bytes: total }))
}

fn parse_config(value: &Json, include_env: bool) -> (Json, Vec<String>) {
    let mut defects = Vec::new();
    let config = subobject(value, "config", "config is not a JSON object; its runtime facts are not modeled", &mut defects);
    let rootfs = subobject(value, "rootfs", "rootfs is not a JSON object; its diff IDs are not modeled", &mut defects);
    let user = member(&config, &["User", "user"]);
    let env = member(&config, &["Env", "env"]);
    let entry = member(&config, &["Entrypoint", "entrypoint"]);
    let cmd = member(&config, &["Cmd", "cmd"]);
    let work = member(&config, &["WorkingDir", "workingDir"]);
    let ports = member(&config, &["ExposedPorts", "exposedPorts"]);
    let volumes = member(&config, &["Volumes", "volumes"]);
    let labels = member(&config, &["Labels", "labels"]);
    let stop = member(&config, &["StopSignal", "stopSignal"]);
    let facts = obj(vec![
        ("architecture", string_field(value.get("architecture").ok(), "architecture", &mut defects)),
        ("os", string_field(value.get("os").ok(), "os", &mut defects)),
        ("variant", string_field(value.get("variant").ok(), "variant", &mut defects)),
        ("created", string_field(value.get("created").ok(), "created", &mut defects)),
        ("author", string_field(value.get("author").ok(), "author", &mut defects)),
        ("user", string_field(user, "config.User", &mut defects)),
        ("env", env_bindings(env, include_env, &mut defects)),
        ("entrypoint", string_array_field(entry, "config.Entrypoint", &mut defects)),
        ("cmd", string_array_field(cmd, "config.Cmd", &mut defects)),
        ("working_dir", string_field(work, "config.WorkingDir", &mut defects)),
        ("exposed_ports", config_keys(ports, "config.ExposedPorts", &mut defects)),
        ("volumes", config_keys(volumes, "config.Volumes", &mut defects)),
        ("labels", labels_field(labels, &mut defects)),
        ("stop_signal", string_field(stop, "config.StopSignal", &mut defects)),
        ("rootfs_diff_ids", diff_ids(rootfs, &mut defects)),
        ("history", history_of(value.get("history").ok(), &mut defects)),
    ]);
    (facts, defects)
}

fn subobject<'a>(value: &'a Json, key: &str, defect: &str, defects: &mut Vec<String>) -> Option<&'a crate::JsonObject> {
    match value.get(key) {
        Err(_) => None,
        Ok(Obj(fields)) => Some(fields),
        Ok(_) => { defects.push(defect.to_string()); None }
    }
}
fn member<'a>(fields: &Option<&'a crate::JsonObject>, names: &[&str]) -> Option<&'a Json> {
    let fields = (*fields)?;
    names.iter().find_map(|name| fields.get(*name))
}
fn string_field(value: Option<&Json>, label: &str, defects: &mut Vec<String>) -> Json {
    match value {
        None | Some(Null) => Null,
        Some(Str(text)) => nonempty_owned(text).map(|text| s(&text)).unwrap_or(Null),
        Some(_) => { defects.push(format!("{label} is not a string; it is not modeled")); Null }
    }
}
fn string_array_field(value: Option<&Json>, label: &str, defects: &mut Vec<String>) -> Json {
    match value {
        None | Some(Null) => Null,
        Some(Arr(items)) if items.iter().all(|item| matches!(item, Str(_))) => Arr(items.iter().map(|item| s(item.text().unwrap_or(""))).collect()),
        Some(_) => { defects.push(format!("{label} is not an array of strings; it is not modeled")); Null }
    }
}
fn env_bindings(value: Option<&Json>, include_values: bool, defects: &mut Vec<String>) -> Json {
    let Some(value) = value else { return Arr(Vec::new()); };
    if matches!(value, Null) { return Arr(Vec::new()); }
    let Arr(items) = value else { defects.push("config.Env is not an array; it is not modeled".into()); return Arr(Vec::new()); };
    let mut bindings = Vec::new();
    let mut invalid = 0usize;
    let mut first = None;
    for (position, item) in items.iter().enumerate() {
        let Str(text) = item else { invalid += 1; first.get_or_insert(position); continue; };
        let separator = text.find('=');
        let name = separator.map(|at| &text[..at]).unwrap_or(text.as_str());
        if name.is_empty() { invalid += 1; first.get_or_insert(position); continue; }
        let env_value = if include_values { separator.map(|at| s(&text[at + 1..])) } else { None };
        bindings.push(obj(vec![("name", s(name)), ("value", env_value.unwrap_or(Null))]));
    }
    if invalid > 0 {
        let first = first.unwrap_or(0);
        defects.push(format!("config.Env has {invalid} member{} that {} not a named string, first at [{first}]; {} omitted", plural(invalid), if invalid == 1 { "is" } else { "are" }, if invalid == 1 { "it is" } else { "they are" }));
    }
    Arr(bindings)
}
fn config_keys(value: Option<&Json>, label: &str, defects: &mut Vec<String>) -> Json {
    let Some(value) = value else { return Arr(Vec::new()); };
    if matches!(value, Null) { return Arr(Vec::new()); }
    let Obj(fields) = value else { defects.push(format!("{label} is not a JSON object; it is not modeled")); return Arr(Vec::new()); };
    let mut named = Vec::new();
    let mut empty = false;
    let mut invalid = 0usize;
    let mut first = None;
    for (key, entry) in fields.ordered_pairs() {
        if key.is_empty() { empty = true; continue; }
        if !matches!(entry, Obj(_)) { invalid += 1; first.get_or_insert_with(|| key.to_string()); }
        named.push(s(key));
    }
    if empty { defects.push(format!("{label} has an empty key; it is omitted")); }
    if invalid > 0 {
        defects.push(format!("{label} has {invalid} member{} whose value is not a JSON object, first at {}; {} kept as declared", plural(invalid), describe_name(first.unwrap_or_default().as_str()), if invalid == 1 { "it is" } else { "they are" }));
    }
    Arr(named)
}
fn labels_field(value: Option<&Json>, defects: &mut Vec<String>) -> Json {
    let Some(value) = value else { return Arr(Vec::new()); };
    if matches!(value, Null) { return Arr(Vec::new()); }
    let Obj(fields) = value else { defects.push("config.Labels is not a JSON object; it is not modeled".into()); return Arr(Vec::new()); };
    let mut labels = Vec::new();
    let mut dropped = 0usize;
    for (key, entry) in fields.ordered_pairs() {
        let Str(text) = entry else { dropped += 1; continue; };
        labels.push(obj(vec![("name", s(key)), ("value", s(text))]));
    }
    if dropped > 0 {
        defects.push(format!("config.Labels has {dropped} value{} that {} not a string; {} omitted", plural(dropped), if dropped == 1 { "is" } else { "are" }, if dropped == 1 { "it is" } else { "they are" }));
    }
    Arr(labels)
}
fn diff_ids(rootfs: Option<&crate::JsonObject>, defects: &mut Vec<String>) -> Json {
    let Some(rootfs) = rootfs else { return Arr(Vec::new()); };
    let Some(value) = rootfs.get("diff_ids") else { return Arr(Vec::new()); };
    let Arr(items) = value else { defects.push("rootfs.diff_ids is not an array; it is not modeled".into()); return Arr(Vec::new()); };
    let mut ids = Vec::new();
    let mut invalid = 0usize;
    let mut first = None;
    for (position, item) in items.iter().enumerate() {
        match item { Str(text) if !text.is_empty() => ids.push(s(text)), _ => { invalid += 1; first.get_or_insert(position); } }
    }
    if invalid > 0 {
        defects.push(format!("rootfs.diff_ids has {invalid} member{} that {} not a nonempty string, first at [{}]; {} omitted", plural(invalid), if invalid == 1 { "is" } else { "are" }, first.unwrap_or(0), if invalid == 1 { "it is" } else { "they are" }));
    }
    Arr(ids)
}
fn history_of(value: Option<&Json>, defects: &mut Vec<String>) -> Json {
    let Some(value) = value else { return Arr(Vec::new()); };
    if matches!(value, Null) { return Arr(Vec::new()); }
    let Arr(items) = value else { defects.push("history is not an array; it is not modeled".into()); return Arr(Vec::new()); };
    let mut history = Vec::new();
    let mut invalid = 0usize;
    let mut first = None;
    for (position, item) in items.iter().enumerate() {
        let Obj(fields) = item else { invalid += 1; first.get_or_insert(position); continue; };
        history.push(obj(vec![
            ("created", nonempty(fields.get("created")).map(|text| s(&text)).unwrap_or(Null)),
            ("created_by", fields.get("created_by").and_then(|item| item.text().ok()).or_else(|| fields.get("createdBy").and_then(|item| item.text().ok())).map(s).unwrap_or(Null)),
            ("empty_layer", match fields.get("empty_layer").or_else(|| fields.get("emptyLayer")) { Some(Bool(flag)) => Bool(*flag), _ => Null }),
            ("comment", fields.get("comment").and_then(|item| item.text().ok()).map(s).unwrap_or(Null)),
        ]));
        for (name, expected) in [("created", "string"), ("created_by", "string"), ("createdBy", "string"), ("empty_layer", "boolean"), ("emptyLayer", "boolean"), ("comment", "string")] {
            if let Some(member) = fields.get(name) {
                if !matches!(member, Null) && ((expected == "string" && !matches!(member, Str(_))) || (expected == "boolean" && !matches!(member, Bool(_)))) {
                    defects.push(format!("history has a member whose {name} is not a {expected}, first at [{position}]; it is not modeled"));
                }
            }
        }
    }
    if invalid > 0 {
        defects.push(format!("history has {invalid} member{} that {} not a JSON object, first at [{}]; {} omitted", plural(invalid), if invalid == 1 { "is" } else { "are" }, first.unwrap_or(0), if invalid == 1 { "it is" } else { "they are" }));
    }
    Arr(history)
}
fn empty_facts() -> Json {
    obj(vec![
        ("architecture", Null), ("os", Null), ("variant", Null), ("created", Null), ("author", Null), ("user", Null),
        ("env", Arr(Vec::new())), ("entrypoint", Null), ("cmd", Null), ("working_dir", Null),
        ("exposed_ports", Arr(Vec::new())), ("volumes", Arr(Vec::new())), ("labels", Arr(Vec::new())),
        ("stop_signal", Null), ("rootfs_diff_ids", Arr(Vec::new())), ("history", Arr(Vec::new())),
    ])
}
fn append_facts(image: &mut Vec<(&str, Json)>, facts: &Json) {
    for key in ["architecture", "os", "variant", "created", "author", "user", "env", "entrypoint", "cmd", "working_dir", "exposed_ports", "volumes", "labels", "stop_signal", "rootfs_diff_ids", "history"] {
        image.push((key, facts.get(key).cloned().unwrap_or(Null)));
    }
}
fn plural(count: usize) -> &'static str { if count == 1 { "" } else { "s" } }
fn describe_name(name: &str) -> String { if name.chars().count() <= 64 { quote(name) } else { format!("(a {}-character name)", name.chars().count()) } }

fn annotations_of(value: Option<&Json>, retain: bool) -> (Vec<(String, String)>, usize, u64) {
    let Some(Obj(fields)) = value else { return (Vec::new(), 0, 0); };
    let mut annotations = Vec::new();
    let mut dropped = 0usize;
    let mut charge = 0u64;
    for (name, entry) in fields.ordered_pairs() {
        let Str(text) = entry else { dropped += 1; continue; };
        if !retain { continue; }
        charge += obj(vec![("name", s(name)), ("value", s(text))]).string().len() as u64;
        if !annotations.is_empty() { charge += 1; }
        annotations.push((name.to_string(), text.clone()));
    }
    (annotations, dropped, charge)
}
fn platform_of(value: Option<&Json>) -> Option<Platform> {
    let Obj(fields) = value? else { return None; };
    Some(Platform {
        os: nonempty(fields.get("os")),
        architecture: nonempty(fields.get("architecture")),
        variant: nonempty(fields.get("variant")),
        os_version: nonempty(fields.get("os.version")),
    })
}
fn descriptor_size(value: Option<&Json>) -> (Option<i64>, Option<String>) {
    let Some(value) = value else { return (None, Some("lacks a size".into())); };
    if let Some(number) = safe_int(Some(value)) {
        if number >= 0 { return (Some(number), None); }
    }
    (None, Some(format!("size {} is not a non-negative integer", describe_size(value))))
}
fn describe_size(size: &Json) -> String {
    match size {
        Num(_) | Bool(_) => size.string(),
        Null => "null".into(),
        Str(text) if text.chars().count() <= 32 => quote(text),
        Str(text) => format!("(a {}-character string)", text.chars().count()),
        Arr(items) => format!("(an array of {} items)", items.len()),
        Obj(_) => "(an object)".into(),
    }
}
fn metadata_defects(value: &Json, dropped: usize) -> Vec<String> {
    let mut defects = Vec::new();
    if let Ok(platform) = value.get("platform") {
        if !matches!(platform, Null) {
            if !matches!(platform, Obj(_)) {
                defects.push("platform is not a JSON object; it is not modeled".into());
            } else if let Obj(fields) = platform {
                let bad: Vec<&str> = ["os", "architecture", "variant", "os.version"].into_iter().filter(|name| matches!(fields.get(*name), Some(item) if !matches!(item, Null | Str(_)))).collect();
                if !bad.is_empty() {
                    defects.push(format!("platform {} {} not a string; {} omitted", bad.join(", "), if bad.len() == 1 { "is" } else { "are" }, if bad.len() == 1 { "it is" } else { "they are" }));
                }
            }
        }
    }
    if let Ok(annotations) = value.get("annotations") {
        if !matches!(annotations, Null) {
            if !matches!(annotations, Obj(_)) {
                defects.push("annotations is not a JSON object; it is not modeled".into());
            } else if dropped > 0 {
                defects.push(format!("annotations has {dropped} value{} that {} not a string; {} omitted", plural(dropped), if dropped == 1 { "is" } else { "are" }, if dropped == 1 { "it is" } else { "they are" }));
            }
        }
    }
    defects
}
fn descriptor_defect(value: &Json) -> String {
    let Obj(fields) = value else { return "is not a JSON object".into(); };
    let digest = nonempty(fields.get("digest"));
    let mut missing = Vec::new();
    if nonempty(fields.get("mediaType")).or_else(|| nonempty(fields.get("media_type"))).is_none() { missing.push("a string mediaType"); }
    if digest.is_none() { missing.push("a string digest"); }
    format!("lacks {}{}", missing.join(" and "), digest.map(|digest| format!(" (digest {digest})")).unwrap_or_default())
}
fn descriptor_json(descriptor: &Desc) -> Json {
    let platform = descriptor.platform.as_ref().map(|platform| obj(vec![
        ("os", opt_s(platform.os.as_deref())),
        ("architecture", opt_s(platform.architecture.as_deref())),
        ("variant", opt_s(platform.variant.as_deref())),
        ("os_version", opt_s(platform.os_version.as_deref())),
    ])).unwrap_or(Null);
    obj(vec![
        ("media_type", s(&descriptor.media_type)),
        ("digest", s(&descriptor.digest)),
        ("size", descriptor.size.map(ni).unwrap_or(Null)),
        ("platform", platform),
        ("annotations", Arr(descriptor.annotations.iter().map(|(name, value)| obj(vec![("name", s(name)), ("value", s(value))])).collect())),
    ])
}
fn schema_version_defect(value: Option<&Json>) -> Option<String> {
    let Some(value) = value else { return Some("lacks schemaVersion".into()); };
    if safe_int(Some(value)) == Some(2) { return None; }
    if let Num(text) = value { return Some(format!("schemaVersion {text} is not 2")); }
    let kind = match value { Null => "null", Arr(_) => "an array", Obj(_) => "an object", Bool(_) => "a boolean", Str(_) => "a string", Num(_) => "a number" };
    Some(format!("schemaVersion is {kind}, not the number 2"))
}
fn declared_of(document: &Json) -> Declared {
    match document.get("mediaType") {
        Err(_) => Declared::Absent,
        Ok(Str(text)) => Declared::Text(text.clone()),
        Ok(_) => Declared::NotString,
    }
}
fn is_index(media: &str) -> bool { matches!(media, "application/vnd.oci.image.index.v1+json" | "application/vnd.docker.distribution.manifest.list.v2+json") }
fn is_manifest(media: &str) -> bool { matches!(media, "application/vnd.oci.image.manifest.v1+json" | "application/vnd.docker.distribution.manifest.v2+json") }
fn is_config(media: &str) -> bool { matches!(media, "application/vnd.oci.image.config.v1+json" | "application/vnd.docker.container.image.v1+json") }
fn is_known(media: &str) -> bool {
    is_index(media) || is_manifest(media) || is_config(media) || matches!(media,
        "application/vnd.oci.image.layer.v1.tar" | "application/vnd.oci.image.layer.v1.tar+gzip" | "application/vnd.oci.image.layer.v1.tar+zstd"
        | "application/vnd.oci.image.layer.nondistributable.v1.tar" | "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip" | "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd"
        | "application/vnd.oci.empty.v1+json" | "application/vnd.docker.image.rootfs.diff.tar" | "application/vnd.docker.image.rootfs.diff.tar.gzip")
}
fn parse_digest(value: &str) -> Option<ParsedDigest> {
    let (algorithm, hex) = value.split_once(':')?;
    let hex = hex.to_ascii_lowercase();
    let hex_ok = |text: &str| text.bytes().all(|byte| byte.is_ascii_hexdigit());
    if algorithm == "sha256" && hex.len() == 64 && hex_ok(&hex) { return Some(ParsedDigest { algorithm: Alg::Sha256, hex }); }
    if algorithm == "sha512" && hex.len() == 128 && hex_ok(&hex) { return Some(ParsedDigest { algorithm: Alg::Sha512, hex }); }
    None
}
fn alg_name(algorithm: Alg) -> &'static str { match algorithm { Alg::Sha256 => "sha256", Alg::Sha512 => "sha512" } }
fn traversal_key(digest: &str) -> String { parse_digest(digest).map(|parsed| format!("blob:blobs/{}/{}", alg_name(parsed.algorithm), parsed.hex)).unwrap_or_else(|| format!("raw:{digest}")) }
fn blob_path_for(digest: &str) -> Option<String> {
    if let Some(parsed) = parse_digest(digest) { return Some(format!("blobs/{}/{}", alg_name(parsed.algorithm), parsed.hex)); }
    let (algorithm, encoded) = digest.split_once(':')?;
    if digest.matches(':').count() != 1 || !algorithm_grammar(algorithm) || !encoded_grammar(encoded) { return None; }
    Some(format!("blobs/{algorithm}/{encoded}"))
}
fn algorithm_grammar(algorithm: &str) -> bool {
    let bytes = algorithm.as_bytes();
    let mut index = 0usize;
    let component = |index: &mut usize| {
        let start = *index;
        while *index < bytes.len() && (bytes[*index].is_ascii_digit() || (b'a'..=b'z').contains(&bytes[*index])) { *index += 1; }
        *index > start
    };
    if !component(&mut index) { return false; }
    while index < bytes.len() {
        if !matches!(bytes[index], b'+' | b'.' | b'_' | b'-') { return false; }
        index += 1;
        if !component(&mut index) { return false; }
    }
    true
}
fn encoded_grammar(encoded: &str) -> bool { !encoded.is_empty() && encoded.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'=' | b'_' | b'-')) }
fn decode_document(bytes: &[u8], sha: &str, label: &str) -> Result<Doc, String> {
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text = std::str::from_utf8(body).map_err(|_| format!("{label} is not valid UTF-8."))?;
    let value = crate::parse_within(text, text.len()).map_err(|error| {
        if error == "Duplicate JSON field" { format!("{label} repeats an object member.") } else { format!("{label} is not valid JSON.") }
    })?;
    Ok(Doc { value, sha256: sha.to_string(), bytes: bytes.len() as u64 })
}
fn blob_json(digest: &str, path: &str, media: Option<String>, declared: Option<u64>, referenced: Option<bool>, kind: &str, present: bool, hashed: bool, sha256: Option<String>, sha512: Option<String>, observed: Option<u64>) -> Json {
    obj(vec![
        ("digest", s(digest)), ("path", s(path)), ("media_type", media.map(|text| s(&text)).unwrap_or(Null)),
        ("declared_size", declared.map(n).unwrap_or(Null)), ("observed_size", observed.map(n).unwrap_or(Null)),
        ("present", Bool(present)), ("hashed", Bool(hashed)), ("sha256", sha256.map(|text| s(&text)).unwrap_or(Null)),
        ("sha512", sha512.map(|text| s(&text)).unwrap_or(Null)), ("referenced", referenced.map(Bool).unwrap_or(Null)), ("kind", s(kind)),
    ])
}
fn finding_json(finding: &Finding) -> Json {
    obj(vec![("kind", s(finding.kind)), ("digest", finding.digest.as_deref().map(s).unwrap_or(Null)), ("path", finding.path.as_deref().map(s).unwrap_or(Null)), ("message", s(&finding.message))])
}
fn snapshot_partial(sha: &str, bytes: u64) -> Json { obj(vec![("kind", s("file-snapshot-hash")), ("path", s("oci-layout")), ("sha256", s(sha)), ("bytes", n(bytes))]) }
fn evidence(path: &str, parameters: &Json, result: Json) -> Json {
    let digest = result.get("artifact").and_then(|artifact| artifact.get("snapshot_sha256")).and_then(Json::text).unwrap_or("");
    let limitations = result.get("limitations").cloned().unwrap_or(Arr(vec![s(LIMIT_DIRECTORY)]));
    let identity = obj(vec![("kind", s("file")), ("sha256", s(digest)), ("format", s("directory")), ("architecture", Null), ("selection", Null)]);
    let provider = obj(vec![("id", s("rea-oci-image-layout")), ("name", s("REA OCI image layout reader")), ("version", s("1"))]);
    let locations = vec![obj(vec![("kind", s("artifact-path")), ("path", s(path))])];
    let semantic = obj(vec![
        ("subject", identity.clone()), ("provider", provider.clone()), ("analysis_profile", Null), ("predicate_type", s("rea.analysis")),
        ("operation", s(OPERATION)), ("parameters", parameters.clone()), ("raw_result", Null), ("normalized_result", result.clone()),
        ("confidence", s("observed")), ("authority", s("shipped-artifact")), ("environment", Null), ("limitations", limitations.clone()),
        ("relationship_coverage", Null), ("locations", Arr(locations.clone())), ("evidence_links", Arr(Vec::new())),
    ]);
    let name = Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or("artifact");
    let evidence_id = format!("ev_{}", sha256_bytes(crate::evidence_bundle::canonical_json(&semantic).as_bytes()));
    obj(vec![
        ("evidence_id", s(&evidence_id)), ("evidence_format", n(2)),
        ("subject", obj(vec![("identity", identity), ("name", s(name)), ("local_path", s(path))])),
        ("provider", provider), ("analysis_profile", Null), ("predicate_type", s("rea.analysis")), ("operation", s(OPERATION)),
        ("parameters", parameters.clone()), ("raw_result", Null), ("normalized_result", result), ("confidence", s("observed")),
        ("authority", s("shipped-artifact")), ("environment", Null), ("limitations", limitations), ("relationship_coverage", Null),
        ("locations", Arr(locations)), ("evidence_links", Arr(Vec::new())), ("caller_input_path", s(path)),
    ])
}
fn caller_parameters(args: &Json) -> Json {
    let mut fields = Vec::new();
    for key in ["path", "include_env_values", "max_json_bytes", "max_blob_bytes", "max_entries", "max_descriptors", "max_config_bytes", "max_descriptor_bytes", "max_index_depth"] {
        if let Ok(value) = args.get(key) { fields.push((key, value.clone())); }
    }
    obj(fields)
}
fn input_error(message: &str, partial: Option<Json>) -> String {
    admission::invalid_input(OPERATION, message, vec![admission::issue(admission::text_path(&["path"]), "invalid_value", Some(message), None, None)], partial)
}
fn required_text(value: &Json, key: &str) -> Result<String, String> {
    let text = value.get(key).and_then(Json::text).map_err(|_| input_error(&format!("Missing {key}"), None))?;
    if text.is_empty() || text.contains('\0') { return Err(input_error(&format!("Invalid {key}"), None)); }
    Ok(text.to_string())
}
fn flag(args: &Json, key: &str) -> Result<bool, String> {
    match args.get(key) { Err(_) => Ok(true), Ok(Bool(value)) => Ok(*value), Ok(_) => Err(input_error(&format!("{key} must be a boolean"), None)) }
}
fn budget(args: &Json, key: &str, default: u64, minimum: u64, maximum: u64) -> Result<u64, String> {
    match args.get(key) {
        Err(_) => Ok(default),
        Ok(Num(text)) if !text.contains('.') && !text.contains('e') && !text.contains('E') => {
            let value = text.parse::<u64>().map_err(|_| input_error(&format!("{key} must be an integer from {minimum} to {maximum}"), None))?;
            if value < minimum || value > maximum { return Err(input_error(&format!("{key} must be an integer from {minimum} to {maximum}"), None)); }
            Ok(value)
        }
        Ok(_) => Err(input_error(&format!("{key} must be an integer from {minimum} to {maximum}"), None)),
    }
}
fn absolute_local(path: &str) -> bool {
    let bytes = path.as_bytes();
    !bytes.is_empty() && (bytes[0] == b'/' || bytes[0] == b'\\' || (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/')))
}
fn resolve_path(raw: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(raw);
    if absolute_local(raw) { Ok(path) } else { Ok(std::env::current_dir().map_err(|error| input_error(&error.to_string(), None))?.join(path)) }
}
fn rel_os(rel: &str) -> PathBuf { rel.split('/').collect() }
fn nonempty(value: Option<&Json>) -> Option<String> { value.and_then(|item| item.text().ok()).filter(|text| !text.trim().is_empty()).map(str::to_string) }
fn nonempty_owned(text: &str) -> Option<String> { (!text.trim().is_empty()).then(|| text.to_string()) }
fn safe_int(value: Option<&Json>) -> Option<i64> {
    let Num(text) = value? else { return None; };
    if text.contains('.') || text.contains('e') || text.contains('E') { return None; }
    let number = text.parse::<i128>().ok()?;
    if (-(SAFE_INT as i128)..=SAFE_INT as i128).contains(&number) { Some(number as i64) } else { None }
}
fn n(value: u64) -> Json { Num(value.to_string()) }
fn ni(value: i64) -> Json { Num(value.to_string()) }
fn opt_s(value: Option<&str>) -> Json { value.map(s).unwrap_or(Null) }
fn quote(value: &str) -> String { s(value).string() }
fn sha256_bytes(bytes: &[u8]) -> String { crate::plist::sha256(bytes) }

struct Sha512 { state: [u64; 8], block: [u8; 128], used: usize, bits: u128 }
impl Sha512 {
    fn new() -> Self { Self { state: [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179], block: [0; 128], used: 0, bits: 0 } }
    fn update(&mut self, mut data: &[u8]) { self.bits += (data.len() as u128) * 8; while !data.is_empty() { let room = 128 - self.used; let take = room.min(data.len()); self.block[self.used..self.used + take].copy_from_slice(&data[..take]); self.used += take; data = &data[take..]; if self.used == 128 { self.compress(); self.used = 0; } } }
    fn finish(mut self) -> String { self.block[self.used] = 0x80; self.used += 1; if self.used > 112 { self.block[self.used..].fill(0); self.compress(); self.block.fill(0); } else { self.block[self.used..112].fill(0); } self.block[112..].copy_from_slice(&self.bits.to_be_bytes()); self.compress(); self.state.iter().map(|word| format!("{word:016x}")).collect() }
    fn compress(&mut self) {
        const K: [u64; 80] = [0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5, 0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b, 0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8, 0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec, 0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b, 0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817];
        let mut words = [0u64; 80];
        for index in 0..16 { words[index] = u64::from_be_bytes(self.block[index * 8..index * 8 + 8].try_into().unwrap()); }
        for index in 16..80 { let s0 = words[index - 15].rotate_right(1) ^ words[index - 15].rotate_right(8) ^ (words[index - 15] >> 7); let s1 = words[index - 2].rotate_right(19) ^ words[index - 2].rotate_right(61) ^ (words[index - 2] >> 6); words[index] = words[index - 16].wrapping_add(s0).wrapping_add(words[index - 7]).wrapping_add(s1); }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for index in 0..80 { let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41); let choose = (e & f) ^ (!e & g); let t1 = h.wrapping_add(s1).wrapping_add(choose).wrapping_add(K[index]).wrapping_add(words[index]); let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39); let majority = (a & b) ^ (a & c) ^ (b & c); let t2 = s0.wrapping_add(majority); h = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2); }
        for (slot, word) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) { *slot = slot.wrapping_add(word); }
    }
}
