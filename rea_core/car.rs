//! Compiled asset catalog reader. Catalogs are BOM containers. Named
//! metadata blocks, rendition keys, and rendition headers are decoded.
//! Rendition image bytes are identified and are not extracted.
#![allow(dead_code)]

use crate::ipa;
use crate::plist::{self, flag, n_u64, obj, s, strings};
use crate::Json;
use crate::Json::{Arr, Null, Obj};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

pub const TOOLS: &[&str] = &["inspect_asset_catalog"];

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "inspect_asset_catalog" => inspect(args),
        other => Err(format!("{other} is not provided by the asset catalog reader")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

const SAFE_OFFSET: i64 = 9_007_199_254_740_991;
const MAX_RECORDS: usize = 50_000;
const MAX_POINTERS: usize = 100_000;
const MAX_VARS: usize = 8_192;
const MAX_TREE_NODES: usize = 8_192;
const MAX_TREE_FANOUT: usize = 4_096;
const MAX_PLIST_DEPTH: usize = 64;
const MAX_PLIST_NODES: usize = 100_000;
const MAX_MATCH_SCAN: usize = 100_000;
const MAX_ATTRIBUTES: usize = 64;
const MAX_COLOR_COMPONENTS: usize = 8;
const MAX_BITMAPS: usize = 64;
const MAX_TLV: usize = 256;
const MAX_EMBEDDED_BLOCK: usize = 8_192;
const RAW_PREFIX: usize = 256;
const MAX_CONTAINER: u64 = 256 * 1024 * 1024;
const MAX_RENDERED: usize = 8 * 1024 * 1024;
const MAX_HEX_TEXT: usize = 1_048_576;
const PIPE_NONBLOCK_LINUX: i32 = 0x800;
const PIPE_NONBLOCK_POSIX: i32 = 0x4;
const COLOR_LAYOUT: u16 = 1009;
const COLOR_EXTENDED: u32 = 0x100;
const UNDECLARED_ATTRIBUTE: u32 = u32::MAX;

pub fn inspect(args: &Json) -> Result<Json, String> {
    let _deadline = plist::begin_deadline(args)?;
    let requested_path = plist::opt_str(args, "path")?;
    let selected_path = match crate::desktop_app::resolve_active_bundle_or_root(requested_path)? {
        Some(path) => path,
        None => std::path::PathBuf::from(match requested_path {
            Some(path) if !path.is_empty() => path,
            _ => {
                use crate::evidence_bundle::admission;
                return Err(admission::no_app());
            }
        }),
    };
    let path = selected_path.to_string_lossy().into_owned();
    let offset = plist::opt_i64(args, "offset", 0, 0, SAFE_OFFSET)?;
    let offset = usize::try_from(offset).map_err(|_| "offset does not fit this process".to_string())?;
    let limit = plist::opt_i64(args, "limit", 1_000, 1, 10_000)? as usize;
    let (members, container_sha) = load_container(&path)?;
    let mut budgets = full_budgets();
    let mut catalogs = Vec::new();
    for member in &members {
        plist::check_deadline()?;
        let name = member.path.rsplit(['/', '\\']).next().unwrap_or(&member.path);
        let direct = members.len() == 1 && is_bom(&member.bytes);
        if name != "Assets.car" && !direct {
            continue;
        }
        if !is_bom(&member.bytes) {
            return Err(format!("{} is named Assets.car but is not a compiled catalog container", member.path));
        }
        catalogs.push(read_catalog_with(&member.path, &member.bytes, &mut budgets)?);
    }
    let mut listed = Vec::new();
    let mut catalog_rows = Vec::new();
    let mut catalog_reasons = Vec::new();
    for (catalog_index, catalog) in catalogs.iter().enumerate() {
        if catalog.partial && !catalog.reason.is_empty() && !catalog_reasons.contains(&catalog.reason) {
            catalog_reasons.push(catalog.reason.clone());
        }
        catalog_rows.push(obj(vec![
            ("path", s(&catalog.path)),
            ("sha256", s(&catalog.sha256)),
            ("record_count", n_u64(catalog.records.len() as u64)),
            ("partial", flag(catalog.partial)),
            ("metadata", catalog.summary.clone()),
        ]));
        for (record_index, record) in catalog.records.iter().enumerate() {
            listed.push(Listed {
                kind: record.kind.clone(),
                asset_name: record.asset_name.clone(),
                rendition_name: record.rendition_name.clone(),
                catalog_path: catalog.path.clone(),
                catalog_sha256: catalog.sha256.clone(),
                catalog_index,
                record_index,
            });
        }
    }
    let total_records = listed.len();
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, item) in listed.iter().enumerate() {
        if item.kind == "rendition" {
            if let Some(name) = &item.asset_name {
                by_name.entry(name.clone()).or_default().push(index);
            }
        }
    }
    let mut matches = Vec::new();
    let mut parsed_lists = 0usize;
    let mut skipped_lists = 0usize;
    let mut match_total = 0usize;
    let mut row_budget = limit;
    let mut rendition_budget = limit;
    let mut scan_truncated = false;
    let mut depth_truncated = false;
    for member in &members {
        plist::check_deadline()?;
        if scan_truncated {
            break;
        }
        if !(member.path.ends_with(".nib")
            || member.path.ends_with(".plist")
            || member.bytes.starts_with(b"bplist00")
            || member.bytes.starts_with(b"<")
            || member.bytes.starts_with(b"{")
            || member.bytes.starts_with(b"["))
        {
            continue;
        }
        let Ok(parsed) = plist::parse_plist(&member.bytes) else {
            skipped_lists += 1;
            continue;
        };
        parsed_lists += 1;
        let mut nodes = 0usize;
        let mut walk_stopped = false;
        let source_id = format!("resource:{}", plist::sha256(member.path.as_bytes()));
        let source_sha = match &container_sha {
            Some(digest) => digest.clone(),
            None => plist::sha256(&member.bytes),
        };
        collect_keys(&parsed.value, 0, &mut nodes, &mut walk_stopped, &mut |field, key| {
            if scan_truncated {
                return;
            }
            match_total = match_total.saturating_add(1);
            if match_total > MAX_MATCH_SCAN {
                scan_truncated = true;
                return;
            }
            if row_budget == 0 {
                return;
            }
            let empty: &[usize] = &[];
            let hits = by_name.get(key).map(Vec::as_slice).unwrap_or(empty);
            let status = match hits.len() {
                0 => "unmatched",
                1 => "matched",
                _ => "ambiguous",
            };
            let take_n = hits.len().min(rendition_budget);
            let mut renditions = Vec::with_capacity(take_n);
            for index in hits.iter().take(take_n) {
                let Some(item) = listed.get(*index) else { continue };
                renditions.push(obj(vec![
                    ("catalog_path", s(&item.catalog_path)),
                    ("catalog_sha256", s(&item.catalog_sha256)),
                    ("record_index", n_u64(*index as u64)),
                    ("rendition_name", item.rendition_name.clone().map(|value| s(&value)).unwrap_or(Null)),
                ]));
            }
            rendition_budget = rendition_budget.saturating_sub(renditions.len());
            row_budget = row_budget.saturating_sub(1);
            matches.push(obj(vec![
                ("source_node_id", s(&source_id)),
                ("source_path", s(&member.path)),
                ("source_archive_sha256", s(&source_sha)),
                ("field", s(field)),
                ("key", s(key)),
                ("status", s(status)),
                ("rendition_count", n_u64(hits.len() as u64)),
                ("renditions_truncated", flag(take_n < hits.len())),
                ("renditions", Arr(renditions)),
            ]));
        })?;
        if walk_stopped || nodes > MAX_PLIST_NODES {
            depth_truncated = true;
        }
    }
    let catalog_partial = catalogs.is_empty() || catalogs.iter().any(|catalog| catalog.partial);
    let catalog_reason = if catalogs.is_empty() {
        "no-catalog".to_string()
    } else if catalog_partial {
        if catalog_reasons.is_empty() {
            "partial".to_string()
        } else {
            catalog_reasons.join("+")
        }
    } else {
        "decoded-metadata".to_string()
    };
    let mut limitations = vec![
        "Rendition image bytes are identified by tag, length, and digest and are not extracted.".to_string(),
        "Resource keys are matched only for a named set of property-list fields.".to_string(),
    ];
    if skipped_lists > 0 {
        limitations.push(format!("{skipped_lists} property list(s) could not be parsed and were omitted from resource-key matching"));
    }
    if depth_truncated {
        limitations.push("Property-list traversal stopped at the depth or node budget; later keys were not matched.".to_string());
    }
    if scan_truncated || match_total > matches.len() {
        limitations.push("Resource-key matches are paged by limit so rendition references cannot grow with the product of keys and renditions.".to_string());
    }
    if catalogs.is_empty() {
        limitations.push("No compiled Assets.car catalog was found among the regular files (symlinks are not followed); any resource keys are reported as unmatched.".into());
    }
    if catalog_partial && !catalogs.is_empty() {
        limitations.push(format!("Catalog metadata is partial ({catalog_reason})."));
    }
    let mut resource_reasons = vec!["named-fields".to_string()];
    if skipped_lists > 0 {
        resource_reasons.push("unparsed-property-lists".to_string());
    }
    if depth_truncated {
        resource_reasons.push("property-list-depth".to_string());
    }
    if scan_truncated {
        resource_reasons.push("match-scan-budget".to_string());
    } else if match_total > matches.len() {
        resource_reasons.push("match-page".to_string());
    }
    let target_sha256 = member_set_digest(&members)?;
    let start = offset.min(total_records);
    let end = (start + limit).min(total_records);
    let mut page = Vec::with_capacity(end.saturating_sub(start));
    for index in start..end {
        plist::check_deadline()?;
        let item = &listed[index];
        let metadata = catalogs[item.catalog_index].records[item.record_index].metadata.clone();
        page.push(obj(vec![
            ("catalog_path", s(&item.catalog_path)),
            ("catalog_sha256", s(&item.catalog_sha256)),
            ("index", n_u64(index as u64)),
            ("kind", s(&item.kind)),
            ("asset_name", item.asset_name.clone().map(|value| s(&value)).unwrap_or(Null)),
            ("rendition_name", item.rendition_name.clone().map(|value| s(&value)).unwrap_or(Null)),
            ("metadata", metadata),
        ]));
    }
    Ok(obj(vec![
        ("target_sha256", s(&target_sha256)),
        ("catalogs", Arr(catalog_rows)),
        ("inventory_coverage", obj(vec![
            ("scope", s("container-entries")),
            ("status", s("complete")),
        ])),
        ("catalog_coverage", obj(vec![
            ("status", s(if catalog_partial { "partial" } else { "complete" })),
            ("reason", s(&catalog_reason)),
            ("image_bytes", s("not-extracted")),
        ])),
        ("resource_key_coverage", obj(vec![
            ("status", s("partial")),
            ("reason", s(&resource_reasons.join("+"))),
            ("parsed_property_lists", n_u64(parsed_lists as u64)),
            ("skipped_property_lists", n_u64(skipped_lists as u64)),
        ])),
        ("total_records", n_u64(total_records as u64)),
        ("offset", n_u64(offset as u64)),
        ("limit", n_u64(limit as u64)),
        ("records", Arr(page)),
        ("resource_key_match_total", n_u64(match_total as u64)),
        ("resource_key_match_offset", n_u64(0)),
        ("resource_key_match_limit", n_u64(limit as u64)),
        ("resource_key_matches_truncated", flag(match_total > matches.len() || scan_truncated)),
        ("resource_key_matches", Arr(matches)),
        ("next_offset", if end < total_records { n_u64(end as u64) } else { Null }),
        ("truncated", flag(end.saturating_sub(start) != total_records)),
        ("limitations", strings(&limitations)),
    ]))
}

struct Listed {
    kind: String,
    asset_name: Option<String>,
    rendition_name: Option<String>,
    catalog_path: String,
    catalog_sha256: String,
    catalog_index: usize,
    record_index: usize,
}

fn member_set_digest(members: &[ipa::Member]) -> Result<String, String> {
    let mut state = plist::sha256(b"catalog-member-set-v1");
    for member in members {
        plist::check_deadline()?;
        let path = member.path.as_bytes();
        let content = plist::sha256(&member.bytes);
        let mut frame = Vec::with_capacity(state.len() + path.len() + content.len() + 16);
        frame.extend_from_slice(state.as_bytes());
        frame.extend_from_slice(&(path.len() as u64).to_be_bytes());
        frame.extend_from_slice(path);
        frame.extend_from_slice(&(member.bytes.len() as u64).to_be_bytes());
        frame.extend_from_slice(content.as_bytes());
        state = plist::sha256(&frame);
    }
    let mut frame = Vec::with_capacity(state.len() + 8);
    frame.extend_from_slice(state.as_bytes());
    frame.extend_from_slice(&(members.len() as u64).to_be_bytes());
    Ok(plist::sha256(&frame))
}

#[derive(Debug)]
struct Catalog {
    path: String,
    sha256: String,
    records: Vec<Rendition>,
    partial: bool,
    reason: String,
    summary: Json,
}

#[derive(Debug)]
struct Rendition {
    kind: String,
    asset_name: Option<String>,
    rendition_name: Option<String>,
    metadata: Json,
}

struct Bom<'a> {
    bytes: &'a [u8],
    pointers: Vec<(usize, usize)>,
}

impl<'a> Bom<'a> {
    fn block(&self, id: usize) -> Result<&'a [u8], String> {
        let Some(&(address, length)) = self.pointers.get(id) else {
            return Err(format!("Catalog block {id} is not in the index"));
        };
        if address == usize::MAX && length == usize::MAX {
            return Err(format!("Catalog block {id} is unused"));
        }
        if address == 0 && length == 0 {
            return Ok(&[]);
        }
        let Some(end) = address.checked_add(length) else {
            return Err(format!("Catalog block {id} is outside the file"));
        };
        self.bytes.get(address..end).ok_or_else(|| format!("Catalog block {id} is outside the file"))
    }
}

struct Budgets {
    pointers: usize,
    vars: usize,
    nodes: usize,
    records: usize,
    rendered: usize,
    hex_text: usize,
}

fn full_budgets() -> Budgets {
    Budgets {
        pointers: MAX_POINTERS,
        vars: MAX_VARS,
        nodes: MAX_TREE_NODES,
        records: MAX_RECORDS,
        rendered: MAX_RENDERED,
        hex_text: MAX_HEX_TEXT,
    }
}

fn is_bom(bytes: &[u8]) -> bool {
    bytes.starts_with(b"BOMStore")
}

fn link_metadata(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    false
}

fn load_container(path: &str) -> Result<(Vec<ipa::Member>, Option<String>), String> {
    let file_path = std::path::Path::new(path);
    let meta = std::fs::symlink_metadata(file_path).map_err(|error| format!("{path}: {error}"))?;
    if link_metadata(&meta) {
        return Err(format!("{path} is a symlink and was not followed"));
    }
    if meta.is_dir() {
        return Ok((ipa::read_members(path)?, None));
    }
    if !plist::is_regular_file(&meta.file_type()) {
        return Err(format!("{path} is not a regular file"));
    }
    if meta.len() > MAX_CONTAINER {
        return Err(format!("{path} exceeds the {MAX_CONTAINER}-byte input allowance"));
    }
    let file = open_container(file_path)?;
    let opened = file.metadata().map_err(|error| format!("{path}: {error}"))?;
    if link_metadata(&opened) {
        return Err(format!("{path} is a symlink and was not followed"));
    }
    if opened.is_dir() {
        drop(file);
        return Ok((ipa::read_members(path)?, None));
    }
    if !plist::is_regular_file(&opened.file_type()) {
        return Err(format!("{path} is not a regular file"));
    }
    if opened.len() > MAX_CONTAINER {
        return Err(format!("{path} exceeds the {MAX_CONTAINER}-byte input allowance"));
    }
    let declared = usize::try_from(opened.len()).map_err(|_| format!("{path} exceeds the {MAX_CONTAINER}-byte input allowance"))?;
    let bytes = read_opened(path, file, declared)?;
    let label = file_path.file_name().and_then(|name| name.to_str()).ok_or_else(|| format!("{path} has no member name"))?;
    let (members, digest) = members_of(label, bytes)?;
    Ok((members, Some(digest)))
}

fn read_opened(path: &str, mut file: std::fs::File, declared: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 8192];
    let ceiling = declared.saturating_add(1);
    loop {
        plist::check_deadline()?;
        if bytes.len() >= ceiling {
            break;
        }
        let read = file.read(&mut buf).map_err(|error| format!("{path}: {error}"))?;
        if read == 0 {
            break;
        }
        let room = ceiling - bytes.len();
        let take = read.min(room);
        bytes.extend_from_slice(&buf[..take]);
        if take < read {
            break;
        }
    }
    let observed = file.metadata().map_err(|error| format!("{path}: {error}"))?.len();
    if bytes.len() != declared || observed != declared as u64 {
        return Err(format!("{path} changed size while it was being read"));
    }
    Ok(bytes)
}

fn is_stored_archive(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x50, 0x4b, 0x03, 0x04])
        || bytes.starts_with(&[0x50, 0x4b, 0x05, 0x06])
        || bytes.starts_with(&[0x50, 0x4b, 0x06, 0x06])
        || bytes.starts_with(&[0x50, 0x4b, 0x07, 0x08])
}

fn members_of(label: &str, bytes: Vec<u8>) -> Result<(Vec<ipa::Member>, String), String> {
    let digest = plist::sha256(&bytes);
    let members = if is_stored_archive(&bytes) {
        ipa::read_zip(&bytes)?
    } else {
        vec![ipa::Member { path: label.to_string(), bytes }]
    };
    Ok((members, digest))
}

fn container_open_flags(linux_family: bool) -> i32 {
    if linux_family {
        0x20000 | PIPE_NONBLOCK_LINUX
    } else {
        0x100 | PIPE_NONBLOCK_POSIX
    }
}

fn open_container(path: &std::path::Path) -> Result<std::fs::File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Do not follow a link, and do not wait if the path was replaced by a pipe.
        options.custom_flags(container_open_flags(cfg!(any(target_os = "linux", target_os = "android"))));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000 | 0x0200_0000);
    }
    options.open(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn read_catalog(path: &str, bytes: &[u8]) -> Result<Catalog, String> {
    read_catalog_with(path, bytes, &mut full_budgets())
}

fn read_catalog_with(path: &str, bytes: &[u8], budgets: &mut Budgets) -> Result<Catalog, String> {
    plist::check_deadline()?;
    if bytes.len() < 32 || !is_bom(bytes) {
        return Err(format!("{path} does not contain a compiled catalog header"));
    }
    let store_version = be_u32(bytes, 8)?;
    let declared_blocks = be_u32(bytes, 12)? as usize;
    let index_offset = be_u32(bytes, 16)? as usize;
    let index_length = be_u32(bytes, 20)? as usize;
    let vars_offset = be_u32(bytes, 24)? as usize;
    let vars_length = be_u32(bytes, 28)? as usize;
    let pointers = read_pointers(bytes, index_offset, index_length, &mut budgets.pointers)?;
    let vars = read_vars(bytes, vars_offset, vars_length, &mut budgets.vars)?;
    let bom = Bom { bytes, pointers };
    let mut little = true;
    let mut saw_order = false;
    let mut key_tokens: Vec<u32> = Vec::new();
    let mut facets: BTreeMap<u16, String> = BTreeMap::new();
    let mut reasons: BTreeSet<String> = BTreeSet::new();
    if store_version != 1 {
        reasons.insert("store-version".into());
    }
    if declared_blocks != bom.pointers.len() {
        reasons.insert("block-count".into());
    }
    let record_cap = budgets.records;
    let mut node_budget = budgets.nodes;
    for (name, index) in &vars {
        plist::check_deadline()?;
        let Ok(block) = bom.block(*index) else { continue };
        if name == "CARHEADER" {
            if let Some(order) = header_little(block) {
                little = order;
                saw_order = true;
            }
        } else if name == "KEYFORMAT" {
            if let Some((tokens, _)) = parse_key_format(block, true) {
                key_tokens = tokens;
            }
        } else if name == "FACETKEYS" && block.starts_with(b"tree") {
            let mut notes = BTreeSet::new();
            let mut capped = false;
            walk_tree(&bom, block, &mut node_budget, &mut notes, &mut |key, value, _block| {
                if facets.len() >= record_cap {
                    capped = true;
                    return Ok(false);
                }
                if let Some(id) = facet_identifier(value, true) {
                    if let Some(text) = c_string(key) {
                        facets.entry(id).or_insert(text);
                    }
                }
                Ok(true)
            })?;
            if capped {
                notes.insert("record-budget".into());
            }
            reasons.append(&mut notes);
        }
    }
    if key_tokens.is_empty() {
        for (name, index) in &vars {
            if name != "KEYFORMATWORKAROUND" {
                continue;
            }
            if let Ok(block) = bom.block(*index) {
                if let Some((tokens, _)) = parse_key_workaround(block) {
                    key_tokens = tokens;
                }
            }
        }
    }
    if !saw_order {
        little = true;
    }
    if !little {
        facets.clear();
        for (name, index) in &vars {
            if name != "FACETKEYS" {
                continue;
            }
            let Ok(block) = bom.block(*index) else { continue };
            if !block.starts_with(b"tree") {
                continue;
            }
            let mut notes = BTreeSet::new();
            let mut capped = false;
            walk_tree(&bom, block, &mut node_budget, &mut notes, &mut |key, value, _block| {
                if facets.len() >= record_cap {
                    capped = true;
                    return Ok(false);
                }
                if let Some(id) = facet_identifier(value, false) {
                    if let Some(text) = c_string(key) {
                        facets.entry(id).or_insert(text);
                    }
                }
                Ok(true)
            })?;
            if capped {
                notes.insert("record-budget".into());
            }
            reasons.append(&mut notes);
        }
        if let Some((_, index)) = vars.iter().find(|(name, _)| name == "KEYFORMAT") {
            if let Ok(block) = bom.block(*index) {
                if let Some((tokens, _)) = parse_key_format(block, false) {
                    key_tokens = tokens;
                }
            }
        }
    }
    let mut records = Vec::new();
    let mut seen = BTreeSet::new();
    let mut expanded: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut header_meta = Null;
    let mut extended_meta = Null;
    let mut key_meta = Null;
    let mut variable_names = Vec::new();
    let mut saw_header = false;
    let mut scanned_variables = true;
    let mut declared_renditions: Option<u64> = None;
    let mut renditions_found: u64 = 0;
    let mut saw_renditions_tree = false;
    let mut rendered = budgets.rendered;
    let mut hex_text = budgets.hex_text;
    let mut stop = false;
    let key_format_present = vars.iter().any(|(name, _)| name == "KEYFORMAT" || name == "KEYFORMATWORKAROUND");
    for (name, index) in &vars {
        plist::check_deadline()?;
        if stop {
            scanned_variables = false;
            break;
        }
        variable_names.push(name.clone());
        if name == "RENDITIONS" {
            saw_renditions_tree = true;
        }
        if records.len() >= record_cap {
            reasons.insert("record-budget".into());
            scanned_variables = false;
            break;
        }
        let (address, length) = match bom.pointers.get(*index) {
            Some(place) => *place,
            None => {
                reasons.insert("missing-block".into());
                continue;
            }
        };
        if !seen.insert((address, length)) {
            continue;
        }
        let block = match bom.block(*index) {
            Ok(block) => block,
            Err(_) => {
                reasons.insert("missing-block".into());
                continue;
            }
        };
        if block.is_empty() && !(address == 0 && length == 0 && name.is_empty()) {
            if address == usize::MAX || (address == 0 && length == 0) {
                reasons.insert("unused-block".into());
                continue;
            }
        }
        if name == "CARHEADER" {
            saw_header = true;
            if let Some(meta) = parse_car_header(block) {
                if !json_flag(&meta, "HeaderComplete") {
                    reasons.insert("incomplete-header".into());
                }
                declared_renditions = json_u64(&meta, "RenditionCount");
                header_meta = meta.clone();
                if !store_record(&mut records, &mut reasons, &mut rendered, record("catalog", None, None, meta)) {
                    scanned_variables = false;
                    break;
                }
            } else {
                reasons.insert("unreadable-header".into());
                if !push_raw(&mut records, &mut reasons, &mut rendered, name, block) {
                    scanned_variables = false;
                    break;
                }
            }
            continue;
        }
        if name == "EXTENDED_METADATA" {
            if let Some(meta) = parse_extended(block) {
                extended_meta = meta.clone();
                if !store_record(&mut records, &mut reasons, &mut rendered, record("extended-metadata", None, None, meta)) {
                    scanned_variables = false;
                    break;
                }
            } else {
                reasons.insert("extended-metadata".into());
                if !push_raw(&mut records, &mut reasons, &mut rendered, name, block) {
                    scanned_variables = false;
                    break;
                }
            }
            continue;
        }
        if name == "KEYFORMAT" || name == "KEYFORMATWORKAROUND" {
            let parsed = if name == "KEYFORMAT" { parse_key_format(block, little) } else { parse_key_workaround(block) };
            if let Some((tokens, declared)) = parsed {
                if tokens.len() < declared {
                    reasons.insert("attribute-cap".into());
                }
                let meta = key_format_metadata(name, &tokens, declared);
                key_meta = meta.clone();
                if !store_record(&mut records, &mut reasons, &mut rendered, record("key-format", None, None, meta)) {
                    scanned_variables = false;
                    break;
                }
            } else {
                reasons.insert("key-format".into());
                if !push_raw(&mut records, &mut reasons, &mut rendered, name, block) {
                    scanned_variables = false;
                    break;
                }
            }
            continue;
        }
        if block.starts_with(b"tree") {
            let flags = block.get(20).copied().unwrap_or(0);
            if flags & 4 != 0 {
                reasons.insert("inline-key-tree".into());
                if !push_raw(&mut records, &mut reasons, &mut rendered, name, block) {
                    scanned_variables = false;
                    break;
                }
                continue;
            }
            let mut notes = BTreeSet::new();
            let mut emitted = 0usize;
            walk_tree(&bom, block, &mut node_budget, &mut notes, &mut |key, value, value_id| {
                if records.len() >= record_cap || emitted >= record_cap {
                    reasons.insert("record-budget".into());
                    stop = true;
                    return Ok(false);
                }
                emitted += 1;
                if name == "RENDITIONS" {
                    let decoded = key_attributes(key, &key_tokens, little, key_format_present);
                    if decoded.short {
                        reasons.insert("attribute-cap".into());
                    }
                    if decoded.extra {
                        reasons.insert("extra-key-values".into());
                    }
                    if decoded.bare {
                        reasons.insert("missing-key-format".into());
                    }
                    if decoded.unaligned {
                        reasons.insert("key-alignment".into());
                    }
                    let place = bom.pointers.get(value_id).copied().unwrap_or((usize::MAX, usize::MAX));
                    let repeated = place.0 != usize::MAX && expanded.contains(&place);
                    if let Some((item, budget_limited)) = rendition_header(value, little, &facets, &decoded.attributes, &mut hex_text, repeated, place)? {
                        if budget_limited {
                            reasons.insert("output-budget".into());
                        }
                        if !repeated && place.0 != usize::MAX {
                            expanded.insert(place);
                        }
                        note_decoded(&mut reasons, &item);
                        if !store_record(&mut records, &mut reasons, &mut rendered, item) {
                            stop = true;
                            return Ok(false);
                        }
                        renditions_found = renditions_found.saturating_add(1);
                        return Ok(true);
                    }
                    if is_csi_magic(value) {
                        reasons.insert("undecoded-rendition".into());
                    }
                }
                if name == "FACETKEYS" {
                    let (item, cut) = facet_record(key, value, little);
                    if cut {
                        reasons.insert("attribute-cap".into());
                    }
                    if !store_record(&mut records, &mut reasons, &mut rendered, item) {
                        stop = true;
                        return Ok(false);
                    }
                    return Ok(true);
                }
                if name == "APPEARANCEKEYS" {
                    let (item, cut) = appearance_record(key, value, little);
                    if cut {
                        reasons.insert("truncated-appearance".into());
                    }
                    if !store_record(&mut records, &mut reasons, &mut rendered, item) {
                        stop = true;
                        return Ok(false);
                    }
                    return Ok(true);
                }
                if name == "CARGLOBALS" {
                    let item = globals_record(value, &mut reasons);
                    if !store_record(&mut records, &mut reasons, &mut rendered, item) {
                        stop = true;
                        return Ok(false);
                    }
                    return Ok(true);
                }
                let (meta, cut) = tree_entry(name, key, value);
                if cut {
                    reasons.insert("block-prefix".into());
                }
                if !store_record(&mut records, &mut reasons, &mut rendered, record("tree-entry", c_string(key), None, meta)) {
                    stop = true;
                    return Ok(false);
                }
                Ok(true)
            })?;
            reasons.append(&mut notes);
            if stop {
                scanned_variables = false;
                break;
            }
            continue;
        }
        let place = (address, length);
        let repeated = place.0 != usize::MAX && expanded.contains(&place);
        if let Some((item, budget_limited)) = rendition_header(block, little, &facets, &[], &mut hex_text, repeated, place)? {
            if budget_limited {
                reasons.insert("output-budget".into());
            }
            if !repeated && place.0 != usize::MAX {
                expanded.insert(place);
            }
            note_decoded(&mut reasons, &item);
            if !store_record(&mut records, &mut reasons, &mut rendered, item) {
                scanned_variables = false;
                break;
            }
            renditions_found = renditions_found.saturating_add(1);
            continue;
        }
        if is_csi_magic(block) {
            reasons.insert("undecoded-rendition".into());
        }
        if name == "CARGLOBALS" {
            let item = globals_record(block, &mut reasons);
            if !store_record(&mut records, &mut reasons, &mut rendered, item) {
                scanned_variables = false;
                break;
            }
            continue;
        }
        if !push_raw(&mut records, &mut reasons, &mut rendered, name, block) {
            scanned_variables = false;
            break;
        }
    }
    if scanned_variables && !saw_header {
        reasons.insert("missing-header".into());
    }
    if let Some(declared) = declared_renditions {
        if renditions_found != declared {
            reasons.insert("rendition-count".into());
        }
        if declared > renditions_found && !saw_renditions_tree {
            reasons.insert("missing-renditions".into());
        }
    }
    budgets.nodes = node_budget;
    budgets.records = budgets.records.saturating_sub(records.len());
    budgets.rendered = rendered;
    budgets.hex_text = hex_text;
    let partial = !reasons.is_empty();
    let reason = reasons.into_iter().collect::<Vec<_>>().join("+");
    let summary = obj(vec![
        ("byte_order", s(if little { "little" } else { "big" })),
        ("variables", strings(&variable_names)),
        ("header", header_meta),
        ("extended_metadata", extended_meta),
        ("key_format", key_meta),
        ("facet_count", n_u64(facets.len() as u64)),
        ("record_count", n_u64(records.len() as u64)),
    ]);
    Ok(Catalog {
        path: path.to_string(),
        sha256: plist::sha256(bytes),
        records,
        partial,
        reason,
        summary,
    })
}

fn record(kind: &str, asset_name: Option<String>, rendition_name: Option<String>, metadata: Json) -> Rendition {
    Rendition { kind: kind.to_string(), asset_name, rendition_name, metadata }
}

fn json_weight(value: &Json) -> usize {
    let mut weight = 0usize;
    let mut stack = vec![value];
    while let Some(item) = stack.pop() {
        match item {
            Null => weight = weight.saturating_add(4),
            crate::Json::Bool(_) => weight = weight.saturating_add(5),
            crate::Json::Num(text) | crate::Json::Str(text) => weight = weight.saturating_add(text.len()),
            Arr(items) => {
                weight = weight.saturating_add(2);
                stack.extend(items.iter());
            }
            Obj(map) => {
                weight = weight.saturating_add(2);
                for (key, child) in map {
                    weight = weight.saturating_add(key.len());
                    stack.push(child);
                }
            }
        }
    }
    weight
}

fn store_record(records: &mut Vec<Rendition>, reasons: &mut BTreeSet<String>, rendered: &mut usize, item: Rendition) -> bool {
    let weight = json_weight(&item.metadata)
        .saturating_add(item.kind.len())
        .saturating_add(item.asset_name.as_ref().map_or(0, String::len))
        .saturating_add(item.rendition_name.as_ref().map_or(0, String::len));
    if weight > *rendered {
        reasons.insert("output-budget".into());
        return false;
    }
    *rendered = rendered.saturating_sub(weight);
    records.push(item);
    true
}

fn json_flag(value: &Json, key: &str) -> bool {
    let Obj(map) = value else { return false };
    matches!(map.get(key), Some(crate::Json::Bool(true)))
}

fn json_u64(value: &Json, key: &str) -> Option<u64> {
    let Obj(map) = value else { return None };
    match map.get(key) {
        Some(Json::Num(text)) => text.parse().ok(),
        _ => None,
    }
}

fn note_decoded(reasons: &mut BTreeSet<String>, item: &Rendition) {
    if json_flag(&item.metadata, "TlvPartial") {
        reasons.insert("tlv-partial".into());
    }
    if json_flag(&item.metadata, "ColorComponentsPartial") {
        reasons.insert("color-components".into());
    }
    if json_flag(&item.metadata, "ColorHeaderPartial") {
        reasons.insert("truncated-color-payload".into());
    }
    if json_flag(&item.metadata, "PayloadHeaderPartial") || json_flag(&item.metadata, "PayloadLengthPartial") {
        reasons.insert("truncated-payload".into());
    }
    if json_flag(&item.metadata, "BitmapPartial") {
        reasons.insert("bitmap-cap".into());
    }
    if json_flag(&item.metadata, "BitmapLengthPartial") {
        reasons.insert("truncated-bitmap".into());
    }
    if json_flag(&item.metadata, "CsiHeaderPartial") {
        reasons.insert("truncated-csi".into());
    }
    if json_flag(&item.metadata, "ColorExtensionPartial") {
        reasons.insert("color-extension".into());
    }
}

fn push_raw(records: &mut Vec<Rendition>, reasons: &mut BTreeSet<String>, rendered: &mut usize, name: &str, block: &[u8]) -> bool {
    let (meta, cut) = raw_block(name, block);
    if cut {
        reasons.insert("block-prefix".into());
    }
    store_record(records, reasons, rendered, record("block", None, None, meta))
}

fn header_little(block: &[u8]) -> Option<bool> {
    match block.get(0..4)? {
        b"RATC" => Some(true),
        b"CTAR" => Some(false),
        _ => None,
    }
}

fn parse_car_header(block: &[u8]) -> Option<Json> {
    let little = header_little(block)?;
    if block.len() < 20 {
        return None;
    }
    let tag = "CTAR";
    let mut fields = vec![
        ("Tag", s(tag)),
        ("ByteOrder", s(if little { "little" } else { "big" })),
        ("CoreUIVersion", n_u64(u32_at(block, 4, little)? as u64)),
        ("StorageVersion", n_u64(u32_at(block, 8, little)? as u64)),
        ("StorageTimestamp", n_u64(u32_at(block, 12, little)? as u64)),
        ("RenditionCount", n_u64(u32_at(block, 16, little)? as u64)),
        ("DeclaredLength", n_u64(block.len() as u64)),
    ];
    if block.len() >= 148 {
        fields.push(("MainVersion", optional_text(&block[20..148])));
    }
    if block.len() >= 404 {
        fields.push(("AssetStorageVersion", optional_text(&block[148..404])));
    }
    if block.len() >= 420 {
        fields.push(("Uuid", s(&format_uuid(&block[404..420]))));
    }
    if block.len() >= 436 {
        let checksum = u32_at(block, 420, little)?;
        fields.push(("AssociatedChecksum", n_u64(checksum as u64)));
        fields.push(("SchemaVersion", n_u64(u32_at(block, 424, little)? as u64)));
        fields.push(("ColorSpaceID", n_u64(u32_at(block, 428, little)? as u64)));
        fields.push(("KeySemantics", n_u64(u32_at(block, 432, little)? as u64)));
        fields.push(("HeaderComplete", flag(true)));
    } else {
        fields.push(("HeaderComplete", flag(false)));
    }
    Some(obj(fields))
}

fn parse_extended(block: &[u8]) -> Option<Json> {
    if block.len() < 4 {
        return None;
    }
    let tag = match &block[0..4] {
        b"ATEM" | b"META" => "META",
        _ => return None,
    };
    if block.len() < 1028 {
        return None;
    }
    Some(obj(vec![
        ("Tag", s(tag)),
        ("ThinningArguments", optional_text(&block[4..260])),
        ("DeploymentPlatformVersion", optional_text(&block[260..516])),
        ("DeploymentPlatform", optional_text(&block[516..772])),
        ("AuthoringTool", optional_text(&block[772..1028])),
    ]))
}

fn capped_count(declared: usize, available: usize) -> Option<usize> {
    let emit = declared.min(MAX_ATTRIBUTES).min(available);
    if declared > 0 && emit == 0 {
        None
    } else {
        Some(emit)
    }
}

fn parse_key_format(block: &[u8], little: bool) -> Option<(Vec<u32>, usize)> {
    if block.len() < 12 {
        return None;
    }
    match &block[0..4] {
        b"tmfk" | b"kfmt" => {}
        _ => return None,
    }
    let declared = u32_at(block, 8, little)? as usize;
    let available = block.len().saturating_sub(12) / 4;
    let emit = capped_count(declared, available)?;
    let mut tokens = Vec::with_capacity(emit);
    for index in 0..emit {
        tokens.push(u32_at(block, 12 + index * 4, little)?);
    }
    Some((tokens, declared))
}

fn parse_key_workaround(block: &[u8]) -> Option<(Vec<u32>, usize)> {
    if block.len() < 4 {
        return None;
    }
    let declared = u32::from_le_bytes(block.get(0..4)?.try_into().ok()?) as usize;
    let available = block.len().saturating_sub(4) / 4;
    let emit = capped_count(declared, available)?;
    let mut tokens = Vec::with_capacity(emit);
    for index in 0..emit {
        let at = 4 + index * 4;
        tokens.push(u32::from_le_bytes(block.get(at..at + 4)?.try_into().ok()?));
    }
    Some((tokens, declared))
}

fn key_format_metadata(name: &str, tokens: &[u32], declared: usize) -> Json {
    let attributes = tokens.iter().map(|token| {
        obj(vec![
            ("identifier", n_u64(*token as u64)),
            ("name", s(&attribute_name(*token))),
        ])
    }).collect();
    obj(vec![
        ("Variable", s(name)),
        ("AttributeCount", n_u64(tokens.len() as u64)),
        ("DeclaredAttributeCount", n_u64(declared as u64)),
        ("Attributes", Arr(attributes)),
    ])
}

fn walk_tree<'a>(bom: &'a Bom<'a>, header: &[u8], budget: &mut usize, notes: &mut BTreeSet<String>, visit: &mut dyn FnMut(&[u8], &[u8], usize) -> Result<bool, String>) -> Result<(), String> {
    plist::check_deadline()?;
    if header.len() < 21 || &header[0..4] != b"tree" {
        notes.insert("tree-budget".into());
        return Ok(());
    }
    let Ok(version) = be_u32(header, 4) else {
        notes.insert("tree-budget".into());
        return Ok(());
    };
    if version != 1 {
        notes.insert("tree-budget".into());
        return Ok(());
    }
    let Ok(root) = be_u32(header, 8) else {
        notes.insert("tree-budget".into());
        return Ok(());
    };
    let Ok(path_count) = be_u32(header, 16) else {
        notes.insert("tree-budget".into());
        return Ok(());
    };
    let mut visited = 0u64;
    let mut structural = false;
    if root != 0 {
        match leftmost_leaf(bom, root as usize, budget, &mut structural)? {
            Some(mut node_id) => {
                let mut seen = BTreeSet::new();
                'nodes: while node_id != 0 {
                    plist::check_deadline()?;
                    if !seen.insert(node_id) || *budget == 0 {
                        structural = true;
                        break;
                    }
                    *budget -= 1;
                    let node = match bom.block(node_id) {
                        Ok(node) => node,
                        Err(_) => {
                            structural = true;
                            break;
                        }
                    };
                    if node.len() < 12 {
                        structural = true;
                        break;
                    }
                    let Ok(is_leaf) = be_u16(node, 0) else {
                        structural = true;
                        break;
                    };
                    let Ok(count) = be_u16(node, 2) else {
                        structural = true;
                        break;
                    };
                    let Ok(forward) = be_u32(node, 4) else {
                        structural = true;
                        break;
                    };
                    if is_leaf != 1 {
                        structural = true;
                        break;
                    }
                    let count = count as usize;
                    if count > MAX_TREE_FANOUT || !span_fits(12, count, 8, node.len()) {
                        structural = true;
                        break;
                    }
                    for index in 0..count {
                        plist::check_deadline()?;
                        let Some(at) = index.checked_mul(8).and_then(|step| step.checked_add(12)) else {
                            structural = true;
                            break 'nodes;
                        };
                        let Ok(value_id) = be_u32(node, at) else {
                            structural = true;
                            break 'nodes;
                        };
                        let Ok(key_id) = be_u32(node, at + 4) else {
                            structural = true;
                            break 'nodes;
                        };
                        let Ok(key) = bom.block(key_id as usize) else {
                            structural = true;
                            break 'nodes;
                        };
                        let Ok(value) = bom.block(value_id as usize) else {
                            structural = true;
                            break 'nodes;
                        };
                        visited = visited.saturating_add(1);
                        if key.len() > MAX_EMBEDDED_BLOCK {
                            notes.insert("key-prefix".into());
                        }
                        let key = &key[..key.len().min(MAX_EMBEDDED_BLOCK)];
                        if !visit(key, value, value_id as usize)? {
                            break 'nodes;
                        }
                    }
                    node_id = forward as usize;
                }
            }
            None => structural = true,
        }
    }
    if structural {
        notes.insert("tree-budget".into());
    }
    if visited != u64::from(path_count) {
        notes.insert("path-count".into());
    }
    Ok(())
}

fn leftmost_leaf(bom: &Bom<'_>, mut id: usize, budget: &mut usize, partial: &mut bool) -> Result<Option<usize>, String> {
    let mut seen = BTreeSet::new();
    for _ in 0..64 {
        plist::check_deadline()?;
        if id == 0 || !seen.insert(id) {
            *partial = true;
            return Ok(None);
        }
        if *budget == 0 {
            *partial = true;
            return Ok(None);
        }
        let node = match bom.block(id) {
            Ok(node) => node,
            Err(_) => return Ok(None),
        };
        if node.len() < 12 {
            *partial = true;
            return Ok(None);
        }
        let is_leaf = match be_u16(node, 0) {
            Ok(value) => value,
            Err(_) => return Ok(None),
        };
        if is_leaf == 1 {
            return Ok(Some(id));
        }
        let count = match be_u16(node, 2) {
            Ok(value) => value as usize,
            Err(_) => return Ok(None),
        };
        if count == 0 || count > MAX_TREE_FANOUT || node.len() < 20 || !span_fits(12, count, 8, node.len()) {
            *partial = true;
            return Ok(None);
        }
        *budget -= 1;
        id = match be_u32(node, 12) {
            Ok(value) => value as usize,
            Err(_) => return Ok(None),
        };
    }
    *partial = true;
    Ok(None)
}

fn span_fits(start: usize, count: usize, width: usize, len: usize) -> bool {
    count.checked_mul(width).and_then(|bytes| bytes.checked_add(start)).map(|end| end <= len).unwrap_or(false)
}

fn facet_identifier(value: &[u8], little: bool) -> Option<u16> {
    if value.len() < 6 {
        return None;
    }
    let declared = u16_at(value, 4, little)? as usize;
    let available = value.len().saturating_sub(6) / 4;
    let count = declared.min(MAX_ATTRIBUTES).min(available);
    for index in 0..count {
        let at = 6 + index * 4;
        let attr = u16_at(value, at, little)?;
        if attr == 17 {
            return u16_at(value, at + 2, little);
        }
    }
    None
}

fn facet_record(key: &[u8], value: &[u8], little: bool) -> (Rendition, bool) {
    let name = c_string(key);
    let mut attributes = Vec::new();
    let mut declared = 0usize;
    if value.len() >= 6 {
        if let Some(count) = u16_at(value, 4, little) {
            declared = count as usize;
            let available = value.len().saturating_sub(6) / 4;
            let emit = declared.min(MAX_ATTRIBUTES).min(available);
            for index in 0..emit {
                let at = 6 + index * 4;
                if let (Some(attr), Some(attr_value)) = (u16_at(value, at, little), u16_at(value, at + 2, little)) {
                    attributes.push(attribute_obj(attr as u32, attr_value as u32));
                }
            }
        }
    }
    let truncated = value.len() < 6 || attributes.len() < declared;
    let identifier = facet_identifier(value, little).map(|id| n_u64(id as u64)).unwrap_or(Null);
    let item = record("facet", name.clone(), None, obj(vec![
        ("Name", name.clone().map(|value| s(&value)).unwrap_or(Null)),
        ("Identifier", identifier),
        ("HotSpotX", u16_at(value, 0, little).map(|value| n_u64(value as u64)).unwrap_or(Null)),
        ("HotSpotY", u16_at(value, 2, little).map(|value| n_u64(value as u64)).unwrap_or(Null)),
        ("DeclaredAttributeCount", n_u64(declared as u64)),
        ("Attributes", Arr(attributes)),
    ]));
    (item, truncated)
}

fn appearance_record(key: &[u8], value: &[u8], little: bool) -> (Rendition, bool) {
    let name = c_string(key);
    let id = value.get(0..2).and_then(|raw| u16_at(raw, 0, little).or_else(|| u16_at(value, 0, little)));
    let item = record("appearance", name.clone(), None, obj(vec![
        ("Name", name.clone().map(|value| s(&value)).unwrap_or(Null)),
        ("Identifier", id.map(|value| n_u64(value as u64)).unwrap_or(Null)),
    ]));
    (item, value.len() < 2)
}

fn globals_record(block: &[u8], reasons: &mut BTreeSet<String>) -> Rendition {
    if block.len() <= MAX_EMBEDDED_BLOCK {
        if let Ok(parsed) = plist::parse_plist(block) {
            return record("globals", None, None, obj(vec![
                ("Format", s(parsed.format)),
                ("Value", parsed.value),
            ]));
        }
    }
    reasons.insert("globals".into());
    let (meta, cut) = raw_block("CARGLOBALS", block);
    if cut {
        reasons.insert("block-prefix".into());
    }
    record("globals", None, None, meta)
}

fn tree_entry(tree: &str, key: &[u8], value: &[u8]) -> (Json, bool) {
    let (prefix, truncated) = hex_prefix(value, if value.len() <= MAX_EMBEDDED_BLOCK { value.len() } else { RAW_PREFIX });
    let cut = value.len() > MAX_EMBEDDED_BLOCK;
    let key_text = c_string(key);
    let key_cut = key_text.is_none() && key.len() > RAW_PREFIX;
    (obj(vec![
        ("Tree", s(tree)),
        ("Key", key_text.map(|text| s(&text)).unwrap_or_else(|| s(&hex_bytes(&key[..key.len().min(RAW_PREFIX)])))),
        ("KeyTruncated", flag(key_cut)),
        ("ValueLength", n_u64(value.len() as u64)),
        ("ValueSha256", s(&plist::sha256(value))),
        ("ValuePrefix", s(&prefix)),
        ("ValueTruncated", flag(truncated || cut)),
    ]), cut || key_cut)
}

fn raw_block(name: &str, block: &[u8]) -> (Json, bool) {
    let show = if block.len() <= MAX_EMBEDDED_BLOCK { block.len() } else { RAW_PREFIX };
    let (prefix, _) = hex_prefix(block, show);
    let cut = block.len() > MAX_EMBEDDED_BLOCK;
    let magic = block.get(0..4).map(|raw| fourcc_text(raw)).unwrap_or_else(|| s(""));
    (obj(vec![
        ("Variable", s(name)),
        ("Length", n_u64(block.len() as u64)),
        ("Magic", magic),
        ("Sha256", s(&plist::sha256(block))),
        ("RawPrefix", s(&prefix)),
        ("RawTruncated", flag(cut)),
    ]), cut)
}

fn stamp_block(mut item: Rendition, block: &[u8], place: (usize, usize), repeated: bool) -> Rendition {
    if let Obj(map) = &mut item.metadata {
        map.insert("BlockAddress".to_string(), n_u64(place.0 as u64));
        map.insert("BlockLength".to_string(), n_u64(place.1 as u64));
        map.insert("RepeatedReference".to_string(), flag(repeated));
        if repeated {
            map.remove("Tlvs");
        } else {
            map.insert("BlockSha256".to_string(), s(&plist::sha256(block)));
        }
    }
    item
}

fn rendition_header(block: &[u8], little: bool, facets: &BTreeMap<u16, String>, attributes: &[(u32, u32)], hex_room: &mut usize, repeated: bool, place: (usize, usize)) -> Result<Option<(Rendition, bool)>, String> {
    if block.len() < 4 {
        return Ok(None);
    }
    let magic = &block[0..4];
    if !is_csi_magic(magic) {
        return Ok(None);
    }
    let built = if block.len() >= 180 {
        long_rendition(block, little, facets, attributes, hex_room, repeated)?
    } else {
        short_rendition(block, little, facets, attributes).map(|item| (item, false))
    };
    Ok(built.map(|(item, budget_limited)| (stamp_block(item, block, place, repeated), budget_limited)))
}

fn long_rendition(block: &[u8], little: bool, facets: &BTreeMap<u16, String>, attributes: &[(u32, u32)], hex_room: &mut usize, repeated: bool) -> Result<Option<(Rendition, bool)>, String> {
    let mut stop: Option<String> = None;
    let built = (|| -> Option<(Rendition, bool)> {
    if block.len() < 180 {
        return None;
    }
    let version = u32_at(block, 4, little)?;
    if !(1..=32).contains(&version) {
        return None;
    }
    let width = u32_at(block, 12, little)?;
    let height = u32_at(block, 16, little)?;
    let scale = u32_at(block, 20, little)?;
    if width > 16_384 || height > 16_384 || scale > 10_000 {
        return None;
    }
    if std::str::from_utf8(&block[40..168]).is_err() {
        return None;
    }
    let tlv_len = u32_at(block, 168, little)? as usize;
    let declared_bitmaps = u32_at(block, 172, little)? as usize;
    let bitmap_partial = declared_bitmaps > MAX_BITMAPS;
    let bitmap_count = declared_bitmaps.min(MAX_BITMAPS);
    let bitmap_words = declared_bitmaps.checked_mul(4)?;
    let header_end = 180usize.checked_add(bitmap_words)?;
    let final_at = 176usize.checked_add(bitmap_words)?;
    let tlv_end = header_end.checked_add(tlv_len)?;
    if tlv_end > block.len() {
        return None;
    }
    let name = c_string(&block[40..168]);
    let flags = u32_at(block, 8, little)?;
    let pixel_format = fourcc_name(&block[24..28]);
    let color_space = u32_at(block, 28, little)?;
    let color_id = color_space & 0xf;
    let layout = u16_at(block, 36, little)?;
    let mut bitmap_lengths = Vec::with_capacity(bitmap_count);
    for index in 0..bitmap_count {
        let at = 180usize.checked_add(index.checked_mul(4)?)?;
        bitmap_lengths.push(n_u64(u32_at(block, at, little)? as u64));
    }
    let (tlvs, tlv_partial, budget_limited) = if repeated {
        (Vec::new(), false, false)
    } else {
        match parse_tlvs(&block[header_end..tlv_end], little, hex_room) {
            Ok(parsed) => parsed,
            Err(error) => {
                stop = Some(error);
                return None;
            }
        }
    };
    let payload = &block[tlv_end..];
    let final_len = u32_at(block, final_at, little)?;
    let bitmap_short = u64::from(final_len) > payload.len() as u64;
    let (payload_meta, color_partial) = if repeated {
        (Vec::new(), false)
    } else {
        payload_fields(payload, layout)
    };
    let asset_name = facet_name(facets, attributes).or_else(|| name.clone());
    let mut fields = vec![
        ("Tag", s(if magic_is_csi(&block[0..4]) { "CTSI" } else { "CSI" })),
        ("Version", n_u64(version as u64)),
        ("Name", name.clone().map(|value| s(&value)).unwrap_or(Null)),
        ("RenditionName", name.clone().map(|value| s(&value)).unwrap_or(Null)),
        ("PixelWidth", n_u64(width as u64)),
        ("PixelHeight", n_u64(height as u64)),
        ("Scale", n_u64(scale as u64)),
        ("Flags", n_u64(flags as u64)),
        ("FlagBits", flag_bits(flags)),
        ("PixelFormat", s(&pixel_format)),
        ("ColorSpaceID", n_u64(color_id as u64)),
        ("ColorSpace", s(color_space_name(color_id))),
        ("ModificationTime", n_u64(u32_at(block, 32, little)? as u64)),
        ("Layout", n_u64(layout as u64)),
        ("LayoutName", s(layout_name(layout))),
        ("Attributes", Arr(attributes.iter().map(|(id, value)| attribute_obj(*id, *value)).collect())),
        ("BitmapCount", n_u64(declared_bitmaps as u64)),
        ("BitmapLengths", Arr(bitmap_lengths)),
        ("BitmapPartial", flag(bitmap_partial)),
        ("BitmapDataLength", n_u64(u64::from(final_len))),
        ("BitmapLengthPartial", flag(bitmap_short)),
        ("Tlvs", if repeated { Null } else { Arr(tlvs) }),
        ("TlvPartial", flag(tlv_partial)),
        ("ColorComponentsPartial", flag(color_partial)),
        ("PayloadIncluded", flag(false)),
    ];
    fields.extend(payload_meta);
    Some((record(if asset_name.is_some() || name.is_some() { "rendition" } else { "catalog" }, asset_name, name, obj(fields)), budget_limited))
    })();
    if let Some(error) = stop {
        return Err(error);
    }
    Ok(built)
}

fn short_rendition(block: &[u8], little: bool, facets: &BTreeMap<u16, String>, attributes: &[(u32, u32)]) -> Option<Rendition> {
    if block.len() < 156 {
        return None;
    }
    let version = u32_at(block, 4, little)?;
    let flags = u32_at(block, 8, little)?;
    let width = u32_at(block, 12, little)?;
    let height = u32_at(block, 16, little)?;
    let scale = u32_at(block, 20, little)?;
    let pixel_format = u32_at(block, 24, little)?;
    if !(1..=8).contains(&version) || width > 16_384 || height > 16_384 || !matches!(scale, 0 | 1 | 2 | 3 | 100 | 200 | 300) {
        return None;
    }
    let name_field = &block[28..156];
    let stop = name_field.iter().position(|byte| *byte == 0)?;
    let name = std::str::from_utf8(&name_field[..stop]).ok().filter(|text| !text.is_empty()).map(|text| text.to_string());
    let asset_name = facet_name(facets, attributes).or_else(|| name.clone());
    let metadata = obj(vec![
        ("Tag", s(if magic_is_csi(&block[0..4]) { "CTSI" } else { "CSI" })),
        ("Version", n_u64(version as u64)),
        ("Name", name.clone().map(|value| s(&value)).unwrap_or(Null)),
        ("RenditionName", name.clone().map(|value| s(&value)).unwrap_or(Null)),
        ("PixelWidth", n_u64(width as u64)),
        ("PixelHeight", n_u64(height as u64)),
        ("Scale", n_u64(scale as u64)),
        ("Flags", n_u64(flags as u64)),
        ("PixelFormat", n_u64(pixel_format as u64)),
        ("Attributes", Arr(attributes.iter().map(|(id, value)| attribute_obj(*id, *value)).collect())),
        ("CsiHeaderPartial", flag(true)),
        ("PayloadIncluded", flag(false)),
    ]);
    Some(record(if name.is_some() || asset_name.is_some() { "rendition" } else { "catalog" }, asset_name, name, metadata))
}

fn is_csi_magic(magic: &[u8]) -> bool {
    let Some(magic) = magic.get(..4) else { return false };
    matches!(magic, b"ISTC" | b"CTSI" | b"CSI " | b" ISC")
}

fn magic_is_csi(magic: &[u8]) -> bool {
    matches!(magic, b"ISTC" | b"CTSI")
}

fn facet_name(facets: &BTreeMap<u16, String>, attributes: &[(u32, u32)]) -> Option<String> {
    let id = attributes.iter().find(|(attr, _)| *attr == 17).map(|(_, value)| *value as u16)?;
    facets.get(&id).cloned()
}

fn parse_tlvs(bytes: &[u8], little: bool, hex_room: &mut usize) -> Result<(Vec<Json>, bool, bool), String> {
    let mut out = Vec::new();
    let mut at = 0usize;
    let mut partial = false;
    let mut budget_limited = false;
    while out.len() < MAX_TLV {
        plist::check_deadline()?;
        let Some(header_end) = at.checked_add(8) else { break };
        if header_end > bytes.len() {
            break;
        }
        let Some(kind) = u32_at(bytes, at, little) else { break };
        let Some(length) = u32_at(bytes, at + 4, little) else { break };
        let length = length as usize;
        let next = match at.checked_add(8).and_then(|start| start.checked_add(length)) {
            Some(next) if next <= bytes.len() => next,
            _ => {
                partial = true;
                break;
            }
        };
        let value = &bytes[at + 8..next];
        let mut fields = vec![
            ("type", n_u64(kind as u64)),
            ("name", s(tlv_name(kind))),
            ("length", n_u64(length as u64)),
            ("sha256", s(&plist::sha256(value))),
        ];
        let mut represented = value.is_empty();
        if let Some(text) = std::str::from_utf8(value).ok().filter(|text| !text.is_empty() && value.len() <= 256 && !text.chars().any(|ch| ch.is_control() && ch != '\n')) {
            fields.push(("text", s(text)));
            represented = true;
        } else if !value.is_empty() {
            let embed_bytes = if value.len() <= MAX_EMBEDDED_BLOCK { value.len() } else { RAW_PREFIX };
            let embed_chars = embed_bytes.saturating_mul(2);
            let take_chars = embed_chars.min(*hex_room);
            let take_bytes = take_chars / 2;
            if take_chars < embed_chars {
                budget_limited = true;
            }
            let (prefix, truncated) = hex_prefix(value, take_bytes);
            *hex_room = hex_room.saturating_sub(prefix.len());
            fields.push(("hex", s(&prefix)));
            fields.push(("hex_truncated", flag(truncated)));
            represented = !truncated;
        }
        if !represented {
            partial = true;
        }
        if kind == 1010 && value.len() >= 30 {
            if let (Some(x), Some(y), Some(w), Some(h)) = (u32_at(value, 8, little), u32_at(value, 12, little), u32_at(value, 16, little), u32_at(value, 20, little)) {
                fields.push(("crop_x", n_u64(x as u64)));
                fields.push(("crop_y", n_u64(y as u64)));
                fields.push(("crop_width", n_u64(w as u64)));
                fields.push(("crop_height", n_u64(h as u64)));
            }
        }
        out.push(obj(fields));
        at = next;
    }
    if at != bytes.len() {
        partial = true;
    }
    if out.len() >= MAX_TLV && at != bytes.len() {
        partial = true;
    }
    Ok((out, partial, budget_limited))
}

fn push_color_extension(fields: &mut Vec<(&str, Json)>, payload: &[u8], little: bool, declared: usize) {
    let Some(start) = declared.checked_mul(8).and_then(|bytes| bytes.checked_add(16)) else {
        fields.push(("ColorExtensionPartial", flag(true)));
        return;
    };
    let Some(marker) = payload.get(start..start + 4) else {
        fields.push(("ColorExtensionPartial", flag(true)));
        return;
    };
    let marker_ok = marker == b"COLR" || marker == b"RLOC";
    fields.push(("ColorExtensionMarker", fourcc_text(marker)));
    let encoding = u32_at(payload, start + 4, little);
    let name_len = u32_at(payload, start + 8, little);
    if let Some(encoding) = encoding {
        fields.push(("ColorEncoding", n_u64(encoding as u64)));
    }
    let Some(name_len) = name_len else {
        fields.push(("ColorExtensionPartial", flag(true)));
        return;
    };
    fields.push(("ColorNameLength", n_u64(name_len as u64)));
    let Some(name_at) = start.checked_add(12) else {
        fields.push(("ColorExtensionPartial", flag(true)));
        return;
    };
    let Some(name_end) = name_at.checked_add(name_len as usize) else {
        fields.push(("ColorExtensionPartial", flag(true)));
        return;
    };
    if !marker_ok || encoding.is_none() || name_end > payload.len() {
        fields.push(("ColorExtensionPartial", flag(true)));
        if let Some(prefix) = payload.get(name_at..payload.len().min(name_at.saturating_add(RAW_PREFIX))) {
            if let Ok(text) = std::str::from_utf8(prefix) {
                if !text.is_empty() {
                    fields.push(("ColorName", s(text)));
                }
            }
        }
        return;
    }
    let name = &payload[name_at..name_end];
    match std::str::from_utf8(name) {
        Ok(text) => fields.push(("ColorName", s(text))),
        Err(_) => {
            fields.push(("ColorExtensionPartial", flag(true)));
            let (hex, _) = hex_prefix(name, name.len().min(RAW_PREFIX));
            fields.push(("ColorNameHex", s(&hex)));
        }
    }
}

fn payload_fields(payload: &[u8], layout: u16) -> (Vec<(&str, Json)>, bool) {
    let mut fields = vec![
        ("PayloadLength", n_u64(payload.len() as u64)),
        ("PayloadSha256", s(&plist::sha256(payload))),
    ];
    let mut partial = false;
    let color_layout = layout == COLOR_LAYOUT;
    if payload.len() < 4 {
        if color_layout {
            fields.push(("ColorHeaderPartial", flag(true)));
        } else if !payload.is_empty() {
            fields.push(("PayloadHeaderPartial", flag(true)));
        }
        return (fields, partial);
    }
    let tag = &payload[0..4];
    if let Some(text) = printable_fourcc(tag) {
        fields.push(("PayloadTagRaw", s(&text)));
    }
    if color_layout && normalize_tag(tag) != Some("COLR") {
        fields.push(("ColorHeaderPartial", flag(true)));
    }
    if let Some(name) = normalize_tag(tag) {
        fields.push(("PayloadTag", s(name)));
        let little = tag_is_reversed(tag);
        if name == "COLR" {
            // The color header is tag, version, color space, and component count.
            if payload.len() < 16 {
                fields.push(("ColorHeaderPartial", flag(true)));
            }
            let mut space_flags = 0u32;
            let mut declared_n = 0usize;
            let mut saw_declared = false;
            if payload.len() >= 8 {
                if let Some(version) = u32_at(payload, 4, little) {
                    fields.push(("PayloadVersion", n_u64(version as u64)));
                }
            }
            if payload.len() >= 12 {
                if let Some(space) = u32_at(payload, 8, little) {
                    space_flags = space;
                    fields.push(("PayloadColorSpaceID", n_u64(space as u64)));
                }
            }
            if payload.len() >= 16 {
                if let Some(declared) = u32_at(payload, 12, little) {
                    saw_declared = true;
                    declared_n = declared as usize;
                    let available = payload.len().saturating_sub(16) / 8;
                    let emit = declared_n.min(MAX_COLOR_COMPONENTS).min(available);
                    let mut components = Vec::new();
                    for index in 0..emit {
                        let at = 16 + index * 8;
                        if let Some(bits) = payload.get(at..at + 8).and_then(|bits| <[u8; 8]>::try_from(bits).ok()) {
                            let raw = if little { u64::from_le_bytes(bits) } else { u64::from_be_bytes(bits) };
                            components.push(s(&format!("{}", f64::from_bits(raw))));
                        }
                    }
                    if components.len() < declared_n {
                        partial = true;
                    }
                    fields.push(("ColorComponentCount", n_u64(declared as u64)));
                    fields.push(("ColorComponents", Arr(components)));
                }
            }
            if space_flags & 0x700 == COLOR_EXTENDED {
                if saw_declared {
                    push_color_extension(&mut fields, payload, little, declared_n);
                } else {
                    fields.push(("ColorExtensionPartial", flag(true)));
                }
            }
        } else if name == "CELM" {
            // Tag, flags, compression, and raw length are four header words.
            if payload.len() < 16 {
                fields.push(("PayloadHeaderPartial", flag(true)));
            }
            if payload.len() >= 8 {
                if let Some(flags) = u32_at(payload, 4, little) {
                    fields.push(("PayloadFlags", n_u64(flags as u64)));
                }
            }
            if payload.len() >= 12 {
                if let Some(compression) = u32_at(payload, 8, little) {
                    fields.push(("Compression", n_u64(compression as u64)));
                    fields.push(("CompressionName", s(compression_name(compression))));
                }
            }
            if payload.len() >= 16 {
                if let Some(raw_len) = u32_at(payload, 12, little) {
                    fields.push(("DeclaredLength", n_u64(raw_len as u64)));
                    let available = payload.len().saturating_sub(16) as u64;
                    if u64::from(raw_len) > available {
                        fields.push(("PayloadLengthPartial", flag(true)));
                    }
                }
            }
        } else if payload.len() < 12 {
            fields.push(("PayloadHeaderPartial", flag(true)));
        } else {
            if let Some(version) = u32_at(payload, 4, little) {
                fields.push(("PayloadVersion", n_u64(version as u64)));
            }
            if let Some(declared) = u32_at(payload, 8, little) {
                fields.push(("DeclaredLength", n_u64(declared as u64)));
                let available = payload.len().saturating_sub(12) as u64;
                if u64::from(declared) > available {
                    fields.push(("PayloadLengthPartial", flag(true)));
                }
            }
        }
    }
    (fields, partial)
}

fn tag_is_reversed(tag: &[u8]) -> bool {
    matches!(tag, b"DWAR" | b"MLEC" | b"RLOC" | b"GGRA")
}

fn normalize_tag(tag: &[u8]) -> Option<&'static str> {
    match tag {
        b"RAWD" | b"DWAR" => Some("RAWD"),
        b"CELM" | b"MLEC" => Some("CELM"),
        b"COLR" | b"RLOC" => Some("COLR"),
        b"ARGG" | b"GGRA" => Some("ARGG"),
        _ => None,
    }
}

fn flag_bits(flags: u32) -> Json {
    obj(vec![
        ("HeaderFlaggedFPO", flag(flags & 1 != 0)),
        ("ExcludedFromContrastFilter", flag(flags & 2 != 0)),
        ("VectorBased", flag(flags & 4 != 0)),
        ("Opaque", flag(flags & 8 != 0)),
        ("BitmapEncoding", n_u64(((flags >> 4) & 0xf) as u64)),
        ("OptOutOfThinning", flag(flags & (1 << 8) != 0)),
        ("Flippable", flag(flags & (1 << 9) != 0)),
        ("Tintable", flag(flags & (1 << 10) != 0)),
        ("PreservedVectorRepresentation", flag(flags & (1 << 11) != 0)),
    ])
}

fn attribute_obj(id: u32, value: u32) -> Json {
    let mut fields = vec![
        ("identifier", n_u64(id as u64)),
        ("name", s(&attribute_name(id))),
        ("value", n_u64(value as u64)),
    ];
    if let Some(label) = attribute_label(id, value) {
        fields.push(("label", s(label)));
    }
    obj(fields)
}

fn attribute_name(id: u32) -> String {
    if id == UNDECLARED_ATTRIBUTE {
        return "Undeclared".to_string();
    }
    match id {
        0 => "ThemeLook",
        1 => "Element",
        2 => "Part",
        3 => "Size",
        4 => "Direction",
        5 => "Placeholder",
        6 => "Value",
        7 => "Appearance",
        8 => "Dimension1",
        9 => "Dimension2",
        10 => "State",
        11 => "Layer",
        12 => "Scale",
        13 => "Localization",
        14 => "PresentationState",
        15 => "Idiom",
        16 => "Subtype",
        17 => "Identifier",
        18 => "PreviousValue",
        19 => "PreviousState",
        20 => "HorizontalSizeClass",
        21 => "VerticalSizeClass",
        22 => "MemoryClass",
        23 => "GraphicsClass",
        24 => "DisplayGamut",
        25 => "DeploymentTarget",
        26 => "GlyphWeight",
        27 => "GlyphSize",
        _ => return format!("Unknown{id}"),
    }
    .to_string()
}

fn attribute_label(id: u32, value: u32) -> Option<&'static str> {
    match (id, value) {
        (12, 1) => Some("1x"),
        (12, 2) => Some("2x"),
        (12, 3) => Some("3x"),
        (15, 0) => Some("universal"),
        (15, 1) => Some("phone"),
        (15, 2) => Some("pad"),
        (15, 3) => Some("tv"),
        (15, 4) => Some("car"),
        (15, 5) => Some("watch"),
        (15, 6) => Some("mac"),
        (24, 0) => Some("srgb"),
        (24, 1) => Some("display-p3"),
        _ => None,
    }
}

fn color_space_name(id: u32) -> &'static str {
    match id {
        0 => "sRGB",
        1 => "GrayGamma22",
        2 => "DisplayP3",
        3 => "ExtendedRangeSRGB",
        4 => "ExtendedLinearSRGB",
        5 => "ExtendedGray",
        _ => "unknown",
    }
}

fn layout_name(id: u16) -> &'static str {
    match id {
        7 => "TextEffect",
        9 => "Vector",
        10 => "OnePartFixedSize",
        11 => "OnePartTile",
        12 => "OnePartScale",
        20 => "ThreePartHorizontalTile",
        21 => "ThreePartHorizontalScale",
        22 => "ThreePartHorizontalUniform",
        23 => "ThreePartVerticalTile",
        24 => "ThreePartVerticalScale",
        25 => "ThreePartVerticalUniform",
        30 => "NinePartTile",
        31 => "NinePartScale",
        32 => "NinePartHorizontalUniformVerticalScale",
        33 => "NinePartHorizontalScaleVerticalUniform",
        34 => "NinePartEdgesOnly",
        40 => "ManyPart",
        50 => "AnimationFilmstrip",
        1000 => "Data",
        1001 => "ExternalLink",
        1002 => "LayerStack",
        1003 => "InternalReference",
        1004 => "PackedImage",
        1005 => "NamedContent",
        1006 => "ThinningPlaceholder",
        1007 => "Texture",
        1008 => "TextureImage",
        1009 => "Color",
        1010 => "MultisizeImage",
        1011 => "LayerReference",
        1012 => "ContentRendition",
        1013 => "RecognitionObject",
        _ => "unknown",
    }
}

fn tlv_name(kind: u32) -> &'static str {
    match kind {
        1001 => "slices",
        1002 => "samples",
        1003 => "metrics",
        1004 => "compositing",
        1005 => "metadata",
        1006 => "orientation",
        1007 => "row-bytes",
        1008 => "external-link",
        1009 => "frame",
        1010 => "internal-link",
        1011 => "alpha-crop",
        1012 => "layer-reference",
        1013 => "packed-names",
        1014 => "texture",
        1015 => "physical-size",
        1016 => "properties",
        1017 => "transformation",
        _ => "unknown",
    }
}

fn compression_name(id: u32) -> &'static str {
    match id {
        0 => "uncompressed",
        1 => "rle",
        2 => "zip",
        3 => "lzvn",
        4 => "lzfse",
        5 => "jpeg-lzfse",
        6 => "blurred",
        7 => "astc",
        8 => "palette-img",
        9 => "hevc",
        10 => "deepmap-lzfse",
        11 => "deepmap2",
        12 => "dxtc",
        _ => "unknown",
    }
}

fn fourcc_name(bytes: &[u8]) -> String {
    if bytes.len() < 4 {
        return String::new();
    }
    let raw = &bytes[0..4];
    if let Some(text) = printable_fourcc(raw) {
        return match text.as_str() {
            "BGRA" => "ARGB".to_string(),
            " 8AG" => "GA8 ".to_string(),
            other => other.to_string(),
        };
    }
    hex_bytes(raw)
}

fn fourcc_text(bytes: &[u8]) -> Json {
    if let Some(text) = printable_fourcc(bytes) {
        s(&text)
    } else {
        s(&hex_bytes(bytes))
    }
}

fn printable_fourcc(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 4 || !bytes[..4].iter().all(|byte| (0x20..0x7f).contains(byte)) {
        return None;
    }
    Some(std::str::from_utf8(&bytes[..4]).ok()?.to_string())
}

struct DecodedKey {
    attributes: Vec<(u32, u32)>,
    short: bool,
    extra: bool,
    bare: bool,
    unaligned: bool,
}

fn key_attributes(key: &[u8], tokens: &[u32], little: bool, format_present: bool) -> DecodedKey {
    let slots = key.len() / 2;
    let unaligned = key.len() % 2 != 0;
    let emit = slots.min(MAX_ATTRIBUTES);
    let mut attributes = Vec::with_capacity(emit);
    let mut short = tokens.len() > slots || tokens.len() > MAX_ATTRIBUTES || slots > MAX_ATTRIBUTES;
    for index in 0..emit {
        let Some(value) = u16_at(key, index.saturating_mul(2), little) else {
            short = true;
            break;
        };
        let id = tokens.get(index).copied().unwrap_or(UNDECLARED_ATTRIBUTE);
        attributes.push((id, value as u32));
    }
    DecodedKey {
        attributes,
        short,
        extra: format_present && slots > tokens.len(),
        bare: !format_present && (slots > 0 || unaligned),
        unaligned,
    }
}

fn read_pointers(bytes: &[u8], offset: usize, declared: usize, budget: &mut usize) -> Result<Vec<(usize, usize)>, String> {
    plist::check_deadline()?;
    if offset.checked_add(4).map(|end| end > bytes.len()).unwrap_or(true) {
        return Err("Catalog block index is outside the file".into());
    }
    let count = be_u32(bytes, offset)? as usize;
    if count > MAX_POINTERS || count > *budget {
        return Err("Catalog block index is too large".into());
    }
    let needed = count.checked_mul(8).and_then(|size| size.checked_add(4)).ok_or("Catalog block index is too large")?;
    if needed > declared {
        return Err("Catalog block index is truncated".into());
    }
    if declared > 0 && offset.checked_add(declared).map(|end| end > bytes.len()).unwrap_or(true) {
        return Err("Catalog block index is outside the file".into());
    }
    if offset.checked_add(needed).map(|end| end > bytes.len()).unwrap_or(true) {
        return Err("Catalog block index is truncated".into());
    }
    *budget -= count;
    let mut pointers = Vec::with_capacity(count);
    let mut at = offset.checked_add(4).ok_or("Catalog block index is outside the file")?;
    for _ in 0..count {
        plist::check_deadline()?;
        let next = at.checked_add(8).ok_or("Catalog block pointer is truncated")?;
        if next > bytes.len() {
            return Err("Catalog block pointer is truncated".into());
        }
        let address = be_u32(bytes, at)? as usize;
        let length = be_u32(bytes, at + 4)? as usize;
        if address == 0 && length == 0 {
            pointers.push((0, 0));
        } else if address == u32::MAX as usize && length == u32::MAX as usize {
            pointers.push((usize::MAX, usize::MAX));
        } else if address.checked_add(length).map(|end| end > bytes.len()).unwrap_or(true) {
            return Err("Catalog block extends outside the file".into());
        } else {
            pointers.push((address, length));
        }
        at = next;
    }
    Ok(pointers)
}

fn read_vars(bytes: &[u8], offset: usize, length: usize, budget: &mut usize) -> Result<Vec<(String, usize)>, String> {
    plist::check_deadline()?;
    let end = offset.checked_add(length).ok_or("Catalog variable table is outside the file")?;
    let count_end = offset.checked_add(4).ok_or("Catalog variable table is outside the file")?;
    if end > bytes.len() || count_end > bytes.len() {
        return Err("Catalog variable table is outside the file".into());
    }
    if count_end > end {
        return Err("Catalog variable table is truncated".into());
    }
    let count = be_u32(bytes, offset)? as usize;
    if count > MAX_VARS || count > *budget {
        return Err("Catalog variable table is too large".into());
    }
    let minimum = count.checked_mul(5).and_then(|size| size.checked_add(4)).ok_or("Catalog variable table is too large")?;
    if minimum > length {
        return Err("Catalog variable table is truncated".into());
    }
    *budget -= count;
    let mut at = count_end;
    let mut vars = Vec::new();
    for _ in 0..count {
        plist::check_deadline()?;
        let entry_end = at.checked_add(5).ok_or("Catalog variable entry is truncated")?;
        if entry_end > end {
            return Err("Catalog variable entry is truncated".into());
        }
        let index = be_u32(bytes, at)? as usize;
        let name_len = bytes[at + 4] as usize;
        at = entry_end;
        let name_end = at.checked_add(name_len).ok_or("Catalog variable name is truncated")?;
        if name_end > end {
            return Err("Catalog variable name is truncated".into());
        }
        let name = std::str::from_utf8(&bytes[at..name_end]).map_err(|_| "Catalog variable name is not UTF-8")?;
        at = name_end;
        vars.push((name.to_string(), index));
    }
    Ok(vars)
}

fn collect_keys(value: &Json, depth: usize, nodes: &mut usize, stopped: &mut bool, found: &mut impl FnMut(&str, &str)) -> Result<(), String> {
    const FIELDS: &[&str] = &[
        "image", "imageName", "image_name", "resourceName", "resource_name", "assetName", "asset_name", "UIImageName", "NSImageName", "NSResourceName",
    ];
    plist::check_deadline()?;
    if *nodes >= MAX_PLIST_NODES || depth > MAX_PLIST_DEPTH {
        *stopped = true;
        return Ok(());
    }
    *nodes += 1;
    match value {
        Obj(map) => {
            for (key, child) in map {
                if FIELDS.contains(&key.as_str()) {
                    if let Ok(text) = child.text() {
                        if !text.is_empty() {
                            found(key, text);
                        }
                    }
                }
                collect_keys(child, depth + 1, nodes, stopped, found)?;
            }
        }
        Arr(items) => {
            for child in items {
                collect_keys(child, depth + 1, nodes, stopped, found)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn c_string(bytes: &[u8]) -> Option<String> {
    let stop = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    let text = std::str::from_utf8(&bytes[..stop]).ok()?.trim();
    if text.is_empty() { None } else { Some(text.to_string()) }
}

fn optional_text(bytes: &[u8]) -> Json {
    c_string(bytes).map(|text| s(&text)).unwrap_or(Null)
}

fn format_uuid(bytes: &[u8]) -> String {
    let hex = hex_bytes(bytes);
    if hex.len() < 32 {
        return hex;
    }
    format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32])
}

fn hex_prefix(bytes: &[u8], max: usize) -> (String, bool) {
    let take = bytes.len().min(max);
    (hex_bytes(&bytes[..take]), take < bytes.len())
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

fn be_u32(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let raw = bytes.get(offset..offset + 4).ok_or("Truncated catalog field")?;
    Ok(u32::from_be_bytes(raw.try_into().unwrap()))
}

fn be_u16(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let raw = bytes.get(offset..offset + 2).ok_or("Truncated catalog field")?;
    Ok(u16::from_be_bytes([raw[0], raw[1]]))
}

fn u32_at(bytes: &[u8], offset: usize, little: bool) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    let raw: [u8; 4] = raw.try_into().ok()?;
    Some(if little { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) })
}

fn u16_at(bytes: &[u8], offset: usize, little: bool) -> Option<u16> {
    let raw = bytes.get(offset..offset + 2)?;
    Some(if little { u16::from_le_bytes([raw[0], raw[1]]) } else { u16::from_be_bytes([raw[0], raw[1]]) })
}
