//! Compiled interface documents: length-prefixed archive tables and keyed archives.
//! Objects and connections are decoded. Classes are not loaded or executed.
#![allow(dead_code)]

use crate::ipa;
use crate::keyed_archive;
use crate::plist::{self, flag, n_i64, n_u64, obj, s, strings};
use crate::Json;
use crate::Json::{Arr, Bool, Null, Num, Obj, Str};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

pub const TOOLS: &[&str] = &["decode_interface_builder", "inspect_analysis_view"];

#[derive(Debug)]
struct NibObject {
    /// Index in the archive object table. Keyed-archive references use this id,
    /// including rows that are not themselves interface objects.
    archive_index: usize,
    class_name: Arc<str>,
    class_chain: Vec<Arc<str>>,
    values: BTreeMap<Arc<str>, Json>,
    /// Archive key order. A fixed name-key list is tried first. Other name-like keys follow this order.
    field_order: Vec<Arc<str>>,
}

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "decode_interface_builder" => decode(args),
        "inspect_analysis_view" => inspect_view(args),
        other => Err(format!("{other} is not provided by the interface archive reader")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

pub fn decode(args: &Json) -> Result<Json, String> {
    let _deadline = plist::begin_deadline(args)?;
    let requested_path = plist::opt_str(args, "path")?;
    let path = match crate::desktop_app::resolve_active_bundle_or_root(requested_path)? {
        Some(path) => path,
        None => PathBuf::from(match requested_path {
            Some(path) if !path.is_empty() => path,
            _ => return Err(crate::evidence_bundle::admission::no_app_with_message(
                "No document is open. Pass 'path' or call open_binary with a local path.",
            )),
        }),
    };
    let path = path.to_string_lossy().into_owned();
    let max_documents = plist::opt_i64(args, "max_documents", 64, 1, 64)? as usize;
    let max_objects = plist::opt_i64(args, "max_objects", 20_000, 1, 20_000)? as usize;
    let max_connections = plist::opt_i64(args, "max_connections", 40_000, 1, 40_000)? as usize;
    let summary = match plist::opt_str(args, "detail")? {
        None | Some("complete") => false,
        Some("summary") => true,
        Some(other) => return Err(format!("detail must be complete or summary; received {other}")),
    };
    let loaded = load_interface_members(&path)?;
    let path_used = loaded.path.as_str();
    let members = &loaded.members;
    let selected = select_documents(path_used, members)?;
    let mut documents = Vec::new();
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut truncated = false;
    let mut invalid_archives = Vec::new();
    let mut unreported_invalid_archives = 0usize;
    let mut coverage_rows = Vec::new();
    let mut attempted = 0usize;
    let mut archive_content_unexamined = false;
    let archive_object_unexamined = false;
    let mut limitations = vec![
        "Compiled interface classes are not instantiated. Unrecognized classes and unresolved handlers stay explicit.".to_string(),
        "NIBArchive class extensions are retained as unavailable fields. An unsupported value encoding is retained as an unavailable field and stops later values in that archive.".to_string(),
        "Object relationships are decoded from serialized references; runtime object creation and execution are not performed.".to_string(),
    ];
    if loaded.requested != loaded.path {
        limitations.push(format!(
            "Interface documents were read from the application bundle {} that contains {}.",
            loaded.path, loaded.requested
        ));
    }
    for (relative, bytes) in selected.iter().take(max_documents) {
        plist::check_deadline()?;
        attempted += 1;
        let decoded = match decode_one(relative, bytes) {
            Ok(decoded) => decoded,
            Err(error) => {
                plist::check_deadline()?;
                if invalid_archives.len() < 16 {
                    invalid_archives.push(if error.starts_with(relative) { error } else { format!("{relative}: {error}") });
                } else {
                    unreported_invalid_archives += 1;
                }
                continue;
            }
        };
        if decoded.partial || decoded.name_limited {
            truncated = true;
        }
        limitations.extend(decoded.limitations.iter().cloned());
        let prefix = format!("ib:{}:", json_string(relative));
        let root_id = format!("{prefix}root");
        let document_kind = if relative.to_ascii_lowercase().contains(".storyboardc") { "storyboard_scene" } else { "nib" };
        // Keyed archives keep every classed row. NIBArchive applies the serializer and connector filter.
        let retained_objects: Vec<&NibObject> = decoded.objects.iter()
            .filter(|object| decoded.keyed_archive || !is_filtered_object(object))
            .collect();
        let retained_ids: BTreeSet<usize> = retained_objects.iter().map(|object| object.archive_index).collect();
        let hierarchy = if decoded.keyed_archive {
            project_keyed_hierarchy(&decoded.objects, &decoded.keyed_table, decoded.keyed_roots.as_ref())
        } else {
            project_nib_hierarchy(&decoded.objects, &retained_ids, max_objects)
        };
        let mut graph_node_ids = BTreeSet::new();
        if nodes.len() < max_objects {
            nodes.push(node(
                &root_id,
                if document_kind == "nib" { "scene" } else { "storyboard" },
                relative,
                obj(vec![("document_kind", s(document_kind))]),
                relative,
                &decoded.sha256,
                "compiled document",
            ));
            graph_node_ids.insert(root_id.clone());
        } else {
            truncated = true;
        }
        let mut object_ids: BTreeMap<usize, String> = BTreeMap::new();
        let mut object_count = 0usize;
        let mut graph_name_bytes = 0usize;
        for object in retained_objects.iter() {
            plist::check_deadline()?;
            let index = object.archive_index;
            let name_charge = object.class_name.len().saturating_mul(2)
                + object.values.keys().map(|key| key.len()).sum::<usize>();
            if object_count >= max_objects || nodes.len() >= max_objects || graph_name_bytes.saturating_add(name_charge) > GRAPH_NAME_BUDGET {
                if graph_name_bytes.saturating_add(name_charge) > GRAPH_NAME_BUDGET {
                    if !limitations.iter().any(|item| item.contains("shared name budget")) {
                        limitations.push(NAME_BUDGET_LIMIT.to_string());
                    }
                }
                truncated = true;
                break;
            }
            graph_name_bytes = graph_name_bytes.saturating_add(name_charge);
            let id = format!("{prefix}object:[{}]", json_string(&index.to_string()));
            let presentation = if decoded.keyed_archive {
                keyed_object_presentation(&decoded.keyed_table, object)
            } else {
                nib_object_presentation(&decoded.objects, object)
            };
            let kind = match classify(&presentation.class_name, &object.class_chain) { "other" => "unknown", value => value };
            nodes.push(node(&id, kind, &presentation.name, Obj(presentation.attributes.into()), relative, &decoded.sha256, &format!("object {index}")));
            object_ids.insert(index, id);
            graph_node_ids.insert(format!("{prefix}object:[{}]", json_string(&index.to_string())));
            object_count += 1;
        }
        let collected = collect_document_connections(&decoded, max_connections);
        let mut hierarchy_dropped = 0usize;
        let mut hierarchy_truncated = false;
        for (parent, child) in hierarchy.edges.iter() {
            let from = parent.map(|id| object_node_id(&prefix, id)).unwrap_or_else(|| root_id.clone());
            let to = object_node_id(&prefix, *child);
            if !graph_node_ids.contains(&from) {
                hierarchy_dropped += 1;
                hierarchy_truncated = true;
                truncated = true;
                continue;
            }
            let to_known = graph_node_ids.contains(&to);
            if !to_known {
                hierarchy_dropped += 1;
                hierarchy_truncated = true;
                truncated = true;
            }
            let mut projected = edge(&format!("{prefix}hierarchy:[{},{}]", json_string(&from), json_string(&to)), &from, to_known.then_some(to.as_str()), "contains", relative, &decoded.sha256, &format!("hierarchy {child}"));
            if !to_known {
                if let Obj(fields) = &mut projected {
                    fields.insert("reason".into(), s("endpoint_omitted_by_object_limit"));
                }
            }
            edges.push(projected);
        }
        let connection_report = emit_document_connections(&mut nodes, &mut edges, &mut graph_node_ids, &prefix, relative, &decoded.sha256, &collected.connections, max_objects, max_connections, &mut truncated);
        let parser_objects = retained_objects.len();
        let object_omitted = parser_objects.saturating_sub(object_count);
        let record_count = collected.connections.len();
        let connection_examined = record_count.min(max_connections);
        let connection_excess = record_count.saturating_sub(max_connections);
        let connection_omitted = connection_excess.saturating_add(connection_report.omitted).saturating_add(collected.unresolved).saturating_add(collected.parser_omitted);
        let connection_count = record_count.saturating_add(collected.unresolved).saturating_add(collected.parser_omitted);
        if object_omitted > 0 || connection_omitted > 0 || hierarchy.omitted > 0 || hierarchy_dropped > 0 {
            truncated = true;
        }
        let unsupported = collected.connections.iter().any(|item| item.kind == "other");
        let connection_reason = if connection_report.object_limit {
            Some("object_limit_reached")
        } else if connection_excess > 0 || connection_report.limit_reached || connection_report.omitted > 0 || collected.parser_omitted > 0 {
            Some("connection_limit_reached")
        } else if collected.unresolved > 0 {
            Some("connection_unresolved")
        } else if unsupported {
            Some("unsupported_connection_type")
        } else if collected.empty_outlet_collection {
            Some("empty_outlet_collection_not_projected")
        } else {
            None
        };
        let hierarchy_reason = if hierarchy.omitted > 0 && decoded.keyed_archive {
            Some("archive_hierarchy_references_missing")
        } else if hierarchy.omitted > 0 {
            Some("serialized_view_hierarchy_incomplete")
        } else if hierarchy.edges.is_empty() {
            Some("archive_hierarchy_not_decoded")
        } else if hierarchy_truncated {
            Some("graph_limit_reached")
        } else if hierarchy.unexamined_registry {
            Some("nib_registry_parentage_unexamined")
        } else {
            None
        };
        let hierarchy_partial = hierarchy.omitted > 0 || hierarchy_truncated || hierarchy.unexamined_registry;
        let hierarchy_status = if hierarchy_partial {
            "partial"
        } else if hierarchy.edges.is_empty() {
            "unsupported"
        } else {
            "complete"
        };
        if hierarchy.unexamined_registry || collected.empty_outlet_collection {
            archive_content_unexamined = true;
            truncated = true;
        }
        if hierarchy.unexamined_registry {
            limitations.push(format!("{relative}: Serialized NSIBObjectData registry associations do not establish visual parentage."));
        }
        let class_examined = decoded.class_table_len;
        coverage_rows.push(coverage_row(
            &format!("objects:{relative}"),
            object_count,
            object_omitted,
            if object_omitted > 0 { Some("object_limit_reached") } else { None },
        ));
        coverage_rows.push(coverage_row(
            &format!("connections:{relative}"),
            connection_examined,
            connection_omitted,
            connection_reason,
        ));
        coverage_rows.push(facet_row(&format!("hierarchy:{relative}"), hierarchy_status, hierarchy_reason.is_some() || hierarchy_status == "unsupported", hierarchy_reason.unwrap_or("archive_hierarchy_not_decoded"), hierarchy.edges.len(), hierarchy.omitted.saturating_add(hierarchy_dropped)));
        coverage_rows.push(facet_row(&format!("classes:{relative}"), if class_examined > 0 { "complete" } else { "unsupported" }, class_examined == 0, "archive_class_table_not_decoded", class_examined, 0));
        documents.push(obj(vec![
            ("relative_path", s(relative)),
            ("archive_sha256", s(&decoded.sha256)),
            ("document_kind", s(document_kind)),
            ("object_count", n_u64(parser_objects as u64)),
            // Objects the parser dropped before the graph projection, and
            // whether value or class-extension expansion hit its budget.
            // `partial` already folds both into the document truncation bit.
            ("omitted_objects", n_u64(decoded.omitted_objects as u64)),
            ("expansion_limited", flag(decoded.expansion_limited)),
            ("connection_count", n_u64(connection_count as u64)),
            ("hierarchy_complete", flag(hierarchy_status == "complete")),
        ]));
    }
    let unattempted_documents = selected.len().saturating_sub(max_documents);
    let invalid_document_count = invalid_archives.len().saturating_add(unreported_invalid_archives);
    if unattempted_documents > 0 {
        truncated = true;
        limitations.push(format!("{unattempted_documents} interface document(s) were omitted by max_documents"));
    }
    if invalid_document_count > 0 {
        truncated = true;
        limitations.push(format!("Some Interface Builder archives could not be decoded: {}", invalid_archives.join("; ")));
    }
    if unreported_invalid_archives > 0 {
        limitations.push(format!("{unreported_invalid_archives} additional archive decode failure diagnostic(s) were not retained; reporting is bounded to 16 paths."));
    }
    let digest = members_digest(members)?;
    let node_count = nodes.len();
    let edge_count = edges.len();
    let document_count = documents.len();
    if unattempted_documents > 0 {
        coverage_rows.push(coverage_row("documents", max_documents, unattempted_documents, Some("document_limit_reached")));
    }
    let source_reason = if invalid_document_count > 0 { Some("one_or_more_archives_invalid") } else { None };
    let archive_reason = source_reason.or(if archive_content_unexamined { Some("serialized_archive_content_unexamined") } else { None });
    let archive_object_reason = source_reason.or(if archive_object_unexamined { Some("serialized_archive_content_unexamined") } else { None });
    if archive_reason.is_some() {
        truncated = true;
    }
    coverage_rows.push(facet_row("archive_decode", if archive_reason.is_some() { "partial" } else { "complete" }, archive_reason.is_some(), archive_reason.unwrap_or(""), attempted, unattempted_documents));
    coverage_rows.push(facet_row("archive_object_decode", if archive_object_reason.is_some() { "partial" } else { "complete" }, archive_object_reason.is_some(), archive_object_reason.unwrap_or(""), attempted, unattempted_documents));
    let coverage = Arr(coverage_rows);
    let provider = interface_provider();
    let graph = obj(vec![
        ("target_sha256", Null),
        ("provider", provider),
        ("nodes", Arr(nodes)),
        ("edges", Arr(edges)),
        ("coverage", coverage.clone()),
        ("truncated", flag(truncated)),
    ]);
    let mut complete = obj(vec![
        ("detail", s("complete")),
        ("target_sha256", s(&digest)),
        ("documents", Arr(documents.clone())),
        ("graph", graph),
        ("limitations", strings(&limitations)),
    ]);
    let evidence_id = format!("ev_{}", plist::sha256(&canonical_bytes(&complete)?));
    if let Obj(map) = &mut complete {
        map.insert("evidence_id".into(), s(&evidence_id));
    }
    let retained_bytes = json_resident_lower_bound(&complete)?;
    let retained = remember_interface(&evidence_id, &complete, retained_bytes)?;
    if !summary {
        if !retained {
            patch_unretained_record(&mut complete);
            if let Obj(map) = &mut complete {
                map.remove("evidence_id");
                if let Some(Arr(items)) = map.get_mut("limitations") {
                    items.push(s(UNRETAINED_NOTE));
                }
            }
        }
        return Ok(complete);
    }
    if !retained {
        truncated = true;
    }
    let mut summary_limitations = limitations;
    if retained {
        summary_limitations.push("Summary retains the complete interface graph in this process. normalized_result.parent_evidence_id addresses that record. inspect_analysis_view reads it with source kind retained-evidence and view kind interface-builder, paging the nodes, edges, or documents collection.".into());
    } else {
        summary_limitations.push(UNRETAINED_NOTE.to_string());
    }
    let mut summary_fields = vec![
        ("detail", s("summary")),
        ("target_sha256", s(&digest)),
        ("documents", Arr(documents)),
        ("graph", obj(vec![
            ("target_sha256", Null),
            ("provider", interface_provider()),
            ("coverage", coverage),
            ("truncated", flag(truncated)),
        ])),
        ("limitations", strings(&summary_limitations)),
    ];
    let mut normalized_fields = vec![
        ("kind", s("summary")),
        ("view", obj(vec![("kind", s("interface-builder"))])),
        ("parent_operation", s("decode_interface_builder")),
        ("target_sha256", s(&digest)),
        ("document_count", n_u64(document_count as u64)),
        ("node_count", n_u64(node_count as u64)),
        ("edge_count", n_u64(edge_count as u64)),
        ("truncated", flag(truncated)),
    ];
    if retained {
        summary_fields.insert(1, ("parent_evidence_id", s(&evidence_id)));
        normalized_fields.insert(2, ("parent_evidence_id", s(&evidence_id)));
    }
    summary_fields.insert(summary_fields.len() - 1, ("normalized_result", obj(normalized_fields)));
    let mut summary_value = obj(summary_fields);
    if !retained {
        patch_unretained_record(&mut summary_value);
    }
    Ok(summary_value)
}

#[derive(Debug)]
struct Decoded {
    sha256: String,
    objects: Vec<NibObject>,
    keyed_roots: Option<Json>,
    keyed_archive: bool,
    limitations: Vec<String>,
    partial: bool,
    omitted_objects: usize,
    name_limited: bool,
    expansion_limited: bool,
    /// Unique class-table names the original reports on the classes facet.
    class_table_len: usize,
    /// Raw keyed-archive rows by table index, including rows that are not objects.
    keyed_table: BTreeMap<usize, Json>,
}

fn decode_one(relative: &str, bytes: &[u8]) -> Result<Decoded, String> {
    plist::check_deadline()?;
    if bytes.starts_with(b"NIBArchive") {
        return decode_nib_archive(bytes);
    }
    if bytes.starts_with(b"bplist00") {
        return decode_binary_interface(relative, bytes);
    }
    if xml_plist_candidate(bytes)? {
        let parsed = plist::parse_plist(bytes).map_err(|error| format!("{relative}: {error}"))?;
        if is_keyed(&parsed.value) {
            let projected = keyed_archive::project(bytes, relative, None, 0, 20_000)?;
            return keyed_objects(bytes, projected);
        }
    }
    Err(format!("{relative} is not a recognized interface archive"))
}

fn decode_binary_interface(relative: &str, bytes: &[u8]) -> Result<Decoded, String> {
    if !binary_keyed_within_budget(bytes)? {
        return Err(format!("{relative} is not a recognized interface archive"));
    }
    let projected = keyed_archive::project(bytes, relative, None, 0, 20_000)?;
    keyed_objects(bytes, projected)
}

fn keyed_class_name<'a>(fields: &'a BTreeMap<String, Json>, class_names: &'a [Json]) -> &'a str {
    match fields.get("class_name") {
        Some(Str(name)) if !name.is_empty() => name.as_str(),
        Some(Num(raw)) => {
            let Ok(index) = raw.parse::<usize>() else { return "" };
            match class_names.get(index) {
                Some(Str(name)) => name.as_str(),
                _ => "",
            }
        }
        _ => "",
    }
}

fn is_keyed(value: &Json) -> bool {
    match value {
        Obj(map) => matches!(map.get("$archiver"), Some(Str(name)) if name == "NSKeyedArchiver") && matches!(map.get("$objects"), Some(Arr(_))),
        _ => false,
    }
}

fn keyed_objects(bytes: &[u8], projected: Json) -> Result<Decoded, String> {
    let Obj(map) = projected else {
        return Err("Keyed interface archive did not project an object".into());
    };
    let Some(Arr(rows)) = map.get("objects") else {
        return Err("Keyed interface archive is missing its object table".into());
    };
    let class_names = match map.get("class_names") {
        Some(Arr(items)) => items.as_slice(),
        _ => &[],
    };
    let (class_chains, class_table_len) = keyed_class_chains(bytes)?;
    let key_orders = archive_dictionary_key_orders(bytes);
    let mut keyed_table = BTreeMap::new();
    let mut objects = Vec::new();
    let mut limitations = match map.get("limitations") {
        Some(Arr(items)) => items.iter().filter_map(|item| match item {
            Str(text) => Some(text.clone()),
            _ => None,
        }).collect(),
        _ => Vec::new(),
    };
    let mut names = NameBudget::default();
    let mut shared: BTreeMap<String, Arc<str>> = BTreeMap::new();
    let mut seen_ids = BTreeSet::new();
    let mut omitted_objects = 0usize;
    let mut name_limited = false;
    let mut duplicate_index = false;
    for row in rows {
        plist::check_deadline()?;
        let Obj(fields) = row else { continue };
        let kind = match fields.get("kind") {
            Some(Str(kind)) => kind.as_str(),
            _ => "",
        };
        let Some(archive_index) = fields.get("id").and_then(json_index) else {
            if kind != "class-descriptor" {
                omitted_objects += 1;
                if !limitations.iter().any(|item| item.contains("without a table index")) {
                    limitations.push("A keyed archive row without a table index was omitted so a reference cannot attach to the wrong object.".into());
                }
            }
            continue;
        };
        keyed_table.insert(archive_index, fields.get("value").cloned().unwrap_or(Null));
        // Table index 0 is archived nil. Class descriptors and rows with no class are not objects.
        if archive_index == 0 || kind == "class-descriptor" {
            continue;
        }
        let has_class = matches!(fields.get("value"), Some(Obj(value)) if value.contains_key("$class"));
        let class_text = keyed_class_name(fields, class_names);
        if class_text.is_empty() && !has_class {
            continue;
        }
        if name_limited {
            omitted_objects += 1;
            continue;
        }
        if !seen_ids.insert(archive_index) {
            duplicate_index = true;
            omitted_objects += 1;
            continue;
        }
        let class_chain = fields.get("class_id")
            .and_then(json_index)
            .and_then(|id| class_chains.get(id))
            .cloned()
            .unwrap_or_default();
        let mut preview: Vec<&str> = Vec::new();
        if !class_text.is_empty() {
            preview.push(class_text);
        }
        preview.extend(class_chain.iter().map(|name| name.as_ref()));
        match fields.get("value") {
            Some(Obj(value)) => preview.extend(value.keys().map(String::as_str)),
            Some(_) => preview.push("value"),
            None => {}
        }
        if !names.admit_strs(&preview) {
            name_limited = true;
            omitted_objects += 1;
            continue;
        }
        let class_name = if class_text.is_empty() { Arc::from("") } else { intern_name(&mut shared, class_text) };
        let mut values = BTreeMap::new();
        match fields.get("value") {
            Some(Obj(value)) => {
                for (key, item) in value {
                    values.insert(intern_name(&mut shared, key), item.clone());
                }
            }
            Some(other) => {
                values.insert(intern_name(&mut shared, "value"), other.clone());
            }
            None => {}
        }
        let field_order = key_orders.get(archive_index).cloned().unwrap_or_default();
        objects.push(NibObject { archive_index, class_name, class_chain, values, field_order });
    }
    if name_limited && !limitations.iter().any(|item| item.contains("shared name budget")) {
        limitations.push(NAME_BUDGET_LIMIT.to_string());
    }
    if duplicate_index && !limitations.iter().any(|item| item.contains("repeated a table index")) {
        limitations.push("A keyed archive row repeated a table index and was omitted.".into());
    }
    let partial = matches!(map.get("truncated"), Some(Bool(true))) || name_limited || duplicate_index || omitted_objects > 0;
    Ok(Decoded {
        sha256: sha256_polled(bytes)?,
        objects,
        keyed_roots: map.get("roots").cloned(),
        keyed_archive: true,
        limitations,
        partial,
        omitted_objects,
        name_limited,
        expansion_limited: false,
        class_table_len,
        keyed_table,
    })
}

fn keyed_class_chains(bytes: &[u8]) -> Result<(Vec<Vec<Arc<str>>>, usize), String> {
    let parsed = plist::parse_plist(bytes)?;
    let Obj(archive) = parsed.value else { return Ok((Vec::new(), 0)) };
    let Some(Arr(objects)) = archive.get("$objects") else { return Ok((Vec::new(), 0)) };
    let mut chains = vec![Vec::new(); objects.len()];
    let mut class_names = BTreeSet::new();
    for (index, value) in objects.iter().enumerate() {
        if index % 32 == 0 {
            plist::check_deadline()?;
        }
        let Obj(fields) = value else { continue };
        let superclass_count = match fields.get("$classes") {
            Some(Arr(classes)) => classes.len(),
            _ => 0,
        };
        // A class table entry names $classname or lists $classes. Empty names are not reported.
        if fields.contains_key("$classname") || superclass_count > 0 {
            if let Some(Str(name)) = fields.get("$classname") {
                if !name.is_empty() {
                    class_names.insert(name.clone());
                }
            }
        }
        let Some(Arr(classes)) = fields.get("$classes") else { continue };
        chains[index] = classes.iter().filter_map(|class| match class {
            Str(name) if !name.is_empty() => Some(Arc::<str>::from(name.as_str())),
            _ => None,
        }).collect();
    }
    Ok((chains, class_names.len()))
}

fn decode_nib_archive(bytes: &[u8]) -> Result<Decoded, String> {
    plist::check_deadline()?;
    if bytes.len() < 10 || !bytes.starts_with(b"NIBArchive") {
        return Err("NIBArchive magic was not found".into());
    }
    if bytes.len() < 50 {
        return Err("NIBArchive header is truncated".into());
    }
    let format_version = u32_at(bytes, 10)?;
    if format_version != 1 {
        return Err(format!("Unsupported NIBArchive format version {format_version}"));
    }
    // REA reads the second header word as coder metadata without restricting its value.
    let _coder_version = u32_at(bytes, 14)?;
    let object_count = u32_at(bytes, 18)? as usize;
    let objects_offset = offset_at(bytes, 22)?;
    let key_count = u32_at(bytes, 26)? as usize;
    let keys_offset = offset_at(bytes, 30)?;
    let value_count = u32_at(bytes, 34)? as usize;
    let values_offset = offset_at(bytes, 38)?;
    let class_count = u32_at(bytes, 42)? as usize;
    let classes_offset = offset_at(bytes, 46)?;
    if !(50 <= objects_offset && objects_offset <= keys_offset && keys_offset <= values_offset && values_offset <= classes_offset && classes_offset <= bytes.len()) {
        return Err("NIBArchive table offsets are out of order".into());
    }
    require_fit(object_count, 20_000, keys_offset - objects_offset, 3, "object")?;
    require_fit(key_count, 100_000, values_offset - keys_offset, 1, "key")?;
    require_fit(value_count, 200_000, classes_offset - values_offset, 2, "value")?;
    require_fit(class_count, 20_000, bytes.len() - classes_offset, 2, "class")?;
    let keys = read_keys(bytes, keys_offset, values_offset, key_count)?;
    let classes = read_classes(bytes, classes_offset, bytes.len(), class_count)?;
    let rows = read_objects(bytes, objects_offset, keys_offset, object_count, value_count, class_count)?;
    reject_overlapping_ranges(&rows, value_count)?;
    let mut expansion = ExpansionBudget::for_input(bytes.len());
    let modes = extension_modes(&classes, &rows, &mut expansion)?;
    let (values, mut value_notes, values_expanded) = read_values(bytes, values_offset, classes_offset, value_count, key_count, object_count, &mut expansion)?;
    let expansion_limited = values_expanded || modes.iter().any(|mode| matches!(mode, ExtensionMode::Omitted));
    let mut objects = Vec::new();
    let mut name_budget = NameBudget::default();
    let mut omitted_objects = 0usize;
    let mut name_limited = false;
    let mut shared_holder = vec![None; classes.len()];
    for (archive_index, row) in rows.iter().enumerate() {
        plist::check_deadline()?;
        if name_limited {
            omitted_objects += 1;
            continue;
        }
        let class = classes.get(row.0);
        let class_name = class.map(|item| Arc::clone(&item.name)).unwrap_or_else(|| Arc::from(""));
        let value_end = row.1.checked_add(row.2).ok_or_else(|| format!("NIBArchive object value range overflows"))?;
        let mut admitted = Vec::new();
        if !class_name.is_empty() {
            admitted.push(Arc::clone(&class_name));
        }
        for (step, index) in (row.1..value_end).enumerate() {
            if step % 32 == 0 {
                plist::check_deadline()?;
            }
            let Some((key_index, _)) = values.get(&index) else { continue };
            let Some(key) = keys.get(*key_index) else { continue };
            admitted.push(Arc::clone(key));
        }
        if !name_budget.admit(&admitted) {
            name_limited = true;
            omitted_objects += 1;
            continue;
        }
        let mut fields = BTreeMap::new();
        let mut field_order = Vec::new();
        let mut repeated: BTreeMap<Arc<str>, Vec<Json>> = BTreeMap::new();
        for (step, index) in (row.1..value_end).enumerate() {
            if step % 32 == 0 {
                plist::check_deadline()?;
            }
            let Some((key_index, value)) = values.get(&index) else { continue };
            let Some(key) = keys.get(*key_index) else { continue };
            if let Some(existing) = repeated.get_mut(key) {
                existing.push(value.clone());
            } else if let Some(previous) = fields.remove(key) {
                repeated.insert(Arc::clone(key), vec![previous, value.clone()]);
            } else {
                field_order.push(Arc::clone(key));
                fields.insert(Arc::clone(key), value.clone());
            }
        }
        for (key, values) in repeated {
            fields.insert(key, Arr(values));
        }
        if let Some(class) = class {
            if let Some(value) = class_extension_value(bytes, class, modes[row.0], row.0, archive_index, &mut shared_holder)? {
                assign_owned(&mut fields, "$class_extensions", value)?;
            }
        }
        objects.push(NibObject { archive_index, class_name, class_chain: Vec::new(), values: fields, field_order });
    }
    let mut class_names = BTreeSet::new();
    for class in &classes {
        class_names.insert(normalized_class_name(&class.name).to_string());
    }
    let class_table_len = class_names.len();
    let mut limitations = vec![
        "NIBArchive class extensions are retained as unavailable fields. An unsupported value encoding is retained as an unavailable field and stops later values in that archive.".into(),
        "NIBArchive object relationships are decoded from serialized references; runtime object creation and execution are not performed.".into(),
    ];
    if name_limited {
        limitations.push(NAME_BUDGET_LIMIT.to_string());
    }
    if expansion_limited {
        limitations.push(EXPANSION_BUDGET_LIMIT.to_string());
    }
    let partial = !value_notes.is_empty() || name_limited || expansion_limited;
    limitations.append(&mut value_notes);
    Ok(Decoded {
        sha256: plist::sha256(bytes),
        objects,
        keyed_roots: None,
        keyed_archive: false,
        limitations,
        partial,
        omitted_objects,
        name_limited,
        expansion_limited,
        class_table_len,
        keyed_table: BTreeMap::new(),
    })
}

struct ClassRecord {
    name: Arc<str>,
    extension_at: usize,
    extension_count: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExtensionMode {
    Absent,
    Inline,
    Shared,
    Omitted,
}

const JSON_NUM_SLOT: usize = 24;
const JSON_TEXT_OVERHEAD: usize = 96;
const OUTPUT_COPIES: usize = 2;
const EXPANSION_ABSOLUTE: usize = 64 * 1024 * 1024;
const EXPANSION_RATIO: usize = 8;
const EXPANSION_FLOOR: usize = 64 * 1024;
const EXPANSION_BUDGET_LIMIT: &str = "Class-extension words or embedded data exceeded the expansion budget. Omitted values were not materialized.";
const RETAINED_BYTES_LIMIT: &str = "The interface record exceeds the retained-evidence byte budget and was not kept in this process.";
const UNRETAINED_NOTE: &str = "The decoded interface record was not stored in this process. Paging is unavailable.";

const NAME_BUDGET_LIMIT: &str = "Key and class-name copies exceeded the shared name budget. Later objects were not materialized.";
const GRAPH_NAME_BUDGET: usize = 64 * 1024 * 1024;
const NAME_BYTE_CEILING: usize = 64 * 1024 * 1024;

struct ExpansionBudget {
    allowance: usize,
    used: usize,
}

impl ExpansionBudget {
    fn for_input(len: usize) -> Self {
        let relative = len.saturating_mul(EXPANSION_RATIO).max(EXPANSION_FLOOR);
        Self { allowance: relative.min(EXPANSION_ABSOLUTE), used: 0 }
    }

    fn try_charge(&mut self, amount: usize) -> bool {
        if amount > self.allowance {
            return false;
        }
        match self.used.checked_add(amount) {
            Some(next) if next <= self.allowance => {
                self.used = next;
                true
            }
            _ => false,
        }
    }
}

fn extension_word_charge(words: usize, uses: usize) -> Option<usize> {
    words.checked_mul(JSON_NUM_SLOT)?.checked_mul(uses)?.checked_mul(OUTPUT_COPIES)
}

fn extension_modes(classes: &[ClassRecord], rows: &[(usize, usize, usize)], budget: &mut ExpansionBudget) -> Result<Vec<ExtensionMode>, String> {
    let mut uses = vec![0usize; classes.len()];
    for (index, row) in rows.iter().enumerate() {
        if index % 32 == 0 {
            plist::check_deadline()?;
        }
        uses[row.0] = uses[row.0].saturating_add(1);
    }
    let mut modes = Vec::with_capacity(classes.len());
    for (index, class) in classes.iter().enumerate() {
        if index % 32 == 0 {
            plist::check_deadline()?;
        }
        let copies = uses[index];
        if class.extension_count == 0 || copies == 0 {
            modes.push(ExtensionMode::Absent);
            continue;
        }
        if let Some(cost) = extension_word_charge(class.extension_count, copies) {
            if budget.try_charge(cost) {
                modes.push(ExtensionMode::Inline);
                continue;
            }
        }
        if let Some(cost) = extension_word_charge(class.extension_count, 1) {
            if budget.try_charge(cost) {
                modes.push(ExtensionMode::Shared);
                continue;
            }
        }
        modes.push(ExtensionMode::Omitted);
    }
    Ok(modes)
}

fn class_extension_value(bytes: &[u8], class: &ClassRecord, mode: ExtensionMode, class_index: usize, archive_index: usize, shared_holder: &mut [Option<usize>]) -> Result<Option<Json>, String> {
    match mode {
        ExtensionMode::Absent => Ok(None),
        ExtensionMode::Inline => Ok(Some(extension_words_value(extension_words(bytes, class)?))),
        ExtensionMode::Shared => {
            if let Some(holder) = shared_holder[class_index] {
                Ok(Some(extension_shared_ref(class.extension_count, holder)))
            } else {
                shared_holder[class_index] = Some(archive_index);
                Ok(Some(extension_words_value(extension_words(bytes, class)?)))
            }
        }
        ExtensionMode::Omitted => Ok(Some(extension_omitted(class.extension_count))),
    }
}

fn extension_words(bytes: &[u8], class: &ClassRecord) -> Result<Vec<Json>, String> {
    let byte_len = class.extension_count.checked_mul(4).ok_or_else(|| "NIBArchive class extension table overflows".to_string())?;
    let end = class.extension_at.checked_add(byte_len).ok_or_else(|| "NIBArchive class extension table overflows".to_string())?;
    let raw = bytes.get(class.extension_at..end).ok_or_else(|| "NIBArchive class extension values exceed the class table".to_string())?;
    let mut words = Vec::with_capacity(class.extension_count);
    for (slot, chunk) in raw.chunks_exact(4).enumerate() {
        if slot % 32 == 0 {
            plist::check_deadline()?;
        }
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        words.push(n_u64(u64::from(word)));
    }
    Ok(words)
}

fn extension_words_value(words: Vec<Json>) -> Json {
    obj(vec![
        ("$plist_type", s("unavailable")),
        ("encoding", s("class-extension")),
        ("words", Arr(words)),
    ])
}

fn extension_shared_ref(word_count: usize, holder: usize) -> Json {
    obj(vec![
        ("$plist_type", s("unavailable")),
        ("encoding", s("class-extension")),
        ("word_count", n_u64(word_count as u64)),
        ("retained_on_object", n_u64(holder as u64)),
    ])
}

fn extension_omitted(word_count: usize) -> Json {
    obj(vec![
        ("$plist_type", s("unavailable")),
        ("encoding", s("class-extension")),
        ("word_count", n_u64(word_count as u64)),
        ("reason", s("expansion-budget")),
    ])
}

#[derive(Default)]
struct NameBudget {
    bytes: usize,
    uses: BTreeMap<Arc<str>, usize>,
}

fn copy_cap(len: usize) -> usize {
    const SHORT: usize = 256;
    const OBJECT_CAP: usize = 20_000;
    const LONG_BYTES: usize = 256 * 1024;
    const LONG_COPIES: usize = 32;
    if len <= SHORT {
        OBJECT_CAP
    } else {
        LONG_BYTES.saturating_div(len.max(1)).clamp(1, LONG_COPIES)
    }
}

impl NameBudget {
    /// One distinct name is stored once. Further objects may refer to it until
    /// either the per-name copy cap or the shared byte ceiling is reached.
    fn admit(&mut self, names: &[Arc<str>]) -> bool {
        let mut batch: BTreeMap<Arc<str>, usize> = BTreeMap::new();
        for name in names {
            if name.is_empty() {
                continue;
            }
            batch.entry(Arc::clone(name)).or_insert(1);
        }
        let mut extra = 0usize;
        for (name, count) in &batch {
            let used = self.uses.get(name).copied().unwrap_or(0);
            if used.saturating_add(*count) > copy_cap(name.len()) {
                return false;
            }
            extra = extra.saturating_add(name.len().saturating_mul(*count));
        }
        if self.bytes.saturating_add(extra) > NAME_BYTE_CEILING {
            return false;
        }
        self.bytes = self.bytes.saturating_add(extra);
        for (name, count) in batch {
            *self.uses.entry(name).or_insert(0) += count;
        }
        true
    }

    fn admit_strs(&mut self, names: &[&str]) -> bool {
        let mut batch: BTreeMap<&str, usize> = BTreeMap::new();
        for name in names {
            if name.is_empty() {
                continue;
            }
            batch.entry(*name).or_insert(1);
        }
        let mut extra = 0usize;
        for (name, count) in &batch {
            let used = self.uses.get(*name).copied().unwrap_or(0);
            if used.saturating_add(*count) > copy_cap(name.len()) {
                return false;
            }
            extra = extra.saturating_add(name.len().saturating_mul(*count));
        }
        if self.bytes.saturating_add(extra) > NAME_BYTE_CEILING {
            return false;
        }
        self.bytes = self.bytes.saturating_add(extra);
        for (name, count) in batch {
            let key = match self.uses.get_key_value(name) {
                Some((existing, _)) => Arc::clone(existing),
                None => Arc::from(name),
            };
            *self.uses.entry(key).or_insert(0) += count;
        }
        true
    }
}

fn intern_name(pool: &mut BTreeMap<String, Arc<str>>, text: &str) -> Arc<str> {
    if let Some(found) = pool.get(text) {
        return Arc::clone(found);
    }
    let shared = Arc::<str>::from(text);
    pool.insert(text.to_string(), Arc::clone(&shared));
    shared
}

fn require_fit(count: usize, cap: usize, span: usize, minimum: usize, label: &str) -> Result<(), String> {
    if count > cap {
        return Err(format!("NIBArchive {label} count {count} exceeds {cap}"));
    }
    let need = count.checked_mul(minimum).ok_or_else(|| format!("NIBArchive {label} count overflows"))?;
    if need > span {
        return Err(format!("NIBArchive {label} count does not fit its table"));
    }
    Ok(())
}

fn reject_overlapping_ranges(rows: &[(usize, usize, usize)], value_count: usize) -> Result<(), String> {
    plist::check_deadline()?;
    let mut total = 0usize;
    let mut spans = Vec::with_capacity(rows.len());
    for (index, row) in rows.iter().enumerate() {
        if index % 32 == 0 {
            plist::check_deadline()?;
        }
        let start = row.1;
        let count = row.2;
        let end = start.checked_add(count).ok_or_else(|| format!("NIBArchive object {index} value range overflows"))?;
        total = total.checked_add(count).ok_or_else(|| "NIBArchive object value ranges overlap".to_string())?;
        if total > value_count {
            return Err("NIBArchive object value ranges overlap".into());
        }
        spans.push((start, end));
    }
    spans.sort_unstable();
    let mut cursor = 0usize;
    for (index, (start, end)) in spans.iter().enumerate() {
        if index % 32 == 0 {
            plist::check_deadline()?;
        }
        if *start < cursor {
            return Err("NIBArchive object value ranges overlap".into());
        }
        cursor = *end;
    }
    Ok(())
}

fn read_objects(bytes: &[u8], start: usize, end: usize, count: usize, value_count: usize, class_count: usize) -> Result<Vec<(usize, usize, usize)>, String> {
    let mut cursor = start;
    let mut rows = Vec::new();
    for index in 0..count {
        plist::check_deadline()?;
        let row_end = table_row_end(end, count, index, 3)?;
        let class_index = read_varint(bytes, &mut cursor, row_end)? as usize;
        let value_start = read_varint(bytes, &mut cursor, row_end)? as usize;
        let field_count = read_varint(bytes, &mut cursor, row_end)? as usize;
        if class_index >= class_count || value_start > value_count || field_count > value_count - value_start {
            return Err(format!("NIBArchive object {index} references an invalid table range"));
        }
        rows.push((class_index, value_start, field_count));
    }
    Ok(rows)
}

fn read_keys(bytes: &[u8], start: usize, end: usize, count: usize) -> Result<Vec<Arc<str>>, String> {
    let mut cursor = start;
    let mut keys = Vec::new();
    for index in 0..count {
        plist::check_deadline()?;
        let row_end = table_row_end(end, count, index, 1)?;
        let length = usize::try_from(read_varint(bytes, &mut cursor, row_end)?).map_err(|_| format!("NIBArchive key {index} name length is outside the key table"))?;
        let next = checked(cursor, length, row_end, &format!("key {index}"))?;
        let text = std::str::from_utf8(&bytes[cursor..next]).map_err(|_| format!("NIBArchive key {index} is not valid UTF-8"))?;
        cursor = next;
        keys.push(Arc::from(text));
    }
    Ok(keys)
}

fn read_classes(bytes: &[u8], start: usize, end: usize, count: usize) -> Result<Vec<ClassRecord>, String> {
    let mut cursor = start;
    let mut classes = Vec::new();
    // Fallback indices are a count followed by that many little-endian words.
    // The words must fit in the class table. Copies materialized into objects are
    // charged to the archive expansion budget, separately from this span check.
    let table_bytes = end.saturating_sub(start);
    let mut extension_bytes = 0usize;
    for index in 0..count {
        plist::check_deadline()?;
        let row_end = table_row_end(end, count, index, 2)?;
        let length = usize::try_from(read_varint(bytes, &mut cursor, row_end)?).map_err(|_| format!("NIBArchive class {index} name length is outside the class table"))?;
        let extra = read_varint(bytes, &mut cursor, row_end)?;
        let word_count = usize::try_from(extra).map_err(|_| format!("NIBArchive class {index} extension table overflows"))?;
        let words = word_count.checked_mul(4).ok_or_else(|| format!("NIBArchive class {index} extension table overflows"))?;
        extension_bytes = extension_bytes.checked_add(words).ok_or_else(|| format!("NIBArchive class {index} extension table overflows"))?;
        if extension_bytes > table_bytes {
            return Err(format!("NIBArchive class {index} extension values exceed the class table"));
        }
        let extension_at = cursor;
        let words_end = checked(cursor, words, row_end, &format!("class {index} extension values"))?;
        let name_end = checked(words_end, length, row_end, &format!("class {index}"))?;
        cursor = name_end;
        let text = std::str::from_utf8(&bytes[words_end..name_end]).map_err(|_| format!("NIBArchive class {index} is not valid UTF-8"))?;
        classes.push(ClassRecord { name: Arc::from(text.trim_end_matches('\0')), extension_at, extension_count: word_count });
    }
    Ok(classes)
}

fn read_values(bytes: &[u8], start: usize, end: usize, count: usize, key_count: usize, object_count: usize, budget: &mut ExpansionBudget) -> Result<(BTreeMap<usize, (usize, Json)>, Vec<String>, bool), String> {
    let mut cursor = start;
    let mut values = BTreeMap::new();
    let mut notes = Vec::new();
    let mut expansion_limited = false;
    for index in 0..count {
        plist::check_deadline()?;
        let row_end = table_row_end(end, count, index, 2)?;
        let key_index = read_varint(bytes, &mut cursor, row_end)? as usize;
        if key_index >= key_count {
            return Err(format!("NIBArchive value {index} references an invalid key"));
        }
        if cursor >= row_end {
            return Err(format!("NIBArchive value {index} type is outside its table"));
        }
        let kind = bytes[cursor];
        cursor += 1;
        let (width, variable) = match kind {
            0 | 1 | 2 | 3 | 6 | 7 | 10 => (1 << (if kind <= 3 { kind } else if kind == 6 { 2 } else if kind == 7 { 3 } else { 2 }), false),
            4 | 5 | 9 => (0, false),
            8 => (0, true),
            other => {
                values.insert(index, (key_index, obj(vec![
                    ("$plist_type", s("unavailable")),
                    ("encoding", s("unsupported-value")),
                    ("type_code", n_u64(other as u64)),
                ])));
                notes.push(format!("NIBArchive value {index} uses unsupported type {other}; later values in this archive were not decoded"));
                return Ok((values, notes, expansion_limited));
            }
        };
        let length = if variable { read_varint(bytes, &mut cursor, row_end)? as usize } else { width };
        let payload = cursor;
        cursor = checked(payload, length, row_end, &format!("value {index}"))?;
        let value = match kind {
            0 => n_i64(bytes[payload] as i8 as i64),
            1 => n_i64(i16::from_le_bytes(bytes[payload..payload + 2].try_into().unwrap()) as i64),
            2 => n_i64(i32::from_le_bytes(bytes[payload..payload + 4].try_into().unwrap()) as i64),
            3 => n_i64(i64::from_le_bytes(bytes[payload..payload + 8].try_into().unwrap())),
            4 => Bool(false),
            5 => Bool(true),
            6 => nib_real(&bytes[payload..payload + 4]),
            7 => nib_real(&bytes[payload..payload + 8]),
            8 => match data_value_charge(length) {
                Some(charge) if budget.try_charge(charge) => obj(vec![("$nib_data_base64", s(&encode_base64_checked(&bytes[payload..cursor])?))]),
                _ => {
                    expansion_limited = true;
                    obj(vec![
                        ("$plist_type", s("unavailable")),
                        ("encoding", s("data")),
                        ("byte_length", n_u64(length as u64)),
                        ("reason", s("expansion-budget")),
                    ])
                }
            },
            9 => Null,
            10 => {
                let object_index = u32::from_le_bytes(bytes[payload..payload + 4].try_into().unwrap()) as usize;
                if object_index >= object_count {
                    notes.push(format!("NIBArchive value {index} is an invalid object reference to object {object_index}"));
                    obj(vec![
                        ("$plist_type", s("unavailable")),
                        ("encoding", s("invalid-object-reference")),
                        ("object_index", n_u64(object_index as u64)),
                    ])
                } else {
                    obj(vec![("$nib_object_ref", n_u64(object_index as u64))])
                }
            }
            _ => unreachable!(),
        };
        values.insert(index, (key_index, value));
    }
    Ok((values, notes, expansion_limited))
}

fn data_value_charge(byte_len: usize) -> Option<usize> {
    let encoded = base64_len(byte_len);
    let one = encoded.checked_add(JSON_TEXT_OVERHEAD as u64)?;
    let both = one.checked_mul(OUTPUT_COPIES as u64)?;
    usize::try_from(both).ok()
}

fn encode_base64_checked(bytes: &[u8]) -> Result<String, String> {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0usize;
    let mut groups = 0usize;
    while index + 3 <= bytes.len() {
        if groups % 4096 == 0 {
            plist::check_deadline()?;
        }
        groups += 1;
        let n = ((bytes[index] as u32) << 16) | ((bytes[index + 1] as u32) << 8) | bytes[index + 2] as u32;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        index += 3;
    }
    if index < bytes.len() {
        let remain = bytes.len() - index;
        let mut n = (bytes[index] as u32) << 16;
        if remain == 2 {
            n |= (bytes[index + 1] as u32) << 8;
        }
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if remain == 2 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
            out.push('=');
        } else {
            out.push('=');
            out.push('=');
        }
    }
    Ok(out)
}

fn nib_real(raw: &[u8]) -> Json {
    let (value, negative, bits) = if raw.len() == 4 {
        let bits = u32::from_le_bytes(raw.try_into().unwrap());
        let value = f32::from_bits(bits);
        (value as f64, value.is_sign_negative(), format!("{bits:08x}"))
    } else {
        let bits = u64::from_le_bytes(raw.try_into().unwrap());
        let value = f64::from_bits(bits);
        (value, value.is_sign_negative(), format!("{bits:016x}"))
    };
    if value.is_nan() {
        return obj(vec![("$plist_type", s("real")), ("value", s("nan")), ("bits", s(&bits))]);
    }
    if value.is_infinite() {
        let label = if negative { "-infinity" } else { "+infinity" };
        return obj(vec![("$plist_type", s("real")), ("value", s(label)), ("bits", s(&bits))]);
    }
    if value == 0.0 && negative {
        return obj(vec![("$plist_type", s("real")), ("value", s("-0")), ("bits", s(&bits))]);
    }
    Num(plist::format_exact_real(value))
}

fn read_varint(bytes: &[u8], cursor: &mut usize, end: usize) -> Result<u64, String> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for _ in 0..5 {
        if *cursor >= end {
            return Err("NIBArchive variable integer exceeds its table".into());
        }
        let byte = bytes[*cursor];
        *cursor += 1;
        let chunk = (byte as u64 & 0x7f).checked_shl(shift).ok_or("NIBArchive variable integer is out of range")?;
        value = value.checked_add(chunk).ok_or("NIBArchive variable integer is out of range")?;
        if byte & 0x80 != 0 {
            if value > 0x7fff_ffff {
                return Err("NIBArchive variable integer is out of range".into());
            }
            return Ok(value);
        }
        shift += 7;
    }
    Err("NIBArchive variable integer is too long".into())
}

fn table_row_end(table_end: usize, count: usize, index: usize, minimum: usize) -> Result<usize, String> {
    let after = index.checked_add(1).ok_or("NIBArchive table index overflows")?;
    let remaining = count.checked_sub(after).ok_or("NIBArchive table index is outside the table")?;
    let reserve = remaining.checked_mul(minimum).ok_or("NIBArchive table reservation overflows")?;
    table_end.checked_sub(reserve).ok_or_else(|| "NIBArchive table count does not fit the table".into())
}

fn checked(start: usize, length: usize, limit: usize, label: &str) -> Result<usize, String> {
    let end = start.checked_add(length).ok_or_else(|| format!("NIBArchive {label} exceeds its table"))?;
    if end > limit {
        return Err(format!("NIBArchive {label} exceeds its table"));
    }
    Ok(end)
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let end = offset.checked_add(4).ok_or("NIBArchive header is truncated")?;
    let raw = bytes.get(offset..end).ok_or("NIBArchive header is truncated")?;
    Ok(u32::from_le_bytes(raw.try_into().unwrap()))
}

fn offset_at(bytes: &[u8], offset: usize) -> Result<usize, String> {
    let value = u32_at(bytes, offset)? as usize;
    if value < 50 || value > bytes.len() {
        return Err("NIBArchive table offset is invalid".into());
    }
    Ok(value)
}

struct LoadedMembers {
    path: String,
    requested: String,
    members: Vec<ipa::Member>,
}

fn load_interface_members(path: &str) -> Result<LoadedMembers, String> {
    plist::check_deadline()?;
    let members = ipa::read_members(path)?;
    if !select_documents(path, &members)?.is_empty() {
        return Ok(LoadedMembers { path: path.to_string(), requested: path.to_string(), members });
    }
    if let Some(bundle) = enclosing_app_bundle(path)? {
        if bundle != path {
            let bundle_members = ipa::read_members(&bundle)?;
            if !select_documents(&bundle, &bundle_members)?.is_empty() {
                return Ok(LoadedMembers { path: bundle, requested: path.to_string(), members: bundle_members });
            }
        }
    }
    if is_regular_file_path(path)? {
        return Err(format!("{path} is a regular file and not an application bundle or compiled interface document"));
    }
    Err(format!("No compiled interface document was found at {path}"))
}

fn select_documents<'a>(path: &str, members: &'a [ipa::Member]) -> Result<Vec<(&'a str, &'a [u8])>, String> {
    let mut found = Vec::new();
    for member in members {
        plist::check_deadline()?;
        let name = member.path.rsplit(['/', '\\']).next().unwrap_or(&member.path);
        let inside_storyboard = member.path.to_ascii_lowercase().contains(".storyboardc/");
        if ends_with_ignore(name, ".nib") || inside_storyboard && !name.eq_ignore_ascii_case("Info.plist") && member.bytes.starts_with(b"NIBArchive") {
            found.push((member.path.as_str(), member.bytes.as_slice()));
        }
    }
    if found.is_empty() && members.len() == 1 {
        let only = &members[0];
        if only.bytes.starts_with(b"NIBArchive")
            || only.bytes.starts_with(b"bplist00")
            || xml_plist_candidate(&only.bytes)?
            || ends_with_ignore(path, ".nib")
            || ends_with_ignore(path, ".plist")
            || ends_with_ignore(&only.path, ".nib")
            || ends_with_ignore(&only.path, ".plist")
        {
            found.push((only.path.as_str(), only.bytes.as_slice()));
        }
    }
    Ok(found)
}

fn ends_with_ignore(path: &str, suffix: &str) -> bool {
    path.get(path.len().saturating_sub(suffix.len())..).is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn xml_plist_candidate(bytes: &[u8]) -> Result<bool, String> {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return utf16_xml_candidate(bytes);
    }
    let mut rest = bytes;
    if rest.starts_with(&[0xEF, 0xBB, 0xBF]) {
        rest = &rest[3..];
    }
    rest = skip_ascii_space(rest)?;
    if rest.starts_with(&[0xEF, 0xBB, 0xBF]) {
        rest = skip_ascii_space(&rest[3..])?;
    }
    Ok(rest.first() == Some(&b'<'))
}

fn utf16_xml_candidate(bytes: &[u8]) -> Result<bool, String> {
    let little = bytes.first() == Some(&0xFF);
    let mut index = 2usize;
    while index + 1 < bytes.len() {
        if index % 4096 == 2 {
            plist::check_deadline()?;
        }
        let unit = if little {
            u16::from_le_bytes([bytes[index], bytes[index + 1]])
        } else {
            u16::from_be_bytes([bytes[index], bytes[index + 1]])
        };
        index += 2;
        match unit {
            0xFEFF | 0x20 | 0x09 | 0x0D | 0x0A => continue,
            0x3C => return Ok(true),
            _ => return Ok(false),
        }
    }
    Ok(false)
}

fn skip_ascii_space(bytes: &[u8]) -> Result<&[u8], String> {
    let mut index = 0usize;
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t' | b'\r' | b'\n') {
        if index % 4096 == 0 {
            plist::check_deadline()?;
        }
        index += 1;
    }
    Ok(&bytes[index..])
}

fn enclosing_app_bundle(path: &str) -> Result<Option<String>, String> {
    let start = std::path::Path::new(path);
    let meta = std::fs::symlink_metadata(start).map_err(|error| format!("{path}: {error}"))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{path} is a symlink and was not followed"));
    }
    let mut cursor = if meta.is_dir() {
        start.to_path_buf()
    } else {
        match start.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => return Ok(None),
        }
    };
    for _ in 0..64 {
        plist::check_deadline()?;
        let cursor_meta = match std::fs::symlink_metadata(&cursor) {
            Ok(item) => item,
            Err(_) => return Ok(None),
        };
        if cursor_meta.file_type().is_symlink() {
            return Ok(None);
        }
        if cursor_meta.is_dir() {
            if let Some(name) = cursor.file_name().and_then(|item| item.to_str()) {
                if is_bundle_dir_name(name) {
                    return Ok(Some(cursor.to_string_lossy().into_owned()));
                }
            }
        }
        match cursor.parent() {
            Some(parent) if parent != cursor => cursor = parent.to_path_buf(),
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn is_bundle_dir_name(name: &str) -> bool {
    [".app", ".bundle", ".framework", ".appex", ".plugin"].iter().any(|suffix| ends_with_ignore(name, suffix) && name.len() > suffix.len())
}

fn is_regular_file_path(path: &str) -> Result<bool, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|error| format!("{path}: {error}"))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{path} is a symlink and was not followed"));
    }
    Ok(meta.is_file())
}

fn classify(class_name: &str, class_chain: &[Arc<str>]) -> &'static str {
    if is_connection_class(class_name, class_chain) {
        return "other";
    }
    // Superclass identity settles only the three archived base groups. Every other
    // kind, including a chain that names none of them, follows the class-name text.
    let has = |names: &[&str]| class_chain.iter().any(|name| names.contains(&normalized_class_name(name)));
    if has(&["UIViewController", "NSViewController", "NSWindowController"]) {
        "view_controller"
    } else if has(&["UIControl", "NSControl"]) {
        "control"
    } else if has(&["UIView", "NSView", "UIWindow", "NSWindow"]) {
        "view"
    } else {
        classify_untyped_name(class_name)
    }
}

fn classify_untyped_name(class_name: &str) -> &'static str {
    let value = normalized_class_name(class_name).to_ascii_lowercase();
    if value.contains("constraint") {
        "constraint"
    } else if value.contains("layoutguide") {
        "layout_guide"
    } else if value.contains("placeholder") || value.contains("firstresponder") || value == "uiproxyobject" {
        "placeholder"
    } else if value.contains("external") {
        "external_object"
    } else if value.contains("viewcontroller") || value.contains("windowcontroller") {
        "view_controller"
    } else if value.contains("button") || value.contains("control") || value.contains("textfield") || value.contains("slider") || value.contains("menuitem") || value.contains("colorwell") {
        "control"
    } else if value.contains("view") || value.contains("window") || value.contains("cell") {
        "view"
    } else if value.contains("image") || value.contains("color") || value.contains("font") {
        "resource"
    } else {
        "other"
    }
}

fn normalized_class_name(class_name: &str) -> &str {
    class_name.trim_end_matches('\0')
}

fn is_filtered_object(object: &NibObject) -> bool {
    let name = normalized_class_name(&object.class_name);
    matches!(name,
        "NSObject" | "NSIBObjectData" | "NSString" | "NSMutableString" | "NSNumber"
        | "NSArray" | "NSMutableArray" | "NSSet" | "NSMutableSet"
        | "NSDictionary" | "NSMutableDictionary" | "NSApplication")
        || is_appkit_connector(object)
        || is_uikit_runtime_connection_class(name)
}

fn is_uikit_runtime_connection_class(class_name: &str) -> bool {
    let name = normalized_class_name(class_name);
    name.starts_with("UIRuntime")
        && name.ends_with("Connection")
        && name["UIRuntime".len()..name.len() - "Connection".len()]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn is_appkit_connector(object: &NibObject) -> bool {
    normalized_class_name(&object.class_name).starts_with("NSNib") && normalized_class_name(&object.class_name).ends_with("Connector")
        || object.class_chain.iter().any(|class| normalized_class_name(class) == "NSNibConnector")
}

fn is_connection_class(class_name: &str, class_chain: &[Arc<str>]) -> bool {
    let name = normalized_class_name(class_name);
    is_uikit_runtime_connection_class(name)
        || (name.starts_with("NS") && name.ends_with("Connector"))
        || class_chain.iter().any(|class| normalized_class_name(class) == "NSNibConnector")
}

fn is_connection(object: &NibObject) -> bool {
    if !is_connection_class(&object.class_name, &object.class_chain) {
        return false;
    }
    const ANNOTATIONS: &[&str] = &[
        "NSIBHelpConnector",
        "NSNibAXAttributeConnector",
        "NSIBUserDefinedRuntimeAttributesConnector",
    ];
    let class_name = normalized_class_name(&object.class_name);
    if ANNOTATIONS.contains(&class_name) && !object.values.contains_key("NSSource") {
        return false;
    }
    true
}

fn connection_fields<'a>(object: &'a NibObject, objects: &'a [NibObject], keyed_archive: bool) -> (Option<&'a Json>, Option<&'a Json>, Option<&'a Json>) {
    let class_name = normalized_class_name(&object.class_name);
    if is_uikit_runtime_connection_class(class_name) {
        (
            first_connection_field(&object.values, &["UISource", "source"]),
            first_connection_field(&object.values, &["UIDestination", "destination"]),
            first_connection_field(&object.values, &["UILabel", "label", "selector", "action"]),
        )
    } else if keyed_archive && is_control_connector_name(class_name) {
        // AppKit control connectors keep NSSource/NSDestination as the canonical
        // endpoints. Short names swap: destination/to/target are the source,
        // and source/from/owner are the destination.
        (
            first_endpoint(&object.values, &["destination", "NSSource", "to", "target"]),
            first_endpoint(&object.values, &["source", "NSDestination", "from", "owner"]),
            first_label_field(objects, &object.values, &["label", "NSLabel", "selector", "identifier", "action"]),
        )
    } else if keyed_archive {
        (
            first_endpoint(&object.values, &["source", "NSSource", "from", "owner"]),
            first_endpoint(&object.values, &["destination", "NSDestination", "to", "target"]),
            first_label_field(objects, &object.values, &["label", "NSLabel", "selector", "identifier", "action"]),
        )
    } else {
        (object.values.get("NSSource"), object.values.get("NSDestination"), object.values.get("NSLabel"))
    }
}

fn first_connection_field<'a>(values: &'a BTreeMap<Arc<str>, Json>, names: &[&str]) -> Option<&'a Json> {
    names.iter().find_map(|name| values.get(*name))
}

/// First archived object reference. A present non-reference, including UID 0, is skipped.
fn first_endpoint<'a>(values: &'a BTreeMap<Arc<str>, Json>, names: &[&str]) -> Option<&'a Json> {
    names.iter().find_map(|name| {
        let value = values.get(*name)?;
        let index = object_ref(Some(value))?;
        if index == 0 { None } else { Some(value) }
    })
}

/// First label that resolves to a non-empty string, including an archived NSString.
fn first_label_field<'a>(objects: &'a [NibObject], values: &'a BTreeMap<Arc<str>, Json>, names: &[&str]) -> Option<&'a Json> {
    names.iter().find_map(|name| {
        let value = values.get(*name)?;
        let text = referenced_string(objects, Some(value))?;
        if text.is_empty() { None } else { Some(value) }
    })
}

/// `/ControlConnector/iu` on the archived class name. Superclass identity does not select the swap.
fn is_control_connector_name(class_name: &str) -> bool {
    normalized_class_name(class_name).to_ascii_lowercase().contains("controlconnector")
}

fn connection_kind(object: &NibObject) -> &'static str {
    let name = normalized_class_name(&object.class_name);
    if is_control_connector_name(name) {
        return "action";
    }
    // Runtime connection subclasses are classified by the class-name text.
    // `UIRuntimeFooOutletConnection` is an outlet; an exact class list is not.
    let value = name.to_ascii_lowercase();
    if value.contains("outlet") {
        "outlet"
    } else if value.contains("action") || value.contains("eventconnection") {
        "action"
    } else if value.contains("segue") {
        "segue"
    } else {
        "other"
    }
}

#[derive(Default)]
struct HierarchyProjection {
    roots: Vec<usize>,
    children: BTreeMap<usize, Vec<usize>>,
    edges: Vec<(Option<usize>, usize)>,
    omitted: usize,
    unexamined_registry: bool,
}

struct ObjectPresentation {
    name: String,
    class_name: String,
    attributes: BTreeMap<String, Json>,
}

struct DocumentConnections {
    connections: Vec<GraphConnection>,
    unresolved: usize,
    empty_outlet_collection: bool,
    parser_omitted: usize,
}

struct GraphConnection {
    id: String,
    kind: &'static str,
    source: String,
    destination: Option<String>,
    label: Option<String>,
    attributes: BTreeMap<String, Json>,
}

struct ConnectionEmit {
    omitted: usize,
    object_limit: bool,
    limit_reached: bool,
}

struct InsertionSet {
    order: Vec<usize>,
    members: BTreeSet<usize>,
}

impl InsertionSet {
    fn new() -> Self {
        Self { order: Vec::new(), members: BTreeSet::new() }
    }

    fn insert(&mut self, id: usize) {
        if self.members.insert(id) {
            self.order.push(id);
        }
    }

    fn contains(&self, id: usize) -> bool {
        self.members.contains(&id)
    }

    fn len(&self) -> usize {
        self.order.len()
    }
}

struct InsertionParents {
    order: Vec<usize>,
    values: BTreeMap<usize, Option<usize>>,
}

impl InsertionParents {
    fn new() -> Self {
        Self { order: Vec::new(), values: BTreeMap::new() }
    }

    fn contains(&self, id: usize) -> bool {
        self.values.contains_key(&id)
    }

    fn get(&self, id: usize) -> Option<Option<usize>> {
        self.values.get(&id).copied()
    }

    fn insert(&mut self, id: usize, parent: Option<usize>) {
        if !self.values.contains_key(&id) {
            self.order.push(id);
        }
        self.values.insert(id, parent);
    }
}

struct HierNode {
    id: usize,
    children: Vec<HierNode>,
}

const CONNECTION_RECORD_CAP: usize = 40_000;
const RESOURCE_KEYS: &[&str] = &[
    "image", "imageName", "image_name", "resourceName", "resource_name",
    "assetName", "asset_name", "UIImageName", "NSImageName", "NSResourceName",
];
const ANNOTATION_CONNECTORS: &[&str] = &[
    "NSIBHelpConnector",
    "NSNibAXAttributeConnector",
    "NSIBUserDefinedRuntimeAttributesConnector",
];

fn object_node_id(prefix: &str, id: usize) -> String {
    format!("{prefix}object:[{}]", json_string(&id.to_string()))
}

fn interface_provider() -> Json {
    obj(vec![
        ("id", s("rea-artifact-graph")),
        ("version", s("1")),
        ("tool_version", s("rea-interface-builder/1")),
    ])
}

fn facet_row(facet: &str, status: &str, force_reason: bool, reason: &str, examined: usize, omitted: usize) -> Json {
    obj(vec![
        ("facet", s(facet)),
        ("status", s(status)),
        ("reason", if force_reason { s(reason) } else { Null }),
        ("examined", n_u64(examined as u64)),
        ("omitted", n_u64(omitted as u64)),
    ])
}

fn keyed_object_presentation(table: &BTreeMap<usize, Json>, object: &NibObject) -> ObjectPresentation {
    let raw = table.get(&object.archive_index).cloned().unwrap_or(Null);
    let archived = keyed_class_name_of(table, &raw);
    let resolved = keyed_resolve(table, &raw);
    let mut fields = match resolved {
        Obj(map) => map.iter().map(|(key, value)| (key.clone(), value.clone())).collect(),
        _ => BTreeMap::new(),
    };
    let runtime = keyed_runtime_class(archived.as_deref(), &fields);
    let runtime_value = runtime.as_ref().map(|text| s(text));
    let name = first_nonempty(&[
        fields.get("label"),
        fields.get("title"),
        fields.get("identifier"),
        fields.get("accessibilityLabel"),
        runtime_value.as_ref(),
    ]).unwrap_or_else(|| format!("object {}", object.archive_index));
    if archived.as_deref() != runtime.as_deref() {
        if let Some(archived) = &archived {
            fields.insert("interface_builder_archived_class_name".into(), s(archived));
        }
    }
    if runtime.is_none() {
        if let Obj(raw_fields) = &raw {
            if let Some(class_ref) = raw_fields.get("$class") {
                fields.insert("$class".into(), class_ref.clone());
            }
        }
    }
    fields.insert("interface_builder_object_id".into(), s(&object.archive_index.to_string()));
    fields.insert("class_name".into(), runtime.as_ref().map(|text| s(text)).unwrap_or(Null));
    ObjectPresentation {
        name,
        class_name: runtime.unwrap_or_default(),
        attributes: fields,
    }
}

fn nib_object_presentation(objects: &[NibObject], object: &NibObject) -> ObjectPresentation {
    let archived = normalized_class_name(&object.class_name).to_string();
    let runtime = nib_runtime_class(objects, object);
    let listed = nib_object_name(objects, object, &runtime);
    let mut walk_name: Option<String> = None;
    for key in nib_key_order(object) {
        if !is_nib_name_key(key) {
            continue;
        }
        let Some(value) = object.values.get(key) else { continue };
        if let Some(text) = referenced_string(objects, Some(value)) {
            walk_name = Some(text);
            break;
        }
    }
    let listed_hit = !listed.is_empty() && listed != runtime;
    let label_value = walk_name.clone().unwrap_or_else(|| runtime.clone());
    let name = if listed_hit {
        listed
    } else if let Some(text) = walk_name.as_ref().filter(|text| !text.is_empty()) {
        text.clone()
    } else if !runtime.is_empty() {
        runtime.clone()
    } else {
        object.archive_index.to_string()
    };
    let mut nib_values = BTreeMap::new();
    for key in nib_key_order(object) {
        if key == "$class_extensions" {
            continue;
        }
        let Some(value) = object.values.get(key) else { continue };
        nib_values.insert(key.to_string(), nib_dereference(objects, value));
    }
    let mut attributes = BTreeMap::new();
    for key in RESOURCE_KEYS {
        if let Some(Str(text)) = nib_values.get(*key) {
            if !text.is_empty() {
                attributes.insert((*key).to_string(), s(text));
            }
        }
    }
    attributes.insert("nibValues".into(), Obj(nib_values.into()));
    if runtime != archived {
        attributes.insert("interface_builder_archived_class_name".into(), s(&archived));
    }
    if label_value != name {
        attributes.insert("label".into(), s(&label_value));
    }
    attributes.insert("interface_builder_object_id".into(), s(&object.archive_index.to_string()));
    attributes.insert("class_name".into(), s(&runtime));
    ObjectPresentation { name, class_name: runtime, attributes }
}

fn nib_key_order(object: &NibObject) -> Vec<&str> {
    let mut seen = BTreeSet::new();
    let mut keys = Vec::new();
    for key in &object.field_order {
        if object.values.contains_key(key.as_ref()) && seen.insert(key.as_ref()) {
            keys.push(key.as_ref());
        }
    }
    for key in object.values.keys() {
        if seen.insert(key.as_ref()) {
            keys.push(key.as_ref());
        }
    }
    keys
}

fn is_nib_name_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    ["title", "label", "identifier", "accessibility", "name", "contents"].iter().any(|part| lower.contains(part))
}

fn nib_runtime_class(objects: &[NibObject], object: &NibObject) -> String {
    nib_runtime_class_name(objects, object)
}

fn nib_authored_string(objects: &[NibObject], value: &Json) -> Option<String> {
    match value {
        Str(text) => Some(text.clone()),
        _ => nib_referenced_string(objects, value),
    }
}

fn nib_referenced_string(objects: &[NibObject], value: &Json) -> Option<String> {
    let id = match value {
        Obj(map) => map.get("$nib_object_ref").and_then(json_index)?,
        _ => return None,
    };
    nib_exact_nsstring(objects, id)
}

fn nib_exact_nsstring(objects: &[NibObject], id: usize) -> Option<String> {
    let object = objects.iter().find(|object| object.archive_index == id)?;
    if normalized_class_name(&object.class_name) != "NSString" {
        return None;
    }
    let Obj(bytes) = object.values.get("NS.bytes")? else { return None };
    let Str(encoded) = bytes.get("$nib_data_base64")? else { return None };
    String::from_utf8(decode_base64(encoded)?).ok()
}

fn nib_dereference(objects: &[NibObject], value: &Json) -> Json {
    let Obj(map) = value else { return value.clone() };
    if matches!(map.get("$nib_data_base64"), Some(Str(_))) {
        return value.clone();
    }
    let Some(id) = map.get("$nib_object_ref").and_then(json_index) else {
        return value.clone();
    };
    if objects.iter().all(|object| object.archive_index != id) {
        return Null;
    }
    if let Some(text) = nib_exact_nsstring(objects, id) {
        return s(&text);
    }
    obj(vec![("objectID", s(&id.to_string()))])
}

fn keyed_uid(value: &Json) -> Option<usize> {
    let Obj(map) = value else { return None };
    if map.len() == 1 {
        if let Some(index) = map.get("CF$UID").and_then(json_index) {
            return Some(index);
        }
    }
    let uid_marker = match map.get("$plist_type") {
        Some(Str(text)) => text == "uid",
        _ => false,
    };
    if map.len() == 2 && uid_marker {
        return map.get("UID").or_else(|| map.get("CF$UID")).and_then(json_index);
    }
    None
}

fn keyed_class_facts<'a>(table: &'a BTreeMap<usize, Json>, class_ref: &'a Json) -> Option<&'a BTreeMap<String, Json>> {
    let descriptor = if let Some(uid) = keyed_uid(class_ref) {
        table.get(&uid)?
    } else {
        class_ref
    };
    let Obj(map) = descriptor else { return None };
    let class_count = match map.get("$classes") {
        Some(Arr(items)) => items.len(),
        _ => 0,
    };
    if !map.contains_key("$classname") && class_count == 0 {
        return None;
    }
    Some(map)
}

fn keyed_class_name_of(table: &BTreeMap<usize, Json>, value: &Json) -> Option<String> {
    let class_ref = match value {
        Obj(map) => map.get("$class")?,
        _ => return None,
    };
    let facts = keyed_class_facts(table, class_ref)?;
    match facts.get("$classname") {
        Some(Str(name)) if !name.is_empty() => Some(name.clone()),
        _ => None,
    }
}

fn keyed_superclasses(table: &BTreeMap<usize, Json>, value: &Json) -> Vec<String> {
    let class_ref = match value {
        Obj(map) => match map.get("$class") {
            Some(item) => item,
            None => return Vec::new(),
        },
        _ => return Vec::new(),
    };
    let Some(facts) = keyed_class_facts(table, class_ref) else { return Vec::new() };
    match facts.get("$classes") {
        Some(Arr(items)) => items.iter().filter_map(|item| match item {
            Str(name) => Some(name.clone()),
            _ => None,
        }).collect(),
        _ => Vec::new(),
    }
}

fn keyed_archived_string(table: &BTreeMap<usize, Json>, target: &Json) -> Option<String> {
    if let Str(text) = target {
        return Some(text.clone());
    }
    let Obj(map) = target else { return None };
    let Str(text) = map.get("NS.string")? else { return None };
    let class_name = keyed_class_name_of(table, target)?;
    if class_name == "NSString" || class_name == "NSMutableString" {
        Some(text.clone())
    } else {
        None
    }
}

fn keyed_reference(table: &BTreeMap<usize, Json>, uid: usize) -> Json {
    if uid == 0 {
        return Null;
    }
    let Some(target) = table.get(&uid) else { return Null };
    if matches!(target, Null) {
        return Null;
    }
    if let Some(text) = keyed_archived_string(table, target) {
        return s(&text);
    }
    match target {
        Arr(_) => obj(vec![
            ("archiveUID", n_u64(uid as u64)),
            ("className", Null),
        ]),
        Obj(_) => {
            let class_name = keyed_class_name_of(table, target);
            obj(vec![
                ("archiveUID", n_u64(uid as u64)),
                ("className", class_name.map(|text| s(&text)).unwrap_or(Null)),
            ])
        }
        other => other.clone(),
    }
}

fn keyed_resolve(table: &BTreeMap<usize, Json>, value: &Json) -> Json {
    if let Some(uid) = keyed_uid(value) {
        return keyed_reference(table, uid);
    }
    match value {
        Arr(items) => Arr(items.iter().map(|item| keyed_resolve(table, item)).collect()),
        Obj(map) => {
            let mut resolved = BTreeMap::new();
            for (key, child) in map {
                if key == "$class" {
                    continue;
                }
                resolved.insert(key.clone(), keyed_resolve(table, child));
            }
            Obj(resolved.into())
        }
        other => other.clone(),
    }
}

fn keyed_runtime_class(archived: Option<&str>, fields: &BTreeMap<String, Json>) -> Option<String> {
    let authored = |key: &str| match fields.get(key) {
        Some(Str(text)) if !text.is_empty() => Some(text.clone()),
        _ => None,
    };
    match archived {
        Some("NSClassSwapper" | "NSCustomObject" | "NSCustomResource") => {
            Some(authored("NSClassName").unwrap_or_else(|| archived.unwrap_or("").to_string()))
        }
        Some("UIClassSwapper") => Some(authored("UIClassName").unwrap_or_else(|| archived.unwrap_or("").to_string())),
        Some(name) => Some(name.to_string()),
        None => None,
    }
}

fn keyed_object_reference(table: &BTreeMap<usize, Json>, candidates: &[Option<&Json>]) -> Option<usize> {
    for candidate in candidates.iter().copied().flatten() {
        let Some(uid) = keyed_uid(candidate) else { continue };
        if uid == 0 {
            continue;
        }
        let Some(target) = table.get(&uid) else { continue };
        if match target {
            Obj(map) => map.contains_key("$class"),
            _ => false,
        } {
            return Some(uid);
        }
    }
    None
}

fn first_nonempty(values: &[Option<&Json>]) -> Option<String> {
    for value in values.iter().copied().flatten() {
        if let Str(text) = value {
            if !text.is_empty() {
                return Some(text.clone());
            }
        }
    }
    None
}

fn classify_connection_type(type_name: &str) -> &'static str {
    let value = type_name.to_ascii_lowercase();
    if value.contains("outlet") {
        "outlet"
    } else if value.contains("action") || value.contains("eventconnection") {
        "action"
    } else if value.contains("segue") {
        "segue"
    } else {
        "other"
    }
}

fn nib_connection_type_name(class_name: &str) -> String {
    if class_name.contains("Outlet") {
        "outlet".to_string()
    } else if class_name.contains("Control") || class_name.contains("Event") {
        "action".to_string()
    } else {
        class_name.to_string()
    }
}

fn is_annotation_without_source(class_name: &str, has_ns_source: bool) -> bool {
    ANNOTATION_CONNECTORS.contains(&class_name) && !has_ns_source
}

fn nib_connection_ref(value: &Json) -> Option<usize> {
    match value {
        Obj(map) => map.get("$nib_object_ref").and_then(json_index),
        _ => None,
    }
}

fn collect_document_connections(decoded: &Decoded, _max_connections: usize) -> DocumentConnections {
    if decoded.keyed_archive {
        collect_keyed_connections(decoded)
    } else {
        collect_nib_connections(decoded)
    }
}

fn collect_keyed_connections(decoded: &Decoded) -> DocumentConnections {
    let mut connections = Vec::new();
    let mut unresolved = 0usize;
    let mut parser_omitted = 0usize;
    let table = &decoded.keyed_table;
    for object in &decoded.objects {
        if connections.len() % 32 == 0 {
            if plist::check_deadline().is_err() {
                break;
            }
        }
        let raw = table.get(&object.archive_index).cloned().unwrap_or(Null);
        let archived = keyed_class_name_of(table, &raw);
        let resolved = match keyed_resolve(table, &raw) {
            Obj(map) => map.iter().map(|(key, value)| (key.clone(), value.clone())).collect(),
            _ => BTreeMap::new(),
        };
        let Some(runtime) = keyed_runtime_class(archived.as_deref(), &resolved) else { continue };
        let superclass = keyed_superclasses(table, &raw).iter().any(|name| name == "NSNibConnector");
        let no_chain: &[Arc<str>] = &[];
        if !is_connection_class(&runtime, no_chain) && !superclass {
            continue;
        }
        let control = runtime.to_ascii_lowercase().contains("controlconnector");
        let ui_kit = is_uikit_runtime_connection_class(&runtime);
        if is_annotation_without_source(&runtime, resolved.contains_key("NSSource")) {
            continue;
        }
        let raw_fields = match &raw {
            Obj(map) => map,
            _ => continue,
        };
        let (source_field, destination_field, label_field) = connection_fields(object, &decoded.objects, true);
        let source = keyed_object_reference(table, &[source_field]).or_else(|| if ui_kit {
            keyed_object_reference(table, &[raw_fields.get("UISource")])
        } else if control {
            keyed_object_reference(table, &[
                raw_fields.get("destination"),
                raw_fields.get("NSSource"),
                raw_fields.get("to"),
                raw_fields.get("target"),
            ])
        } else {
            keyed_object_reference(table, &[
                raw_fields.get("source"),
                raw_fields.get("NSSource"),
                raw_fields.get("from"),
                raw_fields.get("owner"),
            ])
        });
        let Some(source) = source else {
            unresolved += 1;
            continue;
        };
        let destination = keyed_object_reference(table, &[destination_field]).or_else(|| if ui_kit {
            keyed_object_reference(table, &[raw_fields.get("UIDestination")])
        } else if control {
            keyed_object_reference(table, &[
                raw_fields.get("source"),
                raw_fields.get("NSDestination"),
                raw_fields.get("from"),
                raw_fields.get("owner"),
            ])
        } else {
            keyed_object_reference(table, &[
                raw_fields.get("destination"),
                raw_fields.get("NSDestination"),
                raw_fields.get("to"),
                raw_fields.get("target"),
            ])
        });
        let resolved_label = if ui_kit {
            first_nonempty(&[resolved.get("UILabel")])
        } else {
            first_nonempty(&[
                resolved.get("label"),
                resolved.get("NSLabel"),
                resolved.get("selector"),
                resolved.get("identifier"),
                resolved.get("action"),
            ])
        };
        let listed_label = label_field.and_then(|value| referenced_string(&decoded.objects, Some(value)));
        let label = match (listed_label, resolved_label) {
            (Some(listed), Some(resolved)) if listed == resolved => Some(listed),
            (Some(listed), None) => Some(listed),
            (_, resolved) => resolved,
        };
        let runtime_kind = if control { "action" } else { classify_connection_type(&runtime) };
        let kind = if normalized_class_name(&object.class_name) == runtime {
            connection_kind(object)
        } else {
            runtime_kind
        };
        if connections.len() >= CONNECTION_RECORD_CAP {
            parser_omitted += 1;
            continue;
        }
        connections.push(GraphConnection {
            id: format!("archive:{}", object.archive_index),
            kind,
            source: source.to_string(),
            destination: destination.map(|id| id.to_string()),
            label,
            attributes: resolved,
        });
    }
    DocumentConnections { connections, unresolved, empty_outlet_collection: false, parser_omitted }
}

fn collect_nib_connections(decoded: &Decoded) -> DocumentConnections {
    let mut groups: Vec<(String, Vec<GraphConnection>)> = Vec::new();
    let mut group_at: BTreeMap<String, usize> = BTreeMap::new();
    let mut unresolved = 0usize;
    let mut parser_omitted = 0usize;
    let mut empty_outlet_collection = false;
    let mut kept = 0usize;
    for object in &decoded.objects {
        if kept % 32 == 0 {
            if plist::check_deadline().is_err() {
                break;
            }
        }
        let class_name = normalized_class_name(&object.class_name);
        if !is_connection(object) {
            continue;
        }
        let (source_value, destination_value, label_value) = connection_fields(object, &decoded.objects, decoded.keyed_archive);
        let Some(source) = source_value.and_then(nib_connection_ref) else {
            unresolved += 1;
            continue;
        };
        let destination = destination_value.and_then(nib_connection_ref);
        let stored_label = label_value.and_then(|value| referenced_string(&decoded.objects, Some(value)));
        let type_name = nib_connection_type_name(class_name);
        let kind = connection_kind(object);
        let event_mask = object.values.get("UIEventMask").and_then(|value| match value {
            Num(_) => Some(value.clone()),
            _ => None,
        });
        let member_list = if class_name == "UIRuntimeOutletCollectionConnection" {
            let collection = destination.and_then(|id| decoded.objects.iter().find(|item| item.archive_index == id));
            match nib_collection_members(collection) {
                None => {
                    unresolved += 1;
                    continue;
                }
                Some(members) if members.is_empty() => {
                    empty_outlet_collection = true;
                    continue;
                }
                Some(members) => Some(members),
            }
        } else {
            None
        };
        let source_id = source.to_string();
        let destinations: Vec<(usize, Option<usize>)> = if let Some(members) = &member_list {
            members.iter().enumerate().map(|(index, member)| {
                let id = match member {
                    Obj(map) => map.get("$nib_object_ref").and_then(json_index),
                    _ => None,
                };
                (index, id)
            }).collect()
        } else {
            vec![(0, destination)]
        };
        for (member_index, member) in destinations {
            if member_list.is_some() && member.is_none() {
                unresolved += 1;
                continue;
            }
            if kept >= CONNECTION_RECORD_CAP {
                parser_omitted += 1;
                continue;
            }
            let slot = if let Some(index) = group_at.get(&source_id).copied() {
                index
            } else {
                let index = groups.len();
                groups.push((source_id.clone(), Vec::new()));
                group_at.insert(source_id.clone(), index);
                index
            };
            let local_index = groups[slot].1.len();
            let mut attributes = BTreeMap::new();
            attributes.insert("type".into(), s(&type_name));
            attributes.insert("destination-id".into(), member.map(|id| s(&id.to_string())).unwrap_or(Null));
            attributes.insert("label".into(), stored_label.clone().map(|text| s(&text)).unwrap_or(Null));
            attributes.insert("source_id".into(), s(&source_id));
            attributes.insert("archive_object_id".into(), s(&object.archive_index.to_string()));
            if member_list.is_some() {
                if let Some(collection) = destination {
                    attributes.insert("archive_collection_id".into(), n_u64(collection as u64));
                }
                attributes.insert("archive_collection_member_index".into(), n_u64(member_index as u64));
            }
            if let Some(mask) = &event_mask {
                attributes.insert("ui_event_mask".into(), mask.clone());
            }
            let graph_label = first_nonempty(&[
                attributes.get("label"),
                attributes.get("selector"),
                attributes.get("identifier"),
            ]);
            groups[slot].1.push(GraphConnection {
                id: format!("{source_id}:connection:{local_index}"),
                kind,
                source: source_id.clone(),
                destination: member.map(|id| id.to_string()),
                label: graph_label,
                attributes,
            });
            kept += 1;
        }
    }
    // ibtool stores connections on an object keyed by source id. Object.entries
    // yields canonical integer keys in ascending numeric order, then other keys
    // in insertion order. Within a source, records stay in archive order.
    groups.sort_by(|left, right| match (js_array_index(&left.0), js_array_index(&right.0)) {
        (Some(a), Some(b)) => a.cmp(&b),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
    let connections = groups.into_iter().flat_map(|(_, items)| items).collect();
    DocumentConnections { connections, unresolved, empty_outlet_collection, parser_omitted }
}

fn js_array_index(text: &str) -> Option<u32> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let value: u64 = text.parse().ok()?;
    if value >= u32::MAX as u64 {
        return None;
    }
    Some(value as u32)
}

fn emit_document_connections(
    nodes: &mut Vec<Json>,
    edges: &mut Vec<Json>,
    graph_node_ids: &mut BTreeSet<String>,
    prefix: &str,
    path: &str,
    digest: &str,
    connections: &[GraphConnection],
    max_objects: usize,
    max_connections: usize,
    truncated: &mut bool,
) -> ConnectionEmit {
    let mut report = ConnectionEmit { omitted: 0, object_limit: false, limit_reached: false };
    let mut connection_edges = 0usize;
    for (index, item) in connections.iter().take(max_connections).enumerate() {
        if index % 32 == 0 {
            if plist::check_deadline().is_err() {
                break;
            }
        }
        let source_id = object_node_id(prefix, item.source.parse().unwrap_or(0));
        if !graph_node_ids.contains(&source_id) {
            let _ = try_add_graph_node(
                nodes, graph_node_ids, max_objects, truncated,
                &source_id, "unknown", &item.source,
                obj(vec![("interface_builder_object_id", s(&item.source))]),
                path, digest, &format!("connection source {}", item.source),
            );
        }
        let destination_id = item.destination.as_ref().map(|id| object_node_id(prefix, id.parse().unwrap_or(0)));
        let destination_known = destination_id.as_ref().is_some_and(|id| graph_node_ids.contains(id));
        match item.kind {
            "action" => {
                let action_id = format_id(prefix, "action", &[IdPart::Text(item.id.clone())]);
                let mut attributes = BTreeMap::new();
                attributes.insert("selector".into(), item.label.clone().map(|text| s(&text)).unwrap_or(Null));
                attributes.insert("destination_id".into(), item.destination.clone().map(|text| s(&text)).unwrap_or(Null));
                for (key, value) in &item.attributes {
                    attributes.insert(key.clone(), value.clone());
                }
                let _ = try_add_graph_node(
                    nodes, graph_node_ids, max_objects, truncated,
                    &action_id, "action", item.label.as_deref().unwrap_or("unlabeled action"),
                    Obj(attributes.into()), path, digest, &format!("action {}", item.id),
                );
                connect_ib(edges, graph_node_ids, &mut connection_edges, max_connections, truncated, &mut report, &format_id(prefix, "action-edge", &[IdPart::Text(item.id.clone()), IdPart::Text("source".into())]), &source_id, Some(&action_id), "target_action", path, digest, &format!("action source {}", item.source), None);
                if let Some(label) = &item.label {
                    let selector_id = format_id(prefix, "selector", &[
                        match &item.destination {
                            Some(id) => IdPart::Text(id.clone()),
                            None => IdPart::Null,
                        },
                        IdPart::Text(label.clone()),
                    ]);
                    let _ = try_add_graph_node(
                        nodes, graph_node_ids, max_objects, truncated,
                        &selector_id, "objc_selector", label,
                        obj(vec![("destination_id", item.destination.clone().map(|text| s(&text)).unwrap_or(Null))]),
                        path, digest, &format!("selector {label}"),
                    );
                    connect_ib(edges, graph_node_ids, &mut connection_edges, max_connections, truncated, &mut report, &format_id(prefix, "action-edge", &[IdPart::Text(item.id.clone()), IdPart::Text("selector".into())]), &action_id, Some(&selector_id), "target_action", path, digest, &format!("selector {label}"), None);
                }
                if destination_known {
                    connect_ib(edges, graph_node_ids, &mut connection_edges, max_connections, truncated, &mut report, &format_id(prefix, "action-edge", &[IdPart::Text(item.id.clone()), IdPart::Text("destination".into())]), &action_id, destination_id.as_deref(), "target_action", path, digest, &format!("action destination {}", item.destination.as_deref().unwrap_or("missing")), None);
                } else {
                    connect_ib(edges, graph_node_ids, &mut connection_edges, max_connections, truncated, &mut report, &format_id(prefix, "action-edge", &[IdPart::Text(item.id.clone()), IdPart::Text("destination".into())]), &action_id, None, "target_action", path, digest, &format!("action destination {}", item.destination.as_deref().unwrap_or("missing")), Some("destination_object_missing_or_external"));
                }
            }
            "outlet" => {
                let outlet_id = format_id(prefix, "outlet", &[IdPart::Text(item.id.clone())]);
                let _ = try_add_graph_node(
                    nodes, graph_node_ids, max_objects, truncated,
                    &outlet_id, "outlet", item.label.as_deref().unwrap_or(&item.id),
                    Obj(item.attributes.clone().into()), path, digest, &format!("outlet {}", item.id),
                );
                connect_ib(edges, graph_node_ids, &mut connection_edges, max_connections, truncated, &mut report, &format_id(prefix, "outlet-edge", &[IdPart::Text(item.id.clone()), IdPart::Text("source".into())]), &source_id, Some(&outlet_id), "contains", path, digest, &format!("outlet source {}", item.source), None);
                let outlet_name = item.label.as_deref().unwrap_or(&item.id);
                if destination_known {
                    connect_ib(edges, graph_node_ids, &mut connection_edges, max_connections, truncated, &mut report, &format_id(prefix, "outlet-edge", &[IdPart::Text(item.id.clone()), IdPart::Text("destination".into())]), &outlet_id, destination_id.as_deref(), "outlet_to", path, digest, &format!("outlet {outlet_name}"), None);
                } else {
                    connect_ib(edges, graph_node_ids, &mut connection_edges, max_connections, truncated, &mut report, &format_id(prefix, "outlet-edge", &[IdPart::Text(item.id.clone()), IdPart::Text("destination".into())]), &outlet_id, None, "outlet_to", path, digest, &format!("outlet {outlet_name}"), Some("destination_object_missing_or_external"));
                }
            }
            "segue" => {
                let segue_id = format_id(prefix, "segue", &[IdPart::Number(index)]);
                let description = format!("segue {}", item.label.as_deref().unwrap_or(&item.id));
                if destination_known {
                    connect_ib(edges, graph_node_ids, &mut connection_edges, max_connections, truncated, &mut report, &segue_id, &source_id, destination_id.as_deref(), "segue_to", path, digest, &description, None);
                } else {
                    connect_ib(edges, graph_node_ids, &mut connection_edges, max_connections, truncated, &mut report, &segue_id, &source_id, None, "segue_to", path, digest, &description, Some("destination_scene_missing"));
                }
            }
            _ => {
                let unknown_id = format_id(prefix, "unknown-connection", &[IdPart::Number(index)]);
                connect_ib(edges, graph_node_ids, &mut connection_edges, max_connections, truncated, &mut report, &unknown_id, &source_id, None, "contains", path, digest, &format!("connection type {}", item.kind), Some("unsupported_connection_type"));
            }
        }
    }
    report
}

enum IdPart {
    Text(String),
    Number(usize),
    Null,
}

fn format_id(prefix: &str, kind: &str, parts: &[IdPart]) -> String {
    let mut body = String::from("[");
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            body.push(',');
        }
        match part {
            IdPart::Text(text) => body.push_str(&json_string(text)),
            IdPart::Number(number) => body.push_str(&number.to_string()),
            IdPart::Null => body.push_str("null"),
        }
    }
    body.push(']');
    format!("{prefix}{kind}:{body}")
}

fn try_add_graph_node(
    nodes: &mut Vec<Json>,
    graph_node_ids: &mut BTreeSet<String>,
    max_objects: usize,
    truncated: &mut bool,
    id: &str,
    kind: &str,
    name: &str,
    attributes: Json,
    path: &str,
    digest: &str,
    description: &str,
) -> bool {
    if graph_node_ids.contains(id) {
        return true;
    }
    if nodes.len() >= max_objects {
        *truncated = true;
        return false;
    }
    nodes.push(node(id, kind, name, attributes, path, digest, description));
    graph_node_ids.insert(id.to_string());
    true
}

fn connect_ib(
    edges: &mut Vec<Json>,
    graph_node_ids: &BTreeSet<String>,
    connection_edges: &mut usize,
    max_connections: usize,
    truncated: &mut bool,
    report: &mut ConnectionEmit,
    id: &str,
    from: &str,
    to: Option<&str>,
    relation: &str,
    path: &str,
    digest: &str,
    description: &str,
    reason: Option<&str>,
) {
    if !graph_node_ids.contains(from) {
        *truncated = true;
        report.omitted += 1;
        report.object_limit = true;
        return;
    }
    let endpoint_missing = to.is_some_and(|target| !graph_node_ids.contains(target));
    if endpoint_missing {
        *truncated = true;
        report.object_limit = true;
    }
    let edge_to = if endpoint_missing { None } else { to };
    let stored_reason = if endpoint_missing {
        Some("endpoint_omitted_by_object_limit")
    } else {
        reason
    };
    let maximum = max_connections.saturating_mul(3);
    if !add_connection_edge(
        edges,
        connection_edges,
        maximum,
        &mut report.omitted,
        truncated,
        id.to_string(),
        from,
        edge_to,
        relation,
        path,
        digest,
        description,
        stored_reason,
    ) {
        report.limit_reached = true;
    }
}

fn project_keyed_hierarchy(objects: &[NibObject], table: &BTreeMap<usize, Json>, roots: Option<&Json>) -> HierarchyProjection {
    let mut projection = HierarchyProjection::default();
    let Some(Obj(top)) = roots else { return projection };
    let start = if top.contains_key("UINibTopLevelObjectsKey") {
        top.get("UINibTopLevelObjectsKey")
    } else {
        top.get("root")
    };
    let Some(start) = start else { return projection };
    let by_id: BTreeMap<usize, &NibObject> = objects.iter().map(|object| (object.archive_index, object)).collect();
    let retained_ids: BTreeSet<usize> = by_id.keys().copied().collect();
    let mut explicit_roots = BTreeSet::new();
    let mut invalid_roots = 0usize;
    add_keyed_hierarchy_roots(start, &by_id, &retained_ids, &mut explicit_roots, &mut invalid_roots);
    let mut visited = BTreeSet::new();
    let mut tree = Vec::new();
    walk_keyed_hierarchy(start, table, &by_id, &mut visited, &mut projection.omitted, &mut tree);
    append_hierarchy_edges(&tree, None, &mut projection.edges);
    let present: BTreeSet<usize> = projection.edges.iter().map(|(_, child)| *child).collect();
    for id in explicit_roots {
        if present.contains(&id) {
            continue;
        }
        projection.roots.push(id);
        projection.edges.push((None, id));
    }
    projection.omitted = projection.omitted.saturating_add(invalid_roots);
    projection
}

fn walk_keyed_hierarchy(
    value: &Json,
    table: &BTreeMap<usize, Json>,
    by_id: &BTreeMap<usize, &NibObject>,
    visited: &mut BTreeSet<usize>,
    omitted: &mut usize,
    output: &mut Vec<HierNode>,
) {
    if let Some(uid) = keyed_uid(value) {
        if uid == 0 {
            return;
        }
        let Some(target) = table.get(&uid) else {
            *omitted += 1;
            return;
        };
        if !visited.insert(uid) {
            return;
        }
        if let Arr(items) = target {
            for item in items {
                walk_keyed_hierarchy(item, table, by_id, visited, omitted, output);
            }
            return;
        }
        let Obj(fields) = target else { return };
        if keyed_superclasses(table, target).iter().any(|name| name == "NSArray" || name == "NSMutableArray") {
            if let Some(Arr(members)) = fields.get("NS.objects") {
                for member in members {
                    walk_keyed_hierarchy(member, table, by_id, visited, omitted, output);
                }
            }
            return;
        }
        let mut children = Vec::new();
        let object = by_id.get(&uid).copied();
        for key in keyed_field_order(object, fields) {
            if is_keyed_hierarchy_key(&key) {
                if let Some(child) = fields.get(&key) {
                    walk_keyed_hierarchy(child, table, by_id, visited, omitted, &mut children);
                }
            }
        }
        output.push(HierNode { id: uid, children });
        return;
    }
    match value {
        Arr(items) => {
            for item in items {
                walk_keyed_hierarchy(item, table, by_id, visited, omitted, output);
            }
        }
        Obj(fields) => {
            *omitted += 1;
            let keys: Vec<String> = fields.keys().cloned().collect();
            for key in keys {
                if is_keyed_hierarchy_key(&key) {
                    if let Some(child) = fields.get(&key) {
                        walk_keyed_hierarchy(child, table, by_id, visited, omitted, output);
                    }
                }
            }
        }
        _ => {}
    }
}

fn keyed_field_order(object: Option<&NibObject>, fields: &BTreeMap<String, Json>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut keys = Vec::new();
    if let Some(object) = object {
        for key in &object.field_order {
            if fields.contains_key(key.as_ref()) && seen.insert(key.to_string()) {
                keys.push(key.to_string());
            }
        }
    }
    for key in fields.keys() {
        if seen.insert(key.clone()) {
            keys.push(key.clone());
        }
    }
    keys
}

fn append_hierarchy_edges(nodes: &[HierNode], parent: Option<usize>, edges: &mut Vec<(Option<usize>, usize)>) {
    for node in nodes {
        edges.push((parent, node.id));
        append_hierarchy_edges(&node.children, Some(node.id), edges);
    }
}

fn project_nib_hierarchy(objects: &[NibObject], retained_ids: &BTreeSet<usize>, max_nodes: usize) -> HierarchyProjection {
    const CHILD_COLLECTIONS: &[&str] = &["subviews", "NSSubviews", "UISubviews", "childViewControllers", "NSChildViewControllers", "UIChildViewControllers"];
    const CHILD_REFERENCES: &[&str] = &["view", "NSView", "UIView", "contentView", "NSContentView", "UIContentView"];
    let by_id: BTreeMap<usize, &NibObject> = objects.iter().map(|object| (object.archive_index, object)).collect();
    let mut parents = InsertionParents::new();
    let mut involved = InsertionSet::new();
    let mut invalid = 0usize;
    let mut unknown_registry = 0usize;
    let mut owner_without_registry = false;

    for object in objects {
        if !retained_ids.contains(&object.archive_index) {
            continue;
        }
        for value in field_values(object, "NSSuperview") {
            if matches!(value, Null) {
                continue;
            }
            if let Some(parent) = object_ref(Some(value)) {
                add_hierarchy_parent(object.archive_index, parent, retained_ids, &mut involved, &mut parents, &mut invalid);
            } else {
                invalid += 1;
            }
        }
        for key in nib_key_order(object) {
            if CHILD_COLLECTIONS.contains(&key) {
                add_hierarchy_child_field(object, key, &by_id, retained_ids, &mut involved, &mut parents, &mut invalid);
            } else if CHILD_REFERENCES.contains(&key)
                || (key == "NSWindowView" && normalized_class_name(&object.class_name) == "NSWindowTemplate")
            {
                for value in field_values(object, key) {
                    add_hierarchy_reference(value, object.archive_index, retained_ids, &mut involved, &mut parents, &mut invalid);
                }
            } else if hierarchy_suffix_excluded(key, object) {
            } else if is_legacy_hierarchy_suffix(key) {
                invalid += 1;
            }
        }
    }

    for object in objects {
        if normalized_class_name(&object.class_name) != "NSIBObjectData" {
            continue;
        }
        let registry_keys = ["NSRoot", "NSObjectsKeys", "NSObjectsValues"];
        let ambiguous = registry_keys.iter().any(|key| field_values(object, key).len() > 1);
        if ambiguous {
            invalid += 1;
            unknown_registry += 1;
            continue;
        }
        let root_value = field_values(object, "NSRoot").first().copied();
        let keys_value = field_values(object, "NSObjectsKeys").first().copied();
        let values_value = field_values(object, "NSObjectsValues").first().copied();
        let owner_reference = root_value.and_then(|value| object_ref(Some(value)));
        let owner = owner_reference.filter(|id| by_id.contains_key(id));
        if root_value.is_some_and(|value| !matches!(value, Null)) && owner.is_none() {
            invalid += 1;
        }
        let keys_ref = keys_value.and_then(|value| object_ref(Some(value)));
        let values_ref = values_value.and_then(|value| object_ref(Some(value)));
        if keys_value.is_none() && values_value.is_none() {
            if root_value.is_some() {
                owner_without_registry = true;
            }
            continue;
        }
        let keys = nib_collection_members(keys_ref.and_then(|id| by_id.get(&id).copied()));
        let values = nib_collection_members(values_ref.and_then(|id| by_id.get(&id).copied()));
        let (Some(keys), Some(values)) = (keys, values) else {
            invalid += 1;
            continue;
        };
        if keys.len() != values.len() {
            invalid += 1;
            continue;
        }
        for (child_value, parent_value) in keys.into_iter().zip(values) {
            let (Some(child), Some(parent)) = (object_ref(Some(child_value)), object_ref(Some(parent_value))) else {
                invalid += 1;
                continue;
            };
            if !retained_ids.contains(&child) || by_id.get(&child).is_some_and(|object| is_non_view_cell(object)) {
                continue;
            }
            involved.insert(child);
            if owner.is_some_and(|owner| parent == owner) {
                if parents.contains(child) {
                    parents.insert(child, None);
                }
            } else if !parents.contains(child) {
                unknown_registry += 1;
                parents.insert(child, None);
            }
        }
    }
    if owner_without_registry {
        invalid += 1;
    }

    let mut children: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for child in &parents.order {
        if let Some(Some(parent)) = parents.get(*child) {
            if retained_ids.contains(&parent) {
                children.entry(parent).or_default().push(*child);
            }
        }
    }
    let roots: Vec<usize> = involved.order.iter().copied().filter(|id| !parents.contains(*id)).collect();
    let mut projection = HierarchyProjection { roots: Vec::new(), children: BTreeMap::new(), edges: Vec::new(), omitted: 0, unexamined_registry: false };
    let mut visited = BTreeSet::new();
    let mut pending: Vec<(usize, Option<usize>, usize)> = Vec::new();
    for id in &roots {
        pending.push((*id, None, 0));
    }
    while let Some((id, parent, depth)) = pending.pop() {
        if visited.contains(&id) || depth > 128 || visited.len() >= max_nodes {
            continue;
        }
        visited.insert(id);
        if let Some(parent) = parent {
            projection.children.entry(parent).or_default().push(id);
            projection.edges.push((Some(parent), id));
        } else {
            projection.roots.push(id);
            projection.edges.push((None, id));
        }
        for child in children.get(&id).into_iter().flatten().rev() {
            pending.push((*child, Some(id), depth + 1));
        }
    }
    projection.omitted = involved.len().saturating_sub(visited.len()).saturating_add(invalid);
    projection.unexamined_registry = unknown_registry > 0;
    projection
}

fn archive_dictionary_key_orders(bytes: &[u8]) -> Vec<Vec<Arc<str>>> {
    if bytes.starts_with(b"bplist00") {
        return binary_dictionary_key_orders(bytes).unwrap_or_default();
    }
    let text = std::str::from_utf8(bytes).ok();
    let text = text.map(|value| value.trim_start_matches('\u{feff}')).unwrap_or("");
    if text.contains("<plist") || text.contains("<?xml") {
        return xml_dictionary_key_orders(text).unwrap_or_default();
    }
    Vec::new()
}

struct XmlTag<'a> {
    name: &'a str,
    closing: bool,
    self_close: bool,
}

struct XmlCursor<'a> {
    text: &'a str,
    index: usize,
}

impl<'a> XmlCursor<'a> {
    fn skip_space(&mut self) {
        while let Some(ch) = self.text[self.index..].chars().next() {
            if ch.is_whitespace() {
                self.index += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn next_tag(&mut self) -> Option<XmlTag<'a>> {
        loop {
            self.skip_space();
            if !self.text[self.index..].starts_with('<') {
                return None;
            }
            if self.text[self.index..].starts_with("<!--") {
                let end = self.text[self.index..].find("-->")?;
                self.index += end + 3;
                continue;
            }
            if self.text[self.index..].starts_with("<?") {
                let end = self.text[self.index..].find("?>")?;
                self.index += end + 2;
                continue;
            }
            if self.text[self.index..].starts_with("<!") {
                let end = self.text[self.index..].find('>')?;
                self.index += end + 1;
                continue;
            }
            let start = self.index + 1;
            let end = self.text[start..].find('>')? + start;
            let mut body = self.text[start..end].trim();
            let self_close = body.ends_with('/');
            if self_close {
                body = body[..body.len() - 1].trim_end();
            }
            let closing = body.starts_with('/');
            if closing {
                body = body[1..].trim_start();
            }
            let name_end = body.find(|ch: char| ch.is_whitespace()).unwrap_or(body.len());
            let name = &body[..name_end];
            self.index = end + 1;
            return Some(XmlTag { name, closing, self_close });
        }
    }

    fn peek_tag(&mut self) -> Option<XmlTag<'a>> {
        let saved = self.index;
        let tag = self.next_tag();
        self.index = saved;
        tag
    }

    fn text_until_tag(&mut self) -> String {
        let Some(relative) = self.text[self.index..].find('<') else {
            return String::new();
        };
        let raw = &self.text[self.index..self.index + relative];
        self.index += relative;
        xml_unescape(raw)
    }
}

fn xml_unescape(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let Some(end) = rest.find(';') else {
            out.push_str(rest);
            break;
        };
        let token = &rest[1..end];
        let decoded = if token == "amp" {
            Some('&')
        } else if token == "lt" {
            Some('<')
        } else if token == "gt" {
            Some('>')
        } else if token == "quot" {
            Some('"')
        } else if token == "apos" {
            Some('\'')
        } else if let Some(hex) = token.strip_prefix("#x").or_else(|| token.strip_prefix("#X")) {
            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
        } else if let Some(decimal) = token.strip_prefix('#') {
            decimal.parse::<u32>().ok().and_then(char::from_u32)
        } else {
            None
        };
        if let Some(ch) = decoded {
            out.push(ch);
        } else {
            out.push_str(&rest[..=end]);
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

fn xml_dictionary_key_orders(text: &str) -> Option<Vec<Vec<Arc<str>>>> {
    let mut cursor = XmlCursor { text, index: 0 };
    loop {
        let tag = cursor.next_tag()?;
        if !tag.closing && tag.name == "dict" {
            break;
        }
    }
    loop {
        let tag = cursor.next_tag()?;
        if tag.closing && tag.name == "dict" {
            return Some(Vec::new());
        }
        if tag.name != "key" || tag.closing {
            return None;
        }
        let key = cursor.text_until_tag();
        let close = cursor.next_tag()?;
        if !(close.closing && close.name == "key") {
            return None;
        }
        if key == "$objects" {
            return xml_object_key_orders(&mut cursor);
        }
        if !skip_plist_value(&mut cursor) {
            return None;
        }
    }
}

fn xml_object_key_orders(cursor: &mut XmlCursor) -> Option<Vec<Vec<Arc<str>>>> {
    let tag = cursor.next_tag()?;
    if tag.name != "array" || tag.closing {
        return None;
    }
    if tag.self_close {
        return Some(Vec::new());
    }
    let mut orders = Vec::new();
    loop {
        let next = cursor.peek_tag()?;
        if next.closing && next.name == "array" {
            cursor.next_tag();
            break;
        }
        if next.name == "dict" && !next.closing {
            let open = cursor.next_tag()?;
            if open.self_close {
                orders.push(Vec::new());
            } else {
                orders.push(xml_dict_keys(cursor)?);
            }
        } else {
            if !skip_plist_value(cursor) {
                return None;
            }
            orders.push(Vec::new());
        }
    }
    Some(orders)
}

fn xml_dict_keys(cursor: &mut XmlCursor) -> Option<Vec<Arc<str>>> {
    let mut keys = Vec::new();
    loop {
        let tag = cursor.next_tag()?;
        if tag.closing && tag.name == "dict" {
            break;
        }
        if tag.name != "key" || tag.closing {
            return None;
        }
        let key = cursor.text_until_tag();
        let close = cursor.next_tag()?;
        if !(close.closing && close.name == "key") {
            return None;
        }
        keys.push(Arc::<str>::from(key));
        if !skip_plist_value(cursor) {
            return None;
        }
    }
    Some(keys)
}

fn skip_plist_value(cursor: &mut XmlCursor) -> bool {
    let Some(tag) = cursor.next_tag() else { return false };
    if tag.closing {
        return false;
    }
    match tag.name {
        "dict" => {
            if tag.self_close {
                return true;
            }
            loop {
                let Some(next) = cursor.peek_tag() else { return false };
                if next.closing && next.name == "dict" {
                    cursor.next_tag();
                    return true;
                }
                let Some(key) = cursor.next_tag() else { return false };
                if key.name != "key" || key.closing {
                    return false;
                }
                let _ = cursor.text_until_tag();
                let Some(close) = cursor.next_tag() else { return false };
                if !(close.closing && close.name == "key") {
                    return false;
                }
                if !skip_plist_value(cursor) {
                    return false;
                }
            }
        }
        "array" => {
            if tag.self_close {
                return true;
            }
            loop {
                let Some(next) = cursor.peek_tag() else { return false };
                if next.closing && next.name == "array" {
                    cursor.next_tag();
                    return true;
                }
                if !skip_plist_value(cursor) {
                    return false;
                }
            }
        }
        "string" | "integer" | "real" | "date" | "data" => {
            if tag.self_close {
                return true;
            }
            let _ = cursor.text_until_tag();
            match cursor.next_tag() {
                Some(close) => close.closing && close.name == tag.name,
                None => false,
            }
        }
        "true" | "false" => {
            if tag.self_close {
                true
            } else {
                match cursor.peek_tag() {
                    Some(close) if close.closing && close.name == tag.name => {
                        cursor.next_tag();
                        true
                    }
                    _ => true,
                }
            }
        }
        _ => false,
    }
}

fn binary_dictionary_key_orders(bytes: &[u8]) -> Option<Vec<Vec<Arc<str>>>> {
    if bytes.len() < 40 || !bytes.starts_with(b"bplist00") {
        return None;
    }
    let trailer = bytes.len() - 32;
    let offset_size = bytes[trailer + 6] as usize;
    let ref_size = bytes[trailer + 7] as usize;
    if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) {
        return None;
    }
    let count = be_usize(&bytes[trailer + 8..trailer + 16])?;
    let top = be_usize(&bytes[trailer + 16..trailer + 24])?;
    let table_at = be_usize(&bytes[trailer + 24..trailer + 32])?;
    if count == 0 || top >= count {
        return None;
    }
    let mut offsets = Vec::with_capacity(count);
    for index in 0..count {
        let at = table_at.checked_add(index.checked_mul(offset_size)?)?;
        offsets.push(read_be(bytes, at, offset_size)?);
    }
    let (keys, values) = binary_dict(bytes, *offsets.get(top)?, ref_size)?;
    let mut objects_ref = None;
    for (key_ref, value_ref) in keys.into_iter().zip(values) {
        if binary_string(bytes, *offsets.get(key_ref)?, &offsets).as_deref() == Some("$objects") {
            objects_ref = Some(value_ref);
            break;
        }
    }
    let objects_ref = objects_ref?;
    let elements = binary_array(bytes, *offsets.get(objects_ref)?, ref_size)?;
    let mut orders = Vec::new();
    for element in elements {
        let offset = *offsets.get(element)?;
        let marker = *bytes.get(offset)?;
        if marker & 0xF0 == 0xD0 {
            let (key_refs, _) = binary_dict(bytes, offset, ref_size)?;
            let mut names = Vec::new();
            for key_ref in key_refs {
                let name = binary_string(bytes, *offsets.get(key_ref)?, &offsets)?;
                names.push(Arc::<str>::from(name));
            }
            orders.push(names);
        } else {
            orders.push(Vec::new());
        }
    }
    Some(orders)
}

fn binary_string(bytes: &[u8], offset: usize, offsets: &[usize]) -> Option<String> {
    let _ = offsets;
    let marker = *bytes.get(offset)?;
    let kind = marker & 0xF0;
    if kind != 0x50 && kind != 0x60 {
        return None;
    }
    let (count, cursor) = binary_count(bytes, offset)?;
    if kind == 0x50 {
        let end = cursor.checked_add(count)?;
        Some(String::from_utf8_lossy(&bytes.get(cursor..end)?).into_owned())
    } else {
        let mut units = Vec::with_capacity(count);
        for index in 0..count {
            let at = cursor.checked_add(index.checked_mul(2)?)?;
            let unit = u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]);
            units.push(unit);
        }
        String::from_utf16(&units).ok()
    }
}

fn binary_dict(bytes: &[u8], offset: usize, ref_size: usize) -> Option<(Vec<usize>, Vec<usize>)> {
    let marker = *bytes.get(offset)?;
    if marker & 0xF0 != 0xD0 {
        return None;
    }
    let (count, mut cursor) = binary_count(bytes, offset)?;
    let mut keys = Vec::with_capacity(count);
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        keys.push(read_be(bytes, cursor, ref_size)?);
        cursor = cursor.checked_add(ref_size)?;
    }
    for _ in 0..count {
        values.push(read_be(bytes, cursor, ref_size)?);
        cursor = cursor.checked_add(ref_size)?;
    }
    Some((keys, values))
}

fn binary_array(bytes: &[u8], offset: usize, ref_size: usize) -> Option<Vec<usize>> {
    let marker = *bytes.get(offset)?;
    if marker & 0xF0 != 0xA0 {
        return None;
    }
    let (count, mut cursor) = binary_count(bytes, offset)?;
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(read_be(bytes, cursor, ref_size)?);
        cursor = cursor.checked_add(ref_size)?;
    }
    Some(items)
}

fn binary_count(bytes: &[u8], offset: usize) -> Option<(usize, usize)> {
    let marker = *bytes.get(offset)?;
    let inline = (marker & 0x0F) as usize;
    if inline != 0x0F {
        return Some((inline, offset + 1));
    }
    let int_marker = *bytes.get(offset + 1)?;
    if int_marker & 0xF0 != 0x10 {
        return None;
    }
    let size = 1usize << (int_marker & 0x0F);
    let count = read_be(bytes, offset + 2, size)?;
    Some((count, offset + 2 + size))
}

fn read_be(bytes: &[u8], offset: usize, size: usize) -> Option<usize> {
    if size == 0 || size > 8 {
        return None;
    }
    let slice = bytes.get(offset..offset + size)?;
    let mut value = 0usize;
    for byte in slice {
        value = value.checked_shl(8)?.checked_add(*byte as usize)?;
    }
    Some(value)
}

fn be_usize(bytes: &[u8]) -> Option<usize> {
    read_be(bytes, 0, bytes.len())
}
fn is_keyed_hierarchy_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    const SUFFIXES: &[&str] = &["subviews", "contentview", "childviewcontrollers", "children", "views"];
    SUFFIXES.iter().any(|suffix| lower.ends_with(suffix))
}

fn is_legacy_hierarchy_suffix(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    ["subviews", "contentview", "childviewcontrollers", "view"].iter().any(|suffix| lower.ends_with(suffix))
}

fn hierarchy_suffix_excluded(key: &str, object: &NibObject) -> bool {
    ["NSSuperview", "NSNextKeyView", "NSPreviousKeyView"].contains(&key)
        || (key == "NSControlView" && is_non_view_cell(object))
}

fn add_hierarchy_child_field(
    object: &NibObject,
    key: &str,
    by_id: &BTreeMap<usize, &NibObject>,
    retained_ids: &BTreeSet<usize>,
    involved: &mut InsertionSet,
    parents: &mut InsertionParents,
    invalid: &mut usize,
) {
    for value in field_values(object, key) {
        if matches!(value, Null) {
            continue;
        }
        let collection = object_ref(Some(value)).and_then(|id| by_id.get(&id).copied());
        let Some(members) = nib_collection_members(collection) else {
            *invalid = invalid.saturating_add(1);
            continue;
        };
        involved.insert(object.archive_index);
        for member in members {
            add_hierarchy_reference(member, object.archive_index, retained_ids, involved, parents, invalid);
        }
    }
}

fn add_hierarchy_parent(
    child: usize,
    parent: usize,
    retained_ids: &BTreeSet<usize>,
    involved: &mut InsertionSet,
    parents: &mut InsertionParents,
    invalid: &mut usize,
) {
    if retained_ids.contains(&parent) {
        involved.insert(parent);
    }
    if !retained_ids.contains(&child) {
        *invalid = invalid.saturating_add(1);
        return;
    }
    involved.insert(child);
    match parents.get(child) {
        None => { parents.insert(child, Some(parent)); }
        Some(Some(previous)) if previous == parent => {}
        Some(_) => { parents.insert(child, None); }
    }
}

fn add_hierarchy_reference(
    value: &Json,
    parent: usize,
    retained_ids: &BTreeSet<usize>,
    involved: &mut InsertionSet,
    parents: &mut InsertionParents,
    invalid: &mut usize,
) {
    if matches!(value, Null) {
        return;
    }
    if let Some(child) = object_ref(Some(value)) {
        add_hierarchy_parent(child, parent, retained_ids, involved, parents, invalid);
    } else {
        *invalid = invalid.saturating_add(1);
    }
}

fn field_values<'a>(object: &'a NibObject, key: &str) -> Vec<&'a Json> {
    match object.values.get(key) {
        Some(Arr(items)) => items.iter().collect(),
        Some(value) => vec![value],
        None => Vec::new(),
    }
}

fn nib_collection_members(object: Option<&NibObject>) -> Option<Vec<&Json>> {
    let object = object?;
    if !is_nib_collection_object(object) {
        return None;
    }
    let keys = ["UINibEncoderEmptyKey", "NS.objects"];
    let present: Vec<&str> = keys.iter().copied().filter(|key| object.values.contains_key(*key)).collect();
    if present.len() > 1 {
        return None;
    }
    match present.first() {
        None => Some(Vec::new()),
        Some(key) => Some(field_values(object, key)),
    }
}

fn is_nib_collection_object(object: &NibObject) -> bool {
    const COLLECTIONS: &[&str] = &["NSArray", "NSMutableArray", "NSSet", "NSMutableSet"];
    COLLECTIONS.contains(&normalized_class_name(&object.class_name))
        || object.class_chain.iter().any(|class| COLLECTIONS.contains(&normalized_class_name(class)))
}

fn add_keyed_hierarchy_roots(
    value: &Json,
    by_id: &BTreeMap<usize, &NibObject>,
    retained_ids: &BTreeSet<usize>,
    roots: &mut BTreeSet<usize>,
    invalid: &mut usize,
) {
    if matches!(value, Null) {
        return;
    }
    if let Arr(items) = value {
        for item in items {
            add_keyed_hierarchy_roots(item, by_id, retained_ids, roots, invalid);
        }
        return;
    }
    let Some(id) = object_ref(Some(value)) else {
        *invalid = invalid.saturating_add(1);
        return;
    };
    if let Some(object) = by_id.get(&id).copied() {
        if is_nib_collection_object(object) {
            let Some(members) = nib_collection_members(Some(object)) else {
                *invalid = invalid.saturating_add(1);
                return;
            };
            for member in members {
                add_keyed_hierarchy_roots(member, by_id, retained_ids, roots, invalid);
            }
            return;
        }
    }
    if retained_ids.contains(&id) {
        roots.insert(id);
    }
}

fn is_non_view_cell(object: &NibObject) -> bool {
    const CELLS: &[&str] = &[
        "NSCell", "NSActionCell", "NSButtonCell", "NSComboBoxCell", "NSDatePickerCell",
        "NSFormCell", "NSLevelIndicatorCell", "NSMenuItemCell", "NSPathCell",
        "NSPathComponentCell", "NSPopUpButtonCell", "NSSearchFieldCell", "NSSecureTextFieldCell",
        "NSSegmentedCell", "NSSliderCell", "NSStepperCell", "NSTableHeaderCell", "NSTextFieldCell", "NSTokenFieldCell",
    ];
    CELLS.contains(&normalized_class_name(&object.class_name))
        || object.class_chain.iter().any(|class| CELLS.contains(&normalized_class_name(class)))
}

fn referenced_string(objects: &[NibObject], value: Option<&Json>) -> Option<String> {
    let value = value?;
    if let Some(text) = string_value(Some(value)) {
        return Some(text);
    }
    let id = object_ref(Some(value))?;
    let object = objects.iter().find(|object| object.archive_index == id)?;
    if normalized_class_name(&object.class_name) != "NSString" {
        return None;
    }
    if let Some(text) = string_value(object.values.get("NS.string")) {
        return Some(text);
    }
    if let Some(text) = nib_authored_string(objects, value) {
        return Some(text);
    }
    nib_exact_nsstring(objects, id)
}

fn nib_runtime_class_name(objects: &[NibObject], object: &NibObject) -> String {
    let archived = normalized_class_name(&object.class_name);
    let field = match archived {
        "NSClassSwapper" | "NSCustomObject" | "NSCustomResource" => Some("NSClassName"),
        "UIClassSwapper" => Some("UIClassName"),
        _ => None,
    };
    field.and_then(|key| referenced_string(objects, object.values.get(key)))
        .unwrap_or_else(|| archived.to_string())
}

fn nib_object_name(objects: &[NibObject], object: &NibObject, class_name: &str) -> String {
    const NAME_FIELDS: &[&str] = &[
        "title", "label", "identifier", "accessibilityLabel", "name", "contents",
        "NSTitle", "NSLabel", "UIAccessibilityLabel", "NSIdentifier",
    ];
    for key in NAME_FIELDS {
        if let Some(value) = referenced_string(objects, object.values.get(*key)) {
            return value;
        }
    }
    class_name.to_string()
}

fn decode_base64(encoded: &str) -> Option<Vec<u8>> {
    if encoded.len() % 4 != 0 {
        return None;
    }
    let mut output = Vec::with_capacity(encoded.len() / 4 * 3);
    let chunks = encoded.as_bytes().chunks_exact(4);
    let chunk_count = chunks.len();
    for (index, chunk) in chunks.enumerate() {
        let last = index + 1 == chunk_count;
        let a = base64_value(chunk[0])? as u32;
        let b = base64_value(chunk[1])? as u32;
        let c = if chunk[2] == b'=' { None } else { Some(base64_value(chunk[2])? as u32) };
        let d = if chunk[3] == b'=' { None } else { Some(base64_value(chunk[3])? as u32) };
        match (c, d) {
            (Some(c), Some(d)) => {
                output.push(((a << 2) | (b >> 4)) as u8);
                output.push(((b << 4) | (c >> 2)) as u8);
                output.push(((c << 6) | d) as u8);
            }
            (Some(c), None) if last && chunk[3] == b'=' && c & 0x03 == 0 => {
                output.push(((a << 2) | (b >> 4)) as u8);
                output.push(((b << 4) | (c >> 2)) as u8);
            }
            (None, None) if last && chunk[2] == b'=' && chunk[3] == b'=' && b & 0x0f == 0 => {
                output.push(((a << 2) | (b >> 4)) as u8);
            }
            _ => return None,
        }
    }
    Some(output)
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn object_ref(value: Option<&Json>) -> Option<usize> {
    let Obj(map) = value? else { return None };
    map.get("$nib_object_ref").or_else(|| map.get("CF$UID")).or_else(|| map.get("UID")).and_then(json_index)
}

fn json_index(value: &Json) -> Option<usize> {
    match value {
        Num(raw) => non_negative_index(raw),
        Obj(map) => {
            let kind = map.get("$plist_type").and_then(|item| item.text().ok());
            if kind == Some("uid") {
                return map.get("UID").or_else(|| map.get("CF$UID")).and_then(json_index);
            }
            if kind == Some("integer") {
                return map.get("decimal").and_then(|item| item.text().ok()).and_then(non_negative_index);
            }
            if map.len() == 1 {
                return map.get("CF$UID").or_else(|| map.get("UID")).and_then(json_index);
            }
            None
        }
        _ => None,
    }
}

fn non_negative_index(text: &str) -> Option<usize> {
    if text.is_empty() || text.starts_with('-') || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn string_value(value: Option<&Json>) -> Option<String> {
    match value? {
        Str(text) => Some(text.clone()),
        Obj(map) => match map.get("NS.string") {
            Some(Str(text)) => Some(text.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn node(id: &str, kind: &str, name: &str, attributes: Json, path: &str, digest: &str, description: &str) -> Json {
    obj(vec![
        ("id", s(id)),
        ("kind", s(kind)),
        ("name", s(if name.is_empty() { "object" } else { name })),
        ("location", Null),
        ("attributes", attributes),
        ("evidence", Arr(vec![evidence(path, digest, description)])),
    ])
}

fn edge(id: &str, from: &str, to: Option<&str>, relation: &str, path: &str, digest: &str, description: &str) -> Json {
    let mut fields = vec![
        ("id", s(id)),
        ("from", s(from)),
        ("relation", s(relation)),
        ("evidence", Arr(vec![evidence(path, digest, description)])),
        ("limitations", Arr(Vec::new())),
    ];
    if let Some(to) = to {
        fields.push(("to", s(to)));
        fields.push(("resolution", s("observed")));
    } else {
        fields.push(("to", Null));
        fields.push(("resolution", s("unresolved")));
        fields.push(("reason", s("destination_unresolved")));
    }
    obj(fields)
}

fn add_connection_edge(
    edges: &mut Vec<Json>,
    emitted: &mut usize,
    maximum: usize,
    omitted_connections: &mut usize,
    truncated: &mut bool,
    id: String,
    from: &str,
    to: Option<&str>,
    relation: &str,
    path: &str,
    digest: &str,
    description: &str,
    unresolved_reason: Option<&str>,
) -> bool {
    if *emitted >= maximum {
        *omitted_connections += 1;
        *truncated = true;
        return false;
    }
    let mut projected = edge(&id, from, to, relation, path, digest, description);
    if let Some(reason) = unresolved_reason {
        if let Obj(fields) = &mut projected {
            fields.insert("reason".into(), s(reason));
        }
    }
    edges.push(projected);
    *emitted += 1;
    true
}

fn evidence(path: &str, digest: &str, description: &str) -> Json {
    obj(vec![
        ("kind", s("interface_builder_resource")),
        ("description", s(description)),
        ("location", obj(vec![("address", Null), ("file_offset", Null)])),
        ("artifact_path", s(path)),
        ("artifact_sha256", s(digest)),
    ])
}

fn coverage_row(facet: &str, examined: usize, omitted: usize, force_reason: Option<&str>) -> Json {
    let partial = omitted > 0 || force_reason.is_some();
    let reason = if let Some(reason) = force_reason {
        s(reason)
    } else if omitted > 0 {
        s("bounded")
    } else {
        Null
    };
    obj(vec![
        ("facet", s(facet)),
        ("status", s(if partial { "partial" } else { "complete" })),
        ("reason", reason),
        ("examined", n_u64(examined as u64)),
        ("omitted", n_u64(omitted as u64)),
    ])
}

fn assign_owned(fields: &mut BTreeMap<Arc<str>, Json>, key: &str, value: Json) -> Result<(), String> {
    let owned = Arc::<str>::from(key);
    if let Some(previous) = fields.insert(Arc::clone(&owned), value) {
        let parked = next_parked(|candidate| fields.contains_key(candidate), key)?;
        fields.insert(Arc::from(parked), previous);
    }
    Ok(())
}

fn park_serialized(fields: &mut BTreeMap<String, Json>, key: &str, value: Json) -> Result<(), String> {
    let parked = next_parked(|candidate| fields.contains_key(candidate), key)?;
    fields.insert(parked, value);
    Ok(())
}

fn next_parked(occupied: impl Fn(&str) -> bool, key: &str) -> Result<String, String> {
    let mut parked = format!("$serialized.{key}");
    let mut generation = 2u32;
    while occupied(&parked) {
        plist::check_deadline()?;
        parked = format!("$serialized.{key}.{generation}");
        generation = generation.checked_add(1).ok_or_else(|| format!("Serialized field {key} has too many colliding names"))?;
        if generation > 1024 {
            return Err(format!("Serialized field {key} has too many colliding names"));
        }
    }
    Ok(parked)
}

fn obj_map(fields: Vec<(&str, Json)>) -> BTreeMap<String, Json> {
    fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect()
}

fn json_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

const DIGEST_POLL_BYTES: usize = 16_384;

struct PolledDigest {
    state: [u32; 8],
    length: u64,
    block: [u8; 64],
    used: usize,
    since_poll: usize,
}

impl PolledDigest {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            length: 0,
            block: [0; 64],
            used: 0,
            since_poll: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return plist::check_deadline();
        }
        while !data.is_empty() {
            if self.since_poll == 0 {
                plist::check_deadline()?;
            }
            let room = DIGEST_POLL_BYTES - self.since_poll;
            let take = room.min(data.len());
            self.absorb(&data[..take]);
            self.since_poll += take;
            if self.since_poll >= DIGEST_POLL_BYTES {
                self.since_poll = 0;
            }
            data = &data[take..];
        }
        Ok(())
    }

    fn absorb(&mut self, mut data: &[u8]) {
        self.length = self.length.saturating_add(data.len() as u64);
        if self.used > 0 {
            let need = 64 - self.used;
            let take = need.min(data.len());
            self.block[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used == 64 {
                let block = self.block;
                self.compress(&block);
                self.used = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.used = data.len();
        }
    }

    fn finish(mut self) -> Result<String, String> {
        plist::check_deadline()?;
        let bits = self.length.saturating_mul(8);
        self.absorb(&[0x80]);
        if self.used > 56 {
            let fill = 64 - self.used;
            self.absorb(&vec![0u8; fill]);
        }
        let fill = 56 - self.used;
        let mut tail = vec![0u8; fill];
        tail.extend(bits.to_be_bytes());
        self.absorb(&tail);
        let mut out = [0u8; 32];
        for (index, word) in self.state.iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        Ok(plist::hex(&out))
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ];
        let mut words = [0u32; 64];
        for index in 0..16 {
            words[index] = u32::from_be_bytes(block[index * 4..index * 4 + 4].try_into().unwrap());
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7) ^ words[index - 15].rotate_right(18) ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17) ^ words[index - 2].rotate_right(19) ^ (words[index - 2] >> 10);
            words[index] = words[index - 16].wrapping_add(s0).wrapping_add(words[index - 7]).wrapping_add(s1);
        }
        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[index]).wrapping_add(words[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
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
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

pub(crate) fn sha256_polled(bytes: &[u8]) -> Result<String, String> {
    let mut hasher = PolledDigest::new();
    hasher.update(bytes)?;
    hasher.finish()
}

pub(crate) fn members_digest(members: &[ipa::Member]) -> Result<String, String> {
    let mut hasher = PolledDigest::new();
    hasher.update(&(members.len() as u64).to_le_bytes())?;
    for member in members {
        hasher.update(&(member.path.len() as u64).to_le_bytes())?;
        hasher.update(member.path.as_bytes())?;
        hasher.update(&(member.bytes.len() as u64).to_le_bytes())?;
        hasher.update(&member.bytes)?;
    }
    hasher.finish()
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

const MAX_PLIST_EXPANDED: u64 = 64 * 1024 * 1024;
const MAX_PLIST_VISITS: usize = 200_000;
const MAX_PLIST_DEPTH: usize = 128;
const MAX_RETAINED_INTERFACE: usize = 4;
const MAX_RETAINED_INTERFACE_BYTES: usize = 64 * 1024 * 1024;

struct InterfaceStore {
    records: BTreeMap<String, Json>,
    order: Vec<String>,
    sizes: BTreeMap<String, usize>,
    bytes: usize,
}

fn interface_store() -> &'static Mutex<InterfaceStore> {
    static STORE: OnceLock<Mutex<InterfaceStore>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(InterfaceStore { records: BTreeMap::new(), order: Vec::new(), sizes: BTreeMap::new(), bytes: 0 }))
}

fn remember_interface(id: &str, record: &Json, size: usize) -> Result<bool, String> {
    if size > MAX_RETAINED_INTERFACE_BYTES {
        return Ok(false);
    }
    let mut guard = interface_store().lock().unwrap_or_else(|poison| poison.into_inner());
    if guard.sizes.contains_key(id) {
        if let Some(previous) = guard.sizes.get(id).copied() {
            guard.bytes = guard.bytes.saturating_sub(previous);
        }
        while guard.bytes.saturating_add(size) > MAX_RETAINED_INTERFACE_BYTES {
            let Some(victim) = guard.order.iter().position(|item| item != id) else {
                if let Some(previous) = guard.sizes.get(id).copied() {
                    guard.bytes = guard.bytes.saturating_add(previous);
                }
                return Ok(false);
            };
            let old = guard.order.remove(victim);
            if let Some(previous) = guard.sizes.remove(&old) {
                guard.bytes = guard.bytes.saturating_sub(previous);
            }
            guard.records.remove(&old);
        }
        guard.records.insert(id.to_string(), record.clone());
        guard.sizes.insert(id.to_string(), size);
        guard.bytes = guard.bytes.saturating_add(size);
        return Ok(true);
    }
    while guard.order.len() >= MAX_RETAINED_INTERFACE || guard.bytes.saturating_add(size) > MAX_RETAINED_INTERFACE_BYTES {
        let Some(old) = guard.order.first().cloned() else {
            return Ok(false);
        };
        guard.order.remove(0);
        if let Some(previous) = guard.sizes.remove(&old) {
            guard.bytes = guard.bytes.saturating_sub(previous);
        }
        guard.records.remove(&old);
    }
    guard.order.push(id.to_string());
    guard.records.insert(id.to_string(), record.clone());
    guard.sizes.insert(id.to_string(), size);
    guard.bytes = guard.bytes.saturating_add(size);
    Ok(true)
}

fn json_resident_lower_bound(value: &Json) -> Result<usize, String> {
    fn walk(value: &Json, depth: usize, seen: &mut usize) -> Result<usize, String> {
        *seen = seen.saturating_add(1);
        if *seen % 32 == 0 {
            plist::check_deadline()?;
        }
        if depth > 64 {
            return Err("Interface record exceeds 64 nesting levels".into());
        }
        const SLOT: usize = 24;
        match value {
            Null | Bool(_) => Ok(SLOT),
            Num(text) | Str(text) => Ok(SLOT.saturating_add(text.len())),
            Arr(items) => {
                let mut total = SLOT;
                for item in items {
                    total = total.saturating_add(walk(item, depth + 1, seen)?);
                }
                Ok(total)
            }
            Obj(map) => {
                let mut total = SLOT;
                for (key, item) in map {
                    total = total.saturating_add(SLOT).saturating_add(key.len());
                    total = total.saturating_add(walk(item, depth + 1, seen)?);
                }
                Ok(total)
            }
        }
    }
    walk(value, 0, &mut 0)
}

fn patch_coverage_reason(coverage: &mut Json, reason: &str) {
    let Arr(rows) = coverage else { return };
    for row in rows {
        let Obj(fields) = row else { continue };
        fields.insert("status".to_string(), s("partial"));
        match fields.get("reason") {
            Some(Null) | None => {
                fields.insert("reason".to_string(), s(reason));
            }
            Some(_) => {}
        }
    }
}

fn patch_unretained_record(record: &mut Json) {
    let Obj(map) = record else { return };
    if let Some(Arr(items)) = map.get_mut("limitations") {
        items.push(s(RETAINED_BYTES_LIMIT));
    }
    if let Some(Arr(docs)) = map.get_mut("documents") {
        for doc in docs {
            if let Obj(fields) = doc {
                fields.insert("hierarchy_complete".to_string(), Bool(false));
            }
        }
    }
    if let Some(Obj(graph)) = map.get_mut("graph") {
        graph.insert("truncated".to_string(), Bool(true));
        if let Some(coverage) = graph.get_mut("coverage") {
            patch_coverage_reason(coverage, "retained-bytes");
        }
    }
}

pub fn retained_interface_evidence(id: &str) -> Result<Json, String> {
    let guard = interface_store().lock().unwrap_or_else(|poison| poison.into_inner());
    guard.records.get(id).cloned().ok_or_else(|| format!("retained interface evidence {id} is not loaded in this process"))
}

const MAX_VIEW_ROWS: usize = 20_000;

fn inspect_view(args: &Json) -> Result<Json, String> {
    let _deadline = plist::begin_deadline(args)?;
    let Obj(map) = args else { return Err("Expected object".into()); };
    require_only(map, &["source", "view", "native_command_timeout_ms"])?;
    let source = map.get("source").ok_or("source is required")?;
    let view = map.get("view").ok_or("view is required")?;
    let Obj(source_map) = source else { return Err("source must be an object".into()); };
    let kind = required_text(source_map, "kind")?;
    let (record, evidence_id) = match kind {
        "retained-evidence" => {
            require_only(source_map, &["kind", "evidence_id"])?;
            let id = required_text(source_map, "evidence_id")?;
            let record = retained_analysis_evidence(id)?;
            (record, id.to_string())
        }
        "inline" => {
            require_only(source_map, &["kind", "evidence"])?;
            let evidence = source_map.get("evidence").ok_or("source evidence is required")?;
            let id = authenticate_evidence_record(evidence)?;
            (evidence.clone(), id)
        }
        "evidence-file" => {
            require_only(source_map, &["kind", "path", "evidence_id"])?;
            let path = required_text(source_map, "path")?;
            let bytes = plist::read_bytes(path, 64 * 1024 * 1024)?;
            let parsed = plist::parse_plist(&bytes).map_err(|error| format!("{path}: {error}"))?;
            let selected_id = source_map
                .get("evidence_id")
                .map(|value| required_text_value(value, "evidence_id"))
                .transpose()?;
            select_evidence_file_value(&parsed.value, path, selected_id)?
        }
        other => return Err(format!("source kind {other} is not a retained, inline, or file interface record")),
    };
    if is_interface_record(&record) {
        page_interface(&record, view, &evidence_id)
    } else {
        let authenticated_id = authenticate_evidence_record(&record)?;
        if authenticated_id != evidence_id {
            return Err("evidence_id does not match the authenticated Evidence record".into());
        }
        page_other_evidence(&record, view, &evidence_id)
    }
}

fn select_evidence_file_value(
    value: &Json,
    path: &str,
    selected_id: Option<&str>,
) -> Result<(Json, String), String> {
    if evidence_bundle_looks_like(value) {
        let records = authenticate_analysis_evidence_bundle(value)
            .map_err(|error| format!("{path}: {error}"))?;
        let record = match selected_id {
            Some(id) => records
                .into_iter()
                .find(|record| evidence_id_of(record) == Some(id))
                .ok_or_else(|| format!("Evidence bundle {path} contains no record {id}"))?,
            None if records.is_empty() => {
                return Err(format!("Evidence bundle {path} contains no Evidence records"));
            }
            None if records.len() > 1 => {
                return Err(format!(
                    "Evidence bundle {path} contains {} records; select one with source.evidence_id",
                    records.len()
                ));
            }
            None => records.into_iter().next().expect("one Evidence record"),
        };
        let id = authenticate_evidence_record(&record)?;
        return Ok((record, id));
    }

    let id = authenticate_evidence_record(value)
        .map_err(|error| format!("{path}: {error}"))?;
    if selected_id.is_some_and(|selected| selected != id) {
        return Err(format!(
            "Evidence file {path} holds {id}, not selected record {}",
            selected_id.unwrap_or_default()
        ));
    }
    Ok((value.clone(), id))
}

fn evidence_bundle_looks_like(value: &Json) -> bool {
    matches!(value, Obj(fields) if [
        "records", "artifacts", "providers", "environments", "scenarios", "captures", "unknowns"
    ].iter().any(|key| fields.contains_key(*key)))
}

fn authenticate_analysis_evidence_bundle(value: &Json) -> Result<Vec<Json>, String> {
    const REQUIRED: &[&str] = &[
        "evidence_format",
        "artifacts",
        "providers",
        "environments",
        "scenarios",
        "captures",
        "unknowns",
        "records",
    ];
    if !analysis_keys_are(value, REQUIRED) {
        return Err("Evidence bundle sections do not match the bundle schema".into());
    }
    if analysis_u64(analysis_get(value, "evidence_format")) != Some(2) {
        return Err("Evidence bundle format is unsupported".into());
    }
    for section in ["artifacts", "providers", "environments", "scenarios", "captures", "unknowns", "records"] {
        if analysis_array(value, section).is_none() {
            return Err(format!("Evidence bundle {section} must be an array"));
        }
    }

    let records = analysis_array(value, "records").expect("validated records array");
    let mut ids = BTreeSet::new();
    for record in records {
        let id = authenticate_evidence_record(record)?;
        if !ids.insert(id) {
            return Err("Evidence bundle contains duplicate record IDs".into());
        }
    }

    let unknowns = analysis_array(value, "unknowns").expect("validated unknowns array");
    for unknown in unknowns {
        validate_analysis_unknown(unknown)?;
    }
    validate_analysis_unknown_graph(unknowns, records)?;
    let canonical = canonical_analysis_evidence_bundle(records.to_vec(), unknowns.to_vec());
    if crate::evidence_bundle::canonical_json(&canonical)
        != crate::evidence_bundle::canonical_json(value)
    {
        return Err("Evidence bundle sections are not canonical".into());
    }
    Ok(records.to_vec())
}

fn canonical_analysis_evidence_bundle(records: Vec<Json>, unknowns: Vec<Json>) -> Json {
    let mut sorted_records = records;
    sorted_records.sort_by(|left, right| {
        analysis_text(left, "evidence_id")
            .unwrap_or("")
            .cmp(analysis_text(right, "evidence_id").unwrap_or(""))
    });
    let mut artifacts = Vec::new();
    let mut providers = Vec::new();
    let mut environments = Vec::new();
    let mut scenarios = Vec::new();
    let mut captures = Vec::new();
    for record in &sorted_records {
        let subject = analysis_get(record, "subject");
        let identity = analysis_get(subject, "identity");
        if analysis_text(identity, "kind") == Some("file") {
            artifacts.push(obj(vec![
                (
                    "digest",
                    obj(vec![("sha256", analysis_get(identity, "sha256").clone())]),
                ),
                ("format", analysis_get(identity, "format").clone()),
                ("architecture", analysis_get(identity, "architecture").clone()),
            ]));
        }
        providers.push(analysis_get(record, "provider").clone());
        if analysis_get(record, "environment") != &Null {
            environments.push(analysis_get(record, "environment").clone());
        }
        if analysis_text(record, "authority") == Some("controlled-replay") {
            scenarios.push(obj(vec![
                ("evidence_id", analysis_get(record, "evidence_id").clone()),
                ("operation", analysis_get(record, "operation").clone()),
                ("authority", analysis_get(record, "authority").clone()),
            ]));
        }
        if analysis_text(record, "predicate_type") == Some("rea.process-capture") {
            captures.push(obj(vec![
                ("evidence_id", analysis_get(record, "evidence_id").clone()),
                ("predicate_type", analysis_get(record, "predicate_type").clone()),
            ]));
        }
    }
    let mut sorted_unknowns = unknowns;
    sorted_unknowns.sort_by(|left, right| {
        analysis_text(left, "unknown_id")
            .unwrap_or("")
            .cmp(analysis_text(right, "unknown_id").unwrap_or(""))
            .then_with(|| {
                analysis_u64(analysis_get(left, "revision"))
                    .cmp(&analysis_u64(analysis_get(right, "revision")))
            })
    });
    obj(vec![
        ("evidence_format", Num("2".into())),
        ("artifacts", Arr(analysis_unique_sorted(artifacts))),
        ("providers", Arr(analysis_unique_sorted(providers))),
        ("environments", Arr(analysis_unique_sorted(environments))),
        ("scenarios", Arr({
            scenarios.sort_by(|left, right| {
                analysis_text(left, "evidence_id")
                    .unwrap_or("")
                    .cmp(analysis_text(right, "evidence_id").unwrap_or(""))
            });
            scenarios
        })),
        ("captures", Arr({
            captures.sort_by(|left, right| {
                analysis_text(left, "evidence_id")
                    .unwrap_or("")
                    .cmp(analysis_text(right, "evidence_id").unwrap_or(""))
            });
            captures
        })),
        ("unknowns", Arr(sorted_unknowns)),
        ("records", Arr(sorted_records)),
    ])
}

fn analysis_unique_sorted(values: Vec<Json>) -> Vec<Json> {
    let mut values = values
        .into_iter()
        .map(|value| (crate::evidence_bundle::canonical_json(&value), value))
        .collect::<Vec<_>>();
    values.sort_by(|left, right| left.0.cmp(&right.0));
    values.dedup_by(|left, right| left.0 == right.0);
    values.into_iter().map(|(_, value)| value).collect()
}

fn authenticate_evidence_record(record: &Json) -> Result<String, String> {
    validate_analysis_evidence_record(record)?;
    let id = analysis_text(record, "evidence_id").ok_or("Evidence ID is invalid")?;
    let expected = analysis_evidence_id(record)?;
    if id != expected {
        return Err(format!("Evidence semantic identifier does not match its record: {id}"));
    }
    Ok(id.to_string())
}

fn validate_analysis_evidence_record(record: &Json) -> Result<(), String> {
    const REQUIRED: &[&str] = &[
        "evidence_id",
        "evidence_format",
        "subject",
        "provider",
        "analysis_profile",
        "predicate_type",
        "operation",
        "parameters",
        "raw_result",
        "normalized_result",
        "confidence",
        "authority",
        "environment",
        "limitations",
        "relationship_coverage",
        "locations",
        "evidence_links",
    ];
    if !analysis_keys_are_with_optional(record, REQUIRED, &["caller_input_path", "caller_input_paths"]) {
        return Err("Evidence record does not match the record schema".into());
    }
    if analysis_u64(analysis_get(record, "evidence_format")) != Some(2) {
        return Err("Evidence format is unsupported".into());
    }
    let id = analysis_text(record, "evidence_id").unwrap_or("");
    if !analysis_prefixed_digest(id, "ev") {
        return Err("Evidence ID is invalid".into());
    }
    if !analysis_validate_subject(analysis_get(record, "subject")) {
        return Err("Evidence subject does not match its schema".into());
    }

    let provider = analysis_get(record, "provider");
    if !analysis_keys_are(provider, &["id", "name", "version"])
        || !analysis_nonempty(analysis_text(provider, "id"))
        || !analysis_nonempty(analysis_text(provider, "name"))
        || !(analysis_text(provider, "version").is_some()
            || analysis_get(provider, "version") == &Null)
    {
        return Err("Evidence provider does not match its schema".into());
    }
    let profile = analysis_get(record, "analysis_profile");
    if profile != &Null
        && (!analysis_keys_are(profile, &["provider", "parameters", "digest"])
            || !analysis_validate_provider(analysis_get(profile, "provider"))
            || !matches!(analysis_get(profile, "parameters"), Obj(_))
            || !analysis_digest_valid(analysis_text(profile, "digest").unwrap_or("")))
        {
            return Err("Analysis profile does not match its schema".into());
        }
    if analysis_get(profile, "provider") != provider && profile != &Null {
        return Err("Analysis profile provider does not match Evidence provider".into());
    }
    for key in ["predicate_type", "operation"] {
        if !analysis_nonempty(analysis_text(record, key)) {
            return Err(format!("{key} must be nonempty"));
        }
    }
    if !matches!(analysis_get(record, "parameters"), Obj(_)) {
        return Err("Evidence parameters must be an object".into());
    }
    if !matches!(analysis_get(record, "confidence"), Str(value) if ["observed", "derived", "inferred"].contains(&value.as_str())) {
        return Err("Evidence confidence is invalid".into());
    }
    if !matches!(analysis_get(record, "authority"), Str(value) if ["shipped-artifact", "controlled-replay", "historical-reference", "external-service", "analyst-inference"].contains(&value.as_str())) {
        return Err("Evidence authority is invalid".into());
    }
    let environment = analysis_get(record, "environment");
    if environment != &Null && !analysis_keys_are(environment, &["id", "platform", "architecture", "isolation"]) {
        return Err("Evidence environment does not match its schema".into());
    }
    if environment != &Null
        && (!analysis_nonempty(analysis_text(environment, "id"))
            || !analysis_nonempty(analysis_text(environment, "platform"))
            || !analysis_nonempty(analysis_text(environment, "architecture"))
            || !matches!(analysis_text(environment, "isolation"), Some("none" | "process" | "container" | "virtual-machine")))
    {
        return Err("Evidence environment does not match its schema".into());
    }
    if !analysis_array(record, "limitations").is_some_and(|items| items.iter().all(|item| item.text().is_ok())) {
        return Err("Evidence limitations must be strings".into());
    }
    if !analysis_validate_relationship_coverage(analysis_get(record, "relationship_coverage")) {
        return Err("Evidence relationship coverage does not match its schema".into());
    }
    if !analysis_array(record, "locations").is_some_and(|items| items.iter().all(analysis_validate_location)) {
        return Err("Evidence locations do not match their schema".into());
    }
    if !analysis_array(record, "evidence_links").is_some_and(|items| {
        items.iter().all(|item| item.text().is_ok_and(|id| analysis_prefixed_digest(id, "ev")))
    }) {
        return Err("Evidence links do not match their schema".into());
    }
    if analysis_has(record, "caller_input_path")
        && !analysis_get(record, "caller_input_path")
            .text()
            .is_ok_and(|value| !value.contains('\0'))
    {
        return Err("caller_input_path must be a NUL-free string".into());
    }
    if analysis_has(record, "caller_input_paths")
        && !matches!(analysis_get(record, "caller_input_paths"), Obj(fields) if fields.iter().all(|(key, value)| !key.contains('\0') && match value {
            Str(text) => !text.contains('\0'),
            Arr(items) => items.iter().all(|item| item.text().is_ok_and(|text| !text.contains('\0'))),
            _ => false,
        }))
    {
        return Err("caller_input_paths does not match its schema".into());
    }
    Ok(())
}

fn analysis_evidence_id(record: &Json) -> Result<String, String> {
    let identity = analysis_get(analysis_get(record, "subject"), "identity").clone();
    let mut semantic = BTreeMap::new();
    semantic.insert("subject".to_string(), identity);
    for key in [
        "provider",
        "analysis_profile",
        "predicate_type",
        "operation",
        "parameters",
        "raw_result",
        "normalized_result",
        "confidence",
        "authority",
        "environment",
        "limitations",
        "relationship_coverage",
        "locations",
        "evidence_links",
    ] {
        semantic.insert(key.to_string(), analysis_get(record, key).clone());
    }
    let digest = crate::evidence_bundle::digest_json(&Obj(semantic.into()))?;
    Ok(format!("ev_{digest}"))
}

fn analysis_validate_provider(value: &Json) -> bool {
    analysis_keys_are(value, &["id", "name", "version"])
        && analysis_nonempty(analysis_text(value, "id"))
        && analysis_nonempty(analysis_text(value, "name"))
        && analysis_nonempty(analysis_text(value, "version"))
}

fn analysis_validate_subject(subject: &Json) -> bool {
    if !analysis_keys_are(subject, &["identity", "name", "local_path"]) {
        return false;
    }
    let identity = analysis_get(subject, "identity");
    match analysis_text(identity, "kind") {
        Some("file") => {
            if !analysis_nonempty(analysis_text(subject, "name"))
                || !analysis_get(subject, "local_path").text().is_ok_and(|value| !value.contains('\0'))
            {
                return false;
            }
            let format = analysis_text(identity, "format").unwrap_or("");
            let architecture = analysis_get(identity, "architecture");
            analysis_keys_are(identity, &["kind", "sha256", "selection", "format", "architecture"])
                && analysis_digest_valid(analysis_text(identity, "sha256").unwrap_or(""))
                && analysis_is_subject_format(format)
                && analysis_valid_architecture(architecture, format)
                && analysis_validate_selection(analysis_get(identity, "selection"), format)
        }
        Some("url") => {
            analysis_get(subject, "name") == &Null
                && analysis_get(subject, "local_path") == &Null
                && analysis_keys_are(identity, &["kind", "url", "origin"])
                && analysis_nonempty(analysis_text(identity, "url"))
                && (analysis_get(identity, "origin") == &Null
                    || analysis_get(identity, "origin").text().is_ok())
        }
        Some("process") => {
            analysis_get(subject, "name") == &Null
                && analysis_get(subject, "local_path") == &Null
                && analysis_keys_are(identity, &["kind", "pid", "start_time", "executable_sha256"])
                && analysis_u64(analysis_get(identity, "pid")).is_some_and(|pid| pid > 0)
                && analysis_nonempty(analysis_text(identity, "start_time"))
                && (analysis_get(identity, "executable_sha256") == &Null
                    || analysis_digest_valid(analysis_text(identity, "executable_sha256").unwrap_or("")))
        }
        Some("session") => {
            analysis_get(subject, "name") == &Null
                && analysis_get(subject, "local_path") == &Null
                && analysis_keys_are(identity, &["kind", "session_kind", "id", "target"])
                && matches!(analysis_text(identity, "session_kind"), Some("rizin" | "gdb"))
                && analysis_nonempty(analysis_text(identity, "id"))
                && matches!(analysis_text(analysis_get(identity, "target"), "kind"), Some("file" | "unknown"))
        }
        Some("unknown") => {
            analysis_get(subject, "name") == &Null
                && analysis_get(subject, "local_path") == &Null
                && analysis_keys_are(identity, &["kind", "reason"])
                && matches!(analysis_text(identity, "reason"), Some("derived-from-linked-evidence" | "not-observed" | "unsupported-subject" | "withheld-by-caller"))
        }
        _ => false,
    }
}

fn analysis_validate_selection(selection: &Json, format: &str) -> bool {
    if selection == &Null {
        return true;
    }
    match analysis_text(selection, "kind") {
        Some("entry-point") => {
            (format == "raw-binary" || format == "gamecube-dol")
                && analysis_keys_are(selection, &["kind", "entry_point"])
                && analysis_text(selection, "entry_point").is_some_and(|value| {
                    value.strip_prefix("0x").is_some_and(|digits| {
                        !digits.is_empty()
                            && digits.len() <= 16
                            && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
                })
        }
        Some("esp-flash") => {
            format == "esp-flash-image"
                && analysis_keys_are(selection, &["kind", "flash_offset", "partition_table_offset"])
                && ["flash_offset", "partition_table_offset"].iter().all(|key| {
                    analysis_get(selection, key) == &Null
                        || analysis_u64(analysis_get(selection, key))
                            .is_some_and(|value| value <= u32::MAX as u64)
                })
        }
        Some("universal-slice") => {
            format == "mach-o-universal"
                && analysis_keys_are(selection, &["kind", "offset", "size", "cpu_type", "cpu_subtype"])
                && analysis_u64(analysis_get(selection, "offset")).is_some()
                && analysis_u64(analysis_get(selection, "size")).is_some_and(|size| size > 0)
                && ["cpu_type", "cpu_subtype"].iter().all(|key| {
                    analysis_get(selection, key) == &Null
                        || analysis_u64(analysis_get(selection, key))
                            .is_some_and(|value| value <= u32::MAX as u64)
                })
        }
        _ => false,
    }
}

fn analysis_valid_architecture(value: &Json, format: &str) -> bool {
    if value == &Null {
        return true;
    }
    let Some(architecture) = value.text().ok() else {
        return false;
    };
    if format == "gamecube-dol" {
        return architecture == "powerpc";
    }
    if format == "raw-binary" {
        return matches!(architecture, "6502" | "x86" | "x86_64" | "arm" | "arm64" | "arm64_32" | "mips" | "riscv" | "powerpc" | "m68k" | "hexagon" | "xtensa");
    }
    matches!(architecture, "x86" | "x86_64" | "arm" | "arm64" | "arm64_32" | "mips" | "riscv" | "powerpc" | "hexagon" | "xtensa")
}

/// The registered subject-format set has one owner:
/// crate::evidence_bundle::is_subject_format. This validator reads that
/// owner, so the two re-verification routes cannot drift apart, and the
/// packet-capture forms "pcap" and "pcapng" are registered there once.
fn analysis_is_subject_format(value: &str) -> bool {
    crate::evidence_bundle::is_subject_format(value)
}

fn analysis_validate_relationship_coverage(value: &Json) -> bool {
    if value == &Null {
        return true;
    }
    match analysis_text(value, "status") {
        Some("complete") => analysis_keys_are_with_optional(value, &["status"], &["diagnostics", "discovery"]),
        Some("partial") => {
            analysis_keys_are_with_optional(value, &["status", "limitations"], &["limited_directions", "diagnostics", "discovery"])
                && analysis_array(value, "limitations").is_some_and(|items| !items.is_empty())
        }
        Some("unknown") => {
            analysis_keys_are_with_optional(value, &["status", "reason"], &["limited_directions", "diagnostics", "discovery"])
                && analysis_nonempty(analysis_text(value, "reason"))
        }
        _ => false,
    }
}

fn analysis_validate_location(value: &Json) -> bool {
    match analysis_text(value, "kind") {
        Some("address") => analysis_keys_are(value, &["kind", "address"]) && analysis_nonempty(analysis_text(value, "address")),
        Some("address-range") => analysis_keys_are(value, &["kind", "start", "end"]) && analysis_nonempty(analysis_text(value, "start")) && analysis_nonempty(analysis_text(value, "end")),
        Some("artifact-path") => analysis_keys_are(value, &["kind", "path"]) && analysis_nonempty(analysis_text(value, "path")),
        Some("file-offset") => analysis_keys_are(value, &["kind", "offset"]) && analysis_u64(analysis_get(value, "offset")).is_some(),
        Some("file-offset-range") => analysis_keys_are(value, &["kind", "start", "end"]) && analysis_u64(analysis_get(value, "start")).is_some() && analysis_u64(analysis_get(value, "end")).is_some(),
        _ => false,
    }
}

fn validate_analysis_unknown(value: &Json) -> Result<(), String> {
    const REQUIRED: &[&str] = &[
        "unknown_id",
        "revision",
        "previous_revision_digest",
        "revision_digest",
        "scope_digest",
        "question",
        "status",
        "severity",
        "domain",
        "supporting_evidence_ids",
        "contradicting_evidence_ids",
        "required_authority",
        "required_confidence",
        "required_environment",
        "recommended_probes",
        "relationships",
        "resolution",
        "mutation_evidence_ids",
    ];
    if !analysis_keys_are_with_optional(value, REQUIRED, &["comparison_conclusion_scope"]) {
        return Err("Residual unknown revision does not match its schema".into());
    }
    let id = analysis_text(value, "unknown_id").unwrap_or("");
    let revision = analysis_u64(analysis_get(value, "revision")).ok_or("Residual unknown revision number is invalid")?;
    let previous = analysis_get(value, "previous_revision_digest");
    let digest = analysis_text(value, "revision_digest").unwrap_or("");
    let scope = analysis_get(value, "scope_digest");
    if revision == 0
        || !analysis_prefixed_digest(id, "unk")
        || !analysis_digest_valid(digest)
        || (previous != &Null && !analysis_digest_valid(previous.text().unwrap_or("")))
        || (scope != &Null && !analysis_digest_valid(scope.text().unwrap_or("")))
        || ((revision == 1) != (previous == &Null))
        || !analysis_nonempty(analysis_text(value, "question"))
        || !analysis_nonempty(analysis_text(value, "domain"))
        || !matches!(analysis_text(value, "status"), Some("open" | "investigating" | "blocked" | "contradicted" | "resolved"))
        || !matches!(analysis_text(value, "severity"), Some("low" | "medium" | "high" | "critical"))
        || !matches!(analysis_text(value, "required_confidence"), Some("observed" | "derived" | "inferred"))
    {
        return Err("Residual unknown identity or revision facts are invalid".into());
    }
    let authority = analysis_get(value, "required_authority");
    if authority != &Null
        && !matches!(authority.text().ok(), Some("shipped-artifact" | "controlled-replay" | "historical-reference" | "external-service" | "analyst-inference"))
    {
        return Err("Residual unknown authority is invalid".into());
    }
    for field in ["supporting_evidence_ids", "contradicting_evidence_ids", "mutation_evidence_ids"] {
        let ids = analysis_array(value, field).ok_or("Residual unknown evidence references must be arrays")?;
        if field == "mutation_evidence_ids" && ids.is_empty() {
            return Err("Residual unknown mutation evidence is required".into());
        }
        let mut unique = BTreeSet::new();
        for item in ids {
            let evidence_id = item.text().map_err(|_| "Residual unknown Evidence ID is invalid")?;
            if !analysis_prefixed_digest(evidence_id, "ev") || !unique.insert(evidence_id) {
                return Err("Residual unknown Evidence ID is invalid or duplicated".into());
            }
        }
    }
    if analysis_text(value, "status") == Some("contradicted")
        && analysis_array(value, "contradicting_evidence_ids").is_some_and(|ids| ids.is_empty())
    {
        return Err("Contradicted status requires contradicting Evidence".into());
    }
    let support: BTreeSet<&str> = analysis_array(value, "supporting_evidence_ids")
        .unwrap_or(&[])
        .iter()
        .filter_map(|item| item.text().ok())
        .collect();
    let oppose: BTreeSet<&str> = analysis_array(value, "contradicting_evidence_ids")
        .unwrap_or(&[])
        .iter()
        .filter_map(|item| item.text().ok())
        .collect();
    if support.iter().any(|id| oppose.contains(id)) {
        return Err("Evidence cannot simultaneously support and contradict".into());
    }
    let probes = analysis_array(value, "recommended_probes").ok_or("Residual unknown probes must be an array")?;
    if !probes.iter().all(|probe| {
        analysis_keys_are(probe, &["operation", "rationale"])
            && analysis_nonempty(analysis_text(probe, "operation"))
            && analysis_nonempty(analysis_text(probe, "rationale"))
    }) {
        return Err("Residual unknown probes are invalid".into());
    }
    let relationships = analysis_array(value, "relationships").ok_or("Residual unknown relationships must be an array")?;
    let mut relationship_set = BTreeSet::new();
    if !relationships.iter().all(|relationship| {
        let kind = analysis_text(relationship, "type").unwrap_or("");
        let related = analysis_text(relationship, "unknown_id").unwrap_or("");
        analysis_keys_are(relationship, &["type", "unknown_id"])
            && matches!(kind, "depends-on" | "related-to" | "contradicts")
            && analysis_prefixed_digest(related, "unk")
            && related != id
            && relationship_set.insert((kind.to_owned(), related.to_owned()))
    }) {
        return Err("Residual unknown relationships are invalid".into());
    }
    let resolution = analysis_get(value, "resolution");
    if (analysis_text(value, "status") == Some("resolved")) != (resolution != &Null) {
        return Err("Residual unknown resolution does not match status".into());
    }
    if resolution != &Null {
        let disposition = analysis_text(resolution, "disposition").unwrap_or("");
        let ids = analysis_array(resolution, "evidence_ids").ok_or("Residual unknown resolution Evidence is invalid")?;
        if !analysis_keys_are(resolution, &["disposition", "rationale", "evidence_ids"])
            || !analysis_nonempty(analysis_text(resolution, "rationale"))
            || !matches!(disposition, "verified" | "withdrawn" | "out-of-scope")
            || (disposition == "verified" && ids.is_empty())
            || !ids.iter().all(|item| item.text().is_ok_and(|id| analysis_prefixed_digest(id, "ev")))
        {
            return Err("Residual unknown resolution is invalid".into());
        }
        if disposition == "verified"
            && ids.iter().filter_map(|item| item.text().ok()).any(|evidence_id| !support.contains(evidence_id))
        {
            return Err("Verified resolution Evidence must support the unknown".into());
        }
    }
    let required_environment = analysis_get(value, "required_environment");
    if required_environment != &Null
        && (!analysis_keys_are(required_environment, &["id", "platform", "architecture", "isolation"])
            || ["id", "platform", "architecture", "isolation"].iter().any(|key| {
                analysis_get(required_environment, key) != &Null
                    && analysis_get(required_environment, key).text().is_err()
            }))
    {
        return Err("Residual unknown environment requirement is invalid".into());
    }
    let semantic = Obj(match value {
        Obj(fields) => fields
            .iter()
            .filter(|(key, _)| key.as_str() != "revision_digest")
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
        _ => crate::JsonObject::new(),
    });
    if crate::evidence_bundle::digest_json(&semantic)? != digest {
        return Err("Residual unknown revision digest does not match".into());
    }
    let mut immutable = BTreeMap::new();
    immutable.insert("domain".into(), s(analysis_text(value, "domain").unwrap_or("").trim()));
    immutable.insert("question".into(), s(&analysis_normalize_question(analysis_text(value, "question").unwrap_or(""))));
    immutable.insert("scope_digest".into(), scope.clone());
    if analysis_has(value, "comparison_conclusion_scope") {
        immutable.insert(
            "comparison_conclusion_scope".into(),
            analysis_get(value, "comparison_conclusion_scope").clone(),
        );
    }
    let expected_id = format!("unk_{}", crate::evidence_bundle::digest_json(&Obj(immutable.into()))?);
    if expected_id != id {
        return Err("Residual unknown ID does not match its immutable identity".into());
    }
    Ok(())
}

fn validate_analysis_unknown_graph(unknowns: &[Json], records: &[Json]) -> Result<(), String> {
    let mut histories: BTreeMap<String, Vec<&Json>> = BTreeMap::new();
    let evidence_by_id: BTreeMap<&str, &Json> = records
        .iter()
        .filter_map(|record| Some((analysis_text(record, "evidence_id")?, record)))
        .collect();
    for unknown in unknowns {
        for field in ["supporting_evidence_ids", "contradicting_evidence_ids", "mutation_evidence_ids"] {
            for id in analysis_array(unknown, field).unwrap_or(&[]) {
                let id = id.text().map_err(|_| "Residual unknown evidence reference is invalid")?;
                if !evidence_by_id.contains_key(id) {
                    return Err(format!("Residual unknown references missing Evidence {id}"));
                }
            }
        }
        if let Obj(resolution) = analysis_get(unknown, "resolution") {
            if let Some(ids) = resolution.get("evidence_ids").and_then(|value| value.array().ok()) {
                for id in ids {
                    let id = id.text().map_err(|_| "Residual unknown resolution Evidence is invalid")?;
                    let evidence = evidence_by_id
                        .get(id)
                        .copied()
                        .ok_or_else(|| format!("Residual unknown resolution references missing Evidence {id}"))?;
                    let resolution_value = Obj(resolution.clone());
                    if analysis_text(&resolution_value, "disposition") == Some("verified")
                        && !analysis_evidence_qualifies_unknown(unknown, evidence)
                    {
                        return Err(format!("Verified resolution Evidence {id} does not qualify"));
                    }
                }
            }
        }
        let unknown_id = analysis_text(unknown, "unknown_id").unwrap_or("").to_owned();
        histories.entry(unknown_id).or_default().push(unknown);
    }
    let mut current = BTreeMap::new();
    for (id, revisions) in &histories {
        let mut ordered = revisions.clone();
        ordered.sort_by_key(|unknown| analysis_u64(analysis_get(unknown, "revision")).unwrap_or(0));
        for (index, unknown) in ordered.iter().enumerate() {
            if analysis_u64(analysis_get(unknown, "revision")) != Some(index as u64 + 1) {
                return Err(format!("Residual unknown revision history has a gap: {id}"));
            }
            if index > 0
                && analysis_get(unknown, "previous_revision_digest")
                    != analysis_get(ordered[index - 1], "revision_digest")
            {
                return Err(format!("Residual unknown revision chain is invalid: {id}"));
            }
        }
        if let Some(head) = ordered.last() {
            current.insert(id.clone(), *head);
        }
    }
    for unknown in unknowns {
        for relationship in analysis_array(unknown, "relationships").unwrap_or(&[]) {
            let target = analysis_text(relationship, "unknown_id").unwrap_or("");
            if !histories.contains_key(target) {
                return Err(format!("Residual unknown references missing question {target}"));
            }
        }
    }
    let mut colors: BTreeMap<String, u8> = BTreeMap::new();
    for root in current.keys() {
        if colors.get(root).copied() == Some(2) {
            continue;
        }
        let mut stack = vec![(root.clone(), false)];
        while let Some((node, exiting)) = stack.pop() {
            if exiting {
                colors.insert(node, 2);
                continue;
            }
            match colors.get(&node).copied().unwrap_or(0) {
                1 => return Err(format!("Residual unknown dependency cycle: {node}")),
                2 => continue,
                _ => {}
            }
            colors.insert(node.clone(), 1);
            stack.push((node.clone(), true));
            if let Some(head) = current.get(&node) {
                for relationship in analysis_array(head, "relationships").unwrap_or(&[]) {
                    if analysis_text(relationship, "type") != Some("depends-on") {
                        continue;
                    }
                    let dependency = analysis_text(relationship, "unknown_id").unwrap_or("").to_owned();
                    if colors.get(&dependency).copied() == Some(1) {
                        return Err(format!("Residual unknown dependency cycle: {dependency}"));
                    }
                    if colors.get(&dependency).copied() != Some(2) {
                        stack.push((dependency, false));
                    }
                }
            }
        }
    }
    Ok(())
}

fn analysis_evidence_qualifies_unknown(unknown: &Json, evidence: &Json) -> bool {
    if analysis_array(unknown, "contradicting_evidence_ids").is_some_and(|items| !items.is_empty()) {
        return false;
    }
    let required_authority = analysis_get(unknown, "required_authority");
    if required_authority != &Null && required_authority != analysis_get(evidence, "authority") {
        return false;
    }
    let rank = |value: Option<&str>| match value {
        Some("inferred") => 1,
        Some("derived") => 2,
        Some("observed") => 3,
        _ => 0,
    };
    if rank(analysis_text(evidence, "confidence")) < rank(analysis_text(unknown, "required_confidence")) {
        return false;
    }
    let required = analysis_get(unknown, "required_environment");
    if required == &Null {
        return true;
    }
    let actual = analysis_get(evidence, "environment");
    if actual == &Null {
        return false;
    }
    ["id", "platform", "architecture", "isolation"].iter().all(|key| {
        analysis_get(required, key) == &Null || analysis_get(required, key) == analysis_get(actual, key)
    })
}

fn analysis_normalize_question(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn analysis_get<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Obj(fields) => fields.get(key).unwrap_or(&Null),
        _ => &Null,
    }
}

fn analysis_has(value: &Json, key: &str) -> bool {
    matches!(value, Obj(fields) if fields.contains_key(key))
}

fn analysis_text<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    analysis_get(value, key).text().ok()
}

fn analysis_array<'a>(value: &'a Json, key: &str) -> Option<&'a [Json]> {
    analysis_get(value, key).array().ok().map(Vec::as_slice)
}

fn analysis_u64(value: &Json) -> Option<u64> {
    match value {
        Num(raw) => raw.parse::<u64>().ok(),
        _ => None,
    }
}

fn analysis_keys_are(value: &Json, required: &[&str]) -> bool {
    matches!(value, Obj(fields) if fields.len() == required.len() && required.iter().all(|key| fields.contains_key(*key)))
}

fn analysis_keys_are_with_optional(value: &Json, required: &[&str], optional: &[&str]) -> bool {
    matches!(value, Obj(fields) if required.iter().all(|key| fields.contains_key(*key)) && fields.keys().all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str())))
}

fn analysis_nonempty(value: Option<&str>) -> bool {
    value.is_some_and(|value| !value.is_empty())
}

fn analysis_digest_valid(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn analysis_prefixed_digest(value: &str, prefix: &str) -> bool {
    value.starts_with(&format!("{prefix}_"))
        && analysis_digest_valid(value.get(prefix.len() + 1..).unwrap_or(""))
}

fn retained_analysis_evidence(id: &str) -> Result<Json, String> {
    retained_interface_evidence(id)
        .or_else(|_| crate::artifact_formats::retained_evidence_by_id(id))
        .or_else(|_| crate::dissect::retained_capture_evidence(id))
        .or_else(|_| crate::image_load::retained_image_evidence(id))
        .or_else(|_| crate::cdp_client::recall_evidence(id))
        .or_else(|_| retained_session_evidence(id).ok_or_else(|| format!("retained Evidence {id} is not loaded in this process")))
}

fn retained_session_evidence(id: &str) -> Option<Json> {
    crate::session_db::with_current_session(|database| {
        let database = database.lock().unwrap_or_else(|poison| poison.into_inner());
        let bundle = database.export_evidence_bundle();
        let records = bundle.get("records").ok()?.array().ok()?;
        records.iter().find(|record| {
            record.get("evidence_id").and_then(Json::text).ok() == Some(id)
        }).cloned()
    }).flatten()
}

fn page_other_evidence(record: &Json, view: &Json, evidence_id: &str) -> Result<Json, String> {
    if let Some(embedded) = evidence_id_of(record) {
        if evidence_id != "inline" && embedded != evidence_id {
            return Err("evidence_id does not match the retained record".into());
        }
    }
    let Obj(view_map) = view else { return Err("view must be an object".into()); };
    let kind = required_text(view_map, "kind")?;
    let operation = required_text_value(record.get("operation")?, "operation")?;
    if operation == "inspect_go_binary" {
        return page_go_evidence(record, view_map, evidence_id);
    }
    if kind == "summary" {
        return generic_evidence_summary(record, view, evidence_id, operation);
    }
    Err(format!("retained Evidence from {operation} does not provide view kind {kind}"))
}

fn generic_evidence_summary(record: &Json, view: &Json, evidence_id: &str, operation: &str) -> Result<Json, String> {
    let Obj(view_map) = view else { return Err("view must be an object".into()); };
    require_only(view_map, &["kind"])?;
    let normalized = record.get("normalized_result")?;
    let Obj(fields) = normalized else { return Err("retained Evidence has no normalized result object".into()); };
    let mut collection_counts = BTreeMap::new();
    for (key, value) in fields {
        if let Arr(items) = value {
            collection_counts.insert(key.clone(), n_u64(items.len() as u64));
        }
    }
    let summary = obj(vec![
        ("operation", s(operation)),
        ("provider", record.get("provider").cloned().unwrap_or(Null)),
        ("artifact", normalized.get("artifact").cloned().unwrap_or(Null)),
        ("normalized_fields", strings(&fields.keys().cloned().collect::<Vec<_>>())),
        ("collection_counts", Obj(collection_counts.into())),
    ]);
    Ok(obj(vec![
        ("kind", s("summary")),
        ("parent_evidence_id", s(evidence_id)),
        ("parent_operation", s(operation)),
        ("view", obj(vec![("kind", s("summary"))])),
        ("summary", summary),
        ("limitations", record.get("limitations").cloned().unwrap_or_else(|_| Arr(Vec::new()))),
        ("coverage", obj(vec![
            ("status", s("complete-within-view")),
            ("examined", n_u64(1)),
            ("total", n_u64(1)),
            ("next_offset", Null),
            ("exhausted", flag(true)),
        ])),
    ]))
}

fn page_go_evidence(record: &Json, view: &BTreeMap<String, Json>, evidence_id: &str) -> Result<Json, String> {
    match required_text(view, "kind")? {
        "summary" => {
            require_only(view, &["kind"])?;
            page_go_summary(record, evidence_id)
        }
        "go" => page_go_rows(record, view, evidence_id),
        other => Err(format!("Go build Evidence supports summary and go views, not {other}")),
    }
}

fn page_go_summary(record: &Json, evidence_id: &str) -> Result<Json, String> {
    let normalized = record.get("normalized_result")?;
    let artifact = normalized.get("artifact")?.clone();
    let build_info = normalized.get("build_info").cloned().unwrap_or(Null);
    let module = build_info.get("module").ok();
    let dependencies = module.and_then(|value| value.get("dependencies").ok()).and_then(|value| value.array().ok());
    let settings = module.and_then(|value| value.get("settings").ok()).and_then(|value| value.array().ok());
    let literals = normalized.get("string_literals").ok();
    let literal_items = literals.and_then(|value| value.get("items").ok()).and_then(|value| value.array().ok());
    let mut fields = vec![
        ("kind", s("summary")),
        ("view", obj(vec![("kind", s("summary"))])),
        ("parent_operation", s("inspect_go_binary")),
        ("parent_evidence_id", s(evidence_id)),
        ("parent_digest", s(evidence_id.strip_prefix("ev_").unwrap_or(evidence_id))),
        ("artifact", artifact.clone()),
        ("source_coverage", go_source_coverage(&build_info, literals)),
        ("limitations", bounded_messages(record, normalized, evidence_id, "limitations")),
        ("unknowns", go_unknowns(&build_info, literals)),
    ];
    let mut summary = vec![
        ("bytes", artifact.get("bytes").cloned().unwrap_or(Null)),
        ("format", normalized.get("format").cloned().unwrap_or(Null)),
        ("architecture", normalized.get("architecture").cloned().unwrap_or(Null)),
        ("bits", normalized.get("bits").cloned().unwrap_or(Null)),
        ("byte_order", normalized.get("byte_order").cloned().unwrap_or(Null)),
    ];
    if let Ok(selection) = normalized.get("selected_slice") { summary.push(("selected_slice", selection.clone())); }
    if matches!(build_info, Null) {
        summary.push(("build_info", Null));
    } else {
        summary.push(("build_info", go_build_info_summary(&build_info)));
    }
    if let Some(literals) = literals {
        summary.push(("string_literals", obj(vec![
            ("discovered_count", literals.get("discovered_count").cloned().unwrap_or(Null)),
            ("aggregate_bytes", literals.get("aggregate_bytes").cloned().unwrap_or(Null)),
            ("truncated", literals.get("truncated").cloned().unwrap_or(Null)),
            ("available_count", n_u64(literal_items.map_or(0, |items| items.len()) as u64)),
        ])));
    }
    fields.push(("summary", obj(summary)));
    fields.push(("coverage", obj(vec![
        ("status", s("complete-within-view")),
        ("examined", n_u64(1)),
        ("total", n_u64(1)),
        ("next_offset", Null),
        ("exhausted", flag(true)),
    ])));
    let _ = (dependencies, settings);
    Ok(obj(fields))
}

fn go_build_info_summary(info: &Json) -> Json {
    let module = info.get("module").ok();
    let module_summary = module.map(|module| obj(vec![
        ("path", module.get("path").cloned().unwrap_or(Null)),
        ("main", module.get("main").cloned().unwrap_or(Null)),
        ("complete", module.get("complete").cloned().unwrap_or(Null)),
        ("available_counts", obj(vec![
            ("dependencies", array_count(module, "dependencies")),
            ("settings", array_count(module, "settings")),
            ("unparsed_lines", array_count(module, "unparsed_lines")),
            ("unparsed_line_bytes_base64", array_count(module, "unparsed_line_bytes_base64")),
        ])),
    ])).unwrap_or(Null);
    obj(vec![
        ("header_offset", info.get("header_offset").cloned().unwrap_or(Null)),
        ("encoding", info.get("encoding").cloned().unwrap_or(Null)),
        ("go_version", info.get("go_version").cloned().unwrap_or(Null)),
        ("version_location", info.get("version_location").cloned().unwrap_or(Null)),
        ("module_location", info.get("module_location").cloned().unwrap_or(Null)),
        ("module", module_summary),
    ])
}

fn array_count(value: &Json, key: &str) -> Json {
    n_u64(value.get(key).ok().and_then(|item| item.array().ok()).map_or(0, |items| items.len()) as u64)
}

fn go_source_coverage(build_info: &Json, literals: Option<&Json>) -> Json {
    let info_available = !matches!(build_info, Null);
    let module_complete = build_info.get("module").ok().and_then(|module| module.get("complete").ok()).cloned().unwrap_or(Null);
    let literal_coverage = match literals {
        None => "not-requested",
        Some(value) if matches!(value.get("truncated"), Ok(Bool(true))) => "truncated",
        Some(_) => "complete",
    };
    obj(vec![
        ("build_info_available", flag(info_available)),
        ("module_parse_complete", module_complete),
        ("runtime_dependencies", s("unknown")),
        ("string_literals", s(literal_coverage)),
    ])
}

fn go_unknowns(build_info: &Json, literals: Option<&Json>) -> Json {
    let mut rows = vec!["Embedded build records do not establish complete runtime dependencies or target behavior.".to_string()];
    if matches!(build_info, Null) {
        rows.push("Build information is unavailable; language and dependencies remain unknown.".to_string());
    } else {
        if matches!(build_info.get("module").and_then(|module| module.get("complete")), Ok(Bool(false))) {
            rows.push("Some module records were not parsed; consult the complete parent Evidence for original lines and bytes.".to_string());
        }
        if matches!(build_info.get("module").and_then(|module| module.get("main")), Ok(Null)) {
            rows.push("No main module was decoded; embedded dependency coverage remains unknown.".to_string());
        }
    }
    if let Some(literals) = literals {
        rows.push("Recovered string_literals reflect static (ptr, len) pairs into read-only data; stack/immediate strings and runtime reachability remain unknown.".to_string());
        if matches!(literals.get("truncated"), Ok(Bool(true))) {
            rows.push("Static (ptr, len) string_literals were truncated by item, aggregate-byte or scan budgets; additional candidates remain uninspected.".to_string());
        }
    }
    // uniqueSorted: Unicode code point order. UTF-8 byte order is that order.
    rows.sort();
    rows.dedup();
    strings(&rows)
}

fn bounded_messages(record: &Json, normalized: &Json, _evidence_id: &str, field: &str) -> Json {
    let mut messages = BTreeSet::new();
    for owner in [record, normalized] {
        if let Ok(items) = owner.get(field).and_then(Json::array) {
            messages.extend(items.iter().filter_map(|item| item.text().ok().map(str::to_string)));
        }
    }
    strings(&messages.into_iter().collect::<Vec<_>>())
}

fn page_go_rows(record: &Json, view: &BTreeMap<String, Json>, evidence_id: &str) -> Result<Json, String> {
    let collection = required_text(view, "collection")?;
    let allowed: &[&str] = match collection {
        "dependencies" => &["kind", "collection", "indices", "offset", "limit", "paths", "fields"],
        "settings" => &["kind", "collection", "indices", "offset", "limit", "keys", "fields"],
        "string_literals" => &["kind", "collection", "indices", "offset", "limit", "values", "contains", "fields"],
        _ => return Err(analysis_view_input_error(vec![obj(vec![
            ("path", Arr(vec![s("view"), s("collection")])),
            ("reason", s("invalid_value")),
            ("expected", Arr(vec![s("dependencies"), s("settings"), s("string_literals")])),
        ])])),
    };
    require_only(view, allowed)?;
    let offset = view.get("offset").map(|value| json_usize(value, "offset")).transpose()?.unwrap_or(0);
    let limit = go_view_limit(view)?;
    let indices = optional_index_set(view, "indices")?;
    let fields = optional_text_set(view, "fields")?;
    let normalized = record.get("normalized_result")?;
    let build_info = normalized.get("build_info").cloned().unwrap_or(Null);
    let module = build_info.get("module").ok();
    let requested_fields: &[&str] = match collection {
        "dependencies" => &["path", "version", "sum", "replacement"],
        "settings" => &["key", "value"],
        _ => &["value", "location", "first_header_offset", "reference_count"],
    };
    if fields.as_ref().is_some_and(|values| values.iter().any(|field| !requested_fields.contains(&field.as_str()))) {
        return Err(format!("fields contains a value not supported by Go {collection}"));
    }
    let (rows, total) = match collection {
        "dependencies" | "settings" => {
            let Some(module) = module else {
                return Ok(go_unavailable_page(record, normalized, evidence_id, view, collection, offset, limit));
            };
            let key = if collection == "dependencies" { "dependencies" } else { "settings" };
            let source = module.get(key).and_then(Json::array)?;
            let paths = optional_text_set(view, "paths")?;
            let keys = optional_text_set(view, "keys")?;
            let filtered: Vec<(usize, &Json)> = source.iter().enumerate().filter(|(index, row)| {
                indices.as_ref().map_or(true, |set| set.contains(index)) && if collection == "dependencies" {
                    paths.as_ref().map_or(true, |set| row.get("path").and_then(Json::text).ok().is_some_and(|value| set.contains(value)))
                } else {
                    keys.as_ref().map_or(true, |set| row.get("key").and_then(Json::text).ok().is_some_and(|value| set.contains(value)))
                }
            }).collect();
            let total = filtered.len();
            let page: Vec<Json> = filtered.into_iter().skip(offset).take(limit).map(|(index, row)| {
                project_go_row(row, index, requested_fields, fields.as_ref())
            }).collect();
            (page, total)
        }
        "string_literals" => {
            let contains = view.get("contains").map(|value| required_text_value(value, "contains")).transpose()?;
            if contains == Some("") {
                return Err(analysis_view_input_error(vec![obj(vec![
                    ("path", Arr(vec![s("view"), s("contains")])),
                    ("reason", s("out_of_range")),
                    ("minimum", n_u64(1)),
                ])]));
            }
            let Some(literals) = normalized.get("string_literals").ok() else {
                return Err(analysis_view_input_error(vec![obj(vec![
                    ("path", Arr(vec![s("view"), s("collection")])),
                    ("reason", s("invalid_value")),
                    ("message", s("Parent Go Evidence did not collect string_literals; re-run inspect_go_binary with include_string_literals: true.")),
                ])]));
            };
            let source = literals.get("items").and_then(Json::array)?;
            let values = optional_text_set(view, "values")?;
            let filtered: Vec<(usize, &Json)> = source.iter().enumerate().filter(|(index, row)| {
                indices.as_ref().map_or(true, |set| set.contains(index))
                    && values.as_ref().map_or(true, |set| row.get("value").and_then(Json::text).ok().is_some_and(|value| set.contains(value)))
                    && contains.map_or(true, |needle| row.get("value").and_then(Json::text).ok().is_some_and(|value| value.contains(needle)))
            }).collect();
            let total = filtered.len();
            let page: Vec<Json> = filtered.into_iter().skip(offset).take(limit).map(|(index, row)| {
                project_go_row(row, index, requested_fields, fields.as_ref())
            }).collect();
            (page, total)
        }
        _ => unreachable!(),
    };
    let normalized = record.get("normalized_result")?;
    Ok(obj(vec![
        ("kind", s("go")),
        ("view", go_echoed_view(view, collection, offset, limit)),
        ("parent_operation", s("inspect_go_binary")),
        ("parent_evidence_id", s(evidence_id)),
        ("parent_digest", s(evidence_id.strip_prefix("ev_").unwrap_or(evidence_id))),
        ("artifact", go_page_artifact(normalized)),
        ("source_coverage", go_source_coverage(&build_info, normalized.get("string_literals").ok())),
        ("limitations", bounded_messages(record, normalized, evidence_id, "limitations")),
        ("unknowns", go_unknowns(&build_info, normalized.get("string_literals").ok())),
        ("page", obj(vec![("collection", s(collection)), ("rows", Arr(rows.clone()))])),
        ("coverage", go_page_coverage(offset, rows.len(), total)),
    ]))
}

const ANALYSIS_VIEW_INPUT_MESSAGE: &str = "Analysis input is invalid. Check the arguments and try again.";
const ANALYSIS_VIEW_INPUT_REMEDIATION: &str = "Read the declared input schema or CLI usage for inspect_analysis_view; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.";

fn analysis_view_input_error(issues: Vec<Json>) -> String {
    obj(vec![("error", obj(vec![
        ("category", s("invalid_input")),
        ("code", s("invalid_request")),
        ("details", obj(vec![
            ("issues", Arr(issues)),
            ("operation", s("inspect_analysis_view")),
        ])),
        ("message", s(ANALYSIS_VIEW_INPUT_MESSAGE)),
        ("recovery", obj(vec![
            ("kind", s("inspect_input_contract")),
            ("operation", s("inspect_analysis_view")),
        ])),
        ("remediation", obj(vec![("action", s(ANALYSIS_VIEW_INPUT_REMEDIATION))])),
        ("retryable", flag(false)),
    ]))]).string()
}

fn go_view_limit(view: &BTreeMap<String, Json>) -> Result<usize, String> {
    let Some(value) = view.get("limit") else { return Ok(64); };
    let too_small = || analysis_view_input_error(vec![obj(vec![
        ("path", Arr(vec![s("view"), s("limit")])),
        ("reason", s("out_of_range")),
        ("message", s("Too small: expected number to be >0")),
    ])]);
    let Num(raw) = value else { return Err(format!("limit must be an integer")); };
    if raw == "0" || raw.starts_with('-') {
        return Err(too_small());
    }
    let limit = json_usize(value, "limit")?;
    if limit == 0 { return Err(too_small()); }
    Ok(limit)
}

fn go_echoed_view(view: &BTreeMap<String, Json>, collection: &str, offset: usize, limit: usize) -> Json {
    let mut echoed = BTreeMap::from([
        ("kind".to_string(), s("go")),
        ("collection".to_string(), s(collection)),
        ("offset".to_string(), n_u64(offset as u64)),
        ("limit".to_string(), n_u64(limit as u64)),
    ]);
    for key in ["indices", "paths", "keys", "values", "fields", "contains"] {
        if let Some(value) = view.get(key) { echoed.insert(key.to_string(), value.clone()); }
    }
    Obj(echoed.into())
}

fn go_page_artifact(normalized: &Json) -> Json {
    match normalized.get("artifact") {
        Ok(artifact) => obj(vec![
            ("path", artifact.get("path").cloned().unwrap_or(Null)),
            ("sha256", artifact.get("sha256").cloned().unwrap_or(Null)),
        ]),
        Err(_) => Null,
    }
}

fn go_unavailable_page(record: &Json, normalized: &Json, evidence_id: &str, view: &BTreeMap<String, Json>, collection: &str, offset: usize, limit: usize) -> Json {
    let build_info = normalized.get("build_info").cloned().unwrap_or(Null);
    obj(vec![
        ("kind", s("go")),
        ("view", go_echoed_view(view, collection, offset, limit)),
        ("parent_operation", s("inspect_go_binary")),
        ("parent_evidence_id", s(evidence_id)),
        ("parent_digest", s(evidence_id.strip_prefix("ev_").unwrap_or(evidence_id))),
        ("artifact", go_page_artifact(normalized)),
        ("source_coverage", go_source_coverage(&build_info, normalized.get("string_literals").ok())),
        ("limitations", bounded_messages(record, normalized, evidence_id, "limitations")),
        ("unknowns", go_unknowns(&build_info, normalized.get("string_literals").ok())),
        ("page", obj(vec![("collection", s(collection)), ("rows", Arr(Vec::new()))])),
        ("coverage", obj(vec![("status", s("unavailable")), ("examined", n_u64(0)), ("total", Null), ("next_offset", Null), ("exhausted", flag(false))])),
    ])
}

fn go_page_coverage(offset: usize, examined: usize, total: usize) -> Json {
    let exhausted = offset >= total || offset.saturating_add(examined) >= total;
    obj(vec![
        ("status", s(if examined == 0 { "empty" } else { "page" })),
        ("examined", n_u64(examined as u64)),
        ("total", n_u64(total as u64)),
        ("next_offset", if exhausted { Null } else { n_u64(offset.saturating_add(examined) as u64) }),
        ("exhausted", flag(exhausted)),
    ])
}

fn project_go_row(row: &Json, index: usize, supported: &[&str], fields: Option<&BTreeSet<String>>) -> Json {
    let Obj(source) = row else { return obj(vec![("index", n_u64(index as u64))]); };
    let mut out = BTreeMap::from([("index".to_string(), n_u64(index as u64))]);
    for field in supported {
        if fields.map_or(true, |selected| selected.contains(*field)) {
            if let Some(value) = source.get(*field) { out.insert((*field).to_string(), value.clone()); }
        }
    }
    Obj(out.into())
}

fn optional_text_set(map: &BTreeMap<String, Json>, key: &str) -> Result<Option<BTreeSet<String>>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(Arr(items)) => items.iter().map(|item| item.text().map(str::to_string).map_err(|_| format!("{key} entries must be text"))).collect::<Result<BTreeSet<_>, _>>().map(Some),
        Some(_) => Err(format!("{key} must be an array of text")),
    }
}

fn optional_index_set(map: &BTreeMap<String, Json>, key: &str) -> Result<Option<BTreeSet<usize>>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(Arr(items)) => items.iter().map(|item| json_usize(item, key)).collect::<Result<BTreeSet<_>, _>>().map(Some),
        Some(_) => Err(format!("{key} must be an array of integers")),
    }
}

fn page_interface(record: &Json, view: &Json, evidence_id: &str) -> Result<Json, String> {
    if !is_interface_record(record) {
        return Err("evidence is not an interface archive record".into());
    }
    if let Some(embedded) = evidence_id_of(record) {
        if evidence_id != "inline" && embedded != evidence_id {
            return Err("evidence_id does not match the interface record".into());
        }
    }
    let Obj(view_map) = view else { return Err("view must be an object".into()); };
    require_only(view_map, &["kind", "collection", "offset", "limit", "document"])?;
    match required_text(view_map, "kind")? {
        "summary" => Ok(summary_page(record, evidence_id)),
        "interface-builder" => interface_page(record, view_map, evidence_id),
        other => Err(format!("retained interface evidence does not provide view kind {other}")),
    }
}

fn is_interface_record(value: &Json) -> bool {
    let Obj(map) = value else { return false };
    let graph = match map.get("graph") {
        Some(Obj(graph)) => graph,
        _ => return false,
    };
    map.get("detail").and_then(|item| item.text().ok()) == Some("complete")
        && graph.contains_key("nodes")
        && graph.contains_key("edges")
        && map.contains_key("documents")
}

fn evidence_id_of(value: &Json) -> Option<&str> {
    match value {
        Obj(map) => map.get("evidence_id").and_then(|item| item.text().ok()),
        _ => None,
    }
}

fn summary_page(record: &Json, evidence_id: &str) -> Json {
    let Obj(map) = record else {
        return obj(vec![("detail", s("summary"))]);
    };
    let mut summary_graph = map.get("graph").cloned().unwrap_or(Null);
    let mut summary = Obj(crate::JsonObject::new());
    let mut view_coverage = obj(vec![
        ("status", s("complete-within-view")),
        ("examined", n_u64(1)),
        ("total", n_u64(1)),
        ("next_offset", Null),
        ("exhausted", flag(true)),
    ]);
    if let Obj(fields) = &mut summary_graph {
        fields.remove("nodes");
        fields.remove("edges");
    }
    if let Some(Obj(graph)) = map.get("graph") {
        let nodes = array_field(graph.get("nodes"), "nodes").unwrap_or(&[]);
        let edges = array_field(graph.get("edges"), "edges").unwrap_or(&[]);
        let coverage = array_field(graph.get("coverage"), "coverage").unwrap_or(&[]);
        let documents = array_field(map.get("documents"), "documents").unwrap_or(&[]);
        let limitations = array_field(map.get("limitations"), "limitations").unwrap_or(&[]);
        let total = nodes.len() + edges.len() + coverage.len() + documents.len();
        summary = obj(vec![
            ("target_sha256", map.get("target_sha256").cloned().unwrap_or(Null)),
            ("provider", graph.get("provider").cloned().unwrap_or(Null)),
            ("documents", Arr(documents.to_vec())),
            ("available_counts", obj(vec![
                ("nodes", n_u64(nodes.len() as u64)),
                ("edges", n_u64(edges.len() as u64)),
                ("coverage", n_u64(coverage.len() as u64)),
            ])),
            ("node_kinds", tally_field(nodes, "kind")),
            ("edge_relations", tally_field(edges, "relation")),
            ("coverage_statuses", tally_field(coverage, "status")),
            ("truncated", graph.get("truncated").cloned().unwrap_or(Bool(false))),
            ("limitation_count", n_u64(limitations.len() as u64)),
        ]);
        view_coverage = obj(vec![
            ("status", s("complete-within-view")),
            ("examined", n_u64(total as u64)),
            ("total", n_u64(total as u64)),
            ("next_offset", Null),
            ("exhausted", flag(true)),
        ]);
    }
    obj(vec![
        ("kind", s("summary")),
        ("detail", s("summary")),
        ("parent_evidence_id", s(evidence_id)),
        ("parent_operation", s("decode_interface_builder")),
        ("view", obj(vec![("kind", s("summary"))])),
        ("documents", map.get("documents").cloned().unwrap_or(Arr(Vec::new()))),
        ("summary", summary),
        ("graph", summary_graph),
        ("target_sha256", map.get("target_sha256").cloned().unwrap_or(Null)),
        ("coverage", view_coverage),
        ("limitations", strings(&["This summary is a window onto the retained interface record. It does not repeat node or edge rows.".to_string()])),
    ])
}

fn tally_field(rows: &[Json], field: &str) -> Json {
    let mut counts = BTreeMap::<String, usize>::new();
    for row in rows {
        if let Some(value) = row.get(field).ok().and_then(|value| value.text().ok()) {
            *counts.entry(value.to_string()).or_default() += 1;
        }
    }
    Obj(counts.into_iter().map(|(key, count)| (key, n_u64(count as u64))).collect())
}

fn interface_page(record: &Json, view: &BTreeMap<String, Json>, evidence_id: &str) -> Result<Json, String> {
    let collection = required_text(view, "collection")?;
    let offset = match view.get("offset") {
        None => 0,
        Some(value) => json_usize(value, "offset")?,
    };
    let limit = match view.get("limit") {
        None => 64,
        Some(value) => json_usize(value, "limit")?,
    };
    if limit == 0 || limit > MAX_VIEW_ROWS {
        return Err(format!("view limit must be from 1 to {MAX_VIEW_ROWS}"));
    }
    let document = match view.get("document") {
        None => None,
        Some(value) => Some(required_text_value(value, "document")?),
    };
    if document.is_some_and(|text| text.is_empty()) {
        return Err("document must name a retained interface document".into());
    }
    if document.is_some() && !matches!(collection, "nodes" | "edges") {
        return Err("document is only supported for nodes and edges collections".into());
    }
    let Obj(record_map) = record else { return Err("evidence is not an interface archive record".into()); };
    if matches!(collection, "nodes" | "edges") {
        if let Some(document) = document {
            let documents = array_field(record_map.get("documents"), "documents")?;
            if !documents.iter().any(|row| row.get("relative_path").ok().and_then(|value| value.text().ok()) == Some(document)) {
                return Err("Select an exact documents[].relative_path from this decoded report.".into());
            }
        }
    }
    let rows = match collection {
        "nodes" => array_field(match record_map.get("graph") { Some(Obj(graph)) => graph.get("nodes"), _ => None }, "nodes")?,
        "edges" => array_field(match record_map.get("graph") { Some(Obj(graph)) => graph.get("edges"), _ => None }, "edges")?,
        "documents" => array_field(record_map.get("documents"), "documents")?,
        "coverage" => array_field(match record_map.get("graph") { Some(Obj(graph)) => graph.get("coverage"), _ => None }, "coverage")?,
        other => return Err(format!("interface-builder collection {other} is not nodes, edges, documents, or coverage")),
    };
    let mut selected = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        if index % 32 == 0 {
            plist::check_deadline()?;
        }
        if document_matches(collection, row, document) {
            selected.push(row.clone());
        }
    }
    let page: Vec<Json> = selected.iter().skip(offset).take(limit).cloned().collect();
    let parent_truncated = match record_map.get("graph") {
        Some(Obj(graph)) => matches!(graph.get("truncated"), Some(Bool(true))),
        _ => false,
    };
    let exhausted = offset >= selected.len() || offset.saturating_add(page.len()) >= selected.len();
    let partial = !exhausted || parent_truncated || offset > 0;
    let reason = if parent_truncated {
        Some("bounded")
    } else if partial {
        Some("page")
    } else {
        None
    };
    let status = if page.is_empty() { "empty" } else { "page" };
    let next = if exhausted { Null } else { n_u64(offset.saturating_add(page.len()) as u64) };
    Ok(obj(vec![
        ("detail", s("page")),
        ("parent_evidence_id", s(evidence_id)),
        ("parent_operation", s("decode_interface_builder")),
        ("view", obj(vec![
            ("kind", s("interface-builder")),
            ("collection", s(collection)),
            ("offset", n_u64(offset as u64)),
            ("limit", n_u64(limit as u64)),
            ("document", document.map(s).unwrap_or(Null)),
        ])),
        ("collection", s(collection)),
        ("items", Arr(page.clone())),
        ("coverage", obj(vec![
            ("facet", s(collection)),
            ("status", s(status)),
            ("reason", reason.map(s).unwrap_or(Null)),
            ("examined", n_u64(page.len() as u64)),
            ("omitted", n_u64(selected.len().saturating_sub(offset).saturating_sub(page.len()) as u64)),
            ("total", n_u64(selected.len() as u64)),
            ("next_offset", next),
            ("exhausted", flag(exhausted)),
        ])),
        ("source_truncated", flag(parent_truncated)),
        ("limitations", strings(&["A page is one window into the retained interface graph. An exhausted page does not establish that every document, object, or connection was present in the source.".to_string()])),
    ]))
}

fn document_matches(collection: &str, row: &Json, document: Option<&str>) -> bool {
    let Some(document) = document else { return true };
    let Obj(map) = row else { return false };
    if collection == "documents" {
        return map.get("relative_path").and_then(|item| item.text().ok()) == Some(document);
    }
    match map.get("evidence") {
        Some(Arr(items)) => items.iter().any(|item| match item {
            Obj(evidence) => evidence.get("artifact_path").and_then(|path| path.text().ok()) == Some(document),
            _ => false,
        }),
        _ => false,
    }
}

fn array_field<'a>(value: Option<&'a Json>, key: &str) -> Result<&'a [Json], String> {
    match value {
        Some(Arr(items)) => Ok(items),
        _ => Err(format!("interface record is missing {key}")),
    }
}

fn require_only(map: &BTreeMap<String, Json>, allowed: &[&str]) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.iter().any(|name| name == key) {
            return Err(format!("Unknown field {key}"));
        }
    }
    Ok(())
}

fn required_text<'a>(map: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a str, String> {
    match map.get(key) {
        Some(value) => required_text_value(value, key),
        None => Err(format!("{key} is required")),
    }
}

fn required_text_value<'a>(value: &'a Json, key: &str) -> Result<&'a str, String> {
    value.text().map_err(|_| format!("{key} must be text"))
}

fn json_usize(value: &Json, key: &str) -> Result<usize, String> {
    let Num(raw) = value else { return Err(format!("{key} must be an integer")); };
    if raw.is_empty() || raw.bytes().any(|byte| !byte.is_ascii_digit()) {
        return Err(format!("{key} must be an integer"));
    }
    let parsed: u64 = raw.parse().map_err(|_| format!("{key} must be an integer"))?;
    usize::try_from(parsed).map_err(|_| format!("{key} is outside the supported range"))
}

fn canonical_bytes(value: &Json) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    write_canonical(value, &mut out, 0)?;
    Ok(out)
}

fn write_canonical(value: &Json, out: &mut Vec<u8>, depth: usize) -> Result<(), String> {
    plist::check_deadline()?;
    if depth > 64 {
        return Err("Interface record exceeds 64 nesting levels".into());
    }
    match value {
        Null => out.push(0),
        Bool(item) => {
            out.push(1);
            out.push(u8::from(*item));
        }
        Num(text) => {
            out.push(2);
            push_bytes(out, text.as_bytes());
        }
        Str(text) => {
            out.push(3);
            push_bytes(out, text.as_bytes());
        }
        Arr(items) => {
            out.push(4);
            push_u64(out, items.len() as u64);
            for item in items {
                write_canonical(item, out, depth + 1)?;
            }
        }
        Obj(map) => {
            out.push(5);
            push_u64(out, map.len() as u64);
            for (key, item) in map {
                push_bytes(out, key.as_bytes());
                write_canonical(item, out, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    push_u64(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

#[derive(Clone, Copy)]
enum ObjBody {
    Data { charge: u64 },
    Text { charge: u64, at: usize, len: usize, utf16: bool },
    Array { at: usize, count: usize },
    Dict { at: usize, count: usize },
    Other,
}

enum Stamp {
    Text(String),
    Array,
    Dict(BTreeMap<String, StampLeaf>),
    Other,
}

enum StampLeaf {
    Text(String),
    Array,
    Dict,
    Other,
}

fn binary_keyed_within_budget(bytes: &[u8]) -> Result<bool, String> {
    plist::check_deadline()?;
    if bytes.len() < 40 {
        return Err("Binary property list trailer is truncated".into());
    }
    if bytes.len() > 64 * 1024 * 1024 {
        return Err("Property list exceeds the 67108864-byte input allowance".into());
    }
    let trailer = bytes.len() - 32;
    let offset_size = bytes[trailer + 6] as usize;
    let ref_size = bytes[trailer + 7] as usize;
    if !matches!(offset_size, 1 | 2 | 4 | 8) || !matches!(ref_size, 1 | 2 | 4 | 8) {
        return Err("Binary property list width is not supported".into());
    }
    let count = be_width(bytes, trailer + 8, 8)?;
    let top = be_width(bytes, trailer + 16, 8)?;
    let table = be_width(bytes, trailer + 24, 8)?;
    if count == 0 || count > MAX_PLIST_VISITS as u128 || top >= count {
        return Err("Binary property list object table is invalid".into());
    }
    let count = count as usize;
    let top = top as usize;
    let table = usize::try_from(table).map_err(|_| "Binary property list offset table is outside the body".to_string())?;
    if table < 8 || table > trailer {
        return Err("Binary property list offset table is outside the body".into());
    }
    let table_bytes = count.checked_mul(offset_size).ok_or("Offset table overflow")?;
    let table_end = table.checked_add(table_bytes).ok_or("Offset table overflow")?;
    if table_end > trailer {
        return Err("Binary property list offset table overlaps the trailer".into());
    }
    let mut offsets = Vec::with_capacity(count);
    for index in 0..count {
        if index % 32 == 0 {
            plist::check_deadline()?;
        }
        let at = index.checked_mul(offset_size).and_then(|delta| table.checked_add(delta)).ok_or("Offset table overflow")?;
        let offset = be_width(bytes, at, offset_size)?;
        let offset = usize::try_from(offset).map_err(|_| "Binary property list object offset is outside the object table".to_string())?;
        if offset < 8 || offset >= table {
            return Err("Binary property list object offset is outside the object table".into());
        }
        offsets.push(offset);
    }
    let mut bodies = Vec::with_capacity(count);
    for offset in offsets {
        plist::check_deadline()?;
        bodies.push(read_body(bytes, offset, table, ref_size)?);
    }
    let mut walk = BinWalk {
        bytes,
        bodies: &bodies,
        ref_size,
        limit: table,
        visiting: vec![false; count],
        visits: 0,
        budget: 0,
    };
    let stamp = walk.walk(top, 0)?;
    Ok(stamp_is_keyed(&stamp))
}

struct BinWalk<'a> {
    bytes: &'a [u8],
    bodies: &'a [ObjBody],
    ref_size: usize,
    limit: usize,
    visiting: Vec<bool>,
    visits: usize,
    budget: u64,
}

impl<'a> BinWalk<'a> {
    fn walk(&mut self, index: usize, depth: usize) -> Result<Stamp, String> {
        plist::check_deadline()?;
        if depth > MAX_PLIST_DEPTH {
            return Err(format!("Property list exceeds {MAX_PLIST_DEPTH} nesting levels"));
        }
        self.visits = self.visits.checked_add(1).ok_or_else(|| format!("Property list exceeds {MAX_PLIST_VISITS} object expansions"))?;
        if self.visits > MAX_PLIST_VISITS {
            return Err(format!("Property list exceeds {MAX_PLIST_VISITS} object expansions"));
        }
        if self.visiting[index] {
            return Err("Property list contains a cycle".into());
        }
        self.visiting[index] = true;
        let body = self.bodies[index];
        let stamp = match body {
            ObjBody::Data { charge } => {
                self.charge(charge)?;
                Ok(Stamp::Other)
            }
            ObjBody::Text { charge, at, len, utf16 } => {
                self.charge(charge)?;
                self.text_stamp(at, len, utf16)
            }
            ObjBody::Array { at, count } => {
                self.reserve(count)?;
                self.walk_list(at, count, depth)?;
                Ok(Stamp::Array)
            }
            ObjBody::Dict { at, count } => {
                let pairs = count.checked_mul(2).ok_or("Object reference table overflows")?;
                self.reserve(pairs)?;
                self.walk_dict(at, count, depth)
            }
            ObjBody::Other => Ok(Stamp::Other),
        };
        self.visiting[index] = false;
        stamp
    }

    fn reserve(&self, count: usize) -> Result<(), String> {
        if count > MAX_PLIST_VISITS.saturating_sub(self.visits) {
            return Err(format!("Property list exceeds {MAX_PLIST_VISITS} object expansions"));
        }
        Ok(())
    }

    fn charge(&mut self, add: u64) -> Result<(), String> {
        let next = self.budget.checked_add(add).ok_or_else(expansion_error)?;
        if next > MAX_PLIST_EXPANDED {
            return Err(expansion_error());
        }
        self.budget = next;
        Ok(())
    }

    fn walk_list(&mut self, mut at: usize, count: usize, depth: usize) -> Result<(), String> {
        for _ in 0..count {
            let child = self.read_ref(&mut at)?;
            let _stamp = self.walk(child, depth + 1)?;
        }
        Ok(())
    }

    fn walk_dict(&mut self, mut at: usize, count: usize, depth: usize) -> Result<Stamp, String> {
        let mut keys = Vec::with_capacity(count);
        for step in 0..count {
            if step % 32 == 0 {
                plist::check_deadline()?;
            }
            keys.push(self.read_ref(&mut at)?);
        }
        let mut values = Vec::with_capacity(count);
        for step in 0..count {
            if step % 32 == 0 {
                plist::check_deadline()?;
            }
            values.push(self.read_ref(&mut at)?);
        }
        let mut map = BTreeMap::new();
        for (key_index, value_index) in keys.into_iter().zip(values) {
            let key_stamp = self.walk(key_index, depth + 1)?;
            let value_stamp = self.walk(value_index, depth + 1)?;
            match key_stamp {
                Stamp::Text(text) => {
                    map.insert(text, stamp_leaf(value_stamp));
                }
                Stamp::Other => {}
                _ => return Err("Dictionary key is not a string".into()),
            }
        }
        Ok(Stamp::Dict(map))
    }

    fn text_stamp(&self, at: usize, len: usize, utf16: bool) -> Result<Stamp, String> {
        if utf16 {
            if len > 2048 || len % 2 != 0 {
                return Ok(Stamp::Other);
            }
            let end = at.checked_add(len).ok_or("Object extends past the object table")?;
            let raw = self.bytes.get(at..end).ok_or("Object extends past the object table")?;
            let units: Vec<u16> = raw.chunks_exact(2).map(|pair| u16::from_be_bytes([pair[0], pair[1]])).collect();
            let text = String::from_utf16(&units).map_err(|_| "Binary string is not valid UTF-16".to_string())?;
            if text.len() > 1024 {
                return Ok(Stamp::Other);
            }
            return Ok(Stamp::Text(text));
        }
        if len > 1024 {
            return Ok(Stamp::Other);
        }
        let end = at.checked_add(len).ok_or("Object extends past the object table")?;
        let raw = self.bytes.get(at..end).ok_or("Object extends past the object table")?;
        let text = std::str::from_utf8(raw).map_err(|_| "Binary string is not UTF-8")?;
        Ok(Stamp::Text(text.to_string()))
    }

    fn read_ref(&self, at: &mut usize) -> Result<usize, String> {
        let end = at.checked_add(self.ref_size).ok_or("Object extends past the object table")?;
        if end > self.limit {
            return Err("Object extends past the object table".into());
        }
        let value = be_width(self.bytes, *at, self.ref_size)?;
        *at = end;
        let value = usize::try_from(value).map_err(|_| "Object reference is outside the object table".to_string())?;
        if value >= self.bodies.len() {
            return Err("Object reference is outside the object table".into());
        }
        Ok(value)
    }
}

fn stamp_leaf(stamp: Stamp) -> StampLeaf {
    match stamp {
        Stamp::Text(text) => StampLeaf::Text(text),
        Stamp::Array => StampLeaf::Array,
        Stamp::Dict(_) => StampLeaf::Dict,
        Stamp::Other => StampLeaf::Other,
    }
}

fn stamp_is_keyed(stamp: &Stamp) -> bool {
    let Stamp::Dict(map) = stamp else { return false };
    let archiver = matches!(map.get("$archiver"), Some(StampLeaf::Text(name)) if name == "NSKeyedArchiver");
    matches!(map.get("$objects"), Some(StampLeaf::Array)) && archiver
}

fn expansion_error() -> String {
    format!("Interface archive data expands past the {MAX_PLIST_EXPANDED}-byte budget")
}

fn read_body(bytes: &[u8], at: usize, limit: usize, ref_size: usize) -> Result<ObjBody, String> {
    if at >= limit {
        return Err("Object extends past the object table".into());
    }
    let marker = bytes[at];
    let mut cursor = at + 1;
    match marker >> 4 {
        0x4 => {
            let count = inline_count(bytes, &mut cursor, marker, limit)?;
            fit_span(cursor, count, 1, limit)?;
            Ok(ObjBody::Data { charge: base64_len(count) })
        }
        0x5 => {
            let count = inline_count(bytes, &mut cursor, marker, limit)?;
            fit_span(cursor, count, 1, limit)?;
            Ok(ObjBody::Text { charge: count as u64, at: cursor, len: count, utf16: false })
        }
        0x6 => {
            let count = inline_count(bytes, &mut cursor, marker, limit)?;
            let raw = count.checked_mul(2).ok_or("UTF-16 length overflow")?;
            fit_span(cursor, raw, 1, limit)?;
            Ok(ObjBody::Text { charge: raw as u64, at: cursor, len: raw, utf16: true })
        }
        0xA | 0xC => {
            let count = inline_count(bytes, &mut cursor, marker, limit)?;
            fit_span(cursor, count, ref_size, limit)?;
            Ok(ObjBody::Array { at: cursor, count })
        }
        0xD => {
            let count = inline_count(bytes, &mut cursor, marker, limit)?;
            let pairs = count.checked_mul(2).ok_or("Object reference table overflows")?;
            fit_span(cursor, pairs, ref_size, limit)?;
            Ok(ObjBody::Dict { at: cursor, count })
        }
        0x0 | 0x1 | 0x2 | 0x3 | 0x8 => Ok(ObjBody::Other),
        _ => Err(format!("Unsupported binary object marker {marker:#x}")),
    }
}

fn inline_count(bytes: &[u8], at: &mut usize, marker: u8, limit: usize) -> Result<usize, String> {
    let nibble = marker & 0x0f;
    if nibble != 0x0f {
        return Ok(nibble as usize);
    }
    if *at >= limit {
        return Err("Object extends past the object table".into());
    }
    let int_marker = *bytes.get(*at).ok_or("Missing inline length")?;
    *at += 1;
    if int_marker >> 4 != 0x1 {
        return Err("Inline length is not an integer".into());
    }
    let power = int_marker & 0x0f;
    if power > 3 {
        return Err("Inline length is wider than 8 bytes".into());
    }
    let width = 1usize << power;
    let end = at.checked_add(width).ok_or("Object extends past the object table")?;
    if end > limit {
        return Err("Object extends past the object table".into());
    }
    let value = be_width(bytes, *at, width)?;
    *at = end;
    if value > 16_777_216 {
        return Err("Binary object length exceeds 16777216".into());
    }
    usize::try_from(value).map_err(|_| "Binary object length exceeds 16777216".into())
}

fn fit_span(at: usize, count: usize, width: usize, limit: usize) -> Result<(), String> {
    let span = count.checked_mul(width).ok_or("Object extends past the object table")?;
    let end = at.checked_add(span).ok_or("Object extends past the object table")?;
    if end > limit {
        return Err("Object extends past the object table".into());
    }
    Ok(())
}

fn be_width(bytes: &[u8], offset: usize, width: usize) -> Result<u128, String> {
    let end = offset.checked_add(width).ok_or("Truncated integer")?;
    let raw = bytes.get(offset..end).ok_or("Truncated integer")?;
    let mut value = 0u128;
    for byte in raw {
        value = (value << 8) | *byte as u128;
    }
    Ok(value)
}

fn base64_len(len: usize) -> u64 {
    (len as u64).div_ceil(3).saturating_mul(4)
}
