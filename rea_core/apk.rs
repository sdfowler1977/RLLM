//! APK package reader: ZIP members, manifest, resources, and DEX-backed Android tools.
use crate::{arsc, axml, dex_model, Json};
use axml::{Child, Element};
use dex_model::{mentions, Class, Image, Method, StaticValue};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

#[path = "flutter_aot.rs"]
mod flutter_aot;
#[path = "apk/decompile.rs"]
mod decompile;
#[path = "apk/dex_method.rs"]
mod dex_method;

pub const TOOLS: &[&str] = &[
    "inspect_android_package",
    "inspect_android_class",
    "inspect_android_method",
    "search_android_classes",
    "trace_android_references",
    "inspect_android_jni_bindings",
    "inspect_apk_signature",
    "inspect_dart_aot",
    "decode_android_resources",
    "project_android_application_graph",
    "decompile_dex_method",
    "persist_dex_method",
];

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    let _deadline = arm_deadline(args)?;
    match tool {
        "inspect_android_package" => inspect_package(args),
        "inspect_android_class" => class_not_found_on_manifest("inspect_android_class", args, inspect_class(args)),
        "inspect_android_method" => class_not_found_on_manifest("inspect_android_method", args, inspect_method(args)),
        "search_android_classes" => search_classes(args),
        "trace_android_references" => class_not_found_on_manifest("trace_android_references", args, trace_references(args)),
        "inspect_android_jni_bindings" => inspect_jni(args),
        "inspect_apk_signature" => inspect_signature(args),
        "inspect_dart_aot" => {
            use crate::evidence_bundle::admission;
            if let Some(path) = admission::arg_text(args, "path") {
                if Path::new(path).is_file() {
                    if let Ok((bytes, _)) = read_bounded(path) {
                        if !is_zip_package(&bytes) {
                            return Err(admission::analysis_input(
                                "inspect_dart_aot",
                                vec![admission::issue(
                                    admission::text_path(&["path"]),
                                    "invalid_format",
                                    Some(&format!(
                                        "The APK could not be read as a package: {path}: ZIP archive is malformed: End of central directory not found"
                                    )),
                                    None,
                                    None,
                                )],
                                None,
                            ));
                        }
                    }
                }
            }
            flutter_aot::inspect(args)
        }
        "decode_android_resources" => {
            decode_android_resources(args)
        }
        "project_android_application_graph" => project_graph(args),
        "decompile_dex_method" => dex_method::decompile_method(args),
        "persist_dex_method" => dex_method::persist_method(args),
        other => Err(format!("Unknown Android static tool {other}")),
    }
}

fn decode_resources_native(args: &Json) -> Result<Json, String> {
    let map = expect_keys(args, &[
        "path", "decode_timeout_ms", "detail", "producer_limits", "view",
        "include_strings", "string_offset", "string_limit", "max_total_strings",
        "max_string_table_bytes", "max_total_string_table_bytes", "string_tables_only",
        "locale", "locales",
    ])?;
    let path = required(map, "path")?;
    let deadline = match map.get("decode_timeout_ms") {
        None => None,
        Some(value) => {
            let ms = json_usize(value, "decode_timeout_ms")?;
            if ms == 0 || ms > 2_147_483_647 {
                return Err("decode_timeout_ms must be an integer from 1 to 2147483647".into());
            }
            Some(Instant::now() + Duration::from_millis(ms as u64))
        }
    };
    let path_ref = Path::new(path);
    if !path_ref.is_file() {
        return Err(format!("APK path is not a file: {path}"));
    }
    let mut file = File::open(path_ref).map_err(|error| format!("Failed to open {path}: {error}"))?;
    let length = file.metadata().map_err(|error| format!("Failed to read {path}: {error}"))?.len();
    if length > MAX_APK || length > package_heap_limit_bytes() as u64 {
        return Err(format!("APK {path} exceeds the native package size limit"));
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.read_to_end(&mut bytes).map_err(|error| format!("Failed to read {path}: {error}"))?;
    obey_deadline()?;
    let digest = hex(&sha256_checked(&bytes)?);
    let members = unzip_matching(&bytes, 10_000, &|name| {
        name == "AndroidManifest.xml" || name == "resources.arsc" ||
            (name.starts_with("res/") && name.ends_with(".xml"))
    })?;
    let mut unsupported = Vec::new();
    let manifest_member = members.iter().find(|member| member.name == "AndroidManifest.xml");
    let manifest = match manifest_member {
        Some(member) => {
            let decoded = if member.data.starts_with(&[0x03, 0x00]) {
                axml::decode(&member.data)
            } else {
                String::from_utf8(member.data.clone())
                    .map_err(|_| "AndroidManifest.xml is neither binary XML nor UTF-8 text".to_string())
                    .and_then(|text| axml::parse_text(&declare_missing_standard_prefixes(&text)))
            };
            match decoded {
                Ok(mut document) => {
                    if let Some(table_member) = members.iter().find(|item| item.name == "resources.arsc") {
                        match arsc::parse(&table_member.data) {
                            Ok(table) => { let _ = resolve_tree(&mut document.root, &table, 0); }
                            Err(error) => unsupported.push(obj(&[
                                ("kind", s("resources.arsc")), ("status", s("unsupported")), ("reason", s(error)),
                            ])),
                        }
                    }
                    let _ = bind_namespaces(&mut document.root, &[]);
                    axml::refresh_text(&mut document).map(|_| document.text)
                }
                Err(error) => Err(error),
            }
        }
        None => Err("APK has no AndroidManifest.xml member".into()),
    };
    let manifest = match manifest {
        Ok(text) => obj(&[("status", s("decoded")), ("text", s(text))]),
        Err(error) => {
            unsupported.push(obj(&[("kind", s("AndroidManifest.xml")), ("status", s("unsupported")), ("reason", s(error.clone()))]));
            obj(&[("status", s("unsupported")), ("text", Json::Null), ("reason", s(error))])
        }
    };
    let resource_table = members.iter().find(|member| member.name == "resources.arsc");
    let inventory = match resource_table.map(|member| arsc::parse(&member.data)) {
        Some(Ok(table)) => {
            let mut rows = Vec::new();
            let mut inventory_partial = false;
            for id in table.resource_ids() {
                obey_deadline()?;
                let mut configurations = Vec::new();
                for index in 0..table.configurations(id) {
                    let raw_config = table.configuration(id, index).unwrap_or_default();
                    let raw_value = table.configured_value(id, index);
                    let value = raw_value.map(s).unwrap_or(Json::Null);
                    let reference = raw_value.filter(|value| value.starts_with("@0x") || value.starts_with("?0x"));
                    let resolved = table.configured_resolved_value(id, index);
                    let reason = table.configured_partial_reason(id, index);
                    let map_items = table.map_len(id, index).map(|count| (0..count).map(|item| {
                        let key = table.map_item_name(id, index, item).unwrap_or_default();
                        obj(&[
                            ("name_id", s(format!("0x{key:08x}"))),
                            ("value", table.map_item_value(id, index, item).map(s).unwrap_or(Json::Null)),
                            ("resolved_value", table.map_item_resolved_value(id, index, item).map(s).unwrap_or(Json::Null)),
                        ])
                    }).collect::<Vec<_>>());
                    let resolved_reason = reason.map(str::to_string).or_else(|| {
                        (table.configured_value(id, index).is_none() && map_items.is_none())
                            .then(|| "native parser does not expose this resource value as a scalar".to_string())
                    });
                    inventory_partial |= resolved_reason.is_some();
                    let mut fields = vec![
                        ("configuration", Json::Arr(raw_config.iter().copied().map(n).collect())),
                        ("value", value),
                        ("reference", reference.map(s).unwrap_or(Json::Null)),
                        ("resolved_value", resolved.map(s).unwrap_or(Json::Null)),
                        ("status", s(if resolved_reason.is_some() { "partial" } else { "decoded" })),
                        ("reason", resolved_reason.map(s).unwrap_or(Json::Null)),
                    ];
                    if let Some(items) = map_items { fields.push(("items", Json::Arr(items))); }
                    configurations.push(obj(&fields));
                }
                rows.push(obj(&[
                    ("id", s(format!("0x{id:08x}"))),
                    ("name", table.resource_name(id).map(s).unwrap_or(Json::Null)),
                    ("configurations", Json::Arr(configurations)),
                ]));
            }
            obj(&[("status", s(if inventory_partial { "partial" } else { "decoded" })), ("resource_count", n(rows.len())), ("items", Json::Arr(rows))])
        }
        Some(Err(error)) => {
            unsupported.push(obj(&[("kind", s("resources.arsc")), ("status", s("unsupported")), ("reason", s(error.clone()))]));
            obj(&[("status", s("unsupported")), ("resource_count", n(0)), ("items", Json::Arr(Vec::new())), ("reason", s(error))])
        }
        None => obj(&[("status", s("absent")), ("resource_count", n(0)), ("items", Json::Arr(Vec::new()))]),
    };
    let mut xml_members = Vec::new();
    for member in members.iter().filter(|member| member.name.starts_with("res/") && member.name.ends_with(".xml")) {
        obey_deadline()?;
        if deadline.is_some_and(|until| Instant::now() >= until) {
            unsupported.push(obj(&[("kind", s("xml_resources")), ("status", s("partial")), ("reason", s("decode_timeout_ms elapsed"))]));
            break;
        }
        let decoded = if member.data.starts_with(&[0x03, 0x00]) {
            axml::decode(&member.data)
        } else {
            match String::from_utf8(member.data.clone()) {
                Ok(text) => axml::parse_text(&declare_missing_standard_prefixes(&text)),
                Err(_) => Err("resource XML is neither binary XML nor UTF-8 text".into()),
            }
        };
        match decoded {
            Ok(document) => xml_members.push(obj(&[("path", s(&member.name)), ("status", s("decoded")), ("text", s(document.text))])),
            Err(error) => {
                unsupported.push(obj(&[("kind", s(&member.name)), ("status", s("unsupported")), ("reason", s(error.clone()))]));
                xml_members.push(obj(&[("path", s(&member.name)), ("status", s("unsupported")), ("reason", s(error))]));
            }
        }
    }
    Ok(obj(&[
        ("operation", s("decode_android_resources")), ("path", s(path)), ("sha256", s(digest)),
        ("engine", s("local-android-static-native")), ("coverage", s(if unsupported.is_empty() { "native-baseline" } else { "native-partial" })),
        ("manifest", manifest), ("resource_table", inventory), ("xml_resources", Json::Arr(xml_members)),
        ("unsupported", Json::Arr(unsupported)),
        ("limitations", Json::Arr(vec![s("This native baseline does not produce smali or perform apktool-specific resource transformations."), s("Non-XML files under res/ are outside this decoded XML inventory.")]))
    ]))
}

/// The producer output ceiling one decode call may produce.
const MAX_PRODUCER_OUTPUT_BYTES: u64 = 536_870_888;

/// The retained view page allowance, matching the other retained views.
const RESOURCES_PAGE_BYTES: usize = 1024 * 1024;

/// The bytes a retained view's digest member adds to its envelope.
const VIEW_DIGEST_BYTES: usize = 81;

/// The default page size of the decoded strings facet.
const DEFAULT_STRINGS_LIMIT: usize = 64;

/// The default page size of the decoded manifest facet.
const DEFAULT_MANIFEST_LIMIT: usize = 16_384;

/// The largest manifest page one call may ask for.
const MAX_MANIFEST_LIMIT: usize = 65_536;

/// Decode one package's resources. The complete decode is produced inline by
/// default. A summary retains the complete decode as session Evidence and
/// reports its shape; a view projects one page of that retained decode.
fn decode_android_resources(args: &Json) -> Result<Json, String> {
    let map = expect_keys(args, &[
        "path", "decode_timeout_ms", "detail", "producer_limits", "view",
        "include_strings", "string_offset", "string_limit", "max_total_strings",
        "max_string_table_bytes", "max_total_string_table_bytes", "string_tables_only",
        "locale", "locales",
    ])?;
    let detail = detail_of(map)?;
    let output_limit = producer_output_limit(map.get("producer_limits"))?;
    let view = map.get("view");
    if view.is_some() && detail != "summary" {
        return Err("Android view selection requires detail summary; complete detail preserves the complete source result.".into());
    }
    let mut complete = decode_resources_native(args)?;
    if string_projection_requested(map) {
        complete = attach_string_projection(complete, &decode_resources(&projection_args(map))?)?;
    }
    let produced = complete.string().len() as u64;
    if let Some(limit) = output_limit {
        if produced > limit {
            return Err(format!(
                "The decoded package produced {produced} bytes, above the producer_limits.output_bytes limit of {limit}. Raise the limit to decode a package this size."
            ));
        }
    }
    if detail == "complete" {
        return Ok(complete);
    }
    let path = member_text(&complete, "path").unwrap_or_default().to_string();
    let digest = member_text(&complete, "sha256").unwrap_or_default().to_string();
    let limitations = decode_limitations(&complete);
    let source = decode_evidence(args, &path, &digest, &complete)?;
    let parent_evidence_id = evidence_id(&source)?;
    match view {
        Some(view) => {
            let projected = project_resources_view(&complete, view, &parent_evidence_id)?;
            let view_evidence = resources_view_evidence(&path, &digest, &parent_evidence_id, view, projected.clone(), &limitations)?;
            crate::evidence_bundle::retain_session_evidence(vec![source, view_evidence], Vec::new())?;
            Ok(resources_envelope(&path, &digest, &limitations, projected))
        }
        None => {
            crate::evidence_bundle::retain_session_evidence(vec![source], Vec::new())?;
            let summary = resources_summary_shell(&path, &digest, &parent_evidence_id, &limitations, decode_summary(&complete));
            Ok(resources_envelope(&path, &digest, &limitations, summary))
        }
    }
}

/// True when the caller asked for the string-pool projection the resource
/// table walk owns: a locale filter, a string budget, or strings omitted.
fn string_projection_requested(map: &BTreeMap<String, Json>) -> bool {
    const KEYS: &[&str] = &[
        "string_offset", "string_limit", "max_total_strings",
        "max_string_table_bytes", "max_total_string_table_bytes",
        "string_tables_only", "locale", "locales",
    ];
    KEYS.iter().any(|key| map.contains_key(*key))
        || matches!(map.get("include_strings"), Some(Json::Bool(false)))
}

/// The arguments the string-pool walk reads. Detail, view, and producer
/// limits stay with the native resource table.
fn projection_args(map: &BTreeMap<String, Json>) -> Json {
    let keys = [
        "path", "include_strings", "string_offset", "string_limit", "max_total_strings",
        "max_string_table_bytes", "max_total_string_table_bytes", "string_tables_only",
        "locale", "locales", "decode_timeout_ms",
    ];
    let pairs: Vec<(&str, Json)> = keys.iter().filter_map(|key| map.get(*key).map(|value| (*key, value.clone()))).collect();
    obj(&pairs)
}

/// Copy the string-pool walk onto the native decode. The resource table,
/// manifest text, and XML members stay the native decode.
fn attach_string_projection(mut native: Json, projected: &Json) -> Result<Json, String> {
    let normalized = projected.get("normalized_result")?.clone();
    let notes = projected.get("limitations").ok().and_then(|value| value.array().ok()).cloned().unwrap_or_default();
    let Json::Obj(ref mut fields) = native else {
        return Err("decoded package is not an object".into());
    };
    for key in [
        "package_name", "version_name", "version_code", "min_sdk", "target_sdk",
        "locales", "decoded_file_count", "strings", "string_table",
    ] {
        if fields.get(key).is_none() {
            if let Ok(value) = normalized.get(key) {
                fields.insert(key.to_string(), value.clone());
            }
        }
    }
    let mut limitations = fields.get("limitations").and_then(|value| value.array().ok()).cloned().unwrap_or_default();
    for note in notes {
        if !limitations.iter().any(|item| item == &note) {
            limitations.push(note);
        }
    }
    fields.insert("limitations".into(), Json::Arr(limitations));
    Ok(native)
}

/// The envelope one retained Android resource result reports: the artifact it
/// came from, the limits it carries and the result itself.
fn resources_envelope(path: &str, digest: &str, limitations: &[String], result: Json) -> Json {
    obj(&[
        ("operation", s("decode_android_resources")),
        ("subject", obj(&[("path", s(path)), ("sha256", s(digest)), ("format", s("apk"))])),
        ("limitations", Json::Arr(limitations.iter().cloned().map(s).collect())),
        ("normalized_result", result),
    ])
}

/// The summary shell one retained decode reports: its parent, the artifact it
/// came from and the shape of the decode without its bulk.
fn resources_summary_shell(
    path: &str,
    digest: &str,
    parent_evidence_id: &str,
    limitations: &[String],
    summary: Json,
) -> Json {
    obj(&[
        ("kind", s("summary")),
        ("view", obj(&[("kind", s("summary"))])),
        ("parent_evidence_id", s(parent_evidence_id)),
        ("parent_operation", s("decode_android_resources")),
        ("parent_digest", s(parent_evidence_id.trim_start_matches("ev_"))),
        ("artifact", obj(&[("path", s(path)), ("sha256", s(digest))])),
        ("summary", summary),
        ("coverage", obj(&[
            ("status", s("complete-within-view")),
            ("examined", n(1)),
            ("total", n(1)),
            ("next_offset", Json::Null),
            ("exhausted", Json::Bool(true)),
        ])),
        ("limitations", Json::Arr(limitations.iter().cloned().map(s).collect())),
        ("unknowns", Json::Arr(vec![s("Decoded resource values are the packaged table, not the values an installed application resolves on a particular device.")])),
    ])
}

/// The producer output budget one decode call may produce, when the caller
/// set one.
fn producer_output_limit(value: Option<&Json>) -> Result<Option<u64>, String> {
    let Some(value) = value else { return Ok(None) };
    let map = object(value)?;
    for key in map.keys() {
        if key != "output_bytes" {
            return Err(format!("unexpected producer_limits field {key}"));
        }
    }
    let Some(value) = map.get("output_bytes") else { return Ok(None) };
    let limit = json_u64(value, "output_bytes")?;
    if limit == 0 || limit > MAX_PRODUCER_OUTPUT_BYTES {
        return Err(format!("producer_limits.output_bytes must be an integer from 1 to {MAX_PRODUCER_OUTPUT_BYTES}"));
    }
    Ok(Some(limit))
}

/// One member of a decoded object, when it is present.
fn member<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
    value.get(key).ok()
}

/// One text member of a decoded object, when it is present and is text.
fn member_text<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    member(value, key).and_then(|member| member.text().ok())
}

/// The Evidence record of one complete decode.
fn decode_evidence(args: &Json, path: &str, digest: &str, result: &Json) -> Result<Json, String> {
    let provider = obj(&[
        ("id", s(ENGINE_NAME)),
        ("name", s("REA local Android static analyzer")),
        ("version", s("1")),
    ]);
    crate::evidence_bundle::create_evidence_record_with_links(
        decode_evidence_subject(path, digest),
        provider,
        "rea.analysis",
        "decode_android_resources",
        args.clone(),
        result.clone(),
        result.clone(),
        "observed",
        "shipped-artifact",
        Json::Null,
        Vec::new(),
        Vec::new(),
    )
}

/// The Evidence record of one projected page, linked to the decode it came
/// from.
fn resources_view_evidence(
    path: &str,
    digest: &str,
    parent_evidence_id: &str,
    view: &Json,
    result: Json,
    limitations: &[String],
) -> Result<Json, String> {
    let parameters = obj(&[
        ("parent_evidence_id", s(parent_evidence_id)),
        ("view", view.clone()),
    ]);
    let provider = obj(&[
        ("id", s("rea-analysis-view")),
        ("name", s("REA analysis view projection")),
        ("version", s("1")),
    ]);
    crate::evidence_bundle::create_evidence_record_with_links(
        decode_evidence_subject(path, digest),
        provider,
        "rea.analysis-view",
        "inspect_analysis_view",
        parameters,
        obj(&[]),
        result,
        "derived",
        "shipped-artifact",
        Json::Null,
        limitations.iter().cloned().collect(),
        vec![parent_evidence_id.to_owned()],
    )
}

/// The Evidence subject of one decoded package: the file identity the decode
/// observed, without the class analysis the package view carries.
fn decode_evidence_subject(path: &str, digest: &str) -> Json {
    let name = Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or(path);
    obj(&[
        ("identity", obj(&[
            ("kind", s("file")),
            ("sha256", s(digest)),
            ("format", s("apk")),
            ("architecture", Json::Null),
            ("selection", Json::Null),
        ])),
        ("name", s(name)),
        ("local_path", s(path)),
    ])
}

/// The limitations one decode carries, including the configurations whose
/// locale bytes this build cannot name.
fn decode_limitations(result: &Json) -> Vec<String> {
    let (_, unnamed) = decoded_string_tables(result);
    let mut limitations: Vec<String> = member(result, "limitations")
        .and_then(|value| value.array().ok())
        .map(|values| values.iter().filter_map(|value| value.text().ok().map(|text| text.to_string())).collect())
        .unwrap_or_default();
    if unnamed > 0 {
        limitations.push(format!(
            "{unnamed} resource configurations carry locale bytes this build cannot name; their values are not in any locale table."
        ));
    }
    limitations
}

/// The retained decode's summary: what the decode produced, without its bulk.
fn decode_summary(result: &Json) -> Json {
    let (tables, _) = decoded_string_tables(result);
    let primary = tables.iter().find(|table| table.locale.is_none()).map(|table| table.rows.len()).unwrap_or(0);
    let manifest = member(result, "manifest").cloned().unwrap_or(Json::Null);
    let manifest_text = member_text(&manifest, "text").unwrap_or("");
    let summary_manifest = obj(&[
        ("status", member(&manifest, "status").cloned().unwrap_or(Json::Null)),
        ("text_code_units", n(utf16_len(manifest_text))),
    ]);
    let string_tables: Vec<Json> = tables
        .iter()
        .map(|table| {
            obj(&[
                ("locale", table.locale.clone().map(s).unwrap_or(Json::Null)),
                ("total_count", n(table.rows.len())),
                ("returned_count", n(table.rows.len())),
            ])
        })
        .collect();
    let locales: Vec<Json> = tables.iter().filter_map(|table| table.locale.clone()).map(s).collect();
    let inventory = member(result, "resource_table").cloned().unwrap_or(Json::Null);
    obj(&[
        ("operation", s("decode_android_resources")),
        ("path", member(result, "path").cloned().unwrap_or(Json::Null)),
        ("sha256", member(result, "sha256").cloned().unwrap_or(Json::Null)),
        ("engine", member(result, "engine").cloned().unwrap_or(Json::Null)),
        ("coverage", member(result, "coverage").cloned().unwrap_or(Json::Null)),
        ("manifest", summary_manifest),
        ("primary_strings", obj(&[("returned_count", n(primary))])),
        ("string_tables", Json::Arr(string_tables)),
        ("locales", Json::Arr(locales)),
        ("resource_table", obj(&[
            ("status", member(&inventory, "status").cloned().unwrap_or(Json::Null)),
            ("resource_count", member(&inventory, "resource_count").cloned().unwrap_or(Json::Null)),
        ])),
        ("xml_resources", n(member(result, "xml_resources").and_then(|value| value.array().ok()).map(|values| values.len()).unwrap_or(0))),
    ])
}

/// One locale's decoded string table.
struct StringTable {
    locale: Option<String>,
    rows: Vec<(String, String)>,
}

/// The decoded string tables of one complete decode, the default table first,
/// with the number of configurations whose locale bytes cannot be named.
fn decoded_string_tables(result: &Json) -> (Vec<StringTable>, usize) {
    let mut tables: BTreeMap<Option<String>, Vec<(String, String)>> = BTreeMap::new();
    let mut unnamed = 0usize;
    let items = member(result, "resource_table")
        .and_then(|value| member(value, "items"))
        .and_then(|value| value.array().ok())
        .cloned()
        .unwrap_or_default();
    for item in &items {
        let Some(name) = member_text(item, "name") else { continue };
        let Some(key) = name.strip_prefix("string/") else { continue };
        let configurations = member(item, "configurations")
            .and_then(|value| value.array().ok())
            .cloned()
            .unwrap_or_default();
        for configuration in &configurations {
            let Some(bytes) = configuration_bytes(configuration) else { continue };
            if !arsc::config_is_locale_only(&bytes) {
                continue;
            }
            let locale = match arsc::config_locale(&bytes) {
                arsc::ConfigLocale::Default => None,
                arsc::ConfigLocale::Selected(tag) => Some(tag),
                arsc::ConfigLocale::Unnamed => {
                    unnamed += 1;
                    continue;
                }
            };
            let Some(value) = member_text(configuration, "resolved_value") else { continue };
            let rows = tables.entry(locale).or_default();
            if !rows.iter().any(|(existing, _)| existing == key) {
                rows.push((key.to_string(), value.to_string()));
            }
        }
    }
    let tables = tables.into_iter().map(|(locale, rows)| StringTable { locale, rows }).collect();
    (tables, unnamed)
}

/// The raw resource configuration bytes one decoded configuration carries.
fn configuration_bytes(configuration: &Json) -> Option<Vec<u8>> {
    let values = member(configuration, "configuration").and_then(|value| value.array().ok())?;
    let mut bytes = Vec::with_capacity(values.len());
    for value in values {
        let byte = json_u64(value, "configuration").ok()?;
        if byte > 255 {
            return None;
        }
        bytes.push(byte as u8);
    }
    Some(bytes)
}

/// Project one page of the retained decode: its string rows or its manifest
/// text.
fn project_resources_view(result: &Json, view: &Json, parent_evidence_id: &str) -> Result<Json, String> {
    let map = resources_view_map(view)?;
    let kind = required(&map, "kind")?;
    if kind != "android-resources" {
        return Err(format!("Android resource view kind must be android-resources; received {kind}"));
    }
    let facet = required(&map, "facet")?;
    match facet {
        "strings" => project_strings_view(result, &map, parent_evidence_id),
        "manifest" => project_manifest_view(result, &map, parent_evidence_id),
        other => Err(format!("Android resource view facet must be strings or manifest; received {other}")),
    }
}

/// The Android resource view request, with only the fields one facet reads.
fn resources_view_map(view: &Json) -> Result<BTreeMap<String, Json>, String> {
    let map = object(view)?;
    for key in map.keys() {
        if !matches!(key.as_str(), "kind" | "facet" | "offset" | "limit" | "locales" | "names" | "name_prefixes") {
            return Err(format!("unexpected Android resource view field {key}"));
        }
    }
    Ok(map.clone())
}

/// The locales one view selects: null for the default table, or a locale
/// name the caller wrote.
fn view_locales(map: &BTreeMap<String, Json>) -> Result<Option<Vec<Option<String>>>, String> {
    let Some(value) = map.get("locales") else { return Ok(None) };
    let values = value.array()?;
    if values.is_empty() {
        return Err("Android resource view locales must name at least one locale".into());
    }
    let mut locales = Vec::new();
    for value in values {
        match value {
            Json::Str(text) if !text.is_empty() => locales.push(Some(text.clone())),
            Json::Null => locales.push(None),
            _ => return Err("Android resource view locales accept locale names or null for the default table".into()),
        }
    }
    Ok(Some(locales))
}

/// The comparable form of a locale name, so a caller may name a locale the
/// way the platform writes it (`pt-BR`), the way a decoded resource directory
/// names it (`pt-rBR`) or the way the compact form writes it (`b+pt+BR`).
fn locale_key(locale: Option<&str>) -> Option<String> {
    let Some(locale) = locale else { return None };
    let mut text = locale.trim().to_ascii_lowercase();
    if let Some(rest) = text.strip_prefix("b+") {
        text = rest.replace('+', "-");
    }
    let segments: Vec<String> = text
        .split('-')
        .map(|segment| {
            let bytes = segment.as_bytes();
            if bytes.len() == 3 && bytes[0] == b'r' && bytes[1].is_ascii_alphabetic() && bytes[2].is_ascii_alphabetic() {
                segment[1..].to_string()
            } else {
                segment.to_string()
            }
        })
        .collect();
    Some(segments.join("-"))
}

/// True when a decoded table is the table one requested locale selects.
fn locale_matches(table: Option<&str>, requested: Option<&str>) -> bool {
    match (table, requested) {
        (None, None) => true,
        (Some(table), Some(requested)) => locale_key(Some(table)) == locale_key(Some(requested)),
        _ => false,
    }
}

/// One page of the decoded string rows, across the decoded tables.
fn project_strings_view(result: &Json, map: &BTreeMap<String, Json>, parent_evidence_id: &str) -> Result<Json, String> {
    let offset = match map.get("offset") {
        Some(value) => bounded_usize(value, "offset")?,
        None => 0,
    };
    let limit = match map.get("limit") {
        Some(value) => bounded_usize(value, "limit")?,
        None => DEFAULT_STRINGS_LIMIT,
    };
    if limit == 0 {
        return Err("Android resource view limit must be positive".into());
    }
    let requested = view_locales(map)?;
    let names = string_list(map.get("names"))?;
    let prefixes = string_list(map.get("name_prefixes"))?;
    if names.as_ref().is_some_and(|names| names.is_empty()) {
        return Err("Android resource view names must name at least one string resource".into());
    }
    if prefixes.as_ref().is_some_and(|prefixes| prefixes.is_empty()) {
        return Err("Android resource view name_prefixes must name at least one prefix".into());
    }
    let (tables, unnamed) = decoded_string_tables(result);
    if let Some(requested) = &requested {
        let missing: Vec<String> = requested
            .iter()
            .filter(|locale| !tables.iter().any(|table| locale_matches(table.locale.as_deref(), locale.as_deref())))
            .map(|locale| locale.clone().map(|text| format!("\"{text}\"")).unwrap_or_else(|| "null".into()))
            .collect();
        if !missing.is_empty() {
            let decoded: Vec<String> = tables
                .iter()
                .map(|table| table.locale.clone().map(|text| format!("\"{text}\"")).unwrap_or_else(|| "null".into()))
                .collect();
            return Err(format!(
                "This decode has no string table for {}; decode those locales first. Decoded tables: {}.",
                missing.join(", "),
                decoded.join(", ")
            ));
        }
    }
    // Every row of every selected table, in table order.
    let mut rows: Vec<(Option<String>, String, String)> = Vec::new();
    for table in &tables {
        let selected = requested
            .as_ref()
            .map(|requested| requested.iter().any(|locale| locale_matches(table.locale.as_deref(), locale.as_deref())))
            .unwrap_or(true);
        if !selected {
            continue;
        }
        for (name, value) in &table.rows {
            rows.push((table.locale.clone(), name.clone(), value.clone()));
        }
    }
    let filtered = requested.is_some() || names.is_some() || prefixes.is_some();
    let name_selected = |name: &str| -> bool {
        if let Some(names) = &names {
            if !names.iter().any(|exact| exact == name) {
                return false;
            }
        }
        if let Some(prefixes) = &prefixes {
            if !prefixes.iter().any(|prefix| name.starts_with(prefix.as_str())) {
                return false;
            }
        }
        true
    };
    let normalized_view = obj(&[
        ("kind", s("android-resources")),
        ("facet", s("strings")),
        ("offset", n(offset)),
        ("limit", n(limit)),
        ("locales", map.get("locales").cloned().unwrap_or(Json::Null)),
        ("names", map.get("names").cloned().unwrap_or(Json::Null)),
        ("name_prefixes", map.get("name_prefixes").cloned().unwrap_or(Json::Null)),
    ]);
    let mut shell = resources_view_shell(result, &normalized_view, parent_evidence_id, "strings");
    shell.insert("tables".into(), Json::Arr(
        tables
            .iter()
            .filter(|table| {
                requested
                    .as_ref()
                    .map(|requested| requested.iter().any(|locale| locale_matches(table.locale.as_deref(), locale.as_deref())))
                    .unwrap_or(true)
            })
            .map(|table| {
                obj(&[
                    ("locale", table.locale.clone().map(s).unwrap_or(Json::Null)),
                    ("total_count", n(table.rows.len())),
                    ("returned_count", n(table.rows.len())),
                ])
            })
            .collect(),
    ));
    // The page allowance the retained view spends beside its rows.
    let mut envelope = shell.clone();
    envelope.insert("items".into(), Json::Arr(Vec::new()));
    envelope.insert("byte_limited".into(), Json::Bool(false));
    envelope.insert("coverage".into(), widest_coverage());
    let mut bytes = VIEW_DIGEST_BYTES + Json::Obj(envelope).string().len();
    let mut items: Vec<Json> = Vec::new();
    let mut byte_limited = false;
    let mut total = 0usize;
    if filtered {
        for (locale, name, value) in &rows {
            if !name_selected(name) {
                continue;
            }
            if total >= offset && items.len() < limit && !byte_limited {
                let row = obj(&[
                    ("locale", locale.clone().map(s).unwrap_or(Json::Null)),
                    ("name", s(name)),
                    ("value", s(value)),
                ]);
                let size = row.string().len() + usize::from(items.len() > 0);
                if bytes + size > RESOURCES_PAGE_BYTES {
                    if items.is_empty() {
                        return Err("One strings row exceeds the analysis-view page bytes on its own; the complete decode remains retained as Evidence.".into());
                    }
                    byte_limited = true;
                } else {
                    bytes += size;
                    items.push(row);
                }
            }
            total += 1;
        }
    } else {
        total = rows.len();
        let start = offset.min(total);
        let end = total.min(start.saturating_add(limit));
        for (locale, name, value) in &rows[start..end] {
            let row = obj(&[
                ("locale", locale.clone().map(s).unwrap_or(Json::Null)),
                ("name", s(name)),
                ("value", s(value)),
            ]);
            let size = row.string().len() + usize::from(items.len() > 0);
            if bytes + size > RESOURCES_PAGE_BYTES {
                if items.is_empty() {
                    return Err("One strings row exceeds the analysis-view page bytes on its own; the complete decode remains retained as Evidence.".into());
                }
                byte_limited = true;
                break;
            }
            bytes += size;
            items.push(row);
        }
    }
    shell.insert("items".into(), Json::Arr(items.clone()));
    shell.insert("byte_limited".into(), Json::Bool(byte_limited));
    shell.insert("coverage".into(), page_coverage(offset, items.len(), total));
    if unnamed > 0 {
        if let Some(Json::Arr(limitations)) = shell.get("limitations").cloned() {
            let mut limitations = limitations;
            limitations.push(s(format!(
                "{unnamed} resource configurations carry locale bytes this build cannot name; their values are not in any locale table."
            )));
            shell.insert("limitations".into(), Json::Arr(limitations));
        }
    }
    Ok(Json::Obj(shell))
}

/// One page of the decoded manifest text.
fn project_manifest_view(result: &Json, map: &BTreeMap<String, Json>, parent_evidence_id: &str) -> Result<Json, String> {
    let offset = match map.get("offset") {
        Some(value) => bounded_usize(value, "offset")?,
        None => 0,
    };
    let limit = match map.get("limit") {
        Some(value) => bounded_usize(value, "limit")?,
        None => DEFAULT_MANIFEST_LIMIT,
    };
    if limit == 0 {
        return Err("Android resource view limit must be positive".into());
    }
    if limit > MAX_MANIFEST_LIMIT {
        return Err(format!("Android resource view limit must be at most {MAX_MANIFEST_LIMIT}"));
    }
    let manifest = member(result, "manifest").cloned().unwrap_or(Json::Null);
    let status = member_text(&manifest, "status").unwrap_or("absent").to_string();
    let text = member_text(&manifest, "text").unwrap_or("");
    let page = utf16_page(text, offset, limit)?;
    let examined = utf16_len(&page);
    let normalized_view = obj(&[
        ("kind", s("android-resources")),
        ("facet", s("manifest")),
        ("offset", n(offset)),
        ("limit", n(limit)),
    ]);
    let mut shell = resources_view_shell(result, &normalized_view, parent_evidence_id, "manifest");
    shell.insert("item".into(), obj(&[
        ("text", s(page)),
        ("unit", s("utf16-code-units")),
        ("source_status", s(status)),
    ]));
    shell.insert("coverage".into(), page_coverage(offset, examined, utf16_len(text)));
    Ok(Json::Obj(shell))
}

/// The shell one retained Android resource view reports: its parent, the
/// artifact it came from and the facts it does not replace.
fn resources_view_shell(result: &Json, view: &Json, parent_evidence_id: &str, facet: &str) -> crate::JsonObject {
    let path = member_text(result, "path").unwrap_or_default();
    let digest = member_text(result, "sha256").unwrap_or_default();
    let limitations: Vec<Json> = member(result, "limitations")
        .and_then(|value| value.array().ok())
        .map(|values| values.iter().filter_map(|value| value.text().ok().map(|text| s(text))).collect())
        .unwrap_or_default();
    let mut shell = crate::JsonObject::new();
    shell.insert("kind".into(), s("android-resources"));
    shell.insert("facet".into(), s(facet));
    shell.insert("view".into(), view.clone());
    shell.insert("parent_evidence_id".into(), s(parent_evidence_id));
    shell.insert("parent_operation".into(), s("decode_android_resources"));
    shell.insert("parent_digest".into(), s(parent_evidence_id.trim_start_matches("ev_")));
    shell.insert("artifact".into(), obj(&[("path", s(path)), ("sha256", s(digest))]));
    shell.insert("decode_coverage".into(), member(result, "coverage").cloned().unwrap_or(Json::Null));
    shell.insert("limitations".into(), Json::Arr(limitations));
    shell.insert("unknowns".into(), Json::Arr(vec![s("Decoded resource values are the packaged table, not the values an installed application resolves on a particular device.")]));
    shell
}

/// The widest coverage a page may report, reserved while the page allowance is
/// measured.
fn widest_coverage() -> Json {
    obj(&[
        ("status", s("page")),
        ("examined", n(usize::MAX)),
        ("total", n(usize::MAX)),
        ("next_offset", n(usize::MAX)),
        ("exhausted", Json::Bool(false)),
    ])
}

const MAX_APK: u64 = 512 * 1024 * 1024;
const MAX_MEMBER: usize = 64 * 1024 * 1024;
const MAX_RETAINED: usize = 256 * 1024 * 1024;
const MAX_PACKAGE_MEMBERS: usize = 34;
const MAX_XML_DEPTH: usize = 64;
const MAX_XML_NODES: usize = 100_000;
const MAX_MANIFEST_TEXT: usize = 2 * 1024 * 1024;
const MAX_VIEW_LIST: usize = 1024;
const MAX_RESULT_ROWS: usize = 4096;
const MAX_MAPPING_RECORDS: usize = 100_000;
const MAX_JSON_INT: u64 = 9_007_199_254_740_991;
const ENGINE_NAME: &str = "local-android-static";

thread_local! {
    static APK_DEADLINE: Cell<Option<Instant>> = Cell::new(None);
}

struct ApkDeadline {
    plist: crate::plist::Deadline,
}

impl Drop for ApkDeadline {
    fn drop(&mut self) {
        APK_DEADLINE.with(|slot| slot.set(None));
    }
}

fn timeout_label(raw: &str) -> String {
    format!("native_command_timeout_ms must be an integer from 1 to 2147483647; received {raw}")
}

fn timeout_instant(args: &Json) -> Result<Option<Instant>, String> {
    let Json::Obj(map) = args else {
        return Err("Expected object".into());
    };
    match map.get("native_command_timeout_ms") {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Num(raw)) => {
            let ms: u64 = raw.parse().map_err(|_| timeout_label(raw))?;
            if !(1..=2_147_483_647).contains(&ms) {
                return Err(timeout_label(raw));
            }
            Ok(Some(Instant::now() + Duration::from_millis(ms)))
        }
        Some(_) => Err("native_command_timeout_ms must be an integer from 1 to 2147483647".into()),
    }
}

fn arm_deadline(args: &Json) -> Result<ApkDeadline, String> {
    let instant = match args {
        Json::Obj(_) => timeout_instant(args)?,
        _ => None,
    };
    APK_DEADLINE.with(|slot| slot.set(instant));
    let plist = if matches!(args, Json::Obj(_)) {
        crate::plist::begin_deadline(args)
    } else {
        crate::plist::begin_deadline(&Json::Obj(crate::JsonObject::new()))
    };
    match plist {
        Ok(plist) => Ok(ApkDeadline { plist }),
        Err(error) => {
            APK_DEADLINE.with(|slot| slot.set(None));
            Err(error)
        }
    }
}

fn obey_deadline() -> Result<(), String> {
    crate::plist::check_deadline()?;
    let expired = APK_DEADLINE.with(|slot| slot.get().is_some_and(|deadline| Instant::now() >= deadline));
    if expired {
        Err(dex_timeout())
    } else {
        Ok(())
    }
}

fn obey_instant(deadline: Option<Instant>) -> Result<(), String> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        Err(dex_timeout())
    } else {
        Ok(())
    }
}

fn obey_every(index: usize) -> Result<(), String> {
    if index % 64 == 0 {
        obey_deadline()
    } else {
        Ok(())
    }
}

struct Loaded {
    path: String,
    sha256: String,
    manifest: axml::Document,
    manifest_coverage: String,
    resource_count: usize,
    images: Vec<Image>,
    notes: Vec<String>,
    workers: usize,
    analysis_partial: bool,
    analysis_reason: String,
}

fn class_not_found_on_manifest(operation: &str, args: &Json, result: Result<Json, String>) -> Result<Json, String> {
    match result {
        Err(error) if error == "APK has no AndroidManifest.xml member" => {
            use crate::evidence_bundle::admission;
            let class_name = admission::arg_text(args, "class_name").unwrap_or("");
            Err(admission::analysis_input(
                operation,
                vec![admission::issue(
                    admission::text_path(&["class_name"]),
                    "invalid_value",
                    Some(&format!(
                        "Exact class not found: {class_name}; use search_android_classes to discover fully qualified names."
                    )),
                    None,
                    None,
                )],
                None,
            ))
        }
        other => other,
    }
}

fn inspect_package(args: &Json) -> Result<Json, String> {
    let map = expect_keys(args, &["path", "detail", "view"])?;
    let detail = detail_of(map)?;
    let view = map.get("view");
    if view.is_some() && detail != "summary" {
        return Err("Android view selection requires detail summary; complete detail preserves the complete source result.".into());
    }
    let mut loaded = load_apk(required(map, "path")?)?;
    let (package, extra) = package_result(&loaded)?;
    loaded.notes.extend(extra);
    let source_evidence = apk_analysis_evidence(
        "inspect_android_package",
        args,
        &loaded,
        package.clone(),
        "observed",
    )?;
    let source_evidence_id = evidence_id(&source_evidence)?;
    if detail != "summary" {
        crate::evidence_bundle::retain_session_evidence(vec![source_evidence], Vec::new())?;
        return Ok(envelope("inspect_android_package", &loaded, package));
    }
    obey_deadline()?;
    let view = view.cloned().unwrap_or_else(|| obj(&[("kind", s("summary"))]));
    let projected = project_package_view(&package, &view, &loaded, &source_evidence_id)?;
    let view_evidence = apk_view_evidence(&loaded, &source_evidence_id, &view, projected.clone())?;
    crate::evidence_bundle::retain_session_evidence(vec![source_evidence, view_evidence], Vec::new())?;
    Ok(envelope("inspect_android_package", &loaded, projected))
}

fn search_classes(args: &Json) -> Result<Json, String> {
    let map = expect_keys(args, &["path", "query"])?;
    let query = required(map, "query")?;
    let loaded = load_apk(required(map, "path")?)?;
    let mut matches = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;
    for image in &loaded.images {
        obey_deadline()?;
        for (class_index, class) in image.classes.iter().enumerate() {
            obey_every(class_index)?;
            if !inventoried(class) {
                continue;
            }
            total += 1;
            if class.dotted.contains(query) {
                if matches.len() >= MAX_RESULT_ROWS {
                    truncated = true;
                } else {
                    matches.push(class.dotted.clone());
                }
            }
        }
    }
    let mut counts = BTreeMap::new();
    for name in &matches {
        *counts.entry(name.clone()).or_insert(0usize) += 1;
    }
    let duplicates = counts.into_iter().filter(|(_, count)| *count >= 2).map(|(name, occurrences)| {
        obj(&[("name", s(name)), ("occurrences", n(occurrences))])
    }).collect::<Vec<_>>();
    let mut reasons = Vec::new();
    if loaded.analysis_partial {
        reasons.push(loaded.analysis_reason.clone());
    }
    if truncated {
        reasons.push(format!("Class search stopped after {MAX_RESULT_ROWS} matches."));
    }
    let mut fields = vec![
        ("engine", engine(loaded.workers)),
        ("query", s(query)),
        ("total_classes", n(total)),
        ("matches", Json::Arr(matches.into_iter().map(s).collect())),
        ("duplicate_names", Json::Arr(duplicates)),
        ("coverage", s(if reasons.is_empty() { "complete" } else { "partial" })),
    ];
    if !reasons.is_empty() {
        fields.push(("coverage_reason", s(reasons.join(" "))));
    }
    let result = obj(&fields);
    // The public JADX workflow retains both the complete search observation
    // and a linked search record for the same result. Keep the same link
    // direction (the first record points at the complete record) while using
    // only facts produced by this native search.
    let complete_evidence = apk_analysis_evidence(
        "search_android_classes",
        args,
        &loaded,
        result.clone(),
        "observed",
    )?;
    let linked_evidence = apk_analysis_evidence_with_links(
        "search_android_classes",
        args,
        &loaded,
        result.clone(),
        "observed",
        vec![evidence_id(&complete_evidence)?],
    )?;
    crate::evidence_bundle::retain_session_evidence(
        vec![linked_evidence, complete_evidence],
        Vec::new(),
    )?;
    Ok(envelope("search_android_classes", &loaded, result))
}

fn inspect_class(args: &Json) -> Result<Json, String> {
    let map = expect_keys(args, &["path", "class_name", "mapping_path", "detail"])?;
    let detail = detail_of(map)?;
    let loaded = load_apk(required(map, "path")?)?;
    let class_name = required(map, "class_name")?;
    if class_name.is_empty() {
        return Err("class_name is empty".into());
    }
    let found = defined_classes(&loaded, class_name)?;
    if found.is_empty() {
        use crate::evidence_bundle::admission;
        return Err(admission::analysis_input(
            "inspect_android_class",
            vec![admission::issue(
                admission::text_path(&["class_name"]),
                "invalid_value",
                Some(&format!(
                    "Exact class not found: {class_name}; use search_android_classes to discover fully qualified names."
                )),
                None,
                None,
            )],
            None,
        ));
    }
    if found.len() > 1 {
        return Err(format!("Class {class_name} is defined {} times; the request has no dex selector.", found.len()));
    }
    let (image, class) = found[0];
    let mapping = read_mapping(optional(map, "mapping_path")?)?;
    let mut notes = loaded.notes.clone();
    if mapping.is_some() {
        notes.extend(mapping_notes());
    }
    let result = class_result(image, class, &loaded, &mapping, &mut notes)?;
    let mut loaded = loaded;
    loaded.notes = notes;
    if detail != "summary" {
        let evidence = apk_analysis_evidence("inspect_android_class", args, &loaded, result.clone(), "observed")?;
        crate::evidence_bundle::retain_session_evidence(vec![evidence], Vec::new())?;
        return Ok(envelope("inspect_android_class", &loaded, result));
    }
    let evidence = apk_analysis_evidence("inspect_android_class", args, &loaded, result.clone(), "observed")?;
    let evidence_id = evidence_id(&evidence)?;
    let projected = summary_envelope("inspect_android_class", &loaded, result, &evidence_id)?;
    let view_result = projected.get("normalized_result")?.clone();
    let view = view_result.get("view")?.clone();
    let view_evidence = apk_view_evidence(&loaded, &evidence_id, &view, view_result)?;
    crate::evidence_bundle::retain_session_evidence(vec![evidence, view_evidence], Vec::new())?;
    Ok(projected)
}

fn inspect_method(args: &Json) -> Result<Json, String> {
    let map = expect_keys(args, &["path", "class_name", "method_name", "overload_index", "mapping_path", "detail"])?;
    let detail = detail_of(map)?;
    let loaded = load_apk(required(map, "path")?)?;
    let class_name = required(map, "class_name")?;
    let method_name = required(map, "method_name")?;
    if class_name.is_empty() || method_name.is_empty() {
        return Err("class_name and method_name must be non-empty".into());
    }
    let found = defined_classes(&loaded, class_name)?;
    if found.is_empty() {
        use crate::evidence_bundle::admission;
        return Err(admission::analysis_input(
            "inspect_android_method",
            vec![admission::issue(
                admission::text_path(&["class_name"]),
                "invalid_value",
                Some(&format!(
                    "Exact class not found: {class_name}; use search_android_classes to discover fully qualified names."
                )),
                None,
                None,
            )],
            None,
        ));
    }
    if found.len() > 1 {
        return Err(format!("Class {class_name} is defined {} times; the request has no dex selector.", found.len()));
    }
    let (image, class) = found[0];
    let candidates = candidates_of(class, method_name);
    if candidates.is_empty() {
        return Err(format!("Method {class_name}.{method_name} was not found; inspect_android_class lists available methods."));
    }
    let index = selected_index(map, method_name, &candidates)?;
    let method = candidates[index];
    let mapping = read_mapping(optional(map, "mapping_path")?)?;
    let mut notes = loaded.notes.clone();
    if mapping.is_some() {
        notes.extend(mapping_notes());
    }
    let body = method_result(image, class, method, candidates.len(), index, &mapping, loaded.workers)?;
    let mut loaded = loaded;
    loaded.notes = notes;
    if detail != "summary" {
        let evidence = apk_analysis_evidence("inspect_android_method", args, &loaded, body.clone(), "derived")?;
        crate::evidence_bundle::retain_session_evidence(vec![evidence], Vec::new())?;
        return Ok(envelope("inspect_android_method", &loaded, body));
    }
    let evidence = apk_analysis_evidence("inspect_android_method", args, &loaded, body.clone(), "derived")?;
    let evidence_id = evidence_id(&evidence)?;
    let projected = summary_envelope("inspect_android_method", &loaded, body, &evidence_id)?;
    let view_result = projected.get("normalized_result")?.clone();
    let view = view_result.get("view")?.clone();
    let view_evidence = apk_view_evidence(&loaded, &evidence_id, &view, view_result)?;
    crate::evidence_bundle::retain_session_evidence(vec![evidence, view_evidence], Vec::new())?;
    Ok(projected)
}

fn trace_references(args: &Json) -> Result<Json, String> {
    let map = expect_keys(args, &["path", "class_name", "method_name", "overload_index"])?;
    let loaded = load_apk(required(map, "path")?)?;
    let class_name = required(map, "class_name")?;
    if class_name.is_empty() {
        return Err("class_name is empty".into());
    }
    let method_name = optional(map, "method_name")?;
    if method_name.is_none() && map.contains_key("overload_index") {
        return Err("Method name is required for an overload index.".into());
    }
    require_complete_scan(&loaded)?;
    let descriptor = dex_model::descriptor_from_dotted(class_name);
    let defined = defined_classes(&loaded, class_name)?;
    if method_name.is_none() && defined.is_empty() {
        use crate::evidence_bundle::admission;
        return Err(admission::analysis_input(
            "trace_android_references",
            vec![admission::issue(
                admission::text_path(&["class_name"]),
                "invalid_value",
                Some(&format!(
                    "Exact class not found: {class_name}; use search_android_classes to discover fully qualified names."
                )),
                None,
                None,
            )],
            None,
        ));
    }
    if defined.len() > 1 {
        return Err(format!("Class {class_name} is defined {} times; the request has no dex selector.", defined.len()));
    }
    let external = defined.is_empty();
    let (signature, dex_descriptor, overload, selected_descriptor) = if let Some(method_name) = method_name {
        if external {
            let prototypes = external_prototypes(&loaded, &descriptor, method_name)?;
            if prototypes.is_empty() {
                return Err(format!("Method {class_name}.{method_name} was not found in DEX method identifiers."));
            }
            let index = selected_proto(map, method_name, &prototypes)?;
            let chosen = &prototypes[index];
            (Some(chosen.signature.clone()), Some(chosen.descriptor.clone()), Some(index), Some(chosen.descriptor.clone()))
        } else {
            let class = defined[0].1;
            let candidates = candidates_of(class, method_name);
            if candidates.is_empty() {
                return Err(format!("Method {class_name}.{method_name} was not found; inspect_android_class lists available methods."));
            }
            let index = selected_index(map, method_name, &candidates)?;
            let method = candidates[index];
            (Some(method.signature.clone()), Some(method.descriptor.clone()), Some(index), Some(method.descriptor.clone()))
        }
    } else {
        (None, None, None, None)
    };
    let (references, references_truncated) = collect_references(&loaded, &descriptor, method_name, selected_descriptor.as_deref())?;
    let mut complete = 0usize;
    let mut partial = 0usize;
    let mut unknown = 0usize;
    let mut recorded = 0usize;
    for reference in &references {
        let invokes = reference.invokes.as_ref();
        recorded += invokes.map(|items| items.len()).unwrap_or(0);
        match reference.exhaustive {
            None => unknown += 1,
            Some(true) => complete += 1,
            Some(false) => partial += 1,
        }
    }
    let mut fields = vec![
        ("engine", engine(loaded.workers)),
        ("target_definition", s(if external { "external" } else { "defined" })),
        ("class_name", s(class_name)),
        ("method_name", method_name.map(s).unwrap_or(Json::Null)),
        ("overload_index", overload.map(n).unwrap_or(Json::Null)),
        ("reported_signature", signature.map(s).unwrap_or(Json::Null)),
        ("dex_descriptor", dex_descriptor.map(s).unwrap_or(Json::Null)),
        ("total", n(references.len())),
        ("direct_invokes_coverage", obj(&[
            ("complete_using_nodes", n(complete)),
            ("partial_using_nodes", n(partial)),
            ("unknown_using_nodes", n(unknown)),
            ("recorded_sites", n(recorded)),
        ])),
        ("references", Json::Arr(references.iter().map(Reference::json).collect())),
        ("reference_unit", s("using_node")),
    ];
    let mut reasons = Vec::new();
    if loaded.analysis_partial {
        reasons.push(loaded.analysis_reason.clone());
    }
    if references_truncated {
        reasons.push(format!("Reference search stopped after {MAX_RESULT_ROWS} references."));
    }
    if partial > 0 {
        reasons.push(format!("{partial} using nodes have an incomplete instruction stream."));
    }
    fields.push(("coverage", s(if reasons.is_empty() { "complete" } else { "partial" })));
    if !reasons.is_empty() {
        fields.push(("coverage_reason", s(reasons.join(" "))));
    }
    if external {
        fields.insert(2, ("reference_scope", s("direct_dex_invokes")));
    }
    let result = obj(&fields);
    let evidence = apk_analysis_evidence("trace_android_references", args, &loaded, result.clone(), "observed")?;
    crate::evidence_bundle::retain_session_evidence(vec![evidence], Vec::new())?;
    Ok(envelope("trace_android_references", &loaded, result))
}

fn package_result(loaded: &Loaded) -> Result<(Json, Vec<String>), String> {
    let root = &loaded.manifest.root;
    if root.name != "manifest" {
        return Err("The decoded manifest root is not manifest.".into());
    }
    let package_name = root.plain_attr("package").map(str::trim).filter(|text| !text.is_empty()).map(str::to_string);
    let version_name = root.android_attr("versionName").map(str::to_string);
    let version_code = root.android_attr("versionCode").map(str::to_string);
    let mut min_sdk = None;
    let mut target_sdk = None;
    let mut min_declared = false;
    let mut target_declared = false;
    let mut permissions = Vec::new();
    let mut permissions_omitted = false;
    let mut extra = Vec::new();
    for child in root.elements() {
        obey_deadline()?;
        if child.name == "uses-sdk" {
            min_declared = child.android_attr("minSdkVersion").is_some();
            target_declared = child.android_attr("targetSdkVersion").is_some();
            if let Some(value) = child.android_attr("minSdkVersion") {
                min_sdk = Some(value.to_string());
            }
            if let Some(value) = child.android_attr("targetSdkVersion") {
                target_sdk = Some(value.to_string());
            }
        }
        if child.name == "uses-permission" || child.name == "uses-permission-sdk-23" {
            if let Some(name) = child.android_attr("name") {
                if permissions.len() >= MAX_VIEW_LIST {
                    permissions_omitted = true;
                } else {
                    permissions.push(s(name));
                }
            }
        }
    }
    let mut manifest_status = loaded.manifest_coverage.clone();
    if permissions_omitted {
        manifest_status = "partial".into();
        extra.push(format!("Permission declarations past {MAX_VIEW_LIST} were omitted."));
    }
    let components = project_components(root, target_sdk.as_deref(), min_sdk.as_deref(), target_declared, min_declared)?;
    let manifest = obj(&[
        ("status", s(manifest_status)),
        ("text", s(&loaded.manifest.text)),
        ("reported_total_bytes", Json::Null),
    ]);
    Ok((obj(&[
        ("engine", engine(loaded.workers)),
        ("package_name", package_name.map(s).unwrap_or(Json::Null)),
        ("version_name", version_name.filter(|text| !text.is_empty()).map(s).unwrap_or(Json::Null)),
        ("version_code", version_code.filter(|text| !text.is_empty()).map(s).unwrap_or(Json::Null)),
        ("min_sdk", min_sdk.filter(|text| !text.is_empty()).map(s).unwrap_or(Json::Null)),
        ("target_sdk", target_sdk.filter(|text| !text.is_empty()).map(s).unwrap_or(Json::Null)),
        ("permissions", Json::Arr(permissions)),
        ("manifest", manifest),
        ("components", components),
        ("class_count", n(inventoried_class_count(loaded)?)),
        ("resource_count", n(loaded.resource_count)),
        ("signature_verification", s("not_performed")),
    ]), extra))
}

fn project_components(root: &Element, target_sdk: Option<&str>, min_sdk: Option<&str>, target_declared: bool, min_declared: bool) -> Result<Json, String> {
    if root.name != "manifest" {
        return Ok(obj(&[
            ("status", s("unavailable")),
            ("items", Json::Arr(Vec::new())),
            ("limitations", Json::Arr(vec![s("The decoded manifest root is not <manifest>, so its component inventory is unavailable.")])),
        ]));
    }
    let mut effective = target_sdk.map(str::to_string);
    if effective.is_none() && !target_declared {
        effective = min_sdk.map(str::to_string);
        if effective.is_none() && !min_declared {
            effective = Some("1".into());
        }
    }
    let target_level = effective.as_deref().and_then(sdk_level);
    let provider_default = target_level.map(|level| level <= 16);
    let package_name = root.plain_attr("package").map(str::trim).filter(|text| !text.is_empty());
    let package_bad = package_name.map(|name| !valid_package(name)).unwrap_or(false);
    let mut items = Vec::new();
    let mut limitations = Vec::new();
    let mut declarations_partial = false;
    let mut application = false;
    let mut unnamed = 0usize;
    let mut truncated = false;
    let mut stop = false;
    let mut explicit_missing = false;
    let mut seen_activities = BTreeSet::new();
    let application_count = root.elements().into_iter().filter(|child| child.name == "application").count();
    if application_count > 1 {
        truncated = true;
        limitations.push(s("The manifest contains more than one application element."));
    }
    for child in root.elements() {
        obey_deadline()?;
        if stop {
            break;
        }
        if child.name != "application" {
            continue;
        }
        application = true;
        let application_permission = child.android_attr("permission").filter(|text| !text.is_empty());
        for component in child.elements() {
            obey_deadline()?;
            if !matches!(component.name.as_str(), "activity" | "activity-alias" | "service" | "receiver" | "provider") {
                continue;
            }
            if items.len().saturating_add(unnamed) >= 512 {
                truncated = true;
                limitations.push(s("The component inventory reached a capacity limit of 512 declarations."));
                stop = true;
                break;
            }
            let Some(declared) = component.android_attr("name") else {
                unnamed += 1;
                continue;
            };
            let index = items.len().saturating_add(unnamed);
            let resolved = resolve_name(package_name, declared, package_bad);
            if component.name == "activity" {
                if let Some(name) = &resolved {
                    seen_activities.insert(name.clone());
                    seen_activities.insert(declared.to_string());
                }
            }
            let (filters, filters_omitted) = intent_filters(component);
            let (metas, meta_omitted) = meta_data(component);
            // Android's export default follows the presence of an intent-filter element.
            // An action is not required. Target API 31 and later require an explicit
            // android:exported on every activity, alias, service, and receiver that has a filter.
            let has_filter = !filters.is_empty();
            let declared_exported = component.android_attr("exported");
            let exported = match declared_exported {
                Some("true") => Some(true),
                Some("false") => Some(false),
                Some(_) => None,
                None => None,
            };
            let nonliteral = declared_exported.is_some() && exported.is_none();
            let explicit_required = declared_exported.is_none() && target_level.is_some_and(|level| level >= 31) && has_filter
                && matches!(component.name.as_str(), "activity" | "activity-alias" | "service" | "receiver");
            let filtered_unknown = declared_exported.is_none() && target_level.is_none() && has_filter
                && matches!(component.name.as_str(), "activity" | "activity-alias" | "service" | "receiver");
            if explicit_required {
                explicit_missing = true;
            }
            let exported_default = if nonliteral || explicit_required || filtered_unknown {
                None
            } else if component.name == "provider" {
                provider_default
            } else {
                Some(has_filter)
            };
            let declared_permission = component.android_attr("permission");
            let (permission, permission_source) = if component.name == "activity-alias" && declared_permission.is_none() {
                (None, "none")
            } else if let Some(value) = declared_permission {
                if value.is_empty() { (None, "none") } else if unresolved_token(value) { (None, "unknown") } else { (Some(value), "component") }
            } else if let Some(value) = application_permission {
                if unresolved_token(value) { (None, "unknown") } else { (Some(value), "application") }
            } else {
                (None, "none")
            };
            let enabled_raw = component.android_attr("enabled");
            let enabled = match enabled_raw {
                Some("true") => Some(true),
                Some("false") => Some(false),
                _ => None,
            };
            let grant_raw = if component.name == "provider" { component.android_attr("grantUriPermissions") } else { None };
            let grant = match grant_raw {
                Some("true") => Some(true),
                Some("false") => Some(false),
                _ => None,
            };
            let mut authority_partial = false;
            let authorities = if component.name == "provider" {
                component.android_attr("authorities").map(|text| {
                    let all = text.split(';').map(s).collect::<Vec<_>>();
                    if all.len() > MAX_VIEW_LIST {
                        authority_partial = true;
                        all.into_iter().take(MAX_VIEW_LIST).collect()
                    } else {
                        all
                    }
                })
            } else {
                None
            };
            let mut actions = Vec::new();
            let mut categories = Vec::new();
            for filter in &filters {
                actions.extend(filter.actions.iter().cloned());
                categories.extend(filter.categories.iter().cloned());
            }
            let partial = filters_omitted || meta_omitted || authority_partial || filters.iter().any(|filter| filter.partial);
            if partial {
                declarations_partial = true;
            }
            items.push(obj(&[
                ("kind", s(&component.name)),
                ("declared_name", s(declared)),
                ("name", s(resolved.unwrap_or_else(|| declared.to_string()))),
                ("exported", exported.map(Json::Bool).unwrap_or(Json::Null)),
                ("exported_default", exported_default.map(Json::Bool).unwrap_or(Json::Null)),
                ("permission", permission.map(s).unwrap_or(Json::Null)),
                ("permission_source", s(permission_source)),
                ("intent_filter_count", n(filters.len())),
                ("actions", Json::Arr(actions.into_iter().map(s).collect())),
                ("categories", Json::Arr(categories.into_iter().map(s).collect())),
                ("foreground_service_type", if component.name == "service" { component.android_attr("foregroundServiceType").map(s).unwrap_or(Json::Null) } else { Json::Null }),
                ("authorities", authorities.map(Json::Arr).unwrap_or(Json::Null)),
                ("target_activity", if component.name == "activity-alias" { component.android_attr("targetActivity").map(s).unwrap_or(Json::Null) } else { Json::Null }),
                ("declaration_coverage", s(if partial { "partial" } else { "complete" })),
                ("declaration_index", n(index)),
                ("location", location(component)),
                ("enabled", enabled.map(Json::Bool).unwrap_or(Json::Null)),
                ("enabled_declaration", enabled_raw.map(s).unwrap_or(Json::Null)),
                ("process", component.android_attr("process").map(s).unwrap_or(Json::Null)),
                ("grant_uri_permissions", if component.name == "provider" { grant.map(Json::Bool).unwrap_or(Json::Null) } else { Json::Null }),
                ("grant_uri_permissions_declaration", if component.name == "provider" { grant_raw.map(s).unwrap_or(Json::Null) } else { Json::Null }),
                ("intent_filters", Json::Arr(filters.iter().map(Filter::json).collect())),
                ("meta_data", Json::Arr(metas)),
            ]));
            let _ = seen_activities;
        }
    }
    if !application {
        limitations.push(s("The manifest declares no <application> element, so no components were projected."));
    }
    if unnamed > 0 {
        truncated = true;
        limitations.push(s(format!("{unnamed} component declaration(s) without android:name are omitted from the inventory.")));
    }
    if explicit_missing {
        limitations.push(s("A component with an intent filter omits android:exported on a target API that requires an explicit value."));
    }
    if declarations_partial {
        limitations.push(s("One or more component declarations omit intent filters, metadata, or authorities past the per-component budget."));
    }
    Ok(obj(&[
        ("status", s(if truncated || declarations_partial { "partial" } else { "complete" })),
        ("items", Json::Arr(items)),
        ("limitations", Json::Arr(limitations)),
    ]))
}

struct Filter {
    index: usize,
    location: Json,
    priority: Option<String>,
    actions: Vec<String>,
    categories: Vec<String>,
    data: Vec<Json>,
    partial: bool,
}

impl Filter {
    fn json(&self) -> Json {
        obj(&[
            ("source_index", n(self.index)),
            ("location", self.location.clone()),
            ("priority", self.priority.clone().map(s).unwrap_or(Json::Null)),
            ("actions", Json::Arr(self.actions.iter().cloned().map(s).collect())),
            ("categories", Json::Arr(self.categories.iter().cloned().map(s).collect())),
            ("data", Json::Arr(self.data.clone())),
            ("coverage", s(if self.partial { "partial" } else { "complete" })),
        ])
    }
}

fn intent_filters(component: &Element) -> (Vec<Filter>, bool) {
    let mut filters = Vec::new();
    let mut omitted = false;
    for child in component.elements() {
        if child.name != "intent-filter" {
            continue;
        }
        if filters.len() >= 32 {
            omitted = true;
            continue;
        }
        let mut actions = Vec::new();
        let mut categories = Vec::new();
        let mut data = Vec::new();
        let mut partial = false;
        for member in child.elements() {
            match member.name.as_str() {
                "action" => {
                    if let Some(name) = member.android_attr("name") {
                        if actions.len() < 64 { actions.push(name.to_string()); } else { partial = true; }
                    } else {
                        partial = true;
                    }
                }
                "category" => {
                    if let Some(name) = member.android_attr("name") {
                        if categories.len() < 64 { categories.push(name.to_string()); } else { partial = true; }
                    } else {
                        partial = true;
                    }
                }
                "data" => {
                    if data.len() < 64 {
                        data.push(data_item(member));
                    } else {
                        partial = true;
                    }
                }
                _ => partial = true,
            }
        }
        filters.push(Filter {
            index: filters.len(),
            location: location(child),
            priority: child.android_attr("priority").map(str::to_string),
            actions,
            categories,
            data,
            partial,
        });
    }
    (filters, omitted)
}

fn data_item(element: &Element) -> Json {
    let value = |name: &str| element.android_attr(name).map(s).unwrap_or(Json::Null);
    obj(&[
        ("location", location(element)),
        ("scheme", value("scheme")),
        ("host", value("host")),
        ("port", value("port")),
        ("path", value("path")),
        ("path_prefix", value("pathPrefix")),
        ("path_pattern", value("pathPattern")),
        ("path_advanced_pattern", value("pathAdvancedPattern")),
        ("path_suffix", value("pathSuffix")),
        ("mime_type", value("mimeType")),
    ])
}

fn meta_data(component: &Element) -> (Vec<Json>, bool) {
    let rows = component.elements().into_iter().filter(|child| child.name == "meta-data").collect::<Vec<_>>();
    let omitted = rows.len() > 64;
    let items = rows.into_iter().take(64).map(|child| {
        obj(&[
            ("name", child.android_attr("name").map(s).unwrap_or(Json::Null)),
            ("location", location(child)),
        ])
    }).collect();
    (items, omitted)
}

fn location(element: &Element) -> Json {
    obj(&[
        ("line", n(element.line.max(1))),
        // Binary XML has no source column. Zero stays zero; a text column is already 1-based.
        ("column", n(element.column)),
        ("offset", n(element.offset)),
    ])
}

fn resolve_name(package_name: Option<&str>, declared: &str, package_bad: bool) -> Option<String> {
    if unresolved_token(declared) || declared.is_empty() || package_bad && (declared.starts_with('.') || !declared.contains('.')) {
        return None;
    }
    if declared.starts_with('.') {
        package_name.map(|package| format!("{package}{declared}"))
    } else if !declared.contains('.') {
        package_name.map(|package| format!("{package}.{declared}"))
    } else {
        Some(declared.to_string())
    }
}

fn valid_package(name: &str) -> bool {
    name == "android" || (name.len() <= 223 && name.split('.').all(|part| {
        let mut chars = part.chars();
        matches!(chars.next(), Some(ch) if ch.is_ascii_alphabetic() || ch == '_')
            && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            && !part.is_empty()
    }) && name.contains('.'))
}

fn unresolved_token(value: &str) -> bool {
    value.contains('@') || value.contains('?') || value.contains("${")
}

fn sdk_level(text: &str) -> Option<i64> {
    let value = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()?
    } else {
        text.parse().ok()?
    };
    (1..=0x7fff_ffff).contains(&value).then_some(value)
}

fn class_result(image: &Image, class: &Class, loaded: &Loaded, mapping: &Option<Mapping>, notes: &mut Vec<String>) -> Result<Json, String> {
    let mut seen = BTreeMap::new();
    let methods = class.methods.iter().map(|method| {
        let index = seen.entry(method.name.clone()).or_insert(0usize);
        let overload = *index;
        *index += 1;
        obj(&[
            ("name", s(&method.name)),
            ("reported_signature", s(&method.signature)),
            ("overload_index", n(overload)),
            ("is_constructor", Json::Bool(method.constructor)),
            ("dex_descriptor", s(&method.descriptor)),
        ])
    }).collect::<Vec<_>>();
    let mut fields = Vec::new();
    for field in &class.fields {
        let static_final = field.access & 0x18 == 0x18;
        let value = if static_final {
            if field.unsupported_value {
                notes.push(format!("Static final {}.{} encodes a value that is not a scalar or string.", class.dotted, field.name));
                Json::Null
            } else {
                field.value.as_ref().map(static_json).unwrap_or(Json::Null)
            }
        } else {
            Json::Null
        };
        fields.push(obj(&[
            ("name", s(&field.name)),
            ("reported_type", s(&field.java_type)),
            ("dex_static_value", value),
        ]));
    }
    let (inners, inners_truncated) = inner_names(loaded, class)?;
    if inners_truncated {
        notes.push(format!("Inner class names past {MAX_VIEW_LIST} were omitted."));
    }
    let mut result = vec![
        ("engine", engine(loaded.workers)),
        ("class_name", s(&class.dotted)),
        ("methods", Json::Arr(methods)),
        ("fields", Json::Arr(fields)),
        ("inner_classes", Json::Arr(inners.iter().cloned().map(s).collect())),
    ];
    if let Some(mapping) = mapping {
        result.push(("mapping", mapping.project_class(image, class, &inners)));
    }
    let _ = image;
    Ok(obj(&result))
}

fn catch_handlers_omitted(status: &str, tries: u16, text: &str) -> bool {
    status == "complete" && tries > 0 && !text.contains(".catch ") && !text.contains(".catchall ")
}

fn method_result(image: &Image, class: &Class, method: &Method, count: usize, index: usize, mapping: &Option<Mapping>, workers: usize) -> Result<Json, String> {
    let selector = obj(&[
        ("name", s(&method.name)),
        ("reported_signature", s(&method.signature)),
        ("overload_index", n(index)),
        ("is_constructor", Json::Bool(method.constructor)),
        ("dex_descriptor", s(&method.descriptor)),
    ]);
    let mut fields = vec![
        ("engine", engine(workers)),
        ("class_name", s(&class.dotted)),
        ("method", selector),
        ("overload_count", n(count)),
    ];
    if let Some(reason) = &method.unavailable {
        fields.extend([
            ("representation", Json::Null),
            ("body_status", s("not_available")),
            ("body_unavailable_reason", s(reason)),
            ("fell_back", Json::Bool(false)),
            ("markers", Json::Arr(method.markers.iter().cloned().map(s).collect())),
            ("source", Json::Null),
        ]);
    } else {
        let text = dex_model::wrap_method(method, &class.descriptor);
        let omitted = catch_handlers_omitted(method.smali_status, method.tries, &text);
        let mut markers = method.markers.iter().cloned().map(s).collect::<Vec<_>>();
        if omitted {
            markers.push(s("catch_handlers_omitted"));
        }
        let rust = decompile::render(image, class, method);
        markers.extend(rust.markers.iter().cloned().map(s));
        fields.extend([
            ("representation", s("rust")),
            ("body_status", s(if rust.text.is_empty() { "not_available" } else { "available" })),
            ("fell_back", Json::Bool(false)),
            ("markers", Json::Arr(markers)),
            ("source", obj(&[
                ("language", s("rust")),
                ("status", s(if omitted || method.smali_status != "complete" || rust.status != "complete" { "partial" } else { "complete" })),
                ("text", s(rust.text)),
                ("reported_total_bytes", Json::Null),
            ])),
            ("smali_source", obj(&[
                ("status", s(if omitted { "partial" } else { method.smali_status })),
                ("text", s(text)),
                ("reported_total_bytes", Json::Null),
            ])),
        ]);
    }
    if let Some(mapping) = mapping {
        fields.push(("mapping", mapping.project_method(class, method, index)));
    }
    Ok(obj(&fields))
}

fn inner_names(loaded: &Loaded, class: &Class) -> Result<(Vec<String>, bool), String> {
    if let Some(members) = &class.member_descriptors {
        let mut names = members.iter().filter_map(|desc| dex_model::dotted_from_descriptor(desc)).collect::<Vec<_>>();
        if !names.is_empty() {
            let truncated = names.len() > MAX_VIEW_LIST;
            if truncated {
                names.truncate(MAX_VIEW_LIST);
            }
            return Ok((names, truncated));
        }
    }
    let prefix = format!("{}$", class.descriptor.trim_end_matches(';'));
    let mut names = Vec::new();
    let mut truncated = false;
    for image in &loaded.images {
        obey_deadline()?;
        for (class_index, other) in image.classes.iter().enumerate() {
            obey_every(class_index)?;
            if other.descriptor.starts_with(&prefix) {
                let rest = &other.descriptor[prefix.len()..];
                if rest.trim_end_matches(';').contains('$') {
                    continue;
                }
                if names.len() >= MAX_VIEW_LIST {
                    truncated = true;
                } else {
                    names.push(other.dotted.clone());
                }
            }
        }
    }
    Ok((names, truncated))
}

fn defined_classes<'a>(loaded: &'a Loaded, name: &str) -> Result<Vec<(&'a Image, &'a Class)>, String> {
    let mut found = Vec::new();
    let mut seen = 0usize;
    for image in &loaded.images {
        for class in &image.classes {
            obey_every(seen)?;
            seen += 1;
            if class.dotted == name {
                found.push((image, class));
            }
        }
    }
    Ok(found)
}

fn inventoried_class_count(loaded: &Loaded) -> Result<usize, String> {
    let mut total = 0usize;
    let mut seen = 0usize;
    for image in &loaded.images {
        for class in &image.classes {
            obey_every(seen)?;
            seen += 1;
            if inventoried(class) {
                total += 1;
            }
        }
    }
    Ok(total)
}

fn candidates_of<'a>(class: &'a Class, name: &str) -> Vec<&'a Method> {
    class.methods.iter().filter(|method| method.name == name).collect()
}

fn selected_index(map: &BTreeMap<String, Json>, name: &str, candidates: &[&Method]) -> Result<usize, String> {
    match map.get("overload_index") {
        None if candidates.len() == 1 => Ok(0),
        None => Err(ambiguous(name, candidates.iter().enumerate().map(|(index, method)| (index, method.signature.clone(), method.descriptor.clone())))),
        Some(value) => {
            let index = json_usize(value, "overload_index")?;
            if index >= candidates.len() {
                Err(format!("Index {index} is outside the {} matching overloads.", candidates.len()))
            } else {
                Ok(index)
            }
        }
    }
}

fn ambiguous(name: &str, items: impl Iterator<Item = (usize, String, String)>) -> String {
    let items = items.collect::<Vec<_>>();
    let text = items.iter().map(|(index, signature, descriptor)| format!("{index}: {signature} [{descriptor}]")).collect::<Vec<_>>().join("; ");
    format!("Select one of {} overloads for {name}: {text}", items.len())
}

struct Prototype {
    signature: String,
    descriptor: String,
}

fn external_prototypes(loaded: &Loaded, descriptor: &str, name: &str) -> Result<Vec<Prototype>, String> {
    let mut seen = BTreeSet::new();
    let mut prototypes = Vec::new();
    for (image_index, image) in loaded.images.iter().enumerate() {
        obey_every(image_index)?;
        for (method_index, method) in image.methods.iter().enumerate() {
            obey_every(method_index)?;
            if method.class_desc == descriptor && method.name == name && seen.insert(method.descriptor.clone()) {
                prototypes.push(Prototype {
                    signature: method.signature.clone(),
                    descriptor: method.descriptor.clone(),
                });
            }
        }
    }
    Ok(prototypes)
}

fn selected_proto(map: &BTreeMap<String, Json>, name: &str, prototypes: &[Prototype]) -> Result<usize, String> {
    match map.get("overload_index") {
        None if prototypes.len() == 1 => Ok(0),
        None => Err(ambiguous(name, prototypes.iter().enumerate().map(|(index, item)| (index, item.signature.clone(), item.descriptor.clone())))),
        Some(value) => {
            let index = json_usize(value, "overload_index")?;
            if index >= prototypes.len() {
                Err(format!("Index {index} is outside the {} matching overloads.", prototypes.len()))
            } else {
                Ok(index)
            }
        }
    }
}

struct Reference {
    kind: String,
    name: String,
    full: String,
    containing: String,
    top: String,
    selector: Option<(String, String, usize)>,
    exhaustive: Option<bool>,
    invokes: Option<Vec<Json>>,
}

impl Reference {
    fn json(&self) -> Json {
        let mut fields = vec![
            ("kind", s(&self.kind)),
            ("name", s(&self.name)),
            ("reported_full_name", s(&self.full)),
            ("containing_class", s(&self.containing)),
            ("top_class", s(&self.top)),
            ("source_line", Json::Null),
            ("dex_offset", Json::Null),
            ("direct_invokes_exhaustive", self.exhaustive.map(Json::Bool).unwrap_or(Json::Null)),
            ("direct_invokes", self.invokes.clone().map(Json::Arr).unwrap_or(Json::Null)),
        ];
        if let Some((class_name, method_name, overload)) = &self.selector {
            fields.insert(6, ("source_selector", obj(&[
                ("class_name", s(class_name)),
                ("method_name", s(method_name)),
                ("overload_index", n(*overload)),
            ])));
        }
        obj(&fields)
    }
}

fn collect_references(loaded: &Loaded, descriptor: &str, method_name: Option<&str>, selected: Option<&str>) -> Result<(Vec<Reference>, bool), String> {
    let mut references = Vec::new();
    let mut truncated = false;
    for image in &loaded.images {
        obey_deadline()?;
        for (class_index, class) in image.classes.iter().enumerate() {
            obey_every(class_index)?;
            let mut overloads = BTreeMap::new();
            for (method_index, method) in class.methods.iter().enumerate() {
                obey_every(method_index)?;
                let index = overloads.entry(method.name.clone()).or_insert(0usize);
                let overload = *index;
                *index += 1;
                let hits: Vec<&dex_model::Ref> = method.refs.iter().filter(|reference| {
                    reference_hits(image, reference, descriptor, method_name, selected)
                }).collect();
                if hits.is_empty() {
                    continue;
                }
                if references.len() >= MAX_RESULT_ROWS {
                    truncated = true;
                    return Ok((references, truncated));
                }
                let invokes = hits.iter().filter(|reference| reference.opcode.starts_with("INVOKE_")).map(|reference| {
                    obj(&[
                        ("dex_entry", s(&image.name)),
                        ("source_raw_method_id", s(format!("{}->{}{}", class.descriptor, method.name, method.descriptor))),
                        ("dex_code_unit_offset", n(reference.pc)),
                        ("dex_method_index", n(reference.method.unwrap_or(method.method_index))),
                        ("opcode", s(reference.opcode)),
                    ])
                }).collect::<Vec<_>>();
                references.push(Reference {
                    kind: "method".into(),
                    name: method.name.clone(),
                    full: format!("{}.{}", class.dotted, method.name),
                    containing: class.dotted.clone(),
                    top: class.dotted.split('$').next().unwrap_or(&class.dotted).to_string(),
                    selector: Some((class.dotted.clone(), method.name.clone(), overload)),
                    exhaustive: Some(method.refs_complete),
                    invokes: Some(invokes),
                });
            }
            if method_name.is_none() {
                for (field_index, field) in class.fields.iter().enumerate() {
                    obey_every(field_index)?;
                    if mentions(&field.type_desc, descriptor) && class.descriptor != descriptor {
                        if references.len() >= MAX_RESULT_ROWS {
                            truncated = true;
                            return Ok((references, truncated));
                        }
                        references.push(Reference {
                            kind: "field".into(),
                            name: field.name.clone(),
                            full: format!("{}.{}", class.dotted, field.name),
                            containing: class.dotted.clone(),
                            top: class.dotted.split('$').next().unwrap_or(&class.dotted).to_string(),
                            selector: None,
                            exhaustive: None,
                            invokes: None,
                        });
                    }
                }
            }
        }
    }
    Ok((references, truncated))
}

fn reference_hits(image: &Image, reference: &dex_model::Ref, descriptor: &str, method_name: Option<&str>, selected: Option<&str>) -> bool {
    if let Some(index) = reference.method {
        let Some(method) = image.methods.get(index as usize) else { return false };
        if let Some(method_name) = method_name {
            return method.class_desc == descriptor && method.name == method_name && selected == Some(method.descriptor.as_str());
        }
        return mentions(&method.class_desc, descriptor);
    }
    if method_name.is_some() {
        return false;
    }
    if let Some(index) = reference.ty {
        return image.types.get(index as usize).is_some_and(|desc| mentions(desc, descriptor));
    }
    if let Some(index) = reference.field {
        return image.fields.get(index as usize).is_some_and(|field| {
            mentions(&field.class_desc, descriptor) || mentions(&field.type_desc, descriptor)
        });
    }
    false
}

fn require_complete_scan(loaded: &Loaded) -> Result<(), String> {
    for image in &loaded.images {
        obey_deadline()?;
        for (class_index, class) in image.classes.iter().enumerate() {
            obey_every(class_index)?;
            for (method_index, method) in class.methods.iter().enumerate() {
                obey_every(method_index)?;
                if !method.refs_complete {
                    return Err(format!(
                        "reference scan stopped in {} {}{}: {}",
                        image.name,
                        class.dotted,
                        method.descriptor,
                        method.unavailable.as_deref().unwrap_or("the instruction stream was not fully decoded")
                    ));
                }
            }
        }
    }
    Ok(())
}

fn load_apk(path: &str) -> Result<Loaded, String> {
    if path.is_empty() {
        return Err("path is empty".into());
    }
    let file_path = Path::new(path);
    if !file_path.is_file() {
        return Err(format!("APK path is not a file: {path}"));
    }
    let mut file = File::open(file_path).map_err(|error| format!("Failed to open {path}: {error}"))?;
    let length = file.metadata().map_err(|error| format!("Failed to read {path}: {error}"))?.len();
    if length > MAX_APK {
        return Err(format!("APK {path} exceeds 512 MiB"));
    }
    let heap_bytes = package_heap_limit_bytes() as u64;
    if length > heap_bytes {
        return Err(format!("APK {path} exceeds the package heap limit of {} MiB", heap_bytes / (1024 * 1024)));
    }
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        obey_deadline()?;
        let read = file.read(&mut buffer).map_err(|error| format!("Failed to read {path}: {error}"))?;
        if read == 0 {
            break;
        }
        if bytes.len().saturating_add(read) as u64 > MAX_APK {
            return Err(format!("APK {path} exceeds 512 MiB"));
        }
        if bytes.len().saturating_add(read) as u64 > heap_bytes {
            return Err(format!("APK {path} exceeds the package heap limit of {} MiB", heap_bytes / (1024 * 1024)));
        }
        bytes.extend_from_slice(&buffer[..read]);
    }
    let digest = hex(&sha256_checked(&bytes)?);
    let members = unzip(&bytes)?;
    let package_member_count = zip_member_count(&bytes)?;
    drop(bytes);
    let mut notes = vec![
        "APK signatures were not verified.".to_string(),
        "engine.artifact_sha256 identifies this local observer. subject.sha256 is the APK digest.".to_string(),
        format!("resource_count counts the {} members listed in this APK's ZIP central directory.", package_member_count),
    ];
    let mut analysis_reasons = Vec::new();
    let repeated = repeated_member_names(&members);
    if !repeated.is_empty() {
        let reason = format!("ZIP member {} is repeated in the central directory; the first copy is decoded.", repeated.join(", "));
        notes.push(reason.clone());
        analysis_reasons.push(reason);
    }
    let manifest_bytes = members.iter().find(|member| member.name == "AndroidManifest.xml").ok_or("APK has no AndroidManifest.xml member")?;
    let binary_manifest = manifest_bytes.data.starts_with(&[0x03, 0x00]);
    let (discovered, namespaces_complete, manifest_pool_reason) = if binary_manifest {
        binary_namespace_scan(&manifest_bytes.data)?
    } else {
        (Vec::new(), true, None)
    };
    let mut manifest = if binary_manifest {
        match axml::decode(&manifest_bytes.data) {
            Ok(document) => document,
            Err(error) => return Err(manifest_decode_failure(manifest_pool_reason.as_deref(), error)),
        }
    } else {
        let text = String::from_utf8(manifest_bytes.data.clone()).map_err(|_| "AndroidManifest.xml is neither binary XML nor UTF-8 text".to_string())?;
        let text = declare_missing_standard_prefixes(&text);
        axml::parse_text(&text)?
    };
    ensure_shallow(&manifest.root)?;
    let mut manifest_coverage = "complete".to_string();
    if !namespaces_complete || repeated.iter().any(|name| name == "AndroidManifest.xml") {
        manifest_coverage = "partial".into();
        if !namespaces_complete {
            notes.push("Binary manifest namespace scan stopped before the document was fully read.".into());
        }
    }
    let resource_table = match members.iter().find(|member| member.name == "resources.arsc") {
        None => {
            notes.push("resources.arsc is absent; resource-table lookups are unavailable.".into());
            None
        }
        Some(member) => Some(arsc::parse(&member.data)?),
    };
    if let Some(table) = &resource_table {
        notes.push(format!(
            "resources.arsc contains {} defined resource ids across {} configuration entries; the package resource_count counts the loaded APK archive members.",
            table.id_count(), table.count
        ));
        if !resolve_tree(&mut manifest.root, table, 0)? {
            manifest_coverage = "partial".into();
            notes.push("A manifest attribute still contains an unresolved @0x resource reference.".into());
        }
    } else if contains_hex_ref(&manifest.root) {
        manifest_coverage = "partial".into();
        notes.push("A manifest attribute still contains an unresolved @0x resource reference.".into());
    }
    if !bind_namespaces(&mut manifest.root, &discovered) {
        manifest_coverage = "partial".into();
        notes.push("A manifest prefix has no namespace declaration.".into());
    }
    axml::refresh_text(&mut manifest)?;
    if manifest.text.len() > MAX_MANIFEST_TEXT {
        let mut end = MAX_MANIFEST_TEXT;
        while end > 0 && !manifest.text.is_char_boundary(end) {
            end -= 1;
        }
        manifest.text.truncate(end);
        manifest_coverage = "partial".into();
        notes.push("Manifest text exceeded the rendered-output budget and was truncated.".into());
    }
    let mut dex_names = members.iter().filter_map(|member| dex_rank(&member.name).map(|rank| (rank, member))).collect::<Vec<_>>();
    dex_names.sort_by_key(|(rank, _)| *rank);
    if dex_names.is_empty() {
        notes.push("The APK contains no classes.dex member; class_count is 0.".into());
    }
    let dex_members = dex_names.iter().map(|(_, member)| *member).collect::<Vec<_>>();
    let retained = members.iter().fold(0usize, |total, member| total.saturating_add(member.data.len()));
    let (images, workers) = parse_images(&dex_members, retained)?;
    for image in &images {
        if !image.adler_matches {
            let reason = format!("{} Adler32 does not match the header.", image.name);
            notes.push(reason.clone());
            analysis_reasons.push(reason);
        }
        if !image.sha1_matches {
            let reason = format!("{} SHA-1 does not match the header.", image.name);
            notes.push(reason.clone());
            analysis_reasons.push(reason);
        }
    }
    let analysis_partial = !analysis_reasons.is_empty();
    let analysis_reason = analysis_reasons.join(" ");
    Ok(Loaded {
        path: path.to_string(),
        sha256: digest,
        manifest,
        manifest_coverage,
        resource_count: package_member_count,
        images,
        notes,
        workers,
        analysis_partial,
        analysis_reason,
    })
}

/// Build the sweep inventory of one package: every method of every class
/// `decompile_dex_method` will accept. The selection mirrors the tool's own
/// exactly:
///
/// - A class defined more than once across the package's DEX images is
///   excluded, because `decompile_dex_method` has no dex selector and
///   refuses it; the exclusion is counted and noted.
/// - Each row carries the overload selector the tool needs: the 0-based
///   position of that occurrence among the same-named methods of its
///   class, in the class's own method order, which is the order
///   `candidates_of` yields. Row i of an n-occurrence group carries
///   index i, so the row keys class|name|{i} are unique per occurrence
///   and every overload of the group is reachable.
///
/// Returns the inventory rows, the artifact SHA-256 and recorded notes.
/// Used by the sweep lane at prepare time; the tool path is unchanged.
pub(crate) fn sweep_dex_inventory(path: &str) -> Result<(Vec<Json>, String, Vec<String>), String> {
    let loaded = load_apk(path)?;
    // Count the definitions of every class name across every image, exactly
    // the way `defined_classes` does, so an exclusion here is always an
    // exclusion the tool would make too.
    let mut definition_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for image in &loaded.images {
        for class in &image.classes {
            *definition_counts.entry(class.dotted.as_str()).or_insert(0) += 1;
        }
    }
    let mut rows: Vec<Json> = Vec::new();
    let mut excluded = 0usize;
    let mut examples: Vec<String> = Vec::new();
    for image in &loaded.images {
        for class in &image.classes {
            if definition_counts[class.dotted.as_str()] > 1 {
                excluded += 1;
                if examples.len() < 8 {
                    examples.push(class.dotted.clone());
                }
                continue;
            }
            // Each occurrence of a method name carries its own 0-based
            // position among the same-named methods of its class, counted
            // in the class's own method order - the order `candidates_of`
            // yields - so row i of an n-occurrence group carries index i
            // and the row keys class|name|{i} are unique per occurrence.
            let mut occurrences: BTreeMap<&str, usize> = BTreeMap::new();
            for method in &class.methods {
                let counter = occurrences.entry(method.name.as_str()).or_insert(0);
                let overload_index = *counter;
                *counter += 1;
                let key = format!("{}|{}|{overload_index}", class.dotted, method.name);
                rows.push(obj(&[
                    ("key", s(&key)),
                    ("class_name", s(&class.dotted)),
                    ("method_name", s(&method.name)),
                    ("overload_index", n(overload_index)),
                    ("descriptor", s(&method.descriptor)),
                    ("signature", s(&method.signature)),
                    ("has_body", Json::Bool(method.unavailable.is_none())),
                ]));
            }
        }
    }
    let mut notes = vec![
        "class definitions are counted across every DEX image; a class defined more than once is excluded because decompile_dex_method has no dex selector"
            .to_string(),
    ];
    if excluded > 0 {
        notes.push(format!(
            "{excluded} class definitions were excluded as multiply defined; examples: {}",
            examples.join(", ")
        ));
    }
    Ok((rows, loaded.sha256, notes))
}

fn repeated_member_names(members: &[ZipMember]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut repeated = BTreeSet::new();
    for member in members {
        if !seen.insert(member.name.clone()) {
            repeated.insert(member.name.clone());
        }
    }
    repeated.into_iter().collect()
}

fn is_hex_ref(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("@0x").or_else(|| value.strip_prefix("@0X")) else {
        return false;
    };
    !hex.is_empty() && hex.chars().all(|ch| ch.is_ascii_hexdigit())
}

fn contains_hex_ref(element: &Element) -> bool {
    element.attrs.iter().any(|attr| is_hex_ref(&attr.value)) || element.elements().iter().any(|child| contains_hex_ref(child))
}

fn resolve_tree(element: &mut Element, table: &arsc::Table, depth: usize) -> Result<bool, String> {
    obey_deadline()?;
    if depth > MAX_XML_DEPTH {
        return Ok(false);
    }
    let mut complete = true;
    for attr in &mut element.attrs {
        if is_hex_ref(&attr.value) {
            match arsc::resolve(table, &attr.value) {
                Some(value) => attr.value = value,
                None => complete = false,
            }
        }
    }
    for child in &mut element.children {
        if let Child::Element(child) = child {
            if !resolve_tree(child, table, depth + 1)? {
                complete = false;
            }
        }
    }
    Ok(complete)
}

fn ensure_shallow(root: &Element) -> Result<(), String> {
    let mut stack = vec![(root, 1usize)];
    let mut nodes = 0usize;
    while let Some((node, depth)) = stack.pop() {
        if nodes % 256 == 0 {
            obey_deadline()?;
        }
        nodes += 1;
        if depth > MAX_XML_DEPTH {
            return Err(format!("Manifest nesting exceeds {MAX_XML_DEPTH} elements"));
        }
        if nodes > MAX_XML_NODES {
            return Err(format!("Manifest exceeds {MAX_XML_NODES} elements"));
        }
        for child in node.elements() {
            stack.push((child, depth + 1));
        }
    }
    Ok(())
}

/// A manifest string pool that cannot be decoded carries the decoder's own reason
/// and the byte offset of the pool chunk, so the caller sees why the manifest
/// stopped instead of a bare decoder message.
const MANIFEST_STRING_POOL_ERROR_PREFIX: &str = "string pool at manifest byte offset ";

fn manifest_string_pool_reason(at: usize, error: &str) -> String {
    format!("{MANIFEST_STRING_POOL_ERROR_PREFIX}{at} could not be decoded: {error}")
}

/// The manifest decode failed. The reason the namespace scan kept for the manifest
/// string pool names the pool chunk and carries the decoder's text, so it is used
/// when it is the cause of the failure.
fn manifest_decode_failure(pool_reason: Option<&str>, error: String) -> String {
    match pool_reason {
        Some(reason) if reason.ends_with(&error) => reason.to_string(),
        Some(reason) => format!("{reason}; {error}"),
        None => error,
    }
}

/// The namespace scan reads the manifest string pool, so a pool that cannot be
/// decoded is reported instead of being dropped. The manifest cannot be decoded
/// without that pool, so the scan refuses the document with the reason.
fn binary_preflight(bytes: &[u8]) -> Result<Vec<(String, String)>, String> {
    let (decls, _complete, pool_reason) = binary_namespace_scan(bytes)?;
    match pool_reason {
        Some(reason) => Err(reason),
        None => Ok(decls),
    }
}

/// The scan returns the namespace declarations it found, whether the chunk walk
/// finished, and the reason the manifest string pool could not be decoded.
fn binary_namespace_scan(bytes: &[u8]) -> Result<(Vec<(String, String)>, bool, Option<String>), String> {
    if bytes.len() < 8 {
        return Err("binary XML header is truncated".into());
    }
    let kind = xml_u16(bytes, 0)?;
    if kind != 0x0003 {
        return Err("binary XML magic is not a document".into());
    }
    let header = xml_u16(bytes, 2)? as usize;
    let size = xml_u32(bytes, 4)? as usize;
    if header < 8 || size < header || size > bytes.len() {
        return Err("binary XML size does not match the buffer".into());
    }
    let mut at = header;
    let mut depth = 0usize;
    let mut nodes = 0usize;
    let mut pool: Option<Vec<String>> = None;
    let mut pool_reason: Option<String> = None;
    let mut decls = Vec::new();
    let mut complete = true;
    while at.checked_add(8).is_some_and(|end| end <= size) {
        obey_deadline()?;
        let chunk = xml_u16(bytes, at)?;
        let header_size = xml_u16(bytes, at.checked_add(2).ok_or("binary XML field is truncated")?)? as usize;
        let chunk_size = xml_u32(bytes, at.checked_add(4).ok_or("binary XML field is truncated")?)? as usize;
        let Some(next) = at.checked_add(chunk_size) else {
            complete = false;
            break;
        };
        if chunk_size < 8 || header_size > chunk_size || next > size || next <= at {
            complete = false;
            break;
        }
        if chunk == 0x0001 && pool.is_none() {
            match axml::read_pool(bytes, at) {
                Ok((strings, end)) => {
                    if end == next {
                        pool = Some(strings);
                    }
                }
                Err(error) => {
                    pool_reason = Some(manifest_string_pool_reason(at, &error));
                }
            }
        } else if chunk == 0x0100 {
            if header_size.checked_add(8).is_some_and(|need| need <= chunk_size) {
                if let Some(pool) = &pool {
                    let ext = at.checked_add(header_size).ok_or("binary XML namespace header overflows")?;
                    let prefix = pool_string(pool, xml_i32(bytes, ext)?);
                    let uri_at = ext.checked_add(4).ok_or("binary XML namespace header overflows")?;
                    let uri = pool_string(pool, xml_i32(bytes, uri_at)?);
                    if let (Some(prefix), Some(uri)) = (prefix, uri) {
                        if !prefix.is_empty() {
                            if decls.len() >= 128 {
                                complete = false;
                            } else {
                                decls.push((prefix, uri));
                            }
                        }
                    }
                }
            }
        } else if chunk == 0x0102 {
            depth += 1;
            nodes += 1;
            if depth > MAX_XML_DEPTH {
                return Err(format!("Manifest nesting exceeds {MAX_XML_DEPTH} elements"));
            }
            if nodes > MAX_XML_NODES {
                return Err(format!("Manifest exceeds {MAX_XML_NODES} elements"));
            }
        } else if chunk == 0x0103 && depth > 0 {
            depth -= 1;
        }
        at = next;
    }
    Ok((decls, complete, pool_reason))
}

fn xml_u16(bytes: &[u8], at: usize) -> Result<u16, String> {
    let end = at.checked_add(2).ok_or("binary XML field is truncated")?;
    let raw = bytes.get(at..end).ok_or("binary XML field is truncated")?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn xml_u32(bytes: &[u8], at: usize) -> Result<u32, String> {
    let end = at.checked_add(4).ok_or("binary XML field is truncated")?;
    let raw = bytes.get(at..end).ok_or("binary XML field is truncated")?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn xml_i32(bytes: &[u8], at: usize) -> Result<i32, String> {
    Ok(xml_u32(bytes, at)? as i32)
}

fn pool_string(pool: &[String], index: i32) -> Option<String> {
    if index < 0 {
        Some(String::new())
    } else {
        pool.get(index as usize).cloned()
    }
}

fn bind_namespaces(root: &mut Element, discovered: &[(String, String)]) -> bool {
    let mut declared = BTreeMap::new();
    collect_xmlns(root, &mut declared);
    let mut found = BTreeMap::new();
    for (prefix, uri) in discovered {
        if !prefix.is_empty() {
            found.entry(prefix.clone()).or_insert_with(|| uri.clone());
        }
    }
    let mut used = BTreeSet::new();
    collect_prefixes(root, &mut used);
    let mut complete = true;
    for prefix in used {
        if declared.contains_key(&prefix) {
            continue;
        }
        let uri = found.get(&prefix).cloned().or_else(|| standard_xmlns(&prefix).map(str::to_string));
        match uri {
            Some(uri) => {
                root.attrs.push(axml::Attribute {
                    prefix: Some("xmlns".into()),
                    name: prefix,
                    value: uri,
                    ns: Some("http://www.w3.org/2000/xmlns/".into()),
                });
            }
            None => complete = false,
        }
    }
    complete
}

fn collect_xmlns(element: &Element, out: &mut BTreeMap<String, String>) {
    for attr in &element.attrs {
        if attr.prefix.as_deref() == Some("xmlns") {
            out.entry(attr.name.clone()).or_insert_with(|| attr.value.clone());
        }
    }
    for child in element.elements() {
        collect_xmlns(child, out);
    }
}

fn collect_prefixes(element: &Element, out: &mut BTreeSet<String>) {
    if let Some(prefix) = &element.prefix {
        if prefix != "xmlns" {
            out.insert(prefix.clone());
        }
    }
    for attr in &element.attrs {
        if let Some(prefix) = &attr.prefix {
            if prefix != "xmlns" {
                out.insert(prefix.clone());
            }
        }
    }
    for child in element.elements() {
        collect_prefixes(child, out);
    }
}

fn standard_xmlns(prefix: &str) -> Option<&'static str> {
    match prefix {
        "android" => Some(axml::ANDROID_URI),
        "tools" => Some("http://schemas.android.com/tools"),
        "app" => Some("http://schemas.android.com/apk/res-auto"),
        "aapt" => Some("http://schemas.android.com/aapt"),
        _ => None,
    }
}

fn declare_missing_standard_prefixes(text: &str) -> String {
    let mut extras = Vec::new();
    for prefix in ["android", "tools", "app", "aapt"] {
        let Some(uri) = standard_xmlns(prefix) else { continue };
        if text.contains(&format!("{prefix}:")) && !text.contains(&format!("xmlns:{prefix}")) {
            extras.push(format!(" xmlns:{prefix}=\"{uri}\""));
        }
    }
    if extras.is_empty() {
        return text.to_string();
    }
    let Some(at) = text.find("<manifest") else {
        return text.to_string();
    };
    let insert_at = at + "<manifest".len();
    let mut out = String::with_capacity(text.len() + extras.iter().map(String::len).sum::<usize>());
    out.push_str(&text[..insert_at]);
    for extra in extras {
        out.push_str(&extra);
    }
    out.push_str(&text[insert_at..]);
    out
}

/// Per-image ceilings mirrored from the DEX reader. Model text, instruction
/// references, debug lines, and smali are separate allocations, and concurrent
/// images hold them at the same time. The input bytes are already in `retained`.
const DEX_MODEL_TEXT_FACTOR: usize = 48;
const DEX_MODEL_TEXT_FLOOR: usize = 64 * 1024;
const DEX_MODEL_TEXT_CEILING: usize = 128 * 1024 * 1024;
const DEX_REF_FACTOR: usize = 48;
const DEX_REF_FLOOR: usize = 64 * 1024;
const DEX_REF_CEILING: usize = 256 * 1024 * 1024;
const DEX_DEBUG_FACTOR: usize = 4;
const DEX_DEBUG_FLOOR: usize = 16 * 1024;
const DEX_DEBUG_CEILING: usize = 64 * 1024 * 1024;
const DEX_SMALI_FACTOR: usize = 16;
const DEX_SMALI_FLOOR: usize = 32 * 1024 * 1024;
const DEX_SMALI_CEILING: usize = 1024 * 1024 * 1024;
const MIN_SYSTEM_RAM: u64 = 32 << 30;

fn package_heap_limit_bytes() -> usize {
    static HEAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *HEAP.get_or_init(|| {
        let physical = detected_physical_memory().unwrap_or(MIN_SYSTEM_RAM);
        let half = physical / 2;
        usize::try_from(half).unwrap_or(usize::MAX).max(1)
    })
}

fn package_heap_limit_mib() -> usize {
    package_heap_limit_bytes() / (1024 * 1024)
}

fn detected_physical_memory() -> Option<u64> {
    #[cfg(windows)]
    if let Some(bytes) = windows_physical_memory() {
        if bytes > 0 {
            return Some(bytes);
        }
    }
    #[cfg(all(not(windows), target_os = "linux"))]
    if let Some(bytes) = linux_sysconf_memory() {
        if bytes > 0 {
            return Some(bytes);
        }
    }
    meminfo_file()
}

#[cfg(windows)]
fn windows_physical_memory() -> Option<u64> {
    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }
    extern "system" {
        fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
    }
    unsafe {
        let mut status = MemoryStatusEx {
            length: std::mem::size_of::<MemoryStatusEx>() as u32,
            memory_load: 0,
            total_phys: 0,
            avail_phys: 0,
            total_page_file: 0,
            avail_page_file: 0,
            total_virtual: 0,
            avail_virtual: 0,
            avail_extended_virtual: 0,
        };
        if GlobalMemoryStatusEx(&mut status) != 0 && status.total_phys > 0 {
            return Some(status.total_phys);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_sysconf_memory() -> Option<u64> {
    extern "C" {
        fn sysconf(name: i32) -> i64;
    }
    const SC_PAGESIZE: i32 = 30;
    const SC_PHYS_PAGES: i32 = 85;
    unsafe {
        let page = sysconf(SC_PAGESIZE);
        let pages = sysconf(SC_PHYS_PAGES);
        if page > 0 && pages > 0 {
            return Some((page as u64).saturating_mul(pages as u64));
        }
    }
    None
}

fn meminfo_file() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    meminfo_total_bytes(&text)
}

fn meminfo_total_bytes(text: &str) -> Option<u64> {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
        if kb == 0 {
            return None;
        }
        return Some(kb.saturating_mul(1024));
    }
    None
}

fn dex_image_budget(file_len: usize) -> usize {
    let model = file_len.saturating_mul(DEX_MODEL_TEXT_FACTOR).max(DEX_MODEL_TEXT_FLOOR).min(DEX_MODEL_TEXT_CEILING);
    let refs = file_len.saturating_mul(DEX_REF_FACTOR).max(DEX_REF_FLOOR).min(DEX_REF_CEILING);
    let debug = file_len.saturating_mul(DEX_DEBUG_FACTOR).max(DEX_DEBUG_FLOOR).min(DEX_DEBUG_CEILING);
    let smali = file_len.saturating_mul(DEX_SMALI_FACTOR).max(DEX_SMALI_FLOOR).min(DEX_SMALI_CEILING);
    model.saturating_add(refs).saturating_add(debug).saturating_add(smali)
}

fn dex_worker_allowance(budgets: &[usize], retained: usize, heap: usize, parallelism: usize) -> Result<usize, String> {
    if budgets.is_empty() {
        return Ok(1);
    }
    let mut ordered = budgets.to_vec();
    ordered.sort_unstable_by(|left, right| right.cmp(left));
    if retained.saturating_add(ordered[0]) > heap {
        return Err(format!(
            "DEX model, reference, debug-line, and smali budgets exceed the package heap limit of {} MiB",
            heap / (1024 * 1024)
        ));
    }
    let mut concurrent = 0usize;
    let mut reserved = retained;
    for budget in &ordered {
        let next = reserved.saturating_add(*budget);
        if next > heap {
            break;
        }
        reserved = next;
        concurrent += 1;
    }
    let cap = parallelism.max(1).min(budgets.len());
    Ok(concurrent.min(cap).max(1))
}

fn accept_dex_parse(parsed: Result<Image, String>, deadline: Option<Instant>) -> Result<Image, String> {
    obey_instant(deadline)?;
    crate::plist::check_deadline()?;
    parsed
}

const MAX_ABANDONED_DEX_PARSES: usize = 1;
static ABANDONED_DEX_PARSES: AtomicUsize = AtomicUsize::new(0);

fn dex_timeout() -> String {
    "native_command_timeout_ms elapsed before the inspection finished".to_string()
}

struct DexParseDone {
    state: Arc<AtomicU8>,
}

impl Drop for DexParseDone {
    fn drop(&mut self) {
        loop {
            let current = self.state.load(Ordering::Acquire);
            if current == 0 && self.state.compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                return;
            }
            if current == 1 && self.state.compare_exchange(1, 3, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                ABANDONED_DEX_PARSES.fetch_sub(1, Ordering::AcqRel);
                return;
            }
            if current >= 2 {
                return;
            }
        }
    }
}

fn wait_abandoned_dex_slot(deadline: Instant) -> Result<(), String> {
    while ABANDONED_DEX_PARSES.load(Ordering::Acquire) >= MAX_ABANDONED_DEX_PARSES {
        if Instant::now() >= deadline {
            return Err(dex_timeout());
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}

fn copy_for_dex_parse(data: &[u8], deadline: Instant) -> Result<Arc<[u8]>, String> {
    let mut copied = Vec::new();
    copied.try_reserve(data.len()).map_err(|_| {
        format!(
            "DEX image of {} bytes exceeds the package heap limit of {} MiB",
            data.len(),
            package_heap_limit_mib()
        )
    })?;
    for chunk in data.chunks(256 * 1024) {
        if Instant::now() >= deadline {
            return Err(dex_timeout());
        }
        copied.extend_from_slice(chunk);
    }
    Ok(Arc::from(copied))
}

fn parse_one_dex(name: &str, data: &[u8], deadline: Option<Instant>) -> Result<Image, String> {
    obey_instant(deadline)?;
    let Some(deadline) = deadline else {
        return accept_dex_parse(dex_model::parse(name, data), None);
    };
    wait_abandoned_dex_slot(deadline)?;
    let bytes = copy_for_dex_parse(data, deadline)?;
    if Instant::now() >= deadline {
        return Err(dex_timeout());
    }
    let state = Arc::new(AtomicU8::new(0));
    let worker_state = Arc::clone(&state);
    let worker_name = name.to_string();
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new().name("dex-parse".to_string()).spawn(move || {
        let _done = DexParseDone { state: worker_state };
        let remain = deadline.saturating_duration_since(Instant::now()).as_millis();
        let remain = u64::try_from(remain).unwrap_or(2_147_483_647).clamp(1, 2_147_483_647);
        let args = Json::Obj([(
            "native_command_timeout_ms".to_string(),
            Json::Num(remain.to_string()),
        )].into_iter().collect());
        let _guard = crate::plist::begin_deadline(&args).ok();
        let _ = tx.send(dex_model::parse(&worker_name, &bytes));
    });
    if let Err(error) = spawned {
        return Err(format!("DEX parser could not start: {error}"));
    }
    loop {
        if Instant::now() >= deadline {
            break;
        }
        let slice = deadline.saturating_duration_since(Instant::now()).min(Duration::from_millis(2));
        if slice.is_zero() {
            break;
        }
        match rx.recv_timeout(slice) {
            Ok(parsed) => return accept_dex_parse(parsed, Some(deadline)),
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("DEX parser stopped before producing a result".into());
            }
        }
    }
    ABANDONED_DEX_PARSES.fetch_add(1, Ordering::AcqRel);
    if state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        return Err(dex_timeout());
    }
    ABANDONED_DEX_PARSES.fetch_sub(1, Ordering::AcqRel);
    match rx.try_recv() {
        Ok(parsed) => accept_dex_parse(parsed, Some(deadline)),
        Err(_) => Err(dex_timeout()),
    }
}

fn parse_images(members: &[&ZipMember], package_retained: usize) -> Result<(Vec<Image>, usize), String> {
    obey_deadline()?;
    if members.is_empty() {
        return Ok((Vec::new(), 1));
    }
    let deadline = APK_DEADLINE.with(|slot| slot.get());
    let budgets = members.iter().map(|member| dex_image_budget(member.data.len())).collect::<Vec<_>>();
    let parallelism = std::thread::available_parallelism().map(|count| count.get()).unwrap_or(1);
    let workers = dex_worker_allowance(&budgets, package_retained, package_heap_limit_bytes(), parallelism)?;
    if workers == 1 {
        let mut images = Vec::with_capacity(members.len());
        for member in members {
            obey_deadline()?;
            images.push(parse_one_dex(&member.name, &member.data, deadline)?);
        }
        return Ok((images, 1));
    }
    let next = std::sync::Mutex::new(0usize);
    let output = std::sync::Mutex::new((0..members.len()).map(|_| None).collect::<Vec<Option<Result<Image, String>>>>());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let index = {
                        let mut cursor = next.lock().unwrap_or_else(|poison| poison.into_inner());
                        if *cursor >= members.len() {
                            return;
                        }
                        let index = *cursor;
                        *cursor += 1;
                        index
                    };
                    if let Err(error) = obey_instant(deadline) {
                        output.lock().unwrap_or_else(|poison| poison.into_inner())[index] = Some(Err(error));
                        return;
                    }
                    let member = members[index];
                    let parsed = parse_one_dex(&member.name, &member.data, deadline);
                    output.lock().unwrap_or_else(|poison| poison.into_inner())[index] = Some(parsed);
                }
            });
        }
    });
    obey_deadline()?;
    let slot = output.into_inner().unwrap_or_else(|poison| poison.into_inner());
    for item in &slot {
        if let Some(Err(error)) = item {
            if error.contains("native_command_timeout_ms") {
                return Err(error.clone());
            }
        }
    }
    let mut images = Vec::with_capacity(members.len());
    for item in slot {
        let parsed = item.ok_or("DEX parser did not return a result")?;
        images.push(parsed?);
    }
    Ok((images, workers))
}

fn inventoried(class: &dex_model::Class) -> bool {
    if class.enclosed {
        return false;
    }
    let Some((_, rest)) = class.dotted.split_once("$$") else {
        return !class.dotted.contains('$');
    };
    !rest.contains('$') && !rest.contains("Lambda")
}

fn dex_rank(name: &str) -> Option<u32> {
    if name.contains('/') || name.contains('\\') {
        return None;
    }
    if name == "classes.dex" {
        return Some(1);
    }
    let number = name.strip_prefix("classes")?.strip_suffix(".dex")?;
    let number = number.parse::<u32>().ok()?;
    (number >= 2).then_some(number)
}

struct ZipMember {
    name: String,
    data: Vec<u8>,
}

fn reserve_member(retained: &mut usize, count: usize, max_members: usize, name: &str, uncompressed: usize, compressed: usize) -> Result<(), String> {
    if count >= max_members {
        return Err(format!("APK selected-member count exceeds {max_members}"));
    }
    if uncompressed > MAX_MEMBER || compressed > MAX_MEMBER {
        return Err(format!("ZIP member {name} exceeds 64 MiB"));
    }
    let next = retained.saturating_add(uncompressed);
    let heap = package_heap_limit_bytes();
    if next > heap {
        return Err(format!("APK selected members exceed the {} MiB package heap limit", heap / (1024 * 1024)));
    }
    if next > MAX_RETAINED {
        return Err(format!("APK selected members exceed the {} MiB retained budget", MAX_RETAINED / (1024 * 1024)));
    }
    *retained = next;
    Ok(())
}

fn unzip(bytes: &[u8]) -> Result<Vec<ZipMember>, String> {
    unzip_matching(bytes, MAX_PACKAGE_MEMBERS, &wanted)
}

fn zip_member_count(bytes: &[u8]) -> Result<usize, String> {
    let eocd = find_eocd(bytes)?;
    Ok(u16_zip(bytes, add(eocd, 10)?)? as usize)
}

fn unzip_matching(bytes: &[u8], max_members: usize, want: &dyn Fn(&str) -> bool) -> Result<Vec<ZipMember>, String> {
    if bytes.len() < 22 || &bytes[0..2] != b"PK" {
        return Err("APK is not a ZIP archive".into());
    }
    obey_deadline()?;
    let eocd = find_eocd(bytes)?;
    let disk = u16_zip(bytes, add(eocd, 4)?)?;
    let cd_disk = u16_zip(bytes, add(eocd, 6)?)?;
    let entries_here = u16_zip(bytes, add(eocd, 8)?)?;
    let entries = u16_zip(bytes, add(eocd, 10)?)? as usize;
    let directory_size = u32_zip(bytes, add(eocd, 12)?)?;
    let directory_at_raw = u32_zip(bytes, add(eocd, 16)?)?;
    let zip64_locator = eocd >= 20 && bytes.get(eocd - 20..eocd - 16) == Some(b"PK\x06\x07");
    if disk != 0 || cd_disk != 0 || directory_size == u32::MAX || directory_at_raw == u32::MAX || zip64_locator {
        return Err("ZIP64 APK archives are not decoded".into());
    }
    if entries_here != entries as u16 {
        return Err("ZIP central directory entry counts disagree".into());
    }
    let directory_at = directory_at_raw as usize;
    let directory_size = directory_size as usize;
    let directory_end = directory_at.checked_add(directory_size).ok_or("ZIP central directory overflows")?;
    if directory_end > bytes.len() || directory_at >= eocd || directory_end > eocd {
        return Err("ZIP central directory is outside the file".into());
    }
    let mut at = directory_at;
    let mut members = Vec::new();
    let mut retained = 0usize;
    for _ in 0..entries {
        obey_deadline()?;
        let header_end = add(at, 46)?;
        let sig = bytes.get(at..add(at, 4)?).ok_or("ZIP central directory entry is truncated or has a bad signature")?;
        if header_end > directory_end || sig != b"PK\x01\x02" {
            return Err("ZIP central directory entry is truncated or has a bad signature".into());
        }
        let flags = u16_zip(bytes, add(at, 8)?)?;
        let method = u16_zip(bytes, add(at, 10)?)?;
        let crc = u32_zip(bytes, add(at, 16)?)?;
        let compressed = u32_zip(bytes, add(at, 20)?)? as usize;
        let uncompressed = u32_zip(bytes, add(at, 24)?)? as usize;
        let name_len = u16_zip(bytes, add(at, 28)?)? as usize;
        let extra_len = u16_zip(bytes, add(at, 30)?)? as usize;
        let comment_len = u16_zip(bytes, add(at, 32)?)? as usize;
        let local_at = u32_zip(bytes, add(at, 42)?)? as usize;
        let name_end = add(header_end, name_len)?;
        let entry_end = add(add(name_end, extra_len)?, comment_len)?;
        if entry_end > directory_end {
            return Err("ZIP central directory entry exceeds the directory".into());
        }
        let name_bytes = bytes.get(header_end..name_end).ok_or("ZIP entry name is truncated")?;
        let name = String::from_utf8(name_bytes.to_vec()).map_err(|_| "ZIP entry name is not UTF-8".to_string())?;
        at = entry_end;
        if !want(&name) {
            continue;
        }
        if flags & 1 != 0 {
            return Err(format!("ZIP member {name} is encrypted"));
        }
        reserve_member(&mut retained, members.len(), max_members, &name, uncompressed, compressed)?;
        let data = read_local(bytes, local_at, &name, flags, method, crc, compressed, uncompressed)?;
        if crc32_checked(&data)? != crc {
            return Err(format!("ZIP member {name} CRC32 does not match the central directory"));
        }
        members.push(ZipMember { name, data });
    }
    if at != directory_end {
        return Err("ZIP central directory size does not match its entries".into());
    }
    Ok(members)
}

fn wanted(name: &str) -> bool {
    name == "AndroidManifest.xml" || name == "resources.arsc" || dex_rank(name).is_some()
}

fn read_local(bytes: &[u8], at: usize, name: &str, flags: u16, method: u16, crc: u32, compressed: usize, uncompressed: usize) -> Result<Vec<u8>, String> {
    obey_deadline()?;
    let header_end = at.checked_add(30).ok_or_else(|| format!("ZIP local header for {name} overflows"))?;
    if header_end > bytes.len() || bytes.get(at..at.checked_add(4).ok_or_else(|| format!("ZIP local header for {name} overflows"))?) != Some(b"PK\x03\x04") {
        return Err(format!("ZIP local header for {name} is missing"));
    }
    let local_flags = u16_zip(bytes, add(at, 6)?)?;
    let local_method = u16_zip(bytes, add(at, 8)?)?;
    let local_crc = u32_zip(bytes, add(at, 14)?)?;
    let local_compressed = u32_zip(bytes, add(at, 18)?)? as usize;
    let local_uncompressed = u32_zip(bytes, add(at, 22)?)? as usize;
    let name_len = u16_zip(bytes, add(at, 26)?)? as usize;
    let extra_len = u16_zip(bytes, add(at, 28)?)? as usize;
    let name_end = add(header_end, name_len)?;
    let local_name = bytes.get(header_end..name_end).ok_or_else(|| format!("ZIP local header for {name} is truncated"))?;
    let local_name = String::from_utf8(local_name.to_vec()).map_err(|_| format!("ZIP local header name for {name} is not UTF-8"))?;
    if local_name != name {
        return Err(format!("ZIP local header name for {name} does not match the central directory"));
    }
    if local_flags & 1 != 0 {
        return Err(format!("ZIP member {name} is encrypted"));
    }
    if local_method != method {
        return Err(format!("ZIP local header method for {name} does not match the central directory"));
    }
    if flags & 8 == 0 && local_flags & 8 == 0 && (local_crc != crc || local_compressed != compressed || local_uncompressed != uncompressed) {
        return Err(format!("ZIP local header sizes for {name} do not match the central directory"));
    }
    let data_at = add(name_end, extra_len)?;
    let data_end = data_at.checked_add(compressed).ok_or("ZIP data offset overflows")?;
    let payload = bytes.get(data_at..data_end).ok_or_else(|| format!("ZIP member {name} data is truncated"))?;
    match method {
        0 => {
            if compressed != uncompressed {
                return Err(format!("ZIP stored member {name} sizes disagree"));
            }
            Ok(payload.to_vec())
        }
        8 => inflate(payload, uncompressed).map_err(|error| format!("ZIP member {name}: {error}")),
        other => Err(format!("ZIP member {name} uses compression method {other}")),
    }
}

fn find_eocd(bytes: &[u8]) -> Result<usize, String> {
    if bytes.len() < 22 {
        return Err("ZIP end of central directory was not found".into());
    }
    let start = bytes.len().saturating_sub(22 + 65535);
    let mut at = bytes.len() - 22;
    loop {
        let sig_end = add(at, 4)?;
        if bytes.get(at..sig_end) == Some(b"PK\x05\x06") {
            let comment = u16_zip(bytes, add(at, 20)?)? as usize;
            if add(at, 22)?.checked_add(comment) == Some(bytes.len()) {
                return Ok(at);
            }
        }
        if at == start {
            break;
        }
        if (bytes.len() - at) % 4096 == 0 {
            obey_deadline()?;
        }
        at -= 1;
    }
    Err("ZIP end of central directory was not found".into())
}

fn is_zip_package(bytes: &[u8]) -> bool {
    bytes.len() >= 22 && bytes.starts_with(b"PK") && find_eocd(bytes).is_ok()
}

pub(crate) fn apktool_launcher() -> Option<String> {
    if let Ok(command) = std::env::var("REA_APKTOOL_COMMAND") {
        let command = command.trim();
        if !command.is_empty() {
            let path = Path::new(command);
            if path.is_absolute() && path.is_file() {
                return Some(command.to_string());
            }
            return None;
        }
    }
    #[cfg(windows)]
    {
        let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        let path = std::env::var("PATH").unwrap_or_default();
        for directory in path.split(';').filter(|entry| !entry.is_empty()) {
            let dir = Path::new(directory);
            if !dir.is_absolute() {
                continue;
            }
            for extension in pathext.split(';').filter(|part| !part.is_empty()) {
                let candidate = dir.join(format!("apktool{extension}"));
                if candidate.is_file() {
                    return Some(candidate.to_string_lossy().into_owned());
                }
            }
            let bare = dir.join("apktool");
            if bare.is_file() {
                return Some(bare.to_string_lossy().into_owned());
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let path = std::env::var("PATH").unwrap_or_default();
        for directory in std::env::split_paths(&path) {
            if !directory.is_absolute() {
                continue;
            }
            let candidate = directory.join("apktool");
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
        None
    }
}

fn add(at: usize, len: usize) -> Result<usize, String> {
    at.checked_add(len).ok_or_else(|| "offset overflows".into())
}

fn u16_zip(bytes: &[u8], at: usize) -> Result<u16, String> {
    let end = at.checked_add(2).ok_or("ZIP field is truncated")?;
    let raw = bytes.get(at..end).ok_or("ZIP field is truncated")?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn u32_zip(bytes: &[u8], at: usize) -> Result<u32, String> {
    let end = at.checked_add(4).ok_or("ZIP field is truncated")?;
    let raw = bytes.get(at..end).ok_or("ZIP field is truncated")?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn inflate(bytes: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    if expected > MAX_MEMBER || bytes.len() > MAX_MEMBER {
        return Err("compressed member exceeds 64 MiB".into());
    }
    let mut bits = Bits { bytes, at: 0 };
    let mut out = Vec::new();
    let mut lengths = [8usize; 288];
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    let fixed = (Codes::new(&lengths, false, false)?, Codes::new(&[5; 32], false, false)?);
    loop {
        obey_deadline()?;
        let final_block = bits.take(1)? != 0;
        match bits.take(2)? {
            0 => {
                bits.at = add(bits.at, 7)? & !7;
                let length = bits.take(16)?;
                if length ^ bits.take(16)? != 0xffff {
                    return Err("stored deflate length does not match its complement".into());
                }
                let produced = add(out.len(), length)?;
                if produced > expected {
                    return Err("deflate output exceeds the declared size".into());
                }
                let start = bits.at / 8;
                let data_end = add(start, length)?;
                let data = bytes.get(start..data_end).ok_or("stored deflate block is truncated")?;
                out.extend_from_slice(data);
                bits.at = add(bits.at, length.checked_mul(8).ok_or("stored deflate block overflows")?)?;
            }
            kind @ (1 | 2) => {
                let dynamic;
                let (literal, distance) = if kind == 1 {
                    (&fixed.0, &fixed.1)
                } else {
                    dynamic = tables(&mut bits)?;
                    (&dynamic.0, &dynamic.1)
                };
                let mut symbols_read = 0usize;
                loop {
                    if symbols_read % 1024 == 0 {
                        obey_deadline()?;
                    }
                    symbols_read += 1;
                    match literal.symbol(&mut bits)? {
                        symbol @ 0..=255 => {
                            if out.len() == expected {
                                return Err("deflate output exceeds the declared size".into());
                            }
                            out.push(symbol as u8);
                        }
                        256 => break,
                        symbol @ 257..=285 => {
                            const BASE: [usize; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
                            const EXTRA: [usize; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
                            let length = add(BASE[symbol - 257], bits.take(EXTRA[symbol - 257])?)?;
                            let symbol = distance.symbol(&mut bits)?;
                            if symbol > 29 {
                                return Err("deflate distance symbol is reserved".into());
                            }
                            let extra = if symbol < 4 { 0 } else { symbol / 2 - 1 };
                            let factor = 1usize.checked_shl(extra as u32).ok_or("deflate distance symbol is reserved")?;
                            let base = if symbol < 4 { symbol + 1 } else { (2 + symbol % 2).saturating_mul(factor).saturating_add(1) };
                            let offset = add(base, bits.take(extra)?)?;
                            let produced = add(out.len(), length)?;
                            if offset == 0 || offset > out.len() || produced > expected {
                                return Err("deflate back-reference is outside the output".into());
                            }
                            for _ in 0..length {
                                out.push(out[out.len() - offset]);
                            }
                        }
                        _ => return Err("deflate literal symbol is reserved".into()),
                    }
                }
            }
            _ => return Err("deflate block type is reserved".into()),
        }
        if final_block {
            break;
        }
    }
    let consumed = add(bits.at, 7)? / 8;
    if out.len() != expected || consumed != bytes.len() {
        return Err("deflate size or trailing bytes do not match the member".into());
    }
    Ok(out)
}

struct Bits<'a> { bytes: &'a [u8], at: usize }
impl Bits<'_> {
    fn take(&mut self, count: usize) -> Result<usize, String> {
        let bit_len = self.bytes.len().checked_mul(8).ok_or("deflate stream is truncated")?;
        let end = self.at.checked_add(count).ok_or("deflate stream is truncated")?;
        if count > 16 || end > bit_len {
            return Err("deflate stream is truncated".into());
        }
        let mut value = 0;
        for shift in 0..count {
            value |= usize::from((self.bytes[self.at / 8] >> (self.at % 8)) & 1) << shift;
            self.at += 1;
        }
        Ok(value)
    }
}

struct Codes { counts: [usize; 16], first: [usize; 16], offsets: [usize; 16], symbols: Vec<usize> }
impl Codes {
    fn new(lengths: &[usize], single: bool, empty: bool) -> Result<Self, String> {
        let mut counts = [0usize; 16];
        for &length in lengths {
            if length > 15 { return Err("deflate code length is invalid".into()); }
            if length != 0 { counts[length] += 1; }
        }
        let size = counts.iter().sum();
        let mut left = 1isize;
        for &count in &counts[1..] {
            left = (left << 1) - count as isize;
            if left < 0 { return Err("deflate codes are oversubscribed".into()); }
        }
        if left != 0 && !(single && size == 1 && counts[1] == 1) && !(empty && size == 0) {
            return Err("deflate codes are incomplete".into());
        }
        let mut first = [0usize; 16];
        let mut offsets = [0usize; 16];
        for length in 1..16 {
            let sum = first[length - 1].checked_add(counts[length - 1]).ok_or("deflate codes are oversubscribed")?;
            first[length] = sum.checked_shl(1).ok_or("deflate codes are oversubscribed")?;
            offsets[length] = offsets[length - 1].checked_add(counts[length - 1]).ok_or("deflate codes are oversubscribed")?;
        }
        let mut symbols = vec![0; size];
        let mut next = offsets;
        for (symbol, &length) in lengths.iter().enumerate() {
            if length != 0 {
                let slot = next[length];
                let Some(place) = symbols.get_mut(slot) else {
                    return Err("deflate code length is invalid".into());
                };
                *place = symbol;
                next[length] = slot.checked_add(1).ok_or("deflate code length is invalid")?;
            }
        }
        Ok(Self { counts, first, offsets, symbols })
    }
    fn symbol(&self, bits: &mut Bits<'_>) -> Result<usize, String> {
        let mut code = 0;
        for length in 1..16 {
            code = (code << 1) | bits.take(1)?;
            if code >= self.first[length] {
                let index = code - self.first[length];
                if index < self.counts[length] {
                    let at = self.offsets[length].checked_add(index).ok_or("deflate symbol is invalid")?;
                    return self.symbols.get(at).copied().ok_or_else(|| "deflate symbol is invalid".into());
                }
            }
        }
        Err("deflate symbol is invalid".into())
    }
}

fn tables(bits: &mut Bits<'_>) -> Result<(Codes, Codes), String> {
    let literals = add(bits.take(5)?, 257)?;
    let distances = add(bits.take(5)?, 1)?;
    if literals > 286 { return Err("deflate literal count is reserved".into()); }
    let count = add(bits.take(4)?, 4)?;
    let order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    if count > order.len() { return Err("deflate code length count is reserved".into()); }
    let mut lengths = [0usize; 19];
    for &symbol in &order[..count] { lengths[symbol] = bits.take(3)?; }
    let code = Codes::new(&lengths, false, false)?;
    let mut lengths = Vec::new();
    let alphabet = literals.checked_add(distances).ok_or("deflate length repeat overflows")?;
    while lengths.len() < alphabet {
        let symbol = code.symbol(bits)?;
        let (value, repeat) = match symbol {
            0..=15 => (symbol, 1),
            16 => (*lengths.last().ok_or("deflate repeat has no previous length")?, add(bits.take(2)?, 3)?),
            17 => (0, add(bits.take(3)?, 3)?),
            18 => (0, add(bits.take(7)?, 11)?),
            _ => return Err("deflate length symbol is invalid".into()),
        };
        let next_len = lengths.len().checked_add(repeat).ok_or("deflate length repeat overflows")?;
        if next_len > alphabet { return Err("deflate length repeat overflows".into()); }
        lengths.resize(next_len, value);
    }
    if lengths[256] == 0 { return Err("deflate codes omit the end symbol".into()); }
    Ok((Codes::new(&lengths[..literals], true, false)?, Codes::new(&lengths[literals..], true, true)?))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        crc = crc32_step(crc, byte);
    }
    !crc
}

fn crc32_checked(bytes: &[u8]) -> Result<u32, String> {
    let mut crc = 0xffff_ffffu32;
    for (index, &byte) in bytes.iter().enumerate() {
        if index % (64 * 1024) == 0 {
            obey_deadline()?;
        }
        crc = crc32_step(crc, byte);
    }
    Ok(!crc)
}

fn crc32_step(mut crc: u32, byte: u8) -> u32 {
    crc ^= u32::from(byte);
    for _ in 0..8 {
        let mask = (crc & 1).wrapping_neg();
        crc = (crc >> 1) ^ (0xedb8_8320 & mask);
    }
    crc
}

fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_inner(data, false).expect("sha256")
}

fn sha256_checked(data: &[u8]) -> Result<[u8; 32], String> {
    sha256_inner(data, true)
}

fn sha256_inner(data: &[u8], check: bool) -> Result<[u8; 32], String> {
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
    let mut state: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut block = [0u8; 64];
    let mut filled = 0usize;
    let mut bits = 0u64;
    for (index, &byte) in data.iter().enumerate() {
        if check && index % 65536 == 0 {
            obey_deadline()?;
        }
        block[filled] = byte;
        filled += 1;
        bits = bits.wrapping_add(8);
        if filled == 64 {
            sha256_compress(&mut state, &block, &K);
            filled = 0;
        }
    }
    block[filled] = 0x80;
    filled += 1;
    if filled > 56 {
        while filled < 64 {
            block[filled] = 0;
            filled += 1;
        }
        sha256_compress(&mut state, &block, &K);
        block = [0u8; 64];
        filled = 0;
    }
    while filled < 56 {
        block[filled] = 0;
        filled += 1;
    }
    block[56..64].copy_from_slice(&bits.to_be_bytes());
    sha256_compress(&mut state, &block, &K);
    let mut out = [0u8; 32];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    Ok(out)
}

fn sha256_compress(state: &mut [u32; 8], chunk: &[u8; 64], k: &[u32; 64]) {
    let mut words = [0u32; 64];
    for (index, word) in chunk.chunks(4).take(16).enumerate() {
        words[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
    }
    for index in 16..64 {
        let s0 = words[index - 15].rotate_right(7) ^ words[index - 15].rotate_right(18) ^ (words[index - 15] >> 3);
        let s1 = words[index - 2].rotate_right(17) ^ words[index - 2].rotate_right(19) ^ (words[index - 2] >> 10);
        words[index] = words[index - 16].wrapping_add(s0).wrapping_add(words[index - 7]).wrapping_add(s1);
    }
    let mut work = *state;
    for index in 0..64 {
        let s1 = work[4].rotate_right(6) ^ work[4].rotate_right(11) ^ work[4].rotate_right(25);
        let ch = (work[4] & work[5]) ^ (!work[4] & work[6]);
        let t1 = work[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(k[index]).wrapping_add(words[index]);
        let s0 = work[0].rotate_right(2) ^ work[0].rotate_right(13) ^ work[0].rotate_right(22);
        let maj = (work[0] & work[1]) ^ (work[0] & work[2]) ^ (work[1] & work[2]);
        let t2 = s0.wrapping_add(maj);
        work[7] = work[6];
        work[6] = work[5];
        work[5] = work[4];
        work[4] = work[3].wrapping_add(t1);
        work[3] = work[2];
        work[2] = work[1];
        work[1] = work[0];
        work[0] = t1.wrapping_add(t2);
    }
    for index in 0..8 {
        state[index] = state[index].wrapping_add(work[index]);
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    out
}

fn engine(workers: usize) -> Json {
    obj(&[
        ("name", s(ENGINE_NAME)),
        ("version", s("1")),
        ("artifact_sha256", s(hex(&sha256(b"local-android-static\n1\n")))),
        ("source_revision", Json::Null),
        ("worker_count", n(workers.max(1))),
        ("heap_limit_mib", n(package_heap_limit_mib())),
    ])
}

fn apk_evidence_subject(loaded: &Loaded) -> Json {
    let name = Path::new(&loaded.path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(&loaded.path);
    obj(&[
        ("identity", obj(&[
            ("kind", s("file")),
            ("sha256", s(&loaded.sha256)),
            ("format", s("apk")),
            ("architecture", Json::Null),
            ("selection", Json::Null),
        ])),
        ("name", s(name)),
        ("local_path", s(&loaded.path)),
    ])
}

fn apk_analysis_evidence(
    operation: &str,
    args: &Json,
    loaded: &Loaded,
    result: Json,
    confidence: &str,
) -> Result<Json, String> {
    apk_analysis_evidence_with_links(operation, args, loaded, result, confidence, Vec::new())
}

fn apk_analysis_evidence_with_links(
    operation: &str,
    args: &Json,
    loaded: &Loaded,
    result: Json,
    confidence: &str,
    evidence_links: Vec<String>,
) -> Result<Json, String> {
    let provider = obj(&[
        ("id", s(ENGINE_NAME)),
        ("name", s("REA local Android static analyzer")),
        ("version", s("1")),
    ]);
    crate::evidence_bundle::create_evidence_record_with_links(
        apk_evidence_subject(loaded),
        provider,
        "rea.analysis",
        operation,
        args.clone(),
        result.clone(),
        result,
        confidence,
        "shipped-artifact",
        Json::Null,
        loaded.notes.clone(),
        evidence_links,
    )
}

fn apk_view_evidence(
    loaded: &Loaded,
    parent_evidence_id: &str,
    view: &Json,
    result: Json,
) -> Result<Json, String> {
    let parameters = obj(&[
        ("parent_evidence_id", s(parent_evidence_id)),
        ("view", view.clone()),
    ]);
    let provider = obj(&[
        ("id", s("rea-analysis-view")),
        ("name", s("REA analysis view projection")),
        ("version", s("1")),
    ]);
    crate::evidence_bundle::create_evidence_record_with_links(
        apk_evidence_subject(loaded),
        provider,
        "rea.analysis-view",
        "inspect_analysis_view",
        parameters,
        obj(&[]),
        result,
        "derived",
        "shipped-artifact",
        Json::Null,
        loaded.notes.clone(),
        vec![parent_evidence_id.to_owned()],
    )
}

fn evidence_id(record: &Json) -> Result<String, String> {
    Ok(record.get("evidence_id")?.text()?.to_owned())
}

fn envelope(operation: &str, loaded: &Loaded, result: Json) -> Json {
    obj(&[
        ("operation", s(operation)),
        ("subject", obj(&[
            ("path", s(&loaded.path)),
            ("sha256", s(&loaded.sha256)),
            ("format", s("apk")),
        ])),
        ("limitations", Json::Arr(loaded.notes.iter().cloned().map(s).collect())),
        ("normalized_result", result),
    ])
}

fn summary_envelope(operation: &str, loaded: &Loaded, result: Json, evidence: &str) -> Result<Json, String> {
    let view = obj(&[
        ("kind", s("summary")),
        ("view", obj(&[("kind", s("summary"))])),
        ("parent_evidence_id", s(&evidence)),
        ("parent_operation", s(operation)),
        ("parent_digest", s(evidence.trim_start_matches("ev_"))),
        ("artifact", obj(&[("path", s(&loaded.path)), ("sha256", s(&loaded.sha256))])),
        ("summary", result),
        ("coverage", obj(&[
            ("status", s("complete-within-view")),
            ("examined", n(1)),
            ("total", n(1)),
            ("next_offset", Json::Null),
            ("exhausted", Json::Bool(true)),
        ])),
        ("limitations", Json::Arr(loaded.notes.iter().cloned().map(s).collect())),
        ("unknowns", Json::Arr(vec![s("Static class and method analysis does not establish runtime behavior or APK authenticity.")])),
    ]);
    Ok(envelope(operation, loaded, view))
}

fn project_package_view(package: &Json, view: &Json, loaded: &Loaded, evidence: &str) -> Result<Json, String> {
    let map = view_map(view)?;
    let kind = required(map, "kind")?;
    if kind == "summary" && map.len() == 1 {
        let mut manifest = object(package.get("manifest").map_err(|_| "manifest missing")?)?.clone();
        let text = manifest.get("text").and_then(|value| value.text().ok()).unwrap_or("").to_string();
        manifest.remove("text");
        manifest.insert("text_code_units".into(), n(utf16_len(&text)));
        manifest.insert("text_included".into(), Json::Bool(false));
        let mut summary = object(package)?.clone();
        summary.insert("manifest".into(), Json::Obj(manifest.into()));
        return Ok(view_shell(loaded, evidence, "summary", view, vec![
            ("summary", Json::Obj(summary.into())),
            ("coverage", complete_coverage(1)),
        ]));
    }
    if kind != "android" {
        return Err("Android package views use kind summary or android.".into());
    }
    let facet = required(map, "facet")?;
    let components = package.get("components").map_err(|_| "components missing".to_string())?;
    let rows = components.get("items")?.array()?;
    match facet {
        "manifest" => {
            let offset = match map.get("offset") {
                Some(value) => bounded_usize(value, "offset")?,
                None => 0,
            };
            let limit = bounded_usize(required_json(map, "limit")?, "limit")?;
            if limit == 0 { return Err("manifest view limit must be positive".into()); }
            let text = package.get("manifest")?.get("text")?.text()?;
            let page = utf16_page(text, offset, limit)?;
            let examined = utf16_len(&page);
            let status = package.get("manifest")?.get("status")?.text()?.to_string();
            Ok(view_shell(loaded, evidence, "android", view, vec![
                ("facet", s("manifest")),
                ("item", obj(&[
                    ("text", s(page)),
                    ("unit", s("utf16-code-units")),
                    ("source_status", s(status)),
                    ("reported_total_bytes", package.get("manifest")?.get("reported_total_bytes")?.clone()),
                ])),
                ("coverage", page_coverage(offset, examined, utf16_len(text))),
            ]))
        }
        "component-summary" => {
            let summary = component_summary(rows, map)?;
            Ok(view_shell(loaded, evidence, "android", view, vec![
                ("facet", s("component-summary")),
                ("source_status", components.get("status")?.clone()),
                ("source_components", n(rows.len())),
                ("summary", summary),
                ("coverage", complete_coverage(rows.len())),
            ]))
        }
        "components" => {
            let offset = match map.get("offset") {
                Some(value) => bounded_usize(value, "offset")?,
                None => 0,
            };
            let limit = match map.get("limit") {
                Some(value) => bounded_usize(value, "limit")?,
                None => 64,
            };
            if limit == 0 { return Err("component view limit must be positive".into()); }
            let fields = string_list(map.get("fields"))?;
            let selected = filtered_rows(rows, map)?;
            let mut items = Vec::new();
            for row in selected.iter().skip(offset).take(limit) {
                let source_index = json_usize(row.get("declaration_index")?, "declaration_index")?;
                items.push(project_row(row, source_index, fields.as_deref())?);
            }
            let examined = items.len();
            Ok(view_shell(loaded, evidence, "android", view, vec![
                ("facet", s("components")),
                ("source_status", components.get("status")?.clone()),
                ("source_components", n(rows.len())),
                ("items", Json::Arr(items)),
                ("byte_limited", Json::Bool(false)),
                ("coverage", page_coverage(offset, examined, selected.len())),
            ]))
        }
        other => Err(format!("Unknown Android package view facet {other}")),
    }
}

fn view_shell(loaded: &Loaded, evidence: &str, kind: &str, view: &Json, mut extra: Vec<(&str, Json)>) -> Json {
    let mut fields = vec![
        ("kind", s(kind)),
        ("view", view.clone()),
        ("parent_evidence_id", s(evidence)),
        ("parent_operation", s("inspect_android_package")),
        ("parent_digest", s(evidence.trim_start_matches("ev_"))),
        ("artifact", obj(&[("path", s(&loaded.path)), ("sha256", s(&loaded.sha256))])),
        ("limitations", Json::Arr(loaded.notes.iter().cloned().map(s).collect())),
        ("unknowns", Json::Arr(vec![s("APK signatures were not verified; package declarations do not establish authenticity or runtime behavior.")])),
    ];
    fields.append(&mut extra);
    obj(&fields)
}

fn complete_coverage(returned: usize) -> Json {
    obj(&[
        ("status", s("complete-within-view")),
        ("examined", n(returned)),
        ("total", n(returned)),
        ("next_offset", Json::Null),
        ("exhausted", Json::Bool(true)),
    ])
}

fn page_coverage(offset: usize, examined: usize, total: usize) -> Json {
    let remaining = total.saturating_sub(offset);
    let exhausted = offset >= total || examined >= remaining;
    let next = if exhausted { None } else { offset.checked_add(examined) };
    obj(&[
        ("status", s(if examined == 0 { "empty" } else { "page" })),
        ("examined", n(examined)),
        ("total", n(total)),
        ("next_offset", next.map(n).unwrap_or(Json::Null)),
        ("exhausted", Json::Bool(exhausted)),
    ])
}

fn component_summary(rows: &[Json], map: &BTreeMap<String, Json>) -> Result<Json, String> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::from([
        ("activity".into(), 0),
        ("activity-alias".into(), 0),
        ("service".into(), 0),
        ("receiver".into(), 0),
        ("provider".into(), 0),
    ]);
    let mut exported = [0usize; 3];
    let mut defaults = [0usize; 3];
    let mut coverage = [0usize; 2];
    let mut matching = 0usize;
    for row in filtered_rows(rows, map)? {
        matching += 1;
        let kind = row.get("kind")?.text()?;
        *counts.get_mut(kind).ok_or_else(|| format!("component kind {kind} is unknown"))? += 1;
        bump_bool(&mut exported, row.get("exported")?)?;
        bump_bool(&mut defaults, row.get("exported_default")?)?;
        match row.get("declaration_coverage")?.text()? {
            "complete" => coverage[0] += 1,
            "partial" => coverage[1] += 1,
            other => return Err(format!("declaration coverage {other} is unknown")),
        }
    }
    Ok(obj(&[
        ("matching_components", n(matching)),
        ("by_kind", obj(&[
            ("activity", n(counts["activity"])),
            ("activity-alias", n(counts["activity-alias"])),
            ("service", n(counts["service"])),
            ("receiver", n(counts["receiver"])),
            ("provider", n(counts["provider"])),
        ])),
        ("exported_declarations", bool_counts(exported)),
        ("exported_defaults", bool_counts(defaults)),
        ("declaration_coverage", obj(&[("complete", n(coverage[0])), ("partial", n(coverage[1]))])),
    ]))
}

fn bump_bool(counts: &mut [usize; 3], value: &Json) -> Result<(), String> {
    match value {
        Json::Bool(true) => counts[0] += 1,
        Json::Bool(false) => counts[1] += 1,
        Json::Null => counts[2] += 1,
        _ => return Err("component boolean field is not a boolean or null".into()),
    }
    Ok(())
}

fn bool_counts(counts: [usize; 3]) -> Json {
    obj(&[("true", n(counts[0])), ("false", n(counts[1])), ("unknown", n(counts[2]))])
}

fn filtered_rows<'a>(rows: &'a [Json], map: &BTreeMap<String, Json>) -> Result<Vec<&'a Json>, String> {
    let kinds = string_list(map.get("kinds"))?;
    let names = string_list(map.get("names"))?;
    let actions = string_list(map.get("actions"))?;
    let exported = map.get("exported");
    let mut selected = Vec::new();
    for row in rows {
        if let Some(kinds) = &kinds {
            if !kinds.iter().any(|kind| row.get("kind").and_then(|value| value.text()).ok() == Some(kind.as_str())) {
                continue;
            }
        }
        if let Some(names) = &names {
            let name = row.get("name")?.text()?;
            let declared = row.get("declared_name")?.text()?;
            if !names.iter().any(|item| item == name || item == declared) {
                continue;
            }
        }
        if let Some(actions) = &actions {
            let values = row.get("actions")?.array()?;
            if !values.iter().any(|value| value.text().ok().is_some_and(|text| actions.iter().any(|action| action == text))) {
                continue;
            }
        }
        if let Some(flag) = exported {
            let matches = match flag {
                Json::Null => row.get("exported")? == &Json::Null,
                Json::Bool(expected) => row.get("exported")? == &Json::Bool(*expected),
                _ => return Err("exported filter must be a boolean or null".into()),
            };
            if !matches { continue; }
        }
        selected.push(row);
    }
    Ok(selected)
}

fn project_row(row: &Json, source_index: usize, fields: Option<&[String]>) -> Result<Json, String> {
    let mut out = BTreeMap::new();
    out.insert("source_index".into(), n(source_index));
    let object = object(row)?;
    for (key, value) in object {
        if fields.is_none_or(|fields| fields.iter().any(|field| field == key)) {
            out.insert(key.clone(), value.clone());
        }
    }
    out.insert("declaration_coverage".into(), row.get("declaration_coverage")?.clone());
    Ok(Json::Obj(out.into()))
}

fn static_json(value: &StaticValue) -> Json {
    match value {
        StaticValue::Boolean(value) => obj(&[("type", s("boolean")), ("value", Json::Bool(*value))]),
        StaticValue::Byte(value) => obj(&[("type", s("byte")), ("value", n(*value))]),
        StaticValue::Short(value) => obj(&[("type", s("short")), ("value", n(*value))]),
        StaticValue::Char(value) => obj(&[("type", s("char")), ("value", n(*value))]),
        StaticValue::Int(value) => obj(&[("type", s("int")), ("value", n(*value))]),
        StaticValue::Long(value) => obj(&[("type", s("long")), ("value", s(value.to_string()))]),
        StaticValue::Float(value) => obj(&[("type", s("float")), ("value", s(value))]),
        StaticValue::Double(value) => obj(&[("type", s("double")), ("value", s(value))]),
        StaticValue::String(value) => obj(&[("type", s("string")), ("value", s(value))]),
    }
}

struct Mapping {
    path: String,
    sha256: String,
    bytes: usize,
    reported: BTreeMap<String, Option<String>>,
    classes: usize,
    fields: usize,
    methods: usize,
    malformed: Vec<(usize, &'static str)>,
    malformed_omitted: usize,
    records_omitted: usize,
    truncated: bool,
    class_names: BTreeMap<String, Vec<String>>,
    field_names: BTreeMap<(String, String), Vec<(String, String, String)>>,
    method_names: BTreeMap<(String, String), Vec<(String, String, String, Vec<String>)>>,
}

fn read_mapping(path: Option<&str>) -> Result<Option<Mapping>, String> {
    let Some(path) = path else { return Ok(None) };
    if path.is_empty() || path.contains('\0') {
        return Err("mapping_path is empty".into());
    }
    let mut file = File::open(path).map_err(|error| format!("Failed to open mapping file: {error}"))?;
    let length = file.metadata().map_err(|error| format!("Failed to read mapping file: {error}"))?.len();
    if length > 64 * 1024 * 1024 {
        return Err("mapping file exceeds 64 MiB".into());
    }
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        obey_deadline()?;
        let read = file.read(&mut buffer).map_err(|error| format!("Failed to read mapping file: {error}"))?;
        if read == 0 {
            break;
        }
        if bytes.len().saturating_add(read) > 64 * 1024 * 1024 {
            return Err("mapping file exceeds 64 MiB".into());
        }
        bytes.extend_from_slice(&buffer[..read]);
    }
    let text = String::from_utf8(bytes.clone()).map_err(|_| "mapping file is not UTF-8".to_string())?;
    let mut mapping = Mapping {
        path: path.to_string(),
        sha256: hex(&sha256_checked(&bytes)?),
        bytes: bytes.len(),
        reported: BTreeMap::from([
            ("compiler".into(), None),
            ("compiler_version".into(), None),
            ("min_api".into(), None),
            ("map_version".into(), None),
            ("pg_map_id".into(), None),
            ("pg_map_hash".into(), None),
        ]),
        classes: 0,
        fields: 0,
        methods: 0,
        malformed: Vec::new(),
        malformed_omitted: 0,
        records_omitted: 0,
        truncated: false,
        class_names: BTreeMap::new(),
        field_names: BTreeMap::new(),
        method_names: BTreeMap::new(),
    };
    let mut current: Option<String> = None;
    for (number, line) in text.lines().enumerate() {
        if number % 256 == 0 {
            obey_deadline()?;
        }
        let line_number = number + 1;
        if mapping.truncated || mapping_record_count(&mapping) >= MAX_MAPPING_RECORDS {
            mapping.truncated = true;
            let row = !line.trim().is_empty() && !line.trim_start().starts_with('#');
            if row {
                mapping.records_omitted = mapping.records_omitted.saturating_add(1);
            }
            continue;
        }
        if line.trim().is_empty() { continue; }
        if let Some(rest) = line.strip_prefix('#') {
            let rest = rest.trim();
            if let Some(value) = rest.split("\"version\":\"").nth(1).and_then(|text| text.split('"').next()) {
                mapping.reported.insert("map_version".into(), Some(value.to_string()));
            }
            if let Some((key, value)) = rest.split_once(':') {
                let key = match key.trim() {
                    "compiler" => "compiler",
                    "compiler_version" => "compiler_version",
                    "min_api" => "min_api",
                    "pg_map_id" => "pg_map_id",
                    "pg_map_hash" => "pg_map_hash",
                    _ => "",
                };
                if !key.is_empty() {
                    mapping.reported.insert(key.into(), Some(value.trim().to_string()));
                }
            }
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            let Some((from, to)) = line.trim().strip_suffix(':').and_then(|text| text.split_once(" -> ")) else {
                note_malformed(&mut mapping, line_number, "class-line");
                current = None;
                continue;
            };
            current = Some(to.trim().to_string());
            mapping.class_names.entry(to.trim().to_string()).or_default().push(from.trim().to_string());
            mapping.classes += 1;
            continue;
        }
        let Some(owner) = current.clone() else {
            note_malformed(&mut mapping, line_number, "member-without-class");
            continue;
        };
        let Some((original, obfuscated)) = line.trim().split_once(" -> ") else {
            note_malformed(&mut mapping, line_number, "member-line");
            continue;
        };
        let mut original = original.trim().to_string();
        while let Some(rest) = strip_line_prefix(&original) { original = rest; }
        if let Some((head, args)) = original.rsplit_once('(') {
            let Some(args) = args.strip_suffix(')') else {
                note_malformed(&mut mapping, line_number, "member-line");
                continue;
            };
            let Some(split) = head.rfind(char::is_whitespace) else {
                note_malformed(&mut mapping, line_number, "member-line");
                continue;
            };
            let return_type = head[..split].trim().to_string();
            let name = head[split..].trim().to_string();
            let params = if args.trim().is_empty() { Vec::new() } else { args.split(',').map(|part| part.trim().to_string()).collect() };
            let original_class = current_original(&mapping, &owner);
            mapping.method_names.entry((owner, obfuscated.trim().to_string())).or_default().push((return_type, name, original_class, params));
            mapping.methods += 1;
        } else {
            let Some(split) = original.rfind(char::is_whitespace) else {
                note_malformed(&mut mapping, line_number, "member-line");
                continue;
            };
            let type_name = original[..split].trim().to_string();
            let name = original[split..].trim().to_string();
            let original_class = current_original(&mapping, &owner);
            mapping.field_names.entry((owner, obfuscated.trim().to_string())).or_default().push((original_class, name, type_name));
            mapping.fields += 1;
        }
    }
    Ok(Some(mapping))
}

fn mapping_record_count(mapping: &Mapping) -> usize {
    mapping.classes.saturating_add(mapping.fields).saturating_add(mapping.methods).saturating_add(mapping.malformed.len()).saturating_add(mapping.malformed_omitted)
}

fn note_malformed(mapping: &mut Mapping, line: usize, reason: &'static str) {
    if mapping.malformed.len() >= MAX_VIEW_LIST {
        mapping.malformed_omitted += 1;
    } else {
        mapping.malformed.push((line, reason));
    }
}

fn current_original(mapping: &Mapping, obfuscated: &str) -> String {
    mapping.class_names.get(obfuscated).and_then(|names| names.first()).cloned().unwrap_or_else(|| obfuscated.to_string())
}

fn strip_line_prefix(text: &str) -> Option<String> {
    let (start, rest) = text.split_once(':')?;
    if !start.chars().all(|ch| ch.is_ascii_digit()) || start.is_empty() { return None; }
    let (end, rest) = rest.split_once(':')?;
    if !end.chars().all(|ch| ch.is_ascii_digit()) || end.is_empty() { return None; }
    Some(rest.trim_start().to_string())
}

fn mapping_notes() -> [String; 4] {
    [
        "Mapped names come from the caller-selected mapping file, not from the APK.".into(),
        "The mapping file was not checked against this APK build.".into(),
        "unmapped means no mapping record matched the observed name.".into(),
        "No original source files or line numbers are recovered from the mapping.".into(),
    ]
}

impl Mapping {
    fn report(&self, symbols: Vec<Json>) -> Json {
        let mut mapped = 0usize;
        let mut ambiguous = 0usize;
        let mut unmapped = 0usize;
        for symbol in &symbols {
            match symbol.get("resolution").ok().and_then(|value| value.get("status").ok()).and_then(|value| value.text().ok()) {
                Some("mapped") => mapped += 1,
                Some("ambiguous") => ambiguous += 1,
                _ => unmapped += 1,
            }
        }
        let mut coverage = vec![
            ("symbols", n(mapped.saturating_add(ambiguous).saturating_add(unmapped))),
            ("mapped", n(mapped)),
            ("ambiguous", n(ambiguous)),
            ("unmapped", n(unmapped)),
        ];
        if self.truncated || self.malformed_omitted > 0 {
            coverage.push(("status", s("partial")));
            coverage.push(("reason", s("Mapping records exceeded the retained budget.")));
        }
        obj(&[
            ("association", s("caller-selected")),
            ("file", obj(&[("path", s(&self.path)), ("sha256", s(&self.sha256)), ("bytes", n(self.bytes))])),
            ("reported", Json::Obj(self.reported.iter().map(|(key, value)| (key.clone(), value.clone().map(s).unwrap_or(Json::Null))).collect())),
            ("records", obj(&[
                ("classes", n(self.classes)),
                ("fields", n(self.fields)),
                ("methods", n(self.methods)),
                ("malformed", n(self.malformed.len().saturating_add(self.malformed_omitted))),
                ("omitted", n(self.records_omitted)),
            ])),
            ("malformed", Json::Arr(self.malformed.iter().map(|(line, reason)| obj(&[("line", n(*line)), ("reason", s(*reason))])).collect())),
            ("symbols", Json::Arr(symbols)),
            ("coverage", obj(&coverage)),
        ])
    }

    fn project_class(&self, _image: &Image, class: &Class, inners: &[String]) -> Json {
        let mut symbols = vec![self.class_symbol(&class.dotted)];
        symbols.extend(inners.iter().map(|name| self.class_symbol(name)));
        for method in &class.methods {
            let overload = class.methods.iter().filter(|item| item.name == method.name).position(|item| std::ptr::eq(item, method)).unwrap_or(0);
            symbols.push(self.method_symbol(&class.dotted, method, overload));
        }
        for field in &class.fields {
            symbols.push(self.field_symbol(&class.dotted, &field.name, &field.type_desc, &field.java_type));
        }
        self.report(symbols)
    }

    fn project_method(&self, class: &Class, method: &Method, overload: usize) -> Json {
        self.report(vec![self.class_symbol(&class.dotted), self.method_symbol(&class.dotted, method, overload)])
    }

    fn class_symbol(&self, name: &str) -> Json {
        let matches = self.class_names.get(name).cloned().unwrap_or_default();
        obj(&[
            ("kind", s("class")),
            ("name", s(name)),
            ("raw_name", s(name)),
            ("resolution", class_resolution(&matches)),
        ])
    }

    fn field_symbol(&self, class_name: &str, name: &str, dex_type: &str, java_type: &str) -> Json {
        let matches = self.field_names.get(&(class_name.to_string(), name.to_string())).cloned().unwrap_or_default();
        let typed = matches.iter().filter(|(_, _, type_name)| type_name == java_type).cloned().collect::<Vec<_>>();
        let resolution = if typed.len() == 1 {
            let (class_name, name, type_name) = &typed[0];
            obj(&[("status", s("mapped")), ("mapped", obj(&[("class", s(class_name)), ("name", s(name)), ("type", s(type_name))])), ("verified_by", s("type"))])
        } else if matches.len() > 1 {
            obj(&[("status", s("ambiguous")), ("reason", s(if typed.is_empty() { "type-mismatch" } else { "multiple-records" })), ("candidate_count", n(matches.len())), ("candidates", field_candidates(&matches))])
        } else {
            obj(&[("status", s("unmapped"))])
        };
        obj(&[
            ("kind", s("field")),
            ("class_raw_name", s(class_name)),
            ("name", s(name)),
            ("raw_name", s(name)),
            ("dex_type", s(dex_type)),
            ("resolution", resolution),
        ])
    }

    fn method_symbol(&self, class_name: &str, method: &Method, overload: usize) -> Json {
        let params = java_params(&method.descriptor);
        let return_type = dex_model::java_type(method.descriptor.rsplit_once(')').map(|(_, ret)| ret).unwrap_or("V"));
        let matches = self.method_names.get(&(class_name.to_string(), method.name.clone())).cloned().unwrap_or_default();
        let typed = matches.iter().filter(|(ret, _, _, args)| ret == &return_type && args == &params).cloned().collect::<Vec<_>>();
        let resolution = if typed.len() == 1 {
            let (return_type, name, class_name, params) = &typed[0];
            obj(&[
                ("status", s("mapped")),
                ("mapped", obj(&[
                    ("class", s(class_name)),
                    ("name", s(name)),
                    ("return_type", s(return_type)),
                    ("parameter_types", Json::Arr(params.iter().cloned().map(s).collect())),
                ])),
                ("verified_by", s("descriptor")),
            ])
        } else if matches.len() > 1 {
            obj(&[
                ("status", s("ambiguous")),
                ("reason", s(if typed.is_empty() { "descriptor-mismatch" } else { "multiple-records" })),
                ("candidate_count", n(matches.len())),
                ("candidates", Json::Arr(matches.iter().take(8).map(|(return_type, name, class_name, params)| obj(&[
                    ("class", s(class_name)),
                    ("name", s(name)),
                    ("return_type", s(return_type)),
                    ("parameter_types", Json::Arr(params.iter().cloned().map(s).collect())),
                ])).collect())),
            ])
        } else {
            obj(&[("status", s("unmapped"))])
        };
        obj(&[
            ("kind", s("method")),
            ("class_raw_name", s(class_name)),
            ("name", s(&method.name)),
            ("overload_index", n(overload)),
            ("raw_name", s(&method.name)),
            ("dex_descriptor", s(&method.descriptor)),
            ("resolution", resolution),
        ])
    }
}

fn class_resolution(matches: &[String]) -> Json {
    match matches {
        [] => obj(&[("status", s("unmapped"))]),
        [name] => obj(&[("status", s("mapped")), ("mapped", obj(&[("name", s(name))])), ("verified_by", s("class"))]),
        many => obj(&[
            ("status", s("ambiguous")),
            ("reason", s("multiple-records")),
            ("candidate_count", n(many.len())),
            ("candidates", Json::Arr(many.iter().take(8).map(|name| obj(&[("name", s(name))])).collect())),
        ]),
    }
}

fn field_candidates(matches: &[(String, String, String)]) -> Json {
    Json::Arr(matches.iter().take(8).map(|(class_name, name, type_name)| obj(&[
        ("class", s(class_name)),
        ("name", s(name)),
        ("type", s(type_name)),
    ])).collect())
}

fn java_params(descriptor: &str) -> Vec<String> {
    let Some(end) = descriptor.find(')') else { return Vec::new() };
    if end == 0 {
        return vec![String::new()];
    }
    let mut params = Vec::new();
    let mut rest = &descriptor[1..end];
    while !rest.is_empty() {
        let rank = rest.bytes().take_while(|byte| *byte == b'[').count();
        if rank >= rest.len() {
            params.push(String::new());
            return params;
        }
        let after = &rest[rank..];
        let size = if after.starts_with('L') {
            match after.find(';') {
                Some(index) => index + 1,
                None => {
                    params.push(String::new());
                    return params;
                }
            }
        } else {
            1
        };
        let Some(consumed) = rank.checked_add(size) else {
            params.push(String::new());
            return params;
        };
        if consumed == 0 || consumed > rest.len() {
            params.push(String::new());
            return params;
        }
        params.push(dex_model::java_type(&rest[..consumed]));
        rest = &rest[consumed..];
    }
    params
}

fn expect_keys<'a>(args: &'a Json, allowed: &[&str]) -> Result<&'a BTreeMap<String, Json>, String> {
    let map = object(args)?;
    for key in map.keys() {
        if key != "native_command_timeout_ms" && !allowed.iter().any(|name| name == key) {
            return Err(format!("unexpected field {key}"));
        }
    }
    Ok(map)
}

fn detail_of(map: &BTreeMap<String, Json>) -> Result<&str, String> {
    match map.get("detail") {
        None => Ok("complete"),
        Some(Json::Str(value)) if value == "complete" || value == "summary" => Ok(value),
        Some(_) => Err("detail must be complete or summary".into()),
    }
}

fn required<'a>(map: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a str, String> {
    map.get(key).ok_or_else(|| format!("Missing {key}"))?.text().map_err(|_| format!("{key} must be text"))
}

fn required_json<'a>(map: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a Json, String> {
    map.get(key).ok_or_else(|| format!("Missing {key}"))
}

fn optional<'a>(map: &'a BTreeMap<String, Json>, key: &str) -> Result<Option<&'a str>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(Json::Str(value)) => Ok(Some(value)),
        Some(_) => Err(format!("{key} must be text")),
    }
}

fn object(value: &Json) -> Result<&BTreeMap<String, Json>, String> {
    match value {
        Json::Obj(map) => Ok(map),
        _ => Err("expected an object".into()),
    }
}

fn view_map(view: &Json) -> Result<&BTreeMap<String, Json>, String> {
    let map = object(view)?;
    for key in map.keys() {
        if !matches!(key.as_str(), "kind" | "facet" | "offset" | "limit" | "fields" | "kinds" | "actions" | "names" | "exported") {
            return Err(format!("unexpected view field {key}"));
        }
    }
    Ok(map)
}

fn string_list(value: Option<&Json>) -> Result<Option<Vec<String>>, String> {
    let Some(value) = value else { return Ok(None) };
    let array = value.array().map_err(|_| "expected a string array".to_string())?;
    if array.len() > MAX_VIEW_LIST {
        return Err(format!("view list exceeds {MAX_VIEW_LIST} entries"));
    }
    let mut items = Vec::with_capacity(array.len());
    for item in array {
        items.push(item.text().map_err(|_| "expected a string array".to_string())?.to_string());
    }
    Ok(Some(items))
}

fn bounded_usize(value: &Json, key: &str) -> Result<usize, String> {
    let parsed = json_u64(value, key)?;
    if parsed > MAX_JSON_INT {
        return Err(format!("{key} exceeds the supported integer range"));
    }
    usize::try_from(parsed).map_err(|_| format!("{key} exceeds the supported integer range"))
}

fn json_usize(value: &Json, key: &str) -> Result<usize, String> {
    usize::try_from(json_u64(value, key)?)
        .map_err(|_| format!("{key} must be a non-negative integer"))
}

fn json_u64(value: &Json, key: &str) -> Result<u64, String> {
    let Json::Num(text) = value else { return Err(format!("{key} must be an integer")) };
    if text.starts_with('-') || text.contains(['.', 'e', 'E']) {
        return Err(format!("{key} must be a non-negative integer"));
    }
    text.parse().map_err(|_| format!("{key} must be a non-negative integer"))
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

fn utf16_page(text: &str, offset: usize, limit: usize) -> Result<String, String> {
    let units = text.encode_utf16().collect::<Vec<_>>();
    if offset >= units.len() {
        return Ok(String::new());
    }
    if offset > 0 && (0xdc00..=0xdfff).contains(&units[offset]) && (0xd800..=0xdbff).contains(&units[offset - 1]) {
        return Err("Manifest offset splits a UTF-16 surrogate pair.".into());
    }
    let mut end = offset.checked_add(limit).ok_or("manifest view range overflows")?;
    if end > units.len() {
        end = units.len();
    }
    if end > offset && end < units.len() && (0xd800..=0xdbff).contains(&units[end - 1]) && (0xdc00..=0xdfff).contains(&units[end]) {
        end -= 1;
    }
    if end == offset && offset < units.len() {
        return Err("Increase manifest limit to include the next complete Unicode character.".into());
    }
    Ok(String::from_utf16_lossy(&units[offset..end]))
}

fn canonical(value: &Json) -> String {
    match value {
        Json::Null => "null".into(),
        Json::Bool(value) => value.to_string(),
        Json::Num(value) => value.clone(),
        Json::Str(value) => quote(value),
        Json::Arr(values) => format!("[{}]", values.iter().map(canonical).collect::<Vec<_>>().join(",")),
        Json::Obj(map) => format!("{{{}}}", map.iter().map(|(key, value)| format!("{}:{}", quote(key), canonical(value))).collect::<Vec<_>>().join(",")),
    }
}

fn quote(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

include!("android_surface.rs");

fn s(value: impl AsRef<str>) -> Json { Json::Str(value.as_ref().to_string()) }
fn n(value: impl ToString) -> Json { Json::Num(value.to_string()) }
fn obj(fields: &[(&str, Json)]) -> Json {
    Json::Obj(fields.iter().map(|(key, value)| ((*key).to_string(), value.clone())).collect())
}

