//! Objective-C class, protocol, and category metadata from a name list or a Mach-O image.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use crate::demangle::{
    allow_keys, expect_object, named_rows, opt_array, opt_bool, opt_str, opt_u64, NamedAddress,
};
use crate::swift_meta;
use crate::Json;

pub const TOOLS: &[&str] = &[
    "get_objc_classes",
    "get_objc_protocols",
    "inspect_native_dispatch_metadata",
];

const DEFAULT_RECORDS: u64 = 5_000;
const MAX_RECORDS: u64 = 20_000;
const DEFAULT_INPUT: u64 = 64 * 1024 * 1024;
const MAX_INPUT: u64 = 1024 * 1024 * 1024;
const MAX_SAFE: u64 = (1_u64 << 53) - 1;
const SYMBOL_BYTE_BUDGET: usize = 1024 * 1024;
const PARALLEL_SYMBOLS: usize = 128;

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "get_objc_classes" => get_objc_classes(args),
        "get_objc_protocols" => get_objc_protocols(args),
        "inspect_native_dispatch_metadata" => inspect_dispatch(args),
        other => Err(format!("Unknown tool {other}")),
    }
}

fn get_objc_classes(args: &Json) -> Result<Json, String> {
    let map = expect_object(args)?;
    allow_keys(
        map,
        &[
            "pattern",
            "names",
            "path",
            "bindings",
            "objc_class_import_addresses",
            "objc_class_import_addresses_complete",
            "max_input_bytes",
            "max_records",
            "architecture",
            "document",
        ],
    )?;
    let pattern = opt_str(map, "pattern")?.unwrap_or("");
    if let Some(rows) = opt_array(map, "names")? {
        let max_records = opt_u64(map, "max_records", 1, MAX_RECORDS)?.unwrap_or(DEFAULT_RECORDS) as usize;
        let (names, truncated) = bounded_names(rows, max_records)?;
        let candidates = select_class_candidates(&names, pattern);
        let parsed = match map.get("bindings") {
            Some(value) => Some(parse_bindings(value, max_records)?),
            None => None,
        };
        let coverage = if truncated {
            ("partial", Some("The name inventory exceeded the record cap."))
        } else if candidates.is_empty() {
            ("not_applicable", None)
        } else if parsed.is_none() {
            ("unknown", Some("Objective-C class import bindings were not supplied."))
        } else {
            let parsed = parsed.as_ref().expect("bindings");
            let covered = !parsed.truncated
                && candidates.iter().all(|row| parsed.rows.iter().any(|binding| binding.requested_address == row.address));
            let reason = if parsed.truncated {
                "Caller-supplied bindings exceeded the record or byte cap and were not verified against a selected image."
            } else if !covered {
                "Caller-supplied bindings do not cover every class label and were not verified against a selected image."
            } else {
                "Caller-supplied bindings were not verified against selected-image bind or chained-fixup evidence."
            };
            ("partial", Some(reason))
        };
        let bindings = parsed.map(|item| item.rows).unwrap_or_default();
        return Ok(project_classes(&candidates, &bindings, coverage.0, coverage.1));
    }
    if let Some(path) = supplied_path(map)? {
        let max_input = opt_u64(map, "max_input_bytes", 1, MAX_INPUT)?.unwrap_or(DEFAULT_INPUT);
        let max_records = opt_u64(map, "max_records", 1, MAX_RECORDS)?.unwrap_or(DEFAULT_RECORDS) as usize;
        let bytes = read_bounded(path, max_input)?;
        let image = load_image_limited(&bytes, opt_str(map, "architecture")?, max_records)?;
        let scan = classes_from_image(&bytes, &image, max_records);
        let mut classes = scan.rows;
        classes.retain(|row| pattern.is_empty() || row.name.contains(pattern));
        let addresses = opt_array(map, "objc_class_import_addresses")?;
        let status = if scan.unreadable || scan.truncated {
            "partial"
        } else if classes.is_empty() {
            "not_applicable"
        } else if addresses.is_none() {
            "not_requested"
        } else {
            "unsupported"
        };
        let reason = if scan.unreadable {
            Some("One or more class-list entries were not readable.")
        } else if scan.truncated {
            Some("The class list exceeded the record cap.")
        } else {
            match status {
                "not_applicable" => None,
                "not_requested" => Some("No class-import addresses were requested."),
                _ => Some("Bind and chained-fixup opcodes were not decoded for these pointer slots."),
            }
        };
        return Ok(project_classes(&classes, &[], status, reason));
    }
    Ok(project_classes(
        &[],
        &[],
        "not_applicable",
        Some("No name inventory or image was supplied with this request."),
    ))
}

fn get_objc_protocols(args: &Json) -> Result<Json, String> {
    let map = expect_object(args)?;
    allow_keys(
        map,
        &["names", "path", "document", "max_input_bytes", "max_records", "architecture"],
    )?;
    let max_records = opt_u64(map, "max_records", 1, MAX_RECORDS)?.unwrap_or(DEFAULT_RECORDS) as usize;
    let (rows, inspected, fault) = if let Some(items) = opt_array(map, "names")? {
        let (names, truncated) = bounded_names(items, max_records)?;
        (names, true, truncated)
    } else if let Some(path) = supplied_path(map)? {
        let max_input = opt_u64(map, "max_input_bytes", 1, MAX_INPUT)?.unwrap_or(DEFAULT_INPUT);
        let bytes = read_bounded(path, max_input)?;
        let image = load_image_limited(&bytes, opt_str(map, "architecture")?, max_records)?;
        let scan = protocols_from_image(&bytes, &image, max_records);
        (scan.rows, true, scan.unreadable || scan.truncated)
    } else {
        (Vec::new(), false, false)
    };
    let mut seen = BTreeMap::new();
    let mut protocols = Vec::new();
    for row in rows {
        let leaf = objc_leaf(&row.name);
        let objc = is_objc_protocol(leaf);
        let swift = swift_meta::protocol_identity(&row.name);
        if !objc && !swift {
            continue;
        }
        if seen.insert(row.name.clone(), ()).is_some() {
            continue;
        }
        protocols.push(obj(vec![
            ("address", s(&row.address)),
            ("name", s(&row.name)),
        ]));
    }
    let (coverage, reason) = if !inspected {
        ("not_applicable", "No name inventory or image was supplied with this request.")
    } else if fault {
        ("partial", "One or more protocol records or symbol names were not readable, or the record cap was reached.")
    } else if protocols.is_empty() {
        ("complete", "The supplied names or image were inspected and contained no protocols.")
    } else {
        ("complete", "Protocols were read from the supplied names or image.")
    };
    Ok(obj(vec![
        ("count", n(protocols.len() as u64)),
        ("protocols", Json::Arr(protocols)),
        ("coverage", s(coverage)),
        ("reason", s(reason)),
    ]))
}

fn inspect_dispatch(args: &Json) -> Result<Json, String> {
    let map = expect_object(args)?;
    allow_keys(
        map,
        &[
            "max_records",
            "objc_class_import_addresses",
            "objc_class_import_addresses_complete",
            "max_input_bytes",
            "names",
            "path",
            "document",
            "architecture",
        ],
    )?;
    let max_records = opt_u64(map, "max_records", 1, MAX_RECORDS)?.unwrap_or(DEFAULT_RECORDS) as usize;
    let max_input = opt_u64(map, "max_input_bytes", 1, MAX_INPUT)?.unwrap_or(DEFAULT_INPUT);
    if let Some(path) = supplied_path(map)? {
        let bytes = read_bounded(path, max_input)?;
        let image = load_image_limited(&bytes, opt_str(map, "architecture")?, max_records)?;
        let sha = sha256_hex(&bytes);
        return Ok(inspect_image(&bytes, &image, path, &sha, max_records, max_input, map));
    }
    if let Some(items) = opt_array(map, "names")? {
        let (names, truncated) = bounded_names(items, max_records)?;
        return Ok(inspect_names(&names, max_records, truncated));
    }
    Ok(missing_source_dispatch())
}

fn supplied_path<'a>(map: &'a BTreeMap<String, Json>) -> Result<Option<&'a str>, String> {
    if let Some(path) = opt_str(map, "path")? {
        if !path.is_empty() {
            return Ok(Some(path));
        }
    }
    if let Some(path) = opt_str(map, "document")? {
        if !path.is_empty() {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

fn bounded_names(items: &[Json], max_records: usize) -> Result<(Vec<NamedAddress>, bool), String> {
    let mut selected = Vec::new();
    let mut used = 0usize;
    let mut truncated = false;
    for item in items {
        if selected.len() >= max_records || used >= SYMBOL_BYTE_BUDGET {
            truncated = true;
            break;
        }
        let Json::Obj(map) = item else {
            return Err("Each name row must be an object".into());
        };
        let (Some(Json::Str(name)), Some(Json::Str(address))) = (map.get("name"), map.get("address")) else {
            return Err("Name rows require a non-empty address and name".into());
        };
        if name.is_empty() || address.is_empty() {
            return Err("Name rows require a non-empty address and name".into());
        }
        let next = used.saturating_add(name.len());
        if name.len() > 4096 || address.len() > 4096 || next > SYMBOL_BYTE_BUDGET {
            truncated = true;
            break;
        }
        used = next;
        selected.push(item.clone());
    }
    if items.len() > selected.len() {
        truncated = true;
    }
    Ok((named_rows(&Json::Arr(selected))?, truncated))
}

fn missing_source_dispatch() -> Json {
    let reason = "No image path or name inventory was supplied with this request.";
    let result = obj(vec![
        ("objc_classes", Json::Arr(Vec::new())),
        ("objc_protocols", Json::Arr(Vec::new())),
        ("objc_categories", Json::Arr(Vec::new())),
        ("swift_decls", Json::Arr(Vec::new())),
        ("objc_ivars", Json::Arr(Vec::new())),
        ("objc_protocol_records", Json::Arr(Vec::new())),
        ("objc_dispatch_implementations", Json::Arr(Vec::new())),
        ("swift_conformances", Json::Arr(Vec::new())),
        ("swift_dispatch_slots", Json::Arr(Vec::new())),
        ("swift_symbols", Json::Arr(Vec::new())),
        ("relative_pointers", Json::Arr(Vec::new())),
        ("source_status", s("partial")),
        ("source_reason", s(reason)),
        (
            "coverage",
            Json::Arr(vec![coverage("objc_metadata", "not_applicable", reason, 0, 0)]),
        ),
        ("db_save_result", Json::Null),
    ]);
    dispatch_envelope(None, None, None, result)
}

fn inspect_names(names: &[NamedAddress], max_records: usize, force_partial: bool) -> Json {
    let examined = names.len().min(max_records);
    let mut class_names = Vec::new();
    let mut implementations: Vec<DispatchImpl> = Vec::new();
    let mut swift_symbols = Vec::new();
    for entry in names.iter().take(max_records) {
        let parsed = canonical_address(&entry.address);
        let address = parsed.as_ref().map(|(_, _, text)| text.clone());
        let numeric = parsed.as_ref().and_then(|(space, offset, _)| {
            if space.is_none() && *offset <= MAX_SAFE {
                Some(*offset)
            } else {
                None
            }
        });
        if let Some(class_symbol) = objc_class_symbol(&entry.name) {
            if !class_symbol.metaclass {
                push_unique(&mut class_names, class_symbol.name);
            }
        }
        if let Some(method) = parse_method_symbol(&entry.name) {
            push_unique(&mut class_names, method.class_name.clone());
            let evidence = symbol_evidence(&entry.name, address.as_deref(), parsed.is_none().then_some(entry.address.as_str()));
            if let Some(existing) = implementations.iter_mut().find(|item| {
                parsed.is_some()
                    && item.class_name == method.class_name
                    && item.category == method.category
                    && item.selector == method.selector
                    && item.method_type == method.method_type
                    && item.address_text == address
            }) {
                existing.evidence.push(evidence);
            } else {
                implementations.push(DispatchImpl {
                    class_name: method.class_name,
                    category: method.category,
                    selector: method.selector,
                    method_type: method.method_type,
                    address_text: address.clone(),
                    address_number: numeric,
                    evidence: vec![evidence],
                });
            }
        }
        if swift_meta::is_swift_symbol_name(&entry.name) {
            swift_symbols.push(obj(vec![
                ("mangled_name", s(&entry.name)),
                ("address", address.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
                (
                    "decode",
                    obj(vec![
                        ("status", s("partial")),
                        ("reason", s("mangled_symbol_not_demangled")),
                    ]),
                ),
                (
                    "evidence",
                    Json::Arr(vec![symbol_evidence(
                        &entry.name,
                        address.as_deref(),
                        parsed.is_none().then_some(entry.address.as_str()),
                    )]),
                ),
            ]));
        }
    }
    class_names.sort();
    let classes: Vec<Json> = class_names
        .iter()
        .map(|name| {
            let methods = project_methods(&implementations, name);
            obj(vec![
                ("name", s(name)),
                ("super_class", Json::Null),
                ("is_meta_class", Json::Null),
                ("is_root_class", Json::Null),
                ("methods", Json::Arr(methods)),
                ("properties", Json::Arr(Vec::new())),
                ("protocols", Json::Arr(Vec::new())),
                ("ivar_count", Json::Null),
                ("instance_size", Json::Null),
            ])
        })
        .collect();
    implementations.sort_by(|left, right| {
        composite_key(&[
            Some(&left.class_name),
            Some(&left.selector),
            Some(&left.method_type),
            Some(left.address_text.as_deref().unwrap_or("")),
            left.category.as_deref(),
        ])
        .cmp(&composite_key(&[
            Some(&right.class_name),
            Some(&right.selector),
            Some(&right.method_type),
            Some(right.address_text.as_deref().unwrap_or("")),
            right.category.as_deref(),
        ]))
    });
    let impl_json: Vec<Json> = implementations.iter().map(DispatchImpl::to_json).collect();
    let swift = !swift_symbols.is_empty();
    let truncated = force_partial || names.len() > examined;
    let result = obj(vec![
        ("objc_classes", Json::Arr(classes.clone())),
        ("objc_protocols", Json::Arr(Vec::new())),
        ("objc_categories", Json::Arr(Vec::new())),
        ("swift_decls", Json::Arr(Vec::new())),
        ("objc_ivars", Json::Arr(Vec::new())),
        ("objc_protocol_records", Json::Arr(Vec::new())),
        ("objc_dispatch_implementations", Json::Arr(impl_json.clone())),
        ("swift_conformances", Json::Arr(Vec::new())),
        ("swift_dispatch_slots", Json::Arr(Vec::new())),
        ("swift_symbols", Json::Arr(swift_symbols.clone())),
        ("relative_pointers", Json::Arr(Vec::new())),
        (
            "coverage",
            Json::Arr(vec![
                coverage(
                    "objc_class_symbols",
                    "partial",
                    if truncated {
                        "record_limit_reached_and_symbol_names_are_not_runtime_class_metadata"
                    } else {
                        "symbol_names_do_not_recover_all_runtime_class_metadata"
                    },
                    examined as u64,
                    classes.len() as u64,
                ),
                coverage(
                    "objc_dispatch_implementations",
                    if impl_json.is_empty() { "unsupported" } else { "partial" },
                    if truncated {
                        "record_limit_reached_and_only_symbolized_methods_are_resolved"
                    } else if !impl_json.is_empty() {
                        "only_symbolized_methods_are_resolved"
                    } else {
                        "provider_name_inventory_has_no_supported_objc_method_symbols"
                    },
                    examined as u64,
                    impl_json.len() as u64,
                ),
                coverage(
                    "objc_class_definitions",
                    "unsupported",
                    "symbol_inventory_does_not_establish_class_definitions_import_origins_or_namespace_declarations",
                    examined as u64,
                    0,
                ),
                coverage(
                    "objc_ivar_layouts",
                    "unsupported",
                    "symbol_inventory_does_not_expose_runtime_ivar_layouts",
                    0,
                    0,
                ),
                coverage(
                    "swift_declarations",
                    if swift { "partial" } else { "unsupported" },
                    if swift {
                        "symbols_are_not_demangled_declarations"
                    } else {
                        "no_swift_symbols_observed"
                    },
                    swift_symbols.len() as u64,
                    0,
                ),
                coverage(
                    "swift_dispatch_tables",
                    "unsupported",
                    "provider_name_inventory_does_not_decode_witness_or_class_vtables",
                    0,
                    0,
                ),
                coverage(
                    "relative_pointers",
                    "unsupported",
                    "provider_name_inventory_does_not_decode_binary_relative_pointers",
                    0,
                    0,
                ),
            ]),
        ),
        ("db_save_result", Json::Null),
    ]);
    dispatch_envelope(None, None, None, result)
}

fn inspect_image(
    bytes: &[u8],
    image: &LoadedImage,
    path: &str,
    sha: &str,
    max_records: usize,
    max_input: u64,
    map: &BTreeMap<String, Json>,
) -> Json {
    let mut used = 0usize;
    let mut classes = Vec::new();
    let mut protocols = Vec::new();
    let mut protocol_records = Vec::new();
    let mut categories = Vec::new();
    let mut ivars = Vec::new();
    let mut methods = Vec::new();
    let mut class_examined = 0u64;
    let mut class_decoded = 0u64;
    let mut class_list_fault = false;
    let mut ivar_faults = 0u64;
    let mut budget = max_records;
    for section_name in ["__objc_classlist", "__objc_nlclslist"] {
        if let Some(section) = image.section(section_name) {
            decode_class_section(
                bytes,
                image,
                section,
                path,
                sha,
                max_records,
                &mut used,
                &mut classes,
                &mut ivars,
                &mut methods,
                &mut class_examined,
                &mut class_decoded,
                &mut budget,
                &mut ivar_faults,
                &mut class_list_fault,
            );
        }
    }
    let mut protocol_examined = 0u64;
    let mut protocol_decoded = 0u64;
    let mut protocol_list_fault = false;
    if let Some(section) = image.section("__objc_protolist") {
        decode_protocols(
            bytes,
            image,
            section,
            path,
            sha,
            max_records,
            &mut used,
            &mut protocols,
            &mut protocol_records,
            &mut protocol_examined,
            &mut protocol_decoded,
            &mut budget,
            &mut protocol_list_fault,
        );
    }
    let mut category_examined = 0u64;
    let mut category_decoded = 0u64;
    let mut category_list_fault = false;
    for section_name in ["__objc_catlist", "__objc_nlcatlist"] {
        if let Some(section) = image.section(section_name) {
            decode_categories(
                bytes,
                image,
                section,
                path,
                sha,
                max_records,
                &mut used,
                &mut categories,
                &mut methods,
                &mut category_examined,
                &mut category_decoded,
                &mut budget,
                &mut category_list_fault,
            );
        }
    }
    let swift = swift_meta::decode_image(bytes, image, path, sha, max_records, &mut used);
    let import_addresses = opt_array(map, "objc_class_import_addresses").ok().flatten();
    let mut fields = vec![
        ("objc_classes", Json::Arr(classes.clone())),
        ("objc_protocols", Json::Arr(protocols)),
        ("objc_categories", Json::Arr(categories.clone())),
        ("swift_decls", Json::Arr(swift.decls.clone())),
        ("objc_ivars", Json::Arr(ivars.clone())),
        ("objc_protocol_records", Json::Arr(protocol_records)),
        ("objc_dispatch_implementations", Json::Arr(methods.clone())),
        ("swift_conformances", Json::Arr(swift.conformances.clone())),
        ("swift_dispatch_slots", Json::Arr(Vec::new())),
        ("swift_symbols", Json::Arr(swift_symbols_from_image(image, max_records))),
        ("relative_pointers", Json::Arr(swift.relative_pointers.clone())),
        (
            "target_selection",
            obj(vec![
                ("kind", s("macho-selected-image")),
                ("container", s(image.container)),
                ("offset", n(image.slice_offset)),
                ("byte_length", n(image.slice_length)),
                ("cpu_type", n(image.cpu_type as u64)),
                ("cpu_subtype", n(image.cpu_subtype as u64)),
                (
                    "container_table_sha256",
                    image
                        .container_table_sha256
                        .as_ref()
                        .map(|text| s(text))
                        .unwrap_or(Json::Null),
                ),
            ]),
        ),
    ];
    let mut coverage_rows = vec![
        coverage(
            "objc_classes",
            if class_examined == 0 && !class_list_fault {
                "unsupported"
            } else if !class_list_fault && class_decoded == class_examined && used < max_records {
                "complete"
            } else {
                "partial"
            },
            if class_examined == 0 && !class_list_fault {
                "image_has_no_objective_c_class_list"
            } else if class_list_fault || class_decoded != class_examined {
                "one_or_more_class_records_were_not_decoded"
            } else if used >= max_records {
                "record_limit_reached"
            } else {
                "class_list_decoded"
            },
            class_examined,
            class_decoded,
        ),
        coverage(
            "objc_protocols",
            if protocol_list_fault || image.symbols_truncated || (protocol_examined > 0 && protocol_decoded != protocol_examined) {
                "partial"
            } else if protocol_examined == 0 {
                "unsupported"
            } else {
                "complete"
            },
            if image.symbols_truncated {
                "symbol_names_were_capped_or_not_readable"
            } else if protocol_examined == 0 && !protocol_list_fault {
                "image_has_no_objective_c_protocol_list"
            } else if protocol_list_fault || protocol_decoded != protocol_examined {
                "one_or_more_protocol_records_were_not_decoded"
            } else {
                "protocol_list_decoded"
            },
            protocol_examined,
            protocol_decoded,
        ),
        coverage(
            "objc_categories",
            if category_examined == 0 && !category_list_fault {
                "unsupported"
            } else if !category_list_fault && category_decoded == category_examined {
                "complete"
            } else {
                "partial"
            },
            if category_examined == 0 && !category_list_fault {
                "image_has_no_objective_c_category_list"
            } else if category_list_fault || category_decoded != category_examined {
                "one_or_more_category_records_were_not_decoded"
            } else {
                "category_list_decoded"
            },
            category_examined,
            category_decoded,
        ),
        coverage(
            "objc_ivars",
            if ivar_faults > 0 {
                "partial"
            } else if ivars.is_empty() {
                "unsupported"
            } else {
                "partial"
            },
            if ivar_faults > 0 {
                "ivar_list_count_or_names_were_not_readable"
            } else if ivars.is_empty() {
                "no_ivar_list_was_decoded"
            } else {
                "ivar_lists_were_read_from_class_data"
            },
            ivars.len() as u64 + ivar_faults,
            ivars.len() as u64,
        ),
        coverage(
            "objc_dispatch_implementations",
            if methods.is_empty() { "unsupported" } else { "partial" },
            if methods.is_empty() {
                "no_method_list_was_decoded"
            } else {
                "methods_were_read_from_class_and_category_lists"
            },
            methods.len() as u64,
            methods.len() as u64,
        ),
    ];
    coverage_rows.extend(swift.coverage);
    if !coverage_has(&coverage_rows, "swift_dispatch_slots") && !coverage_has(&coverage_rows, "swift_dispatch_tables") {
        coverage_rows.push(coverage(
            "swift_dispatch_slots",
            "unsupported",
            "swift_class_and_witness_tables_were_not_decoded",
            0,
            0,
        ));
    }
    if let Some(addresses) = import_addresses {
        let complete = opt_bool(map, "objc_class_import_addresses_complete").ok().flatten();
        let status = if !addresses.is_empty() {
            "unsupported"
        } else if complete.is_none() {
            "unknown"
        } else {
            "partial"
        };
        let reason = if !addresses.is_empty() {
            Some("Bind and chained-fixup opcodes were not decoded for these pointer slots.")
        } else if complete == Some(true) {
            Some("An empty caller address list was marked exhaustive, but import slots were not verified in the selected image.")
        } else if complete == Some(false) {
            Some("The caller marked the import-address list incomplete.")
        } else {
            None
        };
        fields.push(("objc_class_import_bindings", Json::Arr(Vec::new())));
        fields.push((
            "objc_class_import_binding_coverage",
            obj(vec![
                ("facet", s("objc_class_import_bindings")),
                ("status", s(status)),
                ("reason", reason.map(s).unwrap_or(Json::Null)),
                ("examined", n(addresses.len() as u64)),
                ("decoded", n(0)),
            ]),
        ));
    }
    fields.push(("coverage", Json::Arr(coverage_rows)));
    fields.push(("db_save_result", Json::Null));
    let result = obj(fields);
    let admission = obj(vec![
        ("maximum_bytes", n(max_input)),
        (
            "source",
            s(if map.get("max_input_bytes").is_some() { "caller" } else { "default" }),
        ),
        ("retained_bytes", n(bytes.len() as u64)),
    ]);
    dispatch_envelope(Some(sha), image.architecture, Some(admission), result)
}

fn dispatch_envelope(
    sha: Option<&str>,
    architecture: Option<&str>,
    admission: Option<Json>,
    result: Json,
) -> Json {
    let mut fields = vec![
        ("target_sha256", sha.map(s).unwrap_or(Json::Null)),
        ("target_architecture", architecture.map(s).unwrap_or(Json::Null)),
        (
            "provider",
            obj(vec![
                ("id", s("local")),
                ("name", s("local")),
                ("version", Json::Null),
            ]),
        ),
        ("analysis_profile_digest", Json::Null),
        ("result", result),
    ];
    if let Some(admission) = admission {
        fields.push(("input_admission", admission));
    }
    obj(fields)
}

struct DispatchImpl {
    class_name: String,
    category: Option<String>,
    selector: String,
    method_type: String,
    address_text: Option<String>,
    address_number: Option<u64>,
    evidence: Vec<Json>,
}

impl DispatchImpl {
    fn to_json(&self) -> Json {
        let mut fields = vec![
            ("class_name", s(&self.class_name)),
            ("selector", s(&self.selector)),
            ("method_type", s(&self.method_type)),
            (
                "implementation_address",
                self.address_text.as_ref().map(|text| s(text)).unwrap_or(Json::Null),
            ),
            ("location", location_json(self.address_text.as_deref(), None)),
            (
                "decode",
                obj(vec![
                    ("status", s("partial")),
                    ("reason", s("symbol_name_only")),
                ]),
            ),
            ("evidence", Json::Arr(self.evidence.clone())),
        ];
        if let Some(category) = &self.category {
            fields.push(("category", s(category)));
        }
        obj(fields)
    }
}

fn project_methods(implementations: &[DispatchImpl], class_name: &str) -> Vec<Json> {
    let mut methods = Vec::new();
    for implementation in implementations.iter().filter(|item| item.class_name == class_name) {
        if let Some(existing) = methods.iter_mut().find(|item: &&mut (String, String, Option<u64>)| {
            item.0 == implementation.selector && item.1 == implementation.method_type
        }) {
            if existing.2 != implementation.address_number {
                existing.2 = None;
            }
            continue;
        }
        methods.push((
            implementation.selector.clone(),
            implementation.method_type.clone(),
            implementation.address_number,
        ));
    }
    methods
        .into_iter()
        .map(|(selector, method_type, address)| {
            obj(vec![
                ("selector", s(&selector)),
                ("method_type", s(&method_type)),
                ("address", address.map(n).unwrap_or(Json::Null)),
                ("is_required", Json::Null),
                ("is_optional", Json::Null),
            ])
        })
        .collect()
}

struct MethodSymbol {
    class_name: String,
    category: Option<String>,
    selector: String,
    method_type: String,
}

fn parse_method_symbol(symbol: &str) -> Option<MethodSymbol> {
    let bytes = symbol.as_bytes();
    if bytes.first() != Some(&b'+') && bytes.first() != Some(&b'-') {
        return None;
    }
    if bytes.get(1) != Some(&b'[') || !symbol.ends_with(']') {
        return None;
    }
    let body = &symbol[2..symbol.len() - 1];
    let (owner, selector) = body.split_once(char::is_whitespace)?;
    if owner.is_empty() || selector.is_empty() || selector.contains(']') {
        return None;
    }
    let (class_name, category) = if let Some(start) = owner.find('(') {
        let end = owner.ends_with(')') .then_some(owner.len() - 1)?;
        if end <= start + 1 || owner[start + 1..end].contains('(') {
            return None;
        }
        (owner[..start].to_string(), Some(owner[start + 1..end].to_string()))
    } else {
        (owner.to_string(), None)
    };
    if class_name.is_empty() {
        return None;
    }
    Some(MethodSymbol {
        class_name,
        category,
        selector: selector.to_string(),
        method_type: if bytes[0] == b'+' { "class" } else { "instance" }.to_string(),
    })
}

fn select_class_candidates(names: &[NamedAddress], pattern: &str) -> Vec<NamedAddress> {
    let mut seen = BTreeMap::new();
    let mut rows = Vec::new();
    for row in names {
        let class_match = objc_class_symbol(&row.name).is_some_and(|symbol| !symbol.metaclass);
        let legacy = row.objc_class_label.as_deref() == Some("hopper_legacy_class_object")
            || (row.name.starts_with("l_OBJC_CLASS_")
                && row.name.len() > "l_OBJC_CLASS_".len()
                && !is_legacy_class_name(&row.name));
        if !class_match && !legacy {
            continue;
        }
        if !pattern.is_empty() && !row.name.contains(pattern) {
            continue;
        }
        let key = format!("{}\u{0}{}", row.address, row.name);
        if seen.insert(key, ()).is_some() {
            continue;
        }
        rows.push(row.clone());
    }
    rows
}

fn is_legacy_class_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("l_OBJC_CLASS_NAME_") else {
        return false;
    };
    rest.is_empty() || (rest.starts_with('.') && rest[1..].chars().all(|ch| ch.is_ascii_digit()))
}

struct Binding {
    requested_address: String,
    symbol: String,
    binding_source: String,
    library_ordinal: i64,
    library: Option<String>,
    weak: bool,
    addend: String,
    /// Set only from selected-image bind or chained-fixup evidence.
    /// Caller-supplied rows stay false and must not coalesce class rows.
    verified: bool,
}

struct ParsedBindings {
    rows: Vec<Binding>,
    truncated: bool,
}

fn parse_bindings(value: &Json, max_records: usize) -> Result<ParsedBindings, String> {
    let Json::Arr(items) = value else {
        return Err("bindings must be an array".into());
    };
    let mut bindings = Vec::new();
    let mut used = 0usize;
    let mut truncated = false;
    for item in items {
        if bindings.len() >= max_records || used >= SYMBOL_BYTE_BUDGET {
            truncated = true;
            break;
        }
        let Json::Obj(map) = item else {
            return Err("Each binding must be an object".into());
        };
        allow_keys(
            map,
            &[
                "requested_address",
                "symbol",
                "binding_source",
                "library_ordinal",
                "library",
                "weak",
                "addend",
            ],
        )?;
        let source = opt_str(map, "binding_source")?.unwrap_or("");
        if !matches!(source, "chained" | "bind" | "weak" | "lazy") {
            return Err("binding_source must be chained, bind, weak, or lazy".into());
        }
        let ordinal = match map.get("library_ordinal") {
            Some(Json::Num(raw)) => raw.parse::<i64>().map_err(|_| "library_ordinal must be an integer".to_string())?,
            _ => return Err("library_ordinal must be an integer".into()),
        };
        if ordinal < -3 {
            return Err("library_ordinal is below -3".into());
        }
        let addend = opt_str(map, "addend")?.ok_or("Missing addend")?;
        if addend.parse::<i64>().is_err() {
            return Err("addend must be an integer".into());
        }
        let requested = opt_str(map, "requested_address")?.ok_or("Missing requested_address")?;
        let symbol = opt_str(map, "symbol")?.ok_or("Missing symbol")?;
        let library = match map.get("library") {
            None | Some(Json::Null) => None,
            Some(Json::Str(text)) => Some(text.as_str()),
            Some(_) => return Err("library must be text or null".into()),
        };
        let weak = match map.get("weak") {
            Some(Json::Bool(value)) => *value,
            _ => return Err("weak must be a boolean".into()),
        };
        let library_len = library.map(|text| text.len()).unwrap_or(0);
        if requested.len() > 4096 || symbol.len() > 4096 || addend.len() > 4096 || library_len > 4096 {
            truncated = true;
            break;
        }
        let next = used
            .saturating_add(requested.len())
            .saturating_add(symbol.len())
            .saturating_add(addend.len())
            .saturating_add(library_len)
            .saturating_add(source.len());
        if next > SYMBOL_BYTE_BUDGET {
            truncated = true;
            break;
        }
        used = next;
        bindings.push(Binding {
            requested_address: requested.to_string(),
            symbol: symbol.to_string(),
            binding_source: source.to_string(),
            library_ordinal: ordinal,
            library: library.map(|text| text.to_string()),
            weak,
            addend: addend.to_string(),
            verified: false,
        });
    }
    if items.len() > bindings.len() {
        truncated = true;
    }
    Ok(ParsedBindings { rows: bindings, truncated })
}

fn project_classes(
    candidates: &[NamedAddress],
    bindings: &[Binding],
    status: &str,
    reason: Option<&str>,
) -> Json {
    let classes = coalesce(candidates, bindings);
    obj(vec![
        ("count", n(classes.len() as u64)),
        ("classes", Json::Arr(classes)),
        (
            "identity_coverage",
            obj(vec![
                ("status", s(status)),
                ("reason", reason.map(s).unwrap_or(Json::Null)),
            ]),
        ),
    ])
}

fn coalesce(candidates: &[NamedAddress], bindings: &[Binding]) -> Vec<Json> {
    let mut grouped: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut order = Vec::new();
    for (index, candidate) in candidates.iter().enumerate() {
        let Some(binding) = bindings.iter().find(|item| item.requested_address == candidate.address) else {
            order.push(Err(index));
            continue;
        };
        // Caller rows are unverified. Coalesce only after selected-image pointer fixup.
        if !binding.verified {
            order.push(Err(index));
            continue;
        }
        let key = format!(
            "{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}",
            binding.symbol,
            binding.binding_source,
            binding.library_ordinal,
            binding.library.as_deref().unwrap_or(""),
            binding.weak,
            binding.addend
        );
        if !grouped.contains_key(&key) {
            order.push(Ok(key.clone()));
        }
        grouped.entry(key).or_default().push(index);
    }
    let mut output = Vec::new();
    for entry in order {
        match entry {
            Err(index) => {
                let row = &candidates[index];
                let binding = bindings.iter().find(|item| item.requested_address == row.address && !item.verified);
                output.push(match binding {
                    Some(binding) => class_entry(row, Some((binding, vec![binding.requested_address.clone()]))),
                    None => class_entry(row, None),
                });
            }
            Ok(key) => {
                let indexes = &grouped[&key];
                let Some(binding) = indexes.iter().find_map(|index| {
                    bindings.iter().find(|item| item.requested_address == candidates[*index].address)
                }) else {
                    continue;
                };
                let canonical = objc_class_symbol(&binding.symbol).filter(|symbol| !symbol.metaclass).map(|symbol| symbol.symbol);
                let representative = canonical
                    .as_ref()
                    .and_then(|symbol| {
                        indexes.iter().find(|index| {
                            objc_class_symbol(&candidates[**index].name).is_some_and(|facts| !facts.metaclass && facts.symbol == *symbol)
                        })
                    })
                    .or_else(|| indexes.first())
                    .copied();
                let Some(representative) = representative else { continue };
                let mut slots: Vec<String> = indexes
                    .iter()
                    .filter_map(|index| {
                        bindings.iter().find(|item| item.requested_address == candidates[*index].address).map(|item| item.requested_address.clone())
                    })
                    .collect();
                slots.sort();
                slots.dedup();
                let _ = key;
                output.push(class_entry(&candidates[representative], Some((binding, slots))));
            }
        }
    }
    output
}

fn class_entry(row: &NamedAddress, binding: Option<(&Binding, Vec<String>)>) -> Json {
    let mut fields = vec![("address", s(&row.address)), ("name", s(&row.name))];
    if let Some((binding, slots)) = binding {
        fields.push((
            "binding_identity",
            obj(vec![
                ("symbol", s(&binding.symbol)),
                ("binding_source", s(&binding.binding_source)),
                ("library_ordinal", Json::Num(binding.library_ordinal.to_string())),
                ("library", binding.library.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
                ("weak", Json::Bool(binding.weak)),
                ("addend", s(&binding.addend)),
                ("verified", Json::Bool(binding.verified)),
                ("slot_addresses", Json::Arr(slots.into_iter().map(|text| s(&text)).collect())),
            ]),
        ));
    }
    obj(fields)
}

struct NameScan {
    rows: Vec<NamedAddress>,
    unreadable: bool,
    truncated: bool,
}

fn classes_from_image(bytes: &[u8], image: &LoadedImage, max_records: usize) -> NameScan {
    let mut scan = NameScan { rows: Vec::new(), unreadable: false, truncated: false };
    for section_name in ["__objc_classlist", "__objc_nlclslist"] {
        let Some(section) = image.section(section_name) else { continue };
        let width = if image.wide { 8 } else { 4 };
        if section.truncated || section.size % width != 0 {
            scan.truncated |= section.truncated;
            scan.unreadable |= section.size % width != 0;
        }
        let raw = section.size / width;
        let count = raw.min(max_records as u64);
        if raw > count {
            scan.truncated = true;
        }
        for index in 0..count {
            if scan.rows.len() >= max_records {
                scan.truncated = true;
                break;
            }
            let Some(va) = index.checked_mul(width).and_then(|delta| section.addr.checked_add(delta)) else {
                scan.unreadable = true;
                break;
            };
            match image.read_ptr(bytes, va) {
                None => {
                    scan.unreadable = true;
                    continue;
                }
                Some(0) => continue,
                Some(class_va) => {
                    let Some(name) = class_name(bytes, image, class_va) else {
                        scan.unreadable = true;
                        continue;
                    };
                    scan.rows.push(NamedAddress {
                        address: hex_addr(class_va),
                        name: format!("_OBJC_CLASS_$_{name}"),
                        objc_class_label: None,
                    });
                }
            }
        }
    }
    scan
}

fn protocols_from_image(bytes: &[u8], image: &LoadedImage, max_records: usize) -> NameScan {
    let mut scan = NameScan { rows: Vec::new(), unreadable: false, truncated: false };
    if image.symbols_truncated {
        scan.truncated = true;
    }
    if let Some(section) = image.section("__objc_protolist") {
        let width = if image.wide { 8 } else { 4 };
        if section.truncated {
            scan.truncated = true;
        }
        if section.size % width != 0 {
            scan.unreadable = true;
        }
        let raw = section.size / width;
        let count = raw.min(max_records as u64);
        if raw > count {
            scan.truncated = true;
        }
        for index in 0..count {
            if scan.rows.len() >= max_records {
                scan.truncated = true;
                break;
            }
            let Some(va) = index.checked_mul(width).and_then(|delta| section.addr.checked_add(delta)) else {
                scan.unreadable = true;
                break;
            };
            let protocol_va = match image.read_ptr(bytes, va) {
                None => {
                    scan.unreadable = true;
                    continue;
                }
                Some(0) => continue,
                Some(value) => value,
            };
            let size_at = protocol_va.checked_add(64);
            if image.wide && size_at.and_then(|at| image.read_u32(bytes, at)).unwrap_or(0) < 72 {
                scan.unreadable = true;
                continue;
            }
            let Some(name_at) = protocol_va.checked_add(if image.wide { 8 } else { 4 }) else {
                scan.unreadable = true;
                continue;
            };
            let Some(name_va) = image.read_ptr(bytes, name_at).filter(|value| *value != 0) else {
                scan.unreadable = true;
                continue;
            };
            let Some(name) = image.cstr(bytes, name_va) else {
                scan.unreadable = true;
                continue;
            };
            scan.rows.push(NamedAddress {
                address: hex_addr(protocol_va),
                name: format!("_OBJC_PROTOCOL_$_{name}"),
                objc_class_label: None,
            });
        }
    }
    for symbol in &image.symbols {
        if scan.rows.len() >= max_records {
            scan.truncated = true;
            break;
        }
        if swift_meta::protocol_identity(&symbol.name) || is_objc_protocol(objc_leaf(&symbol.name)) {
            scan.rows.push(NamedAddress {
                address: hex_addr(symbol.address),
                name: symbol.name.clone(),
                objc_class_label: None,
            });
        }
    }
    scan
}

fn swift_symbols_from_image(image: &LoadedImage, max_records: usize) -> Vec<Json> {
    let mut rows = Vec::new();
    let mut used = 0usize;
    for symbol in &image.symbols {
        if rows.len() >= max_records || used >= SYMBOL_BYTE_BUDGET {
            break;
        }
        if !swift_meta::is_swift_symbol_name(&symbol.name) {
            continue;
        }
        let next = used.saturating_add(symbol.name.len());
        if next > SYMBOL_BYTE_BUDGET {
            break;
        }
        used = next;
        rows.push(obj(vec![
            ("mangled_name", s(&symbol.name)),
            ("address", s(&hex_addr(symbol.address))),
            (
                "decode",
                obj(vec![
                    ("status", s("partial")),
                    ("reason", s("mangled_symbol_not_demangled")),
                ]),
            ),
            (
                "evidence",
                Json::Arr(vec![symbol_evidence(&symbol.name, Some(&hex_addr(symbol.address)), None)]),
            ),
        ]));
    }
    rows
}

fn decode_class_section(
    bytes: &[u8],
    image: &LoadedImage,
    section: &SectionRef,
    path: &str,
    sha: &str,
    max_records: usize,
    used: &mut usize,
    classes: &mut Vec<Json>,
    ivars: &mut Vec<Json>,
    methods: &mut Vec<Json>,
    examined: &mut u64,
    decoded: &mut u64,
    budget: &mut usize,
    ivar_faults: &mut u64,
    list_fault: &mut bool,
) {
    let width = if image.wide { 8 } else { 4 };
    if section.truncated || section.size % width != 0 {
        *list_fault = true;
    }
    let raw = section.size / width;
    let count = raw.min(max_records as u64);
    if raw > count {
        *list_fault = true;
    }
    for index in 0..count {
        if *used >= max_records {
            *list_fault = true;
            break;
        }
        *examined += 1;
        let Some(slot) = index.checked_mul(width).and_then(|delta| section.addr.checked_add(delta)) else {
            *list_fault = true;
            break;
        };
        let class_va = match image.read_ptr(bytes, slot) {
            None => {
                *list_fault = true;
                continue;
            }
            Some(0) => continue,
            Some(value) => value,
        };
        let Some(decoded_class) = decode_class(bytes, image, class_va, path, sha, budget) else {
            *list_fault = true;
            continue;
        };
        *used += 1;
        *ivar_faults = ivar_faults.saturating_add(decoded_class.ivar_failed);
        if decoded_class.complete {
            *decoded += 1;
        }
        ivars.extend(decoded_class.ivars);
        methods.extend(decoded_class.methods);
        classes.push(decoded_class.value);
    }
}

struct DecodedClass {
    value: Json,
    ivars: Vec<Json>,
    methods: Vec<Json>,
    complete: bool,
    ivar_failed: u64,
}

fn decode_class(bytes: &[u8], image: &LoadedImage, class_va: u64, path: &str, sha: &str, budget: &mut usize) -> Option<DecodedClass> {
    let (super_off, data_off, ro_name) = if image.wide {
        (8u64, 32u64, 24u64)
    } else {
        (4, 16, 16)
    };
    let data_at = class_va.checked_add(data_off)?;
    let data = image.read_ptr(bytes, data_at)? & if image.wide { 0x0000_7fff_ffff_fff8 } else { 0xffff_fffc };
    if data == 0 {
        return None;
    }
    let name_va = image.read_ptr(bytes, data.checked_add(ro_name)?)?;
    let name = image.cstr(bytes, name_va)?;
    let flags_read = image.read_u32(bytes, data);
    let instance_size_read = data.checked_add(8).and_then(|va| image.read_u32(bytes, va));
    let super_read = class_va.checked_add(super_off).and_then(|va| image.read_ptr(bytes, va));
    let mut fields_unreadable = flags_read.is_none() || instance_size_read.is_none() || super_read.is_none();
    let super_va = super_read.unwrap_or(0);
    let super_name = if super_va == 0 { None } else { class_name(bytes, image, super_va) };
    let superclass_unreadable = super_va != 0 && super_name.is_none();
    let method_slot = data.checked_add(if image.wide { 32 } else { 20 });
    let method_ptr = method_slot.and_then(|va| image.read_ptr(bytes, va));
    let ivar_slot = data.checked_add(if image.wide { 48 } else { 28 });
    let ivar_ptr = ivar_slot.and_then(|va| image.read_ptr(bytes, va));
    let method_va = method_ptr.unwrap_or(0);
    let ivar_va = ivar_ptr.unwrap_or(0);
    let mut method_rows = Vec::new();
    let mut ivar_rows = Vec::new();
    let mut truncated = false;
    let mut method_unreadable = method_slot.is_none() || method_ptr.is_none();
    let mut method_types_unreadable = false;
    let mut ivar_capped = false;
    let mut ivar_failed: u64 = if ivar_slot.is_none() || ivar_ptr.is_none() { 1 } else { 0 };
    if method_va != 0 {
        let list = read_methods(bytes, image, method_va, &name, None, "instance", path, sha, budget);
        truncated |= list.capped;
        method_unreadable |= list.unreadable;
        method_types_unreadable |= list.types_unreadable;
        method_rows.extend(list.rows);
    }
    let isa_read = image.read_ptr(bytes, class_va);
    if isa_read.is_none() {
        fields_unreadable = true;
    }
    let isa = isa_read.unwrap_or(0);
    if isa != 0 && isa != class_va {
        match metaclass_methods(bytes, image, isa, path, sha, budget) {
            Some(list) => {
                truncated |= list.capped;
                method_unreadable |= list.unreadable;
                method_types_unreadable |= list.types_unreadable;
                method_rows.extend(list.rows);
            }
            None => method_unreadable = true,
        }
    }
    if ivar_va != 0 {
        let list = read_ivars(bytes, image, ivar_va, &name, path, sha, budget);
        truncated |= list.capped;
        ivar_capped |= list.capped;
        ivar_failed = ivar_failed.saturating_add(list.failed);
        ivar_rows.extend(list.rows);
    }
    let ivar_count = if ivar_slot.is_some() && ivar_ptr.is_some() && ivar_failed == 0 && !ivar_capped {
        n(ivar_rows.len() as u64)
    } else {
        Json::Null
    };
    let protocol_read = data.checked_add(if image.wide { 40 } else { 24 }).and_then(|va| image.read_ptr(bytes, va));
    let property_read = data.checked_add(if image.wide { 64 } else { 36 }).and_then(|va| image.read_ptr(bytes, va));
    fields_unreadable |= protocol_read.is_none() || property_read.is_none();
    let protocol_va = protocol_read.unwrap_or(0);
    let property_va = property_read.unwrap_or(0);
    let protocols = protocol_facet(bytes, image, protocol_va, budget);
    let properties = property_facet(bytes, image, property_va, budget);
    let mut reasons = Vec::new();
    if fields_unreadable {
        reasons.push("class_fields_were_not_readable");
    }
    if superclass_unreadable {
        reasons.push("superclass_name_was_not_readable");
    }
    if truncated {
        reasons.push("method_or_ivar_list_exceeded_the_record_cap");
    }
    if method_unreadable {
        reasons.push("method_names_were_not_readable");
    }
    if method_types_unreadable {
        reasons.push("method_type_encodings_were_not_readable");
    }
    if ivar_failed > 0 {
        reasons.push("ivar_list_was_not_readable");
    }
    if protocols.incomplete {
        reasons.push("protocols_were_not_decoded");
    }
    if properties.incomplete {
        reasons.push("properties_were_not_decoded");
    }
    let complete = reasons.is_empty();
    let file_off = image.file_offset(class_va);
    let value = obj(vec![
        ("name", s(&name)),
        ("super_class", super_name.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
        (
            "is_meta_class",
            match flags_read {
                Some(flags) => Json::Bool(flags & 1 != 0),
                None => Json::Null,
            },
        ),
        (
            "is_root_class",
            match flags_read {
                Some(flags) => Json::Bool(flags & 2 != 0),
                None => Json::Null,
            },
        ),
        (
            "methods",
            Json::Arr(
                method_rows
                    .iter()
                    .map(|method| {
                        obj(vec![
                            ("selector", s(&method.selector)),
                            ("method_type", s(&method.method_type)),
                            ("type_encoding", method.type_encoding.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
                            ("address", method.address.map(n).unwrap_or(Json::Null)),
                            ("is_required", Json::Null),
                            ("is_optional", Json::Null),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("properties", Json::Arr(properties.values)),
        ("protocols", Json::Arr(protocols.values)),
        ("ivar_count", ivar_count),
        ("instance_size", instance_size_read.map(|value| n(value as u64)).unwrap_or(Json::Null)),
        ("location", location_json(Some(&hex_addr(class_va)), file_off)),
        ("superclass_address", if super_va == 0 { Json::Null } else { s(&hex_addr(super_va)) }),
        ("metaclass_address", if isa == 0 { Json::Null } else { s(&hex_addr(isa)) }),
        (
            "decode",
            obj(vec![
                ("status", s(if complete { "decoded" } else { "partial" })),
                ("reason", if complete { Json::Null } else { s(&reasons.join("; ")) }),
            ]),
        ),
        (
            "evidence",
            Json::Arr(vec![binary_evidence(path, sha, class_va, file_off, &format!("Objective-C class {name}"))]),
        ),
    ]);
    Some(DecodedClass {
        value,
        ivars: ivar_rows,
        methods: method_rows.into_iter().map(|method| method.json).collect(),
        complete,
        ivar_failed,
    })
}

struct MethodRow {
    selector: String,
    method_type: String,
    address: Option<u64>,
    type_encoding: Option<String>,
    json: Json,
}

fn metaclass_methods(
    bytes: &[u8],
    image: &LoadedImage,
    isa: u64,
    path: &str,
    sha: &str,
    budget: &mut usize,
) -> Option<MethodList> {
    let data_off = if image.wide { 32 } else { 16 };
    let data = image.read_ptr(bytes, isa.checked_add(data_off)?)? & if image.wide { 0x0000_7fff_ffff_fff8 } else { 0xffff_fffc };
    let name = class_name(bytes, image, isa).unwrap_or_default();
    if name.is_empty() {
        return None;
    }
    let method_va = match data.checked_add(if image.wide { 32 } else { 20 }).and_then(|va| image.read_ptr(bytes, va)) {
        None => return Some(MethodList { rows: Vec::new(), capped: false, unreadable: true, types_unreadable: false }),
        Some(value) => value,
    };
    if method_va == 0 {
        return Some(MethodList { rows: Vec::new(), capped: false, unreadable: false, types_unreadable: false });
    }
    Some(read_methods(bytes, image, method_va, &name, None, "class", path, sha, budget))
}

struct FacetList {
    values: Vec<Json>,
    incomplete: bool,
}

fn protocol_facet(bytes: &[u8], image: &LoadedImage, list_va: u64, budget: &mut usize) -> FacetList {
    if list_va == 0 {
        return FacetList { values: Vec::new(), incomplete: false };
    }
    let count = if image.wide {
        image.read_u64(bytes, list_va)
    } else {
        image.read_u32(bytes, list_va).map(|value| value as u64)
    };
    let Some(count) = count else {
        return FacetList { values: Vec::new(), incomplete: true };
    };
    let mut incomplete = count > 4096 || count > *budget as u64;
    let limit = count.min(4096).min(*budget as u64);
    let step = if image.wide { 8u64 } else { 4 };
    let mut values = Vec::new();
    for index in 0..limit {
        let Some(slot) = step.checked_mul(index).and_then(|delta| step.checked_add(delta)).and_then(|delta| list_va.checked_add(delta)) else {
            incomplete = true;
            break;
        };
        let Some(proto) = image.read_ptr(bytes, slot).filter(|value| *value != 0) else {
            incomplete = true;
            continue;
        };
        let Some(name_at) = proto.checked_add(step) else {
            incomplete = true;
            continue;
        };
        let Some(name_va) = image.read_ptr(bytes, name_at).filter(|value| *value != 0) else {
            incomplete = true;
            continue;
        };
        let Some(name) = image.cstr(bytes, name_va) else {
            incomplete = true;
            continue;
        };
        if *budget == 0 {
            incomplete = true;
            break;
        }
        *budget -= 1;
        values.push(s(&name));
    }
    FacetList { values, incomplete }
}

fn split_property_attributes(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut quoted = false;
    for (index, ch) in raw.char_indices() {
        if ch == '"' {
            quoted = !quoted;
        } else if ch == ',' && !quoted {
            parts.push(&raw[start..index]);
            start = index + ch.len_utf8();
        }
    }
    parts.push(&raw[start..]);
    parts
}

fn default_property_setter(name: &str) -> String {
    let mut setter = String::from("set");
    let mut chars = name.chars();
    if let Some(first) = chars.next() {
        setter.extend(first.to_uppercase());
        setter.push_str(chars.as_str());
    }
    setter.push(':');
    setter
}

fn property_record(name: &str, attributes: Option<&str>) -> (Json, bool) {
    let Some(raw) = attributes else {
        return (
            obj(vec![
                ("name", s(name)),
                ("type_encoding", Json::Null),
                ("attributes", Json::Null),
                ("atomicity", Json::Null),
                ("getter", Json::Null),
                ("setter", Json::Null),
                ("readonly", Json::Null),
                ("ivar", Json::Null),
                ("copy", Json::Null),
                ("retain", Json::Null),
                ("weak", Json::Null),
                ("dynamic", Json::Null),
            ]),
            true,
        );
    };
    let mut type_encoding = None;
    let mut atomicity = "atomic";
    let mut getter = None;
    let mut setter = None;
    let mut readonly = false;
    let mut ivar = None;
    let mut copy = false;
    let mut retain = false;
    let mut weak = false;
    let mut dynamic = false;
    for token in split_property_attributes(raw) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let mut chars = token.chars();
        let Some(kind) = chars.next() else { continue };
        let rest = chars.as_str();
        match kind {
            'T' if !rest.is_empty() => type_encoding = Some(rest.to_string()),
            'N' if rest.is_empty() => atomicity = "nonatomic",
            'R' if rest.is_empty() => readonly = true,
            'C' if rest.is_empty() => copy = true,
            '&' if rest.is_empty() => retain = true,
            'W' if rest.is_empty() => weak = true,
            'D' if rest.is_empty() => dynamic = true,
            'G' if !rest.is_empty() => getter = Some(rest.to_string()),
            'S' if !rest.is_empty() => setter = Some(rest.to_string()),
            'V' if !rest.is_empty() => ivar = Some(rest.to_string()),
            _ => {}
        }
    }
    let getter = getter.unwrap_or_else(|| name.to_string());
    let setter = if setter.is_none() && !readonly { Some(default_property_setter(name)) } else { setter };
    (
        obj(vec![
            ("name", s(name)),
            ("type_encoding", type_encoding.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
            ("attributes", s(raw)),
            ("atomicity", s(atomicity)),
            ("getter", s(&getter)),
            ("setter", setter.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
            ("readonly", Json::Bool(readonly)),
            ("ivar", ivar.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
            ("copy", Json::Bool(copy)),
            ("retain", Json::Bool(retain)),
            ("weak", Json::Bool(weak)),
            ("dynamic", Json::Bool(dynamic)),
        ]),
        false,
    )
}

fn property_facet(bytes: &[u8], image: &LoadedImage, list_va: u64, budget: &mut usize) -> FacetList {
    if list_va == 0 {
        return FacetList { values: Vec::new(), incomplete: false };
    }
    let Some(entsize) = image.read_u32(bytes, list_va) else {
        return FacetList { values: Vec::new(), incomplete: true };
    };
    let Some(count_at) = list_va.checked_add(4) else {
        return FacetList { values: Vec::new(), incomplete: true };
    };
    let Some(count) = image.read_u32(bytes, count_at) else {
        return FacetList { values: Vec::new(), incomplete: true };
    };
    // property_list_t stores the entry size with no flag bits. A name and an
    // attribute pointer are required; a zero or short size is not a list.
    let pointer = if image.wide { 8u64 } else { 4 };
    let declared = u64::from(entsize);
    if declared < pointer.saturating_mul(2) || declared % pointer != 0 {
        return FacetList { values: Vec::new(), incomplete: true };
    }
    let stride = declared;
    let mut incomplete = count > 4096 || count as usize > *budget;
    let limit = (count as u64).min(4096).min(*budget as u64);
    let mut values = Vec::new();
    for index in 0..limit {
        let Some(slot) = index.checked_mul(stride).and_then(|delta| (8u64).checked_add(delta)).and_then(|delta| list_va.checked_add(delta)) else {
            incomplete = true;
            break;
        };
        let Some(name_va) = image.read_ptr(bytes, slot).filter(|value| *value != 0) else {
            incomplete = true;
            continue;
        };
        let Some(name) = image.cstr(bytes, name_va) else {
            incomplete = true;
            continue;
        };
        let Some(attr_at) = slot.checked_add(pointer) else {
            incomplete = true;
            continue;
        };
        let attributes = match image.read_ptr(bytes, attr_at) {
            Some(va) if va != 0 => image.cstr(bytes, va),
            _ => None,
        };
        if *budget == 0 {
            incomplete = true;
            break;
        }
        *budget -= 1;
        let (record, missing) = property_record(&name, attributes.as_deref());
        if missing {
            incomplete = true;
        }
        values.push(record);
    }
    FacetList { values, incomplete }
}

fn class_name(bytes: &[u8], image: &LoadedImage, class_va: u64) -> Option<String> {
    let data_off = if image.wide { 32 } else { 16 };
    let name_off = if image.wide { 24 } else { 16 };
    let data_at = class_va.checked_add(data_off)?;
    let data = image.read_ptr(bytes, data_at)? & if image.wide { 0x0000_7fff_ffff_fff8 } else { 0xffff_fffc };
    let name_at = data.checked_add(name_off)?;
    let name_va = image.read_ptr(bytes, name_at)?;
    image.cstr(bytes, name_va)
}

struct MethodList {
    rows: Vec<MethodRow>,
    capped: bool,
    unreadable: bool,
    types_unreadable: bool,
}

fn read_methods(
    bytes: &[u8],
    image: &LoadedImage,
    list_va: u64,
    class_name: &str,
    category: Option<&str>,
    method_type: &str,
    path: &str,
    sha: &str,
    budget: &mut usize,
) -> MethodList {
    let Some(entsize) = image.read_u32(bytes, list_va) else {
        return MethodList { rows: Vec::new(), capped: false, unreadable: true, types_unreadable: false };
    };
    let Some(count_at) = list_va.checked_add(4) else {
        return MethodList { rows: Vec::new(), capped: false, unreadable: true, types_unreadable: false };
    };
    let Some(count) = image.read_u32(bytes, count_at) else {
        return MethodList { rows: Vec::new(), capped: false, unreadable: true, types_unreadable: false };
    };
    // method_list_t keeps flags in the low 2 bits and the high 16 bits.
    // The remaining bits are the entry size used to index each method.
    const METHOD_LIST_FLAG_MASK: u32 = 0xffff_0003;
    let relative = entsize & 0x8000_0000 != 0;
    // Shared-cache images store the selector text at the relative target.
    // Every other image stores a selector reference there.
    let direct_selectors = relative && image_is_shared_cache(image, bytes);
    let declared = u64::from(entsize & !METHOD_LIST_FLAG_MASK);
    let minimum = if relative { 12 } else if image.wide { 24 } else { 12 };
    if declared < minimum {
        return MethodList { rows: Vec::new(), capped: false, unreadable: true, types_unreadable: false };
    }
    let stride = declared;
    let mut capped = count > 4096 || count as usize > *budget;
    let mut unreadable = false;
    let mut types_unreadable = false;
    let limit = (count as usize).min(4096).min(*budget);
    let mut rows = Vec::new();
    for index in 0..limit {
        let Some(method_va) = (index as u64).checked_mul(stride).and_then(|delta| (8u64).checked_add(delta)).and_then(|delta| list_va.checked_add(delta)) else {
            capped = true;
            break;
        };
        let (selector, address, type_encoding, imp_unreadable, type_missing) = if relative {
            let Some(name_rel) = image.read_i32(bytes, method_va) else {
                unreadable = true;
                continue;
            };
            let Some(types_at) = method_va.checked_add(4) else {
                unreadable = true;
                continue;
            };
            let Some(types_rel) = image.read_i32(bytes, types_at) else {
                unreadable = true;
                continue;
            };
            let Some(imp_at) = method_va.checked_add(8) else {
                unreadable = true;
                continue;
            };
            let Some(imp_rel) = image.read_i32(bytes, imp_at) else {
                unreadable = true;
                continue;
            };
            let Some(name_va) = method_va.checked_add_signed(name_rel as i64) else {
                unreadable = true;
                continue;
            };
            let imp_va = if imp_rel == 0 {
                Some(0)
            } else {
                imp_at.checked_add_signed(imp_rel as i64)
            };
            let imp_unreadable = imp_va.is_none();
            if imp_unreadable {
                unreadable = true;
            }
            let imp_va = imp_va.unwrap_or(0);
            let (type_encoding, type_missing) = relative_type_encoding(image, bytes, types_at, types_rel);
            if type_missing {
                types_unreadable = true;
            }
            (
                relative_method_name(image, bytes, name_va, direct_selectors),
                if imp_va == 0 { None } else { Some(imp_va) },
                type_encoding,
                imp_unreadable,
                type_missing,
            )
        } else {
            let Some(name_va) = image.read_ptr(bytes, method_va).filter(|value| *value != 0) else {
                unreadable = true;
                continue;
            };
            let types_off = if image.wide { 8 } else { 4 };
            let imp_off = if image.wide { 16 } else { 8 };
            let imp_va = method_va.checked_add(imp_off).and_then(|va| image.read_ptr(bytes, va));
            let imp_unreadable = imp_va.is_none();
            if imp_unreadable {
                unreadable = true;
            }
            let imp_va = imp_va.unwrap_or(0);
            let (type_encoding, type_missing) = absolute_type_encoding(image, bytes, method_va, types_off);
            if type_missing {
                types_unreadable = true;
            }
            (
                image.cstr(bytes, name_va),
                if imp_va == 0 { None } else { Some(imp_va) },
                type_encoding,
                imp_unreadable,
                type_missing,
            )
        };
        let Some(selector) = selector else {
            unreadable = true;
            continue;
        };
        let file_off = image.file_offset(method_va);
        let mut method_reasons = Vec::new();
        if type_missing {
            method_reasons.push("method_type_encoding_was_not_readable");
        }
        if imp_unreadable {
            method_reasons.push("implementation_was_not_readable");
        }
        let method_partial = !method_reasons.is_empty();
        let mut fields = vec![
            ("class_name", s(class_name)),
            ("selector", s(&selector)),
            ("method_type", s(method_type)),
            ("type_encoding", type_encoding.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
            ("implementation_address", address.map(hex_addr).as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
            ("location", location_json(Some(&hex_addr(method_va)), file_off)),
            (
                "decode",
                obj(vec![
                    ("status", s(if method_partial { "partial" } else { "decoded" })),
                    ("reason", if method_partial { s(&method_reasons.join("; ")) } else { Json::Null }),
                ]),
            ),
            (
                "evidence",
                Json::Arr(vec![binary_evidence(path, sha, method_va, file_off, &format!("Objective-C method {selector}"))]),
            ),
        ];
        if let Some(category) = category {
            fields.push(("category", s(category)));
        }
        rows.push(MethodRow {
            selector,
            method_type: method_type.to_string(),
            address: address.filter(|value| *value <= MAX_SAFE),
            type_encoding,
            json: obj(fields),
        });
        *budget = budget.saturating_sub(1);
    }
    MethodList { rows, capped, unreadable, types_unreadable }
}

fn image_is_shared_cache(image: &LoadedImage, bytes: &[u8]) -> bool {
    let Some(flags_at) = image.slice_offset.checked_add(24) else {
        return false;
    };
    let Ok(flags_at) = usize::try_from(flags_at) else {
        return false;
    };
    read_u32_raw(bytes, flags_at, image.little).is_some_and(|flags| flags & 0x8000_0000 != 0)
}

fn relative_method_name(image: &LoadedImage, bytes: &[u8], name_va: u64, direct: bool) -> Option<String> {
    if direct {
        return image.cstr(bytes, name_va);
    }
    // The relative target is a selector reference: a pointer-sized cell.
    // Load it with the same pointer read used for every other slot.
    let selector_va = image.read_ptr(bytes, name_va).filter(|value| *value != 0)?;
    image.cstr(bytes, selector_va)
}

fn relative_type_encoding(image: &LoadedImage, bytes: &[u8], types_at: u64, types_rel: i32) -> (Option<String>, bool) {
    if types_rel == 0 {
        return (None, true);
    }
    let Some(types_va) = types_at.checked_add_signed(types_rel as i64) else {
        return (None, true);
    };
    match image.cstr(bytes, types_va) {
        Some(text) => (Some(text), false),
        None => (None, true),
    }
}

fn absolute_type_encoding(image: &LoadedImage, bytes: &[u8], method_va: u64, types_off: u64) -> (Option<String>, bool) {
    let Some(types_va) = method_va.checked_add(types_off).and_then(|va| image.read_ptr(bytes, va)) else {
        return (None, true);
    };
    if types_va == 0 {
        return (None, true);
    }
    match image.cstr(bytes, types_va) {
        Some(text) => (Some(text), false),
        None => (None, true),
    }
}

struct IvarList {
    rows: Vec<Json>,
    capped: bool,
    failed: u64,
}

fn read_ivars(
    bytes: &[u8],
    image: &LoadedImage,
    list_va: u64,
    class_name: &str,
    path: &str,
    sha: &str,
    budget: &mut usize,
) -> IvarList {
    let fail = |failed| IvarList { rows: Vec::new(), capped: false, failed };
    let Some(count_at) = list_va.checked_add(4) else {
        return fail(1);
    };
    let Some(entsize_word) = image.read_u32(bytes, list_va) else {
        return fail(1);
    };
    let Some(count) = image.read_u32(bytes, count_at) else {
        return fail(1);
    };
    let published = if image.wide { 32u64 } else { 20 };
    let stride = (entsize_word & !3) as u64;
    if stride < published || stride > 256 {
        return fail(1);
    }
    let mut capped = count > 4096 || count as usize > *budget;
    let limit = (count as usize).min(4096).min(*budget);
    if (count as u64) > limit as u64 {
        capped = true;
    }
    let name_off = if image.wide { 8u64 } else { 4 };
    let type_off = if image.wide { 16u64 } else { 8 };
    let size_off = if image.wide { 28u64 } else { 16 };
    let mut rows = Vec::new();
    let mut failed = 0u64;
    for index in 0..limit {
        let Some(ivar_va) = (index as u64).checked_mul(stride).and_then(|delta| (8u64).checked_add(delta)).and_then(|delta| list_va.checked_add(delta)) else {
            capped = true;
            failed = failed.saturating_add(1);
            break;
        };
        let Some(name_at) = ivar_va.checked_add(name_off) else {
            failed = failed.saturating_add(1);
            continue;
        };
        let Some(name_va) = image.read_ptr(bytes, name_at).filter(|value| *value != 0) else {
            failed = failed.saturating_add(1);
            continue;
        };
        let Some(name) = image.cstr(bytes, name_va) else {
            failed = failed.saturating_add(1);
            continue;
        };
        let type_at = ivar_va.checked_add(type_off);
        let type_ptr = type_at.and_then(|va| image.read_ptr(bytes, va));
        if type_at.is_none() || type_ptr.is_none() {
            failed = failed.saturating_add(1);
        }
        let type_encoding = type_ptr.filter(|value| *value != 0).and_then(|va| image.cstr(bytes, va));
        if type_ptr.is_some_and(|value| value != 0) && type_encoding.is_none() {
            failed = failed.saturating_add(1);
        }
        let size_at = ivar_va.checked_add(size_off);
        let size = size_at.and_then(|va| image.read_u32(bytes, va));
        if size_at.is_none() || size.is_none() {
            failed = failed.saturating_add(1);
        }
        let file_off = image.file_offset(ivar_va);
        rows.push(obj(vec![
            ("class_name", s(class_name)),
            ("name", s(&name)),
            ("type_encoding", type_encoding.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
            ("offset", Json::Null),
            ("size", size.map(|value| n(value as u64)).unwrap_or(Json::Null)),
            ("alignment", Json::Null),
            ("location", location_json(Some(&hex_addr(ivar_va)), file_off)),
            ("decode", obj(vec![("status", s("partial")), ("reason", s("ivar_offset_word_was_not_dereferenced"))])),
            (
                "evidence",
                Json::Arr(vec![binary_evidence(path, sha, ivar_va, file_off, &format!("Objective-C ivar {name}"))]),
            ),
        ]));
        *budget = budget.saturating_sub(1);
    }
    IvarList { rows, capped, failed }
}

fn decode_protocols(
    bytes: &[u8],
    image: &LoadedImage,
    section: &SectionRef,
    path: &str,
    sha: &str,
    max_records: usize,
    used: &mut usize,
    protocols: &mut Vec<Json>,
    records: &mut Vec<Json>,
    examined: &mut u64,
    decoded: &mut u64,
    budget: &mut usize,
    list_fault: &mut bool,
) {
    let width = if image.wide { 8 } else { 4 };
    if section.truncated || section.size % width != 0 {
        *list_fault = true;
    }
    let raw = section.size / width;
    let count = raw.min(max_records as u64).min(*budget as u64);
    if raw > count {
        *list_fault = true;
    }
    for index in 0..count {
        if *used >= max_records || *budget == 0 {
            *list_fault = true;
            break;
        }
        *examined += 1;
        let Some(slot) = index.checked_mul(width).and_then(|delta| section.addr.checked_add(delta)) else {
            *list_fault = true;
            break;
        };
        let protocol_va = match image.read_ptr(bytes, slot) {
            None => {
                *list_fault = true;
                continue;
            }
            Some(0) => continue,
            Some(value) => value,
        };
        let size_va = protocol_va.checked_add(64);
        if image.wide && size_va.and_then(|va| image.read_u32(bytes, va)).unwrap_or(0) < 72 {
            *list_fault = true;
            continue;
        }
        let Some(name_at) = protocol_va.checked_add(if image.wide { 8 } else { 4 }) else {
            *list_fault = true;
            continue;
        };
        let Some(name_va) = image.read_ptr(bytes, name_at).filter(|value| *value != 0) else {
            *list_fault = true;
            continue;
        };
        let Some(name) = image.cstr(bytes, name_va) else {
            *list_fault = true;
            continue;
        };
        *used += 1;
        *budget = budget.saturating_sub(1);
        // The protocol name was read. Its method and property lists were not
        // expanded, so the record stays partial and does not count as decoded.
        let _ = decoded;
        let file_off = image.file_offset(protocol_va);
        protocols.push(obj(vec![
            ("name", s(&name)),
            ("methods", Json::Arr(Vec::new())),
            ("optional_methods", Json::Arr(Vec::new())),
            ("properties", Json::Arr(Vec::new())),
        ]));
        records.push(obj(vec![
            ("name", s(&name)),
            ("adopted_protocols", Json::Arr(Vec::new())),
            ("methods", Json::Arr(Vec::new())),
            ("optional_methods", Json::Arr(Vec::new())),
            ("location", location_json(Some(&hex_addr(protocol_va)), file_off)),
            ("decode", obj(vec![("status", s("partial")), ("reason", s("protocol_method_lists_were_not_expanded"))])),
            (
                "evidence",
                Json::Arr(vec![binary_evidence(path, sha, protocol_va, file_off, &format!("Objective-C protocol {name}"))]),
            ),
        ]));
    }
}

fn decode_categories(
    bytes: &[u8],
    image: &LoadedImage,
    section: &SectionRef,
    path: &str,
    sha: &str,
    max_records: usize,
    used: &mut usize,
    categories: &mut Vec<Json>,
    methods: &mut Vec<Json>,
    examined: &mut u64,
    decoded: &mut u64,
    budget: &mut usize,
    list_fault: &mut bool,
) {
    let width = if image.wide { 8 } else { 4 };
    if section.truncated || section.size % width != 0 {
        *list_fault = true;
    }
    let raw = section.size / width;
    let count = raw.min(max_records as u64);
    if raw > count {
        *list_fault = true;
    }
    for index in 0..count {
        if *used >= max_records {
            *list_fault = true;
            break;
        }
        *examined += 1;
        let Some(slot) = index.checked_mul(width).and_then(|delta| section.addr.checked_add(delta)) else {
            *list_fault = true;
            break;
        };
        let category_va = match image.read_ptr(bytes, slot) {
            None => {
                *list_fault = true;
                continue;
            }
            Some(0) => continue,
            Some(value) => value,
        };
        let Some(name_va) = image.read_ptr(bytes, category_va).filter(|value| *value != 0) else {
            *list_fault = true;
            continue;
        };
        let Some(name) = image.cstr(bytes, name_va) else {
            *list_fault = true;
            continue;
        };
        let class_read = category_va.checked_add(width).and_then(|va| image.read_ptr(bytes, va));
        let instance_read = width.checked_mul(2).and_then(|delta| category_va.checked_add(delta)).and_then(|va| image.read_ptr(bytes, va));
        let class_methods_read = width.checked_mul(3).and_then(|delta| category_va.checked_add(delta)).and_then(|va| image.read_ptr(bytes, va));
        let protocol_read = width.checked_mul(4).and_then(|delta| category_va.checked_add(delta)).and_then(|va| image.read_ptr(bytes, va));
        let property_read = width.checked_mul(5).and_then(|delta| category_va.checked_add(delta)).and_then(|va| image.read_ptr(bytes, va));
        let fields_unreadable = class_read.is_none()
            || instance_read.is_none()
            || class_methods_read.is_none()
            || protocol_read.is_none()
            || property_read.is_none();
        let class_va = class_read.unwrap_or(0);
        let resolved_class = if class_va == 0 { None } else { class_name(bytes, image, class_va) };
        let class_target_unreadable = class_va != 0 && resolved_class.is_none();
        let (class_name, class_source) = if class_va == 0 {
            (None, "unresolved")
        } else if let Some(class_name) = resolved_class {
            (Some(class_name), "local")
        } else {
            (None, "unresolved")
        };
        let instance_va = instance_read.unwrap_or(0);
        let class_methods_va = class_methods_read.unwrap_or(0);
        let protocol_va = protocol_read.unwrap_or(0);
        let property_va = property_read.unwrap_or(0);
        let owner = class_name.clone().unwrap_or_default();
        let mut instance_names = Vec::new();
        let mut class_names = Vec::new();
        let mut truncated = false;
        let mut unreadable = false;
        let mut types_unreadable = false;
        // A null class pointer is an unresolved (missing or weak-linked) class.
        // Its method lists are still part of the category and are decoded.
        let class_missing = class_va == 0;
        if instance_va != 0 && (class_missing || !owner.is_empty()) {
            let list = read_methods(bytes, image, instance_va, &owner, Some(&name), "instance", path, sha, budget);
            truncated |= list.capped;
            unreadable |= list.unreadable;
            types_unreadable |= list.types_unreadable;
            for method in list.rows {
                instance_names.push(s(&method.selector));
                methods.push(method.json);
            }
        }
        if class_methods_va != 0 && (class_missing || !owner.is_empty()) {
            let list = read_methods(bytes, image, class_methods_va, &owner, Some(&name), "class", path, sha, budget);
            truncated |= list.capped;
            unreadable |= list.unreadable;
            types_unreadable |= list.types_unreadable;
            for method in list.rows {
                class_names.push(s(&method.selector));
                methods.push(method.json);
            }
        }
        let protocols = protocol_facet(bytes, image, protocol_va, budget);
        let properties = property_facet(bytes, image, property_va, budget);
        let mut reasons = Vec::new();
        if fields_unreadable {
            reasons.push("category_fields_were_not_readable");
        }
        if class_target_unreadable {
            reasons.push("category_class_name_was_not_readable");
        }
        if truncated {
            reasons.push("method_or_ivar_list_exceeded_the_record_cap");
        }
        if unreadable {
            reasons.push("method_names_were_not_readable");
        }
        if types_unreadable {
            reasons.push("method_type_encodings_were_not_readable");
        }
        if protocols.incomplete {
            reasons.push("protocols_were_not_decoded");
        }
        if properties.incomplete {
            reasons.push("properties_were_not_decoded");
        }
        let complete = reasons.is_empty();
        *used += 1;
        if complete {
            *decoded += 1;
        }
        let file_off = image.file_offset(category_va);
        categories.push(obj(vec![
            ("name", s(&name)),
            ("class_name", class_name.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
            ("class_source", s(class_source)),
            ("instance_methods", Json::Arr(instance_names)),
            ("class_methods", Json::Arr(class_names)),
            ("protocols", Json::Arr(protocols.values)),
            ("properties", Json::Arr(properties.values)),
            ("location", location_json(Some(&hex_addr(category_va)), file_off)),
            (
                "decode",
                obj(vec![
                    ("status", s(if complete { "decoded" } else { "partial" })),
                    ("reason", if complete { Json::Null } else { s(&reasons.join("; ")) }),
                ]),
            ),
            (
                "evidence",
                Json::Arr(vec![binary_evidence(path, sha, category_va, file_off, &format!("Objective-C category {name}"))]),
            ),
        ]));
    }
}

#[derive(Clone, Debug)]
pub struct SectionRef {
    pub name: String,
    pub segment: String,
    pub addr: u64,
    pub size: u64,
    pub file_offset: u64,
    pub truncated: bool,
}

#[derive(Clone, Debug)]
pub struct ImageSymbol {
    pub address: u64,
    pub name: String,
    pub defined: bool,
}

#[derive(Clone, Debug)]
pub struct LoadedImage {
    pub little: bool,
    pub wide: bool,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub architecture: Option<&'static str>,
    pub slice_offset: u64,
    pub slice_length: u64,
    pub container: &'static str,
    pub container_table_sha256: Option<String>,
    pub sections: Vec<SectionRef>,
    pub symbols: Vec<ImageSymbol>,
    pub symbols_truncated: bool,
    segments: Vec<SegmentMap>,
}

#[derive(Clone, Debug)]
struct SegmentMap {
    vmaddr: u64,
    filesize: u64,
    fileoff: u64,
}

impl LoadedImage {
    pub fn section(&self, name: &str) -> Option<&SectionRef> {
        self.sections.iter().find(|section| section.name == name)
    }

    pub fn file_offset(&self, va: u64) -> Option<u64> {
        self.mapped_offset(va, 1)
    }

    fn mapped_offset(&self, va: u64, len: u64) -> Option<u64> {
        if len == 0 {
            return None;
        }
        let slice_end = self.slice_offset.checked_add(self.slice_length)?;
        for segment in &self.segments {
            if va < segment.vmaddr {
                continue;
            }
            let delta = va.checked_sub(segment.vmaddr)?;
            if delta >= segment.filesize {
                continue;
            }
            let room = segment.filesize - delta;
            if len > room {
                continue;
            }
            let relative = segment.fileoff.checked_add(delta)?;
            let absolute = self.slice_offset.checked_add(relative)?;
            let absolute_end = absolute.checked_add(len)?;
            if absolute < self.slice_offset || absolute_end > slice_end {
                continue;
            }
            if absolute > usize::MAX as u64 {
                continue;
            }
            return Some(absolute);
        }
        None
    }

    pub fn read_u32(&self, bytes: &[u8], va: u64) -> Option<u32> {
        let offset = self.mapped_offset(va, 4)? as usize;
        let end = offset.checked_add(4)?;
        let raw = bytes.get(offset..end)?;
        Some(if self.little { u32::from_le_bytes(raw.try_into().ok()?) } else { u32::from_be_bytes(raw.try_into().ok()?) })
    }

    pub fn read_u64(&self, bytes: &[u8], va: u64) -> Option<u64> {
        let offset = self.mapped_offset(va, 8)? as usize;
        let end = offset.checked_add(8)?;
        let raw = bytes.get(offset..end)?;
        Some(if self.little { u64::from_le_bytes(raw.try_into().ok()?) } else { u64::from_be_bytes(raw.try_into().ok()?) })
    }

    pub fn read_i32(&self, bytes: &[u8], va: u64) -> Option<i32> {
        Some(self.read_u32(bytes, va)? as i32)
    }

    pub fn read_ptr(&self, bytes: &[u8], va: u64) -> Option<u64> {
        if self.wide { self.read_u64(bytes, va) } else { self.read_u32(bytes, va).map(|value| value as u64) }
    }

    fn mapped_limit(&self, va: u64) -> Option<usize> {
        let slice_end = self.slice_offset.checked_add(self.slice_length)?;
        for segment in &self.segments {
            if va < segment.vmaddr {
                continue;
            }
            let delta = va.checked_sub(segment.vmaddr)?;
            if delta >= segment.filesize {
                continue;
            }
            let relative = segment.fileoff.checked_add(delta)?;
            let absolute = self.slice_offset.checked_add(relative)?;
            if absolute < self.slice_offset || absolute >= slice_end || absolute > usize::MAX as u64 {
                continue;
            }
            let room = segment.filesize - delta;
            let segment_end = absolute.checked_add(room)?;
            let end = segment_end.min(slice_end);
            if end > usize::MAX as u64 || absolute >= end {
                continue;
            }
            return Some(end as usize);
        }
        None
    }

    pub fn cstr(&self, bytes: &[u8], va: u64) -> Option<String> {
        if va == 0 {
            return None;
        }
        let start = self.file_offset(va)? as usize;
        let end_limit = self.mapped_limit(va)?;
        if start >= bytes.len() || start >= end_limit {
            return None;
        }
        let limit = bytes.len().min(end_limit).min(start.saturating_add(4096));
        let end = (start..limit).find(|index| bytes[*index] == 0)?;
        if end - start >= 4096 {
            return None;
        }
        let text = std::str::from_utf8(&bytes[start..end]).ok()?;
        if text.is_empty() { None } else { Some(text.to_string()) }
    }
}

pub fn load_image(bytes: &[u8], architecture: Option<&str>) -> Result<LoadedImage, String> {
    load_image_limited(bytes, architecture, MAX_RECORDS as usize)
}

fn load_image_limited(bytes: &[u8], architecture: Option<&str>, max_symbols: usize) -> Result<LoadedImage, String> {
    if bytes.len() < 8 {
        return Err("Image is not a Mach-O or universal Mach-O".into());
    }
    let le = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let be = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let (slice_offset, slice_length, container, table_sha) = if matches!(be, 0xCAFEBABE | 0xCAFEBABF) || matches!(le, 0xBEBAFECA | 0xBFBAFECA) {
        select_fat(bytes, architecture)?
    } else if matches!(le, 0xFEEDFACE | 0xFEEDFACF | 0xCEFAEDFE | 0xCFFAEDFE) {
        if let Some(architecture) = architecture {
            let header = parse_header(bytes, 0, bytes.len())?;
            if header.architecture != Some(architecture) {
                return Err("The requested architecture does not match this thin image".into());
            }
        }
        (0u64, bytes.len() as u64, "thin", None)
    } else {
        return Err("Image is not a Mach-O or universal Mach-O".into());
    };
    let slice_end = slice_offset.checked_add(slice_length).ok_or("Selected slice range overflows")?;
    if slice_end > bytes.len() as u64 {
        return Err("Selected slice extends past the image".into());
    }
    let slice_offset_usize = usize::try_from(slice_offset).map_err(|_| "Selected slice offset does not fit".to_string())?;
    let slice_end_usize = usize::try_from(slice_end).map_err(|_| "Selected slice end does not fit".to_string())?;
    let header = parse_header(bytes, slice_offset_usize, slice_end_usize)?;
    if let Some(architecture) = architecture {
        if header.architecture != Some(architecture) {
            return Err(format!("The requested architecture {architecture} was not selected"));
        }
    }
    let mut image = LoadedImage {
        little: header.little,
        wide: header.wide,
        cpu_type: header.cpu_type,
        cpu_subtype: header.cpu_subtype,
        architecture: header.architecture,
        slice_offset,
        slice_length,
        container,
        container_table_sha256: table_sha,
        sections: Vec::new(),
        symbols: Vec::new(),
        symbols_truncated: false,
        segments: Vec::new(),
    };
    let mut symtab = None;
    let Some(mut cursor) = slice_offset_usize.checked_add(header.header_size) else {
        return Err("Mach-O header extends past the selected slice".into());
    };
    if cursor > slice_end_usize {
        return Err("Mach-O header extends past the selected slice".into());
    }
    let Some(commands_end) = cursor.checked_add(header.sizeofcmds as usize) else {
        return Err("Mach-O load commands extend past the selected slice".into());
    };
    if commands_end > slice_end_usize {
        return Err("Mach-O load commands extend past the selected slice".into());
    }
    for _ in 0..header.ncmds {
        let Some(header_end) = cursor.checked_add(8) else {
            return Err("Mach-O load command is truncated".into());
        };
        if header_end > commands_end {
            return Err("Mach-O load command is truncated".into());
        }
        let cmd = read_u32_raw(bytes, cursor, header.little).ok_or("Truncated load command")?;
        let size = read_u32_raw(bytes, cursor + 4, header.little).ok_or("Truncated load command")? as usize;
        let Some(command_end) = cursor.checked_add(size) else {
            return Err("Mach-O load command size is out of range".into());
        };
        if size < 8 || command_end > commands_end {
            return Err("Mach-O load command size is out of range".into());
        }
        let base = cmd & 0x7fff_ffff;
        if base == 0x1 || base == 0x19 {
            read_segment(bytes, cursor, size, header.little, base == 0x19, slice_offset, &mut image)?;
        } else if base == 0x2 && size >= 24 {
            let symoff = read_u32_raw(bytes, cursor + 8, header.little).ok_or("Truncated symbol table command")?;
            let nsyms = read_u32_raw(bytes, cursor + 12, header.little).ok_or("Truncated symbol table command")?;
            let stroff = read_u32_raw(bytes, cursor + 16, header.little).ok_or("Truncated symbol table command")?;
            let strsize = read_u32_raw(bytes, cursor + 20, header.little).ok_or("Truncated symbol table command")?;
            symtab = Some((symoff, nsyms, stroff, strsize));
        }
        cursor += size;
    }
    if let Some((symoff, nsyms, stroff, strsize)) = symtab {
        let (symbols, truncated) = read_symbols(
            bytes,
            slice_offset,
            slice_length,
            header.little,
            header.wide,
            symoff,
            nsyms,
            stroff,
            strsize,
            max_symbols,
        );
        image.symbols = symbols;
        image.symbols_truncated = truncated;
    }
    Ok(image)
}

struct HeaderFacts {
    little: bool,
    wide: bool,
    cpu_type: u32,
    cpu_subtype: u32,
    architecture: Option<&'static str>,
    ncmds: u32,
    sizeofcmds: u32,
    header_size: usize,
}

fn parse_header(bytes: &[u8], offset: usize, limit: usize) -> Result<HeaderFacts, String> {
    let magic_end = offset.checked_add(4).ok_or("Truncated Mach-O header")?;
    let magic = u32::from_le_bytes(bytes.get(offset..magic_end).ok_or("Truncated Mach-O header")?.try_into().unwrap());
    let (little, wide) = match magic {
        0xFEEDFACE => (true, false),
        0xFEEDFACF => (true, true),
        0xCEFAEDFE => (false, false),
        0xCFFAEDFE => (false, true),
        _ => return Err("Selected slice is not a Mach-O image".into()),
    };
    let header_size = if wide { 32 } else { 28 };
    let Some(header_end) = offset.checked_add(header_size) else {
        return Err("Truncated Mach-O header".into());
    };
    if header_end > bytes.len() || header_end > limit {
        return Err("Mach-O header extends past the selected slice".into());
    }
    let cpu_type = read_u32_raw(bytes, offset + 4, little).unwrap();
    let cpu_subtype = read_u32_raw(bytes, offset + 8, little).unwrap();
    Ok(HeaderFacts {
        little,
        wide,
        cpu_type,
        cpu_subtype,
        architecture: architecture_name(cpu_type),
        ncmds: read_u32_raw(bytes, offset + 16, little).unwrap(),
        sizeofcmds: read_u32_raw(bytes, offset + 20, little).unwrap(),
        header_size,
    })
}

fn select_fat(bytes: &[u8], architecture: Option<&str>) -> Result<(u64, u64, &'static str, Option<String>), String> {
    let magic_be = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let magic_le = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let (little, wide) = match magic_be {
        0xCAFEBABE => (false, false),
        0xCAFEBABF => (false, true),
        _ => match magic_le {
            0xCAFEBABE => (true, false),
            0xCAFEBABF => (true, true),
            _ => return Err("Image is not a universal Mach-O".into()),
        },
    };
    let count = read_u32_raw(bytes, 4, little).ok_or("Truncated universal header")?;
    let stride = if wide { 32 } else { 20 };
    let Some(table_bytes) = (count as usize).checked_mul(stride) else {
        return Err("Universal architecture table is truncated".into());
    };
    let Some(table_end) = table_bytes.checked_add(8) else {
        return Err("Universal architecture table is truncated".into());
    };
    if table_end > bytes.len() {
        return Err("Universal architecture table is truncated".into());
    }
    let mut chosen = None;
    for index in 0..count {
        let at = 8 + index as usize * stride;
        let cpu = read_u32_raw(bytes, at, little).unwrap();
        let (offset, size) = if wide {
            (read_u64_raw(bytes, at + 8, little).unwrap_or(0), read_u64_raw(bytes, at + 16, little).unwrap_or(0))
        } else {
            (read_u32_raw(bytes, at + 8, little).unwrap() as u64, read_u32_raw(bytes, at + 12, little).unwrap() as u64)
        };
        let name = architecture_name(cpu);
        if architecture.is_none() && count == 1 || architecture == name {
            chosen = Some((offset, size, name));
            break;
        }
        if chosen.is_none() && architecture.is_none() && count == 1 {
            chosen = Some((offset, size, name));
        }
    }
    if count > 1 && architecture.is_none() {
        return Err("Universal image requires architecture".into());
    }
    let (offset, size, name) = chosen.ok_or("The requested architecture is not in this universal image")?;
    if name.is_none() && architecture.is_some() {
        return Err("The requested architecture is not in this universal image".into());
    }
    let end = offset.checked_add(size).ok_or("Universal slice range overflows")?;
    if end > bytes.len() as u64 {
        return Err("Universal slice extends past the image".into());
    }
    Ok((offset, size, "fat", Some(sha256_hex(&bytes[..table_end]))))
}

fn read_segment(
    bytes: &[u8],
    at: usize,
    size: usize,
    little: bool,
    wide: bool,
    slice_offset: u64,
    image: &mut LoadedImage,
) -> Result<(), String> {
    let need = if wide { 72 } else { 56 };
    if size < need {
        return Err("Mach-O segment command is truncated".into());
    }
    let (vmaddr, fileoff, filesize, nsects) = if wide {
        (
            read_u64_raw(bytes, at + 24, little).unwrap_or(0),
            read_u64_raw(bytes, at + 40, little).unwrap_or(0),
            read_u64_raw(bytes, at + 48, little).unwrap_or(0),
            read_u32_raw(bytes, at + 64, little).unwrap_or(0),
        )
    } else {
        (
            read_u32_raw(bytes, at + 24, little).unwrap_or(0) as u64,
            read_u32_raw(bytes, at + 32, little).unwrap_or(0) as u64,
            read_u32_raw(bytes, at + 36, little).unwrap_or(0) as u64,
            read_u32_raw(bytes, at + 48, little).unwrap_or(0),
        )
    };
    if let Some(slice_end) = slice_offset.checked_add(image.slice_length) {
        if let Some(absolute) = slice_offset.checked_add(fileoff) {
            if absolute < slice_end {
                let mapped = filesize.min(slice_end - absolute);
                image.segments.push(SegmentMap { vmaddr, filesize: mapped, fileoff });
            }
        }
    }
    let section_size = if wide { 80 } else { 68 };
    let Some(mut section_at) = at.checked_add(need) else {
        return Err("Mach-O section list is truncated".into());
    };
    let Some(command_end) = at.checked_add(size) else {
        return Err("Mach-O section list is truncated".into());
    };
    for _ in 0..nsects {
        let Some(section_end) = section_at.checked_add(section_size) else {
            return Err("Mach-O section list is truncated".into());
        };
        if section_end > command_end {
            return Err("Mach-O section list is truncated".into());
        }
        let name = fixed_text(bytes, section_at, 16);
        let segment = fixed_text(bytes, section_at + 16, 16);
        let (addr, sect_size, offset) = if wide {
            (
                read_u64_raw(bytes, section_at + 32, little).unwrap_or(0),
                read_u64_raw(bytes, section_at + 40, little).unwrap_or(0),
                read_u32_raw(bytes, section_at + 48, little).unwrap_or(0) as u64,
            )
        } else {
            (
                read_u32_raw(bytes, section_at + 32, little).unwrap_or(0) as u64,
                read_u32_raw(bytes, section_at + 36, little).unwrap_or(0) as u64,
                read_u32_raw(bytes, section_at + 40, little).unwrap_or(0) as u64,
            )
        };
        let Some(slice_end) = slice_offset.checked_add(image.slice_length) else {
            section_at += section_size;
            continue;
        };
        let Some(stored) = slice_offset.checked_add(offset) else {
            section_at += section_size;
            continue;
        };
        if stored >= slice_end {
            section_at += section_size;
            continue;
        }
        let declared_end = stored.checked_add(sect_size);
        let (kept, truncated) = match declared_end {
            Some(end) if end <= slice_end => (sect_size, false),
            _ => (slice_end - stored, true),
        };
        image.sections.push(SectionRef {
            name,
            segment,
            addr,
            size: kept,
            file_offset: stored,
            truncated,
        });
        section_at += section_size;
    }
    Ok(())
}

fn read_symbols(
    bytes: &[u8],
    slice_offset: u64,
    slice_length: u64,
    little: bool,
    wide: bool,
    symoff: u32,
    nsyms: u32,
    stroff: u32,
    strsize: u32,
    max_records: usize,
) -> (Vec<ImageSymbol>, bool) {
    let declared = nsyms as usize;
    if declared == 0 {
        return (Vec::new(), string_table_is_short(bytes, slice_offset, slice_length, stroff, strsize));
    }
    let count = declared.min(max_records);
    if count == 0 {
        return (Vec::new(), true);
    }
    let workers = if count >= PARALLEL_SYMBOLS {
        std::thread::available_parallelism().map(|value| value.get()).unwrap_or(1).clamp(1, 8)
    } else {
        1
    };
    let (symbols, stopped) = read_symbols_with_workers(
        bytes,
        slice_offset,
        slice_length,
        little,
        wide,
        symoff,
        stroff,
        strsize,
        count,
        workers,
    );
    (symbols, declared > count || stopped)
}

fn read_symbols_with_workers(
    bytes: &[u8],
    slice_offset: u64,
    slice_length: u64,
    little: bool,
    wide: bool,
    symoff: u32,
    stroff: u32,
    strsize: u32,
    count: usize,
    workers: usize,
) -> (Vec<ImageSymbol>, bool) {
    let workers = workers.max(1);
    if workers == 1 || count < PARALLEL_SYMBOLS {
        return read_symbol_range(bytes, slice_offset, slice_length, little, wide, symoff, stroff, strsize, 0, count, SYMBOL_BYTE_BUDGET);
    }
    let chunk = (count + workers - 1) / workers;
    let share = (SYMBOL_BYTE_BUDGET / workers).max(1);
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for worker in 0..workers {
            let start = worker * chunk;
            if start >= count {
                break;
            }
            let end = (start + chunk).min(count);
            handles.push(scope.spawn(move || {
                read_symbol_range(
                    bytes,
                    slice_offset,
                    slice_length,
                    little,
                    wide,
                    symoff,
                    stroff,
                    strsize,
                    start,
                    end,
                    share,
                )
            }));
        }
        let mut symbols = Vec::new();
        let mut used = 0usize;
        let mut truncated = false;
        for handle in handles {
            let Ok((part, part_truncated)) = handle.join() else {
                truncated = true;
                continue;
            };
            truncated |= part_truncated;
            for symbol in part {
                if symbols.len() >= count {
                    return (symbols, true);
                }
                let next = used.saturating_add(symbol.name.len());
                if next > SYMBOL_BYTE_BUDGET {
                    return (symbols, true);
                }
                used = next;
                symbols.push(symbol);
            }
        }
        (symbols, truncated)
    })
}

fn string_table_is_short(bytes: &[u8], slice_offset: u64, slice_length: u64, stroff: u32, strsize: u32) -> bool {
    let Some(slice_end) = slice_offset.checked_add(slice_length) else {
        return true;
    };
    let available_end = slice_end.min(bytes.len() as u64);
    match string_table_bounds(slice_offset, available_end, stroff, strsize) {
        Some((_, _, short)) => short,
        None => true,
    }
}

fn string_table_bounds(slice_offset: u64, slice_end: u64, stroff: u32, strsize: u32) -> Option<(u64, u64, bool)> {
    let start = slice_offset.checked_add(u64::from(stroff))?;
    let declared_end = start.checked_add(u64::from(strsize))?;
    if start > slice_end {
        return Some((start, start, true));
    }
    Some((start, declared_end.min(slice_end), declared_end > slice_end))
}

fn read_symbol_range(
    bytes: &[u8],
    slice_offset: u64,
    slice_length: u64,
    little: bool,
    wide: bool,
    symoff: u32,
    stroff: u32,
    strsize: u32,
    begin: usize,
    end: usize,
    byte_budget: usize,
) -> (Vec<ImageSymbol>, bool) {
    let mut symbols = Vec::new();
    let mut used = 0usize;
    let mut truncated = false;
    let stride = if wide { 16 } else { 12 };
    let Some(slice_end_u) = slice_offset.checked_add(slice_length) else {
        return (symbols, true);
    };
    let slice_end = match usize::try_from(slice_end_u) {
        Ok(value) => value.min(bytes.len()),
        Err(_) => return (symbols, true),
    };
    let Some(slice_start) = usize::try_from(slice_offset).ok() else {
        return (symbols, true);
    };
    if slice_start > slice_end {
        return (symbols, true);
    }
    let Some((table_start_u, table_end_u, table_short)) = string_table_bounds(slice_offset, slice_end_u.min(bytes.len() as u64), stroff, strsize) else {
        return (symbols, true);
    };
    truncated |= table_short;
    let table_end = match usize::try_from(table_end_u) {
        Ok(value) => value.min(bytes.len()),
        Err(_) => return (symbols, true),
    };
    for index in begin..end {
        if used >= byte_budget {
            truncated = true;
            break;
        }
        let Some(at) = index
            .checked_mul(stride)
            .and_then(|delta| (symoff as usize).checked_add(delta))
            .and_then(|delta| slice_start.checked_add(delta))
        else {
            truncated = true;
            break;
        };
        let Some(at_end) = at.checked_add(stride) else {
            truncated = true;
            break;
        };
        if at_end > slice_end {
            truncated = true;
            break;
        }
        let Some(strx) = read_u32_raw(bytes, at, little) else {
            truncated = true;
            break;
        };
        let n_type = bytes[at + 4];
        if n_type & 0xe0 != 0 {
            continue;
        }
        let value = if wide {
            match read_u64_raw(bytes, at + 8, little) {
                Some(value) => value,
                None => {
                    truncated = true;
                    break;
                }
            }
        } else {
            match read_u32_raw(bytes, at + 8, little) {
                Some(value) => value as u64,
                None => {
                    truncated = true;
                    break;
                }
            }
        };
        let Some(string_at_u) = (stroff as u64).checked_add(strx as u64).and_then(|delta| slice_offset.checked_add(delta)) else {
            truncated = true;
            continue;
        };
        if string_at_u < table_start_u || string_at_u >= table_end_u {
            truncated = true;
            continue;
        }
        let Some(string_at) = usize::try_from(string_at_u).ok() else {
            truncated = true;
            continue;
        };
        if string_at >= table_end || string_at >= bytes.len() {
            truncated = true;
            continue;
        }
        let limit = table_end.min(bytes.len()).min(string_at.saturating_add(4096));
        let Some(nul) = (string_at..limit).find(|index| bytes[*index] == 0) else {
            truncated = true;
            continue;
        };
        let Ok(name) = std::str::from_utf8(&bytes[string_at..nul]) else {
            truncated = true;
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let next = used.saturating_add(name.len());
        if next > byte_budget {
            truncated = true;
            break;
        }
        used = next;
        symbols.push(ImageSymbol {
            address: value,
            name: name.to_string(),
            defined: n_type & 0x0e == 0x0e,
        });
    }
    (symbols, truncated)
}

fn architecture_name(cpu: u32) -> Option<&'static str> {
    match cpu {
        7 => Some("x86"),
        0x0100_0007 => Some("x86_64"),
        12 => Some("arm"),
        0x0100_000c => Some("arm64"),
        0x0200_000c => Some("arm64_32"),
        _ => None,
    }
}

pub fn read_bounded(path: &str, max_input: u64) -> Result<Vec<u8>, String> {
    if path.is_empty() || path.contains('\0') {
        return Err("Image path is empty".into());
    }
    let candidate = Path::new(path);
    let linked = fs::symlink_metadata(candidate).map_err(|error| format!("Cannot read image: {error}"))?;
    if linked.file_type().is_symlink() {
        let target = fs::canonicalize(candidate).map_err(|error| format!("Cannot read image: {error}"))?;
        let target_meta = fs::metadata(&target).map_err(|error| format!("Cannot read image: {error}"))?;
        if !target_meta.is_file() {
            return Err("Image path is not a regular file".into());
        }
    } else if !linked.is_file() {
        return Err("Image path is not a regular file".into());
    }
    let meta = fs::metadata(candidate).map_err(|error| format!("Cannot read image: {error}"))?;
    if !meta.is_file() {
        return Err("Image path is not a regular file".into());
    }
    let len = meta.len();
    if len > max_input {
        return Err(format!("Image is {len} bytes, above the {max_input} byte read budget"));
    }
    let mut file = fs::File::open(candidate).map_err(|error| format!("Cannot read image: {error}"))?;
    let mut buf = Vec::new();
    let cap = max_input.min(usize::MAX as u64);
    file.by_ref().take(cap).read_to_end(&mut buf).map_err(|error| format!("Cannot read image: {error}"))?;
    if buf.len() as u64 > max_input {
        return Err(format!("Image is {} bytes, above the {max_input} byte read budget", buf.len()));
    }
    Ok(buf)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(data);
    hash.finish().iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    filled: usize,
    bits: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            buffer: [0; 64],
            filled: 0,
            bits: 0,
        }
    }
    fn update(&mut self, data: &[u8]) {
        for &byte in data {
            self.buffer[self.filled] = byte;
            self.filled += 1;
            self.bits = self.bits.wrapping_add(8);
            if self.filled == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.filled = 0;
            }
        }
    }
    fn finish(mut self) -> [u8; 32] {
        let bits = self.bits;
        self.update(&[0x80]);
        while self.filled != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 32];
        for (index, word) in self.state.iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
    fn compress(&mut self, block: &[u8]) {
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
        let mut a = self.state;
        for index in 0..64 {
            let s1 = a[4].rotate_right(6) ^ a[4].rotate_right(11) ^ a[4].rotate_right(25);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let t1 = a[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[index]).wrapping_add(words[index]);
            let s0 = a[0].rotate_right(2) ^ a[0].rotate_right(13) ^ a[0].rotate_right(22);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            let t2 = s0.wrapping_add(maj);
            a[7] = a[6];
            a[6] = a[5];
            a[5] = a[4];
            a[4] = a[3].wrapping_add(t1);
            a[3] = a[2];
            a[2] = a[1];
            a[1] = a[0];
            a[0] = t1.wrapping_add(t2);
        }
        for index in 0..8 {
            self.state[index] = self.state[index].wrapping_add(a[index]);
        }
    }
}

fn read_u32_raw(bytes: &[u8], offset: usize, little: bool) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let raw = bytes.get(offset..end)?;
    Some(if little { u32::from_le_bytes(raw.try_into().ok()?) } else { u32::from_be_bytes(raw.try_into().ok()?) })
}

fn read_u64_raw(bytes: &[u8], offset: usize, little: bool) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let raw = bytes.get(offset..end)?;
    Some(if little { u64::from_le_bytes(raw.try_into().ok()?) } else { u64::from_be_bytes(raw.try_into().ok()?) })
}

fn fixed_text(bytes: &[u8], offset: usize, len: usize) -> String {
    let Some(end) = offset.checked_add(len) else {
        return String::new();
    };
    let Some(raw) = bytes.get(offset..end) else {
        return String::new();
    };
    let stop = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..stop]).into_owned()
}

pub fn hex_addr(value: u64) -> String {
    format!("0x{value:x}")
}

fn location_json(address: Option<&str>, file_offset: Option<u64>) -> Json {
    obj(vec![
        ("address", address.map(s).unwrap_or(Json::Null)),
        ("file_offset", file_offset.map(n).unwrap_or(Json::Null)),
    ])
}

fn binary_evidence(path: &str, sha: &str, va: u64, file_offset: Option<u64>, description: &str) -> Json {
    obj(vec![
        ("kind", s("binary_metadata")),
        ("description", s(description)),
        ("location", location_json(Some(&hex_addr(va)), file_offset)),
        ("artifact_path", s(path)),
        ("artifact_sha256", s(sha)),
    ])
}

fn symbol_evidence(name: &str, address: Option<&str>, reported: Option<&str>) -> Json {
    let mut fields = vec![
        ("kind", s("symbol")),
        ("description", s(&format!("Provider symbol {name}"))),
        ("location", location_json(address, None)),
        ("artifact_path", Json::Null),
        ("artifact_sha256", Json::Null),
    ];
    if address.is_none() {
        if let Some(reported) = reported {
            fields.push(("reported_address", s(reported)));
        }
    }
    obj(fields)
}

fn coverage_has(rows: &[Json], facet: &str) -> bool {
    rows.iter().any(|row| match row {
        Json::Obj(map) => matches!(map.get("facet"), Some(Json::Str(name)) if name == facet),
        _ => false,
    })
}

fn coverage(facet: &str, status: &str, reason: &str, examined: u64, decoded: u64) -> Json {
    obj(vec![
        ("facet", s(facet)),
        ("status", s(status)),
        ("reason", s(reason)),
        ("examined", n(examined)),
        ("decoded", n(decoded)),
    ])
}

struct ObjcClassSymbol {
    name: String,
    symbol: String,
    metaclass: bool,
}

fn objc_class_symbol(name: &str) -> Option<ObjcClassSymbol> {
    let leaf = objc_leaf(name);
    let rest = leaf.strip_prefix('_').unwrap_or(leaf);
    let rest = rest.strip_prefix("OBJC_")?;
    let (metaclass, rest) = if let Some(rest) = rest.strip_prefix("META") {
        (true, rest)
    } else {
        (false, rest)
    };
    let rest = rest.strip_prefix("CLASS_$_")?;
    if rest.is_empty() || rest.chars().any(char::is_whitespace) {
        return None;
    }
    let symbol = leaf.strip_prefix('_').unwrap_or(leaf).to_string();
    Some(ObjcClassSymbol { name: rest.to_string(), symbol, metaclass })
}

fn objc_leaf(name: &str) -> &str {
    name.rsplit_once("::").map(|(_, leaf)| leaf).unwrap_or(name)
}

fn is_objc_protocol(leaf: &str) -> bool {
    let rest = leaf.trim_start_matches('_');
    let unders = leaf.len() - rest.len();
    unders <= 2 && rest.starts_with("OBJC_PROTOCOL_$_") && !rest["OBJC_PROTOCOL_$_".len()..].is_empty() && !rest.contains(char::is_whitespace)
}

fn canonical_address(text: &str) -> Option<(Option<String>, u64, String)> {
    let (space, hex) = if let Some((space, rest)) = text.rsplit_once(':') {
        if space.is_empty() || !space_ok(space) {
            return None;
        }
        (Some(space.to_string()), rest)
    } else {
        (None, text)
    };
    let digits = hex.strip_prefix("0x").or_else(|| hex.strip_prefix("0X"))?;
    if digits.is_empty() || !digits.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    let offset = u64::from_str_radix(digits, 16).ok()?;
    let shown = match &space {
        Some(space) => format!("{space}:0x{offset:x}"),
        None => format!("0x{offset:x}"),
    };
    Some((space, offset, shown))
}

fn space_ok(space: &str) -> bool {
    let bytes = space.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'-') {
            index += 1;
            continue;
        }
        if byte == b'%' && index + 2 < bytes.len() && bytes[index + 1].is_ascii_hexdigit() && bytes[index + 2].is_ascii_hexdigit() {
            index += 3;
            continue;
        }
        return false;
    }
    true
}

fn composite_key(parts: &[Option<&str>]) -> String {
    let mut out = String::from("[");
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        match part {
            None => out.push_str("null"),
            Some(text) => {
                out.push('"');
                for ch in text.chars() {
                    match ch {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        _ => out.push(ch),
                    }
                }
                out.push('"');
            }
        }
    }
    out.push(']');
    out
}

fn push_unique(names: &mut Vec<String>, name: String) {
    if !names.iter().any(|existing| existing == &name) {
        names.push(name);
    }
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}
fn s(value: &str) -> Json { Json::Str(value.to_string()) }
fn n(value: u64) -> Json { Json::Num(value.to_string()) }
