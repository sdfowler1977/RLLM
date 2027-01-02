use super::*;
use super::evidence as ev;
use std::cmp::Ordering;
use std::collections::BTreeMap;

const DEFAULT_INTERFACE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_INTERFACE_BYTES: u64 = 536_870_888;
const WABT_COMMIT: &str = "ff0ef7e0009402740c805a9744c09b05be063e48";

pub fn call(args: &Json, requested_limit: Option<u64>) -> Result<Json> {
    let left = ev::resolve(args.get("left")?)?;
    let right = ev::resolve(args.get("right")?)?;
    let left_result = inspection(&left, "left")?;
    let right_result = inspection(&right, "right")?;
    let scope = args.get("scope")?.text()?;
    let limit = requested_limit.unwrap_or(DEFAULT_INTERFACE_BYTES);
    let chosen = |entry: &Json| scope == "both" || ev::text(entry, "direction") == Some(if scope == "imports" { "import" } else { "export" });
    let mut groups: BTreeMap<String, (Vec<Json>, Vec<Json>, Json)> = BTreeMap::new();
    let mut bytes = 0u64;
    for (side, result) in [(0usize, &left_result), (1usize, &right_result)] {
        if let Some(entries) = ev::array(ev::get(result, "interface"), "entries") {
            for entry in entries {
                if !chosen(entry) { continue; }
                bytes = bytes.saturating_add(interface_entry_representation_bytes(entry));
                if bytes > limit { return Err(interface_budget_error(limit, requested_limit)); }
                let key_value = Arr(vec![
                    s(ev::text(entry, "direction").expect("validated WASM direction")),
                    ev::get(entry, "module").clone(),
                    s(ev::text(entry, "name").expect("validated WASM name")),
                ]);
                let key = ev::canonical_json(&key_value);
                if !groups.contains_key(&key) {
                    bytes = bytes.saturating_add(512);
                    if bytes > limit { return Err(interface_budget_error(limit, requested_limit)); }
                }
                let group = groups.entry(key).or_insert_with(|| (Vec::new(), Vec::new(), entry.clone()));
                if side == 0 { group.0.push(entry.clone()); } else { group.1.push(entry.clone()); }
            }
        }
    }
    let complete = |result: &Json| ev::text(ev::get(result, "interface"), "state") == Some("complete");
    let (mut added, mut removed, mut changed, mut unchanged, mut unknown) = (0, 0, 0, 0, 0);
    let mut changes = Vec::new();
    for (_, (left_entries, right_entries, representative)) in groups {
        let (state, reason) = if left_entries.len() > 1 || right_entries.len() > 1 {
            ("unknown", "Duplicate interface names are ambiguous; all occurrences retained")
        } else if !complete(&left_result) || !complete(&right_result) {
            ("unknown", "Incomplete interface inventories cannot establish per-key uniqueness or absence")
        } else if [left_entries.first(), right_entries.first()].iter().flatten().any(|entry| ev::get(entry, "signature") == &Null || ev::get(entry, "issue") != &Null || ev::text(entry, "kind") == Some("unknown")) {
            ("unknown", "Signature/type semantics were not admitted for every present entry")
        } else if left_entries.is_empty() { ("added", "") }
        else if right_entries.is_empty() { ("removed", "") }
        else {
            let left = &left_entries[0];
            let right = &right_entries[0];
            if ev::get(left, "kind") != ev::get(right, "kind") || ev::canonical_json(ev::get(left, "signature")) != ev::canonical_json(ev::get(right, "signature")) {
                ("changed", "")
            } else { ("unchanged", "") }
        };
        match state { "added" => added += 1, "removed" => removed += 1, "changed" => changed += 1, "unchanged" => unchanged += 1, _ => unknown += 1 }
        changes.push(obj(vec![
            ("direction", ev::get(&representative, "direction").clone()),
            ("module", ev::get(&representative, "module").clone()),
            ("name", ev::get(&representative, "name").clone()),
            ("state", s(state)), ("left", Arr(left_entries)), ("right", Arr(right_entries)),
            ("reason", if reason.is_empty() { Null } else { s(reason) }),
        ]));
    }
    changes.sort_by(|left, right| {
        js_utf16_cmp(
            ev::text(left, "direction").expect("validated WASM direction"),
            ev::text(right, "direction").expect("validated WASM direction"),
        )
        .then_with(|| js_utf16_cmp_optional(ev::text(left, "module"), ev::text(right, "module")))
        .then_with(|| js_utf16_cmp(
            ev::text(left, "name").expect("validated WASM name"),
            ev::text(right, "name").expect("validated WASM name"),
        ))
    });
    let coverage = if ev::get(&left_result, "interface") == &Null || ev::get(&right_result, "interface") == &Null { "unknown" }
        else if unknown > 0 { "partial" }
        else if complete(&left_result) && complete(&right_result) { "complete-within-inputs" }
        else { "partial" };
    let limitations = vec![
        s("Exact declared interface equality is not runtime/ABI compatibility, successful linking or original-source identity."),
        s("Typed facts come from validated WASM decoding; unsupported signature semantics and duplicate names remain unknown."),
    ];
    let result = obj(vec![
        ("left", side_identity(&left, &left_result)), ("right", side_identity(&right, &right_result)),
        ("scope", s(scope)), ("coverage", s(coverage)), ("changes", Arr(changes)),
        ("summary", obj(vec![("added", Num(added.to_string())), ("removed", Num(removed.to_string())), ("changed", Num(changed.to_string())), ("unchanged", Num(unchanged.to_string())), ("unknown", Num(unknown.to_string()))])),
        ("limitations", Arr(limitations.clone())),
    ]);
    let mut parameters = vec![
        ("left_evidence_id", s(&left.id)), ("right_evidence_id", s(&right.id)), ("scope", s(scope)),
    ];
    if let Some(value) = requested_limit { parameters.push(("max_interface_bytes", Num(value.to_string()))); }
    let links = vec![left.id.clone(), right.id.clone()];
    let evidence = ev::make_evidence("rea.wasm-interface-comparison", "compare_wasm_interfaces", "rea-artifact-comparison", "REA artifact comparison", "1",
        obj(parameters), result.clone(), limitations.iter().filter_map(|value| value.text().ok().map(str::to_owned)).collect(), links);
    ev::execution_output(evidence, vec![left.value, right.value], None)
}

fn inspection(record: &ev::Record, side: &str) -> Result<Json> {
    if record.operation != "inspect_wasm_artifact" { return Err(format!("Expected complete inspect_wasm_artifact Evidence on {side}")); }
    let result = &record.result;
    if ev::text(result, "schema") == Some("NativeWasmInterfaceInspection") {
        let provider = ev::get(&record.value, "provider");
        if record.predicate != "rea.wasm-interface-inspection"
            || ev::text(provider, "id") != Some("rea-native-wasm-interface")
            || ev::text(provider, "name") != Some("REA native WASM interface decoder")
            || ev::text(provider, "version") != Some("1")
            || ev::text(&record.value, "authority") != Some("shipped-artifact")
            || ev::text(&record.value, "confidence") != Some("observed")
            || !ev::keys_are(result, &["schema", "artifact", "interface", "sections", "runtime_execution", "network_fetch"])
            || !validate_interface(ev::get(result, "interface"))
            || ev::text(result, "runtime_execution") != Some("not-performed")
            || ev::text(result, "network_fetch") != Some("not-performed") {
            return Err(format!("{side} native WASM interface Evidence contract disagrees"));
        }
        validate_artifact_identity(ev::get(result, "artifact"))?;
        let size = integer_field(ev::get(result, "artifact"), "bytes").ok_or("Invalid WASM size")?;
        let mut end = 8;
        for section in ev::array(result, "sections").ok_or("Missing WASM sections")? {
            let start = integer_field(section, "start").ok_or("Invalid WASM section start")?;
            let next = integer_field(section, "end").ok_or("Invalid WASM section end")?;
            if start != end || next <= start || next > size || integer_field(section, "id").is_none() {
                return Err("Invalid native WASM section framing".into());
            }
            end = next;
        }
        if end != size { return Err("Incomplete native WASM section framing".into()); }
    } else {
        validate_wasm_artifact(result).map_err(|_| format!("{side} WASM Evidence does not match the inspect_wasm_artifact result schema"))?;
    }
    let artifact = ev::get(result, "artifact");
    let identity = ev::get(ev::get(&record.value, "subject"), "identity");
    let selected_path = ev::text(ev::get(&record.value, "parameters"), "path");
    if ev::text(identity, "kind") != Some("file") || ev::text(identity, "format") != Some("file")
        || ev::text(identity, "sha256") != ev::text(artifact, "sha256")
        || selected_path != ev::text(artifact, "path") {
        return Err(format!("{side} WASM Evidence subject/selection does not match normalized artifact identity"));
    }
    Ok(normalize_wasm_result(result))
}

fn validate_wasm_artifact(value: &Json) -> Result<()> {
    let allowed = ["artifact", "validation", "sections", "interface", "imports", "exports", "debug_name_metadata", "custom_section_warnings", "headers", "details", "wat", "tool_profile", "candidates", "glue", "runtime_execution", "network_fetch", "limitations"];
    let required = ["artifact", "validation", "sections", "imports", "exports", "headers", "details", "wat", "tool_profile", "candidates", "glue", "runtime_execution", "network_fetch", "limitations"];
    if !known_fields(value, &allowed) || required.iter().any(|key| !ev::has(value, key)) { return Err("invalid WASM artifact object".into()); }
    let artifact = ev::get(value, "artifact");
    validate_artifact_identity(artifact)?;
    if ev::text(value, "validation") != Some("valid") || !string_array(value, "imports") || !string_array(value, "exports")
        || !is_text(ev::get(value, "headers")) || !is_text(ev::get(value, "details"))
        || !matches!(ev::text(value, "runtime_execution"), Some("not-performed"))
        || !matches!(ev::text(value, "network_fetch"), Some("not-performed")) || !string_array(value, "limitations") {
        return Err("invalid WASM artifact result".into());
    }
    if ev::has(value, "debug_name_metadata") && !matches!(ev::text(value, "debug_name_metadata"), Some("unknown" | "not-present" | "complete" | "uninterpretable")) {
        return Err("invalid WASM debug name state".into());
    }
    if ev::has(value, "custom_section_warnings") && ev::get(value, "custom_section_warnings") != &Null {
        let warnings = ev::array(value, "custom_section_warnings").ok_or("invalid WASM custom section warnings")?;
        if !warnings.iter().all(|warning| ev::keys_are(warning, &["tool", "text"])
            && matches!(ev::text(warning, "tool"), Some("wasm-validate" | "wasm-objdump" | "wasm2wat"))
            && nonempty_text_field(warning, "text")) { return Err("invalid WASM custom section warning".into()); }
    }
    let sections = ev::array(value, "sections").ok_or("invalid WASM sections")?;
    let artifact_bytes = integer_field(artifact, "bytes").ok_or("invalid WASM artifact byte count")?;
    for section in sections {
        if !ev::keys_are(section, &["kind", "start", "end", "bytes", "description"]) || !nonempty_text_field(section, "kind")
            || !is_text(ev::get(section, "description")) { return Err("invalid WASM section".into()); }
        let start = integer_field(section, "start").ok_or("invalid WASM section start")?;
        let end = integer_field(section, "end").ok_or("invalid WASM section end")?;
        let bytes = integer_field(section, "bytes").ok_or("invalid WASM section byte count")?;
        if end > artifact_bytes || end.checked_sub(start) != Some(bytes) { return Err("invalid WASM section range".into()); }
    }
    if ev::has(value, "interface") && !validate_interface(ev::get(value, "interface")) { return Err("invalid WASM interface".into()); }
    validate_wat(ev::get(value, "wat"))?;
    validate_tool_profile(ev::get(value, "tool_profile"))?;
    let candidates = ev::array(value, "candidates").ok_or("invalid WASM candidates")?;
    for candidate in candidates { validate_artifact_identity(candidate)?; }
    if candidates.first().is_none_or(|candidate| {
        ev::text(candidate, "path") != ev::text(artifact, "path") || ev::text(candidate, "sha256") != ev::text(artifact, "sha256")
            || integer_field(candidate, "bytes") != Some(artifact_bytes)
    }) { return Err("selected WASM candidate does not match artifact identity".into()); }
    validate_glue(value)?;
    Ok(())
}

fn validate_artifact_identity(value: &Json) -> Result<()> {
    if !ev::keys_are(value, &["path", "sha256", "bytes"]) || !nonempty_text_field(value, "path")
        || !digest_field(value, "sha256") || !integer_field(value, "bytes").is_some() {
        return Err("invalid WASM artifact identity".into());
    }
    Ok(())
}

fn validate_interface(value: &Json) -> bool {
    if !enum_field(value, "state", &["complete", "partial"]) || !string_array(value, "issues") { return false; }
    let Some(entries) = ev::array(value, "entries") else { return false; };
    entries.iter().all(|entry| {
        let direction = ev::text(entry, "direction");
        let module = ev::get(entry, "module");
        let kind = ev::text(entry, "kind");
        let signature = ev::get(entry, "signature");
        ev::has(entry, "module") && ev::has(entry, "signature") && ev::has(entry, "issue")
            && matches!(direction, Some("import" | "export")) && (module == &Null || is_text(module)) && is_text(ev::get(entry, "name"))
            && matches!(kind, Some("func" | "table" | "memory" | "global" | "tag" | "unknown"))
            && nullable_index_field(entry, "index", u32::MAX as u64) && (signature == &Null || validate_signature(signature))
            && is_text(ev::get(entry, "wat_form")) && (ev::get(entry, "issue") == &Null || is_text(ev::get(entry, "issue")))
            && !((direction == Some("export") && module != &Null) || (direction == Some("import") && module == &Null))
            && (signature == &Null || ev::text(signature, "kind") == kind)
    })
}

fn validate_signature(value: &Json) -> bool {
    match ev::text(value, "kind") {
        Some("func" | "tag") => value_type_array(value, "params") && value_type_array(value, "results"),
        Some("table") => matches!(ev::text(value, "element"), Some("funcref" | "externref"))
            && matches!(ev::text(value, "address_type"), Some("i32" | "i64")) && decimal_limit_field(value, "minimum")
            && nullable_decimal_limit_field(value, "maximum") && matches!(ev::get(value, "shared"), Bool(_)),
        Some("memory") => decimal_limit_field(value, "page_size") && matches!(ev::text(value, "address_type"), Some("i32" | "i64"))
            && decimal_limit_field(value, "minimum") && nullable_decimal_limit_field(value, "maximum") && matches!(ev::get(value, "shared"), Bool(_)),
        Some("global") => matches!(ev::text(value, "value_type"), Some("i32" | "i64" | "f32" | "f64" | "v128" | "funcref" | "externref"))
            && matches!(ev::get(value, "mutable"), Bool(_)),
        _ => false,
    }
}

fn validate_wat(value: &Json) -> Result<()> {
    if !ev::keys_are(value, &["text", "sha256", "representation"]) || !nonempty_text_field(value, "text")
        || !digest_field(value, "sha256") || ev::text(value, "representation") != Some("decoded-wat") {
        return Err("invalid decoded WAT".into());
    }
    if crate::plist::sha256(ev::text(value, "text").expect("validated WAT text").as_bytes()) != ev::text(value, "sha256").expect("validated WAT digest") {
        return Err("decoded WAT digest does not match its UTF-8 text".into());
    }
    Ok(())
}

fn validate_tool_profile(value: &Json) -> Result<()> {
    if !ev::keys_are(value, &["source", "release", "source_commit", "commands", "timeout_ms", "output_budget_bytes"])
        || ev::text(value, "source") != Some("https://github.com/WebAssembly/wabt")
        || !positive_integer_field(value, "timeout_ms") || !positive_integer_field(value, "output_budget_bytes") {
        return Err("invalid WABT tool profile".into());
    }
    let release = ev::text(value, "release").ok_or("invalid WABT release")?;
    let Some(patch) = release.strip_prefix("1.0.") else { return Err("invalid WABT release".into()); };
    let patch_number = patch.parse::<u64>().map_err(|_| "invalid WABT release")?;
    if patch.is_empty() || !patch.bytes().all(|byte| byte.is_ascii_digit()) || patch_number < 42 { return Err("invalid WABT release".into()); }
    let source_commit = ev::get(value, "source_commit");
    if source_commit != &Null && ev::text(value, "source_commit") != Some(WABT_COMMIT) { return Err("invalid WABT source commit".into()); }
    if source_commit != &Null && release != "1.0.42" { return Err("known WABT source revision applies only to release 1.0.42".into()); }
    let commands = ev::array(value, "commands").ok_or("invalid WABT commands")?;
    if commands.len() != 3 { return Err("invalid WABT commands".into()); }
    let tolerant = ev::array(commands.first().expect("three commands"), "arguments")
        .is_some_and(|args| args.iter().any(|arg| arg.text() == Ok("--ignore-custom-section-errors")));
    let tools = ["wasm-validate", "wasm-objdump", "wasm2wat"];
    for (index, command) in commands.iter().enumerate() {
        if !ev::keys_are(command, &["tool", "path", "sha256", "version_banner", "arguments"])
            || ev::text(command, "tool") != Some(tools[index]) || !nonempty_text_field(command, "path") || !digest_field(command, "sha256")
            || ev::text(command, "version_banner").map(str::trim) != Some(release) || !string_array(command, "arguments") {
            return Err("invalid WABT command profile".into());
        }
        let expected: &[&str] = if index == 1 { &["-h", "-x", "module.wasm"] }
            else if tolerant { &["--enable-all", "--ignore-custom-section-errors", "module.wasm"] }
            else { &["--enable-all", "module.wasm"] };
        let arguments = ev::array(command, "arguments").expect("validated WABT arguments");
        if arguments.len() != expected.len() || arguments.iter().zip(expected).any(|(actual, expected)| actual.text() != Ok(*expected)) {
            return Err("unexpected WABT command arguments".into());
        }
    }
    Ok(())
}

fn validate_glue(result: &Json) -> Result<()> {
    let glue = ev::array(result, "glue").ok_or("invalid WASM glue evidence")?;
    for item in glue {
        if !ev::keys_are(item, &["artifact", "parse_status", "references"])
            || !enum_field(item, "parse_status", &["complete", "partial", "unknown", "failed"]) {
            return Err("invalid WASM glue evidence".into());
        }
        validate_artifact_identity(ev::get(item, "artifact"))?;
        let references = ev::array(item, "references").ok_or("invalid WASM glue references")?;
        for reference in references {
            if !ev::keys_are(reference, &["value", "line", "column", "candidate_paths", "association", "evidence_kind"])
                || !is_text(ev::get(reference, "value")) || !positive_integer_field(reference, "line")
                || !nonnegative_integer_field(reference, "column") || !string_array(reference, "candidate_paths")
                || !enum_field(reference, "association", &["local-path-candidate", "basename-candidates", "unresolved"])
                || ev::text(reference, "evidence_kind") != Some("static-literal") {
                return Err("invalid WASM glue reference".into());
            }
        }
    }
    Ok(())
}

fn normalize_wasm_result(value: &Json) -> Json {
    let mut fields = vec![("artifact", ev::get(value, "artifact").clone())];
    if ev::has(value, "interface") {
        let interface = ev::get(value, "interface");
        let entries = ev::array(interface, "entries").expect("validated WASM interface entries").iter().map(normalize_entry).collect();
        fields.push(("interface", obj(vec![("state", ev::get(interface, "state").clone()), ("entries", Arr(entries)), ("issues", ev::get(interface, "issues").clone())])));
    }
    obj(fields)
}

fn normalize_entry(entry: &Json) -> Json {
    let signature = if ev::get(entry, "signature") == &Null { Null } else { normalize_signature(ev::get(entry, "signature")) };
    obj(vec![
        ("direction", ev::get(entry, "direction").clone()), ("module", ev::get(entry, "module").clone()),
        ("name", ev::get(entry, "name").clone()), ("kind", ev::get(entry, "kind").clone()),
        ("index", ev::get(entry, "index").clone()), ("signature", signature),
        ("wat_form", ev::get(entry, "wat_form").clone()), ("issue", ev::get(entry, "issue").clone()),
    ])
}

fn normalize_signature(value: &Json) -> Json {
    let kind = ev::text(value, "kind").expect("validated WASM signature kind");
    let keys: &[&str] = match kind { "func" | "tag" => &["kind", "params", "results"], "table" => &["kind", "element", "address_type", "minimum", "maximum", "shared"], "memory" => &["kind", "page_size", "address_type", "minimum", "maximum", "shared"], _ => &["kind", "value_type", "mutable"] };
    Obj(keys.iter().map(|key| ((*key).to_owned(), ev::get(value, key).clone())).collect())
}

fn interface_entry_representation_bytes(entry: &Json) -> u64 {
    let mut bytes = 1024u64;
    for key in ["module", "name", "wat_form", "issue"] {
        if let Some(value) = ev::text(entry, key) { bytes = bytes.saturating_add(js_utf16_length(value).saturating_mul(6)); }
    }
    let signature = ev::get(entry, "signature");
    match ev::text(signature, "kind") {
        Some("func" | "tag") => {
            let parameters = ev::array(signature, "params").map_or(0, |items| items.len() as u64);
            let results = ev::array(signature, "results").map_or(0, |items| items.len() as u64);
            bytes.saturating_add(parameters.saturating_add(results).saturating_mul(16))
        }
        Some(_) => match signature {
            Obj(fields) => fields.values().fold(bytes, |total, value| match value {
                Str(text) => total.saturating_add(js_utf16_length(text).saturating_mul(6)),
                _ => total,
            }),
            _ => bytes,
        },
        None => bytes,
    }
}

fn js_utf16_length(value: &str) -> u64 { value.encode_utf16().count() as u64 }
fn js_utf16_cmp(left: &str, right: &str) -> Ordering { left.encode_utf16().cmp(right.encode_utf16()) }
fn js_utf16_cmp_optional(left: Option<&str>, right: Option<&str>) -> Ordering {
    match (left, right) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(left), Some(right)) => js_utf16_cmp(left, right),
    }
}
fn interface_budget_error(limit: u64, requested_limit: Option<u64>) -> String {
    let message = format!("Typed WASM interface representation exceeds max_interface_bytes ({limit} bytes)");
    let remediation = if limit < MAX_INTERFACE_BYTES {
        format!("Raise max_interface_bytes above {limit} bytes (maximum {MAX_INTERFACE_BYTES}) on the next compare_wasm_interfaces call.")
    } else {
        format!("max_interface_bytes is already at the runtime representation maximum of {MAX_INTERFACE_BYTES} bytes; no higher interface allowance is supported. A comparison may select only imports or exports; otherwise report the unsupported complete representation.")
    };
    let remediation = format!("{remediation} No restart is required. Other output, heap and deadline controls do not raise this allowance. A comparison cannot restore facts omitted from partial producer Evidence; inspect the original module with a larger producer budget first when that budget is below its maximum.");
    let details = obj(vec![
        ("operation", s("compare_wasm_interfaces")),
        ("resource", s("capacity")),
        ("reason", s(&message)),
        ("reported_limits", obj(vec![
            ("maximum_bytes", Num(limit.to_string())),
            ("default_bytes", Num(DEFAULT_INTERFACE_BYTES.to_string())),
            ("maximum_supported_bytes", Num(MAX_INTERFACE_BYTES.to_string())),
            ("source", s(if requested_limit.is_some() { "request" } else { "default" })),
            ("unit", s("bytes")),
        ])),
    ]);
    obj(vec![
        ("error", obj(vec![
            ("code", s("resource_constraint")),
            ("category", s("resource_constraint")),
            ("message", s(&message)),
            ("retryable", Bool(false)),
            ("remediation", obj(vec![("action", s(remediation))])),
            ("details", details),
        ])),
    ]).string()
}
fn side_identity(record: &ev::Record, result: &Json) -> Json { obj(vec![("evidence_id", s(&record.id)), ("artifact", ev::get(result, "artifact").clone())]) }
fn known_fields(value: &Json, allowed: &[&str]) -> bool { matches!(value, Obj(fields) if fields.keys().all(|key| allowed.contains(&key.as_str()))) }
fn is_text(value: &Json) -> bool { value.text().is_ok() }
fn nonempty_text_field(value: &Json, key: &str) -> bool { ev::text(value, key).is_some_and(|text| !text.is_empty()) }
fn enum_field(value: &Json, key: &str, allowed: &[&str]) -> bool { ev::text(value, key).is_some_and(|text| allowed.contains(&text)) }
fn digest_text(value: &str) -> bool { ev::is_digest(value) }
fn digest_field(value: &Json, key: &str) -> bool { ev::text(value, key).is_some_and(digest_text) }
fn integer_field(value: &Json, key: &str) -> Option<u64> {
    let Num(raw) = ev::get(value, key) else { return None; };
    if let Ok(integer) = raw.parse::<u64>() { return Some(integer); }
    let number = raw.parse::<f64>().ok()?;
    (number.is_finite() && number >= 0.0 && number.fract() == 0.0 && number <= u64::MAX as f64).then_some(number as u64)
}
fn positive_integer_field(value: &Json, key: &str) -> bool { integer_field(value, key).is_some_and(|number| number > 0) }
fn nonnegative_integer_field(value: &Json, key: &str) -> bool { integer_field(value, key).is_some() }
fn nullable_index_field(value: &Json, key: &str, max: u64) -> bool { ev::has(value, key) && (ev::get(value, key) == &Null || integer_field(value, key).is_some_and(|number| number <= max)) }
fn string_array(value: &Json, key: &str) -> bool { ev::array(value, key).is_some_and(|items| items.iter().all(|item| item.text().is_ok())) }
fn value_type_array(value: &Json, key: &str) -> bool { ev::array(value, key).is_some_and(|items| items.iter().all(|item| item.text().is_ok_and(|value| matches!(value, "i32" | "i64" | "f32" | "f64" | "v128" | "funcref" | "externref")))) }
fn decimal_limit_field(value: &Json, key: &str) -> bool { ev::text(value, key).is_some_and(decimal_limit) }
fn nullable_decimal_limit_field(value: &Json, key: &str) -> bool { ev::has(value, key) && (ev::get(value, key) == &Null || decimal_limit_field(value, key)) }
fn decimal_limit(value: &str) -> bool { value == "0" || (!value.is_empty() && !value.starts_with('0') && value.bytes().all(|byte| byte.is_ascii_digit())) }
