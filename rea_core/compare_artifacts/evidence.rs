use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Clone)]
pub struct Record {
    pub value: Json,
    pub id: String,
    pub operation: String,
    pub predicate: String,
    pub result: Json,
}

pub fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Obj(fields) => fields.get(key).unwrap_or(&Null),
        _ => &Null,
    }
}

pub fn has(value: &Json, key: &str) -> bool {
    matches!(value, Obj(fields) if fields.contains_key(key))
}

pub fn text<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    get(value, key).text().ok()
}

pub fn array<'a>(value: &'a Json, key: &str) -> Option<&'a [Json]> {
    get(value, key).array().ok().map(Vec::as_slice)
}

pub fn u64_value(value: &Json) -> Option<u64> {
    match value {
        Num(raw) => raw.parse::<u64>().ok(),
        _ => None,
    }
}

pub fn canonical_json(value: &Json) -> String {
    match value {
        Null => "null".into(),
        Bool(value) => if *value { "true" } else { "false" }.into(),
        Num(raw) => canonical_number(raw),
        Str(value) => quote_jcs(value),
        Arr(items) => format!("[{}]", items.iter().map(canonical_json).collect::<Vec<_>>().join(",")),
        Obj(fields) => {
            let mut keys = fields.keys().cloned().collect::<Vec<_>>();
            keys.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
            format!("{{{}}}", keys.iter().map(|key| format!("{}:{}", quote_jcs(key), canonical_json(fields.get(key).unwrap_or(&Null)))).collect::<Vec<_>>().join(","))
        }
    }
}

fn quote_jcs(value: &str) -> String {
    let mut out = String::from("\"");
    for character in value.chars() {
        match character {
            '\"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control < ' ' => out.push_str(&format!("\\u{:04x}", control as u32)),
            other => out.push(other),
        }
    }
    out.push('\"');
    out
}

fn canonical_number(raw: &str) -> String {
    // The one owner of the canonical number form. This module verifies the
    // identifier of records minted elsewhere, so its number form has to be
    // the same form they were minted with.
    crate::evidence_bundle::canonical_number(raw)
}

pub fn digest_json(value: &Json) -> String {
    crate::plist::sha256(canonical_json(value).as_bytes())
}

pub fn authenticate(value: &Json) -> Result<Record> {
    let fields = match value {
        Obj(fields) => fields,
        _ => return Err("Expected complete Evidence object".into()),
    };
    let required = ["evidence_id", "evidence_format", "subject", "provider", "analysis_profile", "predicate_type", "operation", "parameters", "raw_result", "normalized_result", "confidence", "authority", "environment", "limitations", "relationship_coverage", "locations", "evidence_links"];
    for key in required {
        if !fields.contains_key(key) { return Err(format!("Evidence record is missing {key}")); }
    }
    for key in fields.keys() {
        if !required.contains(&key.as_str()) && !matches!(key.as_str(), "caller_input_path" | "caller_input_paths") {
            return Err(format!("Evidence record contains unrecognized field {key}"));
        }
    }
    if u64_value(get(value, "evidence_format")) != Some(2) { return Err("Evidence format is unsupported".into()); }
    let subject = get(value, "subject");
    let identity = get(subject, "identity");
    if !matches!(subject, Obj(_)) || !matches!(identity, Obj(_)) { return Err("Evidence subject does not match its schema".into()); }
    let Some(id) = text(value, "evidence_id") else { return Err("Evidence ID is invalid".into()) };
    if !evidence_id(id) { return Err("Evidence ID is invalid".into()); }
    let provider = get(value, "provider");
    if !keys_are(provider, &["id", "name", "version"]) || text(provider, "id").is_none_or(str::is_empty) || text(provider, "name").is_none_or(str::is_empty) || !(text(provider, "version").is_some() || get(provider, "version") == &Null) {
        return Err("Evidence provider does not match its schema".into());
    }
    if !matches!(get(value, "parameters"), Obj(_)) { return Err("Evidence parameters must be an object".into()); }
    for key in ["predicate_type", "operation"] {
        if text(value, key).is_none_or(str::is_empty) { return Err(format!("{key} must be nonempty")); }
    }
    if !matches!(get(value, "confidence"), Str(v) if matches!(v.as_str(), "observed" | "derived" | "inferred")) { return Err("Evidence confidence is invalid".into()); }
    if !matches!(get(value, "authority"), Str(v) if matches!(v.as_str(), "shipped-artifact" | "controlled-replay" | "historical-reference" | "external-service" | "analyst-inference")) { return Err("Evidence authority is invalid".into()); }
    if !array(value, "limitations").is_some_and(|items| items.iter().all(|item| item.text().is_ok())) { return Err("Evidence limitations must be strings".into()); }
    if !array(value, "locations").is_some_and(|items| items.iter().all(|item| matches!(item, Obj(_)))) { return Err("Evidence locations do not match their schema".into()); }
    if !array(value, "evidence_links").is_some_and(|items| items.iter().all(|item| item.text().is_ok_and(evidence_id))) { return Err("Evidence links do not match their schema".into()); }
    if get(value, "analysis_profile") != &Null {
        let profile = get(value, "analysis_profile");
        if !keys_are(profile, &["provider", "parameters", "digest"]) || get(profile, "provider") != provider || !matches!(get(profile, "parameters"), Obj(_)) {
            return Err("Analysis profile does not match its schema".into());
        }
        let digest = text(profile, "digest").unwrap_or("");
        if !is_digest(digest) { return Err("Analysis profile does not match its schema".into()); }
    }
    let mut semantic = BTreeMap::new();
    semantic.insert("subject".to_owned(), identity.clone());
    for key in ["provider", "analysis_profile", "predicate_type", "operation", "parameters", "raw_result", "normalized_result", "confidence", "authority", "environment", "limitations", "relationship_coverage", "locations", "evidence_links"] {
        semantic.insert(key.to_owned(), get(value, key).clone());
    }
    if format!("ev_{}", digest_json(&Obj(semantic.into()))) != id {
        return Err(format!("Evidence semantic identifier does not match its record: {id}"));
    }
    Ok(Record {
        value: value.clone(),
        id: id.to_owned(),
        operation: text(value, "operation").unwrap_or("").to_owned(),
        predicate: text(value, "predicate_type").unwrap_or("").to_owned(),
        result: get(value, "normalized_result").clone(),
    })
}

pub fn resolve(value: &Json) -> Result<Record> {
    if has(value, "evidence_format") { return authenticate(value); }
    let kind = text(value, "kind").ok_or("Expected complete Evidence or an Evidence reference")?;
    match kind {
        "retained-evidence" => {
            let fields = object_value(value)?;
            if fields.keys().any(|key| !matches!(key.as_str(), "kind" | "evidence_id")) { return Err("Unrecognized key in retained Evidence reference".into()); }
            let id = value.get("evidence_id")?.text()?;
            if !evidence_id(id) { return Err("Evidence ID is invalid".into()); }
            let (_, records, _) = session_bundle()?;
            records.iter().find(|record| text(record, "evidence_id") == Some(id)).map(authenticate).transpose()?.ok_or_else(|| format!("Evidence {id} is not retained in this session"))
        }
        "evidence-file" => {
            let fields = object_value(value)?;
            if fields.keys().any(|key| !matches!(key.as_str(), "kind" | "path" | "evidence_id")) { return Err("Unrecognized key in Evidence file reference".into()); }
            let path = value.get("path")?.text()?;
            if path.is_empty() || path.contains('\0') || !Path::new(path).is_absolute() { return Err("Evidence file path must be an absolute local path".into()); }
            let requested = match value.get("evidence_id") {
                Err(_) => None,
                Ok(item) => {
                    let id = item.text()?;
                    if !evidence_id(id) { return Err("Evidence ID is invalid".into()); }
                    Some(id)
                }
            };
            let records = read_evidence_file(path)?;
            let selected = match requested {
                Some(id) => records.iter().find(|record| text(record, "evidence_id") == Some(id)),
                None if records.len() == 1 => records.first(),
                None => return Err("Evidence file contains multiple records; select evidence_id".into()),
            }.ok_or_else(|| requested.map(|id| format!("Evidence {id} is not in the selected file")).unwrap_or_else(|| "Evidence file contains no records".into()))?;
            authenticate(selected)
        }
        other => Err(format!("Unsupported Evidence reference kind {other}")),
    }
}

fn session_bundle() -> Result<(Json, Vec<Json>, Vec<Json>)> {
    let value = crate::evidence_bundle::call("get_evidence_bundle", &Obj(crate::JsonObject::new()))?;
    let bundle = value.get("result")?;
    let records = array(bundle, "records").ok_or("Retained Evidence bundle has no records array")?.to_vec();
    let unknowns = array(bundle, "unknowns").ok_or("Retained Evidence bundle has no unknowns array")?.to_vec();
    Ok((bundle.clone(), records, unknowns))
}

pub fn read_evidence_file(path: &str) -> Result<Vec<Json>> {
    let candidate = Path::new(path);
    let metadata = fs::symlink_metadata(candidate).map_err(|error| format!("{path}: {error}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() { return Err(format!("Selected Evidence source is not a regular file: {path}")); }
    let source = fs::read_to_string(candidate).map_err(|error| format!("{path}: {error}"))?;
    let parsed = crate::parse(&source).map_err(|error| format!("Evidence source is not valid JSON: {error}"))?;
    if has(&parsed, "evidence_id") { return Ok(vec![parsed]); }
    if !matches!(parsed, Obj(_)) { return Err("Evidence bundle validation failed: Expected object".into()); }
    let records = array(&parsed, "records").ok_or("Expected an Evidence bundle with a records array")?.to_vec();
    for (index, record) in records.iter().enumerate() {
        authenticate(record).map_err(|error| format!("Evidence bundle validation failed at records[{index}]: {error}"))?;
    }
    Ok(records)
}

pub fn make_evidence(
    predicate: &str,
    operation: &str,
    provider_id: &str,
    provider_name: &str,
    provider_version: &str,
    parameters: Json,
    result: Json,
    limitations: Vec<String>,
    evidence_links: Vec<String>,
) -> Json {
    let identity = obj(vec![("kind", s("unknown")), ("reason", s("derived-from-linked-evidence"))]);
    let subject = obj(vec![("identity", identity.clone()), ("name", Null), ("local_path", Null)]);
    let provider = obj(vec![("id", s(provider_id)), ("name", s(provider_name)), ("version", s(provider_version))]);
    let links = Arr(evidence_links.iter().map(|id| s(id)).collect());
    let limitation_json = Arr(limitations.iter().map(|item| s(item)).collect());
    let semantic = obj(vec![
        ("subject", identity), ("provider", provider.clone()), ("analysis_profile", Null),
        ("predicate_type", s(predicate)), ("operation", s(operation)), ("parameters", parameters),
        ("raw_result", Null), ("normalized_result", result), ("confidence", s("derived")),
        ("authority", s("analyst-inference")), ("environment", Null), ("limitations", limitation_json.clone()),
        ("relationship_coverage", Null), ("locations", Arr(Vec::new())), ("evidence_links", links.clone()),
    ]);
    let id = format!("ev_{}", digest_json(&semantic));
    obj(vec![
        ("evidence_id", s(&id)), ("evidence_format", Num("2".into())), ("subject", subject),
        ("provider", provider), ("analysis_profile", Null), ("predicate_type", s(predicate)),
        ("operation", s(operation)), ("parameters", get(&semantic, "parameters").clone()),
        ("raw_result", Null), ("normalized_result", get(&semantic, "normalized_result").clone()),
        ("confidence", s("derived")), ("authority", s("analyst-inference")), ("environment", Null),
        ("limitations", limitation_json), ("relationship_coverage", Null), ("locations", Arr(Vec::new())),
        ("evidence_links", links),
    ])
}

pub fn execution_output(evidence: Json, sources: Vec<Json>, unknown: Option<Json>) -> Result<Json> {
    // Derived comparisons retain the owners they read, then the comparison, then
    // the residual question. record_unknown reads those owners back from the
    // session bundle, the same order deliverInvestigationWorkflow uses.
    let mut retained = BTreeMap::new();
    for record in sources.iter().chain(std::iter::once(&evidence)) {
        let id = text(record, "evidence_id").ok_or("Comparison source has no Evidence ID")?;
        if let Some(prior) = retained.insert(id.to_owned(), record.clone()) {
            if prior != *record { return Err("Comparison sources disagree for the same Evidence ID".into()); }
        }
    }
    crate::evidence_bundle::retain_session_evidence(retained.into_values().collect(), Vec::new())?;
    if let Some(question) = unknown.as_ref() {
        if let Err(error) = crate::unknowns::call("record_unknown", question) {
            if !error.contains("already-exists") {
                eprintln!("execution_output record_unknown failed: {error}");
            }
        }
    }
    let mut fields = vec![("evidence", evidence), ("sources", Arr(sources))];
    if let Some(value) = unknown { fields.push(("unknown", value)); }
    Ok(obj(fields))
}

pub fn unknown_question(question: String, domain: &str, support: Vec<String>, contradict: Vec<String>, severity: &str, probe: &str, rationale: &str) -> Json {
    obj(vec![
        ("question", s(&question)), ("severity", s(severity)), ("domain", s(domain)),
        ("supporting_evidence_ids", Arr(support.into_iter().map(|id| s(&id)).collect())),
        ("contradicting_evidence_ids", Arr(contradict.into_iter().map(|id| s(&id)).collect())),
        ("required_authority", s("shipped-artifact")), ("required_confidence", s("observed")), ("required_environment", Null),
        ("recommended_probes", Arr(vec![obj(vec![("operation", s(probe)), ("rationale", s(rationale))])])),
        ("relationships", Arr(Vec::new())),
    ])
}

pub fn ids_unique(records: &[Record]) -> Vec<String> {
    let mut ids = records.iter().map(|record| record.id.clone()).collect::<Vec<_>>();
    ids.sort(); ids.dedup(); ids
}

pub fn is_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn keys_are(value: &Json, expected: &[&str]) -> bool {
    matches!(value, Obj(fields) if fields.len() == expected.len() && expected.iter().all(|key| fields.contains_key(*key)))
}

pub fn unique_strings(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut set = BTreeSet::new();
    set.extend(values);
    set.into_iter().collect()
}
