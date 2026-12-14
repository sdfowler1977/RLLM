//! Owner-controlled indicator store.
//!
//! Document parsing stays offline. A feed pull only names one request for the
//! existing network tool. It does not open a socket and it does not schedule.

use super::*;

#[path = "intel_model.rs"]
mod model;

pub(super) const TOOL: &str = "intel";
pub(super) const REFERENCE: &str = "intel(action,...) keeps owner-supplied indicators and detection-rule metadata in application state. An indicator has type ip, domain, url, hash, email, rule or cve, a normalized value, tags, source, first_seen, last_seen, confidence, expiry and an active flag. action add takes kind, value and optional tags, source, confidence, expiry and seen. action list returns the stored indicators and rule metadata, with an optional kind filter. action search takes query and an optional kind. action tag takes tags and either id or kind plus value. action deactivate and action expire use that same selector. expire also takes expiry as a unix second. action ingest takes format stix, taxii, misp, feed, csv, text, sigma, yara or suricata plus the document text and parses it offline. action match takes sample and returns each literal hit with where it sat and which indicator or rule it came from. Expired and inactive rows stay out of match, export and the marker list read by the risk guard. action export takes format values or stix. action pull takes an https url and an optional format and returns one web_read request for the existing network path. It does not open a socket and it does not schedule a pull. action normalize_cve takes result, a CVE lookup object or text, and returns id, severity and refs. id is CVE-YYYY-N with a four digit year and at least four sequence digits. Optional store true records only that id as an indicator of kind cve. Credential-looking fields are not stored.";

const KEY: &str = "intel_store";
const SCHEMA: &str = "1";
const LIMIT_BYTES: usize = 8 * 1024 * 1024;

fn unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn signed(value: &Json, key: &str) -> Result<i64> {
    let raw = match value {
        Num(text) | Str(text) => text.as_str(),
        _ => return Err(format!("Intel {key} must be a whole number")),
    };
    raw.parse::<i64>().map_err(|_| format!("Intel {key} must be a whole number"))
}

fn text_field(args: &Json, key: &str, max: usize) -> Result<String> {
    let raw = get(args, key).text().map_err(|_| format!("Intel {key} must be text"))?;
    let value = raw.trim();
    if value.is_empty() || value.len() > max || value.contains('\0') {
        return Err(format!("Intel {key} must contain 1–{max} bytes"));
    }
    Ok(value.to_string())
}

fn kind_of(args: &Json) -> Result<model::Kind> {
    let name = text_field(args, "kind", 16)?;
    model::Kind::parse(&name).ok_or_else(|| "Intel kind must be ip, domain, url, hash, email, rule or cve".into())
}

fn optional_kind(args: &Json) -> Result<Option<model::Kind>> {
    if get(args, "kind") == &Null {
        Ok(None)
    } else {
        Ok(Some(kind_of(args)?))
    }
}

fn tags_of(args: &Json) -> Result<Vec<String>> {
    if get(args, "tags") == &Null {
        return Ok(Vec::new());
    }
    let items = get(args, "tags").array().map_err(|_| "Intel tags must be an array".to_string())?;
    if items.len() > model::MAX_TAGS {
        return Err(format!("Intel tags must hold at most {} entries", model::MAX_TAGS));
    }
    let mut tags = Vec::new();
    for item in items {
        let tag = item.text().map_err(|_| "Intel tag must be text".to_string())?;
        let tag = tag.trim();
        if tag.is_empty() || tag.len() > model::MAX_TAG || tag.contains('\0') {
            return Err(format!("Intel tag must contain 1–{} bytes", model::MAX_TAG));
        }
        tags.push(tag.to_string());
    }
    Ok(tags)
}

fn selector_args(args: &Json) -> Result<()> {
    let has_id = get(args, "id") != &Null;
    if has_id {
        text_field(args, "id", 128)?;
    }
    if get(args, "kind") != &Null {
        kind_of(args)?;
    }
    if get(args, "value") != &Null {
        text_field(args, "value", model::MAX_VALUE)?;
    }
    if !has_id && (get(args, "kind") == &Null || get(args, "value") == &Null) {
        return Err("Name the indicator id or its type and value".into());
    }
    Ok(())
}

fn result_document(args: &Json) -> Result<String> {
    let result = get(args, "result");
    let document = match result {
        Str(text) => text.clone(),
        Obj(_) | Arr(_) => result.string(),
        _ => return Err("CVE result must be an object or text".into()),
    };
    if document.is_empty() || document.len() > model::MAX_DOCUMENT || document.contains('\0') {
        return Err(format!("CVE result must contain 1–{} bytes", model::MAX_DOCUMENT));
    }
    Ok(document)
}

fn cve_json(record: &model::CveRecord) -> Json {
    obj(vec![
        ("id", s(&record.id)),
        ("severity", s(&record.severity)),
        ("refs", Arr(record.refs.iter().map(|item| s(item)).collect())),
    ])
}

fn document_of(args: &Json) -> Result<String> {
    let raw = get(args, "document").text().map_err(|_| "Intel document must be text".to_string())?;
    if raw.is_empty() || raw.len() > model::MAX_DOCUMENT || raw.contains('\0') {
        return Err(format!("Intel document must contain 1–{} bytes", model::MAX_DOCUMENT));
    }
    Ok(raw.to_string())
}

fn sample_of(args: &Json) -> Result<String> {
    let raw = get(args, "sample").text().map_err(|_| "Intel sample must be text".to_string())?;
    if raw.len() > model::MAX_SAMPLE || raw.contains('\0') {
        return Err(format!("Intel sample must contain at most {} bytes", model::MAX_SAMPLE));
    }
    Ok(raw.to_string())
}

fn ingest_format(args: &Json) -> Result<String> {
    let name = text_field(args, "format", 16)?.to_ascii_lowercase();
    if matches!(name.as_str(), "stix" | "taxii" | "misp" | "feed" | "csv" | "text" | "sigma" | "yara" | "suricata") {
        Ok(name)
    } else {
        Err("Intel format must be stix, taxii, misp, feed, csv, text, sigma, yara or suricata".into())
    }
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Intel arguments must be an object".into()); };
    let allowed: &[&str] = match text(args, "action").as_str() {
        "add" => {
            kind_of(args)?;
            text_field(args, "value", model::MAX_VALUE)?;
            tags_of(args)?;
            if fields.contains_key("source") {
                text_field(args, "source", 256)?;
            }
            if fields.contains_key("confidence") {
                let confidence = signed(get(args, "confidence"), "confidence")?;
                if !(0..=100).contains(&confidence) {
                    return Err("Intel confidence must be 0–100".into());
                }
            }
            if fields.contains_key("expiry") {
                let expiry = signed(get(args, "expiry"), "expiry")?;
                if expiry < 0 {
                    return Err("Intel expiry is negative".into());
                }
            }
            if fields.contains_key("seen") {
                let seen = signed(get(args, "seen"), "seen")?;
                if seen < 0 {
                    return Err("Intel seen is negative".into());
                }
            }
            &["action", "kind", "value", "tags", "source", "confidence", "expiry", "seen"]
        }
        "list" => {
            optional_kind(args)?;
            &["action", "kind"]
        }
        "search" => {
            text_field(args, "query", model::MAX_VALUE)?;
            optional_kind(args)?;
            &["action", "query", "kind"]
        }
        "tag" => {
            selector_args(args)?;
            if get(args, "tags") == &Null {
                return Err("Intel tag needs tags".into());
            }
            if tags_of(args)?.is_empty() {
                return Err("Intel tag needs at least one tag".into());
            }
            &["action", "id", "kind", "value", "tags"]
        }
        "deactivate" => {
            selector_args(args)?;
            &["action", "id", "kind", "value"]
        }
        "expire" => {
            selector_args(args)?;
            if get(args, "expiry") == &Null {
                return Err("Intel expire needs expiry".into());
            }
            let expiry = signed(get(args, "expiry"), "expiry")?;
            if expiry < 0 {
                return Err("Intel expiry is negative".into());
            }
            &["action", "id", "kind", "value", "expiry"]
        }
        "ingest" => {
            ingest_format(args)?;
            document_of(args)?;
            if fields.contains_key("source") {
                text_field(args, "source", 256)?;
            }
            &["action", "format", "document", "source"]
        }
        "match" => {
            sample_of(args)?;
            &["action", "sample"]
        }
        "export" => {
            let format = text_field(args, "format", 16)?;
            if !matches!(format.as_str(), "values" | "stix") {
                return Err("Intel export format must be values or stix".into());
            }
            &["action", "format"]
        }
        "pull" => {
            text_field(args, "url", model::MAX_VALUE)?;
            if fields.contains_key("format") {
                text_field(args, "format", 32)?;
            }
            &["action", "url", "format"]
        }
        "normalize_cve" => {
            result_document(args)?;
            if fields.contains_key("store") && !matches!(get(args, "store"), Bool(_)) {
                return Err("Intel store must be true or false".into());
            }
            &["action", "result", "store"]
        }
        _ => return Err("Choose add, list, search, tag, deactivate, expire, ingest, match, export, pull or normalize_cve".into()),
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected intel arguments".into());
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    match text(args, "action").as_str() {
        "list" | "search" | "match" | "export" | "pull" => true,
        "normalize_cve" => !boolean(args, "store"),
        _ => false,
    }
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

fn stored_indicator(row: &model::Indicator) -> Json {
    obj(vec![
        ("id", s(&row.id)),
        ("kind", s(row.kind.as_str())),
        ("value", s(&row.value)),
        ("tags", Arr(row.tags.iter().map(|tag| s(tag)).collect())),
        ("source", s(&row.source)),
        ("first_seen", Num(row.first_seen.to_string())),
        ("last_seen", Num(row.last_seen.to_string())),
        ("confidence", Num(row.confidence.to_string())),
        ("expiry", row.expiry.map(|at| Num(at.to_string())).unwrap_or(Null)),
        ("active", Bool(row.active)),
    ])
}

fn view_indicator(row: &model::Indicator, now: i64) -> Json {
    let mut value = stored_indicator(row);
    put(&mut value, "live", Bool(row.is_live(now)));
    value
}

fn literal_json(literal: &model::Literal) -> Json {
    obj(vec![("text", s(&literal.text)), ("casefold", Bool(literal.casefold))])
}

fn rule_json(rule: &model::Rule) -> Json {
    obj(vec![
        ("id", s(&rule.id)),
        ("format", s(&rule.format)),
        ("title", s(&rule.title)),
        ("severity", s(&rule.severity)),
        ("tags", Arr(rule.tags.iter().map(|tag| s(tag)).collect())),
        ("literals", Arr(rule.literals.iter().map(literal_json).collect())),
    ])
}

fn hit_json(hit: &model::Hit) -> Json {
    obj(vec![
        ("origin", s(&hit.origin)),
        ("id", s(&hit.id)),
        ("format", s(&hit.format)),
        ("literal", s(&hit.literal)),
        ("at", Num(hit.at.to_string())),
        ("explain", s(&hit.explain)),
    ])
}

fn required_string(row: &Json, key: &str) -> Result<String> {
    match get(row, key) {
        Str(value) if !value.is_empty() => Ok(value.clone()),
        _ => Err("The indicator store is not readable".into()),
    }
}

fn whole_field(row: &Json, key: &str) -> Result<i64> {
    let value = signed(get(row, key), key).map_err(|_| "The indicator store is not readable".to_string())?;
    if value < 0 {
        return Err("The indicator store is not readable".into());
    }
    Ok(value)
}

fn flag(row: &Json, key: &str) -> Result<bool> {
    match get(row, key) {
        Bool(value) => Ok(*value),
        _ => Err("The indicator store is not readable".into()),
    }
}

fn fields_only(row: &Json, allowed: &[&str]) -> Result<()> {
    let Obj(fields) = row else { return Err("The indicator store is not readable".into()); };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("The indicator store is not readable".into());
    }
    Ok(())
}

fn indicator_text(row: &Json) -> Result<model::Indicator> {
    fields_only(row, &["id", "kind", "value", "tags", "source", "first_seen", "last_seen", "confidence", "expiry", "active"])?;
    let kind = model::Kind::parse(&required_string(row, "kind")?).ok_or("The indicator store is not readable")?;
    let raw = required_string(row, "value")?;
    let value = model::normalize(kind, &raw).map_err(|_| "The indicator store is not readable".to_string())?;
    if value != raw {
        return Err("The indicator store is not readable".into());
    }
    let mut tags = Vec::new();
    match get(row, "tags") {
        Arr(items) => {
            for item in items {
                let tag = item.text().map_err(|_| "The indicator store is not readable".to_string())?;
                tags.push(tag.to_string());
            }
        }
        _ => return Err("The indicator store is not readable".into()),
    }
    let confidence = whole_field(row, "confidence")?;
    if confidence > 100 {
        return Err("The indicator store is not readable".into());
    }
    let expiry = match get(row, "expiry") {
        Null => None,
        Num(_) | Str(_) => Some(whole_field(row, "expiry")?),
        _ => return Err("The indicator store is not readable".into()),
    };
    Ok(model::Indicator {
        id: required_string(row, "id")?,
        kind,
        value,
        tags,
        source: match get(row, "source") {
            Str(value) => value.clone(),
            _ => return Err("The indicator store is not readable".into()),
        },
        first_seen: whole_field(row, "first_seen")?,
        last_seen: whole_field(row, "last_seen")?,
        confidence: confidence as u8,
        expiry,
        active: flag(row, "active")?,
    })
}

fn rule_text(row: &Json) -> Result<model::Rule> {
    fields_only(row, &["id", "format", "title", "severity", "tags", "literals"])?;
    let format = required_string(row, "format")?;
    if !matches!(format.as_str(), "sigma" | "yara" | "suricata") {
        return Err("The indicator store is not readable".into());
    }
    let mut tags = Vec::new();
    match get(row, "tags") {
        Arr(items) => {
            for item in items {
                tags.push(item.text().map_err(|_| "The indicator store is not readable".to_string())?.to_string());
            }
        }
        _ => return Err("The indicator store is not readable".into()),
    }
    let mut literals = Vec::new();
    match get(row, "literals") {
        Arr(items) if !items.is_empty() => {
            for item in items {
                fields_only(item, &["text", "casefold"])?;
                literals.push(model::Literal {
                    text: required_string(item, "text")?,
                    casefold: flag(item, "casefold")?,
                });
            }
        }
        _ => return Err("The indicator store is not readable".into()),
    }
    Ok(model::Rule {
        id: required_string(row, "id")?,
        format,
        title: required_string(row, "title")?,
        severity: required_string(row, "severity")?,
        tags,
        literals,
    })
}

fn rows_of(document: &Json, key: &str) -> Result<Vec<Json>> {
    match get(document, key) {
        Null => Ok(Vec::new()),
        Arr(items) => Ok(items.clone()),
        _ => Err("The indicator store is not readable".into()),
    }
}

fn load(st: &Json) -> Result<model::Store> {
    let document = get(st, KEY);
    if document == &Null {
        return Ok(model::Store::default());
    }
    let Obj(_) = document else { return Err("The indicator store is not readable".into()); };
    if get(document, "schema") != &Null && text(document, "schema") != SCHEMA {
        return Err("The indicator store is not readable".into());
    }
    let mut store = model::Store::default();
    for row in rows_of(document, "indicators")? {
        store.indicators.push(indicator_text(&row)?);
    }
    for row in rows_of(document, "rules")? {
        store.rules.push(rule_text(&row)?);
    }
    Ok(store)
}

fn save(st: &mut Json, store: &model::Store) -> Result<()> {
    let document = obj(vec![
        ("schema", s(SCHEMA)),
        ("indicators", Arr(store.indicators.iter().map(stored_indicator).collect())),
        ("rules", Arr(store.rules.iter().map(rule_json).collect())),
    ]);
    if document.string().len() > LIMIT_BYTES {
        return Err(format!("The indicator store would pass its {LIMIT_BYTES} byte allowance; the existing record is unchanged"));
    }
    put(st, KEY, document);
    Ok(())
}

fn keep_indicator(row: &model::Indicator, kind: Option<model::Kind>, query: &str) -> bool {
    if kind.is_some_and(|kind| row.kind != kind) {
        return false;
    }
    if query.is_empty() {
        return true;
    }
    let folded = query.to_ascii_lowercase();
    row.value.to_ascii_lowercase().contains(&folded)
        || row.id.to_ascii_lowercase().contains(&folded)
        || row.source.to_ascii_lowercase().contains(&folded)
        || row.kind.as_str().contains(folded.as_str())
        || row.tags.iter().any(|tag| tag.to_ascii_lowercase().contains(&folded))
}

fn keep_rule(rule: &model::Rule, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let folded = query.to_ascii_lowercase();
    rule.id.to_ascii_lowercase().contains(&folded)
        || rule.title.to_ascii_lowercase().contains(&folded)
        || rule.format.contains(folded.as_str())
        || rule.severity.contains(folded.as_str())
        || rule.tags.iter().any(|tag| tag.to_ascii_lowercase().contains(&folded))
        || rule.literals.iter().any(|literal| literal.text.to_ascii_lowercase().contains(&folded))
}

fn listing(store: &model::Store, kind: Option<model::Kind>, query: &str, now: i64) -> Json {
    let indicators: Vec<Json> = store.indicators.iter().filter(|row| keep_indicator(row, kind, query)).map(|row| view_indicator(row, now)).collect();
    let rules: Vec<Json> = if kind.is_some() {
        Vec::new()
    } else {
        store.rules.iter().filter(|rule| keep_rule(rule, query)).map(rule_json).collect()
    };
    let indicator_count = indicators.len();
    let rule_count = rules.len();
    obj(vec![
        ("indicators", Arr(indicators)),
        ("rules", Arr(rules)),
        ("count", Num(indicator_count.to_string())),
        ("rule_count", Num(rule_count.to_string())),
    ])
}

fn selector(store: &model::Store, args: &Json) -> Result<usize> {
    let id = if get(args, "id") == &Null { String::new() } else { text_field(args, "id", 128)? };
    let kind = optional_kind(args)?;
    let value = if get(args, "value") == &Null { String::new() } else { text_field(args, "value", model::MAX_VALUE)? };
    store.resolve(&id, kind, &value).map_err(|reason| reason)
}

/// Live indicator values for the risk guard. A missing or unreadable store adds nothing.
pub(super) fn active_markers(st: &Json) -> Vec<String> {
    let document = get(st, KEY);
    if !matches!(document, Obj(_)) {
        return Vec::new();
    }
    let now = unix_secs();
    let mut markers = Vec::new();
    for row in array(document, "indicators") {
        if !matches!(row, Obj(_)) {
            continue;
        }
        if get(&row, "active") == &Bool(false) {
            continue;
        }
        match get(&row, "expiry") {
            Null => {}
            Num(text) | Str(text) => match text.parse::<i64>() {
                Ok(at) if now < at => {}
                _ => continue,
            },
            _ => continue,
        }
        let owned = text(&row, "value");
        let value = owned.trim();
        if value.is_empty() || value.len() > model::MAX_VALUE {
            continue;
        }
        if markers.iter().any(|have: &String| have.eq_ignore_ascii_case(value)) {
            continue;
        }
        markers.push(value.to_string());
    }
    markers
}

pub(super) fn execute(st: &mut Json, args: &Json, model_call: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_call)?;
    let now = unix_secs();
    let action = text(args, "action");
    match action.as_str() {
        "list" => {
            let store = load(st)?;
            Ok(listing(&store, optional_kind(args)?, "", now).string())
        }
        "search" => {
            let store = load(st)?;
            Ok(listing(&store, optional_kind(args)?, &text_field(args, "query", model::MAX_VALUE)?, now).string())
        }
        "match" => {
            let store = load(st)?;
            let hits = store.match_sample(&sample_of(args)?, now)?;
            let count = hits.len();
            Ok(obj(vec![("hits", Arr(hits.iter().map(hit_json).collect())), ("count", Num(count.to_string()))]).string())
        }
        "export" => {
            let store = load(st)?;
            let format = text_field(args, "format", 16)?;
            let body = if format == "stix" { store.export_stix(now) } else { store.export_values(now) };
            Ok(obj(vec![("format", s(&format)), ("body", s(&body))]).string())
        }
        "pull" => {
            let hint = if get(args, "format") == &Null { String::new() } else { text_field(args, "format", 32)? };
            let request = model::feed_request(&text_field(args, "url", model::MAX_VALUE)?, &hint)?;
            Ok(obj(vec![
                ("tool", s(request.tool)),
                ("method", s(request.method)),
                ("url", s(&request.url)),
                ("accept", s(&request.accept)),
                ("limit_bytes", Num(request.limit_bytes.to_string())),
                ("scheduled", Bool(request.scheduled)),
            ])
            .string())
        }
        "normalize_cve" => {
            let record = model::normalize_cve_document(&result_document(args)?)?;
            if boolean(args, "store") {
                let mut store = load(st)?;
                store.add(model::cve_draft(&record.id, now))?;
                save(st, &store)?;
            }
            Ok(cve_json(&record).string())
        }
        "add" => {
            let mut store = load(st)?;
            let kind = kind_of(args)?;
            let raw_value = text_field(args, "value", model::MAX_VALUE)?;
            let normalized = model::normalize(kind, &raw_value)?;
            let seen = if get(args, "seen") == &Null { now } else { signed(get(args, "seen"), "seen")? };
            let draft = model::Draft {
                kind,
                value: raw_value,
                tags: tags_of(args)?,
                source: if get(args, "source") == &Null { String::new() } else { text_field(args, "source", 256)? },
                confidence: if get(args, "confidence") == &Null {
                    None
                } else {
                    Some(signed(get(args, "confidence"), "confidence")? as u8)
                },
                expiry: if get(args, "expiry") == &Null { None } else { Some(signed(get(args, "expiry"), "expiry")?) },
                seen,
                active: true,
            };
            let created = store.add(draft)?;
            save(st, &store)?;
            let found = store
                .indicators
                .iter()
                .find(|item| item.kind == kind && item.value == normalized)
                .ok_or("The indicator store is not readable")?;
            Ok(obj(vec![("created", Bool(created)), ("indicator", view_indicator(found, now))]).string())
        }
        "tag" | "deactivate" | "expire" => {
            let mut store = load(st)?;
            let index = selector(&store, args)?;
            match action.as_str() {
                "tag" => store.tag(index, &tags_of(args)?)?,
                "deactivate" => store.deactivate(index)?,
                "expire" => store.expire_at(index, signed(get(args, "expiry"), "expiry")?)?,
                _ => return Err("Choose add, list, search, tag, deactivate, expire, ingest, match, export or pull".into()),
            }
            save(st, &store)?;
            let row = store.indicators.get(index).ok_or("The indicator store is not readable")?;
            Ok(view_indicator(row, now).string())
        }
        "ingest" => {
            let mut store = load(st)?;
            let source = if get(args, "source") == &Null { String::new() } else { text_field(args, "source", 256)? };
            let report = model::ingest_document(&mut store, &ingest_format(args)?, &document_of(args)?, now, &source)?;
            save(st, &store)?;
            Ok(obj(vec![
                ("indicators_new", Num(report.indicators_new.to_string())),
                ("indicators_merged", Num(report.indicators_merged.to_string())),
                ("rules_new", Num(report.rules_new.to_string())),
                ("rules_merged", Num(report.rules_merged.to_string())),
                ("skipped", Arr(report.skipped.iter().map(|reason| s(reason)).collect())),
                ("count", Num(store.indicators.len().to_string())),
                ("rule_count", Num(store.rules.len().to_string())),
            ])
            .string())
        }
        _ => Err("Choose add, list, search, tag, deactivate, expire, ingest, match, export, pull or normalize_cve".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intel_does_not_prompt_in_yolo() {
        let pending = obj(vec![
            ("tool", s(TOOL)),
            ("args", obj(vec![("action", s("add")), ("kind", s("ip")), ("value", s("198.51.100.10"))])),
        ]);
        let state = obj(vec![("permission_mode", s("yolo"))]);
        assert!(permissions::stands_down(&state, &pending));
        let review = obj(vec![("permission_mode", s("review"))]);
        assert!(!permissions::stands_down(&review, &pending));
    }

    #[test]
    fn normalize_cve_extracts_id_severity_refs() {
        let result = obj(vec![(
            "vulnerabilities",
            Arr(vec![obj(vec![(
                "cve",
                obj(vec![
                    ("id", s("CVE-2024-12345")),
                    (
                        "metrics",
                        obj(vec![(
                            "cvssMetricV31",
                            Arr(vec![obj(vec![(
                                "cvssData",
                                obj(vec![
                                    ("baseSeverity", s("HIGH")),
                                    ("baseScore", Num("7.5".into())),
                                ]),
                            )])]),
                        )]),
                    ),
                    (
                        "references",
                        Arr(vec![
                            obj(vec![("url", s("https://example.test/advisory"))]),
                            obj(vec![("url", s("https://example.test/advisory?api_key=super-secret-token"))]),
                        ]),
                    ),
                ]),
            )])]),
        )]);
        let mut state = obj(vec![("permission_mode", s("yolo"))]);
        let output = execute(
            &mut state,
            &obj(vec![("action", s("normalize_cve")), ("result", result)]),
            false,
        )
        .unwrap();
        let parsed = parse(&output).unwrap();
        assert_eq!(text(&parsed, "id"), "CVE-2024-12345");
        assert_eq!(text(&parsed, "severity"), "high");
        let refs: Vec<String> = array(&parsed, "refs")
            .iter()
            .map(|item| item.text().unwrap().to_string())
            .collect();
        assert_eq!(refs, vec!["https://example.test/advisory".to_string()]);
        assert!(!output.to_ascii_lowercase().contains("super-secret"));
        assert!(!output.contains("api_key"));
        assert!(get(&state, "intel_store") == &Null);
    }

    #[test]
    fn normalize_cve_rejects_text_without_a_cve_id() {
        let mut state = obj(vec![("permission_mode", s("yolo"))]);
        let error = execute(
            &mut state,
            &obj(vec![("action", s("normalize_cve")), ("result", s("vendor note without an identifier"))]),
            false,
        )
        .unwrap_err();
        assert!(error.contains("CVE id"));
    }

    #[test]
    fn normalize_cve_store_adds_cve_indicator() {
        let result = obj(vec![
            ("id", s("CVE-2020-0001")),
            ("severity", s("low")),
            ("password", s("super-secret-token")),
            ("refs", Arr(vec![s("https://example.test/low?token=super-secret-token")])),
        ]);
        let mut state = obj(vec![("permission_mode", s("yolo"))]);
        let pending = obj(vec![
            ("tool", s(TOOL)),
            (
                "args",
                obj(vec![("action", s("normalize_cve")), ("result", result.clone()), ("store", Bool(true))]),
            ),
        ]);
        assert!(permissions::stands_down(&state, &pending));
        execute(
            &mut state,
            &obj(vec![("action", s("normalize_cve")), ("result", result), ("store", Bool(true))]),
            false,
        )
        .unwrap();
        let listed = parse(&execute(&mut state, &obj(vec![("action", s("list")), ("kind", s("cve"))]), false).unwrap()).unwrap();
        let rows = array(&listed, "indicators");
        assert!(rows.iter().any(|row| text(row, "kind") == "cve" && text(row, "value") == "CVE-2020-0001"));
        let stored = get(&state, "intel_store").string();
        assert!(!stored.to_ascii_lowercase().contains("super-secret"));
        assert!(!stored.to_ascii_lowercase().contains("password"));
        assert!(!stored.to_ascii_lowercase().contains("token"));
    }
}
