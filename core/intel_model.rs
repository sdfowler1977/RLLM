//! Typed threat-indicator store and offline document parsers.
//!
//! No I/O. Callers pass document text and a clock reading. A feed pull is a
//! request for the existing network tool; this module never opens a socket
//! and never schedules one.

pub const MAX_INDICATORS: usize = 2048;
pub const MAX_RULES: usize = 512;
pub const MAX_DOCUMENT: usize = 256 * 1024;
pub const MAX_SAMPLE: usize = 64 * 1024;
pub const MAX_VALUE: usize = 2048;
pub const MAX_TAGS: usize = 32;
pub const MAX_TAG: usize = 64;
pub const MAX_LITERALS: usize = 64;
pub const MAX_LITERAL: usize = 512;
pub const MAX_HITS: usize = 64;
pub const FEED_LIMIT: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ip,
    Domain,
    Url,
    Hash,
    Email,
    Rule,
    Cve,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Domain => "domain",
            Self::Url => "url",
            Self::Hash => "hash",
            Self::Email => "email",
            Self::Rule => "rule",
            Self::Cve => "cve",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "ip" => Some(Self::Ip),
            "domain" => Some(Self::Domain),
            "url" => Some(Self::Url),
            "hash" => Some(Self::Hash),
            "email" => Some(Self::Email),
            "rule" => Some(Self::Rule),
            "cve" => Some(Self::Cve),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Literal {
    pub text: String,
    pub casefold: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Indicator {
    pub id: String,
    pub kind: Kind,
    pub value: String,
    pub tags: Vec<String>,
    pub source: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub confidence: u8,
    pub expiry: Option<i64>,
    pub active: bool,
}

impl Indicator {
    pub fn is_live(&self, now: i64) -> bool {
        self.active && self.expiry.map(|at| now < at).unwrap_or(true)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub format: String,
    pub title: String,
    pub severity: String,
    pub tags: Vec<String>,
    pub literals: Vec<Literal>,
}

#[derive(Clone, Debug)]
pub struct Draft {
    pub kind: Kind,
    pub value: String,
    pub tags: Vec<String>,
    pub source: String,
    pub confidence: Option<u8>,
    pub expiry: Option<i64>,
    pub seen: i64,
    pub active: bool,
}

#[derive(Clone, Debug)]
pub struct RuleDraft {
    pub format: String,
    pub id: String,
    pub title: String,
    pub severity: String,
    pub tags: Vec<String>,
    pub literals: Vec<Literal>,
}

#[derive(Clone, Debug, Default)]
pub struct Store {
    pub indicators: Vec<Indicator>,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestReport {
    pub indicators_new: usize,
    pub indicators_merged: usize,
    pub rules_new: usize,
    pub rules_merged: usize,
    pub skipped: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub origin: String,
    pub id: String,
    pub format: String,
    pub literal: String,
    pub at: usize,
    pub explain: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedRequest {
    pub tool: &'static str,
    pub method: &'static str,
    pub url: String,
    pub accept: String,
    pub limit_bytes: usize,
    pub scheduled: bool,
}

impl Store {
    pub fn add(&mut self, draft: Draft) -> Result<bool, String> {
        let value = normalize(draft.kind, &draft.value)?;
        let mut tags = clean_tags(&draft.tags)?;
        let source = clean_note(&draft.source, "source", 256)?;
        let confidence = draft.confidence.unwrap_or(50);
        if confidence > 100 {
            return Err("confidence must be 0–100".into());
        }
        if draft.seen < 0 {
            return Err("seen time is negative".into());
        }
        if let Some(row) = self.indicators.iter_mut().find(|row| row.kind == draft.kind && row.value == value) {
            merge_tags(&mut row.tags, &tags)?;
            row.first_seen = row.first_seen.min(draft.seen);
            row.last_seen = row.last_seen.max(draft.seen);
            row.confidence = row.confidence.max(confidence);
            if row.source.is_empty() {
                row.source = source;
            }
            row.expiry = match (row.expiry, draft.expiry) {
                (Some(left), Some(right)) => Some(left.max(right)),
                (Some(left), None) => Some(left),
                (None, Some(right)) => Some(right),
                (None, None) => None,
            };
            if draft.active {
                row.active = true;
            }
            return Ok(false);
        }
        if self.indicators.len() >= MAX_INDICATORS {
            return Err("indicator store is full".into());
        }
        tags.truncate(MAX_TAGS);
        self.indicators.push(Indicator {
            id: indicator_id(draft.kind, &value),
            kind: draft.kind,
            value,
            tags,
            source,
            first_seen: draft.seen,
            last_seen: draft.seen,
            confidence,
            expiry: draft.expiry,
            active: draft.active,
        });
        Ok(true)
    }

    pub fn add_rule(&mut self, draft: RuleDraft) -> Result<bool, String> {
        let format = draft.format.trim().to_ascii_lowercase();
        if !matches!(format.as_str(), "sigma" | "yara" | "suricata") {
            return Err("rule format must be sigma, yara, or suricata".into());
        }
        let id = clean_note(&draft.id, "rule id", 128)?;
        if id.is_empty() {
            return Err("rule id is empty".into());
        }
        let title = clean_note(&draft.title, "rule title", 256)?;
        if title.is_empty() {
            return Err("rule title is empty".into());
        }
        let severity = canonical_severity(&draft.severity)?;
        let tags = clean_tags(&draft.tags)?;
        let mut literals = Vec::new();
        for literal in draft.literals {
            let text = literal.text.trim();
            if text.is_empty() {
                continue;
            }
            if text.len() > MAX_LITERAL {
                return Err("a rule literal is too long".into());
            }
            if text.chars().any(|ch| ch == '\0' || (ch.is_control() && ch != '\t')) {
                return Err("a rule literal contains a control character".into());
            }
            if literals.iter().any(|have: &Literal| have.text == text) {
                continue;
            }
            literals.push(Literal { text: text.to_string(), casefold: literal.casefold });
            if literals.len() > MAX_LITERALS {
                return Err("a rule has too many literals".into());
            }
        }
        if literals.is_empty() {
            return Err("rule has no literal strings".into());
        }
        if let Some(row) = self.rules.iter_mut().find(|row| row.format == format && row.id == id) {
            row.title = title;
            row.severity = severity;
            merge_tags(&mut row.tags, &tags)?;
            for literal in literals {
                if !row.literals.iter().any(|have| have.text == literal.text) {
                    row.literals.push(literal);
                }
            }
            if row.literals.len() > MAX_LITERALS {
                return Err("a rule has too many literals".into());
            }
            return Ok(false);
        }
        if self.rules.len() >= MAX_RULES {
            return Err("rule store is full".into());
        }
        self.rules.push(Rule { id, format, title, severity, tags, literals });
        Ok(true)
    }

    pub fn resolve(&self, id: &str, kind: Option<Kind>, value: &str) -> Result<usize, String> {
        if !id.is_empty() {
            return self.indicators.iter().position(|row| row.id == id).ok_or_else(|| format!("no indicator {id}"));
        }
        let kind = kind.ok_or_else(|| "name the indicator id or its type and value".to_string())?;
        let value = normalize(kind, value)?;
        let hits: Vec<usize> = self
            .indicators
            .iter()
            .enumerate()
            .filter(|(_, row)| row.kind == kind && row.value == value)
            .map(|(index, _)| index)
            .collect();
        match hits.as_slice() {
            [index] => Ok(*index),
            [] => Err("no indicator has that type and value".into()),
            _ => Err("more than one indicator has that value".into()),
        }
    }

    pub fn tag(&mut self, index: usize, tags: &[String]) -> Result<(), String> {
        let tags = clean_tags(tags)?;
        if tags.is_empty() {
            return Err("tag needs at least one tag".into());
        }
        let row = self.indicators.get_mut(index).ok_or("no indicator")?;
        merge_tags(&mut row.tags, &tags)
    }

    pub fn deactivate(&mut self, index: usize) -> Result<(), String> {
        self.indicators.get_mut(index).ok_or("no indicator")?.active = false;
        Ok(())
    }

    pub fn expire_at(&mut self, index: usize, at: i64) -> Result<(), String> {
        if at < 0 {
            return Err("expiry is negative".into());
        }
        self.indicators.get_mut(index).ok_or("no indicator")?.expiry = Some(at);
        Ok(())
    }

    pub fn active_markers(&self, now: i64) -> Vec<String> {
        self.indicators.iter().filter(|row| row.is_live(now)).map(|row| row.value.clone()).collect()
    }

    pub fn export_values(&self, now: i64) -> String {
        let mut values: Vec<String> = self.indicators.iter().filter(|row| row.is_live(now)).map(|row| row.value.clone()).collect();
        values.sort();
        values.dedup();
        if values.is_empty() {
            String::new()
        } else {
            values.join("\n")
        }
    }

    pub fn export_stix(&self, now: i64) -> String {
        let live: Vec<&Indicator> = self.indicators.iter().filter(|row| row.is_live(now)).collect();
        let mut objects = String::new();
        for (index, row) in live.iter().enumerate() {
            if index > 0 {
                objects.push(',');
            }
            let pattern = pattern_for(row.kind, &row.value);
            let id = format!("indicator--{}", uuid_from(&format!("{}|{}", row.kind.as_str(), row.value)));
            objects.push_str("{\"type\":\"indicator\",\"spec_version\":\"2.1\",\"id\":");
            objects.push_str(&js_str(&id));
            objects.push_str(",\"created\":");
            objects.push_str(&js_str(&rfc3339(row.first_seen)));
            objects.push_str(",\"modified\":");
            objects.push_str(&js_str(&rfc3339(row.last_seen)));
            objects.push_str(",\"pattern\":");
            objects.push_str(&js_str(&pattern));
            objects.push_str(",\"pattern_type\":\"stix\",\"valid_from\":");
            objects.push_str(&js_str(&rfc3339(row.first_seen)));
            if let Some(expiry) = row.expiry {
                objects.push_str(",\"valid_until\":");
                objects.push_str(&js_str(&rfc3339(expiry)));
            }
            objects.push_str(",\"confidence\":");
            objects.push_str(&row.confidence.to_string());
            objects.push_str(",\"labels\":[");
            for (tag_at, tag) in row.tags.iter().enumerate() {
                if tag_at > 0 {
                    objects.push(',');
                }
                objects.push_str(&js_str(tag));
            }
            objects.push_str("]}");
        }
        let bundle = format!("bundle|{objects}");
        format!("{{\"type\":\"bundle\",\"id\":\"bundle--{}\",\"objects\":[{objects}]}}", uuid_from(&bundle))
    }

    pub fn match_sample(&self, sample: &str, now: i64) -> Result<Vec<Hit>, String> {
        if sample.len() > MAX_SAMPLE {
            return Err(format!("sample must be at most {MAX_SAMPLE} bytes"));
        }
        let folded = sample.to_ascii_lowercase();
        let mut hits = Vec::new();
        for row in self.indicators.iter().filter(|row| row.is_live(now)) {
            if row.value.is_empty() {
                continue;
            }
            let needle = row.value.to_ascii_lowercase();
            if let Some(at) = folded.find(&needle) {
                hits.push(Hit {
                    origin: "indicator".into(),
                    id: row.id.clone(),
                    format: row.kind.as_str().into(),
                    literal: row.value.clone(),
                    at,
                    explain: format!("indicator {} ({}) matched {} at byte {at}", row.id, row.kind.as_str(), row.value),
                });
            }
            if hits.len() >= MAX_HITS {
                return Ok(hits);
            }
        }
        for rule in &self.rules {
            for literal in &rule.literals {
                if literal.text.chars().count() < 4 {
                    continue;
                }
                let at = if literal.casefold {
                    folded.find(&literal.text.to_ascii_lowercase())
                } else {
                    sample.find(&literal.text)
                };
                if let Some(at) = at {
                    hits.push(Hit {
                        origin: "rule".into(),
                        id: rule.id.clone(),
                        format: rule.format.clone(),
                        literal: literal.text.clone(),
                        at,
                        explain: format!(
                            "{} {} ({}) matched literal {} at byte {at}",
                            rule.format, rule.id, rule.severity, literal.text
                        ),
                    });
                }
                if hits.len() >= MAX_HITS {
                    return Ok(hits);
                }
            }
        }
        Ok(hits)
    }
}

pub fn normalize(kind: Kind, raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_VALUE || raw.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return Err(format!("{} value must contain 1–{MAX_VALUE} printable bytes", kind.as_str()));
    }
    match kind {
        Kind::Ip => normalize_ip(raw),
        Kind::Domain => normalize_domain(raw),
        Kind::Url => normalize_url(raw),
        Kind::Hash => normalize_hash(raw),
        Kind::Email => normalize_email(raw),
        Kind::Rule => Ok(raw.to_string()),
        Kind::Cve => canonicalize_cve(raw).ok_or_else(|| "cve value must be a CVE id".to_string()),
    }
}

pub fn feed_request(url: &str, format_hint: &str) -> Result<FeedRequest, String> {
    let url = url.trim();
    if url.len() > MAX_VALUE || url.chars().any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\') {
        return Err("feed url must be one https address without spaces".into());
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("feed url must use https".into());
    };
    if rest.is_empty() {
        return Err("feed url is missing a host".into());
    }
    let (authority, _) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("feed url must not carry user info".into());
    }
    let query = rest.split_once('?').map(|(_, query)| query).unwrap_or("");
    for pair in query.split('&') {
        let name = pair.split_once('=').map(|(name, _)| name).unwrap_or(pair);
        if matches!(name.to_ascii_lowercase().as_str(), "token" | "key" | "password" | "secret" | "access_token" | "apikey") {
            return Err("feed url contains a credential parameter".into());
        }
    }
    let accept = match format_hint.trim().to_ascii_lowercase().as_str() {
        "stix" => "application/stix+json",
        "taxii" => "application/taxii+json;version=2.1",
        "misp" => "application/json",
        "sigma" | "yara" | "suricata" => "text/plain",
        "csv" | "feed" | "text" => "text/plain",
        _ => "application/json, text/plain",
    };
    Ok(FeedRequest {
        tool: "web_read",
        method: "GET",
        url: url.to_string(),
        accept: accept.to_string(),
        limit_bytes: FEED_LIMIT,
        scheduled: false,
    })
}

pub fn ingest_document(store: &mut Store, format: &str, document: &str, now: i64, source: &str) -> Result<IngestReport, String> {
    if document.len() > MAX_DOCUMENT {
        return Err(format!("document must be at most {MAX_DOCUMENT} bytes"));
    }
    if document.contains('\0') {
        return Err("document contains a NUL byte".into());
    }
    let source = if source.trim().is_empty() { format } else { source.trim() };
    match format.trim().to_ascii_lowercase().as_str() {
        "stix" => ingest_stix(store, document, now, source, true),
        "taxii" => ingest_stix(store, document, now, source, false),
        "misp" => ingest_misp(store, document, now, source),
        "feed" | "csv" | "text" => ingest_feed(store, document, now, source),
        "sigma" => ingest_rules(store, &parse_sigma(document)?),
        "yara" => ingest_rules(store, &parse_yara(document)?),
        "suricata" => ingest_rules(store, &parse_suricata(document)?),
        _ => Err("format must be stix, misp, taxii, feed, sigma, yara, or suricata".into()),
    }
}

fn ingest_rules(store: &mut Store, rules: &[RuleDraft]) -> Result<IngestReport, String> {
    let mut report = IngestReport::default();
    for rule in rules {
        if store.add_rule(rule.clone())? {
            report.rules_new += 1;
        } else {
            report.rules_merged += 1;
        }
    }
    Ok(report)
}

fn remember(store: &mut Store, draft: Draft, report: &mut IngestReport) -> Result<(), String> {
    if store.add(draft)? {
        report.indicators_new += 1;
    } else {
        report.indicators_merged += 1;
    }
    Ok(())
}

fn note_skip(report: &mut IngestReport, reason: String) {
    if report.skipped.len() < 32 {
        report.skipped.push(reason);
    }
}

fn ingest_stix(store: &mut Store, document: &str, now: i64, source: &str, bundle: bool) -> Result<IngestReport, String> {
    let root = parse_json(document)?;
    if bundle {
        match get(&root, "type").and_then(Val::as_str) {
            Some("bundle") => {}
            _ => return Err("stix document type must be bundle".into()),
        }
    }
    let objects = get(&root, "objects").and_then(Val::as_arr).ok_or("document needs an objects array")?;
    if objects.len() > MAX_INDICATORS {
        return Err("document has too many objects".into());
    }
    let mut report = IngestReport::default();
    if !bundle {
        if let Some(Val::Bool(true)) = get(&root, "more") {
            note_skip(&mut report, "envelope more flag is set; remaining pages were not fetched".into());
        }
    }
    for object in objects {
        match drafts_from_stix_object(object, now, source) {
            Ok(drafts) => {
                if drafts.is_empty() {
                    note_skip(&mut report, "object has no single-comparison indicator".into());
                }
                for draft in drafts {
                    remember(store, draft, &mut report)?;
                }
            }
            Err(reason) => note_skip(&mut report, reason),
        }
    }
    Ok(report)
}

fn drafts_from_stix_object(object: &Val, now: i64, source: &str) -> Result<Vec<Draft>, String> {
    let Val::Obj(_) = object else { return Err("stix object must be an object".into()); };
    let kind_name = get(object, "type").and_then(Val::as_str).unwrap_or("");
    let object_source = get(object, "id").and_then(Val::as_str).unwrap_or(source).to_string();
    if kind_name == "indicator" || (kind_name == "observed-data" && get(object, "pattern").and_then(Val::as_str).is_some()) {
        let pattern = get(object, "pattern").and_then(Val::as_str).ok_or("indicator pattern is missing")?;
        if let Some(pattern_type) = get(object, "pattern_type").and_then(Val::as_str) {
            if !pattern_type.eq_ignore_ascii_case("stix") {
                return Err(format!("pattern type {pattern_type} is not a single comparison"));
            }
        }
        let comparisons = single_comparison(pattern)?;
        let seen = get(object, "valid_from")
            .or_else(|| get(object, "first_observed"))
            .and_then(Val::as_str)
            .map(parse_rfc3339)
            .transpose()?
            .unwrap_or(now);
        let expiry = get(object, "valid_until")
            .or_else(|| get(object, "last_observed"))
            .and_then(Val::as_str)
            .map(parse_rfc3339)
            .transpose()?;
        let confidence = optional_confidence(get(object, "confidence"))?;
        let mut tags = string_list(get(object, "labels"));
        tags.extend(string_list(get(object, "indicator_types")));
        let mut drafts = Vec::new();
        for (kind, value) in comparisons {
            drafts.push(Draft {
                kind,
                value,
                tags: tags.clone(),
                source: object_source.clone(),
                confidence,
                expiry,
                seen,
                active: true,
            });
        }
        return Ok(drafts);
    }
    if kind_name == "observed-data" {
        let mut drafts = Vec::new();
        if let Some(Val::Obj(items)) = get(object, "objects") {
            for (_, child) in items {
                drafts.extend(sco_drafts(child, now, &object_source)?);
            }
        }
        return Ok(drafts);
    }
    sco_drafts(object, now, &object_source)
}

fn sco_drafts(object: &Val, now: i64, source: &str) -> Result<Vec<Draft>, String> {
    let kind_name = get(object, "type").and_then(Val::as_str).unwrap_or("");
    let mut drafts = Vec::new();
    let push = |drafts: &mut Vec<Draft>, kind: Kind, value: String| {
        drafts.push(Draft {
            kind,
            value,
            tags: Vec::new(),
            source: source.to_string(),
            confidence: None,
            expiry: None,
            seen: now,
            active: true,
        });
    };
    match kind_name {
        "ipv4-addr" | "ipv6-addr" => {
            if let Some(value) = get(object, "value").and_then(Val::as_str) {
                push(&mut drafts, Kind::Ip, value.to_string());
            }
        }
        "domain-name" => {
            if let Some(value) = get(object, "value").and_then(Val::as_str) {
                push(&mut drafts, Kind::Domain, value.to_string());
            }
        }
        "url" => {
            if let Some(value) = get(object, "value").and_then(Val::as_str) {
                push(&mut drafts, Kind::Url, value.to_string());
            }
        }
        "email-addr" => {
            if let Some(value) = get(object, "value").and_then(Val::as_str) {
                push(&mut drafts, Kind::Email, value.to_string());
            }
        }
        "file" => {
            if let Some(Val::Obj(items)) = get(object, "hashes") {
                for (name, value) in items {
                    if !matches!(name.to_ascii_uppercase().as_str(), "MD5" | "SHA-1" | "SHA-256" | "SHA-512" | "SHA1" | "SHA256") {
                        continue;
                    }
                    if let Some(text) = value.as_str() {
                        push(&mut drafts, Kind::Hash, text.to_string());
                    }
                }
            }
        }
        _ => {}
    }
    Ok(drafts)
}

fn single_comparison(pattern: &str) -> Result<Vec<(Kind, String)>, String> {
    let pattern = pattern.trim();
    if !pattern.starts_with('[') || !pattern.ends_with(']') {
        return Err("pattern is not a single comparison".into());
    }
    let inner = &pattern[1..pattern.len() - 1];
    if has_bool_or_bracket(inner) {
        return Err("pattern is not a single comparison".into());
    }
    let (path, op, raw_value) = split_comparison(inner)?;
    let kind = path_kind(path)?;
    let mut values = Vec::new();
    if op.eq_ignore_ascii_case("in") {
        let list = raw_value.trim();
        if !list.starts_with('(') || !list.ends_with(')') {
            return Err("IN comparison needs a parenthesized list".into());
        }
        values.extend(quoted_list(&list[1..list.len() - 1])?);
    } else {
        values.push(quoted_value(raw_value.trim())?);
    }
    if values.is_empty() {
        return Err("comparison has no value".into());
    }
    Ok(values.into_iter().map(|value| (kind, value)).collect())
}

fn has_bool_or_bracket(text: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut word = String::new();
    let flush = |word: &mut String| -> bool {
        let hit = matches!(word.to_ascii_uppercase().as_str(), "AND" | "OR" | "FOLLOWEDBY" | "WITHIN" | "REPEATS" | "START" | "STOP");
        word.clear();
        hit
    };
    for ch in text.chars() {
        if let Some(mark) = quote {
            if ch == '\\' {
                continue;
            }
            if ch == mark {
                quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            if flush(&mut word) {
                return true;
            }
            quote = Some(ch);
            continue;
        }
        if ch == '[' || ch == ']' {
            return true;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            word.push(ch);
        } else if flush(&mut word) {
            return true;
        }
    }
    flush(&mut word)
}

fn split_comparison(inner: &str) -> Result<(&str, &str, &str), String> {
    let bytes = inner.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if let Some(mark) = quote {
            if ch == b'\\' {
                i += 2;
                continue;
            }
            if ch == mark {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == b'\'' || ch == b'"' {
            quote = Some(ch);
            i += 1;
            continue;
        }
        if ch == b'=' && i > 0 && !matches!(bytes[i - 1], b'!' | b'<' | b'>') {
            return Ok((inner[..i].trim(), "=", inner[i + 1..].trim()));
        }
        if inner[i..].len() >= 2 && inner[i..].as_bytes()[..2].eq_ignore_ascii_case(b"in") {
            let before = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after = i + 2 >= bytes.len() || !bytes[i + 2].is_ascii_alphanumeric();
            if before && after {
                return Ok((inner[..i].trim(), "IN", inner[i + 2..].trim()));
            }
        }
        i += 1;
    }
    Err("comparison needs one = or IN operator".into())
}

fn path_kind(path: &str) -> Result<Kind, String> {
    let flat: String = path.chars().filter(|ch| *ch != '\'' && *ch != '"' && !ch.is_whitespace()).collect();
    if flat.starts_with("file:hashes.") {
        return Ok(Kind::Hash);
    }
    match flat.as_str() {
        "ipv4-addr:value" | "ipv6-addr:value" => Ok(Kind::Ip),
        "domain-name:value" => Ok(Kind::Domain),
        "url:value" => Ok(Kind::Url),
        "email-addr:value" => Ok(Kind::Email),
        "x-rule:value" => Ok(Kind::Rule),
        _ => Err(format!("unsupported pattern path {path}")),
    }
}

fn quoted_value(text: &str) -> Result<String, String> {
    let mut chars = text.chars();
    let quote = chars.next().filter(|ch| *ch == '\'' || *ch == '"').ok_or("comparison value must be quoted")?;
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let next = chars.next().ok_or("truncated escape")?;
            out.push(next);
            continue;
        }
        if ch == quote {
            if chars.any(|extra| !extra.is_whitespace()) {
                return Err("comparison value has trailing text".into());
            }
            return Ok(out);
        }
        out.push(ch);
    }
    Err("unterminated comparison value".into())
}

fn quoted_list(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut rest = text.trim();
    while !rest.is_empty() {
        rest = rest.trim_start().trim_start_matches(',').trim_start();
        if rest.is_empty() {
            break;
        }
        let quote = rest.chars().next().ok_or("IN list needs quoted values")?;
        if quote != '\'' && quote != '"' {
            return Err("IN list values must be quoted".into());
        }
        let mut end = None;
        let mut escaped = false;
        for (index, ch) in rest.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == quote {
                end = Some(index);
                break;
            }
        }
        let end = end.ok_or("unterminated IN value")?;
        out.push(quoted_value(&rest[..=end])?);
        rest = &rest[end + quote.len_utf8()..];
    }
    Ok(out)
}

fn ingest_misp(store: &mut Store, document: &str, now: i64, source: &str) -> Result<IngestReport, String> {
    let root = parse_json(document)?;
    let event = misp_event(&root).ok_or("misp document needs an event or attribute list")?;
    let event_tags = misp_names(get(event, "Tag"));
    let mut attributes: Vec<&Val> = Vec::new();
    if let Some(list) = get(event, "Attribute").and_then(Val::as_arr) {
        attributes.extend(list);
    }
    if let Some(objects) = get(event, "Object").and_then(Val::as_arr) {
        for object in objects {
            if let Some(list) = get(object, "Attribute").and_then(Val::as_arr) {
                attributes.extend(list);
            }
        }
    }
    if attributes.len() > MAX_INDICATORS {
        return Err("misp document has too many attributes".into());
    }
    let mut report = IngestReport::default();
    for attribute in attributes {
        match misp_draft(attribute, &event_tags, now, source) {
            Ok(Some(draft)) => remember(store, draft, &mut report)?,
            Ok(None) => note_skip(&mut report, "attribute type has no indicator kind".into()),
            Err(reason) => note_skip(&mut report, reason),
        }
    }
    Ok(report)
}

fn misp_event(root: &Val) -> Option<&Val> {
    if get(root, "Event").is_some() {
        return get(root, "Event");
    }
    if let Some(response) = get(root, "response") {
        if get(response, "Event").is_some() {
            return get(response, "Event");
        }
        if get(response, "Attribute").is_some() {
            return Some(response);
        }
    }
    if get(root, "Attribute").is_some() {
        return Some(root);
    }
    None
}

fn misp_draft(attribute: &Val, event_tags: &[String], now: i64, source: &str) -> Result<Option<Draft>, String> {
    if get(attribute, "deleted").and_then(Val::as_bool) == Some(true) {
        return Err("attribute is deleted".into());
    }
    let type_name = get(attribute, "type").and_then(Val::as_str).ok_or("attribute type is missing")?;
    let value = get(attribute, "value").and_then(Val::as_str).ok_or("attribute value is missing")?;
    let Some((kind, value)) = misp_kind(type_name, value)? else {
        return Ok(None);
    };
    let mut tags = event_tags.to_vec();
    tags.extend(misp_names(get(attribute, "Tag")));
    if let Some(galaxies) = get(attribute, "Galaxy").and_then(Val::as_arr) {
        for galaxy in galaxies {
            if let Some(name) = get(galaxy, "name").and_then(Val::as_str) {
                tags.push(name.to_string());
            }
        }
    }
    let seen = get(attribute, "timestamp").and_then(Val::as_i64).unwrap_or(now);
    let confidence = optional_confidence(get(attribute, "confidence"))?.or(Some(if truthy(get(attribute, "to_ids")) {
        70
    } else {
        40
    }));
    Ok(Some(Draft {
        kind,
        value,
        tags,
        source: source.to_string(),
        confidence,
        expiry: None,
        seen,
        active: true,
    }))
}

fn misp_kind(type_name: &str, value: &str) -> Result<Option<(Kind, String)>, String> {
    let type_name = type_name.trim().to_ascii_lowercase();
    let base = type_name.split('|').next().unwrap_or(type_name.as_str());
    let value = value.trim();
    if type_name.split('|').any(|part| matches!(part, "md5" | "sha1" | "sha256" | "sha512" | "authentihash")) {
        if let Some(part) = value.split('|').find(|part| {
            let hex: String = part.chars().filter(|ch| *ch != ':').collect();
            matches!(hex.len(), 32 | 40 | 64 | 128)
        }) {
            return Ok(Some((Kind::Hash, part.to_string())));
        }
        return Ok(None);
    }
    let picked = if type_name.contains('|') {
        value.split('|').find(|part| looks_like(base, part)).unwrap_or(value).to_string()
    } else {
        value.to_string()
    };
    let kind = match base {
        "ip-src" | "ip-dst" | "ip" => Kind::Ip,
        "domain" | "hostname" => Kind::Domain,
        "url" | "uri" | "link" => Kind::Url,
        "md5" | "sha1" | "sha256" | "sha512" | "authentihash" => Kind::Hash,
        "email-src" | "email-dst" | "email" | "target-email" | "whois-registrant-email" => Kind::Email,
        _ => return Ok(None),
    };
    if type_name.contains('|') && kind == Kind::Ip {
        if let Some((ip, _)) = value.split_once('|') {
            return Ok(Some((kind, ip.to_string())));
        }
    }
    if kind == Kind::Hash && value.contains('|') {
        if let Some(part) = value.split('|').find(|part| {
            let hex: String = part.chars().filter(|ch| *ch != ':').collect();
            matches!(hex.len(), 32 | 40 | 64 | 128)
        }) {
            return Ok(Some((kind, part.to_string())));
        }
    }
    Ok(Some((kind, picked)))
}

fn looks_like(base: &str, part: &str) -> bool {
    match base {
        "domain" | "hostname" => part.contains('.'),
        "ip-src" | "ip-dst" | "ip" => part.contains('.') || part.contains(':'),
        _ => false,
    }
}

fn ingest_feed(store: &mut Store, document: &str, now: i64, source: &str) -> Result<IngestReport, String> {
    let mut rows = Vec::new();
    let mut header: Option<Vec<String>> = None;
    let mut csv = false;
    for (index, line) in document.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if header.is_none() && !csv && line.contains(',') {
            csv = true;
            let cells = split_csv(line)?;
            if cells.first().map(|cell| matches!(cell.to_ascii_lowercase().as_str(), "type" | "kind" | "indicator")).unwrap_or(false) {
                header = Some(cells.iter().map(|cell| cell.to_ascii_lowercase()).collect());
                continue;
            }
        }
        if csv || line.contains(',') {
            let cells = split_csv(line)?;
            rows.push(feed_cells(&cells, header.as_deref()).map_err(|reason| format!("line {}: {reason}", index + 1))?);
        } else {
            rows.push(infer_feed(line).map_err(|reason| format!("line {}: {reason}", index + 1))?);
        }
        if rows.len() > MAX_INDICATORS {
            return Err("feed has too many rows".into());
        }
    }
    if rows.is_empty() {
        return Err("feed has no indicators".into());
    }
    let mut report = IngestReport::default();
    for (kind, value, tags) in rows {
        remember(
            store,
            Draft {
                kind,
                value,
                tags,
                source: source.to_string(),
                confidence: None,
                expiry: None,
                seen: now,
                active: true,
            },
            &mut report,
        )?;
    }
    Ok(report)
}

fn feed_cells(cells: &[String], header: Option<&[String]>) -> Result<(Kind, String, Vec<String>), String> {
    let column = |name: &str, index: usize| -> String {
        if let Some(header) = header {
            if let Some(found) = header.iter().position(|cell| cell == name) {
                return cells.get(found).cloned().unwrap_or_default();
            }
        }
        cells.get(index).cloned().unwrap_or_default()
    };
    let type_name = column("type", 0);
    let value = if header.map(|items| items.iter().any(|cell| cell == "value")).unwrap_or(false) || cells.len() > 1 {
        column("value", 1)
    } else {
        type_name.clone()
    };
    let kind = if header.is_some() || cells.len() > 1 {
        Kind::parse(&type_name).ok_or_else(|| format!("unknown feed type {type_name}"))?
    } else {
        return infer_feed(&value);
    };
    if value.trim().is_empty() {
        return Err("feed value is empty".into());
    }
    let tags = column("tags", 2)
        .split(|ch| ch == ';' || ch == '|')
        .map(|tag| tag.trim().to_string())
        .filter(|tag| !tag.is_empty())
        .collect();
    Ok((kind, value, tags))
}

fn infer_feed(value: &str) -> Result<(Kind, String, Vec<String>), String> {
    let value = value.trim();
    if value.starts_with("http://") || value.starts_with("https://") {
        return Ok((Kind::Url, value.to_string(), Vec::new()));
    }
    if value.contains('@') && normalize(Kind::Email, value).is_ok() {
        return Ok((Kind::Email, value.to_string(), Vec::new()));
    }
    if normalize(Kind::Ip, value).is_ok() {
        return Ok((Kind::Ip, value.to_string(), Vec::new()));
    }
    if normalize(Kind::Hash, value).is_ok() {
        return Ok((Kind::Hash, value.to_string(), Vec::new()));
    }
    if normalize(Kind::Domain, value).is_ok() {
        return Ok((Kind::Domain, value.to_string(), Vec::new()));
    }
    Err(format!("could not infer a type for {value}"))
}

fn split_csv(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in line.chars() {
        if let Some(mark) = quote {
            if ch == mark {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }
        if ch == ',' {
            out.push(cur.trim().to_string());
            cur.clear();
            continue;
        }
        cur.push(ch);
    }
    if quote.is_some() {
        return Err("unterminated csv quote".into());
    }
    out.push(cur.trim().to_string());
    Ok(out)
}

fn parse_sigma(document: &str) -> Result<Vec<RuleDraft>, String> {
    let root = parse_yaml(document)?;
    let title = yaml_str(&root, "title").ok_or("sigma title is missing")?;
    let id = yaml_str(&root, "id").unwrap_or_else(|| slug(&title));
    let severity = yaml_str(&root, "level").unwrap_or_else(|| "medium".into());
    canonical_severity(&severity)?;
    let tags = yaml_strings(yaml_get(&root, "tags"));
    let detection = yaml_get(&root, "detection").ok_or("sigma detection is missing")?;
    let mut literals = Vec::new();
    collect_yaml_literals(detection, &mut literals)?;
    Ok(vec![RuleDraft {
        format: "sigma".into(),
        id,
        title,
        severity,
        tags,
        literals: literals.into_iter().map(|text| Literal { text, casefold: true }).collect(),
    }])
}

fn parse_yara(document: &str) -> Result<Vec<RuleDraft>, String> {
    let clean = strip_comments(document)?;
    let bytes = clean.as_bytes();
    let mut index = 0;
    let mut rules = Vec::new();
    while index < bytes.len() {
        if word_at(&clean, index, "rule") {
            let (rule, next) = one_yara(&clean, index)?;
            rules.push(rule);
            index = next;
            if rules.len() > MAX_RULES {
                return Err("too many yara rules".into());
            }
        } else {
            index += clean[index..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1);
        }
    }
    if rules.is_empty() {
        return Err("no yara rule".into());
    }
    Ok(rules)
}

fn one_yara(text: &str, at: usize) -> Result<(RuleDraft, usize), String> {
    let bytes = text.as_bytes();
    let mut index = at + 4;
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    let (name, mut index) = ident_at(text, index)?;
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    let mut tags = Vec::new();
    if bytes.get(index) == Some(&b':') {
        index += 1;
        loop {
            while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            if bytes.get(index) == Some(&b'{') || index >= bytes.len() {
                break;
            }
            let (tag, next) = ident_at(text, index)?;
            tags.push(tag.to_string());
            index = next;
        }
    }
    if bytes.get(index) != Some(&b'{') {
        return Err(format!("yara rule {name} is missing a body"));
    }
    let end = matching_brace(text, index)?;
    let body = &text[index + 1..end];
    let meta = section_body(body, "meta");
    let strings = section_body(body, "strings").unwrap_or("");
    let title = meta_value(meta, "description").unwrap_or_else(|| name.to_string());
    let id = meta_value(meta, "id").unwrap_or_else(|| name.to_string());
    let severity = meta_value(meta, "severity").or_else(|| meta_value(meta, "level")).unwrap_or_else(|| "medium".into());
    let literals = yara_literals(strings)?;
    Ok((
        RuleDraft { format: "yara".into(), id, title, severity, tags, literals },
        end + 1,
    ))
}

fn yara_literals(body: &str) -> Result<Vec<Literal>, String> {
    let bytes = body.as_bytes();
    let mut index = 0;
    let mut out = Vec::new();
    while index < bytes.len() {
        if bytes[index] == b'=' {
            let mut next = index + 1;
            while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                next += 1;
            }
            if matches!(bytes.get(next), Some(b'"' | b'\'')) {
                let (text, after) = take_quoted(body, next)?;
                let mut scan = after;
                while scan < bytes.len() && bytes[scan].is_ascii_whitespace() {
                    scan += 1;
                }
                let casefold = word_at(body, scan, "nocase");
                out.push(Literal { text, casefold });
                index = after;
                continue;
            }
        }
        index += 1;
    }
    Ok(out)
}

fn parse_suricata(document: &str) -> Result<Vec<RuleDraft>, String> {
    let mut rules = Vec::new();
    for (number, line) in document.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        rules.push(one_suricata(line).map_err(|reason| format!("line {}: {reason}", number + 1))?);
        if rules.len() > MAX_RULES {
            return Err("too many signatures".into());
        }
    }
    if rules.is_empty() {
        return Err("no signature".into());
    }
    Ok(rules)
}

fn one_suricata(line: &str) -> Result<RuleDraft, String> {
    let open = line.find('(').ok_or("signature is missing options")?;
    if !line.trim_end().ends_with(')') {
        return Err("signature options are not closed".into());
    }
    let header = line[..open].trim();
    let action = header.split_whitespace().next().unwrap_or("");
    if !matches!(action, "alert" | "drop" | "reject" | "pass") {
        return Err("signature action is not alert, drop, reject, or pass".into());
    }
    let body = &line[open + 1..line.trim_end().len() - 1];
    let options = split_options(body)?;
    let mut msg = String::new();
    let mut sid = String::new();
    let mut priority = String::new();
    let mut class_type = String::new();
    let mut tags = Vec::new();
    let mut literals = Vec::new();
    let mut expect_nocase = false;
    for option in options {
        let (key, value) = option.split_once(':').map(|(key, value)| (key.trim(), value.trim())).unwrap_or((option.trim(), ""));
        match key {
            "msg" => msg = unquote_raw(value),
            "sid" => sid = value.to_string(),
            "priority" => priority = value.to_string(),
            "classtype" => class_type = value.to_string(),
            "metadata" => tags.extend(value.split([',', ' ']).map(|tag| tag.trim().to_string()).filter(|tag| !tag.is_empty())),
            "content" => {
                literals.push(Literal { text: decode_content(&unquote_raw(value)), casefold: false });
                expect_nocase = true;
                continue;
            }
            "nocase" if expect_nocase => {
                if let Some(last) = literals.last_mut() {
                    last.casefold = true;
                }
            }
            _ => {}
        }
        expect_nocase = false;
    }
    if sid.is_empty() {
        return Err("signature needs a sid".into());
    }
    if !class_type.is_empty() {
        tags.push(class_type);
    }
    let severity = match priority.as_str() {
        "1" => "high",
        "2" => "medium",
        "3" => "low",
        "4" => "informational",
        _ => "medium",
    };
    let title = if msg.is_empty() { format!("signature {sid}") } else { msg };
    Ok(RuleDraft { format: "suricata".into(), id: sid, title, severity: severity.into(), tags, literals })
}

fn split_options(body: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;
    for ch in body.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && quote.is_some() {
            cur.push(ch);
            escape = true;
            continue;
        }
        if let Some(mark) = quote {
            cur.push(ch);
            if ch == mark {
                quote = None;
            }
            continue;
        }
        if ch == '"' {
            quote = Some(ch);
            cur.push(ch);
            continue;
        }
        if ch == ';' {
            if !cur.trim().is_empty() {
                out.push(cur.trim().to_string());
            }
            cur.clear();
            continue;
        }
        cur.push(ch);
    }
    if quote.is_some() {
        return Err("unterminated signature quote".into());
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    Ok(out)
}

fn decode_content(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut index = 0;
    let mut out = String::new();
    while index < bytes.len() {
        if bytes[index] == b'|' {
            if let Some(end) = raw[index + 1..].find('|') {
                let hex = &raw[index + 1..index + 1 + end];
                let digits: String = hex.chars().filter(|ch| !ch.is_whitespace()).collect();
                if !digits.is_empty() && digits.len() % 2 == 0 && digits.chars().all(|ch| ch.is_ascii_hexdigit()) {
                    let mut decoded = String::new();
                    let mut ok = true;
                    let mut pair = 0;
                    while pair < digits.len() {
                        let byte = u8::from_str_radix(&digits[pair..pair + 2], 16).unwrap_or(0);
                        if byte.is_ascii_graphic() || byte == b' ' {
                            decoded.push(byte as char);
                        } else {
                            ok = false;
                            break;
                        }
                        pair += 2;
                    }
                    if ok {
                        out.push_str(&decoded);
                        index += end + 2;
                        continue;
                    }
                }
            }
        }
        if bytes[index] == b'\\' && index + 1 < bytes.len() {
            out.push(bytes[index + 1] as char);
            index += 2;
            continue;
        }
        out.push(bytes[index] as char);
        index += 1;
    }
    out
}

fn unquote_raw(text: &str) -> String {
    let text = text.trim();
    if text.len() >= 2 {
        let bytes = text.as_bytes();
        if (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"') || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'') {
            return text[1..text.len() - 1].replace("\\\"", "\"").replace("\\'", "'").replace("\\\\", "\\");
        }
    }
    text.to_string()
}

fn normalize_ip(raw: &str) -> Result<String, String> {
    let raw = raw.trim().trim_matches(|ch| ch == '[' || ch == ']');
    if let Some(groups) = parse_ipv4(raw) {
        return Ok(format!("{}.{}.{}.{}", groups[0], groups[1], groups[2], groups[3]));
    }
    if let Some(groups) = parse_ipv6(raw) {
        return Ok(canonical_ipv6(groups));
    }
    Err("value is not an ip address".into())
}

fn parse_ipv4(text: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 3 || (part.len() > 1 && part.starts_with('0')) {
            return None;
        }
        if !part.chars().all(|ch| ch.is_ascii_digit()) {
            return None;
        }
        let number: u16 = part.parse().ok()?;
        if number > 255 {
            return None;
        }
        out[index] = number as u8;
    }
    Some(out)
}

fn parse_ipv6(text: &str) -> Option<[u16; 8]> {
    if text.is_empty() || text.matches("::").count() > 1 {
        return None;
    }
    let parse_side = |side: &str| -> Option<Vec<u16>> {
        if side.is_empty() {
            return Some(Vec::new());
        }
        let bits: Vec<&str> = side.split(':').collect();
        let mut groups = Vec::new();
        for (index, bit) in bits.iter().enumerate() {
            if bit.contains('.') {
                if index + 1 != bits.len() {
                    return None;
                }
                let ipv4 = parse_ipv4(bit)?;
                groups.push(u16::from(ipv4[0]) << 8 | u16::from(ipv4[1]));
                groups.push(u16::from(ipv4[2]) << 8 | u16::from(ipv4[3]));
            } else {
                if bit.is_empty() || bit.len() > 4 || !bit.chars().all(|ch| ch.is_ascii_hexdigit()) {
                    return None;
                }
                groups.push(u16::from_str_radix(bit, 16).ok()?);
            }
        }
        Some(groups)
    };
    if let Some((head, tail)) = text.split_once("::") {
        let left = parse_side(head)?;
        let right = parse_side(tail)?;
        if left.len() + right.len() > 7 {
            return None;
        }
        let mut out = [0u16; 8];
        for (index, value) in left.iter().enumerate() {
            out[index] = *value;
        }
        for (index, value) in right.iter().enumerate() {
            out[8 - right.len() + index] = *value;
        }
        Some(out)
    } else {
        let left = parse_side(text)?;
        if left.len() != 8 {
            return None;
        }
        let mut out = [0u16; 8];
        out.copy_from_slice(&left);
        Some(out)
    }
}

fn canonical_ipv6(groups: [u16; 8]) -> String {
    let mut best_at = None;
    let mut best_len = 0usize;
    let mut index = 0;
    while index < 8 {
        if groups[index] == 0 {
            let start = index;
            while index < 8 && groups[index] == 0 {
                index += 1;
            }
            let len = index - start;
            if len > best_len && len >= 2 {
                best_at = Some(start);
                best_len = len;
            }
        } else {
            index += 1;
        }
    }
    let mut out = String::new();
    let mut index = 0;
    while index < 8 {
        if Some(index) == best_at {
            out.push_str("::");
            index += best_len;
            continue;
        }
        if !out.is_empty() && !out.ends_with("::") {
            out.push(':');
        }
        out.push_str(&format!("{:x}", groups[index]));
        index += 1;
    }
    if out.is_empty() { "::".into() } else { out }
}

fn normalize_domain(raw: &str) -> Result<String, String> {
    let lowered: String = raw.trim().trim_end_matches('.').chars().flat_map(|ch| ch.to_lowercase()).collect();
    if lowered.is_empty() || lowered.len() > 253 || lowered.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err("value is not a domain".into());
    }
    let mut labels = Vec::new();
    for label in lowered.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err("value is not a domain".into());
        }
        let encoded = punycode_label(label)?;
        if encoded.len() > 63 || encoded.starts_with('-') || encoded.ends_with('-') {
            return Err("value is not a domain".into());
        }
        labels.push(encoded);
    }
    if labels.len() == 1 && !labels[0].chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-') {
        return Err("value is not a domain".into());
    }
    Ok(labels.join("."))
}

fn punycode_label(input: &str) -> Result<String, String> {
    let points: Vec<u32> = input.chars().map(|ch| ch as u32).collect();
    if points.iter().all(|point| *point < 128) {
        if input.chars().any(|ch| !ch.is_ascii_alphanumeric() && ch != '-') {
            return Err("value is not a domain".into());
        }
        return Ok(input.to_string());
    }
    let mut body = String::new();
    for point in &points {
        if *point < 128 {
            body.push(*point as u8 as char);
        }
    }
    let basic_len = body.len();
    if basic_len > 0 {
        body.push('-');
    }
    let mut n = 128u32;
    let mut delta = 0u32;
    let mut bias = 72u32;
    let mut handled = basic_len;
    while handled < points.len() {
        let current = points.iter().copied().filter(|point| *point >= n).min().ok_or("value is not a domain")?;
        let span = (handled as u32).checked_add(1).ok_or("value is not a domain")?;
        delta = delta
            .checked_add(current.checked_sub(n).ok_or("value is not a domain")?.checked_mul(span).ok_or("value is not a domain")?)
            .ok_or("value is not a domain")?;
        n = current;
        for point in &points {
            if *point < n {
                delta = delta.checked_add(1).ok_or("value is not a domain")?;
            } else if *point == n {
                let mut queue = delta;
                let mut k = 36u32;
                loop {
                    let t = if k <= bias + 1 { 1 } else if k >= bias + 26 { 26 } else { k - bias };
                    if queue < t {
                        break;
                    }
                    body.push(puny_digit(t + (queue - t) % (36 - t)));
                    queue = (queue - t) / (36 - t);
                    k = k.checked_add(36).ok_or("value is not a domain")?;
                }
                body.push(puny_digit(queue));
                bias = adapt_bias(delta, handled + 1, handled == basic_len);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1).ok_or("value is not a domain")?;
        n = n.checked_add(1).ok_or("value is not a domain")?;
    }
    Ok(format!("xn--{body}"))
}

fn puny_digit(value: u32) -> char {
    if value < 26 { (b'a' + value as u8) as char } else { (b'0' + (value - 26) as u8) as char }
}

fn adapt_bias(mut delta: u32, numpoints: usize, first: bool) -> u32 {
    delta /= if first { 700 } else { 2 };
    delta += delta / (numpoints as u32).max(1);
    let mut k = 0u32;
    while delta > 455 {
        delta /= 35;
        k += 36;
    }
    k + (36 * delta) / (delta + 38)
}

fn normalize_url(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    let (scheme, rest) = raw.split_once("://").ok_or("url needs http or https")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("url needs http or https".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("url must not carry user info".into());
    }
    let (host, port, path) = if let Some(end) = authority.find(']') {
        if !authority.starts_with('[') {
            return Err("url host is invalid".into());
        }
        let host = normalize_ip(&authority[1..end])?;
        let after = &authority[end + 1..];
        let port = if let Some(port) = after.strip_prefix(':') {
            Some(port)
        } else if after.is_empty() {
            None
        } else {
            return Err("url host is invalid".into());
        };
        (host, port, path.split('#').next().unwrap_or(""))
    } else {
        let authority = authority.split('#').next().unwrap_or(authority);
        let path = path.split('#').next().unwrap_or("");
        if let Some((host, port)) = authority.rsplit_once(':') {
            if !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()) {
                (host.to_string(), Some(port), path)
            } else {
                (authority.to_string(), None, path)
            }
        } else {
            (authority.to_string(), None, path)
        }
    };
    let host = if host.contains(':') { host } else { normalize_domain(&host).or_else(|_| normalize_ip(&host))? };
    let port = match port {
        Some(port) => {
            let number: u16 = port.parse().map_err(|_| "url port is invalid")?;
            let default = if scheme == "https" { 443 } else { 80 };
            if number == default { None } else { Some(number) }
        }
        None => None,
    };
    let host = if host.contains(':') { format!("[{host}]") } else { host };
    match port {
        Some(port) => Ok(format!("{scheme}://{host}:{port}{path}")),
        None => Ok(format!("{scheme}://{host}{path}")),
    }
}

fn normalize_hash(raw: &str) -> Result<String, String> {
    let hex: String = raw.chars().filter(|ch| *ch != ':' && !ch.is_whitespace()).map(|ch| ch.to_ascii_lowercase()).collect();
    if !matches!(hex.len(), 32 | 40 | 64 | 128) || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err("value is not a hash".into());
    }
    Ok(hex)
}

fn normalize_email(raw: &str) -> Result<String, String> {
    let (local, domain) = raw.trim().rsplit_once('@').ok_or("value is not an email")?;
    if local.is_empty() || local.len() > 64 || local.chars().any(|ch| ch.is_whitespace() || ch == '@') {
        return Err("value is not an email".into());
    }
    let local: String = local.chars().flat_map(|ch| ch.to_lowercase()).collect();
    Ok(format!("{local}@{}", normalize_domain(domain)?))
}

fn clean_tags(tags: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for tag in tags {
        let tag = tag.trim();
        if tag.is_empty() {
            continue;
        }
        if tag.len() > MAX_TAG || tag.chars().any(|ch| ch.is_control()) {
            return Err(format!("a tag must contain 1–{MAX_TAG} printable bytes"));
        }
        if !out.iter().any(|have: &String| have == tag) {
            out.push(tag.to_string());
        }
        if out.len() > MAX_TAGS {
            return Err(format!("an indicator can keep at most {MAX_TAGS} tags"));
        }
    }
    Ok(out)
}

fn merge_tags(into: &mut Vec<String>, extra: &[String]) -> Result<(), String> {
    for tag in extra {
        if !into.iter().any(|have| have == tag) {
            into.push(tag.clone());
        }
    }
    if into.len() > MAX_TAGS {
        return Err(format!("an indicator can keep at most {MAX_TAGS} tags"));
    }
    Ok(())
}

fn clean_note(value: &str, label: &str, max: usize) -> Result<String, String> {
    let value = value.trim();
    if value.len() > max || value.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return Err(format!("{label} must contain 0–{max} printable bytes"));
    }
    Ok(value.to_string())
}

fn canonical_severity(value: &str) -> Result<String, String> {
    let value = value.trim().to_ascii_lowercase();
    if matches!(value.as_str(), "informational" | "low" | "medium" | "high" | "critical") {
        Ok(value)
    } else {
        Err("severity must be informational, low, medium, high, or critical".into())
    }
}

fn indicator_id(kind: Kind, value: &str) -> String {
    format!("ioc-{:012x}", fnv64(&format!("{}\n{value}", kind.as_str())) & 0x0000_ffff_ffff_ffff)
}

fn fnv64(text: &str) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn uuid_from(seed: &str) -> String {
    let left = fnv64(seed);
    let right = fnv64(&format!("|{seed}|"));
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&left.to_be_bytes());
    bytes[8..].copy_from_slice(&right.to_be_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn pattern_for(kind: Kind, value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('\'', "\\'");
    match kind {
        Kind::Ip if value.contains(':') => format!("[ipv6-addr:value = '{escaped}']"),
        Kind::Ip => format!("[ipv4-addr:value = '{escaped}']"),
        Kind::Domain => format!("[domain-name:value = '{escaped}']"),
        Kind::Url => format!("[url:value = '{escaped}']"),
        Kind::Email => format!("[email-addr:value = '{escaped}']"),
        Kind::Hash => {
            let algorithm = match value.len() {
                32 => "MD5",
                40 => "SHA-1",
                128 => "SHA-512",
                _ => "SHA-256",
            };
            format!("[file:hashes.'{algorithm}' = '{escaped}']")
        }
        Kind::Rule => format!("[x-rule:value = '{escaped}']"),
        Kind::Cve => format!("[x-cve:value = '{escaped}']"),
    }
}

fn js_str(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn rfc3339(unix: i64) -> String {
    let day = unix.div_euclid(86_400);
    let second = unix.rem_euclid(86_400) as u32;
    let (year, month, day_of_month) = civil_from_days(day);
    format!("{year:04}-{month:02}-{day_of_month:02}T{:02}:{:02}:{:02}Z", second / 3600, (second % 3600) / 60, second % 60)
}

fn parse_rfc3339(text: &str) -> Result<i64, String> {
    let text = text.trim();
    if text.len() < 20 {
        return Err("time is not UTC".into());
    }
    let year: i32 = text[0..4].parse().map_err(|_| "time is not UTC")?;
    let month: u32 = text[5..7].parse().map_err(|_| "time is not UTC")?;
    let day: u32 = text[8..10].parse().map_err(|_| "time is not UTC")?;
    let hour: u32 = text[11..13].parse().map_err(|_| "time is not UTC")?;
    let minute: u32 = text[14..16].parse().map_err(|_| "time is not UTC")?;
    let second: u32 = text[17..19].parse().map_err(|_| "time is not UTC")?;
    if &text[4..5] != "-" || &text[7..8] != "-" || !text[10..11].eq_ignore_ascii_case("T") || &text[13..14] != ":" || &text[16..17] != ":" {
        return Err("time is not UTC".into());
    }
    let mut index = 19;
    if text.as_bytes().get(index) == Some(&b'.') {
        index += 1;
        while text.as_bytes().get(index).copied().unwrap_or(b' ').is_ascii_digit() {
            index += 1;
        }
    }
    if !matches!(&text[index..], "Z" | "z" | "+00:00" | "-00:00") {
        return Err("time must be UTC".into());
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return Err("time is not UTC".into());
    }
    Ok(days_from_civil(year, month, day) * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let year = i64::from(year) - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = (year - era * 400) as u64;
    let day_of_year = (153 * u64::from(if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + u64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era as i64 - 719_468
}

fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let mut year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_part + 2) / 5 + 1;
    let month = if month_part < 10 { month_part + 3 } else { month_part - 9 };
    if month <= 2 {
        year += 1;
    }
    (year as i32, month as u32, day as u32)
}

#[derive(Clone, Debug)]
enum Val {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Val>),
    Obj(Vec<(String, Val)>),
}

impl Val {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(value) => Some(value),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[Val]> {
        match self {
            Self::Arr(value) => Some(value),
            _ => None,
        }
    }
    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Num(value) | Self::Str(value) => value.parse().ok(),
            _ => None,
        }
    }
}

fn get<'a>(value: &'a Val, key: &str) -> Option<&'a Val> {
    match value {
        Val::Obj(items) => items.iter().rev().find(|(name, _)| name == key).map(|(_, child)| child),
        _ => None,
    }
}

fn truthy(value: Option<&Val>) -> bool {
    match value {
        Some(Val::Bool(flag)) => *flag,
        Some(Val::Num(number)) => number != "0",
        Some(Val::Str(text)) => text == "true" || text == "1",
        _ => false,
    }
}

fn optional_confidence(value: Option<&Val>) -> Result<Option<u8>, String> {
    let Some(value) = value else { return Ok(None); };
    if matches!(value, Val::Null) {
        return Ok(None);
    }
    let text = match value {
        Val::Num(number) | Val::Str(number) => number.as_str(),
        _ => return Err("confidence must be a number".into()),
    };
    let parsed: f64 = text.parse().map_err(|_| "confidence must be a number")?;
    if !parsed.is_finite() || parsed < 0.0 {
        return Err("confidence must be 0–100".into());
    }
    let scaled = if text.contains('.') && parsed <= 1.0 { parsed * 100.0 } else { parsed };
    if scaled > 100.0 {
        return Err("confidence must be 0–100".into());
    }
    Ok(Some(scaled.round() as u8))
}

fn string_list(value: Option<&Val>) -> Vec<String> {
    let Some(Val::Arr(items)) = value else { return Vec::new(); };
    items.iter().filter_map(Val::as_str).map(|item| item.to_string()).collect()
}

fn misp_names(value: Option<&Val>) -> Vec<String> {
    let Some(Val::Arr(items)) = value else { return Vec::new(); };
    items.iter().filter_map(|item| get(item, "name").and_then(Val::as_str).map(|name| name.to_string())).collect()
}

struct Parser<'a> {
    bytes: &'a [u8],
    index: usize,
}

fn parse_json(text: &str) -> Result<Val, String> {
    let mut parser = Parser { bytes: text.as_bytes(), index: 0 };
    parser.skip();
    let value = parser.value(0)?;
    parser.skip();
    if parser.index != parser.bytes.len() {
        return Err("document has trailing text".into());
    }
    Ok(value)
}

impl<'a> Parser<'a> {
    fn skip(&mut self) {
        while matches!(self.bytes.get(self.index), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.index += 1;
        }
    }
    fn bump(&mut self) -> Result<u8, String> {
        let byte = *self.bytes.get(self.index).ok_or("document ended early")?;
        self.index += 1;
        Ok(byte)
    }
    fn value(&mut self, depth: usize) -> Result<Val, String> {
        if depth > 48 {
            return Err("document is nested too deeply".into());
        }
        self.skip();
        match self.bump()? {
            b'n' => self.literal(b"ull", Val::Null),
            b't' => self.literal(b"rue", Val::Bool(true)),
            b'f' => self.literal(b"alse", Val::Bool(false)),
            b'"' => Ok(Val::Str(self.string()?)),
            b'[' => self.array(depth),
            b'{' => self.object(depth),
            b'-' => self.number(true),
            byte if byte.is_ascii_digit() => {
                self.index -= 1;
                self.number(false)
            }
            _ => Err("document has an unexpected token".into()),
        }
    }
    fn literal(&mut self, rest: &[u8], value: Val) -> Result<Val, String> {
        for byte in rest {
            if self.bump()? != *byte {
                return Err("document has an unexpected token".into());
            }
        }
        Ok(value)
    }
    fn string(&mut self) -> Result<String, String> {
        let mut out = String::new();
        let mut pending: Option<u16> = None;
        loop {
            let byte = self.bump()?;
            if let Some(high) = pending {
                if byte != b'\\' {
                    return Err("lone surrogate in string".into());
                }
                if self.bump()? != b'u' {
                    return Err("lone surrogate in string".into());
                }
                let low = self.hex4()?;
                pending = None;
                if !(0xDC00..=0xDFFF).contains(&low) {
                    return Err("bad surrogate pair".into());
                }
                let point = 0x1_0000 + (((u32::from(high) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                out.push(char::from_u32(point).ok_or("bad code point")?);
                continue;
            }
            match byte {
                b'"' => return Ok(out),
                b'\\' => match self.bump()? {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let unit = self.hex4()?;
                        if (0xD800..=0xDBFF).contains(&unit) {
                            pending = Some(unit);
                        } else if (0xDC00..=0xDFFF).contains(&unit) {
                            return Err("lone surrogate in string".into());
                        } else {
                            out.push(char::from_u32(u32::from(unit)).ok_or("bad code point")?);
                        }
                    }
                    _ => return Err("bad string escape".into()),
                },
                byte if byte < 0x20 => return Err("raw control in string".into()),
                byte if byte < 0x80 => out.push(byte as char),
                byte => {
                    self.index -= 1;
                    let _ = byte;
                    out.push(self.utf8()?);
                }
            }
        }
    }
    fn hex4(&mut self) -> Result<u16, String> {
        let mut value = 0u16;
        for _ in 0..4 {
            let byte = self.bump()?;
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err("bad unicode escape".into()),
            };
            value = (value << 4) | u16::from(digit);
        }
        Ok(value)
    }
    fn utf8(&mut self) -> Result<char, String> {
        let start = *self.bytes.get(self.index).ok_or("bad utf-8")?;
        let width = if start & 0xE0 == 0xC0 { 2 } else if start & 0xF0 == 0xE0 { 3 } else if start & 0xF8 == 0xF0 { 4 } else { return Err("bad utf-8".into()); };
        if self.index + width > self.bytes.len() {
            return Err("bad utf-8".into());
        }
        let text = std::str::from_utf8(&self.bytes[self.index..self.index + width]).map_err(|_| "bad utf-8")?;
        let ch = text.chars().next().ok_or("bad utf-8")?;
        self.index += width;
        Ok(ch)
    }
    fn number(&mut self, negative: bool) -> Result<Val, String> {
        let start = if negative { self.index - 1 } else { self.index };
        if !negative {
            self.index += 1;
        }
        while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
            self.index += 1;
        }
        if self.bytes.get(self.index) == Some(&b'.') {
            self.index += 1;
            if !matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
                return Err("bad number".into());
            }
            while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
                self.index += 1;
            }
        }
        if matches!(self.bytes.get(self.index), Some(b'e' | b'E')) {
            self.index += 1;
            if matches!(self.bytes.get(self.index), Some(b'+' | b'-')) {
                self.index += 1;
            }
            if !matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
                return Err("bad number".into());
            }
            while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
                self.index += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.index]).map_err(|_| "bad number")?;
        Ok(Val::Num(text.to_string()))
    }
    fn array(&mut self, depth: usize) -> Result<Val, String> {
        let mut items = Vec::new();
        loop {
            self.skip();
            if self.bytes.get(self.index) == Some(&b']') {
                self.index += 1;
                return Ok(Val::Arr(items));
            }
            if !items.is_empty() {
                if self.bump()? != b',' {
                    return Err("array needs a comma".into());
                }
                self.skip();
            }
            if items.len() >= 8192 {
                return Err("array is too large".into());
            }
            items.push(self.value(depth + 1)?);
        }
    }
    fn object(&mut self, depth: usize) -> Result<Val, String> {
        let mut items = Vec::new();
        loop {
            self.skip();
            if self.bytes.get(self.index) == Some(&b'}') {
                self.index += 1;
                return Ok(Val::Obj(items));
            }
            if !items.is_empty() {
                if self.bump()? != b',' {
                    return Err("object needs a comma".into());
                }
                self.skip();
            }
            if self.bump()? != b'"' {
                return Err("object key must be a string".into());
            }
            if items.len() >= 256 {
                return Err("object has too many keys".into());
            }
            let key = self.string()?;
            self.skip();
            if self.bump()? != b':' {
                return Err("object needs a colon".into());
            }
            items.push((key, self.value(depth + 1)?));
        }
    }
}

#[derive(Clone, Debug)]
enum Yaml {
    Null,
    Str(String),
    Seq(Vec<Yaml>),
    Map(Vec<(String, Yaml)>),
}

fn yaml_get<'a>(value: &'a Yaml, key: &str) -> Option<&'a Yaml> {
    match value {
        Yaml::Map(items) => items.iter().rev().find(|(name, _)| name == key).map(|(_, child)| child),
        _ => None,
    }
}

fn yaml_str(value: &Yaml, key: &str) -> Option<String> {
    match yaml_get(value, key) {
        Some(Yaml::Str(text)) => Some(text.clone()),
        _ => None,
    }
}

fn yaml_strings(value: Option<&Yaml>) -> Vec<String> {
    let Some(Yaml::Seq(items)) = value else { return Vec::new(); };
    items.iter().filter_map(|item| match item {
        Yaml::Str(text) => Some(text.clone()),
        _ => None,
    }).collect()
}

fn collect_yaml_literals(value: &Yaml, out: &mut Vec<String>) -> Result<(), String> {
    match value {
        Yaml::Map(items) => {
            for (key, child) in items {
                if key == "condition" {
                    continue;
                }
                collect_yaml_literals(child, out)?;
            }
        }
        Yaml::Seq(items) => {
            for child in items {
                collect_yaml_literals(child, out)?;
            }
        }
        Yaml::Str(text) => {
            let text = text.trim();
            if !text.is_empty() {
                if text.len() > MAX_LITERAL {
                    return Err("a rule literal is too long".into());
                }
                if !out.iter().any(|have| have == text) {
                    out.push(text.to_string());
                }
            }
        }
        Yaml::Null => {}
    }
    Ok(())
}

struct YLine {
    indent: usize,
    raw: String,
}

fn parse_yaml(text: &str) -> Result<Yaml, String> {
    let mut lines = Vec::new();
    let mut closed = false;
    for (number, line) in text.lines().enumerate() {
        if closed {
            break;
        }
        let line = line.trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "---" {
            if lines.is_empty() {
                continue;
            }
            closed = true;
            continue;
        }
        if trimmed == "..." {
            break;
        }
        if line.contains('\t') {
            return Err(format!("sigma line {} uses a tab", number + 1));
        }
        let indent = line.bytes().take_while(|byte| *byte == b' ').count();
        lines.push(YLine { indent, raw: line[indent..].to_string() });
    }
    let mut index = 0;
    if lines.is_empty() {
        return Err("sigma document is empty".into());
    }
    let value = yaml_block(&lines, &mut index, lines[0].indent)?;
    if index < lines.len() {
        return Err("sigma document has trailing content".into());
    }
    Ok(value)
}

fn yaml_block(lines: &[YLine], index: &mut usize, indent: usize) -> Result<Yaml, String> {
    if *index >= lines.len() || lines[*index].indent < indent {
        return Ok(Yaml::Null);
    }
    if lines[*index].raw.starts_with("- ") || lines[*index].raw == "-" {
        yaml_seq(lines, index, indent)
    } else {
        yaml_map(lines, index, indent)
    }
}

fn yaml_map(lines: &[YLine], index: &mut usize, indent: usize) -> Result<Yaml, String> {
    let mut items = Vec::new();
    while *index < lines.len() && lines[*index].indent == indent && !lines[*index].raw.starts_with('-') {
        let (key, rest) = split_yaml_key(&lines[*index].raw).ok_or_else(|| format!("expected a key, found {}", lines[*index].raw))?;
        *index += 1;
        let value = if !rest.is_empty() {
            Yaml::Str(unquote(&rest))
        } else if *index < lines.len() && lines[*index].indent > indent {
            let child = lines[*index].indent;
            yaml_block(lines, index, child)?
        } else {
            Yaml::Null
        };
        items.push((key, value));
    }
    Ok(Yaml::Map(items))
}

fn yaml_seq(lines: &[YLine], index: &mut usize, indent: usize) -> Result<Yaml, String> {
    let mut items = Vec::new();
    while *index < lines.len() && lines[*index].indent == indent && (lines[*index].raw.starts_with("- ") || lines[*index].raw == "-") {
        let rest = if lines[*index].raw == "-" { String::new() } else { lines[*index].raw[2..].trim().to_string() };
        *index += 1;
        if rest.is_empty() {
            if *index < lines.len() && lines[*index].indent > indent {
                let child = lines[*index].indent;
                items.push(yaml_block(lines, index, child)?);
            } else {
                items.push(Yaml::Null);
            }
        } else if let Some((key, value)) = split_yaml_key(&rest) {
            let mut map = vec![(key, if value.is_empty() { Yaml::Null } else { Yaml::Str(unquote(&value)) })];
            if *index < lines.len() && lines[*index].indent > indent {
                let child = lines[*index].indent;
                if let Yaml::Map(more) = yaml_map(lines, index, child)? {
                    map.extend(more);
                }
            }
            items.push(Yaml::Map(map));
        } else {
            items.push(Yaml::Str(unquote(&rest)));
        }
    }
    Ok(Yaml::Seq(items))
}

fn split_yaml_key(raw: &str) -> Option<(String, String)> {
    let bytes = raw.as_bytes();
    let mut quote: Option<u8> = None;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(mark) = quote {
            if byte == mark {
                quote = None;
            }
            index += 1;
            continue;
        }
        if byte == b'"' || byte == b'\'' {
            quote = Some(byte);
            index += 1;
            continue;
        }
        if byte == b':' {
            let key = raw[..index].trim();
            if key.is_empty() {
                return None;
            }
            return Some((unquote(key), raw[index + 1..].trim().to_string()));
        }
        index += 1;
    }
    None
}

fn unquote(text: &str) -> String {
    let text = text.trim();
    if text.len() >= 2 {
        let bytes = text.as_bytes();
        if (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"') || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'') {
            let mut out = String::new();
            let mut escape = false;
            for ch in text[1..text.len() - 1].chars() {
                if escape {
                    out.push(match ch {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        other => other,
                    });
                    escape = false;
                    continue;
                }
                if ch == '\\' {
                    escape = true;
                    continue;
                }
                out.push(ch);
            }
            return out;
        }
    }
    text.to_string()
}

fn slug(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars().flat_map(|ch| ch.to_lowercase()) {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if ch == ' ' || ch == '-' || ch == '_' {
            if !out.ends_with('-') {
                out.push('-');
            }
        }
        if out.len() >= 128 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

fn strip_comments(text: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '/' && chars.peek() == Some(&'/') {
            chars.next();
            for next in chars.by_ref() {
                if next == '\n' {
                    out.push('\n');
                    break;
                }
            }
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            let mut closed = false;
            while let Some(next) = chars.next() {
                if next == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err("unclosed comment".into());
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            out.push(ch);
            while let Some(next) = chars.next() {
                out.push(next);
                if next == '\\' {
                    if let Some(escaped) = chars.next() {
                        out.push(escaped);
                    }
                    continue;
                }
                if next == ch {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    Ok(out)
}

fn word_at(text: &str, index: usize, word: &str) -> bool {
    let bytes = text.as_bytes();
    if index + word.len() > bytes.len() || !text[index..].starts_with(word) {
        return false;
    }
    let before = index == 0 || !bytes[index - 1].is_ascii_alphanumeric();
    let after = index + word.len() == bytes.len() || !bytes[index + word.len()].is_ascii_alphanumeric();
    before && after
}

fn ident_at(text: &str, index: usize) -> Result<(&str, usize), String> {
    let bytes = text.as_bytes();
    if index >= bytes.len() || !(bytes[index].is_ascii_alphabetic() || bytes[index] == b'_') {
        return Err("expected a name".into());
    }
    let mut end = index + 1;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    Ok((&text[index..end], end))
}

fn matching_brace(text: &str, open: usize) -> Result<usize, String> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut index = open;
    let mut quote: Option<u8> = None;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(mark) = quote {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == mark {
                quote = None;
            }
            index += 1;
            continue;
        }
        match byte {
            b'"' | b'\'' => quote = Some(byte),
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(index);
                }
            }
            _ => {}
        }
        index += 1;
    }
    Err("unclosed rule body".into())
}

fn section_body_named<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let bytes = body.as_bytes();
    let mut index = 0;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(mark) = quote {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == mark {
                quote = None;
            }
            index += 1;
            continue;
        }
        match byte {
            b'"' | b'\'' => {
                quote = Some(byte);
                index += 1;
                continue;
            }
            b'{' => depth += 1,
            b'}' => depth -= 1,
            _ => {}
        }
        if depth == 0 && word_at(body, index, name) && body[index + name.len()..].trim_start().starts_with(':') {
            let start = index + name.len();
            let start = start + body[start..].find(':').unwrap_or(0) + 1;
            let mut end = start;
            let mut nested = 0i32;
            let mut inner_quote: Option<u8> = None;
            let rest = body.as_bytes();
            while end < rest.len() {
                let current = rest[end];
                if let Some(mark) = inner_quote {
                    if current == b'\\' {
                        end += 2;
                        continue;
                    }
                    if current == mark {
                        inner_quote = None;
                    }
                    end += 1;
                    continue;
                }
                if current == b'"' || current == b'\'' {
                    inner_quote = Some(current);
                    end += 1;
                    continue;
                }
                if current == b'{' {
                    nested += 1;
                }
                if current == b'}' && nested == 0 {
                    break;
                }
                if current == b'}' {
                    nested -= 1;
                }
                if nested == 0 && (word_at(body, end, "meta") || word_at(body, end, "strings") || word_at(body, end, "condition")) && end != start {
                    let ahead = body[end + name_len_at(body, end)..].trim_start();
                    if ahead.starts_with(':') {
                        break;
                    }
                }
                end += 1;
            }
            return Some(body[start..end].trim());
        }
        index += 1;
    }
    None
}

fn name_len_at(text: &str, index: usize) -> usize {
    text[index..].chars().take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_').map(|ch| ch.len_utf8()).sum()
}

fn section_body<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    section_body_named(body, name)
}

fn meta_value(meta: Option<&str>, key: &str) -> Option<String> {
    let meta = meta?;
    let bytes = meta.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if word_at(meta, index, key) {
            let mut after = index + key.len();
            while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                after += 1;
            }
            if bytes.get(after) == Some(&b'=') {
                after += 1;
                while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                if matches!(bytes.get(after), Some(b'"' | b'\'')) {
                    return take_quoted(meta, after).ok().map(|(text, _)| text);
                }
                let end = meta[after..].find(|ch: char| ch.is_whitespace()).map(|found| after + found).unwrap_or(meta.len());
                return Some(meta[after..end].to_string());
            }
        }
        index += 1;
    }
    None
}

fn take_quoted(text: &str, index: usize) -> Result<(String, usize), String> {
    let bytes = text.as_bytes();
    let quote = *bytes.get(index).ok_or("missing quote")?;
    let mut end = index + 1;
    let mut out = String::new();
    while end < bytes.len() {
        let byte = bytes[end];
        if byte == b'\\' {
            let next = *bytes.get(end + 1).ok_or("truncated escape")?;
            out.push(match next {
                b'n' => '\n',
                b't' => '\t',
                b'r' => '\r',
                other => other as char,
            });
            end += 2;
            continue;
        }
        if byte == quote {
            return Ok((out, end + 1));
        }
        out.push(byte as char);
        end += 1;
    }
    Err("unterminated string".into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CveRecord {
    pub id: String,
    pub severity: String,
    pub refs: Vec<String>,
}

const CVE_REFS: usize = 16;
const CREDENTIAL_KEYS: &[&str] = &[
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "secret",
    "client_secret",
    "authorization",
    "auth",
    "credential",
    "credentials",
    "session",
    "private_key",
    "bearer",
    "key",
];

/// Read a CVE lookup object or plain text. The record keeps the id, a severity
/// word, and http links. Credential query fields are dropped and are not part
/// of the record that a caller may store.
pub fn normalize_cve_document(document: &str) -> Result<CveRecord, String> {
    if document.len() > MAX_DOCUMENT {
        return Err(format!("CVE result exceeds {MAX_DOCUMENT} bytes"));
    }
    if document.contains('\0') {
        return Err("CVE result must be an object or text".into());
    }
    let Some(id) = first_cve_id(document) else {
        return Err("CVE result did not include a CVE id".into());
    };
    Ok(CveRecord {
        id,
        severity: severity_of(document),
        refs: refs_of(document),
    })
}

pub fn cve_draft(id: &str, seen: i64) -> Draft {
    Draft {
        kind: Kind::Cve,
        value: id.to_string(),
        tags: Vec::new(),
        source: String::new(),
        confidence: None,
        expiry: None,
        seen,
        active: true,
    }
}

fn canonicalize_cve(raw: &str) -> Option<String> {
    let id = first_cve_id(raw)?;
    if id.eq_ignore_ascii_case(raw.trim()) {
        Some(id)
    } else {
        None
    }
}

fn first_cve_id(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index + 13 <= bytes.len() {
        if cve_prefix(bytes, index) && (index == 0 || !bytes[index - 1].is_ascii_alphanumeric()) {
            if let Some(id) = take_cve(bytes, index) {
                return Some(id);
            }
        }
        index += 1;
    }
    None
}

fn cve_prefix(bytes: &[u8], index: usize) -> bool {
    index + 4 <= bytes.len()
        && bytes[index].eq_ignore_ascii_case(&b'C')
        && bytes[index + 1].eq_ignore_ascii_case(&b'V')
        && bytes[index + 2].eq_ignore_ascii_case(&b'E')
        && bytes[index + 3] == b'-'
}

fn take_cve(bytes: &[u8], start: usize) -> Option<String> {
    let year_at = start + 4;
    let year_end = year_at + 4;
    if year_end >= bytes.len() || bytes[year_end] != b'-' {
        return None;
    }
    if !bytes[year_at..year_end].iter().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let mut end = year_end + 1;
    let seq_at = end;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    let seq_len = end - seq_at;
    if !(4..=19).contains(&seq_len) {
        return None;
    }
    if end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
        return None;
    }
    let raw = std::str::from_utf8(&bytes[start..end]).ok()?;
    Some(raw.to_ascii_uppercase())
}

fn severity_of(document: &str) -> String {
    if let Some(word) = json_string_after(document, "baseSeverity").or_else(|| json_string_after(document, "severity")) {
        let canon = canon_severity(&word);
        if canon != "unknown" {
            return canon;
        }
    }
    if let Some(score) = json_number_after(document, "baseScore")
        .or_else(|| json_number_after(document, "score"))
        .or_else(|| json_number_after(document, "cvss"))
    {
        return score_band(score);
    }
    "unknown".to_string()
}

fn canon_severity(value: &str) -> String {
    match value.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical".to_string(),
        "high" => "high".to_string(),
        "medium" | "moderate" => "medium".to_string(),
        "low" => "low".to_string(),
        "none" | "informational" | "info" => "none".to_string(),
        other => parse_score_prefix(other).map(score_band).unwrap_or_else(|| "unknown".to_string()),
    }
}

fn score_band(score: f64) -> String {
    if !(0.0..=10.0).contains(&score) {
        "unknown".to_string()
    } else if score == 0.0 {
        "none".to_string()
    } else if score < 4.0 {
        "low".to_string()
    } else if score < 7.0 {
        "medium".to_string()
    } else if score < 9.0 {
        "high".to_string()
    } else {
        "critical".to_string()
    }
}

fn json_string_after(document: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key.to_ascii_lowercase());
    let lower = document.to_ascii_lowercase();
    let index = lower.find(&needle)?;
    let mut rest = document[index + needle.len()..].trim_start();
    rest = rest.strip_prefix(':').unwrap_or(rest).trim_start();
    let quoted = rest.strip_prefix('"')?;
    let end = quoted.find('"')?;
    Some(quoted[..end].to_string())
}

fn json_number_after(document: &str, key: &str) -> Option<f64> {
    let needle = format!("\"{}\"", key.to_ascii_lowercase());
    let lower = document.to_ascii_lowercase();
    let index = lower.find(&needle)?;
    let mut rest = document[index + needle.len()..].trim_start();
    rest = rest.strip_prefix(':').unwrap_or(rest).trim_start();
    if let Some(inner) = rest.strip_prefix('"') {
        rest = inner;
    }
    parse_score_prefix(rest)
}

fn parse_score_prefix(text: &str) -> Option<f64> {
    let mut whole: i64 = 0;
    let mut frac: i64 = 0;
    let mut scale = 1i64;
    let mut seen_dot = false;
    let mut seen = false;
    for ch in text.chars() {
        if ch == '.' && !seen_dot {
            seen_dot = true;
            continue;
        }
        let Some(digit) = ch.to_digit(10) else {
            break;
        };
        seen = true;
        if seen_dot {
            if scale < 1_000_000 {
                scale *= 10;
                frac = frac * 10 + digit as i64;
            }
        } else {
            whole = whole.saturating_mul(10).saturating_add(digit as i64);
        }
    }
    if seen {
        Some(whole as f64 + frac as f64 / scale as f64)
    } else {
        None
    }
}

fn refs_of(document: &str) -> Vec<String> {
    let bytes = document.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let rest = &document[index..];
        let https = rest.starts_with("https://");
        let http = !https && rest.starts_with("http://");
        if https || http {
            let start = index;
            index += if https { 8 } else { 7 };
            while index < bytes.len()
                && !matches!(
                    bytes[index],
                    b' ' | b'"' | b'\'' | b'<' | b'>' | b')' | b']' | b',' | b'\\' | b'\n' | b'\r' | b'\t'
                )
            {
                index += 1;
            }
            if let Some(clean) = clean_ref(&document[start..index]) {
                if out.len() < CVE_REFS && !out.iter().any(|item| item == &clean) {
                    out.push(clean);
                }
            }
        } else {
            index += 1;
        }
    }
    out
}

fn clean_ref(raw: &str) -> Option<String> {
    let value = raw.trim().trim_end_matches('.');
    if value.len() > MAX_VALUE
        || value.contains('@')
        || value.contains('#')
        || value.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    if !(value.starts_with("https://") || value.starts_with("http://")) {
        return None;
    }
    let bare = if let Some((base, query)) = value.split_once('?') {
        if query_has_credential(query) {
            base
        } else {
            value
        }
    } else {
        value
    };
    if bare.len() < 8 {
        return None;
    }
    Some(bare.to_string())
}

fn query_has_credential(query: &str) -> bool {
    query.split('&').any(|pair| {
        let key = pair.split_once('=').map(|(key, _)| key).unwrap_or(pair);
        let key = key.trim().to_ascii_lowercase().replace('-', "_");
        CREDENTIAL_KEYS.contains(&key.as_str())
    })
}

mod tests {
    use super::*;

    const NOW: i64 = 1_767_225_600;

    #[test]
    fn normalize_cve_extracts_id_severity_refs() {
        let document = r#"{"vulnerabilities":[{"cve":{"id":"CVE-2024-12345","metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"HIGH","baseScore":7.5}}]},"references":[{"url":"https://example.test/advisory"},{"url":"https://example.test/advisory?api_key=super-secret-token"}]}}]}"#;
        let record = normalize_cve_document(document).unwrap();
        assert_eq!(record.id, "CVE-2024-12345");
        assert_eq!(record.severity, "high");
        assert_eq!(record.refs, vec!["https://example.test/advisory".to_string()]);
        assert!(!format!("{record:?}").to_ascii_lowercase().contains("super-secret"));
        assert!(!format!("{record:?}").contains("api_key"));
    }

    #[test]
    fn normalize_cve_rejects_text_without_a_cve_id() {
        let error = normalize_cve_document("vendor note without an identifier").unwrap_err();
        assert!(error.contains("CVE id"));
        assert!(normalize_cve_document("CVE-2024-12 is too short").is_err());
    }

    #[test]
    fn normalize_cve_store_adds_cve_indicator() {
        let document = r#"{"id":"CVE-2020-0001","severity":"low","password":"super-secret-token","references":["https://example.test/low?token=super-secret-token"]}"#;
        let record = normalize_cve_document(document).unwrap();
        let mut store = Store::default();
        assert!(store.add(cve_draft(&record.id, NOW)).unwrap());
        assert_eq!(store.indicators.len(), 1);
        assert_eq!(store.indicators[0].kind, Kind::Cve);
        assert_eq!(store.indicators[0].value, "CVE-2020-0001");
        assert!(store.indicators[0].source.is_empty());
        assert!(store.indicators[0].tags.is_empty());
        let dumped = format!("{:?}", store.indicators[0]);
        assert!(!dumped.to_ascii_lowercase().contains("super-secret"));
        assert!(!dumped.to_ascii_lowercase().contains("password"));
        assert!(!record.refs.iter().any(|item| item.contains("token") || item.contains("super-secret")));
    }

    fn draft(kind: Kind, value: &str, tags: &[&str]) -> Draft {
        Draft {
            kind,
            value: value.into(),
            tags: tags.iter().map(|tag| (*tag).to_string()).collect(),
            source: "owner".into(),
            confidence: Some(60),
            expiry: None,
            seen: NOW,
            active: true,
        }
    }

    #[test]
    fn stix_bundle_parse() {
        let document = r#"{
            "type":"bundle",
            "id":"bundle--11111111-1111-4111-8111-111111111111",
            "objects":[
                {"type":"indicator","id":"indicator--22222222-2222-4222-8222-222222222222","pattern":"[ipv4-addr:value = '198.51.100.10']","pattern_type":"stix","valid_from":"2026-01-01T00:00:00Z","confidence":70,"labels":["beacon"]},
                {"type":"indicator","id":"indicator--33333333-3333-4333-8333-333333333333","pattern":"[domain-name:value = 'Evil.Example']","pattern_type":"stix","valid_from":"2026-01-01T00:00:00.000Z"},
                {"type":"observed-data","id":"observed-data--55555555-5555-4555-8555-555555555555","pattern":"[url:value = 'https://Evil.Example/a']","first_observed":"2026-01-01T00:00:00Z","number_observed":1},
                {"type":"indicator","pattern":"[ipv4-addr:value = '198.51.100.11'] AND [domain-name:value = 'skip.example']","pattern_type":"stix","valid_from":"2026-01-01T00:00:00Z"},
                {"type":"ipv6-addr","value":"2001:0db8:0000:0000:0000:0000:0000:0010"},
                {"type":"relationship","relationship_type":"indicates"}
            ]
        }"#;
        let mut store = Store::default();
        let report = ingest_document(&mut store, "stix", document, NOW, "bundle").unwrap();
        assert!(report.skipped.iter().any(|reason| reason.contains("single comparison")));
        assert!(store.indicators.iter().any(|row| row.kind == Kind::Ip && row.value == "198.51.100.10" && row.tags == ["beacon"] && row.confidence == 70 && row.first_seen == NOW));
        assert!(store.indicators.iter().any(|row| row.kind == Kind::Domain && row.value == "evil.example"));
        assert!(store.indicators.iter().any(|row| row.kind == Kind::Url && row.value == "https://evil.example/a"));
        assert!(store.indicators.iter().any(|row| row.kind == Kind::Ip && row.value == "2001:db8::10"));
        assert!(!store.indicators.iter().any(|row| row.value.contains("198.51.100.11") || row.value.contains("skip.example")));
        assert_eq!(rfc3339(NOW), "2026-01-01T00:00:00Z");
    }

    #[test]
    fn misp_attribute_parse() {
        let document = r#"{
            "Event":{
                "info":"sample",
                "Tag":[{"name":"tlp:clear"}],
                "Attribute":[
                    {"type":"ip-dst","value":"198.51.100.10","to_ids":true,"Tag":[{"name":"c2"}],"timestamp":"1767225600"},
                    {"type":"md5","value":"D41D8CD98F00B204E9800998ECF8427E","to_ids":false},
                    {"type":"domain","value":"Evil.Example"},
                    {"type":"filename|sha256","value":"note.txt|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
                    {"type":"comment","value":"not an indicator"}
                ]
            }
        }"#;
        let mut store = Store::default();
        let report = ingest_document(&mut store, "misp", document, NOW, "event").unwrap();
        assert!(report.skipped.iter().any(|reason| reason.contains("no indicator kind")));
        let ip = store.indicators.iter().find(|row| row.kind == Kind::Ip).unwrap();
        assert_eq!(ip.value, "198.51.100.10");
        assert_eq!(ip.confidence, 70);
        assert_eq!(ip.first_seen, NOW);
        assert!(ip.tags.iter().any(|tag| tag == "tlp:clear"));
        assert!(ip.tags.iter().any(|tag| tag == "c2"));
        let md5 = store.indicators.iter().find(|row| row.kind == Kind::Hash && row.value.len() == 32).unwrap();
        assert_eq!(md5.value, "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5.confidence, 40);
        let hash = store.indicators.iter().find(|row| row.kind == Kind::Hash && row.value.len() == 64).unwrap();
        assert_eq!(hash.value, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(hash.confidence, 40);
        assert!(store.indicators.iter().any(|row| row.kind == Kind::Domain && row.value == "evil.example"));
    }

    #[test]
    fn taxii_envelope_parse() {
        let document = r#"{"more":false,"objects":[{"type":"indicator","id":"indicator--66666666-6666-4666-8666-666666666666","spec_version":"2.1","pattern":"[email-addr:value = 'A@Evil.Example']","pattern_type":"stix","valid_from":"2026-01-01T00:00:00Z"}]}"#;
        let mut store = Store::default();
        let report = ingest_document(&mut store, "taxii", document, NOW, "collection").unwrap();
        assert!(!report.skipped.iter().any(|reason| reason.contains("more")));
        assert_eq!(store.indicators.len(), 1);
        assert_eq!(store.indicators[0].kind, Kind::Email);
        assert_eq!(store.indicators[0].value, "a@evil.example");
    }

    #[test]
    fn feed_text_csv_parse_with_dedupe_and_tag_merge() {
        assert_eq!(normalize(Kind::Domain, "Bücher.Example").unwrap(), "xn--bcher-kva.example");
        let csv = "type,value,tags\nip,198.51.100.10,alpha\nip,198.51.100.10,beta\ndomain,Evil.Example,tracked\n";
        let mut store = Store::default();
        ingest_document(&mut store, "feed", csv, NOW, "csv").unwrap();
        let text = "198.51.100.10\n198.51.100.10\nevil.example\nd41d8cd98f00b204e9800998ecf8427e\n";
        ingest_document(&mut store, "feed", text, NOW, "text").unwrap();
        assert_eq!(store.indicators.len(), 3);
        let ip = store.indicators.iter().find(|row| row.kind == Kind::Ip).unwrap();
        assert_eq!(ip.tags, ["alpha", "beta"]);
        assert_eq!(ip.value, "198.51.100.10");
        let domain = store.indicators.iter().find(|row| row.kind == Kind::Domain).unwrap();
        assert_eq!(domain.value, "evil.example");
        assert_eq!(domain.tags, ["tracked"]);
        assert!(store.indicators.iter().any(|row| row.kind == Kind::Hash));
    }

    #[test]
    fn sigma_yara_suricata_metadata_ingest() {
        let sigma = "title: Literal service name\nid: det-service\nlevel: high\ntags:\n  - hunt\ndetection:\n  selection:\n    Image|contains: evil.exe\n  condition: selection\n";
        let yara = "rule Demo : hunt {\n  meta:\n    description = \"demo rule\"\n    severity = \"high\"\n  strings:\n    $a = \"evil.exe\"\n  condition:\n    $a\n}\n";
        let suricata = "alert http any any -> any any (msg:\"Demo title\"; content:\"pay.load\"; sid:1000001; priority:1; classtype:trojan-activity;)\n";
        let mut store = Store::default();
        ingest_document(&mut store, "sigma", sigma, NOW, "rules").unwrap();
        ingest_document(&mut store, "yara", yara, NOW, "rules").unwrap();
        ingest_document(&mut store, "suricata", suricata, NOW, "rules").unwrap();
        assert_eq!(store.rules.len(), 3);
        let sigma_rule = store.rules.iter().find(|rule| rule.format == "sigma").unwrap();
        assert_eq!(sigma_rule.id, "det-service");
        assert_eq!(sigma_rule.title, "Literal service name");
        assert_eq!(sigma_rule.severity, "high");
        assert_eq!(sigma_rule.tags, ["hunt"]);
        assert_eq!(sigma_rule.literals[0].text, "evil.exe");
        let yara_rule = store.rules.iter().find(|rule| rule.format == "yara").unwrap();
        assert_eq!(yara_rule.id, "Demo");
        assert_eq!(yara_rule.title, "demo rule");
        assert_eq!(yara_rule.severity, "high");
        assert!(yara_rule.tags.iter().any(|tag| tag == "hunt"));
        assert_eq!(yara_rule.literals[0].text, "evil.exe");
        let signature = store.rules.iter().find(|rule| rule.format == "suricata").unwrap();
        assert_eq!(signature.id, "1000001");
        assert_eq!(signature.title, "Demo title");
        assert_eq!(signature.severity, "high");
        assert!(signature.tags.iter().any(|tag| tag == "trojan-activity"));
        assert_eq!(signature.literals[0].text, "pay.load");
    }

    #[test]
    fn literal_match_with_explanation() {
        let mut store = Store::default();
        store.add(draft(Kind::Ip, "198.51.100.10", &["lab"])).unwrap();
        ingest_document(&mut store, "sigma", "title: Literal service name\nid: det-service\nlevel: high\ntags:\n  - hunt\ndetection:\n  selection:\n    Image|contains: evil.exe\n  condition: selection\n", NOW, "rules").unwrap();
        ingest_document(&mut store, "yara", "rule Demo : hunt {\n  meta:\n    description = \"demo rule\"\n    severity = \"high\"\n  strings:\n    $a = \"evil.exe\" nocase\n  condition:\n    $a\n}\n", NOW, "rules").unwrap();
        ingest_document(&mut store, "suricata", "alert http any any -> any any (msg:\"Demo title\"; content:\"pay.load\"; sid:1000001; priority:1; classtype:trojan-activity;)\n", NOW, "rules").unwrap();
        let hits = store.match_sample("started evil.exe near pay.load and 198.51.100.10", NOW).unwrap();
        assert!(hits.iter().any(|hit| hit.origin == "indicator" && hit.literal == "198.51.100.10" && hit.explain.contains("at byte")));
        assert!(hits.iter().any(|hit| hit.format == "sigma" && hit.id == "det-service" && hit.explain.contains("evil.exe") && hit.explain.contains("at byte")));
        assert!(hits.iter().any(|hit| hit.format == "yara" && hit.id == "Demo" && hit.explain.contains("evil.exe")));
        assert!(hits.iter().any(|hit| hit.format == "suricata" && hit.id == "1000001" && hit.explain.contains("pay.load") && hit.explain.contains("at byte")));
    }

    #[test]
    fn expiry_and_deactivate_exclude_from_matching() {
        let mut store = Store::default();
        store.add(draft(Kind::Ip, "198.51.100.10", &[])).unwrap();
        store.add(draft(Kind::Ip, "203.0.113.5", &[])).unwrap();
        store.add(draft(Kind::Ip, "203.0.113.9", &[])).unwrap();
        let expired = store.resolve("", Some(Kind::Ip), "203.0.113.5").unwrap();
        store.expire_at(expired, NOW - 10).unwrap();
        let inactive = store.resolve("", Some(Kind::Ip), "203.0.113.9").unwrap();
        store.deactivate(inactive).unwrap();
        let sample = "198.51.100.10 203.0.113.5 203.0.113.9";
        let hits = store.match_sample(sample, NOW).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].literal, "198.51.100.10");
        let markers = store.active_markers(NOW);
        assert_eq!(markers, ["198.51.100.10"]);
        assert!(!store.export_values(NOW).contains("203.0.113"));
    }

    #[test]
    fn stix_export_round_trip() {
        let mut store = Store::default();
        store.add(draft(Kind::Ip, "198.51.100.10", &["beacon"])).unwrap();
        store.add(draft(Kind::Domain, "evil.example", &["phish"])).unwrap();
        let document = store.export_stix(NOW);
        let mut again = Store::default();
        ingest_document(&mut again, "stix", &document, NOW, "round").unwrap();
        assert_eq!(again.indicators.len(), 2);
        for row in &store.indicators {
            let back = again.indicators.iter().find(|item| item.kind == row.kind && item.value == row.value).unwrap();
            assert_eq!(back.tags, row.tags);
            assert_eq!(back.confidence, row.confidence);
            assert_eq!(back.first_seen, row.first_seen);
        }
    }

    #[test]
    fn risk_guard_picks_up_an_indicator() {
        let mut store = Store::default();
        store.add(draft(Kind::Ip, "198.51.100.10", &["lab"])).unwrap();
        store.add(draft(Kind::Ip, "203.0.113.5", &[])).unwrap();
        let expired = store.resolve("", Some(Kind::Ip), "203.0.113.5").unwrap();
        store.expire_at(expired, NOW - 1).unwrap();
        let markers = store.active_markers(NOW);
        assert!(markers.iter().any(|marker| marker == "198.51.100.10"));
        assert!(!markers.iter().any(|marker| marker == "203.0.113.5"));
        let blob = "ping 198.51.100.10".to_ascii_lowercase();
        assert!(markers.iter().any(|marker| blob.contains(&marker.to_ascii_lowercase())));
    }

    #[test]
    fn feed_pull_names_the_existing_network_tool_and_does_not_schedule() {
        let request = feed_request("https://feeds.example/collection", "stix").unwrap();
        assert_eq!(request.tool, "web_read");
        assert_eq!(request.method, "GET");
        assert_eq!(request.accept, "application/stix+json");
        assert!(!request.scheduled);
        assert_eq!(request.limit_bytes, FEED_LIMIT);
        assert!(feed_request("http://feeds.example/a", "").is_err());
        assert!(feed_request("https://user:pass@feeds.example/a", "").is_err());
        assert!(feed_request("file:///var/feed", "").is_err());
        assert!(feed_request("https://feeds.example/a?token=secret", "").is_err());
    }
}
