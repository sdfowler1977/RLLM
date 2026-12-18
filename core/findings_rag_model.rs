//! Field-weighted term ranking for owner-supplied finding text.
//!
//! Each finding is an id, a summary, and optional evidence text. Term counts
//! and length stay per field. Summary carries more weight than evidence.
//! Saturation then adds a positive lower bound so one hit inside a long
//! evidence note still scores. The ranker does not train, does not open a
//! socket, and does not read an embed hook unless the caller passes one.
//! The default hook reports that no embedder is configured.

use std::collections::BTreeMap;

pub const MAX_RECORDS: usize = 64;
pub const MAX_ID: usize = 64;
pub const MAX_SUMMARY: usize = 1024;
pub const MAX_EVIDENCE: usize = 2048;
pub const MAX_QUERY: usize = 512;
pub const MAX_HITS: usize = 20;
pub const DEFAULT_HITS: usize = 8;
const MAX_QUERY_TERMS: usize = 64;
const MAX_TOKEN: usize = 64;

const K1: f64 = 1.2;
const DELTA: f64 = 1.0;
const SUMMARY_WEIGHT: f64 = 2.0;
const EVIDENCE_WEIGHT: f64 = 1.0;
const SUMMARY_B: f64 = 0.3;
const EVIDENCE_B: f64 = 0.75;

const STOP: &[&str] = &[
    "a", "an", "the", "of", "to", "and", "or", "in", "on", "for", "with", "by", "is", "are", "was",
    "were", "be", "as", "at", "from", "that", "this", "it", "its",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub id: String,
    pub summary: String,
    pub evidence: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub id: String,
    pub score_units: u64,
    pub matched_terms: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ranked {
    pub hits: Vec<Hit>,
    pub citations: Vec<String>,
    pub corpus_len: usize,
    pub embedder: &'static str,
}

/// A later local embedder can implement this. The product path passes none.
pub trait EmbedHook {
    fn embed(&self, text: &str) -> Result<Vec<f32>, ()>;
}

/// Reports that no embedder is configured. Does not open a socket.
pub struct NoEmbed;

impl EmbedHook for NoEmbed {
    fn embed(&self, _text: &str) -> Result<Vec<f32>, ()> {
        Err(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Corpus {
    records: Vec<Record>,
}

#[derive(Clone, Debug)]
struct FieldPost {
    tf: BTreeMap<String, u32>,
    len: u32,
}

#[derive(Clone, Debug)]
struct Prepared {
    id: String,
    summary: FieldPost,
    evidence: FieldPost,
}

impl Corpus {
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn records(&self) -> &[Record] {
        &self.records
    }

    /// Replace the corpus. On error the previous records stay.
    pub fn replace(&mut self, records: Vec<Record>) -> Result<usize, String> {
        let records = checked_records(records)?;
        let count = records.len();
        self.records = records;
        Ok(count)
    }

    pub fn query(&self, query: &str, limit: usize, hook: Option<&dyn EmbedHook>) -> Result<Ranked, String> {
        let limit = checked_limit(limit)?;
        let raw = query.trim();
        if raw.is_empty() || raw.len() > MAX_QUERY || raw.contains('\0') {
            return Err(format!("Query must contain 1-{MAX_QUERY} bytes"));
        }
        let embedder = embedder_label(hook);
        let terms = unique_terms(tokens(raw));
        if self.records.is_empty() || terms.is_empty() {
            return Ok(Ranked { hits: Vec::new(), citations: Vec::new(), corpus_len: self.records.len(), embedder });
        }
        let docs: Vec<Prepared> = self.records.iter().map(prepare).collect();
        let avg_summary = average(&docs, |doc| doc.summary.len);
        let avg_evidence = average(&docs, |doc| doc.evidence.len);
        let idf = idf_table(&docs, &terms);
        let scored = score_documents(&docs, &terms, &idf, avg_summary, avg_evidence);
        let mut order: Vec<(usize, f64, usize)> = scored
            .into_iter()
            .enumerate()
            .filter(|(_, (score, matched))| *matched > 0 && score.is_finite() && *score > 0.0)
            .map(|(index, (score, matched))| (index, score, matched))
            .collect();
        order.sort_by(|left, right| {
            right.1.partial_cmp(&left.1).unwrap_or(std::cmp::Ordering::Equal).then_with(|| docs[left.0].id.cmp(&docs[right.0].id))
        });
        order.truncate(limit);
        let hits = order
            .into_iter()
            .map(|(index, score, matched)| Hit {
                id: docs[index].id.clone(),
                score_units: score_units(score),
                matched_terms: matched,
            })
            .filter(|hit| hit.score_units > 0)
            .collect::<Vec<_>>();
        let citations = hits.iter().map(|hit| hit.id.clone()).collect();
        Ok(Ranked { hits, citations, corpus_len: self.records.len(), embedder })
    }
}

/// This tool never opens a review dialog.
pub fn creates_pending() -> bool {
    false
}

/// Query reads the store. Every other action, including index, writes it.
pub fn action_writes(action: &str) -> bool {
    action != "query"
}

/// Same mode split as the harness permission check for a call that sets no
/// review rule and creates no pending dialog. YOLO allows the call.
pub fn stands_down_for_mode(permission_mode: &str, action: &str) -> bool {
    if creates_pending() {
        return false;
    }
    match permission_mode {
        "yolo" => true,
        "limited" => !action_writes(action),
        _ => false,
    }
}

fn checked_limit(limit: usize) -> Result<usize, String> {
    if limit == 0 || limit > MAX_HITS {
        return Err(format!("Limit must be 1-{MAX_HITS}"));
    }
    Ok(limit)
}

fn checked_records(records: Vec<Record>) -> Result<Vec<Record>, String> {
    if records.len() > MAX_RECORDS {
        return Err(format!("A findings index holds at most {MAX_RECORDS} records"));
    }
    let mut seen = Vec::new();
    let mut clean = Vec::with_capacity(records.len());
    for record in records {
        let id = check_id(&record.id)?;
        if seen.iter().any(|existing: &String| existing == &id) {
            return Err(format!("Duplicate finding id {id}"));
        }
        seen.push(id.clone());
        let summary = check_body(&record.summary, MAX_SUMMARY, "summary")?;
        let evidence = if record.evidence.trim().is_empty() {
            String::new()
        } else {
            check_body(&record.evidence, MAX_EVIDENCE, "evidence")?
        };
        clean.push(Record { id, summary, evidence });
    }
    Ok(clean)
}

fn check_id(raw: &str) -> Result<String, String> {
    let id = raw.trim();
    if id.is_empty() || id.len() > MAX_ID {
        return Err(format!("Finding id must contain 1-{MAX_ID} bytes"));
    }
    if !id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':')) {
        return Err("Finding id must use letters, digits, and _ - . :".into());
    }
    Ok(id.to_string())
}

fn check_body(raw: &str, max: usize, label: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() || value.len() > max || value.contains('\0') || value.chars().any(|ch| ch.is_control() && ch != '\n' && ch != '\t') {
        return Err(format!("Finding {label} must contain 1-{max} bytes"));
    }
    Ok(value.to_string())
}

fn keep_token(token: &str) -> bool {
    token.len() >= 2 && token.len() <= MAX_TOKEN && !STOP.iter().any(|word| *word == token)
}

fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                current.push(lower);
            }
        } else if !current.is_empty() {
            if keep_token(&current) {
                out.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if keep_token(&current) {
        out.push(current);
    }
    out
}

fn unique_terms(tokens: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for token in tokens {
        if out.iter().any(|kept: &String| kept == &token) {
            continue;
        }
        out.push(token);
        if out.len() == MAX_QUERY_TERMS {
            break;
        }
    }
    out
}

fn postings(text: &str) -> FieldPost {
    let mut tf = BTreeMap::new();
    let mut len = 0u32;
    for token in tokens(text) {
        len = len.saturating_add(1);
        let count: &mut u32 = tf.entry(token).or_insert(0);
        *count = (*count).saturating_add(1);
    }
    FieldPost { tf, len }
}

fn prepare(record: &Record) -> Prepared {
    Prepared { id: record.id.clone(), summary: postings(&record.summary), evidence: postings(&record.evidence) }
}

fn average(docs: &[Prepared], field: fn(&Prepared) -> u32) -> f64 {
    if docs.is_empty() {
        return 0.0;
    }
    let sum: u32 = docs.iter().map(field).sum();
    sum as f64 / docs.len() as f64
}

fn idf(n: usize, df: usize) -> f64 {
    if n == 0 || df == 0 {
        return 0.0;
    }
    let value = ((n as f64 - df as f64 + 0.5) / (df as f64 + 0.5)).ln_1p();
    if value.is_finite() && value > 0.0 { value } else { 0.0 }
}

fn idf_table(docs: &[Prepared], terms: &[String]) -> BTreeMap<String, f64> {
    let mut table = BTreeMap::new();
    for term in terms {
        let df = docs.iter().filter(|doc| doc.summary.tf.contains_key(term) || doc.evidence.tf.contains_key(term)).count();
        table.insert(term.clone(), idf(docs.len(), df));
    }
    table
}

fn normalized(tf: u32, len: u32, avg: f64, weight: f64, b: f64) -> f64 {
    if tf == 0 || avg <= 0.0 {
        return 0.0;
    }
    let denom = (1.0 - b) + b * (len as f64 / avg);
    if denom <= 0.0 {
        return 0.0;
    }
    weight * (tf as f64) / denom
}

fn score_one(doc: &Prepared, terms: &[String], idf: &BTreeMap<String, f64>, avg_summary: f64, avg_evidence: f64) -> (f64, usize) {
    let mut score = 0.0;
    let mut matched = 0usize;
    for term in terms {
        let combined = normalized(doc.summary.tf.get(term).copied().unwrap_or(0), doc.summary.len, avg_summary, SUMMARY_WEIGHT, SUMMARY_B)
            + normalized(doc.evidence.tf.get(term).copied().unwrap_or(0), doc.evidence.len, avg_evidence, EVIDENCE_WEIGHT, EVIDENCE_B);
        if combined <= 0.0 {
            continue;
        }
        matched += 1;
        let saturated = (combined * (K1 + 1.0)) / (K1 + combined) + DELTA;
        score += idf.get(term).copied().unwrap_or(0.0) * saturated;
    }
    if !score.is_finite() || score < 0.0 {
        return (0.0, 0);
    }
    (score, matched)
}

fn score_units(score: f64) -> u64 {
    if !score.is_finite() || score <= 0.0 {
        return 0;
    }
    let scaled = score * 1_000_000.0;
    if scaled >= u64::MAX as f64 {
        return u64::MAX;
    }
    scaled.round() as u64
}

fn worker_count(items: usize) -> usize {
    if items <= 1 {
        return 1;
    }
    let cores = std::thread::available_parallelism().map(|count| count.get()).unwrap_or(1);
    cores.clamp(1, 8).min(items)
}

fn score_documents(docs: &[Prepared], terms: &[String], idf: &BTreeMap<String, f64>, avg_summary: f64, avg_evidence: f64) -> Vec<(f64, usize)> {
    let score_slice = |slice: &[Prepared]| -> Vec<(f64, usize)> {
        slice.iter().map(|doc| score_one(doc, terms, idf, avg_summary, avg_evidence)).collect()
    };
    let workers = worker_count(docs.len());
    if workers == 1 {
        return score_slice(docs);
    }
    let chunk = (docs.len() + workers - 1) / workers;
    std::thread::scope(|scope| {
        let mut joins = Vec::new();
        for start in (0..docs.len()).step_by(chunk) {
            let end = (start + chunk).min(docs.len());
            let slice = &docs[start..end];
            joins.push(scope.spawn(move || score_slice(slice)));
        }
        let mut out = Vec::with_capacity(docs.len());
        for join in joins {
            out.extend(join.join().expect("term score"));
        }
        out
    })
}

fn embedder_label(hook: Option<&dyn EmbedHook>) -> &'static str {
    match hook {
        None => "unavailable",
        Some(hook) => match hook.embed("") {
            Ok(values) if !values.is_empty() => "unused",
            _ => "unavailable",
        },
    }
}

