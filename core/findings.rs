//! Findings lifecycle, evidence-chain replay, and schema fields.
//!
//! Writes append to one journal. Reads fold that journal. Replay checks recorded
//! digests, campaign fact ids, and step order. It does not run a command or open a socket.
//! Schema fields record severity, weakness ids, proof digests, and remediation text.

use super::*;

#[path = "findings_model.rs"]
mod model;

use model::{EvidenceKind, Outcome, Status, StepKind, MAX_LIST, MAX_NAME, MAX_NOTE, MAX_PATH, MAX_TEXT, MAX_TITLE};

pub(super) const TOOL: &str = "findings";
pub(super) const REFERENCE: &str = "findings(action,...) keeps one findings journal and reads it through a typed model. Status moves only from open to triaged, triaged to confirmed, confirmed to fixed, and fixed to retested. false_positive is terminal from open, triaged, or confirmed. Any other transition is refused and the journal is unchanged. action report_finding takes title and summary. action list_findings takes optional status and limit. action update_finding takes finding, status and optional note. Retested is not a status write. action bind_evidence takes finding, kind fact|file|traffic, and reference. A fact reference is a campaign fact id and is stored as fact:<id>; the fact must exist in the campaign journal. A file reference is a path plus digest, 64 hex characters of bytes already measured by the caller. A traffic reference is an id. When captured_traffic is present, that id must be in the list. action record_retest_result takes finding, outcome holds|fails, and optional note. holds moves a fixed finding to retested. fails leaves it fixed and appends the result. action open_chain takes name and optional finding. action add_step takes chain, kind fact|file|traffic|finding, and reference, plus digest when kind is file. Steps stay in record order. action replay_chain takes chain and re-verifies each step digest, the previous step digest, and that a referenced campaign fact still exists with the same text digest. It reports which links hold. Replay never executes exploits, payloads, shells or network attacks. Offensive C2, webshell and exploit surfaces stay closed by design. action set_severity takes finding, severity none|info|low|medium|high|critical, and optional score from 0.0 through 10.0. action set_cwe takes finding and cwe, a comma-separated list of ids such as CWE-79. An id that is not CWE- plus a number from 1 through 99999 is refused and the journal is unchanged. action set_poc takes finding, request_digest and response_digest, each 64 hex characters of bytes the caller already measured. The digests are evidence references. The action does not send a request or run a payload. action set_remediation takes finding and remediation, the steps text. action export takes format json, markdown or both. JSON and Markdown include severity, score, cwe, poc and remediation when they are set. Every read reports journal integrity. A broken journal does not block listing or export.";

const KEY: &str = "findings_journal";
const SCHEMA: &str = "1";
const LIMIT_BYTES: usize = 256 * 1024;

fn text_field(args: &Json, key: &str, max: usize) -> Result<String> {
    let raw = get(args, key).text().map_err(|_| format!("Findings {key} must be text"))?;
    let value = raw.trim();
    if value.is_empty() || value.len() > max || value.contains('\0') {
        return Err(format!("Findings {key} must contain 1–{max} bytes"));
    }
    Ok(value.to_string())
}

fn optional_text(args: &Json, key: &str, max: usize) -> Result<Option<String>> {
    if get(args, key) == &Null {
        return Ok(None);
    }
    Ok(Some(text_field(args, key, max)?))
}

fn note_field(args: &Json) -> Result<String> {
    match optional_text(args, "note", MAX_NOTE)? {
        Some(note) => Ok(note),
        None => Ok(String::new()),
    }
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Findings arguments must be an object".into()); };
    let allowed: &[&str] = match text(args, "action").as_str() {
        "list_findings" => {
            if fields.contains_key("limit") {
                let limit = number(args, "limit");
                if limit == 0 || limit > MAX_LIST {
                    return Err(format!("Findings limit must be 1–{MAX_LIST}"));
                }
            }
            if fields.contains_key("status") {
                let status = text_field(args, "status", 32)?;
                if Status::parse(&status).is_none() {
                    return Err("Status must be open, triaged, confirmed, fixed, retested or false_positive".into());
                }
            }
            &["action", "status", "limit"]
        }
        "report_finding" => {
            text_field(args, "title", MAX_TITLE)?;
            text_field(args, "summary", MAX_TEXT)?;
            &["action", "title", "summary"]
        }
        "update_finding" => {
            text_field(args, "finding", 64)?;
            let status = text_field(args, "status", 32)?;
            if Status::parse(&status).is_none() {
                return Err("Status must be open, triaged, confirmed, fixed, retested or false_positive".into());
            }
            note_field(args)?;
            &["action", "finding", "status", "note"]
        }
        "bind_evidence" => {
            text_field(args, "finding", 64)?;
            let kind = text_field(args, "kind", 32)?;
            model::evidence_kind(&kind)?;
            text_field(args, "reference", MAX_PATH.max(MAX_TEXT))?;
            if fields.contains_key("digest") {
                text_field(args, "digest", 64)?;
            } else if kind == "file" {
                return Err("File evidence requires a 64 hex digest".into());
            }
            &["action", "finding", "kind", "reference", "digest"]
        }
        "record_retest_result" => {
            text_field(args, "finding", 64)?;
            let outcome = text_field(args, "outcome", 16)?;
            if Outcome::parse(&outcome).is_none() {
                return Err("Retest outcome must be holds or fails".into());
            }
            note_field(args)?;
            &["action", "finding", "outcome", "note"]
        }
        "open_chain" => {
            text_field(args, "name", MAX_NAME)?;
            if fields.contains_key("finding") {
                text_field(args, "finding", 64)?;
            }
            &["action", "name", "finding"]
        }
        "add_step" => {
            text_field(args, "chain", 64)?;
            let kind = text_field(args, "kind", 32)?;
            model::step_kind(&kind)?;
            text_field(args, "reference", MAX_PATH.max(MAX_TEXT))?;
            if fields.contains_key("digest") {
                text_field(args, "digest", 64)?;
            } else if kind == "file" {
                return Err("A file step requires a 64 hex digest".into());
            }
            &["action", "chain", "kind", "reference", "digest"]
        }
        "replay_chain" => {
            text_field(args, "chain", 64)?;
            &["action", "chain"]
        }
        "export" => {
            if fields.contains_key("format") {
                let format = text_field(args, "format", 16)?;
                if !matches!(format.as_str(), "json" | "markdown" | "both") {
                    return Err("Export format must be json, markdown or both".into());
                }
            }
            &["action", "format"]
        }
        "set_severity" => {
            text_field(args, "finding", 64)?;
            let severity = text_field(args, "severity", 16)?;
            model::parse_severity(&severity)?;
            if fields.contains_key("score") {
                let score = text_field(args, "score", 8)?;
                model::parse_score(&score)?;
            }
            &["action", "finding", "severity", "score"]
        }
        "set_cwe" => {
            text_field(args, "finding", 64)?;
            let cwe = text_field(args, "cwe", 512)?;
            model::parse_cwe_list(&cwe)?;
            &["action", "finding", "cwe"]
        }
        "set_poc" => {
            text_field(args, "finding", 64)?;
            let request = text_field(args, "request_digest", 64)?;
            let response = text_field(args, "response_digest", 64)?;
            model::parse_proof_digest(&request)?;
            model::parse_proof_digest(&response)?;
            &["action", "finding", "request_digest", "response_digest"]
        }
        "set_remediation" => {
            text_field(args, "finding", 64)?;
            text_field(args, "remediation", MAX_TEXT)?;
            &["action", "finding", "remediation"]
        }
        _ => return Err("Choose report_finding, list_findings, update_finding, bind_evidence, record_retest_result, open_chain, add_step, replay_chain, set_severity, set_cwe, set_poc, set_remediation or export for findings".into()),
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected findings arguments".into());
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    let action = text(args, "action");
    if model::schema_action_mutates(&action) {
        return false;
    }
    matches!(action.as_str(), "list_findings" | "export" | "replay_chain")
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn recorded_bodies(st: &Json) -> Vec<String> {
    let (book, _) = model::fold(&journal(st));
    let mut out = Vec::new();
    for finding in &book.findings {
        out.push(format!("{} {}", finding.title, finding.summary));
        for item in &finding.history {
            if !item.note.is_empty() {
                out.push(item.note.clone());
            }
        }
        if let Some(steps) = &finding.remediation {
            if !steps.is_empty() {
                out.push(steps.clone());
            }
        }
    }
    out
}

fn facts(st: &Json) -> Vec<model::FactRecord> {
    campaign::recorded_facts(st).into_iter().map(|(id, text)| model::FactRecord { id, text }).collect()
}

fn captured_traffic(st: &Json) -> Vec<String> {
    array(st, "captured_traffic")
        .into_iter()
        .filter_map(|row| {
            let id = if let Str(value) = &row { value.trim().to_string() } else { text(&row, "id") };
            if id.is_empty() { None } else { Some(id) }
        })
        .collect()
}

fn journal(st: &Json) -> Vec<model::Entry> {
    array(get(st, KEY), "entries")
        .iter()
        .filter_map(|item| item.text().ok().and_then(|line| model::read_entry(line).ok()))
        .collect()
}

fn stored_lines(st: &Json) -> Vec<Json> {
    array(get(st, KEY), "entries")
}

fn append(st: &mut Json, payload: model::Payload, traffic: &[&str]) -> Result<u64> {
    let records = facts(st);
    let mut entries = journal(st);
    let seq = model::push(&mut entries, payload, &records, traffic)?;
    let line = model::write_entry(entries.last().ok_or_else(|| "Findings journal did not record the entry".to_string())?);
    let mut lines = stored_lines(st);
    lines.push(s(&line));
    let document = obj(vec![("schema", s(SCHEMA)), ("entries", Arr(lines))]);
    if document.string().len() > LIMIT_BYTES {
        return Err(format!("The findings journal would pass its {LIMIT_BYTES} byte allowance; the existing entries are unchanged"));
    }
    put(st, KEY, document);
    Ok(seq)
}

fn integrity_json(entries: &[model::Entry], integrity: &model::Integrity) -> Json {
    obj(vec![
        ("entries", Num(integrity.entries.to_string())),
        ("verified_entries", Num(integrity.verified_entries.to_string())),
        ("head", s(&entries.last().map(|entry| entry.digest.clone()).unwrap_or_else(|| model::GENESIS.to_string()))),
        ("integrity", s(integrity.status())),
        ("broken_at", integrity.broken_at.map(|seq| Num(seq.to_string())).unwrap_or(Null)),
        ("drift_at", integrity.drift_at.map(|seq| Num(seq.to_string())).unwrap_or(Null)),
    ])
}

fn history_json(item: &model::History) -> Json {
    obj(vec![
        ("seq", Num(item.seq.to_string())),
        ("kind", s(item.kind.as_str())),
        ("from", item.from.map(|status| s(status.as_str())).unwrap_or(Null)),
        ("to", item.to.map(|status| s(status.as_str())).unwrap_or(Null)),
        ("outcome", item.outcome.map(|outcome| s(outcome.as_str())).unwrap_or(Null)),
        ("note", s(&item.note)),
    ])
}

fn evidence_json(item: &model::Evidence) -> Json {
    obj(vec![
        ("seq", Num(item.seq.to_string())),
        ("kind", s(item.kind.as_str())),
        ("reference", s(&item.reference)),
        ("digest", s(&item.digest)),
    ])
}

fn finding_json(finding: &model::Finding) -> Json {
    let mut fields = vec![
        ("id", s(&finding.id)),
        ("title", s(&finding.title)),
        ("summary", s(&finding.summary)),
        ("status", s(finding.status.as_str())),
        ("history", Arr(finding.history.iter().map(history_json).collect())),
        ("evidence", Arr(finding.evidence.iter().map(evidence_json).collect())),
    ];
    if let Some(severity) = finding.severity {
        fields.push(("severity", s(severity.as_str())));
    }
    if let Some(score) = &finding.score {
        fields.push(("score", s(score)));
    }
    if !finding.cwe.is_empty() {
        fields.push(("cwe", Arr(finding.cwe.iter().map(|id| s(id)).collect())));
    }
    if let Some(poc) = &finding.poc {
        fields.push(("poc", obj(vec![
            ("request_digest", s(&poc.request_digest)),
            ("response_digest", s(&poc.response_digest)),
        ])));
    }
    if let Some(steps) = &finding.remediation {
        fields.push(("remediation", s(steps)));
    }
    obj(fields)
}

fn step_json(step: &model::Step) -> Json {
    obj(vec![
        ("index", Num(step.index.to_string())),
        ("seq", Num(step.seq.to_string())),
        ("kind", s(step.kind.as_str())),
        ("reference", s(&step.reference)),
        ("digest", s(&step.digest)),
        ("link_previous", s(&step.link_previous)),
        ("entry_digest", s(&step.entry_digest)),
    ])
}

fn chain_json(chain: &model::Chain) -> Json {
    obj(vec![
        ("id", s(&chain.id)),
        ("name", s(&chain.name)),
        ("finding", chain.finding.clone().map(|id| s(&id)).unwrap_or(Null)),
        ("steps", Arr(chain.steps.iter().map(step_json).collect())),
    ])
}

fn counts_json(counts: &model::Counts) -> Json {
    obj(vec![
        ("findings", Num(counts.findings.to_string())),
        ("evidence", Num(counts.evidence.to_string())),
        ("history", Num(counts.history.to_string())),
        ("chains", Num(counts.chains.to_string())),
        ("steps", Num(counts.steps.to_string())),
        ("open", Num(counts.open.to_string())),
        ("triaged", Num(counts.triaged.to_string())),
        ("confirmed", Num(counts.confirmed.to_string())),
        ("fixed", Num(counts.fixed.to_string())),
        ("retested", Num(counts.retested.to_string())),
        ("false_positive", Num(counts.false_positive.to_string())),
    ])
}

fn traffic_refs(ids: &[String]) -> Vec<&str> {
    ids.iter().map(|item| item.as_str()).collect()
}

fn bind_traffic(st: &Json, reference: &str) -> Vec<String> {
    let mut ids = captured_traffic(st);
    if ids.is_empty() {
        let id = reference.trim().strip_prefix("traffic:").unwrap_or(reference.trim());
        ids.push(id.to_string());
    }
    ids
}

fn replay_traffic(st: &Json, book: &model::Book) -> Vec<String> {
    let captured = captured_traffic(st);
    if !captured.is_empty() {
        return captured;
    }
    let mut ids = Vec::new();
    for finding in &book.findings {
        for item in &finding.evidence {
            if item.kind == EvidenceKind::Traffic {
                if let Some(id) = item.reference.strip_prefix("traffic:") {
                    ids.push(id.to_string());
                }
            }
        }
    }
    for chain in &book.chains {
        for step in &chain.steps {
            if step.kind == StepKind::Traffic {
                if let Some(id) = step.reference.strip_prefix("traffic:") {
                    ids.push(id.to_string());
                }
            }
        }
    }
    ids
}

fn digest_field(args: &Json) -> String {
    if get(args, "digest") == &Null { String::new() } else { text(args, "digest").trim().to_string() }
}

pub(super) fn execute(st: &mut Json, args: &Json, origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, origin)?;
    let action = text(args, "action");
    let entries = journal(st);
    let (book, integrity) = model::fold(&entries);
    match action.as_str() {
        "list_findings" => {
            let limit = if get(args, "limit") == &Null { 20 } else { number(args, "limit").min(MAX_LIST) };
            let status = text(args, "status");
            let matched = book
                .findings
                .iter()
                .filter(|finding| status.is_empty() || finding.status.as_str() == status)
                .take(limit)
                .map(finding_json)
                .collect::<Vec<_>>();
            let document = obj(vec![
                ("findings", Arr(matched)),
                ("chains", Arr(book.chains.iter().map(chain_json).collect())),
                ("counts", counts_json(&book.counts())),
                ("journal", integrity_json(&entries, &integrity)),
            ]);
            Ok(document.string())
        }
        "report_finding" => {
            let seq = append(st, model::Payload::Reported { title: text_field(args, "title", MAX_TITLE)?, summary: text_field(args, "summary", MAX_TEXT)? }, &[])?;
            let (book, integrity) = model::fold(&journal(st));
            let finding = book.findings.iter().find(|item| item.history.iter().any(|event| event.seq == seq)).cloned();
            let document = obj(vec![
                ("finding", finding.as_ref().map(finding_json).unwrap_or(Null)),
                ("journal", integrity_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "update_finding" => {
            let status = Status::parse(&text_field(args, "status", 32)?).ok_or_else(|| "Status must be open, triaged, confirmed, fixed, retested or false_positive".to_string())?;
            append(st, model::Payload::Status { finding: text_field(args, "finding", 64)?, status, note: note_field(args)? }, &[])?;
            let id = text_field(args, "finding", 64)?;
            let (book, integrity) = model::fold(&journal(st));
            let document = obj(vec![
                ("finding", book.finding(&id).map(finding_json).unwrap_or(Null)),
                ("journal", integrity_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "bind_evidence" => {
            let kind = model::evidence_kind(&text_field(args, "kind", 32)?)?;
            let reference = text_field(args, "reference", MAX_PATH.max(MAX_TEXT))?;
            let traffic = bind_traffic(st, &reference);
            let refs = traffic_refs(&traffic);
            let finding = text_field(args, "finding", 64)?;
            append(st, model::Payload::Evidence { finding: finding.clone(), kind, reference, digest: digest_field(args) }, &refs)?;
            let (book, integrity) = model::fold(&journal(st));
            let document = obj(vec![
                ("finding", book.finding(&finding).map(finding_json).unwrap_or(Null)),
                ("journal", integrity_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "record_retest_result" => {
            let outcome = Outcome::parse(&text_field(args, "outcome", 16)?).ok_or_else(|| "Retest outcome must be holds or fails".to_string())?;
            let finding = text_field(args, "finding", 64)?;
            append(st, model::Payload::Retest { finding: finding.clone(), outcome, note: note_field(args)? }, &[])?;
            let (book, integrity) = model::fold(&journal(st));
            let document = obj(vec![
                ("finding", book.finding(&finding).map(finding_json).unwrap_or(Null)),
                ("journal", integrity_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "open_chain" => {
            let finding = optional_text(args, "finding", 64)?;
            append(st, model::Payload::ChainOpened { name: text_field(args, "name", MAX_NAME)?, finding }, &[])?;
            let (book, integrity) = model::fold(&journal(st));
            let chain = book.chains.last().cloned();
            let document = obj(vec![
                ("chain", chain.as_ref().map(chain_json).unwrap_or(Null)),
                ("journal", integrity_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "add_step" => {
            let kind = model::step_kind(&text_field(args, "kind", 32)?)?;
            let reference = text_field(args, "reference", MAX_PATH.max(MAX_TEXT))?;
            let traffic = bind_traffic(st, &reference);
            let refs = traffic_refs(&traffic);
            let chain = text_field(args, "chain", 64)?;
            append(
                st,
                model::Payload::Step { chain: chain.clone(), kind, reference, digest: digest_field(args), link_previous: String::new() },
                &refs,
            )?;
            let (book, integrity) = model::fold(&journal(st));
            let document = obj(vec![
                ("chain", book.chain(&chain).map(chain_json).unwrap_or(Null)),
                ("journal", integrity_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "replay_chain" => {
            let chain = text_field(args, "chain", 64)?;
            let records = facts(st);
            let traffic = replay_traffic(st, &book);
            let refs = traffic_refs(&traffic);
            let report = model::replay(&entries, &chain, &records, &refs)?;
            let links = report
                .links
                .iter()
                .map(|link| {
                    obj(vec![
                        ("index", Num(link.index.to_string())),
                        ("reference", s(&link.reference)),
                        ("holds", Bool(link.holds)),
                        ("reason", s(&link.reason)),
                    ])
                })
                .collect::<Vec<_>>();
            let document = obj(vec![
                ("chain", s(&report.chain)),
                ("executed", Bool(report.executed)),
                ("effects", Arr(report.effects.iter().map(|item| s(item)).collect())),
                ("links", Arr(links)),
                ("journal", integrity_json(&entries, &integrity)),
            ]);
            Ok(document.string())
        }
        "set_severity" => {
            let finding = text_field(args, "finding", 64)?;
            let severity = model::parse_severity(&text_field(args, "severity", 16)?)?;
            let score = match optional_text(args, "score", 8)? {
                Some(raw) => Some(model::parse_score(&raw)?),
                None => None,
            };
            append(st, model::Payload::Severity { finding: finding.clone(), severity, score }, &[])?;
            let (book, integrity) = model::fold(&journal(st));
            let document = obj(vec![
                ("finding", book.finding(&finding).map(finding_json).unwrap_or(Null)),
                ("journal", integrity_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "set_cwe" => {
            let finding = text_field(args, "finding", 64)?;
            let cwe = model::parse_cwe_list(&text_field(args, "cwe", 512)?)?;
            append(st, model::Payload::Cwe { finding: finding.clone(), cwe }, &[])?;
            let (book, integrity) = model::fold(&journal(st));
            let document = obj(vec![
                ("finding", book.finding(&finding).map(finding_json).unwrap_or(Null)),
                ("journal", integrity_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "set_poc" => {
            let finding = text_field(args, "finding", 64)?;
            let request_digest = model::parse_proof_digest(&text_field(args, "request_digest", 64)?)?;
            let response_digest = model::parse_proof_digest(&text_field(args, "response_digest", 64)?)?;
            append(st, model::Payload::Poc { finding: finding.clone(), request_digest, response_digest }, &[])?;
            let (book, integrity) = model::fold(&journal(st));
            let document = obj(vec![
                ("finding", book.finding(&finding).map(finding_json).unwrap_or(Null)),
                ("journal", integrity_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "set_remediation" => {
            let finding = text_field(args, "finding", 64)?;
            let steps = text_field(args, "remediation", MAX_TEXT)?;
            append(st, model::Payload::Remediation { finding: finding.clone(), steps }, &[])?;
            let (book, integrity) = model::fold(&journal(st));
            let document = obj(vec![
                ("finding", book.finding(&finding).map(finding_json).unwrap_or(Null)),
                ("journal", integrity_json(&journal(st), &integrity)),
            ]);
            Ok(document.string())
        }
        "export" => {
            let format = if get(args, "format") == &Null { "both".to_string() } else { text_field(args, "format", 16)? };
            let json = model::export_json(&book);
            let markdown = model::export_markdown(&book);
            let checked = model::import_export(&json).ok().is_some_and(|view| view == model::export_view(&book));
            match format.as_str() {
                "json" => Ok(json),
                "markdown" => Ok(markdown),
                _ => {
                    let document = obj(vec![
                        ("json", s(&json)),
                        ("markdown", s(&markdown)),
                        ("export_check", s(if checked { "ok" } else { "mismatch" })),
                        ("journal", integrity_json(&entries, &integrity)),
                    ]);
                    Ok(document.string())
                }
            }
        }
        _ => Err("Choose report_finding, list_findings, update_finding, bind_evidence, record_retest_result, open_chain, add_step, replay_chain, set_severity, set_cwe, set_poc, set_remediation or export for findings".into()),
    }
}

#[cfg(test)]
mod wiring_tests {
    use super::*;

    fn call(st: &mut Json, fields: Vec<(&str, Json)>) -> Result<String> {
        execute(st, &obj(fields), false)
    }
    fn find(doc: &str, key: &str) -> Json {
        get(&parse(doc).unwrap(), key).clone()
    }

    #[test]
    fn a_finding_is_reported_updated_and_listed_through_the_tool() {
        let mut st = obj(vec![]);
        let reported = call(&mut st, vec![("action", s("report_finding")), ("title", s("Open admin page")), ("summary", s("Reachable without sign-in"))]).unwrap();
        let id = text(&find(&reported, "finding"), "id");
        assert!(!id.is_empty());
        let updated = call(&mut st, vec![("action", s("update_finding")), ("finding", s(&id)), ("status", s("triaged"))]).unwrap();
        assert!(updated.contains("\"status\":\"triaged\""));
        let listed = call(&mut st, vec![("action", s("list_findings"))]).unwrap();
        assert!(listed.contains("Open admin page"));
        assert!(listed.contains("\"integrity\":\"verified\""));
        assert!(call(&mut st, vec![("action", s("update_finding")), ("finding", s("missing")), ("status", s("triaged"))]).is_err());
    }

    #[test]
    fn the_export_round_trips_and_replay_rechecks_recorded_evidence_without_running_anything() {
        let mut st = obj(vec![]);
        call(&mut st, vec![("action", s("report_finding")), ("title", s("Weak default")), ("summary", s("Default setting"))]).unwrap();
        let exported = call(&mut st, vec![("action", s("export"))]).unwrap();
        assert!(exported.contains("\"export_check\":\"ok\""));
        assert!(exported.contains("Weak default"));
        let chain = call(&mut st, vec![("action", s("open_chain")), ("name", s("Entry to impact"))]).unwrap();
        let chain_id = text(&find(&chain, "chain"), "id");
        let seeded = campaign::execute(&mut st, &obj(vec![("action", s("add_intents")), ("intents", Arr(vec![obj(vec![("summary", s("Map entry points"))])]))]), false).unwrap();
        assert!(seeded.contains("Map entry points"));
        let facts = campaign::execute(&mut st, &obj(vec![("action", s("record_facts")), ("facts", Arr(vec![obj(vec![("text", s("Admin page is open"))])]))]), false).unwrap();
        let fact_id = {
            let marker = "\"id\":\"";
            let from = facts.find(marker).unwrap() + marker.len();
            facts[from..].split('"').next().unwrap().to_string()
        };
        call(&mut st, vec![("action", s("add_step")), ("chain", s(&chain_id)), ("kind", s("fact")), ("reference", s(&format!("fact:{fact_id}")))]).unwrap();
        let replay = call(&mut st, vec![("action", s("replay_chain")), ("chain", s(&chain_id))]).unwrap();
        assert!(replay.contains("\"executed\":false"));
        assert!(replay.contains("\"holds\":true"));
    }

    #[test]
    fn the_tool_classifies_reads_and_refuses_closed_kinds() {
        assert!(harness_rules::readonly(TOOL, &obj(vec![("action", s("list_findings"))])));
        assert!(!harness_rules::readonly(TOOL, &obj(vec![("action", s("report_finding"))])));
        let mut st = obj(vec![]);
        assert!(call(&mut st, vec![("action", s("bind_evidence")), ("finding", s("x")), ("kind", s("exploit")), ("reference", s("y"))]).is_err());
    }

    #[test]
    fn the_tool_does_not_prompt_in_yolo_and_still_follows_the_selected_mode() {
        let pending = obj(vec![("tool", s(TOOL)), ("args", obj(vec![("action", s("report_finding")), ("title", s("T")), ("summary", s("S"))]))]);
        let yolo = obj(vec![("permission_mode", s("yolo"))]);
        assert!(!harness_rules::review_required(&yolo, &pending));
        assert!(permissions::stands_down(&yolo, &pending));
        let review = obj(vec![("permission_mode", s("review"))]);
        assert!(!harness_rules::review_required(&review, &pending));
        assert!(!permissions::stands_down(&review, &pending));
    }

    #[test]
    fn yolo_stands_down_for_mutating_schema_writes() {
        let digest = "ab".repeat(32);
        for args in [
            obj(vec![("action", s("set_severity")), ("finding", s("0123456789ab")), ("severity", s("high")), ("score", s("7.5"))]),
            obj(vec![("action", s("set_cwe")), ("finding", s("0123456789ab")), ("cwe", s("CWE-79"))]),
            obj(vec![("action", s("set_poc")), ("finding", s("0123456789ab")), ("request_digest", s(&digest)), ("response_digest", s(&digest))]),
            obj(vec![("action", s("set_remediation")), ("finding", s("0123456789ab")), ("remediation", s("Require a session."))]),
        ] {
            assert!(!read_only(&args));
            assert!(model::schema_action_mutates(text(&args, "action").as_str()));
            let pending = obj(vec![("tool", s(TOOL)), ("args", args)]);
            let yolo = obj(vec![("permission_mode", s("yolo"))]);
            assert!(!harness_rules::review_required(&yolo, &pending));
            assert!(permissions::stands_down(&yolo, &pending));
            let review = obj(vec![("permission_mode", s("review"))]);
            assert!(!permissions::stands_down(&review, &pending));
        }
    }
}

