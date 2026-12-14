//! Findings retrieval tool. The typed ranker lives in the model.
//! This file only reads and writes the conversation store.

use super::*;

#[path = "findings_rag_model.rs"]
mod model;

pub(super) const TOOL: &str = "findings_rag";
pub(super) const REFERENCE: &str = "findings_rag(action,...) indexes owner-supplied finding summaries and optional bound evidence text, then ranks a query by field-weighted term scores. action index takes records:[{id,summary,evidence?}]. Ids use letters, digits, and _ - . :. action query takes query and optional limit and returns hit finding ids with scores. An absent store returns no hits. Ranking stays on this machine. The default embed hook is unused and opens no connection. Index writes the store. Query does not.";

const KEY: &str = "findings_rag";
const LIMIT_BYTES: usize = 256 * 1024;

fn text_field(args: &Json, key: &str, max: usize) -> Result<String> {
    let raw = get(args, key).text().map_err(|_| format!("Findings retrieval {key} must be text"))?;
    let value = raw.trim();
    if value.is_empty() || value.len() > max || value.contains('\0') {
        return Err(format!("Findings retrieval {key} must contain 1-{max} bytes"));
    }
    Ok(value.to_string())
}

fn record_from(row: &Json) -> Result<model::Record> {
    let Obj(fields) = row else { return Err("Each findings record must be an object".into()); };
    if fields.keys().any(|key| !matches!(key.as_str(), "id" | "summary" | "evidence")) {
        return Err("Unexpected findings record fields".into());
    }
    let id = text_field(row, "id", model::MAX_ID)?;
    let summary = text_field(row, "summary", model::MAX_SUMMARY)?;
    let evidence = if get(row, "evidence") == &Null {
        String::new()
    } else {
        let raw = get(row, "evidence").text().map_err(|_| "Findings retrieval evidence must be text".to_string())?;
        if raw.trim().is_empty() {
            String::new()
        } else {
            text_field(row, "evidence", model::MAX_EVIDENCE)?
        }
    };
    Ok(model::Record { id, summary, evidence })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Findings retrieval arguments must be an object".into()); };
    let allowed: &[&str] = match text(args, "action").as_str() {
        "index" => {
            let rows = get(args, "records").array().map_err(|_| "Findings retrieval records must be an array".to_string())?;
            if rows.len() > model::MAX_RECORDS {
                return Err(format!("A findings index holds at most {} records", model::MAX_RECORDS));
            }
            for row in rows {
                record_from(row)?;
            }
            &["action", "records"]
        }
        "query" => {
            text_field(args, "query", model::MAX_QUERY)?;
            if fields.contains_key("limit") {
                let limit = number(args, "limit");
                if limit == 0 || limit > model::MAX_HITS {
                    return Err(format!("Findings retrieval limit must be 1-{}", model::MAX_HITS));
                }
            }
            &["action", "query", "limit"]
        }
        _ => return Err("Choose index or query for findings retrieval".into()),
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected findings retrieval arguments".into());
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    text(args, "action") == "query"
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

fn load(st: &Json) -> Result<model::Corpus> {
    let stored = get(st, KEY);
    if stored == &Null {
        return Ok(model::Corpus::default());
    }
    if text(stored, "kind") != "findings-rag" {
        return Err("The findings index record is not readable".into());
    }
    let rows = get(stored, "records").array().map_err(|_| "The findings index record is not readable".to_string())?;
    let mut records = Vec::new();
    for row in rows {
        records.push(record_from(row)?);
    }
    let mut corpus = model::Corpus::default();
    corpus.replace(records)?;
    Ok(corpus)
}

fn store(corpus: &model::Corpus) -> Json {
    let records = corpus
        .records()
        .iter()
        .map(|record| obj(vec![("id", s(&record.id)), ("summary", s(&record.summary)), ("evidence", s(&record.evidence))]))
        .collect();
    obj(vec![("kind", s("findings-rag")), ("records", Arr(records))])
}

fn ranked_json(ranked: &model::Ranked) -> Json {
    let hits = ranked
        .hits
        .iter()
        .map(|hit| {
            obj(vec![
                ("id", s(&hit.id)),
                ("score_units", Num(hit.score_units.to_string())),
                ("matched_terms", Num(hit.matched_terms.to_string())),
            ])
        })
        .collect();
    obj(vec![
        ("hits", Arr(hits)),
        ("citations", Arr(ranked.citations.iter().map(|id| s(id)).collect())),
        ("corpus", Num(ranked.corpus_len.to_string())),
        ("embedder", s(ranked.embedder)),
        ("ranker", s("field-weighted")),
    ])
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    match text(args, "action").as_str() {
        "index" => {
            let rows = get(args, "records").array().map_err(|_| "Findings retrieval records must be an array".to_string())?;
            let mut records = Vec::new();
            for row in rows {
                records.push(record_from(row)?);
            }
            let mut corpus = model::Corpus::default();
            let count = corpus.replace(records)?;
            let document = store(&corpus);
            if document.string().len() > LIMIT_BYTES {
                return Err(format!("The findings index would pass its {LIMIT_BYTES} byte allowance; the stored records are unchanged"));
            }
            put(st, KEY, document);
            Ok(obj(vec![("indexed", Num(count.to_string())), ("embedder", s("unavailable"))]).string())
        }
        "query" => {
            let corpus = load(st)?;
            let limit = if get(args, "limit") == &Null { model::DEFAULT_HITS } else { number(args, "limit") };
            let ranked = corpus.query(&text(args, "query"), limit, None)?;
            Ok(ranked_json(&ranked).string())
        }
        _ => Err("Choose index or query for findings retrieval".into()),
    }
}

#[cfg(test)]
mod wiring_tests {
    use super::*;

    #[test]
    fn yolo_stands_down() {
        let pending = obj(vec![(
            "tool",
            s(TOOL),
        ), (
            "args",
            obj(vec![
                ("action", s("index")),
                ("records", Arr(vec![obj(vec![("id", s("note-parser")), ("summary", s("Length parser accepts two forms"))])])),
            ]),
        )]);
        assert!(!read_only(get(&pending, "args")));
        assert!(!model::creates_pending());
        let yolo = obj(vec![("permission_mode", s("yolo"))]);
        assert!(!harness_rules::review_required(&yolo, &pending));
        assert!(permissions::stands_down(&yolo, &pending));
        let review = obj(vec![("permission_mode", s("review"))]);
        assert!(!permissions::stands_down(&review, &pending));
    }
}
