//! The learned access recipes: what a call discovered, kept so the next call
//! does not start from zero.
//!
//! A recipe is the durable answer to "how do I reach this target": the
//! endpoint, the transport, the protocol, the handshake steps, the identity
//! facts the service stated, the paths that answered, the probe evidence that
//! produced them, and the time they were recorded. The store is an
//! optimization. A missing store never blocks a plan; a recipe that no longer
//! answers is discarded and the sweep resumes; the store never short-circuits
//! a failure. Only a service with a known protocol is kept: a weak responder
//! is a campaign observation, not a recipe.

use crate::Json;
use crate::Json::*;
use crate::{obj, s};
use std::path::PathBuf;

use super::knowledge;
use super::plan::{PathFinding, Service};
use super::probe;

/// The ceilings the store keeps itself inside.
pub const MAX_RECORDS: usize = 128;
pub const MAX_EVIDENCE: usize = 16;
const BYTE_CAP: usize = 512 * 1024;
const MAX_IDENTITY: usize = 32;
const MAX_PATHS: usize = 16;
const MAX_HANDSHAKE: usize = 16;
/// How many stored recipes one target may hold before the weakest are set
/// aside: known protocols first, then the most recently recorded.
const MAX_TARGET_TRIES: usize = 8;
const DOCUMENT: &str = "learned.json";
/// The shape of the store document this build writes. The version names the
/// document; it never gates it: a document of another shape still reads back
/// the records it can use.
const SCHEMA_VERSION: &str = "1";

fn document_path() -> PathBuf {
    knowledge::document_path(DOCUMENT)
}

/// The path of the learned store, for the results that name it.
pub fn store_path() -> PathBuf {
    document_path()
}

/// Build the record for one characterized service. The record carries the
/// endpoint, the transport, the protocol, the handshake, the identity facts,
/// the paths, the probe evidence that produced them, and the time.
pub fn record_from_service(target: &str, service: &Service, evidence: &[String]) -> Json {
    let mut fields = vec![
        ("target", s(target)),
        ("endpoint", s(&service.endpoint())),
        ("host", s(&service.host)),
        ("port", Num(service.port.to_string())),
        ("transport", s(&service.transport)),
        ("protocol", s(&service.protocol)),
        ("secure", Bool(service.secure)),
        ("recorded_ms", Num(knowledge::now_ms().to_string())),
        ("reconfirmed", Num("0".to_owned())),
    ];
    let handshake: Vec<Json> = service.handshake().into_iter().take(MAX_HANDSHAKE).collect();
    fields.push(("handshake", Arr(handshake)));
    let identity: Vec<Json> = service
        .identity
        .iter()
        .take(MAX_IDENTITY)
        .map(|(key, value)| obj(vec![("field", s(key)), ("value", s(value))]))
        .collect();
    if !identity.is_empty() {
        fields.push(("identity", Arr(identity)));
    }
    let paths: Vec<Json> = service
        .paths
        .iter()
        .take(MAX_PATHS)
        .map(|path| {
            obj(vec![
                ("path", s(&path.path)),
                ("status", Num(path.status.to_string())),
                ("kind", s(path.kind)),
            ])
        })
        .collect();
    if !paths.is_empty() {
        fields.push(("paths", Arr(paths)));
    }
    if let Some(banner) = &service.banner {
        fields.push(("banner", s(banner)));
    }
    if let Some(server) = &service.server_banner {
        fields.push(("server", s(server)));
    }
    if let Some(version) = &service.tls_version {
        fields.push(("tls_version", s(version)));
    }
    if let Some(cipher) = &service.tls_cipher {
        fields.push(("tls_cipher", s(cipher)));
    }
    let evidence: Vec<Json> = evidence.iter().take(MAX_EVIDENCE).map(|item| s(item)).collect();
    if !evidence.is_empty() {
        fields.push(("evidence", Arr(evidence)));
    }
    obj(fields)
}

/// Every record the store holds, in store order.
pub fn load() -> Vec<Json> {
    let Some(document) = knowledge::read_document(&document_path(), BYTE_CAP) else {
        return Vec::new();
    };
    let Ok(Json::Arr(records)) = document.get("records") else {
        return Vec::new();
    };
    records.iter().take(MAX_RECORDS).cloned().collect()
}

/// Keep one record. The store is keyed by endpoint: a record for an endpoint
/// already kept is replaced, so relearning a recipe refreshes it instead of
/// duplicating it. The strongest recipes survive the ceiling. Returns the
/// store state for the caller's ledger; a failure is reported, never raised
/// into the plan.
pub fn remember(record: &Json) -> String {
    let Some(endpoint) = record
        .get("endpoint")
        .ok()
        .and_then(|item| item.text().ok())
        .map(|value| value.to_owned())
    else {
        return "the record carries no endpoint; it was not kept".to_owned();
    };
    let mut records = load();
    // The store keeps every field a record carries. A record for an endpoint
    // already kept is merged into, not replaced: a field this build does not
    // know yet survives the write instead of being dropped on the floor.
    let kept = records
        .iter()
        .position(|item| item.get("endpoint").ok().and_then(|value| value.text().ok()) == Some(endpoint.as_str()));
    let mut merged = match kept {
        Some(index) => records[index].clone(),
        None => record.clone(),
    };
    if let (Json::Obj(base), Json::Obj(source)) = (&mut merged, record) {
        for (key, value) in source.iter_insertion_order() {
            base.insert(key.clone(), value.clone());
        }
    }
    records.retain(|item| item.get("endpoint").ok().and_then(|value| value.text().ok()) != Some(endpoint.as_str()));
    records.push(merged);
    records.sort_by(|left, right| recipe_key(right).cmp(&recipe_key(left)));
    records.truncate(MAX_RECORDS);
    let document = obj(vec![
        ("schema_version", s(SCHEMA_VERSION)),
        ("records", Arr(records)),
        ("updated_ms", Num(knowledge::now_ms().to_string())),
    ]);
    match knowledge::write_document(&document_path(), &document, BYTE_CAP) {
        Ok(size) => format!("written ({size} bytes)"),
        Err(reason) => reason,
    }
}

/// Drop the record for one endpoint. Returns true when a record was dropped
/// and the store write succeeded.
pub fn forget(endpoint: &str) -> bool {
    let mut records = load();
    let before = records.len();
    records.retain(|item| item.get("endpoint").ok().and_then(|value| value.text().ok()) != Some(endpoint));
    if records.len() == before {
        return false;
    }
    let document = obj(vec![
        ("schema_version", s(SCHEMA_VERSION)),
        ("records", Arr(records)),
        ("updated_ms", Num(knowledge::now_ms().to_string())),
    ]);
    knowledge::write_document(&document_path(), &document, BYTE_CAP).is_ok()
}

/// The stored recipes for one target: known protocols first, then the most
/// recently recorded, up to the per-target ceiling.
pub fn for_target(target: &str) -> Vec<Json> {
    let mut records: Vec<Json> = load()
        .into_iter()
        .filter(|record| record.get("target").ok().and_then(|item| item.text().ok()) == Some(target))
        .collect();
    records.sort_by(|left, right| recipe_key(right).cmp(&recipe_key(left)));
    records.truncate(MAX_TARGET_TRIES);
    records
}

/// The ordering key of one record: a known protocol outranks an unknown one,
/// and a newer record outranks an older one of the same strength.
fn recipe_key(record: &Json) -> (u32, u64) {
    let strong = match record.get("protocol").ok().and_then(|item| item.text().ok()) {
        Some(protocol) if protocol != "unknown" => 1,
        _ => 0,
    };
    let recorded = record
        .get("recorded_ms")
        .ok()
        .and_then(|item| match item {
            Num(raw) | Str(raw) => raw.parse::<u64>().ok(),
            _ => None,
        })
        .unwrap_or(0);
    (strong, recorded)
}

/// Rebuild a service from a stored record. A record with no host or no port
/// is not a recipe and reads as None.
pub fn service_from_record(record: &Json) -> Option<Service> {
    let host = record.get("host").ok().and_then(|item| item.text().ok())?.to_owned();
    let port = match record.get("port").ok()? {
        Num(raw) | Str(raw) => raw.parse::<u16>().ok()?,
        _ => return None,
    };
    let text_of = |key: &str| {
        record
            .get(key)
            .ok()
            .and_then(|item| item.text().ok())
            .map(|value| value.to_owned())
    };
    let bool_of = |key: &str| {
        record
            .get(key)
            .ok()
            .and_then(|item| match item {
                Bool(flag) => Some(*flag),
                _ => None,
            })
            .unwrap_or(false)
    };
    let mut paths = Vec::new();
    if let Ok(Json::Arr(items)) = record.get("paths") {
        for item in items.iter().take(MAX_PATHS) {
            let path = item.get("path").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned();
            if path.is_empty() {
                continue;
            }
            let status = item
                .get("status")
                .ok()
                .and_then(|value| match value {
                    Num(raw) | Str(raw) => raw.parse::<u16>().ok(),
                    _ => None,
                })
                .unwrap_or(0);
            let recorded_kind = item.get("kind").ok().and_then(|value| value.text().ok()).unwrap_or("present");
            // The recorded kind is promoted back to the fixed vocabulary the
            // plan uses; an unknown kind reads as a path the service answered.
            let kind: &'static str = match recorded_kind {
                "redirect" => "redirect",
                "protected" => "protected",
                "method-not-allowed" => "method-not-allowed",
                "absent" => "absent",
                _ => "present",
            };
            paths.push(PathFinding { path, status, kind, title: None });
        }
    }
    let mut identity = Vec::new();
    if let Ok(Json::Arr(items)) = record.get("identity") {
        for item in items.iter().take(MAX_IDENTITY) {
            let field = item.get("field").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned();
            let value = item.get("value").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned();
            if !field.is_empty() {
                identity.push((field, value));
            }
        }
    }
    Some(Service {
        host,
        port,
        transport: text_of("transport").unwrap_or_else(|| "tcp".to_owned()),
        protocol: text_of("protocol").unwrap_or_else(|| "unknown".to_owned()),
        secure: bool_of("secure"),
        banner: text_of("banner"),
        server_banner: text_of("server"),
        tls_version: text_of("tls_version"),
        tls_cipher: text_of("tls_cipher"),
        paths,
        identity,
        requirements: Vec::new(),
        notes: Vec::new(),
        handshake_steps: Vec::new(),
        evidence: None,
        evaluation: None,
    })
}

/// Check whether a stored recipe still answers. Returns the evidence that it
/// does, or the reason it no longer does. The check repeats the protocol the
/// characterization used: the connection first, then the protocol's own
/// greeting or request.
pub fn recheck(service: &Service, sweep_timeout_ms: u64, probe_timeout_ms: u64) -> std::result::Result<Vec<String>, String> {
    let mut evidence = Vec::new();
    match probe::connect(&service.host, service.port, sweep_timeout_ms) {
        probe::Connect::Open => evidence.push(format!("port {} accepted a connection", service.port)),
        other => return Err(format!("port {} no longer answers: {}", service.port, other.detail())),
    }
    match service.protocol.as_str() {
        "http" | "https" => {
            let path = service.paths.first().map(|item| item.path.clone()).unwrap_or_else(|| "/".to_owned());
            let reply = probe::http_exchange(&service.host, service.port, &path, service.secure, probe_timeout_ms)
                .map_err(|reason| format!("the stored recipe for port {} no longer answers: {reason}", service.port))?;
            evidence.push(format!("{} on {} answered {} {}", path, service.endpoint(), reply.status, reply.reason));
        }
        "ssh" => {
            let banner = probe::banner(&service.host, service.port, probe_timeout_ms)
                .ok_or_else(|| format!("the stored recipe for port {} no longer answers: no banner", service.port))?;
            let trimmed = String::from_utf8_lossy(&banner).trim_end_matches(['\r', '\n']).to_owned();
            if !trimmed.starts_with("SSH-") {
                return Err(format!("the stored recipe for port {} no longer answers: the banner is not ssh", service.port));
            }
            evidence.push(format!("the service greets with {trimmed}"));
        }
        "rtsp" => {
            let reply = probe::rtsp_exchange(&service.host, service.port, probe_timeout_ms)
                .ok_or_else(|| format!("the stored recipe for port {} no longer answers: no rtsp answer", service.port))?;
            evidence.push(format!("rtsp {} {}", reply.status, reply.reason));
        }
        "tls" => {
            let tls = probe::tls_probe(&service.host, service.port, probe_timeout_ms);
            if !tls.present {
                return Err(format!("the stored recipe for port {} no longer answers: no tls answer", service.port));
            }
            evidence.push(tls.detail);
        }
        "websocket" => {
            let banner = probe::banner(&service.host, service.port, probe_timeout_ms)
                .ok_or_else(|| format!("the stored recipe for port {} no longer answers: no banner", service.port))?;
            if !String::from_utf8_lossy(&banner).to_ascii_lowercase().contains("websocket") {
                return Err(format!("the stored recipe for port {} no longer answers: the banner no longer names websocket", service.port));
            }
            evidence.push("the service still answers with a websocket upgrade".to_owned());
        }
        _ => {
            // A recipe without a known protocol is kept only as a hint: the
            // banner is read and matched against what was recorded.
            let banner = probe::banner(&service.host, service.port, probe_timeout_ms);
            match (&banner, &service.banner) {
                (Some(fresh), Some(recorded)) => {
                    let fresh_text = String::from_utf8_lossy(fresh);
                    let fresh_trimmed = fresh_text.trim_end_matches(['\r', '\n']);
                    if !fresh_trimmed.is_empty() && fresh_trimmed == recorded.as_str() {
                        evidence.push("the service sends the banner it did when the recipe was recorded".to_owned());
                    } else {
                        return Err(format!("the stored recipe for port {} no longer answers: the banner changed", service.port));
                    }
                }
                (None, _) => return Err(format!("the stored recipe for port {} no longer answers: no banner", service.port)),
                (_, None) => return Err(format!("the stored recipe for port {} carries no banner to match", service.port)),
            }
        }
    }
    Ok(evidence)
}

/// Refresh one stored record after its recipe reconfirmed: the
/// reconfirmation count and time move forward.
pub fn refresh(endpoint: &str) {
    let mut records = load();
    let mut changed = false;
    for record in records.iter_mut() {
        if record.get("endpoint").ok().and_then(|item| item.text().ok()) == Some(endpoint) {
            let count = record
                .get("reconfirmed")
                .ok()
                .and_then(|item| match item {
                    Num(raw) | Str(raw) => raw.parse::<u64>().ok(),
                    _ => None,
                })
                .unwrap_or(0);
            if let Json::Obj(fields) = record {
                fields.insert("reconfirmed".to_owned(), Num((count + 1).to_string()));
                fields.insert("reconfirmed_ms".to_owned(), Num(knowledge::now_ms().to_string()));
            }
            changed = true;
            break;
        }
    }
    if !changed {
        return;
    }
    let document = obj(vec![
        ("schema_version", s(SCHEMA_VERSION)),
        ("records", Arr(records)),
        ("updated_ms", Num(knowledge::now_ms().to_string())),
    ]);
    let _ = knowledge::write_document(&document_path(), &document, BYTE_CAP);
}

/// The list_learned_access handler: the kept recipes, optionally narrowed to
/// one target, with the store path and the statement of how the store is
/// used. The store is an optimization: its absence reads as empty.
pub fn list(args: &Json) -> crate::Result<Json> {
    let target = super::text(args, "target").trim();
    let limit = super::number_arg(args, "limit", 32).clamp(1, 128) as usize;
    let mut records = load();
    if !target.is_empty() {
        records.retain(|record| record.get("target").ok().and_then(|item| item.text().ok()) == Some(target));
    }
    let matching = records.len();
    let shown: Vec<Json> = records.into_iter().take(limit).collect();
    let shown_count = shown.len();
    let store = document_path().display().to_string();
    let mut fields = vec![
        ("store", s(&store)),
        ("records", Arr(shown)),
        ("shown", Num(shown_count.to_string())),
        ("matching", Num(matching.to_string())),
    ];
    if !target.is_empty() {
        fields.push(("target", s(target)));
    }
    fields.push((
        "statement",
        s("the learned store is an optimization: a missing store reads as empty, a stored recipe that still answers is tried before any sweep, and a recipe that no longer answers is discarded so the sweep resumes"),
    ));
    Ok(obj(fields))
}