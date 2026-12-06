//! The provider configuration as one versioned, sealed document, and the
//! additive import that never drops a profile the target build already has.
//!
//! The document carries the profiles array with every field each record
//! holds - the key, the custom auth header and prefix, the OAuth fields, the
//! hosted identity and binding, the agent role, the stream count and the
//! generation fields - together with the on-device availability the writing
//! build reported. The document is sealed with the state key, so a file on
//! disk never holds a credential in the clear and no report ever names one.

use super::*;

/// The document this build writes and reads.
const FORMAT: &str = "rllm.provider-config";

/// The document version this build reads. A newer document belongs to a newer
/// build and is reported, never guessed.
const VERSION: usize = 1;

/// What an import changed (R22: a date, never a V-label).
const IMPORT_RECORD: &str = "connections_imported_2026_12_06";

/// A checked document that waits for an idle moment before it is merged.
const PENDING: &str = "connection_import_pending_2026_12_06";

/// The mark on a preserved profile this build cannot run.
const UNAVAILABLE: &str = "connection_unavailable";

/// The label of a record for a report: the connection name, or its model.
/// A label never carries the key.
fn label(record: &Json) -> String {
    let name = text(record, "name");
    if !name.trim().is_empty() {
        return name.trim().to_string();
    }
    let model = text(record, "model");
    if !model.trim().is_empty() {
        return model.trim().to_string();
    }
    "(unnamed connection)".to_string()
}

/// The document for the connections this build holds.
pub(crate) fn document(st: &Json) -> Json {
    let profiles: Vec<Json> = array(st, "profiles")
        .iter()
        .map(crate::provider::export_record)
        .collect();
    obj(vec![
        ("format", s(FORMAT)),
        ("version", Num(VERSION.to_string())),
        ("availability", availability(st)),
        ("profiles", Arr(profiles)),
    ])
}

/// The on-device availability the writing build reported. The reading build
/// treats these as facts about the source, never as facts about itself.
fn availability(st: &Json) -> Json {
    let availability = crate::ondevice_capability::availability(crate::ondevice_capability::AICORE);
    let status = if availability == crate::ondevice_capability::Availability::Unchecked { String::new() } else { availability.as_str().to_string() };
    let reported = if cfg!(target_os = "android") {
        if status.trim().is_empty() {
            "NOT CHECKED".to_string()
        } else {
            status.trim().to_string()
        }
    } else {
        "UNSUPPORTED".to_string()
    };
    Arr(vec![obj(vec![
        ("protocol", s("aicore")),
        ("status", s(&reported)),
        ("detail", s(text(st, "aicore_detail").trim())),
    ])])
}

/// The sealed document: the profiles and the availability facts inside the
/// state key's seal, carried by a wrapper that names the format and the
/// version without holding anything secret.
pub(crate) fn seal(document: &Json, key: &[u8; 32]) -> Result<Json> {
    let sealed = crate::state_crypto::seal(document.string().as_bytes(), key)?;
    Ok(obj(vec![
        ("format", s(FORMAT)),
        ("version", Num(VERSION.to_string())),
        ("sealed", s(&crate::network::b64(&sealed))),
    ]))
}

/// The document inside a file. The wrapper is checked, the sealed payload is
/// opened with the state key, and a file sealed with another key is reported
/// and never written over the saved state.
pub(crate) fn open(bytes: &[u8], key: &[u8; 32]) -> Result<Json> {
    let wrapper_text =
        String::from_utf8(bytes.to_vec()).map_err(|_| "The connection file is not readable text".to_string())?;
    let wrapper =
        parse(&wrapper_text).map_err(|_| "The connection file is not a readable document".to_string())?;
    if text(&wrapper, "format") != FORMAT {
        return Err("This file is not a connection configuration document".into());
    }
    if number(&wrapper, "version") > VERSION {
        return Err("This connection document was written by a newer build; it was not imported".into());
    }
    let sealed = crate::network::unbase64(&text(&wrapper, "sealed"))
        .map_err(|_| "The connection document is damaged".to_string())?;
    let plain = crate::state_crypto::open(&sealed, key).map_err(|_| {
        "This connection document was sealed with a different key; it was not imported".to_string()
    })?;
    let inner = String::from_utf8(plain).map_err(|_| "The connection document is damaged".to_string())?;
    let document = parse(&inner).map_err(|_| "The connection document is damaged".to_string())?;
    if text(&document, "format") != FORMAT {
        return Err("The sealed document is not a connection configuration".into());
    }
    if number(&document, "version") > VERSION {
        return Err("This connection document was written by a newer build; it was not imported".into());
    }
    Ok(document)
}

/// A record this build cannot run: kept exactly as it arrived, with the
/// reason it cannot run here. It is never rewritten into another format and
/// never dropped.
fn marked(record: &Json, reason: &str) -> Json {
    let mut out = crate::provider::fill_defaults(record);
    put(&mut out, UNAVAILABLE, s(reason));
    out
}

/// One incoming record, checked field by field through the normalizer this
/// build uses for a live profile. A record this build cannot run is kept and
/// marked; a record that is not a profile at all is reported and left out.
/// The record that is kept is in the shape this build keeps a connection in,
/// so a connection that came from another build behaves like one made here.
fn checked(record: &Json) -> Result<Json> {
    if !matches!(record, Obj(_)) {
        return Err("The record is not a connection profile".into());
    }
    let protocol = text(record, "protocol");
    if protocol.trim().is_empty() {
        return Err("The record names no API format".into());
    }
    if !crate::provider::PROTOCOLS.contains(&protocol.as_str()) {
        return Ok(marked(
            record,
            &format!("This build has no API format named {protocol}"),
        ));
    }
    if protocol == "aicore" && !cfg!(target_os = "android") {
        return Ok(marked(record, crate::provider::AICORE_UNAVAILABLE));
    }
    Ok(crate::provider::fill_defaults(&crate::provider::normalized(record)?))
}

/// The records of a document, each checked, and the lines that say what was
/// refused.
fn validate(document: &Json) -> (Vec<Json>, Vec<String>) {
    let mut records = vec![];
    let mut refused = vec![];
    for record in array(document, "profiles") {
        match checked(&record) {
            Ok(kept) => records.push(kept),
            Err(reason) => refused.push(format!("refused {}: {reason}", label(&record))),
        }
    }
    (records, refused)
}

/// The import. The checked records wait in the state when a task holds it,
/// and the merge happens at the next idle moment. Nothing that is already in
/// the state is removed, renamed, reordered or rewritten: the merge only
/// appends what is missing.
pub(crate) fn import(st: &mut Json, document: &Json) -> Result<()> {
    let (records, refused) = validate(document);
    if records.is_empty() {
        return Err(if refused.is_empty() {
            "The connection document holds no connection profiles".into()
        } else {
            refused.join("; ")
        });
    }
    put(
        st,
        PENDING,
        obj(vec![
            ("records", Arr(records)),
            (
                "refused",
                Arr(refused.into_iter().map(|line| s(&line)).collect()),
            ),
            ("availability", get(document, "availability").clone()),
        ]),
    );
    apply_pending(st)?;
    if get(st, PENDING) != &Null {
        put(
            st,
            "notice",
            s("The connection document is checked; its connections are added when the current task finishes."),
        );
    }
    Ok(())
}

/// The merge, on an idle path. A state a task holds keeps the document until
/// the next idle moment, so a merge never runs in the middle of a turn.
pub(crate) fn apply_pending(st: &mut Json) -> Result<()> {
    if get(st, PENDING) == &Null {
        return Ok(());
    }
    let pending = get(st, PENDING).clone();
    if super::interaction::locked(st) {
        return Ok(());
    }
    let records = array(&pending, "records");
    let mut profiles = array(st, "profiles");
    let before = profiles.len();
    let lines = super::connection_migration::additive_merge(&mut profiles, &records);
    let added = profiles.len() - before;
    put(st, "profiles", Arr(profiles));
    let skipped = records.len() - added;
    let collisions = lines
        .iter()
        .filter(|line| line.starts_with(super::connection_migration::MERGE_COLLISION))
        .count();
    let duplicates = lines
        .iter()
        .filter(|line| line.starts_with(super::connection_migration::MERGE_DUPLICATE))
        .count();
    let refused = array(&pending, "refused");
    let unavailable = records
        .iter()
        .filter(|record| get(record, UNAVAILABLE) != &Null)
        .count();
    let mut report: Vec<String> = vec![];
    report.extend(lines.iter().cloned());
    report.extend(refused.iter().map(|line| line.text().unwrap_or("").to_string()));
    for row in array(&pending, "availability") {
        report.push(format!(
            "source availability: {} {}",
            text(&row, "protocol"),
            text(&row, "status")
        ));
    }
    for record in &records {
        let reason = text(record, UNAVAILABLE);
        if !reason.is_empty() {
            report.push(format!(
                "kept but unavailable on this build: {} ({reason})",
                label(record)
            ));
        }
    }
    let mut stored = array(st, IMPORT_RECORD);
    stored.extend(report.iter().map(|line| s(line)));
    put(st, IMPORT_RECORD, Arr(stored));
    put(st, PENDING, Null);
    if added > 0 {
        let revision = number(st, "connection_revision");
        put(st, "connection_revision", Num((revision + 1).to_string()));
    }
    put(
        st,
        "notice",
        s(&format!(
            "Connections added: {added}. Already present: {skipped}. Collisions reported: {collisions}. Duplicate records in the document: {duplicates}. Records refused: {}. Kept but unavailable on this build: {unavailable}.",
            refused.len()
        )),
    );
    Ok(())
}
