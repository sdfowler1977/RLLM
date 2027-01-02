//! Prior art for a device class, cited from the product's own notes store.
//!
//! The study surface already records what was learned from three independent
//! sources about a device class, each with the place it was read, the moment
//! it was read, the digest of the bytes and the licence class the artifact
//! declared. What was missing is the device-mapping side of it: a record the
//! device map can cite, named by the device's class, and a plan whose notes
//! reference carries the citations so the agent can say where a step came
//! from.
//!
//! This module is that front door and nothing else. It writes and reads the
//! study record the notes store already owns (one row per device class), it
//! refuses to call a record citable unless the store's own citable test says
//! so, and it copies the sources into the device map's prior-art list so the
//! map states its own provenance. No source is fetched here: the caller reads
//! it and records what it read, and the digest is the caller's.

use crate::device_map::{self, PriorArtEntry};
use crate::study::notes::{NotesStore, StudyRecord, StudySource, MAX_SOURCES, MAX_SUMMARY_BYTES};
use crate::study::provenance::{license_class_of, utc_timestamp, LicenseClass, SourceKind, SourceRef};
use crate::{obj, s, Json};
use crate::Json::*;
use std::path::PathBuf;

/// The tools this lane publishes.
pub const TOOLS: &[&str] = &["record_prior_art", "read_prior_art"];

/// The store the prior art lives in: the product's own notes store.
pub fn notes_store_root() -> PathBuf {
    NotesStore::default_root()
}

/// The row name of a device class or a device. A row name is a plain slug:
/// letters, digits, '-', '_' and '.'. Anything else becomes '-'.
pub fn class_id(text: &str) -> String {
    let mut out = String::new();
    for character in text.trim().chars() {
        if character.is_ascii_alphanumeric() || character == '-' || character == '_' || character == '.' {
            out.push(character.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 48 {
            break;
        }
    }
    while out.ends_with('-') || out.ends_with('.') {
        out.pop();
    }
    if out.is_empty() {
        "device".to_owned()
    } else {
        out
    }
}

/// One source as a caller names it, before it becomes a store row.
struct SourceInput {
    title: String,
    link: String,
    fetched_at: String,
    digest: String,
    bytes: u64,
    license: LicenseClass,
    kind: SourceKind,
    summary: String,
    adopted: Vec<String>,
    rejected: Vec<String>,
}

fn text_argument(args: &Json, key: &str) -> Option<String> {
    match args.get(key) {
        Ok(value) => match value.text() {
            Ok(text) => {
                let trimmed = text.trim().to_owned();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            }
            Err(_) => None,
        },
        Err(_) => None,
    }
}

fn flag_argument(args: &Json, key: &str) -> Option<bool> {
    match args.get(key) {
        Ok(Bool(value)) => Some(*value),
        Ok(Str(raw)) => match raw.trim() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn texts_of(value: &Json, key: &str) -> Vec<String> {
    match value.get(key) {
        Ok(Arr(items)) => items
            .iter()
            .filter_map(|item| item.text().ok().map(|text| text.trim().to_owned()))
            .filter(|text| !text.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn number_of(value: &Json, key: &str) -> Option<u64> {
    match value.get(key) {
        Ok(Num(raw)) | Ok(Str(raw)) => raw.parse::<u64>().ok(),
        _ => None,
    }
}

/// The licence class a caller recorded: the store's class label, or an SPDX
/// identifier the store knows. An identifier the store does not know stays
/// unknown; nothing is inferred.
fn license_of(raw: &str) -> LicenseClass {
    let class = LicenseClass::parse(raw);
    if class != LicenseClass::Unknown {
        return class;
    }
    license_class_of(Some(raw))
}

fn source_input(value: &Json, index: usize) -> Result<SourceInput, String> {
    let title = text_argument(value, "title").ok_or_else(|| format!("source {} needs a title", index + 1))?;
    let link = text_argument(value, "link").ok_or_else(|| format!("source {} needs a link", index + 1))?;
    let fetched_at =
        text_argument(value, "fetched_at").ok_or_else(|| format!("source {} needs the time it was read (fetched_at)", index + 1))?;
    let digest =
        text_argument(value, "digest").ok_or_else(|| format!("source {} needs the digest of the bytes it served", index + 1))?;
    let license_raw =
        text_argument(value, "license").ok_or_else(|| format!("source {} needs the licence class it declares", index + 1))?;
    let kind_raw = text_argument(value, "kind").unwrap_or_else(|| "documentation".to_owned());
    let summary = text_argument(value, "summary").unwrap_or_default();
    if summary.len() > MAX_SUMMARY_BYTES {
        return Err(format!(
            "the summary of source {} is {} bytes; the bound is {MAX_SUMMARY_BYTES}",
            index + 1,
            summary.len()
        ));
    }
    Ok(SourceInput {
        title,
        link,
        fetched_at,
        digest,
        bytes: number_of(value, "bytes").unwrap_or(0),
        license: license_of(&license_raw),
        kind: SourceKind::parse(&kind_raw),
        summary,
        adopted: texts_of(value, "adopted"),
        rejected: texts_of(value, "rejected"),
    })
}

fn source_from_input(input: SourceInput) -> StudySource {
    StudySource {
        source: SourceRef {
            title: input.title,
            link: input.link,
            fetched_at: input.fetched_at,
            digest: input.digest,
            bytes: input.bytes,
            license_class: input.license,
            kind: input.kind,
        },
        summary: input.summary,
        adopted: input.adopted,
        rejected: input.rejected,
    }
}

/// What one source is missing to be citable, in words. Empty when it is.
fn source_gap(source: &StudySource) -> Vec<String> {
    let mut gaps = Vec::new();
    let reference = &source.source;
    if reference.title.trim().is_empty() {
        gaps.push("a title".to_owned());
    }
    if reference.link.trim().is_empty() {
        gaps.push("a link".to_owned());
    }
    if reference.fetched_at.trim().is_empty() {
        gaps.push("the time it was read".to_owned());
    }
    if reference.digest.len() != 71 || !reference.digest.starts_with("sha256:") || !reference.digest[7..].chars().all(|item| item.is_ascii_hexdigit()) {
        gaps.push("a digest of the form sha256:<64 hex>".to_owned());
    }
    gaps
}

fn record_gaps(record: &StudyRecord) -> Vec<String> {
    let mut gaps: Vec<String> = Vec::new();
    if record.sources.len() < 3 {
        gaps.push(format!(
            "three independent sources are needed and {} are recorded",
            record.sources.len()
        ));
    }
    for (index, source) in record.sources.iter().enumerate() {
        let missing = source_gap(source);
        if !missing.is_empty() {
            gaps.push(format!("source {} is missing {}", index + 1, missing.join(", ")));
        }
    }
    if !record.license_recorded {
        gaps.push("the licence class of every source has to be recorded".to_owned());
    }
    gaps
}

/// The prior art a device class has on record.
pub fn record_for(class: &str) -> Result<Option<StudyRecord>, String> {
    NotesStore::open().read(&class_id(class))
}

/// The class id a device's prior art is filed under: the device's kind when
/// the map records one, else the device's own name.
fn class_of_device(device: &str) -> String {
    match device_map::load(device) {
        Ok(Some(map)) if !map.kind.is_empty() => class_id(&map.kind),
        _ => class_id(device),
    }
}

/// The notes reference the plan carries for one device: what prior art is on
/// record for its class, whether it is citable, and the sources the map
/// itself cites.
pub fn snapshot(device: &str) -> Json {
    let class = class_of_device(device);
    let stored = NotesStore::open().read(&class).ok().flatten();
    let cited_on_map: Vec<Json> = match device_map::load(device) {
        Ok(Some(map)) => map
            .prior_art
            .iter()
            .map(|entry| {
                obj(vec![
                    ("title", s(&entry.title)),
                    ("link", s(&entry.link)),
                    ("summary", s(&entry.summary)),
                    ("kind", s(&entry.kind)),
                ])
            })
            .collect(),
        _ => Vec::new(),
    };
    let mut fields = vec![
        ("store", s(&notes_store_root().display().to_string())),
        ("class", s(&class)),
        ("cited_on_map", Arr(cited_on_map)),
    ];
    match &stored {
        Some(record) => {
            fields.push(("record_found", Bool(true)));
            fields.push(("citable", Bool(record.is_citable())));
            fields.push(("source_count", Num(record.sources.len().to_string())));
            fields.push((
                "citations",
                Arr(record.citations().iter().map(|line| s(line)).collect()),
            ));
            fields.push((
                "sources",
                Arr(record
                    .sources
                    .iter()
                    .map(|source| {
                        obj(vec![
                            ("title", s(&source.source.title)),
                            ("link", s(&source.source.link)),
                            ("fetched_at", s(&source.source.fetched_at)),
                            ("digest", s(&source.source.digest)),
                            ("license_class", s(source.source.license_class.label())),
                            ("kind", s(source.source.kind.label())),
                            ("summary", s(&source.summary)),
                        ])
                    })
                    .collect()),
            ));
            fields.push(("updated_at", s(&record.updated_at)));
        }
        None => {
            fields.push(("record_found", Bool(false)));
            fields.push(("citable", Bool(false)));
            fields.push(("source_count", Num("0".into())));
            fields.push((
                "statement",
                s("no prior-art record is on file for this class yet; record one with record_prior_art and three citable sources"),
            ));
        }
    }
    obj(fields)
}

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "record_prior_art" => record_prior_art(args),
        "read_prior_art" => read_prior_art(args),
        other => Err(format!("{other} is not provided by the prior-art lane")),
    }
}

fn record_prior_art(args: &Json) -> Result<Json, String> {
    let class_raw = text_argument(args, "class")
        .ok_or_else(|| "class is required: name the device class this prior art is for".to_owned())?;
    let class = class_id(&class_raw);
    let class_name = text_argument(args, "class_name").unwrap_or_else(|| class_raw.clone());
    let sources_argument = match args.get("sources") {
        Ok(Arr(items)) => items.clone(),
        Ok(_) => return Err("sources must be an array of sources".to_owned()),
        Err(_) => return Err("sources is required: three independent sources are the point of a prior-art record".to_owned()),
    };
    let mut inputs: Vec<SourceInput> = Vec::new();
    for (index, value) in sources_argument.iter().enumerate() {
        inputs.push(source_input(value, index)?);
    }
    let replace = flag_argument(args, "replace").unwrap_or(false);
    let allow_uncitable = flag_argument(args, "allow_uncitable").unwrap_or(false);

    let store = NotesStore::open();
    let existing = store.read(&class)?;
    let now = utc_timestamp();
    let mut record = match (&existing, replace) {
        (Some(existing), false) => existing.clone(),
        _ => StudyRecord {
            id: class.clone(),
            class_name: class_name.clone(),
            sources: Vec::new(),
            license_recorded: true,
            created_at: now.clone(),
            updated_at: now.clone(),
        },
    };
    if record.id != class {
        record.id = class.clone();
    }
    if record.class_name.trim().is_empty() {
        record.class_name = class_name.clone();
    }
    for input in inputs {
        let source = source_from_input(input);
        // A source already on file is updated in place rather than added a
        // second time, so re-recording a corrected digest corrects the row.
        match record.sources.iter_mut().find(|item| {
            !source.source.link.is_empty() && item.source.link == source.source.link
        }) {
            Some(existing) => *existing = source,
            None => record.sources.push(source),
        }
    }
    if record.sources.len() > MAX_SOURCES {
        return Err(format!(
            "the record would hold {} sources; the bound is {MAX_SOURCES}",
            record.sources.len()
        ));
    }
    // The licence class is recorded when every source carries one. What the
    // store's own citable test says of that is the authority: this module
    // repeats it and never decides for it.
    record.license_recorded = record
        .sources
        .iter()
        .all(|source| source.source.license_class != LicenseClass::Unknown);
    let gaps = record_gaps(&record);
    if !gaps.is_empty() && !allow_uncitable {
        return Err(format!(
            "the record is not citable and was not written: {}. Pass allow_uncitable true to keep it as a draft the plan will not cite",
            gaps.join("; ")
        ));
    }
    record.updated_at = now.clone();
    store.write(&record)?;

    let mut fields = vec![
        ("tool", s("record_prior_art")),
        ("class", s(&class)),
        ("class_name", s(&record.class_name)),
        ("store", s(&notes_store_root().display().to_string())),
        ("path", s(&notes_store_root().join(format!("notes-{class}.json")).display().to_string())),
        ("source_count", Num(record.sources.len().to_string())),
        ("citable", Bool(record.is_citable())),
        ("citations", Arr(record.citations().iter().map(|line| s(line)).collect())),
        (
            "sources",
            Arr(record
                .sources
                .iter()
                .map(|source| {
                    obj(vec![
                        ("title", s(&source.source.title)),
                        ("link", s(&source.source.link)),
                        ("fetched_at", s(&source.source.fetched_at)),
                        ("digest", s(&source.source.digest)),
                        ("license_class", s(source.source.license_class.label())),
                        ("kind", s(&source.source.kind.label())),
                    ])
                })
                .collect()),
        ),
        ("updated_at", s(&record.updated_at)),
    ];
    if !gaps.is_empty() {
        fields.push(("not_citable_because", Arr(gaps.iter().map(|gap| s(gap)).collect())));
    }

    // A device named by the caller gets the record's sources cited on its map.
    if let Some(device) = text_argument(args, "device") {
        device_map::check_device_id(&device)?;
        let sources = record.sources.clone();
        let citable = record.is_citable();
        let updated = device_map::update(&device, |map| {
            for source in &sources {
                let entry = PriorArtEntry {
                    title: source.source.title.clone(),
                    link: source.source.link.clone(),
                    summary: source.summary.clone(),
                    kind: source.source.kind.label().to_owned(),
                };
                match map.prior_art.iter_mut().find(|item| !entry.link.is_empty() && item.link == entry.link) {
                    Some(existing) => *existing = entry,
                    None => map.prior_art.push(entry),
                }
            }
            map.evidence.push(device_map::EvidenceItem {
                source: format!("prior_art:{class}"),
                detail: format!(
                    "{} sources recorded for the class {class}, citable: {citable}",
                    sources.len()
                ),
            });
        })?;
        fields.push(("device", s(&updated.device)));
        fields.push(("device_prior_art", Num(updated.prior_art.len().to_string())));
        fields.push(("map_path", s(&device_map::map_path(&device)?.display().to_string())));
    }
    Ok(obj(fields))
}

fn read_prior_art(args: &Json) -> Result<Json, String> {
    let class = match text_argument(args, "class") {
        Some(class) => class_id(&class),
        None => match text_argument(args, "device") {
            Some(device) => class_of_device(&device),
            None => return Err("class or device is required: name the device class to read".to_owned()),
        },
    };
    let store = NotesStore::open();
    let mut fields = vec![
        ("tool", s("read_prior_art")),
        ("class", s(&class)),
        ("store", s(&notes_store_root().display().to_string())),
    ];
    if let Some(device) = text_argument(args, "device") {
        fields.push(("device", s(&device)));
        let cited = match device_map::load(&device) {
            Ok(Some(map)) => map
                .prior_art
                .iter()
                .map(|entry| {
                    obj(vec![
                        ("title", s(&entry.title)),
                        ("link", s(&entry.link)),
                        ("summary", s(&entry.summary)),
                        ("kind", s(&entry.kind)),
                    ])
                })
                .collect(),
            _ => Vec::new(),
        };
        fields.push(("cited_on_map", Arr(cited)));
    }
    match store.read(&class)? {
        Some(record) => {
            fields.push(("found", Bool(true)));
            fields.push(("class_name", s(&record.class_name)));
            fields.push(("citable", Bool(record.is_citable())));
            fields.push(("source_count", Num(record.sources.len().to_string())));
            fields.push(("citations", Arr(record.citations().iter().map(|line| s(line)).collect())));
            fields.push((
                "sources",
                Arr(record
                    .sources
                    .iter()
                    .map(|source| {
                        let mut row = vec![
                            ("title", s(&source.source.title)),
                            ("link", s(&source.source.link)),
                            ("fetched_at", s(&source.source.fetched_at)),
                            ("digest", s(&source.source.digest)),
                            ("bytes", Num(source.source.bytes.to_string())),
                            ("license_class", s(source.source.license_class.label())),
                            ("kind", s(&source.source.kind.label())),
                            ("summary", s(&source.summary)),
                        ];
                        row.push((
                            "adopted",
                            Arr(source.adopted.iter().map(|item| s(item)).collect()),
                        ));
                        row.push((
                            "rejected",
                            Arr(source.rejected.iter().map(|item| s(item)).collect()),
                        ));
                        let gaps = source_gap(source);
                        if !gaps.is_empty() {
                            row.push((
                                "not_citable_because",
                                Arr(gaps.iter().map(|gap| s(gap)).collect()),
                            ));
                        }
                        obj(row)
                    })
                    .collect()),
            ));
            fields.push(("created_at", s(&record.created_at)));
            fields.push(("updated_at", s(&record.updated_at)));
            let gaps = record_gaps(&record);
            if !gaps.is_empty() {
                fields.push((
                    "not_citable_because",
                    Arr(gaps.iter().map(|gap| s(gap)).collect()),
                ));
            }
        }
        None => {
            fields.push(("found", Bool(false)));
            fields.push((
                "statement",
                s("no prior-art record is on file for this class; record one with record_prior_art"),
            ));
        }
    }
    Ok(obj(fields))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::MutexGuard;

    struct FixtureRoot {
        _gate: MutexGuard<'static, ()>,
        path: PathBuf,
    }

    impl FixtureRoot {
        fn new(name: &str) -> FixtureRoot {
            let gate = crate::perf::REA_DATA_DIR_TEST_LOCK
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let path = crate::root_hygiene::test_fixture_root(&format!("iotmap-priorart-{name}"));
            let _ = std::fs::remove_dir_all(&path);
            std::env::set_var("REA_DATA_DIR", &path);
            FixtureRoot { _gate: gate, path }
        }
    }

    impl Drop for FixtureRoot {
        fn drop(&mut self) {
            std::env::remove_var("REA_DATA_DIR");
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn digest_of(text: &str) -> String {
        format!("sha256:{}", crate::plist::sha256(text.as_bytes()))
    }

    fn source(title: &str, link: &str, license: &str) -> Json {
        obj(vec![
            ("title", s(title)),
            ("link", s(link)),
            ("fetched_at", s("2026-12-23T00:00:00Z")),
            ("digest", s(&digest_of(&format!("{title}|{link}")))),
            ("bytes", Num("1024".into())),
            ("license", s(license)),
            ("kind", s("documentation")),
            ("summary", s("one paragraph about how the device was driven")),
        ])
    }

    fn three_sources() -> Json {
        Arr(vec![
            source("first write-up", "https://one.invalid/device", "MIT"),
            source("second write-up", "https://two.invalid/device", "permissive"),
            source("third write-up", "https://three.invalid/device", "Apache-2.0"),
        ])
    }

    #[test]
    fn three_citable_sources_are_recorded_and_the_store_reads_them_back() {
        let _root = FixtureRoot::new("record");
        let answer = record_prior_art(&obj(vec![
            ("class", s("fixture-tv")),
            ("class_name", s("fixture television")),
            ("sources", three_sources()),
        ]))
        .expect("the record is written");
        assert_eq!(answer.get("citable").unwrap(), &Bool(true));
        assert_eq!(answer.get("source_count").unwrap(), &Num("3".to_owned()));
        let citations = answer.get("citations").unwrap().array().unwrap();
        assert_eq!(citations.len(), 3);
        assert!(citations[0].text().unwrap().contains("https://one.invalid/device"));
        let read = read_prior_art(&obj(vec![("class", s("fixture-tv"))])).expect("the record reads back");
        assert_eq!(read.get("found").unwrap(), &Bool(true));
        assert_eq!(read.get("citable").unwrap(), &Bool(true));
        assert_eq!(read.get("class_name").unwrap().text().unwrap(), "fixture television");
        let stored = record_for("fixture-tv").expect("the store answers").expect("the row is on disk");
        assert!(stored.is_citable());
        assert_eq!(stored.sources.len(), 3);
        assert_eq!(stored.sources[0].source.license_class, LicenseClass::Permissive);
    }

    #[test]
    fn two_sources_are_refused_and_the_refusal_names_what_is_missing() {
        let _root = FixtureRoot::new("refuse");
        let refused = record_prior_art(&obj(vec![
            ("class", s("fixture-hub")),
            (
                "sources",
                Arr(vec![
                    source("first", "https://one.invalid/hub", "MIT"),
                    source("second", "https://two.invalid/hub", "MIT"),
                ]),
            ),
        ]))
        .expect_err("two sources are not a prior-art record");
        assert!(refused.contains("three independent sources"), "{refused}");
        assert!(record_for("fixture-hub").expect("the store answers").is_none(), "nothing was written");

        // A source without a well formed digest is named as the gap.
        let bad_digest = record_prior_art(&obj(vec![
            ("class", s("fixture-hub")),
            (
                "sources",
                Arr(vec![
                    source("first", "https://one.invalid/hub", "MIT"),
                    source("second", "https://two.invalid/hub", "MIT"),
                    obj(vec![
                        ("title", s("third")),
                        ("link", s("https://three.invalid/hub")),
                        ("fetched_at", s("2026-12-23T00:00:00Z")),
                        ("digest", s("not-a-digest")),
                        ("license", s("MIT")),
                    ]),
                ]),
            ),
        ]))
        .expect_err("a source without a digest cannot be cited");
        assert!(bad_digest.contains("sha256:"), "{bad_digest}");

        // A draft can be kept when the caller says so, and it is reported as
        // not citable rather than dressed up as evidence.
        let draft = record_prior_art(&obj(vec![
            ("class", s("fixture-hub")),
            ("allow_uncitable", Bool(true)),
            (
                "sources",
                Arr(vec![source("first", "https://one.invalid/hub", "MIT")]),
            ),
        ]))
        .expect("a draft is kept");
        assert_eq!(draft.get("citable").unwrap(), &Bool(false));
        assert!(draft.get("not_citable_because").is_ok());
    }

    #[test]
    fn a_device_named_on_the_record_cites_the_sources_on_its_map() {
        let _root = FixtureRoot::new("cite");
        crate::device_map::save_device_map_for_test(&obj(vec![
            ("device", s("fixture-tv")),
            ("kind", s("fixture-tv")),
            ("address", s("127.0.0.1")),
        ]))
        .expect("the map saves");
        let answer = record_prior_art(&obj(vec![
            ("class", s("fixture-tv")),
            ("sources", three_sources()),
            ("device", s("fixture-tv")),
        ]))
        .expect("the record is written and cited");
        assert_eq!(answer.get("device_prior_art").unwrap(), &Num("3".to_owned()));
        let map = crate::device_map::load("fixture-tv").expect("the map loads").expect("the map is there");
        assert_eq!(map.prior_art.len(), 3);
        assert_eq!(map.prior_art[0].title, "first write-up");
        assert_eq!(map.prior_art[0].link, "https://one.invalid/device");
        assert!(map.evidence.iter().any(|item| item.source == "prior_art:fixture-tv"));
        // Re-recording the same links updates the entries instead of adding
        // a second copy of each.
        record_prior_art(&obj(vec![
            ("class", s("fixture-tv")),
            ("sources", three_sources()),
            ("device", s("fixture-tv")),
        ]))
        .expect("the re-record is written");
        let map = crate::device_map::load("fixture-tv").unwrap().unwrap();
        assert_eq!(map.prior_art.len(), 3);
        // The plan's notes reference reads the class record through the map's
        // kind.
        let snapshot = snapshot("fixture-tv");
        assert_eq!(snapshot.get("citable").unwrap(), &Bool(true));
        assert_eq!(snapshot.get("class").unwrap().text().unwrap(), "fixture-tv");
        assert_eq!(snapshot.get("cited_on_map").unwrap().array().unwrap().len(), 3);
    }

    #[test]
    fn a_class_with_no_record_says_so_rather_than_inventing_citations() {
        let _root = FixtureRoot::new("empty");
        crate::device_map::save_device_map_for_test(&obj(vec![
            ("device", s("fixture-lamp")),
            ("kind", s("lamp")),
            ("address", s("127.0.0.1")),
        ]))
        .expect("the map saves");
        let snapshot = snapshot("fixture-lamp");
        assert_eq!(snapshot.get("record_found").unwrap(), &Bool(false));
        assert_eq!(snapshot.get("citable").unwrap(), &Bool(false));
        assert_eq!(snapshot.get("class").unwrap().text().unwrap(), "lamp");
        let read = read_prior_art(&obj(vec![("device", s("fixture-lamp"))])).expect("the read answers");
        assert_eq!(read.get("found").unwrap(), &Bool(false));
        assert!(read.get("citations").is_err(), "no record means no citations");
    }

    #[test]
    fn an_unknown_licence_identifier_stays_unknown() {
        let _root = FixtureRoot::new("licence");
        assert_eq!(license_of("MIT"), LicenseClass::Permissive);
        assert_eq!(license_of("permissive"), LicenseClass::Permissive);
        assert_eq!(license_of("LGPL-3.0"), LicenseClass::WeakCopyleft);
        assert_eq!(license_of("Some-Custom-Licence-1.0"), LicenseClass::Unknown);
        assert_eq!(license_of("unlicensed"), LicenseClass::Unlicensed);
    }
}
