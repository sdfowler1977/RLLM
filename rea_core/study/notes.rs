//! The study record and the notes store.
//!
//! This is the "how it did it" store: for every artifact that was studied,
//! where it came from, when it was fetched, what its bytes were, and one
//! paragraph of what was learned from it. The store is a document store with
//! hard bounds — a record holds at most sixteen sources, a summary at most
//! one paragraph, a record at most 64 KiB — and a write that would cross a
//! bound is refused with the name of the bound it crossed.
//!
//! The store is never a gate. A store that is absent, unreadable, truncated
//! or over the ceiling reads as empty, and the tools that read it report what
//! they have. Nothing in the product waits for this store.

use crate::Json::*;
use crate::{obj, s, Json};
use crate::access_engine::knowledge;
use std::path::PathBuf;

use super::grammar::ProtocolGrammar;
use super::model::DeviceClassModel;
use super::provenance::{is_citable as source_is_citable, utc_timestamp, SourceRef};

/// The bounds the notes store keeps itself inside.
pub const MAX_SOURCES: usize = 16;
/// One summary is a paragraph, not an essay.
pub const MAX_SUMMARY_BYTES: usize = 1200;
/// One record on disk.
pub const MAX_RECORD_BYTES: usize = 64 * 1024;

/// One studied artifact and what was learned from it.
#[derive(Clone, Debug)]
pub struct StudySource {
    pub source: SourceRef,
    /// One paragraph: how it did it.
    pub summary: String,
    /// The model items adopted from this source.
    pub adopted: Vec<String>,
    /// The model items explicitly not adopted, and why.
    pub rejected: Vec<String>,
}

impl StudySource {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("source", self.source.to_json()),
            ("summary", s(&self.summary)),
            ("adopted", Arr(self.adopted.iter().map(|item| s(item)).collect())),
            ("rejected", Arr(self.rejected.iter().map(|item| s(item)).collect())),
        ])
    }

    pub fn from_json(value: &Json) -> Option<StudySource> {
        Some(StudySource {
            source: SourceRef::from_json(value.get("source").ok()?)?,
            summary: value.get("summary").ok()?.text().ok()?.to_owned(),
            adopted: super::grammar::texts_of(value, "adopted"),
            rejected: super::grammar::texts_of(value, "rejected"),
        })
    }
}

/// The study of one device class.
///
/// The record is the A5 deliverable: three independent sources, each with a
/// link, a date and a digest, each with a licence class recorded. The
/// citable test is a property of the type, not a note someone remembers to
/// write.
#[derive(Clone, Debug)]
pub struct StudyRecord {
    /// The stable slug of the device class.
    pub id: String,
    pub class_name: String,
    pub sources: Vec<StudySource>,
    /// Whether every source in the record carries a licence class.
    pub license_recorded: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl StudyRecord {
    /// True when the record can be cited: at least three sources, every one
    /// of them carrying a link, a date and a digest, and the licence class
    /// recorded for the record.
    pub fn is_citable(&self) -> bool {
        self.sources.len() >= 3
            && self.sources.iter().all(|item| source_is_citable(&item.source))
            && self.license_recorded
    }

    /// The citation strings the plan carries for this record.
    pub fn citations(&self) -> Vec<String> {
        self.sources
            .iter()
            .map(|item| item.source.citation())
            .collect()
    }

    pub fn to_json(&self) -> Json {
        obj(vec![
            ("id", s(&self.id)),
            ("class_name", s(&self.class_name)),
            ("sources", Arr(self.sources.iter().map(|item| item.to_json()).collect())),
            ("license_recorded", Bool(self.license_recorded)),
            ("created_at", s(&self.created_at)),
            ("updated_at", s(&self.updated_at)),
        ])
    }

    pub fn from_json(value: &Json) -> Option<StudyRecord> {
        let mut sources = Vec::new();
        if let Ok(items) = value.get("sources").ok()?.array() {
            for item in items {
                if let Some(source) = StudySource::from_json(item) {
                    sources.push(source);
                }
            }
        }
        Some(StudyRecord {
            id: value.get("id").ok()?.text().ok()?.to_owned(),
            class_name: value.get("class_name").ok()?.text().ok()?.to_owned(),
            sources,
            license_recorded: !matches!(value.get("license_recorded"), Ok(Bool(false))),
            created_at: value.get("created_at").ok()?.text().ok()?.to_owned(),
            updated_at: value.get("updated_at").ok()?.text().ok()?.to_owned(),
        })
    }
}

/// The store of study records, grammar rows and class-model rows.
///
/// One root, three row kinds, one bound. The store writes atomically and
/// reads fail-open: a missing or damaged document reads as nothing, never
/// as an error that stops the product.
pub struct NotesStore {
    pub root: PathBuf,
}

impl NotesStore {
    /// The store under the product data root.
    pub fn default_root() -> PathBuf {
        knowledge::data_root().join("study")
    }

    /// A store at an explicit root.
    pub fn new(root: PathBuf) -> NotesStore {
        NotesStore { root }
    }

    /// The store the product uses.
    pub fn open() -> NotesStore {
        NotesStore::new(NotesStore::default_root())
    }

    /// The path of one row. A row id that is not a plain slug is refused:
    /// a row id is a name, never a path.
    fn row_path(&self, kind: &str, id: &str) -> Result<PathBuf, String> {
        if id.is_empty() {
            return Err("the row needs a name".to_owned());
        }
        if !id
            .chars()
            .all(|item| item.is_ascii_alphanumeric() || item == '-' || item == '_' || item == '.')
        {
            return Err(format!(
                "the row name {id} is not a plain name: use letters, digits, '-', '_' and '.'"
            ));
        }
        Ok(self.root.join(format!("{kind}-{id}.json")))
    }

    /// Read one study record. A row that is absent, unreadable, over the
    /// ceiling or not valid JSON reads as nothing.
    pub fn read(&self, id: &str) -> Result<Option<StudyRecord>, String> {
        let path = self.row_path("notes", id)?;
        let Some(document) = knowledge::read_document(&path, MAX_RECORD_BYTES) else {
            return Ok(None);
        };
        Ok(StudyRecord::from_json(&document))
    }

    /// Write one study record. The write is refused when the record
    /// crosses a bound, and the refusal names the bound.
    pub fn write(&self, record: &StudyRecord) -> Result<(), String> {
        if record.sources.len() > MAX_SOURCES {
            return Err(format!(
                "the record holds {} sources; the bound is {MAX_SOURCES}",
                record.sources.len()
            ));
        }
        for (index, source) in record.sources.iter().enumerate() {
            if source.summary.len() > MAX_SUMMARY_BYTES {
                return Err(format!(
                    "the summary of source {} is {} bytes; the bound is {MAX_SUMMARY_BYTES}",
                    index + 1,
                    source.summary.len()
                ));
            }
        }
        let path = self.row_path("notes", &record.id)?;
        let mut document = record.to_json();
        if let Json::Obj(fields) = &mut document {
            fields.insert("kind".to_owned(), s("notes"));
        }
        knowledge::write_document(&path, &document, MAX_RECORD_BYTES)
            .map(|_| ())
            .map_err(|reason| format!("the study record was not written: {reason}"))
    }

    /// The names of the study records in the store. An unreadable directory
    /// reads as an empty list.
    pub fn list(&self) -> Result<Vec<String>, String> {
        let mut names = Vec::new();
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return Ok(names);
        };
        for entry in entries.flatten() {
            let file = entry.file_name().to_string_lossy().to_string();
            let Some(rest) = file.strip_prefix("notes-") else { continue };
            let Some(name) = rest.strip_suffix(".json") else { continue };
            names.push(name.to_owned());
        }
        names.sort();
        Ok(names)
    }

    /// Read one grammar row. A row that is absent or damaged reads as
    /// nothing.
    pub fn read_grammar(&self, id: &str) -> Result<Option<ProtocolGrammar>, String> {
        let path = self.row_path("grammar", id)?;
        let Some(document) = knowledge::read_document(&path, MAX_RECORD_BYTES) else {
            return Ok(None);
        };
        Ok(ProtocolGrammar::from_json(&document))
    }

    /// Write one grammar row.
    pub fn write_grammar(&self, id: &str, grammar: &ProtocolGrammar) -> Result<(), String> {
        let path = self.row_path("grammar", id)?;
        let mut document = grammar.to_json();
        if let Json::Obj(fields) = &mut document {
            fields.insert("kind".to_owned(), s("grammar"));
        }
        knowledge::write_document(&path, &document, MAX_RECORD_BYTES)
            .map(|_| ())
            .map_err(|reason| format!("the grammar row was not written: {reason}"))
    }

    /// Read one class-model row. A row that is absent or damaged reads as
    /// nothing.
    pub fn read_model(&self, id: &str) -> Result<Option<DeviceClassModel>, String> {
        let path = self.row_path("model", id)?;
        let Some(document) = knowledge::read_document(&path, MAX_RECORD_BYTES) else {
            return Ok(None);
        };
        Ok(DeviceClassModel::from_json(&document))
    }

    /// Write one class-model row.
    pub fn write_model(&self, id: &str, model: &DeviceClassModel) -> Result<(), String> {
        for adapter in &model.adapters {
            if !adapter.lifecycle.is_legal() {
                return Err(format!(
                    "the adapter {} is not a legal adapter: initialize and dispose must not block or panic",
                    adapter.name
                ));
            }
        }
        let path = self.row_path("model", id)?;
        let mut document = model.to_json();
        if let Json::Obj(fields) = &mut document {
            fields.insert("kind".to_owned(), s("model"));
        }
        knowledge::write_document(&path, &document, MAX_RECORD_BYTES)
            .map(|_| ())
            .map_err(|reason| format!("the model row was not written: {reason}"))
    }
}

/// The record a study tool returns when it has no store to write into.
///
/// A tool that cannot write still returns the row: an unwired writer is
/// worse than a returned document, so the row travels in the result and the
/// caller decides where it goes.
pub fn record_stub(id: &str, class_name: &str) -> StudyRecord {
    let now = utc_timestamp();
    StudyRecord {
        id: id.to_owned(),
        class_name: class_name.to_owned(),
        sources: Vec::new(),
        license_recorded: false,
        created_at: now.clone(),
        updated_at: now,
    }
}

/// Proofs for the study record and the notes store.
///
/// A record that cannot be cited is not evidence, so the citable test has
/// to refuse a record with too few sources and a record with a source that
/// carries no digest. A record over the ceiling is refused with the bound it
/// crossed, and a refused record leaves nothing behind.
#[cfg(test)]
mod study_record_proof {
    use super::{NotesStore, StudyRecord, StudySource, MAX_RECORD_BYTES};
    use crate::study::provenance::{LicenseClass, SourceKind, SourceRef};

    /// One source that carries everything a citation needs.
    fn source(title: &str) -> SourceRef {
        SourceRef {
            title: title.to_owned(),
            link: "https://example.invalid/a-class-study".to_owned(),
            fetched_at: "2026-12-08T11:04:24Z".to_owned(),
            digest: format!("sha256:{}", "b1".repeat(32)),
            bytes: 2048,
            license_class: LicenseClass::Permissive,
            kind: SourceKind::Documentation,
        }
    }

    /// One study of one source.
    fn study(source: SourceRef) -> StudySource {
        StudySource {
            source,
            summary: "how it did it, in one paragraph".to_owned(),
            adopted: Vec::new(),
            rejected: Vec::new(),
        }
    }

    /// A record over the given number of sources.
    fn record(sources: usize) -> StudyRecord {
        StudyRecord {
            id: "a_class".to_owned(),
            class_name: "a_class".to_owned(),
            sources: (0..sources)
                .map(|index| study(source(&format!("source {index}"))))
                .collect(),
            license_recorded: true,
            created_at: "2026-12-08T11:04:24Z".to_owned(),
            updated_at: "2026-12-08T11:04:24Z".to_owned(),
        }
    }

    #[test]
    fn a_record_with_two_sources_is_not_citable() {
        assert!(
            !record(2).is_citable(),
            "two sources are not the three independent sources a study needs"
        );
        assert!(
            record(3).is_citable(),
            "three citable sources make a citable record"
        );
    }

    #[test]
    fn a_source_without_a_digest_is_not_citable() {
        let mut undigested = record(3);
        undigested.sources[1].source.digest = String::new();
        assert!(
            !undigested.is_citable(),
            "a source without a digest cannot be cited"
        );
        let mut undated = record(3);
        undated.sources[0].source.fetched_at = String::new();
        assert!(
            !undated.is_citable(),
            "a source without a date cannot be cited"
        );
        let mut unlicensed = record(3);
        unlicensed.license_recorded = false;
        assert!(
            !unlicensed.is_citable(),
            "a record whose licence is not recorded cannot be cited"
        );
    }

    #[test]
    fn a_record_over_the_ceiling_is_refused_and_names_the_bound() {
        let root = crate::root_hygiene::test_fixture_root("rea-study-notes-ceiling");
        let store = NotesStore::new(root.clone());
        let mut over = record(3);
        over.sources[0].source.title = "x".repeat(MAX_RECORD_BYTES + 1024);
        let reason = store
            .write(&over)
            .expect_err("a record over the ceiling is refused");
        assert!(
            reason.contains(&MAX_RECORD_BYTES.to_string()),
            "the refusal has to name the bound it crossed: {reason}"
        );
        let written = std::fs::read_dir(&root)
            .map(|entries| entries.count())
            .unwrap_or(0);
        assert_eq!(written, 0, "a refused record is not written");
        std::fs::remove_dir_all(&root).ok();
    }
}
