//! The build-spec emitter: a device class becomes a document an agent reads.
//!
//! The emitter writes a specification, not code. It names the files to
//! write, the types and functions the class needs, the tools the class is
//! reached through, a sample of the plan the product actually emits, and the
//! verification ladder. It never writes source, never compiles, and never
//! reloads REA.
//!
//! The emitter is also where the white-room rule becomes mechanical. Before
//! it writes a spec it checks the spec's own text and the grammar against
//! the device's vocabulary, and it reports the hits by category: a device
//! literal is legal as a grammar field value, and a hit as a type, function,
//! module or tool name.

use crate::Json::*;
use crate::{obj, s, Json};
use crate::access_engine::plan;

use super::grammar::ProtocolGrammar;
use super::model::{AdapterSpec, DeviceClassModel};
use super::notes::StudyRecord;
use super::provenance::SourceRef;
use super::verify::Prediction;

/// The files the study machinery lives in. They are the exact files a build
/// of the class writes.
pub const MODULE_PATHS: &[&str] = &[
    "core/study.rs",
    "core/study/provenance.rs",
    "core/study/notes.rs",
    "core/study/grammar.rs",
    "core/study/model.rs",
    "core/study/spec.rs",
    "core/study/intake.rs",
    "core/study/verify.rs",
];

/// One type the class needs.
#[derive(Clone, Debug)]
pub struct TypeSpec {
    pub path: String,
    pub name: String,
    pub kind: String,
    pub fields: Vec<(String, String)>,
    pub doc: String,
}

impl TypeSpec {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("path", s(&self.path)),
            ("name", s(&self.name)),
            ("kind", s(&self.kind)),
            (
                "fields",
                Arr(self
                    .fields
                    .iter()
                    .map(|(name, kind)| obj(vec![("name", s(name)), ("kind", s(kind))]))
                    .collect()),
            ),
            ("doc", s(&self.doc)),
        ])
    }
}

/// One function the class needs.
#[derive(Clone, Debug)]
pub struct FunctionSpec {
    pub path: String,
    pub name: String,
    pub signature: String,
    pub doc: String,
}

impl FunctionSpec {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("path", s(&self.path)),
            ("name", s(&self.name)),
            ("signature", s(&self.signature)),
            ("doc", s(&self.doc)),
        ])
    }
}

/// One tool the class is reached through.
#[derive(Clone, Debug)]
pub struct ToolSpec {
    pub name: String,
    pub purpose: String,
    pub input_schema: Json,
    pub output_schema: Json,
}

impl ToolSpec {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("name", s(&self.name)),
            ("purpose", s(&self.purpose)),
            ("input_schema", self.input_schema.clone()),
            ("output_schema", self.output_schema.clone()),
        ])
    }
}

/// One rung of the verification ladder.
#[derive(Clone, Debug)]
pub struct VerificationSpec {
    pub id: String,
    pub kind: String,
    pub expect: String,
    pub confirm_rule: String,
}

impl VerificationSpec {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("id", s(&self.id)),
            ("kind", s(&self.kind)),
            ("expect", s(&self.expect)),
            ("confirm_rule", s(&self.confirm_rule)),
        ])
    }
}

/// The join of a plan and its study: the study the plan was built on and the
/// sources that study was read from.
#[derive(Clone, Debug)]
pub struct NotesRef {
    pub study: String,
    pub sources: Vec<SourceRef>,
    /// The citation strings of the study this specification was built on.
    pub citations: Vec<String>,
}

impl NotesRef {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("study", s(&self.study)),
            ("sources", Arr(self.sources.iter().map(|item| item.to_json()).collect())),
            ("citations", Arr(self.citations.iter().map(|item| s(item)).collect())),
        ])
    }
}

/// The whole specification document.
#[derive(Clone, Debug)]
pub struct BuildSpec {
    pub class_name: String,
    pub module_paths: Vec<String>,
    pub types: Vec<TypeSpec>,
    pub functions: Vec<FunctionSpec>,
    pub tools: Vec<ToolSpec>,
    pub adapters: Vec<AdapterSpec>,
    pub plan_shape: Json,
    pub verification: Vec<VerificationSpec>,
    pub notes_ref: NotesRef,
}

impl BuildSpec {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("class_name", s(&self.class_name)),
            ("module_paths", Arr(self.module_paths.iter().map(|item| s(item)).collect())),
            ("types", Arr(self.types.iter().map(|item| item.to_json()).collect())),
            ("functions", Arr(self.functions.iter().map(|item| item.to_json()).collect())),
            ("tools", Arr(self.tools.iter().map(|item| item.to_json()).collect())),
            ("adapters", Arr(self.adapters.iter().map(|item| item.to_json()).collect())),
            ("plan_shape", self.plan_shape.clone()),
            ("verification", Arr(self.verification.iter().map(|item| item.to_json()).collect())),
            ("notes_ref", self.notes_ref.to_json()),
        ])
    }
}

/// The white-room check over one specification and the grammar it came from.
///
/// The check runs over identifiers and type names, never over data fields: a
/// literal that is a device fact is legal in the grammar and illegal in a
/// type, function, module or tool name.
#[derive(Clone, Debug)]
pub struct WhiteRoomCheck {
    /// The terms that would be a reference identifier if they were used as
    /// a name.
    pub forbidden_terms: Vec<String>,
    /// The terms that were used as a name, and how often.
    pub hits: Vec<(String, usize)>,
    /// The device's own term beside REA's term for it.
    pub vocabulary_delta: Vec<String>,
    /// The hits by category: the category, the term, the occurrences.
    pub categories: Vec<(String, String, usize)>,
}

impl WhiteRoomCheck {
    pub fn to_json(&self) -> Json {
        obj(vec![
            (
                "forbidden_terms",
                Arr(self.forbidden_terms.iter().map(|item| s(item)).collect()),
            ),
            (
                "hits",
                Arr(self
                    .hits
                    .iter()
                    .map(|(term, count)| obj(vec![("term", s(term)), ("occurrences", Num(count.to_string()))]))
                    .collect()),
            ),
            (
                "vocabulary_delta",
                Arr(self.vocabulary_delta.iter().map(|item| s(item)).collect()),
            ),
            (
                "categories",
                Arr(self
                    .categories
                    .iter()
                    .map(|(category, term, count)| obj(vec![
                        ("category", s(category)),
                        ("term", s(term)),
                        ("occurrences", Num(count.to_string())),
                    ]))
                    .collect()),
            ),
            (
                "statement",
                s("a device literal is legal as a grammar field value and a hit as a type, function, module or tool name; the check runs over names only"),
            ),
        ])
    }
}

/// The terms of a name, split the way a reader splits them.
///
/// A run of capitals is one word: a name written in capitals is read as
/// words and not as letters. A device's token is most often written in
/// capitals, so a name that carries one has to be caught, and a name that
/// carries none must not be reported.
fn segments(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index < chars.len() {
        let item = chars[index];
        if !item.is_ascii_alphanumeric() {
            index += 1;
            continue;
        }
        let start = index;
        if item.is_ascii_uppercase() {
            let mut run = index;
            while run < chars.len() && chars[run].is_ascii_uppercase() {
                run += 1;
            }
            if run - start > 1 && run < chars.len() && chars[run].is_ascii_lowercase() {
                // The last capital of the run starts the word that follows it.
                out.push(
                    chars[start..run - 1]
                        .iter()
                        .collect::<String>()
                        .to_ascii_lowercase(),
                );
                let mut tail = run - 1;
                while tail < chars.len() && chars[tail].is_ascii_lowercase() {
                    tail += 1;
                }
                out.push(
                    chars[run - 1..tail]
                        .iter()
                        .collect::<String>()
                        .to_ascii_lowercase(),
                );
                index = tail;
            } else {
                let mut tail = run;
                if run - start == 1 {
                    while tail < chars.len() && chars[tail].is_ascii_lowercase() {
                        tail += 1;
                    }
                }
                out.push(
                    chars[start..tail]
                        .iter()
                        .collect::<String>()
                        .to_ascii_lowercase(),
                );
                index = tail;
            }
        } else {
            let mut tail = index;
            while tail < chars.len() && chars[tail].is_ascii_lowercase() {
                tail += 1;
            }
            out.push(
                chars[start..tail]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase(),
            );
            index = tail;
        }
    }
    out
}

/// Whether a term is distinctive enough to be a reference identifier.
///
/// An ordinary word is not: a name that carries an ordinary word of its own
/// vocabulary is not a leak.
fn is_distinctive(term: &str) -> bool {
    let separated = term
        .chars()
        .any(|item| !item.is_ascii_alphanumeric());
    separated || term.chars().count() >= 6
}

/// Whether a name carries a term: the name's words hold the term's words in
/// order, one after another.
fn carries(name: &str, term: &str) -> bool {
    let name_parts = segments(name);
    let term_parts = segments(term);
    if term_parts.is_empty() || name_parts.is_empty() {
        return false;
    }
    if term_parts.len() > name_parts.len() {
        return false;
    }
    name_parts
        .windows(term_parts.len())
        .any(|window| window == term_parts.as_slice())
}

/// The device's own vocabulary, as the terms a name may not carry.
///
/// The terms come from the grammar: the tokens the device's keys are, the
/// methods its messages carry, and the channel paths it answers on. A term
/// that is also REA's own neutral name is not a reference identifier and is
/// not listed.
fn forbidden_terms(grammar: &ProtocolGrammar) -> Vec<String> {
    let mut rea_words: Vec<String> = grammar
        .key_vocabulary
        .iter()
        .map(|entry| entry.name.clone())
        .collect();
    rea_words.push(grammar.class_name.clone());
    let mut terms: Vec<String> = Vec::new();
    for entry in &grammar.key_vocabulary {
        if !rea_words.contains(&entry.token) && is_distinctive(&entry.token) {
            terms.push(entry.token.clone());
        }
    }
    for form in &grammar.message_forms {
        if !rea_words.contains(&form.method) && is_distinctive(&form.method) {
            terms.push(form.method.clone());
        }
    }
    for transport in &grammar.transports {
        if let Some(path) = &transport.channel_path {
            if is_distinctive(path) {
                terms.push(path.clone());
            }
        }
    }
    terms.sort();
    terms.dedup();
    terms
}

/// The device's term beside REA's term for it.
fn vocabulary_delta(grammar: &ProtocolGrammar) -> Vec<String> {
    let mut out = Vec::new();
    for entry in &grammar.key_vocabulary {
        out.push(format!("{} -> {}", entry.token, entry.name));
    }
    for form in &grammar.message_forms {
        out.push(format!("{} -> {}", form.method, form.name));
    }
    out
}

/// Check a specification and the grammar it was built from.
///
/// The check reports the hits by category, so a reader can see whether a
/// leak is in a type, a function, a module or a tool name.
pub fn white_room_check(spec: &BuildSpec, grammar: &ProtocolGrammar) -> WhiteRoomCheck {
    let forbidden = forbidden_terms(grammar);
    let mut categories: Vec<(String, String, usize)> = Vec::new();
    let mut hits: Vec<(String, usize)> = Vec::new();
    let record = |category: &str, name: &str, categories: &mut Vec<(String, String, usize)>, hits: &mut Vec<(String, usize)>| {
        for term in &forbidden {
            if !carries(name, term) {
                continue;
            }
            let count = name
                .to_ascii_lowercase()
                .matches(&term.to_ascii_lowercase())
                .count()
                .max(1);
            categories.push((category.to_owned(), term.clone(), count));
            match hits.iter_mut().find(|(name, _)| name == term) {
                Some((_, total)) => *total += count,
                None => hits.push((term.clone(), count)),
            }
        }
    };
    for item in &spec.types {
        record("type", &item.name, &mut categories, &mut hits);
    }
    for item in &spec.functions {
        record("function", &item.name, &mut categories, &mut hits);
    }
    for path in &spec.module_paths {
        let stem = path.rsplit('/').next().unwrap_or(path.as_str());
        let stem = stem.strip_suffix(".rs").unwrap_or(stem);
        record("module", stem, &mut categories, &mut hits);
    }
    for item in &spec.tools {
        record("tool", &item.name, &mut categories, &mut hits);
    }
    WhiteRoomCheck {
        forbidden_terms: forbidden,
        hits,
        vocabulary_delta: vocabulary_delta(grammar),
        categories,
    }
}

/// A name in the shape Rust writes it.
fn camel(name: &str) -> String {
    name.split('_')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<String>>()
        .join("")
}

/// A name in the shape Rust writes a function.
fn snake(name: &str) -> String {
    name.to_ascii_lowercase()
        .chars()
        .map(|item| if item.is_ascii_alphanumeric() { item } else { '_' })
        .collect()
}

/// The types the class needs: one per capability, named from the class and
/// the capability.
fn types_for(model: &DeviceClassModel) -> Vec<TypeSpec> {
    let mut types = Vec::new();
    for capability in &model.capabilities {
        let mut fields = Vec::new();
        for state in &capability.states {
            fields.push((format!("{}_values", state.name), "Vec<String>".to_owned()));
            fields.push((format!("{}_readable", state.name), "bool".to_owned()));
        }
        for command in &capability.commands {
            fields.push((command.name.clone(), "CommandSpec".to_owned()));
        }
        types.push(TypeSpec {
            path: "core/study/model.rs".to_owned(),
            name: camel(&format!("{}_{}", model.class_name, capability.name)),
            kind: "struct".to_owned(),
            fields,
            doc: format!(
                "The {} capability of the {} class: {} states and {} commands, carried by {}.",
                capability.kind.label(),
                model.class_name,
                capability.states.len(),
                capability.commands.len(),
                if capability.served_by.is_empty() {
                    "no adapter".to_owned()
                } else {
                    capability.served_by.join(", ")
                },
            ),
        });
    }
    types
}

/// The functions the class needs: one per command, and every one of them
/// describes a command rather than carrying it out.
fn functions_for(model: &DeviceClassModel) -> Vec<FunctionSpec> {
    let mut functions = Vec::new();
    for capability in &model.capabilities {
        for command in &capability.commands {
            let name = snake(&format!(
                "describe_{}_{}_{}",
                model.class_name, capability.name, command.name
            ));
            functions.push(FunctionSpec {
                path: "core/study/model.rs".to_owned(),
                name: name.clone(),
                signature: format!("pub fn {name}(model: &DeviceClassModel) -> Json"),
                doc: if command.is_executable_by("agent") {
                    format!(
                        "Describes the {} command and the message form {} it is carried by. REA describes commands; the agent carries them out (A3).",
                        command.name, command.message_form
                    )
                } else {
                    format!(
                        "Describes the {} command and the message form {} it is carried by. The command is not executable by the agent.",
                        command.name, command.message_form
                    )
                },
            });
        }
    }
    functions
}

/// The verification ladder the class carries.
fn verification_for(predictions: &[Prediction]) -> Vec<VerificationSpec> {
    predictions
        .iter()
        .map(|prediction| VerificationSpec {
            id: prediction.id.clone(),
            kind: prediction.kind.label().to_owned(),
            expect: prediction.expect.to_json().string(),
            confirm_rule: if prediction.kind.is_control() {
                "the prediction is recorded and handed to the agent; the verifier never runs a control command (A3)".to_owned()
            } else {
                "the device answers and the answer carries what the study expected".to_owned()
            },
        })
        .collect()
}

/// Emit the build specification of one device class.
///
/// The sample plan in the document is a plan the product actually emits: it
/// is built by the same code path the plan tool uses, over the same model and
/// grammar, so the document cannot drift from the product.
pub fn emit_build_spec(
    model: &DeviceClassModel,
    grammar: &ProtocolGrammar,
    notes: Option<&StudyRecord>,
) -> BuildSpec {
    let identity = vec![
        ("address".to_owned(), "192.0.2.10".to_owned()),
        ("banner".to_owned(), "the sample device".to_owned()),
    ];
    let services = super::model::services_for(model, grammar, identity);
    let plan_shape = plan::build_plan_with_constraints(
        &services,
        &model.class_name,
        Vec::new(),
        "the build spec sample",
        plan::Constraints::default(),
    );
    let (study_id, sources, citations) = match notes {
        Some(record) => (
            record.id.clone(),
            record.sources.iter().map(|item| item.source.clone()).collect(),
            record.citations(),
        ),
        None => (
            model.class_name.clone(),
            grammar.sources.clone(),
            grammar.sources.iter().map(|source| source.citation()).collect(),
        ),
    };
    BuildSpec {
        class_name: model.class_name.clone(),
        module_paths: MODULE_PATHS.iter().map(|item| (*item).to_owned()).collect(),
        types: types_for(model),
        functions: functions_for(model),
        tools: tool_table(),
        adapters: model
            .adapters
            .iter()
            .filter(|adapter| adapter.lifecycle.is_legal())
            .cloned()
            .collect(),
        plan_shape,
        verification: verification_for(&model.predictions),
        notes_ref: NotesRef {
            study: study_id,
            sources,
            citations,
        },
    }
}

/// The tools the study is reached through.
///
/// The table is read from the published catalog: the emitter describes the
/// tools the way the product publishes them, so the document cannot drift
/// from the publication. The catalog bytes are the bytes the server itself
/// serves, read at compile time. A tool the catalog does not carry is named
/// with the fact that its published schema is unknown, never with a schema
/// the product does not publish.
pub fn tool_table() -> Vec<ToolSpec> {
    let catalog = published_catalog();
    super::TOOLS
        .iter()
        .map(|name| {
            let entry = catalog.and_then(|catalog| published_entry(catalog, name));
            match entry {
                Some(entry) => ToolSpec {
                    name: (*name).to_owned(),
                    purpose: entry
                        .get("description")
                        .ok()
                        .and_then(|value| value.text().ok())
                        .unwrap_or("")
                        .to_owned(),
                    input_schema: entry
                        .get("inputSchema")
                        .cloned()
                        .unwrap_or_else(|_| empty_schema()),
                    output_schema: empty_schema(),
                },
                None => ToolSpec {
                    name: (*name).to_owned(),
                    purpose: UNPUBLISHED_TOOL_PURPOSE.to_owned(),
                    input_schema: empty_schema(),
                    output_schema: empty_schema(),
                },
            }
        })
        .collect()
}

/// What the emitter says about a tool the published catalog does not carry.
const UNPUBLISHED_TOOL_PURPOSE: &str =
    "the published catalog does not carry this tool, so the published schema of it is not known";

/// The published catalog, as the bytes the server itself serves.
const PUBLISHED_CATALOG: &str = include_str!("../mcp_catalog.json");

/// The published catalog, parsed once.
///
/// The emitter and the product read one publication, so the tool table the
/// emitter writes and the tool list the product serves cannot disagree.
fn published_catalog() -> Option<&'static Json> {
    static CATALOG: std::sync::OnceLock<std::result::Result<Json, String>> = std::sync::OnceLock::new();
    match CATALOG.get_or_init(|| crate::parse(PUBLISHED_CATALOG)) {
        Ok(catalog) => Some(catalog),
        Err(_) => None,
    }
}

/// The published entry of one tool.
fn published_entry<'a>(catalog: &'a Json, name: &str) -> Option<&'a Json> {
    let items = catalog.get("tools").ok()?.array().ok()?;
    items.iter().find(|item| {
        item.get("name")
            .ok()
            .and_then(|value| value.text().ok())
            == Some(name)
    })
}

/// An empty object schema.
fn empty_schema() -> Json {
    obj(vec![("type", s("object"))])
}

/// Proofs for the white-room rule, for the published tool table and for the
/// product tree the rule is about.
///
/// The rule has to be mechanical: a device literal used as a type name is
/// reported, the same literal carried as a grammar field value is data and
/// is not reported, and the identifiers of the class that was studied are
/// nowhere in the product's own sources.
#[cfg(test)]
mod white_room_proof {
    use super::{BuildSpec, NotesRef, TypeSpec};
    use crate::study::grammar::{ConsentSpec, KeyEntry, ProtocolGrammar};

    /// The key token of the fixture class. It is invented: the fixture is a
    /// proof of the rule, not a study of a device, and the vocabulary of a
    /// studied device lives in the data and never in this tree.
    const FIXTURE_TOKEN: &str = "PRESS_ONE";

    /// The fixture class: one key, no transports, no forms.
    fn grammar() -> ProtocolGrammar {
        ProtocolGrammar {
            class_name: "fixture_class".to_owned(),
            transports: Vec::new(),
            message_forms: Vec::new(),
            handshake_steps: Vec::new(),
            key_vocabulary: vec![KeyEntry {
                name: "press one".to_owned(),
                token: FIXTURE_TOKEN.to_owned(),
                group: "system".to_owned(),
            }],
            consent: ConsentSpec {
                challenge: String::new(),
                window_ms: 0,
                outcomes: Vec::new(),
                credential_kind: "none".to_owned(),
                reconnect_after_grant: false,
            },
            discovery_targets: Vec::new(),
            sources: Vec::new(),
        }
    }

    /// A specification whose only type carries the given name.
    fn specification(type_name: &str) -> BuildSpec {
        BuildSpec {
            class_name: "fixture_class".to_owned(),
            module_paths: vec!["core/study.rs".to_owned()],
            types: vec![TypeSpec {
                path: "core/study/model.rs".to_owned(),
                name: type_name.to_owned(),
                kind: "struct".to_owned(),
                fields: Vec::new(),
                doc: String::new(),
            }],
            functions: Vec::new(),
            tools: Vec::new(),
            adapters: Vec::new(),
            plan_shape: crate::Json::Null,
            verification: Vec::new(),
            notes_ref: NotesRef {
                study: "fixture_class".to_owned(),
                sources: Vec::new(),
                citations: Vec::new(),
            },
        }
    }

    /// The names of the terms the check reports.
    fn reported(check: &super::WhiteRoomCheck) -> Vec<String> {
        check
            .categories
            .iter()
            .map(|(category, term, _)| format!("{category}:{term}"))
            .collect()
    }

    #[test]
    fn a_device_literal_used_as_a_type_name_is_reported() {
        let grammar = grammar();
        let check = super::white_room_check(&specification("PressOne"), &grammar);
        assert!(
            reported(&check).contains(&format!("type:{FIXTURE_TOKEN}")),
            "a literal used as a type name is a leak: {:?}",
            reported(&check)
        );
        let check = super::white_room_check(&specification("FixtureClassPower"), &grammar);
        assert!(
            reported(&check).is_empty(),
            "the same literal carried as a grammar field value is data, not a leak: {:?}",
            reported(&check)
        );
        assert!(
            check.forbidden_terms.contains(&FIXTURE_TOKEN.to_owned()),
            "the literal of the grammar is the term the check looks for"
        );
    }

    #[test]
    fn the_emitted_tool_table_is_the_published_one() {
        let table = super::tool_table();
        let names: Vec<String> = table.iter().map(|tool| tool.name.clone()).collect();
        assert_eq!(
            names,
            super::super::TOOLS
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<String>>(),
            "the emitter describes every tool the lane publishes, and no other"
        );
        for tool in &table {
            assert!(
                !tool.purpose.is_empty(),
                "{} carries the published description of it",
                tool.name
            );
            let properties = tool
                .input_schema
                .get("properties")
                .expect("the published tool carries the properties of it");
            assert!(
                matches!(properties, crate::Json::Obj(_)),
                "the published properties are a map, because the dispatcher reads them as a map"
            );
        }
        let ingest = table
            .iter()
            .find(|tool| tool.name == "ingest_protocol_reference")
            .expect("the ingest tool is described");
        let properties = ingest
            .input_schema
            .get("properties")
            .ok()
            .expect("the ingest tool carries its published properties");
        assert!(
            properties.get("model").is_ok(),
            "the published ingest tool takes the class model beside the grammar"
        );
    }

    /// The product tree this test runs against.
    fn product_root() -> Option<std::path::PathBuf> {
        let mut here = std::env::current_dir().ok()?;
        for _ in 0..6 {
            if here.join("core").join("service.rs").is_file() {
                return Some(here);
            }
            here = here.parent()?.to_path_buf();
        }
        None
    }

    /// Every Rust source under the product tree.
    fn rust_sources(root: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        let mut pending = vec![root.join("core")];
        while let Some(directory) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(&directory) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path);
                    continue;
                }
                if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
                    out.push(path);
                }
            }
        }
        out.sort();
        out
    }

    /// Collect every identifier a studied-class grammar must not leak into
    /// product sources: key tokens, message methods, channel paths, and
    /// discovery targets.
    fn push_grammar_terms(terms: &mut Vec<String>, row: &ProtocolGrammar) {
        for key in &row.key_vocabulary {
            terms.push(key.token.clone());
        }
        for form in &row.message_forms {
            terms.push(form.method.clone());
        }
        for transport in &row.transports {
            if let Some(path) = &transport.channel_path {
                terms.push(path.clone());
            }
        }
        for target in &row.discovery_targets {
            terms.push(target.search_target.clone());
        }
    }

    #[test]
    fn no_identifier_of_a_studied_class_appears_in_the_product_sources() {
        let root = product_root().expect(
            "the product tree was found: the test has to run from the tree it is about, or from a directory under it",
        );
        // Always check the in-module fixture grammar so the proof never depends
        // on leftover shared NotesStore state (other harnesses point REA_DATA_DIR
        // at empty temp roots). Optionally fold in any grammar rows that do
        // exist under the current store, without writing into it.
        let mut terms: Vec<String> = Vec::new();
        push_grammar_terms(&mut terms, &grammar());
        {
            let _gate = crate::perf::REA_DATA_DIR_TEST_LOCK
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let store = crate::study::notes::NotesStore::open();
            if let Ok(entries) = std::fs::read_dir(&store.root) {
                for entry in entries.flatten() {
                    let file = entry.file_name().to_string_lossy().to_string();
                    let Some(rest) = file.strip_prefix("grammar-") else {
                        continue;
                    };
                    let Some(name) = rest.strip_suffix(".json") else {
                        continue;
                    };
                    let Ok(Some(row)) = store.read_grammar(name) else {
                        continue;
                    };
                    push_grammar_terms(&mut terms, &row);
                }
            }
        }
        assert!(
            !terms.is_empty(),
            "the fixture grammar must contribute at least one term to check"
        );
        terms.sort();
        terms.dedup();
        let mut hits: Vec<String> = Vec::new();
        for file in rust_sources(&root) {
            let Ok(mut text) = std::fs::read_to_string(&file) else {
                continue;
            };
            // The fixture token is declared by this proof module itself. Blank
            // only that one declaration, so the rest of this file is still
            // scanned like every other product source.
            if file.ends_with("study/spec.rs") {
                text = text.replacen(&format!("const FIXTURE_TOKEN: &str = \"{FIXTURE_TOKEN}\";"), "", 1);
            }
            let lowered = text.to_ascii_lowercase();
            for term in &terms {
                if lowered.contains(&term.to_ascii_lowercase()) {
                    hits.push(format!("{} carries {}", file.display(), term));
                }
            }
        }
        assert!(
            hits.is_empty(),
            "the product's own sources carry an identifier of a studied class: {hits:?}"
        );
    }
}
