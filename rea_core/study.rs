//! The study lane: a device class is studied, described, and planned.
//!
//! The lane is additive. Nothing that exists changes its behaviour: the
//! tools here read documents, write study rows, and produce a plan for a
//! device of a class that has been studied. No tool here gates another, and
//! no tool here reaches the network unless the caller opens the fetch
//! policy for that call.
//!
//! The device's own vocabulary — method names, key tokens, channel paths,
//! ports — lives in the study rows and in the grammar rows, never as an
//! identifier in this code. The white-room check in `spec.rs` makes that
//! rule mechanical.

use crate::Json;
use crate::Json::*;
use crate::{obj, s};
use std::path::PathBuf;

#[path = "study/provenance.rs"]
pub mod provenance;
#[path = "study/notes.rs"]
pub mod notes;
#[path = "study/grammar.rs"]
pub mod grammar;
#[path = "study/model.rs"]
pub mod model;
#[path = "study/spec.rs"]
pub mod spec;
#[path = "study/intake.rs"]
pub mod intake;
#[path = "study/verify.rs"]
pub mod verify;

use crate::access_engine::plan;

/// The tools this lane publishes.
pub const TOOLS: &[&str] = &[
    "study_reference_program",
    "ingest_protocol_reference",
    "list_protocol_grammar",
    "emit_tool_spec",
    "verify_study_predictions",
    "plan_class_access",
];

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

/// The dispatcher the lane registry calls.
pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "study_reference_program" => study_reference_program(args),
        "ingest_protocol_reference" => ingest_protocol_reference(args),
        "list_protocol_grammar" => list_protocol_grammar(args),
        "emit_tool_spec" => emit_tool_spec(args),
        "verify_study_predictions" => verify_study_predictions(args),
        "plan_class_access" => plan_class_access(args),
        other => Err(format!("{other} is not provided by the study lane")),
    }
}

/// The text of one argument, trimmed.
fn text(args: &Json, key: &str) -> String {
    args.get(key)
        .ok()
        .and_then(|value| value.text().ok())
        .unwrap_or("")
        .trim()
        .to_owned()
}

/// A boolean argument, with the default the caller did not name.
fn flag(args: &Json, key: &str, default: bool) -> bool {
    match args.get(key) {
        Ok(Bool(value)) => *value,
        _ => default,
    }
}

/// A numeric argument, with the default the caller did not name.
fn number(args: &Json, key: &str, default: u64) -> u64 {
    match args.get(key) {
        Ok(Num(raw)) | Ok(Str(raw)) => raw.parse::<u64>().unwrap_or(default),
        _ => default,
    }
}

/// The strings of one array argument.
fn texts(args: &Json, key: &str) -> Vec<String> {
    let Ok(items) = args.get(key).and_then(|value| value.array()) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| item.text().ok().map(|value| value.to_owned()))
        .collect()
}

/// An object argument, or an empty object.
fn object(args: &Json, key: &str) -> Json {
    match args.get(key) {
        Ok(Obj(fields)) => Obj(fields.clone()),
        _ => Obj(crate::JsonObject::new()),
    }
}

/// An object with the given defaults filled in where it has no value of its
/// own.
fn with_defaults(value: &Json, defaults: Vec<(&str, Json)>) -> Json {
    let mut fields = match value {
        Obj(fields) => fields.clone(),
        _ => crate::JsonObject::new(),
    };
    for (key, item) in defaults {
        if fields.get(key).is_none() {
            fields.insert(key.to_owned(), item);
        }
    }
    Obj(fields)
}

/// The default consent terms: no challenge, no window, no outcomes.
fn default_consent() -> Json {
    obj(vec![
        ("challenge", s("")),
        ("window_ms", Num("0".to_owned())),
        ("outcomes", Arr(Vec::new())),
        ("credential_kind", s("none")),
        ("reconnect_after_grant", Bool(false)),
    ])
}

/// The store, and whether it is there to be written into.
///
/// The study tools never create the store: they write into it when it
/// already exists, and otherwise the row travels in the tool result.
fn store() -> (notes::NotesStore, bool) {
    let notes = notes::NotesStore::open();
    let present = notes.root.is_dir();
    (notes, present)
}

/// Take a reference document into the study and produce a study row.
fn study_reference_program(args: &Json) -> Result<Json, String> {
    let path = text(args, "path");
    let url = text(args, "url");
    let origin = if !path.is_empty() {
        intake::SourceOrigin::LocalPath {
            path: PathBuf::from(path),
        }
    } else if !url.is_empty() {
        intake::SourceOrigin::Network { url }
    } else {
        return Err(
            "Name the document: a path on this machine, or a url the fetch policy allows for this call."
                .to_owned(),
        );
    };
    let kind = provenance::SourceKind::parse(&text(args, "kind"));
    let fetch = intake::FetchPolicy {
        allowed: flag(args, "allow_fetch", false),
        ..intake::FetchPolicy::default()
    };
    let request = intake::IntakeRequest {
        origin,
        title: text(args, "title"),
        kind,
        fetch,
        declared_digest: Some(text(args, "declared_digest")).filter(|value| !value.is_empty()),
        declared_at: Some(text(args, "declared_at")).filter(|value| !value.is_empty()),
        declared_license: Some(text(args, "declared_license")).filter(|value| !value.is_empty()),
        summary: Some(text(args, "summary")).filter(|value| !value.is_empty()),
        adopted: texts(args, "adopted"),
        rejected: texts(args, "rejected"),
    };
    let outcome = intake::intake(&request)?;
    // The study row is what the intake document says, read back through the
    // same serializer the tool returns.
    let intake_document = outcome.to_json();
    let source = notes::StudySource::from_json(&intake_document)
        .ok_or("the intake record could not be read back from its own document")?;
    let intake_notes = intake_document
        .get("notes")
        .ok()
        .and_then(|value| value.array().ok())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.text().ok().map(|text| text.to_owned()))
                .collect::<Vec<String>>()
        })
        .unwrap_or_default();
    let class = text(args, "class");
    let id = if class.is_empty() {
        slug_of(&outcome.source.title)
    } else {
        class.clone()
    };
    let (notes, present) = store();
    let mut record = notes
        .read(&id)
        .unwrap_or(None)
        .unwrap_or_else(|| notes::record_stub(&id, &id));
    record
        .sources
        .retain(|item| item.source.digest != source.source.digest);
    record.sources.push(source.clone());
    record.license_recorded = record
        .sources
        .iter()
        .all(|item| item.source.license_class != provenance::LicenseClass::Unknown);
    record.updated_at = provenance::utc_timestamp();
    if record.created_at.is_empty() {
        record.created_at = record.updated_at.clone();
    }
    let stored = if present {
        match notes.write(&record) {
            Ok(()) => true,
            Err(reason) => return Err(format!("the study row was not written: {reason}")),
        }
    } else {
        false
    };
    Ok(obj(vec![
        ("study", record.to_json()),
        ("source", source.to_json()),
        (
            "intake_notes",
            Arr(intake_notes.iter().map(|item| s(item)).collect()),
        ),
        ("stored", Bool(stored)),
        ("store", s(&notes.root.display().to_string())),
        (
            "statement",
            s("the study row is returned either way: the tools write into the store when it already exists, and the store is never created here"),
        ),
        ("citable", Bool(record.is_citable())),
    ]))
}

/// A name that may be used as a row name.
fn slug_of(text: &str) -> String {
    let mut slug = String::new();
    for item in text.chars() {
        if item.is_ascii_alphanumeric() {
            slug.push(item.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        "study".to_owned()
    } else {
        slug
    }
}

/// Turn a study row into a grammar row.
fn ingest_protocol_reference(args: &Json) -> Result<Json, String> {
    let class = text(args, "class");
    if class.is_empty() {
        return Err("Name the class the grammar belongs to.".to_owned());
    }
    let study = object(args, "study");
    let grammar = object(args, "grammar");
    let mut sources = Vec::new();
    if let Some(items) = study.get("sources").ok().and_then(|value| value.array().ok()) {
        for item in items {
            let candidate = match item.get("source") {
                Ok(source) => source.clone(),
                Err(_) => item.clone(),
            };
            if let Some(source) = provenance::SourceRef::from_json(&candidate) {
                sources.push(source);
            }
        }
    }
    let mut transports = Vec::new();
    if let Some(items) = grammar.get("transports").ok().and_then(|value| value.array().ok()) {
        for item in items {
            if let Some(transport) = grammar::TransportSpec::from_json(item) {
                transports.push(transport);
            }
        }
    }
    let mut message_forms = Vec::new();
    if let Some(items) = grammar.get("message_forms").ok().and_then(|value| value.array().ok()) {
        for item in items {
            if let Some(form) = grammar::MessageForm::from_json(item) {
                message_forms.push(form);
            }
        }
    }
    let mut key_vocabulary = Vec::new();
    if let Some(items) = grammar.get("key_vocabulary").ok().and_then(|value| value.array().ok()) {
        for item in items {
            if let Some(entry) = grammar::KeyEntry::from_json(item) {
                key_vocabulary.push(entry);
            }
        }
    }
    let mut discovery_targets = Vec::new();
    if let Some(items) = grammar.get("discovery_targets").ok().and_then(|value| value.array().ok()) {
        for item in items {
            if let Some(target) = grammar::DiscoveryTarget::from_json(item) {
                discovery_targets.push(target);
            }
        }
    }
    let consent = grammar
        .get("consent")
        .ok()
        .and_then(|value| grammar::ConsentSpec::from_json(value))
        .or_else(|| grammar::ConsentSpec::from_json(&default_consent()))
        .unwrap_or(grammar::ConsentSpec {
            challenge: String::new(),
            window_ms: 0,
            outcomes: Vec::new(),
            credential_kind: "none".to_owned(),
            reconnect_after_grant: false,
        });
    let row = grammar::ProtocolGrammar {
        class_name: class.clone(),
        transports,
        message_forms,
        handshake_steps: grammar::steps_of(&grammar, "handshake_steps"),
        key_vocabulary,
        consent,
        discovery_targets,
        sources,
    };
    let (notes, present) = store();
    let stored = if present {
        match notes.write_grammar(&class, &row) {
            Ok(()) => true,
            Err(reason) => return Err(format!("the grammar row was not written: {reason}")),
        }
    } else {
        false
    };
    // The class model is the other half of the study: the grammar says how
    // the class is reached, the model says what it can do. A caller that
    // brings a model brings it with the study, so the model row is written
    // here beside the grammar row and the plan can be built from the store.
    let model_supplied = matches!(args.get("model"), Ok(Obj(_)));
    let model = model::DeviceClassModel::from_json(&with_defaults(
        &match args.get("model") {
            Ok(value) => value.clone(),
            Err(_) => Obj(crate::JsonObject::new()),
        },
        vec![
            ("class_name", s(&class)),
            ("capabilities", Arr(Vec::new())),
            ("adapters", Arr(Vec::new())),
            ("consent", default_consent()),
            ("discovery", Arr(Vec::new())),
            ("sources", Arr(Vec::new())),
            ("predictions", Arr(Vec::new())),
        ],
    ))
    .ok_or("the class model could not be read")?;
    let model_stored = if present && model_supplied {
        match notes.write_model(&class, &model) {
            Ok(()) => true,
            Err(reason) => return Err(format!("the model row was not written: {reason}")),
        }
    } else {
        false
    };
    Ok(obj(vec![
        ("class", s(&class)),
        ("grammar", row.to_json()),
        ("model", model.to_json()),
        ("stored", Bool(stored)),
        ("model_stored", Bool(model_stored)),
        ("store", s(&notes.root.display().to_string())),
        (
            "statement",
            s("the grammar row is returned either way: the tools write into the store when it already exists, and the store is never created here"),
        ),
    ]))
}

/// Read the grammar store for a device class.
fn list_protocol_grammar(args: &Json) -> Result<Json, String> {
    let class = text(args, "class");
    let (notes, present) = store();
    if !class.is_empty() {
        let row = notes.read_grammar(&class).unwrap_or(None);
        return Ok(obj(vec![
            ("class", s(&class)),
            (
                "grammar",
                match &row {
                    Some(value) => value.to_json(),
                    None => Null,
                },
            ),
            ("found", Bool(row.is_some())),
            ("store", s(&notes.root.display().to_string())),
            ("present", Bool(present)),
        ]));
    }
    let mut classes = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&notes.root) {
        for entry in entries.flatten() {
            let file = entry.file_name().to_string_lossy().to_string();
            let Some(rest) = file.strip_prefix("grammar-") else { continue };
            let Some(name) = rest.strip_suffix(".json") else { continue };
            if let Ok(Some(row)) = notes.read_grammar(name) {
                classes.push(obj(vec![
                    ("class", s(name)),
                    ("transports", Num(row.transports.len().to_string())),
                    ("message_forms", Num(row.message_forms.len().to_string())),
                    ("sources", Num(row.sources.len().to_string())),
                ]));
            }
        }
    }
    Ok(obj(vec![
        ("classes", Arr(classes)),
        (
            "studies",
            Arr(notes
                .list()
                .unwrap_or_default()
                .iter()
                .map(|name| s(name))
                .collect()),
        ),
        ("store", s(&notes.root.display().to_string())),
        ("present", Bool(present)),
        (
            "statement",
            s("the store is an optimization: a store that is absent, unreadable or damaged reads as empty, and nothing waits for it"),
        ),
    ]))
}

/// Emit the build specification of a device class.
fn emit_tool_spec(args: &Json) -> Result<Json, String> {
    let class = text(args, "class");
    let fallback = if class.is_empty() { "class" } else { class.as_str() };
    let (notes, _) = store();
    let model_value = match args.get("model") {
        Ok(value) => value.clone(),
        Err(_) => match notes.read_model(&class).unwrap_or(None) {
            Some(model) => model.to_json(),
            None => Obj(crate::JsonObject::new()),
        },
    };
    let grammar_value = match args.get("grammar") {
        Ok(value) => value.clone(),
        Err(_) => match notes.read_grammar(&class).unwrap_or(None) {
            Some(row) => row.to_json(),
            None => Obj(crate::JsonObject::new()),
        },
    };
    let notes_value = match args.get("notes") {
        Ok(value) => value.clone(),
        Err(_) => match notes.read(&class).unwrap_or(None) {
            Some(record) => record.to_json(),
            None => Obj(crate::JsonObject::new()),
        },
    };
    let model = model::DeviceClassModel::from_json(&with_defaults(
        &model_value,
        vec![
            ("class_name", s(fallback)),
            ("capabilities", Arr(Vec::new())),
            ("adapters", Arr(Vec::new())),
            ("consent", default_consent()),
            ("discovery", Arr(Vec::new())),
            ("sources", Arr(Vec::new())),
            ("predictions", Arr(Vec::new())),
        ],
    ))
    .ok_or("the class model could not be read")?;
    let grammar = grammar::ProtocolGrammar::from_json(&with_defaults(
        &grammar_value,
        vec![
            ("class_name", s(fallback)),
            ("transports", Arr(Vec::new())),
            ("message_forms", Arr(Vec::new())),
            ("handshake_steps", Arr(Vec::new())),
            ("key_vocabulary", Arr(Vec::new())),
            ("consent", default_consent()),
            ("discovery_targets", Arr(Vec::new())),
            ("sources", Arr(Vec::new())),
        ],
    ))
    .ok_or("the grammar could not be read")?;
    let record = notes::StudyRecord::from_json(&with_defaults(
        &notes_value,
        vec![
            ("id", s(fallback)),
            ("class_name", s(fallback)),
            ("sources", Arr(Vec::new())),
            ("license_recorded", Bool(false)),
            ("created_at", s("")),
            ("updated_at", s("")),
        ],
    ));
    let build = spec::emit_build_spec(&model, &grammar, record.as_ref());
    let room = spec::white_room_check(&build, &grammar);
    Ok(obj(vec![
        ("build_spec", build.to_json()),
        ("white_room", room.to_json()),
    ]))
}

/// Run the verification ladder against a device.
fn verify_study_predictions(args: &Json) -> Result<Json, String> {
    let target = text(args, "target");
    if target.is_empty() {
        return Err("Name the device to check.".to_owned());
    }
    let class = text(args, "class");
    let timeout_ms = number(args, "timeout_ms", 1500).clamp(100, 10_000);
    let mut predictions = Vec::new();
    if let Some(items) = args.get("predictions").ok().and_then(|value| value.array().ok()) {
        for item in items {
            if let Some(prediction) = verify::Prediction::from_json(item) {
                predictions.push(prediction);
            }
        }
    }
    if predictions.is_empty() && !class.is_empty() {
        let (notes, _) = store();
        if let Ok(Some(model)) = notes.read_model(&class) {
            predictions = model.predictions.clone();
        }
    }
    if predictions.is_empty() {
        return Err(
            "There is no ladder to run: name the predictions, or name the class whose ladder is stored."
                .to_owned(),
        );
    }
    let outcomes = verify::run_ladder(&predictions, &target, timeout_ms);
    let tally = verify::tally(&outcomes);
    Ok(obj(vec![
        ("target", s(&target)),
        ("class", s(&class)),
        (
            "outcomes",
            Arr(outcomes.iter().map(|item| item.to_json()).collect()),
        ),
        ("tally", tally),
        (
            "statement",
            s("the report gates nothing: a refuted prediction downgrades a confidence and never removes a transport, and a control command is never run here"),
        ),
    ]))
}

/// The plan for a device of a class that has been studied.
///
/// The plan is produced only for a class whose study is citable: three
/// independent sources, each with a link, a date and a digest, and the
/// licence recorded. A study that does not meet that bar is refused rather
/// than planned from.
fn plan_class_access(args: &Json) -> Result<Json, String> {
    let target = text(args, "target");
    if target.is_empty() {
        return Err("Name the device to plan.".to_owned());
    }
    let class = text(args, "class");
    if class.is_empty() {
        return Err("Name the class of the device to plan.".to_owned());
    }
    let (notes, _) = store();
    let record = notes
        .read(&class)
        .unwrap_or(None)
        .ok_or("the class has no study in the store: the study is what the plan is built on")?;
    if !record.is_citable() {
        return Err(format!(
            "the study for {class} is not citable: it holds {} sources, {} of them citable, and the licence is {}",
            record.sources.len(),
            record
                .sources
                .iter()
                .filter(|item| provenance::is_citable(&item.source))
                .count(),
            if record.license_recorded {
                "recorded"
            } else {
                "not recorded"
            }
        ));
    }
    let model = notes
        .read_model(&class)
        .unwrap_or(None)
        .ok_or("the class has no model in the store: the model is what the plan is built from")?;
    let grammar = notes
        .read_grammar(&class)
        .unwrap_or(None)
        .ok_or("the class has no grammar in the store: the grammar is what the plan is built from")?;
    let constraints_object = object(args, "constraints");
    let constraints = plan::Constraints {
        human_pairing_prompt: match constraints_object.get("human_pairing_prompt") {
            Ok(Bool(value)) => *value,
            _ => true,
        },
    };
    let identity = vec![("address".to_owned(), target.clone())];
    let services = model::services_for(&model, &grammar, identity.clone());
    if services.is_empty() {
        return Err(format!(
            "the class {class} names no transport that answers on a port: there is nothing to plan"
        ));
    }
    let base = plan::build_plan_with_constraints(
        &services,
        &target,
        identity,
        "the class study",
        constraints,
    );
    // The recommended service and the alternatives that were ranked, each
    // with the reason it ranked where it did.
    let (recommended, alternatives) = match base.get("access_plan") {
        Ok(section) => (
            section.get("recommended").ok().cloned().unwrap_or(Null),
            section.get("alternatives").ok().cloned().unwrap_or(Arr(Vec::new())),
        ),
        Err(_) => (Null, Arr(Vec::new())),
    };
    let mut reasons = Vec::new();
    if let Ok(items) = alternatives.array() {
        for item in items {
            let endpoint = item
                .get("endpoint")
                .ok()
                .and_then(|value| value.text().ok())
                .unwrap_or("")
                .to_owned();
            let why = item
                .get("rank_reason")
                .ok()
                .and_then(|value| value.text().ok())
                .unwrap_or("")
                .to_owned();
            reasons.push(obj(vec![("endpoint", s(&endpoint)), ("why", s(&why))]));
        }
    }
    // The steps the plan asks for are the steps of the recommended service.
    let endpoint = recommended
        .get("endpoint")
        .ok()
        .and_then(|value| value.text().ok())
        .unwrap_or("")
        .to_owned();
    let recommended_service = services.iter().find(|service| service.endpoint() == endpoint);
    let steps = recommended_service
        .map(|service| Arr(service.handshake()))
        .unwrap_or(Arr(Vec::new()));
    // The auth the plan reports is the auth of the service it recommends:
    // a transport behind a consent window says so, one without says so.
    let needs_human = recommended_service.is_some_and(|service| {
        service
            .requirements
            .iter()
            .any(|item| item.starts_with(plan::HUMAN_CONSENT_REQUIREMENT))
    });
    let challenge = if model.consent.challenge.trim().is_empty() {
        grammar.consent.challenge.clone()
    } else {
        model.consent.challenge.clone()
    };
    let auth = obj(vec![
        (
            "method",
            s(if needs_human { "consent_window" } else { "none" }),
        ),
        ("how_obtained", s(&challenge)),
        (
            "surface",
            s(&model
                .adapters
                .first()
                .map(|adapter| adapter.name.clone())
                .unwrap_or_default()),
        ),
        ("expires", s("unknown")),
    ]);
    let verification: Vec<Json> = model
        .predictions
        .iter()
        .map(|prediction| {
            obj(vec![
                ("id", s(&prediction.id)),
                ("kind", s(prediction.kind.label())),
                ("expect", prediction.expect.to_json()),
                (
                    "confirm_rule",
                    s(if prediction.kind.is_control() {
                        "the prediction is recorded and handed to the agent; the verifier never runs a control command (A3)"
                    } else {
                        "the device answers and the answer carries what the study expected"
                    }),
                ),
            ])
        })
        .collect();
    let note_citations = record.citations();
    let notes_ref = obj(vec![
        ("study", s(&record.id)),
        (
            "sources",
            Arr(record.sources.iter().map(|item| item.source.to_json()).collect()),
        ),
        (
            "citations",
            Arr(note_citations.iter().map(|item| s(item)).collect()),
        ),
    ]);
    let mut fields = match base {
        Obj(map) => map
            .iter()
            .map(|(key, item)| (key.clone(), item.clone()))
            .collect::<Vec<(String, Json)>>(),
        _ => Vec::new(),
    };
    fields.push(("class".to_owned(), s(&class)));
    fields.push(("auth".to_owned(), auth));
    fields.push(("steps".to_owned(), steps));
    fields.push(("verification".to_owned(), Arr(verification)));
    fields.push(("notes_ref".to_owned(), notes_ref));
    fields.push(("alternatives_reasons".to_owned(), Arr(reasons)));
    fields.push((
        "constraints".to_owned(),
        obj(vec![(
            "human_pairing_prompt",
            Bool(constraints.human_pairing_prompt),
        )]),
    ));
    fields.push((
        "statement".to_owned(),
        s("the plan carries the citations it was built on, and a constraint that changes the pick changes the recommended transport rather than only the order"),
    ));
    Ok(Obj(fields.into_iter().collect()))
}
