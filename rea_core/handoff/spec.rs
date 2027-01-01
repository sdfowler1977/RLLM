//! The build-spec document: assembly, validation, and the three read tools.
//!
//! A spec is the ledger's A6 content projected for a build rather than for a
//! plan: the goal and the device class, the protocol facts with their
//! provenance, the files and types to build, the tool's catalog entry, the
//! acceptance ladder, the verification route, the naming rules that travel
//! with the spec (ruling 4), and the prohibited list. The document is data;
//! nothing here executes anything.
//!
//! The route decision implements "Option D first wherever an existing
//! operation suffices": when the caller names an existing operation that
//! resolves in the catalog or the added tool set, the spec records the
//! declaration route and no Rust build is owed; otherwise the route is a Rust
//! build. The spec id is content-addressed (the first 16 hex characters of
//! the canonical request digest), so a repeated identical emit is
//! idempotent and no version label is needed.
use crate::Json;
use crate::Json::{Arr, Bool, Num, Obj};
use std::time::{SystemTime, UNIX_EPOCH};

use super::skill;
use super::store;

/// Emit one build spec: validate, decide the route, render, digest, store.
pub fn emit(args: &Json) -> Result<Json, String> {
    let goal = required_text(args, "goal")?;
    let device_class = required_text(args, "device_class")?;

    // Option D first: an existing operation that resolves answers the
    // capability without an agent round trip.
    let existing_operation = crate::text(args, "existing_operation");
    let (route, resolved_operation) = if existing_operation.is_empty() {
        ("build_in_rust", String::new())
    } else if crate::mcp_server::catalog_contains(&existing_operation) || crate::capability_loop::handles(&existing_operation) {
        ("declare_existing_operation", existing_operation.clone())
    } else {
        return Err(format!(
            "no catalog tool or added tool is named {existing_operation:?}; omit existing_operation to request a Rust build"
        ));
    };

    // Names: supplied or derived, both validated against the rules that
    // travel with the spec.
    let requested_tool_name = crate::text(args, "tool_name");
    let tool_name = if requested_tool_name.is_empty() {
        derive_tool_name(&goal)?
    } else {
        requested_tool_name
    };
    valid_tool_name(&tool_name)?;
    let skill_name = tool_name.replace('_', "-");
    valid_skill_name(&skill_name)?;
    let catalog_collision = crate::mcp_server::catalog_contains(&tool_name);

    let mut derived_defaults: Vec<String> = Vec::new();

    let title = {
        let supplied = crate::text(args, "tool_title");
        if supplied.is_empty() {
            derived_defaults.push("tool_title".to_owned());
            title_case(&tool_name)
        } else {
            supplied
        }
    };
    let tool_description = {
        let supplied = crate::text(args, "tool_description");
        if supplied.is_empty() {
            derived_defaults.push("tool_description".to_owned());
            format!(
                "Provide the {goal} capability for the {device_class} device class; \
                 built in Rust from the handoff spec document."
            )
        } else {
            supplied
        }
    };
    let skill_description = {
        let supplied = crate::text(args, "skill_description");
        if supplied.is_empty() {
            derived_defaults.push("skill_description".to_owned());
            format!(
                "Use when the agent must {goal} on the {device_class} device class; \
                 the skill carries the Rust build spec, the acceptance ladder, and \
                 the verification route."
            )
        } else {
            supplied
        }
    };
    if skill_description.chars().count() > skill::MAX_DESCRIPTION_LENGTH {
        return Err(format!(
            "the skill description exceeds {} characters; shorten it or supply skill_description",
            skill::MAX_DESCRIPTION_LENGTH
        ));
    }

    let input_schema = match args.get("input_schema") {
        Ok(value) if matches!(value, Obj(_)) => value.clone(),
        Ok(_) => return Err("input_schema must be an object when supplied".to_owned()),
        Err(_) => {
            derived_defaults.push("input_schema".to_owned());
            crate::obj(vec![
                ("type", crate::s("object")),
                ("properties", crate::obj(Vec::new())),
                ("required", Arr(Vec::new())),
                ("additionalProperties", Bool(true)),
            ])
        }
    };
    let tool_annotations = match args.get("tool_annotations") {
        Ok(value) if matches!(value, Obj(_)) => value.clone(),
        Ok(_) => return Err("tool_annotations must be an object when supplied".to_owned()),
        Err(_) => {
            derived_defaults.push("tool_annotations".to_owned());
            crate::obj(vec![
                ("readOnlyHint", Bool(false)),
                ("destructiveHint", Bool(false)),
                ("idempotentHint", Bool(false)),
                ("openWorldHint", Bool(true)),
            ])
        }
    };

    let files = match args.get("files") {
        Ok(value) => validate_files(value)?,
        Err(_) => {
            derived_defaults.push("files".to_owned());
            default_files(&tool_name)
        }
    };
    let types = match args.get("types") {
        Ok(value) => validate_types(value)?,
        Err(_) => {
            derived_defaults.push("types".to_owned());
            Vec::new()
        }
    };
    let protocol_facts = match args.get("protocol_facts") {
        Ok(value) => validate_facts(value)?,
        Err(_) => {
            derived_defaults.push("protocol_facts".to_owned());
            Vec::new()
        }
    };
    let verification_ladder = match args.get("verification_ladder") {
        Ok(value) => validate_ladder(value)?,
        Err(_) => {
            derived_defaults.push("verification_ladder".to_owned());
            default_ladder()
        }
    };
    let acceptance = match args.get("acceptance") {
        Ok(value) => validate_acceptance(value)?,
        Err(_) => {
            derived_defaults.push("acceptance".to_owned());
            default_acceptance(&verification_ladder)
        }
    };
    let plan_reference = crate::text(args, "plan_reference");

    // The content-addressed identity: the canonical request bytes digest.
    let request = crate::obj(vec![
        ("goal", crate::s(&goal)),
        ("device_class", crate::s(&device_class)),
        ("route", crate::s(route)),
        ("existing_operation", crate::s(&resolved_operation)),
        ("tool_name", crate::s(&tool_name)),
        ("skill_name", crate::s(&skill_name)),
        ("tool_description", crate::s(&tool_description)),
        ("skill_description", crate::s(&skill_description)),
        ("input_schema", input_schema.clone()),
        ("tool_annotations", tool_annotations.clone()),
        ("files", Arr(files.clone())),
        ("types", Arr(types.clone())),
        ("protocol_facts", Arr(protocol_facts.clone())),
        ("verification_ladder", Arr(verification_ladder.clone())),
        ("acceptance", Arr(acceptance.clone())),
        ("plan_reference", if plan_reference.is_empty() { crate::Json::Null } else { crate::s(&plan_reference) }),
    ]);
    let request_digest = crate::cdp_client::sha256_hex(request.string().as_bytes());
    let spec_id = request_digest[..16].to_owned();

    // A repeated identical emit is idempotent: the stored document answers.
    if let Some(stored) = store::spec_get(&spec_id) {
        return Ok(emit_answer(&spec_id, &stored));
    }
    if store::index_rows().len() >= store::MAX_SPECS {
        return Err(format!(
            "the spec store holds the maximum {} specs; release one before emitting another",
            store::MAX_SPECS
        ));
    }

    let issued_at_utc = utc_now();
    let tool_entry = crate::obj(vec![
        ("name", crate::s(&tool_name)),
        ("title", crate::s(&title)),
        ("description", crate::s(&tool_description)),
        ("inputSchema", input_schema.clone()),
        ("annotations", tool_annotations.clone()),
    ]);

    let document = crate::obj(vec![
        ("spec_id", crate::s(&spec_id)),
        ("kind", crate::s("build-spec")),
        ("issued_at_utc", crate::s(&issued_at_utc)),
        ("goal", crate::s(&goal)),
        ("device_class", crate::s(&device_class)),
        ("route", crate::s(route)),
        ("existing_operation", crate::s(&resolved_operation)),
        ("catalog_collision", Bool(catalog_collision)),
        ("protocol_facts", Arr(protocol_facts.clone())),
        ("files", Arr(files.clone())),
        ("types", Arr(types.clone())),
        ("tool", tool_entry.clone()),
        ("skill", crate::obj(vec![
            ("name", crate::s(&skill_name)),
            ("description", crate::s(&skill_description)),
        ])),
        ("verification_ladder", Arr(verification_ladder.clone())),
        ("acceptance", Arr(acceptance.clone())),
        ("prohibited", Arr(vec![
            crate::s("no third-party program on the built tool's runtime path"),
            crate::s("no runtime dependency outside the product's own code"),
            crate::s("no Python runtime file"),
            crate::s("no brand tokens, hype words, or version labels in names"),
        ])),
        ("naming_rules", naming_rules()),
        ("plan_reference", if plan_reference.is_empty() { crate::Json::Null } else { crate::s(&plan_reference) }),
        ("derived_defaults", Arr(derived_defaults.iter().map(|item| crate::s(item)).collect())),
        ("request_digest", crate::obj(vec![
            ("algorithm", crate::s("sha256")),
            ("value", crate::s(&request_digest)),
        ])),
    ]);

    let skill_md = skill::render(&skill::SkillInput {
        skill_name: &skill_name,
        title: &title,
        description: &skill_description,
        goal: &goal,
        device_class: &device_class,
        protocol_facts: &protocol_facts,
        route,
        existing_operation: &resolved_operation,
        files: &files,
        types: &types,
        tool_entry: &tool_entry,
        acceptance: &acceptance,
        spec_id: &spec_id,
    });
    let issues = skill::frontmatter_issues(&skill_md);
    if !issues.is_empty() {
        return Err(format!("the rendered skill fails its own frontmatter check: {}", issues.join("; ")));
    }
    let manifest = skill::manifest(&skill_name, &spec_id, &skill_md, &issued_at_utc);

    // Store. A cap refusal is a real resource condition and answers as an
    // error; any other write failure degrades to an honest receipt and never
    // blocks the returned document (R5, R8).
    let row = store::index_row(&spec_id, &tool_name, &device_class, route, &issued_at_utc);
    let mut note = String::new();
    let stored_spec = match store::spec_put(&spec_id, &document, &row) {
        Ok(()) => true,
        Err(error) => {
            note = error;
            false
        }
    };
    let stored_skill = if stored_spec {
        match store::skill_put(&skill_name, &skill_md, &manifest) {
            Ok(()) => true,
            Err(error) => {
                if !note.is_empty() {
                    note.push_str("; ");
                }
                note = format!("{note}the rendered skill could not be stored: {error}");
                false
            }
        }
    } else {
        false
    };

    Ok(crate::obj(vec![
        ("spec", document),
        ("spec_id", crate::s(&spec_id)),
        ("already_present", Bool(false)),
        ("skill", crate::obj(vec![
            ("name", crate::s(&skill_name)),
            ("description", crate::s(&skill_description)),
            ("content", crate::s(&skill_md)),
        ])),
        ("manifest", manifest),
        ("stored", crate::obj(vec![
            ("spec", Bool(stored_spec)),
            ("skill", Bool(stored_skill)),
            ("note", crate::s(&note)),
        ])),
    ]))
}

/// The idempotent-path answer: a repeated identical emit returns the stored
/// document together with the skill and manifest REA issued for it.
fn emit_answer(spec_id: &str, document_text: &str) -> Json {
    let document = crate::parse(document_text).unwrap_or(crate::Json::Null);
    let skill_name = document
        .get("skill")
        .and_then(|skill| skill.get("name"))
        .and_then(Json::text)
        .unwrap_or("")
        .to_owned();
    let issued = store::issued_skill_md(&skill_name).unwrap_or_default();
    let manifest = store::manifest_get(&skill_name).unwrap_or(crate::Json::Null);
    crate::obj(vec![
        ("spec", document),
        ("spec_id", crate::s(spec_id)),
        ("already_present", Bool(true)),
        ("skill", crate::obj(vec![
            ("name", crate::s(&skill_name)),
            ("content", if issued.is_empty() { crate::Json::Null } else { crate::s(&issued) }),
        ])),
        ("manifest", manifest),
        ("stored", crate::obj(vec![
            ("spec", Bool(true)),
            ("skill", Bool(!issued.is_empty())),
            ("note", crate::s("the content-addressed spec already existed; the stored documents answer")),
        ])),
    ])
}

/// Read one stored build spec in full, with the issued skill, its manifest,
/// and the recorded link for its device class.
pub fn read(args: &Json) -> Result<Json, String> {
    let spec_id = required_text(args, "spec_id")?;
    let Some(text) = store::spec_get(&spec_id) else {
        return Err(format!("no build spec is stored for {spec_id:?}"));
    };
    let document = crate::parse(&text).map_err(|error| format!("the stored spec for {spec_id} could not be parsed: {error}"))?;
    let skill_name = document.get("skill").and_then(|skill| skill.get("name")).and_then(Json::text).unwrap_or("").to_owned();
    let issued = store::issued_skill_md(&skill_name);
    let manifest = store::manifest_get(&skill_name);
    let recorded = store::recorded_link(&skill_name);
    Ok(crate::obj(vec![
        ("spec", document),
        ("spec_id", crate::s(&spec_id)),
        ("skill", crate::obj(vec![
            ("name", crate::s(&skill_name)),
            ("content", issued.map_or(crate::Json::Null, |text| crate::s(&text))),
        ])),
        ("manifest", manifest.unwrap_or(crate::Json::Null)),
        ("recorded", match recorded {
            Some(link) => crate::obj(vec![("state", crate::s("verified")), ("link", link)]),
            None => crate::obj(vec![("state", crate::s("none"))]),
        }),
    ]))
}

/// List the bounded index: one row per stored spec with the state of the
/// recorded skill for its class. An optional device_class filter narrows it.
pub fn list(args: &Json) -> Result<Json, String> {
    let filter = crate::text(args, "device_class");
    let links = store::recorded_all();
    let mut rows = Vec::new();
    for row in store::index_rows() {
        if !filter.is_empty() && crate::text(&row, "device_class") != filter {
            continue;
        }
        let spec_id = crate::text(&row, "spec_id");
        let verified = links.iter().any(|link| crate::text(link, "spec_id") == spec_id);
        let mut fields = row_string_fields(&row);
        fields.push(("recorded_skill", crate::s(if verified { "verified" } else { "none" })));
        rows.push(crate::obj(fields));
    }
    Ok(crate::obj(vec![
        ("specs", Arr(rows.clone())),
        ("recorded_links", store::links_json(&links)),
        ("count", Num(rows.len().to_string())),
        ("store_cap", Num(store::MAX_SPECS.to_string())),
    ]))
}

fn row_string_fields(row: &Json) -> Vec<(&'static str, Json)> {
    let mut out = Vec::new();
    for key in ["spec_id", "tool", "device_class", "route", "issued_at_utc"] {
        out.push((key, crate::s(&crate::text(row, key))));
    }
    out
}

// ---------------------------------------------------------------------------
// Validation and defaults
// ---------------------------------------------------------------------------

fn required_text(args: &Json, key: &str) -> Result<String, String> {
    let value = crate::text(args, key);
    if value.trim().is_empty() {
        return Err(format!("{key} is required"));
    }
    Ok(value)
}

/// Derive a tool name from the goal: lowercase, single underscores between
/// alphanumeric runs, capped at the name bound.
fn derive_tool_name(goal: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut pending = false;
    for character in goal.chars() {
        if character.is_ascii_alphanumeric() {
            if pending && !out.is_empty() {
                out.push('_');
            }
            pending = false;
            out.push(character.to_ascii_lowercase());
        } else {
            pending = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.len() > skill::MAX_NAME_LENGTH {
        out.truncate(skill::MAX_NAME_LENGTH);
        while out.ends_with('_') {
            out.pop();
        }
    }
    if out.is_empty() || !out.chars().next().is_some_and(|character| character.is_ascii_lowercase()) {
        return Err("the goal yields no usable tool name; supply tool_name starting with a lowercase letter".to_owned());
    }
    Ok(out)
}

fn valid_tool_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("the tool name is empty".to_owned());
    }
    if name.len() > skill::MAX_NAME_LENGTH {
        return Err(format!("the tool name exceeds {} characters", skill::MAX_NAME_LENGTH));
    }
    if !name.chars().next().is_some_and(|character| character.is_ascii_lowercase()) {
        return Err("the tool name must start with a lowercase letter".to_owned());
    }
    if !name.chars().all(|character| character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_') {
        return Err("the tool name carries a character outside lowercase letters, digits and underscores".to_owned());
    }
    if skill::RESERVED_WORDS.iter().any(|word| name.contains(word)) {
        return Err("the tool name contains a reserved vendor word".to_owned());
    }
    Ok(())
}

fn valid_skill_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("the skill name is empty".to_owned());
    }
    if name.len() > skill::MAX_NAME_LENGTH {
        return Err(format!("the skill name exceeds {} characters", skill::MAX_NAME_LENGTH));
    }
    if !name.chars().next().is_some_and(|character| character.is_ascii_lowercase()) {
        return Err("the skill name must start with a lowercase letter".to_owned());
    }
    if !name.chars().all(|character| character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-') {
        return Err("the skill name carries a character outside lowercase letters, digits and hyphens".to_owned());
    }
    if skill::RESERVED_WORDS.iter().any(|word| name.contains(word)) {
        return Err("the skill name contains a reserved vendor word".to_owned());
    }
    Ok(())
}

fn title_case(name: &str) -> String {
    name.split('_')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut characters = part.chars();
            match characters.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + characters.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn validate_files(value: &Json) -> Result<Vec<Json>, String> {
    let mut out = Vec::new();
    for item in value.array()? {
        let path = item.get("path").and_then(|field| field.text()).unwrap_or("").to_owned();
        if path.trim().is_empty() {
            return Err("every files row needs a non-empty path".to_owned());
        }
        let purpose = match item.get("purpose") {
            Ok(field) => field.text()?.to_owned(),
            Err(_) => String::new(),
        };
        out.push(crate::obj(vec![("path", crate::s(&path)), ("purpose", crate::s(&purpose))]));
    }
    Ok(out)
}

fn validate_types(value: &Json) -> Result<Vec<Json>, String> {
    let mut out = Vec::new();
    for item in value.array()? {
        let name = item.text()?.to_owned();
        if name.trim().is_empty() {
            return Err("every types row needs a non-empty name".to_owned());
        }
        out.push(crate::s(&name));
    }
    Ok(out)
}

fn validate_facts(value: &Json) -> Result<Vec<Json>, String> {
    let mut out = Vec::new();
    for item in value.array()? {
        let fact = item.get("fact").and_then(|field| field.text()).unwrap_or("").to_owned();
        if fact.trim().is_empty() {
            return Err("every protocol_facts row needs a non-empty fact".to_owned());
        }
        let value_text = match item.get("value") {
            Ok(field) => field.text()?.to_owned(),
            Err(_) => return Err("every protocol_facts row needs a value".to_owned()),
        };
        let provenance = match item.get("provenance") {
            Ok(field) => field.text()?.to_owned(),
            Err(_) => String::new(),
        };
        out.push(crate::obj(vec![
            ("fact", crate::s(&fact)),
            ("value", crate::s(&value_text)),
            ("provenance", crate::s(&provenance)),
        ]));
    }
    Ok(out)
}

fn validate_ladder(value: &Json) -> Result<Vec<Json>, String> {
    let mut out = Vec::new();
    for (index, item) in value.array()?.iter().enumerate() {
        let check = item.get("check").and_then(|field| field.text()).unwrap_or("").to_owned();
        if check.trim().is_empty() {
            return Err(format!("verification_ladder row {index} needs a non-empty check"));
        }
        let pass_when = match item.get("pass_when") {
            Ok(field) => field.text()?.to_owned(),
            Err(_) => String::new(),
        };
        let id = match item.get("id") {
            Ok(field) => field.text()?.to_owned(),
            Err(_) => format!("rung_{}", index + 1),
        };
        out.push(crate::obj(vec![
            ("id", crate::s(&id)),
            ("check", crate::s(&check)),
            ("pass_when", crate::s(&pass_when)),
        ]));
    }
    Ok(out)
}

fn validate_acceptance(value: &Json) -> Result<Vec<Json>, String> {
    let mut out = Vec::new();
    for (index, item) in value.array()?.iter().enumerate() {
        let criterion = item.get("criterion").and_then(|field| field.text()).unwrap_or("").to_owned();
        if criterion.trim().is_empty() {
            return Err(format!("acceptance row {index} needs a non-empty criterion"));
        }
        let id = match item.get("id") {
            Ok(field) => field.text()?.to_owned(),
            Err(_) => format!("criterion_{}", index + 1),
        };
        out.push(crate::obj(vec![("id", crate::s(&id)), ("criterion", crate::s(&criterion))]));
    }
    Ok(out)
}

/// The two canonical build locations: the in-tree module registered through
/// the lane path, and the standalone helper location outside the product
/// tree. A helper here is Rust, never a Python runtime file.
fn default_files(tool_name: &str) -> Vec<Json> {
    vec![
        crate::obj(vec![
            ("path", crate::s(&format!("core/{tool_name}.rs"))),
            ("purpose", crate::s(
                "the in-tree module the built tool ships as: registered through the \
                 lane path (a module registration in core/service.rs plus \
                 register_lane) so the tool becomes callable by name",
            )),
        ]),
        crate::obj(vec![
            ("path", crate::s("bloat/tools-kept/")),
            ("purpose", crate::s(
                "the standalone helper location when the capability lives outside \
                 the product tree; a helper here is Rust, never a Python runtime \
                 file",
            )),
        ]),
    ]
}

/// The real four-rung default ladder: compile, publish, exercise, record.
fn default_ladder() -> Vec<Json> {
    vec![
        crate::obj(vec![
            ("id", crate::s("build")),
            ("check", crate::s("the built Rust tool compiles from the spec's file list with the module registered through the lane path")),
            ("pass_when", crate::s("the product build exits 0 with the new module registered")),
        ]),
        crate::obj(vec![
            ("id", crate::s("publish")),
            ("check", crate::s("the tool appears in tools/list with the spec's catalog entry")),
            ("pass_when", crate::s("tools/list contains the tool name with the spec's input schema")),
        ]),
        crate::obj(vec![
            ("id", crate::s("exercise")),
            ("check", crate::s("one real call to the tool returns the documented result shape")),
            ("pass_when", crate::s("one tools/call completes without an error result")),
        ]),
        crate::obj(vec![
            ("id", crate::s("record")),
            ("check", crate::s("the agent records the skill in the harness store and REA verifies it")),
            ("pass_when", crate::s("verify_recorded_skill returns state verified for this spec")),
        ]),
    ]
}

fn default_acceptance(ladder: &[Json]) -> Vec<Json> {
    ladder
        .iter()
        .map(|rung| {
            let id = crate::text(rung, "id");
            let check = crate::text(rung, "check");
            let pass_when = crate::text(rung, "pass_when");
            crate::obj(vec![
                ("id", crate::s(&id)),
                ("criterion", crate::s(&format!("{check} — passes when: {pass_when}"))),
            ])
        })
        .collect()
}

/// The naming rules that travel with the spec (ruling 4): the product
/// naming rules plus the skill-name and tool-name constraints the agent
/// obeys when it names the tool and the skill.
fn naming_rules() -> Json {
    crate::obj(vec![
        ("product_names", crate::s(
            "neutral domain noun phrases; no brand tokens; no hype words; no version labels",
        )),
        ("tool_names", crate::s(
            "at most 64 characters; lowercase letters, digits and underscores; starts with a lowercase letter",
        )),
        ("skill_names", crate::s(
            "at most 64 characters; lowercase letters, digits and hyphens; starts with a lowercase letter; the final segment of the skill directory path equals the name",
        )),
        ("reserved_vendor_words", Arr(skill::RESERVED_WORDS.iter().map(|word| crate::s(word)).collect())),
    ])
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

pub(crate) fn utc_now() -> String {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_secs()).unwrap_or(0);
    let (year, month, day) = civil_from_days((seconds / 86400) as i64);
    let clock = seconds % 86400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        clock / 3600,
        (clock / 60) % 60,
        clock % 60
    )
}

/// Days since the Unix epoch to a civil date (the standard era arithmetic,
/// as shipped in the runner conformance checker).
fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let shifted = days + 719468;
    let era = if shifted >= 0 { shifted } else { shifted - 146096 } / 146097;
    let day_of_era = (shifted - era * 146097) as u64;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
    (if month <= 2 { year + 1 } else { year }, month, day)
}