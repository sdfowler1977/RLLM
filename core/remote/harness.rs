//! Remote control for RLLM harness policy, project directives, refinement,
//! format recovery, verification challenges, script review, reconstruction and
//! self-build commit permits.
use super::*;

const MAX_LIST: usize = 500;
const MAX_FIELD_BYTES: usize = 64 * 1024;

fn scalar(v: &Json, key: &str) -> String {
    match get(v, key) {
        Str(t) | Num(t) => t.clone(),
        Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn bound_text(value: &str) -> (String, bool) {
    if value.len() <= MAX_FIELD_BYTES {
        return (value.to_string(), false);
    }
    let end = value.floor_char_boundary(MAX_FIELD_BYTES);
    (value[..end].to_string(), true)
}

fn rule_section_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("rules".into(), "Universal rules".into()),
        ("decisions".into(), "Approvals and denials".into()),
    ]
}

fn all_section_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("rules".into(), "Universal rules".into()),
        ("decisions".into(), "Approvals and denials".into()),
        ("pools".into(), "Orchestration pools".into()),
        ("memory".into(), "Memory".into()),
    ]
}

fn scope_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("all".into(), "All operations".into()),
        ("read".into(), "Read-only tools".into()),
        ("write".into(), "Writing / side-effect tools".into()),
        ("network".into(), "Network operations".into()),
        ("model".into(), "Model requests".into()),
        ("tool".into(), "One exact tool name".into()),
    ]
}

fn decision_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("context".into(), "Context only (universal rules)".into()),
        ("ask".into(), "Ask for review".into()),
        ("allow".into(), "Allow matching operation".into()),
        ("deny".into(), "Deny matching operation".into()),
    ]
}

fn role_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("any".into(), "Any role".into()),
        ("orchestrator".into(), "Orchestrator".into()),
        ("builder".into(), "Builder".into()),
        ("auditor".into(), "Auditor".into()),
        ("researcher".into(), "Researcher".into()),
    ]
}

fn connection_options(st: &Json) -> Vec<(String, String)> {
    array(st, "profiles")
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let name = text(p, "name");
            let model = text(p, "model");
            let label = if name.is_empty() && model.is_empty() {
                format!("Connection #{}", i + 1)
            } else if model.is_empty() {
                name
            } else if name.is_empty() {
                model
            } else {
                format!("{name} · {model}")
            };
            (i.to_string(), label)
        })
        .collect()
}

fn subagent_connection_options(st: &Json) -> Vec<(String, String)> {
    array(st, "profiles")
        .iter()
        .enumerate()
        .filter(|(_, p)| crate::provider::allows(p, "subagent"))
        .map(|(i, p)| {
            let name = text(p, "name");
            let model = text(p, "model");
            let label = if model.is_empty() {
                name
            } else {
                format!("{name} · {model}")
            };
            (i.to_string(), label)
        })
        .collect()
}

fn agent_profile_options(st: &Json) -> Vec<(String, String)> {
    let mut out = vec![("none".into(), "No bound agent profile".into())];
    for (i, a) in array(st, "agents").iter().enumerate() {
        let name = text(a, "name");
        let role = harness_rules::role_binding_label(&text(a, "role"), &text(a, "sub_role"));
        out.push((
            i.to_string(),
            if name.is_empty() {
                format!("{role} · #{}", i + 1)
            } else {
                format!("{role} · {name}")
            },
        ));
    }
    out
}

fn move_direction_options(_st: &Json) -> Vec<(String, String)> {
    vec![("up".into(), "Move up (higher priority)".into()), ("down".into(), "Move down (lower priority)".into())]
}

fn memory_decision_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("accept".into(), "Save reviewed memory".into()),
        ("decline".into(), "Decline memory".into()),
    ]
}

fn verification_action_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("open".into(), "Open in host browser".into()),
        ("retry".into(), "Retry request now".into()),
        ("skip".into(), "Continue without this source".into()),
    ]
}

fn reconstruction_mode_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("file".into(), "Reproduce complete file bytes".into()),
        ("specification".into(), "Observed structural specification".into()),
        ("representation".into(), "Retained evidence representation bytes".into()),
        ("behaviour".into(), "Cited behavioural specification".into()),
        ("implement".into(), "Clean-room implementation".into()),
        ("clean_room".into(), "Clean-room feature rebuild".into()),
    ]
}

fn training_check_method_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("phrases".into(), "Required phrases (one per line)".into()),
        ("json_fields".into(), "Expected JSON Pointer fields".into()),
    ]
}

fn evaluation_method_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("phrases".into(), "Required phrases".into()),
        ("equals".into(), "Exact reply match".into()),
        ("sha256".into(), "Expected SHA-256 digest".into()),
        ("json".into(), "Exact JSON value".into()),
        ("json_fields".into(), "JSON Pointer fields".into()),
    ]
}

fn section_open_action(section: &str) -> Result<&'static str> {
    match section {
        "rules" => Ok("harness_rules"),
        "decisions" => Ok("harness_decisions"),
        "pools" => Ok("harness_pools"),
        "memory" => Ok("harness_memory"),
        _ => Err("Choose rules, decisions, pools or memory".into()),
    }
}

fn open_item_step(index_raw: &str) -> Result<Step> {
    let trimmed = index_raw.trim();
    if trimmed.is_empty() {
        Ok(bare("harness_item_new"))
    } else {
        let i = trimmed.parse::<usize>().map_err(|_| "Item index must be a nonnegative integer")?;
        Ok(bare(&format!("harness_item:{i}")))
    }
}

fn plan_rule_save(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let section = text(params, "section");
    let open = section_open_action(&section)?;
    let item_step = open_item_step(&scalar(params, "index"))?;
    let enabled = if get(params, "enabled") == &Null {
        true
    } else {
        boolean(params, "enabled")
    };
    let inputs = obj(vec![
        ("text", s(&text(params, "text"))),
        ("scope", s(&text(params, "scope"))),
        ("tool", s(&text(params, "tool"))),
        ("target", s(&text(params, "target"))),
        ("decision", s(&text(params, "decision"))),
        ("enabled", s(if enabled { "true" } else { "false" })),
    ]);
    Ok(vec![bare(open), item_step, step("harness_item_save", inputs)])
}

fn plan_pool_save(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let item_step = open_item_step(&scalar(params, "index"))?;
    let enabled = if get(params, "enabled") == &Null {
        true
    } else {
        boolean(params, "enabled")
    };
    let agent_profile = text(params, "agent_profile");
    let inputs = obj(vec![
        ("connection", s(&scalar(params, "connection_index"))),
        ("role", s(&text(params, "role"))),
        ("sub_role", s(&text(params, "sub_role"))),
        ("agent_profile", s(if agent_profile.is_empty() { "none" } else { &agent_profile })),
        ("count", s(&scalar(params, "count"))),
        ("paid_last_resort", s(if boolean(params, "paid_last_resort") { "true" } else { "false" })),
        ("enabled", s(if enabled { "true" } else { "false" })),
    ]);
    Ok(vec![bare("harness_pools"), item_step, step("harness_item_save", inputs)])
}

fn plan_memory_save(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let item_step = open_item_step(&scalar(params, "index"))?;
    let enabled = if get(params, "enabled") == &Null {
        true
    } else {
        boolean(params, "enabled")
    };
    let inputs = obj(vec![
        ("text", s(&text(params, "text"))),
        ("interpretation", s(&text(params, "interpretation"))),
        ("enabled", s(if enabled { "true" } else { "false" })),
    ]);
    Ok(vec![bare("harness_memory"), item_step, step("harness_item_save", inputs)])
}

fn plan_item_move(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let open = section_open_action(&text(params, "section"))?;
    let idx = scalar(params, "index");
    let dir = if text(params, "direction") == "up" {
        "harness_item_up"
    } else {
        "harness_item_down"
    };
    Ok(vec![bare(open), bare(&format!("harness_item:{idx}")), bare(dir)])
}

fn plan_item_archive(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let open = section_open_action(&text(params, "section"))?;
    let idx = scalar(params, "index");
    Ok(vec![bare(open), bare(&format!("harness_item:{idx}")), bare("harness_item_archive")])
}

fn plan_project_save(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("harness_project"),
        step("harness_project_save", obj(vec![("project_text", s(&text(params, "project_text")))])),
    ])
}

fn plan_loop_save(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let inputs = obj(vec![
        ("enabled", s(if boolean(params, "enabled") { "true" } else { "false" })),
        ("locked", s(if boolean(params, "locked") { "true" } else { "false" })),
        ("minutes", s(&scalar(params, "minutes"))),
        ("instructions", s(&text(params, "instructions"))),
    ]);
    Ok(vec![bare("harness_loop"), step("harness_loop_save", inputs)])
}

fn plan_goal_save(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let inputs = obj(vec![
        ("enabled", s(if boolean(params, "enabled") { "true" } else { "false" })),
        ("locked", s(if boolean(params, "locked") { "true" } else { "false" })),
        ("objective", s(&text(params, "objective"))),
    ]);
    Ok(vec![bare("harness_goal"), step("harness_goal_save", inputs)])
}

fn plan_verify_save(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let inputs = obj(vec![
        ("enabled", s(if boolean(params, "enabled") { "true" } else { "false" })),
        ("locked", s(if boolean(params, "locked") { "true" } else { "false" })),
        ("connection", s(&scalar(params, "connection_index"))),
    ]);
    Ok(vec![bare("harness_verify"), step("harness_verify_save", inputs)])
}

fn plan_memory_decide(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let act = if text(params, "decision") == "accept" {
        "harness_memory_accept"
    } else {
        "harness_memory_decline"
    };
    Ok(vec![bare("harness_memory_review"), bare(act)])
}

fn plan_conflict_reply(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![step(
        "harness_conflict_reply",
        obj(vec![("clarification", s(&text(params, "clarification")))]),
    )])
}

fn plan_report_retry(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("harness_report_retry")])
}

fn plan_format_review(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("format_review")])
}

fn plan_format_correction(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("format_correction")])
}

fn plan_verification_toggle(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("toggle_verification")])
}

fn plan_verification_respond(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let act = match text(params, "action").as_str() {
        "open" => "verification_open",
        "retry" => "verification_retry",
        "skip" => "verification_skip",
        _ => return Err("Choose open, retry or skip".into()),
    };
    Ok(vec![bare(act)])
}

fn plan_script_check(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("script_check"),
        step("manual_tool", obj(vec![("path", s(&text(params, "path")))])),
    ])
}

fn plan_script_run(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("script_run"),
        step("manual_tool", obj(vec![("path", s(&text(params, "path")))])),
    ])
}

fn plan_self_commit_review(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mut fields = vec![
        ("binary", s(&text(params, "binary"))),
        ("revision", s(&text(params, "revision"))),
        ("journal", s(&text(params, "journal"))),
        ("review_confirmed", Bool(boolean(params, "review_confirmed"))),
    ];
    let parent = text(params, "parent");
    if !parent.is_empty() {
        fields.push(("parent", s(&parent)));
    }
    Ok(vec![step("self_commit_review", obj(fields))])
}

fn plan_reconstruction_prepare(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let inputs = obj(vec![
        ("record", s(&text(params, "record"))),
        ("snapshot", s(&scalar(params, "snapshot"))),
        ("node", s(&scalar(params, "node"))),
        ("mode", s(&text(params, "mode"))),
        ("output", s(&text(params, "output"))),
    ]);
    Ok(vec![bare("reconstruction_new"), step("reconstruction_prepare", inputs)])
}

fn plan_refine(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mut inputs = obj(vec![]);
    for key in [
        "task",
        "response_check_method",
        "response_checks",
        "evaluation_task",
        "evaluation_method",
        "evaluation_checks",
        "evaluation_task_2",
        "evaluation_method_2",
        "evaluation_checks_2",
    ] {
        let v = text(params, key);
        if !v.is_empty() {
            put(&mut inputs, key, s(&v));
        }
    }
    if get(params, "refinement_rounds") != &Null {
        put(&mut inputs, "refinement_rounds", s(&scalar(params, "refinement_rounds")));
    }
    if get(params, "reuse_lessons") != &Null {
        put(&mut inputs, "reuse_lessons", Bool(boolean(params, "reuse_lessons")));
    }
    Ok(vec![step("refine", inputs)])
}

fn plan_refinement_adopt(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("refinement_review"), bare("refinement_adopt")])
}

fn plan_refinement_discard(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("refinement_discard_review"), bare("refinement_discard")])
}

// ---------------------------------------------------------------- commands

static RULE_SAVE_PARAMS: &[Param] = &[
    Param { key: "section", label: "Section", kind: Kind::Choice(rule_section_options), required: true },
    Param { key: "index", label: "Existing item index (blank for new)", kind: Kind::Text, required: false },
    Param { key: "text", label: "Exact rule text", kind: Kind::Multiline, required: true },
    Param { key: "scope", label: "Applies to", kind: Kind::Choice(scope_options), required: true },
    Param { key: "tool", label: "Exact tool name (when Applies to = tool)", kind: Kind::Text, required: false },
    Param { key: "target", label: "Target path or URL prefix (optional)", kind: Kind::Text, required: false },
    Param { key: "decision", label: "Enforcement", kind: Kind::Choice(decision_options), required: true },
    Param { key: "enabled", label: "Enabled", kind: Kind::Check, required: false },
];

static POOL_SAVE_PARAMS: &[Param] = &[
    Param { key: "index", label: "Existing pool index (blank for new)", kind: Kind::Text, required: false },
    Param { key: "connection_index", label: "Model connection", kind: Kind::Choice(connection_options), required: false },
    Param { key: "role", label: "Role", kind: Kind::Choice(role_options), required: true },
    Param { key: "sub_role", label: "Sub-role (optional, Role:Sub)", kind: Kind::Text, required: false },
    Param { key: "agent_profile", label: "Bound agent profile", kind: Kind::Choice(agent_profile_options), required: false },
    Param { key: "count", label: "Model seat cap", kind: Kind::Number(1, 64), required: true },
    Param { key: "paid_last_resort", label: "Paid last resort only", kind: Kind::Check, required: false },
    Param { key: "enabled", label: "Enabled", kind: Kind::Check, required: false },
];

static MEMORY_SAVE_PARAMS: &[Param] = &[
    Param { key: "index", label: "Existing memory index (blank for new)", kind: Kind::Text, required: false },
    Param { key: "text", label: "Exact memory text", kind: Kind::Multiline, required: true },
    Param { key: "interpretation", label: "Optional interpretation", kind: Kind::Multiline, required: false },
    Param { key: "enabled", label: "Enabled", kind: Kind::Check, required: false },
];

static ITEM_MOVE_PARAMS: &[Param] = &[
    Param { key: "section", label: "Section", kind: Kind::Choice(all_section_options), required: true },
    Param { key: "index", label: "Item index", kind: Kind::Number(0, 63), required: true },
    Param { key: "direction", label: "Direction", kind: Kind::Choice(move_direction_options), required: true },
];

static ITEM_ARCHIVE_PARAMS: &[Param] = &[
    Param { key: "section", label: "Section", kind: Kind::Choice(all_section_options), required: true },
    Param { key: "index", label: "Item index", kind: Kind::Number(0, 63), required: true },
];

static PROJECT_SAVE_PARAMS: &[Param] = &[
    Param { key: "project_text", label: "Additional project instructions", kind: Kind::Multiline, required: false },
];

static LOOP_SAVE_PARAMS: &[Param] = &[
    Param { key: "enabled", label: "Enabled", kind: Kind::Check, required: false },
    Param { key: "locked", label: "Locked against /loop", kind: Kind::Check, required: false },
    Param { key: "minutes", label: "Timer in minutes", kind: Kind::Number(1, 10080), required: true },
    Param { key: "instructions", label: "Loop instructions", kind: Kind::Multiline, required: false },
];

static GOAL_SAVE_PARAMS: &[Param] = &[
    Param { key: "enabled", label: "Enabled", kind: Kind::Check, required: false },
    Param { key: "locked", label: "Locked against /goal", kind: Kind::Check, required: false },
    Param { key: "objective", label: "Project objective", kind: Kind::Multiline, required: false },
];

static VERIFY_SAVE_PARAMS: &[Param] = &[
    Param { key: "enabled", label: "Enabled", kind: Kind::Check, required: false },
    Param { key: "locked", label: "Locked", kind: Kind::Check, required: false },
    Param { key: "connection_index", label: "Verification sub-agent connection", kind: Kind::Choice(subagent_connection_options), required: false },
];

static MEMORY_DECIDE_PARAMS: &[Param] = &[
    Param { key: "decision", label: "Decision", kind: Kind::Choice(memory_decision_options), required: true },
];

static CONFLICT_REPLY_PARAMS: &[Param] = &[
    Param { key: "clarification", label: "Clarification for this conflict", kind: Kind::Multiline, required: true },
];

static VERIFICATION_RESPOND_PARAMS: &[Param] = &[
    Param { key: "action", label: "Verification action", kind: Kind::Choice(verification_action_options), required: true },
];

static SCRIPT_PATH_PARAMS: &[Param] = &[
    Param { key: "path", label: "Workspace script path", kind: Kind::Path, required: true },
];

static SELF_COMMIT_PARAMS: &[Param] = &[
    Param { key: "binary", label: "Built binary path", kind: Kind::Path, required: true },
    Param { key: "revision", label: "Journalled revision digest", kind: Kind::Text, required: true },
    Param { key: "journal", label: "Journal file path", kind: Kind::Path, required: true },
    Param { key: "parent", label: "Parent revision (optional)", kind: Kind::Text, required: false },
    Param { key: "review_confirmed", label: "Review confirmed", kind: Kind::Check, required: true },
];

static RECONSTRUCTION_PARAMS: &[Param] = &[
    Param { key: "record", label: "Observation record ID", kind: Kind::Text, required: true },
    Param { key: "snapshot", label: "Snapshot index", kind: Kind::Number(0, 1), required: true },
    Param { key: "node", label: "Observed node index", kind: Kind::Number(0, 499), required: true },
    Param { key: "mode", label: "Reconstruction mode", kind: Kind::Choice(reconstruction_mode_options), required: true },
    Param { key: "output", label: "New workspace output filename", kind: Kind::Text, required: true },
];

static REFINE_PARAMS: &[Param] = &[
    Param { key: "task", label: "Refinement task (optional; uses draft or last message)", kind: Kind::Multiline, required: false },
    Param { key: "response_check_method", label: "Response check method", kind: Kind::Choice(training_check_method_options), required: false },
    Param { key: "response_checks", label: "Response checks", kind: Kind::Multiline, required: false },
    Param { key: "refinement_rounds", label: "Refinement rounds", kind: Kind::Number(1, i64::MAX), required: false },
    Param { key: "reuse_lessons", label: "Reuse prior lessons", kind: Kind::Check, required: false },
    Param { key: "evaluation_task", label: "Separate evaluation task 1", kind: Kind::Multiline, required: false },
    Param { key: "evaluation_method", label: "Evaluation 1 check method", kind: Kind::Choice(evaluation_method_options), required: false },
    Param { key: "evaluation_checks", label: "Evaluation 1 expected checks", kind: Kind::Multiline, required: false },
    Param { key: "evaluation_task_2", label: "Separate evaluation task 2", kind: Kind::Multiline, required: false },
    Param { key: "evaluation_method_2", label: "Evaluation 2 check method", kind: Kind::Choice(evaluation_method_options), required: false },
    Param { key: "evaluation_checks_2", label: "Evaluation 2 expected checks", kind: Kind::Multiline, required: false },
];

static COMMANDS: &[Command] = &[
    Command {
        id: "harness.rule_save",
        title: "Save harness rule or decision",
        scope: Scope::Configure,
        params: RULE_SAVE_PARAMS,
        plan: plan_rule_save,
        covers: &["harness_rules", "harness_decisions", "harness_item_new", "harness_item:*", "harness_item_save"],
    },
    Command {
        id: "harness.pool_save",
        title: "Save orchestration pool",
        scope: Scope::Configure,
        params: POOL_SAVE_PARAMS,
        plan: plan_pool_save,
        covers: &["harness_pools", "harness_item_new", "harness_item:*", "harness_item_save"],
    },
    Command {
        id: "harness.memory_save",
        title: "Save memory item",
        scope: Scope::Configure,
        params: MEMORY_SAVE_PARAMS,
        plan: plan_memory_save,
        covers: &["harness_memory", "harness_item_new", "harness_item:*", "harness_item_save"],
    },
    Command {
        id: "harness.item_move",
        title: "Reorder harness item",
        scope: Scope::Configure,
        params: ITEM_MOVE_PARAMS,
        plan: plan_item_move,
        covers: &["harness_item_up", "harness_item_down", "harness_item:*"],
    },
    Command {
        id: "harness.item_archive",
        title: "Archive harness item",
        scope: Scope::Configure,
        params: ITEM_ARCHIVE_PARAMS,
        plan: plan_item_archive,
        covers: &["harness_item_archive", "harness_item:*"],
    },
    Command {
        id: "harness.project_save",
        title: "Save project instructions",
        scope: Scope::Configure,
        params: PROJECT_SAVE_PARAMS,
        plan: plan_project_save,
        covers: &["harness_project", "harness_project_save"],
    },
    Command {
        id: "harness.loop_save",
        title: "Save project loop",
        scope: Scope::Configure,
        params: LOOP_SAVE_PARAMS,
        plan: plan_loop_save,
        covers: &["harness_loop", "harness_loop_save"],
    },
    Command {
        id: "harness.goal_save",
        title: "Save project goal",
        scope: Scope::Configure,
        params: GOAL_SAVE_PARAMS,
        plan: plan_goal_save,
        covers: &["harness_goal", "harness_goal_save"],
    },
    Command {
        id: "harness.verify_save",
        title: "Save verification check",
        scope: Scope::Configure,
        params: VERIFY_SAVE_PARAMS,
        plan: plan_verify_save,
        covers: &["harness_verify", "harness_verify_save"],
    },
    Command {
        id: "harness.memory_decide",
        title: "Review pending memory observation",
        scope: Scope::Approve,
        params: MEMORY_DECIDE_PARAMS,
        plan: plan_memory_decide,
        covers: &["harness_memory_review", "harness_memory_accept", "harness_memory_decline"],
    },
    Command {
        id: "harness.conflict_reply",
        title: "Clarify rule conflict",
        scope: Scope::Approve,
        params: CONFLICT_REPLY_PARAMS,
        plan: plan_conflict_reply,
        covers: &["harness_conflict_reply"],
    },
    Command {
        id: "harness.report_retry",
        title: "Retry refused harness report",
        scope: Scope::Operate,
        params: &[],
        plan: plan_report_retry,
        covers: &["harness_report_retry"],
    },
    Command {
        id: "harness.format_review",
        title: "Review recovered tool request",
        scope: Scope::Approve,
        params: &[],
        plan: plan_format_review,
        covers: &["format_review"],
    },
    Command {
        id: "harness.format_correction",
        title: "Request format correction",
        scope: Scope::Operate,
        params: &[],
        plan: plan_format_correction,
        covers: &["format_correction"],
    },
    Command {
        id: "harness.verification_toggle",
        title: "Toggle automatic website verification",
        scope: Scope::Configure,
        params: &[],
        plan: plan_verification_toggle,
        covers: &["toggle_verification"],
    },
    Command {
        id: "harness.verification_respond",
        title: "Respond to website verification",
        scope: Scope::Approve,
        params: VERIFICATION_RESPOND_PARAMS,
        plan: plan_verification_respond,
        covers: &["verification_open", "verification_retry", "verification_skip", "verification_*"],
    },
    Command {
        id: "harness.script_check",
        title: "Check workspace script syntax",
        scope: Scope::Operate,
        params: SCRIPT_PATH_PARAMS,
        plan: plan_script_check,
        covers: &["script_check"],
    },
    Command {
        id: "harness.script_run",
        title: "Prepare workspace script run",
        scope: Scope::Operate,
        params: SCRIPT_PATH_PARAMS,
        plan: plan_script_run,
        covers: &["script_run"],
    },
    Command {
        id: "harness.self_commit_review",
        title: "Issue self-build commit permit",
        scope: Scope::Admin,
        params: SELF_COMMIT_PARAMS,
        plan: plan_self_commit_review,
        covers: &["self_commit_review"],
    },
    Command {
        id: "harness.reconstruction_prepare",
        title: "Prepare evidence-linked reconstruction",
        scope: Scope::Operate,
        params: RECONSTRUCTION_PARAMS,
        plan: plan_reconstruction_prepare,
        covers: &["reconstruction_new", "reconstruction_prepare"],
    },
    Command {
        id: "harness.refine",
        title: "Start agent refinement",
        scope: Scope::Operate,
        params: REFINE_PARAMS,
        plan: plan_refine,
        covers: &["refine"],
    },
    Command {
        id: "harness.refinement_adopt",
        title: "Adopt saved refinement",
        scope: Scope::Configure,
        params: &[],
        plan: plan_refinement_adopt,
        covers: &["refinement_review", "refinement_adopt"],
    },
    Command {
        id: "harness.refinement_discard",
        title: "Discard saved refinement",
        scope: Scope::Configure,
        params: &[],
        plan: plan_refinement_discard,
        covers: &["refinement_discard_review", "refinement_discard"],
    },
];

static VIEWS: &[&str] = &[
    "harness_settings",
    "harness_list",
    "review",
    "formats",
];

static INTERNAL: &[(&str, &str)] = &[
    ("loop_due", "Timer-driven host callback firing a due project loop"),
    ("turn_protection", "Platform callback reporting lost background turn protection"),
    ("verification_return", "Platform callback when returning from the external verification browser"),
    ("verification_unavailable", "Platform callback when the host cannot launch the default browser"),
];

// -------------------------------------------------------------- projection

fn project_rule_row(index: usize, row: &Json) -> Json {
    let (body, truncated) = bound_text(&text(row, "text"));
    let mut out = obj(vec![
        ("index", Num(index.to_string())),
        ("id", s(&text(row, "id"))),
        ("text", s(&body)),
        ("scope", s(&text(row, "scope"))),
        ("tool", s(&text(row, "tool"))),
        ("target", s(&text(row, "target"))),
        ("decision", s(&text(row, "decision"))),
        ("enabled", Bool(get(row, "enabled") != &Bool(false) && !boolean(row, "archived"))),
        ("archived", Bool(boolean(row, "archived"))),
    ]);
    if truncated {
        put(&mut out, "truncated", Bool(true));
    }
    out
}

fn project_pool_row(index: usize, row: &Json) -> Json {
    let profile = get(row, "profile");
    let role = text(row, "role");
    let sub_role = text(row, "sub_role");
    obj(vec![
        ("index", Num(index.to_string())),
        ("id", s(&text(row, "id"))),
        ("role", s(if role.is_empty() { "any" } else { &role })),
        ("sub_role", s(&sub_role)),
        ("role_label", s(&harness_rules::role_binding_label(&role, &sub_role))),
        ("connection_index", s(&scalar(row, "connection"))),
        ("agent_profile", s(&scalar(row, "agent_profile"))),
        ("count", Num(number(row, "count").max(1).to_string())),
        ("paid_last_resort", Bool(boolean(row, "paid_last_resort"))),
        ("profile_name", s(&text(profile, "name"))),
        ("profile_model", s(&text(profile, "model"))),
        ("enabled", Bool(get(row, "enabled") != &Bool(false) && !boolean(row, "archived"))),
        ("archived", Bool(boolean(row, "archived"))),
    ])
}

fn project_memory_row(index: usize, row: &Json) -> Json {
    let (body, body_trunc) = bound_text(&text(row, "text"));
    let (interp, interp_trunc) = bound_text(&text(row, "interpretation"));
    let (quote, quote_trunc) = bound_text(&text(row, "source_quote"));
    let (obs, obs_trunc) = bound_text(&text(row, "model_observation"));
    let mut out = obj(vec![
        ("index", Num(index.to_string())),
        ("id", s(&text(row, "id"))),
        ("text", s(&body)),
        ("interpretation", s(&interp)),
        ("origin", s(&text(row, "origin"))),
        ("source_quote", s(&quote)),
        ("model_observation", s(&obs)),
        ("enabled", Bool(get(row, "enabled") != &Bool(false) && !boolean(row, "archived"))),
        ("archived", Bool(boolean(row, "archived"))),
    ]);
    if body_trunc || interp_trunc || quote_trunc || obs_trunc {
        put(&mut out, "truncated", Bool(true));
    }
    out
}

fn project_project_record(st: &Json) -> Json {
    let policy = get(st, "harness_policy");
    let root = get(st, "approval_root");
    let identity = get(st, "approval_root_identity");
    let rec = array(policy, "projects")
        .into_iter()
        .find(|r| get(r, "root") == root && get(r, "identity") == identity)
        .unwrap_or(Null);
    let (project_text, text_trunc) = bound_text(&text(&rec, "text"));
    let loop_spec = get(&rec, "loop");
    let (loop_instructions, loop_trunc) = bound_text(&text(loop_spec, "instructions"));
    let goal_spec = get(&rec, "goal");
    let (goal_objective, goal_trunc) = bound_text(&text(goal_spec, "objective"));
    let verify_spec = get(&rec, "verify");

    let sources: Vec<Json> = array(st, "harness_project")
        .into_iter()
        .take(MAX_LIST)
        .map(|src| {
            let (content, t) = bound_text(&text(&src, "text"));
            let mut item = obj(vec![
                ("name", s(&text(&src, "name"))),
                ("text", s(&content)),
                ("error", s(&text(&src, "error"))),
            ]);
            if t {
                put(&mut item, "truncated", Bool(true));
            }
            item
        })
        .collect();

    let loop_minutes = scalar(loop_spec, "minutes");
    let mut out = obj(vec![
        ("workspace", s(&text(st, "approval_root"))),
        ("project_text", s(&project_text)),
        ("sources", Arr(sources)),
        (
            "loop",
            obj(vec![
                ("enabled", Bool(boolean(loop_spec, "enabled"))),
                ("locked", Bool(boolean(loop_spec, "locked"))),
                ("minutes", s(if loop_minutes.is_empty() { "3" } else { &loop_minutes })),
                ("instructions", s(&loop_instructions)),
                ("truncated", Bool(loop_trunc)),
            ]),
        ),
        (
            "goal",
            obj(vec![
                ("enabled", Bool(boolean(goal_spec, "enabled"))),
                ("locked", Bool(boolean(goal_spec, "locked"))),
                ("objective", s(&goal_objective)),
                ("truncated", Bool(goal_trunc)),
            ]),
        ),
        (
            "verify",
            obj(vec![
                ("enabled", Bool(boolean(verify_spec, "enabled"))),
                ("locked", Bool(boolean(verify_spec, "locked"))),
                ("connection_index", s(&text(verify_spec, "connection"))),
            ]),
        ),
    ]);
    if text_trunc {
        put(&mut out, "truncated", Bool(true));
    }
    out
}

fn project(st: &Json) -> Json {
    let policy = get(st, "harness_policy");
    let raw_rules = array(policy, "rules");
    let raw_decisions = array(policy, "decisions");
    let raw_pools = array(policy, "pools");
    let raw_memory = array(policy, "memory");

    let rules: Vec<Json> = raw_rules.iter().enumerate().take(MAX_LIST).map(|(i, r)| project_rule_row(i, r)).collect();
    let decisions: Vec<Json> = raw_decisions.iter().enumerate().take(MAX_LIST).map(|(i, r)| project_rule_row(i, r)).collect();
    let pools: Vec<Json> = raw_pools.iter().enumerate().take(MAX_LIST).map(|(i, r)| project_pool_row(i, r)).collect();
    let memory: Vec<Json> = raw_memory.iter().enumerate().take(MAX_LIST).map(|(i, r)| project_memory_row(i, r)).collect();

    let memory_pending = if get(st, "harness_memory_pending") == &Null {
        Null
    } else {
        let m = get(st, "harness_memory_pending");
        let (quote, qt) = bound_text(&text(m, "source_quote"));
        let (obs, ot) = bound_text(&text(m, "model_observation"));
        let (interp, it) = bound_text(&text(m, "interpretation"));
        let mut o = obj(vec![
            ("id", s(&text(m, "id"))),
            ("source_quote", s(&quote)),
            ("model_observation", s(&obs)),
            ("interpretation", s(&interp)),
        ]);
        if qt || ot || it {
            put(&mut o, "truncated", Bool(true));
        }
        o
    };

    let conflict = if get(st, "harness_conflict") == &Null {
        Null
    } else {
        let c = get(st, "harness_conflict");
        let (quote, qt) = bound_text(&text(c, "quote"));
        let mut o = obj(vec![
            ("id", s(&text(c, "id"))),
            ("source", s(&text(c, "source"))),
            ("quote", s(&quote)),
            ("rule_id", s(&text(get(c, "rule"), "id"))),
            ("rule_text", s(&text(get(c, "rule"), "text"))),
        ]);
        if qt {
            put(&mut o, "truncated", Bool(true));
        }
        o
    };

    let refusal = if get(st, "harness_refusal") == &Null {
        Null
    } else {
        pick(get(st, "harness_refusal"), &["reason", "raw_captured", "retried"])
    };

    let refinement = if get(st, "refinement_pending") == &Null {
        Null
    } else {
        let r = get(st, "refinement_pending");
        let (comp, ct) = bound_text(&text(r, "composition"));
        let (ev, et) = bound_text(&text(r, "evidence"));
        let mut o = obj(vec![
            ("agent", s(&text(get(r, "agent"), "name"))),
            ("task", s(&text(r, "task"))),
            ("phase", s(&text(r, "phase"))),
            ("composition", s(&comp)),
            ("evidence", s(&ev)),
        ]);
        if ct || et {
            put(&mut o, "truncated", Bool(true));
        }
        o
    };

    let verification_wait = if get(st, "verification_wait") == &Null {
        Null
    } else {
        let w = get(st, "verification_wait");
        obj(vec![
            ("url", s(&text(w, "url"))),
            ("launched", Bool(boolean(st, "verification_launched"))),
        ])
    };

    let pending = if get(st, "pending") == &Null {
        Null
    } else {
        obj(vec![
            ("tool", s(&text(get(st, "pending"), "tool"))),
            ("format_review", Bool(boolean(get(st, "pending"), "format_review"))),
        ])
    };

    obj(vec![
        ("busy", Bool(boolean(st, "busy"))),
        ("notice", s(&text(st, "notice"))),
        ("notice_error", Bool(boolean(st, "notice_error"))),
        ("pending", pending),
        ("rules", Arr(rules)),
        ("rules_total", Num(raw_rules.len().to_string())),
        ("decisions", Arr(decisions)),
        ("decisions_total", Num(raw_decisions.len().to_string())),
        ("pools", Arr(pools)),
        ("pools_total", Num(raw_pools.len().to_string())),
        ("memory", Arr(memory)),
        ("memory_total", Num(raw_memory.len().to_string())),
        ("project", project_project_record(st)),
        ("memory_pending", memory_pending),
        ("conflict", conflict),
        ("refusal", refusal),
        ("format_review_available", Bool(tool_format::review_available(st))),
        ("format_correction_available", Bool(tool_format::available(st))),
        ("automatic_verification", Bool(web_verification::enabled(st))),
        ("verification_wait", verification_wait),
        ("refinement_pending", refinement),
        ("api_formats", Arr(vec![
            s("Chat completions · /v1/chat/completions"),
            s("Server chat · /api/chat"),
            s("Messages · /v1/messages"),
            s("Generate content · model endpoint"),
        ])),
    ])
}

// ----------------------------------------------------------------- screen

fn list_section_screen(sc: &Screen, section: &str, title: &str) -> Json {
    let items = array(sc.data, section);
    let mut rows = Vec::new();
    match section {
        "pools" => rows.push(form_button("Add pool", "harness.pool_save", &[])),
        "memory" => rows.push(form_button("Add memory", "harness.memory_save", &[])),
        _ => rows.push(form_button("Add item", "harness.rule_save", &[("section", section)])),
    }
    for item in &items {
        let idx = scalar(item, "index");
        let off = if boolean(item, "enabled") { "" } else { "Off · " };
        let summary = if section == "pools" {
            format!(
                "{off}{} · {} · seats {}",
                text(item, "role_label"),
                text(item, "profile_model"),
                scalar(item, "count")
            )
        } else {
            let preview: String = text(item, "text").chars().take(64).collect();
            format!("{off}#{} · {preview}", number(item, "index") + 1)
        };
        rows.push(view(&summary, "harness", &format!("{section}_item"), &idx));
    }
    rows.push(rc_button("Back", "rc_back"));
    pills(title, rows)
}

fn item_detail_screen(sc: &Screen, section: &str, idx_str: &str) -> Json {
    let idx = idx_str.parse::<usize>().unwrap_or(usize::MAX);
    let items = array(sc.data, section);
    let Some(item) = items.iter().find(|r| number(r, "index") == idx) else {
        return card("Harness item", &[("Status", "Item not found".into())], vec![]);
    };
    let mut details = vec![
        ("Rank", format!("#{}", idx + 1)),
        ("Status", if boolean(item, "enabled") { "Enabled".into() } else { "Archived / off".into() }),
    ];
    if section == "pools" {
        details.push(("Role", text(item, "role_label")));
        details.push(("Model", format!("{} · {}", text(item, "profile_name"), text(item, "profile_model"))));
        details.push(("Seat cap", scalar(item, "count")));
        details.push(("Tier", if boolean(item, "paid_last_resort") { "Paid last resort".into() } else { "Free tier".into() }));
    } else {
        details.push(("Text", text(item, "text")));
        if section == "memory" {
            if !text(item, "interpretation").is_empty() {
                details.push(("Interpretation", text(item, "interpretation")));
            }
            if !text(item, "origin").is_empty() {
                details.push(("Origin", text(item, "origin")));
            }
        } else {
            details.push(("Applies to", text(item, "scope")));
            if !text(item, "tool").is_empty() {
                details.push(("Tool", text(item, "tool")));
            }
            if !text(item, "target").is_empty() {
                details.push(("Target", text(item, "target")));
            }
            details.push(("Enforcement", text(item, "decision")));
        }
    }
    let mut actions = vec![
        view("Edit", "harness", &format!("{section}_edit"), idx_str),
        call("Move up", "harness.item_move", &[("section", section), ("index", idx_str), ("direction", "up")]),
        call("Move down", "harness.item_move", &[("section", section), ("index", idx_str), ("direction", "down")]),
        call("Archive", "harness.item_archive", &[("section", section), ("index", idx_str)]),
    ];
    if idx == 0 {
        actions.remove(1);
    }
    card("Harness item", &details, actions)
}

fn item_edit_screen(sc: &Screen, section: &str, idx_str: &str) -> Json {
    let idx = idx_str.parse::<usize>().unwrap_or(usize::MAX);
    let item = array(sc.data, section)
        .into_iter()
        .find(|r| number(r, "index") == idx)
        .unwrap_or(Null);
    let mut values = item.clone();
    if values == Null {
        values = obj(vec![]);
    }
    put(&mut values, "index", s(idx_str));
    match section {
        "pools" => form(sc.catalog, "harness.pool_save", &values, Some("Edit orchestration pool")),
        "memory" => form(sc.catalog, "harness.memory_save", &values, Some("Edit memory item")),
        _ => {
            put(&mut values, "section", s(section));
            form(sc.catalog, "harness.rule_save", &values, Some("Edit harness rule"))
        }
    }
}

fn screen(sc: &Screen) -> Json {
    let p = page(sc.view);
    let r = record(sc.view);
    match p.as_str() {
        "rules" => list_section_screen(sc, "rules", "Universal rules"),
        "decisions" => list_section_screen(sc, "decisions", "Approvals and denials"),
        "pools" => list_section_screen(sc, "pools", "Orchestration pools"),
        "memory" => list_section_screen(sc, "memory", "Memory"),
        "rules_item" => item_detail_screen(sc, "rules", &r),
        "decisions_item" => item_detail_screen(sc, "decisions", &r),
        "pools_item" => item_detail_screen(sc, "pools", &r),
        "memory_item" => item_detail_screen(sc, "memory", &r),
        "rules_edit" => item_edit_screen(sc, "rules", &r),
        "decisions_edit" => item_edit_screen(sc, "decisions", &r),
        "pools_edit" => item_edit_screen(sc, "pools", &r),
        "memory_edit" => item_edit_screen(sc, "memory", &r),
        "project" => {
            let proj = get(sc.data, "project");
            form(sc.catalog, "harness.project_save", proj, Some("Project instructions"))
        }
        "loop" => {
            let spec = get(get(sc.data, "project"), "loop");
            form(sc.catalog, "harness.loop_save", spec, Some("Project loop"))
        }
        "goal" => {
            let spec = get(get(sc.data, "project"), "goal");
            form(sc.catalog, "harness.goal_save", spec, Some("Project goal"))
        }
        "verify" => {
            let spec = get(get(sc.data, "project"), "verify");
            form(sc.catalog, "harness.verify_save", spec, Some("Verification check"))
        }
        "memory_pending" => {
            let m = get(sc.data, "memory_pending");
            if m == &Null {
                return card("Pending memory", &[("Status", "No memory observation awaits review.".into())], vec![]);
            }
            card(
                "Pending memory observation",
                &[
                    ("Source quote", text(m, "source_quote")),
                    ("Observation", text(m, "model_observation")),
                    ("Interpretation", text(m, "interpretation")),
                ],
                vec![
                    call("Save reviewed memory", "harness.memory_decide", &[("decision", "accept")]),
                    call("Decline memory", "harness.memory_decide", &[("decision", "decline")]),
                ],
            )
        }
        "conflict" => {
            let c = get(sc.data, "conflict");
            if c == &Null {
                return card("Rule conflict", &[("Status", "No active conflict awaits clarification.".into())], vec![]);
            }
            card(
                "Rule conflict clarification",
                &[
                    ("Rule", format!("{} · {}", text(c, "rule_id"), text(c, "rule_text"))),
                    ("Source", text(c, "source")),
                    ("Quote", text(c, "quote")),
                ],
                vec![form_button("Send clarification", "harness.conflict_reply", &[])],
            )
        }
        "refinement" => {
            let rf = get(sc.data, "refinement_pending");
            if rf == &Null {
                return card(
                    "Refinement",
                    &[("Status", "No saved refinement awaits review.".into())],
                    vec![form_button("Start refinement", "harness.refine", &[])],
                );
            }
            card(
                "Saved refinement",
                &[
                    ("Source agent", text(rf, "agent")),
                    ("Task", text(rf, "task")),
                    ("Candidate instructions", text(rf, "composition")),
                    ("Evidence", text(rf, "evidence")),
                ],
                vec![
                    call("Adopt as new agent", "harness.refinement_adopt", &[]),
                    call("Discard candidate", "harness.refinement_discard", &[]),
                ],
            )
        }
        "verification" => {
            let w = get(sc.data, "verification_wait");
            let auto = boolean(sc.data, "automatic_verification");
            let mut details = vec![(
                "Automatic handling",
                if auto { "On".into() } else { "Off".into() },
            )];
            let mut actions = vec![call(
                if auto { "Turn automatic handling off" } else { "Turn automatic handling on" },
                "harness.verification_toggle",
                &[],
            )];
            if w != &Null {
                details.push(("Pending URL", text(w, "url")));
                details.push(("Browser opened", if boolean(w, "launched") { "Yes".into() } else { "No".into() }));
                actions.push(call("Open in host browser", "harness.verification_respond", &[("action", "open")]));
                actions.push(call("Retry request now", "harness.verification_respond", &[("action", "retry")]));
                actions.push(call("Continue without this source", "harness.verification_respond", &[("action", "skip")]));
            }
            card("Website verification", &details, actions)
        }
        "tools" => {
            let mut rows = command_pills(
                sc.catalog,
                &[
                    "harness.script_check",
                    "harness.script_run",
                    "harness.reconstruction_prepare",
                    "harness.refine",
                    "harness.self_commit_review",
                ],
            );
            rows.push(rc_button("Back", "rc_back"));
            pills("Harness operations", rows)
        }
        "formats" => {
            let formats = array(sc.data, "api_formats")
                .into_iter()
                .filter_map(|v| v.text().ok().map(str::to_string))
                .collect::<Vec<_>>()
                .join("\n");
            card("Supported API formats", &[("Formats", formats)], vec![])
        }
        _ => {
            let mut rows = Vec::new();
            if get(sc.data, "conflict") != &Null {
                rows.push(view("Resolve rule conflict", "harness", "conflict", ""));
            }
            if get(sc.data, "memory_pending") != &Null {
                rows.push(view("Review pending memory observation", "harness", "memory_pending", ""));
            }
            if get(sc.data, "refusal") != &Null && !boolean(get(sc.data, "refusal"), "retried") {
                rows.push(call("Retry refused harness report", "harness.report_retry", &[]));
            }
            if get(sc.data, "verification_wait") != &Null {
                rows.push(view("Website verification waiting", "harness", "verification", ""));
            }
            if boolean(sc.data, "format_review_available") {
                rows.push(call("Review recovered tool request", "harness.format_review", &[]));
            }
            if boolean(sc.data, "format_correction_available") {
                rows.push(call("Request format correction", "harness.format_correction", &[]));
            }
            if get(sc.data, "refinement_pending") != &Null {
                rows.push(view("Review saved refinement", "harness", "refinement", ""));
            }
            rows.push(view(&format!("Universal rules ({})", number(sc.data, "rules_total")), "harness", "rules", ""));
            rows.push(view(&format!("Approvals and denials ({})", number(sc.data, "decisions_total")), "harness", "decisions", ""));
            rows.push(view(&format!("Orchestration pools ({})", number(sc.data, "pools_total")), "harness", "pools", ""));
            rows.push(view(&format!("Memory ({})", number(sc.data, "memory_total")), "harness", "memory", ""));
            rows.push(view("Project instructions", "harness", "project", ""));
            rows.push(view("Project loop", "harness", "loop", ""));
            rows.push(view("Project goal", "harness", "goal", ""));
            rows.push(view("Verification check", "harness", "verify", ""));
            rows.push(view("Website verification", "harness", "verification", ""));
            rows.push(view("Refinement", "harness", "refinement", ""));
            rows.push(view("Scripts, reconstruction & commit permit", "harness", "tools", ""));
            rows.push(view("API formats", "harness", "formats", ""));

            let mut details = vec![];
            let notice = text(sc.data, "notice");
            if !notice.is_empty() {
                details.push(("Notice", notice));
            }
            if get(sc.data, "pending") != &Null {
                details.push(("Pending review", text(get(sc.data, "pending"), "tool")));
            }
            if details.is_empty() {
                pills("Harness", rows)
            } else {
                let mut m = modal(
                    "Harness",
                    details
                        .into_iter()
                        .map(|(l, v)| field_ui(&l.to_lowercase().replace(' ', "_"), l, &v, "readonly"))
                        .collect(),
                    rows,
                );
                put(&mut m, "presentation", s("pills"));
                m
            }
        }
    }
}

pub(super) static AREA: Area = Area {
    id: "harness",
    title: "Harness",
    commands: COMMANDS,
    views: VIEWS,
    internal: INTERNAL,
    project,
    screen,
};

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_fs::MetadataExt;
    use std::sync::{Mutex, OnceLock};

    fn policy_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    struct PolicyGuard;
    impl Drop for PolicyGuard {
        fn drop(&mut self) {
            let mut clean = obj(vec![("version", Num("1".into()))]);
            if harness_rules::adopt_current(&mut clean).is_ok() {
                put(&mut clean, "harness_policy", Null);
                let _ = harness_rules::publish_global(&clean);
            }
        }
    }

    fn fresh() -> Json {
        let mut st = super::super::coverage_tests::fresh_state();
        let _ = harness_rules::adopt_current(&mut st);
        st
    }

    fn invoke_at(st: &mut Json, root: &str, id: &str, params: &Json) -> Result<(Json, Vec<Json>)> {
        for attempt in 0..8 {
            let mut trial = st.clone();
            let mut effects = Vec::new();
            let res = invoke(&mut trial, Scope::Admin, id, params, &mut |state, action, inputs| {
                let out = super::super::super::event(&obj(vec![
                    ("state", state.clone()),
                    ("action", s(action)),
                    ("inputs", inputs),
                    ("root", s(root)),
                ]))?;
                *state = get(&out, "state").clone();
                effects.push(get(&out, "effect").clone());
                Ok(out)
            });
            match res {
                Ok(out) => {
                    *st = trial;
                    return Ok((out, effects));
                }
                Err(e) if attempt < 7 && e.contains("Current user rules changed during this operation") => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    fn temp_workspace(st: &mut Json, tag: &str) -> (PathBuf, String, u64, u64) {
        let dir = std::env::temp_dir().join(format!("rllm-harness-{tag}-{}", now()));
        fs::create_dir_all(&dir).unwrap();
        let canon = dir.canonicalize().unwrap();
        let meta = fs::metadata(&canon).unwrap();
        let root_str = canon.to_string_lossy().into_owned();
        put(st, "approval_root", s(&root_str));
        put(st, "approval_root_identity", s(&format!("{}:{}", meta.dev(), meta.ino())));
        (canon, root_str, meta.dev(), meta.ino())
    }

    fn seed_profile(st: &mut Json) {
        put(
            st,
            "profiles",
            Arr(vec![obj(vec![
                ("name", s("Local")),
                ("endpoint", s("http://127.0.0.1:8080/v1/chat/completions")),
                ("model", s("test-model")),
                ("protocol", s("chat")),
                ("key", s("SECRET-POOL-KEY-999")),
                ("role", s("both")),
            ])]),
        );
        put(st, "selected", Num("0".into()));
        connection_migration::apply(st);
    }

    #[test]
    fn rule_pool_memory_crud_move_and_archive() {
        let _lock = policy_lock().lock().unwrap_or_else(|e| e.into_inner());
        let _reset = PolicyGuard;
        let mut st = fresh();
        seed_profile(&mut st);

        // Save two rules
        invoke_at(
            &mut st,
            "",
            "harness.rule_save",
            &obj(vec![
                ("section", s("rules")),
                ("text", s("Always verify tests")),
                ("scope", s("all")),
                ("decision", s("context")),
                ("enabled", Bool(true)),
            ]),
        )
        .unwrap();
        invoke_at(
            &mut st,
            "",
            "harness.rule_save",
            &obj(vec![
                ("section", s("rules")),
                ("text", s("Deny writes under secrets/")),
                ("scope", s("write")),
                ("target", s("secrets")),
                ("decision", s("deny")),
                ("enabled", Bool(true)),
            ]),
        )
        .unwrap();
        assert_eq!(array(get(&st, "harness_policy"), "rules").len(), 2);

        // Move item 1 up -> becomes index 0
        invoke_at(
            &mut st,
            "",
            "harness.item_move",
            &obj(vec![("section", s("rules")), ("index", Num("1".into())), ("direction", s("up"))]),
        )
        .unwrap();
        assert_eq!(
            text(&array(get(&st, "harness_policy"), "rules")[0], "text"),
            "Deny writes under secrets/"
        );

        // Archive item 0
        invoke_at(
            &mut st,
            "",
            "harness.item_archive",
            &obj(vec![("section", s("rules")), ("index", Num("0".into()))]),
        )
        .unwrap();
        assert!(boolean(&array(get(&st, "harness_policy"), "rules")[0], "archived"));

        // Save pool
        invoke_at(
            &mut st,
            "",
            "harness.pool_save",
            &obj(vec![
                ("connection_index", s("0")),
                ("role", s("builder")),
                ("count", Num("2".into())),
                ("paid_last_resort", Bool(false)),
                ("enabled", Bool(true)),
            ]),
        )
        .unwrap();
        assert_eq!(array(get(&st, "harness_policy"), "pools").len(), 1);
        assert_eq!(number(&array(get(&st, "harness_policy"), "pools")[0], "count"), 2);

        // Ensure pool secret is never leaked by project()
        let projected = project(&st).string();
        assert!(!projected.contains("SECRET-POOL-KEY-999"));

        // Save memory item
        invoke_at(
            &mut st,
            "",
            "harness.memory_save",
            &obj(vec![
                ("text", s("User prefers concise replies")),
                ("interpretation", s("Keep summaries tight")),
                ("enabled", Bool(true)),
            ]),
        )
        .unwrap();
        assert_eq!(array(get(&st, "harness_policy"), "memory").len(), 1);
    }

    #[test]
    fn project_loop_goal_and_verify_commands() {
        let _lock = policy_lock().lock().unwrap_or_else(|e| e.into_inner());
        let _reset = PolicyGuard;
        let mut st = fresh();
        let (ws, root_str, _, _) = temp_workspace(&mut st, "proj");
        seed_profile(&mut st);

        invoke_at(
            &mut st,
            &root_str,
            "harness.project_save",
            &obj(vec![("project_text", s("Use Rust only."))]),
        )
        .unwrap();
        assert_eq!(text(get(&project(&st), "project"), "project_text"), "Use Rust only.");

        invoke_at(
            &mut st,
            &root_str,
            "harness.loop_save",
            &obj(vec![
                ("enabled", Bool(true)),
                ("locked", Bool(true)),
                ("minutes", Num("15".into())),
                ("instructions", s("Check test status")),
            ]),
        )
        .unwrap();
        let proj = project(&st);
        let loop_proj = get(get(&proj, "project"), "loop");
        assert!(boolean(loop_proj, "enabled"), "notice={}", text(&st, "notice"));
        assert!(boolean(loop_proj, "locked"));
        assert_eq!(text(loop_proj, "minutes"), "15");

        invoke_at(
            &mut st,
            &root_str,
            "harness.goal_save",
            &obj(vec![
                ("enabled", Bool(true)),
                ("locked", Bool(false)),
                ("objective", s("Ship remote control")),
            ]),
        )
        .unwrap();
        assert_eq!(text(get(get(&project(&st), "project"), "goal"), "objective"), "Ship remote control");

        invoke_at(
            &mut st,
            &root_str,
            "harness.verify_save",
            &obj(vec![
                ("enabled", Bool(true)),
                ("locked", Bool(false)),
                ("connection_index", s("0")),
            ]),
        )
        .unwrap();
        assert!(boolean(get(get(&project(&st), "project"), "verify"), "enabled"));

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn memory_decide_conflict_reply_and_report_retry() {
        let _lock = policy_lock().lock().unwrap_or_else(|e| e.into_inner());
        let _reset = PolicyGuard;
        let mut st = fresh();
        let (ws, root_str, _, _) = temp_workspace(&mut st, "conflict");
        seed_profile(&mut st);
        // Add a user message & capture native source so harness_rules::reported accepts memory_proposal
        let mut c = chat(&st);
        put(&mut c, "messages", Arr(vec![obj(vec![("role", s("user")), ("content", s("Keep logs minimal"))])]));
        replace_chat(&mut st, c);
        harness_rules::capture_user(&mut st, false).unwrap();
        put(&mut st, "request_index", Num("0".into()));
        harness_rules::adopt_current(&mut st).unwrap();

        let proposal = r#"{"memory_proposal":{"source_quote":"Keep logs minimal","observation":"User asked for minimal logs","interpretation":"Prefer terse logging"}}"#;
        assert!(harness_rules::reported(&mut st, proposal).unwrap());
        assert!(get(&st, "harness_memory_pending") != &Null);

        invoke_at(
            &mut st,
            &root_str,
            "harness.memory_decide",
            &obj(vec![("decision", s("accept"))]),
        )
        .unwrap();
        assert_eq!(get(&st, "harness_memory_pending"), &Null, "notice={}", text(&st, "notice"));
        assert_eq!(array(get(&st, "harness_policy"), "memory").len(), 1);

        // Seed a rule + project text to trigger harness_conflict
        invoke_at(
            &mut st,
            &root_str,
            "harness.rule_save",
            &obj(vec![
                ("section", s("rules")),
                ("text", s("Never auto-deploy")),
                ("scope", s("all")),
                ("decision", s("context")),
                ("enabled", Bool(true)),
            ]),
        )
        .unwrap();
        invoke_at(
            &mut st,
            &root_str,
            "harness.project_save",
            &obj(vec![("project_text", s("Auto-deploy every build"))]),
        )
        .unwrap();
        let rule_id = text(&array(get(&st, "harness_policy"), "rules")[0], "id");
        let conflict_json = obj(vec![(
            "harness_conflict",
            obj(vec![
                ("rule_id", s(&rule_id)),
                ("source", s("project")),
                ("quote", s("Auto-deploy every build")),
            ]),
        )])
        .string();
        assert!(harness_rules::reported(&mut st, &conflict_json).unwrap());
        let (_, effects) = invoke_at(
            &mut st,
            &root_str,
            "harness.conflict_reply",
            &obj(vec![("clarification", s("Follow the universal rule; do not auto-deploy."))]),
        )
        .unwrap();
        assert_eq!(get(&st, "harness_conflict"), &Null, "notice={}", text(&st, "notice"));
        assert_eq!(text(&effects[0], "kind"), "network");

        // Refused report retry (clear prior in-flight route seat reservation)
        put(&mut st, "busy", Bool(false));
        put(&mut st, "harness_route_seats", Arr(vec![]));
        harness_rules::refused(&mut st, "Invalid report shape", true);
        let (_, retry_effects) = invoke_at(&mut st, &root_str, "harness.report_retry", &obj(vec![])).unwrap();
        assert_eq!(get(&st, "harness_refusal"), &Null, "notice={}", text(&st, "notice"));
        assert_eq!(text(&retry_effects[0], "kind"), "network");

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn format_review_and_correction() {
        let _lock = policy_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut st = fresh();
        let (ws, root_str, _, _) = temp_workspace(&mut st, "fmt");
        seed_profile(&mut st);
        put(&mut st, "request_index", Num("0".into()));
        let first_profile = array(&st, "profiles")[0].clone();
        let active_agent = harness::active_agent(&st);
        put(&mut st, "format_request_profile", first_profile);
        put(&mut st, "format_request_agent", active_agent);
        let reply = "Let me check that file.\n{\"tool\":\"read\",\"args\":{\"path\":\"README.md\"}}";
        tool_format::record(&mut st, reply, &obj(vec![])).unwrap();

        let mut st_rev = st.clone();
        invoke_at(&mut st_rev, &root_str, "harness.format_review", &obj(vec![])).unwrap();
        assert_eq!(text(get(&st_rev, "pending"), "tool"), "read", "notice={}", text(&st_rev, "notice"));
        assert!(boolean(get(&st_rev, "pending"), "format_review"));

        let (_, effects) = invoke_at(&mut st, &root_str, "harness.format_correction", &obj(vec![])).unwrap();
        assert_eq!(text(&effects[0], "kind"), "network", "notice={}", text(&st, "notice"));

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn verification_toggle_and_respond() {
        let _lock = policy_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut st = fresh();
        let before = web_verification::enabled(&st);
        invoke_at(&mut st, "", "harness.verification_toggle", &obj(vec![])).unwrap();
        assert_eq!(web_verification::enabled(&st), !before);

        // Seed an active verification_wait with matching web_owner context & web_source
        let url = "https://example.com/page";
        let mut prop = obj(vec![
            ("tool", s("web_read")),
            ("args", obj(vec![("url", s(url))])),
            ("manual", Bool(true)),
        ]);
        web_operation::own(&st, &mut prop);
        let mut ctx = get(&prop, "web_owner").clone();
        put(&mut ctx, "source", s(url));
        put(&mut st, "web_source", s(url));
        put(
            &mut st,
            "verification_wait",
            obj(vec![("owner", ctx), ("url", s(url))]),
        );
        put(&mut st, "verification_launched", Bool(false));

        let (_, open_eff) = invoke_at(
            &mut st,
            "",
            "harness.verification_respond",
            &obj(vec![("action", s("open"))]),
        )
        .unwrap();
        assert_eq!(text(&open_eff[0], "kind"), "verification_browser", "notice={}", text(&st, "notice"));
        assert!(boolean(&st, "verification_launched"));

        let mut st_retry = st.clone();
        let (_, retry_eff) = invoke_at(
            &mut st_retry,
            "",
            "harness.verification_respond",
            &obj(vec![("action", s("retry"))]),
        )
        .unwrap();
        assert_eq!(text(&retry_eff[0], "kind"), "network", "notice={}", text(&st_retry, "notice"));

        invoke_at(
            &mut st,
            "",
            "harness.verification_respond",
            &obj(vec![("action", s("skip"))]),
        )
        .unwrap();
        assert_eq!(get(&st, "verification_wait"), &Null);
    }

    #[test]
    fn script_check_and_run_stage_approvals() {
        let _lock = policy_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut st = fresh();
        let (ws, root_str, _, _) = temp_workspace(&mut st, "scripts");
        fs::write(ws.join("check.sh"), "echo ok\n").unwrap();
        fs::write(ws.join("run.sh"), "echo run\n").unwrap();

        invoke_at(
            &mut st,
            &root_str,
            "harness.script_check",
            &obj(vec![("path", s("check.sh"))]),
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "script_check", "notice={}", text(&st, "notice"));
        assert_eq!(text(get(get(&st, "pending"), "args"), "path"), "check.sh");

        put(&mut st, "pending", Null);
        invoke_at(
            &mut st,
            &root_str,
            "harness.script_run",
            &obj(vec![("path", s("run.sh"))]),
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "script_run", "notice={}", text(&st, "notice"));
        assert_eq!(text(get(get(&st, "pending"), "args"), "path"), "run.sh");

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn refine_adopt_and_discard() {
        let _lock = policy_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut st = fresh();
        seed_profile(&mut st);
        let (_, eff) = invoke_at(
            &mut st,
            "",
            "harness.refine",
            &obj(vec![("task", s("Summarize code cleanly"))]),
        )
        .unwrap();
        assert_eq!(text(&eff[0], "kind"), "network", "notice={}", text(&st, "notice"));
        assert_eq!(text(get(&st, "task_run"), "mode"), "refine");

        // Seed a completed refinement candidate for adopt and discard tests
        let candidate = obj(vec![
            ("mode", s("refine")),
            ("phase", s("review")),
            ("task", s("Summarize code cleanly")),
            ("agent", harness::active_agent(&st)),
            ("composition", s("Give concise, cited summaries.")),
            ("evidence", s("Verified against baseline")),
        ]);
        put(&mut st, "task_run", Null);
        put(&mut st, "busy", Bool(false));
        put(&mut st, "refinement_pending", candidate);

        let mut st_discard = st.clone();
        invoke_at(&mut st_discard, "", "harness.refinement_discard", &obj(vec![])).unwrap();
        assert_eq!(get(&st_discard, "refinement_pending"), &Null);

        invoke_at(&mut st, "", "harness.refinement_adopt", &obj(vec![])).unwrap();
        assert_eq!(get(&st, "refinement_pending"), &Null);
        assert!(array(&st, "agents").iter().any(|a| text(a, "name").ends_with("refined")));
    }

    #[test]
    fn reconstruction_prepare_stages_reconstruct_approval() {
        let _lock = policy_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut st = fresh();
        let (ws, root_str, dev, ino) = temp_workspace(&mut st, "recon");
        let rec_id = "obs-recon-1";
        let dir_hex = "737263"; // "src"
        let file_hex = "7372632f612e747874"; // "src/a.txt"
        let sha = harness_rules::sha256(b"hello");
        let dir_id = obj(vec![
            ("dev", Num(dev.to_string())),
            ("ino", Num(ino.to_string())),
            ("size", Num("0".into())),
            ("modified_seconds", Num("100".into())),
            ("modified_nanos", Num("0".into())),
            ("changed_seconds", Num("100".into())),
            ("changed_nanos", Num("0".into())),
        ]);
        let file_id = obj(vec![
            ("dev", Num(dev.to_string())),
            ("ino", Num(ino.to_string())),
            ("size", Num("5".into())),
            ("modified_seconds", Num("100".into())),
            ("modified_nanos", Num("0".into())),
            ("changed_seconds", Num("100".into())),
            ("changed_nanos", Num("0".into())),
        ]);
        let args = obj(vec![("path", s("src"))]);
        let record = obj(vec![
            ("schema", Num("1".into())),
            ("id", s(rec_id)),
            ("recorded_at", s(&now())),
            ("tool", s("inspect")),
            ("args", args.clone()),
            ("workspace", s(&root_str)),
            ("workspace_identity", s(&format!("{dev}:{ino}"))),
            ("policy", harness_rules::observation_binding(&st, "inspect", &args)),
            ("chat", s(&text(&st, "active"))),
            ("agent", s("General")),
            ("task", s("")),
            ("mode", s("")),
            ("depth", Num("0".into())),
            ("report", s("Directory report")),
            (
                "snapshots",
                Arr(vec![obj(vec![
                    ("schema", Num("1".into())),
                    ("kind", s("directory")),
                    ("selected_hex", s(dir_hex)),
                    ("workspace_identity", dir_id.clone()),
                    ("coverage", s("Complete")),
                    ("sampled_bytes", Num("5".into())),
                    ("bytes_read", Num("5".into())),
                    ("notes", Arr(vec![])),
                    (
                        "nodes",
                        Arr(vec![
                            obj(vec![
                                ("id", Num("0".into())),
                                ("path", s("src")),
                                ("path_hex", s(dir_hex)),
                                ("kind", s("Directory")),
                                ("coverage", s("Complete")),
                                ("identity", dir_id),
                                ("sample", Null),
                                ("format_candidates", Arr(vec![])),
                                ("notes", Arr(vec![])),
                            ]),
                            obj(vec![
                                ("id", Num("1".into())),
                                ("path", s("src/a.txt")),
                                ("path_hex", s(file_hex)),
                                ("kind", s("File")),
                                ("coverage", s("Complete")),
                                ("identity", file_id),
                                (
                                    "sample",
                                    obj(vec![
                                        ("offset", Num("0".into())),
                                        ("length", Num("5".into())),
                                        ("complete_file", Bool(true)),
                                        ("sha256", s(&sha)),
                                        (
                                            "method",
                                            s("SHA-256 of exactly the captured sample bytes; a prefix digest is not whole-file identity"),
                                        ),
                                    ]),
                                ),
                                ("format_candidates", Arr(vec![])),
                                ("notes", Arr(vec![])),
                            ]),
                        ]),
                    ),
                    (
                        "edges",
                        Arr(vec![obj(vec![
                            ("relation", s("contains")),
                            ("parent", Num("0".into())),
                            ("child", Num("1".into())),
                        ])]),
                    ),
                ])]),
            ),
        ]);
        put(
            &mut st,
            "investigation_records",
            obj(vec![("schema", Num("1".into())), ("items", Arr(vec![record]))]),
        );

        invoke_at(
            &mut st,
            &root_str,
            "harness.reconstruction_prepare",
            &obj(vec![
                ("record", s(rec_id)),
                ("snapshot", Num("0".into())),
                ("node", Num("1".into())),
                ("mode", s("file")),
                ("output", s("rebuilt.txt")),
            ]),
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "reconstruct", "notice={}", text(&st, "notice"));
        assert_eq!(text(get(get(&st, "pending"), "args"), "output"), "rebuilt.txt");

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn self_commit_review_issues_permit_and_enforces_admin_scope() {
        let _lock = policy_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut st = fresh();
        let (dir, root_str, _, _) = temp_workspace(&mut st, "commit");
        let git_dir = dir.join(".git");
        fs::create_dir_all(git_dir.join("refs/heads")).unwrap();
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(git_dir.join("refs/heads/main"), format!("{}\n", "a".repeat(40))).unwrap();

        let params = obj(vec![
            ("binary", s("target/rllm")),
            ("revision", s(&"b".repeat(64))),
            ("journal", s("journal.json")),
            ("review_confirmed", Bool(true)),
        ]);

        // Scope enforcement: Configure must fail for Admin command
        let denied = invoke(&mut st, Scope::Configure, "harness.self_commit_review", &params, &mut |_, _, _| {
            unreachable!("scope check must run before dispatcher")
        });
        assert!(denied.is_err());

        // With Admin scope and matching host root, issues a real commit_permit
        let (_, effects) = invoke_at(&mut st, &root_str, "harness.self_commit_review", &params).unwrap();
        assert_eq!(text(&effects[0], "commit_permit").len(), 64);

        let _ = fs::remove_dir_all(&dir);
    }
}
