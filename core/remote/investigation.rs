//! Remote control for RLLM investigation guidance, retained observation records,
//! observation graph browsing, hypotheses/claims, and experiment plans.
use super::*;

const MAX_LIST: usize = 500;
const MAX_FIELD_BYTES: usize = 128 * 1024;
const PAGE_SIZE: usize = 12;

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

fn all_record_entries(st: &Json) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    for r in array(get(st, "investigation_records"), "items") {
        if !super::super::observation_records::remote_visible(st, &r) {
            continue;
        }
        let id = text(&r, "id");
        if id.is_empty() {
            continue;
        }
        let tool = text(&r, "tool");
        let target = text(get(&r, "args"), "path");
        let url = text(get(&r, "args"), "url");
        let label = if !target.is_empty() {
            format!("{tool} · {target} · {id}")
        } else if !url.is_empty() {
            format!("{tool} · {url} · {id}")
        } else {
            format!("{tool} · {id}")
        };
        out.push((id, label, false));
    }
    for r in array(st, "observations") {
        if !super::super::observation_store::remote_visible(st, &r) {
            continue;
        }
        let id = text(&r, "id");
        if id.is_empty() {
            continue;
        }
        let tool = text(get(&r, "source"), "tool");
        out.push((id.clone(), format!("legacy · {tool} · {id}"), true));
    }
    out
}

fn record_id_options(st: &Json) -> Vec<(String, String)> {
    all_record_entries(st)
        .into_iter()
        .take(MAX_LIST)
        .map(|(id, label, _)| (id, label))
        .collect()
}

fn graph_record_id_options(st: &Json) -> Vec<(String, String)> {
    array(get(st, "investigation_records"), "items")
        .into_iter()
        .filter(|r| !array(r, "snapshots").is_empty() && super::super::observation_records::remote_visible(st, r))
        .take(MAX_LIST)
        .map(|r| {
            let id = text(&r, "id");
            let tool = text(&r, "tool");
            let path = text(get(&r, "args"), "path");
            let label = if path.is_empty() {
                format!("{tool} · {id}")
            } else {
                format!("{tool} · {path} · {id}")
            };
            (id, label)
        })
        .collect()
}

fn claim_id_options(st: &Json) -> Vec<(String, String)> {
    array(get(st, "investigation_claims"), "items")
        .into_iter()
        .filter(|r| super::super::claim_records::remote_visible(st, r))
        .rev()
        .take(MAX_LIST)
        .map(|r| {
            let id = scalar(&r, "id");
            let q: String = text(&r, "question").chars().take(60).collect();
            (id.clone(), if q.is_empty() { format!("Claim #{id}") } else { format!("#{id} · {q}") })
        })
        .collect()
}

fn experiment_id_options(st: &Json) -> Vec<(String, String)> {
    array(get(st, "investigation_experiments"), "items")
        .into_iter()
        .filter(|r| super::super::experiment_records::remote_visible(st, r))
        .rev()
        .take(MAX_LIST)
        .map(|r| {
            let id = scalar(&r, "id");
            let claim = scalar(&r, "claim");
            let tool = text(get(&r, "operation"), "tool");
            (id.clone(), format!("Plan #{id} · claim #{claim} · {tool}"))
        })
        .collect()
}

fn graph_mode_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("all".into(), "All nodes".into()),
        ("node".into(), "Focus one node".into()),
        ("children".into(), "Directory children".into()),
    ]
}

fn criterion_method_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("none".into(), "None — untested hypothesis".into()),
        ("kind".into(), "Observed kind".into()),
        ("size".into(), "Observed byte length".into()),
        ("encoding_word".into(), "Observed 32-bit encoding word".into()),
        ("complete_capture_digest_equal".into(), "Complete file capture digests match".into()),
        ("representation_digest_equal".into(), "Retained representation digests match".into()),
    ]
}

fn experiment_tool_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("inspect".into(), "Inspect selected source".into()),
        ("compare".into(), "Compare two selected sources".into()),
        ("web_read".into(), "Read a web page".into()),
        ("web_search".into(), "Search the web".into()),
    ]
}

fn experiment_content_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("".into(), "Header/structure samples".into()),
        ("complete_digest".into(), "Complete selected-file digest".into()),
    ]
}

fn is_legacy_record(st: &Json, params: &Json, id: &str) -> bool {
    if get(params, "legacy") != &Null {
        return boolean(params, "legacy");
    }
    let in_current = array(get(st, "investigation_records"), "items")
        .iter()
        .any(|r| text(r, "id") == id);
    if in_current {
        return false;
    }
    array(st, "observations").iter().any(|r| text(r, "id") == id)
}

// ------------------------------------------------------------------- plans

fn plan_guidance_toggle(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("investigation_toggle")])
}

fn plan_guidance_save(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("investigation_editor"),
        step(
            "investigation_save",
            obj(vec![("instructions", s(&text(params, "instructions")))]),
        ),
    ])
}

fn plan_retention_toggle(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("investigation_records_toggle")])
}

fn plan_records_search(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("investigation_records"),
        step(
            "investigation_records_search",
            obj(vec![("query", s(&text(params, "query")))]),
        ),
    ])
}

fn plan_record_open(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = text(params, "id");
    let legacy = is_legacy_record(st, params, &id);
    let prefix = if legacy {
        "investigation_legacy_record"
    } else {
        "investigation_record"
    };
    Ok(vec![bare(&format!("{prefix}:{id}"))])
}

fn plan_record_delete(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = text(params, "id");
    let legacy = is_legacy_record(st, params, &id);
    let use_managed = if get(params, "managed") != &Null {
        boolean(params, "managed")
    } else {
        let mut q = obj(vec![("id", s(&id))]);
        if legacy {
            put(&mut q, "legacy", Bool(true));
        }
        observation_records::query(st, &q, false).is_err()
    };
    if use_managed {
        let prefix = if legacy {
            "investigation_legacy_manage"
        } else {
            "investigation_record_manage"
        };
        Ok(vec![
            bare("investigation_records_manage"),
            bare(&format!("{prefix}:{id}")),
            bare("investigation_record_delete_confirm"),
        ])
    } else {
        let prefix = if legacy {
            "investigation_legacy_record"
        } else {
            "investigation_record"
        };
        Ok(vec![
            bare(&format!("{prefix}:{id}")),
            bare("investigation_record_delete"),
            bare("investigation_record_delete_confirm"),
        ])
    }
}

fn plan_graph_browse(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = text(params, "id");
    let mut steps = vec![bare(&format!("investigation_record:{id}")), bare("investigation_graph")];
    if number(params, "snapshot") == 1 {
        steps.push(bare("investigation_graph_side"));
    }
    let mode = text(params, "mode");
    match mode.as_str() {
        "node" => {
            let idx = scalar(params, "node_index");
            if idx.is_empty() {
                return Err("Node index is required when focusing a node".into());
            }
            steps.push(bare(&format!("investigation_graph_node:{idx}")));
        }
        "children" => {
            let idx = scalar(params, "node_index");
            if idx.is_empty() {
                return Err("Parent node index is required when listing children".into());
            }
            steps.push(bare(&format!("investigation_graph_children:{idx}")));
        }
        _ => steps.push(bare("investigation_graph_all")),
    }
    Ok(steps)
}

fn claim_edit_inputs(params: &Json) -> Json {
    let mut out = obj(vec![
        ("question", s(&text(params, "question"))),
        ("hypothesis", s(&text(params, "hypothesis"))),
    ]);
    let method = text(params, "criterion_method");
    if !method.is_empty() {
        put(&mut out, "criterion_method", s(&method));
    }
    for key in [
        "source_record",
        "source_snapshot",
        "source_node",
        "expected",
        "other_record",
        "other_snapshot",
        "other_node",
    ] {
        let v = text(params, key);
        if !v.is_empty() {
            put(&mut out, key, s(&v));
        }
    }
    out
}

fn plan_claim_create(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mut steps = Vec::new();
    if boolean(params, "from_node") {
        let rec = text(params, "source_record");
        let node = text(params, "source_node");
        if rec.is_empty() || node.is_empty() {
            return Err("Source record ID and source node ID are required when creating from a node".into());
        }
        steps.push(bare(&format!("investigation_record:{rec}")));
        steps.push(bare("investigation_graph"));
        if text(params, "source_snapshot").trim() == "1" {
            steps.push(bare("investigation_graph_side"));
        }
        steps.push(bare(&format!("investigation_graph_node:{node}")));
        steps.push(bare("claim_from_node"));
    } else {
        steps.push(bare("claim_new"));
    }
    steps.push(step("claim_save", claim_edit_inputs(params)));
    Ok(steps)
}

fn plan_claim_revise(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = text(params, "id");
    Ok(vec![
        bare(&format!("claim_revision:{id}")),
        step("claim_save", claim_edit_inputs(params)),
    ])
}

fn plan_claim_delete(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = text(params, "id");
    let parsed_id = id.parse::<u64>().map_err(|_| "Invalid claim ID")?;
    let use_managed = if get(params, "managed") != &Null {
        boolean(params, "managed")
    } else {
        claim_records::query(st, Some(parsed_id), false).is_err()
    };
    if use_managed {
        Ok(vec![
            bare("claims_manage"),
            bare(&format!("claim_manage:{id}")),
            bare("claim_delete_confirm"),
        ])
    } else {
        Ok(vec![
            bare(&format!("claim_view:{id}")),
            bare("claim_delete"),
            bare("claim_delete_confirm"),
        ])
    }
}

fn plan_experiment_create(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = text(params, "id");
    let mut inputs = obj(vec![("experiment_claim", s(&id))]);
    for key in [
        "experiment_tool",
        "experiment_content",
        "path",
        "other",
        "source_snapshot",
        "source_path_hex",
        "left_snapshot",
        "left_path_hex",
        "right_snapshot",
        "right_path_hex",
        "url",
        "query",
        "web_args",
    ] {
        let v = text(params, key);
        if !v.is_empty() {
            put(&mut inputs, key, s(&v));
        }
    }
    Ok(vec![
        bare(&format!("claim_view:{id}")),
        bare("experiment_new"),
        step("experiment_save", inputs),
    ])
}

fn plan_experiment_run(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = text(params, "id");
    Ok(vec![bare(&format!("experiment_view:{id}")), bare("experiment_run")])
}

fn plan_experiment_delete(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = text(params, "id");
    let parsed_id = id.parse::<u64>().map_err(|_| "Invalid experiment ID")?;
    let use_managed = if get(params, "managed") != &Null {
        boolean(params, "managed")
    } else {
        experiment_records::query(st, Some(parsed_id), false).is_err()
    };
    if use_managed {
        Ok(vec![
            bare("experiments_manage"),
            bare(&format!("experiment_manage:{id}")),
            bare("experiment_delete_confirm"),
        ])
    } else {
        Ok(vec![
            bare(&format!("experiment_view:{id}")),
            bare("experiment_delete"),
            bare("experiment_delete_confirm"),
        ])
    }
}

// ---------------------------------------------------------------- commands

static GUIDANCE_SAVE_PARAMS: &[Param] = &[
    Param { key: "instructions", label: "Investigation guidance instructions", kind: Kind::Multiline, required: true },
];

static RECORDS_SEARCH_PARAMS: &[Param] = &[
    Param { key: "query", label: "Search text (blank shows all)", kind: Kind::Text, required: false },
];

static RECORD_OPEN_PARAMS: &[Param] = &[
    Param { key: "id", label: "Observation record", kind: Kind::Choice(record_id_options), required: true },
    Param { key: "legacy", label: "Legacy record", kind: Kind::Check, required: false },
];

static RECORD_DELETE_PARAMS: &[Param] = &[
    Param { key: "id", label: "Observation record", kind: Kind::Choice(record_id_options), required: true },
    Param { key: "legacy", label: "Legacy record", kind: Kind::Check, required: false },
    Param { key: "managed", label: "Use retention management (cross-workspace)", kind: Kind::Check, required: false },
];

static GRAPH_BROWSE_PARAMS: &[Param] = &[
    Param { key: "id", label: "Observation record", kind: Kind::Choice(graph_record_id_options), required: true },
    Param { key: "snapshot", label: "Snapshot side (0 or 1)", kind: Kind::Number(0, 1), required: false },
    Param { key: "mode", label: "View mode", kind: Kind::Choice(graph_mode_options), required: false },
    Param { key: "node_index", label: "Node index (for node/children mode)", kind: Kind::Number(0, 499), required: false },
];

static CLAIM_CREATE_PARAMS: &[Param] = &[
    Param { key: "question", label: "Question", kind: Kind::Multiline, required: true },
    Param { key: "hypothesis", label: "Hypothesis", kind: Kind::Multiline, required: true },
    Param { key: "from_node", label: "Attach citation from observed node", kind: Kind::Check, required: false },
    Param { key: "criterion_method", label: "Historical criterion", kind: Kind::Choice(criterion_method_options), required: false },
    Param { key: "source_record", label: "Source record ID", kind: Kind::Text, required: false },
    Param { key: "source_snapshot", label: "Source snapshot (0 or 1)", kind: Kind::Text, required: false },
    Param { key: "source_node", label: "Source node ID", kind: Kind::Text, required: false },
    Param { key: "expected", label: "Expected kind, byte length or 32-bit word", kind: Kind::Text, required: false },
    Param { key: "other_record", label: "Comparison record ID", kind: Kind::Text, required: false },
    Param { key: "other_snapshot", label: "Comparison snapshot", kind: Kind::Text, required: false },
    Param { key: "other_node", label: "Comparison node ID", kind: Kind::Text, required: false },
];

static CLAIM_REVISE_PARAMS: &[Param] = &[
    Param { key: "id", label: "Prior hypothesis revision", kind: Kind::Choice(claim_id_options), required: true },
    Param { key: "question", label: "Question", kind: Kind::Multiline, required: true },
    Param { key: "hypothesis", label: "Hypothesis", kind: Kind::Multiline, required: true },
    Param { key: "criterion_method", label: "Historical criterion", kind: Kind::Choice(criterion_method_options), required: false },
    Param { key: "source_record", label: "Source record ID", kind: Kind::Text, required: false },
    Param { key: "source_snapshot", label: "Source snapshot (0 or 1)", kind: Kind::Text, required: false },
    Param { key: "source_node", label: "Source node ID", kind: Kind::Text, required: false },
    Param { key: "expected", label: "Expected kind, byte length or 32-bit word", kind: Kind::Text, required: false },
    Param { key: "other_record", label: "Comparison record ID", kind: Kind::Text, required: false },
    Param { key: "other_snapshot", label: "Comparison snapshot", kind: Kind::Text, required: false },
    Param { key: "other_node", label: "Comparison node ID", kind: Kind::Text, required: false },
];

static CLAIM_DELETE_PARAMS: &[Param] = &[
    Param { key: "id", label: "Leaf hypothesis revision", kind: Kind::Choice(claim_id_options), required: true },
    Param { key: "managed", label: "Use storage management (cross-workspace)", kind: Kind::Check, required: false },
];

static EXPERIMENT_CREATE_PARAMS: &[Param] = &[
    Param { key: "id", label: "Hypothesis ID", kind: Kind::Choice(claim_id_options), required: true },
    Param { key: "experiment_tool", label: "Fresh observation tool", kind: Kind::Choice(experiment_tool_options), required: false },
    Param { key: "experiment_content", label: "File observation mode", kind: Kind::Choice(experiment_content_options), required: false },
    Param { key: "path", label: "Selected source path", kind: Kind::Path, required: false },
    Param { key: "other", label: "Second source path (compare)", kind: Kind::Path, required: false },
    Param { key: "source_snapshot", label: "source: snapshot index", kind: Kind::Text, required: false },
    Param { key: "source_path_hex", label: "source: exact path hex", kind: Kind::Text, required: false },
    Param { key: "left_snapshot", label: "left: snapshot index", kind: Kind::Text, required: false },
    Param { key: "left_path_hex", label: "left: exact path hex", kind: Kind::Text, required: false },
    Param { key: "right_snapshot", label: "right: snapshot index", kind: Kind::Text, required: false },
    Param { key: "right_path_hex", label: "right: exact path hex", kind: Kind::Text, required: false },
    Param { key: "url", label: "Page URL for web_read", kind: Kind::Text, required: false },
    Param { key: "query", label: "Query for web_search", kind: Kind::Text, required: false },
    Param { key: "web_args", label: "Web options JSON", kind: Kind::Multiline, required: false },
];

static EXPERIMENT_RUN_PARAMS: &[Param] = &[
    Param { key: "id", label: "Experiment plan", kind: Kind::Choice(experiment_id_options), required: true },
];

static EXPERIMENT_DELETE_PARAMS: &[Param] = &[
    Param { key: "id", label: "Experiment plan", kind: Kind::Choice(experiment_id_options), required: true },
    Param { key: "managed", label: "Use storage management (cross-workspace)", kind: Kind::Check, required: false },
];

static COMMANDS: &[Command] = &[
    Command {
        id: "investigation.guidance_toggle",
        title: "Toggle investigation guidance",
        scope: Scope::Configure,
        params: &[],
        plan: plan_guidance_toggle,
        covers: &["investigation_toggle"],
    },
    Command {
        id: "investigation.guidance_save",
        title: "Save investigation guidance",
        scope: Scope::Configure,
        params: GUIDANCE_SAVE_PARAMS,
        plan: plan_guidance_save,
        covers: &["investigation_editor", "investigation_save"],
    },
    Command {
        id: "investigation.retention_toggle",
        title: "Toggle observation retention",
        scope: Scope::Configure,
        params: &[],
        plan: plan_retention_toggle,
        covers: &["investigation_records_toggle"],
    },
    Command {
        id: "investigation.records_search",
        title: "Search retained records",
        scope: Scope::Read,
        params: RECORDS_SEARCH_PARAMS,
        plan: plan_records_search,
        covers: &["investigation_records", "investigation_records_search"],
    },
    Command {
        id: "investigation.record_open",
        title: "Open retained record",
        scope: Scope::Read,
        params: RECORD_OPEN_PARAMS,
        plan: plan_record_open,
        covers: &["investigation_record:*", "investigation_legacy_record:*"],
    },
    Command {
        id: "investigation.record_delete",
        title: "Delete retained record",
        scope: Scope::Admin,
        params: RECORD_DELETE_PARAMS,
        plan: plan_record_delete,
        covers: &[
            "investigation_records_manage",
            "investigation_record_manage:*",
            "investigation_legacy_manage:*",
            "investigation_record_delete",
            "investigation_record_delete_confirm",
        ],
    },
    Command {
        id: "investigation.graph_browse",
        title: "Browse observation graph",
        scope: Scope::Read,
        params: GRAPH_BROWSE_PARAMS,
        plan: plan_graph_browse,
        covers: &[
            "investigation_graph",
            "investigation_graph_all",
            "investigation_graph_side",
            "investigation_graph_node:*",
            "investigation_graph_children:*",
        ],
    },
    Command {
        id: "investigation.claim_create",
        title: "Create hypothesis",
        scope: Scope::Operate,
        params: CLAIM_CREATE_PARAMS,
        plan: plan_claim_create,
        covers: &["claim_new", "claim_from_node", "claim_save"],
    },
    Command {
        id: "investigation.claim_revise",
        title: "Create revised hypothesis",
        scope: Scope::Operate,
        params: CLAIM_REVISE_PARAMS,
        plan: plan_claim_revise,
        covers: &["claim_revision:*", "claim_save"],
    },
    Command {
        id: "investigation.claim_delete",
        title: "Delete hypothesis revision",
        scope: Scope::Admin,
        params: CLAIM_DELETE_PARAMS,
        plan: plan_claim_delete,
        covers: &[
            "claim_view:*",
            "claim_delete",
            "claim_delete_confirm",
            "claims_manage",
            "claim_manage:*",
        ],
    },
    Command {
        id: "investigation.experiment_create",
        title: "Create experiment plan",
        scope: Scope::Operate,
        params: EXPERIMENT_CREATE_PARAMS,
        plan: plan_experiment_create,
        covers: &["claim_view:*", "experiment_new", "experiment_save"],
    },
    Command {
        id: "investigation.experiment_run",
        title: "Run experiment plan",
        scope: Scope::Operate,
        params: EXPERIMENT_RUN_PARAMS,
        plan: plan_experiment_run,
        covers: &["experiment_view:*", "experiment_run"],
    },
    Command {
        id: "investigation.experiment_delete",
        title: "Delete experiment plan",
        scope: Scope::Admin,
        params: EXPERIMENT_DELETE_PARAMS,
        plan: plan_experiment_delete,
        covers: &[
            "experiment_view:*",
            "experiment_delete",
            "experiment_delete_confirm",
            "experiments_manage",
            "experiment_manage:*",
        ],
    },
];

static VIEWS: &[&str] = &[
    "investigation",
    "investigation_preferences",
    "investigation_claims",
    "claims_next",
    "claims_previous",
    "claims_manage_next",
    "claims_manage_previous",
    "investigation_experiments",
    "investigation_records_next",
    "investigation_records_previous",
    "investigation_records_manage_next",
    "investigation_records_manage_previous",
    "investigation_graph_next",
    "investigation_graph_previous",
];

// -------------------------------------------------------------- projection

fn project_graph_snapshots(snapshots: &[Json]) -> Vec<Json> {
    snapshots
        .iter()
        .enumerate()
        .take(2)
        .map(|(side, snap)| {
            let raw_nodes = array(snap, "nodes");
            let nodes: Vec<Json> = raw_nodes
                .iter()
                .take(MAX_LIST)
                .map(|n| {
                    obj(vec![
                        ("id", Num(number(n, "id").to_string())),
                        ("path", s(&text(n, "path"))),
                        ("path_hex", s(&text(n, "path_hex"))),
                        ("kind", s(&text(n, "kind"))),
                        ("coverage", s(&text(n, "coverage"))),
                    ])
                })
                .collect();
            obj(vec![
                ("side", Num(side.to_string())),
                ("kind", s(&text(snap, "kind"))),
                ("coverage", s(&text(snap, "coverage"))),
                ("nodes_total", Num(raw_nodes.len().to_string())),
                ("nodes", Arr(nodes)),
            ])
        })
        .collect()
}

fn project(st: &Json) -> Json {
    let prefs = get(st, "investigation_preferences");
    let guidance_enabled = get(prefs, "enabled") != &Bool(false);
    let (guidance_text, guidance_trunc) = bound_text(&text(prefs, "instructions"));

    let raw_current = array(get(st, "investigation_records"), "items");
    let raw_legacy = array(st, "observations");
    let records_total = raw_current
        .iter()
        .filter(|r| super::super::observation_records::remote_visible(st, r))
        .count()
        + raw_legacy
            .iter()
            .filter(|r| super::super::observation_store::remote_visible(st, r))
            .count();

    let mut records = Vec::new();
    let record_query = text(get(st, "edit"), "query").to_lowercase();
    for r in raw_current.iter().rev() {
        if !super::super::observation_records::remote_visible(st, r) {
            continue;
        }
        if !record_query.is_empty() && !r.string().to_lowercase().contains(&record_query) {
            continue;
        }
        if records.len() >= MAX_LIST {
            break;
        }
        let (report, r_trunc) = bound_text(&text(r, "report"));
        let (task, t_trunc) = bound_text(&text(r, "task"));
        let snaps = array(r, "snapshots");
        let mut item = obj(vec![
            ("id", s(&text(r, "id"))),
            ("legacy", Bool(false)),
            ("tool", s(&text(r, "tool"))),
            ("args", redact(get(r, "args"))),
            ("recorded_at", s(&text(r, "recorded_at"))),
            ("agent", s(&text(r, "agent"))),
            ("chat", s(&text(r, "chat"))),
            ("task", s(&task)),
            ("report", s(&report)),
            ("snapshot_count", Num(snaps.len().to_string())),
            ("snapshots", Arr(project_graph_snapshots(&snaps))),
            ("graph_note", s(&text(r, "graph_note"))),
        ]);
        if r_trunc || t_trunc {
            put(&mut item, "truncated", Bool(true));
        }
        records.push(item);
    }
    for r in raw_legacy.iter().rev() {
        if !super::super::observation_store::remote_visible(st, r) {
            continue;
        }
        if !record_query.is_empty() && !r.string().to_lowercase().contains(&record_query) {
            continue;
        }
        if records.len() >= MAX_LIST {
            break;
        }
        let src = get(r, "source");
        let (report, r_trunc) = bound_text(&text(r, "report"));
        let mut item = obj(vec![
            ("id", s(&text(r, "id"))),
            ("legacy", Bool(true)),
            ("tool", s(&text(src, "tool"))),
            ("args", redact(get(src, "args"))),
            ("recorded_at", s(&text(r, "captured_at"))),
            ("agent", s("")),
            ("chat", s(&text(src, "chat"))),
            ("task", s(&text(src, "task_excerpt"))),
            ("report", s(&report)),
            ("snapshot_count", Num("0".into())),
            ("snapshots", Arr(vec![])),
            ("graph_note", s("")),
        ]);
        if r_trunc {
            put(&mut item, "truncated", Bool(true));
        }
        records.push(item);
    }

    let raw_claims = array(get(st, "investigation_claims"), "items");
    let claims: Vec<Json> = raw_claims
        .iter()
        .filter(|c| super::super::claim_records::remote_visible(st, c))
        .rev()
        .take(MAX_LIST)
        .map(|c| {
            let (q, qt) = bound_text(&text(c, "question"));
            let (h, ht) = bound_text(&text(c, "hypothesis"));
            let mut item = obj(vec![
                ("id", Num(scalar(c, "id"))),
                ("previous", get(c, "previous").clone()),
                ("question", s(&q)),
                ("hypothesis", s(&h)),
                ("origin", redact(get(c, "origin"))),
                ("citations", redact(get(c, "citations"))),
                ("criterion", redact(get(c, "criterion"))),
                ("recorded_at", s(&text(c, "recorded_at"))),
            ]);
            if qt || ht {
                put(&mut item, "truncated", Bool(true));
            }
            item
        })
        .collect();

    let raw_experiments = array(get(st, "investigation_experiments"), "items");
    let experiments: Vec<Json> = raw_experiments
        .iter()
        .filter(|e| super::super::experiment_records::remote_visible(st, e))
        .rev()
        .take(MAX_LIST)
        .map(|e| {
            let attempts = array(e, "attempts");
            let attempts_proj: Vec<Json> = attempts
                .iter()
                .take(MAX_LIST)
                .map(|a| {
                    obj(vec![
                        ("ticket", s(&text(a, "ticket"))),
                        ("status", s(&text(a, "status"))),
                        ("record", s(&text(a, "record"))),
                        ("verdict", s(&text(get(a, "evaluation"), "verdict"))),
                        ("explanation", s(&text(get(a, "evaluation"), "explanation"))),
                    ])
                })
                .collect();
            obj(vec![
                ("id", Num(scalar(e, "id"))),
                ("claim", Num(scalar(e, "claim"))),
                ("tool", s(&text(get(e, "operation"), "tool"))),
                ("operation", redact(get(e, "operation"))),
                ("criterion", redact(get(e, "criterion"))),
                ("mapping", redact(get(e, "mapping"))),
                ("attempts_total", Num(attempts.len().to_string())),
                ("attempts", Arr(attempts_proj)),
            ])
        })
        .collect();

    let mut guidance = obj(vec![
        ("enabled", Bool(guidance_enabled)),
        ("instructions", s(&guidance_text)),
    ]);
    if guidance_trunc {
        put(&mut guidance, "truncated", Bool(true));
    }

    obj(vec![
        ("busy", Bool(boolean(st, "busy"))),
        ("notice", s(&text(st, "notice"))),
        ("notice_error", Bool(boolean(st, "notice_error"))),
        ("retention_enabled", Bool(!boolean(st, "investigation_retention_off"))),
        ("retention_status", s(&text(st, "investigation_retention"))),
        ("guidance", guidance),
        ("records_total", Num(records_total.to_string())),
        ("records", Arr(records)),
        ("claims_total", Num(claims.len().to_string())),
        ("claims", Arr(claims)),
        ("experiments_total", Num(experiments.len().to_string())),
        ("experiments", Arr(experiments)),
        ("active_record", s(&text(st, "investigation_record_id"))),
        ("graph_query", redact(get(st, "investigation_graph_query"))),
    ])
}

// ----------------------------------------------------------------- screen

fn parse_offset(raw: &str) -> usize {
    raw.parse::<usize>().unwrap_or(0)
}

fn records_list_screen(sc: &Screen, offset: usize) -> Json {
    let records = array(sc.data, "records");
    let mut rows = vec![
        form_button("Search records", "investigation.records_search", &[]),
        call(
            if boolean(sc.data, "retention_enabled") {
                "Retention: on (tap to turn off)"
            } else {
                "Retention: off (tap to turn on)"
            },
            "investigation.retention_toggle",
            &[],
        ),
    ];
    for r in records.iter().skip(offset).take(PAGE_SIZE) {
        let id = text(r, "id");
        let tag = if boolean(r, "legacy") { "legacy · " } else { "" };
        let path = text(get(r, "args"), "path");
        let target = if !path.is_empty() {
            path
        } else {
            text(get(r, "args"), "url")
        };
        let label = format!("{tag}{} · {} · {id}", text(r, "tool"), target);
        rows.push(view(&label, "investigation", "record", &id));
    }
    if offset > 0 {
        rows.push(view(
            "Previous records",
            "investigation",
            "records",
            &offset.saturating_sub(PAGE_SIZE).to_string(),
        ));
    }
    if offset + PAGE_SIZE < records.len() {
        rows.push(view(
            "Next records",
            "investigation",
            "records",
            &(offset + PAGE_SIZE).to_string(),
        ));
    }
    rows.push(rc_button("Back", "rc_back"));
    pills(&format!("Observation records ({})", number(sc.data, "records_total")), rows)
}

fn record_detail_screen(sc: &Screen, id: &str) -> Json {
    let Some(r) = array(sc.data, "records").into_iter().find(|r| text(r, "id") == id) else {
        return card("Observation record", &[("Status", "Record not found".into())], vec![]);
    };
    let legacy = boolean(&r, "legacy");
    let snaps = number(&r, "snapshot_count");
    let mut details = vec![
        ("ID", id.to_string()),
        ("Tool", text(&r, "tool")),
        ("Legacy", if legacy { "Yes".into() } else { "No".into() }),
        ("Arguments", get(&r, "args").string()),
        ("Agent", text(&r, "agent")),
        ("Task", text(&r, "task")),
        ("Snapshots", snaps.to_string()),
        ("Report", text(&r, "report")),
    ];
    if !text(&r, "graph_note").is_empty() {
        details.push(("Graph note", text(&r, "graph_note")));
    }
    let mut actions = vec![
        call(
            "Open on host",
            "investigation.record_open",
            &[("id", id), ("legacy", if legacy { "true" } else { "false" })],
        ),
        call(
            "Delete record",
            "investigation.record_delete",
            &[("id", id), ("legacy", if legacy { "true" } else { "false" })],
        ),
    ];
    if snaps > 0 {
        actions.insert(0, view("Browse observation graph", "investigation", "graph", id));
    }
    card("Observation record", &details, actions)
}

fn graph_screen(sc: &Screen, id: &str) -> Json {
    let Some(r) = array(sc.data, "records").into_iter().find(|r| text(r, "id") == id) else {
        return card("Observation graph", &[("Status", "Record not found".into())], vec![]);
    };
    let snapshots = array(&r, "snapshots");
    let mut rows = vec![
        call("Load all nodes on host", "investigation.graph_browse", &[("id", id), ("mode", "all")]),
    ];
    if snapshots.len() > 1 {
        rows.push(call(
            "Load comparison snapshot",
            "investigation.graph_browse",
            &[("id", id), ("snapshot", "1"), ("mode", "all")],
        ));
    }
    for snap in &snapshots {
        let side = scalar(snap, "side");
        for node in array(snap, "nodes").iter() {
            let nid = scalar(node, "id");
            let label = format!("S{side} [{nid}] {} · {}", text(node, "kind"), text(node, "path"));
            rows.push(call(
                &label,
                "investigation.graph_browse",
                &[("id", id), ("snapshot", &side), ("mode", "node"), ("node_index", &nid)],
            ));
            rows.push(call(
                &format!("Children of [{nid}]"),
                "investigation.graph_browse",
                &[("id", id), ("snapshot", &side), ("mode", "children"), ("node_index", &nid)],
            ));
            rows.push(form_button(
                &format!("Form claim on [{nid}]"),
                "investigation.claim_create",
                &[
                    ("from_node", "true"),
                    ("source_record", id),
                    ("source_snapshot", &side),
                    ("source_node", &nid),
                ],
            ));
        }
    }
    rows.push(rc_button("Back", "rc_back"));
    pills(&format!("Graph · {id}"), rows)
}

fn claims_list_screen(sc: &Screen, offset: usize) -> Json {
    let claims = array(sc.data, "claims");
    let mut rows = vec![form_button("New hypothesis", "investigation.claim_create", &[])];
    for c in claims.iter().skip(offset).take(PAGE_SIZE) {
        let id = scalar(c, "id");
        let q: String = text(c, "question").chars().take(60).collect();
        rows.push(view(&format!("#{id} · {q}"), "investigation", "claim", &id));
    }
    if offset > 0 {
        rows.push(view(
            "Newer hypotheses",
            "investigation",
            "claims",
            &offset.saturating_sub(PAGE_SIZE).to_string(),
        ));
    }
    if offset + PAGE_SIZE < claims.len() {
        rows.push(view(
            "Older hypotheses",
            "investigation",
            "claims",
            &(offset + PAGE_SIZE).to_string(),
        ));
    }
    rows.push(rc_button("Back", "rc_back"));
    pills(&format!("Hypotheses ({})", number(sc.data, "claims_total")), rows)
}

fn claim_detail_screen(sc: &Screen, id: &str) -> Json {
    let Some(c) = array(sc.data, "claims").into_iter().find(|c| scalar(c, "id") == id) else {
        return card("Hypothesis", &[("Status", "Hypothesis not found".into())], vec![]);
    };
    let details = vec![
        ("Revision ID", id.to_string()),
        ("Question", text(&c, "question")),
        ("Hypothesis", text(&c, "hypothesis")),
        ("Origin", get(&c, "origin").string()),
        ("Citations", get(&c, "citations").string()),
        ("Criterion", get(&c, "criterion").string()),
    ];
    card(
        &format!("Hypothesis #{id}"),
        &details,
        vec![
            view("Create revision", "investigation", "claim_revise", id),
            form_button("Plan experiment", "investigation.experiment_create", &[("id", id)]),
            call("Delete revision", "investigation.claim_delete", &[("id", id)]),
        ],
    )
}

fn experiments_list_screen(sc: &Screen, offset: usize) -> Json {
    let exps = array(sc.data, "experiments");
    let mut rows = vec![form_button("New experiment plan", "investigation.experiment_create", &[])];
    for e in exps.iter().skip(offset).take(PAGE_SIZE) {
        let id = scalar(e, "id");
        let label = format!(
            "Plan #{id} · claim #{} · {} · {} attempts",
            scalar(e, "claim"),
            text(e, "tool"),
            number(e, "attempts_total")
        );
        rows.push(view(&label, "investigation", "experiment", &id));
    }
    if offset > 0 {
        rows.push(view(
            "Previous plans",
            "investigation",
            "experiments",
            &offset.saturating_sub(PAGE_SIZE).to_string(),
        ));
    }
    if offset + PAGE_SIZE < exps.len() {
        rows.push(view(
            "Next plans",
            "investigation",
            "experiments",
            &(offset + PAGE_SIZE).to_string(),
        ));
    }
    rows.push(rc_button("Back", "rc_back"));
    pills(&format!("Experiments ({})", number(sc.data, "experiments_total")), rows)
}

fn experiment_detail_screen(sc: &Screen, id: &str) -> Json {
    let Some(e) = array(sc.data, "experiments").into_iter().find(|e| scalar(e, "id") == id) else {
        return card("Experiment", &[("Status", "Experiment plan not found".into())], vec![]);
    };
    let details = vec![
        ("Plan ID", id.to_string()),
        ("Hypothesis ID", scalar(&e, "claim")),
        ("Operation", get(&e, "operation").string()),
        ("Criterion", get(&e, "criterion").string()),
        ("Mapping", get(&e, "mapping").string()),
        ("Attempts", get(&e, "attempts").string()),
    ];
    card(
        &format!("Experiment #{id}"),
        &details,
        vec![
            call("Run experiment", "investigation.experiment_run", &[("id", id)]),
            call("Delete plan", "investigation.experiment_delete", &[("id", id)]),
        ],
    )
}

fn screen(sc: &Screen) -> Json {
    let p = page(sc.view);
    let r = record(sc.view);
    match p.as_str() {
        "records" => records_list_screen(sc, parse_offset(&r)),
        "record" => record_detail_screen(sc, &r),
        "graph" => graph_screen(sc, &r),
        "claims" => claims_list_screen(sc, parse_offset(&r)),
        "claim" => claim_detail_screen(sc, &r),
        "claim_revise" => {
            let mut values = array(sc.data, "claims")
                .into_iter()
                .find(|c| scalar(c, "id") == r)
                .unwrap_or_else(|| obj(vec![]));
            put(&mut values, "id", s(&r));
            form(sc.catalog, "investigation.claim_revise", &values, Some("Revise hypothesis"))
        }
        "experiments" => experiments_list_screen(sc, parse_offset(&r)),
        "experiment" => experiment_detail_screen(sc, &r),
        "guidance" => {
            let g = get(sc.data, "guidance");
            form(sc.catalog, "investigation.guidance_save", g, Some("Investigation guidance"))
        }
        _ => {
            let g = get(sc.data, "guidance");
            let g_on = boolean(g, "enabled");
            let r_on = boolean(sc.data, "retention_enabled");
            let rows = vec![
                view(&format!("Observation records ({})", number(sc.data, "records_total")), "investigation", "records", "0"),
                view(&format!("Hypotheses ({})", number(sc.data, "claims_total")), "investigation", "claims", "0"),
                view(&format!("Experiments ({})", number(sc.data, "experiments_total")), "investigation", "experiments", "0"),
                call(
                    if g_on { "Additional guidance: on" } else { "Additional guidance: off" },
                    "investigation.guidance_toggle",
                    &[],
                ),
                view("Edit investigation guidance", "investigation", "guidance", ""),
                call(
                    if r_on { "Retain new reports: on" } else { "Retain new reports: off" },
                    "investigation.retention_toggle",
                    &[],
                ),
            ];
            let notice = text(sc.data, "notice");
            let ret = text(sc.data, "retention_status");
            if notice.is_empty() && ret.is_empty() {
                pills("Investigation", rows)
            } else {
                let mut fields = Vec::new();
                if !notice.is_empty() {
                    fields.push(field_ui("notice", "Notice", &notice, "readonly"));
                }
                if !ret.is_empty() {
                    fields.push(field_ui("retention", "Retention", &ret, "readonly"));
                }
                let mut m = modal("Investigation", fields, rows);
                put(&mut m, "presentation", s("pills"));
                m
            }
        }
    }
}

pub(super) static AREA: Area = Area {
    id: "investigation",
    title: "Investigation",
    commands: COMMANDS,
    views: VIEWS,
    internal: &[],
    project,
    screen,
};

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_fs::MetadataExt;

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
        let dir = std::env::temp_dir().join(format!("rllm-inv-{tag}-{}", now()));
        fs::create_dir_all(&dir).unwrap();
        let canon = dir.canonicalize().unwrap();
        let meta = fs::metadata(&canon).unwrap();
        let root_str = canon.to_string_lossy().into_owned();
        put(st, "approval_root", s(&root_str));
        put(st, "approval_root_identity", s(&format!("{}:{}", meta.dev(), meta.ino())));
        (canon, root_str, meta.dev(), meta.ino())
    }

    fn seed_identity(dev: u64, ino: u64, size: u64) -> Json {
        obj(vec![
            ("dev", Num(dev.to_string())),
            ("ino", Num(ino.to_string())),
            ("size", Num(size.to_string())),
            ("modified_seconds", Num("100".into())),
            ("modified_nanos", Num("0".into())),
            ("changed_seconds", Num("100".into())),
            ("changed_nanos", Num("0".into())),
        ])
    }

    fn seed_observation(st: &mut Json, root_str: &str, dev: u64, ino: u64, rec_id: &str) {
        let dir_hex = "737263"; // "src"
        let file_hex = "7372632f612e747874"; // "src/a.txt"
        let sha = harness_rules::sha256(b"hello");
        let snapshot = obj(vec![
            ("schema", Num("1".into())),
            ("kind", s("directory")),
            ("selected_hex", s(dir_hex)),
            ("workspace_identity", seed_identity(dev, ino, 0)),
            ("coverage", s("Complete")),
            ("sampled_bytes", Num("5".into())),
            ("bytes_read", Num("5".into())),
            ("notes", Arr(vec![])),
            (
                "nodes",
                Arr(vec![
                    obj(vec![
                        ("id", Num("0".into())),
                        ("path_hex", s(dir_hex)),
                        ("path", s("src")),
                        ("kind", s("Directory")),
                        ("identity", seed_identity(dev, ino, 0)),
                        ("coverage", s("Complete")),
                        ("sample", Null),
                        ("format_candidates", Arr(vec![])),
                        ("notes", Arr(vec![])),
                    ]),
                    obj(vec![
                        ("id", Num("1".into())),
                        ("path_hex", s(file_hex)),
                        ("path", s("src/a.txt")),
                        ("kind", s("File")),
                        ("identity", seed_identity(dev, ino, 5)),
                        ("coverage", s("Complete")),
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
        ]);
        let args = obj(vec![("path", s("src"))]);
        let record = obj(vec![
            ("schema", Num("1".into())),
            ("id", s(rec_id)),
            ("recorded_at", s(&now())),
            ("tool", s("inspect")),
            ("args", args.clone()),
            ("workspace", s(root_str)),
            ("workspace_identity", s(&format!("{dev}:{ino}"))),
            ("policy", harness_rules::observation_binding(st, "inspect", &args)),
            ("chat", s(&text(st, "active"))),
            ("agent", s("General")),
            ("task", s("Inspect src")),
            ("mode", s("")),
            ("depth", Num("0".into())),
            ("report", s("Directory inspection of src")),
            ("snapshots", Arr(vec![snapshot])),
        ]);
        let mut items = array(get(st, "investigation_records"), "items");
        items.push(record);
        put(
            st,
            "investigation_records",
            obj(vec![("schema", Num("1".into())), ("items", Arr(items))]),
        );
    }

    #[test]
    fn guidance_and_retention_commands() {
        let mut st = fresh();
        invoke_at(&mut st, "", "investigation.guidance_toggle", &obj(vec![])).unwrap();
        assert!(!boolean(get(&project(&st), "guidance"), "enabled"));

        invoke_at(
            &mut st,
            "",
            "investigation.guidance_save",
            &obj(vec![("instructions", s("Verify every file hash before drawing conclusions."))]),
        )
        .unwrap();
        assert_eq!(
            text(get(&project(&st), "guidance"), "instructions"),
            "Verify every file hash before drawing conclusions."
        );

        invoke_at(&mut st, "", "investigation.retention_toggle", &obj(vec![])).unwrap();
        assert!(!boolean(&project(&st), "retention_enabled"));
    }

    #[test]
    fn records_search_open_graph_and_delete() {
        let mut st = fresh();
        let (ws, root_str, dev, ino) = temp_workspace(&mut st, "rec");
        seed_observation(&mut st, &root_str, dev, ino, "obs-1");
        seed_observation(&mut st, &root_str, dev, ino, "obs-2");

        invoke_at(
            &mut st,
            &root_str,
            "investigation.records_search",
            &obj(vec![("query", s("src"))]),
        )
        .unwrap();
        assert_eq!(text(&st, "dialog"), "investigation_records");

        invoke_at(&mut st, &root_str, "investigation.record_open", &obj(vec![("id", s("obs-1"))])).unwrap();
        assert_eq!(text(&st, "investigation_record_id"), "obs-1", "notice={}", text(&st, "notice"));

        // Graph browse: all, node, children
        invoke_at(
            &mut st,
            &root_str,
            "investigation.graph_browse",
            &obj(vec![("id", s("obs-1")), ("mode", s("all"))]),
        )
        .unwrap();
        assert_eq!(text(&st, "dialog"), "investigation_graph");

        invoke_at(
            &mut st,
            &root_str,
            "investigation.graph_browse",
            &obj(vec![
                ("id", s("obs-1")),
                ("mode", s("node")),
                ("node_index", Num("1".into())),
            ]),
        )
        .unwrap();
        assert_eq!(number(get(&st, "investigation_graph_query"), "node"), 1);

        invoke_at(
            &mut st,
            &root_str,
            "investigation.graph_browse",
            &obj(vec![
                ("id", s("obs-1")),
                ("mode", s("children")),
                ("node_index", Num("0".into())),
            ]),
        )
        .unwrap();
        assert_eq!(number(get(&st, "investigation_graph_query"), "children"), 0);

        // Delete accessible record (direct path) and managed record (management path)
        invoke_at(
            &mut st,
            &root_str,
            "investigation.record_delete",
            &obj(vec![("id", s("obs-1")), ("managed", Bool(false))]),
        )
        .unwrap();
        assert_eq!(array(get(&st, "investigation_records"), "items").len(), 1);

        invoke_at(
            &mut st,
            &root_str,
            "investigation.record_delete",
            &obj(vec![("id", s("obs-2")), ("managed", Bool(true))]),
        )
        .unwrap();
        assert_eq!(array(get(&st, "investigation_records"), "items").len(), 0);

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn claims_and_experiments_lifecycle_and_scope() {
        let mut st = fresh();
        let (ws, root_str, dev, ino) = temp_workspace(&mut st, "claims");
        seed_observation(&mut st, &root_str, dev, ino, "obs-10");

        // Create claim from node with deterministic size criterion
        invoke_at(
            &mut st,
            &root_str,
            "investigation.claim_create",
            &obj(vec![
                ("question", s("How large is src/a.txt?")),
                ("hypothesis", s("It is exactly 5 bytes.")),
                ("from_node", Bool(true)),
                ("criterion_method", s("size")),
                ("source_record", s("obs-10")),
                ("source_snapshot", s("0")),
                ("source_node", s("1")),
                ("expected", s("5")),
            ]),
        )
        .unwrap();
        assert_eq!(array(get(&st, "investigation_claims"), "items").len(), 1, "notice={}", text(&st, "notice"));

        // Revise claim #1 -> creates claim #2
        invoke_at(
            &mut st,
            &root_str,
            "investigation.claim_revise",
            &obj(vec![
                ("id", s("1")),
                ("question", s("Is src/a.txt a regular file?")),
                ("hypothesis", s("src/a.txt has kind File.")),
                ("criterion_method", s("kind")),
                ("source_record", s("obs-10")),
                ("source_snapshot", s("0")),
                ("source_node", s("1")),
                ("expected", s("File")),
            ]),
        )
        .unwrap();
        assert_eq!(array(get(&st, "investigation_claims"), "items").len(), 2);

        // Create experiment plan from claim #2 (auto-prefills inspect/path/mapping from claim!)
        invoke_at(
            &mut st,
            &root_str,
            "investigation.experiment_create",
            &obj(vec![("id", s("2"))]),
        )
        .unwrap();
        assert_eq!(array(get(&st, "investigation_experiments"), "items").len(), 1, "notice={}", text(&st, "notice"));

        // Run experiment plan #1 -> stages approval
        invoke_at(
            &mut st,
            &root_str,
            "investigation.experiment_run",
            &obj(vec![("id", s("1"))]),
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "experiments", "notice={}", text(&st, "notice"));
        put(&mut st, "pending", Null);
        put(&mut st, "dialog", Null);

        // Scope enforcement: Operate cannot invoke Admin experiment_delete
        let denied = invoke(
            &mut st,
            Scope::Operate,
            "investigation.experiment_delete",
            &obj(vec![("id", s("1"))]),
            &mut |_, _, _| unreachable!("scope check must reject"),
        );
        assert!(denied.is_err());

        // Delete experiment plan #1
        invoke_at(
            &mut st,
            &root_str,
            "investigation.experiment_delete",
            &obj(vec![("id", s("1"))]),
        )
        .unwrap();
        assert_eq!(array(get(&st, "investigation_experiments"), "items").len(), 0);

        // Delete leaf claim #2, then claim #1
        invoke_at(
            &mut st,
            &root_str,
            "investigation.claim_delete",
            &obj(vec![("id", s("2")), ("managed", Bool(false))]),
        )
        .unwrap();
        invoke_at(
            &mut st,
            &root_str,
            "investigation.claim_delete",
            &obj(vec![("id", s("1")), ("managed", Bool(true))]),
        )
        .unwrap();
        assert_eq!(array(get(&st, "investigation_claims"), "items").len(), 0);

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn project_never_leaks_seeded_secret() {
        let mut st = fresh();
        let marker = "SECRET-INV-TOKEN-42";
        put(
            &mut st,
            "investigation_records",
            obj(vec![
                ("schema", Num("1".into())),
                (
                    "items",
                    Arr(vec![obj(vec![
                        ("id", s("r1")),
                        ("tool", s("web_read")),
                        ("args", obj(vec![("url", s("https://example.com")), ("api_key", s(marker))])),
                        ("report", s("ok")),
                    ])]),
                ),
            ]),
        );
        assert!(!project(&st).string().contains(marker));
    }
}
