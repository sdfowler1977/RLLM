//! Remote control area: agent profiles, LLM chains, default/chat agent selection,
//! answer/agent modes, global instructions, skills library, tools, and manual tool review.

use super::*;

const MAX_TEXT_BYTES: usize = 64 * 1024;
const MAX_LIST_ITEMS: usize = 500;

fn bounded_str(raw: &str) -> (String, bool) {
    if raw.len() <= MAX_TEXT_BYTES {
        return (raw.to_string(), false);
    }
    let mut end = MAX_TEXT_BYTES;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    (raw[..end].to_string(), true)
}

fn agent_options(st: &Json) -> Vec<(String, String)> {
    indexes(st, "agents", "name")
}

fn skill_options(st: &Json) -> Vec<(String, String)> {
    indexes(st, "skills", "name")
}

fn builtin_skill_groups() -> Vec<(String, String, Vec<Json>)> {
    let entries = super::super::harness::builtin_skill_entries();
    let skills_menu = super::super::harness::modal_for(&obj(vec![("dialog", s("skills"))]));
    let mut out = Vec::new();
    for btn in array(&skills_menu, "buttons") {
        let ev = text(&btn, "event");
        let Some(gid) = ev.strip_prefix("skill_group:") else { continue };
        let gname = text(&btn, "label");
        let group_menu = super::super::harness::modal_for(&obj(vec![
            ("dialog", s("builtin_skills")),
            ("builtin_skill_group", s(gid)),
        ]));
        let mut group_skills = Vec::new();
        for sbtn in array(&group_menu, "buttons") {
            let sev = text(&sbtn, "event");
            let Some(sid) = sev.strip_prefix("builtin_skill:") else { continue };
            if let Some(entry) = entries.iter().find(|e| text(e, "id") == sid) {
                group_skills.push(entry.clone());
            } else {
                group_skills.push(obj(vec![
                    ("id", s(sid)),
                    ("name", s(&text(&sbtn, "label"))),
                    ("instructions", s("")),
                ]));
            }
        }
        out.push((gid.to_string(), gname, group_skills));
    }
    out
}

fn builtin_skill_options(_st: &Json) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (_, group_name, skills) in builtin_skill_groups() {
        for skill in skills {
            out.push((text(&skill, "id"), format!("{group_name} · {}", text(&skill, "name"))));
        }
    }
    out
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

fn profile_agent_mode_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        (String::new(), "No default".into()),
        ("deep".into(), "Deep".into()),
        ("plan_execute".into(), "Plan and execute".into()),
        ("supervisor".into(), "Supervisor".into()),
    ]
}

fn chat_agent_mode_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("profile".into(), "Use profile default".into()),
        ("deep".into(), "Deep".into()),
        ("plan_execute".into(), "Plan and execute".into()),
        ("supervisor".into(), "Supervisor".into()),
    ]
}

fn answer_mode_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("auto".into(), "Auto".into()),
        ("direct".into(), "Direct answer".into()),
        ("lookup".into(), "Quick lookup".into()),
        ("investigate".into(), "Investigation".into()),
    ]
}

fn connection_choice_options(st: &Json) -> Vec<(String, String)> {
    let mut out = vec![("primary".into(), "Inherit chat connection".into())];
    for (i, p) in array(st, "profiles").iter().enumerate() {
        let label = super::super::interaction::connection_label(p);
        out.push((i.to_string(), if label.is_empty() { format!("Connection #{}", i + 1) } else { label }));
    }
    out
}

fn parallel_model_options(st: &Json) -> Vec<(String, String)> {
    let mut out = vec![("none".into(), "None".into())];
    for (i, p) in array(st, "profiles").iter().enumerate() {
        let label = super::super::interaction::connection_label(p);
        out.push((i.to_string(), if label.is_empty() { format!("Connection #{}", i + 1) } else { label }));
    }
    out
}

fn manual_tool_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("reader".into(), "Read workspace file".into()),
        ("search".into(), "Search workspace files".into()),
        ("drive_reader".into(), "Read network file".into()),
        ("phone_reader".into(), "Read device file".into()),
        ("script_check".into(), "Check shell script syntax".into()),
        ("script_run".into(), "Run shell script".into()),
    ]
}

fn parse_agent_index(st: &Json, params: &Json, key: &str) -> Result<usize> {
    let raw = param_text(params, key);
    let idx = raw.parse::<usize>().map_err(|_| "Choose an agent profile".to_string())?;
    if idx >= array(st, "agents").len() {
        return Err("Agent profile not found".into());
    }
    Ok(idx)
}

fn parse_skill_index(st: &Json, params: &Json, key: &str) -> Result<usize> {
    let raw = param_text(params, key);
    let idx = raw.parse::<usize>().map_err(|_| "Choose a custom skill".to_string())?;
    if idx >= array(st, "skills").len() {
        return Err("Custom skill not found".into());
    }
    Ok(idx)
}

fn build_agent_inputs(params: &Json) -> Json {
    let mut o = obj(vec![]);
    for key in [
        "name",
        "instructions",
        "tools",
        "role",
        "sub_role",
        "specialty",
        "agent_mode",
        "parallel_model",
    ] {
        let v = get(params, key);
        if *v != Null && !(key == "tools" && matches!(v, Str(t) if t.trim().is_empty())) {
            put(&mut o, key, v.clone());
        }
    }
    for key in ["investigation_preferences", "override_chat_connection", "parallel", "parallel_grounding"] {
        if let Bool(b) = get(params, key) {
            put(&mut o, key, Bool(*b));
        }
    }
    if let Num(n) | Str(n) = get(params, "parallel_agents_max_lanes") {
        put(&mut o, "parallel_agents_max_lanes", Num(n.clone()));
    }
    o
}

// ----------------------------------------------------------------- plans

fn plan_create(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("agent_new"), step("agent_save", build_agent_inputs(params))])
}

fn plan_update(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let index = parse_agent_index(st, params, "index")?;
    Ok(vec![
        bare(&format!("agent_edit:{index}")),
        step("agent_save", build_agent_inputs(params)),
    ])
}

fn plan_update_tools(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("agent_permissions"),
        step("agent_save", obj(vec![("tools", s(&param_text(params, "tools")))])),
    ])
}

fn plan_delete(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let index = parse_agent_index(st, params, "index")?;
    Ok(vec![
        bare(&format!("agent_manage:{index}")),
        bare("agent_delete_review"),
        bare("agent_delete"),
    ])
}

fn plan_select_chat_agent(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let index = parse_agent_index(st, params, "index")?;
    Ok(vec![bare(&format!("chat_agent:{index}"))])
}

fn plan_set_default_agent(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let index = parse_agent_index(st, params, "index")?;
    Ok(vec![bare(&format!("default_agent:{index}"))])
}

fn plan_add_model(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let agent_index = parse_agent_index(st, params, "agent_index")?;
    let agent = array(st, "agents")[agent_index].clone();
    let new_slot = super::super::harness::agent_models(&agent).len();
    let connection = param_text(params, "connection");
    let mut done_inputs = obj(vec![]);
    put(&mut done_inputs, &format!("profile_model_{new_slot}"), s(&connection));
    Ok(vec![
        bare(&format!("agent_edit:{agent_index}")),
        bare("agent_models"),
        bare("agent_model_add"),
        step("agent_models_done", done_inputs),
        bare("agent_save"),
    ])
}

fn plan_set_model(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let agent_index = parse_agent_index(st, params, "agent_index")?;
    let slot = number(params, "slot");
    let agent = array(st, "agents")[agent_index].clone();
    let len = super::super::harness::agent_models(&agent).len();
    if slot >= len {
        return Err("Profile LLM entry no longer exists".into());
    }
    let connection = param_text(params, "connection");
    let mut done_inputs = obj(vec![]);
    put(&mut done_inputs, &format!("profile_model_{slot}"), s(&connection));
    Ok(vec![
        bare(&format!("agent_edit:{agent_index}")),
        bare("agent_models"),
        step("agent_models_done", done_inputs),
        bare("agent_save"),
    ])
}

fn plan_move_model_up(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let agent_index = parse_agent_index(st, params, "agent_index")?;
    let slot = number(params, "slot");
    Ok(vec![
        bare(&format!("agent_edit:{agent_index}")),
        bare("agent_models"),
        bare(&format!("agent_model_up:{slot}")),
        bare("agent_models_done"),
        bare("agent_save"),
    ])
}

fn plan_move_model_down(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let agent_index = parse_agent_index(st, params, "agent_index")?;
    let slot = number(params, "slot");
    Ok(vec![
        bare(&format!("agent_edit:{agent_index}")),
        bare("agent_models"),
        bare(&format!("agent_model_down:{slot}")),
        bare("agent_models_done"),
        bare("agent_save"),
    ])
}

fn plan_remove_model(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let agent_index = parse_agent_index(st, params, "agent_index")?;
    let slot = number(params, "slot");
    Ok(vec![
        bare(&format!("agent_edit:{agent_index}")),
        bare("agent_models"),
        bare(&format!("agent_model_remove:{slot}")),
        bare("agent_models_done"),
        bare("agent_save"),
    ])
}

fn plan_toggle_custom_skill(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let agent_index = parse_agent_index(st, params, "agent_index")?;
    let skill_index = parse_skill_index(st, params, "skill_index")?;
    let enabled = boolean(params, "enabled");
    let mut inputs = obj(vec![]);
    put(&mut inputs, &format!("skill_{skill_index}"), Bool(enabled));
    Ok(vec![
        bare(&format!("agent_edit:{agent_index}")),
        step("agent_save", inputs),
    ])
}

fn plan_toggle_child(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let agent_index = parse_agent_index(st, params, "agent_index")?;
    let child_index = parse_agent_index(st, params, "child_index")?;
    if agent_index == child_index {
        return Err("An agent profile cannot call itself as a child".into());
    }
    let enabled = boolean(params, "enabled");
    let mut inputs = obj(vec![]);
    put(&mut inputs, &format!("child_{child_index}"), Bool(enabled));
    Ok(vec![
        bare(&format!("agent_edit:{agent_index}")),
        step("agent_save", inputs),
    ])
}

fn plan_set_agent_mode(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mode = param_text(params, "mode");
    Ok(vec![bare(&format!("agent_mode:{mode}"))])
}

fn plan_set_answer_mode(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mode = param_text(params, "mode");
    Ok(vec![bare(&format!("answer_mode:{mode}"))])
}

fn plan_set_instructions(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("instructions"),
        step("instructions_save", obj(vec![("instructions", s(&param_text(params, "instructions")))])),
    ])
}

fn plan_create_skill(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mut inputs = obj(vec![
        ("name", s(&param_text(params, "name"))),
        ("instructions", s(&param_text(params, "instructions"))),
    ]);
    if get(params, "when") != &Null {
        put(&mut inputs, "when", s(&param_text(params, "when")));
    }
    Ok(vec![bare("skill_new"), step("skill_save", inputs)])
}

fn plan_update_skill(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let index = parse_skill_index(st, params, "index")?;
    let mut inputs = obj(vec![]);
    for key in ["name", "when", "instructions"] {
        if get(params, key) != &Null {
            put(&mut inputs, key, s(&param_text(params, key)));
        }
    }
    Ok(vec![
        bare(&format!("skill_edit:{index}")),
        step("skill_save", inputs),
    ])
}

fn plan_toggle_builtin_skill(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "id");
    Ok(vec![
        bare(&format!("builtin_skill:{id}")),
        bare("builtin_skill_toggle"),
    ])
}

fn plan_manual_tool(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let tool = param_text(params, "tool");
    let mut inputs = obj(vec![]);
    if get(params, "path") != &Null {
        put(&mut inputs, "path", s(&param_text(params, "path")));
    }
    if get(params, "query") != &Null {
        put(&mut inputs, "query", s(&param_text(params, "query")));
    }
    Ok(vec![bare(&tool), step("manual_tool", inputs)])
}

// --------------------------------------------------------------- params

const CREATE_AGENT_PARAMS: &[Param] = &[
    Param { key: "name", label: "Agent name", kind: Kind::Text, required: true },
    Param { key: "instructions", label: "Agent instructions", kind: Kind::Multiline, required: false },
    Param { key: "investigation_preferences", label: "Use additional investigation guidance", kind: Kind::Check, required: false },
    Param { key: "override_chat_connection", label: "Override chat's selected connection with this profile's LLMs", kind: Kind::Check, required: false },
    Param { key: "tools", label: "Allowed tools (comma-separated)", kind: Kind::Multiline, required: false },
    Param { key: "role", label: "Execution role", kind: Kind::Choice(role_options), required: false },
    Param { key: "sub_role", label: "Sub-role (Role:Sub)", kind: Kind::Text, required: false },
    Param { key: "specialty", label: "Legacy specialty", kind: Kind::Text, required: false },
    Param { key: "agent_mode", label: "Default agent mode", kind: Kind::Choice(profile_agent_mode_options), required: false },
    Param { key: "parallel", label: "Parallel mode", kind: Kind::Check, required: false },
    Param { key: "parallel_model", label: "Second model (parallel mode)", kind: Kind::Choice(parallel_model_options), required: false },
    Param { key: "parallel_grounding", label: "Research discrepancies on web", kind: Kind::Check, required: false },
    Param { key: "parallel_agents_max_lanes", label: "Max parallel child lanes", kind: Kind::Number(1, 8), required: false },
];

const UPDATE_AGENT_PARAMS: &[Param] = &[
    Param { key: "index", label: "Agent profile", kind: Kind::Choice(agent_options), required: true },
    Param { key: "name", label: "Agent name", kind: Kind::Text, required: false },
    Param { key: "instructions", label: "Agent instructions", kind: Kind::Multiline, required: false },
    Param { key: "investigation_preferences", label: "Use additional investigation guidance", kind: Kind::Check, required: false },
    Param { key: "override_chat_connection", label: "Override chat's selected connection with this profile's LLMs", kind: Kind::Check, required: false },
    Param { key: "tools", label: "Allowed tools (comma-separated)", kind: Kind::Multiline, required: false },
    Param { key: "role", label: "Execution role", kind: Kind::Choice(role_options), required: false },
    Param { key: "sub_role", label: "Sub-role (Role:Sub)", kind: Kind::Text, required: false },
    Param { key: "specialty", label: "Legacy specialty", kind: Kind::Text, required: false },
    Param { key: "agent_mode", label: "Default agent mode", kind: Kind::Choice(profile_agent_mode_options), required: false },
    Param { key: "parallel", label: "Parallel mode", kind: Kind::Check, required: false },
    Param { key: "parallel_model", label: "Second model (parallel mode)", kind: Kind::Choice(parallel_model_options), required: false },
    Param { key: "parallel_grounding", label: "Research discrepancies on web", kind: Kind::Check, required: false },
    Param { key: "parallel_agents_max_lanes", label: "Max parallel child lanes", kind: Kind::Number(1, 8), required: false },
];

const UPDATE_TOOLS_PARAMS: &[Param] = &[
    Param { key: "tools", label: "Allowed tools (comma-separated)", kind: Kind::Multiline, required: false },
];

const AGENT_INDEX_PARAMS: &[Param] = &[
    Param { key: "index", label: "Agent profile", kind: Kind::Choice(agent_options), required: true },
];

const ADD_MODEL_PARAMS: &[Param] = &[
    Param { key: "agent_index", label: "Agent profile", kind: Kind::Choice(agent_options), required: true },
    Param { key: "connection", label: "LLM connection", kind: Kind::Choice(connection_choice_options), required: true },
];

const SET_MODEL_PARAMS: &[Param] = &[
    Param { key: "agent_index", label: "Agent profile", kind: Kind::Choice(agent_options), required: true },
    Param { key: "slot", label: "Slot index (0-based)", kind: Kind::Number(0, 31), required: true },
    Param { key: "connection", label: "LLM connection", kind: Kind::Choice(connection_choice_options), required: true },
];

const MODEL_SLOT_PARAMS: &[Param] = &[
    Param { key: "agent_index", label: "Agent profile", kind: Kind::Choice(agent_options), required: true },
    Param { key: "slot", label: "Slot index (0-based)", kind: Kind::Number(0, 31), required: true },
];

const TOGGLE_CUSTOM_SKILL_PARAMS: &[Param] = &[
    Param { key: "agent_index", label: "Agent profile", kind: Kind::Choice(agent_options), required: true },
    Param { key: "skill_index", label: "Custom skill", kind: Kind::Choice(skill_options), required: true },
    Param { key: "enabled", label: "Enabled on this agent", kind: Kind::Check, required: true },
];

const TOGGLE_CHILD_PARAMS: &[Param] = &[
    Param { key: "agent_index", label: "Parent agent profile", kind: Kind::Choice(agent_options), required: true },
    Param { key: "child_index", label: "Callable child profile", kind: Kind::Choice(agent_options), required: true },
    Param { key: "enabled", label: "Callable as child", kind: Kind::Check, required: true },
];

const AGENT_MODE_PARAMS: &[Param] = &[
    Param { key: "mode", label: "Agent mode", kind: Kind::Choice(chat_agent_mode_options), required: true },
];

const ANSWER_MODE_PARAMS: &[Param] = &[
    Param { key: "mode", label: "Answer mode", kind: Kind::Choice(answer_mode_options), required: true },
];

const INSTRUCTIONS_PARAMS: &[Param] = &[
    Param { key: "instructions", label: "Global instructions", kind: Kind::Multiline, required: false },
];

const CREATE_SKILL_PARAMS: &[Param] = &[
    Param { key: "name", label: "Skill name", kind: Kind::Text, required: true },
    Param { key: "when", label: "When to use it", kind: Kind::Text, required: false },
    Param { key: "instructions", label: "Instructions", kind: Kind::Multiline, required: false },
];

const UPDATE_SKILL_PARAMS: &[Param] = &[
    Param { key: "index", label: "Custom skill", kind: Kind::Choice(skill_options), required: true },
    Param { key: "name", label: "Skill name", kind: Kind::Text, required: false },
    Param { key: "when", label: "When to use it", kind: Kind::Text, required: false },
    Param { key: "instructions", label: "Instructions", kind: Kind::Multiline, required: false },
];

const BUILTIN_SKILL_PARAMS: &[Param] = &[
    Param { key: "id", label: "Built-in skill", kind: Kind::Choice(builtin_skill_options), required: true },
];

const MANUAL_TOOL_PARAMS: &[Param] = &[
    Param { key: "tool", label: "Operation", kind: Kind::Choice(manual_tool_options), required: true },
    Param { key: "path", label: "Relative path", kind: Kind::Path, required: false },
    Param { key: "query", label: "Search query (search only)", kind: Kind::Text, required: false },
];

const COMMANDS: &[Command] = &[
    Command {
        id: "agents.create",
        title: "Add agent profile",
        scope: Scope::Configure,
        params: CREATE_AGENT_PARAMS,
        plan: plan_create,
        covers: &["agent_new", "agent_save"],
    },
    Command {
        id: "agents.update",
        title: "Save agent profile",
        scope: Scope::Configure,
        params: UPDATE_AGENT_PARAMS,
        plan: plan_update,
        covers: &["agent_edit:*", "agent_save"],
    },
    Command {
        id: "agents.update_tools",
        title: "Save active agent tools",
        scope: Scope::Configure,
        params: UPDATE_TOOLS_PARAMS,
        plan: plan_update_tools,
        covers: &["agent_permissions", "agent_save"],
    },
    Command {
        id: "agents.delete",
        title: "Delete agent profile",
        scope: Scope::Configure,
        params: AGENT_INDEX_PARAMS,
        plan: plan_delete,
        covers: &["agent_manage:*", "agent_delete_review", "agent_delete"],
    },
    Command {
        id: "agents.select_chat_agent",
        title: "Select chat main agent",
        scope: Scope::Operate,
        params: AGENT_INDEX_PARAMS,
        plan: plan_select_chat_agent,
        covers: &["chat_agent:*"],
    },
    Command {
        id: "agents.set_default_agent",
        title: "Set default main agent",
        scope: Scope::Configure,
        params: AGENT_INDEX_PARAMS,
        plan: plan_set_default_agent,
        covers: &["default_agent:*"],
    },
    Command {
        id: "agents.add_model",
        title: "Add LLM to agent profile",
        scope: Scope::Configure,
        params: ADD_MODEL_PARAMS,
        plan: plan_add_model,
        covers: &["agent_edit:*", "agent_models", "agent_model_add", "agent_models_done", "agent_save"],
    },
    Command {
        id: "agents.set_model",
        title: "Set agent profile LLM slot",
        scope: Scope::Configure,
        params: SET_MODEL_PARAMS,
        plan: plan_set_model,
        covers: &["agent_edit:*", "agent_models", "agent_models_done", "agent_save"],
    },
    Command {
        id: "agents.move_model_up",
        title: "Move agent LLM up",
        scope: Scope::Configure,
        params: MODEL_SLOT_PARAMS,
        plan: plan_move_model_up,
        covers: &["agent_edit:*", "agent_models", "agent_model_up:*", "agent_models_done", "agent_save"],
    },
    Command {
        id: "agents.move_model_down",
        title: "Move agent LLM down",
        scope: Scope::Configure,
        params: MODEL_SLOT_PARAMS,
        plan: plan_move_model_down,
        covers: &["agent_edit:*", "agent_models", "agent_model_down:*", "agent_models_done", "agent_save"],
    },
    Command {
        id: "agents.remove_model",
        title: "Remove agent LLM slot",
        scope: Scope::Configure,
        params: MODEL_SLOT_PARAMS,
        plan: plan_remove_model,
        covers: &["agent_edit:*", "agent_models", "agent_model_remove:*", "agent_models_done", "agent_save"],
    },
    Command {
        id: "agents.toggle_custom_skill",
        title: "Toggle custom skill on agent",
        scope: Scope::Configure,
        params: TOGGLE_CUSTOM_SKILL_PARAMS,
        plan: plan_toggle_custom_skill,
        covers: &["agent_edit:*", "agent_save"],
    },
    Command {
        id: "agents.toggle_child",
        title: "Toggle callable child profile",
        scope: Scope::Configure,
        params: TOGGLE_CHILD_PARAMS,
        plan: plan_toggle_child,
        covers: &["agent_edit:*", "agent_save"],
    },
    Command {
        id: "agents.set_agent_mode",
        title: "Set conversation agent mode",
        scope: Scope::Operate,
        params: AGENT_MODE_PARAMS,
        plan: plan_set_agent_mode,
        covers: &["agent_mode:*"],
    },
    Command {
        id: "agents.set_answer_mode",
        title: "Set conversation answer mode",
        scope: Scope::Operate,
        params: ANSWER_MODE_PARAMS,
        plan: plan_set_answer_mode,
        covers: &["answer_mode:*"],
    },
    Command {
        id: "agents.set_instructions",
        title: "Save global instructions",
        scope: Scope::Configure,
        params: INSTRUCTIONS_PARAMS,
        plan: plan_set_instructions,
        covers: &["instructions", "instructions_save"],
    },
    Command {
        id: "agents.create_skill",
        title: "Add custom skill",
        scope: Scope::Configure,
        params: CREATE_SKILL_PARAMS,
        plan: plan_create_skill,
        covers: &["skill_new", "skill_save"],
    },
    Command {
        id: "agents.update_skill",
        title: "Save custom skill",
        scope: Scope::Configure,
        params: UPDATE_SKILL_PARAMS,
        plan: plan_update_skill,
        covers: &["skill_edit:*", "skill_save"],
    },
    Command {
        id: "agents.toggle_builtin_skill",
        title: "Toggle built-in skill for active agent",
        scope: Scope::Configure,
        params: BUILTIN_SKILL_PARAMS,
        plan: plan_toggle_builtin_skill,
        covers: &["builtin_skill:*", "builtin_skill_toggle"],
    },
    Command {
        id: "agents.manual_tool",
        title: "Prepare manual tool operation",
        scope: Scope::Operate,
        params: MANUAL_TOOL_PARAMS,
        plan: plan_manual_tool,
        covers: &["manual_tool"],
    },
];

const VIEWS: &[&str] = &[
    "agent_modes",
    "agent_settings",
    "agents",
    "answer_modes",
    "chat_agents",
    "default_main_agent",
    "instruction_settings",
    "skill_group:*",
    "skills",
    "tools",
];

const INTERNAL: &[(&str, &str)] = &[];

// ------------------------------------------------------------ projection

fn connection_label_for(st: &Json, raw: &str) -> String {
    if raw.is_empty() || raw == "primary" {
        return "Inherit chat connection".into();
    }
    raw.parse::<usize>()
        .ok()
        .and_then(|idx| array(st, "profiles").get(idx).cloned())
        .map(|p| {
            let lbl = super::super::interaction::connection_label(&p);
            if lbl.is_empty() { format!("Connection #{}", idx_display(raw)) } else { lbl }
        })
        .unwrap_or_else(|| format!("Saved connection {raw}"))
}

fn idx_display(raw: &str) -> usize {
    raw.parse::<usize>().map(|n| n + 1).unwrap_or(0)
}

fn project(st: &Json) -> Json {
    let active_idx = super::super::interaction::agent_index(st);
    let default_idx = number(st, "default_agent");
    let all_agents = array(st, "agents");
    let total_agents = all_agents.len();
    let mut agents = Vec::new();
    for (i, a) in all_agents.iter().enumerate().take(MAX_LIST_ITEMS) {
        let inst = text(a, "instructions");
        let inst_trunc = false;
        let models_raw = super::super::harness::agent_models(a);
        let models: Vec<Json> = models_raw
            .iter()
            .enumerate()
            .map(|(slot, m)| {
                let raw = m.text().unwrap_or("primary");
                obj(vec![
                    ("slot", Num(slot.to_string())),
                    ("value", s(raw)),
                    ("label", s(&connection_label_for(st, raw))),
                ])
            })
            .collect();
        let (children, max_lanes) = super::super::harness::parallel_agent_config(a);
        let custom_skills: Vec<Json> = array(a, "skills")
            .into_iter()
            .filter_map(|v| match v {
                Num(n) => Some(Num(n)),
                _ => None,
            })
            .collect();
        let builtin_ids: Vec<Json> = array(a, "skills")
            .into_iter()
            .filter_map(|v| match v {
                Str(id) => Some(s(&id)),
                _ => None,
            })
            .collect();
        let mut entry = obj(vec![
            ("index", Num(i.to_string())),
            ("name", s(&text(a, "name"))),
            ("builtin_id", s(&text(a, "builtin_id"))),
            ("is_active", Bool(i == active_idx)),
            ("is_default", Bool(i == default_idx)),
            ("instructions", s(&inst)),
            ("investigation_preferences", Bool(get(a, "investigation_preferences") != &Bool(false))),
            ("override_chat_connection", Bool(boolean(a, "override_chat_connection"))),
            ("tools", s(&text(a, "tools"))),
            ("role", s(&if text(a, "role").is_empty() { "any".into() } else { text(a, "role") })),
            ("sub_role", s(&text(a, "sub_role"))),
            ("specialty", s(&text(a, "specialty"))),
            ("agent_mode", s(&text(a, "agent_mode"))),
            ("models", Arr(models)),
            ("parallel", Bool(boolean(a, "parallel"))),
            ("parallel_model", s(&if text(a, "parallel_model").is_empty() { "none".into() } else { text(a, "parallel_model") })),
            ("parallel_grounding", Bool(get(a, "parallel_grounding") != &Bool(false))),
            ("parallel_agents_max_lanes", Num(max_lanes.to_string())),
            ("children", Arr(children.into_iter().map(|c| Num(c.to_string())).collect())),
            ("custom_skills", Arr(custom_skills)),
            ("builtin_skills", Arr(builtin_ids)),
        ]);
        if inst_trunc {
            put(&mut entry, "instructions_truncated", Bool(true));
        }
        agents.push(entry);
    }

    let all_skills = array(st, "skills");
    let total_skills = all_skills.len();
    let mut custom_skills = Vec::new();
    for (i, sk) in all_skills.iter().enumerate().take(MAX_LIST_ITEMS) {
        let inst = text(sk, "instructions");
        let trunc = false;
        let mut entry = obj(vec![
            ("index", Num(i.to_string())),
            ("name", s(&text(sk, "name"))),
            ("when", s(&text(sk, "when"))),
            ("instructions", s(&inst)),
        ]);
        if trunc {
            put(&mut entry, "instructions_truncated", Bool(true));
        }
        custom_skills.push(entry);
    }

    let active_agent = super::super::harness::active_agent(st);
    let active_skills = array(&active_agent, "skills");
    let mut builtin_groups = Vec::new();
    for (gid, gname, skills) in builtin_skill_groups() {
        let items: Vec<Json> = skills
            .iter()
            .map(|sk| {
                let sid = text(sk, "id");
                let (inst, _) = bounded_str(&text(sk, "instructions"));
                obj(vec![
                    ("id", s(&sid)),
                    ("name", s(&text(sk, "name"))),
                    ("enabled", Bool(active_skills.contains(&s(&sid)))),
                    ("instructions", s(&inst)),
                ])
            })
            .collect();
        builtin_groups.push(obj(vec![
            ("id", s(&gid)),
            ("name", s(&gname)),
            ("skills", Arr(items)),
        ]));
    }

    let current_chat = chat(st);
    let answer_key = {
        let k = text(&current_chat, "answer_mode");
        if k.is_empty() { "auto".into() } else { k }
    };
    let agent_mode_key = {
        let k = text(&current_chat, "agent_mode");
        if k.is_empty() { "profile".into() } else { k }
    };
    let global_inst = text(st, "instructions");
    let global_inst_trunc = false;

    let mut out = obj(vec![
        ("agents", Arr(agents)),
        ("total_agents", Num(total_agents.to_string())),
        ("active_agent_index", Num(active_idx.to_string())),
        ("active_agent_name", s(&text(&active_agent, "name"))),
        ("active_agent_tools", s(&text(&active_agent, "tools"))),
        ("default_agent_index", Num(default_idx.to_string())),
        ("answer_mode", obj(vec![("key", s(&answer_key)), ("label", s(super::super::answer_mode::label(st)))])),
        ("agent_mode", obj(vec![("key", s(&agent_mode_key)), ("label", s(&super::super::agent_mode::label(st)))])),
        ("instructions", s(&global_inst)),
        ("custom_skills", Arr(custom_skills)),
        ("total_custom_skills", Num(total_skills.to_string())),
        ("builtin_skill_groups", Arr(builtin_groups)),
        ("busy", Bool(boolean(st, "busy"))),
        ("locked", Bool(super::super::interaction::locked(st))),
        ("notice", s(&text(st, "notice"))),
        ("notice_error", Bool(boolean(st, "notice_error"))),
    ]);
    if global_inst_trunc {
        put(&mut out, "instructions_truncated", Bool(true));
    }
    out
}

// ---------------------------------------------------------------- screen

fn find_agent(data: &Json, rec: &str) -> Option<Json> {
    let idx = rec.parse::<usize>().ok()?;
    array(data, "agents").into_iter().find(|a| number(a, "index") == idx)
}

fn find_skill(data: &Json, rec: &str) -> Option<Json> {
    let idx = rec.parse::<usize>().ok()?;
    array(data, "custom_skills").into_iter().find(|sk| number(sk, "index") == idx)
}

fn screen(sc: &Screen) -> Json {
    let pg = page(sc.view);
    let rec = record(sc.view);

    if pg == "agent" {
        let Some(a) = find_agent(sc.data, &rec) else {
            return card("Agent profile not found", &[("Status", "That agent profile no longer exists.".into())], vec![]);
        };
        let idx = number(&a, "index").to_string();
        let name = text(&a, "name");
        let builtin = text(&a, "builtin_id") == "general";
        let model_chain = array(&a, "models")
            .iter()
            .map(|m| text(m, "label"))
            .collect::<Vec<_>>()
            .join(" → ");
        let role_line = if text(&a, "sub_role").is_empty() {
            text(&a, "role")
        } else {
            format!("{}:{}", text(&a, "role"), text(&a, "sub_role"))
        };
        let details = vec![
            ("Role", role_line),
            ("Agent mode", if text(&a, "agent_mode").is_empty() { "No default".into() } else { text(&a, "agent_mode") }),
            ("LLMs", model_chain),
            ("Override chat connection", if boolean(&a, "override_chat_connection") { "On".into() } else { "Off".into() }),
            ("Tools", text(&a, "tools")),
            ("Parallel mode", if boolean(&a, "parallel") { format!("On (second model: {})", text(&a, "parallel_model")) } else { "Off".into() }),
            ("Max parallel lanes", number(&a, "parallel_agents_max_lanes").to_string()),
            ("Instructions", text(&a, "instructions")),
        ];
        let mut actions = vec![
            call("Use as chat agent", "agents.select_chat_agent", &[("index", &idx)]),
            call("Set as default agent", "agents.set_default_agent", &[("index", &idx)]),
            view("Edit profile", "agents", "agent_edit", &idx),
        ];
        if !builtin {
            actions.push(view("LLMs for this profile", "agents", "agent_models", &idx));
        }
        actions.push(view("Skills & child profiles", "agents", "agent_members", &idx));
        if !builtin {
            actions.push(call("Delete profile", "agents.delete", &[("index", &idx)]));
        }
        return card(&name, &details, actions);
    }

    if pg == "agent_edit" {
        let Some(mut a) = find_agent(sc.data, &rec) else {
            return card("Agent profile not found", &[("Status", "That agent profile no longer exists.".into())], vec![]);
        };
        let name = text(&a, "name");
        put(&mut a, "index", s(&rec));
        return form(sc.catalog, "agents.update", &a, Some(&format!("Edit {name}")));
    }

    if pg == "agent_models" {
        let Some(a) = find_agent(sc.data, &rec) else {
            return card("Agent profile not found", &[("Status", "That agent profile no longer exists.".into())], vec![]);
        };
        let idx = number(&a, "index").to_string();
        let models = array(&a, "models");
        let mut details = Vec::new();
        let mut actions = Vec::new();
        for (i, m) in models.iter().enumerate() {
            let slot = i.to_string();
            let role_lbl = if i == 0 { "1 · Main LLM".into() } else { format!("{} · Next LLM", i + 1) };
            details.push((role_lbl, text(m, "label")));
            actions.push(form_button(
                &format!("{} · Change LLM", i + 1),
                "agents.set_model",
                &[("agent_index", &idx), ("slot", &slot), ("connection", &text(m, "value"))],
            ));
            if i > 0 {
                actions.push(call(&format!("{} · Move up", i + 1), "agents.move_model_up", &[("agent_index", &idx), ("slot", &slot)]));
            }
            if i + 1 < models.len() {
                actions.push(call(&format!("{} · Move down", i + 1), "agents.move_model_down", &[("agent_index", &idx), ("slot", &slot)]));
            }
            if models.len() > 1 {
                actions.push(call(&format!("{} · Remove", i + 1), "agents.remove_model", &[("agent_index", &idx), ("slot", &slot)]));
            }
        }
        actions.push(form_button("Add fallback LLM", "agents.add_model", &[("agent_index", &idx)]));
        let detail_refs: Vec<(&str, String)> = details.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
        return card(&format!("LLMs · {}", text(&a, "name")), &detail_refs, actions);
    }

    if pg == "agent_members" {
        let Some(a) = find_agent(sc.data, &rec) else {
            return card("Agent profile not found", &[("Status", "That agent profile no longer exists.".into())], vec![]);
        };
        let idx = number(&a, "index").to_string();
        let current_skills = array(&a, "custom_skills");
        let current_children = array(&a, "children");
        let mut actions = Vec::new();
        for sk in array(sc.data, "custom_skills") {
            let sidx = number(&sk, "index").to_string();
            let on = current_skills.contains(&Num(sidx.clone()));
            let lbl = format!("{} Skill: {}", if on { "✓" } else { "○" }, text(&sk, "name"));
            actions.push(call(
                &lbl,
                "agents.toggle_custom_skill",
                &[("agent_index", &idx), ("skill_index", &sidx), ("enabled", if on { "false" } else { "true" })],
            ));
        }
        for child in array(sc.data, "agents") {
            let cidx = number(&child, "index").to_string();
            if cidx == idx {
                continue;
            }
            let on = current_children.contains(&Num(cidx.clone()));
            let lbl = format!("{} Child: {}", if on { "✓" } else { "○" }, text(&child, "name"));
            actions.push(call(
                &lbl,
                "agents.toggle_child",
                &[("agent_index", &idx), ("child_index", &cidx), ("enabled", if on { "false" } else { "true" })],
            ));
        }
        return card(
            &format!("Skills & children · {}", text(&a, "name")),
            &[("Agent", text(&a, "name"))],
            actions,
        );
    }

    if pg == "instructions" {
        let values = obj(vec![("instructions", s(&text(sc.data, "instructions")))]);
        return form(sc.catalog, "agents.set_instructions", &values, Some("Global instructions"));
    }

    if pg == "tools" {
        let values = obj(vec![("tools", s(&text(sc.data, "active_agent_tools")))]);
        return form(sc.catalog, "agents.update_tools", &values, Some(&format!("Tools · {}", text(sc.data, "active_agent_name"))));
    }

    if pg == "skills" {
        let mut rows = Vec::new();
        for group in array(sc.data, "builtin_skill_groups") {
            rows.push(view(&format!("Built-in · {}", text(&group, "name")), "agents", "skill_group", &text(&group, "id")));
        }
        rows.push(form_button("Add custom skill", "agents.create_skill", &[]));
        for sk in array(sc.data, "custom_skills") {
            let sidx = number(&sk, "index").to_string();
            rows.push(view(&format!("Custom · {}", text(&sk, "name")), "agents", "skill_edit", &sidx));
        }
        return card("Skills library", &[("Active agent", text(sc.data, "active_agent_name"))], rows);
    }

    if pg == "skill_group" {
        let groups = array(sc.data, "builtin_skill_groups");
        let Some(group) = groups.into_iter().find(|g| text(g, "id") == rec) else {
            return card("Skill category not found", &[("Status", "Unknown skill category.".into())], vec![]);
        };
        let mut rows = Vec::new();
        for sk in array(&group, "skills") {
            let mark = if boolean(&sk, "enabled") { "✓ " } else { "" };
            rows.push(view(&format!("{mark}{}", text(&sk, "name")), "agents", "builtin_skill", &text(&sk, "id")));
        }
        return card(&text(&group, "name"), &[("Active agent", text(sc.data, "active_agent_name"))], rows);
    }

    if pg == "builtin_skill" {
        let mut found = None;
        for group in array(sc.data, "builtin_skill_groups") {
            for sk in array(&group, "skills") {
                if text(&sk, "id") == rec {
                    found = Some(sk);
                    break;
                }
            }
        }
        let Some(sk) = found else {
            return card("Built-in skill not found", &[("Status", "Unknown built-in skill.".into())], vec![]);
        };
        let active_name = text(sc.data, "active_agent_name");
        let enabled = boolean(&sk, "enabled");
        let action_label = if enabled {
            format!("Remove from {active_name}")
        } else {
            format!("Use with {active_name}")
        };
        return card(
            &text(&sk, "name"),
            &[
                ("Active agent", active_name),
                ("Status", if enabled { "Enabled".into() } else { "Not enabled".into() }),
                ("Instructions", text(&sk, "instructions")),
            ],
            vec![call(&action_label, "agents.toggle_builtin_skill", &[("id", &text(&sk, "id"))])],
        );
    }

    if pg == "skill_edit" {
        let Some(mut sk) = find_skill(sc.data, &rec) else {
            return card("Custom skill not found", &[("Status", "That custom skill no longer exists.".into())], vec![]);
        };
        let name = text(&sk, "name");
        put(&mut sk, "index", s(&rec));
        return form(sc.catalog, "agents.update_skill", &sk, Some(&format!("Edit {name}")));
    }

    // Top-level Agents screen.
    let answer_lbl = text(get(sc.data, "answer_mode"), "label");
    let agent_mode_lbl = text(get(sc.data, "agent_mode"), "label");
    let mut fields = vec![
        field_ui("active_agent", "Chat main agent", &text(sc.data, "active_agent_name"), "readonly"),
        field_ui("answer_mode", "Answer mode", &answer_lbl, "readonly"),
        field_ui("agent_mode", "Agent mode", &agent_mode_lbl, "readonly"),
    ];
    let notice = text(sc.data, "notice");
    if !notice.is_empty() {
        fields.push(field_ui("notice", "Status", &notice, "readonly"));
    }

    let mut rows = Vec::new();
    for a in array(sc.data, "agents") {
        let idx = number(&a, "index").to_string();
        let mark = if boolean(&a, "is_active") {
            "● "
        } else if boolean(&a, "is_default") {
            "★ "
        } else {
            ""
        };
        rows.push(view(&format!("{mark}{}", text(&a, "name")), "agents", "agent", &idx));
    }
    rows.push(form_button("Add agent profile", "agents.create", &[]));
    rows.push(form_button("Switch chat agent", "agents.select_chat_agent", &[]));
    rows.push(form_button("Default main agent", "agents.set_default_agent", &[]));
    rows.push(form_button(&format!("Answer mode · {answer_lbl}"), "agents.set_answer_mode", &[("mode", &text(get(sc.data, "answer_mode"), "key"))]));
    rows.push(form_button(&format!("Agent mode · {agent_mode_lbl}"), "agents.set_agent_mode", &[("mode", &text(get(sc.data, "agent_mode"), "key"))]));
    rows.push(view("Global instructions", "agents", "instructions", ""));
    rows.push(view("Skills library", "agents", "skills", ""));
    rows.push(view("Active agent tools", "agents", "tools", ""));
    rows.push(form_button("Prepare manual tool", "agents.manual_tool", &[]));

    modal("Agents", fields, rows)
}

pub(super) static AREA: Area = Area {
    id: "agents",
    title: "Agents",
    commands: COMMANDS,
    views: VIEWS,
    internal: INTERNAL,
    project,
    screen,
};

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::coverage_tests::fresh_state;

    fn seed_two_profiles(st: &mut Json) {
        put(
            st,
            "profiles",
            Arr(vec![
                obj(vec![
                    ("name", s("Alpha")),
                    ("protocol", s("chat")),
                    ("endpoint", s("https://alpha.example.com/v1/chat/completions")),
                    ("model", s("alpha-1")),
                    ("agent_role", s("both")),
                    ("streams", Num("2".into())),
                ]),
                obj(vec![
                    ("name", s("Beta")),
                    ("protocol", s("chat")),
                    ("endpoint", s("https://beta.example.com/v1/chat/completions")),
                    ("model", s("beta-1")),
                    ("agent_role", s("both")),
                    ("streams", Num("2".into())),
                ]),
            ]),
        );
    }

    #[test]
    fn agent_crud_selection_default_and_models_chain() {
        let mut st = fresh_state();
        seed_two_profiles(&mut st);
        let initial_count = array(&st, "agents").len();

        // Create a custom agent profile (with bounded tools list <= 1024 bytes).
        let (out, _) = invoke_locally(
            &mut st,
            "agents.create",
            &obj(vec![
                ("name", s("Custom Researcher")),
                ("instructions", s("Verify every claim.")),
                ("tools", s("list,read,search")),
                ("role", s("researcher")),
                ("sub_role", s("web")),
                ("agent_mode", s("deep")),
            ]),
        )
        .expect("create agent");
        assert!(!boolean(&out, "error"), "create error: {}", text(&out, "notice"));
        let agents = array(&st, "agents");
        assert_eq!(agents.len(), initial_count + 1);
        let idx = agents.len() - 1;
        let idx_s = idx.to_string();
        assert_eq!(text(&agents[idx], "name"), "Custom Researcher");
        assert_eq!(text(&agents[idx], "role"), "researcher");
        assert_eq!(text(&agents[idx], "sub_role"), "web");

        // Update profile.
        let (out, _) = invoke_locally(
            &mut st,
            "agents.update",
            &obj(vec![
                ("index", s(&idx_s)),
                ("name", s("Lead Researcher")),
                ("override_chat_connection", Bool(true)),
                ("parallel_agents_max_lanes", Num("3".into())),
            ]),
        )
        .expect("update agent");
        assert!(!boolean(&out, "error"), "update error: {}", text(&out, "notice"));
        assert_eq!(text(&array(&st, "agents")[idx], "name"), "Lead Researcher");
        assert!(boolean(&array(&st, "agents")[idx], "override_chat_connection"));
        let proj = project(&st);
        let proj_agent = array(&proj, "agents")
            .into_iter()
            .find(|a| number(a, "index") == idx)
            .expect("projected agent");
        assert!(boolean(&proj_agent, "override_chat_connection"));

        // Model fallback chain: add, set, move up, move down, remove.
        let (out, _) = invoke_locally(
            &mut st,
            "agents.add_model",
            &obj(vec![("agent_index", s(&idx_s)), ("connection", s("1"))]),
        )
        .expect("add_model");
        assert!(!boolean(&out, "error"), "add_model error: {}", text(&out, "notice"));
        assert_eq!(super::super::harness::agent_models(&array(&st, "agents")[idx]).len(), 2);

        let (out, _) = invoke_locally(
            &mut st,
            "agents.set_model",
            &obj(vec![("agent_index", s(&idx_s)), ("slot", Num("0".into())), ("connection", s("0"))]),
        )
        .expect("set_model");
        assert!(!boolean(&out, "error"), "set_model error: {}", text(&out, "notice"));
        assert_eq!(super::super::harness::agent_models(&array(&st, "agents")[idx])[0], s("0"));

        let (out, _) = invoke_locally(
            &mut st,
            "agents.move_model_up",
            &obj(vec![("agent_index", s(&idx_s)), ("slot", Num("1".into()))]),
        )
        .expect("move_model_up");
        assert!(!boolean(&out, "error"), "move_model_up error: {}", text(&out, "notice"));
        assert_eq!(super::super::harness::agent_models(&array(&st, "agents")[idx])[0], s("1"));

        let (out, _) = invoke_locally(
            &mut st,
            "agents.move_model_down",
            &obj(vec![("agent_index", s(&idx_s)), ("slot", Num("0".into()))]),
        )
        .expect("move_model_down");
        assert!(!boolean(&out, "error"), "move_model_down error: {}", text(&out, "notice"));
        assert_eq!(super::super::harness::agent_models(&array(&st, "agents")[idx])[0], s("0"));

        let (out, _) = invoke_locally(
            &mut st,
            "agents.remove_model",
            &obj(vec![("agent_index", s(&idx_s)), ("slot", Num("1".into()))]),
        )
        .expect("remove_model");
        assert!(!boolean(&out, "error"), "remove_model error: {}", text(&out, "notice"));
        assert_eq!(super::super::harness::agent_models(&array(&st, "agents")[idx]).len(), 1);

        // Select for chat and set as default.
        let (out, _) = invoke_locally(&mut st, "agents.select_chat_agent", &obj(vec![("index", s(&idx_s))]))
            .expect("select_chat_agent");
        assert!(!boolean(&out, "error"), "select_chat_agent error: {}", text(&out, "notice"));
        assert_eq!(super::super::interaction::agent_index(&st), idx);

        let (out, _) = invoke_locally(&mut st, "agents.set_default_agent", &obj(vec![("index", s(&idx_s))]))
            .expect("set_default_agent");
        assert!(!boolean(&out, "error"), "set_default_agent error: {}", text(&out, "notice"));
        assert_eq!(number(&st, "default_agent"), idx);

        // Update active agent tools.
        let (out, _) = invoke_locally(&mut st, "agents.update_tools", &obj(vec![("tools", s("read,search"))]))
            .expect("update_tools");
        assert!(!boolean(&out, "error"), "update_tools error: {}", text(&out, "notice"));
        assert_eq!(text(&array(&st, "agents")[idx], "tools"), "read,search");

        // Toggle callable child on starter profile 1 to call idx (both have valid tools <= 1024).
        let (out, _) = invoke_locally(
            &mut st,
            "agents.toggle_child",
            &obj(vec![("agent_index", s("1")), ("child_index", s(&idx_s)), ("enabled", Bool(true))]),
        )
        .expect("toggle_child");
        assert!(!boolean(&out, "error"), "toggle_child error: {}", text(&out, "notice"));
        assert!(super::super::harness::parallel_agent_config(&array(&st, "agents")[1]).0.contains(&idx));

        // Delete custom agent (review + confirm).
        let (out, _) = invoke_locally(&mut st, "agents.delete", &obj(vec![("index", s(&idx_s))]))
            .expect("delete agent");
        assert!(!boolean(&out, "error"), "delete error: {}", text(&out, "notice"));
        assert_eq!(array(&st, "agents").len(), initial_count);
    }

    #[test]
    fn skills_instructions_modes_and_manual_tool() {
        let mut st = fresh_state();

        // Global instructions.
        let (out, _) = invoke_locally(
            &mut st,
            "agents.set_instructions",
            &obj(vec![("instructions", s("Prefer concise Rust answers."))]),
        )
        .expect("set_instructions");
        assert!(!boolean(&out, "error"), "set_instructions error: {}", text(&out, "notice"));
        assert_eq!(text(&st, "instructions"), "Prefer concise Rust answers.");

        // Custom skills create, update, toggle onto starter agent 1.
        let (out, _) = invoke_locally(
            &mut st,
            "agents.create_skill",
            &obj(vec![
                ("name", s("Release check")),
                ("when", s("Before tagging")),
                ("instructions", s("Run tests first.")),
            ]),
        )
        .expect("create_skill");
        assert!(!boolean(&out, "error"), "create_skill error: {}", text(&out, "notice"));
        assert_eq!(array(&st, "skills").len(), 1);

        let (out, _) = invoke_locally(
            &mut st,
            "agents.update_skill",
            &obj(vec![
                ("index", s("0")),
                ("name", s("Release checklist")),
                ("instructions", s("Run tests and audit.")),
            ]),
        )
        .expect("update_skill");
        assert!(!boolean(&out, "error"), "update_skill error: {}", text(&out, "notice"));
        assert_eq!(text(&array(&st, "skills")[0], "name"), "Release checklist");

        let (out, _) = invoke_locally(
            &mut st,
            "agents.toggle_custom_skill",
            &obj(vec![("agent_index", s("1")), ("skill_index", s("0")), ("enabled", Bool(true))]),
        )
        .expect("toggle_custom_skill");
        assert!(!boolean(&out, "error"), "toggle_custom_skill error: {}", text(&out, "notice"));
        assert!(array(&array(&st, "agents")[1], "skills").contains(&Num("0".into())));

        // Built-in skill toggle (applies to active agent 0).
        let (out, _) = invoke_locally(&mut st, "agents.toggle_builtin_skill", &obj(vec![("id", s("review"))]))
            .expect("toggle_builtin_skill");
        assert!(!boolean(&out, "error"), "toggle_builtin_skill error: {}", text(&out, "notice"));
        assert!(array(&array(&st, "agents")[0], "skills").contains(&s("review")));

        // Answer mode & agent mode.
        let (out, _) = invoke_locally(&mut st, "agents.set_answer_mode", &obj(vec![("mode", s("lookup"))]))
            .expect("set_answer_mode");
        assert!(!boolean(&out, "error"), "set_answer_mode error: {}", text(&out, "notice"));
        assert_eq!(text(&chat(&st), "answer_mode"), "lookup");

        let (out, _) = invoke_locally(&mut st, "agents.set_agent_mode", &obj(vec![("mode", s("plan_execute"))]))
            .expect("set_agent_mode");
        assert!(!boolean(&out, "error"), "set_agent_mode error: {}", text(&out, "notice"));
        assert_eq!(super::super::agent_mode::label(&st), "Plan and execute");

        // Manual tool queues approval for read.
        let (out, _) = invoke_locally(
            &mut st,
            "agents.manual_tool",
            &obj(vec![("tool", s("reader")), ("path", s("README.md"))]),
        )
        .expect("manual_tool");
        assert!(!boolean(&out, "error"), "manual_tool error: {}", text(&out, "notice"));
        assert_eq!(text(get(&st, "pending"), "tool"), "read");
        assert_eq!(text(&st, "dialog"), "approval");
    }

    #[test]
    fn scope_enforcement_and_no_secret_leak() {
        let mut st = fresh_state();
        put(
            &mut st,
            "profiles",
            Arr(vec![obj(vec![
                ("name", s("P")),
                ("endpoint", s("https://e")),
                ("model", s("m")),
                ("key", s("SECRET-AGENT-PROJ-123")),
            ])]),
        );
        let proj = project(&st).string();
        assert!(!proj.contains("SECRET-AGENT-PROJ-123"));

        // Verify all sub-pages render cleanly.
        let cat = catalog(&st);
        let area_cat = array(&cat, "areas")
            .into_iter()
            .find(|a| text(a, "id") == "agents")
            .unwrap();
        let data = project(&st);
        for (pg, rec) in [
            ("", ""),
            ("agent", "0"),
            ("agent_edit", "0"),
            ("agent_models", "1"),
            ("agent_members", "1"),
            ("instructions", ""),
            ("tools", ""),
            ("skills", ""),
            ("skill_group", "review"),
            ("builtin_skill", "review"),
        ] {
            let ui = screen(&Screen {
                data: &data,
                catalog: &area_cat,
                view: &obj(vec![("page", s(pg)), ("record", s(rec))]),
            });
            assert_ne!(get(&ui, "title"), &Null, "page {pg} missing title");
        }

        // Configure command must fail under Read scope.
        let res = invoke(
            &mut st,
            Scope::Read,
            "agents.set_instructions",
            &obj(vec![("instructions", s("nope"))]),
            &mut |_, _, _| Ok(Null),
        );
        assert!(res.is_err());
    }
}
