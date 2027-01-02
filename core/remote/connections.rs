//! Remote control area: LLM connections, model routing, generation controls, OAuth, and AICore.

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

fn protocol_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("chat".into(), "OpenAI Chat / Responses".into()),
        ("local".into(), "Local server / Ollama".into()),
        ("messages".into(), "Anthropic Messages".into()),
        ("content".into(), "Gemini".into()),
    ]
}

fn agent_role_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("both".into(), "Primary agent or sub-agent".into()),
        ("primary".into(), "Primary agent only".into()),
        ("subagent".into(), "Sub-agent only".into()),
    ]
}

fn hosted_search_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("auto".into(), "Automatic on supported providers".into()),
        ("off".into(), "Off · use RLLM search".into()),
        (crate::hosted_search::MODE.into(), "Messages web search".into()),
        (crate::hosted_search::RESPONSES_SEARCH.into(), "Responses web search".into()),
        (crate::hosted_search::GOOGLE_SEARCH.into(), "Content web search".into()),
    ]
}

fn preferred_agent_options(st: &Json) -> Vec<(String, String)> {
    let mut out = vec![(String::new(), "Use default main agent".into())];
    for (i, a) in array(st, "agents").iter().enumerate() {
        let label = text(a, "name");
        out.push((i.to_string(), if label.is_empty() { format!("Agent #{}", i + 1) } else { label }));
    }
    out
}

fn profile_options(st: &Json) -> Vec<(String, String)> {
    array(st, "profiles")
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let label = super::super::interaction::connection_label(p);
            let proto = text(p, "protocol");
            let text_label = if label.is_empty() {
                format!("Connection #{}", i + 1)
            } else if proto.is_empty() {
                label
            } else {
                format!("{label} ({proto})")
            };
            (i.to_string(), text_label)
        })
        .collect()
}

fn subagent_route_options(st: &Json) -> Vec<(String, String)> {
    let mut out = vec![("primary".into(), "Same as primary".into())];
    for (i, p) in array(st, "profiles").iter().enumerate() {
        if crate::provider::allows(p, "subagent") {
            let label = super::super::interaction::connection_label(p);
            out.push((i.to_string(), if label.is_empty() { format!("Connection #{}", i + 1) } else { label }));
        }
    }
    out
}

fn compaction_route_options(st: &Json) -> Vec<(String, String)> {
    let mut out = vec![("primary".into(), "Same as primary".into())];
    out.extend(profile_options(st));
    out
}

fn thinking_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("default".into(), "Server default".into()),
        ("off".into(), "Off".into()),
        ("on".into(), "On".into()),
        ("none".into(), "None".into()),
        ("minimal".into(), "Minimal".into()),
        ("low".into(), "Low".into()),
        ("medium".into(), "Medium".into()),
        ("high".into(), "High".into()),
        ("xhigh".into(), "Extra high".into()),
        ("max".into(), "Maximum".into()),
        ("template_on".into(), "On (compatible chat template)".into()),
        ("template_off".into(), "Off (compatible chat template)".into()),
        ("adaptive".into(), "Adaptive (Messages)".into()),
        ("adaptive_low".into(), "Adaptive · low (Messages)".into()),
        ("adaptive_medium".into(), "Adaptive · medium (Messages)".into()),
        ("adaptive_high".into(), "Adaptive · high (Messages)".into()),
        ("budget".into(), "Manual token budget (Messages/Gemini)".into()),
        ("thinking".into(), "On (AICore)".into()),
    ]
}

fn output_field_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        (String::new(), "Server default".into()),
        ("max_completion_tokens".into(), "max_completion_tokens".into()),
        ("max_tokens".into(), "max_tokens (compatible servers)".into()),
    ]
}

fn tool_format_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("json".into(), "JSON text".into()),
        ("structured".into(), "Structured function".into()),
    ]
}

fn parse_profile_index(st: &Json, params: &Json, key: &str) -> Result<usize> {
    let raw = param_text(params, key);
    let idx = raw.parse::<usize>().map_err(|_| "Choose a saved connection".to_string())?;
    if idx >= array(st, "profiles").len() {
        return Err("Connection not found".into());
    }
    Ok(idx)
}

fn select_steps_if_needed(st: &Json, index: usize) -> Vec<Step> {
    if super::super::harness::route(st, "primary").ok() == Some(index) {
        vec![]
    } else {
        vec![bare(&format!("profile:{index}"))]
    }
}

fn build_profile_inputs(params: &Json) -> Json {
    let mut o = obj(vec![]);
    for key in [
        "protocol",
        "name",
        "endpoint",
        "model",
        "preferred_agent",
        "agent_role",
        "hosted_search",
        "auth_header",
        "auth_prefix",
        "extra_body",
    ] {
        let v = get(params, key);
        if *v != Null {
            put(&mut o, key, v.clone());
        }
    }
    if let Num(n) | Str(n) = get(params, "streams") {
        put(&mut o, "streams", s(n));
    }
    for key in ["plain", "stream"] {
        if let Bool(b) = get(params, key) {
            put(&mut o, key, Bool(*b));
        }
    }
    // Blank secret keeps the saved value on update; only forward when non-empty.
    let key_val = param_text(params, "key");
    if !key_val.is_empty() {
        put(&mut o, "key", s(&key_val));
    }
    o
}

// ----------------------------------------------------------------- plans

fn plan_create(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let protocol = param_text(params, "protocol");
    let inputs = build_profile_inputs(params);
    Ok(vec![
        bare("connection_configure"),
        bare(&format!("format:{protocol}")),
        step("profile_save", inputs),
    ])
}

fn plan_update(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let index = parse_profile_index(st, params, "index")?;
    let saved_endpoint = text(&array(st, "profiles")[index], "endpoint");
    let mut inputs = build_profile_inputs(params);
    // If the edit form echoed the redacted endpoint summary unchanged, keep the saved full URL.
    if text(&inputs, "endpoint") == super::super::endpoint_summary(&saved_endpoint) {
        if let Obj(fields) = &mut inputs {
            fields.remove("endpoint");
        }
    }
    let mut steps = select_steps_if_needed(st, index);
    steps.push(bare("profile_edit"));
    let protocol = param_text(params, "protocol");
    if !protocol.is_empty() {
        steps.push(bare(&format!("format:{protocol}")));
    }
    steps.push(step("profile_save", inputs));
    Ok(steps)
}

fn plan_add_aicore(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mut o = obj(vec![]);
    for key in ["name", "preferred_agent", "agent_role"] {
        let v = get(params, key);
        if *v != Null {
            put(&mut o, key, v.clone());
        }
    }
    if let Num(n) | Str(n) = get(params, "streams") {
        put(&mut o, "streams", s(n));
    }
    Ok(vec![bare("builtin:aicore"), step("profile_save", o)])
}

fn plan_delete(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let index = parse_profile_index(st, params, "index")?;
    Ok(vec![
        bare(&format!("profile_delete_review:{index}")),
        bare(&format!("profile_delete:{index}")),
    ])
}

fn plan_select(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let index = parse_profile_index(st, params, "index")?;
    Ok(vec![bare(&format!("chat_model:{index}"))])
}

fn plan_test(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let raw = param_text(params, "index");
    let mut steps = Vec::new();
    if !raw.is_empty() {
        let index = parse_profile_index(st, params, "index")?;
        steps.extend(select_steps_if_needed(st, index));
    } else if array(st, "profiles").is_empty() {
        return Err("Add a connection first".into());
    }
    steps.push(bare("connection_test"));
    Ok(steps)
}

fn plan_set_routing(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let primary = parse_profile_index(st, params, "primary_index")?;
    let subagent = {
        let v = param_text(params, "subagent");
        if v.is_empty() { "primary".into() } else { v }
    };
    let compaction = {
        let v = param_text(params, "compaction");
        if v.is_empty() { "primary".into() } else { v }
    };
    let mut inputs = obj(vec![
        ("primary", s(&primary.to_string())),
        ("subagent", s(&subagent)),
        ("compaction", s(&compaction)),
    ]);
    if let Bool(b) = get(params, "schedule_routing") {
        put(&mut inputs, "schedule_routing", Bool(*b));
    }
    Ok(vec![step("routing_save", inputs)])
}

fn plan_set_generation(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let index = parse_profile_index(st, params, "index")?;
    let mut steps = select_steps_if_needed(st, index);
    steps.push(bare("profile_edit"));
    steps.push(bare("generation"));
    let mut o = obj(vec![]);
    for key in [
        "thinking",
        "context_tokens",
        "output_tokens",
        "thinking_tokens",
        "output_field",
        "temperature",
        "top_k",
        "context_bytes",
        "compaction_bytes",
        "tool_format",
    ] {
        let v = get(params, key);
        if *v != Null {
            match v {
                Num(n) => put(&mut o, key, s(n)),
                other => put(&mut o, key, other.clone()),
            }
        }
    }
    steps.push(step("generation_apply", o));
    steps.push(bare("profile_save"));
    Ok(steps)
}

fn plan_reset_generation(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let index = parse_profile_index(st, params, "index")?;
    let mut steps = select_steps_if_needed(st, index);
    steps.push(bare("profile_edit"));
    steps.push(bare("profile_generation"));
    steps.push(bare("profile_generation_reset"));
    steps.push(bare("generation_apply"));
    steps.push(bare("profile_save"));
    Ok(steps)
}

fn plan_read_metadata(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let index = parse_profile_index(st, params, "index")?;
    let mut steps = select_steps_if_needed(st, index);
    steps.push(bare("profile_edit"));
    steps.push(bare("generation"));
    steps.push(bare("model_metadata"));
    Ok(steps)
}

fn plan_read_server_version(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let index = parse_profile_index(st, params, "index")?;
    let mut steps = select_steps_if_needed(st, index);
    steps.push(bare("profile_edit"));
    steps.push(bare("generation"));
    steps.push(bare("model_metadata_version"));
    Ok(steps)
}

fn plan_oauth_save(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let storage = text(st, "oauth_target") == "storage" && param_text(params, "index").is_empty();
    let mut steps = if storage {
        Vec::new()
    } else {
        let index = parse_profile_index(st, params, "index")?;
        select_steps_if_needed(st, index)
    };
    if text(st, "oauth_target") == "storage" && param_text(params, "index").is_empty() {
        steps.push(bare("storage_oauth_settings"));
    } else {
        steps.push(bare("oauth_settings"));
    }
    let mut o = obj(vec![]);
    for key in [
        "authorization_endpoint",
        "device_endpoint",
        "token_endpoint",
        "client_id",
        "scope",
        "issuer",
    ] {
        let v = get(params, key);
        if *v != Null {
            put(&mut o, key, v.clone());
        }
    }
    if let Bool(b) = get(params, "plain") {
        put(&mut o, "plain", Bool(*b));
    }
    steps.push(step("oauth_save", o));
    Ok(steps)
}

fn plan_oauth_for_profile(st: &Json, params: &Json, action: &str) -> Result<Vec<Step>> {
    let raw = param_text(params, "index");
    let mut steps = Vec::new();
    if !raw.is_empty() {
        let index = parse_profile_index(st, params, "index")?;
        steps.extend(select_steps_if_needed(st, index));
    } else if text(st, "oauth_target") != "storage" && array(st, "profiles").is_empty() {
        return Err("Add a connection first".into());
    }
    if text(st, "oauth_target") == "storage" && raw.is_empty() {
        steps.push(bare("storage_oauth_settings"));
    } else {
        steps.push(bare("oauth_settings"));
    }
    steps.push(bare(action));
    Ok(steps)
}

fn plan_oauth_sign_in(st: &Json, params: &Json) -> Result<Vec<Step>> {
    plan_oauth_for_profile(st, params, "oauth_sign_in")
}

fn plan_oauth_device_start(st: &Json, params: &Json) -> Result<Vec<Step>> {
    plan_oauth_for_profile(st, params, "oauth_device_start")
}

fn plan_oauth_refresh(st: &Json, params: &Json) -> Result<Vec<Step>> {
    plan_oauth_for_profile(st, params, "oauth_refresh")
}

fn plan_oauth_key_mode(st: &Json, params: &Json) -> Result<Vec<Step>> {
    plan_oauth_for_profile(st, params, "oauth_key_mode")
}

fn plan_oauth_device_poll(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("oauth_device_poll")])
}

fn plan_oauth_device_open(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("oauth_device_open")])
}

fn plan_oauth_loopback_finish(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("oauth_loopback_finish")])
}

fn plan_oauth_cancel(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("oauth_cancel")])
}

fn plan_oauth_grok(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("oauth_grok")])
}

fn plan_aicore_check(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("aicore_check")])
}

fn plan_aicore_download(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("aicore_download")])
}

fn plan_aicore_warmup(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("aicore_warmup")])
}

const IMPORT_PARAMS: &[Param] = &[
    Param { key: "document", label: "connections file", kind: Kind::File, required: false },
];

fn plan_import(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let document = text(params, "document");
    if document.trim().is_empty() {
        if crate::application::task_link::REMOTE_COMMAND.with(|flag| flag.get()) {
            return Err("Choose a connections file on this device first".into());
        }
        return Ok(vec![bare("connections_import")]);
    }
    let bytes = std::fs::read(&document).map_err(|e| format!("Could not read the uploaded connections file: {e}"))?;
    Ok(vec![step("connection_import_result", obj(vec![
        ("document", s(&network::b64(&bytes))),
    ]))])
}

fn plan_export(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("connections_export")])
}

// --------------------------------------------------------------- params

const CREATE_PARAMS: &[Param] = &[
    Param { key: "protocol", label: "API type", kind: Kind::Choice(protocol_options), required: true },
    Param { key: "name", label: "Connection name", kind: Kind::Text, required: false },
    Param { key: "endpoint", label: "API URL", kind: Kind::Text, required: true },
    Param { key: "model", label: "Model name", kind: Kind::Text, required: true },
    Param { key: "key", label: "API key", kind: Kind::Secret, required: false },
    Param { key: "preferred_agent", label: "Preferred main agent", kind: Kind::Choice(preferred_agent_options), required: false },
    Param { key: "agent_role", label: "Use this model as", kind: Kind::Choice(agent_role_options), required: false },
    Param { key: "streams", label: "Maximum streams at once", kind: Kind::Number(1, 64), required: false },
    Param { key: "hosted_search", label: "Provider-hosted web search", kind: Kind::Choice(hosted_search_options), required: false },
    Param { key: "plain", label: "Use HTTP for addresses without a scheme", kind: Kind::Check, required: false },
    Param { key: "stream", label: "Stream replies", kind: Kind::Check, required: false },
    Param { key: "auth_header", label: "Custom authentication header", kind: Kind::Text, required: false },
    Param { key: "auth_prefix", label: "Custom authentication prefix", kind: Kind::Text, required: false },
    Param { key: "extra_body", label: "Extra request fields (Responses JSON object)", kind: Kind::Multiline, required: false },
];

const UPDATE_PARAMS: &[Param] = &[
    Param { key: "index", label: "Connection", kind: Kind::Choice(profile_options), required: true },
    Param { key: "protocol", label: "API type", kind: Kind::Choice(protocol_options), required: false },
    Param { key: "name", label: "Connection name", kind: Kind::Text, required: false },
    Param { key: "endpoint", label: "API URL", kind: Kind::Text, required: false },
    Param { key: "model", label: "Model name", kind: Kind::Text, required: false },
    Param { key: "key", label: "API key", kind: Kind::Secret, required: false },
    Param { key: "preferred_agent", label: "Preferred main agent", kind: Kind::Choice(preferred_agent_options), required: false },
    Param { key: "agent_role", label: "Use this model as", kind: Kind::Choice(agent_role_options), required: false },
    Param { key: "streams", label: "Maximum streams at once", kind: Kind::Number(1, 64), required: false },
    Param { key: "hosted_search", label: "Provider-hosted web search", kind: Kind::Choice(hosted_search_options), required: false },
    Param { key: "plain", label: "Use HTTP for addresses without a scheme", kind: Kind::Check, required: false },
    Param { key: "stream", label: "Stream replies", kind: Kind::Check, required: false },
    Param { key: "auth_header", label: "Custom authentication header", kind: Kind::Text, required: false },
    Param { key: "auth_prefix", label: "Custom authentication prefix", kind: Kind::Text, required: false },
    Param { key: "extra_body", label: "Extra request fields (Responses JSON object)", kind: Kind::Multiline, required: false },
];

const ADD_AICORE_PARAMS: &[Param] = &[
    Param { key: "name", label: "Connection name", kind: Kind::Text, required: false },
    Param { key: "preferred_agent", label: "Preferred main agent", kind: Kind::Choice(preferred_agent_options), required: false },
    Param { key: "agent_role", label: "Use this model as", kind: Kind::Choice(agent_role_options), required: false },
    Param { key: "streams", label: "Maximum streams at once", kind: Kind::Number(1, 64), required: false },
];

const PROFILE_INDEX_REQUIRED: &[Param] = &[
    Param { key: "index", label: "Connection", kind: Kind::Choice(profile_options), required: true },
];

const PROFILE_INDEX_OPTIONAL: &[Param] = &[
    Param { key: "index", label: "Connection", kind: Kind::Choice(profile_options), required: false },
];

const ROUTING_PARAMS: &[Param] = &[
    Param { key: "primary_index", label: "Primary chat model", kind: Kind::Choice(profile_options), required: true },
    Param { key: "subagent", label: "Default task and child model", kind: Kind::Choice(subagent_route_options), required: false },
    Param { key: "compaction", label: "Default compaction model", kind: Kind::Choice(compaction_route_options), required: false },
    Param { key: "schedule_routing", label: "Allow automatic time-of-day schedule switching", kind: Kind::Check, required: false },
];

const GENERATION_PARAMS: &[Param] = &[
    Param { key: "index", label: "Connection", kind: Kind::Choice(profile_options), required: true },
    Param { key: "thinking", label: "Thinking", kind: Kind::Choice(thinking_options), required: false },
    Param { key: "context_tokens", label: "Context size / budget (tokens)", kind: Kind::Text, required: false },
    Param { key: "output_tokens", label: "Maximum output tokens", kind: Kind::Text, required: false },
    Param { key: "thinking_tokens", label: "Thinking token budget", kind: Kind::Text, required: false },
    Param { key: "output_field", label: "Output parameter (Chat)", kind: Kind::Choice(output_field_options), required: false },
    Param { key: "temperature", label: "Temperature (AICore, 0–1)", kind: Kind::Text, required: false },
    Param { key: "top_k", label: "Top K (AICore, 1–64)", kind: Kind::Text, required: false },
    Param { key: "context_bytes", label: "Context budget (bytes)", kind: Kind::Text, required: false },
    Param { key: "compaction_bytes", label: "Compaction reminder (bytes)", kind: Kind::Text, required: false },
    Param { key: "tool_format", label: "Tool proposal format", kind: Kind::Choice(tool_format_options), required: false },
];

const OAUTH_SAVE_PARAMS: &[Param] = &[
    Param { key: "index", label: "Connection", kind: Kind::Choice(profile_options), required: false },
    Param { key: "authorization_endpoint", label: "Browser authorization endpoint", kind: Kind::Text, required: false },
    Param { key: "device_endpoint", label: "Device authorization endpoint", kind: Kind::Text, required: false },
    Param { key: "token_endpoint", label: "Token endpoint", kind: Kind::Text, required: true },
    Param { key: "client_id", label: "Public client identifier", kind: Kind::Text, required: true },
    Param { key: "scope", label: "Requested scopes", kind: Kind::Text, required: false },
    Param { key: "issuer", label: "Expected authorization issuer", kind: Kind::Text, required: false },
    Param { key: "plain", label: "Allow HTTP on a trusted private server", kind: Kind::Check, required: false },
];

const COMMANDS: &[Command] = &[
    Command {
        id: "connections.create",
        title: "Add connection",
        scope: Scope::Configure,
        params: CREATE_PARAMS,
        plan: plan_create,
        covers: &["connection_configure", "format:*", "profile_save"],
    },
    Command {
        id: "connections.update",
        title: "Save connection",
        scope: Scope::Configure,
        params: UPDATE_PARAMS,
        plan: plan_update,
        covers: &["profile:*", "profile_edit", "format:*", "profile_save"],
    },
    Command {
        id: "connections.add_aicore",
        title: "Add built-in AICore",
        scope: Scope::Configure,
        params: ADD_AICORE_PARAMS,
        plan: plan_add_aicore,
        covers: &["builtin:aicore", "profile_save"],
    },
    Command {
        id: "connections.delete",
        title: "Delete connection",
        scope: Scope::Configure,
        params: PROFILE_INDEX_REQUIRED,
        plan: plan_delete,
        covers: &["profile_delete*", "profile_delete:*", "profile_delete_review:*"],
    },
    Command {
        id: "connections.select",
        title: "Select chat connection",
        scope: Scope::Operate,
        params: PROFILE_INDEX_REQUIRED,
        plan: plan_select,
        covers: &["chat_model:*", "profile:*"],
    },
    Command {
        id: "connections.test",
        title: "Test connection / fetch models",
        scope: Scope::Operate,
        params: PROFILE_INDEX_OPTIONAL,
        plan: plan_test,
        covers: &["connection_test"],
    },
    Command {
        id: "connections.set_routing",
        title: "Save model routing",
        scope: Scope::Configure,
        params: ROUTING_PARAMS,
        plan: plan_set_routing,
        covers: &["routing_save"],
    },
    Command {
        id: "connections.set_generation",
        title: "Save thinking and context",
        scope: Scope::Configure,
        params: GENERATION_PARAMS,
        plan: plan_set_generation,
        covers: &["generation", "profile_generation", "generation_apply", "profile_edit", "profile_save"],
    },
    Command {
        id: "connections.reset_generation",
        title: "Reset thinking and context",
        scope: Scope::Configure,
        params: PROFILE_INDEX_REQUIRED,
        plan: plan_reset_generation,
        covers: &["profile_generation", "profile_generation_reset", "generation_apply", "profile_save"],
    },
    Command {
        id: "connections.read_metadata",
        title: "Read model capabilities",
        scope: Scope::Operate,
        params: PROFILE_INDEX_REQUIRED,
        plan: plan_read_metadata,
        covers: &["model_metadata"],
    },
    Command {
        id: "connections.read_server_version",
        title: "Read server version",
        scope: Scope::Operate,
        params: PROFILE_INDEX_REQUIRED,
        plan: plan_read_server_version,
        covers: &["model_metadata_version"],
    },
    Command {
        id: "connections.oauth_save",
        title: "Save OAuth settings",
        scope: Scope::Configure,
        params: OAUTH_SAVE_PARAMS,
        plan: plan_oauth_save,
        covers: &["oauth_settings", "oauth_save"],
    },
    Command {
        id: "connections.oauth_sign_in",
        title: "Sign in with browser",
        scope: Scope::Configure,
        params: PROFILE_INDEX_OPTIONAL,
        plan: plan_oauth_sign_in,
        covers: &["oauth_settings", "oauth_sign_in"],
    },
    Command {
        id: "connections.oauth_device_start",
        title: "Start device-code sign-in",
        scope: Scope::Configure,
        params: PROFILE_INDEX_OPTIONAL,
        plan: plan_oauth_device_start,
        covers: &["oauth_settings", "oauth_device_start"],
    },
    Command {
        id: "connections.oauth_device_poll",
        title: "Check device authorization",
        scope: Scope::Configure,
        params: &[],
        plan: plan_oauth_device_poll,
        covers: &["oauth_device_poll"],
    },
    Command {
        id: "connections.oauth_device_open",
        title: "Open verification URL on host",
        scope: Scope::Configure,
        params: &[],
        plan: plan_oauth_device_open,
        covers: &["oauth_device_open"],
    },
    Command {
        id: "connections.oauth_loopback_finish",
        title: "Complete browser sign-in",
        scope: Scope::Configure,
        params: &[],
        plan: plan_oauth_loopback_finish,
        covers: &["oauth_loopback_finish"],
    },
    Command {
        id: "connections.oauth_refresh",
        title: "Refresh authorization",
        scope: Scope::Configure,
        params: PROFILE_INDEX_OPTIONAL,
        plan: plan_oauth_refresh,
        covers: &["oauth_settings", "oauth_refresh"],
    },
    Command {
        id: "connections.oauth_key_mode",
        title: "Use API-key credentials",
        scope: Scope::Configure,
        params: PROFILE_INDEX_OPTIONAL,
        plan: plan_oauth_key_mode,
        covers: &["oauth_settings", "oauth_key_mode"],
    },
    Command {
        id: "connections.oauth_cancel",
        title: "Cancel authorization",
        scope: Scope::Configure,
        params: &[],
        plan: plan_oauth_cancel,
        covers: &["oauth_cancel"],
    },
    Command {
        id: "connections.oauth_grok",
        title: "Sign in to Grok",
        scope: Scope::Configure,
        params: &[],
        plan: plan_oauth_grok,
        covers: &["oauth_grok"],
    },
    Command {
        id: "connections.aicore_check",
        title: "Check AICore availability",
        scope: Scope::Read,
        params: &[],
        plan: plan_aicore_check,
        covers: &["aicore_check"],
    },
    Command {
        id: "connections.aicore_download",
        title: "Download AICore model",
        scope: Scope::Configure,
        params: &[],
        plan: plan_aicore_download,
        covers: &["aicore_download"],
    },
    Command {
        id: "connections.aicore_warmup",
        title: "Warm up Gemini Nano",
        scope: Scope::Operate,
        params: &[],
        plan: plan_aicore_warmup,
        covers: &["aicore_warmup"],
    },
    Command {
        id: "connections.import",
        title: "Import connections on host",
        scope: Scope::Admin,
        params: IMPORT_PARAMS,
        plan: plan_import,
        covers: &["connections_import"],
    },
    Command {
        id: "connections.export",
        title: "Export connections from host",
        scope: Scope::Admin,
        params: &[],
        plan: plan_export,
        covers: &["connections_export"],
    },
];

const VIEWS: &[&str] = &[
    "chat_models",
    "connect_llm",
    "connection_builtin",
    "connection_choose",
    "connection_current",
    "connection_oauth",
    "connection_tools",
    "connections",
    "profile_advanced",
    "profile_delete_list",
    "profile_new",
    "routing",
];

const INTERNAL: &[(&str, &str)] = &[
    ("aicore_result", "Host on-device AICore status, download, or warmup callback"),
    ("connection_import_result", "Host platform callback delivering imported sealed connection document"),
];

// ------------------------------------------------------------ projection

fn oauth_device_details(st: &Json) -> (String, String, String) {
    if text(get(st, "oauth_expected"), "phase") != "device_wait" {
        return (String::new(), String::new(), String::new());
    }
    let mut probe = st.clone();
    put(&mut probe, "dialog", s("oauth_device"));
    let Some(modal) = super::super::oauth::dialog(&probe) else {
        return (String::new(), String::new(), String::new());
    };
    let mut uri = String::new();
    let mut code = String::new();
    let mut shortcut = String::new();
    for field in array(&modal, "fields") {
        match text(&field, "key").as_str() {
            "verification_uri" => uri = text(&field, "value"),
            "user_code" => code = text(&field, "value"),
            "verification_shortcut" => shortcut = text(&field, "value"),
            _ => {}
        }
    }
    (uri, code, shortcut)
}

fn project_profile(index: usize, p: &Json, active: Option<usize>) -> Json {
    let migrated = super::super::generation::migrated(p);
    let label = super::super::interaction::connection_label(p);
    let display_label = if label.is_empty() { text(p, "model") } else { label };
    let endpoint = text(p, "endpoint");
    let endpoint_clean = super::super::endpoint_summary(&endpoint);
    let mut oauth_cfg = pick(
        get(p, "oauth"),
        &[
            "authorization_endpoint",
            "device_endpoint",
            "token_endpoint",
            "client_id",
            "scope",
            "issuer",
            "plain",
            "provider",
            "redirect_mode",
        ],
    );
    for k in ["authorization_endpoint", "device_endpoint", "token_endpoint", "issuer"] {
        let u = text(&oauth_cfg, k);
        if !u.is_empty() {
            put(&mut oauth_cfg, k, s(&super::super::endpoint_summary(&u)));
        }
    }
    let tokens = get(p, "oauth_tokens");
    let oauth_tokens_set = !text(tokens, "access_token").is_empty();
    let oauth_refresh_set = !text(tokens, "refresh_token").is_empty();
    let oauth_status = if boolean(p, "oauth_enabled") {
        super::super::oauth::authorization(p)
            .map(|_| "Authorized".to_string())
            .unwrap_or_else(|e| e)
    } else if !text(p, "key").is_empty() {
        "API key saved".into()
    } else {
        "No credentials".into()
    };
    let raw_extra = if matches!(get(p, "extra_body"), Obj(_)) {
        redact(get(p, "extra_body")).string()
    } else if let Ok(parsed) = crate::parse(&text(p, "extra_body")) {
        redact(&parsed).string()
    } else {
        text(p, "extra_body")
    };
    let extra_body = raw_extra;
    let extra_truncated = false;
    let model_choices: Vec<Json> = array(p, "model_choices").into_iter().take(MAX_LIST_ITEMS).collect();
    let mut item = obj(vec![
        ("index", Num(index.to_string())),
        ("label", s(&display_label)),
        ("selected", Bool(active == Some(index))),
        ("name", s(&text(p, "name"))),
        ("protocol", s(&text(p, "protocol"))),
        ("endpoint", s(&endpoint_clean)),
        ("endpoint_summary", s(&endpoint_clean)),
        ("model", s(&text(p, "model"))),
        ("key_set", Bool(!text(p, "key").is_empty())),
        ("preferred_agent", s(&text(p, "preferred_agent"))),
        ("agent_role", s(crate::provider::agent_role(p))),
        ("streams", Num(crate::provider::streams(p).to_string())),
        ("hosted_search", s(&if text(p, "hosted_search").is_empty() { "auto".into() } else { text(p, "hosted_search") })),
        ("plain", Bool(boolean(p, "plain"))),
        ("stream", Bool(get(p, "stream") != &Bool(false) && text(p, "stream") != "false")),
        ("auth_header", s(&text(p, "auth_header"))),
        ("auth_prefix", s(&text(p, "auth_prefix"))),
        ("extra_body", s(&extra_body)),
        ("model_choices", Arr(model_choices)),
        ("oauth_enabled", Bool(boolean(p, "oauth_enabled"))),
        ("oauth_tokens_set", Bool(oauth_tokens_set)),
        ("oauth_refresh_set", Bool(oauth_refresh_set)),
        ("oauth_refresh_uncertain", Bool(boolean(tokens, "refresh_uncertain"))),
        ("oauth_status", s(&oauth_status)),
        ("oauth", oauth_cfg),
        ("thinking", s(&text(&migrated, "thinking"))),
        ("context_tokens", s(&text(&migrated, "context_tokens"))),
        ("output_tokens", s(&text(&migrated, "output_tokens"))),
        ("thinking_tokens", s(&text(&migrated, "thinking_tokens"))),
        ("output_field", s(&text(&migrated, "output_field"))),
        ("temperature", s(&text(&migrated, "temperature"))),
        ("top_k", s(&text(&migrated, "top_k"))),
        ("context_bytes", s(&text(&migrated, "context_bytes"))),
        ("compaction_bytes", s(&text(&migrated, "compaction_bytes"))),
        ("tool_format", s(if text(&migrated, "tool_format") == "structured" { "structured" } else { "json" })),
    ]);
    if extra_truncated {
        put(&mut item, "extra_body_truncated", Bool(true));
    }
    item
}

fn project(st: &Json) -> Json {
    let all = array(st, "profiles");
    let total = all.len();
    let active = super::super::harness::route(st, "primary").ok();
    let profiles: Vec<Json> = all
        .iter()
        .enumerate()
        .take(MAX_LIST_ITEMS)
        .map(|(i, p)| project_profile(i, p, active))
        .collect();
    let routing_raw = get(st, "routing");
    let subagent = {
        let v = text(routing_raw, "subagent");
        if v.is_empty() { "primary".into() } else { v }
    };
    let compaction = {
        let v = text(routing_raw, "compaction");
        if v.is_empty() { "primary".into() } else { v }
    };
    let routing = obj(vec![
        ("primary", active.map(|i| Num(i.to_string())).unwrap_or(Null)),
        ("subagent", s(&subagent)),
        ("compaction", s(&compaction)),
        ("schedule_routing", Bool(boolean(routing_raw, "schedule_routing"))),
    ]);

    let oauth_phase = text(get(st, "oauth_expected"), "phase");
    let (verification_uri, user_code, verification_shortcut) = oauth_device_details(st);
    let oauth_state = obj(vec![
        ("active", Bool(get(st, "oauth_expected") != &Null)),
        ("phase", s(&oauth_phase)),
        ("target", s(&text(st, "oauth_target"))),
        ("verification_uri", s(&verification_uri)),
        ("user_code", s(&user_code)),
        ("verification_shortcut", s(&verification_shortcut)),
        ("grok_available", Bool(super::super::oauth::grok_client().is_some())),
    ]);

    let aicore_avail = crate::ondevice_capability::availability(crate::ondevice_capability::AICORE);
    let aicore_model = crate::ondevice_capability::model(crate::ondevice_capability::AICORE);
    let (aicore_detail, aicore_truncated) = bounded_str(&text(st, "aicore_detail"));
    let mut aicore = obj(vec![
        ("availability", s(aicore_avail.as_str())),
        ("model", s(&aicore_model)),
        ("detail", s(&aicore_detail)),
        ("function_calling", s(&text(st, "aicore_function_calling"))),
    ]);
    if aicore_truncated {
        put(&mut aicore, "truncated", Bool(true));
    }

    let (meta_display, meta_truncated) = bounded_str(&super::super::model_metadata::display(st));
    let mut metadata = obj(vec![
        ("pending", Bool(get(st, "metadata_pending") != &Null)),
        ("display", s(&meta_display)),
        ("error", s(&text(st, "metadata_error"))),
        ("version_error", s(&text(st, "metadata_version_error"))),
    ]);
    if meta_truncated {
        put(&mut metadata, "truncated", Bool(true));
    }

    obj(vec![
        ("profiles", Arr(profiles)),
        ("total", Num(total.to_string())),
        ("selected", active.map(|i| Num(i.to_string())).unwrap_or(Null)),
        ("routing", routing),
        ("capability_mode", s(&if text(st, "capability_mode").is_empty() { "assisted".into() } else { text(st, "capability_mode") })),
        ("oauth", oauth_state),
        ("aicore", aicore),
        ("metadata", metadata),
        ("busy", Bool(boolean(st, "busy"))),
        ("notice", s(&text(st, "notice"))),
        ("notice_error", Bool(boolean(st, "notice_error"))),
        ("profile_error", s(&text(st, "profile_error"))),
    ])
}

// ---------------------------------------------------------------- screen

fn find_profile(data: &Json, rec: &str) -> Option<Json> {
    let idx = rec.parse::<usize>().ok()?;
    array(data, "profiles").into_iter().find(|p| number(p, "index") == idx)
}

fn screen(sc: &Screen) -> Json {
    let pg = page(sc.view);
    let rec = record(sc.view);
    let oauth = get(sc.data, "oauth");

    if pg == "detail" {
        let Some(p) = find_profile(sc.data, &rec) else {
            return card("Connection not found", &[("Status", "That connection no longer exists.".into())], vec![]);
        };
        let idx = number(&p, "index").to_string();
        let label = text(&p, "label");
        let thinking = text(&p, "thinking");
        let gen_summary = format!(
            "Thinking: {} · Tool format: {}",
            if thinking.is_empty() { "default" } else { &thinking },
            text(&p, "tool_format")
        );
        let mut details = vec![
            ("API type", text(&p, "protocol")),
            ("Model", text(&p, "model")),
            ("Endpoint", text(&p, "endpoint_summary")),
            ("Credentials", text(&p, "oauth_status")),
            ("Role", text(&p, "agent_role")),
            ("Streams", number(&p, "streams").to_string()),
            ("Generation", gen_summary),
        ];
        if boolean(&p, "selected") {
            details.insert(0, ("Active", "Selected for this chat".into()));
        }
        let mut actions = vec![
            call("Use for this chat", "connections.select", &[("index", &idx)]),
            view("Edit connection", "connections", "edit", &idx),
            view("Thinking and context", "connections", "generation", &idx),
            call("Reset generation overrides", "connections.reset_generation", &[("index", &idx)]),
            call("Test connection / model list", "connections.test", &[("index", &idx)]),
            view("Authorization (OAuth)", "connections", "oauth", &idx),
        ];
        if matches!(text(&p, "protocol").as_str(), "content" | "local") {
            actions.push(call("Read model capabilities", "connections.read_metadata", &[("index", &idx)]));
        }
        if text(&p, "protocol") == "local" {
            actions.push(call("Read server version", "connections.read_server_version", &[("index", &idx)]));
        }
        actions.push(call("Delete connection", "connections.delete", &[("index", &idx)]));
        return card(&label, &details, actions);
    }

    if pg == "edit" {
        let Some(mut p) = find_profile(sc.data, &rec) else {
            return card("Connection not found", &[("Status", "That connection no longer exists.".into())], vec![]);
        };
        let label = text(&p, "label");
        put(&mut p, "index", s(&rec));
        return form(sc.catalog, "connections.update", &p, Some(&format!("Edit {label}")));
    }

    if pg == "generation" {
        let Some(mut p) = find_profile(sc.data, &rec) else {
            return card("Connection not found", &[("Status", "That connection no longer exists.".into())], vec![]);
        };
        let label = text(&p, "label");
        put(&mut p, "index", s(&rec));
        return form(sc.catalog, "connections.set_generation", &p, Some(&format!("Thinking & context · {label}")));
    }

    if pg == "oauth" {
        let p = find_profile(sc.data, &rec);
        let idx = p.as_ref().map(|v| number(v, "index").to_string()).unwrap_or_else(|| rec.clone());
        let title = p
            .as_ref()
            .map(|v| format!("Authorization · {}", text(v, "label")))
            .unwrap_or_else(|| "Authorization".into());
        let mut details = vec![
            ("Status", p.as_ref().map(|v| text(v, "oauth_status")).unwrap_or_else(|| "None".into())),
            ("Flow state", if boolean(oauth, "active") { text(oauth, "phase") } else { "Idle".into() }),
        ];
        let uri = text(oauth, "verification_uri");
        let code = text(oauth, "user_code");
        let shortcut = text(oauth, "verification_shortcut");
        if !uri.is_empty() {
            details.push(("Verification URL", uri));
        }
        if !code.is_empty() {
            details.push(("Verification code", code));
        }
        if !shortcut.is_empty() {
            details.push(("Shortcut URL", shortcut));
        }
        let mut actions = vec![
            view("Configure OAuth endpoints", "connections", "oauth_edit", &idx),
            call("Sign in with browser", "connections.oauth_sign_in", &[("index", &idx)]),
            call("Complete browser sign-in", "connections.oauth_loopback_finish", &[]),
            call("Sign in with device code", "connections.oauth_device_start", &[("index", &idx)]),
            call("Check device authorization", "connections.oauth_device_poll", &[]),
            call("Open verification URL on host", "connections.oauth_device_open", &[]),
            call("Refresh authorization", "connections.oauth_refresh", &[("index", &idx)]),
            call("Use API-key credentials", "connections.oauth_key_mode", &[("index", &idx)]),
            call("Cancel authorization", "connections.oauth_cancel", &[]),
        ];
        if boolean(oauth, "grok_available") {
            actions.push(call("Sign in to Grok", "connections.oauth_grok", &[]));
        }
        return card(&title, &details, actions);
    }

    if pg == "oauth_edit" {
        let mut values = find_profile(sc.data, &rec)
            .map(|p| get(&p, "oauth").clone())
            .unwrap_or_else(|| obj(vec![]));
        put(&mut values, "index", s(&rec));
        return form(sc.catalog, "connections.oauth_save", &values, Some("OAuth settings"));
    }

    if pg == "routing" {
        let r = get(sc.data, "routing");
        let values = obj(vec![
            ("primary_index", s(&match get(r, "primary") { Str(t) | Num(t) => t.clone(), _ => String::new() })),
            ("subagent", s(&text(r, "subagent"))),
            ("compaction", s(&text(r, "compaction"))),
            ("schedule_routing", Bool(boolean(r, "schedule_routing"))),
        ]);
        return form(sc.catalog, "connections.set_routing", &values, Some("Models and routing"));
    }

    if pg == "aicore" {
        let ai = get(sc.data, "aicore");
        let details = vec![
            ("Availability", text(ai, "availability")),
            ("Model", text(ai, "model")),
            ("Function calling", if text(ai, "function_calling").is_empty() { "unknown".into() } else { text(ai, "function_calling") }),
            ("Latest result", if text(ai, "detail").is_empty() { "None yet".into() } else { text(ai, "detail") }),
        ];
        let actions = vec![
            call("Check availability", "connections.aicore_check", &[]),
            call("Download AICore model", "connections.aicore_download", &[]),
            call("Warm up Gemini Nano", "connections.aicore_warmup", &[]),
            form_button("Add built-in AICore profile", "connections.add_aicore", &[]),
        ];
        return card("AICore (On-Device)", &details, actions);
    }

    // Top-level Connections screen.
    let profiles = array(sc.data, "profiles");
    let mut fields = Vec::new();
    let active_label = profiles
        .iter()
        .find(|p| boolean(p, "selected"))
        .map(|p| format!("{} · {}", text(p, "label"), text(p, "model")))
        .unwrap_or_else(|| "No connection selected".into());
    fields.push(field_ui("active", "Active chat model", &active_label, "readonly"));
    fields.push(field_ui("mode", "Capability mode", &text(sc.data, "capability_mode"), "readonly"));
    if boolean(oauth, "active") {
        let phase = text(oauth, "phase");
        fields.push(field_ui("oauth_phase", "Authorization in progress", &phase, "readonly"));
        let uri = text(oauth, "verification_uri");
        let code = text(oauth, "user_code");
        if !uri.is_empty() {
            fields.push(field_ui("verification_uri", "Device verification URL", &uri, "readonly"));
        }
        if !code.is_empty() {
            fields.push(field_ui("user_code", "Device verification code", &code, "readonly"));
        }
    }
    let meta = get(sc.data, "metadata");
    if boolean(meta, "pending") || !text(meta, "error").is_empty() {
        fields.push(field_ui("metadata", "Model metadata", &text(meta, "display"), "readonly"));
    }
    let err = text(sc.data, "profile_error");
    if !err.is_empty() {
        fields.push(field_ui("profile_error", "Last error", &err, "readonly"));
    }
    let notice = text(sc.data, "notice");
    if !notice.is_empty() {
        fields.push(field_ui("notice", "Status", &notice, "readonly"));
    }

    let mut rows = Vec::new();
    if boolean(oauth, "active") {
        if text(oauth, "phase") == "device_wait" {
            rows.push(call("Check device authorization", "connections.oauth_device_poll", &[]));
            rows.push(call("Open verification URL on host", "connections.oauth_device_open", &[]));
        } else if text(oauth, "phase") == "browser" {
            rows.push(call("Complete browser sign-in", "connections.oauth_loopback_finish", &[]));
        }
        rows.push(call("Cancel authorization", "connections.oauth_cancel", &[]));
    }
    for p in &profiles {
        let idx = number(p, "index").to_string();
        let mark = if boolean(p, "selected") { "● " } else { "" };
        let row_label = format!("{mark}{} · {}", text(p, "label"), text(p, "model"));
        rows.push(view(&row_label, "connections", "detail", &idx));
    }
    rows.push(form_button("Add connection", "connections.create", &[]));
    rows.push(view("Models and routing", "connections", "routing", ""));
    rows.push(view("AICore (On-Device)", "connections", "aicore", ""));
    rows.push(form_button("Import connections", "connections.import", &[]));
        rows.push(call("Export connections from host", "connections.export", &[]));
    if boolean(oauth, "grok_available") {
        rows.push(call("Sign in to Grok", "connections.oauth_grok", &[]));
    }

    modal("Connections", fields, rows)
}

pub(super) static AREA: Area = Area {
    id: "connections",
    title: "Connections",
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

    fn seed_profile(st: &mut Json, name: &str, protocol: &str, endpoint: &str, model: &str, key: &str) {
        let mut params = obj(vec![
            ("protocol", s(protocol)),
            ("name", s(name)),
            ("endpoint", s(endpoint)),
            ("model", s(model)),
        ]);
        if !key.is_empty() {
            put(&mut params, "key", s(key));
        }
        invoke_locally(st, "connections.create", &params).expect("seed profile");
    }

    #[test]
    fn create_update_keep_secret_select_and_delete() {
        let mut st = fresh_state();
        seed_profile(&mut st, "Main", "chat", "https://api.example.com/v1", "gpt-test", "sk-keep-me");
        assert_eq!(array(&st, "profiles").len(), 1);
        assert_eq!(text(&array(&st, "profiles")[0], "key"), "sk-keep-me");
        assert_eq!(text(&st, "dialog"), "");

        // Update with blank secret must keep the saved key.
        invoke_locally(
            &mut st,
            "connections.update",
            &obj(vec![
                ("index", s("0")),
                ("name", s("Main Renamed")),
                ("key", s("")),
                ("streams", Num("4".into())),
            ]),
        )
        .expect("update keeping secret");
        assert_eq!(text(&array(&st, "profiles")[0], "name"), "Main Renamed");
        assert_eq!(text(&array(&st, "profiles")[0], "key"), "sk-keep-me");
        assert_eq!(number(&array(&st, "profiles")[0], "streams"), 4);

        // Add second profile and switch selection.
        seed_profile(&mut st, "Local", "local", "http://127.0.0.1:11434", "llama3", "");
        assert_eq!(array(&st, "profiles").len(), 2);
        invoke_locally(&mut st, "connections.select", &obj(vec![("index", s("0"))])).expect("select 0");
        assert_eq!(number(&st, "selected"), 0);

        // Save routing.
        invoke_locally(
            &mut st,
            "connections.set_routing",
            &obj(vec![
                ("primary_index", s("0")),
                ("subagent", s("1")),
                ("compaction", s("1")),
                ("schedule_routing", Bool(true)),
            ]),
        )
        .expect("set routing");
        assert_eq!(text(get(&st, "routing"), "subagent"), "1");
        assert_eq!(text(get(&st, "routing"), "compaction"), "1");
        assert!(boolean(get(&st, "routing"), "schedule_routing"));
        let proj = project(&st);
        assert!(boolean(get(&proj, "routing"), "schedule_routing"));

        // Delete second profile (runs review + delete).
        invoke_locally(&mut st, "connections.delete", &obj(vec![("index", s("1"))])).expect("delete 1");
        assert_eq!(array(&st, "profiles").len(), 1);
    }

    #[test]
    fn generation_and_reset_and_metadata_and_test() {
        let mut st = fresh_state();
        seed_profile(&mut st, "Local", "local", "http://127.0.0.1:11434", "llama3", "");

        invoke_locally(
            &mut st,
            "connections.set_generation",
            &obj(vec![
                ("index", s("0")),
                ("thinking", s("low")),
                ("output_tokens", s("512")),
                ("tool_format", s("structured")),
            ]),
        )
        .expect("set generation");
        assert_eq!(text(&array(&st, "profiles")[0], "thinking"), "low");
        assert_eq!(text(&array(&st, "profiles")[0], "output_tokens"), "512");
        assert_eq!(text(&array(&st, "profiles")[0], "tool_format"), "structured");

        invoke_locally(&mut st, "connections.reset_generation", &obj(vec![("index", s("0"))]))
            .expect("reset generation");
        assert_eq!(text(&array(&st, "profiles")[0], "thinking"), "");
        assert_eq!(text(&array(&st, "profiles")[0], "output_tokens"), "");

        // Test connection emits a network effect.
        let (_, effs) = invoke_locally(&mut st, "connections.test", &obj(vec![("index", s("0"))]))
            .expect("test connection");
        assert!(effs.iter().any(|e| text(e, "kind") == "network"));

        // Clear busy so metadata requests can run.
        put(&mut st, "busy", Bool(false));
        let (_, meta_effs) = invoke_locally(&mut st, "connections.read_metadata", &obj(vec![("index", s("0"))]))
            .expect("read metadata");
        assert!(meta_effs.iter().any(|e| text(e, "kind") == "network" && text(e, "purpose").starts_with("model_metadata:")));

        put(&mut st, "busy", Bool(false));
        put(&mut st, "metadata_pending", Null);
        let (_, ver_effs) = invoke_locally(&mut st, "connections.read_server_version", &obj(vec![("index", s("0"))]))
            .expect("read server version");
        assert!(ver_effs.iter().any(|e| text(e, "kind") == "network" && text(e, "purpose").starts_with("model_metadata:version:")));
    }

    #[test]
    fn oauth_commands_and_import_and_aicore() {
        let mut st = fresh_state();
        seed_profile(&mut st, "OAuthHost", "chat", "https://api.example.com/v1", "gpt-test", "sk-secret-key");

        invoke_locally(
            &mut st,
            "connections.oauth_save",
            &obj(vec![
                ("index", s("0")),
                ("authorization_endpoint", s("https://auth.example.com/authorize")),
                ("device_endpoint", s("https://auth.example.com/device")),
                ("token_endpoint", s("https://auth.example.com/token")),
                ("client_id", s("rllm-client-1")),
                ("scope", s("openid")),
            ]),
        )
        .expect("oauth_save");
        assert_eq!(text(get(&array(&st, "profiles")[0], "oauth"), "client_id"), "rllm-client-1");

        // Browser sign-in returns oauth_browser effect.
        let (_, sign_in_effs) = invoke_locally(&mut st, "connections.oauth_sign_in", &obj(vec![("index", s("0"))]))
            .expect("oauth_sign_in");
        assert!(sign_in_effs.iter().any(|e| text(e, "kind") == "oauth_browser"));

        // Loopback finish before browser return reports waiting notice without failing.
        let (fin_out, _) = invoke_locally(&mut st, "connections.oauth_loopback_finish", &obj(vec![]))
            .expect("oauth_loopback_finish");
        assert!(text(&fin_out, "notice").contains("browser"));

        // Cancel authorization.
        invoke_locally(&mut st, "connections.oauth_cancel", &obj(vec![])).expect("oauth_cancel");
        assert_eq!(get(&st, "oauth_expected"), &Null);

        // Device start returns network effect to device_endpoint.
        let (_, dev_effs) = invoke_locally(&mut st, "connections.oauth_device_start", &obj(vec![("index", s("0"))]))
            .expect("oauth_device_start");
        assert!(dev_effs.iter().any(|e| text(e, "kind") == "network" && text(e, "purpose").starts_with("oauth_token:")));

        // Cancel device flow, then check key mode, refresh, poll, open, grok.
        invoke_locally(&mut st, "connections.oauth_cancel", &obj(vec![])).expect("cancel device");
        invoke_locally(&mut st, "connections.oauth_key_mode", &obj(vec![("index", s("0"))])).expect("oauth_key_mode");
        assert!(!boolean(&array(&st, "profiles")[0], "oauth_enabled"));

        // Refresh without a refresh token reports a core error via notice_error.
        let (out, _) = invoke_locally(&mut st, "connections.oauth_refresh", &obj(vec![("index", s("0"))]))
            .expect("oauth_refresh dispatch");
        assert!(boolean(&out, "error"), "expected refresh error: {}", text(&out, "notice"));
        // Poll/open when no active device_wait report core errors via notice_error.
        let (out, _) = invoke_locally(&mut st, "connections.oauth_device_poll", &obj(vec![]))
            .expect("oauth_device_poll dispatch");
        assert!(boolean(&out, "error"));
        let (out, _) = invoke_locally(&mut st, "connections.oauth_device_open", &obj(vec![]))
            .expect("oauth_device_open dispatch");
        assert!(boolean(&out, "error"));
        // Grok without compiled client ID reports core error via notice_error.
        if super::super::oauth::grok_client().is_none() {
            let (out, _) = invoke_locally(&mut st, "connections.oauth_grok", &obj(vec![]))
                .expect("oauth_grok dispatch");
            assert!(boolean(&out, "error"));
        }

        // Import connections on desktop returns connection_document effect.
        #[cfg(not(target_os = "android"))]
        {
            let (out, imp_effs) = invoke_locally(&mut st, "connections.import", &obj(vec![])).expect("import");
            assert!(!boolean(&out, "error"), "import error: {}", text(&out, "notice"));
            assert!(imp_effs.iter().any(|e| text(e, "kind") == "connection_document"));
            // AICore commands report platform refusal on desktop via notice_error.
            for cmd in ["connections.aicore_check", "connections.aicore_download", "connections.aicore_warmup"] {
                let (out, _) = invoke_locally(&mut st, cmd, &obj(vec![])).expect(cmd);
                assert!(boolean(&out, "error"), "{cmd} should fail on desktop");
            }
            let (out, _) = invoke_locally(&mut st, "connections.add_aicore", &obj(vec![]))
                .expect("add_aicore dispatch");
            assert!(boolean(&out, "error"), "add_aicore should fail on desktop");
        }
    }

    #[test]
    fn scope_enforcement_and_secret_redaction() {
        let mut st = fresh_state();
        seed_profile(&mut st, "SecretConn", "chat", "https://api.example.com/v1", "m", "SECRET-CONN-999");
        let mut list = array(&st, "profiles");
        put(
            &mut list[0],
            "oauth_tokens",
            obj(vec![
                ("access_token", s("SECRET-ACCESS-888")),
                ("refresh_token", s("SECRET-REFRESH-777")),
            ]),
        );
        put(&mut st, "profiles", Arr(list));

        let proj = project(&st).string();
        assert!(!proj.contains("SECRET-CONN-999"));
        assert!(!proj.contains("SECRET-ACCESS-888"));
        assert!(!proj.contains("SECRET-REFRESH-777"));
        assert!(proj.contains("\"key_set\":true"));
        assert!(proj.contains("\"oauth_tokens_set\":true"));

        // Verify all sub-pages render cleanly.
        let cat = catalog(&st);
        let area_cat = array(&cat, "areas")
            .into_iter()
            .find(|a| text(a, "id") == "connections")
            .unwrap();
        let data = project(&st);
        for (pg, rec) in [
            ("", ""),
            ("detail", "0"),
            ("edit", "0"),
            ("generation", "0"),
            ("oauth", "0"),
            ("oauth_edit", "0"),
            ("routing", ""),
            ("aicore", ""),
        ] {
            let ui = screen(&Screen {
                data: &data,
                catalog: &area_cat,
                view: &obj(vec![("page", s(pg)), ("record", s(rec))]),
            });
            assert_ne!(get(&ui, "title"), &Null, "page {pg} missing title");
        }

        // Configure command must fail under Operate scope.
        let res = invoke(
            &mut st,
            Scope::Operate,
            "connections.delete",
            &obj(vec![("index", s("0"))]),
            &mut |_, _, _| Ok(Null),
        );
        assert!(res.is_err());
    }
}
