//! Remote control area: pending operation approvals, approval rules, and permission modes.
use super::*;

const MAX_ITEMS: usize = 500;
const MAX_TEXT: usize = 64 * 1024;

fn bound_text(value: &str) -> (String, bool) {
    if value.len() <= MAX_TEXT {
        (value.to_string(), false)
    } else {
        let end = value.floor_char_boundary(MAX_TEXT);
        (value[..end].to_string(), true)
    }
}

fn clip_str(value: &str, max: usize) -> String {
    if value.len() <= max {
        value.to_string()
    } else {
        let end = value.floor_char_boundary(max);
        value[..end].to_string()
    }
}

fn path_tool(tool: &str) -> bool {
    [
        "list",
        "read",
        "write",
        "search",
        "inspect",
        "phone_list",
        "phone_read",
        "phone_create",
        "phone_update",
        "drive_list",
        "drive_read",
        "drive_create",
        "drive_update",
        "drive_folder",
    ]
    .contains(&tool)
}

fn tool_scope_options(tool: &str) -> Vec<(String, String)> {
    let mut out = vec![("exact".into(), "Identical arguments".into())];
    if tool == "web_read" {
        out.push(("site".into(), "Same site and read/capture settings".into()));
    }
    if tool == "web_search" {
        out.push(("search".into(), "Same sources, future search queries".into()));
    }
    if path_tool(tool) {
        out.push(("path".into(), "Exact path".into()));
        out.push(("folder".into(), "Parent folder and descendants".into()));
    }
    out
}

fn pending_scope_options(st: &Json) -> Vec<(String, String)> {
    tool_scope_options(&text(get(st, "pending"), "tool"))
}

fn all_scope_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("exact".into(), "Identical arguments".into()),
        ("path".into(), "Exact path (file tools)".into()),
        ("folder".into(), "Parent folder and descendants (file tools)".into()),
        ("site".into(), "Same site and settings (web_read)".into()),
        ("search".into(), "Same sources, future queries (web_search)".into()),
    ]
}

fn permission_mode_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("review".into(), "Ask before every operation".into()),
        ("limited".into(), "Limited: read-only runs free".into()),
        ("yolo".into(), "YOLO: no review dialog".into()),
    ]
}

fn connection_mode_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("inherit".into(), "Follow the harness permission mode".into()),
        ("review".into(), "Ask before every operation".into()),
        ("limited".into(), "Limited: read-only runs free".into()),
        ("yolo".into(), "YOLO: no review dialog".into()),
    ]
}

fn access_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("inherit".into(), "Follow the permission mode".into()),
        ("ask".into(), "Always ask first".into()),
        ("off".into(), "Off: refuse the operation".into()),
    ]
}

fn profile_options(st: &Json) -> Vec<(String, String)> {
    array(st, "profiles")
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let name = interaction::connection_label(p);
            let model = text(p, "model");
            let label = if model.is_empty() || name == model {
                if name.is_empty() { format!("Connection #{}", i + 1) } else { name }
            } else {
                format!("{name} · {model}")
            };
            (i.to_string(), label)
        })
        .collect()
}

/// Collects both saved rules from state and process-session rules visible through `approval_rules::dialog`.
fn collect_rules(st: &Json) -> Vec<Json> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for r in array(st, "approval_rules") {
        let id = text(&r, "id");
        if id.is_empty() || !seen.insert(id.clone()) {
            continue;
        }
        let scope_obj = get(&r, "scope");
        out.push(obj(vec![
            ("id", s(&id)),
            ("lifetime", s(&text(&r, "lifetime"))),
            ("tool", s(&text(&r, "tool"))),
            ("label", s(&text(&r, "label"))),
            ("scope_kind", s(&text(scope_obj, "kind"))),
            ("scope_description", s(&approval_rules::description(&text(&r, "tool"), scope_obj))),
        ]));
    }
    let mut probe = st.clone();
    put(&mut probe, "dialog", s("approval_rules"));
    let dlg = approval_rules::dialog(&probe);
    for btn in array(&dlg, "buttons") {
        let event = text(&btn, "event");
        let Some(id) = event.strip_prefix("approval_rule:") else {
            continue;
        };
        if id.is_empty() || !seen.insert(id.to_string()) {
            continue;
        }
        let raw_label = text(&btn, "label");
        let (lifetime, label) = if let Some(rest) = raw_label.strip_prefix("Session · ") {
            ("session", rest.to_string())
        } else if let Some(rest) = raw_label.strip_prefix("Always · ") {
            ("always", rest.to_string())
        } else {
            ("session", raw_label)
        };
        out.push(obj(vec![
            ("id", s(id)),
            ("lifetime", s(lifetime)),
            ("tool", s("")),
            ("label", s(&label)),
            ("scope_kind", s(&approval_rules::records(st).into_iter().find(|r| text(r, "id") == id).map(|r| text(get(&r, "scope"), "kind")).filter(|kind| !kind.is_empty()).unwrap_or_else(|| "exact".into()))),
            ("scope_description", s(&label)),
        ]));
    }
    out
}

fn rule_options(st: &Json) -> Vec<(String, String)> {
    collect_rules(st)
        .into_iter()
        .take(MAX_ITEMS)
        .map(|r| {
            let id = text(&r, "id");
            let life = if text(&r, "lifetime") == "session" { "Session" } else { "Always" };
            let label = text(&r, "label");
            (id, format!("{life} · {label}"))
        })
        .collect()
}

fn ensure_approval_open(st: &Json) -> Vec<Step> {
    if text(st, "dialog") != "approval" && *get(st, "pending") != Null {
        vec![bare("review")]
    } else {
        Vec::new()
    }
}

fn plan_approve(st: &Json, _params: &Json) -> Result<Vec<Step>> {
    let mut steps = ensure_approval_open(st);
    steps.push(bare("approve"));
    Ok(steps)
}

fn plan_approve_session(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mut steps = ensure_approval_open(st);
    steps.push(step(
        "approve_session",
        inputs_from(params, &[("scope", "approval_scope")]),
    ));
    Ok(steps)
}

fn plan_approve_always(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mut steps = ensure_approval_open(st);
    steps.push(step(
        "approve_always",
        inputs_from(params, &[("scope", "approval_scope")]),
    ));
    Ok(steps)
}

fn plan_approve_matching_rule(st: &Json, _params: &Json) -> Result<Vec<Step>> {
    let mut steps = ensure_approval_open(st);
    steps.push(bare("approve_matching_rule"));
    Ok(steps)
}

fn plan_reject(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("reject")])
}

fn plan_deny_with_instructions(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let instructions = param_text(params, "instructions");
    Ok(vec![
        bare("reject"),
        step("send", obj(vec![("draft", s(&instructions))])),
    ])
}

fn plan_rule_save(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "id");
    Ok(vec![
        bare(&format!("approval_rule:{id}")),
        step(
            "approval_rule_save",
            inputs_from(params, &[("label", "rule_label"), ("scope", "rule_scope")]),
        ),
    ])
}

fn plan_rule_revoke(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "id");
    Ok(vec![
        bare(&format!("approval_rule:{id}")),
        bare("approval_rule_revoke"),
    ])
}

fn plan_clear_session_rules(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("approval_session_clear")])
}

fn plan_clear_always_rules(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("approval_always_clear")])
}

fn plan_set_mode(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mode = param_text(params, "mode");
    Ok(vec![bare(&format!("permission_mode:{mode}"))])
}

fn plan_save_permissions(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mode = param_text(params, "mode");
    let mut inputs = obj(vec![("mode", s(&mode))]);
    let existing = get(st, "permissions");
    let count = array(st, "profiles").len();
    for i in 0..count {
        let row = get(existing, &i.to_string());
        for class in ["mode", "web", "file"] {
            let v = text(row, class);
            if !v.is_empty() && v != "inherit" {
                put(&mut inputs, &format!("{class}_{i}"), s(&v));
            }
        }
    }
    let idx_raw = param_text(params, "profile_index");
    if !idx_raw.is_empty() {
        let i = idx_raw
            .parse::<usize>()
            .map_err(|_| "Choose a saved connection".to_string())?;
        if i >= count {
            return Err("Connection no longer exists".into());
        }
        for (param_key, class) in [("connection_mode", "mode"), ("web", "web"), ("file", "file")] {
            let chosen = param_text(params, param_key);
            if !chosen.is_empty() {
                put(&mut inputs, &format!("{class}_{i}"), s(&chosen));
            }
        }
    }
    Ok(vec![step("permissions_save", inputs)])
}

static COMMANDS: &[Command] = &[
    Command {
        id: "approvals.approve",
        title: "Approve once",
        scope: Scope::Approve,
        params: &[],
        plan: plan_approve,
        covers: &["approve"],
    },
    Command {
        id: "approvals.approve_session",
        title: "Approve for this session",
        scope: Scope::Approve,
        params: &[Param {
            key: "scope",
            label: "Approval rule scope",
            kind: Kind::Choice(pending_scope_options),
            required: false,
        }],
        plan: plan_approve_session,
        covers: &["approve_session"],
    },
    Command {
        id: "approvals.approve_always",
        title: "Always approve",
        scope: Scope::Approve,
        params: &[Param {
            key: "scope",
            label: "Approval rule scope",
            kind: Kind::Choice(pending_scope_options),
            required: false,
        }],
        plan: plan_approve_always,
        covers: &["approve_always"],
    },
    Command {
        id: "approvals.approve_matching_rule",
        title: "Run if matching approval rule",
        scope: Scope::Approve,
        params: &[],
        plan: plan_approve_matching_rule,
        covers: &["approve_matching_rule"],
    },
    Command {
        id: "approvals.reject",
        title: "Reject proposed operation",
        scope: Scope::Approve,
        params: &[],
        plan: plan_reject,
        covers: &["reject"],
    },
    Command {
        id: "approvals.deny_with_instructions",
        title: "Deny and send instructions",
        scope: Scope::Operate,
        params: &[Param {
            key: "instructions",
            label: "Guidance for the agent",
            kind: Kind::Multiline,
            required: true,
        }],
        plan: plan_deny_with_instructions,
        covers: &["reject", "send"],
    },
    Command {
        id: "approvals.rule_save",
        title: "Edit approval rule",
        scope: Scope::Configure,
        params: &[
            Param {
                key: "id",
                label: "Approval rule",
                kind: Kind::Choice(rule_options),
                required: true,
            },
            Param {
                key: "label",
                label: "Rule label",
                kind: Kind::Text,
                required: true,
            },
            Param {
                key: "scope",
                label: "Approved scope",
                kind: Kind::Choice(all_scope_options),
                required: true,
            },
        ],
        plan: plan_rule_save,
        covers: &["approval_rule:*", "approval_rule_save"],
    },
    Command {
        id: "approvals.rule_revoke",
        title: "Revoke approval rule",
        scope: Scope::Configure,
        params: &[Param {
            key: "id",
            label: "Approval rule",
            kind: Kind::Choice(rule_options),
            required: true,
        }],
        plan: plan_rule_revoke,
        covers: &["approval_rule:*", "approval_rule_revoke"],
    },
    Command {
        id: "approvals.clear_session_rules",
        title: "Clear session approval rules",
        scope: Scope::Configure,
        params: &[],
        plan: plan_clear_session_rules,
        covers: &["approval_session_clear"],
    },
    Command {
        id: "approvals.clear_always_rules",
        title: "Clear saved approval rules",
        scope: Scope::Admin,
        params: &[],
        plan: plan_clear_always_rules,
        covers: &["approval_always_clear"],
    },
    Command {
        id: "approvals.set_permission_mode",
        title: "Set permission mode",
        scope: Scope::Configure,
        params: &[Param {
            key: "mode",
            label: "Harness permission mode",
            kind: Kind::Choice(permission_mode_options),
            required: true,
        }],
        plan: plan_set_mode,
        covers: &["permission_mode:*"],
    },
    Command {
        id: "approvals.save_permissions",
        title: "Save harness and connection permissions",
        scope: Scope::Configure,
        params: &[
            Param {
                key: "mode",
                label: "Harness permission mode",
                kind: Kind::Choice(permission_mode_options),
                required: true,
            },
            Param {
                key: "profile_index",
                label: "Connection to update (optional)",
                kind: Kind::Choice(profile_options),
                required: false,
            },
            Param {
                key: "connection_mode",
                label: "Connection mode override",
                kind: Kind::Choice(connection_mode_options),
                required: false,
            },
            Param {
                key: "web",
                label: "Connection web permission",
                kind: Kind::Choice(access_options),
                required: false,
            },
            Param {
                key: "file",
                label: "Connection file permission",
                kind: Kind::Choice(access_options),
                required: false,
            },
        ],
        plan: plan_save_permissions,
        covers: &["permissions_save"],
    },
];

static VIEWS: &[&str] = &["approval_rules", "permission_modes", "permissions"];

static INTERNAL: &[(&str, &str)] = &[(
    "continue_operation_feedback",
    "Host-internal continuation gated by the caller-driven approval thread-local",
)];

fn bound_json_strings(value: &Json) -> Json {
    match value {
        Str(t) => s(&bound_text(t).0),
        Arr(items) => Arr(items.iter().take(MAX_ITEMS).map(bound_json_strings).collect()),
        Obj(fields) => {
            let mut out = obj(vec![]);
            for (k, v) in fields.0.iter() {
                put(&mut out, k, bound_json_strings(v));
            }
            out
        }
        other => other.clone(),
    }
}

fn project_pending(st: &Json) -> Json {
    let raw = get(st, "pending");
    if *raw == Null {
        return Null;
    }
    let mut clean = redact(raw);
    if let Obj(fields) = &mut clean {
        for key in [
            "web_owner",
            "claim_author",
            "experiment_author",
            "experiment_definition",
            "reconstruction_source",
        ] {
            fields.remove(key);
        }
    }
    let tool = text(&clean, "tool");
    let args = bound_json_strings(get(&clean, "args"));
    let name = if tool == workspace_command::TOOL {
        "Workspace shell command".to_string()
    } else if skill_library::save_request(raw) {
        let skill = text(&args, "name");
        if skill.is_empty() {
            "Save reusable skill".to_string()
        } else {
            format!("Save skill: {skill}")
        }
    } else if !text(&args, "name").is_empty() {
        format!("{tool} · {}", text(&args, "name"))
    } else {
        tool.clone()
    };
    let command = text(&args, "command");
    let directory = if !text(&clean, "shell_directory").is_empty() {
        text(&clean, "shell_directory")
    } else {
        text(st, "approval_root")
    };
    let summary = if !command.is_empty() {
        clip_str(&command, 256)
    } else if !text(&args, "path").is_empty() {
        format!("{tool} {}", text(&args, "path"))
    } else if !text(&args, "url").is_empty() {
        format!("{tool} {}", text(&args, "url"))
    } else if !text(&args, "query").is_empty() {
        format!("{tool}: {}", clip_str(&text(&args, "query"), 180))
    } else {
        name.clone()
    };
    let review_required = harness_rules::review_required(st, raw);
    let reason = if boolean(&clean, "format_review") {
        "Recovered request from model commentary; requires one-time approval".to_string()
    } else if review_required {
        let (decision, rule) = harness_rules::decision(st, &tool, get(raw, "args"));
        let rule_id = text(&rule, "id");
        let rule_text = text(&rule, "text");
        if rule_id.is_empty() && rule_text.is_empty() {
            format!("Higher harness rule requires review ({decision})")
        } else {
            format!("Higher harness rule ({decision}): {rule_id} {rule_text}")
        }
    } else if boolean(st, "agent_pending") {
        "Model-proposed operation awaiting approval".to_string()
    } else {
        "Manual operation awaiting confirmation".to_string()
    };
    let diff_raw = if !text(&args, "diff").is_empty() {
        text(&args, "diff")
    } else if !text(&args, "patch").is_empty() {
        text(&args, "patch")
    } else if !text(&args, "content").is_empty() {
        let prev = text(&args, "expected");
        if !prev.is_empty() {
            format!("--- previous\n{}\n+++ replacement\n{}", &prev, text(&args, "content"))
        } else {
            text(&args, "content")
        }
    } else if !text(&args, "instructions").is_empty() {
        text(&args, "instructions")
    } else {
        String::new()
    };
    let (diff, diff_truncated) = bound_text(&diff_raw);
    let (preview, preview_truncated) = bound_text(&clean.string());
    let timeout_seconds = if tool == workspace_command::TOOL {
        if *get(&args, "timeout_seconds") == Null {
            workspace_command::DEFAULT_TIMEOUT as usize
        } else {
            number(&args, "timeout_seconds")
        }
    } else {
        0
    };
    let scopes: Vec<Json> = tool_scope_options(&tool)
        .into_iter()
        .map(|(value, label)| obj(vec![("value", s(&value)), ("label", s(&label))]))
        .collect();
    let can_save_rule = !boolean(&clean, "format_review")
        && !review_required
        && !text(st, "approval_root").is_empty();
    let mut out = obj(vec![
        ("tool", s(&tool)),
        ("name", s(&name)),
        ("summary", s(&summary)),
        ("reason", s(&reason)),
        ("command", s(&bound_text(&command).0)),
        ("directory", s(&directory)),
        ("path", s(&text(&args, "path"))),
        ("timeout_seconds", Num(timeout_seconds.to_string())),
        ("arguments", args),
        ("diff", s(&diff)),
        ("preview", s(&preview)),
        ("format_review", Bool(boolean(&clean, "format_review"))),
        ("agent_pending", Bool(boolean(st, "agent_pending"))),
        ("can_save_rule", Bool(can_save_rule)),
        ("rule_matches", Bool(approval_rules::matches(st))),
        ("available_scopes", Arr(scopes)),
    ]);
    if preview_truncated {
        put(&mut out, "preview_truncated", Bool(true));
    }
    if diff_truncated {
        put(&mut out, "diff_truncated", Bool(true));
    }
    out
}

fn project(st: &Json) -> Json {
    let raw_pending = get(st, "pending");
    let needs_approval = text(st, "dialog") == "approval" && *raw_pending != Null;
    let all_rules = collect_rules(st);
    let rules_bounded: Vec<Json> = all_rules.iter().take(MAX_ITEMS).cloned().collect();
    let perm_map = get(st, "permissions");
    let profiles = array(st, "profiles");
    let conn_perms: Vec<Json> = profiles
        .iter()
        .enumerate()
        .take(MAX_ITEMS)
        .map(|(i, p)| {
            let row = get(perm_map, &i.to_string());
            let or_inherit = |k: &str| {
                let v = text(row, k);
                if v.is_empty() { "inherit".to_string() } else { v }
            };
            obj(vec![
                ("index", Num(i.to_string())),
                ("name", s(&interaction::connection_label(p))),
                ("model", s(&text(p, "model"))),
                ("mode", s(&or_inherit("mode"))),
                ("web", s(&or_inherit("web"))),
                ("file", s(&or_inherit("file"))),
            ])
        })
        .collect();
    obj(vec![
        ("needs_approval", Bool(needs_approval)),
        ("pending", project_pending(st)),
        ("permission_mode", s(&permissions::mode(st))),
        ("permission_label", s(permissions::label(st))),
        ("effective_permission_label", s(permissions::chat_label(st))),
        ("approval_rules", Arr(rules_bounded)),
        ("approval_rules_total", Num(all_rules.len().to_string())),
        ("permissions", Arr(conn_perms)),
        ("permissions_map", redact(perm_map)),
        ("busy", Bool(boolean(st, "busy"))),
        ("notice", s(&text(st, "notice"))),
        ("notice_error", Bool(boolean(st, "notice_error"))),
    ])
}

fn screen(sc: &Screen) -> Json {
    let p = page(sc.view);
    let rec = record(sc.view);
    match p.as_str() {
        "rules" => {
            let rules = array(sc.data, "approval_rules");
            let mut rows = Vec::new();
            for r in &rules {
                let id = text(r, "id");
                let life = if text(r, "lifetime") == "session" { "Session" } else { "Always" };
                rows.push(view(
                    &format!("{life} · {}", text(r, "label")),
                    "approvals",
                    "rule",
                    &id,
                ));
            }
            rows.push(call("Clear session rules", "approvals.clear_session_rules", &[]));
            rows.push(call("Clear saved rules", "approvals.clear_always_rules", &[]));
            pills("Approval rules", rows)
        }
        "rule" => {
            let r = array(sc.data, "approval_rules")
                .into_iter()
                .find(|x| text(x, "id") == rec)
                .unwrap_or(Null);
            let id = text(&r, "id");
            let details = vec![
                ("Label", text(&r, "label")),
                (
                    "Lifetime",
                    if text(&r, "lifetime") == "session" {
                        "This host session".into()
                    } else {
                        "Always (saved)".into()
                    },
                ),
                ("Scope", text(&r, "scope_description")),
            ];
            let mut actions = Vec::new();
            if !id.is_empty() {
                actions.push(view("Edit rule", "approvals", "rule_edit", &id));
                actions.push(call("Revoke rule", "approvals.rule_revoke", &[("id", &id)]));
            }
            card("Approval rule", &details, actions)
        }
        "rule_edit" => {
            let r = array(sc.data, "approval_rules")
                .into_iter()
                .find(|x| text(x, "id") == rec)
                .unwrap_or(Null);
            let values = obj(vec![
                ("id", s(&rec)),
                ("label", s(&text(&r, "label"))),
                ("scope", s(&text(&r, "scope_kind"))),
            ]);
            form(sc.catalog, "approvals.rule_save", &values, Some("Edit approval rule"))
        }
        "permissions" => {
            let current_mode = text(sc.data, "permission_mode");
            let mut rows = vec![
                call(
                    &format!("{}Ask (review every operation)", if current_mode == "review" { "● " } else { "" }),
                    "approvals.set_permission_mode",
                    &[("mode", "review")],
                ),
                call(
                    &format!("{}Limited (read-only runs free)", if current_mode == "limited" { "● " } else { "" }),
                    "approvals.set_permission_mode",
                    &[("mode", "limited")],
                ),
                call(
                    &format!("{}YOLO (no review dialogs)", if current_mode == "yolo" { "● " } else { "" }),
                    "approvals.set_permission_mode",
                    &[("mode", "yolo")],
                ),
            ];
            for conn in array(sc.data, "permissions") {
                let idx = number(&conn, "index").to_string();
                let label = format!(
                    "{} · mode:{} web:{} file:{}",
                    text(&conn, "name"),
                    text(&conn, "mode"),
                    text(&conn, "web"),
                    text(&conn, "file")
                );
                rows.push(view(&label, "approvals", "connection_permissions", &idx));
            }
            pills("Permission modes & limits", rows)
        }
        "connection_permissions" => {
            let conn = array(sc.data, "permissions")
                .into_iter()
                .find(|c| number(c, "index").to_string() == rec)
                .unwrap_or(Null);
            let values = obj(vec![
                ("mode", s(&text(sc.data, "permission_mode"))),
                ("profile_index", s(&rec)),
                ("connection_mode", s(&text(&conn, "mode"))),
                ("web", s(&text(&conn, "web"))),
                ("file", s(&text(&conn, "file"))),
            ]);
            form(
                sc.catalog,
                "approvals.save_permissions",
                &values,
                Some(&format!("Permissions · {}", text(&conn, "name"))),
            )
        }
        _ => {
            let pending = get(sc.data, "pending");
            let needs = boolean(sc.data, "needs_approval");
            if needs && *pending != Null {
                let mut details = vec![
                    ("Operation", text(pending, "name")),
                    ("Tool", text(pending, "tool")),
                    ("Summary", text(pending, "summary")),
                    ("Reason", text(pending, "reason")),
                ];
                let cmd = text(pending, "command");
                if !cmd.is_empty() {
                    details.push(("Command", cmd));
                }
                let dir = text(pending, "directory");
                if !dir.is_empty() {
                    details.push(("Directory", dir));
                }
                let diff = text(pending, "diff");
                if !diff.is_empty() {
                    details.push(("Preview / Diff", diff.clone()));
                } else {
                    details.push(("Arguments", get(pending, "arguments").string()));
                }
                let mut actions = vec![call("Approve once", "approvals.approve", &[])];
                if boolean(pending, "can_save_rule") {
                    actions.push(form_button("Approve for session", "approvals.approve_session", &[]));
                    actions.push(form_button("Always approve", "approvals.approve_always", &[]));
                }
                if boolean(pending, "rule_matches") {
                    actions.push(call("Approve via matching rule", "approvals.approve_matching_rule", &[]));
                }
                actions.push(call("Reject", "approvals.reject", &[]));
                actions.push(form_button(
                    "Deny with instructions",
                    "approvals.deny_with_instructions",
                    &[],
                ));
                actions.push(view("Approval rules", "approvals", "rules", ""));
                actions.push(view("Permission modes", "approvals", "permissions", ""));
                card("Approval required", &details, actions)
            } else {
                let notice = text(sc.data, "notice");
                let mut details = vec![
                    ("Pending approval", "None".into()),
                    ("Harness mode", text(sc.data, "permission_label")),
                    ("Effective mode", text(sc.data, "effective_permission_label")),
                    ("Rules", number(sc.data, "approval_rules_total").to_string()),
                ];
                if !notice.is_empty() {
                    details.push(("Status", notice));
                }
                let actions = vec![
                    view("Permission modes & limits", "approvals", "permissions", ""),
                    view("Approval rules", "approvals", "rules", ""),
                ];
                card("Approvals", &details, actions)
            }
        }
    }
}

pub(super) static AREA: Area = Area {
    id: "approvals",
    title: "Approvals",
    commands: COMMANDS,
    views: VIEWS,
    internal: INTERNAL,
    project,
    screen,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn invoke_in_root(st: &mut Json, root: &str, id: &str, params: &Json) -> Result<(Json, Vec<Json>)> {
        let mut effects = Vec::new();
        let out = invoke(st, Scope::Admin, id, params, &mut |state, action, inputs| {
            let out = super::super::super::event(&obj(vec![
                ("state", state.clone()),
                ("action", s(action)),
                ("inputs", inputs),
                ("root", s(root)),
                ("defer_policy_commit", Bool(true)),
            ]))?;
            *state = get(&out, "state").clone();
            effects.push(get(&out, "effect").clone());
            Ok(out)
        })?;
        Ok((out, effects))
    }

    fn seeded_state() -> (Json, String) {
        let mut st = super::super::coverage_tests::fresh_state();
        let root = std::env::temp_dir().to_string_lossy().into_owned();
        approval_rules::namespace(&mut st, &root);
        put(
            &mut st,
            "profiles",
            Arr(vec![obj(vec![
                ("name", s("Local")),
                ("endpoint", s("https://example.invalid/v1/chat/completions")),
                ("model", s("m1")),
                ("protocol", s("chat")),
                ("key", s("SECRET-approval-profile-key")),
            ])]),
        );
        put(&mut st, "selected", Num("0".into()));
        (st, root)
    }

    fn seed_pending_list(st: &mut Json) {
        put(
            st,
            "pending",
            obj(vec![("tool", s("list")), ("args", obj(vec![("path", s(""))]))]),
        );
        put(st, "agent_pending", Bool(false));
        put(st, "dialog", s("approval"));
    }

    #[test]
    fn approve_reject_and_deny_with_instructions_work() {
        let (mut st, root) = seeded_state();
        seed_pending_list(&mut st);

        let (_, effects) = invoke_in_root(&mut st, &root, "approvals.approve", &obj(vec![])).unwrap();
        assert_eq!(text(&effects[0], "kind"), "tool");
        assert_eq!(text(&effects[0], "tool"), "list");

        let (mut rej_st, root) = seeded_state();
        seed_pending_list(&mut rej_st);
        invoke_in_root(&mut rej_st, &root, "approvals.reject", &obj(vec![])).unwrap();
        assert_eq!(get(&rej_st, "pending"), &Null);
        assert_eq!(get(&rej_st, "dialog"), &Null);

        let (mut deny_st, root) = seeded_state();
        seed_pending_list(&mut deny_st);
        let (_, effects) = invoke_in_root(
            &mut deny_st,
            &root,
            "approvals.deny_with_instructions",
            &obj(vec![("instructions", s("Do not list root; read README.md instead"))]),
        )
        .unwrap();
        assert_eq!(effects.len(), 2);
        assert_eq!(text(&effects[1], "kind"), "network");
    }

    #[test]
    fn approve_session_always_matching_and_rule_management_work() {
        let (mut st, root) = seeded_state();
        invoke_in_root(&mut st, &root, "approvals.clear_session_rules", &obj(vec![])).unwrap();

        seed_pending_list(&mut st);
        let (_, effects) = invoke_in_root(
            &mut st,
            &root,
            "approvals.approve_always",
            &obj(vec![("scope", s("path"))]),
        )
        .unwrap();
        assert_eq!(text(&effects[0], "kind"), "tool");
        assert_eq!(array(&st, "approval_rules").len(), 1);
        let rule_id = text(&array(&st, "approval_rules")[0], "id");

        // Matching rule approval runs automatically when pending matches saved rule.
        put(&mut st, "busy", Bool(false));
        seed_pending_list(&mut st);
        let (_, effects) =
            invoke_in_root(&mut st, &root, "approvals.approve_matching_rule", &obj(vec![])).unwrap();
        assert_eq!(text(&effects[0], "kind"), "tool");

        // Edit and then revoke the saved rule.
        put(&mut st, "busy", Bool(false));
        put(&mut st, "pending", Null);
        invoke_in_root(
            &mut st,
            &root,
            "approvals.rule_save",
            &obj(vec![
                ("id", s(&rule_id)),
                ("label", s("Allow root list")),
                ("scope", s("exact")),
            ]),
        )
        .unwrap();
        assert_eq!(text(&array(&st, "approval_rules")[0], "label"), "Allow root list");

        invoke_in_root(
            &mut st,
            &root,
            "approvals.rule_revoke",
            &obj(vec![("id", s(&rule_id))]),
        )
        .unwrap();
        assert!(array(&st, "approval_rules").is_empty());

        // Session rule creation and clearing.
        seed_pending_list(&mut st);
        let (_, effects) = invoke_in_root(
            &mut st,
            &root,
            "approvals.approve_session",
            &obj(vec![("scope", s("exact"))]),
        )
        .unwrap();
        assert_eq!(text(&effects[0], "kind"), "tool");
        put(&mut st, "busy", Bool(false));
        put(&mut st, "pending", Null);
        invoke_in_root(&mut st, &root, "approvals.clear_session_rules", &obj(vec![])).unwrap();

        // Always rules clear.
        seed_pending_list(&mut st);
        invoke_in_root(&mut st, &root, "approvals.approve_always", &obj(vec![])).unwrap();
        put(&mut st, "busy", Bool(false));
        put(&mut st, "pending", Null);
        assert_eq!(array(&st, "approval_rules").len(), 1);
        invoke_in_root(&mut st, &root, "approvals.clear_always_rules", &obj(vec![])).unwrap();
        assert!(array(&st, "approval_rules").is_empty());
    }

    #[test]
    fn permission_mode_and_per_connection_permissions_work() {
        let (mut st, _) = seeded_state();

        invoke_locally(
            &mut st,
            "approvals.set_permission_mode",
            &obj(vec![("mode", s("limited"))]),
        )
        .unwrap();
        assert_eq!(text(&st, "permission_mode"), "limited");

        invoke_locally(
            &mut st,
            "approvals.save_permissions",
            &obj(vec![
                ("mode", s("review")),
                ("profile_index", s("0")),
                ("connection_mode", s("limited")),
                ("web", s("ask")),
                ("file", s("off")),
            ]),
        )
        .unwrap();
        assert_eq!(text(&st, "permission_mode"), "review");
        let conn = get(get(&st, "permissions"), "0");
        assert_eq!(text(conn, "mode"), "limited");
        assert_eq!(text(conn, "web"), "ask");
        assert_eq!(text(conn, "file"), "off");
    }

    #[test]
    fn scope_enforcement_and_pending_secret_redaction_hold() {
        let (mut st, _) = seeded_state();
        put(
            &mut st,
            "pending",
            obj(vec![
                ("tool", s(workspace_command::TOOL)),
                ("shell_directory", s("/tmp")),
                (
                    "args",
                    obj(vec![
                        ("command", s("echo hello")),
                        ("api_key", s("SECRET-pending-arg-42")),
                        ("token", s("SECRET-pending-tok-99")),
                    ]),
                ),
            ]),
        );
        put(&mut st, "dialog", s("approval"));

        let err = invoke(
            &mut st,
            Scope::Approve,
            "approvals.set_permission_mode",
            &obj(vec![("mode", s("yolo"))]),
            &mut |_, _, _| Ok(Null),
        )
        .unwrap_err();
        assert!(err.contains("configure"));

        let snap = project(&st);
        let serialized = snap.string();
        assert!(boolean(&snap, "needs_approval"));
        assert_eq!(text(get(&snap, "pending"), "command"), "echo hello");
        assert!(!serialized.contains("SECRET-pending-arg-42"));
        assert!(!serialized.contains("SECRET-pending-tok-99"));
        assert!(!serialized.contains("SECRET-approval-profile-key"));
    }
}
