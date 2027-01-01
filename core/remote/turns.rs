//! Remote control area: turn execution, streaming status, composer slash commands, and attachments.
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

fn draft_attachment_options(st: &Json) -> Vec<(String, String)> {
    array(&chat(st), "draft_attachments")
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let name = crate::attachments::metadata(item)
                .ok()
                .map(|m| text(&m, "name"))
                .unwrap_or_default();
            let label = if name.is_empty() {
                format!("Attachment #{}", i + 1)
            } else {
                format!("{} (#{})", name, i + 1)
            };
            (i.to_string(), label)
        })
        .collect()
}

fn plan_send(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let message = param_text(params, "draft");
    let attachment = param_text(params, "file");
    if !attachment.is_empty() {
        let mut steps = Vec::new();
        if !message.is_empty() {
            steps.push(step("compose", obj(vec![("draft", s(&message))])));
        }
        steps.push(step("phone_file", obj(vec![("path", s(&attachment))])));
        steps.push(bare("send"));
        return Ok(steps);
    }
    if !message.trim().is_empty() {
        return Ok(vec![step("send", obj(vec![("draft", s(&message))]))]);
    }
    if text(st, "draft").trim().is_empty() && array(&chat(st), "draft_attachments").is_empty() {
        return Err("Enter a message or attach a file".into());
    }
    Ok(vec![bare("send")])
}

fn plan_goal(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let objective = param_text(params, "objective");
    let draft = if objective.trim().is_empty() {
        "/goal".to_string()
    } else {
        format!("/goal {}", objective.trim())
    };
    Ok(vec![step("send", obj(vec![("draft", s(&draft))]))])
}

fn plan_loop(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let has_minutes = *get(params, "minutes") != Null;
    let minutes = number(params, "minutes");
    let instructions = param_text(params, "instructions");
    let trimmed = instructions.trim();
    let loop_feature = super::super::harness_rules::project_feature(st, "loop");
    let existing_mins = match get(&loop_feature, "minutes") {
        Str(t) | Num(t) => t.clone(),
        _ => String::new(),
    }
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=10080).contains(n))
        .unwrap_or(3);
    let draft = match (has_minutes && minutes > 0, !trimmed.is_empty()) {
        (true, true) => format!("/loop {minutes} {trimmed}"),
        (true, false) => format!("/loop {minutes}"),
        (false, true) if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) => {
            format!("/loop {existing_mins} {trimmed}")
        }
        (false, true) => format!("/loop {trimmed}"),
        (false, false) => "/loop".to_string(),
    };
    Ok(vec![step("send", obj(vec![("draft", s(&draft))]))])
}

fn plan_draft(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let draft = param_text(params, "draft");
    Ok(vec![
        step("compose", obj(vec![("draft", s(&draft))])),
        bare("compose_done"),
    ])
}

fn plan_cancel(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("cancel")])
}

fn plan_remove_attachment(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let raw = param_text(params, "index");
    let idx = raw
        .parse::<usize>()
        .map_err(|_| "Choose a valid draft attachment".to_string())?;
    if idx >= array(&chat(st), "draft_attachments").len() {
        return Err("Attachment no longer exists".into());
    }
    Ok(vec![step(
        "attachment_remove",
        obj(vec![("index", Num(idx.to_string()))]),
    )])
}

fn plan_hosted_continue(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("hosted_continue")])
}

static COMMANDS: &[Command] = &[
    Command {
        id: "turns.send",
        title: "Send message",
        scope: Scope::Operate,
        params: &[
            Param {
                key: "draft",
                label: "Message (supports /goal and /loop)",
                kind: Kind::Multiline,
                required: false,
            },
            Param {
                key: "file",
                label: "Attachment file",
                kind: Kind::File,
                required: false,
            },
        ],
        plan: plan_send,
        covers: &["send", "compose"],
    },
    Command {
        id: "turns.goal",
        title: "Set or enable project goal (/goal)",
        scope: Scope::Operate,
        params: &[Param {
            key: "objective",
            label: "Goal objective (leave blank to enable saved goal)",
            kind: Kind::Multiline,
            required: false,
        }],
        plan: plan_goal,
        covers: &["send"],
    },
    Command {
        id: "turns.loop",
        title: "Configure or enable project loop (/loop)",
        scope: Scope::Operate,
        params: &[
            Param {
                key: "minutes",
                label: "Interval in minutes (1–10080)",
                kind: Kind::Number(1, 10080),
                required: false,
            },
            Param {
                key: "instructions",
                label: "Loop instructions",
                kind: Kind::Multiline,
                required: false,
            },
        ],
        plan: plan_loop,
        covers: &["send"],
    },
    Command {
        id: "turns.draft",
        title: "Save composer draft",
        scope: Scope::Operate,
        params: &[Param {
            key: "draft",
            label: "Draft text",
            kind: Kind::Multiline,
            required: false,
        }],
        plan: plan_draft,
        covers: &["compose", "compose_done"],
    },
    Command {
        id: "turns.cancel",
        title: "Cancel active turn",
        scope: Scope::Operate,
        params: &[],
        plan: plan_cancel,
        covers: &["cancel"],
    },
    Command {
        id: "turns.remove_attachment",
        title: "Remove draft attachment",
        scope: Scope::Operate,
        params: &[Param {
            key: "index",
            label: "Draft attachment",
            kind: Kind::Choice(draft_attachment_options),
            required: true,
        }],
        plan: plan_remove_attachment,
        covers: &["attachment_remove"],
    },
    Command {
        id: "turns.hosted_continue",
        title: "Continue hosted search",
        scope: Scope::Operate,
        params: &[],
        plan: plan_hosted_continue,
        covers: &["hosted_continue"],
    },
];

static VIEWS: &[&str] = &["status", "hosted_details", "task"];

static INTERNAL: &[(&str, &str)] = &[
    (
        "model_progress",
        "Streaming token updates produced by the host model client",
    ),
    (
        "network_result",
        "Completed HTTP response callback produced by the host network executor",
    ),
    (
        "tool_result",
        "Completed tool output callback produced by the host local tool executor",
    ),
    (
        "parallel_result",
        "Completed parallel sub-agent batch callback produced by the host executor",
    ),
    (
        "rate_tick",
        "Periodic local throughput tick produced by the host runtime",
    ),
    (
        "failure",
        "Transport or execution error callback produced by the host effect executor",
    ),
];

fn project_task_run(st: &Json) -> Json {
    let run = get(st, "task_run");
    if *run == Null {
        return Null;
    }
    let (task, truncated) = bound_text(&text(run, "task"));
    let mut out = obj(vec![
        ("mode", s(&text(run, "mode"))),
        ("phase", s(&text(run, "phase"))),
        ("task", s(&task)),
        ("agent_name", s(&text(get(run, "agent"), "name"))),
        ("chat", s(&text(run, "chat"))),
        ("connection", get(run, "connection").clone()),
    ]);
    if truncated {
        put(&mut out, "truncated", Bool(true));
    }
    out
}

fn project(st: &Json) -> Json {
    let current = chat(st);
    let (stream_text, stream_truncated) = bound_text(&text(st, "stream_text"));
    let (draft, draft_truncated) = bound_text(&text(st, "draft"));
    let (context_reminder, _) = bound_text(&text(st, "context_reminder"));
    let stack_raw = array(st, "delegation_stack");
    let stack: Vec<Json> = stack_raw
        .iter()
        .take(MAX_ITEMS)
        .map(|frame| {
            let run = get(frame, "run");
            let (task, _) = bound_text(&text(run, "task"));
            obj(vec![
                ("agent", s(&text(get(run, "agent"), "name"))),
                ("mode", s(&text(run, "mode"))),
                ("phase", s(&text(run, "phase"))),
                ("task", s(&clip_str(&task, 2048))),
            ])
        })
        .collect();
    let draft_attachments: Vec<Json> = array(&current, "draft_attachments")
        .iter()
        .enumerate()
        .filter_map(|(i, v)| {
            crate::attachments::metadata(v).ok().map(|m| {
                let mut row = redact(&m);
                put(&mut row, "index", Num(i.to_string()));
                row
            })
        })
        .collect();
    let hosted_raw = array(&current, "hosted_responses");
    let hosted_responses: Vec<Json> = hosted_raw
        .iter()
        .rev()
        .take(64)
        .map(|r| {
            let (body, truncated) = bound_text(&redact(r).string());
            let mut row = obj(vec![("summary", s(&body))]);
            if truncated {
                put(&mut row, "truncated", Bool(true));
            }
            row
        })
        .collect();
    let goal_raw = harness_rules::project_feature(st, "goal");
    let loop_raw = harness_rules::project_feature(st, "loop");
    let goal = obj(vec![
        ("enabled", Bool(boolean(&goal_raw, "enabled"))),
        ("locked", Bool(boolean(&goal_raw, "locked"))),
        ("objective", s(&bound_text(&text(&goal_raw, "objective")).0)),
    ]);
    let loop_routine = obj(vec![
        ("enabled", Bool(boolean(&loop_raw, "enabled"))),
        ("locked", Bool(boolean(&loop_raw, "locked"))),
        ("minutes", get(&loop_raw, "minutes").clone()),
        ("instructions", s(&bound_text(&text(&loop_raw, "instructions")).0)),
    ]);
    let active_tool_args = if *get(st, "active_tool_args") == Null {
        Null
    } else {
        s(&bound_text(&redact(get(st, "active_tool_args")).string()).0)
    };
    let mut out = obj(vec![
        ("busy", Bool(boolean(st, "busy"))),
        ("stream_text", s(&stream_text)),
        ("steps", Num(number(st, "steps").to_string())),
        ("active_tool", s(&text(st, "active_tool"))),
        ("active_tool_args", active_tool_args),
        ("delegation_stack", Arr(stack)),
        ("delegation_stack_total", Num(stack_raw.len().to_string())),
        ("delegation_summary", s(&delegation::status(st))),
        ("delegate_status", redact(get(st, "delegate_status"))),
        ("task_run", project_task_run(st)),
        ("notice", s(&text(st, "notice"))),
        ("notice_error", Bool(boolean(st, "notice_error"))),
        ("draft", s(&draft)),
        ("draft_attachments", Arr(draft_attachments)),
        ("hosted_paused", Bool(boolean(get(st, "hosted_request"), "paused"))),
        ("hosted_responses", Arr(hosted_responses)),
        ("hosted_responses_total", Num(hosted_raw.len().to_string())),
        ("goal", goal),
        ("loop_routine", loop_routine),
        ("context_reminder", s(&context_reminder)),
        ("request_model", s(&text(st, "request_model"))),
        ("local_rate", redact(&throughput::ui(st))),
    ]);
    if stream_truncated {
        put(&mut out, "stream_text_truncated", Bool(true));
    }
    if draft_truncated {
        put(&mut out, "draft_truncated", Bool(true));
    }
    out
}

fn screen(sc: &Screen) -> Json {
    let p = page(sc.view);
    match p.as_str() {
        "hosted" => {
            let responses = array(sc.data, "hosted_responses");
            let summary = if responses.is_empty() {
                "No hosted search responses recorded for this conversation.".to_string()
            } else {
                responses
                    .iter()
                    .enumerate()
                    .map(|(i, r)| format!("#{}: {}", i + 1, clip_str(&text(r, "summary"), 1200)))
                    .collect::<Vec<_>>()
                    .join("\n\n")
            };
            let mut actions = Vec::new();
            if boolean(sc.data, "hosted_paused") {
                actions.push(call("Continue hosted search", "turns.hosted_continue", &[]));
            }
            card(
                "Hosted search details",
                &[
                    (
                        "Paused",
                        if boolean(sc.data, "hosted_paused") { "Yes".into() } else { "No".into() },
                    ),
                    ("Responses", summary),
                ],
                actions,
            )
        }
        "attachments" => {
            let mut rows = Vec::new();
            for item in array(sc.data, "draft_attachments") {
                let idx = number(&item, "index").to_string();
                let name = text(&item, "name");
                let label = format!(
                    "Remove · {}",
                    if name.is_empty() { format!("Attachment #{idx}") } else { name }
                );
                rows.push(call(&label, "turns.remove_attachment", &[("index", &idx)]));
            }
            pills("Draft attachments", rows)
        }
        "task" => {
            let run = get(sc.data, "task_run");
            let details = vec![
                ("Delegation", text(sc.data, "delegation_summary")),
                (
                    "Active task",
                    if *run == Null {
                        "None".into()
                    } else {
                        format!(
                            "{} / {} · {}",
                            text(run, "mode"),
                            text(run, "phase"),
                            clip_str(&text(run, "task"), 400)
                        )
                    },
                ),
                ("Context reminder", text(sc.data, "context_reminder")),
                (
                    "Project goal",
                    if boolean(get(sc.data, "goal"), "enabled") {
                        format!("On · {}", text(get(sc.data, "goal"), "objective"))
                    } else {
                        "Off".into()
                    },
                ),
                (
                    "Project loop",
                    if boolean(get(sc.data, "loop_routine"), "enabled") {
                        format!(
                            "Every {} min · {}",
                            number(get(sc.data, "loop_routine"), "minutes"),
                            text(get(sc.data, "loop_routine"), "instructions")
                        )
                    } else {
                        "Off".into()
                    },
                ),
            ];
            let mut actions = vec![
                form_button("Set project goal (/goal)", "turns.goal", &[]),
                form_button("Set project loop (/loop)", "turns.loop", &[]),
            ];
            if boolean(sc.data, "busy") || *run != Null {
                actions.push(call("Cancel active turn", "turns.cancel", &[]));
            }
            card("Task & routines", &details, actions)
        }
        _ => {
            let busy = boolean(sc.data, "busy");
            let steps = number(sc.data, "steps");
            let active_tool = text(sc.data, "active_tool");
            let notice = text(sc.data, "notice");
            let stream = text(sc.data, "stream_text");
            let mut details = vec![
                (
                    "State",
                    if busy {
                        format!("Working · step {steps}")
                    } else {
                        format!("Idle · {steps} steps")
                    },
                ),
                (
                    "Active tool",
                    if active_tool.is_empty() { "None".into() } else { active_tool },
                ),
                ("Status", if notice.is_empty() { "Ready".into() } else { notice }),
            ];
            if !stream.is_empty() {
                details.push(("Live reply", clip_str(&stream, 2048)));
            }
            let last_child = get(sc.data, "delegate_status");
            if *last_child != Null && !text(last_child, "status").is_empty() {
                details.push((
                    "Last child task",
                    format!("{} — {}", text(last_child, "status"), text(last_child, "detail")),
                ));
            }
            let mut actions = vec![
                form_button("Send message", "turns.send", &[]),
                form_button("Save draft", "turns.draft", &[("draft", &text(sc.data, "draft"))]),
                form_button("Project goal (/goal)", "turns.goal", &[]),
                form_button("Project loop (/loop)", "turns.loop", &[]),
                view("Task & routines", "turns", "task", ""),
            ];
            if busy || *get(sc.data, "task_run") != Null {
                actions.insert(0, call("Cancel turn", "turns.cancel", &[]));
            }
            if boolean(sc.data, "hosted_paused") {
                actions.push(call("Continue hosted search", "turns.hosted_continue", &[]));
            }
            if number(sc.data, "hosted_responses_total") > 0 || boolean(sc.data, "hosted_paused") {
                actions.push(view("Hosted search details", "turns", "hosted", ""));
            }
            let attach_count = array(sc.data, "draft_attachments").len();
            if attach_count > 0 {
                actions.push(view(
                    &format!("Draft attachments ({attach_count})"),
                    "turns",
                    "attachments",
                    "",
                ));
            }
            card("Turns", &details, actions)
        }
    }
}

pub(super) static AREA: Area = Area {
    id: "turns",
    title: "Turns",
    commands: COMMANDS,
    views: VIEWS,
    internal: INTERNAL,
    project,
    screen,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded_state() -> Json {
        let mut st = super::super::coverage_tests::fresh_state();
        put(
            &mut st,
            "profiles",
            Arr(vec![obj(vec![
                ("name", s("Primary")),
                ("endpoint", s("https://example.invalid/v1/chat/completions")),
                ("model", s("model-1")),
                ("protocol", s("chat")),
                ("key", s("SECRET-turn-key-123")),
            ])]),
        );
        put(&mut st, "selected", Num("0".into()));
        put(&mut st, "approval_root", s("/tmp/project-root"));
        st
    }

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

    #[test]
    fn send_draft_and_cancel_work() {
        let mut st = seeded_state();

        invoke_locally(&mut st, "turns.draft", &obj(vec![("draft", s("saved draft"))])).unwrap();
        assert_eq!(text(&st, "draft"), "saved draft");
        assert_eq!(get(&st, "dialog"), &Null);

        let (_, effects) = invoke_locally(
            &mut st,
            "turns.send",
            &obj(vec![("draft", s("Hello from remote"))]),
        )
        .unwrap();
        assert_eq!(text(&effects[0], "kind"), "network");
        assert!(boolean(&st, "busy"));

        let (_, cancel_effects) = invoke_locally(&mut st, "turns.cancel", &obj(vec![])).unwrap();
        assert_eq!(text(&cancel_effects[0], "kind"), "cancel");
        assert!(!boolean(&st, "busy"));
    }

    #[test]
    fn send_with_attachment_emits_phone_file_and_send() {
        let mut st = seeded_state();
        let (_, effects) = invoke_locally(
            &mut st,
            "turns.send",
            &obj(vec![
                ("draft", s("Describe this file")),
                ("file", s("/tmp/staged-photo.png")),
            ]),
        )
        .unwrap();
        assert_eq!(effects.len(), 3);
        assert_eq!(text(&effects[1], "kind"), "document");
        assert_eq!(text(&effects[2], "kind"), "network");
    }

    #[test]
    fn goal_and_loop_composer_commands_store_project_features() {
        let mut st = seeded_state();
        let root = std::env::temp_dir().to_string_lossy().into_owned();

        invoke_in_root(
            &mut st,
            &root,
            "turns.goal",
            &obj(vec![("objective", s("Ship zero-stub remote control"))]),
        )
        .unwrap();
        let goal = harness_rules::project_feature(&st, "goal");
        assert!(boolean(&goal, "enabled"));
        assert_eq!(text(&goal, "objective"), "Ship zero-stub remote control");

        invoke_in_root(
            &mut st,
            &root,
            "turns.loop",
            &obj(vec![
                ("minutes", Num("15".into())),
                ("instructions", s("Check test status")),
            ]),
        )
        .unwrap();
        let lp = harness_rules::project_feature(&st, "loop");
        assert!(boolean(&lp, "enabled"));
        assert_eq!(number(&lp, "minutes"), 15);
        assert_eq!(text(&lp, "instructions"), "Check test status");
    }

    #[test]
    fn remove_attachment_and_hosted_continue_work() {
        let mut st = seeded_state();
        let mut c = chat(&st);
        put(
            &mut c,
            "draft_attachments",
            Arr(vec![obj(vec![
                ("name", s("shot.png")),
                ("mime", s("image/png")),
                ("bytes", Num("4".into())),
                ("data", s("AAAA")),
            ])]),
        );
        replace_chat(&mut st, c);

        invoke_locally(&mut st, "turns.remove_attachment", &obj(vec![("index", s("0"))])).unwrap();
        assert!(array(&chat(&st), "draft_attachments").is_empty());

        // Hosted continue without paused request reports a core error notice.
        let (res, _) = invoke_locally(&mut st, "turns.hosted_continue", &obj(vec![])).unwrap();
        assert!(boolean(&res, "error"));
        assert!(text(&res, "notice").contains("hosted continuation"));
    }

    #[test]
    fn scope_enforcement_and_secret_redaction_hold() {
        let mut st = seeded_state();
        put(
            &mut st,
            "active_tool_args",
            obj(vec![("path", s("a.txt")), ("api_key", s("SECRET-tool-arg"))]),
        );
        let err = invoke(
            &mut st,
            Scope::Read,
            "turns.cancel",
            &obj(vec![]),
            &mut |_, _, _| Ok(Null),
        )
        .unwrap_err();
        assert!(err.contains("operate"));

        let snap = project(&st);
        let text_snap = snap.string();
        assert!(!text_snap.contains("SECRET-turn-key-123"));
        assert!(!text_snap.contains("SECRET-tool-arg"));
        assert!(get(&snap, "busy") != &Null);
        assert!(get(&snap, "steps") != &Null);
        assert!(get(&snap, "delegation_stack") != &Null);
    }
}
