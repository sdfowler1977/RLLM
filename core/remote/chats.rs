//! Remote control area: conversations, history, trash, branching, import/export, and question journals.
use super::*;

const MAX_TEXT: usize = 64 * 1024;
// Conversation backup imports have no artificial 5 MiB cap.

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

fn chat_options(st: &Json) -> Vec<(String, String)> {
    array(st, "chats")
        .into_iter()

        .map(|c| {
            let id = text(&c, "id");
            let title = text(&c, "title");
            let count = array(&c, "messages").len();
            let label = if title.is_empty() {
                format!("{id} ({count})")
            } else {
                format!("{title} ({count})")
            };
            (id, label)
        })
        .collect()
}

fn trash_options(st: &Json) -> Vec<(String, String)> {
    array(st, "trash")
        .into_iter()
        .rev()

        .map(|c| {
            let id = text(&c, "id");
            let title = text(&c, "title");
            let count = array(&c, "messages").len();
            let label = if title.is_empty() {
                format!("{id} ({count})")
            } else {
                format!("{title} ({count})")
            };
            (id, label)
        })
        .collect()
}

fn inquiry_options(st: &Json) -> Vec<(String, String)> {
    array(get(st, "inquiry_records"), "items")
        .into_iter()
        .take(64)
        .map(|c| {
            let id = text(&c, "id");
            let q = clip_str(&text(&c, "question"), 72);
            let label = if q.is_empty() { id.clone() } else { q };
            (id, label)
        })
        .collect()
}

fn note_kinds(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("hypothesis".into(), "Hypothesis".into()),
        ("inference".into(), "Inference".into()),
        ("unknown".into(), "Unknown".into()),
        ("design".into(), "Original design".into()),
        ("resolution".into(), "Proposed resolution".into()),
    ]
}

fn check_methods(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("contains".into(), "Contains exact text".into()),
        ("equals".into(), "Exact complete output".into()),
        ("sha256".into(), "Complete returned-output SHA-256".into()),
    ]
}

fn assess_items(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("questions".into(), "Question".into()),
        ("requirements".into(), "Requirement".into()),
    ]
}

fn assess_statuses(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("answered".into(), "Answered".into()),
        ("partial".into(), "Partial".into()),
        ("unresolved".into(), "Unresolved".into()),
    ]
}

fn export_formats(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("journal".into(), "Complete journal (JSON)".into()),
        ("design_brief".into(), "Design brief (Markdown)".into()),
    ]
}

fn plan_new(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("new")])
}

fn plan_open(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "chat");
    Ok(vec![bare(&format!("history:{id}"))])
}

fn plan_delete(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "chat");
    Ok(vec![
        bare(&format!("chat_options:{id}")),
        bare(&format!("chat_delete_review:{id}")),
        bare(&format!("chat_delete:{id}")),
    ])
}

fn plan_restore(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "chat");
    Ok(vec![
        bare(&format!("trash_options:{id}")),
        bare(&format!("chat_restore:{id}")),
    ])
}

fn plan_purge(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "chat");
    Ok(vec![
        bare(&format!("trash_options:{id}")),
        bare(&format!("chat_purge_review:{id}")),
        bare(&format!("chat_purge:{id}")),
    ])
}

fn plan_empty_trash(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("trash"),
        bare("trash_empty_review"),
        bare("trash_empty"),
    ])
}

fn plan_branch(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let idx = number(params, "index");
    let chosen_chat = param_text(params, "chat");
    let mut steps = Vec::new();
    if !chosen_chat.is_empty() && chosen_chat != text(st, "active") {
        steps.push(bare(&format!("history:{chosen_chat}")));
    }
    steps.push(bare(&format!("branch:{idx}")));
    steps.push(bare("branch_accept"));
    Ok(steps)
}

fn plan_branch_reject(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("branch_reject")])
}

fn plan_compact(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("compact")])
}

fn plan_regenerate(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("regenerate")])
}

fn plan_retry(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("retry")])
}

fn plan_export(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("conversation_export")])
}

fn plan_import(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let file = param_text(params, "file");
    let content = param_text(params, "content");
    let body = if !file.is_empty() {
        let _meta = std::fs::metadata(&file)
            .map_err(|_| "Uploaded conversation backup file is unavailable".to_string())?;
        std::fs::read_to_string(&file)
            .map_err(|_| "Conversation backup must be valid UTF-8 JSON".to_string())?
    } else if !content.trim().is_empty() {
        content
    } else {
        return Ok(vec![bare("conversation_import")]);
    };
    Ok(vec![
        step("conversation_review", obj(vec![("content", s(&body))])),
        bare("conversation_accept"),
    ])
}

fn plan_import_accept(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("conversation_accept")])
}

fn plan_import_reject(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("conversation_reject")])
}

fn plan_inquiry_start(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("inquiry_new"),
        step("inquiry_start", inputs_from(params, &[("question", "question")])),
    ])
}

fn plan_inquiry_use(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "id");
    Ok(vec![bare(&format!("inquiry_select:{id}")), bare("inquiry_use")])
}

fn plan_inquiry_plan(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "id");
    Ok(vec![
        bare(&format!("inquiry_select:{id}")),
        bare("inquiry_plan"),
        step(
            "inquiry_plan_save",
            inputs_from(
                params,
                &[
                    ("questions", "questions"),
                    ("constraints", "constraints"),
                    ("requirements", "requirements"),
                ],
            ),
        ),
    ])
}

fn plan_inquiry_note(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "id");
    Ok(vec![
        bare(&format!("inquiry_select:{id}")),
        bare("inquiry_note"),
        step(
            "inquiry_note_save",
            inputs_from(
                params,
                &[
                    ("kind", "kind"),
                    ("text", "text"),
                    ("citations", "citations"),
                    ("resolves", "resolves"),
                ],
            ),
        ),
    ])
}

fn plan_inquiry_check(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "id");
    let evidence = number(params, "evidence").to_string();
    let mut inputs = inputs_from(
        params,
        &[
            ("method", "method"),
            ("expected", "expected"),
            ("requirement", "requirement"),
        ],
    );
    put(&mut inputs, "evidence", s(&evidence));
    Ok(vec![
        bare(&format!("inquiry_select:{id}")),
        bare("inquiry_check"),
        step("inquiry_check_save", inputs),
    ])
}

fn plan_inquiry_assess(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "id");
    let index = number(params, "index").to_string();
    let mut inputs = inputs_from(
        params,
        &[
            ("item", "item"),
            ("status", "status"),
            ("explanation", "explanation"),
            ("citations", "citations"),
            ("checks", "checks"),
        ],
    );
    put(&mut inputs, "index", s(&index));
    Ok(vec![
        bare(&format!("inquiry_select:{id}")),
        bare("inquiry_assessment"),
        step("inquiry_assessment_save", inputs),
    ])
}

fn plan_inquiry_export(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "id");
    Ok(vec![
        bare(&format!("inquiry_select:{id}")),
        bare("inquiry_export"),
        step(
            "inquiry_export_review",
            inputs_from(params, &[("format", "format"), ("output", "output")]),
        ),
    ])
}

fn plan_inquiry_delete(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "id");
    let record = array(get(st, "inquiry_records"), "items")
        .into_iter()
        .find(|c| text(c, "id") == id)
        .ok_or("Question record not found")?;
    let review = obj(vec![
        ("id", get(&record, "id").clone()),
        ("question", s(&clip_str(&text(&record, "question"), 2048))),
        ("sha256", s(&harness_rules::digest(&record))),
    ]);
    let confirm = format!("inquiry_delete_confirm:{}", harness_rules::digest(&review));
    Ok(vec![
        bare(&format!("inquiry_select:{id}")),
        bare("inquiry_delete"),
        bare(&confirm),
    ])
}

static COMMANDS: &[Command] = &[
    Command {
        id: "chats.new",
        title: "New conversation",
        scope: Scope::Operate,
        params: &[],
        plan: plan_new,
        covers: &["new"],
    },
    Command {
        id: "chats.open",
        title: "Open conversation",
        scope: Scope::Operate,
        params: &[Param {
            key: "chat",
            label: "Conversation",
            kind: Kind::Choice(chat_options),
            required: true,
        }],
        plan: plan_open,
        covers: &["history:*"],
    },
    Command {
        id: "chats.delete",
        title: "Move conversation to Trash",
        scope: Scope::Operate,
        params: &[Param {
            key: "chat",
            label: "Conversation",
            kind: Kind::Choice(chat_options),
            required: true,
        }],
        plan: plan_delete,
        covers: &[
            "chat_options:*",
            "chat_delete_review",
            "chat_delete_review:*",
            "chat_delete",
            "chat_delete:*",
        ],
    },
    Command {
        id: "chats.restore",
        title: "Restore conversation from Trash",
        scope: Scope::Operate,
        params: &[Param {
            key: "chat",
            label: "Trashed conversation",
            kind: Kind::Choice(trash_options),
            required: true,
        }],
        plan: plan_restore,
        covers: &["trash_options:*", "chat_restore", "chat_restore:*"],
    },
    Command {
        id: "chats.purge",
        title: "Permanently delete trashed conversation",
        scope: Scope::Admin,
        params: &[Param {
            key: "chat",
            label: "Trashed conversation",
            kind: Kind::Choice(trash_options),
            required: true,
        }],
        plan: plan_purge,
        covers: &[
            "trash_options:*",
            "chat_purge_review",
            "chat_purge_review:*",
            "chat_purge",
            "chat_purge:*",
        ],
    },
    Command {
        id: "chats.empty_trash",
        title: "Empty Trash permanently",
        scope: Scope::Admin,
        params: &[],
        plan: plan_empty_trash,
        covers: &["trash", "trash_empty_review", "trash_empty"],
    },
    Command {
        id: "chats.branch",
        title: "Branch conversation",
        scope: Scope::Operate,
        params: &[
            Param {
                key: "index",
                label: "Branch through message index (0-based)",
                kind: Kind::Number(0, 1999),
                required: true,
            },
            Param {
                key: "chat",
                label: "Conversation (optional; defaults to active)",
                kind: Kind::Choice(chat_options),
                required: false,
            },
        ],
        plan: plan_branch,
        covers: &["branch:*", "branch_accept", "history:*"],
    },
    Command {
        id: "chats.branch_reject",
        title: "Cancel pending branch review",
        scope: Scope::Operate,
        params: &[],
        plan: plan_branch_reject,
        covers: &["branch_reject"],
    },
    Command {
        id: "chats.compact",
        title: "Compact conversation context",
        scope: Scope::Operate,
        params: &[],
        plan: plan_compact,
        covers: &["compact"],
    },
    Command {
        id: "chats.regenerate",
        title: "Regenerate last reply in new branch",
        scope: Scope::Operate,
        params: &[],
        plan: plan_regenerate,
        covers: &["regenerate"],
    },
    Command {
        id: "chats.retry",
        title: "Retry last request",
        scope: Scope::Operate,
        params: &[],
        plan: plan_retry,
        covers: &["retry"],
    },
    Command {
        id: "chats.export",
        title: "Export active conversation",
        scope: Scope::Operate,
        params: &[],
        plan: plan_export,
        covers: &["conversation_export"],
    },
    Command {
        id: "chats.import",
        title: "Import conversation backup",
        scope: Scope::Operate,
        params: &[
            Param {
                key: "file",
                label: "Backup JSON file",
                kind: Kind::File,
                required: false,
            },
            Param {
                key: "content",
                label: "Backup JSON text (optional if file chosen)",
                kind: Kind::Multiline,
                required: false,
            },
        ],
        plan: plan_import,
        covers: &["conversation_import", "conversation_review", "conversation_accept"],
    },
    Command {
        id: "chats.import_accept",
        title: "Accept pending conversation import",
        scope: Scope::Operate,
        params: &[],
        plan: plan_import_accept,
        covers: &["conversation_accept"],
    },
    Command {
        id: "chats.import_reject",
        title: "Reject pending conversation import",
        scope: Scope::Operate,
        params: &[],
        plan: plan_import_reject,
        covers: &["conversation_reject"],
    },
    Command {
        id: "chats.inquiry_start",
        title: "Start question journal",
        scope: Scope::Operate,
        params: &[Param {
            key: "question",
            label: "Question or desired behavior",
            kind: Kind::Multiline,
            required: true,
        }],
        plan: plan_inquiry_start,
        covers: &["inquiry_new", "inquiry_start"],
    },
    Command {
        id: "chats.inquiry_use",
        title: "Select question for observations",
        scope: Scope::Operate,
        params: &[Param {
            key: "id",
            label: "Question",
            kind: Kind::Choice(inquiry_options),
            required: true,
        }],
        plan: plan_inquiry_use,
        covers: &["inquiry_select:*", "inquiry_use"],
    },
    Command {
        id: "chats.inquiry_plan",
        title: "Save question plan",
        scope: Scope::Operate,
        params: &[
            Param {
                key: "id",
                label: "Question",
                kind: Kind::Choice(inquiry_options),
                required: true,
            },
            Param {
                key: "questions",
                label: "Questions (one per line)",
                kind: Kind::Multiline,
                required: false,
            },
            Param {
                key: "constraints",
                label: "Constraints (one per line)",
                kind: Kind::Multiline,
                required: false,
            },
            Param {
                key: "requirements",
                label: "Requirements (one per line)",
                kind: Kind::Multiline,
                required: false,
            },
        ],
        plan: plan_inquiry_plan,
        covers: &["inquiry_select:*", "inquiry_plan", "inquiry_plan_save"],
    },
    Command {
        id: "chats.inquiry_note",
        title: "Record question finding or design note",
        scope: Scope::Operate,
        params: &[
            Param {
                key: "id",
                label: "Question",
                kind: Kind::Choice(inquiry_options),
                required: true,
            },
            Param {
                key: "kind",
                label: "Note kind",
                kind: Kind::Choice(note_kinds),
                required: true,
            },
            Param {
                key: "text",
                label: "Interpretation or design note",
                kind: Kind::Multiline,
                required: true,
            },
            Param {
                key: "citations",
                label: "Receipt IDs (comma-separated)",
                kind: Kind::Text,
                required: false,
            },
            Param {
                key: "resolves",
                label: "Unknown note ID (for resolutions)",
                kind: Kind::Text,
                required: false,
            },
        ],
        plan: plan_inquiry_note,
        covers: &["inquiry_select:*", "inquiry_note", "inquiry_note_save"],
    },
    Command {
        id: "chats.inquiry_check",
        title: "Run finite output check",
        scope: Scope::Operate,
        params: &[
            Param {
                key: "id",
                label: "Question",
                kind: Kind::Choice(inquiry_options),
                required: true,
            },
            Param {
                key: "evidence",
                label: "Retained receipt ID",
                kind: Kind::Number(1, 16),
                required: true,
            },
            Param {
                key: "method",
                label: "Comparison method",
                kind: Kind::Choice(check_methods),
                required: true,
            },
            Param {
                key: "expected",
                label: "Expected exact value",
                kind: Kind::Multiline,
                required: false,
            },
            Param {
                key: "requirement",
                label: "Requirement checked",
                kind: Kind::Multiline,
                required: false,
            },
        ],
        plan: plan_inquiry_check,
        covers: &["inquiry_select:*", "inquiry_check", "inquiry_check_save"],
    },
    Command {
        id: "chats.inquiry_assess",
        title: "Assess planned question item",
        scope: Scope::Operate,
        params: &[
            Param {
                key: "id",
                label: "Question",
                kind: Kind::Choice(inquiry_options),
                required: true,
            },
            Param {
                key: "item",
                label: "Plan collection",
                kind: Kind::Choice(assess_items),
                required: true,
            },
            Param {
                key: "index",
                label: "Item number (starts at 1)",
                kind: Kind::Number(1, 16),
                required: true,
            },
            Param {
                key: "status",
                label: "Assessment status",
                kind: Kind::Choice(assess_statuses),
                required: true,
            },
            Param {
                key: "explanation",
                label: "Explanation and remaining gaps",
                kind: Kind::Multiline,
                required: true,
            },
            Param {
                key: "citations",
                label: "Receipt IDs (comma-separated)",
                kind: Kind::Text,
                required: false,
            },
            Param {
                key: "checks",
                label: "Finite check IDs (comma-separated)",
                kind: Kind::Text,
                required: false,
            },
        ],
        plan: plan_inquiry_assess,
        covers: &["inquiry_select:*", "inquiry_assessment", "inquiry_assessment_save"],
    },
    Command {
        id: "chats.inquiry_export",
        title: "Export question journal or design brief",
        scope: Scope::Operate,
        params: &[
            Param {
                key: "id",
                label: "Question",
                kind: Kind::Choice(inquiry_options),
                required: true,
            },
            Param {
                key: "format",
                label: "Export format",
                kind: Kind::Choice(export_formats),
                required: true,
            },
            Param {
                key: "output",
                label: "Workspace output filename",
                kind: Kind::Path,
                required: true,
            },
        ],
        plan: plan_inquiry_export,
        covers: &["inquiry_select:*", "inquiry_export", "inquiry_export_review"],
    },
    Command {
        id: "chats.inquiry_delete",
        title: "Delete question journal",
        scope: Scope::Admin,
        params: &[Param {
            key: "id",
            label: "Question",
            kind: Kind::Choice(inquiry_options),
            required: true,
        }],
        plan: plan_inquiry_delete,
        covers: &["inquiry_*"],
    },
];

static VIEWS: &[&str] = &[
    "chat",
    "history",
    "chat_actions",
    "trash",
    "inquiry",
    "inquiry_list",
    "inquiry_section:*",
    "inquiry_previous",
    "inquiry_next",
];

fn project_message(message: &Json, index: usize) -> Json {
    let role = text(message, "role");
    let model = text(message, "model");
    let connection_label = text(message, "connection_label");
    let provider = text(message, "provider");
    let routed_from = text(message, "routed_from");
    let is_error = boolean(message, "error");
    let source = text(message, "web_result_label");
    let speaker = if !source.is_empty() {
        "RLLM · Web".to_string()
    } else if boolean(message, "operation_result") {
        "RLLM · Tool status".to_string()
    } else if role == "user" {
        "You".to_string()
    } else if is_error {
        let base = if !connection_label.is_empty() {
            connection_label.as_str()
        } else if !provider.is_empty() {
            provider.as_str()
        } else if !model.is_empty() {
            model.as_str()
        } else {
            "RLLM"
        };
        format!("{base} · Error")
    } else {
        let base = if !connection_label.is_empty() {
            connection_label.as_str()
        } else if !provider.is_empty() {
            provider.as_str()
        } else if !model.is_empty() {
            model.as_str()
        } else {
            "Assistant"
        };
        let route_note = if !routed_from.is_empty() && routed_from != base {
            format!(" · Routed from {routed_from}")
        } else {
            String::new()
        };
        format!(
            "{base}{route_note}{}",
            if boolean(message, "interrupted") {
                " · Interrupted"
            } else if boolean(message, "streaming") {
                " · Responding"
            } else {
                ""
            }
        )
    };
    let raw_content = if role == "assistant" && !is_error {
        crate::application::format_assistant_message_for_ui(message)
    } else {
        text(message, "content")
    };
    let (content, truncated) = bound_text(&raw_content);
    let attachments: Vec<Json> = array(message, "attachments")
        .iter()
        .filter_map(|v| crate::attachments::metadata(v).ok())
        .map(|m| redact(&m))
        .collect();
    let mut row = obj(vec![
        ("index", Num(index.to_string())),
        ("role", s(&role)),
        ("speaker", s(&speaker)),
        ("content", s(&content)),
        ("model", s(&model)),
        ("connection_label", s(&connection_label)),
        ("routed_from", s(&routed_from)),
        ("error", Bool(is_error)),
        ("agent_name", s(&text(message, "agent_name"))),
        ("interrupted", Bool(boolean(message, "interrupted"))),
        ("streaming", Bool(boolean(message, "streaming"))),
        ("web_result_label", s(&source)),
        ("tool_format_error", Bool(boolean(message, "tool_format_error"))),
        ("attachments", Arr(attachments)),
    ]);
    if truncated {
        put(&mut row, "truncated", Bool(true));
    }
    row
}

fn project_inquiry(item: &Json, active_id: &str) -> Json {
    let id = text(item, "id");
    let (question, truncated) = bound_text(&text(item, "question"));
    let plan = get(item, "plan");
    let plan_lines = |key: &str| -> String {
        array(plan, key)
            .into_iter()
            .filter_map(|v| v.text().ok().map(|t| t.to_string()))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let mut out = obj(vec![
        ("id", s(&id)),
        ("question", s(&question)),
        ("origin", s(&text(item, "origin"))),
        ("created", s(&text(item, "created"))),
        ("active", Bool(!active_id.is_empty() && id == active_id)),
        ("plan_recorded", Bool(*plan != Null)),
        ("questions", s(&bound_text(&plan_lines("questions")).0)),
        ("constraints", s(&bound_text(&plan_lines("constraints")).0)),
        ("requirements", s(&bound_text(&plan_lines("requirements")).0)),
        ("notes_count", Num(array(item, "notes").len().to_string())),
        ("evidence_count", Num(array(item, "evidence").len().to_string())),
        ("checks_count", Num(array(item, "checks").len().to_string())),
        ("assessments_count", Num(array(item, "assessments").len().to_string())),
        ("answer_recorded", Bool(*get(item, "answer") != Null)),
        ("notes", redact(get(item, "notes"))),
        ("evidence", redact(get(item, "evidence"))),
        ("checks", redact(get(item, "checks"))),
        ("assessments", redact(get(item, "assessments"))),
        ("answer", redact(get(item, "answer"))),
    ]);
    if truncated {
        put(&mut out, "truncated", Bool(true));
    }
    out
}

fn project(st: &Json) -> Json {
    let active = text(st, "active");
    let current = chat(st);
    let all_chats = array(st, "chats");
    let chats_list: Vec<Json> = all_chats
        .iter()

        .map(|c| {
            let id = text(c, "id");
            let updated = text(c, "updated");
            obj(vec![
                ("id", s(&id)),
                ("title", s(&text(c, "title"))),
                ("messages_count", Num(array(c, "messages").len().to_string())),
                ("updated", s(if updated.is_empty() { &id } else { &updated })),
                ("branch_source", s(&text(c, "branch_source"))),
                ("has_summary", Bool(!text(c, "context_summary").is_empty())),
                ("active", Bool(id == active)),
            ])
        })
        .collect();
    let all_trash = array(st, "trash");
    let trash_list: Vec<Json> = all_trash
        .iter()
        .rev()

        .map(|c| {
            obj(vec![
                ("id", s(&text(c, "id"))),
                ("title", s(&text(c, "title"))),
                ("messages_count", Num(array(c, "messages").len().to_string())),
            ])
        })
        .collect();
    let all_msgs = array(&current, "messages");
    let msg_start = 0usize;
    let messages: Vec<Json> = all_msgs
        .iter()
        .enumerate()
        .skip(msg_start)
        .map(|(i, m)| project_message(m, i))
        .collect();
    let (stream_text, stream_truncated) = bound_text(&text(st, "stream_text"));
    let (draft, draft_truncated) = bound_text(&text(st, "draft"));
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
    let can_regenerate = all_msgs
        .last()
        .is_some_and(|m| text(m, "role") == "assistant");
    let active_inquiry = inquiry::active(st);
    let all_inquiries = array(get(st, "inquiry_records"), "items");
    let inquiries: Vec<Json> = all_inquiries
        .iter()
        .rev()

        .map(|item| project_inquiry(item, &active_inquiry))
        .collect();
    let notice = text(st, "notice");
    let mut out = obj(vec![
        ("active", s(&active)),
        ("title", s(&text(&current, "title"))),
        ("chats", Arr(chats_list)),
        ("chats_total", Num(all_chats.len().to_string())),
        ("trash", Arr(trash_list)),
        ("trash_total", Num(all_trash.len().to_string())),
        ("messages", Arr(messages)),
        ("messages_total", Num(all_msgs.len().to_string())),
        ("messages_offset", Num(msg_start.to_string())),
        ("stream_text", s(&stream_text)),
        ("busy", Bool(boolean(st, "busy"))),
        ("status", s(&notice)),
        ("notice", s(&notice)),
        ("notice_error", Bool(boolean(st, "notice_error"))),
        ("can_regenerate", Bool(can_regenerate)),
        ("draft", s(&draft)),
        ("draft_attachments", Arr(draft_attachments)),
        ("branch_pending", Bool(text(st, "dialog") == "branch_review")),
        ("branch_index", Num(number(st, "branch_index").to_string())),
        ("import_pending", Bool(text(st, "dialog") == "conversation_review")),
        ("import_title", s(&text(get(st, "conversation_candidate"), "title"))),
        (
            "import_messages_count",
            Num(array(get(st, "conversation_candidate"), "messages").len().to_string()),
        ),
        ("active_inquiry", s(&active_inquiry)),
        ("inquiries", Arr(inquiries)),
        ("inquiries_total", Num(all_inquiries.len().to_string())),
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
    let rec = record(sc.view);
    match p.as_str() {
        "chat" => {
            let target_id = if rec.is_empty() { text(sc.data, "active") } else { rec };
            let entry = array(sc.data, "chats")
                .into_iter()
                .find(|c| text(c, "id") == target_id);
            let title = entry
                .as_ref()
                .map(|c| text(c, "title"))
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| "Conversation".into());
            let is_active = target_id == text(sc.data, "active");
            let count = entry
                .as_ref()
                .map(|c| number(c, "messages_count"))
                .unwrap_or(0);
            let mut details = vec![
                ("Conversation", title.clone()),
                ("Messages", count.to_string()),
                ("Active", if is_active { "Yes".into() } else { "No".into() }),
            ];
            if is_active {
                let mut preview = array(sc.data, "messages")
                    .into_iter()
                    .rev()
                    .take(8)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .map(|m| {
                        format!(
                            "[{}] {}: {}",
                            number(&m, "index"),
                            text(&m, "speaker"),
                            clip_str(&text(&m, "content"), 400)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n\n");
                let stream = text(sc.data, "stream_text");
                if !stream.is_empty() {
                    if !preview.is_empty() {
                        preview.push_str("\n\n");
                    }
                    preview.push_str(&format!("Streaming: {}", clip_str(&stream, 400)));
                }
                if !preview.is_empty() {
                    details.push(("Recent messages", preview));
                }
            }
            let notice = text(sc.data, "notice");
            if !notice.is_empty() {
                details.push(("Status", notice));
            }
            let mut actions = Vec::new();
            if !is_active && !target_id.is_empty() {
                actions.push(call("Open conversation", "chats.open", &[("chat", &target_id)]));
            }
            if is_active {
                actions.push(call("Retry last request", "chats.retry", &[]));
                if boolean(sc.data, "can_regenerate") {
                    actions.push(call("Regenerate reply", "chats.regenerate", &[]));
                }
                if count >= 5 {
                    actions.push(call("Compact context", "chats.compact", &[]));
                }
                actions.push(call("Export conversation", "chats.export", &[]));
            }
            if count > 0 && !target_id.is_empty() {
                actions.push(form_button(
                    "Branch from message",
                    "chats.branch",
                    &[("chat", &target_id), ("index", &(count - 1).to_string())],
                ));
            }
            if !target_id.is_empty() {
                actions.push(call("Move to Trash", "chats.delete", &[("chat", &target_id)]));
            }
            card(&title, &details, actions)
        }
        "history" => {
            let mut rows = vec![call("New conversation", "chats.new", &[])];
            for c in array(sc.data, "chats") {
                let id = text(&c, "id");
                let mark = if boolean(&c, "active") { "● " } else { "" };
                let label = format!(
                    "{mark}{} · {} msgs",
                    text(&c, "title"),
                    number(&c, "messages_count")
                );
                rows.push(view(&label, "chats", "chat", &id));
            }
            rows.push(view(
                &format!("Trash ({})", number(sc.data, "trash_total")),
                "chats",
                "trash",
                "",
            ));
            pills("Conversation history", rows)
        }
        "trash" => {
            let trash = array(sc.data, "trash");
            let mut rows = Vec::new();
            if !trash.is_empty() {
                rows.push(call("Empty Trash permanently", "chats.empty_trash", &[]));
            }
            for item in trash {
                let id = text(&item, "id");
                let label = format!(
                    "{} · {} messages",
                    text(&item, "title"),
                    number(&item, "messages_count")
                );
                rows.push(view(&label, "chats", "trash_item", &id));
            }
            pills("Trash", rows)
        }
        "trash_item" => {
            let item = array(sc.data, "trash")
                .into_iter()
                .find(|c| text(c, "id") == rec);
            let title = item
                .as_ref()
                .map(|c| text(c, "title"))
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| "Trashed conversation".into());
            let count = item.as_ref().map(|c| number(c, "messages_count")).unwrap_or(0);
            let mut actions = Vec::new();
            if !rec.is_empty() {
                actions.push(call("Restore conversation", "chats.restore", &[("chat", &rec)]));
                actions.push(call("Delete permanently", "chats.purge", &[("chat", &rec)]));
            }
            card(
                &title,
                &[
                    ("Conversation", title.clone()),
                    ("Messages", count.to_string()),
                ],
                actions,
            )
        }
        "inquiries" => {
            let mut rows = vec![form_button("New question journal", "chats.inquiry_start", &[])];
            for item in array(sc.data, "inquiries") {
                let id = text(&item, "id");
                let mark = if boolean(&item, "active") { "Active · " } else { "" };
                let label = format!("{mark}{}", clip_str(&text(&item, "question"), 64));
                rows.push(view(&label, "chats", "inquiry", &id));
            }
            pills("Question journals", rows)
        }
        "inquiry" => {
            let item = array(sc.data, "inquiries")
                .into_iter()
                .find(|c| text(c, "id") == rec)
                .unwrap_or(Null);
            let id = text(&item, "id");
            let details = vec![
                ("Question", text(&item, "question")),
                (
                    "Active",
                    if boolean(&item, "active") { "Yes".into() } else { "No".into() },
                ),
                (
                    "Counts",
                    format!(
                        "{} evidence · {} notes · {} checks · {} assessments",
                        number(&item, "evidence_count"),
                        number(&item, "notes_count"),
                        number(&item, "checks_count"),
                        number(&item, "assessments_count")
                    ),
                ),
                ("Planned questions", text(&item, "questions")),
                ("Requirements", text(&item, "requirements")),
                ("Answer", { let answer = get(&item, "answer"); let shown = text(answer, "text"); if shown.is_empty() { text(&item, "answer") } else { shown } }),
                ("Notes", get(&item, "notes").string()),
                ("Evidence", get(&item, "evidence").string()),
                ("Checks", get(&item, "checks").string()),
                ("Assessments", get(&item, "assessments").string()),
            ];
            let mut actions = Vec::new();
            if !id.is_empty() {
                actions.push(call("Use for manual observations", "chats.inquiry_use", &[("id", &id)]));
                actions.push(view("Edit plan", "chats", "inquiry_plan", &id));
                actions.push(form_button("Add finding or note", "chats.inquiry_note", &[("id", &id)]));
                actions.push(form_button("Run output check", "chats.inquiry_check", &[("id", &id)]));
                actions.push(form_button("Assess planned item", "chats.inquiry_assess", &[("id", &id)]));
                actions.push(form_button("Export journal", "chats.inquiry_export", &[("id", &id)]));
                actions.push(call("Delete question", "chats.inquiry_delete", &[("id", &id)]));
            }
            card("Question journal", &details, actions)
        }
        "inquiry_plan" => {
            let item = array(sc.data, "inquiries")
                .into_iter()
                .find(|c| text(c, "id") == rec)
                .unwrap_or(Null);
            let values = obj(vec![
                ("id", s(&rec)),
                ("questions", s(&text(&item, "questions"))),
                ("constraints", s(&text(&item, "constraints"))),
                ("requirements", s(&text(&item, "requirements"))),
            ]);
            form(sc.catalog, "chats.inquiry_plan", &values, Some("Edit question plan"))
        }
        _ => {
            let mut rows = Vec::new();
            rows.push(call("New conversation", "chats.new", &[]));
            let active = text(sc.data, "active");
            if !active.is_empty() {
                let active_title = text(sc.data, "title");
                let status = if boolean(sc.data, "busy") { " · Working" } else { "" };
                rows.push(view(
                    &format!("Active: {active_title}{status}"),
                    "chats",
                    "chat",
                    &active,
                ));
            }
            if boolean(sc.data, "import_pending") {
                rows.push(call("Accept pending import", "chats.import_accept", &[]));
                rows.push(call("Reject pending import", "chats.import_reject", &[]));
            }
            if boolean(sc.data, "branch_pending") {
                rows.push(call("Cancel pending branch", "chats.branch_reject", &[]));
            }
            rows.push(form_button("Import conversation backup", "chats.import", &[]));
            rows.push(view(
                &format!("Trash ({})", number(sc.data, "trash_total")),
                "chats",
                "trash",
                "",
            ));
            rows.push(view(
                &format!("Question journals ({})", number(sc.data, "inquiries_total")),
                "chats",
                "inquiries",
                "",
            ));
            for c in array(sc.data, "chats") {
                let id = text(&c, "id");
                let mark = if boolean(&c, "active") { "● " } else { "" };
                let label = format!(
                    "{mark}{} · {} msgs",
                    text(&c, "title"),
                    number(&c, "messages_count")
                );
                rows.push(view(&label, "chats", "chat", &id));
            }
            let notice = text(sc.data, "notice");
            let title = if notice.is_empty() {
                "Chats".to_string()
            } else {
                format!("Chats · {}", clip_str(&notice, 48))
            };
            pills(&title, rows)
        }
    }
}

pub(super) static AREA: Area = Area {
    id: "chats",
    title: "Chats",
    commands: COMMANDS,
    views: VIEWS,
    internal: &[],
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

    fn seeded_state() -> Json {
        let mut st = super::super::coverage_tests::fresh_state();
        put(
            &mut st,
            "profiles",
            Arr(vec![obj(vec![
                ("name", s("Test")),
                ("endpoint", s("https://example.invalid/v1/chat/completions")),
                ("model", s("test-model")),
                ("protocol", s("chat")),
                ("key", s("SECRET-chat-key-999")),
            ])]),
        );
        put(&mut st, "selected", Num("0".into()));
        st
    }

    fn add_messages(st: &mut Json, pairs: &[(&str, &str)]) {
        let mut c = chat(st);
        let mut msgs = array(&c, "messages");
        for (role, content) in pairs {
            msgs.push(obj(vec![("role", s(role)), ("content", s(content))]));
        }
        put(&mut c, "messages", Arr(msgs));
        replace_chat(st, c);
    }

    #[test]
    fn chat_lifecycle_new_open_delete_restore_purge_and_empty_trash() {
        let mut st = seeded_state();
        let first_id = text(&st, "active");
        assert!(!first_id.is_empty());

        let (res, _) = invoke_locally(&mut st, "chats.new", &obj(vec![])).unwrap();
        assert_eq!(text(&res, "command"), "chats.new");
        let second_id = text(&st, "active");
        assert_ne!(second_id, first_id);
        assert_eq!(array(&st, "chats").len(), 2);

        invoke_locally(&mut st, "chats.open", &obj(vec![("chat", s(&first_id))])).unwrap();
        assert_eq!(text(&st, "active"), first_id);

        invoke_locally(&mut st, "chats.delete", &obj(vec![("chat", s(&second_id))])).unwrap();
        assert_eq!(array(&st, "chats").len(), 1);
        assert_eq!(array(&st, "trash").len(), 1);

        invoke_locally(&mut st, "chats.restore", &obj(vec![("chat", s(&second_id))])).unwrap();
        assert_eq!(array(&st, "chats").len(), 2);
        assert_eq!(array(&st, "trash").len(), 0);

        invoke_locally(&mut st, "chats.delete", &obj(vec![("chat", s(&second_id))])).unwrap();
        invoke_locally(&mut st, "chats.purge", &obj(vec![("chat", s(&second_id))])).unwrap();
        assert_eq!(array(&st, "trash").len(), 0);

        invoke_locally(&mut st, "chats.delete", &obj(vec![("chat", s(&first_id))])).unwrap();
        assert_eq!(array(&st, "trash").len(), 1);
        invoke_locally(&mut st, "chats.empty_trash", &obj(vec![])).unwrap();
        assert_eq!(array(&st, "trash").len(), 0);
    }

    #[test]
    fn branch_compact_regenerate_retry_and_export_work() {
        let mut st = seeded_state();
        add_messages(
            &mut st,
            &[
                ("user", "m1"),
                ("assistant", "a1"),
                ("user", "m2"),
                ("assistant", "a2"),
                ("user", "m3"),
                ("assistant", "a3"),
            ],
        );
        let original = text(&st, "active");

        // Branch through index 1 creates a new conversation with 2 messages.
        invoke_locally(
            &mut st,
            "chats.branch",
            &obj(vec![("index", Num("1".into()))]),
        )
        .unwrap();
        let branched = text(&st, "active");
        assert_ne!(branched, original);
        assert_eq!(array(&chat(&st), "messages").len(), 2);

        // Reject pending branch clears branch dialog cleanly.
        put(&mut st, "dialog", s("branch_review"));
        put(&mut st, "branch_source", s(&branched));
        put(&mut st, "branch_index", Num("0".into()));
        invoke_locally(&mut st, "chats.branch_reject", &obj(vec![])).unwrap();
        assert_eq!(get(&st, "dialog"), &Null);

        // Switch back to original (6 messages) for compact, regenerate, retry, export.
        invoke_locally(&mut st, "chats.open", &obj(vec![("chat", s(&original))])).unwrap();

        let (_, effects) = invoke_locally(&mut st, "chats.export", &obj(vec![])).unwrap();
        assert_eq!(text(&effects[0], "kind"), "document_export");
        put(&mut st, "export_pending", Null);

        let mut compact_st = st.clone();
        let (_, effects) = invoke_locally(&mut compact_st, "chats.compact", &obj(vec![])).unwrap();
        assert_eq!(text(&effects[0], "kind"), "network");

        let mut regen_st = st.clone();
        let (_, effects) = invoke_locally(&mut regen_st, "chats.regenerate", &obj(vec![])).unwrap();
        assert_eq!(text(&effects[0], "kind"), "network");

        let mut retry_st = st.clone();
        let (_, effects) = invoke_locally(&mut retry_st, "chats.retry", &obj(vec![])).unwrap();
        assert_eq!(text(&effects[0], "kind"), "network");
    }

    #[test]
    fn import_accept_and_reject_work() {
        let mut st = seeded_state();
        let backup = obj(vec![
            ("format", s("client.conversation")),
            ("version", Num("1".into())),
            (
                "conversation",
                obj(vec![
                    ("title", s("Imported Backup")),
                    (
                        "messages",
                        Arr(vec![
                            obj(vec![("role", s("user")), ("content", s("hello"))]),
                            obj(vec![("role", s("assistant")), ("content", s("world"))]),
                        ]),
                    ),
                ]),
            ),
        ])
        .string();

        invoke_locally(&mut st, "chats.import", &obj(vec![("content", s(&backup))])).unwrap();
        assert_eq!(text(&chat(&st), "title"), "Imported Backup");
        assert_eq!(array(&chat(&st), "messages").len(), 2);

        // No file or content falls back to host document picker effect.
        let (_, effects) = invoke_locally(&mut st, "chats.import", &obj(vec![])).unwrap();
        assert_eq!(text(&effects[0], "kind"), "conversation_document");

        // Explicit pending review accept and reject.
        put(
            &mut st,
            "conversation_candidate",
            obj(vec![
                ("title", s("Pending Import")),
                ("messages", Arr(vec![obj(vec![("role", s("user")), ("content", s("hi"))])])),
            ]),
        );
        put(&mut st, "dialog", s("conversation_review"));
        invoke_locally(&mut st, "chats.import_reject", &obj(vec![])).unwrap();
        assert_eq!(get(&st, "conversation_candidate"), &Null);

        put(
            &mut st,
            "conversation_candidate",
            obj(vec![
                ("title", s("Accepted Import")),
                ("messages", Arr(vec![obj(vec![("role", s("user")), ("content", s("hi"))])])),
            ]),
        );
        put(&mut st, "dialog", s("conversation_review"));
        invoke_locally(&mut st, "chats.import_accept", &obj(vec![])).unwrap();
        assert_eq!(text(&chat(&st), "title"), "Accepted Import");
    }

    #[test]
    fn inquiry_commands_work_end_to_end() {
        let mut st = seeded_state();
        let root = std::env::temp_dir().to_string_lossy().into_owned();
        invoke_in_root(
            &mut st,
            &root,
            "chats.inquiry_start",
            &obj(vec![("question", s("Verify remote chat control"))]),
        )
        .unwrap();
        let id = inquiry::active(&st);
        assert!(!id.is_empty());

        invoke_in_root(&mut st, &root, "chats.inquiry_use", &obj(vec![("id", s(&id))])).unwrap();
        invoke_in_root(
            &mut st,
            &root,
            "chats.inquiry_plan",
            &obj(vec![
                ("id", s(&id)),
                ("questions", s("Does branching work?")),
                ("constraints", s("Rust only")),
                ("requirements", s("Preserve original chat")),
            ]),
        )
        .unwrap();
        invoke_in_root(
            &mut st,
            &root,
            "chats.inquiry_note",
            &obj(vec![
                ("id", s(&id)),
                ("kind", s("hypothesis")),
                ("text", s("Branching preserves original chat in history")),
            ]),
        )
        .unwrap();
        invoke_in_root(
            &mut st,
            &root,
            "chats.inquiry_assess",
            &obj(vec![
                ("id", s(&id)),
                ("item", s("questions")),
                ("index", Num("1".into())),
                ("status", s("answered")),
                ("explanation", s("Confirmed by branch test")),
            ]),
        )
        .unwrap();

        // Seed a retained receipt directly to test inquiry_check.
        let mut records = get(&st, "inquiry_records").clone();
        let mut items = array(&records, "items");
        let output = "observed ok";
        let digest = harness_rules::sha256(output.as_bytes());
        let mut receipt = obj(vec![
            ("id", Num("1".into())),
            ("recorded", s(&now())),
            ("case", s(&id)),
            ("scope", obj(vec![("workspace", get(&st, "approval_root").clone()), ("identity", get(&st, "approval_root_identity").clone())])),
            ("policy", harness_rules::policy_binding(&st)),
            ("tool", s("read")),
            ("args", obj(vec![])),
            ("source_guard", s(&harness_rules::digest(&Null))),
            ("bytes", Num(output.len().to_string())),
            ("sha256", s(&digest)),
            ("output", s(output)),
            ("prefix_sha256", s(&digest)),
            ("complete", Bool(true)),
            ("origin", s("actual owned operation return")),
        ]);
        let rhash = harness_rules::digest(&receipt);
        put(&mut receipt, "receipt_sha256", s(&rhash));
        put(&mut items[0], "evidence", Arr(vec![receipt]));
        put(&mut records, "items", Arr(items));
        put(&mut st, "inquiry_records", records);

        invoke_in_root(
            &mut st,
            &root,
            "chats.inquiry_check",
            &obj(vec![
                ("id", s(&id)),
                ("evidence", Num("1".into())),
                ("method", s("contains")),
                ("expected", s("observed")),
                ("requirement", s("Output must be observed")),
            ]),
        )
        .unwrap();

        invoke_in_root(
            &mut st,
            &root,
            "chats.inquiry_export",
            &obj(vec![
                ("id", s(&id)),
                ("format", s("design_brief")),
                ("output", s("rllm_inquiry_brief_test.md")),
            ]),
        )
        .unwrap();
        assert_eq!(text(&st, "dialog"), "approval");
        assert_eq!(text(get(&st, "pending"), "tool"), "write");
        put(&mut st, "pending", Null);
        put(&mut st, "dialog", Null);

        invoke_in_root(&mut st, &root, "chats.inquiry_delete", &obj(vec![("id", s(&id))])).unwrap();
        assert!(array(get(&st, "inquiry_records"), "items").is_empty());
    }

    #[test]
    fn scope_enforcement_and_secret_redaction_hold() {
        let mut st = seeded_state();
        let err = invoke(
            &mut st,
            Scope::Operate,
            "chats.empty_trash",
            &obj(vec![]),
            &mut |_, _, _| Ok(Null),
        )
        .unwrap_err();
        assert!(err.contains("admin"));

        let snap = project(&st).string();
        assert!(!snap.contains("SECRET-chat-key-999"));
        assert!(get(&project(&st), "chats") != &Null);
        assert!(get(&project(&st), "messages") != &Null);
    }
}
