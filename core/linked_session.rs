use super::*;

#[derive(Default)]
struct Conversation {
    id: String,
    title: String,
    body: String,
}

struct Job {
    action: String,
    inputs: Json,
    target: String,
    decision: Json,
}

#[derive(Default)]
struct Desktop {
    revision: String,
    active: String,
    chats: Vec<Conversation>,
    review: String,
    decision: Option<Json>,
    voice: [String; 3],
    job: Option<Job>,
    guidance: Vec<String>,
    note: String,
}

static DESK: std::sync::LazyLock<Mutex<Desktop>> =
    std::sync::LazyLock::new(|| Mutex::new(Desktop::default()));

fn desk() -> std::sync::MutexGuard<'static, Desktop> {
    DESK.lock().unwrap_or_else(|e| e.into_inner())
}

fn revision() -> Result<String> {
    Ok(network::b64(&state_crypto::random_bytes(16)?))
}

pub(super) fn reset() {
    *desk() = Desktop::default();
}

pub(super) fn delivered(token: &str) -> bool {
    let d = desk();
    d.revision != token && d.job.is_none()
}

pub(crate) fn waiting() -> bool {
    desk().job.is_some()
}

fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    get(value, key).array().map(|a| a.as_slice()).unwrap_or(&[])
}

pub(crate) fn publish(state: &Json, ui: &Json) {
    if get(state, "task_host") == &Null {
        return;
    }
    let active = text(state, "active");
    let mut chats = Vec::new();
    for chat in rows(state, "chats") {
        let mut c = Conversation {
            id: text(chat, "id"),
            title: text(chat, "title").chars().take(72).collect(),
            body: String::new(),
        };
        for message in rows(chat, "messages") {
            if let Some(line) = application::linked_line(message) {
                c.body.push_str(&line);
                c.body.push_str("\n\n");
            }
        }
        chats.push(c);
    }
    let mut review = String::new();
    let mut decision = None;
    if text(state, "dialog") == "approval" && get(state, "pending") != &Null {
        let modal = get(ui, "modal");
        if rows(modal, "buttons")
            .iter()
            .any(|b| text(b, "event") == "approve")
        {
            review = text(modal, "title");
            for field in rows(modal, "fields") {
                if text(field, "kind") == "readonly" {
                    review.push_str(&format!(
                        "\n{}\n{}",
                        text(field, "label"),
                        text(field, "value")
                    ));
                }
            }
            decision = Some(get(state, "pending").clone());
        }
    }
    let mut d = desk();
    d.revision = revision().unwrap_or_default();
    d.active = active;
    d.chats = chats;
    d.review = review;
    d.decision = decision;
    d.voice = link::voice_values(state);
    if boolean(state, "notice_error") {
        d.note = text(state, "notice").chars().take(400).collect();
    }
}

fn page(body: &str, offset: usize, info: &mut Json, key: &str) {
    let end = body.len().saturating_sub(offset);
    let end = body.floor_char_boundary(end);
    let start = body.ceil_char_boundary(end.saturating_sub(2900));
    put(info, key, s(&body[start..end]));
    if start > 0 {
        put(info, "older", Num((body.len() - start).to_string()));
    }
    if end < body.len() {
        put(
            info,
            "newer",
            Num((body.len() - end.saturating_add(2900).min(body.len())).to_string()),
        );
    }
}

pub(super) fn respond(req: &Json, mut info: Json, running: Option<&mut Running>) -> Result<Json> {
    let mut d = desk();
    if d.revision.is_empty() || !boolean(req, "session") {
        return Ok(info);
    }
    let command = field(req, "command")?;
    let busy = running.is_some();
    let rev = running
        .as_deref()
        .map(|r| r.revision.clone())
        .unwrap_or_else(|| d.revision.clone());
    let mut note = d.note.clone();
    let mut current = rev.clone();
    if !matches!(command, "status" | "pause" | "resume" | "cancel") {
        let msg = text(req, "message");
        let accepted = if text(req, "revision") != rev || rev.is_empty() {
            note = "Desktop changed. Refresh before trying again.".into();
            false
        } else if matches!(command, "send" | "new") && (msg.trim().is_empty() || msg.len() > 16384)
        {
            note = "Enter a message of up to 16 KiB.".into();
            false
        } else if let Some(r) = running {
            if command == "send" && !r.cancelling && d.guidance.len() < 32 {
                current = revision()?;
                r.revision = current.clone();
                d.guidance.push(msg);
                note = "Instruction queued for the main agent.".into();
                true
            } else {
                note = "Desktop busy. Refresh before trying again.".into();
                false
            }
        } else if d.job.is_some() {
            note = "Desktop is processing your last action.".into();
            false
        } else {
            let action = match command {
                "send" | "new" | "settings" if d.decision.is_none() => Some(command.to_string()),
                "approve" | "reject" if d.decision.is_some() => Some(command.to_string()),
                "open" if d.decision.is_none() => d
                    .chats
                    .iter()
                    .find(|c| c.id == text(req, "chat"))
                    .map(|c| format!("history:{}", c.id)),
                _ => None,
            };
            if let Some(action) = action {
                let inputs = if command == "settings" {
                    link::voice_inputs(req)?
                } else if matches!(command, "new" | "send") {
                    obj(vec![("draft", s(&msg))])
                } else {
                    obj(vec![])
                };
                current = revision()?;
                d.revision = current.clone();
                d.job = Some(Job {
                    action,
                    inputs,
                    target: d.active.clone(),
                    decision: d.decision.clone().unwrap_or(Null),
                });
                note = "Sent to desktop. Refresh for the result.".into();
                d.note.clear();
                true
            } else {
                note = "Action no longer available. Refresh the desktop view.".into();
                false
            }
        };
        put(&mut info, "accepted", Bool(accepted));
    }
    put(&mut info, "revision", s(&current));
    put(&mut info, "session", Bool(true));
    put(&mut info, "queued", Bool(d.job.is_some()));
    put(&mut info, "note", s(&note));
    put(&mut info, "active", s(&d.active));
    put(
        &mut info,
        "voice",
        Arr(d.voice.iter().map(|v| s(v)).collect()),
    );
    let offset = number(req, "offset").max(0) as usize;
    if text(req, "view") == "history" {
        let items = d
            .chats
            .iter()
            .skip(offset)
            .take(8)
            .map(|c| obj(vec![("id", s(&c.id)), ("title", s(&c.title))]))
            .collect();
        put(&mut info, "list", Arr(items));
        if d.chats.len() > offset.saturating_add(8) {
            put(&mut info, "older", Num((offset + 8).to_string()));
        }
        if offset > 0 {
            put(
                &mut info,
                "newer",
                Num(offset.saturating_sub(8).to_string()),
            );
        }
    } else {
        let chat = text(req, "chat");
        let target = if chat.is_empty() { &d.active } else { &chat };
        if let Some(c) = d.chats.iter().find(|c| &c.id == target) {
            put(&mut info, "chat", s(&c.id));
            put(&mut info, "title", s(&c.title));
            page(&c.body, offset, &mut info, "transcript");
        }
        if d.decision.is_some() && !busy {
            let mut review = obj(vec![]);
            page(
                &d.review,
                number(req, "review_offset").max(0) as usize,
                &mut review,
                "approval",
            );
            for name in ["older", "newer"] {
                if get(&review, name) != &Null {
                    put(
                        &mut info,
                        &format!("review_{name}"),
                        get(&review, name).clone(),
                    );
                }
            }
            put(&mut info, "approval", get(&review, "approval").clone());
            put(&mut info, "report", s("Waiting for your decision"));
        }
    }
    Ok(info)
}

pub(crate) fn collect(state: &mut Json) {
    let mut d = desk();
    if d.guidance.is_empty() || text(state, "active") != d.active {
        return;
    }
    let mut text = text(state, "linked_instructions");
    for item in d.guidance.drain(..) {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&item);
    }
    put(state, "linked_instructions", s(&text));
}

pub(crate) fn run(
    state: &mut Json,
    root: &str,
    inputs: Json,
    shown: &mut dyn FnMut(&Json),
) -> Result<Json> {
    let job = desk().job.take().ok_or("No linked action queued")?;
    if job.target != text(state, "active")
        || job.decision != *get(state, "pending")
        || (job.decision != Null && text(state, "dialog") != "approval")
    {
        desk().note = "Desktop changed before delivery. Action skipped.".into();
        return Ok(application::linked_ui(state));
    }
    let draft = text(&inputs, "draft");
    let mut action = job.action.as_str();
    let mut payload = job.inputs;
    if matches!(action, "new" | "send")
        && (rows(state, "chats")
            .iter()
            .any(|c| text(c, "id") == job.target && !rows(c, "draft_attachments").is_empty())
            && action == "send")
    {
        desk().note =
            "The desktop has unsent attachments. Start a new task to keep those private.".into();
        return Ok(application::linked_ui(state));
    }
    if action == "new" {
        link::remember_draft(state, &draft);
        let prev = text(state, "active");
        let ui = advance_inner(state, root, "new", obj(vec![("draft", s(&draft))]), shown)?;
        if text(state, "active") == prev {
            return Ok(ui);
        }
        action = "send";
    } else if action == "settings" {
        advance_inner(state, root, "voice_settings", obj(vec![]), shown)?;
        action = "voice_settings_save";
    } else if action.starts_with("history:") {
        put(&mut payload, "draft", s(&draft));
    }
    let mut ui = advance_inner(state, root, action, payload, shown)?;
    if matches!(
        job.action.as_str(),
        "send" | "settings" | "approve" | "reject"
    ) && !draft.is_empty()
    {
        put(state, "draft", s(&draft));
        put(&mut ui, "draft", s(&draft));
    }
    if job.action == "settings" && !boolean(state, "notice_error") {
        desk().note = "Voice preferences saved.".into();
    }
    Ok(ui)
}

