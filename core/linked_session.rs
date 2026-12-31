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
    /// A forwarded UI event from full remote control.
    generic: bool,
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
    /// The host UI as linked devices see it, serialized, with secret values removed.
    ui: String,
    /// Content digest of `ui`; unchanged when the view is unchanged.
    ui_rev: String,
    /// The snapshot a chunked transfer is reading, kept while the view moves on.
    served: (String, String),
    /// Events the current host UI offers.
    events: std::collections::BTreeSet<String>,
    /// Saved secret values of the current form, restored when a remote form leaves them blank.
    secrets: Vec<(String, String)>,
}

static DESK: std::sync::LazyLock<Mutex<Desktop>> =
    std::sync::LazyLock::new(|| Mutex::new(Desktop::default()));

fn desk() -> std::sync::MutexGuard<'static, Desktop> {
    DESK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Content digest of the mirrored view (FNV-1a 64).
fn digest(value: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in value.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

pub(super) fn ui_revision() -> String {
    desk().ui_rev.clone()
}

/// Remove secret values from a UI tree, keeping them host-side by field key.
fn redact(ui: &mut Json, secrets: &mut Vec<(String, String)>) {
    match ui {
        Obj(_) => {
            if text(ui, "kind") == "secret" {
                let value = text(ui, "value");
                if !value.is_empty() {
                    secrets.push((text(ui, "key"), value));
                    let label = format!("{} · saved on desktop; enter a new value to replace", text(ui, "label"));
                    put(ui, "value", s(""));
                    put(ui, "label", s(&label));
                }
                return;
            }
            if let Obj(fields) = ui {
                for (_, value) in fields.0.iter_mut() {
                    redact(value, secrets);
                }
            }
        }
        Arr(items) => {
            for item in items {
                redact(item, secrets);
            }
        }
        _ => {}
    }
}

/// The host UI as a linked device may see it.
fn mirror(state: &Json, ui: &Json) -> (Json, Vec<(String, String)>) {
    let mut view = ui.clone();
    if matches!(
        text(state, "dialog").as_str(),
        "link_share" | "link_codes" | "link_devices" | "link_device_code"
    ) {
        put(
            &mut view,
            "modal",
            obj(vec![
                ("title", s("Sharing settings")),
                (
                    "fields",
                    Arr(vec![obj(vec![
                        ("key", s("link_help")),
                        ("label", s("Host only")),
                        ("value", s("Sharing and device pairing are managed on this computer.")),
                        ("kind", s("readonly")),
                    ])]),
                ),
                ("buttons", Arr(vec![obj(vec![("label", s("Close")), ("event", s("close"))])])),
            ]),
        );
    }
    let mut secrets = Vec::new();
    redact(&mut view, &mut secrets);
    (view, secrets)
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
    // A host that is itself controlling another computer shows that view;
    // its own linked devices still see this computer's UI.
    let own;
    let ui = if application::task_link::remote_active(state) {
        own = application::linked_ui(state);
        &own
    } else {
        ui
    };
    let (view, secrets) = mirror(state, ui);
    let mut events = std::collections::BTreeSet::new();
    application::task_link::remote_events(&view, &mut events);
    let serialized = view.string();
    let mut d = desk();
    d.revision = revision().unwrap_or_default();
    d.active = active;
    d.chats = chats;
    d.review = review;
    d.decision = decision;
    d.voice = link::voice_values(state);
    d.ui_rev = digest(&serialized);
    d.ui = serialized;
    d.events = events;
    d.secrets = secrets;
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

/// Full remote control. `action` queues one shown UI event for the host's
/// normal dispatcher; `ui` returns the mirrored view in bounded chunks.
fn remote(d: &mut Desktop, req: &Json, mut info: Json, running: Option<&mut Running>) -> Result<Json> {
    let mut note = d.note.clone();
    let mut current = running
        .as_deref()
        .map(|r| r.revision.clone())
        .unwrap_or_else(|| d.revision.clone());
    if field(req, "command")? == "action" {
        let action = text(req, "action");
        let mut inputs = link::remote_inputs(get(req, "inputs"));
        let accepted = match link::remote_admissible(&action, &d.events) {
            Err(error) => {
                note = error;
                false
            }
            Ok(()) => {
                if let Some(r) = running {
                    match action.as_str() {
                        "cancel" if !r.cancelling => {
                            r.cancelling = true;
                            set_cancel_flag(true);
                            current = revision()?;
                            r.revision = current.clone();
                            note = "Cancelling the desktop task.".into();
                            true
                        }
                        "send" => {
                            let msg = text(&inputs, "draft");
                            if msg.trim().is_empty() || msg.len() > 16384 {
                                note = "Enter a message of up to 16 KiB.".into();
                                false
                            } else if r.cancelling || d.guidance.len() >= 32 {
                                note = "Desktop busy. Refresh before trying again.".into();
                                false
                            } else {
                                current = revision()?;
                                r.revision = current.clone();
                                d.guidance.push(msg);
                                note = "Instruction queued for the main agent.".into();
                                true
                            }
                        }
                        _ => {
                            note = "The desktop is running a task. Send instructions, cancel it or wait for it to finish.".into();
                            false
                        }
                    }
                } else if d.job.is_some() {
                    note = "Desktop is processing your last action.".into();
                    false
                } else {
                    // A secret left blank keeps the value saved on the host.
                    for (key, value) in &d.secrets {
                        if matches!(get(&inputs, key), Str(v) if v.is_empty()) {
                            put(&mut inputs, key, s(value));
                        }
                    }
                    current = revision()?;
                    d.revision = current.clone();
                    d.job = Some(Job {
                        action,
                        inputs,
                        target: d.active.clone(),
                        decision: Null,
                        generic: true,
                    });
                    note = "Sent to desktop.".into();
                    d.note.clear();
                    true
                }
            }
        };
        put(&mut info, "accepted", Bool(accepted));
    } else {
        let want = text(req, "ui_rev");
        let mut offset = number(req, "ui_offset").max(0) as usize;
        if offset == 0 || d.served.0 != want {
            d.served = (d.ui_rev.clone(), d.ui.clone());
            offset = 0;
        }
        let (rev, body) = d.served.clone();
        put(&mut info, "ui_rev", s(&rev));
        if offset == 0 && !want.is_empty() && want == rev {
            put(&mut info, "ui_from", Num("0".into()));
            put(&mut info, "ui_total", Num("0".into()));
            put(&mut info, "ui_part", s(""));
        } else {
            let offset = body.floor_char_boundary(offset.min(body.len()));
            let mut size = link::REMOTE_UI_CHUNK;
            let part = loop {
                let end = body.floor_char_boundary(offset.saturating_add(size).min(body.len()));
                let part = &body[offset..end];
                // Escaping can grow a chunk; keep the sealed reply within the linked bound.
                if s(part).string().len() <= 120_000 || size <= 1024 {
                    break part;
                }
                size /= 2;
            };
            put(&mut info, "ui_from", Num(offset.to_string()));
            put(&mut info, "ui_total", Num(body.len().to_string()));
            put(&mut info, "ui_part", s(part));
        }
    }
    put(&mut info, "revision", s(&current));
    put(&mut info, "session", Bool(true));
    put(&mut info, "queued", Bool(d.job.is_some()));
    put(&mut info, "note", s(&note));
    put(&mut info, "active", s(&d.active));
    Ok(info)
}

pub(super) fn respond(req: &Json, mut info: Json, running: Option<&mut Running>) -> Result<Json> {
    let mut d = desk();
    if d.revision.is_empty() || !boolean(req, "session") {
        return Ok(info);
    }
    let command = field(req, "command")?;
    if matches!(command, "ui" | "action") {
        return remote(&mut d, req, info, running);
    }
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
                    generic: false,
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
    if job.generic {
        // The same path as a local click; the core validates the event against
        // the host's current state exactly as it does for the desktop user.
        return advance_inner(state, root, &job.action, job.inputs, shown);
    }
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

#[cfg(test)]
mod remote_host_tests {
    use super::*;

    fn ui_of(req: &Json) -> Json {
        let mut d = desk();
        remote(&mut d, req, obj(vec![]), None).unwrap()
    }

    // One test: the desktop session is process-wide.
    #[test]
    fn remote_host_mirrors_redacts_and_queues_shown_events() {
        reset();
        let state = obj(vec![
            ("task_host", obj(vec![])),
            ("active", s("c1")),
            ("dialog", s("provider_edit")),
        ]);
        let ui = obj(vec![
            ("title", s("RLLM")),
            (
                "modal",
                obj(vec![
                    (
                        "fields",
                        Arr(vec![
                            obj(vec![("key", s("api_key")), ("label", s("Key")), ("kind", s("secret")), ("value", s("hunter2"))]),
                            obj(vec![("key", s("model")), ("label", s("Model")), ("kind", s("text")), ("value", s("m1"))]),
                        ]),
                    ),
                    ("buttons", Arr(vec![obj(vec![("label", s("Save")), ("event", s("provider_save"))])])),
                ]),
            ),
        ]);
        publish(&state, &ui);
        {
            let d = desk();
            assert!(!d.ui.contains("hunter2"), "secret must never leave the host");
            assert!(d.events.contains("provider_save"));
            assert_eq!(d.secrets, vec![("api_key".to_string(), "hunter2".to_string())]);
        }

        // Full snapshot, then an unchanged reply for the same revision.
        let first = ui_of(&obj(vec![("command", s("ui"))]));
        let rev = text(&first, "ui_rev");
        assert!(!rev.is_empty());
        assert!(text(&first, "ui_part").contains("provider_save"));
        assert_eq!(text(&first, "ui_part").len().to_string(), get(&first, "ui_total").string());
        let same = ui_of(&obj(vec![("command", s("ui")), ("ui_rev", s(&rev))]));
        assert_eq!(text(&same, "ui_part"), "");
        assert_eq!(get(&same, "ui_total").string(), "0");

        // Host-only administration and unseen events are refused.
        for action in ["link_stop", "link_device_add", "not_shown"] {
            let reply = ui_of(&obj(vec![("command", s("action")), ("action", s(action))]));
            assert_eq!(get(&reply, "accepted"), &Bool(false), "{action}");
        }
        assert!(desk().job.is_none());

        // A shown event is queued generically; a blank secret keeps the saved value.
        let reply = ui_of(&obj(vec![
            ("command", s("action")),
            ("action", s("provider_save")),
            ("inputs", obj(vec![("api_key", s("")), ("model", s("m2")), ("device", s("x"))])),
        ]));
        assert_eq!(get(&reply, "accepted"), &Bool(true));
        {
            let d = desk();
            let job = d.job.as_ref().unwrap();
            assert!(job.generic);
            assert_eq!(job.action, "provider_save");
            assert_eq!(text(&job.inputs, "api_key"), "hunter2");
            assert_eq!(text(&job.inputs, "model"), "m2");
            assert_eq!(get(&job.inputs, "device"), &Null, "platform inputs stay host-side");
        }
        // One action at a time.
        let busy = ui_of(&obj(vec![("command", s("action")), ("action", s("provider_save"))]));
        assert_eq!(get(&busy, "accepted"), &Bool(false));

        // Sharing dialogs are not mirrored.
        let share = obj(vec![("task_host", obj(vec![])), ("dialog", s("link_devices"))]);
        let modal = obj(vec![("modal", obj(vec![("buttons", Arr(vec![obj(vec![("label", s("Pair")), ("event", s("link_device_add"))])]))]))]);
        publish(&share, &modal);
        assert!(!desk().events.contains("link_device_add"));
        reset();
    }
}
