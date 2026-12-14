//! Mid-run interrupt and steer for the active run.
//!
//! The typed model decides the phase and the owner notes. This wrapper reads
//! and writes the session record and the live transcript. It does not add a
//! system prompt, and it does not set pending or an ask dialog.

use super::*;

#[path = "interrupt_steer_model.rs"]
mod model;

pub(super) const TOOL: &str = "run_steer";
pub(super) const REFERENCE: &str = "run_steer(action,...) controls the active run at the next model turn. action interrupt marks that run interrupted and keeps the transcript. action continue resumes the same run. action steer takes text and appends it to the active run context. action status reports the phase and the appended instructions. The call does not create its own pending review.";

const KEY: &str = "run_steer";
const TASK_LIMIT: usize = 65536;

pub(super) fn read_only(args: &Json) -> bool {
    text(args, "action") == "status"
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Run steer arguments must be an object".into()) };
    let action = model::Action::parse(&text(args, "action"))
        .ok_or("Choose interrupt, continue, steer, or status")?;
    let allowed: &[&str] = match action {
        model::Action::Steer => {
            clean_text(args)?;
            &["action", "text"]
        }
        _ => &["action"],
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected run steer arguments".into());
    }
    Ok(())
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn paused(st: &Json) -> bool {
    text(get(st, KEY), "phase") == "interrupted"
}

pub(super) fn hold(st: &mut Json) -> Result<Json> {
    put(st, "agent_running", Bool(false));
    put(st, "busy", Bool(false));
    put(st, "model_expected", Null);
    put(st, "hosted_request", Null);
    put(st, "stream_text", Null);
    put(st, "notice", s("Run interrupted. The transcript is kept."));
    Ok(Null)
}

pub(super) fn take_resume(st: &mut Json) -> bool {
    if !boolean(st, "run_steer_resume") {
        return false;
    }
    put(st, "run_steer_resume", Null);
    true
}

pub(super) fn execute(st: &mut Json, args: &Json, _model: bool) -> Result<String> {
    validate(args)?;
    let action = model::Action::parse(&text(args, "action")).ok_or("Choose interrupt, continue, steer, or status")?;
    let mut control = load(st);
    if loop_live(st) {
        control.active = true;
    }
    let live = transcript_lines(st);
    let note = if action == model::Action::Steer {
        Some(clean_text(args)?)
    } else {
        None
    };
    let outcome = control.apply(action, &live, note.as_deref(), mode_of(st))?;
    if action == model::Action::Steer {
        append_owner_note(st, note.as_deref().unwrap_or(""))?;
    }
    if outcome.resumed {
        put(st, "run_steer_resume", Bool(true));
    }
    store(st, &control);
    Ok(document(action, &outcome).string())
}

fn mode_of(st: &Json) -> model::Mode {
    match text(st, "permission_mode").as_str() {
        "yolo" => model::Mode::Yolo,
        "limited" => model::Mode::Limited,
        _ => model::Mode::Review,
    }
}

fn clean_text(args: &Json) -> Result<String> {
    let raw = get(args, "text").text().map_err(|_| "Steer text must be text")?;
    let note = raw.trim();
    if note.is_empty() || note.len() > model::MAX_NOTE || note.contains('\0') {
        return Err(format!("Steer text must contain 1–{} bytes", model::MAX_NOTE));
    }
    Ok(note.to_string())
}

fn loop_live(st: &Json) -> bool {
    get(st, "task_run") != &Null || boolean(st, "agent_running") || boolean(st, "agent_pending")
}

fn transcript_lines(st: &Json) -> Vec<String> {
    let mut lines = Vec::new();
    let run = get(st, "task_run");
    if run != &Null {
        let task = text(run, "task");
        if !task.is_empty() {
            lines.push(task);
        }
        for message in array(run, "tool_trail") {
            let content = text(&message, "content");
            if !content.is_empty() {
                lines.push(content);
            }
        }
    }
    for message in array(&chat(st), "messages") {
        let content = text(&message, "content");
        if !content.is_empty() {
            lines.push(content);
        }
    }
    lines
}

fn append_owner_note(st: &mut Json, note: &str) -> Result<()> {
    let line = format!("Additional user instructions:\n{note}");
    if get(st, "task_run") != &Null {
        let next = format!("{}\n{line}", text(get(st, "task_run"), "task"));
        if next.len() > TASK_LIMIT {
            return Err("The active run cannot take more owner instructions".into());
        }
    }
    if chat(st) != Null && array(&chat(st), "messages").len() >= 2000 {
        return Err("Conversation has reached 2000 messages; start a new conversation.".into());
    }
    let chats = get(st, "chats").clone();
    let active = get(st, "active").clone();
    let run = get(st, "task_run").clone();
    if let Err(error) = append(st, "user", &line) {
        put(st, "chats", chats);
        put(st, "active", active);
        put(st, "task_run", run);
        return Err(error);
    }
    if get(st, "task_run") != &Null {
        let mut task_run = get(st, "task_run").clone();
        let task = format!("{}\n{line}", text(&task_run, "task"));
        put(&mut task_run, "task", s(&task));
        put(st, "task_run", task_run);
    }
    Ok(())
}

fn load(st: &Json) -> model::Control {
    let raw = get(st, KEY);
    if raw == &Null {
        return model::Control::idle();
    }
    let mut control = model::Control::idle();
    control.phase = model::Phase::parse(&text(raw, "phase"));
    control.active = boolean(raw, "active");
    control.notes = array(raw, "notes")
        .into_iter()
        .filter_map(|note| note.text().ok().map(|value| value.to_string()))
        .collect();
    control
}

fn store(st: &mut Json, control: &model::Control) {
    let notes = control.notes.iter().map(|note| s(note)).collect();
    put(
        st,
        KEY,
        obj(vec![
            ("phase", s(control.phase.as_str())),
            ("active", Bool(control.active)),
            ("notes", Arr(notes)),
            ("transcript_len", Num(control.transcript.len().to_string())),
        ]),
    );
}

fn document(action: model::Action, outcome: &model::Outcome) -> Json {
    let notes = outcome.notes.iter().map(|note| s(note)).collect();
    obj(vec![
        ("action", s(action.as_str())),
        ("phase", s(outcome.phase.as_str())),
        ("notes", Arr(notes)),
        ("transcript_len", Num(outcome.transcript.len().to_string())),
        ("resumed", Bool(outcome.resumed)),
    ])
}

#[cfg(test)]
#[test]
fn yolo_stands_down() {
    let proposal = obj(vec![
        ("tool", s(TOOL)),
        ("args", obj(vec![("action", s("steer")), ("text", s("Check the margin"))])),
    ]);
    let mut state = obj(vec![("permission_mode", s("yolo"))]);
    assert!(permissions::stands_down(&state, &proposal));
    put(&mut state, "permission_mode", s("review"));
    assert!(!permissions::stands_down(&state, &proposal));

    let mut active = obj(vec![
        ("permission_mode", s("yolo")),
        ("agent_running", Bool(true)),
        ("active", s("c1")),
        ("task_run", obj(vec![("task", s("Keep the ledger")), ("tool_trail", Arr(vec![]))])),
        ("chats", Arr(vec![obj(vec![
            ("id", s("c1")),
            ("messages", Arr(vec![obj(vec![("role", s("user")), ("content", s("Keep the ledger"))])])),
        ])])),
    ]);
    let before = text(&array(&chat(&active), "messages")[0], "content");
    let interrupted = execute(&mut active, &obj(vec![("action", s("interrupt"))]), true).unwrap();
    assert!(interrupted.contains("interrupted"), "{interrupted}");
    assert_eq!(text(get(&active, "run_steer"), "phase"), "interrupted");
    assert_eq!(get(&active, "pending"), &Null);
    assert!(text(&active, "dialog").is_empty());
    assert_eq!(text(&array(&chat(&active), "messages")[0], "content"), before);
    assert_eq!(text(get(&active, "task_run"), "task"), "Keep the ledger");

    execute(&mut active, &obj(vec![("action", s("steer")), ("text", s("Check the margin"))]), true).unwrap();
    assert_eq!(get(&active, "pending"), &Null);
    assert!(text(&active, "dialog").is_empty());
    assert_eq!(text(&array(&chat(&active), "messages")[0], "content"), before);
    assert!(text(&array(&chat(&active), "messages")[1], "content").contains("Check the margin"));
    assert!(text(get(&active, "task_run"), "task").contains("Check the margin"));
    assert_eq!(text(get(&active, "run_steer"), "phase"), "interrupted");

    let resumed = execute(&mut active, &obj(vec![("action", s("continue"))]), true).unwrap();
    assert!(resumed.contains("running"), "{resumed}");
    assert_eq!(text(get(&active, "run_steer"), "phase"), "running");
    assert_eq!(get(&active, "pending"), &Null);
    assert!(text(&active, "dialog").is_empty());
    assert!(boolean(&active, "run_steer_resume"));
    assert_eq!(text(&array(&chat(&active), "messages")[0], "content"), before);
}
