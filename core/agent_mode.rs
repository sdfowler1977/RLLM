//! Conversation and profile agent modes.
//!
//! Deep, plan-and-execute, and supervisor each keep a typed machine. The
//! conversation choice overrides the profile default. Switching modes keeps
//! the other machines. Child retries go through the existing delegation check.

use super::*;

#[path = "agent_mode_model.rs"]
mod model;

pub(super) const TOOL: &str = "agent_mode";
pub(super) const REFERENCE: &str = "agent_mode(action,...) selects Deep, plan-and-execute, or supervisor for this conversation and runs that mode's machine. action status returns the active mode, the profile default, the research loop, the numbered plan with each step status, and supervisor assignments. action select takes mode deep, plan_execute, supervisor, or profile (profile clears the conversation override and keeps each machine). action profile takes mode deep, plan_execute, supervisor, or an empty mode to clear the profile default. action deep_open takes budget and needed. budget is an optional whole number of at least 1, recorded as telemetry only, and defaults to 32 when omitted. needed is a whole number from 1 to 32, the count of supporting findings that stops the loop. action deep_step takes text and supports. The loop stops when supporting findings reach needed, and keeps every finding. If an approach is blocked, replan with a different approach and keep going; stop only on verified success, a user cancel, or a genuine can't-continue error. action plan_set takes plan, a numbered list (1. text, 1) text, or 1 - text) the owner can read. action plan_advance takes outcome done or failed and updates one pending step. action plan_replan takes plan and, after a failure, replaces only the steps that had not finished. action supervise_assign takes child (a catalog index) and task. action supervise_review takes id, result, decision accept or reject, and reason. Reject sends a retry that includes the reason and a delegate proposal for the existing delegation path. An unknown mode is refused. Other tools keep working when no mode is stored.";

const BOOK: &str = "agent_mode_book";

pub(super) fn require_kind(key: &str) -> Result<()> {
    model::Kind::parse(key).map(|_| ()).ok_or_else(|| "Choose Deep, Plan and execute, or Supervisor.".into())
}

pub(super) fn label(st: &Json) -> String {
    let book = load(st);
    match book.conversation {
        Some(kind) => kind.label().to_string(),
        None => match book.profile {
            Some(kind) => format!("{} (profile)", kind.label()),
            None => "Off".to_string(),
        },
    }
}

pub(super) fn dialog(st: &Json) -> Json {
    let book = load(st);
    let mut fields = vec![
        field_ui("current", "Current mode", &label(st), "readonly"),
        field_ui(
            "description",
            "Conversation preference",
            "Deep records findings until the evidence stop. Plan and execute keeps a numbered plan, advances one step, and replaces the unfinished steps after a failure. Supervisor assigns child work and accepts or rejects each result. The conversation choice overrides the agent profile. Switching modes keeps each mode's progress.",
            "readonly",
        ),
    ];
    if !book.plan.steps.is_empty() {
        fields.push(field_ui("plan", "Numbered plan", &plan_lines(&book), "readonly"));
    }
    if book.deep.phase != model::DeepPhase::Idle {
        fields.push(field_ui("deep", "Research loop", &deep_line(&book), "readonly"));
    }
    if !book.supervisor.assignments.is_empty() {
        fields.push(field_ui("supervisor", "Child assignments", &assignment_lines(&book), "readonly"));
    }
    modal(
        "Agent mode",
        fields,
        vec![
            button("Deep", "agent_mode:deep"),
            button("Plan and execute", "agent_mode:plan_execute"),
            button("Supervisor", "agent_mode:supervisor"),
            button("Use profile default", "agent_mode:profile"),
        ],
    )
}

pub(super) fn save(st: &mut Json, key: &str) -> Result<()> {
    if boolean(st, "busy") || get(st, "task_run") != &Null || get(st, "pending") != &Null {
        return Err("Finish the current request before changing agent mode".into());
    }
    if chat(st) == Null {
        new_chat(st)?;
    }
    let mut book = load(st);
    if key == "profile" {
        book.clear_conversation();
    } else {
        book.select_conversation(key)?;
    }
    store(st, &book);
    put(st, "dialog", Null);
    put(st, "notice", s(&format!("Agent mode set to {}", label(st))));
    Ok(())
}

pub(super) fn prompt_note(st: &Json) -> String {
    let book = load(st);
    let Some(kind) = book.active() else { return String::new() };
    match kind {
        model::Kind::Deep => format!(
            "Agent mode is Deep. Record each finding with agent_mode action deep_step. {}",
            deep_line(&book)
        ),
        model::Kind::PlanExecute => format!(
            "Agent mode is Plan and execute. The numbered plan is owner-visible. Advance one step at a time. After a failure, submit a replacement plan for the unfinished steps. {}",
            if book.plan.steps.is_empty() { "No plan is stored yet.".to_string() } else { plan_lines(&book) }
        ),
        model::Kind::Supervisor => format!(
            "Agent mode is Supervisor. Assign each child with agent_mode action supervise_assign using the child catalog index. Review the result. A rejection sends a retry through delegate with the reason. {}",
            if book.supervisor.assignments.is_empty() { "No assignment is open.".to_string() } else { assignment_lines(&book) }
        ),
    }
}

pub(super) fn read_only(args: &Json) -> bool {
    text(args, "action") == "status"
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Agent mode arguments must be an object".into()) };
    let allowed: &[&str] = match text(args, "action").as_str() {
        "status" => &["action"],
        "select" => {
            let mode = required_text(args, "mode", 32)?;
            if mode != "profile" {
                model::Kind::parse(&mode).ok_or_else(|| format!("Unknown agent mode {mode}. Choose Deep, Plan and execute, or Supervisor."))?;
            }
            &["action", "mode"]
        }
        "profile" => {
            if get(args, "mode") != &Null {
                let mode = text(args, "mode");
                if !mode.is_empty() {
                    require_kind(&mode)?;
                }
            }
            &["action", "mode"]
        }
        "deep_open" => {
            if get(args, "budget") != &Null {
                count_field(args, "budget", u32::MAX)?;
            }
            count_field(args, "needed", model::MAX_BUDGET)?;
            &["action", "budget", "needed"]
        }
        "deep_step" => {
            required_text(args, "text", model::MAX_FINDING)?;
            flag(args, "supports")?;
            &["action", "text", "supports"]
        }
        "plan_set" | "plan_replan" => {
            required_text(args, "plan", 8192)?;
            &["action", "plan"]
        }
        "plan_advance" => {
            match text(args, "outcome").as_str() {
                "done" | "failed" => {}
                _ => return Err("Agent mode outcome must be done or failed".into()),
            }
            &["action", "outcome"]
        }
        "supervise_assign" => {
            required_text(args, "child", model::MAX_CHILD)?;
            required_text(args, "task", model::MAX_TASK)?;
            &["action", "child", "task"]
        }
        "supervise_review" => {
            id_field(args)?;
            required_text(args, "result", model::MAX_TASK)?;
            match text(args, "decision").as_str() {
                "accept" => {}
                "reject" => {
                    required_text(args, "reason", model::MAX_REASON)?;
                }
                _ => return Err("Agent mode decision must be accept or reject".into()),
            }
            &["action", "id", "result", "decision", "reason"]
        }
        _ => return Err("Choose status, select, profile, deep_open, deep_step, plan_set, plan_advance, plan_replan, supervise_assign, or supervise_review".into()),
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected agent mode arguments".into());
    }
    Ok(())
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let action = text(args, "action");
    match action.as_str() {
        "status" => Ok(status_document(st).string()),
        "select" => {
            let mode = required_text(args, "mode", 32)?;
            let mut book = load(st);
            if mode == "profile" {
                book.clear_conversation();
            } else {
                book.select_conversation(&mode)?;
            }
            store(st, &book);
            Ok(status_document(st).string())
        }
        "profile" => {
            let mode = if get(args, "mode") == &Null { String::new() } else { text(args, "mode") };
            if !mode.is_empty() {
                require_kind(&mode)?;
            }
            write_profile(st, &mode)?;
            Ok(status_document(st).string())
        }
        "deep_open" => {
            let mut book = load(st);
            let budget = if get(args, "budget") == &Null { model::MAX_BUDGET } else { count_field(args, "budget", u32::MAX)? };
            book.deep_open(budget, count_field(args, "needed", model::MAX_BUDGET)?)?;
            store(st, &book);
            Ok(with_deep(st, "open").string())
        }
        "deep_step" => {
            let mut book = load(st);
            let outcome = book.deep_step(&text(args, "text"), flag(args, "supports")?)?;
            store(st, &book);
            let mut document = with_deep(st, "step");
            match outcome {
                model::DeepOutcome::Continue { taken, evidence, remaining } => {
                    put(&mut document, "outcome", s("continue"));
                    put(&mut document, "taken", Num(taken.to_string()));
                    put(&mut document, "evidence", Num(evidence.to_string()));
                    put(&mut document, "remaining", Num(remaining.to_string()));
                }
                model::DeepOutcome::Stopped { why, taken, evidence } => {
                    put(&mut document, "outcome", s("stopped"));
                    put(&mut document, "stop", s(stop_key(why)));
                    put(&mut document, "taken", Num(taken.to_string()));
                    put(&mut document, "evidence", Num(evidence.to_string()));
                }
            }
            Ok(document.string())
        }
        "plan_set" => {
            let mut book = load(st);
            book.plan_set(&text(args, "plan"))?;
            store(st, &book);
            Ok(with_plan(st, "set").string())
        }
        "plan_advance" => {
            let mut book = load(st);
            let advance = book.plan_advance(text(args, "outcome") == "done")?;
            store(st, &book);
            let mut document = with_plan(st, "advance");
            put(&mut document, "step", Num(advance.index.to_string()));
            put(&mut document, "step_status", s(advance.status.as_str()));
            put(&mut document, "phase", s(advance.phase.as_str()));
            Ok(document.string())
        }
        "plan_replan" => {
            let mut book = load(st);
            book.plan_replan(&text(args, "plan"))?;
            store(st, &book);
            Ok(with_plan(st, "replan").string())
        }
        "supervise_assign" => {
            let mut book = load(st);
            let id = book.supervise_assign(&text(args, "child"), &text(args, "task"))?;
            store(st, &book);
            let mut document = with_supervisor(st, "assign");
            put(&mut document, "id", Num(id.to_string()));
            Ok(document.string())
        }
        "supervise_review" => {
            let mut book = load(st);
            let accept = text(args, "decision") == "accept";
            let retry = book.supervise_review(id_field(args)?, &text(args, "result"), accept, &text(args, "reason"))?;
            store(st, &book);
            let mut document = with_supervisor(st, if accept { "accept" } else { "reject" });
            match retry {
                None => put(&mut document, "retry", Null),
                Some(retry) => {
                    put(&mut document, "retry", retry_json(&retry));
                    if let Some(proposal) = delegate_proposal(&retry) {
                        put(&mut document, "delegate", proposal);
                    }
                }
            }
            Ok(document.string())
        }
        _ => Err("Choose status, select, profile, deep_open, deep_step, plan_set, plan_advance, plan_replan, supervise_assign, or supervise_review".into()),
    }
}

fn delegate_proposal(retry: &model::Retry) -> Option<Json> {
    let index = retry.child.parse::<usize>().ok()?;
    if index >= 64 {
        return None;
    }
    let task = format!(
        "{}\n\nRetry {} for child {}.\nThe previous result was rejected.\nReason: {}",
        retry.task, retry.attempt, retry.child, retry.reason
    );
    if task.len() > 32768 {
        return None;
    }
    let proposal = obj(vec![
        ("tool", s("delegate")),
        (
            "args",
            obj(vec![("agent", Num(index.to_string())), ("task", s(&task))]),
        ),
    ]);
    delegation::validate(&proposal).ok()?;
    Some(proposal)
}

fn retry_json(retry: &model::Retry) -> Json {
    obj(vec![
        ("id", Num(retry.id.to_string())),
        ("child", s(&retry.child)),
        ("task", s(&retry.task)),
        ("reason", s(&retry.reason)),
        ("attempt", Num(retry.attempt.to_string())),
    ])
}

fn status_document(st: &Json) -> Json {
    let book = load(st);
    let mut document = obj(vec![
        ("active", kind_json(book.active())),
        ("conversation", kind_json(book.conversation)),
        ("profile", kind_json(book.profile)),
        ("label", s(&label(st))),
        ("deep", deep_json(&book)),
        ("plan", plan_json(&book)),
        ("supervisor", supervisor_json(&book)),
    ]);
    let raw = text(&harness::active_agent(st), "agent_mode");
    if !raw.is_empty() && model::Kind::parse(&raw).is_none() {
        put(&mut document, "profile_note", s(&format!("The saved profile mode {raw} is not a known mode and is ignored. Other tools are unchanged.")));
    }
    document
}

fn with_deep(st: &Json, event: &str) -> Json {
    let mut document = status_document(st);
    put(&mut document, "event", s(event));
    document
}

fn with_plan(st: &Json, event: &str) -> Json {
    with_deep(st, event)
}

fn with_supervisor(st: &Json, event: &str) -> Json {
    with_deep(st, event)
}

fn kind_json(kind: Option<model::Kind>) -> Json {
    kind.map(|value| s(value.key())).unwrap_or(Null)
}

fn stop_key(why: model::DeepStop) -> &'static str {
    match why {
        model::DeepStop::Evidence => "evidence",
        model::DeepStop::Budget => "budget",
    }
}

fn deep_json(book: &model::Book) -> Json {
    obj(vec![
        ("phase", s(match book.deep.phase {
            model::DeepPhase::Idle => "idle",
            model::DeepPhase::Open => "open",
            model::DeepPhase::Stopped => "stopped",
        })),
        ("stop", book.deep.stop.map(stop_key).map(|value| s(value)).unwrap_or(Null)),
        ("budget", Num(book.deep.budget.to_string())),
        ("taken", Num(book.deep.taken.to_string())),
        ("needed", Num(book.deep.needed.to_string())),
        ("evidence", Num(book.deep.evidence.to_string())),
        (
            "findings",
            Arr(book
                .deep
                .findings
                .iter()
                .map(|finding| obj(vec![("text", s(&finding.text)), ("supports", Bool(finding.supports))]))
                .collect()),
        ),
    ])
}

fn plan_json(book: &model::Book) -> Json {
    obj(vec![
        ("phase", s(book.plan.phase.as_str())),
        (
            "steps",
            Arr(book
                .plan
                .steps
                .iter()
                .map(|step| {
                    obj(vec![
                        ("index", Num(step.index.to_string())),
                        ("text", s(&step.text)),
                        ("status", s(step.status.as_str())),
                    ])
                })
                .collect()),
        ),
    ])
}

fn supervisor_json(book: &model::Book) -> Json {
    obj(vec![
        (
            "assignments",
            Arr(book
                .supervisor
                .assignments
                .iter()
                .map(|item| {
                    obj(vec![
                        ("id", Num(item.id.to_string())),
                        ("child", s(&item.child)),
                        ("task", s(&item.task)),
                        ("status", s(item.status.as_str())),
                        ("attempts", Num(item.attempts.to_string())),
                        ("reason", if item.reason.is_empty() { Null } else { s(&item.reason) }),
                        ("result", if item.result.is_empty() { Null } else { s(&item.result) }),
                    ])
                })
                .collect()),
        ),
        ("retries", Arr(book.supervisor.outbox.iter().map(retry_json).collect())),
    ])
}

fn deep_line(book: &model::Book) -> String {
    match book.deep.phase {
        model::DeepPhase::Idle => "No research loop is open.".into(),
        model::DeepPhase::Open => format!(
            "Open loop: {} steps recorded, {} of {} supporting findings.",
            book.deep.taken, book.deep.evidence, book.deep.needed
        ),
        model::DeepPhase::Stopped => format!(
            "Stopped on {}: {} steps, {} supporting findings. The findings are kept.",
            book.deep.stop.map(stop_key).unwrap_or("budget"),
            book.deep.taken,
            book.deep.evidence
        ),
    }
}

fn plan_lines(book: &model::Book) -> String {
    book.plan
        .steps
        .iter()
        .map(|step| format!("{}. {} [{}]", step.index, step.text, step.status.as_str()))
        .collect::<Vec<_>>()
        .join("\n")
}

fn assignment_lines(book: &model::Book) -> String {
    book.supervisor
        .assignments
        .iter()
        .map(|item| {
            if item.reason.is_empty() {
                format!("{} child {} {} [{}]", item.id, item.child, item.task, item.status.as_str())
            } else {
                format!("{} child {} {} [{}] {}", item.id, item.child, item.task, item.status.as_str(), item.reason)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn load(st: &Json) -> model::Book {
    let current = chat(st);
    let saved = if current == Null { get(st, BOOK) } else { get(&current, BOOK) };
    let mut book = book_from(saved);
    let raw = text(&harness::active_agent(st), "agent_mode");
    book.profile = model::Kind::parse(&raw);
    book
}

fn store(st: &mut Json, book: &model::Book) {
    let document = book_document(book);
    if chat(st) == Null {
        put(st, BOOK, document);
        return;
    }
    let mut current = chat(st);
    put(&mut current, BOOK, document);
    match book.conversation {
        Some(kind) => put(&mut current, "agent_mode", s(kind.key())),
        None => {
            if let Obj(fields) = &mut current {
                fields.remove("agent_mode");
            }
        }
    }
    replace_chat(st, current);
}

fn write_profile(st: &mut Json, mode: &str) -> Result<()> {
    let mut agents = array(st, "agents");
    if agents.is_empty() {
        return Err("Save an agent profile before setting its mode".into());
    }
    let index = interaction::agent_index(st);
    let agent = agents.get_mut(index).ok_or("Agent profile not found")?;
    if mode.is_empty() {
        if let Obj(fields) = agent {
            fields.remove("agent_mode");
        }
    } else {
        put(agent, "agent_mode", s(mode));
    }
    put(st, "agents", Arr(agents));
    Ok(())
}

fn book_document(book: &model::Book) -> Json {
    obj(vec![
        ("conversation", kind_json(book.conversation)),
        ("deep", deep_json(book)),
        ("plan", plan_json(book)),
        ("supervisor", supervisor_json(book)),
    ])
}

fn book_from(value: &Json) -> model::Book {
    let mut book = model::Book::new();
    if !matches!(value, Obj(_)) {
        return book;
    }
    book.conversation = model::Kind::parse(&text(value, "conversation"));
    let deep = get(value, "deep");
    book.deep.phase = match text(deep, "phase").as_str() {
        "open" => model::DeepPhase::Open,
        "stopped" => model::DeepPhase::Stopped,
        _ => model::DeepPhase::Idle,
    };
    book.deep.stop = match text(deep, "stop").as_str() {
        "evidence" => Some(model::DeepStop::Evidence),
        _ => None,
    };
    if book.deep.phase == model::DeepPhase::Stopped && text(deep, "stop") == "budget" {
        book.deep.phase = model::DeepPhase::Open;
    }
    book.deep.budget = number(deep, "budget").min(u32::MAX as usize) as u32;
    book.deep.taken = number(deep, "taken").min(u32::MAX as usize) as u32;
    book.deep.needed = number(deep, "needed").min(model::MAX_BUDGET as usize) as u32;
    book.deep.evidence = number(deep, "evidence").min(u32::MAX as usize) as u32;
    if book.deep.phase == model::DeepPhase::Open && book.deep.needed == 0 {
        book.deep.phase = model::DeepPhase::Idle;
    }
    for finding in array(deep, "findings") {
        let body = text(&finding, "text");
        if body.is_empty() || body.len() > model::MAX_FINDING || body.contains('\0') {
            continue;
        }
        book.deep.findings.push(model::Finding { text: body, supports: boolean(&finding, "supports") });
    }
    let plan = get(value, "plan");
    book.plan.phase = match text(plan, "phase").as_str() {
        "active" => model::PlanPhase::Active,
        "replanning" => model::PlanPhase::Replanning,
        "complete" => model::PlanPhase::Complete,
        _ => model::PlanPhase::Empty,
    };
    for step in array(plan, "steps").into_iter().take(model::MAX_PLAN_TOTAL) {
        let body = text(&step, "text");
        let Some(status) = model::StepStatus::parse(&text(&step, "status")) else { continue };
        let index = number(&step, "index");
        if body.is_empty() || body.len() > model::MAX_STEP_TEXT || index == 0 || index > model::MAX_PLAN_TOTAL {
            continue;
        }
        book.plan.steps.push(model::PlanStep { index: index as u32, text: body, status });
    }
    if book.plan.steps.is_empty() {
        book.plan.phase = model::PlanPhase::Empty;
    }
    let supervisor = get(value, "supervisor");
    let mut next_id = 1u32;
    for item in array(supervisor, "assignments").into_iter().take(model::MAX_ASSIGNMENTS) {
        let Some(status) = model::AssignStatus::parse(&text(&item, "status")) else { continue };
        let child = text(&item, "child");
        let task = text(&item, "task");
        let id = number(&item, "id");
        if child.is_empty() || task.is_empty() || id == 0 || id > u32::MAX as usize {
            continue;
        }
        next_id = next_id.max(id as u32 + 1);
        book.supervisor.assignments.push(model::Assignment {
            id: id as u32,
            child,
            task,
            status,
            attempts: number(&item, "attempts").clamp(1, 10_000) as u32,
            reason: text(&item, "reason"),
            result: text(&item, "result"),
        });
    }
    for item in array(supervisor, "retries").into_iter().take(model::MAX_OUTBOX) {
        let reason = text(&item, "reason");
        let child = text(&item, "child");
        let task = text(&item, "task");
        if reason.is_empty() || child.is_empty() || task.is_empty() {
            continue;
        }
        book.supervisor.outbox.push(model::Retry {
            id: number(&item, "id") as u32,
            child,
            task,
            reason,
            attempt: number(&item, "attempt").max(1) as u32,
        });
    }
    book.supervisor.next_id = next_id;
    book
}

fn required_text(args: &Json, key: &str, max: usize) -> Result<String> {
    let value = get(args, key).text().map_err(|_| format!("Agent mode {key} must be text"))?;
    let value = value.trim();
    if value.is_empty() || value.len() > max || value.contains('\0') {
        return Err(format!("Agent mode {key} must contain 1–{max} bytes"));
    }
    Ok(value.to_string())
}

fn count_field(args: &Json, key: &str, max: u32) -> Result<u32> {
    let raw = match get(args, key) {
        Num(value) | Str(value) => value.as_str(),
        _ => return Err(format!("Agent mode {key} must be a whole number")),
    };
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("Agent mode {key} must be a whole number"));
    }
    let value: u64 = raw.parse().map_err(|_| format!("Agent mode {key} must be a whole number"))?;
    if value == 0 || value > max as u64 {
        return Err(format!("Agent mode {key} must be 1–{max}"));
    }
    Ok(value as u32)
}

fn flag(args: &Json, key: &str) -> Result<bool> {
    match get(args, key) {
        Bool(value) => Ok(*value),
        Str(value) if value == "true" => Ok(true),
        Str(value) if value == "false" => Ok(false),
        _ => Err(format!("Agent mode {key} must be true or false")),
    }
}

fn id_field(args: &Json) -> Result<u32> {
    let raw = match get(args, "id") {
        Num(value) | Str(value) => value.as_str(),
        _ => return Err("Agent mode id must be a whole number".into()),
    };
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("Agent mode id must be a whole number".into());
    }
    let value: u64 = raw.parse().map_err(|_| "Agent mode id must be a whole number".to_string())?;
    if value == 0 || value > u32::MAX as u64 {
        return Err("Agent mode id must be a positive whole number".into());
    }
    Ok(value as u32)
}

#[cfg(test)]
mod wiring_tests {
    use super::*;

    fn call(st: &mut Json, fields: Vec<(&str, Json)>) -> Result<String> {
        execute(st, &obj(fields), false)
    }
    fn find(doc: &str, key: &str) -> Json {
        get(&parse(doc).unwrap(), key).clone()
    }

    #[test]
    fn a_mode_is_selected_reported_and_an_unknown_mode_is_refused() {
        let mut st = obj(vec![]);
        let status = call(&mut st, vec![("action", s("select")), ("mode", s("deep"))]).unwrap();
        assert!(status.to_ascii_lowercase().contains("deep"));
        let again = call(&mut st, vec![("action", s("status"))]).unwrap();
        assert!(again.to_ascii_lowercase().contains("deep"));
        assert!(call(&mut st, vec![("action", s("select")), ("mode", s("turbo"))]).is_err());
    }

    #[test]
    fn a_plan_is_set_and_advanced_through_the_tool() {
        let mut st = obj(vec![]);
        call(&mut st, vec![("action", s("select")), ("mode", s("plan_execute"))]).unwrap();
        let set = call(&mut st, vec![("action", s("plan_set")), ("plan", s("1. Read the file\n2. Summarize it"))]).unwrap();
        assert!(set.contains("Read the file"));
        let advanced = call(&mut st, vec![("action", s("plan_advance")), ("outcome", s("done"))]).unwrap();
        assert!(advanced.contains("Summarize it"));
        assert!(call(&mut st, vec![("action", s("plan_advance")), ("outcome", s("maybe"))]).is_err());
    }

    #[test]
    fn the_tool_classifies_status_as_read_only() {
        assert!(harness_rules::readonly(TOOL, &obj(vec![("action", s("status"))])));
        assert!(!harness_rules::readonly(TOOL, &obj(vec![("action", s("plan_set"))])));
    }

    #[test]
    fn the_tool_does_not_prompt_in_yolo_and_still_follows_the_selected_mode() {
        let pending = obj(vec![("tool", s(TOOL)), ("args", obj(vec![("action", s("select")), ("mode", s("deep"))]))]);
        let yolo = obj(vec![("permission_mode", s("yolo"))]);
        assert!(!harness_rules::review_required(&yolo, &pending));
        assert!(permissions::stands_down(&yolo, &pending));
        let review = obj(vec![("permission_mode", s("review"))]);
        assert!(!harness_rules::review_required(&review, &pending));
        assert!(!permissions::stands_down(&review, &pending));
    }
}

