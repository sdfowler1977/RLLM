//! Reads of the live run book, and a stop of one named work id.
//!
//! The typed model projects `task_run`, `delegation_stack`, and `consult_batch`.
//! Jobs stored on the current run are rows of that same book.
//! It does not keep a second registry. `kill_work` stops the named id.
//! The active run goes through `run_steer` action `interrupt`. A parallel lane
//! that is not the live index is marked interrupted in `consult_batch`, and the
//! active run keeps its phase. A finished or suspended id is not cancelable.
//! The call does not set pending or an ask dialog. Risk labels stay on the
//! advisory check that already runs for every tool. This module does not turn
//! a label into an error or a prompt.

use super::*;

#[path = "work_trace_model.rs"]
mod model;

pub(super) const LIST: &str = "list_worker_traces";
pub(super) const OUTPUT: &str = "get_worker_output";
pub(super) const TRACE: &str = "get_worker_trace";
pub(super) const SEARCH: &str = "search_all_worker_traces";
pub(super) const KILL: &str = "kill_work";

pub(super) const LIST_REFERENCE: &str = "list_worker_traces(limit?) lists live runs and lanes from the current task, the delegation stack, and parallel lanes. Each row has id, status, started, and updated. Started and updated are clocks already stored on the run. The call does not write a second registry. The page is capped and reports the total and whether it was cut.";
pub(super) const OUTPUT_REFERENCE: &str = "get_worker_output(id, limit?) returns the captured output for one live work id. Lane output is preferred. Otherwise the last trail step is used. The text is capped. The result reports the full byte count and whether the text was cut.";
pub(super) const TRACE_REFERENCE: &str = "get_worker_trace(id, limit?) returns the newest retained steps for one live work id. Each step has kind, text, and at. Step text is capped. The result reports how many steps exist and whether the page was cut.";
pub(super) const SEARCH_REFERENCE: &str = "search_all_worker_traces(query, field?, limit?) finds a substring across live work ids, status, output, task, started, updated, and step text. field limits the match to one of those names. The hit count is capped and reports the match total and whether the page was cut.";
pub(super) const KILL_REFERENCE: &str = "kill_work(id) stops the named work id. The active run, the live parallel lane or the active task when no lane is live, is stopped through the existing interrupt and the transcript stays. A parallel lane that is not the live run is marked interrupted in the batch, and the active run keeps its phase. A finished or suspended id is not cancelable and does not pause another run. The result status is that id after the call. The call does not create a pending review or an ask dialog.";

const STORED_TEXT: usize = 8192;

pub(super) fn known(name: &str) -> bool {
    matches!(name, LIST | OUTPUT | TRACE | SEARCH | KILL)
}

pub(super) fn read_only(name: &str) -> bool {
    matches!(name, LIST | OUTPUT | TRACE | SEARCH)
}

pub(super) fn validate(tool: &str, args: &Json) -> Result<()> {
    let allowed: &[&str] = match tool {
        LIST => &["limit"],
        OUTPUT | TRACE => &["id", "limit"],
        SEARCH => &["query", "field", "limit"],
        KILL => &["id"],
        _ => return Err("Unknown work trace tool".into()),
    };
    let Obj(fields) = args else {
        return Err("Work trace arguments must be an object".into());
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected work trace arguments".into());
    }
    if tool != LIST {
        if tool == SEARCH {
            query_of(args)?;
            field_of(args)?;
        } else {
            id_of(args)?;
        }
    }
    limit_of(args)?;
    Ok(())
}

pub(super) fn check(_st: &Json, tool: &str, args: &Json) -> Result<()> {
    validate(tool, args)
}

pub(super) fn execute(st: &mut Json, tool: &str, args: &Json, model_flag: bool) -> Result<String> {
    validate(tool, args)?;
    let book = project(st);
    let mode = mode_of(st);
    let limit = limit_of(args)?;
    let document = match tool {
        LIST => list_document(&book.list(limit)),
        OUTPUT => output_document(&book.output(&id_of(args)?, limit)?),
        TRACE => trace_document(&book.trace(&id_of(args)?, limit)?),
        SEARCH => {
            let query = query_of(args)?;
            let field = field_of(args)?;
            search_document(&book.search(&query, field.as_deref(), limit)?)
        }
        KILL => kill_document(st, &book, &id_of(args)?, mode, model_flag)?,
        _ => return Err("Unknown work trace tool".into()),
    };
    Ok(document.string())
}

fn mode_of(st: &Json) -> model::Mode {
    model::Mode::parse(&text(st, "permission_mode"))
}

fn id_of(args: &Json) -> Result<String> {
    let raw = get(args, "id").text().map_err(|_| "Work id must be text")?;
    let id = raw.trim();
    model::check_id(id)?;
    Ok(id.to_string())
}

fn query_of(args: &Json) -> Result<String> {
    let raw = get(args, "query").text().map_err(|_| "Search query must be text")?;
    let query = raw.trim();
    model::check_query(query)?;
    Ok(query.to_string())
}

fn field_of(args: &Json) -> Result<Option<String>> {
    if get(args, "field") == &Null {
        return Ok(None);
    }
    let raw = get(args, "field").text().map_err(|_| "Search field must be text")?;
    let name = raw.trim();
    if !model::known_field(name) {
        return Err("Search field must be id, status, output, task, event, started, or updated".into());
    }
    Ok(Some(name.to_string()))
}

fn limit_of(args: &Json) -> Result<Option<usize>> {
    if get(args, "limit") == &Null {
        return Ok(None);
    }
    let raw = match get(args, "limit") {
        Num(value) | Str(value) => value.as_str(),
        _ => return Err("limit must be an integer".into()),
    };
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("limit must be an integer".into());
    }
    raw.parse::<usize>().map(Some).map_err(|_| "limit must be an integer".to_string())
}

fn clip_store(value: &str) -> String {
    if value.len() <= STORED_TEXT {
        return value.to_string();
    }
    let end = value.floor_char_boundary(STORED_TEXT);
    value[..end].to_string()
}

fn observation_body(row: &Json) -> String {
    let mut parts = Vec::new();
    for key in ["outcome", "phase", "model"] {
        let value = text(row, key);
        if !value.is_empty() {
            parts.push(value);
        }
    }
    parts.join(" ")
}

fn from_run(id: &str, run: &Json, status: &str, notes: &[&str]) -> model::Work {
    let mut events = Vec::new();
    let mut started = String::new();
    let mut updated = String::new();
    for row in array(run, "observations") {
        let at = text(&row, "id");
        if started.is_empty() && !at.is_empty() {
            started = at.clone();
        }
        if !at.is_empty() {
            updated = at.clone();
        }
        let body = observation_body(&row);
        if body.is_empty() && at.is_empty() {
            continue;
        }
        events.push(model::Event {
            kind: "observation".into(),
            text: clip_store(&body),
            at,
        });
    }
    let mut output = String::new();
    let mut output_bytes = 0usize;
    for message in array(run, "tool_trail") {
        let content = text(&message, "content");
        if content.is_empty() {
            continue;
        }
        let role = text(&message, "role");
        let body = if role.is_empty() {
            content
        } else {
            format!("{role}: {content}")
        };
        output_bytes = body.len();
        output = clip_store(&body);
        events.push(model::Event {
            kind: "step".into(),
            text: clip_store(&body),
            at: String::new(),
        });
    }
    for note in notes {
        if note.is_empty() {
            continue;
        }
        events.push(model::Event {
            kind: "note".into(),
            text: clip_store(note),
            at: String::new(),
        });
    }
    let event_total = events.len();
    if events.len() > model::MAX_EVENTS {
        events = events.split_off(events.len() - model::MAX_EVENTS);
    }
    let task = clip_store(&text(run, "task"));
    model::Work {
        id: id.to_string(),
        status: status.to_string(),
        started,
        updated,
        output,
        output_bytes,
        task,
        events,
        event_total,
        stoppable: model::stoppable(status),
    }
}

fn apply_captured(work: &mut model::Work, lane: &Json) {
    for key in ["output", "reply", "error"] {
        let value = text(lane, key);
        if value.is_empty() {
            continue;
        }
        work.output_bytes = value.len();
        work.output = clip_store(&value);
        return;
    }
}

fn apply_clock(work: &mut model::Work, record: &Json) {
    let at = text(record, "id");
    if at.is_empty() {
        return;
    }
    if work.started.is_empty() {
        work.started = at.clone();
    }
    if work.updated.is_empty() {
        work.updated = at;
    }
}

fn project(st: &Json) -> model::Book {
    let mut works = Vec::new();
    let stack = array(st, "delegation_stack");
    let chat = text(st, "active");
    for (index, frame) in stack.iter().enumerate() {
        let run = get(frame, "run");
        if run == &Null {
            continue;
        }
        let id = format!("task:{chat}:depth:{index}");
        works.push(from_run(&id, run, "suspended", &[]));
    }
    let batch = get(st, "consult_batch");
    let batch_id = text(batch, "id");
    let live_lane = boolean(st, "parallel_lane") && !batch_id.is_empty() && get(st, "task_run") != &Null;
    let live_index = number(st, "parallel_lane_index");
    let notes = steer_notes(st);
    let note_refs: Vec<&str> = notes.iter().map(String::as_str).collect();
    let interrupted = text(get(st, "run_steer"), "phase") == "interrupted";
    if batch != &Null && !batch_id.is_empty() {
        for (index, lane) in array(batch, "lanes").into_iter().enumerate() {
            let id = format!("{batch_id}:{index}");
            let use_live = live_lane && index == live_index;
            let status = {
                let status = text(&lane, "status");
                if interrupted && use_live {
                    "interrupted".to_string()
                } else if status.is_empty() {
                    "running".to_string()
                } else {
                    status
                }
            };
            let run = if use_live { get(st, "task_run") } else { get(&lane, "run") };
            let mut work = if run != &Null {
                from_run(&id, run, &status, if use_live { &note_refs } else { &[] })
            } else {
                model::Work::new(&id, &status)
            };
            if run == &Null {
                work.task = clip_store(&text(&lane, "task"));
            }
            apply_captured(&mut work, &lane);
            apply_clock(&mut work, get(&lane, "request_record"));
            if use_live {
                apply_clock(&mut work, get(st, "request_record"));
                if interrupted {
                    work.status = "interrupted".into();
                    work.stoppable = true;
                }
            }
            works.push(work);
        }
    }
    if get(st, "task_run") != &Null && !live_lane {
        let id = format!("task:{chat}:depth:{}", stack.len());
        let status = if interrupted { "interrupted" } else { "running" };
        let mut work = from_run(&id, get(st, "task_run"), status, &note_refs);
        apply_clock(&mut work, get(st, "request_record"));
        if interrupted {
            work.status = "interrupted".into();
            work.stoppable = true;
        }
        works.push(work);
    }
    push_jobs(&mut works, get(st, "task_run"));
    model::Book { works }
}

fn push_jobs(works: &mut Vec<model::Work>, run: &Json) {
    if run == &Null {
        return;
    }
    for job in array(run, "jobs") {
        let id = text(&job, "id");
        if id.is_empty() {
            continue;
        }
        let status = text(&job, "status");
        let status = if status.is_empty() { "running" } else { status.as_str() };
        let mut work = model::Work::new(&id, status);
        work.task = clip_store(&text(&job, "task"));
        let output = text(&job, "output");
        work.output_bytes = output.len();
        work.output = clip_store(&output);
        work.started = text(&job, "started");
        work.updated = text(&job, "updated");
        for event in array(&job, "events") {
            work.push_event(&text(&event, "kind"), clip_store(&text(&event, "text")), &text(&event, "at"));
        }
        works.push(work);
    }
}

fn steer_notes(st: &Json) -> Vec<String> {
    array(get(st, "run_steer"), "notes")
        .into_iter()
        .filter_map(|note| note.text().ok().map(|value| value.to_string()))
        .collect()
}

fn list_document(page: &model::ListPage) -> Json {
    let works = page
        .works
        .iter()
        .map(|row| {
            obj(vec![
                ("id", s(&row.id)),
                ("status", s(&row.status)),
                ("started", s(&row.started)),
                ("updated", s(&row.updated)),
            ])
        })
        .collect();
    obj(vec![
        ("works", Arr(works)),
        ("total", Num(page.total.to_string())),
        ("truncated", Bool(page.truncated)),
    ])
}

fn output_document(page: &model::OutputPage) -> Json {
    obj(vec![
        ("id", s(&page.id)),
        ("status", s(&page.status)),
        ("output", s(&page.output)),
        ("bytes", Num(page.bytes.to_string())),
        ("truncated", Bool(page.truncated)),
    ])
}

fn trace_document(page: &model::TracePage) -> Json {
    let events = page
        .events
        .iter()
        .map(|event| {
            obj(vec![
                ("kind", s(&event.kind)),
                ("text", s(&event.text)),
                ("at", s(&event.at)),
            ])
        })
        .collect();
    obj(vec![
        ("id", s(&page.id)),
        ("status", s(&page.status)),
        ("started", s(&page.started)),
        ("updated", s(&page.updated)),
        ("events", Arr(events)),
        ("total", Num(page.total.to_string())),
        ("truncated", Bool(page.truncated)),
    ])
}

fn search_document(page: &model::SearchPage) -> Json {
    let hits = page
        .hits
        .iter()
        .map(|hit| {
            obj(vec![
                ("id", s(&hit.id)),
                ("field", s(&hit.field)),
                ("excerpt", s(&hit.excerpt)),
            ])
        })
        .collect();
    obj(vec![
        ("hits", Arr(hits)),
        ("total", Num(page.total.to_string())),
        ("truncated", Bool(page.truncated)),
    ])
}

enum Class {
    Active,
    Lane(usize),
    Suspended,
    Job,
    Elsewhere,
}

/// The same id order `project` uses, so the stop hits the row the book named.
fn classify(st: &Json, id: &str) -> Class {
    let stack = array(st, "delegation_stack");
    let chat = text(st, "active");
    for (index, frame) in stack.iter().enumerate() {
        if get(frame, "run") == &Null {
            continue;
        }
        if id == format!("task:{chat}:depth:{index}") {
            return Class::Suspended;
        }
    }
    let batch = get(st, "consult_batch");
    let batch_id = text(batch, "id");
    let live_lane = boolean(st, "parallel_lane") && !batch_id.is_empty() && get(st, "task_run") != &Null;
    let live_index = number(st, "parallel_lane_index");
    if batch != &Null && !batch_id.is_empty() {
        for (index, _) in array(batch, "lanes").iter().enumerate() {
            if id == format!("{batch_id}:{index}") {
                if live_lane && index == live_index {
                    return Class::Active;
                }
                return Class::Lane(index);
            }
        }
    }
    if get(st, "task_run") != &Null && !live_lane {
        let active_id = format!("task:{chat}:depth:{}", stack.len());
        if id == active_id {
            return Class::Active;
        }
    }
    if array(get(st, "task_run"), "jobs").iter().any(|job| text(job, "id") == id) {
        return Class::Job;
    }
    Class::Elsewhere
}

fn mark_job_interrupted(st: &mut Json, id: &str) -> bool {
    let mut run = get(st, "task_run").clone();
    if run == Null {
        return false;
    }
    let mut jobs = array(&run, "jobs");
    let mut found = false;
    for job in &mut jobs {
        if text(job, "id") == id {
            put(job, "status", s("interrupted"));
            found = true;
        }
    }
    if found {
        put(&mut run, "jobs", Arr(jobs));
        put(st, "task_run", run);
    }
    found
}

fn release_lane_seat(st: &mut Json, lane: &mut Json) {
    let id = get(lane, "route_seat_id").clone();
    if let Num(raw) = id {
        if let Ok(parsed) = raw.parse::<u64>() {
            if harness_rules::release_model_seat(st, parsed) {
                put(st, "harness_route_seat_released", Bool(true));
            }
        }
    }
    put(lane, "route_seat_id", Null);
}

fn mark_lane_interrupted(st: &mut Json, index: usize) {
    let mut batch = get(st, "consult_batch").clone();
    let mut lanes = array(&batch, "lanes");
    if let Some(lane) = lanes.get_mut(index) {
        release_lane_seat(st, lane);
        put(lane, "status", s("interrupted"));
    }
    put(&mut batch, "lanes", Arr(lanes));
    put(st, "consult_batch", batch);
}

fn kill_document(st: &mut Json, book: &model::Book, id: &str, mode: model::Mode, model_flag: bool) -> Result<Json> {
    let stop = book.kill(id, mode)?;
    let mut recorded = Null;
    let touched = if stop.outcome == model::INTERRUPT_ACTION {
        match classify(st, id) {
            Class::Active => {
                let args = obj(vec![("action", s(model::INTERRUPT_ACTION))]);
                let text = interrupt_steer::execute(st, &args, model_flag)?;
                recorded = s(&text);
                true
            }
            Class::Lane(index) => {
                mark_lane_interrupted(st, index);
                true
            }
            Class::Job => mark_job_interrupted(st, id),
            Class::Suspended | Class::Elsewhere => false,
        }
    } else {
        false
    };
    let after = project(st);
    let prior = book.works.iter().find(|work| work.id == id).map(|work| work.status.clone());
    let status = after
        .works
        .iter()
        .find(|work| work.id == id)
        .map(|work| work.status.clone())
        .or(prior)
        .unwrap_or_default();
    let stopped = touched && status == "interrupted";
    let outcome = if stopped { model::INTERRUPT_ACTION } else { "not_cancelable" };
    let via = if stopped { model::INTERRUPT_ACTION } else { "" };
    Ok(obj(vec![
        ("id", s(&stop.id)),
        ("status", s(&status)),
        ("outcome", s(outcome)),
        ("via", s(via)),
        ("pending", Bool(false)),
        ("ask", Bool(false)),
        ("kept_events", Num(stop.kept_events.to_string())),
        ("recorded", recorded),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lane(status: &str, task: &str) -> Json {
        obj(vec![
            ("status", s(status)),
            ("task", s(task)),
            ("output", s("")),
            ("run", obj(vec![("task", s(task)), ("tool_trail", Arr(vec![]))])),
        ])
    }

    fn phase_of(st: &Json) -> String {
        text(get(st, "run_steer"), "phase")
    }

    fn lane_status(st: &Json, index: usize) -> String {
        text(&array(get(st, "consult_batch"), "lanes")[index], "status")
    }

    #[test]
    fn per_id_stop() {
        let mut st = obj(vec![
            ("permission_mode", s("yolo")),
            ("active", s("c1")),
            ("parallel_lane", Bool(true)),
            ("parallel_lane_index", Num("0".into())),
            ("task_run", obj(vec![("task", s("Live lane task")), ("tool_trail", Arr(vec![]))])),
            ("run_steer", obj(vec![
                ("phase", s("running")),
                ("active", Bool(true)),
                ("notes", Arr(vec![])),
                ("transcript_len", Num("1".into())),
            ])),
            ("consult_batch", obj(vec![
                ("id", s("batch-7")),
                ("lanes", Arr(vec![
                    lane("active", "Live lane task"),
                    lane("waiting", "Waiting lane task"),
                    lane("done", "Finished lane task"),
                ])),
            ])),
            ("delegation_stack", Arr(vec![obj(vec![
                ("run", obj(vec![("task", s("Parent task")), ("tool_trail", Arr(vec![]))])),
            ])])),
            ("chats", Arr(vec![obj(vec![
                ("id", s("c1")),
                ("messages", Arr(vec![obj(vec![("role", s("user")), ("content", s("Live lane task"))])])),
            ])])),
        ]);

        let waiting = execute(&mut st, KILL, &obj(vec![("id", s("batch-7:1"))]), false).unwrap();
        assert!(waiting.contains("\"id\":\"batch-7:1\""), "{waiting}");
        assert!(waiting.contains("\"status\":\"interrupted\""), "{waiting}");
        assert!(waiting.contains("\"outcome\":\"interrupt\""), "{waiting}");
        assert!(waiting.contains("\"recorded\":null"), "{waiting}");
        assert!(waiting.contains("\"pending\":false"), "{waiting}");
        assert!(waiting.contains("\"ask\":false"), "{waiting}");
        assert_eq!(lane_status(&st, 1), "interrupted");
        assert_eq!(lane_status(&st, 0), "active");
        assert_eq!(lane_status(&st, 2), "done");
        assert_eq!(phase_of(&st), "running");
        assert_eq!(text(get(&st, "task_run"), "task"), "Live lane task");
        assert_eq!(get(&st, "pending"), &Null);
        assert!(text(&st, "dialog").is_empty());

        let finished = execute(&mut st, KILL, &obj(vec![("id", s("batch-7:2"))]), false).unwrap();
        assert!(finished.contains("\"status\":\"done\""), "{finished}");
        assert!(finished.contains("\"outcome\":\"not_cancelable\""), "{finished}");
        assert!(!finished.contains("\"status\":\"interrupted\""), "{finished}");
        assert_eq!(lane_status(&st, 2), "done");
        assert_eq!(phase_of(&st), "running");

        let suspended = execute(&mut st, KILL, &obj(vec![("id", s("task:c1:depth:0"))]), false).unwrap();
        assert!(suspended.contains("\"status\":\"suspended\""), "{suspended}");
        assert!(suspended.contains("\"outcome\":\"not_cancelable\""), "{suspended}");
        assert!(!suspended.contains("\"status\":\"interrupted\""), "{suspended}");
        assert_eq!(phase_of(&st), "running");
        assert_eq!(text(get(&array(&st, "delegation_stack")[0], "run"), "task"), "Parent task");

        let missing = execute(&mut st, KILL, &obj(vec![("id", s("missing-id"))]), false);
        assert!(missing.unwrap_err().contains("not in the current book"));
        assert_eq!(phase_of(&st), "running");
        assert_eq!(lane_status(&st, 1), "interrupted");

        let active = execute(&mut st, KILL, &obj(vec![("id", s("batch-7:0"))]), false).unwrap();
        assert!(active.contains("\"id\":\"batch-7:0\""), "{active}");
        assert!(active.contains("\"status\":\"interrupted\""), "{active}");
        assert!(active.contains("\"outcome\":\"interrupt\""), "{active}");
        assert!(active.contains("interrupted"), "{active}");
        assert_eq!(phase_of(&st), "interrupted");
        assert_eq!(lane_status(&st, 0), "active");
        assert_eq!(lane_status(&st, 1), "interrupted");
        assert_eq!(text(get(&st, "task_run"), "task"), "Live lane task");
        assert_eq!(get(&st, "pending"), &Null);
        assert!(text(&st, "dialog").is_empty());

        let mut solo = obj(vec![
            ("permission_mode", s("yolo")),
            ("active", s("c1")),
            ("task_run", obj(vec![("task", s("Solo task")), ("tool_trail", Arr(vec![]))])),
            ("run_steer", obj(vec![
                ("phase", s("running")),
                ("active", Bool(true)),
                ("notes", Arr(vec![])),
                ("transcript_len", Num("1".into())),
            ])),
            ("delegation_stack", Arr(vec![])),
            ("chats", Arr(vec![obj(vec![
                ("id", s("c1")),
                ("messages", Arr(vec![])),
            ])])),
        ]);
        let solo_stop = execute(&mut solo, KILL, &obj(vec![("id", s("task:c1:depth:0"))]), false).unwrap();
        assert!(solo_stop.contains("\"status\":\"interrupted\""), "{solo_stop}");
        assert_eq!(phase_of(&solo), "interrupted");
        assert_eq!(text(get(&solo, "task_run"), "task"), "Solo task");
        assert_eq!(get(&solo, "pending"), &Null);

        let proposal = obj(vec![
            ("tool", s(KILL)),
            ("args", obj(vec![("id", s("batch-7:1"))])),
        ]);
        let mut mode_state = obj(vec![("permission_mode", s("yolo"))]);
        assert!(super::super::permissions::stands_down(&mode_state, &proposal));
        put(&mut mode_state, "permission_mode", s("review"));
        assert!(!super::super::permissions::stands_down(&mode_state, &proposal));
        put(&mut mode_state, "permission_mode", s("limited"));
        assert!(!super::super::permissions::stands_down(&mode_state, &proposal));
        assert!(model::stands_down(model::Mode::Yolo, true));
        assert!(!model::stands_down(model::Mode::Limited, true));
        assert!(!model::stands_down(model::Mode::Review, true));
    }
}
