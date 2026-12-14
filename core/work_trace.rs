//! Reads of the live run book, and a stop that calls the existing interrupt.
//!
//! The typed model projects `task_run`, `delegation_stack`, and `consult_batch`.
//! It does not keep a second registry. `kill_work` on a stoppable id calls
//! `run_steer` action `interrupt` and returns that recorded outcome. The call
//! does not set pending or an ask dialog. Risk labels stay on the advisory
//! check that already runs for every tool. This module does not turn a label
//! into an error or a prompt.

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
pub(super) const KILL_REFERENCE: &str = "kill_work(id) asks the existing interrupt to stop one active work id and returns that recorded outcome. The transcript stays. A finished or suspended id is not cancelable and does not interrupt a different run. The call does not create a pending review or an ask dialog.";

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
    model::Book { works }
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

fn kill_document(st: &mut Json, book: &model::Book, id: &str, mode: model::Mode, model_flag: bool) -> Result<Json> {
    let stop = book.kill(id, mode)?;
    let recorded = if stop.via == model::INTERRUPT_ACTION {
        let args = obj(vec![("action", s(model::INTERRUPT_ACTION))]);
        let text = interrupt_steer::execute(st, &args, model_flag)?;
        s(&text)
    } else {
        Null
    };
    Ok(obj(vec![
        ("id", s(&stop.id)),
        ("status", s(&stop.status)),
        ("outcome", s(&stop.outcome)),
        ("via", s(&stop.via)),
        ("pending", Bool(false)),
        ("ask", Bool(false)),
        ("kept_events", Num(stop.kept_events.to_string())),
        ("recorded", recorded),
    ]))
}
