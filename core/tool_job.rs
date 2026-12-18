//! Bounded job on the current run.
//!
//! The job is stored on `task_run` and projected by the run book. Poll it with
//! the run-book reads. Stop it with `kill_work` for that id. The active run's
//! phase is left alone. This module does not open a pending review or an ask.

use super::*;

#[path = "tool_job_model.rs"]
mod model;

pub(super) const TOOL: &str = "tool_job";
pub(super) const REFERENCE: &str = "tool_job(action,...) attaches a bounded job to the current run. The job is a row of that run, so list_worker_traces, get_worker_output, get_worker_trace, and search_all_worker_traces read it, and kill_work stops that id without changing the active run. action start takes task and optional bound (maximum output bytes, 1-4096, default 1024) and steps (1-32, default 4). Start performs one bounded slice and leaves the job running until the step limit or the byte bound is met. action step advances one slice. action finish marks a running job done. action poll reads one job and does not write. A done job is not cancelable. The call does not create a pending review or an ask dialog.";

pub(super) fn read_only(args: &Json) -> bool {
    text(args, "action") == "poll"
}

pub(super) fn validate(args: &Json) -> Result<()> {
    parsed(args)?;
    Ok(())
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    let request = parsed(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    if get(st, "task_run") == &Null {
        return Err("A tool job is part of the current run".into());
    }
    let mut jobs = stored_jobs(get(st, "task_run"));
    let document = match request {
        Request::Start { task, bound, steps } => {
            let job = model::admit(&jobs, &task, bound, steps)?;
            jobs.push(job.clone());
            write_jobs(st, &jobs);
            job_document(&job)
        }
        Request::Step { id } => {
            let job = jobs.iter_mut().find(|job| job.id == id).ok_or_else(|| format!("No job has the id {id}"))?;
            model::advance(job)?;
            let document = job_document(job);
            write_jobs(st, &jobs);
            document
        }
        Request::Finish { id } => {
            let job = jobs.iter_mut().find(|job| job.id == id).ok_or_else(|| format!("No job has the id {id}"))?;
            model::finish(job)?;
            let document = job_document(job);
            write_jobs(st, &jobs);
            document
        }
        Request::Poll { id } => {
            let job = jobs.iter().find(|job| job.id == id).ok_or_else(|| format!("No job has the id {id}"))?;
            job_document(job)
        }
    };
    Ok(document.string())
}

enum Request {
    Start { task: String, bound: usize, steps: usize },
    Step { id: String },
    Finish { id: String },
    Poll { id: String },
}

fn parsed(args: &Json) -> Result<Request> {
    let Obj(fields) = args else {
        return Err("Job arguments must be an object".into());
    };
    let action = text(args, "action");
    let allowed: &[&str] = match action.as_str() {
        "start" => &["action", "task", "bound", "steps"],
        "step" | "finish" | "poll" => &["action", "id"],
        _ => return Err("Choose start, step, finish, or poll for the job".into()),
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected job arguments".into());
    }
    Ok(match action.as_str() {
        "start" => Request::Start {
            task: task_of(args)?,
            bound: optional_count(args, "bound", model::DEFAULT_BOUND, model::MAX_BOUND)?,
            steps: optional_count(args, "steps", model::DEFAULT_STEPS, model::MAX_STEPS)?,
        },
        "step" => Request::Step { id: id_of(args)? },
        "finish" => Request::Finish { id: id_of(args)? },
        "poll" => Request::Poll { id: id_of(args)? },
        _ => return Err("Choose start, step, finish, or poll for the job".into()),
    })
}

fn task_of(args: &Json) -> Result<String> {
    let raw = get(args, "task").text().map_err(|_| "Job task must be text".to_string())?;
    let task = raw.trim();
    if task.is_empty() || task.len() > model::MAX_TASK || task.chars().any(char::is_control) {
        return Err(format!("Job task must contain 1–{} bytes and no control characters", model::MAX_TASK));
    }
    Ok(task.to_string())
}

fn id_of(args: &Json) -> Result<String> {
    let raw = get(args, "id").text().map_err(|_| "Job id must be text".to_string())?;
    let id = raw.trim();
    if id.is_empty() || id.len() > 128 || id.chars().any(char::is_control) {
        return Err("Job id must contain 1–128 bytes and no control characters".into());
    }
    Ok(id.to_string())
}

fn optional_count(args: &Json, key: &str, default: usize, max: usize) -> Result<usize> {
    if get(args, key) == &Null {
        return Ok(default);
    }
    let raw = match get(args, key) {
        Num(value) | Str(value) => value.as_str(),
        _ => return Err(format!("Job {key} must be an integer")),
    };
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("Job {key} must be an integer"));
    }
    let value: usize = raw.parse().map_err(|_| format!("Job {key} must be an integer"))?;
    if !(1..=max).contains(&value) {
        return Err(format!("Job {key} must be 1–{max}"));
    }
    Ok(value)
}

fn stored_jobs(run: &Json) -> Vec<model::Job> {
    array(run, "jobs")
        .into_iter()
        .filter_map(|row| {
            let id = text(&row, "id");
            if id.is_empty() {
                return None;
            }
            let status = text(&row, "status");
            Some(model::Job {
                id,
                status: if status.is_empty() { "running".into() } else { status },
                task: text(&row, "task"),
                output: text(&row, "output"),
                bound: number(&row, "bound").max(1),
                steps_done: number(&row, "steps_done"),
                step_limit: number(&row, "step_limit").max(1),
                started: text(&row, "started"),
                updated: text(&row, "updated"),
                events: array(&row, "events")
                    .into_iter()
                    .map(|event| model::Note {
                        kind: text(&event, "kind"),
                        text: text(&event, "text"),
                        at: text(&event, "at"),
                    })
                    .collect(),
            })
        })
        .collect()
}

fn job_json(job: &model::Job) -> Json {
    let events = job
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
        ("id", s(&job.id)),
        ("status", s(&job.status)),
        ("task", s(&job.task)),
        ("output", s(&job.output)),
        ("bound", Num(job.bound.to_string())),
        ("steps_done", Num(job.steps_done.to_string())),
        ("step_limit", Num(job.step_limit.to_string())),
        ("started", s(&job.started)),
        ("updated", s(&job.updated)),
        ("events", Arr(events)),
    ])
}

fn write_jobs(st: &mut Json, jobs: &[model::Job]) {
    let mut run = get(st, "task_run").clone();
    put(&mut run, "jobs", Arr(jobs.iter().map(job_json).collect()));
    put(st, "task_run", run);
}

fn job_document(job: &model::Job) -> Json {
    obj(vec![
        ("id", s(&job.id)),
        ("status", s(&job.status)),
        ("output", s(&job.output)),
        ("bound", Num(job.bound.to_string())),
        ("steps_done", Num(job.steps_done.to_string())),
        ("step_limit", Num(job.step_limit.to_string())),
        ("pending", Bool(false)),
        ("ask", Bool(false)),
    ])
}




