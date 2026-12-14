//! Bounded job attached to the current run.
//!
//! The job is not a second book. Status words match the run book: `running`
//! can be stopped, `done` cannot. Each step copies a fixed slice. Output stops
//! at the byte bound. The step limit or the byte bound marks the job done.
//! Nothing here opens a pending review or an ask.

pub const MAX_JOBS: usize = 32;
pub const MAX_LIVE: usize = 8;
pub const MAX_BOUND: usize = 4096;
pub const MAX_STEPS: usize = 32;
pub const MAX_TASK: usize = 1024;
pub const STEP_BYTES: usize = 64;
pub const DEFAULT_BOUND: usize = 1024;
pub const DEFAULT_STEPS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Review,
    Limited,
    Yolo,
}

impl Mode {
    pub fn parse(value: &str) -> Self {
        match value {
            "yolo" => Self::Yolo,
            "limited" => Self::Limited,
            _ => Self::Review,
        }
    }
}

/// Same branch as the product permission check for a tool with no review path.
pub fn stands_down(mode: Mode, mutating: bool) -> bool {
    match mode {
        Mode::Yolo => true,
        Mode::Limited => !mutating,
        Mode::Review => false,
    }
}

pub fn live_status(status: &str) -> bool {
    matches!(status, "running" | "queued" | "waiting")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub kind: String,
    pub text: String,
    pub at: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub id: String,
    pub status: String,
    pub task: String,
    pub output: String,
    pub bound: usize,
    pub steps_done: usize,
    pub step_limit: usize,
    pub started: String,
    pub updated: String,
    pub events: Vec<Note>,
}

pub fn take_slice(task: &str, already: usize, room: usize) -> String {
    if room == 0 || already >= task.len() {
        return String::new();
    }
    let start = task.floor_char_boundary(already.min(task.len()));
    let mut end = start.saturating_add(room).min(task.len());
    end = task.floor_char_boundary(end);
    if end < start {
        end = start;
    }
    task[start..end].to_string()
}

pub fn advance(job: &mut Job) -> Result<(), String> {
    if !live_status(&job.status) {
        return Err("The job is finished".into());
    }
    let room = job.bound.saturating_sub(job.output.len());
    let slice = take_slice(&job.task, job.output.len(), STEP_BYTES.min(room));
    job.output.push_str(&slice);
    job.steps_done = job.steps_done.saturating_add(1);
    job.updated = job.steps_done.to_string();
    job.events.push(Note {
        kind: "step".into(),
        text: slice,
        at: job.updated.clone(),
    });
    if job.steps_done >= job.step_limit || job.output.len() >= job.bound {
        job.status = "done".into();
    }
    Ok(())
}

pub fn admit(existing: &[Job], task: &str, bound: usize, step_limit: usize) -> Result<Job, String> {
    if task.is_empty() || task.len() > MAX_TASK || task.chars().any(char::is_control) {
        return Err(format!("Job task must contain 1–{MAX_TASK} bytes and no control characters"));
    }
    if !(1..=MAX_BOUND).contains(&bound) {
        return Err(format!("Job bound must be 1–{MAX_BOUND} bytes"));
    }
    if !(1..=MAX_STEPS).contains(&step_limit) {
        return Err(format!("Job steps must be 1–{MAX_STEPS}"));
    }
    if existing.len() >= MAX_JOBS {
        return Err(format!("The run is holding {MAX_JOBS} jobs"));
    }
    let live = existing.iter().filter(|job| live_status(&job.status)).count();
    if live >= MAX_LIVE {
        return Err(format!("The run already has {MAX_LIVE} live jobs"));
    }
    let seq = existing.len() + 1;
    let mut job = Job {
        id: format!("job-{seq}"),
        status: "running".into(),
        task: task.to_string(),
        output: String::new(),
        bound,
        steps_done: 0,
        step_limit,
        started: seq.to_string(),
        updated: seq.to_string(),
        events: Vec::new(),
    };
    advance(&mut job)?;
    Ok(job)
}

pub fn finish(job: &mut Job) -> Result<(), String> {
    if !live_status(&job.status) {
        return Err("The job is finished".into());
    }
    job.status = "done".into();
    job.events.push(Note {
        kind: "finish".into(),
        text: String::new(),
        at: job.updated.clone(),
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admit_leaves_a_running_job_and_one_step_limit_finishes() {
        let running = admit(&[], "measure the margin on the open ledger", DEFAULT_BOUND, DEFAULT_STEPS).unwrap();
        assert_eq!(running.id, "job-1");
        assert_eq!(running.status, "running");
        assert_eq!(running.steps_done, 1);
        assert!(running.output.starts_with("measure the margin"));
        assert!(live_status(&running.status));
        let done = admit(&[], "measure the margin", DEFAULT_BOUND, 1).unwrap();
        assert_eq!(done.status, "done");
        assert!(!live_status(&done.status));
    }

    #[test]
    fn bound_clips_the_slice_and_the_live_cap_refuses() {
        let clipped = admit(&[], "abcdefghijklmnopqrstuvwxyz", 4, DEFAULT_STEPS).unwrap();
        assert_eq!(clipped.output, "abcd");
        assert_eq!(clipped.status, "done");
        let mut live = Vec::new();
        for index in 0..MAX_LIVE {
            live.push(admit(&live, &format!("task {index} extra padding"), DEFAULT_BOUND, DEFAULT_STEPS).unwrap());
        }
        let refused = admit(&live, "one more live job", DEFAULT_BOUND, DEFAULT_STEPS);
        assert!(refused.unwrap_err().contains("live jobs"));
        assert_eq!(live.len(), MAX_LIVE);
    }

    #[test]
    fn yolo_stands_down_for_a_mutation() {
        assert!(stands_down(Mode::Yolo, true));
        assert!(stands_down(Mode::Yolo, false));
        assert!(stands_down(Mode::Limited, false));
        assert!(!stands_down(Mode::Limited, true));
        assert!(!stands_down(Mode::Review, false));
        assert!(!stands_down(Mode::Review, true));
    }
}
