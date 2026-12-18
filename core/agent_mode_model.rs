//! Typed machines for Deep, plan-and-execute, and supervisor turns.
//!
//! The model owns mode selection, numbered plans, and review
//! outcomes. It performs no I/O and never reads JSON. A missing record is an
//! empty machine. An unknown mode name is refused and leaves stored progress
//! unchanged.

pub const MAX_STEP_TEXT: usize = 512;
pub const MAX_FINDING: usize = 1024;
pub const MAX_TASK: usize = 4096;
pub const MAX_REASON: usize = 1024;
pub const MAX_CHILD: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Deep,
    PlanExecute,
    Supervisor,
}

impl Kind {
    pub fn key(self) -> &'static str {
        match self {
            Self::Deep => "deep",
            Self::PlanExecute => "plan_execute",
            Self::Supervisor => "supervisor",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Deep => "Deep",
            Self::PlanExecute => "Plan and execute",
            Self::Supervisor => "Supervisor",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "deep" => Some(Self::Deep),
            "plan_execute" => Some(Self::PlanExecute),
            "supervisor" => Some(Self::Supervisor),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeepPhase {
    Idle,
    Open,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeepStop {
    Evidence,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub text: String,
    pub supports: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeepLoop {
    pub phase: DeepPhase,
    pub stop: Option<DeepStop>,
    pub taken: u32,
    pub needed: u32,
    pub evidence: u32,
    pub findings: Vec<Finding>,
}

impl Default for DeepLoop {
    fn default() -> Self {
        Self {
            phase: DeepPhase::Idle,
            stop: None,
            taken: 0,
            needed: 0,
            evidence: 0,
            findings: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeepOutcome {
    Continue { taken: u32, evidence: u32 },
    Stopped { why: DeepStop, taken: u32, evidence: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepStatus {
    Pending,
    Done,
    Failed,
    Superseded,
}

impl StepStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Superseded => "superseded",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "done" => Some(Self::Done),
            "failed" => Some(Self::Failed),
            "superseded" => Some(Self::Superseded),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStep {
    pub index: u32,
    pub text: String,
    pub status: StepStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanPhase {
    Empty,
    Active,
    Replanning,
    Complete,
}

impl PlanPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Active => "active",
            Self::Replanning => "replanning",
            Self::Complete => "complete",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanRun {
    pub phase: PlanPhase,
    pub steps: Vec<PlanStep>,
}

impl Default for PlanRun {
    fn default() -> Self {
        Self { phase: PlanPhase::Empty, steps: Vec::new() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Advance {
    pub index: u32,
    pub status: StepStatus,
    pub phase: PlanPhase,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssignStatus {
    Assigned,
    Accepted,
    Retrying,
}

impl AssignStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Assigned => "assigned",
            Self::Accepted => "accepted",
            Self::Retrying => "retrying",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "assigned" => Some(Self::Assigned),
            "accepted" => Some(Self::Accepted),
            "retrying" => Some(Self::Retrying),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub id: u32,
    pub child: String,
    pub task: String,
    pub status: AssignStatus,
    pub attempts: u32,
    pub reason: String,
    pub result: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retry {
    pub id: u32,
    pub child: String,
    pub task: String,
    pub reason: String,
    pub attempt: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupervisorRun {
    pub next_id: u32,
    pub assignments: Vec<Assignment>,
    pub outbox: Vec<Retry>,
}

impl Default for SupervisorRun {
    fn default() -> Self {
        Self { next_id: 1, assignments: Vec::new(), outbox: Vec::new() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Book {
    pub conversation: Option<Kind>,
    pub profile: Option<Kind>,
    pub deep: DeepLoop,
    pub plan: PlanRun,
    pub supervisor: SupervisorRun,
}

impl Default for Book {
    fn default() -> Self {
        Self {
            conversation: None,
            profile: None,
            deep: DeepLoop::default(),
            plan: PlanRun::default(),
            supervisor: SupervisorRun::default(),
        }
    }
}

impl Book {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active(&self) -> Option<Kind> {
        self.conversation.or(self.profile)
    }

    pub fn select_conversation(&mut self, key: &str) -> Result<Kind, String> {
        let kind = Kind::parse(key).ok_or_else(|| unknown_mode(key))?;
        self.conversation = Some(kind);
        Ok(kind)
    }

    pub fn clear_conversation(&mut self) {
        self.conversation = None;
    }

    pub fn set_profile(&mut self, key: &str) -> Result<(), String> {
        if key.is_empty() {
            self.profile = None;
            return Ok(());
        }
        let kind = Kind::parse(key).ok_or_else(|| unknown_mode(key))?;
        self.profile = Some(kind);
        Ok(())
    }

    fn require(&self, kind: Kind) -> Result<(), String> {
        match self.active() {
            Some(current) if current == kind => Ok(()),
            Some(current) => Err(format!(
                "The conversation is in {}. Select {} before this step.",
                current.label(),
                kind.label()
            )),
            None => Err(format!("Select {} before this step.", kind.label())),
        }
    }

    pub fn deep_open(&mut self, needed: u32) -> Result<(), String> {
        self.require(Kind::Deep)?;
        if needed == 0 {
            return Err("The deep evidence target must be at least 1 supporting finding".into());
        }
        if self.deep.phase == DeepPhase::Open {
            return Err("A deep research loop is already open. Record a finding or wait until it stops.".into());
        }
        self.deep = DeepLoop {
            phase: DeepPhase::Open,
            stop: None,
            taken: 0,
            needed,
            evidence: 0,
            findings: Vec::new(),
        };
        Ok(())
    }

    pub fn deep_step(&mut self, text: &str, supports: bool) -> Result<DeepOutcome, String> {
        self.require(Kind::Deep)?;
        let finding = bounded_text(text, MAX_FINDING, "A finding")?;
        if self.deep.phase == DeepPhase::Idle {
            return Err("Open a deep research loop before recording a finding.".into());
        }
        if self.deep.phase != DeepPhase::Open {
            return Err("The deep research loop has stopped. The findings and the stop reason are unchanged.".into());
        }
        self.deep.taken += 1;
        if supports {
            self.deep.evidence += 1;
        }
        self.deep.findings.push(Finding { text: finding, supports });
        if self.deep.evidence >= self.deep.needed {
            self.deep.phase = DeepPhase::Stopped;
            self.deep.stop = Some(DeepStop::Evidence);
            return Ok(DeepOutcome::Stopped {
                why: DeepStop::Evidence,
                taken: self.deep.taken,
                evidence: self.deep.evidence,
            });
        }
        Ok(DeepOutcome::Continue {
            taken: self.deep.taken,
            evidence: self.deep.evidence,
        })
    }

    pub fn plan_set(&mut self, text: &str) -> Result<(), String> {
        self.require(Kind::PlanExecute)?;
        if self.plan.phase == PlanPhase::Replanning {
            return Err("A step failed. Submit the replacement plan with replan.".into());
        }
        let steps = parse_plan(text)?;
        self.plan.steps = steps
            .into_iter()
            .enumerate()
            .map(|(offset, body)| PlanStep {
                index: (offset as u32) + 1,
                text: body,
                status: StepStatus::Pending,
            })
            .collect();
        self.plan.phase = PlanPhase::Active;
        Ok(())
    }

    pub fn plan_advance(&mut self, succeeded: bool) -> Result<Advance, String> {
        self.require(Kind::PlanExecute)?;
        if self.plan.phase != PlanPhase::Active {
            return Err("Advance a step only while the plan is active.".into());
        }
        let position = self
            .plan
            .steps
            .iter()
            .position(|step| step.status == StepStatus::Pending)
            .ok_or_else(|| "The plan has no pending step.".to_string())?;
        if succeeded {
            self.plan.steps[position].status = StepStatus::Done;
            if self.plan.steps.iter().any(|step| step.status == StepStatus::Pending) {
                self.plan.phase = PlanPhase::Active;
            } else {
                self.plan.phase = PlanPhase::Complete;
            }
        } else {
            self.plan.steps[position].status = StepStatus::Failed;
            self.plan.phase = PlanPhase::Replanning;
        }
        Ok(Advance {
            index: self.plan.steps[position].index,
            status: self.plan.steps[position].status,
            phase: self.plan.phase,
        })
    }

    pub fn plan_replan(&mut self, text: &str) -> Result<(), String> {
        self.require(Kind::PlanExecute)?;
        if self.plan.phase != PlanPhase::Replanning {
            return Err("Replan is available only after a step fails.".into());
        }
        let parsed = parse_plan(text)?;
        let pending = self.plan.steps.iter().filter(|step| step.status == StepStatus::Pending).count();
        let kept = self.plan.steps.len() - pending;
        for step in &mut self.plan.steps {
            if step.status == StepStatus::Pending {
                step.status = StepStatus::Superseded;
            }
        }
        let mut next = self.plan.steps.iter().map(|step| step.index).max().unwrap_or(0);
        for body in parsed {
            next += 1;
            self.plan.steps.push(PlanStep { index: next, text: body, status: StepStatus::Pending });
        }
        self.plan.phase = PlanPhase::Active;
        Ok(())
    }

    pub fn supervise_assign(&mut self, child: &str, task: &str) -> Result<u32, String> {
        self.require(Kind::Supervisor)?;
        let child = bounded_token(child, MAX_CHILD, "A child")?;
        let task = bounded_text(task, MAX_TASK, "A child task")?;
        let id = self.supervisor.next_id;
        self.supervisor.next_id = id.saturating_add(1);
        self.supervisor.assignments.push(Assignment {
            id,
            child,
            task,
            status: AssignStatus::Assigned,
            attempts: 1,
            reason: String::new(),
            result: String::new(),
        });
        Ok(id)
    }

    pub fn supervise_review(&mut self, id: u32, result: &str, accept: bool, reason: &str) -> Result<Option<Retry>, String> {
        self.require(Kind::Supervisor)?;
        let result = bounded_text(result, MAX_TASK, "A child result")?;
        let reason = if accept {
            reason.trim().to_string()
        } else {
            bounded_text(reason, MAX_REASON, "A rejection reason")?
        };
        let position = self
            .supervisor
            .assignments
            .iter()
            .position(|item| item.id == id)
            .ok_or_else(|| format!("No supervisor assignment has the id {id}"))?;
        if self.supervisor.assignments[position].status == AssignStatus::Accepted {
            return Err(format!("Assignment {id} is already accepted."));
        }
        if accept {
            let item = &mut self.supervisor.assignments[position];
            item.status = AssignStatus::Accepted;
            item.result = result;
            item.reason.clear();
            return Ok(None);
        }
        let item = &mut self.supervisor.assignments[position];
        item.status = AssignStatus::Retrying;
        item.result = result;
        item.reason = reason.clone();
        item.attempts = item.attempts.saturating_add(1);
        let retry = Retry {
            id: item.id,
            child: item.child.clone(),
            task: item.task.clone(),
            reason,
            attempt: item.attempts,
        };
        self.supervisor.outbox.push(retry.clone());
        Ok(Some(retry))
    }
}

fn unknown_mode(key: &str) -> String {
    if key.is_empty() {
        "Choose Deep, Plan and execute, or Supervisor.".into()
    } else {
        format!("Unknown agent mode {key}. Choose Deep, Plan and execute, or Supervisor.")
    }
}

fn bounded_text(value: &str, max: usize, label: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.len() > max || value.contains('\0') {
        return Err(format!("{label} must contain 1–{max} bytes and no NUL."));
    }
    Ok(value.to_string())
}

fn bounded_token(value: &str, max: usize, label: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.len() > max || value.contains('\0') || value.chars().any(char::is_control) {
        return Err(format!("{label} must contain 1–{max} bytes and no control characters."));
    }
    Ok(value.to_string())
}

/// Parse a numbered plan. Blank lines are ignored. Every other line must be
/// `1. text`, `1) text`, or `1 - text`, starting at 1 with no gaps.
pub fn parse_plan(text: &str) -> Result<Vec<String>, String> {
    let mut steps = Vec::new();
    for (line_number, line) in text.lines().enumerate() {
        let Some((index, body)) = plan_line(line).map_err(|error| format!("Line {}: {error}", line_number + 1))? else {
            continue;
        };
        let expected = (steps.len() as u32) + 1;
        if index != expected {
            return Err(format!("Line {}: expected step {expected} and found {index}.", line_number + 1));
        }
        let body = bounded_text(&body, MAX_STEP_TEXT, "A plan step")?;
        steps.push(body);
    }
    if steps.is_empty() {
        return Err("A plan needs at least one numbered step.".into());
    }
    Ok(steps)
}

fn plan_line(line: &str) -> Result<Option<(u32, String)>, String> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(None);
    }
    let mut digits = String::new();
    let mut rest = line.chars().peekable();
    while rest.peek().is_some_and(|ch| ch.is_ascii_digit()) {
        digits.push(rest.next().unwrap_or('0'));
    }
    if digits.is_empty() || digits.len() > 4 {
        return Err("each step starts with a number, then '.', ')', or '-'".into());
    }
    if rest.peek() == Some(&' ') {
        rest.next();
    }
    let mark = rest.next().ok_or_else(|| "each step needs text after its number".to_string())?;
    if !matches!(mark, '.' | ')' | '-') {
        return Err("each step starts with a number, then '.', ')', or '-'".into());
    }
    let body: String = rest.collect();
    let body = body.trim().to_string();
    if body.is_empty() {
        return Err("each step needs text after its number".into());
    }
    let index: u32 = digits.parse().map_err(|_| "the step number is not valid".to_string())?;
    if index == 0 {
        return Err("step numbers start at 1".into());
    }
    Ok(Some((index, body)))
}

