//! A CDCL SAT solver over clauses of Boolean literals.
//!
//! Novel Rust, no third-party dependency (R1). The solver is the product's
//! own engine: watched literals, unit propagation, VSIDS activity, 1-UIP
//! clause learning, phase saving, Luby restarts and an activity-based
//! clause-database reduction. It is deterministic: every decision is
//! decided by activity and then by the variable's number, so the same
//! formula always yields the same model.
//!
//! A literal is encoded in one integer: `2 * variable + sign`, where a sign
//! of 1 means the literal is negated. Variable 0 is the first variable the
//! caller creates.

/// One literal: `2 * variable + sign`, sign 1 meaning negated.
pub type Lit = i32;

/// The variable a literal names.
pub fn var(lit: Lit) -> u32 {
    (lit as u32) >> 1
}

/// Whether the literal is negated.
pub fn is_negated(lit: Lit) -> bool {
    (lit & 1) == 1
}

/// The literal's negation.
pub fn negate(lit: Lit) -> Lit {
    lit ^ 1
}

/// The positive literal of a variable.
pub fn positive(variable: u32) -> Lit {
    (variable as Lit) << 1
}

/// The negative literal of a variable.
pub fn negative(variable: u32) -> Lit {
    ((variable as Lit) << 1) | 1
}

/// A formula under construction: the clauses and the variable count.
#[derive(Clone, Default)]
pub struct Formula {
    pub variables: u32,
    pub clauses: Vec<Vec<Lit>>,
}

impl Formula {
    /// A fresh variable.
    pub fn new_variable(&mut self) -> u32 {
        self.variables += 1;
        self.variables - 1
    }

    /// Add a clause. A clause with a repeated literal is stored once; a
    /// clause that holds a literal and its negation is a tautology, for
    /// every assignment satisfies it, so it is dropped and says nothing.
    /// Only a clause with no literal at all is a contradiction, and that
    /// one is stored as the empty clause, which the solver decides at
    /// once.
    pub fn add_clause(&mut self, literals: &[Lit]) {
        let mut sorted: Vec<Lit> = literals.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut out: Vec<Lit> = Vec::with_capacity(sorted.len());
        for lit in sorted {
            if out.iter().any(|kept| *kept == negate(lit)) {
                return;
            }
            out.push(lit);
        }
        self.clauses.push(out);
    }

    /// Assert one literal as a unit clause.
    pub fn assert(&mut self, lit: Lit) {
        self.add_clause(&[lit]);
    }
}

/// What the solver decided.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// A model: every variable's value.
    Satisfiable,
    /// The formula has no model.
    Unsatisfiable,
    /// The solver hit its budget without deciding.
    Undecided,
}

/// One clause with the bookkeeping the solver keeps for it.
struct Clause {
    literals: Vec<Lit>,
    learnt: bool,
    activity: f64,
    deleted: bool,
}

/// The solver's counters, reported with the answer.
#[derive(Clone, Copy, Default)]
pub struct Counters {
    pub decisions: u64,
    pub conflicts: u64,
    pub propagations: u64,
    pub learnt_clauses: u64,
    pub restarts: u64,
}

/// The CDCL solver.
pub struct Solver {
    formula: Formula,
    clauses: Vec<Clause>,
    /// For each literal, the clauses that watch its negation.
    watches: Vec<Vec<usize>>,
    assigns: Vec<Option<bool>>,
    levels: Vec<u32>,
    reasons: Vec<Option<usize>>,
    trail: Vec<Lit>,
    trail_limits: Vec<usize>,
    queue_head: usize,
    activity: Vec<f64>,
    activity_increment: f64,
    activity_decay: f64,
    phase: Vec<bool>,
    seen: Vec<bool>,
    occurs: Vec<u32>,
    ok: bool,
    budget: u64,
    restart_interval: u64,
    restart_count: u64,
    /// The learned clauses, in the order they were learned.
    learnt: Vec<usize>,
    counters: Counters,
}

impl Solver {
    /// The largest number of conflicts the solver may spend before it
    /// reports that it did not decide.
    pub const DEFAULT_BUDGET: u64 = 2_000_000;

    /// Build a solver over a formula.
    pub fn new(formula: Formula) -> Solver {
        let variables = formula.variables as usize;
        let mut solver = Solver {
            formula,
            clauses: Vec::new(),
            watches: vec![Vec::new(); variables * 2],
            assigns: vec![None; variables],
            levels: vec![0; variables],
            reasons: vec![None; variables],
            trail: Vec::new(),
            trail_limits: Vec::new(),
            queue_head: 0,
            activity: vec![0.0; variables],
            activity_increment: 1.0,
            activity_decay: 0.95,
            phase: vec![false; variables],
            seen: vec![false; variables],
            occurs: vec![0; variables],
            ok: true,
            budget: Solver::DEFAULT_BUDGET,
            restart_interval: 100,
            restart_count: 0,
            learnt: Vec::new(),
            counters: Counters::default(),
        };
        for literal in solver.formula.clauses.clone() {
            solver.attach(literal, false);
        }
        solver
    }

    /// The conflict budget: the solver reports `Undecided` once it has
    /// spent this many conflicts.
    pub fn set_budget(&mut self, budget: u64) {
        self.budget = budget.max(1);
    }

    /// The counters of the last solve.
    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// The number of variables the formula holds.
    pub fn variables(&self) -> u32 {
        self.formula.variables
    }

    /// The number of clauses the formula holds.
    pub fn clause_count(&self) -> usize {
        self.formula.clauses.len()
    }

    /// Attach a clause to the watch lists.
    fn attach(&mut self, literals: Vec<Lit>, learnt: bool) {
        if literals.is_empty() {
            self.ok = false;
            return;
        }
        if literals.len() == 1 {
            let literal = literals[0];
            if self.value(literal) == Some(false) {
                self.ok = false;
                return;
            }
            if self.value(literal).is_none() {
                self.enqueue(literal, None);
            }
            return;
        }
        let index = self.clauses.len();
        self.clauses.push(Clause { literals, learnt, activity: 0.0, deleted: false });
        for literal in self.clauses[index].literals.clone() {
            self.occurs[var(literal) as usize] += 1;
        }
        let first = self.clauses[index].literals[0];
        let second = self.clauses[index].literals[1];
        self.watches[(first ^ 1) as usize].push(index);
        self.watches[(second ^ 1) as usize].push(index);
        if learnt {
            self.learnt.push(index);
        }
    }

    /// The value of a literal, when it is assigned.
    fn value(&self, literal: Lit) -> Option<bool> {
        match self.assigns[var(literal) as usize] {
            None => None,
            Some(value) => Some(if is_negated(literal) { !value } else { value }),
        }
    }

    /// Whether the literal is false under the current assignment.
    fn is_false(&self, literal: Lit) -> bool {
        self.value(literal) == Some(false)
    }

    /// Assign a literal, recording why.
    fn enqueue(&mut self, literal: Lit, reason: Option<usize>) {
        let variable = var(literal) as usize;
        if self.assigns[variable].is_some() {
            return;
        }
        self.assigns[variable] = Some(!is_negated(literal));
        self.levels[variable] = self.current_level() as u32;
        self.reasons[variable] = reason;
        self.trail.push(literal);
    }

    /// The decision level the solver is at.
    fn current_level(&self) -> usize {
        self.trail_limits.len()
    }

    /// Undo the assignments made above `level`.
    fn cancel_until(&mut self, level: usize) {
        if self.current_level() <= level {
            return;
        }
        let boundary = self.trail_limits[level];
        for index in (boundary..self.trail.len()).rev() {
            let literal = self.trail[index];
            let variable = var(literal) as usize;
            self.phase[variable] = self.assigns[variable].unwrap_or(false);
            self.assigns[variable] = None;
            self.reasons[variable] = None;
            self.levels[variable] = 0;
        }
        self.trail.truncate(boundary);
        self.trail_limits.pop();
        self.queue_head = self.trail.len();
    }

    /// Unit propagation. Returns the clause that contradicts when the
    /// formula is refuted.
    fn propagate(&mut self) -> Option<usize> {
        while self.queue_head < self.trail.len() {
            let propagated = self.trail[self.queue_head];
            self.queue_head += 1;
            let watch_list = std::mem::take(&mut self.watches[propagated as usize]);
            let mut kept: Vec<usize> = Vec::with_capacity(watch_list.len());
            let mut conflict: Option<usize> = None;
            for position in 0..watch_list.len() {
                let index = watch_list[position];
                if conflict.is_some() {
                    kept.push(index);
                    continue;
                }
                // The propagated literal is false in this clause: make sure
                // the false watched literal sits at position one.
                let watched = {
                    let clause = &self.clauses[index].literals;
                    if clause[0] == (propagated ^ 1) { clause[0] } else { clause[1] }
                };
                {
                    let clause = &mut self.clauses[index].literals;
                    if clause[0] == watched {
                        clause.swap(0, 1);
                    }
                }
                // A clause with a true literal is satisfied.
                let satisfied = self.clauses[index]
                    .literals
                    .iter()
                    .any(|literal| self.value(*literal) == Some(true));
                if satisfied {
                    kept.push(index);
                    continue;
                }
                // Look for another literal to watch.
                let mut replacement = None;
                {
                    let clause = &self.clauses[index].literals;
                    for offset in 2..clause.len() {
                        if !self.is_false(clause[offset]) {
                            replacement = Some(offset);
                            break;
                        }
                    }
                }
                if let Some(offset) = replacement {
                    let new_literal = self.clauses[index].literals[offset];
                    self.clauses[index].literals.swap(1, offset);
                    self.watches[(new_literal ^ 1) as usize].push(index);
                    continue;
                }
                // No other literal can be watched: the clause is unit, or
                // it contradicts the assignment.
                let first = self.clauses[index].literals[0];
                if self.is_false(first) {
                    conflict = Some(index);
                    kept.push(index);
                    continue;
                }
                if self.value(first).is_none() {
                    self.enqueue(first, Some(index));
                    self.counters.propagations += 1;
                }
                kept.push(index);
            }
            self.watches[propagated as usize] = kept;
            if let Some(index) = conflict {
                return Some(index);
            }
        }
        None
    }

    /// The conflict clause's reason for a literal.
    fn reason_of(&self, literal: Lit) -> Option<usize> {
        self.reasons[var(literal) as usize]
    }

    /// The first-UIP analysis: the learned clause and the level to jump
    /// back to.
    fn analyze(&mut self, conflict: usize) -> (Vec<Lit>, usize) {
        let mut learned: Vec<Lit> = Vec::new();
        let mut path = 0usize;
        let mut pivot = Lit::MIN;
        let mut index = self.trail.len();
        loop {
            let clause = if pivot == Lit::MIN {
                Some(conflict)
            } else {
                self.reason_of(pivot)
            };
            if let Some(clause) = clause {
                let literals = self.clauses[clause].literals.clone();
                let start = if pivot == Lit::MIN { 0 } else { 1 };
                for offset in start..literals.len() {
                    let literal = literals[offset];
                    let variable = var(literal) as usize;
                    if !self.seen[variable] && self.levels[variable] > 0 {
                        self.seen[variable] = true;
                        self.bump(variable);
                        if self.levels[variable] as usize >= self.current_level() {
                            path += 1;
                        } else {
                            learned.push(literal);
                        }
                    }
                }
            }
            // The next literal to expand is the most recent trail literal
            // that is still marked.
            loop {
                if index == 0 {
                    break;
                }
                index -= 1;
                pivot = self.trail[index];
                if self.seen[var(pivot) as usize] {
                    break;
                }
            }
            self.seen[var(pivot) as usize] = false;
            path = path.saturating_sub(1);
            if path == 0 {
                break;
            }
        }
        learned.insert(0, negate(pivot));
        let mut level = 0usize;
        for literal in learned.iter().skip(1) {
            let variable_level = self.levels[var(*literal) as usize] as usize;
            if variable_level > level {
                level = variable_level;
            }
        }
        for literal in learned.iter() {
            self.seen[var(*literal) as usize] = false;
        }
        (learned, level)
    }

    /// Raise a variable's activity and decay the others.
    fn bump(&mut self, variable: usize) {
        self.activity[variable] += self.activity_increment;
        if self.activity[variable] > 1e100 {
            for value in self.activity.iter_mut() {
                *value *= 1e-100;
            }
            self.activity_increment *= 1e-100;
        }
    }

    /// The variable to decide on: the unassigned one with the highest
    /// activity, ties broken by the variable's number.
    fn pick_branch_variable(&self) -> Option<u32> {
        let mut best: Option<u32> = None;
        for variable in 0..self.activity.len() {
            if self.assigns[variable].is_some() || self.occurs[variable] == 0 {
                continue;
            }
            match best {
                None => best = Some(variable as u32),
                Some(current) => {
                    if self.activity[variable] > self.activity[current as usize] {
                        best = Some(variable as u32);
                    }
                }
            }
        }
        best
    }

    /// Decide the value of a variable.
    fn decide(&mut self, variable: u32) {
        let positive_phase = self.phase[variable as usize];
        let literal = if positive_phase { positive(variable) } else { negative(variable) };
        self.trail_limits.push(self.trail.len());
        self.enqueue(literal, None);
        self.counters.decisions += 1;
    }

    /// The Luby sequence: the restart interval.
    fn luby(mut index: u64) -> u64 {
        let mut size = 1u64;
        let mut sequence = 0u64;
        while size < index + 1 {
            sequence += 1;
            size = 2 * size + 1;
        }
        while size - 1 != index {
            size = (size - 1) >> 1;
            sequence -= 1;
            index %= size;
        }
        1u64 << sequence
    }

    /// Drop the half of the learned clauses that carry the least activity.
    fn reduce_database(&mut self) {
        let mut order: Vec<usize> = self.learnt.clone();
        order.sort_by(|left, right| {
            self.clauses[*left]
                .activity
                .partial_cmp(&self.clauses[*right].activity)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let drop = order.len() / 2;
        let mut dropped = 0usize;
        for index in order.into_iter().take(drop) {
            if self.clauses[index].deleted {
                continue;
            }
            // A clause that is the reason of an assignment stays.
            let locked = self
                .reasons
                .iter()
                .any(|reason| *reason == Some(index));
            if locked {
                continue;
            }
            self.clauses[index].deleted = true;
            dropped += 1;
        }
        if dropped == 0 {
            return;
        }
        let mut keep: Vec<usize> = Vec::with_capacity(self.learnt.len() - dropped);
        for index in self.learnt.iter().copied() {
            if !self.clauses[index].deleted {
                keep.push(index);
            }
        }
        self.learnt = keep;
    }

    /// Decide the formula.
    pub fn solve(&mut self) -> Verdict {
        if !self.ok {
            return Verdict::Unsatisfiable;
        }
        loop {
            if let Some(conflict) = self.propagate() {
                self.counters.conflicts += 1;
                if self.current_level() == 0 {
                    return Verdict::Unsatisfiable;
                }
                let (learned, level) = self.analyze(conflict);
                self.cancel_until(level);
                let unit = learned.len() == 1;
                self.attach(learned.clone(), true);
                if unit {
                    let literal = learned[0];
                    if self.value(literal) == Some(false) {
                        return Verdict::Unsatisfiable;
                    }
                    if self.value(literal).is_none() {
                        self.enqueue(literal, None);
                    }
                } else {
                    self.enqueue(learned[0], Some(self.learnt[self.learnt.len() - 1]));
                }
                self.counters.learnt_clauses += 1;
                self.activity_increment /= self.activity_decay;
                if self.learnt.len() > 4000 {
                    self.reduce_database();
                }
                if self.counters.conflicts >= self.budget {
                    return Verdict::Undecided;
                }
                let interval = Solver::luby(self.restart_count) * self.restart_interval;
                if self.counters.conflicts % interval == 0 {
                    self.cancel_until(0);
                    self.restart_count += 1;
                    self.counters.restarts += 1;
                }
                continue;
            }
            match self.pick_branch_variable() {
                Some(variable) => self.decide(variable),
                None => return Verdict::Satisfiable,
            }
        }
    }

    /// The model, when the solver decided the formula satisfiable. Every
    /// variable has a value: the ones the solver never assigned take false.
    pub fn model(&self) -> Vec<bool> {
        let mut out = Vec::with_capacity(self.assigns.len());
        for value in self.assigns.iter() {
            out.push(value.unwrap_or(false));
        }
        out
    }
}
