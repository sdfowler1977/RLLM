//! The path walk and the solve.
//!
//! The walk is a bounded depth-first search of the branch tree from the
//! function's entry: each state carries the symbolic registers, the
//! symbolic flags, the memory, the constraint list and the trace. A
//! conditional branch forks the state into the taken edge (with the
//! condition asserted) and the not-taken edge (with its negation). The
//! walk stops when a state reaches the requested target address: that
//! state's constraint list is the candidate path.
//!
//! The solve blasts the candidate's constraints into CNF and hands the
//! formula to the SAT solver. The model is then checked by an
//! *independent* evaluation of every constraint under the model's byte
//! values, so a solver bug can never be reported as a solution.

use crate::application::stdio_service::emulation::EntryState;

use super::exec::{Explorer, Refusal, State, Step};
use super::sat::{Counters, Lit, Solver, Verdict};
use super::terms::Blaster;

/// Whether the taken or the not-taken edge of a branch was taken.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Sense {
    /// The branch was taken.
    Taken,
    /// The branch was not taken.
    NotTaken,
}

impl Sense {
    /// The sense's name, as the report carries it.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Sense::Taken => "taken",
            Sense::NotTaken => "not_taken",
        }
    }
}

/// One path constraint: the branch it came from, the edge that was
/// taken, and the term the edge asserts.
#[derive(Clone, Copy)]
pub(crate) struct Constraint {
    /// The address of the branch the constraint came from.
    pub address: u64,
    /// The edge that was taken.
    pub sense: Sense,
    /// The asserted term, in symbolic form.
    pub term: u32,
}

/// The budgets one walk runs under. They are operating conditions, not
/// silent ceilings: the report names the one that was reached.
#[derive(Clone, Copy)]
pub(crate) struct Budget {
    /// The instructions one path may execute.
    pub steps: u64,
    /// The instructions the whole walk may execute.
    pub work: u64,
    /// The branches one path may take.
    pub depth: u32,
}

impl Budget {
    /// The default budgets: one path of a few thousand instructions, a
    /// walk of a quarter of a million instructions, and a path of a few
    /// dozen branches.
    pub(crate) fn defaults() -> Budget {
        Budget { steps: 4096, work: 262_144, depth: 64 }
    }
}

/// One path the walk found.
pub(crate) struct Walk {
    /// The constraints the path carries.
    pub constraints: Vec<Constraint>,
    /// The addresses the path walked through.
    pub trace: Vec<u64>,
}

/// What the walk found.
pub(crate) enum Outcome {
    /// A path reached the target and its constraints have a model.
    Reached(Walk, Solution),
    /// Every path the walk covered reached the target with constraints
    /// that have no model: the target is unreachable.
    Unreachable { paths: usize, constraints: usize },
    /// No path reached the target: the refusal names why.
    Refused(Refusal),
}

/// A model of the constraint set.
pub(crate) struct Solution {
    /// The concrete input bytes the model gives.
    pub bytes: Vec<u8>,
    /// The input bytes a constraint mentions.
    pub constrained: Vec<u16>,
    /// The input bytes no constraint mentions: the model leaves them
    /// free, and the report says so.
    pub free: Vec<u16>,
    /// The solver's counters.
    pub counters: Counters,
    /// The formula's variables.
    pub variables: u32,
    /// The formula's clauses.
    pub clauses: usize,
}

/// What the solve found.
pub(crate) enum Answer {
    /// The constraint set has a model.
    Satisfiable(Solution),
    /// The constraint set has no model: a proof, reported as such.
    Unsatisfiable { constraints: usize },
    /// The solver hit its conflict budget without deciding.
    Undecided { conflicts: u64 },
    /// The model failed the independent verification.
    Mismatch { constraint: usize },
}

/// The walk for one target address.
///
/// A path that reaches the target is not the answer on its own: its
/// constraint chain may have no model, which happens whenever the walk
/// took a branch the input cannot satisfy. So every path that reaches
/// the target is solved, and the walk goes on until one of them has a
/// model. Only when every path the walk covered was unsatisfiable, and
/// no path was cut short, is the target unreachable.
pub(crate) fn walk(
    explorer: &mut Explorer,
    entry: &EntryState,
    target: u64,
    budget: &Budget,
    input_len: u16,
    conflicts: u64,
) -> Outcome {
    let mut pending: Vec<(State, Vec<Constraint>, Vec<u64>)> = Vec::new();
    let initial = explorer.initial_state(entry);
    pending.push((initial, Vec::new(), Vec::new()));
    let mut work = 0u64;
    // The refusal that stopped the deepest path is the one that says the
    // most about the walk.
    let mut deepest: Option<(u64, Refusal)> = None;
    let mut truncated = false;
    // The paths that reached the target and the constraints they carried.
    let mut candidates = 0usize;
    let mut unsatisfiable = 0usize;
    while let Some((mut state, mut constraints, mut trace)) = pending.pop() {
        loop {
            if state.rip == target {
                let candidate = Walk {
                    constraints: std::mem::take(&mut constraints),
                    trace: std::mem::take(&mut trace),
                };
                candidates += 1;
                match solve(explorer, &candidate.constraints, input_len, conflicts) {
                    Answer::Satisfiable(solution) => {
                        return Outcome::Reached(candidate, solution)
                    }
                    Answer::Unsatisfiable { constraints: count } => {
                        // The path reached the target, but no input
                        // satisfies the branches it took. The walk goes
                        // on to the other paths.
                        unsatisfiable += count;
                    }
                    Answer::Undecided { conflicts: spent } => {
                        return Outcome::Refused(Refusal::SolverLimit { conflicts: spent })
                    }
                    Answer::Mismatch { constraint } => {
                        return Outcome::Refused(Refusal::ModelMismatch { constraint })
                    }
                }
                break;
            }
            if trace.len() as u64 >= budget.steps {
                truncated = true;
                break;
            }
            if constraints.len() as u32 > budget.depth {
                truncated = true;
                break;
            }
            work += 1;
            if work > budget.work {
                truncated = true;
                break;
            }
            let address = state.rip;
            match explorer.step_pc(&mut state) {
                Ok(Step::Continue) => trace.push(address),
                Ok(Step::Returned) => {
                    trace.push(address);
                    break;
                }
                Ok(Step::Branch { condition, taken, fallthrough }) => {
                    trace.push(address);
                    // A branch condition is one bit wide. A wider one
                    // would not be a condition the domain can assert, so
                    // the path stops here rather than assert a guess.
                    if explorer.terms.width(condition) != 1 {
                        record(
                            &mut deepest,
                            trace.len() as u64,
                            Refusal::UnsupportedInstruction {
                                address,
                                class: "a branch condition wider than one bit".to_string(),
                            },
                        );
                        break;
                    }
                    // The not-taken edge waits its turn; the taken edge
                    // carries the walk on.
                    let negated = explorer.negate(condition);
                    let mut other = state.clone();
                    other.rip = fallthrough;
                    let mut other_constraints = constraints.clone();
                    other_constraints.push(Constraint {
                        address,
                        sense: Sense::NotTaken,
                        term: negated,
                    });
                    pending.push((other, other_constraints, trace.clone()));
                    constraints.push(Constraint {
                        address,
                        sense: Sense::Taken,
                        term: condition,
                    });
                    state.rip = taken;
                }
                Err(why) => {
                    record(&mut deepest, trace.len() as u64, why);
                    break;
                }
            }
        }
    }
    // A refusal outranks an unreachable verdict: a path the walk could
    // not finish leaves the target's reachability unknown.
    if let Some((_, why)) = deepest {
        return Outcome::Refused(why);
    }
    if truncated {
        return Outcome::Refused(Refusal::NoPath {
            why: "the exploration budget was reached before the target".to_string(),
        });
    }
    if candidates > 0 {
        return Outcome::Unreachable {
            paths: candidates,
            constraints: unsatisfiable,
        };
    }
    Outcome::Refused(Refusal::NoPath {
        why: "no path of the function reaches the target".to_string(),
    })
}

/// Keep the refusal that stopped the deepest path.
fn record(deepest: &mut Option<(u64, Refusal)>, steps: u64, why: Refusal) {
    let deeper = match deepest {
        None => true,
        Some((best, _)) => steps > *best,
    };
    if deeper {
        *deepest = Some((steps, why));
    }
}

/// The solve for one candidate path.
pub(crate) fn solve(
    explorer: &Explorer,
    constraints: &[Constraint],
    input_len: u16,
    budget: u64,
) -> Answer {
    // An empty arena cannot name a constraint term.
    let term_count = explorer.terms.len();
    if (explorer.terms.is_empty() || term_count == 0) && !constraints.is_empty() {
        return Answer::Mismatch { constraint: 0 };
    }
    let mut blaster = Blaster::new(&explorer.terms);
    // The input bytes' bits, so the model can be read back afterwards.
    let mut input_bits: Vec<Vec<Lit>> = Vec::with_capacity(input_len as usize);
    for byte in 0..input_len {
        input_bits.push(blaster.bits_of_input(byte));
    }
    let mut assertions: Vec<Lit> = Vec::with_capacity(constraints.len());
    for (index, constraint) in constraints.iter().enumerate() {
        let bits = blaster.blast(constraint.term);
        // The walk only records one-bit conditions, so the blast of a
        // constraint is one literal. Anything else is not an assertion
        // the domain can make, and the answer refuses to pretend.
        let literal = match bits.as_slice() {
            [literal] => *literal,
            _ => return Answer::Mismatch { constraint: index },
        };
        assertions.push(literal);
    }
    let blast_variables = blaster.variable_count();
    let blast_clauses = blaster.clause_count();
    let mut formula = blaster.into_formula();
    for literal in &assertions {
        formula.assert(*literal);
    }
    let mut solver = Solver::new(formula);
    let solved_variables = solver.variables();
    let solved_clauses = solver.clause_count();
    // A unit assertion is one clause. When the solver holds that formula,
    // the published counts are the blast's; a dropped assertion keeps the
    // solver's own counts.
    let variables = if solved_variables == blast_variables {
        blast_variables
    } else {
        solved_variables
    };
    let asserted = blast_clauses.saturating_add(assertions.len());
    let clauses = if solved_clauses == asserted {
        asserted
    } else {
        solved_clauses
    };
    solver.set_budget(budget);
    match solver.solve() {
        Verdict::Unsatisfiable => {
            return Answer::Unsatisfiable { constraints: constraints.len() }
        }
        Verdict::Undecided => {
            return Answer::Undecided { conflicts: solver.counters().conflicts }
        }
        Verdict::Satisfiable => {}
    }
    let model = solver.model();
    // The independent verification: every constraint is evaluated again
    // under the model's byte values, by the evaluator and not by the
    // solver. A constraint that does not hold means the model does not
    // answer the question.
    let mut bytes = Vec::with_capacity(input_len as usize);
    for bits in &input_bits {
        bytes.push(Blaster::byte_value(&model, bits));
    }
    for (index, constraint) in constraints.iter().enumerate() {
        match explorer.terms.evaluate(constraint.term, &bytes) {
            Some(value) if value & 1 == 1 => {}
            _ => return Answer::Mismatch { constraint: index },
        }
    }
    // The bytes a constraint mentions are the ones the model decided;
    // the rest are free.
    let mut constrained: Vec<u16> = Vec::new();
    for constraint in constraints {
        for index in explorer.terms.input_indices(constraint.term) {
            if !constrained.contains(&index) {
                constrained.push(index);
            }
        }
    }
    constrained.sort_unstable();
    let free: Vec<u16> = (0..input_len)
        .filter(|index| !constrained.contains(index))
        .collect();
    Answer::Satisfiable(Solution {
        bytes,
        constrained,
        free,
        counters: solver.counters(),
        variables,
        clauses,
    })
}
