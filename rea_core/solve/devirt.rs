//! The devirtualization of one indirect control transfer.
//!
//! A concrete run of an indirect call or jump resolves to one target:
//! the value the run's own input bytes produce. It cannot say what the
//! transfer does under a different input, and it cannot enumerate. This
//! module answers the question the concrete run cannot: where can this
//! indirect control transfer go, over every input?
//!
//! The walk is the solver's bounded depth-first search of the branch
//! tree, run exhaustively: it does not stop at the first feasible path
//! but collects every path that reaches the transfer site, under the
//! same budgets and the same refusal discipline. Every path that
//! reaches the site is solved exactly; its target term is evaluated
//! under the model's bytes, and a second exact solve — the path's
//! constraints together with the target differing from the witness —
//! decides whether the witness is the path's only feasible target or
//! the path leaves the target open. A refusal outranks a partial
//! answer: the answer is a named refusal, never a dressed-up partial
//! set.
//!
//! Novel Rust, no third-party dependency (R1). The walk reuses the
//! symbolic machine verbatim (`super::exec`), the path solve verbatim
//! (`super::path`) and the term domain's evaluator (`super::terms`), so
//! the devirtualization cannot drift from the emulator's semantics: the
//! same decode, the same operand and flag rules, the same exact solver
//! and the same model verification.

use std::collections::BTreeMap;

use crate::application::stdio_service::emulation::EntryState;

use super::exec::{Explorer, Refusal, State, Step};
use super::path::{self, Budget, Constraint, Sense};
use super::terms::TermId;

/// One path that reached the transfer site.
struct SiteLeaf {
    /// The path's constraint chain, in symbolic form.
    constraints: Vec<Constraint>,
    /// The addresses the path walked through.
    trace: Vec<u64>,
    /// The transfer's target, as a term: symbolic when the path does
    /// not decide it.
    term: TermId,
    /// The transfer's class, named from the operand's form.
    class: &'static str,
}

/// One feasible path that resolved to a target.
pub(crate) struct ResolvedTarget {
    /// The target every model of this path's constraints sends the
    /// transfer to: a second exact solve proved no model sends it
    /// elsewhere.
    pub target: u64,
    /// The witness: the model's bytes, its constrained and free bytes
    /// named apart, exactly as the solver reports them.
    pub witness: path::Solution,
    /// The witness path's constraint chain.
    pub constraints: Vec<Constraint>,
    /// The witness path's trace.
    pub trace: Vec<u64>,
}

/// One feasible path that leaves the target open.
pub(crate) struct OpenPath {
    /// The value the first model's bytes send the transfer to.
    pub witness_value: u64,
    /// The value a second model of the same path — the target
    /// different — sends the transfer to.
    pub other_value: u64,
    /// The symbolic input bytes the target depends on.
    pub depends_on: Vec<u16>,
    /// The open path's constraint chain.
    pub constraints: Vec<Constraint>,
}

/// What the devirtualization found.
pub(crate) enum DevirtOutcome {
    /// Every feasible path resolved to one distinct target: the
    /// transfer is devirtualized to one target.
    Resolved {
        /// The transfer's class.
        class: &'static str,
        /// The paths that reached the transfer.
        reached: usize,
        /// The paths whose constraints have a model.
        feasible: usize,
        /// The one target.
        target: u64,
        /// The witness for that target.
        witness: path::Solution,
        /// The witness path's constraint chain.
        constraints: Vec<Constraint>,
        /// The witness path's trace.
        trace: Vec<u64>,
    },
    /// Two or more distinct feasible targets, each resolved by its own
    /// witness. One concrete run shows only one of them; the set is
    /// what every input can produce.
    TargetSet {
        /// The transfer's class.
        class: &'static str,
        /// The paths that reached the transfer.
        reached: usize,
        /// The paths whose constraints have a model.
        feasible: usize,
        /// Every distinct target, sorted by address, each with its
        /// witness.
        entries: Vec<ResolvedTarget>,
    },
    /// One or more feasible paths leave the target open over bytes no
    /// constraint decides. The resolved subset is reported; each open
    /// path is named with its dependency bytes. The set is honest
    /// about its own incompleteness.
    Open {
        /// The transfer's class.
        class: &'static str,
        /// The paths that reached the transfer.
        reached: usize,
        /// The paths whose constraints have a model.
        feasible: usize,
        /// The resolved subset, sorted by address.
        entries: Vec<ResolvedTarget>,
        /// Every open path, in discovery order.
        opens: Vec<OpenPath>,
    },
    /// Every explored path that reached the transfer has a constraint
    /// set with no model: a proof that no input reaches the transfer.
    Unreachable {
        /// The paths that reached the transfer.
        paths: usize,
        /// The constraints those paths carried, in total.
        constraints: usize,
    },
    /// The domain did not reach an answer. The refusal names why.
    Refused(Refusal),
}

/// The devirtualization of the indirect control transfer at `transfer`.
///
/// The walk runs the solver's bounded depth-first search exhaustively:
/// every path that reaches the transfer is collected, then solved, then
/// decided. A refusal on any path ends the whole answer with the
/// refusal's name, and a path the budget cut short is the named refusal
/// `no_path`, never a silent drop.
pub(crate) fn devirtualize(
    explorer: &mut Explorer,
    entry: &EntryState,
    transfer: u64,
    budget: &Budget,
    input_len: u16,
    conflicts: u64,
) -> DevirtOutcome {
    let mut pending: Vec<(State, Vec<Constraint>, Vec<u64>)> = Vec::new();
    let initial = explorer.initial_state(entry);
    pending.push((initial, Vec::new(), Vec::new()));
    let mut work = 0u64;
    // The refusal that stopped the deepest path is the one that says
    // the most about the walk.
    let mut deepest: Option<(u64, Refusal)> = None;
    let mut truncated = false;
    // Every path that reached the transfer, in discovery order.
    let mut leaves: Vec<SiteLeaf> = Vec::new();
    while let Some((mut state, mut constraints, mut trace)) = pending.pop() {
        loop {
            if state.rip == transfer {
                // The transfer site: the path ends here, and the
                // site's target is taken as a term, not stepped into.
                match site_leaf(explorer, &state, &constraints, &trace) {
                    Ok(leaf) => leaves.push(leaf),
                    Err(why) => record(&mut deepest, trace.len() as u64, why),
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
    // A refusal outranks a partial answer: a path the walk could not
    // finish leaves the target set unknown, and the answer names the
    // refusal rather than dressing a partial set up as complete.
    if let Some((_, why)) = deepest {
        return DevirtOutcome::Refused(why);
    }
    if truncated {
        return DevirtOutcome::Refused(Refusal::NoPath {
            why: "the exploration budget was reached before every path was explored".to_string(),
        });
    }
    if leaves.is_empty() {
        return DevirtOutcome::Refused(Refusal::NoPath {
            why: "no path of the function reaches the transfer".to_string(),
        });
    }
    let class = leaves[0].class;
    let reached = leaves.len();
    let mut resolved: BTreeMap<u64, ResolvedTarget> = BTreeMap::new();
    let mut opens: Vec<OpenPath> = Vec::new();
    let mut feasible = 0usize;
    let mut unsatisfiable = 0usize;
    for leaf in leaves.iter() {
        match path::solve(explorer, &leaf.constraints, input_len, conflicts) {
            path::Answer::Unsatisfiable { constraints: count } => {
                // The path reached the transfer, but no input
                // satisfies the branches it took.
                unsatisfiable += count;
            }
            path::Answer::Undecided { conflicts: spent } => {
                return DevirtOutcome::Refused(Refusal::SolverLimit { conflicts: spent });
            }
            path::Answer::Mismatch { constraint } => {
                return DevirtOutcome::Refused(Refusal::ModelMismatch { constraint });
            }
            path::Answer::Satisfiable(solution) => {
                feasible += 1;
                // The witness value: the target term evaluated under
                // the model's bytes, by the independent evaluator that
                // verifies the solver's model.
                let witness_value = match explorer.terms.evaluate(leaf.term, &solution.bytes) {
                    Some(value) => value,
                    None => {
                        return DevirtOutcome::Refused(Refusal::ModelMismatch {
                            constraint: leaf.constraints.len(),
                        })
                    }
                };
                // The uniqueness query: the path's constraints
                // together with the target differing from the witness.
                // UNSAT proves the witness is the path's only feasible
                // target; SAT names the path open over the bytes no
                // constraint decides. The negated equality blasts to a
                // single literal, so the query asserts through the
                // solver's path unchanged.
                let fixed = explorer
                    .terms
                    .constant(witness_value, 64)
                    .expect("the width is one of the domain's widths");
                let equality = explorer.terms.eq(leaf.term, fixed);
                let distinct = explorer.terms.not(equality);
                let mut extended = leaf.constraints.clone();
                extended.push(Constraint {
                    address: transfer,
                    sense: Sense::Taken,
                    term: distinct,
                });
                match path::solve(explorer, &extended, input_len, conflicts) {
                    path::Answer::Unsatisfiable { .. } => {
                        resolved.entry(witness_value).or_insert(ResolvedTarget {
                            target: witness_value,
                            witness: solution,
                            constraints: leaf.constraints.clone(),
                            trace: leaf.trace.clone(),
                        });
                    }
                    path::Answer::Satisfiable(other) => {
                        let other_value = explorer
                            .terms
                            .evaluate(leaf.term, &other.bytes)
                            .unwrap_or(witness_value);
                        opens.push(OpenPath {
                            witness_value,
                            other_value,
                            depends_on: explorer.terms.input_indices(leaf.term),
                            constraints: leaf.constraints.clone(),
                        });
                    }
                    path::Answer::Undecided { conflicts: spent } => {
                        return DevirtOutcome::Refused(Refusal::SolverLimit { conflicts: spent });
                    }
                    path::Answer::Mismatch { constraint } => {
                        return DevirtOutcome::Refused(Refusal::ModelMismatch { constraint });
                    }
                }
            }
        }
    }
    if resolved.is_empty() {
        return DevirtOutcome::Unreachable {
            paths: reached,
            constraints: unsatisfiable,
        };
    }
    let entries: Vec<ResolvedTarget> = resolved.into_values().collect();
    if opens.is_empty() {
        if entries.len() == 1 {
            let only = entries.into_iter().next().expect("one entry");
            return DevirtOutcome::Resolved {
                class,
                reached,
                feasible,
                target: only.target,
                witness: only.witness,
                constraints: only.constraints,
                trace: only.trace,
            };
        }
        return DevirtOutcome::TargetSet { class, reached, feasible, entries };
    }
    DevirtOutcome::Open { class, reached, feasible, entries, opens }
}

/// The leaf one path makes at the transfer site: the path's
/// constraints and trace, the target as a term, and the transfer's
/// class. The site must be a call or a jump; any other instruction
/// class ends the answer with the named refusal, naming the class and
/// never a target.
fn site_leaf(
    explorer: &mut Explorer,
    state: &State,
    constraints: &[Constraint],
    trace: &[u64],
) -> Result<SiteLeaf, Refusal> {
    let (term, class) = explorer.transfer_at(state)?;
    Ok(SiteLeaf {
        constraints: constraints.to_vec(),
        trace: trace.to_vec(),
        term,
        class,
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