//! The symbolic-execution constraint solver.
//!
//! The solver answers a question the concrete emulator cannot: which
//! input makes a function take the branch a concrete run cannot reach.
//!
//! The pieces are separate and each is small:
//!
//! * `terms` — the bit-vector term domain and the bit-blaster that
//!   turns a term into CNF;
//! * `sat` — the CDCL solver that decides the formula;
//! * `exec` — the symbolic machine, which reads the emulator's own
//!   decode and mirrors its execution semantics;
//! * `path` — the bounded walk of the branch tree and the solve;
//! * `report` — the `solve_path_constraint` tool that renders the
//!   answer;
//! * `devirt` — the exhaustive walk to an indirect transfer site and
//!   the feasible-target-set computation;
//! * `devirt_report` — the `devirtualize_indirect_target` tool that
//!   renders the answer.
//!
//! Every value is product code in novel Rust with no third-party
//! dependency.

pub(crate) mod devirt;
pub(crate) mod devirt_report;
pub(crate) mod exec;
pub(crate) mod exec_aarch64;
pub(crate) mod exec_avx;
pub(crate) mod exec_mips;
pub(crate) mod exec_riscv;
pub(crate) mod exec_sse;
pub(crate) mod exec_sve;
pub(crate) mod exec_x87;
pub(crate) mod path;
pub(crate) mod report;
pub(crate) mod sat;
pub(crate) mod terms;

#[cfg(test)]
#[path = "multiarch_tests.rs"]
mod multiarch_tests;
