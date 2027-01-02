//! Symbolic x87 stack ops for the solver.
//!
//! The stack holds opaque 64-bit terms (the f64 bit pattern the concrete
//! emulator stores). Moves, constants, `fxch`, and control/status word
//! stores are bit-exact. FP arithmetic, compares, integer conversions,
//! and 32/80-bit float memory forms stay a named refusal, matching
//! `exec_sse`'s treatment of IEEE lanes.
//!
//! # Wiring (orchestrator)
//!
//! `core/solve/mod.rs`: `pub(crate) mod exec_x87;`
//!
//! `core/emulation.rs` must expose `pub(crate) mod x87`.
//!
//! `State` has no x87 file today. The parent holds an `X87Sym` next to
//! each path `State` (or adds the fields later). Create it with
//! `X87Sym::new(explorer.constant(0, 64))`.
//!
//! In `exec.rs`, after decoding `Op::X87(op)`:
//! `exec_x87::step(explorer, state, fpu, op, ins_len)`.
//! `fcomi*` is a refusal; do not write EFLAGS from this module.

use super::exec::{Explorer, Refusal, State, Step};
use super::terms::{TermId, Terms};
use crate::application::stdio_service::emulation::x87::{
    FpBin, MemKind, SwDst, X87Const, X87Op, X87Src,
};
use crate::application::stdio_service::emulation::Operand;

const TAG_EMPTY: u8 = 3;

/// Symbolic x87 register file: eight physical slots as 64-bit terms.
#[derive(Clone)]
pub(crate) struct X87Sym {
    pub phys: [TermId; 8],
    pub tags: [u8; 8],
    pub top: u8,
    pub cw: u16,
    pub sw: u16,
}

impl X87Sym {
    pub(crate) fn new(zero: TermId) -> Self {
        Self {
            phys: [zero; 8],
            tags: [TAG_EMPTY; 8],
            top: 0,
            cw: 0x037F,
            sw: 0,
        }
    }

    fn index(&self, st: u8) -> usize {
        ((self.top as usize) + (st as usize)) & 7
    }

    fn read(&self, st: u8) -> TermId {
        self.phys[self.index(st)]
    }

    fn write(&mut self, st: u8, v: TermId) {
        let i = self.index(st);
        self.phys[i] = v;
        self.tags[i] = 0;
    }

    fn push(&mut self, v: TermId) {
        self.top = (self.top.wrapping_sub(1)) & 7;
        let i = self.top as usize;
        self.phys[i] = v;
        self.tags[i] = 0;
    }

    fn pop(&mut self, zero: TermId) -> TermId {
        let i = self.top as usize;
        let v = self.phys[i];
        self.tags[i] = TAG_EMPTY;
        self.phys[i] = zero;
        self.top = (self.top + 1) & 7;
        v
    }

    fn status_word(&self) -> u16 {
        (self.sw & !0x3800) | ((self.top as u16) << 11)
    }
}

/// Execute one decoded x87 op. FP work is a named refusal.
pub(crate) fn step(
    explorer: &mut Explorer<'_>,
    state: &mut State,
    fpu: &mut X87Sym,
    op: X87Op,
    ins_len: usize,
) -> Result<Step, Refusal> {
    let z = explorer.constant(0, 64);
    match op {
        X87Op::Const(c) => {
            let bits = const_bits(c);
            fpu.push(explorer.constant(bits, 64));
        }
        X87Op::Fld { src, kind } => match (src, kind) {
            (X87Src::St(i), _) => {
                let v = fpu.read(i);
                fpu.push(v);
            }
            (X87Src::Mem(opnd), MemKind::F64) => {
                let addr = explorer.address_of(state, &opnd, ins_len)?;
                let v = explorer.read_memory(state, addr, 8)?;
                fpu.push(v);
            }
            (X87Src::Mem(_), MemKind::F32) => {
                return refuse(state, "x87 fld m32 (f32 to f64) is outside the bit-vector domain");
            }
            (X87Src::Mem(_), MemKind::F80) => {
                return refuse(state, "x87 fld m80 is outside the bit-vector domain");
            }
            (X87Src::IntMem { .. }, _) => {
                return refuse(state, "x87 integer memory as fld is outside the bit-vector domain");
            }
        },
        X87Op::Fst { dst, pop, kind } => match (dst, kind) {
            (X87Src::St(i), _) => {
                let v = fpu.read(0);
                fpu.write(i, v);
                if pop {
                    let _ = fpu.pop(z);
                }
            }
            (X87Src::Mem(opnd), MemKind::F64) => {
                let v = fpu.read(0);
                let addr = explorer.address_of(state, &opnd, ins_len)?;
                explorer.write_memory(state, addr, 8, v)?;
                if pop {
                    let _ = fpu.pop(z);
                }
            }
            (X87Src::Mem(_), MemKind::F32) => {
                return refuse(state, "x87 fst m32 is outside the bit-vector domain");
            }
            (X87Src::Mem(_), MemKind::F80) => {
                return refuse(state, "x87 fst m80 is outside the bit-vector domain");
            }
            (X87Src::IntMem { .. }, _) => {
                return refuse(state, "x87 integer store uses fist/fistp");
            }
        },
        X87Op::Fxch { i } => {
            let a = fpu.read(0);
            let b = fpu.read(i);
            fpu.write(0, b);
            fpu.write(i, a);
        }
        X87Op::Fnstsw { dst } => {
            let sw = explorer.constant(fpu.status_word() as u64, 16);
            match dst {
                SwDst::Ax => {
                    explorer.write_operand(
                        state,
                        &Operand::Reg { index: 0, size: 2 },
                        2,
                        sw,
                        ins_len,
                    )?;
                }
                SwDst::Mem(opnd) => {
                    let addr = explorer.address_of(state, &opnd, ins_len)?;
                    explorer.write_memory(state, addr, 2, sw)?;
                }
            }
        }
        X87Op::Fnstcw { dst } => {
            let cw = explorer.constant(fpu.cw as u64, 16);
            let addr = explorer.address_of(state, &dst, ins_len)?;
            explorer.write_memory(state, addr, 2, cw)?;
        }
        X87Op::Fldcw { src } => {
            let addr = explorer.address_of(state, &src, ins_len)?;
            let t = explorer.read_memory(state, addr, 2)?;
            match explorer.known_value(t) {
                Some(v) => fpu.cw = v as u16,
                None => {
                    return refuse(state, "x87 fldcw of a symbolic control word");
                }
            }
        }
        X87Op::Fchs
        | X87Op::Fabs
        | X87Op::Fsqrt
        | X87Op::Bin { kind: FpBin::Add, .. }
        | X87Op::Bin { kind: FpBin::Sub, .. }
        | X87Op::Bin { kind: FpBin::Subr, .. }
        | X87Op::Bin { kind: FpBin::Mul, .. }
        | X87Op::Bin { kind: FpBin::Div, .. }
        | X87Op::Bin { kind: FpBin::Divr, .. }
        | X87Op::Fcom { .. }
        | X87Op::Fcomi { .. }
        | X87Op::Fild { .. }
        | X87Op::Fist { .. } => {
            return refuse(state, "x87 floating-point arithmetic, compare, or convert");
        }
    }
    state.rip = state.rip.wrapping_add(ins_len as u64);
    Ok(Step::Continue)
}

fn refuse(state: &State, class: &str) -> Result<Step, Refusal> {
    Err(Refusal::UnsupportedInstruction {
        address: state.rip,
        class: class.into(),
    })
}

fn const_bits(c: X87Const) -> u64 {
    match c {
        X87Const::Z => 0.0f64.to_bits(),
        X87Const::One => 1.0f64.to_bits(),
        X87Const::Pi => std::f64::consts::PI.to_bits(),
        X87Const::L2e => std::f64::consts::LOG2_E.to_bits(),
        X87Const::L2t => std::f64::consts::LOG2_10.to_bits(),
        X87Const::Lg2 => std::f64::consts::LOG10_2.to_bits(),
        X87Const::Ln2 => std::f64::consts::LN_2.to_bits(),
    }
}

/// Push a constant onto a symbolic stack. Tests use this without an image.
pub(crate) fn push_const(terms: &mut Terms, fpu: &mut X87Sym, c: X87Const) {
    let bits = const_bits(c);
    let t = terms.constant(bits, 64).expect("64");
    fpu.push(t);
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::terms::Terms;

    #[test]
    fn fldz_fld1_are_f64_bit_patterns() {
        let mut t = Terms::new();
        let z = t.constant(0, 64).unwrap();
        let mut fpu = X87Sym::new(z);
        push_const(&mut t, &mut fpu, X87Const::One);
        push_const(&mut t, &mut fpu, X87Const::Z);
        assert_eq!(t.evaluate(fpu.read(0), &[]), Some(0.0f64.to_bits()));
        assert_eq!(t.evaluate(fpu.read(1), &[]), Some(1.0f64.to_bits()));
    }

    #[test]
    fn fxch_swaps_terms() {
        let mut t = Terms::new();
        let z = t.constant(0, 64).unwrap();
        let mut fpu = X87Sym::new(z);
        push_const(&mut t, &mut fpu, X87Const::One);
        push_const(&mut t, &mut fpu, X87Const::Pi);
        let a = fpu.read(0);
        let b = fpu.read(1);
        fpu.write(0, b);
        fpu.write(1, a);
        assert_eq!(t.evaluate(fpu.read(0), &[]), Some(1.0f64.to_bits()));
        assert_eq!(t.evaluate(fpu.read(1), &[]), Some(std::f64::consts::PI.to_bits()));
    }

    #[test]
    fn const_bits_fldz_is_zero() {
        assert_eq!(const_bits(X87Const::Z), 0);
    }
}
