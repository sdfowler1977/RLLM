//! The symbolic machine: REA's own x86-64 model, run over symbolic
//! values.
//!
//! Novel Rust, no third-party dependency (R1). The executor reads the
//! emulator's own decode and mirrors its execution semantics, so the
//! constraints it produces are the constraints a concrete run obeys.
//! Every value is a term of the bit-vector domain in `super::terms`, and
//! every value the domain does not cover ends the walk with a named
//! refusal rather than a guess.
//!
//! The mirror is exact where it matters: the emulator zeroes the bits a
//! narrow register write does not cover, it reads the sign flag of a
//! logic operation at the 64-bit position, and it computes a borrow as
//! `a < b + carry_in`. A symbolic model that disagreed with the
//! emulator on any of those would produce constraints the concrete run
//! does not obey, so the model follows the emulator, not the manual.

use std::collections::BTreeMap;

use crate::application::stdio_service::emulation::{
    AluOp, Arch, Decoded, Decoder, EmuElf, EntryState, Op, Operand, Seg, ShiftOp, operand_alu_width,
    RETURN_SENTINEL,
};

use super::exec_sve::SveSym;
use super::exec_x87::X87Sym;
use super::terms::{TermId, Terms};

/// The largest symbolic input the domain holds.
pub(crate) const MAX_INPUT_BYTES: u64 = 4096;

/// Why the walk stopped. Every variant names its cause.
#[derive(Clone, Debug)]
pub(crate) enum Refusal {
    /// The path reached an instruction class outside the domain.
    UnsupportedInstruction { address: u64, class: String },
    /// The path called another function.
    UnsupportedCall { address: u64, target: u64 },
    /// A read or write outside the symbolic buffer, the image and the stack.
    UnsupportedMemory { address: u64, why: String },
    /// A memory operand whose address depends on a symbolic value.
    SymbolicAddress { address: u64 },
    /// A stack value that is not concrete.
    SymbolicStackValue { address: u64 },
    /// The target was not reached within the exploration budget.
    NoPath { why: String },
    /// The constraint set has no model.
    Unsatisfiable { constraints: usize },
    /// The solver hit its conflict budget without deciding.
    SolverLimit { conflicts: u64 },
    /// The model failed the internal verification.
    ModelMismatch { constraint: usize },
}

impl Refusal {
    /// The refusal's name, as the report carries it.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Refusal::UnsupportedInstruction { .. } => "unsupported_instruction",
            Refusal::UnsupportedCall { .. } => "unsupported_call",
            Refusal::UnsupportedMemory { .. } => "unsupported_memory",
            Refusal::SymbolicAddress { .. } => "symbolic_address",
            Refusal::SymbolicStackValue { .. } => "symbolic_stack_value",
            Refusal::NoPath { .. } => "no_path",
            Refusal::Unsatisfiable { .. } => "unsatisfiable",
            Refusal::SolverLimit { .. } => "solver_limit",
            Refusal::ModelMismatch { .. } => "solver_model_mismatch",
        }
    }

    /// The reason the refusal names.
    pub(crate) fn reason(&self) -> String {
        match self {
            Refusal::UnsupportedInstruction { address, class } => {
                format!("the instruction at {address:#x} is {class}")
            }
            Refusal::UnsupportedCall { address, target } => {
                format!("the instruction at {address:#x} calls {target:#x}")
            }
            Refusal::UnsupportedMemory { address, why } => {
                format!("the address {address:#x} is outside the domain's memory: {why}")
            }
            Refusal::SymbolicAddress { address } => {
                format!("the memory operand at {address:#x} names a symbolic address")
            }
            Refusal::SymbolicStackValue { address } => {
                format!("the stack value at {address:#x} is not concrete")
            }
            Refusal::NoPath { why } => why.clone(),
            Refusal::Unsatisfiable { constraints } => {
                format!("the {constraints} path constraints have no model")
            }
            Refusal::SolverLimit { conflicts } => {
                format!("the solver spent {conflicts} conflicts without deciding")
            }
            Refusal::ModelMismatch { constraint } => {
                format!("the model does not satisfy constraint {constraint}")
            }
        }
    }
}

// The solver models no af (adjust) flag, and no df either: this struct has
// never carried df, the emulator owns df alone (core/emulation.rs), and
// nothing here depends on either. The omission is invisible to every
// output the solver produces: constraint derivation reads only the
// constraint terms (core/solve/path.rs), the reports render only those
// terms and the buffer bytes (core/solve/report.rs, core/solve/devirt_report.rs),
// and no jcc condition reads af — the table below and the emulator's
// Flags::condition agree on that. The four sites where the emulator
// computes an af this struct does not carry — the ALU logic and arithmetic
// forms, inc/dec and negate — stay recorded here so the gap is deliberate.
/// The status flags, each a one-bit term.
#[derive(Clone, Copy)]
pub(crate) struct Flags {
    pub cf: TermId,
    pub pf: TermId,
    pub zf: TermId,
    pub sf: TermId,
    pub of: TermId,
}

/// The memory of one path: the symbolic buffer, the stack and the
/// writes the path made over the image.
#[derive(Clone)]
pub(crate) struct Memory {
    /// The symbolic input bytes, one term each.
    buffer: Vec<TermId>,
    /// Where the symbolic buffer sits.
    base: u64,
    /// The stack's concrete bytes.
    stack: BTreeMap<u64, u8>,
    /// The stack's bounds.
    stack_base: u64,
    stack_top: u64,
    /// The concrete bytes written over the image's own segments.
    overlay: BTreeMap<u64, u8>,
}

/// One path's state: the registers, the flags, the memory and the
/// instruction pointer. Non-x86 arches carry an extended GP file in
/// `gp`, AArch64's SP in `sp`, SIMD/FP lanes as lo/hi 64-bit terms, and
/// MIPS delay-slot destinations in `delay_next`. NZCV on AArch64 reuses
/// the x86 flag slots as N=sf, Z=zf, C=cf, V=of. The x87 stack lives in
/// `x87`. SVE predicates and Z bits above 128 live in `sve` on AArch64.
#[derive(Clone)]
pub(crate) struct State {
    pub regs: [TermId; 16],
    pub flags: Flags,
    pub memory: Memory,
    pub rip: u64,
    /// Extended GP file (AArch64 x0..x30, RISC-V/MIPS x0..x31). Empty on x86-64.
    pub gp: Vec<TermId>,
    /// AArch64 stack pointer (x86-64 uses `regs[4]`).
    pub sp: TermId,
    /// Low 64 bits of each SIMD/FP register.
    pub simd_lo: Vec<TermId>,
    /// High 64 bits of each SIMD/FP register (zero when the lane is 64-bit).
    pub simd_hi: Vec<TermId>,
    /// MIPS: after the delay-slot instruction at `rip` finishes, go here.
    pub delay_next: Option<u64>,
    /// Symbolic x87 stack (TOP-relative physical slots as 64-bit terms).
    pub x87: X87Sym,
    /// SVE predicates and extra Z chunks. Present on AArch64; `None` elsewhere.
    pub sve: Option<SveSym>,
}

/// What one instruction did to the walk.
pub(crate) enum Step {
    /// The walk continues at the new instruction pointer.
    Continue,
    /// The instruction branched: the condition, the taken target and the
    /// fall-through target.
    Branch { condition: TermId, taken: u64, fallthrough: u64 },
    /// The path returned: the entry frame's sentinel was reached.
    Returned,
}

/// The symbolic machine and the image it reads.
pub(crate) struct Explorer<'a> {
    /// The term arena every value lives in. It only grows, so the
    /// states on the walk share it.
    pub terms: Terms,
    /// The image the walk reads.
    pub(crate) elf: &'a EmuElf,
    /// The emulator's own x86-64 decoder over the image, when the image is x86-64.
    decoder: Option<Decoder<'a>>,
    /// The symbolic input bytes, one term each.
    input: Vec<TermId>,
}

impl<'a> Explorer<'a> {
    /// A walk over an image, with a symbolic input of `input_len`
    /// bytes.
    pub(crate) fn new(elf: &'a EmuElf, input_len: u16) -> Result<Explorer<'a>, String> {
        let decoder = if elf.arch == Arch::X86_64 {
            Some(Decoder::new(elf)?)
        } else {
            None
        };
        let mut terms = Terms::new();
        let mut input = Vec::with_capacity(input_len as usize);
        for index in 0..input_len {
            input.push(terms.input(index));
        }
        Ok(Explorer { terms, elf, decoder, input })
    }

    /// The state a concrete run starts in, in symbolic form.
    pub(crate) fn initial_state(&mut self, entry: &EntryState) -> State {
        let mut regs = [0u32; 16];
        for index in 0..16 {
            regs[index] = self.constant(entry.regs[index], 64);
        }
        let flags = Flags {
            cf: self.constant((entry.flags & 1) as u64, 1),
            pf: self.constant(((entry.flags >> 2) & 1) as u64, 1),
            zf: self.constant(((entry.flags >> 6) & 1) as u64, 1),
            sf: self.constant(((entry.flags >> 7) & 1) as u64, 1),
            of: self.constant(((entry.flags >> 11) & 1) as u64, 1),
        };
        let memory = Memory {
            buffer: self.input.clone(),
            base: entry.buffer_base,
            stack: entry.stack_bytes.iter().copied().collect(),
            stack_base: entry.stack_base,
            stack_top: entry.stack_top,
            overlay: BTreeMap::new(),
        };
        let zero = self.constant(0, 64);
        let mut gp: Vec<TermId> = entry
            .gp_ext
            .iter()
            .map(|value| self.constant(*value, 64))
            .collect();
        let sp = match entry.arch {
            Arch::AArch64 => self.constant(entry.regs[4], 64),
            _ => zero,
        };
        let simd_count = match entry.arch {
            Arch::X86_64 => 16usize,
            Arch::AArch64 => 32,
            Arch::RiscV64 | Arch::RiscV32 | Arch::Mips64 | Arch::Mips32 => 32,
        };
        let mut simd_lo = Vec::with_capacity(simd_count);
        let mut simd_hi = Vec::with_capacity(simd_count);
        for index in 0..simd_count {
            if let Some(bytes) = entry.simd.get(index) {
                let lo = u64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0; 8]));
                let hi = u64::from_le_bytes(bytes[8..16].try_into().unwrap_or([0; 8]));
                simd_lo.push(self.constant(lo, 64));
                simd_hi.push(self.constant(hi, 64));
            } else {
                simd_lo.push(zero);
                simd_hi.push(zero);
            }
        }
        // Ensure GP vectors are wide enough for the arch explorers.
        match entry.arch {
            Arch::AArch64 => {
                while gp.len() < 31 {
                    gp.push(zero);
                }
            }
            Arch::RiscV64 | Arch::RiscV32 | Arch::Mips64 | Arch::Mips32 => {
                while gp.len() < 32 {
                    gp.push(zero);
                }
            }
            Arch::X86_64 => {}
        }
        let x87 = X87Sym::new(zero);
        let sve = match entry.arch {
            Arch::AArch64 => Some(SveSym::default_vl(self)),
            _ => None,
        };
        State {
            regs,
            flags,
            memory,
            rip: entry.entry,
            gp,
            sp,
            simd_lo,
            simd_hi,
            delay_next: None,
            x87,
            sve,
        }
    }

    /// The decode of the instruction at an address (x86-64 only).
    pub(crate) fn decode(&mut self, address: u64) -> Result<Decoded, Refusal> {
        let decoder = self.decoder.as_mut().ok_or(Refusal::UnsupportedInstruction {
            address,
            class: format!(
                "the x86-64 decoder does not read {}",
                self.elf.arch.name()
            ),
        })?;
        decoder.decode_at(address).map_err(|why| Refusal::UnsupportedMemory {
            address,
            why: format!("the instruction could not be decoded: {why}"),
        })
    }

    /// Decode and execute one instruction at `state.rip` for the image's architecture.
    pub(crate) fn step_pc(&mut self, state: &mut State) -> Result<Step, Refusal> {
        match self.elf.arch {
            Arch::X86_64 => {
                let decoded = self.decode(state.rip)?;
                self.step(state, &decoded)
            }
            Arch::AArch64 => super::exec_aarch64::step(self, state),
            Arch::RiscV64 | Arch::RiscV32 => super::exec_riscv::step(self, state),
            Arch::Mips64 | Arch::Mips32 => super::exec_mips::step(self, state),
        }
    }

    /// The indirect-transfer target term at `state.rip`, for devirtualization.
    pub(crate) fn transfer_at(
        &mut self,
        state: &State,
    ) -> Result<(TermId, &'static str), Refusal> {
        match self.elf.arch {
            Arch::X86_64 => {
                let decoded = self.decode(state.rip)?;
                let (target, class) = match &decoded.op {
                    Op::CallNear { target } | Op::JmpNear { target } => {
                        (*target, transfer_class_x86(target))
                    }
                    other => {
                        return Err(Refusal::UnsupportedInstruction {
                            address: state.rip,
                            class: site_class_x86(other),
                        })
                    }
                };
                let term = self.branch_target_term(state, &target, decoded.len)?;
                Ok((term, class))
            }
            Arch::AArch64 => super::exec_aarch64::transfer_term(self, state),
            Arch::RiscV64 | Arch::RiscV32 => super::exec_riscv::transfer_term(self, state),
            Arch::Mips64 | Arch::Mips32 => super::exec_mips::transfer_term(self, state),
        }
    }

    /// The value of a term when it does not depend on the input: the
    /// same under every model.
    pub(crate) fn known_value(&self, term: TermId) -> Option<u64> {
        if !self.terms.input_indices(term).is_empty() {
            return None;
        }
        self.terms.evaluate(term, &[])
    }

    // ------------------------------------------------------------ terms

    /// A constant of the given width in bits. The domain's widths are 1,
    /// 8, 16, 32 and 64, and every caller names one of them.
    pub(crate) fn constant(&mut self, value: u64, width: u8) -> TermId {
        self.terms
            .constant(value, width)
            .expect("the width is one of the domain's widths")
    }

    /// The low `bits` bits of a term.
    fn low_bits(&mut self, term: TermId, bits: u8, address: u64) -> Result<TermId, Refusal> {
        self.terms.extract(term, bits - 1, 0).ok_or(Refusal::UnsupportedInstruction {
            address,
            class: format!("a {bits}-bit slice of a {}-bit value", self.terms.width(term)),
        })
    }

    /// One bit of a term.
    fn bit(&mut self, term: TermId, index: u8, address: u64) -> Result<TermId, Refusal> {
        self.terms.extract(term, index, index).ok_or(Refusal::UnsupportedInstruction {
            address,
            class: format!("bit {index} of a {}-bit value", self.terms.width(term)),
        })
    }

    /// The high half followed by the low half.
    fn concat(&mut self, high: TermId, low: TermId, address: u64) -> Result<TermId, Refusal> {
        self.terms.concat(high, low).ok_or(Refusal::UnsupportedInstruction {
            address,
            class: "a value wider than the domain's 64 bits".to_string(),
        })
    }

    /// The bit of a term at an index, when the term is that wide.
    fn bit_of(&mut self, term: TermId, index: u8) -> TermId {
        self.terms
            .extract(term, index, index)
            .expect("the index is inside the value")
    }

    /// The parity of a term's low byte: one when the byte holds an even
    /// number of set bits.
    fn parity(&mut self, term: TermId) -> TermId {
        let mut parity: Option<TermId> = None;
        for index in 0..8 {
            let bit = self.bit_of(term, index);
            parity = Some(match parity {
                None => bit,
                Some(current) => self.terms.xor(current, bit),
            });
        }
        let odd = parity.expect("the parity reads eight bits");
        self.terms.not(odd)
    }

    /// The mask of a one-bit term at a width: every bit set when the
    /// term is one, none when it is zero.
    fn mask_of(&mut self, condition: TermId, width: u8) -> TermId {
        let zero = self.constant(0, width);
        let wide = self
            .terms
            .zext(condition, width)
            .expect("the width is one of the domain's widths");
        self.terms.sub(zero, wide)
    }

    /// The overflow flag of an addition or a subtraction: the sign bit
    /// of `(a ^ b) & (a ^ result)`.
    fn overflow(
        &mut self,
        a: TermId,
        b: TermId,
        result: TermId,
        width: u8,
        address: u64,
    ) -> Result<TermId, Refusal> {
        let left_xor = self.terms.xor(a, b);
        let right_xor = self.terms.xor(a, result);
        let left = self.bit(left_xor, width - 1, address)?;
        let right = self.bit(right_xor, width - 1, address)?;
        Ok(self.terms.and(left, right))
    }

    // ---------------------------------------------------------- operands

    /// The width a memory access takes: an operand carries its own stamped
    /// size, and anything unstamped takes the instruction's operand size.
    fn op_size_of(&self, op: &Operand, default: u8) -> u8 {
        match op {
            Operand::Reg { size, .. } if *size != 0 => *size,
            Operand::Mem { size, .. } if *size != 0 => *size,
            Operand::RegHigh(_) => 1,
            _ => default,
        }
    }

    /// The full register a legacy high byte lives in.
    fn high_byte_base(slot: u8) -> usize {
        match slot {
            4 => 0,
            5 => 1,
            6 => 2,
            _ => 3,
        }
    }

    /// Read an operand as a term of the given width in bytes.
    pub(crate) fn read_operand(
        &mut self,
        state: &State,
        op: &Operand,
        size: u8,
        ins_len: usize,
    ) -> Result<TermId, Refusal> {
        match op {
            Operand::Reg { index, size: stamped } => {
                let bits = if *stamped != 0 { *stamped * 8 } else { size * 8 };
                self.low_bits(state.regs[*index as usize], bits, state.rip)
            }
            Operand::RegHigh(slot) => {
                let base = Explorer::high_byte_base(*slot);
                let register = state.regs[base];
                self.terms
                    .extract(register, 15, 8)
                    .ok_or(Refusal::UnsupportedInstruction {
                        address: state.rip,
                        class: "a high byte of a 64-bit register".to_string(),
                    })
            }
            Operand::Imm(value) => Ok(self.constant(*value as u64, size * 8)),
            Operand::Abs(addr) => self.read_memory(state, *addr, size),
            Operand::Mem { tls: true, .. } => Err(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "an fs:/gs: memory operand".to_string(),
            }),
            Operand::Mem { .. } => {
                let addr = self.address_of(state, op, ins_len)?;
                self.read_memory(state, addr, size)
            }
            Operand::RipRel(_) => Err(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "a branch-relative value".to_string(),
            }),
        }
    }

    /// Write a value to an operand.
    pub(crate) fn write_operand(
        &mut self,
        state: &mut State,
        op: &Operand,
        size: u8,
        value: TermId,
        ins_len: usize,
    ) -> Result<(), Refusal> {
        let width = size * 8;
        // The emulator keeps the bits the written width covers and zeroes
        // the rest, so a narrower value is zero-extended and a wider one
        // is cut down.
        let value_width = self.terms.width(value);
        let written = if value_width < width {
            self.terms
                .zext(value, width)
                .ok_or(Refusal::UnsupportedInstruction {
                    address: state.rip,
                    class: "a value wider than the domain's 64 bits".to_string(),
                })?
        } else {
            self.low_bits(value, width, state.rip)?
        };
        match op {
            Operand::Reg { index, .. } => {
                // The emulator's register write keeps the bits the
                // written width covers and zeroes the others.
                let register = self
                    .terms
                    .zext(written, 64)
                    .ok_or(Refusal::UnsupportedInstruction {
                        address: state.rip,
                        class: "a value wider than the domain's 64 bits".to_string(),
                    })?;
                state.regs[*index as usize] = register;
                Ok(())
            }
            Operand::RegHigh(slot) => {
                let base = Explorer::high_byte_base(*slot);
                let register = state.regs[base];
                let low = self.terms.extract(register, 7, 0).ok_or(Refusal::UnsupportedInstruction {
                    address: state.rip,
                    class: "a high byte of a 64-bit register".to_string(),
                })?;
                let middle = self.concat(written, low, state.rip)?;
                let upper = self.terms.extract(register, 63, 16).ok_or(Refusal::UnsupportedInstruction {
                    address: state.rip,
                    class: "a high byte of a 64-bit register".to_string(),
                })?;
                state.regs[base] = self.concat(upper, middle, state.rip)?;
                Ok(())
            }
            Operand::Abs(addr) => self.write_memory(state, *addr, size, written),
            Operand::Mem { tls: true, .. } => Err(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "an fs:/gs: memory operand".to_string(),
            }),
            Operand::Mem { .. } => {
                let addr = self.address_of(state, op, ins_len)?;
                self.write_memory(state, addr, size, written)
            }
            _ => Err(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "an operand that names no writable location".to_string(),
            }),
        }
    }

    /// The address a memory operand names.
    pub(crate) fn address_of(&self, state: &State, op: &Operand, ins_len: usize) -> Result<u64, Refusal> {
        match op {
            Operand::Mem { rip: true, disp, .. } => {
                Ok(state.rip.wrapping_add(ins_len as u64).wrapping_add(*disp as u64))
            }
            Operand::Mem { abs: true, disp, .. } => Ok(*disp as u64),
            Operand::Mem { base, index, scale, disp, .. } => {
                let mut addr = 0u64;
                if let Some(reg) = base {
                    addr = self.known_value(state.regs[*reg as usize]).ok_or(
                        Refusal::SymbolicAddress { address: state.rip },
                    )?;
                }
                if let Some(reg) = index {
                    let value = self.known_value(state.regs[*reg as usize]).ok_or(
                        Refusal::SymbolicAddress { address: state.rip },
                    )?;
                    addr = addr.wrapping_add(value.wrapping_mul(*scale));
                }
                Ok(addr.wrapping_add(*disp as u64))
            }
            Operand::Abs(addr) => Ok(*addr),
            _ => Err(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "a memory operand that names no address".to_string(),
            }),
        }
    }

    /// The address a branch names.
    fn branch_target(
        &mut self,
        state: &State,
        op: &Operand,
        ins_len: usize,
    ) -> Result<u64, Refusal> {
        match op {
            Operand::RipRel(disp) => {
                Ok(state.rip.wrapping_add(ins_len as u64).wrapping_add(*disp as u64))
            }
            Operand::Imm(value) => Ok(*value as u64),
            Operand::Reg { index, .. } => self
                .known_value(state.regs[*index as usize])
                .ok_or(Refusal::SymbolicAddress { address: state.rip }),
            Operand::Mem { .. } => {
                // The emulator reads the target out of memory, eight
                // bytes wide.
                let addr = self.address_of(state, op, ins_len)?;
                let term = self.read_memory(state, addr, 8)?;
                self.known_value(term)
                    .ok_or(Refusal::SymbolicAddress { address: state.rip })
            }
            Operand::Abs(addr) => Ok(*addr),
            _ => Err(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "a branch that names no address".to_string(),
            }),
        }
    }

    /// The address a branch names, as a term: the same arms
    /// `branch_target` answers with a concrete value, kept in symbolic
    /// form. A register operand is the register's term, a memory
    /// operand is the eight bytes memory holds — symbolic when the
    /// bytes are symbolic — and a concrete operand is a constant term.
    /// The devirtualization walk reads this; `branch_target` reads the
    /// concrete value. No existing function changes: the addition is
    /// this one method.
    pub(crate) fn branch_target_term(
        &mut self,
        state: &State,
        op: &Operand,
        ins_len: usize,
    ) -> Result<TermId, Refusal> {
        match op {
            Operand::RipRel(disp) => {
                let value = state.rip.wrapping_add(ins_len as u64).wrapping_add(*disp as u64);
                Ok(self.constant(value, 64))
            }
            Operand::Imm(value) => Ok(self.constant(*value as u64, 64)),
            Operand::Reg { index, .. } => Ok(state.regs[*index as usize]),
            Operand::Mem { .. } => {
                // The emulator reads the target out of memory, eight
                // bytes wide.
                let addr = self.address_of(state, op, ins_len)?;
                self.read_memory(state, addr, 8)
            }
            Operand::Abs(addr) => Ok(self.constant(*addr, 64)),
            _ => Err(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "a branch that names no address".to_string(),
            }),
        }
    }

    // ------------------------------------------------------------ memory

    /// Read a value from memory as a term of the given width in bytes.
    pub(crate) fn read_memory(
        &mut self,
        state: &State,
        addr: u64,
        size: u8,
    ) -> Result<TermId, Refusal> {
        let mut bytes: Vec<TermId> = Vec::with_capacity(size as usize);
        for offset in 0..size as u64 {
            bytes.push(self.read_byte(state, addr + offset)?);
        }
        self.join_bytes(&bytes, state.rip)
    }

    /// One byte of memory as a term.
    pub(crate) fn read_byte(&mut self, state: &State, addr: u64) -> Result<TermId, Refusal> {
        let memory = &state.memory;
        if addr >= memory.base && addr < memory.base + memory.buffer.len() as u64 {
            let index = (addr - memory.base) as usize;
            return Ok(memory.buffer[index]);
        }
        // The stack is a region, not a map of written bytes: a byte the
        // walk never wrote reads as zero, exactly as it does in the
        // emulator.
        if addr >= memory.stack_base && addr < memory.stack_top {
            let value = memory.stack.get(&addr).copied().unwrap_or(0);
            return Ok(self.constant(value as u64, 8));
        }
        if let Some(value) = memory.overlay.get(&addr) {
            return Ok(self.constant(*value as u64, 8));
        }
        if let Some(value) = self.image_byte(addr) {
            return Ok(self.constant(value as u64, 8));
        }
        Err(Refusal::UnsupportedMemory {
            address: addr,
            why: "the address is outside the symbolic buffer, the image and the stack".to_string(),
        })
    }

    /// Join little-endian bytes into one term. The joins pair the bytes
    /// so every intermediate width is one of the domain's widths.
    fn join_bytes(&mut self, bytes: &[TermId], address: u64) -> Result<TermId, Refusal> {
        match bytes.len() {
            1 => Ok(bytes[0]),
            2 => self.concat(bytes[1], bytes[0], address),
            4 => {
                let high = self.concat(bytes[3], bytes[2], address)?;
                let low = self.concat(bytes[1], bytes[0], address)?;
                self.concat(high, low, address)
            }
            8 => {
                let high = self.join_bytes(&bytes[4..], address)?;
                let low = self.join_bytes(&bytes[0..4], address)?;
                self.concat(high, low, address)
            }
            _ => Err(Refusal::UnsupportedMemory {
                address,
                why: format!("a read of {} bytes is outside the domain's widths", bytes.len()),
            }),
        }
    }

    /// Write a value into memory as the given width in bytes.
    pub(crate) fn write_memory(
        &mut self,
        state: &mut State,
        addr: u64,
        size: u8,
        value: TermId,
    ) -> Result<(), Refusal> {
        for offset in 0..size as u64 {
            // Byte k of the write is bits 8k..8k+7 of the value: the
            // window moves with the offset, so every byte is distinct.
            let low = (offset * 8) as u8;
            let byte = self.terms.extract(value, low + 7, low).ok_or(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "a byte of a value the domain does not hold".to_string(),
            })?;
            self.write_byte(state, addr + offset, byte)?;
        }
        Ok(())
    }

    /// Write one byte into memory.
    pub(crate) fn write_byte(
        &mut self,
        state: &mut State,
        addr: u64,
        byte: TermId,
    ) -> Result<(), Refusal> {
        let in_buffer = {
            let memory = &state.memory;
            addr >= memory.base && addr < memory.base + memory.buffer.len() as u64
        };
        if in_buffer {
            let index = (addr - state.memory.base) as usize;
            state.memory.buffer[index] = byte;
            return Ok(());
        }
        // The stack and the image hold concrete bytes: a value that
        // depends on the input has no place there.
        let Some(value) = self.known_value(byte) else {
            return Err(Refusal::SymbolicStackValue { address: addr });
        };
        let in_stack = {
            let memory = &state.memory;
            addr >= memory.stack_base && addr < memory.stack_top
        };
        if in_stack {
            state.memory.stack.insert(addr, value as u8);
            return Ok(());
        }
        match self.image_segment(addr) {
            Some(segment) => {
                if !segment.writable {
                    return Err(Refusal::UnsupportedMemory {
                        address: addr,
                        why: "the write is to a read-only segment".to_string(),
                    });
                }
                state.memory.overlay.insert(addr, value as u8);
                Ok(())
            }
            None => Err(Refusal::UnsupportedMemory {
                address: addr,
                why: "the address is outside the symbolic buffer, the image and the stack".to_string(),
            }),
        }
    }

    /// The image's segment that holds an address.
    fn image_segment(&self, addr: u64) -> Option<&'a Seg> {
        self.elf.segs.iter().find(|segment| {
            addr >= segment.vaddr && addr - segment.vaddr < segment.memsz
        })
    }

    /// The image's own byte at an address.
    pub(crate) fn image_byte(&self, addr: u64) -> Option<u8> {
        let segment = self.image_segment(addr)?;
        let offset = (addr - segment.vaddr) as usize;
        // The bytes past the file's data are the segment's zero fill.
        Some(segment.data.get(offset).copied().unwrap_or(0))
    }

    // ----------------------------------------------------------- machine

    /// The branch condition of a condition code.
    fn condition(&mut self, state: &State, cond: u8) -> TermId {
        let flags = state.flags;
        // The condition codes that combine two flags read them into
        // locals first, so every term operation borrows the arena once.
        match cond {
            0x0 => flags.of,
            0x1 => self.terms.not(flags.of),
            0x2 => flags.cf,
            0x3 => self.terms.not(flags.cf),
            0x4 => flags.zf,
            0x5 => self.terms.not(flags.zf),
            0x6 => self.terms.or(flags.cf, flags.zf),
            0x7 => {
                let clear_carry = self.terms.not(flags.cf);
                let clear_zero = self.terms.not(flags.zf);
                self.terms.and(clear_carry, clear_zero)
            }
            0x8 => flags.sf,
            0x9 => self.terms.not(flags.sf),
            0xa => flags.pf,
            0xb => self.terms.not(flags.pf),
            0xc => self.terms.xor(flags.sf, flags.of),
            0xd => {
                let overflow = self.terms.xor(flags.sf, flags.of);
                self.terms.not(overflow)
            }
            0xe => {
                let overflow = self.terms.xor(flags.sf, flags.of);
                self.terms.or(flags.zf, overflow)
            }
            _ => {
                let clear_zero = self.terms.not(flags.zf);
                let overflow = self.terms.xor(flags.sf, flags.of);
                self.terms.and(clear_zero, overflow)
            }
        }
    }

    /// The negation of a condition term.
    pub(crate) fn negate(&mut self, term: TermId) -> TermId {
        self.terms.not(term)
    }

    /// Execute one instruction.
    pub(crate) fn step(&mut self, state: &mut State, decoded: &Decoded) -> Result<Step, Refusal> {
        let len = decoded.len;
        let size = decoded.size;
        match decoded.op.clone() {
            Op::Nop => {
                // A nop does nothing, but it still occupies its bytes:
                // the walk moves past it like every other instruction.
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Mov { dst, src } => {
                // A stamped operand carries its own width, and a stamped
                // memory side decides first: an 8-bit operation on a memory
                // operand takes one byte whatever the instruction's operand
                // size is. With neither side a stamped memory, a register
                // operand's stamped width governs; with neither stamped the
                // instruction's operand size governs both sides.
                let op_size = match (dst, src) {
                    (Operand::Mem { size, .. }, _) if size != 0 => size,
                    (_, Operand::Mem { size, .. }) if size != 0 => size,
                    (Operand::Reg { size, .. }, _) if size != 0 => size,
                    (_, Operand::Reg { size, .. }) if size != 0 => size,
                    _ => size,
                };
                let value = self.read_operand(state, &src, op_size, len)?;
                self.write_operand(state, &dst, op_size, value, len)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Movzx { dst, src, src_size } => {
                // The emulator writes the source's bits and lets the
                // written width zero the rest.
                let value = self.read_operand(state, &src, src_size, len)?;
                let op_size = self.op_size_of(&dst, size);
                self.write_operand(state, &dst, op_size, value, len)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Movsx { dst, src, src_size } => {
                let value = self.read_operand(state, &src, src_size, len)?;
                let op_size = self.op_size_of(&dst, size);
                let extended = self
                    .terms
                    .sext(value, op_size * 8)
                    .ok_or(Refusal::UnsupportedInstruction {
                        address: state.rip,
                        class: "a sign extension wider than the domain".to_string(),
                    })?;
                self.write_operand(state, &dst, op_size, extended, len)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Lea { dst, src } => {
                let address = self.address_of(state, &src, len)?;
                let op_size = self.op_size_of(&dst, size);
                let value = self.constant(address, op_size * 8);
                self.write_operand(state, &dst, op_size, value, len)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Alu { kind, dst, src } => {
                self.alu(state, kind, &dst, &src, None, len, size)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::AluImm { kind, dst, imm } => {
                self.alu(state, kind, &dst, &Operand::Imm(0), Some(imm), len, size)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Inc { opnd } => {
                self.inc_dec(state, &opnd, true, len, size)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Dec { opnd } => {
                self.inc_dec(state, &opnd, false, len, size)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Neg { opnd } => {
                self.negate_value(state, &opnd, len, size)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Not { opnd } => {
                let op_size = self.op_size_of(&opnd, size);
                let width = op_size * 8;
                let value = self.read_operand(state, &opnd, op_size, len)?;
                let result = self.terms.not(value);
                // NOT defines only the overflow flag.
                state.flags.of = self.bit(value, width - 1, state.rip)?;
                self.write_operand(state, &opnd, op_size, result, len)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::ImulImm { dst, src, imm } => {
                self.imul_imm(state, &dst, &src, imm, len, size)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::ShiftImm { kind, dst, imm } => {
                self.shift(state, kind, &dst, imm, len, size)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Setcc { cond, opnd } => {
                let condition = self.condition(state, cond);
                let value = self
                    .terms
                    .zext(condition, 8)
                    .ok_or(Refusal::UnsupportedInstruction {
                        address: state.rip,
                        class: "a condition wider than the domain".to_string(),
                    })?;
                self.write_operand(state, &opnd, 1, value, len)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Cmovcc { cond, dst, src } => {
                let op_size = self.op_size_of(&dst, size);
                let width = op_size * 8;
                let condition = self.condition(state, cond);
                let source = self.read_operand(state, &src, op_size, len)?;
                let current = self.read_operand(state, &dst, op_size, len)?;
                // The move happens only when the condition held, so each
                // bit is selected by the condition.
                let mask = self.mask_of(condition, width);
                let inverse = self.terms.not(mask);
                let kept = self.terms.and(source, mask);
                let replaced = self.terms.and(current, inverse);
                let selected = self.terms.or(kept, replaced);
                self.write_operand(state, &dst, op_size, selected, len)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Bswap { dst } => {
                let op_size = self.op_size_of(&dst, size);
                let value = self.read_operand(state, &dst, op_size, len)?;
                let swapped = self.bswap(value, op_size, state.rip)?;
                self.write_operand(state, &dst, op_size, swapped, len)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Push { src } => {
                let op_size = self.op_size_of(&src, size);
                let value = self.read_operand(state, &src, op_size, len)?;
                self.push(state, value)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Pop { dst } => {
                self.pop(state, &dst, len, size)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::Leave => {
                self.leave(state)?;
                state.rip = state.rip.wrapping_add(len as u64);
                Ok(Step::Continue)
            }
            Op::JmpNear { target } => {
                let next = self.branch_target(state, &target, len)?;
                state.rip = next;
                Ok(Step::Continue)
            }
            Op::JccNear { cond, target } => {
                let condition = self.condition(state, cond);
                let taken = self.branch_target(state, &target, len)?;
                let fallthrough = state.rip.wrapping_add(len as u64);
                Ok(Step::Branch { condition, taken, fallthrough })
            }
            Op::Ret { pop } => {
                let target = self.ret(state, pop)?;
                match target {
                    Some(address) => {
                        state.rip = address;
                        Ok(Step::Continue)
                    }
                    None => Ok(Step::Returned),
                }
            }
            Op::CallNear { target } => {
                let destination = self.branch_target(state, &target, len)?;
                Err(Refusal::UnsupportedCall { address: state.rip, target: destination })
            }
            Op::Sse(op) => super::exec_sse::step(self, state, op, len),
            Op::Avx(op) => super::exec_avx::step(self, state, op, len),
            Op::X87(op) => {
                let dummy = X87Sym::new(self.constant(0, 64));
                let mut fpu = std::mem::replace(&mut state.x87, dummy);
                let result = super::exec_x87::step(self, state, &mut fpu, op, len);
                state.x87 = fpu;
                result
            }
            other => Err(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: describe(&other),
            }),
        }
    }

    /// The arithmetic and logic operation.
    fn alu(
        &mut self,
        state: &mut State,
        kind: AluOp,
        dst: &Operand,
        src: &Operand,
        imm: Option<u64>,
        ins_len: usize,
        size: u8,
    ) -> Result<(), Refusal> {
        let op_size = operand_alu_width(dst, Some(src), size);
        let width = op_size * 8;
        let a = self.read_operand(state, dst, op_size, ins_len)?;
        let b = match imm {
            Some(value) => self.constant(value, width),
            None => self.read_operand(state, src, op_size, ins_len)?,
        };
        let zero = self.constant(0, width);
        // The emulator reads the carry flag only for the forms that
        // carry into the operation; the others carry in a zero.
        let carry_in = match kind {
            AluOp::Adc | AluOp::Sbb => state.flags.cf,
            _ => self.constant(0, 1),
        };
        let (result, sub) = match kind {
            AluOp::Add => (self.terms.add(a, b), false),
            AluOp::Adc => {
                let sum = self.terms.add(a, b);
                (self.terms.add(sum, carry_in), false)
            }
            AluOp::Sub => (self.terms.sub(a, b), true),
            AluOp::Sbb => {
                let difference = self.terms.sub(a, b);
                (self.terms.sub(difference, carry_in), true)
            }
            AluOp::Cmp => (self.terms.sub(a, b), true),
            AluOp::And | AluOp::Test => (self.terms.and(a, b), false),
            AluOp::Or => (self.terms.or(a, b), false),
            AluOp::Xor => (self.terms.xor(a, b), false),
        };
        match kind {
            AluOp::And | AluOp::Or | AluOp::Xor | AluOp::Test => {
                state.flags.cf = zero;
                state.flags.of = zero;
                // The emulator reads the sign flag of a logic result at
                // the 64-bit position, so a narrower result has none.
                let wide = self
                    .terms
                    .zext(result, 64)
                    .ok_or(Refusal::UnsupportedInstruction {
                        address: state.rip,
                        class: "a result wider than the domain".to_string(),
                    })?;
                state.flags.sf = self.bit(wide, 63, state.rip)?;
                state.flags.zf = self.terms.eq(result, zero);
                state.flags.pf = self.parity(result);
            }
            _ => {
                state.flags.sf = self.bit(result, width - 1, state.rip)?;
                state.flags.zf = self.terms.eq(result, zero);
                state.flags.pf = self.parity(result);
                if sub {
                    // Borrow of `a - b - cin` is `a < b` when cin is zero
                    // and `a <= b` when cin is one. A symbolic carry keeps
                    // the borrow term, which is that same comparison.
                    let less = self.terms.ult(a, b);
                    let borrow = self.terms.sub_borrow(a, b, carry_in);
                    state.flags.cf = match self.known_value(carry_in) {
                        Some(0) => less,
                        Some(1) => self.terms.ule(a, b),
                        _ => borrow,
                    };
                } else {
                    state.flags.cf = self.terms.add_carry(a, b, carry_in);
                }
                state.flags.of = self.overflow(a, b, result, width, state.rip)?;
            }
        }
        if !matches!(kind, AluOp::Cmp | AluOp::Test) {
            self.write_operand(state, dst, op_size, result, ins_len)?;
        }
        Ok(())
    }

    /// The increment and the decrement.
    fn inc_dec(
        &mut self,
        state: &mut State,
        opnd: &Operand,
        add: bool,
        ins_len: usize,
        size: u8,
    ) -> Result<(), Refusal> {
        let op_size = self.op_size_of(opnd, size);
        let width = op_size * 8;
        let value = self.read_operand(state, opnd, op_size, ins_len)?;
        let one = self.constant(1, width);
        let result = if add {
            self.terms.add(value, one)
        } else {
            self.terms.sub(value, one)
        };
        let zero = self.constant(0, width);
        let sign = 1u64 << (width - 1);
        state.flags.sf = self.bit(result, width - 1, state.rip)?;
        state.flags.zf = self.terms.eq(result, zero);
        state.flags.pf = self.parity(result);
        // The carry flag is unchanged by an increment or a decrement.
        let overflow_bound = self.constant(sign - 1, width);
        let negative_bound = self.constant(sign, width);
        state.flags.of = if add {
            self.terms.eq(value, overflow_bound)
        } else {
            self.terms.eq(value, negative_bound)
        };
        self.write_operand(state, opnd, op_size, result, ins_len)
    }

    /// The negation.
    fn negate_value(
        &mut self,
        state: &mut State,
        opnd: &Operand,
        ins_len: usize,
        size: u8,
    ) -> Result<(), Refusal> {
        let op_size = self.op_size_of(opnd, size);
        let width = op_size * 8;
        let value = self.read_operand(state, opnd, op_size, ins_len)?;
        let zero = self.constant(0, width);
        let result = self.terms.sub(zero, value);
        let sign = self.constant(1u64 << (width - 1), width);
        let is_zero = self.terms.eq(value, zero);
        state.flags.cf = self.terms.not(is_zero);
        state.flags.of = self.terms.eq(value, sign);
        state.flags.sf = self.bit(result, width - 1, state.rip)?;
        state.flags.zf = self.terms.eq(result, zero);
        state.flags.pf = self.parity(result);
        self.write_operand(state, opnd, op_size, result, ins_len)
    }

    /// The shift by a compile-time constant.
    fn shift(
        &mut self,
        state: &mut State,
        kind: ShiftOp,
        dst: &Operand,
        count: u8,
        ins_len: usize,
        size: u8,
    ) -> Result<(), Refusal> {
        let op_size = self.op_size_of(dst, size);
        let bits = op_size * 8;
        let count_mask: u8 = if op_size >= 8 { 0x3f } else { 0x1f };
        let count = count & count_mask;
        if count == 0 {
            // A zero count leaves every flag as it was.
            return Ok(());
        }
        let value = self.read_operand(state, dst, op_size, ins_len)?;
        let shifted = match kind {
            ShiftOp::Sal => self.terms.shl(value, count),
            ShiftOp::Shr => self.terms.shr(value, count),
            ShiftOp::Sar => self.terms.sar(value, count),
            ShiftOp::Rol | ShiftOp::Ror => {
                return Err(Refusal::UnsupportedInstruction {
                    address: state.rip,
                    class: "a rotate".to_string(),
                })
            }
        };
        let out_bit = match kind {
            ShiftOp::Sal => self.bit(value, bits - count, state.rip)?,
            _ => self.bit(value, count - 1, state.rip)?,
        };
        let overflow_before = state.flags.of;
        let zero = self.constant(0, bits);
        state.flags.cf = out_bit;
        state.flags.of = self.bit(shifted, bits - 1, state.rip)?;
        state.flags.sf = self.bit(shifted, bits - 1, state.rip)?;
        state.flags.zf = self.terms.eq(shifted, zero);
        state.flags.pf = self.parity(shifted);
        // The overflow flag is defined only for a one-bit shift.
        state.flags.of = if count == 1 {
            match kind {
                ShiftOp::Sal => {
                    let sign = self.bit(shifted, bits - 1, state.rip)?;
                    self.terms.xor(sign, out_bit)
                }
                ShiftOp::Shr => self.bit(value, bits - 1, state.rip)?,
                ShiftOp::Sar => self.constant(0, 1),
                ShiftOp::Rol | ShiftOp::Ror => overflow_before,
            }
        } else {
            overflow_before
        };
        self.write_operand(state, dst, op_size, shifted, ins_len)
    }

    /// The multiplication by a constant.
    fn imul_imm(
        &mut self,
        state: &mut State,
        dst: &Operand,
        src: &Operand,
        imm: i64,
        ins_len: usize,
        size: u8,
    ) -> Result<(), Refusal> {
        let op_size = self.op_size_of(dst, size);
        let width = op_size * 8;
        let left = self.read_operand(state, src, op_size, ins_len)?;
        // The product, truncated to the operand's width. The low bits of
        // a signed product are the low bits of the unsigned one, so the
        // chain shifts and adds the multiplier's set bits.
        let multiplier = (imm as u64) & super::terms::width_mask(width);
        let mut product: Option<TermId> = None;
        for index in 0..width {
            if multiplier >> index & 1 == 1 {
                let part = self.terms.shl(left, index);
                product = Some(match product {
                    None => part,
                    Some(current) => self.terms.add(current, part),
                });
            }
        }
        let result = match product {
            Some(value) => value,
            None => self.constant(0, width),
        };
        // The overflow flag is the signed product leaving the operand's
        // range, which is a range test on the signed operand.
        let signed = self
            .terms
            .sext(left, 64)
            .ok_or(Refusal::UnsupportedInstruction {
                address: state.rip,
                class: "a sign extension wider than the domain".to_string(),
            })?;
        let overflow = self.imul_overflow(signed, imm, width)?;
        state.flags.cf = overflow;
        state.flags.of = overflow;
        state.flags.sf = self.bit(result, width - 1, state.rip)?;
        let result_is_zero = self.constant(0, width);
        state.flags.zf = self.terms.eq(result, result_is_zero);
        state.flags.pf = self.parity(result);
        self.write_operand(state, dst, op_size, result, ins_len)
    }

    /// The overflow flag of a multiplication by a constant: the signed
    /// product leaving the operand's range.
    fn imul_overflow(
        &mut self,
        signed: TermId,
        imm: i64,
        width: u8,
    ) -> Result<TermId, Refusal> {
        let highest = 1i128 << (width - 1);
        let lowest = -highest;
        let highest = highest - 1;
        let multiplier = imm as i128;
        let (low, high) = if multiplier == 0 {
            (lowest, highest)
        } else if multiplier > 0 {
            (ceil_div(lowest, multiplier), floor_div(highest, multiplier))
        } else {
            (ceil_div(highest, multiplier), floor_div(lowest, multiplier))
        };
        let low = self.constant(low as u64, 64);
        let high = self.constant(high as u64, 64);
        let below = self.terms.slt(signed, low);
        let at_most_high = self.terms.sle(signed, high);
        let above = self.terms.not(at_most_high);
        Ok(self.terms.or(below, above))
    }

    /// The byte swap.
    fn bswap(&mut self, value: TermId, op_size: u8, address: u64) -> Result<TermId, Refusal> {
        let count = op_size as usize;
        if count < 2 {
            return Ok(value);
        }
        let mut bytes: Vec<TermId> = Vec::with_capacity(count);
        for index in 0..count {
            // Byte k of the swap is bits 8k..8k+7 of the value, like the
            // per-byte window the memory write uses.
            let low = (index * 8) as u8;
            bytes.push(self.terms.extract(value, low + 7, low).ok_or(Refusal::UnsupportedInstruction {
                address,
                class: "a byte of a value the domain does not hold".to_string(),
            })?);
        }
        bytes.reverse();
        self.join_bytes(&bytes, address)
    }

    /// The push of a concrete value.
    fn push(&mut self, state: &mut State, value: TermId) -> Result<(), Refusal> {
        let Some(concrete) = self.known_value(value) else {
            return Err(Refusal::SymbolicStackValue { address: state.rip });
        };
        let stack_pointer = self.known_value(state.regs[4]).ok_or(Refusal::SymbolicStackValue {
            address: state.rip,
        })?;
        let stack_pointer = stack_pointer.wrapping_sub(8);
        state.regs[4] = self.constant(stack_pointer, 64);
        let bytes = concrete.to_le_bytes();
        for (index, byte) in bytes.iter().enumerate() {
            let term = self.constant(*byte as u64, 8);
            self.write_byte(state, stack_pointer + index as u64, term)?;
        }
        Ok(())
    }

    /// The pop of a value.
    fn pop(
        &mut self,
        state: &mut State,
        dst: &Operand,
        ins_len: usize,
        size: u8,
    ) -> Result<(), Refusal> {
        let stack_pointer = self.known_value(state.regs[4]).ok_or(Refusal::SymbolicStackValue {
            address: state.rip,
        })?;
        let value = self.read_memory(state, stack_pointer, 8)?;
        state.regs[4] = self.constant(stack_pointer.wrapping_add(8), 64);
        let op_size = self.op_size_of(dst, size);
        self.write_operand(state, dst, op_size, value, ins_len)
    }

    /// The frame leave: the stack pointer takes the frame pointer and
    /// the frame pointer is popped.
    fn leave(&mut self, state: &mut State) -> Result<(), Refusal> {
        let frame = state.regs[5];
        let frame_value = self.known_value(frame).ok_or(Refusal::SymbolicStackValue {
            address: state.rip,
        })?;
        state.regs[4] = frame;
        let value = self.read_memory(state, frame_value, 8)?;
        state.regs[4] = self.constant(frame_value.wrapping_add(8), 64);
        state.regs[5] = value;
        Ok(())
    }

    /// The return: the address is popped, and the entry sentinel ends
    /// the path.
    fn ret(&mut self, state: &mut State, pop: u16) -> Result<Option<u64>, Refusal> {
        let stack_pointer = self.known_value(state.regs[4]).ok_or(Refusal::SymbolicStackValue {
            address: state.rip,
        })?;
        let value = self.read_memory(state, stack_pointer, 8)?;
        let target = self.known_value(value).ok_or(Refusal::SymbolicStackValue {
            address: state.rip,
        })?;
        state.regs[4] = self.constant(stack_pointer.wrapping_add(8 + pop as u64), 64);
        if target == RETURN_SENTINEL {
            return Ok(None);
        }
        Ok(Some(target))
    }
}

/// The name of an instruction class outside the domain.
fn describe(op: &Op) -> String {
    match op {
        Op::Imul { .. } => "a multiplication with a symbolic multiplier".to_string(),
        Op::MulAcc { .. } => "an accumulate multiplication".to_string(),
        Op::Div { .. } | Op::Idiv { .. } => "a division".to_string(),
        Op::ShiftCl { .. } => "a shift by a symbolic count".to_string(),
        Op::SignExtend { .. } => "a sign extension".to_string(),
        Op::Cqo { .. } => "a quotient extension".to_string(),
        Op::Bt { .. } | Op::BtImm { .. } => "a bit test".to_string(),
        Op::CountBits { .. } => "a bit count".to_string(),
        Op::Cmpxchg { .. } => "a compare and exchange".to_string(),
        Op::Xadd { .. } => "an exchange and add".to_string(),
        Op::Xchg { .. } => "an exchange".to_string(),
        Op::PushFlags | Op::PopFlags => "a flags transfer".to_string(),
        Op::Sahf | Op::Lahf => "a flags exchange".to_string(),
        Op::FlagOp { .. } => "a flag operation".to_string(),
        Op::StringOp { .. } => "a string operation".to_string(),
        Op::Loop { .. } => "a loop with a symbolic counter".to_string(),
        Op::Sse(_) => "an SSE/FP operation outside the symbolic integer domain".to_string(),
        Op::Avx(_) => "an AVX/AVX2 operation outside the symbolic integer domain".to_string(),
        Op::X87(_) => "an x87 operation outside the symbolic integer domain".to_string(),
        Op::Unsupported { why } => format!("an unsupported instruction: {why}"),
        Op::UnsupportedOwned { why } => format!("an unsupported instruction: {why}"),
        _ => "an instruction outside the domain".to_string(),
    }
}

fn transfer_class_x86(op: &Operand) -> &'static str {
    match op {
        Operand::RipRel(_) | Operand::Imm(_) | Operand::Abs(_) => "direct",
        Operand::Reg { .. } => "register_indirect",
        Operand::Mem { .. } => "memory_indirect",
        _ => "indirect",
    }
}

fn site_class_x86(op: &Op) -> String {
    match op {
        Op::JccNear { .. } => {
            "a conditional branch: solve_path_constraint answers it".to_string()
        }
        Op::Nop => "a nop".to_string(),
        Op::Ret { .. } => "a return".to_string(),
        Op::Unsupported { why } => format!("an unsupported instruction: {why}"),
        Op::UnsupportedOwned { why } => format!("an unsupported instruction: {why}"),
        _ => "an instruction that is neither a call nor a jump".to_string(),
    }
}

/// The floor of a division.
fn floor_div(a: i128, b: i128) -> i128 {
    let quotient = a / b;
    let rest = a % b;
    if rest != 0 && ((rest < 0) != (b < 0)) {
        quotient - 1
    } else {
        quotient
    }
}

/// The ceiling of a division.
fn ceil_div(a: i128, b: i128) -> i128 {
    let quotient = a / b;
    let rest = a % b;
    if rest != 0 && ((rest < 0) == (b < 0)) {
        quotient + 1
    } else {
        quotient
    }
}
