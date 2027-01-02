//! Typed SSA IR / pseudo-code lifter (GAP-7.5.1).
//!
//! Mounted into `core/procedures/analysis.rs` via `#[path]` so the rest of the
//! crate does not need a parent-module edit.

pub mod decode_mips;
pub mod decode_riscv;
pub mod emit;
pub mod flags;
pub mod interp;
pub mod lift_a64;
pub mod lift_a64_fp;
pub mod lift_a64_simd;
pub mod lift_a64_sve;
pub mod lift_a64_system;
pub mod lift_mips;
pub mod lift_riscv;
pub mod lift_x86;
pub mod optimize;
pub mod ssa;
pub mod stack;
pub mod types;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_riscv_mips;

use std::collections::BTreeMap;

use emit::claims_for_insn;
use lift_x86::{branch_pred, LiftInsn};
use optimize::optimize;
use ssa::{construct_ssa, BasicBlock, IrFunction, LiftBuilder};
use types::{IrOp, IrPred, IrType, ValueId};

/// Architecture hint for the procedure being lifted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    AArch64,
    RiscV32,
    RiscV64,
    Mips32 { little_endian: bool },
    Mips64 { little_endian: bool },
}

impl Arch {
    /// Whether a multi-byte value of this architecture is held in memory
    /// least-significant byte first.
    ///
    /// One authority for the byte order: the engines read their `little_endian`
    /// flag from the image's ELF data encoding, and this is the same fact
    /// expressed on the architecture hint the checker is handed, so a store or
    /// load claim is never read against a byte order the run did not use.
    pub fn little_endian(&self) -> bool {
        match self {
            Arch::X86_64 | Arch::AArch64 | Arch::RiscV32 | Arch::RiscV64 => true,
            Arch::Mips32 { little_endian } | Arch::Mips64 { little_endian } => *little_endian,
        }
    }
}

/// Minimal procedure view for the IR pipeline (owned copy of decoded instructions).
#[derive(Clone, Debug)]
pub struct ProcView {
    pub name: String,
    pub address: u64,
    pub arch: Arch,
    pub instructions: Vec<LiftInsn>,
}

/// Lift instruction text claims used by `certify_pseudo_code` / `collect_claims`.
pub fn lift_instruction_claims(insn: &LiftInsn) -> Vec<String> {
    claims_for_insn(insn)
}

/// Build typed SSA, optimize to fixed point, and emit structured pseudo-code.
/// Missing IR coverage is never hidden behind claim-line fallbacks.
pub fn structured_pseudo_code(proc: &ProcView) -> String {
    let mut func = lift_procedure(proc);
    construct_ssa(&mut func);
    optimize(&mut func);
    emit::emit_structured(&func)
}

/// Lift a whole procedure into a non-SSA IR function (one block per CFG region).
pub fn lift_procedure(proc: &ProcView) -> IrFunction {
    let mut func = IrFunction::new(&proc.name, proc.arch);
    func.gpr_bits = match proc.arch {
        Arch::RiscV32 | Arch::Mips32 { .. } => 32,
        _ => 64,
    };
    if proc.instructions.is_empty() {
        return func;
    }

    // Build leaders / blocks from instruction flow.
    // MIPS delay slots stay in the same block as the branch/jump/call; the
    // control transfer takes effect after the delay-slot instruction.
    let mut leaders = std::collections::BTreeSet::new();
    leaders.insert(0usize);
    for (i, insn) in proc.instructions.iter().enumerate() {
        if insn.is_branch || insn.is_call || insn.is_return || insn.is_terminal {
            let after = if insn.has_delay_slot { i + 2 } else { i + 1 };
            if after < proc.instructions.len() {
                leaders.insert(after);
            }
        }
        if insn.is_branch {
            if let Some(target) = insn.branch_target {
                if let Some(idx) = proc.instructions.iter().position(|x| x.address == target) {
                    leaders.insert(idx);
                }
            }
            for &(_, t) in &insn.switch_targets {
                if let Some(idx) = proc.instructions.iter().position(|x| x.address == t) {
                    leaders.insert(idx);
                }
            }
        }
    }
    let leaders: Vec<usize> = leaders.into_iter().collect();
    let mut index_to_block: BTreeMap<usize, usize> = BTreeMap::new();
    let mut addr_to_block: BTreeMap<u64, usize> = BTreeMap::new();
    for (bi, &start) in leaders.iter().enumerate() {
        let end = leaders.get(bi + 1).copied().unwrap_or(proc.instructions.len());
        for idx in start..end {
            index_to_block.insert(idx, bi);
            addr_to_block.insert(proc.instructions[idx].address, bi);
        }
        let address = proc.instructions.get(start).map(|i| i.address);
        func.blocks.push(BasicBlock {
            id: bi,
            address,
            insts: Vec::new(),
            successors: Vec::new(),
            predecessors: Vec::new(),
        });
    }

    // Lift instructions into their blocks, reusing register/flag state within a block
    // so SetCc/Cmov bind to the real CompareFlags / FlagsAfter / FCmp producers.
    let mut last_return: Option<ValueId> = None;
    let mut env: BTreeMap<String, ValueId> = BTreeMap::new();
    let mut flags = ValueId::NONE;
    let mut current_bi: Option<usize> = None;
    for (idx, insn) in proc.instructions.iter().enumerate() {
        let bi = index_to_block[&idx];
        if current_bi != Some(bi) {
            env.clear();
            flags = ValueId::NONE;
            current_bi = Some(bi);
        }
        let mut builder = LiftBuilder::continuing(&mut func, bi, insn.address, env, flags);
        match proc.arch {
            Arch::X86_64 => lift_x86::lift_into(&mut builder, insn),
            Arch::AArch64 => {
                if lift_a64_sve::lift_into(&mut builder, insn) {
                    // SVE before FP/SIMD: shared mnemonics with Z/P registers.
                } else if lift_a64_fp::lift_into(&mut builder, insn) {
                    // handled
                } else if lift_a64_system::lift_into(&mut builder, insn) {
                    // handled
                } else if lift_a64_simd::lift_into(&mut builder, insn) {
                    // handled
                } else {
                    lift_a64::lift_into(&mut builder, insn);
                }
            }
            Arch::RiscV32 | Arch::RiscV64 => lift_riscv::lift_into(&mut builder, insn),
            Arch::Mips32 { .. } | Arch::Mips64 { .. } => lift_mips::lift_into(&mut builder, insn),
        }
        if let Some(v) = builder.return_value {
            last_return = Some(v);
        }
        env = builder.env;
        flags = builder.flags;
        // MIPS (and similar): after a return's delay slot, rebind the ABI return
        // register so delay-slot writes (e.g. `addiu $v0, $zero, 0`) appear in Ret.
        if idx > 0 {
            let prev = &proc.instructions[idx - 1];
            let prev_jr_ra = prev.mnemonic.eq_ignore_ascii_case("jr")
                && prev
                    .operands
                    .first()
                    .is_some_and(|o| o == "$ra" || o == "ra");
            if prev.has_delay_slot && (prev.is_return || prev_jr_ra) {
                let gpr = match proc.arch {
                    Arch::RiscV32 | Arch::Mips32 { .. } => types::IrType::I32,
                    _ => types::IrType::I64,
                };
                let (name, ty) = match proc.arch {
                    Arch::Mips32 { .. } | Arch::Mips64 { .. } => {
                        if env.contains_key("$f0") || func.vars.contains_key("$f0") {
                            ("$f0", types::IrType::F64)
                        } else {
                            ("$v0", gpr)
                        }
                    }
                    Arch::RiscV32 | Arch::RiscV64 => {
                        if env.contains_key("fa0") || func.vars.contains_key("fa0") {
                            ("fa0", types::IrType::F64)
                        } else {
                            ("a0", types::IrType::I64)
                        }
                    }
                    Arch::AArch64 => ("x0", types::IrType::I64),
                    Arch::X86_64 => ("rax", types::IrType::I64),
                };
                let v = if let Some(&id) = env.get(name) {
                    id
                } else {
                    let mut b = LiftBuilder::continuing(&mut func, bi, insn.address, env, flags);
                    let id = b.read(name, ty);
                    env = b.env;
                    flags = b.flags;
                    id
                };
                last_return = Some(v);
                func.return_value = Some(v);
                func.return_ty = ty;
            }
        }
    }
    if let Some(v) = last_return {
        func.return_value = Some(v);
    }

    // Wire successors from trailing instruction flow.
    // When a block ends with a delay-slot insn, the preceding branch/call/return
    // owns the control transfer.
    for (bi, &_start) in leaders.iter().enumerate() {
        let end = leaders.get(bi + 1).copied().unwrap_or(proc.instructions.len());
        let last = &proc.instructions[end - 1];
        let transfer = if end >= 2 && proc.instructions[end - 2].has_delay_slot {
            &proc.instructions[end - 2]
        } else {
            last
        };
        let fallthrough = proc.instructions.get(end).map(|i| i.address);
        let mut succs = Vec::new();
        if transfer.is_return || transfer.is_terminal {
            // none
        } else if transfer.is_branch {
            if let Some(t) = transfer.branch_target {
                if let Some(&tb) = addr_to_block.get(&t) {
                    succs.push(tb);
                }
            }
            if transfer.branch_conditional || transfer.branch_likely {
                if let Some(ft) = fallthrough {
                    if let Some(&tb) = addr_to_block.get(&ft) {
                        if !succs.contains(&tb) {
                            succs.push(tb);
                        }
                    }
                }
            }
            for &(_, t) in &transfer.switch_targets {
                if let Some(&tb) = addr_to_block.get(&t) {
                    if !succs.contains(&tb) {
                        succs.push(tb);
                    }
                }
            }
            // Emit terminator ops at the delay-slot address (execution order).
            let term_addr = last.address;
            if transfer.branch_conditional {
                if succs.len() >= 2 {
                    let cond = resolve_branch_cond(&mut func, bi, transfer);
                    let term = types::IrInst::new(
                        ValueId(func.next_value),
                        IrType::Void,
                        IrOp::CondBr {
                            cond,
                            if_true: succs[0],
                            if_false: succs[1],
                        },
                    )
                    .at(term_addr);
                    func.next_value += 1;
                    while func.values.len() <= term.id.0 as usize {
                        func.values.push(types::IrInst::new(
                            ValueId(func.values.len() as u32),
                            IrType::Void,
                            IrOp::Undef { ty: IrType::Void },
                        ));
                    }
                    func.values[term.id.0 as usize] = term.clone();
                    func.blocks[bi].insts.push(term);
                }
            } else if let Some(&target) = succs.first() {
                let term = types::IrInst::new(
                    ValueId(func.next_value),
                    IrType::Void,
                    IrOp::Br { target },
                )
                .at(term_addr);
                func.next_value += 1;
                while func.values.len() <= term.id.0 as usize {
                    func.values.push(types::IrInst::new(
                        ValueId(func.values.len() as u32),
                        IrType::Void,
                        IrOp::Undef { ty: IrType::Void },
                    ));
                }
                func.values[term.id.0 as usize] = term.clone();
                func.blocks[bi].insts.push(term);
            }
        } else if transfer.is_call || !transfer.is_return {
            if let Some(ft) = fallthrough {
                if let Some(&tb) = addr_to_block.get(&ft) {
                    succs.push(tb);
                    let term = types::IrInst::new(
                        ValueId(func.next_value),
                        IrType::Void,
                        IrOp::Br { target: tb },
                    )
                    .at(last.address);
                    func.next_value += 1;
                    while func.values.len() <= term.id.0 as usize {
                        func.values.push(types::IrInst::new(
                            ValueId(func.values.len() as u32),
                            IrType::Void,
                            IrOp::Undef { ty: IrType::Void },
                        ));
                    }
                    func.values[term.id.0 as usize] = term.clone();
                    func.blocks[bi].insts.push(term);
                }
            }
        }
        if transfer.is_return {
            // Prefer the latest ABI return-register def in this block (covers
            // MIPS delay-slot writes to $v0/$f0) over the function-wide binding.
            let ret_val = latest_named_def_in_block(&func.blocks[bi], abi_return_names(proc.arch))
                .or(func.return_value);
            let term = types::IrInst::new(
                ValueId(func.next_value),
                IrType::Void,
                IrOp::Ret {
                    value: ret_val,
                },
            )
            .at(last.address);
            func.next_value += 1;
            while func.values.len() <= term.id.0 as usize {
                func.values.push(types::IrInst::new(
                    ValueId(func.values.len() as u32),
                    IrType::Void,
                    IrOp::Undef { ty: IrType::Void },
                ));
            }
            func.values[term.id.0 as usize] = term.clone();
            func.blocks[bi].insts.push(term);
        }
        func.blocks[bi].successors = succs;
    }
    func.recompute_predecessors();
    func
}

/// Prefer the Bool SetCc/ICmp already emitted by the branch lifter; otherwise
/// synthesize SetCc from the real mnemonic predicate + latest flags producer.
fn resolve_branch_cond(func: &mut IrFunction, bi: usize, last: &LiftInsn) -> ValueId {
    let existing = latest_bool_cond(&func.blocks[bi]);
    let real_flags = latest_flags_producer(&func.blocks[bi], existing);
    let mnem = last.mnemonic.to_ascii_lowercase();
    let pred_from_mnem = branch_pred(&mnem);

    if let Some(existing) = existing {
        let mut synced = None;
        if let Some(inst) = func.blocks[bi]
            .insts
            .iter_mut()
            .rev()
            .find(|i| i.id == existing)
        {
            if let IrOp::SetCc { pred, flags } = &mut inst.op {
                if flags.is_none() || *flags == ValueId(0) {
                    if let Some(real) = real_flags {
                        *flags = real;
                    }
                }
                if let Some(p) = pred_from_mnem {
                    *pred = p;
                }
            }
            synced = Some(inst.clone());
        }
        if let Some(inst) = synced {
            if (existing.0 as usize) < func.values.len() {
                func.values[existing.0 as usize] = inst;
            }
        }
        return existing;
    }

    let pred = pred_from_mnem.unwrap_or(IrPred::Ne);
    let flags = real_flags.unwrap_or(ValueId::NONE);
    let cond = ValueId(func.next_value);
    func.next_value += 1;
    let inst = types::IrInst::new(cond, IrType::Bool, IrOp::SetCc { pred, flags }).at(last.address);
    while func.values.len() <= cond.0 as usize {
        func.values.push(types::IrInst::new(
            ValueId(func.values.len() as u32),
            IrType::Void,
            IrOp::Undef { ty: IrType::Void },
        ));
    }
    func.values[cond.0 as usize] = inst.clone();
    func.blocks[bi].insts.push(inst);
    cond
}

fn latest_bool_cond(block: &BasicBlock) -> Option<ValueId> {
    // Prefer an explicit ICmp over a flag-based SetCc so structured emit
    // prints `a0 != 0` / `x1 >u x2` instead of `!flags.zero ? 1 : 0`.
    if let Some(id) = block.insts.iter().rev().find_map(|inst| match &inst.op {
        IrOp::ICmp { .. } if inst.ty == IrType::Bool => Some(inst.id),
        _ => None,
    }) {
        return Some(id);
    }
    block.insts.iter().rev().find_map(|inst| match &inst.op {
        IrOp::SetCc { .. } if inst.ty == IrType::Bool => Some(inst.id),
        _ => None,
    })
}

fn latest_flags_producer(block: &BasicBlock, before: Option<ValueId>) -> Option<ValueId> {
    for inst in block.insts.iter().rev() {
        if before == Some(inst.id) {
            continue;
        }
        match &inst.op {
            IrOp::CompareFlags { .. } | IrOp::FlagsAfter { .. } | IrOp::FCmp { .. } => {
                return Some(inst.id);
            }
            IrOp::Copy { value }
                if inst.comment.as_deref() == Some("def condition_flags") =>
            {
                return Some(*value);
            }
            _ => {}
        }
    }
    None
}

fn abi_return_names(arch: Arch) -> &'static [&'static str] {
    match arch {
        Arch::X86_64 => &["rax", "eax"],
        Arch::AArch64 => &["x0", "w0", "d0", "s0"],
        Arch::RiscV32 | Arch::RiscV64 => &["a0", "fa0"],
        Arch::Mips32 { .. } | Arch::Mips64 { .. } => &["$v0", "$f0"],
    }
}

fn latest_named_def_in_block(block: &BasicBlock, names: &[&str]) -> Option<ValueId> {
    for inst in block.insts.iter().rev() {
        if let Some(comment) = &inst.comment {
            if let Some(name) = comment.strip_prefix("def ") {
                if names.iter().any(|n| *n == name) {
                    return Some(inst.id);
                }
            }
        }
    }
    None
}
