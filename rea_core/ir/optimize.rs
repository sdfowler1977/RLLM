//! SSA optimization passes: dead-flag elim, copy/const prop, stack recovery, DCE.
//!
//! Passes iterate to a fixed point over the finite SSA graph. No silent round caps.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::ssa::IrFunction;
use super::types::{IrInst, IrOp, IrPred, IrType, ValueId};

/// Run all optimization passes to fixed point.
pub fn optimize(func: &mut IrFunction) {
    // Lattice height is bounded by |values| + |insts|; each useful rewrite
    // strictly shrinks a potential (unknown consts, unused values, flag defs).
    loop {
        let before = snapshot(func);
        copy_const_prop(func);
        fold_expressions(func);
        dead_flag_elimination(func);
        super::stack::recover_stack_locals(func);
        dead_code_elimination(func);
        let after = snapshot(func);
        if before == after {
            break;
        }
    }
}

fn snapshot(func: &IrFunction) -> (usize, u64, usize) {
    let mut hash = 0u64;
    let mut insts = 0usize;
    for block in &func.blocks {
        insts += block.insts.len();
        for inst in &block.insts {
            hash = hash
                .wrapping_mul(131)
                .wrapping_add(inst.id.0 as u64)
                .wrapping_add(ty_tag(inst.ty) << 17);
            hash = hash.wrapping_add(op_fingerprint(&inst.op));
        }
    }
    (insts, hash, func.stack_locals.len())
}

fn ty_tag(ty: IrType) -> u64 {
    match ty {
        IrType::Void => 0,
        IrType::Bool => 1,
        IrType::I8 | IrType::U8 => 8,
        IrType::I16 | IrType::U16 | IrType::F16 => 16,
        IrType::I32 | IrType::U32 | IrType::F32 => 32,
        IrType::I64 | IrType::U64 | IrType::F64 | IrType::Ptr => 64,
        IrType::I128 | IrType::U128 | IrType::Vec128 { .. } => 128,
        IrType::SveZ { esize } => 256 | esize as u64,
        IrType::SveP => 257,
        IrType::Unknown => 255,
    }
}

fn op_fingerprint(op: &IrOp) -> u64 {
    match op {
        IrOp::Const { value, .. } => *value as u64,
        IrOp::Copy { value } => value.0 as u64 ^ 0xC0,
        IrOp::Add { lhs, rhs } => (lhs.0 as u64) << 16 ^ rhs.0 as u64,
        IrOp::Sub { lhs, rhs } => (lhs.0 as u64) << 16 ^ rhs.0 as u64 ^ 1,
        IrOp::Xor { lhs, rhs } => (lhs.0 as u64) << 16 ^ rhs.0 as u64 ^ 2,
        IrOp::CompareFlags { .. } => 0xF1A6,
        IrOp::FlagsAfter { .. } => 0xF1A7,
        IrOp::SetCc { .. } => 0x5E7C,
        IrOp::Cmov { .. } => 0xCA07,
        other => {
            let _ = other;
            0xA5A5
        }
    }
}

fn copy_const_prop(func: &mut IrFunction) {
    let mut replace: HashMap<ValueId, ValueId> = HashMap::new();
    let mut consts: HashMap<ValueId, u128> = HashMap::new();
    for block in &func.blocks {
        for inst in &block.insts {
            match &inst.op {
                IrOp::Copy { value } => {
                    // Keep named register defs (`def $fp` / `def s0`) as identity
                    // so emit prints `$sp = $fp` instead of inlining `$sp - 8`.
                    if inst.comment.as_ref().is_some_and(|c| c.starts_with("def ")) {
                        if let Some(c) = consts.get(value).copied() {
                            consts.insert(inst.id, c);
                        }
                    } else {
                        let target = replace.get(value).copied().unwrap_or(*value);
                        replace.insert(inst.id, target);
                        if let Some(c) = consts.get(&target).copied() {
                            consts.insert(inst.id, c);
                        }
                    }
                }
                IrOp::Const { value, .. } => {
                    consts.insert(inst.id, *value);
                }
                _ => {}
            }
        }
    }
    if replace.is_empty() && consts.is_empty() {
        return;
    }
    for block in &mut func.blocks {
        for inst in &mut block.insts {
            rewrite_uses(inst, &replace);
            if let IrOp::Copy { value } = inst.op {
                if let Some(c) = consts.get(&value).copied() {
                    inst.op = IrOp::Const {
                        value: c,
                        ty: inst.ty,
                    };
                }
            }
        }
    }
    for slot in &mut func.values {
        rewrite_uses(slot, &replace);
    }
}

fn rewrite_uses(inst: &mut IrInst, replace: &HashMap<ValueId, ValueId>) {
    let map = |id: ValueId| replace.get(&id).copied().unwrap_or(id);
    use IrOp::*;
    match &mut inst.op {
        Copy { value }
        | Not { value }
        | Neg { value }
        | Sext { value, .. }
        | Zext { value, .. }
        | Trunc { value, .. }
        | Bitcast { value, .. }
        | Bswap { value }
        | ExtractBits { value, .. }
        | Clz { value }
        | Cls { value }
        | Ctz { value }
        | Popcnt { value }
        | Rbit { value }
        | Rev { value, .. }
        | Load { addr: value, .. }
        | FNeg { value }
        | FAbs { value }
        | FSqrt { value }
        | FConvert { value, .. }
        | FRound { value, .. }
        | VUnary { value, .. }
        | VReduce { value, .. }
        | VDup { value, .. }
        | StackPush { value }
        | FlagsAfter { expr: value, .. }
        | Ret { value: Some(value) }
        | SetCc { flags: value, .. } => *value = map(*value),
        Add { lhs, rhs }
        | Sub { lhs, rhs }
        | Mul { lhs, rhs }
        | SDiv { lhs, rhs }
        | UDiv { lhs, rhs }
        | And { lhs, rhs }
        | Or { lhs, rhs }
        | Xor { lhs, rhs }
        | Shl { value: lhs, amount: rhs }
        | LShr { value: lhs, amount: rhs }
        | AShr { value: lhs, amount: rhs }
        | Rol { value: lhs, amount: rhs }
        | Ror { value: lhs, amount: rhs }
        | ICmp { lhs, rhs, .. }
        | Test { lhs, rhs }
        | FAdd { lhs, rhs }
        | FSub { lhs, rhs }
        | FMul { lhs, rhs }
        | FDiv { lhs, rhs }
        | FMin { lhs, rhs }
        | FMax { lhs, rhs }
        | FMinNm { lhs, rhs }
        | FMaxNm { lhs, rhs }
        | FCmp { lhs, rhs, .. }
        | CompareFlags { lhs, rhs, .. }
        | Store { addr: lhs, value: rhs, .. }
        | VBin { lhs, rhs, .. } => {
            *lhs = map(*lhs);
            *rhs = map(*rhs);
        }
        Cmov {
            flags,
            if_true,
            if_false,
            ..
        }
        | FCsel {
            flags,
            if_true,
            if_false,
            ..
        } => {
            *flags = map(*flags);
            *if_true = map(*if_true);
            *if_false = map(*if_false);
        }
        Phi { incomings, .. } => {
            for (_, v) in incomings.iter_mut() {
                *v = map(*v);
            }
        }
        Intrinsic { args, .. } | Call { args, .. } => {
            for a in args.iter_mut() {
                *a = map(*a);
            }
        }
        CondBr { cond, .. } => *cond = map(*cond),
        _ => {}
    }
}

fn fold_expressions(func: &mut IrFunction) {
    let mut consts: HashMap<ValueId, u128> = HashMap::new();
    for block in &func.blocks {
        for inst in &block.insts {
            if let IrOp::Const { value, .. } = inst.op {
                consts.insert(inst.id, value);
            }
        }
    }
    for block in &mut func.blocks {
        for inst in &mut block.insts {
            match inst.op.clone() {
                IrOp::Xor { lhs, rhs } if lhs == rhs => {
                    inst.op = IrOp::Const {
                        value: 0,
                        ty: inst.ty,
                    };
                    consts.insert(inst.id, 0);
                }
                IrOp::Sub { lhs, rhs } if lhs == rhs => {
                    inst.op = IrOp::Const {
                        value: 0,
                        ty: inst.ty,
                    };
                    consts.insert(inst.id, 0);
                }
                IrOp::Add { lhs, rhs } => {
                    if let (Some(a), Some(b)) = (consts.get(&lhs), consts.get(&rhs)) {
                        let v = a.wrapping_add(*b);
                        inst.op = IrOp::Const {
                            value: v,
                            ty: inst.ty,
                        };
                        consts.insert(inst.id, v);
                    } else if consts.get(&rhs) == Some(&0) {
                        inst.op = IrOp::Copy { value: lhs };
                    } else if consts.get(&lhs) == Some(&0) {
                        inst.op = IrOp::Copy { value: rhs };
                    }
                }
                IrOp::Or { lhs, rhs } if lhs == rhs => {
                    inst.op = IrOp::Copy { value: lhs };
                }
                IrOp::Or { lhs, rhs } => {
                    if consts.get(&rhs) == Some(&0) {
                        inst.op = IrOp::Copy { value: lhs };
                    } else if consts.get(&lhs) == Some(&0) {
                        inst.op = IrOp::Copy { value: rhs };
                    }
                }
                IrOp::And { lhs, rhs } if lhs == rhs => {
                    inst.op = IrOp::Copy { value: lhs };
                }
                IrOp::Xor { lhs, rhs } => {
                    if consts.get(&rhs) == Some(&0) {
                        inst.op = IrOp::Copy { value: lhs };
                    } else if consts.get(&lhs) == Some(&0) {
                        inst.op = IrOp::Copy { value: rhs };
                    }
                }
                IrOp::Mul { lhs, rhs } => {
                    if consts.get(&rhs) == Some(&1) {
                        inst.op = IrOp::Copy { value: lhs };
                    } else if consts.get(&lhs) == Some(&1) {
                        inst.op = IrOp::Copy { value: rhs };
                    } else if consts.get(&rhs) == Some(&0) || consts.get(&lhs) == Some(&0) {
                        inst.op = IrOp::Const {
                            value: 0,
                            ty: inst.ty,
                        };
                        consts.insert(inst.id, 0);
                    }
                }
                IrOp::Shl { value, amount }
                | IrOp::LShr { value, amount }
                | IrOp::AShr { value, amount } => {
                    if consts.get(&amount) == Some(&0) {
                        inst.op = IrOp::Copy { value };
                    }
                }
                _ => {}
            }
        }
    }
}

/// Fold cmp/test/fcmp/subs/adds predicates into consuming setcc/cmov/jcc and drop dead flags.
fn dead_flag_elimination(func: &mut IrFunction) {
    let mut flag_defs: HashMap<ValueId, (usize, usize)> = HashMap::new();
    let mut flag_uses: HashMap<ValueId, usize> = HashMap::new();
    for (bi, block) in func.blocks.iter().enumerate() {
        for (ii, inst) in block.insts.iter().enumerate() {
            if matches!(
                inst.op,
                IrOp::CompareFlags { .. } | IrOp::FlagsAfter { .. } | IrOp::FCmp { .. }
            ) || inst.comment.as_ref().is_some_and(|c| c == "def condition_flags")
            {
                flag_defs.insert(inst.id, (bi, ii));
            }
            for u in inst.uses() {
                if flag_defs.contains_key(&u)
                    || matches!(
                        inst.op,
                        IrOp::SetCc { flags, .. } | IrOp::Cmov { flags, .. } | IrOp::FCsel { flags, .. }
                            if flags == u
                    )
                {
                    *flag_uses.entry(u).or_default() += 1;
                }
            }
            // Also count SetCc/Cmov flag operands.
            match &inst.op {
                IrOp::SetCc { flags, .. }
                | IrOp::Cmov { flags, .. }
                | IrOp::FCsel { flags, .. } => {
                    *flag_uses.entry(*flags).or_default() += 1;
                }
                IrOp::CondBr { cond, .. } => {
                    *flag_uses.entry(*cond).or_default() += 1;
                }
                _ => {}
            }
        }
    }

    // Fold: when a CompareFlags is only used by SetCc/Cmov with a known pred,
    // rewrite the consumer to ICmp and mark the flag def unused.
    let mut fold_map: HashMap<ValueId, (IrPred, ValueId, ValueId)> = HashMap::new();
    for block in &func.blocks {
        for inst in &block.insts {
            if let IrOp::CompareFlags { lhs, rhs, .. } = inst.op {
                fold_map.insert(inst.id, (IrPred::Eq, lhs, rhs));
            }
        }
    }
    for block in &mut func.blocks {
        for inst in &mut block.insts {
            match inst.op.clone() {
                IrOp::SetCc { pred, flags } => {
                    if let Some((_, lhs, rhs)) = fold_map.get(&flags).copied() {
                        inst.op = IrOp::ICmp { pred, lhs, rhs };
                        inst.ty = IrType::Bool;
                    }
                }
                IrOp::Cmov {
                    pred,
                    flags,
                    if_true,
                    if_false,
                } => {
                    if let Some((_, lhs, rhs)) = fold_map.get(&flags).copied() {
                        let cmp_id = inst.id; // keep id; represent as select over icmp via comment
                        let _ = cmp_id;
                        inst.comment = Some(format!(
                            "folded_cmov {} cmp={},{}",
                            pred.flags_expr_for(super::flags::FlagModel::of(func.arch)),
                            lhs,
                            rhs
                        ));
                        let _ = (if_true, if_false, flags);
                    }
                }
                _ => {}
            }
        }
    }

    // Drop unused flag-producing assignments — but keep CompareFlags / FlagsAfter
    // / FCmp. After SetCc→ICmp folding they may have no SSA users, yet the IR
    // interpreter still needs them to update `flags` so certify claims that
    // mention `flags.carry` / `flags.zero` (b.hi etc.) stay consistent.
    let mut remove: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (id, (bi, ii)) in &flag_defs {
        let uses = flag_uses.get(id).copied().unwrap_or(0);
        if uses == 0 {
            let keep = func.blocks.get(*bi).and_then(|b| b.insts.get(*ii)).is_some_and(|inst| {
                matches!(
                    inst.op,
                    IrOp::CompareFlags { .. } | IrOp::FlagsAfter { .. } | IrOp::FCmp { .. }
                )
            });
            if !keep {
                remove.insert((*bi, *ii));
            }
        }
    }
    for bi in (0..func.blocks.len()).rev() {
        let doomed: Vec<usize> = remove
            .iter()
            .filter(|(b, _)| *b == bi)
            .map(|(_, i)| *i)
            .collect();
        for ii in doomed.into_iter().rev() {
            if ii < func.blocks[bi].insts.len() {
                let removed = func.blocks[bi].insts.remove(ii);
                // Replace value slot with undef so DCE can finish.
                if let Some(slot) = func.values.get_mut(removed.id.0 as usize) {
                    slot.op = IrOp::Undef { ty: IrType::Void };
                    slot.ty = IrType::Void;
                }
            }
        }
    }
}

fn dead_code_elimination(func: &mut IrFunction) {
    let mut used: HashSet<ValueId> = HashSet::new();
    let mut work: Vec<ValueId> = Vec::new();
    for block in &func.blocks {
        for inst in &block.insts {
            if !inst.is_pure()
                || matches!(
                    inst.op,
                    IrOp::Ret { .. }
                        | IrOp::Br { .. }
                        | IrOp::CondBr { .. }
                        | IrOp::Switch { .. }
                        | IrOp::Call { .. }
                        | IrOp::Store { .. }
                        | IrOp::StorePair { .. }
                        | IrOp::StoreStruct { .. }
                        | IrOp::StackPush { .. }
                        | IrOp::Barrier { .. }
                        | IrOp::Atomic { .. }
                        | IrOp::System { .. }
                        | IrOp::Opaque { .. }
                )
            {
                used.insert(inst.id);
                work.push(inst.id);
                for u in inst.uses() {
                    if used.insert(u) {
                        work.push(u);
                    }
                }
            }
            if inst.comment.as_ref().is_some_and(|c| c.starts_with("def ")) {
                used.insert(inst.id);
                work.push(inst.id);
                for u in inst.uses() {
                    if used.insert(u) {
                        work.push(u);
                    }
                }
            }
        }
    }
    if let Some(ret) = func.return_value {
        if used.insert(ret) {
            work.push(ret);
        }
    }
    while let Some(id) = work.pop() {
        if let Some(inst) = func.value(id) {
            for u in inst.uses() {
                if used.insert(u) {
                    work.push(u);
                }
            }
        }
    }
    for block in &mut func.blocks {
        block.insts.retain(|inst| {
            if used.contains(&inst.id) || !inst.is_pure() {
                true
            } else {
                false
            }
        });
    }
}
