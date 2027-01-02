//! SSA construction: dominators, dominance frontiers, phi placement, renaming.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use super::types::{IrInst, IrOp, IrType, SsaVar, ValueId};

/// One basic block in the IR CFG.
#[derive(Clone, Debug, Default)]
pub struct BasicBlock {
    pub id: usize,
    pub address: Option<u64>,
    pub insts: Vec<IrInst>,
    pub successors: Vec<usize>,
    pub predecessors: Vec<usize>,
}

/// A typed SSA function over basic blocks.
#[derive(Clone, Debug)]
pub struct IrFunction {
    pub name: String,
    pub entry: usize,
    pub blocks: Vec<BasicBlock>,
    pub values: Vec<IrInst>,
    pub vars: BTreeMap<String, SsaVar>,
    pub return_ty: IrType,
    pub next_value: u32,
    /// Recovered frame slots keyed by frame coordinate, with the name and
    /// width each one is declared at.
    pub stack_locals: BTreeMap<i64, (String, IrType)>,
    /// What the emitter renders in place of the function's raw frame traffic:
    /// which stores define a recovered local, which loads read one, which
    /// frame bookkeeping lines the recovery replaced, and — when the frame
    /// could not be pinned — why it stayed raw.
    pub stack_recovery: super::stack::StackRecovery,
    pub return_value: Option<ValueId>,
    /// Native GPR width in bits (32 for MIPS32 / RV32, else 64).
    pub gpr_bits: u32,
    /// The instruction set the function was lifted from. The emitter reads it
    /// so a condition is written with the flag model of the architecture it
    /// came from, never with a fixed one.
    pub arch: super::Arch,
}

impl IrFunction {
    pub fn new(name: impl Into<String>, arch: super::Arch) -> Self {
        Self {
            name: name.into(),
            entry: 0,
            blocks: Vec::new(),
            values: Vec::new(),
            vars: BTreeMap::new(),
            return_ty: IrType::Unknown,
            next_value: 0,
            stack_locals: BTreeMap::new(),
            stack_recovery: super::stack::StackRecovery::default(),
            return_value: None,
            gpr_bits: 64,
            arch,
        }
    }

    pub fn ensure_var(&mut self, name: &str, ty: IrType) {
        self.vars.entry(name.to_string()).or_insert_with(|| SsaVar {
            name: name.to_string(),
            ty,
        });
    }

    pub fn recompute_predecessors(&mut self) {
        for block in &mut self.blocks {
            block.predecessors.clear();
        }
        let edges: Vec<(usize, usize)> = self
            .blocks
            .iter()
            .enumerate()
            .flat_map(|(src, block)| block.successors.iter().map(move |&dst| (src, dst)))
            .collect();
        let n = self.blocks.len();
        for (src, dst) in edges {
            if dst < n {
                self.blocks[dst].predecessors.push(src);
            }
        }
    }

    pub fn value(&self, id: ValueId) -> Option<&IrInst> {
        self.values.get(id.0 as usize)
    }

    pub fn push_inst(&mut self, block: usize, mut inst: IrInst) -> ValueId {
        if inst.id.is_none() {
            inst.id = ValueId(self.next_value);
            self.next_value = self.next_value.saturating_add(1);
        } else if inst.id.0 >= self.next_value {
            self.next_value = inst.id.0.saturating_add(1);
        }
        let id = inst.id;
        while self.values.len() <= id.0 as usize {
            self.values.push(IrInst::new(
                ValueId(self.values.len() as u32),
                IrType::Void,
                IrOp::Undef { ty: IrType::Void },
            ));
        }
        self.values[id.0 as usize] = inst.clone();
        self.blocks[block].insts.push(inst);
        id
    }
}

/// Immediate dominator tree + dominance frontiers.
#[derive(Clone, Debug)]
pub struct Dominators {
    pub idom: Vec<Option<usize>>,
    pub children: Vec<Vec<usize>>,
    pub frontiers: Vec<BTreeSet<usize>>,
    pub dom_set: Vec<BTreeSet<usize>>,
}

impl Dominators {
    pub fn compute(func: &IrFunction) -> Self {
        let n = func.blocks.len();
        let mut dom_set = vec![BTreeSet::new(); n];
        let all: BTreeSet<usize> = (0..n).collect();
        if n == 0 {
            return Self {
                idom: Vec::new(),
                children: Vec::new(),
                frontiers: Vec::new(),
                dom_set,
            };
        }
        for i in 0..n {
            dom_set[i] = all.clone();
        }
        dom_set[func.entry] = BTreeSet::from([func.entry]);
        loop {
            let mut changed = false;
            for node in 0..n {
                if node == func.entry {
                    continue;
                }
                let preds = &func.blocks[node].predecessors;
                let mut common = if let Some(&first) = preds.first() {
                    dom_set[first].clone()
                } else {
                    BTreeSet::new()
                };
                for &p in preds.iter().skip(1) {
                    common = common.intersection(&dom_set[p]).copied().collect();
                }
                common.insert(node);
                if common != dom_set[node] {
                    dom_set[node] = common;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut idom = vec![None; n];
        for node in 0..n {
            if node == func.entry {
                continue;
            }
            let mut closest: Option<usize> = None;
            let mut closest_len = 0usize;
            for &d in &dom_set[node] {
                if d == node {
                    continue;
                }
                let len = dom_set[d].len();
                if len > closest_len || (len == closest_len && closest.map(|c| d < c).unwrap_or(true))
                {
                    closest = Some(d);
                    closest_len = len;
                }
            }
            idom[node] = closest;
        }
        let mut children = vec![Vec::new(); n];
        for (node, &parent) in idom.iter().enumerate() {
            if let Some(p) = parent {
                children[p].push(node);
            }
        }
        let mut frontiers = vec![BTreeSet::new(); n];
        for node in 0..n {
            if func.blocks[node].predecessors.len() < 2 {
                continue;
            }
            for &p in &func.blocks[node].predecessors {
                let mut runner = Some(p);
                while runner != idom[node] {
                    let r = match runner {
                        Some(r) => r,
                        None => break,
                    };
                    frontiers[r].insert(node);
                    runner = idom[r];
                }
            }
        }
        Self {
            idom,
            children,
            frontiers,
            dom_set,
        }
    }

    pub fn dominates(&self, a: usize, b: usize) -> bool {
        self.dom_set.get(b).map(|set| set.contains(&a)).unwrap_or(false)
    }
}

fn defined_var_name(inst: &IrInst) -> Option<String> {
    if let Some(comment) = &inst.comment {
        if let Some(name) = comment.strip_prefix("def ") {
            return Some(name.to_string());
        }
        if let Some(name) = comment.strip_prefix("phi ") {
            return Some(name.to_string());
        }
    }
    if let IrOp::Intrinsic { name, .. } = &inst.op {
        if let Some(rest) = name.strip_prefix("def:") {
            return Some(rest.to_string());
        }
    }
    None
}

/// Convert a non-SSA function into pruned SSA with phis at dominance frontiers.
pub fn construct_ssa(func: &mut IrFunction) {
    if func.blocks.is_empty() {
        return;
    }
    func.recompute_predecessors();
    let dom = Dominators::compute(func);

    let mut defs: HashMap<String, BTreeSet<usize>> = HashMap::new();
    for (bi, block) in func.blocks.iter().enumerate() {
        for inst in &block.insts {
            if let Some(name) = defined_var_name(inst) {
                if !inst.comment.as_ref().is_some_and(|c| c.starts_with("phi ")) {
                    defs.entry(name).or_default().insert(bi);
                }
            }
        }
    }

    let mut phi_blocks: HashMap<String, BTreeSet<usize>> = HashMap::new();
    for (var, def_blocks) in &defs {
        let mut work: VecDeque<usize> = def_blocks.iter().copied().collect();
        let mut ever = def_blocks.clone();
        while let Some(block) = work.pop_front() {
            for &df in &dom.frontiers[block] {
                let entry = phi_blocks.entry(var.clone()).or_default();
                if entry.insert(df) && ever.insert(df) {
                    work.push_back(df);
                }
            }
        }
    }

    for (var, blocks) in &phi_blocks {
        let ty = func.vars.get(var).map(|v| v.ty).unwrap_or(IrType::Unknown);
        for &bi in blocks {
            let id = ValueId(func.next_value);
            func.next_value = func.next_value.saturating_add(1);
            let inst = IrInst::new(
                id,
                ty,
                IrOp::Phi {
                    ty,
                    incomings: Vec::new(),
                },
            )
            .with_comment(format!("phi {var}"));
            while func.values.len() <= id.0 as usize {
                func.values.push(IrInst::new(
                    ValueId(func.values.len() as u32),
                    IrType::Void,
                    IrOp::Undef { ty: IrType::Void },
                ));
            }
            func.values[id.0 as usize] = inst.clone();
            func.blocks[bi].insts.insert(0, inst);
        }
    }

    let mut stacks: HashMap<String, Vec<ValueId>> = HashMap::new();
    for name in func.vars.keys().cloned().chain(defs.keys().cloned()).chain(phi_blocks.keys().cloned())
    {
        stacks.entry(name).or_default();
    }
    rename_block(func, &dom, func.entry, &mut stacks);
}

fn rename_block(
    func: &mut IrFunction,
    dom: &Dominators,
    block: usize,
    stacks: &mut HashMap<String, Vec<ValueId>>,
) {
    let mut pushed: Vec<String> = Vec::new();
    let count = func.blocks[block].insts.len();
    for idx in 0..count {
        let id = func.blocks[block].insts[idx].id;
        let is_phi = matches!(func.blocks[block].insts[idx].op, IrOp::Phi { .. });
        if is_phi {
            if let Some(name) = defined_var_name(&func.blocks[block].insts[idx]) {
                stacks.entry(name.clone()).or_default().push(id);
                pushed.push(name);
            }
            continue;
        }
        if let Some(name) = defined_var_name(&func.blocks[block].insts[idx]) {
            stacks.entry(name.clone()).or_default().push(id);
            pushed.push(name);
        }
    }

    let successors = func.blocks[block].successors.clone();
    for succ in successors {
        let phis: Vec<(usize, String)> = func.blocks[succ]
            .insts
            .iter()
            .enumerate()
            .filter_map(|(i, inst)| {
                if matches!(inst.op, IrOp::Phi { .. }) {
                    Some((i, defined_var_name(inst)?))
                } else {
                    None
                }
            })
            .collect();
        for (phi_idx, name) in phis {
            let value = stacks
                .get(&name)
                .and_then(|s| s.last().copied())
                .unwrap_or(ValueId::NONE);
            let phi_id = func.blocks[succ].insts[phi_idx].id;
            if let IrOp::Phi { incomings, .. } = &mut func.blocks[succ].insts[phi_idx].op {
                if !incomings.iter().any(|(p, _)| *p == block) {
                    incomings.push((block, value));
                }
            }
            if let Some(slot) = func.values.get_mut(phi_id.0 as usize) {
                if let IrOp::Phi { incomings, .. } = &mut slot.op {
                    if !incomings.iter().any(|(p, _)| *p == block) {
                        incomings.push((block, value));
                    }
                }
            }
        }
    }

    for &child in &dom.children[block] {
        rename_block(func, dom, child, stacks);
    }

    for name in pushed.into_iter().rev() {
        if let Some(stack) = stacks.get_mut(&name) {
            stack.pop();
        }
    }
}

/// Builder helpers used by architecture lifters.
#[derive(Debug)]
pub struct LiftBuilder<'a> {
    pub func: &'a mut IrFunction,
    pub block: usize,
    pub address: u64,
    pub env: BTreeMap<String, ValueId>,
    pub flags: ValueId,
    pub return_value: Option<ValueId>,
}

impl<'a> LiftBuilder<'a> {
    pub fn new(func: &'a mut IrFunction, block: usize, address: u64) -> Self {
        Self::continuing(func, block, address, BTreeMap::new(), ValueId::NONE)
    }

    /// Continue lifting inside a block with carried register/flag bindings.
    pub fn continuing(
        func: &'a mut IrFunction,
        block: usize,
        address: u64,
        env: BTreeMap<String, ValueId>,
        flags: ValueId,
    ) -> Self {
        Self {
            func,
            block,
            address,
            env,
            flags,
            return_value: None,
        }
    }

    /// Bind SetCc/Cmov/FCsel to a real flags producer, materializing a read only once.
    pub fn ensure_flags(&mut self) -> ValueId {
        if !self.flags.is_none() {
            return self.flags;
        }
        self.func.ensure_var("condition_flags", IrType::U8);
        let id = self.emit(
            IrType::U8,
            IrOp::Intrinsic {
                name: "read:condition_flags".into(),
                args: Vec::new(),
                ty: IrType::U8,
            },
        );
        self.flags = id;
        id
    }

    pub fn read(&mut self, name: &str, ty: IrType) -> ValueId {
        if let Some(id) = self.env.get(name).copied() {
            return id;
        }
        self.func.ensure_var(name, ty);
        let id = ValueId(self.func.next_value);
        self.func.next_value = self.func.next_value.saturating_add(1);
        let inst = IrInst::new(
            id,
            ty,
            IrOp::Intrinsic {
                name: format!("read:{name}"),
                args: Vec::new(),
                ty,
            },
        )
        .at(self.address);
        while self.func.values.len() <= id.0 as usize {
            self.func.values.push(IrInst::new(
                ValueId(self.func.values.len() as u32),
                IrType::Void,
                IrOp::Undef { ty: IrType::Void },
            ));
        }
        self.func.values[id.0 as usize] = inst.clone();
        self.func.blocks[self.block].insts.push(inst);
        self.env.insert(name.to_string(), id);
        id
    }

    pub fn write(&mut self, name: &str, ty: IrType, value: ValueId) -> ValueId {
        self.func.ensure_var(name, ty);
        let id = ValueId(self.func.next_value);
        self.func.next_value = self.func.next_value.saturating_add(1);
        let inst = IrInst::new(id, ty, IrOp::Copy { value })
            .at(self.address)
            .with_comment(format!("def {name}"));
        while self.func.values.len() <= id.0 as usize {
            self.func.values.push(IrInst::new(
                ValueId(self.func.values.len() as u32),
                IrType::Void,
                IrOp::Undef { ty: IrType::Void },
            ));
        }
        self.func.values[id.0 as usize] = inst.clone();
        self.func.blocks[self.block].insts.push(inst);
        self.env.insert(name.to_string(), id);
        // AArch64 FP returns use s0/d0/…; RISC-V `s0` is the frame pointer / saved
        // register, so never auto-track bare `s0` as the ABI return here. Lifters
        // that return through s0/d0 on AArch64 still update return_value explicitly
        // at `ret`, and writes to a0/fa0/x0/$v0/$f0 keep the cache warm for emit.
        if matches!(
            name,
            "rax" | "eax" | "ax" | "al" | "xmm0" | "w0" | "x0" | "v0" | "d0" | "h0" | "b0"
                | "a0" | "fa0" | "$v0" | "$2" | "$f0"
        ) {
            self.return_value = Some(id);
            self.func.return_value = Some(id);
            self.func.return_ty = ty;
        }
        if name == "condition_flags" {
            // Bind consumers to the flags-producing value (CompareFlags / FCmp /
            // FlagsAfter), not the Copy def wrapper, so dead-flag fold works.
            self.flags = value;
        }
        id
    }

    pub fn emit(&mut self, ty: IrType, op: IrOp) -> ValueId {
        let id = ValueId(self.func.next_value);
        self.func.next_value = self.func.next_value.saturating_add(1);
        let inst = IrInst::new(id, ty, op).at(self.address);
        while self.func.values.len() <= id.0 as usize {
            self.func.values.push(IrInst::new(
                ValueId(self.func.values.len() as u32),
                IrType::Void,
                IrOp::Undef { ty: IrType::Void },
            ));
        }
        self.func.values[id.0 as usize] = inst.clone();
        self.func.blocks[self.block].insts.push(inst);
        id
    }

    pub fn const_u(&mut self, value: u64, ty: IrType) -> ValueId {
        self.emit(ty, IrOp::Const { value: value as u128, ty })
    }

    pub fn opaque(&mut self, mnemonic: &str, operands: &[String]) -> ValueId {
        self.emit(
            IrType::Unknown,
            IrOp::Opaque {
                mnemonic: mnemonic.to_string(),
                operands: operands.to_vec(),
                ty: IrType::Unknown,
            },
        )
    }
}
