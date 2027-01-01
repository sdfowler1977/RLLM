//! Stack-frame slot analysis and named-local recovery (GAP-7.5 residue item 1).
//!
//! A lifted function reaches the emitter with its frame machinery intact: the
//! prologue moves the stack pointer to open a frame, saves the return address
//! and the callee-saved registers into slots, the body shuttles values through
//! further slots, and the epilogue loads the saved registers back and closes
//! the frame. None of that is a fact about the source. This module recovers the
//! slots the frame opens as named locals and records what the emitter must
//! render in place of the raw traffic — or states exactly which slot kept its
//! raw frame ops and which condition it failed.
//!
//! The analysis is a forward dataflow over the function's own CFG that carries
//! the frame coordinate of the stack pointer and of the frame pointer through
//! every block, so a slot is named by where it sits in the frame, never by the
//! text of one operand. Both registers start at coordinate 0, the frame the
//! caller handed the function: a base a function never rewrites is read at that
//! coordinate, so `[rbp - 0x10]` in a function that never moves rbp is still
//! sixteen bytes inside the frame the function owns. `add sp, sp, #-16` moves
//! the coordinate to -16, so `[sp + 0x8]` addressed after it is coordinate -8 —
//! the same slot as `[sp + 0x18]` addressed before it. Grouping by coordinate
//! is what lets a store in the prologue and a load in the epilogue be seen as
//! one slot.
//!
//! A slot becomes a recovered local only when all four conditions hold:
//!
//!   * its address is a plain base-plus-displacement stack operand (no index
//!     register, no scale, no symbol, no writeback),
//!   * the address does not escape: every use of it is the address operand of a
//!     scalar store or a scalar load,
//!   * the slot lies inside the frame the function opened — below the frame
//!     base the caller owns, and above the outgoing-argument region when the
//!     function calls anything,
//!   * the slot is written before it is read on every path that reads it.
//!
//! Recovery is all-or-nothing for one function. If any stack slot fails a
//! condition the function keeps every raw frame op and the failure travels with
//! the function as a residual, so a half-rewritten frame is never emitted and
//! the residual names the slot and the condition. Nothing here is guessed: a
//! slot the analysis cannot place is reported, not named.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use super::ssa::IrFunction;
use super::types::{IrInst, IrOp, IrType, MemShape, ValueId};
use super::Arch;

/// A recovered local: the frame coordinate it lives at, the name it is given
/// and the width of the slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredSlot {
    pub coord: i64,
    pub name: String,
    pub ty: IrType,
}

/// What the emitter renders in place of a function's raw frame traffic.
#[derive(Clone, Debug, Default)]
pub struct StackRecovery {
    /// Recovered slots, ordered by frame coordinate.
    pub slots: Vec<RecoveredSlot>,
    /// Store instruction -> the recovered local it defines.
    pub store_locals: BTreeMap<ValueId, String>,
    /// Load instruction -> the recovered local it reads.
    pub load_locals: BTreeMap<ValueId, String>,
    /// Address operands consumed by a recovered store/load: no longer printed.
    pub absorbed_addresses: BTreeSet<ValueId>,
    /// Frame bookkeeping that only opens or closes the recovered locals' storage.
    pub suppressed: BTreeSet<ValueId>,
    /// Why the function kept its raw frame ops. `None` when nothing stayed raw.
    pub residual: Option<String>,
}

impl StackRecovery {
    /// Whether this function's frame traffic was rendered as named locals.
    pub fn recovered(&self) -> bool {
        !self.slots.is_empty()
    }
}

/// The stack pointer's names on an architecture.
fn sp_names(arch: Arch) -> &'static [&'static str] {
    match arch {
        Arch::X86_64 => &["rsp", "esp"],
        Arch::AArch64 => &["sp"],
        Arch::RiscV32 | Arch::RiscV64 => &["sp", "x2"],
        Arch::Mips32 { .. } | Arch::Mips64 { .. } => &["$sp", "$29", "sp"],
    }
}

/// The frame pointer's names on an architecture.
fn fp_names(arch: Arch) -> &'static [&'static str] {
    match arch {
        Arch::X86_64 => &["rbp", "ebp"],
        Arch::AArch64 => &["x29", "fp"],
        Arch::RiscV32 | Arch::RiscV64 => &["s0", "fp", "x8"],
        Arch::Mips32 { .. } | Arch::Mips64 { .. } => &["$fp", "$s8", "$30", "fp"],
    }
}

fn is_sp(arch: Arch, reg: &str) -> bool {
    let reg = reg.to_ascii_lowercase();
    sp_names(arch).iter().any(|name| *name == reg)
}

fn is_fp(arch: Arch, reg: &str) -> bool {
    let reg = reg.to_ascii_lowercase();
    fp_names(arch).iter().any(|name| *name == reg)
}

/// Parse a plain base-plus-displacement stack operand out of a lifted address
/// expression. Accepted forms are the ones the lifters emit for a frame slot:
/// `[rbp - 0x10]`, `[rsp+0x8]`, `[sp]`, `[sp, #16]`, `[sp, #-8]!`,
/// `[x29, #-16]`, `[$sp + 0x4]`. An operand carrying an index register, a
/// scale, a symbol or a scalable-vector multiple is refused: those address
/// something other than a fixed slot in this frame.
fn parse_mem_operand(expr: &str) -> Option<(String, i64)> {
    let mut text = expr.trim().trim_end_matches('!').trim();
    if let Some(pos) = text.find('[') {
        let prefix = text[..pos].trim().to_ascii_lowercase();
        let allowed_prefix = prefix.is_empty()
            || matches!(
                prefix.as_str(),
                "byte ptr"
                    | "word ptr"
                    | "dword ptr"
                    | "qword ptr"
                    | "tbyte ptr"
                    | "oword ptr"
                    | "xmmword ptr"
                    | "ymmword ptr"
                    | "zmmword ptr"
                    | "ptr"
            );
        if !allowed_prefix {
            return None;
        }
        text = &text[pos..];
    }
    let inner = text.strip_prefix('[')?.strip_suffix(']')?.trim();
    let fields: Vec<&str> = inner.split(',').map(|f| f.trim()).collect();
    let first = fields.first()?.to_string();
    if first.is_empty() {
        return None;
    }
    let base_len = first
        .char_indices()
        .find(|(_, c)| !(*c == '$' || *c == '_' || c.is_ascii_alphanumeric()))
        .map(|(index, _)| index)
        .unwrap_or(first.len());
    if base_len == 0 {
        return None;
    }
    let base = first[..base_len].to_string();
    let mut offset: i64 = 0;
    let tail = first[base_len..].trim();
    if !tail.is_empty() {
        offset = offset.checked_add(parse_displacement(tail)?)?;
    }
    for field in fields.iter().skip(1) {
        offset = offset.checked_add(parse_displacement(field)?)?;
    }
    Some((base, offset))
}

/// One signed displacement: `-0x10`, `+ 0x8`, `#16`, `#-8`, `16`.
fn parse_displacement(field: &str) -> Option<i64> {
    let text = field.trim().trim_start_matches('#').trim();
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest.trim()),
        None => match text.strip_prefix('+') {
            Some(rest) => (false, rest.trim()),
            None => (false, text),
        },
    };
    if rest.is_empty() {
        return None;
    }
    let magnitude = match rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        Some(hex) => {
            if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            i64::from_str_radix(hex, 16).ok()?
        }
        None => {
            if !rest.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            rest.parse::<i64>().ok()?
        }
    };
    Some(if negative { -magnitude } else { magnitude })
}

/// The frame coordinate of the stack pointer and the frame pointer.
///
/// `None` is "not pinned": on some path reaching this point the register was
/// set from something the analysis cannot place, so a displacement off it names
/// no slot the analysis can vouch for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FrameState {
    sp: Option<i64>,
    fp: Option<i64>,
}

impl FrameState {
    fn unpinned() -> Self {
        Self { sp: None, fp: None }
    }

    /// At entry both registers hold the frame base the caller handed over.
    fn entry() -> Self {
        Self {
            sp: Some(0),
            fp: Some(0),
        }
    }

    fn meet(self, other: Self) -> Self {
        fn same(a: Option<i64>, b: Option<i64>) -> Option<i64> {
            match (a, b) {
                (Some(x), Some(y)) if x == y => Some(x),
                _ => None,
            }
        }
        Self {
            sp: same(self.sp, other.sp),
            fp: same(self.fp, other.fp),
        }
    }
}

/// What one walk of a block produced.
struct Walk {
    out: FrameState,
    /// The frame state at each instruction, before it runs.
    states: BTreeMap<ValueId, FrameState>,
    /// The frame coordinate each instruction's value carries, when it carries one.
    coords: HashMap<ValueId, Option<i64>>,
}

/// Walk one block transferring the frame coordinate of sp/fp through it.
fn walk_block(func: &IrFunction, block: usize, entry: FrameState, record: bool) -> Walk {
    let mut state = entry;
    let mut states = BTreeMap::new();
    let mut coords: HashMap<ValueId, Option<i64>> = HashMap::new();
    for inst in &func.blocks[block].insts {
        if record {
            states.insert(inst.id, state);
        }
        let coord = op_coord(func, &inst.op, state, &coords);
        coords.insert(inst.id, coord);
        if let Some(name) = inst.comment.as_deref().and_then(|c| c.strip_prefix("def ")) {
            if matches!(inst.op, IrOp::Copy { .. }) {
                if is_sp(func.arch, name) {
                    state.sp = coord;
                } else if is_fp(func.arch, name) {
                    state.fp = coord;
                }
            }
        }
    }
    Walk {
        out: state,
        states,
        coords,
    }
}

/// The frame coordinate an instruction's value carries, when it is frame
/// arithmetic the analysis can follow.
fn op_coord(
    func: &IrFunction,
    op: &IrOp,
    state: FrameState,
    coords: &HashMap<ValueId, Option<i64>>,
) -> Option<i64> {
    let operand = |id: &ValueId| coords.get(id).copied().flatten();
    match op {
        IrOp::Intrinsic { name, .. } => {
            let reg = name.strip_prefix("read:")?;
            if is_sp(func.arch, reg) {
                state.sp
            } else if is_fp(func.arch, reg) {
                state.fp
            } else {
                None
            }
        }
        IrOp::Const { value, .. } => Some(const_signed(*value, func)),
        IrOp::Copy { value } => operand(value),
        IrOp::Add { lhs, rhs } => Some(operand(lhs)?.wrapping_add(operand(rhs)?)),
        IrOp::Sub { lhs, rhs } => Some(operand(lhs)?.wrapping_sub(operand(rhs)?)),
        _ => None,
    }
}

/// Read a constant at the native register width: a frame displacement is
/// signed at the width the architecture computes in.
fn const_signed(value: u128, func: &IrFunction) -> i64 {
    let bits = func.gpr_bits.clamp(8, 64);
    let raw = (value as u64) & width_mask(bits);
    if bits < 64 && (raw >> (bits - 1)) & 1 == 1 {
        (raw | !width_mask(bits)) as i64
    } else {
        raw as i64
    }
}

fn width_mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else if bits == 0 {
        0
    } else {
        (1u64 << bits) - 1
    }
}

/// The blocks reachable from the entry block.
fn reachable_blocks(func: &IrFunction) -> BTreeSet<usize> {
    let mut seen = BTreeSet::new();
    if func.blocks.get(func.entry).is_none() {
        return seen;
    }
    let mut queue = VecDeque::from([func.entry]);
    seen.insert(func.entry);
    while let Some(block) = queue.pop_front() {
        for &succ in &func.blocks[block].successors {
            if succ < func.blocks.len() && seen.insert(succ) {
                queue.push_back(succ);
            }
        }
    }
    seen
}

/// Iteration budget: the frame-coordinate lattice has height 3 per register and
/// the must-written lattice has height |slots|+1 per coordinate, so a round
/// count proportional to the block count converges and never silently stops
/// short of the fixed point.
fn round_budget(blocks: usize, extra: usize) -> usize {
    blocks.saturating_mul(extra.max(2)).saturating_add(16)
}

/// The frame state entering each block.
fn frame_states(func: &IrFunction, reachable: &BTreeSet<usize>) -> Vec<FrameState> {
    let count = func.blocks.len();
    let mut entry_states = vec![FrameState::unpinned(); count];
    if reachable.contains(&func.entry) {
        entry_states[func.entry] = FrameState::entry();
    }
    let mut exit_states = vec![FrameState::unpinned(); count];
    for _ in 0..round_budget(count, 4) {
        let mut changed = false;
        for block in 0..count {
            if !reachable.contains(&block) {
                continue;
            }
            let out = walk_block(func, block, entry_states[block], false).out;
            if out != exit_states[block] {
                exit_states[block] = out;
                changed = true;
            }
        }
        for block in 0..count {
            if !reachable.contains(&block) || block == func.entry {
                continue;
            }
            let preds = &func.blocks[block].predecessors;
            let merged = match preds.first() {
                Some(&first) => preds
                    .iter()
                    .skip(1)
                    .fold(exit_states[first], |acc, &pred| acc.meet(exit_states[pred])),
                None => FrameState::unpinned(),
            };
            if merged != entry_states[block] {
                entry_states[block] = merged;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    entry_states
}

/// A stack address operand the analysis found.
struct Site {
    addr: ValueId,
    base: FrameBase,
    offset: i64,
    state: FrameState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameBase {
    Sp,
    Fp,
}

/// Where an address operand's value is used.
#[derive(Clone, Default)]
struct Uses {
    stores: Vec<ValueId>,
    loads: Vec<ValueId>,
    /// Used by anything but the address of a scalar load or store: the address
    /// escaped the frame, or it addresses a pair/structure/atomic access whose
    /// extent this analysis does not name.
    escaped: bool,
}

/// Per-slot candidate: one frame coordinate's stores, loads and address
/// operands.
#[derive(Default)]
struct Candidate {
    stores: Vec<ValueId>,
    loads: Vec<ValueId>,
    addrs: Vec<ValueId>,
    ty: Option<IrType>,
}

/// Recover the frame's slots as named locals, or state what stayed raw.
///
/// Runs after SSA construction and the optimiser, so every access it sees is
/// the access the emitter will print.
pub fn recover_stack_locals(func: &mut IrFunction) {
    func.recompute_predecessors();
    let recovery = analyse(func);
    if let Some(reason) = recovery.residual.clone() {
        // All or nothing: a frame the analysis cannot pin keeps every raw op and
        // carries the reason, so no slot is half-renamed and nothing is guessed.
        func.stack_recovery = StackRecovery {
            residual: Some(reason),
            ..StackRecovery::default()
        };
        return;
    }
    for slot in &recovery.slots {
        func.stack_locals
            .insert(slot.coord, (slot.name.clone(), slot.ty));
        func.ensure_var(&slot.name, slot.ty);
    }
    func.stack_recovery = recovery;
}

fn analyse(func: &IrFunction) -> StackRecovery {
    let mut recovery = StackRecovery::default();
    if func.blocks.is_empty() {
        return recovery;
    }
    let reachable = reachable_blocks(func);
    let entry_states = frame_states(func, &reachable);

    // Every instruction's frame state, for the addresses to be placed in the
    // frame they were taken in.
    let mut states: BTreeMap<ValueId, FrameState> = BTreeMap::new();
    for block in &reachable {
        let walk = walk_block(func, *block, entry_states[*block], true);
        states.extend(walk.states);
    }

    // The stack address operands: an AddressOf whose operand is a plain
    // displacement off this architecture's stack pointer or frame pointer.
    let mut sites: Vec<Site> = Vec::new();
    for block in &reachable {
        for inst in &func.blocks[*block].insts {
            if let IrOp::AddressOf { expr, .. } = &inst.op {
                let (base_name, offset) = match parse_mem_operand(expr) {
                    Some(parsed) => parsed,
                    None => continue,
                };
                let base = if is_sp(func.arch, &base_name) {
                    FrameBase::Sp
                } else if is_fp(func.arch, &base_name) {
                    FrameBase::Fp
                } else {
                    continue;
                };
                let state = states
                    .get(&inst.id)
                    .copied()
                    .unwrap_or_else(FrameState::unpinned);
                sites.push(Site {
                    addr: inst.id,
                    base,
                    offset,
                    state,
                });
            }
        }
    }
    if sites.is_empty() {
        return recovery;
    }

    let site_ids: BTreeSet<ValueId> = sites.iter().map(|site| site.addr).collect();
    let mut uses: BTreeMap<ValueId, Uses> = BTreeMap::new();
    for block in &reachable {
        for inst in &func.blocks[*block].insts {
            match &inst.op {
                IrOp::Store { addr, value, .. } => {
                    if site_ids.contains(addr) {
                        uses.entry(*addr).or_default().stores.push(inst.id);
                    }
                    if site_ids.contains(value) {
                        uses.entry(*value).or_default().escaped = true;
                    }
                }
                IrOp::Load { addr, .. } => {
                    if site_ids.contains(addr) {
                        uses.entry(*addr).or_default().loads.push(inst.id);
                    }
                }
                _ => {
                    for used in inst.uses() {
                        if site_ids.contains(&used) {
                            uses.entry(used).or_default().escaped = true;
                        }
                    }
                }
            }
        }
    }

    let mut reasons: BTreeSet<String> = BTreeSet::new();
    let frame_ops_kept = |func: &IrFunction| -> bool {
        func.blocks.iter().enumerate().any(|(block, body)| {
            reachable.contains(&block)
                && body
                    .insts
                    .iter()
                    .any(|inst| matches!(inst.op, IrOp::StackPush { .. } | IrOp::StackPop { .. }))
        })
    };
    if frame_ops_kept(func) {
        reasons.insert("the frame is saved with push/pop".to_string());
    }
    let calls_out = func.blocks.iter().enumerate().any(|(block, body)| {
        reachable.contains(&block)
            && body
                .insts
                .iter()
                .any(|inst| matches!(inst.op, IrOp::Call { .. }))
    });

    let mut candidates: BTreeMap<i64, Candidate> = BTreeMap::new();
    for site in &sites {
        let base = match site.base {
            FrameBase::Sp => site.state.sp,
            FrameBase::Fp => site.state.fp,
        };
        let base = match base {
            Some(base) => base,
            None => {
                reasons.insert("a stack access has an unpinned stack or frame base".to_string());
                continue;
            }
        };
        let coord = base.wrapping_add(site.offset);
        if coord >= 0 {
            // At or above the frame base is the caller's: its argument area, the
            // incoming stack arguments and the return address of the caller.
            reasons.insert(format!("slot {coord} is not below the frame base"));
            continue;
        }
        let used = uses.get(&site.addr).cloned().unwrap_or_default();
        if used.escaped {
            reasons.insert(format!("slot {coord} address escapes the frame"));
            continue;
        }
        if used.stores.is_empty() && used.loads.is_empty() {
            // An address computed and never used addresses nothing the emitter
            // prints; the optimiser's dead-code pass removes it.
            continue;
        }
        if calls_out {
            match site.state.sp {
                Some(sp) if coord >= sp => {
                    reasons.insert(format!("slot {coord} lies in the outgoing argument region"));
                    continue;
                }
                None => {
                    reasons.insert(format!(
                        "slot {coord} sits where the stack pointer is unpinned"
                    ));
                    continue;
                }
                _ => {}
            }
        }
        let candidate = candidates.entry(coord).or_default();
        if candidate.ty.is_none() {
            candidate.ty = used.stores.iter().find_map(|id| store_ty(func, *id));
        }
        candidate.stores.extend(used.stores);
        candidate.loads.extend(used.loads);
        candidate.addrs.push(site.addr);
    }
    if candidates.is_empty() && reasons.is_empty() {
        return recovery;
    }
    // A slot read on any path and never written anywhere has no definition the
    // recovery could name: it is read out of whatever the frame held.
    for (coord, candidate) in &candidates {
        if candidate.stores.is_empty() {
            reasons.insert(format!("slot {coord} is read but never written"));
        }
    }

    // Every candidate slot must be written before it is read on every path that
    // reaches the read. A must-written set per block: entry holds nothing, a
    // store adds its slot, a block's entry state is the intersection over its
    // predecessors.
    let all: BTreeSet<i64> = candidates.keys().copied().collect();
    let mut store_at: BTreeMap<ValueId, i64> = BTreeMap::new();
    let mut load_at: BTreeMap<ValueId, i64> = BTreeMap::new();
    for (coord, candidate) in &candidates {
        for id in &candidate.stores {
            store_at.insert(*id, *coord);
        }
        for id in &candidate.loads {
            load_at.insert(*id, *coord);
        }
    }
    let count = func.blocks.len();
    let mut in_written = vec![all.clone(); count];
    if reachable.contains(&func.entry) {
        in_written[func.entry] = BTreeSet::new();
    }
    let mut out_written = vec![BTreeSet::new(); count];
    for _ in 0..round_budget(count, all.len() + 2) {
        let mut changed = false;
        for block in 0..count {
            if !reachable.contains(&block) {
                continue;
            }
            let mut written = in_written[block].clone();
            for inst in &func.blocks[block].insts {
                if let Some(coord) = store_at.get(&inst.id) {
                    written.insert(*coord);
                }
            }
            if written != out_written[block] {
                out_written[block] = written;
                changed = true;
            }
        }
        for block in 0..count {
            if !reachable.contains(&block) || block == func.entry {
                continue;
            }
            let preds = &func.blocks[block].predecessors;
            let merged = match preds.first() {
                Some(&first) => preds.iter().skip(1).fold(out_written[first].clone(), |acc, &p| {
                    acc.intersection(&out_written[p]).copied().collect()
                }),
                None => all.clone(),
            };
            if merged != in_written[block] {
                in_written[block] = merged;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut read_first: BTreeSet<i64> = BTreeSet::new();
    for block in &reachable {
        let mut written = in_written[*block].clone();
        for inst in &func.blocks[*block].insts {
            if let Some(coord) = load_at.get(&inst.id) {
                if !written.contains(coord) {
                    read_first.insert(*coord);
                }
            }
            if let Some(coord) = store_at.get(&inst.id) {
                written.insert(*coord);
            }
        }
    }
    for coord in read_first {
        reasons.insert(format!("slot {coord} is read before it is written"));
    }

    if !reasons.is_empty() {
        recovery.residual = Some(reasons.into_iter().collect::<Vec<_>>().join("; "));
        return recovery;
    }

    for (coord, candidate) in &candidates {
        let name = format!("var_{:x}", (-*coord) as u64);
        let ty = candidate
            .ty
            .unwrap_or_else(|| IrType::from_bits(func.gpr_bits, true));
        recovery.slots.push(RecoveredSlot {
            coord: *coord,
            name: name.clone(),
            ty,
        });
        for id in &candidate.stores {
            recovery.store_locals.insert(*id, name.clone());
        }
        for id in &candidate.loads {
            recovery.load_locals.insert(*id, name.clone());
        }
        for id in &candidate.addrs {
            recovery.absorbed_addresses.insert(*id);
        }
    }
    recovery.suppressed = frame_bookkeeping(func, &reachable);
    recovery
}

/// The width of a slot, from the store that defines it.
fn store_ty(func: &IrFunction, store: ValueId) -> Option<IrType> {
    if let Some(inst) = func.value(store) {
        if let IrOp::Store {
            shape: MemShape::Scalar { bits },
            ..
        } = &inst.op
        {
            return Some(IrType::from_bits(*bits, true));
        }
    }
    None
}

/// The frame bookkeeping that exists only to open and close the frame the
/// recovered locals live in: the stack- and frame-pointer definitions and the
/// arithmetic that feeds nothing else.
///
/// An instruction joins the set only when every value it defines is read inside
/// the set, and a definition leaves the set again when something outside reads
/// it, so a frame value the body also uses keeps its line.
fn frame_bookkeeping(func: &IrFunction, reachable: &BTreeSet<usize>) -> BTreeSet<ValueId> {
    let mut suppressed: BTreeSet<ValueId> = BTreeSet::new();
    for block in reachable {
        for inst in &func.blocks[*block].insts {
            let name = match inst.comment.as_deref().and_then(|c| c.strip_prefix("def ")) {
                Some(name) => name,
                None => continue,
            };
            if matches!(inst.op, IrOp::Copy { .. })
                && (is_sp(func.arch, name) || is_fp(func.arch, name))
            {
                suppressed.insert(inst.id);
            }
        }
    }
    if suppressed.is_empty() {
        return suppressed;
    }
    loop {
        let mut changed = false;
        for block in reachable {
            for inst in &func.blocks[*block].insts {
                if suppressed.contains(&inst.id) || !is_frame_arithmetic(func, inst) {
                    continue;
                }
                let used = inst.uses();
                if used.is_empty() {
                    // Reads nothing back: the dead-code pass owns it.
                    continue;
                }
                if used.iter().all(|id| suppressed.contains(id)) {
                    suppressed.insert(inst.id);
                    changed = true;
                }
            }
        }
        let doomed: Vec<ValueId> = suppressed
            .iter()
            .copied()
            .filter(|id| {
                func.value(*id)
                    .map(|inst| inst.uses().iter().any(|used| !suppressed.contains(used)))
                    .unwrap_or(true)
            })
            .collect();
        for id in doomed {
            suppressed.remove(&id);
            changed = true;
        }
        if !changed {
            break;
        }
    }
    suppressed
}

/// An instruction that computes a frame coordinate and nothing else.
fn is_frame_arithmetic(func: &IrFunction, inst: &IrInst) -> bool {
    match &inst.op {
        IrOp::Const { .. } => true,
        IrOp::Add { .. } | IrOp::Sub { .. } => true,
        IrOp::Intrinsic { name, .. } => match name.strip_prefix("read:") {
            Some(reg) => is_sp(func.arch, reg) || is_fp(func.arch, reg),
            None => false,
        },
        _ => false,
    }
}
