//! The JVM method decompiler.
//!
//! One method body is decoded, laid out into basic blocks, abstractly
//! interpreted over the operand stack and the local-variable array, and
//! emitted as a structured statement list. Every instruction is accounted
//! for: an instruction this decompiler does not lower is reported and
//! counted, never dropped.

use super::class_file::{parse_method_descriptor, ClassFile, Constant, Member};
use super::decode::{decode, value_slots, Flow, Instruction};
use super::opcodes::Kind;
use super::Result;

/// Largest number of instructions one method body may hold.
pub const MAX_INSTRUCTIONS: usize = 65_536;
/// Largest number of basic blocks one method body may produce.
pub const MAX_BLOCKS: usize = 16_384;
/// Largest number of copies of merged blocks one method body may produce.
pub const MAX_DUPLICATIONS: usize = 256;
/// Largest depth of nested copies of merged blocks.
const MAX_DUPLICATION_DEPTH: usize = 8;

/// One emitted row of a decompiled body.
#[derive(Clone, Debug)]
pub struct Row {
    pub index: usize,
    /// The bytecode offset the row came from.
    pub offset: u16,
    /// `statement`, `label` or `comment`.
    pub kind: &'static str,
    pub depth: usize,
    pub text: String,
}

/// How much of the method body this decompiler could account for.
#[derive(Clone, Debug)]
pub struct Coverage {
    /// `complete`, `partial` or `failed`.
    pub state: &'static str,
    pub instructions: usize,
    /// The number of decoded instructions the decompiler turned into
    /// statements or accounted for in the control flow.
    pub lowered: usize,
    /// The number of decoded instructions the decompiler could not lower.
    pub unsupported: usize,
    pub blocks: usize,
    pub loops: usize,
    pub diagnostics: Vec<String>,
}

/// One protected region of a method body.
#[derive(Clone, Debug)]
pub struct ExceptionRegion {
    pub start_pc: u16,
    pub end_pc: u16,
    pub handler_pc: u16,
    /// The caught type, or `any` when the handler catches every throwable.
    pub catch_type: String,
}

/// The whole result of analysing one method body.
#[derive(Clone, Debug)]
pub struct Decompilation {
    pub rows: Vec<Row>,
    pub coverage: Coverage,
    pub instructions: Vec<Instruction>,
    pub exception_regions: Vec<ExceptionRegion>,
}

/// The control-flow shape of one basic block.
#[derive(Clone, Debug)]
pub enum Branch {
    /// The block falls through to the next one.
    None,
    Conditional { target: usize, fallthrough: usize },
    Jump { target: usize },
    Switch { targets: Vec<usize>, default: usize },
    Return,
    Throw,
}

/// One basic block.
#[derive(Clone, Debug)]
pub struct Block {
    pub start: u16,
    pub end: u16,
    /// The index of the first instruction in the block.
    pub first: usize,
    /// The index of the last instruction in the block.
    pub last: usize,
    pub succs: Vec<usize>,
    pub preds: Vec<usize>,
    pub reachable: bool,
    /// The index of the exception handler this block starts, when it is one.
    pub handler: Option<usize>,
    pub branch: Branch,
}

/// Analyse one method body.
pub fn analyze(class: &ClassFile, method: &Member) -> Result<Decompilation> {
    let Some(code) = &method.code else {
        return Err("The method has no Code attribute, so it has no body to decompile.".into());
    };
    let mut instructions = decode(code, &class.pool, &class.bootstrap_methods)?;
    if instructions.len() > MAX_INSTRUCTIONS {
        return Err("Class file method body holds more instructions than the reader bound.".into());
    }
    assign_lines(&mut instructions, &method.line_numbers);
    let mut blocks = layout(&instructions, code)?;
    let (entry_heights, heights_before, heights_after, conflicts) = stack_heights(&instructions, &blocks);
    let reachability = reachable_blocks(&blocks);
    for index in 0..blocks.len() {
        blocks[index].reachable = reachability[index];
        let first = blocks[index].first;
        let last = blocks[index].last;
        let reached = blocks[index].reachable;
        for slot in first..=last {
            instructions[slot].reachable = reached;
            instructions[slot].stack_before = heights_before[slot];
            instructions[slot].stack_after = heights_after[slot];
        }
    }
    let loop_headers = find_loop_headers(&blocks)?;
    let local_names = local_names(method, class);
    let local_slots = (code.max_locals as usize).max(local_names.len());
    let single_assignment = single_assignment(&instructions, local_slots);
    let mut emitter = Emitter {
        instructions: &instructions,
        blocks: &blocks,
        pool: &class.pool,
        entry_heights: &entry_heights,
        local_names,
        single_assignment,
        local_slots,
        rows: Vec::new(),
        emitted: vec![false; blocks.len()],
        entry_state: vec![None; blocks.len()],
        exit_state: vec![None; blocks.len()],
        loop_bodies: &loop_headers.bodies,
        loop_header_flags: &loop_headers.flags,
        loop_stack: Vec::new(),
        labels: vec![None; blocks.len()],
        next_label: 0,
        diagnostics: Vec::new(),
        unsupported: 0,
        lowered: 0,
        lowered_mask: vec![false; instructions.len()],
        duplication_depth: 0,
        duplications: 0,
        offset: 0,
    };
    emitter.run();
    let mut diagnostics = emitter.diagnostics.clone();
    diagnostics.extend(conflicts);
    let exception_regions = exception_regions(class, code);
    let unsupported = emitter.unsupported;
    let lowered = emitter.lowered;
    let state = if unsupported == 0 && diagnostics.is_empty() { "complete" } else { "partial" };
    Ok(Decompilation {
        rows: emitter.rows,
        coverage: Coverage {
            state,
            instructions: instructions.len(),
            lowered,
            unsupported,
            blocks: blocks.len(),
            loops: loop_headers.bodies.iter().filter(|body| !body.is_empty()).count(),
            diagnostics,
        },
        instructions,
        exception_regions,
    })
}

fn assign_lines(instructions: &mut [Instruction], line_numbers: &[(u16, u16)]) {
    if line_numbers.is_empty() {
        return;
    }
    let mut table: Vec<(u16, u16)> = line_numbers.to_vec();
    table.sort_by_key(|entry| entry.0);
    for instruction in instructions.iter_mut() {
        let mut found = None;
        for (start_pc, line) in &table {
            if *start_pc <= instruction.offset {
                found = Some(*line);
            } else {
                break;
            }
        }
        instruction.line = found;
    }
}

fn exception_regions(class: &ClassFile, code: &super::class_file::Code) -> Vec<ExceptionRegion> {
    code.handlers
        .iter()
        .map(|handler| ExceptionRegion {
            start_pc: handler.start_pc,
            end_pc: handler.end_pc,
            handler_pc: handler.handler_pc,
            catch_type: if handler.catch_type == 0 {
                "any".to_owned()
            } else {
                super::class_file::class_dotted(&class.pool, handler.catch_type)
                    .unwrap_or_else(|| format!("class #{}", handler.catch_type))
            },
        })
        .collect()
}

/// Group the instructions into basic blocks.
fn layout(instructions: &[Instruction], code: &super::class_file::Code) -> Result<Vec<Block>> {
    use std::collections::BTreeSet;
    let mut leaders: BTreeSet<u16> = BTreeSet::new();
    if instructions.is_empty() {
        return Ok(Vec::new());
    }
    leaders.insert(instructions[0].offset);
    for (index, instruction) in instructions.iter().enumerate() {
        let next = instructions.get(index + 1).map(|item| item.offset);
        match &instruction.flow {
            Flow::Conditional(target) => {
                leaders.insert(*target);
                if let Some(next) = next {
                    leaders.insert(next);
                }
            }
            Flow::Goto(target) => {
                leaders.insert(*target);
                if let Some(next) = next {
                    leaders.insert(next);
                }
            }
            Flow::Switch { targets, default, .. } => {
                for target in targets {
                    leaders.insert(*target);
                }
                leaders.insert(*default);
                if let Some(next) = next {
                    leaders.insert(next);
                }
            }
            Flow::Return | Flow::Throw => {
                if let Some(next) = next {
                    leaders.insert(next);
                }
            }
            Flow::Next => {}
        }
    }
    for handler in &code.handlers {
        leaders.insert(handler.start_pc);
        leaders.insert(handler.end_pc);
        leaders.insert(handler.handler_pc);
    }
    let leaders: Vec<u16> = leaders.into_iter().collect();
    if leaders.len() > MAX_BLOCKS {
        return Err("Class file method body produces more basic blocks than the reader bound.".into());
    }
    let mut block_of_offset: std::collections::BTreeMap<u16, usize> = std::collections::BTreeMap::new();
    for (index, instruction) in instructions.iter().enumerate() {
        block_of_offset.entry(instruction.offset).or_insert(index);
    }
    let mut blocks: Vec<Block> = Vec::new();
    for (position, leader) in leaders.iter().enumerate() {
        let first = match block_of_offset.get(leader) {
            Some(index) => *index,
            None => continue,
        };
        let end = leaders.get(position + 1).copied().unwrap_or(code.bytes.len() as u16);
        let last = instructions
            .iter()
            .rposition(|instruction| instruction.offset < end)
            .unwrap_or(first);
        blocks.push(Block {
            start: *leader,
            end,
            first,
            last,
            succs: Vec::new(),
            preds: Vec::new(),
            reachable: false,
            handler: None,
            branch: Branch::None,
        });
    }
    // Map every instruction offset to the block that holds it.
    let mut owner: std::collections::BTreeMap<u16, usize> = std::collections::BTreeMap::new();
    for (index, block) in blocks.iter().enumerate() {
        for instruction in &instructions[block.first..=block.last] {
            owner.insert(instruction.offset, index);
        }
    }
    let next_offset = |index: usize| -> Option<u16> {
        instructions.get(index + 1).map(|item| item.offset)
    };
    for index in 0..blocks.len() {
        let last = blocks[index].last;
        let instruction = &instructions[last];
        let mut succs: Vec<usize> = Vec::new();
        match &instruction.flow {
            Flow::Next => {
                if let Some(next) = next_offset(last) {
                    if let Some(owner) = owner.get(&next) {
                        succs.push(*owner);
                    }
                }
                blocks[index].branch = Branch::None;
            }
            Flow::Conditional(target) => {
                if let Some(owner) = owner.get(target) {
                    succs.push(*owner);
                }
                let fallthrough = next_offset(last).and_then(|next| owner.get(&next)).copied();
                if let Some(fallthrough) = fallthrough {
                    succs.push(fallthrough);
                }
                blocks[index].branch = match fallthrough {
                    Some(fallthrough) => Branch::Conditional { target: succs[0], fallthrough },
                    None => Branch::None,
                };
            }
            Flow::Goto(target) => {
                if let Some(owner) = owner.get(target) {
                    succs.push(*owner);
                }
                blocks[index].branch = Branch::Jump { target: succs[0] };
            }
            Flow::Switch { targets, default, .. } => {
                let mut mapped = Vec::new();
                for target in targets {
                    if let Some(owner) = owner.get(target) {
                        mapped.push(*owner);
                    }
                }
                let default_owner = owner.get(default).copied();
                if let Some(default_owner) = default_owner {
                    mapped.push(default_owner);
                }
                succs = mapped.clone();
                blocks[index].branch = match default_owner {
                    Some(default_owner) => Branch::Switch { targets: mapped[..mapped.len().saturating_sub(1)].to_vec(), default: default_owner },
                    None => Branch::None,
                };
            }
            Flow::Return => blocks[index].branch = Branch::Return,
            Flow::Throw => blocks[index].branch = Branch::Throw,
        }
        blocks[index].succs = succs;
    }
    // Exception edges: every block that overlaps a protected range reaches
    // the handler block.
    for (handler_index, handler) in code.handlers.iter().enumerate() {
        let Some(handler_block) = owner.get(&handler.handler_pc).copied() else { continue };
        blocks[handler_block].handler = Some(handler_index);
        for index in 0..blocks.len() {
            if index == handler_block {
                continue;
            }
            let overlaps = blocks[index].start < handler.end_pc && blocks[index].end > handler.start_pc;
            if overlaps {
                blocks[index].succs.push(handler_block);
            }
        }
    }
    for index in 0..blocks.len() {
        let succs = blocks[index].succs.clone();
        for succ in succs {
            blocks[succ].preds.push(index);
        }
    }
    Ok(blocks)
}

/// Compute the operand-stack height at every instruction.
fn stack_heights(
    instructions: &[Instruction],
    blocks: &[Block],
) -> (Vec<Option<usize>>, Vec<Option<usize>>, Vec<Option<usize>>, Vec<String>) {
    let count = instructions.len();
    let mut before: Vec<Option<usize>> = vec![None; count];
    let mut after: Vec<Option<usize>> = vec![None; count];
    let mut entry: Vec<Option<usize>> = vec![None; blocks.len()];
    let mut conflicts: Vec<String> = Vec::new();
    if blocks.is_empty() {
        return (entry, before, after, conflicts);
    }
    entry[0] = Some(0);
    let mut pending: Vec<usize> = vec![0];
    let mut visited: Vec<bool> = vec![false; blocks.len()];
    let mut rounds = 0usize;
    while let Some(block) = pending.pop() {
        rounds += 1;
        if rounds > blocks.len() * 8 + 64 {
            break;
        }
        visited[block] = true;
        let Some(height) = entry[block] else { continue };
        let mut current = height;
        let first = blocks[block].first;
        let last = blocks[block].last;
        for index in first..=last {
            let instruction = &instructions[index];
            before[index] = Some(current);
            current = current.saturating_sub(instruction.pops) + instruction.pushes;
            after[index] = Some(current);
        }
        let branch = &blocks[block].branch;
        let successors: Vec<usize> = match branch {
            Branch::Conditional { target, fallthrough } => vec![*target, *fallthrough],
            Branch::Jump { target } => vec![*target],
            Branch::Switch { targets, default } => {
                let mut all = targets.clone();
                all.push(*default);
                all
            }
            _ => Vec::new(),
        };
        for succ in successors {
            match entry[succ] {
                None => {
                    entry[succ] = Some(current);
                    pending.push(succ);
                }
                Some(existing) if existing != current => {
                    let message = format!(
                        "Operand-stack height at bytecode offset {} is {existing} on one path and {current} on another.",
                        blocks[succ].start
                    );
                    if !conflicts.contains(&message) {
                        conflicts.push(message);
                    }
                }
                Some(_) => {}
            }
        }
    }
    // Exception handlers are entered with the thrown value on the stack.
    for index in 0..blocks.len() {
        if blocks[index].handler.is_some() {
            match entry[index] {
                None => entry[index] = Some(1),
                Some(existing) if existing != 1 => {
                    let message = format!(
                        "Exception handler at bytecode offset {} is entered with a stack height of {existing}.",
                        blocks[index].start
                    );
                    if !conflicts.contains(&message) {
                        conflicts.push(message);
                    }
                }
                Some(_) => {}
            }
        }
    }
    (entry, before, after, conflicts)
}

fn reachable_blocks(blocks: &[Block]) -> Vec<bool> {
    let mut reachable = vec![false; blocks.len()];
    if blocks.is_empty() {
        return reachable;
    }
    let mut stack = vec![0usize];
    reachable[0] = true;
    while let Some(index) = stack.pop() {
        for succ in &blocks[index].succs {
            if !reachable[*succ] {
                reachable[*succ] = true;
                stack.push(*succ);
            }
        }
    }
    reachable
}

struct LoopInfo {
    flags: Vec<bool>,
    bodies: Vec<Vec<usize>>,
}

fn find_loop_headers(blocks: &[Block]) -> Result<LoopInfo> {
    let count = blocks.len();
    let mut flags = vec![false; count];
    let mut bodies: Vec<Vec<usize>> = vec![Vec::new(); count];
    if count == 0 {
        return Ok(LoopInfo { flags, bodies });
    }
    let mut order: Vec<usize> = Vec::new();
    let mut seen = vec![false; count];
    let mut stack = vec![0usize];
    while let Some(index) = stack.pop() {
        if seen[index] {
            continue;
        }
        seen[index] = true;
        order.push(index);
        for succ in blocks[index].succs.iter().rev() {
            if !seen[*succ] {
                stack.push(*succ);
            }
        }
    }
    let mut position = vec![usize::MAX; count];
    for (rank, index) in order.iter().enumerate() {
        position[*index] = rank;
    }
    let mut dominators: Vec<Vec<bool>> = vec![vec![false; count]; count];
    for index in 0..count {
        if !blocks[index].reachable {
            dominators[index][index] = true;
        }
    }
    dominators[0][0] = true;
    let mut changed = true;
    let mut rounds = 0usize;
    while changed {
        changed = false;
        rounds += 1;
        if rounds > count + 8 {
            break;
        }
        for index in order.iter().copied() {
            if index == 0 {
                continue;
            }
            let mut new = vec![false; count];
            new[index] = true;
            let preds = blocks[index].preds.clone();
            let mut predecessors: Vec<usize> = preds
                .into_iter()
                .filter(|pred| blocks[*pred].reachable)
                .collect();
            predecessors.sort_by_key(|pred| position[*pred]);
            if predecessors.is_empty() {
                for slot in new.iter_mut() {
                    *slot = false;
                }
                new[index] = true;
            } else {
                let mut common: Option<Vec<bool>> = None;
                for pred in predecessors {
                    let candidate = &dominators[pred];
                    common = Some(match common {
                        None => candidate.clone(),
                        Some(current) => current
                            .iter()
                            .zip(candidate.iter())
                            .map(|(left, right)| *left && *right)
                            .collect(),
                    });
                }
                if let Some(common) = common {
                    for slot in 0..count {
                        new[slot] = common[slot] || slot == index;
                    }
                }
            }
            if new != dominators[index] {
                dominators[index] = new;
                changed = true;
            }
        }
    }
    for index in 0..count {
        if !blocks[index].reachable {
            continue;
        }
        let successors = blocks[index].succs.clone();
        for succ in successors {
            if !blocks[succ].reachable {
                continue;
            }
            if dominators[index][succ] {
                flags[succ] = true;
                let mut set: Vec<bool> = vec![false; count];
                set[succ] = true;
                set[index] = true;
                let mut work = vec![index];
                while let Some(node) = work.pop() {
                    for pred in &blocks[node].preds {
                        if !set[*pred] {
                            set[*pred] = true;
                            work.push(*pred);
                        }
                    }
                }
                for node in 0..count {
                    if set[node] && node != succ {
                        bodies[succ].push(node);
                    }
                }
            }
        }
    }
    for body in bodies.iter_mut() {
        body.sort_unstable();
        body.dedup();
    }
    Ok(LoopInfo { flags, bodies })
}

/// The local slot an instruction writes, when the instruction writes one.
///
/// `touches_local` names istore, the one-byte stores, `iinc`, and `ret`.
/// `lstore`, `fstore`, `dstore`, and `astore` are outside that set, so they
/// are matched beside it. Loads and array loads write no slot.
fn assigned_local(instruction: &Instruction) -> Option<usize> {
    let opcode = instruction.opcode;
    if super::opcodes::touches_local(opcode) {
        return match opcode {
            0x36 => Some(instruction.slot_index()),
            0x3b..=0x3e => Some((opcode - 0x3b) as usize),
            0x3f..=0x42 => Some((opcode - 0x3f) as usize),
            0x43..=0x46 => Some((opcode - 0x43) as usize),
            0x47..=0x4a => Some((opcode - 0x47) as usize),
            0x4b..=0x4e => Some((opcode - 0x4b) as usize),
            0x84 => Some(instruction.increment().0),
            _ => None,
        };
    }
    match opcode {
        0x37..=0x3a => Some(instruction.slot_index()),
        _ => None,
    }
}

/// Mark the local slots the method body assigns at most once.
///
/// A slot that is written once holds the same value at every read, so the
/// reader may show that value. A slot written more than once holds a value
/// that depends on the path taken, so the reader shows the slot's name.
fn single_assignment(instructions: &[Instruction], slots: usize) -> Vec<bool> {
    let mut counts = vec![0usize; slots.max(8)];
    for instruction in instructions {
        let slot = assigned_local(instruction);
        if let Some(slot) = slot {
            if slot < counts.len() {
                counts[slot] += 1;
            }
        }
    }
    counts.iter().map(|count| *count <= 1).collect()
}

fn local_names(method: &Member, class: &ClassFile) -> Vec<String> {
    let is_static = method.access_flags & 0x0008 != 0;
    let mut names: Vec<String> = Vec::new();
    let mut slot = 0usize;
    if !is_static {
        names.push("this".to_owned());
        slot = 1;
    }
    let parameters = parse_method_descriptor(&method.descriptor)
        .map(|(parameters, _)| parameters)
        .unwrap_or_default();
    let mut argument = 0usize;
    for parameter in parameters {
        let width = value_slots(&parameter);
        let name = if is_static {
            format!("arg{argument}")
        } else {
            format!("arg{argument}")
        };
        for offset in 0..width {
            if slot + offset == 0 {
                names.push(name.clone());
            } else if offset == 0 {
                names.push(name.clone());
            } else {
                names.push(format!("{name}_high"));
            }
        }
        slot += width;
        argument += 1;
    }
    let _ = class;
    names
}

#[derive(Clone, Debug)]
struct Expr {
    text: String,
    kind: Kind,
    slots: usize,
    side_effect: bool,
    /// True when the expression is a constant that cannot change.
    literal: bool,
    /// The two operands of a comparison, when this expression is one.
    compare: Option<(String, String)>,
    /// True for the uninitialised reference an allocation pushes.
    fresh: bool,
}

impl Expr {
    fn plain(text: impl Into<String>, kind: Kind) -> Expr {
        let slots = match kind {
            Kind::Long | Kind::Double => 2,
            _ => 1,
        };
        Expr { text: text.into(), kind, slots, side_effect: false, literal: false, compare: None, fresh: false }
    }

    fn constant(text: impl Into<String>, kind: Kind) -> Expr {
        let mut value = Expr::plain(text, kind);
        value.literal = true;
        value
    }

    fn effect(text: impl Into<String>, kind: Kind) -> Expr {
        let slots = match kind {
            Kind::Long | Kind::Double => 2,
            _ => 1,
        };
        Expr { text: text.into(), kind, slots, side_effect: true, literal: false, compare: None, fresh: false }
    }
}

enum Terminator {
    Next,
    Conditional(String),
    Jump,
    /// A switch, with the selector text and the case keys the instruction names.
    Switch { key: String, keys: Vec<i32> },
    Return(String),
    Throw(String),
    Stop,
}

/// The state a block is entered with: the operand stack and the locals.
#[derive(Clone, Debug, Default)]
struct Entry {
    stack: Vec<Expr>,
    locals: Vec<Option<Expr>>,
}

struct LoopFrame {
    header: usize,
    body: Vec<usize>,
}

struct Emitter<'a> {
    instructions: &'a [Instruction],
    blocks: &'a [Block],
    pool: &'a [Constant],
    entry_heights: &'a [Option<usize>],
    local_names: Vec<String>,
    /// True for a local slot the method body assigns at most once, so the
    /// value the slot holds cannot change under the reader.
    single_assignment: Vec<bool>,
    /// The number of local slots the method body declares.
    local_slots: usize,
    rows: Vec<Row>,
    emitted: Vec<bool>,
    /// The state each block was entered with, when it was written.
    entry_state: Vec<Option<Entry>>,
    /// The state each block leaves with.
    exit_state: Vec<Option<Entry>>,
    loop_bodies: &'a [Vec<usize>],
    loop_header_flags: &'a [bool],
    loop_stack: Vec<LoopFrame>,
    labels: Vec<Option<usize>>,
    next_label: usize,
    diagnostics: Vec<String>,
    unsupported: usize,
    lowered: usize,
    /// Which decoded instructions the decompiler has already accounted for.
    lowered_mask: Vec<bool>,
    /// How deep the reader is in writing a copy of a merged block.
    duplication_depth: usize,
    /// How many copies of merged blocks the reader has written.
    duplications: usize,
    offset: u16,
}

impl<'a> Emitter<'a> {
    fn run(&mut self) {
        let count = self.blocks.len();
        if count == 0 {
            return;
        }
        self.assign_labels();
        let mut entry = Entry::default();
        entry.locals = vec![None; self.local_slots.max(self.local_names.len())];
        self.emit_sequence(0, entry, 0);
        for index in 0..count {
            if !self.emitted[index] && self.blocks[index].reachable {
                if self.blocks[index].handler.is_some() {
                    let comment = self.handler_comment(index);
                    self.push_row("comment", 0, &comment);
                }
                let entry = self.block_entry(index);
                self.emit_sequence(index, entry, 0);
            }
        }
        for index in 0..count {
            if !self.emitted[index] {
                let comment = format!(
                    "Bytecode offset {} is not reachable from the method entry.",
                    self.blocks[index].start
                );
                self.push_row("comment", 0, &comment);
            }
        }
    }

    fn handler_comment(&self, index: usize) -> String {
        let Some(handler) = self.blocks[index].handler else {
            return String::new();
        };
        let Some(region) = self
            .blocks
            .iter()
            .find(|block| block.handler == Some(handler))
        else {
            return String::new();
        };
        let _ = region;
        format!("Exception handler at bytecode offset {}.", self.blocks[index].start)
    }

    fn push_row(&mut self, kind: &'static str, depth: usize, text: &str) {
        let index = self.rows.len();
        self.rows.push(Row { index, offset: self.offset, kind, depth, text: text.to_owned() });
    }

    fn label(&mut self, block: usize) -> usize {
        if let Some(existing) = self.labels[block] {
            return existing;
        }
        let label = self.next_label;
        self.next_label += 1;
        self.labels[block] = Some(label);
        label
    }

    /// Give every branch target its label before any body is written, so a
    /// jump never names a label the body has not printed yet.
    fn assign_labels(&mut self) {
        for index in 0..self.blocks.len() {
            match self.blocks[index].branch.clone() {
                Branch::Conditional { target, fallthrough } => {
                    self.label(target);
                    self.label(fallthrough);
                }
                Branch::Jump { target } => {
                    self.label(target);
                }
                Branch::Switch { targets, default } => {
                    for target in targets {
                        self.label(target);
                    }
                    self.label(default);
                }
                Branch::None | Branch::Return | Branch::Throw => {}
            }
        }
    }

    fn goto_row(&mut self, block: usize, depth: usize) {
        let label = self.label(block);
        let text = format!("goto L{label};");
        self.push_row("statement", depth, &text);
    }

    fn emit_sequence(&mut self, start: usize, entry: Entry, depth: usize) -> Option<(usize, Entry)> {
        let mut current = Some((start, entry));
        let mut guard = 0usize;
        while let Some((block, entry)) = current {
            guard += 1;
            if guard > self.blocks.len() + 8 {
                break;
            }
            current = self.emit_block(block, entry, depth);
        }
        None
    }

    /// Write one block, entered with the given state.
    ///
    /// A block that was already written is written again for this path when
    /// the path arrives with a different operand stack. A block that two paths
    /// reach with different values therefore shows the value each path holds,
    /// instead of one path's value standing for both.
    fn emit_block(&mut self, block: usize, entry: Entry, depth: usize) -> Option<(usize, Entry)> {
        if self.emitted[block] {
            if !self.same_stack(block, &entry.stack) {
                return self.duplicate_block(block, entry, depth);
            }
            self.goto_row(block, depth);
            return None;
        }
        if self.loop_header_flags[block] && !self.in_loop(block) {
            return self.emit_loop(block, entry, depth);
        }
        self.emitted[block] = true;
        self.entry_state[block] = Some(entry.clone());
        if let Some(label) = self.labels[block] {
            self.push_row("label", depth, &format!("L{label}:"));
        }
        let (rows, terminator) = self.simulate_from(block, entry);
        for (offset, text) in &rows {
            self.offset = *offset;
            self.push_row("statement", depth, text);
        }
        self.finish_block(block, terminator, depth)
    }

    /// True when the given operand stack is the one the block was written with.
    fn same_stack(&self, block: usize, stack: &[Expr]) -> bool {
        match &self.entry_state[block] {
            Some(entry) => {
                entry.stack.len() == stack.len()
                    && entry.stack.iter().zip(stack).all(|(left, right)| left.text == right.text)
            }
            None => true,
        }
    }

    /// Record the state the first path that reached the block carried.
    ///
    /// A block several paths reach holds one value. The first path that
    /// reaches it fixes that value, and a later path that carries a different
    /// one takes a copy of the block rather than changing it.
    fn claim_state(&mut self, block: usize, entry: &Entry) {
        if self.entry_state[block].is_none() {
            self.entry_state[block] = Some(entry.clone());
        }
    }

    /// True when the given stack differs from the state the block was claimed
    /// with.
    fn merge_conflict(&self, block: usize, stack: &[Expr]) -> bool {
        match &self.entry_state[block] {
            Some(entry) => {
                !(entry.stack.len() == stack.len()
                    && entry.stack.iter().zip(stack).all(|(left, right)| left.text == right.text))
            }
            None => false,
        }
    }

    /// Write a copy of a block that another path reaches with different values.
    fn duplicate_block(&mut self, block: usize, entry: Entry, depth: usize) -> Option<(usize, Entry)> {
        if self.duplication_depth >= MAX_DUPLICATION_DEPTH || self.duplications >= MAX_DUPLICATIONS {
            self.goto_row(block, depth);
            return None;
        }
        self.duplication_depth += 1;
        self.duplications += 1;
        let saved_entry = self.entry_state[block].clone();
        let saved_exit = self.exit_state[block].clone();
        let (rows, terminator) = self.simulate_from(block, entry);
        for (offset, text) in &rows {
            self.offset = *offset;
            self.push_row("statement", depth, text);
        }
        let next = self.finish_block(block, terminator, depth);
        self.entry_state[block] = saved_entry;
        self.exit_state[block] = saved_exit;
        self.duplication_depth -= 1;
        next
    }

    fn in_loop(&self, block: usize) -> bool {
        self.loop_stack.iter().any(|frame| frame.header == block)
    }

    fn emit_loop(&mut self, header: usize, entry: Entry, depth: usize) -> Option<(usize, Entry)> {
        let body: Vec<usize> = self.loop_bodies[header].clone();
        self.emitted[header] = true;
        self.entry_state[header] = Some(entry.clone());
        self.push_row("statement", depth, "while (true) {");
        self.loop_stack.push(LoopFrame { header, body: body.clone() });
        let (rows, terminator) = self.simulate_from(header, entry);
        for (offset, text) in &rows {
            self.offset = *offset;
            self.push_row("statement", depth + 1, text);
        }
        let continuation = self.emit_loop_terminator(header, &terminator, &body, depth + 1);
        for block in &body {
            if !self.emitted[*block] {
                self.emit_block(*block, Entry::default(), depth + 1);
            }
        }
        self.loop_stack.pop();
        self.push_row("statement", depth, "}");
        continuation
    }

    fn emit_loop_terminator(
        &mut self,
        header: usize,
        terminator: &Terminator,
        body: &[usize],
        depth: usize,
    ) -> Option<(usize, Entry)> {
        let branch = self.blocks[header].branch.clone();
        match (terminator, branch) {
            (Terminator::Conditional(condition), Branch::Conditional { target, fallthrough }) => {
                let target_in = body.contains(&target);
                let fallthrough_in = body.contains(&fallthrough);
                if target_in {
                    self.push_row("statement", depth, &format!("if ({condition}) {{"));
                    self.emit_loop_body(body, depth + 1);
                    self.push_row("statement", depth, "} else {");
                    self.push_row("statement", depth + 1, "break;");
                    self.push_row("statement", depth, "}");
                    None
                } else if fallthrough_in {
                    self.push_row("statement", depth, &format!("if ({condition}) {{"));
                    self.push_row("statement", depth + 1, "break;");
                    self.push_row("statement", depth, "} else {");
                    self.emit_loop_body(body, depth + 1);
                    self.push_row("statement", depth, "}");
                    None
                } else {
                    self.push_row("statement", depth, &format!("if ({condition}) {{"));
                    self.push_row("statement", depth + 1, "break;");
                    self.push_row("statement", depth, "}");
                    None
                }
            }
            (Terminator::Jump, Branch::Jump { target }) => {
                if target == header {
                    self.push_row("statement", depth, "continue;");
                } else if body.contains(&target) {
                    self.goto_row(target, depth);
                } else {
                    self.push_row("statement", depth, "break;");
                }
                None
            }
            _ => {
                self.emit_loop_body(body, depth);
                None
            }
        }
    }

    fn emit_loop_body(&mut self, body: &[usize], depth: usize) {
        for block in body {
            if !self.emitted[*block] {
                let entry = self.block_entry(*block);
                self.emit_block(*block, entry, depth);
            }
        }
    }

    /// Emit one switch case. The case body is inlined when the case owns its
    /// block outright, so the common "one return per case" shape reads as
    /// source rather than as a jump table.
    fn emit_case(
        &mut self,
        target: usize,
        value: i32,
        entry: Entry,
        depth: usize,
        is_default: bool,
        shared: bool,
    ) {
        let heading = if is_default { "default:".to_owned() } else { format!("case {value}:") };
        let owned = !self.emitted[target] && self.blocks[target].preds.len() == 1;
        if !owned {
            let label = self.label(target);
            self.push_row("statement", depth, &format!("{heading} goto L{label};"));
            return;
        }
        self.push_row("statement", depth, &heading);
        self.emitted[target] = true;
        self.entry_state[target] = Some(entry.clone());
        if shared {
            if let Some(label) = self.labels[target] {
                self.push_row("label", depth + 1, &format!("L{label}:"));
            }
        }
        let (rows, terminator) = self.simulate_from(target, entry);
        for (offset, text) in &rows {
            self.offset = *offset;
            self.push_row("statement", depth + 1, text);
        }
        let next = self.finish_block(target, terminator, depth + 1);
        if let Some((next, _)) = next {
            let label = self.label(next);
            self.push_row("statement", depth + 1, &format!("goto L{label};"));
        }
    }

    fn finish_block(&mut self, block: usize, terminator: Terminator, depth: usize) -> Option<(usize, Entry)> {
        let branch = self.blocks[block].branch.clone();
        let exit = self.exit_state[block].clone().unwrap_or_default();
        match (terminator, branch) {
            (Terminator::Conditional(condition), Branch::Conditional { target, fallthrough }) => {
                if self.loop_stack.last().is_some_and(|frame| frame.header == target) {
                    self.push_row("statement", depth, &format!("if ({condition}) continue;"));
                    return Some((fallthrough, exit));
                }
                if self.loop_stack.last().is_some_and(|frame| frame.header == fallthrough) {
                    let label = self.label(fallthrough);
                    self.push_row("statement", depth, &format!("if ({condition}) goto L{label};"));
                    return None;
                }
                // A branch is written in place only when one edge reaches it.
                // A block several paths reach is written once, and a path that
                // reaches it with different values gets its own copy.
                let inline_target = !self.emitted[target] && self.blocks[target].preds.len() == 1;
                let inline_fall = !self.emitted[fallthrough] && self.blocks[fallthrough].preds.len() == 1;
                if !inline_target {
                    let label = self.label(target);
                    self.push_row("statement", depth, &format!("if ({condition}) goto L{label};"));
                    if !inline_fall {
                        let label = self.label(fallthrough);
                        self.push_row("statement", depth, &format!("goto L{label};"));
                        return None;
                    }
                    let fall_next = self.emit_block(fallthrough, exit.clone(), depth);
                    if let Some((next, _)) = fall_next {
                        let label = self.label(next);
                        self.push_row("statement", depth, &format!("goto L{label};"));
                    }
                    return None;
                }
                self.push_row("statement", depth, &format!("if ({condition}) {{"));
                let target_next = self.emit_block(target, exit.clone(), depth + 1);
                if let Some((next, entry)) = target_next {
                    self.claim_state(next, &entry);
                    let label = self.label(next);
                    self.push_row("statement", depth + 1, &format!("goto L{label};"));
                }
                if inline_fall {
                    self.push_row("statement", depth, "} else {");
                    let fall_next = self.emit_block(fallthrough, exit.clone(), depth + 1);
                    if let Some((next, entry)) = fall_next {
                        self.claim_state(next, &entry);
                        let label = self.label(next);
                        self.push_row("statement", depth + 1, &format!("goto L{label};"));
                    }
                    self.push_row("statement", depth, "}");
                    return None;
                }
                self.push_row("statement", depth, "}");
                let label = self.label(fallthrough);
                self.push_row("statement", depth, &format!("goto L{label};"));
                None
            }
            (Terminator::Jump, Branch::Jump { target }) => {
                if self.loop_stack.last().is_some_and(|frame| frame.header == target) {
                    self.push_row("statement", depth, "continue;");
                    return None;
                }
                if let Some(frame) = self.loop_stack.last() {
                    if !frame.body.contains(&target) && frame.header != target {
                        self.push_row("statement", depth, "break;");
                        return None;
                    }
                }
                if self.emitted[target] {
                    if !self.same_stack(target, &exit.stack) {
                        return self.duplicate_block(target, exit, depth);
                    }
                    self.goto_row(target, depth);
                    return None;
                }
                if self.blocks[target].preds.len() > 1 {
                    // Several paths reach this block. The first path fixes the
                    // value it holds, and a path that carries a different one
                    // takes a copy.
                    self.claim_state(target, &exit);
                    if self.merge_conflict(target, &exit.stack) {
                        return self.duplicate_block(target, exit, depth);
                    }
                    self.goto_row(target, depth);
                    return None;
                }
                // One edge reaches this block, so it is written here.
                self.emit_block(target, exit, depth)
            }
            (Terminator::Switch { key, keys }, Branch::Switch { targets, default }) => {
                self.push_row("statement", depth, &format!("switch ({key}) {{"));
                let mut all_targets: Vec<usize> = targets.clone();
                all_targets.push(default);
                for (index, target) in targets.iter().enumerate() {
                    let value = keys.get(index).copied().unwrap_or(index as i32);
                    let shared = all_targets.iter().filter(|item| **item == *target).count() > 1;
                    self.emit_case(*target, value, exit.clone(), depth + 1, false, shared);
                }
                let shared = all_targets.iter().filter(|item| **item == default).count() > 1;
                self.emit_case(default, keys.len() as i32, exit.clone(), depth + 1, true, shared);
                self.push_row("statement", depth, "}");
                None
            }
            (Terminator::Return(value), _) => {
                if value.is_empty() {
                    self.push_row("statement", depth, "return;");
                } else {
                    self.push_row("statement", depth, &format!("return {value};"));
                }
                None
            }
            (Terminator::Throw(value), _) => {
                self.push_row("statement", depth, &format!("throw {value};"));
                None
            }
            (Terminator::Next, Branch::None) => {
                let next = self.blocks[block].succs.first().copied();
                next.map(|next| (next, exit))
            }
            _ => None,
        }
    }

    /// Interpret one block's instructions into statements.
    fn simulate_from(&mut self, block: usize, entry: Entry) -> (Vec<(u16, String)>, Terminator) {
        let instructions = self.instructions;
        let blocks = self.blocks;
        let (mut stack, mut locals) = (entry.stack, entry.locals);
        let mut rows: Vec<(u16, String)> = Vec::new();
        let mut terminator = Terminator::Next;
        let mut interpreted = 0usize;
        let first = blocks[block].first;
        let last = blocks[block].last;
        for index in first..=last {
            let instruction = &instructions[index];
            if !self.lowered_mask[index] {
                self.lowered_mask[index] = true;
                interpreted += 1;
            }
            self.offset = instruction.offset;
            let opcode = instruction.opcode;
            match opcode {
                0x00 => {}
                0x01 => stack.push(Expr::constant("null", Kind::Ref)),
                0x02..=0x08 => {
                    let value = opcode as i32 - 0x03;
                    stack.push(Expr::constant(value.to_string(), Kind::Int));
                }
                0x09 | 0x0a => {
                    let value = opcode - 0x09;
                    stack.push(Expr::constant(format!("{value}L"), Kind::Long));
                }
                0x0b..=0x0d => {
                    let value = opcode - 0x0b;
                    stack.push(Expr::constant(format!("{value}.0f"), Kind::Float));
                }
                0x0e | 0x0f => {
                    let value = opcode - 0x0e;
                    stack.push(Expr::constant(format!("{value}.0"), Kind::Double));
                }
                0x10 | 0x11 => {
                    let text = instruction.operands.clone();
                    stack.push(Expr::constant(text, Kind::Int));
                }
                0x12 | 0x13 | 0x14 => {
                    let text = instruction.literal.clone().unwrap_or_else(|| instruction.operands.clone());
                    let kind = instruction.literal_kind.unwrap_or(match opcode {
                        0x14 => Kind::Long,
                        _ => Kind::Int,
                    });
                    stack.push(Expr::constant(text, kind));
                }
                0x15..=0x19 => {
                    let slot = instruction.slot_index();
                    let kind = match opcode {
                        0x15 => Kind::Int,
                        0x16 => Kind::Long,
                        0x17 => Kind::Float,
                        0x18 => Kind::Double,
                        _ => Kind::Ref,
                    };
                    stack.push(self.read_local(&locals, slot, kind));
                }
                0x1a..=0x1d => {
                    let slot = (opcode - 0x1a) as usize;
                    stack.push(self.read_local(&locals, slot, Kind::Int));
                }
                0x1e..=0x21 => {
                    let slot = (opcode - 0x1e) as usize;
                    stack.push(self.read_local(&locals, slot, Kind::Long));
                }
                0x22..=0x25 => {
                    let slot = (opcode - 0x22) as usize;
                    stack.push(self.read_local(&locals, slot, Kind::Float));
                }
                0x26..=0x29 => {
                    let slot = (opcode - 0x26) as usize;
                    stack.push(self.read_local(&locals, slot, Kind::Double));
                }
                0x2a..=0x2d => {
                    let slot = (opcode - 0x2a) as usize;
                    stack.push(self.read_local(&locals, slot, Kind::Ref));
                }
                0x2e..=0x35 => {
                    let index = self.pop_value(&mut stack, instruction.offset);
                    let array = self.pop_value(&mut stack, instruction.offset);
                    let kind = match opcode {
                        0x2f => Kind::Long,
                        0x30 => Kind::Float,
                        0x31 => Kind::Double,
                        0x32 => Kind::Ref,
                        _ => Kind::Int,
                    };
                    stack.push(Expr::plain(format!("{}[{}]", array.text, index.text), kind));
                }
                0x36..=0x3a => {
                    let slot = instruction.slot_index();
                    let value = self.pop_value(&mut stack, instruction.offset);
                    self.write_local(&mut locals, slot, &value);
                    rows.push((instruction.offset, format!("{} = {};", self.local_name(slot), value.text)));
                }
                0x3b..=0x3e => {
                    let slot = (opcode - 0x3b) as usize;
                    let value = self.pop_value(&mut stack, instruction.offset);
                    self.write_local(&mut locals, slot, &value);
                    rows.push((instruction.offset, format!("{} = {};", self.local_name(slot), value.text)));
                }
                0x3f..=0x42 => {
                    let slot = (opcode - 0x3f) as usize;
                    let value = self.pop_value(&mut stack, instruction.offset);
                    self.write_local(&mut locals, slot, &value);
                    rows.push((instruction.offset, format!("{} = {};", self.local_name(slot), value.text)));
                }
                0x43..=0x46 => {
                    let slot = (opcode - 0x43) as usize;
                    let value = self.pop_value(&mut stack, instruction.offset);
                    self.write_local(&mut locals, slot, &value);
                    rows.push((instruction.offset, format!("{} = {};", self.local_name(slot), value.text)));
                }
                0x47..=0x4a => {
                    let slot = (opcode - 0x47) as usize;
                    let value = self.pop_value(&mut stack, instruction.offset);
                    self.write_local(&mut locals, slot, &value);
                    rows.push((instruction.offset, format!("{} = {};", self.local_name(slot), value.text)));
                }
                0x4b..=0x4e => {
                    let slot = (opcode - 0x4b) as usize;
                    let value = self.pop_value(&mut stack, instruction.offset);
                    self.write_local(&mut locals, slot, &value);
                    rows.push((instruction.offset, format!("{} = {};", self.local_name(slot), value.text)));
                }
                0x4f..=0x56 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    let index = self.pop_value(&mut stack, instruction.offset);
                    let array = self.pop_value(&mut stack, instruction.offset);
                    rows.push((instruction.offset, format!("{}[{}] = {};", array.text, index.text, value.text)));
                }
                0x57 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    if value.side_effect {
                        rows.push((instruction.offset, format!("{};", value.text)));
                    }
                }
                0x58 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    if value.side_effect {
                        rows.push((instruction.offset, format!("{};", value.text)));
                    }
                }
                0x59 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    stack.push(value.clone());
                    stack.push(value);
                }
                0x5a => {
                    let top = self.pop_value(&mut stack, instruction.offset);
                    let below = self.pop_value(&mut stack, instruction.offset);
                    stack.push(below.clone());
                    stack.push(top.clone());
                    stack.push(top);
                }
                0x5b => {
                    let top = self.pop_value(&mut stack, instruction.offset);
                    let middle = self.pop_value(&mut stack, instruction.offset);
                    let below = self.pop_value(&mut stack, instruction.offset);
                    stack.push(below.clone());
                    stack.push(middle.clone());
                    stack.push(top.clone());
                    stack.push(top);
                }
                0x5c => {
                    let top = self.pop_value(&mut stack, instruction.offset);
                    let below = self.pop_value(&mut stack, instruction.offset);
                    stack.push(top.clone());
                    stack.push(below.clone());
                    stack.push(top);
                    stack.push(below);
                }
                0x5d => {
                    let top = self.pop_value(&mut stack, instruction.offset);
                    let middle = self.pop_value(&mut stack, instruction.offset);
                    let below = self.pop_value(&mut stack, instruction.offset);
                    stack.push(middle.clone());
                    stack.push(top.clone());
                    stack.push(below.clone());
                    stack.push(top);
                    stack.push(middle);
                }
                0x5e => {
                    let top = self.pop_value(&mut stack, instruction.offset);
                    let middle = self.pop_value(&mut stack, instruction.offset);
                    let below = self.pop_value(&mut stack, instruction.offset);
                    let lowest = self.pop_value(&mut stack, instruction.offset);
                    stack.push(below.clone());
                    stack.push(lowest.clone());
                    stack.push(middle.clone());
                    stack.push(top.clone());
                    stack.push(top);
                    stack.push(below);
                    stack.push(lowest);
                    stack.push(middle);
                }
                0x5f => {
                    let top = self.pop_value(&mut stack, instruction.offset);
                    let below = self.pop_value(&mut stack, instruction.offset);
                    stack.push(top);
                    stack.push(below);
                }
                0x60..=0x63 => {
                    let right = self.pop_value(&mut stack, instruction.offset);
                    let left = self.pop_value(&mut stack, instruction.offset);
                    let kind = if opcode == 0x61 { Kind::Long } else if opcode == 0x63 { Kind::Double } else if opcode == 0x62 { Kind::Float } else { Kind::Int };
                    stack.push(Expr::plain(format!("{} + {}", left.text, right.text), kind));
                }
                0x64..=0x67 => {
                    let right = self.pop_value(&mut stack, instruction.offset);
                    let left = self.pop_value(&mut stack, instruction.offset);
                    let kind = if opcode == 0x65 { Kind::Long } else if opcode == 0x67 { Kind::Double } else if opcode == 0x66 { Kind::Float } else { Kind::Int };
                    stack.push(Expr::plain(format!("{} - {}", left.text, right.text), kind));
                }
                0x68..=0x6b => {
                    let right = self.pop_value(&mut stack, instruction.offset);
                    let left = self.pop_value(&mut stack, instruction.offset);
                    let kind = if opcode == 0x69 { Kind::Long } else if opcode == 0x6b { Kind::Double } else if opcode == 0x6a { Kind::Float } else { Kind::Int };
                    stack.push(Expr::plain(format!("{} * {}", left.text, right.text), kind));
                }
                0x6c..=0x6f => {
                    let right = self.pop_value(&mut stack, instruction.offset);
                    let left = self.pop_value(&mut stack, instruction.offset);
                    let kind = if opcode == 0x6d { Kind::Long } else if opcode == 0x6f { Kind::Double } else if opcode == 0x6e { Kind::Float } else { Kind::Int };
                    stack.push(Expr::plain(format!("{} / {}", left.text, right.text), kind));
                }
                0x70..=0x73 => {
                    let right = self.pop_value(&mut stack, instruction.offset);
                    let left = self.pop_value(&mut stack, instruction.offset);
                    let kind = if opcode == 0x71 { Kind::Long } else if opcode == 0x73 { Kind::Double } else if opcode == 0x72 { Kind::Float } else { Kind::Int };
                    stack.push(Expr::plain(format!("{} % {}", left.text, right.text), kind));
                }
                0x74..=0x77 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    let kind = match opcode {
                        0x75 => Kind::Long,
                        0x77 => Kind::Double,
                        0x76 => Kind::Float,
                        _ => Kind::Int,
                    };
                    stack.push(Expr::plain(format!("-{}", value.text), kind));
                }
                0x78..=0x7d => {
                    let right = self.pop_value(&mut stack, instruction.offset);
                    let left = self.pop_value(&mut stack, instruction.offset);
                    let operator = match opcode {
                        0x78 | 0x79 => "<<",
                        0x7a | 0x7b => ">>",
                        _ => ">>>",
                    };
                    let kind = if opcode == 0x79 || opcode == 0x7b || opcode == 0x7d { Kind::Long } else { Kind::Int };
                    stack.push(Expr::plain(format!("{} {} {}", left.text, operator, right.text), kind));
                }
                0x7e..=0x83 => {
                    let right = self.pop_value(&mut stack, instruction.offset);
                    let left = self.pop_value(&mut stack, instruction.offset);
                    let operator = match opcode {
                        0x7e | 0x7f => "&",
                        0x80 | 0x81 => "|",
                        _ => "^",
                    };
                    let kind = if opcode == 0x7f || opcode == 0x81 || opcode == 0x83 { Kind::Long } else { Kind::Int };
                    stack.push(Expr::plain(format!("{} {} {}", left.text, operator, right.text), kind));
                }
                0x84 => {
                    let (slot, amount) = instruction.increment();
                    let current = self.read_local(&locals, slot, Kind::Int);
                    let updated = Expr::plain(format!("{} + {}", current.text, amount), Kind::Int);
                    self.write_local(&mut locals, slot, &updated);
                    rows.push((instruction.offset, format!("{} += {};", self.local_name(slot), amount)));
                }
                0x85..=0x93 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    let (cast, kind) = match opcode {
                        0x85 => ("long", Kind::Long),
                        0x86 => ("float", Kind::Float),
                        0x87 => ("double", Kind::Double),
                        0x88 => ("int", Kind::Int),
                        0x89 => ("float", Kind::Float),
                        0x8a => ("double", Kind::Double),
                        0x8b => ("int", Kind::Int),
                        0x8c => ("long", Kind::Long),
                        0x8d => ("double", Kind::Double),
                        0x8e => ("int", Kind::Int),
                        0x8f => ("long", Kind::Long),
                        0x90 => ("float", Kind::Float),
                        0x91 => ("byte", Kind::Int),
                        0x92 => ("char", Kind::Int),
                        _ => ("short", Kind::Int),
                    };
                    stack.push(Expr::plain(format!("({cast}) {}", value.text), kind));
                }
                0x94..=0x98 => {
                    let right = self.pop_value(&mut stack, instruction.offset);
                    let left = self.pop_value(&mut stack, instruction.offset);
                    let mut compared = Expr::plain(format!("compare({}, {})", left.text, right.text), Kind::Int);
                    compared.compare = Some((left.text.clone(), right.text.clone()));
                    stack.push(compared);
                }
                0x99..=0x9e => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    let condition = self.compare_condition(opcode - 0x99, &value);
                    terminator = Terminator::Conditional(condition);
                }
                0x9f..=0xa4 => {
                    let right = self.pop_value(&mut stack, instruction.offset);
                    let left = self.pop_value(&mut stack, instruction.offset);
                    let operator = match opcode {
                        0x9f => "==",
                        0xa0 => "!=",
                        0xa1 => "<",
                        0xa2 => ">=",
                        0xa3 => ">",
                        _ => "<=",
                    };
                    terminator = Terminator::Conditional(format!("{} {} {}", left.text, operator, right.text));
                }
                0xa5 | 0xa6 => {
                    let right = self.pop_value(&mut stack, instruction.offset);
                    let left = self.pop_value(&mut stack, instruction.offset);
                    let operator = if opcode == 0xa5 { "==" } else { "!=" };
                    terminator = Terminator::Conditional(format!("{} {} {}", left.text, operator, right.text));
                }
                0xa7 | 0xc8 => terminator = Terminator::Jump,
                0xa8 | 0xc9 => {
                    self.unsupported += 1;
                    rows.push((
                        instruction.offset,
                        format!("// jsr to {} is not lowered by this decompiler", instruction.operands),
                    ));
                    terminator = Terminator::Stop;
                }
                0xa9 => {
                    self.unsupported += 1;
                    rows.push((
                        instruction.offset,
                        format!("// ret of {} is not lowered by this decompiler", instruction.operands),
                    ));
                    terminator = Terminator::Stop;
                }
                0xaa | 0xab => {
                    let key = self.pop_value(&mut stack, instruction.offset);
                    let keys = match &instruction.flow {
                        Flow::Switch { keys, .. } => keys.clone(),
                        _ => Vec::new(),
                    };
                    terminator = Terminator::Switch { key: key.text, keys };
                }
                0xac..=0xb0 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    terminator = Terminator::Return(value.text);
                }
                0xb1 => terminator = Terminator::Return(String::new()),
                0xb2 => {
                    let text = instruction.member_text();
                    let kind = instruction.field_kind();
                    stack.push(Expr::plain(text, kind));
                }
                0xb3 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    rows.push((instruction.offset, format!("{} = {};", instruction.member_text(), value.text)));
                }
                0xb4 => {
                    let object = self.pop_value(&mut stack, instruction.offset);
                    let kind = instruction.field_kind();
                    stack.push(Expr::plain(format!("{}.{}", object.text, instruction.member_name()), kind));
                }
                0xb5 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    let object = self.pop_value(&mut stack, instruction.offset);
                    rows.push((
                        instruction.offset,
                        format!("{}.{} = {};", object.text, instruction.member_name(), value.text),
                    ));
                }
                0xb6 | 0xb7 | 0xb8 | 0xb9 | 0xba => {
                    let Some(call) = instruction.call.clone() else {
                        self.unsupported += 1;
                        rows.push((
                            instruction.offset,
                            format!("// {} could not be resolved against the constant pool", instruction.mnemonic),
                        ));
                        terminator = Terminator::Stop;
                        continue;
                    };
                    let (parameters, return_type) = parse_method_descriptor(&call.descriptor).unwrap_or_default();
                    let mut arguments = Vec::with_capacity(parameters.len());
                    for _ in 0..parameters.len() {
                        arguments.push(self.pop_value(&mut stack, instruction.offset));
                    }
                    arguments.reverse();
                    let argument_text: Vec<String> = arguments.iter().map(|item| item.text.clone()).collect();
                    let receiver = if opcode == 0xb8 || opcode == 0xba {
                        // A static call and a dynamically-computed call site
                        // take no receiver.
                        None
                    } else {
                        Some(self.pop_value(&mut stack, instruction.offset))
                    };
                    if opcode == 0xb7 && call.name == "<init>" {
                        let class = if call.class.is_empty() {
                            receiver.as_ref().map(|item| item.text.clone()).unwrap_or_default()
                        } else {
                            call.class.clone()
                        };
                        let constructed = format!("new {class}({})", argument_text.join(", "));
                        let mut expression = Expr::plain(constructed, Kind::Ref);
                        expression.side_effect = true;
                        let mut replaced = false;
                        if let Some(slot) = stack.last() {
                            if slot.fresh {
                                stack.pop();
                                stack.push(expression.clone());
                                replaced = true;
                            }
                        }
                        if !replaced {
                            rows.push((instruction.offset, format!("{};", expression.text)));
                        }
                    } else {
                        let mut all = Vec::new();
                        if let Some(receiver) = &receiver {
                            all.push(receiver.text.clone());
                        }
                        all.extend(argument_text.iter().cloned());
                        let name = if call.is_dynamic {
                            format!("{}#{}", call.name, call.bootstrap)
                        } else {
                            call.name.clone()
                        };
                        let text = format!("{name}({})", all.join(", "));
                        if return_type == "V" {
                            rows.push((instruction.offset, format!("{text};")));
                        } else {
                            let kind = super::decode::value_kind(&return_type);
                            stack.push(Expr::effect(text, kind));
                        }
                    }
                }
                0xbb => {
                    let name = instruction.operands.trim_start_matches("new ").to_owned();
                    let mut expression = Expr::plain(format!("new {name}"), Kind::Ref);
                    expression.fresh = true;
                    stack.push(expression);
                }
                0xbc => {
                    let size = self.pop_value(&mut stack, instruction.offset);
                    let name = instruction.operands.trim_start_matches("new ").trim_end_matches("[]").to_owned();
                    stack.push(Expr::plain(format!("new {name}[{}]", size.text), Kind::Ref));
                }
                0xbd => {
                    let size = self.pop_value(&mut stack, instruction.offset);
                    let name = instruction.operands.trim_start_matches("new ").trim_end_matches("[]").to_owned();
                    stack.push(Expr::plain(format!("new {name}[{}]", size.text), Kind::Ref));
                }
                0xbe => {
                    let array = self.pop_value(&mut stack, instruction.offset);
                    stack.push(Expr::plain(format!("{}.length", array.text), Kind::Int));
                }
                0xbf => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    terminator = Terminator::Throw(value.text);
                }
                0xc0 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    stack.push(Expr::plain(format!("{} {}", instruction.operands, value.text), Kind::Ref));
                }
                0xc1 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    let name = instruction.operands.trim_start_matches("instanceof ").to_owned();
                    stack.push(Expr::plain(format!("{} instanceof {}", value.text, name), Kind::Int));
                }
                0xc2 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    rows.push((instruction.offset, format!("monitorenter {};", value.text)));
                }
                0xc3 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    rows.push((instruction.offset, format!("monitorexit {};", value.text)));
                }
                0xc4 => {}
                0xc5 => {
                    let dimensions = instruction.operands.matches('[').count();
                    for _ in 0..dimensions {
                        self.pop_value(&mut stack, instruction.offset);
                    }
                    let name = instruction.operands.trim_start_matches("new ").to_owned();
                    stack.push(Expr::plain(name, Kind::Ref));
                }
                0xc6 | 0xc7 => {
                    let value = self.pop_value(&mut stack, instruction.offset);
                    let operator = if opcode == 0xc6 { "==" } else { "!=" };
                    terminator = Terminator::Conditional(format!("{} {} null", value.text, operator));
                }
                _ => {
                    self.unsupported += 1;
                    rows.push((
                        instruction.offset,
                        format!("// {} at {} is not lowered by this decompiler", instruction.mnemonic, instruction.offset),
                    ));
                }
            }
            if !matches!(terminator, Terminator::Next) {
                break;
            }
        }
        self.exit_state[block] = Some(Entry { stack, locals });
        self.lowered += interpreted;
        (rows, terminator)
    }

    fn compare_condition(&self, selector: u8, value: &Expr) -> String {
        if let Some((left, right)) = &value.compare {
            let operator = match selector {
                0 => "==",
                1 => "!=",
                2 => "<",
                3 => ">=",
                4 => ">",
                _ => "<=",
            };
            return format!("{left} {operator} {right}");
        }
        let operator = match selector {
            0 => "==",
            1 => "!=",
            2 => "<",
            3 => ">=",
            4 => ">",
            _ => "<=",
        };
        format!("{} {} 0", value.text, operator)
    }

    fn pop_value(&mut self, stack: &mut Vec<Expr>, offset: u16) -> Expr {
        match stack.pop() {
            Some(value) => value,
            None => {
                let message = format!("Operand stack underflow at bytecode offset {offset}.");
                if !self.diagnostics.contains(&message) {
                    self.diagnostics.push(message);
                }
                Expr::plain("stack_underflow", Kind::Unknown)
            }
        }
    }

    fn read_local(&self, locals: &[Option<Expr>], slot: usize, kind: Kind) -> Expr {
        // A local's tracked value is only trustworthy when the method assigns
        // that slot once, and only when the value is a constant. Anything else
        // reads by name, so a value carried across a loop back edge is never
        // frozen at the value it held on the first pass.
        let fixed = self.single_assignment.get(slot).copied().unwrap_or(false);
        if fixed {
            if let Some(value) = locals.get(slot).and_then(|value| value.clone()) {
                if value.literal
                    && (value.kind == kind || kind == Kind::Unknown || value.kind == Kind::Unknown)
                {
                    return value;
                }
            }
        }
        Expr::plain(self.local_name(slot), kind)
    }

    fn write_local(&mut self, locals: &mut Vec<Option<Expr>>, slot: usize, value: &Expr) {
        while locals.len() <= slot {
            locals.push(None);
        }
        locals[slot] = Some(value.clone());
        if value.slots == 2 {
            while locals.len() <= slot + 1 {
                locals.push(None);
            }
            locals[slot + 1] = Some(Expr::plain(String::new(), Kind::Top));
        }
    }

    fn local_name(&self, slot: usize) -> String {
        match self.local_names.get(slot) {
            Some(name) => name.clone(),
            None => format!("local_{slot}"),
        }
    }

    /// The state a block is entered with when no edge names one: the operand
    /// stack the static analysis gives the block, and the locals of the first
    /// path that reached it.
    fn block_entry(&self, block: usize) -> Entry {
        // A block several paths reach was claimed by the first path that
        // reached it; it is written with that path's state.
        if let Some(claimed) = &self.entry_state[block] {
            return claimed.clone();
        }
        let mut locals: Vec<Option<Expr>> = vec![None; self.local_slots.max(self.local_names.len())];
        let mut stack: Vec<Expr> = Vec::new();
        if self.blocks[block].handler.is_some() {
            // A handler is entered with exactly one value on the stack: the
            // exception that was thrown. It never inherits the stack of the
            // protected code it replaces.
            stack.push(Expr::plain("exception", Kind::Ref));
        } else if let Some(predecessor) = self.emitted_predecessor(block) {
            stack = predecessor.stack.clone();
        } else {
            let height = self.entry_heights[block].unwrap_or(0);
            for index in 0..height {
                stack.push(Expr::plain(format!("stack_{index}"), Kind::Unknown));
            }
        }
        if let Some(predecessor) = self.emitted_predecessor(block) {
            locals = predecessor.locals.clone();
        }
        Entry { stack, locals }
    }

    /// The state of the first path that already reached the block.
    fn emitted_predecessor(&self, block: usize) -> Option<Entry> {
        for pred in &self.blocks[block].preds {
            if self.emitted[*pred] {
                if let Some(exit) = &self.exit_state[*pred] {
                    return Some(exit.clone());
                }
            }
        }
        None
    }
}

impl Instruction {
    /// The local-variable slot a load or store names.
    fn slot_index(&self) -> usize {
        match self.opcode {
            0x15..=0x19 | 0x36..=0x3a => self.operands
                .strip_prefix("local ")
                .and_then(|text| text.parse::<usize>().ok())
                .unwrap_or(0),
            _ => 0,
        }
    }

    /// The local slot and the amount an `iinc` adds.
    fn increment(&self) -> (usize, i64) {
        let mut parts = self.operands.split_whitespace();
        let _ = parts.next();
        let slot = parts.next().and_then(|text| text.parse::<usize>().ok()).unwrap_or(0);
        let _ = parts.next();
        let amount = parts.next().and_then(|text| text.parse::<i64>().ok()).unwrap_or(0);
        (slot, amount)
    }

    /// The text of the field or method this instruction names.
    fn member_text(&self) -> String {
        match &self.call {
            Some(call) => format!("{}.{}", call.class, call.name),
            None => self.operands.clone(),
        }
    }

    /// The name of the field or method this instruction names.
    fn member_name(&self) -> String {
        match &self.call {
            Some(call) => call.name.clone(),
            None => self.operands.clone(),
        }
    }

    /// The value kind of the field this instruction names.
    fn field_kind(&self) -> Kind {
        match &self.call {
            Some(call) => super::decode::value_kind(&call.descriptor),
            None => Kind::Unknown,
        }
    }
}
