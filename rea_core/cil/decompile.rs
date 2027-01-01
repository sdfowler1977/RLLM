//!
//! One decoded method body is laid out into basic blocks, the operand stack is
//! propagated over the control-flow graph with an explicit Unknown fallback,
//! every instruction is emitted as a resolved statement, and the transfer edges
//! and exception regions are reported. Every decoded instruction is accounted
//! for: one whose stack effect cannot be resolved is counted as unsupported,
//! never dropped.

use super::decode::{Body, Clause, Instruction};
use super::image::Image;
use super::opcodes::Operand;
use crate::Result;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Largest number of basic blocks one method body may produce.
pub const MAX_BLOCKS: usize = 16_384;

/// One emitted row of a decompiled body.
#[derive(Clone, Debug)]
pub struct Row {
    /// Position of this row in the listing.
    pub index: usize,
    /// The IL offset the row came from.
    pub offset: usize,
    /// The IL offset of the opcode byte itself, when the row came from an
    /// instruction; prefixes fold into `offset`, so the two differ when a
    /// prefix is present. `None` for a label or comment row.
    pub opcode_offset: Option<usize>,
    /// The file offset the instruction sits at, when it resolves.
    pub file_offset: Option<usize>,
    /// The raw opcode; `None` for a label or comment row.
    pub opcode: Option<u32>,
    /// The mnemonic; empty for a label or comment row.
    pub mnemonic: String,
    /// `statement`, `label` or `comment`.
    pub kind: &'static str,
    /// The evaluation-stack depth before the instruction, when known.
    pub stack_before: Option<usize>,
    /// The evaluation-stack depth after the instruction, when known.
    pub stack_after: Option<usize>,
    /// Indentation depth; the CIL listing is flat, so this is zero.
    pub depth: usize,
    /// The row text.
    pub text: String,
}

/// How much of the method body this decompiler could account for.
#[derive(Clone, Debug)]
pub struct Coverage {
    /// `complete`, `partial` or `failed`.
    pub state: &'static str,
    pub instructions: usize,
    /// The number of decoded instructions whose stack effect is known.
    pub lowered: usize,
    /// The number of decoded instructions whose stack effect is unknown.
    pub unsupported: usize,
    pub blocks: usize,
    pub loops: usize,
    pub diagnostics: Vec<String>,
}

/// One protected region of a method body.
#[derive(Clone, Debug)]
pub struct ExceptionRegion {
    /// `catch`, `filter`, `finally` or `fault`.
    pub kind: &'static str,
    pub try_start: usize,
    pub try_end: usize,
    pub try_len: usize,
    pub handler_start: usize,
    pub handler_end: usize,
    pub handler_len: usize,
    /// The caught type, the filter location, or empty for a boundary.
    pub catch_type: String,
    /// `resolved`, `filter`, `boundary` or `unresolved`.
    pub dispatch: &'static str,
}

/// One basic block.
#[derive(Clone, Debug)]
pub struct Block {
    /// First IL offset of the block.
    pub start: usize,
    /// First IL offset of the next block, or the end of the code.
    pub end: usize,
    /// Index of the first instruction in the block.
    pub first: usize,
    /// Index of the last instruction in the block.
    pub last: usize,
    pub succs: Vec<usize>,
    pub preds: Vec<usize>,
    pub reachable: bool,
    /// The clause index of the handler this block starts, when it is one.
    pub handler: Option<usize>,
}

/// One transfer edge of the control-flow graph.
#[derive(Clone, Debug)]
pub struct FlowEdge {
    /// The IL offset of the source instruction.
    pub source_il: usize,
    /// The raw opcode of the source instruction.
    pub opcode: u32,
    /// The mnemonic of the source instruction, or the clause kind.
    pub mnemonic: String,
    /// `conditional`, `unconditional`, `switch`, `fallthrough` or `exception`.
    pub kind: &'static str,
    /// The resolved target IL offset, when the edge has one.
    pub target_il: Option<i64>,
    /// `instruction`, `inside-instruction`, `outside-body` or `none`.
    pub target_status: &'static str,
}

/// The whole result of analysing one method body.
pub struct Decompilation {
    pub rows: Vec<Row>,
    pub coverage: Coverage,
    pub blocks: Vec<Block>,
    pub edges: Vec<FlowEdge>,
    pub exception_regions: Vec<ExceptionRegion>,
}

/// The control-flow role of one instruction.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FlowClass {
    Fallthrough,
    Conditional,
    Unconditional,
    Switch,
    Return,
    Throw,
    Exit,
}

fn flow_class(instruction: &Instruction) -> FlowClass {
    if instruction.mnemonic == "switch" {
        return FlowClass::Switch;
    }
    if instruction.target.is_some() {
        if instruction.is_conditional() {
            return FlowClass::Conditional;
        }
        return FlowClass::Unconditional;
    }
    if instruction.is_terminator() {
        match instruction.mnemonic {
            "ret" => return FlowClass::Return,
            "throw" | "rethrow" => return FlowClass::Throw,
            _ => return FlowClass::Exit,
        }
    }
    FlowClass::Fallthrough
}

fn hex_token(value: u64) -> String {
    format!("{value:#010x}")
}

fn file_offset_for(image: &Image, rva: u32, il: usize) -> Option<usize> {
    (rva as u64)
        .checked_add(il as u64)
        .and_then(|sum| u32::try_from(sum).ok())
        .and_then(|sum| image.offset_of(sum))
}

/// Analyse one decoded method body against its image.
pub fn analyze(image: &Image, rva: u32, body: &mut Body) -> Result<Decompilation> {
    resolve_effects(image, body);
    let code_size = body.header.code_size;
    let clauses: Vec<Clause> = body.clauses.clone();

    if body.instructions.is_empty() {
        let state = if body.diagnostics.is_empty() { "complete" } else { "failed" };
        return Ok(Decompilation {
            rows: Vec::new(),
            coverage: Coverage {
                state,
                instructions: 0,
                lowered: 0,
                unsupported: 0,
                blocks: 0,
                loops: 0,
                diagnostics: body.diagnostics.clone(),
            },
            blocks: Vec::new(),
            edges: Vec::new(),
            exception_regions: build_regions(image, &clauses),
        });
    }

    let blocks = layout(&body.instructions, &clauses)?;
    let reachable = reachable_blocks(&blocks);
    let (before, after, conflicts) = stack_heights(&body.instructions, &blocks, &clauses);
    for index in 0..blocks.len() {
        let first = blocks[index].first;
        let last = blocks[index].last;
        for slot in first..=last {
            body.instructions[slot].reachable = reachable[index];
            body.instructions[slot].stack_before = before[slot];
            body.instructions[slot].stack_after = after[slot];
        }
    }
    let loops = count_loops(&blocks, &reachable);

    let mut diagnostics = body.diagnostics.clone();
    diagnostics.extend(conflicts);
    let unsupported = body.instructions.iter().filter(|item| !item.effect_known).count();
    let lowered = body.instructions.len() - unsupported;
    let state = if !diagnostics.is_empty() || unsupported > 0 {
        "partial"
    } else {
        "complete"
    };

    let rows = emit_rows(image, rva, &body.instructions, &blocks);
    let edges = emit_edges(&body.instructions, &clauses, code_size);
    let exception_regions = build_regions(image, &clauses);

    Ok(Decompilation {
        rows,
        coverage: Coverage {
            state,
            instructions: body.instructions.len(),
            lowered,
            unsupported,
            blocks: blocks.len(),
            loops,
            diagnostics,
        },
        blocks,
        edges,
        exception_regions,
    })
}

/// Resolve the stack effect of every signature-dependent instruction.
fn resolve_effects(image: &Image, body: &mut Body) {
    for instruction in body.instructions.iter_mut() {
        if !instruction.signature_dependent {
            continue;
        }
        let token = instruction.value as u32;
        let shape = if instruction.mnemonic == "calli" {
            image.calli_shape(token)
        } else {
            image.call_shape(token)
        };
        match shape {
            Some(shape) => {
                let arguments = shape.parameter_count + usize::from(shape.has_this);
                if instruction.mnemonic == "newobj" {
                    instruction.pops = arguments;
                    instruction.pushes = 1;
                } else if instruction.mnemonic == "calli" {
                    instruction.pops = arguments + 1;
                    instruction.pushes = shape.return_slots;
                } else {
                    instruction.pops = arguments;
                    instruction.pushes = shape.return_slots;
                }
                instruction.effect_known = true;
            }
            None => {
                instruction.effect_known = false;
            }
        }
    }
}

fn layout(instructions: &[Instruction], clauses: &[Clause]) -> Result<Vec<Block>> {
    let code_end = instructions.last().map(|item| item.offset + item.length).unwrap_or(0);
    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(instructions[0].offset);
    for (index, instruction) in instructions.iter().enumerate() {
        let next = instructions.get(index + 1).map(|item| item.offset);
        match flow_class(instruction) {
            FlowClass::Conditional | FlowClass::Unconditional | FlowClass::Switch => {
                if let Some(target) = instruction.target {
                    if target >= 0 {
                        leaders.insert(target as usize);
                    }
                }
                for target in &instruction.targets {
                    if *target >= 0 {
                        leaders.insert(*target as usize);
                    }
                }
                if let Some(next) = next {
                    leaders.insert(next);
                }
            }
            FlowClass::Return | FlowClass::Throw | FlowClass::Exit => {
                if let Some(next) = next {
                    leaders.insert(next);
                }
            }
            FlowClass::Fallthrough => {}
        }
    }
    for clause in clauses {
        leaders.insert(clause.handler_off as usize);
    }
    if leaders.len() > MAX_BLOCKS {
        return Err("Method body produces more basic blocks than the reader bound.".into());
    }

    // Split the instruction stream at every leader that lands on an instruction
    // start. A leader that lands mid-instruction is ignored, so no instruction
    // is left without a block.
    let mut blocks: Vec<Block> = Vec::new();
    let mut first = 0usize;
    for index in 0..instructions.len() {
        let is_start = index == 0 || leaders.contains(&instructions[index].offset);
        if is_start && index > first {
            blocks.push(Block {
                start: instructions[first].offset,
                end: instructions[index].offset,
                first,
                last: index - 1,
                succs: Vec::new(),
                preds: Vec::new(),
                reachable: false,
                handler: None,
            });
            first = index;
        }
    }
    blocks.push(Block {
        start: instructions[first].offset,
        end: code_end,
        first,
        last: instructions.len() - 1,
        succs: Vec::new(),
        preds: Vec::new(),
        reachable: false,
        handler: None,
    });

    let mut owner: BTreeMap<usize, usize> = BTreeMap::new();
    for (index, block) in blocks.iter().enumerate() {
        for instruction in &instructions[block.first..=block.last] {
            owner.insert(instruction.offset, index);
        }
    }
    for (clause_index, clause) in clauses.iter().enumerate() {
        if let Some(handler_block) = owner.get(&(clause.handler_off as usize)) {
            blocks[*handler_block].handler = Some(clause_index);
        }
    }

    let next_offset = |index: usize| -> Option<usize> { instructions.get(index + 1).map(|item| item.offset) };
    for index in 0..blocks.len() {
        let last = blocks[index].last;
        let instruction = &instructions[last];
        let mut succs: Vec<usize> = Vec::new();
        match flow_class(instruction) {
            FlowClass::Fallthrough => {
                if let Some(next) = next_offset(last) {
                    if let Some(owner) = owner.get(&next) {
                        succs.push(*owner);
                    }
                }
            }
            FlowClass::Conditional => {
                let target = instruction.target.unwrap_or(-1);
                if target >= 0 {
                    if let Some(owner) = owner.get(&(target as usize)) {
                        succs.push(*owner);
                    }
                }
                if let Some(next) = next_offset(last) {
                    if let Some(owner) = owner.get(&next) {
                        succs.push(*owner);
                    }
                }
            }
            FlowClass::Unconditional => {
                let target = instruction.target.unwrap_or(-1);
                if target >= 0 {
                    if let Some(owner) = owner.get(&(target as usize)) {
                        succs.push(*owner);
                    }
                }
            }
            FlowClass::Switch => {
                for target in &instruction.targets {
                    if *target >= 0 {
                        if let Some(owner) = owner.get(&(*target as usize)) {
                            succs.push(*owner);
                        }
                    }
                }
                if let Some(default) = next_offset(last).and_then(|next| owner.get(&next)) {
                    succs.push(*default);
                }
            }
            FlowClass::Return | FlowClass::Throw | FlowClass::Exit => {}
        }
        blocks[index].succs = succs;
    }

    for index in 0..blocks.len() {
        let succs = blocks[index].succs.clone();
        for succ in succs {
            blocks[succ].preds.push(index);
        }
    }
    Ok(blocks)
}

fn reachable_blocks(blocks: &[Block]) -> Vec<bool> {
    let mut reachable = vec![false; blocks.len()];
    if blocks.is_empty() {
        return reachable;
    }
    let mut pending: VecDeque<usize> = VecDeque::new();
    reachable[0] = true;
    pending.push_back(0);
    for index in 0..blocks.len() {
        if blocks[index].handler.is_some() && !reachable[index] {
            reachable[index] = true;
            pending.push_back(index);
        }
    }
    while let Some(index) = pending.pop_front() {
        for succ in blocks[index].succs.clone() {
            if !reachable[succ] {
                reachable[succ] = true;
                pending.push_back(succ);
            }
        }
    }
    reachable
}

fn count_loops(blocks: &[Block], reachable: &[bool]) -> usize {
    let mut loops = 0usize;
    for index in 0..blocks.len() {
        if !reachable[index] {
            continue;
        }
        for succ in &blocks[index].succs {
            if *succ < index && reachable[*succ] {
                loops += 1;
            }
        }
    }
    loops
}

/// Compute the operand-stack height at every instruction. Handler blocks are
/// seeded independently: a catch or filter handler is entered with the thrown
/// value, a finally or fault handler with an empty stack.
fn stack_heights(
    instructions: &[Instruction],
    blocks: &[Block],
    clauses: &[Clause],
) -> (Vec<Option<usize>>, Vec<Option<usize>>, Vec<String>) {
    let count = instructions.len();
    let mut before: Vec<Option<usize>> = vec![None; count];
    let mut after: Vec<Option<usize>> = vec![None; count];
    let mut entry: Vec<Option<usize>> = vec![None; blocks.len()];
    let mut conflicts: Vec<String> = Vec::new();
    if blocks.is_empty() {
        return (before, after, conflicts);
    }

    let mut owner: BTreeMap<usize, usize> = BTreeMap::new();
    for (index, block) in blocks.iter().enumerate() {
        owner.insert(block.start, index);
    }

    entry[0] = Some(0);
    let mut pending: Vec<usize> = vec![0];
    for clause in clauses {
        let Some(handler_block) = owner.get(&(clause.handler_off as usize)).copied() else {
            continue;
        };
        let height = if clause.kind == "catch" || clause.kind == "filter" {
            1
        } else {
            0
        };
        match entry[handler_block] {
            None => {
                entry[handler_block] = Some(height);
                pending.push(handler_block);
            }
            Some(existing) if existing != height => {
                let message = format!(
                    "Exception handler at IL offset {} is entered at stack height {existing} on one path and {height} on another.",
                    blocks[handler_block].start
                );
                if !conflicts.contains(&message) {
                    conflicts.push(message);
                }
            }
            Some(_) => {}
        }
    }

    let mut rounds = 0usize;
    while let Some(block) = pending.pop() {
        rounds += 1;
        if rounds > blocks.len() * 8 + 64 {
            conflicts.push("Operand-stack propagation stopped at the work-round bound; later depths are unknown.".into());
            break;
        }
        let Some(height) = entry[block] else { continue };
        let mut current: Option<usize> = Some(height);
        let first = blocks[block].first;
        let last = blocks[block].last;
        for index in first..=last {
            let instruction = &instructions[index];
            before[index] = current;
            current = if instruction.effect_known {
                current.map(|height| height.saturating_sub(instruction.pops).saturating_add(instruction.pushes))
            } else {
                None
            };
            after[index] = current;
        }
        // Propagate over the block's resolved successors: every edge the
        // layout found, including a fallthrough the instruction itself does
        // not name.
        let successors: Vec<usize> = blocks[block].succs.clone();
        for succ in successors {
            match entry[succ] {
                None => {
                    if let Some(height) = current {
                        entry[succ] = Some(height);
                        pending.push(succ);
                    }
                }
                Some(existing) => {
                    if let Some(height) = current {
                        if existing != height {
                            let message = format!(
                                "Operand-stack height at IL offset {} is {existing} on one path and {height} on another.",
                                blocks[succ].start
                            );
                            if !conflicts.contains(&message) {
                                conflicts.push(message);
                            }
                        }
                    }
                }
            }
        }
    }
    (before, after, conflicts)
}

fn render_instruction(image: &Image, instruction: &Instruction) -> String {
    let mut text = String::new();
    for prefix in &instruction.prefixes {
        text.push_str(prefix);
        text.push(' ');
    }
    text.push_str(instruction.mnemonic);
    match instruction.operand {
        Operand::None => {}
        Operand::U8 => push_immediate(&mut text, instruction.value as i64),
        Operand::I8 => push_immediate(&mut text, instruction.value as i8 as i64),
        Operand::Var16 => push_immediate(&mut text, instruction.value as i64),
        Operand::I32 => push_immediate(&mut text, instruction.value as u32 as i32 as i64),
        Operand::I64 => push_immediate(&mut text, instruction.value as i64),
        Operand::F32 => text.push_str(&format!(" {}", f32::from_bits(instruction.value as u32))),
        Operand::F64 => text.push_str(&format!(" {}", f64::from_bits(instruction.value))),
        Operand::Br8 | Operand::Br32 => {
            let target = instruction.target.unwrap_or(-1);
            text.push_str(&format!(" IL_{target:x}"));
        }
        Operand::Switch => {
            let listed: Vec<String> = instruction.targets.iter().map(|target| format!("IL_{target:x}")).collect();
            text.push_str(&format!(" [{}]", listed.join(", ")));
        }
        Operand::Method => {
            let token = instruction.value as u32;
            match image.method_target(token) {
                Some((name, owner)) => match owner {
                    Some(owner) => text.push_str(&format!(" {} [{}]::{}", hex_token(u64::from(token)), owner, name)),
                    None => text.push_str(&format!(" {} {}", hex_token(u64::from(token)), name)),
                },
                None => text.push_str(&format!(" {}", hex_token(u64::from(token)))),
            }
        }
        Operand::Field => {
            let token = instruction.value as u32;
            match image.field_name(token) {
                Some(name) => text.push_str(&format!(" {} {}", hex_token(u64::from(token)), name)),
                None => text.push_str(&format!(" {}", hex_token(u64::from(token)))),
            }
        }
        Operand::Type => {
            let token = instruction.value as u32;
            match image.type_name(token) {
                Some(name) => text.push_str(&format!(" {} {}", hex_token(u64::from(token)), name)),
                None => text.push_str(&format!(" {}", hex_token(u64::from(token)))),
            }
        }
        Operand::Sig => text.push_str(&format!(" {}", hex_token(instruction.value))),
        Operand::Tok => {
            let token = instruction.value as u32;
            text.push_str(&format!(" {}", resolve_ldtoken(image, token)));
        }
        Operand::String => {
            let token = instruction.value as u32;
            match image.us_string(token) {
                Some(value) => text.push_str(&format!(" {} \"{}\"", hex_token(u64::from(token)), escape(&value))),
                None => text.push_str(&format!(" {}", hex_token(u64::from(token)))),
            }
        }
    }
    text
}

fn push_immediate(text: &mut String, value: i64) {
    text.push_str(&format!(" {value}"));
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out
}

fn resolve_ldtoken(image: &Image, token: u32) -> String {
    let rid = token & 0x00ff_ffff;
    match token >> 24 {
        0x02 => image
            .type_name(rid << 2)
            .unwrap_or_else(|| hex_token(u64::from(token))),
        0x1b => image
            .type_name((rid << 2) | 2)
            .unwrap_or_else(|| hex_token(u64::from(token))),
        0x06 => image
            .method_target(token)
            .map(|(name, owner)| match owner {
                Some(owner) => format!("{owner}::{name}"),
                None => name,
            })
            .unwrap_or_else(|| hex_token(u64::from(token))),
        0x04 => image.field_name(token).unwrap_or_else(|| hex_token(u64::from(token))),
        _ => hex_token(u64::from(token)),
    }
}

fn emit_rows(image: &Image, rva: u32, instructions: &[Instruction], blocks: &[Block]) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    let mut index = 0usize;
    for block in blocks {
        rows.push(Row {
            index,
            offset: block.start,
            opcode_offset: None,
            file_offset: file_offset_for(image, rva, block.start),
            opcode: None,
            mnemonic: String::new(),
            kind: "label",
            stack_before: None,
            stack_after: None,
            depth: 0,
            text: format!("IL_{:x}:", block.start),
        });
        index += 1;
        for slot in block.first..=block.last {
            let instruction = &instructions[slot];
            let text = render_instruction(image, instruction);
            rows.push(Row {
                index,
                offset: instruction.offset,
                opcode_offset: Some(instruction.opcode_offset),
                file_offset: file_offset_for(image, rva, instruction.offset),
                opcode: Some(instruction.opcode),
                mnemonic: instruction.mnemonic.to_owned(),
                kind: "statement",
                stack_before: instruction.stack_before,
                stack_after: instruction.stack_after,
                depth: 0,
                text,
            });
            index += 1;
        }
    }
    rows
}

fn target_status(target: i64, code_size: usize, starts: &BTreeSet<usize>) -> &'static str {
    if target < 0 {
        return "outside-body";
    }
    let value = target as usize;
    if value >= code_size {
        return "outside-body";
    }
    if starts.contains(&value) {
        "instruction"
    } else {
        "inside-instruction"
    }
}

fn emit_edges(instructions: &[Instruction], clauses: &[Clause], code_size: usize) -> Vec<FlowEdge> {
    let starts: BTreeSet<usize> = instructions.iter().map(|item| item.offset).collect();
    let mut edges: Vec<FlowEdge> = Vec::new();
    for (index, instruction) in instructions.iter().enumerate() {
        let next = instructions.get(index + 1).map(|item| item.offset);
        let edge = |kind: &'static str, target: Option<i64>| FlowEdge {
            source_il: instruction.offset,
            opcode: instruction.opcode,
            mnemonic: instruction.mnemonic.to_owned(),
            kind,
            target_il: target,
            target_status: match target {
                Some(target) => target_status(target, code_size, &starts),
                None => "none",
            },
        };
        match flow_class(instruction) {
            FlowClass::Conditional => {
                if let Some(target) = instruction.target {
                    edges.push(edge("conditional", Some(target)));
                }
                if let Some(next) = next {
                    edges.push(edge("fallthrough", Some(next as i64)));
                }
            }
            FlowClass::Unconditional => {
                if let Some(target) = instruction.target {
                    edges.push(edge("unconditional", Some(target)));
                }
            }
            FlowClass::Switch => {
                for target in &instruction.targets {
                    edges.push(edge("switch", Some(*target)));
                }
                if let Some(next) = next {
                    edges.push(edge("fallthrough", Some(next as i64)));
                }
            }
            FlowClass::Return | FlowClass::Throw | FlowClass::Exit => {}
            FlowClass::Fallthrough => {
                if let Some(next) = next {
                    edges.push(edge("fallthrough", Some(next as i64)));
                }
            }
        }
    }
    for clause in clauses {
        edges.push(FlowEdge {
            source_il: clause.try_off as usize,
            opcode: 0,
            mnemonic: clause.kind.to_owned(),
            kind: "exception",
            target_il: Some(clause.handler_off as i64),
            target_status: target_status(clause.handler_off as i64, code_size, &starts),
        });
    }
    edges
}

fn build_regions(image: &Image, clauses: &[Clause]) -> Vec<ExceptionRegion> {
    clauses
        .iter()
        .map(|clause| {
            let (catch_type, dispatch) = match clause.kind {
                "catch" => match clause.token.and_then(|token| image.type_name(token)) {
                    Some(name) => (name, "resolved"),
                    None => (clause.token.map(|token| hex_token(u64::from(token))).unwrap_or_default(), "unresolved"),
                },
                "filter" => (
                    clause
                        .filter
                        .map(|offset| format!("filter at IL {offset:#x}"))
                        .unwrap_or_default(),
                    "filter",
                ),
                _ => (String::new(), "boundary"),
            };
            ExceptionRegion {
                kind: clause.kind,
                try_start: clause.try_off as usize,
                try_end: clause.try_end as usize,
                try_len: clause.try_len as usize,
                handler_start: clause.handler_off as usize,
                handler_end: clause.handler_end as usize,
                handler_len: clause.handler_len as usize,
                catch_type,
                dispatch,
            }
        })
        .collect()
}