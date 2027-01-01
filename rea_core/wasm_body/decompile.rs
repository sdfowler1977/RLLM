//! The WASM decompiler.
//!
//! A WASM function body is already structured: blocks, loops and conditionals
//! are explicit, and branches are relative. So this decompiler is a single
//! forward scan. It walks the decoded instructions, keeps a control-frame
//! stack to recover the nesting and an abstract operand stack to resolve
//! values, and emits one indented row per instruction. Constants, local
//! slots, globals and call targets are resolved into readable expressions;
//! every instruction this scanner cannot resolve is still reported, never
//! dropped.
//!
//! The body is interpreted in process; nothing is executed.
use super::decode::{DecodedFunction, Instr, Operand};
use super::module::{self, Module};

/// One rendered line of a decompiled body.
pub struct Row {
    pub index: usize,
    pub offset: usize,
    pub kind: &'static str,
    pub depth: usize,
    pub text: String,
}

/// The coverage report of one decompilation.
pub struct Coverage {
    pub state: &'static str,
    pub instructions: usize,
    pub lowered: usize,
    pub unsupported: usize,
    pub blocks: usize,
    pub loops: usize,
    pub diagnostics: Vec<String>,
}

/// The result of decompiling one function.
pub struct Decompilation {
    pub rows: Vec<Row>,
    pub coverage: Coverage,
}

/// A control frame the scanner is inside.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Frame {
    Block,
    Loop,
    If,
}

struct Scanner<'a, 'm> {
    module: &'m Module<'a>,
    defined_index: usize,
    rows: Vec<Row>,
    stack: Vec<String>,
    frames: Vec<Frame>,
    depth: usize,
    index: usize,
    lowered: usize,
    unsupported: usize,
    blocks: usize,
    loops: usize,
    diagnostics: Vec<String>,
}

/// Decompile one decoded function body. `defined_index` selects the function
/// so its signature and resolved name can annotate call sites.
pub fn decompile(module: &Module, defined_index: usize, decoded: &DecodedFunction) -> Decompilation {
    let mut scanner = Scanner {
        module,
        defined_index,
        rows: Vec::new(),
        stack: Vec::new(),
        frames: Vec::new(),
        depth: 0,
        index: 0,
        lowered: 0,
        unsupported: 0,
        blocks: 0,
        loops: 0,
        diagnostics: decoded.diagnostics.clone(),
    };
    for instruction in &decoded.instructions {
        scanner.step(instruction);
    }
    if scanner.depth != 0 {
        scanner.diagnostics.push(format!(
            "{} control frame(s) were still open at the end of the body",
            scanner.depth
        ));
    }
    let instructions = decoded.instructions.len();
    let state = if decoded.complete && scanner.diagnostics.is_empty() {
        "complete"
    } else {
        "partial"
    };
    Decompilation {
        rows: scanner.rows,
        coverage: Coverage {
            state,
            instructions,
            lowered: scanner.lowered,
            unsupported: scanner.unsupported,
            blocks: scanner.blocks,
            loops: scanner.loops,
            diagnostics: scanner.diagnostics,
        },
    }
}

impl<'a, 'm> Scanner<'a, 'm> {
    fn step(&mut self, instruction: &Instr) {
        self.index += 1;
        let base = self.depth;
        match instruction.kind {
            super::opcodes::Kind::Block => {
                self.frames.push(Frame::Block);
                self.depth += 1;
                self.blocks += 1;
                self.emit(instruction, "block", base, format!("block {}", block_type_text(instruction)));
            }
            super::opcodes::Kind::Loop => {
                self.frames.push(Frame::Loop);
                self.depth += 1;
                self.loops += 1;
                self.emit(instruction, "loop", base, format!("loop {}", block_type_text(instruction)));
            }
            super::opcodes::Kind::If => {
                let condition = self.pop();
                self.frames.push(Frame::If);
                self.depth += 1;
                self.emit(instruction, "if", base, format!("if {condition}"));
            }
            super::opcodes::Kind::Else => {
                self.emit(instruction, "else", self.depth, "else".to_owned());
            }
            super::opcodes::Kind::End => {
                self.frames.pop();
                self.depth = self.depth.saturating_sub(1);
                // The closing of a frame is implied by the indentation, so no
                // row is emitted for `end`; the instruction is still counted.
                self.lowered += 1;
            }
            super::opcodes::Kind::Branch => self.branch(instruction, base),
            super::opcodes::Kind::Call => self.call(instruction, base),
            super::opcodes::Kind::CallIndirect => self.call_indirect(instruction, base),
            super::opcodes::Kind::LocalGet => {
                let slot = self.index_operand(instruction);
                let value = format!("local{slot}");
                self.stack.push(value.clone());
                self.emit(instruction, "value", base, value);
            }
            super::opcodes::Kind::LocalSet => {
                let slot = self.index_operand(instruction);
                let value = self.pop();
                self.emit(instruction, "store", base, format!("local{slot} = {value}"));
            }
            super::opcodes::Kind::LocalTee => {
                let slot = self.index_operand(instruction);
                let value = self.pop();
                self.stack.push(value.clone());
                self.emit(instruction, "store", base, format!("local{slot} = {value}"));
            }
            super::opcodes::Kind::GlobalGet => {
                let slot = self.index_operand(instruction);
                let value = format!("global{slot}");
                self.stack.push(value.clone());
                self.emit(instruction, "value", base, value);
            }
            super::opcodes::Kind::GlobalSet => {
                let slot = self.index_operand(instruction);
                let value = self.pop();
                self.emit(instruction, "store", base, format!("global{slot} = {value}"));
            }
            super::opcodes::Kind::Const => {
                let value = const_text(instruction);
                self.stack.push(value.clone());
                self.emit(instruction, "value", base, value);
            }
            super::opcodes::Kind::Load => {
                let address = self.pop();
                let value = format!("load[{address}]");
                self.stack.push(value.clone());
                self.emit(instruction, "value", base, value);
            }
            super::opcodes::Kind::Store => {
                let value = self.pop();
                let address = self.pop();
                self.emit(instruction, "store", base, format!("store[{address}] = {value}"));
            }
            super::opcodes::Kind::Drop => {
                let value = self.pop();
                self.emit(instruction, "drop", base, format!("drop {value}"));
            }
            super::opcodes::Kind::Select => {
                let picked = self.pop();
                let fallback = self.pop();
                let _condition = self.pop();
                let value = format!("select({fallback}, {picked})");
                self.stack.push(value.clone());
                self.emit(instruction, "value", base, value);
            }
            super::opcodes::Kind::RefNull => {
                self.stack.push("null".to_owned());
                self.emit(instruction, "value", base, "null".to_owned());
            }
            super::opcodes::Kind::RefIsNull => {
                let value = self.pop();
                let result = format!("is_null({value})");
                self.stack.push(result.clone());
                self.emit(instruction, "value", base, result);
            }
            super::opcodes::Kind::RefFunc => {
                let target = self.index_operand(instruction);
                let value = format!("func{target}");
                self.stack.push(value.clone());
                self.emit(instruction, "value", base, value);
            }
            super::opcodes::Kind::MemorySize | super::opcodes::Kind::MemoryGrow => {
                let text = if instruction.kind == super::opcodes::Kind::MemorySize {
                    "memory.size".to_owned()
                } else {
                    let amount = self.pop();
                    format!("memory.grow({amount})")
                };
                self.stack.push("memory".to_owned());
                self.emit(instruction, "value", base, text);
            }
            _ => self.generic(instruction, base),
        }
    }

    fn branch(&mut self, instruction: &Instr, base: usize) {
        match instruction.mnemonic {
            "return" => self.emit(instruction, "branch", base, "return".to_owned()),
            "br" => {
                let depth = self.label_operand(instruction);
                self.emit(instruction, "branch", base, format!("br {depth}"));
            }
            "br_if" => {
                let depth = self.label_operand(instruction);
                let condition = self.pop();
                self.emit(instruction, "branch", base, format!("br_if {depth} when {condition}"));
            }
            "br_table" => {
                let labels = label_list(instruction);
                let picked = self.pop();
                self.emit(instruction, "branch", base, format!("br_table {labels} on {picked}"));
            }
            "br_on_null" | "br_on_non_null" => {
                let depth = self.label_operand(instruction);
                let value = self.pop();
                self.emit(instruction, "branch", base, format!("{} {depth} on {value}", instruction.mnemonic));
            }
            other => self.emit(instruction, "branch", base, other.to_owned()),
        }
    }

    fn call(&mut self, instruction: &Instr, base: usize) {
        let target = self.index_operand(instruction);
        let name = self.call_name(target);
        let arguments = self.call_arguments(target);
        self.stack.push(format!("call {name}"));
        self.emit(instruction, "call", base, format!("call {name}({arguments})"));
    }

    fn call_indirect(&mut self, instruction: &Instr, base: usize) {
        let type_index = instruction.operands.first().map(Operand::text).unwrap_or_else(|| "?".to_owned());
        let table_index = instruction.operands.get(1).map(Operand::text).unwrap_or_else(|| "?".to_owned());
        let arguments = self.call_arguments_by_count(2);
        self.stack.push(format!("call_indirect {type_index}"));
        self.emit(
            instruction,
            "call",
            base,
            format!("call_indirect type{type_index} table{table_index}({arguments})"),
        );
    }

    fn generic(&mut self, instruction: &Instr, base: usize) {
        // Value-producing operations: pop the operands, push a readable
        // result, so a later consumer can still show what it received.
        let operands: Vec<String> = instruction.operands.iter().map(Operand::text).collect();
        let rendered = if operands.is_empty() {
            instruction.mnemonic.to_owned()
        } else {
            format!("{} {}", instruction.mnemonic, operands.join(", "))
        };
        for _ in 0..instruction.pops.min(4) {
            self.stack.pop();
        }
        if instruction.pushes > 0 {
            self.stack.push(rendered.clone());
        }
        self.emit(instruction, "op", base, rendered);
    }

    fn call_arguments(&self, target: u32) -> String {
        let count = self
            .module
            .signature_of_global(target)
            .map(|signature| signature.params.len())
            .unwrap_or(0);
        self.call_arguments_by_count(count)
    }

    fn call_arguments_by_count(&self, count: usize) -> String {
        let available = self.stack.len();
        let take = count.min(available.min(8));
        if take == 0 {
            return String::new();
        }
        let start = available - take;
        self.stack[start..]
            .iter()
            .map(|value| value.as_str())
            .collect::<Vec<&str>>()
            .join(", ")
    }

    fn index_operand(&self, instruction: &Instr) -> u32 {
        instruction
            .operands
            .first()
            .and_then(|operand| match operand {
                Operand::U32(value) => Some(*value),
                Operand::S32(value) if *value >= 0 => Some(*value as u32),
                _ => None,
            })
            .unwrap_or(u32::MAX)
    }

    fn label_operand(&self, instruction: &Instr) -> u32 {
        self.index_operand(instruction)
    }

    fn call_name(&self, target: u32) -> String {
        if let Some(name) = self.module.name_of_global(target) {
            return name.to_owned();
        }
        if self.module.is_import(target) {
            let import = &self.module.imports[target as usize];
            return format!("{}.{}", import.module, import.name);
        }
        format!("func{target}")
    }

    fn pop(&mut self) -> String {
        self.stack.pop().unwrap_or_else(|| "?".to_owned())
    }

    fn emit(&mut self, instruction: &Instr, kind: &'static str, depth: usize, text: String) {
        self.lowered += 1;
        self.rows.push(Row {
            index: self.index,
            offset: instruction.offset,
            kind,
            depth,
            text,
        });
    }
}

/// The resolved display name of a value type byte, for a block's result type.
fn block_type_text(instruction: &Instr) -> String {
    match instruction.operands.first() {
        Some(Operand::U32(0x40)) => String::new(),
        Some(Operand::U32(byte)) => {
            let name = module::value_type_name(*byte as u8);
            if name == "unknown" {
                String::new()
            } else {
                format!("-> {name}")
            }
        }
        Some(Operand::S32(index)) => format!("-> type{index}"),
        _ => String::new(),
    }
}

fn const_text(instruction: &Instr) -> String {
    match instruction.operands.first() {
        Some(operand) => operand.text(),
        None => "?".to_owned(),
    }
}

fn label_list(instruction: &Instr) -> String {
    let labels: Vec<String> = instruction
        .operands
        .iter()
        .filter_map(|operand| match operand {
            Operand::U32(value) => Some(value.to_string()),
            _ => None,
        })
        .collect();
    if labels.is_empty() {
        String::new()
    } else {
        labels.join(", ")
    }
}