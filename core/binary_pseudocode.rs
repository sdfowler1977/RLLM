//! Typed C pseudocode for a decoded function.
//! The output carries a function signature with typed parameters, typed
//! declarations and typed statements. Types come from the width and the
//! signedness of the decoded operands, never from a bare expression.
use super::{Json, Json::*, obj, s, Result};
use super::rea_owned::*;
use super::binary_decode::{self, Decoded, Flow, Instruction, Isa, Operand, OperandKind};

/// The C type used for a value of the given width and signedness.
pub fn type_name(width: u32, signed: bool) -> String {
    match (width, signed) {
        (1..=8, true) => "int8_t".to_string(),
        (1..=8, false) => "uint8_t".to_string(),
        (9..=16, true) => "int16_t".to_string(),
        (9..=16, false) => "uint16_t".to_string(),
        (17..=32, true) => "int32_t".to_string(),
        (17..=32, false) => "uint32_t".to_string(),
        (33..=64, true) => "int64_t".to_string(),
        (33..=64, false) => "uint64_t".to_string(),
        _ => "uint64_t".to_string(),
    }
}

/// The C type used for a pointer-sized value.
pub fn pointer_type(width: u32) -> String {
    match width {
        64 => "uint64_t".to_string(),
        _ => "uint32_t".to_string(),
    }
}

#[derive(Clone, Debug)]
struct Value {
    type_name: String,
    expr: String,
}

#[derive(Clone, Debug)]
struct Env {
    isa: Isa,
    values: Vec<(String, Value)>,
    declarations: Vec<String>,
    statements: Vec<String>,
    temporaries: usize,
    comparison: Option<String>,
    returned: Option<Value>,
}

impl Env {
    fn lookup(&self, key: &str) -> Option<&Value> {
        self.values.iter().find(|(name, _)| name == key).map(|(_, value)| value)
    }
    fn set(&mut self, key: &str, value: Value) {
        match self.values.iter_mut().find(|(name, _)| name == key) {
            Some(slot) => slot.1 = value,
            None => self.values.push((key.to_string(), value)),
        }
    }
    fn temporary(&mut self, type_name: &str, expression: &str) -> String {
        let name = format!("t{}", self.temporaries);
        self.temporaries += 1;
        self.declarations.push(format!("{type_name} {name} = {expression};"));
        name
    }
}

/// The register an operand names, in a canonical per-architecture form.
fn register_key(isa: Isa, text: &str) -> Option<String> {
    match isa {
        Isa::AArch64 => {
            if text == "sp" || text == "wsp" {
                return Some("sp".to_string());
            }
            if text == "xzr" || text == "wzr" {
                return Some("xzr".to_string());
            }
            let rest = text.strip_prefix('x').or_else(|| text.strip_prefix('w'))?;
            if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            Some(format!("x{rest}"))
        }
        Isa::RiscV32 | Isa::RiscV64 => {
            if text == "zero" {
                return Some("x0".to_string());
            }
            let rest = text.strip_prefix('x')?;
            if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            Some(format!("x{rest}"))
        }
        Isa::X86_64 | Isa::I386 => {
            const WIDE: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
            const NARROW: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
            const AXES: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
            const BYTES: [&str; 8] = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"];
            if let Some(index) = WIDE.iter().position(|name| *name == text) {
                return Some(WIDE[index].to_string());
            }
            if let Some(index) = NARROW.iter().position(|name| *name == text) {
                return Some(WIDE[index].to_string());
            }
            if let Some(index) = AXES.iter().position(|name| *name == text) {
                return Some(WIDE[index].to_string());
            }
            if let Some(index) = BYTES.iter().position(|name| *name == text) {
                return Some(WIDE[index].to_string());
            }
            None
        }
        Isa::Arm32 | Isa::Thumb => {
            if text == "sp" {
                return Some("r13".to_string());
            }
            if text == "lr" {
                return Some("r14".to_string());
            }
            if text == "pc" {
                return Some("r15".to_string());
            }
            let rest = text.strip_prefix('r')?;
            if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            Some(format!("r{rest}"))
        }
    }
}

/// The argument registers of the architecture, with the type of each.
fn argument_registers(isa: Isa) -> Vec<(String, u32)> {
    match isa {
        Isa::AArch64 => (0..8).map(|index| (format!("x{index}"), 64)).collect(),
        Isa::X86_64 => ["rdi", "rsi", "rdx", "rcx", "r8", "r9"].iter().map(|name| (name.to_string(), 64)).collect(),
        Isa::RiscV32 | Isa::RiscV64 => (10..18).map(|index| (format!("x{index}"), 64)).collect(),
        Isa::Arm32 | Isa::Thumb => (0..4).map(|index| (format!("r{index}"), 32)).collect(),
        Isa::I386 => Vec::new(),
    }
}

fn substitute_registers(text: &str, env: &Env) -> String {
    let mut out = String::new();
    let mut token = String::new();
    let mut flush = |token: &mut String, out: &mut String| {
        if token.is_empty() {
            return;
        }
        let replacement = match register_key(env.isa, token) {
            Some(key) => match env.lookup(&key) {
                Some(value) => value.expr.clone(),
                None => token.clone(),
            },
            None => token.clone(),
        };
        out.push_str(&replacement);
        token.clear();
    };
    for character in text.chars() {
        if character.is_alphanumeric() || character == '_' || character == '.' {
            token.push(character);
        } else {
            flush(&mut token, &mut out);
            out.push(character);
        }
    }
    flush(&mut token, &mut out);
    out
}

fn memory_address(operand: &Operand, env: &Env) -> String {
    let inner = match operand.text.split('[').nth(1) {
        Some(rest) => match rest.split(']').next() {
            Some(text) => text.to_string(),
            None => return operand.text.clone(),
        },
        None => return operand.text.clone(),
    };
    substitute_registers(&inner, env)
}

fn operand_expression(operand: &Operand, env: &Env) -> String {
    match operand.kind {
        OperandKind::Register => match register_key(env.isa, &operand.text) {
            Some(key) => match env.lookup(&key) {
                Some(value) => value.expr.clone(),
                None => operand.text.clone(),
            },
            None => operand.text.clone(),
        },
        OperandKind::Immediate => match operand.value {
            Some(value) => {
                if operand.signed && value < 0 {
                    format!("({value})")
                } else {
                    format!("{value}")
                }
            }
            None => operand.text.clone(),
        },
        OperandKind::Memory => memory_address(operand, env),
        OperandKind::Target | OperandKind::Label => operand.text.clone(),
    }
}

fn base_mnemonic(mnemonic: &str) -> &str {
    const CONDITIONS: [&str; 15] = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al"];
    for condition in CONDITIONS {
        if mnemonic.len() > condition.len() && mnemonic.ends_with(condition) {
            let stem = &mnemonic[..mnemonic.len() - condition.len()];
            if matches!(stem, "mov" | "add" | "sub" | "and" | "orr" | "or" | "eor" | "xor" | "cmp" | "cmn" | "tst" | "teq" | "mul" | "lsl" | "lsr" | "asr" | "ror" | "bic" | "mvn" | "ldr" | "str" | "ldrb" | "strb" | "ldrh" | "strh" | "b" | "bl" | "bx" | "blx" | "nop" | "push" | "pop") {
                return stem;
            }
        }
    }
    mnemonic
}

/// One typed function recovered from decoded instructions.
#[derive(Clone, Debug)]
pub struct TypedFunction {
    pub name: String,
    pub address: u64,
    pub return_type: String,
    pub parameters: Vec<(String, String)>,
    pub declarations: Vec<String>,
    pub statements: Vec<String>,
    pub instructions: usize,
    pub notes: Vec<String>,
}

impl TypedFunction {
    /// The C signature of the function.
    pub fn signature(&self) -> String {
        let parameters = self
            .parameters
            .iter()
            .map(|(name, type_name)| format!("{type_name} {name}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("{} {}({})", self.return_type, self.name, parameters)
    }
    /// The whole function rendered as C.
    pub fn text(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.signature());
        out.push_str(" {\n");
        for declaration in &self.declarations {
            out.push_str("  ");
            out.push_str(declaration);
            out.push('\n');
        }
        for statement in &self.statements {
            out.push_str("  ");
            out.push_str(statement);
            out.push('\n');
        }
        out.push_str("}\n");
        out
    }
}

fn label_for(address: u64) -> String {
    format!("L_{address:x}")
}

/// Builds typed C pseudocode from decoded instructions.
pub fn pseudocode(isa: Isa, decoded: &Decoded, name: &str, parameter_names: &[String], symbols: &dyn Fn(u64) -> Option<String>) -> TypedFunction {
    let mut env = Env { isa, values: Vec::new(), declarations: Vec::new(), statements: Vec::new(), temporaries: 0, comparison: None, returned: None };
    let mut parameters: Vec<(String, String)> = Vec::new();
    for (index, (register, width)) in argument_registers(isa).iter().enumerate() {
        let parameter_name = match parameter_names.get(index) {
            Some(given) => given.clone(),
            None => format!("arg{index}"),
        };
        let type_name = type_name(*width, false);
        parameters.push((parameter_name.clone(), type_name.clone()));
        env.set(register, Value { type_name, expr: parameter_name });
    }
    let mut notes: Vec<String> = Vec::new();
    if parameters.is_empty() {
        notes.push("no register arguments are defined for this architecture; stack arguments are not typed".to_string());
    }
    for instruction in &decoded.instructions {
        if instruction.flow == Flow::Data {
            continue;
        }
        emit(instruction, &mut env, symbols, &mut notes);
    }
    let return_type = match &env.returned {
        Some(value) => value.type_name.clone(),
        None => {
            notes.push("the return type is the default because no returned value was observed".to_string());
            "int64_t".to_string()
        }
    };
    TypedFunction {
        name: name.to_string(),
        address: decoded.base,
        return_type,
        parameters,
        declarations: env.declarations.clone(),
        statements: env.statements.clone(),
        instructions: decoded.instructions.len(),
        notes,
    }
}

fn emit(instruction: &Instruction, env: &mut Env, symbols: &dyn Fn(u64) -> Option<String>, notes: &mut Vec<String>) {
    let mnemonic = base_mnemonic(&instruction.mnemonic);
    let operands = &instruction.operands;
    let register = |index: usize| -> Option<&Operand> { operands.get(index) };
    match mnemonic {
        "nop" => {}
        "mov" | "movz" | "movw" | "movn" => {
            if let (Some(destination), Some(source)) = (register(0), register(1)) {
                let key = match register_key(env.isa, &destination.text) {
                    Some(key) => key,
                    None => return,
                };
                let expression = operand_expression(source, env);
                let type_name = type_name(destination.width, false);
                let name = env.temporary(&type_name, &expression);
                env.set(&key, Value { type_name, expr: name });
            }
        }
        "movk" | "movt" => {
            if let (Some(destination), Some(source)) = (register(0), register(1)) {
                let key = match register_key(env.isa, &destination.text) {
                    Some(key) => key,
                    None => return,
                };
                let previous = env.lookup(&key).map(|value| value.expr.clone()).unwrap_or_else(|| destination.text.clone());
                let expression = format!("({previous} & ~0xffff) | {}", operand_expression(source, env));
                let type_name = type_name(destination.width, false);
                let name = env.temporary(&type_name, &expression);
                env.set(&key, Value { type_name, expr: name });
            }
        }
        "add" | "sub" | "and" | "orr" | "or" | "eor" | "xor" | "adc" | "sbc" | "mul" | "lsl" | "lsr" | "asr" | "ror" | "bic" | "mvn" | "udiv" | "sdiv" => {
            if let Some(destination) = register(0) {
                let key = match register_key(env.isa, &destination.text) {
                    Some(key) => key,
                    None => return,
                };
                let operator = match mnemonic {
                    "add" | "adc" => "+",
                    "sub" | "sbc" => "-",
                    "and" | "bic" => "&",
                    "orr" | "or" => "|",
                    "eor" | "xor" => "^",
                    "mul" => "*",
                    "lsl" => "<<",
                    "lsr" | "ror" => ">>",
                    "asr" => ">>",
                    "udiv" | "sdiv" => "/",
                    _ => "|",
                };
                let mut parts: Vec<String> = Vec::new();
                for operand in operands.iter().skip(1) {
                    parts.push(operand_expression(operand, env));
                }
                let expression = if parts.is_empty() {
                    destination.text.clone()
                } else {
                    parts.join(&format!(" {operator} "))
                };
                let type_name = type_name(destination.width, false);
                let name = env.temporary(&type_name, &expression);
                env.set(&key, Value { type_name, expr: name });
            }
        }
        "cmp" | "cmn" | "tst" | "teq" => {
            if operands.len() >= 2 {
                let left = operand_expression(&operands[0], env);
                let right = operand_expression(&operands[1], env);
                let operator = match mnemonic {
                    "cmp" => "==",
                    "cmn" => "!=",
                    "tst" => "&",
                    _ => "^",
                };
                env.comparison = Some(format!("({left} {operator} {right})"));
            }
        }
        "ldr" | "ldur" | "ldr.w" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" | "ldur" => {
            if let (Some(destination), Some(source)) = (register(0), register(1)) {
                if source.kind == OperandKind::Memory {
                    let key = match register_key(env.isa, &destination.text) {
                        Some(key) => key,
                        None => return,
                    };
                    let element = type_name(source.width, false);
                    let address = memory_address(source, env);
                    let expression = format!("*({element} *)({address})");
                    let type_name = type_name(destination.width, false);
                    let name = env.temporary(&type_name, &expression);
                    env.set(&key, Value { type_name, expr: name });
                }
            }
        }
        "str" | "stur" | "str.w" | "strb" | "strh" => {
            if let (Some(source), Some(destination)) = (register(0), register(1)) {
                if destination.kind == OperandKind::Memory {
                    let element = type_name(destination.width, false);
                    let address = memory_address(destination, env);
                    let value = operand_expression(source, env);
                    env.statements.push(format!("*({element} *)({address}) = {value};"));
                }
            }
        }
        "ldp" | "stp" => {
            if operands.len() >= 3 {
                let first = operand_expression(&operands[0], env);
                let second = operand_expression(&operands[1], env);
                let address = memory_address(&operands[2], env);
                let element = type_name(operands[2].width, false);
                if mnemonic == "ldp" {
                    let left = env.temporary(&element, &format!("*({element} *)({address})"));
                    let right = env.temporary(&element, &format!("*({element} *)(({address}) + sizeof({element}))"));
                    if let Some(key) = register_key(env.isa, &operands[0].text) {
                        env.set(&key, Value { type_name: element.clone(), expr: left });
                    }
                    if let Some(key) = register_key(env.isa, &operands[1].text) {
                        env.set(&key, Value { type_name: element, expr: right });
                    }
                } else {
                    env.statements.push(format!("*({element} *)({address}) = {first};"));
                    env.statements.push(format!("*({element} *)(({address}) + sizeof({element})) = {second};"));
                }
            }
        }
        "bl" | "call" | "blx" => {
            let target = operands.iter().find_map(|operand| operand.value);
            let callee = match target {
                Some(address) => match symbols(address as u64) {
                    Some(name) => name,
                    None => format!("sub_{:x}", address as u64),
                },
                None => "indirect_target".to_string(),
            };
            let arguments: Vec<String> = operands
                .iter()
                .skip(1)
                .map(|operand| operand_expression(operand, env))
                .collect();
            let expression = format!("{callee}({})", arguments.join(", "));
            let name = env.temporary("int64_t", &expression);
            notes.push("the return type of a call is assumed to be int64_t".to_string());
            if let Some(key) = register_key(env.isa, &operands[0].text) {
                env.set(&key, Value { type_name: "int64_t".to_string(), expr: name });
            }
        }
        "ret" | "ret.w" => {
            let value = operands.first().map(|operand| operand_expression(operand, env));
            let expression = match value {
                Some(text) => text,
                None => match env.lookup("x0").or_else(|| env.lookup("rax")) {
                    Some(value) => value.expr.clone(),
                    None => "0".to_string(),
                },
            };
            let type_name = match env.lookup("x0").or_else(|| env.lookup("rax")) {
                Some(value) => value.type_name.clone(),
                None => "int64_t".to_string(),
            };
            env.returned = Some(Value { type_name, expr: expression.clone() });
            env.statements.push(format!("return {expression};"));
        }
        "b" | "b.w" | "bx" => {
            let target = operands.iter().find_map(|operand| operand.value);
            let label = match target {
                Some(address) => label_for(address as u64),
                None => "L_indirect".to_string(),
            };
            env.statements.push(format!("goto {label};"));
        }
        "cbz" | "cbnz" | "tbz" | "tbnz" => {
            let target = operands.iter().find_map(|operand| operand.value);
            let label = match target {
                Some(address) => label_for(address as u64),
                None => "L_indirect".to_string(),
            };
            let condition = if mnemonic.starts_with('c') {
                let value = operand_expression(&operands[0], env);
                if mnemonic == "cbz" { format!("{value} == 0") } else { format!("{value} != 0") }
            } else {
                let value = operand_expression(&operands[0], env);
                let bit = operands.get(1).and_then(|operand| operand.value).unwrap_or(0);
                if mnemonic == "tbz" { format!("(({value} >> {bit}) & 1) == 0") } else { format!("(({value} >> {bit}) & 1) != 0") }
            };
            env.statements.push(format!("if ({condition}) goto {label};"));
        }
        _ => {
            if instruction.flow == Flow::ConditionalBranch {
                let target = operands.iter().find_map(|operand| operand.value);
                let label = match target {
                    Some(address) => label_for(address as u64),
                    None => "L_indirect".to_string(),
                };
                let condition = env.comparison.clone().unwrap_or_else(|| "1".to_string());
                env.statements.push(format!("if ({condition}) goto {label};"));
            }
        }
    }
}

fn parameter_names(a: &Json) -> Vec<String> {
    match get(a, "params") {
        Json::Arr(items) => items.iter().map(|item| item.text().unwrap_or("").to_string()).collect(),
        Json::Str(text) => text.split(',').map(|part| part.trim().to_string()).filter(|part| !part.is_empty()).collect(),
        _ => Vec::new(),
    }
}

/// The pseudocode operation exposed as a tool.
pub fn pseudocode_operation(a: &Json) -> Result<Json> {
    let isa = binary_decode::isa_from_argument(a)?;
    let bytes = binary_decode::input_bytes(a)?;
    let address = binary_decode::field_number(a, "address");
    let requested = binary_decode::field_number(a, "limit");
    let limit = if requested == 0 { binary_decode::DECODE_LIMIT } else { requested as usize };
    let decoded = binary_decode::decode(isa, &bytes, address, limit);
    let name = {
        let given = binary_decode::field_text(a, "name");
        if given.is_empty() {
            format!("sub_{address:x}")
        } else {
            given
        }
    };
    let parameters = parameter_names(a);
    let symbols = |_address: u64| -> Option<String> { None };
    let function = pseudocode(isa, &decoded, &name, &parameters, &symbols);
    Ok(obj(vec![
        ("name", s(&function.name)),
        ("address", n(function.address)),
        ("isa", s(isa.name())),
        ("signature", s(&function.signature())),
        ("return_type", s(&function.return_type)),
        ("parameters", Arr(function.parameters.iter().map(|(name, type_name)| obj(vec![("name", s(name)), ("type", s(type_name))])).collect())),
        ("declarations", Arr(function.declarations.iter().map(|line| s(line)).collect())),
        ("statements", Arr(function.statements.iter().map(|line| s(line)).collect())),
        ("notes", Arr(function.notes.iter().map(|line| s(line)).collect())),
        ("instructions", n(function.instructions as u64)),
        ("text", s(&function.text())),
    ]))
}

pub fn run(name: &str, a: &Json) -> Result<Json> {
    match name {
        "binary_pseudocode" => pseudocode_operation(a),
        _ => Err("Unknown binary analysis operation".into()),
    }
}
