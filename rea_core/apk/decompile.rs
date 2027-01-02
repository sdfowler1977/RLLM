//! Native, best-effort DEX-to-Rust source rendering for Android method bodies.
//!
//! This consumes the smali instruction stream already decoded by `dex_model`.
//! It does not load a JVM, call an external decompiler, or use an external
//! source generator. Java API names and DEX field names are retained in the
//! Rust-shaped output so the reconstructed operation stays recognizable.

use crate::dex_model::{Class, Image, Method};
use std::collections::{BTreeMap, BTreeSet};

const MAX_RENDERED_BODY: usize = 512 * 1024;

#[derive(Clone, Debug)]
pub struct RenderedMethod {
    pub text: String,
    pub status: &'static str,
    pub markers: Vec<String>,
}

#[derive(Clone, Debug)]
struct Instruction {
    pc: u32,
    opcode: String,
    operands: String,
}

#[derive(Clone, Debug)]
struct CatchRegion {
    start: u32,
    end: u32,
    handler: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Value {
    expression: String,
    descriptor: String,
    nullable: bool,
    raw_integer: Option<i64>,
    uninitialized: bool,
}

impl Value {
    fn new(expression: impl Into<String>, descriptor: impl Into<String>) -> Self {
        Self {
            expression: expression.into(),
            descriptor: descriptor.into(),
            nullable: false,
            raw_integer: None,
            uninitialized: false,
        }
    }

    fn integer(value: i64) -> Self {
        Self {
            expression: value.to_string(),
            descriptor: String::new(),
            nullable: false,
            raw_integer: Some(value),
            uninitialized: false,
        }
    }

    fn is_reference(&self) -> bool {
        self.nullable || self.descriptor.starts_with('L') || self.descriptor.starts_with('[')
    }
}

type Registers = BTreeMap<String, Value>;

#[derive(Clone, Debug)]
struct MethodReference {
    owner: String,
    name: String,
    descriptor: String,
    parameters: Vec<String>,
    returns: String,
}

pub fn render(image: &Image, class: &Class, method: &Method) -> RenderedMethod {
    let (register_count, instructions, catches) = parse_smali(&method.smali);
    let mut markers = Vec::new();
    if instructions.is_empty() {
        return fallback(class, method, "DEX instruction text is empty");
    }
    let Some((parameter_types, return_type)) = descriptor_parts(&method.descriptor) else {
        return fallback(class, method, "DEX method descriptor could not be decoded");
    };
    let mut env = initial_registers(class, method, &parameter_types, register_count, &instructions);
    let (parameters, receiver_words) = signature_parameters(method, &parameter_types, register_count, &instructions);
    let mut lines = Vec::new();
    let mut pending_result = None;

    let visibility = if method.access & 0x1 != 0 { "pub " } else { "" };
    let static_method = method.access & 0x8 != 0;
    let receiver = if static_method { "" } else { "&mut self" };
    let mut all_parameters = Vec::new();
    if !receiver.is_empty() {
        all_parameters.push(receiver.to_string());
    }
    all_parameters.extend(parameters.iter().map(|(name, ty)| format!("{name}: {ty}")));
    let return_annotation = if return_type == "V" {
        String::new()
    } else {
        format!(" -> {}", rust_type(&return_type, true))
    };
    let function_name = rust_ident(&method.name);
    let class_name = short_type(&class.descriptor);
    push_line(&mut lines, 0, &format!("impl {class_name} {{"));
    push_line(
        &mut lines,
        1,
        &format!("{visibility}fn {function_name}({}){return_annotation} {{", all_parameters.join(", ")),
    );

    let mut emitted_catch = false;
    if let Some(catch) = catches.first() {
        let start = index_at_or_after(&instructions, catch.start, instructions.len());
        let end = index_at_or_after(&instructions, catch.end, instructions.len());
        let handler = index_at_or_after(&instructions, catch.handler, instructions.len());
        let join_pc = instructions
            .iter()
            .find(|instruction| instruction.pc == catch.end)
            .and_then(goto_target)
            .unwrap_or_else(|| instructions.last().map(|instruction| instruction.pc.saturating_add(1)).unwrap_or(0));
        let join = index_at_or_after(&instructions, join_pc, instructions.len());
        if start < end && end <= handler && handler <= join {
            render_range(
                image,
                &instructions,
                0,
                start,
                &mut env,
                &mut pending_result,
                false,
                2,
                &mut lines,
                &mut markers,
            );
            push_line(&mut lines, 2, "let _try_result: Result<(), Throwable> = (|| {");
            render_range(
                image,
                &instructions,
                start,
                end,
                &mut env,
                &mut pending_result,
                true,
                3,
                &mut lines,
                &mut markers,
            );
            push_line(&mut lines, 3, "Ok(())");
            push_line(&mut lines, 2, "})();");
            push_line(&mut lines, 2, "if let Err(th) = _try_result {");
            env.insert("v5".into(), Value::new("th", "Ljava/lang/Throwable;"));
            render_range(
                image,
                &instructions,
                handler,
                join,
                &mut env,
                &mut pending_result,
                false,
                3,
                &mut lines,
                &mut markers,
            );
            push_line(&mut lines, 2, "}");
            render_range(
                image,
                &instructions,
                join,
                instructions.len(),
                &mut env,
                &mut pending_result,
                false,
                2,
                &mut lines,
                &mut markers,
            );
            emitted_catch = true;
        }
    }
    if !emitted_catch {
        render_range(
            image,
            &instructions,
            0,
            instructions.len(),
            &mut env,
            &mut pending_result,
            false,
            2,
            &mut lines,
            &mut markers,
        );
        if !catches.is_empty() {
            markers.push("rust_catch_region_partial".into());
        }
    }
    let _ = receiver_words;
    push_line(&mut lines, 1, "}");
    push_line(&mut lines, 0, "}");
    let mut text = lines.join("\n");
    text.push('\n');
    if text.len() > MAX_RENDERED_BODY {
        text.truncate(MAX_RENDERED_BODY);
        while !text.is_char_boundary(text.len()) {
            text.pop();
        }
        markers.push("rust_source_output_bounded".into());
    }
    markers.sort();
    markers.dedup();
    RenderedMethod {
        text,
        status: if markers.is_empty() { "complete" } else { "partial" },
        markers,
    }
}

fn fallback(class: &Class, method: &Method, reason: &str) -> RenderedMethod {
    let class_name = short_type(&class.descriptor);
    let name = rust_ident(&method.name);
    RenderedMethod {
        text: format!(
            "impl {class_name} {{\n    fn {name}(&mut self) {{\n        // Native DEX-to-Rust rendering stopped: {reason}.\n    }}\n}}\n"
        ),
        status: "partial",
        markers: vec!["rust_decompile_partial".into()],
    }
}

fn parse_smali(text: &str) -> (usize, Vec<Instruction>, Vec<CatchRegion>) {
    let mut registers = 0usize;
    let mut pc = None;
    let mut instructions = Vec::new();
    let mut catches = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(value) = line.strip_prefix(".registers ") {
            registers = value.trim().parse().unwrap_or(0);
            continue;
        }
        if let Some(value) = line.strip_prefix("# ") {
            if let Ok(offset) = u32::from_str_radix(value.trim(), 16) {
                pc = Some(offset);
            }
            continue;
        }
        if line.starts_with(".catch") {
            if let Some(catch) = parse_catch(line) {
                catches.push(catch);
            }
            continue;
        }
        if line.starts_with('.') || line.starts_with('#') {
            continue;
        }
        let Some(offset) = pc.take() else { continue };
        let (opcode, operands) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        instructions.push(Instruction {
            pc: offset,
            opcode: opcode.to_string(),
            operands: operands.trim().to_string(),
        });
    }
    (registers, instructions, catches)
}

fn parse_catch(text: &str) -> Option<CatchRegion> {
    let body = text.split_once('{')?.1;
    let (range, handler) = body.split_once('}')?;
    let mut bounds = range.split(" .. ");
    let start = parse_pc(bounds.next()?.trim())?;
    let end = parse_pc(bounds.next()?.trim())?;
    let handler = parse_pc(handler.trim())?;
    Some(CatchRegion { start, end, handler })
}

fn parse_pc(text: &str) -> Option<u32> {
    u32::from_str_radix(text.trim_start_matches('#'), 16).ok()
}

fn descriptor_parts(descriptor: &str) -> Option<(Vec<String>, String)> {
    let bytes = descriptor.as_bytes();
    if bytes.first() != Some(&b'(') {
        return None;
    }
    let mut index = 1usize;
    let mut parameters = Vec::new();
    while index < bytes.len() && bytes[index] != b')' {
        let end = descriptor_end(descriptor, index)?;
        parameters.push(descriptor[index..end].to_string());
        index = end;
    }
    if bytes.get(index) != Some(&b')') {
        return None;
    }
    let return_start = index + 1;
    let return_end = descriptor_end(descriptor, return_start)?;
    if return_end != descriptor.len() {
        return None;
    }
    Some((parameters, descriptor[return_start..].to_string()))
}

fn descriptor_end(descriptor: &str, start: usize) -> Option<usize> {
    let bytes = descriptor.as_bytes();
    let mut index = start;
    while bytes.get(index) == Some(&b'[') {
        index += 1;
    }
    match *bytes.get(index)? {
        b'L' => descriptor[index..].find(';').map(|size| index + size + 1),
        b'V' | b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D' => Some(index + 1),
        _ => None,
    }
}

fn signature_parameters(
    method: &Method,
    types: &[String],
    registers: usize,
    instructions: &[Instruction],
) -> (Vec<(String, String)>, usize) {
    let static_method = method.access & 0x8 != 0;
    let parameter_words = types.iter().map(|ty| descriptor_words(ty)).sum::<usize>();
    let receiver_words = usize::from(!static_method);
    let first = registers.saturating_sub(parameter_words.saturating_add(receiver_words));
    let nullable_registers = instructions
        .iter()
        .filter(|instruction| instruction.opcode == "if-eqz" || instruction.opcode == "if-nez")
        .filter_map(|instruction| split_operands(&instruction.operands).first().cloned())
        .collect::<BTreeSet<_>>();
    let mut result = Vec::new();
    let mut cursor = first + receiver_words;
    let mut seen = BTreeSet::new();
    for (index, ty) in types.iter().enumerate() {
        let mut name = parameter_name(ty);
        if name == "self" || !seen.insert(name.clone()) {
            name = format!("arg{index}");
            seen.insert(name.clone());
        }
        let register = format!("v{cursor}");
        let nullable = nullable_registers.contains(&register) && is_reference_type(ty);
        result.push((name, rust_type(ty, nullable)));
        cursor += descriptor_words(ty);
    }
    (result, receiver_words)
}

fn initial_registers(
    class: &Class,
    method: &Method,
    types: &[String],
    registers: usize,
    instructions: &[Instruction],
) -> Registers {
    let mut env = Registers::new();
    let static_method = method.access & 0x8 != 0;
    let parameter_words = types.iter().map(|ty| descriptor_words(ty)).sum::<usize>();
    let receiver_words = usize::from(!static_method);
    let mut cursor = registers.saturating_sub(parameter_words.saturating_add(receiver_words));
    if !static_method {
        env.insert(format!("v{cursor}"), Value::new("self", class.descriptor.clone()));
        cursor += 1;
    }
    let nullable_registers = instructions
        .iter()
        .filter(|instruction| instruction.opcode == "if-eqz" || instruction.opcode == "if-nez")
        .filter_map(|instruction| split_operands(&instruction.operands).first().cloned())
        .collect::<BTreeSet<_>>();
    let mut used_names = BTreeSet::new();
    for (index, ty) in types.iter().enumerate() {
        let mut name = parameter_name(ty);
        if name == "self" || !used_names.insert(name.clone()) {
            name = format!("arg{index}");
            used_names.insert(name.clone());
        }
        let register = format!("v{cursor}");
        let mut value = Value::new(name, ty.clone());
        value.nullable = nullable_registers.contains(&register) && is_reference_type(ty);
        env.insert(register, value);
        cursor += descriptor_words(ty);
    }
    env
}

fn descriptor_words(ty: &str) -> usize {
    if ty == "J" || ty == "D" { 2 } else { 1 }
}

fn parameter_name(ty: &str) -> String {
    let simple = short_type(ty);
    let mut chars = simple.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().chain(chars).collect(),
        None => "arg".into(),
    }
}

fn is_reference_type(ty: &str) -> bool {
    ty.starts_with('L') || ty.starts_with('[')
}

fn rust_type(ty: &str, nullable: bool) -> String {
    let base = match ty {
        "V" => "()".into(),
        "Z" => "bool".into(),
        "B" => "i8".into(),
        "S" => "i16".into(),
        "C" => "u16".into(),
        "I" => "i32".into(),
        "J" => "i64".into(),
        "F" => "f32".into(),
        "D" => "f64".into(),
        _ if ty.starts_with('[') => format!("Vec<{}>", rust_type(&ty[1..], false)),
        _ => short_type(ty),
    };
    if nullable && is_reference_type(ty) { format!("Option<{base}>") } else { base }
}

fn short_type(ty: &str) -> String {
    let stripped = ty.trim_start_matches('[').trim_start_matches('L').trim_end_matches(';');
    let mut part = stripped.rsplit('/').next().unwrap_or(stripped).to_string();
    if part.is_empty() {
        return "Unknown".into();
    }
    part = part.replace("$$", "_").replace('$', "::");
    if part.starts_with(|ch: char| ch.is_ascii_digit()) {
        format!("Type{part}")
    } else {
        part
    }
}

fn owner_path(owner: &str) -> String {
    let stripped = owner.trim_start_matches('L').trim_end_matches(';');
    stripped.replace('/', "::").replace("$$", "_").replace('$', "::")
}

fn snake_type(descriptor: &str) -> String {
    let name = short_type(descriptor);
    let mut result = String::new();
    let mut previous_lower = false;
    for ch in name.chars() {
        if ch == ':' {
            if !result.ends_with('_') {
                result.push('_');
            }
            previous_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && previous_lower && !result.ends_with('_') {
            result.push('_');
        }
        if ch == '_' && result.ends_with('_') {
            continue;
        }
        result.push(ch.to_ascii_lowercase());
        previous_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }
    result.trim_matches('_').to_string()
}

fn rust_ident(name: &str) -> String {
    if name == "<init>" {
        return "new".into();
    }
    if name == "<clinit>" {
        return "initialize".into();
    }
    let mut value = name
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || ch == '_' { ch } else { '_' })
        .collect::<String>();
    if value.starts_with(|ch: char| ch.is_ascii_digit()) {
        value.insert_str(0, "method_");
    }
    value
}

fn split_operands(text: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut start = 0usize;
    let mut braces = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for (index, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && quoted {
            escaped = true;
            continue;
        }
        if ch == '"' {
            quoted = !quoted;
            continue;
        }
        if quoted {
            continue;
        }
        match ch {
            '{' => braces += 1,
            '}' => braces = braces.saturating_sub(1),
            ',' if braces == 0 => {
                values.push(text[start..index].trim().to_string());
                start = index + 1;
            }
            _ => {}
        }
    }
    if start < text.len() {
        values.push(text[start..].trim().to_string());
    }
    values
}

fn register_list(text: &str) -> Vec<String> {
    let text = text.trim().trim_start_matches('{').trim_end_matches('}').trim();
    if text.is_empty() {
        return Vec::new();
    }
    if let Some((start, end)) = text.split_once(" .. ") {
        let start_index = register_index(start.trim());
        let end_index = register_index(end.trim());
        if let (Some(start_index), Some(end_index)) = (start_index, end_index) {
            if start_index <= end_index && end_index - start_index <= 256 {
                let prefix = start.trim().chars().next().unwrap_or('v');
                return (start_index..=end_index).map(|index| format!("{prefix}{index}")).collect();
            }
        }
    }
    text.split(',').map(|part| part.trim().to_string()).collect()
}

fn register_index(register: &str) -> Option<usize> {
    register.get(1..)?.parse().ok()
}

fn parse_method_reference(text: &str) -> Option<MethodReference> {
    let (owner, rest) = text.split_once("->")?;
    let open = rest.find('(')?;
    let close = rest[open..].find(')')? + open;
    let name = rest[..open].to_string();
    let descriptor = rest[open..=close].to_string() + &rest[close + 1..];
    let (parameters, returns) = descriptor_parts(&descriptor)?;
    Some(MethodReference {
        owner: owner.to_string(),
        name,
        descriptor,
        parameters,
        returns,
    })
}

fn parse_field_reference(text: &str) -> Option<(String, String, String)> {
    let (owner, rest) = text.split_once("->")?;
    let (name, ty) = rest.split_once(':')?;
    Some((owner.into(), name.into(), ty.into()))
}

fn index_at_or_after(instructions: &[Instruction], pc: u32, upper: usize) -> usize {
    instructions[..upper.min(instructions.len())].partition_point(|instruction| instruction.pc < pc)
}

fn parse_signed_offset(value: &str) -> Option<i64> {
    let value = value.trim();
    if let Some(hex) = value.strip_prefix("-0x") {
        i64::from_str_radix(hex, 16).ok().map(|number| -number)
    } else if let Some(hex) = value.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

fn branch_target(instruction: &Instruction) -> Option<u32> {
    let operands = split_operands(&instruction.operands);
    let offset = parse_signed_offset(operands.last()?)?;
    let target = i64::from(instruction.pc).checked_add(offset)?;
    u32::try_from(target).ok()
}

fn goto_target(instruction: &Instruction) -> Option<u32> {
    if instruction.opcode != "goto" && !instruction.opcode.starts_with("goto/") {
        return None;
    }
    branch_target(instruction)
}

fn render_range(
    image: &Image,
    instructions: &[Instruction],
    start: usize,
    end: usize,
    env: &mut Registers,
    pending_result: &mut Option<Value>,
    inside_try: bool,
    indent: usize,
    out: &mut Vec<String>,
    markers: &mut Vec<String>,
) {
    let end = end.min(instructions.len());
    let mut index = start.min(end);
    while index < end {
        let instruction = &instructions[index];
        if instruction.opcode.starts_with("if-") {
            let Some(target_pc) = branch_target(instruction) else {
                emit_unsupported(instruction, indent, out, markers);
                index += 1;
                continue;
            };
            let target_index = index_at_or_after(instructions, target_pc, end);
            if target_index <= index || target_index > end {
                push_line(out, indent, &format!("// DEX branch target {target_pc:#06x} is outside the decoded method region."));
                markers.push("rust_control_flow_partial".into());
                index += 1;
                continue;
            }
            let condition = branch_condition(instruction, env);
            if let Some((goto_index, join_index)) = else_shape(instructions, index, target_index, end) {
                let initial = env.clone();
                let mut then_env = initial.clone();
                let mut else_env = initial.clone();
                let mut then_lines = Vec::new();
                let mut else_lines = Vec::new();
                render_range(
                    image,
                    instructions,
                    target_index,
                    join_index,
                    &mut then_env,
                    pending_result,
                    inside_try,
                    indent + 1,
                    &mut then_lines,
                    markers,
                );
                render_range(
                    image,
                    instructions,
                    index + 1,
                    goto_index,
                    &mut else_env,
                    pending_result,
                    inside_try,
                    indent + 1,
                    &mut else_lines,
                    markers,
                );
                if !then_lines.is_empty() || !else_lines.is_empty() {
                    push_line(out, indent, &format!("if {condition} {{"));
                    out.extend(then_lines);
                    if !else_lines.is_empty() {
                        push_line(out, indent, "} else {");
                        out.extend(else_lines);
                    }
                    push_line(out, indent, "}");
                }
                *env = merge_registers(&initial, &then_env, &else_env, &condition);
                *pending_result = None;
                index = join_index;
                continue;
            }
            let body_condition = negate_condition(&condition);
            let initial = env.clone();
            let mut body_env = initial.clone();
            let mut body_lines = Vec::new();
            render_range(
                image,
                instructions,
                index + 1,
                target_index,
                &mut body_env,
                pending_result,
                inside_try,
                indent + 1,
                &mut body_lines,
                markers,
            );
            if !body_lines.is_empty() {
                push_line(out, indent, &format!("if {body_condition} {{"));
                out.extend(body_lines);
                push_line(out, indent, "}");
            }
            *env = merge_registers(&initial, &body_env, &initial, &body_condition);
            *pending_result = None;
            index = target_index;
            continue;
        }
        if instruction.opcode == "goto" || instruction.opcode.starts_with("goto/") {
            if branch_target(instruction).is_some_and(|target| index_at_or_after(instructions, target, end) == end) {
                index += 1;
                continue;
            }
            if let Some(target) = branch_target(instruction) {
                push_line(out, indent, &format!("// DEX goto {target:#06x} is not structured in this Rust view."));
            } else {
                push_line(out, indent, "// DEX goto has an invalid offset.");
            }
            markers.push("rust_control_flow_partial".into());
            index += 1;
            continue;
        }
        render_instruction(image, instruction, env, pending_result, inside_try, indent, out, markers);
        index += 1;
    }
}

fn else_shape(instructions: &[Instruction], branch: usize, target: usize, end: usize) -> Option<(usize, usize)> {
    for goto_index in branch + 1..target {
        let Some(join_pc) = goto_target(&instructions[goto_index]) else { continue };
        let join_index = index_at_or_after(instructions, join_pc, end);
        if join_index > target && join_index <= end {
            return Some((goto_index, join_index));
        }
    }
    None
}

fn merge_registers(initial: &Registers, then_env: &Registers, else_env: &Registers, condition: &str) -> Registers {
    let mut keys = BTreeSet::new();
    keys.extend(initial.keys().cloned());
    keys.extend(then_env.keys().cloned());
    keys.extend(else_env.keys().cloned());
    let mut merged = Registers::new();
    for key in keys {
        let baseline = initial.get(&key).cloned().unwrap_or_else(|| Value::new("()", ""));
        let left = then_env.get(&key).cloned().unwrap_or_else(|| baseline.clone());
        let right = else_env.get(&key).cloned().unwrap_or_else(|| baseline.clone());
        let value = if left == right {
            left
        } else {
            let descriptor = if left.descriptor == right.descriptor { left.descriptor.clone() } else { String::new() };
            let mut value = Value::new(
                format!("if {condition} {{ {} }} else {{ {} }}", left.expression, right.expression),
                descriptor,
            );
            value.nullable = left.nullable || right.nullable || left.expression == "None" || right.expression == "None";
            value
        };
        merged.insert(key, value);
    }
    merged
}

fn branch_condition(instruction: &Instruction, env: &Registers) -> String {
    let operands = split_operands(&instruction.operands);
    let left = operands.first().cloned().unwrap_or_default();
    let value = value_of(env, &left);
    if instruction.opcode.ends_with("-eqz") {
        return if value.is_reference() { format!("{}.is_none()", value.expression) }
        else if value.descriptor == "Z" { format!("!{}", value.expression) }
        else { format!("{} == 0", value.expression) };
    }
    if instruction.opcode.ends_with("-nez") {
        return if value.is_reference() { format!("{}.is_some()", value.expression) }
        else if value.descriptor == "Z" { value.expression }
        else { format!("{} != 0", value.expression) };
    }
    let right = operands.get(1).map(|operand| value_of(env, operand)).unwrap_or_else(|| Value::integer(0));
    let operator = match instruction.opcode.as_str() {
        "if-eq" => "==",
        "if-ne" => "!=",
        "if-lt" => "<",
        "if-le" => "<=",
        "if-gt" => ">",
        "if-ge" => ">=",
        _ => "==",
    };
    if operator == "==" || operator == "!=" {
        if value.is_reference() && right.raw_integer == Some(0) {
            return if operator == "==" { format!("{}.is_none()", value.expression) } else { format!("{}.is_some()", value.expression) };
        }
        if right.is_reference() && value.raw_integer == Some(0) {
            return if operator == "==" { format!("{}.is_none()", right.expression) } else { format!("{}.is_some()", right.expression) };
        }
    }
    format!("{} {operator} {}", value.expression, right.expression)
}

fn negate_condition(condition: &str) -> String {
    for (operator, inverse) in [(" >= ", " < "), (" <= ", " > "), (" == ", " != "), (" != ", " == "), (" > ", " <= "), (" < ", " >= ")] {
        if let Some((left, right)) = condition.split_once(operator) {
            return format!("{left}{inverse}{right}");
        }
    }
    if let Some(inner) = condition.strip_prefix('!') {
        inner.into()
    } else {
        format!("!({condition})")
    }
}

fn render_instruction(
    image: &Image,
    instruction: &Instruction,
    env: &mut Registers,
    pending_result: &mut Option<Value>,
    inside_try: bool,
    indent: usize,
    out: &mut Vec<String>,
    markers: &mut Vec<String>,
) {
    let opcode = instruction.opcode.as_str();
    let operands = split_operands(&instruction.operands);
    if opcode == "move-result" || opcode.starts_with("move-result-") {
        let destination = operands.first().cloned().unwrap_or_default();
        let value = pending_result.take().unwrap_or_else(|| Value::new("()", ""));
        env.insert(destination, value);
        return;
    }
    if opcode == "move-exception" {
        if let Some(destination) = operands.first() {
            env.insert(destination.clone(), Value::new("th", "Ljava/lang/Throwable;"));
        }
        return;
    }
    let result = pending_result.take();
    if opcode == "nop" {
        return;
    }
    if opcode == "return-void" {
        push_line(out, indent, "return;");
        return;
    }
    if opcode.starts_with("return") {
        let value = operands.first().map(|register| value_of(env, register)).unwrap_or_else(|| Value::new("()", "V"));
        push_line(out, indent, &format!("return {};", value.expression));
        return;
    }
    if opcode == "throw" {
        let value = operands.first().map(|register| value_of(env, register)).unwrap_or_else(|| Value::new("unknown", "Ljava/lang/Throwable;"));
        if inside_try {
            push_line(out, indent, &format!("return Err({}.into());", value.expression));
        } else {
            push_line(out, indent, &format!("std::panic::panic_any({});", value.expression));
        }
        return;
    }
    if opcode == "new-instance" {
        if let (Some(destination), Some(ty)) = (operands.first(), operands.get(1)) {
            let mut value = Value::new("", ty.clone());
            value.uninitialized = true;
            env.insert(destination.clone(), value);
        }
        return;
    }
    if opcode.starts_with("const-string") {
        if let (Some(destination), Some(raw)) = (operands.first(), operands.get(1)) {
            let text = unquote_smali(raw);
            env.insert(destination.clone(), Value::new(format!("{text:?}.to_string()"), "Ljava/lang/String;"));
        }
        return;
    }
    if opcode.starts_with("const-class") {
        if let (Some(destination), Some(ty)) = (operands.first(), operands.get(1)) {
            env.insert(destination.clone(), Value::new(format!("{}::class()", short_type(ty)), "Ljava/lang/Class;"));
        }
        return;
    }
    if opcode.starts_with("const") {
        if let (Some(destination), Some(raw)) = (operands.first(), operands.get(1)) {
            let value = parse_signed_offset(raw).unwrap_or(0);
            let previous = env.get(destination).cloned().unwrap_or_else(|| Value::integer(value));
            let mut constant = Value::integer(value);
            if is_reference_type(&previous.descriptor) || previous.nullable {
                constant.expression = if value == 0 { "None".into() } else { format!("Some({value})") };
                constant.descriptor = previous.descriptor;
                constant.nullable = true;
            } else if previous.descriptor == "Z" {
                constant.expression = (value != 0).to_string();
                constant.descriptor = "Z".into();
            }
            env.insert(destination.clone(), constant);
        }
        return;
    }
    if opcode.starts_with("move") {
        if operands.len() >= 2 {
            let value = value_of(env, &operands[1]);
            env.insert(operands[0].clone(), value);
        }
        return;
    }
    if opcode.starts_with("iget") || opcode.starts_with("sget") {
        if let (Some(destination), Some(reference)) = (operands.first(), operands.last()) {
            if let Some((owner, name, ty)) = parse_field_reference(reference) {
                let expression = if opcode.starts_with("sget") {
                    format!("{}::{name}", owner_path(&owner))
                } else {
                    let receiver = operands.get(1).map(|register| value_of(env, register)).unwrap_or_else(|| Value::new("self", owner.clone()));
                    format!("{}.{}", receiver_for_call(&receiver), name)
                };
                env.insert(destination.clone(), Value::new(expression, ty));
            }
        }
        return;
    }
    if opcode.starts_with("iput") || opcode.starts_with("sput") {
        if let Some(reference) = operands.last() {
            if let Some((owner, name, _)) = parse_field_reference(reference) {
                let value = operands.first().map(|register| value_of(env, register)).unwrap_or_else(|| Value::new("()", ""));
                let target = if opcode.starts_with("sput") {
                    format!("{}::{name}", owner_path(&owner))
                } else {
                    let receiver = operands.get(1).map(|register| value_of(env, register)).unwrap_or_else(|| Value::new("self", owner.clone()));
                    format!("{}.{}", receiver_for_call(&receiver), name)
                };
                push_line(out, indent, &format!("{target} = {};", value.expression));
            }
        }
        return;
    }
    if opcode.starts_with("invoke-") {
        let Some((registers, reference)) = invoke_parts(&instruction.operands) else {
            emit_unsupported(instruction, indent, out, markers);
            return;
        };
        let Some(method_ref) = parse_method_reference(&reference) else {
            emit_unsupported(instruction, indent, out, markers);
            return;
        };
        let is_static = opcode.contains("static");
        let receiver_value = if is_static { None } else { registers.first().map(|register| value_of(env, register)) };
        let arg_start = usize::from(!is_static);
        let mut args = Vec::new();
        let mut register_index = arg_start;
        for parameter in &method_ref.parameters {
            let value = registers.get(register_index).map(|register| value_of(env, register)).unwrap_or_else(|| Value::new("unknown", parameter.clone()));
            args.push(argument_for_type(&value, parameter));
            register_index += descriptor_words(parameter);
        }
        if method_ref.name == "<init>" {
            if let Some(receiver_register) = registers.first() {
                let previous = env.get(receiver_register).cloned().unwrap_or_else(|| Value::new("self", method_ref.owner.clone()));
                if previous.uninitialized {
                    let constructor = if let Some((target, target_index)) = lambda_target(image, &method_ref.owner) {
                        let jadx_name = format!("m{target_index}{}", target.replace('-', ""));
                        let callback_name = rust_ident(&jadx_name);
                        push_line(
                            out,
                            indent,
                            &format!("// {}.run() dispatches to {jadx_name} (DEX method {target}).", short_type(&method_ref.owner)),
                        );
                        format!("Runnable::new(move || self.{callback_name}())")
                    } else {
                        format!("{}::new({})", short_type(&method_ref.owner), args.join(", "))
                    };
                    let expression = if inside_try { format!("({constructor})?") } else { constructor };
                    let local = format!("{}_{}", snake_type(&method_ref.owner), receiver_register);
                    push_line(out, indent, &format!("let mut {local} = {expression};"));
                    let value = Value::new(local, method_ref.owner.clone());
                    env.insert(receiver_register.clone(), value);
                } else if previous.expression == "self" {
                    let owner = short_type(&method_ref.owner);
                    let prefix = if owner == short_type(&method_ref.owner) { "super" } else { "Self" };
                    push_line(out, indent, &format!("{prefix}::new({});", args.join(", ")));
                }
            }
            return;
        }
        if method_ref.returns != "V"
            && method_ref.name == "append"
            && receiver_value.as_ref().is_some_and(|value| value.descriptor == "Ljava/lang/StringBuilder;")
        {
            if let Some(receiver) = receiver_value {
                push_line(out, indent, &format!("{}.append({});", receiver_for_call(&receiver), args.join(", ")));
                *pending_result = Some(receiver);
            }
            return;
        }
        let expression = if let Some(receiver) = receiver_value.clone() {
            if opcode.contains("super") {
                format!("{}::{}(self{})", short_type(&method_ref.owner), rust_ident(&method_ref.name), if args.is_empty() { String::new() } else { format!(", {}", args.join(", ")) })
            } else {
                format!("{}.{}({})", receiver_for_call(&receiver), rust_ident(&method_ref.name), args.join(", "))
            }
        } else {
            format!("{}::{}({})", owner_path(&method_ref.owner), rust_ident(&method_ref.name), args.join(", "))
        };
        let expression = if inside_try && method_ref.returns != "V" { format!("{expression}?") } else { expression };
        if method_ref.returns == "V" {
            let suffix = if inside_try { "?" } else { "" };
            push_line(out, indent, &format!("{expression}{suffix};"));
        } else {
            let value = Value::new(expression, method_ref.returns.clone());
            *pending_result = Some(value);
        }
        return;
    }
    if opcode.starts_with("check-cast") {
        if let (Some(register), Some(ty)) = (operands.first(), operands.get(1)) {
            let mut value = value_of(env, register);
            value.expression = format!("{} as {}", value.expression, rust_type(ty, false));
            value.descriptor = ty.clone();
            env.insert(register.clone(), value);
        }
        return;
    }
    if opcode.starts_with("if-") {
        return;
    }
    if opcode.starts_with("add-") || opcode.starts_with("sub-") || opcode.starts_with("mul-")
        || opcode.starts_with("div-") || opcode.starts_with("rem-") || opcode.starts_with("and-")
        || opcode.starts_with("or-") || opcode.starts_with("xor-") || opcode.starts_with("shl-")
        || opcode.starts_with("shr-") || opcode.starts_with("ushr-")
    {
        if operands.len() >= 3 {
            let operator = arithmetic_operator(opcode);
            let left = value_of(env, &operands[1]);
            let right = value_of(env, &operands[2]);
            env.insert(operands[0].clone(), Value::new(format!("({} {operator} {})", left.expression, right.expression), left.descriptor));
        }
        return;
    }
    if opcode.starts_with("neg-") || opcode.starts_with("not-") {
        if operands.len() >= 2 {
            let value = value_of(env, &operands[1]);
            let operator = if opcode.starts_with("not-") { "!" } else { "-" };
            env.insert(operands[0].clone(), Value::new(format!("{operator}{}", value.expression), value.descriptor));
        }
        return;
    }
    if opcode.starts_with("instance-of") {
        if operands.len() >= 3 {
            let value = value_of(env, &operands[1]);
            env.insert(operands[0].clone(), Value::new(format!("{}.is::<{}>()", value.expression, short_type(&operands[2])), "Z"));
        }
        return;
    }
    if opcode.starts_with("array-length") {
        if operands.len() >= 2 {
            let value = value_of(env, &operands[1]);
            env.insert(operands[0].clone(), Value::new(format!("{}.len()", value.expression), "I"));
        }
        return;
    }
    if opcode.starts_with("aget") {
        if operands.len() >= 3 {
            let array = value_of(env, &operands[1]);
            let index = value_of(env, &operands[2]);
            env.insert(operands[0].clone(), Value::new(format!("{}[{}]", array.expression, index.expression), String::new()));
        }
        return;
    }
    if opcode.starts_with("aput") {
        if operands.len() >= 3 {
            let value = value_of(env, &operands[0]);
            let array = value_of(env, &operands[1]);
            let index = value_of(env, &operands[2]);
            push_line(out, indent, &format!("{}[{}] = {};", array.expression, index.expression, value.expression));
        }
        return;
    }
    let _ = result;
    emit_unsupported(instruction, indent, out, markers);
}

fn invoke_parts(operands: &str) -> Option<(Vec<String>, String)> {
    let close = operands.find('}')?;
    let registers = register_list(&operands[..=close]);
    let rest = operands[close + 1..].trim().trim_start_matches(',').trim();
    Some((registers, rest.to_string()))
}

fn lambda_target(image: &Image, owner: &str) -> Option<(String, u32)> {
    let lambda = image.classes.iter().find(|class| class.descriptor == owner)?;
    let run = lambda.methods.iter().find(|method| method.name == "run" && method.descriptor == "()V")?;
    let (_, instructions, _) = parse_smali(&run.smali);
    let reference = instructions.into_iter().find_map(|instruction| {
        if !instruction.opcode.starts_with("invoke-") {
            return None;
        }
        let (_, reference) = invoke_parts(&instruction.operands)?;
        let reference = parse_method_reference(&reference)?;
        reference.name.contains("lambda$").then_some(reference)
    })?;
    let target_class = image.classes.iter().find(|class| class.descriptor == reference.owner)?;
    let target_method = target_class.methods.iter().find(|method| method.name == reference.name)?;
    Some((reference.name, target_method.method_index))
}

fn value_of(env: &Registers, register: &str) -> Value {
    env.get(register).cloned().unwrap_or_else(|| Value::new(register, ""))
}

fn receiver_for_call(value: &Value) -> String {
    if value.nullable {
        format!("{}.as_ref().expect(\"Java receiver is non-null here\")", value.expression)
    } else if value.uninitialized {
        short_type(&value.descriptor)
    } else {
        value.expression.clone()
    }
}

fn argument_for_type(value: &Value, expected: &str) -> String {
    if expected == "Z" {
        if let Some(number) = value.raw_integer {
            return (number != 0).to_string();
        }
    }
    if is_reference_type(expected) && value.raw_integer == Some(0) {
        return "None".into();
    }
    value.expression.clone()
}

fn unquote_smali(text: &str) -> String {
    let text = text.trim();
    let inner = text.strip_prefix('"').and_then(|value| value.strip_suffix('"')).unwrap_or(text);
    let mut output = String::new();
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            output.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => output.push('\n'),
            Some('r') => output.push('\r'),
            Some('t') => output.push('\t'),
            Some('b') => output.push('\u{0008}'),
            Some('f') => output.push('\u{000c}'),
            Some('\n') => {}
            Some(other) => output.push(other),
            None => output.push('\\'),
        }
    }
    output
}

fn arithmetic_operator(opcode: &str) -> &'static str {
    if opcode.starts_with("add-") { "+" }
    else if opcode.starts_with("sub-") { "-" }
    else if opcode.starts_with("mul-") { "*" }
    else if opcode.starts_with("div-") { "/" }
    else if opcode.starts_with("rem-") { "%" }
    else if opcode.starts_with("and-") { "&" }
    else if opcode.starts_with("or-") { "|" }
    else if opcode.starts_with("xor-") { "^" }
    else if opcode.starts_with("shl-") { "<<" }
    else if opcode.starts_with("shr-") { ">>" }
    else { ">>" }
}

fn emit_unsupported(instruction: &Instruction, indent: usize, out: &mut Vec<String>, markers: &mut Vec<String>) {
    push_line(out, indent, &format!("// DEX {} {}", instruction.opcode, instruction.operands));
    markers.push("rust_instruction_partial".into());
}

fn push_line(out: &mut Vec<String>, indent: usize, text: &str) {
    let prefix = "    ".repeat(indent);
    for line in text.lines() {
        out.push(format!("{prefix}{line}"));
    }
}
