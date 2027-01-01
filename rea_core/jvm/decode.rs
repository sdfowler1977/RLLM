//! Instruction decoding for one method's `Code` attribute.
//!
//! The decoder walks the code array once, resolves every operand against
//! the constant pool, and records the control-flow shape of each
//! instruction.

use super::class_file::{
    class_dotted, constant_literal, descriptor_internal, descriptor_kind, descriptor_slots, member_ref,
    name_and_type, parse_method_descriptor, BootstrapMethod, Code, Constant,
};
use super::opcodes::{self, Kind, Operand};
use super::Result;

/// How control leaves one instruction.
#[derive(Clone, Debug, PartialEq)]
pub enum Flow {
    /// Control continues at the next instruction.
    Next,
    /// Control jumps to the given code offset.
    Goto(u16),
    /// Control branches to the given code offset or falls through.
    Conditional(u16),
    /// Control jumps to one of the case offsets or to the default offset.
    Switch { targets: Vec<u16>, default: u16, keys: Vec<i32> },
    /// The method returns.
    Return,
    /// The exception on the stack is thrown.
    Throw,
}

/// One resolved field or method reference.
#[derive(Clone, Debug)]
pub struct Call {
    pub class: String,
    pub name: String,
    pub descriptor: String,
    pub is_field: bool,
    pub is_interface: bool,
    /// True for an `invokedynamic` call site.
    pub is_dynamic: bool,
    /// The bootstrap-method index of an `invokedynamic` call site.
    pub bootstrap: u16,
}

/// One decoded instruction.
#[derive(Clone, Debug)]
pub struct Instruction {
    pub offset: u16,
    pub opcode: u8,
    pub mnemonic: String,
    /// The resolved operand text.
    pub operands: String,
    /// The instruction's own bytes.
    pub bytes: Vec<u8>,
    /// The number of operand-stack slots the instruction pops.
    pub pops: usize,
    /// The number of operand-stack slots the instruction pushes.
    pub pushes: usize,
    pub flow: Flow,
    /// The field or method this instruction names.
    pub call: Option<Call>,
    /// The literal text an `ldc` family instruction loads.
    pub literal: Option<String>,
    /// The kind of value an `ldc` family instruction loads.
    pub literal_kind: Option<Kind>,
    /// The operand-stack height before this instruction, when the layout is known.
    pub stack_before: Option<usize>,
    /// The operand-stack height after this instruction, when the layout is known.
    pub stack_after: Option<usize>,
    /// The source line the instruction maps to, when the method has a line table.
    pub line: Option<u16>,
    /// True when the instruction was written in the `wide` form.
    pub wide: bool,
    /// True when the instruction lies in a block the method entry can reach.
    pub reachable: bool,
}

/// Decode one method body.
pub fn decode(code: &Code, pool: &[Constant], bootstrap_methods: &[BootstrapMethod]) -> Result<Vec<Instruction>> {
    let bytes = &code.bytes;
    let mut at = 0usize;
    let mut out: Vec<Instruction> = Vec::new();
    while at < bytes.len() {
        let start = at;
        let opcode = bytes[at];
        at += 1;
        let mut wide = false;
        let mut effective = opcode;
        if opcode == 0xc4 {
            wide = true;
            let next = *bytes.get(at).ok_or("Class file method body ended inside a wide instruction")?;
            at += 1;
            effective = next;
        }
        let base = opcodes::info(effective).ok_or_else(|| {
            format!("Class file method body uses opcode {effective:#04x}, which is not defined.")
        })?;
        let mut operands = String::new();
        let mut flow = Flow::Next;
        let mut pops = base.pops.len();
        let mut pushes = base.pushes.len();
        let mut call = None;
        let mut literal = None;
        let mut literal_kind = None;
        let operand = if wide {
            match base.operand {
                Operand::Local => Operand::LocalWide,
                Operand::Increment => Operand::IncrementWide,
                other => other,
            }
        } else {
            base.operand
        };
        match operand {
            Operand::None => {}
            Operand::Byte => {
                let value = read_i1(bytes, &mut at)?;
                operands = value.to_string();
            }
            Operand::Short => {
                let value = read_i2(bytes, &mut at)?;
                operands = value.to_string();
            }
            Operand::Local | Operand::LocalWide => {
                let index = if operand == Operand::LocalWide {
                    read_u2(bytes, &mut at)?
                } else {
                    read_u1(bytes, &mut at)? as u16
                };
                operands = format!("local {index}");
            }
            Operand::Increment | Operand::IncrementWide => {
                let (index, value) = if operand == Operand::IncrementWide {
                    (read_u2(bytes, &mut at)?, read_i2(bytes, &mut at)?)
                } else {
                    (read_u1(bytes, &mut at)? as u16, read_i1(bytes, &mut at)? as i16)
                };
                operands = format!("local {index} by {value}");
            }
            Operand::ConstantNarrow => {
                let index = read_u1(bytes, &mut at)? as u16;
                literal = constant_literal(pool, index);
                literal_kind = constant_kind(pool, index);
                operands = literal.clone().unwrap_or_else(|| format!("constant #{index}"));
                pushes = 1;
            }
            Operand::ConstantWide => {
                let index = read_u2(bytes, &mut at)?;
                match effective {
                    0x12 | 0x13 => {
                        literal = constant_literal(pool, index);
                        literal_kind = constant_kind(pool, index);
                        operands = literal.clone().unwrap_or_else(|| format!("constant #{index}"));
                        pushes = 1;
                    }
                    0x14 => {
                        literal = constant_literal(pool, index);
                        literal_kind = constant_kind(pool, index);
                        operands = literal.clone().unwrap_or_else(|| format!("constant #{index}"));
                        pushes = 2;
                    }
                    0xb2 | 0xb3 | 0xb4 | 0xb5 => {
                        let member = member_ref(pool, index);
                        operands = match &member {
                            Some(member) => format!(
                                "{} {} : {}",
                                member.class,
                                member.name,
                                descriptor_internal(&member.descriptor)
                            ),
                            None => format!("member #{index}"),
                        };
                        let slots = member
                            .as_ref()
                            .map(|member| value_slots(&member.descriptor))
                            .unwrap_or(1);
                        if effective == 0xb2 {
                            pushes = slots;
                        } else if effective == 0xb3 {
                            pops = slots;
                        } else if effective == 0xb4 {
                            pops = 1;
                            pushes = slots;
                        } else {
                            pops = slots + 1;
                        }
                        call = member.map(|member| Call {
                            class: member.class,
                            name: member.name,
                            descriptor: member.descriptor,
                            is_field: member.is_field,
                            is_interface: member.is_interface,
                            is_dynamic: false,
                            bootstrap: 0,
                        });
                    }
                    0xbb | 0xbd | 0xc0 | 0xc1 => {
                        let name = class_dotted(pool, index).unwrap_or_else(|| format!("class #{index}"));
                        operands = match effective {
                            0xbb => format!("new {name}"),
                            0xbd => format!("new {name}[]"),
                            0xc0 => format!("({name})"),
                            _ => format!("instanceof {name}"),
                        };
                    }
                    0xb6 | 0xb7 | 0xb8 => {
                        let member = member_ref(pool, index);
                        operands = match &member {
                            Some(member) => format!("{} {}{}", member.class, member.name, member.descriptor),
                            None => format!("method #{index}"),
                        };
                        let descriptor = member.as_ref().map(|member| member.descriptor.as_str()).unwrap_or("");
                        let (argument_slots, return_slots) = call_slots(descriptor);
                        pops = if effective == 0xb8 { argument_slots } else { argument_slots + 1 };
                        pushes = return_slots;
                        call = member.map(|member| Call {
                            class: member.class,
                            name: member.name,
                            descriptor: member.descriptor,
                            is_field: member.is_field,
                            is_interface: member.is_interface,
                            is_dynamic: false,
                            bootstrap: 0,
                        });
                    }
                    _ => operands = format!("constant #{index}"),
                }
            }
            Operand::Interface => {
                let index = read_u2(bytes, &mut at)?;
                let count = read_u1(bytes, &mut at)?;
                let zero = read_u1(bytes, &mut at)?;
                let member = member_ref(pool, index);
                operands = match &member {
                    Some(member) => format!("{} {}{} (count {count})", member.class, member.name, member.descriptor),
                    None => format!("method #{index} (count {count})"),
                };
                if zero != 0 {
                    return Err("Class file method body uses a non-zero invokeinterface fourth operand byte.".into());
                }
                let descriptor = member.as_ref().map(|member| member.descriptor.as_str()).unwrap_or("");
                let (argument_slots, return_slots) = call_slots(descriptor);
                pops = argument_slots + 1;
                pushes = return_slots;
                call = member.map(|member| Call {
                    class: member.class,
                    name: member.name,
                    descriptor: member.descriptor,
                    is_field: member.is_field,
                    is_interface: member.is_interface,
                    is_dynamic: false,
                    bootstrap: 0,
                });
            }
            Operand::InvokeDynamic => {
                let index = read_u2(bytes, &mut at)?;
                let zero1 = read_u1(bytes, &mut at)?;
                let zero2 = read_u1(bytes, &mut at)?;
                if zero1 != 0 || zero2 != 0 {
                    return Err("Class file method body uses a non-zero invokedynamic operand byte.".into());
                }
                let bootstrap = match pool.get(index as usize) {
                    Some(Constant::InvokeDynamic(bootstrap, _)) => *bootstrap,
                    _ => 0,
                };
                let resolved = invokedynamic_descriptor(pool, index);
                let suffix = if matches!(pool.get(index as usize), Some(Constant::InvokeDynamic(_, _))) {
                    bootstrap_suffix(pool, bootstrap_methods, bootstrap)
                } else {
                    String::new()
                };
                operands = match &resolved {
                    Some((name, text)) => format!("invokedynamic #{index} {name}{text}{suffix}"),
                    None => format!("invokedynamic #{index}{suffix}"),
                };
                let descriptor = resolved.as_ref().map(|(_, text)| text.as_str()).unwrap_or("");
                let (argument_slots, return_slots) = call_slots(descriptor);
                pops = argument_slots;
                pushes = return_slots;
                call = resolved.map(|(name, descriptor)| Call {
                    class: String::new(),
                    name,
                    descriptor,
                    is_field: false,
                    is_interface: false,
                    is_dynamic: true,
                    bootstrap,
                });
            }
            Operand::MultiArray => {
                let index = read_u2(bytes, &mut at)?;
                let dimensions = read_u1(bytes, &mut at)?;
                let name = class_dotted(pool, index).unwrap_or_else(|| format!("class #{index}"));
                operands = format!("new {name}[{dimensions}]");
                pops = dimensions as usize;
                pushes = 1;
            }
            Operand::ArrayType => {
                let code = read_u1(bytes, &mut at)?;
                let name = opcodes::array_type_name(code)
                    .ok_or("Class file method body uses a newarray type code that is not defined.")?;
                operands = format!("new {name}[]");
            }
            Operand::Branch | Operand::BranchWide => {
                let delta = if operand == Operand::BranchWide {
                    read_i4(bytes, &mut at)?
                } else {
                    read_i2(bytes, &mut at)? as i32
                };
                let target = (start as i32 + delta) as u16;
                operands = format!("-> {target}");
                flow = if opcodes::is_conditional(effective) {
                    Flow::Conditional(target)
                } else {
                    Flow::Goto(target)
                };
            }
            Operand::TableSwitch => {
                let padding = (4 - ((start as usize + 1) % 4)) % 4;
                at += padding;
                let default = (start as i32 + read_i4(bytes, &mut at)?) as u16;
                let low = read_i4(bytes, &mut at)?;
                let high = read_i4(bytes, &mut at)?;
                if high < low {
                    return Err("Class file method body uses a tableswitch whose high case is below its low case.".into());
                }
                let count = (high as i64 - low as i64 + 1) as usize;
                if count > 65_536 {
                    return Err("Class file method body uses a tableswitch with more cases than the reader bound.".into());
                }
                let mut targets = Vec::with_capacity(count);
                let mut keys = Vec::with_capacity(count);
                for case in 0..count {
                    keys.push(low + case as i32);
                    targets.push((start as i32 + read_i4(bytes, &mut at)?) as u16);
                }
                operands = format!("low {low} high {high} default {default}");
                flow = Flow::Switch { targets, default, keys };
            }
            Operand::LookupSwitch => {
                let padding = (4 - ((start as usize + 1) % 4)) % 4;
                at += padding;
                let default = (start as i32 + read_i4(bytes, &mut at)?) as u16;
                let pairs = read_i4(bytes, &mut at)?;
                if pairs < 0 || pairs > 65_536 {
                    return Err("Class file method body uses a lookupswitch with more pairs than the reader bound.".into());
                }
                let mut targets = Vec::with_capacity(pairs as usize);
                let mut keys = Vec::with_capacity(pairs as usize);
                for _ in 0..pairs {
                    keys.push(read_i4(bytes, &mut at)?);
                    targets.push((start as i32 + read_i4(bytes, &mut at)?) as u16);
                }
                operands = format!("pairs {} default {default}", pairs);
                flow = Flow::Switch { targets, default, keys };
            }
        }
        let mut mnemonic = base.mnemonic.to_owned();
        if wide {
            mnemonic = format!("wide {mnemonic}");
        }
        if opcodes::terminates_flow(effective) {
            flow = match effective {
                0xbf => Flow::Throw,
                0xa7 | 0xc8 => flow,
                _ => Flow::Return,
            };
        }
        out.push(Instruction {
            offset: start as u16,
            opcode: effective,
            mnemonic,
            operands,
            bytes: bytes[start..at].to_vec(),
            pops,
            pushes,
            flow,
            call,
            literal,
            literal_kind,
            stack_before: None,
            stack_after: None,
            line: None,
            wide,
            reachable: false,
        });
    }
    Ok(out)
}

/// The name and descriptor of an `invokedynamic` call site.
///
/// The instruction names the constant-pool entry that holds the call site.
/// That entry carries the name and the descriptor of the method the call site
/// resolves to, and the index of the bootstrap method that builds it.
pub fn invokedynamic_descriptor(pool: &[Constant], index: u16) -> Option<(String, String)> {
    match pool.get(index as usize)? {
        Constant::InvokeDynamic(_, name_and_type_index) => name_and_type(pool, *name_and_type_index),
        _ => None,
    }
}

/// The number of operand-stack slots a value of this descriptor occupies.
pub fn value_slots(descriptor: &str) -> usize {
    match descriptor_kind(descriptor) {
        "long" | "double" => 2,
        "void" => 0,
        _ => 1,
    }
}

/// The kind a value of this descriptor carries.
pub fn value_kind(descriptor: &str) -> Kind {
    match descriptor_kind(descriptor) {
        "long" => Kind::Long,
        "double" => Kind::Double,
        "float" => Kind::Float,
        "reference" => Kind::Ref,
        "void" => Kind::Unknown,
        _ => match descriptor {
            // descriptor_kind names every other string "int", including object
            // and array descriptors. Only the primitive int letters are ints.
            "B" | "C" | "I" | "S" | "Z" => Kind::Int,
            _ => Kind::Unknown,
        },
    }
}

/// Argument slots and return slots of one method descriptor.
///
/// descriptor_slots counts the parameters and the return value together. The
/// return width is removed so a call pops only the arguments.
fn call_slots(descriptor: &str) -> (usize, usize) {
    let return_type = parse_method_descriptor(descriptor)
        .map(|(_, return_type)| return_type)
        .unwrap_or_default();
    let return_slots = if return_type == "V" { 0 } else { value_slots(&return_type) };
    let argument_slots = descriptor_slots(descriptor).saturating_sub(return_slots);
    (argument_slots, return_slots)
}

/// The kind of value a constant-pool entry loads.
pub fn constant_kind(pool: &[Constant], index: u16) -> Option<Kind> {
    match pool.get(index as usize) {
        Some(Constant::Integer(_)) => Some(Kind::Int),
        Some(Constant::Float(_)) => Some(Kind::Float),
        Some(Constant::Long(_)) => Some(Kind::Long),
        Some(Constant::Double(_)) => Some(Kind::Double),
        Some(Constant::StringRef(_)) | Some(Constant::Class(_)) => Some(Kind::Ref),
        Some(Constant::Dynamic(_, name_and_type_index)) => {
            name_and_type(pool, *name_and_type_index).map(|(_, descriptor)| value_kind(&descriptor))
        }
        _ => None,
    }
}

/// The bootstrap method an `invokedynamic` names, written after the call site.
///
/// An index the `BootstrapMethods` attribute does not hold adds nothing. The
/// handle and the static arguments are the same literal text `ldc` prints.
fn bootstrap_suffix(pool: &[Constant], methods: &[BootstrapMethod], index: u16) -> String {
    let Some(method) = methods.get(index as usize) else {
        return String::new();
    };
    let handle = constant_literal(pool, method.handle_index)
        .unwrap_or_else(|| format!("#{}", method.handle_index));
    let arguments = method
        .arguments
        .iter()
        .map(|argument| constant_literal(pool, *argument).unwrap_or_else(|| format!("#{argument}")))
        .collect::<Vec<_>>()
        .join(", ");
    format!(" [{handle}({arguments})]")
}

/// The text of a constant-pool UTF-8 entry.
pub fn utf8_text(pool: &[Constant], index: u16) -> Option<String> {
    match pool.get(index as usize)? {
        Constant::Utf8(text) => Some(text.clone()),
        _ => None,
    }
}

fn read_u1(bytes: &[u8], at: &mut usize) -> Result<u8> {
    let value = *bytes.get(*at).ok_or("Class file method body ended before an operand byte was read")?;
    *at += 1;
    Ok(value)
}

fn read_u2(bytes: &[u8], at: &mut usize) -> Result<u16> {
    let high = read_u1(bytes, at)? as u16;
    let low = read_u1(bytes, at)? as u16;
    Ok((high << 8) | low)
}

fn read_i1(bytes: &[u8], at: &mut usize) -> Result<i8> {
    Ok(read_u1(bytes, at)? as i8)
}

fn read_i2(bytes: &[u8], at: &mut usize) -> Result<i16> {
    Ok(read_u2(bytes, at)? as i16)
}

fn read_i4(bytes: &[u8], at: &mut usize) -> Result<i32> {
    let high = read_u2(bytes, at)? as i32;
    let low = read_u2(bytes, at)? as i32;
    Ok((high << 16) | low)
}
