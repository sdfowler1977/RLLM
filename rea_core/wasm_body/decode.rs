//! The WASM function-body decoder.
//!
//! A function body is a vector of local declarations followed by an
//! instruction stream terminated by `end`. This decoder turns those bytes
//! into a flat list of instructions: each record carries its file offset, its
//! raw bytes, the opcode it resolved through the table in `opcodes`, and the
//! operands it read. Nothing is interpreted here — turning the instruction
//! stream into a structured body is the decompiler's job.
//!
//! Two facts the decoder must honour:
//!
//! * The multi-memory `memidx` immediate is a version-2 feature. It is read
//!   only when the module version word is at least 2; on a version-1 module
//!   the byte after `memory.size` / `memory.grow` is the next opcode. The
//!   module version is therefore a parameter, not a guess.
//! * The constant instructions (`i32.const` and friends) and `ref.null` carry
//!   their operand even though the generated table records them without an
//!   immediate shape, so they are read by name.
//!
//! The body is read in process; nothing is executed.
use crate::Result;
use super::leb::{self, Reader};
use super::module::Module;
use super::opcodes::{self, Imm, Kind, Op};

/// One decoded operand value, kept in the shape the bytes carried so the
/// decompiler can resolve it without re-reading the artifact.
#[derive(Clone, Debug)]
pub enum Operand {
    U32(u32),
    S32(i32),
    S64(i64),
    F32Bits(u32),
    F64Bits(u64),
    Bytes(Vec<u8>),
    Name(String),
}

impl Operand {
    /// A stable text form for the operand column of a decompilation row.
    pub fn text(&self) -> String {
        match self {
            Operand::U32(value) => value.to_string(),
            Operand::S32(value) => value.to_string(),
            Operand::S64(value) => value.to_string(),
            Operand::F32Bits(bits) => format!("{}", f32::from_bits(*bits)),
            Operand::F64Bits(bits) => format!("{}", f64::from_bits(*bits)),
            Operand::Bytes(bytes) => hex(bytes),
            Operand::Name(name) => name.clone(),
        }
    }
}

/// One decoded instruction of a function body.
pub struct Instr {
    /// Offset of the opcode byte within the function body.
    pub offset: usize,
    /// The primary opcode byte (the prefix byte for a prefixed instruction).
    pub opcode: u8,
    /// The prefix byte when the instruction is prefixed (0xFB, 0xFC, 0xFD).
    pub prefix: Option<u8>,
    /// The sub-opcode of a prefixed instruction.
    pub sub: Option<u32>,
    pub mnemonic: &'static str,
    pub kind: Kind,
    pub pops: u8,
    pub pushes: u8,
    /// The operands the instruction carried, in byte order.
    pub operands: Vec<Operand>,
    /// Total byte length of the instruction, opcode and operands included.
    pub length: usize,
    /// The raw bytes of the instruction.
    pub bytes: Vec<u8>,
}

/// A local declaration: `count` locals of one value type.
pub struct LocalDecl {
    pub count: u32,
    pub value_type: u8,
}

/// The decoded form of one function body.
pub struct DecodedFunction {
    pub locals: Vec<LocalDecl>,
    pub local_count: u32,
    pub instructions: Vec<Instr>,
    /// Instructions read before decoding stopped, when it stopped early.
    pub diagnostics: Vec<String>,
    /// False when the stream stopped before the body was exhausted.
    pub complete: bool,
}

/// Decode one function body. `version` is the module version word; it gates
/// the multi-memory `memidx` immediate.
pub fn decode(module: &Module, body: &[u8]) -> Result<DecodedFunction> {
    let version = module.version;
    let mut reader = Reader::new(body);
    let mut locals = Vec::new();
    let mut local_count = 0u32;
    let declared = reader.u32()?;
    if declared as usize > reader.rest() {
        return Err("A WASM local vector exceeds its body.".into());
    }
    for _ in 0..declared {
        let count = reader.u32()?;
        let value_type = reader.byte()?;
        local_count = local_count.saturating_add(count);
        locals.push(LocalDecl { count, value_type });
    }

    let mut instructions: Vec<Instr> = Vec::new();
    let mut diagnostics: Vec<String> = Vec::new();
    let mut complete = true;

    while !reader.done() {
        let offset = reader.at;
        let opcode = reader.byte()?;
        let start = offset;

        // Resolve the opcode: a prefix byte introduces a sub-opcode.
        let (op, prefix, sub): (Op, Option<u8>, Option<u32>) = match opcode {
            0xfb | 0xfc | 0xfd => {
                let sub_value = reader.u32()?;
                match opcodes::prefixed(opcode, sub_value) {
                    Some(op) => (op, Some(opcode), Some(sub_value)),
                    None => {
                        diagnostics.push(format!(
                            "byte {offset}: prefixed opcode {opcode:02x} {sub_value} is not defined by the core spec"
                        ));
                        complete = false;
                        break;
                    }
                }
            }
            other => match opcodes::single(other) {
                Some(op) => (op, None, None),
                None => {
                    diagnostics.push(format!("byte {offset}: opcode {other:02x} is not defined by the core spec"));
                    complete = false;
                    break;
                }
            },
        };

        let operands = read_operands(&mut reader, &op, version)?;
        let end = reader.at;
        instructions.push(Instr {
            offset: start,
            opcode,
            prefix,
            sub,
            mnemonic: op.mnemonic,
            kind: op.kind,
            pops: op.pops,
            pushes: op.pushes,
            operands,
            length: end - start,
            bytes: body[start..end].to_vec(),
        });
    }

    Ok(DecodedFunction { locals, local_count, instructions, diagnostics, complete })
}

/// Read the operands one instruction carries. The constant and reference
/// instructions are read by name because the table records them without an
/// immediate shape; every other shape comes from the table.
fn read_operands(reader: &mut Reader, op: &Op, version: u32) -> Result<Vec<Operand>> {
    let mut operands = Vec::new();
    match op.mnemonic {
        "i32.const" => operands.push(Operand::S32(reader.i32()?)),
        "i64.const" => operands.push(Operand::S64(reader.i64()?)),
        "f32.const" => {
            let bits = reader.bytes_at(4)?;
            let array: [u8; 4] = bits.try_into().map_err(|_| "f32 constant width".to_owned())?;
            operands.push(Operand::F32Bits(leb::f32_bits(&array)));
        }
        "f64.const" => {
            let bits = reader.bytes_at(8)?;
            let array: [u8; 8] = bits.try_into().map_err(|_| "f64 constant width".to_owned())?;
            operands.push(Operand::F64Bits(leb::f64_bits(&array)));
        }
        "ref.null" => operands.push(read_block_type(reader)?),
        _ => read_by_shape(reader, op.imm, version, &mut operands)?,
    }
    Ok(operands)
}

fn read_by_shape(reader: &mut Reader, imm: Imm, version: u32, operands: &mut Vec<Operand>) -> Result<()> {
    match imm {
        Imm::None => {}
        Imm::U32 => operands.push(Operand::U32(reader.u32()?)),
        // The multi-memory index exists only from version 2 on; on version 1
        // there is no memidx and the next byte is the next opcode.
        Imm::Memidx => {
            if version >= 2 {
                operands.push(Operand::U32(reader.u32()?));
            }
        }
        Imm::Blockty => operands.push(read_block_type(reader)?),
        Imm::BlocktyCatch => {
            operands.push(read_block_type(reader)?);
            let clauses = reader.u32()?;
            if clauses as usize > reader.rest() {
                return Err("A WASM catch vector exceeds its body.".into());
            }
            for _ in 0..clauses {
                let tag = reader.byte()?;
                operands.push(Operand::U32(u32::from(tag)));
                match tag {
                    0x00 | 0x01 => {
                        let label = reader.u32()?;
                        operands.push(Operand::U32(label));
                    }
                    0x02 => {}
                    other => return Err(format!("Unknown WASM catch clause kind {other}.")),
                }
            }
        }
        Imm::Memarg => {
            let align = reader.u32()?;
            let offset = reader.u32()?;
            operands.push(Operand::U32(align));
            operands.push(Operand::U32(offset));
            if version >= 2 {
                operands.push(Operand::U32(reader.u32()?));
            }
        }
        Imm::Bytes16 | Imm::Lanes16 => {
            let bytes = reader.bytes_at(16)?.to_vec();
            operands.push(Operand::Bytes(bytes));
        }
        Imm::Lane => operands.push(Operand::U32(u32::from(reader.byte()?))),
        Imm::Name => operands.push(Operand::Name(reader.name()?)),
        Imm::TypeIdxTable => {
            let type_index = reader.u32()?;
            let table_index = reader.u32()?;
            operands.push(Operand::U32(type_index));
            operands.push(Operand::U32(table_index));
        }
        Imm::BrTable => {
            let count = reader.u32()?;
            if count as usize > reader.rest() {
                return Err("A WASM branch table exceeds its body.".into());
            }
            // A branch table carries `count` targets plus one default target.
            for _ in 0..count.saturating_add(1) {
                let label = reader.u32()?;
                operands.push(Operand::U32(label));
            }
        }
        Imm::TypeVec => {
            let count = reader.u32()?;
            if count as usize > reader.rest() {
                return Err("A WASM type vector exceeds its body.".into());
            }
            for _ in 0..count {
                let index = reader.u32()?;
                operands.push(Operand::U32(index));
            }
        }
    }
    Ok(())
}

/// A block type is either a value-type byte, the empty marker 0x40, or a
/// signed type index. The first byte decides which, so it is looked at before
/// it is committed to.
fn read_block_type(reader: &mut Reader) -> Result<Operand> {
    let byte = reader.peek()?;
    if byte == 0x40 || matches!(byte, 0x7f | 0x7e | 0x7d | 0x7c | 0x7b | 0x70 | 0x6f | 0x6e | 0x6d | 0x6c | 0x6b | 0x6a) {
        reader.byte()?;
        Ok(Operand::U32(u32::from(byte)))
    } else {
        Ok(Operand::S32(reader.i32()?))
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}