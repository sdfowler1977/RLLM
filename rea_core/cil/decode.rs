//!
//! One managed method body is read out of the image bytes: the tiny or fat
//! header, the instruction stream with every operand resolved, and the
//! exception-section chain with its clauses. An opcode this decoder does not
//! know is refused by name and the walk stops there; everything decoded up to
//! that point is kept and reported, never dropped silently.

use super::image::Image;
use super::opcodes::{lookup_fe, lookup_one, Operand};
use crate::Result;

/// Largest number of instructions one method body may hold.
pub const MAX_INSTRUCTIONS: usize = 65_536;
/// Largest number of targets one `switch` may declare.
pub const MAX_SWITCH_TARGETS: usize = 4_096;
/// Largest number of clauses one exception section may hold.
pub const MAX_EH_CLAUSES: usize = 256;
/// Largest number of sections one exception-section chain may hold.
pub const MAX_EH_SECTIONS: usize = 16;
/// Largest number of bytes one exception section's data may hold.
pub const MAX_EH_SECTION_BYTES: usize = 65_536;

fn le_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The parsed method body header.
#[derive(Clone, Debug)]
pub struct Header {
    /// True for the 1-byte tiny header, false for the full header.
    pub tiny: bool,
    /// Bytes the header occupies before the code.
    pub header_bytes: usize,
    /// The declared maximum evaluation-stack depth; `None` for a tiny header.
    pub max_stack: Option<usize>,
    /// The code size in bytes.
    pub code_size: usize,
    /// The local-signature token; zero when the method has no locals.
    pub local_sig: u32,
    /// The init-locals flag.
    pub init_locals: bool,
    /// The more-sects flag: exception sections follow the code.
    pub more_sects: bool,
}

/// One decoded instruction, prefixes folded in.
#[derive(Clone, Debug)]
pub struct Instruction {
    /// The IL offset the instruction starts at (the first prefix when one is
    /// folded in, so branch targets line up with instruction starts).
    pub offset: usize,
    /// The IL offset of the opcode byte itself.
    pub opcode_offset: usize,
    /// Total bytes: folded prefixes, opcode and operands.
    pub length: usize,
    /// The raw opcode: the single byte, or `0xFE00 | second`.
    pub opcode: u32,
    /// The mnemonic as ECMA-335 spells it.
    pub mnemonic: &'static str,
    /// Instruction prefixes folded into this one (`tail.`, `volatile.`, ...).
    pub prefixes: Vec<&'static str>,
    /// The operand shape.
    pub operand: Operand,
    /// The operand read as a little-endian integer; zero when there is none.
    pub value: u64,
    /// The resolved branch target as a signed IL offset, for a branch.
    pub target: Option<i64>,
    /// The resolved switch targets as signed IL offsets.
    pub targets: Vec<i64>,
    /// The opcode flag bits (signature-dependent, prefix, terminator).
    pub flags: u8,
    /// Values popped; meaningful only when `signature_dependent` is false.
    pub pops: usize,
    /// Values pushed; meaningful only when `signature_dependent` is false.
    pub pushes: usize,
    /// True when the real stack effect comes from the callee signature.
    pub signature_dependent: bool,
    /// True when the stack effect (pops/pushes) is known. False for an
    /// unresolved signature-dependent instruction until the callee is read.
    pub effect_known: bool,
    /// The evaluation-stack depth before this instruction, when known.
    pub stack_before: Option<usize>,
    /// The evaluation-stack depth after this instruction, when known.
    pub stack_after: Option<usize>,
    /// True when a control-flow path reaches this instruction.
    pub reachable: bool,
    /// The raw instruction bytes, prefixes included.
    pub bytes: Vec<u8>,
}

impl Instruction {
    /// True when this instruction ends a basic block (no fall-through edge).
    pub fn is_terminator(&self) -> bool {
        self.flags & super::opcodes::F_TERMINATOR != 0
    }

    /// True when this instruction transfers control conditionally.
    pub fn is_conditional(&self) -> bool {
        matches!(self.operand, Operand::Br8 | Operand::Br32)
            && (self.mnemonic.starts_with("brfalse")
                || self.mnemonic.starts_with("brtrue")
                || self.mnemonic.starts_with("beq")
                || self.mnemonic.starts_with("bge")
                || self.mnemonic.starts_with("bgt")
                || self.mnemonic.starts_with("ble")
                || self.mnemonic.starts_with("blt")
                || self.mnemonic.starts_with("bne"))
    }
}

/// One exception clause of a method body.
#[derive(Clone, Debug)]
pub struct Clause {
    /// `catch`, `filter`, `finally` or `fault`.
    pub kind: &'static str,
    /// First IL offset of the protected range.
    pub try_off: u32,
    /// Length of the protected range.
    pub try_len: u32,
    /// One past the last IL offset of the protected range.
    pub try_end: u32,
    /// First IL offset of the handler.
    pub handler_off: u32,
    /// Length of the handler.
    pub handler_len: u32,
    /// One past the last IL offset of the handler.
    pub handler_end: u32,
    /// For a catch clause, the caught-type token; otherwise `None`.
    pub token: Option<u32>,
    /// For a filter clause, the IL offset of the filter method.
    pub filter: Option<u32>,
}

/// The whole decoded method body.
#[derive(Clone, Debug)]
pub struct Body {
    /// The method body header.
    pub header: Header,
    /// The decoded instructions, in IL order.
    pub instructions: Vec<Instruction>,
    /// The exception clauses, in section order.
    pub clauses: Vec<Clause>,
    /// Refusals and caps met while decoding; empty when the walk completed.
    pub diagnostics: Vec<String>,
}

/// Decode one method body at `rva`.
pub fn decode(image: &Image, rva: u32) -> Result<Body> {
    let first = image
        .map_range(rva, 2)
        .ok_or_else(|| format!("Refusal: MethodDef RVA {rva:#x} body header could not be mapped."))?;
    if first.is_empty() {
        return Err(format!("Refusal: MethodDef RVA {rva:#x} body header is empty."));
    }
    let format = first[0] & 0x03;
    let header = if format == 0x02 {
        Header {
            tiny: true,
            header_bytes: 1,
            max_stack: None,
            code_size: usize::from(first[0] >> 2),
            local_sig: 0,
            init_locals: false,
            more_sects: false,
        }
    } else if format == 0x03 {
        let flags = u16::from_le_bytes([first[0], first[1]]);
        let header_bytes = usize::from(flags >> 12) * 4;
        if !(12..=64).contains(&header_bytes) {
            return Err(format!(
                "Refusal: MethodDef RVA {rva:#x} fat header is {header_bytes} bytes, outside the 12..=64 bound."
            ));
        }
        let full = image
            .map_range(rva, header_bytes)
            .ok_or_else(|| format!("Refusal: MethodDef RVA {rva:#x} fat header could not be mapped."))?;
        if full.len() < 12 {
            return Err(format!("Refusal: MethodDef RVA {rva:#x} fat header is truncated."));
        }
        Header {
            tiny: false,
            header_bytes,
            max_stack: Some(le_u16(&full, 2).unwrap_or(0) as usize),
            code_size: le_u32(&full, 4).unwrap_or(0) as usize,
            local_sig: le_u32(&full, 8).unwrap_or(0),
            init_locals: flags & 0x10 != 0,
            more_sects: flags & 0x08 != 0,
        }
    } else {
        return Err(format!(
            "Refusal: MethodDef RVA {rva:#x} header format {format} is not tiny or fat."
        ));
    };

    let mut diagnostics: Vec<String> = Vec::new();
    let code = if header.code_size == 0 {
        Vec::new()
    } else {
        // The header is at most 64 bytes, so the widened sum cannot leave the
        // 32-bit address space of a file RVA.
        image.map_range(rva + header.header_bytes as u32, header.code_size).ok_or_else(|| {
            format!(
                "Refusal: MethodDef RVA {rva:#x} code of {} bytes could not be mapped.",
                header.code_size
            )
        })?
    };

    let (instructions, walk_diagnostics) = decode_instructions(&code, rva);
    diagnostics.extend(walk_diagnostics);

    let mut clauses = Vec::new();
    if !header.tiny && header.more_sects {
        clauses = decode_sections(image, rva, &header, &mut diagnostics);
    }

    Ok(Body {
        header,
        instructions,
        clauses,
        diagnostics,
    })
}

fn past_end(rva: u32, name: &str, at: usize, need: usize) -> String {
    format!(
        "Refusal: MethodDef RVA {rva:#x} opcode {name} at IL offset {at:#x} needs {need} operand bytes past the code end. Later instructions were not decoded."
    )
}

fn decode_instructions(code: &[u8], rva: u32) -> (Vec<Instruction>, Vec<String>) {
    let mut instructions: Vec<Instruction> = Vec::new();
    let mut diagnostics: Vec<String> = Vec::new();
    let mut at = 0usize;
    let mut pending: Vec<&'static str> = Vec::new();
    let mut chain_start = 0usize;
    let mut chain_bytes: Vec<u8> = Vec::new();

    while at < code.len() {
        if instructions.len() >= MAX_INSTRUCTIONS {
            diagnostics.push(format!(
                "Refusal: MethodDef RVA {rva:#x} reached the instruction cap of {MAX_INSTRUCTIONS} at IL offset {at:#x}. Later instructions were not decoded."
            ));
            break;
        }
        let opcode_offset = at;
        let op = code[at];
        let (info, opcode_len, opcode_value);
        if op == 0xFE {
            let Some(second) = code.get(at + 1).copied() else {
                diagnostics.push(past_end(rva, "0xfe", at, 1));
                break;
            };
            let Some(found) = lookup_fe(second) else {
                diagnostics.push(format!(
                    "Refusal: MethodDef RVA {rva:#x} opcode 0xfe {second:#x} at IL offset {at:#x} has no operand width. Later instructions were not decoded."
                ));
                break;
            };
            info = found;
            opcode_len = 2;
            opcode_value = 0xFE00 | u32::from(second);
        } else {
            let Some(found) = lookup_one(op) else {
                diagnostics.push(format!(
                    "Refusal: MethodDef RVA {rva:#x} opcode {op:#x} at IL offset {at:#x} has no operand width. Later instructions were not decoded."
                ));
                break;
            };
            info = found;
            opcode_len = 1;
            opcode_value = u32::from(op);
        }

        let operand_at = at + opcode_len;
        let (value, target, targets, instr_end): (u64, Option<i64>, Vec<i64>, usize);
        if info.operand == Operand::Switch {
            let Some(count) = le_u32(code, operand_at) else {
                diagnostics.push(past_end(rva, info.mnemonic, at, 4));
                break;
            };
            if count as usize > MAX_SWITCH_TARGETS {
                diagnostics.push(format!(
                    "Refusal: MethodDef RVA {rva:#x} switch at IL offset {at:#x} declares {count} targets, above the switch target cap of {MAX_SWITCH_TARGETS}. Later instructions were not decoded."
                ));
                break;
            }
            let tail = count as usize * 4;
            if operand_at
                .checked_add(4)
                .and_then(|start| start.checked_add(tail))
                .map(|end| end > code.len())
                .unwrap_or(true)
            {
                diagnostics.push(past_end(rva, info.mnemonic, at, 4 + tail));
                break;
            }
            let base = operand_at + 4 + tail;
            let mut switch_targets = Vec::with_capacity(count as usize);
            for index in 0..count {
                let delta = le_u32(code, operand_at + 4 + (index as usize) * 4).unwrap_or(0);
                switch_targets.push((base as i64).wrapping_add(delta as i32 as i64));
            }
            value = u64::from(count);
            target = None;
            targets = switch_targets;
            instr_end = base;
        } else {
            let Some(width) = info.operand_width() else {
                diagnostics.push(format!(
                    "Refusal: MethodDef RVA {rva:#x} opcode {} at IL offset {at:#x} has no operand width. Later instructions were not decoded.",
                    info.mnemonic
                ));
                break;
            };
            if operand_at + width > code.len() {
                diagnostics.push(past_end(rva, info.mnemonic, at, width));
                break;
            }
            let operand_bytes = code[operand_at..operand_at + width].to_vec();
            value = read_immediate(info.operand, &operand_bytes);
            target = match info.operand {
                Operand::Br8 => Some(((operand_at + width) as i64).wrapping_add(i8::from_le_bytes([operand_bytes[0]]) as i64)),
                Operand::Br32 => Some(((operand_at + width) as i64).wrapping_add(i32::from_le_bytes(operand_bytes[..4].try_into().unwrap()) as i64)),
                _ => None,
            };
            targets = Vec::new();
            instr_end = operand_at + width;
        }
        at = instr_end;

        if info.prefix() {
            if pending.is_empty() {
                chain_start = opcode_offset;
                chain_bytes.clear();
            }
            chain_bytes.extend_from_slice(&code[opcode_offset..instr_end]);
            pending.push(info.mnemonic);
            continue;
        }

        let mut raw_bytes = chain_bytes.clone();
        raw_bytes.extend_from_slice(&code[opcode_offset..instr_end]);
        let offset = if pending.is_empty() { opcode_offset } else { chain_start };
        let signature_dependent = info.signature_dependent();
        instructions.push(Instruction {
            offset,
            opcode_offset,
            length: instr_end - offset,
            opcode: opcode_value,
            mnemonic: info.mnemonic,
            prefixes: std::mem::take(&mut pending),
            operand: info.operand,
            value,
            target,
            targets,
            flags: info.flags,
            pops: usize::from(info.pops),
            pushes: usize::from(info.pushes),
            signature_dependent,
            effect_known: !signature_dependent,
            stack_before: None,
            stack_after: None,
            reachable: false,
            bytes: raw_bytes,
        });
        chain_bytes.clear();
    }

    (instructions, diagnostics)
}

fn read_immediate(operand: Operand, bytes: &[u8]) -> u64 {
    match operand {
        Operand::None => 0,
        Operand::U8 | Operand::I8 | Operand::Br8 => u64::from(bytes[0]),
        Operand::Var16 => u64::from(le_u16(bytes, 0).unwrap_or(0)),
        Operand::I32 | Operand::F32 | Operand::Br32 | Operand::Method | Operand::Field | Operand::Type | Operand::Sig | Operand::Tok | Operand::String => {
            u64::from(le_u32(bytes, 0).unwrap_or(0))
        }
        Operand::I64 | Operand::F64 => {
            let mut buffer = [0u8; 8];
            buffer.copy_from_slice(&bytes[..8]);
            u64::from_le_bytes(buffer)
        }
        Operand::Switch => 0,
    }
}

fn parse_clause(raw: &[u8], fat: bool) -> Option<Clause> {
    let (flags, try_off, try_len, handler_off, handler_len, token) = if fat {
        (
            le_u32(raw, 0)?,
            le_u32(raw, 4)?,
            le_u32(raw, 8)?,
            le_u32(raw, 12)?,
            le_u32(raw, 16)?,
            le_u32(raw, 20)?,
        )
    } else {
        (
            u32::from(le_u16(raw, 0)?),
            u32::from(le_u16(raw, 2)?),
            u32::from(*raw.get(4)?),
            u32::from(le_u16(raw, 5)?),
            u32::from(*raw.get(7)?),
            le_u32(raw, 8)?,
        )
    };
    // Published clause flags are exactly 0, 1, 2 and 4.
    let (kind, token, filter) = match flags {
        0 => ("catch", Some(token), None),
        1 => ("filter", None, Some(token)),
        2 => ("finally", None, None),
        4 => ("fault", None, None),
        _ => return None,
    };
    Some(Clause {
        kind,
        try_off,
        try_len,
        try_end: try_off.checked_add(try_len)?,
        handler_off,
        handler_len,
        handler_end: handler_off.checked_add(handler_len)?,
        token,
        filter,
    })
}

fn decode_sections(image: &Image, rva: u32, header: &Header, diagnostics: &mut Vec<String>) -> Vec<Clause> {
    let mut clauses: Vec<Clause> = Vec::new();
    let body_end = header.header_bytes + header.code_size;
    let mut cursor = body_end.checked_add(3).map(|sum| sum & !3).unwrap_or(body_end);
    let mut seen = 0usize;
    loop {
        if seen >= MAX_EH_SECTIONS {
            diagnostics.push(format!(
                "Refusal: MethodDef RVA {rva:#x} exception section chain exceeds the section cap of {MAX_EH_SECTIONS}. Later sections were not read."
            ));
            break;
        }
        seen += 1;
        let Ok(section_at) = u32::try_from(u64::from(rva) + cursor as u64) else {
            diagnostics.push(format!(
                "Refusal: MethodDef RVA {rva:#x} exception section offset {cursor:#x} leaves the 32-bit address space. Clauses were not read."
            ));
            break;
        };
        let Some(header_bytes) = image.map_range(section_at, 4) else {
            diagnostics.push(format!(
                "Refusal: MethodDef RVA {rva:#x} exception section at offset {cursor:#x} could not be mapped. Clauses were not read."
            ));
            break;
        };
        if header_bytes.len() < 4 {
            diagnostics.push(format!(
                "Refusal: MethodDef RVA {rva:#x} exception section at offset {cursor:#x} is truncated. Clauses were not read."
            ));
            break;
        }
        let kind = header_bytes[0];
        let more = kind & 0x80 != 0;
        if kind & !0xC1 != 0 || kind & 0x01 == 0 {
            diagnostics.push(format!(
                "Refusal: MethodDef RVA {rva:#x} exception section at offset {cursor:#x} kind {kind:#x} is not an exception table. Clauses were not read."
            ));
            break;
        }
        let fat = kind & 0x40 != 0;
        let data_size = if fat {
            u32::from(header_bytes[1]) | (u32::from(header_bytes[2]) << 8) | (u32::from(header_bytes[3]) << 16)
        } else {
            u32::from(header_bytes[1])
        } as usize;
        if data_size > MAX_EH_SECTION_BYTES {
            diagnostics.push(format!(
                "Refusal: MethodDef RVA {rva:#x} exception section at offset {cursor:#x} data size {data_size} exceeds the section byte cap. Clauses were not read."
            ));
            break;
        }
        let clause_len = if fat { 24 } else { 12 };
        if data_size < 4 || (data_size - 4) % clause_len != 0 {
            diagnostics.push(format!(
                "Refusal: MethodDef RVA {rva:#x} exception section at offset {cursor:#x} is malformed. Clauses were not read."
            ));
            break;
        }
        let Some(raw) = image.map_range(section_at, data_size) else {
            diagnostics.push(format!(
                "Refusal: MethodDef RVA {rva:#x} exception section at offset {cursor:#x} data of {data_size} bytes could not be mapped. Clauses were not read."
            ));
            break;
        };
        let total = (data_size - 4) / clause_len;
        if total > MAX_EH_CLAUSES {
            diagnostics.push(format!(
                "Refusal: MethodDef RVA {rva:#x} exception section at offset {cursor:#x} declares {total} clauses, above the clause cap of {MAX_EH_CLAUSES}. Later clauses were not read."
            ));
            break;
        }
        for index in 0..total {
            let start = 4 + index * clause_len;
            match raw.get(start..start + clause_len).and_then(|slice| parse_clause(slice, fat)) {
                Some(clause) => clauses.push(clause),
                None => {
                    diagnostics.push(format!(
                        "Refusal: MethodDef RVA {rva:#x} exception section at offset {cursor:#x} clause {index} is malformed. Clauses were not read."
                    ));
                }
            }
        }
        if !more {
            break;
        }
        match cursor.checked_add(data_size) {
            Some(next) => cursor = next,
            None => {
                diagnostics.push(format!(
                    "Refusal: MethodDef RVA {rva:#x} exception section offset overflowed. Clauses were not read."
                ));
                break;
            }
        }
    }
    clauses
}