//! Multi-ISA instruction decoders and a normalized instruction IR.
//! Every decoder emits the same instruction shape: an address, a length, a
//! mnemonic, operands that each carry an explicit kind, a width in bits and a
//! signedness, and a control-flow kind. An encoding that cannot be decoded is
//! never dropped: it is emitted as a data byte that carries the reason.
use super::{Json, Json::*, obj, s, Result};
use super::rea_owned::*;

/// Instruction sets this module decodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Isa {
    X86_64,
    I386,
    Arm32,
    Thumb,
    RiscV32,
    RiscV64,
    AArch64,
}

impl Isa {
    pub fn name(self) -> &'static str {
        match self {
            Isa::X86_64 => "x86_64",
            Isa::I386 => "i386",
            Isa::Arm32 => "arm32",
            Isa::Thumb => "thumb",
            Isa::RiscV32 => "riscv32",
            Isa::RiscV64 => "riscv64",
            Isa::AArch64 => "aarch64",
        }
    }
    pub fn from_name(name: &str) -> Option<Isa> {
        let key = name.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        Some(match key.as_str() {
            "x86_64" | "amd64" | "x64" => Isa::X86_64,
            "i386" | "x86" | "i686" | "x86_32" => Isa::I386,
            "arm32" | "arm" | "armv7" | "aarch32" => Isa::Arm32,
            "thumb" | "thumb2" | "thumb_2" => Isa::Thumb,
            "riscv32" | "rv32" => Isa::RiscV32,
            "riscv64" | "rv64" => Isa::RiscV64,
            "aarch64" | "arm64" => Isa::AArch64,
            _ => return None,
        })
    }
    /// Register width in bits for the architectures that have one.
    pub fn pointer_bits(self) -> u32 {
        match self {
            Isa::X86_64 | Isa::RiscV64 | Isa::AArch64 => 64,
            _ => 32,
        }
    }
}

/// Operand kind: what the operand denotes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperandKind {
    Register,
    Immediate,
    Memory,
    /// A resolved branch or call destination.
    Target,
    /// A local label.
    Label,
}

impl OperandKind {
    pub fn name(self) -> &'static str {
        match self {
            OperandKind::Register => "register",
            OperandKind::Immediate => "immediate",
            OperandKind::Memory => "memory",
            OperandKind::Target => "target",
            OperandKind::Label => "label",
        }
    }
}

/// One operand of a decoded instruction.
#[derive(Clone, Debug, PartialEq)]
pub struct Operand {
    pub kind: OperandKind,
    /// Width of the operand in bits.
    pub width: u32,
    /// Whether the value is interpreted as a signed quantity.
    pub signed: bool,
    /// Printable form of the operand.
    pub text: String,
    /// Numeric value for immediates and resolved targets.
    pub value: Option<i64>,
}

impl Operand {
    fn register(name: &str, width: u32) -> Operand {
        Operand { kind: OperandKind::Register, width, signed: false, text: name.to_string(), value: None }
    }
    fn immediate(value: i64, width: u32, signed: bool) -> Operand {
        Operand { kind: OperandKind::Immediate, width, signed, text: format!("{value}"), value: Some(value) }
    }
    fn memory(text: String, width: u32, value: Option<i64>) -> Operand {
        Operand { kind: OperandKind::Memory, width, signed: false, text, value }
    }
    fn target(text: String, width: u32, value: u64) -> Operand {
        Operand { kind: OperandKind::Target, width, signed: false, text, value: Some(value as i64) }
    }
}

/// Control-flow kind of a decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Normal,
    Call,
    Return,
    Branch,
    ConditionalBranch,
    Indirect,
    Trap,
    Data,
}

impl Flow {
    pub fn name(self) -> &'static str {
        match self {
            Flow::Normal => "normal",
            Flow::Call => "call",
            Flow::Return => "return",
            Flow::Branch => "branch",
            Flow::ConditionalBranch => "conditional_branch",
            Flow::Indirect => "indirect",
            Flow::Trap => "trap",
            Flow::Data => "data",
        }
    }
}

/// One decoded instruction in the normalized IR.
#[derive(Clone, Debug, PartialEq)]
pub struct Instruction {
    pub address: u64,
    pub length: u32,
    pub mnemonic: String,
    pub operands: Vec<Operand>,
    pub flow: Flow,
    /// Set when the encoding could not be decoded; the instruction is data.
    pub reason: Option<String>,
}

impl Instruction {
    pub fn text(&self) -> String {
        if self.operands.is_empty() {
            return self.mnemonic.clone();
        }
        let body = self.operands.iter().map(|operand| operand.text.clone()).collect::<Vec<_>>().join(", ");
        format!("{} {}", self.mnemonic, body)
    }
    /// True when the instruction transfers control to another address.
    pub fn is_transfer(&self) -> bool {
        matches!(self.flow, Flow::Call | Flow::Return | Flow::Branch | Flow::ConditionalBranch)
    }
}

/// Result of decoding a buffer.
#[derive(Clone, Debug, PartialEq)]
pub struct Decoded {
    pub isa: Isa,
    pub base: u64,
    pub instructions: Vec<Instruction>,
    /// True when a work bound stopped the decode before the buffer ended.
    pub truncated: bool,
    /// Name of the bound that stopped the decode.
    pub cap: Option<&'static str>,
    /// Bytes that could not be decoded into an instruction.
    pub undecoded: u32,
}

/// Maximum instructions one decode call returns.
pub const DECODE_LIMIT: usize = 4096;
/// Name of the instruction-count bound.
pub const DECODE_CAP: &str = "decode instruction count cap";

fn hex_string(value: u64) -> String {
    format!("0x{value:x}")
}

fn signed_value(value: u64, width: u32) -> i64 {
    if width == 0 || width >= 64 {
        return value as i64;
    }
    let shift = 64 - width;
    ((value << shift) as i64) >> shift
}
// ---------------------------------------------------------------- x86-64 / i386
const X86_REGS64: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
const X86_REGS32: [&str; 16] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"];
const X86_REGS16: [&str; 16] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"];
const X86_REGS8_REX: [&str; 16] = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"];
const X86_REGS8: [&str; 8] = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"];
const X86_CONDITIONS: [&str; 16] = ["o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g"];
const X86_ARITH: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
const X86_GROUP1: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
const X86_GROUP2: [&str; 8] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "shl", "sar"];

struct X86 {
    bits64: bool,
    rex: u8,
    rex_present: bool,
    opsize: u32,
    addr_bits: u32,
    rep: u8,
    lock: bool,
}

impl X86 {
    fn reg_name(&self, index: u8, size: u32) -> String {
        let index = (index & 15) as usize;
        match size {
            64 => X86_REGS64[index].to_string(),
            32 => X86_REGS32[index].to_string(),
            16 => X86_REGS16[index].to_string(),
            _ => {
                let low = index & 7;
                if self.rex_present {
                    X86_REGS8_REX[low].to_string()
                } else {
                    X86_REGS8[low].to_string()
                }
            }
        }
    }
    fn wide(&self) -> bool {
        self.bits64 && self.rex & 8 != 0
    }
    /// The size of a general purpose operand.
    fn operand_size(&self) -> u32 {
        if self.wide() {
            64
        } else {
            self.opsize
        }
    }
}

#[derive(Clone)]
struct X86Mem {
    base: Option<String>,
    index: Option<String>,
    scale: u32,
    disp: i64,
    rip: bool,
}

struct X86Mod {
    md: u8,
    reg: u8,
    rm: u8,
    mem: Option<X86Mem>,
    len: usize,
}

fn read_u8_at(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    Some((*bytes.get(at)? as u64, at + 1))
}
fn read_i8_at(bytes: &[u8], at: usize) -> Option<(i64, usize)> {
    Some((*bytes.get(at)? as i8 as i64, at + 1))
}
fn read_u16_at(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    Some((u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?) as u64, at + 2))
}
fn read_u32_at(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    Some((u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as u64, at + 4))
}
fn read_i32_at(bytes: &[u8], at: usize) -> Option<(i64, usize)> {
    Some((i32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as i64, at + 4))
}
fn read_u64_at(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    Some((u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?), at + 8))
}

fn x86_modrm(x: &X86, bytes: &[u8], at: usize) -> Option<X86Mod> {
    let byte = *bytes.get(at)?;
    let md = byte >> 6;
    let reg = ((byte >> 3) & 7) | (((x.rex & 2) << 2) & 8);
    let rm_low = byte & 7;
    let mut pos = at + 1;
    if md == 3 {
        return Some(X86Mod { md, reg, rm: rm_low | ((x.rex & 1) << 3), mem: None, len: pos - at });
    }
    let mut mem = X86Mem { base: None, index: None, scale: 1, disp: 0, rip: false };
    if x.addr_bits == 64 && rm_low == 4 {
        let sib = *bytes.get(pos)?;
        pos += 1;
        let scale = 1u32 << (sib >> 6);
        let index = ((sib >> 3) & 7) | (((x.rex & 2) << 2) & 8);
        let base = (sib & 7) | ((x.rex & 1) << 3);
        if index != 4 {
            mem.index = Some(x.reg_name(index, x.addr_bits));
            mem.scale = scale;
        }
        if (sib & 7) == 5 && md == 0 {
            let (disp, next) = read_i32_at(bytes, pos)?;
            pos = next;
            mem.disp = disp;
        } else {
            mem.base = Some(x.reg_name(base, x.addr_bits));
        }
    } else if x.addr_bits == 64 && rm_low == 5 && md == 0 {
        let (disp, next) = read_i32_at(bytes, pos)?;
        pos = next;
        mem.disp = disp;
        mem.rip = true;
    } else if x.addr_bits == 32 && rm_low == 5 && md == 0 {
        let (disp, next) = read_i32_at(bytes, pos)?;
        pos = next;
        mem.disp = disp;
    } else {
        mem.base = Some(x.reg_name(rm_low | ((x.rex & 1) << 3), x.addr_bits));
    }
    match md {
        1 => {
            let (disp, next) = read_i8_at(bytes, pos)?;
            pos = next;
            mem.disp = disp;
        }
        2 => {
            let (disp, next) = read_i32_at(bytes, pos)?;
            pos = next;
            mem.disp = disp;
        }
        _ => {}
    }
    Some(X86Mod { md, reg, rm: rm_low | ((x.rex & 1) << 3), mem: Some(mem), len: pos - at })
}

fn x86_size_name(size: u32) -> &'static str {
    match size {
        1 => "byte",
        2 => "word",
        4 => "dword",
        8 => "qword",
        _ => "byte",
    }
}

fn x86_mem_operand(mem: &X86Mem, size: u32, next_ip: u64) -> Operand {
    let label = x86_size_name(size);
    if mem.rip {
        let target = (next_ip as i64).wrapping_add(mem.disp) as u64;
        let text = if mem.disp < 0 {
            format!("{label} ptr [rip - 0x{:x}]", mem.disp.unsigned_abs())
        } else {
            format!("{label} ptr [rip + 0x{:x}]", mem.disp)
        };
        return Operand::memory(text, size, Some(target as i64));
    }
    let mut inner = String::new();
    if let Some(base) = &mem.base {
        inner.push_str(base);
    }
    if let Some(index) = &mem.index {
        if !inner.is_empty() {
            inner.push_str(" + ");
        }
        inner.push_str(index);
        inner.push('*');
        inner.push_str(&mem.scale.to_string());
    }
    if mem.disp != 0 || inner.is_empty() {
        if !inner.is_empty() {
            inner.push(' ');
        }
        if mem.disp < 0 {
            inner.push_str(&format!("- 0x{:x}", mem.disp.unsigned_abs()));
        } else {
            inner.push_str(&format!("+ 0x{:x}", mem.disp));
        }
    }
    Operand::memory(format!("{label} ptr [{inner}]"), size, None)
}

fn x86_xmm_operand(x: &X86, index: u8) -> Operand {
    let index = (index & 15) | (((x.rex & 2) << 2) & 8);
    Operand::register(&format!("xmm{index}"), 128)
}

fn x86_reg_operand(x: &X86, index: u8, size: u32) -> Operand {
    Operand::register(&x.reg_name(index, size), size)
}
fn x86_target_operand(next_ip: u64, disp: i64, width: u32) -> Operand {
    let address = (next_ip as i64).wrapping_add(disp) as u64;
    Operand::target(format!("0x{address:x}"), width, address)
}

fn x86_sse_name(x: &X86, second: u8) -> &'static str {
    let packed = x.rep == 0 && x.opsize == 16;
    let scalar = x.rep != 0;
    match second {
        0x10 | 0x11 => {
            if scalar {
                if x.rep == 0xF3 { "movss" } else { "movsd" }
            } else if packed {
                "movupd"
            } else {
                "movups"
            }
        }
        0x12 | 0x13 => {
            if packed { "movlpd" } else { "movlps" }
        }
        0x28 | 0x29 => {
            if packed { "movapd" } else { "movaps" }
        }
        0x2A => {
            if x.rep == 0xF3 {
                "cvtsi2ss"
            } else if x.rep == 0xF2 {
                "cvtsi2sd"
            } else if packed {
                "cvtsi2pd"
            } else {
                "cvtsi2ss"
            }
        }
        0x2C => {
            if x.rep == 0xF3 {
                "cvttss2si"
            } else if x.rep == 0xF2 {
                "cvttsd2si"
            } else if packed {
                "cvttpd2si"
            } else {
                "cvttss2si"
            }
        }
        0x2D => {
            if x.rep == 0xF3 {
                "cvtss2si"
            } else if x.rep == 0xF2 {
                "cvtsd2si"
            } else if packed {
                "cvtpd2si"
            } else {
                "cvtss2si"
            }
        }
        0x2E => {
            if packed { "ucomisd" } else { "ucomiss" }
        }
        0x2F => {
            if packed { "comisd" } else { "comiss" }
        }
        0x51 => {
            if x.rep == 0xF3 {
                "sqrtss"
            } else if x.rep == 0xF2 {
                "sqrtsd"
            } else if packed {
                "sqrtpd"
            } else {
                "sqrtps"
            }
        }
        0x54 => {
            if packed { "andpd" } else { "andps" }
        }
        0x55 => {
            if packed { "andnpd" } else { "andnps" }
        }
        0x56 => {
            if packed { "orpd" } else { "orps" }
        }
        0x57 => {
            if packed { "xorpd" } else { "xorps" }
        }
        0x58 => {
            if packed { "addpd" } else { "addps" }
        }
        0x59 => {
            if packed { "mulpd" } else { "mulps" }
        }
        0x5C => {
            if packed { "subpd" } else { "subps" }
        }
        0x5D => {
            if packed { "minpd" } else { "minps" }
        }
        0x5E => {
            if packed { "divpd" } else { "divps" }
        }
        0x5F => {
            if packed { "maxpd" } else { "maxps" }
        }
        0x6E => {
            if x.rep == 0xF2 {
                "movq"
            } else if packed {
                "movd"
            } else {
                "movd"
            }
        }
        0x7E => {
            if x.rep == 0xF3 {
                "movq"
            } else if packed {
                "movd"
            } else {
                "movq"
            }
        }
        0x6F => {
            if x.rep == 0xF3 {
                "movdqu"
            } else if packed {
                "movdqa"
            } else {
                "movq"
            }
        }
        0x7F => {
            if x.rep == 0xF3 { "movdqu" } else { "movdqa" }
        }
        0xD6 => {
            "movq"
        }
        0xEF => {
            if x.rep == 0xF3 { "pshufd" } else { "pxor" }
        }
        _ => "sse",
    }
}

/// Decodes one x86 instruction at the given offset.
fn x86_one(bytes: &[u8], at: usize, address: u64, bits64: bool) -> Option<(Instruction, usize)> {
    let mut x = X86 { bits64, rex: 0, rex_present: false, opsize: 32, addr_bits: if bits64 { 64 } else { 32 }, rep: 0, lock: false };
    let mut pos = at;
    loop {
        let byte = *bytes.get(pos)?;
        match byte {
            0xF0 => x.lock = true,
            0xF2 | 0xF3 => x.rep = byte,
            0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 => {}
            0x66 => x.opsize = 16,
            0x67 => {
                if bits64 {
                    x.addr_bits = 32;
                }
            }
            _ if bits64 && (0x40..=0x4F).contains(&byte) => {
                x.rex = byte & 0xF;
                x.rex_present = true;
                if x.rex & 8 != 0 {
                    // REX.W widens every general purpose operand to 64 bits.
                    x.opsize = 64;
                }
                pos += 1;
                break;
            }
            _ => break,
        }
        pos += 1;
        if pos - at > 15 {
            return None;
        }
    }
    let opcode = *bytes.get(pos)?;
    pos += 1;
    let mut operands: Vec<Operand> = Vec::new();
    let mut rip_pending: Option<(usize, X86Mem)> = None;
    let mut mnemonic = String::new();
    let mut flow = Flow::Normal;
    macro_rules! operand_of {
        ($parsed:expr, $size:expr) => {{
            match $parsed.mem.clone() {
                Some(mem) => {
                    let operand = x86_mem_operand(&mem, $size, 0);
                    let index = operands.len();
                    operands.push(operand.clone());
                    if mem.rip {
                        rip_pending = Some((index, mem.clone()));
                    }
                    operand
                }
                None => {
                    let operand = x86_reg_operand(&x, $parsed.rm, $size);
                    operands.push(operand.clone());
                    operand
                }
            }
        }};
    }
    macro_rules! reg_of {
        ($parsed:expr, $size:expr) => {{
            let operand = x86_reg_operand(&x, $parsed.reg, $size);
            operands.push(operand.clone());
            operand
        }};
    }
    match opcode {
        0x0F => {
            let second = *bytes.get(pos)?;
            pos += 1;
            match second {
                0x05 => {
                    mnemonic = "syscall".to_string();
                    flow = Flow::Trap;
                }
                0x0B => {
                    mnemonic = "ud2".to_string();
                    flow = Flow::Trap;
                }
                0x06 => mnemonic = "clts".to_string(),
                0x07 => {
                    mnemonic = "sysret".to_string();
                    flow = Flow::Return;
                }
                0x0E => mnemonic = "femms".to_string(),
                0x30 => {
                    mnemonic = "wrmsr".to_string();
                    flow = Flow::Trap;
                }
                0x31 => mnemonic = "rdtsc".to_string(),
                0x32 => mnemonic = "rdmsr".to_string(),
                0x33 => mnemonic = "rdpmc".to_string(),
                0x34 => {
                    mnemonic = "sysenter".to_string();
                    flow = Flow::Trap;
                }
                0x35 => {
                    mnemonic = "sysexit".to_string();
                    flow = Flow::Trap;
                }
                0xA2 => mnemonic = "cpuid".to_string(),
                0x0D | 0x18..=0x1F => {
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    mnemonic = if second == 0x0D { "prefetch".to_string() } else { "nop".to_string() };
                }
                0x80..=0x8F => {
                    let (disp, next) = read_i32_at(bytes, pos)?;
                    pos = next;
                    let next_ip = address + (pos - at) as u64;
                    mnemonic = format!("j{}", X86_CONDITIONS[(second & 0xF) as usize]);
                    flow = Flow::ConditionalBranch;
                    operands.push(x86_target_operand(next_ip, disp, 32));
                }
                0x90..=0x9F => {
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    mnemonic = format!("set{}", X86_CONDITIONS[(second & 0xF) as usize]);
                    operand_of!(parsed, 8);
                }
                0x40..=0x4F => {
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    mnemonic = format!("cmov{}", X86_CONDITIONS[(second & 0xF) as usize]);
                    reg_of!(parsed, x.opsize);
                    operand_of!(parsed, x.opsize);
                }
                0xAF => {
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    mnemonic = "imul".to_string();
                    reg_of!(parsed, x.opsize);
                    operand_of!(parsed, x.opsize);
                }
                0xB6 | 0xB7 => {
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    let source_size = if second == 0xB6 { 8 } else { 16 };
                    mnemonic = "movzx".to_string();
                    reg_of!(parsed, x.opsize);
                    operand_of!(parsed, source_size);
                }
                0xBE | 0xBF => {
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    let source_size = if second == 0xBE { 8 } else { 16 };
                    mnemonic = "movsx".to_string();
                    reg_of!(parsed, x.opsize);
                    operand_of!(parsed, source_size);
                }
                0xBC => {
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    mnemonic = "bsf".to_string();
                    reg_of!(parsed, x.opsize);
                    operand_of!(parsed, x.opsize);
                }
                0xBD => {
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    mnemonic = "bsr".to_string();
                    reg_of!(parsed, x.opsize);
                    operand_of!(parsed, x.opsize);
                }
                0xB8 => {
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    mnemonic = "popcnt".to_string();
                    reg_of!(parsed, x.opsize);
                    operand_of!(parsed, x.opsize);
                }
                0xB0 | 0xB1 => {
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    mnemonic = "cmpxchg".to_string();
                    let size = if second == 0xB0 { 8 } else { x.opsize };
                    operand_of!(parsed, size);
                    reg_of!(parsed, size);
                }
                0xC0 | 0xC1 => {
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    mnemonic = "xadd".to_string();
                    let size = if second == 0xC0 { 8 } else { x.opsize };
                    operand_of!(parsed, size);
                    reg_of!(parsed, size);
                }
                0xC8..=0xCF => {
                    mnemonic = "bswap".to_string();
                    operands.push(x86_reg_operand(&x, second & 7, x.opsize));
                }
                0xA3 | 0xAB | 0xB3 | 0xBB => {
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    mnemonic = match second {
                        0xA3 => "bt",
                        0xAB => "bts",
                        0xB3 => "btr",
                        _ => "btc",
                    }
                    .to_string();
                    operand_of!(parsed, x.opsize);
                    reg_of!(parsed, x.opsize);
                }
                0x10 | 0x11 | 0x12 | 0x13 | 0x28 | 0x29 | 0x2A | 0x2C | 0x2D | 0x2E | 0x2F | 0x51 | 0x54 | 0x55 | 0x56 | 0x57 | 0x58 | 0x59 | 0x5C | 0x5D | 0x5E | 0x5F | 0x6E | 0x7E | 0x6F | 0x7F | 0xD6 | 0xEF => {
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    mnemonic = x86_sse_name(&x, second).to_string();
                    if second == 0x11 || second == 0x29 || second == 0x7F || second == 0x13 {
                        operand_of!(parsed, 128);
                        operands.push(x86_xmm_operand(&x, parsed.reg));
                    } else {
                        operands.push(x86_xmm_operand(&x, parsed.reg));
                        operand_of!(parsed, 128);
                    }
                }
                0x38 | 0x3A => return None,
                _ => return None,
            }
        }
        0x27 | 0x2F | 0x37 | 0x3F => return None,
        0x00..=0x3F => {
            let name = X86_ARITH[((opcode >> 3) & 7) as usize];
            let form = opcode & 7;
            match form {
                0 | 1 | 2 | 3 => {
                    let size = if form % 2 == 1 { x.opsize } else { 8 };
                    let parsed = x86_modrm(&x, bytes, pos)?;
                    pos += parsed.len;
                    mnemonic = name.to_string();
                    if form <= 1 {
                        operand_of!(parsed, size);
                        reg_of!(parsed, size);
                    } else {
                        reg_of!(parsed, size);
                        operand_of!(parsed, size);
                    }
                }
                4 => {
                    let (value, next) = read_u8_at(bytes, pos)?;
                    pos = next;
                    mnemonic = name.to_string();
                    operands.push(x86_reg_operand(&x, 0, 8));
                    operands.push(Operand::immediate(value as i64, 8, false));
                }
                5 => {
                    let size = x.opsize;
                    let (value, next) = if size == 16 { read_u16_at(bytes, pos)? } else { read_u32_at(bytes, pos)? };
                    pos = next;
                    mnemonic = name.to_string();
                    operands.push(x86_reg_operand(&x, 0, size));
                    operands.push(Operand::immediate(value as i64, size, false));
                }
                _ => return None,
            }
        }
        0x40..=0x47 => {
            mnemonic = "inc".to_string();
            operands.push(x86_reg_operand(&x, opcode & 7, 32));
        }
        0x48..=0x4F => {
            mnemonic = "dec".to_string();
            operands.push(x86_reg_operand(&x, opcode & 7, 32));
        }
        0x50..=0x57 => {
            mnemonic = "push".to_string();
            operands.push(x86_reg_operand(&x, opcode & 7, if bits64 { 64 } else { 32 }));
        }
        0x58..=0x5F => {
            mnemonic = "pop".to_string();
            operands.push(x86_reg_operand(&x, opcode & 7, if bits64 { 64 } else { 32 }));
        }
        0x60 | 0x61 => {
            mnemonic = if opcode == 0x60 { "pusha".to_string() } else { "popa".to_string() };
        }
        0x63 => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            if bits64 {
                mnemonic = "movsxd".to_string();
                reg_of!(parsed, 64);
                operand_of!(parsed, 32);
            } else {
                mnemonic = "arpl".to_string();
                operand_of!(parsed, 16);
                reg_of!(parsed, 16);
            }
        }
        0x68 => {
            let (value, next) = read_u32_at(bytes, pos)?;
            pos = next;
            mnemonic = "push".to_string();
            operands.push(Operand::immediate(value as i64, if bits64 { 64 } else { 32 }, true));
        }
        0x6A => {
            let (value, next) = read_i8_at(bytes, pos)?;
            pos = next;
            mnemonic = "push".to_string();
            operands.push(Operand::immediate(value, if bits64 { 64 } else { 32 }, true));
        }
        0x69 | 0x6B => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            mnemonic = "imul".to_string();
            reg_of!(parsed, x.opsize);
            operand_of!(parsed, x.opsize);
            let (value, next) = if opcode == 0x6B { read_i8_at(bytes, pos)? } else { read_i32_at(bytes, pos)? };
            pos = next;
            operands.push(Operand::immediate(value, if opcode == 0x6B { x.opsize } else { 32 }, opcode == 0x6B));
        }
        0x70..=0x7F => {
            let (disp, next) = read_i8_at(bytes, pos)?;
            pos = next;
            let next_ip = address + (pos - at) as u64;
            mnemonic = format!("j{}", X86_CONDITIONS[(opcode & 0xF) as usize]);
            flow = Flow::ConditionalBranch;
            operands.push(x86_target_operand(next_ip, disp, 32));
        }
        0x80 | 0x81 | 0x83 => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            mnemonic = X86_GROUP1[((parsed.reg & 7) as usize)].to_string();
            let size = if opcode == 0x80 { 8 } else { x.operand_size() };
            operand_of!(parsed, size);
            let (value, next) = if opcode == 0x81 { read_u32_at(bytes, pos)? } else { read_u8_at(bytes, pos)? };
            pos = next;
            let signed = opcode != 0x81;
            let width = if opcode == 0x81 { 32 } else { size };
            let immediate = if signed { value as u8 as i8 as i64 } else { value as i64 };
            operands.push(Operand::immediate(immediate, width, signed));
        }
        0x84 | 0x85 => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            mnemonic = "test".to_string();
            let size = if opcode == 0x84 { 8 } else { x.opsize };
            operand_of!(parsed, size);
            reg_of!(parsed, size);
        }
        0x86 | 0x87 => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            mnemonic = "xchg".to_string();
            let size = if opcode == 0x86 { 8 } else { x.opsize };
            operand_of!(parsed, size);
            reg_of!(parsed, size);
        }
        0x88 | 0x89 => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            mnemonic = "mov".to_string();
            let size = if opcode == 0x88 { 8 } else { x.opsize };
            operand_of!(parsed, size);
            reg_of!(parsed, size);
        }
        0x8A | 0x8B => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            mnemonic = "mov".to_string();
            let size = if opcode == 0x8A { 8 } else { x.opsize };
            reg_of!(parsed, size);
            operand_of!(parsed, size);
        }
        0x8D => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            mnemonic = "lea".to_string();
            reg_of!(parsed, x.opsize);
            operand_of!(parsed, x.addr_bits);
        }
        0x8F => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            mnemonic = "pop".to_string();
            operand_of!(parsed, x.opsize);
        }
        0x90 => {
            mnemonic = if x.rep == 0xF3 { "pause".to_string() } else { "nop".to_string() };
        }
        0x98 => mnemonic = if bits64 { "cdqe".to_string() } else if x.opsize == 16 { "cbw".to_string() } else { "cwde".to_string() },
        0x99 => mnemonic = if bits64 { "cqo".to_string() } else if x.opsize == 16 { "cwd".to_string() } else { "cdq".to_string() },
        0x9C | 0x9D => mnemonic = if opcode == 0x9C { "pushf".to_string() } else { "popf".to_string() },
        0xA0 | 0xA1 | 0xA2 | 0xA3 => {
            let size = if opcode & 1 == 1 { x.opsize } else { 8 };
            let (value, next) = if bits64 { read_u64_at(bytes, pos)? } else { read_u32_at(bytes, pos)? };
            pos = next;
            mnemonic = "mov".to_string();
            let memory = Operand::memory(format!("{} ptr [0x{value:x}]", x86_size_name(size)), size, Some(value as i64));
            let register = x86_reg_operand(&x, 0, size);
            if opcode < 0xA2 {
                operands.push(register);
                operands.push(memory);
            } else {
                operands.push(memory);
                operands.push(register);
            }
        }
        0xA4 | 0xA5 => {
            mnemonic = "movs".to_string();
        }
        0xA8 | 0xA9 => {
            let size = if opcode == 0xA8 { 8 } else { x.opsize };
            let (value, next) = if size == 8 { read_u8_at(bytes, pos)? } else { read_u32_at(bytes, pos)? };
            pos = next;
            mnemonic = "test".to_string();
            operands.push(x86_reg_operand(&x, 0, size));
            operands.push(Operand::immediate(value as i64, size, false));
        }
        0xB0..=0xB7 => {
            mnemonic = "mov".to_string();
            operands.push(x86_reg_operand(&x, opcode & 7, 8));
            let (value, next) = read_u8_at(bytes, pos)?;
            pos = next;
            operands.push(Operand::immediate(value as i64, 8, false));
        }
        0xB8..=0xBF => {
            mnemonic = "mov".to_string();
            let size = if x.wide() { 64 } else { x.opsize };
            operands.push(x86_reg_operand(&x, opcode & 7, size));
            let (value, next) = match size {
                64 => read_u64_at(bytes, pos)?,
                16 => read_u16_at(bytes, pos)?,
                _ => read_u32_at(bytes, pos)?,
            };
            pos = next;
            operands.push(Operand::immediate(value as i64, size, false));
        }
        0xC0 | 0xC1 => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            mnemonic = X86_GROUP2[(parsed.reg & 7) as usize].to_string();
            let size = if opcode == 0xC0 { 8 } else { x.operand_size() };
            operand_of!(parsed, size);
            let (value, next) = read_u8_at(bytes, pos)?;
            pos = next;
            operands.push(Operand::immediate(value as i64, 8, false));
        }
        0xC2 => {
            let (value, next) = read_u16_at(bytes, pos)?;
            pos = next;
            mnemonic = "ret".to_string();
            flow = Flow::Return;
            operands.push(Operand::immediate(value as i64, 16, false));
        }
        0xC3 => {
            mnemonic = "ret".to_string();
            flow = Flow::Return;
        }
        0xC6 | 0xC7 => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            mnemonic = "mov".to_string();
            let size = if opcode == 0xC6 { 8 } else { x.opsize };
            operand_of!(parsed, size);
            let (value, next) = if opcode == 0xC6 { read_u8_at(bytes, pos)? } else { read_u32_at(bytes, pos)? };
            pos = next;
            operands.push(Operand::immediate(value as i64, size, false));
        }
        0xC9 => mnemonic = "leave".to_string(),
        0xCC => {
            mnemonic = "int3".to_string();
            flow = Flow::Trap;
        }
        0xCD => {
            let (value, next) = read_u8_at(bytes, pos)?;
            pos = next;
            mnemonic = "int".to_string();
            flow = Flow::Trap;
            operands.push(Operand::immediate(value as i64, 8, false));
        }
        0xD0..=0xD3 => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            mnemonic = X86_GROUP2[(parsed.reg & 7) as usize].to_string();
            let size = if opcode & 1 == 1 { x.opsize } else { 8 };
            operand_of!(parsed, size);
            if opcode >= 0xD2 {
                operands.push(x86_reg_operand(&x, 1, 8));
            } else {
                operands.push(Operand::immediate(1, 8, false));
            }
        }
        0xE0..=0xE3 => {
            let (disp, next) = read_i8_at(bytes, pos)?;
            pos = next;
            let next_ip = address + (pos - at) as u64;
            mnemonic = match opcode {
                0xE0 => "loopne",
                0xE1 => "loope",
                0xE2 => "loop",
                _ => "jecxz",
            }
            .to_string();
            flow = Flow::ConditionalBranch;
            operands.push(x86_target_operand(next_ip, disp, 32));
        }
        0xE8 => {
            let (disp, next) = read_i32_at(bytes, pos)?;
            pos = next;
            let next_ip = address + (pos - at) as u64;
            mnemonic = "call".to_string();
            flow = Flow::Call;
            operands.push(x86_target_operand(next_ip, disp, 32));
        }
        0xE9 => {
            let (disp, next) = read_i32_at(bytes, pos)?;
            pos = next;
            let next_ip = address + (pos - at) as u64;
            mnemonic = "jmp".to_string();
            flow = Flow::Branch;
            operands.push(x86_target_operand(next_ip, disp, 32));
        }
        0xEB => {
            let (disp, next) = read_i8_at(bytes, pos)?;
            pos = next;
            let next_ip = address + (pos - at) as u64;
            mnemonic = "jmp".to_string();
            flow = Flow::Branch;
            operands.push(x86_target_operand(next_ip, disp, 32));
        }
        0xF4 => {
            mnemonic = "hlt".to_string();
            flow = Flow::Trap;
        }
        0xF5 => mnemonic = "cmc".to_string(),
        0xF6 | 0xF7 => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            let size = if opcode == 0xF6 { 8 } else { x.opsize };
            mnemonic = match parsed.reg & 7 {
                0 => "test",
                1 => "test",
                2 => "not",
                3 => "neg",
                4 => "mul",
                5 => "imul",
                6 => "div",
                _ => "idiv",
            }
            .to_string();
            operand_of!(parsed, size);
            if (parsed.reg & 7) <= 1 {
                let (value, next) = if size == 8 { read_u8_at(bytes, pos)? } else { read_u32_at(bytes, pos)? };
                pos = next;
                operands.push(Operand::immediate(value as i64, size, false));
            }
        }
        0xF8 | 0xF9 | 0xFC | 0xFD | 0xFA | 0xFB => {
            mnemonic = match opcode {
                0xF8 => "clc",
                0xF9 => "stc",
                0xFC => "cld",
                0xFD => "std",
                0xFA => "cli",
                _ => "sti",
            }
            .to_string();
        }
        0xFE | 0xFF => {
            let parsed = x86_modrm(&x, bytes, pos)?;
            pos += parsed.len;
            let size = if opcode == 0xFE { 8 } else { x.opsize };
            let group = parsed.reg & 7;
            mnemonic = match (opcode, group) {
                (0xFE, 0) => "inc",
                (0xFE, 1) => "dec",
                (0xFF, 0) => "inc",
                (0xFF, 1) => "dec",
                (0xFF, 2) | (0xFF, 3) => "call",
                (0xFF, 4) | (0xFF, 5) => "jmp",
                (0xFF, 6) => "push",
                _ => "invalid-group",
            }
            .to_string();
            flow = match (opcode, group) {
                (0xFF, 2) | (0xFF, 3) => Flow::Indirect,
                (0xFF, 4) | (0xFF, 5) => Flow::Indirect,
                _ => Flow::Normal,
            };
            operand_of!(parsed, size);
        }
        _ => return None,
    }
    let length = (pos - at) as u32;
    if let Some((index, mem)) = &rip_pending {
        let next_ip = address + length as u64;
        let size = operands[*index].width;
        operands[*index] = x86_mem_operand(mem, size, next_ip);
    }
    let instruction = Instruction { address, length, mnemonic, operands, flow, reason: None };
    Some((instruction, length as usize))
}
// ---------------------------------------------------------------- ARM32 (A32)
const ARM_CONDITIONS: [&str; 16] = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "", "nv"];
const ARM_DP: [&str; 16] = ["and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq", "cmp", "cmn", "orr", "mov", "bic", "mvn"];
const ARM_DP_IMM: [&str; 16] = ["and", "bic", "orr", "orn", "eor", "reserved", "tst", "teq", "mov", "cmn", "add", "sub", "rsb", "adc", "sbc", "rsc"];

fn arm_register(index: u32) -> String {
    match index {
        13 => "sp".to_string(),
        14 => "lr".to_string(),
        15 => "pc".to_string(),
        _ => format!("r{index}"),
    }
}

fn arm_shift_name(kind: u32) -> &'static str {
    match kind {
        0 => "lsl",
        1 => "lsr",
        2 => "asr",
        _ => "ror",
    }
}

fn arm_condition_suffix(word: u32) -> String {
    let condition = ARM_CONDITIONS[((word >> 28) & 0xF) as usize];
    if condition.is_empty() {
        String::new()
    } else {
        condition.to_string()
    }
}

fn arm_register_list(mask: u32) -> Vec<String> {
    (0..16).filter(|index| mask & (1 << index) != 0).map(|index| arm_register(index)).collect()
}

/// Decodes one ARM32 (A32) instruction.
fn arm32_one(bytes: &[u8], at: usize, address: u64) -> Option<(Instruction, usize)> {
    let word = u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?);
    let suffix = arm_condition_suffix(word);
    let mut mnemonic = String::new();
    let mut operands: Vec<Operand> = Vec::new();
    let mut flow = Flow::Normal;
    let rd = (word >> 12) & 0xF;
    let rn = (word >> 16) & 0xF;
    if (word & 0x0FB00FFF) == 0x010F0000 {
        mnemonic = format!("mrs{suffix}");
        operands.push(Operand::register(&arm_register(rd), 32));
        operands.push(Operand::register(&format!("p{}", (word >> 22) & 1), 32));
    } else if (word & 0x0FB0FFFF) == 0x0120F000 {
        mnemonic = format!("msr{suffix}");
        operands.push(Operand::register(&format!("p{}", (word >> 22) & 1), 32));
        operands.push(Operand::register(&arm_register(rn), 32));
    } else if (word & 0x0FF00000) == 0x03000000 {
        let value = (((word >> 16) & 0xF) << 12) | (word & 0xFFF);
        mnemonic = format!("movw{suffix}");
        operands.push(Operand::register(&arm_register(rd), 32));
        operands.push(Operand::immediate(value as i64, 32, false));
    } else if (word & 0x0FF00000) == 0x03400000 {
        let value = (((word >> 16) & 0xF) << 12) | (word & 0xFFF);
        mnemonic = format!("movt{suffix}");
        operands.push(Operand::register(&arm_register(rd), 32));
        operands.push(Operand::immediate(value as i64, 32, false));
    } else if (word & 0x0FFFFFF0) == 0x012FFF10 {
        mnemonic = format!("bx{suffix}");
        operands.push(Operand::register(&arm_register(rn), 32));
        flow = Flow::Indirect;
    } else if (word & 0x0FFFFFF0) == 0x012FFF30 {
        mnemonic = format!("blx{suffix}");
        operands.push(Operand::register(&arm_register(rn), 32));
        flow = Flow::Indirect;
    } else if (word & 0x0FFF0FF0) == 0x016F0F10 {
        mnemonic = format!("clz{suffix}");
        operands.push(Operand::register(&arm_register(rd), 32));
        operands.push(Operand::register(&arm_register(rn), 32));
    } else if (word & 0x0FC000F0) == 0x00000090 {
        let accumulate = (word >> 21) & 1 == 1;
        let rm = (word >> 16) & 0xF;
        let ra = (word >> 12) & 0xF;
        mnemonic = format!("{}{suffix}", if accumulate { "mla" } else { "mul" });
        operands.push(Operand::register(&arm_register(rd), 32));
        operands.push(Operand::register(&arm_register(rn), 32));
        operands.push(Operand::register(&arm_register(rm), 32));
        if accumulate {
            operands.push(Operand::register(&arm_register(ra), 32));
        }
    } else if (word & 0x0E000000) == 0x0A000000 {
        let offset = (word & 0x00FFFFFF) as i32 * 4;
        let target = address.wrapping_add(8).wrapping_add(offset as u32 as u64);
        let link = (word >> 24) & 1 == 1;
        mnemonic = format!("{}{suffix}", if link { "bl" } else { "b" });
        operands.push(Operand::target(format!("0x{target:x}"), 32, target));
        flow = if link { Flow::Call } else { Flow::Branch };
    } else if (word & 0x0E000000) == 0x0E000000 {
        if (word >> 23) & 1 == 1 {
            let offset = (word & 0x00FFFFFF) as i32 * 4 + 2;
            let target = address.wrapping_add(8).wrapping_add(offset as u32 as u64);
            mnemonic = format!("blx{suffix}");
            operands.push(Operand::target(format!("0x{target:x}"), 32, target));
            flow = Flow::Call;
        } else {
            mnemonic = format!("svc{suffix}");
            operands.push(Operand::immediate((word & 0x00FFFFFF) as i64, 24, false));
            flow = Flow::Trap;
        }
    } else if (word & 0x0E000000) == 0x04000000 {
        // Load and store of a word or byte with an immediate offset.
        let load = (word >> 20) & 1 == 1;
        let byte = (word >> 22) & 1 == 1;
        let pre = (word >> 24) & 1 == 1;
        let up = (word >> 23) & 1 == 1;
        let writeback = (word >> 21) & 1 == 1;
        let size = if byte { 8 } else { 32 };
        let offset = (word & 0xFFF) as i64;
        mnemonic = format!("{}{suffix}", if load { "ldr" } else { "str" });
        operands.push(Operand::register(&arm_register(rd), 32));
        let mut text = format!("[{}", arm_register(rn));
        if offset != 0 {
            if up {
                text.push_str(&format!(", #{offset}"));
            } else {
                text.push_str(&format!(", #-{offset}"));
            }
        }
        if pre {
            text.push(']');
        }
        text.push(']');
        let _ = writeback;
        operands.push(Operand::memory(text, size, None));
    } else if (word & 0x0E000000) == 0x08000000 {
        // Load and store of a halfword or a signed byte.
        let load = (word >> 20) & 1 == 1;
        let signed = (word >> 8) & 1 == 1;
        let byte = (word >> 5) & 1 == 1;
        let name = if load {
            if byte {
                if signed { "ldrsb" } else { "ldrsh" }
            } else {
                "ldrh"
            }
        } else if byte {
            "strb"
        } else {
            "strh"
        };
        mnemonic = format!("{name}{suffix}");
        operands.push(Operand::register(&arm_register(rd), 32));
        let offset = (((word & 0xF) << 4) | ((word >> 4) & 0xF)) as i64;
        operands.push(Operand::memory(format!("[{}, #{}]", arm_register(rn), offset), 16, None));
    } else if (word & 0x0E400000) == 0x04000000 {
        // Load and store multiple.
        let load = (word >> 20) & 1 == 1;
        let registers = word & 0xFFFF;
        mnemonic = format!("{}{suffix}", if load { "ldm" } else { "stm" });
        operands.push(Operand::register(&arm_register(rn), 32));
        operands.push(Operand::immediate(registers as i64, 16, false));
        let _ = arm_register_list(registers);
    } else if (word & 0x0E000000) == 0x0C000000 {
        return None;
    } else if (word & 0x0C000000) == 0x00000000 {
        // Data processing, register or immediate operand.
        let immediate = (word >> 25) & 1 == 1;
        let set_flags = (word >> 20) & 1 == 1;
        let opcode = if immediate { (word >> 20) & 0xF } else { (word >> 21) & 0xF };
        let name = if immediate { ARM_DP_IMM[opcode as usize] } else { ARM_DP[opcode as usize] };
        if name == "reserved" {
            return None;
        }
        let compares = matches!(name, "tst" | "teq" | "cmp" | "cmn");
        let mut text = name.to_string();
        if set_flags && !immediate && !compares {
            text.push('s');
        }
        mnemonic = format!("{text}{suffix}");
        if immediate {
            let value = if (word >> 24) & 1 == 1 {
                let imm8 = word & 0xFF;
                let rotate = ((word >> 8) & 0xF) * 2;
                if rotate == 0 { imm8 } else { imm8.rotate_right(rotate) }
            } else {
                word & 0xFFF
            };
            if !compares {
                operands.push(Operand::register(&arm_register(rd), 32));
            }
            operands.push(Operand::register(&arm_register(rn), 32));
            operands.push(Operand::immediate(value as i64, 32, false));
        } else {
            let rm = word & 0xF;
            let shift_kind = (word >> 5) & 3;
            let register_shift = (word >> 4) & 1 == 1;
            let amount = if register_shift { (word >> 8) & 0x1F } else { (word >> 7) & 0x1F };
            if !compares {
                operands.push(Operand::register(&arm_register(rd), 32));
            }
            operands.push(Operand::register(&arm_register(rn), 32));
            if amount == 0 && shift_kind == 0 {
                operands.push(Operand::register(&arm_register(rm), 32));
            } else {
                operands.push(Operand::register(&arm_register(rm), 32));
                operands.push(Operand::immediate(amount as i64, 32, false));
            }
        }
    } else {
        return None;
    }
    let instruction = Instruction { address, length: 4, mnemonic, operands, flow, reason: None };
    Some((instruction, 4))
}
// ---------------------------------------------------------------- Thumb / Thumb-2
const THUMB_CONDITIONS: [&str; 16] = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"];
const THUMB_DP: [&str; 16] = ["and", "eor", "lsl", "lsr", "asr", "adc", "sbc", "ror", "tst", "rsb", "cmp", "cmn", "orr", "mul", "bic", "mvn"];
const THUMB_DP2: [&str; 32] = [
    "and", "bic", "orr", "orn", "eor", "reserved", "tst", "teq", "mov", "cmn", "add", "sub", "rsb", "adc", "sbc", "rsc",
    "and", "bic", "orr", "orn", "eor", "reserved", "tst", "teq", "mov", "cmn", "add", "sub", "rsb", "adc", "sbc", "rsc",
];

fn thumb_register(index: u16) -> String {
    match index {
        13 => "sp".to_string(),
        14 => "lr".to_string(),
        15 => "pc".to_string(),
        _ => format!("r{index}"),
    }
}

/// Expands the Thumb-2 modified immediate encoding.
fn thumb_expand_immediate(i: u16, imm3: u16, imm8: u16) -> u32 {
    if imm3 != 0 {
        let value = ((imm8 as u32) << 16) | ((imm3 as u32) << 12) | (0x80u32 << 24);
        if i != 0 {
            value.rotate_right(8)
        } else {
            value
        }
    } else if imm8 & 0x80 == 0 {
        imm8 as u32
    } else if imm8 & 0x40 == 0 {
        ((imm8 as u32) & 0x3F) << 24
    } else {
        ((imm8 as u32) << 24) | ((imm8 as u32) << 16) | ((imm8 as u32) << 8) | imm8 as u32
    }
}

fn thumb_two_one(bytes: &[u8], at: usize, address: u64) -> Option<(Instruction, usize)> {
    let first = u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
    let second = u16::from_le_bytes(bytes.get(at + 2..at + 4)?.try_into().ok()?);
    let mut mnemonic = String::new();
    let mut operands: Vec<Operand> = Vec::new();
    let mut flow = Flow::Normal;
    // Branches with a 21-bit or 25-bit displacement.
    if (first >> 11) == 0b11110 && (second >> 11) == 0b11111 {
        let s = ((first >> 10) & 1) as u32;
        let imm10 = (first & 0x3FF) as u32;
        let j1 = ((second >> 13) & 1) as u32;
        let j2 = ((second >> 11) & 1) as u32;
        let imm11 = (second & 0x7FF) as u32;
        let i1 = 1u32 ^ (j1 ^ s);
        let i2 = 1u32 ^ (j2 ^ s);
        let offset = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
        let target = address.wrapping_add(4).wrapping_add(offset as u32 as u64);
        mnemonic = if j1 == 0 { "blx".to_string() } else { "bl".to_string() };
        operands.push(Operand::target(format!("0x{target:x}"), 32, target));
        flow = Flow::Call;
    } else if (first >> 11) == 0b11110 && (second >> 11) == 0b11110 {
        let s = ((first >> 10) & 1) as u32;
        let j1 = ((second >> 13) & 1) as u32;
        let j2 = ((second >> 11) & 1) as u32;
        let imm10 = (first & 0x3FF) as u32;
        let imm11 = (second & 0x7FF) as u32;
        let i1 = 1u32 ^ (j1 ^ s);
        let i2 = 1u32 ^ (j2 ^ s);
        let offset = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
        let target = address.wrapping_add(4).wrapping_add(offset as u32 as u64);
        mnemonic = "b.w".to_string();
        operands.push(Operand::target(format!("0x{target:x}"), 32, target));
        flow = Flow::Branch;
    } else if (first >> 11) == 0b11110 && (first & 0x7C00) == 0x2400 {
        // MOVW and MOVT.
        let i = (first >> 10) & 1;
        let imm4 = first & 0xF;
        let imm3 = (second >> 12) & 7;
        let rd = (second >> 8) & 0xF;
        let imm8 = second & 0xFF;
        let value = ((imm4 << 12) | (i << 11) | (imm3 << 8) | imm8) as u32;
        let top = (first >> 4) & 1 == 1;
        mnemonic = if top { "movt".to_string() } else { "movw".to_string() };
        operands.push(Operand::register(&thumb_register(rd), 32));
        operands.push(Operand::immediate(value as i64, 32, false));
    } else if (first >> 11) == 0b11110 && (first & 0x0200) == 0 && (second & 0x8000) == 0 {
        // Data processing with a modified immediate.
        let i = (first >> 10) & 1;
        let op = (first >> 5) & 0xF;
        let set_flags = (first >> 4) & 1 == 1;
        let rn = first & 0xF;
        let rd = (second >> 8) & 0xF;
        let imm3 = (second >> 12) & 7;
        let imm8 = second & 0xFF;
        let value = thumb_expand_immediate(i, imm3, imm8);
        let name = THUMB_DP2[op as usize];
        if name == "reserved" {
            return None;
        }
        let compares = matches!(name, "tst" | "teq" | "cmp" | "cmn");
        mnemonic = name.to_string();
        if compares {
            mnemonic = match op {
                0 => "tst",
                4 => "teq",
                8 => "cmn",
                _ => "cmp",
            }
            .to_string();
        } else if set_flags && !matches!(name, "mov") {
            mnemonic.push('s');
        }
        if !compares {
            operands.push(Operand::register(&thumb_register(rd), 32));
        }
        operands.push(Operand::register(&thumb_register(rn), 32));
        operands.push(Operand::immediate(value as i64, 32, false));
    } else if (first & 0xFE00) == 0xF800 && (second & 0x8000) == 0 {
        // Load and store with a 12-bit immediate offset.
        let load = (first >> 4) & 1 == 1;
        let size = (first >> 5) & 3;
        let rn = first & 0xF;
        let rt = (second >> 12) & 0xF;
        let offset = ((second & 0xFFF) as i64) * (1i64 << size);
        let data_width = 8u32 << size;
        let suffix = match size { 0 => "b", 1 => "h", _ => "" };
        mnemonic = format!("{}{}", if load { "ldr" } else { "str" }, suffix);
        operands.push(Operand::register(&thumb_register(rt), data_width));
        operands.push(Operand::memory(format!("[{}, #{}]", thumb_register(rn), offset), data_width, None));
    } else if (first & 0xFF7F) == 0xF85F {
        // Load literal.
        let rt = (first >> 12) & 0xF;
        let offset = ((second & 0xFFF) as i64) * 4;
        let target = address.wrapping_add(4).wrapping_add(offset as u64);
        mnemonic = "ldr".to_string();
        operands.push(Operand::register(&thumb_register(rt), 32));
        operands.push(Operand::memory(format!("[pc, #{}]", offset), 32, Some(target as i64)));
    } else if (first & 0xFE40) == 0xE800 {
        // Load and store multiple, including the wide push and pop forms.
        let load = (first >> 4) & 1 == 1;
        let writeback = (first >> 5) & 1 == 1;
        let rn = first & 0xF;
        let registers = second;
        let list = (0..16).filter(|index| registers & (1 << index) != 0).map(|index| thumb_register(index)).collect::<Vec<_>>();
        mnemonic = if load { "ldm".to_string() } else { "stm".to_string() };
        if rn == 13 && writeback {
            mnemonic = if load { "pop".to_string() } else { "push".to_string() };
        }
        operands.push(Operand::register(&thumb_register(rn), 32));
        operands.push(Operand::immediate(registers as i64, 16, false));
        let _ = list;
    } else {
        return None;
    }
    let instruction = Instruction { address, length: 4, mnemonic, operands, flow, reason: None };
    Some((instruction, 4))
}

/// Decodes one Thumb instruction, including the Thumb-2 32-bit forms.
fn thumb_one(bytes: &[u8], at: usize, address: u64) -> Option<(Instruction, usize)> {
    let half = u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
    if (half >> 11) == 0b11101 || (half >> 11) == 0b11110 || (half >> 11) == 0b11111 {
        return thumb_two_one(bytes, at, address);
    }
    let mut mnemonic = String::new();
    let mut operands: Vec<Operand> = Vec::new();
    let mut flow = Flow::Normal;
    let top = half >> 11;
    match top {
        0b00000 | 0b00001 | 0b00010 => {
            let name = match top {
                0b00000 => "lsl",
                0b00001 => "lsr",
                _ => "asr",
            };
            let amount = (half >> 6) & 0x1F;
            let rm = (half >> 3) & 7;
            let rd = half & 7;
            mnemonic = name.to_string();
            operands.push(Operand::register(&thumb_register(rd), 32));
            operands.push(Operand::register(&thumb_register(rm), 32));
            operands.push(Operand::immediate(amount as i64, 32, false));
        }
        0b00011 | 0b00100 | 0b00101 | 0b00110 | 0b00111 => {
            if (half >> 12) == 0b0001 {
                let subtract = (half >> 9) & 1 == 1;
                let immediate = (half >> 10) & 1 == 1;
                let rn = (half >> 3) & 7;
                let rd = half & 7;
                mnemonic = format!("{}", if subtract { "sub" } else { "add" });
                operands.push(Operand::register(&thumb_register(rd), 32));
                operands.push(Operand::register(&thumb_register(rn), 32));
                if immediate {
                    operands.push(Operand::immediate(((half >> 6) & 7) as i64, 32, false));
                } else {
                    operands.push(Operand::register(&thumb_register((half >> 6) & 7), 32));
                }
            } else {
                let name = match (half >> 11) & 3 {
                    0 => "mov",
                    1 => "cmp",
                    2 => "add",
                    _ => "sub",
                };
                let rd = (half >> 8) & 7;
                mnemonic = name.to_string();
                operands.push(Operand::register(&thumb_register(rd), 32));
                operands.push(Operand::immediate((half & 0xFF) as i64, 32, false));
            }
        }
        0b01000 => {
            // 010000 is data processing (register) and 010001 holds the
            // special data instructions and the branch and exchange forms.
            if (half >> 10) & 1 == 1 {
                match (half >> 8) & 3 {
                    0 => {
                        mnemonic = "add".to_string();
                        operands.push(Operand::register(&thumb_register((half & 7) | ((half >> 4) & 8)), 32));
                        operands.push(Operand::register(&thumb_register((half >> 3) & 0xF), 32));
                    }
                    1 => {
                        mnemonic = "cmp".to_string();
                        operands.push(Operand::register(&thumb_register((half & 7) | ((half >> 4) & 8)), 32));
                        operands.push(Operand::register(&thumb_register((half >> 3) & 0xF), 32));
                    }
                    2 => {
                        mnemonic = "mov".to_string();
                        operands.push(Operand::register(&thumb_register((half & 7) | ((half >> 4) & 8)), 32));
                        operands.push(Operand::register(&thumb_register((half >> 3) & 0xF), 32));
                    }
                    _ => {
                        let link = (half >> 7) & 1 == 1;
                        mnemonic = if link { "blx".to_string() } else { "bx".to_string() };
                        operands.push(Operand::register(&thumb_register((half >> 3) & 0xF), 32));
                        flow = Flow::Indirect;
                    }
                }
            } else {
                let op = (half >> 6) & 0xF;
                let rm = (half >> 3) & 7;
                let rd = half & 7;
                mnemonic = THUMB_DP[op as usize].to_string();
                if !matches!(op, 8 | 10) {
                    operands.push(Operand::register(&thumb_register(rd), 32));
                }
                operands.push(Operand::register(&thumb_register(rm), 32));
            }
        }
        0b01001 => {
            // 01001 Rt imm8 loads a word from the literal pool.
            let rt = (half >> 8) & 7;
            let offset = (half & 0xFF) as u64 * 4;
            let target = ((address + 4) & !3).wrapping_add(offset);
            mnemonic = "ldr".to_string();
            operands.push(Operand::register(&thumb_register(rt), 32));
            operands.push(Operand::memory(format!("[pc, #{}]", offset), 32, Some(target as i64)));
        }
        0b01010 => {
            let op = (half >> 9) & 7;
            let name = match op {
                0 => "str",
                1 => "strh",
                2 => "strb",
                3 => "ldrsb",
                4 => "ldr",
                5 => "ldrh",
                6 => "ldrb",
                _ => "ldrsh",
            };
            let rm = (half >> 6) & 7;
            let rn = (half >> 3) & 7;
            let rt = half & 7;
            let size = if name.ends_with('b') { 8 } else if name.ends_with('h') { 16 } else { 32 };
            mnemonic = name.to_string();
            operands.push(Operand::register(&thumb_register(rt), size));
            operands.push(Operand::memory(format!("[{}, {}]", thumb_register(rn), thumb_register(rm)), size, None));
        }
        0b01100 => {
            // 0111 L imm5 Rn Rt loads or stores a halfword.
            let load = (half >> 11) & 1 == 1;
            let offset = ((half >> 6) & 0x1F) as u32 * 2;
            let rn = (half >> 3) & 7;
            let rt = half & 7;
            mnemonic = if load { "ldrh".to_string() } else { "strh".to_string() };
            operands.push(Operand::register(&thumb_register(rt), 16));
            operands.push(Operand::memory(format!("[{}, #{}]", thumb_register(rn), offset), 16, None));
        }
        0b01011 => {
            // 011 B L imm5 Rn Rt loads or stores a word or a byte.
            let op = (half >> 11) & 3;
            let load = op >= 2;
            let byte = op & 1 == 1;
            let size = if byte { 8 } else { 32 };
            let immediate = (half >> 6) & 0x1F;
            let offset = if byte { immediate } else { immediate * 4 };
            let rn = (half >> 3) & 7;
            let rt = half & 7;
            mnemonic = format!("{}{}", if load { "ldr" } else { "str" }, if byte { "b" } else { "" });
            operands.push(Operand::register(&thumb_register(rt), size));
            operands.push(Operand::memory(format!("[{}, #{}]", thumb_register(rn), offset), size, None));
        }
        0b01101 => {
            // 1001 L Rt imm8 loads or stores a word relative to the stack.
            let load = (half >> 11) & 1 == 1;
            let rt = (half >> 8) & 7;
            let offset = (half & 0xFF) as u32 * 4;
            mnemonic = if load { "ldr".to_string() } else { "str".to_string() };
            operands.push(Operand::register(&thumb_register(rt), 32));
            operands.push(Operand::memory(format!("[sp, #{}]", offset), 32, None));
        }
        0b01111 => {
            // 1010 0 Rd imm8 forms a PC relative address and 1010 1 Rd imm8
            // adds an immediate to the stack pointer.
            let rd = (half >> 8) & 7;
            let offset = (half & 0xFF) as u64 * 4;
            if (half >> 11) & 1 == 0 {
                let target = ((address + 4) & !3).wrapping_add(offset);
                mnemonic = "adr".to_string();
                operands.push(Operand::register(&thumb_register(rd), 32));
                operands.push(Operand::target(format!("0x{target:x}"), 32, target));
            } else {
                mnemonic = "add".to_string();
                operands.push(Operand::register(&thumb_register(rd), 32));
                operands.push(Operand::register("sp", 32));
                operands.push(Operand::immediate(offset as i64, 32, false));
            }
        }
        0b10000 => {
            let low = half & 0xFF;
            let rd = (half >> 8) & 7;
            if (half & 0xFF00) == 0xB000 {
                // 1011 0000 L imm7 adds or subtracts from the stack pointer.
                let subtract = (half >> 7) & 1 == 1;
                mnemonic = if subtract { "sub".to_string() } else { "add".to_string() };
                operands.push(Operand::register("sp", 32));
                operands.push(Operand::register("sp", 32));
                operands.push(Operand::immediate(((half & 0x7F) * 4) as i64, 32, false));
            } else if (half & 0xF500) == 0xB100 {
                let nonzero = (half >> 11) & 1 == 1;
                let offset = (((half >> 3) & 0x1F) | (((half >> 9) & 1) << 5)) * 2;
                let target = address.wrapping_add(4).wrapping_add(offset as u64);
                mnemonic = if nonzero { "cbnz".to_string() } else { "cbz".to_string() };
                operands.push(Operand::register(&thumb_register(rd), 32));
                operands.push(Operand::target(format!("0x{target:x}"), 32, target));
                flow = Flow::ConditionalBranch;
            } else if (half & 0xFF00) == 0xB200 {
                let name = match (half >> 6) & 3 {
                    0 => "sxth",
                    1 => "sxtb",
                    2 => "uxth",
                    _ => "uxtb",
                };
                mnemonic = name.to_string();
                operands.push(Operand::register(&thumb_register(rd), 32));
                operands.push(Operand::register(&thumb_register(half & 7), 32));
            } else if (half & 0xFE00) == 0xB400 {
                mnemonic = "push".to_string();
                operands.push(Operand::immediate(low as i64, 16, false));
            } else if (half & 0xFE00) == 0xBC00 {
                mnemonic = "pop".to_string();
                operands.push(Operand::immediate(low as i64, 16, false));
            } else if half == 0xBF00 {
                mnemonic = "nop".to_string();
            } else {
                return None;
            }
        }
        0b10001 => {
            let load = (half >> 11) & 1 == 1;
            mnemonic = if load { "ldm".to_string() } else { "stm".to_string() };
            operands.push(Operand::register(&thumb_register((half >> 8) & 7), 32));
            operands.push(Operand::immediate((half & 0xFF) as i64, 16, false));
        }
        0b10010 => {
            let condition = (half >> 8) & 0xF;
            if condition == 0xE {
                return None;
            }
            if condition == 0xF {
                mnemonic = "svc".to_string();
                operands.push(Operand::immediate((half & 0xFF) as i64, 8, false));
                flow = Flow::Trap;
            } else if (half & 0xF000) == 0xD000 {
                // 1101 cond imm8 branches forward by up to 256 bytes.
                let offset = ((half & 0xFF) as i64) * 2;
                let target = address.wrapping_add(4).wrapping_add(offset as u64);
                mnemonic = format!("b{}", THUMB_CONDITIONS[condition as usize]);
                operands.push(Operand::target(format!("0x{target:x}"), 32, target));
                flow = Flow::ConditionalBranch;
            } else {
                // 1101 cond imm11 branches by a signed eleven bit offset.
                let immediate = (half & 0x7FF) as i64;
                let signed = if immediate & 0x400 != 0 { immediate - 0x800 } else { immediate };
                let target = address.wrapping_add(4).wrapping_add((signed * 2) as u64);
                mnemonic = format!("b{}", THUMB_CONDITIONS[condition as usize]);
                operands.push(Operand::target(format!("0x{target:x}"), 32, target));
                flow = Flow::ConditionalBranch;
            }
        }
        0b10011 => {
            // 11100 imm11 branches by a signed eleven bit offset.
            let immediate = (half & 0x7FF) as i64;
            let signed = if immediate & 0x400 != 0 { immediate - 0x800 } else { immediate };
            let target = address.wrapping_add(4).wrapping_add((signed * 2) as u64);
            mnemonic = "b".to_string();
            operands.push(Operand::target(format!("0x{target:x}"), 32, target));
            flow = Flow::Branch;
        }
        _ => return None,
    }
    let instruction = Instruction { address, length: 2, mnemonic, operands, flow, reason: None };
    Some((instruction, 2))
}
// ---------------------------------------------------------------- RISC-V (RV32 and RV64)
fn riscv_register(index: u32) -> String {
    if index == 0 { "zero".to_string() } else { format!("x{index}") }
}

fn riscv_signed(value: u32, width: u32) -> i64 {
    if width >= 32 {
        value as i32 as i64
    } else {
        ((value << (32 - width)) as i32 >> (32 - width)) as i64
    }
}

/// Decodes one RISC-V base integer instruction.
fn riscv_one(bytes: &[u8], at: usize, address: u64, bits64: bool) -> Option<(Instruction, usize)> {
    let half = u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
    if half & 3 != 3 {
        return None;
    }
    let word = u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?);
    let opcode = word & 0x7F;
    let rd = (word >> 7) & 0x1F;
    let funct3 = (word >> 12) & 7;
    let rs1 = (word >> 15) & 0x1F;
    let rs2 = (word >> 20) & 0x1F;
    let funct7 = (word >> 25) & 0x7F;
    let width = if bits64 { 64 } else { 32 };
    let mut mnemonic = String::new();
    let mut operands: Vec<Operand> = Vec::new();
    let mut flow = Flow::Normal;
    match opcode {
        0x37 => {
            mnemonic = "lui".to_string();
            operands.push(Operand::register(&riscv_register(rd), width));
            operands.push(Operand::immediate(riscv_signed(word & 0xFFFFF000, 32), 32, true));
        }
        0x17 => {
            let offset = riscv_signed(word & 0xFFFFF000, 32);
            let target = address.wrapping_add(offset as u64);
            mnemonic = "auipc".to_string();
            operands.push(Operand::register(&riscv_register(rd), width));
            operands.push(Operand::immediate(offset, 32, true));
            operands.push(Operand::target(format!("0x{target:x}"), width, target));
        }
        0x6F => {
            let imm = ((word >> 31) & 1) << 20
                | ((word >> 12) & 0xFF) << 12
                | ((word >> 20) & 1) << 11
                | ((word >> 21) & 0x3FF) << 1;
            let offset = riscv_signed(imm, 21);
            let target = address.wrapping_add(offset as u64);
            mnemonic = "jal".to_string();
            operands.push(Operand::register(&riscv_register(rd), width));
            operands.push(Operand::target(format!("0x{target:x}"), width, target));
            flow = Flow::Call;
        }
        0x67 => {
            let offset = riscv_signed((word >> 20) & 0xFFF, 12);
            mnemonic = "jalr".to_string();
            operands.push(Operand::register(&riscv_register(rd), width));
            operands.push(Operand::memory(format!("({})", riscv_register(rs1)), width, None));
            operands.push(Operand::immediate(offset, 64, true));
            flow = Flow::Indirect;
        }
        0x63 => {
            let imm = ((word >> 31) & 1) << 12
                | ((word >> 7) & 1) << 11
                | ((word >> 25) & 0x3F) << 5
                | ((word >> 8) & 0xF) << 1;
            let offset = riscv_signed(imm, 13);
            let target = address.wrapping_add(offset as u64);
            mnemonic = match funct3 {
                0 => "beq",
                1 => "bne",
                4 => "blt",
                5 => "bge",
                6 => "bltu",
                7 => "bgeu",
                _ => return None,
            }
            .to_string();
            operands.push(Operand::register(&riscv_register(rs1), width));
            operands.push(Operand::register(&riscv_register(rs2), width));
            operands.push(Operand::target(format!("0x{target:x}"), width, target));
            flow = Flow::ConditionalBranch;
        }
        0x03 => {
            let name = match funct3 {
                0 => "lb",
                1 => "lh",
                2 => "lw",
                3 => "ld",
                4 => "lbu",
                5 => "lhu",
                6 => "lwu",
                _ => return None,
            };
            let size = match funct3 {
                0 | 4 => 8,
                1 | 5 => 16,
                2 | 6 => 32,
                _ => 64,
            };
            let offset = riscv_signed((word >> 20) & 0xFFF, 12);
            mnemonic = name.to_string();
            operands.push(Operand::register(&riscv_register(rd), size));
            operands.push(Operand::memory(format!("{}({})", offset, riscv_register(rs1)), size, None));
        }
        0x23 => {
            let (name, size) = match funct3 {
                0 => ("sb", 8),
                1 => ("sh", 16),
                2 => ("sw", 32),
                3 => ("sd", 64),
                _ => return None,
            };
            let offset = ((word >> 25) << 5) | ((word >> 7) & 0x1F);
            let offset = riscv_signed(offset, 12);
            mnemonic = name.to_string();
            operands.push(Operand::register(&riscv_register(rs2), size));
            operands.push(Operand::memory(format!("{}({})", offset, riscv_register(rs1)), size, None));
        }
        0x13 => {
            let immediate = riscv_signed((word >> 20) & 0xFFF, 12);
            match funct3 {
                0 => {
                    mnemonic = "addi".to_string();
                    operands.push(Operand::register(&riscv_register(rd), width));
                    operands.push(Operand::register(&riscv_register(rs1), width));
                    operands.push(Operand::immediate(immediate, width, true));
                }
                1 => {
                    mnemonic = "slti".to_string();
                    operands.push(Operand::register(&riscv_register(rd), width));
                    operands.push(Operand::register(&riscv_register(rs1), width));
                    operands.push(Operand::immediate(immediate, width, true));
                }
                2 => {
                    mnemonic = "sltiu".to_string();
                    operands.push(Operand::register(&riscv_register(rd), width));
                    operands.push(Operand::register(&riscv_register(rs1), width));
                    operands.push(Operand::immediate(immediate & 0xFFF, width, false));
                }
                3 => {
                    mnemonic = "xori".to_string();
                    operands.push(Operand::register(&riscv_register(rd), width));
                    operands.push(Operand::register(&riscv_register(rs1), width));
                    operands.push(Operand::immediate(immediate, width, true));
                }
                4 => {
                    mnemonic = "ori".to_string();
                    operands.push(Operand::register(&riscv_register(rd), width));
                    operands.push(Operand::register(&riscv_register(rs1), width));
                    operands.push(Operand::immediate(immediate, width, true));
                }
                5 => {
                    mnemonic = "andi".to_string();
                    operands.push(Operand::register(&riscv_register(rd), width));
                    operands.push(Operand::register(&riscv_register(rs1), width));
                    operands.push(Operand::immediate(immediate, width, true));
                }
                6 => {
                    let amount = (word >> 20) & 0x3F;
                    mnemonic = "slli".to_string();
                    operands.push(Operand::register(&riscv_register(rd), width));
                    operands.push(Operand::register(&riscv_register(rs1), width));
                    operands.push(Operand::immediate(amount as i64, 8, false));
                }
                _ => {
                    let amount = (word >> 20) & 0x3F;
                    let shift = (word >> 26) & 1 == 1;
                    mnemonic = if shift { "srai".to_string() } else { "srli".to_string() };
                    operands.push(Operand::register(&riscv_register(rd), width));
                    operands.push(Operand::register(&riscv_register(rs1), width));
                    operands.push(Operand::immediate(amount as i64, 8, false));
                }
            }
        }
        0x33 => {
            if funct7 == 1 {
                let name = match funct3 {
                    0 => "mul",
                    1 => "mulh",
                    2 => "mulhsu",
                    3 => "mulhu",
                    4 => "div",
                    5 => "divu",
                    6 => "rem",
                    _ => "remu",
                };
                mnemonic = name.to_string();
                operands.push(Operand::register(&riscv_register(rd), width));
                operands.push(Operand::register(&riscv_register(rs1), width));
                operands.push(Operand::register(&riscv_register(rs2), width));
            } else {
                let subtract = funct7 & 1 == 1;
                let name = match funct3 {
                    0 => {
                        if subtract { "sub" } else { "add" }
                    }
                    1 => "sll",
                    2 => "slt",
                    3 => "sltu",
                    4 => "xor",
                    5 => {
                        if subtract { "sra" } else { "srl" }
                    }
                    6 => "or",
                    _ => "and",
                };
                mnemonic = name.to_string();
                operands.push(Operand::register(&riscv_register(rd), width));
                operands.push(Operand::register(&riscv_register(rs1), width));
                operands.push(Operand::register(&riscv_register(rs2), width));
            }
        }
        0x0F => {
            mnemonic = "fence".to_string();
            operands.push(Operand::immediate(((word >> 20) & 0xFFF) as i64, 12, false));
        }
        0x73 => {
            match (word >> 12) & 0xFFF {
                0 => {
                    mnemonic = "ecall".to_string();
                    flow = Flow::Trap;
                }
                1 => {
                    mnemonic = "ebreak".to_string();
                    flow = Flow::Trap;
                }
                _ => return None,
            }
        }
        _ => return None,
    }
    let instruction = Instruction { address, length: 4, mnemonic, operands, flow, reason: None };
    Some((instruction, 4))
}



// ---------------------------------------------------------------- AArch64
fn a64_register(index: u32, sf: u32) -> String {
    if index == 31 {
        if sf == 1 { "xzr".to_string() } else { "wzr".to_string() }
    } else if sf == 1 {
        format!("x{index}")
    } else {
        format!("w{index}")
    }
}

fn a64_base(index: u32, sf: u32) -> String {
    if index == 31 {
        if sf == 1 { "sp".to_string() } else { "wsp".to_string() }
    } else {
        a64_register(index, sf)
    }
}

fn a64_replicate(value: u64, period: u32, esize: u32) -> u64 {
    let mut out: u64 = 0;
    let mut shift: u32 = 0;
    while shift < esize {
        out |= value.wrapping_shl(shift);
        shift += period;
    }
    if esize >= 64 { out } else { out & ((1u64 << esize) - 1) }
}

/// Decodes the A64 logical immediate encoding into an immediate and a mask.
fn a64_bit_masks(n: u32, immr: u32, imms: u32) -> Option<(u64, u64)> {
    let esize = if n == 1 { 64u32 } else { 32u32 };
    let levels = if n == 1 { 0x3Fu32 } else { 0x1Fu32 };
    let s = imms & levels;
    let r = immr & levels;
    if s == levels || r == levels || s < r {
        return None;
    }
    let bits = s + 1;
    let ones: u64 = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let welem = ones.wrapping_shl(r) & ones;
    let mask = a64_replicate(welem, bits, esize);
    let immediate = a64_replicate(ones, bits, esize) & mask;
    Some((immediate, mask))
}

fn a64_condition(code: u32) -> &'static str {
    match code & 0xF {
        0 => "eq",
        1 => "ne",
        2 => "cs",
        3 => "cc",
        4 => "mi",
        5 => "pl",
        6 => "vs",
        7 => "vc",
        8 => "hi",
        9 => "ls",
        10 => "ge",
        11 => "lt",
        12 => "gt",
        13 => "le",
        14 => "al",
        _ => "nv",
    }
}

/// Decodes one AArch64 instruction.
fn aarch64_one(bytes: &[u8], at: usize, address: u64) -> Option<(Instruction, usize)> {
    let word = u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?);
    let sf = (word >> 31) & 1;
    let width = if sf == 1 { 64u32 } else { 32u32 };
    let rd = word & 0x1F;
    let rn = (word >> 5) & 0x1F;
    let rm = (word >> 16) & 0x1F;
    let mut mnemonic = String::new();
    let mut operands: Vec<Operand> = Vec::new();
    let mut flow = Flow::Normal;
    if (word & 0x1F000000) == 0x10000000 {
        let page = sf == 1;
        let immlo = (word >> 29) & 3;
        let immhi = (word >> 5) & 0x7FFFF;
        let mut value = ((immhi << 2) | immlo) as i64;
        if value & 0x100000 != 0 {
            value -= 0x200000;
        }
        let target = if page {
            (address & !0xFFF).wrapping_add((value as u64).wrapping_mul(4096))
        } else {
            address.wrapping_add(value as u64)
        };
        mnemonic = if page { "adrp".to_string() } else { "adr".to_string() };
        operands.push(Operand::register(&a64_register(rd, sf), width));
        operands.push(Operand::target(format!("0x{target:x}"), 64, target));
    } else if (word & 0x1F000000) == 0x11000000 {
        let subtract = (word >> 30) & 1 == 1;
        let set_flags = (word >> 29) & 1 == 1;
        let shift = (word >> 22) & 1 == 1;
        let mut value = ((word >> 10) & 0xFFF) as i64;
        if shift {
            value <<= 12;
        }
        mnemonic = format!("{}{}", if subtract { "sub" } else { "add" }, if set_flags { "s" } else { "" });
        operands.push(Operand::register(&a64_register(rd, sf), width));
        operands.push(Operand::register(&a64_base(rn, sf), width));
        operands.push(Operand::immediate(value, width, false));
    } else if (word & 0x1F800000) == 0x12000000 {
        let opc = (word >> 29) & 3;
        let n = (word >> 22) & 1;
        let immr = (word >> 6) & 0x3F;
        let imms = (word >> 10) & 0x3F;
        let (value, _mask) = a64_bit_masks(n, immr, imms)?;
        let move_alias = opc == 1 && rn == 31;
        let name = match opc {
            0 => "and",
            1 => "orr",
            2 => "eor",
            _ => "ands",
        };
        mnemonic = if move_alias { "mov".to_string() } else { name.to_string() };
        operands.push(Operand::register(&a64_register(rd, sf), width));
        if !move_alias {
            operands.push(Operand::register(&a64_register(rn, sf), width));
        }
        operands.push(Operand::immediate(value as i64, width, false));
    } else if (word & 0x1F800000) == 0x12800000 {
        let opc = (word >> 29) & 3;
        let shift = ((word >> 21) & 3) * 16;
        let value = ((word & 0xFFFF) as u64) << shift;
        let name = match opc {
            0 => "movn",
            2 => "movz",
            3 => "movk",
            _ => "reserved",
        };
        if name == "reserved" {
            return None;
        }
        mnemonic = name.to_string();
        operands.push(Operand::register(&a64_register(rd, sf), width));
        operands.push(Operand::immediate(value as i64, width, false));
    } else if (word & 0x1F800000) == 0x13000000 {
        let opc = (word >> 29) & 3;
        let immr = (word >> 16) & 0x3F;
        let imms = (word >> 10) & 0x3F;
        let name = match opc {
            0 => "sbfm",
            1 => "bfm",
            2 => "ubfm",
            _ => "reserved",
        };
        if name == "reserved" {
            return None;
        }
        mnemonic = name.to_string();
        operands.push(Operand::register(&a64_register(rd, sf), width));
        operands.push(Operand::register(&a64_register(rn, sf), width));
        operands.push(Operand::immediate(immr as i64, 6, false));
        operands.push(Operand::immediate(imms as i64, 6, false));
    } else if (word & 0x7C000000) == 0x14000000 {
        let link = sf == 1;
        let mut value = (word & 0x03FFFFFF) as i64;
        if value & 0x02000000 != 0 {
            value -= 0x04000000;
        }
        let target = address.wrapping_add(value as u64);
        mnemonic = if link { "bl".to_string() } else { "b".to_string() };
        operands.push(Operand::target(format!("0x{target:x}"), 64, target));
        flow = if link { Flow::Call } else { Flow::Branch };
    } else if (word & 0x7E000000) == 0x34000000 {
        let mut value = ((word >> 5) & 0x7FFFF) as i64;
        if value & 0x40000 != 0 {
            value -= 0x80000;
        }
        let target = address.wrapping_add(value.wrapping_mul(4) as u64);
        mnemonic = format!("b.{}", a64_condition(word));
        operands.push(Operand::target(format!("0x{target:x}"), 64, target));
        flow = Flow::ConditionalBranch;
    } else if (word & 0x7E000000) == 0x35000000 {
        let nonzero = (word >> 24) & 1 == 1;
        let mut value = ((word >> 5) & 0x7FFFF) as i64;
        if value & 0x40000 != 0 {
            value -= 0x80000;
        }
        let target = address.wrapping_add(value.wrapping_mul(4) as u64);
        mnemonic = if nonzero { "cbnz".to_string() } else { "cbz".to_string() };
        operands.push(Operand::register(&a64_register(rd, sf), width));
        operands.push(Operand::target(format!("0x{target:x}"), 64, target));
        flow = Flow::ConditionalBranch;
    } else if (word & 0x7E000000) == 0x36000000 {
        let nonzero = (word >> 24) & 1 == 1;
        let bit = (((word >> 31) & 1) << 5) | ((word >> 19) & 0x1F);
        let mut value = ((word >> 5) & 0x3FFF) as i64;
        if value & 0x2000 != 0 {
            value -= 0x4000;
        }
        let target = address.wrapping_add(value.wrapping_mul(4) as u64);
        mnemonic = if nonzero { "tbnz".to_string() } else { "tbz".to_string() };
        operands.push(Operand::register(&a64_register(rd, sf), width));
        operands.push(Operand::immediate(bit as i64, 6, false));
        operands.push(Operand::target(format!("0x{target:x}"), 64, target));
        flow = Flow::ConditionalBranch;
    } else if (word & 0xFFFFFC1F) == 0xD61F0000 || (word & 0xFFFFFC1F) == 0xD63F0000 || (word & 0xFFFFFC1F) == 0xD65F0000 {
        let kind = (word >> 21) & 3;
        mnemonic = match kind {
            0 => "br",
            1 => "blr",
            _ => "ret",
        }
        .to_string();
        operands.push(Operand::register(&a64_register(rn, 1), 64));
        flow = if kind == 2 { Flow::Return } else { Flow::Indirect };
    } else if (word & 0x3B000000) == 0x39000000 {
        let size = (word >> 30) & 3;
        let load = (word >> 22) & 1 == 1;
        let scale = 1u64 << size;
        let offset = ((word & 0xFFF) as u64) * scale;
        let data_width = match size {
            0 => 8,
            1 => 16,
            2 => 32,
            _ => 64,
        };
        mnemonic = if load { "ldr".to_string() } else { "str".to_string() };
        operands.push(Operand::register(&a64_register(rd, sf), data_width));
        operands.push(Operand::memory(format!("[{}, #{}]", a64_base(rn, sf), offset), data_width, None));
    } else if (word & 0x3B000000) == 0x38000000 {
        let size = (word >> 30) & 3;
        let load = (word >> 22) & 1 == 1;
        let mode = (word >> 10) & 3;
        let mut value = ((word >> 12) & 0x1FF) as i64;
        if (word >> 21) & 1 == 1 {
            value -= 0x200;
        }
        let data_width = match size {
            0 => 8,
            1 => 16,
            2 => 32,
            _ => 64,
        };
        let name = match (mode, load) {
            (0, true) => "ldur",
            (0, false) => "stur",
            (_, true) => "ldr",
            (_, false) => "str",
        };
        mnemonic = name.to_string();
        operands.push(Operand::register(&a64_register(rd, sf), data_width));
        let text = match mode {
            0 => format!("[{}, #{}]", a64_base(rn, sf), value),
            1 => format!("[{}], #{}", a64_base(rn, sf), value),
            _ => format!("[{}, #{}]!", a64_base(rn, sf), value),
        };
        operands.push(Operand::memory(text, data_width, None));
    } else if (word & 0x3A000000) == 0x29000000 || (word & 0x3A000000) == 0x28000000 || (word & 0x3A000000) == 0x29800000 {
        let size = (word >> 30) & 3;
        let load = (word >> 22) & 1 == 1;
        let mut value = ((word >> 15) & 0x7F) as i64;
        let scale = if load { 4 } else { 8 };
        if (word >> 23) & 1 == 0 {
            value -= 0x80;
        }
        let offset = value * scale;
        let data_width = match size {
            0 => 8,
            1 => 16,
            2 => 32,
            _ => 64,
        };
        mnemonic = if load { "ldp".to_string() } else { "stp".to_string() };
        operands.push(Operand::register(&a64_register(rd, sf), data_width));
        operands.push(Operand::register(&a64_register(rm, sf), data_width));
        operands.push(Operand::memory(format!("[{}, #{}]", a64_base(rn, sf), offset), data_width, None));
    } else if (word & 0x1F000000) == 0x0A000000 && (word >> 21) & 1 == 1 {
        let subtract = (word >> 30) & 1 == 1;
        let set_flags = (word >> 29) & 1 == 1;
        let amount = (word >> 10) & 0x3F;
        mnemonic = format!("{}{}", if subtract { "sub" } else { "add" }, if set_flags { "s" } else { "" });
        operands.push(Operand::register(&a64_register(rd, sf), width));
        operands.push(Operand::register(&a64_base(rn, sf), width));
        operands.push(Operand::register(&a64_register(rm, sf), width));
        if amount != 0 {
            operands.push(Operand::immediate(amount as i64, 6, false));
        }
    } else if (word & 0x1F000000) == 0x0A000000 {
        let opc = (word >> 29) & 3;
        let amount = (word >> 10) & 0x3F;
        let move_alias = opc == 1 && rn == 31;
        let name = match opc {
            0 => "and",
            1 => "orr",
            2 => "eor",
            _ => "ands",
        };
        mnemonic = if move_alias { "mov".to_string() } else { name.to_string() };
        operands.push(Operand::register(&a64_register(rd, sf), width));
        if !move_alias {
            operands.push(Operand::register(&a64_base(rn, sf), width));
        }
        operands.push(Operand::register(&a64_register(rm, sf), width));
        if amount != 0 {
            operands.push(Operand::immediate(amount as i64, 6, false));
        }
    } else if (word & 0x1FE00000) == 0x0AC00000 {
        let opc = (word >> 21) & 0xF;
        let name = match opc {
            0 => "lsl",
            1 => "lsr",
            2 => "asr",
            3 => "ror",
            4 => "eor",
            5 => "ands",
            6 => "orr",
            7 => "orn",
            8 => "bic",
            9 => "bics",
            10 => "add",
            11 => "adds",
            12 => "adc",
            13 => "adcs",
            14 => "sbc",
            _ => "sbcs",
        };
        mnemonic = name.to_string();
        operands.push(Operand::register(&a64_register(rd, sf), width));
        operands.push(Operand::register(&a64_register(rn, sf), width));
        operands.push(Operand::register(&a64_register(rm, sf), width));
    } else if (word & 0x1FE00000) == 0x1A800000 {
        let cond = word & 0xF;
        let op = (word >> 30) & 1;
        let op2 = (word >> 21) & 1;
        let name = match (op, op2) {
            (0, 0) => "csel",
            (0, 1) => "csinc",
            (1, 0) => "csinv",
            _ => "csneg",
        };
        mnemonic = name.to_string();
        operands.push(Operand::register(&a64_register(rd, sf), width));
        operands.push(Operand::register(&a64_base(rn, sf), width));
        operands.push(Operand::register(&a64_register(rm, sf), width));
        operands.push(Operand::immediate(cond as i64, 4, false));
    } else if (word & 0xFFE0001F) == 0xD4000001 {
        mnemonic = "svc".to_string();
        operands.push(Operand::immediate(((word >> 5) & 0xFFFF) as i64, 16, false));
        flow = Flow::Trap;
    } else if (word & 0xFFE0001F) == 0xD4200000 {
        mnemonic = "brk".to_string();
        operands.push(Operand::immediate(((word >> 5) & 0xFFFF) as i64, 16, false));
        flow = Flow::Trap;
    } else if (word & 0xFFFFF01F) == 0xD503201F {
        let hint = (word >> 12) & 7;
        mnemonic = match hint {
            1 => "yield",
            2 => "wfe",
            3 => "wfi",
            4 => "sev",
            5 => "sevl",
            _ => "nop",
        }
        .to_string();
    } else {
        return None;
    }
    let instruction = Instruction { address, length: 4, mnemonic, operands, flow, reason: None };
    Some((instruction, 4))
}
// ---------------------------------------------------------------- dispatch and JSON
/// Number of bytes an undecodable encoding consumes before the decoder resumes.
fn failure_length(isa: Isa, bytes: &[u8], at: usize) -> usize {
    match isa {
        Isa::X86_64 | Isa::I386 => 1,
        Isa::Arm32 | Isa::AArch64 => 4,
        Isa::Thumb => {
            let half = match bytes.get(at..at + 2) {
                Some(slice) => u16::from_le_bytes([slice[0], slice[1]]),
                None => return 2,
            };
            let top = half >> 11;
            if top == 0b11101 || top == 0b11110 || top == 0b11111 { 4 } else { 2 }
        }
        Isa::RiscV32 | Isa::RiscV64 => {
            let half = match bytes.get(at..at + 2) {
                Some(slice) => u16::from_le_bytes([slice[0], slice[1]]),
                None => return 4,
            };
            if half & 3 != 3 { 2 } else { 4 }
        }
    }
}

/// The reason an encoding could not be decoded.
fn failure_reason(isa: Isa, bytes: &[u8], at: usize) -> String {
    match isa {
        Isa::X86_64 | Isa::I386 => {
            let opcode = bytes.get(at).copied().unwrap_or(0);
            format!("x86 opcode 0x{opcode:02x} is not in the decoded subset")
        }
        Isa::Arm32 => {
            let word = bytes.get(at..at + 4).map(|slice| u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])).unwrap_or(0);
            format!("ARM32 encoding 0x{word:08x} is not in the decoded subset")
        }
        Isa::Thumb => {
            let half = bytes.get(at..at + 2).map(|slice| u16::from_le_bytes([slice[0], slice[1]])).unwrap_or(0);
            format!("Thumb encoding 0x{half:04x} is not in the decoded subset")
        }
        Isa::RiscV32 | Isa::RiscV64 => {
            let half = bytes.get(at..at + 2).map(|slice| u16::from_le_bytes([slice[0], slice[1]])).unwrap_or(0);
            if half & 3 != 3 {
                return format!("RISC-V compressed encoding 0x{half:04x} is not in the decoded base integer set");
            }
            let word = bytes.get(at..at + 4).map(|slice| u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])).unwrap_or(0);
            format!("RISC-V opcode 0x{:02x} is not in the decoded base integer set", word & 0x7F)
        }
        Isa::AArch64 => {
            let word = bytes.get(at..at + 4).map(|slice| u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])).unwrap_or(0);
            format!("AArch64 encoding 0x{word:08x} is not in the decoded subset")
        }
    }
}

/// Decodes a buffer into the normalized instruction IR.
pub fn decode(isa: Isa, bytes: &[u8], base: u64, limit: usize) -> Decoded {
    let mut instructions: Vec<Instruction> = Vec::new();
    let mut at = 0usize;
    let mut truncated = false;
    let mut undecoded = 0u32;
    while at < bytes.len() {
        if instructions.len() >= limit {
            truncated = true;
            break;
        }
        let address = base.wrapping_add(at as u64);
        let decoded = match isa {
            Isa::X86_64 => x86_one(bytes, at, address, true),
            Isa::I386 => x86_one(bytes, at, address, false),
            Isa::Arm32 => arm32_one(bytes, at, address),
            Isa::Thumb => thumb_one(bytes, at, address),
            Isa::RiscV32 => riscv_one(bytes, at, address, false),
            Isa::RiscV64 => riscv_one(bytes, at, address, true),
            Isa::AArch64 => aarch64_one(bytes, at, address),
        };
        match decoded {
            Some((instruction, length)) => {
                instructions.push(instruction);
                at += length.max(1);
            }
            None => {
                let length = failure_length(isa, bytes, at);
                let reason = failure_reason(isa, bytes, at);
                undecoded += 1;
                instructions.push(Instruction {
                    address,
                    length: length as u32,
                    mnemonic: "db".to_string(),
                    operands: Vec::new(),
                    flow: Flow::Data,
                    reason: Some(reason),
                });
                at += length;
            }
        }
    }
    Decoded { isa, base, instructions, truncated, cap: if truncated { Some(DECODE_CAP) } else { None }, undecoded }
}

fn operand_json(operand: &Operand) -> Json {
    let mut fields = vec![
        ("kind", s(operand.kind.name())),
        ("width", n(operand.width)),
        ("signed", Bool(operand.signed)),
        ("text", s(&operand.text)),
    ];
    if let Some(value) = operand.value {
        fields.push(("value", n(value)));
    }
    obj(fields)
}

fn instruction_json(instruction: &Instruction) -> Json {
    let mut fields = vec![
        ("address", n(instruction.address)),
        ("address_hex", s(&hex_string(instruction.address))),
        ("length", n(instruction.length)),
        ("mnemonic", s(&instruction.mnemonic)),
        ("text", s(&instruction.text())),
        ("flow", s(instruction.flow.name())),
        ("operands", Arr(instruction.operands.iter().map(operand_json).collect())),
    ];
    if let Some(reason) = &instruction.reason {
        fields.push(("reason", s(reason)));
    }
    obj(fields)
}

/// Renders a decoded buffer as JSON.
pub fn decoded_json(decoded: &Decoded) -> Json {
    obj(vec![
        ("isa", s(decoded.isa.name())),
        ("address", n(decoded.base)),
        ("count", n(decoded.instructions.len() as u64)),
        ("truncated", Bool(decoded.truncated)),
        ("cap", match decoded.cap { Some(reason) => s(reason), None => Null }),
        ("undecoded", n(decoded.undecoded as u64)),
        ("instructions", Arr(decoded.instructions.iter().map(instruction_json).collect())),
    ])
}

/// Reads a text field from an argument object.
pub fn field_text(a: &Json, key: &str) -> String {
    match get(a, key) {
        Str(value) => value.clone(),
        Num(value) => value.clone(),
        _ => String::new(),
    }
}

/// Reads an integer field, accepting decimal and 0x-prefixed text.
pub fn field_number(a: &Json, key: &str) -> u64 {
    match get(a, key) {
        Num(value) => value.parse().unwrap_or(0),
        Str(value) => {
            let text = value.trim();
            if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).unwrap_or(0)
            } else {
                text.parse().unwrap_or(0)
            }
        }
        _ => 0,
    }
}

/// Reads the bytes an operation works on from hex text or a file path.
pub fn input_bytes(a: &Json) -> Result<Vec<u8>> {
    let hex_text = field_text(a, "hex");
    if !hex_text.is_empty() {
        return unhex(&hex_text);
    }
    let raw = field_text(a, "bytes");
    if !raw.is_empty() {
        return unhex(&raw);
    }
    let path = field_text(a, "path");
    if !path.is_empty() {
        return read(&path);
    }
    Err("Binary analysis requires hex, bytes or path input".into())
}

/// Reads the instruction set from an argument object.
pub fn isa_from_argument(a: &Json) -> Result<Isa> {
    let name = field_text(a, "isa");
    if name.is_empty() {
        return Err("Binary analysis requires an isa argument".into());
    }
    Isa::from_name(&name).ok_or_else(|| format!("Unsupported instruction set {name}"))
}

/// The decode operation exposed as a tool.
pub fn decode_operation(a: &Json) -> Result<Json> {
    let isa = isa_from_argument(a)?;
    let bytes = input_bytes(a)?;
    let base = field_number(a, "address");
    let requested = field_number(a, "limit");
    let limit = if requested == 0 { DECODE_LIMIT } else { requested as usize };
    let decoded = decode(isa, &bytes, base, limit);
    Ok(decoded_json(&decoded))
}

pub fn run(name: &str, a: &Json) -> Result<Json> {
    match name {
        "binary_decode" => decode_operation(a),
        _ => Err("Unknown binary analysis operation".into()),
    }
}
