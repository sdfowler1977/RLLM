//! AArch64 instruction decoder.
//!
//! Research reference, implemented from the published encoding diagrams:
//! Arm Architecture Reference Manual for A-profile architecture, A64
//! instruction encodings (base, Advanced SIMD and floating-point, SVE,
//! SVE2, SME, SME2, pointer authentication, branch target identification,
//! memory tagging, atomics, and system registers).
//!
//! Every 32-bit pattern produces a classification. An unallocated pattern is
//! reported as such; it is not left undecoded.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::sync::Mutex;

pub const TOOLS: &[&str] = &["inspect_native_instruction"];

const IMAGE_BYTE_CAP: u64 = 256 * 1024 * 1024;
const INSTRUCTION_HEX_CAP: usize = 32;
const SECTION_NAME_CAP: usize = 512;

static SESSION_DOCUMENT: Mutex<Option<String>> = Mutex::new(None);

pub fn bind_session_document(path: Option<&str>) {
    let mut slot = SESSION_DOCUMENT.lock().unwrap_or_else(|poison| poison.into_inner());
    *slot = path.map(str::to_string);
}

fn session_document() -> Option<String> {
    SESSION_DOCUMENT.lock().unwrap_or_else(|poison| poison.into_inner()).clone()
}

pub fn call(tool: &str, args: &crate::Json) -> std::result::Result<crate::Json, String> {
    if !TOOLS.contains(&tool) {
        return Err(format!("Unknown tool {tool}"));
    }
    match tool {
        "inspect_native_instruction" => inspect_native_instruction(args),
        other => Err(format!("Unknown tool {other}")),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Base,
    FpSimd,
    Sve,
    Sme,
    System,
    Atomic,
    Pac,
    Bti,
    Mte,
    Unallocated,
}

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Class::Base => "base",
            Class::FpSimd => "fp-simd",
            Class::Sve => "sve",
            Class::Sme => "sme",
            Class::System => "system",
            Class::Atomic => "atomic",
            Class::Pac => "pac",
            Class::Bti => "bti",
            Class::Mte => "mte",
            Class::Unallocated => "unallocated",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Comp {
    pub kind: &'static str,
    pub text: String,
    pub value: Option<String>,
    pub bit_width: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct Op {
    pub raw: String,
    pub provider_type: i64,
    pub components: Vec<Comp>,
}

#[derive(Clone, Debug)]
pub struct Flow {
    pub kind: &'static str,
    pub conditional: bool,
    pub computed: bool,
    pub destinations: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct Insn {
    pub mnemonic: String,
    pub text: String,
    pub operands: Vec<Op>,
    pub flow: Flow,
    pub class: Class,
    pub allocated: bool,
}

pub fn decode(word: u32, pc: u64) -> Insn {
    match (word >> 25) & 0xF {
        0x8 | 0x9 => decode_dp_imm(word, pc),
        0xA | 0xB => decode_branch(word, pc),
        0x4 | 0x6 | 0xC | 0xE => decode_load_store(word, pc),
        0x5 | 0xD => decode_dp_reg(word, pc),
        0x7 | 0xF => decode_simd(word, pc),
        0x2 => decode_sve(word, pc),
        _ => decode_reserved(word, pc),
    }
}

fn bits(word: u32, hi: u32, lo: u32) -> u32 {
    (word >> lo) & ((1u32 << (hi - lo + 1)) - 1)
}
fn bit(word: u32, n: u32) -> bool {
    (word >> n) & 1 == 1
}
fn sextract(value: u32, width: u32) -> i64 {
    let shift = 64 - width;
    ((value as i64) << shift) >> shift
}
fn pc_add(pc: u64, delta: i64) -> u64 {
    pc.wrapping_add(delta as u64)
}

fn fall() -> Flow {
    Flow { kind: "fallthrough", conditional: false, computed: false, destinations: Vec::new() }
}
fn jump(conditional: bool, destinations: Vec<u64>) -> Flow {
    Flow { kind: "jump", conditional, computed: false, destinations }
}
fn jump_computed(conditional: bool) -> Flow {
    Flow { kind: "jump", conditional, computed: true, destinations: Vec::new() }
}
fn call_direct(destinations: Vec<u64>) -> Flow {
    Flow { kind: "call", conditional: false, computed: false, destinations }
}
fn call_computed() -> Flow {
    Flow { kind: "call", conditional: false, computed: true, destinations: Vec::new() }
}
fn ret_flow() -> Flow {
    Flow { kind: "return", conditional: false, computed: true, destinations: Vec::new() }
}
fn terminal() -> Flow {
    Flow { kind: "terminal", conditional: false, computed: false, destinations: Vec::new() }
}
fn unavailable() -> Flow {
    Flow { kind: "unavailable", conditional: false, computed: false, destinations: Vec::new() }
}

fn asm(mnem: &str, ops: &[Op]) -> String {
    if ops.is_empty() {
        mnem.to_string()
    } else {
        let body = ops.iter().map(|op| op.raw.as_str()).collect::<Vec<_>>().join(", ");
        format!("{mnem} {body}")
    }
}
fn insn(mnem: &str, ops: Vec<Op>, flow: Flow, class: Class) -> Insn {
    let text = asm(mnem, &ops);
    Insn { mnemonic: mnem.to_string(), text, operands: ops, flow, class, allocated: true }
}
fn insn_owned(mnem: String, ops: Vec<Op>, flow: Flow, class: Class) -> Insn {
    let text = if ops.is_empty() {
        mnem.clone()
    } else {
        let body = ops.iter().map(|op| op.raw.as_str()).collect::<Vec<_>>().join(", ");
        format!("{mnem} {body}")
    };
    Insn { mnemonic: mnem, text, operands: ops, flow, class, allocated: true }
}
fn unallocated(word: u32) -> Insn {
    let text = format!("unallocated 0x{word:08x}");
    Insn {
        mnemonic: "unallocated".into(),
        text,
        operands: Vec::new(),
        flow: unavailable(),
        class: Class::Unallocated,
        allocated: false,
    }
}

fn reg_comp(text: &str, number: u32, width: u32) -> Comp {
    Comp { kind: "register", text: text.into(), value: Some(number.to_string()), bit_width: Some(width) }
}
fn imm_comp(text: &str, value: i64, width: u32) -> Comp {
    Comp { kind: "immediate", text: text.into(), value: Some(value.to_string()), bit_width: Some(width) }
}
fn addr_comp(text: &str, value: u64) -> Comp {
    Comp { kind: "address", text: text.into(), value: Some(format!("0x{value:x}")), bit_width: Some(64) }
}
fn other_comp(text: &str) -> Comp {
    Comp { kind: "unknown", text: text.into(), value: None, bit_width: None }
}

fn op_reg(text: String, number: u32, width: u32) -> Op {
    Op { provider_type: 1, components: vec![reg_comp(&text, number, width)], raw: text }
}
fn op_imm(value: u64, width: u32) -> Op {
    let raw = format!("#0x{value:x}");
    Op { provider_type: 2, components: vec![imm_comp(&raw, value as i64, width)], raw }
}
fn op_simm(value: i64, width: u32) -> Op {
    let raw = if value < 0 {
        format!("#-0x{:x}", value.unsigned_abs())
    } else {
        format!("#0x{value:x}")
    };
    Op { provider_type: 2, components: vec![imm_comp(&raw, value, width)], raw }
}
fn op_dec(value: u32, width: u32) -> Op {
    let raw = format!("#{value}");
    Op { provider_type: 2, components: vec![imm_comp(&raw, value as i64, width)], raw }
}
fn op_addr(value: u64) -> Op {
    let raw = format!("0x{value:x}");
    Op { provider_type: 7, components: vec![addr_comp(&raw, value)], raw }
}
fn op_cond(name: &str) -> Op {
    Op { provider_type: 4, components: vec![other_comp(name)], raw: name.into() }
}
fn op_raw(raw: String, provider_type: i64, components: Vec<Comp>) -> Op {
    Op { raw, provider_type, components }
}

fn gpr_name(n: u32, wide: bool, sp: bool) -> String {
    if n == 31 {
        match (wide, sp) {
            (true, true) => "sp".into(),
            (false, true) => "wsp".into(),
            (true, false) => "xzr".into(),
            (false, false) => "wzr".into(),
        }
    } else {
        format!("{}{n}", if wide { "x" } else { "w" })
    }
}
fn gpr(n: u32, wide: bool, sp: bool) -> Op {
    let text = gpr_name(n, wide, sp);
    op_reg(text, n, if wide { 64 } else { 32 })
}
fn x(n: u32) -> Op { gpr(n, true, false) }
fn w(n: u32) -> Op { gpr(n, false, false) }
fn xsp(n: u32) -> Op { gpr(n, true, true) }
fn wsp(n: u32) -> Op { gpr(n, false, true) }
fn stack_ptr(n: u32, wide: bool) -> Op {
    if wide { xsp(n) } else { wsp(n) }
}

fn cond_name(cond: u32) -> &'static str {
    match cond & 15 {
        0 => "eq",
        1 => "ne",
        // Conditions 2 and 3 are the carry-set and carry-clear codes. `cs` and
        // `cc` are the canonical spellings; `hs` and `lo` are the same codes
        // named for the unsigned comparison they usually follow.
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
fn invert_cond(cond: u32) -> u32 {
    if cond < 14 { cond ^ 1 } else { cond }
}

fn logical_immediate(wide: bool, n: u32, immr: u32, imms: u32) -> Option<u64> {
    let combined = ((n & 1) << 6) | ((!imms) & 0x3f);
    if combined == 0 {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    if len < 1 {
        return None;
    }
    let esize = 1u32 << len;
    let reg_size = if wide { 64 } else { 32 };
    if esize > reg_size {
        return None;
    }
    let levels = esize - 1;
    if (imms & levels) == levels {
        return None;
    }
    let s = imms & levels;
    let r = immr & levels;
    let welem = (1u64 << (s + 1)) - 1;
    let mask = if esize == 64 { u64::MAX } else { (1u64 << esize) - 1 };
    let rotated = if r == 0 { welem & mask } else { ((welem >> r) | (welem << (esize - r))) & mask };
    let mut out = 0u64;
    let mut at = 0u32;
    while at < reg_size {
        out |= rotated << at;
        at += esize;
    }
    Some(if wide { out } else { out & 0xffff_ffff })
}

fn mov_comment(value: u64) -> String {
    format!(" // ={value}")
}

fn decode_dp_imm(word: u32, pc: u64) -> Insn {
    let op = bits(word, 28, 23);
    let sf = bit(word, 31);
    let rd = bits(word, 4, 0);
    let rn = bits(word, 9, 5);
    if op == 0b10000 || (word & 0x1F00_0000) == 0x1000_0000 {
        let immlo = bits(word, 30, 29);
        let immhi = bits(word, 23, 5);
        let imm = sextract((immhi << 2) | immlo, 21);
        let page = bit(word, 31);
        let target = if page { pc_add(pc & !0xfff, imm << 12) } else { pc_add(pc, imm) };
        let mnem = if page { "adrp" } else { "adr" };
        return insn(mnem, vec![x(rd), op_addr(target)], fall(), Class::Base);
    }
    if (word & 0xFFC0_C000) == 0x9180_0000 || (word & 0xFFC0_C000) == 0xD180_0000 {
        let sub = bit(word, 30);
        let off = (bits(word, 21, 16) as i64) << 4;
        let tag = bits(word, 13, 10);
        let mnem = if sub { "subg" } else { "addg" };
        let ops = vec![xsp(rd), xsp(rn), op_simm(off, 64), op_imm(tag as u64, 4)];
        return insn(mnem, ops, fall(), Class::Mte);
    }
    if (word & 0x1F80_0000) == 0x1100_0000 {
        let sub = bit(word, 30);
        let flags = bit(word, 29);
        let shift = bit(word, 22);
        let imm12 = bits(word, 21, 10);
        let value = (imm12 as u64) << if shift { 12 } else { 0 };
        let dst_sp = !flags;
        if flags && rd == 31 {
            let mnem = if sub { "cmp" } else { "cmn" };
            let ops = vec![stack_ptr(rn, sf), op_imm(value, if sf { 64 } else { 32 })];
            return insn(mnem, ops, fall(), Class::Base);
        }
        if !sub && !flags && !shift && imm12 == 0 && (rd == 31 || rn == 31) {
            return insn("mov", vec![stack_ptr(rd, sf), stack_ptr(rn, sf)], fall(), Class::Base);
        }
        let mnem = match (sub, flags) {
            (false, false) => "add",
            (false, true) => "adds",
            (true, false) => "sub",
            (true, true) => "subs",
        };
        let ops = vec![gpr(rd, sf, dst_sp), stack_ptr(rn, sf), op_imm(value, if sf { 64 } else { 32 })];
        return insn(mnem, ops, fall(), Class::Base);
    }
    if (word & 0x1F80_0000) == 0x1200_0000 {
        let opc = bits(word, 30, 29);
        let n = bits(word, 22, 22);
        let immr = bits(word, 21, 16);
        let imms = bits(word, 15, 10);
        let Some(value) = logical_immediate(sf, n, immr, imms) else {
            return unallocated(word);
        };
        let width = if sf { 64 } else { 32 };
        if opc == 1 && rn == 31 {
            let mut text_ops = vec![gpr(rd, sf, false), op_imm(value, width)];
            let mut built = insn("mov", text_ops.split_off(0), fall(), Class::Base);
            built.text.push_str(&mov_comment(value));
            return built;
        }
        if opc == 3 && rd == 31 {
            return insn("tst", vec![gpr(rn, sf, false), op_imm(value, width)], fall(), Class::Base);
        }
        let mnem = match opc {
            0 => "and",
            1 => "orr",
            2 => "eor",
            _ => "ands",
        };
        return insn(mnem, vec![gpr(rd, sf, false), gpr(rn, sf, false), op_imm(value, width)], fall(), Class::Base);
    }
    if (word & 0x1F80_0000) == 0x1280_0000 {
        let opc = bits(word, 30, 29);
        let hw = bits(word, 22, 21);
        let imm16 = bits(word, 20, 5);
        if opc == 1 || (!sf && hw > 1) {
            return unallocated(word);
        }
        let shift = hw * 16;
        let width = if sf { 64 } else { 32 };
        let mask = if sf { u64::MAX } else { 0xffff_ffff };
        let placed = (imm16 as u64) << shift;
        if opc == 2 {
            let mut ops = vec![gpr(rd, sf, false)];
            if shift == 0 {
                ops.push(op_imm(placed, width));
            } else {
                ops.push(op_imm(imm16 as u64, 16));
                ops.push(op_raw(format!("lsl #{shift}"), 0, vec![other_comp("lsl"), imm_comp(&format!("#{shift}"), shift as i64, 8)]));
            }
            let mut built = insn("mov", ops, fall(), Class::Base);
            built.text.push_str(&mov_comment(placed & mask));
            return built;
        }
        if opc == 0 {
            let value = (!placed) & mask;
            let shown = if sf { value as i64 } else { value as i32 as i64 };
            let mut ops = vec![gpr(rd, sf, false), op_simm(shown, width)];
            if shift != 0 {
                ops = vec![
                    gpr(rd, sf, false),
                    op_imm(imm16 as u64, 16),
                    op_raw(format!("lsl #{shift}"), 0, vec![other_comp("lsl")]),
                ];
                let mut built = insn("movn", ops, fall(), Class::Base);
                built.mnemonic = "mov".into();
                built.text = format!("mov {}, #0x{imm16:x}, lsl #{shift}{}", gpr_name(rd, sf, false), mov_comment((!placed) & mask));
                return built;
            }
            let mut built = insn("mov", ops, fall(), Class::Base);
            built.text.push_str(&mov_comment(value));
            return built;
        }
        let mut ops = vec![gpr(rd, sf, false), op_imm(imm16 as u64, 16)];
        if shift != 0 {
            ops.push(op_raw(format!("lsl #{shift}"), 0, vec![other_comp("lsl")]));
        }
        return insn("movk", ops, fall(), Class::Base);
    }
    if (word & 0x1F80_0000) == 0x1300_0000 {
        return decode_bitfield(word);
    }
    if (word & 0x1F80_0000) == 0x1380_0000 {
        let sfb = bit(word, 31);
        let n = bit(word, 22);
        let rm = bits(word, 20, 16);
        let imms = bits(word, 15, 10);
        if bits(word, 30, 29) != 0 || n != sfb || (!sfb && imms >= 32) {
            return unallocated(word);
        }
        if rn == rm {
            return insn("ror", vec![gpr(rd, sfb, false), gpr(rn, sfb, false), op_dec(imms, 6)], fall(), Class::Base);
        }
        return insn(
            "extr",
            vec![gpr(rd, sfb, false), gpr(rn, sfb, false), gpr(rm, sfb, false), op_dec(imms, 6)],
            fall(),
            Class::Base,
        );
    }
    unallocated(word)
}

fn decode_bitfield(word: u32) -> Insn {
    let sf = bit(word, 31);
    let opc = bits(word, 30, 29);
    let n = bit(word, 22);
    let rd = bits(word, 4, 0);
    let rn = bits(word, 9, 5);
    let immr = bits(word, 21, 16);
    let imms = bits(word, 15, 10);
    let width = if sf { 64 } else { 32 };
    if opc == 3 || n != sf || (!sf && (immr >= 32 || imms >= 32)) {
        return unallocated(word);
    }
    let dst = gpr(rd, sf, false);
    let src = gpr(rn, sf, false);
    if !sf && opc == 2 && immr == 0 && imms == 7 {
        return insn("uxtb", vec![dst, src], fall(), Class::Base);
    }
    if !sf && opc == 2 && immr == 0 && imms == 15 {
        return insn("uxth", vec![dst, src], fall(), Class::Base);
    }
    if !sf && opc == 0 && immr == 0 && imms == 7 {
        return insn("sxtb", vec![dst, src], fall(), Class::Base);
    }
    if !sf && opc == 0 && immr == 0 && imms == 15 {
        return insn("sxth", vec![dst, src], fall(), Class::Base);
    }
    if opc == 0 && sf && immr == 0 && imms == 31 {
        return insn("sxtw", vec![dst, src], fall(), Class::Base);
    }
    if opc == 2 && imms == width - 1 && immr != 0 {
        return insn("lsr", vec![dst, src, op_dec(immr, 6)], fall(), Class::Base);
    }
    if opc == 0 && imms == width - 1 && immr != 0 {
        return insn("asr", vec![dst, src, op_dec(immr, 6)], fall(), Class::Base);
    }
    if opc == 2 && imms + 1 == immr {
        let shift = width - immr;
        return insn("lsl", vec![dst, src, op_dec(shift, 6)], fall(), Class::Base);
    }
    if imms < immr {
        let lsb = (width - immr) % width;
        let wfield = imms + 1;
        let mnem = match opc {
            0 => "sbfiz",
            1 => "bfi",
            _ => "ubfiz",
        };
        return insn(mnem, vec![dst, src, op_dec(lsb, 6), op_dec(wfield, 6)], fall(), Class::Base);
    }
    let lsb = immr;
    let wfield = imms - immr + 1;
    let mnem = match opc {
        0 => "sbfx",
        1 => "bfxil",
        _ => "ubfx",
    };
    insn(mnem, vec![dst, src, op_dec(lsb, 6), op_dec(wfield, 6)], fall(), Class::Base)
}

fn decode_branch(word: u32, pc: u64) -> Insn {
    if (word & 0x7C00_0000) == 0x1400_0000 {
        let link = bit(word, 31);
        let imm = sextract(bits(word, 25, 0), 26) * 4;
        let target = pc_add(pc, imm);
        return if link {
            insn("bl", vec![op_addr(target)], call_direct(vec![target]), Class::Base)
        } else {
            insn("b", vec![op_addr(target)], jump(false, vec![target]), Class::Base)
        };
    }
    if (word & 0x7E00_0000) == 0x3400_0000 {
        let sf = bit(word, 31);
        let nonzero = bit(word, 24);
        let imm = sextract(bits(word, 23, 5), 19) * 4;
        let target = pc_add(pc, imm);
        let mnem = if nonzero { "cbnz" } else { "cbz" };
        return insn(mnem, vec![gpr(bits(word, 4, 0), sf, false), op_addr(target)], jump(true, vec![target]), Class::Base);
    }
    if (word & 0x7E00_0000) == 0x3600_0000 {
        let b5 = bits(word, 31, 31);
        let b40 = bits(word, 23, 19);
        let bitno = (b5 << 5) | b40;
        let nonzero = bit(word, 24);
        let imm = sextract(bits(word, 18, 5), 14) * 4;
        let target = pc_add(pc, imm);
        let wide = bitno >= 32;
        let mnem = if nonzero { "tbnz" } else { "tbz" };
        let ops = vec![gpr(bits(word, 4, 0), wide, false), op_imm(bitno as u64, 6), op_addr(target)];
        return insn(mnem, ops, jump(true, vec![target]), Class::Base);
    }
    if (word & 0xFF00_0010) == 0x5400_0000 || (word & 0xFF00_0010) == 0x5400_0010 {
        let cond = bits(word, 3, 0);
        let imm = sextract(bits(word, 23, 5), 19) * 4;
        let target = pc_add(pc, imm);
        let consistent = bit(word, 4);
        let mnem = format!("{}.{}", if consistent { "bc" } else { "b" }, cond_name(cond));
        return insn_owned(mnem, vec![op_addr(target)], jump(cond < 14, vec![target]), Class::Base);
    }
    if (word & 0xFF00_0000) == 0xD400_0000 {
        let opc = bits(word, 23, 21);
        let imm = bits(word, 20, 5);
        let op2 = bits(word, 4, 2);
        let ll = bits(word, 1, 0);
        let (mnem, flow, class) = match (opc, op2, ll) {
            (0, 0, 1) => ("svc", call_direct(Vec::new()), Class::System),
            (0, 0, 2) => ("hvc", call_direct(Vec::new()), Class::System),
            (0, 0, 3) => ("smc", call_direct(Vec::new()), Class::System),
            (1, 0, 0) => ("brk", terminal(), Class::System),
            (2, 0, 0) => ("hlt", terminal(), Class::System),
            (5, 0, 1) => ("dcps1", terminal(), Class::System),
            (5, 0, 2) => ("dcps2", terminal(), Class::System),
            (5, 0, 3) => ("dcps3", terminal(), Class::System),
            _ => return unallocated(word),
        };
        return insn(mnem, vec![op_imm(imm as u64, 16)], flow, class);
    }
    if (word & 0xFE00_0000) == 0xD600_0000 {
        return decode_branch_reg(word);
    }
    if (word & 0xFFC0_0000) == 0xD500_0000 {
        return decode_system(word);
    }
    if bits(word, 30, 24) == 0b111_0101 && !bit(word, 14) {
        let cc = bits(word, 23, 21);
        let mnem = match cc {
            0b000 => "cbgt",
            0b001 => "cblt",
            0b010 => "cbhi",
            0b011 => "cblo",
            0b110 => "cbeq",
            0b111 => "cbne",
            _ => return unallocated(word),
        };
        let imm = bits(word, 20, 15);
        let target = pc_add(pc, sextract(bits(word, 13, 5), 9) * 4);
        let reg = gpr(bits(word, 4, 0), bit(word, 31), false);
        return insn(mnem, vec![reg, op_imm(imm as u64, 6), op_addr(target)], jump(true, vec![target]), Class::Base);
    }
    if bits(word, 30, 24) == 0b111_0100 && bits(word, 15, 14) == 0 {
        let cc = bits(word, 23, 21);
        let mnem = match cc {
            0b000 => "cbgt",
            0b001 => "cbge",
            0b010 => "cbhi",
            0b011 => "cbhs",
            0b110 => "cbeq",
            0b111 => "cbne",
            _ => return unallocated(word),
        };
        let target = pc_add(pc, sextract(bits(word, 13, 5), 9) * 4);
        let wide = bit(word, 31);
        let ops = vec![gpr(bits(word, 4, 0), wide, false), gpr(bits(word, 20, 16), wide, false), op_addr(target)];
        return insn(mnem, ops, jump(true, vec![target]), Class::Base);
    }
    unallocated(word)
}

fn decode_branch_reg(word: u32) -> Insn {
    if word & 0xFFFF_FBFF == 0xD65F_0BFF || word == 0xD65F_0BFF || word == 0xD65F_0FFF {
        if word == 0xD65F_0BFF {
            return insn("retaa", Vec::new(), ret_flow(), Class::Pac);
        }
        if word == 0xD65F_0FFF {
            return insn("retab", Vec::new(), ret_flow(), Class::Pac);
        }
    }
    if (word & 0xFEFF_F800) == 0xD61F_0800 || (word & 0xFEFF_F800) == 0xD63F_0800 {
        let link = (word & 0xFEFF_F800) == 0xD63F_0800;
        let rn = bits(word, 9, 5);
        let modifier = bits(word, 4, 0);
        let uses_modifier = bit(word, 24);
        if !uses_modifier && modifier != 31 {
            return unallocated(word);
        }
        let key_b = bit(word, 10);
        let mnem = match (link, key_b, uses_modifier) {
            (false, false, false) => "braaz",
            (false, true, false) => "brabz",
            (false, false, true) => "braa",
            (false, true, true) => "brab",
            (true, false, false) => "blraaz",
            (true, true, false) => "blrabz",
            (true, false, true) => "blraa",
            (true, true, true) => "blrab",
        };
        let mut ops = vec![x(rn)];
        if uses_modifier {
            ops.push(x(modifier));
        }
        let flow = if link { call_computed() } else { jump_computed(false) };
        return insn(mnem, ops, flow, Class::Pac);
    }
    if word == 0xD69F_03E0 {
        return insn("eret", Vec::new(), ret_flow(), Class::System);
    }
    if word == 0xD69F_0BFF {
        return insn("eretaa", Vec::new(), ret_flow(), Class::Pac);
    }
    if word == 0xD69F_0FFF {
        return insn("eretab", Vec::new(), ret_flow(), Class::Pac);
    }
    if word == 0xD6BF_03E0 {
        return insn("drps", Vec::new(), ret_flow(), Class::System);
    }
    let rn = bits(word, 9, 5);
    if (word & 0xFFFF_FC1F) == 0xD61F_0000 {
        return insn("br", vec![x(rn)], jump_computed(false), Class::Base);
    }
    if (word & 0xFFFF_FC1F) == 0xD63F_0000 {
        return insn("blr", vec![x(rn)], call_computed(), Class::Base);
    }
    if (word & 0xFFFF_FC1F) == 0xD65F_0000 {
        let ops = if rn == 30 { Vec::new() } else { vec![x(rn)] };
        return insn("ret", ops, ret_flow(), Class::Base);
    }
    unallocated(word)
}

fn decode_system(word: u32) -> Insn {
    if (word & 0xFFFF_F01F) == 0xD503_201F {
        return decode_hint(word);
    }
    if (word & 0xFFFF_F01F) == 0xD503_301F {
        return decode_barrier(word);
    }
    if (word & 0xFFD0_0000) == 0xD510_0000 {
        return decode_mrs_msr(word);
    }
    if (word & 0xFFF8_F01F) == 0xD500_401F {
        return decode_pstate(word);
    }
    if (word & 0xFFC0_0000) == 0xD500_0000 && bits(word, 21, 19) == 0b001 || bits(word, 21, 19) == 0b011 {
        let op1 = bits(word, 18, 16);
        let crn = bits(word, 15, 12);
        let crm = bits(word, 11, 8);
        let op2 = bits(word, 7, 5);
        let rt = bits(word, 4, 0);
        let sysl = bit(word, 21);
        let mnem = if sysl { "sysl" } else { "sys" };
        let mut ops = vec![
            op_dec(op1, 3),
            op_raw(format!("c{crn}"), 5, vec![other_comp(&format!("c{crn}"))]),
            op_raw(format!("c{crm}"), 5, vec![other_comp(&format!("c{crm}"))]),
            op_dec(op2, 3),
        ];
        if sysl {
            ops.insert(0, x(rt));
        } else {
            ops.push(x(rt));
        }
        return insn(mnem, ops, fall(), Class::System);
    }
    unallocated(word)
}

fn decode_hint(word: u32) -> Insn {
    let crm = bits(word, 11, 8);
    let op2 = bits(word, 7, 5);
    let imm = (crm << 3) | op2;
    let (mnem, class) = match (crm, op2) {
        (0, 0) => ("nop", Class::System),
        (0, 1) => ("yield", Class::System),
        (0, 2) => ("wfe", Class::System),
        (0, 3) => ("wfi", Class::System),
        (0, 4) => ("sev", Class::System),
        (0, 5) => ("sevl", Class::System),
        (0, 6) => ("dgh", Class::System),
        (0, 7) => ("xpaclri", Class::Pac),
        (1, 0) => ("pacia1716", Class::Pac),
        (1, 2) => ("pacib1716", Class::Pac),
        (1, 4) => ("autia1716", Class::Pac),
        (1, 6) => ("autib1716", Class::Pac),
        (2, 0) => ("esb", Class::System),
        (2, 1) => ("psb", Class::System),
        (2, 2) => ("tsb", Class::System),
        (2, 4) => ("csdb", Class::System),
        (2, 6) => ("clrbhb", Class::System),
        (3, 0) => ("paciaz", Class::Pac),
        (3, 1) => ("paciasp", Class::Pac),
        (3, 2) => ("pacibz", Class::Pac),
        (3, 3) => ("pacibsp", Class::Pac),
        (3, 4) => ("autiaz", Class::Pac),
        (3, 5) => ("autiasp", Class::Pac),
        (3, 6) => ("autibz", Class::Pac),
        (3, 7) => ("autibsp", Class::Pac),
        (4, 0) | (4, 2) | (4, 4) | (4, 6) => ("bti", Class::Bti),
        _ => return allocated_hint(crm, op2, imm),
    };
    if mnem == "bti" {
        return match op2 {
            0 => insn("bti", Vec::new(), fall(), Class::Bti),
            2 => insn_owned("bti c".into(), Vec::new(), fall(), Class::Bti),
            4 => insn_owned("bti j".into(), Vec::new(), fall(), Class::Bti),
            _ => insn_owned("bti jc".into(), Vec::new(), fall(), Class::Bti),
        };
    }
    if mnem == "psb" {
        return insn_owned("psb csync".into(), Vec::new(), fall(), Class::System);
    }
    if mnem == "tsb" {
        return insn_owned("tsb csync".into(), Vec::new(), fall(), Class::System);
    }
    insn(mnem, Vec::new(), fall(), class)
}

fn hint_named(mnem: &str, operand: Option<&str>) -> Insn {
    match operand {
        Some(name) => insn(mnem, vec![op_raw(name.into(), 6, vec![other_comp(name)])], fall(), Class::System),
        None => insn(mnem, Vec::new(), fall(), Class::System),
    }
}

fn allocated_hint(crm: u32, op2: u32, imm: u32) -> Insn {
    match (crm, op2) {
        (2, 3) => hint_named("gcsb", Some("dsync")),
        (4, 7) => insn("pacm", Vec::new(), fall(), Class::Pac),
        (5, 0) => insn("chkfeat", vec![x(16)], fall(), Class::System),
        (6, 0) => hint_named("stshh", Some("keep")),
        (6, 1) => hint_named("stshh", Some("strm")),
        (6, 2) => hint_named("shuh", None),
        (6, 3) => hint_named("shuh", Some("ph")),
        (6, 4) => hint_named("stcph", None),
        (6, 6) => hint_named("srls", None),
        (6, 7) => hint_named("srls", Some("stshstrm")),
        (7, 0) => hint_named("slbnd", None),
        _ => insn("hint", vec![op_dec(imm, 7)], fall(), Class::System),
    }
}

fn barrier_option(crm: u32) -> Option<&'static str> {
    Some(match crm {
        1 => "oshld",
        2 => "oshst",
        3 => "osh",
        5 => "nshld",
        6 => "nshst",
        7 => "nsh",
        9 => "ishld",
        10 => "ishst",
        11 => "ish",
        13 => "ld",
        14 => "st",
        15 => "sy",
        _ => return None,
    })
}

fn decode_barrier(word: u32) -> Insn {
    let crm = bits(word, 11, 8);
    let op2 = bits(word, 7, 5);
    match op2 {
        2 => {
            let ops = if crm == 15 { Vec::new() } else { vec![op_dec(crm, 4)] };
            insn("clrex", ops, fall(), Class::Atomic)
        }
        4 | 5 => {
            let mnem = if op2 == 4 { "dsb" } else { "dmb" };
            match barrier_option(crm) {
                Some(name) => insn(mnem, vec![op_raw(name.into(), 6, vec![other_comp(name)])], fall(), Class::System),
                None => insn(mnem, vec![op_dec(crm, 4)], fall(), Class::System),
            }
        }
        6 => {
            if crm == 15 {
                insn("isb", Vec::new(), fall(), Class::System)
            } else {
                insn("isb", vec![op_dec(crm, 4)], fall(), Class::System)
            }
        }
        7 if crm == 0 => insn("sb", Vec::new(), fall(), Class::System),
        _ => unallocated(word),
    }
}

fn decode_mrs_msr(word: u32) -> Insn {
    let load = bit(word, 21);
    let op0 = 2 + u32::from(bit(word, 19));
    let op1 = bits(word, 18, 16);
    let crn = bits(word, 15, 12);
    let crm = bits(word, 11, 8);
    let op2 = bits(word, 7, 5);
    let rt = bits(word, 4, 0);
    let name = sys_reg_name(op0, op1, crn, crm, op2);
    let reg = op_raw(name.clone(), 5, vec![other_comp(&name)]);
    if load {
        insn("mrs", vec![x(rt), reg], fall(), Class::System)
    } else {
        insn("msr", vec![reg, x(rt)], fall(), Class::System)
    }
}

fn decode_pstate(word: u32) -> Insn {
    let op1 = bits(word, 18, 16);
    let op2 = bits(word, 7, 5);
    let imm = bits(word, 11, 8);
    if op1 == 0 && op2 == 6 && imm == 0 {
        return insn("cfinv", Vec::new(), fall(), Class::System);
    }
    if op1 == 0 && op2 == 7 && imm == 0 {
        return insn("xaflag", Vec::new(), fall(), Class::System);
    }
    let field = match (op1, op2) {
        (0, 1) => if bit(word, 8) { "daifset" } else { "daifclr" },
        (0, 3) => "pan",
        (0, 4) => "uao",
        (0, 5) => "spsel",
        (0, 6) => "cfinv",
        (0, 7) => "xaflag",
        (1, 0) => "allint",
        (3, 1) => "ssbs",
        (3, 2) => "dit",
        (3, 4) => "tco",
        _ => "",
    };
    if field.is_empty() {
        let raw = format!("s{op1}_{op2}");
        return insn("msr", vec![op_raw(raw.clone(), 5, vec![other_comp(&raw)]), op_dec(imm, 4)], fall(), Class::System);
    }
    if matches!(field, "cfinv" | "xaflag") {
        return insn(field, Vec::new(), fall(), Class::System);
    }
    insn("msr", vec![op_raw(field.into(), 5, vec![other_comp(field)]), op_dec(imm, 4)], fall(), Class::System)
}

fn sys_reg_name(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> String {
    let key = k(op0, op1, crn, crm, op2);
    for (encoded, name) in SYS_REGS {
        if *encoded == key {
            return (*name).to_string();
        }
    }
    format!("S{op0}_{op1}_C{crn}_C{crm}_{op2}")
}

fn k(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
    (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2
}

const SYS_REGS: &[(u32, &str)] = &[
    (k_const(3, 0, 0, 0, 0), "midr_el1"),
    (k_const(3, 0, 0, 0, 5), "mpidr_el1"),
    (k_const(3, 0, 0, 0, 6), "revidr_el1"),
    (k_const(3, 0, 0, 0, 7), "aidr_el1"),
    (k_const(3, 3, 0, 0, 1), "ctr_el0"),
    (k_const(3, 3, 0, 0, 7), "dczid_el0"),
    (k_const(3, 0, 0, 4, 0), "id_aa64pfr0_el1"),
    (k_const(3, 0, 0, 4, 1), "id_aa64pfr1_el1"),
    (k_const(3, 0, 0, 4, 2), "id_aa64pfr2_el1"),
    (k_const(3, 0, 0, 4, 4), "id_aa64zfr0_el1"),
    (k_const(3, 0, 0, 4, 5), "id_aa64smfr0_el1"),
    (k_const(3, 0, 0, 5, 0), "id_aa64dfr0_el1"),
    (k_const(3, 0, 0, 5, 1), "id_aa64dfr1_el1"),
    (k_const(3, 0, 0, 6, 0), "id_aa64isar0_el1"),
    (k_const(3, 0, 0, 6, 1), "id_aa64isar1_el1"),
    (k_const(3, 0, 0, 6, 2), "id_aa64isar2_el1"),
    (k_const(3, 0, 0, 6, 3), "id_aa64isar3_el1"),
    (k_const(3, 0, 0, 7, 0), "id_aa64mmfr0_el1"),
    (k_const(3, 0, 0, 7, 1), "id_aa64mmfr1_el1"),
    (k_const(3, 0, 0, 7, 2), "id_aa64mmfr2_el1"),
    (k_const(3, 0, 0, 7, 3), "id_aa64mmfr3_el1"),
    (k_const(3, 0, 0, 7, 4), "id_aa64mmfr4_el1"),
    (k_const(3, 0, 1, 0, 0), "sctlr_el1"),
    (k_const(3, 4, 1, 0, 0), "sctlr_el2"),
    (k_const(3, 6, 1, 0, 0), "sctlr_el3"),
    (k_const(3, 0, 1, 0, 2), "cpacr_el1"),
    (k_const(3, 4, 1, 1, 2), "cptr_el2"),
    (k_const(3, 6, 1, 1, 2), "cptr_el3"),
    (k_const(3, 0, 2, 0, 0), "ttbr0_el1"),
    (k_const(3, 0, 2, 0, 1), "ttbr1_el1"),
    (k_const(3, 0, 2, 0, 2), "tcr_el1"),
    (k_const(3, 4, 2, 0, 0), "ttbr0_el2"),
    (k_const(3, 4, 2, 0, 2), "tcr_el2"),
    (k_const(3, 6, 2, 0, 0), "ttbr0_el3"),
    (k_const(3, 6, 2, 0, 2), "tcr_el3"),
    (k_const(3, 0, 4, 0, 0), "spsr_el1"),
    (k_const(3, 0, 4, 0, 1), "elr_el1"),
    (k_const(3, 4, 4, 0, 0), "spsr_el2"),
    (k_const(3, 4, 4, 0, 1), "elr_el2"),
    (k_const(3, 6, 4, 0, 0), "spsr_el3"),
    (k_const(3, 6, 4, 0, 1), "elr_el3"),
    (k_const(3, 0, 4, 1, 0), "sp_el0"),
    (k_const(3, 4, 4, 1, 0), "sp_el1"),
    (k_const(3, 6, 4, 1, 0), "sp_el2"),
    (k_const(3, 0, 4, 2, 0), "spsel"),
    (k_const(3, 0, 4, 2, 2), "currentel"),
    (k_const(3, 0, 4, 2, 3), "pan"),
    (k_const(3, 0, 4, 2, 4), "uao"),
    (k_const(3, 3, 4, 2, 0), "nzcv"),
    (k_const(3, 3, 4, 2, 1), "daif"),
    (k_const(3, 3, 4, 2, 5), "dit"),
    (k_const(3, 3, 4, 2, 6), "ssbs"),
    (k_const(3, 3, 4, 2, 7), "tco"),
    (k_const(3, 3, 4, 4, 0), "fpcr"),
    (k_const(3, 3, 4, 4, 1), "fpsr"),
    (k_const(3, 0, 5, 1, 0), "afsr0_el1"),
    (k_const(3, 0, 5, 1, 1), "afsr1_el1"),
    (k_const(3, 0, 5, 2, 0), "esr_el1"),
    (k_const(3, 4, 5, 2, 0), "esr_el2"),
    (k_const(3, 6, 5, 2, 0), "esr_el3"),
    (k_const(3, 0, 6, 0, 0), "far_el1"),
    (k_const(3, 4, 6, 0, 0), "far_el2"),
    (k_const(3, 6, 6, 0, 0), "far_el3"),
    (k_const(3, 0, 10, 2, 0), "mair_el1"),
    (k_const(3, 4, 10, 2, 0), "mair_el2"),
    (k_const(3, 6, 10, 2, 0), "mair_el3"),
    (k_const(3, 0, 10, 3, 0), "amair_el1"),
    (k_const(3, 0, 12, 0, 0), "vbar_el1"),
    (k_const(3, 4, 12, 0, 0), "vbar_el2"),
    (k_const(3, 6, 12, 0, 0), "vbar_el3"),
    (k_const(3, 0, 12, 1, 0), "isr_el1"),
    (k_const(3, 0, 13, 0, 1), "contextidr_el1"),
    (k_const(3, 3, 13, 0, 2), "tpidr_el0"),
    (k_const(3, 3, 13, 0, 3), "tpidrro_el0"),
    (k_const(3, 0, 13, 0, 4), "tpidr_el1"),
    (k_const(3, 4, 13, 0, 2), "tpidr_el2"),
    (k_const(3, 6, 13, 0, 2), "tpidr_el3"),
    (k_const(3, 3, 14, 0, 0), "cntfrq_el0"),
    (k_const(3, 3, 14, 0, 1), "cntpct_el0"),
    (k_const(3, 3, 14, 0, 2), "cntvct_el0"),
    (k_const(3, 3, 14, 2, 0), "cntp_tval_el0"),
    (k_const(3, 3, 14, 2, 1), "cntp_ctl_el0"),
    (k_const(3, 3, 14, 2, 2), "cntp_cval_el0"),
    (k_const(3, 3, 14, 3, 0), "cntv_tval_el0"),
    (k_const(3, 3, 14, 3, 1), "cntv_ctl_el0"),
    (k_const(3, 3, 14, 3, 2), "cntv_cval_el0"),
    (k_const(3, 0, 14, 0, 0), "cntfrq_el0"),
    (k_const(3, 4, 14, 0, 3), "cntvoff_el2"),
    (k_const(3, 0, 1, 0, 1), "actlr_el1"),
    (k_const(3, 0, 5, 3, 0), "erridr_el1"),
    (k_const(3, 0, 5, 3, 1), "errselr_el1"),
    (k_const(3, 0, 12, 12, 0), "icc_iar0_el1"),
    (k_const(3, 0, 12, 8, 0), "icc_iar1_el1"),
    (k_const(3, 0, 12, 12, 1), "icc_eoir0_el1"),
    (k_const(3, 0, 12, 8, 1), "icc_eoir1_el1"),
    (k_const(3, 0, 12, 12, 5), "icc_sre_el1"),
    (k_const(3, 0, 12, 12, 4), "icc_ctlr_el1"),
    (k_const(3, 0, 12, 12, 6), "icc_igrpen0_el1"),
    (k_const(3, 0, 12, 12, 7), "icc_igrpen1_el1"),
    (k_const(3, 0, 12, 11, 1), "icc_dir_el1"),
    (k_const(3, 0, 12, 8, 4), "icc_pmr_el1"),
    (k_const(3, 0, 10, 2, 2), "gcr_el1"),
    (k_const(3, 0, 10, 2, 3), "tfsre0_el1"),
    (k_const(3, 0, 13, 0, 6), "tpidr2_el0"),
    (k_const(3, 0, 1, 2, 0), "zcr_el1"),
    (k_const(3, 4, 1, 2, 0), "zcr_el2"),
    (k_const(3, 6, 1, 2, 0), "zcr_el3"),
    (k_const(3, 0, 1, 2, 6), "smcr_el1"),
    (k_const(3, 4, 1, 2, 6), "smcr_el2"),
    (k_const(3, 6, 1, 2, 6), "smcr_el3"),
    (k_const(3, 3, 4, 2, 3), "svcr"),
    (k_const(3, 3, 4, 4, 2), "smidr_el1"),
    (k_const(3, 3, 4, 4, 3), "smpri_el1"),
    (k_const(3, 3, 4, 4, 4), "smprimap_el2"),
];

const fn k_const(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
    (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2
}

fn decode_load_store(word: u32, pc: u64) -> Insn {
    // Advanced SIMD load/store structures live in the scalar load/store space:
    // bit 31 is 0 and bits 29:25 are 00110. Bit 24 selects a lane (1) or a
    // whole-register structure (0). Reserved patterns in that space stay
    // unallocated instead of falling through.
    if !bit(word, 31) && bits(word, 29, 25) == 0b00110 {
        return decode_advsimd_structure(word);
    }
    if bits(word, 31, 23) == 0b1_1001_0011 && !bit(word, 21) {
        return decode_cas_unprivileged(word);
    }
    if (word & 0x3F00_0000) == 0x0800_0000 {
        return decode_exclusive(word);
    }
    if (word & 0x3A00_0000) == 0x2800_0000 && !bit(word, 25) {
        return decode_pair(word);
    }
    if (word & 0x3B00_0000) == 0x1800_0000 {
        return decode_literal(word, pc);
    }
    if bits(word, 31, 24) == 0xF8 && bits(word, 22, 21) == 0b01 && !bit(word, 11) && bit(word, 10) {
        let rn = bits(word, 9, 5);
        let rt = bits(word, 4, 0);
        let imm9 = sextract(bits(word, 20, 12), 9);
        let offset = imm9 * 8;
        let mnem = if bit(word, 23) { "ldrab" } else { "ldraa" };
        let base = gpr_name(rn, true, true);
        let mem = if offset == 0 {
            format!("[{base}]")
        } else if offset < 0 {
            format!("[{base}, #-0x{:x}]", offset.unsigned_abs())
        } else {
            format!("[{base}, #0x{offset:x}]")
        };
        let address = op_raw(mem, 3, vec![reg_comp(&base, rn, 64), imm_comp(&offset.to_string(), offset, 64)]);
        return insn(mnem, vec![x(rt), address], fall(), Class::Pac);
    }
    if matches!(word & 0xFFFF_FC00, 0xF8BF_C000 | 0xB8BF_C000 | 0x78BF_C000 | 0x38BF_C000) {
        return decode_single(word);
    }
    if bits(word, 29, 24) == 0b111000 && bit(word, 21) && bits(word, 11, 10) == 0 {
        return decode_lse(word);
    }
    if bits(word, 29, 27) == 0b111 {
        return decode_single(word);
    }
    // SIMD&FP unscaled acquire-load and release-store. Bits 29:27 are 011,
    // so the 111 family above does not see them. V is 1, bits 25:24 are 01,
    // bit 21 is 0, and bits 11:10 are 10. The signed imm9 is a byte offset.
    if bits(word, 29, 24) == 0b011101 && !bit(word, 21) && bits(word, 11, 10) == 0b10 {
        return decode_simd_ldapur_stlur(word);
    }
    unallocated(word)
}

fn structure_arrangement(q: bool, size: u32) -> Option<&'static str> {
    Some(match (q, size) {
        (false, 0) => "8b",
        (true, 0) => "16b",
        (false, 1) => "4h",
        (true, 1) => "8h",
        (false, 2) => "2s",
        (true, 2) => "4s",
        (false, 3) => "1d",
        (true, 3) => "2d",
        _ => return None,
    })
}

fn structure_name(load: bool, lanes: u32, replicate: bool) -> String {
    let op = if load { "ld" } else { "st" };
    if replicate { format!("{op}{lanes}r") } else { format!("{op}{lanes}") }
}

fn vector_group(first: u32, count: u32, suffix: &str, index: Option<u32>, width: u32) -> Op {
    let mut names = Vec::with_capacity(count as usize);
    let mut comps = Vec::with_capacity(count as usize + 1);
    for step in 0..count {
        let n = (first + step) & 31;
        names.push(format!("v{n}.{suffix}"));
        comps.push(reg_comp(&format!("v{n}"), n, width));
    }
    let body = names.join(", ");
    let raw = match index {
        Some(index) => {
            comps.push(imm_comp(&index.to_string(), index as i64, 4));
            format!("{{{body}}}[{index}]")
        }
        None => format!("{{{body}}}"),
    };
    op_raw(raw, 1, comps)
}

fn structure_address(rn: u32, tail: Option<(String, Comp)>) -> Op {
    let base = gpr_name(rn, true, true);
    let mut comps = vec![reg_comp(&base, rn, 64)];
    let raw = match tail {
        None => format!("[{base}]"),
        Some((text, extra)) => {
            comps.push(extra);
            format!("[{base}], {text}")
        }
    };
    op_raw(raw, 3, comps)
}

fn structure_tail(post: bool, rm: u32, bytes: u32) -> Option<(String, Comp)> {
    if !post {
        return None;
    }
    if rm == 31 {
        let text = format!("#{bytes}");
        Some((text.clone(), imm_comp(&text, bytes as i64, 32)))
    } else {
        let text = gpr_name(rm, true, false);
        Some((text.clone(), reg_comp(&text, rm, 64)))
    }
}

fn decode_advsimd_structure(word: u32) -> Insn {
    if bit(word, 24) { decode_advsimd_single(word) } else { decode_advsimd_multiple(word) }
}

fn decode_advsimd_multiple(word: u32) -> Insn {
    if bit(word, 21) {
        return unallocated(word);
    }
    let post = bit(word, 23);
    let load = bit(word, 22);
    let rm = bits(word, 20, 16);
    if !post && rm != 0 {
        return unallocated(word);
    }
    let opcode = bits(word, 15, 12);
    let (lanes, regs, selem) = match opcode {
        0b0000 => (4, 4, 4),
        0b0010 => (1, 4, 1),
        0b0100 => (3, 3, 3),
        0b0110 => (1, 3, 1),
        0b0111 => (1, 1, 1),
        0b1000 => (2, 2, 2),
        0b1010 => (1, 2, 1),
        _ => return unallocated(word),
    };
    let q = bit(word, 30);
    let size = bits(word, 11, 10);
    // .1d is defined for LD1/ST1 only. LD2, LD3, and LD4 reserve it.
    if size == 3 && !q && selem != 1 {
        return unallocated(word);
    }
    let Some(arr) = structure_arrangement(q, size) else {
        return unallocated(word);
    };
    let Some(bytes) = (regs as u32).checked_mul(if q { 16 } else { 8 }) else {
        return unallocated(word);
    };
    let list = vector_group(bits(word, 4, 0), regs, arr, None, if q { 128 } else { 64 });
    let mem = structure_address(bits(word, 9, 5), structure_tail(post, rm, bytes));
    insn_owned(structure_name(load, lanes, false), vec![list, mem], fall(), Class::FpSimd)
}

fn single_lane(opcode: u32, size: u32, s: bool, q: bool) -> Option<(&'static str, Option<u32>, u32, bool)> {
    match opcode >> 1 {
        0b00 => {
            let index = ((q as u32) << 3) | ((s as u32) << 2) | size;
            Some(("b", Some(index), 1, false))
        }
        0b01 => {
            if size & 1 == 1 {
                return None;
            }
            let index = ((q as u32) << 2) | ((s as u32) << 1) | (size >> 1);
            Some(("h", Some(index), 2, false))
        }
        0b10 => {
            if size & 2 != 0 {
                return None;
            }
            if size & 1 == 0 {
                let index = ((q as u32) << 1) | (s as u32);
                Some(("s", Some(index), 4, false))
            } else if s {
                None
            } else {
                Some(("d", Some(u32::from(q)), 8, false))
            }
        }
        0b11 => {
            if s {
                return None;
            }
            let suffix = structure_arrangement(q, size)?;
            let bytes = 1u32.checked_shl(size)?;
            Some((suffix, None, bytes, true))
        }
        _ => None,
    }
}

fn decode_advsimd_single(word: u32) -> Insn {
    let post = bit(word, 23);
    let load = bit(word, 22);
    let r = bit(word, 21);
    let rm = bits(word, 20, 16);
    let q = bit(word, 30);
    let opcode = bits(word, 15, 13);
    let s = bit(word, 12);
    let size = bits(word, 11, 10);
    let rn = bits(word, 9, 5);
    let rt = bits(word, 4, 0);
    if !post && bits(word, 20, 17) != 0 {
        return unallocated(word);
    }
    if !post && bit(word, 16) {
        // Acquire and release forms occupy the no-offset slot with the low
        // address bit set. Only the 64-bit one-register form is allocated.
        if r || opcode != 0b100 || s || size != 0b01 {
            return unallocated(word);
        }
        let list = vector_group(rt, 1, "d", Some(u32::from(q)), 128);
        let mem = structure_address(rn, None);
        let mnem = if load { "ldap1" } else { "stl1" };
        return insn(mnem, vec![list, mem], fall(), Class::FpSimd);
    }
    let Some((suffix, index, ebytes, replicate)) = single_lane(opcode, size, s, q) else {
        return unallocated(word);
    };
    if replicate && !load {
        return unallocated(word);
    }
    let lanes = ((opcode & 1) << 1) | u32::from(r);
    let regs = lanes + 1;
    let Some(bytes) = regs.checked_mul(ebytes) else {
        return unallocated(word);
    };
    let width = if replicate { if q { 128 } else { 64 } } else { 128 };
    let list = vector_group(rt, regs, suffix, index, width);
    let mem = structure_address(rn, structure_tail(post, rm, bytes));
    insn_owned(structure_name(load, regs, replicate), vec![list, mem], fall(), Class::FpSimd)
}

fn decode_lse(word: u32) -> Insn {
    let size = bits(word, 31, 30);
    let acquire = bit(word, 23);
    let release = bit(word, 22);
    let rs = bits(word, 20, 16);
    let opc = bits(word, 15, 12);
    let rn = bits(word, 9, 5);
    let rt = bits(word, 4, 0);
    let Some(mnem) = atomic_name(opc, acquire, release, size) else {
        return unallocated(word);
    };
    let wide = size == 3;
    let mem = op_raw(format!("[{}]", gpr_name(rn, true, true)), 3, vec![reg_comp(&gpr_name(rn, true, true), rn, 64)]);
    insn(mnem, vec![if wide { x(rs) } else { w(rs) }, if wide { x(rt) } else { w(rt) }, mem], fall(), Class::Atomic)
}

fn decode_literal(word: u32, pc: u64) -> Insn {
    let opc = bits(word, 31, 30);
    let simd = bit(word, 26);
    let imm = sextract(bits(word, 23, 5), 19) * 4;
    let target = pc_add(pc, imm);
    let rt = bits(word, 4, 0);
    if !simd && opc == 3 {
        return insn("prfm", vec![prfm_op(rt), op_addr(target)], fall(), Class::Base);
    }
    if !simd && opc == 2 {
        let ops = vec![x(rt), op_addr(target)];
        return insn("ldrsw", ops, fall(), Class::Base);
    }
    if opc == 3 {
        return unallocated(word);
    }
    let (mnem, reg) = if simd {
        let reg = match opc {
            0 => vreg(rt, "s", 32),
            1 => vreg(rt, "d", 64),
            _ => vreg(rt, "q", 128),
        };
        ("ldr", reg)
    } else if opc == 0 {
        ("ldr", w(rt))
    } else {
        ("ldr", x(rt))
    };
    let reference = Flow { kind: "fallthrough", conditional: false, computed: false, destinations: vec![target] };
    insn(mnem, vec![reg, op_addr(target)], reference, if simd { Class::FpSimd } else { Class::Base })
}

fn prfm_op(rt: u32) -> Op {
    let ty = match (rt >> 3) & 3 {
        0 => "pld",
        1 => "pli",
        2 => "pst",
        _ => "pld",
    };
    let target = match (rt >> 1) & 3 {
        0 => "l1",
        1 => "l2",
        2 => "l3",
        _ => "l1",
    };
    let policy = if rt & 1 == 0 { "keep" } else { "strm" };
    if (rt >> 3) & 3 == 3 {
        return op_dec(rt, 5);
    }
    let raw = format!("{ty}{target}{policy}");
    op_raw(raw.clone(), 6, vec![other_comp(&raw)])
}

fn decode_pair(word: u32) -> Insn {
    let opc = bits(word, 31, 30);
    let simd = bit(word, 26);
    let mode = bits(word, 24, 23);
    let load = bit(word, 22);
    let imm7 = sextract(bits(word, 21, 15), 7);
    let rt2 = bits(word, 14, 10);
    let rn = bits(word, 9, 5);
    let rt = bits(word, 4, 0);
    let unprivileged = opc == 3;
    if !simd && opc == 1 {
        return unallocated(word);
    }
    let scale: i64 = if simd {
        match opc {
            0 => 4,
            1 => 8,
            _ => 16,
        }
    } else if opc == 0 {
        4
    } else {
        8
    };
    let offset = imm7 * scale;
    let (r1, r2, class) = if simd {
        let (a, b) = match opc {
            0 => (vreg(rt, "s", 32), vreg(rt2, "s", 32)),
            1 => (vreg(rt, "d", 64), vreg(rt2, "d", 64)),
            _ => (vreg(rt, "q", 128), vreg(rt2, "q", 128)),
        };
        (a, b, Class::FpSimd)
    } else if opc >= 2 {
        (x(rt), x(rt2), Class::Base)
    } else {
        (w(rt), w(rt2), Class::Base)
    };
    let mem = pair_mem(rn, offset, mode);
    let mnem = if unprivileged {
        match (mode == 0, load) {
            (true, true) => "ldtnp",
            (true, false) => "sttnp",
            (false, true) => "ldtp",
            (false, false) => "sttp",
        }
    } else if mode == 0 {
        if load { "ldnp" } else { "stnp" }
    } else if load {
        "ldp"
    } else {
        "stp"
    };
    insn(mnem, vec![r1, r2, mem], fall(), class)
}

fn pair_mem(rn: u32, offset: i64, mode: u32) -> Op {
    let base = gpr_name(rn, true, true);
    let off = signed_hex(offset);
    let raw = match mode {
        0 | 2 => {
            if offset == 0 && mode == 2 {
                format!("[{base}]")
            } else {
                format!("[{base}, {off}]")
            }
        }
        1 => format!("[{base}], {off}"),
        _ => format!("[{base}, {off}]!"),
    };
    op_raw(raw, 3, vec![reg_comp(&gpr_name(rn, true, true), rn, 64), imm_comp(&signed_hex(offset), offset, 64)])
}

fn signed_hex(value: i64) -> String {
    if value < 0 {
        format!("#-0x{:x}", value.unsigned_abs())
    } else {
        format!("#0x{value:x}")
    }
}

fn vreg(n: u32, prefix: &str, width: u32) -> Op {
    let text = format!("{prefix}{n}");
    op_reg(text, n, width)
}

fn decode_single(word: u32) -> Insn {
    if (word & 0xFFFF_FC00) == 0xF8BF_C000 || (word & 0xFFFF_FC00) == 0xB8BF_C000
        || (word & 0xFFFF_FC00) == 0x78BF_C000 || (word & 0xFFFF_FC00) == 0x38BF_C000
    {
        let size = bits(word, 31, 30);
        let rt = bits(word, 4, 0);
        let rn = bits(word, 9, 5);
        let (mnem, reg) = match size {
            0 => ("ldaprb", w(rt)),
            1 => ("ldaprh", w(rt)),
            2 => ("ldapr", w(rt)),
            _ => ("ldapr", x(rt)),
        };
        let mem = op_raw(format!("[{}]", gpr_name(rn, true, true)), 3, vec![reg_comp(&gpr_name(rn, true, true), rn, 64)]);
        return insn(mnem, vec![reg, mem], fall(), Class::Atomic);
    }
    let size = bits(word, 31, 30);
    let simd = bit(word, 26);
    let opc = bits(word, 23, 22);
    let rn = bits(word, 9, 5);
    let rt = bits(word, 4, 0);
    if bits(word, 25, 24) == 0b01 {
        let imm12 = bits(word, 21, 10);
        return finish_mem(size, simd, opc, rt, rn, (imm12 as i64) * scale_of(size, simd, opc), 0, None, word);
    }
    if bits(word, 25, 24) == 0b00 && !bit(word, 21) {
        let imm9 = sextract(bits(word, 20, 12), 9);
        let mode = bits(word, 11, 10);
        return finish_mem(size, simd, opc, rt, rn, imm9, mode + 1, None, word);
    }
    if bits(word, 25, 24) == 0b00 && bit(word, 21) && bits(word, 11, 10) == 0b10 {
        let rm = bits(word, 20, 16);
        let option = bits(word, 15, 13);
        let s = bit(word, 12);
        return finish_reg_mem(size, simd, opc, rt, rn, rm, option, s, word);
    }
    unallocated(word)
}

fn decode_simd_ldapur_stlur(word: u32) -> Insn {
    let size = bits(word, 31, 30);
    let opc = bits(word, 23, 22);
    let rn = bits(word, 9, 5);
    let rt = bits(word, 4, 0);
    let Some((reg, _, _)) = mem_reg(size, true, opc, rt) else {
        return unallocated(word);
    };
    let mnem = if opc & 1 == 1 { "ldapur" } else { "stlur" };
    let offset = sextract(bits(word, 20, 12), 9);
    let mem = mem_text(rn, offset, 0, None);
    insn(mnem, vec![reg, mem], fall(), Class::FpSimd)
}

fn scale_of(size: u32, simd: bool, opc: u32) -> i64 {
    if simd && size == 0 && opc >= 2 {
        16
    } else {
        1i64 << size
    }
}

fn mem_reg(size: u32, simd: bool, opc: u32, rt: u32) -> Option<(Op, bool, u32)> {
    if !simd {
        let load = opc & 1 == 1 || opc == 2;
        let reg = match (size, opc) {
            (0, 0 | 1 | 3) => w(rt),
            (0, 2) => x(rt),
            (1, 0 | 1 | 3) => w(rt),
            (1, 2) => x(rt),
            (2, 0 | 1) => w(rt),
            (2, 2) => x(rt),
            (3, 0 | 1) => x(rt),
            (3, 2) => return None,
            _ => return None,
        };
        let _ = load;
        return Some((reg, opc == 0 || (size <= 1 && opc == 0), access_width(size, simd, opc)));
    }
    let (reg, width) = match (size, opc) {
        (0, 0 | 1) => (vreg(rt, "b", 8), 8),
        (0, 2 | 3) => (vreg(rt, "q", 128), 128),
        (1, 0 | 1) => (vreg(rt, "h", 16), 16),
        (2, 0 | 1) => (vreg(rt, "s", 32), 32),
        (3, 0 | 1) => (vreg(rt, "d", 64), 64),
        _ => return None,
    };
    Some((reg, opc & 1 == 0, width))
}

fn access_width(size: u32, simd: bool, opc: u32) -> u32 {
    if simd && size == 0 && opc >= 2 {
        128
    } else {
        8 << size
    }
}

fn mnemonic_mem(size: u32, simd: bool, opc: u32, mode_kind: u32) -> Option<(&'static str, bool)> {
    let unscaled = mode_kind == 1;
    let unpriv = mode_kind == 3;
    if !simd && size == 3 && opc == 2 {
        return Some((if unscaled { "prfum" } else { "prfm" }, false));
    }
    if simd {
        let load = opc & 1 == 1 || (size == 0 && opc == 3);
        if matches!((size, opc), (1, 2 | 3) | (2, 2 | 3) | (3, 2 | 3)) {
            return None;
        }
        let mnem = if unscaled {
            if load { "ldur" } else { "stur" }
        } else if load {
            "ldr"
        } else {
            "str"
        };
        return Some((mnem, load));
    }
    let (store, load, load64) = match size {
        0 => ("strb", "ldrb", "ldrsb"),
        1 => ("strh", "ldrh", "ldrsh"),
        2 => ("str", "ldr", "ldrsw"),
        _ => ("str", "ldr", ""),
    };
    if unpriv {
        let mnem = match (size, opc) {
            (0, 0) => "sttrb",
            (0, 1) => "ldtrb",
            (0, 2) => "ldtrsb",
            (0, 3) => "ldtrsb",
            (1, 0) => "sttrh",
            (1, 1) => "ldtrh",
            (1, 2) => "ldtrsh",
            (1, 3) => "ldtrsh",
            (2, 0) => "sttr",
            (2, 1) => "ldtr",
            (2, 2) => "ldtrsw",
            (3, 0) => "sttr",
            (3, 1) => "ldtr",
            _ => return None,
        };
        return Some((mnem, opc != 0));
    }
    if unscaled {
        let mnem = match (size, opc) {
            (0, 0) => "sturb",
            (0, 1) => "ldurb",
            (0, 2) => "ldursb",
            (0, 3) => "ldursb",
            (1, 0) => "sturh",
            (1, 1) => "ldurh",
            (1, 2) => "ldursh",
            (1, 3) => "ldursh",
            (2, 0) => "stur",
            (2, 1) => "ldur",
            (2, 2) => "ldursw",
            (3, 0) => "stur",
            (3, 1) => "ldur",
            _ => return None,
        };
        return Some((mnem, opc != 0));
    }
    let mnem = match opc {
        0 => store,
        1 => load,
        2 => {
            if load64.is_empty() {
                return None;
            }
            load64
        }
        3 => {
            if size >= 2 {
                return None;
            }
            load64
        }
        _ => return None,
    };
    Some((mnem, opc != 0))
}

fn finish_mem(size: u32, simd: bool, opc: u32, rt: u32, rn: u32, offset: i64, mode_kind: u32, extra: Option<Op>, word: u32) -> Insn {
    if !simd && size == 3 && opc == 2 && mode_kind == 0 {
        let mem = mem_text(rn, offset, mode_kind, None);
        return insn("prfm", vec![prfm_op(rt), mem], fall(), Class::Base);
    }
    let Some((mnem, _)) = mnemonic_mem(size, simd, opc, mode_kind) else {
        return unallocated(word);
    };
    let Some((reg, _, _)) = mem_reg(size, simd, opc, rt) else {
        return unallocated(word);
    };
    if mnem == "prfm" || mnem == "prfum" {
        let mem = mem_text(rn, offset, mode_kind, None);
        return insn(mnem, vec![prfm_op(rt), mem], fall(), Class::Base);
    }
    let mem = mem_text(rn, offset, mode_kind, extra.as_ref().map(|op| op.raw.as_str()));
    let class = if simd { Class::FpSimd } else { Class::Base };
    let _ = extra;
    insn(mnem, vec![reg, mem], fall(), class)
}

fn mem_text(rn: u32, offset: i64, mode_kind: u32, index: Option<&str>) -> Op {
    let base = gpr_name(rn, true, true);
    let raw = if let Some(index) = index {
        format!("[{base}, {index}]")
    } else {
        match mode_kind {
            0 => {
                if offset == 0 {
                    format!("[{base}]")
                } else {
                    format!("[{base}, {}]", signed_hex(offset))
                }
            }
            1 => format!("[{base}, {}]", signed_hex(offset)),
            2 => format!("[{base}], {}", signed_hex(offset)),
            3 => format!("[{base}]"),
            _ => format!("[{base}, {}]!", signed_hex(offset)),
        }
    };
    let fixed = if mode_kind == 3 {
        format!("[{base}]")
    } else {
        raw
    };
    op_raw(fixed, 3, vec![reg_comp(&base, rn, 64), imm_comp(&signed_hex(offset), offset, 64)])
}

fn finish_reg_mem(size: u32, simd: bool, opc: u32, rt: u32, rn: u32, rm: u32, option: u32, s: bool, word: u32) -> Insn {
    let Some((mnem, _)) = mnemonic_mem(size, simd, opc, 0) else {
        return unallocated(word);
    };
    let amount = if s { scale_of(size, simd, opc).trailing_zeros() } else { 0 };
    let (index_wide, extend) = match option {
        0b010 => (false, "uxtw"),
        0b011 => (true, "lsl"),
        0b110 => (false, "sxtw"),
        0b111 => (true, "sxtx"),
        _ => return unallocated(word),
    };
    let index_reg = gpr_name(rm, index_wide, false);
    let index = if extend == "lsl" && amount == 0 {
        index_reg.clone()
    } else if extend == "lsl" {
        format!("{index_reg}, lsl #{amount}")
    } else if amount == 0 {
        format!("{index_reg}, {extend}")
    } else {
        format!("{index_reg}, {extend} #{amount}")
    };
    if mnem == "prfm" {
        let mem = op_raw(format!("[{}, {index}]", gpr_name(rn, true, true)), 3, vec![reg_comp(&gpr_name(rn, true, true), rn, 64)]);
        return insn("prfm", vec![prfm_op(rt), mem], fall(), Class::Base);
    }
    let Some((reg, _, _)) = mem_reg(size, simd, opc, rt) else {
        return unallocated(word);
    };
    let mem = op_raw(
        format!("[{}, {index}]", gpr_name(rn, true, true)),
        3,
        vec![reg_comp(&gpr_name(rn, true, true), rn, 64), reg_comp(&index_reg, rm, if index_wide { 64 } else { 32 })],
    );
    insn(mnem, vec![reg, mem], fall(), if simd { Class::FpSimd } else { Class::Base })
}

fn decode_exclusive(word: u32) -> Insn {
    let size = bits(word, 31, 30);
    let o2 = bit(word, 23);
    let l = bit(word, 22);
    let o1 = bit(word, 21);
    let rs = bits(word, 20, 16);
    let o0 = bit(word, 15);
    let rt2 = bits(word, 14, 10);
    let rn = bits(word, 9, 5);
    let rt = bits(word, 4, 0);
    let mem = op_raw(format!("[{}]", gpr_name(rn, true, true)), 3, vec![reg_comp(&gpr_name(rn, true, true), rn, 64)]);
    if o2 && o1 && rt2 == 31 {
        let mnem = match (size, l, o0) {
            (0, false, false) => "casb",
            (0, true, false) => "casab",
            (0, false, true) => "caslb",
            (0, true, true) => "casalb",
            (1, false, false) => "cash",
            (1, true, false) => "casah",
            (1, false, true) => "caslh",
            (1, true, true) => "casalh",
            (2, false, false) => "cas",
            (2, true, false) => "casa",
            (2, false, true) => "casl",
            (2, true, true) => "casal",
            (3, false, false) => "cas",
            (3, true, false) => "casa",
            (3, false, true) => "casl",
            (3, true, true) => "casal",
            _ => return unallocated(word),
        };
        let wide = size == 3;
        return insn(mnem, vec![gpr(rs, wide, false), gpr(rt, wide, false), mem], fall(), Class::Atomic);
    }
    if !bit(word, 31) && o1 && !o2 && rt2 == 31 && rs % 2 == 0 && rt % 2 == 0 {
        let wide = bit(word, 30);
        let mnem = match (l, o0) {
            (false, false) => "casp",
            (true, false) => "caspa",
            (false, true) => "caspl",
            (true, true) => "caspal",
        };
        return insn(
            mnem,
            vec![gpr(rs, wide, false), gpr(rs + 1, wide, false), gpr(rt, wide, false), gpr(rt + 1, wide, false), mem],
            fall(),
            Class::Atomic,
        );
    }
    if !o2 && !o1 && rt2 == 31 && rs == 31 && l {
        let mnem = match (size, o0) {
            (0, false) => "ldxrb",
            (0, true) => "ldaxrb",
            (1, false) => "ldxrh",
            (1, true) => "ldaxrh",
            (_, false) => "ldxr",
            (_, true) => "ldaxr",
        };
        let reg = if size == 3 { x(rt) } else { w(rt) };
        return insn(mnem, vec![reg, mem], fall(), Class::Atomic);
    }
    if !o2 && !o1 && rt2 == 31 && !l {
        let mnem = match (size, o0) {
            (0, false) => "stxrb",
            (0, true) => "stlxrb",
            (1, false) => "stxrh",
            (1, true) => "stlxrh",
            (_, false) => "stxr",
            (_, true) => "stlxr",
        };
        let data = if size == 3 { x(rt) } else { w(rt) };
        return insn(mnem, vec![w(rs), data, mem], fall(), Class::Atomic);
    }
    if o2 && !o1 && o0 {
        let mnem = match (size, l) {
            (0, false) => "stlrb",
            (0, true) => "ldarb",
            (1, false) => "stlrh",
            (1, true) => "ldarh",
            (2, false) => "stlr",
            (2, true) => "ldar",
            (3, false) => "stlr",
            (3, true) => "ldar",
            _ => return unallocated(word),
        };
        let reg = if size == 3 { x(rt) } else { w(rt) };
        return insn(mnem, vec![reg, mem], fall(), Class::Atomic);
    }
    if !o2 && o1 && (size == 2 || size == 3) {
        let wide = size == 3;
        let mnem = match (l, o0) {
            (true, false) => "ldxp",
            (true, true) => "ldaxp",
            (false, false) => "stxp",
            (false, true) => "stlxp",
        };
        if l && rs != 31 {
            return unallocated(word);
        }
        if l {
            return insn(mnem, vec![gpr(rt, wide, false), gpr(rt2, wide, false), mem], fall(), Class::Atomic);
        }
        return insn(mnem, vec![w(rs), gpr(rt, wide, false), gpr(rt2, wide, false), mem], fall(), Class::Atomic);
    }
    unallocated(word)
}

fn decode_cas_unprivileged(word: u32) -> Insn {
    let load = bit(word, 22);
    let release = bit(word, 15);
    let rs = bits(word, 20, 16);
    let rn = bits(word, 9, 5);
    let rt = bits(word, 4, 0);
    let mnem = match (load, release) {
        (false, false) => "cast",
        (true, false) => "casat",
        (false, true) => "caslt",
        (true, true) => "casalt",
    };
    let mem = op_raw(format!("[{}]", gpr_name(rn, true, true)), 3, vec![reg_comp(&gpr_name(rn, true, true), rn, 64)]);
    insn(mnem, vec![x(rs), x(rt), mem], fall(), Class::Atomic)
}

fn atomic_name(opc: u32, acquire: bool, release: bool, size: u32) -> Option<&'static str> {
    let base = match opc {
        0b0000 => "ldadd",
        0b0001 => "ldclr",
        0b0010 => "ldeor",
        0b0011 => "ldset",
        0b0100 => "ldsmax",
        0b0101 => "ldsmin",
        0b0110 => "ldumax",
        0b0111 => "ldumin",
        0b1000 => "swp",
        _ => return None,
    };
    if size > 3 {
        return None;
    }
    let suffix = match (size, acquire, release) {
        (0, false, false) => "b",
        (0, true, false) => "ab",
        (0, false, true) => "lb",
        (0, true, true) => "alb",
        (1, false, false) => "h",
        (1, true, false) => "ah",
        (1, false, true) => "lh",
        (1, true, true) => "alh",
        (_, false, false) => "",
        (_, true, false) => "a",
        (_, false, true) => "l",
        (_, true, true) => "al",
    };
    Some(match (base, suffix) {
        ("ldadd", "") => "ldadd",
        ("ldadd", "a") => "ldadda",
        ("ldadd", "l") => "ldaddl",
        ("ldadd", "al") => "ldaddal",
        ("ldadd", "b") => "ldaddb",
        ("ldadd", "ab") => "ldaddab",
        ("ldadd", "lb") => "ldaddlb",
        ("ldadd", "alb") => "ldaddalb",
        ("ldadd", "h") => "ldaddh",
        ("ldadd", "ah") => "ldaddah",
        ("ldadd", "lh") => "ldaddlh",
        ("ldadd", "alh") => "ldaddalh",
        ("ldclr", "") => "ldclr",
        ("ldclr", "a") => "ldclra",
        ("ldclr", "l") => "ldclrl",
        ("ldclr", "al") => "ldclral",
        ("ldclr", "b") => "ldclrb",
        ("ldclr", "ab") => "ldclrab",
        ("ldclr", "lb") => "ldclrlb",
        ("ldclr", "alb") => "ldclralb",
        ("ldclr", "h") => "ldclrh",
        ("ldclr", "ah") => "ldclrah",
        ("ldclr", "lh") => "ldclrlh",
        ("ldclr", "alh") => "ldclralh",
        ("ldeor", "") => "ldeor",
        ("ldeor", "a") => "ldeora",
        ("ldeor", "l") => "ldeorl",
        ("ldeor", "al") => "ldeoral",
        ("ldeor", "b") => "ldeorb",
        ("ldeor", "ab") => "ldeorab",
        ("ldeor", "lb") => "ldeorlb",
        ("ldeor", "alb") => "ldeoralb",
        ("ldeor", "h") => "ldeorh",
        ("ldeor", "ah") => "ldeorah",
        ("ldeor", "lh") => "ldeorlh",
        ("ldeor", "alh") => "ldeoralh",
        ("ldset", "") => "ldset",
        ("ldset", "a") => "ldseta",
        ("ldset", "l") => "ldsetl",
        ("ldset", "al") => "ldsetal",
        ("ldset", "b") => "ldsetb",
        ("ldset", "ab") => "ldsetab",
        ("ldset", "lb") => "ldsetlb",
        ("ldset", "alb") => "ldsetalb",
        ("ldset", "h") => "ldseth",
        ("ldset", "ah") => "ldsetah",
        ("ldset", "lh") => "ldsetlh",
        ("ldset", "alh") => "ldsetalh",
        ("ldsmax", "") => "ldsmax",
        ("ldsmax", "a") => "ldsmaxa",
        ("ldsmax", "l") => "ldsmaxl",
        ("ldsmax", "al") => "ldsmaxal",
        ("ldsmax", "b") => "ldsmaxb",
        ("ldsmax", "ab") => "ldsmaxab",
        ("ldsmax", "lb") => "ldsmaxlb",
        ("ldsmax", "alb") => "ldsmaxalb",
        ("ldsmax", "h") => "ldsmaxh",
        ("ldsmax", "ah") => "ldsmaxah",
        ("ldsmax", "lh") => "ldsmaxlh",
        ("ldsmax", "alh") => "ldsmaxalh",
        ("ldsmin", "") => "ldsmin",
        ("ldsmin", "a") => "ldsmina",
        ("ldsmin", "l") => "ldsminl",
        ("ldsmin", "al") => "ldsminal",
        ("ldsmin", "b") => "ldsminb",
        ("ldsmin", "ab") => "ldsminab",
        ("ldsmin", "lb") => "ldsminlb",
        ("ldsmin", "alb") => "ldsminalb",
        ("ldsmin", "h") => "ldsminh",
        ("ldsmin", "ah") => "ldsminah",
        ("ldsmin", "lh") => "ldsminlh",
        ("ldsmin", "alh") => "ldsminalh",
        ("ldumax", "") => "ldumax",
        ("ldumax", "a") => "ldumaxa",
        ("ldumax", "l") => "ldumaxl",
        ("ldumax", "al") => "ldumaxal",
        ("ldumax", "b") => "ldumaxb",
        ("ldumax", "ab") => "ldumaxab",
        ("ldumax", "lb") => "ldumaxlb",
        ("ldumax", "alb") => "ldumaxalb",
        ("ldumax", "h") => "ldumaxh",
        ("ldumax", "ah") => "ldumaxah",
        ("ldumax", "lh") => "ldumaxlh",
        ("ldumax", "alh") => "ldumaxalh",
        ("ldumin", "") => "ldumin",
        ("ldumin", "a") => "ldumina",
        ("ldumin", "l") => "lduminl",
        ("ldumin", "al") => "lduminal",
        ("ldumin", "b") => "lduminb",
        ("ldumin", "ab") => "lduminab",
        ("ldumin", "lb") => "lduminlb",
        ("ldumin", "alb") => "lduminalb",
        ("ldumin", "h") => "lduminh",
        ("ldumin", "ah") => "lduminah",
        ("ldumin", "lh") => "lduminlh",
        ("ldumin", "alh") => "lduminalh",
        ("swp", "") => "swp",
        ("swp", "a") => "swpa",
        ("swp", "l") => "swpl",
        ("swp", "al") => "swpal",
        ("swp", "b") => "swpb",
        ("swp", "ab") => "swpab",
        ("swp", "lb") => "swplb",
        ("swp", "alb") => "swpalb",
        ("swp", "h") => "swph",
        ("swp", "ah") => "swpah",
        ("swp", "lh") => "swplh",
        ("swp", "alh") => "swpalh",
        _ => return None,
    })
}

fn decode_dp_reg(word: u32, _pc: u64) -> Insn {
    let sf = bit(word, 31);
    let rd = bits(word, 4, 0);
    let rn = bits(word, 9, 5);
    if (word & 0x1F00_0000) == 0x0A00_0000 {
        return decode_logical_reg(word);
    }
    if (word & 0x1F20_0000) == 0x0B00_0000 {
        return decode_add_sub_shifted(word);
    }
    if (word & 0x1F20_0000) == 0x0B20_0000 {
        return decode_add_sub_extended(word);
    }
    if (word & 0x1FE0_0000) == 0x1A00_0000 && bits(word, 15, 10) == 0 {
        let sub = bit(word, 30);
        let flags = bit(word, 29);
        let rm = bits(word, 20, 16);
        let mnem = match (sub, flags) {
            (false, false) => "adc",
            (false, true) => "adcs",
            (true, false) => "sbc",
            (true, true) => "sbcs",
        };
        if sub && flags && rn == 31 {
            return insn("ngcs", vec![gpr(rd, sf, false), gpr(rm, sf, false)], fall(), Class::Base);
        }
        if sub && !flags && rn == 31 {
            return insn("ngc", vec![gpr(rd, sf, false), gpr(rm, sf, false)], fall(), Class::Base);
        }
        return insn(mnem, vec![gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false)], fall(), Class::Base);
    }
    if (word & 0x1FE0_0000) == 0x1A40_0000 || (word & 0x1FE0_0C00) == 0x1A40_0000 {
        return decode_cond_compare(word);
    }
    if (word & 0x1FE0_0800) == 0x1A80_0000 {
        return decode_cond_select(word);
    }
    if (word & 0x5FE0_0000) == 0x1AC0_0000 && !bit(word, 30) {
        return decode_dp2(word);
    }
    // Bits 20:16 are opcode2. Forcing them to zero made every pointer-auth
    // one-source form (PACIA and the rest of opcode2 = 00001) unallocated.
    if (word & 0x5FE0_0000) == 0x5AC0_0000 {
        return decode_dp1(word);
    }
    if (word & 0x1F00_0000) == 0x1B00_0000 {
        return decode_dp3(word);
    }
    let _ = (rd, rn);
    unallocated(word)
}

fn decode_logical_reg(word: u32) -> Insn {
    let sf = bit(word, 31);
    let opc = bits(word, 30, 29);
    let shift = bits(word, 23, 22);
    let n = bit(word, 21);
    let rm = bits(word, 20, 16);
    let imm6 = bits(word, 15, 10);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    if !sf && imm6 >= 32 {
        return unallocated(word);
    }
    let shift_name = match shift {
        0 => "lsl",
        1 => "lsr",
        2 => "asr",
        _ => "ror",
    };
    if opc == 1 && !n && rn == 31 && shift == 0 && imm6 == 0 {
        return insn("mov", vec![gpr(rd, sf, false), gpr(rm, sf, false)], fall(), Class::Base);
    }
    if opc == 1 && n && rn == 31 {
        let mut ops = vec![gpr(rd, sf, false), gpr(rm, sf, false)];
        if imm6 != 0 {
            ops.push(op_raw(format!("{shift_name} #{imm6}"), 0, vec![other_comp(shift_name), imm_comp(&format!("#{imm6}"), imm6 as i64, 6)]));
        }
        return insn("mvn", ops, fall(), Class::Base);
    }
    if opc == 3 && rd == 31 && !n && imm6 == 0 && shift == 0 {
        return insn("tst", vec![gpr(rn, sf, false), gpr(rm, sf, false)], fall(), Class::Base);
    }
    let mnem = match (opc, n) {
        (0, false) => "and",
        (0, true) => "bic",
        (1, false) => "orr",
        (1, true) => "orn",
        (2, false) => "eor",
        (2, true) => "eon",
        (3, false) => "ands",
        _ => "bics",
    };
    let mut ops = vec![gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false)];
    if imm6 != 0 {
        ops.push(op_raw(format!("{shift_name} #{imm6}"), 0, vec![other_comp(shift_name), imm_comp(&format!("#{imm6}"), imm6 as i64, 6)]));
    }
    insn(mnem, ops, fall(), Class::Base)
}

fn decode_add_sub_shifted(word: u32) -> Insn {
    let sf = bit(word, 31);
    let sub = bit(word, 30);
    let flags = bit(word, 29);
    let shift = bits(word, 23, 22);
    let rm = bits(word, 20, 16);
    let imm6 = bits(word, 15, 10);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    if shift == 3 || (!sf && imm6 >= 32) {
        return unallocated(word);
    }
    let shift_name = ["lsl", "lsr", "asr"][shift as usize];
    if flags && rd == 31 {
        let mnem = if sub { "cmp" } else { "cmn" };
        let mut ops = vec![gpr(rn, sf, false), gpr(rm, sf, false)];
        if imm6 != 0 {
            ops.push(op_raw(format!("{shift_name} #{imm6}"), 0, vec![other_comp(shift_name)]));
        }
        return insn(mnem, ops, fall(), Class::Base);
    }
    if sub && rn == 31 && !flags {
        let mut ops = vec![gpr(rd, sf, false), gpr(rm, sf, false)];
        if imm6 != 0 {
            ops.push(op_raw(format!("{shift_name} #{imm6}"), 0, vec![other_comp(shift_name)]));
        }
        return insn("neg", ops, fall(), Class::Base);
    }
    if sub && rn == 31 && flags {
        let mut ops = vec![gpr(rd, sf, false), gpr(rm, sf, false)];
        if imm6 != 0 {
            ops.push(op_raw(format!("{shift_name} #{imm6}"), 0, vec![other_comp(shift_name)]));
        }
        return insn("negs", ops, fall(), Class::Base);
    }
    let mnem = match (sub, flags) {
        (false, false) => "add",
        (false, true) => "adds",
        (true, false) => "sub",
        (true, true) => "subs",
    };
    let mut ops = vec![gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false)];
    if imm6 != 0 {
        ops.push(op_raw(format!("{shift_name} #{imm6}"), 0, vec![other_comp(shift_name)]));
    }
    insn(mnem, ops, fall(), Class::Base)
}

fn decode_add_sub_extended(word: u32) -> Insn {
    let sf = bit(word, 31);
    let sub = bit(word, 30);
    let flags = bit(word, 29);
    if bits(word, 23, 22) != 0 {
        return unallocated(word);
    }
    let rm = bits(word, 20, 16);
    let option = bits(word, 15, 13);
    let imm3 = bits(word, 12, 10);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    if imm3 > 4 {
        return unallocated(word);
    }
    let extend = match option {
        0 => "uxtb",
        1 => "uxth",
        2 => "uxtw",
        3 => "uxtx",
        4 => "sxtb",
        5 => "sxth",
        6 => "sxtw",
        _ => "sxtx",
    };
    let src_wide = option == 3 || option == 7;
    let lsl_form = (sf && option == 3) || (!sf && option == 2);
    let extend_op = if lsl_form && imm3 == 0 {
        None
    } else if lsl_form {
        Some(format!("lsl #{imm3}"))
    } else if imm3 == 0 {
        Some(extend.to_string())
    } else {
        Some(format!("{extend} #{imm3}"))
    };
    let src = gpr(rm, src_wide, false);
    if flags && rd == 31 {
        let mnem = if sub { "cmp" } else { "cmn" };
        let mut ops = vec![stack_ptr(rn, sf), src];
        if let Some(extra) = extend_op {
            ops.push(op_raw(extra.clone(), 0, vec![other_comp(&extra)]));
        }
        return insn(mnem, ops, fall(), Class::Base);
    }
    let mnem = match (sub, flags) {
        (false, false) => "add",
        (false, true) => "adds",
        (true, false) => "sub",
        (true, true) => "subs",
    };
    let mut ops = vec![stack_ptr(rd, sf), stack_ptr(rn, sf), src];
    if let Some(extra) = extend_op {
        ops.push(op_raw(extra.clone(), 0, vec![other_comp(&extra)]));
    }
    insn(mnem, ops, fall(), Class::Base)
}

fn decode_cond_compare(word: u32) -> Insn {
    let sf = bit(word, 31);
    let op = bit(word, 30);
    let rm_or_imm = bits(word, 20, 16);
    let cond = bits(word, 15, 12);
    let rn = bits(word, 9, 5);
    let nzcv = bits(word, 3, 0);
    if bit(word, 10) || bit(word, 4) {
        return unallocated(word);
    }
    let mnem = if op { "ccmp" } else { "ccmn" };
    let second = if bit(word, 11) {
        op_imm(rm_or_imm as u64, 5)
    } else {
        gpr(rm_or_imm, sf, false)
    };
    insn(mnem, vec![gpr(rn, sf, false), second, op_imm(nzcv as u64, 4), op_cond(cond_name(cond))], fall(), Class::Base)
}

fn decode_cond_select(word: u32) -> Insn {
    let sf = bit(word, 31);
    let op = bit(word, 30);
    let rm = bits(word, 20, 16);
    let cond = bits(word, 15, 12);
    let o2 = bit(word, 10);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    if bit(word, 11) {
        return unallocated(word);
    }
    let inv = invert_cond(cond);
    if !op && o2 && rn == 31 && rm == 31 && cond < 14 {
        return insn("cset", vec![gpr(rd, sf, false), op_cond(cond_name(inv))], fall(), Class::Base);
    }
    if op && !o2 && rn == 31 && rm == 31 && cond < 14 {
        return insn("csetm", vec![gpr(rd, sf, false), op_cond(cond_name(inv))], fall(), Class::Base);
    }
    if !op && o2 && rn == rm && rn != 31 && cond < 14 {
        return insn("cinc", vec![gpr(rd, sf, false), gpr(rn, sf, false), op_cond(cond_name(inv))], fall(), Class::Base);
    }
    if op && !o2 && rn == rm && rn != 31 && cond < 14 {
        return insn("cinv", vec![gpr(rd, sf, false), gpr(rn, sf, false), op_cond(cond_name(inv))], fall(), Class::Base);
    }
    if op && o2 && rn == rm && rn != 31 && cond < 14 {
        return insn("cneg", vec![gpr(rd, sf, false), gpr(rn, sf, false), op_cond(cond_name(inv))], fall(), Class::Base);
    }
    let mnem = match (op, o2) {
        (false, false) => "csel",
        (false, true) => "csinc",
        (true, false) => "csinv",
        (true, true) => "csneg",
    };
    insn(mnem, vec![gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false), op_cond(cond_name(cond))], fall(), Class::Base)
}

fn decode_dp2(word: u32) -> Insn {
    let sf = bit(word, 31);
    let rm = bits(word, 20, 16);
    let opcode = bits(word, 15, 10);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    let mnem = match opcode {
        0b000010 => "udiv",
        0b000011 => "sdiv",
        0b001000 => "lsl",
        0b001001 => "lsr",
        0b001010 => "asr",
        0b001011 => "ror",
        0b010000 => "crc32b",
        0b010001 => "crc32h",
        0b010010 => "crc32w",
        0b010011 => if sf { "crc32x" } else { return unallocated(word) },
        0b010100 => "crc32cb",
        0b010101 => "crc32ch",
        0b010110 => "crc32cw",
        0b010111 => if sf { "crc32cx" } else { return unallocated(word) },
        0b011000 => {
            if !sf {
                return unallocated(word);
            }
            return insn("pacga", vec![x(rd), x(rn), x(rm)], fall(), Class::Pac);
        }
        0b000000 => return subp_or_unallocated(word, sf, rd, rn, rm),
        _ => return unallocated(word),
    };
    if matches!(opcode, 0b010000 | 0b010001 | 0b010010 | 0b010100 | 0b010101 | 0b010110) && sf {
        return unallocated(word);
    }
    insn(mnem, vec![gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false)], fall(), Class::Base)
}

fn subp_or_unallocated(word: u32, sf: bool, rd: u32, rn: u32, rm: u32) -> Insn {
    if sf && bits(word, 15, 10) == 0 && bit(word, 29) == false && (word & 0x7FE0_FC00) == 0x5AC0_0000 {
        return unallocated(word);
    }
    if sf && (word & 0xFFE0_FC00) == 0x9AC0_0000 {
        let flags = bit(word, 29);
        let mnem = if flags { "subps" } else { "subp" };
        return insn(mnem, vec![x(rd), xsp(rn), xsp(rm)], fall(), Class::Mte);
    }
    let _ = word;
    unallocated(word)
}

fn decode_dp1(word: u32) -> Insn {
    let sf = bit(word, 31);
    let opcode = bits(word, 15, 10);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    let opcode2 = bits(word, 20, 16);
    if opcode2 != 0 {
        return decode_pac_dp1(word, sf, opcode, opcode2, rn, rd);
    }
    let mnem = match (sf, opcode) {
        (_, 0b000000) => "rbit",
        (_, 0b000001) => "rev16",
        (false, 0b000010) => "rev",
        (true, 0b000010) => "rev32",
        (true, 0b000011) => "rev",
        (_, 0b000100) => "clz",
        (_, 0b000101) => "cls",
        _ => return unallocated(word),
    };
    insn(mnem, vec![gpr(rd, sf, false), gpr(rn, sf, false)], fall(), Class::Base)
}

fn pac_single(word: u32, mnem: &str, rn: u32, rd: u32) -> Insn {
    if rn != 31 {
        return unallocated(word);
    }
    insn(mnem, vec![x(rd)], fall(), Class::Pac)
}

fn decode_pac_dp1(word: u32, sf: bool, opcode: u32, opcode2: u32, rn: u32, rd: u32) -> Insn {
    if !sf {
        return unallocated(word);
    }
    let mnem = match (opcode2, opcode) {
        (0b00001, 0b000000) => "pacia",
        (0b00001, 0b000001) => "pacib",
        (0b00001, 0b000010) => "pacda",
        (0b00001, 0b000011) => "pacdb",
        (0b00001, 0b000100) => "autia",
        (0b00001, 0b000101) => "autib",
        (0b00001, 0b000110) => "autda",
        (0b00001, 0b000111) => "autdb",
        (0b00001, 0b001000) => return pac_single(word, "paciza", rn, rd),
        (0b00001, 0b001001) => return pac_single(word, "pacizb", rn, rd),
        (0b00001, 0b001010) => return pac_single(word, "pacdza", rn, rd),
        (0b00001, 0b001011) => return pac_single(word, "pacdzb", rn, rd),
        (0b00001, 0b001100) => return pac_single(word, "autiza", rn, rd),
        (0b00001, 0b001101) => return pac_single(word, "autizb", rn, rd),
        (0b00001, 0b001110) => return pac_single(word, "autdza", rn, rd),
        (0b00001, 0b001111) => return pac_single(word, "autdzb", rn, rd),
        (0b00001, 0b010000) => return pac_single(word, "xpaci", rn, rd),
        (0b00001, 0b010001) => return pac_single(word, "xpacd", rn, rd),
        _ => return unallocated(word),
    };
    insn(mnem, vec![x(rd), x(rn)], fall(), Class::Pac)
}

fn decode_dp3(word: u32) -> Insn {
    let sf = bit(word, 31);
    let op54 = bits(word, 30, 29);
    let op31 = bits(word, 23, 21);
    let rm = bits(word, 20, 16);
    let o0 = bit(word, 15);
    let ra = bits(word, 14, 10);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    if op54 != 0 && !(sf && op54 == 0) {
        if op54 != 0 {
            return unallocated(word);
        }
    }
    if op54 != 0 {
        return unallocated(word);
    }
    match (sf, op31, o0) {
        (_, 0b000, false) if ra == 31 => {
            return insn("mul", vec![gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false)], fall(), Class::Base);
        }
        (_, 0b000, true) if ra == 31 => {
            return insn("mneg", vec![gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false)], fall(), Class::Base);
        }
        (_, 0b000, false) => {
            return insn("madd", vec![gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false), gpr(ra, sf, false)], fall(), Class::Base);
        }
        (_, 0b000, true) => {
            return insn("msub", vec![gpr(rd, sf, false), gpr(rn, sf, false), gpr(rm, sf, false), gpr(ra, sf, false)], fall(), Class::Base);
        }
        (true, 0b001, false) if ra == 31 => {
            return insn("smull", vec![x(rd), w(rn), w(rm)], fall(), Class::Base);
        }
        (true, 0b001, true) if ra == 31 => {
            return insn("smnegl", vec![x(rd), w(rn), w(rm)], fall(), Class::Base);
        }
        (true, 0b001, false) => return insn("smaddl", vec![x(rd), w(rn), w(rm), x(ra)], fall(), Class::Base),
        (true, 0b001, true) => return insn("smsubl", vec![x(rd), w(rn), w(rm), x(ra)], fall(), Class::Base),
        (true, 0b010, false) => return insn("smulh", vec![x(rd), x(rn), x(rm)], fall(), Class::Base),
        (true, 0b101, false) if ra == 31 => return insn("umull", vec![x(rd), w(rn), w(rm)], fall(), Class::Base),
        (true, 0b101, true) if ra == 31 => return insn("umnegl", vec![x(rd), w(rn), w(rm)], fall(), Class::Base),
        (true, 0b101, false) => return insn("umaddl", vec![x(rd), w(rn), w(rm), x(ra)], fall(), Class::Base),
        (true, 0b101, true) => return insn("umsubl", vec![x(rd), w(rn), w(rm), x(ra)], fall(), Class::Base),
        (true, 0b110, false) => return insn("umulh", vec![x(rd), x(rn), x(rm)], fall(), Class::Base),
        _ => unallocated(word),
    }
}

fn decode_simd(word: u32, pc: u64) -> Insn {
    if let Some(found) = decode_fp16_vector(word) {
        return found;
    }
    if let Some(found) = decode_simd_three_different(word) {
        return found;
    }
    if let Some(found) = decode_fp_scalar(word) {
        return found;
    }
    if let Some(found) = decode_simd_modified(word) {
        return found;
    }
    if let Some(found) = decode_simd_indexed(word) {
        return found;
    }
    if let Some(found) = decode_simd_three(word) {
        return found;
    }
    if let Some(found) = decode_simd_complex(word) {
        return found;
    }
    if let Some(found) = decode_simd_three_dot(word) {
        return found;
    }
    if let Some(found) = decode_simd_shift(word) {
        return found;
    }
    if let Some(found) = decode_simd_two(word) {
        return found;
    }
    if let Some(found) = decode_fp16_two(word) {
        return found;
    }
    if let Some(found) = decode_simd_across(word) {
        return found;
    }
    if let Some(found) = decode_simd_extract(word) {
        return found;
    }
    if let Some(found) = decode_simd_copy(word) {
        return found;
    }
    if let Some(found) = decode_simd_scalar_three(word) {
        return found;
    }
    if let Some(found) = decode_simd_scalar_two(word) {
        return found;
    }
    if let Some(found) = decode_simd_scalar_diff(word) {
        return found;
    }
    if let Some(found) = decode_simd_scalar_shift(word) {
        return found;
    }
    if let Some(found) = decode_simd_scalar_indexed(word) {
        return found;
    }
    if let Some(found) = decode_simd_crypto(word) {
        return found;
    }
    let _ = pc;
    unallocated(word)
}

fn simd_arranged(n: u32, arr: &str) -> Op {
    op_raw(format!("v{n}.{arr}"), 1, vec![reg_comp(&format!("v{n}"), n, 128)])
}

fn decode_simd_crypto(word: u32) -> Option<Insn> {
    let rd = bits(word, 4, 0);
    let rn = bits(word, 9, 5);
    let rm = bits(word, 20, 16);
    let ra = bits(word, 14, 10);
    if word & 0xFFFF_CC00 == 0x4E28_4800 {
        let mnem = match bits(word, 13, 12) {
            0b00 => "aese",
            0b01 => "aesd",
            0b10 => "aesmc",
            0b11 => "aesimc",
            _ => return None,
        };
        return Some(insn(mnem, vec![simd_arranged(rd, "16b"), simd_arranged(rn, "16b")], fall(), Class::FpSimd));
    }
    if word & 0xFFFF_CC00 == 0x5E28_0800 {
        return match bits(word, 13, 12) {
            0b00 => Some(insn("sha1h", vec![vreg(rd, "s", 32), vreg(rn, "s", 32)], fall(), Class::FpSimd)),
            0b01 => Some(insn("sha1su1", vec![simd_arranged(rd, "4s"), simd_arranged(rn, "4s")], fall(), Class::FpSimd)),
            0b10 => Some(insn("sha256su0", vec![simd_arranged(rd, "4s"), simd_arranged(rn, "4s")], fall(), Class::FpSimd)),
            _ => None,
        };
    }
    if word & 0xFFE0_8C00 == 0x5E00_0000 {
        let rm_op = simd_arranged(rm, "4s");
        return match bits(word, 14, 12) {
            0b000 => Some(insn("sha1c", vec![vreg(rd, "q", 128), vreg(rn, "s", 32), rm_op], fall(), Class::FpSimd)),
            0b001 => Some(insn("sha1p", vec![vreg(rd, "q", 128), vreg(rn, "s", 32), rm_op], fall(), Class::FpSimd)),
            0b010 => Some(insn("sha1m", vec![vreg(rd, "q", 128), vreg(rn, "s", 32), rm_op], fall(), Class::FpSimd)),
            0b011 => Some(insn("sha1su0", vec![simd_arranged(rd, "4s"), simd_arranged(rn, "4s"), rm_op], fall(), Class::FpSimd)),
            0b100 => Some(insn("sha256h", vec![vreg(rd, "q", 128), vreg(rn, "q", 128), rm_op], fall(), Class::FpSimd)),
            0b101 => Some(insn("sha256h2", vec![vreg(rd, "q", 128), vreg(rn, "q", 128), rm_op], fall(), Class::FpSimd)),
            0b110 => Some(insn("sha256su1", vec![simd_arranged(rd, "4s"), simd_arranged(rn, "4s"), rm_op], fall(), Class::FpSimd)),
            _ => None,
        };
    }
    if word & 0xFFE0_F000 == 0xCE60_8000 {
        return match bits(word, 11, 10) {
            0b00 => Some(insn("sha512h", vec![vreg(rd, "q", 128), vreg(rn, "q", 128), simd_arranged(rm, "2d")], fall(), Class::FpSimd)),
            0b01 => Some(insn("sha512h2", vec![vreg(rd, "q", 128), vreg(rn, "q", 128), simd_arranged(rm, "2d")], fall(), Class::FpSimd)),
            0b10 => Some(insn("sha512su1", vec![simd_arranged(rd, "2d"), simd_arranged(rn, "2d"), simd_arranged(rm, "2d")], fall(), Class::FpSimd)),
            0b11 => Some(insn("rax1", vec![simd_arranged(rd, "2d"), simd_arranged(rn, "2d"), simd_arranged(rm, "2d")], fall(), Class::FpSimd)),
            _ => None,
        };
    }
    if word & 0xFFFF_F800 == 0xCEC0_8000 {
        return if bit(word, 10) {
            Some(insn("sm4e", vec![simd_arranged(rd, "4s"), simd_arranged(rn, "4s")], fall(), Class::FpSimd))
        } else {
            Some(insn("sha512su0", vec![simd_arranged(rd, "2d"), simd_arranged(rn, "2d")], fall(), Class::FpSimd))
        };
    }
    if word & 0xFFE0_F000 == 0xCE60_C000 {
        let ops = vec![simd_arranged(rd, "4s"), simd_arranged(rn, "4s"), simd_arranged(rm, "4s")];
        return match bits(word, 11, 10) {
            0b00 => Some(insn("sm3partw1", ops, fall(), Class::FpSimd)),
            0b01 => Some(insn("sm3partw2", ops, fall(), Class::FpSimd)),
            0b10 => Some(insn("sm4ekey", ops, fall(), Class::FpSimd)),
            _ => None,
        };
    }
    if word & 0xFFE0_8000 == 0xCE40_0000 {
        return Some(insn(
            "sm3ss1",
            vec![simd_arranged(rd, "4s"), simd_arranged(rn, "4s"), simd_arranged(rm, "4s"), simd_arranged(ra, "4s")],
            fall(),
            Class::FpSimd,
        ));
    }
    if word & 0xFFE0_C000 == 0xCE40_8000 {
        let index = bits(word, 13, 12);
        let mnem = match bits(word, 11, 10) {
            0b00 => "sm3tt1a",
            0b01 => "sm3tt1b",
            0b10 => "sm3tt2a",
            _ => "sm3tt2b",
        };
        let elem = op_raw(
            format!("v{rm}.s[{index}]"),
            1,
            vec![reg_comp(&format!("v{rm}"), rm, 128), imm_comp(&index.to_string(), index as i64, 2)],
        );
        return Some(insn(mnem, vec![simd_arranged(rd, "4s"), simd_arranged(rn, "4s"), elem], fall(), Class::FpSimd));
    }
    if word & 0xFFE0_8000 == 0xCE00_0000 || word & 0xFFE0_8000 == 0xCE20_0000 {
        let mnem = if word & 0xFFE0_8000 == 0xCE20_0000 { "bcax" } else { "eor3" };
        return Some(insn(
            mnem,
            vec![simd_arranged(rd, "16b"), simd_arranged(rn, "16b"), simd_arranged(rm, "16b"), simd_arranged(ra, "16b")],
            fall(),
            Class::FpSimd,
        ));
    }
    if word & 0xFFE0_0000 == 0xCE80_0000 {
        let amount = bits(word, 15, 10);
        return Some(insn(
            "xar",
            vec![simd_arranged(rd, "2d"), simd_arranged(rn, "2d"), simd_arranged(rm, "2d"), op_dec(amount, 6)],
            fall(),
            Class::FpSimd,
        ));
    }
    None
}

fn element_from_imm5(imm5: u32) -> Option<(&'static str, u32)> {
    if imm5 & 1 == 1 {
        return Some(("b", imm5 >> 1));
    }
    if imm5 & 2 == 2 {
        return Some(("h", imm5 >> 2));
    }
    if imm5 & 4 == 4 {
        return Some(("s", imm5 >> 3));
    }
    if imm5 & 8 == 8 {
        return Some(("d", imm5 >> 4));
    }
    None
}

/// Element width in bits for the single-letter element names the copy group
/// uses.
fn element_bits(elem: &str) -> u32 {
    match elem {
        "b" => 8,
        "h" => 16,
        "s" => 32,
        _ => 64,
    }
}

/// `mov <b|h|s|d>d, <Vn>.<T>[i]`: the scalar-copy form of DUP (element). It
/// shares the copy field layout with the vector group but keeps its own
/// top-level pattern (`01 0 11110 000 imm5 000001 Rn Rd`), so the destination
/// is a scalar register rather than a vector arrangement.
fn decode_simd_scalar_copy(word: u32) -> Option<Insn> {
    if (word & 0xFFE0_FC00) != 0x5E00_0400 {
        return None;
    }
    let (elem, index) = element_from_imm5(bits(word, 20, 16))?;
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    let dst = op_reg(format!("{elem}{rd}"), rd, element_bits(elem));
    let src = op_raw(
        format!("v{rn}.{elem}[{index}]"),
        1,
        vec![reg_comp(&format!("v{rn}"), rn, 128), imm_comp(&index.to_string(), index as i64, 5)],
    );
    Some(insn("mov", vec![dst, src], fall(), Class::FpSimd))
}

/// `mov <Vd>.<T>[i], <Vn>.<T>[j]`: INS (element), the element-to-element
/// alias. `0 1 1 0 1110 000 imm5 imm4 1 Rn Rd`, imm5 selecting the
/// destination element and imm4 the source element.
fn decode_simd_ins_element(word: u32) -> Option<Insn> {
    if (word & 0xFFE0_8400) != 0x6E00_0400 {
        return None;
    }
    let imm5 = bits(word, 20, 16);
    let imm4 = bits(word, 14, 11);
    let (elem, index) = element_from_imm5(imm5)?;
    let size = match elem {
        "b" => 0u32,
        "h" => 1,
        "s" => 2,
        _ => 3,
    };
    // imm4 carries the source index shifted up by the element size; the bits
    // it shifts out are ignored, not must-be-zero, so every value of the field
    // names a source element.
    let src_index = imm4 >> size;
    let lanes = 128u32 >> (size + 3);
    if src_index >= lanes || index >= lanes {
        return None;
    }
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    let dst = op_raw(
        format!("v{rd}.{elem}[{index}]"),
        1,
        vec![reg_comp(&format!("v{rd}"), rd, 128), imm_comp(&index.to_string(), index as i64, 5)],
    );
    let src = op_raw(
        format!("v{rn}.{elem}[{src_index}]"),
        1,
        vec![reg_comp(&format!("v{rn}"), rn, 128), imm_comp(&src_index.to_string(), src_index as i64, 5)],
    );
    Some(insn("mov", vec![dst, src], fall(), Class::FpSimd))
}

fn decode_simd_copy(word: u32) -> Option<Insn> {
    if let Some(found) = decode_simd_scalar_copy(word) {
        return Some(found);
    }
    if let Some(found) = decode_simd_ins_element(word) {
        return Some(found);
    }
    if bit(word, 31) || bits(word, 29, 21) != 0b001110000 {
        return None;
    }
    let q = bit(word, 30);
    let imm5 = bits(word, 20, 16);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    if bits(word, 15, 10) == 0b000001 {
        // DUP (element): broadcast one element across a vector arrangement.
        let (elem, index) = element_from_imm5(imm5)?;
        let arr = match (q, elem) {
            (false, "b") => "8b",
            (true, "b") => "16b",
            (false, "h") => "4h",
            (true, "h") => "8h",
            (false, "s") => "2s",
            (true, "s") => "4s",
            (true, "d") => "2d",
            _ => return None,
        };
        let dst = simd_arranged(rd, arr);
        let src = op_raw(
            format!("v{rn}.{elem}[{index}]"),
            1,
            vec![reg_comp(&format!("v{rn}"), rn, 128), imm_comp(&index.to_string(), index as i64, 5)],
        );
        return Some(insn("dup", vec![dst, src], fall(), Class::FpSimd));
    }
    if bits(word, 15, 10) == 0b001011 {
        // SMOV: a signed element read into a general register. Q names the
        // destination width, and a 32-bit element widened into a 32-bit
        // register is the UMOV form, so `smov wD, Vn.2S[i]` does not exist.
        let (elem, index) = element_from_imm5(imm5)?;
        if elem == "d" || (elem == "s" && !q) {
            return None;
        }
        let src = op_raw(
            format!("v{rn}.{elem}[{index}]"),
            1,
            vec![reg_comp(&format!("v{rn}"), rn, 128), imm_comp(&index.to_string(), index as i64, 5)],
        );
        return Some(insn("smov", vec![if q { x(rd) } else { w(rd) }, src], fall(), Class::FpSimd));
    }
    if bits(word, 15, 10) == 0b001111 {
        let (elem, index) = element_from_imm5(imm5)?;
        if elem == "d" && !q {
            return None;
        }
        let src = op_raw(
            format!("v{rn}.{elem}[{index}]"),
            1,
            vec![reg_comp(&format!("v{rn}"), rn, 128), imm_comp(&index.to_string(), index as i64, 5)],
        );
        if elem == "d" {
            return Some(insn("mov", vec![x(rd), src], fall(), Class::FpSimd));
        }
        if elem == "s" {
            return Some(insn("mov", vec![w(rd), src], fall(), Class::FpSimd));
        }
        return Some(insn("umov", vec![w(rd), src], fall(), Class::FpSimd));
    }
    if bits(word, 15, 10) == 0b000111 {
        let (elem, index) = element_from_imm5(imm5)?;
        if elem == "d" && !q {
            return None;
        }
        let dst = op_raw(
            format!("v{rd}.{elem}[{index}]"),
            1,
            vec![reg_comp(&format!("v{rd}"), rd, 128), imm_comp(&index.to_string(), index as i64, 5)],
        );
        let src = if elem == "d" { x(rn) } else { w(rn) };
        return Some(insn("mov", vec![dst, src], fall(), Class::FpSimd));
    }
    if bits(word, 15, 10) == 0b000011 {
        // DUP (general): the least significant set bit of imm5 names the
        // element size and the bits above it are ignored, so every non-zero
        // imm5 with that least set bit duplicates the same register.
        let (elem, _) = element_from_imm5(imm5)?;
        let (arr, wide) = match (q, elem) {
            (false, "b") => ("8b", false),
            (true, "b") => ("16b", false),
            (false, "h") => ("4h", false),
            (true, "h") => ("8h", false),
            (false, "s") => ("2s", false),
            (true, "s") => ("4s", false),
            (true, "d") => ("2d", true),
            _ => return None,
        };
        let dst = op_raw(format!("v{rd}.{arr}"), 1, vec![reg_comp(&format!("v{rd}"), rd, 128)]);
        return Some(insn("dup", vec![dst, gpr(rn, wide, false)], fall(), Class::FpSimd));
    }
    None
}

fn fp_type(word: u32) -> Option<(&'static str, u32)> {
    match bits(word, 23, 22) {
        0b00 => Some(("s", 32)),
        0b01 => Some(("d", 64)),
        0b11 => Some(("h", 16)),
        _ => None,
    }
}

fn decode_fp_scalar(word: u32) -> Option<Insn> {
    if bits(word, 30, 24) != 0b0011110 && bits(word, 30, 24) != 0b0011111 {
        return None;
    }
    let rd = bits(word, 4, 0);
    let rn = bits(word, 9, 5);
    // `fmov Xd, Vn.D[1]` and `fmov Vd.D[1], Xn`: a type field of 10 continues
    // into the vector copy group and reaches the top half of a 64-bit vector,
    // which no other scalar form can address.  Only the double-word lane
    // exists, so the field below the type must read 0111x and the opcode
    // field must be clear.
    if bit(word, 31)
        && bits(word, 30, 24) == 0b0011110
        && bits(word, 23, 21) == 0b101
        && bits(word, 20, 17) == 0b0111
        && bits(word, 15, 10) == 0
    {
        let lane_of = |v: u32| {
            op_raw(
                format!("v{v}.d[1]"),
                1,
                vec![reg_comp(&format!("v{v}"), v, 128), imm_comp("1", 1, 5)],
            )
        };
        let ops = if bit(word, 16) {
            vec![lane_of(rd), x(rn)]
        } else {
            vec![x(rd), lane_of(rn)]
        };
        return Some(insn("fmov", ops, fall(), Class::FpSimd));
    }
    let (prefix, width) = fp_type(word)?;
    let rm = bits(word, 20, 16);
    // The fixed-point conversions keep bit 21 clear and put the fraction
    // count in the field the integer conversions leave zero.
    if !bit(word, 21) && bits(word, 30, 24) == 0b0011110 {
        return decode_fp_fixed(word, prefix, width);
    }
    if bit(word, 31) {
        if bit(word, 21) && bits(word, 15, 10) == 0 {
            return decode_fp_convert(word, prefix, width);
        }
        return None;
    }
    if bits(word, 30, 24) == 0b0011111 {
        let o1 = bit(word, 21);
        let o0 = bit(word, 15);
        let ra = bits(word, 14, 10);
        let mnem = match (o1, o0) {
            (false, false) => "fmadd",
            (false, true) => "fmsub",
            (true, false) => "fnmadd",
            (true, true) => "fnmsub",
        };
        return Some(insn(
            mnem,
            vec![vreg(rd, prefix, width), vreg(rn, prefix, width), vreg(rm, prefix, width), vreg(ra, prefix, width)],
            fall(),
            Class::FpSimd,
        ));
    }
    if bit(word, 21) && bits(word, 12, 10) == 0b100 && bits(word, 9, 5) == 0 {
        return decode_fp_imm(word, prefix, width);
    }
    if bit(word, 21) && bits(word, 11, 10) == 0b01 {
        // 0 0 0 11110 type 1 Rm cond 0 1 nzcv Rn 0 Rd: FCCMP / FCCMPE compare
        // against an immediate NZCV value when the condition holds.  Bit 4
        // selects the signalling form.  All sixteen condition codes encode
        // here: the always and never codes compare unconditionally or not at
        // all, they are not reserved.
        let cond = bits(word, 15, 12);
        let mnem = if bit(word, 4) { "fccmpe" } else { "fccmp" };
        return Some(insn(
            mnem,
            vec![
                vreg(rn, prefix, width),
                vreg(rm, prefix, width),
                op_imm(bits(word, 3, 0) as u64, 4),
                op_cond(cond_name(cond)),
            ],
            fall(),
            Class::FpSimd,
        ));
    }
    if bit(word, 21) && bits(word, 14, 10) == 0b10000 {
        return decode_fp_one(word, prefix, width);
    }
    if bit(word, 21) && bits(word, 15, 10) == 0 {
        return decode_fp_convert(word, prefix, width);
    }
    if bit(word, 21) && bits(word, 15, 10) == 0b001000 {
        let low = bits(word, 4, 0);
        let zero = op_raw("#0.0".into(), 2, vec![imm_comp("#0.0", 0, width)]);
        return match (low, rm) {
            (0, _) => Some(insn("fcmp", vec![vreg(rn, prefix, width), vreg(rm, prefix, width)], fall(), Class::FpSimd)),
            (0b10000, _) => Some(insn("fcmpe", vec![vreg(rn, prefix, width), vreg(rm, prefix, width)], fall(), Class::FpSimd)),
            (0b01000, 0) => Some(insn("fcmp", vec![vreg(rn, prefix, width), zero], fall(), Class::FpSimd)),
            (0b11000, 0) => Some(insn("fcmpe", vec![vreg(rn, prefix, width), zero], fall(), Class::FpSimd)),
            _ => None,
        };
    }
    if bit(word, 21) && bits(word, 11, 10) == 0b11 {
        let cond = bits(word, 15, 12);
        return Some(insn(
            "fcsel",
            vec![vreg(rd, prefix, width), vreg(rn, prefix, width), vreg(rm, prefix, width), op_cond(cond_name(cond))],
            fall(),
            Class::FpSimd,
        ));
    }
    if bit(word, 21) && bits(word, 11, 10) == 0b10 {
        let opc = bits(word, 15, 12);
        let mnem = match opc {
            0b0000 => "fmul",
            0b0001 => "fdiv",
            0b0010 => "fadd",
            0b0011 => "fsub",
            0b0100 => "fmax",
            0b0101 => "fmin",
            0b0110 => "fmaxnm",
            0b0111 => "fminnm",
            0b1000 => "fnmul",
            _ => return None,
        };
        return Some(insn(
            mnem,
            vec![vreg(rd, prefix, width), vreg(rn, prefix, width), vreg(rm, prefix, width)],
            fall(),
            Class::FpSimd,
        ));
    }
    None
}

/// `0 sf 0 11110 0 0 1 opcode imm6 Rn Rd`: the fixed-point conversions.  The
/// immediate field counts down from 64, so the fraction count is its
/// complement, and the GPR side is a w register when sf is clear.
fn decode_fp_fixed(word: u32, prefix: &str, width: u32) -> Option<Insn> {
    let sf = bit(word, 31);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    // The fraction field counts down from 64, so it names at most 64
    // fraction bits, and a 32-bit integer side cannot carry more than 32 of
    // them: a wider count leaves the instruction unallocated rather than
    // naming a conversion the architecture does not define.
    let fbits = 64 - bits(word, 15, 10);
    if !sf && fbits > 32 {
        return None;
    }
    let (mnem, to_int) = match bits(word, 20, 16) {
        0b00010 => ("scvtf", false),
        0b00011 => ("ucvtf", false),
        0b11000 => ("fcvtzs", true),
        0b11001 => ("fcvtzu", true),
        _ => return None,
    };
    let ops = if to_int {
        vec![gpr(rd, sf, false), vreg(rn, prefix, width), op_dec(fbits, 8)]
    } else {
        vec![vreg(rd, prefix, width), gpr(rn, sf, false), op_dec(fbits, 8)]
    };
    Some(insn(mnem, ops, fall(), Class::FpSimd))
}

fn decode_fp_convert(word: u32, prefix: &str, width: u32) -> Option<Insn> {
    let sf = bit(word, 31);
    let rmode = bits(word, 20, 19);
    let opcode = bits(word, 18, 16);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    let mnem = match (rmode, opcode) {
        (0b00, 0b000) => "fcvtns",
        (0b00, 0b001) => "fcvtnu",
        (0b00, 0b010) => "scvtf",
        (0b00, 0b011) => "ucvtf",
        (0b00, 0b100) => "fcvtas",
        (0b00, 0b101) => "fcvtau",
        (0b01, 0b000) => "fcvtps",
        (0b01, 0b001) => "fcvtpu",
        (0b10, 0b000) => "fcvtms",
        (0b10, 0b001) => "fcvtmu",
        (0b11, 0b000) => "fcvtzs",
        (0b11, 0b001) => "fcvtzu",
        (0b00, 0b110) => "fmov",
        (0b00, 0b111) => "fmov",
        (0b01, 0b110) => "fmov",
        (0b01, 0b111) => "fmov",
        (0b11, 0b110) => "fjcvtzs",
        _ => return None,
    };
    let int_to_fp = matches!((rmode, opcode), (0b00, 0b010 | 0b011));
    let fp_to_int = !int_to_fp && mnem != "fmov" || matches!((rmode, opcode), (0b00, 0b111) | (0b01, 0b111));
    let ops = if int_to_fp {
        vec![vreg(rd, prefix, width), gpr(rn, sf, false)]
    } else if mnem == "fmov" && matches!(opcode, 0b110) && rmode == 0 {
        vec![gpr(rd, sf, false), vreg(rn, prefix, width)]
    } else if mnem == "fmov" && opcode == 0b111 && rmode == 0 {
        vec![vreg(rd, prefix, width), gpr(rn, sf, false)]
    } else if fp_to_int {
        vec![gpr(rd, sf, false), vreg(rn, prefix, width)]
    } else {
        vec![vreg(rd, prefix, width), vreg(rn, prefix, width)]
    };
    let _ = fp_to_int;
    Some(insn(mnem, ops, fall(), Class::FpSimd))
}

fn decode_fp_imm(word: u32, prefix: &str, width: u32) -> Option<Insn> {
    let imm8 = bits(word, 20, 13);
    let raw = fp_imm_text(imm8);
    Some(insn("fmov", vec![vreg(bits(word, 4, 0), prefix, width), op_raw(raw.clone(), 2, vec![imm_comp(&raw, imm8 as i64, 8)])], fall(), Class::FpSimd))
}

fn fp_imm_text(imm8: u32) -> String {
    fp_imm_text_w(imm8, 32)
}

/// VFPExpandImm: the 8-bit modified floating point immediate expanded to a
/// `width`-bit float (16, 32 or 64). sign = imm8<7>; exponent =
/// NOT(imm8<6>) : Replicate(imm8<6>, E-3) : imm8<5:4>; fraction =
/// imm8<3:0> : Zeros(F-4).
fn fp_imm_bits(imm8: u32, width: u32) -> u64 {
    let (e, f) = match width {
        16 => (5u32, 10u32),
        32 => (8u32, 23u32),
        _ => (11u32, 52u32),
    };
    if f < 4 {
        return 0;
    }
    let sign = ((imm8 >> 7) & 1) as u64;
    let b6 = ((imm8 >> 6) & 1) as u64;
    let mut exp: u64 = if b6 == 0 { 1 } else { 0 };
    for _ in 0..(e - 3) {
        exp = (exp << 1) | b6;
    }
    exp = (exp << 2) | ((imm8 >> 4) & 0x3) as u64;
    let frac = ((imm8 & 0xf) as u64) << (f - 4);
    (sign << (width - 1)) | (exp << f) | frac
}

/// Floating-point immediate text in the canonical scientific form: eighteen
/// fractional digits in the mantissa and a signed two-digit exponent, so the
/// immediate reads the same in every listing that spells the value out.
fn fp_imm_text_w(imm8: u32, width: u32) -> String {
    let bits = fp_imm_bits(imm8, width);
    let value = match width {
        16 => half_bits_to_f32(bits as u16) as f64,
        32 => f32::from_bits(bits as u32) as f64,
        _ => f64::from_bits(bits),
    };
    let scientific = format!("{value:.18e}");
    let (mantissa, exponent) = match scientific.split_once('e') {
        Some(parts) => parts,
        None => return format!("#{scientific}"),
    };
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let sign = if exponent < 0 { '-' } else { '+' };
    format!("#{mantissa}e{sign}{:02}", exponent.abs())
}

fn half_bits_to_f32(h: u16) -> f32 {
    let sign = ((h >> 15) & 1) as u32;
    let exp = ((h >> 10) & 0x1f) as u32;
    let frac = (h & 0x3ff) as u32;
    let bits = if exp == 0 {
        if frac == 0 {
            sign << 31
        } else {
            let mut e: u32 = 127 - 15 + 1;
            let mut m = frac;
            while m & 0x400 == 0 {
                m <<= 1;
                e -= 1;
            }
            (sign << 31) | (e << 23) | ((m & 0x3ff) << 13)
        }
    } else if exp == 0x1f {
        (sign << 31) | (0xff << 23) | (frac << 13)
    } else {
        (sign << 31) | ((exp + 127 - 15) << 23) | (frac << 13)
    };
    f32::from_bits(bits)
}

fn decode_fp_one(word: u32, prefix: &str, width: u32) -> Option<Insn> {
    let opcode = bits(word, 20, 15);
    let rd = bits(word, 4, 0);
    let rn = bits(word, 9, 5);
    if opcode == 0b000110 {
        // BFCVT narrows the single-precision value to a bfloat16 half word.
        // It borrows the type field reading 01 but takes its operand widths
        // from the opcode, so it cannot share the width-keyed table.
        if bits(word, 23, 22) != 0b01 {
            return None;
        }
        return Some(insn(
            "bfcvt",
            vec![vreg(rd, "h", 16), vreg(rn, "s", 32)],
            fall(),
            Class::FpSimd,
        ));
    }
    let mnem = match opcode {
        0b000000 => "fmov",
        0b000001 => "fabs",
        0b000010 => "fneg",
        0b000011 => "fsqrt",
        0b000100 | 0b000101 | 0b000111 => return fcvt_between(word),
        0b001000 => "frintn",
        0b001001 => "frintp",
        0b001010 => "frintm",
        0b001011 => "frintz",
        0b001100 => "frinta",
        0b001110 => "frintx",
        0b001111 => "frinti",
        // Rounding to a 32- or 64-bit signed integer is a single and double
        // form only; there is no half-precision encoding.
        0b010000 if width != 16 => "frint32z",
        0b010001 if width != 16 => "frint32x",
        0b010010 if width != 16 => "frint64z",
        0b010011 if width != 16 => "frint64x",
        _ => return None,
    };
    Some(insn(mnem, vec![vreg(rd, prefix, width), vreg(rn, prefix, width)], fall(), Class::FpSimd))
}

fn fcvt_between(word: u32) -> Option<Insn> {
    let src = fp_type(word)?;
    let dst_code = bits(word, 15, 15);
    let opc = bits(word, 20, 15);
    let rd = bits(word, 4, 0);
    let rn = bits(word, 9, 5);
    let (dst_prefix, dst_width) = match opc {
        0b000100 => ("s", 32),
        0b000101 => ("d", 64),
        0b000111 => ("h", 16),
        _ => return None,
    };
    if dst_prefix == src.0 {
        return None;
    }
    let _ = dst_code;
    Some(insn("fcvt", vec![vreg(rd, dst_prefix, dst_width), vreg(rn, src.0, src.1)], fall(), Class::FpSimd))
}

fn decode_simd_modified(word: u32) -> Option<Insn> {
    // AdvSIMD modified immediate: 0 Q op 0111100000 imm5 cmode 01 imm4 0 Rd.
    // The same encoding group carries the FMOV (vector, immediate) 4H/8H form,
    // whose opcode field is 11 with cmode = 1111. immh nonzero is a
    // shift-by-immediate and belongs to another decoder.
    if (word & 0x9F80_0000) != 0x0F00_0000 || bits(word, 22, 19) != 0 {
        return None;
    }
    let q = bit(word, 30);
    let op = bit(word, 29);
    let cmode = bits(word, 15, 12);
    let rd = bits(word, 4, 0);
    let imm = ((bits(word, 18, 16) << 5) | bits(word, 9, 5)) as u32;
    match bits(word, 11, 10) {
        0b01 => {}
        0b11 => {
            // FMOV (vector, immediate) half precision: op must be zero and the
            // cmode field is all ones.
            if op || cmode != 0b1111 {
                return None;
            }
            let arr = if q { "8h" } else { "4h" };
            return Some(fmov_vector_imm(rd, arr, imm, 16));
        }
        _ => return None,
    }
    let raw_imm = op_imm(imm as u64, 8);
    if cmode == 0b1111 {
        // FMOV (vector, immediate): the eight-bit field is a scaled float, not
        // an integer. op=0 is single precision in 2S (Q=0) or 4S (Q=1); op=1
        // is double precision in 2D and exists only with Q=1.
        let (arr, width) = match (op, q) {
            (false, false) => ("2s", 32u32),
            (false, true) => ("4s", 32),
            (true, true) => ("2d", 64),
            (true, false) => return None,
        };
        return Some(fmov_vector_imm(rd, arr, imm, width));
    }
    if cmode == 0b1110 {
        if op {
            // MOVI (64-bit): the eight immediate bits each expand to a whole
            // byte of the 64-bit constant. Q=0 writes one D register, Q=1
            // writes both lanes of a 2D vector; both are the same constant.
            let expanded = expand_movi_scalar(imm as u8);
            let raw = format!("#0x{expanded:x}");
            let imm_op = op_raw(raw.clone(), 2, vec![imm_comp(&raw, expanded as i64, 64)]);
            let dst = if q {
                simd_arranged(rd, "2d")
            } else {
                vreg(rd, "d", 64)
            };
            return Some(insn("movi", vec![dst, imm_op], fall(), Class::FpSimd));
        }
        let arr = if q { "16b" } else { "8b" };
        return Some(vector_imm("movi", rd, arr, raw_imm, None));
    }
    // The mnemonic and the shift are decided by cmode bits 15..13; bit 12 picks
    // the ORR/BIC alias (the immediate sets a bit) and, for the MSL forms, the
    // shift amount.
    let (arr, shift, kind) = match cmode >> 1 {
        0b000 => (if q { "4s" } else { "2s" }, 0u32, "lsl"),
        0b001 => (if q { "4s" } else { "2s" }, 8, "lsl"),
        0b010 => (if q { "4s" } else { "2s" }, 16, "lsl"),
        0b011 => (if q { "4s" } else { "2s" }, 24, "lsl"),
        0b100 => (if q { "8h" } else { "4h" }, 0, "lsl"),
        0b101 => (if q { "8h" } else { "4h" }, 8, "lsl"),
        0b110 => (
            if q { "4s" } else { "2s" },
            if cmode & 1 == 0 { 8 } else { 16 },
            "msl",
        ),
        _ => return None,
    };
    let mnem = if cmode >> 1 == 0b110 {
        if op { "mvni" } else { "movi" }
    } else {
        match (op, cmode & 1 == 1) {
            (false, false) => "movi",
            (false, true) => "orr",
            (true, false) => "mvni",
            (true, true) => "bic",
        }
    };
    let shown = if shift == 0 { None } else { Some((kind, shift)) };
    Some(vector_imm(mnem, rd, arr, raw_imm, shown))
}

/// FMOV (vector, immediate): every lane of `v<rd>.<arr>` becomes the same float
/// constant, whose eight-bit field is an IEEE-scaled value at `width` bits.
fn fmov_vector_imm(rd: u32, arr: &str, imm: u32, width: u32) -> Insn {
    let text = fp_imm_text_w(imm, width);
    let value = fp_imm_bits(imm, width);
    let imm_op = op_raw(text.clone(), 2, vec![imm_comp(&text, value as i64, width)]);
    vector_imm("fmov", rd, arr, imm_op, None)
}

fn expand_movi_scalar(imm8: u8) -> u64 {
    let mut value = 0u64;
    for bit_index in 0..8 {
        if imm8 & (1 << bit_index) != 0 {
            value |= 0xFFu64 << (bit_index * 8);
        }
    }
    value
}

fn vector_imm(mnem: &str, rd: u32, arr: &str, imm: Op, shift: Option<(&str, u32)>) -> Insn {
    let reg = op_raw(format!("v{rd}.{arr}"), 1, vec![reg_comp(&format!("v{rd}"), rd, 128)]);
    let mut ops = vec![reg, imm];
    if let Some((kind, amount)) = shift {
        ops.push(op_raw(
            format!("{kind} #{amount}"),
            0,
            vec![other_comp(kind), imm_comp(&format!("#{amount}"), amount as i64, 8)],
        ));
    }
    insn(mnem, ops, fall(), Class::FpSimd)
}

fn decode_fp16_vector(word: u32) -> Option<Insn> {
    if bit(word, 31) || bits(word, 28, 24) != 0b01110 || !bit(word, 22) || bit(word, 21) || bits(word, 15, 14) != 0 || !bit(word, 10) {
        return None;
    }
    let q = bit(word, 30);
    let u = bit(word, 29);
    let a = bit(word, 23);
    let opcode = bits(word, 13, 11);
    let mnem = match (u, a, opcode) {
        (false, false, 0b000) => "fmaxnm",
        (false, false, 0b001) => "fmla",
        (false, false, 0b010) => "fadd",
        (false, false, 0b011) => "fmulx",
        (false, false, 0b100) => "fcmeq",
        (false, false, 0b110) => "fmax",
        (false, false, 0b111) => "frecps",
        (false, true, 0b000) => "fminnm",
        (false, true, 0b001) => "fmls",
        (false, true, 0b010) => "fsub",
        (false, true, 0b011) => "famax",
        (false, true, 0b110) => "fmin",
        (false, true, 0b111) => "frsqrts",
        (true, false, 0b000) => "fmaxnmp",
        (true, false, 0b010) => "faddp",
        (true, false, 0b011) => "fmul",
        (true, false, 0b100) => "fcmge",
        (true, false, 0b101) => "facge",
        (true, false, 0b110) => "fmaxp",
        (true, false, 0b111) => "fdiv",
        (true, true, 0b000) => "fminnmp",
        (true, true, 0b010) => "fabd",
        (true, true, 0b011) => "famin",
        (true, true, 0b100) => "fcmgt",
        (true, true, 0b101) => "facgt",
        (true, true, 0b110) => "fminp",
        (true, true, 0b111) => "fscale",
        _ => return None,
    };
    let arr = if q { "8h" } else { "4h" };
    let rd = bits(word, 4, 0);
    let rn = bits(word, 9, 5);
    let rm = bits(word, 20, 16);
    let a = op_raw(format!("v{rd}.{arr}"), 1, vec![reg_comp(&format!("v{rd}"), rd, 128)]);
    let b = op_raw(format!("v{rn}.{arr}"), 1, vec![reg_comp(&format!("v{rn}"), rn, 128)]);
    let c = op_raw(format!("v{rm}.{arr}"), 1, vec![reg_comp(&format!("v{rm}"), rm, 128)]);
    Some(insn(mnem, vec![a, b, c], fall(), Class::FpSimd))
}

fn decode_simd_three_different(word: u32) -> Option<Insn> {
    if bit(word, 31) || bits(word, 28, 24) != 0b01110 || !bit(word, 21) || bits(word, 11, 10) != 0 {
        return None;
    }
    let q = bit(word, 30);
    let u = bit(word, 29);
    let size = bits(word, 23, 22);
    let opcode = bits(word, 15, 12);
    if size == 3 && opcode != 0b1110 {
        return None;
    }
    let base = match (u, opcode) {
        (false, 0b0000) => "saddl",
        (false, 0b0001) => "saddw",
        (false, 0b0010) => "ssubl",
        (false, 0b0011) => "ssubw",
        (false, 0b0100) => "addhn",
        (false, 0b0101) => "sabal",
        (false, 0b0110) => "subhn",
        (false, 0b0111) => "sabdl",
        (false, 0b1000) => "smlal",
        (false, 0b1001) => "sqdmlal",
        (false, 0b1010) => "smlsl",
        (false, 0b1011) => "sqdmlsl",
        (false, 0b1100) => "smull",
        (false, 0b1101) => "sqdmull",
        (false, 0b1110) => "pmull",
        (true, 0b0000) => "uaddl",
        (true, 0b0001) => "uaddw",
        (true, 0b0010) => "usubl",
        (true, 0b0011) => "usubw",
        (true, 0b0100) => "raddhn",
        (true, 0b0101) => "uabal",
        (true, 0b0110) => "rsubhn",
        (true, 0b0111) => "uabdl",
        (true, 0b1000) => "umlal",
        (true, 0b1010) => "umlsl",
        (true, 0b1100) => "umull",
        _ => return None,
    };
    let mnem = if q {
        match base {
            "saddl" => "saddl2",
            "saddw" => "saddw2",
            "ssubl" => "ssubl2",
            "ssubw" => "ssubw2",
            "addhn" => "addhn2",
            "sabal" => "sabal2",
            "subhn" => "subhn2",
            "sabdl" => "sabdl2",
            "smlal" => "smlal2",
            "sqdmlal" => "sqdmlal2",
            "smlsl" => "smlsl2",
            "sqdmlsl" => "sqdmlsl2",
            "smull" => "smull2",
            "sqdmull" => "sqdmull2",
            "pmull" => "pmull2",
            "uaddl" => "uaddl2",
            "uaddw" => "uaddw2",
            "usubl" => "usubl2",
            "usubw" => "usubw2",
            "raddhn" => "raddhn2",
            "uabal" => "uabal2",
            "rsubhn" => "rsubhn2",
            "uabdl" => "uabdl2",
            "umlal" => "umlal2",
            "umlsl" => "umlsl2",
            "umull" => "umull2",
            other => other,
        }
    } else {
        base
    };
    let rd = bits(word, 4, 0);
    let rn = bits(word, 9, 5);
    let rm = bits(word, 20, 16);
    let (dest, left, right) = different_arrangements(base, q, size)?;
    Some(insn_owned(
        mnem.to_string(),
        vec![simd_arranged(rd, dest), simd_arranged(rn, left), simd_arranged(rm, right)],
        fall(),
        Class::FpSimd,
    ))
}

fn different_arrangements(base: &str, q: bool, size: u32) -> Option<(&'static str, &'static str, &'static str)> {
    if base == "pmull" {
        return match (size, q) {
            (0, false) => Some(("8h", "8b", "8b")),
            (0, true) => Some(("8h", "16b", "16b")),
            (3, false) => Some(("1q", "1d", "1d")),
            (3, true) => Some(("1q", "2d", "2d")),
            _ => None,
        };
    }
    if size > 2 {
        return None;
    }
    if matches!(base, "sqdmlal" | "sqdmlsl" | "sqdmull") && size == 0 {
        return None;
    }
    let wide = match size {
        0 => "8h",
        1 => "4s",
        _ => "2d",
    };
    let narrow = arrangement(q, size, false)?;
    if matches!(base, "saddw" | "ssubw" | "uaddw" | "usubw") {
        return Some((wide, wide, narrow));
    }
    if matches!(base, "addhn" | "subhn" | "raddhn" | "rsubhn") {
        return Some((narrow, wide, wide));
    }
    Some((wide, narrow, narrow))
}


// ─── Advanced SIMD arithmetic ─────────────────────────────────────────────
// The tables below are keyed on the encoding fields of the published A64
// diagrams: three same (C4.2.3), two-register miscellaneous (C4.2.4), across
// lanes (C4.2.5) and vector by indexed element (C4.2.6).  Every entry was
// cross-checked against the recorded output of an independent A64 assembler
// swept over the whole bit space of each group, so a disagreement between
// this decoder and the diagram is a checkable fact rather than a guess.

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArrClass {
    B,
    H,
    S,
    D,
    /// Narrow source of a widening-by-element form: half the destination's
    /// element width, so 2h/4h rather than the 4h/8h a plain H means.
    N,
}

fn arr_class(class: ArrClass, q: bool) -> Option<&'static str> {
    Some(match (class, q) {
        (ArrClass::B, false) => "8b",
        (ArrClass::B, true) => "16b",
        (ArrClass::H, false) => "4h",
        (ArrClass::H, true) => "8h",
        (ArrClass::S, false) => "2s",
        (ArrClass::S, true) => "4s",
        (ArrClass::D, true) => "2d",
        (ArrClass::N, false) => "2h",
        (ArrClass::N, true) => "4h",
        _ => return None,
    })
}

#[derive(Clone, Copy)]
struct SimdThree {
    mnem: &'static str,
    dst: ArrClass,
    src: ArrClass,
}

const fn three(mnem: &'static str, dst: ArrClass, src: ArrClass) -> SimdThree {
    SimdThree { mnem, dst, src }
}

#[derive(Clone, Copy)]
struct SimdTwo {
    mnem: &'static str,
    d1: &'static str,
    s1: &'static str,
    m0: &'static str,
    d0: &'static str,
    s0: &'static str,
    imm: &'static str,
}

const fn two(
    mnem: &'static str,
    d1: &'static str,
    s1: &'static str,
    m0: &'static str,
    d0: &'static str,
    s0: &'static str,
    imm: &'static str,
) -> SimdTwo {
    SimdTwo { mnem, d1, s1, m0, d0, s0, imm }
}

#[derive(Clone, Copy)]
struct SimdAcross {
    mnem: &'static str,
    d1: &'static str,
    s1: &'static str,
    d0: &'static str,
    s0: &'static str,
}

const fn acr(
    mnem: &'static str,
    d1: &'static str,
    s1: &'static str,
    d0: &'static str,
    s0: &'static str,
) -> SimdAcross {
    SimdAcross { mnem, d1, s1, d0, s0 }
}

/// Which encoding fields carry the element index of a vector-by-element form.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IdxPlane {
    H,
    Hl,
    Hm,
    Hlm,
    Hml,
    Ml,
    Lm,
}

fn idx_plane(plane: IdxPlane, l: u32, m: u32, h: u32) -> u32 {
    match plane {
        IdxPlane::H => h,
        IdxPlane::Hl => (h << 1) | l,
        IdxPlane::Hm => (h << 1) | m,
        IdxPlane::Hlm => (h << 2) | (l << 1) | m,
        IdxPlane::Hml => (h << 2) | (m << 1) | l,
        IdxPlane::Ml => (m << 1) | l,
        IdxPlane::Lm => (l << 1) | m,
    }
}

/// Which of the three index bits (h, l, m) a plane reads, in that order.
/// A group whose operand has fewer lanes than its field has values leaves
/// one of the bits unused, and an unused index bit has to read zero: the
/// architecture spells no instruction for it.
fn idx_plane_uses(plane: IdxPlane) -> (bool, bool, bool) {
    match plane {
        IdxPlane::H => (true, false, false),
        IdxPlane::Hl => (true, true, false),
        IdxPlane::Hm => (true, false, true),
        IdxPlane::Hlm | IdxPlane::Hml => (true, true, true),
        IdxPlane::Ml | IdxPlane::Lm => (false, true, true),
    }
}

#[derive(Clone, Copy)]
struct SimdIndexed {
    mnem: &'static str,
    d: &'static str,
    s: &'static str,
    el: &'static str,
    plane: IdxPlane,
    /// The s/d element groups take the whole 5-bit Rm; the h element groups
    /// split bit 20 off as the M index bit and keep a 4-bit Rm.
    wide_rm: bool,
    rot: &'static str,
}

impl SimdIndexed {
    /// How many index values the indexed operand admits.  The source is
    /// always a full 128-bit register, so the plain forms name one of its
    /// elements (or one of its dot groups); a complex add names a pair of
    /// adjacent elements instead, which halves the field.
    fn lanes(&self, q: bool) -> u32 {
        let all = match self.el {
            "h" => 8,
            "s" => 4,
            "d" => 2,
            // The dot forms index one group of four bytes or two halfwords
            // out of the eight such groups a full register holds.
            "4b" | "2h" => 4,
            _ => return 0,
        };
        if !self.rot.is_empty() {
            // The complex adds also stop at two pairs in the 64-bit half of
            // the halfword arrangement.
            return if self.el == "h" && !q { 2 } else { all / 2 };
        }
        all
    }
}

const fn ix(
    mnem: &'static str,
    d: &'static str,
    s: &'static str,
    el: &'static str,
    plane: IdxPlane,
    wide_rm: bool,
    rot: &'static str,
) -> SimdIndexed {
    SimdIndexed { mnem, d, s, el, plane, wide_rm, rot }
}

/// An immediate operand of the vector arithmetic forms (#0, #0.0, #8, ...).
fn simd_imm(text: &'static str) -> Op {
    let body = text.trim_start_matches('#');
    let digits: String = body.chars().take_while(|c| c.is_ascii_digit()).collect();
    let value = digits.parse::<i64>().unwrap_or(0);
    Op {
        provider_type: 2,
        components: vec![imm_comp(text, value, 64)],
        raw: text.to_string(),
    }
}

fn decode_simd_three(word: u32) -> Option<Insn> {
    // 0 Q U 01110 size 1 Rm opcode 1 Rn Rd: bit 10 is the fixed 1 and bit 11 is
    // the low bit of the 5-bit opcode, so the mask must not cover bit 11.
    if (word & 0x9F20_0400) != 0x0E20_0400 {
        return None;
    }
    let q = bit(word, 30);
    let u = bit(word, 29);
    let size = bits(word, 23, 22);
    let rm = bits(word, 20, 16);
    let opcode = bits(word, 15, 11);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    let e = simd_three_entry(u, size, opcode)?;
    let darr = arr_class(e.dst, q)?;
    let sarr = arr_class(e.src, q)?;
    if e.mnem == "orr" && rn == rm {
        // ORR with both sources on one register copies that register, and the
        // alias is the whole-register move.
        return Some(insn(
            "mov",
            vec![simd_arranged(rd, darr), simd_arranged(rn, sarr)],
            fall(),
            Class::FpSimd,
        ));
    }
    Some(insn(
        e.mnem,
        vec![
            simd_arranged(rd, darr),
            simd_arranged(rn, sarr),
            simd_arranged(rm, sarr),
        ],
        fall(),
        Class::FpSimd,
    ))
}

/// The complex-arithmetic and bf16 matrix-multiply group shares the three-same
/// shape but sets bit 21 clear, so it cannot share that group's opcode table:
/// the bits a three-same opcode would occupy carry a rotation angle here.
/// 0 Q 1 01110 size 0 Rm <fcmla|fcadd|bf16 op> 1 Rn Rd
fn decode_simd_complex(word: u32) -> Option<Insn> {
    if (word & 0xBF20_C400) != 0x2E00_C400 {
        return None;
    }
    let q = bit(word, 30);
    let size = bits(word, 23, 22);
    let rm = bits(word, 20, 16);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    let class = match size {
        0b01 => ArrClass::H,
        0b10 => ArrClass::S,
        0b11 => ArrClass::D,
        _ => return None,
    };
    if bits(word, 15, 13) == 0b110 {
        // FCMLA rotates by a quarter turn per step of the two-bit field.
        let arr = arr_class(class, q)?;
        let rot = match bits(word, 12, 11) {
            0b00 => "#0",
            0b01 => "#90",
            0b10 => "#180",
            _ => "#270",
        };
        return Some(insn(
            "fcmla",
            vec![
                simd_arranged(rd, arr),
                simd_arranged(rn, arr),
                simd_arranged(rm, arr),
                simd_imm(rot),
            ],
            fall(),
            Class::FpSimd,
        ));
    }
    if bits(word, 15, 13) == 0b111 && !bit(word, 11) {
        // FCADD keeps one rotation bit and only the two orthogonal angles.
        let arr = arr_class(class, q)?;
        let rot = if bit(word, 12) { "#270" } else { "#90" };
        return Some(insn(
            "fcadd",
            vec![
                simd_arranged(rd, arr),
                simd_arranged(rn, arr),
                simd_arranged(rm, arr),
                simd_imm(rot),
            ],
            fall(),
            Class::FpSimd,
        ));
    }
    if !bit(word, 11) {
        return None;
    }
    match (size, bit(word, 12)) {
        // bfdot and bfmmla double each half-precision source into single words.
        (0b01, true) => {
            let dst = arr_class(ArrClass::S, q)?;
            let src = arr_class(ArrClass::H, q)?;
            Some(insn(
                "bfdot",
                vec![
                    simd_arranged(rd, dst),
                    simd_arranged(rn, src),
                    simd_arranged(rm, src),
                ],
                fall(),
                Class::FpSimd,
            ))
        }
        (0b01, false) if q => Some(insn(
            "bfmmla",
            vec![
                simd_arranged(rd, "4s"),
                simd_arranged(rn, "8h"),
                simd_arranged(rm, "8h"),
            ],
            fall(),
            Class::FpSimd,
        )),
        // The bf16 long forms always read both halves of a 128-bit source.
        (0b11, true) => {
            let mnem = if q { "bfmlalt" } else { "bfmlalb" };
            Some(insn(
                mnem,
                vec![
                    simd_arranged(rd, "4s"),
                    simd_arranged(rn, "8h"),
                    simd_arranged(rm, "8h"),
                ],
                fall(),
                Class::FpSimd,
            ))
        }
        _ => None,
    }
}

/// The rounding doubling multiplies and the dot products are three-register
/// forms that share the three-same shape but clear bit 21, so they sit beside
/// the complex group rather than in its opcode table: bits 15..14 read `10`
/// where the complex group reads `11`.
/// 0 Q U 01110 size 0 Rm 10 op3 1 Rn Rd
fn decode_simd_three_dot(word: u32) -> Option<Insn> {
    if bit(word, 31) || bits(word, 28, 24) != 0b01110 || bit(word, 21) {
        return None;
    }
    if bits(word, 15, 14) != 0b10 || !bit(word, 10) {
        return None;
    }
    let q = bit(word, 30);
    let u = bit(word, 29);
    let size = bits(word, 23, 22);
    let op3 = bits(word, 13, 11);
    // The matrix multiplies read a full 128-bit source on both sides, so they
    // exist only for the wide arrangement.
    let (mnem, dst, src) = match (u, size, op3) {
        (true, 0b01, 0b000) => ("sqrdmlah", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b001) => ("sqrdmlsh", ArrClass::H, ArrClass::H),
        (true, 0b10, 0b000) => ("sqrdmlah", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b001) => ("sqrdmlsh", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b010) => ("sdot", ArrClass::S, ArrClass::B),
        (false, 0b10, 0b011) => ("usdot", ArrClass::S, ArrClass::B),
        (true, 0b10, 0b010) => ("udot", ArrClass::S, ArrClass::B),
        (false, 0b10, 0b100) if q => ("smmla", ArrClass::S, ArrClass::B),
        (true, 0b10, 0b100) if q => ("ummla", ArrClass::S, ArrClass::B),
        (false, 0b10, 0b101) if q => ("usmmla", ArrClass::S, ArrClass::B),
        _ => return None,
    };
    let darr = arr_class(dst, q)?;
    let sarr = arr_class(src, q)?;
    let rm = bits(word, 20, 16);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    Some(insn(
        mnem,
        vec![
            simd_arranged(rd, darr),
            simd_arranged(rn, sarr),
            simd_arranged(rm, sarr),
        ],
        fall(),
        Class::FpSimd,
    ))
}

/// The half-precision two-register miscellaneous group is the twin of the
/// single-and-double group but puts `1100` in bits 20..17, and its opcode runs
/// from bit 16 down to bit 12 with bit 23 (`a`) selecting a second opcode
/// block.  Every operand is 4H or 8H.
/// 0 Q U 01110 a 1 1110 0 opcode 1 0 Rn Rd
fn decode_fp16_two(word: u32) -> Option<Insn> {
    if bit(word, 31) || bits(word, 28, 24) != 0b01110 {
        return None;
    }
    if bits(word, 22, 19) != 0b1111 || bits(word, 18, 17) != 0 || bits(word, 11, 10) != 0b10 {
        return None;
    }
    let q = bit(word, 30);
    let u = bit(word, 29);
    let a = bit(word, 23);
    let opcode = bits(word, 16, 12);
    let (mnem, imm) = match (u, a, opcode) {
        (false, false, 0b11000) => ("frintn", ""),
        (false, false, 0b11001) => ("frintm", ""),
        (false, false, 0b11010) => ("fcvtns", ""),
        (false, false, 0b11011) => ("fcvtms", ""),
        (false, false, 0b11100) => ("fcvtas", ""),
        (false, false, 0b11101) => ("scvtf", ""),
        (true, false, 0b11000) => ("frinta", ""),
        (true, false, 0b11001) => ("frintx", ""),
        (true, false, 0b11010) => ("fcvtnu", ""),
        (true, false, 0b11011) => ("fcvtmu", ""),
        (true, false, 0b11100) => ("fcvtau", ""),
        (true, false, 0b11101) => ("ucvtf", ""),
        (false, true, 0b01100) => ("fcmgt", "#0.0"),
        (false, true, 0b01101) => ("fcmeq", "#0.0"),
        (false, true, 0b01110) => ("fcmlt", "#0.0"),
        (false, true, 0b01111) => ("fabs", ""),
        (true, true, 0b01100) => ("fcmge", "#0.0"),
        (true, true, 0b01101) => ("fcmle", "#0.0"),
        (true, true, 0b01111) => ("fneg", ""),
        (false, true, 0b11000) => ("frintp", ""),
        (false, true, 0b11001) => ("frintz", ""),
        (false, true, 0b11010) => ("fcvtps", ""),
        (false, true, 0b11011) => ("fcvtzs", ""),
        (false, true, 0b11101) => ("frecpe", ""),
        (true, true, 0b11001) => ("frinti", ""),
        (true, true, 0b11010) => ("fcvtpu", ""),
        (true, true, 0b11011) => ("fcvtzu", ""),
        (true, true, 0b11101) => ("frsqrte", ""),
        (true, true, 0b11111) => ("fsqrt", ""),
        _ => return None,
    };
    let arr = arr_class(ArrClass::H, q)?;
    let rd = bits(word, 4, 0);
    let rn = bits(word, 9, 5);
    let mut ops = vec![simd_arranged(rd, arr), simd_arranged(rn, arr)];
    if !imm.is_empty() {
        ops.push(simd_imm(imm));
    }
    Some(insn(mnem, ops, fall(), Class::FpSimd))
}

fn decode_simd_two(word: u32) -> Option<Insn> {
    if (word & 0x9F3E_0C00) != 0x0E20_0800 {
        return None;
    }
    let q = bit(word, 30);
    let u = bit(word, 29);
    let size = bits(word, 23, 22);
    let opcode = bits(word, 16, 12);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    let e = simd_two_entry(u, size, opcode)?;
    let (mnem, d, s) = if q {
        (e.mnem, e.d1, e.s1)
    } else {
        (e.m0, e.d0, e.s0)
    };
    if d.is_empty() {
        return None;
    }
    let mut ops = vec![simd_arranged(rd, d), simd_arranged(rn, s)];
    if !e.imm.is_empty() {
        ops.push(simd_imm(e.imm));
    }
    Some(insn(mnem, ops, fall(), Class::FpSimd))
}

fn decode_simd_across(word: u32) -> Option<Insn> {
    if (word & 0x9F3E_0C00) != 0x0E30_0800 {
        return None;
    }
    let q = bit(word, 30);
    let u = bit(word, 29);
    let size = bits(word, 23, 22);
    let opcode = bits(word, 16, 12);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    let e = simd_across_entry(u, size, opcode)?;
    let (mnem, d, s) = if q {
        (e.mnem, e.d1, e.s1)
    } else {
        (e.mnem, e.d0, e.s0)
    };
    if d.is_empty() {
        return None;
    }
    let lanes = match d {
        "b" => 8,
        "h" => 16,
        "s" => 32,
        _ => 64,
    };
    Some(insn(
        mnem,
        vec![vreg(rd, d, lanes), simd_arranged(rn, s)],
        fall(),
        Class::FpSimd,
    ))
}

fn decode_simd_indexed(word: u32) -> Option<Insn> {
    if (word & 0x9F00_0400) != 0x0F00_0000 {
        return None;
    }
    let q = bit(word, 30);
    let u = bit(word, 29);
    let size = bits(word, 23, 22);
    let opcode = bits(word, 15, 12);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    let e = simd_indexed_entry(q, u, size, opcode)?;
    let l = bits(word, 21, 21);
    let m = bits(word, 20, 20);
    let h = bits(word, 11, 11);
    let rm = if e.wide_rm {
        bits(word, 20, 16)
    } else {
        bits(word, 19, 16)
    };
    let lane = idx_plane(e.plane, l, m, h);
    // The index field and the register number share the bits above: an index
    // bit the plane does not read belongs to the register number or has to
    // be zero, and the index the plane builds must name a lane that exists.
    let (uses_h, uses_l, uses_m) = idx_plane_uses(e.plane);
    let spare_index_bit = (!uses_h && h == 1)
        || (!uses_l && l == 1)
        || (!e.wide_rm && !uses_m && m == 1);
    if spare_index_bit || lane >= e.lanes(q) {
        return None;
    }
    let element = format!("v{rm}.{}[{lane}]", e.el);
    let mut ops = vec![
        simd_arranged(rd, e.d),
        simd_arranged(rn, e.s),
        op_raw(element.clone(), 1, vec![reg_comp(&element, rm, 128)]),
    ];
    if !e.rot.is_empty() {
        ops.push(simd_imm(e.rot));
    }
    Some(insn(e.mnem, ops, fall(), Class::FpSimd))
}


// ---------------------------------------------------------------------------
// AdvSIMD scalar: `0 1 U 11110 ...`.  The scalar groups keep the vector
// field layout and put a single element in each operand, so the operands are
// the b/h/s/d registers.  The size field names the element (00 b, 01 h,
// 10 s, 11 d) for the integer opcodes; the floating-point opcodes keep sz in
// bit 22 with bit 23 selecting the second opcode group, and the
// half-precision group (`0 1 U 11110 0 1 ...`) numbers its own opcodes.

fn scalar_elem(size: u32) -> (&'static str, u32) {
    match size {
        0b00 => ("b", 8),
        0b01 => ("h", 16),
        0b10 => ("s", 32),
        _ => ("d", 64),
    }
}

/// A scalar two-register-miscellaneous entry: destination and source
/// element letters, whether the source is the two-lane vector the pairwise
/// reductions read, and any trailing immediate text.
struct ScalarTwo {
    mnem: &'static str,
    d: &'static str,
    s: &'static str,
    pair: bool,
    imm: &'static str,
}

const fn stwo(mnem: &'static str, d: &'static str, s: &'static str) -> ScalarTwo {
    ScalarTwo { mnem, d, s, pair: false, imm: "" }
}

const fn spair(mnem: &'static str, d: &'static str) -> ScalarTwo {
    ScalarTwo { mnem, d, s: d, pair: true, imm: "" }
}

const fn szero(mnem: &'static str, d: &'static str, imm: &'static str) -> ScalarTwo {
    ScalarTwo { mnem, d, s: d, pair: false, imm }
}

/// Scalar two-register miscellaneous, keyed on (U, a = bits 20:17, size =
/// bits 23:22, opcode = bits 16:12).  The `a` field is what separates the
/// conversions from the pairwise reductions inside one opcode number.
fn scalar_two_entry(u: bool, a: u32, size: u32, opcode: u32) -> Option<ScalarTwo> {
    Some(match (u, a, size, opcode) {
        (false, 0b0000, 0b00, 0b00011) => stwo("suqadd", "b", "b"),
        (false, 0b0000, 0b00, 0b00111) => stwo("sqabs", "b", "b"),
        (false, 0b0000, 0b00, 0b10100) => stwo("sqxtn", "b", "h"),
        (false, 0b0000, 0b00, 0b11010) => stwo("fcvtns", "s", "s"),
        (false, 0b0000, 0b00, 0b11011) => stwo("fcvtms", "s", "s"),
        (false, 0b0000, 0b00, 0b11100) => stwo("fcvtas", "s", "s"),
        (false, 0b0000, 0b00, 0b11101) => stwo("scvtf", "s", "s"),
        (false, 0b0000, 0b01, 0b00011) => stwo("suqadd", "h", "h"),
        (false, 0b0000, 0b01, 0b00111) => stwo("sqabs", "h", "h"),
        (false, 0b0000, 0b01, 0b10100) => stwo("sqxtn", "h", "s"),
        (false, 0b0000, 0b01, 0b11010) => stwo("fcvtns", "d", "d"),
        (false, 0b0000, 0b01, 0b11011) => stwo("fcvtms", "d", "d"),
        (false, 0b0000, 0b01, 0b11100) => stwo("fcvtas", "d", "d"),
        (false, 0b0000, 0b01, 0b11101) => stwo("scvtf", "d", "d"),
        (false, 0b0000, 0b10, 0b00011) => stwo("suqadd", "s", "s"),
        (false, 0b0000, 0b10, 0b00111) => stwo("sqabs", "s", "s"),
        (false, 0b0000, 0b10, 0b01100) => szero("fcmgt", "s", "#0.0"),
        (false, 0b0000, 0b10, 0b01101) => szero("fcmeq", "s", "#0.0"),
        (false, 0b0000, 0b10, 0b01110) => szero("fcmlt", "s", "#0.0"),
        (false, 0b0000, 0b10, 0b10100) => stwo("sqxtn", "s", "d"),
        (false, 0b0000, 0b10, 0b11010) => stwo("fcvtps", "s", "s"),
        (false, 0b0000, 0b10, 0b11011) => stwo("fcvtzs", "s", "s"),
        (false, 0b0000, 0b10, 0b11101) => stwo("frecpe", "s", "s"),
        (false, 0b0000, 0b10, 0b11111) => stwo("frecpx", "s", "s"),
        (false, 0b0000, 0b11, 0b00011) => stwo("suqadd", "d", "d"),
        (false, 0b0000, 0b11, 0b00111) => stwo("sqabs", "d", "d"),
        (false, 0b0000, 0b11, 0b01000) => szero("cmgt", "d", "#0"),
        (false, 0b0000, 0b11, 0b01001) => szero("cmeq", "d", "#0"),
        (false, 0b0000, 0b11, 0b01010) => szero("cmlt", "d", "#0"),
        (false, 0b0000, 0b11, 0b01011) => stwo("abs", "d", "d"),
        (false, 0b0000, 0b11, 0b01100) => szero("fcmgt", "d", "#0.0"),
        (false, 0b0000, 0b11, 0b01101) => szero("fcmeq", "d", "#0.0"),
        (false, 0b0000, 0b11, 0b01110) => szero("fcmlt", "d", "#0.0"),
        (false, 0b0000, 0b11, 0b11010) => stwo("fcvtps", "d", "d"),
        (false, 0b0000, 0b11, 0b11011) => stwo("fcvtzs", "d", "d"),
        (false, 0b0000, 0b11, 0b11101) => stwo("frecpe", "d", "d"),
        (false, 0b0000, 0b11, 0b11111) => stwo("frecpx", "d", "d"),
        (false, 0b1000, 0b00, 0b01100) => spair("fmaxnmp", "h"),
        (false, 0b1000, 0b00, 0b01101) => spair("faddp", "h"),
        (false, 0b1000, 0b00, 0b01111) => spair("fmaxp", "h"),
        (false, 0b1000, 0b10, 0b01100) => spair("fminnmp", "h"),
        (false, 0b1000, 0b10, 0b01111) => spair("fminp", "h"),
        (false, 0b1000, 0b11, 0b11011) => spair("addp", "d"),
        (false, 0b1100, 0b01, 0b11010) => stwo("fcvtns", "h", "h"),
        (false, 0b1100, 0b01, 0b11011) => stwo("fcvtms", "h", "h"),
        (false, 0b1100, 0b01, 0b11100) => stwo("fcvtas", "h", "h"),
        (false, 0b1100, 0b01, 0b11101) => stwo("scvtf", "h", "h"),
        (false, 0b1100, 0b11, 0b01100) => szero("fcmgt", "h", "#0.0"),
        (false, 0b1100, 0b11, 0b01101) => szero("fcmeq", "h", "#0.0"),
        (false, 0b1100, 0b11, 0b01110) => szero("fcmlt", "h", "#0.0"),
        (false, 0b1100, 0b11, 0b11010) => stwo("fcvtps", "h", "h"),
        (false, 0b1100, 0b11, 0b11011) => stwo("fcvtzs", "h", "h"),
        (false, 0b1100, 0b11, 0b11101) => stwo("frecpe", "h", "h"),
        (false, 0b1100, 0b11, 0b11111) => stwo("frecpx", "h", "h"),
        (true, 0b0000, 0b00, 0b00011) => stwo("usqadd", "b", "b"),
        (true, 0b0000, 0b00, 0b00111) => stwo("sqneg", "b", "b"),
        (true, 0b0000, 0b00, 0b10010) => stwo("sqxtun", "b", "h"),
        (true, 0b0000, 0b00, 0b10100) => stwo("uqxtn", "b", "h"),
        (true, 0b0000, 0b00, 0b11010) => stwo("fcvtnu", "s", "s"),
        (true, 0b0000, 0b00, 0b11011) => stwo("fcvtmu", "s", "s"),
        (true, 0b0000, 0b00, 0b11100) => stwo("fcvtau", "s", "s"),
        (true, 0b0000, 0b00, 0b11101) => stwo("ucvtf", "s", "s"),
        (true, 0b0000, 0b01, 0b00011) => stwo("usqadd", "h", "h"),
        (true, 0b0000, 0b01, 0b00111) => stwo("sqneg", "h", "h"),
        (true, 0b0000, 0b01, 0b10010) => stwo("sqxtun", "h", "s"),
        (true, 0b0000, 0b01, 0b10100) => stwo("uqxtn", "h", "s"),
        (true, 0b0000, 0b01, 0b10110) => stwo("fcvtxn", "s", "d"),
        (true, 0b0000, 0b01, 0b11010) => stwo("fcvtnu", "d", "d"),
        (true, 0b0000, 0b01, 0b11011) => stwo("fcvtmu", "d", "d"),
        (true, 0b0000, 0b01, 0b11100) => stwo("fcvtau", "d", "d"),
        (true, 0b0000, 0b01, 0b11101) => stwo("ucvtf", "d", "d"),
        (true, 0b0000, 0b10, 0b00011) => stwo("usqadd", "s", "s"),
        (true, 0b0000, 0b10, 0b00111) => stwo("sqneg", "s", "s"),
        (true, 0b0000, 0b10, 0b01100) => szero("fcmge", "s", "#0.0"),
        (true, 0b0000, 0b10, 0b01101) => szero("fcmle", "s", "#0.0"),
        (true, 0b0000, 0b10, 0b10010) => stwo("sqxtun", "s", "d"),
        (true, 0b0000, 0b10, 0b10100) => stwo("uqxtn", "s", "d"),
        (true, 0b0000, 0b10, 0b11010) => stwo("fcvtpu", "s", "s"),
        (true, 0b0000, 0b10, 0b11011) => stwo("fcvtzu", "s", "s"),
        (true, 0b0000, 0b10, 0b11101) => stwo("frsqrte", "s", "s"),
        (true, 0b0000, 0b11, 0b00011) => stwo("usqadd", "d", "d"),
        (true, 0b0000, 0b11, 0b00111) => stwo("sqneg", "d", "d"),
        (true, 0b0000, 0b11, 0b01000) => szero("cmge", "d", "#0"),
        (true, 0b0000, 0b11, 0b01001) => szero("cmle", "d", "#0"),
        (true, 0b0000, 0b11, 0b01011) => stwo("neg", "d", "d"),
        (true, 0b0000, 0b11, 0b01100) => szero("fcmge", "d", "#0.0"),
        (true, 0b0000, 0b11, 0b01101) => szero("fcmle", "d", "#0.0"),
        (true, 0b0000, 0b11, 0b11010) => stwo("fcvtpu", "d", "d"),
        (true, 0b0000, 0b11, 0b11011) => stwo("fcvtzu", "d", "d"),
        (true, 0b0000, 0b11, 0b11101) => stwo("frsqrte", "d", "d"),
        (true, 0b1000, 0b00, 0b01100) => spair("fmaxnmp", "s"),
        (true, 0b1000, 0b00, 0b01101) => spair("faddp", "s"),
        (true, 0b1000, 0b00, 0b01111) => spair("fmaxp", "s"),
        (true, 0b1000, 0b01, 0b01100) => spair("fmaxnmp", "d"),
        (true, 0b1000, 0b01, 0b01101) => spair("faddp", "d"),
        (true, 0b1000, 0b01, 0b01111) => spair("fmaxp", "d"),
        (true, 0b1000, 0b10, 0b01100) => spair("fminnmp", "s"),
        (true, 0b1000, 0b10, 0b01111) => spair("fminp", "s"),
        (true, 0b1000, 0b11, 0b01100) => spair("fminnmp", "d"),
        (true, 0b1000, 0b11, 0b01111) => spair("fminp", "d"),
        (true, 0b1100, 0b01, 0b11010) => stwo("fcvtnu", "h", "h"),
        (true, 0b1100, 0b01, 0b11011) => stwo("fcvtmu", "h", "h"),
        (true, 0b1100, 0b01, 0b11100) => stwo("fcvtau", "h", "h"),
        (true, 0b1100, 0b01, 0b11101) => stwo("ucvtf", "h", "h"),
        (true, 0b1100, 0b11, 0b01100) => szero("fcmge", "h", "#0.0"),
        (true, 0b1100, 0b11, 0b01101) => szero("fcmle", "h", "#0.0"),
        (true, 0b1100, 0b11, 0b11010) => stwo("fcvtpu", "h", "h"),
        (true, 0b1100, 0b11, 0b11011) => stwo("fcvtzu", "h", "h"),
        (true, 0b1100, 0b11, 0b11101) => stwo("frsqrte", "h", "h"),
        _ => return None,
    })
}

/// Scalar three-same element letter, keyed on (U, size, opcode = bits 15:11).
fn scalar_three_entry(u: bool, size: u32, opcode: u32) -> Option<(&'static str, &'static str)> {
    Some(match (u, size, opcode) {
        (false, 0b00, 0b00001) => ("sqadd", "b"),
        (false, 0b00, 0b00101) => ("sqsub", "b"),
        (false, 0b00, 0b01001) => ("sqshl", "b"),
        (false, 0b00, 0b01011) => ("sqrshl", "b"),
        (false, 0b00, 0b11011) => ("fmulx", "s"),
        (false, 0b00, 0b11100) => ("fcmeq", "s"),
        (false, 0b00, 0b11111) => ("frecps", "s"),
        (false, 0b01, 0b00001) => ("sqadd", "h"),
        (false, 0b01, 0b00101) => ("sqsub", "h"),
        (false, 0b01, 0b01001) => ("sqshl", "h"),
        (false, 0b01, 0b01011) => ("sqrshl", "h"),
        (false, 0b01, 0b10110) => ("sqdmulh", "h"),
        (false, 0b01, 0b11011) => ("fmulx", "d"),
        (false, 0b01, 0b11100) => ("fcmeq", "d"),
        (false, 0b01, 0b11111) => ("frecps", "d"),
        (false, 0b10, 0b00001) => ("sqadd", "s"),
        (false, 0b10, 0b00101) => ("sqsub", "s"),
        (false, 0b10, 0b01001) => ("sqshl", "s"),
        (false, 0b10, 0b01011) => ("sqrshl", "s"),
        (false, 0b10, 0b10110) => ("sqdmulh", "s"),
        (false, 0b10, 0b11111) => ("frsqrts", "s"),
        (false, 0b11, 0b00001) => ("sqadd", "d"),
        (false, 0b11, 0b00101) => ("sqsub", "d"),
        (false, 0b11, 0b00110) => ("cmgt", "d"),
        (false, 0b11, 0b00111) => ("cmge", "d"),
        (false, 0b11, 0b01000) => ("sshl", "d"),
        (false, 0b11, 0b01001) => ("sqshl", "d"),
        (false, 0b11, 0b01010) => ("srshl", "d"),
        (false, 0b11, 0b01011) => ("sqrshl", "d"),
        (false, 0b11, 0b10000) => ("add", "d"),
        (false, 0b11, 0b10001) => ("cmtst", "d"),
        (false, 0b11, 0b11111) => ("frsqrts", "d"),
        (true, 0b00, 0b00001) => ("uqadd", "b"),
        (true, 0b00, 0b00101) => ("uqsub", "b"),
        (true, 0b00, 0b01001) => ("uqshl", "b"),
        (true, 0b00, 0b01011) => ("uqrshl", "b"),
        (true, 0b00, 0b11100) => ("fcmge", "s"),
        (true, 0b00, 0b11101) => ("facge", "s"),
        (true, 0b01, 0b00001) => ("uqadd", "h"),
        (true, 0b01, 0b00101) => ("uqsub", "h"),
        (true, 0b01, 0b01001) => ("uqshl", "h"),
        (true, 0b01, 0b01011) => ("uqrshl", "h"),
        (true, 0b01, 0b10110) => ("sqrdmulh", "h"),
        (true, 0b01, 0b11100) => ("fcmge", "d"),
        (true, 0b01, 0b11101) => ("facge", "d"),
        (true, 0b10, 0b00001) => ("uqadd", "s"),
        (true, 0b10, 0b00101) => ("uqsub", "s"),
        (true, 0b10, 0b01001) => ("uqshl", "s"),
        (true, 0b10, 0b01011) => ("uqrshl", "s"),
        (true, 0b10, 0b10110) => ("sqrdmulh", "s"),
        (true, 0b10, 0b11010) => ("fabd", "s"),
        (true, 0b10, 0b11100) => ("fcmgt", "s"),
        (true, 0b10, 0b11101) => ("facgt", "s"),
        (true, 0b11, 0b00001) => ("uqadd", "d"),
        (true, 0b11, 0b00101) => ("uqsub", "d"),
        (true, 0b11, 0b00110) => ("cmhi", "d"),
        (true, 0b11, 0b00111) => ("cmhs", "d"),
        (true, 0b11, 0b01000) => ("ushl", "d"),
        (true, 0b11, 0b01001) => ("uqshl", "d"),
        (true, 0b11, 0b01010) => ("urshl", "d"),
        (true, 0b11, 0b01011) => ("uqrshl", "d"),
        (true, 0b11, 0b10000) => ("sub", "d"),
        (true, 0b11, 0b10001) => ("cmeq", "d"),
        (true, 0b11, 0b11010) => ("fabd", "d"),
        (true, 0b11, 0b11100) => ("fcmgt", "d"),
        (true, 0b11, 0b11101) => ("facgt", "d"),
        _ => return None,
    })
}

/// Half-precision scalar three-same, the same (U, size, opcode) key on the
/// `0 1 U 11110 0 1 ...` arrangement.
fn scalar_three_fp16_entry(u: bool, size: u32, opcode: u32) -> Option<(&'static str, &'static str)> {
    Some(match (u, size, opcode) {
        (false, 0b01, 0b00011) => ("fmulx", "h"),
        (false, 0b01, 0b00100) => ("fcmeq", "h"),
        (false, 0b01, 0b00111) => ("frecps", "h"),
        (false, 0b11, 0b00111) => ("frsqrts", "h"),
        (true, 0b01, 0b00100) => ("fcmge", "h"),
        (true, 0b01, 0b00101) => ("facge", "h"),
        (true, 0b01, 0b10000) => ("sqrdmlah", "h"),
        (true, 0b01, 0b10001) => ("sqrdmlsh", "h"),
        (true, 0b10, 0b10000) => ("sqrdmlah", "s"),
        (true, 0b10, 0b10001) => ("sqrdmlsh", "s"),
        (true, 0b11, 0b00010) => ("fabd", "h"),
        (true, 0b11, 0b00100) => ("fcmgt", "h"),
        (true, 0b11, 0b00101) => ("facgt", "h"),
        _ => return None,
    })
}

fn scalar_same_insn(word: u32, mnem: &'static str, elem: &'static str) -> Insn {
    let rm = bits(word, 20, 16);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    let width = element_bits(elem);
    insn(
        mnem,
        vec![vreg(rd, elem, width), vreg(rn, elem, width), vreg(rm, elem, width)],
        fall(),
        Class::FpSimd,
    )
}

/// `0 1 U 11110 size 1 Rm opcode 1 Rn Rd` with bit 10 set: the scalar
/// three-same group, plus its half-precision arrangement for bit 21 clear.
fn decode_simd_scalar_three(word: u32) -> Option<Insn> {
    if (word & 0xDF20_0400) == 0x5E20_0400 {
        let opcode = bits(word, 15, 11);
        let (mnem, elem) = scalar_three_entry(bit(word, 29), bits(word, 23, 22), opcode)?;
        return Some(scalar_same_insn(word, mnem, elem));
    }
    if (word & 0xDF20_0400) == 0x5E00_0400 {
        let opcode = bits(word, 15, 11);
        if opcode == 0 {
            // Opcode 0 in this arrangement is the scalar copy group.
            return None;
        }
        let (mnem, elem) = scalar_three_fp16_entry(bit(word, 29), bits(word, 23, 22), opcode)?;
        return Some(scalar_same_insn(word, mnem, elem));
    }
    None
}

/// `0 1 U 11110 size 1 0 0000 opcode 10 Rn Rd`: scalar two-register
/// miscellaneous, including the pairwise reductions (destination element,
/// source the two-lane vector) and the compare-with-zero forms.
fn decode_simd_scalar_two(word: u32) -> Option<Insn> {
    if (word & 0xDF20_0C00) != 0x5E20_0800 {
        return None;
    }
    let e = scalar_two_entry(
        bit(word, 29),
        bits(word, 20, 17),
        bits(word, 23, 22),
        bits(word, 16, 12),
    )?;
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    let dst = vreg(rd, e.d, element_bits(e.d));
    let src = if e.pair {
        simd_arranged(rn, &format!("2{}", e.s))
    } else {
        vreg(rn, e.s, element_bits(e.s))
    };
    let mut ops = vec![dst, src];
    if !e.imm.is_empty() {
        ops.push(simd_imm(e.imm));
    }
    Some(insn(e.mnem, ops, fall(), Class::FpSimd))
}

/// `0 1 U 11110 size 1 Rm opcode 00 Rn Rd`: scalar three-different, the
/// widening multiply-accumulate forms.  The destination element is one size
/// wider than both sources, so only the h/s and s/d pairs exist.
fn decode_simd_scalar_diff(word: u32) -> Option<Insn> {
    if (word & 0xDF20_0C00) != 0x5E20_0000 {
        return None;
    }
    let mnem = match (bit(word, 29), bits(word, 15, 12)) {
        (false, 0b1001) => "sqdmlal",
        (false, 0b1011) => "sqdmlsl",
        (false, 0b1101) => "sqdmull",
        _ => return None,
    };
    let narrow = match bits(word, 23, 22) {
        0b01 => 1u32,
        0b10 => 2u32,
        _ => return None,
    };
    let (src, _) = scalar_elem(narrow);
    let (dst, _) = scalar_elem(narrow + 1);
    let rm = bits(word, 20, 16);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    Some(insn(
        mnem,
        vec![
            vreg(rd, dst, element_bits(dst)),
            vreg(rn, src, element_bits(src)),
            vreg(rm, src, element_bits(src)),
        ],
        fall(),
        Class::FpSimd,
    ))
}


/// How a scalar shift-by-immediate counts its immediate field.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ScalarShift {
    /// Right shift: counts down from twice the element width.  The scalar
    /// right shifts exist for the doubleword element only.
    Right,
    /// Left shift: counts up from the element width, doubleword only.
    Left,
    /// Saturating left shift: counts up from the element width and exists
    /// for every width the field can name.
    LeftSat,
    /// Narrowing right shift: the source is twice the destination width.
    Narrow,
    /// Fixed-point conversion: the fraction bits of the same field, for the
    /// halfword and wider elements.
    Convert,
}

/// The element letter for one of the four element widths.
fn shift_elem(esize: u32) -> Option<&'static str> {
    match esize {
        8 => Some("b"),
        16 => Some("h"),
        32 => Some("s"),
        64 => Some("d"),
        _ => None,
    }
}

/// `0 1 U 11111 immh immb opcode 1 Rn Rd`: the scalar shift-by-immediate
/// group.  The highest set bit of immh names the element width; the left
/// shifts count up from that width, the right shifts down from twice it, the
/// narrowing forms read a source twice the destination width, and the
/// fixed-point conversions carry the fraction bits in the same field.
fn decode_simd_scalar_shift(word: u32) -> Option<Insn> {
    if (word & 0xDF80_0400) != 0x5F00_0400 {
        return None;
    }
    let immh = bits(word, 22, 19);
    if immh == 0 {
        return None;
    }
    let immb = bits(word, 18, 16);
    let f = (immh << 3) | immb;
    let esize = 8u32 << (31 - immh.leading_zeros());
    let (mnem, kind) = match (bit(word, 29), bits(word, 15, 11)) {
        (false, 0b00000) => ("sshr", ScalarShift::Right),
        (false, 0b00010) => ("ssra", ScalarShift::Right),
        (false, 0b00100) => ("srshr", ScalarShift::Right),
        (false, 0b00110) => ("srsra", ScalarShift::Right),
        (false, 0b01010) => ("shl", ScalarShift::Left),
        (false, 0b01110) => ("sqshl", ScalarShift::LeftSat),
        (false, 0b10010) => ("sqshrn", ScalarShift::Narrow),
        (false, 0b10011) => ("sqrshrn", ScalarShift::Narrow),
        (false, 0b11100) => ("scvtf", ScalarShift::Convert),
        (false, 0b11111) => ("fcvtzs", ScalarShift::Convert),
        (true, 0b00000) => ("ushr", ScalarShift::Right),
        (true, 0b00010) => ("usra", ScalarShift::Right),
        (true, 0b00100) => ("urshr", ScalarShift::Right),
        (true, 0b00110) => ("ursra", ScalarShift::Right),
        (true, 0b01000) => ("sri", ScalarShift::Right),
        (true, 0b01010) => ("sli", ScalarShift::Left),
        (true, 0b01100) => ("sqshlu", ScalarShift::LeftSat),
        (true, 0b01110) => ("uqshl", ScalarShift::LeftSat),
        (true, 0b10000) => ("sqshrun", ScalarShift::Narrow),
        (true, 0b10001) => ("sqrshrun", ScalarShift::Narrow),
        (true, 0b10010) => ("uqshrn", ScalarShift::Narrow),
        (true, 0b10011) => ("uqrshrn", ScalarShift::Narrow),
        (true, 0b11100) => ("ucvtf", ScalarShift::Convert),
        (true, 0b11111) => ("fcvtzu", ScalarShift::Convert),
        _ => return None,
    };
    // The scalar shift group does not carry every element width: the plain
    // left and right shifts exist for the doubleword element only, a
    // narrowing shift reads a source one width up so its destination stops
    // at the word, and a fixed-point conversion needs at least a halfword to
    // carry a fraction.  A wider field names no instruction at all.
    let width_ok = match kind {
        ScalarShift::Right | ScalarShift::Left => esize == 64,
        ScalarShift::Narrow => esize <= 32,
        ScalarShift::LeftSat => true,
        ScalarShift::Convert => esize >= 16,
    };
    if !width_ok {
        return None;
    }
    let elem = shift_elem(esize)?;
    let (src_elem, imm) = match kind {
        ScalarShift::Left | ScalarShift::LeftSat => (elem, f.checked_sub(esize)?),
        ScalarShift::Right => (elem, esize.checked_mul(2)?.checked_sub(f)?),
        ScalarShift::Narrow => {
            let wide = shift_elem(esize.checked_mul(2)?)?;
            (wide, esize.checked_mul(2)?.checked_sub(f)?)
        }
        ScalarShift::Convert => (elem, esize.checked_mul(2)?.checked_sub(f)?),
    };
    // A zero shift is only written for the left shifts; every other form
    // counts at least one and at most one element.
    let ok = match kind {
        ScalarShift::Left | ScalarShift::LeftSat => imm < esize,
        _ => imm >= 1 && imm <= esize,
    };
    if !ok {
        return None;
    }
    let rd = bits(word, 4, 0);
    let rn = bits(word, 9, 5);
    Some(insn(
        mnem,
        vec![
            vreg(rd, elem, esize),
            vreg(rn, src_elem, element_bits(src_elem)),
            op_dec(imm, 8),
        ],
        fall(),
        Class::FpSimd,
    ))
}

/// A scalar by-element entry, keyed on (U, size, opcode): the mnemonic and
/// whether the destination is one element wider than the source.
fn scalar_indexed_entry(u: bool, size: u32, opcode: u32) -> Option<(&'static str, bool)> {
    Some(match (u, size, opcode) {
        (false, 0b00, 0b0001) | (false, 0b10, 0b0001) | (false, 0b11, 0b0001) => ("fmla", false),
        (false, 0b00, 0b0101) | (false, 0b10, 0b0101) | (false, 0b11, 0b0101) => ("fmls", false),
        (false, 0b00, 0b1001) | (false, 0b10, 0b1001) | (false, 0b11, 0b1001) => ("fmul", false),
        (false, 0b01, 0b0011) | (false, 0b10, 0b0011) => ("sqdmlal", true),
        (false, 0b01, 0b0111) | (false, 0b10, 0b0111) => ("sqdmlsl", true),
        (false, 0b01, 0b1011) | (false, 0b10, 0b1011) => ("sqdmull", true),
        (false, 0b01, 0b1100) | (false, 0b10, 0b1100) => ("sqdmulh", false),
        (false, 0b01, 0b1101) | (false, 0b10, 0b1101) => ("sqrdmulh", false),
        (true, 0b00, 0b1001) | (true, 0b10, 0b1001) | (true, 0b11, 0b1001) => ("fmulx", false),
        (true, 0b01, 0b1101) | (true, 0b10, 0b1101) => ("sqrdmlah", false),
        (true, 0b01, 0b1111) | (true, 0b10, 0b1111) => ("sqrdmlsh", false),
        _ => return None,
    })
}

/// `0 1 U 11111 size L M Rm opcode H 0 Rn Rd`: the scalar by-element group.
/// The element is read out of a full vector register, so the index and the
/// register number share the M bit: the halfword elements spend M on a third
/// index bit and keep a four-bit Rm, while the word and doubleword elements
/// widen Rm to five bits and drop M from the index.
fn decode_simd_scalar_indexed(word: u32) -> Option<Insn> {
    if (word & 0xDF00_0400) != 0x5F00_0000 {
        return None;
    }
    let size = bits(word, 23, 22);
    let (mnem, widening) = scalar_indexed_entry(bit(word, 29), size, bits(word, 15, 12))?;
    let elem = match size {
        0b00 => "h",
        0b01 => "h",
        0b10 => "s",
        _ => "d",
    };
    let dst = if widening {
        match size {
            0b01 => "s",
            0b10 => "d",
            _ => return None,
        }
    } else {
        elem
    };
    let l = bits(word, 21, 21);
    let m = bits(word, 20, 20);
    let h = bits(word, 11, 11);
    let (rm, lane) = match size {
        0b00 | 0b01 => (bits(word, 19, 16), idx_plane(IdxPlane::Hlm, l, m, h)),
        0b10 => (bits(word, 20, 16), idx_plane(IdxPlane::Hl, l, m, h)),
        // The doubleword element names its lane in H alone.  The L bit has
        // no second lane left to name and belongs to no register number, so
        // a set L spells no instruction.
        _ => {
            if l == 1 {
                return None;
            }
            (bits(word, 20, 16), h)
        }
    };
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    let element = format!("v{rm}.{elem}[{lane}]");
    Some(insn(
        mnem,
        vec![
            vreg(rd, dst, element_bits(dst)),
            vreg(rn, elem, element_bits(elem)),
            op_raw(element.clone(), 1, vec![reg_comp(&element, rm, 128)]),
        ],
        fall(),
        Class::FpSimd,
    ))
}


fn simd_three_entry(u: bool, size: u32, opcode: u32) -> Option<SimdThree> {
    Some(match (u, size, opcode) {
        (false, 0b00, 0b00000) => three("shadd", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b00001) => three("sqadd", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b00010) => three("srhadd", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b00011) => three("and", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b00100) => three("shsub", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b00101) => three("sqsub", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b00110) => three("cmgt", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b00111) => three("cmge", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b01000) => three("sshl", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b01001) => three("sqshl", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b01010) => three("srshl", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b01011) => three("sqrshl", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b01100) => three("smax", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b01101) => three("smin", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b01110) => three("sabd", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b01111) => three("saba", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b10000) => three("add", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b10001) => three("cmtst", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b10010) => three("mla", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b10011) => three("mul", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b10100) => three("smaxp", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b10101) => three("sminp", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b10111) => three("addp", ArrClass::B, ArrClass::B),
        (false, 0b00, 0b11000) => three("fmaxnm", ArrClass::S, ArrClass::S),
        (false, 0b00, 0b11001) => three("fmla", ArrClass::S, ArrClass::S),
        (false, 0b00, 0b11010) => three("fadd", ArrClass::S, ArrClass::S),
        (false, 0b00, 0b11011) => three("fmulx", ArrClass::S, ArrClass::S),
        (false, 0b00, 0b11100) => three("fcmeq", ArrClass::S, ArrClass::S),
        (false, 0b00, 0b11101) => three("fmlal", ArrClass::S, ArrClass::N),
        (false, 0b00, 0b11110) => three("fmax", ArrClass::S, ArrClass::S),
        (false, 0b00, 0b11111) => three("frecps", ArrClass::S, ArrClass::S),
        (false, 0b01, 0b00000) => three("shadd", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b00001) => three("sqadd", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b00010) => three("srhadd", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b00011) => three("bic", ArrClass::B, ArrClass::B),
        (false, 0b01, 0b00100) => three("shsub", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b00101) => three("sqsub", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b00110) => three("cmgt", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b00111) => three("cmge", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b01000) => three("sshl", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b01001) => three("sqshl", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b01010) => three("srshl", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b01011) => three("sqrshl", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b01100) => three("smax", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b01101) => three("smin", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b01110) => three("sabd", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b01111) => three("saba", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b10000) => three("add", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b10001) => three("cmtst", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b10010) => three("mla", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b10011) => three("mul", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b10100) => three("smaxp", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b10101) => three("sminp", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b10110) => three("sqdmulh", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b10111) => three("addp", ArrClass::H, ArrClass::H),
        (false, 0b01, 0b11000) => three("fmaxnm", ArrClass::D, ArrClass::D),
        (false, 0b01, 0b11001) => three("fmla", ArrClass::D, ArrClass::D),
        (false, 0b01, 0b11010) => three("fadd", ArrClass::D, ArrClass::D),
        (false, 0b01, 0b11011) => three("fmulx", ArrClass::D, ArrClass::D),
        (false, 0b01, 0b11100) => three("fcmeq", ArrClass::D, ArrClass::D),
        (false, 0b01, 0b11101) => three("fmlal", ArrClass::S, ArrClass::N),
        (false, 0b01, 0b11110) => three("fmax", ArrClass::D, ArrClass::D),
        (false, 0b01, 0b11111) => three("frecps", ArrClass::D, ArrClass::D),
        (false, 0b10, 0b00000) => three("shadd", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b00001) => three("sqadd", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b00010) => three("srhadd", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b00011) => three("orr", ArrClass::B, ArrClass::B),
        (false, 0b10, 0b00100) => three("shsub", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b00101) => three("sqsub", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b00110) => three("cmgt", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b00111) => three("cmge", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b01000) => three("sshl", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b01001) => three("sqshl", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b01010) => three("srshl", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b01011) => three("sqrshl", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b01100) => three("smax", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b01101) => three("smin", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b01110) => three("sabd", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b01111) => three("saba", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b10000) => three("add", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b10001) => three("cmtst", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b10010) => three("mla", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b10011) => three("mul", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b10100) => three("smaxp", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b10101) => three("sminp", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b10110) => three("sqdmulh", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b10111) => three("addp", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b11000) => three("fminnm", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b11001) => three("fmls", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b11010) => three("fsub", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b11101) => three("fmlsl", ArrClass::S, ArrClass::N),
        (false, 0b10, 0b11110) => three("fmin", ArrClass::S, ArrClass::S),
        (false, 0b10, 0b11111) => three("frsqrts", ArrClass::S, ArrClass::S),
        (false, 0b11, 0b00001) => three("sqadd", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b00011) => three("orn", ArrClass::B, ArrClass::B),
        (false, 0b11, 0b00101) => three("sqsub", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b00110) => three("cmgt", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b00111) => three("cmge", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b01000) => three("sshl", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b01001) => three("sqshl", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b01010) => three("srshl", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b01011) => three("sqrshl", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b10000) => three("add", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b10001) => three("cmtst", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b10111) => three("addp", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b11000) => three("fminnm", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b11001) => three("fmls", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b11010) => three("fsub", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b11101) => three("fmlsl", ArrClass::S, ArrClass::N),
        (false, 0b11, 0b11110) => three("fmin", ArrClass::D, ArrClass::D),
        (false, 0b11, 0b11111) => three("frsqrts", ArrClass::D, ArrClass::D),
        (true, 0b00, 0b00000) => three("uhadd", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b00001) => three("uqadd", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b00010) => three("urhadd", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b00011) => three("eor", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b00100) => three("uhsub", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b00101) => three("uqsub", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b00110) => three("cmhi", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b00111) => three("cmhs", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b01000) => three("ushl", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b01001) => three("uqshl", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b01010) => three("urshl", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b01011) => three("uqrshl", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b01100) => three("umax", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b01101) => three("umin", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b01110) => three("uabd", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b01111) => three("uaba", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b10000) => three("sub", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b10001) => three("cmeq", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b10010) => three("mls", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b10011) => three("pmul", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b10100) => three("umaxp", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b10101) => three("uminp", ArrClass::B, ArrClass::B),
        (true, 0b00, 0b11000) => three("fmaxnmp", ArrClass::S, ArrClass::S),
        (true, 0b00, 0b11001) => three("fmlal2", ArrClass::S, ArrClass::N),
        (true, 0b00, 0b11010) => three("faddp", ArrClass::S, ArrClass::S),
        (true, 0b00, 0b11011) => three("fmul", ArrClass::S, ArrClass::S),
        (true, 0b00, 0b11100) => three("fcmge", ArrClass::S, ArrClass::S),
        (true, 0b00, 0b11101) => three("facge", ArrClass::S, ArrClass::S),
        (true, 0b00, 0b11110) => three("fmaxp", ArrClass::S, ArrClass::S),
        (true, 0b00, 0b11111) => three("fdiv", ArrClass::S, ArrClass::S),
        (true, 0b01, 0b00000) => three("uhadd", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b00001) => three("uqadd", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b00010) => three("urhadd", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b00011) => three("bsl", ArrClass::B, ArrClass::B),
        (true, 0b01, 0b00100) => three("uhsub", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b00101) => three("uqsub", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b00110) => three("cmhi", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b00111) => three("cmhs", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b01000) => three("ushl", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b01001) => three("uqshl", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b01010) => three("urshl", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b01011) => three("uqrshl", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b01100) => three("umax", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b01101) => three("umin", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b01110) => three("uabd", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b01111) => three("uaba", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b10000) => three("sub", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b10001) => three("cmeq", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b10010) => three("mls", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b10100) => three("umaxp", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b10101) => three("uminp", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b10110) => three("sqrdmulh", ArrClass::H, ArrClass::H),
        (true, 0b01, 0b11000) => three("fmaxnmp", ArrClass::D, ArrClass::D),
        (true, 0b01, 0b11001) => three("fmlal2", ArrClass::S, ArrClass::N),
        (true, 0b01, 0b11010) => three("faddp", ArrClass::D, ArrClass::D),
        (true, 0b01, 0b11011) => three("fmul", ArrClass::D, ArrClass::D),
        (true, 0b01, 0b11100) => three("fcmge", ArrClass::D, ArrClass::D),
        (true, 0b01, 0b11101) => three("facge", ArrClass::D, ArrClass::D),
        (true, 0b01, 0b11110) => three("fmaxp", ArrClass::D, ArrClass::D),
        (true, 0b01, 0b11111) => three("fdiv", ArrClass::D, ArrClass::D),
        (true, 0b10, 0b00000) => three("uhadd", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b00001) => three("uqadd", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b00010) => three("urhadd", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b00011) => three("bit", ArrClass::B, ArrClass::B),
        (true, 0b10, 0b00100) => three("uhsub", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b00101) => three("uqsub", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b00110) => three("cmhi", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b00111) => three("cmhs", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b01000) => three("ushl", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b01001) => three("uqshl", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b01010) => three("urshl", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b01011) => three("uqrshl", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b01100) => three("umax", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b01101) => three("umin", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b01110) => three("uabd", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b01111) => three("uaba", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b10000) => three("sub", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b10001) => three("cmeq", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b10010) => three("mls", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b10100) => three("umaxp", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b10101) => three("uminp", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b10110) => three("sqrdmulh", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b11000) => three("fminnmp", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b11001) => three("fmlsl2", ArrClass::S, ArrClass::N),
        (true, 0b10, 0b11010) => three("fabd", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b11100) => three("fcmgt", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b11101) => three("facgt", ArrClass::S, ArrClass::S),
        (true, 0b10, 0b11110) => three("fminp", ArrClass::S, ArrClass::S),
        (true, 0b11, 0b00001) => three("uqadd", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b00011) => three("bif", ArrClass::B, ArrClass::B),
        (true, 0b11, 0b00101) => three("uqsub", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b00110) => three("cmhi", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b00111) => three("cmhs", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b01000) => three("ushl", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b01001) => three("uqshl", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b01010) => three("urshl", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b01011) => three("uqrshl", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b10000) => three("sub", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b10001) => three("cmeq", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b11000) => three("fminnmp", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b11001) => three("fmlsl2", ArrClass::S, ArrClass::N),
        (true, 0b11, 0b11010) => three("fabd", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b11100) => three("fcmgt", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b11101) => three("facgt", ArrClass::D, ArrClass::D),
        (true, 0b11, 0b11110) => three("fminp", ArrClass::D, ArrClass::D),
        _ => return None,
    })
}

fn simd_two_entry(u: bool, size: u32, opcode: u32) -> Option<SimdTwo> {
    Some(match (u, size, opcode) {
        (false, 0b00, 0b00000) => two("rev64", "16b", "16b", "rev64", "8b", "8b", ""),
        (false, 0b00, 0b00001) => two("rev16", "16b", "16b", "rev16", "8b", "8b", ""),
        (false, 0b00, 0b00010) => two("saddlp", "8h", "16b", "saddlp", "4h", "8b", ""),
        (false, 0b00, 0b00011) => two("suqadd", "16b", "16b", "suqadd", "8b", "8b", ""),
        (false, 0b00, 0b00100) => two("cls", "16b", "16b", "cls", "8b", "8b", ""),
        (false, 0b00, 0b00101) => two("cnt", "16b", "16b", "cnt", "8b", "8b", ""),
        (false, 0b00, 0b00110) => two("sadalp", "8h", "16b", "sadalp", "4h", "8b", ""),
        (false, 0b00, 0b00111) => two("sqabs", "16b", "16b", "sqabs", "8b", "8b", ""),
        (false, 0b00, 0b01000) => two("cmgt", "16b", "16b", "cmgt", "8b", "8b", "#0"),
        (false, 0b00, 0b01001) => two("cmeq", "16b", "16b", "cmeq", "8b", "8b", "#0"),
        (false, 0b00, 0b01010) => two("cmlt", "16b", "16b", "cmlt", "8b", "8b", "#0"),
        (false, 0b00, 0b01011) => two("abs", "16b", "16b", "abs", "8b", "8b", ""),
        (false, 0b00, 0b10010) => two("xtn2", "16b", "8h", "xtn", "8b", "8h", ""),
        (false, 0b00, 0b10100) => two("sqxtn2", "16b", "8h", "sqxtn", "8b", "8h", ""),
        (false, 0b00, 0b10110) => two("fcvtn2", "8h", "4s", "fcvtn", "4h", "4s", ""),
        (false, 0b00, 0b10111) => two("fcvtl2", "4s", "8h", "fcvtl", "4s", "4h", ""),
        (false, 0b00, 0b11000) => two("frintn", "4s", "4s", "frintn", "2s", "2s", ""),
        (false, 0b00, 0b11001) => two("frintm", "4s", "4s", "frintm", "2s", "2s", ""),
        (false, 0b00, 0b11010) => two("fcvtns", "4s", "4s", "fcvtns", "2s", "2s", ""),
        (false, 0b00, 0b11011) => two("fcvtms", "4s", "4s", "fcvtms", "2s", "2s", ""),
        (false, 0b00, 0b11100) => two("fcvtas", "4s", "4s", "fcvtas", "2s", "2s", ""),
        (false, 0b00, 0b11101) => two("scvtf", "4s", "4s", "scvtf", "2s", "2s", ""),
        (false, 0b00, 0b11110) => two("frint32z", "4s", "4s", "frint32z", "2s", "2s", ""),
        (false, 0b00, 0b11111) => two("frint64z", "4s", "4s", "frint64z", "2s", "2s", ""),
        (false, 0b01, 0b00000) => two("rev64", "8h", "8h", "rev64", "4h", "4h", ""),
        (false, 0b01, 0b00010) => two("saddlp", "4s", "8h", "saddlp", "2s", "4h", ""),
        (false, 0b01, 0b00011) => two("suqadd", "8h", "8h", "suqadd", "4h", "4h", ""),
        (false, 0b01, 0b00100) => two("cls", "8h", "8h", "cls", "4h", "4h", ""),
        (false, 0b01, 0b00110) => two("sadalp", "4s", "8h", "sadalp", "2s", "4h", ""),
        (false, 0b01, 0b00111) => two("sqabs", "8h", "8h", "sqabs", "4h", "4h", ""),
        (false, 0b01, 0b01000) => two("cmgt", "8h", "8h", "cmgt", "4h", "4h", "#0"),
        (false, 0b01, 0b01001) => two("cmeq", "8h", "8h", "cmeq", "4h", "4h", "#0"),
        (false, 0b01, 0b01010) => two("cmlt", "8h", "8h", "cmlt", "4h", "4h", "#0"),
        (false, 0b01, 0b01011) => two("abs", "8h", "8h", "abs", "4h", "4h", ""),
        (false, 0b01, 0b10010) => two("xtn2", "8h", "4s", "xtn", "4h", "4s", ""),
        (false, 0b01, 0b10100) => two("sqxtn2", "8h", "4s", "sqxtn", "4h", "4s", ""),
        (false, 0b01, 0b10110) => two("fcvtn2", "4s", "2d", "fcvtn", "2s", "2d", ""),
        (false, 0b01, 0b10111) => two("fcvtl2", "2d", "4s", "fcvtl", "2d", "2s", ""),
        (false, 0b01, 0b11000) => two("frintn", "2d", "2d", "", "", "", ""),
        (false, 0b01, 0b11001) => two("frintm", "2d", "2d", "", "", "", ""),
        (false, 0b01, 0b11010) => two("fcvtns", "2d", "2d", "", "", "", ""),
        (false, 0b01, 0b11011) => two("fcvtms", "2d", "2d", "", "", "", ""),
        (false, 0b01, 0b11100) => two("fcvtas", "2d", "2d", "", "", "", ""),
        (false, 0b01, 0b11101) => two("scvtf", "2d", "2d", "", "", "", ""),
        (false, 0b01, 0b11110) => two("frint32z", "2d", "2d", "", "", "", ""),
        (false, 0b01, 0b11111) => two("frint64z", "2d", "2d", "", "", "", ""),
        (false, 0b10, 0b00000) => two("rev64", "4s", "4s", "rev64", "2s", "2s", ""),
        (false, 0b10, 0b00010) => two("saddlp", "2d", "4s", "saddlp", "1d", "2s", ""),
        (false, 0b10, 0b00011) => two("suqadd", "4s", "4s", "suqadd", "2s", "2s", ""),
        (false, 0b10, 0b00100) => two("cls", "4s", "4s", "cls", "2s", "2s", ""),
        (false, 0b10, 0b00110) => two("sadalp", "2d", "4s", "sadalp", "1d", "2s", ""),
        (false, 0b10, 0b00111) => two("sqabs", "4s", "4s", "sqabs", "2s", "2s", ""),
        (false, 0b10, 0b01000) => two("cmgt", "4s", "4s", "cmgt", "2s", "2s", "#0"),
        (false, 0b10, 0b01001) => two("cmeq", "4s", "4s", "cmeq", "2s", "2s", "#0"),
        (false, 0b10, 0b01010) => two("cmlt", "4s", "4s", "cmlt", "2s", "2s", "#0"),
        (false, 0b10, 0b01011) => two("abs", "4s", "4s", "abs", "2s", "2s", ""),
        (false, 0b10, 0b01100) => two("fcmgt", "4s", "4s", "fcmgt", "2s", "2s", "#0.0"),
        (false, 0b10, 0b01101) => two("fcmeq", "4s", "4s", "fcmeq", "2s", "2s", "#0.0"),
        (false, 0b10, 0b01110) => two("fcmlt", "4s", "4s", "fcmlt", "2s", "2s", "#0.0"),
        (false, 0b10, 0b01111) => two("fabs", "4s", "4s", "fabs", "2s", "2s", ""),
        (false, 0b10, 0b10010) => two("xtn2", "4s", "2d", "xtn", "2s", "2d", ""),
        (false, 0b10, 0b10100) => two("sqxtn2", "4s", "2d", "sqxtn", "2s", "2d", ""),
        (false, 0b10, 0b10110) => two("bfcvtn2", "8h", "4s", "bfcvtn", "4h", "4s", ""),
        (false, 0b10, 0b11000) => two("frintp", "4s", "4s", "frintp", "2s", "2s", ""),
        (false, 0b10, 0b11001) => two("frintz", "4s", "4s", "frintz", "2s", "2s", ""),
        (false, 0b10, 0b11010) => two("fcvtps", "4s", "4s", "fcvtps", "2s", "2s", ""),
        (false, 0b10, 0b11011) => two("fcvtzs", "4s", "4s", "fcvtzs", "2s", "2s", ""),
        (false, 0b10, 0b11100) => two("urecpe", "4s", "4s", "urecpe", "2s", "2s", ""),
        (false, 0b10, 0b11101) => two("frecpe", "4s", "4s", "frecpe", "2s", "2s", ""),
        (false, 0b11, 0b00011) => two("suqadd", "2d", "2d", "", "", "", ""),
        (false, 0b11, 0b00111) => two("sqabs", "2d", "2d", "", "", "", ""),
        (false, 0b11, 0b01000) => two("cmgt", "2d", "2d", "", "", "", "#0"),
        (false, 0b11, 0b01001) => two("cmeq", "2d", "2d", "", "", "", "#0"),
        (false, 0b11, 0b01010) => two("cmlt", "2d", "2d", "", "", "", "#0"),
        (false, 0b11, 0b01011) => two("abs", "2d", "2d", "", "", "", ""),
        (false, 0b11, 0b01100) => two("fcmgt", "2d", "2d", "", "", "", "#0.0"),
        (false, 0b11, 0b01101) => two("fcmeq", "2d", "2d", "", "", "", "#0.0"),
        (false, 0b11, 0b01110) => two("fcmlt", "2d", "2d", "", "", "", "#0.0"),
        (false, 0b11, 0b01111) => two("fabs", "2d", "2d", "", "", "", ""),
        (false, 0b11, 0b11000) => two("frintp", "2d", "2d", "", "", "", ""),
        (false, 0b11, 0b11001) => two("frintz", "2d", "2d", "", "", "", ""),
        (false, 0b11, 0b11010) => two("fcvtps", "2d", "2d", "", "", "", ""),
        (false, 0b11, 0b11011) => two("fcvtzs", "2d", "2d", "", "", "", ""),
        (false, 0b11, 0b11101) => two("frecpe", "2d", "2d", "", "", "", ""),
        (true, 0b00, 0b00000) => two("rev32", "16b", "16b", "rev32", "8b", "8b", ""),
        (true, 0b00, 0b00010) => two("uaddlp", "8h", "16b", "uaddlp", "4h", "8b", ""),
        (true, 0b00, 0b00011) => two("usqadd", "16b", "16b", "usqadd", "8b", "8b", ""),
        (true, 0b00, 0b00100) => two("clz", "16b", "16b", "clz", "8b", "8b", ""),
        (true, 0b00, 0b00101) => two("mvn", "16b", "16b", "mvn", "8b", "8b", ""),
        (true, 0b00, 0b00110) => two("uadalp", "8h", "16b", "uadalp", "4h", "8b", ""),
        (true, 0b00, 0b00111) => two("sqneg", "16b", "16b", "sqneg", "8b", "8b", ""),
        (true, 0b00, 0b01000) => two("cmge", "16b", "16b", "cmge", "8b", "8b", "#0"),
        (true, 0b00, 0b01001) => two("cmle", "16b", "16b", "cmle", "8b", "8b", "#0"),
        (true, 0b00, 0b01011) => two("neg", "16b", "16b", "neg", "8b", "8b", ""),
        (true, 0b00, 0b10010) => two("sqxtun2", "16b", "8h", "sqxtun", "8b", "8h", ""),
        (true, 0b00, 0b10011) => two("shll2", "8h", "16b", "shll", "8h", "8b", "#8"),
        (true, 0b00, 0b10100) => two("uqxtn2", "16b", "8h", "uqxtn", "8b", "8h", ""),
        (true, 0b00, 0b11000) => two("frinta", "4s", "4s", "frinta", "2s", "2s", ""),
        (true, 0b00, 0b11001) => two("frintx", "4s", "4s", "frintx", "2s", "2s", ""),
        (true, 0b00, 0b11010) => two("fcvtnu", "4s", "4s", "fcvtnu", "2s", "2s", ""),
        (true, 0b00, 0b11011) => two("fcvtmu", "4s", "4s", "fcvtmu", "2s", "2s", ""),
        (true, 0b00, 0b11100) => two("fcvtau", "4s", "4s", "fcvtau", "2s", "2s", ""),
        (true, 0b00, 0b11101) => two("ucvtf", "4s", "4s", "ucvtf", "2s", "2s", ""),
        (true, 0b00, 0b11110) => two("frint32x", "4s", "4s", "frint32x", "2s", "2s", ""),
        (true, 0b00, 0b11111) => two("frint64x", "4s", "4s", "frint64x", "2s", "2s", ""),
        (true, 0b01, 0b00000) => two("rev32", "8h", "8h", "rev32", "4h", "4h", ""),
        (true, 0b01, 0b00010) => two("uaddlp", "4s", "8h", "uaddlp", "2s", "4h", ""),
        (true, 0b01, 0b00011) => two("usqadd", "8h", "8h", "usqadd", "4h", "4h", ""),
        (true, 0b01, 0b00100) => two("clz", "8h", "8h", "clz", "4h", "4h", ""),
        (true, 0b01, 0b00101) => two("rbit", "16b", "16b", "rbit", "8b", "8b", ""),
        (true, 0b01, 0b00110) => two("uadalp", "4s", "8h", "uadalp", "2s", "4h", ""),
        (true, 0b01, 0b00111) => two("sqneg", "8h", "8h", "sqneg", "4h", "4h", ""),
        (true, 0b01, 0b01000) => two("cmge", "8h", "8h", "cmge", "4h", "4h", "#0"),
        (true, 0b01, 0b01001) => two("cmle", "8h", "8h", "cmle", "4h", "4h", "#0"),
        (true, 0b01, 0b01011) => two("neg", "8h", "8h", "neg", "4h", "4h", ""),
        (true, 0b01, 0b10010) => two("sqxtun2", "8h", "4s", "sqxtun", "4h", "4s", ""),
        (true, 0b01, 0b10011) => two("shll2", "4s", "8h", "shll", "4s", "4h", "#16"),
        (true, 0b01, 0b10100) => two("uqxtn2", "8h", "4s", "uqxtn", "4h", "4s", ""),
        (true, 0b01, 0b10110) => two("fcvtxn2", "4s", "2d", "fcvtxn", "2s", "2d", ""),
        (true, 0b01, 0b11000) => two("frinta", "2d", "2d", "", "", "", ""),
        (true, 0b01, 0b11001) => two("frintx", "2d", "2d", "", "", "", ""),
        (true, 0b01, 0b11010) => two("fcvtnu", "2d", "2d", "", "", "", ""),
        (true, 0b01, 0b11011) => two("fcvtmu", "2d", "2d", "", "", "", ""),
        (true, 0b01, 0b11100) => two("fcvtau", "2d", "2d", "", "", "", ""),
        (true, 0b01, 0b11101) => two("ucvtf", "2d", "2d", "", "", "", ""),
        (true, 0b01, 0b11110) => two("frint32x", "2d", "2d", "", "", "", ""),
        (true, 0b01, 0b11111) => two("frint64x", "2d", "2d", "", "", "", ""),
        (true, 0b10, 0b00010) => two("uaddlp", "2d", "4s", "uaddlp", "1d", "2s", ""),
        (true, 0b10, 0b00011) => two("usqadd", "4s", "4s", "usqadd", "2s", "2s", ""),
        (true, 0b10, 0b00100) => two("clz", "4s", "4s", "clz", "2s", "2s", ""),
        (true, 0b10, 0b00110) => two("uadalp", "2d", "4s", "uadalp", "1d", "2s", ""),
        (true, 0b10, 0b00111) => two("sqneg", "4s", "4s", "sqneg", "2s", "2s", ""),
        (true, 0b10, 0b01000) => two("cmge", "4s", "4s", "cmge", "2s", "2s", "#0"),
        (true, 0b10, 0b01001) => two("cmle", "4s", "4s", "cmle", "2s", "2s", "#0"),
        (true, 0b10, 0b01011) => two("neg", "4s", "4s", "neg", "2s", "2s", ""),
        (true, 0b10, 0b01100) => two("fcmge", "4s", "4s", "fcmge", "2s", "2s", "#0.0"),
        (true, 0b10, 0b01101) => two("fcmle", "4s", "4s", "fcmle", "2s", "2s", "#0.0"),
        (true, 0b10, 0b01111) => two("fneg", "4s", "4s", "fneg", "2s", "2s", ""),
        (true, 0b10, 0b10010) => two("sqxtun2", "4s", "2d", "sqxtun", "2s", "2d", ""),
        (true, 0b10, 0b10011) => two("shll2", "2d", "4s", "shll", "2d", "2s", "#32"),
        (true, 0b10, 0b10100) => two("uqxtn2", "4s", "2d", "uqxtn", "2s", "2d", ""),
        (true, 0b10, 0b11001) => two("frinti", "4s", "4s", "frinti", "2s", "2s", ""),
        (true, 0b10, 0b11010) => two("fcvtpu", "4s", "4s", "fcvtpu", "2s", "2s", ""),
        (true, 0b10, 0b11011) => two("fcvtzu", "4s", "4s", "fcvtzu", "2s", "2s", ""),
        (true, 0b10, 0b11100) => two("ursqrte", "4s", "4s", "ursqrte", "2s", "2s", ""),
        (true, 0b10, 0b11101) => two("frsqrte", "4s", "4s", "frsqrte", "2s", "2s", ""),
        (true, 0b10, 0b11111) => two("fsqrt", "4s", "4s", "fsqrt", "2s", "2s", ""),
        (true, 0b11, 0b00011) => two("usqadd", "2d", "2d", "", "", "", ""),
        (true, 0b11, 0b00111) => two("sqneg", "2d", "2d", "", "", "", ""),
        (true, 0b11, 0b01000) => two("cmge", "2d", "2d", "", "", "", "#0"),
        (true, 0b11, 0b01001) => two("cmle", "2d", "2d", "", "", "", "#0"),
        (true, 0b11, 0b01011) => two("neg", "2d", "2d", "", "", "", ""),
        (true, 0b11, 0b01100) => two("fcmge", "2d", "2d", "", "", "", "#0.0"),
        (true, 0b11, 0b01101) => two("fcmle", "2d", "2d", "", "", "", "#0.0"),
        (true, 0b11, 0b01111) => two("fneg", "2d", "2d", "", "", "", ""),
        (true, 0b11, 0b11001) => two("frinti", "2d", "2d", "", "", "", ""),
        (true, 0b11, 0b11010) => two("fcvtpu", "2d", "2d", "", "", "", ""),
        (true, 0b11, 0b11011) => two("fcvtzu", "2d", "2d", "", "", "", ""),
        (true, 0b11, 0b11101) => two("frsqrte", "2d", "2d", "", "", "", ""),
        (true, 0b11, 0b11111) => two("fsqrt", "2d", "2d", "", "", "", ""),
        _ => return None,
    })
}

fn simd_across_entry(u: bool, size: u32, opcode: u32) -> Option<SimdAcross> {
    Some(match (u, size, opcode) {
        (false, 0b00, 0b00011) => acr("saddlv", "h", "16b", "h", "8b"),
        (false, 0b00, 0b01010) => acr("smaxv", "b", "16b", "b", "8b"),
        (false, 0b00, 0b01100) => acr("fmaxnmv", "h", "8h", "h", "4h"),
        (false, 0b00, 0b01111) => acr("fmaxv", "h", "8h", "h", "4h"),
        (false, 0b00, 0b11010) => acr("sminv", "b", "16b", "b", "8b"),
        (false, 0b00, 0b11011) => acr("addv", "b", "16b", "b", "8b"),
        (false, 0b01, 0b00011) => acr("saddlv", "s", "8h", "s", "4h"),
        (false, 0b01, 0b01010) => acr("smaxv", "h", "8h", "h", "4h"),
        (false, 0b01, 0b11010) => acr("sminv", "h", "8h", "h", "4h"),
        (false, 0b01, 0b11011) => acr("addv", "h", "8h", "h", "4h"),
        (false, 0b10, 0b00011) => acr("saddlv", "d", "4s", "", ""),
        (false, 0b10, 0b01010) => acr("smaxv", "s", "4s", "", ""),
        (false, 0b10, 0b01100) => acr("fminnmv", "h", "8h", "h", "4h"),
        (false, 0b10, 0b01111) => acr("fminv", "h", "8h", "h", "4h"),
        (false, 0b10, 0b11010) => acr("sminv", "s", "4s", "", ""),
        (false, 0b10, 0b11011) => acr("addv", "s", "4s", "", ""),
        (true, 0b00, 0b00011) => acr("uaddlv", "h", "16b", "h", "8b"),
        (true, 0b00, 0b01010) => acr("umaxv", "b", "16b", "b", "8b"),
        (true, 0b00, 0b01100) => acr("fmaxnmv", "s", "4s", "", ""),
        (true, 0b00, 0b01111) => acr("fmaxv", "s", "4s", "", ""),
        (true, 0b00, 0b11010) => acr("uminv", "b", "16b", "b", "8b"),
        (true, 0b01, 0b00011) => acr("uaddlv", "s", "8h", "s", "4h"),
        (true, 0b01, 0b01010) => acr("umaxv", "h", "8h", "h", "4h"),
        (true, 0b01, 0b11010) => acr("uminv", "h", "8h", "h", "4h"),
        (true, 0b10, 0b00011) => acr("uaddlv", "d", "4s", "", ""),
        (true, 0b10, 0b01010) => acr("umaxv", "s", "4s", "", ""),
        (true, 0b10, 0b01100) => acr("fminnmv", "s", "4s", "", ""),
        (true, 0b10, 0b01111) => acr("fminv", "s", "4s", "", ""),
        (true, 0b10, 0b11010) => acr("uminv", "s", "4s", "", ""),
        _ => return None,
    })
}

fn simd_indexed_entry(q: bool, u: bool, size: u32, opcode: u32) -> Option<SimdIndexed> {
    Some(match (q, u, size, opcode) {
        (false, false, 0b00, 0b0001) => ix("fmla", "4h", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b00, 0b0101) => ix("fmls", "4h", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b00, 0b1001) => ix("fmul", "4h", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b00, 0b1111) => ix("sudot", "2s", "8b", "4b", IdxPlane::Hl, true, ""),
        (false, false, 0b01, 0b0010) => ix("smlal", "4s", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b01, 0b0011) => ix("sqdmlal", "4s", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b01, 0b0110) => ix("smlsl", "4s", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b01, 0b0111) => ix("sqdmlsl", "4s", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b01, 0b1000) => ix("mul", "4h", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b01, 0b1010) => ix("smull", "4s", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b01, 0b1011) => ix("sqdmull", "4s", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b01, 0b1100) => ix("sqdmulh", "4h", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b01, 0b1101) => ix("sqrdmulh", "4h", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b01, 0b1111) => ix("bfdot", "2s", "4h", "2h", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b0000) => ix("fmlal", "2s", "2h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b10, 0b0001) => ix("fmla", "2s", "2s", "s", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b0010) => ix("smlal", "2d", "2s", "s", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b0011) => ix("sqdmlal", "2d", "2s", "s", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b0100) => ix("fmlsl", "2s", "2h", "h", IdxPlane::Hlm, false, ""),
        (false, false, 0b10, 0b0101) => ix("fmls", "2s", "2s", "s", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b0110) => ix("smlsl", "2d", "2s", "s", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b0111) => ix("sqdmlsl", "2d", "2s", "s", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b1000) => ix("mul", "2s", "2s", "s", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b1001) => ix("fmul", "2s", "2s", "s", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b1010) => ix("smull", "2d", "2s", "s", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b1011) => ix("sqdmull", "2d", "2s", "s", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b1100) => ix("sqdmulh", "2s", "2s", "s", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b1101) => ix("sqrdmulh", "2s", "2s", "s", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b1110) => ix("sdot", "2s", "8b", "4b", IdxPlane::Hl, true, ""),
        (false, false, 0b10, 0b1111) => ix("usdot", "2s", "8b", "4b", IdxPlane::Hl, true, ""),
        (false, false, 0b11, 0b1111) => ix("bfmlalb", "4s", "8h", "h", IdxPlane::Hlm, false, ""),
        (false, true, 0b00, 0b1001) => ix("fmulx", "4h", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, true, 0b01, 0b0000) => ix("mla", "4h", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, true, 0b01, 0b0001) => ix("fcmla", "4h", "4h", "h", IdxPlane::Hl, true, "#0"),
        (false, true, 0b01, 0b0010) => ix("umlal", "4s", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, true, 0b01, 0b0011) => ix("fcmla", "4h", "4h", "h", IdxPlane::Hl, true, "#90"),
        (false, true, 0b01, 0b0100) => ix("mls", "4h", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, true, 0b01, 0b0101) => ix("fcmla", "4h", "4h", "h", IdxPlane::Hl, true, "#180"),
        (false, true, 0b01, 0b0110) => ix("umlsl", "4s", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, true, 0b01, 0b0111) => ix("fcmla", "4h", "4h", "h", IdxPlane::Hl, true, "#270"),
        (false, true, 0b01, 0b1010) => ix("umull", "4s", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, true, 0b01, 0b1101) => ix("sqrdmlah", "4h", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, true, 0b01, 0b1111) => ix("sqrdmlsh", "4h", "4h", "h", IdxPlane::Hlm, false, ""),
        (false, true, 0b10, 0b0000) => ix("mla", "2s", "2s", "s", IdxPlane::Hl, true, ""),
        (false, true, 0b10, 0b0010) => ix("umlal", "2d", "2s", "s", IdxPlane::Hl, true, ""),
        (false, true, 0b10, 0b0100) => ix("mls", "2s", "2s", "s", IdxPlane::Hl, true, ""),
        (false, true, 0b10, 0b0110) => ix("umlsl", "2d", "2s", "s", IdxPlane::Hl, true, ""),
        (false, true, 0b10, 0b1000) => ix("fmlal2", "2s", "2h", "h", IdxPlane::Hlm, false, ""),
        (false, true, 0b10, 0b1001) => ix("fmulx", "2s", "2s", "s", IdxPlane::Hl, true, ""),
        (false, true, 0b10, 0b1010) => ix("umull", "2d", "2s", "s", IdxPlane::Hl, true, ""),
        (false, true, 0b10, 0b1100) => ix("fmlsl2", "2s", "2h", "h", IdxPlane::Hlm, false, ""),
        (false, true, 0b10, 0b1101) => ix("sqrdmlah", "2s", "2s", "s", IdxPlane::Hl, true, ""),
        (false, true, 0b10, 0b1110) => ix("udot", "2s", "8b", "4b", IdxPlane::Hl, true, ""),
        (false, true, 0b10, 0b1111) => ix("sqrdmlsh", "2s", "2s", "s", IdxPlane::Hl, true, ""),
        (true, false, 0b00, 0b0001) => ix("fmla", "8h", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b00, 0b0101) => ix("fmls", "8h", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b00, 0b1001) => ix("fmul", "8h", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b00, 0b1111) => ix("sudot", "4s", "16b", "4b", IdxPlane::Hl, true, ""),
        (true, false, 0b01, 0b0010) => ix("smlal2", "4s", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b01, 0b0011) => ix("sqdmlal2", "4s", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b01, 0b0110) => ix("smlsl2", "4s", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b01, 0b0111) => ix("sqdmlsl2", "4s", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b01, 0b1000) => ix("mul", "8h", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b01, 0b1010) => ix("smull2", "4s", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b01, 0b1011) => ix("sqdmull2", "4s", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b01, 0b1100) => ix("sqdmulh", "8h", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b01, 0b1101) => ix("sqrdmulh", "8h", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b01, 0b1111) => ix("bfdot", "4s", "8h", "2h", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b0000) => ix("fmlal", "4s", "4h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b10, 0b0001) => ix("fmla", "4s", "4s", "s", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b0010) => ix("smlal2", "2d", "4s", "s", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b0011) => ix("sqdmlal2", "2d", "4s", "s", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b0100) => ix("fmlsl", "4s", "4h", "h", IdxPlane::Hlm, false, ""),
        (true, false, 0b10, 0b0101) => ix("fmls", "4s", "4s", "s", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b0110) => ix("smlsl2", "2d", "4s", "s", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b0111) => ix("sqdmlsl2", "2d", "4s", "s", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b1000) => ix("mul", "4s", "4s", "s", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b1001) => ix("fmul", "4s", "4s", "s", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b1010) => ix("smull2", "2d", "4s", "s", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b1011) => ix("sqdmull2", "2d", "4s", "s", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b1100) => ix("sqdmulh", "4s", "4s", "s", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b1101) => ix("sqrdmulh", "4s", "4s", "s", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b1110) => ix("sdot", "4s", "16b", "4b", IdxPlane::Hl, true, ""),
        (true, false, 0b10, 0b1111) => ix("usdot", "4s", "16b", "4b", IdxPlane::Hl, true, ""),
        (true, false, 0b11, 0b0001) => ix("fmla", "2d", "2d", "d", IdxPlane::H, true, ""),
        (true, false, 0b11, 0b0101) => ix("fmls", "2d", "2d", "d", IdxPlane::H, true, ""),
        (true, false, 0b11, 0b1001) => ix("fmul", "2d", "2d", "d", IdxPlane::H, true, ""),
        (true, false, 0b11, 0b1111) => ix("bfmlalt", "4s", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, true, 0b00, 0b1001) => ix("fmulx", "8h", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, true, 0b01, 0b0000) => ix("mla", "8h", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, true, 0b01, 0b0001) => ix("fcmla", "8h", "8h", "h", IdxPlane::Hl, true, "#0"),
        (true, true, 0b01, 0b0010) => ix("umlal2", "4s", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, true, 0b01, 0b0011) => ix("fcmla", "8h", "8h", "h", IdxPlane::Hl, true, "#90"),
        (true, true, 0b01, 0b0100) => ix("mls", "8h", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, true, 0b01, 0b0101) => ix("fcmla", "8h", "8h", "h", IdxPlane::Hl, true, "#180"),
        (true, true, 0b01, 0b0110) => ix("umlsl2", "4s", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, true, 0b01, 0b0111) => ix("fcmla", "8h", "8h", "h", IdxPlane::Hl, true, "#270"),
        (true, true, 0b01, 0b1010) => ix("umull2", "4s", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, true, 0b01, 0b1101) => ix("sqrdmlah", "8h", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, true, 0b01, 0b1111) => ix("sqrdmlsh", "8h", "8h", "h", IdxPlane::Hlm, false, ""),
        (true, true, 0b10, 0b0000) => ix("mla", "4s", "4s", "s", IdxPlane::Hl, true, ""),
        (true, true, 0b10, 0b0001) => ix("fcmla", "4s", "4s", "s", IdxPlane::H, true, "#0"),
        (true, true, 0b10, 0b0010) => ix("umlal2", "2d", "4s", "s", IdxPlane::Hl, true, ""),
        (true, true, 0b10, 0b0011) => ix("fcmla", "4s", "4s", "s", IdxPlane::H, true, "#90"),
        (true, true, 0b10, 0b0100) => ix("mls", "4s", "4s", "s", IdxPlane::Hl, true, ""),
        (true, true, 0b10, 0b0101) => ix("fcmla", "4s", "4s", "s", IdxPlane::H, true, "#180"),
        (true, true, 0b10, 0b0110) => ix("umlsl2", "2d", "4s", "s", IdxPlane::Hl, true, ""),
        (true, true, 0b10, 0b0111) => ix("fcmla", "4s", "4s", "s", IdxPlane::H, true, "#270"),
        (true, true, 0b10, 0b1000) => ix("fmlal2", "4s", "4h", "h", IdxPlane::Hlm, false, ""),
        (true, true, 0b10, 0b1001) => ix("fmulx", "4s", "4s", "s", IdxPlane::Hl, true, ""),
        (true, true, 0b10, 0b1010) => ix("umull2", "2d", "4s", "s", IdxPlane::Hl, true, ""),
        (true, true, 0b10, 0b1100) => ix("fmlsl2", "4s", "4h", "h", IdxPlane::Hlm, false, ""),
        (true, true, 0b10, 0b1101) => ix("sqrdmlah", "4s", "4s", "s", IdxPlane::Hl, true, ""),
        (true, true, 0b10, 0b1110) => ix("udot", "4s", "16b", "4b", IdxPlane::Hl, true, ""),
        (true, true, 0b10, 0b1111) => ix("sqrdmlsh", "4s", "4s", "s", IdxPlane::Hl, true, ""),
        (true, true, 0b11, 0b1001) => ix("fmulx", "2d", "2d", "d", IdxPlane::H, true, ""),
        _ => return None,
    })
}
fn arrangement(q: bool, size: u32, scalar: bool) -> Option<&'static str> {
    if scalar {
        return Some(match size {
            0 => "b",
            1 => "h",
            2 => "s",
            _ => "d",
        });
    }
    Some(match (q, size) {
        (false, 0) => "8b",
        (true, 0) => "16b",
        (false, 1) => "4h",
        (true, 1) => "8h",
        (false, 2) => "2s",
        (true, 2) => "4s",
        (true, 3) => "2d",
        _ => return None,
    })
}

fn decode_simd_shift(word: u32) -> Option<Insn> {
    if (word & 0x9F80_0400) != 0x0F00_0400 {
        return None;
    }
    let q = bit(word, 30);
    let u = bit(word, 29);
    let immh = bits(word, 22, 19);
    let immb = bits(word, 18, 16);
    if immh == 0 {
        return None;
    }
    let rd = bits(word, 4, 0);
    let rn = bits(word, 9, 5);
    let opcode = bits(word, 15, 11);
    let esize = 8u32 << (31 - immh.leading_zeros());
    let imm = (immh << 3) | immb;
    // The four fixed-point conversions borrow this group's immediate field
    // for the fraction bits but keep the same arrangement on both sides, so
    // they take their own path rather than the shift operand helper.
    if opcode == 0b11100 || opcode == 0b11111 {
        if esize < 16 {
            return None;
        }
        let mnem = match (u, opcode) {
            (false, 0b11100) => "scvtf",
            (true, 0b11100) => "ucvtf",
            (false, _) => "fcvtzs",
            (true, _) => "fcvtzu",
        };
        let arr = shift_same_arr(q, esize)?;
        let fbits = esize.checked_mul(2)?.checked_sub(imm)?;
        if fbits == 0 || fbits > esize {
            return None;
        }
        return Some(insn_owned(
            mnem.to_string(),
            vec![simd_arranged(rd, arr), simd_arranged(rn, arr), op_dec(fbits, 8)],
            fall(),
            Class::FpSimd,
        ));
    }
    let form = match (u, opcode) {
        (false, 0b00000) => ("sshr", ShiftForm::Right),
        (false, 0b00010) => ("ssra", ShiftForm::Right),
        (false, 0b00100) => ("srshr", ShiftForm::Right),
        (false, 0b00110) => ("srsra", ShiftForm::Right),
        (false, 0b01010) => ("shl", ShiftForm::Left),
        (false, 0b01110) => ("sqshl", ShiftForm::Left),
        (false, 0b10000) => ("shrn", ShiftForm::Narrow),
        (false, 0b10001) => ("rshrn", ShiftForm::Narrow),
        (false, 0b10010) => ("sqshrn", ShiftForm::Narrow),
        (false, 0b10011) => ("sqrshrn", ShiftForm::Narrow),
        (false, 0b10100) => ("sshll", ShiftForm::Long),
        (true, 0b00000) => ("ushr", ShiftForm::Right),
        (true, 0b00010) => ("usra", ShiftForm::Right),
        (true, 0b00100) => ("urshr", ShiftForm::Right),
        (true, 0b00110) => ("ursra", ShiftForm::Right),
        (true, 0b01000) => ("sri", ShiftForm::Right),
        (true, 0b01010) => ("sli", ShiftForm::Left),
        (true, 0b01100) => ("sqshlu", ShiftForm::Left),
        (true, 0b01110) => ("uqshl", ShiftForm::Left),
        (true, 0b10000) => ("sqshrun", ShiftForm::Narrow),
        (true, 0b10001) => ("sqrshrun", ShiftForm::Narrow),
        (true, 0b10010) => ("uqshrn", ShiftForm::Narrow),
        (true, 0b10011) => ("uqrshrn", ShiftForm::Narrow),
        (true, 0b10100) => ("ushll", ShiftForm::Long),
        _ => return None,
    };
    let (mnem, dest, src, shift) = shift_operands(form.0, form.1, q, esize, imm)?;
    let mut ops = vec![simd_arranged(rd, dest), simd_arranged(rn, src)];
    // SXTL/UXTL are the shift-by-zero aliases of SSHLL/USHLL and carry no
    // immediate; printing one would render an instruction no assembler emits.
    if !(mnem.starts_with("sxtl") || mnem.starts_with("uxtl")) {
        ops.push(op_dec(shift, 8));
    }
    Some(insn_owned(mnem, ops, fall(), Class::FpSimd))
}

enum ShiftForm {
    Right,
    Left,
    Narrow,
    Long,
}

fn shift_operands(base: &str, form: ShiftForm, q: bool, esize: u32, imm: u32) -> Option<(String, &'static str, &'static str, u32)> {
    let high = |name: &str| if q { format!("{name}2") } else { name.to_string() };
    match form {
        ShiftForm::Right => {
            let arr = shift_same_arr(q, esize)?;
            let shift = (esize.checked_mul(2)?).checked_sub(imm)?;
            if shift == 0 || shift > esize {
                return None;
            }
            Some((base.to_string(), arr, arr, shift))
        }
        ShiftForm::Left => {
            let arr = shift_same_arr(q, esize)?;
            let shift = imm.checked_sub(esize)?;
            if shift >= esize {
                return None;
            }
            Some((base.to_string(), arr, arr, shift))
        }
        ShiftForm::Narrow => {
            if esize >= 64 {
                return None;
            }
            let shift = (esize.checked_mul(2)?).checked_sub(imm)?;
            if shift == 0 || shift > esize {
                return None;
            }
            let (dest, src) = match (esize, q) {
                (8, false) => ("8b", "8h"),
                (8, true) => ("16b", "8h"),
                (16, false) => ("4h", "4s"),
                (16, true) => ("8h", "4s"),
                (32, false) => ("2s", "2d"),
                (32, true) => ("4s", "2d"),
                _ => return None,
            };
            Some((high(base), dest, src, shift))
        }
        ShiftForm::Long => {
            if esize >= 64 {
                return None;
            }
            let shift = imm.checked_sub(esize)?;
            if shift >= esize {
                return None;
            }
            let (dest, src) = match (esize, q) {
                (8, false) => ("8h", "8b"),
                (8, true) => ("8h", "16b"),
                (16, false) => ("4s", "4h"),
                (16, true) => ("4s", "8h"),
                (32, false) => ("2d", "2s"),
                (32, true) => ("2d", "4s"),
                _ => return None,
            };
            let mnem = if shift == 0 {
                match (base, q) {
                    ("sshll", false) => "sxtl".to_string(),
                    ("sshll", true) => "sxtl2".to_string(),
                    ("ushll", false) => "uxtl".to_string(),
                    ("ushll", true) => "uxtl2".to_string(),
                    _ => high(base),
                }
            } else {
                high(base)
            };
            Some((mnem, dest, src, shift))
        }
    }
}

fn shift_same_arr(q: bool, esize: u32) -> Option<&'static str> {
    let size = match esize {
        8 => 0,
        16 => 1,
        32 => 2,
        64 => 3,
        _ => return None,
    };
    if size == 3 && !q {
        return None;
    }
    arrangement(q, size, false)
}

fn decode_simd_extract(word: u32) -> Option<Insn> {
    if let Some(found) = decode_simd_ext(word) {
        return Some(found);
    }
    if let Some(found) = decode_simd_table(word) {
        return Some(found);
    }
    if (word & 0xBF20_8C00) == 0x0E00_0800 || (word & 0xBF3F_0C00) == 0x0E00_0C00 {
        return decode_simd_permute(word);
    }
    None
}

/// EXT: `ext <Vd>.<T>, <Vn>.<T>, <Vm>.<T>, #<index>`. The index sits in bits
/// 14..11, which is the same field the permute group uses for its opcode, so
/// the two are told apart by bits 15 and 10 (0 and 0 here, 1 and 0 for the
/// permute forms) rather than by a shared mask.
fn decode_simd_ext(word: u32) -> Option<Insn> {
    if (word & 0xBFE0_8400) != 0x2E00_0000 {
        return None;
    }
    let q = bit(word, 30);
    let rm = bits(word, 20, 16);
    let imm4 = bits(word, 14, 11);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    if !q && imm4 > 7 {
        return None;
    }
    let arr = if q { "16b" } else { "8b" };
    let a = op_raw(format!("v{rd}.{arr}"), 1, vec![reg_comp(&format!("v{rd}"), rd, 128)]);
    let b = op_raw(format!("v{rn}.{arr}"), 1, vec![reg_comp(&format!("v{rn}"), rn, 128)]);
    let c = op_raw(format!("v{rm}.{arr}"), 1, vec![reg_comp(&format!("v{rm}"), rm, 128)]);
    Some(insn("ext", vec![a, b, c, op_dec(imm4, 4)], fall(), Class::FpSimd))
}

/// TBL and TBX: `tbl <Vd>.<T>, {<Vn>.16B, ...}, <Vm>.<T>`. The register list
/// always holds full 16-byte table registers; only the index and destination
/// take the 8b/16b form. Bit 12 selects TBX (leave the destination element
/// alone where the index is out of range) over TBL.
fn decode_simd_table(word: u32) -> Option<Insn> {
    if (word & 0xBFE0_8C00) != 0x0E00_0000 {
        return None;
    }
    let q = bit(word, 30);
    let rm = bits(word, 20, 16);
    let len = bits(word, 14, 13);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    // The table wraps inside the 32 vector registers, so a four-register list
    // starting at v29..v31 would cross the end of the file.
    if rn + len > 31 {
        return None;
    }
    let mnem = if bit(word, 12) { "tbx" } else { "tbl" };
    let arr = if q { "16b" } else { "8b" };
    let dst = op_raw(format!("v{rd}.{arr}"), 1, vec![reg_comp(&format!("v{rd}"), rd, 128)]);
    let table = if len == 0 {
        format!("{{v{rn}.16b}}")
    } else {
        format!("{{v{rn}.16b-v{}.16b}}", rn + len)
    };
    let mut comps = vec![reg_comp(&format!("v{rn}"), rn, 128)];
    for step in 1..=len {
        comps.push(reg_comp(&format!("v{}", rn + step), rn + step, 128));
    }
    let list = op_raw(table, 1, comps);
    let idx = op_raw(format!("v{rm}.{arr}"), 1, vec![reg_comp(&format!("v{rm}"), rm, 128)]);
    Some(insn(mnem, vec![dst, list, idx], fall(), Class::FpSimd))
}

fn decode_simd_permute(word: u32) -> Option<Insn> {
    if (word & 0xBF20_8C00) != 0x0E00_0800 {
        return None;
    }
    let q = bit(word, 30);
    let size = bits(word, 23, 22);
    let rm = bits(word, 20, 16);
    let opcode = bits(word, 15, 12);
    let rn = bits(word, 9, 5);
    let rd = bits(word, 4, 0);
    if bits(word, 11, 10) != 0b10 || bit(word, 15) {
        return None;
    }
    let mnem = match bits(word, 14, 12) {
        0b001 => "uzp1",
        0b010 => "trn1",
        0b011 => "zip1",
        0b101 => "uzp2",
        0b110 => "trn2",
        0b111 => "zip2",
        _ => return None,
    };
    let _ = opcode;
    let arr = arrangement(q, size, false)?;
    let a = op_raw(format!("v{rd}.{arr}"), 1, vec![reg_comp(&format!("v{rd}"), rd, 128)]);
    let b = op_raw(format!("v{rn}.{arr}"), 1, vec![reg_comp(&format!("v{rn}"), rn, 128)]);
    let c = op_raw(format!("v{rm}.{arr}"), 1, vec![reg_comp(&format!("v{rm}"), rm, 128)]);
    Some(insn(mnem, vec![a, b, c], fall(), Class::FpSimd))
}

fn decode_sve(word: u32, pc: u64) -> Insn {
    if let Some(found) = render_sve_adr(word) {
        return found;
    }
    if let Some(found) = decode_sve_multi(word) {
        return found;
    }
    if let Some(found) = decode_sve_mem(word) {
        return found;
    }
    if let Some(found) = decode_sve_compare(word, pc) {
        return found;
    }
    if let Some(found) = decode_sve_arith(word) {
        return found;
    }
    if (word & 0xFF20_FC00) == 0x6518_0000 || (word & 0xFF3F_FC00) == 0x651A_0000 {
        let zd = bits(word, 4, 0);
        let zn = bits(word, 9, 5);
        let zm = bits(word, 20, 16);
        return sve_binary("bfadd", "h", zd, zn, zm);
    }
    if let Some(found) = decode_sve_dup_scalar(word) {
        return found;
    }
    if let Some(found) = published_decode(word) {
        return found;
    }
    unallocated(word)
}

/// `DUP` (scalar) and `DUP` (indexed) — the two SVE broadcasts.
///
/// Both start `bits(31,24) = 0000 0101` with `bit(21) = 1`, and
/// `bits(15,10)` says which one it is:
///
/// - `001110` is `DUP (scalar)`: the source is the general register
///   `Wn`/`Xn` at `bits(9,5)` and `bits(23,22)` is the element size. The
///   `mov <Zd>.<T>, <Wn|Xn>` alias names the same instruction.
/// - `001000` with `bit(23) = 0` is `DUP (indexed)`: the source is the
///   element of `Zn` at `bits(9,5)` that `bits(20,16)` selects, where the
///   lowest set bit of that imm5 fixes the element size and the bits above
///   it are the element index. This is how a scalar held in a vector
///   register is broadcast, so reading it as a scalar register would name a
///   register file the instruction never touches.
fn decode_sve_dup_scalar(word: u32) -> Option<Insn> {
    if bits(word, 31, 24) != 0x05 || !bit(word, 21) || bit(word, 20) {
        return None;
    }
    let zd = bits(word, 4, 0);
    let rn = bits(word, 9, 5);
    let opcode = bits(word, 15, 10);
    if opcode == 0b001110 && bits(word, 19, 16) == 0 {
        // `DUP (scalar)`: `size` at bits(23,22), source is Wn or Xn.
        let elem = match bits(word, 23, 22) {
            0 => "b",
            1 => "h",
            2 => "s",
            _ => "d",
        };
        let wide = elem == "d";
        let src = op_raw(
            gpr_name(rn, wide, false),
            1,
            vec![reg_comp(&gpr_name(rn, wide, false), rn, if wide { 64 } else { 32 })],
        );
        return Some(insn("dup", vec![sve_reg(zd, elem), src], fall(), Class::Sve));
    }
    if opcode == 0b001000 && !bit(word, 23) {
        // `DUP (indexed)`: imm5 at bits(20,16); its lowest set bit is the
        // element size, the bits above it the element index.
        let imm5 = bits(word, 20, 16);
        let (elem, index) = if imm5 & 0b00001 != 0 {
            ("b", imm5 >> 1)
        } else if imm5 & 0b00010 != 0 {
            ("h", imm5 >> 2)
        } else if imm5 & 0b00100 != 0 {
            ("s", imm5 >> 3)
        } else if imm5 & 0b01000 != 0 {
            ("d", imm5 >> 4)
        } else {
            return None;
        };
        let source = format!("z{rn}.{elem}[{index}]");
        let src = op_raw(source.clone(), 1, vec![reg_comp(&source, rn, 8)]);
        return Some(insn("dup", vec![sve_reg(zd, elem), src], fall(), Class::Sve));
    }
    None
}

/// Contiguous load or store, scalar plus scalar:
/// `<LD1B|LD1H|LD1W|LD1D> { <Zt>.<T> }, <Pg>/Z, [<Xn|SP>, <Xm>, LSL #shift]`
/// and the `ST1*` stores.
///
/// `bits(31,25)` chooses the direction (`1010010` loads, `1110010` stores)
/// and `bits(15,13) = 010` marks the register offset. The element the
/// transfer moves is named by bit 24 (high) together with bit 21 (low):
/// `00` byte, `01` halfword, `10` word, `11` doubleword. Those two bits also
/// fix the scale the register offset carries, `lsl #0` through `lsl #3`, so
/// the address the operand names is the address the transfer uses.
fn decode_sve_contig_scalar(word: u32) -> Option<Insn> {
    let op = bits(word, 31, 25);
    let load = op == 0b1010_010;
    if !load && op != 0b1110_010 {
        return None;
    }
    if bits(word, 15, 13) != 0b010 {
        return None;
    }
    let rm = bits(word, 20, 16);
    if rm == 31 {
        return None;
    }
    let size = (bit(word, 24) as u32) << 1 | bit(word, 21) as u32;
    let (tail, suffix) = match size {
        0 => ("b", "b"),
        1 => ("h", "h"),
        2 => ("w", "s"),
        _ => ("d", "d"),
    };
    let mnem = format!("{}{tail}", if load { "ld1" } else { "st1" });
    let pg = bits(word, 12, 10);
    let rn = bits(word, 9, 5);
    let zt = bits(word, 4, 0);
    let base = gpr_name(rn, true, true);
    let offset = gpr_name(rm, true, false);
    let mem_text = if size == 0 {
        format!("[{base}, {offset}]")
    } else {
        format!("[{base}, {offset}, lsl #{size}]")
    };
    let mem = op_raw(
        mem_text,
        3,
        vec![reg_comp(&base, rn, 64), reg_comp(&offset, rm, 64)],
    );
    let pred = if load { "z" } else { "m" };
    Some(insn(
        &mnem,
        vec![sve_list(zt, suffix), sve_pred(pg, pred), mem],
        fall(),
        Class::Sve,
    ))
}


fn sve_reg(n: u32, suffix: &str) -> Op {
    let raw = format!("z{n}.{suffix}");
    op_reg(raw, n, 0)
}
fn sve_list(n: u32, suffix: &str) -> Op {
    let raw = format!("{{ z{n}.{suffix} }}");
    op_raw(raw, 1, vec![reg_comp(&format!("z{n}"), n, 0)])
}
fn sve_pred(n: u32, kind: &str) -> Op {
    let raw = format!("p{n}/{kind}");
    op_raw(raw, 1, vec![reg_comp(&format!("p{n}"), n, 0)])
}

fn sve_binary(mnem: &str, suffix: &str, zd: u32, zn: u32, zm: u32) -> Insn {
    insn(mnem, vec![sve_reg(zd, suffix), sve_reg(zn, suffix), sve_reg(zm, suffix)], fall(), Class::Sve)
}

fn decode_sve_indexed(word: u32) -> Option<Insn> {
    let pg = bits(word, 12, 10);
    let rn = bits(word, 9, 5);
    let zt = bits(word, 4, 0);
    let rm = bits(word, 20, 16);
    if bits(word, 31, 21) == 0b111_0010_1101 && bit(word, 15) && !bit(word, 13) {
        let extend = if bit(word, 14) { "sxtw" } else { "uxtw" };
        let mem = op_raw(
            format!("[{}, z{rm}.d, {extend} #3]", gpr_name(rn, true, true)),
            3,
            vec![reg_comp(&gpr_name(rn, true, true), rn, 64), reg_comp(&format!("z{rm}"), rm, 0)],
        );
        return Some(insn("st1d", vec![sve_list(zt, "d"), sve_pred(pg, "m"), mem], fall(), Class::Sve));
    }
    if bits(word, 31, 21) == 0b110_0010_1010 && bits(word, 15, 13) == 0b100 {
        let mem = op_raw(
            format!("[{}, z{rm}.d]", gpr_name(rn, true, true)),
            3,
            vec![reg_comp(&gpr_name(rn, true, true), rn, 64), reg_comp(&format!("z{rm}"), rm, 0)],
        );
        return Some(insn("ld1sw", vec![sve_list(zt, "d"), sve_pred(pg, "z"), mem], fall(), Class::Sve));
    }
    if bits(word, 31, 21) == 0b100_0010_1000 && bits(word, 15, 13) == 0b101 {
        let mem = op_raw(
            format!("[z{rn}.s, {}]", gpr_name(rm, true, false)),
            3,
            vec![reg_comp(&format!("z{rn}"), rn, 0), reg_comp(&gpr_name(rm, true, false), rm, 64)],
        );
        return Some(insn("ldnt1w", vec![sve_list(zt, "s"), sve_pred(pg, "z"), mem], fall(), Class::Sve));
    }
    if bits(word, 31, 22) == 0b1_110_010_011 && bits(word, 15, 13) == 0b101 {
        let elem = if bit(word, 21) { "s" } else { "d" };
        let imm = bits(word, 20, 16) << 1;
        let mem = op_raw(
            format!("[z{rn}.{elem}, #0x{imm:x}]"),
            3,
            vec![reg_comp(&format!("z{rn}"), rn, 0), imm_comp(&format!("#0x{imm:x}"), imm as i64, 5)],
        );
        return Some(insn("st1h", vec![sve_list(zt, elem), sve_pred(pg, "m"), mem], fall(), Class::Sve));
    }
    if bits(word, 31, 20) == 0b1010_0101_1010 && bits(word, 15, 13) == 0b101 {
        let elem = match bits(word, 23, 22) {
            0b11 => "h",
            0b10 => "s",
            _ => "d",
        };
        let imm = sextract(bits(word, 19, 16), 4);
        let mem = op_raw(
            format!("[{}, {}, mul vl]", gpr_name(rn, true, true), signed_hex(imm)),
            3,
            vec![reg_comp(&gpr_name(rn, true, true), rn, 64), imm_comp(&signed_hex(imm), imm, 4)],
        );
        return Some(insn("ld1sb", vec![sve_list(zt, elem), sve_pred(pg, "z"), mem], fall(), Class::Sve));
    }
    None
}

fn decode_sve_mem(word: u32) -> Option<Insn> {
    if let Some(found) = decode_sve_indexed(word) {
        return Some(found);
    }
    if let Some(found) = decode_sve_contig_scalar(word) {
        return Some(found);
    }
    let op0 = bits(word, 31, 25);
    if op0 != 0b1100010 && op0 != 0b1110010 && op0 != 0b1010010 && op0 != 0b1000010 {
        return None;
    }
    let load = op0 == 0b1100010 || op0 == 0b1000010;
    let size = bits(word, 24, 22);
    let suffix = match bits(word, 23, 22) {
        0 => "b",
        1 => "h",
        2 => "s",
        _ => "d",
    };
    let zm = bits(word, 20, 16);
    let pg = bits(word, 12, 10);
    let rn = bits(word, 9, 5);
    let zt = bits(word, 4, 0);
    let elem = if bit(word, 24) && bits(word, 23, 22) == 0b11 { "d" } else { suffix };
    let mnem = if load {
        match elem {
            "b" => "ld1b",
            "h" => "ld1h",
            "s" => "ld1w",
            _ => "ld1d",
        }
    } else {
        match elem {
            "b" => "st1b",
            "h" => "st1h",
            "s" => "st1w",
            _ => "st1d",
        }
    };
    if bits(word, 15, 13) == 0b110 && !bit(word, 21) {
        let (mnem, elem) = if load && bits(word, 24, 22) == 0b011 { ("ld1h", "d") } else { (mnem, elem) };
        let mem = op_raw(
            format!("[{}, z{zm}.{elem}]", gpr_name(rn, true, true)),
            3,
            vec![reg_comp(&gpr_name(rn, true, true), rn, 64), reg_comp(&format!("z{zm}"), zm, 0)],
        );
        return Some(insn(mnem, vec![sve_list(zt, elem), sve_pred(pg, "z"), mem], fall(), Class::Sve));
    }
    if bits(word, 15, 13) == 0b000 {
        let mem = op_raw(format!("[{}]", gpr_name(rn, true, true)), 3, vec![reg_comp(&gpr_name(rn, true, true), rn, 64)]);
        return Some(insn(mnem, vec![sve_list(zt, elem), sve_pred(pg, "z"), mem], fall(), Class::Sve));
    }
    if bits(word, 15, 13) == 0b111 {
        let imm = sextract(bits(word, 19, 16), 4);
        let mem = op_raw(
            format!("[{}, {}, mul vl]", gpr_name(rn, true, true), signed_hex(imm)),
            3,
            vec![reg_comp(&gpr_name(rn, true, true), rn, 64), imm_comp(&signed_hex(imm), imm, 4)],
        );
        let pred = if load { "z" } else { "m" };
        return Some(insn(mnem, vec![sve_list(zt, elem), sve_pred(pg, pred), mem], fall(), Class::Sve));
    }
    let _ = (size, zm);
    None
}

fn decode_sve_multi(word: u32) -> Option<Insn> {
    if bits(word, 31, 21) != 0b1010_0000_000 || bits(word, 15, 13) != 0 {
        return None;
    }
    let mnem = if bit(word, 0) { "ldnt1b" } else { "ld1b" };
    let zt = bits(word, 4, 1) << 1;
    let rm = bits(word, 20, 16);
    let rn = bits(word, 9, 5);
    let pg = bits(word, 12, 10) + 8;
    let list = op_raw(
        format!("{{ z{zt}.b, z{}.b }}", zt + 1),
        1,
        vec![reg_comp(&format!("z{zt}"), zt, 0)],
    );
    let pred = op_raw(format!("pn{pg}/z"), 1, vec![reg_comp(&format!("pn{pg}"), pg, 0)]);
    let mem = op_raw(
        format!("[{}, {}]", gpr_name(rn, true, true), gpr_name(rm, true, false)),
        3,
        vec![reg_comp(&gpr_name(rn, true, true), rn, 64), reg_comp(&gpr_name(rm, true, false), rm, 64)],
    );
    Some(insn(mnem, vec![list, pred, mem], fall(), Class::Sve))
}

fn decode_sve_compare(word: u32, _pc: u64) -> Option<Insn> {
    // Wide-element integer compare. Bit 21 is fixed 0. Size 00/01/10 is B/H/S;
    // size 11 is reserved and must stay unallocated rather than fall through.
    if bits(word, 31, 24) != 0x24 || bit(word, 21) {
        return None;
    }
    let opc = bits(word, 15, 13);
    let ne = bit(word, 4);
    let mnem = match (opc, ne) {
        (0b001, false) => "cmpeq",
        (0b001, true) => "cmpne",
        (0b010, false) => "cmpge",
        (0b010, true) => "cmpgt",
        (0b011, false) => "cmplt",
        (0b011, true) => "cmple",
        (0b110, false) => "cmphs",
        (0b110, true) => "cmphi",
        (0b111, false) => "cmplo",
        (0b111, true) => "cmpls",
        _ => return None,
    };
    let elem = match bits(word, 23, 22) {
        0 => "b",
        1 => "h",
        2 => "s",
        _ => return Some(unallocated(word)),
    };
    let pd = bits(word, 3, 0);
    let pg = bits(word, 12, 10);
    let zn = bits(word, 9, 5);
    let zm = bits(word, 20, 16);
    Some(insn(
        mnem,
        vec![sve_pred_dest(pd, elem), sve_pred(pg, "z"), sve_reg(zn, elem), sve_reg(zm, "d")],
        fall(),
        Class::Sve,
    ))
}

fn sve_pred_dest(n: u32, suffix: &str) -> Op {
    let raw = format!("p{n}.{suffix}");
    op_raw(raw, 1, vec![reg_comp(&format!("p{n}"), n, 0)])
}

fn decode_sve_arith(word: u32) -> Option<Insn> {
    let zd = bits(word, 4, 0);
    let zn = bits(word, 9, 5);
    let zm = bits(word, 20, 16);
    let size = bits(word, 23, 22);
    let suffix = match size {
        0 => "b",
        1 => "h",
        2 => "s",
        _ => "d",
    };
    if (word & 0xFF3F_C000) == 0x6500_0000 && bits(word, 15, 13) == 0 {
        return Some(sve_binary("fadd", suffix, zd, zn, zm));
    }
    if bits(word, 31, 24) == 0x65 && bit(word, 21) && bits(word, 15, 10) == 0 {
        let pg = bits(word, 12, 10);
        return Some(insn(
            "fmla",
            vec![sve_reg(zd, suffix), sve_pred(pg, "m"), sve_reg(zn, suffix), sve_reg(zm, suffix)],
            fall(),
            Class::Sve,
        ));
    }
    None
}

fn decode_reserved(word: u32, _pc: u64) -> Insn {
    if bits(word, 31, 16) == 0 {
        let imm = bits(word, 15, 0);
        return insn("udf", vec![op_imm(imm as u64, 16)], terminal(), Class::Base);
    }
    if let Some(found) = decode_sve_multi(word) {
        return found;
    }
    if let Some(found) = decode_sme(word) {
        return found;
    }
    unallocated(word)
}

fn decode_sme(word: u32) -> Option<Insn> {
    if bits(word, 31, 21) == 0b111_0000_0111 && !bit(word, 4) {
        let vertical = bit(word, 15);
        let slice = if vertical { "v" } else { "h" };
        let index = 12 + bits(word, 14, 13);
        let zat = bits(word, 3, 1);
        let off = bit(word, 0) as u32;
        let pg = bits(word, 12, 10);
        let rn = bits(word, 9, 5);
        let rm = bits(word, 20, 16);
        let tile = op_raw(
            format!("{{ za{zat}{slice}.d[w{index}, {off}] }}"),
            1,
            vec![reg_comp(&format!("za{zat}"), zat, 0), imm_comp(&off.to_string(), off as i64, 1)],
        );
        let mem = op_raw(
            format!("[{}, {}, lsl #3]", gpr_name(rn, true, true), gpr_name(rm, true, false)),
            3,
            vec![reg_comp(&gpr_name(rn, true, true), rn, 64), reg_comp(&gpr_name(rm, true, false), rm, 64)],
        );
        return Some(insn("st1d", vec![tile, sve_pred(pg, "m"), mem], fall(), Class::Sme));
    }
    if (word & 0xFFE0_FC00) == 0x8000_0000 && bits(word, 15, 10) == 0 && bits(word, 4, 2) == 0 && bits(word, 19, 16) == 0 && !bit(word, 5) {
        let multi = bit(word, 20);
        let zm_lo = bits(word, 19, 16);
        let zn = bits(word, 9, 5);
        let za = bits(word, 1, 0);
        if multi {
            let zm = 16 + ((zm_lo & 0x7) << 1);
            let raw = format!("{{ z{zm}.s, z{}.s }}", zm + 1);
            let list = op_raw(raw, 1, vec![reg_comp(&format!("z{zm}"), zm, 0)]);
            return Some(insn(
                "fmop4a",
                vec![
                    op_raw(format!("za{za}.s"), 1, vec![reg_comp(&format!("za{za}"), za, 0)]),
                    sve_reg(zn, "s"),
                    list,
                ],
                fall(),
                Class::Sme,
            ));
        }
        let zm = 16 + zm_lo;
        return Some(insn(
            "fmop4a",
            vec![
                op_raw(format!("za{za}.s"), 1, vec![reg_comp(&format!("za{za}"), za, 0)]),
                sve_reg(zn, "s"),
                sve_reg(zm, "s"),
            ],
            fall(),
            Class::Sme,
        ));
    }
    if (word & 0xFFFF_0010) == 0xC0C0_0000 {
        let vertical = bit(word, 15);
        let slice = if vertical { "v" } else { "h" };
        let index = 12 + bits(word, 14, 13);
        let zad = bits(word, 3, 1);
        let off = bits(word, 0, 0);
        let zn = bits(word, 9, 5);
        let pg = bits(word, 12, 10);
        let dst = op_raw(
            format!("za{zad}{slice}.d[w{index}, {off}]"),
            1,
            vec![reg_comp(&format!("za{zad}"), zad, 0), imm_comp(&off.to_string(), off as i64, 1)],
        );
        return Some(insn("mov", vec![dst, sve_pred(pg, "m"), sve_reg(zn, "d")], fall(), Class::Sme));
    }
    if (word & 0xFFFF_E010) == 0xC000_0000 {
        let slice = bits(word, 3, 0);
        let zn = bits(word, 9, 5);
        let pg = bits(word, 12, 10);
        let dst = op_raw(
            format!("za0h.b[w12, {slice}]"),
            1,
            vec![reg_comp("za0", 0, 0), imm_comp(&slice.to_string(), slice as i64, 4)],
        );
        return Some(insn("mov", vec![dst, sve_pred(pg, "m"), sve_reg(zn, "b")], fall(), Class::Sme));
    }
    if (word & 0xFF0F_F000) == 0xC008_0000 || (word & 0xFFFF_F000) == 0xC008_0000 {
        return Some(insn("zero", vec![op_raw("{ za }".into(), 1, vec![other_comp("za")])], fall(), Class::Sme));
    }
    published_decode(word)
}

struct Enc {
    mask: u32,
    value: u32,
    spec: u16,
    mnem: u16,
    shape: u16,
    neq_at: u16,
    neq_n: u8,
    sme: u8,
}

// <encoding-tables>
static ENCS: &[Enc] = &[
Enc { mask: 4280351744, value: 85998592, spec: 15, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4281917440, value: 623419392, spec: 14, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4281384960, value: 623935488, spec: 12, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4284545024, value: 1145096192, spec: 15, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4284542976, value: 1679847424, spec: 14, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4284533760, value: 1679854592, spec: 14, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4284534784, value: 1679872000, spec: 13, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4284532736, value: 1684047872, spec: 13, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4284502016, value: 1684033536, spec: 12, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4282310656, value: 1677885440, spec: 16, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4282179584, value: 1678278656, spec: 15, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4281647104, value: 1677770752, spec: 13, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4281630720, value: 1678016512, spec: 12, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4281909248, value: 1678819328, spec: 13, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1679830016, spec: 15, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4280348672, value: 1679831040, spec: 13, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4280342528, value: 1679855616, spec: 13, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4280350720, value: 1679878144, spec: 14, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4281921536, value: 1695031296, spec: 15, mnem: 65535, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 85991424, spec: 15, mnem: 0, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 85995520, spec: 15, mnem: 1, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 85996544, spec: 15, mnem: 2, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4280336384, value: 86032384, spec: 11, mnem: 3, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4280344576, value: 1159774208, spec: 12, mnem: 4, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4282310656, value: 1677754368, spec: 16, mnem: 5, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4280320000, value: 1677721600, spec: 10, mnem: 6, shape: 0, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67108864, spec: 17, mnem: 7, shape: 1, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67174400, spec: 17, mnem: 8, shape: 1, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67239936, spec: 17, mnem: 65535, shape: 1, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67305472, spec: 17, mnem: 9, shape: 1, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 79953920, spec: 19, mnem: 10, shape: 1, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 80019456, spec: 19, mnem: 11, shape: 1, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4294893568, value: 80084992, spec: 18, mnem: 65535, shape: 1, neq_at: 0, neq_n: 0, sme: 0 },
Enc { mask: 4282179584, value: 67371008, spec: 15, mnem: 65535, shape: 1, neq_at: 0, neq_n: 1, sme: 0 },
Enc { mask: 4282376192, value: 67633152, spec: 17, mnem: 12, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67698688, spec: 17, mnem: 13, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67764224, spec: 17, mnem: 14, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67829760, spec: 17, mnem: 15, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67895296, spec: 17, mnem: 16, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67960832, spec: 17, mnem: 17, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282310656, value: 68026368, spec: 16, mnem: 65535, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68157440, spec: 17, mnem: 18, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68222976, spec: 17, mnem: 65535, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68288512, spec: 17, mnem: 19, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68354048, spec: 17, mnem: 20, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68419584, spec: 17, mnem: 21, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68485120, spec: 17, mnem: 22, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68550656, spec: 17, mnem: 23, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68616192, spec: 17, mnem: 24, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68681728, spec: 17, mnem: 25, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68747264, spec: 17, mnem: 26, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68812800, spec: 17, mnem: 27, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68878336, spec: 17, mnem: 28, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282179584, value: 68943872, spec: 15, mnem: 65535, shape: 1, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67141632, spec: 17, mnem: 29, shape: 2, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67207168, spec: 17, mnem: 30, shape: 2, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67272704, spec: 17, mnem: 65535, shape: 2, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67338240, spec: 17, mnem: 31, shape: 2, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67403776, spec: 17, mnem: 32, shape: 2, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67469312, spec: 17, mnem: 65535, shape: 2, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67534848, spec: 17, mnem: 33, shape: 2, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67600384, spec: 17, mnem: 34, shape: 2, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282179584, value: 67665920, spec: 15, mnem: 65535, shape: 2, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67928064, spec: 17, mnem: 35, shape: 2, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67993600, spec: 17, mnem: 36, shape: 2, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68059136, spec: 17, mnem: 65535, shape: 2, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68124672, spec: 17, mnem: 37, shape: 2, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67149824, spec: 17, mnem: 38, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67215360, spec: 17, mnem: 39, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67280896, spec: 17, mnem: 38, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67346432, spec: 17, mnem: 39, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67411968, spec: 17, mnem: 38, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67477504, spec: 17, mnem: 39, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67543040, spec: 17, mnem: 40, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67608576, spec: 17, mnem: 41, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68198400, spec: 17, mnem: 38, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68263936, spec: 17, mnem: 39, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68329472, spec: 17, mnem: 38, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68395008, spec: 17, mnem: 39, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68460544, spec: 17, mnem: 38, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68526080, spec: 17, mnem: 39, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68591616, spec: 17, mnem: 40, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68657152, spec: 17, mnem: 41, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4281327616, value: 68132864, spec: 16, mnem: 65535, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67674112, spec: 17, mnem: 42, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67739648, spec: 17, mnem: 43, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67805184, spec: 17, mnem: 44, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67870720, spec: 17, mnem: 45, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 67936256, spec: 17, mnem: 46, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68001792, spec: 17, mnem: 47, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68067328, spec: 17, mnem: 48, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68722688, spec: 17, mnem: 42, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68788224, spec: 17, mnem: 43, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68853760, spec: 17, mnem: 44, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68919296, spec: 17, mnem: 45, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 68984832, spec: 17, mnem: 46, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 69050368, spec: 17, mnem: 47, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 69115904, spec: 17, mnem: 48, shape: 3, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4280344576, value: 67125248, spec: 12, mnem: 49, shape: 4, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4280344576, value: 67133440, spec: 12, mnem: 50, shape: 4, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4280344576, value: 67158016, spec: 12, mnem: 51, shape: 5, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4280344576, value: 67166208, spec: 12, mnem: 52, shape: 5, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 69218304, spec: 17, mnem: 27, shape: 6, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 73412608, spec: 17, mnem: 25, shape: 6, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 77606912, spec: 17, mnem: 26, shape: 6, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 81801216, spec: 17, mnem: 28, shape: 6, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 69220352, spec: 17, mnem: 53, shape: 7, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 69221376, spec: 17, mnem: 54, shape: 7, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 73414656, spec: 17, mnem: 55, shape: 7, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 73415680, spec: 17, mnem: 56, shape: 7, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 77608960, spec: 16, mnem: 65535, shape: 7, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 77609984, spec: 17, mnem: 57, shape: 7, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 81804288, spec: 17, mnem: 58, shape: 7, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292933632, value: 69226496, spec: 16, mnem: 59, shape: 8, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292933632, value: 73420800, spec: 16, mnem: 60, shape: 8, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292933632, value: 69228544, spec: 16, mnem: 61, shape: 8, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292933632, value: 73422848, spec: 16, mnem: 62, shape: 8, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4294965248, value: 79646720, spec: 21, mnem: 63, shape: 9, neq_at: 1, neq_n: 0, sme: 0 },
Enc { mask: 4292933632, value: 77615104, spec: 16, mnem: 65535, shape: 9, neq_at: 1, neq_n: 1, sme: 0 },
Enc { mask: 4292933632, value: 81809408, spec: 16, mnem: 65535, shape: 9, neq_at: 2, neq_n: 0, sme: 0 },
Enc { mask: 4294965248, value: 79648768, spec: 21, mnem: 64, shape: 9, neq_at: 2, neq_n: 0, sme: 0 },
Enc { mask: 4292933632, value: 77617152, spec: 16, mnem: 65535, shape: 9, neq_at: 2, neq_n: 1, sme: 0 },
Enc { mask: 4292933632, value: 81811456, spec: 16, mnem: 65535, shape: 9, neq_at: 3, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69230592, spec: 15, mnem: 18, shape: 10, neq_at: 3, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69232640, spec: 15, mnem: 19, shape: 10, neq_at: 3, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69233664, spec: 15, mnem: 20, shape: 10, neq_at: 3, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 69231616, spec: 17, mnem: 65, shape: 10, neq_at: 3, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69231616, spec: 15, mnem: 65535, shape: 10, neq_at: 3, neq_n: 1, sme: 0 },
Enc { mask: 4280351744, value: 69234688, spec: 15, mnem: 66, shape: 10, neq_at: 4, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69235712, spec: 15, mnem: 67, shape: 10, neq_at: 4, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69242880, spec: 15, mnem: 29, shape: 11, neq_at: 4, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69243904, spec: 15, mnem: 30, shape: 11, neq_at: 4, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69244928, spec: 15, mnem: 65535, shape: 11, neq_at: 4, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69245952, spec: 15, mnem: 31, shape: 11, neq_at: 4, neq_n: 0, sme: 0 },
Enc { mask: 4294966272, value: 69254144, spec: 22, mnem: 68, shape: 12, neq_at: 4, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 69254144, spec: 17, mnem: 65535, shape: 12, neq_at: 4, neq_n: 1, sme: 0 },
Enc { mask: 4280351744, value: 69254144, spec: 15, mnem: 65535, shape: 12, neq_at: 5, neq_n: 1, sme: 0 },
Enc { mask: 4293980160, value: 69255168, spec: 16, mnem: 65535, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 73449472, spec: 18, mnem: 69, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 73450496, spec: 18, mnem: 70, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 73451520, spec: 18, mnem: 71, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 73452544, spec: 18, mnem: 72, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 77643776, spec: 18, mnem: 73, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 77644800, spec: 18, mnem: 74, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 77645824, spec: 18, mnem: 75, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 77646848, spec: 18, mnem: 76, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 81838080, spec: 18, mnem: 77, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 81839104, spec: 18, mnem: 78, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 81840128, spec: 18, mnem: 79, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 81841152, spec: 18, mnem: 80, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4281400320, value: 69264384, spec: 16, mnem: 65535, shape: 14, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 69263360, spec: 18, mnem: 81, shape: 14, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 73457664, spec: 18, mnem: 81, shape: 14, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 77651968, spec: 18, mnem: 81, shape: 14, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 81846272, spec: 18, mnem: 81, shape: 14, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293982208, value: 70303744, spec: 17, mnem: 65535, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 74498048, spec: 18, mnem: 82, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 74499072, spec: 18, mnem: 83, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 78692352, spec: 18, mnem: 82, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 78693376, spec: 18, mnem: 83, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 82886656, spec: 18, mnem: 82, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 82887680, spec: 18, mnem: 83, shape: 13, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 70311936, spec: 18, mnem: 84, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 70312960, spec: 18, mnem: 85, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 74506240, spec: 18, mnem: 84, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 74507264, spec: 18, mnem: 85, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 78700544, spec: 18, mnem: 84, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 78701568, spec: 18, mnem: 85, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 82894848, spec: 18, mnem: 84, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 82895872, spec: 18, mnem: 85, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 69267456, spec: 18, mnem: 86, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 69268480, spec: 18, mnem: 87, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 69269504, spec: 18, mnem: 88, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 69270528, spec: 18, mnem: 89, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 70316032, spec: 18, mnem: 86, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 70317056, spec: 18, mnem: 87, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 70318080, spec: 18, mnem: 88, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 70319104, spec: 18, mnem: 89, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 73461760, spec: 18, mnem: 69, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 73462784, spec: 18, mnem: 70, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 73463808, spec: 18, mnem: 71, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 73464832, spec: 18, mnem: 72, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 74510336, spec: 18, mnem: 69, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 74511360, spec: 18, mnem: 70, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 74512384, spec: 18, mnem: 71, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 74513408, spec: 18, mnem: 72, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 77656064, spec: 18, mnem: 73, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 77657088, spec: 18, mnem: 74, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 77658112, spec: 18, mnem: 75, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 77659136, spec: 18, mnem: 76, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 78704640, spec: 18, mnem: 73, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 78705664, spec: 18, mnem: 74, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 78706688, spec: 18, mnem: 75, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 78707712, spec: 18, mnem: 76, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 81850368, spec: 18, mnem: 77, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 81851392, spec: 18, mnem: 78, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 81852416, spec: 18, mnem: 79, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 81853440, spec: 18, mnem: 80, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 82898944, spec: 18, mnem: 77, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 82899968, spec: 18, mnem: 78, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 82900992, spec: 18, mnem: 79, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4293983232, value: 82902016, spec: 18, mnem: 80, shape: 15, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 94371840, spec: 17, mnem: 90, shape: 6, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 94372864, spec: 17, mnem: 90, shape: 6, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 94373888, spec: 17, mnem: 91, shape: 6, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 94374912, spec: 17, mnem: 91, shape: 6, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4292933632, value: 94375936, spec: 16, mnem: 65535, shape: 6, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 94377984, spec: 17, mnem: 92, shape: 6, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 94379008, spec: 17, mnem: 92, shape: 6, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4294705152, value: 96468992, spec: 14, mnem: 93, shape: 0, neq_at: 6, neq_n: 0, sme: 0 },
Enc { mask: 4294705152, value: 83886080, spec: 14, mnem: 25, shape: 16, neq_at: 6, neq_n: 1, sme: 0 },
Enc { mask: 4294705152, value: 88080384, spec: 14, mnem: 26, shape: 16, neq_at: 7, neq_n: 1, sme: 0 },
Enc { mask: 4294705152, value: 92274688, spec: 14, mnem: 27, shape: 16, neq_at: 8, neq_n: 1, sme: 0 },
Enc { mask: 4281384960, value: 84934656, spec: 12, mnem: 94, shape: 17, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4281384960, value: 84951040, spec: 12, mnem: 94, shape: 17, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4294966288, value: 86521856, spec: 23, mnem: 65535, shape: 18, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4294966288, value: 86652928, spec: 23, mnem: 95, shape: 18, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4294835216, value: 86784000, spec: 22, mnem: 95, shape: 18, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4294573072, value: 90716160, spec: 21, mnem: 95, shape: 18, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4290378768, value: 94910464, spec: 20, mnem: 95, shape: 18, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4294966784, value: 86587392, spec: 23, mnem: 65535, shape: 19, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4294966784, value: 86718464, spec: 23, mnem: 95, shape: 19, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4294835712, value: 86849536, spec: 22, mnem: 95, shape: 19, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4294573568, value: 90781696, spec: 21, mnem: 95, shape: 19, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4290379264, value: 94976000, spec: 20, mnem: 95, shape: 19, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4282383360, value: 87046144, spec: 20, mnem: 96, shape: 20, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4282383360, value: 87111680, spec: 20, mnem: 96, shape: 20, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4282383360, value: 87177216, spec: 20, mnem: 97, shape: 20, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4282383360, value: 87242752, spec: 20, mnem: 97, shape: 20, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4282383888, value: 87310336, spec: 22, mnem: 98, shape: 0, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4282383888, value: 87375872, spec: 22, mnem: 65535, shape: 0, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4282056208, value: 87049216, spec: 20, mnem: 65535, shape: 0, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4282055184, value: 87050240, spec: 19, mnem: 65535, shape: 0, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4282053136, value: 87052288, spec: 18, mnem: 65535, shape: 0, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4282049040, value: 87179264, spec: 17, mnem: 65535, shape: 0, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4281917968, value: 87572480, spec: 16, mnem: 65535, shape: 0, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4280345104, value: 85999632, spec: 14, mnem: 65535, shape: 0, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4280345088, value: 86000128, spec: 13, mnem: 65535, shape: 0, neq_at: 9, neq_n: 0, sme: 0 },
Enc { mask: 4282318352, value: 87048192, spec: 21, mnem: 65535, shape: 0, neq_at: 9, neq_n: 1, sme: 0 },
Enc { mask: 4294966800, value: 87048192, spec: 24, mnem: 99, shape: 21, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4294966800, value: 87113728, spec: 24, mnem: 99, shape: 21, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4281400848, value: 85999616, spec: 18, mnem: 90, shape: 22, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4281400848, value: 86000640, spec: 18, mnem: 90, shape: 22, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4281400848, value: 86001664, spec: 18, mnem: 91, shape: 22, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4281400848, value: 86002688, spec: 18, mnem: 91, shape: 22, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4281400848, value: 86003712, spec: 18, mnem: 92, shape: 22, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4281400848, value: 86004736, spec: 18, mnem: 92, shape: 22, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4281399824, value: 86005760, spec: 17, mnem: 65535, shape: 22, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4290764800, value: 86081536, spec: 18, mnem: 100, shape: 3, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4290764800, value: 94470144, spec: 18, mnem: 100, shape: 3, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86024192, spec: 17, mnem: 101, shape: 23, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86089728, spec: 17, mnem: 102, shape: 23, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86147072, spec: 17, mnem: 101, shape: 24, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86212608, spec: 17, mnem: 102, shape: 24, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86278144, spec: 17, mnem: 103, shape: 25, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86286336, spec: 17, mnem: 103, shape: 25, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86343680, spec: 17, mnem: 103, shape: 25, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86351872, spec: 17, mnem: 103, shape: 25, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86409216, spec: 17, mnem: 103, shape: 25, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86417408, spec: 17, mnem: 103, shape: 25, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86474752, spec: 17, mnem: 104, shape: 25, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86482944, spec: 17, mnem: 104, shape: 25, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86540288, spec: 17, mnem: 105, shape: 1, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86605824, spec: 17, mnem: 106, shape: 1, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86671360, spec: 17, mnem: 105, shape: 26, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 86736896, spec: 17, mnem: 106, shape: 26, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 86933504, spec: 19, mnem: 107, shape: 25, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 86941696, spec: 19, mnem: 107, shape: 25, neq_at: 10, neq_n: 0, sme: 0 },
Enc { mask: 4282368000, value: 86933504, spec: 16, mnem: 65535, shape: 25, neq_at: 10, neq_n: 1, sme: 0 },
Enc { mask: 4282376192, value: 87072768, spec: 17, mnem: 105, shape: 27, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 87138304, spec: 17, mnem: 106, shape: 27, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 603979776, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 603979792, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 603987968, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 603987984, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 604012544, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 604012560, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 604020736, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 604020752, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 603996160, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 603996176, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 604004352, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 604004368, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 604028928, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 604028944, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 604037120, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 604037136, spec: 13, mnem: 108, shape: 28, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 620806144, spec: 16, mnem: 109, shape: 29, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 620806160, spec: 16, mnem: 110, shape: 29, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 625000448, spec: 16, mnem: 111, shape: 29, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 625000464, spec: 16, mnem: 112, shape: 29, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4289774080, value: 629194752, spec: 14, mnem: 65535, shape: 29, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4294951440, value: 622346240, spec: 20, mnem: 113, shape: 30, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4294951440, value: 626540544, spec: 20, mnem: 114, shape: 30, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4286562832, value: 626016272, spec: 19, mnem: 65535, shape: 31, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4294951424, value: 621821952, spec: 19, mnem: 115, shape: 31, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4294951440, value: 626016256, spec: 20, mnem: 116, shape: 31, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4294951424, value: 630210560, spec: 19, mnem: 117, shape: 31, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4294951440, value: 634404864, spec: 20, mnem: 118, shape: 31, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4294951440, value: 621854720, spec: 20, mnem: 65535, shape: 32, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4294951455, value: 626049024, spec: 24, mnem: 119, shape: 32, neq_at: 11, neq_n: 0, sme: 0 },
Enc { mask: 4294951440, value: 626049024, spec: 20, mnem: 65535, shape: 32, neq_at: 11, neq_n: 1, sme: 0 },
Enc { mask: 4290757136, value: 630243328, spec: 19, mnem: 65535, shape: 32, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4294966800, value: 622379008, spec: 24, mnem: 65535, shape: 33, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4294966800, value: 626573312, spec: 24, mnem: 120, shape: 33, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4290772496, value: 630767616, spec: 23, mnem: 65535, shape: 33, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4294967280, value: 622388224, spec: 28, mnem: 121, shape: 34, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4294967280, value: 626582528, spec: 28, mnem: 65535, shape: 34, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4290772976, value: 630776832, spec: 27, mnem: 65535, shape: 34, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4294966800, value: 622391296, spec: 24, mnem: 122, shape: 33, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4294966800, value: 626585600, spec: 24, mnem: 123, shape: 33, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4290772496, value: 630779904, spec: 23, mnem: 65535, shape: 33, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4294967280, value: 622456832, spec: 28, mnem: 122, shape: 34, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4294967280, value: 626651136, spec: 28, mnem: 65535, shape: 34, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4290772976, value: 630845440, spec: 27, mnem: 65535, shape: 34, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4282383376, value: 622387200, spec: 21, mnem: 124, shape: 35, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4282383376, value: 622452736, spec: 21, mnem: 125, shape: 35, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4282382848, value: 622887424, spec: 20, mnem: 126, shape: 36, neq_at: 12, neq_n: 0, sme: 0 },
Enc { mask: 4281924096, value: 622887424, spec: 17, mnem: 65535, shape: 36, neq_at: 12, neq_n: 1, sme: 0 },
Enc { mask: 4282368512, value: 622886912, spec: 17, mnem: 126, shape: 37, neq_at: 13, neq_n: 0, sme: 0 },
Enc { mask: 4282368512, value: 622952448, spec: 17, mnem: 127, shape: 37, neq_at: 13, neq_n: 0, sme: 0 },
Enc { mask: 4282368512, value: 623017984, spec: 17, mnem: 128, shape: 37, neq_at: 13, neq_n: 0, sme: 0 },
Enc { mask: 4282368512, value: 623083520, spec: 17, mnem: 65535, shape: 37, neq_at: 13, neq_n: 0, sme: 0 },
Enc { mask: 4282171904, value: 623149056, spec: 15, mnem: 65535, shape: 37, neq_at: 13, neq_n: 0, sme: 0 },
Enc { mask: 4282185728, value: 623411200, spec: 17, mnem: 65535, shape: 38, neq_at: 13, neq_n: 1, sme: 0 },
Enc { mask: 4282383872, value: 623411200, spec: 21, mnem: 129, shape: 38, neq_at: 14, neq_n: 0, sme: 0 },
Enc { mask: 4282383872, value: 623476736, spec: 21, mnem: 130, shape: 38, neq_at: 14, neq_n: 0, sme: 0 },
Enc { mask: 4282383872, value: 623542272, spec: 21, mnem: 131, shape: 38, neq_at: 14, neq_n: 0, sme: 0 },
Enc { mask: 4282383872, value: 623607808, spec: 21, mnem: 132, shape: 38, neq_at: 14, neq_n: 0, sme: 0 },
Enc { mask: 4282186240, value: 623413760, spec: 18, mnem: 65535, shape: 39, neq_at: 14, neq_n: 0, sme: 0 },
Enc { mask: 4282383872, value: 623413248, spec: 21, mnem: 129, shape: 39, neq_at: 14, neq_n: 0, sme: 0 },
Enc { mask: 4282383872, value: 623414272, spec: 21, mnem: 129, shape: 39, neq_at: 14, neq_n: 0, sme: 0 },
Enc { mask: 4282383872, value: 623478784, spec: 21, mnem: 130, shape: 39, neq_at: 14, neq_n: 0, sme: 0 },
Enc { mask: 4282383872, value: 623479808, spec: 21, mnem: 130, shape: 39, neq_at: 14, neq_n: 0, sme: 0 },
Enc { mask: 4282383872, value: 623544320, spec: 21, mnem: 131, shape: 39, neq_at: 14, neq_n: 0, sme: 0 },
Enc { mask: 4282383872, value: 623545344, spec: 21, mnem: 131, shape: 39, neq_at: 14, neq_n: 0, sme: 0 },
Enc { mask: 4282383872, value: 623609856, spec: 21, mnem: 132, shape: 39, neq_at: 14, neq_n: 0, sme: 0 },
Enc { mask: 4282383872, value: 623610880, spec: 21, mnem: 132, shape: 39, neq_at: 14, neq_n: 0, sme: 0 },
Enc { mask: 4282316800, value: 623673344, spec: 18, mnem: 65535, shape: 38, neq_at: 14, neq_n: 1, sme: 0 },
Enc { mask: 4282383872, value: 623673344, spec: 21, mnem: 133, shape: 38, neq_at: 15, neq_n: 0, sme: 0 },
Enc { mask: 4282383872, value: 623738880, spec: 21, mnem: 134, shape: 38, neq_at: 15, neq_n: 0, sme: 0 },
Enc { mask: 4282316800, value: 623804416, spec: 18, mnem: 65535, shape: 38, neq_at: 15, neq_n: 0, sme: 0 },
Enc { mask: 4282316800, value: 623675392, spec: 18, mnem: 65535, shape: 39, neq_at: 15, neq_n: 1, sme: 0 },
Enc { mask: 4282383872, value: 623675392, spec: 21, mnem: 133, shape: 39, neq_at: 16, neq_n: 0, sme: 0 },
Enc { mask: 4282383872, value: 623740928, spec: 21, mnem: 134, shape: 39, neq_at: 16, neq_n: 0, sme: 0 },
Enc { mask: 4282316800, value: 623806464, spec: 18, mnem: 65535, shape: 39, neq_at: 16, neq_n: 0, sme: 0 },
Enc { mask: 4294966815, value: 623415296, spec: 28, mnem: 135, shape: 40, neq_at: 16, neq_n: 0, sme: 0 },
Enc { mask: 4282383903, value: 623415296, spec: 26, mnem: 65535, shape: 40, neq_at: 16, neq_n: 1, sme: 0 },
Enc { mask: 4294967295, value: 623677440, spec: 32, mnem: 136, shape: 0, neq_at: 17, neq_n: 0, sme: 0 },
Enc { mask: 4282384383, value: 623677440, spec: 30, mnem: 65535, shape: 0, neq_at: 17, neq_n: 1, sme: 0 },
Enc { mask: 4280347664, value: 622854144, spec: 15, mnem: 137, shape: 41, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280347664, value: 622854160, spec: 15, mnem: 138, shape: 41, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280347664, value: 622855168, spec: 15, mnem: 139, shape: 41, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280347664, value: 622855184, spec: 15, mnem: 140, shape: 41, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280347664, value: 622856192, spec: 15, mnem: 141, shape: 41, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280347664, value: 622856208, spec: 15, mnem: 142, shape: 41, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280347664, value: 622857216, spec: 15, mnem: 143, shape: 41, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280347664, value: 622857232, spec: 15, mnem: 144, shape: 41, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4288740367, value: 622862336, spec: 20, mnem: 65535, shape: 42, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4288740383, value: 631250944, spec: 21, mnem: 145, shape: 42, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4288740383, value: 631250960, spec: 21, mnem: 145, shape: 42, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280351760, value: 622866432, spec: 16, mnem: 146, shape: 41, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280351760, value: 622866448, spec: 16, mnem: 147, shape: 41, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282383376, value: 622882832, spec: 21, mnem: 148, shape: 43, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282383888, value: 622883856, spec: 22, mnem: 148, shape: 43, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282383888, value: 622884368, spec: 22, mnem: 65535, shape: 43, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280351761, value: 622874640, spec: 17, mnem: 137, shape: 44, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280351761, value: 622874641, spec: 17, mnem: 138, shape: 44, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280351761, value: 622875664, spec: 17, mnem: 139, shape: 44, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280351761, value: 622875665, spec: 17, mnem: 140, shape: 44, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280351761, value: 622876688, spec: 17, mnem: 141, shape: 44, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280351761, value: 622876689, spec: 17, mnem: 142, shape: 44, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280351761, value: 622877712, spec: 17, mnem: 143, shape: 44, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280351761, value: 622877713, spec: 17, mnem: 144, shape: 44, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280343576, value: 622870544, spec: 16, mnem: 137, shape: 45, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280343576, value: 622870552, spec: 16, mnem: 138, shape: 45, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280343576, value: 622871568, spec: 16, mnem: 139, shape: 45, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280343576, value: 622871576, spec: 16, mnem: 140, shape: 45, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280343576, value: 622872592, spec: 16, mnem: 141, shape: 45, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280343576, value: 622872600, spec: 16, mnem: 142, shape: 45, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280343576, value: 622873616, spec: 16, mnem: 143, shape: 45, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4280343576, value: 622873624, spec: 16, mnem: 144, shape: 45, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282368000, value: 622903296, spec: 16, mnem: 7, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282368000, value: 622968832, spec: 16, mnem: 8, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282368000, value: 623034368, spec: 16, mnem: 65535, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282368000, value: 623099904, spec: 16, mnem: 9, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282368000, value: 623165440, spec: 16, mnem: 149, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282368000, value: 623230976, spec: 16, mnem: 150, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282368000, value: 623296512, spec: 16, mnem: 151, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282368000, value: 623362048, spec: 16, mnem: 152, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282179584, value: 623435776, spec: 15, mnem: 65535, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 623427584, spec: 17, mnem: 12, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 623493120, spec: 17, mnem: 13, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 623558656, spec: 17, mnem: 14, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 623624192, spec: 17, mnem: 15, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282171392, value: 623689728, spec: 14, mnem: 65535, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 623951872, spec: 17, mnem: 18, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 623960064, spec: 17, mnem: 65535, shape: 46, neq_at: 18, neq_n: 0, sme: 0 },
Enc { mask: 4281909248, value: 623951872, spec: 13, mnem: 65535, shape: 46, neq_at: 18, neq_n: 1, sme: 0 },
Enc { mask: 4282368000, value: 624476160, spec: 16, mnem: 0, shape: 47, neq_at: 19, neq_n: 0, sme: 0 },
Enc { mask: 4281974784, value: 624476160, spec: 14, mnem: 65535, shape: 47, neq_at: 19, neq_n: 1, sme: 0 },
Enc { mask: 4282376192, value: 624541696, spec: 17, mnem: 153, shape: 47, neq_at: 20, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 624549888, spec: 17, mnem: 65535, shape: 47, neq_at: 20, neq_n: 0, sme: 0 },
Enc { mask: 4281974784, value: 624541696, spec: 14, mnem: 65535, shape: 47, neq_at: 20, neq_n: 1, sme: 0 },
Enc { mask: 4292933632, value: 1140850688, spec: 16, mnem: 65535, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1145044992, spec: 17, mnem: 154, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1145046016, spec: 17, mnem: 155, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1149239296, spec: 16, mnem: 154, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1149240320, spec: 16, mnem: 155, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140852736, spec: 15, mnem: 156, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140853760, spec: 15, mnem: 157, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280348672, value: 1140858880, spec: 13, mnem: 158, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280348672, value: 1140862976, spec: 13, mnem: 159, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140867072, spec: 15, mnem: 160, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140868096, spec: 15, mnem: 161, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140869120, spec: 15, mnem: 162, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140870144, spec: 15, mnem: 163, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140871168, spec: 15, mnem: 164, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140872192, spec: 15, mnem: 165, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140873216, spec: 15, mnem: 166, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140874240, spec: 15, mnem: 167, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140875264, spec: 15, mnem: 168, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140876288, spec: 15, mnem: 169, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140877312, spec: 15, mnem: 170, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140878336, spec: 15, mnem: 171, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140879360, spec: 15, mnem: 172, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140880384, spec: 15, mnem: 173, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1149270016, spec: 17, mnem: 174, shape: 48, neq_at: 21, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140881408, spec: 15, mnem: 65535, shape: 48, neq_at: 21, neq_n: 1, sme: 0 },
Enc { mask: 4282376192, value: 1141153792, spec: 17, mnem: 175, shape: 49, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141219328, spec: 17, mnem: 176, shape: 49, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1140891648, spec: 17, mnem: 177, shape: 50, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1140957184, spec: 17, mnem: 178, shape: 50, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141022720, spec: 17, mnem: 177, shape: 50, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141088256, spec: 17, mnem: 178, shape: 50, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141415936, spec: 17, mnem: 179, shape: 50, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141481472, spec: 17, mnem: 180, shape: 50, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141547008, spec: 17, mnem: 179, shape: 50, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141612544, spec: 17, mnem: 180, shape: 50, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282048512, value: 1140883456, spec: 15, mnem: 65535, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141014528, spec: 17, mnem: 181, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141080064, spec: 17, mnem: 182, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141276672, spec: 17, mnem: 183, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141342208, spec: 17, mnem: 184, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141407744, spec: 17, mnem: 33, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141473280, spec: 17, mnem: 34, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141538816, spec: 17, mnem: 185, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141604352, spec: 17, mnem: 186, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141669888, spec: 17, mnem: 187, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141735424, spec: 17, mnem: 188, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141800960, spec: 17, mnem: 189, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141866496, spec: 17, mnem: 190, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141932032, spec: 17, mnem: 191, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141997568, spec: 17, mnem: 192, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142063104, spec: 17, mnem: 193, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142128640, spec: 17, mnem: 194, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142194176, spec: 17, mnem: 195, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142259712, spec: 17, mnem: 196, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142325248, spec: 17, mnem: 197, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142390784, spec: 17, mnem: 198, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1141940224, spec: 17, mnem: 199, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142005760, spec: 17, mnem: 200, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282310656, value: 1142071296, spec: 16, mnem: 65535, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142202368, spec: 17, mnem: 201, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142267904, spec: 17, mnem: 202, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142333440, spec: 17, mnem: 203, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142398976, spec: 17, mnem: 204, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142456320, spec: 17, mnem: 149, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142521856, spec: 17, mnem: 150, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142587392, spec: 17, mnem: 151, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142652928, spec: 17, mnem: 152, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142718464, spec: 17, mnem: 205, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142784000, spec: 17, mnem: 206, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142849536, spec: 17, mnem: 207, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1142915072, spec: 17, mnem: 208, shape: 1, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1142947840, spec: 16, mnem: 154, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1142948864, spec: 16, mnem: 155, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1151336448, spec: 17, mnem: 154, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1151337472, spec: 17, mnem: 155, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1155530752, spec: 17, mnem: 154, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1155531776, spec: 17, mnem: 155, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1142949888, spec: 16, mnem: 49, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1142950912, spec: 16, mnem: 50, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1151338496, spec: 17, mnem: 49, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1151339520, spec: 17, mnem: 50, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1155532800, spec: 17, mnem: 49, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1155533824, spec: 17, mnem: 50, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1142951936, spec: 16, mnem: 172, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1142952960, spec: 16, mnem: 173, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1151340544, spec: 17, mnem: 172, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1151341568, spec: 17, mnem: 173, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1155534848, spec: 17, mnem: 172, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1155535872, spec: 17, mnem: 173, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1151342592, spec: 17, mnem: 174, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1151343616, spec: 17, mnem: 209, shape: 51, neq_at: 22, neq_n: 0, sme: 0 },
Enc { mask: 4280350720, value: 1142953984, spec: 14, mnem: 65535, shape: 51, neq_at: 22, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 1142956032, spec: 13, mnem: 65535, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151344640, spec: 16, mnem: 168, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151345664, spec: 16, mnem: 169, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151348736, spec: 16, mnem: 170, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151349760, spec: 16, mnem: 171, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155538944, spec: 16, mnem: 168, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155539968, spec: 16, mnem: 169, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155543040, spec: 16, mnem: 170, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155544064, spec: 16, mnem: 171, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4288737280, value: 1142964224, spec: 14, mnem: 65535, shape: 51, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1151352832, spec: 15, mnem: 210, shape: 51, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1155547136, spec: 15, mnem: 210, shape: 51, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4288737280, value: 1142972416, spec: 14, mnem: 65535, shape: 51, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1151361024, spec: 15, mnem: 158, shape: 51, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1155555328, spec: 15, mnem: 158, shape: 51, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4288737280, value: 1142976512, spec: 14, mnem: 65535, shape: 51, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1151365120, spec: 15, mnem: 159, shape: 51, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1155559424, spec: 15, mnem: 159, shape: 51, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4288724992, value: 1142980608, spec: 12, mnem: 65535, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151369216, spec: 16, mnem: 160, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151370240, spec: 16, mnem: 161, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151373312, spec: 16, mnem: 162, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151374336, spec: 16, mnem: 163, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151377408, spec: 16, mnem: 164, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151378432, spec: 16, mnem: 165, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151381504, spec: 16, mnem: 166, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151382528, spec: 16, mnem: 167, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155563520, spec: 16, mnem: 160, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155564544, spec: 16, mnem: 161, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155567616, spec: 16, mnem: 162, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155568640, spec: 16, mnem: 163, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155571712, spec: 16, mnem: 164, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155572736, spec: 16, mnem: 165, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155575808, spec: 16, mnem: 166, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155576832, spec: 16, mnem: 167, shape: 52, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 1142996992, spec: 13, mnem: 65535, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151385600, spec: 16, mnem: 211, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151386624, spec: 16, mnem: 212, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151389696, spec: 16, mnem: 213, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151390720, spec: 16, mnem: 214, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155579904, spec: 16, mnem: 211, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155580928, spec: 16, mnem: 212, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155584000, spec: 16, mnem: 213, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155585024, spec: 16, mnem: 214, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4288737280, value: 1143005184, spec: 14, mnem: 65535, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151393792, spec: 16, mnem: 215, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1151394816, spec: 16, mnem: 216, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155588096, spec: 16, mnem: 215, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1155589120, spec: 16, mnem: 216, shape: 53, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1143009280, spec: 16, mnem: 66, shape: 20, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1143010304, spec: 16, mnem: 67, shape: 20, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1151397888, spec: 17, mnem: 66, shape: 20, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1151398912, spec: 17, mnem: 67, shape: 20, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1155592192, spec: 17, mnem: 66, shape: 20, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1155593216, spec: 17, mnem: 67, shape: 20, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1143011328, spec: 16, mnem: 18, shape: 20, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1151399936, spec: 17, mnem: 18, shape: 20, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1155594240, spec: 17, mnem: 18, shape: 20, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157627904, spec: 15, mnem: 217, shape: 54, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157628928, spec: 15, mnem: 218, shape: 54, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157629952, spec: 15, mnem: 219, shape: 54, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157630976, spec: 15, mnem: 220, shape: 54, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157632000, spec: 15, mnem: 221, shape: 54, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157633024, spec: 15, mnem: 222, shape: 54, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157634048, spec: 15, mnem: 223, shape: 54, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157635072, spec: 15, mnem: 224, shape: 54, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280348672, value: 1157636096, spec: 13, mnem: 65535, shape: 54, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157640192, spec: 15, mnem: 225, shape: 54, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157641216, spec: 15, mnem: 226, shape: 54, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157642240, spec: 15, mnem: 227, shape: 54, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157643264, spec: 15, mnem: 228, shape: 54, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157644288, spec: 15, mnem: 229, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157645312, spec: 15, mnem: 230, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157646336, spec: 15, mnem: 231, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157647360, spec: 15, mnem: 232, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157648384, spec: 15, mnem: 233, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157649408, spec: 15, mnem: 234, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157650432, spec: 15, mnem: 235, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157651456, spec: 15, mnem: 236, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157652480, spec: 15, mnem: 215, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157653504, spec: 15, mnem: 216, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157656576, spec: 15, mnem: 211, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157657600, spec: 15, mnem: 212, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157658624, spec: 15, mnem: 213, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157659648, spec: 15, mnem: 214, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1157654528, spec: 17, mnem: 237, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1157655552, spec: 17, mnem: 238, shape: 10, neq_at: 23, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157654528, spec: 15, mnem: 237, shape: 10, neq_at: 23, neq_n: 1, sme: 0 },
Enc { mask: 4280351744, value: 1157655552, spec: 15, mnem: 238, shape: 10, neq_at: 24, neq_n: 1, sme: 0 },
Enc { mask: 4288740352, value: 1157668864, spec: 16, mnem: 239, shape: 11, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1157669888, spec: 16, mnem: 240, shape: 11, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1157670912, spec: 16, mnem: 241, shape: 11, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1157671936, spec: 16, mnem: 242, shape: 11, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157660672, spec: 15, mnem: 243, shape: 10, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157661696, spec: 15, mnem: 65535, shape: 10, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157662720, spec: 15, mnem: 244, shape: 10, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157663744, spec: 15, mnem: 245, shape: 10, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157664768, spec: 15, mnem: 246, shape: 10, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157665792, spec: 15, mnem: 247, shape: 10, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1157666816, spec: 17, mnem: 248, shape: 6, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1161861120, spec: 17, mnem: 65535, shape: 6, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1166055424, spec: 17, mnem: 249, shape: 6, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1170249728, spec: 17, mnem: 250, shape: 6, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157672960, spec: 15, mnem: 251, shape: 10, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157673984, spec: 15, mnem: 252, shape: 10, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157675008, spec: 15, mnem: 253, shape: 10, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157676032, spec: 15, mnem: 65535, shape: 10, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4282382336, value: 1157683200, spec: 19, mnem: 254, shape: 55, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4282382336, value: 1157748736, spec: 19, mnem: 255, shape: 55, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157677056, spec: 15, mnem: 256, shape: 48, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157678080, spec: 15, mnem: 257, shape: 48, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157679104, spec: 15, mnem: 258, shape: 48, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157680128, spec: 15, mnem: 259, shape: 48, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1157681152, spec: 16, mnem: 260, shape: 48, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1157682176, spec: 16, mnem: 261, shape: 48, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1166069760, spec: 16, mnem: 262, shape: 48, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1166070784, spec: 16, mnem: 263, shape: 48, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157685248, spec: 15, mnem: 264, shape: 56, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157686272, spec: 15, mnem: 265, shape: 56, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157687296, spec: 15, mnem: 266, shape: 56, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157688320, spec: 15, mnem: 267, shape: 56, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157689344, spec: 15, mnem: 268, shape: 11, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157690368, spec: 15, mnem: 269, shape: 11, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157691392, spec: 15, mnem: 270, shape: 48, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1157692416, spec: 15, mnem: 271, shape: 48, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4289199104, value: 1159741440, spec: 19, mnem: 272, shape: 12, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4289199104, value: 1159742464, spec: 19, mnem: 273, shape: 12, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4289199104, value: 1159743488, spec: 19, mnem: 274, shape: 12, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4289199104, value: 1159744512, spec: 19, mnem: 275, shape: 12, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4289199104, value: 1159745536, spec: 19, mnem: 276, shape: 12, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4289199104, value: 1159746560, spec: 19, mnem: 277, shape: 12, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4289198080, value: 1159747584, spec: 18, mnem: 65535, shape: 12, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4294966304, value: 1160855552, spec: 23, mnem: 278, shape: 57, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4294966304, value: 1160857600, spec: 23, mnem: 279, shape: 57, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4294966304, value: 1160859648, spec: 23, mnem: 280, shape: 57, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4294966304, value: 1160861696, spec: 23, mnem: 65535, shape: 57, neq_at: 25, neq_n: 0, sme: 0 },
Enc { mask: 4293387296, value: 1159806976, spec: 19, mnem: 65535, shape: 57, neq_at: 25, neq_n: 1, sme: 0 },
Enc { mask: 4293387296, value: 1164001280, spec: 19, mnem: 65535, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159725056, spec: 16, mnem: 281, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159726080, spec: 16, mnem: 282, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159727104, spec: 16, mnem: 283, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159728128, spec: 16, mnem: 284, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159729152, spec: 16, mnem: 285, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159730176, spec: 16, mnem: 286, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159731200, spec: 16, mnem: 287, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159732224, spec: 16, mnem: 288, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159733248, spec: 16, mnem: 289, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159734272, spec: 16, mnem: 290, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159735296, spec: 16, mnem: 291, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159736320, spec: 16, mnem: 292, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159737344, spec: 16, mnem: 293, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159738368, spec: 16, mnem: 294, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159739392, spec: 16, mnem: 295, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1159740416, spec: 16, mnem: 296, shape: 11, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4292934688, value: 1168113664, spec: 18, mnem: 297, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4292934688, value: 1168117760, spec: 18, mnem: 298, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4292934688, value: 1168121856, spec: 18, mnem: 299, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4292934688, value: 1168125952, spec: 18, mnem: 65535, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4293458976, value: 1168644096, spec: 19, mnem: 65535, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4294495264, value: 1168115712, spec: 18, mnem: 65535, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4294507552, value: 1168640000, spec: 20, mnem: 300, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4294507552, value: 1168648192, spec: 20, mnem: 301, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4294507552, value: 1168652288, spec: 20, mnem: 302, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4293983264, value: 1169164288, spec: 19, mnem: 300, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4293983264, value: 1169172480, spec: 19, mnem: 301, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4293983264, value: 1169176576, spec: 19, mnem: 302, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4294507552, value: 1169168384, spec: 20, mnem: 65535, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4292920352, value: 1172307968, spec: 15, mnem: 65535, shape: 57, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1159749632, spec: 15, mnem: 303, shape: 10, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1159750656, spec: 15, mnem: 304, shape: 10, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1159751680, spec: 15, mnem: 305, shape: 10, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1159752704, spec: 15, mnem: 306, shape: 10, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1159753728, spec: 15, mnem: 307, shape: 10, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1159754752, spec: 15, mnem: 308, shape: 10, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1159755776, spec: 15, mnem: 309, shape: 10, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1159756800, spec: 15, mnem: 310, shape: 10, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1159771136, spec: 15, mnem: 311, shape: 58, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1159773184, spec: 15, mnem: 311, shape: 58, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4294967264, value: 1159782400, spec: 27, mnem: 312, shape: 59, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4294967264, value: 1159783424, spec: 27, mnem: 313, shape: 59, neq_at: 26, neq_n: 0, sme: 0 },
Enc { mask: 4282383328, value: 1159782400, spec: 24, mnem: 65535, shape: 59, neq_at: 26, neq_n: 1, sme: 0 },
Enc { mask: 4294966272, value: 1159913472, spec: 22, mnem: 314, shape: 55, neq_at: 27, neq_n: 0, sme: 0 },
Enc { mask: 4294966272, value: 1159914496, spec: 22, mnem: 315, shape: 55, neq_at: 27, neq_n: 0, sme: 0 },
Enc { mask: 4294966272, value: 1159979008, spec: 22, mnem: 316, shape: 55, neq_at: 27, neq_n: 0, sme: 0 },
Enc { mask: 4294966272, value: 1159980032, spec: 22, mnem: 65535, shape: 55, neq_at: 27, neq_n: 0, sme: 0 },
Enc { mask: 4282316800, value: 1159913472, spec: 18, mnem: 65535, shape: 55, neq_at: 27, neq_n: 1, sme: 0 },
Enc { mask: 4293326849, value: 1159915521, spec: 19, mnem: 65535, shape: 60, neq_at: 28, neq_n: 0, sme: 0 },
Enc { mask: 4293393409, value: 1159915520, spec: 21, mnem: 314, shape: 60, neq_at: 28, neq_n: 0, sme: 0 },
Enc { mask: 4293393409, value: 1159916544, spec: 21, mnem: 315, shape: 60, neq_at: 28, neq_n: 0, sme: 0 },
Enc { mask: 4293393409, value: 1159981056, spec: 21, mnem: 317, shape: 60, neq_at: 28, neq_n: 0, sme: 0 },
Enc { mask: 4293393409, value: 1159982080, spec: 21, mnem: 318, shape: 60, neq_at: 28, neq_n: 0, sme: 0 },
Enc { mask: 4280743936, value: 1159915520, spec: 16, mnem: 65535, shape: 60, neq_at: 28, neq_n: 1, sme: 0 },
Enc { mask: 4293326848, value: 1160177664, spec: 18, mnem: 65535, shape: 61, neq_at: 29, neq_n: 1, sme: 0 },
Enc { mask: 4293393411, value: 1160177664, spec: 22, mnem: 314, shape: 61, neq_at: 30, neq_n: 0, sme: 0 },
Enc { mask: 4293393411, value: 1160178688, spec: 22, mnem: 315, shape: 61, neq_at: 30, neq_n: 0, sme: 0 },
Enc { mask: 4293393411, value: 1160243200, spec: 22, mnem: 317, shape: 61, neq_at: 30, neq_n: 0, sme: 0 },
Enc { mask: 4293393411, value: 1160244224, spec: 22, mnem: 318, shape: 61, neq_at: 30, neq_n: 0, sme: 0 },
Enc { mask: 4280743936, value: 1160177664, spec: 16, mnem: 65535, shape: 61, neq_at: 30, neq_n: 1, sme: 0 },
Enc { mask: 4292934656, value: 1159786496, spec: 17, mnem: 319, shape: 10, neq_at: 31, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1159787520, spec: 17, mnem: 320, shape: 10, neq_at: 31, neq_n: 0, sme: 0 },
Enc { mask: 4280350720, value: 1159786496, spec: 14, mnem: 65535, shape: 10, neq_at: 31, neq_n: 1, sme: 0 },
Enc { mask: 4292934657, value: 1159788544, spec: 18, mnem: 321, shape: 62, neq_at: 32, neq_n: 0, sme: 0 },
Enc { mask: 4280351745, value: 1159788544, spec: 16, mnem: 65535, shape: 62, neq_at: 32, neq_n: 1, sme: 0 },
Enc { mask: 4292934657, value: 1159789568, spec: 18, mnem: 322, shape: 63, neq_at: 33, neq_n: 0, sme: 0 },
Enc { mask: 4280351745, value: 1159789568, spec: 16, mnem: 65535, shape: 63, neq_at: 33, neq_n: 1, sme: 0 },
Enc { mask: 4292934656, value: 1679853568, spec: 17, mnem: 323, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1679857664, spec: 17, mnem: 324, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1679861760, spec: 17, mnem: 325, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1679865856, spec: 17, mnem: 326, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1688242176, spec: 17, mnem: 327, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1688246272, spec: 17, mnem: 328, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679327232, spec: 17, mnem: 329, shape: 3, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679335424, spec: 17, mnem: 329, shape: 3, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679343616, spec: 17, mnem: 329, shape: 3, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679351808, spec: 17, mnem: 329, shape: 3, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679392768, spec: 17, mnem: 329, shape: 3, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679400960, spec: 17, mnem: 65535, shape: 3, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679409152, spec: 17, mnem: 329, shape: 3, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679417344, spec: 17, mnem: 329, shape: 3, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4286570496, value: 1679482880, spec: 18, mnem: 65535, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294950912, value: 1679458304, spec: 18, mnem: 65535, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1679474688, spec: 19, mnem: 330, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294934528, value: 1683652608, spec: 17, mnem: 65535, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1687846912, spec: 19, mnem: 331, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1687855104, spec: 19, mnem: 331, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1687863296, spec: 19, mnem: 332, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692041216, spec: 19, mnem: 331, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692049408, spec: 19, mnem: 331, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692057600, spec: 19, mnem: 331, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692065792, spec: 19, mnem: 331, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679523840, spec: 17, mnem: 333, shape: 3, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679532032, spec: 17, mnem: 334, shape: 3, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282368000, value: 1679540224, spec: 16, mnem: 65535, shape: 3, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294942720, value: 1679589376, spec: 18, mnem: 335, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294942720, value: 1679597568, spec: 18, mnem: 336, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294942720, value: 1679654912, spec: 18, mnem: 337, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294942720, value: 1679663104, spec: 18, mnem: 338, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294950912, value: 1683783680, spec: 18, mnem: 65535, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1683800064, spec: 19, mnem: 339, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1683808256, spec: 19, mnem: 340, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1683849216, spec: 19, mnem: 339, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1683857408, spec: 19, mnem: 340, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1683865600, spec: 19, mnem: 339, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1683873792, spec: 19, mnem: 340, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294934528, value: 1687977984, spec: 17, mnem: 65535, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1688043520, spec: 19, mnem: 339, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1688051712, spec: 19, mnem: 340, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294950912, value: 1688059904, spec: 18, mnem: 65535, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692172288, spec: 19, mnem: 339, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692180480, spec: 19, mnem: 340, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294950912, value: 1692188672, spec: 18, mnem: 65535, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692237824, spec: 19, mnem: 339, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692246016, spec: 19, mnem: 340, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692254208, spec: 19, mnem: 339, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692262400, spec: 19, mnem: 340, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294934528, value: 1679720448, spec: 17, mnem: 341, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294934528, value: 1679785984, spec: 17, mnem: 65535, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294950912, value: 1683914752, spec: 18, mnem: 65535, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1683931136, spec: 19, mnem: 342, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1683939328, spec: 19, mnem: 343, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1683980288, spec: 19, mnem: 342, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1683988480, spec: 19, mnem: 343, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1683996672, spec: 19, mnem: 342, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1684004864, spec: 19, mnem: 343, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294934528, value: 1688109056, spec: 17, mnem: 65535, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1688174592, spec: 19, mnem: 342, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1688182784, spec: 19, mnem: 343, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294950912, value: 1688190976, spec: 18, mnem: 65535, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692303360, spec: 19, mnem: 342, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692311552, spec: 19, mnem: 343, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294950912, value: 1692319744, spec: 18, mnem: 65535, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692368896, spec: 19, mnem: 342, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692377088, spec: 19, mnem: 343, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692385280, spec: 19, mnem: 342, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1692393472, spec: 19, mnem: 343, shape: 65, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1679836160, spec: 16, mnem: 344, shape: 66, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1679835136, spec: 17, mnem: 344, shape: 66, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1679837184, spec: 17, mnem: 65535, shape: 66, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1684029440, spec: 17, mnem: 345, shape: 66, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1684030464, spec: 17, mnem: 344, shape: 66, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292933632, value: 1684031488, spec: 16, mnem: 65535, shape: 66, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1688223744, spec: 16, mnem: 327, shape: 67, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1688224768, spec: 16, mnem: 328, shape: 67, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1688231936, spec: 16, mnem: 346, shape: 67, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1688232960, spec: 16, mnem: 347, shape: 67, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1692418048, spec: 16, mnem: 348, shape: 67, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1692419072, spec: 16, mnem: 349, shape: 67, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1692426240, spec: 16, mnem: 350, shape: 67, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292932608, value: 1692427264, spec: 16, mnem: 351, shape: 67, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1679851520, spec: 17, mnem: 344, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1679852544, spec: 17, mnem: 344, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1684045824, spec: 17, mnem: 345, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1684046848, spec: 17, mnem: 344, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1688240128, spec: 17, mnem: 327, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1688241152, spec: 17, mnem: 328, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1688248320, spec: 17, mnem: 346, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1688249344, spec: 17, mnem: 347, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1692434432, spec: 17, mnem: 348, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1692435456, spec: 17, mnem: 349, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1692442624, spec: 17, mnem: 350, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1692443648, spec: 17, mnem: 351, shape: 64, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294963232, value: 1695166496, spec: 21, mnem: 65535, shape: 0, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4294963200, value: 1695232000, spec: 20, mnem: 65535, shape: 0, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282382368, value: 1695363104, spec: 20, mnem: 65535, shape: 0, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282382336, value: 1695365120, spec: 19, mnem: 65535, shape: 0, neq_at: 34, neq_n: 0, sme: 0 },
Enc { mask: 4282183680, value: 1695035392, spec: 16, mnem: 65535, shape: 0, neq_at: 34, neq_n: 1, sme: 0 },
Enc { mask: 4294966272, value: 1695035392, spec: 22, mnem: 352, shape: 12, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4294966272, value: 1695036416, spec: 22, mnem: 352, shape: 12, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4294966272, value: 1695037440, spec: 22, mnem: 353, shape: 12, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4294966272, value: 1695038464, spec: 22, mnem: 353, shape: 12, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4294966272, value: 1695100928, spec: 22, mnem: 354, shape: 12, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4294966272, value: 1695101952, spec: 22, mnem: 354, shape: 12, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4294966272, value: 1695102976, spec: 22, mnem: 355, shape: 12, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4294966272, value: 1695104000, spec: 22, mnem: 355, shape: 12, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4294966304, value: 1695166464, spec: 23, mnem: 356, shape: 57, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4294966304, value: 1695167488, spec: 23, mnem: 357, shape: 57, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4294966304, value: 1695168512, spec: 23, mnem: 358, shape: 57, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4294966304, value: 1695169536, spec: 23, mnem: 359, shape: 57, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282383360, value: 1695297536, spec: 20, mnem: 339, shape: 20, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282383360, value: 1695298560, spec: 20, mnem: 340, shape: 20, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282383360, value: 1695299584, spec: 20, mnem: 360, shape: 20, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282383360, value: 1695300608, spec: 20, mnem: 361, shape: 20, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282383392, value: 1695363072, spec: 21, mnem: 362, shape: 68, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282383392, value: 1695364096, spec: 21, mnem: 363, shape: 68, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282383360, value: 1695428608, spec: 20, mnem: 364, shape: 20, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282383360, value: 1695494144, spec: 20, mnem: 365, shape: 20, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282376208, value: 1695555584, spec: 18, mnem: 366, shape: 69, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282376208, value: 1695555600, spec: 18, mnem: 366, shape: 69, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282376208, value: 1695621120, spec: 18, mnem: 366, shape: 69, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282376208, value: 1695621136, spec: 18, mnem: 366, shape: 69, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282310672, value: 1695686672, spec: 17, mnem: 65535, shape: 69, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282376208, value: 1695686656, spec: 18, mnem: 366, shape: 69, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282376208, value: 1695752192, spec: 18, mnem: 366, shape: 69, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1696079872, spec: 17, mnem: 367, shape: 26, neq_at: 35, neq_n: 0, sme: 0 },
Enc { mask: 4282179584, value: 1696079872, spec: 15, mnem: 65535, shape: 26, neq_at: 35, neq_n: 1, sme: 0 },
Enc { mask: 4282376192, value: 1694728192, spec: 17, mnem: 368, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1695055872, spec: 17, mnem: 369, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1695186944, spec: 17, mnem: 370, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1695252480, spec: 17, mnem: 65535, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1695318016, spec: 17, mnem: 371, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1695383552, spec: 17, mnem: 372, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1695449088, spec: 17, mnem: 373, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1695514624, spec: 17, mnem: 374, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1694531584, spec: 19, mnem: 375, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1694597120, spec: 19, mnem: 376, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1694662656, spec: 19, mnem: 377, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1694793728, spec: 19, mnem: 378, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1694859264, spec: 19, mnem: 379, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1694924800, spec: 19, mnem: 380, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1694990336, spec: 19, mnem: 381, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1695121408, spec: 19, mnem: 382, shape: 1, neq_at: 36, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694531584, spec: 17, mnem: 383, shape: 1, neq_at: 36, neq_n: 1, sme: 0 },
Enc { mask: 4282376192, value: 1694597120, spec: 17, mnem: 384, shape: 1, neq_at: 37, neq_n: 1, sme: 0 },
Enc { mask: 4282376192, value: 1694662656, spec: 17, mnem: 385, shape: 1, neq_at: 38, neq_n: 1, sme: 0 },
Enc { mask: 4282376192, value: 1694793728, spec: 17, mnem: 386, shape: 1, neq_at: 39, neq_n: 1, sme: 0 },
Enc { mask: 4282376192, value: 1694859264, spec: 17, mnem: 387, shape: 1, neq_at: 40, neq_n: 1, sme: 0 },
Enc { mask: 4282376192, value: 1694924800, spec: 17, mnem: 388, shape: 1, neq_at: 41, neq_n: 1, sme: 0 },
Enc { mask: 4282376192, value: 1694990336, spec: 17, mnem: 389, shape: 1, neq_at: 42, neq_n: 1, sme: 0 },
Enc { mask: 4282376192, value: 1695121408, spec: 17, mnem: 390, shape: 1, neq_at: 43, neq_n: 1, sme: 0 },
Enc { mask: 4282377152, value: 1696104448, spec: 21, mnem: 383, shape: 70, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282377152, value: 1696169984, spec: 21, mnem: 384, shape: 70, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282377152, value: 1696235520, spec: 21, mnem: 385, shape: 70, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282377152, value: 1696301056, spec: 21, mnem: 368, shape: 70, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282377152, value: 1696366592, spec: 21, mnem: 386, shape: 70, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282377152, value: 1696432128, spec: 21, mnem: 387, shape: 70, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282377152, value: 1696497664, spec: 21, mnem: 388, shape: 70, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282377152, value: 1696563200, spec: 21, mnem: 389, shape: 70, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694539776, spec: 17, mnem: 329, shape: 3, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694605312, spec: 17, mnem: 329, shape: 3, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694670848, spec: 17, mnem: 329, shape: 3, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694736384, spec: 17, mnem: 329, shape: 3, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694801920, spec: 17, mnem: 329, shape: 3, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694867456, spec: 17, mnem: 65535, shape: 3, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694932992, spec: 17, mnem: 329, shape: 3, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694998528, spec: 17, mnem: 329, shape: 3, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4286570496, value: 1695260672, spec: 18, mnem: 65535, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294893568, value: 1695064064, spec: 18, mnem: 65535, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1695195136, spec: 19, mnem: 330, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294762496, value: 1699258368, spec: 17, mnem: 65535, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1703452672, spec: 19, mnem: 331, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1703518208, spec: 19, mnem: 331, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1703583744, spec: 19, mnem: 332, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1707646976, spec: 19, mnem: 331, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1707712512, spec: 19, mnem: 331, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1707778048, spec: 19, mnem: 331, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1707843584, spec: 19, mnem: 331, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1695326208, spec: 17, mnem: 333, shape: 3, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1695391744, spec: 17, mnem: 334, shape: 3, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4282310656, value: 1695457280, spec: 16, mnem: 65535, shape: 3, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294828032, value: 1695588352, spec: 18, mnem: 335, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294828032, value: 1695653888, spec: 18, mnem: 336, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294828032, value: 1695850496, spec: 18, mnem: 337, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294828032, value: 1695916032, spec: 18, mnem: 338, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294893568, value: 1699782656, spec: 18, mnem: 65535, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1699913728, spec: 19, mnem: 339, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1699979264, spec: 19, mnem: 340, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1700044800, spec: 19, mnem: 339, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1700110336, spec: 19, mnem: 340, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1700175872, spec: 19, mnem: 339, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1700241408, spec: 19, mnem: 340, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1704239104, spec: 19, mnem: 339, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1704304640, spec: 19, mnem: 340, shape: 65, neq_at: 44, neq_n: 0, sme: 0 },
Enc { mask: 4294500352, value: 1703976960, spec: 16, mnem: 65535, shape: 65, neq_at: 44, neq_n: 1, sme: 0 },
Enc { mask: 4294959104, value: 1708171264, spec: 19, mnem: 339, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1708236800, spec: 19, mnem: 340, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294893568, value: 1708302336, spec: 18, mnem: 65535, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1708433408, spec: 19, mnem: 339, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1708498944, spec: 19, mnem: 340, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1708564480, spec: 19, mnem: 339, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1708630016, spec: 19, mnem: 340, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294565888, value: 1696112640, spec: 17, mnem: 341, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294565888, value: 1696178176, spec: 17, mnem: 65535, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294893568, value: 1700306944, spec: 18, mnem: 65535, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1700438016, spec: 19, mnem: 342, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1700503552, spec: 19, mnem: 343, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1700569088, spec: 19, mnem: 342, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1700634624, spec: 19, mnem: 343, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1700700160, spec: 19, mnem: 342, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1700765696, spec: 19, mnem: 343, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1704763392, spec: 19, mnem: 342, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1704828928, spec: 19, mnem: 343, shape: 65, neq_at: 45, neq_n: 0, sme: 0 },
Enc { mask: 4294500352, value: 1704501248, spec: 16, mnem: 65535, shape: 65, neq_at: 45, neq_n: 1, sme: 0 },
Enc { mask: 4294959104, value: 1708695552, spec: 19, mnem: 342, shape: 65, neq_at: 46, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1708761088, spec: 19, mnem: 343, shape: 65, neq_at: 46, neq_n: 0, sme: 0 },
Enc { mask: 4294893568, value: 1708826624, spec: 18, mnem: 65535, shape: 65, neq_at: 46, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1708957696, spec: 19, mnem: 342, shape: 65, neq_at: 46, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1709023232, spec: 19, mnem: 343, shape: 65, neq_at: 46, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1709088768, spec: 19, mnem: 342, shape: 65, neq_at: 46, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1709154304, spec: 19, mnem: 343, shape: 65, neq_at: 46, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 1696595968, spec: 14, mnem: 391, shape: 4, neq_at: 46, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 1696604160, spec: 14, mnem: 392, shape: 4, neq_at: 46, neq_n: 0, sme: 0 },
Enc { mask: 4292919296, value: 1696612352, spec: 13, mnem: 65535, shape: 4, neq_at: 46, neq_n: 0, sme: 0 },
Enc { mask: 4280344576, value: 1696595968, spec: 12, mnem: 393, shape: 4, neq_at: 46, neq_n: 1, sme: 0 },
Enc { mask: 4280344576, value: 1696604160, spec: 12, mnem: 394, shape: 4, neq_at: 47, neq_n: 1, sme: 0 },
Enc { mask: 4280344576, value: 1696612352, spec: 12, mnem: 395, shape: 4, neq_at: 48, neq_n: 1, sme: 0 },
Enc { mask: 4280344576, value: 1696620544, spec: 12, mnem: 396, shape: 4, neq_at: 49, neq_n: 1, sme: 0 },
Enc { mask: 4280344576, value: 1696628736, spec: 12, mnem: 397, shape: 71, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4280344576, value: 1696636928, spec: 12, mnem: 398, shape: 71, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4280344576, value: 1696645120, spec: 12, mnem: 399, shape: 71, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4280344576, value: 1696653312, spec: 12, mnem: 400, shape: 71, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4288708624, value: 2216689680, spec: 12, mnem: 65535, shape: 0, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4290830352, value: 2239758336, spec: 14, mnem: 401, shape: 0, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4290830352, value: 2239758352, spec: 14, mnem: 65535, shape: 0, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2239774720, spec: 13, mnem: 401, shape: 0, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4290813952, value: 2239766528, spec: 12, mnem: 65535, shape: 0, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4290805776, value: 2243952656, spec: 12, mnem: 65535, shape: 0, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4267753488, value: 2214641680, spec: 12, mnem: 65535, shape: 0, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4288733200, value: 2216689664, spec: 14, mnem: 402, shape: 72, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4288733200, value: 2216697856, spec: 14, mnem: 403, shape: 72, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4288733200, value: 2216706048, spec: 14, mnem: 404, shape: 72, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4288733200, value: 2216714240, spec: 14, mnem: 405, shape: 72, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 2225078272, spec: 13, mnem: 406, shape: 73, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 2225086464, spec: 13, mnem: 407, shape: 73, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 2225094656, spec: 13, mnem: 408, shape: 73, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 2225102848, spec: 13, mnem: 409, shape: 73, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4288724992, value: 2233466880, spec: 12, mnem: 65535, shape: 73, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 2233483264, spec: 13, mnem: 410, shape: 73, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 2233491456, spec: 13, mnem: 411, shape: 73, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4290830352, value: 2243952640, spec: 14, mnem: 402, shape: 74, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4290830352, value: 2243960832, spec: 14, mnem: 403, shape: 74, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4290830352, value: 2243969024, spec: 14, mnem: 404, shape: 74, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4290830352, value: 2243977216, spec: 14, mnem: 405, shape: 74, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2214625280, spec: 14, mnem: 412, shape: 75, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2214633472, spec: 14, mnem: 413, shape: 75, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2223013888, spec: 14, mnem: 414, shape: 75, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2223022080, spec: 14, mnem: 415, shape: 75, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2231402496, spec: 14, mnem: 65535, shape: 75, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2231410688, spec: 14, mnem: 416, shape: 75, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4292919296, value: 2239791104, spec: 13, mnem: 65535, shape: 75, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4269793296, value: 2216673280, spec: 18, mnem: 65535, shape: 76, neq_at: 50, neq_n: 0, sme: 0 },
Enc { mask: 4292927504, value: 2214641664, spec: 15, mnem: 402, shape: 76, neq_at: 50, neq_n: 1, sme: 0 },
Enc { mask: 4292927504, value: 2223030272, spec: 15, mnem: 403, shape: 76, neq_at: 51, neq_n: 1, sme: 0 },
Enc { mask: 4292927504, value: 2231418880, spec: 15, mnem: 404, shape: 76, neq_at: 52, neq_n: 1, sme: 0 },
Enc { mask: 4292927504, value: 2239807488, spec: 15, mnem: 405, shape: 76, neq_at: 53, neq_n: 1, sme: 0 },
Enc { mask: 4292927504, value: 2214649856, spec: 15, mnem: 402, shape: 77, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292927504, value: 2223038464, spec: 15, mnem: 403, shape: 77, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292927504, value: 2231427072, spec: 15, mnem: 404, shape: 77, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292927504, value: 2239815680, spec: 15, mnem: 405, shape: 77, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2216722432, spec: 14, mnem: 417, shape: 78, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2216730624, spec: 14, mnem: 418, shape: 78, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2216738816, spec: 14, mnem: 419, shape: 78, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2216747008, spec: 14, mnem: 420, shape: 78, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2225111040, spec: 14, mnem: 406, shape: 78, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2225119232, spec: 14, mnem: 407, shape: 78, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2225127424, spec: 14, mnem: 408, shape: 78, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2225135616, spec: 14, mnem: 409, shape: 78, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292919296, value: 2233499648, spec: 13, mnem: 65535, shape: 78, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2233516032, spec: 14, mnem: 410, shape: 78, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2233524224, spec: 14, mnem: 411, shape: 78, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4292902912, value: 2241888256, spec: 12, mnem: 65535, shape: 78, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2218819584, spec: 13, mnem: 421, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2218827776, spec: 13, mnem: 421, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2218835968, spec: 13, mnem: 421, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2218844160, spec: 13, mnem: 421, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2227208192, spec: 13, mnem: 422, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2227216384, spec: 13, mnem: 423, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2227224576, spec: 13, mnem: 423, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2227232768, spec: 13, mnem: 423, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2235596800, spec: 13, mnem: 424, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2235604992, spec: 13, mnem: 424, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2235613184, spec: 13, mnem: 425, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2235621376, spec: 13, mnem: 425, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2243985408, spec: 13, mnem: 426, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2243993600, spec: 13, mnem: 426, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2244001792, spec: 13, mnem: 426, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4290830336, value: 2244009984, spec: 13, mnem: 427, shape: 79, neq_at: 54, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 2214592512, spec: 13, mnem: 417, shape: 73, neq_at: 54, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 2214600704, spec: 13, mnem: 418, shape: 73, neq_at: 55, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 2214608896, spec: 13, mnem: 419, shape: 73, neq_at: 56, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 2214617088, spec: 13, mnem: 420, shape: 73, neq_at: 57, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 2222981120, spec: 13, mnem: 406, shape: 73, neq_at: 58, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 2222989312, spec: 13, mnem: 407, shape: 73, neq_at: 59, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 2222997504, spec: 13, mnem: 408, shape: 73, neq_at: 60, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 2223005696, spec: 13, mnem: 409, shape: 73, neq_at: 61, neq_n: 1, sme: 0 },
Enc { mask: 4288724992, value: 2231369728, spec: 12, mnem: 65535, shape: 73, neq_at: 62, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 2231386112, spec: 13, mnem: 410, shape: 73, neq_at: 63, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 2231394304, spec: 13, mnem: 411, shape: 73, neq_at: 64, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 2751520768, spec: 15, mnem: 413, shape: 80, neq_at: 65, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2759909376, spec: 15, mnem: 415, shape: 80, neq_at: 65, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2768297984, spec: 15, mnem: 416, shape: 80, neq_at: 65, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2776686592, spec: 15, mnem: 428, shape: 80, neq_at: 65, neq_n: 0, sme: 0 },
Enc { mask: 4285587456, value: 2752520192, spec: 14, mnem: 65535, shape: 81, neq_at: 65, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2769297408, spec: 15, mnem: 410, shape: 81, neq_at: 65, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2777686016, spec: 15, mnem: 429, shape: 81, neq_at: 65, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2752569344, spec: 15, mnem: 65535, shape: 81, neq_at: 65, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2760957952, spec: 15, mnem: 430, shape: 81, neq_at: 65, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2769346560, spec: 15, mnem: 431, shape: 81, neq_at: 65, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2777735168, spec: 15, mnem: 432, shape: 81, neq_at: 65, neq_n: 0, sme: 0 },
Enc { mask: 4284538880, value: 2751496192, spec: 13, mnem: 65535, shape: 82, neq_at: 65, neq_n: 0, sme: 0 },
Enc { mask: 4286570496, value: 2770305024, spec: 18, mnem: 65535, shape: 82, neq_at: 65, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2768273408, spec: 14, mnem: 410, shape: 82, neq_at: 65, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2776662016, spec: 14, mnem: 429, shape: 82, neq_at: 66, neq_n: 1, sme: 0 },
Enc { mask: 4269793280, value: 2753544192, spec: 17, mnem: 65535, shape: 83, neq_at: 67, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2751512576, spec: 14, mnem: 413, shape: 83, neq_at: 67, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2759901184, spec: 14, mnem: 415, shape: 83, neq_at: 68, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2768289792, spec: 14, mnem: 416, shape: 83, neq_at: 69, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2776678400, spec: 14, mnem: 428, shape: 83, neq_at: 70, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2753593344, spec: 14, mnem: 65535, shape: 82, neq_at: 71, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2761981952, spec: 14, mnem: 430, shape: 82, neq_at: 71, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2770370560, spec: 14, mnem: 431, shape: 82, neq_at: 72, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2778759168, spec: 14, mnem: 432, shape: 82, neq_at: 73, neq_n: 1, sme: 0 },
Enc { mask: 4269793280, value: 2755624960, spec: 17, mnem: 65535, shape: 82, neq_at: 74, neq_n: 1, sme: 0 },
Enc { mask: 4266713088, value: 2755665920, spec: 12, mnem: 65535, shape: 80, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2751471616, spec: 15, mnem: 433, shape: 80, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2753568768, spec: 15, mnem: 434, shape: 80, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2759860224, spec: 15, mnem: 435, shape: 80, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2761957376, spec: 15, mnem: 436, shape: 80, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2768248832, spec: 15, mnem: 437, shape: 80, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2770345984, spec: 15, mnem: 438, shape: 80, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2776637440, spec: 15, mnem: 439, shape: 80, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2778734592, spec: 15, mnem: 440, shape: 80, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2751504384, spec: 15, mnem: 419, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2753601536, spec: 15, mnem: 419, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2755698688, spec: 15, mnem: 419, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2757795840, spec: 15, mnem: 419, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2759892992, spec: 15, mnem: 441, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2761990144, spec: 15, mnem: 408, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2764087296, spec: 15, mnem: 408, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2766184448, spec: 15, mnem: 408, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2768281600, spec: 15, mnem: 406, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2770378752, spec: 15, mnem: 406, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2772475904, spec: 15, mnem: 410, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2774573056, spec: 15, mnem: 410, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2776670208, spec: 15, mnem: 417, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2778767360, spec: 15, mnem: 417, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2780864512, spec: 15, mnem: 417, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2782961664, spec: 15, mnem: 429, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2752552960, spec: 15, mnem: 442, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2754650112, spec: 15, mnem: 442, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2756747264, spec: 15, mnem: 442, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2758844416, spec: 15, mnem: 442, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2760941568, spec: 15, mnem: 443, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2763038720, spec: 15, mnem: 444, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2765135872, spec: 15, mnem: 444, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2767233024, spec: 15, mnem: 444, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2769330176, spec: 15, mnem: 445, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2771427328, spec: 15, mnem: 445, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2773524480, spec: 15, mnem: 446, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2775621632, spec: 15, mnem: 446, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2777718784, spec: 15, mnem: 447, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2779815936, spec: 15, mnem: 447, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2781913088, spec: 15, mnem: 447, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2784010240, spec: 15, mnem: 448, shape: 81, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4267696128, value: 2753495040, spec: 16, mnem: 65535, shape: 83, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4265664512, value: 2755657728, spec: 11, mnem: 65535, shape: 83, neq_at: 75, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2751463424, spec: 14, mnem: 433, shape: 83, neq_at: 75, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2753560576, spec: 14, mnem: 434, shape: 83, neq_at: 76, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2759852032, spec: 14, mnem: 435, shape: 83, neq_at: 77, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2761949184, spec: 14, mnem: 436, shape: 83, neq_at: 78, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2768240640, spec: 14, mnem: 437, shape: 83, neq_at: 79, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2770337792, spec: 14, mnem: 438, shape: 83, neq_at: 80, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2776629248, spec: 14, mnem: 439, shape: 83, neq_at: 81, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2778726400, spec: 14, mnem: 440, shape: 83, neq_at: 82, neq_n: 1, sme: 0 },
Enc { mask: 4263501824, value: 2753511424, spec: 15, mnem: 65535, shape: 82, neq_at: 83, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2751479808, spec: 14, mnem: 419, shape: 82, neq_at: 83, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2753576960, spec: 14, mnem: 419, shape: 82, neq_at: 84, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2755674112, spec: 14, mnem: 419, shape: 82, neq_at: 85, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2757771264, spec: 14, mnem: 419, shape: 82, neq_at: 86, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2759868416, spec: 14, mnem: 441, shape: 82, neq_at: 87, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2761965568, spec: 14, mnem: 408, shape: 82, neq_at: 88, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2764062720, spec: 14, mnem: 408, shape: 82, neq_at: 89, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2766159872, spec: 14, mnem: 408, shape: 82, neq_at: 90, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2768257024, spec: 14, mnem: 406, shape: 82, neq_at: 91, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2770354176, spec: 14, mnem: 406, shape: 82, neq_at: 92, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2772451328, spec: 14, mnem: 410, shape: 82, neq_at: 93, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2774548480, spec: 14, mnem: 410, shape: 82, neq_at: 94, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2776645632, spec: 14, mnem: 417, shape: 82, neq_at: 95, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2778742784, spec: 14, mnem: 417, shape: 82, neq_at: 96, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2780839936, spec: 14, mnem: 417, shape: 82, neq_at: 97, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2782937088, spec: 14, mnem: 429, shape: 82, neq_at: 98, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2751488000, spec: 14, mnem: 420, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2753585152, spec: 14, mnem: 420, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2755682304, spec: 14, mnem: 420, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2757779456, spec: 14, mnem: 420, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2759876608, spec: 14, mnem: 449, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2761973760, spec: 14, mnem: 409, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2764070912, spec: 14, mnem: 409, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2766168064, spec: 14, mnem: 409, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2768265216, spec: 14, mnem: 407, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2770362368, spec: 14, mnem: 407, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2772459520, spec: 14, mnem: 411, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2774556672, spec: 14, mnem: 411, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2776653824, spec: 14, mnem: 418, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2778750976, spec: 14, mnem: 418, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2780848128, spec: 14, mnem: 418, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 2782945280, spec: 14, mnem: 450, shape: 82, neq_at: 99, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 2753617920, spec: 15, mnem: 451, shape: 80, neq_at: 99, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 2755715072, spec: 15, mnem: 452, shape: 80, neq_at: 100, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 2757812224, spec: 15, mnem: 453, shape: 80, neq_at: 101, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 2762006528, spec: 15, mnem: 454, shape: 80, neq_at: 102, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 2764103680, spec: 15, mnem: 455, shape: 80, neq_at: 103, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 2766200832, spec: 15, mnem: 456, shape: 80, neq_at: 104, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 2770395136, spec: 15, mnem: 457, shape: 80, neq_at: 105, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 2772492288, spec: 15, mnem: 458, shape: 80, neq_at: 106, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 2774589440, spec: 15, mnem: 459, shape: 80, neq_at: 107, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 2778783744, spec: 15, mnem: 460, shape: 80, neq_at: 108, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 2780880896, spec: 15, mnem: 461, shape: 80, neq_at: 109, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 2782978048, spec: 15, mnem: 462, shape: 80, neq_at: 110, neq_n: 1, sme: 0 },
Enc { mask: 4263501824, value: 2753544192, spec: 15, mnem: 65535, shape: 83, neq_at: 111, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 2753609728, spec: 14, mnem: 451, shape: 83, neq_at: 112, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 2755706880, spec: 14, mnem: 452, shape: 83, neq_at: 114, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 2757804032, spec: 14, mnem: 453, shape: 83, neq_at: 116, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 2761998336, spec: 14, mnem: 454, shape: 83, neq_at: 118, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 2764095488, spec: 14, mnem: 455, shape: 83, neq_at: 120, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 2766192640, spec: 14, mnem: 456, shape: 83, neq_at: 122, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 2770386944, spec: 14, mnem: 457, shape: 83, neq_at: 124, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 2772484096, spec: 14, mnem: 458, shape: 83, neq_at: 126, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 2774581248, spec: 14, mnem: 459, shape: 83, neq_at: 128, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 2778775552, spec: 14, mnem: 460, shape: 83, neq_at: 130, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 2780872704, spec: 14, mnem: 461, shape: 83, neq_at: 132, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 2782969856, spec: 14, mnem: 462, shape: 83, neq_at: 134, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3288375296, spec: 14, mnem: 463, shape: 0, neq_at: 136, neq_n: 0, sme: 0 },
Enc { mask: 4292902928, value: 3290431504, spec: 13, mnem: 65535, shape: 0, neq_at: 136, neq_n: 0, sme: 0 },
Enc { mask: 4292870160, value: 3294625808, spec: 12, mnem: 65535, shape: 0, neq_at: 136, neq_n: 0, sme: 0 },
Enc { mask: 4267761680, value: 3288391696, spec: 13, mnem: 65535, shape: 0, neq_at: 136, neq_n: 0, sme: 0 },
Enc { mask: 4267761664, value: 3288375296, spec: 12, mnem: 65535, shape: 0, neq_at: 136, neq_n: 1, sme: 0 },
Enc { mask: 4292927504, value: 3294658560, spec: 15, mnem: 402, shape: 72, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927504, value: 3294666752, spec: 15, mnem: 403, shape: 72, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927504, value: 3294674944, spec: 15, mnem: 404, shape: 72, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927504, value: 3294683136, spec: 15, mnem: 405, shape: 72, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733200, value: 3290431488, spec: 14, mnem: 402, shape: 72, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733200, value: 3290439680, spec: 14, mnem: 403, shape: 72, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733200, value: 3290447872, spec: 14, mnem: 404, shape: 72, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733200, value: 3290456064, spec: 14, mnem: 405, shape: 72, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927504, value: 3288391680, spec: 15, mnem: 402, shape: 77, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927504, value: 3296780288, spec: 15, mnem: 403, shape: 77, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927504, value: 3305168896, spec: 15, mnem: 404, shape: 77, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927504, value: 3313557504, spec: 15, mnem: 405, shape: 77, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3288367104, spec: 14, mnem: 412, shape: 75, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3288383488, spec: 14, mnem: 413, shape: 75, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3296755712, spec: 14, mnem: 414, shape: 75, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3296772096, spec: 14, mnem: 415, shape: 75, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3305144320, spec: 14, mnem: 464, shape: 75, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3305160704, spec: 14, mnem: 416, shape: 75, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3313532928, spec: 14, mnem: 65535, shape: 75, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3313549312, spec: 14, mnem: 428, shape: 75, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3290464256, spec: 14, mnem: 417, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3290472448, spec: 14, mnem: 418, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3290480640, spec: 14, mnem: 419, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3290488832, spec: 14, mnem: 420, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3298852864, spec: 14, mnem: 406, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3298861056, spec: 14, mnem: 407, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3298869248, spec: 14, mnem: 408, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3298877440, spec: 14, mnem: 409, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3307241472, spec: 14, mnem: 441, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3307249664, spec: 14, mnem: 449, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3307257856, spec: 14, mnem: 410, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3307266048, spec: 14, mnem: 411, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292919296, value: 3315630080, spec: 13, mnem: 65535, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3315646464, spec: 14, mnem: 429, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3315654656, spec: 14, mnem: 450, shape: 78, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3292561408, spec: 14, mnem: 417, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3292569600, spec: 14, mnem: 418, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3292577792, spec: 14, mnem: 419, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3292585984, spec: 14, mnem: 420, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3300950016, spec: 14, mnem: 406, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3300958208, spec: 14, mnem: 407, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3300966400, spec: 14, mnem: 408, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3300974592, spec: 14, mnem: 409, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3309338624, spec: 14, mnem: 441, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3309346816, spec: 14, mnem: 449, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3309355008, spec: 14, mnem: 410, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3309363200, spec: 14, mnem: 411, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292919296, value: 3317727232, spec: 13, mnem: 65535, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3317743616, spec: 14, mnem: 429, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3317751808, spec: 14, mnem: 450, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3288334336, spec: 13, mnem: 417, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3288342528, spec: 13, mnem: 418, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3288350720, spec: 13, mnem: 419, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3288358912, spec: 13, mnem: 420, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3296722944, spec: 13, mnem: 406, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3296731136, spec: 13, mnem: 407, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3296739328, spec: 13, mnem: 408, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3296747520, spec: 13, mnem: 409, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3305111552, spec: 13, mnem: 441, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3305119744, spec: 13, mnem: 449, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3305127936, spec: 13, mnem: 410, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3305136128, spec: 13, mnem: 411, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288724992, value: 3313500160, spec: 12, mnem: 65535, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3313516544, spec: 13, mnem: 429, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4288733184, value: 3313524736, spec: 13, mnem: 450, shape: 84, neq_at: 137, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3303047168, spec: 14, mnem: 406, shape: 73, neq_at: 137, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3303055360, spec: 14, mnem: 407, shape: 73, neq_at: 138, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3303063552, spec: 14, mnem: 408, shape: 73, neq_at: 139, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3303071744, spec: 14, mnem: 409, shape: 73, neq_at: 140, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3311435776, spec: 14, mnem: 441, shape: 73, neq_at: 141, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3311443968, spec: 14, mnem: 449, shape: 73, neq_at: 142, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3311452160, spec: 14, mnem: 410, shape: 73, neq_at: 143, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3311460352, spec: 14, mnem: 411, shape: 73, neq_at: 144, neq_n: 1, sme: 0 },
Enc { mask: 4292919296, value: 3319824384, spec: 13, mnem: 65535, shape: 73, neq_at: 145, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3319840768, spec: 14, mnem: 429, shape: 73, neq_at: 146, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3319848960, spec: 14, mnem: 450, shape: 73, neq_at: 147, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 3298820096, spec: 13, mnem: 406, shape: 73, neq_at: 148, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 3298828288, spec: 13, mnem: 407, shape: 73, neq_at: 149, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 3298836480, spec: 13, mnem: 408, shape: 73, neq_at: 150, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 3298844672, spec: 13, mnem: 409, shape: 73, neq_at: 151, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 3307208704, spec: 13, mnem: 441, shape: 73, neq_at: 152, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 3307216896, spec: 13, mnem: 449, shape: 73, neq_at: 153, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 3307225088, spec: 13, mnem: 410, shape: 73, neq_at: 154, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 3307233280, spec: 13, mnem: 411, shape: 73, neq_at: 155, neq_n: 1, sme: 0 },
Enc { mask: 4288724992, value: 3315597312, spec: 12, mnem: 65535, shape: 73, neq_at: 156, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 3315613696, spec: 13, mnem: 429, shape: 73, neq_at: 157, neq_n: 1, sme: 0 },
Enc { mask: 4288733184, value: 3315621888, spec: 13, mnem: 450, shape: 73, neq_at: 158, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3825213440, spec: 14, mnem: 465, shape: 75, neq_at: 159, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3833602048, spec: 14, mnem: 466, shape: 75, neq_at: 159, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3841990656, spec: 14, mnem: 467, shape: 75, neq_at: 159, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3850379264, spec: 14, mnem: 468, shape: 75, neq_at: 159, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3829407744, spec: 14, mnem: 465, shape: 75, neq_at: 159, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3837796352, spec: 14, mnem: 466, shape: 75, neq_at: 159, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3846184960, spec: 14, mnem: 467, shape: 75, neq_at: 159, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3854573568, spec: 14, mnem: 65535, shape: 75, neq_at: 159, neq_n: 0, sme: 0 },
Enc { mask: 4269793280, value: 3827261440, spec: 17, mnem: 65535, shape: 83, neq_at: 159, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3825229824, spec: 14, mnem: 465, shape: 83, neq_at: 159, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3833618432, spec: 14, mnem: 466, shape: 83, neq_at: 160, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3842007040, spec: 14, mnem: 467, shape: 83, neq_at: 161, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3850395648, spec: 14, mnem: 468, shape: 83, neq_at: 162, neq_n: 1, sme: 0 },
Enc { mask: 4263501824, value: 3827261440, spec: 15, mnem: 65535, shape: 83, neq_at: 163, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3827326976, spec: 14, mnem: 469, shape: 83, neq_at: 164, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3829424128, spec: 14, mnem: 470, shape: 83, neq_at: 166, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3831521280, spec: 14, mnem: 471, shape: 83, neq_at: 168, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3835715584, spec: 14, mnem: 472, shape: 83, neq_at: 170, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3837812736, spec: 14, mnem: 473, shape: 83, neq_at: 172, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3839909888, spec: 14, mnem: 474, shape: 83, neq_at: 174, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3844104192, spec: 14, mnem: 475, shape: 83, neq_at: 176, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3846201344, spec: 14, mnem: 476, shape: 83, neq_at: 178, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3848298496, spec: 14, mnem: 477, shape: 83, neq_at: 180, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3852492800, spec: 14, mnem: 478, shape: 83, neq_at: 182, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3854589952, spec: 14, mnem: 479, shape: 83, neq_at: 184, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3856687104, spec: 14, mnem: 480, shape: 83, neq_at: 186, neq_n: 2, sme: 0 },
Enc { mask: 4293976064, value: 3825205248, spec: 15, mnem: 65535, shape: 81, neq_at: 188, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 3829399552, spec: 15, mnem: 481, shape: 81, neq_at: 188, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 3833593856, spec: 15, mnem: 482, shape: 81, neq_at: 188, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 3837788160, spec: 15, mnem: 483, shape: 81, neq_at: 188, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3827302400, spec: 14, mnem: 65535, shape: 82, neq_at: 188, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3831496704, spec: 14, mnem: 481, shape: 82, neq_at: 188, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3835691008, spec: 14, mnem: 482, shape: 82, neq_at: 189, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3839885312, spec: 14, mnem: 483, shape: 82, neq_at: 190, neq_n: 1, sme: 0 },
Enc { mask: 4282376192, value: 3829334016, spec: 17, mnem: 65535, shape: 82, neq_at: 191, neq_n: 1, sme: 0 },
Enc { mask: 4267696128, value: 3831447552, spec: 16, mnem: 65535, shape: 82, neq_at: 192, neq_n: 1, sme: 0 },
Enc { mask: 4284473344, value: 3827253248, spec: 17, mnem: 65535, shape: 82, neq_at: 193, neq_n: 1, sme: 0 },
Enc { mask: 4286636032, value: 3825221632, spec: 12, mnem: 484, shape: 82, neq_at: 194, neq_n: 2, sme: 0 },
Enc { mask: 4286636032, value: 3833610240, spec: 12, mnem: 485, shape: 82, neq_at: 196, neq_n: 2, sme: 0 },
Enc { mask: 4294959104, value: 3844030464, spec: 19, mnem: 65535, shape: 82, neq_at: 198, neq_n: 1, sme: 0 },
Enc { mask: 4292927488, value: 3841998848, spec: 14, mnem: 486, shape: 82, neq_at: 199, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3844096000, spec: 14, mnem: 65535, shape: 82, neq_at: 201, neq_n: 1, sme: 0 },
Enc { mask: 4290830336, value: 3846193152, spec: 13, mnem: 486, shape: 82, neq_at: 202, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3854581760, spec: 14, mnem: 487, shape: 82, neq_at: 204, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3856678912, spec: 14, mnem: 487, shape: 82, neq_at: 206, neq_n: 2, sme: 0 },
Enc { mask: 4292927488, value: 3825246208, spec: 14, mnem: 484, shape: 84, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3833634816, spec: 14, mnem: 485, shape: 84, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3842023424, spec: 14, mnem: 486, shape: 84, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3850412032, spec: 14, mnem: 487, shape: 84, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3827343360, spec: 14, mnem: 65535, shape: 84, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3835731968, spec: 14, mnem: 485, shape: 84, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3844120576, spec: 14, mnem: 486, shape: 84, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3852509184, spec: 14, mnem: 487, shape: 84, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3829440512, spec: 14, mnem: 484, shape: 78, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3837829120, spec: 14, mnem: 485, shape: 78, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3846217728, spec: 14, mnem: 486, shape: 78, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3854606336, spec: 14, mnem: 487, shape: 78, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3831537664, spec: 14, mnem: 484, shape: 78, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3839926272, spec: 14, mnem: 485, shape: 78, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3848314880, spec: 14, mnem: 486, shape: 78, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4292927488, value: 3856703488, spec: 14, mnem: 65535, shape: 78, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 3826311168, spec: 15, mnem: 465, shape: 80, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 3834699776, spec: 15, mnem: 466, shape: 80, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 3843088384, spec: 15, mnem: 467, shape: 80, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 3851476992, spec: 15, mnem: 468, shape: 80, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4287684608, value: 3825262592, spec: 13, mnem: 484, shape: 80, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4287684608, value: 3833651200, spec: 13, mnem: 485, shape: 80, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 3842039808, spec: 15, mnem: 486, shape: 80, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 3844136960, spec: 15, mnem: 65535, shape: 80, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4291878912, value: 3846234112, spec: 14, mnem: 486, shape: 80, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4291878912, value: 3850428416, spec: 14, mnem: 65535, shape: 80, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 3854622720, spec: 15, mnem: 487, shape: 80, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 3856719872, spec: 15, mnem: 487, shape: 80, neq_at: 208, neq_n: 0, sme: 0 },
Enc { mask: 4293976064, value: 3828408320, spec: 15, mnem: 469, shape: 80, neq_at: 208, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 3830505472, spec: 15, mnem: 470, shape: 80, neq_at: 209, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 3832602624, spec: 15, mnem: 471, shape: 80, neq_at: 210, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 3836796928, spec: 15, mnem: 472, shape: 80, neq_at: 211, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 3838894080, spec: 15, mnem: 473, shape: 80, neq_at: 212, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 3840991232, spec: 15, mnem: 474, shape: 80, neq_at: 213, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 3845185536, spec: 15, mnem: 475, shape: 80, neq_at: 214, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 3847282688, spec: 15, mnem: 476, shape: 80, neq_at: 215, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 3849379840, spec: 15, mnem: 477, shape: 80, neq_at: 216, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 3853574144, spec: 15, mnem: 478, shape: 80, neq_at: 217, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 3855671296, spec: 15, mnem: 479, shape: 80, neq_at: 218, neq_n: 1, sme: 0 },
Enc { mask: 4293976064, value: 3857768448, spec: 15, mnem: 480, shape: 80, neq_at: 219, neq_n: 1, sme: 0 },
Enc { mask: 4292911104, value: 3825238016, spec: 13, mnem: 484, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3833626624, spec: 13, mnem: 485, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3842015232, spec: 13, mnem: 486, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3850403840, spec: 13, mnem: 487, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3827335168, spec: 13, mnem: 65535, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3835723776, spec: 13, mnem: 485, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3844112384, spec: 13, mnem: 486, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3852500992, spec: 13, mnem: 487, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3829432320, spec: 13, mnem: 484, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3837820928, spec: 13, mnem: 485, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3846209536, spec: 13, mnem: 486, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3854598144, spec: 13, mnem: 65535, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3831529472, spec: 13, mnem: 65535, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3839918080, spec: 13, mnem: 485, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3848306688, spec: 13, mnem: 486, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292911104, value: 3856695296, spec: 13, mnem: 65535, shape: 84, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69206016, spec: 15, mnem: 7, shape: 10, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69207040, spec: 15, mnem: 8, shape: 10, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69210112, spec: 15, mnem: 149, shape: 10, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69211136, spec: 15, mnem: 150, shape: 10, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69212160, spec: 15, mnem: 151, shape: 10, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 69213184, spec: 15, mnem: 152, shape: 10, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 81790976, spec: 17, mnem: 10, shape: 10, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 81792000, spec: 17, mnem: 11, shape: 10, neq_at: 220, neq_n: 0, sme: 0 },
Enc { mask: 4280350720, value: 69208064, spec: 14, mnem: 65535, shape: 10, neq_at: 220, neq_n: 1, sme: 0 },
Enc { mask: 4292931584, value: 69246976, spec: 15, mnem: 488, shape: 85, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 73441280, spec: 15, mnem: 488, shape: 85, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4288737280, value: 77635584, spec: 14, mnem: 488, shape: 85, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 85993472, spec: 15, mnem: 1, shape: 10, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 85994496, spec: 15, mnem: 489, shape: 10, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 86007808, spec: 15, mnem: 90, shape: 10, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 86008832, spec: 15, mnem: 90, shape: 10, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 86009856, spec: 15, mnem: 91, shape: 10, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 86010880, spec: 15, mnem: 91, shape: 10, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 86011904, spec: 15, mnem: 92, shape: 10, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 86012928, spec: 15, mnem: 92, shape: 10, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280350720, value: 86013952, spec: 14, mnem: 65535, shape: 10, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 620773376, spec: 16, mnem: 27, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 620773392, spec: 16, mnem: 28, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 620773888, spec: 16, mnem: 26, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 620773904, spec: 16, mnem: 3, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 624967680, spec: 16, mnem: 490, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 624967696, spec: 16, mnem: 491, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 624968192, spec: 16, mnem: 492, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 624968208, spec: 16, mnem: 65535, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 629161984, spec: 16, mnem: 25, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 629162000, spec: 16, mnem: 493, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 629162496, spec: 16, mnem: 494, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 629162512, spec: 16, mnem: 495, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 633356288, spec: 16, mnem: 496, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 633356304, spec: 16, mnem: 497, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 633356800, spec: 16, mnem: 498, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4293968400, value: 633356816, spec: 16, mnem: 499, shape: 29, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 620756992, spec: 13, mnem: 108, shape: 86, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 620757008, spec: 13, mnem: 108, shape: 86, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 620765184, spec: 13, mnem: 108, shape: 86, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 620765200, spec: 13, mnem: 108, shape: 86, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 620789760, spec: 13, mnem: 108, shape: 86, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 620789776, spec: 13, mnem: 108, shape: 86, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280344576, value: 620797952, spec: 12, mnem: 65535, shape: 86, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280336912, value: 622870528, spec: 13, mnem: 500, shape: 87, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280336912, value: 622871040, spec: 13, mnem: 65535, shape: 87, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1140901888, spec: 17, mnem: 154, shape: 64, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1140902912, spec: 17, mnem: 155, shape: 64, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1149290496, spec: 17, mnem: 154, shape: 88, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1149291520, spec: 17, mnem: 155, shape: 88, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140899840, spec: 15, mnem: 501, shape: 10, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140900864, spec: 15, mnem: 502, shape: 10, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1153486848, spec: 17, mnem: 503, shape: 64, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1153488896, spec: 17, mnem: 504, shape: 64, neq_at: 221, neq_n: 0, sme: 0 },
Enc { mask: 4280349696, value: 1140903936, spec: 14, mnem: 65535, shape: 64, neq_at: 221, neq_n: 1, sme: 0 },
Enc { mask: 4280351744, value: 1140904960, spec: 15, mnem: 505, shape: 48, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140907008, spec: 15, mnem: 506, shape: 48, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140908032, spec: 15, mnem: 507, shape: 10, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140909056, spec: 15, mnem: 508, shape: 10, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140910080, spec: 15, mnem: 509, shape: 10, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140911104, spec: 15, mnem: 510, shape: 10, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4280350720, value: 1140912128, spec: 14, mnem: 65535, shape: 10, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140914176, spec: 15, mnem: 511, shape: 10, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1140915200, spec: 15, mnem: 65535, shape: 10, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 1159757824, spec: 13, mnem: 512, shape: 28, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 1159757840, spec: 13, mnem: 513, shape: 28, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1679876096, spec: 17, mnem: 514, shape: 64, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1684070400, spec: 17, mnem: 514, shape: 64, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1688264704, spec: 17, mnem: 514, shape: 64, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1692459008, spec: 17, mnem: 515, shape: 64, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1679839232, spec: 15, mnem: 327, shape: 89, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1688227840, spec: 15, mnem: 328, shape: 89, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4286570496, value: 1677959168, spec: 18, mnem: 65535, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294893568, value: 1677762560, spec: 18, mnem: 65535, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1677893632, spec: 19, mnem: 516, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294762496, value: 1681956864, spec: 17, mnem: 65535, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1686151168, spec: 19, mnem: 359, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1686216704, spec: 19, mnem: 517, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1686282240, spec: 19, mnem: 518, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294893568, value: 1690345472, spec: 18, mnem: 65535, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1690476544, spec: 19, mnem: 359, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1690542080, spec: 19, mnem: 517, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4286570496, value: 1678483456, spec: 18, mnem: 65535, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294893568, value: 1678286848, spec: 18, mnem: 65535, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1678417920, spec: 19, mnem: 516, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294762496, value: 1682481152, spec: 17, mnem: 65535, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1686675456, spec: 19, mnem: 359, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1686740992, spec: 19, mnem: 517, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1686806528, spec: 19, mnem: 518, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294893568, value: 1690869760, spec: 18, mnem: 65535, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1691000832, spec: 19, mnem: 359, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4294959104, value: 1691066368, spec: 19, mnem: 517, shape: 65, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1678811136, spec: 17, mnem: 519, shape: 24, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1678876672, spec: 17, mnem: 65535, shape: 24, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4282310656, value: 1678942208, spec: 16, mnem: 65535, shape: 24, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679073280, spec: 17, mnem: 520, shape: 24, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679138816, spec: 17, mnem: 521, shape: 24, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679204352, spec: 17, mnem: 522, shape: 24, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1679269888, spec: 17, mnem: 523, shape: 24, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1679818752, spec: 16, mnem: 393, shape: 51, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1679819776, spec: 16, mnem: 394, shape: 51, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1679820800, spec: 16, mnem: 391, shape: 51, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1679821824, spec: 16, mnem: 392, shape: 51, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4288739328, value: 1688209408, spec: 15, mnem: 65535, shape: 51, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1688207360, spec: 17, mnem: 393, shape: 51, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1688208384, spec: 17, mnem: 394, shape: 51, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1692401664, spec: 17, mnem: 393, shape: 51, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1692402688, spec: 17, mnem: 394, shape: 51, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4288737280, value: 1679822848, spec: 14, mnem: 65535, shape: 51, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1688211456, spec: 15, mnem: 6, shape: 51, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1692405760, spec: 15, mnem: 6, shape: 51, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1679827968, spec: 17, mnem: 524, shape: 10, neq_at: 222, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1679827968, spec: 15, mnem: 525, shape: 10, neq_at: 222, neq_n: 1, sme: 0 },
Enc { mask: 4288740352, value: 1679826944, spec: 16, mnem: 385, shape: 20, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1679828992, spec: 16, mnem: 377, shape: 20, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4288740352, value: 1688217600, spec: 16, mnem: 65535, shape: 20, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1688215552, spec: 17, mnem: 385, shape: 20, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1692409856, spec: 17, mnem: 385, shape: 20, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1679867904, spec: 15, mnem: 323, shape: 89, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1684062208, spec: 15, mnem: 324, shape: 89, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1688256512, spec: 15, mnem: 325, shape: 89, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4292931584, value: 1692450816, spec: 15, mnem: 326, shape: 89, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1679877120, spec: 17, mnem: 514, shape: 64, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1684071424, spec: 17, mnem: 515, shape: 64, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1688265728, spec: 17, mnem: 514, shape: 64, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1692460032, spec: 17, mnem: 514, shape: 64, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694507008, spec: 17, mnem: 526, shape: 24, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694572544, spec: 17, mnem: 65535, shape: 24, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4282310656, value: 1694638080, spec: 16, mnem: 65535, shape: 24, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694769152, spec: 17, mnem: 527, shape: 24, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694834688, spec: 17, mnem: 528, shape: 24, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694900224, spec: 17, mnem: 529, shape: 24, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4282376192, value: 1694965760, spec: 17, mnem: 530, shape: 24, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1694501888, spec: 15, mnem: 531, shape: 10, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4280350720, value: 1694502912, spec: 14, mnem: 65535, shape: 10, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1694504960, spec: 15, mnem: 532, shape: 10, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1694505984, spec: 15, mnem: 533, shape: 10, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1694498816, spec: 17, mnem: 375, shape: 10, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1694499840, spec: 17, mnem: 376, shape: 10, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4292934656, value: 1694500864, spec: 17, mnem: 377, shape: 10, neq_at: 223, neq_n: 0, sme: 0 },
Enc { mask: 4280351744, value: 1694498816, spec: 15, mnem: 383, shape: 10, neq_at: 223, neq_n: 1, sme: 0 },
Enc { mask: 4280351744, value: 1694499840, spec: 15, mnem: 384, shape: 10, neq_at: 224, neq_n: 1, sme: 0 },
Enc { mask: 4280351744, value: 1694500864, spec: 15, mnem: 385, shape: 10, neq_at: 225, neq_n: 1, sme: 0 },
Enc { mask: 4280344592, value: 1694515200, spec: 13, mnem: 366, shape: 28, neq_at: 226, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 1694515216, spec: 13, mnem: 366, shape: 28, neq_at: 226, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 1694523392, spec: 13, mnem: 366, shape: 28, neq_at: 226, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 1694523408, spec: 13, mnem: 366, shape: 28, neq_at: 226, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 1694547968, spec: 13, mnem: 366, shape: 28, neq_at: 226, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 1694547984, spec: 13, mnem: 534, shape: 28, neq_at: 226, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 1694556160, spec: 13, mnem: 65535, shape: 28, neq_at: 226, neq_n: 0, sme: 0 },
Enc { mask: 4280344592, value: 1694556176, spec: 13, mnem: 534, shape: 28, neq_at: 226, neq_n: 0, sme: 0 },
Enc { mask: 3737124868, value: 2155872260, spec: 9, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 3737124872, value: 2160066568, spec: 9, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4269801472, value: 2147483648, spec: 8, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4281991184, value: 3221225488, spec: 13, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4281860104, value: 3222274056, spec: 12, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4280287232, value: 3223322624, spec: 9, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4290248704, value: 3222798336, spec: 12, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4294443008, value: 3235381248, spec: 13, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4280351744, value: 3240158208, spec: 15, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4280350720, value: 3240159232, spec: 14, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4280547328, value: 3240278016, spec: 16, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4281462784, value: 3240161280, spec: 15, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4281446400, value: 3240210432, spec: 14, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4281591810, value: 3240142850, spec: 17, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4281595906, value: 3240208386, spec: 18, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4281530370, value: 3240273922, spec: 17, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4281397248, value: 3241209856, spec: 14, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4281462784, value: 3241189376, spec: 15, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4281458688, value: 3241254912, spec: 14, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4281595906, value: 3241195522, spec: 18, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870168, value: 2160066560, spec: 13, mnem: 535, shape: 90, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870168, value: 2160066576, spec: 13, mnem: 536, shape: 90, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870168, value: 2696937472, spec: 13, mnem: 537, shape: 90, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870168, value: 2696937488, spec: 13, mnem: 538, shape: 90, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870168, value: 2699034624, spec: 13, mnem: 539, shape: 90, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870168, value: 2699034640, spec: 13, mnem: 540, shape: 90, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870168, value: 2713714688, spec: 13, mnem: 541, shape: 90, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870168, value: 2713714704, spec: 13, mnem: 542, shape: 90, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870168, value: 2715811840, spec: 13, mnem: 543, shape: 90, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870168, value: 2715811856, spec: 13, mnem: 544, shape: 90, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2155872256, spec: 14, mnem: 535, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2155872272, spec: 14, mnem: 536, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2172649472, spec: 14, mnem: 545, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2172649488, spec: 14, mnem: 546, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2174746624, spec: 14, mnem: 535, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2174746640, spec: 14, mnem: 536, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870174, value: 2157969416, spec: 15, mnem: 535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870174, value: 2157969418, spec: 15, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2157969432, spec: 14, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4290773006, value: 2172649482, spec: 13, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2155872264, spec: 14, mnem: 547, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2155872280, spec: 14, mnem: 548, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870174, value: 2172649480, spec: 15, mnem: 535, shape: 92, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870174, value: 2172649496, spec: 15, mnem: 536, shape: 92, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870174, value: 2174746632, spec: 15, mnem: 545, shape: 92, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870174, value: 2174746648, spec: 15, mnem: 546, shape: 92, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2692743176, spec: 14, mnem: 537, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2692743192, spec: 14, mnem: 538, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2709520392, spec: 14, mnem: 543, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2709520408, spec: 14, mnem: 544, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2692743168, spec: 14, mnem: 537, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2692743184, spec: 14, mnem: 538, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2694840320, spec: 14, mnem: 539, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2694840336, spec: 14, mnem: 540, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2709520384, spec: 14, mnem: 541, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2709520400, spec: 14, mnem: 542, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2711617536, spec: 14, mnem: 543, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292870172, value: 2711617552, spec: 14, mnem: 544, shape: 91, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4290805762, value: 2684387330, spec: 12, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4291854338, value: 2688581634, spec: 13, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4291821568, value: 2689597440, spec: 11, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2684354560, spec: 15, mnem: 419, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2684354561, spec: 15, mnem: 413, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2684362752, spec: 15, mnem: 408, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2684362753, spec: 15, mnem: 415, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2684370944, spec: 15, mnem: 410, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2684370945, spec: 15, mnem: 416, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2684379136, spec: 15, mnem: 429, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2684379137, spec: 15, mnem: 428, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2684387328, spec: 16, mnem: 419, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2684387329, spec: 16, mnem: 413, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2684395520, spec: 16, mnem: 408, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2684395521, spec: 16, mnem: 415, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2684403712, spec: 16, mnem: 410, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2684403713, spec: 16, mnem: 416, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2684411904, spec: 16, mnem: 429, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2684411905, spec: 16, mnem: 428, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2686451712, spec: 15, mnem: 484, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2686451713, spec: 15, mnem: 465, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2686459904, spec: 15, mnem: 485, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2686459905, spec: 15, mnem: 466, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2686468096, spec: 15, mnem: 486, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2686468097, spec: 15, mnem: 467, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2686476288, spec: 15, mnem: 487, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927489, value: 2686476289, spec: 15, mnem: 468, shape: 93, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2686484480, spec: 16, mnem: 484, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2686484481, spec: 16, mnem: 465, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2686492672, spec: 16, mnem: 485, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2686492673, spec: 16, mnem: 466, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2686500864, spec: 16, mnem: 486, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2686500865, spec: 16, mnem: 467, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2686509056, spec: 16, mnem: 487, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927491, value: 2686509057, spec: 16, mnem: 468, shape: 94, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2688548864, spec: 16, mnem: 419, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2688548865, spec: 16, mnem: 413, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2688557056, spec: 16, mnem: 408, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2688557057, spec: 16, mnem: 415, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2688565248, spec: 16, mnem: 410, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2688565249, spec: 16, mnem: 416, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2688573440, spec: 16, mnem: 429, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2688573441, spec: 16, mnem: 428, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2688581632, spec: 17, mnem: 419, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2688581633, spec: 17, mnem: 413, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2688589824, spec: 17, mnem: 408, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2688589825, spec: 17, mnem: 415, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2688598016, spec: 17, mnem: 410, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2688598017, spec: 17, mnem: 416, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2688606208, spec: 17, mnem: 429, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2688606209, spec: 17, mnem: 428, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2690646016, spec: 16, mnem: 484, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2690646017, spec: 16, mnem: 465, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2690654208, spec: 16, mnem: 485, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2690654209, spec: 16, mnem: 466, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2690662400, spec: 16, mnem: 486, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2690662401, spec: 16, mnem: 467, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2690670592, spec: 16, mnem: 487, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976065, value: 2690670593, spec: 16, mnem: 468, shape: 95, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2690678784, spec: 17, mnem: 484, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2690678785, spec: 17, mnem: 465, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2690686976, spec: 17, mnem: 485, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2690686977, spec: 17, mnem: 466, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2690695168, spec: 17, mnem: 486, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2690695169, spec: 17, mnem: 467, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2690703360, spec: 17, mnem: 487, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976067, value: 2690703361, spec: 17, mnem: 468, shape: 96, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4290805764, value: 2701164548, spec: 12, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4291854340, value: 2705358852, spec: 13, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4291821568, value: 2706374656, spec: 11, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2701131776, spec: 15, mnem: 419, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2701131784, spec: 15, mnem: 413, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2701139968, spec: 15, mnem: 408, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2701139976, spec: 15, mnem: 415, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2701148160, spec: 15, mnem: 410, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2701148168, spec: 15, mnem: 416, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2701156352, spec: 15, mnem: 429, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2701156360, spec: 15, mnem: 428, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2701164544, spec: 16, mnem: 419, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2701164552, spec: 16, mnem: 413, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2701172736, spec: 16, mnem: 408, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2701172744, spec: 16, mnem: 415, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2701180928, spec: 16, mnem: 410, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2701180936, spec: 16, mnem: 416, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2701189120, spec: 16, mnem: 429, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2701189128, spec: 16, mnem: 428, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2703228928, spec: 15, mnem: 484, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2703228936, spec: 15, mnem: 465, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2703237120, spec: 15, mnem: 485, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2703237128, spec: 15, mnem: 466, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2703245312, spec: 15, mnem: 486, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2703245320, spec: 15, mnem: 467, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2703253504, spec: 15, mnem: 487, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927496, value: 2703253512, spec: 15, mnem: 468, shape: 97, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2703261696, spec: 16, mnem: 484, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2703261704, spec: 16, mnem: 465, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2703269888, spec: 16, mnem: 485, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2703269896, spec: 16, mnem: 466, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2703278080, spec: 16, mnem: 486, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2703278088, spec: 16, mnem: 467, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2703286272, spec: 16, mnem: 487, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4292927500, value: 2703286280, spec: 16, mnem: 468, shape: 98, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2705326080, spec: 16, mnem: 419, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2705326088, spec: 16, mnem: 413, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2705334272, spec: 16, mnem: 408, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2705334280, spec: 16, mnem: 415, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2705342464, spec: 16, mnem: 410, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2705342472, spec: 16, mnem: 416, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2705350656, spec: 16, mnem: 429, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2705350664, spec: 16, mnem: 428, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2705358848, spec: 17, mnem: 419, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2705358856, spec: 17, mnem: 413, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2705367040, spec: 17, mnem: 408, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2705367048, spec: 17, mnem: 415, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2705375232, spec: 17, mnem: 410, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2705375240, spec: 17, mnem: 416, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2705383424, spec: 17, mnem: 429, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2705383432, spec: 17, mnem: 428, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2707423232, spec: 16, mnem: 484, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2707423240, spec: 16, mnem: 465, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2707431424, spec: 16, mnem: 485, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2707431432, spec: 16, mnem: 466, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2707439616, spec: 16, mnem: 486, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2707439624, spec: 16, mnem: 467, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2707447808, spec: 16, mnem: 487, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976072, value: 2707447816, spec: 16, mnem: 468, shape: 99, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2707456000, spec: 17, mnem: 484, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2707456008, spec: 17, mnem: 465, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2707464192, spec: 17, mnem: 485, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2707464200, spec: 17, mnem: 466, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2707472384, spec: 17, mnem: 486, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2707472392, spec: 17, mnem: 467, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2707480576, spec: 17, mnem: 487, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4293976076, value: 2707480584, spec: 17, mnem: 468, shape: 100, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4294941752, value: 3221489664, spec: 23, mnem: 549, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4294941816, value: 3221490688, spec: 24, mnem: 549, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4294939704, value: 3221487624, spec: 22, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4294939696, value: 3221487648, spec: 21, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4294939768, value: 3221488648, spec: 23, mnem: 65535, shape: 0, neq_at: 226, neq_n: 0, sme: 1 },
Enc { mask: 4294939664, value: 3221488640, spec: 20, mnem: 65535, shape: 0, neq_at: 226, neq_n: 1, sme: 1 },
Enc { mask: 4294941752, value: 3221520392, spec: 23, mnem: 65535, shape: 0, neq_at: 227, neq_n: 0, sme: 1 },
Enc { mask: 4294941744, value: 3221520416, spec: 22, mnem: 65535, shape: 0, neq_at: 227, neq_n: 0, sme: 1 },
Enc { mask: 4294941816, value: 3221521416, spec: 24, mnem: 65535, shape: 0, neq_at: 227, neq_n: 0, sme: 1 },
Enc { mask: 4294941712, value: 3221521408, spec: 21, mnem: 65535, shape: 0, neq_at: 227, neq_n: 1, sme: 1 },
Enc { mask: 4294940688, value: 3221522432, spec: 20, mnem: 65535, shape: 0, neq_at: 228, neq_n: 0, sme: 1 },
Enc { mask: 4282326072, value: 3221487624, spec: 20, mnem: 65535, shape: 0, neq_at: 228, neq_n: 1, sme: 1 },
Enc { mask: 4282326064, value: 3221487648, spec: 19, mnem: 65535, shape: 0, neq_at: 229, neq_n: 1, sme: 1 },
Enc { mask: 4282326136, value: 3221488648, spec: 21, mnem: 65535, shape: 0, neq_at: 230, neq_n: 1, sme: 1 },
Enc { mask: 4282326128, value: 3221488672, spec: 20, mnem: 65535, shape: 0, neq_at: 231, neq_n: 1, sme: 1 },
Enc { mask: 4282326096, value: 3221488704, spec: 19, mnem: 65535, shape: 0, neq_at: 232, neq_n: 1, sme: 1 },
Enc { mask: 4282325008, value: 3221489664, spec: 17, mnem: 65535, shape: 0, neq_at: 233, neq_n: 1, sme: 1 },
Enc { mask: 4282322960, value: 3221491712, spec: 16, mnem: 65535, shape: 0, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4282318864, value: 3221553152, spec: 15, mnem: 65535, shape: 0, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4290707472, value: 3221291008, spec: 16, mnem: 65535, shape: 101, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294901776, value: 3221225472, spec: 17, mnem: 549, shape: 101, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294901776, value: 3225419776, spec: 17, mnem: 549, shape: 101, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294901776, value: 3229614080, spec: 17, mnem: 549, shape: 101, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294901776, value: 3229679616, spec: 17, mnem: 65535, shape: 101, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294901776, value: 3233808384, spec: 17, mnem: 549, shape: 101, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294901776, value: 3233873920, spec: 17, mnem: 549, shape: 101, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294908984, value: 3221487616, spec: 22, mnem: 549, shape: 102, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294908984, value: 3225681920, spec: 22, mnem: 549, shape: 102, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294908984, value: 3229876224, spec: 22, mnem: 549, shape: 102, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294908984, value: 3234070528, spec: 22, mnem: 549, shape: 102, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4290714748, value: 3221488644, spec: 23, mnem: 65535, shape: 103, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294909052, value: 3221488640, spec: 24, mnem: 549, shape: 103, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294909052, value: 3225682944, spec: 24, mnem: 549, shape: 103, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294909052, value: 3229877248, spec: 24, mnem: 549, shape: 103, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294909052, value: 3229877252, spec: 24, mnem: 65535, shape: 103, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294909048, value: 3234071552, spec: 23, mnem: 549, shape: 103, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294942465, value: 3221620736, spec: 23, mnem: 549, shape: 0, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294942465, value: 3221621248, spec: 23, mnem: 550, shape: 0, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294942467, value: 3221621760, spec: 24, mnem: 549, shape: 0, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294942467, value: 3221622272, spec: 24, mnem: 550, shape: 0, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294939905, value: 3221618689, spec: 21, mnem: 65535, shape: 0, neq_at: 234, neq_n: 0, sme: 1 },
Enc { mask: 4294939904, value: 3221619712, spec: 20, mnem: 65535, shape: 0, neq_at: 234, neq_n: 1, sme: 1 },
Enc { mask: 4294938880, value: 3221618944, spec: 19, mnem: 65535, shape: 0, neq_at: 235, neq_n: 0, sme: 1 },
Enc { mask: 4294941953, value: 3221651457, spec: 22, mnem: 65535, shape: 0, neq_at: 235, neq_n: 0, sme: 1 },
Enc { mask: 4294941952, value: 3221652480, spec: 21, mnem: 65535, shape: 0, neq_at: 235, neq_n: 1, sme: 1 },
Enc { mask: 4294940928, value: 3221651712, spec: 20, mnem: 65535, shape: 0, neq_at: 236, neq_n: 0, sme: 1 },
Enc { mask: 4294940672, value: 3221653504, spec: 19, mnem: 65535, shape: 0, neq_at: 236, neq_n: 0, sme: 1 },
Enc { mask: 4282326273, value: 3221618689, spec: 19, mnem: 65535, shape: 0, neq_at: 236, neq_n: 1, sme: 1 },
Enc { mask: 4282326275, value: 3221619713, spec: 20, mnem: 65535, shape: 0, neq_at: 237, neq_n: 1, sme: 1 },
Enc { mask: 4282326274, value: 3221619714, spec: 19, mnem: 65535, shape: 0, neq_at: 238, neq_n: 1, sme: 1 },
Enc { mask: 4282325248, value: 3221618944, spec: 17, mnem: 65535, shape: 0, neq_at: 239, neq_n: 1, sme: 1 },
Enc { mask: 4282324992, value: 3221620736, spec: 16, mnem: 65535, shape: 0, neq_at: 240, neq_n: 1, sme: 1 },
Enc { mask: 4282253824, value: 3221357056, spec: 14, mnem: 65535, shape: 0, neq_at: 241, neq_n: 1, sme: 1 },
Enc { mask: 4282322944, value: 3221622784, spec: 15, mnem: 65535, shape: 0, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4282318848, value: 3221684224, spec: 14, mnem: 65535, shape: 0, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4290715136, value: 3221422592, spec: 19, mnem: 65535, shape: 104, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909440, value: 3221357056, spec: 20, mnem: 550, shape: 104, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909440, value: 3225551360, spec: 20, mnem: 550, shape: 104, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909440, value: 3229745664, spec: 20, mnem: 550, shape: 104, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909440, value: 3229811200, spec: 20, mnem: 65535, shape: 104, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909440, value: 3233939968, spec: 20, mnem: 550, shape: 104, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909440, value: 3234005504, spec: 20, mnem: 550, shape: 104, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4290707968, value: 3221422080, spec: 16, mnem: 65535, shape: 105, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294902272, value: 3221356544, spec: 17, mnem: 549, shape: 105, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294902272, value: 3225550848, spec: 17, mnem: 549, shape: 105, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294902272, value: 3229745152, spec: 17, mnem: 549, shape: 105, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294902272, value: 3229810688, spec: 17, mnem: 65535, shape: 105, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294902272, value: 3233939456, spec: 17, mnem: 549, shape: 105, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294902272, value: 3234004992, spec: 17, mnem: 549, shape: 105, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909697, value: 3221618688, spec: 22, mnem: 549, shape: 106, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909697, value: 3225812992, spec: 22, mnem: 549, shape: 106, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909697, value: 3230007296, spec: 22, mnem: 549, shape: 106, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909697, value: 3234201600, spec: 22, mnem: 549, shape: 106, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909697, value: 3221619200, spec: 22, mnem: 550, shape: 106, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909697, value: 3225813504, spec: 22, mnem: 550, shape: 106, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909697, value: 3230007808, spec: 22, mnem: 550, shape: 106, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909697, value: 3234202112, spec: 22, mnem: 550, shape: 106, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4290715523, value: 3221619840, spec: 23, mnem: 65535, shape: 107, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909827, value: 3221619712, spec: 24, mnem: 549, shape: 107, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909827, value: 3225814016, spec: 24, mnem: 549, shape: 107, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909827, value: 3230008320, spec: 24, mnem: 549, shape: 107, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909827, value: 3230008448, spec: 24, mnem: 65535, shape: 107, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909699, value: 3234202624, spec: 23, mnem: 549, shape: 107, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4290715523, value: 3221620352, spec: 23, mnem: 65535, shape: 107, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909827, value: 3221620224, spec: 24, mnem: 550, shape: 107, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909827, value: 3225814528, spec: 24, mnem: 550, shape: 107, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909827, value: 3230008832, spec: 24, mnem: 550, shape: 107, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909827, value: 3230008960, spec: 24, mnem: 65535, shape: 107, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909699, value: 3234203136, spec: 23, mnem: 550, shape: 107, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294836252, value: 3230662660, spec: 18, mnem: 65535, shape: 108, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294901788, value: 3230662656, spec: 19, mnem: 551, shape: 108, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294901788, value: 3230728192, spec: 19, mnem: 552, shape: 108, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294901784, value: 3234856960, spec: 18, mnem: 551, shape: 108, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294901784, value: 3234922496, spec: 18, mnem: 552, shape: 108, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294967040, value: 3221749760, spec: 24, mnem: 553, shape: 0, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294778876, value: 3222077444, spec: 26, mnem: 65535, shape: 109, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294942712, value: 3222011904, spec: 27, mnem: 553, shape: 109, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294942712, value: 3222044672, spec: 27, mnem: 553, shape: 109, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294942716, value: 3222077440, spec: 28, mnem: 553, shape: 109, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294942716, value: 3222110208, spec: 28, mnem: 553, shape: 109, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294942712, value: 3222142976, spec: 27, mnem: 553, shape: 109, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294942716, value: 3222175744, spec: 28, mnem: 553, shape: 109, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294942716, value: 3222175748, spec: 28, mnem: 65535, shape: 109, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294909950, value: 3222208514, spec: 28, mnem: 65535, shape: 109, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294942718, value: 3222208512, spec: 29, mnem: 553, shape: 109, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294942718, value: 3222241280, spec: 29, mnem: 553, shape: 109, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294967295, value: 3225944064, spec: 32, mnem: 65535, shape: 0, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294967295, value: 3225944065, spec: 32, mnem: 553, shape: 0, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294967294, value: 3225944066, spec: 31, mnem: 65535, shape: 0, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294967292, value: 3225944068, spec: 30, mnem: 65535, shape: 0, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294967288, value: 3225944072, spec: 29, mnem: 65535, shape: 0, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294967295, value: 3225944064, spec: 32, mnem: 65535, shape: 0, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294967295, value: 3225944065, spec: 32, mnem: 553, shape: 0, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294967294, value: 3225944066, spec: 31, mnem: 65535, shape: 0, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294967292, value: 3225944068, spec: 30, mnem: 65535, shape: 0, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294967288, value: 3225944072, spec: 29, mnem: 65535, shape: 0, neq_at: 242, neq_n: 0, sme: 1 },
Enc { mask: 4294836224, value: 3226206208, spec: 15, mnem: 65535, shape: 0, neq_at: 242, neq_n: 1, sme: 1 },
Enc { mask: 4294950912, value: 3226419200, spec: 18, mnem: 65535, shape: 0, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294868992, value: 3226370048, spec: 16, mnem: 65535, shape: 0, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294938112, value: 3226206208, spec: 20, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294938368, value: 3226206720, spec: 21, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294938496, value: 3226206976, spec: 22, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294938560, value: 3226207104, spec: 23, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294938592, value: 3226207168, spec: 24, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294938592, value: 3226207200, spec: 24, mnem: 554, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294937600, value: 3226207232, spec: 19, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294936576, value: 3226208256, spec: 18, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294938112, value: 3226337280, spec: 20, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294938368, value: 3226337792, spec: 21, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294938496, value: 3226338048, spec: 22, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294938560, value: 3226338176, spec: 23, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294938592, value: 3226338240, spec: 24, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294938592, value: 3226338272, spec: 24, mnem: 554, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294937600, value: 3226338304, spec: 19, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294936576, value: 3226339328, spec: 18, mnem: 65535, shape: 110, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294954496, value: 3226402816, spec: 21, mnem: 65535, shape: 111, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294954752, value: 3226403328, spec: 22, mnem: 65535, shape: 111, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294954880, value: 3226403584, spec: 23, mnem: 65535, shape: 111, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294954944, value: 3226403712, spec: 24, mnem: 65535, shape: 111, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294954976, value: 3226403776, spec: 25, mnem: 65535, shape: 111, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294954976, value: 3226403808, spec: 25, mnem: 554, shape: 111, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294953984, value: 3226403840, spec: 20, mnem: 65535, shape: 111, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294952960, value: 3226404864, spec: 19, mnem: 65535, shape: 111, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294885376, value: 3230138368, spec: 17, mnem: 65535, shape: 0, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294950912, value: 3230269440, spec: 18, mnem: 65535, shape: 0, neq_at: 243, neq_n: 0, sme: 1 },
Enc { mask: 4294950944, value: 3230334976, spec: 19, mnem: 65535, shape: 0, neq_at: 243, neq_n: 1, sme: 1 },
Enc { mask: 4294950944, value: 3230335008, spec: 19, mnem: 65535, shape: 0, neq_at: 244, neq_n: 0, sme: 1 },
Enc { mask: 4294754304, value: 3230400512, spec: 16, mnem: 65535, shape: 0, neq_at: 244, neq_n: 0, sme: 1 },
Enc { mask: 4294492160, value: 3230171136, spec: 15, mnem: 65535, shape: 0, neq_at: 244, neq_n: 1, sme: 1 },
Enc { mask: 4294459393, value: 3230154753, spec: 15, mnem: 65535, shape: 0, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294954019, value: 3230334976, spec: 23, mnem: 311, shape: 112, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294954019, value: 3230336000, spec: 23, mnem: 65535, shape: 112, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294952995, value: 3230337024, spec: 22, mnem: 65535, shape: 112, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294885379, value: 3230171136, spec: 19, mnem: 65535, shape: 113, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294888451, value: 3230302208, spec: 21, mnem: 311, shape: 113, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294888451, value: 3230303232, spec: 21, mnem: 65535, shape: 113, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294887427, value: 3230304256, spec: 20, mnem: 65535, shape: 113, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294757379, value: 3230433280, spec: 20, mnem: 555, shape: 113, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294757379, value: 3230434304, spec: 20, mnem: 65535, shape: 113, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294756355, value: 3230435328, spec: 19, mnem: 65535, shape: 113, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294852609, value: 3230154752, spec: 17, mnem: 65535, shape: 114, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294855681, value: 3230285824, spec: 19, mnem: 311, shape: 114, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294855681, value: 3230286848, spec: 19, mnem: 65535, shape: 114, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294854657, value: 3230287872, spec: 18, mnem: 65535, shape: 114, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294724609, value: 3230416896, spec: 18, mnem: 555, shape: 114, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294724609, value: 3230417920, spec: 18, mnem: 65535, shape: 114, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294723585, value: 3230418944, spec: 17, mnem: 65535, shape: 114, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294836224, value: 3234332672, spec: 15, mnem: 65535, shape: 115, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294839296, value: 3234463744, spec: 17, mnem: 311, shape: 115, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294839296, value: 3234464768, spec: 17, mnem: 65535, shape: 115, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294838272, value: 3234465792, spec: 16, mnem: 65535, shape: 115, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294708224, value: 3234594816, spec: 16, mnem: 555, shape: 115, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294708224, value: 3234595840, spec: 16, mnem: 65535, shape: 115, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294707200, value: 3234596864, spec: 15, mnem: 65535, shape: 115, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294885376, value: 3231186944, spec: 17, mnem: 65535, shape: 0, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294950912, value: 3231318016, spec: 18, mnem: 65535, shape: 0, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294950944, value: 3231383584, spec: 19, mnem: 65535, shape: 0, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294754304, value: 3231449088, spec: 16, mnem: 65535, shape: 0, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294492172, value: 3231219716, spec: 17, mnem: 65535, shape: 0, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294954028, value: 3231383552, spec: 23, mnem: 311, shape: 116, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294954028, value: 3231384576, spec: 23, mnem: 65535, shape: 116, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294953004, value: 3231385600, spec: 22, mnem: 65535, shape: 116, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294885388, value: 3231219712, spec: 19, mnem: 65535, shape: 117, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294888460, value: 3231350784, spec: 21, mnem: 311, shape: 117, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294888460, value: 3231351808, spec: 21, mnem: 65535, shape: 117, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294887436, value: 3231352832, spec: 20, mnem: 65535, shape: 117, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294757388, value: 3231481856, spec: 20, mnem: 555, shape: 117, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294757388, value: 3231482880, spec: 20, mnem: 65535, shape: 117, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294756364, value: 3231483904, spec: 19, mnem: 65535, shape: 117, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294852616, value: 3231203328, spec: 17, mnem: 65535, shape: 118, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294855688, value: 3231334400, spec: 19, mnem: 311, shape: 118, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294855688, value: 3231335424, spec: 19, mnem: 65535, shape: 118, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294854664, value: 3231336448, spec: 18, mnem: 65535, shape: 118, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294724616, value: 3231465472, spec: 18, mnem: 555, shape: 118, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294724616, value: 3231466496, spec: 18, mnem: 65535, shape: 118, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4294723592, value: 3231467520, spec: 17, mnem: 65535, shape: 118, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293918732, value: 3238002700, spec: 14, mnem: 65535, shape: 119, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293918748, value: 3238002688, spec: 15, mnem: 556, shape: 119, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293918748, value: 3238002692, spec: 15, mnem: 557, shape: 119, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293918748, value: 3238002696, spec: 15, mnem: 558, shape: 119, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293918748, value: 3238002704, spec: 15, mnem: 559, shape: 119, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293918748, value: 3238002708, spec: 15, mnem: 560, shape: 119, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293918748, value: 3238002712, spec: 15, mnem: 561, shape: 119, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293922844, value: 3246391296, spec: 16, mnem: 556, shape: 120, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293922844, value: 3246391304, spec: 16, mnem: 558, shape: 120, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293922844, value: 3246391312, spec: 16, mnem: 559, shape: 120, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293922844, value: 3246391320, spec: 16, mnem: 561, shape: 120, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293922840, value: 3246395392, spec: 15, mnem: 562, shape: 121, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293922840, value: 3246395400, spec: 15, mnem: 563, shape: 121, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293922840, value: 3246395408, spec: 15, mnem: 564, shape: 121, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293922840, value: 3246395416, spec: 15, mnem: 565, shape: 121, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293922840, value: 3250589696, spec: 15, mnem: 566, shape: 121, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293922840, value: 3250589704, spec: 15, mnem: 567, shape: 121, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293922840, value: 3250589712, spec: 15, mnem: 568, shape: 121, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293922840, value: 3250589720, spec: 15, mnem: 569, shape: 121, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3239051264, spec: 17, mnem: 556, shape: 122, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3239051272, spec: 17, mnem: 558, shape: 122, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3239051280, spec: 17, mnem: 559, shape: 122, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3239051288, spec: 17, mnem: 561, shape: 122, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955624, value: 3239051304, spec: 16, mnem: 65535, shape: 122, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3239051296, spec: 17, mnem: 557, shape: 122, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3239051312, spec: 17, mnem: 560, shape: 122, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955632, value: 3239055360, spec: 16, mnem: 393, shape: 123, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955632, value: 3239055376, spec: 16, mnem: 394, shape: 123, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955632, value: 3239055392, spec: 16, mnem: 391, shape: 123, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955632, value: 3239055408, spec: 16, mnem: 392, shape: 123, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243245568, spec: 17, mnem: 393, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243245576, spec: 17, mnem: 570, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243245584, spec: 17, mnem: 394, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243245592, spec: 17, mnem: 571, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243245600, spec: 17, mnem: 572, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243245608, spec: 17, mnem: 65535, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243245616, spec: 17, mnem: 573, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243245624, spec: 17, mnem: 344, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243249664, spec: 17, mnem: 154, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243249672, spec: 17, mnem: 344, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243249680, spec: 17, mnem: 155, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243249688, spec: 17, mnem: 345, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243249696, spec: 17, mnem: 154, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243249704, spec: 17, mnem: 174, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243249712, spec: 17, mnem: 155, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3243249720, spec: 17, mnem: 209, shape: 124, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957688, value: 3247439872, spec: 18, mnem: 556, shape: 125, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957688, value: 3247439880, spec: 18, mnem: 558, shape: 125, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957688, value: 3247439888, spec: 18, mnem: 559, shape: 125, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957688, value: 3247439896, spec: 18, mnem: 561, shape: 125, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3247443968, spec: 17, mnem: 562, shape: 126, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3247443976, spec: 17, mnem: 563, shape: 126, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3247443984, spec: 17, mnem: 564, shape: 126, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3247443992, spec: 17, mnem: 565, shape: 126, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957688, value: 3251634176, spec: 18, mnem: 393, shape: 127, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957688, value: 3251634184, spec: 18, mnem: 154, shape: 127, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957688, value: 3251634192, spec: 18, mnem: 394, shape: 127, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957688, value: 3251634200, spec: 18, mnem: 155, shape: 127, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957680, value: 3251636224, spec: 17, mnem: 574, shape: 128, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957680, value: 3251636240, spec: 17, mnem: 575, shape: 128, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3251638272, spec: 17, mnem: 566, shape: 126, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3251638280, spec: 17, mnem: 567, shape: 126, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3251638288, spec: 17, mnem: 568, shape: 126, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955640, value: 3251638296, spec: 17, mnem: 569, shape: 126, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955632, value: 3251634208, spec: 16, mnem: 344, shape: 123, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955632, value: 3251638304, spec: 16, mnem: 570, shape: 123, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3239084032, spec: 18, mnem: 556, shape: 129, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3239084040, spec: 18, mnem: 558, shape: 129, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3239084048, spec: 18, mnem: 559, shape: 129, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3239084056, spec: 18, mnem: 561, shape: 129, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955688, value: 3239084072, spec: 17, mnem: 65535, shape: 129, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3239084064, spec: 18, mnem: 557, shape: 129, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3239084080, spec: 18, mnem: 560, shape: 129, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955696, value: 3239088128, spec: 17, mnem: 393, shape: 130, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955696, value: 3239088144, spec: 17, mnem: 394, shape: 130, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955696, value: 3239088160, spec: 17, mnem: 391, shape: 130, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955696, value: 3239088176, spec: 17, mnem: 392, shape: 130, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243278336, spec: 18, mnem: 393, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243278344, spec: 18, mnem: 344, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243278352, spec: 18, mnem: 394, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243278360, spec: 18, mnem: 65535, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243278368, spec: 18, mnem: 572, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243278376, spec: 18, mnem: 576, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243278384, spec: 18, mnem: 573, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243278392, spec: 18, mnem: 577, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243282432, spec: 18, mnem: 154, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243282440, spec: 18, mnem: 344, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243282448, spec: 18, mnem: 155, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243282456, spec: 18, mnem: 345, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243282464, spec: 18, mnem: 154, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243282472, spec: 18, mnem: 174, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243282480, spec: 18, mnem: 155, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3243282488, spec: 18, mnem: 209, shape: 131, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957752, value: 3247472640, spec: 19, mnem: 556, shape: 132, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957752, value: 3247472648, spec: 19, mnem: 558, shape: 132, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957752, value: 3247472656, spec: 19, mnem: 559, shape: 132, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957752, value: 3247472664, spec: 19, mnem: 561, shape: 132, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3247476736, spec: 18, mnem: 562, shape: 133, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3247476744, spec: 18, mnem: 563, shape: 133, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3247476752, spec: 18, mnem: 564, shape: 133, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3247476760, spec: 18, mnem: 565, shape: 133, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957752, value: 3251666944, spec: 19, mnem: 393, shape: 134, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957752, value: 3251666952, spec: 19, mnem: 154, shape: 134, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957752, value: 3251666960, spec: 19, mnem: 394, shape: 134, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957752, value: 3251666968, spec: 19, mnem: 155, shape: 134, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957736, value: 3251668992, spec: 18, mnem: 65535, shape: 134, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957752, value: 3251669000, spec: 19, mnem: 572, shape: 134, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293957752, value: 3251669016, spec: 19, mnem: 573, shape: 134, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3251671040, spec: 18, mnem: 566, shape: 133, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3251671048, spec: 18, mnem: 567, shape: 133, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3251671056, spec: 18, mnem: 568, shape: 133, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293955704, value: 3251671064, spec: 18, mnem: 569, shape: 133, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4292934657, value: 3240154112, spec: 18, mnem: 578, shape: 135, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4292934657, value: 3240154113, spec: 18, mnem: 579, shape: 135, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293983264, value: 3252737024, spec: 19, mnem: 580, shape: 136, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293983264, value: 3252737056, spec: 19, mnem: 581, shape: 136, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293983264, value: 3253785600, spec: 19, mnem: 582, shape: 136, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4293983264, value: 3253785632, spec: 19, mnem: 65535, shape: 136, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4280351745, value: 3240148993, spec: 16, mnem: 65535, shape: 62, neq_at: 245, neq_n: 0, sme: 1 },
Enc { mask: 4280351745, value: 3240148992, spec: 16, mnem: 525, shape: 62, neq_at: 245, neq_n: 1, sme: 1 },
Enc { mask: 4292934657, value: 3240148992, spec: 18, mnem: 524, shape: 62, neq_at: 246, neq_n: 0, sme: 1 },
Enc { mask: 4280351745, value: 3240150016, spec: 16, mnem: 501, shape: 62, neq_at: 246, neq_n: 0, sme: 1 },
Enc { mask: 4280351745, value: 3240150017, spec: 16, mnem: 502, shape: 62, neq_at: 246, neq_n: 0, sme: 1 },
Enc { mask: 4280351747, value: 3240151041, spec: 17, mnem: 65535, shape: 137, neq_at: 246, neq_n: 0, sme: 1 },
Enc { mask: 4280351747, value: 3240151040, spec: 17, mnem: 525, shape: 137, neq_at: 246, neq_n: 1, sme: 1 },
Enc { mask: 4292934659, value: 3240151040, spec: 19, mnem: 524, shape: 137, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280351747, value: 3240152064, spec: 17, mnem: 501, shape: 137, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280351747, value: 3240152065, spec: 17, mnem: 502, shape: 137, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280351745, value: 3240153088, spec: 16, mnem: 578, shape: 62, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280351745, value: 3240153089, spec: 16, mnem: 579, shape: 62, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280350816, value: 3240155232, spec: 16, mnem: 65535, shape: 138, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280351840, value: 3240155136, spec: 17, mnem: 580, shape: 138, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280351840, value: 3240155168, spec: 17, mnem: 581, shape: 138, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280351840, value: 3240155200, spec: 17, mnem: 582, shape: 138, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280351840, value: 3240156160, spec: 17, mnem: 301, shape: 138, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280351840, value: 3240156192, spec: 17, mnem: 302, shape: 138, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280351840, value: 3240156224, spec: 17, mnem: 300, shape: 138, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966305, value: 3240222720, spec: 24, mnem: 342, shape: 139, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966305, value: 3240222752, spec: 24, mnem: 343, shape: 139, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966305, value: 3240288256, spec: 24, mnem: 339, shape: 139, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966305, value: 3240288288, spec: 24, mnem: 340, shape: 139, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966371, value: 3241271296, spec: 26, mnem: 342, shape: 140, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966371, value: 3241271328, spec: 26, mnem: 343, shape: 140, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966371, value: 3241336832, spec: 26, mnem: 339, shape: 140, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966371, value: 3241336864, spec: 26, mnem: 340, shape: 140, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966368, value: 3241467904, spec: 24, mnem: 331, shape: 141, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966368, value: 3241467936, spec: 24, mnem: 356, shape: 141, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966371, value: 3241664512, spec: 26, mnem: 578, shape: 140, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966371, value: 3241664514, spec: 26, mnem: 579, shape: 140, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966304, value: 3240157184, spec: 23, mnem: 331, shape: 57, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966304, value: 3240157216, spec: 23, mnem: 356, shape: 57, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966304, value: 3244351488, spec: 23, mnem: 332, shape: 57, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966304, value: 3244351520, spec: 23, mnem: 358, shape: 57, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966304, value: 3240353792, spec: 23, mnem: 583, shape: 57, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966304, value: 3240353824, spec: 23, mnem: 584, shape: 57, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966304, value: 3244548096, spec: 23, mnem: 585, shape: 57, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966304, value: 3244548128, spec: 23, mnem: 65535, shape: 57, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966304, value: 3240419328, spec: 23, mnem: 331, shape: 57, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966304, value: 3244613632, spec: 23, mnem: 332, shape: 57, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966273, value: 3248545792, spec: 23, mnem: 331, shape: 142, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966273, value: 3248545793, spec: 23, mnem: 586, shape: 142, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4282383361, value: 3240484864, spec: 21, mnem: 587, shape: 143, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4282383361, value: 3240484865, spec: 21, mnem: 588, shape: 143, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966273, value: 3240550400, spec: 23, mnem: 352, shape: 142, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966273, value: 3240550401, spec: 23, mnem: 589, shape: 142, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966273, value: 3244744704, spec: 23, mnem: 353, shape: 142, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966273, value: 3244744705, spec: 23, mnem: 590, shape: 142, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966273, value: 3248939008, spec: 23, mnem: 352, shape: 142, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966273, value: 3248939009, spec: 23, mnem: 589, shape: 142, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966273, value: 3253133312, spec: 23, mnem: 353, shape: 142, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966273, value: 3253133313, spec: 23, mnem: 590, shape: 142, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4290313249, value: 3240681472, spec: 20, mnem: 65535, shape: 144, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966305, value: 3249070080, spec: 24, mnem: 591, shape: 144, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966305, value: 3249135616, spec: 24, mnem: 592, shape: 144, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966305, value: 3249201152, spec: 24, mnem: 593, shape: 144, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966305, value: 3249266688, spec: 24, mnem: 65535, shape: 144, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966305, value: 3249332224, spec: 24, mnem: 594, shape: 144, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966305, value: 3249397760, spec: 24, mnem: 65535, shape: 144, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294900769, value: 3249463296, spec: 23, mnem: 65535, shape: 144, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294507553, value: 3253264384, spec: 21, mnem: 65535, shape: 144, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4286577760, value: 3241402368, spec: 23, mnem: 583, shape: 141, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4286577760, value: 3241402400, spec: 23, mnem: 584, shape: 141, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4286577760, value: 3241402432, spec: 23, mnem: 278, shape: 141, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4286577760, value: 3241402464, spec: 23, mnem: 279, shape: 141, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4286577696, value: 3245596704, spec: 22, mnem: 65535, shape: 141, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4286577760, value: 3245596672, spec: 23, mnem: 585, shape: 141, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4286577760, value: 3245596736, spec: 23, mnem: 280, shape: 141, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4282383395, value: 3241533440, spec: 23, mnem: 587, shape: 145, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4282383395, value: 3241533441, spec: 23, mnem: 588, shape: 145, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4282383459, value: 3241598976, spec: 24, mnem: 578, shape: 146, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4282383459, value: 3241598978, spec: 24, mnem: 579, shape: 146, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4290313315, value: 3241730048, spec: 22, mnem: 65535, shape: 146, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966371, value: 3250118656, spec: 26, mnem: 591, shape: 146, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966371, value: 3250184192, spec: 26, mnem: 592, shape: 146, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966371, value: 3250249728, spec: 26, mnem: 593, shape: 146, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966371, value: 3250315264, spec: 26, mnem: 65535, shape: 146, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966371, value: 3250380800, spec: 26, mnem: 594, shape: 146, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294966371, value: 3250446336, spec: 26, mnem: 65535, shape: 146, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294900835, value: 3250511872, spec: 25, mnem: 65535, shape: 146, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4294507619, value: 3254312960, spec: 23, mnem: 65535, shape: 146, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280418273, value: 3240144896, spec: 22, mnem: 12, shape: 147, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280418273, value: 3240144897, spec: 22, mnem: 13, shape: 147, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280418273, value: 3240144928, spec: 22, mnem: 14, shape: 147, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280418273, value: 3240144929, spec: 22, mnem: 15, shape: 147, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280418240, value: 3240144960, spec: 20, mnem: 65535, shape: 147, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280418273, value: 3240145216, spec: 22, mnem: 373, shape: 147, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280418273, value: 3240145217, spec: 22, mnem: 374, shape: 147, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280418272, value: 3240145248, spec: 21, mnem: 65535, shape: 147, neq_at: 247, neq_n: 0, sme: 1 },
Enc { mask: 4280418273, value: 3240145152, spec: 22, mnem: 388, shape: 147, neq_at: 247, neq_n: 1, sme: 1 },
Enc { mask: 4280418273, value: 3240145153, spec: 22, mnem: 389, shape: 147, neq_at: 248, neq_n: 1, sme: 1 },
Enc { mask: 4280418273, value: 3240145184, spec: 22, mnem: 386, shape: 147, neq_at: 249, neq_n: 1, sme: 1 },
Enc { mask: 4280418273, value: 3240145185, spec: 22, mnem: 387, shape: 147, neq_at: 250, neq_n: 1, sme: 1 },
Enc { mask: 4293001185, value: 3240145152, spec: 24, mnem: 380, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4293001185, value: 3240145153, spec: 24, mnem: 381, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4293001185, value: 3240145184, spec: 24, mnem: 378, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4293001185, value: 3240145185, spec: 24, mnem: 379, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280418273, value: 3240145280, spec: 22, mnem: 390, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280418273, value: 3240145281, spec: 22, mnem: 65535, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280418272, value: 3240145312, spec: 21, mnem: 65535, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280418240, value: 3240145344, spec: 20, mnem: 65535, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280418272, value: 3240145408, spec: 21, mnem: 65535, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280418273, value: 3240145440, spec: 22, mnem: 181, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280418273, value: 3240145441, spec: 22, mnem: 182, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280418240, value: 3240145472, spec: 20, mnem: 65535, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280418176, value: 3240145536, spec: 19, mnem: 65535, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280418273, value: 3240145920, spec: 22, mnem: 66, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280418273, value: 3240145921, spec: 22, mnem: 65535, shape: 147, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280549347, value: 3240146944, spec: 24, mnem: 12, shape: 148, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280549347, value: 3240146945, spec: 24, mnem: 13, shape: 148, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280549347, value: 3240146976, spec: 24, mnem: 14, shape: 148, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280549347, value: 3240146977, spec: 24, mnem: 15, shape: 148, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280549314, value: 3240147008, spec: 22, mnem: 65535, shape: 148, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280549347, value: 3240147264, spec: 24, mnem: 373, shape: 148, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280549347, value: 3240147265, spec: 24, mnem: 374, shape: 148, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280549346, value: 3240147296, spec: 23, mnem: 65535, shape: 148, neq_at: 251, neq_n: 0, sme: 1 },
Enc { mask: 4280549347, value: 3240147200, spec: 24, mnem: 388, shape: 148, neq_at: 251, neq_n: 1, sme: 1 },
Enc { mask: 4280549347, value: 3240147201, spec: 24, mnem: 389, shape: 148, neq_at: 252, neq_n: 1, sme: 1 },
Enc { mask: 4280549347, value: 3240147232, spec: 24, mnem: 386, shape: 148, neq_at: 253, neq_n: 1, sme: 1 },
Enc { mask: 4280549347, value: 3240147233, spec: 24, mnem: 387, shape: 148, neq_at: 254, neq_n: 1, sme: 1 },
Enc { mask: 4293132259, value: 3240147200, spec: 26, mnem: 380, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4293132259, value: 3240147201, spec: 26, mnem: 381, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4293132259, value: 3240147232, spec: 26, mnem: 378, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4293132259, value: 3240147233, spec: 26, mnem: 379, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4280549347, value: 3240147328, spec: 24, mnem: 390, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4280549347, value: 3240147329, spec: 24, mnem: 65535, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4280549346, value: 3240147360, spec: 23, mnem: 65535, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4280549314, value: 3240147392, spec: 22, mnem: 65535, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4280549346, value: 3240147456, spec: 23, mnem: 65535, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4280549347, value: 3240147488, spec: 24, mnem: 181, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4280549347, value: 3240147489, spec: 24, mnem: 182, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4280549314, value: 3240147520, spec: 22, mnem: 65535, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4280549250, value: 3240147584, spec: 21, mnem: 65535, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4280549347, value: 3240147968, spec: 24, mnem: 66, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4280549347, value: 3240147969, spec: 24, mnem: 65535, shape: 148, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4281401313, value: 3240140800, spec: 22, mnem: 12, shape: 149, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4281401313, value: 3240140801, spec: 22, mnem: 13, shape: 149, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4281401313, value: 3240140832, spec: 22, mnem: 14, shape: 149, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4281401313, value: 3240140833, spec: 22, mnem: 15, shape: 149, neq_at: 255, neq_n: 0, sme: 1 },
Enc { mask: 4281401313, value: 3240141056, spec: 22, mnem: 388, shape: 149, neq_at: 255, neq_n: 1, sme: 1 },
Enc { mask: 4281401313, value: 3240141057, spec: 22, mnem: 389, shape: 149, neq_at: 256, neq_n: 1, sme: 1 },
Enc { mask: 4281401313, value: 3240141088, spec: 22, mnem: 386, shape: 149, neq_at: 257, neq_n: 1, sme: 1 },
Enc { mask: 4281401313, value: 3240141089, spec: 22, mnem: 387, shape: 149, neq_at: 258, neq_n: 1, sme: 1 },
Enc { mask: 4293984225, value: 3240141056, spec: 24, mnem: 380, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4293984225, value: 3240141057, spec: 24, mnem: 381, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4293984225, value: 3240141088, spec: 24, mnem: 378, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4293984225, value: 3240141089, spec: 24, mnem: 379, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401313, value: 3240141184, spec: 22, mnem: 390, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401313, value: 3240141185, spec: 22, mnem: 65535, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401312, value: 3240141312, spec: 21, mnem: 65535, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401313, value: 3240141344, spec: 22, mnem: 181, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401313, value: 3240141345, spec: 22, mnem: 182, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401280, value: 3240141376, spec: 20, mnem: 65535, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401216, value: 3240141440, spec: 19, mnem: 65535, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401313, value: 3240141568, spec: 22, mnem: 7, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401313, value: 3240141569, spec: 22, mnem: 65535, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401313, value: 3240141824, spec: 22, mnem: 66, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401313, value: 3240141825, spec: 22, mnem: 65535, shape: 149, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401315, value: 3240142848, spec: 23, mnem: 12, shape: 150, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401315, value: 3240142849, spec: 23, mnem: 13, shape: 150, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401315, value: 3240142880, spec: 23, mnem: 14, shape: 150, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401315, value: 3240142881, spec: 23, mnem: 15, shape: 150, neq_at: 259, neq_n: 0, sme: 1 },
Enc { mask: 4281401315, value: 3240143104, spec: 23, mnem: 388, shape: 150, neq_at: 259, neq_n: 1, sme: 1 },
Enc { mask: 4281401315, value: 3240143105, spec: 23, mnem: 389, shape: 150, neq_at: 260, neq_n: 1, sme: 1 },
Enc { mask: 4281401315, value: 3240143136, spec: 23, mnem: 386, shape: 150, neq_at: 261, neq_n: 1, sme: 1 },
Enc { mask: 4281401315, value: 3240143137, spec: 23, mnem: 387, shape: 150, neq_at: 262, neq_n: 1, sme: 1 },
Enc { mask: 4293984227, value: 3240143104, spec: 25, mnem: 380, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293984227, value: 3240143105, spec: 25, mnem: 381, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293984227, value: 3240143136, spec: 25, mnem: 378, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293984227, value: 3240143137, spec: 25, mnem: 379, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4281401315, value: 3240143232, spec: 23, mnem: 390, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4281401315, value: 3240143233, spec: 23, mnem: 65535, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4281401314, value: 3240143360, spec: 22, mnem: 65535, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4281401315, value: 3240143392, spec: 23, mnem: 181, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4281401315, value: 3240143393, spec: 23, mnem: 182, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4281401282, value: 3240143424, spec: 21, mnem: 65535, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4281401218, value: 3240143488, spec: 20, mnem: 65535, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4281401315, value: 3240143616, spec: 23, mnem: 7, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4281401315, value: 3240143617, spec: 23, mnem: 65535, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4281401315, value: 3240143872, spec: 23, mnem: 66, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4281401315, value: 3240143873, spec: 23, mnem: 65535, shape: 150, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3240101888, spec: 19, mnem: 562, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3240101892, spec: 19, mnem: 562, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3240101896, spec: 19, mnem: 563, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3240101900, spec: 19, mnem: 65535, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958676, value: 3240101908, spec: 18, mnem: 65535, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3240101904, spec: 19, mnem: 564, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3240101912, spec: 19, mnem: 565, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3240102912, spec: 18, mnem: 562, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3240102920, spec: 18, mnem: 563, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3240102928, spec: 18, mnem: 564, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3240102936, spec: 18, mnem: 565, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3240103936, spec: 18, mnem: 344, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3240103944, spec: 18, mnem: 344, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3240103952, spec: 18, mnem: 345, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3240103960, spec: 18, mnem: 344, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3240104968, spec: 18, mnem: 174, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3240104984, spec: 18, mnem: 209, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958660, value: 3244296196, spec: 17, mnem: 65535, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3244296192, spec: 19, mnem: 566, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3244296200, spec: 19, mnem: 567, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3244296208, spec: 19, mnem: 568, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3244296216, spec: 19, mnem: 569, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3244297216, spec: 18, mnem: 566, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3244297224, spec: 18, mnem: 567, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3244297232, spec: 18, mnem: 568, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3244297240, spec: 18, mnem: 569, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3244299272, spec: 18, mnem: 154, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3244299288, spec: 18, mnem: 155, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764382, value: 3240099840, spec: 19, mnem: 556, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764382, value: 3240099848, spec: 19, mnem: 558, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764382, value: 3240099856, spec: 19, mnem: 559, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764382, value: 3240099864, spec: 19, mnem: 561, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958670, value: 3240099852, spec: 19, mnem: 65535, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958686, value: 3240099844, spec: 20, mnem: 557, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958686, value: 3240099860, spec: 20, mnem: 560, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958662, value: 3244294148, spec: 18, mnem: 65535, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764380, value: 3240100864, spec: 18, mnem: 556, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764380, value: 3240100872, spec: 18, mnem: 558, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764380, value: 3240100880, spec: 18, mnem: 559, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764380, value: 3240100888, spec: 18, mnem: 561, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3240100868, spec: 19, mnem: 557, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3240100876, spec: 19, mnem: 65535, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958676, value: 3240100884, spec: 18, mnem: 65535, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958660, value: 3244295172, spec: 17, mnem: 65535, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764376, value: 3240104960, spec: 17, mnem: 154, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764376, value: 3240104976, spec: 17, mnem: 155, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764376, value: 3240105984, spec: 17, mnem: 393, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764376, value: 3240105992, spec: 17, mnem: 394, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764376, value: 3240106000, spec: 17, mnem: 7, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764376, value: 3240106008, spec: 17, mnem: 8, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3240107008, spec: 18, mnem: 393, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3240107016, spec: 18, mnem: 394, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3244301312, spec: 18, mnem: 391, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3244301320, spec: 18, mnem: 392, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3241150464, spec: 19, mnem: 562, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3241150468, spec: 19, mnem: 562, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3241150472, spec: 19, mnem: 563, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3241150476, spec: 19, mnem: 65535, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958676, value: 3241150484, spec: 18, mnem: 65535, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3241150480, spec: 19, mnem: 564, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3241150488, spec: 19, mnem: 565, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3241152512, spec: 18, mnem: 344, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3241152520, spec: 18, mnem: 344, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3241152528, spec: 18, mnem: 345, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3241152536, spec: 18, mnem: 344, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3241153544, spec: 18, mnem: 174, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3241153560, spec: 18, mnem: 209, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958660, value: 3245344772, spec: 17, mnem: 65535, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3245344768, spec: 19, mnem: 566, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3245344776, spec: 19, mnem: 567, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3245344784, spec: 19, mnem: 568, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958684, value: 3245344792, spec: 19, mnem: 569, shape: 151, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3245347848, spec: 18, mnem: 154, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3245347864, spec: 18, mnem: 155, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764382, value: 3241148416, spec: 19, mnem: 556, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764382, value: 3241148424, spec: 19, mnem: 558, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764382, value: 3241148432, spec: 19, mnem: 559, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764382, value: 3241148440, spec: 19, mnem: 561, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958670, value: 3241148428, spec: 19, mnem: 65535, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958686, value: 3241148420, spec: 20, mnem: 557, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958686, value: 3241148436, spec: 20, mnem: 560, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958662, value: 3245342724, spec: 18, mnem: 65535, shape: 153, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764376, value: 3241153536, spec: 17, mnem: 154, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764376, value: 3241153552, spec: 17, mnem: 155, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764376, value: 3241154560, spec: 17, mnem: 393, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764376, value: 3241154568, spec: 17, mnem: 394, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764376, value: 3241154576, spec: 17, mnem: 7, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4289764376, value: 3241154584, spec: 17, mnem: 8, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3241155584, spec: 18, mnem: 393, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3241155592, spec: 18, mnem: 394, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3245349888, spec: 18, mnem: 391, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293958680, value: 3245349896, spec: 18, mnem: 392, shape: 152, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975676, value: 3248490496, spec: 20, mnem: 562, shape: 154, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975676, value: 3248490504, spec: 20, mnem: 563, shape: 154, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975676, value: 3248490512, spec: 20, mnem: 564, shape: 154, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975676, value: 3248490520, spec: 20, mnem: 565, shape: 154, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975672, value: 3248492544, spec: 19, mnem: 344, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975672, value: 3248492560, spec: 19, mnem: 345, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975672, value: 3248492576, spec: 19, mnem: 344, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975672, value: 3248492592, spec: 19, mnem: 344, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975676, value: 3252684800, spec: 20, mnem: 566, shape: 154, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975676, value: 3252684808, spec: 20, mnem: 567, shape: 154, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975676, value: 3252684816, spec: 20, mnem: 568, shape: 154, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975676, value: 3252684824, spec: 20, mnem: 569, shape: 154, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975672, value: 3252687880, spec: 19, mnem: 154, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975672, value: 3252687896, spec: 19, mnem: 155, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4290747448, value: 3248495616, spec: 22, mnem: 383, shape: 156, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4290747448, value: 3248495624, spec: 22, mnem: 384, shape: 156, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4290747448, value: 3248495632, spec: 22, mnem: 7, shape: 156, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4290747448, value: 3248495640, spec: 22, mnem: 8, shape: 156, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4294941752, value: 3248757760, spec: 23, mnem: 383, shape: 156, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4294941752, value: 3248757768, spec: 23, mnem: 384, shape: 156, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4294941752, value: 3252952064, spec: 23, mnem: 375, shape: 156, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4294941752, value: 3252952072, spec: 23, mnem: 376, shape: 156, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288781374, value: 3248488448, spec: 20, mnem: 556, shape: 157, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288781374, value: 3248488456, spec: 20, mnem: 558, shape: 157, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288781374, value: 3248488464, spec: 20, mnem: 559, shape: 157, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288781374, value: 3248488472, spec: 20, mnem: 561, shape: 157, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975678, value: 3248488452, spec: 21, mnem: 557, shape: 157, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975678, value: 3248488460, spec: 21, mnem: 65535, shape: 157, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975670, value: 3248488468, spec: 20, mnem: 65535, shape: 157, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975654, value: 3252682756, spec: 19, mnem: 65535, shape: 157, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975672, value: 3248492552, spec: 19, mnem: 393, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975672, value: 3248492568, spec: 19, mnem: 394, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975672, value: 3252686856, spec: 19, mnem: 391, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292975672, value: 3252686872, spec: 19, mnem: 392, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288781368, value: 3248493568, spec: 18, mnem: 154, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288781368, value: 3248493584, spec: 18, mnem: 155, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288781368, value: 3248494592, spec: 18, mnem: 393, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288781368, value: 3248494600, spec: 18, mnem: 394, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288781368, value: 3248494608, spec: 18, mnem: 7, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288781368, value: 3248494616, spec: 18, mnem: 8, shape: 155, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106812, value: 3248556032, spec: 22, mnem: 562, shape: 158, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106812, value: 3248556040, spec: 22, mnem: 563, shape: 158, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106812, value: 3248556048, spec: 22, mnem: 564, shape: 158, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106812, value: 3248556056, spec: 22, mnem: 565, shape: 158, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106808, value: 3248558080, spec: 21, mnem: 344, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106808, value: 3248558096, spec: 21, mnem: 345, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106808, value: 3248558112, spec: 21, mnem: 344, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106808, value: 3248558128, spec: 21, mnem: 344, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106812, value: 3252750336, spec: 22, mnem: 566, shape: 158, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106812, value: 3252750344, spec: 22, mnem: 567, shape: 158, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106812, value: 3252750352, spec: 22, mnem: 568, shape: 158, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106812, value: 3252750360, spec: 22, mnem: 569, shape: 158, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106808, value: 3252753416, spec: 21, mnem: 154, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106808, value: 3252753432, spec: 21, mnem: 155, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4290747512, value: 3248561152, spec: 23, mnem: 383, shape: 160, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4290747512, value: 3248561160, spec: 23, mnem: 384, shape: 160, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4290747512, value: 3248561168, spec: 23, mnem: 7, shape: 160, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4290747512, value: 3248561176, spec: 23, mnem: 8, shape: 160, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4294941816, value: 3248823296, spec: 24, mnem: 383, shape: 160, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4294941816, value: 3248823304, spec: 24, mnem: 384, shape: 160, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4294941816, value: 3253017600, spec: 24, mnem: 375, shape: 160, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4294941816, value: 3253017608, spec: 24, mnem: 376, shape: 160, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288912510, value: 3248553984, spec: 22, mnem: 556, shape: 161, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288912510, value: 3248553992, spec: 22, mnem: 558, shape: 161, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288912510, value: 3248554000, spec: 22, mnem: 559, shape: 161, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288912510, value: 3248554008, spec: 22, mnem: 561, shape: 161, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106814, value: 3248553988, spec: 23, mnem: 557, shape: 161, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106814, value: 3248553996, spec: 23, mnem: 65535, shape: 161, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106806, value: 3248554004, spec: 22, mnem: 65535, shape: 161, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106790, value: 3252748292, spec: 21, mnem: 65535, shape: 161, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106808, value: 3248558088, spec: 21, mnem: 393, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106808, value: 3248558104, spec: 21, mnem: 394, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106808, value: 3252752392, spec: 21, mnem: 391, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4293106808, value: 3252752408, spec: 21, mnem: 392, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288912504, value: 3248559104, spec: 20, mnem: 154, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288912504, value: 3248559120, spec: 20, mnem: 155, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288912504, value: 3248560128, spec: 20, mnem: 393, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288912504, value: 3248560136, spec: 20, mnem: 394, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288912504, value: 3248560144, spec: 20, mnem: 7, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4288912504, value: 3248560152, spec: 20, mnem: 8, shape: 159, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4278190096, value: 3758096400, spec: 9, mnem: 65535, shape: 0, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4292844560, value: 3774873616, spec: 20, mnem: 65535, shape: 0, neq_at: 263, neq_n: 0, sme: 1 },
Enc { mask: 4290805760, value: 3774873600, spec: 11, mnem: 65535, shape: 0, neq_at: 263, neq_n: 1, sme: 1 },
Enc { mask: 4290772992, value: 3779067904, spec: 10, mnem: 65535, shape: 0, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4290772992, value: 3783262208, spec: 10, mnem: 65535, shape: 0, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292870160, value: 3787456512, spec: 12, mnem: 463, shape: 0, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292870160, value: 3789553664, spec: 12, mnem: 595, shape: 0, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4290773008, value: 3787456528, spec: 11, mnem: 65535, shape: 0, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292870160, value: 3758096384, spec: 12, mnem: 419, shape: 162, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292870160, value: 3762290688, spec: 12, mnem: 408, shape: 162, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292870160, value: 3766484992, spec: 12, mnem: 410, shape: 162, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292870160, value: 3770679296, spec: 12, mnem: 429, shape: 162, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292870160, value: 3760193536, spec: 12, mnem: 484, shape: 162, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292870160, value: 3764387840, spec: 12, mnem: 485, shape: 162, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292870160, value: 3768582144, spec: 12, mnem: 486, shape: 162, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292870160, value: 3772776448, spec: 12, mnem: 487, shape: 162, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4294941712, value: 3774873600, spec: 21, mnem: 401, shape: 163, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4294941712, value: 3776970752, spec: 21, mnem: 596, shape: 163, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4291886108, value: 3774906368, spec: 20, mnem: 65535, shape: 164, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292410396, value: 3775954944, spec: 21, mnem: 65535, shape: 164, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292672540, value: 3776479232, spec: 22, mnem: 65535, shape: 164, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292803612, value: 3776741376, spec: 23, mnem: 65535, shape: 164, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292869148, value: 3776872448, spec: 24, mnem: 65535, shape: 164, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292869151, value: 3776937985, spec: 26, mnem: 65535, shape: 164, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4292869150, value: 3776937986, spec: 25, mnem: 65535, shape: 164, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4294966303, value: 3776937984, spec: 27, mnem: 401, shape: 164, neq_at: 264, neq_n: 0, sme: 1 },
Enc { mask: 4294966303, value: 3779035136, spec: 27, mnem: 596, shape: 164, neq_at: 264, neq_n: 0, sme: 1 }
];
static NEQS: &[(u8, u8, u32)] = &[(22, 2, 3), (16, 5, 31), (16, 5, 31), (22, 2, 0), (16, 5, 0), (22, 2, 0), (22, 2, 3), (22, 2, 3), (22, 2, 3), (22, 2, 0), (22, 2, 0), (0, 4, 0), (16, 3, 0), (9, 2, 0), (9, 2, 0), (9, 2, 0), (22, 2, 0), (22, 2, 0), (16, 3, 0), (17, 2, 0), (17, 2, 0), (22, 2, 2), (22, 2, 2), (22, 2, 0), (22, 2, 0), (19, 2, 2), (22, 2, 0), (22, 2, 0), (22, 2, 0), (0, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (16, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (17, 2, 2), (17, 2, 2), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (23, 2, 3), (23, 2, 3), (23, 2, 3), (23, 2, 3), (23, 2, 3), (23, 2, 3), (23, 2, 3), (23, 2, 3), (23, 2, 3), (23, 2, 3), (23, 2, 3), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (23, 2, 0), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (23, 2, 0), (16, 5, 31), (16, 5, 31), (16, 5, 31), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (21, 2, 0), (16, 5, 31), (16, 5, 31), (16, 5, 31), (22, 2, 0), (22, 3, 6), (22, 3, 6), (16, 5, 31), (22, 3, 6), (16, 5, 31), (22, 3, 6), (22, 3, 6), (16, 5, 31), (22, 3, 6), (22, 3, 6), (16, 5, 31), (22, 3, 6), (16, 5, 31), (22, 3, 6), (16, 5, 31), (22, 3, 6), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (21, 2, 0), (22, 2, 3), (22, 2, 3), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (5, 2, 0), (5, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (0, 2, 0), (0, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (10, 3, 0), (15, 2, 0), (0, 2, 0), (0, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (22, 2, 0), (16, 5, 0)];
static MNEMS: &[&str] = &["dup", "tbl", "tbxq", "sel", "histcnt", "fcadd", "fcmla", "add", "sub", "subr", "addpt", "subpt", "smax", "umax", "smin", "umin", "sabd", "uabd", "mul", "smulh", "umulh", "sdiv", "udiv", "sdivr", "udivr", "orr", "eor", "and", "bic", "asr", "lsr", "lsl", "asrd", "sqshl", "uqshl", "srshr", "urshr", "sqshlu", "sxtb", "uxtb", "abs", "neg", "cls", "clz", "cnt", "cnot", "fabs", "fneg", "not", "mla", "mls", "mad", "msb", "eor3", "bsl", "bcax", "bsl1n", "bsl2n", "nbsl", "addvl", "addpl", "addsvl", "addspl", "rdvl", "rdsvl", "pmul", "sqdmulh", "sqrdmulh", "movprfx", "sqinch", "uqinch", "sqdech", "uqdech", "sqincw", "uqincw", "sqdecw", "uqdecw", "sqincd", "uqincd", "sqdecd", "uqdecd", "cntb", "incd", "decd", "incb", "decb", "sqincb", "uqincb", "sqdecb", "uqdecb", "zip1", "uzp1", "trn1", "dupm", "cpy", "pmov", "sunpkhi", "uunpkhi", "rev", "punpkhi", "compact", "lasta", "lastb", "revb", "rbit", "clasta", "clastb", "revd", "cmp", "brkpa", "brkpb", "brkpas", "brkpbs", "brkn", "brkns", "brka", "brkas", "brkb", "brkbs", "ptest", "pfirst", "pfalse", "rdffr", "rdffrs", "ptrue", "ptrues", "cntp", "firstp", "lastp", "sqincp", "uqincp", "sqdecp", "uqdecp", "incp", "decp", "wrffr", "setffr", "whilege", "whilegt", "whilelt", "whilele", "whilehs", "whilehi", "whilelo", "whilels", "ctermeq", "whilewr", "whilerw", "pext", "sqadd", "uqadd", "sqsub", "uqsub", "fdup", "sdot", "udot", "sqdmlalbt", "sqdmlslbt", "cmla", "sqrdcmlah", "smlalb", "smlalt", "umlalb", "umlalt", "smlslb", "smlslt", "umlslb", "umlslt", "sqdmlalb", "sqdmlalt", "sqdmlslb", "sqdmlslt", "sqrdmlah", "sqrdmlsh", "usdot", "sadalp", "uadalp", "urecpe", "ursqrte", "sqabs", "sqneg", "srshl", "urshl", "srshlr", "urshlr", "sqrshl", "uqrshl", "sqshlr", "uqshlr", "sqrshlr", "uqrshlr", "shadd", "uhadd", "shsub", "uhsub", "srhadd", "urhadd", "shsubr", "uhsubr", "subp", "addp", "smaxp", "umaxp", "sminp", "uminp", "suqadd", "usqadd", "sqsubr", "uqsubr", "sudot", "cdot", "smullb", "smullt", "umullb", "umullt", "sqdmullb", "sqdmullt", "saddlb", "saddlt", "uaddlb", "uaddlt", "ssublb", "ssublt", "usublb", "usublt", "sabdlb", "sabdlt", "uabdlb", "uabdlt", "saddwb", "saddwt", "uaddwb", "uaddwt", "ssubwb", "ssubwt", "usubwb", "usubwt", "pmullb", "pmullt", "sshllb", "sshllt", "ushllb", "ushllt", "saddlbt", "ssublbt", "ssubltb", "eorbt", "eortb", "smmla", "usmmla", "ummla", "bext", "bdep", "bgrp", "cadd", "sqcadd", "sabalb", "sabalt", "uabalb", "uabalt", "adclb", "adclt", "sbclb", "sbclt", "ssra", "usra", "srsra", "ursra", "sri", "sli", "saba", "uaba", "sqxtnb", "sqxtnt", "uqxtnb", "uqxtnt", "sqxtunb", "sqxtunt", "sqcvtn", "uqcvtn", "sqcvtun", "sqshrunb", "sqshrunt", "sqrshrunb", "sqrshrunt", "shrnb", "shrnt", "rshrnb", "rshrnt", "sqshrnb", "sqshrnt", "sqrshrnb", "sqrshrnt", "uqshrnb", "uqshrnt", "uqrshrnb", "uqrshrnt", "sqshrn", "uqshrn", "sqshrun", "sqrshrun", "sqrshrn", "uqrshrn", "addhnb", "addhnt", "raddhnb", "raddhnt", "subhnb", "subhnt", "rsubhnb", "rsubhnt", "luti4", "aesmc", "aesimc", "aese", "aesd", "sm4e", "aesemc", "aesdimc", "sm4ekey", "rax1", "pmull", "pmlal", "fmlallbb", "fmlallbt", "fmlalltb", "fmlalltt", "fmlalb", "fmlalt", "frint", "fcvtx", "fcvt", "bfcvt", "frecpx", "fsqrt", "frint32z", "frint32x", "frint64z", "frint64x", "scvtf", "ucvtf", "flogb", "fcvtzs", "fcvtzu", "fdot", "bfdot", "fmlslb", "fmlslt", "bfmlalb", "bfmlalt", "bfmlslb", "bfmlslt", "f1cvt", "bf1cvt", "f1cvtlt", "bf1cvtlt", "fcvtn", "fcvtnb", "bfcvtn", "fcvtnt", "scvtflt", "ucvtflt", "fcvtzsn", "fcvtzun", "frecpe", "frsqrte", "fcm", "fadda", "fsubr", "fabd", "fmulx", "fdivr", "fdiv", "famax", "famin", "bfadd", "bfsub", "bfmul", "bfmaxnm", "bfminnm", "bfmax", "bfmin", "bfscale", "fadd", "fsub", "fmul", "fmaxnm", "fminnm", "fmax", "fmin", "fscale", "bfmla", "bfmls", "fmla", "fmls", "fnmla", "fnmls", "fmad", "fmsb", "fnmad", "fnmsb", "ldr", "prfb", "prfh", "prfw", "prfd", "ld1sh", "ldff1sh", "ld1h", "ldff1h", "ld1w", "ldff1w", "ldnt1sb", "ldnt1b", "ldnt1sh", "ldnt1h", "ldnt1w", "ld1sb", "ldff1sb", "ld1b", "ldff1b", "ld1rb", "ld1rsw", "ld1rh", "ld1rsh", "ld1rw", "ld1rsb", "ld1rd", "ldnt1d", "ld1d", "ld2q", "ld3q", "ld4q", "ld1rqb", "ld1rob", "ld1rqh", "ld1roh", "ld1rqw", "ld1row", "ld1rqd", "ld1rod", "ld1sw", "ldnf1b", "ldnf1sw", "ldnf1h", "ldnf1sh", "ldnf1w", "ldnf1sb", "ldnf1d", "ldff1sw", "ldff1d", "ld2b", "ld3b", "ld4b", "ld2h", "ld3h", "ld4h", "ld2w", "ld3w", "ld4w", "ld2d", "ld3d", "ld4d", "ld1q", "ldnt1sw", "stnt1b", "stnt1h", "stnt1w", "stnt1d", "st2b", "st3b", "st4b", "st2h", "st3h", "st4h", "st2w", "st3w", "st4w", "st2d", "st3d", "st4d", "st2q", "st3q", "st4q", "st1b", "st1h", "st1w", "st1d", "adr", "tbx", "ands", "bics", "eors", "orn", "nor", "nand", "orrs", "orns", "nors", "nands", "psel", "sclamp", "uclamp", "mlapt", "madpt", "sabal", "uabal", "zipq1", "zipq2", "uzpq1", "uzpq2", "tblq", "match", "nmatch", "fmmla", "bfmmla", "fcvtxnt", "fcvtlt", "bfcvtnt", "faddqv", "fmaxnmqv", "fminnmqv", "fmaxqv", "fminqv", "bfclamp", "fclamp", "faddv", "fmaxnmv", "fminnmv", "fmaxv", "fminv", "ftsmul", "frecps", "frsqrts", "fac", "fmopa", "fmops", "smopa", "smops", "sumopa", "sumops", "usmopa", "usmops", "umopa", "umops", "bfmopa", "bfmops", "bmopa", "bmops", "mova", "movaz", "addha", "addva", "zero", "movt", "luti2", "smlall", "usmlall", "smlsll", "umlall", "sumlall", "umlsll", "fmlal", "fmlsl", "bfmlal", "bfmlsl", "smlal", "smlsl", "umlal", "umlsl", "fvdot", "bfvdot", "svdot", "uvdot", "fvdotb", "fvdott", "usvdot", "suvdot", "zip", "uzp", "sqrshr", "uqrshr", "sqrshru", "sqcvt", "uqcvt", "sqcvtu", "fcvtl", "sunpk", "uunpk", "f1cvtl", "bf1cvtl", "frintn", "frintp", "frintm", "frinta", "st1q", "str"];
static SHAPE_RANGE: &[(u32, u32)] = &[(0, 0), (0, 4), (4, 7), (7, 11), (11, 16), (16, 21), (21, 24), (24, 27), (27, 30), (30, 32), (32, 36), (36, 39), (39, 41), (41, 44), (44, 47), (47, 49), (49, 51), (51, 55), (55, 57), (57, 59), (59, 62), (62, 64), (64, 68), (68, 72), (72, 76), (76, 81), (81, 85), (85, 88), (88, 93), (93, 97), (97, 100), (100, 103), (103, 105), (105, 107), (107, 108), (108, 110), (110, 113), (113, 117), (117, 120), (120, 122), (122, 123), (123, 127), (127, 129), (129, 132), (132, 136), (136, 140), (140, 143), (143, 146), (146, 150), (150, 154), (154, 159), (159, 162), (162, 166), (166, 170), (170, 173), (173, 176), (176, 179), (179, 181), (181, 185), (185, 187), (187, 191), (191, 195), (195, 199), (199, 203), (203, 206), (206, 209), (209, 213), (213, 218), (218, 221), (221, 225), (225, 229), (229, 234), (234, 238), (238, 242), (242, 246), (246, 251), (251, 255), (255, 259), (259, 264), (264, 268), (268, 273), (273, 277), (277, 281), (281, 286), (286, 291), (291, 295), (295, 300), (300, 305), (305, 307), (307, 312), (312, 317), (317, 322), (322, 327), (327, 332), (332, 337), (337, 342), (342, 347), (347, 353), (353, 359), (359, 365), (365, 371), (371, 374), (374, 376), (376, 378), (378, 380), (380, 383), (383, 385), (385, 387), (387, 390), (390, 391), (391, 392), (392, 394), (394, 397), (397, 400), (400, 403), (403, 406), (406, 410), (410, 414), (414, 418), (418, 424), (424, 430), (430, 436), (436, 441), (441, 447), (447, 452), (452, 457), (457, 463), (463, 468), (468, 474), (474, 479), (479, 485), (485, 490), (490, 495), (495, 501), (501, 506), (506, 509), (509, 512), (512, 516), (516, 519), (519, 521), (521, 523), (523, 525), (525, 527), (527, 530), (530, 533), (533, 536), (536, 539), (539, 542), (542, 545), (545, 548), (548, 551), (551, 555), (555, 559), (559, 562), (562, 566), (566, 570), (570, 573), (573, 576), (576, 580), (580, 584), (584, 587), (587, 590), (590, 594), (594, 597), (597, 598)];
static SHAPE_FIELDS: &[u32] = &[71446, 134154, 395525, 590848, 134154, 919301, 590848, 71446, 134154, 461061, 525312, 71446, 398352, 134154, 461061, 590848, 71446, 398352, 134154, 1116421, 590848, 398352, 461061, 525312, 398352, 1181957, 590848, 726032, 920069, 852992, 920069, 852992, 71446, 398352, 461061, 525312, 922128, 461061, 525312, 461061, 525312, 71446, 922384, 590848, 71446, 922384, 852992, 71446, 922384, 921861, 590848, 71446, 135952, 920581, 525312, 461061, 328448, 198661, 525312, 71446, 461061, 525312, 198661, 328448, 71446, 267024, 198661, 328448, 71446, 134154, 461061, 852992, 71446, 134154, 461061, 984064, 71446, 1182989, 134154, 461061, 525312, 71446, 134154, 395525, 984064, 71446, 134154, 395525, 71446, 398352, 134154, 461061, 328448, 267024, 134410, 198661, 328448, 134410, 198661, 1245952, 134410, 198661, 328448, 134410, 198661, 133125, 328448, 328448, 71446, 328448, 71446, 1247237, 852992, 71446, 134410, 198661, 852992, 71446, 264197, 590848, 71446, 264197, 198661, 71446, 791568, 723205, 328448, 791568, 723205, 71446, 1246981, 328448, 71446, 791568, 723205, 328449, 71446, 791568, 723205, 1245696, 71446, 920581, 590848, 71446, 920581, 525312, 71446, 398352, 461061, 590848, 71446, 134154, 461061, 590848, 71446, 1184017, 134154, 461061, 525312, 71446, 461061, 590848, 71446, 920331, 461061, 590848, 71446, 920331, 461061, 525312, 71446, 398352, 461061, 71446, 395525, 590848, 922128, 461061, 590848, 461062, 525312, 923414, 398352, 461061, 525312, 71446, 590848, 71446, 922643, 395525, 590849, 71446, 922643, 395525, 590850, 71446, 398352, 461061, 525313, 71446, 398352, 461061, 590849, 398352, 461061, 590848, 134154, 461061, 525312, 922643, 397840, 461061, 590848, 922643, 397840, 920331, 461061, 590848, 71446, 461062, 525312, 71446, 134154, 461061, 328448, 71446, 134154, 918789, 590848, 71446, 1119248, 134154, 395525, 590848, 398352, 69133, 134154, 723205, 398352, 134154, 723205, 656384, 922896, 69133, 134154, 723205, 71703, 791568, 134154, 461061, 656384, 71703, 791568, 134154, 723205, 71703, 922640, 134154, 461061, 71703, 922640, 134154, 461061, 656384, 922896, 134154, 723205, 656384, 71703, 922384, 134154, 723205, 656384, 922384, 134154, 723205, 656384, 791568, 134154, 723205, 656384, 71703, 791568, 134154, 723205, 656384, 71703, 398352, 134154, 723205, 656384, 398352, 68362, 461061, 525312, 71446, 922640, 134154, 461061, 328448, 923415, 790800, 199946, 264197, 328448, 461061, 590848, 922643, 397840, 920330, 461061, 590848, 398352, 265997, 199690, 461061, 1049088, 398352, 265997, 199690, 461061, 1048832, 398352, 265997, 199690, 461061, 1048576, 791568, 69133, 1248266, 723205, 656385, 791568, 69133, 1248266, 723205, 656386, 922384, 69133, 1248266, 723205, 656385, 922384, 69133, 1248266, 723205, 656386, 791568, 69133, 1248266, 723205, 1180676, 1180160, 791568, 69133, 1248266, 723205, 1180676, 1179904, 922384, 69133, 1248266, 723205, 1180676, 1180160, 922384, 69133, 1248266, 723205, 1180676, 1179904, 71446, 134154, 461061, 71446, 461062, 71446, 461063, 71446, 525312, 71446, 134154, 525312, 71446, 525313, 71446, 525314, 265997, 199690, 461061, 790029, 921100, 920844, 656384, 68876, 461062, 525314, 68876, 461061, 525314, 68876, 461061, 525313, 68876, 461061, 525312, 68876, 461062, 1180676, 1179904, 68876, 461061, 1180676, 1179904, 68876, 461061, 1180676, 1180160, 398096, 921359, 790029, 920586, 461061, 917760, 398096, 921359, 790029, 920330, 461061, 917760, 398096, 921359, 790029, 920330, 461061, 918016, 398096, 790029, 920330, 461062, 918017, 398096, 790029, 920330, 461062, 918275, 918016, 398096, 790029, 920330, 461062, 918016, 398096, 790029, 920074, 461062, 918017, 398096, 790029, 920330, 461062, 918018, 917760, 398096, 790029, 920074, 461062, 918016, 398096, 790029, 920074, 461062, 918275, 918016, 398096, 790029, 920330, 461063, 918017, 398096, 790029, 920330, 461063, 918275, 918016, 398096, 790029, 920330, 461063, 918016, 398096, 790029, 920074, 461063, 918017, 398096, 790029, 920330, 461063, 918018, 917760, 398096, 790029, 920074, 461063, 918016, 398352, 461061, 525313, 922384, 461062, 525312, 71446, 398352, 461061, 525314, 922640, 461063, 525312, 461062, 525313, 461063, 525314, 461063, 525312, 461061, 525313, 71446, 461061, 525313, 71446, 461062, 525313, 71446, 461062, 525314, 71446, 461063, 525314, 71446, 398353, 590849, 71446, 398354, 590850, 71446, 398096, 590849, 71446, 398096, 590850, 398096, 790029, 461061, 917760, 398096, 790029, 461061, 918016, 398096, 790029, 461061, 398353, 790029, 461062, 917760, 398353, 790029, 461062, 918016, 790029, 395526, 918016, 398353, 790029, 461062, 398354, 790029, 461063, 917760, 398354, 790029, 461063, 918016, 790029, 395527, 918016, 398354, 790029, 461063, 71446, 791568, 134154, 723205, 790029, 723205, 918272, 723205];
static BUCKET_RANGE: [(u32, u32); 256] = [(0, 0), (0, 0), (0, 0), (0, 0), (0, 188), (188, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 271), (271, 287), (287, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 431), (431, 600), (600, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 750), (750, 922), (922, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1087), (1087, 1099), (1099, 1111), (1111, 1111), (1111, 1111), (1111, 1154), (1154, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1190), (1190, 1269), (1269, 1348), (1348, 1348), (1348, 1348), (1348, 1417), (1417, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1489), (1489, 1690), (1690, 2174), (2174, 2174), (2174, 2174), (2174, 2225), (2225, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2268), (2268, 2277), (2277, 2295), (2295, 2295), (2295, 2295), (2295, 2348), (2348, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399), (2399, 2399)];
static BUCKET_IDS: &[u32] = &[26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 1340, 1341, 1342, 1343, 1344, 1345, 1346, 1347, 1348, 1349, 1350, 1351, 0, 19, 20, 21, 22, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255, 256, 257, 258, 259, 260, 261, 262, 263, 264, 265, 266, 267, 268, 269, 270, 1352, 1353, 1354, 1355, 1356, 1357, 1358, 1359, 1360, 271, 272, 273, 274, 275, 276, 277, 278, 279, 280, 281, 282, 283, 284, 285, 286, 1, 2, 287, 288, 289, 290, 291, 292, 293, 294, 295, 296, 297, 298, 299, 300, 301, 302, 303, 304, 305, 306, 307, 308, 309, 310, 311, 312, 313, 314, 315, 316, 317, 318, 319, 320, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 332, 333, 334, 335, 336, 337, 338, 339, 340, 341, 342, 343, 344, 345, 346, 347, 348, 349, 350, 351, 352, 353, 354, 355, 356, 357, 358, 359, 360, 361, 362, 363, 364, 365, 366, 367, 368, 369, 370, 371, 372, 373, 374, 375, 376, 377, 378, 379, 380, 381, 382, 383, 384, 385, 386, 387, 388, 389, 390, 391, 392, 393, 394, 395, 396, 397, 398, 399, 400, 401, 402, 403, 1361, 1362, 1363, 1364, 1365, 1366, 1367, 1368, 1369, 1370, 1371, 1372, 1373, 1374, 1375, 1376, 1377, 1378, 1379, 1380, 1381, 1382, 1383, 1384, 1385, 3, 404, 405, 406, 407, 408, 409, 410, 411, 412, 413, 414, 415, 416, 417, 418, 419, 420, 421, 422, 423, 424, 425, 426, 427, 428, 429, 430, 431, 432, 433, 434, 435, 436, 437, 438, 439, 440, 441, 442, 443, 444, 445, 446, 447, 448, 449, 450, 451, 452, 453, 454, 455, 456, 457, 458, 459, 460, 461, 462, 463, 464, 465, 466, 467, 468, 469, 470, 471, 472, 473, 474, 475, 476, 477, 478, 479, 480, 481, 482, 483, 484, 485, 486, 487, 488, 489, 490, 491, 492, 493, 494, 495, 496, 497, 498, 499, 500, 501, 502, 503, 504, 505, 506, 507, 508, 509, 510, 511, 512, 513, 514, 515, 516, 517, 518, 519, 520, 521, 522, 523, 524, 525, 526, 527, 528, 529, 530, 531, 532, 533, 534, 535, 536, 537, 538, 539, 540, 541, 542, 543, 544, 545, 546, 547, 548, 549, 550, 551, 552, 553, 1386, 1387, 1388, 1389, 1390, 1391, 1392, 1393, 1394, 1395, 1396, 1397, 1398, 1399, 1400, 1401, 1402, 1403, 23, 554, 555, 556, 557, 558, 559, 560, 561, 562, 563, 564, 565, 566, 567, 568, 569, 570, 571, 572, 573, 574, 575, 576, 577, 578, 579, 580, 581, 582, 583, 584, 585, 586, 587, 588, 589, 590, 591, 592, 593, 594, 595, 596, 597, 598, 599, 600, 601, 602, 603, 604, 605, 606, 607, 608, 609, 610, 611, 612, 613, 614, 615, 616, 617, 618, 619, 620, 621, 622, 623, 624, 625, 626, 627, 628, 629, 630, 631, 632, 633, 634, 635, 636, 637, 638, 639, 640, 641, 642, 643, 644, 645, 646, 647, 648, 649, 650, 651, 652, 653, 654, 655, 656, 657, 658, 659, 660, 661, 662, 663, 664, 665, 666, 667, 668, 669, 670, 671, 672, 673, 674, 675, 676, 677, 678, 679, 680, 681, 682, 683, 684, 685, 686, 687, 688, 689, 690, 691, 692, 693, 694, 695, 696, 697, 698, 699, 700, 1404, 1405, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 24, 25, 701, 702, 703, 704, 705, 706, 707, 708, 709, 710, 711, 712, 713, 714, 715, 716, 717, 718, 719, 720, 721, 722, 723, 724, 725, 726, 727, 728, 729, 730, 731, 732, 733, 734, 735, 736, 737, 738, 739, 740, 741, 742, 743, 744, 745, 746, 747, 748, 749, 750, 751, 752, 753, 754, 755, 756, 757, 758, 759, 760, 761, 762, 763, 764, 765, 766, 767, 768, 769, 770, 771, 772, 773, 774, 775, 776, 777, 778, 779, 780, 781, 782, 783, 784, 785, 786, 787, 788, 789, 790, 791, 792, 793, 794, 795, 796, 1406, 1407, 1408, 1409, 1410, 1411, 1412, 1413, 1414, 1415, 1416, 1417, 1418, 1419, 1420, 1421, 1422, 1423, 1424, 1425, 1426, 1427, 1428, 1429, 1430, 1431, 1432, 1433, 1434, 1435, 1436, 1437, 1438, 1439, 1440, 1441, 1442, 1443, 1444, 1445, 1446, 1447, 1448, 1449, 1450, 1451, 1452, 1453, 1454, 1455, 1456, 1457, 1458, 1459, 1460, 1461, 1462, 1463, 1464, 1465, 18, 797, 798, 799, 800, 801, 802, 803, 804, 805, 806, 807, 808, 809, 810, 811, 812, 813, 814, 815, 816, 817, 818, 819, 820, 821, 822, 823, 824, 825, 826, 827, 828, 829, 830, 831, 832, 833, 834, 835, 836, 837, 838, 839, 840, 841, 842, 843, 844, 845, 846, 847, 848, 849, 850, 851, 852, 853, 854, 855, 856, 857, 858, 859, 860, 861, 862, 863, 864, 865, 866, 867, 868, 869, 870, 871, 872, 873, 874, 875, 876, 877, 878, 879, 880, 881, 882, 883, 884, 885, 886, 887, 888, 889, 890, 891, 892, 893, 894, 895, 896, 897, 898, 899, 900, 901, 902, 903, 904, 905, 906, 907, 908, 909, 910, 911, 912, 913, 914, 915, 916, 917, 918, 919, 920, 921, 922, 923, 924, 925, 926, 927, 928, 929, 930, 931, 932, 933, 934, 935, 1466, 1467, 1468, 1469, 1470, 1471, 1472, 1473, 1474, 1475, 1476, 1477, 1478, 1479, 1480, 1481, 1482, 1483, 1484, 1485, 1486, 1487, 1488, 1489, 1490, 1491, 1492, 1493, 1511, 1512, 1521, 1522, 1527, 1528, 1529, 1531, 1532, 1491, 1492, 1493, 1523, 1524, 1525, 1526, 1530, 1533, 1534, 1535, 1536, 936, 942, 943, 944, 945, 946, 947, 948, 949, 950, 958, 959, 960, 961, 965, 966, 967, 970, 971, 974, 975, 976, 977, 978, 979, 980, 981, 986, 987, 988, 989, 990, 991, 992, 993, 1002, 1003, 1004, 1005, 1006, 1007, 1008, 1009, 937, 938, 939, 940, 941, 942, 951, 952, 953, 954, 955, 956, 957, 962, 963, 964, 965, 968, 969, 972, 973, 982, 983, 984, 985, 994, 995, 996, 997, 998, 999, 1000, 1001, 1010, 1011, 1012, 1491, 1492, 1513, 1514, 1515, 1516, 1537, 1538, 1541, 1542, 1543, 1544, 1549, 1550, 1551, 1552, 1553, 1554, 1555, 1556, 1557, 1558, 1559, 1560, 1561, 1562, 1563, 1564, 1565, 1566, 1567, 1568, 1569, 1570, 1571, 1572, 1573, 1574, 1575, 1576, 1577, 1578, 1579, 1580, 1581, 1582, 1583, 1584, 1585, 1586, 1587, 1588, 1589, 1590, 1591, 1592, 1593, 1594, 1595, 1596, 1597, 1598, 1599, 1600, 1601, 1602, 1603, 1604, 1605, 1606, 1607, 1608, 1609, 1610, 1611, 1612, 1613, 1614, 1615, 1491, 1492, 1517, 1518, 1519, 1520, 1539, 1540, 1545, 1546, 1547, 1548, 1616, 1617, 1618, 1619, 1620, 1621, 1622, 1623, 1624, 1625, 1626, 1627, 1628, 1629, 1630, 1631, 1632, 1633, 1634, 1635, 1636, 1637, 1638, 1639, 1640, 1641, 1642, 1643, 1644, 1645, 1646, 1647, 1648, 1649, 1650, 1651, 1652, 1653, 1654, 1655, 1656, 1657, 1658, 1659, 1660, 1661, 1662, 1663, 1664, 1665, 1666, 1667, 1668, 1669, 1670, 1671, 1672, 1673, 1674, 1675, 1676, 1677, 1678, 1679, 1680, 1681, 1682, 1013, 1014, 1017, 1020, 1021, 1024, 1028, 1029, 1030, 1033, 1034, 1037, 1038, 1039, 1040, 1041, 1042, 1047, 1048, 1049, 1050, 1051, 1052, 1053, 1054, 1063, 1064, 1065, 1066, 1067, 1068, 1069, 1070, 1079, 1080, 1081, 1082, 1083, 1084, 1089, 1090, 1091, 1092, 1093, 1094, 1095, 1096, 1097, 1106, 1107, 1108, 1109, 1110, 1111, 1112, 1113, 1122, 1123, 1124, 1125, 1126, 1127, 1134, 1135, 1136, 1137, 1138, 1139, 1140, 1015, 1016, 1018, 1019, 1022, 1023, 1025, 1026, 1027, 1028, 1031, 1032, 1035, 1036, 1037, 1038, 1043, 1044, 1045, 1046, 1055, 1056, 1057, 1058, 1059, 1060, 1061, 1062, 1071, 1072, 1073, 1074, 1075, 1076, 1077, 1078, 1079, 1080, 1085, 1086, 1087, 1088, 1089, 1098, 1099, 1100, 1101, 1102, 1103, 1104, 1105, 1114, 1115, 1116, 1117, 1118, 1119, 1120, 1121, 1128, 1129, 1130, 1131, 1132, 1133, 1134, 1141, 1142, 1143, 1144, 1145, 1146, 1494, 1495, 1496, 1497, 1498, 1683, 1684, 1685, 1686, 1687, 1688, 1689, 1690, 1691, 1692, 1693, 1694, 1695, 1696, 1697, 1698, 1699, 1700, 1701, 1702, 1703, 1704, 1705, 1706, 1707, 1708, 1709, 1710, 1711, 1712, 1713, 1714, 1715, 1716, 1717, 1718, 1719, 1720, 1721, 1722, 1723, 1724, 1725, 1726, 1727, 1728, 1729, 1730, 1731, 1732, 1733, 1734, 1735, 1736, 1737, 1738, 1739, 1740, 1741, 1742, 1743, 1744, 1745, 1746, 1747, 1748, 1749, 1750, 1751, 1752, 1753, 1754, 1755, 1756, 1757, 1758, 1759, 1760, 1761, 1762, 1763, 1764, 1765, 1766, 1767, 1768, 1769, 1770, 1771, 1772, 1773, 1774, 1775, 1776, 1777, 1778, 1779, 1780, 1781, 1782, 1783, 1784, 1785, 1786, 1787, 1788, 1789, 1790, 1791, 1792, 1793, 1794, 1795, 1796, 1797, 1798, 1799, 1800, 1801, 1802, 1803, 1804, 1805, 1806, 1807, 1808, 1809, 1810, 1811, 1812, 1813, 1814, 1815, 1816, 1817, 1818, 1819, 1820, 1821, 1822, 1823, 1824, 1825, 1826, 1827, 1828, 1829, 1830, 1831, 1832, 1833, 1834, 1835, 1836, 1837, 1838, 1839, 1840, 1841, 1842, 1843, 1844, 1845, 1846, 1847, 1848, 1849, 1850, 1851, 1852, 1853, 1854, 1855, 1856, 1857, 1858, 1859, 1860, 1861, 1862, 1863, 1864, 1865, 1866, 1867, 1868, 1869, 1870, 1871, 1872, 1873, 1874, 1875, 1876, 1877, 1878, 1499, 1500, 1501, 1502, 1503, 1504, 1505, 1506, 1507, 1508, 1509, 1510, 1879, 1880, 1881, 1882, 1883, 1884, 1885, 1886, 1887, 1888, 1889, 1890, 1891, 1892, 1893, 1894, 1895, 1896, 1897, 1898, 1899, 1900, 1901, 1902, 1903, 1904, 1905, 1906, 1907, 1908, 1909, 1910, 1911, 1912, 1913, 1914, 1915, 1916, 1917, 1918, 1919, 1920, 1921, 1922, 1923, 1924, 1925, 1926, 1927, 1928, 1929, 1930, 1931, 1932, 1933, 1934, 1935, 1936, 1937, 1938, 1939, 1940, 1941, 1942, 1943, 1944, 1945, 1946, 1947, 1948, 1949, 1950, 1951, 1952, 1953, 1954, 1955, 1956, 1957, 1958, 1959, 1960, 1961, 1962, 1963, 1964, 1965, 1966, 1967, 1968, 1969, 1970, 1971, 1972, 1973, 1974, 1975, 1976, 1977, 1978, 1979, 1980, 1981, 1982, 1983, 1984, 1985, 1986, 1987, 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997, 1998, 1999, 2000, 2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010, 2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023, 2024, 2025, 2026, 2027, 2028, 2029, 2030, 2031, 2032, 2033, 2034, 2035, 2036, 2037, 2038, 2039, 2040, 2041, 2042, 2043, 2044, 2045, 2046, 2047, 2048, 2049, 2050, 2051, 2052, 2053, 2054, 2055, 2056, 2057, 2058, 2059, 2060, 2061, 2062, 2063, 2064, 2065, 2066, 2067, 2068, 2069, 2070, 2071, 2072, 2073, 2074, 2075, 2076, 2077, 2078, 2079, 2080, 2081, 2082, 2083, 2084, 2085, 2086, 2087, 2088, 2089, 2090, 2091, 2092, 2093, 2094, 2095, 2096, 2097, 2098, 2099, 2100, 2101, 2102, 2103, 2104, 2105, 2106, 2107, 2108, 2109, 2110, 2111, 2112, 2113, 2114, 2115, 2116, 2117, 2118, 2119, 2120, 2121, 2122, 2123, 2124, 2125, 2126, 2127, 2128, 2129, 2130, 2131, 2132, 2133, 2134, 2135, 2136, 2137, 2138, 2139, 2140, 2141, 2142, 2143, 2144, 2145, 2146, 2147, 2148, 2149, 2150, 2151, 2152, 2153, 2154, 2155, 2156, 2157, 2158, 2159, 2160, 2161, 2162, 2163, 2164, 2165, 2166, 2167, 2168, 2169, 2170, 2171, 2172, 2173, 2174, 2175, 2176, 2177, 2178, 2179, 2180, 2181, 2182, 2183, 2184, 2185, 2186, 2187, 2188, 2189, 2190, 2191, 2192, 2193, 2194, 2195, 2196, 2197, 2198, 2199, 2200, 2201, 2202, 2203, 2204, 2205, 2206, 2207, 2208, 2209, 2210, 2211, 2212, 2213, 2214, 2215, 2216, 2217, 2218, 2219, 2220, 2221, 2222, 2223, 2224, 2225, 2226, 2227, 2228, 2229, 2230, 2231, 2232, 2233, 2234, 2235, 2236, 2237, 2238, 2239, 2240, 2241, 2242, 2243, 2244, 2245, 2246, 2247, 2248, 2249, 2250, 2251, 2252, 2253, 2254, 2255, 2256, 2257, 2258, 2259, 2260, 2261, 2262, 2263, 2264, 2265, 2266, 2267, 2268, 2269, 2270, 2271, 2272, 2273, 2274, 2275, 2276, 2277, 2278, 2279, 2280, 2281, 2282, 2283, 2284, 2285, 2286, 2287, 2288, 2289, 2290, 2291, 2292, 2293, 2294, 2295, 2296, 2297, 2298, 2299, 2300, 2301, 2302, 2303, 2304, 2305, 2306, 2307, 2308, 2309, 2310, 2311, 2312, 2313, 2314, 2315, 2316, 2317, 2318, 2319, 2320, 2321, 2322, 2323, 2324, 2325, 2326, 2327, 2328, 2329, 2330, 2331, 2332, 2333, 2334, 2335, 2336, 2337, 2338, 2339, 2340, 2341, 2342, 2343, 2344, 2345, 2346, 2347, 2348, 2349, 2350, 1147, 1148, 1149, 1150, 1151, 1152, 1153, 1154, 1155, 1156, 1157, 1158, 1159, 1160, 1161, 1164, 1165, 1166, 1167, 1172, 1173, 1174, 1175, 1176, 1177, 1178, 1179, 1187, 1188, 1189, 1190, 1191, 1192, 1193, 1194, 1202, 1203, 1204, 1205, 1206, 1207, 1208, 1209, 1217, 1218, 1219, 1220, 1228, 1229, 1230, 1231, 1150, 1151, 1162, 1163, 1168, 1169, 1170, 1171, 1180, 1181, 1182, 1183, 1184, 1185, 1186, 1195, 1196, 1197, 1198, 1199, 1200, 1201, 1210, 1211, 1212, 1213, 1214, 1215, 1216, 1221, 1222, 1223, 1224, 1225, 1226, 1227, 1232, 1233, 1234, 1235, 1236, 1237, 1238, 2351, 2359, 2360, 2361, 2362, 2363, 2364, 2365, 2366, 2352, 2353, 2354, 2355, 2356, 2357, 2358, 2367, 2368, 2369, 2370, 2371, 2372, 2373, 2374, 2375, 2376, 2377, 1239, 1240, 1243, 1244, 1247, 1248, 1249, 1252, 1253, 1254, 1255, 1256, 1257, 1258, 1265, 1266, 1267, 1268, 1269, 1270, 1271, 1272, 1273, 1274, 1275, 1276, 1277, 1284, 1285, 1288, 1289, 1292, 1293, 1296, 1297, 1300, 1301, 1304, 1305, 1312, 1313, 1314, 1315, 1316, 1317, 1324, 1325, 1328, 1329, 1332, 1333, 1336, 1337, 1241, 1242, 1245, 1246, 1247, 1250, 1251, 1252, 1259, 1260, 1261, 1262, 1263, 1264, 1274, 1278, 1279, 1280, 1281, 1282, 1283, 1286, 1287, 1290, 1291, 1294, 1295, 1298, 1299, 1302, 1303, 1306, 1307, 1308, 1309, 1310, 1311, 1318, 1319, 1320, 1321, 1322, 1323, 1326, 1327, 1330, 1331, 1334, 1335, 1338, 1339];
static PUBLISHED_VECTORS: &[(u32, u16)] = &[(67543040, 40), (1157681152, 260), (1157682176, 261), (3240143616, 7), (3230662656, 551), (1159749632, 303), (1159750656, 304), (1142005760, 200), (73420800, 60), (79953920, 10), (73422848, 62), (69228544, 61), (3230728192, 552), (69226496, 59), (69246976, 488), (1159914496, 315), (1160244224, 318), (1159913472, 314), (1160243200, 317), (1159783424, 313), (1159782400, 312), (68812800, 27), (624967680, 490), (67141632, 29), (67403776, 32), (73414656, 55), (1157673984, 252), (1157672960, 251), (3244744704, 353), (3244744705, 590), (1695102976, 355), (3253017600, 375), (3240151040, 524), (3244351488, 332), (1695168512, 358), (1686282240, 518), (3248558096, 345), (3240147200, 380), (3240147232, 378), (3240147201, 381), (3240147233, 379), (3252752392, 391), (3248556048, 564), (1692434432, 348), (1692435456, 349), (3252752408, 392), (3248556056, 565), (1692442624, 350), (1692443648, 351), (1692459008, 515), (2174746632, 545), (2174746648, 546), (1694662656, 377), (1695121408, 382), (3253017608, 376), (3243245592, 571), (1157675008, 253), (68878336, 28), (624967696, 491), (2155872264, 547), (2155872280, 548), (621821952, 115), (626016256, 116), (630210560, 117), (634404864, 118), (622346240, 113), (626540544, 114), (620806144, 109), (625000448, 111), (620806160, 110), (625000464, 112), (69221376, 54), (73415680, 56), (77609984, 57), (1157683200, 254), (1151352832, 210), (86540288, 105), (86605824, 106), (67674112, 42), (67739648, 43), (1151361024, 158), (603979776, 108), (67870720, 45), (67805184, 44), (69263360, 81), (622887424, 126), (86081536, 100), (84934656, 94), (631250944, 145), (70312960, 85), (74499072, 83), (623738880, 134), (624476160, 0), (96468992, 93), (68747264, 26), (69220352, 53), (1157664768, 246), (624968192, 492), (1157665792, 247), (3240550400, 352), (3240550401, 589), (1695100928, 354), (1695055872, 369), (67936256, 46), (1694547984, 534), (3248823296, 383), (1696079872, 367), (1678811136, 519), (1694507008, 526), (3240147264, 373), (3240147265, 374), (1677754368, 5), (3244345344, 525), (1695555584, 366), (1688211456, 6), (3241467904, 331), (3248545793, 586), (1686216704, 517), (3241467936, 356), (1695167488, 357), (1695169536, 359), (1679474688, 330), (1677893632, 516), (3241271296, 342), (1695363072, 362), (3241271328, 343), (1695364096, 363), (1695383552, 372), (1695318016, 371), (3248558080, 344), (624541696, 153), (622952448, 127), (1679720448, 341), (1696628736, 397), (3244341504, 388), (3244341536, 386), (1679073280, 520), (1694769152, 527), (1679204352, 522), (1694900224, 529), (3244341505, 389), (3244341537, 387), (1679138816, 521), (1694834688, 528), (1679269888, 523), (1694965760, 530), (3248558088, 393), (3248556032, 562), (1688242176, 327), (1679853568, 323), (1679857664, 324), (1679861760, 325), (1679865856, 326), (1688246272, 328), (3248558104, 394), (3248556040, 563), (1688248320, 346), (1688249344, 347), (1679876096, 514), (2157969416, 535), (2172649496, 536), (1696636928, 398), (1696235520, 385), (1695186944, 370), (68001792, 47), (1696645120, 399), (1700806656, 395), (1700814848, 396), (1696653312, 400), (1695428608, 364), (1694504960, 532), (1679523840, 333), (1679327232, 329), (1679597568, 336), (1679589376, 335), (1679663104, 338), (1679654912, 337), (3250380800, 594), (3250249728, 593), (3250118656, 591), (3250184192, 592), (1695494144, 365), (1694505984, 533), (3240147328, 390), (1679532032, 334), (3248823304, 384), (1696301056, 368), (1694501888, 531), (3243245576, 570), (3251636224, 574), (3251636240, 575), (1159774208, 4), (70311936, 84), (74498048, 82), (623673344, 133), (86024192, 101), (86089728, 102), (623017984, 128), (2688581632, 419), (2688606208, 429), (2688589824, 408), (3288375296, 463), (2218819584, 421), (2244009984, 427), (2227216384, 423), (2753568768, 434), (2778734592, 440), (2761957376, 436), (2770345984, 438), (2751471616, 433), (2776637440, 439), (2759860224, 435), (2768248832, 437), (2243985408, 426), (2235596800, 424), (2227208192, 422), (2235613184, 425), (2776670208, 417), (2768281600, 406), (2759892992, 441), (2688598016, 410), (2753617920, 451), (2778783744, 460), (2762006528, 454), (2760957952, 430), (2770395136, 457), (2755715072, 452), (2780880896, 461), (2764103680, 455), (2769346560, 431), (2772492288, 458), (2757812224, 453), (2782978048, 462), (2766200832, 456), (2777735168, 432), (2774589440, 459), (2216747008, 420), (2782945280, 450), (2225135616, 409), (2216730624, 418), (2225119232, 407), (2759876608, 449), (2233524224, 411), (2752552960, 442), (2784010240, 448), (2763038720, 444), (2777718784, 447), (2769330176, 445), (2760941568, 443), (2773524480, 446), (2688581633, 413), (2688606209, 428), (2688589825, 415), (2214625280, 412), (2223013888, 414), (3305144320, 464), (2688598017, 416), (3776937984, 401), (67338240, 31), (67207168, 30), (3230433280, 555), (3230334976, 311), (67158016, 51), (1153488896, 504), (1159757824, 512), (1151338496, 49), (1153486848, 503), (1151339520, 50), (3221490688, 549), (3221622272, 550), (69254144, 68), (3226403808, 554), (67166208, 52), (68157440, 18), (629162512, 495), (633356816, 499), (81804288, 58), (67608576, 41), (1159757840, 513), (629162496, 494), (633356800, 498), (68067328, 48), (629162000, 493), (633356304, 497), (68681728, 25), (633356288, 496), (622883856, 148), (622388224, 121), (626573312, 120), (1159789568, 322), (86652928, 95), (69231616, 65), (1159788544, 321), (1157654528, 237), (1157655552, 238), (2214641664, 402), (2239807488, 405), (2223030272, 403), (2231418880, 404), (622870528, 500), (626049024, 119), (622387200, 124), (622452736, 125), (87048192, 99), (1159751680, 305), (1159752704, 306), (1159787520, 320), (86474752, 104), (622456832, 122), (626585600, 123), (79648768, 64), (79646720, 63), (87310336, 98), (86278144, 103), (86933504, 107), (1159731200, 287), (1159732224, 288), (1159755776, 309), (1159756800, 310), (1157691392, 270), (1140904960, 505), (1157677056, 256), (1157678080, 257), (67895296, 16), (1157640192, 225), (1157641216, 226), (1141153792, 175), (1157627904, 217), (1157660672, 243), (1157628928, 218), (1157644288, 229), (1157645312, 230), (1166069760, 262), (1166070784, 263), (3240152064, 501), (3241336832, 339), (1695299584, 360), (68419584, 21), (68550656, 23), (3252753416, 154), (620773904, 3), (623677440, 136), (1141932032, 191), (1159729152, 285), (1159730176, 286), (1142063104, 193), (1142325248, 197), (1157690368, 269), (1159979008, 316), (1159786496, 319), (3240146944, 12), (1142202368, 201), (3240146976, 14), (1142333440, 203), (3252750336, 566), (1151369216, 160), (3248553984, 556), (1151370240, 161), (3252750344, 567), (1151377408, 164), (3248553992, 558), (1151378432, 165), (1157666816, 248), (2692743176, 537), (2692743192, 538), (68288512, 19), (1151385600, 211), (1151386624, 212), (1141415936, 179), (1142456320, 149), (1157748736, 255), (3240353792, 583), (1160855552, 278), (3244548096, 585), (1160859648, 280), (69269504, 88), (81840128, 79), (73451520, 71), (623542272, 131), (77645824, 75), (1151344640, 168), (1140852736, 156), (1151345664, 169), (1151348736, 170), (1140853760, 157), (1151349760, 171), (3240147968, 66), (1151393792, 215), (1151394816, 216), (69267456, 86), (81838080, 77), (73449472, 69), (623411200, 129), (77643776, 73), (1141481472, 180), (1151365120, 159), (1151340544, 172), (1151341568, 173), (1151398912, 67), (1141538816, 185), (1141800960, 189), (3252737024, 580), (1168648192, 301), (1159735296, 291), (1159736320, 292), (3253785600, 582), (1168640000, 300), (1159727104, 283), (1159728128, 284), (67534848, 33), (1141669888, 187), (68124672, 37), (1168113664, 297), (1159733248, 289), (1159734272, 290), (1168121856, 299), (1159725056, 281), (1159726080, 282), (1142587392, 151), (1142849536, 207), (1159741440, 272), (1159742464, 273), (1159745536, 276), (1159746560, 277), (1142194176, 195), (1157689344, 268), (3240147488, 181), (1141276672, 183), (67928064, 35), (1157687296, 266), (1157668864, 239), (1157669888, 240), (1157685248, 264), (1157632000, 221), (1157662720, 244), (1157633024, 222), (1157663744, 245), (1157648384, 233), (1157649408, 234), (2690678784, 484), (2690703360, 487), (2690686976, 485), (3789553664, 595), (2690695168, 486), (3828408320, 469), (3853574144, 478), (3836796928, 472), (3829399552, 481), (3845185536, 475), (3830505472, 470), (3855671296, 479), (3838894080, 473), (3833593856, 482), (3847282688, 476), (3832602624, 471), (3857768448, 480), (3840991232, 474), (3837788160, 483), (3849379840, 477), (2690678785, 465), (2690703361, 468), (2690686977, 466), (2690695169, 467), (3779035136, 596), (3248561176, 8), (1159753728, 307), (1159754752, 308), (1141940224, 199), (80019456, 11), (67305472, 9), (3243282488, 209), (3240099860, 560), (2694840320, 539), (2694840336, 540), (3241533440, 587), (87046144, 96), (1142718464, 205), (3243278392, 577), (3251669000, 572), (67149824, 38), (85995520, 1), (1140914176, 511), (85994496, 489), (85996544, 2), (86003712, 92), (1157692416, 271), (1140907008, 506), (1157679104, 258), (1157680128, 259), (67960832, 17), (1157642240, 227), (1157643264, 228), (1141219328, 176), (1157629952, 219), (1157630976, 220), (1157646336, 231), (1157647360, 232), (3240152065, 502), (3241336864, 340), (1695300608, 361), (68485120, 22), (68616192, 24), (3252753432, 155), (1141997568, 192), (1142128640, 194), (1142390784, 198), (3240146945, 13), (1142267904, 202), (3240146977, 15), (1142398976, 204), (3252750352, 568), (1151373312, 162), (3248554000, 559), (1151374336, 163), (3252750360, 569), (1151381504, 166), (3248554008, 561), (1151382528, 167), (1170249728, 250), (2709520392, 543), (2709520408, 544), (68354048, 20), (1151389696, 213), (1151390720, 214), (1142521856, 150), (3240353824, 584), (1160857600, 279), (69270528, 89), (81841152, 80), (73452544, 72), (623607808, 132), (77646848, 76), (69268480, 87), (81839104, 78), (73450496, 70), (623476736, 130), (77644800, 74), (1141604352, 186), (1141866496, 190), (3252737056, 581), (1168652288, 302), (1159739392, 295), (1159740416, 296), (67600384, 34), (1141735424, 188), (1168117760, 298), (1159737344, 293), (1159738368, 294), (1142652928, 152), (1142915072, 208), (1159743488, 274), (1159744512, 275), (1140891648, 177), (1142259712, 196), (3240147489, 182), (1141342208, 184), (67993600, 36), (1140957184, 178), (1157688320, 267), (3243282472, 174), (1157670912, 241), (1157671936, 242), (3248553988, 557), (1166055424, 249), (2709520384, 541), (2709520400, 542), (1142784000, 206), (1157686272, 265), (1157634048, 223), (1157635072, 224), (1157650432, 235), (1157651456, 236), (3243278376, 576), (3241533441, 588), (87177216, 97), (3251669016, 573), (67215360, 39), (3241664514, 579), (86001664, 91), (1140910080, 509), (1140911104, 510), (622874640, 137), (622874641, 138), (622876689, 142), (622876688, 141), (622875665, 140), (622877712, 143), (622877713, 144), (622875664, 139), (622866448, 147), (622866432, 146), (623415296, 135), (3225944065, 553), (3241664512, 578), (85999616, 90), (1140908032, 507), (1140909056, 508)];
// </encoding-tables>

fn encoding_neq_ok(word: u32, pat: &Enc) -> bool {
    let start = pat.neq_at as usize;
    for (lo, width, forbidden) in NEQS.iter().skip(start).take(pat.neq_n as usize) {
        if *width == 0 || *width >= 32 {
            return false;
        }
        let got = (word >> lo) & ((1u32 << width) - 1);
        if got == *forbidden {
            return false;
        }
    }
    true
}

fn published_bits(word: u32, packed: u32) -> (u32, u32, u32) {
    let lo = packed & 0xff;
    let hi = (packed >> 8) & 0xff;
    let role = (packed >> 16) & 0xff;
    let width = hi.saturating_sub(lo).saturating_add(1);
    let value = if width >= 32 { word } else { (word >> lo) & ((1u32 << width) - 1) };
    (role, value, width)
}

fn published_suffix(word: u32, shape: &[u32]) -> &'static str {
    for packed in shape {
        let (role, value, width) = published_bits(word, *packed);
        if role == 1 && width == 2 {
            return match value {
                0 => "b",
                1 => "h",
                2 => "s",
                _ => "d",
            };
        }
    }
    ""
}

fn zve(n: u32, suffix: &str) -> Op {
    if suffix.is_empty() {
        sve_reg(n, "b")
    } else {
        sve_reg(n, suffix)
    }
}

fn pred_slash(mnem: &str) -> &'static str {
    if mnem.starts_with("ld")
        || mnem.starts_with("cmp")
        || mnem.starts_with("fcm")
        || mnem.starts_with("while")
        || mnem.starts_with("match")
    {
        "z"
    } else {
        "m"
    }
}

fn render_sve_adr(word: u32) -> Option<Insn> {
    if bits(word, 31, 24) != 0x04 || !bit(word, 21) || bits(word, 15, 12) != 0b1010 {
        return None;
    }
    let zd = bits(word, 4, 0);
    let zn = bits(word, 9, 5);
    let zm = bits(word, 20, 16);
    let msz = bits(word, 11, 10);
    let (elem, extend) = if bit(word, 23) {
        (if bit(word, 22) { "d" } else { "s" }, None)
    } else if bit(word, 22) {
        ("d", Some("uxtw"))
    } else {
        ("d", Some("sxtw"))
    };
    let offset = match (extend, msz) {
        (None, 0) => format!("z{zm}.{elem}"),
        (None, amount) => format!("z{zm}.{elem}, lsl #{amount}"),
        (Some(kind), 0) => format!("z{zm}.{elem}, {kind}"),
        (Some(kind), amount) => format!("z{zm}.{elem}, {kind} #{amount}"),
    };
    let mem = format!("[z{zn}.{elem}, {offset}]");
    let address = op_raw(
        mem,
        3,
        vec![reg_comp(&format!("z{zn}"), zn, 0), reg_comp(&format!("z{zm}"), zm, 0)],
    );
    Some(insn("adr", vec![sve_reg(zd, elem), address], fall(), Class::Sve))
}

fn render_published(word: u32, mnem: &str, shape: &[u32], sme: bool) -> Insn {
    if mnem == "adr" {
        if let Some(found) = render_sve_adr(word) {
            return found;
        }
    }
    let suffix = published_suffix(word, shape);
    let slash = pred_slash(mnem);
    let mut zdn = None;
    let mut zd = None;
    let mut zn = None;
    let mut zm = Vec::new();
    let mut zt = None;
    let mut pg = None;
    let mut pn = None;
    let mut pm = None;
    let mut pd = None;
    let mut rn = None;
    let mut rm = None;
    let mut rd = None;
    let mut vd = None;
    let mut tile = None;
    let mut za = None;
    let mut imms = Vec::new();
    let mut extra_z = Vec::new();
    let mut extra_p = Vec::new();
    for packed in shape {
        let (role, value, width) = published_bits(word, *packed);
        match role {
            1 => {}
            2 => pg = Some(value),
            3 => pn = Some(value),
            4 => pm = Some(value),
            5 => pd = Some(value),
            6 => zm.push(value),
            7 => zn = Some(value),
            8 => zd = Some(value),
            9 => zdn = Some(value),
            10 => zt = Some(value),
            11 => rn = Some(value),
            12 => rm = Some(value),
            13 => rd = Some(value),
            14 => imms.push((value, width)),
            15 => vd = Some(value),
            16 => tile = Some(value),
            17 => za = Some(value),
            18 => extra_z.push(value),
            19 => extra_p.push(value),
            _ => {}
        }
    }
    let class = if sme { Class::Sme } else { Class::Sve };
    let mut ops = Vec::new();
    let push_z = |ops: &mut Vec<Op>, n: u32| ops.push(zve(n, suffix));
    let push_p = |ops: &mut Vec<Op>, n: u32, kind: &str| ops.push(sve_pred(n, kind));
    if let (Some(zt), Some(pg), Some(rn)) = (zt, pg, rn) {
        ops.push(sve_list(zt, if suffix.is_empty() { "b" } else { suffix }));
        push_p(&mut ops, pg, slash);
        let base = gpr_name(rn, true, true);
        let mem = if let Some(rm) = rm {
            format!("[{base}, {}]", gpr_name(rm, true, false))
        } else if let Some(zm) = zm.first() {
            let elem = if suffix.is_empty() { "b" } else { suffix };
            format!("[{base}, z{zm}.{elem}]")
        } else if let Some((imm, _)) = imms.first() {
            format!("[{base}, #0x{imm:x}, mul vl]")
        } else {
            format!("[{base}]")
        };
        ops.push(op_raw(mem, 3, vec![reg_comp(&base, rn, 64)]));
    } else if let (Some(dest), Some(pg), Some(zn), Some(&zm0)) = (zdn.or(zd), pg, zn, zm.first()) {
        push_z(&mut ops, dest);
        push_p(&mut ops, pg, slash);
        push_z(&mut ops, zn);
        push_z(&mut ops, zm0);
    } else if let (Some(dest), Some(pg), Some(&zm0)) = (zdn, pg, zm.first()) {
        push_z(&mut ops, dest);
        push_p(&mut ops, pg, slash);
        push_z(&mut ops, dest);
        push_z(&mut ops, zm0);
    } else if let (Some(zd), Some(zn), Some(&zm0)) = (zd.or(zdn), zn, zm.first()) {
        push_z(&mut ops, zd);
        push_z(&mut ops, zn);
        push_z(&mut ops, zm0);
    } else {
        if let Some(n) = zd.or(zdn).or(zt) {
            push_z(&mut ops, n);
        }
        if let Some(n) = pd {
            let raw = if suffix.is_empty() { format!("p{n}") } else { format!("p{n}.{suffix}") };
            ops.push(op_raw(raw.clone(), 1, vec![reg_comp(&format!("p{n}"), n, 0)]));
        }
        if let Some(n) = rd {
            ops.push(gpr(n, true, false));
        }
        if let Some(n) = vd {
            let raw = if suffix.is_empty() { format!("v{n}") } else { format!("v{n}.{suffix}") };
            ops.push(op_raw(raw, 1, vec![reg_comp(&format!("v{n}"), n, 128)]));
        }
        if let Some(n) = tile.or(za) {
            ops.push(op_raw(format!("za{n}"), 1, vec![reg_comp(&format!("za{n}"), n, 0)]));
        }
        if let Some(n) = pg {
            push_p(&mut ops, n, slash);
        }
        if let Some(n) = pn {
            push_p(&mut ops, n, "z");
        }
        if let Some(n) = pm {
            ops.push(sve_pred(n, "z"));
        }
        if let Some(n) = zn {
            push_z(&mut ops, n);
        }
        for n in &zm {
            push_z(&mut ops, *n);
        }
        if let Some(n) = rn {
            ops.push(gpr(n, true, true));
        }
        if let Some(n) = rm {
            ops.push(gpr(n, true, false));
        }
        for n in &extra_z {
            push_z(&mut ops, *n);
        }
        for n in &extra_p {
            ops.push(sve_pred(*n, slash));
        }
    }
    for (value, width) in &imms {
        ops.push(op_imm(*value as u64, *width));
    }
    insn(mnem, ops, fall(), class)
}

fn published_decode(word: u32) -> Option<Insn> {
    let bucket = ((word >> 24) & 0xff) as usize;
    let (start, end) = BUCKET_RANGE[bucket];
    let mut best: Option<usize> = None;
    for slot in start..end {
        let index = BUCKET_IDS[slot as usize] as usize;
        let pat = &ENCS[index];
        if word & pat.mask != pat.value || !encoding_neq_ok(word, pat) {
            continue;
        }
        let replace = match best {
            None => true,
            Some(prev) => {
                let old = &ENCS[prev];
                let new_un = pat.mnem == u16::MAX;
                let old_un = old.mnem == u16::MAX;
                if pat.spec != old.spec {
                    pat.spec > old.spec
                } else if new_un != old_un {
                    new_un
                } else {
                    index > prev
                }
            }
        };
        if replace {
            best = Some(index);
        }
    }
    let index = best?;
    let pat = &ENCS[index];
    if pat.mnem == u16::MAX {
        return None;
    }
    let mnem = MNEMS[pat.mnem as usize];
    let (from, to) = SHAPE_RANGE[pat.shape as usize];
    let shape = &SHAPE_FIELDS[from as usize..to as usize];
    Some(render_published(word, mnem, shape, pat.sme != 0))
}

struct ImageWord {
    address: u64,
    bytes: [u8; 4],
    executable: bool,
    in_range: bool,
}

struct Image {
    architecture: &'static str,
    sections: Vec<Section>,
    bytes: Vec<u8>,
}

struct Section {
    name: String,
    address: u64,
    file_offset: u64,
    size: u64,
    executable: bool,
}

fn read_image(path: &str) -> std::result::Result<Image, String> {
    let file = File::open(path).map_err(|error| format!("Cannot open {path}: {error}"))?;
    let length = file.metadata().map_err(|error| format!("Cannot read {path}: {error}"))?.len();
    if length > IMAGE_BYTE_CAP {
        return Err(format!("Image is larger than {IMAGE_BYTE_CAP} bytes"));
    }
    let mut bytes = Vec::new();
    file.take(IMAGE_BYTE_CAP).read_to_end(&mut bytes).map_err(|error| format!("Cannot read {path}: {error}"))?;
    let sections = if bytes.len() >= 4 && &bytes[0..4] == b"\x7fELF" {
        read_elf(&bytes)?
    } else if bytes.len() >= 64 && bytes[0] == 0x4D && bytes[1] == 0x5A {
        read_pe(&bytes)?
    } else if macho_container(&bytes) {
        read_macho(&bytes)?
    } else {
        return Err("Document is not a recognized AArch64 image".into());
    };
    Ok(Image { architecture: "AArch64", sections, bytes })
}

fn read_u16(bytes: &[u8], at: usize) -> std::result::Result<u16, String> {
    let end = at.checked_add(2).ok_or("Truncated image header")?;
    let slice = bytes.get(at..end).ok_or("Truncated image header")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}
fn read_u32(bytes: &[u8], at: usize) -> std::result::Result<u32, String> {
    let end = at.checked_add(4).ok_or("Truncated image header")?;
    let slice = bytes.get(at..end).ok_or("Truncated image header")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
fn read_u64(bytes: &[u8], at: usize) -> std::result::Result<u64, String> {
    let end = at.checked_add(8).ok_or("Truncated image header")?;
    let slice = bytes.get(at..end).ok_or("Truncated image header")?;
    Ok(u64::from_le_bytes([slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7]]))
}

fn read_pe(bytes: &[u8]) -> std::result::Result<Vec<Section>, String> {
    let e_lfanew = usize::try_from(read_u32(bytes, 0x3C)?).map_err(|_| "PE header offset is outside the file".to_string())?;
    let signature = e_lfanew.checked_add(4).ok_or("PE header offset is outside the file")?;
    if bytes.get(e_lfanew..signature) != Some(&[b'P', b'E', 0, 0]) {
        return Err("PE signature is missing".into());
    }
    let machine = read_u16(bytes, e_lfanew + 4)?;
    if machine != 0xAA64 {
        return Err(format!("Image machine 0x{machine:04x} is not AArch64"));
    }
    let sections = read_u16(bytes, e_lfanew + 6)? as usize;
    let optional = read_u16(bytes, e_lfanew + 20)? as usize;
    let magic = read_u16(bytes, e_lfanew + 24)?;
    if magic != 0x20B {
        return Err("PE optional header is not PE32+".into());
    }
    let image_base = read_u64(bytes, e_lfanew + 24 + 24)?;
    let mut out = Vec::new();
    let start = e_lfanew.checked_add(24).and_then(|value| value.checked_add(optional)).ok_or("PE section table is outside the file")?;
    for index in 0..sections {
        let at = index.checked_mul(40).and_then(|delta| start.checked_add(delta)).ok_or("PE section table is outside the file")?;
        let name_end = at.checked_add(8).ok_or("Truncated section header")?;
        let name_bytes = bytes.get(at..name_end).ok_or("Truncated section header")?;
        let name = name_bytes.iter().take_while(|b| **b != 0).map(|b| *b as char).collect::<String>();
        let virtual_size = read_u32(bytes, at + 8)? as u64;
        let virtual_address = read_u32(bytes, at + 12)? as u64;
        let raw_size = read_u32(bytes, at + 16)? as u64;
        let raw_ptr = read_u32(bytes, at + 20)? as u64;
        let characteristics = read_u32(bytes, at + 36)?;
        let size = virtual_size.min(raw_size);
        let address = image_base.checked_add(virtual_address).ok_or_else(|| format!("PE section {name} virtual address overflows"))?;
        out.push(Section {
            name,
            address,
            file_offset: raw_ptr,
            size,
            executable: characteristics & 0x2000_0000 != 0,
        });
    }
    Ok(out)
}

fn read_elf(bytes: &[u8]) -> std::result::Result<Vec<Section>, String> {
    if bytes.get(4) != Some(&2) || bytes.get(5) != Some(&1) {
        return Err("ELF image is not 64-bit little-endian".into());
    }
    let machine = read_u16(bytes, 18)?;
    if machine != 183 {
        return Err(format!("ELF machine {machine} is not AArch64"));
    }
    let shoff = read_u64(bytes, 40)? as usize;
    let shentsize = read_u16(bytes, 58)? as usize;
    let shnum = read_u16(bytes, 60)? as usize;
    let shstrndx = read_u16(bytes, 62)? as usize;
    if shnum == 0 || shstrndx >= shnum {
        return Err("ELF section name table index is outside the section headers".into());
    }
    if shentsize < 64 || shoff.saturating_add(shentsize.saturating_mul(shnum)) > bytes.len() {
        return Err("ELF section headers are outside the file".into());
    }
    let str_header = shoff + shstrndx * shentsize;
    let str_off = read_u64(bytes, str_header + 24)? as usize;
    let str_size = usize::try_from(read_u64(bytes, str_header + 32)?).unwrap_or(usize::MAX);
    if str_off >= bytes.len() {
        return Err("ELF section name table is outside the file".into());
    }
    let str_end = str_off.saturating_add(str_size).min(bytes.len());
    if str_end <= str_off {
        return Err("ELF section name table is empty".into());
    }
    let mut out = Vec::new();
    for index in 0..shnum {
        let at = shoff + index * shentsize;
        let name_off = read_u32(bytes, at)? as usize;
        let flags = read_u64(bytes, at + 8)?;
        let address = read_u64(bytes, at + 16)?;
        let offset = read_u64(bytes, at + 24)?;
        let size = read_u64(bytes, at + 32)?;
        let name = elf_section_name(bytes, str_off, str_end, name_off)?;
        if size == 0 || address == 0 && offset == 0 {
            continue;
        }
        out.push(Section {
            name,
            address,
            file_offset: offset,
            size,
            executable: flags & 4 != 0,
        });
    }
    Ok(out)
}

fn elf_section_name(bytes: &[u8], str_off: usize, str_end: usize, name_off: usize) -> std::result::Result<String, String> {
    let table = str_end.saturating_sub(str_off);
    if name_off >= table {
        return Err("ELF section name offset is outside the string table".into());
    }
    let start = str_off + name_off;
    let cap_end = start.saturating_add(SECTION_NAME_CAP);
    let mut cursor = start;
    while cursor < str_end && cursor < cap_end && bytes[cursor] != 0 {
        cursor += 1;
    }
    if cursor >= str_end || bytes[cursor] != 0 {
        if cursor >= cap_end && cursor < str_end {
            return Err("ELF section name exceeds the supported length".into());
        }
        return Err("ELF section name is not NUL-terminated within the string table".into());
    }
    Ok(bytes[start..cursor].iter().map(|byte| *byte as char).collect())
}

fn macho_container(bytes: &[u8]) -> bool {
    bytes.len() >= 8
        && (bytes.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
            || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
            || bytes.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
            || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
            || bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
            || bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBF]))
}

fn read_macho(bytes: &[u8]) -> std::result::Result<Vec<Section>, String> {
    if bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) || bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBF]) {
        let (origin, slice) = macho_fat_slice(bytes)?;
        let mut sections = read_macho_object(slice)?;
        for section in &mut sections {
            section.file_offset = section.file_offset.checked_add(origin).ok_or("Mach-O slice offset is outside the file")?;
        }
        return Ok(sections);
    }
    read_macho_object(bytes)
}

fn read_u32_endian(bytes: &[u8], at: usize, little: bool) -> std::result::Result<u32, String> {
    let end = at.checked_add(4).ok_or("Truncated image header")?;
    let slice = bytes.get(at..end).ok_or("Truncated image header")?;
    let raw = [slice[0], slice[1], slice[2], slice[3]];
    Ok(if little { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) })
}

fn read_u64_endian(bytes: &[u8], at: usize, little: bool) -> std::result::Result<u64, String> {
    let end = at.checked_add(8).ok_or("Truncated image header")?;
    let slice = bytes.get(at..end).ok_or("Truncated image header")?;
    let raw: [u8; 8] = slice.try_into().map_err(|_| "Truncated image header".to_string())?;
    Ok(if little { u64::from_le_bytes(raw) } else { u64::from_be_bytes(raw) })
}

fn macho_fixed_name(field: &[u8]) -> String {
    let end = field.iter().position(|byte| *byte == 0).unwrap_or(field.len()).min(SECTION_NAME_CAP);
    field[..end].iter().map(|byte| *byte as char).collect()
}

fn macho_fat_slice(bytes: &[u8]) -> std::result::Result<(u64, &[u8]), String> {
    let wide = bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBF]);
    let entry = if wide { 32usize } else { 20usize };
    let count = read_u32_endian(bytes, 4, false)? as usize;
    let table_end = 8usize.checked_add(count.checked_mul(entry).ok_or("Mach-O architecture table is outside the file")?).ok_or("Mach-O architecture table is outside the file")?;
    if count == 0 || table_end > bytes.len() {
        return Err("Mach-O image has no AArch64 slice".into());
    }
    for index in 0..count {
        let at = 8 + index * entry;
        let cpu = read_u32_endian(bytes, at, false)?;
        let (offset, size) = if wide {
            (read_u64_endian(bytes, at + 8, false)?, read_u64_endian(bytes, at + 16, false)?)
        } else {
            (read_u32_endian(bytes, at + 8, false)? as u64, read_u32_endian(bytes, at + 12, false)? as u64)
        };
        if cpu != 0x0100_000C {
            continue;
        }
        let start = usize::try_from(offset).map_err(|_| "Mach-O slice offset is outside the file".to_string())?;
        let len = usize::try_from(size).map_err(|_| "Mach-O slice size is outside the file".to_string())?;
        let end = start.checked_add(len).ok_or("Mach-O slice size is outside the file")?;
        let slice = bytes.get(start..end).ok_or("Mach-O slice is outside the file")?;
        if slice.is_empty() {
            return Err("Mach-O AArch64 slice is empty".into());
        }
        return Ok((offset, slice));
    }
    Err("Mach-O image has no AArch64 slice".into())
}

fn read_macho_object(bytes: &[u8]) -> std::result::Result<Vec<Section>, String> {
    let little = bytes.starts_with(&[0xCF, 0xFA, 0xED, 0xFE]);
    let big64 = bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCF]);
    if bytes.starts_with(&[0xCE, 0xFA, 0xED, 0xFE]) || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCE]) {
        return Err("Mach-O image is not 64-bit AArch64".into());
    }
    if !little && !big64 {
        return Err("Document is not a recognized AArch64 image".into());
    }
    if bytes.len() < 32 {
        return Err("Mach-O header is truncated".into());
    }
    let cpu = read_u32_endian(bytes, 4, little)?;
    if cpu != 0x0100_000C {
        return Err(format!("Mach-O cpu type 0x{cpu:08x} is not AArch64"));
    }
    let ncmds = read_u32_endian(bytes, 16, little)?;
    let sizeofcmds = read_u32_endian(bytes, 20, little)? as usize;
    let header = 32usize;
    let cmds_end = header.checked_add(sizeofcmds).ok_or("Mach-O load commands are outside the file")?;
    if cmds_end > bytes.len() {
        return Err("Mach-O load commands are outside the file".into());
    }
    let max_cmds = sizeofcmds / 8;
    if ncmds as usize > max_cmds {
        return Err("Mach-O load command count exceeds the command area".into());
    }
    let mut out = Vec::new();
    let mut cursor = header;
    for _ in 0..ncmds {
        if cursor.checked_add(8).map(|end| end > cmds_end).unwrap_or(true) {
            return Err("Mach-O load command is truncated".into());
        }
        let cmd = read_u32_endian(bytes, cursor, little)? & 0x7FFF_FFFF;
        let cmdsize = read_u32_endian(bytes, cursor + 4, little)? as usize;
        if cmdsize < 8 || cmdsize % 8 != 0 {
            return Err("Mach-O load command size is not valid".into());
        }
        let command_stop = cursor.checked_add(cmdsize).ok_or("Mach-O load command size is outside the command area")?;
        if command_stop > cmds_end {
            return Err("Mach-O load command size is outside the command area".into());
        }
        if cmd == 0x19 {
            macho_segment(&mut out, bytes, cursor, command_stop, little, true)?;
        } else if cmd == 0x1 {
            macho_segment(&mut out, bytes, cursor, command_stop, little, false)?;
        }
        cursor = command_stop;
    }
    Ok(out)
}

fn macho_segment(out: &mut Vec<Section>, bytes: &[u8], cursor: usize, command_stop: usize, little: bool, wide: bool) -> std::result::Result<(), String> {
    let header = if wide { 72usize } else { 56usize };
    if cursor.checked_add(header).map(|end| end > command_stop).unwrap_or(true) {
        return Err("Mach-O segment command is truncated".into());
    }
    let name_field = bytes.get(cursor + 8..cursor + 24).ok_or("Mach-O segment name is truncated")?;
    let segment_name = macho_fixed_name(name_field);
    let (vmaddr, fileoff, filesize, initprot, nsects) = if wide {
        (
            read_u64_endian(bytes, cursor + 24, little)?,
            read_u64_endian(bytes, cursor + 40, little)?,
            read_u64_endian(bytes, cursor + 48, little)?,
            read_u32_endian(bytes, cursor + 60, little)?,
            read_u32_endian(bytes, cursor + 64, little)?,
        )
    } else {
        (
            read_u32_endian(bytes, cursor + 24, little)? as u64,
            read_u32_endian(bytes, cursor + 32, little)? as u64,
            read_u32_endian(bytes, cursor + 36, little)? as u64,
            read_u32_endian(bytes, cursor + 44, little)?,
            read_u32_endian(bytes, cursor + 48, little)?,
        )
    };
    let section_size = if wide { 80usize } else { 68usize };
    let table = (nsects as usize).checked_mul(section_size).ok_or("Mach-O section table is outside the segment command")?;
    let table_end = cursor.checked_add(header).and_then(|start| start.checked_add(table)).ok_or("Mach-O section table is outside the segment command")?;
    if table_end > command_stop {
        return Err("Mach-O section table is outside the segment command".into());
    }
    if nsects == 0 {
        if filesize >= 4 {
            out.push(Section {
                name: if segment_name.is_empty() { "segment".into() } else { segment_name },
                address: vmaddr,
                file_offset: fileoff,
                size: filesize,
                executable: initprot & 0x4 != 0,
            });
        }
        return Ok(());
    }
    let mut section_at = cursor + header;
    for _ in 0..nsects {
        let section_end = section_at + section_size;
        let section_name = macho_fixed_name(bytes.get(section_at..section_at + 16).ok_or("Mach-O section name is truncated")?);
        let (address, size, offset, flags) = if wide {
            (
                read_u64_endian(bytes, section_at + 32, little)?,
                read_u64_endian(bytes, section_at + 40, little)?,
                read_u32_endian(bytes, section_at + 48, little)? as u64,
                read_u32_endian(bytes, section_at + 64, little)?,
            )
        } else {
            (
                read_u32_endian(bytes, section_at + 32, little)? as u64,
                read_u32_endian(bytes, section_at + 36, little)? as u64,
                read_u32_endian(bytes, section_at + 40, little)? as u64,
                read_u32_endian(bytes, section_at + 56, little)?,
            )
        };
        let kind = flags & 0xff;
        let named = if section_name.is_empty() { segment_name.clone() } else { section_name };
        let instructions = flags & 0x8000_0000 != 0 || flags & 0x400 != 0 || (initprot & 0x4 != 0 && named == "__text");
        if size >= 4 && !matches!(kind, 1 | 12 | 18) {
            out.push(Section {
                name: named,
                address,
                file_offset: offset,
                size,
                executable: instructions,
            });
        }
        section_at = section_end;
    }
    Ok(())
}

fn locate<'a>(image: &'a Image, address: u64) -> Option<&'a Section> {
    image.sections.iter().find(|section| address >= section.address && address - section.address < section.size)
}

fn word_at(image: &Image, address: u64) -> std::result::Result<ImageWord, String> {
    let Some(section) = locate(image, address) else {
        return Ok(ImageWord { address, bytes: [0; 4], executable: false, in_range: false });
    };
    let aligned = address & !3;
    if aligned < section.address {
        return Ok(ImageWord { address, bytes: [0; 4], executable: section.executable, in_range: false });
    }
    let aligned_delta = aligned - section.address;
    let Some(offset) = section.file_offset.checked_add(aligned_delta) else {
        return Ok(ImageWord { address, bytes: [0; 4], executable: section.executable, in_range: false });
    };
    let Some(end) = offset.checked_add(4) else {
        return Ok(ImageWord { address, bytes: [0; 4], executable: section.executable, in_range: false });
    };
    if end > image.bytes.len() as u64 || aligned_delta.saturating_add(4) > section.size {
        return Ok(ImageWord { address, bytes: [0; 4], executable: section.executable, in_range: false });
    }
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let Some(raw) = image.bytes.get(start..).and_then(|tail| tail.get(..4)) else {
        return Ok(ImageWord { address, bytes: [0; 4], executable: section.executable, in_range: false });
    };
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(raw);
    Ok(ImageWord { address, bytes, executable: section.executable, in_range: true })
}

fn parse_address(text: &str) -> std::result::Result<u64, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("Address is empty".into());
    }
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("Address {text} is not hexadecimal"))
    } else if text.chars().all(|c| c.is_ascii_digit()) {
        text.parse::<u64>().map_err(|_| format!("Address {text} is not a number"))
    } else {
        u64::from_str_radix(text, 16).map_err(|_| format!("Address {text} is not hexadecimal"))
    }
}

fn parse_hex_bytes(text: &str) -> std::result::Result<Vec<u8>, String> {
    if text.len() > INSTRUCTION_HEX_CAP {
        return Err("Instruction byte string is longer than one 32-bit word".into());
    }
    let mut digits = [0u8; 8];
    let mut count = 0usize;
    for byte in text.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if count == 8 {
            return Err("Instruction word requires exactly 4 bytes".into());
        }
        digits[count] = byte;
        count += 1;
    }
    if count != 8 {
        return Err("Instruction word requires exactly 4 bytes".into());
    }
    let mut out = Vec::with_capacity(4);
    for pair in digits.chunks(2) {
        let text = std::str::from_utf8(pair).map_err(|_| "Bytes are not hexadecimal".to_string())?;
        let byte = u8::from_str_radix(text, 16).map_err(|_| "Bytes are not hexadecimal".to_string())?;
        out.push(byte);
    }
    Ok(out)
}

fn opt_str<'a>(args: &'a crate::Json, key: &str) -> std::result::Result<Option<&'a str>, String> {
    match args {
        crate::Json::Obj(map) => match map.get(key) {
            None => Ok(None),
            Some(crate::Json::Str(value)) => Ok(Some(value.as_str())),
            Some(_) => Err(format!("{key} must be text")),
        },
        _ => Err("Arguments must be an object".into()),
    }
}

fn reject_unknown_arguments(args: &crate::Json) -> std::result::Result<(), String> {
    match args {
        crate::Json::Obj(map) => {
            for key in map.keys() {
                if key != "address" && key != "document" {
                    return Err(format!("Unknown argument {key}"));
                }
            }
            Ok(())
        }
        _ => Err("Arguments must be an object".into()),
    }
}

fn inspect_native_instruction(args: &crate::Json) -> std::result::Result<crate::Json, String> {
    reject_unknown_arguments(args)?;
    let address_text = args.get("address")?.text()?;
    if address_text.is_empty() {
        return Err("Address is empty".into());
    }
    let address = parse_address(address_text)?;
    let document = opt_str(args, "document")?;
    let path = match document {
        Some(path) => path.to_string(),
        None => session_document().ok_or_else(|| "No binary is open".to_string())?,
    };
    let image = read_image(&path)?;
    let located = word_at(&image, address)?;
    if !located.in_range {
        return Ok(absent_json(address_text, "outside-memory", &image.architecture));
    }
    if !located.executable {
        return Ok(absent_json(address_text, "not-in-listing", image.architecture));
    }
    if address & 3 != 0 {
        let word = u32::from_le_bytes(located.bytes);
        let decoded = decode(word, located.address & !3);
        return Ok(boundary_json(address_text, located.address & !3, &located.bytes, &decoded));
    }
    let word = u32::from_le_bytes(located.bytes);
    Ok(instruction_json(address_text, located.address, word, &located.bytes, true, None))
}

fn jstr(value: &str) -> crate::Json {
    crate::Json::Str(value.to_string())
}
fn jnum(value: i64) -> crate::Json {
    crate::Json::Num(value.to_string())
}
fn jbool(value: bool) -> crate::Json {
    crate::Json::Bool(value)
}
fn jarr(values: Vec<crate::Json>) -> crate::Json {
    crate::Json::Arr(values)
}
fn jobj(pairs: Vec<(&str, crate::Json)>) -> crate::Json {
    crate::Json::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn flow_json(flow: &Flow) -> crate::Json {
    let destinations = flow.destinations.iter().map(|value| jstr(&format!("0x{value:x}"))).collect();
    jobj(vec![
        ("kind", jstr(flow.kind)),
        ("conditional", jbool(flow.conditional)),
        ("computed", jbool(flow.computed)),
        ("direct_destinations", jarr(destinations)),
        (
            "classification_evidence",
            jarr(vec![jobj(vec![("source", jstr("encoding")), ("value", jstr(flow.kind))])]),
        ),
    ])
}

fn operands_json(operands: &[Op]) -> crate::Json {
    let values = operands.iter().enumerate().map(|(index, operand)| {
        let components = operand.components.iter().map(|component| {
            jobj(vec![
                ("kind", jstr(component.kind)),
                ("text", jstr(&component.text)),
                ("value", component.value.as_ref().map(|value| jstr(value)).unwrap_or(crate::Json::Null)),
                ("bit_width", component.bit_width.map(|width| jnum(width as i64)).unwrap_or(crate::Json::Null)),
            ])
        }).collect();
        jobj(vec![
            ("index", jnum(index as i64)),
            ("raw", jstr(&operand.raw)),
            ("provider_type", jnum(operand.provider_type)),
            ("components", jarr(components)),
            ("memory_addressing", jstr("unavailable")),
        ])
    }).collect();
    jarr(values)
}

fn references_json(address: u64, decoded: &Insn) -> crate::Json {
    let mut refs = Vec::new();
    for (index, destination) in decoded.flow.destinations.iter().enumerate() {
        let call = decoded.flow.kind == "call";
        let jump = decoded.flow.kind == "jump";
        let operand_index = if decoded.operands.is_empty() { 0 } else { decoded.operands.len().saturating_sub(1) };
        refs.push(jobj(vec![
            ("target_address", jstr(&format!("0x{destination:x}"))),
            ("type", jstr(if call { "call" } else if jump { "jump" } else { "data" })),
            ("call", jbool(call)),
            ("jump", jbool(jump)),
            ("indirect", jbool(decoded.flow.computed)),
            ("computed", jbool(decoded.flow.computed)),
            ("operand_index", jnum(operand_index as i64)),
            ("source_address", jstr(&format!("0x{address:x}"))),
            ("data", jbool(!call && !jump)),
            ("read", jbool(!call && !jump)),
            ("write", jbool(false)),
            ("primary", jbool(index == 0)),
            ("provenance", jstr("instruction-encoding")),
            ("source", jstr("analysis")),
        ]));
    }
    jarr(refs)
}

fn limitations(decoded: &Insn) -> crate::Json {
    let mut items = vec![
        "Incoming references were not computed for this instruction.".to_string(),
        "Memory operand text is preserved; addressing is not decomposed.".to_string(),
    ];
    if !decoded.allocated {
        items.push("This 32-bit pattern is not an allocated AArch64 instruction encoding.".into());
    }
    if decoded.flow.computed {
        items.push("The indirect target register was not resolved to an address.".into());
    }
    if decoded.flow.kind == "call" && decoded.flow.destinations.is_empty() && decoded.mnemonic != "bl" && decoded.mnemonic != "blr" {
        items.push("The immediate selects an exception service, not a code address.".into());
    }
    jarr(items.into_iter().map(|item| jstr(&item)).collect())
}

fn instruction_json(address_text: &str, address: u64, word: u32, bytes: &[u8], _executable: bool, procedure: Option<&str>) -> crate::Json {
    let decoded = decode(word, address);
    jobj(vec![
        ("address", jstr(address_text)),
        ("status", jstr(if decoded.allocated { "decoded" } else { "data" })),
        ("procedure", procedure.map(jstr).unwrap_or(crate::Json::Null)),
        ("architecture", jstr("AArch64")),
        ("mode", jstr("AArch64")),
        ("encoding_class", jstr(decoded.class.name())),
        ("bytes", jstr(&hex_bytes(bytes))),
        ("length", jnum(4)),
        ("mnemonic", jstr(&decoded.mnemonic)),
        ("raw_disassembly", jstr(&decoded.text)),
        ("operands", operands_json(&decoded.operands)),
        ("flow", flow_json(&decoded.flow)),
        ("references", references_json(address, &decoded)),
        ("incoming_references", crate::Json::Null),
        ("limitations", limitations(&decoded)),
    ])
}

fn absent_json(address_text: &str, status: &str, architecture: &str) -> crate::Json {
    jobj(vec![
        ("address", jstr(address_text)),
        ("status", jstr(status)),
        ("procedure", crate::Json::Null),
        ("architecture", jstr(architecture)),
        ("mode", jstr("AArch64")),
        ("bytes", crate::Json::Null),
        ("length", crate::Json::Null),
        ("mnemonic", crate::Json::Null),
        ("raw_disassembly", crate::Json::Null),
        ("operands", jarr(Vec::new())),
        ("flow", flow_json(&unavailable())),
        ("references", jarr(Vec::new())),
        ("incoming_references", crate::Json::Null),
        ("limitations", jarr(vec![jstr("No instruction bytes are listed at this address.")])),
    ])
}

fn boundary_json(address_text: &str, aligned: u64, bytes: &[u8], decoded: &Insn) -> crate::Json {
    jobj(vec![
        ("address", jstr(address_text)),
        ("status", jstr("not-instruction-boundary")),
        ("procedure", crate::Json::Null),
        ("containing_instruction", jobj(vec![
            ("address", jstr(&format!("0x{aligned:x}"))),
            ("length", jnum(4)),
            ("mnemonic", jstr(&decoded.mnemonic)),
            ("raw_disassembly", jstr(&decoded.text)),
            ("encoding_class", jstr(decoded.class.name())),
            ("provenance", jstr("instruction-encoding")),
        ])),
        ("architecture", jstr("AArch64")),
        ("mode", jstr("AArch64")),
        ("bytes", jstr(&hex_bytes(bytes))),
        ("length", jnum(4)),
        ("mnemonic", crate::Json::Null),
        ("raw_disassembly", crate::Json::Null),
        ("operands", jarr(Vec::new())),
        ("flow", flow_json(&unavailable())),
        ("references", jarr(Vec::new())),
        ("incoming_references", crate::Json::Null),
        ("limitations", jarr(vec![jstr("The address is inside a 4-byte instruction and is not itself an instruction boundary.")])),
    ])
}

pub struct Scan {
    pub words: u64,
    pub undecodable: u64,
    pub unallocated: u64,
    pub classes: BTreeMap<&'static str, u64>,
    pub coverage: String,
    pub coverage_reason: String,
}

fn note_partial(scan: &mut Scan, reason: String) {
    if scan.coverage == "partial" {
        return;
    }
    scan.coverage = "partial".into();
    scan.coverage_reason = reason;
}

pub fn scan_executable(path: &str) -> std::result::Result<Scan, String> {
    let image = read_image(path)?;
    let section_names = image.sections.iter().map(|section| section.name.as_str()).collect::<Vec<_>>().join(",");
    let mut scan = Scan {
        words: 0,
        undecodable: 0,
        unallocated: 0,
        classes: BTreeMap::new(),
        coverage: "full".into(),
        coverage_reason: String::new(),
    };
    for section in &image.sections {
        if !section.executable || section.size < 4 {
            continue;
        }
        let mut offset = 0u64;
        while let Some(next) = offset.checked_add(4) {
            if next > section.size {
                break;
            }
            let Some(file_at) = section.file_offset.checked_add(offset) else {
                note_partial(&mut scan, format!("{} file offset overflows before {} bytes", section.name, section.size));
                break;
            };
            let Some(file_end) = file_at.checked_add(4) else {
                note_partial(&mut scan, format!("{} file range overflows", section.name));
                break;
            };
            if file_end > image.bytes.len() as u64 {
                note_partial(&mut scan, format!("{} is shorter than its declared {} bytes", section.name, section.size));
                break;
            }
            let start = usize::try_from(file_at).unwrap_or(usize::MAX);
            let Some(raw) = image.bytes.get(start..).and_then(|tail| tail.get(..4)) else {
                note_partial(&mut scan, format!("{} bytes are outside the file", section.name));
                break;
            };
            let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let Some(pc) = section.address.checked_add(offset) else {
                note_partial(&mut scan, format!("{} address overflows before {} bytes", section.name, section.size));
                break;
            };
            let decoded = decode(word, pc);
            scan.words += 1;
            if decoded.mnemonic.is_empty() {
                scan.undecodable += 1;
            }
            if !decoded.allocated {
                scan.unallocated += 1;
            }
            *scan.classes.entry(decoded.class.name()).or_insert(0) += 1;
            offset = next;
        }
    }
    if scan.words == 0 {
        return Err(format!("No executable words were read from {path} ({section_names})"));
    }
    Ok(scan)
}
