//! x86 and x86-64 instruction decoder.
//! Legacy prefixes, REX, REX2, VEX, XOP, and EVEX, including mask, broadcast,
//! rounding, AMX tile ops, extended register forms, and vector maps 5 and 6.
//! Assembly text is destination-first. Flow reports call, jump, conditional
//! jump, return, and indirect. An image address is decoded only when a bounded
//! linear listing names it as an instruction start.
#![allow(dead_code)]

pub const TOOLS: &[&str] = &["inspect_native_instruction"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    Bits16,
    Bits32,
    Bits64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Flow {
    Fallthrough,
    Call { indirect: bool, target: Option<u64> },
    Jump { indirect: bool, conditional: bool, target: Option<u64> },
    Return,
    Terminal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperandKind {
    Register,
    Memory,
    Immediate,
    Relative,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component {
    pub kind: &'static str,
    pub text: String,
    pub value: Option<String>,
    pub bit_width: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operand {
    pub index: usize,
    pub raw: String,
    pub kind: OperandKind,
    pub components: Vec<Component>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Insn {
    pub length: usize,
    pub mnemonic: String,
    pub text: String,
    pub flow: Flow,
    pub operands: Vec<Operand>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ImmK {
    None,
    Ib,
    Iw,
    Iz,
    Io,
    Rel8,
    RelZ,
    Moffs,
    Enter,
    Ap,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Bare,
    Imm,
    Rel,
    Oreg,
    OregImm,
    Rm,
    RmImm,
    RegRm,
    RmReg,
    RegRmImm,
    RmRegImm,
    MoffsLoad,
    MoffsStore,
    Enter,
    Far,
    X87,
    Shift,
    String,
    Cr,
    Vec,
}

struct Raw {
    name: &'static str,
    group: u8,
    modrm: bool,
    imm: ImmK,
    shape: Shape,
    flow: u8,
    byte_op: bool,
    mem_bits: u16,
    elem_bits: u16,
    simd: bool,
    add_v: bool,
    mmx_ok: bool,
    scalar: bool,
    arity3: bool,
    consumed_66: bool,
    /// 0 none, 1 reg/vvvv/rm, 2 reg/rm/vvvv, 3 vvvv/reg/rm, 4 vvvv/rm.
    vvvv_kind: u8,
    /// Register EVEX.b is not embedded rounding for this form.
    no_sae: bool,
    /// The memory operand is half the destination vector. The register name stays full width.
    half_rm: bool,
    /// Packed-single to packed-half: the destination register is one class narrower than the source.
    half_dst: bool,
}

fn raw(name: &'static str, modrm: bool, imm: ImmK, shape: Shape) -> Raw {
    Raw {
        name,
        group: 0,
        modrm,
        imm,
        shape,
        flow: 0,
        byte_op: false,
        mem_bits: 0,
        elem_bits: 0,
        simd: false,
        add_v: false,
        mmx_ok: false,
        scalar: false,
        arity3: false,
        consumed_66: false,
        vvvv_kind: 0,
        no_sae: false,
        half_rm: false,
        half_dst: false,
    }
}

fn gp(name: &'static str, modrm: bool, imm: ImmK, shape: Shape) -> Raw {
    raw(name, modrm, imm, shape)
}

fn byte_op(mut r: Raw) -> Raw {
    r.byte_op = true;
    r
}

fn flow(mut r: Raw, f: u8) -> Raw {
    r.flow = f;
    r
}

fn group(id: u8, modrm: bool, imm: ImmK) -> Raw {
    let mut r = raw("", modrm, imm, Shape::Rm);
    r.group = id;
    r
}

fn simd(name: &'static str, shape: Shape, mem: u16, elem: u16, scalar: bool, arity3: bool, mmx: bool) -> Raw {
    Raw {
        name,
        group: 0,
        modrm: true,
        imm: ImmK::None,
        shape,
        flow: 0,
        byte_op: false,
        mem_bits: mem,
        elem_bits: elem,
        simd: true,
        add_v: true,
        mmx_ok: mmx,
        scalar,
        arity3,
        consumed_66: true,
        vvvv_kind: 0,
        no_sae: false,
        half_rm: false,
        half_dst: false,
    }
}

fn simd_ib(name: &'static str, mem: u16, elem: u16, arity3: bool) -> Raw {
    let mut r = simd(name, Shape::Vec, mem, elem, false, arity3, false);
    r.imm = ImmK::Ib;
    r
}

struct Pre {
    at: usize,
    lock: bool,
    rep: u8,
    saw66: bool,
    addr_over: bool,
    seg: Option<u8>,
    w: bool,
    r: u8,
    x: u8,
    b: u8,
    r4: u8,
    x4: u8,
    b4: u8,
    rex: bool,
    map: u8,
    vex: bool,
    evex: bool,
    xop: bool,
    rex2: bool,
    apx_legacy: bool,
    l: u8,
    vvvv: u8,
    mask: u8,
    z: bool,
    bc: bool,
    embed_rc: bool,
    nd: bool,
    nf: bool,
    pp: u8,
    p0_bit3: u8,
    p2_raw: u8,
}

struct MemOp {
    base: Option<u8>,
    index: Option<u8>,
    scale: u8,
    disp: i64,
    rip: bool,
    reg: Option<u8>,
    bits: u8,
}

struct Mod {
    reg: u8,
    mem: MemOp,
    mode: u8,
    extra: usize,
}

const ALU: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
const JCC: [&str; 16] = [
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
];
const SETCC: [&str; 16] = [
    "seto", "setno", "setb", "setae", "sete", "setne", "setbe", "seta", "sets", "setns", "setp", "setnp", "setl",
    "setge", "setle", "setg",
];
const CMOV: [&str; 16] = [
    "cmovo", "cmovno", "cmovb", "cmovae", "cmove", "cmovne", "cmovbe", "cmova", "cmovs", "cmovns", "cmovp", "cmovnp",
    "cmovl", "cmovge", "cmovle", "cmovg",
];
const SHIFT: [&str; 8] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"];
const NO_V: &[&str] = &[
    "andn", "bextr", "blsi", "blsmsk", "blsr", "bzhi", "mulx", "pdep", "pext", "rorx", "sarx", "shlx", "shrx",
    "crc32", "movbe", "adcx", "adox", "tileloadd", "tileloaddt1", "tilestored", "tilezero", "ldtilecfg",
    "sttilecfg", "tilerelease", "tdpbssd", "tdpbsud", "tdpbusd", "tdpbuud", "tdpbf16ps", "tdpfp16ps",
    "tcmmimfp16ps", "tcmmrlfp16ps",
];

pub fn decode(bytes: &[u8], machine: Machine, origin: u64) -> Result<Insn, String> {
    decode_inner(bytes, machine, origin)
}

pub fn call(tool: &str, args: &crate::Json) -> Result<crate::Json, String> {
    if !TOOLS.contains(&tool) {
        return Err(format!("unknown tool {tool}"));
    }
    match tool {
        "inspect_native_instruction" => inspect(args),
        other => Err(format!("unknown tool {other}")),
    }
}

fn decode_inner(bytes: &[u8], machine: Machine, origin: u64) -> Result<Insn, String> {
    if bytes.is_empty() {
        return Err("truncated instruction".into());
    }
    let mut p = prefixes(bytes, machine)?;
    let opcode = *bytes.get(p.at).ok_or("truncated instruction")?;
    p.at += 1;
    if p.map == 0 && opcode == 0x0F && !p.vex && !p.evex && !p.xop && !p.rex2 {
        let esc = *bytes.get(p.at).ok_or("truncated instruction")?;
        p.at += 1;
        if esc == 0x38 {
            p.map = 2;
            let op = *bytes.get(p.at).ok_or("truncated instruction")?;
            p.at += 1;
            return finish(bytes, machine, origin, p, op);
        }
        if esc == 0x3A {
            p.map = 3;
            let op = *bytes.get(p.at).ok_or("truncated instruction")?;
            p.at += 1;
            return finish(bytes, machine, origin, p, op);
        }
        p.map = 1;
        return finish(bytes, machine, origin, p, esc);
    }
    finish(bytes, machine, origin, p, opcode)
}

fn prefixes(bytes: &[u8], machine: Machine) -> Result<Pre, String> {
    let mut p = Pre {
        at: 0,
        lock: false,
        rep: 0,
        saw66: false,
        addr_over: false,
        seg: None,
        w: false,
        r: 0,
        x: 0,
        b: 0,
        r4: 0,
        x4: 0,
        b4: 0,
        rex: false,
        map: 0,
        vex: false,
        evex: false,
        xop: false,
        rex2: false,
        apx_legacy: false,
        l: 0,
        vvvv: 0,
        mask: 0,
        z: false,
        bc: false,
        embed_rc: false,
        nd: false,
        nf: false,
        pp: 0,
        p0_bit3: 0,
        p2_raw: 0,
    };
    let mode64 = machine == Machine::Bits64;
    while p.at < bytes.len() && p.at < 15 {
        let b = bytes[p.at];
        match b {
            0xF0 => {
                p.lock = true;
                drop_stale_rex(&mut p);
                p.at += 1;
            }
            0xF2 | 0xF3 => {
                p.rep = if b == 0xF3 { 3 } else { 2 };
                drop_stale_rex(&mut p);
                p.at += 1;
            }
            0x2E => {
                p.seg = Some(1);
                drop_stale_rex(&mut p);
                p.at += 1;
            }
            0x36 => {
                p.seg = Some(2);
                drop_stale_rex(&mut p);
                p.at += 1;
            }
            0x3E => {
                p.seg = Some(3);
                drop_stale_rex(&mut p);
                p.at += 1;
            }
            0x26 => {
                p.seg = Some(0);
                drop_stale_rex(&mut p);
                p.at += 1;
            }
            0x64 => {
                p.seg = Some(4);
                drop_stale_rex(&mut p);
                p.at += 1;
            }
            0x65 => {
                p.seg = Some(5);
                drop_stale_rex(&mut p);
                p.at += 1;
            }
            0x66 => {
                p.saw66 = true;
                drop_stale_rex(&mut p);
                p.at += 1;
            }
            0x67 => {
                p.addr_over = true;
                drop_stale_rex(&mut p);
                p.at += 1;
            }
            0x40..=0x4F if mode64 => {
                p.rex = true;
                p.w = b & 0x08 != 0;
                p.r = u8::from(b & 0x04 != 0);
                p.x = u8::from(b & 0x02 != 0);
                p.b = u8::from(b & 0x01 != 0);
                p.r4 = 0;
                p.x4 = 0;
                p.b4 = 0;
                p.at += 1;
            }
            0xD5 if mode64 => {
                if p.rex {
                    return Err("invalid prefix combination".into());
                }
                let pay = *bytes.get(p.at + 1).ok_or("truncated instruction")?;
                p.rex2 = true;
                p.rex = true;
                p.map = if pay & 0x80 != 0 { 1 } else { 0 };
                p.r4 = (pay >> 6) & 1;
                p.x4 = (pay >> 5) & 1;
                p.b4 = (pay >> 4) & 1;
                p.w = pay & 0x08 != 0;
                p.r = (pay >> 2) & 1;
                p.x = (pay >> 1) & 1;
                p.b = pay & 1;
                p.at += 2;
                break;
            }
            0xC5 if vex_lead(bytes, p.at, mode64) => {
                reject_legacy_before_vector(&p)?;
                let pay = *bytes.get(p.at + 1).ok_or("truncated instruction")?;
                p.vex = true;
                p.map = 1;
                p.r = inv(pay, 7);
                p.vvvv = !((pay >> 3) & 0x0F) & 0x0F;
                p.l = (pay >> 2) & 1;
                p.pp = pay & 3;
                p.rex = true;
                p.at += 2;
                break;
            }
            0xC4 if vex_lead(bytes, p.at, mode64) => {
                reject_legacy_before_vector(&p)?;
                let p1 = *bytes.get(p.at + 1).ok_or("truncated instruction")?;
                let p2 = *bytes.get(p.at + 2).ok_or("truncated instruction")?;
                let m = p1 & 0x1F;
                if m == 0 || m > 3 {
                    return Err("invalid vector prefix".into());
                }
                p.vex = true;
                p.map = m;
                p.r = inv(p1, 7);
                p.x = inv(p1, 6);
                p.b = inv(p1, 5);
                p.w = p2 & 0x80 != 0;
                p.vvvv = !((p2 >> 3) & 0x0F) & 0x0F;
                p.l = (p2 >> 2) & 1;
                p.pp = p2 & 3;
                p.rex = true;
                p.at += 3;
                break;
            }
            0x62 if evex_lead(bytes, p.at, mode64) => {
                reject_legacy_before_vector(&p)?;
                let p1 = *bytes.get(p.at + 1).ok_or("truncated instruction")?;
                let p2 = *bytes.get(p.at + 2).ok_or("truncated instruction")?;
                let p3 = *bytes.get(p.at + 3).ok_or("truncated instruction")?;
                let mmm = p1 & 7;
                let p0_bit3 = (p1 >> 3) & 1;
                // Payload bit 3 is reserved on pure vector maps. Promoted
                // general-purpose forms reuse it as the inverted high base bit.
                p.p0_bit3 = p0_bit3;
                p.evex = true;
                p.rex = true;
                p.r = inv(p1, 7);
                p.x = inv(p1, 6);
                p.b = inv(p1, 5);
                p.r4 = inv(p1, 4);
                p.b4 = if mmm == 4 { p0_bit3 } else { 0 };
                p.w = p2 & 0x80 != 0;
                p.vvvv = !((p2 >> 3) & 0x0F) & 0x0F;
                // P1 bit 2 is a fixed 1 on vector maps. Promoted general-purpose
                // forms reuse the inverted value as the high index bit.
                p.x4 = inv(p2, 2);
                p.pp = p2 & 3;
                p.p2_raw = p3;
                if mmm == 4 {
                    if p3 & 0xE3 != 0 {
                        return Err("invalid vector prefix".into());
                    }
                    p.apx_legacy = true;
                    p.map = 0;
                    p.nd = p3 & 0x10 != 0;
                    p.vvvv |= inv(p3, 3) << 4;
                    p.nf = p3 & 0x04 != 0;
                } else if matches!(mmm, 1 | 2 | 3 | 5 | 6) {
                    if matches!(mmm, 5 | 6) && ((p2 & 0x04) == 0 || p0_bit3 != 0) {
                        return Err("invalid vector prefix".into());
                    }
                    p.map = mmm;
                    p.z = p3 & 0x80 != 0;
                    p.l = (p3 >> 5) & 3;
                    p.bc = p3 & 0x10 != 0;
                    p.vvvv |= inv(p3, 3) << 4;
                    p.mask = p3 & 7;
                    // Zeroing with no mask is reserved. L'L = 3 is reserved unless
                    // EVEX.b selects embedded rounding on a register operand.
                    if p.z && p.mask == 0 {
                        return Err("invalid vector prefix".into());
                    }
                    if p.l == 3 && !p.bc {
                        return Err("invalid vector prefix".into());
                    }
                } else {
                    return Err("invalid vector prefix".into());
                }
                p.at += 4;
                break;
            }
            0x8F if xop_lead(bytes, p.at, mode64) => {
                reject_legacy_before_vector(&p)?;
                let p1 = *bytes.get(p.at + 1).ok_or("truncated instruction")?;
                let p2 = *bytes.get(p.at + 2).ok_or("truncated instruction")?;
                p.xop = true;
                p.map = p1 & 0x1F;
                p.r = inv(p1, 7);
                p.x = inv(p1, 6);
                p.b = inv(p1, 5);
                p.w = p2 & 0x80 != 0;
                p.vvvv = !((p2 >> 3) & 0x0F) & 0x0F;
                p.l = (p2 >> 2) & 1;
                p.pp = p2 & 3;
                p.rex = true;
                p.at += 3;
                break;
            }
            _ => break,
        }
    }
    if p.at >= 15 {
        return Err("instruction exceeds 15 bytes".into());
    }
    if p.at >= bytes.len() {
        if p.at > 0 {
            return Err("stopped at prefix".into());
        }
        return Err("truncated instruction".into());
    }
    if !p.vex && !p.evex && !p.xop {
        p.pp = if p.rep == 3 {
            2
        } else if p.rep == 2 {
            3
        } else if p.saw66 {
            1
        } else {
            0
        };
    }
    Ok(p)
}

fn drop_stale_rex(p: &mut Pre) {
    // REX applies only when it immediately precedes the opcode. A later legacy
    // prefix drops the width and register-extension fields along with the flag.
    p.rex = false;
    p.w = false;
    p.r = 0;
    p.x = 0;
    p.b = 0;
    p.r4 = 0;
    p.x4 = 0;
    p.b4 = 0;
}

fn inv(b: u8, bit: u8) -> u8 {
    u8::from(b & (1 << bit) == 0)
}

fn vex_lead(bytes: &[u8], at: usize, mode64: bool) -> bool {
    if mode64 {
        return bytes.len() > at + 1;
    }
    bytes.get(at + 1).is_some_and(|b| b & 0xC0 == 0xC0)
}

fn evex_lead(bytes: &[u8], at: usize, mode64: bool) -> bool {
    if mode64 {
        return true;
    }
    bytes.get(at + 1).is_some_and(|b| b & 0xC0 == 0xC0)
}

fn xop_lead(bytes: &[u8], at: usize, mode64: bool) -> bool {
    let Some(b) = bytes.get(at + 1) else {
        return false;
    };
    let map = b & 0x1F;
    map >= 8 && (mode64 || b & 0xC0 == 0xC0)
}

fn reject_legacy_before_vector(p: &Pre) -> Result<(), String> {
    if p.rex || p.lock || p.rep != 0 || p.saw66 {
        Err("invalid prefix combination".into())
    } else {
        Ok(())
    }
}

fn finish(bytes: &[u8], machine: Machine, origin: u64, mut p: Pre, opcode: u8) -> Result<Insn, String> {
    if p.rex2 && !p.w && p.map == 0 && opcode == 0xA1 {
        let imm = take(bytes, &mut p.at, 8)?;
        let target = u64::from_le_bytes(imm.try_into().unwrap());
        check_len(p.at)?;
        let text = format!("jmpabs {}", hex_u(target));
        let raw_op = text.clone();
        return Ok(Insn {
            length: p.at,
            mnemonic: "jmpabs".into(),
            text,
            flow: Flow::Jump { indirect: false, conditional: false, target: Some(target) },
            operands: vec![operand(0, raw_op, OperandKind::Immediate, "immediate", hex_u(target), Some(64))],
        });
    }
    if p.xop {
        return finish_xop(bytes, machine, origin, p, opcode);
    }
    if p.map == 1 && opcode == 0x0F && !p.vex && !p.evex && !p.xop {
        return finish_3dnow(bytes, machine, origin, p);
    }
    let mut form = lookup(opcode, &p, machine)?;
    if p.evex && (1..=3).contains(&p.map) {
        if form.simd {
            // Vector P0 bit 3 stays reserved, and P1 bit 2 stays the fixed 1.
            if p.p0_bit3 != 0 || p.x4 != 0 {
                return Err("invalid vector prefix".into());
            }
        } else if p.p2_raw & 0xE3 != 0 {
            return Err("invalid vector prefix".into());
        } else {
            // Inverted high base bit, plus the promoted destination/flag fields.
            p.b4 = u8::from(p.p0_bit3 == 0);
            p.nd = p.p2_raw & 0x10 != 0;
            p.nf = p.p2_raw & 0x04 != 0;
            p.vvvv &= 0x0F;
            if p.p2_raw & 0x08 == 0 {
                p.vvvv |= 0x10;
            }
            p.z = false;
            p.mask = 0;
            p.bc = false;
            p.l = 0;
        }
    }
    if p.evex && matches!(p.map, 5 | 6) && (p.p0_bit3 != 0 || p.x4 != 0) {
        return Err("invalid vector prefix".into());
    }
    if form.consumed_66 {
        p.saw66 = false;
    }
    let mut far = false;
    let mut ppx = false;
    if form.group != 0 {
        let peek = *bytes.get(p.at).ok_or("truncated instruction")?;
        let resolved = resolve_group(form.group, peek, &p, opcode)?;
        form.name = resolved.0;
        form.flow = resolved.1;
        form.shape = resolved.2;
        far = resolved.3;
        form.byte_op = resolved.4;
        if resolved.5 {
            form.imm = ImmK::Ib;
        }
        if resolved.6 {
            form.imm = if opcode == 0xF6 { ImmK::Ib } else { ImmK::Iz };
        }
    }
    if p.map == 1 && opcode == 0x1E && p.pp == 2 {
        if let Some(&b) = bytes.get(p.at) {
            if let Some(name) = endbr_name(bytes) {
                form.name = name;
                form.shape = Shape::Bare;
            } else {
                form.name = match b {
                    0xFA => "endbr64",
                    0xFB => "endbr32",
                    b if b >> 6 == 3 && (b >> 3) & 7 == 1 => "rdssp",
                    _ => "nop",
                };
                if matches!(form.name, "endbr64" | "endbr32") {
                    form.shape = Shape::Bare;
                }
            }
        }
    }
    if p.map == 0 && opcode == 0x90 && p.b == 0 && p.b4 == 0 && p.rep != 3 && !p.vex && !p.evex {
        form.name = "nop";
        form.shape = Shape::Bare;
    }
    if form.name == "xbegin" {
        form.imm = ImmK::RelZ;
    }
    if p.apx_legacy && p.nd && form.modrm {
        let peek = *bytes.get(p.at).ok_or("truncated instruction")?;
        if opcode == 0xFF && (peek >> 3) & 7 == 6 && peek >> 6 == 3 && p.pp == 0 {
            form.name = "push2";
            form.shape = Shape::Vec;
            ppx = p.w;
            p.w = false;
        } else if opcode == 0x8F && (peek >> 3) & 7 == 0 && peek >> 6 == 3 && p.pp == 0 {
            form.name = "pop2";
            form.shape = Shape::Vec;
            ppx = p.w;
            p.w = false;
        }
    }
    if p.vex && p.map == 1 && opcode == 0x77 && !form.modrm {
        form.name = if p.l == 0 { "vzeroupper" } else { "vzeroall" };
        form.add_v = false;
        form.simd = true;
    }
    if p.nd && form.vvvv_kind != 0 {
        return Err("undefined encoding".into());
    }
    let mut modr = None;
    if form.modrm {
        modr = Some(parse_modrm(bytes, &mut p, machine, &form)?);
    }
    validate_special(opcode, &mut p, &form, modr.as_ref())?;
    if let Some(m) = modr.as_ref() {
        if (far || matches!(form.name, "lea" | "les" | "lds" | "bound")) && m.mode == 3 {
            return Err("undefined encoding".into());
        }
        if p.lock && !lock_ok(&form, m) {
            return Err("undefined encoding".into());
        }
    } else if p.lock {
        return Err("undefined encoding".into());
    }
    if form.shape == Shape::X87 {
        let m = modr.as_ref().ok_or("undefined encoding")?;
        form.name = x87_name(opcode, m)?;
    }
    if form.name.is_empty() {
        return Err("undefined encoding".into());
    }
    // A 16-bit near displacement is not encodable in 64-bit mode.
    if machine == Machine::Bits64 && p.saw66 && form.shape == Shape::Rel && form.imm == ImmK::RelZ {
        return Err("undefined encoding".into());
    }
    let imm_len = imm_len(form.imm, &p, machine, form.byte_op);
    let imm = take(bytes, &mut p.at, imm_len)?.to_vec();
    check_len(p.at)?;
    let mut name = decorate_name(form.name, &p, &form);
    if opcode == 0x90 && p.map == 0 && !p.vex && !p.evex && p.rep == 3 && p.b == 0 && p.b4 == 0 {
        name = "pause".into();
    }
    if p.map == 0 && matches!(opcode, 0xA4 | 0xA5 | 0xA6 | 0xA7 | 0xAA | 0xAB | 0xAC | 0xAD | 0xAE | 0xAF | 0x6C | 0x6D | 0x6E | 0x6F)
    {
        name = string_name(opcode, &p, machine);
    }
    if p.rex2 && matches!(opcode, 0x50..=0x5F) && p.w {
        ppx = true;
        p.w = false;
    }
    let op_bits = operand_bits(machine, &p, &form, opcode);
    let addr_bits = address_bits(machine, p.addr_over);
    let stack = stack_bits(machine, p.saw66);
    let (text, flow, operands) = render(
        &name,
        &form,
        opcode,
        &p,
        modr.as_ref(),
        &imm,
        machine,
        origin,
        p.at,
        op_bits,
        addr_bits,
        stack,
        far,
        ppx,
    );
    Ok(Insn { length: p.at, mnemonic: name, text, flow, operands })
}

fn finish_3dnow(bytes: &[u8], machine: Machine, origin: u64, mut p: Pre) -> Result<Insn, String> {
    if p.pp != 0 || p.lock {
        return Err("undefined encoding".into());
    }
    let form = gp("pfadd", true, ImmK::None, Shape::RegRm);
    let modr = parse_modrm(bytes, &mut p, machine, &form)?;
    let suffix = *bytes.get(p.at).ok_or("truncated instruction")?;
    p.at += 1;
    check_len(p.at)?;
    let name = now3d_name(suffix).ok_or("undefined encoding")?;
    let dst = format!("mm{}", modr.reg & 7);
    let src_reg = modr.mode == 3;
    let src = if src_reg {
        format!("mm{}", modr.mem.reg.unwrap_or(0) & 7)
    } else {
        mem_text(64, p.seg, &modr.mem, false)
    };
    let mut operands = Vec::new();
    piece_reg(&mut operands, &dst, 64);
    piece_rm_token(&mut operands, &src, src_reg, 64);
    let _ = origin;
    Ok(Insn {
        length: p.at,
        mnemonic: name.into(),
        text: format!("{name} {dst}, {src}"),
        flow: Flow::Fallthrough,
        operands,
    })
}

fn now3d_name(suffix: u8) -> Option<&'static str> {
    Some(match suffix {
        0x0C => "pi2fw",
        0x0D => "pi2fd",
        0x1C => "pf2iw",
        0x1D => "pf2id",
        0x8A => "pfnacc",
        0x8E => "pfpnacc",
        0x90 => "pfcmpge",
        0x94 => "pfmin",
        0x96 => "pfrcp",
        0x97 => "pfrsqrt",
        0x9A => "pfsub",
        0x9E => "pfadd",
        0xA0 => "pfcmpgt",
        0xA4 => "pfmax",
        0xA6 => "pfrcpit1",
        0xA7 => "pfrsqit1",
        0xAA => "pfsubr",
        0xAE => "pfacc",
        0xB0 => "pfcmpeq",
        0xB4 => "pfmul",
        0xB6 => "pfrcpit2",
        0xB7 => "pmulhrw",
        0xBB => "pswapd",
        0xBF => "pavgusb",
        _ => return None,
    })
}

fn finish_xop(bytes: &[u8], machine: Machine, origin: u64, mut p: Pre, opcode: u8) -> Result<Insn, String> {
    let (name, imm_len) = xop_name(p.map, opcode, p.pp).ok_or("undefined encoding")?;
    let wide = if p.l == 0 { 128u16 } else { 256 };
    let form = simd(name, Shape::Vec, wide, 32, false, true, false);
    let modr = parse_modrm(bytes, &mut p, machine, &form)?;
    let imm = if imm_len == 0 { Vec::new() } else { take(bytes, &mut p.at, imm_len)?.to_vec() };
    check_len(p.at)?;
    let gbits = if p.w { 64u8 } else { 32 };
    let mut operands = Vec::new();
    let text = if p.map == 10 && name != "bextr" {
        let dst = gpr(modr.reg, gbits, true);
        let rm = xop_gpr_rm(&modr, &p, gbits);
        piece_reg(&mut operands, &dst, gbits as u32);
        piece_rm_token(&mut operands, &rm, modr.mode == 3, gbits as u32);
        let mut text = format!("{name} {dst}, {rm}");
        if !imm.is_empty() {
            let shown = hex_i(sign_imm(&imm, ImmK::Iz));
            text.push_str(", ");
            text.push_str(&shown);
            piece_imm(&mut operands, &shown, &imm);
        }
        text
    } else if name == "bextr" {
        let dst = gpr(modr.reg, gbits, true);
        let rm = xop_gpr_rm(&modr, &p, gbits);
        let ctl = gpr(p.vvvv, gbits, true);
        piece_reg(&mut operands, &dst, gbits as u32);
        piece_rm_token(&mut operands, &rm, modr.mode == 3, gbits as u32);
        piece_reg(&mut operands, &ctl, gbits as u32);
        format!("{name} {dst}, {rm}, {ctl}")
    } else {
        let dst = vname(modr.reg, wide, false);
        let src = vname(p.vvvv, wide, false);
        let rm_reg = modr.mode == 3;
        let rm = if rm_reg {
            vname(modr.mem.reg.unwrap_or(0), wide, false)
        } else {
            mem_text(wide, p.seg, &modr.mem, false)
        };
        piece_reg(&mut operands, &dst, wide as u32);
        piece_reg(&mut operands, &src, wide as u32);
        piece_rm_token(&mut operands, &rm, rm_reg, wide as u32);
        let mut text = format!("{name} {dst}, {src}, {rm}");
        if !imm.is_empty() {
            let shown = hex_i(sign_imm(&imm, ImmK::Ib));
            text.push_str(", ");
            text.push_str(&shown);
            piece_imm(&mut operands, &shown, &imm);
        }
        text
    };
    let _ = origin;
    Ok(Insn { length: p.at, mnemonic: name.into(), text, flow: Flow::Fallthrough, operands })
}

fn xop_gpr_rm(modr: &Mod, p: &Pre, bits: u8) -> String {
    if modr.mode == 3 {
        gpr(modr.mem.reg.unwrap_or(0), bits, true)
    } else {
        mem_text(bits as u16, p.seg, &modr.mem, false)
    }
}

fn xop_name(map: u8, op: u8, pp: u8) -> Option<(&'static str, usize)> {
    match (map, op, pp) {
        (8, 0xA2, _) => Some(("vpcmov", 0)),
        (8, 0xA3, _) => Some(("vpperm", 0)),
        (8, 0xA6, _) => Some(("vpmacssww", 0)),
        (8, 0xB6, _) => Some(("vpmacssdd", 0)),
        (8, 0xC0, _) => Some(("vprotb", 1)),
        (8, 0xC1, _) => Some(("vprotw", 1)),
        (8, 0xC2, _) => Some(("vprotd", 1)),
        (8, 0xC3, _) => Some(("vprotq", 1)),
        (9, 0x90, _) => Some(("vprotb", 0)),
        (9, 0x91, _) => Some(("vprotw", 0)),
        (9, 0x92, _) => Some(("vprotd", 0)),
        (9, 0x93, _) => Some(("vprotq", 0)),
        (9, 0x94, _) => Some(("vpshlb", 0)),
        (9, 0x95, _) => Some(("vpshlw", 0)),
        (9, 0x96, _) => Some(("vpshld", 0)),
        (9, 0x97, _) => Some(("vpshlq", 0)),
        (9, 0xC1, _) => Some(("vphaddbw", 0)),
        (9, 0xC6, _) => Some(("vphaddbd", 0)),
        (9, 0xC7, _) => Some(("vphaddbq", 0)),
        (9, 0xCB, _) => Some(("vphaddwd", 0)),
        (9, 0xD1, _) => Some(("vphsubbw", 0)),
        (9, 0xD3, _) => Some(("vphadddq", 0)),
        (9, 0xE1, _) => Some(("vphsubwd", 0)),
        (9, 0xE2, _) => Some(("vphsubdq", 0)),
        (10, 0x10, _) => Some(("bextr", 0)),
        (10, 0x12, _) => Some(("lwpins", 4)),
        (10, 0x13, _) => Some(("lwpval", 4)),
        _ => None,
    }
}

fn lookup(opcode: u8, p: &Pre, machine: Machine) -> Result<Raw, String> {
    if p.apx_legacy || (!p.vex && !p.evex && !p.xop && p.map == 0) {
        return map0(opcode, machine, p);
    }
    match p.map {
        0 => map0(opcode, machine, p),
        1 => map1(opcode, p),
        2 => map2(opcode, p),
        3 => map3(opcode, p),
        5 => map5(opcode, p),
        6 => map6(opcode, p),
        _ => Err("undefined encoding".into()),
    }
}

fn map5(op: u8, p: &Pre) -> Result<Raw, String> {
    if p.w {
        return Err("undefined encoding".into());
    }
    let form = |name, scalar, arity3, no_sae| {
        let mut row = simd(name, Shape::Vec, if scalar { 16 } else { 128 }, 16, scalar, arity3, false);
        row.no_sae = no_sae;
        row
    };
    Ok(match (op, p.pp) {
        (0x2E, 0) => form("vucomish", true, false, false),
        (0x2F, 0) => form("vcomish", true, false, false),
        (0x2F, 1) => form("vcomisbf16", true, false, true),
        (0x51, 0) => form("vsqrtph", false, false, false),
        (0x51, 1) => form("vsqrtbf16", false, false, true),
        (0x51, 2) => form("vsqrtsh", true, true, false),
        (0x58, 0) => form("vaddph", false, true, false),
        (0x58, 1) => form("vaddbf16", false, true, true),
        (0x58, 2) => form("vaddsh", true, true, false),
        (0x59, 0) => form("vmulph", false, true, false),
        (0x59, 1) => form("vmulbf16", false, true, true),
        (0x59, 2) => form("vmulsh", true, true, false),
        (0x5C, 0) => form("vsubph", false, true, false),
        (0x5C, 1) => form("vsubbf16", false, true, true),
        (0x5C, 2) => form("vsubsh", true, true, false),
        (0x5D, 0) => form("vminph", false, true, false),
        (0x5D, 1) => form("vminbf16", false, true, true),
        (0x5D, 2) => form("vminsh", true, true, false),
        (0x5E, 0) => form("vdivph", false, true, false),
        (0x5E, 1) => form("vdivbf16", false, true, true),
        (0x5E, 2) => form("vdivsh", true, true, false),
        (0x5F, 0) => form("vmaxph", false, true, false),
        (0x5F, 1) => form("vmaxbf16", false, true, true),
        (0x5F, 2) => form("vmaxsh", true, true, false),
        // Packed single to packed half. Source element is 32 bits, so broadcast is m32.
        // 128-bit source stays in xmm; 256-bit source writes xmm; 512-bit source writes ymm.
        (0x1D, 1) => {
            let mut row = simd("vcvtps2phx", Shape::Vec, 128, 32, false, false, false);
            row.half_dst = true;
            row
        }
        _ => return Err("undefined encoding".into()),
    })
}

fn map6(op: u8, p: &Pre) -> Result<Raw, String> {
    if !p.evex || p.w {
        return Err("undefined encoding".into());
    }
    let packed = |name, elem, arity3, no_sae, half| {
        let mut row = simd(name, Shape::Vec, 128, elem, false, arity3, false);
        row.no_sae = no_sae;
        row.half_rm = half;
        row
    };
    let scalar = |name, mem, no_sae| {
        let mut row = simd(name, Shape::Vec, mem, mem, true, true, false);
        row.no_sae = no_sae;
        row
    };
    Ok(match (op, p.pp) {
        (0x13, 0) => scalar("vcvtsh2ss", 16, false),
        (0x13, 1) => packed("vcvtph2psx", 16, false, false, true),
        (0x2C, 0) => packed("vscalefpbf16", 16, true, true, false),
        (0x2C, 1) => packed("vscalefph", 16, true, false, false),
        (0x2D, 1) => scalar("vscalefsh", 16, false),
        (0x42, 0) => packed("vgetexppbf16", 16, false, true, false),
        (0x42, 1) => packed("vgetexpph", 16, false, false, false),
        (0x43, 1) => scalar("vgetexpsh", 16, false),
        (0x4C, 0) => packed("vrcppbf16", 16, false, true, false),
        (0x4C, 1) => packed("vrcpph", 16, false, true, false),
        (0x4D, 1) => scalar("vrcpsh", 16, true),
        (0x4E, 0) => packed("vrsqrtpbf16", 16, false, true, false),
        (0x4E, 1) => packed("vrsqrtph", 16, false, true, false),
        (0x4F, 1) => scalar("vrsqrtsh", 16, true),
        (0x56, 2) => packed("vfmaddcph", 32, true, false, false),
        (0x56, 3) => packed("vfcmaddcph", 32, true, false, false),
        (0x57, 2) => scalar("vfmaddcsh", 32, false),
        (0x57, 3) => scalar("vfcmaddcsh", 32, false),
        (0x96, 1) => packed("vfmaddsub132ph", 16, true, false, false),
        (0x97, 1) => packed("vfmsubadd132ph", 16, true, false, false),
        (0x98, 0) => packed("vfmadd132nepbf16", 16, true, true, false),
        (0x98, 1) => packed("vfmadd132ph", 16, true, false, false),
        (0x99, 1) => scalar("vfmadd132sh", 16, false),
        (0x9A, 0) => packed("vfmsub132nepbf16", 16, true, true, false),
        (0x9A, 1) => packed("vfmsub132ph", 16, true, false, false),
        (0x9B, 1) => scalar("vfmsub132sh", 16, false),
        (0x9C, 0) => packed("vfnmadd132nepbf16", 16, true, true, false),
        (0x9C, 1) => packed("vfnmadd132ph", 16, true, false, false),
        (0x9D, 1) => scalar("vfnmadd132sh", 16, false),
        (0x9E, 0) => packed("vfnmsub132nepbf16", 16, true, true, false),
        (0x9E, 1) => packed("vfnmsub132ph", 16, true, false, false),
        (0x9F, 1) => scalar("vfnmsub132sh", 16, false),
        (0xA6, 1) => packed("vfmaddsub213ph", 16, true, false, false),
        (0xA7, 1) => packed("vfmsubadd213ph", 16, true, false, false),
        (0xA8, 0) => packed("vfmadd213nepbf16", 16, true, true, false),
        (0xA8, 1) => packed("vfmadd213ph", 16, true, false, false),
        (0xA9, 1) => scalar("vfmadd213sh", 16, false),
        (0xAA, 0) => packed("vfmsub213nepbf16", 16, true, true, false),
        (0xAA, 1) => packed("vfmsub213ph", 16, true, false, false),
        (0xAB, 1) => scalar("vfmsub213sh", 16, false),
        (0xAC, 0) => packed("vfnmadd213nepbf16", 16, true, true, false),
        (0xAC, 1) => packed("vfnmadd213ph", 16, true, false, false),
        (0xAD, 1) => scalar("vfnmadd213sh", 16, false),
        (0xAE, 0) => packed("vfnmsub213nepbf16", 16, true, true, false),
        (0xAE, 1) => packed("vfnmsub213ph", 16, true, false, false),
        (0xAF, 1) => scalar("vfnmsub213sh", 16, false),
        (0xB6, 1) => packed("vfmaddsub231ph", 16, true, false, false),
        (0xB7, 1) => packed("vfmsubadd231ph", 16, true, false, false),
        (0xB8, 0) => packed("vfmadd231nepbf16", 16, true, true, false),
        (0xB8, 1) => packed("vfmadd231ph", 16, true, false, false),
        (0xB9, 1) => scalar("vfmadd231sh", 16, false),
        (0xBA, 0) => packed("vfmsub231nepbf16", 16, true, true, false),
        (0xBA, 1) => packed("vfmsub231ph", 16, true, false, false),
        (0xBB, 1) => scalar("vfmsub231sh", 16, false),
        (0xBC, 0) => packed("vfnmadd231nepbf16", 16, true, true, false),
        (0xBC, 1) => packed("vfnmadd231ph", 16, true, false, false),
        (0xBD, 1) => scalar("vfnmadd231sh", 16, false),
        (0xBE, 0) => packed("vfnmsub231nepbf16", 16, true, true, false),
        (0xBE, 1) => packed("vfnmsub231ph", 16, true, false, false),
        (0xBF, 1) => scalar("vfnmsub231sh", 16, false),
        (0xD6, 2) => packed("vfmulcph", 32, true, false, false),
        (0xD6, 3) => packed("vfcmulcph", 32, true, false, false),
        (0xD7, 2) => scalar("vfmulcsh", 32, false),
        (0xD7, 3) => scalar("vfcmulcsh", 32, false),
        _ => return Err("undefined encoding".into()),
    })
}

fn map0(op: u8, machine: Machine, _p: &Pre) -> Result<Raw, String> {
    let mode64 = machine == Machine::Bits64;
    if mode64 && matches!(op, 0x06 | 0x07 | 0x0E | 0x16 | 0x17 | 0x1E | 0x1F | 0x27 | 0x2F | 0x37 | 0x3F | 0x60 | 0x61 | 0x82 | 0x9A | 0xCE | 0xD4 | 0xD6 | 0xEA)
    {
        return Err("undefined encoding".into());
    }
    if op < 0x40 {
        let row = (op >> 3) as usize;
        let name = ALU[row];
        return Ok(match op & 7 {
            0 => byte_op(gp(name, true, ImmK::None, Shape::RmReg)),
            1 => gp(name, true, ImmK::None, Shape::RmReg),
            2 => byte_op(gp(name, true, ImmK::None, Shape::RegRm)),
            3 => gp(name, true, ImmK::None, Shape::RegRm),
            4 => byte_op(gp(name, false, ImmK::Ib, Shape::Imm)),
            5 => gp(name, false, ImmK::Iz, Shape::Imm),
            6 | 7 => segment_op(op, mode64)?,
            _ => unreachable!(),
        });
    }
    if !mode64 && (0x40..0x50).contains(&op) {
        let name = if op < 0x48 { "inc" } else { "dec" };
        return Ok(gp(name, false, ImmK::None, Shape::Oreg));
    }
    Ok(match op {
        0x50..=0x57 => gp("push", false, ImmK::None, Shape::Oreg),
        0x58..=0x5F => gp("pop", false, ImmK::None, Shape::Oreg),
        0x60 if !mode64 => gp(if true { "pusha" } else { "pusha" }, false, ImmK::None, Shape::Bare),
        0x61 if !mode64 => gp("popa", false, ImmK::None, Shape::Bare),
        0x62 if !mode64 => gp("bound", true, ImmK::None, Shape::RegRm),
        0x63 if mode64 => gp("movsxd", true, ImmK::None, Shape::RegRm),
        0x63 => gp("arpl", true, ImmK::None, Shape::RmReg),
        0x68 => gp("push", false, ImmK::Iz, Shape::Imm),
        0x69 => gp("imul", true, ImmK::Iz, Shape::RegRmImm),
        0x6A => gp("push", false, ImmK::Ib, Shape::Imm),
        0x6B => gp("imul", true, ImmK::Ib, Shape::RegRmImm),
        0x6C | 0x6D | 0x6E | 0x6F => gp("ins", false, ImmK::None, Shape::String),
        0x70..=0x7F => flow(gp(JCC[(op & 0x0F) as usize], false, ImmK::Rel8, Shape::Rel), 3),
        0x80 => byte_op(group(1, true, ImmK::Ib)),
        0x81 => group(1, true, ImmK::Iz),
        0x82 if !mode64 => byte_op(group(1, true, ImmK::Ib)),
        0x83 => group(1, true, ImmK::Ib),
        0x84 => byte_op(gp("test", true, ImmK::None, Shape::RmReg)),
        0x85 => gp("test", true, ImmK::None, Shape::RmReg),
        0x86 => byte_op(gp("xchg", true, ImmK::None, Shape::RmReg)),
        0x87 => gp("xchg", true, ImmK::None, Shape::RmReg),
        0x88 => byte_op(gp("mov", true, ImmK::None, Shape::RmReg)),
        0x89 => gp("mov", true, ImmK::None, Shape::RmReg),
        0x8A => byte_op(gp("mov", true, ImmK::None, Shape::RegRm)),
        0x8B => gp("mov", true, ImmK::None, Shape::RegRm),
        0x8C => gp("mov", true, ImmK::None, Shape::RmReg),
        0x8D => gp("lea", true, ImmK::None, Shape::RegRm),
        0x8E => gp("mov", true, ImmK::None, Shape::RegRm),
        0x8F => group(16, true, ImmK::None),
        0x90..=0x97 => gp("xchg", false, ImmK::None, Shape::Oreg),
        0x98 => gp("cbw", false, ImmK::None, Shape::Bare),
        0x99 => gp("cwd", false, ImmK::None, Shape::Bare),
        0x9A if !mode64 => flow(gp("call", false, ImmK::Ap, Shape::Far), 1),
        0x9B => gp("wait", false, ImmK::None, Shape::Bare),
        0x9C => gp("pushf", false, ImmK::None, Shape::Bare),
        0x9D => gp("popf", false, ImmK::None, Shape::Bare),
        0x9E => gp("sahf", false, ImmK::None, Shape::Bare),
        0x9F => gp("lahf", false, ImmK::None, Shape::Bare),
        0xA0 => byte_op(gp("mov", false, ImmK::Moffs, Shape::MoffsLoad)),
        0xA1 => gp("mov", false, ImmK::Moffs, Shape::MoffsLoad),
        0xA2 => byte_op(gp("mov", false, ImmK::Moffs, Shape::MoffsStore)),
        0xA3 => gp("mov", false, ImmK::Moffs, Shape::MoffsStore),
        0xA4 | 0xA5 | 0xA6 | 0xA7 | 0xAA | 0xAB | 0xAC | 0xAD | 0xAE | 0xAF => gp("string", false, ImmK::None, Shape::String),
        0xA8 => byte_op(gp("test", false, ImmK::Ib, Shape::Imm)),
        0xA9 => gp("test", false, ImmK::Iz, Shape::Imm),
        0xB0..=0xB7 => byte_op(gp("mov", false, ImmK::Ib, Shape::OregImm)),
        0xB8..=0xBF => gp("mov", false, ImmK::Io, Shape::OregImm),
        0xC0 => byte_op(group(2, true, ImmK::Ib)),
        0xC1 => group(2, true, ImmK::Ib),
        0xC2 => flow(gp("ret", false, ImmK::Iw, Shape::Imm), 4),
        0xC3 => flow(gp("ret", false, ImmK::None, Shape::Bare), 4),
        0xC4 if !mode64 => gp("les", true, ImmK::None, Shape::RegRm),
        0xC5 if !mode64 => gp("lds", true, ImmK::None, Shape::RegRm),
        0xC6 => group(17, true, ImmK::Ib),
        0xC7 => group(18, true, ImmK::Iz),
        0xC8 => gp("enter", false, ImmK::Enter, Shape::Enter),
        0xC9 => gp("leave", false, ImmK::None, Shape::Bare),
        0xCA => flow(gp("retf", false, ImmK::Iw, Shape::Imm), 4),
        0xCB => flow(gp("retf", false, ImmK::None, Shape::Bare), 4),
        0xCC => gp("int3", false, ImmK::None, Shape::Bare),
        0xCD => gp("int", false, ImmK::Ib, Shape::Imm),
        0xCE if !mode64 => gp("into", false, ImmK::None, Shape::Bare),
        0xCF => flow(gp("iret", false, ImmK::None, Shape::Bare), 4),
        0xD0 => byte_op(group(2, true, ImmK::None)),
        0xD1 => group(2, true, ImmK::None),
        0xD2 => byte_op(group(2, true, ImmK::None)),
        0xD3 => group(2, true, ImmK::None),
        0xD4 if !mode64 => gp("aam", false, ImmK::Ib, Shape::Imm),
        0xD5 if !mode64 => gp("aad", false, ImmK::Ib, Shape::Imm),
        0xD7 => gp("xlat", false, ImmK::None, Shape::Bare),
        0xD8..=0xDF => gp("", true, ImmK::None, Shape::X87),
        0xE0 => flow(gp("loopne", false, ImmK::Rel8, Shape::Rel), 3),
        0xE1 => flow(gp("loope", false, ImmK::Rel8, Shape::Rel), 3),
        0xE2 => flow(gp("loop", false, ImmK::Rel8, Shape::Rel), 3),
        0xE3 => flow(gp("jcxz", false, ImmK::Rel8, Shape::Rel), 3),
        0xE4 => byte_op(gp("in", false, ImmK::Ib, Shape::Imm)),
        0xE5 => gp("in", false, ImmK::Ib, Shape::Imm),
        0xE6 => byte_op(gp("out", false, ImmK::Ib, Shape::Imm)),
        0xE7 => gp("out", false, ImmK::Ib, Shape::Imm),
        0xE8 => flow(gp("call", false, ImmK::RelZ, Shape::Rel), 1),
        0xE9 => flow(gp("jmp", false, ImmK::RelZ, Shape::Rel), 2),
        0xEA if !mode64 => flow(gp("jmp", false, ImmK::Ap, Shape::Far), 2),
        0xEB => flow(gp("jmp", false, ImmK::Rel8, Shape::Rel), 2),
        0xEC => byte_op(gp("in", false, ImmK::None, Shape::Bare)),
        0xED => gp("in", false, ImmK::None, Shape::Bare),
        0xEE => byte_op(gp("out", false, ImmK::None, Shape::Bare)),
        0xEF => gp("out", false, ImmK::None, Shape::Bare),
        0xF1 => gp("int1", false, ImmK::None, Shape::Bare),
        0xF4 => flow(gp("hlt", false, ImmK::None, Shape::Bare), 5),
        0xF5 => gp("cmc", false, ImmK::None, Shape::Bare),
        0xF6 => byte_op(group(3, true, ImmK::None)),
        0xF7 => group(3, true, ImmK::None),
        0xF8 => gp("clc", false, ImmK::None, Shape::Bare),
        0xF9 => gp("stc", false, ImmK::None, Shape::Bare),
        0xFA => gp("cli", false, ImmK::None, Shape::Bare),
        0xFB => gp("sti", false, ImmK::None, Shape::Bare),
        0xFC => gp("cld", false, ImmK::None, Shape::Bare),
        0xFD => gp("std", false, ImmK::None, Shape::Bare),
        0xFE => group(4, true, ImmK::None),
        0xFF => group(5, true, ImmK::None),
        _ => return Err("undefined encoding".into()),
    })
}

fn segment_op(op: u8, mode64: bool) -> Result<Raw, String> {
    if mode64 {
        return Err("undefined encoding".into());
    }
    let name = match op {
        0x06 | 0x0E | 0x16 | 0x1E => "push",
        0x07 | 0x17 | 0x1F => "pop",
        0x27 => "daa",
        0x2F => "das",
        0x37 => "aaa",
        0x3F => "aas",
        _ => return Err("undefined encoding".into()),
    };
    Ok(gp(name, false, ImmK::None, if matches!(op, 0x27 | 0x2F | 0x37 | 0x3F) { Shape::Bare } else { Shape::Bare }))
}

fn map1_vector_form(op: u8, p: &Pre) -> bool {
    // VEX.NP map 1 opcode 77 is vzeroupper (L=0) or vzeroall (L=1). The unprefixed
    // form is emms, and an EVEX prefix does not select either encoding.
    if op == 0x77 {
        return p.vex && !p.evex && p.pp == 0 && p.vvvv == 0;
    }
    map1_simd_pp(op, p.pp, p.evex)
}

fn map1_simd_pp(op: u8, pp: u8, evex: bool) -> bool {
    let ok = |allowed: &[u8], evex_ok: bool| allowed.contains(&pp) && (!evex || evex_ok);
    match op {
        0x10 | 0x11 | 0x12 | 0x51 | 0x58 | 0x59 | 0x5A | 0x5C | 0x5D | 0x5E | 0x5F | 0xC2 => ok(&[0, 1, 2, 3], true),
        0x13 | 0x14 | 0x15 | 0x17 | 0x28 | 0x29 | 0x2B | 0x2E | 0x2F | 0x54 | 0x55 | 0x56 | 0x57 | 0xC6 => ok(&[0, 1], true),
        0x16 => ok(&[0, 1, 2], true),
        0x2A | 0x2C | 0x2D => ok(&[2, 3], true),
        0x50 | 0xD7 => ok(&[0, 1], false),
        0x52 | 0x53 => ok(&[0, 2], false),
        0x5B => ok(&[0, 1, 2], true),
        0x60..=0x6E | 0x71..=0x76 | 0xC4 | 0xC5 | 0xD1..=0xD6 | 0xD8..=0xE5 | 0xE7..=0xF6 | 0xF8..=0xFE => ok(&[1], true),
        0x6F | 0x7E | 0x7F => ok(&[1, 2], true),
        0x70 => ok(&[1, 2, 3], true),
        0x7C | 0x7D | 0xD0 => ok(&[1, 3], false),
        0xE6 => ok(&[1, 2, 3], true),
        0xF7 => ok(&[1], false),
        _ => false,
    }
}

fn map1(op: u8, p: &Pre) -> Result<Raw, String> {
    if (p.vex || p.evex) && !map1_vector_form(op, p) {
        return Err("undefined encoding".into());
    }
    if p.vex && op == 0x77 {
        return Ok(gp(if p.l == 0 { "vzeroupper" } else { "vzeroall" }, false, ImmK::None, Shape::Bare));
    }
    let pp = p.pp;
    let mut r = match op {
        0x00 => group(6, true, ImmK::None),
        0x01 => group(7, true, ImmK::None),
        0x02 => gp("lar", true, ImmK::None, Shape::RegRm),
        0x03 => gp("lsl", true, ImmK::None, Shape::RegRm),
        0x05 => gp("syscall", false, ImmK::None, Shape::Bare),
        0x06 => gp("clts", false, ImmK::None, Shape::Bare),
        0x07 => flow(gp("sysret", false, ImmK::None, Shape::Bare), 4),
        0x08 => flow(gp("invd", false, ImmK::None, Shape::Bare), 5),
        0x09 => gp("wbinvd", false, ImmK::None, Shape::Bare),
        0x0B => flow(gp("ud2", false, ImmK::None, Shape::Bare), 5),
        0x0D => group(10, true, ImmK::None),
        0x0E => gp("femms", false, ImmK::None, Shape::Bare),
        0x0F => return Err("undefined encoding".into()),
        0x10 => sse_mov(pp, false)?,
        0x11 => sse_mov(pp, true)?,
        0x12 => match pp {
            0 => simd("movlps", Shape::RegRm, 64, 32, false, false, false),
            1 => simd("movlpd", Shape::RegRm, 64, 64, false, false, false),
            2 => simd("movsldup", Shape::RegRm, 128, 32, false, false, false),
            _ => simd("movddup", Shape::RegRm, 64, 64, false, false, false),
        },
        0x13 => match pp {
            0 => simd("movlps", Shape::RmReg, 64, 32, false, false, false),
            1 => simd("movlpd", Shape::RmReg, 64, 64, false, false, false),
            _ => return Err("undefined encoding".into()),
        },
        0x14 => match pp {
            0 => simd("unpcklps", Shape::Vec, 128, 32, false, true, false),
            1 => simd("unpcklpd", Shape::Vec, 128, 64, false, true, false),
            _ => return Err("undefined encoding".into()),
        },
        0x15 => match pp {
            0 => simd("unpckhps", Shape::Vec, 128, 32, false, true, false),
            1 => simd("unpckhpd", Shape::Vec, 128, 64, false, true, false),
            _ => return Err("undefined encoding".into()),
        },
        0x16 => match pp {
            0 => simd("movhps", Shape::RegRm, 64, 32, false, false, false),
            1 => simd("movhpd", Shape::RegRm, 64, 64, false, false, false),
            2 => simd("movshdup", Shape::RegRm, 128, 32, false, false, false),
            _ => return Err("undefined encoding".into()),
        },
        0x17 => match pp {
            0 => simd("movhps", Shape::RmReg, 64, 32, false, false, false),
            1 => simd("movhpd", Shape::RmReg, 64, 64, false, false, false),
            _ => return Err("undefined encoding".into()),
        },
        0x18 => group(11, true, ImmK::None),
        0x19..=0x1F => gp("nop", true, ImmK::None, Shape::Rm),
        0x20 | 0x22 => gp("mov", true, ImmK::None, Shape::Cr),
        0x21 | 0x23 => gp("mov", true, ImmK::None, Shape::Cr),
        0x28 => match pp {
            0 => simd("movaps", Shape::RegRm, 128, 32, false, false, false),
            1 => simd("movapd", Shape::RegRm, 128, 64, false, false, false),
            _ => return Err("undefined encoding".into()),
        },
        0x29 => match pp {
            0 => simd("movaps", Shape::RmReg, 128, 32, false, false, false),
            1 => simd("movapd", Shape::RmReg, 128, 64, false, false, false),
            _ => return Err("undefined encoding".into()),
        },
        0x2A => match pp {
            0 => simd("cvtpi2ps", Shape::RegRm, 64, 32, false, false, true),
            1 => simd("cvtpi2pd", Shape::RegRm, 64, 64, false, false, true),
            2 => simd("cvtsi2ss", Shape::RegRm, 32, 32, true, true, false),
            _ => simd("cvtsi2sd", Shape::RegRm, 32, 64, true, true, false),
        },
        0x2B => match pp {
            0 => simd("movntps", Shape::RmReg, 128, 32, false, false, false),
            1 => simd("movntpd", Shape::RmReg, 128, 64, false, false, false),
            _ => return Err("undefined encoding".into()),
        },
        0x2C => match pp {
            0 => simd("cvttps2pi", Shape::RegRm, 64, 32, false, false, true),
            1 => simd("cvttpd2pi", Shape::RegRm, 128, 64, false, false, true),
            2 => simd("cvttss2si", Shape::RegRm, 32, 32, true, false, false),
            _ => simd("cvttsd2si", Shape::RegRm, 64, 64, true, false, false),
        },
        0x2D => match pp {
            0 => simd("cvtps2pi", Shape::RegRm, 64, 32, false, false, true),
            1 => simd("cvtpd2pi", Shape::RegRm, 128, 64, false, false, true),
            2 => simd("cvtss2si", Shape::RegRm, 32, 32, true, false, false),
            _ => simd("cvtsd2si", Shape::RegRm, 64, 64, true, false, false),
        },
        0x2E => match pp {
            0 => simd("ucomiss", Shape::RegRm, 32, 32, true, false, false),
            1 => simd("ucomisd", Shape::RegRm, 64, 64, true, false, false),
            _ => return Err("undefined encoding".into()),
        },
        0x2F => match pp {
            0 => simd("comiss", Shape::RegRm, 32, 32, true, false, false),
            1 => simd("comisd", Shape::RegRm, 64, 64, true, false, false),
            _ => return Err("undefined encoding".into()),
        },
        0x30 => gp("wrmsr", false, ImmK::None, Shape::Bare),
        0x31 => gp("rdtsc", false, ImmK::None, Shape::Bare),
        0x32 => gp("rdmsr", false, ImmK::None, Shape::Bare),
        0x33 => gp("rdpmc", false, ImmK::None, Shape::Bare),
        0x34 => gp("sysenter", false, ImmK::None, Shape::Bare),
        0x35 => flow(gp("sysexit", false, ImmK::None, Shape::Bare), 4),
        0x37 => gp("getsec", false, ImmK::None, Shape::Bare),
        0x40..=0x4F => gp(CMOV[(op & 0x0F) as usize], true, ImmK::None, Shape::RegRm),
        0x50 => match pp {
            0 => simd("movmskps", Shape::RegRm, 128, 32, false, false, false),
            1 => simd("movmskpd", Shape::RegRm, 128, 64, false, false, false),
            _ => return Err("undefined encoding".into()),
        },
        0x51 => sse_bin(pp, "sqrtps", "sqrtpd", "sqrtss", "sqrtsd", true)?,
        0x52 => match pp {
            0 => simd("rsqrtps", Shape::Vec, 128, 32, false, true, false),
            2 => simd("rsqrtss", Shape::Vec, 32, 32, true, true, false),
            _ => return Err("undefined encoding".into()),
        },
        0x53 => match pp {
            0 => simd("rcpps", Shape::Vec, 128, 32, false, true, false),
            2 => simd("rcpss", Shape::Vec, 32, 32, true, true, false),
            _ => return Err("undefined encoding".into()),
        },
        0x54 => sse_bin(pp, "andps", "andpd", "", "", false)?,
        0x55 => sse_bin(pp, "andnps", "andnpd", "", "", false)?,
        0x56 => sse_bin(pp, "orps", "orpd", "", "", false)?,
        0x57 => sse_bin(pp, "xorps", "xorpd", "", "", false)?,
        0x58 => sse_bin(pp, "addps", "addpd", "addss", "addsd", true)?,
        0x59 => sse_bin(pp, "mulps", "mulpd", "mulss", "mulsd", true)?,
        0x5A => match pp {
            0 => simd("cvtps2pd", Shape::RegRm, 64, 32, false, false, false),
            1 => simd("cvtpd2ps", Shape::RegRm, 128, 64, false, false, false),
            2 => simd("cvtss2sd", Shape::Vec, 32, 32, true, true, false),
            _ => simd("cvtsd2ss", Shape::Vec, 64, 64, true, true, false),
        },
        0x5B => match pp {
            0 => simd("cvtdq2ps", Shape::RegRm, 128, 32, false, false, false),
            1 => simd("cvtps2dq", Shape::RegRm, 128, 32, false, false, false),
            2 => simd("cvttps2dq", Shape::RegRm, 128, 32, false, false, false),
            _ => return Err("undefined encoding".into()),
        },
        0x5C => sse_bin(pp, "subps", "subpd", "subss", "subsd", true)?,
        0x5D => sse_bin(pp, "minps", "minpd", "minss", "minsd", true)?,
        0x5E => sse_bin(pp, "divps", "divpd", "divss", "divsd", true)?,
        0x5F => sse_bin(pp, "maxps", "maxpd", "maxss", "maxsd", true)?,
        0x60..=0x6B => mmx_simd(op, pp)?,
        0x6C => {
            if pp != 1 && !(p.vex || p.evex) {
                return Err("undefined encoding".into());
            }
            simd("punpcklqdq", Shape::Vec, 128, 64, false, true, false)
        }
        0x6D => {
            if pp != 1 && !(p.vex || p.evex) {
                return Err("undefined encoding".into());
            }
            simd("punpckhqdq", Shape::Vec, 128, 64, false, true, false)
        }
        0x6E => mmx_or_xmm(pp, "movd", "movd", 32, true)?,
        0x6F => match pp {
            0 => {
                let mut r = simd("movq", Shape::RegRm, 64, 64, false, false, true);
                r.consumed_66 = false;
                r.add_v = false;
                r
            }
            1 => simd("movdqa", Shape::RegRm, 128, 32, false, false, false),
            2 => simd("movdqu", Shape::RegRm, 128, 32, false, false, false),
            _ => return Err("undefined encoding".into()),
        },
        0x70 => match pp {
            0 => simd_ib("pshufw", 64, 16, false),
            1 => simd_ib("pshufd", 128, 32, true),
            2 => simd_ib("pshufhw", 128, 16, true),
            _ => simd_ib("pshuflw", 128, 16, true),
        },
        0x71 | 0x72 | 0x73 => {
            let mut r = group(12 + (op - 0x71), true, ImmK::Ib);
            r.simd = true;
            r.mmx_ok = pp == 0;
            r.add_v = true;
            r.mem_bits = if pp == 0 { 64 } else { 128 };
            r
        }
        0x74..=0x76 => mmx_simd(op, pp)?,
        0x77 => gp("emms", false, ImmK::None, Shape::Bare),
        0x78 => gp("vmread", true, ImmK::None, Shape::RmReg),
        0x79 => gp("vmwrite", true, ImmK::None, Shape::RegRm),
        0x7C => match pp {
            1 => simd("haddpd", Shape::Vec, 128, 64, false, true, false),
            3 => simd("haddps", Shape::Vec, 128, 32, false, true, false),
            _ => return Err("undefined encoding".into()),
        },
        0x7D => match pp {
            1 => simd("hsubpd", Shape::Vec, 128, 64, false, true, false),
            3 => simd("hsubps", Shape::Vec, 128, 32, false, true, false),
            _ => return Err("undefined encoding".into()),
        },
        0x7E => match pp {
            0 => {
                let mut r = simd("movd", Shape::RmReg, 32, 32, true, false, true);
                r.consumed_66 = false;
                r.add_v = false;
                r
            }
            1 => simd("movd", Shape::RmReg, 32, 32, true, false, false),
            2 => simd("movq", Shape::RegRm, 64, 64, false, false, false),
            _ => return Err("undefined encoding".into()),
        },
        0x7F => match pp {
            0 => {
                let mut r = simd("movq", Shape::RmReg, 64, 64, false, false, true);
                r.add_v = false;
                r.consumed_66 = false;
                r
            }
            1 => simd("movdqa", Shape::RmReg, 128, 32, false, false, false),
            2 => simd("movdqu", Shape::RmReg, 128, 32, false, false, false),
            _ => return Err("undefined encoding".into()),
        },
        0x80..=0x8F => flow(gp(JCC[(op & 0x0F) as usize], false, ImmK::RelZ, Shape::Rel), 3),
        0x90..=0x9F => byte_op(gp(SETCC[(op & 0x0F) as usize], true, ImmK::None, Shape::Rm)),
        0xA0 => gp("push", false, ImmK::None, Shape::Bare),
        0xA1 => gp("pop", false, ImmK::None, Shape::Bare),
        0xA2 => gp("cpuid", false, ImmK::None, Shape::Bare),
        0xA3 => gp("bt", true, ImmK::None, Shape::RmReg),
        0xA4 => gp("shld", true, ImmK::Ib, Shape::RmRegImm),
        0xA5 => gp("shld", true, ImmK::None, Shape::RmReg),
        0xA8 => gp("push", false, ImmK::None, Shape::Bare),
        0xA9 => gp("pop", false, ImmK::None, Shape::Bare),
        0xAA => flow(gp("rsm", false, ImmK::None, Shape::Bare), 5),
        0xAB => gp("bts", true, ImmK::None, Shape::RmReg),
        0xAC => gp("shrd", true, ImmK::Ib, Shape::RmRegImm),
        0xAD => gp("shrd", true, ImmK::None, Shape::RmReg),
        0xAE => group(15, true, ImmK::None),
        0xAF => gp("imul", true, ImmK::None, Shape::RegRm),
        0xB0 => byte_op(gp("cmpxchg", true, ImmK::None, Shape::RmReg)),
        0xB1 => gp("cmpxchg", true, ImmK::None, Shape::RmReg),
        0xB2 => gp("lss", true, ImmK::None, Shape::RegRm),
        0xB3 => gp("btr", true, ImmK::None, Shape::RmReg),
        0xB4 => gp("lfs", true, ImmK::None, Shape::RegRm),
        0xB5 => gp("lgs", true, ImmK::None, Shape::RegRm),
        0xB6 | 0xB7 | 0xBE | 0xBF => gp(if matches!(op, 0xB6 | 0xB7) { "movzx" } else { "movsx" }, true, ImmK::None, Shape::RegRm),
        0xB8 if pp == 2 => gp("popcnt", true, ImmK::None, Shape::RegRm),
        0xB9 => flow(gp("ud1", true, ImmK::None, Shape::Rm), 5),
        0xBA => group(8, true, ImmK::Ib),
        0xBB => gp("btc", true, ImmK::None, Shape::RmReg),
        0xBC if pp == 2 => gp("tzcnt", true, ImmK::None, Shape::RegRm),
        0xBC => gp("bsf", true, ImmK::None, Shape::RegRm),
        0xBD if pp == 2 => gp("lzcnt", true, ImmK::None, Shape::RegRm),
        0xBD => gp("bsr", true, ImmK::None, Shape::RegRm),
        0xC0 => byte_op(gp("xadd", true, ImmK::None, Shape::RmReg)),
        0xC1 => gp("xadd", true, ImmK::None, Shape::RmReg),
        0xC2 => match pp {
            0 => simd_ib("cmpps", 128, 32, true),
            1 => simd_ib("cmppd", 128, 64, true),
            2 => simd_ib("cmpss", 32, 32, true),
            _ => simd_ib("cmpsd", 64, 64, true),
        },
        0xC3 => gp("movnti", true, ImmK::None, Shape::RmReg),
        0xC4 => simd_ib("pinsrw", 16, 16, true),
        0xC5 => simd_ib("pextrw", 16, 16, false),
        0xC6 => match pp {
            1 => simd_ib("shufpd", 128, 64, true),
            _ => simd_ib("shufps", 128, 32, true),
        },
        0xC7 => group(19, true, ImmK::None),
        0xC8..=0xCF => gp("bswap", false, ImmK::None, Shape::Oreg),
        0xD0 => match pp {
            1 => simd("addsubpd", Shape::Vec, 128, 64, false, true, false),
            3 => simd("addsubps", Shape::Vec, 128, 32, false, true, false),
            _ => return Err("undefined encoding".into()),
        },
        0xD1..=0xFE => mmx_simd(op, pp)?,
        0xFF => flow(gp("ud0", true, ImmK::None, Shape::Rm), 5),
        _ => return Err("undefined encoding".into()),
    };
    if matches!(op, 0x10..=0x17 | 0x28..=0x2F | 0x50..=0x77 | 0x7C | 0x7D | 0x7E | 0x7F | 0xC2 | 0xC4 | 0xC5 | 0xC6 | 0xD0..=0xFE)
        && pp == 1
    {
        r.consumed_66 = true;
    }
    if p.evex || p.vex {
        r.mmx_ok = false;
    }
    Ok(r)
}

fn sse_mov(pp: u8, store: bool) -> Result<Raw, String> {
    let shape = if store { Shape::RmReg } else { Shape::RegRm };
    Ok(match pp {
        0 => simd("movups", shape, 128, 32, false, false, false),
        1 => simd("movupd", shape, 128, 64, false, false, false),
        2 => simd("movss", shape, 32, 32, true, true, false),
        _ => simd("movsd", shape, 64, 64, true, true, false),
    })
}

fn sse_bin(pp: u8, ps: &'static str, pd: &'static str, ss: &'static str, sd: &'static str, scalar_pair: bool) -> Result<Raw, String> {
    Ok(match pp {
        0 if !ps.is_empty() => simd(ps, Shape::Vec, 128, 32, false, true, false),
        1 if !pd.is_empty() => simd(pd, Shape::Vec, 128, 64, false, true, false),
        2 if scalar_pair && !ss.is_empty() => simd(ss, Shape::Vec, 32, 32, true, true, false),
        3 if scalar_pair && !sd.is_empty() => simd(sd, Shape::Vec, 64, 64, true, true, false),
        _ => return Err("undefined encoding".into()),
    })
}

fn mmx_or_xmm(pp: u8, mm: &'static str, xm: &'static str, mem: u16, scalar: bool) -> Result<Raw, String> {
    if pp == 0 {
        let mut r = simd(mm, Shape::RegRm, mem, mem, scalar, false, true);
        r.consumed_66 = false;
        r.add_v = false;
        return Ok(r);
    }
    if pp == 1 || pp == 2 {
        return Ok(simd(xm, Shape::RegRm, mem, mem, scalar, false, false));
    }
    Err("undefined encoding".into())
}

fn mmx_simd(op: u8, pp: u8) -> Result<Raw, String> {
    let name = match op {
        0x60 => "punpcklbw",
        0x61 => "punpcklwd",
        0x62 => "punpckldq",
        0x63 => "packsswb",
        0x64 => "pcmpgtb",
        0x65 => "pcmpgtw",
        0x66 => "pcmpgtd",
        0x67 => "packuswb",
        0x68 => "punpckhbw",
        0x69 => "punpckhwd",
        0x6A => "punpckhdq",
        0x6B => "packssdw",
        0x74 => "pcmpeqb",
        0x75 => "pcmpeqw",
        0x76 => "pcmpeqd",
        0xD1 => "psrlw",
        0xD2 => "psrld",
        0xD3 => "psrlq",
        0xD4 => "paddq",
        0xD5 => "pmullw",
        0xD6 => {
            return match pp {
                1 => Ok(simd("movq", Shape::RegRm, 64, 64, false, false, false)),
                2 => Ok(simd("movq2dq", Shape::RegRm, 64, 64, false, false, false)),
                3 => Ok(simd("movdq2q", Shape::RegRm, 64, 64, false, false, true)),
                _ => Err("undefined encoding".into()),
            }
        }
        0xD7 => "pmovmskb",
        0xD8 => "psubusb",
        0xD9 => "psubusw",
        0xDA => "pminub",
        0xDB => "pand",
        0xDC => "paddusb",
        0xDD => "paddusw",
        0xDE => "pmaxub",
        0xDF => "pandn",
        0xE0 => "pavgb",
        0xE1 => "psraw",
        0xE2 => "psrad",
        0xE3 => "pavgw",
        0xE4 => "pmulhuw",
        0xE5 => "pmulhw",
        0xE6 => {
            return match pp {
                1 => Ok(simd("cvttpd2dq", Shape::RegRm, 128, 64, false, false, false)),
                2 => Ok(simd("cvtdq2pd", Shape::RegRm, 64, 32, false, false, false)),
                3 => Ok(simd("cvtpd2dq", Shape::RegRm, 128, 64, false, false, false)),
                _ => Err("undefined encoding".into()),
            }
        }
        0xE7 => {
            return if pp == 1 {
                Ok(simd("movntdq", Shape::RmReg, 128, 32, false, false, false))
            } else if pp == 0 {
                let mut r = simd("movntq", Shape::RmReg, 64, 64, false, false, true);
                r.consumed_66 = false;
                r.add_v = false;
                Ok(r)
            } else {
                Err("undefined encoding".into())
            }
        }
        0xE8 => "psubsb",
        0xE9 => "psubsw",
        0xEA => "pminsw",
        0xEB => "por",
        0xEC => "paddsb",
        0xED => "paddsw",
        0xEE => "pmaxsw",
        0xEF => "pxor",
        0xF1 => "psllw",
        0xF2 => "pslld",
        0xF3 => "psllq",
        0xF4 => "pmuludq",
        0xF5 => "pmaddwd",
        0xF6 => "psadbw",
        0xF7 => {
            return if pp == 1 {
                Ok(simd("maskmovdqu", Shape::Vec, 128, 8, false, true, false))
            } else if pp == 0 {
                let mut r = simd("maskmovq", Shape::Vec, 64, 8, false, true, true);
                r.consumed_66 = false;
                r.add_v = false;
                Ok(r)
            } else {
                Err("undefined encoding".into())
            }
        }
        0xF8 => "psubb",
        0xF9 => "psubw",
        0xFA => "psubd",
        0xFB => "psubq",
        0xFC => "paddb",
        0xFD => "paddw",
        0xFE => "paddd",
        _ => return Err("undefined encoding".into()),
    };
    if pp == 0 {
        let mut r = simd(name, Shape::Vec, 64, 16, false, true, true);
        r.consumed_66 = false;
        r.add_v = false;
        r.arity3 = false;
        return Ok(r);
    }
    if pp == 1 || pp == 2 && matches!(op, 0x6F | 0x7F) {
        return Ok(simd(name, Shape::Vec, 128, 16, false, true, false));
    }
    if pp == 1 {
        return Ok(simd(name, Shape::Vec, 128, 16, false, true, false));
    }
    Err("undefined encoding".into())
}

fn map2(op: u8, p: &Pre) -> Result<Raw, String> {
    if let Some(amx) = amx_name(op, p) {
        let mut r = gp(amx, true, ImmK::None, Shape::Vec);
        r.simd = true;
        r.mem_bits = 512;
        r.add_v = false;
        r.arity3 = false;
        return Ok(r);
    }
    if p.vex || p.evex {
        if let Some(r) = bmi_name(op, p) {
            return Ok(r);
        }
        // Remaining map-2 vector forms use the 66 prefix. System and carry
        // opcodes on this map have no vector encoding.
        if map2_legacy_only(op) || p.pp != 1 {
            return Err("undefined encoding".into());
        }
    }
    if op == 0xF0 || op == 0xF1 {
        if p.pp == 3 || p.rep == 2 {
            let mut r = gp("crc32", true, ImmK::None, Shape::RegRm);
            if op == 0xF0 {
                r.byte_op = true;
            }
            r.consumed_66 = false;
            return Ok(r);
        }
        if p.pp == 2 {
            return Err("undefined encoding".into());
        }
        let mut r = gp("movbe", true, ImmK::None, if op == 0xF0 { Shape::RegRm } else { Shape::RmReg });
        r.consumed_66 = false;
        return Ok(r);
    }
    if op == 0xF6 {
        return match p.pp {
            1 => Ok(gp("adcx", true, ImmK::None, Shape::RegRm)),
            2 => Ok(gp("adox", true, ImmK::None, Shape::RegRm)),
            _ => Err("undefined encoding".into()),
        };
    }
    let name = match op {
        0x00 => "pshufb",
        0x01 => "phaddw",
        0x02 => "phaddd",
        0x03 => "phaddsw",
        0x04 => "pmaddubsw",
        0x05 => "phsubw",
        0x06 => "phsubd",
        0x07 => "phsubsw",
        0x08 => "psignb",
        0x09 => "psignw",
        0x0A => "psignd",
        0x0B => "pmulhrsw",
        0x10 if p.pp == 1 || p.vex || p.evex => "pblendvb",
        0x14 if p.pp == 1 || p.vex || p.evex => "blendvps",
        0x15 if p.pp == 1 || p.vex || p.evex => "blendvpd",
        0x17 if p.pp == 1 || p.vex || p.evex => "ptest",
        0x1C => "pabsb",
        0x1D => "pabsw",
        0x1E => "pabsd",
        0x20 => "pmovsxbw",
        0x21 => "pmovsxbd",
        0x22 => "pmovsxbq",
        0x23 => "pmovsxwd",
        0x24 => "pmovsxwq",
        0x25 => "pmovsxdq",
        0x28 => "pmuldq",
        0x29 => "pcmpeqq",
        0x2A => "movntdqa",
        0x2B => "packusdw",
        0x30 => "pmovzxbw",
        0x31 => "pmovzxbd",
        0x32 => "pmovzxbq",
        0x33 => "pmovzxwd",
        0x34 => "pmovzxwq",
        0x35 => "pmovzxdq",
        0x37 => "pcmpgtq",
        0x38 => "pminsb",
        0x39 => "pminsd",
        0x3A => "pminuw",
        0x3B => "pminud",
        0x3C => "pmaxsb",
        0x3D => "pmaxsd",
        0x3E => "pmaxuw",
        0x3F => "pmaxud",
        0x40 => "pmulld",
        0x41 => "phminposuw",
        0x80 => "invept",
        0x81 => "invvpid",
        0x82 => "invpcid",
        0xC8 => "sha1nexte",
        0xC9 => "sha1msg1",
        0xCA => "sha1msg2",
        0xCB => "sha256rnds2",
        0xCC => "sha256msg1",
        0xCD => "sha256msg2",
        0xDB => "aesimc",
        0xDC => "aesenc",
        0xDD => "aesenclast",
        0xDE => "aesdec",
        0xDF => "aesdeclast",
        0xF0 => "movbe",
        0xF1 => "movbe",
        _ => "",
    };
    if name.is_empty() {
        if let Some(v) = vex_map2(op, p) {
            return Ok(v);
        }
        return Err("undefined encoding".into());
    }
    let mut r = simd(name, Shape::Vec, 128, 32, false, true, p.pp == 0 && op <= 0x0B);
    if matches!(op, 0x2A | 0x80 | 0x81 | 0x82 | 0xF0 | 0xF1) {
        r.shape = if op == 0xF1 { Shape::RmReg } else { Shape::RegRm };
        r.arity3 = false;
    }
    if matches!(op, 0xC8..=0xCD | 0xDB..=0xDF) {
        r.add_v = false;
        r.arity3 = false;
        r.consumed_66 = true;
    }
    Ok(r)
}

fn map2_legacy_only(op: u8) -> bool {
    matches!(op, 0x80 | 0x81 | 0x82 | 0xC8..=0xCD | 0xF0 | 0xF1 | 0xF6)
}

fn amx_name(op: u8, p: &Pre) -> Option<&'static str> {
    // Tile forms are VEX.128 with W=0. L=1 and an EVEX prefix are not those encodings.
    if !p.vex || p.evex || p.w || p.l != 0 {
        return None;
    }
    let name = match (op, p.pp) {
        (0x49, 0) => "ldtilecfg",
        (0x49, 1) => "sttilecfg",
        (0x49, 3) => "tilezero",
        (0x4B, 3) => "tileloadd",
        (0x4B, 1) => "tileloaddt1",
        (0x4B, 2) => "tilestored",
        (0x5C, 2) => "tdpbf16ps",
        (0x5C, 3) => "tdpfp16ps",
        (0x5E, 3) => "tdpbssd",
        (0x5E, 2) => "tdpbsud",
        (0x5E, 1) => "tdpbusd",
        (0x5E, 0) => "tdpbuud",
        _ => return None,
    };
    let uses_vvvv = matches!(name, "tdpbf16ps" | "tdpfp16ps" | "tdpbssd" | "tdpbsud" | "tdpbusd" | "tdpbuud");
    if uses_vvvv {
        if p.vvvv > 7 {
            return None;
        }
    } else if p.vvvv != 0 {
        return None;
    }
    Some(name)
}

fn bmi_name(op: u8, p: &Pre) -> Option<Raw> {
    let name = match (op, p.pp) {
        (0xF2, 0) => "andn",
        (0xF3, 0) => "blsr",
        (0xF5, 0) => "bzhi",
        (0xF5, 3) => "pdep",
        (0xF5, 2) => "pext",
        (0xF6, 3) => "mulx",
        (0xF7, 0) => "bextr",
        (0xF7, 1) => "shlx",
        (0xF7, 2) => "sarx",
        (0xF7, 3) => "shrx",
        _ => return None,
    };
    let mut r = gp(name, true, ImmK::None, Shape::RegRm);
    r.vvvv_kind = match name {
        "andn" | "pdep" | "pext" => 1,
        "bextr" | "bzhi" | "shlx" | "sarx" | "shrx" => 2,
        "mulx" => 3,
        "blsr" => 4,
        _ => 0,
    };
    if matches!(name, "blsr") {
        r.group = 20;
        r.shape = Shape::Rm;
    }
    Some(r)
}

fn fma_name(op: u8, w: bool) -> Option<&'static str> {
    Some(match (op, w) {
        (0x96, false) => "vfmaddsub132ps",
        (0x96, true) => "vfmaddsub132pd",
        (0x97, false) => "vfmsubadd132ps",
        (0x97, true) => "vfmsubadd132pd",
        (0x98, false) => "vfmadd132ps",
        (0x98, true) => "vfmadd132pd",
        (0x99, false) => "vfmadd132ss",
        (0x99, true) => "vfmadd132sd",
        (0x9A, false) => "vfmsub132ps",
        (0x9A, true) => "vfmsub132pd",
        (0x9B, false) => "vfmsub132ss",
        (0x9B, true) => "vfmsub132sd",
        (0x9C, false) => "vfnmadd132ps",
        (0x9C, true) => "vfnmadd132pd",
        (0x9D, false) => "vfnmadd132ss",
        (0x9D, true) => "vfnmadd132sd",
        (0x9E, false) => "vfnmsub132ps",
        (0x9E, true) => "vfnmsub132pd",
        (0x9F, false) => "vfnmsub132ss",
        (0x9F, true) => "vfnmsub132sd",
        (0xA6, false) => "vfmaddsub213ps",
        (0xA6, true) => "vfmaddsub213pd",
        (0xA7, false) => "vfmsubadd213ps",
        (0xA7, true) => "vfmsubadd213pd",
        (0xA8, false) => "vfmadd213ps",
        (0xA8, true) => "vfmadd213pd",
        (0xA9, false) => "vfmadd213ss",
        (0xA9, true) => "vfmadd213sd",
        (0xAA, false) => "vfmsub213ps",
        (0xAA, true) => "vfmsub213pd",
        (0xAB, false) => "vfmsub213ss",
        (0xAB, true) => "vfmsub213sd",
        (0xAC, false) => "vfnmadd213ps",
        (0xAC, true) => "vfnmadd213pd",
        (0xAD, false) => "vfnmadd213ss",
        (0xAD, true) => "vfnmadd213sd",
        (0xAE, false) => "vfnmsub213ps",
        (0xAE, true) => "vfnmsub213pd",
        (0xAF, false) => "vfnmsub213ss",
        (0xAF, true) => "vfnmsub213sd",
        (0xB6, false) => "vfmaddsub231ps",
        (0xB6, true) => "vfmaddsub231pd",
        (0xB7, false) => "vfmsubadd231ps",
        (0xB7, true) => "vfmsubadd231pd",
        (0xB8, false) => "vfmadd231ps",
        (0xB8, true) => "vfmadd231pd",
        (0xB9, false) => "vfmadd231ss",
        (0xB9, true) => "vfmadd231sd",
        (0xBA, false) => "vfmsub231ps",
        (0xBA, true) => "vfmsub231pd",
        (0xBB, false) => "vfmsub231ss",
        (0xBB, true) => "vfmsub231sd",
        (0xBC, false) => "vfnmadd231ps",
        (0xBC, true) => "vfnmadd231pd",
        (0xBD, false) => "vfnmadd231ss",
        (0xBD, true) => "vfnmadd231sd",
        (0xBE, false) => "vfnmsub231ps",
        (0xBE, true) => "vfnmsub231pd",
        (0xBF, false) => "vfnmsub231ss",
        (0xBF, true) => "vfnmsub231sd",
        _ => return None,
    })
}

fn vex_map2(op: u8, p: &Pre) -> Option<Raw> {
    if !(p.vex || p.evex) || p.pp != 1 {
        return None;
    }
    if let Some(name) = fma_name(op, p.w) {
        let scalar = matches!(op & 0x0F, 0x9 | 0xB | 0xD | 0xF);
        let mem = if !scalar { 128 } else if p.w { 64 } else { 32 };
        let elem = if p.w { 64 } else { 32 };
        let mut r = simd(name, Shape::Vec, mem, elem, scalar, true, false);
        r.add_v = false;
        return Some(r);
    }
    if matches!(op, 0x45 | 0x46 | 0x47) {
        let name = match (op, p.w) {
            (0x45, false) => "vpsrlvd",
            (0x45, true) => "vpsrlvq",
            (0x46, false) => "vpsravd",
            (0x46, true) => "vpsravq",
            (0x47, false) => "vpsllvd",
            _ => "vpsllvq",
        };
        let mut r = simd(name, Shape::Vec, 128, if p.w { 64 } else { 32 }, false, true, false);
        r.add_v = false;
        return Some(r);
    }
    let name = match op {
        0x18 => "vbroadcastss",
        0x19 => "vbroadcastsd",
        0x1A => "vbroadcastf128",
        0x36 => "vpermd",
        0x58 => "vpbroadcastd",
        0x59 => "vpbroadcastq",
        0x78 => "vpbroadcastb",
        0x79 => "vpbroadcastw",
        0x8C => "vpmaskmovd",
        0x8E => "vpmaskmovq",
        0x90..=0x93 => "vpgatherdd",
        _ => return None,
    };
    let mut r = simd(name, Shape::Vec, 128, 32, false, true, false);
    r.add_v = false;
    Some(r)
}

fn map3_vector_form(op: u8, p: &Pre) -> bool {
    if p.pp != 1 {
        return false;
    }
    match op {
        0x00 | 0x01 | 0x04 | 0x05 | 0x0E | 0x0F | 0x14 | 0x15 | 0x16 | 0x17 | 0x20 | 0x21 | 0x22 | 0x44 | 0xDF => true,
        0x02 | 0x06 | 0x08 | 0x09 | 0x0A | 0x0B | 0x0C | 0x0D | 0x18 | 0x19 | 0x38 | 0x39 | 0x40 | 0x41 | 0x42 | 0x4A | 0x4B
        | 0x4C | 0x60 | 0x61 | 0x62 | 0x63 => !p.evex,
        _ => false,
    }
}

fn map3(op: u8, p: &Pre) -> Result<Raw, String> {
    if (p.vex || p.evex) && op == 0xF0 && p.pp == 3 {
        return Ok(gp("rorx", true, ImmK::Ib, Shape::RegRmImm));
    }
    if (p.vex || p.evex) && !map3_vector_form(op, p) {
        return Err("undefined encoding".into());
    }
    let name = match op {
        0x08 => "roundps",
        0x09 => "roundpd",
        0x0A => "roundss",
        0x0B => "roundsd",
        0x0C => "blendps",
        0x0D => "blendpd",
        0x0F => "palignr",
        0x14 => "pextrb",
        0x15 => "pextrw",
        0x16 => "pextrd",
        0x17 => "extractps",
        0x20 => "pinsrb",
        0x21 => "insertps",
        0x22 => "pinsrd",
        0x40 => "dpps",
        0x41 => "dppd",
        0x42 => "mpsadbw",
        0x44 => "pclmulqdq",
        0x60 => "pcmpestrm",
        0x61 => "pcmpestri",
        0x62 => "pcmpistrm",
        0x63 => "pcmpistri",
        0xCC => "sha1rnds4",
        0xDF => "aeskeygenassist",
        0x0E => "pblendw",
        _ => "",
    };
    if name.is_empty() {
        if p.vex || p.evex {
            let vname = match op {
                0x00 => "vpermq",
                0x01 => "vpermpd",
                0x02 => "vpblendd",
                0x04 => "vpermilps",
                0x05 => "vpermilpd",
                0x06 => "vperm2f128",
                0x18 => "vinsertf128",
                0x19 => "vextractf128",
                0x38 => "vinserti128",
                0x39 => "vextracti128",
                0x4A => "vblendvps",
                0x4B => "vblendvpd",
                0x4C => "vpblendvb",
                _ => return Err("undefined encoding".into()),
            };
            let mut r = simd_ib(vname, 128, 32, true);
            r.add_v = false;
            return Ok(r);
        }
        return Err("undefined encoding".into());
    }
    let mut r = simd_ib(name, 128, 32, true);
    if matches!(op, 0xCC | 0xDF | 0x60..=0x63) {
        r.add_v = false;
    }
    if matches!(name, "roundss" | "roundsd" | "insertps") {
        r.scalar = true;
        r.mem_bits = if name == "roundsd" { 64 } else { 32 };
    }
    Ok(r)
}

fn resolve_group(group: u8, modrm: u8, p: &Pre, opcode: u8) -> Result<(&'static str, u8, Shape, bool, bool, bool, bool), String> {
    let reg = (modrm >> 3) & 7;
    let mode = modrm >> 6;
    let plain = |n, f, s| Ok((n, f, s, false, false, false, false));
    match group {
        1 => plain(ALU[reg as usize], 0, Shape::RmImm),
        2 => Ok((SHIFT[reg as usize], 0, Shape::Shift, false, false, false, false)),
        3 => {
            let name = match reg {
                0 | 1 => "test",
                2 => "not",
                3 => "neg",
                4 => "mul",
                5 => "imul",
                6 => "div",
                _ => "idiv",
            };
            Ok((name, 0, if reg <= 1 { Shape::RmImm } else { Shape::Rm }, false, opcode == 0xF6, false, reg <= 1))
        }
        4 => match reg {
            0 => plain("inc", 0, Shape::Rm),
            1 => plain("dec", 0, Shape::Rm),
            _ => Err("undefined encoding".into()),
        },
        5 => match reg {
            0 => plain("inc", 0, Shape::Rm),
            1 => plain("dec", 0, Shape::Rm),
            2 => Ok(("call", 1, Shape::Rm, false, false, false, false)),
            3 => Ok(("call", 1, Shape::Rm, true, false, false, false)),
            4 => Ok(("jmp", 2, Shape::Rm, false, false, false, false)),
            5 => Ok(("jmp", 2, Shape::Rm, true, false, false, false)),
            6 => plain("push", 0, Shape::Rm),
            _ => Err("undefined encoding".into()),
        },
        6 => match reg {
            0 => plain("sldt", 0, Shape::Rm),
            1 => plain("str", 0, Shape::Rm),
            2 => plain("lldt", 0, Shape::Rm),
            3 => plain("ltr", 0, Shape::Rm),
            4 => plain("verr", 0, Shape::Rm),
            5 => plain("verw", 0, Shape::Rm),
            _ => Err("undefined encoding".into()),
        },
        7 => group7(modrm, p),
        8 => match reg {
            4 => plain("bt", 0, Shape::RmImm),
            5 => plain("bts", 0, Shape::RmImm),
            6 => plain("btr", 0, Shape::RmImm),
            7 => plain("btc", 0, Shape::RmImm),
            _ => Err("undefined encoding".into()),
        },
        10 => match reg {
            0 => plain("prefetch", 0, Shape::Rm),
            1 => plain("prefetchw", 0, Shape::Rm),
            2 => plain("prefetchwt1", 0, Shape::Rm),
            _ => plain("nop", 0, Shape::Rm),
        },
        11 => match reg {
            0 => plain("prefetchnta", 0, Shape::Rm),
            1 => plain("prefetcht0", 0, Shape::Rm),
            2 => plain("prefetcht1", 0, Shape::Rm),
            3 => plain("prefetcht2", 0, Shape::Rm),
            _ => plain("nop", 0, Shape::Rm),
        },
        12 => match reg {
            2 => plain("psrlw", 0, Shape::RmImm),
            4 => plain("psraw", 0, Shape::RmImm),
            6 => plain("psllw", 0, Shape::RmImm),
            _ => Err("undefined encoding".into()),
        },
        13 => match reg {
            2 => plain("psrld", 0, Shape::RmImm),
            4 => plain("psrad", 0, Shape::RmImm),
            6 => plain("pslld", 0, Shape::RmImm),
            _ => Err("undefined encoding".into()),
        },
        14 => match reg {
            2 => plain("psrlq", 0, Shape::RmImm),
            3 => plain("psrldq", 0, Shape::RmImm),
            6 => plain("psllq", 0, Shape::RmImm),
            7 => plain("pslldq", 0, Shape::RmImm),
            _ => Err("undefined encoding".into()),
        },
        15 => group_ae(modrm, p),
        16 => {
            if reg == 0 {
                plain("pop", 0, Shape::Rm)
            } else {
                Err("undefined encoding".into())
            }
        }
        17 => match reg {
            0 => Ok(("mov", 0, Shape::RmImm, false, true, false, false)),
            7 if mode == 3 => plain("xabort", 0, Shape::Imm),
            _ => Err("undefined encoding".into()),
        },
        18 => match reg {
            0 => plain("mov", 0, Shape::RmImm),
            7 if mode == 3 => Ok(("xbegin", 3, Shape::Rel, false, false, false, false)),
            _ => Err("undefined encoding".into()),
        },
        19 => group_c7(reg, mode, p),
        20 => match reg {
            1 => plain("blsr", 0, Shape::Rm),
            2 => plain("blsmsk", 0, Shape::Rm),
            3 => plain("blsi", 0, Shape::Rm),
            _ => Err("undefined encoding".into()),
        },
        _ => Err("undefined encoding".into()),
    }
}

fn group7(modrm: u8, p: &Pre) -> Result<(&'static str, u8, Shape, bool, bool, bool, bool), String> {
    let reg = (modrm >> 3) & 7;
    let mode = modrm >> 6;
    if mode == 3 {
        let name = group7_fix_byte(modrm).ok_or("undefined encoding")?;
        let flow = if name == "swapgs" { 5 } else { 0 };
        return Ok((name, flow, Shape::Bare, false, false, false, false));
    }
    let name = match reg {
        0 => "sgdt",
        1 => "sidt",
        2 => "lgdt",
        3 => "lidt",
        4 => "smsw",
        6 => "lmsw",
        7 => "invlpg",
        _ => return Err("undefined encoding".into()),
    };
    let _ = p;
    Ok((name, 0, Shape::Rm, false, false, false, false))
}

fn group7_fix_byte(b: u8) -> Option<&'static str> {
    group7_fix(std::slice::from_ref(&b), 0)
}

fn group_ae(modrm: u8, p: &Pre) -> Result<(&'static str, u8, Shape, bool, bool, bool, bool), String> {
    let reg = (modrm >> 3) & 7;
    let mode = modrm >> 6;
    if mode == 3 {
        let name = ae_reg_name(modrm, p.pp).ok_or("undefined encoding")?;
        let shape = if matches!(name, "rdfsbase" | "rdgsbase" | "wrfsbase" | "wrgsbase") { Shape::Rm } else { Shape::Bare };
        return Ok((name, 0, shape, false, false, false, false));
    }
    let name = match (reg, p.pp) {
        (0, _) => "fxsave",
        (1, _) => "fxrstor",
        (2, _) => "ldmxcsr",
        (3, _) => "stmxcsr",
        (4, _) => "xsave",
        (5, _) => "xrstor",
        (6, _) => "xsaveopt",
        (7, 1) => "clflushopt",
        (7, _) => "clflush",
        _ => return Err("undefined encoding".into()),
    };
    Ok((name, 0, Shape::Rm, false, false, false, false))
}

fn group_c7(reg: u8, mode: u8, p: &Pre) -> Result<(&'static str, u8, Shape, bool, bool, bool, bool), String> {
    if mode == 3 {
        return match (reg, p.pp) {
            (6, 0) => Ok(("rdrand", 0, Shape::Rm, false, false, false, false)),
            (7, 0) => Ok(("rdseed", 0, Shape::Rm, false, false, false, false)),
            _ => Err("undefined encoding".into()),
        };
    }
    match (reg, p.pp) {
        (1, _) => Ok((if p.w { "cmpxchg16b" } else { "cmpxchg8b" }, 0, Shape::Rm, false, false, false, false)),
        (6, 0) => Ok(("vmptrld", 0, Shape::Rm, false, false, false, false)),
        (6, 1) => Ok(("vmclear", 0, Shape::Rm, false, false, false, false)),
        (6, 2) => Ok(("vmxon", 0, Shape::Rm, false, false, false, false)),
        (7, _) => Ok(("vmptrst", 0, Shape::Rm, false, false, false, false)),
        _ => Err("undefined encoding".into()),
    }
}

fn x87_name(op: u8, m: &Mod) -> Result<&'static str, String> {
    if m.mode != 3 {
        return match (op, m.reg) {
            (0xD8, 0) => Ok("fadd"),
            (0xD8, 1) => Ok("fmul"),
            (0xD8, 2) => Ok("fcom"),
            (0xD8, 3) => Ok("fcomp"),
            (0xD8, 4) => Ok("fsub"),
            (0xD8, 5) => Ok("fsubr"),
            (0xD8, 6) => Ok("fdiv"),
            (0xD8, 7) => Ok("fdivr"),
            (0xD9, 0) => Ok("fld"),
            (0xD9, 2) => Ok("fst"),
            (0xD9, 3) => Ok("fstp"),
            (0xD9, 4) => Ok("fldenv"),
            (0xD9, 5) => Ok("fldcw"),
            (0xD9, 6) => Ok("fnstenv"),
            (0xD9, 7) => Ok("fnstcw"),
            (0xDA, 0) => Ok("fiadd"),
            (0xDA, 1) => Ok("fimul"),
            (0xDA, 2) => Ok("ficom"),
            (0xDA, 3) => Ok("ficomp"),
            (0xDA, 4) => Ok("fisub"),
            (0xDA, 5) => Ok("fisubr"),
            (0xDA, 6) => Ok("fidiv"),
            (0xDA, 7) => Ok("fidivr"),
            (0xDB, 0) => Ok("fild"),
            (0xDB, 1) => Ok("fisttp"),
            (0xDB, 2) => Ok("fist"),
            (0xDB, 3) => Ok("fistp"),
            (0xDB, 5) => Ok("fld"),
            (0xDB, 7) => Ok("fstp"),
            (0xDC, 0) => Ok("fadd"),
            (0xDC, 1) => Ok("fmul"),
            (0xDC, 2) => Ok("fcom"),
            (0xDC, 3) => Ok("fcomp"),
            (0xDC, 4) => Ok("fsub"),
            (0xDC, 5) => Ok("fsubr"),
            (0xDC, 6) => Ok("fdiv"),
            (0xDC, 7) => Ok("fdivr"),
            (0xDD, 0) => Ok("fld"),
            (0xDD, 1) => Ok("fisttp"),
            (0xDD, 2) => Ok("fst"),
            (0xDD, 3) => Ok("fstp"),
            (0xDD, 4) => Ok("frstor"),
            (0xDD, 6) => Ok("fnsave"),
            (0xDD, 7) => Ok("fnstsw"),
            (0xDE, 0) => Ok("fiadd"),
            (0xDE, 1) => Ok("fimul"),
            (0xDE, 2) => Ok("ficom"),
            (0xDE, 3) => Ok("ficomp"),
            (0xDE, 4) => Ok("fisub"),
            (0xDE, 5) => Ok("fisubr"),
            (0xDE, 6) => Ok("fidiv"),
            (0xDE, 7) => Ok("fidivr"),
            (0xDF, 0) => Ok("fild"),
            (0xDF, 1) => Ok("fisttp"),
            (0xDF, 2) => Ok("fist"),
            (0xDF, 3) => Ok("fistp"),
            (0xDF, 4) => Ok("fbld"),
            (0xDF, 5) => Ok("fild"),
            (0xDF, 6) => Ok("fbstp"),
            (0xDF, 7) => Ok("fistp"),
            _ => Err("undefined encoding".into()),
        };
    }
    let modrm = (m.mode << 6) | (m.reg << 3) | m.mem.reg.unwrap_or(0);
    x87_reg(op, modrm).ok_or("undefined encoding".into())
}

fn x87_reg(op: u8, modrm: u8) -> Option<&'static str> {
    match op {
        0xD8 => Some(match (modrm >> 3) & 7 {
            0 => "fadd",
            1 => "fmul",
            2 => "fcom",
            3 => "fcomp",
            4 => "fsub",
            5 => "fsubr",
            6 => "fdiv",
            _ => "fdivr",
        }),
        0xD9 => match modrm {
            0xC0..=0xC7 => Some("fld"),
            0xC8..=0xCF => Some("fxch"),
            0xD0 => Some("fnop"),
            0xE0 => Some("fchs"),
            0xE1 => Some("fabs"),
            0xE4 => Some("ftst"),
            0xE5 => Some("fxam"),
            0xE8 => Some("fld1"),
            0xE9 => Some("fldl2t"),
            0xEA => Some("fldl2e"),
            0xEB => Some("fldpi"),
            0xEC => Some("fldlg2"),
            0xED => Some("fldln2"),
            0xEE => Some("fldz"),
            0xF0 => Some("f2xm1"),
            0xF1 => Some("fyl2x"),
            0xF2 => Some("fptan"),
            0xF3 => Some("fpatan"),
            0xF4 => Some("fxtract"),
            0xF5 => Some("fprem1"),
            0xF6 => Some("fdecstp"),
            0xF7 => Some("fincstp"),
            0xF8 => Some("fprem"),
            0xF9 => Some("fyl2xp1"),
            0xFA => Some("fsqrt"),
            0xFB => Some("fsincos"),
            0xFC => Some("frndint"),
            0xFD => Some("fscale"),
            0xFE => Some("fsin"),
            0xFF => Some("fcos"),
            _ => None,
        },
        0xDA => match modrm {
            0xC0..=0xC7 => Some("fcmovb"),
            0xC8..=0xCF => Some("fcmove"),
            0xD0..=0xD7 => Some("fcmovbe"),
            0xD8..=0xDF => Some("fcmovu"),
            0xE9 => Some("fucompp"),
            _ => None,
        },
        0xDB => match modrm {
            0xC0..=0xC7 => Some("fcmovnb"),
            0xC8..=0xCF => Some("fcmovne"),
            0xD0..=0xD7 => Some("fcmovnbe"),
            0xD8..=0xDF => Some("fcmovnu"),
            0xE2 => Some("fclex"),
            0xE3 => Some("finit"),
            0xE4 => Some("fnop"),
            _ => None,
        },
        0xDC => Some(match (modrm >> 3) & 7 {
            0 => "fadd",
            1 => "fmul",
            2 => "fcom",
            3 => "fcomp",
            4 => "fsubr",
            5 => "fsub",
            6 => "fdivr",
            _ => "fdiv",
        }),
        0xDD => match (modrm >> 3) & 7 {
            0 => Some("ffree"),
            1 => Some("fxch"),
            2 => Some("fst"),
            3 => Some("fstp"),
            4 => Some("fucom"),
            5 => Some("fucomp"),
            _ => None,
        },
        0xDE => match modrm {
            0xC0..=0xC7 => Some("faddp"),
            0xC8..=0xCF => Some("fmulp"),
            0xD9 => Some("fcompp"),
            0xE0..=0xE7 => Some("fsubrp"),
            0xE8..=0xEF => Some("fsubp"),
            0xF0..=0xF7 => Some("fdivrp"),
            0xF8..=0xFF => Some("fdivp"),
            _ => None,
        },
        0xDF => match modrm {
            0xC0..=0xC7 => Some("ffreep"),
            0xE0 => Some("fnstsw"),
            0xE8..=0xEF => Some("fucomip"),
            0xF0..=0xF7 => Some("fcomip"),
            _ => None,
        },
        _ => None,
    }
}

fn parse_modrm(bytes: &[u8], p: &mut Pre, machine: Machine, form: &Raw) -> Result<Mod, String> {
    let b = *bytes.get(p.at).ok_or("truncated instruction")?;
    p.at += 1;
    let mode = b >> 6;
    let reg = ((b >> 3) & 7) | (p.r << 3) | (p.r4 << 4);
    let rm = b & 7;
    let addr_bits = address_bits(machine, p.addr_over);
    let mem = if mode == 3 {
        MemOp {
            base: None,
            index: None,
            scale: 1,
            disp: 0,
            rip: false,
            reg: Some(rm | (p.b << 3) | (p.b4 << 4)),
            bits: addr_bits,
        }
    } else if addr_bits == 16 {
        parse16(bytes, p, mode, rm)?
    } else {
        parse32(bytes, p, mode, rm, addr_bits, form)?
    };
    Ok(Mod { reg, mem, mode, extra: 0 })
}

fn parse16(bytes: &[u8], p: &mut Pre, mode: u8, rm: u8) -> Result<MemOp, String> {
    let (base, index) = match rm {
        0 => (Some(3u8), Some(6u8)),
        1 => (Some(3), Some(7)),
        2 => (Some(5), Some(6)),
        3 => (Some(5), Some(7)),
        4 => (None, Some(6)),
        5 => (None, Some(7)),
        6 => {
            if mode == 0 {
                (None, None)
            } else {
                (Some(5), None)
            }
        }
        _ => (Some(3), None),
    };
    let disp = read_disp(bytes, p, if mode == 0 && rm == 6 { 2 } else if mode == 1 { 1 } else if mode == 2 { 2 } else { 0 })?;
    Ok(MemOp { base, index, scale: 1, disp, rip: false, reg: None, bits: 16 })
}

fn parse32(bytes: &[u8], p: &mut Pre, mode: u8, rm: u8, addr_bits: u8, form: &Raw) -> Result<MemOp, String> {
    let mut base = None;
    let mut index = None;
    let mut scale = 1u8;
    let mut disp_len = match mode {
        1 => 1,
        2 => 4,
        _ => 0,
    };
    let mut rip = false;
    if rm == 4 {
        let sib = *bytes.get(p.at).ok_or("truncated instruction")?;
        p.at += 1;
        scale = 1 << (sib >> 6);
        let idx = (sib >> 3) & 7;
        let base_f = sib & 7;
        if !(idx == 4 && p.x == 0 && p.x4 == 0) {
            index = Some(idx | (p.x << 3) | (p.x4 << 4));
        }
        if mode == 0 && base_f == 5 {
            disp_len = 4;
        } else {
            base = Some(base_f | (p.b << 3) | (p.b4 << 4));
        }
    } else if mode == 0 && rm == 5 {
        disp_len = 4;
        rip = addr_bits == 64;
    } else {
        base = Some(rm | (p.b << 3) | (p.b4 << 4));
    }
    let mut disp = read_disp(bytes, p, disp_len)?;
    if disp_len == 1 && p.evex && !p.apx_legacy && form.simd {
        let n = if p.bc && !evex_data_move(form.name) && !form.scalar && form.elem_bits > 0 {
            form.elem_bits / 8
        } else {
            simd_mem_bits(form, p) / 8
        };
        disp = disp.saturating_mul(n.max(1) as i64);
    }
    Ok(MemOp { base, index, scale, disp, rip, reg: None, bits: addr_bits })
}

fn read_disp(bytes: &[u8], p: &mut Pre, n: usize) -> Result<i64, String> {
    if n == 0 {
        return Ok(0);
    }
    let s = take(bytes, &mut p.at, n)?;
    Ok(match n {
        1 => s[0] as i8 as i64,
        2 => i16::from_le_bytes(s.try_into().unwrap()) as i64,
        _ => i32::from_le_bytes(s.try_into().unwrap()) as i64,
    })
}

fn take<'a>(bytes: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8], String> {
    if n == 0 {
        return Ok(&[]);
    }
    let end = at.checked_add(n).ok_or("truncated instruction")?;
    let s = bytes.get(*at..end).ok_or("truncated instruction")?;
    *at = end;
    Ok(s)
}

fn check_len(n: usize) -> Result<(), String> {
    if n > 15 {
        Err("instruction exceeds 15 bytes".into())
    } else {
        Ok(())
    }
}

fn imm_len(k: ImmK, p: &Pre, machine: Machine, byte_op: bool) -> usize {
    let op = if byte_op { 8 } else { operand_bits_raw(machine, p) };
    match k {
        ImmK::None => 0,
        ImmK::Ib | ImmK::Rel8 => 1,
        ImmK::Iw => 2,
        ImmK::Iz => {
            if op == 16 {
                2
            } else {
                4
            }
        }
        ImmK::Io => match op {
            16 => 2,
            64 => 8,
            _ => 4,
        },
        ImmK::RelZ => match machine {
            Machine::Bits64 => 4,
            Machine::Bits16 => {
                if op == 32 {
                    4
                } else {
                    2
                }
            }
            Machine::Bits32 => {
                if op == 16 {
                    2
                } else {
                    4
                }
            }
        },
        ImmK::Moffs => match address_bits(machine, p.addr_over) {
            16 => 2,
            64 => 8,
            _ => 4,
        },
        ImmK::Enter => 3,
        ImmK::Ap => {
            if op == 16 {
                4
            } else {
                6
            }
        }
    }
}

fn operand_bits_raw(machine: Machine, p: &Pre) -> u8 {
    if p.w {
        return 64;
    }
    if p.saw66 {
        return if machine == Machine::Bits16 { 32 } else { 16 };
    }
    if p.apx_legacy && p.pp == 1 {
        return 16;
    }
    if machine == Machine::Bits16 {
        16
    } else {
        32
    }
}

fn operand_bits(machine: Machine, p: &Pre, form: &Raw, opcode: u8) -> u8 {
    if matches!(form.name, "push" | "pop" | "pushf" | "popf" | "call" | "jmp") && machine == Machine::Bits64 && form.name != "jmpabs" {
        if form.modrm || matches!(opcode, 0x50..=0x5F | 0x9C | 0x9D | 0xFF) {
            return stack_bits(machine, p.saw66);
        }
    }
    if form.byte_op {
        return 8;
    }
    if matches!(opcode, 0x50..=0x5F | 0x68 | 0x6A | 0x8F | 0x9C | 0x9D | 0xC9) && form.group != 16 {
        if machine == Machine::Bits64 && matches!(opcode, 0x50..=0x5F) {
            return stack_bits(machine, p.saw66);
        }
    }
    if machine == Machine::Bits64 && matches!(opcode, 0x50..=0x5F) && p.map == 0 {
        return stack_bits(machine, p.saw66);
    }
    operand_bits_raw(machine, p)
}

fn stack_bits(machine: Machine, op16: bool) -> u8 {
    match machine {
        Machine::Bits64 => {
            if op16 {
                16
            } else {
                64
            }
        }
        Machine::Bits16 => {
            if op16 {
                32
            } else {
                16
            }
        }
        Machine::Bits32 => {
            if op16 {
                16
            } else {
                32
            }
        }
    }
}

fn address_bits(machine: Machine, over: bool) -> u8 {
    match machine {
        Machine::Bits64 => {
            if over {
                32
            } else {
                64
            }
        }
        Machine::Bits32 => {
            if over {
                16
            } else {
                32
            }
        }
        Machine::Bits16 => {
            if over {
                32
            } else {
                16
            }
        }
    }
}

fn vvvv_is_reserved(form: &Raw, p: &Pre, modr: Option<&Mod>) -> bool {
    if !(p.vex || p.evex) || form.vvvv_kind != 0 || p.nd {
        return false;
    }
    if matches!(form.name, "push2" | "pop2") {
        return false;
    }
    if matches!(form.name, "tdpbf16ps" | "tdpfp16ps" | "tdpbssd" | "tdpbsud" | "tdpbusd" | "tdpbuud") {
        return false;
    }
    // Immediate shifts store the destination in this field. ModRM.reg is only the extension.
    if matches!(form.group, 12 | 13 | 14) {
        return false;
    }
    // Memory loads and the register forms use the field. Stores leave it unused.
    if matches!(form.name, "movhps" | "movhpd" | "movlps" | "movlpd") && form.shape != Shape::RmReg {
        return false;
    }
    if matches!(form.name, "aesenc" | "aesenclast" | "aesdec" | "aesdeclast") {
        return false;
    }
    // The published map-5 form used by callers encodes a non-zero field and still selects this opcode.
    if form.half_dst || form.name == "vcvtps2phx" {
        return false;
    }
    if form.scalar && matches!(form.name, "movss" | "movsd" | "movsh") {
        return modr.is_none_or(|item| item.mode != 3);
    }
    if form.arity3 && !vvvv_marked_but_reserved(form.name) {
        return false;
    }
    true
}

fn vvvv_marked_but_reserved(name: &str) -> bool {
    matches!(
        name,
        "rsqrtps"
            | "rsqrtss"
            | "rcpps"
            | "rcpss"
            | "pshufd"
            | "pshufhw"
            | "pshuflw"
            | "roundps"
            | "roundpd"
            | "pextrb"
            | "pextrw"
            | "pextrd"
            | "extractps"
            | "pmovmskb"
            | "movmskps"
            | "movmskpd"
            | "vbroadcastss"
            | "vbroadcastsd"
            | "vbroadcastf128"
            | "vpbroadcastb"
            | "vpbroadcastw"
            | "vpbroadcastd"
            | "vpbroadcastq"
            | "vpermq"
            | "vpermpd"
            | "vpermilps"
            | "vpermilpd"
            | "vextractf128"
            | "vextracti128"
            | "aeskeygenassist"
            | "aesimc"
            | "sha1rnds4"
            | "sha1nexte"
            | "sha1msg1"
            | "sha1msg2"
            | "sha256msg1"
            | "sha256msg2"
            | "sha256rnds2"
            | "ptest"
            | "maskmovdqu"
            | "maskmovq"
    )
}

fn validate_special(opcode: u8, p: &mut Pre, form: &Raw, modr: Option<&Mod>) -> Result<(), String> {
    // Forms that do not read this field require the encoded value 1111b, stored here as zero.
    if vvvv_is_reserved(form, p, modr) && p.vvvv != 0 {
        return Err("undefined encoding".into());
    }
    if p.map == 0 && matches!(opcode, 0x8C | 0x8E) {
        if let Some(m) = modr {
            let sreg = m.reg & 7;
            if sreg > 5 || (opcode == 0x8E && sreg == 1) {
                return Err("undefined encoding".into());
            }
        }
    }
    if form.simd && p.evex && !p.apx_legacy && p.bc {
        if evex_data_move(form.name) {
            return Err("invalid vector prefix".into());
        }
        if let Some(m) = modr {
            if m.mode == 3 {
                if form.no_sae {
                    return Err("invalid vector prefix".into());
                }
                p.embed_rc = true;
            } else if p.l == 3 || form.elem_bits == 0 {
                return Err("invalid vector prefix".into());
            }
        }
    }
    if form.name == "rorx" && p.vvvv != 0 {
        return Err("undefined encoding".into());
    }
    if is_tile(form.name) {
        let m = modr.ok_or("undefined encoding")?;
        let memory = m.mode != 3;
        let ok = match form.name {
            "tilezero" | "tdpbf16ps" | "tdpfp16ps" | "tdpbssd" | "tdpbsud" | "tdpbusd" | "tdpbuud" => !memory,
            _ => memory,
        };
        if !ok {
            return Err("undefined encoding".into());
        }
        let tile_ok = |id: u8| id <= 7;
        let bad = match form.name {
            "ldtilecfg" | "sttilecfg" => m.reg != 0,
            "tilezero" => !tile_ok(m.mem.reg.unwrap_or(8)),
            "tileloadd" | "tileloaddt1" | "tilestored" => !tile_ok(m.reg),
            _ => !tile_ok(m.reg) || !tile_ok(m.mem.reg.unwrap_or(8)) || p.vvvv > 7,
        };
        if bad {
            return Err("undefined encoding".into());
        }
    }
    Ok(())
}

fn lock_ok(form: &Raw, m: &Mod) -> bool {
    if m.mode == 3 || matches!(form.shape, Shape::RegRm | Shape::RegRmImm | Shape::MoffsLoad | Shape::Oreg | Shape::OregImm) {
        return false;
    }
    matches!(
        form.name,
        "add"
            | "adc"
            | "and"
            | "btc"
            | "btr"
            | "bts"
            | "cmpxchg"
            | "cmpxchg8b"
            | "cmpxchg16b"
            | "dec"
            | "inc"
            | "neg"
            | "not"
            | "or"
            | "sbb"
            | "sub"
            | "xor"
            | "xadd"
            | "xchg"
    )
}

fn io_width(machine: Machine, p: &Pre) -> u8 {
    let narrow = match machine {
        Machine::Bits16 => 32,
        Machine::Bits32 | Machine::Bits64 => 16,
    };
    let wide = if narrow == 16 { 32 } else { 16 };
    if p.saw66 { narrow } else { wide }
}

fn evex_data_move(name: &str) -> bool {
    matches!(
        name,
        "movaps"
            | "movapd"
            | "movups"
            | "movupd"
            | "movdqa"
            | "movdqu"
            | "movntps"
            | "movntpd"
            | "movntdq"
            | "movntdqa"
            | "movlps"
            | "movlpd"
            | "movhps"
            | "movhpd"
            | "movss"
            | "movsd"
            | "movsh"
            | "movw"
            | "movd"
            | "movq"
            | "movsldup"
            | "movshdup"
            | "movddup"
            | "lddqu"
            | "movmskps"
            | "movmskpd"
            | "pmovmskb"
            | "tileloadd"
            | "tileloaddt1"
            | "tilestored"
            | "ldtilecfg"
            | "sttilecfg"
    )
}

fn is_tile(name: &str) -> bool {
    matches!(
        name,
        "tilezero"
            | "ldtilecfg"
            | "sttilecfg"
            | "tileloadd"
            | "tileloaddt1"
            | "tilestored"
            | "tdpbf16ps"
            | "tdpfp16ps"
            | "tdpbssd"
            | "tdpbsud"
            | "tdpbusd"
            | "tdpbuud"
    )
}

fn vector_bits(form: &Raw, p: &Pre) -> u16 {
    if form.scalar {
        return form.mem_bits.max(32);
    }
    if p.embed_rc {
        return 512;
    }
    if form.mem_bits >= 128 || form.simd {
        return match p.l {
            2 => 512,
            1 => 256,
            _ => 128,
        };
    }
    form.mem_bits
}

fn dest_vector_bits(form: &Raw, p: &Pre) -> u16 {
    let full = vector_bits(form, p);
    if form.half_dst {
        if full >= 512 {
            256
        } else {
            128
        }
    } else {
        full
    }
}

fn simd_mem_bits(form: &Raw, p: &Pre) -> u16 {
    if form.scalar {
        return form.mem_bits;
    }
    let full = vector_bits(form, p);
    if form.half_rm { full / 2 } else { full }
}

fn decorate_name(name: &'static str, p: &Pre, form: &Raw) -> String {
    if p.map == 1 && p.pp == 2 && name == "endbr64" {
        return name.into();
    }
    let mut out = if (p.vex || p.evex) && form.add_v && !NO_V.contains(&name) && !name.starts_with('v') && !name.starts_with('k') {
        format!("v{name}")
    } else {
        name.to_string()
    };
    if p.nf {
        out.push_str(" {nf}");
    }
    out
}

fn string_name(op: u8, p: &Pre, machine: Machine) -> String {
    let bits = operand_bits_raw(machine, p);
    let base = match op {
        0xA4 => "movsb",
        0xA5 => match bits {
            16 => "movsw",
            64 => "movsq",
            _ => "movsd",
        },
        0xA6 => "cmpsb",
        0xA7 => match bits {
            16 => "cmpsw",
            64 => "cmpsq",
            _ => "cmpsd",
        },
        0xAA => "stosb",
        0xAB => match bits {
            16 => "stosw",
            64 => "stosq",
            _ => "stosd",
        },
        0xAC => "lodsb",
        0xAD => match bits {
            16 => "lodsw",
            64 => "lodsq",
            _ => "lodsd",
        },
        0xAE => "scasb",
        0xAF => match bits {
            16 => "scasw",
            64 => "scasq",
            _ => "scasd",
        },
        0x6C => "insb",
        0x6D => match bits {
            16 => "insw",
            64 => "insq",
            _ => "insd",
        },
        0x6E => "outsb",
        0x6F => match bits {
            16 => "outsw",
            64 => "outsq",
            _ => "outsd",
        },
        _ => "outs",
    };
    let pref = if matches!(op, 0xA6 | 0xA7 | 0xAE | 0xAF) {
        if p.rep == 3 {
            "repe "
        } else if p.rep == 2 {
            "repne "
        } else {
            ""
        }
    } else if p.rep == 3 {
        "rep "
    } else if p.rep == 2 {
        "repne "
    } else {
        ""
    };
    format!("{pref}{base}")
}

fn render(
    name: &str,
    form: &Raw,
    opcode: u8,
    p: &Pre,
    modr: Option<&Mod>,
    imm: &[u8],
    machine: Machine,
    origin: u64,
    len: usize,
    op_bits: u8,
    addr_bits: u8,
    stack: u8,
    far: bool,
    ppx: bool,
) -> (String, Flow, Vec<Operand>) {
    let mut ops: Vec<Operand> = Vec::new();
    let mut push = |raw: String, kind: OperandKind, comp: Vec<Component>| {
        let index = ops.len();
        ops.push(Operand { index, raw, kind, components: comp });
    };
    let gpr_bits = if matches!(opcode, 0x50..=0x5F) && p.map == 0 { stack } else { op_bits };
    let rex = p.rex;
    let reg_txt = |id: u8, bits: u8| gpr(id, bits, rex);
    let far_immediate = form.shape == Shape::Far && matches!(form.imm, ImmK::Ap);
    let flow = flow_of(name, form.flow, modr, imm, origin, len, far, far_immediate, near_width(machine, p.saw66));
    let body = match form.shape {
        Shape::Bare => {
            if matches!(opcode, 0xEC | 0xED) {
                let width = if opcode == 0xEC { 8 } else { io_width(machine, p) };
                let acc = reg_txt(0, width);
                push(acc.clone(), OperandKind::Register, vec![comp_reg(&acc, width as u32)]);
                push("dx".into(), OperandKind::Register, vec![comp_reg("dx", 16)]);
                format!("in {acc}, dx")
            } else if matches!(opcode, 0xEE | 0xEF) {
                let width = if opcode == 0xEE { 8 } else { io_width(machine, p) };
                let acc = reg_txt(0, width);
                push("dx".into(), OperandKind::Register, vec![comp_reg("dx", 16)]);
                push(acc.clone(), OperandKind::Register, vec![comp_reg(&acc, width as u32)]);
                format!("out dx, {acc}")
            } else {
                name_fix(name, opcode, p, machine, gpr_bits)
            }
        }
        Shape::Imm => {
            let v = imm_value(imm);
            let shown_imm = hex_i(sign_imm(imm, form.imm));
            if matches!(opcode, 0xE4 | 0xE5 | 0xE6 | 0xE7) {
                let width = if matches!(opcode, 0xE4 | 0xE6) { 8 } else { io_width(machine, p) };
                let acc = reg_txt(0, width);
                let port = hex_u(v);
                if matches!(opcode, 0xE4 | 0xE5) {
                    push(acc.clone(), OperandKind::Register, vec![comp_reg(&acc, width as u32)]);
                    push(port.clone(), OperandKind::Immediate, vec![comp_imm(imm)]);
                    format!("in {acc}, {port}")
                } else {
                    push(port.clone(), OperandKind::Immediate, vec![comp_imm(imm)]);
                    push(acc.clone(), OperandKind::Register, vec![comp_reg(&acc, width as u32)]);
                    format!("out {port}, {acc}")
                }
            } else if accumulator_immediate(opcode) {
                let acc = if form.byte_op { "al".to_string() } else { reg_txt(0, gpr_bits) };
                let width = if form.byte_op { 8 } else { gpr_bits as u32 };
                push(acc.clone(), OperandKind::Register, vec![comp_reg(&acc, width)]);
                push(shown_imm.clone(), OperandKind::Immediate, vec![comp_imm(imm)]);
                format!("{name} {acc}, {shown_imm}")
            } else if form.flow == 4 {
                push(hex_u(v), OperandKind::Immediate, vec![comp_imm(imm)]);
                format!("{name} {}", hex_u(v))
            } else {
                push(shown_imm.clone(), OperandKind::Immediate, vec![comp_imm(imm)]);
                format!("{name} {shown_imm}")
            }
        }
        Shape::Rel => {
            let target = match &flow {
                Flow::Call { target, .. } | Flow::Jump { target, .. } => target.unwrap_or(0),
                _ => 0,
            };
            push(hex_u(target), OperandKind::Relative, vec![comp_addr(hex_u(target), 64)]);
            format!("{name} {}", hex_u(target))
        }
        Shape::Oreg => {
            let id = (opcode & 7) | (p.b << 3) | (p.b4 << 4);
            if name == "pause" || name == "nop" {
                name.into()
            } else if (0x90..=0x97).contains(&opcode) {
                let a = reg_txt(0, gpr_bits);
                let r = reg_txt(id, gpr_bits);
                push(a.clone(), OperandKind::Register, vec![comp_reg(&a, gpr_bits as u32)]);
                push(r.clone(), OperandKind::Register, vec![comp_reg(&r, gpr_bits as u32)]);
                format!("xchg {a}, {r}")
            } else {
                let r = reg_txt(id, gpr_bits);
                push(r.clone(), OperandKind::Register, vec![comp_reg(&r, gpr_bits as u32)]);
                format!("{name} {r}")
            }
        }
        Shape::OregImm => {
            let id = (opcode & 7) | (p.b << 3) | (p.b4 << 4);
            let r = reg_txt(id, gpr_bits);
            let v = imm_value(imm);
            push(r.clone(), OperandKind::Register, vec![comp_reg(&r, gpr_bits as u32)]);
            push(hex_u(v), OperandKind::Immediate, vec![comp_imm(imm)]);
            format!("{name} {r}, {}", hex_u(v))
        }
        Shape::Enter => {
            let iw = u16::from_le_bytes(imm[..2].try_into().unwrap());
            let ib = imm[2];
            let iw_txt = format!("{iw:#x}");
            let ib_txt = format!("{ib:#x}");
            push(iw_txt.clone(), OperandKind::Immediate, vec![comp_imm(&imm[..2])]);
            push(ib_txt.clone(), OperandKind::Immediate, vec![comp_imm(&imm[2..3])]);
            format!("enter {iw_txt}, {ib_txt}")
        }
        Shape::Far => {
            let sel = if imm.len() >= 4 {
                u16::from_le_bytes(imm[imm.len() - 2..].try_into().unwrap())
            } else {
                0
            };
            let off = imm_value(&imm[..imm.len().saturating_sub(2)]);
            let shown = format!("{sel:#x}:{}", hex_u(off));
            push(shown.clone(), OperandKind::Immediate, vec![comp_imm(imm)]);
            format!("{name} {shown}")
        }
        Shape::MoffsLoad | Shape::MoffsStore => {
            let v = imm_value(imm);
            let acc = if form.byte_op { "al".into() } else { reg_txt(0, gpr_bits) };
            let mem_bits = if form.byte_op { 8 } else { gpr_bits as u16 };
            let mem = format!("{} ptr [{}]", ptr_name(mem_bits), hex_u(v));
            let acc_bits = if form.byte_op { 8 } else { gpr_bits as u32 };
            if form.shape == Shape::MoffsLoad {
                push(acc.clone(), OperandKind::Register, vec![comp_reg(&acc, acc_bits)]);
                push(mem.clone(), OperandKind::Memory, vec![Component { kind: "memory", text: mem.clone(), value: Some(hex_u(v)), bit_width: Some(mem_bits as u32) }]);
                format!("{name} {acc}, {mem}")
            } else {
                push(mem.clone(), OperandKind::Memory, vec![Component { kind: "memory", text: mem.clone(), value: Some(hex_u(v)), bit_width: Some(mem_bits as u32) }]);
                push(acc.clone(), OperandKind::Register, vec![comp_reg(&acc, acc_bits)]);
                format!("{name} {mem}, {acc}")
            }
        }
        Shape::String => name.to_string(),
        Shape::X87 => {
            let (text, shaped) = x87_text(name, opcode, modr);
            ops.extend(shaped);
            text
        }
        Shape::Cr => {
            let (text, shaped) = cr_text(name, opcode, modr, p, gpr_bits);
            ops.extend(shaped);
            text
        }
        _ => {
            let (text, shaped) = mem_shape_text(name, form, opcode, p, modr, imm, machine, gpr_bits, far);
            ops.extend(shaped);
            text
        }
    };
    let mut text = String::new();
    if p.lock {
        text.push_str("lock ");
    }
    if p.rep == 2 && matches!(form.flow, 1 | 2 | 3) {
        text.push_str("bnd ");
    }
    if ppx {
        text.push_str(&body);
        if !text.contains("{ppx}") {
            text.push_str(" {ppx}");
        }
    } else {
        text.push_str(&body);
    }
    if p.evex && form.simd && p.mask != 0 {
        let insert_at = text.find(' ').unwrap_or(text.len());
        let deco = if p.z { format!(" {{k{}}}{{z}}", p.mask) } else { format!(" {{k{}}}", p.mask) };
        text.insert_str(insert_at, &deco);
    }
    if p.bc && form.simd {
        if modr.is_some_and(|m| m.mode == 3) {
            let rc = match p.l {
                0 => "{rn-sae}",
                1 => "{rd-sae}",
                2 => "{ru-sae}",
                _ => "{rz-sae}",
            };
            text.push(' ');
            text.push_str(rc);
        }
    }
    let _ = addr_bits;
    (text, flow, ops)
}

fn name_fix(name: &str, opcode: u8, p: &Pre, machine: Machine, bits: u8) -> String {
    if opcode == 0x98 {
        return match bits {
            16 => "cbw",
            64 => "cdqe",
            _ => "cwde",
        }
        .into();
    }
    if opcode == 0x99 {
        return match bits {
            16 => "cwd",
            64 => "cqo",
            _ => "cdq",
        }
        .into();
    }
    if opcode == 0xCF || name == "iret" {
        return match if machine == Machine::Bits64 && !p.saw66 { 64 } else { bits } {
            16 => "iret",
            64 => "iretq",
            _ => "iretd",
        }
        .into();
    }
    if opcode == 0x9C {
        return match stack_bits(machine, p.saw66) {
            16 => "pushf",
            64 => "pushfq",
            _ => "pushfd",
        }
        .into();
    }
    if opcode == 0x9D {
        return match stack_bits(machine, p.saw66) {
            16 => "popf",
            64 => "popfq",
            _ => "popfd",
        }
        .into();
    }
    if opcode == 0x60 {
        return if bits == 16 { "pusha" } else { "pushad" }.into();
    }
    if opcode == 0x61 {
        return if bits == 16 { "popa" } else { "popad" }.into();
    }
    if opcode == 0xE3 {
        let ab = address_bits(machine, p.addr_over);
        return match ab {
            16 => "jcxz",
            64 => "jrcxz",
            _ => "jecxz",
        }
        .into();
    }
    if matches!(opcode, 0x6C | 0x6D | 0x6E | 0x6F) {
        return string_name(opcode, p, machine);
    }
    if matches!(opcode, 0xEC | 0xED) {
        let acc = if opcode == 0xEC { "al".into() } else { gpr(0, bits, p.rex) };
        return format!("in {acc}, dx");
    }
    if matches!(opcode, 0xEE | 0xEF) {
        let acc = if opcode == 0xEE { "al".into() } else { gpr(0, bits, p.rex) };
        return format!("out dx, {acc}");
    }
    if opcode == 0xA0 || name == "push" && opcode == 0x06 {
        return name.into();
    }
    name.into()
}

fn accumulator_immediate(opcode: u8) -> bool {
    matches!(opcode, 0x04 | 0x05 | 0x0C | 0x0D | 0x14 | 0x15 | 0x1C | 0x1D | 0x24 | 0x25 | 0x2C | 0x2D | 0x34 | 0x35 | 0x3C | 0x3D | 0xA8 | 0xA9)
}

fn piece_reg(ops: &mut Vec<Operand>, text: &str, bits: u32) {
    let index = ops.len();
    ops.push(Operand { index, raw: text.into(), kind: OperandKind::Register, components: vec![comp_reg(text, bits)] });
}

fn piece_mem(ops: &mut Vec<Operand>, text: &str, bits: u32) {
    let index = ops.len();
    ops.push(Operand {
        index,
        raw: text.into(),
        kind: OperandKind::Memory,
        components: vec![Component {
            kind: "memory",
            text: text.into(),
            value: None,
            bit_width: (bits != 0).then_some(bits),
        }],
    });
}

fn piece_imm(ops: &mut Vec<Operand>, text: &str, imm: &[u8]) {
    let index = ops.len();
    ops.push(Operand { index, raw: text.into(), kind: OperandKind::Immediate, components: vec![comp_imm(imm)] });
}

fn piece_lit(ops: &mut Vec<Operand>, text: &str, kind: OperandKind, comp_kind: &'static str, bits: u32) {
    let index = ops.len();
    ops.push(Operand {
        index,
        raw: text.into(),
        kind,
        components: vec![Component { kind: comp_kind, text: text.into(), value: Some(text.into()), bit_width: Some(bits) }],
    });
}

fn piece_rm_token(ops: &mut Vec<Operand>, text: &str, is_reg: bool, bits: u32) {
    if is_reg {
        piece_reg(ops, text, bits);
    } else {
        piece_mem(ops, text, bits);
    }
}

fn reindex(ops: &mut [Operand]) {
    for (index, op) in ops.iter_mut().enumerate() {
        op.index = index;
    }
}

fn tmm_name(index: u8) -> String {
    format!("tmm{}", index & 7)
}

fn render_tile(name: &str, p: &Pre, m: &Mod) -> Option<(String, Vec<Operand>)> {
    if !is_tile(name) {
        return None;
    }
    let mut ops = Vec::new();
    let text = match name {
        "tilezero" => {
            let tile = tmm_name(m.mem.reg.unwrap_or(0));
            piece_reg(&mut ops, &tile, 8192);
            format!("{name} {tile}")
        }
        "ldtilecfg" | "sttilecfg" => {
            let mem = mem_text(512, p.seg, &m.mem, false);
            piece_mem(&mut ops, &mem, 512);
            format!("{name} {mem}")
        }
        "tilestored" => {
            let tile = tmm_name(m.reg);
            let mem = mem_text(0, p.seg, &m.mem, true);
            piece_mem(&mut ops, &mem, 0);
            piece_reg(&mut ops, &tile, 8192);
            format!("{name} {mem}, {tile}")
        }
        "tileloadd" | "tileloaddt1" => {
            let tile = tmm_name(m.reg);
            let mem = mem_text(0, p.seg, &m.mem, true);
            piece_reg(&mut ops, &tile, 8192);
            piece_mem(&mut ops, &mem, 0);
            format!("{name} {tile}, {mem}")
        }
        _ => {
            let dst = tmm_name(m.reg);
            let src = tmm_name(p.vvvv);
            let rm = tmm_name(m.mem.reg.unwrap_or(0));
            piece_reg(&mut ops, &dst, 8192);
            piece_reg(&mut ops, &src, 8192);
            piece_reg(&mut ops, &rm, 8192);
            format!("{name} {dst}, {src}, {rm}")
        }
    };
    Some((text, ops))
}

fn mem_shape_text(name: &str, form: &Raw, opcode: u8, p: &Pre, modr: Option<&Mod>, imm: &[u8], machine: Machine, gpr_bits: u8, far: bool) -> (String, Vec<Operand>) {
    let Some(m) = modr else {
        return (name.into(), Vec::new());
    };
    if let Some(rendered) = render_tile(name, p, m) {
        return rendered;
    }
    if name == "push2" || name == "pop2" {
        let a = gpr(p.vvvv, 64, true);
        let b = gpr(m.mem.reg.unwrap_or(0), 64, true);
        let mut operands = Vec::new();
        piece_reg(&mut operands, &a, 64);
        piece_reg(&mut operands, &b, 64);
        return (format!("{name} {a}, {b}"), operands);
    }
    if name == "nop" {
        let mem = operand_mem(form, p, m, gpr_bits, far, machine);
        let mut operands = Vec::new();
        piece_mem(&mut operands, &mem, if form.byte_op { 8 } else { gpr_bits as u32 });
        return (format!("nop {mem}"), operands);
    }
    if form.vvvv_kind != 0 && !form.simd {
        let bits = if form.byte_op { 8 } else { gpr_bits };
        let width = bits as u32;
        let reg_s = gpr(m.reg, bits, true);
        let vv = gpr(p.vvvv & 31, bits, true);
        let rm_is_reg = m.mode == 3;
        let rm_s = if rm_is_reg {
            gpr(m.mem.reg.unwrap_or(0), bits, true)
        } else {
            operand_mem_bits(bits as u16, p, m, false)
        };
        let mut operands = Vec::new();
        let text = match form.vvvv_kind {
            1 => {
                piece_reg(&mut operands, &reg_s, width);
                piece_reg(&mut operands, &vv, width);
                piece_rm_token(&mut operands, &rm_s, rm_is_reg, width);
                format!("{name} {reg_s}, {vv}, {rm_s}")
            }
            2 => {
                piece_reg(&mut operands, &reg_s, width);
                piece_rm_token(&mut operands, &rm_s, rm_is_reg, width);
                piece_reg(&mut operands, &vv, width);
                format!("{name} {reg_s}, {rm_s}, {vv}")
            }
            3 => {
                piece_reg(&mut operands, &vv, width);
                piece_reg(&mut operands, &reg_s, width);
                piece_rm_token(&mut operands, &rm_s, rm_is_reg, width);
                format!("{name} {vv}, {reg_s}, {rm_s}")
            }
            _ => {
                piece_reg(&mut operands, &vv, width);
                piece_rm_token(&mut operands, &rm_s, rm_is_reg, width);
                format!("{name} {vv}, {rm_s}")
            }
        };
        return (text, operands);
    }
    let narrow = if name == "movsxd" {
        if p.saw66 { 16 } else { 32 }
    } else {
        match (name, opcode) {
            ("movzx" | "movsx", 0xB6 | 0xBE) => 8,
            ("movzx" | "movsx", 0xB7 | 0xBF) => 16,
            _ => 0,
        }
    };
    let width = if form.byte_op { 8 } else { gpr_bits };
    let src_width = if narrow != 0 { narrow } else { width };
    let reg_is_vec = form.simd && !matches!(name, "cvtsi2ss" | "cvtsi2sd" | "cvttss2si" | "cvttsd2si" | "cvtss2si" | "cvtsd2si" | "movd" | "pextrb" | "pextrw" | "pextrd" | "pinsrb" | "pinsrd" | "extractps" | "pmovmskb" | "movmskps" | "movmskpd");
    let reg_name = if form.simd && reg_is_vec {
        vname(m.reg, dest_vector_bits(form, p), false)
    } else if form.mmx_ok && p.pp == 0 && !p.vex && !p.evex {
        format!("mm{}", m.reg & 7)
    } else if matches!(opcode, 0x8C | 0x8E) {
        seg_name((m.reg & 7) as u8).into()
    } else {
        gpr(m.reg, if name == "lea" { gpr_bits } else { width }, p.rex)
    };
    let broadcast = p.bc && form.simd && !form.scalar && m.mode != 3 && form.elem_bits > 0 && !evex_data_move(form.name);
    let reg_bits = if form.simd && reg_is_vec {
        dest_vector_bits(form, p) as u32
    } else if form.mmx_ok && p.pp == 0 && !p.vex && !p.evex {
        64
    } else if matches!(opcode, 0x8C | 0x8E) {
        16
    } else if name == "lea" {
        gpr_bits as u32
    } else {
        width as u32
    };
    let rm_bits = if m.mode != 3 {
        if broadcast {
            form.elem_bits as u32
        } else if form.simd {
            simd_mem_bits(form, p) as u32
        } else if far || name == "lea" {
            0
        } else if narrow != 0 {
            narrow as u32
        } else if form.byte_op {
            8
        } else {
            width as u32
        }
    } else if form.simd {
        if form.mmx_ok && p.pp == 0 && !p.vex && !p.evex {
            64
        } else if matches!(name, "cvtsi2ss" | "cvtsi2sd" | "movd" | "pinsrb" | "pinsrd" | "pinsrw") && !name.starts_with('v') && p.pp != 0 {
            if p.w { 64 } else { 32 }
        } else if matches!(name, "cvttss2si" | "cvttsd2si" | "cvtss2si" | "cvtsd2si" | "pextrb" | "pextrw" | "pextrd" | "extractps" | "pmovmskb" | "movmskps" | "movmskpd") {
            reg_bits
        } else {
            vector_bits(form, p) as u32
        }
    } else {
        src_width as u32
    };
    let rm = if m.mode == 3 {
        if form.simd {
            if form.mmx_ok && p.pp == 0 && !p.vex && !p.evex {
                format!("mm{}", m.mem.reg.unwrap_or(0) & 7)
            } else if matches!(name, "cvtsi2ss" | "cvtsi2sd" | "movd" | "pinsrb" | "pinsrd" | "pinsrw") && !name.starts_with('v') && p.pp != 0 {
                gpr(m.mem.reg.unwrap_or(0), if p.w { 64 } else { 32 }, p.rex)
            } else if matches!(name, "cvttss2si" | "cvttsd2si" | "cvtss2si" | "cvtsd2si" | "pextrb" | "pextrw" | "pextrd" | "extractps" | "pmovmskb" | "movmskps" | "movmskpd")
            {
                reg_name.clone()
            } else {
                vname(m.mem.reg.unwrap_or(0), vector_bits(form, p), false)
            }
        } else {
            gpr(m.mem.reg.unwrap_or(0), src_width, p.rex)
        }
    } else {
        let mb =         if broadcast {
            form.elem_bits
        } else if form.simd {
            simd_mem_bits(form, p)
        } else if far {
            0
        } else if narrow != 0 {
            narrow as u16
        } else if form.byte_op {
            8
        } else if name == "lea" {
            0
        } else {
            width as u16
        };
        let mut text = operand_mem_bits(mb, p, m, far);
        if broadcast {
            let count = (vector_bits(form, p) / form.elem_bits).max(1);
            text.push_str(&format!("{{1to{count}}}"));
        }
        text
    };
    let vsrc = if (p.vex || p.evex) && form.arity3 {
        Some(vname(p.vvvv & 31, vector_bits(form, p), false))
    } else {
        None
    };
    let vsrc_bits = vector_bits(form, p) as u32;
    let imm_txt = if !imm.is_empty() { Some(hex_i(sign_imm(imm, form.imm))) } else { None };
    let mut ops = Vec::new();
    if p.nd && form.vvvv_kind == 0 && !form.simd {
        let bits = if form.byte_op { 8 } else { gpr_bits };
        piece_reg(&mut ops, &gpr(p.vvvv & 31, bits, true), bits as u32);
    }
    let rm_reg = m.mode == 3;
    let add_rm = |ops: &mut Vec<Operand>| piece_rm_token(ops, &rm, rm_reg, rm_bits);
    let add_reg = |ops: &mut Vec<Operand>| piece_reg(ops, &reg_name, reg_bits);
    let add_imm = |ops: &mut Vec<Operand>, iv: &str| {
        if imm.is_empty() {
            piece_lit(ops, iv, OperandKind::Immediate, "immediate", 8);
        } else {
            piece_imm(ops, iv, imm);
        }
    };
    match form.shape {
        Shape::Rm | Shape::Shift => {
            add_rm(&mut ops);
            if matches!(opcode, 0xD0 | 0xD1) {
                piece_lit(&mut ops, "1", OperandKind::Immediate, "immediate", 8);
            } else if matches!(opcode, 0xD2 | 0xD3) {
                piece_reg(&mut ops, "cl", 8);
            } else if let Some(iv) = imm_txt {
                add_imm(&mut ops, &iv);
            }
        }
        Shape::RmImm => {
            add_rm(&mut ops);
            add_imm(&mut ops, imm_txt.as_deref().unwrap_or("0x0"));
        }
        Shape::RmReg => {
            add_rm(&mut ops);
            // Register scalar moves read the extra source. Memory stores stay two-operand.
            if m.mode == 3 {
                if let Some(v) = vsrc.as_ref() {
                    if form.scalar && name.contains("mov") {
                        piece_reg(&mut ops, v, vsrc_bits);
                    }
                }
            }
            add_reg(&mut ops);
            if let Some(iv) = imm_txt {
                add_imm(&mut ops, &iv);
            }
        }
        Shape::RmRegImm => {
            add_rm(&mut ops);
            add_reg(&mut ops);
            add_imm(&mut ops, imm_txt.as_deref().unwrap_or("0x0"));
        }
        Shape::RegRm | Shape::Vec | Shape::RegRmImm => {
            let skip_v = vsrc.is_some() && m.mode != 3 && form.scalar && name.contains("mov");
            add_reg(&mut ops);
            if let Some(v) = vsrc {
                if !skip_v {
                    piece_reg(&mut ops, &v, vsrc_bits);
                }
            }
            add_rm(&mut ops);
            if let Some(iv) = imm_txt {
                if !skip_v {
                    add_imm(&mut ops, &iv);
                }
            }
        }
        _ => {
            add_reg(&mut ops);
            add_rm(&mut ops);
        }
    }
    reindex(&mut ops);
    let joined = ops.iter().map(|op| op.raw.as_str()).collect::<Vec<_>>().join(", ");
    let text = if joined.is_empty() { name.to_string() } else { format!("{name} {joined}") };
    (text.replace("  ", " "), ops)
}

fn operand_mem(form: &Raw, p: &Pre, m: &Mod, gpr_bits: u8, far: bool, _machine: Machine) -> String {
    let bits = if form.byte_op { 8 } else { gpr_bits as u16 };
    operand_mem_bits(bits, p, m, far)
}

fn operand_mem_bits(bits: u16, p: &Pre, m: &Mod, far: bool) -> String {
    if far {
        return format!("far {}", mem_text(bits, p.seg, &m.mem, false));
    }
    if bits == 0 {
        return mem_text(0, p.seg, &m.mem, true);
    }
    mem_text(bits, p.seg, &m.mem, false)
}

fn mem_text(bits: u16, seg: Option<u8>, mem: &MemOp, bare: bool) -> String {
    let mut inner = String::new();
    if mem.rip {
        inner.push_str("rip");
        if mem.disp < 0 {
            inner.push_str(&format!("-0x{:x}", mem.disp.unsigned_abs()));
        } else if mem.disp > 0 {
            inner.push_str(&format!("+0x{:x}", mem.disp));
        }
    } else {
        let mut any = false;
        if let Some(b) = mem.base {
            inner.push_str(&gpr(b, mem.bits, true));
            any = true;
        }
        if let Some(ix) = mem.index {
            if any {
                inner.push('+');
            }
            inner.push_str(&gpr(ix, mem.bits, true));
            if mem.scale > 1 {
                inner.push_str(&format!("*{}", mem.scale));
            }
            any = true;
        }
        if mem.disp != 0 || !any {
            if mem.disp < 0 && any {
                inner.push_str(&format!("-0x{:x}", mem.disp.unsigned_abs()));
            } else if any {
                inner.push_str(&format!("+0x{:x}", mem.disp as u64));
            } else {
                inner.push_str(&hex_u(absolute_disp(mem.disp, mem.bits)));
            }
        }
    }
    let seg_txt = if let Some(s) = seg { format!("{}:", seg_name(s)) } else { String::new() };
    if bare {
        format!("{seg_txt}[{inner}]")
    } else if bits == 0 {
        format!("{seg_txt}[{inner}]")
    } else {
        format!("{} ptr {seg_txt}[{inner}]", ptr_name(bits))
    }
}

fn x87_text(name: &str, opcode: u8, modr: Option<&Mod>) -> (String, Vec<Operand>) {
    let Some(m) = modr else {
        return (name.into(), Vec::new());
    };
    if m.mode == 3 {
        let i = m.mem.reg.unwrap_or(0) & 7;
        if matches!(name, "fnop" | "fchs" | "fabs" | "ftst" | "fxam" | "fld1" | "fldl2t" | "fldl2e" | "fldpi" | "fldlg2" | "fldln2" | "fldz" | "f2xm1" | "fyl2x" | "fptan" | "fpatan" | "fxtract" | "fprem1" | "fdecstp" | "fincstp" | "fprem" | "fyl2xp1" | "fsqrt" | "fsincos" | "frndint" | "fscale" | "fsin" | "fcos" | "fucompp" | "fclex" | "finit" | "fcompp" | "fnstsw")
        {
            return (name.into(), Vec::new());
        }
        let a = "st(0)".to_string();
        let b = format!("st({i})");
        let mut operands = Vec::new();
        piece_reg(&mut operands, &a, 80);
        piece_reg(&mut operands, &b, 80);
        return (format!("{name} {a}, {b}"), operands);
    }
    let bits = match opcode {
        0xD8 | 0xDA => 32,
        0xD9 => {
            if matches!(m.reg, 0 | 2 | 3) {
                32
            } else if m.reg == 5 {
                16
            } else {
                0
            }
        }
        0xDB => {
            if matches!(m.reg, 5 | 7) {
                80
            } else {
                32
            }
        }
        0xDC | 0xDD => {
            if matches!(opcode, 0xDD) && matches!(m.reg, 4 | 6 | 7) {
                0
            } else {
                64
            }
        }
        0xDE => 16,
        _ => {
            if matches!(m.reg, 4 | 6) {
                80
            } else if m.reg == 5 {
                64
            } else {
                16
            }
        }
    };
    let mem = if bits == 0 {
        format!("[{}]", mem_inner(&m.mem))
    } else {
        format!("{} ptr [{}]", ptr_name(bits), mem_inner(&m.mem))
    };
    let mut operands = Vec::new();
    piece_mem(&mut operands, &mem, bits as u32);
    (format!("{name} {mem}"), operands)
}

fn mem_inner(mem: &MemOp) -> String {
    mem_text(0, None, mem, true).trim_matches(|c| c == '[' || c == ']').to_string()
}

fn cr_text(name: &str, opcode: u8, modr: Option<&Mod>, p: &Pre, bits: u8) -> (String, Vec<Operand>) {
    let Some(m) = modr else {
        return (name.into(), Vec::new());
    };
    let cr = if matches!(opcode, 0x21 | 0x23) { format!("dr{}", m.reg & 15) } else { format!("cr{}", m.reg & 15) };
    let gbits = if p.w { 64 } else { bits.max(32) };
    let g = gpr(m.mem.reg.unwrap_or(0), gbits, p.rex);
    let mut operands = Vec::new();
    let text = if matches!(opcode, 0x20 | 0x21) {
        piece_reg(&mut operands, &g, gbits as u32);
        piece_reg(&mut operands, &cr, 64);
        format!("mov {g}, {cr}")
    } else {
        piece_reg(&mut operands, &cr, 64);
        piece_reg(&mut operands, &g, gbits as u32);
        format!("mov {cr}, {g}")
    };
    (text, operands)
}

fn near_width(machine: Machine, operand16: bool) -> u8 {
    match machine {
        Machine::Bits64 => 64,
        Machine::Bits32 => {
            if operand16 {
                16
            } else {
                32
            }
        }
        Machine::Bits16 => {
            if operand16 {
                32
            } else {
                16
            }
        }
    }
}

fn flow_of(name: &str, hint: u8, modr: Option<&Mod>, imm: &[u8], origin: u64, len: usize, far: bool, far_immediate: bool, branch_width: u8) -> Flow {
    // A far immediate encodes selector:offset. It is not a displacement from the next instruction.
    let indirect = !far_immediate && (far || modr.is_some_and(|_| hint == 1 || hint == 2));
    let rel = if far_immediate {
        None
    } else if hint == 1 || hint == 2 || hint == 3 {
        let disp = match imm.len() {
            1 => imm[0] as i8 as i64,
            2 => i16::from_le_bytes(imm[..2].try_into().unwrap()) as i64,
            4 => i32::from_le_bytes(imm[..4].try_into().unwrap()) as i64,
            8 => i64::from_le_bytes(imm[..8].try_into().unwrap()),
            _ => 0,
        };
        if indirect {
            None
        } else {
            Some(rel_target(origin, len, disp, branch_width))
        }
    } else {
        None
    };
    match hint {
        1 => Flow::Call { indirect, target: rel },
        2 => Flow::Jump { indirect, conditional: false, target: rel },
        3 => Flow::Jump { indirect: false, conditional: true, target: rel },
        4 => Flow::Return,
        5 => Flow::Terminal,
        _ => {
            if name == "jmpabs" {
                Flow::Jump { indirect: false, conditional: false, target: None }
            } else {
                Flow::Fallthrough
            }
        }
    }
}

fn rel_target(origin: u64, len: usize, disp: i64, width: u8) -> u64 {
    let sum = origin.wrapping_add(len as u64).wrapping_add(disp as u64);
    match width {
        16 => sum & 0xFFFF,
        32 => sum & 0xFFFF_FFFF,
        _ => sum,
    }
}

fn gpr(index: u8, bits: u8, rex: bool) -> String {
    let index = index & 31;
    if index >= 16 {
        return match bits {
            64 => format!("r{index}"),
            32 => format!("r{index}d"),
            16 => format!("r{index}w"),
            _ => format!("r{index}b"),
        };
    }
    const R64: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    const R32: [&str; 16] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"];
    const R16: [&str; 16] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"];
    const R8: [&str; 16] = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"];
    match bits {
        64 => R64[index as usize].into(),
        32 => R32[index as usize].into(),
        16 => R16[index as usize].into(),
        _ if !rex && (4..8).contains(&index) => ["ah", "ch", "dh", "bh"][(index - 4) as usize].into(),
        _ => R8[index as usize].into(),
    }
}

fn vname(index: u8, bits: u16, mask: bool) -> String {
    if mask {
        return format!("k{}", index & 7);
    }
    let p = match bits {
        512 => "zmm",
        256 => "ymm",
        _ => "xmm",
    };
    format!("{p}{}", index & 31)
}

fn seg_name(s: u8) -> &'static str {
    ["es", "cs", "ss", "ds", "fs", "gs"][(s as usize) % 6]
}

fn ptr_name(bits: u16) -> &'static str {
    match bits {
        8 => "byte",
        16 => "word",
        32 => "dword",
        64 => "qword",
        80 => "tbyte",
        128 => "xmmword",
        256 => "ymmword",
        512 => "zmmword",
        _ => "dword",
    }
}

fn imm_value(imm: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let n = imm.len().min(8);
    buf[..n].copy_from_slice(&imm[..n]);
    u64::from_le_bytes(buf)
}

fn sign_imm(imm: &[u8], kind: ImmK) -> i64 {
    match imm.len() {
        1 => imm[0] as i8 as i64,
        2 => i16::from_le_bytes(imm[..2].try_into().unwrap()) as i64,
        4 => i32::from_le_bytes(imm[..4].try_into().unwrap()) as i64,
        8 => i64::from_le_bytes(imm[..8].try_into().unwrap()),
        _ => {
            let _ = kind;
            0
        }
    }
}

fn absolute_disp(disp: i64, bits: u8) -> u64 {
    let raw = disp as u64;
    match bits {
        16 => raw & 0xFFFF,
        32 => raw & 0xFFFF_FFFF,
        _ => raw,
    }
}

fn hex_u(v: u64) -> String {
    format!("0x{v:x}")
}

fn hex_i(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", v.unsigned_abs())
    } else {
        format!("0x{v:x}")
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

fn comp_reg(text: &str, bits: u32) -> Component {
    Component { kind: "register", text: text.into(), value: None, bit_width: Some(bits) }
}

fn comp_imm(imm: &[u8]) -> Component {
    Component {
        kind: "immediate",
        text: hex_u(imm_value(imm)),
        value: Some(hex_u(imm_value(imm))),
        bit_width: Some((imm.len() * 8) as u32),
    }
}

fn comp_addr(text: String, bits: u32) -> Component {
    Component { kind: "address", text: text.clone(), value: Some(text), bit_width: Some(bits) }
}

fn operand(index: usize, raw: String, kind: OperandKind, ck: &'static str, value: String, bits: Option<u32>) -> Operand {
    Operand {
        index,
        raw: raw.clone(),
        kind,
        components: vec![Component { kind: ck, text: raw, value: Some(value), bit_width: bits }],
    }
}

fn group7_fix(bytes: &[u8], at_modrm: usize) -> Option<&'static str> {
    let b = *bytes.get(at_modrm)?;
    if b >> 6 != 3 {
        return None;
    }
    Some(match b {
        0xC1 => "vmcall",
        0xC2 => "vmlaunch",
        0xC3 => "vmresume",
        0xC4 => "vmxoff",
        0xC8 => "monitor",
        0xC9 => "mwait",
        0xCA => "clac",
        0xCB => "stac",
        0xCF => "encls",
        0xD0 => "xgetbv",
        0xD1 => "xsetbv",
        0xD4 => "vmfunc",
        0xD5 => "xend",
        0xD6 => "xtest",
        0xD7 => "enclu",
        0xD8 => "vmrun",
        0xD9 => "vmmcall",
        0xDA => "vmload",
        0xDB => "vmsave",
        0xDC => "stgi",
        0xDD => "clgi",
        0xDE => "skinit",
        0xDF => "invlpga",
        0xE8 => "serialize",
        0xEE => "rdpkru",
        0xEF => "wrpkru",
        0xF8 => "swapgs",
        0xF9 => "rdtscp",
        0xFA => "monitorx",
        0xFB => "mwaitx",
        0xFC => "clzero",
        0xFD => "rdpru",
        _ => return None,
    })
}

fn ae_reg_name(modrm: u8, pp: u8) -> Option<&'static str> {
    if modrm >> 6 != 3 {
        return None;
    }
    let reg = (modrm >> 3) & 7;
    let rm = modrm & 7;
    if pp == 2 {
        return match (reg, rm) {
            (0, 0) => Some("rdfsbase"),
            (0, 1) => Some("rdgsbase"),
            (0, 2) => Some("wrfsbase"),
            (0, 3) => Some("wrgsbase"),
            _ => None,
        };
    }
    match (reg, rm) {
        (5, 0) => Some("lfence"),
        (6, 0) => Some("mfence"),
        (7, 0) => Some("sfence"),
        _ => None,
    }
}

fn endbr_name(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 4 && bytes[0] == 0xF3 && bytes[1] == 0x0F && bytes[2] == 0x1E {
        return match bytes[3] {
            0xFA => Some("endbr64"),
            0xFB => Some("endbr32"),
            _ => None,
        };
    }
    None
}

pub struct CodeSection {
    pub address: u64,
    pub bytes: Vec<u8>,
}

pub struct CodeImage {
    pub machine: Machine,
    pub image_base: u64,
    pub sections: Vec<CodeSection>,
}

const IMAGE_BYTE_LIMIT: u64 = 256 * 1024 * 1024;

fn image_limit(len: u64) -> Result<(), String> {
    if len > IMAGE_BYTE_LIMIT {
        Err(format!("file exceeds the {IMAGE_BYTE_LIMIT} byte image limit"))
    } else {
        Ok(())
    }
}

fn reserve_image(copied: &mut u64, n: usize) -> Result<(), String> {
    let next = copied.saturating_add(n as u64);
    if next > IMAGE_BYTE_LIMIT {
        return Err(format!("executable sections exceed the {IMAGE_BYTE_LIMIT} byte image limit"));
    }
    *copied = next;
    Ok(())
}

fn take_at<'a>(data: &'a [u8], at: usize, n: usize) -> Result<&'a [u8], String> {
    let end = at.checked_add(n).ok_or("truncated executable header")?;
    data.get(at..end).ok_or_else(|| "truncated executable header".into())
}

fn u16_at(data: &[u8], at: usize) -> Result<u16, String> {
    let s = take_at(data, at, 2)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Result<u32, String> {
    let s = take_at(data, at, 4)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_at(data: &[u8], at: usize) -> Result<u64, String> {
    let s = take_at(data, at, 8)?;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn section_address(base: u64, rva: u64, len: u64) -> Result<u64, String> {
    let start = base.checked_add(rva).ok_or("section address overflow")?;
    start.checked_add(len).ok_or("section address overflow")?;
    Ok(start)
}

fn copy_bounded(data: &[u8], file_off: usize, size: usize, copied: &mut u64) -> Result<Vec<u8>, String> {
    if size == 0 {
        return Ok(Vec::new());
    }
    let end = file_off.checked_add(size).ok_or_else(|| "executable range exceeds the file".to_string())?;
    if file_off > data.len() || end > data.len() {
        return Err("executable range is truncated in the file image".into());
    }
    reserve_image(copied, size)?;
    Ok(take_at(data, file_off, size)?.to_vec())
}

fn read_capped(path: &str, limit: u64) -> Result<Vec<u8>, String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut data = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf).map_err(|e| format!("{path}: {e}"))?;
        if n == 0 {
            break;
        }
        let next = (data.len() as u64).saturating_add(n as u64);
        if next > limit {
            return Err(format!("file exceeds the {limit} byte image limit"));
        }
        data.extend_from_slice(&buf[..n]);
    }
    Ok(data)
}

pub fn load_executable(path: &str) -> Result<CodeImage, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path}: not a file"));
    }
    image_limit(meta.len())?;
    let data = read_capped(path, IMAGE_BYTE_LIMIT)?;
    if data.len() >= 4 && data[0] == 0x7F && &data[1..4] == b"ELF" {
        return load_elf(path, &data);
    }
    load_pe(path, &data)
}

struct PeSec {
    virt: u32,
    rva: u32,
    raw: u32,
    raw_ptr: u32,
    chars: u32,
}

struct Fixup {
    rva: u32,
    kind: u8,
    width: u8,
    bytes: [u8; 8],
}

struct CodeRange {
    rva: u32,
    len: u32,
    kind: u8,
}

fn is_x86_machine(machine: u16) -> bool {
    matches!(machine, 0x14C | 0x8664)
}

fn machine_enum(machine: u16) -> Result<Machine, String> {
    match machine {
        0x14C => Ok(Machine::Bits32),
        0x8664 => Ok(Machine::Bits64),
        _ => Err("image has no x86 code view".into()),
    }
}

fn va_to_rva(va: u64, image_base: u64) -> Option<u32> {
    if va == 0 {
        return None;
    }
    let rva = if va >= image_base { va - image_base } else { va };
    u32::try_from(rva).ok()
}

fn load_config_dir(opt: &[u8]) -> Option<(u32, u32)> {
    if opt.len() < 200 {
        return None;
    }
    let count = u32::from_le_bytes(opt[108..112].try_into().ok()?) as usize;
    if count <= 10 {
        return None;
    }
    let rva = u32::from_le_bytes(opt[192..196].try_into().ok()?);
    let size = u32::from_le_bytes(opt[196..200].try_into().ok()?);
    if rva == 0 || size < 4 {
        return None;
    }
    Some((rva, size))
}

fn read_span(data: &[u8], sections: &[PeSec], header_span: u32, rva: u32, len: usize) -> Result<Vec<u8>, String> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let len_u = u32::try_from(len).map_err(|_| "truncated executable metadata")?;
    let end = rva.checked_add(len_u).ok_or("truncated executable metadata")?;
    if header_span > 0 && rva < header_span && end <= header_span {
        let off = rva as usize;
        let end = off.checked_add(len).ok_or("truncated executable metadata")?;
        return data.get(off..end).map(|s| s.to_vec()).ok_or_else(|| "truncated executable metadata".into());
    }
    for section in sections {
        let raw_end = section.rva.checked_add(section.raw).ok_or("truncated executable metadata")?;
        if rva >= section.rva && end <= raw_end {
            let delta = (rva - section.rva) as usize;
            let off = (section.raw_ptr as usize).checked_add(delta).ok_or("truncated executable metadata")?;
            let end = off.checked_add(len).ok_or("truncated executable metadata")?;
            return data.get(off..end).map(|s| s.to_vec()).ok_or_else(|| "truncated executable metadata".into());
        }
    }
    Err("truncated executable metadata".into())
}

fn apply_fixups(buf: &mut [u8], base_rva: u32, fixups: &[Fixup]) -> Result<(), String> {
    let Some(end_rva) = base_rva.checked_add(buf.len() as u32) else {
        return Err("section address overflow".into());
    };
    for fix in fixups {
        let width = fix.width as u32;
        let Some(fix_end) = fix.rva.checked_add(width) else {
            return Err("truncated executable metadata".into());
        };
        if fix_end <= base_rva || fix.rva >= end_rva {
            continue;
        }
        if fix.rva < base_rva || fix_end > end_rva {
            return Err("truncated executable metadata".into());
        }
        let start = (fix.rva - base_rva) as usize;
        let n = fix.width as usize;
        match fix.kind {
            0 => buf[start..start + n].fill(0),
            1 => buf[start..start + n].copy_from_slice(&fix.bytes[..n]),
            2 => {
                let mut cur = 0u64;
                for (i, byte) in buf[start..start + n].iter().enumerate() {
                    cur |= u64::from(*byte) << (8 * i);
                }
                let delta = match n {
                    1 => fix.bytes[0] as i8 as i64,
                    2 => i16::from_le_bytes(fix.bytes[..2].try_into().unwrap()) as i64,
                    4 => i32::from_le_bytes(fix.bytes[..4].try_into().unwrap()) as i64,
                    _ => i64::from_le_bytes(fix.bytes),
                };
                let next = (cur as i64).wrapping_add(delta) as u64;
                for (i, byte) in buf[start..start + n].iter_mut().enumerate() {
                    *byte = (next >> (8 * i)) as u8;
                }
            }
            _ => return Err("truncated executable metadata".into()),
        }
    }
    Ok(())
}

fn parse_arm64x_fixups(payload: &[u8], fixups: &mut Vec<Fixup>) -> Result<(), String> {
    let mut at = 0usize;
    while at + 8 <= payload.len() {
        let page = u32::from_le_bytes(payload[at..at + 4].try_into().unwrap());
        let block = u32::from_le_bytes(payload[at + 4..at + 8].try_into().unwrap());
        if block < 8 {
            return Err("truncated executable metadata".into());
        }
        let block_end = at.checked_add(block as usize).ok_or("truncated executable metadata")?;
        if block_end > payload.len() {
            return Err("truncated executable metadata".into());
        }
        let mut cur = at + 8;
        while cur + 2 <= block_end {
            if fixups.len() >= 1_000_000 {
                return Err("executable metadata exceeds the image limit".into());
            }
            let entry = u16::from_le_bytes(payload[cur..cur + 2].try_into().unwrap());
            cur += 2;
            let offset = entry & 0x0FFF;
            let kind = ((entry >> 12) & 3) as u8;
            let width = 1u8 << ((entry >> 14) & 3);
            let rva = page.checked_add(u32::from(offset)).ok_or("truncated executable metadata")?;
            let mut bytes = [0u8; 8];
            if kind == 1 || kind == 2 {
                let n = width as usize;
                if cur.checked_add(n).map(|end| end > block_end).unwrap_or(true) {
                    return Err("truncated executable metadata".into());
                }
                bytes[..n].copy_from_slice(&payload[cur..cur + n]);
                cur += n;
            } else if kind != 0 {
                return Err("truncated executable metadata".into());
            }
            fixups.push(Fixup { rva, kind, width, bytes });
        }
        if block_end - cur >= 2 {
            return Err("truncated executable metadata".into());
        }
        at = block_end;
    }
    Ok(())
}

fn parse_reloc_table(data: &[u8], sections: &[PeSec], header_span: u32, rva: u32, fixups: &mut Vec<Fixup>) -> Result<bool, String> {
    let header = match read_span(data, sections, header_span, rva, 8) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(false),
    };
    let version = u32::from_le_bytes(header[0..4].try_into().unwrap());
    let size = u32::from_le_bytes(header[4..8].try_into().unwrap());
    if version != 1 || size < 8 || size > 16 * 1024 * 1024 {
        return Ok(false);
    }
    let table = match read_span(data, sections, header_span, rva, size as usize) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(false),
    };
    let mut at = 8usize;
    let mut saw = false;
    while at + 12 <= table.len() {
        let symbol = u64::from_le_bytes(table[at..at + 8].try_into().unwrap());
        let reloc_size = u32::from_le_bytes(table[at + 8..at + 12].try_into().unwrap()) as usize;
        let payload_at = at + 12;
        let Some(payload_end) = payload_at.checked_add(reloc_size) else {
            if symbol == 6 {
                return Err("truncated executable metadata".into());
            }
            break;
        };
        if payload_end > table.len() {
            if symbol == 6 {
                return Err("truncated executable metadata".into());
            }
            break;
        }
        if symbol == 6 {
            parse_arm64x_fixups(&table[payload_at..payload_end], fixups)?;
            saw = true;
        }
        at = payload_end;
    }
    Ok(saw)
}

fn read_code_map(data: &[u8], sections: &[PeSec], header_span: u32, rva: u32) -> Result<Option<Vec<CodeRange>>, String> {
    let meta = match read_span(data, sections, header_span, rva, 12) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    let version = u32::from_le_bytes(meta[0..4].try_into().unwrap());
    let map_rva = u32::from_le_bytes(meta[4..8].try_into().unwrap());
    let count = u32::from_le_bytes(meta[8..12].try_into().unwrap());
    if version != 1 && version != 2 {
        return Ok(None);
    }
    if count == 0 {
        return Ok(None);
    }
    if count > 1_000_000 {
        return Err("executable metadata exceeds the image limit".into());
    }
    let nbytes = (count as usize).checked_mul(8).ok_or("executable metadata exceeds the image limit")?;
    let raw = read_span(data, sections, header_span, map_rva, nbytes)?;
    let mut ranges = Vec::with_capacity(count as usize);
    for index in 0..count as usize {
        let at = index * 8;
        let word = u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
        let len = u32::from_le_bytes(raw[at + 4..at + 8].try_into().unwrap());
        if len > 0 && word.checked_add(len).is_none() {
            return Err("truncated executable metadata".into());
        }
        ranges.push(CodeRange { rva: word & !3, len, kind: (word & 3) as u8 });
    }
    Ok(Some(ranges))
}

fn copy_exec_view(data: &[u8], sections: &[PeSec], image_base: u64, use_alt: bool, fixups: &[Fixup]) -> Result<Vec<CodeSection>, String> {
    let mut out = Vec::new();
    let mut copied = 0u64;
    for section in sections {
        if section.chars & 0x2000_0000 == 0 {
            continue;
        }
        let mapped = (section.virt as usize).min(section.raw as usize);
        if mapped == 0 {
            continue;
        }
        let mut bytes = copy_bounded(data, section.raw_ptr as usize, mapped, &mut copied)?;
        if bytes.is_empty() {
            continue;
        }
        if use_alt {
            apply_fixups(&mut bytes, section.rva, fixups)?;
        }
        let address = section_address(image_base, section.rva as u64, bytes.len() as u64)?;
        out.push(CodeSection { address, bytes });
    }
    Ok(out)
}

fn hybrid_image(
    data: &[u8],
    machine_field: u16,
    image_base: u64,
    header_span: u32,
    opt: &[u8],
    sections: &[PeSec],
    e_lfanew: usize,
) -> Result<Option<CodeImage>, String> {
    if opt.len() < 2 || u16_at(opt, 0)? != 0x20B {
        return Ok(None);
    }
    let Some((dir_rva, dir_size)) = load_config_dir(opt) else {
        return Ok(None);
    };
    let lc = match read_span(data, sections, header_span, dir_rva, (dir_size as usize).min(0x200)) {
        Ok(bytes) if bytes.len() >= 4 => bytes,
        _ => return Ok(None),
    };
    let lc_size = (u32::from_le_bytes(lc[0..4].try_into().unwrap()) as usize).min(lc.len());
    let mut fixups = Vec::new();
    let mut saw_symbol = false;
    if lc_size >= 0xC8 {
        let va = u64::from_le_bytes(lc[0xC0..0xC8].try_into().unwrap());
        if let Some(rva) = va_to_rva(va, image_base) {
            saw_symbol = parse_reloc_table(data, sections, header_span, rva, &mut fixups)?;
        }
    }
    if !saw_symbol && lc_size >= 0xE6 {
        let off = u32::from_le_bytes(lc[0xE0..0xE4].try_into().unwrap());
        let sec = u16::from_le_bytes(lc[0xE4..0xE6].try_into().unwrap());
        if sec > 0 {
            if let Some(section) = sections.get(sec as usize - 1) {
                if let Some(rva) = section.rva.checked_add(off) {
                    saw_symbol = parse_reloc_table(data, sections, header_span, rva, &mut fixups)?;
                }
            }
        }
    }
    let mut ranges = None;
    if lc_size >= 0xD0 {
        let chpe = u64::from_le_bytes(lc[0xC8..0xD0].try_into().unwrap());
        if let Some(rva) = va_to_rva(chpe, image_base) {
            ranges = read_code_map(data, sections, header_span, rva)?;
        }
    }
    if !saw_symbol && ranges.is_none() {
        return Ok(None);
    }
    let machine_rva = u32::try_from(e_lfanew).map_err(|_| "truncated executable header")?.checked_add(4).ok_or("truncated executable header")?;
    let mut machine_bytes = read_span(data, sections, header_span, machine_rva, 2).unwrap_or_else(|_| machine_field.to_le_bytes().to_vec());
    apply_fixups(&mut machine_bytes, machine_rva, &fixups)?;
    let alt = if machine_bytes.len() >= 2 {
        u16::from_le_bytes([machine_bytes[0], machine_bytes[1]])
    } else {
        machine_field
    };
    let disk_x86 = is_x86_machine(machine_field);
    let alt_x86 = is_x86_machine(alt);
    let map_has_x86 = ranges.as_ref().is_some_and(|items| items.iter().any(|item| item.kind == 2 && item.len > 0));
    let use_alt = alt_x86 && !disk_x86;
    let machine = if disk_x86 {
        machine_enum(machine_field)?
    } else if alt_x86 {
        machine_enum(alt)?
    } else if map_has_x86 {
        Machine::Bits64
    } else {
        return Err("image has no x86 code view".into());
    };
    let mut copied = 0u64;
    let image_sections = if let Some(items) = ranges {
        let mut out = Vec::new();
        let mut kept = 0u32;
        for range in items {
            if range.kind != 2 || range.len == 0 {
                continue;
            }
            kept += 1;
            let mut bytes = read_span(data, sections, header_span, range.rva, range.len as usize)?;
            if use_alt {
                apply_fixups(&mut bytes, range.rva, &fixups)?;
            }
            reserve_image(&mut copied, bytes.len())?;
            let address = section_address(image_base, u64::from(range.rva), bytes.len() as u64)?;
            out.push(CodeSection { address, bytes });
        }
        if kept == 0 || out.is_empty() {
            return Err("image has no x86 code view".into());
        }
        out
    } else {
        copy_exec_view(data, sections, image_base, use_alt, &fixups)?
    };
    Ok(Some(CodeImage { machine, image_base, sections: image_sections }))
}

fn load_pe(path: &str, data: &[u8]) -> Result<CodeImage, String> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return Err(format!("{path}: not a portable executable"));
    }
    let e_lfanew = u32_at(data, 0x3C)? as usize;
    let pe = data.get(e_lfanew..).ok_or("truncated executable header")?;
    if pe.len() < 24 || &pe[0..4] != b"PE\0\0" {
        return Err(format!("{path}: missing executable signature"));
    }
    let machine_field = u16_at(pe, 4)?;
    let nsec = u16_at(pe, 6)? as usize;
    let opt_size = u16_at(pe, 20)? as usize;
    let opt_end = 24usize.checked_add(opt_size).ok_or("truncated optional header")?;
    let opt = pe.get(24..opt_end).ok_or("truncated optional header")?;
    let image_base = match u16_at(opt, 0)? {
        0x10B => {
            if opt.len() < 32 {
                return Err("truncated optional header".into());
            }
            u32_at(opt, 28)? as u64
        }
        0x20B => {
            if opt.len() < 32 {
                return Err("truncated optional header".into());
            }
            u64_at(opt, 24)?
        }
        _ => return Err(format!("{path}: unknown optional header")),
    };
    let size_of_headers = if opt.len() >= 64 { u32_at(opt, 60)? } else { 0 };
    let table = e_lfanew.checked_add(opt_end).ok_or("truncated section table")?;
    let mut pe_sections = Vec::new();
    for i in 0..nsec {
        let step = i.checked_mul(40).ok_or("truncated section table")?;
        let off = table.checked_add(step).ok_or("truncated section table")?;
        let s = data.get(off..off.checked_add(40).ok_or("truncated section table")?).ok_or("truncated section table")?;
        pe_sections.push(PeSec {
            virt: u32_at(s, 8)?,
            rva: u32_at(s, 12)?,
            raw: u32_at(s, 16)?,
            raw_ptr: u32_at(s, 20)?,
            chars: u32_at(s, 36)?,
        });
    }
    let header_span = if size_of_headers > 0 {
        size_of_headers
    } else {
        pe_sections.iter().map(|section| section.raw_ptr).min().unwrap_or(0)
    };
    if let Some(image) = hybrid_image(data, machine_field, image_base, header_span, opt, &pe_sections, e_lfanew)? {
        return Ok(image);
    }
    let machine = match machine_field {
        0x14C => Machine::Bits32,
        0x8664 => Machine::Bits64,
        other => return Err(format!("{path}: machine {other:#x} is not x86")),
    };
    let sections = copy_exec_view(data, &pe_sections, image_base, false, &[])?;
    Ok(CodeImage { machine, image_base, sections })
}

fn load_elf_segments(data: &[u8], class64: bool, copied: &mut u64) -> Result<Vec<CodeSection>, String> {
    let (e_phoff, e_phentsize, e_phnum) = if class64 {
        (
            usize::try_from(u64_at(data, 32)?).map_err(|_| "program header exceeds the file".to_string())?,
            u16_at(data, 54)? as usize,
            u16_at(data, 56)? as usize,
        )
    } else {
        (u32_at(data, 28)? as usize, u16_at(data, 42)? as usize, u16_at(data, 44)? as usize)
    };
    if e_phnum == 0 {
        return Ok(Vec::new());
    }
    let need = if class64 { 56 } else { 32 };
    if e_phentsize < need {
        return Err("truncated program header".into());
    }
    let mut out = Vec::new();
    for i in 0..e_phnum {
        let step = i.checked_mul(e_phentsize).ok_or("program header exceeds the file")?;
        let off = e_phoff.checked_add(step).ok_or("program header exceeds the file")?;
        let end = off.checked_add(e_phentsize).ok_or("program header exceeds the file")?;
        let ph = data.get(off..end).ok_or("truncated program header")?;
        let (kind, flags, file_off, vaddr, filesz, memsz) = if class64 {
            (
                u32_at(ph, 0)?,
                u32_at(ph, 4)?,
                usize::try_from(u64_at(ph, 8)?).map_err(|_| "segment offset exceeds the file".to_string())?,
                u64_at(ph, 16)?,
                u64_at(ph, 32)?,
                u64_at(ph, 40)?,
            )
        } else {
            (
                u32_at(ph, 0)?,
                u32_at(ph, 24)?,
                usize::try_from(u32_at(ph, 4)?).map_err(|_| "segment offset exceeds the file".to_string())?,
                u64::from(u32_at(ph, 8)?),
                u64::from(u32_at(ph, 16)?),
                u64::from(u32_at(ph, 20)?),
            )
        };
        if kind != 1 {
            continue;
        }
        if memsz < filesz {
            return Err("program header file size exceeds memory size".into());
        }
        if flags & 1 == 0 || filesz == 0 {
            continue;
        }
        let filesz = usize::try_from(filesz).map_err(|_| "segment size exceeds the file".to_string())?;
        let bytes = copy_bounded(data, file_off, filesz, copied)?;
        if bytes.is_empty() {
            continue;
        }
        let address = section_address(0, vaddr, bytes.len() as u64)?;
        out.push(CodeSection { address, bytes });
    }
    Ok(out)
}

fn load_elf(path: &str, data: &[u8]) -> Result<CodeImage, String> {
    if data.len() < 16 || (data[4] != 1 && data[4] != 2) || data[5] != 1 {
        return Err(format!("{path}: unsupported object file"));
    }
    let class64 = data[4] == 2;
    if data.len() < if class64 { 64 } else { 52 } {
        return Err(format!("{path}: unsupported object file"));
    }
    let emachine = u16_at(data, 18)?;
    let machine = match emachine {
        3 => Machine::Bits32,
        62 => Machine::Bits64,
        other => return Err(format!("{path}: machine {other:#x} is not x86")),
    };
    if !matches!((data[4], emachine), (1, 3) | (2, 62) | (1, 62)) {
        return Err(format!("{path}: elf class does not match machine {emachine:#x}"));
    }
    let (e_shoff, e_shentsize, e_shnum) = if class64 {
        (usize::try_from(u64_at(data, 40)?).map_err(|_| "section table exceeds the file".to_string())?, u16_at(data, 58)? as usize, u16_at(data, 60)? as usize)
    } else {
        (u32_at(data, 32)? as usize, u16_at(data, 46)? as usize, u16_at(data, 48)? as usize)
    };
    let need = if class64 { 40 } else { 24 };
    if e_shnum > 0 && e_shentsize < need {
        return Err("truncated section header".into());
    }
    let mut sections = Vec::new();
    let mut copied = 0u64;
    for i in 0..e_shnum {
        let step = i.checked_mul(e_shentsize).ok_or("section table exceeds the file")?;
        let off = e_shoff.checked_add(step).ok_or("section table exceeds the file")?;
        let end = off.checked_add(e_shentsize).ok_or("section table exceeds the file")?;
        let s = data.get(off..end).ok_or("truncated section header")?;
        let (addr, file_off, size, flags) = if class64 {
            (u64_at(s, 16)?, usize::try_from(u64_at(s, 24)?).map_err(|_| "section offset exceeds the file".to_string())?, usize::try_from(u64_at(s, 32)?).map_err(|_| "section size exceeds the file".to_string())?, u64_at(s, 8)?)
        } else {
            (u32_at(s, 12)? as u64, u32_at(s, 16)? as usize, u32_at(s, 20)? as usize, u32_at(s, 8)? as u64)
        };
        if flags & 4 == 0 || size == 0 {
            continue;
        }
        let bytes = copy_bounded(data, file_off, size, &mut copied)?;
        if bytes.is_empty() {
            continue;
        }
        let address = section_address(0, addr, bytes.len() as u64)?;
        sections.push(CodeSection { address, bytes });
    }
    if sections.is_empty() {
        sections = load_elf_segments(data, class64, &mut copied)?;
    }
    Ok(CodeImage { machine, image_base: 0, sections })
}

static SESSION_DOCUMENT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn bind_session_document(path: Option<String>) {
    let mut slot = SESSION_DOCUMENT.lock().unwrap_or_else(|poison| poison.into_inner());
    *slot = path.filter(|value| !value.is_empty());
}

fn bound_session_document() -> Result<String, String> {
    SESSION_DOCUMENT.lock().unwrap_or_else(|poison| poison.into_inner()).clone().ok_or_else(|| "No session document is open".into())
}

fn inspect(args: &crate::Json) -> Result<crate::Json, String> {
    let address = text_field(args, "address")?;
    let origin = parse_address(address)?;
    if let Some(hex) = optional_text(args, "bytes")? {
        let bytes = parse_hex(&hex)?;
        let machine = match optional_text(args, "mode")? {
            Some("16") => Machine::Bits16,
            Some("32") => Machine::Bits32,
            Some("64") | None => Machine::Bits64,
            Some(other) => return Err(format!("mode {other} is not 16, 32, or 64")),
        };
        let insn = decode(&bytes, machine, origin)?;
        return Ok(envelope(address, machine, &insn, &bytes[..insn.length]));
    }
    let document = match optional_text(args, "document")? {
        Some(path) if !path.is_empty() => path.to_string(),
        Some(_) => return Err("document is empty".into()),
        None => bound_session_document()?,
    };
    let image = load_executable(&document)?;
    let located = locate(&image, origin);
    let Some((section_addr, offset, section_bytes)) = located else {
        return Ok(outside(address, image.machine));
    };
    if section_bytes.is_empty() || offset >= section_bytes.len() {
        return Ok(outside(address, image.machine));
    }
    match list_address(section_bytes, image.machine, section_addr, offset)? {
        Listed::Start(insn) => {
            let end = offset.checked_add(insn.length).ok_or("instruction length overflow")?;
            let bytes = section_bytes.get(offset..end).ok_or("truncated instruction")?;
            Ok(envelope(address, image.machine, &insn, bytes))
        }
        Listed::Interior { insn, start, bytes } => Ok(unlisted_inside(address, image.machine, start, &insn, &bytes)),
        Listed::Absent { reason } => Ok(unlisted_gap(address, image.machine, reason)),
    }
}

fn locate<'a>(image: &'a CodeImage, address: u64) -> Option<(u64, usize, &'a [u8])> {
    for section in &image.sections {
        let start = section.address;
        let Some(end) = start.checked_add(section.bytes.len() as u64) else {
            continue;
        };
        if address >= start && address < end {
            let delta = usize::try_from(address - start).ok()?;
            if delta >= section.bytes.len() {
                continue;
            }
            return Some((start, delta, section.bytes.as_slice()));
        }
    }
    None
}

enum Listed {
    Start(Insn),
    Interior { insn: Insn, start: u64, bytes: Vec<u8> },
    Absent { reason: &'static str },
}

const LISTING_BYTE_BUDGET: usize = 1 << 20;
const LISTING_DEADLINE_MS: u64 = 250;

fn list_address(bytes: &[u8], machine: Machine, base: u64, query: usize) -> Result<Listed, String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(LISTING_DEADLINE_MS);
    let mut at = 0usize;
    let mut scanned = 0usize;
    while at <= query && at < bytes.len() {
        if scanned >= LISTING_BYTE_BUDGET || std::time::Instant::now() >= deadline {
            return Ok(Listed::Absent { reason: "listing budget exhausted before the address; bytes were not decoded" });
        }
        let origin = base.checked_add(at as u64).ok_or("section address overflow")?;
        let step = match decode(&bytes[at..], machine, origin) {
            Ok(insn) if insn.length > 0 => {
                let end = at.checked_add(insn.length).ok_or("instruction length overflow")?;
                if at == query {
                    return Ok(Listed::Start(insn));
                }
                if query < end {
                    let raw = bytes.get(at..end).ok_or("truncated instruction")?.to_vec();
                    return Ok(Listed::Interior { insn, start: origin, bytes: raw });
                }
                insn.length
            }
            _ => 1,
        };
        scanned = scanned.checked_add(step).ok_or("listing budget overflow")?;
        at = at.checked_add(step).ok_or("listing offset overflow")?;
    }
    Ok(Listed::Absent { reason: "address is not a listed instruction and was not decoded" })
}

fn text_field<'a>(args: &'a crate::Json, key: &str) -> Result<&'a str, String> {
    match args {
        crate::Json::Obj(map) => match map.get(key) {
            Some(crate::Json::Str(s)) if !s.is_empty() => Ok(s),
            Some(_) => Err(format!("{key} must be text")),
            None => Err(format!("Missing {key}")),
        },
        _ => Err("Expected object".into()),
    }
}

fn optional_text<'a>(args: &'a crate::Json, key: &str) -> Result<Option<&'a str>, String> {
    match args {
        crate::Json::Obj(map) => match map.get(key) {
            None | Some(crate::Json::Null) => Ok(None),
            Some(crate::Json::Str(s)) => Ok(Some(s)),
            Some(_) => Err(format!("{key} must be text")),
        },
        _ => Err("Expected object".into()),
    }
}

fn parse_address(text: &str) -> Result<u64, String> {
    let t = text.trim();
    let (body, base) = if let Some(rest) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        (rest, 16)
    } else if t.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F')) {
        (t, 16)
    } else {
        (t, 10)
    };
    u64::from_str_radix(body, base).map_err(|_| format!("invalid address {text}"))
}

const INSTRUCTION_WINDOW: usize = 15;
const DIRECT_TEXT_LIMIT: usize = 80;

fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    if text.len() > DIRECT_TEXT_LIMIT {
        return Err(format!("byte string exceeds the {INSTRUCTION_WINDOW} byte instruction window"));
    }
    let raw = text.as_bytes();
    let mut i = 0;
    while i < raw.len() && raw[i].is_ascii_whitespace() {
        i += 1;
    }
    if i + 1 < raw.len() && raw[i] == b'0' && (raw[i + 1] == b'x' || raw[i + 1] == b'X') {
        i += 2;
    }
    let mut out = Vec::with_capacity(INSTRUCTION_WINDOW);
    let mut high = None;
    while i < raw.len() {
        let c = raw[i];
        i += 1;
        if c.is_ascii_whitespace() {
            continue;
        }
        let nibble = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return Err("invalid byte string".into()),
        };
        match high {
            None => high = Some(nibble),
            Some(h) => {
                if out.len() == INSTRUCTION_WINDOW {
                    return Err(format!("byte string exceeds the {INSTRUCTION_WINDOW} byte instruction window"));
                }
                out.push((h << 4) | nibble);
                high = None;
            }
        }
    }
    if high.is_some() {
        return Err("byte string has an odd length".into());
    }
    Ok(out)
}

fn envelope(address: &str, machine: Machine, insn: &Insn, bytes: &[u8]) -> crate::Json {
    let (kind, conditional, computed, dest) = match &insn.flow {
        Flow::Call { indirect, target } => ("call", false, *indirect, *target),
        Flow::Jump { indirect, conditional, target } => ("jump", *conditional, *indirect, *target),
        Flow::Return => ("return", false, false, None),
        Flow::Terminal => ("terminal", false, false, None),
        Flow::Fallthrough => ("fallthrough", false, false, None),
    };
    let mut references = Vec::new();
    if let Some(target) = dest {
        references.push(reference(&hex_u(target), kind == "call", kind == "jump", computed, 0));
    }
    let arch = if machine == Machine::Bits64 { "x86-64" } else { "x86" };
    let mode = match machine {
        Machine::Bits16 => "16",
        Machine::Bits32 => "32",
        Machine::Bits64 => "64",
    };
    let normalized = obj(vec![
        ("address", js(address)),
        ("status", js("decoded")),
        ("procedure", crate::Json::Null),
        ("architecture", js(arch)),
        ("mode", js(mode)),
        ("bytes", js(&hex_bytes(bytes))),
        ("length", jn(insn.length as u64)),
        ("mnemonic", js(&insn.mnemonic)),
        ("raw_disassembly", js(&insn.text)),
        ("operands", crate::Json::Arr(insn.operands.iter().map(operand_json).collect())),
        ("flow", obj(vec![
            ("kind", js(kind)),
            ("conditional", jb(conditional)),
            ("computed", jb(computed)),
            ("direct_destinations", crate::Json::Arr(dest.into_iter().map(|t| js(&hex_u(t))).collect())),
            ("classification_evidence", crate::Json::Arr(vec![obj(vec![("source", js("opcode")), ("value", js(&insn.mnemonic))])])),
        ])),
        ("references", crate::Json::Arr(references)),
        ("incoming_references", crate::Json::Null),
        ("limitations", crate::Json::Arr(vec![
            js("Incoming references are not computed by a single-instruction decode."),
            js("Memory operand decomposition beyond the encoded address form is not claimed."),
            js("No containing procedure is known from this decode."),
        ])),
    ]);
    obj(vec![
        ("operation", js("inspect_native_instruction")),
        ("normalized_result", normalized),
        ("limitations", crate::Json::Arr(vec![js("The observation identifies the decoded instruction. A content digest is minted by the session layer.")])),
    ])
}

fn outside(address: &str, machine: Machine) -> crate::Json {
    let arch = if machine == Machine::Bits64 { "x86-64" } else { "x86" };
    let mode = match machine {
        Machine::Bits16 => "16",
        Machine::Bits32 => "32",
        Machine::Bits64 => "64",
    };
    let normalized = obj(vec![
        ("address", js(address)),
        ("status", js("outside-memory")),
        ("procedure", crate::Json::Null),
        ("architecture", js(arch)),
        ("mode", js(mode)),
        ("bytes", crate::Json::Null),
        ("length", crate::Json::Null),
        ("mnemonic", crate::Json::Null),
        ("raw_disassembly", crate::Json::Null),
        ("operands", crate::Json::Arr(Vec::new())),
        ("flow", obj(vec![
            ("kind", js("unavailable")),
            ("conditional", jb(false)),
            ("computed", jb(false)),
            ("direct_destinations", crate::Json::Arr(Vec::new())),
        ])),
        ("references", crate::Json::Arr(Vec::new())),
        ("incoming_references", crate::Json::Null),
        ("limitations", crate::Json::Arr(vec![js("Address is outside the executable image.")])),
    ]);
    obj(vec![("operation", js("inspect_native_instruction")), ("normalized_result", normalized), ("limitations", crate::Json::Arr(Vec::new()))])
}

fn machine_names(machine: Machine) -> (&'static str, &'static str) {
    let arch = if machine == Machine::Bits64 { "x86-64" } else { "x86" };
    let mode = match machine {
        Machine::Bits16 => "16",
        Machine::Bits32 => "32",
        Machine::Bits64 => "64",
    };
    (arch, mode)
}

fn listed_object(start: u64, insn: &Insn, bytes: &[u8]) -> crate::Json {
    obj(vec![
        ("address", js(&hex_u(start))),
        ("status", js("decoded")),
        ("bytes", js(&hex_bytes(bytes))),
        ("length", jn(insn.length as u64)),
        ("mnemonic", js(&insn.mnemonic)),
        ("raw_disassembly", js(&insn.text)),
    ])
}

fn unlisted_inside(address: &str, machine: Machine, start: u64, insn: &Insn, bytes: &[u8]) -> crate::Json {
    unlisted_result(
        address,
        machine,
        "unlisted address falls inside a listed instruction and was not decoded",
        Some(listed_object(start, insn, bytes)),
    )
}

fn unlisted_gap(address: &str, machine: Machine, reason: &str) -> crate::Json {
    unlisted_result(address, machine, reason, None)
}

fn unlisted_result(address: &str, machine: Machine, reason: &str, containing: Option<crate::Json>) -> crate::Json {
    let (arch, mode) = machine_names(machine);
    let normalized = obj(vec![
        ("address", js(address)),
        ("status", js("partial")),
        ("reason", js(reason)),
        ("procedure", crate::Json::Null),
        ("architecture", js(arch)),
        ("mode", js(mode)),
        ("bytes", crate::Json::Null),
        ("length", crate::Json::Null),
        ("mnemonic", crate::Json::Null),
        ("raw_disassembly", crate::Json::Null),
        ("operands", crate::Json::Arr(Vec::new())),
        ("containing", containing.unwrap_or(crate::Json::Null)),
        ("flow", obj(vec![
            ("kind", js("unavailable")),
            ("conditional", jb(false)),
            ("computed", jb(false)),
            ("direct_destinations", crate::Json::Arr(Vec::new())),
        ])),
        ("references", crate::Json::Arr(Vec::new())),
        ("incoming_references", crate::Json::Null),
        ("limitations", crate::Json::Arr(vec![js("The query address is preserved. Unlisted memory is not decoded.")])),
    ]);
    obj(vec![
        ("operation", js("inspect_native_instruction")),
        ("normalized_result", normalized),
        ("limitations", crate::Json::Arr(vec![js("Unlisted memory is not decoded; a containing listed instruction is reported when the address falls inside one.")])),
    ])
}

fn reference(target: &str, call: bool, jump: bool, indirect: bool, index: u64) -> crate::Json {
    obj(vec![
        ("target_address", js(target)),
        ("type", js(if call || jump { "code" } else { "data" })),
        ("call", jb(call)),
        ("jump", jb(jump)),
        ("indirect", jb(indirect)),
        ("computed", jb(indirect)),
        ("operand_index", jn(index)),
    ])
}

fn operand_json(op: &Operand) -> crate::Json {
    let provider = match op.kind {
        OperandKind::Register => 1,
        OperandKind::Memory => 2,
        OperandKind::Immediate => 3,
        OperandKind::Relative => 4,
    };
    obj(vec![
        ("index", jn(op.index as u64)),
        ("raw", js(&op.raw)),
        ("provider_type", jn(provider)),
        ("components", crate::Json::Arr(op.components.iter().map(component_json).collect())),
        ("memory_addressing", js("unavailable")),
    ])
}

fn component_json(c: &Component) -> crate::Json {
    obj(vec![
        ("kind", js(c.kind)),
        ("text", js(&c.text)),
        ("value", c.value.as_ref().map(|v| js(v)).unwrap_or(crate::Json::Null)),
        ("bit_width", c.bit_width.map(|n| jn(n as u64)).unwrap_or(crate::Json::Null)),
    ])
}

fn obj(fields: Vec<(&str, crate::Json)>) -> crate::Json {
    crate::Json::Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn js(s: &str) -> crate::Json {
    crate::Json::Str(s.into())
}

fn jn(n: u64) -> crate::Json {
    crate::Json::Num(n.to_string())
}

fn jb(v: bool) -> crate::Json {
    crate::Json::Bool(v)
}
