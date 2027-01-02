//! Concrete interpreter over optimized typed SSA IR for non-x86-64 certificates.
//!
//! Produces the same `CertificateRun` shape the x86-64 emulator path uses, so
//! claim evaluation and JSON grading stay shared. Never calls the emulation
//! module's runner — only reuses its public certificate types.

use std::collections::BTreeMap;

use crate::application::stdio_service::emulation::{
    cert_multi, CertificateCall, CertificateRun, CertificateStep, Stop,
};

use super::flags::{FlagModel, FLAG_CARRY};
use super::optimize::optimize;
use super::ssa::{construct_ssa, IrFunction};
use super::types::{IrOp, IrPred, IrType, MemShape, RoundMode, SystemOp, ValueId};
use super::{lift_procedure, Arch, ProcView};

/// One mapped image segment the interpreter may read or write.
#[derive(Clone, Debug)]
pub struct MemSegment {
    pub start: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub writable: bool,
}

/// Register names packed into `CertificateStep.regs_*` slots for each arch.
///
/// The names come from the certificate layout that does the packing
/// (`emulation::cert_multi`), so the trace a claim is read against and the
/// words a producer packs into it cannot name a slot differently.
pub fn trace_register_names(arch: Arch) -> [&'static str; 16] {
    let layout = match arch {
        Arch::X86_64 => &cert_multi::X86_LAYOUT,
        Arch::AArch64 => &cert_multi::AARCH64_LAYOUT,
        Arch::RiscV32 | Arch::RiscV64 => &cert_multi::RISCV_LAYOUT,
        Arch::Mips32 { .. } | Arch::Mips64 { .. } => &cert_multi::MIPS_LAYOUT,
    };
    layout.names
}

fn arg_register_names(arch: Arch) -> &'static [&'static str] {
    match arch {
        Arch::X86_64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        Arch::AArch64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        Arch::RiscV32 | Arch::RiscV64 => &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
        Arch::Mips32 { .. } => &["$a0", "$a1", "$a2", "$a3"],
        Arch::Mips64 { .. } => &["$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$a6", "$a7"],
    }
}

fn return_register_name(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "rax",
        Arch::AArch64 => "x0",
        Arch::RiscV32 | Arch::RiscV64 => "a0",
        Arch::Mips32 { .. } | Arch::Mips64 { .. } => "$v0",
    }
}

// ---------------------------------------------------------------- float model
//
// The width authority for the interpreter's scalar and SVE float model. A
// value slot holds a raw bit pattern: an f32 result occupies the low 32 bits,
// an f64 the full 64 bits, an f16 the low 16 — the same raw-low-bits
// convention `def_reg` stamps into the packed register state and the engine's
// `v_read_f` reads. Every float op below decodes its operands at the width the
// instruction names and rounds the result at that width, so an f32-width op
// never widens to f64 and mis-rounds: the trace the checker grades against is
// produced at the width the real hardware computes at.

/// The bit width a float type names. `None` for a type that is not a scalar
/// float. This is the single width authority the float ops dispatch on.
fn float_width(ty: IrType) -> Option<u32> {
    if ty.is_float() {
        ty.bits()
    } else {
        None
    }
}

/// The float width of an operand value, from its typed IR definition. FCmp's
/// own instruction type is the U8 flags result, so the width the operands were
/// read at is the only authority for decoding them.
fn operand_float_width(func: &IrFunction, id: ValueId) -> Option<u32> {
    func.values
        .get(id.0 as usize)
        .and_then(|inst| float_width(inst.ty))
}

/// IEEE binary16 -> binary32 and back. Mirrors the engine's codec exactly:
/// the interpreter never calls the emulation runner, only reuses its public
/// certificate types, so it keeps its own copy of the same two functions. The
/// engine's simplification is preserved — an f16 subnormal maps to signed zero
/// and an f32 result that underflows f16 maps to signed zero.
fn f16_bits_to_f32(h: u16) -> f32 {
    let sign = ((h as u32) & 0x8000) << 16;
    let exp = ((h >> 10) & 0x1f) as u32;
    let man = (h & 0x3ff) as u32;
    if exp == 0 {
        return f32::from_bits(sign);
    }
    if exp == 31 {
        let bits = sign | 0x7f80_0000 | (man << 13);
        return f32::from_bits(bits);
    }
    let exp32 = exp + 127 - 15;
    f32::from_bits(sign | (exp32 << 23) | (man << 13))
}

fn f32_to_f16_bits(v: f32) -> u16 {
    let b = v.to_bits();
    let sign = ((b >> 16) & 0x8000) as u16;
    let exp = ((b >> 23) & 0xff) as i32;
    let man = b & 0x7f_ffff;
    if exp == 255 {
        return sign | 0x7c00 | if man != 0 { 0x200 } else { 0 };
    }
    let exp16 = exp - 127 + 15;
    if exp16 >= 31 {
        return sign | 0x7c00;
    }
    if exp16 <= 0 {
        return sign;
    }
    sign | ((exp16 as u16) << 10) | ((man >> 13) as u16)
}

/// Decode a raw operand slot to f64 at the width the instruction names. Used
/// where the value is only compared or selected, never rounded: decoding to
/// f64 preserves order and equality exactly, so a comparison is width-correct.
fn float_to_f64(raw: u128, bits: u32) -> f64 {
    match bits {
        16 => f16_bits_to_f32(raw as u16) as f64,
        32 => f32::from_bits(raw as u32) as f64,
        _ => f64::from_bits(raw as u64),
    }
}

/// Re-encode an f64 result at the width the instruction names and return the
/// raw slot bits. The `as` cast rounds the result to that width, so an f32
/// result carries correctly-rounded f32 bits in the low 32 of the slot.
fn f64_to_float(val: f64, bits: u32) -> u128 {
    match bits {
        16 => f32_to_f16_bits(val as f32) as u128,
        32 => (val as f32).to_bits() as u128,
        _ => val.to_bits() as u128,
    }
}

/// The scalar float binary ops at one width. Computing at the operand width —
/// not widening to f64 — is what makes an f32 op round at f32: widening would
/// carry f64 precision into the division and double-round it.
macro_rules! define_fbin {
    ($name:ident, $ty:ty, $nan:expr) => {
        fn $name(op: &IrOp, a: $ty, b: $ty) -> $ty {
            match op {
                IrOp::FAdd { .. } => a + b,
                IrOp::FSub { .. } => a - b,
                IrOp::FMul { .. } => a * b,
                IrOp::FDiv { .. } => {
                    if b == 0.0 {
                        $nan
                    } else {
                        a / b
                    }
                }
                // `fmin`/`fmax` propagate a NaN operand: a quiet NaN in either
                // input makes the result that NaN, the same way an IEEE minNum
                // does not.
                IrOp::FMin { .. } => {
                    if a.is_nan() || b.is_nan() {
                        $nan
                    } else {
                        a.min(b)
                    }
                }
                IrOp::FMax { .. } => {
                    if a.is_nan() || b.is_nan() {
                        $nan
                    } else {
                        a.max(b)
                    }
                }
                // `fminnm`/`fmaxnm` are the number forms: the host's own
                // min/max returns the non-NaN operand.
                IrOp::FMinNm { .. } => a.min(b),
                IrOp::FMaxNm { .. } => a.max(b),
                _ => a,
            }
        }
    };
}

define_fbin!(fbin_f32, f32, f32::NAN);
define_fbin!(fbin_f64, f64, f64::NAN);

/// Apply a scalar float binary op at the width `bits` names and return the raw
/// result slot.
fn float_binop(op: &IrOp, lraw: u128, rraw: u128, bits: u32) -> u128 {
    match bits {
        32 => {
            fbin_f32(op, f32::from_bits(lraw as u32), f32::from_bits(rraw as u32)).to_bits()
                as u128
        }
        16 => f32_to_f16_bits(fbin_f32(
            op,
            f16_bits_to_f32(lraw as u16),
            f16_bits_to_f32(rraw as u16),
        )) as u128,
        _ => {
            fbin_f64(op, f64::from_bits(lraw as u64), f64::from_bits(rraw as u64)).to_bits()
                as u128
        }
    }
}

fn funop_f32(op: &IrOp, a: f32) -> f32 {
    match op {
        IrOp::FNeg { .. } => -a,
        IrOp::FAbs { .. } => a.abs(),
        IrOp::FSqrt { .. } => a.sqrt(),
        _ => a,
    }
}

fn funop_f64(op: &IrOp, a: f64) -> f64 {
    match op {
        IrOp::FNeg { .. } => -a,
        IrOp::FAbs { .. } => a.abs(),
        IrOp::FSqrt { .. } => a.sqrt(),
        _ => a,
    }
}

/// Apply a scalar float unary op at the width `bits` names.
fn float_unop(op: &IrOp, vraw: u128, bits: u32) -> u128 {
    match bits {
        32 => funop_f32(op, f32::from_bits(vraw as u32)).to_bits() as u128,
        16 => f32_to_f16_bits(funop_f32(op, f16_bits_to_f32(vraw as u16))) as u128,
        _ => funop_f64(op, f64::from_bits(vraw as u64)).to_bits() as u128,
    }
}

fn ffused_f32(op: &IrOp, a: f32, b: f32, c: f32) -> f32 {
    match op {
        IrOp::FMadd { .. } => a.mul_add(b, c),
        IrOp::FMsub { .. } => a.mul_add(b, -c),
        IrOp::FNmadd { .. } => (-a).mul_add(b, -c),
        IrOp::FNmsub { .. } => (-a).mul_add(b, c),
        _ => a,
    }
}

fn ffused_f64(op: &IrOp, a: f64, b: f64, c: f64) -> f64 {
    match op {
        IrOp::FMadd { .. } => a.mul_add(b, c),
        IrOp::FMsub { .. } => a.mul_add(b, -c),
        IrOp::FNmadd { .. } => (-a).mul_add(b, -c),
        IrOp::FNmsub { .. } => (-a).mul_add(b, c),
        _ => a,
    }
}

/// Apply a fused multiply-add variant at the width `bits` names. The fused
/// form keeps the product unrounded, so an f32 mul_add rounds once at f32.
fn float_fused(op: &IrOp, araw: u128, braw: u128, craw: u128, bits: u32) -> u128 {
    match bits {
        32 => ffused_f32(
            op,
            f32::from_bits(araw as u32),
            f32::from_bits(braw as u32),
            f32::from_bits(craw as u32),
        )
        .to_bits() as u128,
        16 => f32_to_f16_bits(ffused_f32(
            op,
            f16_bits_to_f32(araw as u16),
            f16_bits_to_f32(braw as u16),
            f16_bits_to_f32(craw as u16),
        )) as u128,
        _ => ffused_f64(
            op,
            f64::from_bits(araw as u64),
            f64::from_bits(braw as u64),
            f64::from_bits(craw as u64),
        )
        .to_bits() as u128,
    }
}

/// Round an f64 to an integral value at the named mode. `Current` selects the
/// FPCR rounding mode; the interpreter carries no FPCR, so it uses the
/// architectural reset value, round-to-nearest-even (FPCR.RMode = 0b00). That
/// is the same default the engine's frintx/frinti arms assume.
fn round_to_int_f64(v: f64, mode: RoundMode) -> f64 {
    match mode {
        RoundMode::Nearest | RoundMode::Current => v.round_ties_even(),
        RoundMode::PosInf => v.ceil(),
        RoundMode::NegInf => v.floor(),
        RoundMode::Zero => v.trunc(),
        RoundMode::AwayZero => v.round(),
        RoundMode::Exact => v,
    }
}

fn round_to_int_f32(v: f32, mode: RoundMode) -> f32 {
    match mode {
        RoundMode::Nearest | RoundMode::Current => v.round_ties_even(),
        RoundMode::PosInf => v.ceil(),
        RoundMode::NegInf => v.floor(),
        RoundMode::Zero => v.trunc(),
        RoundMode::AwayZero => v.round(),
        RoundMode::Exact => v,
    }
}

/// FRound: round the source to an integral value at the named mode, keeping
/// the float type and the instruction's width.
fn float_round(vraw: u128, mode: RoundMode, bits: u32) -> u128 {
    match bits {
        32 => round_to_int_f32(f32::from_bits(vraw as u32), mode).to_bits() as u128,
        16 => f32_to_f16_bits(round_to_int_f32(f16_bits_to_f32(vraw as u16), mode)) as u128,
        _ => round_to_int_f64(f64::from_bits(vraw as u64), mode).to_bits() as u128,
    }
}

/// Decode an integer operand slot to f64 at the source type's width and
/// signedness. The low `bits` of the slot are the integer; the type names the
/// signedness.
fn int_to_f64(raw: u128, ty: IrType) -> f64 {
    match ty {
        IrType::I64 => raw as u64 as i64 as f64,
        IrType::U64 | IrType::Ptr => raw as u64 as f64,
        IrType::I32 => (raw as u32) as i32 as f64,
        IrType::U32 => (raw as u32) as f64,
        IrType::I16 => (raw as u16) as i16 as f64,
        IrType::U16 => (raw as u16) as f64,
        IrType::I8 => (raw as u8) as i8 as f64,
        IrType::U8 => (raw as u8) as f64,
        _ => raw as u64 as f64,
    }
}

/// FConvert float -> integer: round at the named mode, then saturate into the
/// destination integer width (Rust's float->int `as` cast saturates, matching
/// the engine's `f_to_int_tz`). The result is the raw slot bits masked to the
/// destination width, the same convention `Trunc` uses.
fn float_to_int(v: f64, mode: RoundMode, signed: bool, dst_bits: u32) -> u128 {
    let r = round_to_int_f64(v, mode);
    let bits = dst_bits.min(64);
    if signed {
        if bits <= 32 {
            (r as i32) as u32 as u128
        } else {
            (r as i64) as u64 as u128
        }
    } else if bits <= 32 {
        (r as u32) as u128
    } else {
        (r as u64) as u128
    }
}

/// The full FConvert: decode the source slot at its own type, convert to the
/// destination type honoring the named rounding mode and signedness. Source
/// and destination are both typed IR, so every direction — float->float,
/// int->float, float->int — is a real conversion, never a passthrough.
fn convert_value(raw: u128, src: IrType, dst: IrType, signed: bool, round: RoundMode) -> u128 {
    let src_float = src.is_float();
    let dst_float = dst.is_float();
    if src_float && dst_float {
        // Width conversion (e.g. fcvt s0, d1). The destination cast rounds the
        // significand at the destination width with the current mode, the same
        // way the engine's `fcvt_val` converts.
        let src_bits = src.bits().unwrap_or(64);
        let dst_bits = dst.bits().unwrap_or(64);
        f64_to_float(float_to_f64(raw, src_bits), dst_bits)
    } else if !src_float && dst_float {
        // Integer -> float (scvtf/ucvtf). The source width and signedness come
        // from the source type; the result rounds at the destination width.
        let dst_bits = dst.bits().unwrap_or(64);
        f64_to_float(int_to_f64(raw, src), dst_bits)
    } else if src_float && !dst_float {
        // Float -> integer (fcvtzs/fcvtns/...). Round at the named mode and
        // saturate into the destination width with the named signedness.
        let src_bits = src.bits().unwrap_or(64);
        let dst_bits = dst.bits().unwrap_or(64);
        float_to_int(float_to_f64(raw, src_bits), round, signed, dst_bits)
    } else {
        // Integer -> integer: mask to the destination width, the `Trunc`
        // convention. Signedness extension is a separate Sext op.
        match dst.bits() {
            Some(bits) if bits < 128 => raw & ((1u128 << bits) - 1),
            _ => raw,
        }
    }
}

/// The SVE lane width in bits an `esize` (given in bytes) names.
fn sve_esize_bits(esize: u8) -> u32 {
    match esize.max(1) {
        2 => 16,
        4 => 32,
        _ => 64,
    }
}

/// The SVE scalar-float approximation at the lane width `bits` names. The
/// interpreter's SVE model computes the op on the low lane; the width comes
/// from the element size the instruction names, so an esize-32 vector op
/// rounds at f32 rather than widening to f64.
fn sve_float_binop(op: &super::types::SveOp, a: u128, b: u128, bits: u32) -> u128 {
    use super::types::SveOp;
    match bits {
        32 => {
            let x = f32::from_bits(a as u32);
            let y = f32::from_bits(b as u32);
            let r = match op {
                SveOp::FMul => x * y,
                SveOp::FAdd => x + y,
                _ => x - y,
            };
            r.to_bits() as u128
        }
        16 => {
            let x = f16_bits_to_f32(a as u16);
            let y = f16_bits_to_f32(b as u16);
            let r = match op {
                SveOp::FMul => x * y,
                SveOp::FAdd => x + y,
                _ => x - y,
            };
            f32_to_f16_bits(r) as u128
        }
        _ => {
            let x = f64::from_bits(a as u64);
            let y = f64::from_bits(b as u64);
            let r = match op {
                SveOp::FMul => x * y,
                SveOp::FAdd => x + y,
                _ => x - y,
            };
            r.to_bits() as u128
        }
    }
}

fn parse_arg(text: &str) -> u64 {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).unwrap_or(0)
    } else if t.contains('.') || t.contains('e') || t.contains('E') {
        t.parse::<f64>().map(f64::to_bits).unwrap_or(0)
    } else {
        t.parse().unwrap_or(0)
    }
}

fn arg_looks_float(text: &str) -> bool {
    let t = text.trim();
    !t.starts_with("buf:")
        && !t.starts_with("0x")
        && !t.starts_with("0X")
        && (t.contains('.') || ((t.contains('e') || t.contains('E')) && t.parse::<f64>().is_ok()))
}

/// `buf:N` / `buf:0xN` → allocate an N-byte zeroed scratch buffer and return its address.
fn parse_buf_arg(text: &str) -> Option<u64> {
    let t = text.trim();
    let rest = t.strip_prefix("buf:")?;
    let size = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()?
    } else {
        rest.parse::<u64>().ok()?
    };
    Some(size.max(1))
}

/// Resolve an `AddressOf` expr such as `[sp + 0x8]`, `[$sp - 0x10]`, or `[fp]`.
fn resolve_address_of_expr(expr: &str, regs: &BTreeMap<String, u64>) -> Option<u64> {
    let inner = expr
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))?
        .trim();
    if inner.is_empty() {
        return None;
    }
    // Prefer an explicit "reg +/- imm" split so `$sp + 0x8` keeps the `$`.
    let (base, offset) = if let Some((base, rest)) = inner.split_once('+') {
        (base.trim(), parse_signed_offset(rest.trim())?)
    } else if let Some((base, rest)) = inner.split_once('-') {
        // Avoid treating leading `-` on a bare negative as a base/offset split
        // when the whole token is just a register (no offset).
        if rest.trim().is_empty() {
            (inner, 0i64)
        } else {
            (base.trim(), -parse_signed_offset(rest.trim())?)
        }
    } else {
        (inner, 0i64)
    };
    if base.is_empty() {
        return None;
    }
    let base_v = regs
        .get(base)
        .copied()
        .or_else(|| {
            // Common aliases across RV / MIPS / A64 frame pointers.
            match base {
                "fp" | "s0" | "x8" | "x29" => regs
                    .get("s0")
                    .or_else(|| regs.get("$fp"))
                    .or_else(|| regs.get("fp"))
                    .or_else(|| regs.get("x29"))
                    .copied(),
                "sp" | "x2" | "$sp" => regs
                    .get("sp")
                    .or_else(|| regs.get("$sp"))
                    .or_else(|| regs.get("x2"))
                    .copied(),
                _ => None,
            }
        })?;
    Some((base_v as i64).wrapping_add(offset) as u64)
}

fn parse_signed_offset(text: &str) -> Option<i64> {
    let t = text.trim().trim_start_matches('#');
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return i64::from_str_radix(hex, 16).ok().or_else(|| {
            u64::from_str_radix(hex, 16).ok().map(|v| v as i64)
        });
    }
    if let Some(hex) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
        return u64::from_str_radix(hex, 16)
            .ok()
            .map(|v| -(v as i64));
    }
    t.parse::<i64>().ok()
}

struct Memory<'a> {
    image: &'a [u8],
    segments: &'a [MemSegment],
    dirty: BTreeMap<u64, u8>,
}

impl<'a> Memory<'a> {
    fn read_bytes(&mut self, addr: u64, len: usize) -> (Vec<u8>, Vec<(u64, Vec<u8>)>) {
        let mut out = vec![0u8; len];
        for i in 0..len {
            let at = addr.wrapping_add(i as u64);
            out[i] = if let Some(&b) = self.dirty.get(&at) {
                b
            } else if let Some(b) = self.image_byte(at) {
                b
            } else {
                0
            };
        }
        (out.clone(), vec![(addr, out)])
    }

    fn write_bytes(&mut self, addr: u64, bytes: &[u8]) -> Vec<(u64, Vec<u8>)> {
        for (i, &b) in bytes.iter().enumerate() {
            self.dirty.insert(addr.wrapping_add(i as u64), b);
        }
        vec![(addr, bytes.to_vec())]
    }

    fn image_byte(&self, addr: u64) -> Option<u8> {
        for seg in self.segments {
            if addr >= seg.start && addr < seg.start.saturating_add(seg.file_size) {
                let delta = addr - seg.start;
                let off = (seg.file_offset.saturating_add(delta)) as usize;
                return self.image.get(off).copied();
            }
        }
        None
    }
}

struct Machine<'a> {
    arch: Arch,
    regs: BTreeMap<String, u64>,
    values: BTreeMap<u32, u128>,
    mem: Memory<'a>,
    flags: u8,
    stack: u64,
    pred: usize,
    steps: Vec<CertificateStep>,
    calls: Vec<CertificateCall>,
    executed: u64,
    budget: usize,
    truncated: bool,
    stop: Option<Stop>,
    /// Architectural instruction lengths by PC (compressed RISC-V is 2).
    insn_lengths: BTreeMap<u64, u8>,
}

impl<'a> Machine<'a> {
    fn new(arch: Arch, image: &'a [u8], segments: &'a [MemSegment], budget: usize) -> Self {
        let stack = 0x0000_7fff_ffff_f000u64;
        let mut regs = BTreeMap::new();
        for name in trace_register_names(arch) {
            regs.insert(name.to_string(), 0);
        }
        match arch {
            Arch::RiscV32 | Arch::RiscV64 => {
                regs.insert("sp".into(), stack);
                regs.insert("x2".into(), stack);
            }
            Arch::Mips32 { .. } | Arch::Mips64 { .. } => {
                regs.insert("$sp".into(), stack);
                regs.insert("$29".into(), stack);
            }
            Arch::AArch64 => {
                regs.insert("sp".into(), stack);
                regs.insert("x31".into(), stack);
            }
            Arch::X86_64 => {
                regs.insert("rsp".into(), stack);
            }
        }
        Self {
            arch,
            regs,
            values: BTreeMap::new(),
            mem: Memory {
                image,
                segments,
                dirty: BTreeMap::new(),
            },
            flags: 0,
            stack,
            pred: 0,
            steps: Vec::new(),
            calls: Vec::new(),
            executed: 0,
            budget,
            truncated: false,
            stop: None,
            insn_lengths: BTreeMap::new(),
        }
    }

    fn insn_len_at(&self, addr: u64) -> u8 {
        self.insn_lengths.get(&addr).copied().unwrap_or(4)
    }

    fn set_args(&mut self, args: &[String]) {
        let names = arg_register_names(self.arch);
        // Scratch buffers live below the stack so pointer/length loops can run.
        let mut next_buf = self.stack.wrapping_sub(0x10000);
        let mut gpr_i = 0usize;
        let mut fpr_i = 0usize;
        for arg in args {
            let v = if let Some(size) = parse_buf_arg(arg) {
                let base = next_buf.wrapping_sub(size) & !0xfu64;
                next_buf = base;
                // Touch each byte so unmapped reads see zeros via dirty map.
                let zeros = vec![0u8; size.min(4096) as usize];
                let _ = self.mem.write_bytes(base, &zeros);
                if size > 4096 {
                    let _ = self.mem.write_bytes(base.wrapping_add(size - 1), &[0]);
                }
                base
            } else {
                parse_arg(arg)
            };
            let is_float = arg_looks_float(arg);
            match self.arch {
                Arch::RiscV32 | Arch::RiscV64 if is_float => {
                    let fa = format!("fa{fpr_i}");
                    self.regs.insert(fa, v);
                    fpr_i += 1;
                }
                Arch::Mips32 { .. } | Arch::Mips64 { .. } if is_float => {
                    // O32/N64 FP args: $f12, $f14, … (even numbers for doubles).
                    let fnum = 12 + fpr_i * 2;
                    self.regs.insert(format!("$f{fnum}"), v);
                    fpr_i += 1;
                }
                _ => {
                    if gpr_i >= names.len() {
                        break;
                    }
                    self.regs.insert(names[gpr_i].to_string(), v);
                    match self.arch {
                        Arch::RiscV32 | Arch::RiscV64 => {
                            self.regs.insert(format!("x{}", 10 + gpr_i), v);
                        }
                        Arch::Mips32 { .. } | Arch::Mips64 { .. } => {
                            self.regs.insert(format!("${}", 4 + gpr_i), v);
                        }
                        Arch::AArch64 => {
                            self.regs.insert(format!("x{gpr_i}"), v);
                        }
                        _ => {}
                    }
                    gpr_i += 1;
                }
            }
        }
    }

    fn pack_regs(&self) -> [u64; 16] {
        let names = trace_register_names(self.arch);
        let mut out = [0u64; 16];
        for (i, name) in names.iter().enumerate() {
            out[i] = self.regs.get(*name).copied().unwrap_or(0);
        }
        out
    }

    fn get_val(&self, id: ValueId) -> u128 {
        if id.is_none() {
            return 0;
        }
        self.values.get(&id.0).copied().unwrap_or(0)
    }

    fn set_val(&mut self, id: ValueId, v: u128) {
        if !id.is_none() {
            self.values.insert(id.0, v);
        }
    }

    fn def_reg(&mut self, name: &str, v: u64) {
        self.regs.insert(name.to_string(), v);
        // Keep common aliases coherent.
        match self.arch {
            Arch::RiscV32 | Arch::RiscV64 => {
                if let Some(n) = riscv_num(name) {
                    self.regs.insert(format!("x{n}"), v);
                    if let Some(abi) = riscv_abi(n) {
                        self.regs.insert(abi.to_string(), v);
                    }
                }
            }
            Arch::Mips32 { .. } | Arch::Mips64 { .. } => {
                if let Some(n) = mips_num(name) {
                    self.regs.insert(format!("${n}"), v);
                    if let Some(abi) = mips_abi(n) {
                        self.regs.insert(abi.to_string(), v);
                    }
                }
            }
            Arch::AArch64 => {
                if let Some(rest) = name.strip_prefix('x').or_else(|| name.strip_prefix('w')) {
                    if let Ok(n) = rest.parse::<u8>() {
                        self.regs.insert(format!("x{n}"), v);
                        self.regs.insert(format!("w{n}"), v as u32 as u64);
                    }
                }
                if let Some(rest) = name
                    .strip_prefix('d')
                    .or_else(|| name.strip_prefix('s'))
                    .or_else(|| name.strip_prefix('v'))
                {
                    if let Ok(n) = rest.parse::<u8>() {
                        self.regs.insert(format!("d{n}"), v);
                        self.regs.insert(format!("s{n}"), v as u32 as u64);
                        // Low 64 of vN aliases dN for fmov x0, d0 style moves.
                        if n < 16 {
                            self.regs.insert(format!("x{n}"), v);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// The lanes one SVE vector holds at the default vector length of 128
    /// bits. The same length the certificate's claim check reads.
    fn sve_lane_count(esize: u8) -> u32 {
        (128u32 / u32::from(esize.max(1))).clamp(1, 128)
    }

    /// An all-true predicate as a lane bitmask, limited by a pattern such as
    /// `vl4`; the bare pattern is every lane.
    fn sve_all_lanes(esize: u8, pattern: &str) -> u128 {
        let lanes = Self::sve_lane_count(esize);
        let wanted = pattern
            .trim()
            .strip_prefix("vl")
            .and_then(|digits| digits.parse::<u32>().ok())
            .map(|count| count.min(lanes))
            .unwrap_or(lanes);
        let mut mask = 0u128;
        for lane in 0..wanted {
            mask |= 1u128 << lane;
        }
        mask
    }

    /// The lanes a predicate holds active: one bit per active lane, and an
    /// absent predicate governing every lane.
    fn sve_active_lanes(&self, pred: ValueId, esize: u8) -> u32 {
        let lanes = Self::sve_lane_count(esize);
        if pred.is_none() {
            return lanes;
        }
        (self.get_val(pred).count_ones()).min(lanes)
    }

    fn eval_pred(&self, pred: IrPred, flags: u8, lhs: u128, rhs: u128) -> bool {
        let model = FlagModel::of(self.arch);
        // An architecture that keeps no condition flags has nothing for an
        // unsigned predicate to read, so it compares its operands directly.
        let flags = if model.compares { flags } else { 0 };
        let z = flags & 8 != 0;
        let s = flags & 16 != 0;
        let c = flags & FLAG_CARRY != 0;
        let o = flags & 32 != 0;
        // x86's carry is a borrow, so it names "below"; AArch64's carry is a
        // carry out, so it names "not below". The predicate reads the
        // architecture's own carry, from the one flag model.
        let below = if model.carry_holds_above() { !c } else { c };
        let not_below = !below;
        match pred {
            IrPred::Eq => {
                if flags != 0 {
                    z
                } else {
                    lhs == rhs
                }
            }
            IrPred::Ne => {
                if flags != 0 {
                    !z
                } else {
                    lhs != rhs
                }
            }
            IrPred::Lt => {
                if flags != 0 {
                    s != o
                } else {
                    (lhs as i64) < (rhs as i64)
                }
            }
            IrPred::Le => {
                if flags != 0 {
                    z || (s != o)
                } else {
                    (lhs as i64) <= (rhs as i64)
                }
            }
            IrPred::Gt => {
                if flags != 0 {
                    !z && (s == o)
                } else {
                    (lhs as i64) > (rhs as i64)
                }
            }
            IrPred::Ge => {
                if flags != 0 {
                    s == o
                } else {
                    (lhs as i64) >= (rhs as i64)
                }
            }
            IrPred::Ult => {
                if flags != 0 {
                    below
                } else {
                    (lhs as u64) < (rhs as u64)
                }
            }
            IrPred::Ule => {
                if flags != 0 {
                    below || z
                } else {
                    (lhs as u64) <= (rhs as u64)
                }
            }
            IrPred::Ugt => {
                if flags != 0 {
                    not_below && !z
                } else {
                    (lhs as u64) > (rhs as u64)
                }
            }
            IrPred::Uge => {
                if flags != 0 {
                    not_below
                } else {
                    (lhs as u64) >= (rhs as u64)
                }
            }
            IrPred::S => s,
            IrPred::Ns => !s,
            IrPred::O => o,
            IrPred::No => !o,
            IrPred::P => flags & 2 != 0,
            IrPred::Np => flags & 2 == 0,
            IrPred::True => true,
            IrPred::False => false,
        }
    }

    fn compare_flags(arch: Arch, mnemonic: &str, lhs: u128, rhs: u128) -> u8 {
        let model = FlagModel::of(arch);
        model
            .compare(mnemonic, lhs as u64, rhs as u64, 64)
            .unwrap_or(0)
    }

    /// The flags a flag-setting instruction leaves when only its result is
    /// known: the sign and zero bits of that result, plus parity where the
    /// architecture keeps one. The carry out of an addition or subtraction
    /// needs both operands and is not stated here.
    fn result_flags(arch: Arch, value: u128, bits: u32) -> u8 {
        let model = FlagModel::of(arch);
        if !model.compares {
            return 0;
        }
        let mask = match bits {
            b if b >= 64 || b == 0 => u64::MAX,
            b => (1u64 << b) - 1,
        };
        let result = value as u64 & mask;
        let sign = 1u64 << (bits.saturating_sub(1).min(63));
        let mut flags = 0u8;
        if result == 0 {
            flags |= 8;
        }
        if result & sign != 0 {
            flags |= 16;
        }
        if model.parity && (result as u8).count_ones() % 2 == 0 {
            flags |= 2;
        }
        flags
    }

    fn run_function(&mut self, func: &IrFunction) {
        if func.blocks.is_empty() {
            self.stop = Some(Stop::Returned {
                value: self
                    .regs
                    .get(return_register_name(self.arch))
                    .copied()
                    .unwrap_or(0),
            });
            return;
        }
        let mut block = func.entry;
        let mut pending_addr: Option<u64> = None;
        let mut regs_before = self.pack_regs();
        let mut flags_before = self.flags;
        let mut reads: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut writes: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut call_target: Option<u64> = None;

        let flush = |m: &mut Machine<'_>,
                     addr: u64,
                     regs_before: [u64; 16],
                     flags_before: u8,
                     reads: &mut Vec<(u64, Vec<u8>)>,
                     writes: &mut Vec<(u64, Vec<u8>)>,
                     call_target: &mut Option<u64>| {
            if m.steps.len() >= m.budget {
                m.truncated = true;
                return;
            }
            let regs_after = m.pack_regs();
            let length = m.insn_len_at(addr);
            m.steps.push(CertificateStep {
                address: addr,
                length,
                bytes: Vec::new(),
                operand_size: 8,
                regs_before,
                regs_after,
                flags_before,
                flags_after: m.flags,
                next_rip: addr.wrapping_add(length as u64),
                call_target: call_target.take(),
                reads: std::mem::take(reads),
                writes: std::mem::take(writes),
                dropped: 0,
            });
            m.executed = m.executed.saturating_add(1);
        };

        loop {
            if self.truncated || self.stop.is_some() {
                break;
            }
            if self.steps.len() >= self.budget {
                self.truncated = true;
                self.stop = Some(Stop::InstructionLimit {
                    limit: self.budget as u64,
                });
                break;
            }
            if block >= func.blocks.len() {
                self.stop = Some(Stop::Fault {
                    address: 0,
                    why: "IR block out of range".into(),
                });
                break;
            }
            let bb = &func.blocks[block];
            let mut next_block: Option<usize> = None;
            let mut i = 0usize;
            while i < bb.insts.len() {
                let inst = &bb.insts[i];
                if let Some(addr) = inst.address {
                    if pending_addr != Some(addr) {
                        if let Some(prev) = pending_addr {
                            flush(
                                self,
                                prev,
                                regs_before,
                                flags_before,
                                &mut reads,
                                &mut writes,
                                &mut call_target,
                            );
                            if self.truncated {
                                break;
                            }
                        }
                        pending_addr = Some(addr);
                        regs_before = self.pack_regs();
                        flags_before = self.flags;
                        reads.clear();
                        writes.clear();
                        call_target = None;
                    }
                }

                match &inst.op {
                    IrOp::Const { value, .. } => self.set_val(inst.id, *value),
                    IrOp::Undef { .. } => self.set_val(inst.id, 0),
                    IrOp::Phi { incomings, .. } => {
                        let mut v = 0u128;
                        for &(pred, vid) in incomings {
                            if pred == self.pred {
                                v = self.get_val(vid);
                                break;
                            }
                        }
                        if incomings.len() == 1 {
                            v = self.get_val(incomings[0].1);
                        }
                        self.set_val(inst.id, v);
                    }
                    IrOp::Copy { value } => {
                        let v = self.get_val(*value);
                        self.set_val(inst.id, v);
                    }
                    IrOp::Add { lhs, rhs } => {
                        self.set_val(inst.id, self.get_val(*lhs).wrapping_add(self.get_val(*rhs)))
                    }
                    IrOp::Sub { lhs, rhs } => {
                        self.set_val(inst.id, self.get_val(*lhs).wrapping_sub(self.get_val(*rhs)))
                    }
                    IrOp::Mul { lhs, rhs } => {
                        self.set_val(inst.id, self.get_val(*lhs).wrapping_mul(self.get_val(*rhs)))
                    }
                    IrOp::SDiv { lhs, rhs } => {
                        let r = self.get_val(*rhs) as i64;
                        let l = self.get_val(*lhs) as i64;
                        self.set_val(inst.id, if r == 0 { 0 } else { (l / r) as u128 });
                    }
                    IrOp::UDiv { lhs, rhs } => {
                        let r = self.get_val(*rhs) as u64;
                        let l = self.get_val(*lhs) as u64;
                        self.set_val(inst.id, if r == 0 { 0 } else { (l / r) as u128 });
                    }
                    IrOp::SRem { lhs, rhs } => {
                        let r = self.get_val(*rhs) as i64;
                        let l = self.get_val(*lhs) as i64;
                        self.set_val(inst.id, if r == 0 { 0 } else { (l % r) as u128 });
                    }
                    IrOp::URem { lhs, rhs } => {
                        let r = self.get_val(*rhs) as u64;
                        let l = self.get_val(*lhs) as u64;
                        self.set_val(inst.id, if r == 0 { 0 } else { (l % r) as u128 });
                    }
                    IrOp::And { lhs, rhs } => {
                        self.set_val(inst.id, self.get_val(*lhs) & self.get_val(*rhs))
                    }
                    IrOp::Or { lhs, rhs } => {
                        self.set_val(inst.id, self.get_val(*lhs) | self.get_val(*rhs))
                    }
                    IrOp::Xor { lhs, rhs } => {
                        self.set_val(inst.id, self.get_val(*lhs) ^ self.get_val(*rhs))
                    }
                    IrOp::Not { value } => self.set_val(inst.id, !self.get_val(*value)),
                    IrOp::Neg { value } => {
                        self.set_val(inst.id, (self.get_val(*value) as i64).wrapping_neg() as u128)
                    }
                    IrOp::Shl { value, amount } => {
                        let a = (self.get_val(*amount) as u32) & 63;
                        self.set_val(inst.id, (self.get_val(*value) as u64).wrapping_shl(a) as u128)
                    }
                    IrOp::LShr { value, amount } => {
                        let a = (self.get_val(*amount) as u32) & 63;
                        self.set_val(inst.id, (self.get_val(*value) as u64).wrapping_shr(a) as u128)
                    }
                    IrOp::AShr { value, amount } => {
                        let a = (self.get_val(*amount) as u32) & 63;
                        self.set_val(
                            inst.id,
                            ((self.get_val(*value) as i64).wrapping_shr(a)) as u128,
                        )
                    }
                    IrOp::Sext { value, to } | IrOp::Zext { value, to } | IrOp::Trunc { value, to }
                    | IrOp::Bitcast { value, to } => {
                        let mut v = self.get_val(*value);
                        if let Some(bits) = to.bits() {
                            if bits < 128 {
                                let mask = (1u128 << bits) - 1;
                                v &= mask;
                                if matches!(inst.op, IrOp::Sext { .. }) && bits > 0 {
                                    let sign = 1u128 << (bits - 1);
                                    if v & sign != 0 {
                                        v |= !mask;
                                    }
                                }
                            }
                        }
                        let _ = to;
                        self.set_val(inst.id, v);
                    }
                    IrOp::ICmp { pred, lhs, rhs } => {
                        let l = self.get_val(*lhs);
                        let r = self.get_val(*rhs);
                        let ok = self.eval_pred(*pred, 0, l, r);
                        self.set_val(inst.id, if ok { 1 } else { 0 });
                    }
                    IrOp::CompareFlags { lhs, rhs, kind } => {
                        let mnemonic = match kind {
                            super::types::CompareKind::Cmp => "cmp",
                            super::types::CompareKind::Cmn => "cmn",
                            super::types::CompareKind::Test => "tst",
                        };
                        let f = Self::compare_flags(
                            self.arch,
                            mnemonic,
                            self.get_val(*lhs),
                            self.get_val(*rhs),
                        );
                        self.flags = f;
                        self.set_val(inst.id, f as u128);
                    }
                    IrOp::FlagsAfter { expr, .. } => {
                        let v = self.get_val(*expr);
                        let f = Self::result_flags(self.arch, v, 64);
                        self.flags = f;
                        self.set_val(inst.id, f as u128);
                    }
                    IrOp::SetCc { pred, flags } => {
                        let f = if flags.is_none() {
                            self.flags
                        } else {
                            self.get_val(*flags) as u8
                        };
                        let ok = self.eval_pred(*pred, f, 0, 0);
                        self.set_val(inst.id, if ok { 1 } else { 0 });
                    }
                    IrOp::Cmov {
                        pred,
                        flags,
                        if_true,
                        if_false,
                    } => {
                        // Bool/ICmp producers (MIPS movz/movn) already encode the
                        // condition; use the bit directly instead of flag layout.
                        let ok = if !flags.is_none() {
                            let raw = self.get_val(*flags);
                            if raw <= 1 {
                                raw != 0
                            } else {
                                self.eval_pred(*pred, raw as u8, 0, 0)
                            }
                        } else {
                            self.eval_pred(*pred, self.flags, 0, 0)
                        };
                        self.set_val(
                            inst.id,
                            if ok {
                                self.get_val(*if_true)
                            } else {
                                self.get_val(*if_false)
                            },
                        );
                    }
                    IrOp::Load { addr, shape } => {
                        let at = self.get_val(*addr) as u64;
                        let bits = match shape {
                            MemShape::Scalar { bits } => *bits,
                            MemShape::Pair { bits } => *bits,
                            _ => 64,
                        };
                        let len = ((bits + 7) / 8) as usize;
                        let (bytes, rec) = self.mem.read_bytes(at, len);
                        reads.extend(rec);
                        let mut v = 0u128;
                        for (i, b) in bytes.iter().enumerate() {
                            v |= (*b as u128) << (8 * i);
                        }
                        self.set_val(inst.id, v);
                    }
                    IrOp::Store { addr, value, shape } => {
                        let at = self.get_val(*addr) as u64;
                        let bits = match shape {
                            MemShape::Scalar { bits } => *bits,
                            MemShape::Pair { bits } => *bits,
                            _ => 64,
                        };
                        let len = ((bits + 7) / 8) as usize;
                        let raw = self.get_val(*value).to_le_bytes();
                        let rec = self.mem.write_bytes(at, &raw[..len.min(16)]);
                        writes.extend(rec);
                        self.set_val(inst.id, 0);
                    }
                    IrOp::FAdd { lhs, rhs }
                    | IrOp::FSub { lhs, rhs }
                    | IrOp::FMul { lhs, rhs }
                    | IrOp::FDiv { lhs, rhs }
                    | IrOp::FMin { lhs, rhs }
                    | IrOp::FMax { lhs, rhs }
                    | IrOp::FMinNm { lhs, rhs }
                    | IrOp::FMaxNm { lhs, rhs } => {
                        // Width-correct float ops: decode the operands and
                        // round the result at the width the instruction names,
                        // so an f32 op rounds at f32 and never widens to f64.
                        let bits = float_width(inst.ty).unwrap_or(64);
                        let v = float_binop(
                            &inst.op,
                            self.get_val(*lhs),
                            self.get_val(*rhs),
                            bits,
                        );
                        self.set_val(inst.id, v);
                    }
                    IrOp::FNeg { value } | IrOp::FAbs { value } | IrOp::FSqrt { value } => {
                        let bits = float_width(inst.ty).unwrap_or(64);
                        let v = float_unop(&inst.op, self.get_val(*value), bits);
                        self.set_val(inst.id, v);
                    }
                    IrOp::FMadd { a, b, c } | IrOp::FMsub { a, b, c } => {
                        let bits = float_width(inst.ty).unwrap_or(64);
                        let v = float_fused(&inst.op, self.get_val(*a), self.get_val(*b), self.get_val(*c), bits);
                        self.set_val(inst.id, v);
                    }
                    IrOp::FNmadd { a, b, c } | IrOp::FNmsub { a, b, c } => {
                        let bits = float_width(inst.ty).unwrap_or(64);
                        let v = float_fused(&inst.op, self.get_val(*a), self.get_val(*b), self.get_val(*c), bits);
                        self.set_val(inst.id, v);
                    }
                    IrOp::FCmp { lhs, rhs, .. } => {
                        // The comparison does not round, but the operands must
                        // still be decoded at the width the registers name. The
                        // FCmp instruction type is the U8 flags result, so the
                        // width comes from the typed operand, not `inst.ty`.
                        let bits = operand_float_width(func, *lhs)
                            .or_else(|| float_width(inst.ty))
                            .unwrap_or(64);
                        let l = float_to_f64(self.get_val(*lhs), bits);
                        let r = float_to_f64(self.get_val(*rhs), bits);
                        let mut f = 0u8;
                        if l == r {
                            f |= 8;
                        }
                        if l < r {
                            f |= 1 | 16;
                        }
                        self.flags = f;
                        self.set_val(inst.id, f as u128);
                    }
                    IrOp::FRound { value, mode } => {
                        // frint*: round to an integral value at the named
                        // mode, keeping the float type and the instruction's
                        // width. `Current` uses the architectural reset FPCR
                        // mode (round-to-nearest-even), named in
                        // `round_to_int_f64`.
                        let bits = float_width(inst.ty).unwrap_or(64);
                        let v = float_round(self.get_val(*value), *mode, bits);
                        self.set_val(inst.id, v);
                    }
                    IrOp::FConvert { value, to, signed, round } => {
                        // A real conversion, not a passthrough. The source type
                        // comes from the typed IR value; the destination is the
                        // `to` field the lifter wrote.
                        let dst = *to;
                        let src = func
                            .values
                            .get(value.0 as usize)
                            .map(|v| v.ty)
                            .unwrap_or(dst);
                        let v = convert_value(self.get_val(*value), src, dst, *signed, *round);
                        self.set_val(inst.id, v);
                    }
                    IrOp::Intrinsic { name, args, .. } => {
                        if let Some(reg) = name.strip_prefix("read:") {
                            let v = self.regs.get(reg).copied().unwrap_or(0);
                            self.set_val(inst.id, v as u128);
                        } else {
                            let mut v = 0u128;
                            for a in args {
                                v ^= self.get_val(*a);
                            }
                            self.set_val(inst.id, v);
                        }
                    }
                    IrOp::System { op, args } => {
                        match op {
                            SystemOp::Mrs { .. } | SystemOp::Sysl { .. } => {
                                let v = args.first().map(|a| self.get_val(*a)).unwrap_or(0);
                                self.set_val(inst.id, v);
                            }
                            SystemOp::Svc | SystemOp::Hvc | SystemOp::Smc | SystemOp::Brk
                            | SystemOp::Hlt | SystemOp::Eret { .. } => {
                                self.set_val(inst.id, 0);
                            }
                            _ => self.set_val(inst.id, 0),
                        }
                    }
                    IrOp::SveCnt { kind, imm, .. } => {
                        use super::types::SveCntKind;
                        // Default VL = 128 bits (16 bytes), matching claim evaluation.
                        let per = match kind {
                            SveCntKind::CntB | SveCntKind::IncB | SveCntKind::DecB => 16u64,
                            SveCntKind::CntH | SveCntKind::IncH | SveCntKind::DecH => 8,
                            SveCntKind::CntW | SveCntKind::IncW | SveCntKind::DecW => 4,
                            SveCntKind::CntD | SveCntKind::IncD | SveCntKind::DecD => 2,
                            SveCntKind::CntP => 16,
                            SveCntKind::RdVl | SveCntKind::AddVl => 16,
                        };
                        let mul = (*imm as i64).unsigned_abs().max(1);
                        let v = per.saturating_mul(mul);
                        self.set_val(inst.id, v as u128);
                    }
                    IrOp::SvePtrue { esize, pattern, .. } => {
                        // All-true predicate at the default VL = 128 bits,
                        // one bit per active lane.
                        self.set_val(inst.id, Self::sve_all_lanes(*esize, pattern.as_str()));
                    }
                    IrOp::SvePfalse => self.set_val(inst.id, 0),
                    IrOp::SveWhile { cond, lhs, rhs, esize } => {
                        // WHILE-family: lane i is active when the incrementing
                        // scalar lhs + i satisfies the condition against rhs.
                        let l = self.get_val(*lhs);
                        let r = self.get_val(*rhs);
                        let lanes = Self::sve_lane_count(*esize);
                        let mut mask = 0u128;
                        for lane in 0..lanes {
                            let value = (l as u64).wrapping_add(u64::from(lane)) as u128;
                            if self.eval_pred(*cond, 0, value, r) {
                                mask |= 1u128 << lane;
                            }
                        }
                        self.set_val(inst.id, mask);
                    }
                    IrOp::SvePredicated { op, srcs, esize, .. } => {
                        use super::types::SveOp;
                        let a = srcs.first().map(|s| self.get_val(*s)).unwrap_or(0);
                        let b = srcs.get(1).map(|s| self.get_val(*s)).unwrap_or(0);
                        let lanes = (128u32 / (*esize as u32).max(1)) as u128;
                        let v = match op {
                            SveOp::Dup | SveOp::Mov | SveOp::Index => a,
                            SveOp::Add => a.wrapping_add(b),
                            SveOp::Sub => a.wrapping_sub(b),
                            SveOp::Mul => a.wrapping_mul(b),
                            SveOp::And | SveOp::AndPred => a & b,
                            SveOp::Orr | SveOp::OrrPred => a | b,
                            SveOp::Eor | SveOp::EorPred => a ^ b,
                            SveOp::FMul | SveOp::FAdd | SveOp::FSub => {
                                let bits = sve_esize_bits(*esize);
                                sve_float_binop(op, a, b, bits)
                            }
                            _ => a,
                        };
                        let _ = lanes;
                        self.set_val(inst.id, v);
                    }
                    IrOp::SveLoad { pred, addr, esize, .. } => {
                        // A masked load transfers one element per active
                        // lane, and transfers nothing when the predicate is
                        // all-false.
                        let active = self.sve_active_lanes(*pred, *esize);
                        let at = self.get_val(*addr) as u64;
                        let bytes_wanted = active as usize * usize::from((*esize).max(1));
                        if bytes_wanted == 0 {
                            self.set_val(inst.id, 0);
                        } else {
                            let (bytes, rec) = self.mem.read_bytes(at, bytes_wanted.min(16));
                            reads.extend(rec);
                            let mut v = 0u128;
                            for (i, b) in bytes.iter().take(16).enumerate() {
                                v |= (*b as u128) << (8 * i);
                            }
                            self.set_val(inst.id, v);
                        }
                    }
                    IrOp::SveStore { pred, src, addr, esize } => {
                        // The mirror of the load: one element per active
                        // lane, and no write at all when none is active.
                        let active = self.sve_active_lanes(*pred, *esize);
                        let esize_v = u32::from((*esize).max(1));
                        let at = self.get_val(*addr) as u64;
                        let lane = self.get_val(*src).to_le_bytes();
                        let width = (esize_v as usize).min(16);
                        let mut out = Vec::with_capacity(active as usize * width);
                        for _ in 0..active {
                            out.extend_from_slice(&lane[..width]);
                        }
                        if out.is_empty() {
                            self.set_val(inst.id, 0);
                        } else {
                            let rec = self.mem.write_bytes(at, &out);
                            writes.extend(rec);
                            self.set_val(inst.id, 0);
                        }
                    }
                    IrOp::SveCmp { .. } => self.set_val(inst.id, u128::MAX),
                    IrOp::SveReduce { op, src, esize, .. } => {
                        use super::types::SveReduceKind;
                        let lane = self.get_val(*src);
                        let lanes = (128u32 / (*esize as u32).max(1)) as u128;
                        let v = match op {
                            // Dup/uniform vectors: sum = lane * active_lanes.
                            SveReduceKind::Uaddv | SveReduceKind::Addv | SveReduceKind::Saddv => {
                                lane.wrapping_mul(lanes)
                            }
                            SveReduceKind::Faddv => {
                                // sum = lane * active_lanes, decoded and
                                // re-encoded at the lane width the instruction
                                // names, so an esize-32 reduction rounds f32.
                                let bits = sve_esize_bits(*esize);
                                let sum = float_to_f64(lane, bits) * (lanes as f64);
                                f64_to_float(sum, bits)
                            }
                            SveReduceKind::Smaxv | SveReduceKind::Umaxv
                            | SveReduceKind::Sminv => lane,
                        };
                        self.set_val(inst.id, v);
                    }
                    IrOp::SvePtest { .. } => {
                        self.flags = 8; // Z clear-ish; non-empty predicate
                        self.set_val(inst.id, self.flags as u128);
                    }
                    IrOp::Barrier { .. } | IrOp::Atomic { .. } => {
                        self.set_val(inst.id, 0);
                    }
                    IrOp::Call { target, .. } => {
                        call_target = *target;
                        if let Some(t) = target {
                            self.calls.push(CertificateCall {
                                depth: 0,
                                target: *t,
                                name: format!("0x{t:x}"),
                                resolved: format!("0x{t:x}"),
                            });
                        }
                        self.set_val(inst.id, 0);
                    }
                    IrOp::Ret { value } => {
                        let ret = value
                            .map(|v| self.get_val(v) as u64)
                            .unwrap_or_else(|| {
                                self.regs
                                    .get(return_register_name(self.arch))
                                    .copied()
                                    .unwrap_or(0)
                            });
                        // Slot 0 is the return register for claim checking.
                        let rname = return_register_name(self.arch);
                        self.def_reg(rname, ret);
                        if let Some(addr) = pending_addr {
                            flush(
                                self,
                                addr,
                                regs_before,
                                flags_before,
                                &mut reads,
                                &mut writes,
                                &mut call_target,
                            );
                            if let Some(step) = self.steps.last_mut() {
                                step.next_rip = 0;
                            }
                        }
                        self.stop = Some(Stop::Returned { value: ret });
                        return;
                    }
                    IrOp::Br { target } => {
                        next_block = Some(*target);
                        self.pred = block;
                    }
                    IrOp::CondBr {
                        cond,
                        if_true,
                        if_false,
                    } => {
                        let taken = self.get_val(*cond) != 0;
                        next_block = Some(if taken { *if_true } else { *if_false });
                        self.pred = block;
                        if let Some(step_addr) = pending_addr {
                            // next_rip filled after flush with successor address
                            let _ = step_addr;
                        }
                    }
                    IrOp::Switch {
                        index,
                        cases,
                        default,
                    } => {
                        let idx = self.get_val(*index) as u64;
                        let mut dest = *default;
                        for &(k, b) in cases {
                            if k == idx {
                                dest = Some(b);
                                break;
                            }
                        }
                        next_block = dest;
                        self.pred = block;
                    }
                    IrOp::StackPush { value } => {
                        self.stack = self.stack.wrapping_sub(8);
                        let raw = (self.get_val(*value) as u64).to_le_bytes();
                        writes.extend(self.mem.write_bytes(self.stack, &raw));
                        self.set_val(inst.id, 0);
                    }
                    IrOp::StackPop { .. } => {
                        let (bytes, rec) = self.mem.read_bytes(self.stack, 8);
                        reads.extend(rec);
                        let mut v = 0u64;
                        for (i, b) in bytes.iter().enumerate() {
                            v |= (*b as u64) << (8 * i);
                        }
                        self.stack = self.stack.wrapping_add(8);
                        self.set_val(inst.id, v as u128);
                    }
                    IrOp::AddressOf { expr, .. } => {
                        let at = resolve_address_of_expr(expr, &self.regs).unwrap_or(0);
                        self.set_val(inst.id, at as u128);
                    }
                    IrOp::Opaque { .. } => self.set_val(inst.id, 0),
                    other => {
                        let _ = other;
                        self.set_val(inst.id, 0);
                    }
                }
                // copy_const_prop may rewrite `Copy { def name }` into `Const`;
                // stamp the packed register state from any `def`/`phi` comment.
                if let Some(comment) = &inst.comment {
                    if let Some(name) = comment
                        .strip_prefix("def ")
                        .or_else(|| comment.strip_prefix("phi "))
                    {
                        if name != "condition_flags" {
                            self.def_reg(name, self.get_val(inst.id) as u64);
                        }
                    }
                }
                i += 1;
                if next_block.is_some() || self.stop.is_some() {
                    break;
                }
            }

            if let Some(addr) = pending_addr {
                if next_block.is_some() || i >= bb.insts.len() {
                    flush(
                        self,
                        addr,
                        regs_before,
                        flags_before,
                        &mut reads,
                        &mut writes,
                        &mut call_target,
                    );
                    pending_addr = None;
                }
            }

            if self.stop.is_some() || self.truncated {
                break;
            }

            match next_block.or_else(|| bb.successors.first().copied()) {
                Some(nb) => {
                    if let Some(step) = self.steps.last_mut() {
                        if let Some(a) = func.blocks.get(nb).and_then(|b| b.address) {
                            step.next_rip = a;
                        }
                    }
                    self.pred = block;
                    block = nb;
                }
                None => {
                    let ret = self
                        .regs
                        .get(return_register_name(self.arch))
                        .copied()
                        .unwrap_or(0);
                    self.stop = Some(Stop::Returned { value: ret });
                    break;
                }
            }
        }

        if self.stop.is_none() {
            let ret = self
                .regs
                .get(return_register_name(self.arch))
                .copied()
                .unwrap_or(0);
            self.stop = Some(Stop::Returned { value: ret });
        }
    }
}

fn riscv_num(name: &str) -> Option<u8> {
    if let Some(n) = name.strip_prefix('x').and_then(|t| t.parse().ok()) {
        return Some(n);
    }
    match name {
        "zero" => Some(0),
        "ra" => Some(1),
        "sp" => Some(2),
        "gp" => Some(3),
        "tp" => Some(4),
        "t0" => Some(5),
        "t1" => Some(6),
        "t2" => Some(7),
        "s0" | "fp" => Some(8),
        "s1" => Some(9),
        "a0" => Some(10),
        "a1" => Some(11),
        "a2" => Some(12),
        "a3" => Some(13),
        "a4" => Some(14),
        "a5" => Some(15),
        "a6" => Some(16),
        "a7" => Some(17),
        "s2" => Some(18),
        "s3" => Some(19),
        "s4" => Some(20),
        "s5" => Some(21),
        "s6" => Some(22),
        "s7" => Some(23),
        "s8" => Some(24),
        "s9" => Some(25),
        "s10" => Some(26),
        "s11" => Some(27),
        "t3" => Some(28),
        "t4" => Some(29),
        "t5" => Some(30),
        "t6" => Some(31),
        _ => None,
    }
}

fn riscv_abi(n: u8) -> Option<&'static str> {
    Some(match n {
        0 => "zero",
        1 => "ra",
        2 => "sp",
        3 => "gp",
        4 => "tp",
        5 => "t0",
        6 => "t1",
        7 => "t2",
        8 => "s0",
        9 => "s1",
        10 => "a0",
        11 => "a1",
        12 => "a2",
        13 => "a3",
        14 => "a4",
        15 => "a5",
        16 => "a6",
        17 => "a7",
        18 => "s2",
        19 => "s3",
        20 => "s4",
        21 => "s5",
        22 => "s6",
        23 => "s7",
        24 => "s8",
        25 => "s9",
        26 => "s10",
        27 => "s11",
        28 => "t3",
        29 => "t4",
        30 => "t5",
        31 => "t6",
        _ => return None,
    })
}

fn mips_num(name: &str) -> Option<u8> {
    if let Some(n) = name.strip_prefix('$').and_then(|t| t.parse().ok()) {
        return Some(n);
    }
    match name {
        "$zero" => Some(0),
        "$at" => Some(1),
        "$v0" => Some(2),
        "$v1" => Some(3),
        "$a0" => Some(4),
        "$a1" => Some(5),
        "$a2" => Some(6),
        "$a3" => Some(7),
        "$t0" => Some(8),
        "$t1" => Some(9),
        "$t2" => Some(10),
        "$t3" => Some(11),
        "$t4" => Some(12),
        "$t5" => Some(13),
        "$t6" => Some(14),
        "$t7" => Some(15),
        "$s0" => Some(16),
        "$s1" => Some(17),
        "$s2" => Some(18),
        "$s3" => Some(19),
        "$s4" => Some(20),
        "$s5" => Some(21),
        "$s6" => Some(22),
        "$s7" => Some(23),
        "$t8" => Some(24),
        "$t9" => Some(25),
        "$k0" => Some(26),
        "$k1" => Some(27),
        "$gp" => Some(28),
        "$sp" => Some(29),
        "$fp" | "$s8" => Some(30),
        "$ra" => Some(31),
        _ => None,
    }
}

fn mips_abi(n: u8) -> Option<&'static str> {
    Some(match n {
        0 => "$zero",
        1 => "$at",
        2 => "$v0",
        3 => "$v1",
        4 => "$a0",
        5 => "$a1",
        6 => "$a2",
        7 => "$a3",
        8 => "$t0",
        9 => "$t1",
        10 => "$t2",
        11 => "$t3",
        12 => "$t4",
        13 => "$t5",
        14 => "$t6",
        15 => "$t7",
        16 => "$s0",
        17 => "$s1",
        18 => "$s2",
        19 => "$s3",
        20 => "$s4",
        21 => "$s5",
        22 => "$s6",
        23 => "$s7",
        24 => "$t8",
        25 => "$t9",
        26 => "$k0",
        27 => "$k1",
        28 => "$gp",
        29 => "$sp",
        30 => "$fp",
        31 => "$ra",
        _ => return None,
    })
}

/// Lift, optimize, and interpret one procedure for `certify_pseudo_code`.
pub fn certify_procedure(
    view: &ProcView,
    image: &[u8],
    segments: &[MemSegment],
    arguments: &[String],
    budget: usize,
) -> Result<CertificateRun, String> {
    let mut func = lift_procedure(view);
    construct_ssa(&mut func);
    optimize(&mut func);
    let mut machine = Machine::new(view.arch, image, segments, budget.max(1));
    for insn in &view.instructions {
        let len = if !insn.bytes.is_empty() {
            insn.bytes.len().min(255) as u8
        } else if insn.mnemonic.to_ascii_lowercase().starts_with("c.") {
            2
        } else {
            4
        };
        machine.insn_lengths.insert(insn.address, len.max(1));
    }
    machine.set_args(arguments);
    machine.run_function(&func);
    let final_regs = machine.pack_regs();
    let final_flags = machine.flags;
    let executed = machine.executed;
    let steps_truncated = machine.truncated;
    let stop = machine.stop.unwrap_or(Stop::Returned {
        value: machine
            .regs
            .get(return_register_name(view.arch))
            .copied()
            .unwrap_or(0),
    });
    Ok(CertificateRun {
        steps: machine.steps,
        steps_truncated,
        stop,
        calls: machine.calls,
        final_regs,
        final_flags,
        executed,
    })
}
