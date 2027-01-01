//! Float argument literals and per-ABI placement for the emulator.
//!
//! Parses float/double argument strings and plans register and stack slots
//! under System V AMD64, Windows x64, AAPCS64, RISC-V lp64d/ilp32d (and
//! soft-float), MIPS n64, and MIPS o32 hard-float. Novel Rust; no
//! third-party dependency.

use super::CallingConv;

/// Single- or double-precision float argument bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FloatKind {
    F32,
    F64,
}

impl FloatKind {
    /// IEEE width in bits.
    pub(crate) fn bits_width(self) -> u8 {
        match self {
            FloatKind::F32 => 32,
            FloatKind::F64 => 64,
        }
    }

    fn is_single(self) -> bool {
        matches!(self, FloatKind::F32)
    }
}

/// One classified argument for ABI planning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArgClass {
    /// Integer (including small aggregates passed in GPRs).
    Int,
    /// IEEE float. Win64 / n64 / o32 place f32 in the low 32 bits of the
    /// assigned FP register; f64 occupies the whole 64-bit view.
    Float(FloatKind),
    /// Pointer / memory address. Same GP sequence as [`ArgClass::Int`].
    Pointer,
}

impl ArgClass {
    fn in_gp(self) -> bool {
        matches!(self, ArgClass::Int | ArgClass::Pointer)
    }
}

/// Parsed float argument bits plus kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ArgValue {
    pub bits: u64,
    pub kind: FloatKind,
}

impl ArgValue {
    /// Parse an explicit or plain float literal.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        parse_float_arg(text)
    }
}

/// Where one argument lands under the image ABI.
///
/// Indices are ABI-ordinal, not architectural register numbers:
/// - SysV GP 0..5 → rdi, rsi, rdx, rcx, r8, r9; FP 0..7 → xmm0..xmm7
/// - Win64 GP/FP 0..3 → rcx/xmm0, rdx/xmm1, r8/xmm2, r9/xmm3 (positional)
/// - AAPCS64 GP 0..7 → x0..x7; FP 0..7 → v0..v7 (s/d view by [`FloatKind`])
/// - RISC-V GP 0..7 → a0..a7; FP 0..7 → fa0..fa7 (lp64d/ilp32d)
/// - MIPS n64 GP 0..7 → $a0..$a7; FP 0..7 → $f12..$f19 (shared slot index)
/// - MIPS o32 FP 0..1 → $f12, $f14; GP 0..3 → $a0..$a3
///
/// [`ArgPlacement::Stack`] is the spilled-argument ordinal (0 = first
/// spilled). Win64 spilled args sit after the 32-byte shadow home area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArgPlacement {
    /// General-purpose argument slot.
    Gp(u8),
    /// Floating / vector argument slot.
    Fp(u8),
    /// Stack slot among spilled arguments.
    Stack(u8),
}

/// Named SysV x86-64 integer argument registers, ABI order.
pub(crate) const SYSV_GP_NAMES: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
/// Named SysV x86-64 FP argument registers, ABI order.
pub(crate) const SYSV_FP_NAMES: [&str; 8] =
    ["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"];
/// Named Win64 integer argument registers, positional 0..3.
pub(crate) const WIN64_GP_NAMES: [&str; 4] = ["rcx", "rdx", "r8", "r9"];
/// Named Win64 FP argument registers, positional 0..3 (f32 in low 32).
pub(crate) const WIN64_FP_NAMES: [&str; 4] = ["xmm0", "xmm1", "xmm2", "xmm3"];
/// Named AAPCS64 integer argument registers.
pub(crate) const AAPCS64_GP_NAMES: [&str; 8] = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
/// Named AAPCS64 FP argument registers (v/s/d share the file).
pub(crate) const AAPCS64_FP_NAMES: [&str; 8] = ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"];
/// Named RISC-V integer argument registers (a0..a7).
pub(crate) const RISCV_GP_NAMES: [&str; 8] = ["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"];
/// Named RISC-V hard-float argument registers (fa0..fa7).
pub(crate) const RISCV_FP_NAMES: [&str; 8] = ["fa0", "fa1", "fa2", "fa3", "fa4", "fa5", "fa6", "fa7"];
/// Named MIPS n64 integer argument registers ($a0..$a7).
pub(crate) const MIPS_N64_GP_NAMES: [&str; 8] = ["$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$a6", "$a7"];
/// Named MIPS n64 FP argument registers ($f12..$f19); double uses one
/// register, single occupies the low 32 bits.
pub(crate) const MIPS_N64_FP_NAMES: [&str; 8] =
    ["$f12", "$f13", "$f14", "$f15", "$f16", "$f17", "$f18", "$f19"];
/// Named MIPS o32 integer argument registers.
pub(crate) const MIPS_O32_GP_NAMES: [&str; 4] = ["$a0", "$a1", "$a2", "$a3"];
/// Named MIPS o32 hard-float argument registers (first two FP args).
pub(crate) const MIPS_O32_FP_NAMES: [&str; 2] = ["$f12", "$f14"];

/// Win64 shadow / home space in bytes above the return address.
pub(crate) const WIN64_SHADOW_BYTES: u64 = 32;

/// Register name for a GP placement slot, when the ABI names one.
pub(crate) fn gp_reg_name(abi: CallingConv, slot: u8) -> Option<&'static str> {
    abi_gp_names(abi).get(slot as usize).copied()
}

/// Register name for an FP placement slot, when the ABI names one.
pub(crate) fn fp_reg_name(abi: CallingConv, slot: u8) -> Option<&'static str> {
    abi_fp_names(abi).get(slot as usize).copied()
}

fn abi_gp_names(abi: CallingConv) -> &'static [&'static str] {
    match abi {
        CallingConv::SysV64 => &SYSV_GP_NAMES,
        CallingConv::Win64 => &WIN64_GP_NAMES,
        CallingConv::Aapcs64 => &AAPCS64_GP_NAMES,
        CallingConv::RiscV => &RISCV_GP_NAMES,
        CallingConv::MipsN64 => &MIPS_N64_GP_NAMES,
        CallingConv::MipsO32 => &MIPS_O32_GP_NAMES,
    }
}

fn abi_fp_names(abi: CallingConv) -> &'static [&'static str] {
    match abi {
        CallingConv::SysV64 => &SYSV_FP_NAMES,
        CallingConv::Win64 => &WIN64_FP_NAMES,
        CallingConv::Aapcs64 => &AAPCS64_FP_NAMES,
        CallingConv::RiscV => &RISCV_FP_NAMES,
        CallingConv::MipsN64 => &MIPS_N64_FP_NAMES,
        CallingConv::MipsO32 => &MIPS_O32_FP_NAMES,
    }
}

/// Parse an explicit or plain float literal into bits and kind.
///
/// Accepts `f32:`/`float:`, `f64:`/`double:`, plain decimals and exponents
/// (`1.5`, `-0.25`, `2e3`). Plain forms without a prefix default to f64.
pub(crate) fn parse_float_literal(text: &str) -> Result<(u64, FloatKind), String> {
    let v = parse_float_arg(text)?;
    Ok((v.bits, v.kind))
}

fn parse_float_arg(text: &str) -> Result<ArgValue, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("a float literal is empty".into());
    }
    if let Some(body) = strip_prefix_ci(trimmed, "f32:")
        .or_else(|| strip_prefix_ci(trimmed, "float:"))
    {
        let v = parse_f32_body(body)?;
        return Ok(ArgValue { bits: v.to_bits() as u64, kind: FloatKind::F32 });
    }
    if let Some(body) = strip_prefix_ci(trimmed, "f64:")
        .or_else(|| strip_prefix_ci(trimmed, "double:"))
    {
        let v = parse_f64_body(body)?;
        return Ok(ArgValue { bits: v.to_bits(), kind: FloatKind::F64 });
    }
    if looks_like_float(trimmed) {
        let v = parse_f64_body(trimmed)?;
        return Ok(ArgValue { bits: v.to_bits(), kind: FloatKind::F64 });
    }
    Err(format!("{text} is not a float literal"))
}

/// True when `text` should be tried as a float before an integer.
pub(crate) fn is_float_literal(text: &str) -> bool {
    let trimmed = text.trim();
    if strip_prefix_ci(trimmed, "f32:").is_some()
        || strip_prefix_ci(trimmed, "float:").is_some()
        || strip_prefix_ci(trimmed, "f64:").is_some()
        || strip_prefix_ci(trimmed, "double:").is_some()
    {
        return true;
    }
    looks_like_float(trimmed)
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if text.len() < prefix.len() {
        return None;
    }
    if text[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&text[prefix.len()..])
    } else {
        None
    }
}

fn looks_like_float(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    // Hex integers are never floats here.
    if text.starts_with("0x") || text.starts_with("0X") {
        return false;
    }
    let mut body = text;
    if let Some(rest) = body.strip_prefix('+').or_else(|| body.strip_prefix('-')) {
        body = rest;
    }
    if body.is_empty() {
        return false;
    }
    if body.eq_ignore_ascii_case("inf")
        || body.eq_ignore_ascii_case("infinity")
        || body.eq_ignore_ascii_case("nan")
    {
        return true;
    }
    let has_dot = body.contains('.');
    let has_exp = body.bytes().any(|b| b == b'e' || b == b'E');
    has_dot || has_exp
}

fn parse_f32_body(body: &str) -> Result<f32, String> {
    let body = body.trim();
    if body.is_empty() {
        return Err("f32: is missing a value".into());
    }
    body.parse::<f32>()
        .map_err(|_| format!("{body} is not a single-precision float"))
}

fn parse_f64_body(body: &str) -> Result<f64, String> {
    let body = body.trim();
    if body.is_empty() {
        return Err("a float literal is missing a value".into());
    }
    body.parse::<f64>()
        .map_err(|_| format!("{body} is not a double-precision float"))
}

/// Plan placements for `classes` under `abi`.
///
/// `soft_float` forces RISC-V arguments into integer registers only
/// (ilp32 / lp64 without D, and the explicit soft-float ABI).
pub(crate) fn plan_placements(
    abi: CallingConv,
    soft_float: bool,
    classes: &[ArgClass],
) -> Vec<ArgPlacement> {
    let out = match abi {
        CallingConv::SysV64 => plan_sysv_x86_64(classes),
        CallingConv::Win64 => plan_win64(classes),
        CallingConv::Aapcs64 => plan_aapcs64(classes),
        CallingConv::RiscV => {
            if soft_float {
                plan_riscv_soft(classes)
            } else {
                plan_riscv_lp64d(classes)
            }
        }
        CallingConv::MipsN64 => plan_mips64_n64(classes),
        CallingConv::MipsO32 => plan_mips32_o32_hardfloat(classes),
    };
    for place in &out {
        match place {
            ArgPlacement::Gp(slot) => {
                let _ = gp_reg_name(abi, *slot);
            }
            ArgPlacement::Fp(slot) => {
                let _ = fp_reg_name(abi, *slot);
            }
            ArgPlacement::Stack(_) => {}
        }
    }
    out
}

/// System V AMD64: FP in xmm0..xmm7 in FP order; ints/pointers in
/// rdi, rsi, rdx, rcx, r8, r9; further arguments spill to the stack.
pub(crate) fn plan_sysv_x86_64(classes: &[ArgClass]) -> Vec<ArgPlacement> {
    plan_split(
        classes,
        SYSV_GP_NAMES.len() as u8,
        SYSV_FP_NAMES.len() as u8,
    )
}

/// Windows x64: positional. Argument *i* is xmm*i* (f32 in the low 32
/// bits) when it is a float, otherwise rcx/rdx/r8/r9 for *i* in 0..3.
/// Arguments past the four register slots spill after the 32-byte shadow.
pub(crate) fn plan_win64(classes: &[ArgClass]) -> Vec<ArgPlacement> {
    let mut out = Vec::with_capacity(classes.len());
    let mut stack = 0u8;
    for (i, class) in classes.iter().enumerate() {
        if i < WIN64_GP_NAMES.len() {
            if class.in_gp() {
                out.push(ArgPlacement::Gp(i as u8));
            } else {
                out.push(ArgPlacement::Fp(i as u8));
            }
        } else {
            out.push(ArgPlacement::Stack(stack));
            stack = stack.saturating_add(1);
        }
    }
    let _ = WIN64_SHADOW_BYTES;
    out
}

/// AAPCS64: FP in v0..v7 (s/d); ints/pointers in x0..x7; then stack.
pub(crate) fn plan_aapcs64(classes: &[ArgClass]) -> Vec<ArgPlacement> {
    plan_split(
        classes,
        AAPCS64_GP_NAMES.len() as u8,
        AAPCS64_FP_NAMES.len() as u8,
    )
}

/// RISC-V ilp32d: fa0..fa7 / a0..a7, then stack (4-byte GP, fa* hold f32/f64).
pub(crate) fn plan_riscv_ilp32d(classes: &[ArgClass]) -> Vec<ArgPlacement> {
    plan_split(
        classes,
        RISCV_GP_NAMES.len() as u8,
        RISCV_FP_NAMES.len() as u8,
    )
}

/// RISC-V lp64d: same fa0..fa7 / a0..a7 assignment as ilp32d (8-byte GP).
pub(crate) fn plan_riscv_lp64d(classes: &[ArgClass]) -> Vec<ArgPlacement> {
    plan_riscv_ilp32d(classes)
}

/// RISC-V soft-float: every argument occupies a0..a7 then the stack.
pub(crate) fn plan_riscv_soft(classes: &[ArgClass]) -> Vec<ArgPlacement> {
    plan_gp_only(classes, RISCV_GP_NAMES.len() as u8)
}

/// MIPS64 n64: one shared slot index. Floating argument *i* is $f12+i
/// (double occupies that one register; single the low 32 bits). Integer
/// argument *i* is $a0+i. The same index is consumed either way. Slots
/// past $a0..$a7 / $f12..$f19 spill.
pub(crate) fn plan_mips64_n64(classes: &[ArgClass]) -> Vec<ArgPlacement> {
    let mut out = Vec::with_capacity(classes.len());
    for (i, class) in classes.iter().enumerate() {
        if i < MIPS_N64_GP_NAMES.len() {
            if class.in_gp() {
                out.push(ArgPlacement::Gp(i as u8));
            } else {
                out.push(ArgPlacement::Fp(i as u8));
            }
        } else {
            out.push(ArgPlacement::Stack((i - MIPS_N64_GP_NAMES.len()) as u8));
        }
    }
    out
}

/// MIPS32 o32 hard-float with slot accounting.
///
/// Arguments occupy 4-byte slots. A `double` takes two slots and is
/// 8-byte aligned (even slot). `$f12` / `$f14` receive the first two
/// floating arguments whose slots lie entirely inside the first 16
/// bytes (`$a0..$a3`); later floats spill to the stack. Integer and
/// pointer arguments take one slot each in `$a0..$a3`, then the stack.
pub(crate) fn plan_mips32_o32_hardfloat(classes: &[ArgClass]) -> Vec<ArgPlacement> {
    let mut out = Vec::with_capacity(classes.len());
    let mut slot: u8 = 0; // next 4-byte slot index (0.. in the arg area)
    let mut fp_count: u8 = 0;
    let mut stack: u8 = 0;
    let gp_limit: u8 = 4;
    for class in classes {
        match *class {
            ArgClass::Float(kind) => {
                let width: u8 = if kind == FloatKind::F64 { 2 } else { 1 };
                if kind == FloatKind::F64 && (slot & 1) != 0 {
                    slot = slot.saturating_add(1);
                }
                if fp_count < 2 && slot.saturating_add(width) <= gp_limit {
                    out.push(ArgPlacement::Fp(fp_count));
                    fp_count = fp_count.saturating_add(1);
                    slot = slot.saturating_add(width);
                } else {
                    // Stack: doubles stay 8-byte aligned relative to the
                    // stack-arg area (sp+16). Stack ordinal counts spilled
                    // args; the writer applies size and alignment.
                    out.push(ArgPlacement::Stack(stack));
                    stack = stack.saturating_add(1);
                    // Advance the conceptual slot past the GP window so
                    // later ints also spill.
                    if slot < gp_limit {
                        slot = gp_limit;
                    }
                    slot = slot.saturating_add(width);
                    if kind == FloatKind::F64 && (slot & 1) != 0 {
                        // keep even after a double
                    }
                }
            }
            ArgClass::Int | ArgClass::Pointer => {
                if slot < gp_limit {
                    out.push(ArgPlacement::Gp(slot));
                    slot = slot.saturating_add(1);
                } else {
                    out.push(ArgPlacement::Stack(stack));
                    stack = stack.saturating_add(1);
                    slot = slot.saturating_add(1);
                }
            }
        }
    }
    out
}

fn plan_split(classes: &[ArgClass], gp_limit: u8, fp_limit: u8) -> Vec<ArgPlacement> {
    let mut out = Vec::with_capacity(classes.len());
    let mut gp = 0u8;
    let mut fp = 0u8;
    let mut stack = 0u8;
    for class in classes {
        if class.in_gp() {
            if gp < gp_limit {
                out.push(ArgPlacement::Gp(gp));
                gp += 1;
            } else {
                out.push(ArgPlacement::Stack(stack));
                stack = stack.saturating_add(1);
            }
        } else if fp < fp_limit {
            out.push(ArgPlacement::Fp(fp));
            fp += 1;
        } else {
            out.push(ArgPlacement::Stack(stack));
            stack = stack.saturating_add(1);
        }
    }
    out
}

fn plan_gp_only(classes: &[ArgClass], gp_limit: u8) -> Vec<ArgPlacement> {
    let mut out = Vec::with_capacity(classes.len());
    let mut gp = 0u8;
    let mut stack = 0u8;
    for _ in classes {
        if gp < gp_limit {
            out.push(ArgPlacement::Gp(gp));
            gp += 1;
        } else {
            out.push(ArgPlacement::Stack(stack));
            stack = stack.saturating_add(1);
        }
    }
    out
}

/// Format a float return value for reports: decimal plus hex bits.
pub(crate) fn format_float_bits(bits: u64, single: bool) -> String {
    let kind = if single { FloatKind::F32 } else { FloatKind::F64 };
    if kind.is_single() || kind.bits_width() == 32 {
        let v = f32::from_bits(bits as u32);
        format!("{v} (f32 bits {:#010x})", bits as u32)
    } else {
        let v = f64::from_bits(bits);
        format!("{v} (f64 bits {bits:#018x})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_prefixed_floats() {
        let v = ArgValue::parse("1.5").unwrap();
        assert_eq!(v.kind, FloatKind::F64);
        assert_eq!(f64::from_bits(v.bits), 1.5);
        let (b, k) = parse_float_literal("f32:1.5").unwrap();
        assert_eq!(k, FloatKind::F32);
        assert_eq!(k.bits_width(), 32);
        assert_eq!(f32::from_bits(b as u32), 1.5);
        let (b, k) = parse_float_literal("float:-0.25").unwrap();
        assert_eq!(k, FloatKind::F32);
        assert_eq!(f32::from_bits(b as u32), -0.25);
        let (b, k) = parse_float_literal("2e3").unwrap();
        assert_eq!(k, FloatKind::F64);
        assert_eq!(f64::from_bits(b), 2000.0);
        let (b, k) = parse_float_literal("double:2.5").unwrap();
        assert_eq!(k, FloatKind::F64);
        assert_eq!(f64::from_bits(b), 2.5);
        let (b, k) = parse_float_literal("F32:1.0").unwrap();
        assert_eq!(k, FloatKind::F32);
        assert_eq!(f32::from_bits(b as u32), 1.0);
        assert_eq!(
            ArgValue::parse("f32:2.0").unwrap().bits as u32,
            2.0f32.to_bits()
        );
    }

    #[test]
    fn rejects_malformed_floats() {
        assert!(parse_float_literal("f32:notanumber").is_err());
        assert!(parse_float_literal("1.2.3").is_err());
        assert!(parse_float_literal("f32:").is_err());
        assert!(parse_float_literal("").is_err());
        assert!(parse_float_literal("rdi").is_err());
        assert!(!is_float_literal("0x10"));
        assert!(!is_float_literal("42"));
        assert!(!is_float_literal("-"));
        assert!(is_float_literal("1.0"));
        assert!(is_float_literal("f64:1"));
        assert!(is_float_literal("-0.25"));
        assert!(is_float_literal("2E3"));
        assert!(is_float_literal(" float:1 "));
    }

    #[test]
    fn sysv_separates_int_and_fp_sequences() {
        let classes = [
            ArgClass::Int,
            ArgClass::Float(FloatKind::F64),
            ArgClass::Int,
            ArgClass::Float(FloatKind::F32),
        ];
        let p = plan_sysv_x86_64(&classes);
        assert_eq!(
            p,
            vec![
                ArgPlacement::Gp(0),
                ArgPlacement::Fp(0),
                ArgPlacement::Gp(1),
                ArgPlacement::Fp(1),
            ]
        );
        assert_eq!(gp_reg_name(CallingConv::SysV64, 0), Some("rdi"));
        assert_eq!(fp_reg_name(CallingConv::SysV64, 0), Some("xmm0"));
        assert_eq!(fp_reg_name(CallingConv::SysV64, 1), Some("xmm1"));
    }

    #[test]
    fn sysv_pointer_shares_int_sequence() {
        let classes = [
            ArgClass::Pointer,
            ArgClass::Float(FloatKind::F32),
            ArgClass::Pointer,
        ];
        let p = plan_placements(CallingConv::SysV64, false, &classes);
        assert_eq!(
            p,
            vec![
                ArgPlacement::Gp(0),
                ArgPlacement::Fp(0),
                ArgPlacement::Gp(1),
            ]
        );
    }

    #[test]
    fn sysv_overflow_goes_to_stack() {
        let mut classes = vec![ArgClass::Int; 6];
        classes.push(ArgClass::Int);
        classes.extend([
            ArgClass::Float(FloatKind::F64),
            ArgClass::Float(FloatKind::F64),
            ArgClass::Float(FloatKind::F64),
            ArgClass::Float(FloatKind::F64),
            ArgClass::Float(FloatKind::F64),
            ArgClass::Float(FloatKind::F64),
            ArgClass::Float(FloatKind::F64),
            ArgClass::Float(FloatKind::F64),
            ArgClass::Float(FloatKind::F32),
        ]);
        let p = plan_sysv_x86_64(&classes);
        assert_eq!(p[6], ArgPlacement::Stack(0));
        assert_eq!(p[7], ArgPlacement::Fp(0));
        assert_eq!(p[14], ArgPlacement::Fp(7));
        assert_eq!(p[15], ArgPlacement::Stack(1));
    }

    #[test]
    fn win64_is_positional() {
        let classes = [
            ArgClass::Float(FloatKind::F64),
            ArgClass::Int,
            ArgClass::Float(FloatKind::F32),
            ArgClass::Int,
        ];
        let p = plan_win64(&classes);
        assert_eq!(
            p,
            vec![
                ArgPlacement::Fp(0),
                ArgPlacement::Gp(1),
                ArgPlacement::Fp(2),
                ArgPlacement::Gp(3),
            ]
        );
        assert_eq!(fp_reg_name(CallingConv::Win64, 0), Some("xmm0"));
        assert_eq!(gp_reg_name(CallingConv::Win64, 1), Some("rdx"));
        assert_eq!(fp_reg_name(CallingConv::Win64, 2), Some("xmm2"));
        assert_eq!(gp_reg_name(CallingConv::Win64, 3), Some("r9"));
        assert_eq!(WIN64_SHADOW_BYTES, 32);
    }

    #[test]
    fn win64_fifth_arg_is_stack_after_shadow() {
        let classes = [
            ArgClass::Int,
            ArgClass::Float(FloatKind::F32),
            ArgClass::Pointer,
            ArgClass::Float(FloatKind::F64),
            ArgClass::Int,
        ];
        let p = plan_win64(&classes);
        assert_eq!(
            p,
            vec![
                ArgPlacement::Gp(0),
                ArgPlacement::Fp(1),
                ArgPlacement::Gp(2),
                ArgPlacement::Fp(3),
                ArgPlacement::Stack(0),
            ]
        );
    }

    #[test]
    fn aapcs_and_riscv_hard_match() {
        let classes = [
            ArgClass::Float(FloatKind::F64),
            ArgClass::Int,
            ArgClass::Float(FloatKind::F32),
        ];
        let a = plan_aapcs64(&classes);
        let r = plan_riscv_lp64d(&classes);
        let i = plan_riscv_ilp32d(&classes);
        assert_eq!(a, r);
        assert_eq!(r, i);
        assert_eq!(
            a,
            vec![
                ArgPlacement::Fp(0),
                ArgPlacement::Gp(0),
                ArgPlacement::Fp(1),
            ]
        );
        assert_eq!(fp_reg_name(CallingConv::Aapcs64, 0), Some("v0"));
        assert_eq!(gp_reg_name(CallingConv::Aapcs64, 0), Some("x0"));
        assert_eq!(fp_reg_name(CallingConv::RiscV, 0), Some("fa0"));
        assert_eq!(gp_reg_name(CallingConv::RiscV, 0), Some("a0"));
    }

    #[test]
    fn aapcs_overflow() {
        let mut classes = vec![ArgClass::Float(FloatKind::F64); 8];
        classes.push(ArgClass::Float(FloatKind::F32));
        classes.extend(vec![ArgClass::Pointer; 8]);
        classes.push(ArgClass::Int);
        let p = plan_aapcs64(&classes);
        assert_eq!(p[7], ArgPlacement::Fp(7));
        assert_eq!(p[8], ArgPlacement::Stack(0));
        assert_eq!(p[16], ArgPlacement::Gp(7));
        assert_eq!(p[17], ArgPlacement::Stack(1));
    }

    #[test]
    fn riscv_soft_puts_floats_in_gp() {
        let classes = [ArgClass::Float(FloatKind::F64), ArgClass::Int];
        let p = plan_riscv_soft(&classes);
        assert_eq!(p, vec![ArgPlacement::Gp(0), ArgPlacement::Gp(1)]);
        let mut many = vec![ArgClass::Float(FloatKind::F32); 9];
        many[8] = ArgClass::Pointer;
        let p = plan_placements(CallingConv::RiscV, true, &many);
        assert_eq!(p[7], ArgPlacement::Gp(7));
        assert_eq!(p[8], ArgPlacement::Stack(0));
    }

    #[test]
    fn mips_n64_shares_slot_index() {
        let classes = [
            ArgClass::Float(FloatKind::F64),
            ArgClass::Int,
            ArgClass::Float(FloatKind::F32),
        ];
        let p = plan_mips64_n64(&classes);
        assert_eq!(
            p,
            vec![
                ArgPlacement::Fp(0),
                ArgPlacement::Gp(1),
                ArgPlacement::Fp(2),
            ]
        );
        assert_eq!(fp_reg_name(CallingConv::MipsN64, 0), Some("$f12"));
        assert_eq!(gp_reg_name(CallingConv::MipsN64, 1), Some("$a1"));
        assert_eq!(fp_reg_name(CallingConv::MipsN64, 2), Some("$f14"));
        let mut nine = vec![ArgClass::Pointer; 9];
        nine[0] = ArgClass::Float(FloatKind::F64);
        let p = plan_mips64_n64(&nine);
        assert_eq!(p[0], ArgPlacement::Fp(0));
        assert_eq!(p[7], ArgPlacement::Gp(7));
        assert_eq!(p[8], ArgPlacement::Stack(0));
    }

    #[test]
    fn mips_o32_first_two_fp_use_f12_f14() {
        let classes = [
            ArgClass::Float(FloatKind::F64),
            ArgClass::Float(FloatKind::F32),
            ArgClass::Int,
        ];
        let p = plan_mips32_o32_hardfloat(&classes);
        // f64 takes slots 0-1 → $f12; f32 takes slot 2 → $f14; int → $a3.
        assert_eq!(
            p,
            vec![
                ArgPlacement::Fp(0),
                ArgPlacement::Fp(1),
                ArgPlacement::Gp(3),
            ]
        );
        assert_eq!(fp_reg_name(CallingConv::MipsO32, 0), Some("$f12"));
        assert_eq!(fp_reg_name(CallingConv::MipsO32, 1), Some("$f14"));
        assert_eq!(gp_reg_name(CallingConv::MipsO32, 3), Some("$a3"));
    }

    #[test]
    fn mips_o32_int_then_float_still_consumes_int_slot() {
        let classes = [
            ArgClass::Int,
            ArgClass::Float(FloatKind::F32),
            ArgClass::Pointer,
            ArgClass::Int,
            ArgClass::Int,
        ];
        let p = plan_mips32_o32_hardfloat(&classes);
        assert_eq!(
            p,
            vec![
                ArgPlacement::Gp(0),
                ArgPlacement::Fp(0),
                ArgPlacement::Gp(2),
                ArgPlacement::Gp(3),
                ArgPlacement::Stack(0),
            ]
        );
    }

    #[test]
    fn mips_o32_fp_sum3_puts_third_double_on_stack() {
        // double a, int x, double b → $f12, $a2, stack (aligned past $a3).
        let classes = [
            ArgClass::Float(FloatKind::F64),
            ArgClass::Int,
            ArgClass::Float(FloatKind::F64),
        ];
        let p = plan_mips32_o32_hardfloat(&classes);
        assert_eq!(
            p,
            vec![
                ArgPlacement::Fp(0),
                ArgPlacement::Gp(2),
                ArgPlacement::Stack(0),
            ]
        );
    }

    #[test]
    fn mips_o32_dstack_third_double_on_stack() {
        let classes = [
            ArgClass::Float(FloatKind::F64),
            ArgClass::Float(FloatKind::F64),
            ArgClass::Float(FloatKind::F64),
        ];
        let p = plan_mips32_o32_hardfloat(&classes);
        assert_eq!(
            p,
            vec![
                ArgPlacement::Fp(0),
                ArgPlacement::Fp(1),
                ArgPlacement::Stack(0),
            ]
        );
    }

    #[test]
    fn format_mentions_kind_width() {
        let text = format_float_bits(1.5f32.to_bits() as u64, true);
        assert!(text.contains("f32"), "{text}");
        let text = format_float_bits(1.5f64.to_bits(), false);
        assert!(text.contains("f64"), "{text}");
    }
}
