//! Per-architecture register name resolution for emulator overrides.
//!
//! Names are case-insensitive and validated against the image architecture.
//! A name from another architecture is an error that names the image arch.
//! Integer, hex, `f32:`/`f64:` float, and hex dumps (vector registers, up
//! to the architectural width) are accepted as values.

use super::abi_float::{is_float_literal, parse_float_literal, FloatKind};
use super::Arch;

/// A typed register override after name resolution.
///
/// x86-64 GP / fs_base / gs_base / rflags carry the name only: the caller
/// re-reads the value text as an integer so existing GP plumbing stays
/// unchanged. Vector, x87, and non-x86 overrides store the parsed payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RegOverride {
    /// x86-64 GP: rax=0 … r15=15, rip=16.
    X86Gp(usize),
    X86FsBase,
    X86GsBase,
    X86Rflags,
    /// xmm0..15, 16 bytes, memory (little-endian lane) order.
    X86Xmm { index: u8, bytes: [u8; 16] },
    /// ymm0..15, 32 bytes.
    X86Ymm { index: u8, bytes: [u8; 32] },
    /// st0..st7 — 64-bit payload (extended modelled as f64 bits).
    X87St { index: u8, bits: u64 },
    /// AArch64 x0..x30.
    A64X(u8, u64),
    /// AArch64 w0..w30 (writes low 32, zeros high).
    A64W(u8, u32),
    A64Sp(u64),
    /// v/q 128-bit.
    A64V { index: u8, bytes: [u8; 16] },
    /// d = low 64 of v.
    A64D { index: u8, bits: u64 },
    /// s = low 32 of v.
    A64S { index: u8, bits: u32 },
    /// SVE z0..z31; `bytes` length is the supplied width, at most 256.
    A64Z { index: u8, bytes: Vec<u8> },
    /// SVE p0..p15 predicate bits (low 64 of the predicate).
    A64P { index: u8, bits: u64 },
    /// RISC-V x0..x31 (writes to x0 are ignored by the engine).
    RvX(u8, u64),
    RvF(u8, u64),
    /// MIPS gpr / fpr.
    MipsGpr(u8, u64),
    MipsFpr(u8, u64),
}

/// Parse register `name` and `value` for `arch`.
pub(crate) fn parse_reg_override(arch: Arch, name: &str, value: &str) -> Result<RegOverride, String> {
    let lower = name.trim().to_ascii_lowercase();
    let value = value.trim();
    match arch {
        Arch::X86_64 => parse_x86(&lower, value),
        Arch::AArch64 => parse_aarch64(&lower, value),
        Arch::RiscV64 | Arch::RiscV32 => parse_riscv(arch, &lower, value),
        Arch::Mips64 | Arch::Mips32 => parse_mips(arch, &lower, value),
    }
}

fn arch_err(arch: Arch, name: &str) -> String {
    format!("{name} is not a register on {}", arch.name())
}

fn parse_int_or_float_bits(text: &str) -> Result<u64, String> {
    if is_float_literal(text) {
        let (bits, kind) = parse_float_literal(text)?;
        return Ok(match kind {
            FloatKind::F32 => bits & 0xffff_ffff,
            FloatKind::F64 => bits,
        });
    }
    parse_int_text(text)
}

fn parse_int_text(text: &str) -> Result<u64, String> {
    if text.starts_with("0x") || text.starts_with("0X") {
        let digits = &text[2..];
        if digits.is_empty() || digits.len() > 16 {
            return Err(format!("{text} is not a hexadecimal integer"));
        }
        return u64::from_str_radix(digits, 16)
            .map_err(|_| format!("{text} is not a hexadecimal integer"));
    }
    if let Some(neg) = text.strip_prefix('-') {
        let magnitude: i128 = neg
            .parse()
            .map_err(|_| format!("{text} is not an integer"))?;
        return Ok((magnitude as i64) as u64);
    }
    text.parse::<i128>()
        .map(|v| v as u64)
        .map_err(|_| format!("{text} is not an integer"))
}

fn parse_hex_bytes(text: &str, want: usize) -> Result<Vec<u8>, String> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if digits.is_empty() {
        return Ok(vec![0u8; want]);
    }
    if digits.len() % 2 != 0 {
        return Err(format!("{text} is not an even number of hexadecimal digits"));
    }
    if digits.len() / 2 > want {
        return Err(format!(
            "{text} is wider than {want} bytes for this register"
        ));
    }
    let raw = parse_hex_digit_pairs(digits)?;
    let mut out = vec![0u8; want];
    // Byte dump is low-address-first (xmm / v memory order).
    out[..raw.len()].copy_from_slice(&raw);
    Ok(out)
}

fn parse_hex_digit_pairs(digits: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(digits.len() / 2);
    let bytes = digits.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let high = (bytes[i] as char).to_digit(16);
        let low = (bytes[i + 1] as char).to_digit(16);
        let (Some(h), Some(l)) = (high, low) else {
            return Err(format!("{digits} is not hexadecimal"));
        };
        out.push((h * 16 + l) as u8);
        i += 2;
    }
    Ok(out)
}

/// Parse `text` into `width` bytes: integer, `f32:`/`f64:`, or a hex dump
/// no longer than `width`.
pub(crate) fn parse_register_value(text: &str, width: usize) -> Result<Vec<u8>, String> {
    parse_vec_value(text.trim(), width)
}

fn parse_vec_value(text: &str, width: usize) -> Result<Vec<u8>, String> {
    // Hex dumps first: an even-length digit string may contain `e`, which
    // would otherwise look like a decimal exponent (`2e3`).
    if text.starts_with("0x") || text.starts_with("0X") {
        return parse_hex_bytes(text, width);
    }
    if text.len() >= 2
        && text.len() % 2 == 0
        && text.bytes().all(|b| b.is_ascii_hexdigit())
        && !text.contains('.')
    {
        return parse_hex_bytes(text, width);
    }
    if is_float_literal(text) {
        let (bits, kind) = parse_float_literal(text)?;
        let mut out = vec![0u8; width];
        match kind {
            FloatKind::F32 => {
                let n = width.min(4);
                out[..n].copy_from_slice(&(bits as u32).to_le_bytes()[..n]);
            }
            FloatKind::F64 => {
                let n = width.min(8);
                out[..n].copy_from_slice(&bits.to_le_bytes()[..n]);
            }
        }
        return Ok(out);
    }
    let v = parse_int_text(text)?;
    let mut out = vec![0u8; width];
    let raw = v.to_le_bytes();
    let n = width.min(8);
    out[..n].copy_from_slice(&raw[..n]);
    Ok(out)
}

const X86_GP: [&str; 17] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
    "r13", "r14", "r15", "rip",
];

const SVE_Z_WIDTH: usize = 256;
const SVE_P_WIDTH: usize = 32;

fn parse_x86(name: &str, value: &str) -> Result<RegOverride, String> {
    if name == "fs_base" {
        parse_int_text(value)?;
        return Ok(RegOverride::X86FsBase);
    }
    if name == "gs_base" {
        parse_int_text(value)?;
        return Ok(RegOverride::X86GsBase);
    }
    if name == "rflags" || name == "eflags" {
        parse_int_text(value)?;
        return Ok(RegOverride::X86Rflags);
    }
    if let Some(idx) = X86_GP.iter().position(|n| *n == name) {
        parse_int_text(value)?;
        return Ok(RegOverride::X86Gp(idx));
    }
    if let Some(n) = name.strip_prefix("xmm") {
        let index: u8 = n.parse().map_err(|_| arch_err(Arch::X86_64, name))?;
        if index > 15 {
            return Err(arch_err(Arch::X86_64, name));
        }
        let bytes = parse_register_value(value, 16)?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&bytes);
        return Ok(RegOverride::X86Xmm { index, bytes: arr });
    }
    if let Some(n) = name.strip_prefix("ymm") {
        let index: u8 = n.parse().map_err(|_| arch_err(Arch::X86_64, name))?;
        if index > 15 {
            return Err(arch_err(Arch::X86_64, name));
        }
        let bytes = parse_register_value(value, 32)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        return Ok(RegOverride::X86Ymm { index, bytes: arr });
    }
    if let Some(n) = name.strip_prefix("st") {
        let index: u8 = n.parse().map_err(|_| arch_err(Arch::X86_64, name))?;
        if index > 7 {
            return Err(arch_err(Arch::X86_64, name));
        }
        let bits = parse_int_or_float_bits(value)?;
        return Ok(RegOverride::X87St { index, bits });
    }
    Err(arch_err(Arch::X86_64, name))
}

fn parse_aarch64(name: &str, value: &str) -> Result<RegOverride, String> {
    if name == "sp" || name == "wsp" {
        return Ok(RegOverride::A64Sp(parse_int_text(value)?));
    }
    if let Some(n) = name.strip_prefix('x') {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                if index <= 30 {
                    return Ok(RegOverride::A64X(index, parse_int_text(value)?));
                }
            }
        }
    }
    if let Some(n) = name.strip_prefix('w') {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                if index <= 30 {
                    return Ok(RegOverride::A64W(index, parse_int_text(value)? as u32));
                }
            }
        }
    }
    for (prefix, width) in [("v", 16usize), ("q", 16)] {
        if let Some(n) = name.strip_prefix(prefix) {
            if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                if let Ok(index) = n.parse::<u8>() {
                    if index <= 31 {
                        let bytes = parse_register_value(value, width)?;
                        let mut arr = [0u8; 16];
                        arr.copy_from_slice(&bytes[..16.min(bytes.len())]);
                        return Ok(RegOverride::A64V { index, bytes: arr });
                    }
                }
            }
        }
    }
    if let Some(n) = name.strip_prefix('d') {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                if index <= 31 {
                    return Ok(RegOverride::A64D {
                        index,
                        bits: parse_int_or_float_bits(value)?,
                    });
                }
            }
        }
    }
    if let Some(n) = name.strip_prefix('s') {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                if index <= 31 {
                    return Ok(RegOverride::A64S {
                        index,
                        bits: parse_int_or_float_bits(value)? as u32,
                    });
                }
            }
        }
    }
    if let Some(n) = name.strip_prefix('z') {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                if index <= 31 {
                    let width = if is_float_literal(value) || looks_like_int(value) {
                        16
                    } else {
                        SVE_Z_WIDTH
                    };
                    let bytes = parse_register_value(value, width)?;
                    let bytes = trim_trailing_zeros_keep(bytes, 16);
                    return Ok(RegOverride::A64Z { index, bytes });
                }
            }
        }
    }
    if let Some(n) = name.strip_prefix('p') {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                if index <= 15 {
                    let bits = if is_float_literal(value) {
                        parse_int_or_float_bits(value)?
                    } else if value.bytes().all(|b| b.is_ascii_hexdigit()) && value.len() > 16 {
                        let bytes = parse_hex_bytes(value, SVE_P_WIDTH)?;
                        let mut bits = 0u64;
                        for (i, b) in bytes.iter().take(8).enumerate() {
                            bits |= (*b as u64) << (8 * i);
                        }
                        bits
                    } else {
                        parse_int_text(value)?
                    };
                    return Ok(RegOverride::A64P { index, bits });
                }
            }
        }
    }
    Err(arch_err(Arch::AArch64, name))
}

fn looks_like_int(text: &str) -> bool {
    parse_int_text(text).is_ok() && !is_float_literal(text)
}

fn trim_trailing_zeros_keep(mut bytes: Vec<u8>, keep: usize) -> Vec<u8> {
    while bytes.len() > keep && bytes.last() == Some(&0) {
        bytes.pop();
    }
    bytes
}

fn parse_riscv(arch: Arch, name: &str, value: &str) -> Result<RegOverride, String> {
    let bits = parse_int_or_float_bits(value)?;
    let alias = match name {
        "zero" => Some(0u8),
        "ra" => Some(1),
        "sp" => Some(2),
        "gp" => Some(3),
        "tp" => Some(4),
        "fp" => Some(8),
        _ => None,
    };
    if let Some(i) = alias {
        return Ok(RegOverride::RvX(i, bits));
    }
    if let Some(n) = name.strip_prefix('x') {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                if index <= 31 {
                    return Ok(RegOverride::RvX(index, bits));
                }
            }
        }
    }
    if let Some(n) = name.strip_prefix('a') {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                if index <= 7 {
                    return Ok(RegOverride::RvX(10 + index, bits));
                }
            }
        }
    }
    // t0..t6 → x5..x7, x28..x31
    if let Some(n) = name.strip_prefix('t') {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                let reg = match index {
                    0..=2 => 5 + index,
                    3..=6 => 28 + (index - 3),
                    _ => 255,
                };
                if reg <= 31 {
                    return Ok(RegOverride::RvX(reg, bits));
                }
            }
        }
    }
    // s0..s11 → x8..x9, x18..x27
    if let Some(n) = name.strip_prefix('s') {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                let reg = match index {
                    0..=1 => 8 + index,
                    2..=11 => 18 + (index - 2),
                    _ => 255,
                };
                if reg <= 31 {
                    return Ok(RegOverride::RvX(reg, bits));
                }
            }
        }
    }
    if let Some(n) = name.strip_prefix("fa") {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                if index <= 7 {
                    return Ok(RegOverride::RvF(10 + index, bits));
                }
            }
        }
    }
    if let Some(n) = name.strip_prefix("ft") {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                let reg = match index {
                    0..=7 => index,
                    8..=11 => 28 + (index - 8),
                    _ => 255,
                };
                if reg <= 31 {
                    return Ok(RegOverride::RvF(reg, bits));
                }
            }
        }
    }
    if let Some(n) = name.strip_prefix("fs") {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                let reg = match index {
                    0..=1 => 8 + index,
                    2..=11 => 18 + (index - 2),
                    _ => 255,
                };
                if reg <= 31 {
                    return Ok(RegOverride::RvF(reg, bits));
                }
            }
        }
    }
    if let Some(n) = name.strip_prefix('f') {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                if index <= 31 {
                    return Ok(RegOverride::RvF(index, bits));
                }
            }
        }
    }
    Err(arch_err(arch, name))
}

fn parse_mips(arch: Arch, name: &str, value: &str) -> Result<RegOverride, String> {
    let bits = parse_int_or_float_bits(value)?;
    let bare = name.strip_prefix('$').unwrap_or(name);
    if let Some(n) = bare.strip_prefix('f') {
        if n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(index) = n.parse::<u8>() {
                if index <= 31 {
                    return Ok(RegOverride::MipsFpr(index, bits));
                }
            }
        }
    }
    if let Ok(index) = bare.parse::<u8>() {
        if index <= 31 {
            return Ok(RegOverride::MipsGpr(index, bits));
        }
    }
    let gpr = match bare {
        "zero" => Some(0u8),
        "at" => Some(1),
        "v0" => Some(2),
        "v1" => Some(3),
        "a0" => Some(4),
        "a1" => Some(5),
        "a2" => Some(6),
        "a3" => Some(7),
        "a4" if matches!(arch, Arch::Mips64) => Some(8),
        "a5" if matches!(arch, Arch::Mips64) => Some(9),
        "a6" if matches!(arch, Arch::Mips64) => Some(10),
        "a7" if matches!(arch, Arch::Mips64) => Some(11),
        // n64: $t0..$t3 are $12..$15; o32: $t0..$t7 are $8..$15
        "t0" => Some(if matches!(arch, Arch::Mips64) { 12 } else { 8 }),
        "t1" => Some(if matches!(arch, Arch::Mips64) { 13 } else { 9 }),
        "t2" => Some(if matches!(arch, Arch::Mips64) { 14 } else { 10 }),
        "t3" => Some(if matches!(arch, Arch::Mips64) { 15 } else { 11 }),
        "t4" => Some(12),
        "t5" => Some(13),
        "t6" => Some(14),
        "t7" => Some(15),
        "s0" => Some(16),
        "s1" => Some(17),
        "s2" => Some(18),
        "s3" => Some(19),
        "s4" => Some(20),
        "s5" => Some(21),
        "s6" => Some(22),
        "s7" => Some(23),
        "t8" => Some(24),
        "t9" => Some(25),
        "k0" => Some(26),
        "k1" => Some(27),
        "gp" => Some(28),
        "sp" => Some(29),
        "fp" | "s8" => Some(30),
        "ra" => Some(31),
        _ => None,
    };
    if let Some(i) = gpr {
        return Ok(RegOverride::MipsGpr(i, bits));
    }
    Err(arch_err(arch, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_accepts_gp_xmm_ymm_st_and_rejects_aarch64_names() {
        assert_eq!(
            parse_reg_override(Arch::X86_64, "RAX", "0x10").unwrap(),
            RegOverride::X86Gp(0)
        );
        assert_eq!(
            parse_reg_override(Arch::X86_64, "rip", "0x401000").unwrap(),
            RegOverride::X86Gp(16)
        );
        assert_eq!(
            parse_reg_override(Arch::X86_64, "fs_base", "1").unwrap(),
            RegOverride::X86FsBase
        );
        assert_eq!(
            parse_reg_override(Arch::X86_64, "gs_base", "2").unwrap(),
            RegOverride::X86GsBase
        );
        assert_eq!(
            parse_reg_override(Arch::X86_64, "rflags", "0x202").unwrap(),
            RegOverride::X86Rflags
        );
        let r = parse_reg_override(Arch::X86_64, "xmm0", "f64:1.0").unwrap();
        match r {
            RegOverride::X86Xmm { index, bytes } => {
                assert_eq!(index, 0);
                assert_eq!(f64::from_le_bytes(bytes[..8].try_into().unwrap()), 1.0);
            }
            other => panic!("unexpected {other:?}"),
        }
        let r = parse_reg_override(Arch::X86_64, "ymm15", "00112233").unwrap();
        match r {
            RegOverride::X86Ymm { index, bytes } => {
                assert_eq!(index, 15);
                assert_eq!(&bytes[..4], &[0x00, 0x11, 0x22, 0x33]);
            }
            other => panic!("{other:?}"),
        }
        let r = parse_reg_override(Arch::X86_64, "st0", "f64:2.5").unwrap();
        match r {
            RegOverride::X87St { index, bits } => {
                assert_eq!(index, 0);
                assert_eq!(f64::from_bits(bits), 2.5);
            }
            other => panic!("{other:?}"),
        }
        let err = parse_reg_override(Arch::X86_64, "x0", "1").unwrap_err();
        assert!(err.contains("x86-64"), "{err}");
        let err = parse_reg_override(Arch::X86_64, "xmm16", "0").unwrap_err();
        assert!(err.contains("x86-64"), "{err}");
        assert!(parse_reg_override(Arch::X86_64, "rax", "nope").is_err());
    }

    #[test]
    fn x86_vector_hex_width() {
        let dump = "00112233445566778899aabbccddeeff";
        let r = parse_reg_override(Arch::X86_64, "XMM1", dump).unwrap();
        match r {
            RegOverride::X86Xmm { index, bytes } => {
                assert_eq!(index, 1);
                assert_eq!(bytes[0], 0x00);
                assert_eq!(bytes[15], 0xff);
            }
            other => panic!("{other:?}"),
        }
        let too_wide = format!("{dump}00");
        assert!(parse_reg_override(Arch::X86_64, "xmm0", &too_wide).is_err());
        let v = parse_register_value("f32:1.5", 16).unwrap();
        assert_eq!(&v[..4], &1.5f32.to_le_bytes());
    }

    #[test]
    fn aarch64_x_and_v() {
        let r = parse_reg_override(Arch::AArch64, "X0", "0x42").unwrap();
        assert_eq!(r, RegOverride::A64X(0, 0x42));
        let r = parse_reg_override(Arch::AArch64, "w30", "7").unwrap();
        assert_eq!(r, RegOverride::A64W(30, 7));
        let r = parse_reg_override(Arch::AArch64, "sp", "0x1000").unwrap();
        assert_eq!(r, RegOverride::A64Sp(0x1000));
        let r = parse_reg_override(Arch::AArch64, "s0", "f32:1.5").unwrap();
        match r {
            RegOverride::A64S { index, bits } => {
                assert_eq!(index, 0);
                assert_eq!(f32::from_bits(bits), 1.5);
            }
            other => panic!("{other:?}"),
        }
        let r = parse_reg_override(Arch::AArch64, "d1", "f64:2.0").unwrap();
        match r {
            RegOverride::A64D { index, bits } => {
                assert_eq!(index, 1);
                assert_eq!(f64::from_bits(bits), 2.0);
            }
            other => panic!("{other:?}"),
        }
        let r = parse_reg_override(Arch::AArch64, "v2", "aabb").unwrap();
        match r {
            RegOverride::A64V { index, bytes } => {
                assert_eq!(index, 2);
                assert_eq!(&bytes[..2], &[0xaa, 0xbb]);
            }
            other => panic!("{other:?}"),
        }
        let r = parse_reg_override(Arch::AArch64, "q3", "0x01").unwrap();
        match r {
            RegOverride::A64V { index, .. } => assert_eq!(index, 3),
            other => panic!("{other:?}"),
        }
        let r = parse_reg_override(Arch::AArch64, "z0", "f64:1.0").unwrap();
        match r {
            RegOverride::A64Z { index, bytes } => {
                assert_eq!(index, 0);
                assert_eq!(f64::from_le_bytes(bytes[..8].try_into().unwrap()), 1.0);
            }
            other => panic!("{other:?}"),
        }
        let r = parse_reg_override(Arch::AArch64, "p15", "0xff").unwrap();
        match r {
            RegOverride::A64P { index, bits } => {
                assert_eq!(index, 15);
                assert_eq!(bits, 0xff);
            }
            other => panic!("{other:?}"),
        }
        let err = parse_reg_override(Arch::AArch64, "rax", "1").unwrap_err();
        assert!(err.contains("aarch64"), "{err}");
        let err = parse_reg_override(Arch::AArch64, "x31", "1").unwrap_err();
        assert!(err.contains("aarch64"), "{err}");
    }

    #[test]
    fn riscv_aliases() {
        let r = parse_reg_override(Arch::RiscV64, "a0", "7").unwrap();
        assert_eq!(r, RegOverride::RvX(10, 7));
        assert_eq!(
            parse_reg_override(Arch::RiscV64, "zero", "1").unwrap(),
            RegOverride::RvX(0, 1)
        );
        assert_eq!(
            parse_reg_override(Arch::RiscV32, "ra", "2").unwrap(),
            RegOverride::RvX(1, 2)
        );
        assert_eq!(
            parse_reg_override(Arch::RiscV64, "sp", "3").unwrap(),
            RegOverride::RvX(2, 3)
        );
        assert_eq!(
            parse_reg_override(Arch::RiscV64, "gp", "4").unwrap(),
            RegOverride::RvX(3, 4)
        );
        assert_eq!(
            parse_reg_override(Arch::RiscV64, "tp", "5").unwrap(),
            RegOverride::RvX(4, 5)
        );
        assert_eq!(
            parse_reg_override(Arch::RiscV64, "fp", "6").unwrap(),
            RegOverride::RvX(8, 6)
        );
        assert_eq!(
            parse_reg_override(Arch::RiscV64, "t0", "1").unwrap(),
            RegOverride::RvX(5, 1)
        );
        assert_eq!(
            parse_reg_override(Arch::RiscV64, "t6", "1").unwrap(),
            RegOverride::RvX(31, 1)
        );
        assert_eq!(
            parse_reg_override(Arch::RiscV64, "s0", "1").unwrap(),
            RegOverride::RvX(8, 1)
        );
        assert_eq!(
            parse_reg_override(Arch::RiscV64, "s11", "1").unwrap(),
            RegOverride::RvX(27, 1)
        );
        let r = parse_reg_override(Arch::RiscV64, "fa0", "f64:2.0").unwrap();
        match r {
            RegOverride::RvF(10, bits) => assert_eq!(f64::from_bits(bits), 2.0),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            parse_reg_override(Arch::RiscV64, "ft0", "0").unwrap(),
            RegOverride::RvF(0, 0)
        );
        assert_eq!(
            parse_reg_override(Arch::RiscV64, "ft11", "0").unwrap(),
            RegOverride::RvF(31, 0)
        );
        assert_eq!(
            parse_reg_override(Arch::RiscV64, "fs0", "0").unwrap(),
            RegOverride::RvF(8, 0)
        );
        assert_eq!(
            parse_reg_override(Arch::RiscV64, "f31", "0").unwrap(),
            RegOverride::RvF(31, 0)
        );
        let err = parse_reg_override(Arch::RiscV64, "xmm0", "0").unwrap_err();
        assert!(err.contains("riscv64"), "{err}");
        let err = parse_reg_override(Arch::RiscV32, "rdi", "0").unwrap_err();
        assert!(err.contains("riscv32"), "{err}");
    }

    #[test]
    fn mips_dollar_optional() {
        let a = parse_reg_override(Arch::Mips32, "$a0", "1").unwrap();
        let b = parse_reg_override(Arch::Mips32, "a0", "1").unwrap();
        assert_eq!(a, b);
        assert_eq!(a, RegOverride::MipsGpr(4, 1));
        assert_eq!(
            parse_reg_override(Arch::Mips32, "$0", "0").unwrap(),
            RegOverride::MipsGpr(0, 0)
        );
        let r = parse_reg_override(Arch::Mips64, "a4", "9").unwrap();
        assert_eq!(r, RegOverride::MipsGpr(8, 9));
        assert_eq!(
            parse_reg_override(Arch::Mips64, "$a7", "0").unwrap(),
            RegOverride::MipsGpr(11, 0)
        );
        let err = parse_reg_override(Arch::Mips32, "a4", "1").unwrap_err();
        assert!(err.contains("mips32"), "{err}");
        let r = parse_reg_override(Arch::Mips64, "$f12", "f64:1.0").unwrap();
        match r {
            RegOverride::MipsFpr(12, bits) => assert_eq!(f64::from_bits(bits), 1.0),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            parse_reg_override(Arch::Mips32, "t0", "1").unwrap(),
            RegOverride::MipsGpr(8, 1)
        );
        assert_eq!(
            parse_reg_override(Arch::Mips64, "t0", "1").unwrap(),
            RegOverride::MipsGpr(12, 1)
        );
        let err = parse_reg_override(Arch::Mips64, "xmm0", "0").unwrap_err();
        assert!(err.contains("mips64"), "{err}");
    }
}
