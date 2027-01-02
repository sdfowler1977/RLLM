//! The condition-flag model of each instruction set.
//!
//! One table decides which flags a comparison writes and what the carry bit
//! means, so the interpreter that records a trace and the checker that reads
//! that trace cannot describe the same instruction with two different flag
//! models. A flag byte is the emulator's own packing: carry, parity,
//! auxiliary, zero, sign, overflow.
//!
//! The architectures differ in two ways that a single x86-shaped table gets
//! wrong:
//!
//! - A parity flag exists only in the x86 family and describes the low byte
//!   of the result. AArch64's NZCV, RISC-V and MIPS keep no parity flag, so a
//!   comparison on those architectures never states one.
//! - The carry bit of a subtraction is a borrow on x86 and the absence of a
//!   borrow on AArch64: AArch64's C is the carry out of `a + ~b + 1`, so
//!   `cmp a, b` leaves C set when a >= b, while x86's CF is set when a < b.
//!   RISC-V and MIPS keep no condition flags at all.

use super::Arch;

/// The carry bit: a borrow on x86, a carry out on AArch64.
pub const FLAG_CARRY: u8 = 1;
/// The parity bit: x86 only, from the low byte of the result.
pub const FLAG_PARITY: u8 = 2;
/// The auxiliary carry bit: x86 only, never claimed here.
pub const FLAG_AUXILIARY: u8 = 4;
/// The zero bit: ZF on x86, Z on AArch64.
pub const FLAG_ZERO: u8 = 8;
/// The sign bit: SF on x86, N on AArch64.
pub const FLAG_SIGN: u8 = 16;
/// The overflow bit: OF on x86, V on AArch64.
pub const FLAG_OVERFLOW: u8 = 32;

/// What an architecture's comparisons write, and what its carry means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlagModel {
    /// The architecture this model describes.
    pub arch: Arch,
    /// The architecture keeps a parity flag, set from the low byte of the
    /// result.
    pub parity: bool,
    /// The carry bit of a subtraction means a borrow (a < b) rather than a
    /// carry out (a >= b).
    pub carry_is_borrow: bool,
    /// A comparison writes condition flags at all.
    pub compares: bool,
}

impl FlagModel {
    /// The flag model of one architecture.
    pub fn of(arch: Arch) -> FlagModel {
        match arch {
            Arch::X86_64 => FlagModel {
                arch,
                parity: true,
                carry_is_borrow: true,
                compares: true,
            },
            Arch::AArch64 => FlagModel {
                arch,
                parity: false,
                carry_is_borrow: false,
                compares: true,
            },
            Arch::RiscV32 | Arch::RiscV64 | Arch::Mips32 { .. } | Arch::Mips64 { .. } => {
                FlagModel {
                    arch,
                    parity: false,
                    carry_is_borrow: false,
                    compares: false,
                }
            }
        }
    }

    /// The architecture's name, for a check that has to say which model it
    /// used.
    pub fn name(&self) -> &'static str {
        match self.arch {
            Arch::X86_64 => "x86-64",
            Arch::AArch64 => "AArch64",
            Arch::RiscV32 | Arch::RiscV64 => "RISC-V",
            Arch::Mips32 { .. } | Arch::Mips64 { .. } => "MIPS",
        }
    }

    /// The flag bits a comparison on this architecture states. The auxiliary
    /// bit is left out: the pseudo-code never claims it.
    pub fn comparison_mask(&self) -> u8 {
        if !self.compares {
            return 0;
        }
        let base = FLAG_CARRY | FLAG_ZERO | FLAG_SIGN | FLAG_OVERFLOW;
        if self.parity {
            base | FLAG_PARITY
        } else {
            base
        }
    }

    /// The width the packed flag byte describes. A comparison states the
    /// sign, the carry out and the overflow of its own operand width.
    fn width_mask(bits: u32) -> u64 {
        match bits {
            0 => u64::MAX,
            b if b >= 64 => u64::MAX,
            b => (1u64 << b) - 1,
        }
    }

    /// The flags a comparison leaves, packed the way the trace packs them.
    ///
    /// The mnemonics are the three a claim can state: `cmp` (subtract),
    /// `cmn` (add) and `tst`/`test` (and). Returns `None` when the
    /// architecture keeps no condition flags for a comparison to write.
    pub fn compare(&self, mnemonic: &str, left: u64, right: u64, bits: u32) -> Option<u8> {
        if !self.compares {
            return None;
        }
        let mask = Self::width_mask(bits);
        let a = left & mask;
        let b = right & mask;
        let sign = 1u64 << (bits.saturating_sub(1).min(63));
        let mut flags = 0u8;
        let result = match mnemonic {
            "cmp" => {
                let result = a.wrapping_sub(b) & mask;
                if self.carry_is_borrow {
                    if a < b {
                        flags |= FLAG_CARRY;
                    }
                } else if a >= b {
                    flags |= FLAG_CARRY;
                }
                if (a ^ b) & (a ^ result) & sign != 0 {
                    flags |= FLAG_OVERFLOW;
                }
                result
            }
            "cmn" => {
                let result = a.wrapping_add(b) & mask;
                if a.checked_add(b).is_none_or(|sum| sum > mask) {
                    flags |= FLAG_CARRY;
                }
                if (a ^ result) & (b ^ result) & sign != 0 {
                    flags |= FLAG_OVERFLOW;
                }
                result
            }
            "test" | "tst" => a & b,
            _ => return None,
        };
        if result == 0 {
            flags |= FLAG_ZERO;
        }
        if result & sign != 0 {
            flags |= FLAG_SIGN;
        }
        if self.parity && (result as u8).count_ones() % 2 == 0 {
            flags |= FLAG_PARITY;
        }
        Some(flags)
    }

    /// The flags an arithmetic operation leaves, packed the way the trace
    /// packs them.
    pub fn arithmetic(&self, mnemonic: &str, left: u64, right: u64, bits: u32) -> Option<u8> {
        if !self.compares {
            return None;
        }
        let mask = Self::width_mask(bits);
        let a = left & mask;
        let b = right & mask;
        let sign = 1u64 << (bits.saturating_sub(1).min(63));
        let result = match mnemonic {
            "add" | "adds" | "adc" | "adcs" => a.wrapping_add(b) & mask,
            "sub" | "subs" | "sbc" | "sbcs" => a.wrapping_sub(b) & mask,
            "and" | "ands" => a & b,
            "or" | "orr" => a | b,
            "xor" | "eor" => a ^ b,
            _ => return None,
        };
        let mut flags = 0u8;
        if result == 0 {
            flags |= FLAG_ZERO;
        }
        if result & sign != 0 {
            flags |= FLAG_SIGN;
        }
        if self.parity && (result as u8).count_ones() % 2 == 0 {
            flags |= FLAG_PARITY;
        }
        match mnemonic {
            "add" | "adds" | "adc" | "adcs" => {
                if a.checked_add(b).is_none_or(|sum| sum > mask) {
                    flags |= FLAG_CARRY;
                }
                if (a ^ result) & (b ^ result) & sign != 0 {
                    flags |= FLAG_OVERFLOW;
                }
            }
            "sub" | "subs" | "sbc" | "sbcs" => {
                if self.carry_is_borrow {
                    if a < b {
                        flags |= FLAG_CARRY;
                    }
                } else if a >= b {
                    flags |= FLAG_CARRY;
                }
                if (a ^ b) & (a ^ result) & sign != 0 {
                    flags |= FLAG_OVERFLOW;
                }
            }
            _ => {}
        }
        Some(flags)
    }

    /// Whether the architecture's carry bit reads as "one operand is not
    /// below the other" for an unsigned comparison.
    pub fn carry_holds_above(&self) -> bool {
        !self.carry_is_borrow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aarch64_cmp_sets_no_parity_and_a_carry_out() {
        let model = FlagModel::of(Arch::AArch64);
        assert_eq!(model.comparison_mask(), FLAG_CARRY | FLAG_ZERO | FLAG_SIGN | FLAG_OVERFLOW);
        // AArch64's C is the absence of a borrow: 0x200 >= 0x104 leaves C set
        // and the difference 0xfc positive.
        assert_eq!(model.compare("cmp", 0x200, 0x104, 64), Some(FLAG_CARRY));
        // Equal operands leave C and Z, and never a parity flag.
        assert_eq!(model.compare("cmp", 0x104, 0x104, 64), Some(FLAG_CARRY | FLAG_ZERO));
        // 0x104 < 0x200: C is clear and the difference is negative.
        assert_eq!(model.compare("cmp", 0x104, 0x200, 64), Some(FLAG_SIGN));
        // The recorded sve_scale contradiction: 0x4000000000000000 vs 0x104.
        // AArch64 states C alone; the x86-shaped table stated parity alone.
        assert_eq!(model.compare("cmp", 0x4000_0000_0000_0000, 0x104, 64), Some(FLAG_CARRY));
        let x86 = FlagModel::of(Arch::X86_64);
        assert_eq!(x86.compare("cmp", 0x4000_0000_0000_0000, 0x104, 64), Some(FLAG_PARITY));
    }

    #[test]
    fn x86_cmp_sets_parity_and_a_borrow() {
        let model = FlagModel::of(Arch::X86_64);
        assert_eq!(
            model.comparison_mask(),
            FLAG_CARRY | FLAG_PARITY | FLAG_ZERO | FLAG_SIGN | FLAG_OVERFLOW
        );
        // 0x0 - 0x104 = 0xfffffffffffffefc: borrow set, sign set, and the low
        // byte 0xfc holds six bits, an even count, so parity is set.
        assert_eq!(
            model.compare("cmp", 0, 0x104, 64),
            Some(FLAG_CARRY | FLAG_PARITY | FLAG_SIGN)
        );
        // 0x104 - 0x104 = 0: zero and parity (an empty low byte has an even
        // count of bits), and no borrow.
        assert_eq!(model.compare("cmp", 0x104, 0x104, 64), Some(FLAG_ZERO | FLAG_PARITY));
    }

    #[test]
    fn riscv_and_mips_state_no_comparison_flags() {
        for arch in [
            Arch::RiscV64,
            Arch::RiscV32,
            Arch::Mips64 { little_endian: true },
            Arch::Mips32 { little_endian: false },
        ] {
            let model = FlagModel::of(arch);
            assert!(!model.compares);
            assert_eq!(model.comparison_mask(), 0);
            assert_eq!(model.compare("cmp", 1, 2, 64), None);
            assert_eq!(model.arithmetic("add", 1, 2, 64), None);
        }
    }
}
