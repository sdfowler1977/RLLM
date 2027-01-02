//! Map non-x86 engine outcomes into the certificate step/run shapes.
//!
//! The certificate layer stores sixteen general registers and one packed
//! flag byte (the x86-64 layout). AArch64, RISC-V, and MIPS engines hold
//! larger files; these helpers copy the first sixteen GPRs into that
//! array and fold AArch64 NZCV into the certificate flag bits.

use super::{CertificateCall, CertificateRun, CertificateStep, Stop};

/// Certificate flag bits, matching the x86 packer: CF, ZF, SF, OF.
pub(crate) const FLAG_CF: u8 = 1;
pub(crate) const FLAG_ZF: u8 = 8;
pub(crate) const FLAG_SF: u8 = 16;
pub(crate) const FLAG_OF: u8 = 32;

/// Where one certificate slot takes its word from: a numbered register of the
/// engine's own general or floating-point file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SlotSource {
    Gpr(usize),
    Fpr(usize),
}

/// One architecture's sixteen certificate slots: the name a claim uses and
/// the register the engine copies into that slot.
///
/// The names and the packing are one table on purpose. A claim that says
/// `a0 = compare(...)` is checked against slot 0, so slot 0 must be the word
/// the engine wrote for a0; two separate lists would let the trace and the
/// checker describe the same instruction with different registers.
pub(crate) struct SlotLayout {
    pub names: [&'static str; 16],
    pub sources: [SlotSource; 16],
}

/// The x86-64 certificate layout: the engine's own register order.
pub(crate) const X86_LAYOUT: SlotLayout = SlotLayout {
    names: [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ],
    sources: [
        SlotSource::Gpr(0),
        SlotSource::Gpr(1),
        SlotSource::Gpr(2),
        SlotSource::Gpr(3),
        SlotSource::Gpr(4),
        SlotSource::Gpr(5),
        SlotSource::Gpr(6),
        SlotSource::Gpr(7),
        SlotSource::Gpr(8),
        SlotSource::Gpr(9),
        SlotSource::Gpr(10),
        SlotSource::Gpr(11),
        SlotSource::Gpr(12),
        SlotSource::Gpr(13),
        SlotSource::Gpr(14),
        SlotSource::Gpr(15),
    ],
};

/// The AArch64 certificate layout: `x0..x15`. `x16..x30` and `sp` hold no
/// slot; a claim about them has nothing to read and says so.
pub(crate) const AARCH64_LAYOUT: SlotLayout = SlotLayout {
    names: [
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
        "x14", "x15",
    ],
    sources: [
        SlotSource::Gpr(0),
        SlotSource::Gpr(1),
        SlotSource::Gpr(2),
        SlotSource::Gpr(3),
        SlotSource::Gpr(4),
        SlotSource::Gpr(5),
        SlotSource::Gpr(6),
        SlotSource::Gpr(7),
        SlotSource::Gpr(8),
        SlotSource::Gpr(9),
        SlotSource::Gpr(10),
        SlotSource::Gpr(11),
        SlotSource::Gpr(12),
        SlotSource::Gpr(13),
        SlotSource::Gpr(14),
        SlotSource::Gpr(15),
    ],
};

/// The RISC-V certificate layout: the ABI argument registers `a0..a7`, the
/// stack and return pointers, two temporaries, `s0` and three floating-point
/// arguments. These are the registers a claim can name.
pub(crate) const RISCV_LAYOUT: SlotLayout = SlotLayout {
    names: [
        "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "sp", "ra", "t0", "t1", "s0", "fa0",
        "fa1", "fa2",
    ],
    sources: [
        SlotSource::Gpr(10),
        SlotSource::Gpr(11),
        SlotSource::Gpr(12),
        SlotSource::Gpr(13),
        SlotSource::Gpr(14),
        SlotSource::Gpr(15),
        SlotSource::Gpr(16),
        SlotSource::Gpr(17),
        SlotSource::Gpr(2),
        SlotSource::Gpr(1),
        SlotSource::Gpr(5),
        SlotSource::Gpr(6),
        SlotSource::Gpr(8),
        SlotSource::Fpr(10),
        SlotSource::Fpr(11),
        SlotSource::Fpr(12),
    ],
};

/// The MIPS certificate layout: the return, argument and saved-pointer
/// registers, the assembler temporary, and the floating-point return and
/// argument registers.
pub(crate) const MIPS_LAYOUT: SlotLayout = SlotLayout {
    names: [
        "$v0", "$v1", "$a0", "$a1", "$a2", "$a3", "$at", "$sp", "$ra", "$fp", "$f0", "$f2",
        "$f12", "$f13", "$f14", "$f15",
    ],
    sources: [
        SlotSource::Gpr(2),
        SlotSource::Gpr(3),
        SlotSource::Gpr(4),
        SlotSource::Gpr(5),
        SlotSource::Gpr(6),
        SlotSource::Gpr(7),
        SlotSource::Gpr(1),
        SlotSource::Gpr(29),
        SlotSource::Gpr(31),
        SlotSource::Gpr(30),
        SlotSource::Fpr(0),
        SlotSource::Fpr(2),
        SlotSource::Fpr(12),
        SlotSource::Fpr(13),
        SlotSource::Fpr(14),
        SlotSource::Fpr(15),
    ],
};

/// Copy one layout's registers out of an engine's own files.
///
/// A source the engine does not carry leaves the slot zero.
pub(crate) fn pack_layout(layout: &SlotLayout, gpr: &[u64], fpr: &[u64]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (slot, source) in layout.sources.iter().enumerate() {
        out[slot] = match source {
            SlotSource::Gpr(index) => gpr.get(*index).copied().unwrap_or(0),
            SlotSource::Fpr(index) => fpr.get(*index).copied().unwrap_or(0),
        };
    }
    out
}

/// Pack an engine's general registers into the x86-64 certificate layout.
///
/// Short slices leave the remaining slots zero. Extra words are ignored.
pub(crate) fn pack_regs16(src: &[u64]) -> [u64; 16] {
    pack_layout(&X86_LAYOUT, src, &[])
}

/// Pack AArch64 `x0..x15` into the certificate's 16-slot array.
///
/// `x16..x30` and `sp` hold no slot; pass the engine's `x: [u64; 31]` (or a
/// 16-word prefix) as `src`.
pub(crate) fn pack_aarch64_regs(src: &[u64]) -> [u64; 16] {
    pack_layout(&AARCH64_LAYOUT, src, &[])
}

/// Pack RISC-V `x[32]` and `f[32]` into the certificate layout.
pub(crate) fn pack_riscv_regs(x: &[u64; 32], f: &[u64; 32]) -> [u64; 16] {
    pack_layout(&RISCV_LAYOUT, x, f)
}

/// Pack MIPS `gpr[32]` and `fpr[32]` into the certificate layout.
pub(crate) fn pack_mips_regs(gpr: &[u64; 32], fpr: &[u64; 32]) -> [u64; 16] {
    pack_layout(&MIPS_LAYOUT, gpr, fpr)
}

/// Map AArch64 NZCV onto the certificate flag byte.
///
/// `nzcv` uses the engine's packing: N=bit3, Z=bit2, C=bit1, V=bit0
/// (see `aarch64::Machine::nzcv`). Those become SF, ZF, CF, OF so the
/// certificate's flag predicates (`flags.negative`, `flags.zero`,
/// `flags.carry`, `flags.overflow`) read the same conditions.
pub(crate) fn pack_nzcv_to_flags(nzcv: u8) -> u8 {
    let mut flags = 0u8;
    if nzcv & 1 != 0 {
        flags |= FLAG_OF;
    }
    if nzcv & 2 != 0 {
        flags |= FLAG_CF;
    }
    if nzcv & 4 != 0 {
        flags |= FLAG_ZF;
    }
    if nzcv & 8 != 0 {
        flags |= FLAG_SF;
    }
    flags
}

/// Build one certificate step from an engine observation.
///
/// `operand_size` defaults to the instruction length (capped at 8) when
/// the caller passes 0. `next_rip` is `addr + bytes.len()`; `call_target`
/// and `reads` are empty. Use [`certificate_step_flow`] when the next PC
/// is not sequential.
pub(crate) fn certificate_step(
    addr: u64,
    bytes: &[u8],
    regs_before: [u64; 16],
    regs_after: [u64; 16],
    flags_before: u8,
    flags_after: u8,
    writes: Vec<(u64, Vec<u8>)>,
) -> CertificateStep {
    certificate_step_flow(
        addr,
        bytes,
        regs_before,
        regs_after,
        flags_before,
        flags_after,
        writes,
        addr.wrapping_add(bytes.len() as u64),
        None,
        Vec::new(),
        0,
    )
}

/// Certificate step with an explicit next PC, optional call target, and
/// recorded reads.
pub(crate) fn certificate_step_flow(
    addr: u64,
    bytes: &[u8],
    regs_before: [u64; 16],
    regs_after: [u64; 16],
    flags_before: u8,
    flags_after: u8,
    writes: Vec<(u64, Vec<u8>)>,
    next_rip: u64,
    call_target: Option<u64>,
    reads: Vec<(u64, Vec<u8>)>,
    dropped: u64,
) -> CertificateStep {
    let length = bytes.len().min(255) as u8;
    let operand_size = if length == 0 { 8 } else { length.min(8) };
    CertificateStep {
        address: addr,
        length,
        bytes: bytes.to_vec(),
        operand_size,
        regs_before,
        regs_after,
        flags_before,
        flags_after,
        next_rip,
        call_target,
        reads,
        writes,
        dropped,
    }
}

/// Build a certificate run from packed registers, flags, and steps.
pub(crate) fn certificate_run(
    steps: Vec<CertificateStep>,
    stop: Stop,
    final_regs: [u64; 16],
    final_flags: u8,
    executed: u64,
) -> CertificateRun {
    certificate_run_full(steps, stop, final_regs, final_flags, executed, Vec::new(), false)
}

/// Certificate run including call rows and a truncation flag.
pub(crate) fn certificate_run_full(
    steps: Vec<CertificateStep>,
    stop: Stop,
    final_regs: [u64; 16],
    final_flags: u8,
    executed: u64,
    calls: Vec<CertificateCall>,
    steps_truncated: bool,
) -> CertificateRun {
    CertificateRun {
        steps,
        steps_truncated,
        stop,
        calls,
        final_regs,
        final_flags,
        executed,
    }
}

/// Map an engine call log `(depth, target, name, resolved)` into certificate
/// call rows. AArch64, RISC-V, and MIPS outcomes all use this tuple shape.
pub(crate) fn pack_calls(rows: &[(u32, u64, String, String)]) -> Vec<CertificateCall> {
    rows.iter()
        .map(|(depth, target, name, resolved)| CertificateCall {
            depth: *depth,
            target: *target,
            name: name.clone(),
            resolved: resolved.clone(),
        })
        .collect()
}

/// Pack AArch64 `x[31]` and NZCV into the certificate's final GP/flags pair.
pub(crate) fn pack_aarch64_final(x: &[u64; 31], nzcv: u8) -> ([u64; 16], u8) {
    (pack_aarch64_regs(x), pack_nzcv_to_flags(nzcv))
}

/// Pack RISC-V `x[32]` into the certificate GP array with flags cleared
/// (RISC-V has no NZCV / RFLAGS analogue in the engine outcome).
pub(crate) fn pack_riscv_final(x: &[u64; 32], f: &[u64; 32]) -> ([u64; 16], u8) {
    (pack_riscv_regs(x, f), 0)
}

/// Pack MIPS `gpr[32]` into the certificate GP array with flags cleared.
pub(crate) fn pack_mips_final(gpr: &[u64; 32], fpr: &[u64; 32]) -> ([u64; 16], u8) {
    (pack_mips_regs(gpr, fpr), 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packing_is_stable_and_truncates_to_sixteen() {
        let mut x = [0u64; 31];
        for (i, slot) in x.iter_mut().enumerate() {
            *slot = 0x1000 + i as u64;
        }
        let a = pack_aarch64_regs(&x);
        let b = pack_aarch64_regs(&x);
        assert_eq!(a, b);
        assert_eq!(a[0], 0x1000);
        assert_eq!(a[15], 0x1000 + 15);
        assert_eq!(pack_aarch64_regs(&x[..16]), a);

        // A claim names a register, so the word it is checked against is the
        // slot whose layout name is that register.
        let mut rv = [0u64; 32];
        rv[10] = 0x42; // a0
        rv[2] = 0x2000; // sp
        rv[1] = 0x3000; // ra
        let mut f = [0u64; 32];
        f[10] = 0x5a; // fa0
        let r = pack_riscv_regs(&rv, &f);
        assert_eq!(r[slot_of(&RISCV_LAYOUT, "a0")], 0x42);
        assert_eq!(r[slot_of(&RISCV_LAYOUT, "sp")], 0x2000);
        assert_eq!(r[slot_of(&RISCV_LAYOUT, "ra")], 0x3000);
        assert_eq!(r[slot_of(&RISCV_LAYOUT, "fa0")], 0x5a);
        assert_eq!(r, pack_riscv_regs(&rv, &f));

        let mut gpr = [0u64; 32];
        gpr[4] = 0x11; // $a0
        gpr[2] = 0x22; // $v0
        let mut fpr = [0u64; 32];
        fpr[12] = 0x33; // $f12
        let m = pack_mips_regs(&gpr, &fpr);
        assert_eq!(m[slot_of(&MIPS_LAYOUT, "$v0")], 0x22);
        assert_eq!(m[slot_of(&MIPS_LAYOUT, "$a0")], 0x11);
        assert_eq!(m[slot_of(&MIPS_LAYOUT, "$f12")], 0x33);
        assert_eq!(m, pack_mips_regs(&gpr, &fpr));

        let short = pack_regs16(&[1, 2, 3]);
        assert_eq!(short[0], 1);
        assert_eq!(short[2], 3);
        assert_eq!(short[3], 0);
    }

    /// The slot one layout gives a register name.
    fn slot_of(layout: &SlotLayout, name: &str) -> usize {
        layout
            .names
            .iter()
            .position(|held| *held == name)
            .unwrap_or_else(|| panic!("{name} holds no certificate slot"))
    }

    #[test]
    fn every_layout_names_sixteen_distinct_registers() {
        for (arch, layout) in [
            ("x86-64", &X86_LAYOUT),
            ("AArch64", &AARCH64_LAYOUT),
            ("RISC-V", &RISCV_LAYOUT),
            ("MIPS", &MIPS_LAYOUT),
        ] {
            let mut named = std::collections::BTreeSet::new();
            for name in layout.names {
                assert!(!name.is_empty(), "{arch} has a slot with no name");
                assert!(named.insert(name), "{arch} names {name} in two slots");
            }
            assert_eq!(named.len(), 16, "{arch} layout");
        }
        // One register file cannot feed two slots of the same layout: the
        // certificate would then hold one word under two names.
        for (arch, layout) in [("RISC-V", &RISCV_LAYOUT), ("MIPS", &MIPS_LAYOUT)] {
            let mut sources = std::collections::BTreeSet::new();
            for source in layout.sources {
                let key = match source {
                    SlotSource::Gpr(index) => (0u8, index),
                    SlotSource::Fpr(index) => (1u8, index),
                };
                assert!(
                    sources.insert(key),
                    "{arch} copies one register into two certificate slots"
                );
            }
            assert_eq!(sources.len(), 16, "{arch} layout");
        }
    }

    #[test]
    fn the_named_slots_are_the_abi_registers_the_names_mean() {
        // The RISC-V ABI, from the architecture's register naming: a0..a7 are
        // x10..x17, sp is x2, ra is x1, t0 is x5, t1 is x6, s0 is x8, and
        // fa0..fa2 are f10..f12. The certificate must read the word under the
        // name a claim uses, not a positional guess.
        let riscv = [
            ("a0", SlotSource::Gpr(10)),
            ("a1", SlotSource::Gpr(11)),
            ("a2", SlotSource::Gpr(12)),
            ("a3", SlotSource::Gpr(13)),
            ("a4", SlotSource::Gpr(14)),
            ("a5", SlotSource::Gpr(15)),
            ("a6", SlotSource::Gpr(16)),
            ("a7", SlotSource::Gpr(17)),
            ("sp", SlotSource::Gpr(2)),
            ("ra", SlotSource::Gpr(1)),
            ("t0", SlotSource::Gpr(5)),
            ("t1", SlotSource::Gpr(6)),
            ("s0", SlotSource::Gpr(8)),
            ("fa0", SlotSource::Fpr(10)),
            ("fa1", SlotSource::Fpr(11)),
            ("fa2", SlotSource::Fpr(12)),
        ];
        for (name, source) in riscv {
            assert_eq!(
                RISCV_LAYOUT.sources[slot_of(&RISCV_LAYOUT, name)],
                source,
                "RISC-V {name} takes the wrong register"
            );
        }
        // The MIPS register file: $v0/$v1 are 2/3, $a0..$a3 are 4..7, $at is
        // the assembler temporary at 1, $sp 29, $ra 31, $fp 30, and the
        // floating-point slots are the registers of the numbers in their names.
        let mips = [
            ("$v0", SlotSource::Gpr(2)),
            ("$v1", SlotSource::Gpr(3)),
            ("$a0", SlotSource::Gpr(4)),
            ("$a1", SlotSource::Gpr(5)),
            ("$a2", SlotSource::Gpr(6)),
            ("$a3", SlotSource::Gpr(7)),
            ("$at", SlotSource::Gpr(1)),
            ("$sp", SlotSource::Gpr(29)),
            ("$ra", SlotSource::Gpr(31)),
            ("$fp", SlotSource::Gpr(30)),
            ("$f0", SlotSource::Fpr(0)),
            ("$f2", SlotSource::Fpr(2)),
            ("$f12", SlotSource::Fpr(12)),
            ("$f13", SlotSource::Fpr(13)),
            ("$f14", SlotSource::Fpr(14)),
            ("$f15", SlotSource::Fpr(15)),
        ];
        for (name, source) in mips {
            assert_eq!(
                MIPS_LAYOUT.sources[slot_of(&MIPS_LAYOUT, name)],
                source,
                "MIPS {name} takes the wrong register"
            );
        }
        // End to end: a word written into a0 is the word read under a0.
        let mut x = [0u64; 32];
        x[10] = 0x99;
        assert_eq!(
            pack_riscv_regs(&x, &[0u64; 32])[slot_of(&RISCV_LAYOUT, "a0")],
            0x99
        );
    }

    #[test]
    fn nzcv_maps_onto_certificate_flags() {
        assert_eq!(pack_nzcv_to_flags(0), 0);
        assert_eq!(pack_nzcv_to_flags(1), FLAG_OF); // V
        assert_eq!(pack_nzcv_to_flags(2), FLAG_CF); // C
        assert_eq!(pack_nzcv_to_flags(4), FLAG_ZF); // Z
        assert_eq!(pack_nzcv_to_flags(8), FLAG_SF); // N
        assert_eq!(
            pack_nzcv_to_flags(0b1111),
            FLAG_OF | FLAG_CF | FLAG_ZF | FLAG_SF
        );
        assert_eq!(pack_nzcv_to_flags(0b1111), pack_nzcv_to_flags(0b1111));
        let (regs, flags) = pack_aarch64_final(&[7u64; 31], 4);
        assert_eq!(regs[0], 7);
        assert_eq!(flags, FLAG_ZF);
        assert_eq!(pack_riscv_final(&[0u64; 32], &[0u64; 32]).1, 0);
        assert_eq!(pack_mips_final(&[0u64; 32], &[0u64; 32]).1, 0);
    }

    #[test]
    fn step_and_run_builder() {
        let before = pack_aarch64_regs(&[1, 2, 3, 4]);
        let after = pack_aarch64_regs(&[5, 2, 3, 4]);
        let writes = vec![(0x1000, vec![0xaa, 0xbb])];
        let step = certificate_step(
            0x4000,
            &[0xd6, 0x5f, 0x03, 0xc0],
            before,
            after,
            pack_nzcv_to_flags(0),
            pack_nzcv_to_flags(4),
            writes.clone(),
        );
        assert_eq!(step.address, 0x4000);
        assert_eq!(step.length, 4);
        assert_eq!(step.operand_size, 4);
        assert_eq!(step.bytes, vec![0xd6, 0x5f, 0x03, 0xc0]);
        assert_eq!(step.regs_before[0], 1);
        assert_eq!(step.regs_after[0], 5);
        assert_eq!(step.flags_before, 0);
        assert_eq!(step.flags_after, FLAG_ZF);
        assert_eq!(step.next_rip, 0x4004);
        assert_eq!(step.writes, writes);
        assert!(step.call_target.is_none());

        let branched = certificate_step_flow(
            0x4000,
            &[0x54, 0x00, 0x00, 0x20],
            before,
            after,
            0,
            0,
            Vec::new(),
            0x4010,
            Some(0x4010),
            vec![(0x2000, vec![0x01])],
            2,
        );
        assert_eq!(branched.next_rip, 0x4010);
        assert_eq!(branched.call_target, Some(0x4010));
        assert_eq!(branched.dropped, 2);
        assert_eq!(branched.reads.len(), 1);

        let calls = pack_calls(&[(1, 0x5000, "foo".into(), "plt:foo".into())]);
        assert_eq!(calls[0].depth, 1);
        assert_eq!(calls[0].target, 0x5000);
        assert_eq!(calls[0].name, "foo");
        assert_eq!(calls[0].resolved, "plt:foo");

        let run = certificate_run(
            vec![step],
            Stop::Returned { value: 5 },
            after,
            FLAG_ZF,
            1,
        );
        assert_eq!(run.steps.len(), 1);
        assert_eq!(run.final_regs[0], 5);
        assert_eq!(run.final_flags, FLAG_ZF);
        assert_eq!(run.executed, 1);
        assert!(!run.steps_truncated);
        match run.stop {
            Stop::Returned { value } => assert_eq!(value, 5),
            Stop::Cancelled => panic!("cancelled"),
            _ => panic!("unexpected stop"),
        }

        let run = certificate_run_full(
            Vec::new(),
            Stop::Cancelled,
            [0u64; 16],
            0,
            0,
            calls,
            true,
        );
        assert!(run.steps_truncated);
        assert_eq!(run.calls.len(), 1);
        match run.stop {
            Stop::Cancelled => {}
            Stop::Returned { .. } => panic!("returned"),
            _ => panic!("unexpected stop"),
        }
    }
}

#[cfg(test)]
mod certificate_fixture_runs {
    use super::super::{
        parse_emu_elf, run_certificate_bytes, Arch, CertificateRun, ImageFormat, Stop,
    };
    use crate::Json;

    fn elf64_le(machine: u16, entry: u64, code: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 64];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[24..32].copy_from_slice(&entry.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        let mut ph = vec![0u8; 56];
        ph[0..4].copy_from_slice(&1u32.to_le_bytes());
        ph[4..8].copy_from_slice(&5u32.to_le_bytes());
        let fileoff = (64 + 56) as u64;
        ph[8..16].copy_from_slice(&fileoff.to_le_bytes());
        ph[16..24].copy_from_slice(&entry.to_le_bytes());
        let filesz = code.len() as u64;
        ph[32..40].copy_from_slice(&filesz.to_le_bytes());
        ph[40..48].copy_from_slice(&filesz.to_le_bytes());
        bytes.extend_from_slice(&ph);
        bytes.extend_from_slice(code);
        bytes
    }

    fn elf32_le(machine: u16, entry: u64, code: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 52];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 1;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[24..28].copy_from_slice(&(entry as u32).to_le_bytes());
        bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
        bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
        bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
        let mut ph = vec![0u8; 32];
        ph[0..4].copy_from_slice(&1u32.to_le_bytes());
        let fileoff = 52 + 32;
        ph[4..8].copy_from_slice(&(fileoff as u32).to_le_bytes());
        ph[8..12].copy_from_slice(&(entry as u32).to_le_bytes());
        let codesz = code.len() as u32;
        ph[16..20].copy_from_slice(&codesz.to_le_bytes());
        ph[20..24].copy_from_slice(&codesz.to_le_bytes());
        ph[24..28].copy_from_slice(&5u32.to_le_bytes());
        bytes.extend_from_slice(&ph);
        bytes.extend_from_slice(code);
        bytes
    }

    fn pe32plus_x64(code: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 0x300];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        b[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        let opt = 0x80 + 24;
        b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        b[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        b[opt + 24..opt + 32].copy_from_slice(&0x140000000u64.to_le_bytes());
        let sec = opt + 0xf0;
        b[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        b[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
        b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        b[sec + 16..sec + 20].copy_from_slice(&0x100u32.to_le_bytes());
        b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        b[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        b[0x200..0x200 + code.len()].copy_from_slice(code);
        b
    }

    fn macho_arm64(code: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        b[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        b[16..20].copy_from_slice(&1u32.to_le_bytes());
        b[20..24].copy_from_slice(&152u32.to_le_bytes());
        b[32..36].copy_from_slice(&0x19u32.to_le_bytes());
        b[36..40].copy_from_slice(&152u32.to_le_bytes());
        b[40..48].copy_from_slice(b"__TEXT\0\0");
        b[32 + 24..32 + 32].copy_from_slice(&0x1000u64.to_le_bytes());
        b[32 + 32..32 + 40].copy_from_slice(&0x100u64.to_le_bytes());
        b[32 + 40..32 + 48].copy_from_slice(&0x100u64.to_le_bytes());
        b[32 + 48..32 + 56].copy_from_slice(&(code.len() as u64).max(0x20).to_le_bytes());
        b[32 + 56..32 + 60].copy_from_slice(&7u32.to_le_bytes());
        b[0x100..0x100 + code.len()].copy_from_slice(code);
        b
    }

    fn words_le(words: &[u32]) -> Vec<u8> {
        let mut code = Vec::with_capacity(words.len() * 4);
        for w in words {
            code.extend_from_slice(&w.to_le_bytes());
        }
        code
    }

    fn json_entry_args(a: &str, b: &str) -> Json {
        crate::obj(vec![
            ("function", crate::s("entry")),
            ("args", Json::Arr(vec![crate::s(a), crate::s(b)])),
        ])
    }

    fn json_entry() -> Json {
        crate::obj(vec![("function", crate::s("entry"))])
    }

    fn assert_returned_or_until(stop: &Stop) {
        match stop {
            Stop::Returned { .. } | Stop::UntilHit { .. } => {}
            Stop::DepthLimit { depth } => panic!("depth limit {depth}"),
            Stop::InstructionLimit { limit } => panic!("instruction limit {limit}"),
            Stop::WrittenLimit { limit } => panic!("written limit {limit}"),
            Stop::WallClock { limit_ms } => panic!("wall clock {limit_ms}"),
            Stop::Fault { address, why } => panic!("fault at {address:#x}: {why}"),
            Stop::Unsupported { address, why, .. } => panic!("unsupported at {address:#x}: {why}"),
            Stop::UnknownCall { target, name, depth } => {
                panic!("unknown call {target:#x} {name:?} depth {depth}")
            }
            Stop::Cancelled => panic!("cancelled"),
            Stop::BadFree { pointer } => panic!("bad free {pointer:#x}"),
            Stop::DivideError { at } => panic!("divide error at {at:#x}"),
            Stop::StubStopped => panic!("stub stopped"),
        }
    }

    fn assert_cert(
        bytes: &[u8],
        args: &Json,
        expect_arch: Arch,
        expect_format: ImageFormat,
    ) -> CertificateRun {
        let elf = parse_emu_elf(bytes).expect("fixture loads");
        assert_eq!(elf.arch, expect_arch);
        assert_eq!(elf.format, expect_format);
        let first = run_certificate_bytes(bytes, args, 64).expect("certificate");
        assert_returned_or_until(&first.stop);
        assert!(first.executed > 0, "executed {}", first.executed);
        assert!(
            !first.steps.is_empty(),
            "engine records steps when the certificate budget is positive"
        );
        let second = run_certificate_bytes(bytes, args, 64).expect("rerun");
        assert_eq!(
            first.final_regs, second.final_regs,
            "final_regs mapping is stable across identical runs"
        );
        assert_eq!(first.final_flags, second.final_flags);
        assert_eq!(first.executed, second.executed);
        first
    }

    /// Read the word the certificate holds for a named register, through the
    /// layout that also does the packing: a fixture that asserted a raw
    /// positional index would pass while the engine's slots and the names a
    /// claim reads disagreed.
    fn named(run: &CertificateRun, arch: Arch, name: &str) -> u64 {
        let layout = match arch {
            Arch::X86_64 => &super::X86_LAYOUT,
            Arch::AArch64 => &super::AARCH64_LAYOUT,
            Arch::RiscV64 | Arch::RiscV32 => &super::RISCV_LAYOUT,
            Arch::Mips64 | Arch::Mips32 => &super::MIPS_LAYOUT,
        };
        let slot = layout
            .names
            .iter()
            .position(|held| *held == name)
            .unwrap_or_else(|| panic!("{name} holds no certificate slot for {}", arch.name()));
        run.final_regs[slot]
    }

    #[test]
    fn x86_64_elf_add_ret_certificate() {
        // add rdi, rsi; mov rax, rdi; ret
        let entry = 0x401000u64;
        let code = [0x48u8, 0x01, 0xf7, 0x48, 0x89, 0xf8, 0xc3];
        let bytes = elf64_le(0x3e, entry, &code);
        let args = json_entry_args("2", "3");
        let run = assert_cert(&bytes, &args, Arch::X86_64, ImageFormat::Elf);
        match run.stop {
            Stop::Returned { value } => assert_eq!(value, 5),
            Stop::UntilHit { .. } => {}
            _ => panic!("stop was not Returned or UntilHit"),
        }
        assert_eq!(run.final_regs[0], 5); // rax
        assert_eq!(run.final_regs[7], 5); // rdi
        assert_eq!(run.final_regs[6], 3); // rsi
    }

    #[test]
    fn aarch64_elf_add_ret_certificate() {
        // add x0, x0, x1; ret
        let entry = 0x400000u64;
        let bytes = elf64_le(0xb7, entry, &words_le(&[0x8B010000, 0xD65F03C0]));
        let args = json_entry_args("2", "3");
        let run = assert_cert(&bytes, &args, Arch::AArch64, ImageFormat::Elf);
        match run.stop {
            Stop::Returned { value } => assert_eq!(value, 5),
            Stop::UntilHit { .. } => {}
            _ => panic!("stop was not Returned or UntilHit"),
        }
        assert_eq!(run.final_regs[0], 5); // x0
        assert_eq!(run.final_regs[1], 3); // x1
    }

    #[test]
    fn riscv64_elf_add_ret_certificate() {
        // add a0, a0, a1; jalr x0, 0(ra)
        let entry = 0x80000000u64;
        let bytes = elf64_le(0xf3, entry, &words_le(&[0x00B50533, 0x00008067]));
        let args = json_entry_args("2", "3");
        let run = assert_cert(&bytes, &args, Arch::RiscV64, ImageFormat::Elf);
        match run.stop {
            Stop::Returned { value } => assert_eq!(value, 5),
            Stop::UntilHit { .. } => {}
            _ => panic!("stop was not Returned or UntilHit"),
        }
        assert_eq!(named(&run, Arch::RiscV64, "a0"), 5);
        assert_eq!(named(&run, Arch::RiscV64, "a1"), 3);
    }

    #[test]
    fn mips32_le_elf_add_ret_certificate() {
        // addu $v0, $a0, $a1; jr $ra; nop
        let entry = 0x400000u64;
        let bytes = elf32_le(
            8,
            entry,
            &words_le(&[0x00851021, 0x03e00008, 0x00000000]),
        );
        let args = json_entry_args("2", "3");
        let run = assert_cert(&bytes, &args, Arch::Mips32, ImageFormat::Elf);
        match run.stop {
            Stop::Returned { value } => assert_eq!(value, 5),
            Stop::UntilHit { .. } => {}
            _ => panic!("stop was not Returned or UntilHit"),
        }
        assert_eq!(named(&run, Arch::Mips32, "$v0"), 5);
        assert_eq!(named(&run, Arch::Mips32, "$a0"), 2);
        assert_eq!(named(&run, Arch::Mips32, "$a1"), 3);
    }

    #[test]
    fn pe32plus_x64_add_ret_certificate() {
        // Win64: add rcx, rdx; mov rax, rcx; ret
        let code = [0x48u8, 0x01, 0xd1, 0x48, 0x89, 0xc8, 0xc3];
        let bytes = pe32plus_x64(&code);
        let args = json_entry_args("2", "3");
        let run = assert_cert(&bytes, &args, Arch::X86_64, ImageFormat::Pe);
        match run.stop {
            Stop::Returned { value } => assert_eq!(value, 5),
            Stop::UntilHit { .. } => {}
            _ => panic!("stop was not Returned or UntilHit"),
        }
        assert_eq!(run.final_regs[0], 5); // rax
        assert_eq!(run.final_regs[1], 5); // rcx
        assert_eq!(run.final_regs[2], 3); // rdx
    }

    #[test]
    fn macho_arm64_ret_certificate() {
        let bytes = macho_arm64(&words_le(&[0xD65F03C0]));
        let args = json_entry();
        let run = assert_cert(&bytes, &args, Arch::AArch64, ImageFormat::MachO);
        match run.stop {
            Stop::Returned { .. } | Stop::UntilHit { .. } => {}
            _ => panic!("stop was not Returned or UntilHit"),
        }
        assert_eq!(run.final_regs.len(), 16);
    }
}
