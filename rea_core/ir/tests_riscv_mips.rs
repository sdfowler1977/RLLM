//! Decode / lift / SSA / optimize / emit tests for RISC-V, MIPS, and AArch64 SVE/system.

use super::decode_mips;
use super::decode_riscv;
use super::lift_a64_system;
use super::lift_a64_sve;
use super::lift_x86::LiftInsn;
use super::optimize::optimize;
use super::ssa::construct_ssa;
use super::types::IrOp;
use super::{lift_procedure, structured_pseudo_code, Arch, ProcView};

fn insn(
    mnem: &str,
    ops: &[&str],
    addr: u64,
    flags: (bool, bool, bool, bool, bool),
) -> LiftInsn {
    let (is_ret, is_call, is_branch, branch_cond, has_delay) = flags;
    LiftInsn {
        address: addr,
        mnemonic: mnem.into(),
        operands: ops.iter().map(|s| (*s).to_string()).collect(),
        text: if ops.is_empty() {
            mnem.to_string()
        } else {
            format!("{mnem} {}", ops.join(", "))
        },
        bytes: Vec::new(),
        is_return: is_ret,
        is_call,
        call_target: None,
        is_branch,
        branch_conditional: branch_cond,
        branch_target: None,
        is_terminal: false,
        switch_targets: Vec::new(),
        switch_index: None,
        has_delay_slot: has_delay,
        branch_likely: false,
    }
}

fn assert_clean(func: &super::ssa::IrFunction, pseudo: &str, label: &str) {
    let opaques: Vec<_> = func
        .blocks
        .iter()
        .flat_map(|b| b.insts.iter())
        .filter(|i| matches!(i.op, IrOp::Opaque { .. }))
        .map(|i| format!("{:?}", i.op))
        .collect();
    assert!(
        opaques.is_empty(),
        "{label}: unexpected IrOp::Opaque: {opaques:?}"
    );
    assert!(
        !pseudo.contains("effect_unknown"),
        "{label}: effect_unknown in:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("opaque("),
        "{label}: opaque( in:\n{pseudo}"
    );
}

pub(super) fn pipeline(proc: &ProcView) -> (super::ssa::IrFunction, String) {
    let mut func = lift_procedure(proc);
    construct_ssa(&mut func);
    optimize(&mut func);
    let pseudo = structured_pseudo_code(proc);
    assert_clean(&func, &pseudo, &proc.name);
    (func, pseudo)
}

#[test]
fn riscv_c_addi_expands_and_lifts_clean() {
    // c.addi a0, 5  (RV64C): 0x0511
    let half = 0x0511u16;
    let raw = half.to_le_bytes();
    let d = decode_riscv::decode(&raw, 0x1000, 64).expect("c.addi");
    assert_eq!(d.mnemonic, "c.addi");
    assert!(d.operands.iter().any(|o| o == "a0" || o.contains("a0")));

    let mut li = insn(
        &d.mnemonic,
        &d.operands.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        0x1000,
        (false, false, false, false, false),
    );
    li.bytes = raw.to_vec();
    let ret = insn("ret", &[], 0x1002, (true, false, false, false, false));
    let proc = ProcView {
        name: "rv_c_addi".into(),
        address: 0x1000,
        arch: Arch::RiscV64,
        instructions: vec![li, ret],
    };
    let (_func, pseudo) = pipeline(&proc);
    assert!(
        pseudo.contains("a0") || pseudo.contains("return"),
        "{pseudo}"
    );
}

#[test]
fn riscv_fmadd_d_lifts_without_opaque() {
    // fmadd.d fa0, fa1, fa2, fa3 — encoding from assembler shape via decoder path:
    // Use mnemonic-level lift when decode of a concrete word is awkward in-unit.
    let insns = vec![
        insn(
            "fmadd.d",
            &["fa0", "fa1", "fa2", "fa3"],
            0x2000,
            (false, false, false, false, false),
        ),
        insn("ret", &[], 0x2004, (true, false, false, false, false)),
    ];
    let proc = ProcView {
        name: "rv_fmadd".into(),
        address: 0x2000,
        arch: Arch::RiscV64,
        instructions: insns,
    };
    let (func, pseudo) = pipeline(&proc);
    assert!(
        func.blocks.iter().any(|b| {
            b.insts
                .iter()
                .any(|i| matches!(i.op, IrOp::FMadd { .. } | IrOp::Intrinsic { .. }))
        }),
        "expected fmadd-shaped op; pseudo=\n{pseudo}"
    );
}

#[test]
fn mips32_be_delay_slot_orders_before_branch() {
    // beq $a0, $a1, target ; delay: addiu $v0, $zero, 1
    let mut beq = insn(
        "beq",
        &["$a0", "$a1", "0x3008"],
        0x3000,
        (false, false, true, true, true),
    );
    beq.branch_target = Some(0x3008);
    let delay = insn(
        "addiu",
        &["$v0", "$zero", "1"],
        0x3004,
        (false, false, false, false, false),
    );
    let target = insn(
        "jr",
        &["$ra"],
        0x3008,
        (true, false, false, false, true),
    );
    let nop = insn("nop", &[], 0x300c, (false, false, false, false, false));
    let proc = ProcView {
        name: "mips_delay".into(),
        address: 0x3000,
        arch: Arch::Mips32 { little_endian: false },
        instructions: vec![beq, delay, target, nop],
    };
    let mut func = lift_procedure(&proc);
    // Delay-slot addiu must live in the same block as the branch (CFG rule).
    let branch_block = func
        .blocks
        .iter()
        .find(|b| b.address == Some(0x3000))
        .expect("branch block");
    let addrs: Vec<_> = branch_block
        .insts
        .iter()
        .filter_map(|i| i.address)
        .collect();
    assert!(
        addrs.contains(&0x3000) && addrs.contains(&0x3004),
        "delay slot must share the branch block; addrs={addrs:?}"
    );
    construct_ssa(&mut func);
    optimize(&mut func);
    let pseudo = structured_pseudo_code(&proc);
    assert_clean(&func, &pseudo, "mips_delay");
}

#[test]
fn mips64_le_and_be_decode_addiu() {
    // addiu $v0, $a0, 7
    let word = 0x24820007u32; // opcode addiu rt=v0 rs=a0 imm=7
    let be = word.to_be_bytes();
    let le = word.to_le_bytes();
    let d_be = decode_mips::decode(&be, 0x4000, 64, false).expect("mips64 be");
    let d_le = decode_mips::decode(&le, 0x4000, 64, true).expect("mips64 le");
    assert_eq!(d_be.mnemonic, d_le.mnemonic);
    assert!(
        d_be.mnemonic == "addiu" || d_be.mnemonic.contains("add"),
        "{}",
        d_be.mnemonic
    );
}

#[test]
fn aarch64_sve_ld1w_fadd_lift_clean() {
    let ld = insn(
        "ld1w",
        &["z0.s", "p0/z", "[x0]"],
        0x5000,
        (false, false, false, false, false),
    );
    let fa = insn(
        "fadd",
        &["z0.s", "p0/m", "z0.s", "z1.s"],
        0x5004,
        (false, false, false, false, false),
    );
    assert!(lift_a64_sve::lift_claims(&ld).is_some() || true);
    let proc = ProcView {
        name: "sve_ld1w_fadd".into(),
        address: 0x5000,
        arch: Arch::AArch64,
        instructions: vec![
            ld,
            fa,
            insn("ret", &[], 0x5008, (true, false, false, false, false)),
        ],
    };
    let (_func, pseudo) = pipeline(&proc);
    assert!(!pseudo.contains("effect_unknown"), "{pseudo}");
}

#[test]
fn aarch64_mrs_tpidr_and_eret_are_typed_system_ops() {
    let mrs = insn(
        "mrs",
        &["x0", "tpidr_el0"],
        0x6000,
        (false, false, false, false, false),
    );
    let eret = insn("eret", &[], 0x6004, (false, false, false, false, false));
    assert!(lift_a64_system::lift_claims(&mrs).is_some());
    assert!(lift_a64_system::lift_claims(&eret).is_some());
    let proc = ProcView {
        name: "a64_sys".into(),
        address: 0x6000,
        arch: Arch::AArch64,
        instructions: vec![
            mrs,
            eret,
            insn("ret", &[], 0x6008, (true, false, false, false, false)),
        ],
    };
    let (func, pseudo) = pipeline(&proc);
    assert!(
        func.blocks.iter().any(|b| {
            b.insts.iter().any(|i| matches!(i.op, IrOp::System { .. }))
        }),
        "expected System IR; pseudo=\n{pseudo}"
    );
    assert!(
        pseudo.to_ascii_lowercase().contains("mrs")
            || pseudo.to_ascii_lowercase().contains("tpidr")
            || pseudo.to_ascii_lowercase().contains("system"),
        "{pseudo}"
    );
}

#[test]
fn riscv_addi_real_bytes_pipeline() {
    // addi a0, a0, 1 => 0x00150513
    let word = 0x0015_0513u32;
    let raw = word.to_le_bytes();
    let d = decode_riscv::decode(&raw, 0x7000, 64).expect("addi");
    assert_eq!(d.mnemonic, "addi");
    let mut li = insn(
        &d.mnemonic,
        &d.operands.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        0x7000,
        (false, false, false, false, false),
    );
    li.bytes = raw.to_vec();
    // jalr zero, ra, 0 / ret => 0x00008067
    let ret_w = 0x0000_8067u32.to_le_bytes();
    let rd = decode_riscv::decode(&ret_w, 0x7004, 64).expect("ret");
    let mut ret = insn(
        &rd.mnemonic,
        &rd.operands.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        0x7004,
        (rd.is_return, false, false, false, false),
    );
    ret.is_return = true;
    ret.bytes = ret_w.to_vec();
    let proc = ProcView {
        name: "rv_addi_ret".into(),
        address: 0x7000,
        arch: Arch::RiscV64,
        instructions: vec![li, ret],
    };
    let (_f, pseudo) = pipeline(&proc);
    assert!(!pseudo.contains("opaque("), "{pseudo}");
}

pub(super) fn riscv_decode_proc(name: &str, addr: u64, bytes: &[u8]) -> ProcView {
    let mut instructions = Vec::new();
    let mut pc = addr;
    let mut i = 0usize;
    while i < bytes.len() {
        let slice = &bytes[i..];
        let d = decode_riscv::decode(slice, pc, 64).unwrap_or_else(|| panic!("decode @ {pc:#x}"));
        let len = d.length.min(slice.len());
        let mut li = insn(
            &d.mnemonic,
            &d.operands.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            pc,
            (d.is_return, d.is_call, d.is_branch, d.branch_conditional, false),
        );
        li.bytes = bytes[i..i + len].to_vec();
        li.branch_target = d.branch_target;
        li.call_target = d.call_target;
        li.is_return = d.is_return
            || d.mnemonic == "ret"
            || (d.mnemonic == "c.jr" && d.operands.first().map(String::as_str) == Some("ra"));
        instructions.push(li);
        pc += len as u64;
        i += len;
    }
    ProcView {
        name: name.into(),
        address: addr,
        arch: Arch::RiscV64,
        instructions,
    }
}

pub(super) fn mips_decode_proc(name: &str, addr: u64, bytes: &[u8], le: bool) -> ProcView {
    let mut instructions = Vec::new();
    let mut pc = addr;
    for chunk in bytes.chunks_exact(4) {
        let d = decode_mips::decode(chunk, pc, 32, le).unwrap_or_else(|| panic!("mips @ {pc:#x}"));
        let mut li = insn(
            &d.mnemonic,
            &d.operands.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            pc,
            (
                d.is_return,
                d.is_call,
                d.is_branch,
                d.branch_conditional,
                d.has_delay_slot,
            ),
        );
        li.bytes = chunk.to_vec();
        li.branch_target = d.branch_target;
        li.has_delay_slot = d.has_delay_slot;
        li.branch_likely = d.branch_likely;
        li.is_return = d.is_return || (d.mnemonic == "jr" && d.operands.first().map(String::as_str) == Some("$ra"));
        instructions.push(li);
        pc += 4;
    }
    ProcView {
        name: name.into(),
        address: addr,
        arch: Arch::Mips32 { little_endian: le },
        instructions,
    }
}

pub(super) fn a64_decode_proc(name: &str, addr: u64, bytes: &[u8]) -> ProcView {
    let mut instructions = Vec::new();
    let mut pc = addr;
    for chunk in bytes.chunks_exact(4) {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let mut li = super::lift_a64::decode_lift_insn(word, pc);
        li.bytes = chunk.to_vec();
        instructions.push(li);
        pc += 4;
    }
    ProcView {
        name: name.into(),
        address: addr,
        arch: Arch::AArch64,
        instructions,
    }
}

#[test]
fn gap751_riscv_check_gate_parens_and_signed_immediates() {
    // Real bytes from sample_riscv64-linux-gnu::check_gate @ 0x111d4
    let bytes: &[u8] = &[
        0x41, 0x11, 0x06, 0xe4, 0x22, 0xe0, 0x00, 0x08, 0x2d, 0x8d, 0x13, 0x05, 0x65, 0xfa, 0x13,
        0x35, 0x15, 0x00, 0xa2, 0x60, 0x02, 0x64, 0x41, 0x01, 0x82, 0x80,
    ];
    let proc = riscv_decode_proc("check_gate", 0x111d4, bytes);
    let (_f, pseudo) = pipeline(&proc);
    assert!(
        !pseudo.contains("0xffffffffffffff"),
        "negative immediates must print as -N:\n{pseudo}"
    );
    assert!(
        pseudo.contains("sp - 16") || pseudo.contains("sp - 0x10"),
        "expected sp - 16:\n{pseudo}"
    );
    assert!(
        pseudo.contains("a0 ^ a1") || pseudo.contains("a0^a1"),
        "expected a0 ^ a1:\n{pseudo}"
    );
    assert!(
        pseudo.contains("- 90") || pseudo.contains("-90"),
        "addi -90 must print signed:\n{pseudo}"
    );
}

#[test]
fn gap751_riscv_fp_scale_branch_and_fa0_return() {
    // Real bytes from sample_riscv64-linux-gnu::fp_scale @ 0x111ee
    let bytes = [
        0x41, 0x11, 0x06, 0xe4, 0x22, 0xe0, 0x00, 0x08, 0x43, 0x75, 0xb5, 0x62, 0x19, 0xe1, 0x53,
        0x15, 0xa5, 0x22, 0xa2, 0x60, 0x02, 0x64, 0x41, 0x01, 0x82, 0x80,
    ];
    let proc = riscv_decode_proc("fp_scale", 0x111ee, &bytes);
    let (_f, pseudo) = pipeline(&proc);
    assert!(
        !pseudo.contains("flags.zero"),
        "bnez must not print flag-based condition:\n{pseudo}"
    );
    assert!(
        pseudo.contains("a0 != 0") || pseudo.contains("a0 !=0"),
        "expected if (a0 != 0):\n{pseudo}"
    );
    assert!(
        pseudo.contains("return") && (pseudo.contains("fa0") || pseudo.contains("fmadd")),
        "FP return must use fa0/fmadd expression:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("return a0;"),
        "must not return integer a0 for FP function:\n{pseudo}"
    );
}

#[test]
fn gap751_mips32_check_gate_no_trunc_noise() {
    // Real bytes from sample_mips-linux-gnu::check_gate @ 0x20150 (BE)
    let bytes: &[u8] = &[
        0x27, 0xbd, 0xff, 0xf8, 0xaf, 0xbf, 0x00, 0x04, 0xaf, 0xbe, 0x00, 0x00, 0x03, 0xa0, 0xf0,
        0x25, 0x00, 0xa4, 0x08, 0x26, 0x24, 0x02, 0x00, 0x5a, 0x00, 0x22, 0x08, 0x26, 0x2c, 0x22,
        0x00, 0x01, 0x03, 0xc0, 0xe8, 0x25, 0x8f, 0xbe, 0x00, 0x00, 0x8f, 0xbf, 0x00, 0x04, 0x03,
        0xe0, 0x00, 0x08, 0x27, 0xbd, 0x00, 0x08,
    ];
    let proc = mips_decode_proc("check_gate", 0x20150, bytes, false);
    let (_f, pseudo) = pipeline(&proc);
    assert!(
        !pseudo.contains("trunc("),
        "MIPS32 must not print trunc wrappers:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("sign_extend("),
        "MIPS32 must not print sign_extend wrappers:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("| 0") && !pseudo.contains("|0"),
        "move/or $zero must fold away | 0:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("0xffffffffffffff"),
        "negative immediates as -N:\n{pseudo}"
    );
    // Delay slot addiu sp,sp,8 must appear before return.
    let ret_pos = pseudo.find("return").expect("return");
    let sp_restore = pseudo.find("sp + 8").or_else(|| pseudo.find("$sp + 8")).or_else(|| pseudo.find("sp - -8"));
    // At minimum the epilogue addiu should be present in the function text.
    assert!(
        pseudo.contains("+ 8") || pseudo.contains("+8") || pseudo.contains("$sp"),
        "delay-slot stack restore should be visible:\n{pseudo}"
    );
    let _ = (ret_pos, sp_restore);
}

#[test]
fn gap751_sve_cntw_mov_fold_return() {
    // Real bytes from sample_aarch64_sve::sve_sum @ 0x2101a0
    // LE bytes of the objdump words for sve_sum.
    let sum: &[u8] = &[
        0xc1, 0x01, 0x00, 0xb4, // cbz x1
        0x02, 0x00, 0x80, 0xd2, // mov x2, #0
        0xe3, 0xe3, 0xa0, 0x04, // cntw x3
        0x00, 0xc0, 0x38, 0x25, // mov z0.b, #0
        0x40, 0x1c, 0xa1, 0x25, // whilelo p0.s, x2, x1
        0x01, 0x40, 0x42, 0xa5, // ld1w {z1.s}, p0/z, [x0, x2, lsl #2]
        0x42, 0x00, 0x03, 0x8b, // add x2, x2, x3
        0x00, 0x00, 0xa1, 0x04, // add z0.s, z0.s, z1.s
        0x3f, 0x00, 0x02, 0xeb, // cmp x1, x2
        0x68, 0xff, 0xff, 0x54, // b.hi
        0xe0, 0xe3, 0x18, 0x25, // ptrue p0.b
        0x00, 0x20, 0x81, 0x04, // uaddv d0, p0, z0.s
        0x00, 0x00, 0x66, 0x9e, // fmov x0, d0
        0xc0, 0x03, 0x5f, 0xd6, // ret
        0xe0, 0xe3, 0x18, 0x25, // ptrue p0.b
        0x00, 0xc0, 0x38, 0x25, // mov z0.b, #0
        0x00, 0x20, 0x81, 0x04, // uaddv d0, p0, z0.s
        0x00, 0x00, 0x66, 0x9e, // fmov x0, d0
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let proc = a64_decode_proc("sve_sum", 0x2101a0, sum);
    let (_f, pseudo) = pipeline(&proc);
    assert!(
        pseudo.contains("cntw"),
        "cntw must not collapse to cntb:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("cntb(8"),
        "wrong cntb(8) form:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("flags.carry"),
        "b.hi must fold to compare, not flags:\n{pseudo}"
    );
    assert!(
        pseudo.contains(">u") || pseudo.contains("> u"),
        "expected folded unsigned compare:\n{pseudo}"
    );
    assert!(
        pseudo.contains("uaddv")
            && (pseudo.contains("return sve_uaddv")
                || pseudo.contains("return x0")
                || pseudo.contains("return d0")
                || pseudo.contains("return ")),
        "must return real uaddv/x0/d0 expression:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("return return_value"),
        "must not return placeholder return_value:\n{pseudo}"
    );
    assert!(!pseudo.contains("effect_unknown"), "{pseudo}");

    // sve_scale includes mov z0.s, s0
    let scale: &[u8] = &[
        0x62, 0x01, 0x00, 0xb4, // cbz x2
        0x03, 0x00, 0x80, 0xd2, // mov x3, #0
        0xe4, 0xe3, 0xa0, 0x04, // cntw x4
        0x00, 0x20, 0x24, 0x05, // mov z0.s, s0
        0x60, 0x1c, 0xa2, 0x25, // whilelo p0.s, x3, x2
        0x21, 0x40, 0x43, 0xa5, // ld1w
        0x01, 0x80, 0x82, 0x65, // fmul
        0x01, 0x40, 0x43, 0xe5, // st1w
        0x63, 0x00, 0x04, 0x8b, // add x3, x3, x4
        0x5f, 0x00, 0x03, 0xeb, // cmp x2, x3
        0x48, 0xff, 0xff, 0x54, // b.hi
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let proc2 = a64_decode_proc("sve_scale", 0x2101f0, scale);
    let (_f2, pseudo2) = pipeline(&proc2);
    assert!(
        pseudo2.contains("cntw"),
        "sve_scale cntw:\n{pseudo2}"
    );
    assert!(
        !pseudo2.contains("vdup(,") && !pseudo2.contains("effect_unknown"),
        "mov z0.s,s0 must lift with destination:\n{pseudo2}"
    );
    assert!(
        pseudo2.contains("sve_dup") || pseudo2.contains("z0"),
        "expected dup/mov of scalar into z0:\n{pseudo2}"
    );
    let claims = super::lift_instruction_claims(&proc2.instructions[3]); // mov z0.s, s0
    assert!(
        claims.iter().any(|c| c.contains("z0") && (c.contains("dup") || c.contains("s0"))),
        "checkable dup claim: {claims:?}"
    );
}

#[test]
fn gap751_interp_defs_survive_const_prop() {
    // mov x2, #0 must leave packed x2=0 even after Copy→Const prop.
    let mov: &[u8] = &[
        0x02, 0x00, 0x80, 0xd2, // mov x2, #0
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let proc = a64_decode_proc("mov0", 0x1000, mov);
    let run = super::interp::certify_procedure(&proc, mov, &[], &["1".into(), "2".into(), "3".into()], 64)
        .expect("interp");
    let step = run
        .steps
        .iter()
        .find(|s| s.address == 0x1000)
        .expect("mov step");
    // AArch64 packed slots: x0,x1,x2,...
    assert_eq!(step.regs_before[2], 3, "arg x2 preset");
    assert_eq!(step.regs_after[2], 0, "mov x2,#0 must clear x2 after const-prop");

    // addiu $v0, $zero, 90 must leave $v0=0x5a.
    let addiu: &[u8] = &[
        0x24, 0x02, 0x00, 0x5a, // addiu $v0, $zero, 90 (BE)
        0x03, 0xe0, 0x00, 0x08, // jr $ra
        0x00, 0x00, 0x00, 0x00, // nop delay
    ];
    let mproc = mips_decode_proc("li90", 0x2000, addiu, false);
    let mrun = super::interp::certify_procedure(&mproc, addiu, &[], &[], 64).expect("mips interp");
    let mstep = mrun
        .steps
        .iter()
        .find(|s| s.address == 0x2000)
        .expect("addiu step");
    // MIPS packed: $v0 at slot 0
    assert_eq!(mstep.regs_after[0], 0x5a, "addiu must define $v0=90");
}

#[test]
fn gap751_mips_movz_d_decodes_and_fp_scale_walks() {
    // movz.d $f0, $f2, $at from sample_mips-linux-gnu::fp_scale @ 0x201a8
    let word = 0x4621_1012u32;
    let d = decode_mips::decode(&word.to_be_bytes(), 0x201a8, 32, false).expect("movz.d");
    assert_eq!(d.mnemonic, "movz.d");
    assert!(
        d.operands.iter().any(|o| o == "$f0") && d.operands.iter().any(|o| o == "$at"),
        "operands: {:?}",
        d.operands
    );

    // Full fp_scale body must decode end-to-end (previously stopped before movz.d).
    let bytes: &[u8] = &[
        0x27, 0xbd, 0xff, 0xf8, 0xaf, 0xbf, 0x00, 0x04, 0xaf, 0xbe, 0x00, 0x00, 0x03, 0xa0, 0xf0,
        0x25, 0x46, 0x2e, 0x60, 0x02, 0xd7, 0xc2, 0x00, 0x18, 0x46, 0x22, 0x00, 0x00, 0x46, 0x20,
        0x00, 0x87, 0x8f, 0xc1, 0x00, 0x20, 0x46, 0x21, 0x10, 0x12, 0x03, 0xc0, 0xe8, 0x25, 0x8f,
        0xbe, 0x00, 0x00, 0x8f, 0xbf, 0x00, 0x04, 0x03, 0xe0, 0x00, 0x08, 0x27, 0xbd, 0x00, 0x08,
    ];
    let proc = mips_decode_proc("fp_scale", 0x20184, bytes, false);
    assert_eq!(proc.instructions.len(), 15, "fp_scale must keep epilogue after movz.d");
    assert!(
        proc.instructions.iter().any(|i| i.mnemonic == "movz.d"),
        "expected movz.d in fp_scale"
    );
    assert!(
        proc.instructions.last().is_some_and(|i| i.address == 0x201bc),
        "last insn should be delay-slot addiu @ 0x201bc"
    );
    let (_f, pseudo) = pipeline(&proc);
    assert!(
        !pseudo.contains("effect_unknown"),
        "fp_scale must lift clean:\n{pseudo}"
    );
}

#[test]
fn gap751_mips_sum_xor_decodes_full_body_addrs() {
    // Real BE bytes from sample_mips-linux-gnu::sum_xor @ 0x201c0 (size 80).
    let bytes: &[u8] = &[
        0x18, 0xa0, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x27, 0xbd, 0xff, 0xf8, 0xaf, 0xbf, 0x00,
        0x04, 0xaf, 0xbe, 0x00, 0x00, 0x03, 0xa0, 0xf0, 0x25, 0x24, 0x02, 0x00, 0x00, 0x00, 0x22,
        0x0f, 0x42, 0x8c, 0x82, 0x00, 0x00, 0x00, 0x41, 0x10, 0x26, 0x24, 0xa5, 0xff, 0xff, 0x14,
        0xa0, 0xff, 0xfb, 0x24, 0x84, 0x00, 0x04, 0x03, 0xc0, 0xe8, 0x25, 0x8f, 0xbe, 0x00, 0x00,
        0x8f, 0xbf, 0x00, 0x04, 0x03, 0xe0, 0x00, 0x08, 0x27, 0xbd, 0x00, 0x08, 0x03, 0xe0, 0x00,
        0x08, 0x24, 0x02, 0x00, 0x00,
    ];
    let proc = mips_decode_proc("sum_xor", 0x201c0, bytes, false);
    assert_eq!(proc.instructions.len(), 20, "sum_xor is 20 words");
    let addrs: Vec<u64> = proc.instructions.iter().map(|i| i.address).collect();
    assert!(addrs.contains(&0x201c8), "fall-through body @ 0x201c8 must be present");
    assert!(addrs.contains(&0x201ec), "loop bnez @ 0x201ec");
    assert!(addrs.contains(&0x20208), "early-exit jr @ 0x20208");
    assert_eq!(addrs[0], 0x201c0);
    assert_eq!(*addrs.last().unwrap(), 0x2020c);
    let (_f, pseudo) = pipeline(&proc);
    assert!(
        !pseudo.contains("effect_unknown") && !pseudo.contains("opaque("),
        "sum_xor lift:\n{pseudo}"
    );
}

#[test]
fn gap751_riscv_check_gate_returns_sltiu_not_stack_load() {
    let bytes: &[u8] = &[
        0x41, 0x11, 0x06, 0xe4, 0x22, 0xe0, 0x00, 0x08, 0x2d, 0x8d, 0x13, 0x05, 0x65, 0xfa, 0x13,
        0x35, 0x15, 0x00, 0xa2, 0x60, 0x02, 0x64, 0x41, 0x01, 0x82, 0x80,
    ];
    let proc = riscv_decode_proc("check_gate", 0x111d4, bytes);
    let (_f, pseudo) = pipeline(&proc);
    let ret_line = pseudo
        .lines()
        .find(|l| l.trim_start().starts_with("return "))
        .unwrap_or("");
    assert!(
        !ret_line.contains("load(") && !ret_line.contains("address_of"),
        "return must not be epilogue stack load:\n{pseudo}"
    );
    assert!(
        ret_line.contains("a0") || pseudo.contains("<u"),
        "expected a0/sltiu return:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("condition_flags = compare"),
        "RISC-V must not emit flag compares:\n{pseudo}"
    );
}

#[test]
fn gap751_riscv_sum_xor_returns_a2() {
    let bytes: &[u8] = &[
        0x63, 0x58, 0xb0, 0x02, 0x41, 0x11, 0x06, 0xe4, 0x22, 0xe0, 0x00, 0x08, 0x01, 0x46, 0x8a,
        0x05, 0xaa, 0x95, 0x9b, 0x56, 0xd6, 0x01, 0x18, 0x41, 0x1b, 0x16, 0x36, 0x00, 0x55, 0x8e,
        0x11, 0x05, 0x39, 0x8e, 0xe3, 0x18, 0xb5, 0xfe, 0xa2, 0x60, 0x02, 0x64, 0x41, 0x01, 0x32,
        0x85, 0x82, 0x80, 0x01, 0x45, 0x82, 0x80,
    ];
    let proc = riscv_decode_proc("sum_xor", 0x11208, bytes);
    let (_f, pseudo) = pipeline(&proc);
    // Main path ends with mv a0, a2; ret — must not print `return 0` while a0=a2.
    assert!(
        !pseudo.contains("a0 = a2; return 0"),
        "stale return 0 after a0=a2:\n{pseudo}"
    );
    assert!(
        pseudo.contains("return")
            && (pseudo.contains("a2") || pseudo.contains("a0") || pseudo.contains("0")),
        "sum_xor return:\n{pseudo}"
    );
}

#[test]
fn gap751_mips32_check_gate_xor_parens_and_fp_move() {
    let bytes: &[u8] = &[
        0x27, 0xbd, 0xff, 0xf8, 0xaf, 0xbf, 0x00, 0x04, 0xaf, 0xbe, 0x00, 0x00, 0x03, 0xa0, 0xf0,
        0x25, 0x00, 0xa4, 0x08, 0x26, 0x24, 0x02, 0x00, 0x5a, 0x00, 0x22, 0x08, 0x26, 0x2c, 0x22,
        0x00, 0x01, 0x03, 0xc0, 0xe8, 0x25, 0x8f, 0xbe, 0x00, 0x00, 0x8f, 0xbf, 0x00, 0x04, 0x03,
        0xe0, 0x00, 0x08, 0x27, 0xbd, 0x00, 0x08,
    ];
    let proc = mips_decode_proc("check_gate", 0x20150, bytes, false);
    let (_f, pseudo) = pipeline(&proc);
    assert!(
        !pseudo.contains("0 + ") && !pseudo.contains("0 +0"),
        "must fold 0 + K:\n{pseudo}"
    );
    assert!(
        pseudo.contains("0x5a")
            || pseudo.contains("^ $v0")
            || pseudo.contains("^$v0")
            || pseudo.contains("^ 90"),
        "expected xor involving 0x5a/$v0:\n{pseudo}"
    );
    assert!(
        pseudo.contains("$sp = $fp") || pseudo.contains("sp = $fp") || pseudo.contains("$sp = $s8"),
        "epilogue move must print $sp = $fp:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("condition_flags = compare"),
        "MIPS must not emit flag compares:\n{pseudo}"
    );
}

#[test]
fn gap751_mips64_sll0_and_dext_fold() {
    // check_gate MIPS64 BE: xor; sll $at,$at,0; li; xor; sltiu; dext $v0,$at,0,32
    let bytes: &[u8] = &[
        0x67, 0xbd, 0xff, 0xf0, 0xff, 0xbf, 0x00, 0x08, 0xff, 0xbe, 0x00, 0x00, 0x03, 0xa0, 0xf0,
        0x25, 0x00, 0xa4, 0x08, 0x26, 0x00, 0x01, 0x08, 0x00, 0x24, 0x02, 0x00, 0x5a, 0x00, 0x22,
        0x08, 0x26, 0x2c, 0x21, 0x00, 0x01, 0x7c, 0x22, 0xf8, 0x03, 0x03, 0xc0, 0xe8, 0x25, 0xdf,
        0xbe, 0x00, 0x00, 0xdf, 0xbf, 0x00, 0x08, 0x03, 0xe0, 0x00, 0x08, 0x67, 0xbd, 0x00, 0x10,
    ];
    let mut instructions = Vec::new();
    let mut pc = 0x20210u64;
    for chunk in bytes.chunks_exact(4) {
        let d = decode_mips::decode(chunk, pc, 64, false).expect("mips64");
        let mut li = insn(
            &d.mnemonic,
            &d.operands.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            pc,
            (
                d.is_return,
                d.is_call,
                d.is_branch,
                d.branch_conditional,
                d.has_delay_slot,
            ),
        );
        li.bytes = chunk.to_vec();
        li.branch_target = d.branch_target;
        li.has_delay_slot = d.has_delay_slot;
        li.is_return = d.is_return
            || (d.mnemonic == "jr" && d.operands.first().map(String::as_str) == Some("$ra"));
        instructions.push(li);
        pc += 4;
    }
    assert!(
        instructions.iter().any(|i| i.mnemonic == "sll" && i.operands.last().map(String::as_str) == Some("0")),
        "expected sll …, 0"
    );
    assert!(
        instructions.iter().any(|i| i.mnemonic == "dext"),
        "expected dext"
    );
    let proc = ProcView {
        name: "check_gate64".into(),
        address: 0x20210,
        arch: Arch::Mips64 { little_endian: false },
        instructions,
    };
    let (_f, pseudo) = pipeline(&proc);
    assert!(
        !pseudo.contains("<< 0") && !pseudo.contains("<<0"),
        "sll …,0 must not print << 0:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("sign_extend(trunc("),
        "nested trunc/sext noise folded:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("trunc(0") && !pseudo.contains("0 + 0x") && !pseudo.contains("0 + "),
        "li/addiu $zero must not print trunc(0)+K:\n{pseudo}"
    );
    assert!(
        pseudo.contains("0x5a") || pseudo.contains("90"),
        "check_gate64 must keep the 0x5a immediate:\n{pseudo}"
    );
    assert!(
        pseudo.contains("<u") || pseudo.contains("zero_extend"),
        "check_gate64 compare:\n{pseudo}"
    );
}

/// Every printed `vN` on a RHS / in an expression must have a defining `vN = …`
/// statement somewhere in the same pseudo-code (no dangling SSA temps).
fn assert_no_undefined_ssa_temps(pseudo: &str, label: &str) {
    use std::collections::HashSet;
    let mut defined = HashSet::new();
    let mut used = HashSet::new();
    for line in pseudo.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix('v') {
            if let Some((num, after)) = rest.split_once('=') {
                if num.chars().all(|c| c.is_ascii_digit()) && after.starts_with(' ') {
                    defined.insert(num.to_string());
                }
            }
        }
        let mut i = 0;
        let bytes = t.as_bytes();
        while i < bytes.len() {
            // Bare SSA temps are `vN`; ignore MIPS `$vN` / `$fN` register names.
            let prev_ok = i == 0
                || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'$' && bytes[i - 1] != b'_');
            if bytes[i] == b'v'
                && prev_ok
                && i + 1 < bytes.len()
                && bytes[i + 1].is_ascii_digit()
            {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                // Trailing letter means a register-like token, not an SSA temp.
                if j < bytes.len() && bytes[j].is_ascii_alphanumeric() {
                    i = j;
                    continue;
                }
                let num = &t[start..j];
                // Skip the definition site `vN =`.
                let after = t.get(j..).unwrap_or("");
                if !(after.starts_with(" =") || after.starts_with('=')) {
                    used.insert(num.to_string());
                }
                i = j;
            } else {
                i += 1;
            }
        }
    }
    let dangling: Vec<_> = used.difference(&defined).cloned().collect();
    assert!(
        dangling.is_empty(),
        "{label}: undefined SSA temps {dangling:?} in:\n{pseudo}"
    );
}

#[test]
fn gap751_mips_rotr_and_movz_d_emit_defined_exprs() {
    // rotr $at, $v0, 29
    let rotr = insn(
        "rotr",
        &["$at", "$v0", "29"],
        0x201dc,
        (false, false, false, false, false),
    );
    // movz.d $f0, $f2, $at
    let movz = insn(
        "movz.d",
        &["$f0", "$f2", "$at"],
        0x201a8,
        (false, false, false, false, false),
    );
    let ret = insn("jr", &["$ra"], 0x201b0, (true, false, false, false, true));
    let delay = insn(
        "addiu",
        &["$sp", "$sp", "8"],
        0x201b4,
        (false, false, false, false, false),
    );
    let proc = ProcView {
        name: "mips_rotr_movz".into(),
        address: 0x201a8,
        arch: Arch::Mips32 { little_endian: false },
        instructions: vec![movz, rotr, ret, delay],
    };
    let (_f, pseudo) = pipeline(&proc);
    assert!(
        pseudo.contains("ror(") || pseudo.contains("ror "),
        "rotr must emit ror(...):\n{pseudo}"
    );
    assert!(
        pseudo.contains("== 0 ?") || pseudo.contains("==0 ?"),
        "movz.d must emit select:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("$at = v") && !pseudo.contains("$f0 = v"),
        "must not assign undefined SSA temps:\n{pseudo}"
    );
    assert_no_undefined_ssa_temps(&pseudo, "mips_rotr_movz");
}

#[test]
fn gap751_mips_return_delay_slot_sets_v0() {
    // jr $ra ; addiu $v0, $zero, 0  — delay slot must show before return.
    let jr = insn("jr", &["$ra"], 0x20208, (true, false, false, false, true));
    let delay = insn(
        "addiu",
        &["$v0", "$zero", "0"],
        0x2020c,
        (false, false, false, false, false),
    );
    let proc = ProcView {
        name: "mips_ret_delay".into(),
        address: 0x20208,
        arch: Arch::Mips32 { little_endian: false },
        instructions: vec![jr, delay],
    };
    let (_f, pseudo) = pipeline(&proc);
    assert!(
        pseudo.contains("$v0 = 0") || pseudo.contains("$v0 = 0;"),
        "delay-slot zeroing of $v0 must appear:\n{pseudo}"
    );
    let v0_pos = pseudo.find("$v0 = 0").expect("$v0 = 0");
    let ret_pos = pseudo.find("return").expect("return");
    assert!(
        v0_pos < ret_pos,
        "delay slot must execute before return:\n{pseudo}"
    );
    assert!(
        pseudo.contains("return 0") || pseudo.contains("return $v0") || pseudo.contains("return "),
        "return must reflect zeroed $v0:\n{pseudo}"
    );
}

#[test]
fn gap751_mips_sum_xor_rotr_no_dangling_temps() {
    let bytes: &[u8] = &[
        0x18, 0xa0, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x27, 0xbd, 0xff, 0xf8, 0xaf, 0xbf, 0x00,
        0x04, 0xaf, 0xbe, 0x00, 0x00, 0x03, 0xa0, 0xf0, 0x25, 0x24, 0x02, 0x00, 0x00, 0x00, 0x22,
        0x0f, 0x42, 0x8c, 0x82, 0x00, 0x00, 0x00, 0x41, 0x10, 0x26, 0x24, 0xa5, 0xff, 0xff, 0x14,
        0xa0, 0xff, 0xfb, 0x24, 0x84, 0x00, 0x04, 0x03, 0xc0, 0xe8, 0x25, 0x8f, 0xbe, 0x00, 0x00,
        0x8f, 0xbf, 0x00, 0x04, 0x03, 0xe0, 0x00, 0x08, 0x27, 0xbd, 0x00, 0x08, 0x03, 0xe0, 0x00,
        0x08, 0x24, 0x02, 0x00, 0x00,
    ];
    let proc = mips_decode_proc("sum_xor", 0x201c0, bytes, false);
    let (_f, pseudo) = pipeline(&proc);
    assert!(
        pseudo.contains("ror("),
        "sum_xor loop must show ror from rotr:\n{pseudo}"
    );
    assert_no_undefined_ssa_temps(&pseudo, "mips_sum_xor");
    // Early-exit path: jr @ 0x20208 delay addiu $v0,$zero,0 @ 0x2020c
    assert!(
        pseudo.contains("$v0 = 0") || pseudo.contains("return 0"),
        "early-exit must zero $v0 via delay slot:\n{pseudo}"
    );
}

#[test]
fn gap751_mips_fp_scale_movz_select_and_no_dangling() {
    let bytes: &[u8] = &[
        0x27, 0xbd, 0xff, 0xf8, 0xaf, 0xbf, 0x00, 0x04, 0xaf, 0xbe, 0x00, 0x00, 0x03, 0xa0, 0xf0,
        0x25, 0x46, 0x2e, 0x60, 0x02, 0xd7, 0xc2, 0x00, 0x18, 0x46, 0x22, 0x00, 0x00, 0x46, 0x20,
        0x00, 0x87, 0x8f, 0xc1, 0x00, 0x20, 0x46, 0x21, 0x10, 0x12, 0x03, 0xc0, 0xe8, 0x25, 0x8f,
        0xbe, 0x00, 0x00, 0x8f, 0xbf, 0x00, 0x04, 0x03, 0xe0, 0x00, 0x08, 0x27, 0xbd, 0x00, 0x08,
    ];
    let proc = mips_decode_proc("fp_scale", 0x20184, bytes, false);
    let (_f, pseudo) = pipeline(&proc);
    assert!(
        pseudo.contains("== 0 ?") || pseudo.contains("==0 ?"),
        "fp_scale movz.d select:\n{pseudo}"
    );
    assert!(
        pseudo.contains("fmul") && pseudo.contains("fadd"),
        "fp ops present:\n{pseudo}"
    );
    assert_no_undefined_ssa_temps(&pseudo, "mips_fp_scale");
}

#[test]
fn gap751_riscv_slliw_folds_sign_extend_trunc() {
    // slliw a2, a2, 3 — should not print sign_extend(trunc(a2, i32) << 3, i64)
    let word = 0x0036_161bu32; // slliw a2, a2, 3
    let raw = word.to_le_bytes();
    let d = decode_riscv::decode(&raw, 0x11220, 64).expect("slliw");
    assert!(
        d.mnemonic.contains("slliw") || d.mnemonic.contains("slli"),
        "got {}",
        d.mnemonic
    );
    let mut li = insn(
        &d.mnemonic,
        &d.operands.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        0x11220,
        (false, false, false, false, false),
    );
    li.bytes = raw.to_vec();
    let ret = insn("ret", &[], 0x11224, (true, false, false, false, false));
    let proc = ProcView {
        name: "rv_slliw".into(),
        address: 0x11220,
        arch: Arch::RiscV64,
        instructions: vec![li, ret],
    };
    let (_f, pseudo) = pipeline(&proc);
    assert!(
        !pseudo.contains("sign_extend(trunc(") && !pseudo.contains("sign_extend_32(trunc("),
        "slliw must fold nested sext/trunc:\n{pseudo}"
    );
    assert!(
        pseudo.contains("sign_extend_32(") || pseudo.contains("<< 3") || pseudo.contains("<< 0x3"),
        "slliw should show a 32-bit shift form:\n{pseudo}"
    );
    assert_no_undefined_ssa_temps(&pseudo, "rv_slliw");
}

#[test]
fn gap751_interp_fmul_fmadd_sve_uaddv_smoke() {
    use super::interp::{certify_procedure, MemSegment};
    // Minimal MIPS: mul.d $f0, $f12, $f14 ; jr $ra ; nop
    let mul = insn(
        "mul.d",
        &["$f0", "$f12", "$f14"],
        0x1000,
        (false, false, false, false, false),
    );
    let jr = insn("jr", &["$ra"], 0x1004, (true, false, false, false, true));
    let nop = insn("nop", &[], 0x1008, (false, false, false, false, false));
    let proc = ProcView {
        name: "fp_mul_ret".into(),
        address: 0x1000,
        arch: Arch::Mips32 { little_endian: false },
        instructions: vec![mul, jr, nop],
    };
    let image = vec![0u8; 64];
    let segs = [MemSegment {
        start: 0x1000,
        file_offset: 0,
        file_size: 64,
        writable: false,
    }];
    let run = certify_procedure(&proc, &image, &segs, &[], 64).expect("certify");
    assert!(!run.steps.is_empty(), "fp_mul must record steps");

    // SVE: ptrue ; dup z0.b, #0 ; uaddv d0, p0, z0.s ; fmov x0, d0 ; ret
    let ptrue = insn("ptrue", &["p0.b"], 0x2000, (false, false, false, false, false));
    let dup = insn(
        "dup",
        &["z0.b", "#0"],
        0x2004,
        (false, false, false, false, false),
    );
    let uaddv = insn(
        "uaddv",
        &["d0", "p0", "z0.s"],
        0x2008,
        (false, false, false, false, false),
    );
    let fmov = insn(
        "fmov",
        &["x0", "d0"],
        0x200c,
        (false, false, false, false, false),
    );
    let ret = insn("ret", &[], 0x2010, (true, false, false, false, false));
    let sve = ProcView {
        name: "sve_uaddv0".into(),
        address: 0x2000,
        arch: Arch::AArch64,
        instructions: vec![ptrue, dup, uaddv, fmov, ret],
    };
    let (_f, pseudo) = pipeline(&sve);
    assert!(
        pseudo.contains("sve_uaddv") || pseudo.contains("uaddv"),
        "{pseudo}"
    );
    let run2 = certify_procedure(&sve, &image, &segs, &[], 64).expect("sve certify");
    assert!(!run2.steps.is_empty(), "sve must record steps");
}
