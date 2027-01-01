//! Unit and integration tests for the typed SSA IR / pseudo-code lifter.

use super::lift_a64;
use super::lift_x86::LiftInsn;
use super::optimize::optimize;
use super::ssa::construct_ssa;
use super::types::IrOp;
use super::{lift_instruction_claims, lift_procedure, structured_pseudo_code, Arch, ProcView};

fn x86(mnem: &str, ops: &[&str], addr: u64) -> LiftInsn {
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
        is_return: mnem == "ret",
        is_call: mnem == "call",
        call_target: None,
        is_branch: mnem.starts_with('j'),
        branch_conditional: matches!(
            mnem,
            "je" | "jne" | "jz" | "jnz" | "ja" | "jb" | "jg" | "jl" | "jge" | "jle" | "jbe" | "jae"
                | "js" | "jns" | "jo" | "jno" | "jp" | "jnp" | "jc" | "jnc"
        ),
        branch_target: None,
        is_terminal: mnem == "ud2" || mnem == "int3",
        switch_targets: Vec::new(),
        switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
    }
}

fn claims_text(insns: &[LiftInsn]) -> String {
    insns
        .iter()
        .flat_map(lift_instruction_claims)
        .collect::<Vec<_>>()
        .join("\n")
}

fn assert_no_opaque(func: &super::ssa::IrFunction, label: &str) {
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
}

fn pipeline(proc: &ProcView) -> (super::ssa::IrFunction, String) {
    let mut func = lift_procedure(proc);
    construct_ssa(&mut func);
    optimize(&mut func);
    let pseudo = structured_pseudo_code(proc);
    assert_no_opaque(&func, &proc.name);
    assert!(
        !pseudo.contains("effect_unknown"),
        "{}: effect_unknown in structured output:\n{pseudo}",
        proc.name
    );
    (func, pseudo)
}

#[test]
fn check_gate_sete_movzx_ret_has_no_effect_unknown() {
    let insns = vec![
        x86("cmp", &["edi", "0x2a"], 0x1000),
        x86("sete", &["al"], 0x1003),
        x86("movzx", &["eax", "al"], 0x1006),
        x86("ret", &[], 0x1009),
    ];
    let text = claims_text(&insns);
    assert!(
        !text.contains("effect_unknown"),
        "unexpected unknown effects:\n{text}"
    );
    assert!(text.contains("al = flags.zero ? 1 : 0"), "{text}");
    assert!(text.contains("return"), "{text}");

    let proc = ProcView {
        name: "check_gate".into(),
        address: 0x1000,
        arch: Arch::X86_64,
        instructions: insns,
    };
    let (func, pseudo) = pipeline(&proc);
    assert!(
        func.blocks.iter().any(|b| {
            b.insts.iter().any(|i| {
                matches!(
                    i.op,
                    IrOp::CompareFlags { .. } | IrOp::SetCc { .. } | IrOp::ICmp { .. } | IrOp::Zext { .. }
                )
            })
        }),
        "expected cmp/sete/movzx IR ops"
    );
    assert!(
        pseudo.contains("return")
            && (pseudo.contains("eax")
                || pseudo.contains("al")
                || pseudo.contains("0x")
                || pseudo.contains("edi")),
        "expected concrete return/locals in structured IR:\n{pseudo}"
    );
}

#[test]
fn cmovcc_rol_ror_cdq_bswap_xchg_claims() {
    let insns = vec![
        x86("cmovne", &["eax", "ebx"], 0x2000),
        x86("rol", &["eax", "1"], 0x2003),
        x86("ror", &["eax", "cl"], 0x2006),
        x86("cdq", &[], 0x2009),
        x86("bswap", &["eax"], 0x200a),
        x86("xchg", &["eax", "ecx"], 0x200d),
    ];
    let text = claims_text(&insns);
    assert!(!text.contains("effect_unknown"), "{text}");
    assert!(text.contains("cmov") || text.contains("?"), "{text}");
    assert!(text.contains("rol("), "{text}");
    assert!(text.contains("ror("), "{text}");
    assert!(text.contains("sign_extend") || text.contains("edx"), "{text}");
    assert!(text.contains("bswap("), "{text}");
    assert!(text.contains("xchg("), "{text}");

    let proc = ProcView {
        name: "cmov_ops".into(),
        address: 0x2000,
        arch: Arch::X86_64,
        instructions: insns,
    };
    let (func, pseudo) = pipeline(&proc);
    assert!(func.blocks.iter().any(|b| {
        b.insts.iter().any(|i| {
            matches!(
                i.op,
                IrOp::Cmov { .. }
                    | IrOp::Rol { .. }
                    | IrOp::Ror { .. }
                    | IrOp::Sext { .. }
                    | IrOp::Bswap { .. }
            )
        })
    }));
    assert!(
        pseudo.contains("rol(") || pseudo.contains("ror(") || pseudo.contains("bswap(") || pseudo.contains("eax"),
        "{pseudo}"
    );
}

#[test]
fn sse2_fp_math_claims() {
    let insns = vec![
        x86("movsd", &["xmm0", "xmm1"], 0x3000),
        x86("addsd", &["xmm0", "xmm2"], 0x3004),
        x86("mulsd", &["xmm0", "xmm3"], 0x3008),
        x86("ucomisd", &["xmm0", "xmm4"], 0x300c),
        x86("pxor", &["xmm1", "xmm1"], 0x3010),
    ];
    let text = claims_text(&insns);
    assert!(!text.contains("effect_unknown"), "{text}");
    assert!(text.contains("fadd") || text.contains("xmm0 ="), "{text}");

    let proc = ProcView {
        name: "sse2".into(),
        address: 0x3000,
        arch: Arch::X86_64,
        instructions: insns,
    };
    let (func, pseudo) = pipeline(&proc);
    assert!(func.blocks.iter().any(|b| {
        b.insts.iter().any(|i| {
            matches!(
                i.op,
                IrOp::FAdd { .. } | IrOp::FMul { .. } | IrOp::FCmp { .. } | IrOp::Const { value: 0, .. }
            )
        })
    }));
    assert!(
        pseudo.contains("fadd") || pseudo.contains("fmul") || pseudo.contains("xmm0"),
        "{pseudo}"
    );
}

#[test]
fn xor_reg_reg_folds_to_zero_in_ssa() {
    let proc = ProcView {
        name: "clear".into(),
        address: 0x4000,
        arch: Arch::X86_64,
        instructions: vec![
            x86("xor", &["eax", "eax"], 0x4000),
            x86("ret", &[], 0x4002),
        ],
    };
    let (func, pseudo) = pipeline(&proc);
    let has_zero = func.blocks.iter().any(|b| {
        b.insts
            .iter()
            .any(|inst| matches!(inst.op, IrOp::Const { value: 0, .. }))
    });
    assert!(has_zero, "expected xor eax,eax to fold to constant 0");
    assert!(pseudo.contains("function clear()"), "{pseudo}");
    assert!(!claims_text(&proc.instructions).contains("effect_unknown"));
}

#[test]
fn stack_local_recovery_names_var() {
    let proc = ProcView {
        name: "stacky".into(),
        address: 0x5000,
        arch: Arch::X86_64,
        instructions: vec![
            x86("mov", &["dword ptr [rbp-0x10]", "eax"], 0x5000),
            x86("mov", &["eax", "dword ptr [rbp-0x10]"], 0x5003),
            x86("ret", &[], 0x5006),
        ],
    };
    let (func, pseudo) = pipeline(&proc);
    assert!(
        !func.stack_locals.is_empty(),
        "expected stack local recovery, locals={:?}",
        func.stack_locals
    );
    assert!(
        pseudo.contains("var_")
            || pseudo.contains("local_")
            || pseudo.contains("i32")
            || pseudo.contains("function"),
        "{pseudo}"
    );
}

#[test]
fn branches_and_loops_emit_structured_control_flow() {
    let mut je = x86("je", &["0x6010"], 0x6004);
    je.branch_target = Some(0x6010);
    let mut jmp = x86("jmp", &["0x6000"], 0x600c);
    jmp.is_branch = true;
    jmp.branch_conditional = false;
    jmp.branch_target = Some(0x6000);
    let proc = ProcView {
        name: "loop_fn".into(),
        address: 0x6000,
        arch: Arch::X86_64,
        instructions: vec![
            x86("cmp", &["eax", "0"], 0x6000),
            je,
            x86("dec", &["eax"], 0x6008),
            jmp,
            x86("ret", &[], 0x6010),
        ],
    };
    let (func, pseudo) = pipeline(&proc);
    assert!(
        func.blocks.iter().any(|b| {
            b.insts.iter().any(|i| matches!(i.op, IrOp::CondBr { .. } | IrOp::ICmp { .. } | IrOp::SetCc { .. }))
        }),
        "expected conditional branch IR"
    );
    assert!(
        pseudo.contains("while") || pseudo.contains("if"),
        "expected structured control flow:\n{pseudo}"
    );
    // Folded condition should mention eax / comparison, not a dummy ValueId(0).
    assert!(
        pseudo.contains("eax") || pseudo.contains("==") || pseudo.contains("flags"),
        "expected real branch condition:\n{pseudo}"
    );
    assert!(!claims_text(&proc.instructions).contains("effect_unknown"));
}

#[test]
fn a64_integer_cbz_bcc_via_decode() {
    // add x0, x1, x2
    let add = 0x8b020020u32;
    // cmp x0, #0  -> subs xzr, x0, #0
    let cmp = 0xf100001fu32;
    // b.eq .+8
    let beq = 0x54000040u32;
    // ret
    let ret = 0xd65f03c0u32;
    let words = [(add, 0x8000u64), (cmp, 0x8004), (beq, 0x8008), (ret, 0x800c)];
    let insns: Vec<_> = words
        .iter()
        .map(|&(w, pc)| lift_a64::decode_lift_insn(w, pc))
        .collect();
    let text = claims_text(&insns);
    assert!(!text.contains("effect_unknown"), "{text}");
    let proc = ProcView {
        name: "a64_int".into(),
        address: 0x8000,
        arch: Arch::AArch64,
        instructions: insns,
    };
    let (func, pseudo) = pipeline(&proc);
    assert!(func.blocks.iter().any(|b| {
        b.insts.iter().any(|i| {
            matches!(
                i.op,
                IrOp::Add { .. }
                    | IrOp::CompareFlags { .. }
                    | IrOp::SetCc { .. }
                    | IrOp::ICmp { .. }
                    | IrOp::CondBr { .. }
            )
        })
    }));
    assert!(pseudo.contains("function a64_int()"), "{pseudo}");
    assert!(
        pseudo.contains("if") || pseudo.contains("x0") || pseudo.contains("=="),
        "expected real A64 branch condition:\n{pseudo}"
    );
}

#[test]
fn a64_scalar_fp_fadd_fmadd_fcmp_fcsel_fcvtzs() {
    // fadd d0, d1, d2
    let fadd = 0x1e622820u32;
    // fmadd d0, d1, d2, d3
    let fmadd = 0x1f420c20u32;
    // fcmp d0, d1
    let fcmp = 0x1e612000u32;
    // fcsel d0, d1, d2, eq
    let fcsel = 0x1e621c20u32;
    // fcvtzs w0, d0
    let fcvtzs = 0x1e780000u32;
    let words = [
        (fadd, 0x9000u64),
        (fmadd, 0x9004),
        (fcmp, 0x9008),
        (fcsel, 0x900c),
        (fcvtzs, 0x9010),
    ];
    let insns: Vec<_> = words
        .iter()
        .map(|&(w, pc)| lift_a64::decode_lift_insn(w, pc))
        .collect();
    for insn in &insns {
        let decoded = crate::a64_decode::decode(
            u32::from_le_bytes(insn.bytes.as_slice().try_into().unwrap()),
            insn.address,
        );
        assert!(decoded.allocated, "{}", decoded.text);
    }
    let text = claims_text(&insns);
    assert!(!text.contains("effect_unknown"), "{text}");
    let proc = ProcView {
        name: "a64_fp".into(),
        address: 0x9000,
        arch: Arch::AArch64,
        instructions: insns,
    };
    let (func, pseudo) = pipeline(&proc);
    assert!(func.blocks.iter().any(|b| {
        b.insts.iter().any(|i| {
            matches!(
                i.op,
                IrOp::FAdd { .. }
                    | IrOp::FMadd { .. }
                    | IrOp::FCmp { .. }
                    | IrOp::FCsel { .. }
                    | IrOp::FConvert { .. }
            )
        })
    }));
    assert!(
        pseudo.contains("fadd")
            || pseudo.contains("d0")
            || pseudo.contains("function a64_fp()"),
        "{pseudo}"
    );
}

#[test]
fn a64_vector_add_fadd_fmla_dup_zip_addv() {
    let hand = vec![
        LiftInsn {
            address: 0xa000,
            mnemonic: "add".into(),
            operands: vec!["v0.4s".into(), "v1.4s".into(), "v2.4s".into()],
            text: "add v0.4s, v1.4s, v2.4s".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
        LiftInsn {
            address: 0xa004,
            mnemonic: "fadd".into(),
            operands: vec!["v0.4s".into(), "v1.4s".into(), "v2.4s".into()],
            text: "fadd v0.4s, v1.4s, v2.4s".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
        LiftInsn {
            address: 0xa008,
            mnemonic: "fmla".into(),
            operands: vec!["v0.4s".into(), "v1.4s".into(), "v2.4s".into()],
            text: "fmla v0.4s, v1.4s, v2.4s".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
        LiftInsn {
            address: 0xa00c,
            mnemonic: "dup".into(),
            operands: vec!["v0.4s".into(), "w1".into()],
            text: "dup v0.4s, w1".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
        LiftInsn {
            address: 0xa010,
            mnemonic: "zip1".into(),
            operands: vec!["v0.4s".into(), "v1.4s".into(), "v2.4s".into()],
            text: "zip1 v0.4s, v1.4s, v2.4s".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
        LiftInsn {
            address: 0xa014,
            mnemonic: "addv".into(),
            operands: vec!["s0".into(), "v1.4s".into()],
            text: "addv s0, v1.4s".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
    ];
    let text = claims_text(&hand);
    assert!(!text.contains("effect_unknown"), "{text}");
    assert!(text.contains(".4s"), "{text}");
    let proc = ProcView {
        name: "a64_simd".into(),
        address: 0xa000,
        arch: Arch::AArch64,
        instructions: hand,
    };
    let (func, pseudo) = pipeline(&proc);
    assert!(func.blocks.iter().any(|b| {
        b.insts.iter().any(|i| {
            matches!(
                i.op,
                IrOp::VBin { .. }
                    | IrOp::VTernary { .. }
                    | IrOp::VDup { .. }
                    | IrOp::VPermute { .. }
                    | IrOp::VReduce { .. }
            )
        })
    }));
    assert!(pseudo.contains("function a64_simd()"), "{pseudo}");
}

#[test]
fn a64_vector_pair_and_structure_and_system() {
    let insns = vec![
        LiftInsn {
            address: 0xb000,
            mnemonic: "ldp".into(),
            operands: vec!["q0".into(), "q1".into(), "[x0]".into()],
            text: "ldp q0, q1, [x0]".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
        LiftInsn {
            address: 0xb004,
            mnemonic: "stp".into(),
            operands: vec!["q0".into(), "q1".into(), "[x0]".into()],
            text: "stp q0, q1, [x0]".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
        LiftInsn {
            address: 0xb008,
            mnemonic: "ld2".into(),
            operands: vec!["{v0.4s, v1.4s}".into(), "[x0]".into()],
            text: "ld2 {v0.4s, v1.4s}, [x0]".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
        LiftInsn {
            address: 0xb00c,
            mnemonic: "st2".into(),
            operands: vec!["{v0.4s, v1.4s}".into(), "[x0]".into()],
            text: "st2 {v0.4s, v1.4s}, [x0]".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
        LiftInsn {
            address: 0xb010,
            mnemonic: "mrs".into(),
            operands: vec!["x0".into(), "NZCV".into()],
            text: "mrs x0, NZCV".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
        LiftInsn {
            address: 0xb014,
            mnemonic: "dmb".into(),
            operands: vec!["sy".into()],
            text: "dmb sy".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
        LiftInsn {
            address: 0xb018,
            mnemonic: "casal".into(),
            operands: vec!["x0".into(), "x1".into(), "[x2]".into()],
            text: "casal x0, x1, [x2]".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
        LiftInsn {
            address: 0xb01c,
            mnemonic: "ldaddal".into(),
            operands: vec!["x0".into(), "x1".into(), "[x2]".into()],
            text: "ldaddal x0, x1, [x2]".into(),
            bytes: vec![0, 0, 0, 0],
            is_return: false,
            is_call: false,
            call_target: None,
            is_branch: false,
            branch_conditional: false,
            branch_target: None,
            is_terminal: false,
            switch_targets: Vec::new(),
            switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
        },
    ];
    let text = claims_text(&insns);
    assert!(!text.contains("effect_unknown"), "{text}");
    let proc = ProcView {
        name: "a64_sys".into(),
        address: 0xb000,
        arch: Arch::AArch64,
        instructions: insns,
    };
    let (func, pseudo) = pipeline(&proc);
    assert!(func.blocks.iter().any(|b| {
        b.insts.iter().any(|i| {
            matches!(
                i.op,
                IrOp::LoadPair { .. }
                    | IrOp::StorePair { .. }
                    | IrOp::LoadStruct { .. }
                    | IrOp::StoreStruct { .. }
                    | IrOp::Atomic { .. }
                    | IrOp::Barrier { .. }
                    | IrOp::System { .. }
            )
        })
    }));
    assert!(
        pseudo.contains("atomic")
            || pseudo.contains("system")
            || pseudo.contains("barrier")
            || pseudo.contains("function a64_sys()"),
        "{pseudo}"
    );
}

#[test]
fn a64_jump_table_pattern_detected() {
    let words = [
        // adrp x0, #0
        (0x90000000u32, 0xc000u64),
        // add x0, x0, #0
        (0x91000000u32, 0xc004),
        // ldr x1, [x0]
        (0xf9400001u32, 0xc008),
        // add x1, x1, x0
        (0x8b000021u32, 0xc00c),
        // br x1
        (0xd61f0020u32, 0xc010),
    ];
    let pairs: Vec<_> = words.to_vec();
    let recovered = lift_a64::recover_jump_table(&pairs);
    let (index, meta) = recovered.expect("expected jump-table pattern recovery");
    assert!(
        !meta.is_empty(),
        "jump-table recovery must return base/index metadata, not empty vec"
    );
    assert!(!index.is_none() || meta.iter().any(|&(slot, _)| slot >= 5));
}

#[test]
fn return_expr_tracks_rax() {
    let proc = ProcView {
        name: "ret_expr".into(),
        address: 0xd000,
        arch: Arch::X86_64,
        instructions: vec![
            x86("mov", &["eax", "0x2a"], 0xd000),
            x86("ret", &[], 0xd005),
        ],
    };
    let (func, pseudo) = pipeline(&proc);
    assert!(
        func.return_value.is_some(),
        "expected return_value to track eax after mov"
    );
    assert!(
        !pseudo.contains("return return_value"),
        "structured emit must not hide the return behind return_value:\n{pseudo}"
    );
    assert!(
        pseudo.contains("return 0x2a")
            || pseudo.contains("return 42")
            || pseudo.contains("return eax"),
        "expected concrete return expression:\n{pseudo}"
    );
    let claims = claims_text(&proc.instructions);
    assert!(claims.contains("return"), "{claims}");
    assert!(!claims.contains("effect_unknown"), "{claims}");
}

#[test]
fn ir_types_cover_requested_set() {
    use super::types::{IrType, VecLane};
    let _ = [
        IrType::Void,
        IrType::Bool,
        IrType::I8,
        IrType::I16,
        IrType::I32,
        IrType::I64,
        IrType::I128,
        IrType::U8,
        IrType::U16,
        IrType::U32,
        IrType::U64,
        IrType::U128,
        IrType::F16,
        IrType::F32,
        IrType::F64,
        IrType::vec128(VecLane::I32, 4),
        IrType::Ptr,
        IrType::Unknown,
    ];
}

// ---------------------------------------------------------------------------
// AArch64 AdvSIMD coverage
// ---------------------------------------------------------------------------

/// One representative encoding per mnemonic of the four AdvSIMD encoding
/// groups REA decodes: three-same (C4.2.3), two-register-misc (C4.2.4),
/// across-lanes (C4.2.5) and indexed-element (C4.2.6). Each row is
/// `(encoding, the assembler text for it)`, taken from the assembler sweep
/// oracle that drives the decoder tables.
const A64_ADVSIMD_GROUP_ROWS: &[(u32, &str)] = &[
    (0x0e20b820, "abs v0.8b, v1.8b"),
    (0x0e228420, "add v0.8b, v1.8b, v2.8b"),
    (0x0e22bc20, "addp v0.8b, v1.8b, v2.8b"),
    (0x0e31b820, "addv b0, v1.8b"),
    (0x0e221c20, "and v0.8b, v1.8b, v2.8b"),
    (0x0ea16820, "bfcvtn v0.4h, v1.4s"),
    (0x4ea16820, "bfcvtn2 v0.8h, v1.4s"),
    (0x0f40f020, "bfdot v0.2s, v1.4h, v0.2h[0]"),
    (0x0fc0f020, "bfmlalb v0.4s, v1.8h, v0.h[0]"),
    (0x4fc0f020, "bfmlalt v0.4s, v1.8h, v0.h[0]"),
    (0x0e621c20, "bic v0.8b, v1.8b, v2.8b"),
    (0x2ee21c20, "bif v0.8b, v1.8b, v2.8b"),
    (0x2ea21c20, "bit v0.8b, v1.8b, v2.8b"),
    (0x2e621c20, "bsl v0.8b, v1.8b, v2.8b"),
    (0x0e204820, "cls v0.8b, v1.8b"),
    (0x2e204820, "clz v0.8b, v1.8b"),
    (0x2e228c20, "cmeq v0.8b, v1.8b, v2.8b"),
    (0x0e223c20, "cmge v0.8b, v1.8b, v2.8b"),
    (0x0e223420, "cmgt v0.8b, v1.8b, v2.8b"),
    (0x2e223420, "cmhi v0.8b, v1.8b, v2.8b"),
    (0x2e223c20, "cmhs v0.8b, v1.8b, v2.8b"),
    (0x2e209820, "cmle v0.8b, v1.8b, #0"),
    (0x0e20a820, "cmlt v0.8b, v1.8b, #0"),
    (0x0e228c20, "cmtst v0.8b, v1.8b, v2.8b"),
    (0x0e205820, "cnt v0.8b, v1.8b"),
    (0x2e221c20, "eor v0.8b, v1.8b, v2.8b"),
    (0x2ea2d420, "fabd v0.2s, v1.2s, v2.2s"),
    (0x0ea0f820, "fabs v0.2s, v1.2s"),
    (0x2e22ec20, "facge v0.2s, v1.2s, v2.2s"),
    (0x2ea2ec20, "facgt v0.2s, v1.2s, v2.2s"),
    (0x0e22d420, "fadd v0.2s, v1.2s, v2.2s"),
    (0x2e22d420, "faddp v0.2s, v1.2s, v2.2s"),
    (0x0e22e420, "fcmeq v0.2s, v1.2s, v2.2s"),
    (0x2e22e420, "fcmge v0.2s, v1.2s, v2.2s"),
    (0x2ea2e420, "fcmgt v0.2s, v1.2s, v2.2s"),
    (0x6f801020, "fcmla v0.4s, v1.4s, v0.s[0], #0"),
    (0x2ea0d820, "fcmle v0.2s, v1.2s, #0.0"),
    (0x0ea0e820, "fcmlt v0.2s, v1.2s, #0.0"),
    (0x0e21c820, "fcvtas v0.2s, v1.2s"),
    (0x2e21c820, "fcvtau v0.2s, v1.2s"),
    (0x0e217820, "fcvtl v0.4s, v1.4h"),
    (0x4e217820, "fcvtl2 v0.4s, v1.8h"),
    (0x0e21b820, "fcvtms v0.2s, v1.2s"),
    (0x2e21b820, "fcvtmu v0.2s, v1.2s"),
    (0x0e216820, "fcvtn v0.4h, v1.4s"),
    (0x4e216820, "fcvtn2 v0.8h, v1.4s"),
    (0x0e21a820, "fcvtns v0.2s, v1.2s"),
    (0x2e21a820, "fcvtnu v0.2s, v1.2s"),
    (0x0ea1a820, "fcvtps v0.2s, v1.2s"),
    (0x2ea1a820, "fcvtpu v0.2s, v1.2s"),
    (0x2e616820, "fcvtxn v0.2s, v1.2d"),
    (0x6e616820, "fcvtxn2 v0.4s, v1.2d"),
    (0x0ea1b820, "fcvtzs v0.2s, v1.2s"),
    (0x2ea1b820, "fcvtzu v0.2s, v1.2s"),
    (0x2e22fc20, "fdiv v0.2s, v1.2s, v2.2s"),
    (0x0e22f420, "fmax v0.2s, v1.2s, v2.2s"),
    (0x0e22c420, "fmaxnm v0.2s, v1.2s, v2.2s"),
    (0x2e22c420, "fmaxnmp v0.2s, v1.2s, v2.2s"),
    (0x0e30c820, "fmaxnmv h0, v1.4h"),
    (0x2e22f420, "fmaxp v0.2s, v1.2s, v2.2s"),
    (0x0e30f820, "fmaxv h0, v1.4h"),
    (0x0ea2f420, "fmin v0.2s, v1.2s, v2.2s"),
    (0x0ea2c420, "fminnm v0.2s, v1.2s, v2.2s"),
    (0x2ea2c420, "fminnmp v0.2s, v1.2s, v2.2s"),
    (0x0eb0c820, "fminnmv h0, v1.4h"),
    (0x2ea2f420, "fminp v0.2s, v1.2s, v2.2s"),
    (0x0eb0f820, "fminv h0, v1.4h"),
    (0x0e22cc20, "fmla v0.2s, v1.2s, v2.2s"),
    (0x0e22ec20, "fmlal v0.2s, v1.2h, v2.2h"),
    (0x2e22cc20, "fmlal2 v0.2s, v1.2h, v2.2h"),
    (0x0ea2cc20, "fmls v0.2s, v1.2s, v2.2s"),
    (0x0ea2ec20, "fmlsl v0.2s, v1.2h, v2.2h"),
    (0x2ea2cc20, "fmlsl2 v0.2s, v1.2h, v2.2h"),
    (0x2e22dc20, "fmul v0.2s, v1.2s, v2.2s"),
    (0x0e22dc20, "fmulx v0.2s, v1.2s, v2.2s"),
    (0x2ea0f820, "fneg v0.2s, v1.2s"),
    (0x0ea1d820, "frecpe v0.2s, v1.2s"),
    (0x0e22fc20, "frecps v0.2s, v1.2s, v2.2s"),
    (0x2e21e820, "frint32x v0.2s, v1.2s"),
    (0x0e21e820, "frint32z v0.2s, v1.2s"),
    (0x2e21f820, "frint64x v0.2s, v1.2s"),
    (0x0e21f820, "frint64z v0.2s, v1.2s"),
    (0x2e218820, "frinta v0.2s, v1.2s"),
    (0x2ea19820, "frinti v0.2s, v1.2s"),
    (0x0e219820, "frintm v0.2s, v1.2s"),
    (0x0e218820, "frintn v0.2s, v1.2s"),
    (0x0ea18820, "frintp v0.2s, v1.2s"),
    (0x2e219820, "frintx v0.2s, v1.2s"),
    (0x0ea19820, "frintz v0.2s, v1.2s"),
    (0x2ea1d820, "frsqrte v0.2s, v1.2s"),
    (0x0ea2fc20, "frsqrts v0.2s, v1.2s, v2.2s"),
    (0x2ea1f820, "fsqrt v0.2s, v1.2s"),
    (0x0ea2d420, "fsub v0.2s, v1.2s, v2.2s"),
    (0x0e229420, "mla v0.8b, v1.8b, v2.8b"),
    (0x2e229420, "mls v0.8b, v1.8b, v2.8b"),
    (0x0e229c20, "mul v0.8b, v1.8b, v2.8b"),
    (0x2e205820, "mvn v0.8b, v1.8b"),
    (0x2e20b820, "neg v0.8b, v1.8b"),
    (0x0ee21c20, "orn v0.8b, v1.8b, v2.8b"),
    (0x0ea21c20, "orr v0.8b, v1.8b, v2.8b"),
    (0x2e229c20, "pmul v0.8b, v1.8b, v2.8b"),
    (0x2e605820, "rbit v0.8b, v1.8b"),
    (0x0e201820, "rev16 v0.8b, v1.8b"),
    (0x2e200820, "rev32 v0.8b, v1.8b"),
    (0x0e200820, "rev64 v0.8b, v1.8b"),
    (0x0e227c20, "saba v0.8b, v1.8b, v2.8b"),
    (0x0e227420, "sabd v0.8b, v1.8b, v2.8b"),
    (0x0e206820, "sadalp v0.4h, v1.8b"),
    (0x0e202820, "saddlp v0.4h, v1.8b"),
    (0x0e303820, "saddlv h0, v1.8b"),
    (0x0e21d820, "scvtf v0.2s, v1.2s"),
    (0x0f80e020, "sdot v0.2s, v1.8b, v0.4b[0]"),
    (0x0e220420, "shadd v0.8b, v1.8b, v2.8b"),
    (0x2e213820, "shll v0.8h, v1.8b, #8"),
    (0x6e213820, "shll2 v0.8h, v1.16b, #8"),
    (0x0e222420, "shsub v0.8b, v1.8b, v2.8b"),
    (0x0e226420, "smax v0.8b, v1.8b, v2.8b"),
    (0x0e22a420, "smaxp v0.8b, v1.8b, v2.8b"),
    (0x0e30a820, "smaxv b0, v1.8b"),
    (0x0e226c20, "smin v0.8b, v1.8b, v2.8b"),
    (0x0e22ac20, "sminp v0.8b, v1.8b, v2.8b"),
    (0x0e31a820, "sminv b0, v1.8b"),
    (0x0f802020, "smlal v0.2d, v1.2s, v0.s[0]"),
    (0x4f802020, "smlal2 v0.2d, v1.4s, v0.s[0]"),
    (0x0f806020, "smlsl v0.2d, v1.2s, v0.s[0]"),
    (0x4f806020, "smlsl2 v0.2d, v1.4s, v0.s[0]"),
    (0x0f80a020, "smull v0.2d, v1.2s, v0.s[0]"),
    (0x4f80a020, "smull2 v0.2d, v1.4s, v0.s[0]"),
    (0x0e207820, "sqabs v0.8b, v1.8b"),
    (0x0e220c20, "sqadd v0.8b, v1.8b, v2.8b"),
    (0x0f803020, "sqdmlal v0.2d, v1.2s, v0.s[0]"),
    (0x4f803020, "sqdmlal2 v0.2d, v1.4s, v0.s[0]"),
    (0x0f807020, "sqdmlsl v0.2d, v1.2s, v0.s[0]"),
    (0x4f807020, "sqdmlsl2 v0.2d, v1.4s, v0.s[0]"),
    (0x0e62b420, "sqdmulh v0.4h, v1.4h, v2.4h"),
    (0x0f80b020, "sqdmull v0.2d, v1.2s, v0.s[0]"),
    (0x4f80b020, "sqdmull2 v0.2d, v1.4s, v0.s[0]"),
    (0x2e207820, "sqneg v0.8b, v1.8b"),
    (0x2f80d020, "sqrdmlah v0.2s, v1.2s, v0.s[0]"),
    (0x2f80f020, "sqrdmlsh v0.2s, v1.2s, v0.s[0]"),
    (0x2e62b420, "sqrdmulh v0.4h, v1.4h, v2.4h"),
    (0x0e225c20, "sqrshl v0.8b, v1.8b, v2.8b"),
    (0x0e224c20, "sqshl v0.8b, v1.8b, v2.8b"),
    (0x0e222c20, "sqsub v0.8b, v1.8b, v2.8b"),
    (0x0e214820, "sqxtn v0.8b, v1.8h"),
    (0x4e214820, "sqxtn2 v0.16b, v1.8h"),
    (0x2e212820, "sqxtun v0.8b, v1.8h"),
    (0x6e212820, "sqxtun2 v0.16b, v1.8h"),
    (0x0e221420, "srhadd v0.8b, v1.8b, v2.8b"),
    (0x0e225420, "srshl v0.8b, v1.8b, v2.8b"),
    (0x0e224420, "sshl v0.8b, v1.8b, v2.8b"),
    (0x2e228420, "sub v0.8b, v1.8b, v2.8b"),
    (0x0f00f020, "sudot v0.2s, v1.8b, v0.4b[0]"),
    (0x0e203820, "suqadd v0.8b, v1.8b"),
    (0x2e227c20, "uaba v0.8b, v1.8b, v2.8b"),
    (0x2e227420, "uabd v0.8b, v1.8b, v2.8b"),
    (0x2e206820, "uadalp v0.4h, v1.8b"),
    (0x2e202820, "uaddlp v0.4h, v1.8b"),
    (0x2e303820, "uaddlv h0, v1.8b"),
    (0x2e21d820, "ucvtf v0.2s, v1.2s"),
    (0x2f80e020, "udot v0.2s, v1.8b, v0.4b[0]"),
    (0x2e220420, "uhadd v0.8b, v1.8b, v2.8b"),
    (0x2e222420, "uhsub v0.8b, v1.8b, v2.8b"),
    (0x2e226420, "umax v0.8b, v1.8b, v2.8b"),
    (0x2e22a420, "umaxp v0.8b, v1.8b, v2.8b"),
    (0x2e30a820, "umaxv b0, v1.8b"),
    (0x2e226c20, "umin v0.8b, v1.8b, v2.8b"),
    (0x2e22ac20, "uminp v0.8b, v1.8b, v2.8b"),
    (0x2e31a820, "uminv b0, v1.8b"),
    (0x2f802020, "umlal v0.2d, v1.2s, v0.s[0]"),
    (0x6f802020, "umlal2 v0.2d, v1.4s, v0.s[0]"),
    (0x2f806020, "umlsl v0.2d, v1.2s, v0.s[0]"),
    (0x6f806020, "umlsl2 v0.2d, v1.4s, v0.s[0]"),
    (0x2f80a020, "umull v0.2d, v1.2s, v0.s[0]"),
    (0x6f80a020, "umull2 v0.2d, v1.4s, v0.s[0]"),
    (0x2e220c20, "uqadd v0.8b, v1.8b, v2.8b"),
    (0x2e225c20, "uqrshl v0.8b, v1.8b, v2.8b"),
    (0x2e224c20, "uqshl v0.8b, v1.8b, v2.8b"),
    (0x2e222c20, "uqsub v0.8b, v1.8b, v2.8b"),
    (0x2e214820, "uqxtn v0.8b, v1.8h"),
    (0x6e214820, "uqxtn2 v0.16b, v1.8h"),
    (0x0ea1c820, "urecpe v0.2s, v1.2s"),
    (0x2e221420, "urhadd v0.8b, v1.8b, v2.8b"),
    (0x2e225420, "urshl v0.8b, v1.8b, v2.8b"),
    (0x2ea1c820, "ursqrte v0.2s, v1.2s"),
    (0x0f80f020, "usdot v0.2s, v1.8b, v0.4b[0]"),
    (0x2e224420, "ushl v0.8b, v1.8b, v2.8b"),
    (0x2e203820, "usqadd v0.8b, v1.8b"),
    (0x0e212820, "xtn v0.8b, v1.8h"),
    (0x4e212820, "xtn2 v0.16b, v1.8h"),
];

fn a64_lift_words(words: &[(u32, &str)]) -> Vec<(String, super::ssa::IrFunction)> {
    words
        .iter()
        .map(|(word, text)| {
            let insn = lift_a64::decode_lift_insn(*word, 0x1000);
            let proc = ProcView {
                name: "p".into(),
                address: 0x1000,
                arch: Arch::AArch64,
                instructions: vec![insn.clone()],
            };
            let mut func = lift_procedure(&proc);
            construct_ssa(&mut func);
            optimize(&mut func);
            (format!("{text} [{word:08x}] -> {}", insn.text), func)
        })
        .collect()
}

/// Every AdvSIMD mnemonic of the four groups decodes to the assembler text and
/// lifts to a typed vector operation. Before this capability the decoder left
/// most of them unallocated and the lifter reported the rest as opaque calls.
#[test]
fn a64_advsimd_four_groups_decode_and_lift_typed() {
    let mut opaque = Vec::new();
    let mut wrong_text = Vec::new();
    let mut no_vector_op = Vec::new();
    for (label, func) in a64_lift_words(A64_ADVSIMD_GROUP_ROWS) {
        let want = label.split(" -> ").next().unwrap_or("").to_string();
        let got = label.split(" -> ").nth(1).unwrap_or("").to_string();
        let want = want.split(" [").next().unwrap_or("").to_string();
        if got != want {
            wrong_text.push(format!("{label} (want {want})"));
        }
        let mut has_vector = false;
        for inst in func.blocks.iter().flat_map(|b| b.insts.iter()) {
            match &inst.op {
                IrOp::Opaque { .. } => opaque.push(label.clone()),
                IrOp::VBin { .. }
                | IrOp::VUnary { .. }
                | IrOp::VTernary { .. }
                | IrOp::VPermute { .. }
                | IrOp::VReduce { .. }
                | IrOp::VDup { .. }
                | IrOp::VIns { .. }
                | IrOp::VExtract { .. }
                | IrOp::VIndex { .. } => has_vector = true,
                _ => {}
            }
        }
        if !has_vector {
            no_vector_op.push(label.clone());
        }
    }
    assert!(wrong_text.is_empty(), "{wrong_text:#?}");
    assert!(opaque.is_empty(), "lifted as opaque: {opaque:#?}");
    assert!(no_vector_op.is_empty(), "no vector op emitted: {no_vector_op:#?}");
}

fn a64_simd_ops(word: u32) -> Vec<IrOp> {
    let insn = lift_a64::decode_lift_insn(word, 0x1000);
    let proc = ProcView {
        name: "p".into(),
        address: 0x1000,
        arch: Arch::AArch64,
        instructions: vec![insn],
    };
    let mut func = lift_procedure(&proc);
    construct_ssa(&mut func);
    optimize(&mut func);
    func.blocks
        .iter()
        .flat_map(|b| b.insts.iter())
        .map(|i| i.op.clone())
        .collect()
}

/// Element index, shift amount, rotation and lane width are carried into the
/// IR, not flattened to zero.
#[test]
fn a64_advsimd_operand_details_are_exact() {
    // fmla v0.4s, v1.4s, v2.s[3] — indexed element index 3.
    let ops = a64_simd_ops(0x4fa2_1820);
    let idx = ops.iter().find_map(|o| match o {
        IrOp::VIndex { index, count, .. } => Some((*index, *count)),
        _ => None,
    });
    assert_eq!(idx, Some((3, 1)), "{ops:#?}");
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VTernary { op: super::types::VecTernaryOp::Fmla, .. }
    )));

    // sdot v0.2s, v1.8b, v0.4b[0] — a four-byte group.
    let ops = a64_simd_ops(0x0f80_e020);
    let idx = ops.iter().find_map(|o| match o {
        IrOp::VIndex { index, count, lane, .. } => Some((*index, *count, *lane)),
        _ => None,
    });
    assert_eq!(
        idx,
        Some((0, 4, super::types::VecLane::I8)),
        "{ops:#?}"
    );

    // fcmla v0.4h, v1.4h, v0.h[0], #90 — the complex pair and the rotation.
    let ops = a64_simd_ops(0x2f40_3020);
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VTernary { op: super::types::VecTernaryOp::Fcmla90, .. }
    )), "{ops:#?}");
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VIndex { count: 2, lane: super::types::VecLane::F16, .. }
    )), "{ops:#?}");

    // shl v0.4s, v1.4s, #3 — the shift amount rides in the immediate field.
    let ops = a64_simd_ops(0x4f23_5420);
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VUnary { op: super::types::VecUnaryOp::Shl, imm: 3, .. }
    )), "{ops:#?}");

    // sli v0.4s, v1.4s, #3 — the insertion accumulates into the destination.
    let ops = a64_simd_ops(0x6f23_5420);
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VBin { op: super::types::VecBinOp::Sli, imm: 3, .. }
    )), "{ops:#?}");

    // sshll v0.4s, v1.4h, #3 — a widening shift keeps the destination width.
    let ops = a64_simd_ops(0x0f13_a420);
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VUnary {
            op: super::types::VecUnaryOp::Sshll,
            imm: 3,
            lane: super::types::VecLane::I32,
            count: 4,
            ..
        }
    )), "{ops:#?}");

    // fcmle v0.4s, v1.4s, #0.0 — a compare against zero is a unary operation.
    let ops = a64_simd_ops(0x6ea0_d820);
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VUnary { op: super::types::VecUnaryOp::FCmleZero, .. }
    )), "{ops:#?}");

    // fmaxv s0, v1.4s — an across-lanes floating point reduction.
    let ops = a64_simd_ops(0x6e30_f820);
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VReduce {
            op: super::types::VecReduceOp::FMaxv,
            lane: super::types::VecLane::F32,
            count: 4,
            ..
        }
    )), "{ops:#?}");

    // xtn2 v0.8h, v1.4s — the upper-half narrowing form is its own operation.
    let ops = a64_simd_ops(0x4e61_2820);
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VUnary { op: super::types::VecUnaryOp::Xtn2, .. }
    )), "{ops:#?}");

    // sqdmlal2 v0.4s, v1.8h, v2.8h — the widening accumulate keeps the
    // destination as the accumulator operand.
    let ops = a64_simd_ops(0x4e62_9020);
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VTernary { op: super::types::VecTernaryOp::Sqdmlal2, .. }
    )), "{ops:#?}");
}

/// `mov w0, v1.s[1]` and `mov v0.s[1], w0` are the UMOV and INS aliases: the
/// element index and the lane width reach the IR.
#[test]
fn a64_advsimd_element_moves_keep_the_index() {
    let ops = a64_simd_ops(0x0e0c_3c20);
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VExtract { lane_index: 1, lane: super::types::VecLane::I32, signed: false, .. }
    )), "{ops:#?}");

    let ops = a64_simd_ops(0x4e0c_1c00);
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VIns { lane_index: 1, lane: super::types::VecLane::I32, .. }
    )), "{ops:#?}");
}

/// A mnemonic the lifter has no typed mapping for still reports itself as
/// opaque instead of being silently dropped.
#[test]
fn a64_advsimd_unknown_mnemonic_stays_opaque() {
    let insn = LiftInsn {
        address: 0x1000,
        mnemonic: "vzz".into(),
        operands: vec!["v0.4s".into(), "v1.4s".into()],
        text: "vzz v0.4s, v1.4s".into(),
        bytes: Vec::new(),
        is_return: false,
        is_call: false,
        call_target: None,
        is_branch: false,
        branch_conditional: false,
        branch_target: None,
        is_terminal: false,
        switch_targets: Vec::new(),
        switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
    };
    let proc = ProcView {
        name: "p".into(),
        address: 0x1000,
        arch: Arch::AArch64,
        instructions: vec![insn],
    };
    let mut func = lift_procedure(&proc);
    construct_ssa(&mut func);
    optimize(&mut func);
    assert!(func
        .blocks
        .iter()
        .flat_map(|b| b.insts.iter())
        .any(|i| matches!(i.op, IrOp::Opaque { .. })));
}

/// Vector crypto mnemonics are AdvSIMD instructions. They decode to their
/// assembler text, lift to typed vector operations carrying every operand, and
/// keep the destination as an input where the instruction accumulates. Before
/// this the AES/SHA forms were claimed by the system lifter, which emitted
/// `aes_aese()` with no operands and no destination — the whole data flow of
/// the instruction was silently dropped — and the `shadd`/`shsub` AdvSIMD
/// mnemonics were swallowed by the same `sha` prefix.
const A64_VECTOR_CRYPTO_ROWS: &[(u32, &str)] = &[
    (0x4e28_4820, "aese v0.16b, v1.16b"),
    (0x4e28_5820, "aesd v0.16b, v1.16b"),
    (0x4e28_6820, "aesmc v0.16b, v1.16b"),
    (0x4e28_7820, "aesimc v0.16b, v1.16b"),
    (0x5e28_0820, "sha1h s0, s1"),
    (0x5e28_1820, "sha1su1 v0.4s, v1.4s"),
    (0x5e28_2820, "sha256su0 v0.4s, v1.4s"),
    (0x5e02_0020, "sha1c q0, s1, v2.4s"),
    (0x5e02_1020, "sha1p q0, s1, v2.4s"),
    (0x5e02_2020, "sha1m q0, s1, v2.4s"),
    (0x5e02_3020, "sha1su0 v0.4s, v1.4s, v2.4s"),
    (0x5e02_4020, "sha256h q0, q1, v2.4s"),
    (0x5e02_5020, "sha256h2 q0, q1, v2.4s"),
    (0x5e02_6020, "sha256su1 v0.4s, v1.4s, v2.4s"),
    (0xce62_8020, "sha512h q0, q1, v2.2d"),
    (0xce62_8420, "sha512h2 q0, q1, v2.2d"),
    (0xce62_8820, "sha512su1 v0.2d, v1.2d, v2.2d"),
    (0xce62_8c20, "rax1 v0.2d, v1.2d, v2.2d"),
    (0xcec0_8420, "sm4e v0.4s, v1.4s"),
    (0xcec0_8020, "sha512su0 v0.2d, v1.2d"),
    (0xce62_c020, "sm3partw1 v0.4s, v1.4s, v2.4s"),
    (0xce62_c420, "sm3partw2 v0.4s, v1.4s, v2.4s"),
    (0xce62_c820, "sm4ekey v0.4s, v1.4s, v2.4s"),
    (0xce42_0c20, "sm3ss1 v0.4s, v1.4s, v2.4s, v3.4s"),
    (0xce42_9020, "sm3tt1a v0.4s, v1.4s, v2.s[1]"),
    (0xce42_9420, "sm3tt1b v0.4s, v1.4s, v2.s[1]"),
    (0xce42_9820, "sm3tt2a v0.4s, v1.4s, v2.s[1]"),
    (0xce42_9c20, "sm3tt2b v0.4s, v1.4s, v2.s[1]"),
    (0xce02_0c20, "eor3 v0.16b, v1.16b, v2.16b, v3.16b"),
    (0xce22_0c20, "bcax v0.16b, v1.16b, v2.16b, v3.16b"),
    (0xce82_0c20, "xar v0.2d, v1.2d, v2.2d, #3"),
];

#[test]
fn a64_vector_crypto_lifts_with_its_operands() {
    let mut wrong_text = Vec::new();
    let mut opaque = Vec::new();
    let mut no_vector_op = Vec::new();
    let mut dropped_operand = Vec::new();
    for (label, func) in a64_lift_words(A64_VECTOR_CRYPTO_ROWS) {
        let want = label.split(" [").next().unwrap_or("");
        let got = label.split(" -> ").nth(1).unwrap_or("");
        if got != want {
            wrong_text.push(format!("{label} (want {want})"));
        }
        let insts: Vec<_> = func.blocks.iter().flat_map(|b| b.insts.iter()).collect();
        let has_vector = insts.iter().any(|i| {
            matches!(
                i.op,
                IrOp::VBin { .. }
                    | IrOp::VUnary { .. }
                    | IrOp::VTernary { .. }
                    | IrOp::VIndex { .. }
            )
        });
        if insts.iter().any(|i| matches!(i.op, IrOp::Opaque { .. })) {
            opaque.push(label.clone());
        }
        if !has_vector {
            no_vector_op.push(label.clone());
        }
        // The operands must be read, not dropped: the destination register and
        // at least one source register are read by the lifted code. The old
        // system-lifter path emitted a zero-operand call for these.
        let reads: Vec<String> = insts
            .iter()
            .filter_map(|i| match &i.op {
                IrOp::Intrinsic { name, .. } if name.starts_with("read:") => {
                    Some(name["read:".len()..].to_string())
                }
                _ => None,
            })
            .collect();
        let sources: Vec<&str> = want
            .split_once(' ')
            .map(|(_, rest)| rest.split(", ").collect())
            .unwrap_or_default();
        for src in sources.iter().skip(1) {
            let reg = src.split('.').next().unwrap_or(src);
            let is_reg = reg
                .chars()
                .next()
                .map(|c| "vqsdhbwx".contains(c))
                .unwrap_or(false);
            if is_reg && !reads.iter().any(|r| r == reg) {
                dropped_operand.push(format!("{label} (no read of {reg})"));
            }
        }
    }
    assert!(wrong_text.is_empty(), "{wrong_text:#?}");
    assert!(opaque.is_empty(), "lifted as opaque: {opaque:#?}");
    assert!(no_vector_op.is_empty(), "no vector op emitted: {no_vector_op:#?}");
    assert!(
        dropped_operand.is_empty(),
        "operand dropped: {dropped_operand:#?}"
    );

    // aese accumulates into its destination and reads the key register.
    let ops = a64_simd_ops(0x4e28_4820);
    let bin = ops
        .iter()
        .find_map(|o| match o {
            IrOp::VBin { op, lhs, rhs, imm, .. } => Some((*op, *lhs, *rhs, *imm)),
            _ => None,
        })
        .expect("aese lifts to a binary vector op");
    assert_eq!(bin.0, super::types::VecBinOp::AesE);
    assert_ne!(bin.1, bin.2, "destination and key are distinct inputs");
    assert_eq!(bin.3, 0);

    // sha1c: three sources, the first being the destination's own value.
    let ops = a64_simd_ops(0x5e02_0020);
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VTernary {
            op: super::types::VecTernaryOp::Sha1C,
            lane: super::types::VecLane::I32,
            count: 4,
            ..
        }
    )), "{ops:#?}");

    // sm3tt1a takes an indexed element of Vm.
    let ops = a64_simd_ops(0xce42_9020);
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VTernary { op: super::types::VecTernaryOp::Sm3Tt1a, .. }
    )), "{ops:#?}");
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VIndex { index: 1, count: 1, .. }
    )), "{ops:#?}");

    // xar carries its rotate amount in the immediate field.
    let ops = a64_simd_ops(0xce82_0c20);
    assert!(ops.iter().any(|o| matches!(
        o,
        IrOp::VBin { op: super::types::VecBinOp::Xar, imm: 3, .. }
    )), "{ops:#?}");
}

// ---------------------------------------------------------------------------
// Scalar floating point, and the scalar AdvSIMD forms it was confused with
//
// Every expectation below is derived from the architecture's own definition of
// the instruction — what the mnemonic's letters state, which register states
// which type, and which operand the immediate belongs to — not read back out
// of the lifter. The encodings are the ones an assembler produces for the
// quoted text; each test asserts the decoder's text first, so a word that
// decodes to something else can never pass by accident.
// ---------------------------------------------------------------------------

/// One AArch64 word through the real decode → lift → SSA → optimize path, and
/// the text the emitter produces for it.
fn a64_word_func(word: u32) -> (super::ssa::IrFunction, String) {
    a64_insn_func(lift_a64::decode_lift_insn(word, 0x1000))
}

/// An instruction written out by hand, for the lifter decisions that must hold
/// for the mnemonic and its operands whatever route they arrived by.
fn a64_hand(mnemonic: &str, operands: &[&str]) -> LiftInsn {
    LiftInsn {
        address: 0x1000,
        mnemonic: mnemonic.into(),
        operands: operands.iter().map(|s| (*s).to_string()).collect(),
        text: format!("{mnemonic} {}", operands.join(", ")),
        bytes: Vec::new(),
        is_return: false,
        is_call: false,
        call_target: None,
        is_branch: false,
        branch_conditional: false,
        branch_target: None,
        is_terminal: false,
        switch_targets: Vec::new(),
        switch_index: None,
        has_delay_slot: false,
        branch_likely: false,
    }
}

/// The same instruction built straight from its disassembled text, so the
/// lifter's own decision can be checked without the decoder in between.
fn a64_hand_from(text: &str) -> LiftInsn {
    let (m, rest) = text.split_once(' ').unwrap_or((text, ""));
    let ops: Vec<&str> = rest.split(", ").filter(|s| !s.is_empty()).collect();
    a64_hand(m, &ops)
}

/// One already-decoded instruction through lift → SSA → optimize, and the text
/// the emitter produces for it.
fn a64_insn_func(insn: LiftInsn) -> (super::ssa::IrFunction, String) {
    let proc = ProcView {
        name: "p".into(),
        address: 0x1000,
        arch: Arch::AArch64,
        instructions: vec![insn],
    };
    let mut func = lift_procedure(&proc);
    construct_ssa(&mut func);
    optimize(&mut func);
    let body = structured_pseudo_code(&proc);
    (func, body)
}

/// The IR names of a lifted function's ops, in order. Register reads and the
/// destination copy are left out: they say nothing about the operation.
fn a64_op_names(func: &super::ssa::IrFunction) -> Vec<String> {
    func.blocks
        .iter()
        .flat_map(|b| b.insts.iter())
        .filter(|i| !matches!(i.op, IrOp::Copy { .. } | IrOp::Intrinsic { .. }))
        .map(|i| {
            let d = format!("{:?}", i.op);
            d.split([' ', '{'])
                .next()
                .unwrap_or("")
                .to_string()
        })
        .collect()
}

/// The type a register variable carries in the lifted function, by name.
fn a64_var_ty(func: &super::ssa::IrFunction, name: &str) -> String {
    func.vars
        .get(name)
        .map(|v| format!("{:?}", v.ty))
        .unwrap_or_else(|| "<unread>".to_string())
}

/// `fmax`/`fmin` return a quiet NaN when either operand is a NaN; `fmaxnm`/
/// `fminnm` return the numeric operand. They are four different instructions,
/// so collapsing the `nm` forms into the plain ones silently changes the
/// result the program gets for a NaN input.
#[test]
fn a64_scalar_fp_min_max_number_forms_are_distinct() {
    for (word, text, want, other, number_form) in [
        (
            0x1ee2_4820u32,
            "fmax h0, h1, h2",
            "fmax(h1, h2)",
            "fmaxnm(h1, h2)",
            false,
        ),
        (
            0x1ee2_5820,
            "fmin h0, h1, h2",
            "fmin(h1, h2)",
            "fminnm(h1, h2)",
            false,
        ),
        (
            0x1ee2_6820,
            "fmaxnm h0, h1, h2",
            "fmaxnm(h1, h2)",
            "fmax(h1, h2)",
            true,
        ),
        (
            0x1ee2_7820,
            "fminnm h0, h1, h2",
            "fminnm(h1, h2)",
            "fmin(h1, h2)",
            true,
        ),
    ] {
        assert_eq!(
            crate::a64_decode::decode(word, 0x1000).text,
            text,
            "decode of {word:08x}"
        );
        let (func, body) = a64_word_func(word);
        assert!(body.contains(want), "{text}: {body}");
        assert!(!body.contains(other), "{text}: {body}");
        let ops = a64_op_names(&func);
        let propagates = ops.iter().any(|o| o == "FMin" || o == "FMax");
        let numeric = ops.iter().any(|o| o == "FMinNm" || o == "FMaxNm");
        if number_form {
            assert!(numeric && !propagates, "{text}: {ops:?}");
        } else {
            assert!(propagates && !numeric, "{text}: {ops:?}");
        }
        // The h registers make this a half-precision operation.
        assert_eq!(a64_var_ty(&func, "h0"), "F16", "{text}");
    }
}

/// The trailing letter of `frint*` is the rounding direction. `frintn` is
/// nearest-even, `frintp` toward +infinity, `frintm` toward -infinity,
/// `frintz` toward zero, `frinta` to nearest with ties away from zero, and
/// `frintx`/`frinti` round with the current FPCR mode (they differ only in
/// whether an inexact result is signalled, which this IR does not model).
#[test]
fn a64_scalar_fp_rounding_mode_follows_the_mnemonic() {
    for (word, text, letter, variant) in [
        (0x1e64_4020u32, "frintn d0, d1", "n", "Nearest"),
        (0x1e64_c020, "frintp d0, d1", "p", "PosInf"),
        (0x1e65_4020, "frintm d0, d1", "m", "NegInf"),
        (0x1e65_c020, "frintz d0, d1", "z", "Zero"),
        (0x1e66_4020, "frinta d0, d1", "a", "AwayZero"),
        (0x1e67_4020, "frintx d0, d1", "i", "Current"),
        (0x1e67_c020, "frinti d0, d1", "i", "Current"),
    ] {
        assert_eq!(crate::a64_decode::decode(word, 0x1000).text, text);
        let (func, body) = a64_word_func(word);
        let want = format!("frint(d1, {letter})");
        assert!(body.contains(&want), "{text}: {body}");
        let modes: Vec<String> = func
            .blocks
            .iter()
            .flat_map(|b| b.insts.iter())
            .filter_map(|i| match i.op {
                IrOp::FRound { mode, .. } => Some(format!("{mode:?}")),
                _ => None,
            })
            .collect();
        assert!(!modes.is_empty(), "{text}: no FRound op");
        assert!(modes.iter().all(|m| m == variant), "{text}: {modes:?}");
    }
}

/// `fmov` moves a bit pattern between a general and a floating-point register
/// of the same width: `w`↔`s` is 32 bits and `x`↔`d` is 64. The move
/// reinterprets the bits and nothing else — it never widens, narrows or
/// rescales — and the destination carries the destination register's own type.
/// An immediate operand is a constant of the destination's own type rather
/// than a wider constant bitcast down into it.
#[test]
fn a64_scalar_fmov_types_both_ends_by_their_register() {
    for (word, text, want, dst, dst_ty, src, src_ty) in [
        (
            0x1e26_0000u32,
            "fmov w0, s0",
            "bitcast(s0, u32)",
            "w0",
            "U32",
            "s0",
            "F32",
        ),
        (
            0x9e66_0000,
            "fmov x0, d0",
            "bitcast(d0, u64)",
            "x0",
            "U64",
            "d0",
            "F64",
        ),
        (
            0x1e27_0000,
            "fmov s0, w0",
            "bitcast(w0, f32)",
            "s0",
            "F32",
            "w0",
            "U32",
        ),
        (
            0x9e67_0000,
            "fmov d0, x0",
            "bitcast(x0, f64)",
            "d0",
            "F64",
            "x0",
            "U64",
        ),
    ] {
        assert_eq!(crate::a64_decode::decode(word, 0x1000).text, text);
        let (func, body) = a64_word_func(word);
        assert!(body.contains(want), "{text}: {body}");
        assert!(!body.contains("zext"), "{text}: {body}");
        assert!(!body.contains("trunc"), "{text}: {body}");
        assert_eq!(a64_var_ty(&func, dst), dst_ty, "{text}: destination");
        assert_eq!(a64_var_ty(&func, src), src_ty, "{text}: source");
    }
    // fmov s0, #1.0 / fmov d0, #1.0 — an immediate is a constant of the
    // destination's own type, not a bit pattern reinterpreted at another
    // width.
    for (word, text, dst, dst_ty) in [
        (0x1e2e_1000u32, "fmov s0, #1.0", "s0", "F32"),
        (0x1e6e_1000, "fmov d0, #1.0", "d0", "F64"),
    ] {
        // The decoder spells the float literal out in full, so the check is on
        // the mnemonic and the destination operand.
        let dec = crate::a64_decode::decode(word, 0x1000);
        assert!(
            dec.mnemonic == "fmov" && dec.text.starts_with(text),
            "{text}: decoded as {}",
            dec.text
        );
        let (func, body) = a64_word_func(word);
        assert!(!body.contains("bitcast"), "{text}: {body}");
        assert_eq!(a64_var_ty(&func, dst), dst_ty, "{text}");
    }
}

/// `scvtf`/`ucvtf` (integer to float) and `fcvt` (float to float) name no
/// rounding direction: they round with the current FPCR mode. The `fcvt<dir>`
/// forms name theirs — `a` is ties away from zero, `z` is toward zero. Each
/// end is typed by its own register, so `scvtf d0, w1` reads a 32-bit integer
/// and writes a 64-bit float.
#[test]
fn a64_scalar_fp_convert_types_both_ends_and_rounds_as_named() {
    for (word, text, want, src, src_ty, round) in [
        (
            0x1e62_0020u32,
            "scvtf d0, w1",
            "fcvt_s(w1, f64, i)",
            "w1",
            "U32",
            "Current",
        ),
        (
            0x9e63_0020,
            "ucvtf d0, x1",
            "fcvt_u(x1, f64, i)",
            "x1",
            "U64",
            "Current",
        ),
        (
            0x1e22_c020,
            "fcvt d0, s1",
            "fcvt_s(s1, f64, i)",
            "s1",
            "F32",
            "Current",
        ),
        (
            0x1e64_0000,
            "fcvtas w0, d0",
            "fcvt_s(d0, u32, a)",
            "d0",
            "F64",
            "AwayZero",
        ),
        (
            0x9e65_0020,
            "fcvtau x0, d1",
            "fcvt_u(d1, u64, a)",
            "d1",
            "F64",
            "AwayZero",
        ),
        (
            0x1e78_0000,
            "fcvtzs w0, d0",
            "fcvt_s(d0, u32, z)",
            "d0",
            "F64",
            "Zero",
        ),
    ] {
        assert_eq!(crate::a64_decode::decode(word, 0x1000).text, text);
        let (func, body) = a64_word_func(word);
        assert!(body.contains(want), "{text}: {body}");
        assert_eq!(a64_var_ty(&func, src), src_ty, "{text}: source");
        let rounds: Vec<String> = func
            .blocks
            .iter()
            .flat_map(|b| b.insts.iter())
            .filter_map(|i| match i.op {
                IrOp::FConvert { round, .. } => Some(format!("{round:?}")),
                _ => None,
            })
            .collect();
        assert!(!rounds.is_empty(), "{text}: no FConvert op");
        assert!(rounds.iter().all(|r| r == round), "{text}: {rounds:?}");
    }
}

/// The fixed-point conversions carry a scale as a third operand. `scvtf d0,
/// d0, #3` reads d0 as a fixed-point number with three fraction bits and
/// converts it to floating point; `fcvtzs d0, d1, #3` converts d1 to an
/// integer with that scale, rounding toward zero. The scale is the whole
/// meaning of the instruction, so the value must not be lifted as the plain
/// unscaled conversion of the same mnemonic.
#[test]
fn a64_scalar_fixed_point_conversion_keeps_its_scale() {
    for (word, text, want) in [
        (0x5f7d_e400u32, "scvtf d0, d0, #3", "scvtf(d0, I64, 1, #3)"),
        (0x7f3b_e400, "ucvtf s0, s0, #5", "ucvtf(s0, I32, 1, #5)"),
        (
            0x5f7d_fc20,
            "fcvtzs d0, d1, #3",
            "fcvtzs(d1, F64, 1, #3)",
        ),
    ] {
        // First the lifter's own decision, reaching it without the decoder,
        // then the same instruction decoded and lifted end to end.
        let (func_h, body_h) = a64_insn_func(a64_hand_from(text));
        assert!(body_h.contains(want), "{text} (hand-built): {body_h}");
        assert!(
            !a64_op_names(&func_h).contains(&"FConvert".to_string()),
            "{text} (hand-built): {body_h}"
        );
        assert_eq!(crate::a64_decode::decode(word, 0x1000).text, text);
        let (func, body) = a64_word_func(word);
        assert!(body.contains(want), "{text}: {body}");
        let ops = a64_op_names(&func);
        assert!(!ops.contains(&"Opaque".to_string()), "{text}: {ops:?}");
        assert!(
            !ops.contains(&"FConvert".to_string()),
            "{text}: lifted as the unscaled conversion: {ops:?}"
        );
    }
}

/// The shift-by-immediate forms name their amount as an operand. A scalar
/// destination still shifts a register's worth of bits, and a vector
/// destination shifts each lane: either way the amount belongs in the IR
/// rather than being dropped along with the instruction.
#[test]
fn a64_scalar_and_vector_shift_immediates_keep_their_amount() {
    for (word, text, want) in [
        (0x5f43_5420u32, "shl d0, d1, #3", "shl(d1, I64, 1, #3)"),
        (0x7f77_0420, "ushr d0, d1, #9", "ushr(d1, I64, 1, #9)"),
        (0x5f7b_0420, "sshr d0, d1, #5", "sshr(d1, I64, 1, #5)"),
        (
            0x5f7b_2420,
            "srshr d0, d1, #5",
            "srshr(d1, I64, 1, #5)",
        ),
        (
            0x0f0c_9420,
            "sqshrn v0.8b, v1.8h, #4",
            "sqshrn(v1, I8, 8, #4)",
        ),
        // The insert and accumulate forms read the destination's own value as
        // well as the source, and shift the source by the immediate.
        (0x7f43_5420, "sli d0, d1, #3", "sli(d0, d1, I64, 1, #3)"),
        (0x5f7d_1420, "ssra d0, d1, #3", "ssra(d0, d1, I64, 1, #3)"),
    ] {
        // First the lifter's own decision, reaching it without the decoder:
        // that is the semantic class this test is about. Then the same
        // instruction decoded and lifted end to end.
        let (func_h, body_h) = a64_insn_func(a64_hand_from(text));
        assert!(body_h.contains(want), "{text} (hand-built): {body_h}");
        assert!(
            !a64_op_names(&func_h).contains(&"Opaque".to_string()),
            "{text} (hand-built): {body_h}"
        );
        assert_eq!(crate::a64_decode::decode(word, 0x1000).text, text);
        let (func, body) = a64_word_func(word);
        assert!(body.contains(want), "{text}: {body}");
        let ops = a64_op_names(&func);
        assert!(!ops.contains(&"Opaque".to_string()), "{text}: {ops:?}");
    }
}

/// `mov d0, v1.d[1]` and `mov s0, v1.s[2]` are the element moves: they take
/// one element of the source vector into a scalar floating-point register.
/// The element index and the lane type are the instruction's content, so both
/// survive into the IR and the destination keeps its floating-point type.
#[test]
fn a64_scalar_element_move_lifts_typed_not_opaque() {
    for (word, text, want, dst, dst_ty) in [
        (
            0x5e18_0420u32,
            "mov d0, v1.d[1]",
            "vextract(v1, 1, F64, false)",
            "d0",
            "F64",
        ),
        (
            0x5e14_0420,
            "mov s0, v1.s[2]",
            "vextract(v1, 2, F32, false)",
            "s0",
            "F32",
        ),
    ] {
        // First the lifter's own decision, reaching it without the decoder,
        // then the same instruction decoded and lifted end to end.
        let (func_h, body_h) = a64_insn_func(a64_hand_from(text));
        assert!(body_h.contains(want), "{text} (hand-built): {body_h}");
        assert_eq!(a64_var_ty(&func_h, dst), dst_ty, "{text} (hand-built)");
        assert_eq!(crate::a64_decode::decode(word, 0x1000).text, text);
        let (func, body) = a64_word_func(word);
        assert!(body.contains(want), "{text}: {body}");
        let ops = a64_op_names(&func);
        assert!(!ops.contains(&"Opaque".to_string()), "{text}: {ops:?}");
        assert_eq!(a64_var_ty(&func, dst), dst_ty, "{text}");
    }
}

/// `fccmp d0, d1, #0, eq` compares only when the named condition holds and
/// otherwise loads the NZCV immediate, so it does not always set the flags the
/// way an unconditional `fcmp` does. Lifting it as `fcmp` would claim a flag
/// update the instruction does not make; it stays opaque with every operand
/// it was given.
#[test]
fn a64_fccmp_stays_conditional_and_keeps_its_operands() {
    let word = 0x1e61_0400u32;
    // First the lifter's own decision, reaching it without the decoder: the
    // conditional compare must not become an unconditional one.
    let (func_h, body_h) = a64_insn_func(a64_hand_from("fccmp d0, d1, #0x0, eq"));
    let ops_h = a64_op_names(&func_h);
    assert!(ops_h.contains(&"Opaque".to_string()), "{ops_h:?}");
    assert!(!ops_h.contains(&"FCmp".to_string()), "{ops_h:?}");
    assert!(!body_h.contains("compare("), "{body_h}");
    assert!(body_h.contains("fccmp(d0, d1, #0x0, eq)"), "{body_h}");

    // Then the same instruction decoded and lifted end to end.
    assert_eq!(
        crate::a64_decode::decode(word, 0x1000).text,
        "fccmp d0, d1, #0x0, eq"
    );
    let (func, body) = a64_word_func(word);
    let ops = a64_op_names(&func);
    assert!(ops.contains(&"Opaque".to_string()), "{ops:?}");
    assert!(!ops.contains(&"FCmp".to_string()), "{ops:?}");
    assert!(!body.contains("compare("), "{body}");
    // the mnemonic and all four operands are kept
    assert!(body.contains("fccmp(d0, d1, #0x0, eq)"), "{body}");
}

/// A whole floating-point function, worked out by hand from the architecture:
///
/// ```text
/// scvtf  d0, w0       ; d0 = (double)(int)w0, rounding per the FPCR mode
/// fadd   d0, d0, d1   ; d0 = d0 + d1
/// fmaxnm d0, d0, d2   ; d0 = maxNumber(d0, d2) — a NaN operand loses
/// frinta d1, d0       ; d1 = round(d0), ties away from zero
/// ret                 ; returns d0
/// ```
///
/// The emitted function must show those four operations in that order, with
/// the signed conversion of a 32-bit integer, the number-semantics maximum
/// and the ties-away rounding, and it must return the value d0 holds after
/// them.
#[test]
fn a64_scalar_fp_function_matches_hand_derived_computation() {
    let words: [(u32, &str); 5] = [
        (0x1e62_0000, "scvtf d0, w0"),
        (0x1e61_2800, "fadd d0, d0, d1"),
        (0x1e62_6800, "fmaxnm d0, d0, d2"),
        (0x1e66_4001, "frinta d1, d0"),
        (0xd65f_03c0, "ret"),
    ];
    let insns: Vec<_> = words
        .iter()
        .enumerate()
        .map(|(i, &(w, want))| {
            assert_eq!(
                crate::a64_decode::decode(w, 0x1000 + 4 * i as u64).text,
                want,
                "decode of {w:08x}"
            );
            lift_a64::decode_lift_insn(w, 0x1000 + 4 * i as u64)
        })
        .collect();
    let proc = ProcView {
        name: "fp_hand".into(),
        address: 0x1000,
        arch: Arch::AArch64,
        instructions: insns,
    };
    let mut func = lift_procedure(&proc);
    construct_ssa(&mut func);
    optimize(&mut func);
    let body = structured_pseudo_code(&proc);

    // The four statements, in program order.
    let steps = [
        "d0 = fcvt_s(w0, f64, i)",
        "d0 = fadd(d0, d1)",
        "d0 = fmaxnm(d0, d2)",
        "d1 = frint(d0, a)",
    ];
    let mut at = 0usize;
    for step in steps {
        match body[at..].find(step) {
            Some(off) => at += off + step.len(),
            None => panic!("missing or out of order: {step}\n{body}"),
        }
    }
    // Nothing opaque, and no instruction replaced by a guessed one.
    let ops = a64_op_names(&func);
    assert!(!ops.contains(&"Opaque".to_string()), "{ops:?}");
    assert!(!body.contains("compare("), "{body}");
    // The integer source is a 32-bit register and the float registers are
    // double precision.
    assert_eq!(a64_var_ty(&func, "w0"), "U32", "{body}");
    assert_eq!(a64_var_ty(&func, "d0"), "F64", "{body}");
    // d0 is the value the function hands back.
    assert!(body.contains("return d0"), "{body}");
}

/// A multi-instruction AArch64 procedure built from disassembled text, one
/// instruction per line at consecutive addresses. The float-model tests below
/// need a whole function — stage an operand from a general register, compute at
/// floating-point width, move the result back — rather than the single
/// instruction `a64_hand` produces.
fn a64_proc(name: &str, lines: &[&str]) -> ProcView {
    let instructions = lines
        .iter()
        .enumerate()
        .map(|(i, line)| {
            let mut insn = a64_hand_from(line);
            insn.address = 0x1000 + 4 * i as u64;
            insn
        })
        .collect();
    ProcView {
        name: name.into(),
        address: 0x1000,
        arch: Arch::AArch64,
        instructions,
    }
}

/// The interpreter's scalar float model must round at the width the instruction
/// names. `16777216.0 + 1.0 = 16777217.0`, which f32 cannot represent: 2^24
/// carries a 24-bit significand, so the next f32 above 2^24 is 2^24 + 2, and
/// 16777217 sits exactly midway between two representable values.
/// Round-to-nearest-even therefore returns the even one, 16777216.0 =
/// 0x4B800000. The previous model routed every float op through
/// `f64::from_bits` regardless of operand width, so it read the f32 operand
/// bits 0x4B800000 and 0x3F800000 as f64 subnormals, added them, and defined
/// 0x8B000000 in the slot — a value no f32 op can produce.
///
/// The AArch64 certificate layout is x0..x15 with no floating-point slots, so
/// the witness is staged through general registers and the result moved back to
/// x0 for observation. Staging uses s2/s3 deliberately: `def_reg` aliases an
/// s{n} write into x{n} for n < 16, so s1/s2 would clobber the x0/x1 arguments
/// before they are read.
#[test]
fn gap75r2_interp_fadd_s_rounds_at_f32_width() {
    let proc = a64_proc(
        "fadd_f32_witness",
        &[
            "fmov s2, x0",
            "fmov s3, x1",
            "fadd s0, s2, s3",
            "fmov x0, s0",
        ],
    );
    let run = super::interp::certify_procedure(
        &proc,
        &[],
        &[],
        &["0x4B800000".into(), "0x3F800000".into()],
        64,
    )
    .expect("the interpreter must run the float witness");
    assert_eq!(
        run.final_regs[0], 0x4B800000,
        "fadd s0, s2, s3 at 16777216.0 + 1.0 must round to f32 16777216.0; \
         the old f64::from_bits routing returns 0x8B000000"
    );
}

/// `frintz` rounds toward zero at the instruction's own width. 3.75 =
/// 0x40700000 truncates to 3.0 = 0x40400000. The interpreter had no FRound arm
/// at all, so the op fell through to the catch-all and defined 0 — a value that
/// agrees with neither rounding direction and that no frint form produces.
#[test]
fn gap75r2_interp_fround_z_truncates_at_f32_width() {
    let proc = a64_proc(
        "frintz_f32_witness",
        &["fmov s2, x0", "frintz s0, s2", "fmov x0, s0"],
    );
    let run =
        super::interp::certify_procedure(&proc, &[], &[], &["0x40700000".into()], 64)
            .expect("the interpreter must run the frintz witness");
    assert_eq!(
        run.final_regs[0], 0x40400000,
        "frintz s0, s2 at 3.75 must truncate to f32 3.0; the missing FRound \
         arm defined 0"
    );
}

/// `fcvtzs w0, s1` converts an f32 to a signed 32-bit integer rounding toward
/// zero. 3.75 = 0x40700000 converts to the integer 3. The previous model passed
/// FConvert through — it copied the source float bits into the destination, so
/// w0 held 0x40700000 (the float pattern) rather than 3.
#[test]
fn gap75r2_interp_fconvert_zs_converts_float_to_int() {
    let proc = a64_proc("fcvtzs_witness", &["fmov s2, x0", "fcvtzs w0, s2"]);
    let run =
        super::interp::certify_procedure(&proc, &[], &[], &["0x40700000".into()], 64)
            .expect("the interpreter must run the fcvtzs witness");
    assert_eq!(
        run.final_regs[0], 3,
        "fcvtzs w0, s2 at 3.75 must convert to the integer 3; the FConvert \
         passthrough left the float bits 0x40700000"
    );
}
