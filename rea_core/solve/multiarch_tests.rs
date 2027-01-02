//! GAP-7.5.2 multi-arch symbolic + image carrier tests.

#![cfg(test)]

use crate::application::stdio_service::emulation::{
    entry_state, parse_emu_elf, Arch, ImageFormat, ARGS_BASE, mips, riscv,
};
use super::exec::Explorer;
use super::path::{self, Budget, Outcome};
use super::devirt::{self, DevirtOutcome};

fn elf64_le(machine: u16, entry: u64, code: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 64];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2; // ELF64
    bytes[5] = 1; // LE
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    bytes[18..20].copy_from_slice(&machine.to_le_bytes());
    bytes[24..32].copy_from_slice(&entry.to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
    let mut ph = vec![0u8; 56];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    ph[4..8].copy_from_slice(&5u32.to_le_bytes()); // RX
    let fileoff = (64 + 56) as u64;
    ph[8..16].copy_from_slice(&fileoff.to_le_bytes());
    ph[16..24].copy_from_slice(&entry.to_le_bytes());
    let filesz = code.len() as u64;
    ph[32..40].copy_from_slice(&filesz.to_le_bytes());
    ph[40..48].copy_from_slice(&filesz.to_le_bytes());
    bytes.extend_from_slice(&ph);
    bytes.extend_from_slice(code);
    // Patch filesz in PH after we know total — already set to code len at fileoff.
    bytes
}

fn entry_hex(entry: u64) -> String {
    format!("{entry:#x}")
}

/// AArch64: ldrb w1,[x0]; cmp w1,#0x41; b.eq target; ret; target: ret
/// Solve for reaching the taken edge of b.eq (address of second ret).
#[test]
fn aarch64_elf_solve_byte_eq() {
    let entry = 0x400000u64;
    // ldrb w1, [x0]          = 0x39400001
    // cmp  w1, #0x41         = 0x7101043f  (subs wzr, w1, #0x41)
    // b.eq +2 insn           = 0x54000040  (imm19=2 → +8)
    // ret                    = 0xd65f03c0
    // ret (target)           = 0xd65f03c0
    let mut code = Vec::new();
    for w in [0x3940_0001u32, 0x7101_043fu32, 0x5400_0040u32, 0xd65f_03c0u32, 0xd65f_03c0u32] {
        code.extend_from_slice(&w.to_le_bytes());
    }
    let bytes = elf64_le(0xb7, entry, &code);
    let elf = parse_emu_elf(&bytes).expect("a64 elf");
    assert_eq!(elf.arch, Arch::AArch64);
    assert_eq!(elf.format, ImageFormat::Elf);
    let target = entry + 16; // second ret
    let entry_st = entry_state(&elf, &entry_hex(entry), 8, &[]).expect("entry");
    let mut explorer = Explorer::new(&elf, 8).expect("explorer");
    let budget = Budget { steps: 64, work: 4096, depth: 8 };
    let outcome = path::walk(&mut explorer, &entry_st, target, &budget, 8, 10_000);
    match outcome {
        Outcome::Reached(walk, solution) => {
            assert!(!walk.constraints.is_empty());
            assert_eq!(solution.bytes[0], b'A');
        }
        Outcome::Unreachable { .. } => panic!("unreachable"),
        Outcome::Refused(why) => panic!("refused: {} — {}", why.name(), why.reason()),
    }
}

/// RISC-V RV64: lbu a1,0(a0); li t0,0x41; beq a1,t0,target; ret; target: ret
#[test]
fn riscv64_elf_solve_byte_eq() {
    let entry = 0x80000000u64;
    // lbu a1, 0(a0)     opcode=0000011 funct3=100 rd=a1=11 rs1=a0=10 imm=0
    //   = 0x00054583
    // addi t0, x0, 0x41 = 0x04100293
    // beq a1, t0, +8    = imm=8 → encoding
    //   beq: opcode 1100011, funct3 000, rs1=a1=11, rs2=t0=5, imm=8
    //   imm[12|10:5]=0, imm[4:1|11]=0100 → need careful encode
    // Simpler path: use bne to skip a ret
    // Program:
    //   lbu a1,0(a0)          00054583
    //   xori a1,a1,0x41       0415c593  (a1 = a1 ^ 0x41)
    //   beqz a1, +8           00058463  (beq a1,x0,8 → taken = pc+8)
    //   jalr x0,0(ra)         00008067  (ret)
    //   jalr x0,0(ra)         00008067  (target)
    let words = [
        0x0005_4583u32,
        0x0415_c593u32,
        0x0005_8463u32,
        0x0000_8067u32,
        0x0000_8067u32,
    ];
    let mut code = Vec::new();
    for w in words {
        code.extend_from_slice(&w.to_le_bytes());
    }
    let bytes = elf64_le(0xf3, entry, &code);
    let elf = parse_emu_elf(&bytes).expect("rv elf");
    assert_eq!(elf.arch, Arch::RiscV64);
    let target = entry + 16;
    let entry_st = entry_state(&elf, &entry_hex(entry), 8, &[]).expect("entry");
    let mut explorer = Explorer::new(&elf, 8).expect("explorer");
    let budget = Budget { steps: 64, work: 4096, depth: 8 };
    let outcome = path::walk(&mut explorer, &entry_st, target, &budget, 8, 10_000);
    match outcome {
        Outcome::Reached(_, solution) => assert_eq!(solution.bytes[0], 0x41),
        Outcome::Unreachable { .. } => panic!("unreachable"),
        Outcome::Refused(why) => panic!("refused: {} — {}", why.name(), why.reason()),
    }
}

/// MIPS32 LE: lbu $t0,0($a0); xori $t0,$t0,0x41; beq $t0,$zero,target; nop; jr $ra; nop; target: jr $ra; nop
#[test]
fn mips32_elf_solve_byte_eq() {
    let entry = 0x400000u64;
    // Build ELF32
    let mut bytes = vec![0u8; 52];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 1; // ELF32
    bytes[5] = 1; // LE
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&8u16.to_le_bytes()); // EM_MIPS
    bytes[24..28].copy_from_slice(&(entry as u32).to_le_bytes());
    bytes[28..32].copy_from_slice(&52u32.to_le_bytes()); // phoff
    bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
    bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
    // words:
    // lbu t0,0(a0)  : op=0x20 rs=a0=4 rt=t0=8 imm=0 → 0x80880000? 
    //   actually LBU rt,offset(rs): op=100100 rt rs imm → 0x24
    //   0x24 << 26 | 4 << 21 | 8 << 16 | 0 = 0x90880000
    // xori t0,t0,0x41: op=0x0e rs=8 rt=8 imm=0x41 → 0x39080041
    // beq t0,zero,+2 (skip delay+jr pair?): 
    //   For delay slot model: beq; nop; jr; nop; target jr; nop
    //   beq imm such that taken = entry+4+imm*4 = entry+16 → imm=3? 
    //   taken = pc+4+imm<<2; want entry+16 when pc=entry+8 →  entry+8+4+imm<<2 = entry+16 → imm<<2=4 → imm=1
    //   So: beq at entry+8 with imm=1 → taken=entry+16
    //   fallthrough=entry+16 as well? fallthrough=pc+8=entry+16. Hmm.
    // Better layout:
    // 0: lbu
    // 4: xori
    // 8: beq imm=2 → taken=8+4+8=entry+20
    // 12: nop (delay)
    // 16: jr ra (not-taken path)
    // 20: nop
    // 24: jr ra (target / taken)
    // 28: nop
    let words = [
        0x9088_0000u32,
        0x3908_0041u32,
        0x1100_0003u32, // beq imm=3 → taken entry+24
        0x0000_0000u32,
        0x03e0_0008u32, // fallthrough jr at +16
        0x0000_0000u32,
        0x03e0_0008u32, // target jr at +24
        0x0000_0000u32,
    ];
    let mut ph = vec![0u8; 32];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes());
    let fileoff = 52 + 32;
    ph[4..8].copy_from_slice(&(fileoff as u32).to_le_bytes());
    ph[8..12].copy_from_slice(&(entry as u32).to_le_bytes());
    let codesz = (words.len() * 4) as u32;
    ph[16..20].copy_from_slice(&codesz.to_le_bytes());
    ph[20..24].copy_from_slice(&codesz.to_le_bytes());
    ph[24..28].copy_from_slice(&5u32.to_le_bytes()); // flags RX — ELF32 PH flags at 24
    bytes.extend_from_slice(&ph);
    for w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    let elf = parse_emu_elf(&bytes).expect("mips elf");
    assert!(matches!(elf.arch, Arch::Mips32 | Arch::Mips64));
    let target = entry + 24;
    let entry_st = entry_state(&elf, &entry_hex(entry), 8, &[]).expect("entry");
    assert_eq!(
        entry_st.buffer_base, mips::ARGS_BASE_MIPS32,
        "MIPS32 solver buffer must match concrete ARGS_BASE_MIPS32"
    );
    assert_eq!(entry_st.gp_ext[4], mips::ARGS_BASE_MIPS32);
    let mut explorer = Explorer::new(&elf, 8).expect("explorer");
    let budget = Budget { steps: 64, work: 4096, depth: 8 };
    let outcome = path::walk(&mut explorer, &entry_st, target, &budget, 8, 10_000);
    match outcome {
        Outcome::Reached(_, solution) => assert_eq!(solution.bytes[0], 0x41),
        Outcome::Unreachable { .. } => panic!("unreachable"),
        Outcome::Refused(why) => panic!("refused: {} — {}", why.name(), why.reason()),
    }
}

/// MIPS32 solver entry_state buffer placement must agree with the concrete
/// emulator's 32-bit ARGS_BASE (not the 64-bit canonical hole).
#[test]
fn mips32_solver_buffer_base_matches_concrete() {
    let entry = 0x400000u64;
    let mut bytes = vec![0u8; 52];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 1;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&8u16.to_le_bytes());
    bytes[24..28].copy_from_slice(&(entry as u32).to_le_bytes());
    bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
    bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
    bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
    let words = [0x03e0_0008u32, 0x0000_0000u32]; // jr $ra; nop
    let mut ph = vec![0u8; 32];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes());
    let fileoff = 52 + 32;
    ph[4..8].copy_from_slice(&(fileoff as u32).to_le_bytes());
    ph[8..12].copy_from_slice(&(entry as u32).to_le_bytes());
    let codesz = (words.len() * 4) as u32;
    ph[16..20].copy_from_slice(&codesz.to_le_bytes());
    ph[20..24].copy_from_slice(&codesz.to_le_bytes());
    ph[24..28].copy_from_slice(&5u32.to_le_bytes());
    bytes.extend_from_slice(&ph);
    for w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    let elf = parse_emu_elf(&bytes).expect("mips32");
    assert_eq!(elf.arch, Arch::Mips32);
    let st = entry_state(&elf, &entry_hex(entry), 5, &[5]).expect("entry");
    assert_eq!(st.buffer_base, mips::ARGS_BASE_MIPS32);
    assert_ne!(st.buffer_base, ARGS_BASE);
    assert_eq!(st.gp_ext[4], mips::ARGS_BASE_MIPS32);
    assert_eq!(st.gp_ext[5], 5);
    let mut explorer = Explorer::new(&elf, 5).expect("ex");
    let _ = explorer.initial_state(&st);
}

/// RV32 solver placement must use the same low 32-bit ARGS_BASE as concrete.
#[test]
fn rv32_solver_buffer_base_matches_concrete() {
    let entry = 0x10000u64;
    // Minimal ELF32 EM_RISCV little-endian with a single `ret` (c.jr ra = 0x8082).
    let mut bytes = vec![0u8; 52];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 1;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
    bytes[24..28].copy_from_slice(&(entry as u32).to_le_bytes());
    bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
    bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
    bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
    let mut ph = vec![0u8; 32];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes());
    let fileoff = 52 + 32;
    ph[4..8].copy_from_slice(&(fileoff as u32).to_le_bytes());
    ph[8..12].copy_from_slice(&(entry as u32).to_le_bytes());
    ph[16..20].copy_from_slice(&2u32.to_le_bytes());
    ph[20..24].copy_from_slice(&2u32.to_le_bytes());
    ph[24..28].copy_from_slice(&5u32.to_le_bytes());
    bytes.extend_from_slice(&ph);
    bytes.extend_from_slice(&0x8082u16.to_le_bytes()); // c.jr ra
    let elf = parse_emu_elf(&bytes).expect("rv32");
    assert_eq!(elf.arch, Arch::RiscV32);
    let st = entry_state(&elf, &entry_hex(entry), 8, &[]).expect("entry");
    assert_eq!(st.buffer_base, riscv::ARGS_BASE_RV32);
    assert_ne!(st.buffer_base, ARGS_BASE);
    assert_eq!(st.gp_ext[10], riscv::ARGS_BASE_RV32);
    let mut explorer = Explorer::new(&elf, 8).expect("ex");
    let _ = explorer.initial_state(&st);
}

/// AArch64 BR Xn devirtualization: movz x1, #target_lo; movk; br x1
#[test]
fn aarch64_devirt_br_register() {
    let entry = 0x400000u64;
    let dest = entry + 0x20;
    // movz x1, #(dest & 0xffff)
    // movk x1, #((dest>>16)&0xffff), lsl #16
    // br x1
    // ... padding ...
    // ret at dest
    let imm0 = (dest & 0xffff) as u32;
    let imm1 = ((dest >> 16) & 0xffff) as u32;
    let movz = 0xD280_0000u32 | (imm0 << 5) | 1; // sf=1 opc=10 hw=0 rd=1
    let movk = 0xF2A0_0000u32 | (imm1 << 5) | 1; // sf=1 opc=11 hw=1 rd=1
    let br = 0xD61F_0020u32; // br x1
    let ret = 0xD65F_03C0u32;
    let mut code = vec![0u8; 0x28];
    code[0..4].copy_from_slice(&movz.to_le_bytes());
    code[4..8].copy_from_slice(&movk.to_le_bytes());
    code[8..12].copy_from_slice(&br.to_le_bytes());
    code[0x20..0x24].copy_from_slice(&ret.to_le_bytes());
    let bytes = elf64_le(0xb7, entry, &code);
    let elf = parse_emu_elf(&bytes).expect("elf");
    let entry_st = entry_state(&elf, &entry_hex(entry), 4, &[]).expect("entry");
    let mut explorer = Explorer::new(&elf, 4).expect("ex");
    let budget = Budget { steps: 64, work: 4096, depth: 4 };
    let transfer = entry + 8; // br x1
    let outcome = devirt::devirtualize(&mut explorer, &entry_st, transfer, &budget, 4, 10_000);
    match outcome {
        DevirtOutcome::Resolved { target, .. } => assert_eq!(target, dest),
        DevirtOutcome::TargetSet { entries, .. } => {
            assert!(entries.iter().any(|e| e.target == dest));
        }
        DevirtOutcome::Open { .. } => panic!("open target set"),
        DevirtOutcome::Unreachable { .. } => panic!("unreachable"),
        DevirtOutcome::Refused(why) => panic!("refused: {} — {}", why.name(), why.reason()),
    }
}

#[test]
fn pe_x64_image_loads_and_entry_state() {
    // Minimal PE from image.rs test shape with a single ret at entry.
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
    b[opt + 108..opt + 112].copy_from_slice(&0u32.to_le_bytes());
    let sec = opt + 0xf0;
    b[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    b[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
    b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    b[sec + 16..sec + 20].copy_from_slice(&0x100u32.to_le_bytes());
    b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
    b[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    b[0x200] = 0xc3; // ret
    let elf = parse_emu_elf(&b).expect("pe");
    assert_eq!(elf.arch, Arch::X86_64);
    assert_eq!(elf.format, ImageFormat::Pe);
    let st = entry_state(&elf, &entry_hex(elf.entry), 8, &[]).expect("entry");
    assert_eq!(st.buffer_base, ARGS_BASE);
    let mut explorer = Explorer::new(&elf, 8).expect("ex");
    let _ = explorer.initial_state(&st);
}

#[test]
fn macho_arm64_loads() {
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
    b[32 + 40..32 + 48].copy_from_slice(&0u64.to_le_bytes());
    b[32 + 48..32 + 56].copy_from_slice(&0x100u64.to_le_bytes());
    b[32 + 56..32 + 60].copy_from_slice(&7u32.to_le_bytes());
    // ret at file offset 0 mapped to 0x1000 — put ret encoding
    b[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes()); // keep magic
    // Place A64 ret at offset 0x40 inside the file which is within segment filesize 0x100
    // Actually fileoff=0 so VA 0x1000 maps file[0]. Overwriting magic breaks parse.
    // Use fileoff=0x100 for segment data instead.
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
    b[32 + 40..32 + 48].copy_from_slice(&0x100u64.to_le_bytes()); // fileoff
    b[32 + 48..32 + 56].copy_from_slice(&0x20u64.to_le_bytes());
    b[32 + 56..32 + 60].copy_from_slice(&7u32.to_le_bytes());
    b[0x100..0x104].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    let elf = parse_emu_elf(&b).expect("macho");
    assert_eq!(elf.arch, Arch::AArch64);
    assert_eq!(elf.format, ImageFormat::MachO);
}

/// PE x86-64 Win64: movzx eax,[rcx]; cmp al,0x41; je target; ret; target: ret
#[test]
fn pe_x64_solve_byte_eq() {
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
    // 0: 0F B6 01    movzx eax, byte [rcx]
    // 3: 3C 41       cmp al, 0x41
    // 5: 74 01       je +1 → target at +8
    // 7: C3          ret
    // 8: C3          ret (target)
    let code = [0x0fu8, 0xb6, 0x01, 0x3c, 0x41, 0x74, 0x01, 0xc3, 0xc3];
    b[0x200..0x200 + code.len()].copy_from_slice(&code);
    let elf = parse_emu_elf(&b).expect("pe");
    assert_eq!(elf.format, ImageFormat::Pe);
    assert_eq!(elf.arch, Arch::X86_64);
    let entry = elf.entry;
    let target = entry + 8;
    let entry_st = entry_state(&elf, &entry_hex(entry), 8, &[]).expect("entry");
    let mut explorer = Explorer::new(&elf, 8).expect("explorer");
    let budget = Budget { steps: 64, work: 4096, depth: 8 };
    let outcome = path::walk(&mut explorer, &entry_st, target, &budget, 8, 10_000);
    match outcome {
        Outcome::Reached(_, solution) => assert_eq!(solution.bytes[0], b'A'),
        Outcome::Unreachable { .. } => panic!("unreachable"),
        Outcome::Refused(why) => panic!("refused: {} — {}", why.name(), why.reason()),
    }
}

/// Mach-O ARM64: same ldrb/cmp/b.eq path as the ELF AArch64 solve.
#[test]
fn macho_arm64_solve_byte_eq() {
    let entry = 0x1000u64;
    let words = [
        0x3940_0001u32,
        0x7101_043fu32,
        0x5400_0040u32,
        0xd65f_03c0u32,
        0xd65f_03c0u32,
    ];
    let mut b = vec![0u8; 0x200];
    b[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    b[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    b[16..20].copy_from_slice(&1u32.to_le_bytes());
    b[20..24].copy_from_slice(&152u32.to_le_bytes());
    b[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    b[36..40].copy_from_slice(&152u32.to_le_bytes());
    b[40..48].copy_from_slice(b"__TEXT\0\0");
    b[32 + 24..32 + 32].copy_from_slice(&entry.to_le_bytes());
    b[32 + 32..32 + 40].copy_from_slice(&0x100u64.to_le_bytes());
    b[32 + 40..32 + 48].copy_from_slice(&0x100u64.to_le_bytes());
    b[32 + 48..32 + 56].copy_from_slice(&0x40u64.to_le_bytes());
    b[32 + 56..32 + 60].copy_from_slice(&7u32.to_le_bytes());
    for (i, w) in words.iter().enumerate() {
        b[0x100 + i * 4..0x104 + i * 4].copy_from_slice(&w.to_le_bytes());
    }
    let elf = parse_emu_elf(&b).expect("macho");
    assert_eq!(elf.format, ImageFormat::MachO);
    assert_eq!(elf.arch, Arch::AArch64);
    let target = entry + 16;
    let entry_st = entry_state(&elf, &entry_hex(entry), 8, &[]).expect("entry");
    let mut explorer = Explorer::new(&elf, 8).expect("explorer");
    let budget = Budget { steps: 64, work: 4096, depth: 8 };
    let outcome = path::walk(&mut explorer, &entry_st, target, &budget, 8, 10_000);
    match outcome {
        Outcome::Reached(_, solution) => assert_eq!(solution.bytes[0], b'A'),
        Outcome::Unreachable { .. } => panic!("unreachable"),
        Outcome::Refused(why) => panic!("refused: {} — {}", why.name(), why.reason()),
    }
}

/// RISC-V: auipc+addi+jalr register-indirect transfer.
#[test]
fn riscv64_devirt_jalr() {
    let entry = 0x80000000u64;
    let dest = entry + 0x20;
    // auipc t0, 0 ; addi t0, t0, 0x20 ; jalr zero, 0(t0) ; ... ret at dest
    let words = [
        0x0000_0297u32, // auipc t0, 0
        0x0202_8293u32, // addi t0, t0, 0x20
        0x0002_8067u32, // jalr zero, 0(t0)
    ];
    let mut code = vec![0u8; 0x28];
    for (i, w) in words.iter().enumerate() {
        code[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    code[0x20..0x24].copy_from_slice(&0x0000_8067u32.to_le_bytes()); // ret
    let bytes = elf64_le(0xf3, entry, &code);
    let elf = parse_emu_elf(&bytes).expect("rv");
    let entry_st = entry_state(&elf, &entry_hex(entry), 4, &[]).expect("entry");
    let mut explorer = Explorer::new(&elf, 4).expect("ex");
    let budget = Budget { steps: 64, work: 4096, depth: 4 };
    let transfer = entry + 8;
    let outcome = devirt::devirtualize(&mut explorer, &entry_st, transfer, &budget, 4, 10_000);
    match outcome {
        DevirtOutcome::Resolved { target, .. } => assert_eq!(target, dest),
        DevirtOutcome::TargetSet { entries, .. } => {
            assert!(entries.iter().any(|e| e.target == dest));
        }
        DevirtOutcome::Open { .. } => panic!("open"),
        DevirtOutcome::Unreachable { .. } => panic!("unreachable"),
        DevirtOutcome::Refused(why) => panic!("refused: {} — {}", why.name(), why.reason()),
    }
}

/// x86-64 ELF SSE symbolic path: movdqa load + pxor must execute without refusal.
#[test]
fn x86_64_sse_movdqa_smoke() {
    let entry = 0x401000u64;
    // movdqa xmm0, [rdi]   ; 66 0F 6F 07
    // pxor   xmm0, xmm0    ; 66 0F EF C0
    // ret                  ; C3
    let code = [0x66u8, 0x0f, 0x6f, 0x07, 0x66, 0x0f, 0xef, 0xc0, 0xc3];
    let bytes = elf64_le(0x3e, entry, &code);
    let elf = parse_emu_elf(&bytes).expect("elf");
    assert_eq!(elf.arch, Arch::X86_64);
    let entry_st = entry_state(&elf, &entry_hex(entry), 16, &[]).expect("entry");
    let mut explorer = Explorer::new(&elf, 16).expect("ex");
    let mut state = explorer.initial_state(&entry_st);
    for _ in 0..2 {
        match explorer.step_pc(&mut state) {
            Ok(super::exec::Step::Continue) => {}
            Ok(_) => panic!("unexpected step: not continue"),
            Err(why) => panic!("refused: {} — {}", why.name(), why.reason()),
        }
    }
    // pxor xmm0,xmm0 → 0 under any model of the symbolic buffer.
    let model = [0u8; 16];
    assert_eq!(explorer.terms.evaluate(state.simd_lo[0], &model), Some(0));
    assert_eq!(explorer.terms.evaluate(state.simd_hi[0], &model), Some(0));
}

/// MIPS32: lui+ori+jr register-indirect transfer (with delay slot).
#[test]
fn mips32_devirt_jr() {
    let entry = 0x400000u64;
    let dest = entry + 0x20;
    // lui t0, dest>>16 ; ori t0, t0, dest&0xffff ; jr t0 ; nop ; ... jr ra; nop at dest
    let hi = ((dest >> 16) & 0xffff) as u32;
    let lo = (dest & 0xffff) as u32;
    let lui = (0x0fu32 << 26) | (8 << 16) | hi; // lui t0, hi
    let ori = (0x0du32 << 26) | (8 << 21) | (8 << 16) | lo; // ori t0, t0, lo
    let jr = (8u32 << 21) | 8; // SPECIAL jr rs=t0 → opcode=0, funct=8, rs=8
    let words = [
        lui,
        ori,
        jr,
        0x0000_0000u32, // delay
    ];
    let mut bytes = vec![0u8; 52];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 1;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&8u16.to_le_bytes());
    bytes[24..28].copy_from_slice(&(entry as u32).to_le_bytes());
    bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
    bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
    bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
    let mut code = vec![0u8; 0x28];
    for (i, w) in words.iter().enumerate() {
        code[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    code[0x20..0x24].copy_from_slice(&0x03e0_0008u32.to_le_bytes());
    code[0x24..0x28].copy_from_slice(&0u32.to_le_bytes());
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
    bytes.extend_from_slice(&code);
    let elf = parse_emu_elf(&bytes).expect("mips");
    let entry_st = entry_state(&elf, &entry_hex(entry), 4, &[]).expect("entry");
    let mut explorer = Explorer::new(&elf, 4).expect("ex");
    let budget = Budget { steps: 64, work: 4096, depth: 4 };
    let transfer = entry + 8; // jr
    let outcome = devirt::devirtualize(&mut explorer, &entry_st, transfer, &budget, 4, 10_000);
    match outcome {
        DevirtOutcome::Resolved { target, .. } => assert_eq!(target, dest),
        DevirtOutcome::TargetSet { entries, .. } => {
            assert!(entries.iter().any(|e| e.target == dest));
        }
        DevirtOutcome::Open { .. } => panic!("open"),
        DevirtOutcome::Unreachable { .. } => panic!("unreachable"),
        DevirtOutcome::Refused(why) => panic!("refused: {} — {}", why.name(), why.reason()),
    }
}
