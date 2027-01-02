//! inspect_procedure_hardware_instructions: the hardware-instruction
//! channel report of the 7.0.0→7.1.0 npm-delta, ported from
//! src/domain/firmware/hardwareInstructionChannels.ts with the classifier
//! semantics of hardwareInstructionClassifiers.ts,
//! hardwareInstructionX86.ts and hardwareInstructionRiscv.ts.
//!
//! One procedure body is disassembled and every non-MMIO hardware
//! instruction is classified into the ten upstream categories with its
//! direction, target and target basis. This build decodes x86, x86_64
//! (the tree's x86 decoder) and arm64 (the tree's AArch64 decoder); the
//! remaining upstream architectures are reported honestly as undecoded on
//! this build.

use super::{hex_addr, n_u64, null, obj, require_text, s, strings};
use crate::Json;
use crate::Json::{Arr, Obj};
use crate::x86_decode::{self, OperandKind};

const ARCHITECTURES: &[&str] = &[
    "arm",
    "arm64",
    "riscv",
    "xtensa",
    "mips",
    "x86",
    "x86_64",
];

/// The ten upstream channel categories.
const CATEGORIES: &[&str] = &[
    "system_register",
    "coprocessor",
    "csr",
    "special_register",
    "port_io",
    "interrupt_mask",
    "memory_barrier",
    "privilege_or_trap",
    "power_or_wait",
    "cache_or_tlb",
];

pub fn run(args: &Json) -> super::Out {
    let path = require_text(args, "path")?;
    let procedure = require_text(args, "procedure")?;
    let architecture = require_text(args, "hardware_architecture")?;
    if !ARCHITECTURES.contains(&architecture.as_str()) {
        return Err(format!(
            "hardware_architecture must be one of {}",
            ARCHITECTURES.join(", ")
        ));
    }
    let address = super::parse_address(&procedure)?;

    let decoded = decode_procedure(&path, &architecture, address)?;

    let mut channels: Vec<Json> = Vec::new();
    let mut by_category: Vec<(String, u64)> = Vec::new();
    let mut distinct_targets: Vec<String> = Vec::new();
    let mut unresolved_dynamic: u64 = 0;
    for (index, channel) in decoded.channels.iter().enumerate() {
        let category = channel.category;
        if let Some(slot) = by_category.iter_mut().find(|(name, _)| name == category) {
            slot.1 += 1;
        } else {
            by_category.push((category.to_string(), 1));
        }
        if let Some(target) = &channel.target {
            if !distinct_targets.iter().any(|seen| seen == target) {
                distinct_targets.push(target.clone());
            }
        }
        if channel.target_basis == "unresolved_register" || channel.target_basis == "unresolved_operand" {
            unresolved_dynamic += 1;
        }
        let _ = index;
        channels.push(obj(vec![
            ("instruction_index", n_u64(index as u64)),
            (
                "instruction_address",
                channel.address.map(|value| s(&hex_addr(value))).unwrap_or_else(null),
            ),
            ("raw_instruction", s(&channel.text)),
            ("mnemonic", s(&channel.mnemonic)),
            ("category", s(category)),
            ("direction", s(&channel.direction)),
            (
                "target",
                channel.target.as_deref().map(s).unwrap_or_else(null),
            ),
            (
                "target_description",
                channel.target_description.as_deref().map(s).unwrap_or_else(null),
            ),
            ("target_basis", s(&channel.target_basis)),
        ]));
    }
    distinct_targets.sort();

    let mut limitations: Vec<String> = Vec::new();
    if decoded.empty_reason.is_some() {
        limitations.push(decoded.empty_reason.unwrap());
    }
    limitations.push(
        "this build decodes x86, x86_64 and arm64; the remaining upstream architectures are reported undecoded".to_string(),
    );
    limitations.push(
        "procedure selection resolves to the containing section: this build carries no symbol provider".to_string(),
    );

    let result = obj(vec![
        (
            "procedure",
            obj(vec![
                ("address", s(&hex_addr(address))),
                ("name", s(&procedure_name(&path, &architecture, address))),
            ]),
        ),
        ("hardware_architecture", s(&architecture)),
        ("examined_instruction_count", n_u64(decoded.examined as u64)),
        ("matched_instruction_count", n_u64(channels.len() as u64)),
        ("channels", Arr(channels)),
        (
            "summary",
            obj(vec![
                (
                    "by_category",
                    Obj(
                        by_category
                            .iter()
                            .map(|(name, count)| (name.clone(), n_u64(*count)))
                            .collect(),
                    ),
                ),
                ("distinct_targets", strings(&distinct_targets)),
                ("unresolved_dynamic_count", n_u64(unresolved_dynamic)),
            ]),
        ),
        ("limitations", strings(&limitations)),
    ]);
    Ok(result)
}

/// One classified hardware instruction.
struct Channel {
    address: Option<u64>,
    text: String,
    mnemonic: String,
    category: &'static str,
    direction: &'static str,
    target: Option<String>,
    target_description: Option<String>,
    target_basis: &'static str,
}

struct DecodedProcedure {
    channels: Vec<Channel>,
    examined: usize,
    empty_reason: Option<String>,
}

impl DecodedProcedure {
    fn new() -> Self {
        DecodedProcedure {
            channels: Vec::new(),
            examined: 0,
            empty_reason: None,
        }
    }
}

fn decode_procedure(path: &str, architecture: &str, address: u64) -> Result<DecodedProcedure, String> {
    match architecture {
        "x86" | "x86_64" => decode_x86(path, address),
        "arm64" => decode_arm64(path, address),
        other => {
            let mut decoded = DecodedProcedure::new();
            decoded.empty_reason = Some(format!(
                "no decoder for architecture {other} on this build; the upstream contract classifies it from the disassembly"
            ));
            Ok(decoded)
        }
    }
}

fn procedure_name(_path: &str, _architecture: &str, address: u64) -> String {
    format!("procedure@{}", hex_addr(address))
}

fn section_for(image_sections: &[x86_decode::CodeSection], address: u64) -> Option<&x86_decode::CodeSection> {
    image_sections.iter().find(|section| {
        address >= section.address
            && address < section.address.saturating_add(section.bytes.len() as u64)
    })
}

fn decode_x86(path: &str, address: u64) -> Result<DecodedProcedure, String> {
    let image = x86_decode::load_executable(path)?;
    let Some(section) = section_for(&image.sections, address) else {
        return Err(format!(
            "the procedure address {address:#x} is outside every loaded section"
        ));
    };
    let mut decoded = DecodedProcedure::new();
    let bytes = &section.bytes;
    let mut offset = 0usize;
    while offset < bytes.len() {
        let at = section.address + offset as u64;
        let Ok(insn) = x86_decode::decode(&bytes[offset..], image.machine, at) else {
            offset += 1;
            continue;
        };
        decoded.examined += 1;
        if let Some(channel) = classify_x86(&insn, at) {
            decoded.channels.push(channel);
        }
        offset += insn.length.max(1);
    }
    Ok(decoded)
}

fn decode_arm64(path: &str, address: u64) -> Result<DecodedProcedure, String> {
    let bytes = crate::plist::read_bytes(path, 256 * 1024 * 1024)?;
    let Some(image) = super::elf::parse(&bytes) else {
        return Err(format!("{path} is not an ELF image; arm64 decoding needs one"));
    };
    let sections = image.executable_sections();
    let Some(section) = sections
        .iter()
        .find(|section| address >= section.address && address < section.address.saturating_add(section.size))
    else {
        return Err(format!(
            "the procedure address {address:#x} is outside every executable section"
        ));
    };
    let mut decoded = DecodedProcedure::new();
    let start = address.saturating_sub(section.address);
    if start % 4 != 0 || start >= section.size {
        return Err(format!(
            "the procedure address {address:#x} is not an instruction boundary in {}",
            section.name
        ));
    }
    let mut offset = start as usize;
    while offset + 4 <= section.size as usize {
        let at = section.address + offset as u64;
        let Some(window) = bytes
            .get(
                usize::try_from(section.offset + offset as u64).unwrap_or(usize::MAX)
                    ..usize::try_from(section.offset + offset as u64 + 4).unwrap_or(usize::MAX),
            )
        else {
            break;
        };
        let word = u32::from_le_bytes([window[0], window[1], window[2], window[3]]);
        let insn = crate::a64_decode::decode(word, at);
        decoded.examined += 1;
        if !insn.mnemonic.is_empty() {
            if let Some(channel) = classify_arm64(&insn, at) {
                decoded.channels.push(channel);
            }
        }
        offset += 4;
    }
    Ok(decoded)
}

// ----------------------------------------------------------------------
// x86 classification, ported from hardwareInstructionX86.ts.
// ----------------------------------------------------------------------

fn classify_x86(insn: &x86_decode::Insn, address: u64) -> Option<Channel> {
    let mnemonic = insn.mnemonic.as_str();
    let operand_text: Vec<String> = insn.operands.iter().map(|operand| operand.raw.clone()).collect();
    let first = operand_text.first().map(String::as_str).unwrap_or("");
    let second = operand_text.get(1).map(String::as_str).unwrap_or("");

    let static_channel = |category: &'static str,
                          direction: &'static str,
                          target: Option<&str>,
                          description: &str,
                          basis: &'static str| Channel {
        address: Some(address),
        text: insn.text.clone(),
        mnemonic: mnemonic.to_string(),
        category,
        direction,
        target: target.map(str::to_string),
        target_description: Some(description.to_string()),
        target_basis: basis,
    };

    match mnemonic {
        "cli" | "sti" => {
            return Some(static_channel(
                "interrupt_mask",
                "write",
                Some("IF"),
                if mnemonic == "cli" { "clears the interrupt-enable flag" } else { "sets the interrupt-enable flag" },
                "architecture_manual",
            ))
        }
        "rdmsr" | "wrmsr" => {
            return Some(static_channel(
                "system_register",
                if mnemonic == "rdmsr" { "read" } else { "write" },
                Some("IA32_MSR"),
                "the model-specific register number arrives in ECX at run time",
                "unresolved_register",
            ))
        }
        "rdtsc" | "rdtscp" => {
            return Some(static_channel(
                "system_register",
                "read",
                Some("TSC"),
                "reads the timestamp counter",
                "architecture_manual",
            ))
        }
        "xgetbv" => {
            return Some(static_channel(
                "system_register",
                "read",
                Some("XCR0"),
                "reads the extended control register 0",
                "architecture_manual",
            ))
        }
        "xsetbv" => {
            return Some(static_channel(
                "system_register",
                "write",
                Some("XCR0"),
                "writes the extended control register 0",
                "architecture_manual",
            ))
        }
        "cpuid" => {
            return Some(static_channel(
                "privilege_or_trap",
                "read",
                Some("CPUID"),
                "the CPU identification leaf read",
                "architecture_manual",
            ))
        }
        "wbinvd" | "invd" => {
            return Some(static_channel(
                "cache_or_tlb",
                "control",
                Some("entire cache"),
                "writes back and invalidates the whole cache",
                "architecture_manual",
            ))
        }
        "invlpg" => {
            let (target, basis) = port_target(&insn);
            return Some(Channel {
                address: Some(address),
                text: insn.text.clone(),
                mnemonic: mnemonic.to_string(),
                category: "cache_or_tlb",
                direction: "write",
                target: Some(target),
                target_description: Some("invalidates one translation-table entry".to_string()),
                target_basis: basis,
            });
        }
        "mfence" | "lfence" | "sfence" => {
            return Some(static_channel(
                "memory_barrier",
                "control",
                None,
                "serializes memory operations across the barrier",
                "not_applicable",
            ))
        }
        "hlt" => {
            return Some(static_channel(
                "power_or_wait",
                "control",
                None,
                "halts the processor until the next interrupt",
                "not_applicable",
            ))
        }
        "rsm" => {
            return Some(static_channel(
                "privilege_or_trap",
                "control",
                Some("SMI"),
                "returns from system-management mode",
                "architecture_manual",
            ))
        }
        "syscall" | "sysret" | "iret" | "iretq" | "vmcall" | "vmlaunch" | "vmresume" | "vmmcall" => {
            return Some(static_channel(
                "privilege_or_trap",
                "control",
                None,
                "a privilege-level or mode control transfer",
                "not_applicable",
            ))
        }
        "in" | "ins" | "insb" | "insd" => {
            let (target, basis) = port_target(&insn);
            return Some(Channel {
                address: Some(address),
                text: insn.text.clone(),
                mnemonic: mnemonic.to_string(),
                category: "port_io",
                direction: "read",
                target: Some(target),
                target_description: Some("an I/O port read".to_string()),
                target_basis: basis,
            });
        }
        "out" | "outs" | "outsb" | "outsd" => {
            let (target, basis) = port_target(&insn);
            return Some(Channel {
                address: Some(address),
                text: insn.text.clone(),
                mnemonic: mnemonic.to_string(),
                category: "port_io",
                direction: "write",
                target: Some(target),
                target_description: Some("an I/O port write".to_string()),
                target_basis: basis,
            });
        }
        "lgdt" | "lidt" | "ltr" => {
            let target = match mnemonic {
                "lgdt" => "GDTR",
                "lidt" => "IDTR",
                _ => "TR",
            };
            return Some(static_channel(
                "system_register",
                "write",
                Some(target),
                "loads a descriptor-table register",
                "architecture_manual",
            ));
        }
        _ => {}
    }

    // mov with a control or debug register operand.
    if mnemonic == "mov" {
        let dest_reg = cr_dr_register(first);
        let source_reg = cr_dr_register(second);
        if let Some(name) = dest_reg {
            return Some(Channel {
                address: Some(address),
                text: insn.text.clone(),
                mnemonic: mnemonic.to_string(),
                category: "system_register",
                direction: "write",
                target: Some(name),
                target_description: Some("writes a control or debug register".to_string()),
                target_basis: "architecture_manual",
            });
        }
        if let Some(name) = source_reg {
            return Some(Channel {
                address: Some(address),
                text: insn.text.clone(),
                mnemonic: mnemonic.to_string(),
                category: "system_register",
                direction: "read",
                target: Some(name),
                target_description: Some("reads a control or debug register".to_string()),
                target_basis: "architecture_manual",
            });
        }
    }
    None
}

fn cr_dr_register(text: &str) -> Option<String> {
    let cleaned = text.trim().trim_start_matches('%');
    let bytes = cleaned.as_bytes();
    if bytes.len() < 3 {
        return None;
    }
    let kind = bytes[0];
    if kind != b'c' && kind != b'C' && kind != b'd' && kind != b'D' {
        return None;
    }
    let digits: String = cleaned[1..].chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() || digits.len() > 2 {
        return None;
    }
    Some(format!("{}{digits}", kind.to_ascii_uppercase()))
}

fn port_target(insn: &x86_decode::Insn) -> (String, &'static str) {
    // The port arrives either as an immediate operand or from DX.
    for operand in &insn.operands {
        if operand.kind == OperandKind::Immediate {
            if let Some(component) = operand.components.iter().find(|c| c.kind == "immediate") {
                if let Some(value) = &component.value {
                    return (value.clone(), "immediate_constant");
                }
            }
        }
    }
    for operand in &insn.operands {
        if operand.raw.to_uppercase().contains("DX") {
            return ("DX".to_string(), "unresolved_register");
        }
    }
    ("the I/O port".to_string(), "unresolved_operand")
}

// ----------------------------------------------------------------------
// arm64 classification, ported from the upstream ARM classifier family.
// ----------------------------------------------------------------------

fn classify_arm64(insn: &crate::a64_decode::Insn, address: u64) -> Option<Channel> {
    let mnemonic = insn.mnemonic.as_str();
    let first_operand = insn.operands.first().map(|op| op.raw.clone());
    let second_operand = insn.operands.get(1).map(|op| op.raw.clone());

    let channel = |category: &'static str,
                  direction: &'static str,
                  target: Option<String>,
                  description: &str,
                  basis: &'static str| Channel {
        address: Some(address),
        text: insn.text.clone(),
        mnemonic: mnemonic.to_string(),
        category,
        direction,
        target,
        target_description: Some(description.to_string()),
        target_basis: basis,
    };

    match mnemonic {
        "mrs" => {
            let target = second_operand.clone().or_else(|| first_operand.clone());
            let (target, basis) = match target {
                Some(name) => {
                    let basis = sysreg_basis(&name);
                    (Some(name), basis)
                }
                None => (None, "unresolved_operand"),
            };
            return Some(channel(
                "system_register",
                "read",
                target,
                "reads a system register into a general-purpose register",
                basis,
            ));
        }
        "msr" => {
            let target = first_operand.clone().or_else(|| second_operand.clone());
            let (target, basis) = match target {
                Some(name) => {
                    let basis = sysreg_basis(&name);
                    (Some(name), basis)
                }
                None => (None, "unresolved_operand"),
            };
            return Some(channel(
                "system_register",
                "write",
                target,
                "writes a general-purpose register into a system register",
                basis,
            ));
        }
        "isb" | "dsb" | "dmb" => {
            return Some(channel(
                "memory_barrier",
                "control",
                None,
                "a data or instruction barrier",
                "not_applicable",
            ))
        }
        "svc" | "hvc" | "smc" | "brk" => {
            return Some(channel(
                "privilege_or_trap",
                "control",
                None,
                "an exception-generating instruction",
                "not_applicable",
            ))
        }
        "eret" => {
            return Some(channel(
                "privilege_or_trap",
                "control",
                None,
                "returns from an exception",
                "not_applicable",
            ))
        }
        "wfi" | "wfe" => {
            return Some(channel(
                "power_or_wait",
                "control",
                None,
                "waits for an event or interrupt",
                "not_applicable",
            ))
        }
        "ic" | "dc" => {
            return Some(channel(
                "cache_or_tlb",
                "control",
                None,
                "an instruction or data cache maintenance operation",
                "not_applicable",
            ))
        }
        _ => {}
    }
    if mnemonic.starts_with("tlbi") {
        return Some(channel(
            "cache_or_tlb",
            "control",
            None,
            "an instruction or data translation invalidation",
            "not_applicable",
        ));
    }
    None
}

/// A named architectural register is an architecture-manual target; the
/// decoder's S3_0_C13_C0_2 style fallback names a numeric encoding.
fn sysreg_basis(name: &str) -> &'static str {
    let bytes = name.as_bytes();
    if bytes.len() > 1 && bytes[0] == b'S' && bytes[1].is_ascii_digit() {
        "numeric_encoding"
    } else {
        "architecture_manual"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_instructions_classifies_port_io_and_barriers_in_elf64_fixture() {
        let dir = crate::root_hygiene::test_fixture_root("c81-hw-insns");
        let elf_path = dir.join("hw_probe.elf");
        // in al, 0x60; out 0x80, al; mfence; cpuid; ret
        let code = [0xe4, 0x60, 0xe6, 0x80, 0x0f, 0xae, 0xf0, 0x0f, 0xa2, 0xc3];
        std::fs::write(&elf_path, super::super::search_instructions::build_test_elf64_x86_64(&code))
            .expect("write elf");

        let out = super::super::call(
            "inspect_procedure_hardware_instructions",
            &obj(vec![
                ("path", s(elf_path.to_str().unwrap())),
                ("procedure", s("0x401000")),
                ("hardware_architecture", s("x86_64")),
            ]),
        )
        .expect("hardware_instructions");

        assert_eq!(out.get("hardware_architecture").unwrap().text().unwrap(), "x86_64");
        let channels = out.get("channels").unwrap().array().unwrap();
        assert!(channels.len() >= 3, "expected at least 3 hardware channels, got {}", channels.len());
        assert!(channels
            .iter()
            .any(|c| c.get("category").unwrap().text().unwrap() == "port_io"));
        assert!(channels
            .iter()
            .any(|c| c.get("category").unwrap().text().unwrap() == "memory_barrier"));
    }
}