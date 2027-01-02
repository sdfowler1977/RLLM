//! Firmware MMIO peripheral register access recovery.
//!
//! Ports the observable contract of:
//! - `src/domain/firmware/firmwareMmio.ts`
//! - `src/domain/firmware/firmwareLiteralPoolRegions.ts`
//! - `src/domain/firmware/firmwareLiteralPoolScanner.ts`
//! - `src/domain/firmware/firmwareMmioSynthesisParser.ts`
//! - `src/firmware/mmio/FirmwareMmioProvider.ts`
//!
//! Supports literal-pool architectures (`arm-thumb`, `arm-a32`, `xtensa`) and
//! split-immediate architectures (`riscv32`, `riscv64`, `mips32le`, `mips32be`,
//! `ppc32be`, `arm64`), optional CMSIS-SVD XML peripheral/register attribution,
//! region classification, and peripheral grouping.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use crate::plist::sha256;
use crate::Json;

use super::{flag, hex_addr, n_u64, null, obj, opt_bool, opt_i64, opt_text, require_text, s, strings};

const MAX_MMIO_FILE_BYTES: i64 = 64 * 1024 * 1024;
const DEFAULT_MMIO_FILE_BYTES: i64 = 32 * 1024 * 1024;
const MAX_MMIO_SCAN_BYTES: i64 = 16 * 1024 * 1024;
const DEFAULT_MMIO_WINDOW_INSTRUCTIONS: i64 = 16;
const MAX_MMIO_WINDOW_INSTRUCTIONS: i64 = 64;
const DEFAULT_MMIO_REPRESENTATION_BYTES: i64 = 16 * 1024 * 1024;
const MAX_MMIO_REPRESENTATION_BYTES: i64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Arch {
    ArmThumb,
    ArmA32,
    Xtensa,
    Riscv32,
    Riscv64,
    Mips32Le,
    Mips32Be,
    Ppc32Be,
    Arm64,
}

impl Arch {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "arm-thumb" => Ok(Self::ArmThumb),
            "arm-a32" => Ok(Self::ArmA32),
            "xtensa" => Ok(Self::Xtensa),
            "riscv32" => Ok(Self::Riscv32),
            "riscv64" => Ok(Self::Riscv64),
            "mips32le" => Ok(Self::Mips32Le),
            "mips32be" => Ok(Self::Mips32Be),
            "ppc32be" => Ok(Self::Ppc32Be),
            "arm64" => Ok(Self::Arm64),
            other => Err(format!("unsupported architecture: {other}")),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::ArmThumb => "arm-thumb",
            Self::ArmA32 => "arm-a32",
            Self::Xtensa => "xtensa",
            Self::Riscv32 => "riscv32",
            Self::Riscv64 => "riscv64",
            Self::Mips32Le => "mips32le",
            Self::Mips32Be => "mips32be",
            Self::Ppc32Be => "ppc32be",
            Self::Arm64 => "arm64",
        }
    }

    fn is_literal_pool(self) -> bool {
        matches!(self, Self::ArmThumb | Self::ArmA32 | Self::Xtensa)
    }

    fn is_64bit(self) -> bool {
        matches!(self, Self::Riscv64 | Self::Arm64)
    }

    fn min_align(self) -> usize {
        match self {
            Self::ArmThumb | Self::Riscv32 | Self::Riscv64 => 2,
            Self::Xtensa => 1,
            Self::ArmA32 | Self::Mips32Le | Self::Mips32Be | Self::Ppc32Be | Self::Arm64 => 4,
        }
    }
}

pub fn run(args: &Json) -> super::Out {
    let path = require_text(args, "path")?;
    let arch_raw = require_text(args, "architecture")?;
    let arch = Arch::parse(&arch_raw)?;
    let base_raw = require_text(args, "base_address")?;
    let base_address = parse_hex_u64(&base_raw)?;
    if !arch.is_64bit() && base_address > u32::MAX as u64 {
        return Err(format!(
            "base_address ({base_raw}) exceeds 32-bit address space for {}",
            arch.as_str()
        ));
    }

    let scan_offset = opt_i64(args, "scan_offset", 0, 0, MAX_MMIO_FILE_BYTES)? as usize;
    let max_scan_bytes =
        opt_i64(args, "max_scan_bytes", MAX_MMIO_SCAN_BYTES, 4, MAX_MMIO_SCAN_BYTES)? as usize;
    let max_window = opt_i64(
        args,
        "max_window_instructions",
        DEFAULT_MMIO_WINDOW_INSTRUCTIONS,
        1,
        MAX_MMIO_WINDOW_INSTRUCTIONS,
    )? as usize;
    let mmio_only = opt_bool(args, "mmio_only", true)?;
    let _max_rep = opt_i64(
        args,
        "max_representation_bytes",
        DEFAULT_MMIO_REPRESENTATION_BYTES,
        4096,
        MAX_MMIO_REPRESENTATION_BYTES,
    )?;
    let max_file_bytes = opt_i64(
        args,
        "max_file_bytes",
        DEFAULT_MMIO_FILE_BYTES,
        4,
        MAX_MMIO_FILE_BYTES,
    )? as usize;
    let svd_xml = opt_text(args, "svd_xml")?;
    if let Some(detail) = opt_text(args, "detail")? {
        if detail != "complete" && detail != "summary" {
            return Err(format!("detail must be \"complete\" or \"summary\", got \"{detail}\""));
        }
    }

    let align = arch.min_align();
    if scan_offset % align != 0 {
        return Err(format!(
            "scan_offset ({scan_offset}) must be {align}-byte aligned for {}",
            arch.as_str()
        ));
    }

    let svd_peripherals = match &svd_xml {
        Some(xml) => parse_svd_peripherals(xml)?,
        None => Vec::new(),
    };

    let meta = fs::metadata(&path).map_err(|e| format!("cannot stat {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    let file_len = meta.len() as usize;
    if file_len > max_file_bytes {
        return Err(format!(
            "{path} is {file_len} bytes, exceeding max_file_bytes ({max_file_bytes})"
        ));
    }
    if scan_offset >= file_len || file_len - scan_offset < align {
        return Err(format!(
            "scan_offset ({scan_offset}) leaves fewer than {align} bytes in {file_len}-byte file"
        ));
    }

    let bytes = fs::read(&path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let digest = sha256(&bytes);

    let scan_end = (scan_offset + max_scan_bytes).min(bytes.len());
    let available_from_offset = bytes.len() - scan_offset;

    let (raw_accesses, decoder_json) = if arch.is_literal_pool() {
        scan_literal_pool(&bytes, arch, base_address, scan_offset, scan_end)
    } else {
        scan_split_immediate(&bytes, arch, base_address, scan_offset, scan_end, max_window)
    };

    let image_start = base_address;
    let image_end = base_address.saturating_add(bytes.len() as u64);

    let mut matched_svd_count = 0usize;
    let mut exact_reg_match_count = 0usize;
    let mut candidate_accesses = 0usize;
    let mut mmio_accesses = 0usize;
    let mut loads = 0usize;
    let mut stores = 0usize;
    let mut materializations = 0usize;

    let mut emitted_accesses: Vec<ClassifiedAccess> = Vec::new();
    let mut anomalies: Vec<String> = Vec::new();

    for acc in raw_accesses {
        candidate_accesses += 1;
        let phys = mips_physical_address(arch, acc.address);
        let lookup_addr = phys.unwrap_or(acc.address);

        let svd_matches: Vec<&SvdPeripheral> = svd_peripherals
            .iter()
            .filter(|p| p.contains(lookup_addr) || p.contains(acc.address))
            .collect();

        let (svd_periph_name, svd_periph_base, svd_reg_offset, svd_reg_name, has_svd) =
            if svd_matches.len() == 1 {
                let p = svd_matches[0];
                let effective = if p.contains(acc.address) {
                    acc.address
                } else {
                    lookup_addr
                };
                let rel = effective.saturating_sub(p.base_address);
                let reg_name = p
                    .registers
                    .iter()
                    .find(|r| r.offset == rel)
                    .map(|r| r.name.clone());
                matched_svd_count += 1;
                if reg_name.is_some() {
                    exact_reg_match_count += 1;
                }
                (
                    Some(p.name.clone()),
                    Some(p.base_address),
                    Some(rel),
                    reg_name,
                    true,
                )
            } else if svd_matches.len() > 1 {
                let names: Vec<&str> = svd_matches.iter().take(8).map(|p| p.name.as_str()).collect();
                anomalies.push(format!(
                    "Address {} matches {} CMSIS-SVD peripherals ({}); peripheral_name and register_name remain null.",
                    hex_addr(acc.address),
                    svd_matches.len(),
                    names.join(", ")
                ));
                (None, None, None, None, true)
            } else {
                (None, None, None, None, false)
            };

        let (region_kind, arch_block) =
            classify_region(arch, acc.address, has_svd, image_start, image_end);
        let is_mmio = is_mmio_region_kind(region_kind);
        if is_mmio {
            mmio_accesses += 1;
        }
        if mmio_only && !is_mmio {
            continue;
        }

        match acc.access_kind {
            "load" => loads += 1,
            "store" => stores += 1,
            _ => materializations += 1,
        }

        emitted_accesses.push(ClassifiedAccess {
            raw: acc,
            physical_address: phys,
            region_kind,
            architectural_block: arch_block,
            peripheral_name: svd_periph_name,
            peripheral_base: svd_periph_base,
            register_offset: svd_reg_offset,
            register_name: svd_reg_name,
            svd_matched: has_svd,
        });
    }

    let peripheral_groups = build_peripheral_groups(&emitted_accesses);
    let accesses_json: Vec<Json> = emitted_accesses.iter().map(ClassifiedAccess::to_json).collect();

    let cov_status = if scan_end < bytes.len() {
        "partial"
    } else {
        "complete"
    };
    let limitations = vec![
        "Linear instruction scan without full control-flow or symbolic execution; dynamically computed peripheral bases or indirect jumps may be missed.".to_string(),
        "Register attribution without svd_xml relies on architectural address-map conventions (Cortex-M PPB/peripherals, MIPS KSEG1, RISC-V/ESP/ARM64 standard windows).".to_string(),
    ];

    Ok(obj(vec![
        (
            "artifact",
            obj(vec![
                ("path", s(&path)),
                ("sha256", s(&digest)),
                ("bytes", n_u64(bytes.len() as u64)),
            ]),
        ),
        ("architecture", s(arch.as_str())),
        ("base_address", s(&hex_addr(base_address))),
        ("mmio_only", flag(mmio_only)),
        (
            "scan_range",
            obj(vec![
                ("start", n_u64(scan_offset as u64)),
                ("end", n_u64(scan_end as u64)),
            ]),
        ),
        (
            "coverage",
            obj(vec![
                ("status", s(cov_status)),
                (
                    "available_from_offset_bytes",
                    n_u64(available_from_offset as u64),
                ),
            ]),
        ),
        ("decoder", decoder_json),
        (
            "counts",
            obj(vec![
                ("candidate_accesses", n_u64(candidate_accesses as u64)),
                ("mmio_accesses", n_u64(mmio_accesses as u64)),
                ("loads", n_u64(loads as u64)),
                ("stores", n_u64(stores as u64)),
                ("address_materializations", n_u64(materializations as u64)),
            ]),
        ),
        (
            "svd_profile",
            obj(vec![
                ("supplied", flag(svd_xml.is_some())),
                ("peripheral_count", n_u64(svd_peripherals.len() as u64)),
                ("matched_access_count", n_u64(matched_svd_count as u64)),
                (
                    "exact_register_match_count",
                    n_u64(exact_reg_match_count as u64),
                ),
            ]),
        ),
        ("accesses", Json::Arr(accesses_json)),
        ("peripheral_groups", Json::Arr(peripheral_groups)),
        ("anomalies", strings(&anomalies)),
        ("limitations", strings(&limitations)),
    ]))
}

fn parse_hex_u64(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| format!("base_address must be a 0x hex string, got \"{raw}\""))?;
    if hex.is_empty() || hex.len() > 16 {
        return Err(format!("invalid hex address \"{raw}\""));
    }
    u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex address \"{raw}\""))
}

fn u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u32_be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

enum AccessSource {
    LiteralPool {
        disassembly: String,
        pool_offset: usize,
        pool_address: u64,
    },
    SplitImmediate {
        pattern: String,
        high_offset: usize,
        high_address: u64,
        high_mnemonic: String,
    },
}

struct RawAccess {
    instruction_offset: usize,
    instruction_address: u64,
    mnemonic: String,
    address_register: String,
    access_kind: &'static str,
    access_width_bytes: Option<u64>,
    address: u64,
    source: AccessSource,
}

struct ClassifiedAccess {
    raw: RawAccess,
    physical_address: Option<u64>,
    region_kind: &'static str,
    architectural_block: Option<&'static str>,
    peripheral_name: Option<String>,
    peripheral_base: Option<u64>,
    register_offset: Option<u64>,
    register_name: Option<String>,
    svd_matched: bool,
}

impl ClassifiedAccess {
    fn to_json(&self) -> Json {
        let source_json = match &self.raw.source {
            AccessSource::LiteralPool {
                disassembly,
                pool_offset,
                pool_address,
            } => obj(vec![
                ("disassembly", s(disassembly)),
                ("pool_offset", n_u64(*pool_offset as u64)),
                ("pool_address", s(&hex_addr(*pool_address))),
            ]),
            AccessSource::SplitImmediate {
                pattern,
                high_offset,
                high_address,
                high_mnemonic,
            } => obj(vec![
                ("pattern", s(pattern)),
                ("high_offset", n_u64(*high_offset as u64)),
                ("high_address", s(&hex_addr(*high_address))),
                ("high_mnemonic", s(high_mnemonic)),
            ]),
        };

        obj(vec![
            (
                "instruction_offset",
                n_u64(self.raw.instruction_offset as u64),
            ),
            (
                "instruction_address",
                s(&hex_addr(self.raw.instruction_address)),
            ),
            ("mnemonic", s(&self.raw.mnemonic)),
            ("address_register", s(&self.raw.address_register)),
            ("access_kind", s(self.raw.access_kind)),
            (
                "access_width_bytes",
                self.raw.access_width_bytes.map(n_u64).unwrap_or_else(null),
            ),
            ("address", s(&hex_addr(self.raw.address))),
            (
                "physical_address",
                self.physical_address
                    .map(|v| s(&hex_addr(v)))
                    .unwrap_or_else(null),
            ),
            ("region_kind", s(self.region_kind)),
            (
                "architectural_block",
                self.architectural_block.map(s).unwrap_or_else(null),
            ),
            (
                "peripheral_name",
                self.peripheral_name
                    .as_deref()
                    .map(s)
                    .unwrap_or_else(null),
            ),
            (
                "peripheral_base",
                self.peripheral_base
                    .map(|v| s(&hex_addr(v)))
                    .unwrap_or_else(null),
            ),
            (
                "register_offset",
                self.register_offset
                    .map(|v| s(&hex_addr(v)))
                    .unwrap_or_else(null),
            ),
            (
                "register_name",
                self.register_name.as_deref().map(s).unwrap_or_else(null),
            ),
            ("source", source_json),
        ])
    }
}

// ---------------------------------------------------------------------------
// Literal-pool decoders (ARM Thumb, ARM A32, Xtensa)
// ---------------------------------------------------------------------------

fn scan_literal_pool(
    bytes: &[u8],
    arch: Arch,
    base: u64,
    scan_offset: usize,
    scan_end: usize,
) -> (Vec<RawAccess>, Json) {
    let mut accesses = Vec::new();
    let mut resolved_loads = 0u64;
    let mut pool_slots: BTreeSet<usize> = BTreeSet::new();
    let mut out_of_image = 0u64;
    let mut suppressed_overlaps = 0u64;

    match arch {
        Arch::ArmThumb => {
            // Track active loaded register -> (const_val, pool_offset, pool_addr, disasm, remaining_steps)
            let mut reg_val: [Option<(u32, usize, u64, String, usize)>; 16] = Default::default();
            let mut off = scan_offset;
            while off + 2 <= scan_end {
                if pool_slots.contains(&off) || (off >= 2 && pool_slots.contains(&(off - 2))) {
                    suppressed_overlaps += 1;
                    off += 2;
                    continue;
                }
                let hw1 = u16_le(bytes, off);
                let pc = base + off as u64;
                let is_thumb32 = matches!(hw1 >> 11, 0b11101 | 0b11110 | 0b11111);

                // Decay active registers
                for slot in reg_val.iter_mut() {
                    if let Some((_, _, _, _, rem)) = slot {
                        if *rem == 0 {
                            *slot = None;
                        } else {
                            *rem -= 1;
                        }
                    }
                }

                if !is_thumb32 {
                    // 16-bit Thumb LDR Rt, [PC, #imm8*4]: 0100 1 Rt[2:0] imm8
                    if (hw1 & 0xf800) == 0x4800 {
                        let rt = ((hw1 >> 8) & 0x7) as usize;
                        let imm = ((hw1 & 0xff) as usize) * 4;
                        let target_addr = ((pc + 4) & !3) + imm as u64;
                        let pool_off = (target_addr.wrapping_sub(base)) as usize;
                        if pool_off + 4 <= bytes.len() {
                            let val = u32_le(bytes, pool_off);
                            resolved_loads += 1;
                            pool_slots.insert(pool_off);
                            let disasm = format!("ldr r{rt}, [pc, #0x{imm:x}] ; =0x{val:08x}");
                            reg_val[rt] = Some((val, pool_off, target_addr, disasm.clone(), 8));
                            accesses.push(RawAccess {
                                instruction_offset: off,
                                instruction_address: pc,
                                mnemonic: "ldr".to_string(),
                                address_register: format!("r{rt}"),
                                access_kind: "address_materialization",
                                access_width_bytes: Some(4),
                                address: val as u64,
                                source: AccessSource::LiteralPool {
                                    disassembly: disasm,
                                    pool_offset: pool_off,
                                    pool_address: target_addr,
                                },
                            });
                        } else {
                            out_of_image += 1;
                        }
                    } else if (hw1 & 0xe000) == 0x6000 {
                        // 16-bit LDR/STR Rt, [Rn, #imm5*4] (0110 L imm5 Rn Rt)
                        // and LDRB/STRB Rt, [Rn, #imm5] (0111 L imm5 Rn Rt)
                        let is_byte = (hw1 & 0x1000) != 0;
                        let is_load = (hw1 & 0x0800) != 0;
                        let imm5 = ((hw1 >> 6) & 0x1f) as u32;
                        let rn = ((hw1 >> 3) & 0x7) as usize;
                        let rt = (hw1 & 0x7) as usize;
                        let byte_off = if is_byte { imm5 } else { imm5 * 4 };
                        if let Some((base_val, pool_off, pool_addr, _, _)) = reg_val[rn].clone() {
                            let eff = base_val.wrapping_add(byte_off) as u64;
                            let mnem = match (is_load, is_byte) {
                                (true, false) => "ldr",
                                (false, false) => "str",
                                (true, true) => "ldrb",
                                (false, true) => "strb",
                            };
                            accesses.push(RawAccess {
                                instruction_offset: off,
                                instruction_address: pc,
                                mnemonic: mnem.to_string(),
                                address_register: format!("r{rn}"),
                                access_kind: if is_load { "load" } else { "store" },
                                access_width_bytes: Some(if is_byte { 1 } else { 4 }),
                                address: eff,
                                source: AccessSource::LiteralPool {
                                    disassembly: format!("{mnem} r{rt}, [r{rn}, #0x{byte_off:x}]"),
                                    pool_offset: pool_off,
                                    pool_address: pool_addr,
                                },
                            });
                        }
                        if is_load && rt != rn {
                            reg_val[rt] = None;
                        }
                    } else if (hw1 & 0xf000) == 0x8000 {
                        // 16-bit LDRH/STRH Rt, [Rn, #imm5*2]
                        let is_load = (hw1 & 0x0800) != 0;
                        let imm5 = ((hw1 >> 6) & 0x1f) as u32 * 2;
                        let rn = ((hw1 >> 3) & 0x7) as usize;
                        let rt = (hw1 & 0x7) as usize;
                        if let Some((base_val, pool_off, pool_addr, _, _)) = reg_val[rn].clone() {
                            let eff = base_val.wrapping_add(imm5) as u64;
                            let mnem = if is_load { "ldrh" } else { "strh" };
                            accesses.push(RawAccess {
                                instruction_offset: off,
                                instruction_address: pc,
                                mnemonic: mnem.to_string(),
                                address_register: format!("r{rn}"),
                                access_kind: if is_load { "load" } else { "store" },
                                access_width_bytes: Some(2),
                                address: eff,
                                source: AccessSource::LiteralPool {
                                    disassembly: format!("{mnem} r{rt}, [r{rn}, #0x{imm5:x}]"),
                                    pool_offset: pool_off,
                                    pool_address: pool_addr,
                                },
                            });
                        }
                        if is_load && rt != rn {
                            reg_val[rt] = None;
                        }
                    }
                    off += 2;
                } else if off + 4 <= scan_end {
                    let hw2 = u16_le(bytes, off + 2);
                    // Thumb-2 LDR.W Rt, [PC, #+/-imm12]: 1111 1000 U101 1111 | Rt[15:12] imm12
                    if (hw1 & 0xff7f) == 0xf85f {
                        let add = (hw1 & 0x0080) != 0;
                        let rt = ((hw2 >> 12) & 0xf) as usize;
                        let imm12 = (hw2 & 0x0fff) as u64;
                        let aligned_pc = (pc + 4) & !3;
                        let target_addr = if add {
                            aligned_pc.wrapping_add(imm12)
                        } else {
                            aligned_pc.wrapping_sub(imm12)
                        };
                        if target_addr >= base {
                            let pool_off = (target_addr - base) as usize;
                            if pool_off + 4 <= bytes.len() {
                                let val = u32_le(bytes, pool_off);
                                resolved_loads += 1;
                                pool_slots.insert(pool_off);
                                let disasm =
                                    format!("ldr.w r{rt}, [pc, #{}0x{imm12:x}] ; =0x{val:08x}", if add { "" } else { "-" });
                                reg_val[rt] = Some((val, pool_off, target_addr, disasm.clone(), 8));
                                accesses.push(RawAccess {
                                    instruction_offset: off,
                                    instruction_address: pc,
                                    mnemonic: "ldr.w".to_string(),
                                    address_register: format!("r{rt}"),
                                    access_kind: "address_materialization",
                                    access_width_bytes: Some(4),
                                    address: val as u64,
                                    source: AccessSource::LiteralPool {
                                        disassembly: disasm,
                                        pool_offset: pool_off,
                                        pool_address: target_addr,
                                    },
                                });
                            } else {
                                out_of_image += 1;
                            }
                        } else {
                            out_of_image += 1;
                        }
                    }
                    off += 4;
                } else {
                    break;
                }
            }
        }
        Arch::ArmA32 => {
            let mut reg_val: [Option<(u32, usize, u64, usize)>; 16] = Default::default();
            let mut off = scan_offset;
            while off + 4 <= scan_end {
                if pool_slots.contains(&off) {
                    suppressed_overlaps += 1;
                    off += 4;
                    continue;
                }
                for slot in reg_val.iter_mut() {
                    if let Some((_, _, _, rem)) = slot {
                        if *rem == 0 {
                            *slot = None;
                        } else {
                            *rem -= 1;
                        }
                    }
                }
                let word = u32_le(bytes, off);
                let pc = base + off as u64;
                // LDR Rt, [PC, #+/-imm12]
                if (word & 0x0f7f_0000) == 0x051f_0000 {
                    let add = (word & 0x0080_0000) != 0;
                    let rt = ((word >> 12) & 0xf) as usize;
                    let imm12 = (word & 0x0fff) as u64;
                    let target_addr = if add {
                        (pc + 8).wrapping_add(imm12)
                    } else {
                        (pc + 8).wrapping_sub(imm12)
                    };
                    if target_addr >= base && ((target_addr - base) as usize) + 4 <= bytes.len() {
                        let pool_off = (target_addr - base) as usize;
                        let val = u32_le(bytes, pool_off);
                        resolved_loads += 1;
                        pool_slots.insert(pool_off);
                        reg_val[rt] = Some((val, pool_off, target_addr, 8));
                        accesses.push(RawAccess {
                            instruction_offset: off,
                            instruction_address: pc,
                            mnemonic: "ldr".to_string(),
                            address_register: format!("r{rt}"),
                            access_kind: "address_materialization",
                            access_width_bytes: Some(4),
                            address: val as u64,
                            source: AccessSource::LiteralPool {
                                disassembly: format!(
                                    "ldr r{rt}, [pc, #{}0x{imm12:x}] ; =0x{val:08x}",
                                    if add { "" } else { "-" }
                                ),
                                pool_offset: pool_off,
                                pool_address: target_addr,
                            },
                        });
                    } else {
                        out_of_image += 1;
                    }
                } else if (word & 0x0e00_0000) == 0x0400_0000 && (word & 0x0200_0000) == 0 {
                    // Immediate offset LDR/STR Rt, [Rn, #+/-imm12]
                    let is_load = (word & 0x0010_0000) != 0;
                    let is_byte = (word & 0x0040_0000) != 0;
                    let add = (word & 0x0080_0000) != 0;
                    let rn = ((word >> 16) & 0xf) as usize;
                    let rt = ((word >> 12) & 0xf) as usize;
                    let imm12 = word & 0x0fff;
                    if rn != 15 {
                        if let Some((base_val, pool_off, pool_addr, _)) = reg_val[rn] {
                            let eff = if add {
                                base_val.wrapping_add(imm12)
                            } else {
                                base_val.wrapping_sub(imm12)
                            } as u64;
                            let mnem = match (is_load, is_byte) {
                                (true, false) => "ldr",
                                (false, false) => "str",
                                (true, true) => "ldrb",
                                (false, true) => "strb",
                            };
                            accesses.push(RawAccess {
                                instruction_offset: off,
                                instruction_address: pc,
                                mnemonic: mnem.to_string(),
                                address_register: format!("r{rn}"),
                                access_kind: if is_load { "load" } else { "store" },
                                access_width_bytes: Some(if is_byte { 1 } else { 4 }),
                                address: eff,
                                source: AccessSource::LiteralPool {
                                    disassembly: format!("{mnem} r{rt}, [r{rn}, #0x{imm12:x}]"),
                                    pool_offset: pool_off,
                                    pool_address: pool_addr,
                                },
                            });
                        }
                    }
                }
                off += 4;
            }
        }
        Arch::Xtensa => {
            let mut off = scan_offset;
            while off + 3 <= scan_end {
                let b0 = bytes[off];
                let pc = base + off as u64;
                // Xtensa 24-bit L32R: op0 = 0x1 (low nibble == 1)
                if (b0 & 0x0f) == 0x01 {
                    let rt = (b0 >> 4) & 0x0f;
                    let imm16 = u16_le(bytes, off + 1) as u64;
                    let delta = (0x1_0000u64 - imm16) * 4;
                    let aligned = (pc + 3) & !3;
                    if aligned >= delta {
                        let target_addr = aligned - delta;
                        if target_addr >= base
                            && ((target_addr - base) as usize) + 4 <= bytes.len()
                        {
                            let pool_off = (target_addr - base) as usize;
                            let val = u32_le(bytes, pool_off);
                            resolved_loads += 1;
                            pool_slots.insert(pool_off);
                            accesses.push(RawAccess {
                                instruction_offset: off,
                                instruction_address: pc,
                                mnemonic: "l32r".to_string(),
                                address_register: format!("a{rt}"),
                                access_kind: "address_materialization",
                                access_width_bytes: Some(4),
                                address: val as u64,
                                source: AccessSource::LiteralPool {
                                    disassembly: format!("l32r a{rt}, 0x{target_addr:x} ; =0x{val:08x}"),
                                    pool_offset: pool_off,
                                    pool_address: target_addr,
                                },
                            });
                        } else {
                            out_of_image += 1;
                        }
                    } else {
                        out_of_image += 1;
                    }
                    off += 3;
                } else if (b0 & 0x08) != 0 && off + 2 <= scan_end {
                    // Narrow 16-bit instruction
                    off += 2;
                } else {
                    off += 3;
                }
            }
        }
        _ => {}
    }

    let decoder = obj(vec![
        ("kind", s("literal_pool")),
        ("resolved_pool_loads", n_u64(resolved_loads)),
        ("distinct_pool_slots", n_u64(pool_slots.len() as u64)),
        ("out_of_image_pool_targets", n_u64(out_of_image)),
        ("suppressed_pool_slot_overlaps", n_u64(suppressed_overlaps)),
    ]);
    (accesses, decoder)
}

// ---------------------------------------------------------------------------
// Split-immediate decoders (RISC-V, MIPS, PowerPC, ARM64)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct HighProd {
    value: u64,
    high_offset: usize,
    high_address: u64,
    high_mnemonic: &'static str,
    steps_left: usize,
}

fn sign_extend(val: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((val << shift) as i64) >> shift
}

fn scan_split_immediate(
    bytes: &[u8],
    arch: Arch,
    base: u64,
    scan_offset: usize,
    scan_end: usize,
    max_window: usize,
) -> (Vec<RawAccess>, Json) {
    let mut accesses = Vec::new();
    let mut decoded_instructions = 0u64;
    let mut regs: [Option<HighProd>; 32] = Default::default();

    let decay = |regs: &mut [Option<HighProd>; 32]| {
        for r in regs.iter_mut() {
            if let Some(p) = r {
                if p.steps_left == 0 {
                    *r = None;
                } else {
                    p.steps_left -= 1;
                }
            }
        }
    };

    match arch {
        Arch::Riscv32 | Arch::Riscv64 => {
            let mask64 = arch == Arch::Riscv64;
            let mut off = scan_offset;
            while off + 2 <= scan_end {
                let hw = u16_le(bytes, off);
                if (hw & 0x3) != 0x3 {
                    // 16-bit compressed instruction
                    decoded_instructions += 1;
                    decay(&mut regs);
                    off += 2;
                    continue;
                }
                if off + 4 > scan_end {
                    break;
                }
                let word = u32_le(bytes, off);
                let pc = base + off as u64;
                decoded_instructions += 1;
                decay(&mut regs);

                let opcode = word & 0x7f;
                let rd = ((word >> 7) & 0x1f) as usize;
                let funct3 = (word >> 12) & 0x7;
                let rs1 = ((word >> 15) & 0x1f) as usize;

                if opcode == 0x37 || opcode == 0x17 {
                    // LUI / AUIPC
                    let imm20 = (word & 0xffff_f000) as i32 as i64;
                    let val = if opcode == 0x37 {
                        if mask64 {
                            imm20 as u64
                        } else {
                            (imm20 as u32) as u64
                        }
                    } else {
                        let sum = (pc as i64).wrapping_add(imm20) as u64;
                        if mask64 { sum } else { sum & 0xffff_ffff }
                    };
                    if rd != 0 {
                        regs[rd] = Some(HighProd {
                            value: val,
                            high_offset: off,
                            high_address: pc,
                            high_mnemonic: if opcode == 0x37 { "lui" } else { "auipc" },
                            steps_left: max_window,
                        });
                    }
                } else if opcode == 0x03 {
                    // Load: LB/LH/LW/LD/LBU/LHU/LWU
                    if let Some(prod) = regs[rs1].clone() {
                        let imm12 = sign_extend((word >> 20) as u64, 12);
                        let eff = (prod.value as i64).wrapping_add(imm12) as u64;
                        let eff = if mask64 { eff } else { eff & 0xffff_ffff };
                        let (mnem, width) = match funct3 {
                            0 => ("lb", 1),
                            1 => ("lh", 2),
                            2 => ("lw", 4),
                            3 => ("ld", 8),
                            4 => ("lbu", 1),
                            5 => ("lhu", 2),
                            6 => ("lwu", 4),
                            _ => ("lw", 4),
                        };
                        accesses.push(RawAccess {
                            instruction_offset: off,
                            instruction_address: pc,
                            mnemonic: mnem.to_string(),
                            address_register: format!("x{rs1}"),
                            access_kind: "load",
                            access_width_bytes: Some(width),
                            address: eff,
                            source: AccessSource::SplitImmediate {
                                pattern: format!("{}+{mnem}", prod.high_mnemonic),
                                high_offset: prod.high_offset,
                                high_address: prod.high_address,
                                high_mnemonic: prod.high_mnemonic.to_string(),
                            },
                        });
                    }
                    if rd != 0 {
                        regs[rd] = None;
                    }
                } else if opcode == 0x23 {
                    // Store: SB/SH/SW/SD
                    if let Some(prod) = regs[rs1].clone() {
                        let imm_hi = ((word >> 25) & 0x7f) << 5;
                        let imm_lo = (word >> 7) & 0x1f;
                        let imm12 = sign_extend((imm_hi | imm_lo) as u64, 12);
                        let eff = (prod.value as i64).wrapping_add(imm12) as u64;
                        let eff = if mask64 { eff } else { eff & 0xffff_ffff };
                        let (mnem, width) = match funct3 {
                            0 => ("sb", 1),
                            1 => ("sh", 2),
                            2 => ("sw", 4),
                            3 => ("sd", 8),
                            _ => ("sw", 4),
                        };
                        accesses.push(RawAccess {
                            instruction_offset: off,
                            instruction_address: pc,
                            mnemonic: mnem.to_string(),
                            address_register: format!("x{rs1}"),
                            access_kind: "store",
                            access_width_bytes: Some(width),
                            address: eff,
                            source: AccessSource::SplitImmediate {
                                pattern: format!("{}+{mnem}", prod.high_mnemonic),
                                high_offset: prod.high_offset,
                                high_address: prod.high_address,
                                high_mnemonic: prod.high_mnemonic.to_string(),
                            },
                        });
                    }
                } else if opcode == 0x13 && (funct3 == 0 || funct3 == 6) {
                    // ADDI / ORI
                    if let Some(prod) = regs[rs1].clone() {
                        let imm12 = sign_extend((word >> 20) as u64, 12);
                        let eff = if funct3 == 0 {
                            (prod.value as i64).wrapping_add(imm12) as u64
                        } else {
                            prod.value | ((imm12 as u64) & 0xfff)
                        };
                        let eff = if mask64 { eff } else { eff & 0xffff_ffff };
                        let mnem = if funct3 == 0 { "addi" } else { "ori" };
                        accesses.push(RawAccess {
                            instruction_offset: off,
                            instruction_address: pc,
                            mnemonic: mnem.to_string(),
                            address_register: format!("x{rd}"),
                            access_kind: "address_materialization",
                            access_width_bytes: None,
                            address: eff,
                            source: AccessSource::SplitImmediate {
                                pattern: format!("{}+{mnem}", prod.high_mnemonic),
                                high_offset: prod.high_offset,
                                high_address: prod.high_address,
                                high_mnemonic: prod.high_mnemonic.to_string(),
                            },
                        });
                    }
                    if rd != 0 {
                        regs[rd] = None;
                    }
                }
                off += 4;
            }
        }
        Arch::Mips32Le | Arch::Mips32Be => {
            let le = arch == Arch::Mips32Le;
            let mut off = scan_offset;
            while off + 4 <= scan_end {
                let word = if le {
                    u32_le(bytes, off)
                } else {
                    u32_be(bytes, off)
                };
                let pc = base + off as u64;
                decoded_instructions += 1;
                decay(&mut regs);

                let op = (word >> 26) & 0x3f;
                let rs = ((word >> 21) & 0x1f) as usize;
                let rt = ((word >> 16) & 0x1f) as usize;
                let imm16 = (word & 0xffff) as u64;
                let simm16 = (word as i16) as i64;

                if op == 0x0f {
                    // LUI rt, imm16
                    if rt != 0 {
                        regs[rt] = Some(HighProd {
                            value: (imm16 << 16) & 0xffff_ffff,
                            high_offset: off,
                            high_address: pc,
                            high_mnemonic: "lui",
                            steps_left: max_window,
                        });
                    }
                } else if matches!(op, 0x20 | 0x21 | 0x23 | 0x24 | 0x25) {
                    // LB/LH/LW/LBU/LHU
                    if let Some(prod) = regs[rs].clone() {
                        let eff = ((prod.value as i64).wrapping_add(simm16) as u64) & 0xffff_ffff;
                        let (mnem, width) = match op {
                            0x20 => ("lb", 1),
                            0x21 => ("lh", 2),
                            0x23 => ("lw", 4),
                            0x24 => ("lbu", 1),
                            0x25 => ("lhu", 2),
                            _ => ("lw", 4),
                        };
                        accesses.push(RawAccess {
                            instruction_offset: off,
                            instruction_address: pc,
                            mnemonic: mnem.to_string(),
                            address_register: format!("${rs}"),
                            access_kind: "load",
                            access_width_bytes: Some(width),
                            address: eff,
                            source: AccessSource::SplitImmediate {
                                pattern: format!("lui+{mnem}"),
                                high_offset: prod.high_offset,
                                high_address: prod.high_address,
                                high_mnemonic: "lui".to_string(),
                            },
                        });
                    }
                    if rt != 0 {
                        regs[rt] = None;
                    }
                } else if matches!(op, 0x28 | 0x29 | 0x2b) {
                    // SB/SH/SW
                    if let Some(prod) = regs[rs].clone() {
                        let eff = ((prod.value as i64).wrapping_add(simm16) as u64) & 0xffff_ffff;
                        let (mnem, width) = match op {
                            0x28 => ("sb", 1),
                            0x29 => ("sh", 2),
                            0x2b => ("sw", 4),
                            _ => ("sw", 4),
                        };
                        accesses.push(RawAccess {
                            instruction_offset: off,
                            instruction_address: pc,
                            mnemonic: mnem.to_string(),
                            address_register: format!("${rs}"),
                            access_kind: "store",
                            access_width_bytes: Some(width),
                            address: eff,
                            source: AccessSource::SplitImmediate {
                                pattern: format!("lui+{mnem}"),
                                high_offset: prod.high_offset,
                                high_address: prod.high_address,
                                high_mnemonic: "lui".to_string(),
                            },
                        });
                    }
                } else if op == 0x0d || op == 0x09 {
                    // ORI / ADDIU
                    if let Some(prod) = regs[rs].clone() {
                        let eff = if op == 0x0d {
                            (prod.value | imm16) & 0xffff_ffff
                        } else {
                            ((prod.value as i64).wrapping_add(simm16) as u64) & 0xffff_ffff
                        };
                        let mnem = if op == 0x0d { "ori" } else { "addiu" };
                        accesses.push(RawAccess {
                            instruction_offset: off,
                            instruction_address: pc,
                            mnemonic: mnem.to_string(),
                            address_register: format!("${rt}"),
                            access_kind: "address_materialization",
                            access_width_bytes: None,
                            address: eff,
                            source: AccessSource::SplitImmediate {
                                pattern: format!("lui+{mnem}"),
                                high_offset: prod.high_offset,
                                high_address: prod.high_address,
                                high_mnemonic: "lui".to_string(),
                            },
                        });
                    }
                    if rt != 0 {
                        regs[rt] = None;
                    }
                }
                off += 4;
            }
        }
        Arch::Ppc32Be => {
            let mut off = scan_offset;
            while off + 4 <= scan_end {
                let word = u32_be(bytes, off);
                let pc = base + off as u64;
                decoded_instructions += 1;
                decay(&mut regs);

                let op = (word >> 26) & 0x3f;
                let rd = ((word >> 21) & 0x1f) as usize;
                let ra = ((word >> 16) & 0x1f) as usize;
                let imm16 = (word & 0xffff) as u64;
                let simm16 = (word as i16) as i64;

                if op == 15 && ra == 0 {
                    // LIS rD, imm16 (addis rD, 0, imm16)
                    regs[rd] = Some(HighProd {
                        value: (imm16 << 16) & 0xffff_ffff,
                        high_offset: off,
                        high_address: pc,
                        high_mnemonic: "lis",
                        steps_left: max_window,
                    });
                } else if matches!(op, 32 | 34 | 40) && ra != 0 {
                    // LWZ / LBZ / LHZ
                    if let Some(prod) = regs[ra].clone() {
                        let eff = ((prod.value as i64).wrapping_add(simm16) as u64) & 0xffff_ffff;
                        let (mnem, width) = match op {
                            32 => ("lwz", 4),
                            34 => ("lbz", 1),
                            40 => ("lhz", 2),
                            _ => ("lwz", 4),
                        };
                        accesses.push(RawAccess {
                            instruction_offset: off,
                            instruction_address: pc,
                            mnemonic: mnem.to_string(),
                            address_register: format!("r{ra}"),
                            access_kind: "load",
                            access_width_bytes: Some(width),
                            address: eff,
                            source: AccessSource::SplitImmediate {
                                pattern: format!("lis+{mnem}"),
                                high_offset: prod.high_offset,
                                high_address: prod.high_address,
                                high_mnemonic: "lis".to_string(),
                            },
                        });
                    }
                    regs[rd] = None;
                } else if matches!(op, 36 | 38 | 44) && ra != 0 {
                    // STW / STB / STH
                    if let Some(prod) = regs[ra].clone() {
                        let eff = ((prod.value as i64).wrapping_add(simm16) as u64) & 0xffff_ffff;
                        let (mnem, width) = match op {
                            36 => ("stw", 4),
                            38 => ("stb", 1),
                            44 => ("sth", 2),
                            _ => ("stw", 4),
                        };
                        accesses.push(RawAccess {
                            instruction_offset: off,
                            instruction_address: pc,
                            mnemonic: mnem.to_string(),
                            address_register: format!("r{ra}"),
                            access_kind: "store",
                            access_width_bytes: Some(width),
                            address: eff,
                            source: AccessSource::SplitImmediate {
                                pattern: format!("lis+{mnem}"),
                                high_offset: prod.high_offset,
                                high_address: prod.high_address,
                                high_mnemonic: "lis".to_string(),
                            },
                        });
                    }
                } else if op == 24 || op == 14 {
                    // ORI (op=24: rs=rd, ra=ra) / ADDI (op=14: rd, ra)
                    let src = if op == 24 { rd } else { ra };
                    let dst = if op == 24 { ra } else { rd };
                    if let Some(prod) = regs[src].clone() {
                        let eff = if op == 24 {
                            (prod.value | imm16) & 0xffff_ffff
                        } else {
                            ((prod.value as i64).wrapping_add(simm16) as u64) & 0xffff_ffff
                        };
                        let mnem = if op == 24 { "ori" } else { "addi" };
                        accesses.push(RawAccess {
                            instruction_offset: off,
                            instruction_address: pc,
                            mnemonic: mnem.to_string(),
                            address_register: format!("r{dst}"),
                            access_kind: "address_materialization",
                            access_width_bytes: None,
                            address: eff,
                            source: AccessSource::SplitImmediate {
                                pattern: format!("lis+{mnem}"),
                                high_offset: prod.high_offset,
                                high_address: prod.high_address,
                                high_mnemonic: "lis".to_string(),
                            },
                        });
                    }
                    regs[dst] = None;
                }
                off += 4;
            }
        }
        Arch::Arm64 => {
            let mut off = scan_offset;
            while off + 4 <= scan_end {
                let word = u32_le(bytes, off);
                let pc = base + off as u64;
                decoded_instructions += 1;
                decay(&mut regs);

                if (word & 0x9f00_0000) == 0x9000_0000 {
                    // ADRP Xd, label
                    let rd = (word & 0x1f) as usize;
                    let immlo = ((word >> 29) & 0x3) as u64;
                    let immhi = ((word >> 5) & 0x7ffff) as u64;
                    let imm21 = (immhi << 2) | immlo;
                    let offset_bytes = sign_extend(imm21, 21) << 12;
                    let page = ((pc & !0xfff) as i64).wrapping_add(offset_bytes) as u64;
                    if rd < 31 {
                        regs[rd] = Some(HighProd {
                            value: page,
                            high_offset: off,
                            high_address: pc,
                            high_mnemonic: "adrp",
                            steps_left: max_window,
                        });
                    }
                } else if (word & 0xff80_0000) == 0x9100_0000 {
                    // ADD Xd, Xn, #imm12
                    let rd = (word & 0x1f) as usize;
                    let rn = ((word >> 5) & 0x1f) as usize;
                    let shift = ((word >> 22) & 0x1) != 0;
                    let imm12 = ((word >> 10) & 0xfff) as u64;
                    let addend = if shift { imm12 << 12 } else { imm12 };
                    if rn < 31 {
                        if let Some(prod) = regs[rn].clone() {
                            let eff = prod.value.wrapping_add(addend);
                            accesses.push(RawAccess {
                                instruction_offset: off,
                                instruction_address: pc,
                                mnemonic: "add".to_string(),
                                address_register: format!("x{rd}"),
                                access_kind: "address_materialization",
                                access_width_bytes: None,
                                address: eff,
                                source: AccessSource::SplitImmediate {
                                    pattern: "adrp+add".to_string(),
                                    high_offset: prod.high_offset,
                                    high_address: prod.high_address,
                                    high_mnemonic: "adrp".to_string(),
                                },
                            });
                        }
                    }
                    if rd < 31 {
                        regs[rd] = None;
                    }
                } else if (word & 0x3b00_0000) == 0x3900_0000 {
                    // Unsigned-offset LDR/STR [Xn, #uimm12*scale]
                    let size = (word >> 30) & 0x3;
                    let opc = (word >> 22) & 0x3;
                    let rn = ((word >> 5) & 0x1f) as usize;
                    let uimm12 = ((word >> 10) & 0xfff) as u64;
                    let width = 1u64 << size;
                    let is_load = opc != 0;
                    if rn < 31 {
                        if let Some(prod) = regs[rn].clone() {
                            let eff = prod.value.wrapping_add(uimm12 * width);
                            let mnem = match (is_load, width) {
                                (true, 1) => "ldrb",
                                (true, 2) => "ldrh",
                                (true, _) => "ldr",
                                (false, 1) => "strb",
                                (false, 2) => "strh",
                                (false, _) => "str",
                            };
                            accesses.push(RawAccess {
                                instruction_offset: off,
                                instruction_address: pc,
                                mnemonic: mnem.to_string(),
                                address_register: format!("x{rn}"),
                                access_kind: if is_load { "load" } else { "store" },
                                access_width_bytes: Some(width),
                                address: eff,
                                source: AccessSource::SplitImmediate {
                                    pattern: format!("adrp+{mnem}"),
                                    high_offset: prod.high_offset,
                                    high_address: prod.high_address,
                                    high_mnemonic: "adrp".to_string(),
                                },
                            });
                        }
                    }
                }
                off += 4;
            }
        }
        _ => {}
    }

    let decoder = obj(vec![
        ("kind", s("split_immediate")),
        ("decoded_instructions", n_u64(decoded_instructions)),
        ("max_window_instructions", n_u64(max_window as u64)),
    ]);
    (accesses, decoder)
}

// ---------------------------------------------------------------------------
// Region classification & peripheral grouping
// ---------------------------------------------------------------------------

fn mips_physical_address(arch: Arch, vaddr: u64) -> Option<u64> {
    if !matches!(arch, Arch::Mips32Le | Arch::Mips32Be) {
        return None;
    }
    if (0xa000_0000..=0xbfff_ffff).contains(&vaddr) {
        Some(vaddr - 0xa000_0000)
    } else if (0x8000_0000..=0x9fff_ffff).contains(&vaddr) {
        Some(vaddr - 0x8000_0000)
    } else {
        None
    }
}

fn is_mmio_region_kind(kind: &str) -> bool {
    matches!(
        kind,
        "svd_peripheral"
            | "cortex_m_ppb_scs"
            | "cortex_m_peripheral"
            | "esp_peripheral"
            | "mips_kseg1_mmio"
            | "architectural_mmio"
    )
}

fn attribution_basis(kind: &str, svd_matched: bool) -> &'static str {
    if svd_matched {
        return "explicit_profile";
    }
    match kind {
        "svd_peripheral" => "explicit_profile",
        "cortex_m_ppb_scs" | "mips_kseg1_mmio" => "architecture_manual",
        "cortex_m_peripheral" | "esp_peripheral" | "architectural_mmio" | "cortex_m_sram"
        | "esp_sram_rtc" => "address_map_convention",
        "mapped_image" => "observed_bounds",
        _ => "unclassified",
    }
}

fn classify_region(
    arch: Arch,
    addr: u64,
    has_svd: bool,
    image_start: u64,
    image_end: u64,
) -> (&'static str, Option<&'static str>) {
    if has_svd {
        return ("svd_peripheral", None);
    }
    if addr >= image_start && addr < image_end {
        return ("mapped_image", None);
    }
    match arch {
        Arch::ArmThumb | Arch::ArmA32 => {
            if (0xe000_0000..=0xe00f_ffff).contains(&addr) {
                let block = if (0xe000_e010..=0xe000_e0ff).contains(&addr) {
                    Some("SysTick")
                } else if (0xe000_e100..=0xe000_ecff).contains(&addr) {
                    Some("NVIC")
                } else if (0xe000_ed00..=0xe000_ed8f).contains(&addr) {
                    Some("SCB")
                } else {
                    Some("PPB")
                };
                return ("cortex_m_ppb_scs", block);
            }
            if (0x4000_0000..0x6000_0000).contains(&addr) {
                return ("cortex_m_peripheral", Some("Peripheral"));
            }
            if (0x2000_0000..0x4000_0000).contains(&addr) {
                return ("cortex_m_sram", Some("SRAM"));
            }
            ("other", None)
        }
        Arch::Xtensa => {
            if (0x3ff0_0000..0x3ff8_0000).contains(&addr)
                || (0x6000_0000..0x6010_0000).contains(&addr)
            {
                return ("esp_peripheral", Some("ESP Peripheral"));
            }
            if (0x3ff8_0000..0x4000_0000).contains(&addr) {
                return ("esp_sram_rtc", Some("SRAM/RTC"));
            }
            ("other", None)
        }
        Arch::Mips32Le | Arch::Mips32Be => {
            if (0xa000_0000..=0xbfff_ffff).contains(&addr)
                && !(0xbfc0_0000..=0xbfff_ffff).contains(&addr)
            {
                return ("mips_kseg1_mmio", Some("KSEG1"));
            }
            ("other", None)
        }
        Arch::Riscv32 | Arch::Riscv64 => {
            if (0x0200_0000..0x0300_0000).contains(&addr)
                || (0x0c00_0000..0x1800_0000).contains(&addr)
                || (0x4000_0000..0x4008_0000).contains(&addr)
                || (0x5000_0000..0x5008_0000).contains(&addr)
                || (0x6000_0000..0x6010_0000).contains(&addr)
                || (0xe000_0000..0xe010_0000).contains(&addr)
            {
                return ("architectural_mmio", Some("MMIO"));
            }
            ("other", None)
        }
        Arch::Ppc32Be => {
            if (0xc3e0_0000..=0xc3ff_ffff).contains(&addr)
                || (0xe000_0000..=0xffef_ffff).contains(&addr)
            {
                return ("architectural_mmio", Some("CCSR/IMMR"));
            }
            ("other", None)
        }
        Arch::Arm64 => {
            if (0x0800_0000..0x4000_0000).contains(&addr)
                || (0xf000_0000..0x1_0000_0000).contains(&addr)
            {
                return ("architectural_mmio", Some("MMIO"));
            }
            ("other", None)
        }
    }
}

fn build_peripheral_groups(accesses: &[ClassifiedAccess]) -> Vec<Json> {
    struct Group {
        base: u64,
        region_kind: &'static str,
        basis: &'static str,
        peripheral_name: Option<String>,
        arch_block: Option<&'static str>,
        loads: u64,
        stores: u64,
        mats: u64,
        distinct_addrs: BTreeSet<u64>,
        reg_names: BTreeSet<String>,
        sample_insns: Vec<u64>,
    }

    let mut groups: BTreeMap<(u64, String), Group> = BTreeMap::new();
    for acc in accesses {
        let base = acc
            .peripheral_base
            .unwrap_or(acc.raw.address & !0xfff);
        let name_key = acc.peripheral_name.clone().unwrap_or_default();
        let entry = groups.entry((base, name_key)).or_insert_with(|| Group {
            base,
            region_kind: acc.region_kind,
            basis: attribution_basis(acc.region_kind, acc.svd_matched),
            peripheral_name: acc.peripheral_name.clone(),
            arch_block: acc.architectural_block,
            loads: 0,
            stores: 0,
            mats: 0,
            distinct_addrs: BTreeSet::new(),
            reg_names: BTreeSet::new(),
            sample_insns: Vec::new(),
        });
        match acc.raw.access_kind {
            "load" => entry.loads += 1,
            "store" => entry.stores += 1,
            _ => entry.mats += 1,
        }
        entry.distinct_addrs.insert(acc.raw.address);
        if let Some(rn) = &acc.register_name {
            entry.reg_names.insert(rn.clone());
        }
        if entry.sample_insns.len() < 8
            && !entry.sample_insns.contains(&acc.raw.instruction_address)
        {
            entry.sample_insns.push(acc.raw.instruction_address);
        }
    }

    groups
        .into_values()
        .map(|g| {
            let count = g.loads + g.stores + g.mats;
            let distinct_vec: Vec<String> = g.distinct_addrs.iter().map(|&a| hex_addr(a)).collect();
            let reg_vec: Vec<String> = g.reg_names.into_iter().collect();
            let sample_vec: Vec<String> = g.sample_insns.iter().map(|&a| hex_addr(a)).collect();
            obj(vec![
                ("base_address", s(&hex_addr(g.base))),
                ("region_kind", s(g.region_kind)),
                ("basis", s(g.basis)),
                (
                    "peripheral_name",
                    g.peripheral_name.as_deref().map(s).unwrap_or_else(null),
                ),
                (
                    "architectural_block",
                    g.arch_block.map(s).unwrap_or_else(null),
                ),
                ("access_count", n_u64(count)),
                ("load_count", n_u64(g.loads)),
                ("store_count", n_u64(g.stores)),
                ("materialization_count", n_u64(g.mats)),
                ("distinct_address_count", n_u64(distinct_vec.len() as u64)),
                ("distinct_addresses", strings(&distinct_vec)),
                ("register_names", strings(&reg_vec)),
                ("sample_instruction_addresses", strings(&sample_vec)),
            ])
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Minimal pure-std CMSIS-SVD peripheral & register parser
// ---------------------------------------------------------------------------

struct SvdRegister {
    name: String,
    offset: u64,
}

struct SvdPeripheral {
    name: String,
    base_address: u64,
    size: u64,
    registers: Vec<SvdRegister>,
}

impl SvdPeripheral {
    fn contains(&self, addr: u64) -> bool {
        addr >= self.base_address && addr < self.base_address.saturating_add(self.size)
    }
}

fn parse_svd_num(raw: &str) -> Option<u64> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn extract_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].trim())
}

fn extract_blocks<'a>(mut xml: &'a str, tag: &str) -> Vec<&'a str> {
    let mut blocks = Vec::new();
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    while let Some(pos) = xml.find(&open_prefix) {
        let after = &xml[pos + open_prefix.len()..];
        let Some(gt) = after.find('>') else {
            break;
        };
        let body_start = pos + open_prefix.len() + gt + 1;
        let Some(close_rel) = xml[body_start..].find(&close_tag) else {
            break;
        };
        blocks.push(&xml[body_start..body_start + close_rel]);
        xml = &xml[body_start + close_rel + close_tag.len()..];
    }
    blocks
}

fn parse_svd_peripherals(xml: &str) -> Result<Vec<SvdPeripheral>, String> {
    if !xml.contains("<device") {
        return Err("svd_xml must contain a CMSIS-SVD <device> root element".to_string());
    }
    let mut out = Vec::new();
    for pblock in extract_blocks(xml, "peripheral") {
        let Some(name) = extract_tag_text(pblock, "name") else {
            continue;
        };
        let Some(base_str) = extract_tag_text(pblock, "baseAddress") else {
            continue;
        };
        let Some(base_address) = parse_svd_num(base_str) else {
            continue;
        };
        let mut max_span = 0u64;
        for ab in extract_blocks(pblock, "addressBlock") {
            let off = extract_tag_text(ab, "offset")
                .and_then(parse_svd_num)
                .unwrap_or(0);
            let sz = extract_tag_text(ab, "size")
                .and_then(parse_svd_num)
                .unwrap_or(0);
            max_span = max_span.max(off.saturating_add(sz));
        }
        let mut registers = Vec::new();
        for rblock in extract_blocks(pblock, "register") {
            let Some(rname) = extract_tag_text(rblock, "name") else {
                continue;
            };
            let Some(roff) = extract_tag_text(rblock, "addressOffset").and_then(parse_svd_num) else {
                continue;
            };
            max_span = max_span.max(roff.saturating_add(4));
            registers.push(SvdRegister {
                name: rname.to_string(),
                offset: roff,
            });
        }
        let size = max_span.max(0x400);
        out.push(SvdPeripheral {
            name: name.to_string(),
            base_address,
            size,
            registers,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmware_mmio_recovers_thumb_literal_pool_and_riscv_split_immediate_registers() {
        let dir = crate::root_hygiene::test_fixture_root("c81-fw-mmio");

        // Fixture 1: ARM Thumb literal-pool LDR r0, [pc, #4] + STR r1, [r0, #4] targeting 0x40011000
        // At offset 0 (pc=0x08000000): (pc+4)&!3 = 0x08000004; imm8=1 -> +4 -> 0x08000008 (offset 8)
        let mut thumb = Vec::new();
        thumb.extend_from_slice(&0x4801u16.to_le_bytes()); // ldr r0, [pc, #4]
        thumb.extend_from_slice(&0x6041u16.to_le_bytes()); // str r1, [r0, #4]
        thumb.extend_from_slice(&0x4770u16.to_le_bytes()); // bx lr
        thumb.extend_from_slice(&0x0000u16.to_le_bytes()); // pad
        thumb.extend_from_slice(&0x4001_1000u32.to_le_bytes()); // literal pool: USART1 base
        let thumb_path = dir.join("thumb_usart.bin");
        fs::write(&thumb_path, &thumb).expect("write thumb mmio fixture");

        let svd = r#"<device><peripherals><peripheral><name>USART1</name><baseAddress>0x40011000</baseAddress><addressBlock><offset>0</offset><size>0x400</size></addressBlock><registers><register><name>SR</name><addressOffset>0x0</addressOffset></register><register><name>DR</name><addressOffset>0x4</addressOffset></register></registers></peripheral></peripherals></device>"#;
        let out = super::super::call(
            "inspect_firmware_mmio",
            &obj(vec![
                ("path", s(thumb_path.to_str().unwrap())),
                ("architecture", s("arm-thumb")),
                ("base_address", s("0x08000000")),
                ("svd_xml", s(svd)),
            ]),
        )
        .expect("inspect thumb mmio");

        assert_eq!(out.get("architecture").unwrap().text().unwrap(), "arm-thumb");
        assert_eq!(
            out.get("decoder").unwrap().get("kind").unwrap().text().unwrap(),
            "literal_pool"
        );
        assert_eq!(
            out.get("counts").unwrap().get("stores").unwrap(),
            &n_u64(1)
        );
        assert_eq!(
            out.get("svd_profile")
                .unwrap()
                .get("exact_register_match_count")
                .unwrap(),
            &n_u64(2)
        );
        let accesses = out.get("accesses").unwrap().array().unwrap();
        assert_eq!(accesses.len(), 2);
        assert_eq!(accesses[1].get("access_kind").unwrap().text().unwrap(), "store");
        assert_eq!(accesses[1].get("peripheral_name").unwrap().text().unwrap(), "USART1");
        assert_eq!(accesses[1].get("register_name").unwrap().text().unwrap(), "DR");
        assert_eq!(accesses[1].get("address").unwrap().text().unwrap(), "0x40011004");

        // Fixture 2: RISC-V 32-bit LUI x5, 0x10000 + SW x6, 4(x5) -> UART MMIO 0x10000004
        // lui x5, 0x10000 => 0x100002b7
        // sw  x6, 4(x5)   => imm=4 (0b00100), rs2=6, rs1=5, funct3=2, op=0x23 => 0x0062a223
        let mut rv = Vec::new();
        rv.extend_from_slice(&0x1000_02b7u32.to_le_bytes());
        rv.extend_from_slice(&0x0062_a223u32.to_le_bytes());
        let rv_path = dir.join("riscv_uart.bin");
        fs::write(&rv_path, &rv).expect("write riscv mmio fixture");

        let out_rv = super::super::call(
            "inspect_firmware_mmio",
            &obj(vec![
                ("path", s(rv_path.to_str().unwrap())),
                ("architecture", s("riscv32")),
                ("base_address", s("0x80000000")),
            ]),
        )
        .expect("inspect riscv mmio");
        assert_eq!(
            out_rv
                .get("decoder")
                .unwrap()
                .get("kind")
                .unwrap()
                .text()
                .unwrap(),
            "split_immediate"
        );
        let rv_accesses = out_rv.get("accesses").unwrap().array().unwrap();
        assert_eq!(rv_accesses.len(), 1);
        assert_eq!(rv_accesses[0].get("address").unwrap().text().unwrap(), "0x10000004");
        assert_eq!(
            rv_accesses[0].get("region_kind").unwrap().text().unwrap(),
            "architectural_mmio"
        );
    }
}
