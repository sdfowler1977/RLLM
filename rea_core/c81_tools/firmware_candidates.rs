//! Ranked CPU family, word-size, byte-order, and Cortex-M load-base
//! candidate discovery for headerless firmware blobs and flash images.
//!
//! Ports the observable contract of:
//! - `src/domain/firmware/firmwareArchitectureCandidates.ts`
//! - `src/domain/firmware/firmwareArchitectureScanner.ts`
//! - `src/domain/firmware/firmwareArchitectureHeaderDetectors.ts`
//! - `src/domain/firmware/firmwareArchitectureInstructionCensus.ts`
//! - `src/domain/firmware/firmwareElfDynamicProbe.ts`

use std::collections::BTreeMap;
use std::fs;

use crate::plist::sha256;
use crate::Json;

use super::{flag, hex_addr, n_u64, null, obj, opt_i64, require_text, s, strings};

const MIN_FIRMWARE_ARCH_FILE_BYTES: i64 = 16;
const DEFAULT_FIRMWARE_ARCH_FILE_BYTES: i64 = 64 * 1024 * 1024;
const MAX_FIRMWARE_ARCH_FILE_BYTES: i64 = 256 * 1024 * 1024;

const MIN_FIRMWARE_ARCH_SCAN_BYTES: i64 = 64;
const DEFAULT_FIRMWARE_ARCH_SCAN_BYTES: i64 = 4 * 1024 * 1024;
const MAX_FIRMWARE_ARCH_SCAN_BYTES: i64 = 64 * 1024 * 1024;

const UIMAGE_MAGIC: u32 = 0x2705_1956;
const UIMAGE_HEADER_BYTES: usize = 64;
const ESP_IMAGE_HEADER_BYTES: usize = 24;

pub fn run(args: &Json) -> super::Out {
    let path = require_text(args, "path")?;
    let max_file_bytes = opt_i64(
        args,
        "max_file_bytes",
        DEFAULT_FIRMWARE_ARCH_FILE_BYTES,
        MIN_FIRMWARE_ARCH_FILE_BYTES,
        MAX_FIRMWARE_ARCH_FILE_BYTES,
    )? as usize;
    let max_scan_bytes = opt_i64(
        args,
        "max_scan_bytes",
        DEFAULT_FIRMWARE_ARCH_SCAN_BYTES,
        MIN_FIRMWARE_ARCH_SCAN_BYTES,
        MAX_FIRMWARE_ARCH_SCAN_BYTES,
    )? as usize;

    let meta = fs::metadata(&path).map_err(|e| format!("cannot stat {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    let total_bytes = meta.len() as usize;
    if total_bytes > max_file_bytes {
        return Err(format!(
            "{path} is {total_bytes} bytes, exceeding max_file_bytes ({max_file_bytes})"
        ));
    }

    let full = fs::read(&path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let digest = sha256(&full);
    let prefix_len = full.len().min(max_scan_bytes);
    let prefix = &full[..prefix_len];

    Ok(scan_firmware_candidates(&path, &digest, full.len(), prefix))
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u16_be(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u32_be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[derive(Clone, Copy)]
enum WordSize {
    Bits16,
    Bits32,
    Bits64,
    Unknown,
}

impl WordSize {
    fn to_json(self) -> Json {
        match self {
            WordSize::Bits16 => n_u64(16),
            WordSize::Bits32 => n_u64(32),
            WordSize::Bits64 => n_u64(64),
            WordSize::Unknown => s("unknown"),
        }
    }
}

struct CortexMLoadBase {
    table_file_offset: usize,
    base_address: u32,
    vector_table_address: u32,
    initial_sp: u32,
    reset_vector: u32,
    reset_code_address: u32,
    valid_exception_vectors: usize,
    basis: &'static str,
}

impl CortexMLoadBase {
    fn to_json(&self) -> Json {
        obj(vec![
            ("table_file_offset", n_u64(self.table_file_offset as u64)),
            ("base_address", s(&hex_addr(self.base_address as u64))),
            (
                "vector_table_address",
                s(&hex_addr(self.vector_table_address as u64)),
            ),
            ("initial_sp", s(&hex_addr(self.initial_sp as u64))),
            ("reset_vector", s(&hex_addr(self.reset_vector as u64))),
            (
                "reset_code_address",
                s(&hex_addr(self.reset_code_address as u64)),
            ),
            (
                "valid_exception_vectors",
                n_u64(self.valid_exception_vectors as u64),
            ),
            ("basis", s(self.basis)),
        ])
    }
}

struct CandidateRecord {
    cpu_family: &'static str,
    isa_mode: Option<&'static str>,
    word_size: WordSize,
    byte_order: &'static str,
    detector: &'static str,
    confidence: &'static str,
    rationale: String,
    locations: Vec<(usize, usize)>,
    omitted_locations: usize,
    load_base_candidates: Option<Vec<CortexMLoadBase>>,
    priority: u8,
}

fn decoder_arch_name(cpu_family: &str) -> Option<&'static str> {
    match cpu_family {
        "x86" | "x86_64" => Some("x86"),
        "arm" | "arm64" => Some("arm"),
        "mips" | "mips64" => Some("mips"),
        "powerpc" => Some("ppc"),
        "riscv" => Some("riscv"),
        "xtensa" => Some("xtensa"),
        "m68k" => Some("m68k"),
        "6502" => Some("6502"),
        "sh" => Some("sh"),
        _ => None,
    }
}

fn build_raw_binary_suggestion(
    cpu_family: &str,
    byte_order: &str,
    word_size: WordSize,
    isa_mode: Option<&str>,
    top_base: Option<&CortexMLoadBase>,
) -> Json {
    let hint_key = "rizin_decoder_hint";
    if cpu_family == "arm" {
        if isa_mode == Some("thumb") {
            if byte_order == "little" {
                if let Some(base) = top_base {
                    let mut open_args = vec![
                        ("format", s("raw-binary")),
                        ("architecture", s("arm")),
                        ("architecture_variant_required", flag(true)),
                        ("base_address", s(&hex_addr(base.base_address as u64))),
                    ];
                    if base.vector_table_address != base.base_address {
                        open_args.push((
                            "vector_table_address",
                            s(&hex_addr(base.vector_table_address as u64)),
                        ));
                    }
                    open_args.push(("entry_point_required", flag(false)));
                    return obj(vec![
                        ("admitted_today", flag(true)),
                        ("open_binary_arguments", obj(open_args)),
                        (
                            hint_key,
                            obj(vec![("asm_arch", s("arm")), ("asm_bits", n_u64(16))]),
                        ),
                        (
                            "note",
                            s("open_binary admits little-endian ARM M-profile Thumb images when caller supplies architecture_variant and base_address."),
                        ),
                    ]);
                }
            }
            return obj(vec![
                ("admitted_today", flag(false)),
                ("open_binary_arguments", null()),
                (
                    hint_key,
                    if byte_order == "little" {
                        obj(vec![("asm_arch", s("arm")), ("asm_bits", n_u64(16))])
                    } else {
                        null()
                    },
                ),
                (
                    "note",
                    s(if byte_order == "big" {
                        "Big-endian ARM is not admitted by raw-binary."
                    } else {
                        "Thumb opcodes alone do not establish an ARM M-profile, base_address, or vector table; open_binary admits Thumb raw-binary images only when the caller supplies an M-profile architecture_variant, base_address, and an even entry_point (or a verified vector table)."
                    }),
                ),
            ]);
        }
        if isa_mode != Some("arm") {
            return obj(vec![
                ("admitted_today", flag(false)),
                ("open_binary_arguments", null()),
                (hint_key, null()),
                (
                    "note",
                    s(if byte_order == "big" {
                        "Big-endian ARM is not admitted by raw-binary."
                    } else {
                        "Container headers for 32-bit ARM do not distinguish 32-bit ARM-state from 16-bit Thumb-state code; inspect a Cortex-M vector table or instruction signatures first."
                    }),
                ),
            ]);
        }
    }

    let hint = if isa_mode == Some("unknown") {
        null()
    } else if let Some(arch) = decoder_arch_name(cpu_family) {
        let bits = match cpu_family {
            "6502" => Some(16u64),
            "x86_64" | "arm64" | "mips64" | "sparc64" => Some(64u64),
            _ => match word_size {
                WordSize::Bits16 => Some(16),
                WordSize::Bits32 => Some(32),
                WordSize::Bits64 => Some(64),
                WordSize::Unknown => None,
            },
        };
        match bits {
            Some(b) => obj(vec![("asm_arch", s(arch)), ("asm_bits", n_u64(b))]),
            None => null(),
        }
    } else {
        null()
    };

    let le_admitted = matches!(cpu_family, "x86" | "x86_64" | "arm" | "arm64" | "6502");
    if le_admitted && byte_order != "big" {
        let is_little = byte_order == "little";
        return obj(vec![
            ("admitted_today", flag(is_little)),
            (
                "open_binary_arguments",
                if is_little {
                    obj(vec![
                        ("format", s("raw-binary")),
                        ("architecture", s(cpu_family)),
                        ("entry_point_required", flag(true)),
                    ])
                } else {
                    null()
                },
            ),
            (hint_key, hint),
            (
                "note",
                s(&if is_little {
                    format!(
                        "open_binary admits raw-binary {cpu_family} (little-endian) when caller supplies entry_point."
                    )
                } else {
                    format!(
                        "open_binary admits little-endian {cpu_family} only; byte order is currently unknown and must be confirmed before opening as raw-binary."
                    )
                }),
            ),
        ]);
    }

    if cpu_family == "m68k" && byte_order != "little" {
        let is_big = byte_order == "big";
        return obj(vec![
            ("admitted_today", flag(is_big)),
            (
                "open_binary_arguments",
                if is_big {
                    obj(vec![
                        ("format", s("raw-binary")),
                        ("architecture", s("m68k")),
                        ("entry_point_required", flag(true)),
                    ])
                } else {
                    null()
                },
            ),
            (hint_key, hint),
            (
                "note",
                s(if is_big {
                    "open_binary admits big-endian raw-binary m68k when caller supplies an even entry_point."
                } else {
                    "open_binary admits big-endian m68k only; confirm byte order and an even entry_point."
                }),
            ),
        ]);
    }

    obj(vec![
        ("admitted_today", flag(false)),
        ("open_binary_arguments", null()),
        (hint_key, hint),
        (
            "note",
            s(&format!(
                "open_binary format=raw-binary does not currently admit headerless {cpu_family}{} blobs; extract an ELF if present.",
                if byte_order == "big" { " (big-endian)" } else { "" }
            )),
        ),
    ])
}

// ---------------------------------------------------------------------------
// Detector 1: U-Boot legacy uImage headers
// ---------------------------------------------------------------------------

struct UImageMatch {
    file_offset: usize,
    raw_ih_arch: u8,
    ih_arch_name: &'static str,
    cpu_family: &'static str,
    word_size: WordSize,
    byte_order: &'static str,
    raw_ih_comp: u8,
    ih_comp_name: &'static str,
    ih_type_name: &'static str,
    load_address: u32,
    entry_point: u32,
    payload_size: u32,
    image_name: Option<String>,
}

fn map_uimage_arch(arch: u8) -> (&'static str, &'static str, WordSize, &'static str) {
    match arch {
        2 => ("arm", "arm", WordSize::Bits32, "unknown"),
        3 => ("x86", "x86", WordSize::Bits32, "little"),
        5 => ("mips", "mips", WordSize::Bits32, "unknown"),
        6 => ("mips64", "mips64", WordSize::Bits64, "unknown"),
        7 => ("powerpc", "powerpc", WordSize::Bits32, "big"),
        9 => ("sh", "sh", WordSize::Bits32, "unknown"),
        10 => ("sparc", "sparc", WordSize::Bits32, "big"),
        11 => ("sparc64", "sparc64", WordSize::Bits64, "big"),
        12 => ("m68k", "m68k", WordSize::Bits32, "big"),
        13 => ("nios2", "nios2", WordSize::Bits32, "little"),
        14 => ("microblaze", "microblaze", WordSize::Bits32, "unknown"),
        18 => ("avr32", "avr32", WordSize::Bits32, "big"),
        22 => ("arm64", "arm64", WordSize::Bits64, "little"),
        23 => ("xtensa", "xtensa", WordSize::Bits32, "little"),
        24 => ("arc", "arc", WordSize::Bits32, "little"),
        25 => ("x86_64", "x86_64", WordSize::Bits64, "little"),
        26 => ("riscv", "riscv", WordSize::Unknown, "little"),
        _ => ("unknown", "other", WordSize::Unknown, "unknown"),
    }
}

fn map_uimage_comp(comp: u8) -> &'static str {
    match comp {
        0 => "none",
        1 => "gzip",
        2 => "bzip2",
        3 => "lzma",
        4 => "lzo",
        5 => "lz4",
        6 => "zstd",
        _ => "unknown",
    }
}

fn map_uimage_type(kind: u8) -> &'static str {
    match kind {
        1 => "standalone",
        2 => "kernel",
        3 => "ramdisk",
        4 => "multi",
        5 => "firmware",
        6 => "script",
        7 => "filesystem",
        8 => "flatdt",
        _ => "other",
    }
}

fn scan_uimage_headers(prefix: &[u8]) -> Vec<UImageMatch> {
    let mut matches = Vec::new();
    if prefix.len() < UIMAGE_HEADER_BYTES {
        return matches;
    }
    let mut i = 0usize;
    while i + UIMAGE_HEADER_BYTES <= prefix.len() {
        if u32_be(prefix, i) == UIMAGE_MAGIC {
            let stored_hcrc = u32_be(prefix, i + 4);
            let mut hdr = [0u8; UIMAGE_HEADER_BYTES];
            hdr.copy_from_slice(&prefix[i..i + UIMAGE_HEADER_BYTES]);
            hdr[4..8].fill(0);
            if crc32(&hdr) == stored_hcrc {
                let raw_ih_arch = hdr[29];
                let raw_ih_type = hdr[30];
                let raw_ih_comp = hdr[31];
                let (ih_arch_name, cpu_family, word_size, byte_order) = map_uimage_arch(raw_ih_arch);
                let name_bytes = &hdr[32..64];
                let nul = name_bytes.iter().position(|&b| b == 0).unwrap_or(32);
                let image_name = std::str::from_utf8(&name_bytes[..nul])
                    .ok()
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty());
                matches.push(UImageMatch {
                    file_offset: i,
                    raw_ih_arch,
                    ih_arch_name,
                    cpu_family,
                    word_size,
                    byte_order,
                    raw_ih_comp,
                    ih_comp_name: map_uimage_comp(raw_ih_comp),
                    ih_type_name: map_uimage_type(raw_ih_type),
                    load_address: u32_be(&hdr, 16),
                    entry_point: u32_be(&hdr, 20),
                    payload_size: u32_be(&hdr, 12),
                    image_name,
                });
                i += UIMAGE_HEADER_BYTES;
                continue;
            }
        }
        i += 4;
    }
    matches
}

// ---------------------------------------------------------------------------
// Detector 2: ESP-IDF image headers
// ---------------------------------------------------------------------------

struct EspImageMatch {
    file_offset: usize,
    chip_id: u16,
    target: &'static str,
    isa: &'static str,
    entry_point: u32,
}

fn scan_esp_image_headers(prefix: &[u8]) -> Vec<EspImageMatch> {
    let mut matches = Vec::new();
    const PROBE_OFFSETS: &[usize] = &[0x0, 0x1000, 0x2000, 0x8000, 0x10000, 0x20000];
    for &off in PROBE_OFFSETS {
        if off + ESP_IMAGE_HEADER_BYTES > prefix.len() {
            continue;
        }
        let h = &prefix[off..off + ESP_IMAGE_HEADER_BYTES];
        if h[0] != 0xe9 {
            continue;
        }
        let seg_count = h[1];
        if seg_count == 0 || seg_count > 16 {
            continue;
        }
        let spi_mode = h[2];
        if spi_mode > 4 {
            continue;
        }
        let entry = u32_le(h, 4);
        if entry == 0 || entry == 0xffff_ffff {
            continue;
        }
        let chip_id = u16_le(h, 12);
        let mapped = match chip_id {
            0x0000 => Some(("esp32", "xtensa")),
            0x0002 => Some(("esp32s2", "xtensa")),
            0x0005 => Some(("esp32c3", "riscv")),
            0x0009 => Some(("esp32s3", "xtensa")),
            0x000c => Some(("esp32c2", "riscv")),
            0x000d => Some(("esp32c6", "riscv")),
            0x0010 => Some(("esp32h2", "riscv")),
            0x0012 => Some(("esp32p4", "riscv")),
            _ => None,
        };
        if let Some((target, isa)) = mapped {
            // Confirm first segment header looks plausible (offset + 24)
            if off + ESP_IMAGE_HEADER_BYTES + 8 <= prefix.len() {
                let seg_len = u32_le(prefix, off + ESP_IMAGE_HEADER_BYTES + 4) as usize;
                if seg_len > 0 && seg_len <= 16 * 1024 * 1024 {
                    matches.push(EspImageMatch {
                        file_offset: off,
                        chip_id,
                        target,
                        isa,
                        entry_point: entry,
                    });
                }
            }
        }
    }
    matches
}

// ---------------------------------------------------------------------------
// Detector 3: Embedded ELF header census
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ElfBucketKey {
    machine: u16,
    cpu_family: &'static str,
    elf_class: u8,
    byte_order: &'static str,
}

struct ElfTally {
    key: ElfBucketKey,
    count: usize,
    sample_locations: Vec<(usize, usize)>,
}

fn map_elf_machine(e_machine: u16, elf_class: u8) -> &'static str {
    match e_machine {
        3 => "x86",
        62 => "x86_64",
        40 => "arm",
        183 => "arm64",
        8 | 10 => {
            if elf_class == 64 {
                "mips64"
            } else {
                "mips"
            }
        }
        20 | 21 => "powerpc",
        243 => "riscv",
        94 => "xtensa",
        4 => "m68k",
        42 => "sh",
        2 | 18 => "sparc",
        43 => "sparc64",
        189 => "microblaze",
        113 => "nios2",
        45 | 93 | 195 => "arc",
        185 => "avr32",
        164 => "hexagon",
        _ => "other",
    }
}

fn scan_embedded_elf_headers(prefix: &[u8]) -> (usize, &'static str, Vec<ElfTally>) {
    let mut buckets: BTreeMap<ElfBucketKey, ElfTally> = BTreeMap::new();
    let mut total_valid = 0usize;
    let mut i = 0usize;
    while i + 52 <= prefix.len() {
        if &prefix[i..i + 4] == b"\x7fELF" {
            let class = prefix[i + 4];
            let data = prefix[i + 5];
            let version = prefix[i + 6];
            if (class == 1 || class == 2) && (data == 1 || data == 2) && version == 1 {
                let ehsize_needed = if class == 1 { 52 } else { 64 };
                if i + ehsize_needed <= prefix.len() {
                    let le = data == 1;
                    let e_type = if le {
                        u16_le(prefix, i + 16)
                    } else {
                        u16_be(prefix, i + 16)
                    };
                    let e_machine = if le {
                        u16_le(prefix, i + 18)
                    } else {
                        u16_be(prefix, i + 18)
                    };
                    let e_ehsize_off = if class == 1 { 40 } else { 52 };
                    let e_ehsize = if le {
                        u16_le(prefix, i + e_ehsize_off)
                    } else {
                        u16_be(prefix, i + e_ehsize_off)
                    };
                    if (1..=4).contains(&e_type) && e_ehsize as usize == ehsize_needed {
                        let elf_class = if class == 1 { 32 } else { 64 };
                        let byte_order = if le { "little" } else { "big" };
                        let cpu_family = map_elf_machine(e_machine, elf_class);
                        let key = ElfBucketKey {
                            machine: e_machine,
                            cpu_family,
                            elf_class,
                            byte_order,
                        };
                        let entry = buckets.entry(key.clone()).or_insert_with(|| ElfTally {
                            key,
                            count: 0,
                            sample_locations: Vec::new(),
                        });
                        entry.count += 1;
                        if entry.sample_locations.len() < 8 {
                            entry.sample_locations.push((i, i + ehsize_needed));
                        }
                        total_valid += 1;
                        i += ehsize_needed;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    let mut tallies: Vec<ElfTally> = buckets.into_values().collect();
    tallies.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));

    let consensus = if total_valid == 0 {
        "absent"
    } else if tallies.len() == 1 {
        "unanimous"
    } else if tallies[0].count * 2 > total_valid {
        "majority"
    } else {
        "mixed"
    };
    (total_valid, consensus, tallies)
}

// ---------------------------------------------------------------------------
// Detector 4: 128-byte aligned Cortex-M vector table load-base candidates
// ---------------------------------------------------------------------------

fn is_plausible_cortex_m_sp(sp: u32) -> bool {
    if sp == 0 || (sp & 0x3) != 0 {
        return false;
    }
    (0x2000_0000..=0x2040_0000).contains(&sp)
        || (0x1000_0000..=0x1004_0000).contains(&sp)
        || (0x2400_0000..=0x2410_0000).contains(&sp)
}

fn scan_cortex_m_vector_tables(prefix: &[u8], total_bytes: usize) -> Vec<CortexMLoadBase> {
    const STANDARD_BASES: &[u32] = &[
        0x0800_0000,
        0x0000_0000,
        0x0801_0000,
        0x0802_0000,
        0x0800_4000,
        0x1000_0000,
        0x6000_0000,
    ];
    let image_span = (total_bytes as u32).max(0x1000);
    let mut results = Vec::new();
    let mut off = 0usize;
    while off + 64 <= prefix.len() {
        let sp = u32_le(prefix, off);
        if !is_plausible_cortex_m_sp(sp) {
            off += 128;
            continue;
        }
        let reset = u32_le(prefix, off + 4);
        if (reset & 1) == 0 || reset < 0x41 || reset == 0xffff_ffff {
            off += 128;
            continue;
        }
        // Check architectural system exception handlers (slots 1..=15, skipping reserved 7..=10, 13)
        let mut handlers = Vec::new();
        let mut valid_count = 0usize;
        let mut invalid = false;
        for slot in 1..16usize {
            let v = u32_le(prefix, off + slot * 4);
            let reserved = matches!(slot, 7 | 8 | 9 | 10 | 13);
            if reserved {
                if v != 0 && v != 0xffff_ffff {
                    // Some bootloaders store checksums in slot 7 (NXP LPC)
                    if slot != 7 {
                        invalid = true;
                        break;
                    }
                }
                continue;
            }
            if v == 0 {
                continue;
            }
            if (v & 1) == 0 || v == 0xffff_ffff {
                invalid = true;
                break;
            }
            handlers.push(v & !1);
            valid_count += 1;
        }
        if invalid || valid_count < 3 {
            off += 128;
            continue;
        }

        let reset_code = reset & !1;
        let min_handler = *handlers.iter().min().unwrap_or(&reset_code);
        let max_handler = *handlers.iter().max().unwrap_or(&reset_code);

        // Try standard flash bases first
        let mut matched_base: Option<(u32, &'static str)> = None;
        for &base in STANDARD_BASES {
            let table_addr = base.wrapping_add(off as u32);
            let end_addr = base.saturating_add(image_span);
            if reset_code >= table_addr
                && reset_code < end_addr
                && min_handler >= base
                && max_handler < end_addr
            {
                matched_base = Some((base, "standard-flash-window"));
                break;
            }
        }
        if matched_base.is_none() {
            let page_base = min_handler & !0xfff;
            let base = page_base.saturating_sub(off as u32);
            if reset_code >= page_base && max_handler < base.saturating_add(image_span) {
                matched_base = Some((base, "page-aligned-minimum-handler"));
            }
        }

        if let Some((base_address, basis)) = matched_base {
            results.push(CortexMLoadBase {
                table_file_offset: off,
                base_address,
                vector_table_address: base_address.wrapping_add(off as u32),
                initial_sp: sp,
                reset_vector: reset,
                reset_code_address: reset_code,
                valid_exception_vectors: valid_count,
                basis,
            });
            if results.len() >= 8 {
                break;
            }
        }
        off += 128;
    }
    results
}

// ---------------------------------------------------------------------------
// Detector 5: Instruction prologue/return signature census
// ---------------------------------------------------------------------------

struct SigHit {
    id: &'static str,
    mnemonic: &'static str,
    alignment: u64,
    hits: usize,
}

struct CensusProfile {
    profile_id: &'static str,
    cpu_family: &'static str,
    isa_mode: &'static str,
    word_size: WordSize,
    byte_order: &'static str,
    alignment: u64,
    signatures: Vec<SigHit>,
}

impl CensusProfile {
    fn total_hits(&self) -> usize {
        self.signatures.iter().map(|s| s.hits).sum()
    }
    fn distinct_matched(&self) -> usize {
        self.signatures.iter().filter(|s| s.hits > 0).count()
    }
    fn meets_threshold(&self) -> bool {
        self.total_hits() >= 4 && self.distinct_matched() >= 2
    }
}

fn run_instruction_census(prefix: &[u8]) -> (Vec<CensusProfile>, Option<usize>, Option<usize>) {
    let mut arm64 = [0usize; 3];
    let mut arm32 = [0usize; 3];
    let mut thumb = [0usize; 3];
    let mut mips_le = [0usize; 3];
    let mut mips_be = [0usize; 3];
    let mut ppc_be = [0usize; 3];
    let mut riscv = [0usize; 3];
    let mut x86 = [0usize; 3];
    let mut x86_64 = [0usize; 3];
    let mut xtensa = [0usize; 2];

    // 4-byte aligned scan
    let mut i = 0usize;
    while i + 4 <= prefix.len() {
        let wle = u32_le(prefix, i);
        let wbe = u32_be(prefix, i);

        // ARM64 LE
        if wle == 0xd65f_03c0 {
            arm64[0] += 1;
        } else if (wle & 0xffc0_7fff) == 0xa980_7bfd && (wle & 0x0020_0000) != 0 {
            // stp x29, x30, [sp, #-imm]!
            arm64[1] += 1;
        } else if wle == 0xd503_233f || wle == 0xd503_23bf {
            arm64[2] += 1;
        }

        // ARM A32 LE
        if wle == 0xe12f_ff1e {
            arm32[0] += 1;
        } else if (wle & 0xffff_f000) == 0xe92d_4000 && (wle & 0x0fff) != 0 {
            arm32[1] += 1;
        } else if (wle & 0xffff_f000) == 0xe8bd_8000 && (wle & 0x0fff) != 0 {
            arm32[2] += 1;
        }

        // MIPS LE
        if wle == 0x03e0_0008 {
            mips_le[0] += 1;
        } else if (wle & 0xffff_8000) == 0x27bd_8000 {
            mips_le[1] += 1;
        } else if (wle & 0xffff_0000) == 0xafbf_0000 {
            mips_le[2] += 1;
        }

        // MIPS BE
        if wbe == 0x03e0_0008 {
            mips_be[0] += 1;
        } else if (wbe & 0xffff_8000) == 0x27bd_8000 {
            mips_be[1] += 1;
        } else if (wbe & 0xffff_0000) == 0xafbf_0000 {
            mips_be[2] += 1;
        }

        // PowerPC BE
        if wbe == 0x4e80_0020 {
            ppc_be[0] += 1;
        } else if wbe == 0x7c08_02a6 {
            ppc_be[1] += 1;
        } else if (wbe & 0xffff_8000) == 0x9421_8000 {
            ppc_be[2] += 1;
        }

        // RISC-V 32-bit LE
        if wle == 0x0000_8067 {
            riscv[0] += 1;
        } else if (wle & 0x000f_ffff) == 0x0001_0113 && (wle & 0x8000_0000) != 0 {
            riscv[1] += 1;
        } else if (wle & 0x01ff_f07f) == 0x0011_2023 || (wle & 0x01ff_f07f) == 0x0011_3023 {
            riscv[2] += 1;
        }

        i += 4;
    }

    // 2-byte aligned scan (Thumb, RISC-V C)
    let mut j = 0usize;
    while j + 2 <= prefix.len() {
        let h = u16_le(prefix, j);
        if h == 0x4770 {
            thumb[0] += 1;
        } else if (h & 0xff00) == 0xb500 {
            thumb[1] += 1;
        } else if (h & 0xff00) == 0xbd00 {
            thumb[2] += 1;
        }
        if h == 0x8082 {
            riscv[0] += 1;
        } else if (h & 0xef83) == 0x7101 {
            riscv[1] += 1;
        }
        j += 2;
    }

    // 1-byte scan (x86 / x86_64 / Xtensa)
    for k in 0..prefix.len() {
        if k + 3 <= prefix.len() && prefix[k..k + 3] == [0x55, 0x89, 0xe5] {
            x86[0] += 1;
        }
        if k + 2 <= prefix.len() && prefix[k..k + 2] == [0x8b, 0xec] {
            x86[1] += 1;
        }
        if k + 2 <= prefix.len() && prefix[k..k + 2] == [0x5d, 0xc3] {
            x86[2] += 1;
            x86_64[2] += 1;
        }
        if k + 4 <= prefix.len() && prefix[k..k + 4] == [0x55, 0x48, 0x89, 0xe5] {
            x86_64[0] += 1;
        }
        if k + 4 <= prefix.len() && prefix[k..k + 4] == [0xf3, 0x0f, 0x1e, 0xfa] {
            x86_64[1] += 1;
        }
        if k + 3 <= prefix.len() && prefix[k] == 0x36 && (prefix[k + 1] & 0x0f) == 0x01 {
            // entry a1, imm
            xtensa[0] += 1;
        }
        if k + 2 <= prefix.len() && prefix[k..k + 2] == [0x1d, 0xf0] {
            // retw.n
            xtensa[1] += 1;
        }
    }

    let mut profiles = vec![
        CensusProfile {
            profile_id: "arm64-le",
            cpu_family: "arm64",
            isa_mode: "standard",
            word_size: WordSize::Bits64,
            byte_order: "little",
            alignment: 4,
            signatures: vec![
                SigHit { id: "arm64_ret", mnemonic: "ret", alignment: 4, hits: arm64[0] },
                SigHit { id: "arm64_stp_fp_lr", mnemonic: "stp x29, x30, [sp, #-imm]!", alignment: 4, hits: arm64[1] },
                SigHit { id: "arm64_paciasp", mnemonic: "paciasp / autiasp", alignment: 4, hits: arm64[2] },
            ],
        },
        CensusProfile {
            profile_id: "arm-a32-le",
            cpu_family: "arm",
            isa_mode: "arm",
            word_size: WordSize::Bits32,
            byte_order: "little",
            alignment: 4,
            signatures: vec![
                SigHit { id: "arm_bx_lr", mnemonic: "bx lr", alignment: 4, hits: arm32[0] },
                SigHit { id: "arm_push_lr", mnemonic: "push {..., lr}", alignment: 4, hits: arm32[1] },
                SigHit { id: "arm_pop_pc", mnemonic: "pop {..., pc}", alignment: 4, hits: arm32[2] },
            ],
        },
        CensusProfile {
            profile_id: "arm-thumb-le",
            cpu_family: "arm",
            isa_mode: "thumb",
            word_size: WordSize::Bits32,
            byte_order: "little",
            alignment: 2,
            signatures: vec![
                SigHit { id: "thumb_bx_lr", mnemonic: "bx lr", alignment: 2, hits: thumb[0] },
                SigHit { id: "thumb_push_lr", mnemonic: "push {..., lr}", alignment: 2, hits: thumb[1] },
                SigHit { id: "thumb_pop_pc", mnemonic: "pop {..., pc}", alignment: 2, hits: thumb[2] },
            ],
        },
        CensusProfile {
            profile_id: "mips-le",
            cpu_family: "mips",
            isa_mode: "standard",
            word_size: WordSize::Unknown,
            byte_order: "little",
            alignment: 4,
            signatures: vec![
                SigHit { id: "mips_le_jr_ra", mnemonic: "jr $ra", alignment: 4, hits: mips_le[0] },
                SigHit { id: "mips_le_addiu_sp", mnemonic: "addiu $sp, $sp, -imm", alignment: 4, hits: mips_le[1] },
                SigHit { id: "mips_le_sw_ra", mnemonic: "sw $ra, off($sp)", alignment: 4, hits: mips_le[2] },
            ],
        },
        CensusProfile {
            profile_id: "mips-be",
            cpu_family: "mips",
            isa_mode: "standard",
            word_size: WordSize::Unknown,
            byte_order: "big",
            alignment: 4,
            signatures: vec![
                SigHit { id: "mips_be_jr_ra", mnemonic: "jr $ra", alignment: 4, hits: mips_be[0] },
                SigHit { id: "mips_be_addiu_sp", mnemonic: "addiu $sp, $sp, -imm", alignment: 4, hits: mips_be[1] },
                SigHit { id: "mips_be_sw_ra", mnemonic: "sw $ra, off($sp)", alignment: 4, hits: mips_be[2] },
            ],
        },
        CensusProfile {
            profile_id: "powerpc-be",
            cpu_family: "powerpc",
            isa_mode: "standard",
            word_size: WordSize::Unknown,
            byte_order: "big",
            alignment: 4,
            signatures: vec![
                SigHit { id: "ppc_blr", mnemonic: "blr", alignment: 4, hits: ppc_be[0] },
                SigHit { id: "ppc_mflr_r0", mnemonic: "mflr r0", alignment: 4, hits: ppc_be[1] },
                SigHit { id: "ppc_stwu_r1", mnemonic: "stwu/stdu r1, -imm(r1)", alignment: 4, hits: ppc_be[2] },
            ],
        },
        CensusProfile {
            profile_id: "riscv-le",
            cpu_family: "riscv",
            isa_mode: "standard",
            word_size: WordSize::Unknown,
            byte_order: "little",
            alignment: 2,
            signatures: vec![
                SigHit { id: "riscv_ret", mnemonic: "ret / c.jr ra", alignment: 2, hits: riscv[0] },
                SigHit { id: "riscv_addi_sp", mnemonic: "addi sp, sp, -imm / c.addi16sp", alignment: 2, hits: riscv[1] },
                SigHit { id: "riscv_sw_ra", mnemonic: "sw/sd ra, off(sp)", alignment: 4, hits: riscv[2] },
            ],
        },
        CensusProfile {
            profile_id: "x86-le",
            cpu_family: "x86",
            isa_mode: "standard",
            word_size: WordSize::Bits32,
            byte_order: "little",
            alignment: 1,
            signatures: vec![
                SigHit { id: "x86_prologue", mnemonic: "push ebp; mov ebp, esp", alignment: 1, hits: x86[0] },
                SigHit { id: "x86_mov_ebp_esp", mnemonic: "mov ebp, esp", alignment: 1, hits: x86[1] },
                SigHit { id: "x86_pop_ebp_ret", mnemonic: "pop ebp; ret", alignment: 1, hits: x86[2] },
            ],
        },
        CensusProfile {
            profile_id: "x86_64-le",
            cpu_family: "x86_64",
            isa_mode: "standard",
            word_size: WordSize::Bits64,
            byte_order: "little",
            alignment: 1,
            signatures: vec![
                SigHit { id: "x86_64_prologue", mnemonic: "push rbp; mov rbp, rsp", alignment: 1, hits: x86_64[0] },
                SigHit { id: "x86_64_endbr64", mnemonic: "endbr64", alignment: 1, hits: x86_64[1] },
                SigHit { id: "x86_64_pop_rbp_ret", mnemonic: "pop rbp; ret", alignment: 1, hits: x86_64[2] },
            ],
        },
        CensusProfile {
            profile_id: "xtensa-le",
            cpu_family: "xtensa",
            isa_mode: "standard",
            word_size: WordSize::Bits32,
            byte_order: "little",
            alignment: 1,
            signatures: vec![
                SigHit { id: "xtensa_entry", mnemonic: "entry a1, imm", alignment: 1, hits: xtensa[0] },
                SigHit { id: "xtensa_retw_n", mnemonic: "retw.n", alignment: 1, hits: xtensa[1] },
            ],
        },
    ];

    profiles.sort_by(|a, b| {
        b.meets_threshold()
            .cmp(&a.meets_threshold())
            .then_with(|| b.total_hits().cmp(&a.total_hits()))
            .then_with(|| b.distinct_matched().cmp(&a.distinct_matched()))
    });

    let leader = if profiles.first().is_some_and(CensusProfile::meets_threshold) {
        Some(0)
    } else {
        None
    };
    let runner_up = if leader.is_some() && profiles.len() > 1 && profiles[1].total_hits() > 0 {
        Some(1)
    } else {
        None
    };
    (profiles, leader, runner_up)
}

// ---------------------------------------------------------------------------
// Detector 6: Embedded ELF dynamic tables (Elf64_Dyn LE probe)
// ---------------------------------------------------------------------------

fn dyn_tag_name(tag: u64) -> Option<&'static str> {
    match tag {
        0 => Some("DT_NULL"),
        1 => Some("DT_NEEDED"),
        2 => Some("DT_PLTRELSZ"),
        4 => Some("DT_HASH"),
        5 => Some("DT_STRTAB"),
        6 => Some("DT_SYMTAB"),
        7 => Some("DT_RELA"),
        8 => Some("DT_RELASZ"),
        9 => Some("DT_RELAENT"),
        10 => Some("DT_STRSZ"),
        11 => Some("DT_SYMENT"),
        17 => Some("DT_REL"),
        18 => Some("DT_RELSZ"),
        20 => Some("DT_PLTREL"),
        23 => Some("DT_JMPREL"),
        _ => None,
    }
}

fn scan_elf_dynamic_tables(prefix: &[u8]) -> Vec<Json> {
    let mut found = Vec::new();
    let mut i = 0usize;
    while i + 64 <= prefix.len() {
        let first_tag = u64_le(prefix, i);
        if matches!(first_tag, 1 | 4 | 5 | 6 | 7 | 17) {
            let mut entries = Vec::new();
            let mut has_strtab = false;
            let mut has_symtab = false;
            let mut has_strsz = false;
            let mut syment_ok = false;
            let mut valid = true;
            let mut cur = i;
            let mut terminated = false;
            while cur + 16 <= prefix.len() && entries.len() < 32 {
                let tag = u64_le(prefix, cur);
                let val = u64_le(prefix, cur + 8);
                if tag == 0 {
                    if val == 0 {
                        terminated = true;
                        cur += 16;
                    }
                    break;
                }
                let Some(name) = dyn_tag_name(tag) else {
                    valid = false;
                    break;
                };
                match tag {
                    5 => has_strtab = true,
                    6 => has_symtab = true,
                    10 => has_strsz = val > 0 && val <= prefix.len() as u64,
                    11 => syment_ok = val == 24,
                    _ => {}
                }
                entries.push(obj(vec![("tag", s(name)), ("value", s(&hex_addr(val)))]));
                cur += 16;
            }
            if valid && terminated && has_strtab && has_symtab && has_strsz && syment_ok {
                found.push(obj(vec![
                    ("file_offset", n_u64(i as u64)),
                    ("end", n_u64(cur as u64)),
                    ("elf_class", n_u64(64)),
                    ("byte_order", s("little")),
                    ("entries", Json::Arr(entries)),
                    ("load_base_candidates", Json::Arr(Vec::new())),
                    ("omitted_load_base_candidates", n_u64(0)),
                ]));
                i = cur;
                if found.len() >= 4 {
                    break;
                }
                continue;
            }
        }
        i += 8;
    }
    found
}

fn scan_firmware_candidates(
    path: &str,
    digest: &str,
    total_bytes: usize,
    prefix: &[u8],
) -> Json {
    let artifact = obj(vec![
        ("path", s(path)),
        ("sha256", s(digest)),
        ("bytes", n_u64(total_bytes as u64)),
    ]);
    let examined = prefix.len();

    if total_bytes == 0 {
        let detectors: Vec<Json> = [
            "uimage-header",
            "esp-image-header",
            "embedded-elf-census",
            "cortex-m-vector-table",
            "instruction-signature-census",
            "elf-dynamic-table",
        ]
        .iter()
        .map(|d| {
            obj(vec![
                ("detector", s(d)),
                ("examined_bytes", n_u64(0)),
                ("status", s("skipped_empty")),
                (
                    "detail",
                    s("Artifact is 0 bytes; no headers or opcodes could be examined."),
                ),
            ])
        })
        .collect();
        return obj(vec![
            ("artifact", artifact),
            ("status", s("unknown")),
            (
                "coverage",
                obj(vec![
                    ("status", s("unknown")),
                    ("examined_bytes", n_u64(0)),
                    ("total_bytes", n_u64(0)),
                ]),
            ),
            ("detectors", Json::Arr(detectors)),
            ("candidates", Json::Arr(Vec::new())),
            (
                "uimage_headers",
                obj(vec![
                    ("total", n_u64(0)),
                    ("omitted", n_u64(0)),
                    ("items", Json::Arr(Vec::new())),
                ]),
            ),
            (
                "elf_census",
                obj(vec![
                    ("total_valid_headers", n_u64(0)),
                    ("distinct_buckets", n_u64(0)),
                    ("omitted_tallies", n_u64(0)),
                    ("consensus", s("absent")),
                    ("tallies", Json::Arr(Vec::new())),
                ]),
            ),
            (
                "instruction_census",
                obj(vec![
                    ("examined_bytes", n_u64(0)),
                    ("leader_profile_id", null()),
                    ("runner_up_profile_id", null()),
                    ("margin_hits", null()),
                    ("profiles", Json::Arr(Vec::new())),
                ]),
            ),
            (
                "elf_dynamic_tables",
                obj(vec![
                    ("total", n_u64(0)),
                    ("omitted", n_u64(0)),
                    ("items", Json::Arr(Vec::new())),
                ]),
            ),
            (
                "limitations",
                strings(&["File size is 0 bytes; CPU architecture and endianness are unknown.".to_string()]),
            ),
        ]);
    }

    let uimages = scan_uimage_headers(prefix);
    let esps = scan_esp_image_headers(prefix);
    let (elf_total, elf_consensus, elf_tallies) = scan_embedded_elf_headers(prefix);
    let cortex_m = scan_cortex_m_vector_tables(prefix, total_bytes);
    let (profiles, leader_idx, runner_up_idx) = run_instruction_census(prefix);
    let dyn_tables = scan_elf_dynamic_tables(prefix);

    let mut unranked: Vec<CandidateRecord> = Vec::new();
    let mut limitations: Vec<String> = Vec::new();

    if examined < total_bytes {
        limitations.push(format!(
            "Prefix scan examined {examined} of {total_bytes} bytes (max_scan_bytes ceiling)."
        ));
    }

    // Embedded ELF candidate
    if (elf_consensus == "unanimous" || elf_consensus == "majority") && !elf_tallies.is_empty() {
        let top = &elf_tallies[0];
        let ws = if top.key.elf_class == 64 {
            WordSize::Bits64
        } else {
            WordSize::Bits32
        };
        let isa_mode = if top.key.cpu_family == "arm" {
            Some("unknown")
        } else {
            Some("standard")
        };
        let ratio = if elf_consensus == "unanimous" {
            "All".to_string()
        } else {
            format!("{} of {elf_total}", top.count)
        };
        unranked.push(CandidateRecord {
            cpu_family: top.key.cpu_family,
            isa_mode,
            word_size: ws,
            byte_order: top.key.byte_order,
            detector: "embedded-elf-census",
            confidence: "observed",
            rationale: format!(
                "{ratio} validated ELF headers declare e_machine {} ({}, ELFCLASS{}, {}-endian).",
                top.key.machine, top.key.cpu_family, top.key.elf_class, top.key.byte_order
            ),
            locations: top.sample_locations.clone(),
            omitted_locations: top.count.saturating_sub(top.sample_locations.len()),
            load_base_candidates: None,
            priority: 1,
        });
    } else if elf_consensus == "mixed" {
        limitations.push(format!(
            "Embedded ELF census found {elf_total} valid ELF headers with no strict majority across {} bucket(s).",
            elf_tallies.len()
        ));
    }

    // uImage candidate
    if let Some(first) = uimages.first() {
        let locs: Vec<(usize, usize)> = uimages
            .iter()
            .take(8)
            .map(|u| (u.file_offset, u.file_offset + UIMAGE_HEADER_BYTES))
            .collect();
        unranked.push(CandidateRecord {
            cpu_family: first.cpu_family,
            isa_mode: if first.cpu_family == "arm" {
                Some("unknown")
            } else {
                None
            },
            word_size: first.word_size,
            byte_order: first.byte_order,
            detector: "uimage-header",
            confidence: "derived",
            rationale: format!(
                "CRC-verified U-Boot uImage header declares ih_arch {} ({}), load {}, entry {}, compression {}.",
                first.raw_ih_arch,
                first.ih_arch_name,
                hex_addr(first.load_address as u64),
                hex_addr(first.entry_point as u64),
                first.ih_comp_name
            ),
            locations: locs,
            omitted_locations: uimages.len().saturating_sub(8),
            load_base_candidates: None,
            priority: 2,
        });
    }

    // ESP image candidate
    if let Some(first) = esps.first() {
        unranked.push(CandidateRecord {
            cpu_family: first.isa,
            isa_mode: Some("standard"),
            word_size: WordSize::Bits32,
            byte_order: "little",
            detector: "esp-image-header",
            confidence: "derived",
            rationale: format!(
                "ESP-IDF image header at file offset {} declares chip_id 0x{:04x} ({}, {}) and entry {}.",
                hex_addr(first.file_offset as u64),
                first.chip_id,
                first.target,
                first.isa,
                hex_addr(first.entry_point as u64)
            ),
            locations: esps
                .iter()
                .map(|m| (m.file_offset, m.file_offset + ESP_IMAGE_HEADER_BYTES))
                .collect(),
            omitted_locations: 0,
            load_base_candidates: None,
            priority: 2,
        });
    }

    // Cortex-M vector table candidate
    if !cortex_m.is_empty() {
        let locs: Vec<(usize, usize)> = cortex_m
            .iter()
            .map(|c| (c.table_file_offset, c.table_file_offset + 64))
            .collect();
        let top = &cortex_m[0];
        let rationale = format!(
            "128-byte aligned Cortex-M vector table at {} has InitialSP {} and {} Thumb exception vectors implying load base {} ({}).",
            hex_addr(top.table_file_offset as u64),
            hex_addr(top.initial_sp as u64),
            top.valid_exception_vectors,
            hex_addr(top.base_address as u64),
            top.basis
        );
        unranked.push(CandidateRecord {
            cpu_family: "arm",
            isa_mode: Some("thumb"),
            word_size: WordSize::Bits32,
            byte_order: "little",
            detector: "cortex-m-vector-table",
            confidence: "derived",
            rationale,
            locations: locs,
            omitted_locations: 0,
            load_base_candidates: Some(cortex_m),
            priority: 2,
        });
    }

    // Instruction signature census candidate
    if let Some(li) = leader_idx {
        let lead = &profiles[li];
        let margin = runner_up_idx
            .map(|ri| lead.total_hits().saturating_sub(profiles[ri].total_hits()))
            .unwrap_or_else(|| lead.total_hits());
        unranked.push(CandidateRecord {
            cpu_family: lead.cpu_family,
            isa_mode: Some(lead.isa_mode),
            word_size: lead.word_size,
            byte_order: lead.byte_order,
            detector: "instruction-signature-census",
            confidence: "inferred",
            rationale: format!(
                "Instruction signature census led by {} with {} hits across {} distinct signatures (margin {} over runner-up).",
                lead.profile_id,
                lead.total_hits(),
                lead.distinct_matched(),
                margin
            ),
            locations: vec![(0, examined)],
            omitted_locations: 0,
            load_base_candidates: None,
            priority: 3,
        });
    }

    unranked.sort_by_key(|c| c.priority);

    let mut candidates_json = Vec::new();
    for (idx, cand) in unranked.iter().enumerate() {
        let locs: Vec<Json> = cand
            .locations
            .iter()
            .map(|&(start, end)| obj(vec![("start", n_u64(start as u64)), ("end", n_u64(end as u64))]))
            .collect();
        let top_base = cand
            .load_base_candidates
            .as_ref()
            .and_then(|v| v.first());
        let support = build_raw_binary_suggestion(
            cand.cpu_family,
            cand.byte_order,
            cand.word_size,
            cand.isa_mode,
            top_base,
        );
        let mut fields = vec![
            ("rank", n_u64((idx + 1) as u64)),
            ("cpu_family", s(cand.cpu_family)),
        ];
        if let Some(im) = cand.isa_mode {
            fields.push(("isa_mode", s(im)));
        }
        fields.push(("word_size", cand.word_size.to_json()));
        fields.push(("byte_order", s(cand.byte_order)));
        fields.push(("detector", s(cand.detector)));
        fields.push(("confidence", s(cand.confidence)));
        fields.push(("rationale", s(&cand.rationale)));
        fields.push(("locations", Json::Arr(locs)));
        fields.push(("omitted_locations", n_u64(cand.omitted_locations as u64)));
        if let Some(bases) = &cand.load_base_candidates {
            fields.push((
                "load_base_candidates",
                Json::Arr(bases.iter().map(CortexMLoadBase::to_json).collect()),
            ));
        }
        fields.push(("raw_binary_support", support));
        candidates_json.push(obj(fields));
    }

    let uimage_items: Vec<Json> = uimages
        .iter()
        .take(16)
        .map(|u| {
            obj(vec![
                ("file_offset", n_u64(u.file_offset as u64)),
                ("header_end", n_u64((u.file_offset + UIMAGE_HEADER_BYTES) as u64)),
                ("raw_ih_arch", n_u64(u.raw_ih_arch as u64)),
                ("ih_arch_name", s(u.ih_arch_name)),
                ("raw_ih_comp", n_u64(u.raw_ih_comp as u64)),
                ("ih_comp_name", s(u.ih_comp_name)),
                ("ih_type_name", s(u.ih_type_name)),
                ("load_address", s(&hex_addr(u.load_address as u64))),
                ("entry_point", s(&hex_addr(u.entry_point as u64))),
                ("payload_size", n_u64(u.payload_size as u64)),
                (
                    "image_name",
                    u.image_name.as_ref().map(|t| s(t)).unwrap_or_else(null),
                ),
                (
                    "payload_mapping_note",
                    s("Load and entry addresses apply to the payload after the 64-byte header (and after decompression if compressed)."),
                ),
            ])
        })
        .collect();

    let elf_tally_items: Vec<Json> = elf_tallies
        .iter()
        .take(16)
        .map(|t| {
            let sample_locs: Vec<Json> = t
                .sample_locations
                .iter()
                .map(|&(start, end)| {
                    obj(vec![("start", n_u64(start as u64)), ("end", n_u64(end as u64))])
                })
                .collect();
            obj(vec![
                ("machine", n_u64(t.key.machine as u64)),
                ("cpu_family", s(t.key.cpu_family)),
                ("elf_class", n_u64(t.key.elf_class as u64)),
                ("byte_order", s(t.key.byte_order)),
                ("mips_declarations", null()),
                ("count", n_u64(t.count as u64)),
                ("sample_locations", Json::Arr(sample_locs)),
                (
                    "omitted_locations",
                    n_u64(t.count.saturating_sub(t.sample_locations.len()) as u64),
                ),
            ])
        })
        .collect();

    let kib = (examined as f64 / 1024.0).max(1.0 / 1024.0);
    let profiles_json: Vec<Json> = profiles
        .iter()
        .map(|p| {
            let total = p.total_hits();
            let density = ((total as f64 / kib) * 100.0).round() / 100.0;
            let sigs: Vec<Json> = p
                .signatures
                .iter()
                .map(|sg| {
                    obj(vec![
                        ("id", s(sg.id)),
                        ("mnemonic", s(sg.mnemonic)),
                        ("alignment", n_u64(sg.alignment)),
                        ("hits", n_u64(sg.hits as u64)),
                    ])
                })
                .collect();
            obj(vec![
                ("profile_id", s(p.profile_id)),
                ("cpu_family", s(p.cpu_family)),
                ("isa_mode", s(p.isa_mode)),
                ("word_size", p.word_size.to_json()),
                ("byte_order", s(p.byte_order)),
                ("alignment", n_u64(p.alignment)),
                ("total_hits", n_u64(total as u64)),
                ("distinct_signatures_matched", n_u64(p.distinct_matched() as u64)),
                ("density_per_kib", Json::Num(format!("{density}"))),
                ("meets_threshold", flag(p.meets_threshold())),
                ("signatures", Json::Arr(sigs)),
            ])
        })
        .collect();

    let leader_id = leader_idx.map(|i| s(profiles[i].profile_id)).unwrap_or_else(null);
    let runner_up_id = runner_up_idx
        .map(|i| s(profiles[i].profile_id))
        .unwrap_or_else(null);
    let margin_hits = match (leader_idx, runner_up_idx) {
        (Some(li), Some(ri)) => n_u64(profiles[li].total_hits().saturating_sub(profiles[ri].total_hits()) as u64),
        (Some(li), None) => n_u64(profiles[li].total_hits() as u64),
        _ => null(),
    };

    let has_cortex_m = unranked.iter().any(|c| c.detector == "cortex-m-vector-table");
    let detectors = vec![
        obj(vec![
            ("detector", s("uimage-header")),
            ("examined_bytes", n_u64(examined as u64)),
            ("status", s(if uimages.is_empty() { "no_match" } else { "matched" })),
            ("detail", s(&format!("Found {} CRC-verified U-Boot uImage header(s).", uimages.len()))),
        ]),
        obj(vec![
            ("detector", s("esp-image-header")),
            ("examined_bytes", n_u64(examined as u64)),
            ("status", s(if esps.is_empty() { "no_match" } else { "matched" })),
            ("detail", s(&format!("Found {} ESP-IDF image header(s).", esps.len()))),
        ]),
        obj(vec![
            ("detector", s("embedded-elf-census")),
            ("examined_bytes", n_u64(examined as u64)),
            (
                "status",
                s(match elf_consensus {
                    "unanimous" | "majority" => "matched",
                    "mixed" => "mixed",
                    _ => "no_match",
                }),
            ),
            ("detail", s(&format!("Found {elf_total} validated ELF header(s); consensus={elf_consensus}."))),
        ]),
        obj(vec![
            ("detector", s("cortex-m-vector-table")),
            ("examined_bytes", n_u64(examined as u64)),
            ("status", s(if has_cortex_m { "matched" } else { "no_match" })),
            ("detail", s(if has_cortex_m { "Matched 128-byte aligned Cortex-M vector table." } else { "No Cortex-M vector table matched." })),
        ]),
        obj(vec![
            ("detector", s("instruction-signature-census")),
            ("examined_bytes", n_u64(examined as u64)),
            ("status", s(if leader_idx.is_some() { "matched" } else { "no_match" })),
            ("detail", s(if let Some(li) = leader_idx { profiles[li].profile_id } else { "No instruction profile met threshold." })),
        ]),
        obj(vec![
            ("detector", s("elf-dynamic-table")),
            ("examined_bytes", n_u64(examined as u64)),
            ("status", s(if dyn_tables.is_empty() { "no_match" } else { "matched" })),
            ("detail", s(&format!("Found {} ELF dynamic table(s).", dyn_tables.len()))),
        ]),
    ];

    let status = if candidates_json.is_empty() {
        limitations.push("No firmware container header, vector table, or instruction signature profile qualified.".to_string());
        "unknown"
    } else {
        "candidates_found"
    };
    let cov_status = if examined < total_bytes {
        "partial"
    } else {
        "complete"
    };

    obj(vec![
        ("artifact", artifact),
        ("status", s(status)),
        (
            "coverage",
            obj(vec![
                ("status", s(cov_status)),
                ("examined_bytes", n_u64(examined as u64)),
                ("total_bytes", n_u64(total_bytes as u64)),
            ]),
        ),
        ("detectors", Json::Arr(detectors)),
        ("candidates", Json::Arr(candidates_json)),
        (
            "uimage_headers",
            obj(vec![
                ("total", n_u64(uimages.len() as u64)),
                ("omitted", n_u64(uimages.len().saturating_sub(uimage_items.len()) as u64)),
                ("items", Json::Arr(uimage_items)),
            ]),
        ),
        (
            "elf_census",
            obj(vec![
                ("total_valid_headers", n_u64(elf_total as u64)),
                ("distinct_buckets", n_u64(elf_tallies.len() as u64)),
                (
                    "omitted_tallies",
                    n_u64(elf_tallies.len().saturating_sub(elf_tally_items.len()) as u64),
                ),
                ("consensus", s(elf_consensus)),
                ("tallies", Json::Arr(elf_tally_items)),
            ]),
        ),
        (
            "instruction_census",
            obj(vec![
                ("examined_bytes", n_u64(examined as u64)),
                ("leader_profile_id", leader_id),
                ("runner_up_profile_id", runner_up_id),
                ("margin_hits", margin_hits),
                ("profiles", Json::Arr(profiles_json)),
            ]),
        ),
        (
            "elf_dynamic_tables",
            obj(vec![
                ("total", n_u64(dyn_tables.len() as u64)),
                ("omitted", n_u64(0)),
                ("items", Json::Arr(dyn_tables)),
            ]),
        ),
        ("limitations", strings(&limitations)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmware_candidates_ranks_cortex_m_vector_table_and_uimage_header() {
        let dir = crate::root_hygiene::test_fixture_root("c81-fw-candidates");

        // Fixture 1: Cortex-M flash image at 0x08000000 with Thumb prologues/epilogues
        let mut cm = vec![0u8; 512];
        let vectors: [u32; 8] = [
            0x2002_0000, // Initial SP in SRAM
            0x0800_0041, // Reset_Handler (Thumb)
            0x0800_0061, // NMI_Handler
            0x0800_0065, // HardFault_Handler
            0x0800_0069, // MemManage_Handler
            0x0800_006d, // BusFault_Handler
            0x0800_0071, // UsageFault_Handler
            0,           // Reserved
        ];
        for (i, w) in vectors.iter().enumerate() {
            cm[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        // Append Thumb functions (push {r4, lr} = 0xb510, bx lr = 0x4770, pop {r4, pc} = 0xbd10)
        let mut off = 0x40usize;
        for _ in 0..8 {
            cm[off..off + 2].copy_from_slice(&0xb510u16.to_le_bytes());
            cm[off + 2..off + 4].copy_from_slice(&0xbd10u16.to_le_bytes());
            cm[off + 4..off + 6].copy_from_slice(&0x4770u16.to_le_bytes());
            off += 6;
        }
        let cm_path = dir.join("cortex_m.bin");
        fs::write(&cm_path, &cm).expect("write cortex_m fixture");

        let out = super::super::call(
            "inspect_firmware_architecture_candidates",
            &obj(vec![("path", s(cm_path.to_str().unwrap()))]),
        )
        .expect("inspect cortex_m");
        assert_eq!(out.get("status").unwrap().text().unwrap(), "candidates_found");
        let cands = out.get("candidates").unwrap().array().unwrap();
        assert!(!cands.is_empty());
        assert_eq!(cands[0].get("cpu_family").unwrap().text().unwrap(), "arm");
        assert_eq!(cands[0].get("isa_mode").unwrap().text().unwrap(), "thumb");
        assert_eq!(
            cands[0].get("detector").unwrap().text().unwrap(),
            "cortex-m-vector-table"
        );
        let bases = cands[0].get("load_base_candidates").unwrap().array().unwrap();
        assert_eq!(bases[0].get("base_address").unwrap().text().unwrap(), "0x8000000");

        // Fixture 2: CRC-verified U-Boot uImage declaring MIPS kernel
        let mut uimg = vec![0u8; 128];
        uimg[0..4].copy_from_slice(&UIMAGE_MAGIC.to_be_bytes());
        uimg[12..16].copy_from_slice(&64u32.to_be_bytes()); // payload size
        uimg[16..20].copy_from_slice(&0x8001_0000u32.to_be_bytes()); // load
        uimg[20..24].copy_from_slice(&0x8001_0040u32.to_be_bytes()); // entry
        uimg[29] = 5; // MIPS
        uimg[30] = 2; // kernel
        uimg[31] = 1; // gzip
        uimg[32..42].copy_from_slice(b"Linux-MIPS");
        let hcrc = crc32(&uimg[0..64]);
        uimg[4..8].copy_from_slice(&hcrc.to_be_bytes());
        let uimg_path = dir.join("kernel.uimg");
        fs::write(&uimg_path, &uimg).expect("write uimage fixture");

        let out2 = super::super::call(
            "inspect_firmware_architecture_candidates",
            &obj(vec![("path", s(uimg_path.to_str().unwrap()))]),
        )
        .expect("inspect uimage");
        let cands2 = out2.get("candidates").unwrap().array().unwrap();
        assert_eq!(cands2[0].get("cpu_family").unwrap().text().unwrap(), "mips");
        assert_eq!(cands2[0].get("detector").unwrap().text().unwrap(), "uimage-header");
    }
}
