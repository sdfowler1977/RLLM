//! Multi-format binary image loader for the emulator and solver.
//!
//! Parses ELF32/ELF64 (x86-64, AArch64, RISC-V, MIPS), PE32+ (x64 and
//! ARM64), and Mach-O 64-bit (including Fat/Universal) into one loaded
//! image the concrete and symbolic machines share. Novel Rust; no
//! third-party dependency.

use std::collections::BTreeMap;

const MAX_SECTIONS: usize = 4096;
const MAX_SYMBOLS: usize = 1_000_000;
const MAX_NAME_BYTES: usize = 4096;
const MAX_RELA_ENTRIES: usize = 1_000_000;
const MAX_SEG_BYTES: u64 = 1 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Arch {
    X86_64,
    AArch64,
    RiscV64,
    RiscV32,
    Mips64,
    Mips32,
}

impl Arch {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86-64",
            Arch::AArch64 => "aarch64",
            Arch::RiscV64 => "riscv64",
            Arch::RiscV32 => "riscv32",
            Arch::Mips64 => "mips64",
            Arch::Mips32 => "mips32",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImageFormat {
    Elf,
    Pe,
    MachO,
}

impl ImageFormat {
    pub(crate) fn name(self) -> &'static str {
        match self {
            ImageFormat::Elf => "ELF",
            ImageFormat::Pe => "PE",
            ImageFormat::MachO => "Mach-O",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallingConv {
    SysV64,
    Win64,
    Aapcs64,
    RiscV,
    MipsO32,
    MipsN64,
}

impl CallingConv {
    pub(crate) fn name(self) -> &'static str {
        match self {
            CallingConv::SysV64 => "System V AMD64",
            CallingConv::Win64 => "Windows x64",
            CallingConv::Aapcs64 => "AAPCS64",
            CallingConv::RiscV => "RISC-V",
            CallingConv::MipsO32 => "MIPS O32",
            CallingConv::MipsN64 => "MIPS N64",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endian {
    Little,
    Big,
}

#[derive(Clone, Debug)]
pub(crate) struct Seg {
    pub(crate) vaddr: u64,
    pub(crate) memsz: u64,
    pub(crate) data: Vec<u8>,
    pub(crate) writable: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct LoadedImage {
    pub(crate) entry: u64,
    pub(crate) segs: Vec<Seg>,
    pub(crate) syms: BTreeMap<String, u64>,
    pub(crate) addr_names: BTreeMap<u64, String>,
    pub(crate) got_symbols: BTreeMap<u64, String>,
    pub(crate) plt_range: Option<(u64, u64)>,
    pub(crate) arch: Arch,
    pub(crate) format: ImageFormat,
    pub(crate) abi: CallingConv,
    pub(crate) endian: Endian,
    pub(crate) word_bits: u8,
    /// True when the image uses the RISC-V soft-float ABI (floats in GP).
    pub(crate) soft_float: bool,
}

pub(crate) fn load_image(bytes: &[u8]) -> Result<LoadedImage, String> {
    if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" {
        return parse_elf(bytes);
    }
    if bytes.len() >= 2 && bytes[0] == b'M' && bytes[1] == b'Z' {
        return parse_pe(bytes);
    }
    if bytes.len() >= 4 {
        let magic = u32le(bytes, 0).unwrap_or(0);
        if magic == 0xfeed_facf {
            return parse_macho(bytes, 0, bytes.len());
        }
        if magic == 0xcafe_babe || magic == 0xbeba_feca {
            return parse_fat_macho(bytes);
        }
    }
    Err("the target is not an ELF, PE, or Mach-O image".into())
}

fn u16le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn u64le(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}
fn u16be(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn u32be(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn u64be(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn u16_e(b: &[u8], at: usize, be: bool) -> Option<u16> {
    if be { u16be(b, at) } else { u16le(b, at) }
}
fn u32_e(b: &[u8], at: usize, be: bool) -> Option<u32> {
    if be { u32be(b, at) } else { u32le(b, at) }
}
fn u64_e(b: &[u8], at: usize, be: bool) -> Option<u64> {
    if be { u64be(b, at) } else { u64le(b, at) }
}

fn c_str(bytes: &[u8], at: usize) -> Option<String> {
    let rest = bytes.get(at..)?;
    let end = rest.iter().position(|byte| *byte == 0).unwrap_or(rest.len());
    String::from_utf8(rest[..end].to_vec()).ok()
}

fn insert_sym(
    syms: &mut BTreeMap<String, u64>,
    addr_names: &mut BTreeMap<u64, String>,
    name: String,
    addr: u64,
) {
    insert_sym_ex(syms, addr_names, name, addr, false);
}

/// Insert a symbol. When `allow_zero` is set, a defined symbol may live at
/// address 0 (Mach-O MH_OBJECT N_SECT). ELF/PE keep `allow_zero == false`.
fn insert_sym_ex(
    syms: &mut BTreeMap<String, u64>,
    addr_names: &mut BTreeMap<u64, String>,
    name: String,
    addr: u64,
    allow_zero: bool,
) {
    if name.is_empty() || name.len() > MAX_NAME_BYTES || (addr == 0 && !allow_zero) {
        return;
    }
    let vacant = syms.get(&name).map_or(true, |held| addr < *held);
    if vacant {
        syms.insert(name.clone(), addr);
    }
    addr_names.entry(addr).or_insert_with(|| name.clone());
}

fn insert_sym_underscore(
    syms: &mut BTreeMap<String, u64>,
    addr_names: &mut BTreeMap<u64, String>,
    name: String,
    addr: u64,
) {
    insert_sym_underscore_ex(syms, addr_names, name, addr, false);
}

fn insert_sym_underscore_ex(
    syms: &mut BTreeMap<String, u64>,
    addr_names: &mut BTreeMap<u64, String>,
    name: String,
    addr: u64,
    allow_zero: bool,
) {
    insert_sym_ex(syms, addr_names, name.clone(), addr, allow_zero);
    if let Some(stripped) = name.strip_prefix('_') {
        if !stripped.is_empty() {
            insert_sym_ex(syms, addr_names, stripped.to_string(), addr, allow_zero);
        }
    } else {
        insert_sym_ex(syms, addr_names, format!("_{name}"), addr, allow_zero);
    }
}

fn load_seg(bytes: &[u8], offset: usize, filesz: u64, memsz: u64, vaddr: u64, writable: bool) -> Option<Seg> {
    if memsz == 0 || memsz > MAX_SEG_BYTES {
        return None;
    }
    let file_end = offset.checked_add(filesz as usize).unwrap_or(usize::MAX);
    let file_bytes = bytes.get(offset..file_end.min(bytes.len())).unwrap_or(&[]);
    let mut data = vec![0u8; memsz as usize];
    let copy = file_bytes.len().min(data.len());
    data[..copy].copy_from_slice(&file_bytes[..copy]);
    Some(Seg { vaddr, memsz, data, writable })
}

fn read_va_byte(segs: &[Seg], va: u64) -> Option<u8> {
    for seg in segs {
        if va >= seg.vaddr && va - seg.vaddr < seg.data.len() as u64 {
            return Some(seg.data[(va - seg.vaddr) as usize]);
        }
    }
    None
}

fn read_va(segs: &[Seg], va: u64, len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(read_va_byte(segs, va + i as u64)?);
    }
    Some(out)
}

// ------------------------------------------------------------------ ELF

fn parse_elf(bytes: &[u8]) -> Result<LoadedImage, String> {
    if bytes.len() < 52 {
        return Err("the ELF header is truncated".into());
    }
    let class = bytes[4]; // 1=32, 2=64
    let data = bytes[5]; // 1=LE, 2=BE
    if class != 1 && class != 2 {
        return Err(format!("unsupported ELF class {class}"));
    }
    if data != 1 && data != 2 {
        return Err(format!("unsupported ELF data encoding {data}"));
    }
    let be = data == 2;
    let is64 = class == 2;
    let etype = u16_e(bytes, 16, be).unwrap_or(0);
    if etype != 2 && etype != 3 {
        return Err(format!(
            "the target is ELF type {etype}; emulate a linked image (ET_EXEC 2 or ET_DYN 3)"
        ));
    }
    let machine = u16_e(bytes, 18, be).unwrap_or(0);
    let (arch, abi, word_bits) = match machine {
        0x3e => (Arch::X86_64, CallingConv::SysV64, 64u8),
        0xb7 => (Arch::AArch64, CallingConv::Aapcs64, 64),
        0xf3 => {
            // Soft-float when EF_RISCV_FLOAT_ABI is SOFT (bits 0..2 of e_flags == 0).
            if is64 {
                (Arch::RiscV64, CallingConv::RiscV, 64)
            } else {
                (Arch::RiscV32, CallingConv::RiscV, 32)
            }
        }
        0x08 => {
            // EF_MIPS_ABI2 / 64-bit: e_flags bit patterns; prefer class.
            let flags = if is64 {
                u32_e(bytes, 48, be).unwrap_or(0)
            } else {
                u32_e(bytes, 36, be).unwrap_or(0)
            };
            let is_mips64 = is64 || (flags & 0x0000_2000 != 0) || (flags & 0x8000_0000 != 0);
            if is_mips64 {
                (Arch::Mips64, CallingConv::MipsN64, 64)
            } else {
                (Arch::Mips32, CallingConv::MipsO32, 32)
            }
        }
        other => {
            return Err(format!(
                "the target machine {other:#x} is not x86-64, AArch64, RISC-V, or MIPS"
            ));
        }
    };
    let endian = if be { Endian::Big } else { Endian::Little };
    // ELF e_flags: for RISC-V, EF_RISCV_FLOAT_ABI (mask 0x6) == 0 is soft-float.
    let e_flags = if is64 {
        u32_e(bytes, 48, be).unwrap_or(0)
    } else {
        u32_e(bytes, 36, be).unwrap_or(0)
    };
    let soft_float = matches!(arch, Arch::RiscV64 | Arch::RiscV32) && (e_flags & 0x6) == 0;

    let (entry, phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if is64 {
        if bytes.len() < 64 {
            return Err("the ELF64 header is truncated".into());
        }
        (
            u64_e(bytes, 24, be).unwrap_or(0),
            u64_e(bytes, 32, be).unwrap_or(0) as usize,
            u64_e(bytes, 40, be).unwrap_or(0) as usize,
            u16_e(bytes, 54, be).unwrap_or(0) as usize,
            u16_e(bytes, 56, be).unwrap_or(0) as usize,
            u16_e(bytes, 58, be).unwrap_or(0) as usize,
            u16_e(bytes, 60, be).unwrap_or(0) as usize,
            u16_e(bytes, 62, be).unwrap_or(0) as usize,
        )
    } else {
        (
            u32_e(bytes, 24, be).unwrap_or(0) as u64,
            u32_e(bytes, 28, be).unwrap_or(0) as usize,
            u32_e(bytes, 32, be).unwrap_or(0) as usize,
            u16_e(bytes, 42, be).unwrap_or(0) as usize,
            u16_e(bytes, 44, be).unwrap_or(0) as usize,
            u16_e(bytes, 46, be).unwrap_or(0) as usize,
            u16_e(bytes, 48, be).unwrap_or(0) as usize,
            u16_e(bytes, 50, be).unwrap_or(0) as usize,
        )
    };

    let mut segs: Vec<Seg> = Vec::new();
    let ph_size = if is64 { 56 } else { 32 };
    let phentsize = if phentsize == 0 { ph_size } else { phentsize };
    for index in 0..phnum {
        let at = phoff + index * phentsize;
        let p_type = u32_e(bytes, at, be).unwrap_or(0);
        if p_type != 1 {
            continue;
        }
        let (p_flags, p_offset, vaddr, filesz, memsz) = if is64 {
            (
                u32_e(bytes, at + 4, be).unwrap_or(0),
                u64_e(bytes, at + 8, be).unwrap_or(0) as usize,
                u64_e(bytes, at + 16, be).unwrap_or(0),
                u64_e(bytes, at + 32, be).unwrap_or(0),
                u64_e(bytes, at + 40, be).unwrap_or(0),
            )
        } else {
            (
                u32_e(bytes, at + 24, be).unwrap_or(0),
                u32_e(bytes, at + 4, be).unwrap_or(0) as usize,
                u32_e(bytes, at + 8, be).unwrap_or(0) as u64,
                u32_e(bytes, at + 16, be).unwrap_or(0) as u64,
                u32_e(bytes, at + 20, be).unwrap_or(0) as u64,
            )
        };
        if let Some(seg) = load_seg(bytes, p_offset, filesz, memsz, vaddr, p_flags & 2 != 0) {
            segs.push(seg);
        }
    }
    if segs.is_empty() {
        return Err("the target names no loadable segments".into());
    }

    let mut syms: BTreeMap<String, u64> = BTreeMap::new();
    let mut addr_names: BTreeMap<u64, String> = BTreeMap::new();
    let mut got_symbols: BTreeMap<u64, String> = BTreeMap::new();
    let mut ifunc_names: BTreeMap<u64, String> = BTreeMap::new();
    let mut plt_range: Option<(u64, u64)> = None;

    let sh_size = if is64 { 64 } else { 40 };
    let shentsize = if shentsize == 0 { sh_size } else { shentsize };
    let sym_entsize = if is64 { 24 } else { 16 };

    if shoff != 0 && shnum != 0 && shnum <= MAX_SECTIONS && shentsize >= sh_size {
        // (name_idx, stype, addr, offset, size, link, entsize)
        let mut sections: Vec<(u32, u32, u64, u64, u64, u32, u64)> = Vec::new();
        for index in 0..shnum {
            let at = shoff + index * shentsize;
            if is64 {
                sections.push((
                    u32_e(bytes, at, be).unwrap_or(0),
                    u32_e(bytes, at + 4, be).unwrap_or(0),
                    u64_e(bytes, at + 16, be).unwrap_or(0),
                    u64_e(bytes, at + 24, be).unwrap_or(0),
                    u64_e(bytes, at + 32, be).unwrap_or(0),
                    u32_e(bytes, at + 40, be).unwrap_or(0),
                    u64_e(bytes, at + 56, be).unwrap_or(0),
                ));
            } else {
                sections.push((
                    u32_e(bytes, at, be).unwrap_or(0),
                    u32_e(bytes, at + 4, be).unwrap_or(0),
                    u32_e(bytes, at + 12, be).unwrap_or(0) as u64,
                    u32_e(bytes, at + 16, be).unwrap_or(0) as u64,
                    u32_e(bytes, at + 20, be).unwrap_or(0) as u64,
                    u32_e(bytes, at + 24, be).unwrap_or(0),
                    u32_e(bytes, at + 36, be).unwrap_or(0) as u64,
                ));
            }
        }
        let sec_name = |index: usize| -> String {
            let Some((name_idx, _, _, _, _, _, _)) = sections.get(index) else {
                return String::new();
            };
            let Some((_, _, _, stroff, strsize, _, _)) = sections.get(shstrndx) else {
                return String::new();
            };
            let table = bytes
                .get(*stroff as usize..(*stroff + *strsize).min(bytes.len() as u64) as usize)
                .unwrap_or(&[]);
            c_str(table, *name_idx as usize).unwrap_or_default()
        };
        for index in 0..sections.len().min(MAX_SECTIONS) {
            let (_, stype, addr, offset, size, link, entsize) = sections[index];
            let name = sec_name(index);
            if name == ".plt" || name == ".plt.sec" || name == ".plt.got" {
                plt_range = Some((addr, addr + size));
            }
            let ent = if entsize == 0 { sym_entsize as u64 } else { entsize };
            if (stype == 2 || stype == 11) && ent as usize == sym_entsize && size >= ent {
                let count = (size / ent).min(MAX_SYMBOLS as u64) as usize;
                let strings = sections.get(link as usize).map(|(_, _, _, off, sz, _, _)| {
                    bytes
                        .get(*off as usize..(*off + *sz).min(bytes.len() as u64) as usize)
                        .unwrap_or(&[])
                        .to_vec()
                });
                if let Some(strings) = strings {
                    for entry in 0..count {
                        let at = offset as usize + entry * sym_entsize;
                        let (name_off, info, addr_val) = if is64 {
                            (
                                u32_e(bytes, at, be).unwrap_or(0),
                                bytes.get(at + 4).copied().unwrap_or(0),
                                u64_e(bytes, at + 8, be).unwrap_or(0),
                            )
                        } else {
                            (
                                u32_e(bytes, at, be).unwrap_or(0),
                                bytes.get(at + 12).copied().unwrap_or(0),
                                u32_e(bytes, at + 4, be).unwrap_or(0) as u64,
                            )
                        };
                        let sym_type = info & 0xf;
                        if sym_type != 2 && sym_type != 10 {
                            continue;
                        }
                        let Some(sym_name) = c_str(&strings, name_off as usize) else {
                            continue;
                        };
                        if sym_name.is_empty() || sym_name.len() > MAX_NAME_BYTES {
                            continue;
                        }
                        if sym_type == 10 {
                            if addr_val != 0 {
                                ifunc_names.entry(addr_val).or_insert_with(|| sym_name.clone());
                            }
                            continue;
                        }
                        insert_sym(&mut syms, &mut addr_names, sym_name, addr_val);
                    }
                }
            }
        }
        // Relocations: SHT_RELA (4) and SHT_REL (9).
        for index in 0..sections.len().min(MAX_SECTIONS) {
            let (_, stype, _, offset, size, link, entsize) = sections[index];
            let is_rela = stype == 4;
            let is_rel = stype == 9;
            if !is_rela && !is_rel {
                continue;
            }
            let default_ent = if is64 {
                if is_rela { 24 } else { 16 }
            } else if is_rela {
                12
            } else {
                8
            };
            let ent = if entsize == 0 { default_ent } else { entsize as usize };
            if size < ent as u64 {
                continue;
            }
            let count = (size / ent as u64).min(MAX_RELA_ENTRIES as u64) as usize;
            let symtab = sections.get(link as usize);
            let (sym_off, sym_count) = match symtab {
                Some((_, _, _, off, sz, _, es)) => {
                    let es = if *es == 0 { sym_entsize as u64 } else { *es };
                    (*off as usize, (*sz / es) as usize)
                }
                None => (0, 0),
            };
            let strtab_index = symtab.map(|(_, _, _, _, _, link2, _)| *link2 as usize);
            let strings = strtab_index
                .and_then(|i| sections.get(i))
                .map(|(_, _, _, off, sz, _, _)| {
                    bytes
                        .get(*off as usize..(*off + *sz).min(bytes.len() as u64) as usize)
                        .unwrap_or(&[])
                        .to_vec()
                });
            for entry in 0..count {
                let at = offset as usize + entry * ent;
                let (r_offset, r_info, r_addend) = if is64 {
                    let off = u64_e(bytes, at, be).unwrap_or(0);
                    let info = u64_e(bytes, at + 8, be).unwrap_or(0);
                    let addend = if is_rela {
                        u64_e(bytes, at + 16, be).unwrap_or(0)
                    } else {
                        0
                    };
                    (off, info, addend)
                } else {
                    let off = u32_e(bytes, at, be).unwrap_or(0) as u64;
                    let info = u32_e(bytes, at + 4, be).unwrap_or(0) as u64;
                    let addend = if is_rela {
                        u32_e(bytes, at + 8, be).unwrap_or(0) as i32 as i64 as u64
                    } else {
                        0
                    };
                    (off, info, addend)
                };
                let rtype = if is64 {
                    (r_info & 0xffff_ffff) as u32
                } else {
                    (r_info & 0xff) as u32
                };
                let jump_slot = match arch {
                    Arch::X86_64 => rtype == 7 || rtype == 6, // JUMP_SLOT / GLOB_DAT
                    Arch::AArch64 => rtype == 1026 || rtype == 1025,
                    Arch::RiscV64 | Arch::RiscV32 => rtype == 5 || rtype == 3,
                    Arch::Mips64 | Arch::Mips32 => rtype == 127 || rtype == 11,
                };
                if arch == Arch::X86_64 && rtype == 37 {
                    if let Some(import_name) = ifunc_names.get(&r_addend) {
                        got_symbols.insert(r_offset, import_name.clone());
                    }
                    continue;
                }
                if !jump_slot {
                    continue;
                }
                let Some(strings) = strings.as_ref() else {
                    continue;
                };
                let sym_index = if is64 {
                    (r_info >> 32) as usize
                } else {
                    (r_info >> 8) as usize
                };
                if sym_index >= sym_count {
                    continue;
                }
                let sym_at = sym_off + sym_index * sym_entsize;
                let name_off = u32_e(bytes, sym_at, be).unwrap_or(0);
                if let Some(import_name) = c_str(strings, name_off as usize) {
                    if !import_name.is_empty() {
                        got_symbols.insert(r_offset, import_name);
                    }
                }
            }
        }
    }

    // PT_DYNAMIC fallback when section headers lack names.
    if syms.is_empty() || got_symbols.is_empty() {
        fill_elf_dynamic(bytes, &segs, is64, be, &mut syms, &mut addr_names, &mut got_symbols);
    }

    // Synthetic entry name for PT_LOAD-only images (matches PE/Mach-O).
    if !addr_names.contains_key(&entry) {
        addr_names.insert(entry, "entry".into());
        syms.entry("entry".into()).or_insert(entry);
    }

    Ok(LoadedImage {
        entry,
        segs,
        syms,
        addr_names,
        got_symbols,
        plt_range,
        arch,
        format: ImageFormat::Elf,
        abi,
        endian,
        word_bits,
        soft_float,
    })
}

fn fill_elf_dynamic(
    bytes: &[u8],
    segs: &[Seg],
    is64: bool,
    be: bool,
    syms: &mut BTreeMap<String, u64>,
    addr_names: &mut BTreeMap<u64, String>,
    got_symbols: &mut BTreeMap<u64, String>,
) {
    let phoff = if is64 {
        u64_e(bytes, 32, be).unwrap_or(0) as usize
    } else {
        u32_e(bytes, 28, be).unwrap_or(0) as usize
    };
    let phentsize = if is64 {
        u16_e(bytes, 54, be).unwrap_or(56) as usize
    } else {
        u16_e(bytes, 42, be).unwrap_or(32) as usize
    };
    let phnum = if is64 {
        u16_e(bytes, 56, be).unwrap_or(0) as usize
    } else {
        u16_e(bytes, 44, be).unwrap_or(0) as usize
    };
    let mut dyn_va: Option<u64> = None;
    for index in 0..phnum {
        let at = phoff + index * phentsize;
        if u32_e(bytes, at, be).unwrap_or(0) != 2 {
            continue;
        }
        dyn_va = Some(if is64 {
            u64_e(bytes, at + 16, be).unwrap_or(0)
        } else {
            u32_e(bytes, at + 8, be).unwrap_or(0) as u64
        });
        break;
    }
    let Some(mut at_va) = dyn_va else {
        return;
    };
    let mut symtab_va = 0u64;
    let mut strtab_va = 0u64;
    let mut jmprel_va = 0u64;
    let mut jmprel_sz = 0u64;
    let ent = if is64 { 16 } else { 8 };
    for _ in 0..4096 {
        let raw = match read_va(segs, at_va, ent) {
            Some(r) => r,
            None => break,
        };
        let (tag, val) = if is64 {
            (u64_e(&raw, 0, be).unwrap_or(0), u64_e(&raw, 8, be).unwrap_or(0))
        } else {
            (
                u32_e(&raw, 0, be).unwrap_or(0) as u64,
                u32_e(&raw, 4, be).unwrap_or(0) as u64,
            )
        };
        at_va += ent as u64;
        match tag {
            0 => break,
            5 => strtab_va = val,
            6 => symtab_va = val,
            23 => jmprel_va = val,
            2 => jmprel_sz = val,
            _ => {}
        }
    }
    let sym_entsize = if is64 { 24 } else { 16 };
    if symtab_va != 0 && strtab_va != 0 && syms.is_empty() {
        let strings = read_va(segs, strtab_va, 1 << 20).unwrap_or_default();
        for entry in 0..(MAX_SYMBOLS as u64) {
            let raw = read_va(segs, symtab_va + entry * sym_entsize as u64, sym_entsize)
                .unwrap_or_default();
            if raw.iter().all(|b| *b == 0) {
                break;
            }
            let (name_off, info, addr_val) = if is64 {
                (
                    u32_e(&raw, 0, be).unwrap_or(0),
                    raw.get(4).copied().unwrap_or(0),
                    u64_e(&raw, 8, be).unwrap_or(0),
                )
            } else {
                (
                    u32_e(&raw, 0, be).unwrap_or(0),
                    raw.get(12).copied().unwrap_or(0),
                    u32_e(&raw, 4, be).unwrap_or(0) as u64,
                )
            };
            if info & 0xf != 2 || addr_val == 0 {
                continue;
            }
            if let Some(name) = c_str(&strings, name_off as usize) {
                insert_sym(syms, addr_names, name, addr_val);
            }
        }
    }
    if jmprel_va != 0 && jmprel_sz > 0 && got_symbols.is_empty() {
        let rela_ent = if is64 { 24 } else { 12 };
        let count = (jmprel_sz / rela_ent).min(MAX_RELA_ENTRIES as u64) as usize;
        let strings = read_va(segs, strtab_va, 1 << 20).unwrap_or_default();
        for entry in 0..count {
            let raw = read_va(segs, jmprel_va + entry as u64 * rela_ent, rela_ent as usize)
                .unwrap_or_default();
            let (r_offset, r_info) = if is64 {
                (
                    u64_e(&raw, 0, be).unwrap_or(0),
                    u64_e(&raw, 8, be).unwrap_or(0),
                )
            } else {
                (
                    u32_e(&raw, 0, be).unwrap_or(0) as u64,
                    u32_e(&raw, 4, be).unwrap_or(0) as u64,
                )
            };
            let sym_index = if is64 {
                (r_info >> 32) as usize
            } else {
                (r_info >> 8) as usize
            };
            let sym_raw =
                read_va(segs, symtab_va + sym_index as u64 * sym_entsize as u64, sym_entsize)
                    .unwrap_or_default();
            let name_off = u32_e(&sym_raw, 0, be).unwrap_or(0);
            if let Some(name) = c_str(&strings, name_off as usize) {
                if !name.is_empty() {
                    got_symbols.insert(r_offset, name);
                }
            }
        }
    }
    let _ = bytes;
}

// ------------------------------------------------------------------- PE

fn parse_pe(bytes: &[u8]) -> Result<LoadedImage, String> {
    if bytes.len() < 0x40 {
        return Err("the MZ header is truncated".into());
    }
    let e_lfanew = u32le(bytes, 0x3c).unwrap_or(0) as usize;
    if e_lfanew + 24 > bytes.len() {
        return Err("the PE header is truncated".into());
    }
    if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err("the target is not a PE image".into());
    }
    let coff = e_lfanew + 4;
    let machine = u16le(bytes, coff).unwrap_or(0);
    let (arch, abi) = match machine {
        0x8664 => (Arch::X86_64, CallingConv::Win64),
        0xaa64 => (Arch::AArch64, CallingConv::Aapcs64),
        other => {
            return Err(format!(
                "PE machine {other:#x} is not Windows x64 (0x8664) or ARM64 (0xaa64)"
            ));
        }
    };
    let nsections = u16le(bytes, coff + 2).unwrap_or(0) as usize;
    let opt_size = u16le(bytes, coff + 16).unwrap_or(0) as usize;
    let opt = coff + 20;
    if opt + opt_size > bytes.len() || opt_size < 112 {
        return Err("the PE optional header is truncated".into());
    }
    let magic = u16le(bytes, opt).unwrap_or(0);
    if magic != 0x20b {
        return Err(format!("PE optional magic {magic:#x} is not PE32+ (0x20b)"));
    }
    let entry_rva = u32le(bytes, opt + 16).unwrap_or(0) as u64;
    let image_base = u64le(bytes, opt + 24).unwrap_or(0);
    let entry = image_base.wrapping_add(entry_rva);
    let num_dd = u32le(bytes, opt + 108).unwrap_or(0) as usize;
    let dd = opt + 112;

    let sec_table = opt + opt_size;
    let mut segs: Vec<Seg> = Vec::new();
    for index in 0..nsections.min(MAX_SECTIONS) {
        let at = sec_table + index * 40;
        if at + 40 > bytes.len() {
            break;
        }
        let vsize = u32le(bytes, at + 8).unwrap_or(0) as u64;
        let va = u32le(bytes, at + 12).unwrap_or(0) as u64;
        let raw_size = u32le(bytes, at + 16).unwrap_or(0) as u64;
        let raw_ptr = u32le(bytes, at + 20).unwrap_or(0) as usize;
        let chars = u32le(bytes, at + 36).unwrap_or(0);
        let memsz = vsize.max(raw_size);
        let writable = chars & 0x8000_0000 != 0;
        if let Some(seg) = load_seg(bytes, raw_ptr, raw_size, memsz, image_base + va, writable) {
            segs.push(seg);
        }
    }
    if segs.is_empty() {
        return Err("the PE image names no sections".into());
    }

    let mut syms: BTreeMap<String, u64> = BTreeMap::new();
    let mut addr_names: BTreeMap<u64, String> = BTreeMap::new();
    let mut got_symbols: BTreeMap<u64, String> = BTreeMap::new();

    // Export directory (data directory index 0).
    if num_dd > 0 && dd + 8 <= bytes.len() {
        let exp_rva = u32le(bytes, dd).unwrap_or(0) as u64;
        let exp_size = u32le(bytes, dd + 4).unwrap_or(0) as usize;
        if exp_rva != 0 && exp_size >= 40 {
            if let Some(exp) = read_va(&segs, image_base + exp_rva, exp_size.min(1 << 20)) {
                let nnames = u32le(&exp, 24).unwrap_or(0) as usize;
                let functions_rva = u32le(&exp, 28).unwrap_or(0) as u64;
                let names_rva = u32le(&exp, 32).unwrap_or(0) as u64;
                let ords_rva = u32le(&exp, 36).unwrap_or(0) as u64;
                for i in 0..nnames.min(MAX_SYMBOLS) {
                    let name_ptr = read_va(&segs, image_base + names_rva + i as u64 * 4, 4)
                        .and_then(|b| u32le(&b, 0))
                        .unwrap_or(0) as u64;
                    let ord = read_va(&segs, image_base + ords_rva + i as u64 * 2, 2)
                        .and_then(|b| u16le(&b, 0))
                        .unwrap_or(0) as u64;
                    let func_rva = read_va(&segs, image_base + functions_rva + ord * 4, 4)
                        .and_then(|b| u32le(&b, 0))
                        .unwrap_or(0) as u64;
                    if let Some(raw) = read_va(&segs, image_base + name_ptr, 256) {
                        if let Some(name) = c_str(&raw, 0) {
                            insert_sym(
                                &mut syms,
                                &mut addr_names,
                                name,
                                image_base + func_rva,
                            );
                        }
                    }
                }
            }
        }
    }

    // Import directory (data directory index 1) → IAT slot VAs.
    if num_dd > 1 && dd + 16 <= bytes.len() {
        let imp_rva = u32le(bytes, dd + 8).unwrap_or(0) as u64;
        if imp_rva != 0 {
            let mut desc = 0u64;
            for _ in 0..512 {
                let base = image_base + imp_rva + desc;
                let raw = match read_va(&segs, base, 20) {
                    Some(r) => r,
                    None => break,
                };
                let ilt_rva = u32le(&raw, 0).unwrap_or(0) as u64;
                let iat_rva = u32le(&raw, 16).unwrap_or(0) as u64;
                if ilt_rva == 0 && iat_rva == 0 {
                    break;
                }
                let lookup = if ilt_rva != 0 { ilt_rva } else { iat_rva };
                for slot in 0..4096u64 {
                    let entry = read_va(&segs, image_base + lookup + slot * 8, 8)
                        .and_then(|b| u64le(&b, 0))
                        .unwrap_or(0);
                    if entry == 0 {
                        break;
                    }
                    let iat_va = image_base + iat_rva + slot * 8;
                    if entry & (1u64 << 63) != 0 {
                        let ord = (entry & 0xffff) as u32;
                        got_symbols.insert(iat_va, format!("ordinal_{ord}"));
                    } else {
                        let hint_rva = (entry & 0xffff_ffff) as u64;
                        if let Some(raw) = read_va(&segs, image_base + hint_rva + 2, 256) {
                            if let Some(name) = c_str(&raw, 0) {
                                if !name.is_empty() {
                                    got_symbols.insert(iat_va, name);
                                }
                            }
                        }
                    }
                }
                desc += 20;
            }
        }
    }

    // Prefer the export named as the image entry when present.
    if !addr_names.contains_key(&entry) {
        addr_names.insert(entry, "entry".into());
        syms.entry("entry".into()).or_insert(entry);
    }

    Ok(LoadedImage {
        entry,
        segs,
        syms,
        addr_names,
        got_symbols,
        plt_range: None,
        arch,
        format: ImageFormat::Pe,
        abi,
        endian: Endian::Little,
        word_bits: 64,
        soft_float: false,
    })
}

// ---------------------------------------------------------------- Mach-O

fn parse_fat_macho(bytes: &[u8]) -> Result<LoadedImage, String> {
    let be = u32le(bytes, 0).unwrap_or(0) == 0xbebafeca
        || u32be(bytes, 0).unwrap_or(0) == 0xcafebabe && bytes[0] == 0xca;
    // Fat header is big-endian by convention.
    let nfat = u32be(bytes, 4).unwrap_or(0) as usize;
    let mut chosen: Option<(usize, usize, u32)> = None; // offset, size, cputype
    for i in 0..nfat.min(64) {
        let at = 8 + i * 20;
        let cputype = u32be(bytes, at).unwrap_or(0);
        let offset = u32be(bytes, at + 8).unwrap_or(0) as usize;
        let size = u32be(bytes, at + 12).unwrap_or(0) as usize;
        if cputype == 0x0100_000c {
            // ARM64 preferred
            chosen = Some((offset, size, cputype));
            break;
        }
        if cputype == 0x0100_0007 && chosen.is_none() {
            chosen = Some((offset, size, cputype));
        }
        let _ = be;
    }
    let Some((offset, size, _)) = chosen else {
        return Err("the Fat Mach-O image has no ARM64 or x86-64 slice".into());
    };
    if offset.saturating_add(size) > bytes.len() {
        return Err("the Fat Mach-O slice is truncated".into());
    }
    parse_macho(bytes, offset, size)
}

fn parse_macho(bytes: &[u8], base: usize, len: usize) -> Result<LoadedImage, String> {
    let slice = bytes.get(base..base + len).ok_or("Mach-O slice out of range")?;
    if slice.len() < 32 {
        return Err("the Mach-O header is truncated".into());
    }
    let magic = u32le(slice, 0).unwrap_or(0);
    if magic != 0xfeed_facf {
        return Err(format!("Mach-O magic {magic:#x} is not MH_MAGIC_64"));
    }
    let cputype = u32le(slice, 4).unwrap_or(0);
    let (arch, abi) = match cputype {
        0x0100_0007 => (Arch::X86_64, CallingConv::SysV64),
        0x0100_000c => (Arch::AArch64, CallingConv::Aapcs64),
        other => {
            return Err(format!(
                "Mach-O cputype {other:#x} is not x86-64 or ARM64"
            ));
        }
    };
    let ncmds = u32le(slice, 16).unwrap_or(0) as usize;
    let sizeofcmds = u32le(slice, 20).unwrap_or(0) as usize;
    let mut segs: Vec<Seg> = Vec::new();
    let mut syms: BTreeMap<String, u64> = BTreeMap::new();
    let mut addr_names: BTreeMap<u64, String> = BTreeMap::new();
    let got_symbols: BTreeMap<u64, String> = BTreeMap::new();
    let mut entry = 0u64;
    let mut text_vmaddr = 0u64;
    let mut symoff = 0usize;
    let mut nsyms = 0usize;
    let mut stroff = 0usize;
    let mut strsize = 0usize;

    let mut cursor = 32usize;
    let cmds_end = 32 + sizeofcmds;
    for _ in 0..ncmds.min(4096) {
        if cursor + 8 > slice.len().min(cmds_end) {
            break;
        }
        let cmd = u32le(slice, cursor).unwrap_or(0);
        let cmdsize = u32le(slice, cursor + 4).unwrap_or(0) as usize;
        if cmdsize < 8 || cursor + cmdsize > slice.len() {
            break;
        }
        match cmd {
            0x19 => {
                // LC_SEGMENT_64
                let vmaddr = u64le(slice, cursor + 24).unwrap_or(0);
                let vmsize = u64le(slice, cursor + 32).unwrap_or(0);
                let fileoff = u64le(slice, cursor + 40).unwrap_or(0) as usize;
                let filesize = u64le(slice, cursor + 48).unwrap_or(0);
                let maxprot = u32le(slice, cursor + 56).unwrap_or(0);
                let segname = c_str(&slice[cursor + 8..], 0).unwrap_or_default();
                if segname == "__TEXT" {
                    text_vmaddr = vmaddr;
                }
                if vmsize > 0 {
                    if let Some(seg) = load_seg(
                        slice,
                        fileoff,
                        filesize,
                        vmsize,
                        vmaddr,
                        maxprot & 2 != 0,
                    ) {
                        segs.push(seg);
                    }
                }
            }
            0x2 => {
                // LC_SYMTAB
                symoff = u32le(slice, cursor + 8).unwrap_or(0) as usize;
                nsyms = u32le(slice, cursor + 12).unwrap_or(0) as usize;
                stroff = u32le(slice, cursor + 16).unwrap_or(0) as usize;
                strsize = u32le(slice, cursor + 20).unwrap_or(0) as usize;
            }
            0x28 => {
                // LC_MAIN
                let entryoff = u64le(slice, cursor + 8).unwrap_or(0);
                entry = text_vmaddr.wrapping_add(entryoff);
            }
            0x5 => {
                // LC_UNIXTHREAD
                // x86_64 flavour 4: rip at offset 144 in the state after
                // cmd/cmdsize/flavor/count; ARM64 flavour 6: pc at offset 16+256.
                let flavor = u32le(slice, cursor + 8).unwrap_or(0);
                if flavor == 4 && cmdsize >= 184 {
                    entry = u64le(slice, cursor + 16 + 16 * 8).unwrap_or(0); // rip
                } else if flavor == 6 && cmdsize >= 280 {
                    entry = u64le(slice, cursor + 16 + 32 * 8).unwrap_or(0); // pc
                }
            }
            0xb => {
                // LC_DYSYMTAB — indirect symbols for stubs when present.
                let indirectsymoff = u32le(slice, cursor + 56).unwrap_or(0) as usize;
                let nindirectsyms = u32le(slice, cursor + 60).unwrap_or(0) as usize;
                // Resolved after symtab is read; stash for a second pass via got fill.
                let _ = (indirectsymoff, nindirectsyms);
            }
            _ => {}
        }
        cursor += cmdsize;
    }

    if nsyms > 0 && stroff + strsize <= slice.len() && symoff + nsyms * 16 <= slice.len() {
        let strings = &slice[stroff..stroff + strsize];
        for i in 0..nsyms.min(MAX_SYMBOLS) {
            let at = symoff + i * 16;
            let strx = u32le(slice, at).unwrap_or(0) as usize;
            let n_type = slice.get(at + 4).copied().unwrap_or(0);
            let n_sect = slice.get(at + 5).copied().unwrap_or(0);
            let value = u64le(slice, at + 8).unwrap_or(0);
            // Skip stabs (N_STAB bits) and anything that is not N_SECT / N_ABS.
            // N_UNDF (type field 0) stays excluded.
            if n_type & 0xe0 != 0 {
                continue;
            }
            let type_field = n_type & 0x0e;
            if type_field != 0x0e && type_field != 0x02 {
                continue;
            }
            // MH_OBJECT can place a defined N_SECT symbol at n_value == 0
            // (e.g. _check_gate at the start of the first section). Keep that;
            // still drop value-0 abs/undefined-looking rows.
            if value == 0 && !(type_field == 0x0e && n_sect != 0) {
                continue;
            }
            // Prefer external defined symbols (N_EXT | N_SECT).
            // Allow VA 0 so MH_OBJECT N_SECT definitions (n_value == 0) register.
            let is_ext = n_type & 1 != 0;
            if let Some(name) = c_str(strings, strx) {
                if is_ext || name.starts_with('_') {
                    insert_sym_underscore_ex(&mut syms, &mut addr_names, name, value, true);
                }
            }
        }
    }

    if entry == 0 {
        entry = text_vmaddr;
    }
    if segs.is_empty() {
        return Err("the Mach-O image names no segments".into());
    }
    // Synthetic "entry" must not replace a real symbol name at the same VA
    // (common for MH_OBJECT where text and _check_gate both sit at 0).
    if !addr_names.contains_key(&entry) {
        addr_names.insert(entry, "entry".into());
        syms.entry("entry".into()).or_insert(entry);
        // Also common Mach-O entry symbol (allow VA 0 when still unnamed).
        insert_sym_underscore_ex(&mut syms, &mut addr_names, "_main".into(), entry, true);
    }

    // Seed got_symbols from undefined symbols that look like imports by
    // scanning for stub pointers is best-effort; named imports in symtab
    // with value 0 already skipped. Callers resolve via got when present.
    let _ = &got_symbols;

    Ok(LoadedImage {
        entry,
        segs,
        syms,
        addr_names,
        got_symbols,
        plt_range: None,
        arch,
        format: ImageFormat::MachO,
        abi,
        endian: Endian::Little,
        word_bits: 64,
        soft_float: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf64_le_header(machine: u16, entry: u64, phoff: u64, phnum: u16) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[0..4].copy_from_slice(b"\x7fELF");
        h[4] = 2; // ELF64
        h[5] = 1; // LE
        h[6] = 1;
        h[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        h[18..20].copy_from_slice(&machine.to_le_bytes());
        h[24..32].copy_from_slice(&entry.to_le_bytes());
        h[32..40].copy_from_slice(&phoff.to_le_bytes());
        h[54..56].copy_from_slice(&56u16.to_le_bytes());
        h[56..58].copy_from_slice(&phnum.to_le_bytes());
        h
    }

    fn push_pt_load(out: &mut Vec<u8>, offset: u64, vaddr: u64, filesz: u64, memsz: u64, flags: u32) {
        let mut ph = vec![0u8; 56];
        ph[0..4].copy_from_slice(&1u32.to_le_bytes());
        ph[4..8].copy_from_slice(&flags.to_le_bytes());
        ph[8..16].copy_from_slice(&offset.to_le_bytes());
        ph[16..24].copy_from_slice(&vaddr.to_le_bytes());
        ph[32..40].copy_from_slice(&filesz.to_le_bytes());
        ph[40..48].copy_from_slice(&memsz.to_le_bytes());
        out.extend_from_slice(&ph);
    }

    #[test]
    fn loads_elf64_x86_64() {
        let mut bytes = elf64_le_header(0x3e, 0x401000, 64, 1);
        let filesz = bytes.len() as u64 + 56;
        push_pt_load(&mut bytes, 0, 0x400000, filesz, 0x2000, 5);
        // Fix filesz after push
        let img = load_image(&bytes).expect("elf");
        assert_eq!(img.arch, Arch::X86_64);
        assert_eq!(img.format, ImageFormat::Elf);
        assert_eq!(img.abi, CallingConv::SysV64);
        assert_eq!(img.endian, Endian::Little);
        assert_eq!(img.word_bits, 64);
        assert_eq!(img.entry, 0x401000);
        assert!(!img.segs.is_empty());
    }

    #[test]
    fn loads_elf64_aarch64() {
        let mut bytes = elf64_le_header(0xb7, 0x400000, 64, 1);
        push_pt_load(&mut bytes, 0, 0x400000, 0x1000, 0x1000, 5);
        let img = load_image(&bytes).expect("elf a64");
        assert_eq!(img.arch, Arch::AArch64);
        assert_eq!(img.abi, CallingConv::Aapcs64);
    }

    #[test]
    fn loads_minimal_pe64_x64() {
        // MZ + PE + PE32+ optional + one .text section with an export-less entry.
        let mut b = vec![0u8; 0x200];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // machine
        b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // nsections
        b[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes()); // opt size
        // Optional PE32+
        let opt = 0x80 + 24;
        b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        b[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
        b[opt + 24..opt + 32].copy_from_slice(&0x140000000u64.to_le_bytes()); // image base
        b[opt + 108..opt + 112].copy_from_slice(&0u32.to_le_bytes()); // num dd
        // Section
        let sec = opt + 0xf0;
        b[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        b[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes()); // vsize
        b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // va
        b[sec + 16..sec + 20].copy_from_slice(&0x100u32.to_le_bytes()); // raw size
        b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw ptr
        b[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        let img = load_image(&b).expect("pe");
        assert_eq!(img.arch, Arch::X86_64);
        assert_eq!(img.format, ImageFormat::Pe);
        assert_eq!(img.abi, CallingConv::Win64);
        assert_eq!(img.entry, 0x140000000 + 0x1000);
    }

    #[test]
    fn loads_minimal_macho_arm64() {
        let mut b = vec![0u8; 0x200];
        b[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        b[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // ARM64
        b[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds
        b[20..24].copy_from_slice(&152u32.to_le_bytes()); // sizeofcmds
        // LC_SEGMENT_64
        b[32..36].copy_from_slice(&0x19u32.to_le_bytes());
        b[36..40].copy_from_slice(&152u32.to_le_bytes());
        b[40..48].copy_from_slice(b"__TEXT\0\0");
        b[32 + 24..32 + 32].copy_from_slice(&0x1000u64.to_le_bytes()); // vmaddr
        b[32 + 32..32 + 40].copy_from_slice(&0x100u64.to_le_bytes()); // vmsize
        b[32 + 40..32 + 48].copy_from_slice(&0u64.to_le_bytes()); // fileoff
        b[32 + 48..32 + 56].copy_from_slice(&0x100u64.to_le_bytes()); // filesize
        b[32 + 56..32 + 60].copy_from_slice(&7u32.to_le_bytes()); // maxprot rwx
        let img = load_image(&b).expect("macho");
        assert_eq!(img.arch, Arch::AArch64);
        assert_eq!(img.format, ImageFormat::MachO);
        assert_eq!(img.abi, CallingConv::Aapcs64);
    }

    /// Minimal MH_OBJECT arm64 with real -O2 `check_gate` text and an
    /// `N_SECT|N_EXT` `_check_gate` at n_value 0 / n_sect 1. Built in
    /// memory — no filesystem fixture.
    fn macho_arm64_object_check_gate() -> Vec<u8> {
        // Real clang -O2 check_gate body (48 bytes).
        let code: &[u8] = &[
            0x08, 0x00, 0x40, 0x39, 0x1f, 0x09, 0x01, 0x71, 0x01, 0x01, 0x00, 0x54,
            0x08, 0x04, 0x40, 0x39, 0x09, 0x08, 0x40, 0x39, 0x28, 0x01, 0x08, 0x4a,
            0x1f, 0x55, 0x01, 0x71, 0x61, 0x00, 0x00, 0x54, 0xe0, 0x66, 0x82, 0x52,
            0xc0, 0x03, 0x5f, 0xd6, 0x00, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6,
        ];
        let ncmds = 2u32;
        let seg_cmdsize = 72u32 + 80; // segment_command_64 + one section_64
        let sizeofcmds = seg_cmdsize + 24; // + LC_SYMTAB
        let code_off = 32 + sizeofcmds as usize;
        let symoff = code_off + code.len();
        let nsyms = 1usize;
        let stroff = symoff + nsyms * 16;
        let strings = b"\0_check_gate\0";
        let strsize = strings.len();
        let mut b = vec![0u8; stroff + strsize];

        // mach_header_64
        b[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        b[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // ARM64
        b[12..16].copy_from_slice(&1u32.to_le_bytes()); // MH_OBJECT
        b[16..20].copy_from_slice(&ncmds.to_le_bytes());
        b[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

        // Unnamed LC_SEGMENT_64
        let seg = 32usize;
        b[seg..seg + 4].copy_from_slice(&0x19u32.to_le_bytes());
        b[seg + 4..seg + 8].copy_from_slice(&seg_cmdsize.to_le_bytes());
        // segname left zero (unnamed)
        b[seg + 24..seg + 32].copy_from_slice(&0u64.to_le_bytes()); // vmaddr
        b[seg + 32..seg + 40].copy_from_slice(&(code.len() as u64).to_le_bytes()); // vmsize
        b[seg + 40..seg + 48].copy_from_slice(&(code_off as u64).to_le_bytes()); // fileoff
        b[seg + 48..seg + 56].copy_from_slice(&(code.len() as u64).to_le_bytes()); // filesize
        b[seg + 56..seg + 60].copy_from_slice(&7u32.to_le_bytes()); // maxprot
        b[seg + 60..seg + 64].copy_from_slice(&7u32.to_le_bytes()); // initprot
        b[seg + 64..seg + 68].copy_from_slice(&1u32.to_le_bytes()); // nsects

        // section_64: __text at section address 0
        let sec = seg + 72;
        b[sec..sec + 6].copy_from_slice(b"__text");
        b[sec + 16..sec + 22].copy_from_slice(b"__TEXT");
        b[sec + 32..sec + 40].copy_from_slice(&0u64.to_le_bytes()); // addr
        b[sec + 40..sec + 48].copy_from_slice(&(code.len() as u64).to_le_bytes()); // size
        b[sec + 48..sec + 52].copy_from_slice(&(code_off as u32).to_le_bytes()); // offset
        b[sec + 52..sec + 56].copy_from_slice(&2u32.to_le_bytes()); // align
        b[sec + 64..sec + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes()); // S_ATTR_*

        // LC_SYMTAB
        let st = seg + seg_cmdsize as usize;
        b[st..st + 4].copy_from_slice(&0x2u32.to_le_bytes());
        b[st + 4..st + 8].copy_from_slice(&24u32.to_le_bytes());
        b[st + 8..st + 12].copy_from_slice(&(symoff as u32).to_le_bytes());
        b[st + 12..st + 16].copy_from_slice(&(nsyms as u32).to_le_bytes());
        b[st + 16..st + 20].copy_from_slice(&(stroff as u32).to_le_bytes());
        b[st + 20..st + 24].copy_from_slice(&(strsize as u32).to_le_bytes());

        b[code_off..code_off + code.len()].copy_from_slice(code);

        // nlist_64: _check_gate as N_SECT|N_EXT, n_sect 1, n_value 0
        b[symoff..symoff + 4].copy_from_slice(&1u32.to_le_bytes()); // n_strx
        b[symoff + 4] = 0x0f; // N_SECT|N_EXT
        b[symoff + 5] = 1; // n_sect
        b[symoff + 8..symoff + 16].copy_from_slice(&0u64.to_le_bytes()); // n_value

        b[stroff..stroff + strsize].copy_from_slice(strings);
        b
    }

    #[test]
    fn macho_object_keeps_n_sect_symbol_at_address_zero() {
        let bytes = macho_arm64_object_check_gate();
        let img = load_image(&bytes).expect("mach-o object");
        assert_eq!(img.format, ImageFormat::MachO);
        assert_eq!(img.arch, Arch::AArch64);
        assert_eq!(img.syms.get("_check_gate"), Some(&0));
        assert_eq!(img.syms.get("check_gate"), Some(&0));
        // Real symbol owns VA 0 — synthetic "entry" must not replace it.
        assert_eq!(img.addr_names.get(&0).map(String::as_str), Some("_check_gate"));
        assert_ne!(img.syms.get("entry"), Some(&0));
    }

    #[test]
    fn macho_object_check_gate_emulates() {
        let bytes = macho_arm64_object_check_gate();
        let elf = super::super::parse_emu_elf(&bytes).expect("parse");
        let entry = *elf.syms.get("_check_gate").expect("_check_gate");
        let good = [super::super::ArgSpec::Place(vec![0x42, 0x10, 0x45, 0x00])];
        let out = super::super::aarch64::emulate(
            &elf, entry, &good, 100_000, 16, 1 << 20, 1 << 20, 1 << 16, 5_000, None, false, true, &[], 0,
        )
        .expect("emulate good");
        match &out.stop {
            super::super::Stop::Returned { value } => assert_eq!(*value, 0x1337),
            _ => panic!("expected returned 0x1337, x0={:#x}", out.x[0]),
        }

        let bad = [super::super::ArgSpec::Place(vec![0x42, 0x10, 0x46, 0x00])];
        let out = super::super::aarch64::emulate(
            &elf, entry, &bad, 100_000, 16, 1 << 20, 1 << 20, 1 << 16, 5_000, None, false, true, &[], 0,
        )
        .expect("emulate bad");
        match &out.stop {
            super::super::Stop::Returned { value } => assert_eq!(*value, 0),
            _ => panic!("expected returned 0, x0={:#x}", out.x[0]),
        }
    }
}
