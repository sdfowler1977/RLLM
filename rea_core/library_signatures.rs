//! Library-signature matching: name the statically linked library code of a
//! linked ELF image from signature sets built in this call from the
//! libraries themselves. Novel Rust; the reference design is the zword libsig
//! module (Apache-2.0, bloat/research/zword) and no code is copied from it.
//!
//! A signature describes one library function: its code bytes under the
//! relocation-driven mask, the first 32 masked bytes as a lookup prefix, an
//! FNV-1a 64 hash of the whole masked body, and up to 8 references (strings
//! first, then calls, then data). Candidate starts of the target come from
//! its symbol tables and .eh_frame frame records, so stripped images are
//! matched. Matching is prefix plus masked-body hash; references then
//! decide: a reference the image's own tables contradict rejects the hit,
//! and names learned from earlier passes confirm later ones (three passes).
//! Confidence: solid (unmasked) bytes plus 8 per confirmed reference, high
//! at 32 and medium at 16; fewer than 6 solid bytes never match; fewer than
//! 12 solid bytes, code continuing past the signature, a `.cold` split, or
//! a shared idiom is low. An inferred name never replaces a table name.

use super::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

/// The C++ RTTI class reader is declared here rather than beside this module
/// so that it reuses the ELF section, symbol and relocation readers below
/// without widening their visibility outside this file.
#[path = "rtti_classes.rs"]
pub(crate) mod rtti_classes;

const MAX_INPUT_BYTES: u64 = 1 << 30;
const MAX_SIGNATURES: usize = 200_000;
const MAX_MEMBERS: usize = 1_000_000;
const MAX_SYMBOLS: usize = 4_000_000;
const MAX_RELOCATIONS: usize = 8_000_000;
const PREFIX_BYTES: usize = 32;
const KEY_BYTES: usize = 16;
const MAX_FUNCTION_BYTES: u64 = 1 << 20;
const MAX_REFS: usize = 8;
const MAX_ALIASES: usize = 16;
const MAX_STRING_REF: usize = 64;
const MIN_STRING_REF: usize = 4;
const MAX_NAME_BYTES: usize = 4096;
const MIN_SOLID_BYTES: u32 = 6;
const MIN_NAMED_SOLID_BYTES: u32 = 12;
const HIGH_SCORE: u32 = 32;
const MEDIUM_SCORE: u32 = 16;
const REFERENCE_SCORE: u32 = 8;
const MAX_CANDIDATES: usize = 16;
const CROWD: usize = 3;
const PASSES: usize = 3;
const MAX_LEARNED: usize = 8;
const MAX_HITS: usize = 256;
const WINDOW: usize = 64;
const MIN_LIBRARY_BYTES: u64 = 4096;
const MAX_LISTED: usize = 4096;
const MAX_EH_RECORDS: usize = 1 << 20;
const SUMMARY_ROWS: usize = 32;
const MAX_REPORT_ROWS: usize = 8192;
const MAX_LIBRARY_PATHS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum LibArch {
    X86_64,
    AArch64,
}

impl LibArch {
    fn label(self) -> &'static str {
        match self {
            LibArch::X86_64 => "x86_64",
            LibArch::AArch64 => "aarch64",
        }
    }
}

fn lib_arch(machine: u16) -> Option<LibArch> {
    match machine {
        0x3e => Some(LibArch::X86_64),
        0xb7 => Some(LibArch::AArch64),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefKind {
    Call,
    Str,
    Data,
}

#[derive(Clone)]
struct LibReference {
    offset: u32,
    kind: RefKind,
    adjust: i64,
    target: Vec<u8>,
}

#[derive(Clone)]
struct LibMask {
    offset: u32,
    bits: Vec<u8>,
}

#[derive(Clone)]
struct LibSignature {
    name: String,
    aliases: Vec<String>,
    len: u32,
    hash: u64,
    prefix: Vec<u8>,
    masks: Vec<LibMask>,
    refs: Vec<LibReference>,
    member: String,
}

impl LibSignature {
    fn solid_bytes(&self) -> u32 {
        let masked: u32 = self
            .masks
            .iter()
            .flat_map(|item| item.bits.iter())
            .map(|bits| bits.count_zeros())
            .sum();
        self.len.saturating_mul(8).saturating_sub(masked) / 8
    }

    fn prefix_mask(&self, count: usize) -> Vec<u8> {
        let mut mask = vec![0xffu8; count];
        for item in &self.masks {
            let start = item.offset as usize;
            if start >= count {
                continue;
            }
            for (index, bits) in item.bits.iter().enumerate() {
                if let Some(slot) = mask.get_mut(start + index) {
                    *slot &= *bits;
                }
            }
        }
        mask
    }
}

struct LibSet {
    name: String,
    version: String,
    source: String,
    source_sha256: String,
    arch: LibArch,
    signatures: Vec<LibSignature>,
    skipped: BTreeMap<String, u64>,
}

// ---------------------------------------------------------------- ELF64

struct LibSection {
    name: String,
    sec_type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    name_off: u32,
}

struct LibLoad {
    vaddr: u64,
    offset: u64,
    filesz: u64,
    memsz: u64,
    flags: u32,
}

struct LibElf<'a> {
    data: &'a [u8],
    etype: u16,
    machine: u16,
    sections: Vec<LibSection>,
    loads: Vec<LibLoad>,
}

fn read_u16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn read_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn section_bytes<'a>(data: &'a [u8], section: &LibSection) -> &'a [u8] {
    if section.sec_type == 8 {
        return &[];
    }
    let start = section.offset as usize;
    let end = start.saturating_add(section.size as usize);
    if end <= data.len() {
        &data[start..end]
    } else {
        &[]
    }
}

fn cstr_bytes(data: &[u8], at: u32) -> Option<&[u8]> {
    let start = at as usize;
    if start > data.len() {
        return None;
    }
    let end = data[start..]
        .iter()
        .position(|byte| *byte == 0)
        .map(|found| start + found)
        .unwrap_or(data.len());
    Some(&data[start..end])
}

fn parse_lib_elf(bytes: &[u8]) -> Result<LibElf<'_>> {
    if bytes.len() < 64 || bytes[0..4] != *b"\x7fELF" {
        return Err("not an ELF file".into());
    }
    if bytes[4] != 2 {
        return Err("ELF class is not 64-bit".into());
    }
    if bytes[5] != 1 {
        return Err("ELF is not little-endian".into());
    }
    let etype = read_u16(bytes, 0x10);
    let machine = read_u16(bytes, 0x12);
    let phoff = read_u64(bytes, 0x20);
    let phentsize = read_u16(bytes, 0x36);
    let phnum = read_u16(bytes, 0x38);
    let shoff = read_u64(bytes, 0x28);
    let shentsize = read_u16(bytes, 0x3a);
    let shnum = read_u16(bytes, 0x3c);
    let shstrndx = read_u16(bytes, 0x3e);
    if shentsize < 64 {
        return Err("a section header entry is smaller than 64 bytes".into());
    }
    let sections_end = shoff
        .checked_add(shnum as u64 * shentsize as u64)
        .ok_or("section headers run past the end of the file")?;
    if sections_end > bytes.len() as u64 {
        return Err("section headers run past the end of the file".into());
    }
    let mut sections: Vec<LibSection> = Vec::new();
    for number in 0..shnum as usize {
        let at = (shoff + number as u64 * shentsize as u64) as usize;
        sections.push(LibSection {
            name: String::new(),
            name_off: read_u32(bytes, at),
            sec_type: read_u32(bytes, at + 4),
            flags: read_u64(bytes, at + 8),
            addr: read_u64(bytes, at + 16),
            offset: read_u64(bytes, at + 24),
            size: read_u64(bytes, at + 32),
            link: read_u32(bytes, at + 40),
            info: read_u32(bytes, at + 44),
        });
    }
    if (shstrndx as usize) < sections.len() {
        let strtab = &sections[shstrndx as usize];
        let names = section_bytes(bytes, strtab);
        for section in &mut sections {
            if let Some(text) = cstr_bytes(names, section.name_off) {
                section.name = String::from_utf8_lossy(text).into_owned();
            }
        }
    }
    let mut loads = Vec::new();
    if phentsize >= 56 {
        let phdr_end = phoff
            .checked_add(phnum as u64 * phentsize as u64)
            .ok_or("program headers run past the end of the file")?;
        if phdr_end <= bytes.len() as u64 {
            for number in 0..phnum as usize {
                let at = (phoff + number as u64 * phentsize as u64) as usize;
                let ptype = read_u32(bytes, at);
                if ptype != 1 {
                    continue;
                }
                loads.push(LibLoad {
                    flags: read_u32(bytes, at + 4),
                    offset: read_u64(bytes, at + 8),
                    vaddr: read_u64(bytes, at + 16),
                    filesz: read_u64(bytes, at + 32),
                    memsz: read_u64(bytes, at + 40),
                });
            }
        }
    }
    Ok(LibElf { data: bytes, etype, machine, sections, loads })
}

struct LibMemory<'a> {
    elf: &'a LibElf<'a>,
}

impl LibMemory<'_> {
    fn read(&self, address: u64, len: usize, exec: bool) -> Option<Vec<u8>> {
        let load = self.elf.loads.iter().find(|load| {
            address >= load.vaddr
                && address - load.vaddr < load.memsz
                && (!exec || load.flags & 1 != 0)
        })?;
        let delta = address - load.vaddr;
        if delta >= load.filesz {
            return None;
        }
        let count = len.min((load.filesz - delta) as usize);
        if count == 0 {
            return None;
        }
        let start = (load.offset + delta) as usize;
        let end = start.checked_add(count)?.min(self.elf.data.len());
        if end <= start {
            return None;
        }
        Some(self.elf.data[start..end].to_vec())
    }

    fn code(&self, address: u64, len: usize) -> Option<Vec<u8>> {
        self.read(address, len.min(MAX_FUNCTION_BYTES as usize), true)
    }

    fn bytes(&self, address: u64, max: usize) -> Option<Vec<u8>> {
        self.read(address, max.min(65536), false)
    }
}

// ------------------------------------------------------------- symbols

struct LibSym {
    name_off: u32,
    info: u8,
    shndx: u16,
    value: u64,
    size: u64,
}

struct LibSymTab {
    syms: Vec<LibSym>,
    strings: Vec<u8>,
}

impl LibSymTab {
    fn sym_name(&self, symbol: &LibSym) -> Option<String> {
        let text = cstr_bytes(&self.strings, symbol.name_off)?;
        if text.is_empty() || text.len() > MAX_NAME_BYTES || text.starts_with(b".L") {
            return None;
        }
        Some(String::from_utf8_lossy(text).into_owned())
    }
}

fn read_symtab(data: &[u8], section: &LibSection, sections: &[LibSection]) -> Option<LibSymTab> {
    let strtab = sections.get(section.link as usize)?;
    let symtab = section_bytes(data, section);
    let strings = section_bytes(data, strtab).to_vec();
    let count = (symtab.len() / 24).min(MAX_SYMBOLS);
    let mut syms = Vec::with_capacity(count);
    for number in 0..count {
        let at = number * 24;
        syms.push(LibSym {
            name_off: read_u32(symtab, at),
            info: symtab[at + 4],
            shndx: read_u16(symtab, at + 6),
            value: read_u64(symtab, at + 8),
            size: read_u64(symtab, at + 16),
        });
    }
    Some(LibSymTab { syms, strings })
}

struct LibReloc {
    offset: u64,
    sym: u32,
    rtype: u32,
    addend: i64,
    tab: usize,
}

fn collect_relocs(
    data: &[u8],
    sections: &[LibSection],
    symtabs: &[(u32, LibSymTab)],
) -> HashMap<u32, Vec<LibReloc>> {
    let mut out: HashMap<u32, Vec<LibReloc>> = HashMap::new();
    for section in sections.iter() {
        if section.sec_type != 4 && section.sec_type != 9 {
            continue;
        }
        let tab = symtabs
            .iter()
            .position(|(index, _)| *index == section.link)
            .unwrap_or(usize::MAX);
        let target = section.info;
        let entries = section_bytes(data, section);
        let item = if section.sec_type == 4 { 24 } else { 16 };
        let count = (entries.len() / item).min(MAX_RELOCATIONS);
        let target_data = sections.get(target as usize).map(|target| section_bytes(data, target));
        let list = out.entry(target).or_default();
        for number in 0..count {
            let at = number * item;
            let offset = read_u64(entries, at);
            let info = read_u64(entries, at + 8);
            let addend = if section.sec_type == 4 {
                read_u64(entries, at + 16) as i64
            } else {
                // REL carries no explicit addend: the field itself holds it.
                match target_data {
                    Some(target)
                        if offset
                            .checked_add(4)
                            .is_some_and(|end| end as usize <= target.len()) =>
                    {
                        i64::from(read_u32(target, offset as usize))
                    }
                    _ => 0,
                }
            };
            list.push(LibReloc {
                offset,
                sym: (info >> 32) as u32,
                rtype: (info & 0xffff_ffff) as u32,
                addend,
                tab,
            });
        }
        list.sort_by_key(|item| item.offset);
    }
    out
}

// ---------------------------------------------------------- hash/masks

fn fnv64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn apply_masks(bytes: &[u8], masks: &[LibMask]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for item in masks {
        for (index, bits) in item.bits.iter().enumerate() {
            if let Some(slot) = out.get_mut(item.offset as usize + index) {
                *slot &= *bits;
            }
        }
    }
    out
}

fn normalize_masks(masks: &mut Vec<LibMask>, len: u32) {
    let mut bytes: BTreeMap<u32, u8> = BTreeMap::new();
    for item in masks.iter() {
        for (index, bits) in item.bits.iter().enumerate() {
            let Some(at) = item.offset.checked_add(index as u32) else {
                continue;
            };
            if at >= len {
                continue;
            }
            *bytes.entry(at).or_insert(0xff) &= *bits;
        }
    }
    let mut out: Vec<LibMask> = Vec::new();
    for (at, bits) in bytes {
        if bits == 0xff {
            continue;
        }
        match out.last_mut() {
            Some(last) if last.offset as u64 + last.bits.len() as u64 == at as u64 => {
                last.bits.push(bits)
            }
            _ => out.push(LibMask { offset: at, bits: vec![bits] }),
        }
    }
    *masks = out;
}

/// The bytes a relocation may change, as (start relative to the relocation's
/// offset, keep-mask bytes). `None` for a relocation that changes nothing.
fn relocation_mask(arch: LibArch, rtype: u32) -> Option<(i64, Vec<u8>)> {
    let whole = |len: usize| vec![0u8; len];
    match arch {
        LibArch::X86_64 => Some(match rtype {
            0 => return None,
            // PC32, PLT32, GOTPC32, PLT16-ish and the TLS/GOT 64-bit forms.
            1 | 24 | 25 | 33 | 16 | 17 | 18 => (0, whole(8)),
            // GOTPCRELX: a `mov` may become `lea`, a `call *` an `addr32`.
            41 => (-2, whole(6)),
            // REX_GOTPCRELX, GOTTPOFF, GOTPC32_TLSDESC: prefix and opcode
            // may change.
            42 | 22 | 34 => (-3, whole(7)),
            // TLSGD and TLSLD: the whole sequence may be rewritten.
            19 => (-4, whole(16)),
            20 => (-3, whole(12)),
            // TLSDESC_CALL: `call *(%rax)` may become a nop.
            35 => (0, whole(2)),
            14 | 15 => (0, whole(1)),
            12 | 13 => (0, whole(2)),
            _ => (0, whole(4)),
        }),
        LibArch::AArch64 => {
            let keep: u32 = match rtype {
                0 | 256 => return None,
                257 | 260 => return Some((0, whole(8))),
                259 | 262 => return Some((0, whole(2))),
                258 | 261 => 0,
                // JUMP26, CALL26: the 26-bit displacement.
                282 | 283 => 0xfc00_0000,
                // ADR_PREL_LO21, ADR_PREL_PG_HI21(_NC): immlo and immhi.
                274..=276 => 0x9f00_001f,
                // ADD_ABS_LO12_NC, LDST8..LDST128_ABS_LO12_NC: imm12.
                277 | 278 | 284 | 285 | 286 | 299 => 0xffc0_03ff,
                // LD_PREL_LO19, CONDBR19: imm19.
                273 | 280 => 0xff00_001f,
                // TSTBR14: imm14.
                279 => 0xfff8_001f,
                // MOVW_UABS_G0..G3(_NC): imm16.
                263..=270 => 0xffe0_001f,
                // GOT and TLS forms may be relaxed to other instructions.
                _ => 0,
            };
            Some((0, keep.to_le_bytes().to_vec()))
        }
    }
}

// --------------------------------------------------- instruction bounds

fn instruction_bounds(body: &[u8]) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    let mut at = 0usize;
    while at < body.len() && out.len() < (1 << 20) {
        match crate::x86_decode::decode(
            &body[at..],
            crate::x86_decode::Machine::Bits64,
            at as u64,
        ) {
            Ok(insn) => {
                let len = insn.length.max(1);
                let end = at.saturating_add(len).min(body.len());
                out.push((at as u32, end as u32));
                if end == at {
                    break;
                }
                at = end;
            }
            Err(_) => at += 1,
        }
    }
    out
}

/// Bytes from a field at `at` to the end of its instruction, when the linear
/// decode puts the field inside one instruction.
fn tail_of(bounds: &[(u32, u32)], at: u64) -> Option<i64> {
    let at = u32::try_from(at).ok()?;
    let index = bounds
        .partition_point(|(start, _)| *start <= at)
        .checked_sub(1)?;
    let (start, end) = bounds[index];
    (start < at && at + 4 <= end).then(|| i64::from(end - at))
}

// ----------------------------------------------------------- references

fn lib_reference(
    arch: LibArch,
    elf: &LibElf,
    symtabs: &[(u32, LibSymTab)],
    body: &[u8],
    at: u64,
    reloc: &LibReloc,
    bounds: &[(u32, u32)],
) -> Option<LibReference> {
    let (call_like, addend) = match (arch, reloc.rtype) {
        (LibArch::X86_64, 2 | 4) => {
            let opcode = at
                .checked_sub(1)
                .and_then(|at| body.get(at as usize))
                .copied();
            (matches!(opcode, Some(0xe8 | 0xe9)), reloc.addend)
        }
        (LibArch::AArch64, 282 | 283) => (true, reloc.addend),
        _ => return None,
    };
    if reloc.tab == usize::MAX {
        return None;
    }
    let (_, tab) = symtabs.get(reloc.tab)?;
    let symbol = tab.syms.get(reloc.sym as usize)?;
    let offset = u32::try_from(at).ok()?;
    let is_section = symbol.info & 0xf == 3;
    if call_like {
        if is_section {
            return None;
        }
        let name = tab.sym_name(symbol)?;
        return Some(LibReference {
            offset,
            kind: RefKind::Call,
            adjust: addend.checked_neg()?,
            target: name.as_bytes().to_vec(),
        });
    }
    if arch != LibArch::X86_64 {
        return None;
    }
    if !is_section {
        if let Some(name) = tab.sym_name(symbol) {
            return Some(LibReference {
                offset,
                kind: RefKind::Data,
                adjust: addend.checked_neg()?,
                target: name.as_bytes().to_vec(),
            });
        }
    }
    // A string: the target lies in a string section.
    let section = elf.sections.get(symbol.shndx as usize)?;
    let is_strings = section.sec_type == 1
        && section.flags & 0x1 == 0
        && (section.name.starts_with(".rodata.str") || section.flags & 0x30 == 0x30);
    if !is_strings {
        return None;
    }
    let data = section_bytes(elf.data, section);
    let base = i64::try_from(symbol.value).ok()?;
    let tail = tail_of(bounds, at)?;
    let position = base.checked_add(addend)?.checked_add(tail)?;
    let start = usize::try_from(position).ok()?;
    if start >= data.len() || (start > 0 && data[start - 1] != 0) {
        return None;
    }
    let text: Vec<u8> = data[start..]
        .iter()
        .take_while(|byte| **byte != 0)
        .take(MAX_STRING_REF + 1)
        .copied()
        .collect();
    if text.len() < MIN_STRING_REF
        || !text
            .iter()
            .all(|byte| (0x20..0x7f).contains(byte) || matches!(byte, b'\t' | b'\n' | b'\r'))
    {
        return None;
    }
    let mut target = text;
    target.truncate(MAX_STRING_REF);
    Some(LibReference {
        offset,
        kind: RefKind::Str,
        adjust: tail,
        target,
    })
}

// ------------------------------------------------------- set building

struct LibBuilder {
    signatures: Vec<LibSignature>,
    seen: HashSet<(String, u64, u32)>,
    skipped: BTreeMap<String, u64>,
}

impl LibBuilder {
    fn skip(&mut self, reason: &str) {
        *self.skipped.entry(reason.to_owned()).or_insert(0) += 1;
    }
}

fn add_object_bytes(
    bytes: &[u8],
    member: &str,
    builders: &mut HashMap<LibArch, LibBuilder>,
) {
    let elf = match parse_lib_elf(bytes) {
        Ok(elf) => elf,
        Err(_) => {
            for builder in builders.values_mut() {
                builder.skip("not_an_object");
            }
            return;
        }
    };
    if elf.etype != 1 {
        for builder in builders.values_mut() {
            builder.skip("not_relocatable");
        }
        return;
    }
    let Some(arch) = lib_arch(elf.machine) else {
        for builder in builders.values_mut() {
            builder.skip("architecture_unsupported");
        }
        return;
    };
    let builder = builders.entry(arch).or_insert_with(|| LibBuilder {
        signatures: Vec::new(),
        seen: HashSet::new(),
        skipped: BTreeMap::new(),
    });
    let mut symtabs: Vec<(u32, LibSymTab)> = Vec::new();
    for (index, section) in elf.sections.iter().enumerate() {
        if section.sec_type == 2 || section.sec_type == 11 {
            if let Some(tab) = read_symtab(elf.data, section, &elf.sections) {
                symtabs.push((index as u32, tab));
            }
        }
    }
    // Function symbols, grouped by start and length.
    let mut groups: HashMap<(u32, u64, u64), Vec<(u8, String)>> = HashMap::new();
    for (_, tab) in &symtabs {
        for symbol in &tab.syms {
            let stype = symbol.info & 0xf;
            if stype != 2 && stype != 10 {
                continue;
            }
            if symbol.shndx == 0 || symbol.shndx >= 0xff00 {
                continue;
            }
            let Some(name) = tab.sym_name(symbol) else {
                continue;
            };
            let rank = match symbol.info >> 4 {
                1 => 0,
                2 => 1,
                _ => 2,
            };
            groups
                .entry((symbol.shndx as u32, symbol.value, symbol.size))
                .or_default()
                .push((rank, name));
        }
    }
    let relocs = collect_relocs(elf.data, &elf.sections, &symtabs);
    let mut ordered: Vec<(u32, u64, u64, Vec<(u8, String)>)> =
        groups.into_iter().map(|(key, names)| (key.0, key.1, key.2, names)).collect();
    ordered.sort_by_key(|(section, value, size, _)| (*section, *value, *size));
    for (secidx, value, size, mut names) in ordered {
        if size == 0 {
            builder.skip("no_size");
            continue;
        }
        if size > MAX_FUNCTION_BYTES {
            builder.skip("too_large");
            continue;
        }
        let Some(section) = elf.sections.get(secidx as usize) else {
            builder.skip("damaged_section");
            continue;
        };
        if section.sec_type != 1 || section.flags & 0x4 == 0 {
            builder.skip("not_in_code");
            continue;
        }
        let sdata = section_bytes(elf.data, section);
        let start = value as usize;
        let Some(end) = start.checked_add(size as usize) else {
            builder.skip("outside_section");
            continue;
        };
        if end > sdata.len() {
            builder.skip("outside_section");
            continue;
        }
        let body = &sdata[start..end];
        let bounds = if arch == LibArch::X86_64 {
            instruction_bounds(body)
        } else {
            Vec::new()
        };
        let mut masks: Vec<LibMask> = Vec::new();
        let mut refs: Vec<LibReference> = Vec::new();
        let stop = value.saturating_add(size);
        if let Some(list) = relocs.get(&secidx) {
            let first = list.partition_point(|item| item.offset < value);
            for reloc in list[first..]
                .iter()
                .take_while(|item| item.offset < stop)
            {
                let at = reloc.offset - value;
                let Some(mask) = relocation_mask(arch, reloc.rtype) else {
                    continue;
                };
                let mstart = at as i64 + mask.0;
                let mend = (mstart + mask.1.len() as i64).min(size as i64);
                let clamped = mstart.max(0);
                if clamped < mend {
                    let skip_front = (clamped - mstart) as usize;
                    let take = (mend - clamped) as usize;
                    if skip_front + take <= mask.1.len() {
                        masks.push(LibMask {
                            offset: clamped as u32,
                            bits: mask.1[skip_front..skip_front + take].to_vec(),
                        });
                    }
                }
                if refs.len() < MAX_REFS * 4 {
                    if let Some(reference) =
                        lib_reference(arch, &elf, &symtabs, body, at, reloc, &bounds)
                    {
                        refs.push(reference);
                    }
                }
            }
        }
        normalize_masks(&mut masks, size as u32);
        // Strings first, then calls, then data; one reference per target.
        refs.sort_by_key(|item: &LibReference| {
            let rank = match item.kind {
                RefKind::Str => 0u8,
                RefKind::Call => 1,
                RefKind::Data => 2,
            };
            (rank, item.offset)
        });
        let mut targets = HashSet::new();
        refs.retain(|item| targets.insert(item.target.clone()));
        refs.truncate(MAX_REFS);
        refs.sort_by_key(|item| item.offset);
        names.sort_by(|a, b| {
            a.0
                .cmp(&b.0)
                .then(a.1.starts_with('_').cmp(&b.1.starts_with('_')))
                .then(a.1.len().cmp(&b.1.len()))
                .then(a.1.cmp(&b.1))
        });
        names.dedup_by(|a, b| a.1 == b.1);
        let mut chosen = names.into_iter().map(|(_, name)| name);
        let Some(name) = chosen.next() else {
            continue;
        };
        let aliases: Vec<String> = chosen.take(MAX_ALIASES).collect();
        let hash = fnv64(&apply_masks(body, &masks));
        let len = size as u32;
        if !builder.seen.insert((name.clone(), hash, len)) {
            builder.skip("duplicates_merged");
            continue;
        }
        if builder.signatures.len() >= MAX_SIGNATURES {
            builder.skip("signature_limit");
            continue;
        }
        let prefix_len = body.len().min(PREFIX_BYTES);
        builder.signatures.push(LibSignature {
            name,
            aliases,
            len,
            hash,
            prefix: apply_masks(&body[..prefix_len], &masks),
            masks,
            refs,
            member: member.to_owned(),
        });
    }
}

fn read_limited_bytes(path: &Path, limit: u64) -> Result<(Vec<u8>, u64, String)> {
    let (mut file, len) = open_file(path)?;
    if len > limit {
        return Err(format!("{} is larger than {limit} bytes", path.display()));
    }
    let mut hasher = incremental_digest::Digest::new();
    let mut out = Vec::new();
    let mut buffer = [0u8; 65536];
    loop {
        io_stop()?;
        let got = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if got == 0 {
            break;
        }
        hasher.update(&buffer[..got]).map_err(|error| error.to_string())?;
        out.extend_from_slice(&buffer[..got]);
        io_progress(out.len() as u64, len);
    }
    if out.len() as u64 != len {
        return Err(format!("{} changed size while it was read", path.display()));
    }
    Ok((out, len, hasher.finish()))
}

/// One `!<arch>` member per entry: (name, data start, data length).
fn parse_archive(data: &[u8]) -> Option<Vec<(String, usize, usize)>> {
    if !data.starts_with(b"!<arch>\n") || data.len() < 68 {
        return None;
    }
    let mut headers: Vec<(usize, String, u64)> = Vec::new();
    let mut string_table: Option<(usize, usize)> = None;
    let mut pos = 8usize;
    while pos + 60 <= data.len() && headers.len() < MAX_MEMBERS {
        if data[pos + 58] != 0x60 || data[pos + 59] != 0x0a {
            return None;
        }
        let size_text = std::str::from_utf8(&data[pos + 48..pos + 58]).ok()?;
        let size: u64 = size_text.trim().parse().ok()?;
        let raw = String::from_utf8_lossy(&data[pos..pos + 16])
            .trim_end()
            .to_owned();
        let start = pos + 60;
        if start.saturating_add(size as usize) > data.len() {
            return None;
        }
        if raw == "//" {
            string_table = Some((start, size as usize));
        } else if raw != "/" {
            headers.push((start, raw, size));
        }
        pos = start + size as usize;
        if pos % 2 != 0 {
            pos += 1;
        }
    }
    let mut out = Vec::new();
    for (start, raw, size) in headers {
        let name = if let Some(digits) = raw.strip_prefix("#1/") {
            let offset: usize = digits.trim().parse().ok()?;
            let (base, _size) = string_table?;
            let text = cstr_bytes(&data[base..], offset as u32)?;
            String::from_utf8_lossy(text).into_owned()
        } else {
            let trimmed = raw.trim_end_matches('/');
            if trimmed.is_empty() {
                return None;
            }
            trimmed.to_owned()
        };
        out.push((name, start, size as usize));
    }
    Some(out)
}

fn build_library_set(path: &Path) -> Result<(Vec<LibSet>, String)> {
    let (bytes, _len, digest) = read_limited_bytes(path, MAX_INPUT_BYTES)?;
    let mut builders: HashMap<LibArch, LibBuilder> = HashMap::new();
    if bytes.starts_with(b"!<thin>\n") {
        return Err("a thin archive names other files; give those files".into());
    }
    if bytes.starts_with(b"!<arch>\n") {
        let members = parse_archive(&bytes).ok_or("a damaged archive header")?;
        for (name, start, size) in members {
            io_stop()?;
            add_object_bytes(&bytes[start..start + size], &name, &mut builders);
        }
    } else {
        let member = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "library".to_owned());
        add_object_bytes(&bytes, &member, &mut builders);
    }
    let stem = path
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.split('.').next().unwrap_or(name).to_owned())
        .unwrap_or_else(|| "library".to_owned());
    let several = builders.len() > 1;
    let mut sets = Vec::new();
    let mut arches: Vec<LibArch> = builders.keys().copied().collect();
    arches.sort_by_key(|arch| match arch {
        LibArch::X86_64 => 0,
        LibArch::AArch64 => 1,
    });
    for arch in arches {
        let builder = builders.remove(&arch).expect("the key came from the map");
        let mut signatures = builder.signatures;
        signatures.sort_by(|a, b| a.name.cmp(&b.name).then(a.hash.cmp(&b.hash)));
        let name = if several {
            format!("{stem}-{}", arch.label())
        } else {
            stem.clone()
        };
        sets.push(LibSet {
            name,
            version: format!("sha256:{}", &digest[..12]),
            source: path.display().to_string(),
            source_sha256: digest.clone(),
            arch,
            signatures,
            skipped: builder.skipped,
        });
    }
    Ok((sets, digest))
}

// ------------------------------------------------------- system scan

const NAMED_LIBRARIES: &[&str] = &[
    "libc.a",
    "libm.a",
    "libmvec.a",
    "libresolv.a",
    "librt.a",
    "libcrypt.a",
    "libutil.a",
    "libanl.a",
    "libz.a",
    "libbz2.a",
    "liblzma.a",
    "libzstd.a",
    "libcrypto.a",
    "libssl.a",
    "libsqlite3.a",
    "libxml2.a",
    "libexpat.a",
    "libpcre2-8.a",
    "libffi.a",
    "libc++.a",
    "libc++abi.a",
    "libunwind.a",
    "libgcrypt.a",
    "libgpg-error.a",
    "libuuid.a",
    "libdeflate.a",
    "libgcc.a",
    "libgcc_eh.a",
    "libstdc++.a",
    "libsupc++.a",
];

fn list_dir(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .take(MAX_LISTED)
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    out.sort();
    out
}

fn usable_library(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file() && metadata.len() >= MIN_LIBRARY_BYTES)
}

fn system_library_scan(arch: LibArch, limit: usize) -> (Vec<PathBuf>, String) {
    let roots = ["/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/local/lib"];
    let triplet = match arch {
        LibArch::X86_64 => "x86_64-linux-gnu",
        LibArch::AArch64 => "aarch64-linux-gnu",
    };
    let mut dirs: Vec<PathBuf> = Vec::new();
    for root in roots {
        let root = Path::new(root);
        if !root.is_dir() {
            continue;
        }
        dirs.push(root.to_path_buf());
        for sub in list_dir(root) {
            if !sub.is_dir() {
                continue;
            }
            dirs.push(sub.clone());
            if sub.file_name().is_some_and(|name| name == "gcc") {
                for subsub in list_dir(&sub) {
                    if subsub.is_dir() {
                        dirs.push(subsub);
                    }
                }
            }
        }
    }
    // The target's own multiarch directories first.
    dirs.sort_by_key(|dir| {
        let text = dir.to_string_lossy().to_lowercase();
        (!text.contains(triplet), text)
    });
    let mut chosen: BTreeSet<PathBuf> = BTreeSet::new();
    for name in NAMED_LIBRARIES {
        if chosen.len() >= limit {
            break;
        }
        for dir in &dirs {
            let candidate = dir.join(name);
            if usable_library(&candidate) {
                chosen.insert(candidate);
                if chosen.len() >= limit {
                    break;
                }
            }
        }
    }
    let mut others = 0usize;
    'fill: for dir in &dirs {
        for entry in list_dir(dir) {
            if entry.extension().is_some_and(|ext| ext == "a") && usable_library(&entry) {
                others += 1;
                if chosen.insert(entry) && chosen.len() >= limit {
                    break 'fill;
                }
            }
        }
    }
    let note = format!(
        "system scan: {} directories listed, {} further .a files seen, {} libraries used (bounded by max_library_files)",
        dirs.len(),
        others,
        chosen.len()
    );
    (chosen.into_iter().collect(), note)
}

// --------------------------------------------- re-owned signature corpus

/// The corpus is bounded the same way a user library path list is, times two:
/// it spans the system directories instead of one operator-named list.
const MAX_CORPUS_LIBRARIES: usize = MAX_LIBRARY_PATHS * 2;

/// Build the signature corpus this product owns and ships with: the
/// static libraries found on this machine, parsed with this file's own ELF
/// archive parser, filtered to one target architecture. The corpus is
/// versioned with the product (`crate::mcp_server::PACKAGE_VERSION`); its
/// freshness is measured, not declared - every signature counts and the
/// digest is computed over the corpus contents. Returns the matching
/// signature sets plus a note naming the product version, the measured
/// signature count and the digest.
fn re_owned_corpus(arch: LibArch) -> Result<(Vec<LibSet>, String)> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for root in [
        "/usr/lib",
        "/usr/lib64",
        "/lib",
        "/lib64",
        "/usr/local/lib",
    ] {
        // The arch-specific multiarch directory goes first: it carries this
        // architecture's static archives, while the base directory also holds
        // off-arch and shared-object candidates that must not exhaust the
        // global budget before the right directory is reached.
        roots.push(PathBuf::from(root).join(&format!(
            "{}-linux-gnu",
            arch.label()
        )));
        roots.push(PathBuf::from(root));
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for root in &roots {
        if !root.is_dir() {
            continue;
        }
        for candidate in collect_libraries(root, MAX_CORPUS_LIBRARIES) {
            if seen.insert(candidate.clone()) {
                candidates.push(candidate);
            }
            if candidates.len() >= MAX_CORPUS_LIBRARIES {
                break;
            }
        }
        if candidates.len() >= MAX_CORPUS_LIBRARIES {
            break;
        }
    }
    let total = candidates.len();
    let mut sets: Vec<LibSet> = Vec::new();
    let mut hasher = incremental_digest::Digest::new();
    let mut measured: u64 = 0;
    for (index, candidate) in candidates.iter().enumerate() {
        io_stop()?;
        io_progress(index as u64, total as u64);
        let (built, _) = match build_library_set(candidate) {
            Ok(built) => built,
            Err(_) => continue,
        };
        for set in built {
            if set.arch != arch || set.signatures.is_empty() {
                continue;
            }
            measured += set.signatures.len() as u64;
            hasher
                .update(set.source.as_bytes())
                .map_err(|error| error.to_string())?;
            hasher
                .update(format!(":{}:{}:", set.name, set.version).as_bytes())
                .map_err(|error| error.to_string())?;
            for signature in &set.signatures {
                hasher
                    .update(signature.name.as_bytes())
                    .map_err(|error| error.to_string())?;
            }
            sets.push(set);
        }
    }
    let digest = hasher.finish();
    let note = format!(
        "corpus version {} for {}: {} signature sets, {} signatures measured, \
source digest {}",
        crate::mcp_server::PACKAGE_VERSION,
        arch.label(),
        sets.len(),
        measured,
        digest
    );
    Ok((sets, note))
}

/// One directory level deep, bounded, deterministic: every usable `.a`
/// archive found in `directory` and its immediate subdirectories, sorted.
/// The extension filter matches the system scan's own candidate rule:
/// shared objects are ET_DYN and carry no relocatable members to sign,
/// so admitting them only exhausts the bounded budget.
fn collect_libraries(directory: &Path, limit: usize) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    for entry in list_dir(directory) {
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.is_dir() {
            for nested in list_dir(&entry) {
                if nested.extension().is_some_and(|ext| ext == "a")
                    && usable_library(&nested)
                {
                    found.push(nested);
                    if found.len() >= limit {
                        found.sort();
                        return found;
                    }
                }
            }
        } else if entry.extension().is_some_and(|ext| ext == "a") && usable_library(&entry) {
            found.push(entry);
        }
        if found.len() >= limit {
            break;
        }
    }
    found.sort();
    found
}

// ------------------------------------------------------ target starts

fn read_uleb(data: &[u8], at: usize) -> (u64, usize) {
    let mut result = 0u64;
    let mut shift = 0;
    let mut pos = at;
    while pos < data.len() && shift < 64 {
        let byte = data[pos];
        pos += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    (result, pos)
}

/// Function starts recorded by .eh_frame frame records. The record at `pos`
/// is a CIE when the 4 bytes after its length are zero and an FDE otherwise;
/// an FDE's CIE pointer counts back from its own field to its CIE. The FDE
/// initial location is decoded with the CIE's augmentation encoding (0x1b,
/// pcrel|sdata4, is what common compilers write).
fn eh_frame_starts(data: &[u8], base_addr: u64) -> (Vec<u64>, usize) {
    let mut starts: Vec<u64> = Vec::new();
    let mut skipped = 0usize;
    let mut cie_enc: BTreeMap<usize, u8> = BTreeMap::new();
    let mut pos = 0usize;
    let mut records = 0usize;
    while pos + 12 <= data.len() && records < MAX_EH_RECORDS {
        records += 1;
        let length = read_u32(data, pos);
        if length == 0 {
            break;
        }
        if length == 0xffff_ffff {
            // 64-bit DWARF: not decoded, only skipped.
            skipped += 1;
            let span = read_u64(data, pos + 4);
            let next = (pos + 12).saturating_add(usize::try_from(span).unwrap_or(usize::MAX));
            if next <= pos {
                break;
            }
            pos = next;
            continue;
        }
        let body = pos + 4 + length as usize;
        if body > data.len() {
            skipped += 1;
            break;
        }
        let discriminator = read_u32(data, pos + 4) as usize;
        if discriminator == 0 {
            let mut q = pos + 8;
            let mut aug: Vec<u8> = Vec::new();
            while q < data.len() && data[q] != 0 && aug.len() < 64 {
                aug.push(data[q]);
                q += 1;
            }
            q += 1;
            let aug_text = String::from_utf8_lossy(&aug).into_owned();
            let (_, q) = read_uleb(data, q);
            let (_, q) = read_uleb(data, q);
            let (_, q) = read_uleb(data, q);
            if aug_text.contains('z') {
                let (alen, q2) = read_uleb(data, q);
                if alen >= 1 && q2 + alen as usize <= body {
                    cie_enc.insert(pos, data[q2]);
                }
            }
        } else {
            let cie_pos = (pos + 4).wrapping_sub(discriminator);
            match cie_enc.get(&cie_pos).copied() {
                None => skipped += 1,
                Some(enc) if enc & 0x80 != 0 => skipped += 1,
                Some(enc) if enc & 0x70 == 0x10 && enc & 0x0f == 0x0b => {
                    let value = i32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap());
                    let field_va = base_addr + (pos + 8) as u64;
                    starts.push((field_va as i64).wrapping_add(i64::from(value)) as u64);
                }
                Some(enc) if enc & 0x70 == 0x00 && enc & 0x0f == 0x03 => {
                    starts.push(u64::from(read_u32(data, pos + 8)));
                }
                Some(enc) if enc & 0x70 == 0x00 && enc & 0x0f == 0x0b => {
                    let value = i32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap());
                    starts.push(value as u64);
                }
                Some(_) => skipped += 1,
            }
        }
        pos = body;
    }
    starts.sort_unstable();
    starts.dedup();
    (starts, skipped)
}

/// The function starts an ELF image declares through its unwind frame records.
/// The records this build does not decode are counted beside them.
pub(crate) fn unwind_function_starts(bytes: &[u8]) -> Result<(Vec<u64>, usize)> {
    let elf = parse_lib_elf(bytes)?;
    let Some(section) = elf.sections.iter().find(|section| section.name == ".eh_frame" && section.sec_type == 1) else {
        return Ok((Vec::new(), 0));
    };
    let (starts, skipped) = eh_frame_starts(section_bytes(elf.data, section), section.addr);
    Ok((starts, skipped))
}

/// The starts in a target whose bytes match a known library routine, with the
/// name and the confidence the match carries. The library files are read the
/// way the signature report reads them, without the system scan.
pub(crate) fn matched_starts(bytes: &[u8], libraries: &[std::path::PathBuf]) -> Result<Vec<(u64, String, String)>> {
    let elf = parse_lib_elf(bytes)?;
    let Some(arch) = lib_arch(elf.machine) else {
        return Err("the target machine is not covered by the signature matcher".to_owned());
    };
    let mut sets: Vec<LibSet> = Vec::new();
    for source in libraries {
        if let Ok((built, _)) = build_library_set(source) { sets.extend(built); }
    }
    let fitting: Vec<LibSet> = sets.into_iter().filter(|set| set.arch == arch).collect();
    if fitting.is_empty() { return Err("no signature set could be built from the named library files".to_owned()); }
    let index = SigIndex::new(&fitting, arch);
    if index.signatures == 0 { return Err("the signature sets hold no functions".to_owned()); }
    let analysis = analyze_target(&elf);
    let memory = LibMemory { elf: &elf };
    let (rows, _counts) = matcher_run(&index, &memory, arch, &analysis.candidates, &analysis.table_names)?;
    Ok(rows.into_iter()
        .filter(|row| row.status == "matched")
        .map(|row| (row.address, row.name.clone().unwrap_or_default(), row.confidence.clone()))
        .collect())
}

struct TargetAnalysis {
    candidates: Vec<u64>,
    table_names: HashMap<u64, Vec<String>>,
    sym_starts: usize,
    fde_starts: usize,
    fde_skipped: usize,
}

fn analyze_target(elf: &LibElf) -> TargetAnalysis {
    let mut candidates: Vec<u64> = Vec::new();
    let mut table_names: HashMap<u64, Vec<String>> = HashMap::new();
    let mut sym_starts = 0usize;
    for section in &elf.sections {
        if section.sec_type != 2 && section.sec_type != 11 {
            continue;
        }
        let Some(tab) = read_symtab(elf.data, section, &elf.sections) else {
            continue;
        };
        for symbol in &tab.syms {
            let stype = symbol.info & 0xf;
            if stype != 2 && stype != 10 {
                continue;
            }
            if symbol.shndx == 0 || symbol.shndx >= 0xff00 {
                continue;
            }
            let Some(name) = tab.sym_name(symbol) else {
                continue;
            };
            candidates.push(symbol.value);
            let list = table_names.entry(symbol.value).or_default();
            if list.len() < 16 && !list.iter().any(|known| *known == name) {
                list.push(name);
            }
            sym_starts += 1;
        }
    }
    let mut fde_starts = 0usize;
    let mut fde_skipped = 0usize;
    if let Some(section) = elf.sections.iter().find(|section| section.name == ".eh_frame") {
        if section.sec_type == 1 {
            let data = section_bytes(elf.data, section);
            let (starts, skipped) = eh_frame_starts(data, section.addr);
            fde_starts = starts.len();
            fde_skipped = skipped;
            candidates.extend(starts);
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    TargetAnalysis { candidates, table_names, sym_starts, fde_starts, fde_skipped }
}

// ------------------------------------------------------------ index

struct SigGroup {
    key_len: usize,
    mask: [u8; KEY_BYTES],
    map: HashMap<[u8; KEY_BYTES], Vec<u32>>,
}

struct SigIndex<'a> {
    sets: &'a [LibSet],
    /// Position in `sets` of every set kept for the target architecture, in
    /// the order they were indexed; entry records point here by position.
    sets_ref: Vec<usize>,
    entries: Vec<(u16, u32)>,
    groups: Vec<SigGroup>,
    canonical: HashMap<String, String>,
    signatures: usize,
    too_short: usize,
}

fn normalize_name(name: &str) -> &str {
    name.split('@').next().unwrap_or(name)
}

impl<'a> SigIndex<'a> {
    fn new(sets: &'a [LibSet], arch: LibArch) -> SigIndex<'a> {
        let mut index = SigIndex {
            sets,
            sets_ref: Vec::new(),
            entries: Vec::new(),
            groups: Vec::new(),
            canonical: HashMap::new(),
            signatures: 0,
            too_short: 0,
        };
        let mut by_mask: HashMap<(usize, [u8; KEY_BYTES]), usize> = HashMap::new();
        for (set_position, loaded) in sets.iter().enumerate() {
            if loaded.arch != arch {
                continue;
            }
            let set_index = index.sets_ref.len() as u16;
            for (number, signature) in loaded.signatures.iter().enumerate() {
                index.signatures += 1;
                let canonical = normalize_name(&signature.name).to_owned();
                for name in std::iter::once(&signature.name).chain(&signature.aliases) {
                    index
                        .canonical
                        .entry(normalize_name(name).to_owned())
                        .or_insert_with(|| canonical.clone());
                }
                if signature.solid_bytes() < MIN_SOLID_BYTES {
                    index.too_short += 1;
                    continue;
                }
                let key_len = (signature.len as usize).min(KEY_BYTES);
                let mut mask = [0u8; KEY_BYTES];
                mask[..key_len].copy_from_slice(&signature.prefix_mask(key_len));
                let mut key = [0u8; KEY_BYTES];
                key[..key_len].copy_from_slice(&signature.prefix[..key_len]);
                let group = *by_mask.entry((key_len, mask)).or_insert_with(|| {
                    index.groups.push(SigGroup { key_len, mask, map: HashMap::new() });
                    index.groups.len() - 1
                });
                let entry = index.entries.len() as u32;
                index.entries.push((set_index, number as u32));
                index.groups[group].map.entry(key).or_default().push(entry);
            }
            // Keep the set reachable at its filtered position.
            index.sets_ref.push(set_position);
        }
        // Common masks first: most starts are decided by them.
        index
            .groups
            .sort_by_key(|group| std::cmp::Reverse(group.map.len()));
        index
    }

    fn signature(&self, entry: u32) -> (&'a LibSet, &'a LibSignature) {
        let (set, number) = self.entries[entry as usize];
        let loaded = &self.sets[self.sets_ref[set as usize]];
        (loaded, &loaded.signatures[number as usize])
    }

    fn same_name(&self, left: &str, right: &str) -> bool {
        let (left, right) = (normalize_name(left), normalize_name(right));
        left == right
            || matches!(
                (self.canonical.get(left), self.canonical.get(right)),
                (Some(a), Some(b)) if a == b
            )
    }

    fn hits(&self, memory: &LibMemory, address: u64) -> Vec<(u32, Vec<u8>)> {
        let Some(window) = memory.code(address, WINDOW) else {
            return Vec::new();
        };
        let mut body: Option<Vec<u8>> = None;
        let mut hits = Vec::new();
        for group in &self.groups {
            if window.len() < group.key_len {
                continue;
            }
            let mut key = [0u8; KEY_BYTES];
            for index in 0..group.key_len {
                key[index] = window[index] & group.mask[index];
            }
            let Some(entries) = group.map.get(&key) else {
                continue;
            };
            for &entry in entries {
                let (_, signature) = self.signature(entry);
                let len = signature.len as usize;
                let prefix_len = signature.prefix.len();
                if window.len() >= prefix_len {
                    let mask = signature.prefix_mask(prefix_len);
                    if window[..prefix_len]
                        .iter()
                        .zip(&mask)
                        .zip(&signature.prefix)
                        .any(|((byte, bits), want)| byte & bits != *want)
                    {
                        continue;
                    }
                }
                let bytes: &[u8] = if len <= window.len() {
                    &window[..len]
                } else {
                    let stale = match &body {
                        None => true,
                        Some(body) => body.len() < len,
                    };
                    if stale {
                        body = memory.code(address, len);
                    }
                    match &body {
                        Some(body) if body.len() >= len => &body[..len],
                        _ => continue,
                    }
                };
                if fnv64(&apply_masks(bytes, &signature.masks)) == signature.hash {
                    hits.push((entry, bytes.to_vec()));
                    if hits.len() >= MAX_HITS {
                        return hits;
                    }
                }
            }
        }
        hits
    }
}

// ----------------------------------------------------------- matching

#[derive(Clone, Copy, PartialEq, Eq)]
enum Check {
    Confirmed,
    Contradicted,
    Unknown,
}

struct SigHit {
    entry: u32,
    bytes: Vec<u8>,
    continues: bool,
}

/// Whether the bytes after a matched body begin padding or a function: int3,
/// nop forms, zero fill, `endbr64`, or the end of the code.
fn x86_boundary(after: Option<&[u8]>) -> bool {
    let Some(mut bytes) = after else {
        return true;
    };
    if bytes.is_empty() || matches!(bytes[0], 0xcc | 0x90 | 0x00) {
        return true;
    }
    if bytes.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]) {
        return true;
    }
    while bytes.first() == Some(&0x66) {
        bytes = &bytes[1..];
    }
    bytes.starts_with(&[0x0f, 0x1f])
        || bytes.starts_with(&[0x2e, 0x0f, 0x1f])
        || bytes.first() == Some(&0x90)
}

/// The address a reference designates in the matched bytes at `address`.
fn target_of(arch: LibArch, address: u64, bytes: &[u8], reference: &LibReference) -> Option<u64> {
    let at = reference.offset as usize;
    let word = bytes.get(at..at.checked_add(4)?)?;
    let raw = u32::from_le_bytes(word.try_into().ok()?);
    let value: i64 = match (arch, reference.kind) {
        (LibArch::AArch64, RefKind::Call) => (i64::from((raw << 6) as i32) >> 6) * 4,
        _ => i64::from(raw as i32),
    };
    Some(
        (address as i64)
            .wrapping_add(at as i64)
            .wrapping_add(value)
            .wrapping_add(reference.adjust) as u64,
    )
}

fn check(
    index: &SigIndex,
    memory: &LibMemory,
    arch: LibArch,
    address: u64,
    bytes: &[u8],
    reference: &LibReference,
    hard: &HashMap<u64, Vec<String>>,
    learned: &HashMap<u64, Vec<String>>,
) -> Check {
    let Some(target) = target_of(arch, address, bytes, reference) else {
        return Check::Unknown;
    };
    match reference.kind {
        RefKind::Call | RefKind::Data => {
            let Ok(expected) = std::str::from_utf8(&reference.target) else {
                return Check::Unknown;
            };
            match hard.get(&target) {
                Some(actual) if !actual.is_empty() => {
                    if actual.iter().any(|name| index.same_name(name, expected)) {
                        Check::Confirmed
                    } else {
                        Check::Contradicted
                    }
                }
                _ => {
                    if learned
                        .get(&target)
                        .is_some_and(|names| names.iter().any(|name| index.same_name(name, expected)))
                    {
                        Check::Confirmed
                    } else {
                        Check::Unknown
                    }
                }
            }
        }
        RefKind::Str => {
            let want = &reference.target;
            let Some(read) = memory.bytes(target, want.len() + 1) else {
                return Check::Unknown;
            };
            if read.len() < want.len() || &read[..want.len()] != want.as_slice() {
                return Check::Contradicted;
            }
            if want.len() < MAX_STRING_REF
                && read.get(want.len()).is_some_and(|byte| *byte != 0)
            {
                return Check::Contradicted;
            }
            Check::Confirmed
        }
    }
}

fn confidence_label(score: u32) -> &'static str {
    if score >= HIGH_SCORE {
        "high"
    } else if score >= MEDIUM_SCORE {
        "medium"
    } else {
        "low"
    }
}

struct LibMatchRow {
    address: u64,
    status: String,
    name: Option<String>,
    aliases: Vec<String>,
    confidence: String,
    score: u32,
    solid_bytes: u32,
    length: u32,
    refs_recorded: u32,
    refs_confirmed: u32,
    set: String,
    set_version: String,
    candidates: Vec<String>,
    candidate_count: usize,
    rejected: Vec<String>,
    continues: bool,
    table_name: Option<String>,
    shown: bool,
}

#[derive(Default)]
struct LibCounts {
    candidates: usize,
    unreadable: usize,
    with_hits: usize,
    matched_high: usize,
    matched_medium: usize,
    matched_low: usize,
    ambiguous: usize,
    rejected_by_reference: usize,
    already_named: usize,
    shown: usize,
}

struct Scored<'a> {
    set: &'a LibSet,
    signature: &'a LibSignature,
    hit: usize,
    confirmed: u32,
    unknown: u32,
    continues: bool,
}

fn decide_key(scored: &Scored) -> (u32, u32) {
    (scored.confirmed, scored.signature.solid_bytes())
}

fn decide(
    index: &SigIndex,
    memory: &LibMemory,
    arch: LibArch,
    address: u64,
    hits: &[SigHit],
    hard: &HashMap<u64, Vec<String>>,
    learned: &HashMap<u64, Vec<String>>,
    table_names: &HashMap<u64, Vec<String>>,
) -> (LibMatchRow, Option<usize>) {
    let mut kept: Vec<Scored> = Vec::new();
    let mut rejected: Vec<String> = Vec::new();
    for (number, hit) in hits.iter().enumerate() {
        let (set, signature) = index.signature(hit.entry);
        let (mut confirmed, mut unknown, mut contradicted) = (0u32, 0u32, 0u32);
        for reference in &signature.refs {
            match check(index, memory, arch, address, &hit.bytes, reference, hard, learned) {
                Check::Confirmed => confirmed += 1,
                Check::Unknown => unknown += 1,
                Check::Contradicted => contradicted += 1,
            }
        }
        // A shown caller whose library code calls this start by one of the
        // signature's names confirms it, as a reference would.
        if learned.get(&address).is_some_and(|names| {
            names.iter().any(|name| {
                std::iter::once(&signature.name)
                    .chain(&signature.aliases)
                    .any(|own| index.same_name(name, own))
            })
        }) {
            confirmed += 1;
        }
        if contradicted > 0 {
            if !rejected.contains(&signature.name) {
                rejected.push(signature.name.clone());
            }
            continue;
        }
        kept.push(Scored {
            set,
            signature,
            hit: number,
            confirmed,
            unknown,
            continues: hit.continues,
        });
    }
    // Group the remaining hits by name: one name in several sets or
    // versions is one candidate.
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (number, scored) in kept.iter().enumerate() {
        let key = index
            .canonical
            .get(normalize_name(&scored.signature.name))
            .cloned()
            .unwrap_or_else(|| normalize_name(&scored.signature.name).to_owned());
        by_name.entry(key).or_default().push(number);
    }
    let best_of = |numbers: &[usize]| -> usize {
        let mut best = *numbers.first().expect("a name has a hit");
        let mut best_key = decide_key(&kept[best]);
        for &number in &numbers[1..] {
            let key = decide_key(&kept[number]);
            if key > best_key {
                best = number;
                best_key = key;
            }
        }
        best
    };
    let table_name = table_names.get(&address).and_then(|names| names.first().cloned());
    let row = |scored: &Scored, status: &str, score: u32| LibMatchRow {
        address,
        status: status.to_owned(),
        name: (status == "matched").then(|| scored.signature.name.clone()),
        aliases: if status == "matched" {
            scored.signature.aliases.clone()
        } else {
            Vec::new()
        },
        confidence: if scored.signature.solid_bytes() < MIN_NAMED_SOLID_BYTES || scored.continues {
            "low".to_owned()
        } else {
            confidence_label(score).to_owned()
        },
        score,
        solid_bytes: scored.signature.solid_bytes(),
        length: scored.signature.len,
        refs_recorded: scored.signature.refs.len() as u32,
        refs_confirmed: scored.confirmed,
        set: scored.set.name.clone(),
        set_version: scored.set.version.clone(),
        candidates: Vec::new(),
        candidate_count: 0,
        rejected: rejected.clone(),
        continues: scored.continues,
        table_name: table_name.clone(),
        shown: false,
    };
    if kept.is_empty() {
        // Every hit was contradicted: report the rejection, name nothing.
        let (set, signature) = index.signature(hits[0].entry);
        let mut out = row(
            &Scored { set, signature, hit: 0, confirmed: 0, unknown: 0, continues: false },
            "rejected",
            0,
        );
        out.confidence = "low".into();
        return (out, None);
    }
    let score_of =
        |scored: &Scored| scored.signature.solid_bytes() + REFERENCE_SCORE * scored.confirmed;
    let groups: Vec<(&String, usize)> = by_name
        .iter()
        .map(|(name, numbers)| (name, best_of(numbers)))
        .collect();
    let mut winner = None;
    if groups.len() == 1 {
        winner = Some(groups[0].1);
    } else {
        let most = groups
            .iter()
            .map(|(_, number)| kept[*number].confirmed)
            .max()
            .unwrap_or(0);
        let leaders: Vec<usize> = groups
            .iter()
            .filter(|(_, number)| kept[*number].confirmed == most)
            .map(|(_, number)| *number)
            .collect();
        if most > 0 && leaders.len() == 1 {
            winner = Some(leaders[0]);
        }
    }
    match winner {
        Some(number) => {
            let scored = &kept[number];
            let mut out = row(scored, "matched", score_of(scored));
            for (_, other) in &groups {
                if *other != number && !out.rejected.contains(&kept[*other].signature.name) {
                    out.rejected.push(kept[*other].signature.name.clone());
                }
            }
            // Code that several library functions share is an idiom (a
            // frame around one call), not one function: short ones name
            // nothing, whatever references decided among them.
            if out.rejected.len() + 1 >= CROWD && out.solid_bytes < HIGH_SCORE {
                out.confidence = "low".into();
            }
            // A compiler-split cold path (`f.cold`) is not a function, and
            // many share one shape (a call to abort): it names nothing.
            if scored.signature.name.contains(".cold") {
                out.confidence = "low".into();
            }
            out.shown = out.confidence != "low" && out.table_name.is_none();
            (out, Some(scored.hit))
        }
        None => {
            let first = &kept[groups[0].1];
            let score = groups
                .iter()
                .map(|(_, number)| score_of(&kept[*number]))
                .max()
                .unwrap_or(0);
            let mut out = row(first, "ambiguous", score);
            out.candidate_count = groups.len();
            out.candidates = groups
                .iter()
                .take(MAX_CANDIDATES)
                .map(|(_, number)| kept[*number].signature.name.clone())
                .collect();
            (out, None)
        }
    }
}

fn matcher_run(
    index: &SigIndex,
    memory: &LibMemory,
    arch: LibArch,
    candidates: &[u64],
    table_names: &HashMap<u64, Vec<String>>,
) -> Result<(Vec<LibMatchRow>, LibCounts)> {
    let mut counts = LibCounts::default();
    let mut found: Vec<(u64, Vec<SigHit>)> = Vec::new();
    let mut starts = candidates.to_vec();
    starts.sort_unstable();
    starts.dedup();
    for (number, &address) in candidates.iter().enumerate() {
        if number % 256 == 0 {
            io_stop()?;
        }
        counts.candidates += 1;
        if memory.code(address, 1).is_none() {
            counts.unreadable += 1;
            continue;
        }
        let hits = index.hits(memory, address);
        if !hits.is_empty() {
            counts.with_hits += 1;
            found.push((
                address,
                hits.into_iter()
                    .map(|(entry, bytes)| {
                        let (_, signature) = index.signature(entry);
                        let end = address.saturating_add(u64::from(signature.len));
                        let continues = arch == LibArch::X86_64
                            && starts.binary_search(&end).is_err()
                            && !x86_boundary(memory.code(end, 8).as_deref());
                        SigHit { entry, bytes, continues }
                    })
                    .collect(),
            ));
        }
        io_progress(number as u64 + 1, candidates.len() as u64);
    }
    // Pass 1 checks references against the image's tables only. Later
    // passes add the starts earlier passes named with at least medium
    // confidence (hard: they can contradict), and what those matches'
    // references say lives at their targets (learned: they only confirm).
    let mut hard = table_names.clone();
    let mut learned: HashMap<u64, Vec<String>> = HashMap::new();
    let mut rows: Vec<LibMatchRow> = Vec::new();
    for pass in 0..PASSES {
        let decided: Vec<(LibMatchRow, Option<usize>)> = found
            .iter()
            .map(|(address, hits)| {
                decide(index, memory, arch, *address, hits, &hard, &learned, table_names)
            })
            .collect();
        if pass + 1 < PASSES {
            for ((row, winner), (_, hits)) in decided.iter().zip(&found) {
                if row.status != "matched" || row.confidence == "low" {
                    continue;
                }
                if row.table_name.is_none() {
                    let mut all = vec![row.name.clone().unwrap_or_default()];
                    all.extend(row.aliases.iter().cloned());
                    hard.entry(row.address).or_insert(all);
                }
                let Some(hit) = winner.and_then(|number| hits.get(number)) else {
                    continue;
                };
                let (_, signature) = index.signature(hit.entry);
                for reference in &signature.refs {
                    if reference.kind == RefKind::Str {
                        continue;
                    }
                    let (Some(target), Ok(name)) = (
                        target_of(arch, row.address, &hit.bytes, reference),
                        std::str::from_utf8(&reference.target),
                    ) else {
                        continue;
                    };
                    let list = learned.entry(target).or_default();
                    if list.len() < MAX_LEARNED && !list.iter().any(|known| known == name) {
                        list.push(name.to_owned());
                    }
                }
            }
        }
        rows = decided.into_iter().map(|(row, _)| row).collect();
    }
    for row in &rows {
        match (row.status.as_str(), row.confidence.as_str()) {
            ("matched", "high") => counts.matched_high += 1,
            ("matched", "medium") => counts.matched_medium += 1,
            ("matched", _) => counts.matched_low += 1,
            ("ambiguous", _) => counts.ambiguous += 1,
            _ => {}
        }
        if !row.rejected.is_empty() {
            counts.rejected_by_reference += 1;
        }
        if row.table_name.is_some() {
            counts.already_named += 1;
        }
        if row.shown {
            counts.shown += 1;
        }
    }
    Ok((rows, counts))
}

// ------------------------------------------------------------- report

fn confidence_rank(confidence: &str) -> u8 {
    match confidence {
        "high" => 2,
        "medium" => 1,
        _ => 0,
    }
}

fn row_line(row: &LibMatchRow) -> String {
    let mut line = format!("{:#x} {} {}", row.address, row.status, row.confidence);
    if let Some(name) = &row.name {
        line.push_str(&format!(" {name}"));
    }
    line.push_str(&format!(
        " (solid {}, length {}, references {}/{} confirmed, score {}, set {} {})",
        row.solid_bytes,
        row.length,
        row.refs_confirmed,
        row.refs_recorded,
        row.score,
        row.set,
        row.set_version,
    ));
    if row.continues {
        line.push_str(" continues");
    }
    if let Some(table) = &row.table_name {
        line.push_str(&format!(" table {table}"));
    }
    if !row.aliases.is_empty() {
        line.push_str(&format!(" aliases {}", row.aliases.join(", ")));
    }
    if !row.rejected.is_empty() {
        line.push_str(&format!(" rejected names {}", row.rejected.join(", ")));
    }
    if !row.candidates.is_empty() {
        line.push_str(&format!(
            " candidates {} of {}",
            row.candidates.join(", "),
            row.candidate_count
        ));
    }
    line
}

fn etype_label(etype: u16) -> String {
    match etype {
        1 => "ET_REL".to_owned(),
        2 => "ET_EXEC".to_owned(),
        3 => "ET_DYN".to_owned(),
        other => format!("type {other:#x}"),
    }
}

pub(super) fn report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let libraries: Vec<PathBuf> = match args.get("libraries") {
        Err(_) | Ok(Null) => Vec::new(),
        Ok(Arr(items)) => {
            if items.len() > MAX_LIBRARY_PATHS {
                note_limit(&format!(
                    "libraries holds {} paths; the first {MAX_LIBRARY_PATHS} were used.",
                    items.len()
                ));
            }
            let mut out = Vec::new();
            for item in items.iter().take(MAX_LIBRARY_PATHS) {
                match item {
                    Str(text) if !text.is_empty() => out.push(PathBuf::from(text)),
                    Str(_) => return Err("a libraries entry is empty".into()),
                    _ => return Err("libraries must hold file paths".into()),
                }
            }
            out
        }
        Ok(_) => return Err("libraries must be an array of paths".into()),
    };
    let no_user_libs = libraries.is_empty();
    let scan_system = match args.get("scan_system") {
        Err(_) | Ok(Null) => true,
        Ok(Bool(value)) => *value,
        Ok(_) => return Err("scan_system must be true or false".into()),
    };
    let max_library_files = bounded_u64(args, "max_library_files", 32, 1, 256)? as usize;
    let detail = match optional_text(args, "detail")?.unwrap_or("summary") {
        "summary" => "summary",
        "complete" => "complete",
        other => return Err(format!("detail must be summary or complete, not {other}")),
    };
    let status_filter = match optional_text(args, "status")? {
        None => None,
        Some(value @ ("matched" | "ambiguous" | "rejected")) => Some(value.to_owned()),
        Some(other) => return Err(format!("status must be matched, ambiguous or rejected, not {other}")),
    };
    let min_confidence = match optional_text(args, "min_confidence")? {
        None => None,
        Some(value @ ("low" | "medium" | "high")) => Some(value.to_owned()),
        Some(other) => return Err(format!("min_confidence must be low, medium or high, not {other}")),
    };
    let name_contains = optional_text(args, "name_contains")?.map(|text| text.to_lowercase());
    let min_rank = min_confidence
        .as_deref()
        .map_or(0, confidence_rank);

    let (target, target_len, target_digest) = read_limited_bytes(&path, MAX_INPUT_BYTES)?;
    note_account(ReadAccount {
        length: target_len,
        digest: target_digest.clone(),
        examined: target_len,
        complete: true,
        limitations: Vec::new(),
    });
    let elf = parse_lib_elf(&target)?;
    if elf.etype != 2 && elf.etype != 3 {
        return Err(format!(
            "the target is {}; match a linked image (ET_EXEC or ET_DYN)",
            etype_label(elf.etype)
        ));
    }
    let Some(arch) = lib_arch(elf.machine) else {
        return Err(format!(
            "the target machine {:#x} is not x86-64 (0x3e) or AArch64 (0xb7)",
            elf.machine
        ));
    };
    if elf.loads.is_empty() {
        return Err("the target names no loadable segments".into());
    }
    let memory = LibMemory { elf: &elf };

    let mut sources: Vec<PathBuf> = Vec::new();
    let mut seen_sources: BTreeSet<String> = BTreeSet::new();
    for source in libraries {
        if seen_sources.insert(source.display().to_string()) {
            sources.push(source);
        }
    }
    let mut scan_note = String::new();
    if scan_system {
        let (found, note) = system_library_scan(arch, max_library_files);
        scan_note = note;
        for source in found {
            if seen_sources.insert(source.display().to_string()) {
                sources.push(source);
            }
        }
    }

    let mut sets: Vec<LibSet> = Vec::new();
    let mut file_notes: Vec<String> = Vec::new();
    for source in &sources {
        io_stop()?;
        match build_library_set(source) {
            Ok((built, _digest)) => {
                for set in built {
                    if set.signatures.is_empty() {
                        file_notes.push(format!(
                            "{}: no function signatures ({} members skipped)",
                            source.display(),
                            set.skipped.values().sum::<u64>()
                        ));
                    } else {
                        file_notes.push(format!(
                            "{}: {} signatures for {} (sha256 {})",
                            source.display(),
                            set.signatures.len(),
                            set.arch.label(),
                            &set.source_sha256[..12]
                        ));
                    }
                    sets.push(set);
                }
            }
            Err(reason) => file_notes.push(format!("{}: {reason}", source.display())),
        }
        io_progress(0, 0);
    }
    let mut limitations: Vec<String> = Vec::new();
    if !scan_note.is_empty() {
        limitations.push(scan_note.clone());
    }
    let mut fitting: Vec<LibSet> = sets
        .into_iter()
        .filter(|set| {
            if set.arch == arch {
                true
            } else {
                limitations.push(format!(
                    "set {} is {} code and does not fit this {} target",
                    set.name,
                    set.arch.label(),
                    arch.label()
                ));
                false
            }
        })
        .collect();
    if fitting.is_empty() && no_user_libs {
        match re_owned_corpus(arch) {
            Ok((corpus, note)) => {
                limitations.push(note);
                fitting = corpus;
            }
            Err(reason) => {
                limitations.push(format!(
                    "the re-owned signature corpus could not be built: {reason}"
                ));
            }
        }
    }
    if fitting.is_empty() {
        return Err(
            "no signature set could be built; name .a or .o files in libraries or allow scan_system"
                .into(),
        );
    }
    let index = SigIndex::new(&fitting, arch);
    if index.signatures == 0 {
        return Err("the signature sets hold no functions".into());
    }
    if index.too_short > 0 {
        limitations.push(format!(
            "{} signatures have fewer than {MIN_SOLID_BYTES} solid bytes and are not matched",
            index.too_short
        ));
    }

    let analysis = analyze_target(&elf);
    if analysis.fde_skipped > 0 {
        limitations.push(format!(
            "{} .eh_frame frame records used an address encoding this build does not decode",
            analysis.fde_skipped
        ));
    }
    let (rows, counts) = matcher_run(&index, &memory, arch, &analysis.candidates, &analysis.table_names)?;

    let filtered: Vec<&LibMatchRow> = rows
        .iter()
        .filter(|row| {
            let status_ok = match &status_filter {
                None => true,
                Some(status) => &row.status == status,
            };
            let confidence_ok = confidence_rank(&row.confidence) >= min_rank;
            let name_ok = match &name_contains {
                None => true,
                Some(needle) => std::iter::once(row.name.as_deref().unwrap_or(""))
                    .chain(row.aliases.iter().map(String::as_str))
                    .chain(row.candidates.iter().map(String::as_str))
                    .chain(row.rejected.iter().map(String::as_str))
                    .any(|name| name.to_lowercase().contains(needle)),
            };
            status_ok && confidence_ok && name_ok
        })
        .collect();

    let mut limitations = limitations;
    let selected: Vec<&LibMatchRow> = if detail == "summary" {
        let mut chosen: Vec<&LibMatchRow> =
            filtered.iter().copied().filter(|row| row.shown).collect();
        for row in filtered.iter().copied().filter(|row| !row.shown) {
            if chosen.len() >= SUMMARY_ROWS {
                break;
            }
            chosen.push(row);
        }
        chosen.truncate(SUMMARY_ROWS);
        if filtered.len() > chosen.len() {
            limitations.push(format!(
                "summary detail returns the first {} of {} rows; detail complete returns every row.",
                chosen.len(),
                filtered.len()
            ));
        }
        chosen
    } else {
        if filtered.len() > MAX_REPORT_ROWS {
            limitations.push(format!(
                "complete detail is capped at {MAX_REPORT_ROWS} rows of {}.",
                filtered.len()
            ));
        }
        filtered.iter().copied().take(MAX_REPORT_ROWS).collect()
    };

    let mut text = String::new();
    text.push_str(&format!("Library signature match for {}\n", path.display()));
    text.push_str(&format!(
        "Target: ELF64 {}, {}, {target_len} bytes, sha256 {target_digest}\n",
        arch.label(),
        etype_label(elf.etype),
    ));
    text.push_str(&format!(
        "Candidate starts: {} ({} symbol addresses, {} .eh_frame frame records)\n",
        analysis.candidates.len(),
        analysis.sym_starts,
        analysis.fde_starts
    ));
    text.push_str(&format!(
        "Signature sets: {} for {}, {} signatures indexed, {} mask groups\n",
        fitting.len(),
        arch.label(),
        index.signatures - index.too_short,
        index.groups.len()
    ));
    for note in &file_notes {
        text.push_str(&format!("  library {note}\n"));
    }
    text.push_str(&format!(
        "Counts: candidates {}, unreadable {}, with hits {}, matched high {} medium {} low {}, ambiguous {}, rejected by reference {}, already named {}, shown {}\n",
        counts.candidates,
        counts.unreadable,
        counts.with_hits,
        counts.matched_high,
        counts.matched_medium,
        counts.matched_low,
        counts.ambiguous,
        counts.rejected_by_reference,
        counts.already_named,
        counts.shown,
    ));
    text.push_str(&format!(
        "Rows ({} of {} match the filters):\n",
        selected.len(),
        filtered.len()
    ));
    for row in &selected {
        text.push_str(&format!("  {}\n", row_line(row)));
    }
    text.push_str(
        "A matched name is inferred: the bytes at the start equal a library function's code \
         outside its relocated fields. The image's own tables always win, ambiguous rows list \
         every name whose code is identical, and low confidence rows are too short to name \
         anything alone.\n",
    );
    if !limitations.is_empty() {
        text.push_str("Limitations:\n");
        for limitation in &limitations {
            text.push_str(&format!("  {limitation}\n"));
            note_limit(limitation);
        }
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The smallest image `report` accepts: a 120-byte ELF64 little-endian
    /// ET_DYN carrying exactly one PT_LOAD program header and no sections,
    /// so target analysis yields no candidates and only the corpus path
    /// can supply signature sets.
    fn minimal_elf64_le_image() -> Vec<u8> {
        let mut bytes = vec![0u8; 120];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // ELFCLASS64
        bytes[5] = 1; // ELFDATA2LSB
        bytes[6] = 1; // EV_CURRENT
        bytes[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // e_type = ET_DYN
        bytes[0x12..0x14].copy_from_slice(&0x3eu16.to_le_bytes()); // e_machine = EM_X86_64
        bytes[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // e_version
        bytes[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        bytes[0x28..0x30].copy_from_slice(&120u64.to_le_bytes()); // e_shoff
        bytes[0x34..0x36].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        bytes[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        bytes[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        bytes[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        bytes[0x3c..0x3e].copy_from_slice(&0u16.to_le_bytes()); // e_shnum
        // One PT_LOAD program header at offset 64 covering the ELF header.
        bytes[64..68].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
        bytes[68..72].copy_from_slice(&4u32.to_le_bytes()); // p_flags = PF_R
        bytes[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset
        bytes[80..88].copy_from_slice(&0x1000u64.to_le_bytes()); // p_vaddr
        bytes[88..96].copy_from_slice(&0x1000u64.to_le_bytes()); // p_paddr
        bytes[96..104].copy_from_slice(&64u64.to_le_bytes()); // p_filesz
        bytes[104..112].copy_from_slice(&64u64.to_le_bytes()); // p_memsz
        bytes[112..120].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
        bytes
    }

    #[test]
    fn corpus_built_from_real_objects_has_measured_count_and_digest() {
        let (sets, note) = re_owned_corpus(LibArch::X86_64)
            .expect("the corpus builds from this machine's libraries");
        assert!(!sets.is_empty(), "the corpus holds no signature sets: {note}");
        for set in &sets {
            assert!(
                set.arch == LibArch::X86_64,
                "corpus set {} is off-arch",
                set.name
            );
            assert!(
                !set.signatures.is_empty(),
                "corpus set {} carries no signatures",
                set.name
            );
        }
        assert!(
            note.contains(crate::mcp_server::PACKAGE_VERSION),
            "the corpus note does not name the product version: {note}"
        );
        let measured_at = note
            .find(" signatures measured")
            .expect("the corpus note reports the measured signature count");
        let digits: String = note[..measured_at]
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_digit())
            .collect::<Vec<char>>()
            .into_iter()
            .rev()
            .collect();
        let measured: u64 = digits.parse().expect("the measured count parses");
        assert!(measured > 0, "the measured count is zero: {note}");
        let digest = note
            .split("source digest ")
            .nth(1)
            .expect("the corpus note reports the source digest")
            .trim();
        assert_eq!(
            digest.len(),
            64,
            "the source digest is not 64 characters: {note}"
        );
        assert!(
            digest.chars().all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()),
            "the source digest is not lowercase hex: {digest}"
        );
    }

    #[test]
    fn match_library_signatures_resolves_names_without_user_library() {
        let fixture_dir = crate::root_hygiene::test_fixture_root("rea-n10-test-b-minimal-elf64");
        let fixture = fixture_dir.join("minimal_elf64.o");
        std::fs::write(&fixture, minimal_elf64_le_image()).expect("the fixture is written");
        let args = crate::parse(&format!(
            r#"{{"path":"{}","scan_system":false}}"#,
            fixture.display()
        ))
        .expect("the test arguments parse");
        let result = report(&args);
        let _ = std::fs::remove_dir_all(&fixture_dir);
        let text = result.expect("report resolves a target without a user-supplied library");
        assert!(
            text.starts_with("Library signature match for"),
            "the report does not open with the match header: {text}"
        );
        assert!(
            text.contains("corpus version"),
            "the report does not name the re-owned corpus it fell back to: {text}"
        );
    }

    #[test]
    fn wiring_reachable_through_production_entry() {
        assert!(
            crate::application::stdio_service::has_mcp_tool("match_library_signatures"),
            "the production tool registry does not resolve match_library_signatures"
        );
    }
}