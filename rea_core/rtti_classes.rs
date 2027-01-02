//! C++ RTTI class recovery for Itanium-ABI ELF images.
//!
//! A C++ compiler emits, for every polymorphic class, a type-descriptor
//! object and a vtable header. Both are ordinary data and both survive
//! `strip`, so a stripped binary still states which classes exist, how they
//! inherit and which functions each vtable dispatches to. This module reads
//! those structures out of a linked ELF64 image and reports them: the class
//! names, the base-to-derived hierarchy and the virtual-table layout with a
//! name per slot.
//!
//! The layouts are the Itanium C++ ABI ones, re-derived for this lane from
//! the ABI and then measured against a locally built fixture rather than
//! assumed; see bloat/lanes/rc-zwordb-1/DESIGN.md. No reference source was
//! read for them and no reference code is copied.
//!
//! The ELF section, symbol and relocation readers are reused from the parent
//! module instead of being written a second time. The parent keeps them
//! private to its own feature, so this module is declared inside the parent
//! rather than beside it: that reuses the proven readers without widening
//! their visibility anywhere.

use std::collections::{BTreeMap, HashMap};

use super::super::{
    bounded_u64, io_stop, note_account, note_limit, optional_text, path_arg, ReadAccount,
};
use super::{
    collect_relocs, parse_lib_elf, read_limited_bytes, read_symtab, read_u32, read_u64, section_bytes,
    LibElf, LibSection, LibSym, LibSymTab,
};
use crate::demangle::demangle_itanium;
use crate::{Json, Result};

// ------------------------------------------------------------- limits

const MAX_INPUT_BYTES: u64 = 1 << 30;
const MAX_TYPE_NAME_BYTES: usize = 4096;
const MAX_BASES: usize = 4096;
const MAX_SLOTS_PER_VTABLE: usize = 4096;
const MAX_CLASSES: usize = 200_000;
const MAX_VTABLES: usize = 200_000;
const SUMMARY_CLASSES: usize = 64;
const SUMMARY_VTABLES: usize = 32;
const SUMMARY_SLOTS: usize = 32;
const DEFAULT_SLOT_LIMIT: u64 = 64;
const MAX_SLOT_LIMIT: u64 = 4096;
const MAX_CLASS_LIMIT: u64 = 8192;
const CANCEL_CHECK_WORDS: u64 = 1 << 18;
/// The longest run of null entries a vtable may hold inside itself.
const MAX_NULL_RUN: usize = 64;
/// The longest abi tag a mangled symbol may carry.
const MAX_ABI_TAG_BYTES: usize = 64;

// ------------------------------------------------------------- constants

/// The three runtime classes that describe a type descriptor's kind. The
/// descriptor's own vptr points at the vtable of one of them, so the symbol
/// behind that pointer names the kind exactly.
const RUNTIME_VTABLES: &[(&str, TiKind)] = &[
    ("_ZTVN10__cxxabiv117__class_type_infoE", TiKind::Class),
    ("_ZTVN10__cxxabiv120__si_class_type_infoE", TiKind::Si),
    ("_ZTVN10__cxxabiv121__vmi_class_type_infoE", TiKind::Vmi),
];

/// The vptr of a type descriptor holds the address point of the runtime
/// vtable, which is the vtable base plus sixteen bytes.
const RUNTIME_VTABLE_ADDEND: i64 = 16;

/// `R_X86_64_64` and `R_AARCH64_ABS64`: an absolute pointer to a symbol.
const REL_ABS64: &[u32] = &[1, 257];
/// `R_X86_64_RELATIVE` and `R_AARCH64_RELATIVE`: a pointer into this image.
const REL_RELATIVE: &[u32] = &[8, 1027];

const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const SHT_NOBITS: u32 = 8;
const SHT_SYMTAB: u32 = 2;
const SHT_DYNSYM: u32 = 11;
const STT_FUNC: u8 = 2;

/// The largest offset-to-top a vtable header may carry.
const MAX_OFFSET_TO_TOP: i64 = 1 << 20;

// ------------------------------------------------------------- model

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TiKind {
    Class,
    Si,
    Vmi,
}

impl TiKind {
    fn label(self) -> &'static str {
        match self {
            TiKind::Class => "class",
            TiKind::Si => "si",
            TiKind::Vmi => "vmi",
        }
    }
}

/// One word of the image after the relocations that cover it are applied.
enum Word {
    /// A known value.
    Value(u64),
    /// A pointer to a symbol this image imports; the name is the import and
    /// the flag says whether the imported symbol is a function. A vtable slot
    /// points at a function, so an imported object is not a slot.
    Import(String, bool),
    /// A word covered by a relocation this reader does not model.
    Other,
}

struct RelocAt {
    rtype: u32,
    sym: u32,
    addend: i64,
    tab: usize,
}

struct Image<'a> {
    data: &'a [u8],
    elf: LibElf<'a>,
    symtabs: Vec<(u32, LibSymTab)>,
    reloc_by_addr: HashMap<u64, RelocAt>,
    /// Function symbols by their address, for slot naming.
    code_symbols: HashMap<u64, String>,
    /// The runtime vtable symbols this image defines itself, by kind.
    runtime_vtables: BTreeMap<TiKind, u64>,
}

struct Descriptor {
    addr: u64,
    kind: TiKind,
    raw_name: String,
    name: String,
    vmi_flags: u32,
    bases: Vec<BaseRef>,
    source: &'static str,
    size: u64,
}

struct BaseRef {
    /// The address of the base's own type descriptor, zero when it is not
    /// one this image holds.
    addr: u64,
    offset: i64,
    is_virtual: bool,
    is_public: bool,
}

struct VTable {
    /// The address of the offset-to-top word.
    base: u64,
    /// The address of the type-descriptor pointer word in the header.
    typeinfo_at: u64,
    /// The address of the descriptor the header names.
    typeinfo: u64,
    /// The address point, the first virtual function pointer.
    api: u64,
    offset_to_top: i64,
    slots: Vec<Slot>,
}

struct Slot {
    index: usize,
    /// The byte offset of the slot from the vtable base.
    offset: u64,
    target: u64,
    name: Option<String>,
    source: &'static str,
    pure: bool,
    deleted: bool,
    import: bool,
}

// ------------------------------------------------------------- image

impl<'a> Image<'a> {
    fn load(data: &'a [u8]) -> Result<Image<'a>> {
        let elf = parse_lib_elf(data)?;
        let mut symtabs: Vec<(u32, LibSymTab)> = Vec::new();
        for (index, section) in elf.sections.iter().enumerate() {
            if section.sec_type != SHT_SYMTAB && section.sec_type != SHT_DYNSYM {
                continue;
            }
            if let Some(tab) = read_symtab(data, section, &elf.sections) {
                symtabs.push((index as u32, tab));
            }
        }
        let relocs = collect_relocs(data, &elf.sections, &symtabs);
        let mut reloc_by_addr: HashMap<u64, RelocAt> = HashMap::new();
        for list in relocs.values() {
            for reloc in list {
                reloc_by_addr.insert(
                    reloc.offset,
                    RelocAt {
                        rtype: reloc.rtype,
                        sym: reloc.sym,
                        addend: reloc.addend,
                        tab: reloc.tab,
                    },
                );
            }
        }
        let mut code_symbols: HashMap<u64, String> = HashMap::new();
        let mut runtime_vtables: BTreeMap<TiKind, u64> = BTreeMap::new();
        for (_, tab) in &symtabs {
            for sym in &tab.syms {
                if sym.shndx == 0 {
                    continue;
                }
                let Some(name) = tab.sym_name(sym) else { continue };
                if let Some((_, kind)) = RUNTIME_VTABLES.iter().find(|(symbol, _)| *symbol == name) {
                    runtime_vtables.entry(*kind).or_insert(sym.value);
                }
                if sym.info & 0xf == STT_FUNC {
                    code_symbols.entry(sym.value).or_insert(name);
                }
            }
        }
        Ok(Image {
            data,
            elf,
            symtabs,
            reloc_by_addr,
            code_symbols,
            runtime_vtables,
        })
    }

    /// The allocated section that holds an address.
    fn section_for(&self, addr: u64) -> Option<&LibSection> {
        self.elf.sections.iter().find(|section| {
            section.sec_type != SHT_NOBITS
                && section.flags & SHF_ALLOC != 0
                && addr >= section.addr
                && addr - section.addr < section.size
        })
    }

    fn is_code_address(&self, addr: u64) -> bool {
        self.elf.sections.iter().any(|section| {
            section.sec_type != SHT_NOBITS
                && section.flags & SHF_ALLOC != 0
                && section.flags & SHF_EXECINSTR != 0
                && addr >= section.addr
                && addr - section.addr < section.size
        })
    }

    /// The raw bytes of an address, without applying relocations.
    fn raw_bytes(&self, addr: u64, len: usize) -> Option<&'a [u8]> {
        let section = self.section_for(addr)?;
        let start = section.offset.checked_add(addr - section.addr)? as usize;
        let end = start.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        Some(&self.data[start..end])
    }

    fn raw_word(&self, addr: u64) -> Option<u64> {
        let bytes = self.raw_bytes(addr, 8)?;
        Some(read_u64(bytes, 0))
    }

    fn raw_u32(&self, addr: u64) -> Option<u32> {
        let bytes = self.raw_bytes(addr, 4)?;
        Some(read_u32(bytes, 0))
    }

    /// The NUL-terminated string at an address, read from its own section.
    fn raw_cstr(&self, addr: u64) -> Option<&'a [u8]> {
        let section = self.section_for(addr)?;
        let start = (section.offset + (addr - section.addr)) as usize;
        let end = ((section.offset + section.size) as usize).min(self.data.len());
        if start >= end {
            return None;
        }
        let slice = &self.data[start..end];
        let len = slice.iter().position(|byte| *byte == 0).unwrap_or(slice.len());
        let text = &slice[..len];
        if text.is_empty() || text.len() > MAX_TYPE_NAME_BYTES {
            return None;
        }
        Some(text)
    }

    fn symbol(&self, tab: usize, sym: u32) -> Option<&LibSym> {
        self.symtabs.get(tab)?.1.syms.get(sym as usize)
    }

    fn symbol_name(&self, tab: usize, sym: u32) -> Option<String> {
        let symbol = self.symbol(tab, sym)?;
        self.symtabs.get(tab)?.1.sym_name(symbol)
    }

    /// The value of a defined symbol, none when it is an import.
    fn symbol_value(&self, tab: usize, sym: u32) -> Option<u64> {
        let symbol = self.symbol(tab, sym)?;
        if symbol.shndx == 0 {
            return None;
        }
        Some(symbol.value)
    }

    /// Whether a symbol names a function. The symbol type tells a function
    /// pointer from a pointer to data.
    fn symbol_is_function(&self, tab: usize, sym: u32) -> bool {
        self.symbol(tab, sym)
            .is_some_and(|symbol| symbol.info & 0xf == STT_FUNC)
    }

    /// One word with the relocations that cover it applied.
    fn fixed_word(&self, addr: u64) -> Word {
        if let Some(reloc) = self.reloc_by_addr.get(&addr) {
            if REL_RELATIVE.contains(&reloc.rtype) {
                return Word::Value(reloc.addend as u64);
            }
            if REL_ABS64.contains(&reloc.rtype) {
                return match self.symbol_value(reloc.tab, reloc.sym) {
                    Some(value) => Word::Value((value as i64 + reloc.addend) as u64),
                    None => Word::Import(
                        self.symbol_name(reloc.tab, reloc.sym).unwrap_or_default(),
                        self.symbol_is_function(reloc.tab, reloc.sym),
                    ),
                };
            }
            return Word::Other;
        }
        match self.raw_word(addr) {
            Some(value) => Word::Value(value),
            None => Word::Other,
        }
    }

    fn fixed_value(&self, addr: u64) -> Option<u64> {
        match self.fixed_word(addr) {
            Word::Value(value) => Some(value),
            _ => None,
        }
    }

    /// The allocated, non-executable sections that can hold a descriptor or a
    /// vtable.
    fn data_sections(&self) -> Vec<&LibSection> {
        self.elf
            .sections
            .iter()
            .filter(|section| {
                section.sec_type != SHT_NOBITS
                    && section.flags & SHF_ALLOC != 0
                    && section.flags & SHF_EXECINSTR == 0
                    && section.size >= 8
            })
            .collect()
    }

    /// Walks the eight-aligned words of a section. The walk stops when the
    /// callback returns false or the request is cancelled.
    fn for_each_data_word(&self, section: &LibSection, visit: &mut dyn FnMut(u64, u64) -> bool) {
        let bytes = section_bytes(self.data, section);
        let mut offset = ((8 - section.addr % 8) % 8) as usize;
        let mut seen = 0u64;
        while offset + 8 <= bytes.len() {
            if seen % CANCEL_CHECK_WORDS == 0 && io_stop().is_err() {
                return;
            }
            seen += 1;
            let addr = section.addr + offset as u64;
            if !visit(addr, read_u64(bytes, offset)) {
                return;
            }
            offset += 8;
        }
    }
}

// ------------------------------------------------------------- names

/// The Itanium type-name production: a source name, a nested name, a
/// substitution or a local name. The check is a shape test, not a parse.
fn plausible_type_name(text: &[u8]) -> bool {
    if text.len() < 2 || text.len() > 1024 {
        return false;
    }
    match text[0] {
        b'N' => text[text.len() - 1] == b'E',
        b'*' | b'Z' | b'S' | b'I' => text.len() > 2,
        _ if text[0].is_ascii_digit() => {
            let mut index = 0usize;
            let mut length = 0usize;
            while index < text.len() && text[index].is_ascii_digit() {
                length = length * 10 + usize::from(text[index] - b'0');
                if length > 4096 {
                    return false;
                }
                index += 1;
            }
            if length == 0 || index + length > text.len() {
                return false;
            }
            text[index..index + length]
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        }
        _ => false,
    }
}

/// The demangled form of a mangled type name. The name in the image is the
/// bare Itanium name production, so the demangler is handed it with the
/// `_Z` prefix it expects.
fn demangle_type(raw: &str) -> String {
    let candidate = format!("_Z{raw}");
    match demangle_itanium(&candidate) {
        Some(text) if !text.is_empty() => text,
        _ => raw.to_owned(),
    }
}

fn demangle_symbol(raw: &str) -> String {
    match demangle_itanium(raw) {
        Some(text) if !text.is_empty() => text,
        _ => match split_abi_tag(raw) {
            Some((stripped, tag)) => match demangle_itanium(&stripped) {
                Some(text) if !text.is_empty() => with_abi_tag(&text, &tag),
                _ => raw.to_owned(),
            },
            None => raw.to_owned(),
        },
    }
}

/// The mangled symbol without its abi tag, and the tag itself.
///
/// The Itanium abi-tag production is a `B` followed by a source name, so a
/// `B` and a well-formed tag inside a mangled name is an abi tag and
/// nothing else. The demangler this reader uses does not read the tag, so
/// the tag is taken off, the rest is demangled, and the tag is put back.
fn split_abi_tag(symbol: &str) -> Option<(String, String)> {
    let bytes = symbol.as_bytes();
    for at in 1..bytes.len() {
        if bytes[at] != b'B' {
            continue;
        }
        let Some((tag, end)) = read_abi_tag(bytes, at) else { continue };
        let stripped = format!("{}{}", &symbol[..at], &symbol[end..]);
        match demangle_itanium(&stripped) {
            Some(text) if !text.is_empty() => return Some((stripped, tag)),
            _ => continue,
        }
    }
    None
}

/// The text of the abi tag at an offset, and the offset just past it.
fn read_abi_tag(bytes: &[u8], at: usize) -> Option<(String, usize)> {
    let mut cursor = at + 1;
    let mut length = 0usize;
    while let Some(byte) = bytes.get(cursor) {
        if !byte.is_ascii_digit() {
            break;
        }
        length = length.saturating_mul(10).saturating_add((byte - b'0') as usize);
        cursor += 1;
    }
    if cursor == at + 1 || length == 0 || length > MAX_ABI_TAG_BYTES {
        return None;
    }
    let end = cursor.checked_add(length)?;
    if end > bytes.len() {
        return None;
    }
    let text = std::str::from_utf8(&bytes[cursor..end]).ok()?;
    if !text
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        return None;
    }
    Some((text.to_owned(), end))
}

/// A demangled name with its abi tag. The tag follows the unqualified name
/// and comes before the parameter list.
fn with_abi_tag(text: &str, tag: &str) -> String {
    match text.find('(') {
        Some(at) if !text[..at].trim_end().ends_with(['*', '&']) => {
            format!("{}[abi:{tag}]{}", &text[..at], &text[at..])
        }
        _ => format!("{text}[abi:{tag}]"),
    }
}

// ------------------------------------------------------------- descriptors

/// The descriptor addresses the runtime vtable relocations name, with the
/// kind each symbol states. This is the exact anchor: it survives `strip`
/// because the runtime vtable names live in the dynamic symbol table.
fn descriptors_from_relocations(image: &Image<'_>) -> Vec<(u64, TiKind, &'static str)> {
    let mut found: BTreeMap<u64, (TiKind, &'static str)> = BTreeMap::new();
    for (offset, reloc) in &image.reloc_by_addr {
        if !REL_ABS64.contains(&reloc.rtype) || reloc.addend != RUNTIME_VTABLE_ADDEND {
            continue;
        }
        let Some(name) = image.symbol_name(reloc.tab, reloc.sym) else { continue };
        let Some((_, kind)) = RUNTIME_VTABLES.iter().find(|(symbol, _)| *symbol == name) else {
            continue;
        };
        found.entry(*offset).or_insert((*kind, "runtime vtable relocation"));
    }
    found
        .into_iter()
        .map(|(addr, (kind, source))| (addr, kind, source))
        .collect()
}

/// The descriptor addresses whose vptr holds the address point of a runtime
/// vtable this image defines itself. This is the exact anchor for a
/// statically linked image whose symbols still survive.
fn descriptors_from_runtime_addresses(image: &Image<'_>) -> Vec<(u64, TiKind, &'static str)> {
    let mut targets: BTreeMap<u64, TiKind> = BTreeMap::new();
    for (kind, value) in &image.runtime_vtables {
        targets.insert(value + RUNTIME_VTABLE_ADDEND as u64, *kind);
    }
    if targets.is_empty() {
        return Vec::new();
    }
    let mut found: BTreeMap<u64, (TiKind, &'static str)> = BTreeMap::new();
    for section in image.data_sections() {
        let mut visit = |addr: u64, value: u64| {
            if let Some(kind) = targets.get(&value) {
                found.entry(addr).or_insert((*kind, "runtime vtable address"));
            }
            true
        };
        image.for_each_data_word(section, &mut visit);
    }
    found
        .into_iter()
        .map(|(addr, (kind, source))| (addr, kind, source))
        .collect()
}

/// The last resort: a bounded structural scan of the data sections for the
/// descriptor shape. The kind cannot be observed here, so it is inferred and
/// every result is marked as such.
fn descriptors_from_structure(image: &Image<'_>) -> Vec<(u64, TiKind, &'static str)> {
    let mut found: BTreeMap<u64, (TiKind, &'static str)> = BTreeMap::new();
    for section in image.data_sections() {
        let mut visit = |addr: u64, _value: u64| {
            if found.len() >= MAX_CLASSES {
                return false;
            }
            let Some(name_ptr) = image.fixed_value(addr + 8) else { return true };
            let Some(raw) = image.raw_cstr(name_ptr) else { return true };
            if !plausible_type_name(raw) {
                return true;
            }
            let Some(vptr) = image.fixed_value(addr) else { return true };
            if vptr == 0 || image.section_for(vptr).is_none() {
                return true;
            }
            let Some(extra) = image.fixed_value(addr + 16) else { return true };
            let kind = if extra == 0 {
                TiKind::Class
            } else if extra < (1 << 32) {
                TiKind::Vmi
            } else {
                TiKind::Si
            };
            found.entry(addr).or_insert((kind, "structural scan (inferred)"));
            true
        };
        image.for_each_data_word(section, &mut visit);
        if found.len() >= MAX_CLASSES {
            break;
        }
    }
    found
        .into_iter()
        .map(|(addr, (kind, source))| (addr, kind, source))
        .collect()
}

/// Reads one descriptor object at an address.
fn read_descriptor(
    image: &Image<'_>,
    addr: u64,
    kind: TiKind,
    source: &'static str,
) -> Option<Descriptor> {
    let name_ptr = image.fixed_value(addr + 8)?;
    let raw = image.raw_cstr(name_ptr)?;
    let raw_name = String::from_utf8_lossy(raw).into_owned();
    if raw_name.is_empty() || raw_name.len() > MAX_TYPE_NAME_BYTES {
        return None;
    }
    let mut bases = Vec::new();
    let mut vmi_flags = 0u32;
    let size = match kind {
        TiKind::Class => 16,
        TiKind::Si => {
            let base = image.fixed_value(addr + 16)?;
            bases.push(BaseRef {
                addr: base,
                offset: 0,
                is_virtual: false,
                is_public: true,
            });
            24
        }
        TiKind::Vmi => {
            vmi_flags = image.raw_u32(addr + 16)?;
            let count = image.raw_u32(addr + 20)? as usize;
            if count > MAX_BASES {
                return None;
            }
            for index in 0..count {
                let at = addr + 24 + 16 * index as u64;
                let base = image.fixed_value(at)?;
                let offset_flags = image.raw_word(at + 8)? as i64;
                bases.push(BaseRef {
                    addr: base,
                    offset: offset_flags >> 8,
                    is_virtual: offset_flags & 1 != 0,
                    is_public: offset_flags & 2 != 0,
                });
            }
            24 + 16 * count as u64
        }
    };
    Some(Descriptor {
        addr,
        kind,
        name: demangle_type(&raw_name),
        raw_name,
        vmi_flags,
        bases,
        source,
        size,
    })
}

/// Finds every class the image holds. The exact anchors run first; the
/// structural scan runs only when they find nothing at all.
fn recover_descriptors(image: &Image<'_>) -> (Vec<Descriptor>, &'static str) {
    let mut anchors = descriptors_from_relocations(image);
    let mut anchor = "runtime vtable relocation";
    if anchors.is_empty() {
        anchors = descriptors_from_runtime_addresses(image);
        anchor = "runtime vtable address";
    }
    if anchors.is_empty() {
        anchors = descriptors_from_structure(image);
        anchor = "structural scan (inferred)";
    }
    let mut descriptors = Vec::new();
    for (addr, kind, source) in anchors {
        if descriptors.len() >= MAX_CLASSES {
            break;
        }
        if let Some(descriptor) = read_descriptor(image, addr, kind, source) {
            descriptors.push(descriptor);
        }
    }
    (descriptors, anchor)
}

// ------------------------------------------------------------- vtables

/// The number of null entries that start at an address, when a function
/// pointer follows them.
///
/// A null entry is legal inside a vtable: a construction vtable leaves the
/// two destructor positions empty because the object under construction may
/// not be destroyed yet. Such a run is kept when the vtable continues with a
/// function pointer, and ends the vtable when it does not.
fn null_run(image: &Image<'_>, addr: u64) -> Option<usize> {
    let mut run = 0usize;
    loop {
        match image.fixed_word(addr + 8 * run as u64) {
            Word::Value(0) => {}
            Word::Value(target) => {
                return if image.is_code_address(target) { Some(run) } else { None };
            }
            Word::Import(_, true) => return Some(run),
            Word::Import(_, false) | Word::Other => return None,
        }
        run += 1;
        if run >= MAX_NULL_RUN {
            return None;
        }
    }
}

/// Reads the slots of a vtable from its address point.
///
/// A slot holds a function pointer: the address of a function in this image
/// or the import of a function this image resolves at run time. A pointer to
/// data is not a slot, and neither is a null entry that ends the table.
fn read_slots(image: &Image<'_>, api: u64, class_name: &str) -> Vec<Slot> {
    let mut slots = Vec::new();
    let mut index = 0usize;
    while index < MAX_SLOTS_PER_VTABLE {
        let addr = api + 8 * index as u64;
        let target = match image.fixed_word(addr) {
            Word::Value(target) => target,
            Word::Import(name, is_function) => {
                if !is_function {
                    break;
                }
                let pure = name == "__cxa_pure_virtual";
                let deleted = name == "__cxa_deleted_virtual";
                slots.push(Slot {
                    index,
                    offset: 16 + 8 * index as u64,
                    target: 0,
                    name: Some(name),
                    source: "import",
                    pure,
                    deleted,
                    import: true,
                });
                index += 1;
                continue;
            }
            Word::Other => break,
        };
        if target == 0 {
            let Some(run) = null_run(image, addr) else { break };
            for step in 0..run {
                slots.push(Slot {
                    index: index + step,
                    offset: 16 + 8 * (index + step) as u64,
                    target: 0,
                    name: None,
                    source: "null (no entry)",
                    pure: false,
                    deleted: false,
                    import: false,
                });
            }
            index += run;
            continue;
        }
        if !image.is_code_address(target) {
            break;
        }
        let symbol = image.code_symbols.get(&target).cloned();
        let pure = symbol.as_deref() == Some("__cxa_pure_virtual");
        let deleted = symbol.as_deref() == Some("__cxa_deleted_virtual");
        let (name, source) = match &symbol {
            Some(raw) => (Some(demangle_symbol(raw)), "symbol"),
            None => match index {
                0 => (
                    Some(format!("~{class_name}()")),
                    "abi position (complete-object destructor)",
                ),
                1 => (
                    Some(format!("~{class_name}()")),
                    "abi position (deleting destructor)",
                ),
                _ => (None, "unresolved"),
            },
        };
        slots.push(Slot {
            index,
            offset: 16 + 8 * index as u64,
            target,
            name,
            source,
            pure,
            deleted,
            import: false,
        });
        index += 1;
    }
    slots
}

/// Finds the vtables that name a known descriptor. A vtable header is the
/// offset-to-top word followed by the type-descriptor pointer; the address
/// point is the word after it.
fn recover_vtables(image: &Image<'_>, descriptors: &[Descriptor]) -> Vec<VTable> {
    let mut by_addr: HashMap<u64, usize> = HashMap::new();
    for (index, descriptor) in descriptors.iter().enumerate() {
        by_addr.entry(descriptor.addr).or_insert(index);
    }
    let mut found: BTreeMap<u64, VTable> = BTreeMap::new();
    for section in image.data_sections() {
        if found.len() >= MAX_VTABLES {
            break;
        }
        let mut visit = |addr: u64, value: u64| {
            let Some(index) = by_addr.get(&value).copied() else { return true };
            if addr < 8 {
                return true;
            }
            let header = addr - 8;
            if image.reloc_by_addr.contains_key(&header) {
                return true;
            }
            let Some(offset_to_top) = image.raw_word(header) else { return true };
            let signed = offset_to_top as i64;
            if signed > 0 || signed % 8 != 0 || signed <= -MAX_OFFSET_TO_TOP {
                return true;
            }
            let inside = descriptors
                .iter()
                .any(|descriptor| addr >= descriptor.addr && addr < descriptor.addr + descriptor.size);
            if inside {
                return true;
            }
            if found.contains_key(&header) {
                return true;
            }
            let api = addr + 8;
            let class_name = descriptors[index].name.clone();
            found.insert(
                header,
                VTable {
                    base: header,
                    typeinfo_at: addr,
                    typeinfo: value,
                    api,
                    offset_to_top: signed,
                    slots: read_slots(image, api, &class_name),
                },
            );
            true
        };
        image.for_each_data_word(section, &mut visit);
    }
    found.into_values().collect()
}

// ------------------------------------------------------------- report

fn arch_label(machine: u16) -> Option<&'static str> {
    match machine {
        0x3e => Some("x86-64"),
        0xb7 => Some("AArch64"),
        _ => None,
    }
}

fn etype_label(etype: u16) -> String {
    match etype {
        1 => "ET_REL".to_owned(),
        2 => "ET_EXEC".to_owned(),
        3 => "ET_DYN".to_owned(),
        other => format!("type {other:#x}"),
    }
}

fn base_label(base: &BaseRef, names: &HashMap<u64, String>) -> String {
    let name = names.get(&base.addr).cloned().unwrap_or_else(|| {
        if base.addr == 0 {
            "unresolved".to_owned()
        } else {
            format!("external {:#x}", base.addr)
        }
    });
    let mut text = name;
    if base.offset != 0 {
        text.push_str(&format!(" @ {}", base.offset));
    }
    if base.is_virtual {
        text.push_str(" virtual");
    }
    if !base.is_public {
        text.push_str(" non-public");
    }
    text
}

fn slot_line(slot: &Slot) -> String {
    let mut text = format!("slot {} | +{} | {:#x} | ", slot.index, slot.offset, slot.target);
    match &slot.name {
        Some(name) => text.push_str(name),
        None => text.push_str("(no name)"),
    }
    text.push_str(&format!(" | {}", slot.source));
    if slot.pure {
        text.push_str(" | pure");
    }
    if slot.deleted {
        text.push_str(" | deleted");
    }
    if slot.import {
        text.push_str(" | import");
    }
    text
}

/// A class row of the report.
fn class_line(
    descriptor: &Descriptor,
    names: &HashMap<u64, String>,
    derived: usize,
    vtables: usize,
) -> String {
    let bases = descriptor
        .bases
        .iter()
        .map(|base| base_label(base, names))
        .collect::<Vec<String>>()
        .join(", ");
    let bases = if bases.is_empty() { "-".to_owned() } else { bases };
    let flags = match descriptor.kind {
        TiKind::Vmi => format!(" | vmi-flags {:#x}", descriptor.vmi_flags),
        _ => String::new(),
    };
    format!(
        "{} | {} | {:#x} | bases {}{} | derived {} | vtables {}",
        descriptor.name,
        descriptor.kind.label(),
        descriptor.addr,
        bases,
        flags,
        derived,
        vtables,
    )
}

pub(crate) fn report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let class_filter = optional_text(args, "class")?.map(|text| text.to_owned());
    let query = optional_text(args, "query")?.map(|text| text.to_lowercase());
    let detail = match optional_text(args, "detail")?.unwrap_or("summary") {
        "summary" => "summary",
        "complete" => "complete",
        other => return Err(format!("detail must be summary or complete, not {other}")),
    };
    let class_offset = bounded_u64(args, "offset", 0, 0, MAX_CLASS_LIMIT)? as usize;
    let class_limit = bounded_u64(args, "limit", MAX_CLASS_LIMIT, 1, MAX_CLASS_LIMIT)? as usize;
    let slot_offset = bounded_u64(args, "slot_offset", 0, 0, MAX_SLOT_LIMIT)? as usize;
    let slot_limit = bounded_u64(args, "slot_limit", DEFAULT_SLOT_LIMIT, 1, MAX_SLOT_LIMIT)? as usize;

    let (target, target_len, target_digest) = read_limited_bytes(&path, MAX_INPUT_BYTES)?;
    note_account(ReadAccount {
        length: target_len,
        digest: target_digest.clone(),
        examined: target_len,
        complete: true,
        limitations: Vec::new(),
    });
    let image = Image::load(&target)?;
    if image.elf.etype != 2 && image.elf.etype != 3 {
        return Err(format!(
            "the target is {}; match a linked image (ET_EXEC or ET_DYN)",
            etype_label(image.elf.etype)
        ));
    }
    let Some(arch) = arch_label(image.elf.machine) else {
        return Err(format!(
            "the target machine {:#x} is not x86-64 (0x3e) or AArch64 (0xb7)",
            image.elf.machine
        ));
    };

    let (descriptors, anchor) = recover_descriptors(&image);
    let vtables = recover_vtables(&image, &descriptors);

    let mut names: HashMap<u64, String> = HashMap::new();
    for descriptor in &descriptors {
        names.entry(descriptor.addr).or_insert_with(|| descriptor.name.clone());
    }

    // The direct base links and the derived classes.
    let mut derived: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
    let mut base_links = 0usize;
    for descriptor in &descriptors {
        for base in &descriptor.bases {
            base_links += 1;
            derived.entry(base.addr).or_default().push(&descriptor.name);
        }
    }

    // The class selection: by demangled name, by raw mangled name, or by the
    // address of a descriptor or of a vtable.
    let mut selected: Vec<&Descriptor> = Vec::new();
    if let Some(filter) = &class_filter {
        let wanted = filter.trim();
        let address = wanted
            .strip_prefix("0x")
            .and_then(|text| u64::from_str_radix(text, 16).ok());
        for descriptor in &descriptors {
            let by_name = descriptor.name == wanted || descriptor.raw_name == wanted;
            let by_address = address.is_some_and(|value| {
                value == descriptor.addr
                    || vtables
                        .iter()
                        .any(|table| table.base == value || table.api == value)
            });
            if by_name || by_address {
                selected.push(descriptor);
            }
        }
        if selected.is_empty() {
            return Err(format!("no class matches {wanted}"));
        }
    } else {
        selected = descriptors.iter().collect();
    }
    if let Some(needle) = &query {
        selected.retain(|descriptor| {
            descriptor.name.to_lowercase().contains(needle)
                || descriptor.raw_name.to_lowercase().contains(needle)
        });
    }

    let paged: Vec<&Descriptor> = selected.iter().skip(class_offset).take(class_limit).copied().collect();
    let mut limitations: Vec<String> = Vec::new();
    if paged.len() < selected.len().saturating_sub(class_offset) {
        let limitation = format!(
            "offset {class_offset} and limit {class_limit} returned {} of {} matching classes.",
            paged.len(),
            selected.len()
        );
        note_limit(&limitation);
        limitations.push(limitation);
    }

    let class_count = descriptors.len();
    let kind_count = |kind: TiKind| descriptors.iter().filter(|item| item.kind == kind).count();
    let slot_total: usize = vtables.iter().map(|table| table.slots.len()).sum();

    let mut text = String::new();
    text.push_str(&format!("C++ RTTI class recovery for {}\n", path.display()));
    text.push_str(&format!(
        "Target: ELF64 {arch}, {}, {target_len} bytes, sha256 {target_digest}\n",
        etype_label(image.elf.etype),
    ));
    text.push_str(&format!("RTTI anchor: {anchor}\n"));
    text.push_str(&format!(
        "Classes: {class_count} (class {}, si {}, vmi {})\n",
        kind_count(TiKind::Class),
        kind_count(TiKind::Si),
        kind_count(TiKind::Vmi),
    ));
    text.push_str(&format!(
        "Vtables: {}, slots: {slot_total}, direct base links: {base_links}\n",
        vtables.len(),
    ));
    text.push_str(&format!("Matching classes: {} of {class_count}\n", selected.len()));

    if class_count == 0 {
        text.push_str("No C++ class type information was found in this image.\n");
        text.push_str(
            "The image carries no Itanium RTTI descriptor: either it holds no C++ class with a \
             virtual function, or the runtime type information was not linked into it.\n",
        );
        return Ok(text);
    }

    text.push_str("Classes:\n");
    let listed_classes: Vec<&Descriptor> = if detail == "summary" && paged.len() > SUMMARY_CLASSES {
        let limitation = format!(
            "summary detail returns the first {SUMMARY_CLASSES} of {} matching classes.",
            paged.len()
        );
        note_limit(&limitation);
        limitations.push(limitation);
        paged[..SUMMARY_CLASSES].to_vec()
    } else {
        paged.clone()
    };
    for descriptor in &listed_classes {
        let derived_count = derived.get(&descriptor.addr).map(|list| list.len()).unwrap_or(0);
        let vtable_count = vtables
            .iter()
            .filter(|table| table.typeinfo == descriptor.addr)
            .count();
        text.push_str(&format!(
            "  {}\n",
            class_line(descriptor, &names, derived_count, vtable_count)
        ));
    }

    text.push_str("Hierarchy (base -> derived):\n");
    let mut bases_sorted: Vec<(String, &Vec<&str>)> = derived
        .iter()
        .map(|(addr, list)| {
            let name = names
                .get(addr)
                .cloned()
                .unwrap_or_else(|| format!("external {addr:#x}"));
            (name, list)
        })
        .collect();
    bases_sorted.sort_by(|left, right| left.0.cmp(&right.0));
    if bases_sorted.is_empty() {
        text.push_str("  (no base links)\n");
    }
    for (base_name, list) in bases_sorted {
        let mut derived_names: Vec<String> = list.iter().map(|name| (*name).to_owned()).collect();
        derived_names.sort();
        text.push_str(&format!("  {} -> {}\n", base_name, derived_names.join(", ")));
    }

    text.push_str("Vtables:\n");
    let listed_vtables: Vec<&VTable> = if detail == "summary" && vtables.len() > SUMMARY_VTABLES {
        let limitation = format!(
            "summary detail returns the first {SUMMARY_VTABLES} of {} vtables.",
            vtables.len()
        );
        note_limit(&limitation);
        limitations.push(limitation);
        vtables[..SUMMARY_VTABLES].iter().collect()
    } else {
        vtables.iter().collect()
    };
    for table in &listed_vtables {
        let owner = names
            .get(&table.typeinfo)
            .cloned()
            .unwrap_or_else(|| format!("external {:#x}", table.typeinfo));
        text.push_str(&format!(
            "  {} | vtable {:#x} | api {:#x} | typeinfo {:#x} | offset-to-top {} | slots {}\n",
            owner,
            table.base,
            table.api,
            table.typeinfo_at,
            table.offset_to_top,
            table.slots.len(),
        ));
        let shown: Vec<&Slot> = table
            .slots
            .iter()
            .skip(slot_offset)
            .take(if detail == "summary" {
                slot_limit.min(SUMMARY_SLOTS as usize)
            } else {
                slot_limit
            })
            .collect();
        for slot in shown {
            text.push_str(&format!("    {}\n", slot_line(slot)));
        }
    }

    text.push_str(
        "A class name is read from the type descriptor and demangled. A slot name comes from \
         the symbol at the slot target when the image names one; the two destructor positions \
         are labelled from their ABI position when no symbol survives, and every other unnamed \
         slot is reported without a name. A null entry is a slot the vtable holds without a \
         function, which is what a construction vtable leaves in the two destructor positions \
         while the object under construction may not be destroyed yet.\n",
    );
    text.push_str(
        "A vtable whose owner is a class the image only holds as a base subobject is the \
         construction vtable the compiler emits for that subobject.\n",
    );
    text.push_str(
        "Scope: the Itanium C++ ABI on ELF64 (x86-64 and AArch64). Mach-O and PE layouts are \
         not read.\n",
    );
    if !limitations.is_empty() {
        text.push_str("Limitations:\n");
        for limitation in &limitations {
            text.push_str(&format!("  {limitation}\n"));
        }
    }
    Ok(text)
}
