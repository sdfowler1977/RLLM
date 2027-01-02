//! ELF note name, type, and description.
//! An empty name is "(empty)".
//! Type and size are decimal. Zero values are still printed.
//! The GNU note types this module knows are decoded; every other type still
//! reports its name, type, and description size and states that the note was
//! not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// GNU note type NT_GNU_ABI_TAG.
const NOTE_ABI_TAG: u32 = 1;
/// GNU note type NT_GNU_BUILD_ID.
const NOTE_BUILD_ID: u32 = 3;
/// GNU note type NT_GNU_PROPERTY_TYPE_0.
const NOTE_PROPERTY: u32 = 5;

/// GNU property type GNU_PROPERTY_STACK_SIZE.
const PROPERTY_STACK_SIZE: u32 = 0x0000_0001;
/// GNU property types GNU_PROPERTY_X86_ISA_1_USED,
/// GNU_PROPERTY_AARCH64_FEATURE_1_AND, and GNU_PROPERTY_X86_FEATURE_1_AND.
/// The last two share the 0xc0000000 range and are told apart by the ELF
/// machine, exactly as the reference decoders do.
const PROPERTY_X86_ISA_1_USED: u32 = 0xc000_0001;
const PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
const PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
/// Start of the GNU property processor-specific range.
const PROPERTY_PROCESSOR_SPECIFIC: u32 = 0x6000_0000;

/// ELF machine EM_386 and EM_X86_64.
const EM_386: u16 = 3;
const EM_X86_64: u16 = 62;

/// Names for the OS/ABI values of an NT_GNU_ABI_TAG note.
fn operating_system(abi: u32) -> &'static str {
    match abi {
        0 => "SysV",
        1 => "HP-UX",
        2 => "NetBSD",
        3 => "Linux",
        4 => "Hurd",
        5 => "Masix",
        6 => "Solaris",
        7 => "AIX",
        8 => "IRIX",
        9 => "FreeBSD",
        10 => "Tru64",
        11 => "Novell Modesto",
        12 => "OpenBSD",
        13 => "OpenVMS",
        14 => "NonStop Kernel",
        15 => "AROS",
        16 => "Fenix OS",
        64 => "ARM",
        97 => "CloudABI",
        255 => "Standalone",
        _ => "",
    }
}

/// Name of the note type, or an empty string when the type is not known here.
fn note_type_name(kind: u32) -> &'static str {
    match kind {
        0 => "NT_NULL",
        NOTE_ABI_TAG => "NT_GNU_ABI_TAG",
        2 => "NT_GNU_VERSION",
        0x6ff6_6b78 => "NT_GNU_HASH",
        0x6ff6_6b79 => "NT_GNU_GOLD_VERSION",
        NOTE_BUILD_ID => "NT_GNU_BUILD_ID",
        NOTE_PROPERTY => "NT_GNU_PROPERTY_TYPE_0",
        _ => "",
    }
}

/// Report an ELF note name, type, and description size, decoding the descriptor
/// when the note type is known here.
/// `kind` is the note type. `size` is the declared description length in bytes.
/// `machine` is the ELF header e_machine field. `descriptor` holds the note
/// description bytes that were captured, which can be shorter than `size` when
/// the capture stopped inside the note.
pub fn elf_note(name: &str, kind: u32, size: u32, machine: u16, descriptor: &[u8]) -> String {
    let label = if name.is_empty() { "(empty)" } else { name };
    let known = note_type_name(kind);
    let identity = format!("ELF note name {label} type {kind} description {size} bytes.");
    let named = if known.is_empty() { String::new() } else { format!(" Note type {known}.") };
    match kind {
        NOTE_BUILD_ID => format!("{identity}{named} GNU build id {} ({} bytes).", hex(descriptor), descriptor.len()),
        NOTE_PROPERTY => format!("{identity}{named}{}", property_report(size, machine, descriptor)),
        NOTE_ABI_TAG => format!("{identity}{named}{}", abi_tag_report(descriptor)),
        _ => format!("{identity}{named} The note was not decoded."),
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

/// Decode the GNU property array of an NT_GNU_PROPERTY_TYPE_0 note.
/// Every entry is an 8-byte header (pr_type, pr_datasz) followed by pr_datasz
/// data bytes, and every entry starts on an 8-byte boundary.
fn property_report(size: u32, machine: u16, descriptor: &[u8]) -> String {
    let mut out = String::from(" GNU property note.");
    let is_x86 = machine == EM_386 || machine == EM_X86_64;
    let mut at = 0usize;
    let mut index = 0usize;
    loop {
        let remaining = descriptor.len().saturating_sub(at);
        if remaining == 0 {
            break;
        }
        if remaining < 8 {
            out.push_str(&format!(" The property array ends inside an entry header with {remaining} byte(s) left after {index} decoded propert(ies)."));
            return out;
        }
        let pr_type = word(descriptor, at);
        let pr_datasz = usize::try_from(word(descriptor, at + 4)).unwrap_or(usize::MAX);
        let data_at = at + 8;
        let captured = descriptor.len().saturating_sub(data_at);
        if pr_datasz > captured {
            out.push_str(&format!(" The property array ends inside property {} data with {captured} of {pr_datasz} byte(s) captured after {index} decoded propert(ies).", index + 1));
            return out;
        }
        index += 1;
        let data = &descriptor[data_at..data_at + pr_datasz];
        let named = property_name(pr_type, is_x86);
        out.push_str(&format!(" Property {index}: pr_type 0x{pr_type:08x}{named} pr_datasz {pr_datasz} pr_data {}.", hex(data)));
        out.push_str(&property_meaning(pr_type, pr_datasz, data, is_x86));
        at += 8 + ((pr_datasz + 7) & !7);
        if at >= descriptor.len() {
            break;
        }
    }
    if usize::try_from(size).unwrap_or(usize::MAX) > descriptor.len() {
        out.push_str(&format!(" {} of the {size} declared descriptor bytes were captured.", descriptor.len()));
    }
    out.push_str(&format!(" {index} propert(ies) decoded."));
    out
}

fn property_name(pr_type: u32, is_x86: bool) -> String {
    let name = match pr_type {
        PROPERTY_STACK_SIZE => " GNU_PROPERTY_STACK_SIZE",
        PROPERTY_X86_ISA_1_USED => " GNU_PROPERTY_X86_ISA_1_USED",
        PROPERTY_AARCH64_FEATURE_1_AND if !is_x86 => " GNU_PROPERTY_AARCH64_FEATURE_1_AND",
        PROPERTY_X86_FEATURE_1_AND if is_x86 => " GNU_PROPERTY_X86_FEATURE_1_AND",
        _ => "",
    };
    name.to_owned()
}

/// Human-readable meaning of a decoded property, or an empty string when the
/// property carries no meaning known here.
fn property_meaning(pr_type: u32, pr_datasz: usize, data: &[u8], is_x86: bool) -> String {
    let value = match pr_datasz {
        4 => Some(u64::from(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))),
        8 => Some(u64::from_le_bytes([data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]])),
        _ => None,
    };
    let set = |mask: u64| value.is_some_and(|held| held & mask != 0);
    match pr_type {
        PROPERTY_STACK_SIZE => match value {
            Some(number) => format!(" Stack size {number} bytes."),
            None => format!(" Size {pr_datasz} is not a 4 or 8 byte stack size value."),
        },
        PROPERTY_AARCH64_FEATURE_1_AND if !is_x86 => features(
            set(1), "BT0 (branch targeting)",
            set(2), "BT1 (pointer authentication)",
        ),
        PROPERTY_X86_FEATURE_1_AND if is_x86 => features(
            set(1), "IBT (indirect branch tracking)",
            set(2), "SHSTK (shadow call stack)",
        ),
        PROPERTY_X86_ISA_1_USED => format!(
            " x86 ISA usage mask 0x{:x} with {} ISA bit(s) set.",
            value.unwrap_or(0),
            (0..64u32).filter(|shift| set(1u64 << shift)).count()
        ),
        _ if pr_type & 0xf000_0000 == PROPERTY_PROCESSOR_SPECIFIC => {
            " Processor-specific property range 0x60000000-0x6fffffff.".into()
        }
        _ => " The property type is not decoded here.".into(),
    }
}

fn features(first: bool, first_label: &str, second: bool, second_label: &str) -> String {
    let mut named: Vec<&str> = Vec::new();
    if first {
        named.push(first_label);
    }
    if second {
        named.push(second_label);
    }
    if named.is_empty() {
        return " No declared feature bits are set.".into();
    }
    format!(" Features: {}.", named.join(", "))
}

/// Decode the four-word descriptor of an NT_GNU_ABI_TAG note.
fn abi_tag_report(descriptor: &[u8]) -> String {
    if descriptor.len() < 16 {
        return format!(" The ABI tag descriptor is {} byte(s), short of the 16 bytes it declares.", descriptor.len());
    }
    let abi = word(descriptor, 0);
    let major = word(descriptor, 4);
    let minor = word(descriptor, 8);
    let subminor = word(descriptor, 12);
    let system = operating_system(abi);
    let named = if system.is_empty() { String::new() } else { format!(" {system}") };
    format!(" ABI tag os_abi {abi}{named} kernel {major}.{minor}.{subminor}.")
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}