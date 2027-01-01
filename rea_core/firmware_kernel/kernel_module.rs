//! Linux kernel-module metadata, matching the original ET_REL reader.
//! gzip, xz, and zstd whole-file containers are decoded with the built-in
//! codecs before the ET_REL reader inspects the module image.
use crate::Json::{self, Arr, Null};

use super::{elf_info, hex_bytes, jbool, jnum, jobj, jstr, latin1, optional_u64, range, read_bounded, read_u16, read_u32, read_u64, required_text, sha256_hex, strict_keys, ElfInfo, ElfSection, FILE_MAX_BYTES};

const VERSION_ENTRY_BYTES: usize = 64;
const RAW_LIMIT: usize = 4096;
const SECTION_NAME_LIMIT: usize = 256;
pub(super) const SIGNATURE_INFO_BYTES: usize = 12;
const SIGNATURE_MAGIC: &[u8] = b"~Module signature appended~\n";

pub(super) fn inspect(args: &Json) -> Result<Json, String> {
    strict_keys(args, &["path", "max_file_bytes", "max_entries", "max_modinfo_key_bytes", "max_modinfo_value_bytes"])?;
    let path = required_text(args, "path")?;
    let max_file = optional_u64(args, "max_file_bytes", 64 * 1024 * 1024, 64, FILE_MAX_BYTES)?;
    let max_entries = optional_u64(args, "max_entries", 8192, 1, 65536)? as usize;
    let max_key = optional_u64(args, "max_modinfo_key_bytes", 256, 1, FILE_MAX_BYTES)? as usize;
    let max_value = optional_u64(args, "max_modinfo_value_bytes", 4096, 1, FILE_MAX_BYTES)? as usize;
    let bytes = read_bounded(&path, max_file)?;
    let digest = sha256_hex(&bytes);
    let parameters = jobj(vec![
        ("path", jstr(&path)),
        ("max_file_bytes", jnum(max_file)),
        ("max_entries", jnum(max_entries as u64)),
        ("max_modinfo_key_bytes", jnum(max_key as u64)),
        ("max_modinfo_value_bytes", jnum(max_value as u64)),
    ]);
    let artifact = jobj(vec![
        ("path", jstr(&path)),
        ("sha256", jstr(&digest)),
        ("bytes", jnum(bytes.len() as u64)),
    ]);
    let input = Input { max_entries, max_key, max_value };
    let codec = compression_codec(&bytes);
    let (image, report, decoded) = match codec {
        Some(codec) => match decode_container(&bytes, codec, max_file as usize) {
            Ok(decoded_bytes) => {
                let compression = jobj(vec![
                    ("codec", jstr(codec)),
                    ("status", jstr("decoded")),
                    ("encoded_bytes", jnum(bytes.len() as u64)),
                    ("decoded_bytes", jnum(decoded_bytes.len() as u64)),
                    ("decoded_sha256", jstr(sha256_hex(&decoded_bytes))),
                ]);
                let report = inspect_image(&decoded_bytes, artifact, &input, compression, Some(codec))?;
                (decoded_bytes, report, true)
            }
            Err(reason) => (Vec::new(), unsupported_compression(artifact, codec, reason), false),
        },
        None => {
            let report = inspect_image(&bytes, artifact, &input, Null, None)?;
            (bytes, report, false)
        }
    };
    let applicability = report.get("applicability").and_then(|value| value.text()).unwrap_or("");
    let machine = report.get("machine").ok().and_then(json_u64);
    let class = image.get(4).copied().unwrap_or(1);
    let architecture = machine.and_then(|machine| architecture_name(class, machine));
    let format = if applicability == "unsupported" { "file" } else { "elf" };
    let limitations = string_list(report.get("limitations").unwrap_or(&Arr(Vec::new())));
    let mut locations = vec![jobj(vec![("kind", jstr("artifact-path")), ("path", jstr(&path))])];
    if !decoded {
        for item in ranges_of(&report) {
            locations.push(item);
        }
    }
    Ok(provider_evidence(
        "inspect_kernel_module",
        &path,
        &digest,
        format,
        architecture,
        "rea-kernel-module",
        "REA kernel module parser",
        parameters,
        report,
        limitations,
        locations,
    ))
}

struct Input {
    max_entries: usize,
    max_key: usize,
    max_value: usize,
}

struct Sec {
    name: Option<String>,
    kind: u32,
    flags: u64,
    offset: u64,
    size: u64,
}

fn compression_codec(bytes: &[u8]) -> Option<&'static str> {
    for (codec, magic) in [
        ("gzip", &[0x1f, 0x8b][..]),
        ("xz", &[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00][..]),
        ("zstd", &[0x28, 0xb5, 0x2f, 0xfd][..]),
    ] {
        if bytes.starts_with(magic) {
            return Some(codec);
        }
    }
    None
}

/// Decode a whole-file module container with the codecs this tree already owns.
/// `maximum` is the decoded-byte ceiling taken from the caller's file budget.
fn decode_container(bytes: &[u8], codec: &str, maximum: usize) -> Result<Vec<u8>, String> {
    match codec {
        "gzip" => super::kernel_config::decompress_gzip_stream(bytes, maximum),
        "xz" => crate::artifact_formats::compression::decode_xz(bytes, None, maximum),
        "zstd" => decode_zstd_container(bytes, maximum),
        other => Err(format!("The {other} module container codec is not recognized.")),
    }
}

const ZSTD_WINDOW_MAXIMUM: usize = 128 * 1024 * 1024;

/// Walk the frames of a Zstandard container. A frame that declares a content
/// checksum is verified against its decoded bytes, and a skippable frame is
/// stepped over as RFC 8878 requires. The decoded size is bounded by
/// `maximum` because a module container declares no reliable total size.
fn decode_zstd_container(bytes: &[u8], maximum: usize) -> Result<Vec<u8>, String> {
    if bytes.is_empty() {
        return Err("Zstandard module container is empty".into());
    }
    let budget = crate::zstd_codec::Budget::new(maximum).with_window(ZSTD_WINDOW_MAXIMUM);
    crate::zstd_codec::decode_all(bytes, budget)
        .map_err(|error| format!("Zstandard decompression failed: {error}"))
}

fn inspect_image(bytes: &[u8], artifact: Json, input: &Input, compression: Json, scope: Option<&str>) -> Result<Json, String> {
    if let Some(message) = elf_identification_error(bytes) {
        return Err(message);
    }
    let image = elf_info(bytes).ok_or_else(|| elf_refusal(bytes))?;
    parse_image(bytes, artifact, input, &image, compression, scope)
}

fn elf_identification_error(bytes: &[u8]) -> Option<String> {
    if bytes.len() >= 4 && &bytes[..4] != b"\x7fELF" {
        return Some("not an ELF image".into());
    }
    if bytes.len() < 16 {
        return Some("ELF identification is truncated".into());
    }
    if bytes[4] != 1 && bytes[4] != 2 {
        return Some("unsupported ELF class".into());
    }
    if bytes[5] != 1 && bytes[5] != 2 {
        return Some("unsupported ELF endianness".into());
    }
    if bytes[6] != 1 {
        return Some("unsupported ELF identification version".into());
    }
    let class = if bytes[4] == 2 { 64 } else { 32 };
    let minimum = if class == 64 { 64 } else { 52 };
    if bytes.len() < minimum {
        return Some(format!("truncated ELF header: an ELF{class} header needs {minimum} bytes; the file has {}", bytes.len()));
    }
    None
}

fn elf_refusal(bytes: &[u8]) -> String {
    if bytes.len() >= 4 && &bytes[..4] != b"\x7fELF" {
        return "not an ELF image".into();
    }
    if bytes.len() < 16 {
        return "ELF identification is truncated".into();
    }
    if bytes[4] != 1 && bytes[4] != 2 {
        return "unsupported ELF class".into();
    }
    if bytes[5] != 1 && bytes[5] != 2 {
        return "unsupported ELF endianness".into();
    }
    if bytes[6] != 1 {
        return "unsupported ELF identification version".into();
    }
    let class = if bytes[4] == 2 { 64 } else { 32 };
    let minimum = if class == 64 { 64 } else { 52 };
    if bytes.len() < minimum {
        return format!("truncated ELF header: an ELF{class} header needs {minimum} bytes; the file has {}", bytes.len());
    }
    "ELF section header table is missing or out of bounds".into()
}

fn architecture_name(class: u8, machine: u64) -> Option<&'static str> {
    match (class, machine) {
        (_, 3) => Some("x86"),
        (_, 62) => Some("x86_64"),
        (_, 8) => Some("mips"),
        (1, 20) | (2, 21) => Some("powerpc"),
        (_, 40) => Some("arm"),
        (_, 164) => Some("hexagon"),
        (_, 94) => Some("xtensa"),
        (_, 183) => Some("arm64"),
        (_, 243) => Some("riscv"),
        _ => None,
    }
}

fn base_limitations() -> Vec<String> {
    vec![
        "This workflow does not execute the module, resolve imported symbols, or validate an appended signature.".into(),
        "struct module in .gnu.linkonce.this_module is kernel-version specific and is not decoded.".into(),
        "__ksymtab entry layout is kernel-version specific and is not decoded.".into(),
        "Only classic __versions records are decoded. Their absence does not establish the absence of CONFIG_EXTENDED_MODVERSIONS metadata in __version_ext_names and __version_ext_crcs.".into(),
        "Metadata strings use a byte-preserving Latin1 projection; their original text encoding is unobserved.".into(),
    ]
}

fn container_scope_limitation(codec: &str) -> String {
    format!("The module was decoded from a {codec} container. Reported section ranges and section digests refer to the decoded module image, not to the container file.")
}

fn unsupported_compression(artifact: Json, codec: &str, reason: String) -> Json {
    let mut limitations = base_limitations();
    limitations.push(format!("The {codec} kernel-module container could not be decoded: {reason}"));
    limitations.push("A compressed container is not proof the payload is a kernel module.".into());
    jobj(vec![
        ("artifact", artifact),
        ("format", Null),
        ("byte_order", Null),
        ("machine", Null),
        ("type", Null),
        ("type_name", Null),
        ("applicability", jstr("unsupported")),
        ("compression", jobj(vec![
            ("codec", jstr(codec)),
            ("status", jstr("malformed")),
            ("reason", jstr(&reason)),
        ])),
        ("next_probe", jobj(vec![
            ("operation", jstr("module_container_decode")),
            ("rationale", jstr(format!("{reason}. Supply the uncompressed kernel module, or a {codec} container this reader can decode."))),
        ])),
        ("modinfo", Null),
        ("versions", Null),
        ("this_module", Null),
        ("ksymtab", Null),
        ("init_text", Null),
        ("exit_text", Null),
        ("signature", Null),
        ("coverage", jobj(vec![("status", jstr("unsupported")), ("examined_entries", jnum(0))])),
        ("limitations", strings(limitations)),
    ])
}

fn parse_image(bytes: &[u8], artifact: Json, input: &Input, image: &ElfInfo, compression: Json, scope: Option<&str>) -> Result<Json, String> {
    let facts = jobj(vec![
        ("format", jstr(if image.class == 2 { "elf64" } else { "elf32" })),
        ("byte_order", jstr(if image.little { "little" } else { "big" })),
        ("machine", jnum(image.machine as u64)),
        ("type", jnum(image.kind as u64)),
        ("type_name", jstr(type_name(image.kind))),
    ]);
    if image.kind != 1 {
        let mut limitations = base_limitations();
        limitations.push("Kernel module metadata is defined for ET_REL objects. This ELF type is not applicable, so .modinfo, __versions, and the signature trailer were not examined.".into());
        if let Some(codec) = scope {
            limitations.push(container_scope_limitation(codec));
        }
        let mut fields = vec![
            ("artifact", artifact),
            ("format", facts.get("format")?.clone()),
            ("byte_order", facts.get("byte_order")?.clone()),
            ("machine", facts.get("machine")?.clone()),
            ("type", facts.get("type")?.clone()),
            ("type_name", facts.get("type_name")?.clone()),
            ("applicability", jstr("not_applicable")),
            ("compression", compression),
        ];
        if scope.is_some() {
            fields.push(("module_location_scope", jstr("decompressed-module")));
        }
        fields.push(("next_probe", Null));
        fields.push(("modinfo", Null));
        fields.push(("versions", Null));
        fields.push(("this_module", Null));
        fields.push(("ksymtab", Null));
        fields.push(("init_text", Null));
        fields.push(("exit_text", Null));
        fields.push(("signature", Null));
        fields.push(("coverage", jobj(vec![("status", jstr("not_applicable")), ("examined_entries", jnum(0))])));
        fields.push(("limitations", strings(limitations)));
        return Ok(jobj(fields));
    }
    let name_limitation = name_table_issue(bytes, image)?;
    let names_forced_unknown = name_limitation.as_deref() == Some("ELF section names are unavailable because no section-name string table is declared");
    let sections = admitted_sections(image, bytes.len(), names_forced_unknown);
    let names_complete = name_limitation.is_none() && sections.iter().all(|section| section.name.is_some());
    let mut limitations = base_limitations();
    if let Some(note) = name_limitation.clone() {
        limitations.push(note);
    }
    if let Some(codec) = scope {
        limitations.push(container_scope_limitation(codec));
    }
    let mut examined = 0usize;
    let mut duplicate_sections = false;
    let modinfo_section = first_named(&sections, ".modinfo", &mut limitations, &mut duplicate_sections);
    let (modinfo, modinfo_status, modinfo_bad, modinfo_omitted) = parse_modinfo(bytes, modinfo_section, names_complete, &mut examined, input, &mut limitations)?;
    let versions_section = first_named(&sections, "__versions", &mut limitations, &mut duplicate_sections);
    let (versions, versions_status, versions_bad) = parse_versions(bytes, versions_section, image, names_complete, &mut examined, input.max_entries)?;
    let module_section = first_named(&sections, ".gnu.linkonce.this_module", &mut limitations, &mut duplicate_sections);
    let (module_status, module_location) = presence(module_section, names_complete, bytes.len());
    let ksymtab_named: Vec<&Sec> = sections.iter().filter(|section| section.name.as_deref().is_some_and(|name| name.starts_with("__ksymtab"))).collect();
    let unbacked = ksymtab_named.iter().filter(|section| section.kind == 8 || !declared_in_file(section, bytes.len())).count();
    if unbacked > 0 {
        limitations.push(format!("{unbacked} __ksymtab* section(s) are declared but not file-backed, so their ranges are unknown."));
    }
    let mut ksymtab_sections = Vec::new();
    let mut ksymtab_reason = false;
    for section in ksymtab_named.iter().filter(|section| section.kind != 8 && declared_in_file(section, bytes.len())) {
        let Some(name) = section.name.clone() else { continue };
        let Some(location) = location_of(section) else { continue };
        let fits_name = name.len() <= SECTION_NAME_LIMIT;
        if !fits_name {
            ksymtab_reason = true;
        }
        ksymtab_sections.push(jobj(vec![
            ("name", if fits_name { jstr(name) } else { Null }),
            ("location", location),
            ("compressed", jbool(section.flags & 0x800 != 0)),
            ("reason", if fits_name { Null } else { jstr("ksymtab_name_exceeds_limit") }),
        ]));
    }
    examined += ksymtab_sections.len();
    exceeds(examined, input.max_entries)?;
    if !names_complete {
        limitations.push("Section names are incomplete, so a missing .modinfo, __versions, this_module, __ksymtab, .init.text, or .exit.text section is unknown rather than absent.".into());
    }
    let signature = parse_signature(bytes);
    if modinfo_status == "absent" {
        limitations.push("No .modinfo section was declared.".into());
    }
    if versions_status == "absent" {
        limitations.push("No __versions section was declared.".into());
    }
    limitations.push(signature_limitation(&signature));
    let init_section = first_named(&sections, ".init.text", &mut limitations, &mut duplicate_sections);
    let exit_section = first_named(&sections, ".exit.text", &mut limitations, &mut duplicate_sections);
    let init_text = sized(bytes, init_section, names_complete, &mut limitations, ".init.text");
    let exit_text = sized(bytes, exit_section, names_complete, &mut limitations, ".exit.text");
    let init_unknown_size = json_text(&init_text, "status") == "present" && json_is_null(&init_text, "bytes");
    let exit_unknown_size = json_text(&exit_text, "status") == "present" && json_is_null(&exit_text, "bytes");
    let signature_status = json_text(&signature, "status");
    let partial = !names_complete
        || duplicate_sections
        || unbacked > 0
        || ksymtab_reason
        || section_incomplete(&modinfo_status, modinfo_bad)
        || modinfo_omitted
        || section_incomplete(&versions_status, versions_bad)
        || module_status == "unsupported"
        || (module_status == "present" && matches!(module_location, Null))
        || init_unknown_size
        || exit_unknown_size
        || signature_status == "malformed"
        || signature_status == "unsupported";
    let mut fields = vec![
        ("artifact", artifact),
        ("format", facts.get("format")?.clone()),
        ("byte_order", facts.get("byte_order")?.clone()),
        ("machine", facts.get("machine")?.clone()),
        ("type", facts.get("type")?.clone()),
        ("type_name", facts.get("type_name")?.clone()),
        ("applicability", jstr("applicable")),
        ("compression", compression),
    ];
    if scope.is_some() {
        fields.push(("module_location_scope", jstr("decompressed-module")));
    }
    fields.push(("next_probe", Null));
    fields.push(("modinfo", modinfo));
    fields.push(("versions", versions));
    fields.push(("this_module", jobj(vec![
        ("status", jstr(module_status)),
        ("location", module_location),
        ("layout", jstr("unknown")),
    ])));
    fields.push(("ksymtab", jobj(vec![
        ("status", jstr(if names_complete { "observed" } else { "unknown" })),
        ("sections", Arr(ksymtab_sections)),
    ])));
    fields.push(("init_text", init_text));
    fields.push(("exit_text", exit_text));
    fields.push(("signature", signature));
    fields.push(("coverage", jobj(vec![
        ("status", jstr(if partial { "partial" } else { "complete" })),
        ("examined_entries", jnum(examined as u64)),
    ])));
    fields.push(("limitations", strings(limitations)));
    Ok(jobj(fields))
}

fn type_name(kind: u16) -> &'static str {
    match kind {
        1 => "relocatable",
        2 => "executable",
        3 => "shared",
        4 => "core",
        _ => "unknown",
    }
}

fn name_table_issue(bytes: &[u8], image: &ElfInfo) -> Result<Option<String>, String> {
    let index = if image.class == 2 { read_u16(bytes, 62, image.little) } else { read_u16(bytes, 50, image.little) }
        .ok_or("ELF section name table is not a string table")?;
    if index == 0 {
        if image.sections.len() > 1 {
            return Ok(Some("ELF section names are unavailable because no section-name string table is declared".into()));
        }
        return Ok(None);
    }
    let Some(section) = image.sections.get(index as usize) else {
        return Err("ELF section name table is not a string table".into());
    };
    if section.kind != 3 {
        return Err("ELF section name table is not a string table".into());
    }
    if image.sections.iter().any(|section| !section.name_known) {
        return Ok(Some("ELF section names are incomplete because a name offset is outside its string table".into()));
    }
    Ok(None)
}

fn admitted_sections(image: &ElfInfo, file_len: usize, names_forced_unknown: bool) -> Vec<Sec> {
    let mut out = Vec::new();
    for section in &image.sections {
        let name = if names_forced_unknown || !section.name_known {
            None
        } else {
            Some(section.name.clone())
        };
        let read_only = section.kind == 1
            && declared_in_file_raw(section, file_len)
            && section.flags & 0x800 == 0
            && section.flags & 1 == 0
            && section.flags & 4 == 0
            && section.flags & 2 != 0;
        let blank = name.as_deref().unwrap_or("").is_empty();
        if blank && !read_only {
            continue;
        }
        out.push(Sec { name, kind: section.kind, flags: section.flags, offset: section.offset, size: section.size });
    }
    out
}

fn declared_in_file_raw(section: &ElfSection, file_len: usize) -> bool {
    section.kind != 8 && fits(section.offset, section.size, file_len)
}

fn declared_in_file(section: &Sec, file_len: usize) -> bool {
    section.kind != 8 && fits(section.offset, section.size, file_len)
}

fn fits(offset: u64, size: u64, file_len: usize) -> bool {
    let Ok(file_len) = u64::try_from(file_len) else { return false };
    offset.checked_add(size).is_some_and(|end| end <= file_len)
}

fn location_of(section: &Sec) -> Option<Json> {
    Some(range(usize::try_from(section.offset).ok()?, usize::try_from(section.size).ok()?))
}

fn stored<'a>(bytes: &'a [u8], section: &Sec) -> &'a [u8] {
    let start = section.offset as usize;
    let end = start + section.size as usize;
    &bytes[start..end]
}

fn first_named<'a>(sections: &'a [Sec], name: &str, limitations: &mut Vec<String>, duplicate: &mut bool) -> Option<&'a Sec> {
    let mut found = sections.iter().filter(|section| section.name.as_deref() == Some(name));
    let first = found.next();
    if first.is_some() && found.next().is_some() {
        *duplicate = true;
        limitations.push(format!("Multiple {name} sections are declared; the first is examined."));
    }
    first
}

fn exceeds(examined: usize, max_entries: usize) -> Result<(), String> {
    if examined > max_entries {
        Err(format!("Kernel module entries exceed the {max_entries}-entry budget."))
    } else {
        Ok(())
    }
}

fn parse_modinfo(bytes: &[u8], section: Option<&Sec>, names_complete: bool, examined: &mut usize, input: &Input, limitations: &mut Vec<String>) -> Result<(Json, &'static str, bool, bool), String> {
    let Some(section) = section else {
        let status = if names_complete { "absent" } else { "unknown" };
        return Ok((closed_modinfo(status), status, false, false));
    };
    let location = location_of(section);
    if section.kind == 8 || location.is_none() || !declared_in_file(section, bytes.len()) {
        return Ok((jobj(vec![
            ("status", jstr("malformed")),
            ("location", Null),
            ("sha256", Null),
            ("entries", Arr(Vec::new())),
            ("reason", jstr("modinfo_section_not_file_backed")),
        ]), "malformed", true, false));
    }
    let location = location.unwrap();
    let stored = stored(bytes, section);
    if section.flags & 0x800 != 0 {
        return Ok((jobj(vec![
            ("status", jstr("unsupported")),
            ("location", location),
            ("sha256", jstr(sha256_hex(stored))),
            ("entries", Arr(Vec::new())),
            ("reason", jstr("modinfo_section_compressed")),
        ]), "unsupported", true, false));
    }
    let mut entries = Vec::new();
    let mut largest_key = 0usize;
    let mut largest_value = 0usize;
    let mut at = 0usize;
    while at < stored.len() {
        if stored[at] == 0 {
            at += 1;
            continue;
        }
        let end = stored[at..].iter().position(|byte| *byte == 0).map(|index| at + index);
        let terminated = end.is_some();
        let stop = end.unwrap_or(stored.len());
        let record = &stored[at..stop];
        let raw_end = if terminated { stop + 1 } else { stored.len() };
        let raw = &stored[at..raw_end];
        *examined += 1;
        exceeds(*examined, input.max_entries)?;
        let separator = record.iter().position(|byte| *byte == b'=');
        let mut key = None;
        let mut value = None;
        let mut omitted = Vec::new();
        let mut reason = if terminated { None } else { Some("unterminated_modinfo_entry") };
        if let Some(separator) = separator {
            let key_bytes = &record[..separator];
            let value_bytes = &record[separator + 1..];
            largest_key = largest_key.max(key_bytes.len());
            largest_value = largest_value.max(value_bytes.len());
            if key_bytes.is_empty() {
                reason = reason.or(Some("modinfo_empty_key"));
            }
            if key_bytes.len() > input.max_key {
                omitted.push("key");
            }
            if value_bytes.len() > input.max_value {
                omitted.push("value");
            }
            if !key_bytes.is_empty() && key_bytes.len() <= input.max_key {
                key = Some(latin1(key_bytes));
            }
            if value_bytes.len() <= input.max_value {
                value = Some(latin1(value_bytes));
            }
        } else {
            reason = reason.or(Some("modinfo_missing_separator"));
        }
        let bad = reason.is_some();
        entries.push(jobj(vec![
            ("index", jnum(entries.len() as u64)),
            ("location", range(section.offset as usize + at, raw.len())),
            ("key", key.map(jstr).unwrap_or(Null)),
            ("value", value.map(jstr).unwrap_or(Null)),
            ("raw_sha256", jstr(sha256_hex(raw))),
            ("raw_hex", if raw.len() <= RAW_LIMIT { jstr(hex_bytes(raw)) } else { Null }),
            ("status", jstr(if bad { "malformed" } else { "observed" })),
            ("reason", reason.map(jstr).unwrap_or(Null)),
            ("omitted_fields", Arr(omitted.into_iter().map(jstr).collect())),
        ]));
        if !terminated {
            break;
        }
        at = stop + 1;
    }
    let mut omission_limits = Vec::new();
    for (field, selected, required, default_value) in [
        ("key", input.max_key, largest_key, 256u64),
        ("value", input.max_value, largest_value, 4096u64),
    ] {
        if required > selected {
            omission_limits.push(jobj(vec![
                ("control_kind", jstr("parameter")),
                ("parameter", jstr(format!("max_modinfo_{field}_bytes"))),
                ("effective_value", jnum(selected as u64)),
                ("unit", jstr("bytes")),
                ("minimum", jnum(1)),
                ("maximum", jnum(FILE_MAX_BYTES)),
                ("default_value", jnum(default_value)),
                ("applies_at", jstr("next_call")),
            ]));
            limitations.push(format!(".modinfo {field} text exceeds max_modinfo_{field}_bytes={selected} bytes. Omitted fields keep their source range and digest; omission does not establish malformed syntax. Retry inspect_kernel_module with max_modinfo_{field}_bytes at least {required}; modinfo.omission_limits records the control. Applies on the next call without a REA restart; input, entry and raw-hex budgets do not change."));
        }
    }
    let bad = entries.iter().any(|entry| json_text(entry, "status") != "observed");
    let omitted = !omission_limits.is_empty();
    let mut fields = vec![
        ("status", jstr("present")),
        ("location", location),
        ("sha256", jstr(sha256_hex(stored))),
        ("entries", Arr(entries)),
        ("reason", Null),
    ];
    if !omission_limits.is_empty() {
        fields.push(("omission_limits", Arr(omission_limits)));
    }
    Ok((jobj(fields), "present", bad, omitted))
}

fn closed_modinfo(status: &str) -> Json {
    jobj(vec![
        ("status", jstr(status)),
        ("location", Null),
        ("sha256", Null),
        ("entries", Arr(Vec::new())),
        ("reason", Null),
    ])
}

fn parse_versions(bytes: &[u8], section: Option<&Sec>, image: &ElfInfo, names_complete: bool, examined: &mut usize, max_entries: usize) -> Result<(Json, &'static str, bool), String> {
    let layout = if image.class == 2 { "elf64_unsigned_long_name56" } else { "elf32_unsigned_long_name60" };
    let Some(section) = section else {
        let status = if names_complete { "absent" } else { "unknown" };
        return Ok((version_shell(status, layout, Null, Null, Arr(Vec::new()), None), status, false));
    };
    let location = location_of(section);
    if section.kind == 8 || location.is_none() || !declared_in_file(section, bytes.len()) {
        return Ok((version_shell("malformed", layout, Null, Null, Arr(Vec::new()), Some("versions_section_not_file_backed")), "malformed", true));
    }
    let location = location.unwrap();
    let stored = stored(bytes, section);
    let digest = jstr(sha256_hex(stored));
    if section.flags & 0x800 != 0 {
        return Ok((version_shell("unsupported", layout, location, digest, Arr(Vec::new()), Some("versions_section_compressed")), "unsupported", true));
    }
    if stored.len() % VERSION_ENTRY_BYTES != 0 {
        return Ok((version_shell("malformed", layout, location, digest, Arr(Vec::new()), Some("versions_size_not_multiple")), "malformed", true));
    }
    let name_bytes = if image.class == 2 { 56 } else { 60 };
    let crc_bytes = if image.class == 2 { 8 } else { 4 };
    let count = stored.len() / VERSION_ENTRY_BYTES;
    exceeds(*examined + count, max_entries)?;
    let mut entries = Vec::new();
    for index in 0..count {
        let start = index * VERSION_ENTRY_BYTES;
        let record = &stored[start..start + VERSION_ENTRY_BYTES];
        let crc = if crc_bytes == 8 {
            read_u64(record, 0, image.little).unwrap_or(0)
        } else {
            read_u32(record, 0, image.little).unwrap_or(0) as u64
        };
        let name_field = &record[crc_bytes..crc_bytes + name_bytes];
        let end = name_field.iter().position(|byte| *byte == 0);
        let crc_text = if crc_bytes == 8 { format!("{crc:016x}") } else { format!("{crc:08x}") };
        entries.push(jobj(vec![
            ("index", jnum(index as u64)),
            ("location", range(section.offset as usize + start, VERSION_ENTRY_BYTES)),
            ("crc_hex", jstr(crc_text)),
            ("name", end.map(|end| jstr(latin1(&name_field[..end]))).unwrap_or(Null)),
            ("status", jstr(if end.is_some() { "observed" } else { "malformed" })),
            ("reason", if end.is_some() { Null } else { jstr("version_name_unterminated") }),
        ]));
    }
    *examined += count;
    let bad = entries.iter().any(|entry| json_text(entry, "status") != "observed");
    Ok((version_shell("present", layout, location, digest, Arr(entries), None), "present", bad))
}

fn version_shell(status: &str, layout: &str, location: Json, digest: Json, entries: Json, reason: Option<&str>) -> Json {
    jobj(vec![
        ("status", jstr(status)),
        ("layout", jstr(layout)),
        ("entry_bytes", jnum(VERSION_ENTRY_BYTES as u64)),
        ("location", location),
        ("sha256", digest),
        ("entries", entries),
        ("reason", reason.map(jstr).unwrap_or(Null)),
    ])
}

fn presence(section: Option<&Sec>, names_complete: bool, file_len: usize) -> (&'static str, Json) {
    let Some(section) = section else {
        return (if names_complete { "absent" } else { "unknown" }, Null);
    };
    if section.kind == 8 || !declared_in_file(section, file_len) {
        return ("present", Null);
    }
    let Some(location) = location_of(section) else { return ("present", Null) };
    if section.flags & 0x800 != 0 {
        return ("unsupported", location);
    }
    ("present", location)
}

fn sized(bytes: &[u8], section: Option<&Sec>, names_complete: bool, limitations: &mut Vec<String>, label: &str) -> Json {
    let Some(section) = section else {
        return jobj(vec![
            ("status", jstr(if names_complete { "absent" } else { "unknown" })),
            ("location", Null),
            ("bytes", Null),
            ("compressed", Null),
        ]);
    };
    if section.kind == 8 || !declared_in_file(section, bytes.len()) {
        limitations.push(format!("{label} is declared but not file-backed, so its size is unknown."));
        return jobj(vec![
            ("status", jstr("present")),
            ("location", Null),
            ("bytes", Null),
            ("compressed", Null),
        ]);
    }
    let Some(location) = location_of(section) else {
        limitations.push(format!("{label} is declared but not file-backed, so its size is unknown."));
        return jobj(vec![("status", jstr("present")), ("location", Null), ("bytes", Null), ("compressed", Null)]);
    };
    if section.flags & 0x800 != 0 {
        limitations.push(format!("{label} is stored compressed. The reported size is the file-backed storage size; the decoded size is unknown."));
    }
    jobj(vec![
        ("status", jstr("present")),
        ("location", location),
        ("bytes", jnum(section.size)),
        ("compressed", jbool(section.flags & 0x800 != 0)),
    ])
}

fn parse_signature(bytes: &[u8]) -> Json {
    super::parse_module_signature(bytes)
}

fn signature_limitation(signature: &Json) -> String {
    let magic = std::str::from_utf8(SIGNATURE_MAGIC).unwrap_or("").trim_end_matches('\n');
    match json_text(signature, "status").as_str() {
        "absent" => format!("No '{magic}' trailer was present. That is not proof the module is unsigned in another container."),
        "present" => "PKCS#7 bytes are identified by the module_signature trailer and hashed. Certificate chain, signer, and digest coverage are unobserved.".into(),
        _ => "The appended signature trailer was not accepted as an unvalidated PKCS#7 range.".into(),
    }
}

fn section_incomplete(status: &str, bad_entries: bool) -> bool {
    (status != "present" && status != "absent") || bad_entries
}

fn ranges_of(report: &Json) -> Vec<Json> {
    let mut found = Vec::new();
    let add = |found: &mut Vec<Json>, value: Option<&Json>| {
        if let Some(range) = value {
            if !matches!(range, Null) {
                if let (Some(offset), Some(bytes)) = (json_u64(range.get("offset").unwrap_or(&Null)), json_u64(range.get("bytes").unwrap_or(&Null))) {
                    found.push(jobj(vec![("kind", jstr("file-offset-range")), ("start", jnum(offset)), ("end", jnum(offset + bytes))]));
                }
            }
        }
    };
    if let Ok(modinfo) = report.get("modinfo") {
        add(&mut found, modinfo.get("location").ok());
        if let Ok(Arr(entries)) = modinfo.get("entries") {
            for entry in entries {
                add(&mut found, entry.get("location").ok());
            }
        }
    }
    if let Ok(versions) = report.get("versions") {
        add(&mut found, versions.get("location").ok());
        if let Ok(Arr(entries)) = versions.get("entries") {
            for entry in entries {
                add(&mut found, entry.get("location").ok());
            }
        }
    }
    if let Ok(module) = report.get("this_module") {
        add(&mut found, module.get("location").ok());
    }
    if let Ok(section) = report.get("init_text") {
        add(&mut found, section.get("location").ok());
    }
    if let Ok(section) = report.get("exit_text") {
        add(&mut found, section.get("location").ok());
    }
    if let Ok(ksymtab) = report.get("ksymtab") {
        if let Ok(Arr(sections)) = ksymtab.get("sections") {
            for section in sections {
                add(&mut found, section.get("location").ok());
            }
        }
    }
    if let Ok(signature) = report.get("signature") {
        add(&mut found, signature.get("magic").ok());
        if let Ok(info) = signature.get("info") {
            add(&mut found, info.get("location").ok());
        }
        if let Ok(pkcs7) = signature.get("pkcs7") {
            add(&mut found, pkcs7.get("location").ok());
        }
    }
    found
}

fn json_u64(value: &Json) -> Option<u64> {
    match value {
        crate::Json::Num(text) => text.parse().ok(),
        _ => None,
    }
}

fn json_text(value: &Json, key: &str) -> String {
    value.get(key).ok().and_then(|item| item.text().ok()).unwrap_or("").to_string()
}

fn json_is_null(value: &Json, key: &str) -> bool {
    matches!(value.get(key), Ok(Null))
}

fn string_list(value: &Json) -> Vec<String> {
    match value {
        Arr(items) => items.iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect(),
        _ => Vec::new(),
    }
}

fn strings(items: Vec<String>) -> Json {
    Arr(items.into_iter().map(|item| crate::Json::Str(item)).collect())
}

pub(super) fn provider_evidence(
    operation: &str,
    path: &str,
    digest: &str,
    format: &str,
    architecture: Option<&str>,
    provider_id: &str,
    provider_name: &str,
    parameters: Json,
    result: Json,
    limitations: Vec<String>,
    locations: Vec<Json>,
) -> Json {
    framed_evidence(operation, path, digest, format, architecture, provider_id, provider_name, jstr("1"), "rea.analysis", "observed", parameters, result, limitations, locations)
}

pub(crate) fn framed_evidence(
    operation: &str,
    path: &str,
    digest: &str,
    format: &str,
    architecture: Option<&str>,
    provider_id: &str,
    provider_name: &str,
    provider_version: Json,
    predicate: &str,
    confidence: &str,
    parameters: Json,
    result: Json,
    limitations: Vec<String>,
    locations: Vec<Json>,
) -> Json {
    let identity = jobj(vec![
        ("kind", jstr("file")),
        ("sha256", jstr(digest)),
        ("format", jstr(format)),
        ("architecture", architecture.map(jstr).unwrap_or(Null)),
        ("selection", Null),
    ]);
    let provider = jobj(vec![
        ("id", jstr(provider_id)),
        ("name", jstr(provider_name)),
        ("version", provider_version),
    ]);
    let limitations_json = strings(limitations);
    let name = std::path::Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or("artifact");
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing it here keeps this producer and every verifier of the
    // record on one derivation.
    crate::evidence_bundle::seal_evidence_record(jobj(vec![
        ("evidence_format", jnum(2)),
        ("subject", jobj(vec![("identity", identity), ("name", jstr(name)), ("local_path", jstr(path))])),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", jstr(predicate)),
        ("operation", jstr(operation)),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", result),
        ("confidence", jstr(confidence)),
        ("authority", jstr("shipped-artifact")),
        ("environment", Null),
        ("limitations", limitations_json),
        ("relationship_coverage", Null),
        ("locations", Arr(locations)),
        ("evidence_links", Arr(Vec::new())),
        ("caller_input_path", jstr(path)),
    ]))
}

