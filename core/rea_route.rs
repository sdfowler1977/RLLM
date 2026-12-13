//! Subject routing for the built-in REA core.
//!
//! The route is decided from the subject's own bytes. The file name is a
//! secondary signal and is reported when it disagrees with the bytes. Nothing
//! here executes, decodes or links the subject: the route reads a bounded
//! prefix, the archive directory that names the members, and the ELF section
//! names the image declares. Every statement the route makes is a statement
//! about bytes that were read.
//!
//! The route exists because the core's catalog holds hundreds of operations and
//! one fixed sequence cannot serve every subject family. The route names the
//! cheapest sufficient operation for the family that was observed, marks the
//! operations that need a provider the caller must supply and names the
//! operation that stands in for them, and carries the traps that the family
//! is known to hide.
use super::{obj, s, Result};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// The bytes read from the start of the subject.
const HEAD_BYTES: usize = 64 * 1024;
/// The bytes read from the end of the subject when it is an archive or an image.
const TAIL_BYTES: usize = 256 * 1024;
/// The central-directory bytes read for an archive.
const DIRECTORY_BYTES: usize = 4 * 1024 * 1024;
/// The members named from an archive central directory.
const MEMBER_CAP: usize = 4096;
/// The section headers read from an ELF section header table.
const SECTION_CAP: usize = 4096;

/// Whether an operation runs inside this process or needs a provider the
/// caller must supply. A provider-dependent operation reports no result on a
/// host that does not hold the provider, so the route names the operation that
/// stands in its place.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Provider {
    Process,
    Caller,
}

/// One catalog operation with the exact arguments that select the subject.
pub(super) struct Step {
    pub tool: &'static str,
    pub arguments: String,
    pub note: &'static str,
    pub provider: Provider,
    /// The operation that stands in for this one when the provider is absent.
    pub fallback: Option<&'static str>,
    /// The automatic investigation runs this operation. The route shows every
    /// operation; the automatic sequence keeps to the ones that add a fact the
    /// shared archive inventory does not already carry.
    pub automatic: bool,
}

/// The observed subject and the operations that fit it.
pub(super) struct Subject {
    pub family: &'static str,
    pub observed: Vec<String>,
    pub steps: Vec<Step>,
    pub traps: Vec<String>,
}

impl Subject {
    fn new(family: &'static str) -> Self {
        Subject { family, observed: Vec::new(), steps: Vec::new(), traps: Vec::new() }
    }
    fn note(&mut self, text: String) {
        self.observed.push(text);
    }
}

/// The route for one subject path.
pub(super) fn route(path: &str) -> Result<Subject> {
    let path = path.trim();
    if path.is_empty() || path.len() > 32768 || path.contains('\0') {
        return Err("A subject path is required".into());
    }
    // A remote subject cannot be read here, so the route names the family from the URL
    // alone and says plainly that no byte was observed.
    if let Some(end) = path.find("://") {
        let scheme = path[..end].to_ascii_lowercase();
        if matches!(scheme.as_str(), "http" | "https" | "ftp" | "file") {
            return remote(path, &scheme);
        }
    }
    let file = Path::new(path);
    if !file.is_absolute() {
        return Err("The subject path must be absolute".into());
    }
    let meta = std::fs::metadata(file).map_err(|error| format!("The subject could not be read: {error}"))?;
    if !meta.is_file() {
        return Err("The subject must be a regular file".into());
    }
    let head = read_at(file, 0, HEAD_BYTES)?;
    let name = file.file_name().map(|value| value.to_string_lossy().into_owned()).unwrap_or_default();
    let extension = file.extension().map(|value| value.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let mut subject = Subject::new("Unknown binary");
    subject.note(format!("File size: {} bytes", meta.len()));
    subject.note(format!("First bytes: {}", hex(&head.iter().take(32).copied().collect::<Vec<u8>>())));
    if !name.is_empty() {
        subject.note(format!("File name: {name}"));
    }
    if head.is_empty() {
        subject.note("The subject is empty; no format was established.".into());
        subject.traps.push("An empty subject carries no bytes to observe.".into());
        return Ok(subject);
    }
    // The archive directory is read only when the bytes say the subject is an
    // archive. Every other family is decided from the leading bytes.
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") || head.starts_with(b"PK\x07\x08") {
        return archive(file, meta.len(), path, &extension, subject);
    }
    classify(file, meta.len(), &head, path, &extension, subject)
}

/// The family of a subject named by a URL. No byte is read, so every statement is
/// about the URL itself; the route names no operation because the family of the
/// bytes is unknown until they are fetched.
fn remote(url: &str, scheme: &str) -> Result<Subject> {
    let mut subject = Subject::new("Remote subject");
    subject.note(format!("The subject is named by a {scheme} URL; no byte of it was read."));
    let rest = url.split("://").nth(1).unwrap_or("");
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        subject.note(format!("The URL names no authority; the path it names is {rest}."));
    } else {
        subject.note(format!("Authority: {authority}"));
    }
    subject.traps.push("A URL names a location, not a file; the family of the bytes is unknown until they are fetched.".into());
    subject.traps.push("A fetch can return a different body than an earlier fetch; record the response digest with the evidence.".into());
    subject.traps.push("This route names no operation for a remote subject, because the operation that fits depends on bytes it has not read.".into());
    Ok(subject)
}

/// An Electron asar archive: three little-endian 32-bit sizes and a JSON object header.
fn asar(head: &[u8]) -> bool {
    if head.len() < 16 { return false; }
    let json = u32_order(head, 8, false).unwrap_or(0) as usize;
    json >= 2 && json <= head.len() && head.get(12) == Some(&b'{')
}

/// The family of a subject that is not an archive.
fn classify(
    file: &Path,
    size: u64,
    head: &[u8],
    path: &str,
    extension: &str,
    mut subject: Subject,
) -> Result<Subject> {
    if head.starts_with(b"\x7fELF") {
        return elf(file, size, head, path, subject);
    }
    if head.starts_with(b"MZ") {
        match pe_offset(head) {
            Some(at) => {
                subject.family = "PE image";
                subject.note("DOS MZ signature at byte 0.".into());
                subject.note(format!("PE signature at byte {at}."));
                if head.len() >= at + 24 {
                    // A PE image states its header fields little-endian.
                    let machine = u16_order(head, at + 4, false).unwrap_or(0);
                    let characteristics = u16_order(head, at + 22, false).unwrap_or(0);
                    subject.note(format!("PE machine {machine}, characteristics 0x{characteristics:04x}."));
                }
                if managed_pe(head, at) == Some(true) {
                    subject.family = "Managed .NET assembly";
                    subject.note(
                        "The optional header declares the CLR runtime header, so the image carries managed metadata."
                            .into(),
                    );
                    managed_steps(&mut subject, path);
                    managed_traps(&mut subject);
                } else {
                    pe_steps(&mut subject, path);
                    pe_traps(&mut subject);
                }
                markers(head, &mut subject);
                return Ok(subject);
            }
            None => {
                subject.family = "DOS executable";
                subject.note("DOS MZ signature at byte 0 and no PE signature at the declared offset.".into());
                subject.traps.push(
                    "The MZ signature alone does not establish a PE image; this subject carries no PE header at the offset it declares."
                        .into(),
                );
                subject.steps.push(step(
                    "open_binary",
                    vec![("path", path.to_string())],
                    "bind the subject to the analysis session that holds its evidence",
                    Provider::Process,
                    None,
                    false,
                ));
                return Ok(subject);
            }
        }
    }
    if head.starts_with(b"\xCA\xFE\xBA\xBE") {
        // The same byte signature opens a universal binary and a compiled
        // Java class. The class file states a class file version where the
        // universal binary states its slice count. Both state these fields
        // big-endian, so they are read big-endian.
        let minor = u16_order(head, 4, true).unwrap_or(0);
        let major = u16_order(head, 6, true).unwrap_or(0);
        if minor == 0 && (45..=200).contains(&major) {
            subject.family = "Java class file";
            subject.note(format!(
                "Byte signature ca fe ba be at byte 0; the class file version reads {major}."
            ));
            subject.traps.push(
                "No catalog operation reads a Java class file; the constant pool, the class name and the method bytecode are unknown to this route."
                    .into(),
            );
            subject.traps.push(
                "A class file carries no package identity; the artifact that declared it is a separate subject."
                    .into(),
            );
            return Ok(subject);
        }
        let count = u32_order(head, 4, true).unwrap_or(0);
        subject.family = "Mach-O image";
        subject.note(format!("Byte signature ca fe ba be at byte 0; the slice count field reads {count}."));
        mach_steps(&mut subject, path);
        mach_traps(&mut subject);
        return Ok(subject);
    }
    if head.starts_with(b"\xCF\xFA\xED\xFE")
        || head.starts_with(b"\xCE\xFA\xED\xFE")
        || head.starts_with(b"\xFE\xED\xFA\xCF")
        || head.starts_with(b"\xFE\xED\xFA\xCE")
    {
        subject.family = "Mach-O image";
        subject.note("Mach-O byte signature at byte 0.".into());
        mach_steps(&mut subject, path);
        mach_traps(&mut subject);
        return Ok(subject);
    }
    if head.starts_with(b"dex\n") {
        subject.family = "Android bytecode";
        subject.note("DEX signature 64 65 78 0a at byte 0.".into());
        subject.traps.push(
            "A code member that was separated from its package carries no manifest, no resource table and no package identity.".into(),
        );
        subject.traps.push(
            "No catalog operation reads a DEX file on its own; the package that declares it is the subject that carries the names."
                .into(),
        );
        subject.steps.push(step(
            "open_binary",
            vec![("path", path.to_string())],
            "bind the subject to the analysis session that holds its evidence",
            Provider::Process,
            None,
            false,
        ));
        return Ok(subject);
    }
    if head.starts_with(b"\0asm") {
        subject.family = "WebAssembly module";
        subject.note("WebAssembly signature 00 61 73 6d at byte 0.".into());
        if head.len() >= 8 {
            let version = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
            subject.note(format!("WebAssembly module version {version}."));
        }
        markers(head, &mut subject);
        subject.steps.push(step(
            "open_binary",
            vec![("path", path.to_string())],
            "bind the subject to the analysis session that holds its evidence",
            Provider::Process,
            None,
            false,
        ));
        subject.steps.push(step(
            "inspect_artifact",
            vec![],
            "the archive and packaged-executable inventory of the subject",
            Provider::Process,
            None,
            false,
        ));
        subject.steps.push(step(
            "inspect_rust_binary",
            vec![("path", path.to_string())],
            "the embedded crate dependency metadata of the module, when the module carries it",
            Provider::Process,
            None,
            false,
        ));
        subject.steps.push(step(
            "inspect_wasm_artifact",
            vec![("path", path.to_string())],
            "the module sections and the import and export interface",
            Provider::Caller,
            Some("the embedded crate dependency metadata and the module header bytes this route read"),
            false,
        ));
        subject.traps.push(
            "The imports and the exports are the module's interface; the code the module calls is a separate subject.".into(),
        );
        subject.traps.push(
            "A module that carries no embedded dependency metadata reports no crate list; that is not a claim that it has no dependencies."
                .into(),
        );
        return Ok(subject);
    }
    if head.starts_with(b"SQLite format 3\0") {
        subject.family = "SQLite database";
        subject.note("SQLite format 3 header at byte 0.".into());
        if head.len() >= 18 {
            let page = u16::from_be_bytes([head[16], head[17]]);
            subject.note(format!("Declared page size {page} bytes."));
        }
        subject.steps.push(step(
            "open_binary",
            vec![("path", path.to_string())],
            "bind the subject to the analysis session that holds its evidence",
            Provider::Process,
            None,
            false,
        ));
        subject.steps.push(step(
            "inspect_sqlite_database",
            vec![("path", path.to_string())],
            "the schema inventory and the rows of one selected table",
            Provider::Caller,
            Some("the page size and the header facts this route read"),
            true,
        ));
        subject.traps.push(
            "A snapshot is not a live database; a row written after the snapshot is not in the file that was read.".into(),
        );
        subject.traps.push(
            "The table rows are read only where the row runtime is available; the header facts above describe the file in any case."
                .into(),
        );
        subject.traps.push(
            "The rows of a table that is not named in the call are unknown; the inventory names the tables without reading them.".into(),
        );
        return Ok(subject);
    }
    if head.starts_with(b"\xD4\xC3\xB2\xA1")
        || head.starts_with(b"\xA1\xB2\xC3\xD4")
        || head.starts_with(b"\x4D\x3C\xB2\xA1")
        || head.starts_with(b"\xA1\xB2\x3C\x4D")
    {
        subject.family = "Packet capture";
        subject.note("Classic capture signature at byte 0.".into());
        capture_steps(&mut subject, path);
        return Ok(subject);
    }
    if head.starts_with(b"\x0A\x0D\x0D\x0A") {
        subject.family = "Packet capture";
        subject.note("Section-block capture signature at byte 0.".into());
        capture_steps(&mut subject, path);
        return Ok(subject);
    }
    if head.starts_with(b"GGUF") {
        subject.family = "Model artifact";
        subject.note("Model container signature 47 47 55 46 at byte 0.".into());
        model_steps(&mut subject, path);
        return Ok(subject);
    }
    if head.starts_with(b"\xC6\x1F\xBC\x03") {
        subject.family = "Ahead-of-time compiled bytecode";
        subject.note("Ahead-of-time compiled script bytecode signature at byte 0.".into());
        subject.traps.push(
            "The payload holds byte patterns, not parsed source; recovering the logic needs a version-pinned decompiler.".into(),
        );
        subject.traps.push(
            "No catalog operation decodes this bytecode family; the names it holds are unknown to this route.".into(),
        );
        subject.steps.push(step(
            "open_binary",
            vec![("path", path.to_string())],
            "bind the subject to the analysis session that holds its evidence",
            Provider::Process,
            None,
            false,
        ));
        return Ok(subject);
    }
    if head.starts_with(b"\xD0\x0D\xFE\xED") {
        subject.family = "Device tree blob";
        subject.note("Device tree blob signature d0 0d fe ed at byte 0.".into());
        subject.steps.push(step(
            "open_binary",
            vec![("path", path.to_string())],
            "bind the subject to the analysis session that holds its evidence",
            Provider::Process,
            None,
            false,
        ));
        subject.steps.push(step(
            "inspect_devicetree",
            vec![("path", path.to_string())],
            "the node and property tree with the memory reservations and the phandle references",
            Provider::Process,
            None,
            true,
        ));
        subject.traps.push(
            "A device tree names the hardware it describes; it does not describe the firmware that runs it.".into(),
        );
        subject.traps.push(
            "The binding-specific array shapes and the overlays that apply to this tree are unknown.".into(),
        );
        return Ok(subject);
    }
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        subject.family = "Image file";
        subject.note("PNG signature at byte 0.".into());
        subject.traps.push("The pixels are not decoded by this route.".into());
        return Ok(subject);
    }
    if head.starts_with(b"%PDF-") {
        subject.family = "Document file";
        subject.note("PDF signature 25 50 44 46 2d at byte 0.".into());
        subject.traps.push("The page content is not parsed by this route.".into());
        return Ok(subject);
    }
    if safetensors(head) {
        subject.family = "Model artifact";
        subject.note("A length-prefixed header follows the first eight bytes and opens with a brace.".into());
        model_steps(&mut subject, path);
        return Ok(subject);
    }
    if asar(head) {
        subject.family = "Electron archive";
        subject.note("Three little-endian 32-bit sizes and a JSON object header follow byte 0.".into());
        subject.traps.push("An asar archive carries a JSON index and concatenated members; this route reads the header and no member.".into());
        subject.steps.push(step(
            "open_binary",
            vec![("path", path.to_string())],
            "bind the subject to the analysis session that holds its evidence",
            Provider::Process,
            None,
            false,
        ));
        return Ok(subject);
    }
    if let Ok(text) = std::str::from_utf8(head) {
        if matches!(extension, "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx") {
            let electron = text.contains("electron") || text.contains("app.asar");
            subject.family = if electron { "Electron application source" } else { "JavaScript source" };
            subject.note("The examined prefix is valid UTF-8 text and the file name ends in a JavaScript extension.".into());
            if electron { subject.note("The examined prefix mentions Electron.".into()); }
            subject.traps.push("Source text names no compiled behaviour; this route observes its bytes and does not execute it.".into());
            return Ok(subject);
        }
    }
    if std::str::from_utf8(head).is_ok() {
        subject.family = "Text document";
        subject.note("The examined prefix is valid UTF-8 text.".into());
        subject.traps.push(
            "A file that reads as text is not thereby a program; this route observes its bytes and names no program behaviour.".into(),
        );
        return Ok(subject);
    }
    if extension == "jsc" {
        subject.family = "Ahead-of-time compiled bytecode";
        subject.note("The file name ends .jsc; the leading bytes matched no compiled-code signature that this route reads.".into());
        subject.steps.push(step(
            "open_binary",
            vec![("path", path.to_string())],
            "bind the subject to the analysis session that holds its evidence",
            Provider::Process,
            None,
            false,
        ));
        subject.steps.push(step(
            "inspect_v8_code_cache",
            vec![("path", path.to_string())],
            "the header words, the producer family and the printable sequences of the cached code",
            Provider::Process,
            None,
            true,
        ));
        subject.traps.push(
            "The payload holds byte patterns, not parsed source; recovering the logic needs a version-pinned decompiler.".into(),
        );
        return Ok(subject);
    }
    subject.note("The leading bytes matched no container signature that this route reads.".into());
    subject.traps.push(
        "The leading bytes matched no known container signature; the format of this subject is not established by this route.".into(),
    );
    subject.steps.push(step(
        "open_binary",
        vec![("path", path.to_string())],
        "bind the subject to the analysis session that holds its evidence",
        Provider::Process,
        None,
        false,
    ));
    Ok(subject)
}

/// The family of an ELF image, read from the header and the section names.
fn elf(file: &Path, size: u64, head: &[u8], path: &str, mut subject: Subject) -> Result<Subject> {
    subject.family = "ELF image";
    subject.note("ELF signature 7f 45 4c 46 at byte 0.".into());
    let class = match head.get(4).copied() {
        Some(1) => "32-bit",
        Some(2) => "64-bit",
        _ => "an unstated class",
    };
    let big = head.get(5).copied() == Some(2);
    let order = match head.get(5).copied() {
        Some(1) => "little-endian",
        Some(2) => "big-endian",
        _ => "an unstated byte order",
    };
    let machine = u16_order(head, 18, big).unwrap_or(0);
    subject.note(format!("ELF {class}, {order}, machine {machine}."));
    let kind = u16_order(head, 16, big).unwrap_or(0);
    let kind_name = match kind {
        1 => "a relocatable object",
        2 => "an executable image",
        3 => "a shared object",
        _ => "an unstated image kind",
    };
    subject.note(format!("The header declares {kind_name} (type {kind})."));
    let names = section_names(file, head, size, big);
    if names.is_empty() {
        subject.note("The section header table was not read; no section name was observed.".into());
    } else {
        subject.note(format!("The image declares {} section name(s).", names.len()));
        if names.iter().any(|name| name == ".dep-v0") {
            subject.note("The image declares the crate dependency section .dep-v0.".into());
        }
    }
    if find(head, b"Go buildinf").is_some() {
        subject.note("A Go build information marker was observed inside the examined prefix.".into());
    }
    if kind == 1 {
        subject.family = "Linux kernel module";
        subject.note("The header declares a relocatable object, which is the shape of a loadable kernel module.".into());
        subject.steps.push(step(
            "open_binary",
            vec![("path", path.to_string())],
            "bind the subject to the analysis session that holds its evidence",
            Provider::Process,
            None,
            false,
        ));
        subject.steps.push(step(
            "inspect_artifact",
            vec![],
            "the archive and packaged-executable inventory of the subject",
            Provider::Process,
            None,
            false,
        ));
        subject.steps.push(step(
            "inspect_kernel_module",
            vec![("path", path.to_string())],
            "the module information entries, the symbol checksums and the module, export and init sections",
            Provider::Process,
            None,
            true,
        ));
        subject.steps.push(step(
            "inspect_binary_hardening",
            vec![("path", path.to_string())],
            "the declared hardening facts of the image",
            Provider::Process,
            None,
            false,
        ));
        subject.traps.push(
            "A compressed module is a container around the module; this operation reads the uncompressed image only.".into(),
        );
        subject.traps.push(
            "An appended signature range is reported as bytes; a valid certificate chain is not established by it.".into(),
        );
        return Ok(subject);
    }
    markers(head, &mut subject);
    elf_steps(&mut subject, path);
    elf_traps(&mut subject);
    Ok(subject)
}

/// The operations that fit an ELF image.
fn elf_steps(subject: &mut Subject, path: &str) {
    subject.steps.push(step(
        "open_binary",
        vec![("path", path.to_string())],
        "bind the subject to the analysis session that holds its evidence",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "inspect_artifact",
        vec![],
        "the archive and packaged-executable inventory of the subject",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "inspect_elf_dependencies",
        vec![("path", path.to_string())],
        "the load-time dynamic dependencies, the interpreter and the version requirements",
        Provider::Process,
        None,
        true,
    ));
    subject.steps.push(step(
        "inspect_native_exports",
        vec![("path", path.to_string())],
        "the declared exported symbols with their binding, type and version",
        Provider::Process,
        None,
        true,
    ));
    subject.steps.push(step(
        "inspect_binary_hardening",
        vec![("path", path.to_string())],
        "the declared hardening facts: address randomization, the non-executable stack, relro and the stripped state",
        Provider::Process,
        None,
        true,
    ));
    subject.steps.push(step(
        "inspect_binary_layout",
        vec![("path", path.to_string()), ("detail", "summary".into())],
        "the section, segment, symbol, relocation and linkage facts of the image",
        Provider::Caller,
        Some("inspect_binary_hardening and inspect_native_exports"),
        true,
    ));
    subject.steps.push(step(
        "inspect_go_binary",
        vec![("path", path.to_string())],
        "the embedded compiler, module and dependency metadata, when the image carries a build information block",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "inspect_rust_binary",
        vec![("path", path.to_string())],
        "the embedded crate dependency metadata, when the image carries it",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "binary_overview",
        vec![],
        "the bound document, its procedure and string counts and its segments",
        Provider::Caller,
        Some("the declared exports and the hardening facts of the same image"),
        false,
    ));
}

/// The traps of an ELF image.
fn elf_traps(subject: &mut Subject) {
    subject.traps.push("A stripped image carries no symbol table; an absent name is not an absent capability.".into());
    subject.traps.push("The dependency list is what the image declares, not what a loader resolves at run time.".into());
    subject.traps.push("Section and segment addresses are file-layout facts, not run-time addresses.".into());
    subject.traps.push(
        "A missing build information block is not a claim that the image was not built by that toolchain.".into(),
    );
}

/// The operations that fit a PE image.
fn pe_steps(subject: &mut Subject, path: &str) {
    subject.steps.push(step(
        "open_binary",
        vec![("path", path.to_string())],
        "bind the subject to the analysis session that holds its evidence",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "inspect_artifact",
        vec![],
        "the archive and packaged-executable inventory of the subject",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "inspect_pe_imports",
        vec![("path", path.to_string())],
        "the declared static and delay-load imports",
        Provider::Process,
        None,
        true,
    ));
    subject.steps.push(step(
        "inspect_pe_resources",
        vec![("path", path.to_string())],
        "the resource tree with its type, name and language identities",
        Provider::Process,
        None,
        true,
    ));
    subject.steps.push(step(
        "inspect_binary_hardening",
        vec![("path", path.to_string())],
        "the declared hardening facts: address randomization, the non-executable stack and the stripped state",
        Provider::Process,
        None,
        true,
    ));
    subject.steps.push(step(
        "inspect_pe_certificates",
        vec![("path", path.to_string())],
        "the certificate directory entries and the decoded signer identity",
        Provider::Process,
        None,
        true,
    ));
    subject.steps.push(step(
        "inspect_native_exports",
        vec![("path", path.to_string())],
        "the declared exported symbols and the forwarded exports of the image",
        Provider::Process,
        None,
        false,
    ));
}

/// The traps of a PE image.
fn pe_traps(subject: &mut Subject) {
    subject.traps.push(
        "A missing import declaration does not establish that the interface is unused; the loaded table and the forwarding stay unknown."
            .into(),
    );
    subject.traps.push("A certificate directory entry does not establish a valid trust chain.".into());
    subject.traps.push("A resource entry does not establish that the interface loads it.".into());
    subject.traps.push(
        "The layout operation of the core reads an ELF image; the section and segment facts of a PE image are unknown to it.".into(),
    );
}

/// The operations that fit a managed .NET assembly.
fn managed_steps(subject: &mut Subject, path: &str) {
    subject.steps.push(step(
        "open_binary",
        vec![("path", path.to_string())],
        "bind the subject to the analysis session that holds its evidence",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "inspect_artifact",
        vec![],
        "the archive and packaged-executable inventory of the subject",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "inspect_managed_artifact",
        vec![("path", path.to_string())],
        "the assembly identity, its classification and its metadata inventories",
        Provider::Process,
        None,
        true,
    ));
    subject.steps.push(step(
        "inspect_managed_members",
        vec![("path", path.to_string())],
        "the types, the members, the signatures and the static calls of the assembly",
        Provider::Process,
        None,
        true,
    ));
    subject.steps.push(step(
        "inspect_managed_native_boundaries",
        vec![("path", path.to_string())],
        "the platform invocation declarations and the native header indicators",
        Provider::Process,
        None,
        true,
    ));
    subject.steps.push(step(
        "inspect_binary_hardening",
        vec![("path", path.to_string())],
        "the declared hardening facts of the image",
        Provider::Process,
        None,
        false,
    ));
}

/// The traps of a managed .NET assembly.
fn managed_traps(subject: &mut Subject) {
    subject.traps.push(
        "A native ahead-of-time compiled image carries no managed metadata; the native rows of the catalog describe it instead."
            .into(),
    );
    subject.traps.push(
        "The tokens of an assembly are local to that build; the same name in another build is not the same member.".into(),
    );
    subject.traps.push(
        "A platform invocation declaration is a declaration; it does not establish that the native export exists or is reached.".into(),
    );
}

/// The operations that fit an Apple image.
fn mach_steps(subject: &mut Subject, path: &str) {
    subject.steps.push(step(
        "open_binary",
        vec![("path", path.to_string())],
        "bind the subject to the analysis session that holds its evidence",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "inspect_artifact",
        vec![],
        "the archive and packaged-executable inventory of the subject",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "inspect_binary_hardening",
        vec![("path", path.to_string())],
        "the declared hardening facts of every slice of the image",
        Provider::Process,
        None,
        true,
    ));
    subject.steps.push(step(
        "list_architectures",
        vec![],
        "the slices of a universal image with their offsets, their sizes and their coverage",
        Provider::Caller,
        Some("the hardening declarations of the same image"),
        false,
    ));
    subject.steps.push(step(
        "inspect_macho",
        vec![],
        "the slices, the load commands, the linkage, the build metadata and the segments",
        Provider::Caller,
        Some("the hardening declarations of the same image"),
        false,
    ));
    subject.steps.push(step(
        "inspect_signature",
        vec![],
        "the signing identity, the entitlements and the hardened-runtime state of a slice",
        Provider::Caller,
        Some("the hardening declarations of the same image"),
        false,
    ));
    subject.steps.push(step(
        "inspect_native_exports",
        vec![("path", path.to_string())],
        "the declared exported symbols of the image",
        Provider::Process,
        None,
        false,
    ));
}

/// The traps of an Apple image.
fn mach_traps(subject: &mut Subject) {
    subject.traps.push("A universal image holds several slices; a fact read from one slice does not describe the others.".into());
    subject.traps.push("A slice without a signature is unsigned state, not a failed check.".into());
    subject.traps.push(
        "The slice, load command and signature rows of the core read a macOS toolchain; on another host they are unknown.".into(),
    );
}

/// The operations that fit a saved capture.
fn capture_steps(subject: &mut Subject, path: &str) {
    subject.steps.push(step(
        "open_binary",
        vec![("path", path.to_string())],
        "bind the subject to the analysis session that holds its evidence",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "inspect_pcap_capture",
        vec![("path", path.to_string())],
        "the packet count, the endpoints, the name rows and the protocol rows of a saved capture",
        Provider::Process,
        None,
        true,
    ));
    subject.traps.push("A capture is a snapshot; a request that was never captured is not evidence that it never happened.".into());
}

/// The operations that fit a model artifact.
fn model_steps(subject: &mut Subject, path: &str) {
    subject.steps.push(step(
        "open_binary",
        vec![("path", path.to_string())],
        "bind the subject to the analysis session that holds its evidence",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "inspect_model_artifact",
        vec![("path", path.to_string())],
        "the declared metadata and the tensor declarations without reading the weights",
        Provider::Process,
        None,
        true,
    ));
    subject.traps.push("The declared tensor shapes and types are metadata; the weight bytes are not read by this operation.".into());
}

/// The archive family, decided by the members the central directory declares.
fn archive(
    file: &Path,
    size: u64,
    path: &str,
    extension: &str,
    mut subject: Subject,
) -> Result<Subject> {
    let members = match directory(file, size) {
        Ok(members) => members,
        Err(error) => {
            subject.note(format!("The archive directory was not read: {error}"));
            subject.traps.push(
                "The member list was not read, so the archive's own contents did not decide the family.".into(),
            );
            subject.steps.push(step(
                "open_binary",
                vec![("path", path.to_string())],
                "bind the subject to the analysis session that holds its evidence",
                Provider::Process,
                None,
                false,
            ));
            return Ok(subject);
        }
    };
    let declared = members.declared;
    let names = &members.names;
    subject.note(format!("The archive directory declares {declared} members; {} were read.", names.len()));
    if names.len() < declared {
        subject.note("The member list was not complete; the names below are the ones that were read.".into());
    }
    let manifest = names.iter().any(|name| name == "AndroidManifest.xml");
    let code_members: Vec<&str> = names.iter().filter(|name| code_member(name)).map(|name| name.as_str()).collect();
    let resources = names.iter().any(|name| name == "resources.arsc");
    let libraries: Vec<&str> = names.iter().filter(|name| library_member(name)).map(|name| name.as_str()).collect();
    let abis: Vec<&str> = libraries
        .iter()
        .filter_map(|name| name.strip_prefix("lib/"))
        .filter_map(|rest| rest.split('/').next())
        .collect();
    let flutter = libraries.iter().any(|name| name.ends_with("/libflutter.so"));
    let hermes = libraries.iter().any(|name| name.ends_with("/libhermes.so"));
    let signature_members: Vec<&str> = names
        .iter()
        .filter(|name| name.starts_with("META-INF/") && signature_member(name))
        .map(|name| name.as_str())
        .collect();
    if manifest {
        subject.family = "Android package";
        subject.note("The archive declares the member AndroidManifest.xml.".into());
    } else {
        subject.family = "Archive";
        subject.note("The archive declares no AndroidManifest.xml member.".into());
    }
    if !code_members.is_empty() {
        subject.note(format!(
            "The archive declares {} code member(s): {}.",
            code_members.len(),
            code_members.iter().take(6).map(|name| *name).collect::<Vec<&str>>().join(", ")
        ));
    }
    if resources {
        subject.note("The archive declares the member resources.arsc.".into());
    }
    if !libraries.is_empty() {
        subject.note(format!(
            "The archive declares {} native library member(s): {}.",
            libraries.len(),
            libraries.iter().take(6).map(|name| *name).collect::<Vec<&str>>().join(", ")
        ));
    }
    if !abis.is_empty() {
        let mut unique: Vec<&str> = Vec::new();
        for abi in &abis {
            if !unique.contains(abi) {
                unique.push(abi);
            }
        }
        subject.note(format!("The native library members declare the abi(s) {}.", unique.join(", ")));
    }
    if flutter {
        subject.note("A native library member is named libflutter.so, which declares a Flutter build.".into());
    }
    if hermes {
        subject.note("A native library member is named libhermes.so, which declares a compiled script runtime.".into());
    }
    if !signature_members.is_empty() {
        subject.note(format!(
            "The archive declares {} signature entry member(s): {}.",
            signature_members.len(),
            signature_members.iter().take(4).map(|name| *name).collect::<Vec<&str>>().join(", ")
        ));
    }
    if extension == "apk" && !manifest {
        subject.note("The file name ends .apk but the archive declares no AndroidManifest.xml member.".into());
    }
    if manifest {
        android_steps(&mut subject, path, !libraries.is_empty(), flutter);
        android_traps(&mut subject, !code_members.is_empty());
    } else {
        subject.steps.push(step(
            "open_binary",
            vec![("path", path.to_string())],
            "bind the subject to the analysis session that holds its evidence",
            Provider::Process,
            None,
            false,
        ));
        subject.steps.push(step(
            "inspect_artifact",
            vec![],
            "the nested archive inventory with its integrity observations and unexplored branches",
            Provider::Process,
            None,
            false,
        ));
        subject.steps.push(step(
            "extract_artifact",
            vec![],
            "the members as regular files, so that each member can be routed on its own bytes",
            Provider::Process,
            None,
            false,
        ));
        subject.traps.push(
            "A member may be a nested archive or an opaque bytecode container; the inventory records it without decoding it.".into(),
        );
        subject.traps.push("Member names are declarations; the bytes behind a name are not described by the name.".into());
        subject.traps.push(
            "The extracted members are separate subjects; the route of the archive does not decide the route of a member.".into(),
        );
    }
    Ok(subject)
}

/// The operations that fit an Android package.
fn android_steps(subject: &mut Subject, path: &str, libraries: bool, flutter: bool) {
    subject.steps.push(step(
        "open_binary",
        vec![("path", path.to_string())],
        "bind the subject to the analysis session that holds its evidence",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "inspect_artifact",
        vec![],
        "the nested archive inventory with its integrity observations and unexplored branches",
        Provider::Process,
        None,
        false,
    ));
    subject.steps.push(step(
        "inspect_apk_signature",
        vec![("path", path.to_string())],
        "the declared signature versions, the certificate fingerprints, the digests and the rotation lineage",
        Provider::Process,
        None,
        true,
    ));
    subject.steps.push(step(
        "inspect_android_package",
        vec![("path", path.to_string())],
        "the decoded manifest, the permissions, the components and the class and resource counts",
        Provider::Caller,
        Some("the archive inventory and the signature evidence of the same package"),
        true,
    ));
    subject.steps.push(step(
        "decode_android_resources",
        vec![("path", path.to_string())],
        "the readable manifest, the version facts and the string resources of the package",
        Provider::Caller,
        Some("the archive inventory and the manifest facts the package declares"),
        false,
    ));
    if flutter {
        subject.steps.push(step(
            "identify_flutter_build",
            vec![("path", path.to_string())],
            "the Dart snapshot hashes, the per-abi library digests and the engine build identity",
            Provider::Process,
            None,
            true,
        ));
    }
    if libraries {
        subject.steps.push(step(
            "extract_artifact",
            vec![],
            "the native library members as regular files, so that each one can be routed on its own bytes",
            Provider::Process,
            None,
            false,
        ));
        subject.steps.push(step(
            "inspect_android_jni_bindings",
            vec![("path", path.to_string())],
            "the link from the code members' native declarations to the exported native symbols",
            Provider::Caller,
            Some("the archive inventory of the same package"),
            false,
        ));
    }
}

/// The traps of an Android package.
fn android_traps(subject: &mut Subject, code: bool) {
    subject.traps.push(
        "The manifest and the resource table are stored in compiled binary form; their text is not readable from the archive bytes."
            .into(),
    );
    if code {
        subject.traps.push(
            "Several code members can declare the same class name; a class-name lookup does not identify which member it selected.".into(),
        );
    }
    subject.traps.push("A native library inside the package is a separate image; the package inventory does not describe its code.".into());
    subject.traps.push(
        "A signature block is stored after the archive entries; a reader that stops at the entry list does not see it, and a matching digest does not establish authenticity."
            .into(),
    );
    subject.traps.push("When the package carries ahead-of-time compiled script code, the original source text is not in the package.".into());
}

/// The markers that decide which extra operation fits an executable image.
fn markers(head: &[u8], subject: &mut Subject) {
    if find(head, b"Go buildinf").is_some() {
        subject.note("A Go build information marker was observed inside the examined prefix.".into());
    }
    if find(head, b".dep-v0").is_some() {
        subject.note("A crate dependency section name was observed inside the examined prefix.".into());
    }
}

/// One operation with its arguments.
fn step(
    tool: &'static str,
    fields: Vec<(&'static str, String)>,
    note: &'static str,
    provider: Provider,
    fallback: Option<&'static str>,
    automatic: bool,
) -> Step {
    Step {
        tool,
        arguments: obj(fields.into_iter().map(|(key, value)| (key, s(&value))).collect()).string(),
        note,
        provider,
        fallback,
        automatic,
    }
}

/// The member names an archive declares.
struct Members {
    declared: usize,
    names: Vec<String>,
}

/// The central directory of an archive, read within bounds.
fn directory(file: &Path, size: u64) -> Result<Members> {
    let tail_start = size.saturating_sub(TAIL_BYTES as u64);
    let tail = read_at(file, tail_start, TAIL_BYTES)?;
    let end = last(&tail, b"PK\x05\x06").ok_or("the end-of-directory record was not found")?;
    if end + 22 > tail.len() {
        return Err("the end-of-directory record is short".into());
    }
    let declared = u16::from_le_bytes([tail[end + 10], tail[end + 11]]) as usize;
    let directory_size = u32::from_le_bytes([tail[end + 12], tail[end + 13], tail[end + 14], tail[end + 15]]) as usize;
    let directory_offset = u32::from_le_bytes([tail[end + 16], tail[end + 17], tail[end + 18], tail[end + 19]]) as usize;
    if directory_offset == u32::MAX as usize || directory_size == u32::MAX as usize {
        return Err("the archive declares a directory beyond the 32-bit address space".into());
    }
    if directory_offset as u64 > size {
        return Err("the declared directory lies outside the archive".into());
    }
    let bytes = read_at(file, directory_offset as u64, directory_size.min(DIRECTORY_BYTES))?;
    let mut names = Vec::new();
    let mut at = 0usize;
    while at + 46 <= bytes.len() && names.len() < MEMBER_CAP {
        if bytes.get(at..at + 4) != Some(b"PK\x01\x02") {
            break;
        }
        let name_len = u16::from_le_bytes([bytes[at + 28], bytes[at + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[at + 30], bytes[at + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[at + 32], bytes[at + 33]]) as usize;
        let name_at = at + 46;
        let name_end = name_at.saturating_add(name_len);
        if name_end > bytes.len() {
            break;
        }
        names.push(String::from_utf8_lossy(&bytes[name_at..name_end]).into_owned());
        at = name_end.saturating_add(extra_len).saturating_add(comment_len);
    }
    Ok(Members { declared, names })
}

/// The section names an ELF image declares, read from its own section header
/// table and the string table that table points at.
fn section_names(file: &Path, head: &[u8], size: u64, big: bool) -> Vec<String> {
    let class = match head.get(4).copied() {
        Some(1) => 1u8,
        Some(2) => 2u8,
        _ => return Vec::new(),
    };
    let (table_at, count_at, name_index_at, size_at, entry_size) = match class {
        1 => (0x20usize, 0x30usize, 0x32usize, 0x2Eusize, 40usize),
        _ => (0x28usize, 0x3Cusize, 0x3Eusize, 0x3Ausize, 64usize),
    };
    let Some(offset) = elf_offset(head, class, table_at, big) else { return Vec::new(); };
    let Some(count) = u16_order(head, count_at, big) else { return Vec::new(); };
    let Some(name_index) = u16_order(head, name_index_at, big) else { return Vec::new(); };
    let Some(declared_entry) = u16_order(head, size_at, big) else { return Vec::new(); };
    if (declared_entry as usize) < entry_size {
        return Vec::new();
    }
    let entry_size = declared_entry as usize;
    if offset == 0 || offset >= size || name_index as usize >= SECTION_CAP || count as usize > SECTION_CAP {
        return Vec::new();
    }
    let mut count = count as usize;
    let Ok(mut bytes) = read_at(file, offset, count.max(1) * entry_size) else { return Vec::new(); };
    if count == 0 {
        let size_at = if class == 2 { 32 } else { 20 };
        count = u32_order(&bytes, size_at, big).unwrap_or(0) as usize;
        if count == 0 || count > SECTION_CAP {
            return Vec::new();
        }
        match read_at(file, offset, count * entry_size) {
            Ok(value) => bytes = value,
            Err(_) => return Vec::new(),
        }
    }
    if name_index as usize >= count {
        return Vec::new();
    }
    let entry = name_index as usize * entry_size;
    if entry + entry_size > bytes.len() {
        return Vec::new();
    }
    let (name_at, name_size_at) = if class == 2 { (24usize, 32usize) } else { (16usize, 20usize) };
    let Some(name_offset) = u32_order(&bytes, entry + name_at, big) else { return Vec::new(); };
    let Some(name_size) = u32_order(&bytes, entry + name_size_at, big) else { return Vec::new(); };
    if name_offset as u64 >= size {
        return Vec::new();
    }
    let Ok(table) = read_at(file, name_offset as u64, (name_size as usize).min(DIRECTORY_BYTES)) else {
        return Vec::new();
    };
    let mut names = Vec::with_capacity(count);
    for index in 0..count {
        let at = index * entry_size;
        if at + 4 > bytes.len() {
            break;
        }
        let Some(offset) = u32_order(&bytes, at, big) else { break; };
        match string_at(&table, offset as usize) {
            Some(name) => names.push(name),
            None => names.push(String::new()),
        }
    }
    names
}

/// The name at an offset of a string table.
fn string_at(table: &[u8], offset: usize) -> Option<String> {
    if offset >= table.len() {
        return None;
    }
    let rest = &table[offset..];
    let end = rest.iter().position(|byte| *byte == 0).unwrap_or(rest.len());
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

/// Whether a PE image carries the CLR runtime header, which marks a managed
/// .NET assembly. That header is data directory entry 14 of the optional
/// header.
fn managed_pe(head: &[u8], at: usize) -> Option<bool> {
    let optional = at + 24;
    let magic = u16_order(head, optional, false)?;
    let directories = match magic {
        0x10b => optional + 96,
        0x20b => optional + 112,
        _ => return None,
    };
    let rva = u32_order(head, directories + 14 * 8, false)?;
    Some(rva != 0)
}

/// Whether a member holds compiled code.
fn code_member(name: &str) -> bool {
    if !name.ends_with(".dex") {
        return false;
    }
    let Some(rest) = name.strip_prefix("classes") else {
        return name == "classes.dex";
    };
    match rest.strip_suffix(".dex") {
        Some(number) => number.is_empty() || number.parse::<u32>().is_ok(),
        None => false,
    }
}

/// Whether a member holds a native library.
fn library_member(name: &str) -> bool {
    name.starts_with("lib/") && name.ends_with(".so")
}

/// Whether a member holds a signature entry.
fn signature_member(name: &str) -> bool {
    name.ends_with(".RSA") || name.ends_with(".DSA") || name.ends_with(".EC")
}

/// Whether the first eight bytes open a length-prefixed header.
fn safetensors(head: &[u8]) -> bool {
    if head.len() < 10 {
        return false;
    }
    let length = u64::from_le_bytes([head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7]]);
    if length == 0 || length > 1_000_000 || 8 + length as usize > head.len() {
        return false;
    }
    head[8] == b'{'
}

/// The offset of the PE header, when the subject declares one.
fn pe_offset(head: &[u8]) -> Option<usize> {
    if head.len() < 0x40 {
        return None;
    }
    let raw = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
    if raw + 4 > head.len() {
        return None;
    }
    if head.get(raw..raw + 4) == Some(b"PE\0\0") {
        Some(raw)
    } else {
        None
    }
}

/// A two-byte value at an offset, in the byte order the file declares.
fn u16_order(bytes: &[u8], at: usize, big: bool) -> Option<u16> {
    let slice = bytes.get(at..at + 2)?;
    if big {
        Some(u16::from_be_bytes([slice[0], slice[1]]))
    } else {
        Some(u16::from_le_bytes([slice[0], slice[1]]))
    }
}

/// A four-byte value at an offset, in the byte order the file declares.
fn u32_order(bytes: &[u8], at: usize, big: bool) -> Option<u32> {
    let slice = bytes.get(at..at + 4)?;
    if big {
        Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    } else {
        Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }
}

/// The section header table offset of an ELF image.
fn elf_offset(head: &[u8], class: u8, at: usize, big: bool) -> Option<u64> {
    match class {
        1 => u32_order(head, at, big).map(|value| value as u64),
        2 => {
            let slice = head.get(at..at + 8)?;
            if big {
                Some(u64::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]))
            } else {
                Some(u64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]))
            }
        }
        _ => None,
    }
}

/// The first occurrence of a marker.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// The last occurrence of a marker.
fn last(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|window| window == needle)
}

/// Bytes read from one place in a file.
fn read_at(file: &Path, at: u64, count: usize) -> Result<Vec<u8>> {
    let mut handle = std::fs::File::open(file).map_err(|error| error.to_string())?;
    handle.seek(SeekFrom::Start(at)).map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    let mut block = vec![0u8; 64 * 1024];
    while bytes.len() < count {
        let wanted = (count - bytes.len()).min(block.len());
        let read = handle.read(&mut block[..wanted]).map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&block[..read]);
    }
    Ok(bytes)
}

/// Hexadecimal bytes.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(" ")
}

/// The route as text for the caller that asked for it.
pub(super) fn describe(subject: &Subject, path: &str) -> String {
    let mut out = String::new();
    out.push_str("Subject route\n");
    out.push_str(&format!("Path: {path}\n"));
    out.push_str(&format!("Family: {}\n", subject.family));
    out.push_str("Observed:\n");
    for note in &subject.observed {
        out.push_str(&format!("- {note}\n"));
    }
    out.push_str("Operations for this family, cheapest sufficient first:\n");
    if subject.steps.is_empty() {
        out.push_str("- no core operation was selected for this family\n");
    }
    for (index, item) in subject.steps.iter().enumerate() {
        let provider = match item.provider {
            Provider::Process => "in this process",
            Provider::Caller => "needs a provider the caller supplies",
        };
        out.push_str(&format!(
            "{}. {} {} - {provider} - {}\n",
            index + 1,
            item.tool,
            item.arguments,
            item.note
        ));
        if let Some(fallback) = item.fallback {
            out.push_str(&format!("   fallback in the same row: {fallback}\n"));
        }
    }
    out.push_str("Traps:\n");
    if subject.traps.is_empty() {
        out.push_str("- none recorded for this family\n");
    }
    for trap in &subject.traps {
        out.push_str(&format!("- {trap}\n"));
    }
    out.push_str(
        "Claim status: the family and every line under Observed were read from the bytes of this subject. An operation that needs a provider the caller supplies was not run here, so what it would report is unknown. A fact this route did not look for is unknown, not absent.\n",
    );
    out
}
