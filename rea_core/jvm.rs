//! Native reading and decompilation of Java class files.
//!
//! One class file, or one class member taken out of a `.jar` or `.zip`, is
//! read in process: the constant pool, the member tables and the method
//! bodies come from the bytes of the artifact. Nothing is loaded, linked,
//! verified or executed, and no external decompiler is consulted.

#[path = "jvm/archive.rs"]
pub(crate) mod archive;
#[path = "jvm/class_file.rs"]
pub(crate) mod class_file;
#[path = "jvm/decode.rs"]
mod decode;
#[path = "jvm/opcodes.rs"]
mod opcodes;
#[path = "jvm/pseudocode.rs"]
mod pseudocode;

use crate::plist::{self, obj, s, strings};
use crate::Json;
use crate::Json::{Arr, Null, Num};
use crate::Result;

pub use class_file::ClassFile;

/// The tools this lane provides.
pub const TOOLS: &[&str] = &[
    "read_jvm_method_instructions",
    "decompile_jvm_method",
    "read_jvm_decompilation",
];

/// Largest class file this lane reads.
pub const MAX_CLASS_BYTES: usize = 16 * 1024 * 1024;
/// Largest archive this lane reads.
pub const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
/// Default number of rows one paged call returns.
pub const DEFAULT_PAGE: usize = 256;
/// Largest number of rows one paged call returns.
pub const MAX_PAGE: usize = 4_096;

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "read_jvm_method_instructions" => read_method_instructions(args),
        "decompile_jvm_method" => decompile_method(args),
        "read_jvm_decompilation" => read_decompilation(args),
        other => Err(format!("{other} is not provided by the JVM reader")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

/// The bytes a call read, and where they came from.
struct Source {
    path: String,
    file_bytes: Vec<u8>,
    class_bytes: Vec<u8>,
    entry: Option<String>,
    format: &'static str,
}

fn read_method_instructions(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let source = load(args)?;
    let class = class_file::parse(&source.class_bytes)?;
    let (index, method) = select_method(&class, args)?;
    let analysis = pseudocode::analyze(&class, method)?;
    let offset = plist::opt_i64(args, "offset", 0, 0, i64::MAX)? as usize;
    let limit = plist::opt_i64(args, "limit", DEFAULT_PAGE as i64, 1, MAX_PAGE as i64)? as usize;
    let rows: Vec<Json> = analysis
        .instructions
        .iter()
        .skip(offset)
        .take(limit)
        .map(|instruction| {
            obj(vec![
                ("offset", Num(instruction.offset.to_string())),
                // The opcode is a plain decimal number. A hex token such as
                // 0x2a is not valid JSON, and Json::Num serializes its text
                // verbatim, so the row would not parse on the wire.
                ("opcode", Num(instruction.opcode.to_string())),
                ("mnemonic", s(&instruction.mnemonic)),
                ("operands", s(&instruction.operands)),
                ("bytes", s(&hex(&instruction.bytes))),
                ("stack_before", instruction.stack_before.map(|value| Num(value.to_string())).unwrap_or(Null)),
                ("stack_after", instruction.stack_after.map(|value| Num(value.to_string())).unwrap_or(Null)),
                ("line", instruction.line.map(|value| Num(value.to_string())).unwrap_or(Null)),
                ("reachable", crate::Json::Bool(instruction.reachable)),
                ("wide", crate::Json::Bool(instruction.wide)),
                (
                    "field_ref",
                    crate::Json::Bool(instruction.call.as_ref().map(|call| call.is_field).unwrap_or(false)),
                ),
                (
                    "interface_ref",
                    crate::Json::Bool(instruction.call.as_ref().map(|call| call.is_interface).unwrap_or(false)),
                ),
                (
                    "stack_dynamic",
                    crate::Json::Bool(opcodes::info(instruction.opcode).map(|item| item.dynamic).unwrap_or(false)),
                ),
            ])
        })
        .collect();
    let total = analysis.instructions.len();
    let returned = rows.len();
    let result = obj(vec![
        ("schema", s("JvmMethodInstructions")),
        ("artifact", artifact(&source)),
        ("class", class_summary(&class)),
        ("method", method_summary(&class, method, index)),
        ("instructions", Arr(rows)),
        ("total", Num(total.to_string())),
        ("returned", Num(returned.to_string())),
        ("exception_regions", Arr(exception_regions(&analysis))),
        ("coverage", coverage(&analysis)),
    ]);
    let record = crate::evidence_bundle::create_evidence_record(
        subject(&source),
        provider(),
        "rea.jvm-method-instructions",
        "read_jvm_method_instructions",
        args.clone(),
        artifact(&source),
        result.clone(),
        "observed",
        "shipped-artifact",
        Null,
        vec![
            "The instruction listing is read from the artifact bytes. The method body is not verified, linked or executed.".into(),
        ],
    )?;
    let evidence_id = record
        .get("evidence_id")
        .map_err(|_| "The instruction-listing Evidence record has no ID.".to_owned())?
        .text()
        .map_err(|_| "The instruction-listing Evidence record has no ID.".to_owned())?
        .to_owned();
    crate::evidence_bundle::retain_session_evidence(vec![record], Vec::new())?;
    Ok(obj(vec![("evidence_id", s(&evidence_id)), ("result", result)]))
}

fn decompile_method(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let source = load(args)?;
    let class = class_file::parse(&source.class_bytes)?;
    let (index, method) = select_method(&class, args)?;
    let analysis = pseudocode::analyze(&class, method)?;
    let rows: Vec<Json> = analysis
        .rows
        .iter()
        .map(|row| {
            obj(vec![
                ("index", Num(row.index.to_string())),
                ("offset", Num(row.offset.to_string())),
                ("kind", s(row.kind)),
                ("depth", Num(row.depth.to_string())),
                ("text", s(&row.text)),
            ])
        })
        .collect();
    let body = render_body(&analysis.rows);
    let result = obj(vec![
        ("schema", s("JvmMethodDecompilation")),
        ("artifact", artifact(&source)),
        ("class", class_summary(&class)),
        ("method", method_summary(&class, method, index)),
        ("coverage", coverage(&analysis)),
        ("rows", Arr(rows)),
        ("body", s(&body)),
        ("exception_regions", Arr(exception_regions(&analysis))),
    ]);
    let record = crate::evidence_bundle::create_evidence_record(
        subject(&source),
        provider(),
        "rea.jvm-method-decompilation",
        "decompile_jvm_method",
        args.clone(),
        artifact(&source),
        result.clone(),
        "derived",
        "shipped-artifact",
        Null,
        decompilation_limitations(&analysis),
    )?;
    let evidence_id = record
        .get("evidence_id")
        .map_err(|_| "The decompilation Evidence record has no ID.".to_owned())?
        .text()
        .map_err(|_| "The decompilation Evidence record has no ID.".to_owned())?
        .to_owned();
    crate::evidence_bundle::retain_session_evidence(vec![record], Vec::new())?;
    Ok(obj(vec![("evidence_id", s(&evidence_id)), ("result", result)]))
}

fn read_decompilation(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let evidence_id = plist::opt_str(args, "evidence_id")?
        .ok_or("evidence_id is required; it names a retained decompilation.")?
        .to_owned();
    let record = crate::evidence_bundle::retained_record(&evidence_id)
        .ok_or_else(|| format!("No retained Evidence record has id {evidence_id}."))?;
    let normalized = record
        .get("normalized_result")
        .map_err(|_| "The retained Evidence record has no normalized result.".to_owned())?;
    let rows = normalized
        .get("rows")
        .map_err(|_| "The retained Evidence record holds no decompilation rows.".to_owned())?
        .array()
        .map_err(|_| "The retained Evidence record holds no decompilation rows.".to_owned())?;
    let offset = plist::opt_i64(args, "offset", 0, 0, i64::MAX)? as usize;
    let limit = plist::opt_i64(args, "limit", DEFAULT_PAGE as i64, 1, MAX_PAGE as i64)? as usize;
    let page: Vec<Json> = rows.iter().skip(offset).take(limit).cloned().collect();
    let returned = page.len();
    Ok(obj(vec![
        ("schema", s("JvmMethodDecompilationPage")),
        ("evidence_id", s(&evidence_id)),
        ("rows", Arr(page)),
        ("total", Num(rows.len().to_string())),
        ("returned", Num(returned.to_string())),
        ("coverage", normalized.get("coverage").cloned().unwrap_or(Null)),
        ("method", normalized.get("method").cloned().unwrap_or(Null)),
    ]))
}

/// Read the artifact and, when it is an archive, the named class member.
fn load(args: &Json) -> Result<Source> {
    let path = plist::opt_str(args, "path")?
        .ok_or("path is required; name a .class file or a .jar or .zip archive.")?
        .to_owned();
    if path.contains('\0') {
        return Err("path contains a NUL byte.".into());
    }
    let file_bytes = read_file(&path, MAX_ARCHIVE_BYTES)?;
    if file_bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        // The class bound applies to a direct .class file the same way it
        // applies to a class member taken out of an archive.
        if file_bytes.len() > MAX_CLASS_BYTES {
            return Err("The class file is larger than the reader bound.".into());
        }
        return Ok(Source {
            path,
            file_bytes: file_bytes.clone(),
            class_bytes: file_bytes,
            entry: None,
            format: "file",
        });
    }
    if !archive::looks_like_archive(&file_bytes) {
        return Err("The file is neither a Java class file nor a ZIP-family archive.".into());
    }
    let requested = plist::opt_str(args, "entry")?.map(str::to_owned);
    let entry = match requested {
        Some(name) => name,
        None => {
            let candidates = archive::class_entries(&file_bytes)?;
            match candidates.len() {
                0 => return Err("The archive holds no class member.".into()),
                1 => candidates[0].clone(),
                _ => {
                    let listed = candidates
                        .iter()
                        .take(8)
                        .cloned()
                        .collect::<Vec<String>>()
                        .join(", ");
                    return Err(format!(
                        "The archive holds {} class members; name one with the entry argument. The first are: {listed}.",
                        candidates.len()
                    ));
                }
            }
        }
    };
    let class_bytes = archive::extract(&file_bytes, &entry)?;
    if class_bytes.len() > MAX_CLASS_BYTES {
        return Err("The class member is larger than the reader bound.".into());
    }
    Ok(Source { path, file_bytes, class_bytes, entry: Some(entry), format: "zip" })
}

fn read_file(path: &str, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|error| format!("{path} could not be opened: {error}"))?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{path} could not be read: {error}"))?;
    if bytes.len() > limit {
        return Err(format!("{path} is larger than the reader bound of {limit} bytes."));
    }
    Ok(bytes)
}

/// Choose the method a call names.
fn select_method<'a>(class: &'a ClassFile, args: &Json) -> Result<(usize, &'a class_file::Member)> {
    if let Some(index) = opt_index(args, "method_index")? {
        let index = usize::try_from(index).map_err(|_| "method_index must be a whole number.".to_owned())?;
        return match class.methods.get(index) {
            Some(method) => Ok((index, method)),
            None => Err(format!("The class holds {} methods, so method_index {index} is out of range.", class.methods.len())),
        };
    }
    let wanted = plist::opt_str(args, "method")?
        .ok_or("Name one method with method or method_index; the class holds no single implicit method.")?
        .to_owned();
    let descriptor = plist::opt_str(args, "descriptor")?.map(str::to_owned);
    let mut matches: Vec<(usize, &class_file::Member)> = class
        .methods
        .iter()
        .enumerate()
        .filter(|(_, method)| method.name == wanted)
        .filter(|(_, method)| match &descriptor {
            Some(descriptor) => &method.descriptor == descriptor,
            None => true,
        })
        .collect();
    if matches.is_empty() {
        return Err(format!("The class holds no method named {wanted}."));
    }
    if matches.len() > 1 {
        let listed = matches
            .iter()
            .map(|(_, method)| method.descriptor.clone())
            .collect::<Vec<String>>()
            .join(", ");
        return Err(format!(
            "The class holds {} methods named {wanted}; name one with the descriptor argument. Their descriptors are: {listed}.",
            matches.len()
        ));
    }
    let (index, method) = matches.remove(0);
    Ok((index, method))
}

fn provider() -> Json {
    obj(vec![
        ("id", s("rea-native-jvm-decompiler")),
        ("name", s("REA native JVM class-file decompiler")),
        ("version", s("1")),
    ])
}

/// Read an optional integer argument, so that a caller can name a member
/// table index without spelling it as text.
fn opt_index(args: &Json, key: &str) -> Result<Option<i64>> {
    let Json::Obj(map) = args else {
        return Err("Expected object".into());
    };
    match map.get(key) {
        None | Some(Null) => Ok(None),
        Some(Json::Num(raw)) => {
            let value = raw.parse::<i64>().map_err(|_| format!("{key} must be an integer"))?;
            if value < 0 {
                return Err(format!("{key} must not be negative"));
            }
            Ok(Some(value))
        }
        Some(_) => Err(format!("{key} must be an integer")),
    }
}

fn subject(source: &Source) -> Json {
    obj(vec![
        (
            "identity",
            obj(vec![
                ("kind", s("file")),
                ("format", s(source.format)),
                ("sha256", s(&plist::sha256(&source.file_bytes))),
                ("selection", Null),
                ("architecture", Null),
            ]),
        ),
        (
            "name",
            s(std::path::Path::new(&source.path).file_name().and_then(|name| name.to_str()).unwrap_or("class")),
        ),
        ("local_path", s(&source.path)),
    ])
}

fn artifact(source: &Source) -> Json {
    let mut fields = vec![
        ("path", s(&source.path)),
        ("sha256", s(&plist::sha256(&source.file_bytes))),
        ("bytes", Num(source.file_bytes.len().to_string())),
    ];
    if let Some(entry) = &source.entry {
        fields.push(("entry", s(entry)));
        fields.push(("entry_sha256", s(&plist::sha256(&source.class_bytes))));
        fields.push(("entry_bytes", Num(source.class_bytes.len().to_string())));
    } else {
        fields.push(("entry", Null));
        fields.push(("entry_sha256", s(&plist::sha256(&source.class_bytes))));
        fields.push(("entry_bytes", Num(source.class_bytes.len().to_string())));
    }
    obj(fields)
}

fn class_summary(class: &ClassFile) -> Json {
    let name = class_file::class_dotted(&class.pool, class.this_class).unwrap_or_default();
    let super_name = class_file::class_dotted(&class.pool, class.super_class).unwrap_or_default();
    let interfaces: Vec<String> = class
        .interfaces
        .iter()
        .filter_map(|index| class_file::class_dotted(&class.pool, *index))
        .collect();
    let (modules, packages) = class_file::module_and_package_names(&class.pool);
    obj(vec![
        ("name", s(&name)),
        ("super_name", s(&super_name)),
        ("interfaces", strings(&interfaces)),
        ("module_names", strings(&modules)),
        ("package_names", strings(&packages)),
        ("major_version", Num(class.major_version.to_string())),
        ("minor_version", Num(class.minor_version.to_string())),
        ("access_flags", strings(&access_flag_names(class.access_flags, false))),
        ("methods", Num(class.methods.len().to_string())),
        ("fields", Num(class.fields.len().to_string())),
    ])
}

fn method_summary(class: &ClassFile, method: &class_file::Member, index: usize) -> Json {
    let mut fields = vec![
        ("index", Num(index.to_string())),
        ("name", s(&method.name)),
        ("descriptor", s(&method.descriptor)),
        ("name_index", Num(method.name_index.to_string())),
        ("descriptor_index", Num(method.descriptor_index.to_string())),
        ("access_flags", strings(&access_flag_names(method.access_flags, true))),
        ("has_body", crate::Json::Bool(method.code.is_some())),
    ];
    if let Some(code) = &method.code {
        fields.push(("max_stack", Num(code.max_stack.to_string())));
        fields.push(("max_locals", Num(code.max_locals.to_string())));
        fields.push(("code_bytes", Num(code.bytes.len().to_string())));
        fields.push(("code_offset", Num(code.offset.to_string())));
    }
    let _ = class;
    obj(fields)
}

fn exception_regions(analysis: &pseudocode::Decompilation) -> Vec<Json> {
    analysis
        .exception_regions
        .iter()
        .map(|region| {
            obj(vec![
                ("start_pc", Num(region.start_pc.to_string())),
                ("end_pc", Num(region.end_pc.to_string())),
                ("handler_pc", Num(region.handler_pc.to_string())),
                ("catch_type", s(&region.catch_type)),
            ])
        })
        .collect()
}

fn coverage(analysis: &pseudocode::Decompilation) -> Json {
    obj(vec![
        ("state", s(analysis.coverage.state)),
        ("instructions", Num(analysis.coverage.instructions.to_string())),
        ("lowered", Num(analysis.coverage.lowered.to_string())),
        ("unsupported", Num(analysis.coverage.unsupported.to_string())),
        ("blocks", Num(analysis.coverage.blocks.to_string())),
        ("loops", Num(analysis.coverage.loops.to_string())),
        ("diagnostics", strings(&analysis.coverage.diagnostics)),
    ])
}

fn decompilation_limitations(analysis: &pseudocode::Decompilation) -> Vec<String> {
    let mut limitations = vec![
        "The method body is decompiled from the class-file bytes. No callee is resolved, inlined or executed; every call site is reported by name.".into(),
        "Exception handlers are reported as protected regions rather than as nested try and catch blocks.".into(),
    ];
    if analysis.coverage.unsupported > 0 {
        limitations.push(format!(
            "{} instruction(s) in this method are not lowered by this decompiler and are reported in the body.",
            analysis.coverage.unsupported
        ));
    }
    if !analysis.coverage.diagnostics.is_empty() {
        limitations.push(format!(
            "{} control-flow diagnostic(s) apply to this method.",
            analysis.coverage.diagnostics.len()
        ));
    }
    limitations
}

/// Render the decompiled rows as one indented text block.
fn render_body(rows: &[pseudocode::Row]) -> String {
    let mut out = String::new();
    for row in rows {
        for _ in 0..row.depth {
            out.push_str("  ");
        }
        out.push_str(&row.text);
        out.push('\n');
    }
    out
}

fn access_flag_names(flags: u16, member: bool) -> Vec<String> {
    let mut names = Vec::new();
    let table: [(u16, &str); 15] = [
        (0x0001, "public"),
        (0x0002, "private"),
        (0x0004, "protected"),
        (0x0008, "static"),
        (0x0010, "final"),
        (0x0020, if member { "synchronized" } else { "super" }),
        (0x0040, if member { "bridge" } else { "volatile" }),
        (0x0080, if member { "varargs" } else { "transient" }),
        (0x0100, "native"),
        (0x0200, "interface"),
        (0x0400, "abstract"),
        (0x0800, "strict"),
        (0x1000, "synthetic"),
        (0x2000, "annotation"),
        (0x4000, "enum"),
    ];
    for (bit, name) in table {
        if flags & bit != 0 {
            names.push(name.to_owned());
        }
    }
    names
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
