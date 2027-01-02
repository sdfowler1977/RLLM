//! Native reading and decompilation of managed (.NET) method bodies.
//!
//! One managed PE image (a `.dll` or `.exe`) is read in process: the PE and
//! CLI headers, the metadata table stream and the method bodies come from the
//! bytes of the artifact. Nothing is loaded, linked, verified or executed, and
//! no external decompiler is consulted.

#[path = "cil/image.rs"]
pub(crate) mod image;
#[path = "cil/opcodes.rs"]
mod opcodes;
#[path = "cil/decode.rs"]
pub(crate) mod decode;
#[path = "cil/decompile.rs"]
mod decompile;

use crate::plist::{self, obj, s, strings};
use crate::Json;
use crate::Json::{Arr, Bool, Num, Null};
use crate::Result;
use image::Image;
use image::MethodDefInfo;

/// The tools this lane provides.
pub const TOOLS: &[&str] = &[
    "decompile_cil_method",
    "read_cil_decompilation",
    "read_cil_control_flow",
];

/// Default number of rows one paged call returns.
pub const DEFAULT_PAGE: usize = 256;
/// Largest number of rows one paged call returns.
pub const MAX_PAGE: usize = 4_096;

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "decompile_cil_method" => decompile_method(args),
        "read_cil_decompilation" => read_decompilation(args),
        "read_cil_control_flow" => read_control_flow(args),
        other => Err(format!("{other} is not provided by the CIL reader")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

/// The bytes a call read, the parsed image over them, and the decoded and
/// analysed body of the selected method.
struct Prepared {
    path: String,
    file_bytes: Vec<u8>,
    image: Image,
    method: MethodDefInfo,
    body: decode::Body,
    analysis: decompile::Decompilation,
}

fn decompile_method(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let prepared = load(args)?;
    let rows: Vec<Json> = prepared
        .analysis
        .rows
        .iter()
        .map(|row| {
            obj(vec![
                ("index", Num(row.index.to_string())),
                ("offset", Num(row.offset.to_string())),
                ("opcode_offset", match row.opcode_offset {
                    Some(offset) => Num(offset.to_string()),
                    None => Null,
                }),
                // The opcode is a plain decimal number. A hex token such as
                // 0x2a is not valid JSON, and Json::Num serializes its text
                // verbatim, so the row would not parse on the wire.
                ("opcode", match row.opcode {
                    Some(opcode) => Num(opcode.to_string()),
                    None => Null,
                }),
                ("mnemonic", s(&row.mnemonic)),
                ("kind", s(row.kind)),
                ("stack_before", opt_num(row.stack_before)),
                ("stack_after", opt_num(row.stack_after)),
                ("text", s(&row.text)),
            ])
        })
        .collect();
    let body = render_body(&prepared.analysis.rows);
    let result = obj(vec![
        ("schema", s("CilMethodDecompilation")),
        ("artifact", artifact(&prepared)),
        ("image", image_summary(&prepared.image)),
        ("method", method_summary(&prepared)),
        ("coverage", coverage(&prepared.analysis)),
        ("rows", Arr(rows)),
        ("body", s(&body)),
        ("blocks", Arr(block_rows(&prepared.analysis))),
        ("exception_regions", Arr(exception_regions(&prepared.analysis))),
    ]);
    let record = crate::evidence_bundle::create_evidence_record(
        subject(&prepared),
        provider(),
        "rea.cil-method-decompilation",
        "decompile_cil_method",
        args.clone(),
        artifact(&prepared),
        result.clone(),
        "derived",
        "shipped-artifact",
        Null,
        decompilation_limitations(&prepared),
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
        ("schema", s("CilMethodDecompilationPage")),
        ("evidence_id", s(&evidence_id)),
        ("rows", Arr(page)),
        ("total", Num(rows.len().to_string())),
        ("returned", Num(returned.to_string())),
        ("coverage", normalized.get("coverage").cloned().unwrap_or(Null)),
        ("method", normalized.get("method").cloned().unwrap_or(Null)),
    ]))
}

fn read_control_flow(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let prepared = load(args)?;
    Ok(obj(vec![
        ("schema", s("CilMethodControlFlow")),
        ("artifact", artifact(&prepared)),
        ("image", image_summary(&prepared.image)),
        ("method", method_summary(&prepared)),
        ("coverage", coverage(&prepared.analysis)),
        ("blocks", Arr(block_rows(&prepared.analysis))),
        ("edges", Arr(edge_rows(&prepared.analysis))),
        ("exception_regions", Arr(exception_regions(&prepared.analysis))),
    ]))
}

/// Read the artifact, parse the image, select the named method and decode and
/// analyse its body.
fn load(args: &Json) -> Result<Prepared> {
    let path = plist::opt_str(args, "path")?
        .ok_or("path is required; name a managed PE image (.dll or .exe).")?
        .to_owned();
    if path.contains('\0') {
        return Err("path contains a NUL byte.".into());
    }
    let file_bytes = read_file(&path, image::MAX_IMAGE_BYTES)?;
    let image = Image::parse(file_bytes.clone())?;
    let method = select_method(&image, args)?;
    if method.rva == 0 {
        return Err(format!(
            "The method {} (MethodDef rid {}) has no body; it is abstract, external or a marshalled stub.",
            method.name, method.rid
        ));
    }
    let mut body = decode::decode(&image, method.rva)?;
    let analysis = decompile::analyze(&image, method.rva, &mut body)?;
    Ok(Prepared {
        path,
        file_bytes,
        image,
        method,
        body,
        analysis,
    })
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

/// Choose the method a call names: by method_token, or by name with an
/// optional declaring-type filter. An ambiguous name refuses with the
/// candidate tokens and declaring types.
fn select_method(image: &Image, args: &Json) -> Result<MethodDefInfo> {
    if let Some(token) = opt_token(args, "method_token")? {
        return match image.method_by_token(token) {
            Some(method) => Ok(method),
            None => Err(format!(
                "The image holds no MethodDef row for method_token {token:#010x}; it holds {} MethodDef rows.",
                image.method_count()
            )),
        };
    }
    let wanted = plist::opt_str(args, "method")?
        .ok_or("Name one method with method_token or method; the image holds no single implicit method.")?
        .to_owned();
    let mut candidates = image.methods_named(&wanted);
    if candidates.is_empty() {
        return Err(format!("The image holds no method named {wanted}."));
    }
    let type_filter = plist::opt_str(args, "type_name")?.map(str::to_owned);
    if let Some(type_name) = &type_filter {
        candidates.retain(|rid| {
            image
                .declaring_type(*rid)
                .is_some_and(|owner| owner == *type_name || owner.rsplit('.').next() == Some(type_name.as_str()))
        });
        if candidates.is_empty() {
            let listed = candidate_list(image, &wanted);
            return Err(format!(
                "The image holds no method named {wanted} declared by {type_name}. The named methods are: {listed}."
            ));
        }
    }
    if candidates.len() > 1 {
        let listed = candidate_list(image, &wanted);
        let remedy = if type_filter.is_some() {
            "method_token"
        } else {
            "type_name or method_token"
        };
        return Err(format!(
            "The image holds {} methods named {wanted}; name one with {remedy}. The candidates are: {listed}.",
            candidates.len()
        ));
    }
    let rid = candidates.remove(0);
    match image.method_by_token(u32::try_from(rid).unwrap_or(0)) {
        Some(method) => Ok(method),
        None => Err(format!("MethodDef rid {rid} could not be read back.")),
    }
}

fn candidate_list(image: &Image, wanted: &str) -> String {
    image
        .methods_named(wanted)
        .iter()
        .take(8)
        .map(|rid| {
            let token = 0x0600_0000u32 | u32::try_from(*rid).unwrap_or(0);
            match image.declaring_type(*rid) {
                Some(owner) => format!("{token:#010x} ({owner})"),
                None => format!("{token:#010x} (unknown declaring type)"),
            }
        })
        .collect::<Vec<String>>()
        .join(", ")
}

/// Read an optional method token, accepting a decimal or `0x`-hex number or
/// its string form.
fn opt_token(args: &Json, key: &str) -> Result<Option<u32>> {
    let Json::Obj(map) = args else {
        return Err("Expected object".into());
    };
    let raw = match map.get(key) {
        None | Some(Json::Null) => return Ok(None),
        Some(Json::Num(text)) => text.clone(),
        Some(Json::Str(text)) => text.clone(),
        Some(_) => return Err(format!("{key} must be a whole number")),
    };
    let parsed = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
    } else {
        raw.parse::<u32>()
    };
    parsed.map(Some).map_err(|_| format!("{key} must be a whole number"))
}

fn opt_num(value: Option<usize>) -> Json {
    match value {
        Some(value) => Num(value.to_string()),
        None => Null,
    }
}

fn index_list(values: &[usize]) -> Json {
    Arr(values.iter().map(|value| Num(value.to_string())).collect())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn provider() -> Json {
    obj(vec![
        ("id", s("rea-native-cil-decompiler")),
        ("name", s("REA native CIL method decompiler")),
        ("version", s("1")),
    ])
}

fn architecture(img: &Image) -> Option<&'static str> {
    match img.machine {
        0x014c => Some("x86"),
        0x8664 => Some("x86_64"),
        0x01c0 | 0x01c4 => Some("arm"),
        0xaa64 => Some("arm64"),
        _ => None,
    }
}

fn subject(prepared: &Prepared) -> Json {
    obj(vec![
        (
            "identity",
            obj(vec![
                ("kind", s("file")),
                ("format", s("pe")),
                ("sha256", s(&plist::sha256(&prepared.file_bytes))),
                ("selection", Null),
                (
                    "architecture",
                    match architecture(&prepared.image) {
                        Some(value) => s(value),
                        None => Null,
                    },
                ),
            ]),
        ),
        (
            "name",
            s(
                std::path::Path::new(&prepared.path)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("image"),
            ),
        ),
        ("local_path", s(&prepared.path)),
    ])
}

fn artifact(prepared: &Prepared) -> Json {
    obj(vec![
        ("path", s(&prepared.path)),
        ("sha256", s(&plist::sha256(&prepared.file_bytes))),
        ("bytes", Num(prepared.file_bytes.len().to_string())),
    ])
}

fn image_summary(img: &Image) -> Json {
    obj(vec![
        ("module", match img.module_name() {
            Some(name) => s(&name),
            None => Null,
        }),
        ("metadata_version", s(&img.metadata_version)),
        ("methods", Num(img.method_count().to_string())),
    ])
}

fn method_summary(prepared: &Prepared) -> Json {
    let img = &prepared.image;
    let method = &prepared.method;
    let header = &prepared.body.header;
    let token = 0x0600_0000u32 | u32::try_from(method.rid).unwrap_or(0);
    let shape = img.own_shape(method.rid);
    let signature = img.method_signature(method.rid);
    obj(vec![
        ("rid", Num(method.rid.to_string())),
        ("token", s(&format!("{token:#010x}"))),
        ("name", s(&method.name)),
        ("declaring_type", match img.declaring_type(method.rid) {
            Some(owner) => s(&owner),
            None => Null,
        }),
        ("flags", Num(method.flags.to_string())),
        ("rva", Num(method.rva.to_string())),
        ("signature", match signature {
            Some(bytes) => s(&hex(bytes)),
            None => Null,
        }),
        ("stack_arguments", match shape {
            Some((arguments, _)) => Num(arguments.to_string()),
            None => Null,
        }),
        ("return_slots", match shape {
            Some((_, returns)) => Num(returns.to_string()),
            None => Null,
        }),
        ("locals", match img.local_count(header.local_sig) {
            Some(count) => Num(count.to_string()),
            None => Null,
        }),
        ("local_sig", s(&format!("{:08x}", header.local_sig))),
        ("max_stack", opt_num(header.max_stack)),
        ("code_size", Num(header.code_size.to_string())),
        ("header_bytes", Num(header.header_bytes.to_string())),
        ("tiny_header", Bool(header.tiny)),
        ("init_locals", Bool(header.init_locals)),
        ("has_exception_sections", Bool(header.more_sects)),
    ])
}

fn coverage(analysis: &decompile::Decompilation) -> Json {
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

fn exception_regions(analysis: &decompile::Decompilation) -> Vec<Json> {
    analysis
        .exception_regions
        .iter()
        .map(|region| {
            obj(vec![
                ("kind", s(region.kind)),
                ("try_start", Num(region.try_start.to_string())),
                ("try_end", Num(region.try_end.to_string())),
                ("try_len", Num(region.try_len.to_string())),
                ("handler_start", Num(region.handler_start.to_string())),
                ("handler_end", Num(region.handler_end.to_string())),
                ("handler_len", Num(region.handler_len.to_string())),
                ("catch_type", s(&region.catch_type)),
                ("dispatch", s(region.dispatch)),
            ])
        })
        .collect()
}

fn block_rows(analysis: &decompile::Decompilation) -> Vec<Json> {
    analysis
        .blocks
        .iter()
        .map(|block| {
            obj(vec![
                ("start", Num(block.start.to_string())),
                ("end", Num(block.end.to_string())),
                ("first", Num(block.first.to_string())),
                ("last", Num(block.last.to_string())),
                ("succs", index_list(&block.succs)),
                ("preds", index_list(&block.preds)),
                ("reachable", Bool(block.reachable)),
                ("handler", match block.handler {
                    Some(index) => Num(index.to_string()),
                    None => Null,
                }),
            ])
        })
        .collect()
}

fn edge_rows(analysis: &decompile::Decompilation) -> Vec<Json> {
    analysis
        .edges
        .iter()
        .map(|edge| {
            obj(vec![
                ("source_il", Num(edge.source_il.to_string())),
                ("opcode", Num(edge.opcode.to_string())),
                ("mnemonic", s(&edge.mnemonic)),
                ("kind", s(edge.kind)),
                ("target_il", match edge.target_il {
                    Some(target) => Num(target.to_string()),
                    None => Null,
                }),
                ("target_status", s(edge.target_status)),
            ])
        })
        .collect()
}

/// Render the decompiled rows as one text block.
fn render_body(rows: &[decompile::Row]) -> String {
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

fn decompilation_limitations(prepared: &Prepared) -> Vec<String> {
    let analysis = &prepared.analysis;
    let mut limitations = vec![
        "The method body is decompiled from the image bytes. No callee is resolved, inlined or executed; every call site is reported by name.".into(),
        "Exception handlers are reported as protected regions and transfer edges rather than as nested try and catch blocks.".into(),
        "Value-type instructions carry a fixed single-slot stack effect; a multi-word value type is not tracked slot by slot.".into(),
    ];
    if analysis.coverage.unsupported > 0 {
        limitations.push(format!(
            "{} instruction(s) in this method have no known stack effect and are reported in the body.",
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