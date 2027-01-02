//! Native reading and decompilation of WebAssembly function bodies.
//!
//! One `.wasm` module is read in process: the container, the identity
//! sections and the function bodies come from the bytes of the artifact.
//! Nothing is loaded, linked, validated or executed, and no external tool is
//! consulted. The shipped interface readers (`wasm_interface.rs`,
//! `wasm_section.rs`) answer what a module declares; this lane reads what the
//! function bodies do.
//!
//! The multi-memory `memidx` immediate is a version-2 feature, so the decoder
//! reads it only when the module version word is at least 2. The module
//! version is therefore read from the artifact and honoured, never guessed.

#[path = "wasm_body/leb.rs"]
mod leb;
#[path = "wasm_body/opcodes.rs"]
mod opcodes;
#[path = "wasm_body/module.rs"]
pub(crate) mod module;
#[path = "wasm_body/decode.rs"]
mod decode;
#[path = "wasm_body/decompile.rs"]
mod decompile;

use crate::plist::{self, obj, s, strings};
use crate::Json;
use crate::Json::{Arr, Null, Num};
use crate::Result;

/// The tools this lane provides.
pub const TOOLS: &[&str] = &[
    "decompile_wasm_function",
    "persist_wasm_function",
    "read_wasm_decompilation",
];

/// Largest module this lane reads.
pub const MAX_WASM_BYTES: usize = 32 * 1024 * 1024;
/// Default number of rows one paged call returns.
pub const DEFAULT_PAGE: usize = 256;
/// Largest number of rows one paged call returns.
pub const MAX_PAGE: usize = 4_096;

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "decompile_wasm_function" => decompile_function(args),
        "persist_wasm_function" => persist_function(args),
        "read_wasm_decompilation" => read_decompilation(args),
        other => Err(format!("{other} is not provided by the WASM body reader")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

/// The bytes a call read, and where they came from.
struct Source {
    path: String,
    bytes: Vec<u8>,
}

/// Everything one analysis produced, owned so the callers can outlive the
/// borrow of the module.
struct Analysis {
    source: Source,
    artifact: Json,
    module_summary: Json,
    function: Json,
    decompilation: decompile::Decompilation,
}

/// Which function a call selected: a global index, and the defined index when
/// the function has a body (an import has none).
struct Selected {
    global_index: u32,
    defined_index: Option<usize>,
}

fn decompile_function(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let analysis = analyze(args)?;
    let rows: Vec<Json> = analysis
        .decompilation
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
    let body = render_body(&analysis.decompilation.rows);
    let result = obj(vec![
        ("schema", s("WasmFunctionDecompilation")),
        ("artifact", analysis.artifact.clone()),
        ("module", analysis.module_summary.clone()),
        ("function", analysis.function.clone()),
        ("coverage", coverage(&analysis.decompilation.coverage)),
        ("rows", Arr(rows)),
        ("body", s(&body)),
    ]);
    let evidence_id = retain_evidence(
        &analysis.source,
        args,
        "decompile_wasm_function",
        "rea.wasm-function-decompilation",
        "derived",
        &result,
        limitations(&analysis),
    )?;
    Ok(obj(vec![("evidence_id", s(&evidence_id)), ("result", result)]))
}

fn persist_function(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let analysis = analyze(args)?;
    let rows: Vec<Json> = analysis
        .decompilation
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
    let body = render_body(&analysis.decompilation.rows);
    // The full decompilation is what gets retained, so a later
    // read_wasm_decompilation can page it without reading the artifact again.
    let result = obj(vec![
        ("schema", s("WasmFunctionDecompilation")),
        ("artifact", analysis.artifact.clone()),
        ("module", analysis.module_summary.clone()),
        ("function", analysis.function.clone()),
        ("coverage", coverage(&analysis.decompilation.coverage)),
        ("rows", Arr(rows)),
        ("body", s(&body)),
    ]);
    let evidence_id = retain_evidence(
        &analysis.source,
        args,
        "persist_wasm_function",
        "rea.wasm-function-decompilation",
        "derived",
        &result,
        limitations(&analysis),
    )?;
    Ok(obj(vec![
        ("schema", s("WasmFunctionPersistReceipt")),
        ("evidence_id", s(&evidence_id)),
        ("artifact", analysis.artifact),
        ("function", analysis.function),
        ("coverage", coverage(&analysis.decompilation.coverage)),
        ("rows_retained", Num(analysis.decompilation.rows.len().to_string())),
    ]))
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
        ("schema", s("WasmDecompilationPage")),
        ("evidence_id", s(&evidence_id)),
        ("rows", Arr(page)),
        ("total", Num(rows.len().to_string())),
        ("returned", Num(returned.to_string())),
        ("coverage", normalized.get("coverage").cloned().unwrap_or(Null)),
        ("function", normalized.get("function").cloned().unwrap_or(Null)),
    ]))
}

/// Read the module, select the named function and decompile it.
fn analyze(args: &Json) -> Result<Analysis> {
    let source = load(args)?;
    let module = module::parse(&source.bytes)?;
    let selected = select_function(&module, args)?;
    let body = selected.defined_index.and_then(|defined| module.body_of_defined(defined));
    let function = function_summary(&module, &selected, body.map(|bytes| bytes.len()));
    let module_summary = module_summary(&module);
    let artifact = artifact(&source);
    let decompilation = match (selected.defined_index, body) {
        (Some(defined), Some(bytes)) => {
            let decoded = decode::decode(&module, bytes)?;
            decompile::decompile(&module, defined, &decoded)
        }
        (None, _) => imported_decompilation(&module, &selected),
        (Some(_), None) => return Err("The selected function has no body bytes.".into()),
    };
    Ok(Analysis { source, artifact, module_summary, function, decompilation })
}

/// Read the artifact within the lane's bound.
fn load(args: &Json) -> Result<Source> {
    let path = plist::opt_str(args, "path")?
        .ok_or("path is required; name a .wasm module.")?
        .to_owned();
    if path.contains('\0') {
        return Err("path contains a NUL byte.".into());
    }
    let bytes = read_file(&path, MAX_WASM_BYTES)?;
    Ok(Source { path, bytes })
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

/// Choose the function a call names.
fn select_function(module: &module::Module, args: &Json) -> Result<Selected> {
    if let Some(index) = opt_index(args, "function_index")? {
        let global = u32::try_from(index).map_err(|_| "function_index is out of range.".to_owned())?;
        return resolve_global(module, global);
    }
    let wanted = plist::opt_str(args, "function")?
        .ok_or("Name one function with function or function_index.")?
        .to_owned();
    for export in &module.exports {
        if export.kind == 0 && export.name == wanted {
            return resolve_global(module, export.index);
        }
    }
    for (index, name) in module.func_names.iter().enumerate() {
        if name.as_deref() == Some(wanted.as_str()) {
            return resolve_global(module, index as u32);
        }
    }
    Err(format!(
        "The module holds no function named {wanted}; name one with function or function_index."
    ))
}

/// Resolve a global function index to a selection.
fn resolve_global(module: &module::Module, global: u32) -> Result<Selected> {
    let total = module.total_functions();
    if global as usize >= total {
        return Err(format!(
            "Function index {global} is out of range; the module holds {total} functions."
        ));
    }
    if module.is_import(global) {
        return Ok(Selected { global_index: global, defined_index: None });
    }
    let defined = global as usize - module.imports.len();
    if defined < module.code_bodies.len() {
        return Ok(Selected { global_index: global, defined_index: Some(defined) });
    }
    Err(format!("Function index {global} has no body in this module."))
}

/// The decompilation of an imported function: it has no body, and the report
/// says so instead of pretending otherwise.
fn imported_decompilation(module: &module::Module, selected: &Selected) -> decompile::Decompilation {
    let name = display_name(module, selected.global_index).unwrap_or_else(|| format!("func{}", selected.global_index));
    decompile::Decompilation {
        rows: Vec::new(),
        coverage: decompile::Coverage {
            state: "complete",
            instructions: 0,
            lowered: 0,
            unsupported: 0,
            blocks: 0,
            loops: 0,
            diagnostics: vec![format!("{name} is an imported function; it has no body in this module.")],
        },
    }
}

/// The resolved display name of a global function index: the name-section name
/// when present, otherwise the name an export binds it to.
fn display_name(module: &module::Module, global: u32) -> Option<String> {
    if let Some(name) = module.name_of_global(global) {
        return Some(name.to_owned());
    }
    module
        .exports
        .iter()
        .find(|export| export.kind == 0 && export.index == global)
        .map(|export| export.name.clone())
}

fn function_summary(module: &module::Module, selected: &Selected, body_bytes: Option<usize>) -> Json {
    let name = match display_name(module, selected.global_index) {
        Some(name) => s(&name),
        None => Null,
    };
    let signature = module
        .signature_of_global(selected.global_index)
        .map(module::signature_text)
        .unwrap_or_else(|| "(unknown)".to_owned());
    let mut fields = vec![
        ("index", Num(selected.global_index.to_string())),
        ("name", name),
        ("signature", s(&signature)),
        ("is_import", crate::Json::Bool(selected.defined_index.is_none())),
    ];
    match body_bytes {
        Some(len) => fields.push(("body_bytes", Num(len.to_string()))),
        None => fields.push(("body_bytes", Null)),
    }
    obj(fields)
}

fn module_summary(module: &module::Module) -> Json {
    obj(vec![
        ("version", Num(module.version.to_string())),
        ("functions", Num(module.total_functions().to_string())),
        ("defined", Num(module.defined_count().to_string())),
        ("imported", Num(module.imports.len().to_string())),
        ("types", Num(module.types.len().to_string())),
        ("skipped_sections", Num(module.skipped.len().to_string())),
    ])
}

fn coverage(coverage: &decompile::Coverage) -> Json {
    obj(vec![
        ("state", s(coverage.state)),
        ("instructions", Num(coverage.instructions.to_string())),
        ("lowered", Num(coverage.lowered.to_string())),
        ("unsupported", Num(coverage.unsupported.to_string())),
        ("blocks", Num(coverage.blocks.to_string())),
        ("loops", Num(coverage.loops.to_string())),
        ("diagnostics", strings(&coverage.diagnostics)),
    ])
}

fn limitations(analysis: &Analysis) -> Vec<String> {
    let mut out = vec![
        "The function body is decompiled from the module bytes. No callee is resolved, inlined or executed; every call site is reported by name or index.".to_string(),
        "The module is not validated, linked or executed; the decompilation reads the bytes and does not claim they are well formed.".to_string(),
    ];
    if analysis.decompilation.coverage.unsupported > 0 {
        out.push(format!(
            "{} instruction(s) in this function are not lowered by this decompiler and are reported in the body.",
            analysis.decompilation.coverage.unsupported
        ));
    }
    if !analysis.decompilation.coverage.diagnostics.is_empty() {
        out_push_diagnostic(&mut out, analysis.decompilation.coverage.diagnostics.len());
    }
    out
}

fn out_push_diagnostic(out: &mut Vec<String>, count: usize) {
    out.push(format!("{count} control-flow diagnostic(s) apply to this function."));
}

/// Create the Evidence record for one decompilation and retain it.
fn retain_evidence(
    source: &Source,
    args: &Json,
    operation: &str,
    predicate: &str,
    confidence: &str,
    result: &Json,
    limitations: Vec<String>,
) -> Result<String> {
    let record = crate::evidence_bundle::create_evidence_record(
        subject(&source),
        provider(),
        predicate,
        operation,
        args.clone(),
        artifact(&source),
        result.clone(),
        confidence,
        "shipped-artifact",
        Null,
        limitations,
    )?;
    let evidence_id = record
        .get("evidence_id")
        .map_err(|_| "The decompilation Evidence record has no ID.".to_owned())?
        .text()
        .map_err(|_| "The decompilation Evidence record has no ID.".to_owned())?
        .to_owned();
    crate::evidence_bundle::retain_session_evidence(vec![record], Vec::new())?;
    Ok(evidence_id)
}

fn provider() -> Json {
    obj(vec![
        ("id", s("rea-native-wasm-decompiler")),
        ("name", s("REA native WASM function-body decompiler")),
        ("version", s("1")),
    ])
}

fn subject(source: &Source) -> Json {
    obj(vec![
        (
            "identity",
            obj(vec![
                ("kind", s("file")),
                ("format", s("file")),
                ("sha256", s(&plist::sha256(&source.bytes))),
                ("selection", Null),
                ("architecture", Null),
            ]),
        ),
        (
            "name",
            s(
                std::path::Path::new(&source.path)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("module.wasm"),
            ),
        ),
        ("local_path", s(&source.path)),
    ])
}

fn artifact(source: &Source) -> Json {
    obj(vec![
        ("path", s(&source.path)),
        ("sha256", s(&plist::sha256(&source.bytes))),
        ("bytes", Num(source.bytes.len().to_string())),
    ])
}

/// Render the decompiled rows as one indented text block.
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

/// Read an optional integer argument, so that a caller can name a function
/// index without spelling it as text.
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