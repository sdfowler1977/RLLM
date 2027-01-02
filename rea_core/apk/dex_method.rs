//! Structured decompilation of one DEX method body, with Evidence retention.
//!
//! `decompile_dex_method` and `persist_dex_method` build the decompilation of
//! one named method from the structured instruction decode that `dex_model`
//! retains per method (`Method.code_instructions`) and the method's reference
//! table (`Method.refs`), resolving every reference against the image tables.
//! The legacy renderer in `super::decompile` re-parses the rendered smali text
//! back into structure; the path in this module does not — the smali text is
//! carried as the source rendering of the same decode, never as its input.
//!
//! Both tools retain the full decompilation as an Evidence record, so a later
//! `get_evidence_bundle` read re-reads it without the artifact.

use super::{
    apk_analysis_evidence, candidates_of, catch_handlers_omitted, defined_classes, evidence_id,
    expect_keys, load_apk, required, selected_index, n, obj, s, Loaded,
};
use crate::dex_model::{self, Class, CodeInstruction, Image, Method, Ref};
use crate::Json;

/// One selection: the loaded artifact, the decompilation built from it, and
/// the identity the persist receipt reports.
struct Analyzed {
    loaded: Loaded,
    result: Json,
    coverage: Json,
    instruction_rows: usize,
    class_name: String,
    method_signature: String,
}

/// Decompile one named Android DEX method and return the decompilation.
pub fn decompile_method(args: &Json) -> Result<Json, String> {
    let analyzed = analyze(args)?;
    let evidence = apk_analysis_evidence(
        "decompile_dex_method",
        args,
        &analyzed.loaded,
        analyzed.result.clone(),
        "derived",
    )?;
    let evidence_id = evidence_id(&evidence)?;
    crate::evidence_bundle::retain_session_evidence(vec![evidence], Vec::new())?;
    Ok(obj(&[
        ("operation", s("decompile_dex_method")),
        ("evidence_id", s(&evidence_id)),
        ("subject", subject(&analyzed.loaded)),
        (
            "limitations",
            Json::Arr(analyzed.loaded.notes.iter().cloned().map(s).collect()),
        ),
        ("normalized_result", analyzed.result),
    ]))
}

/// Persist one named Android DEX method decompilation and return a receipt.
pub fn persist_method(args: &Json) -> Result<Json, String> {
    let analyzed = analyze(args)?;
    let evidence = apk_analysis_evidence(
        "persist_dex_method",
        args,
        &analyzed.loaded,
        analyzed.result.clone(),
        "derived",
    )?;
    let evidence_id = evidence_id(&evidence)?;
    crate::evidence_bundle::retain_session_evidence(vec![evidence], Vec::new())?;
    Ok(obj(&[
        ("schema", s("DexMethodPersistReceipt")),
        ("evidence_id", s(&evidence_id)),
        ("subject", subject(&analyzed.loaded)),
        ("class", s(&analyzed.class_name)),
        ("method", s(&analyzed.method_signature)),
        ("coverage", analyzed.coverage),
        ("instructions_retained", n(analyzed.instruction_rows)),
        (
            "limitations",
            Json::Arr(analyzed.loaded.notes.iter().cloned().map(s).collect()),
        ),
    ]))
}

/// Load the artifact, select the named method and build its decompilation.
fn analyze(args: &Json) -> Result<Analyzed, String> {
    let map = expect_keys(args, &["path", "class_name", "method_name", "overload_index"])?;
    let loaded = load_apk(required(map, "path")?)?;
    let class_name = required(map, "class_name")?;
    let method_name = required(map, "method_name")?;
    if class_name.is_empty() || method_name.is_empty() {
        return Err("class_name and method_name must be non-empty".into());
    }
    let found = defined_classes(&loaded, class_name)?;
    if found.is_empty() {
        return Err(format!(
            "Exact class not found: {class_name}; use search_android_classes to discover fully qualified names."
        ));
    }
    if found.len() > 1 {
        return Err(format!(
            "Class {class_name} is defined {} times; the request has no dex selector.",
            found.len()
        ));
    }
    let (image, class) = found[0];
    let candidates = candidates_of(class, method_name);
    if candidates.is_empty() {
        return Err(format!(
            "Method {class_name}.{method_name} was not found; inspect_android_class lists available methods."
        ));
    }
    let index = selected_index(map, method_name, &candidates)?;
    let method = candidates[index];
    let (result, coverage, instruction_rows) =
        decompilation(image, class, method, index, candidates.len());
    let class_dotted = class.dotted.clone();
    let method_signature = method.signature.clone();
    Ok(Analyzed {
        loaded,
        result,
        coverage,
        instruction_rows,
        class_name: class_dotted,
        method_signature,
    })
}

/// Build the decompilation object, its coverage report and the retained row
/// count. The instruction rows come from the structured decode; the smali and
/// Rust renderings are carried as renderings of the same decode.
fn decompilation(
    image: &Image,
    class: &Class,
    method: &Method,
    overload_index: usize,
    overload_count: usize,
) -> (Json, Json, usize) {
    let instruction_rows: Vec<Json> = method
        .code_instructions
        .iter()
        .map(instruction_row)
        .collect();
    let reference_rows: Vec<Json> = method
        .refs
        .iter()
        .map(|reference| reference_row(image, reference))
        .collect();
    let instruction_count = instruction_rows.len();
    let text = dex_model::wrap_method(method, &class.descriptor);
    let omitted = catch_handlers_omitted(method.smali_status, method.tries, &text);
    let mut markers: Vec<String> = method.markers.clone();
    if omitted {
        markers.push("catch_handlers_omitted".into());
    }
    let rust = super::decompile::render(image, class, method);
    markers.extend(rust.markers.iter().cloned());
    let state = if method.unavailable.is_some() {
        "no_body"
    } else if method.smali_status == "complete"
        && method.refs_complete
        && rust.status == "complete"
        && markers.is_empty()
    {
        "complete"
    } else {
        "partial"
    };
    let coverage = obj(&[
        ("state", s(state)),
        ("instruction_rows", n(instruction_rows.len())),
        ("reference_rows", n(reference_rows.len())),
        ("references_complete", Json::Bool(method.refs_complete)),
        (
            "unavailable_reason",
            match &method.unavailable {
                Some(reason) => s(reason),
                None => Json::Null,
            },
        ),
        (
            "markers",
            Json::Arr(markers.iter().cloned().map(s).collect()),
        ),
    ]);
    let result = obj(&[
        ("schema", s("DexMethodDecompilation")),
        (
            "class",
            obj(&[
                ("name", s(&class.dotted)),
                ("descriptor", s(&class.descriptor)),
                ("access_flags", s(dex_model::method_flags(class.access))),
            ]),
        ),
        (
            "method",
            obj(&[
                ("name", s(&method.name)),
                ("descriptor", s(&method.descriptor)),
                ("signature", s(&method.signature)),
                ("access_flags", s(dex_model::method_flags(method.access))),
                ("is_constructor", Json::Bool(method.constructor)),
                ("overload_index", n(overload_index)),
                ("overload_count", n(overload_count)),
                (
                    "registers",
                    match method.registers {
                        Some(registers) => n(registers),
                        None => Json::Null,
                    },
                ),
                (
                    "ins_words",
                    match method.ins_words {
                        Some(ins_words) => n(ins_words),
                        None => Json::Null,
                    },
                ),
                (
                    "outs",
                    match method.outs {
                        Some(outs) => n(outs),
                        None => Json::Null,
                    },
                ),
                ("tries", n(method.tries)),
                (
                    "code_units",
                    match method.code_units {
                        Some(code_units) => n(code_units),
                        None => Json::Null,
                    },
                ),
            ]),
        ),
        ("coverage", coverage.clone()),
        ("instructions", Json::Arr(instruction_rows)),
        ("references", Json::Arr(reference_rows)),
        (
            "rust_source",
            obj(&[
                ("status", s(rust.status)),
                ("text", s(rust.text)),
            ]),
        ),
        (
            "smali",
            obj(&[
                ("status", s(if omitted { "partial" } else { method.smali_status })),
                ("text", s(&method.smali)),
            ]),
        ),
    ]);
    (result, coverage, instruction_count)
}

/// One decoded instruction, reported as structure.
fn instruction_row(instruction: &CodeInstruction) -> Json {
    obj(&[
        ("pc", n(instruction.pc)),
        ("mnemonic", s(&instruction.mnemonic)),
        ("operands", s(&instruction.operands)),
        ("width", n(instruction.width)),
    ])
}

/// One reference of the method, resolved against the image tables. The
/// `opcode` is the decoder's invoke constant, empty for field and type
/// references; `kind` is the classification.
fn reference_row(image: &Image, reference: &Ref) -> Json {
    let (kind, index, target) = if let Some(index) = reference.method {
        let target = image.methods.get(index as usize).map(|method| {
            format!(
                "{}->{}{}",
                method.class_desc, method.name, method.descriptor
            )
        });
        ("method", Some(index), target)
    } else if let Some(index) = reference.field {
        let target = image
            .fields
            .get(index as usize)
            .map(|field| format!("{}->{}:{}", field.class_desc, field.name, field.type_desc));
        ("field", Some(index), target)
    } else if let Some(index) = reference.ty {
        let target = image.types.get(index as usize).cloned();
        ("type", Some(index), target)
    } else {
        ("unresolved", None, None)
    };
    obj(&[
        ("pc", n(reference.pc)),
        ("opcode", s(reference.opcode)),
        ("kind", s(kind)),
        (
            "table_index",
            match index {
                Some(index) => n(index),
                None => Json::Null,
            },
        ),
        (
            "target",
            match target {
                Some(target) => s(&target),
                None => Json::Null,
            },
        ),
    ])
}

fn subject(loaded: &Loaded) -> Json {
    obj(&[
        ("path", s(&loaded.path)),
        ("sha256", s(&loaded.sha256)),
        ("format", s("apk")),
    ])
}