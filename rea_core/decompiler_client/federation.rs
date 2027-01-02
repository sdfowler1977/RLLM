//! MCP federation with floor tools: consume a floor tool server's analysis
//! output through the native MCP transport, normalize it into REA's Evidence
//! model, and layer in-process certification over the normalized output.
//!
//! The federation collector is the `federation_certify` tool on this module's
//! dispatch surface. One call consumes one floor tool operation through
//! `mcp_transport::call`, verifies and normalizes the sealed floor Evidence
//! record, and — when a local document and procedure are supplied — runs
//! `certify_pseudo_code` through `crate::procedures::call` and layers the real
//! certificate verdict over the normalized output inside one sealed Evidence
//! record. Pure std only; every published field is measured, copied, or
//! derived from the floor record and the certificate itself.
//!
//! Honest limitation: the JEB floor tool server listens on port 8425, which
//! was CLOSED on the analysis host when this module was built. No live floor
//! session is claimed here; when the server is unreachable the consume stage
//! reports the transport's own error envelope behind a federation marker.

use super::{
    as_object, empty_object, get, nonnegative_integer, number, object, optional_text,
    reject_unknown, required_text, text, Result,
};
use crate::Json;

/// The federation collector: consume one floor tool operation, normalize the
/// sealed floor output, layer certification when requested, and seal the
/// combined federation Evidence record.
pub(super) fn consume_and_certify(args: &Json) -> Result<Json> {
    let fields = as_object(args)?;
    reject_unknown(
        fields,
        &["tool", "arguments", "document", "function", "mode"],
    )?;
    let floor_tool = required_text(args, "tool")?;
    if floor_tool.is_empty() {
        return Err("federation floor tool must not be empty".into());
    }
    let floor_arguments = match args.get("arguments") {
        Ok(value) => {
            as_object(value)?;
            value.clone()
        }
        Err(_) => empty_object(),
    };
    // Consume the floor tool's analysis output through the native MCP transport.
    let floor_record = super::mcp_transport::call(floor_tool, &floor_arguments).map_err(|error| {
        format!("federation consume failed for floor tool {floor_tool}: {error}")
    })?;
    // Normalize the sealed floor output into REA's Evidence model.
    let report = normalize_floor_record(floor_tool, &floor_record)?;
    // Layer in-process certification over the normalized output when a local
    // document and procedure are supplied.
    let document = optional_text(args, "document")?;
    let function = optional_text(args, "function")?;
    let mode = optional_text(args, "mode")?;
    match (document, function) {
        (Some(_), None) => {
            return Err(
                "federation certification needs both document and function; function is missing"
                    .into(),
            )
        }
        (None, Some(_)) => {
            return Err(
                "federation certification needs both document and function; document is missing"
                    .into(),
            )
        }
        (Some(_), Some(_)) | (None, None) => {}
    }
    let certificate = match (document, function) {
        (Some(document), Some(function)) => Some(certify_over(document, function, mode)?),
        _ => None,
    };
    let mut parameter_fields: Vec<(&str, Json)> =
        vec![("floor_tool", text(floor_tool)), ("floor_arguments", floor_arguments)];
    if let Some(value) = document {
        parameter_fields.push(("document", text(value)));
    }
    if let Some(value) = function {
        parameter_fields.push(("function", text(value)));
    }
    if let Some(value) = mode {
        parameter_fields.push(("mode", text(value)));
    }
    let mut limitations = Vec::new();
    if certificate.is_none() {
        limitations.push(
            "no in-process certificate is attached; certification runs when document and function are supplied".to_string(),
        );
    }
    compose_record(
        object(parameter_fields),
        &floor_record,
        &report,
        certificate.as_ref(),
        limitations,
    )
}

/// Verify the sealed floor Evidence record and report every measured field
/// this federation needs to keep. Nothing is invented: the source tool is the
/// tool this module called, the evidence identity fields are copied from the
/// floor record verbatim, and the floor result itself is carried through.
fn normalize_floor_record(floor_tool: &str, floor_record: &Json) -> Result<Json> {
    let fields = as_object(floor_record)?;
    if !fields.contains_key("evidence_format") {
        return Err("floor record is not a sealed Evidence record; evidence_format is missing".into());
    }
    let format = match get(floor_record, "evidence_format") {
        Json::Str(value) => value.parse::<u64>().map_err(|_| {
            format!("floor record evidence_format is not a number: {value}")
        })?,
        Json::Num(value) => value
            .parse::<u64>()
            .map_err(|_| format!("floor record evidence_format is not a number: {value}"))?,
        _ => {
            return Err(
                "floor record evidence_format must be a number or numeric string".into(),
            )
        }
    };
    if format != 2 {
        return Err(format!(
            "floor record evidence_format must be 2, found {format}"
        ));
    }
    let evidence_id = match get(floor_record, "evidence_id") {
        Json::Str(value) => value.clone(),
        Json::Num(value) => value.clone(),
        _ => return Err("floor record evidence_id is missing or not text".into()),
    };
    if !evidence_id.starts_with("ev_") {
        return Err(format!(
            "floor record evidence_id is not a content-addressed ev_ record: {evidence_id}"
        ));
    }
    if !fields.contains_key("subject") || !fields.contains_key("provider") {
        return Err(
            "floor record is not a sealed Evidence record; subject or provider is missing"
                .into(),
        );
    }
    let subject = get(floor_record, "subject");
    let operation = get(floor_record, "operation").clone();
    let measured = nonnegative_integer(get(floor_record, "measured_at")).unwrap_or(0);
    Ok(object(vec![
        ("source_tool", text(floor_tool)),
        ("floor_evidence_id", text(evidence_id)),
        ("floor_operation", operation),
        ("floor_subject", subject.clone()),
        ("floor_provider", get(floor_record, "provider").clone()),
        ("floor_measured_at", number(measured)),
        ("floor_normalized_result", get(floor_record, "normalized_result").clone()),
    ]))
}

/// Run the real in-process certificate over the consumed document and
/// procedure. This is the production `certify_pseudo_code` pipeline itself —
/// the same one every other certified surface reaches — so the layered
/// verdict is measured, never proxied.
fn certify_over(document: &str, function: &str, mode: Option<&str>) -> Result<Json> {
    let mut fields: Vec<(&str, Json)> =
        vec![("document", text(document)), ("function", text(function))];
    if let Some(mode) = mode {
        fields.push(("mode", text(mode)));
    }
    crate::procedures::call("certify_pseudo_code", &object(fields))
}

/// Seal the combined federation record through this module's own Evidence
/// builder, so the published output is a genuine sealed Evidence record of
/// this service carrying the floor record, the normalized report and the
/// certificate verdict, instead of an ad-hoc payload.
fn compose_record(
    params: Json,
    floor_record: &Json,
    report: &Json,
    certificate: Option<&Json>,
    limitations: Vec<String>,
) -> Result<Json> {
    let mut raw: Vec<(&str, Json)> = vec![
        ("floor_record", floor_record.clone()),
        ("federation_report", report.clone()),
    ];
    if let Some(certificate) = certificate {
        raw.push(("certificate", certificate.clone()));
    }
    Ok(super::evidence_result(
        "federation_certify",
        params,
        object(raw),
        report.clone(),
        None,
        false,
        limitations,
    ))
}

#[cfg(test)]
mod tests {
    use super::{certify_over, normalize_floor_record};
    use super::super::{empty_object, get, number, object, text};
    use crate::Json;

    const MINIMAL_ELF_BASE: u64 = 0x40_0000;
    const MINIMAL_ELF_CODE_OFFSET: u64 = 120;
    const MINIMAL_ELF_ENTRY: u64 = MINIMAL_ELF_BASE + MINIMAL_ELF_CODE_OFFSET;

    /// Build a realistic captured floor-tool output payload: a sealed Evidence
    /// record of the shape a floor tool server emits, sealed through REA's own
    /// sealer so the evidence identity is a genuine content-addressed ev_ record.
    fn sealed_floor_fixture() -> Json {
        let fixture = object(vec![
            ("evidence_format", number(2)),
            ("subject", text("floor-tool://jeb/analysis")),
            ("provider", text("floor-tool-provider")),
            ("predicate_type", text("observation")),
            ("operation", text("list_units")),
            ("parameters", empty_object()),
            ("raw_result", empty_object()),
            ("normalized_result", object(vec![("units", number(3))])),
            ("confidence", text("observed")),
            ("authority", text("shipped-artifact")),
            ("measured_at", number(1_765_944_000)),
            ("limitations", Json::Arr(Vec::new())),
        ]);
        crate::evidence_bundle::seal_evidence_record(fixture)
    }

    /// Assert a certificate carries real measured verdict fields: a graded
    /// verdict from the known verdict set, the procedure object, and the claims
    /// array the certificate itself measured.
    fn assert_measured_verdict(certificate: &Json, label: &str) {
        let grade = match get(certificate, "grade") {
            Json::Str(value) => value.clone(),
            other => panic!("{label}: certificate grade is not text: {other:?}"),
        };
        assert!(
            ["certified", "certified-with-gaps", "contradicted", "unverified"]
                .contains(&grade.as_str()),
            "{label}: grade must be a measured verdict, found {grade}"
        );
        assert!(
            matches!(get(certificate, "procedure"), Json::Obj(_)),
            "{label}: certificate must carry the procedure object"
        );
        assert!(
            matches!(get(certificate, "claims"), Json::Arr(_)),
            "{label}: certificate must carry the claims array"
        );
    }

    /// Build a minimal x86-64 ELF at test runtime: an ELF64 header, one PT_LOAD
    /// program header mapping the whole image, and `mov eax, 42; ret`. Pure
    /// std; no external assembler and no pre-built fixture file.
    fn minimal_x86_64_elf() -> Vec<u8> {
        let file_size = MINIMAL_ELF_CODE_OFFSET + 6;
        let mut image: Vec<u8> = Vec::new();
        // e_ident
        image.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        image.extend_from_slice(&[0u8; 8]);
        // e_type = ET_EXEC, e_machine = x86-64, e_version = 1
        image.extend_from_slice(&2u16.to_le_bytes());
        image.extend_from_slice(&0x3eu16.to_le_bytes());
        image.extend_from_slice(&1u32.to_le_bytes());
        // e_entry, e_phoff = 64, e_shoff = 0
        image.extend_from_slice(&MINIMAL_ELF_ENTRY.to_le_bytes());
        image.extend_from_slice(&64u64.to_le_bytes());
        image.extend_from_slice(&0u64.to_le_bytes());
        // e_flags = 0
        image.extend_from_slice(&0u32.to_le_bytes());
        // e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx
        image.extend_from_slice(&64u16.to_le_bytes());
        image.extend_from_slice(&56u16.to_le_bytes());
        image.extend_from_slice(&1u16.to_le_bytes());
        image.extend_from_slice(&64u16.to_le_bytes());
        image.extend_from_slice(&0u16.to_le_bytes());
        image.extend_from_slice(&0u16.to_le_bytes());
        // program header: PT_LOAD, PF_R|PF_X, maps the whole file at BASE
        image.extend_from_slice(&1u32.to_le_bytes());
        image.extend_from_slice(&5u32.to_le_bytes());
        image.extend_from_slice(&0u64.to_le_bytes());
        image.extend_from_slice(&MINIMAL_ELF_BASE.to_le_bytes());
        image.extend_from_slice(&MINIMAL_ELF_BASE.to_le_bytes());
        image.extend_from_slice(&file_size.to_le_bytes());
        image.extend_from_slice(&file_size.to_le_bytes());
        image.extend_from_slice(&0x1000u64.to_le_bytes());
        // code: mov eax, 42 ; ret
        image.extend_from_slice(&[0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]);
        assert_eq!(image.len() as u64, file_size);
        image
    }

    /// (a) A realistic captured floor-tool output payload normalizes into an
    /// Evidence record with the source tool and every measured field intact.
    #[test]
    fn floor_record_normalizes() {
        let sealed = sealed_floor_fixture();
        let sealed_id = match get(&sealed, "evidence_id") {
            Json::Str(value) => value.clone(),
            other => panic!("sealed fixture evidence_id is not text: {other:?}"),
        };
        assert!(
            sealed_id.starts_with("ev_"),
            "the sealer must stamp a content-addressed ev_ identity: {sealed_id}"
        );

        let report = normalize_floor_record("test-floor-tool", &sealed)
            .expect("a sealed floor record must normalize");

        assert_eq!(
            get(&report, "source_tool"),
            &Json::Str("test-floor-tool".to_string()),
            "source tool must be the tool this module called"
        );
        assert_eq!(
            get(&report, "floor_evidence_id"),
            &Json::Str(sealed_id.clone()),
            "floor evidence identity must be copied verbatim"
        );
        assert_eq!(
            get(&report, "floor_operation"),
            &Json::Str("list_units".to_string()),
            "floor operation must be preserved"
        );
        assert_eq!(
            get(&report, "floor_subject"),
            &Json::Str("floor-tool://jeb/analysis".to_string())
        );
        assert_eq!(
            get(&report, "floor_provider"),
            &Json::Str("floor-tool-provider".to_string())
        );
        assert_eq!(
            get(&report, "floor_measured_at"),
            &Json::Num("1765944000".to_string()),
            "the measured field must survive normalization intact"
        );
        assert_eq!(
            get(&report, "floor_normalized_result"),
            &object(vec![("units", number(3))]),
            "the floor normalized result must be carried through intact"
        );

        // The validator discriminates: an unsealed object is refused.
        let unsealed = object(vec![("subject", text("floor-tool://jeb/analysis"))]);
        assert!(
            normalize_floor_record("test-floor-tool", &unsealed).is_err(),
            "a record without evidence_format is not a sealed Evidence record"
        );
    }

    /// (b) The certification layer runs over consumed output with real verdict
    /// fields via the production primitives: a minimal x86-64 ELF built at test
    /// runtime, and a small real x86-64 ELF copied from `/usr/bin/true`.
    #[test]
    fn certification_runs_on_test_binary() {
        let fixture = crate::root_hygiene::test_fixture_root("rea-federation-minimal");
        let path = fixture.join("minimal.elf");
        std::fs::write(&path, minimal_x86_64_elf()).expect("write the minimal ELF fixture");
        let minimal = certify_over(
            path.to_str().expect("utf-8 fixture path"),
            &format!("0x{:x}", MINIMAL_ELF_ENTRY),
            None,
        )
        .expect("certify_pseudo_code must run over the minimal ELF");
        assert_measured_verdict(&minimal, "minimal-elf");
        let _ = std::fs::remove_dir_all(&fixture);

        let true_src = std::path::Path::new("/usr/bin/true");
        assert!(
            true_src.is_file(),
            "/usr/bin/true is required for the small real-ELF certification leg"
        );
        let copy_fixture = crate::root_hygiene::test_fixture_root("rea-federation-true");
        let copy = copy_fixture.join("true.elf");
        std::fs::copy(true_src, &copy).expect("copy /usr/bin/true into a unique fixture ELF");
        let bytes = std::fs::read(&copy).expect("read the copied /usr/bin/true ELF");
        assert!(
            bytes.starts_with(&[0x7f, b'E', b'L', b'F']),
            "the copied /usr/bin/true must be an ELF image"
        );
        assert!(bytes.len() > 32, "ELF64 header needs at least 32 bytes");
        let entry = u64::from_le_bytes(bytes[24..32].try_into().expect("eight entry bytes"));
        let real = certify_over(
            copy.to_str().expect("utf-8 copy path"),
            &format!("0x{:x}", entry),
            None,
        )
        .expect("certify_pseudo_code must run over the small real ELF entry");
        assert_measured_verdict(&real, "small-real-elf");
        let _ = std::fs::remove_dir_all(&copy_fixture);
    }

    /// (c) Wiring reachability proof: the federation collector is registered on
    /// a production lane, and driving the production entry through
    /// `lane_for("federation_certify")` reaches the consumer, which the MCP
    /// transport rejects before any TCP for a floor tool it does not know.
    #[test]
    fn federation_lane_reachable() {
        let lane = crate::lane_for("federation_certify");
        assert!(
            lane.is_some(),
            "federation_certify must be registered on a production lane"
        );
        let call = lane.expect("the registered lane call");
        let outcome = call(
            "federation_certify",
            &object(vec![("tool", text("no_such_floor_tool"))]),
        );
        match outcome {
            Err(error) => assert!(
                error.contains("unknown operation"),
                "the transport must reject the unknown floor tool: {error}"
            ),
            Ok(value) => panic!("an unknown floor tool must not produce a record: {value:?}"),
        }
    }
}