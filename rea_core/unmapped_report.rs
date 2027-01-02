//! The unmapped-device report: the failure loop of the IoT mapping promise.
//!
//! When REA cannot work out how to reach a device, the promise says it writes
//! an unmapped-device report — the fingerprint the probes recovered, every
//! probe that was tried with its result, what prior art was found, and the
//! next probes to try — and the outer loop turns that report into a lane that
//! builds the missing capability into REA as native Rust. This module builds
//! that report from what the device map already recorded, and emits the
//! suggested ledger row beside it.
//!
//! Two rules the code keeps:
//!
//! * The report is derived from recorded observations and never invents one.
//!   A device with no saved map has nothing to report, and the call says so by
//!   name instead of writing an empty report. Every fingerprint part that
//!   nobody recorded is named in `not_recorded` rather than left to look like
//!   a negative finding.
//! * REA never edits the ledger. `unmapped_report_to_row` returns the row
//!   shaped like a closure-ledger item and writes it beside the report, so the
//!   outer loop reads it and a lane adjudicates it. Nothing here opens, reads
//!   or writes the ledger file.
//!
//! REA plans; the agent connects. No function in this file sends anything to a
//! device.

use crate::access_engine::knowledge;
use crate::device_map::{self, DeviceMap};
use crate::iot_plan::{self, Constraints};
use crate::study::provenance::utc_timestamp;
use crate::{obj, s, Json};
use crate::Json::*;
use std::path::PathBuf;

/// The tools this lane publishes.
pub const TOOLS: &[&str] = &["report_unmapped_device", "unmapped_report_to_row"];

/// The stable format name of an unmapped-device report.
pub const FORMAT: &str = "rea-unmapped-device-report";

/// The revision of the report document shape.
pub const FORMAT_REVISION: u64 = 1;

/// The stable format name of the suggested ledger row.
pub const ROW_FORMAT: &str = "rea-ledger-row-suggestion";

/// The byte ceiling of one report document.
const MAX_REPORT_BYTES: usize = 512 * 1024;

/// The byte ceiling of one suggested row document.
const MAX_ROW_BYTES: usize = 256 * 1024;

/// The longest class slug kept in a row id.
const MAX_ID: usize = 48;

/// The path of one unmapped-device report.
pub fn report_path(device: &str) -> Result<PathBuf, String> {
    device_map::check_device_id(device)?;
    Ok(device_map::unmapped_root().join(format!("{device}.json")))
}

/// The path of the suggested ledger row written beside one report.
pub fn row_path(device: &str) -> Result<PathBuf, String> {
    device_map::check_device_id(device)?;
    Ok(device_map::unmapped_root().join(format!("{device}.row.json")))
}

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "report_unmapped_device" => report_unmapped_device(args),
        "unmapped_report_to_row" => unmapped_report_to_row(args),
        other => Err(format!("{other} is not provided by the IoT unmapped-report lane")),
    }
}

// ---------------------------------------------------------------------------
// The report
// ---------------------------------------------------------------------------

fn report_unmapped_device(args: &Json) -> Result<Json, String> {
    let device = text_argument(args, "device")
        .ok_or_else(|| "device is required: name the device the report is about".to_owned())?;
    let map = match device_map::load(&device)? {
        Some(map) => map,
        None => {
            return Err(format!(
                "no map is saved for {device}: a device with no recorded observation has nothing to report; run probe_device_ports with device {device} first, then report it"
            ))
        }
    };
    let ranked = iot_plan::rank(&map, &Constraints::default());
    let eligible = ranked.iter().filter(|option| option.eligible).count();
    let fingerprint = fingerprint(&map);
    let probes = probes_tried(&map, eligible);
    let prior = prior_art_found(&map);
    let suggested = suggested_next_probes(&map, &ranked, &prior);
    let reason = text_argument(args, "reason").unwrap_or_else(|| derived_reason(&map, eligible, ranked.len()));
    let created_at = existing_created_at(&device).unwrap_or_else(|| utc_timestamp());
    let updated_at = utc_timestamp();

    let report = obj(vec![
        ("format", s(FORMAT)),
        ("revision", Num(FORMAT_REVISION.to_string())),
        ("tool", s("report_unmapped_device")),
        ("device", s(&map.device)),
        ("device_class", s(&class_id(&map.kind))),
        ("kind", s(&map.kind)),
        ("address", s(&map.address)),
        ("mapped_access_available", Bool(eligible > 0)),
        ("eligible_option_count", Num(eligible.to_string())),
        ("recorded_option_count", Num(ranked.len().to_string())),
        ("failure_reason", s(&reason)),
        ("fingerprint", fingerprint),
        ("probes_tried", Arr(probes)),
        ("prior_art_found", prior),
        ("suggested_next_probes", Arr(suggested.into_iter().map(|line| s(&line)).collect())),
        ("map_path", s(&device_map::map_path(&device)?.display().to_string())),
        ("created_at", s(&created_at)),
        ("updated_at", s(&updated_at)),
        (
            "statement",
            s("this report is built from the observations the device map recorded; no probe was run and nothing was sent to the device; the outer loop reads it and a lane builds the missing capability into REA as native Rust"),
        ),
    ]);

    let path = report_path(&device)?;
    let bytes = knowledge::write_document(&path, &report, MAX_REPORT_BYTES)?;
    let digest = digest_of(&report);
    // The answer is the report itself, beside the facts about where it was
    // written, so a caller gets the whole document from the one call.
    let mut answer = crate::JsonObject::new();
    if let Obj(inner) = &report {
        for (key, value) in inner.iter() {
            answer.insert(key.clone(), value.clone());
        }
    }
    answer.insert("tool".to_owned(), s("report_unmapped_device"));
    answer.insert("report_path".to_owned(), s(&path.display().to_string()));
    answer.insert("report_bytes".to_owned(), Num(bytes.to_string()));
    answer.insert("report_digest".to_owned(), s(&digest));
    Ok(Json::Obj(answer))
}

fn existing_created_at(device: &str) -> Option<String> {
    let path = report_path(device).ok()?;
    let document = knowledge::read_document(&path, MAX_REPORT_BYTES)?;
    document.get("created_at").ok()?.text().ok().map(str::to_owned)
}

fn derived_reason(map: &DeviceMap, eligible: usize, recorded: usize) -> String {
    if eligible > 0 {
        return format!(
            "an access option is recorded and eligible for {} ({eligible} of {recorded}); a plan can be built, so the report records the gap the caller named rather than an unmapped device",
            map.device
        );
    }
    if recorded == 0 {
        return format!(
            "no access option is recorded for {}: {} port(s) were observed and nothing says what protocol they speak",
            map.device,
            map.ports.len()
        );
    }
    format!(
        "every recorded access option for {} is excluded under the default constraints ({recorded} recorded, none eligible)",
        map.device
    )
}

/// The class a device belongs to, in the id form the ledger rows use.
pub fn class_id(kind: &str) -> String {
    let mut out = String::new();
    let mut last_underscore = false;
    for character in kind.trim().chars() {
        if character.is_ascii_alphanumeric() {
            out.push(character.to_ascii_lowercase());
            last_underscore = false;
        } else if !last_underscore && !out.is_empty() {
            out.push('_');
            last_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "unknown".to_owned()
    } else {
        out
    }
}

/// Everything the probes recovered about the device, part by part, with the
/// parts nobody recorded named rather than left to read as negatives.
fn fingerprint(map: &DeviceMap) -> Json {
    let mut open_ports: Vec<Json> = Vec::new();
    let mut closed_ports: Vec<Json> = Vec::new();
    let mut certificates: Vec<Json> = Vec::new();
    let mut tls_probed = false;
    for port in &map.ports {
        if port.state == "open" {
            let mut row = vec![
                ("port", Num(port.port.to_string())),
                ("transport", s(&port.transport)),
                ("banner", s(&port.banner)),
            ];
            match &port.tls {
                Some(tls) => {
                    tls_probed = true;
                    row.push(("tls_present", Bool(tls.present)));
                    if !tls.version.is_empty() {
                        row.push(("tls_version", s(&tls.version)));
                    }
                    if !tls.cipher.is_empty() {
                        row.push(("tls_cipher", s(&tls.cipher)));
                    }
                    if let Some(certificate) = &tls.certificate {
                        row.push(("certificate_sha256", s(&certificate.sha256)));
                        certificates.push(obj(vec![
                            ("port", Num(port.port.to_string())),
                            ("sha256", s(&certificate.sha256)),
                            ("subject", s(&certificate.subject)),
                            ("issuer", s(&certificate.issuer)),
                            ("common_name", s(&certificate.common_name)),
                            ("not_before", Num(certificate.not_before.to_string())),
                            ("not_after", Num(certificate.not_after.to_string())),
                            ("is_ca", Bool(certificate.is_ca)),
                            ("der_bytes", Num(certificate.der_bytes.to_string())),
                        ]));
                    }
                }
                None => row.push(("tls_probed", Bool(false))),
            }
            open_ports.push(obj(row));
        } else {
            closed_ports.push(obj(vec![
                ("port", Num(port.port.to_string())),
                ("transport", s(&port.transport)),
                ("state", s(&port.state)),
            ]));
        }
    }

    let mut advertised: Vec<Json> = Vec::new();
    let mut vendor_ids: Vec<Json> = Vec::new();
    for item in &map.evidence {
        let source = item.source.to_ascii_lowercase();
        let detail = item.detail.to_ascii_lowercase();
        if source.contains("advertis") || source.contains("discover") || source.contains("mdns") || source.contains("ssdp") || source.contains("bonjour") {
            advertised.push(obj(vec![("source", s(&item.source)), ("detail", s(&item.detail))]));
        }
        if source.contains("vendor") || detail.contains("vendor id") || detail.contains("vendor_id") {
            vendor_ids.push(obj(vec![("source", s(&item.source)), ("detail", s(&item.detail))]));
        }
    }

    let mut not_recorded: Vec<Json> = Vec::new();
    if map.address.trim().is_empty() {
        not_recorded.push(s("address"));
    }
    if map.ports.is_empty() {
        not_recorded.push(s("ports"));
    } else if !tls_probed && !open_ports.is_empty() {
        not_recorded.push(s("tls_facts"));
    }
    if certificates.is_empty() {
        not_recorded.push(s("certificate_facts"));
    }
    if advertised.is_empty() {
        not_recorded.push(s("advertised_services"));
    }
    if vendor_ids.is_empty() {
        not_recorded.push(s("vendor_ids"));
    }
    if map.protocols.is_empty() {
        not_recorded.push(s("protocols"));
    }
    if map.auth.method.trim().is_empty() {
        not_recorded.push(s("auth"));
    }

    let addresses: Vec<Json> = if map.address.trim().is_empty() {
        Vec::new()
    } else {
        vec![s(map.address.trim())]
    };
    obj(vec![
        ("addresses", Arr(addresses)),
        ("open_ports", Arr(open_ports)),
        ("closed_ports", Arr(closed_ports)),
        ("certificate_facts", Arr(certificates)),
        ("advertised_services", Arr(advertised)),
        ("vendor_ids", Arr(vendor_ids)),
        (
            "protocols_recorded",
            Arr(map.protocols.iter().map(|option| s(&option.name)).collect()),
        ),
        ("not_recorded", Arr(not_recorded)),
    ])
}

/// Every probe run the map recorded, each with the reason it did not settle
/// how to reach the device.
fn probes_tried(map: &DeviceMap, eligible: usize) -> Vec<Json> {
    map.probes_run
        .iter()
        .map(|run| {
            let failure_reason = if run.findings.is_empty() {
                "the probe found no open port on the ports it tried".to_owned()
            } else if eligible == 0 {
                format!(
                    "the probe recorded {} answering port(s) and the map records no eligible access option for them",
                    run.findings.len()
                )
            } else {
                "the probe answered and an eligible access option is recorded: a plan can be built".to_owned()
            };
            obj(vec![
                ("probe", s(&run.probe)),
                ("target", s(&run.target)),
                ("at", s(&run.at)),
                ("result", s(&run.result)),
                ("findings", Arr(run.findings.iter().map(|line| s(line)).collect())),
                ("failure_reason", s(&failure_reason)),
            ])
        })
        .collect()
}

/// What the prior-art store holds for the device's class, read and never
/// written here.
fn prior_art_found(map: &DeviceMap) -> Json {
    let answer = crate::prior_art::call("read_prior_art", &obj(vec![("device", s(&map.device))]));
    match answer {
        Ok(read) => {
            let found = matches!(read.get("found"), Ok(Bool(true)));
            let citations = match read.get("citations") {
                Ok(Arr(items)) => items.clone(),
                _ => Vec::new(),
            };
            let citable = matches!(read.get("citable"), Ok(Bool(true)));
            let class = read.get("class").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned();
            let statement = if found {
                format!(
                    "the prior-art record for the class {} cites {} source(s)",
                    class,
                    citations.len()
                )
            } else {
                format!("no prior-art record is on file for the class {class}; nothing on how others reach this class was found")
            };
            obj(vec![
                ("class", s(&class)),
                ("found", Bool(found)),
                ("citable", Bool(citable)),
                ("citation_count", Num(citations.len().to_string())),
                ("citations", Arr(citations)),
                ("statement", s(&statement)),
            ])
        }
        Err(error) => obj(vec![
            ("class", s("")),
            ("found", Bool(false)),
            ("citable", Bool(false)),
            ("citation_count", Num("0".to_owned())),
            ("citations", Arr(Vec::new())),
            ("statement", s(&format!("the prior-art store could not be read: {error}"))),
        ]),
    }
}

/// What to probe or study next, derived from the fingerprint and the ranked
/// options. Each line names the observation that produced it.
fn suggested_next_probes(map: &DeviceMap, ranked: &[iot_plan::RankedOption], prior: &Json) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let open_ports: Vec<&device_map::PortEntry> = map.ports.iter().filter(|port| port.state == "open").collect();
    if open_ports.is_empty() {
        let where_at = if map.address.trim().is_empty() { "the address" } else { map.address.trim() };
        lines.push(format!("confirm the device answers at {where_at} and probe its ports again"));
    }
    for port in &open_ports {
        let recorded = map.protocols.iter().any(|option| option.port == Some(port.port));
        if recorded {
            continue;
        }
        let greeted = if port.banner.trim().is_empty() {
            String::new()
        } else {
            format!(" (it greeted the probe with {:?})", port.banner.trim())
        };
        match &port.tls {
            Some(tls) if tls.present => lines.push(format!(
                "port {} offered tls{greeted}: work out the application protocol over tls and read the certificate to name the vendor",
                port.port
            )),
            _ => lines.push(format!(
                "port {} answered{greeted} and no protocol is recorded for it: read the banner and send a bare request to see how the service answers",
                port.port
            )),
        }
    }
    for option in ranked.iter().filter(|option| !option.eligible) {
        if let Some(reason) = &option.excluded_reason {
            lines.push(format!("the option {} is out: {reason}", option.option.name));
        }
    }
    if let Ok(Arr(items)) = prior.get("citations") {
        if !items.is_empty() {
            let links: Vec<&str> = items.iter().filter_map(|item| item.text().ok()).collect();
            lines.push(format!("read the prior-art sources on file: {}", links.join("; ")));
        }
    }
    if let Ok(Bool(false)) = prior.get("found") {
        lines.push(format!(
            "record the prior art for the class {} with record_prior_art: three independent sources with their digests and licence classes",
            class_id(&map.kind)
        ));
    }
    if map.protocols.is_empty() {
        lines.push("record the access option you work out with save_device_map so the next plan has it".to_owned());
    }
    lines.truncate(8);
    lines
}

// ---------------------------------------------------------------------------
// The suggested ledger row
// ---------------------------------------------------------------------------

fn unmapped_report_to_row(args: &Json) -> Result<Json, String> {
    let (report, path) = read_report(args)?;
    let device = report
        .get("device")
        .ok()
        .and_then(|value| value.text().ok())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| format!("the file {} is not an unmapped-device report: it names no device", path.display()))?
        .to_owned();
    let class = report.get("device_class").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned();
    let class = if class.trim().is_empty() { class_id(&device) } else { class_id(&class) };
    let digest = digest_of(&report);
    let open = report
        .get("fingerprint")
        .and_then(|fingerprint| fingerprint.get("open_ports"))
        .and_then(|ports| ports.array())
        .map(|ports| ports.len())
        .unwrap_or(0);
    let probes = report
        .get("probes_tried")
        .and_then(|rows| rows.array())
        .map(|rows| rows.len())
        .unwrap_or(0);
    let address = report.get("address").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned();
    let reason = report
        .get("failure_reason")
        .ok()
        .and_then(|value| value.text().ok())
        .unwrap_or("")
        .to_owned();
    let suggested: Vec<String> = match report.get("suggested_next_probes") {
        Ok(Arr(items)) => items.iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect(),
        _ => Vec::new(),
    };
    let id = row_id(&class);
    let where_at = if address.trim().is_empty() { "an address the report did not record" } else { address.trim() };
    let next_steps = if suggested.is_empty() {
        "work out the access method the report could not settle".to_owned()
    } else {
        suggested.join("; ")
    };

    let row = obj(vec![
        ("id", s(&id)),
        (
            "source",
            s(&format!(
                "unmapped-device report {} for device {device} at {where_at}: {probes} probe(s) tried, {open} open port(s); report digest {digest}",
                path.display()
            )),
        ),
        (
            "promised_capability",
            s(&format!(
                "work out how to reach device class {class} from the recorded fingerprint and build the capability into REA as native Rust, generalized to the class: {next_steps}"
            )),
        ),
        (
            "acceptance_criteria",
            Arr(vec![
                s(&format!(
                    "a fixture of class {class} at {where_at} maps from this report: the fingerprint's {open} open port(s) yield a recorded access option and a saved device map"
                )),
                s("the capability carries no per-device branch: a second fixture of the same class maps through the same code path"),
                s("REA's discovery and planning surfaces send no control command: every control path is agent-invoked"),
            ]),
        ),
        ("intended_files", Arr(vec![s("decided by the gap audit")])),
        ("owner", s("unassigned; the outer loop adjudicates after the report is read")),
        ("lifecycle", s("pending")),
        ("implementation_state", s("not-built")),
        ("validation_state", s("not-validated")),
        ("rules_status", s("native pure-std Rust only; REA never sends control commands")),
        (
            "evidence",
            s(&format!(
                "report {} (digest {digest}); device {device}; class {class}; failure_reason: {reason}",
                path.display()
            )),
        ),
        ("depends_on", Arr(vec![s("rea_iot_device_mapping")])),
        ("updated_utc", s(&utc_timestamp())),
    ]);
    let checked = check_row(&row)?;
    let row_file = row_path(&device)?;
    let bytes = knowledge::write_document(&row_file, &row, MAX_ROW_BYTES)?;
    Ok(obj(vec![
        ("tool", s("unmapped_report_to_row")),
        ("format", s(ROW_FORMAT)),
        ("revision", Num("1".to_owned())),
        ("validated", Bool(true)),
        ("checked_fields", Arr(checked.iter().map(|field| s(field)).collect())),
        ("id", s(&id)),
        ("row_path", s(&row_file.display().to_string())),
        ("row_bytes", Num(bytes.to_string())),
        ("report_path", s(&path.display().to_string())),
        ("row", row),
        (
            "statement",
            s("REA does not edit the ledger: the row is written beside the report for the outer loop to read and a lane to adjudicate"),
        ),
    ]))
}

fn read_report(args: &Json) -> Result<(Json, PathBuf), String> {
    if let Some(raw) = text_argument(args, "report") {
        let path = PathBuf::from(&raw);
        let document = knowledge::read_document(&path, MAX_REPORT_BYTES)
            .ok_or_else(|| format!("no unmapped-device report could be read at {raw}"))?;
        check_report_format(&document, &path)?;
        return Ok((document, path));
    }
    let device = text_argument(args, "device")
        .ok_or_else(|| "device or report is required: name the device whose report to turn into a row, or the report path".to_owned())?;
    let path = report_path(&device)?;
    let document = knowledge::read_document(&path, MAX_REPORT_BYTES).ok_or_else(|| {
        format!(
            "no unmapped-device report is on file for {device}; write one with report_unmapped_device first"
        )
    })?;
    check_report_format(&document, &path)?;
    Ok((document, path))
}

fn check_report_format(document: &Json, path: &PathBuf) -> Result<(), String> {
    let format = document.get("format").ok().and_then(|value| value.text().ok()).unwrap_or("");
    if format != FORMAT {
        return Err(format!(
            "{} is not an unmapped-device report: its format is {format:?}, not {FORMAT:?}",
            path.display()
        ));
    }
    let revision = match document.get("revision") {
        Ok(Num(raw)) | Ok(Str(raw)) => raw.parse::<u64>().ok(),
        _ => None,
    };
    match revision {
        Some(FORMAT_REVISION) => Ok(()),
        Some(other) => Err(format!(
            "{} was written under revision {other}; this build reads revision {FORMAT_REVISION}",
            path.display()
        )),
        None => Err(format!("{} names no revision", path.display())),
    }
}

/// The row id of one device class.
pub fn row_id(class: &str) -> String {
    let mut id = format!("rea_iot_unmapped_{}", class_id(class));
    if id.len() > MAX_ID + "rea_iot_unmapped_".len() {
        id.truncate(MAX_ID + "rea_iot_unmapped_".len());
        while id.ends_with('_') {
            id.pop();
        }
    }
    id
}

/// The fields a suggested row must carry to be a closure-ledger item, checked
/// on the row that is emitted so the outer loop is never handed a row the
/// ledger could not take.
fn check_row(row: &Json) -> Result<Vec<&'static str>, String> {
    let mut checked: Vec<&'static str> = Vec::new();
    for field in ["id", "source", "promised_capability", "owner", "lifecycle", "implementation_state", "evidence"] {
        let value = row
            .get(field)
            .map_err(|_| format!("the suggested row carries no {field}"))?;
        let text = value.text().map_err(|_| format!("the suggested row's {field} is not text"))?.trim();
        if text.is_empty() {
            return Err(format!("the suggested row's {field} is empty"));
        }
        checked.push(field);
    }
    let id = row.get("id").ok().and_then(|value| value.text().ok()).unwrap_or("");
    if !id.starts_with("rea_") || id.len() < 8 {
        return Err(format!("the suggested row's id {id:?} is not a ledger row id"));
    }
    for field in ["acceptance_criteria", "intended_files", "depends_on"] {
        match row.get(field) {
            Ok(Arr(items)) if !items.is_empty() => checked.push(field),
            Ok(Arr(_)) => return Err(format!("the suggested row's {field} is empty")),
            _ => return Err(format!("the suggested row's {field} is not a list")),
        }
    }
    Ok(checked)
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

fn text_argument(args: &Json, key: &str) -> Option<String> {
    match args.get(key) {
        Ok(value) => match value.text() {
            Ok(text) => {
                let trimmed = text.trim().to_owned();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            }
            Err(_) => None,
        },
        Err(_) => None,
    }
}

fn digest_of(document: &Json) -> String {
    format!("sha256:{}", crate::plist::sha256(document.string().as_bytes()))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Json::{Arr, Bool, Num};
    use std::sync::MutexGuard;

    /// A private data root for one test, under the project's fixture tree.
    struct FixtureRoot {
        _gate: MutexGuard<'static, ()>,
        path: PathBuf,
    }

    impl FixtureRoot {
        fn new(name: &str) -> FixtureRoot {
            let gate = crate::perf::REA_DATA_DIR_TEST_LOCK
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let path = crate::root_hygiene::test_fixture_root(&format!("iotmap-unmapped-{name}"));
            let _ = std::fs::remove_dir_all(&path);
            std::env::set_var("REA_DATA_DIR", &path);
            FixtureRoot { _gate: gate, path }
        }
    }

    impl Drop for FixtureRoot {
        fn drop(&mut self) {
            std::env::remove_var("REA_DATA_DIR");
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn count_of(answer: &Json, key: &str) -> String {
        match answer.get(key) {
            Ok(Num(raw)) | Ok(Str(raw)) => raw.clone(),
            Ok(other) => panic!("{key} is not a count: {other:?}"),
            Err(_) => panic!("{key} is absent from the answer"),
        }
    }

    /// A recorded fixture whose protocol REA lacks: one port answered, a TLS
    /// service presented a certificate, and nothing recorded says what the
    /// service speaks, so no access option is eligible.
    fn save_mystery_device() {
        crate::device_map::save_device_map_for_test(&obj(vec![
            ("device", s("fixture-unknown-dev")),
            ("kind", s("mystery-hub")),
            ("address", s("10.0.0.9")),
            (
                "evidence",
                Arr(vec![
                    obj(vec![
                        ("source", s("advertised-service")),
                        ("detail", s("_mystery._tcp.local answered with the model name")),
                    ]),
                    obj(vec![
                        ("source", s("vendor-note")),
                        ("detail", s("the case label names vendor id 0x1a2b")),
                    ]),
                ]),
            ),
            (
                "ports",
                Arr(vec![
                    obj(vec![
                        ("port", Num("8443".into())),
                        ("transport", s("tcp")),
                        ("state", s("open")),
                        ("banner", s("MAGIC/1.0")),
                        (
                            "tls",
                            obj(vec![
                                ("present", Bool(true)),
                                ("version", s("TLSv1.3")),
                                ("cipher", s("TLS_AES_128_GCM_SHA256")),
                                ("hello_detail", s("server hello offered TLSv1.3")),
                                (
                                    "certificate",
                                    obj(vec![
                                        ("sha256", s("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")),
                                        ("subject", s("CN=mystery-hub.local")),
                                        ("issuer", s("CN=mystery-hub.local")),
                                        ("common_name", s("mystery-hub.local")),
                                        ("not_before", Num("1700000000".into())),
                                        ("not_after", Num("1800000000".into())),
                                        ("is_ca", Bool(false)),
                                        ("der_bytes", Num("640".into())),
                                    ]),
                                ),
                            ]),
                        ),
                    ]),
                    obj(vec![
                        ("port", Num("80".into())),
                        ("transport", s("tcp")),
                        ("state", s("closed")),
                        ("banner", s("")),
                    ]),
                ]),
            ),
            (
                "probes_run",
                Arr(vec![obj(vec![
                    ("probe", s("probe_device_ports")),
                    ("target", s("10.0.0.9")),
                    ("at", s("2026-12-24T00:00:00Z")),
                    ("result", s("1 of 2 ports answered")),
                    (
                        "findings",
                        Arr(vec![s(
                            "port 8443 answered with MAGIC/1.0 and offered tls (server hello offered TLSv1.3) presenting a certificate with sha256 9f86d081",
                        )]),
                    ),
                ])]),
            ),
        ]))
        .expect("the fixture map saves");
    }

    #[test]
    fn a_device_re_a_cannot_map_yields_a_report_with_the_fingerprint_the_probes_and_the_next_steps() {
        let _root = FixtureRoot::new("report");
        save_mystery_device();
        let answer = report_unmapped_device(&obj(vec![("device", s("fixture-unknown-dev"))]))
            .expect("the report is written");

        assert_eq!(answer.get("format").unwrap().text().unwrap(), FORMAT);
        assert_eq!(count_of(&answer, "revision"), "1");
        assert_eq!(answer.get("device").unwrap().text().unwrap(), "fixture-unknown-dev");
        assert_eq!(answer.get("device_class").unwrap().text().unwrap(), "mystery_hub");
        assert_eq!(answer.get("address").unwrap().text().unwrap(), "10.0.0.9");
        assert_eq!(answer.get("mapped_access_available").unwrap(), &Bool(false));
        assert_eq!(count_of(&answer, "eligible_option_count"), "0");
        assert_eq!(count_of(&answer, "recorded_option_count"), "0");
        assert!(
            answer.get("failure_reason").unwrap().text().unwrap().contains("no access option is recorded"),
            "the reason names what is missing: {:?}",
            answer.get("failure_reason").unwrap().text()
        );

        let fingerprint = answer.get("fingerprint").unwrap();
        let open = fingerprint.get("open_ports").unwrap().array().unwrap();
        assert_eq!(open.len(), 1, "the answering port is the fingerprint's open port");
        assert_eq!(count_of(&open[0], "port"), "8443");
        assert_eq!(open[0].get("banner").unwrap().text().unwrap(), "MAGIC/1.0");
        assert_eq!(open[0].get("tls_present").unwrap(), &Bool(true));
        let certificates = fingerprint.get("certificate_facts").unwrap().array().unwrap();
        assert_eq!(certificates.len(), 1, "the certificate the service presented is in the fingerprint");
        assert_eq!(
            certificates[0].get("sha256").unwrap().text().unwrap(),
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        );
        assert_eq!(
            fingerprint.get("advertised_services").unwrap().array().unwrap().len(),
            1,
            "the advertised service the evidence names is in the fingerprint"
        );
        assert_eq!(fingerprint.get("vendor_ids").unwrap().array().unwrap().len(), 1);
        assert_eq!(fingerprint.get("closed_ports").unwrap().array().unwrap().len(), 1);
        let not_recorded: Vec<&str> = fingerprint
            .get("not_recorded")
            .unwrap()
            .array()
            .unwrap()
            .iter()
            .filter_map(|item| item.text().ok())
            .collect();
        assert!(not_recorded.contains(&"protocols"), "a part nobody recorded is named: {not_recorded:?}");
        assert!(not_recorded.contains(&"auth"), "a part nobody recorded is named: {not_recorded:?}");
        assert!(!not_recorded.contains(&"certificate_facts"), "a recorded part is not reported absent");

        let probes = answer.get("probes_tried").unwrap().array().unwrap();
        assert_eq!(probes.len(), 1, "every recorded probe run is listed");
        assert_eq!(probes[0].get("probe").unwrap().text().unwrap(), "probe_device_ports");
        assert_eq!(probes[0].get("target").unwrap().text().unwrap(), "10.0.0.9");
        assert!(probes[0]
            .get("failure_reason")
            .unwrap()
            .text()
            .unwrap()
            .contains("no eligible access option"));

        let prior = answer.get("prior_art_found").unwrap();
        assert_eq!(prior.get("found").unwrap(), &Bool(false), "no prior art is invented");
        assert_eq!(count_of(prior, "citation_count"), "0");

        let suggested: Vec<String> = answer
            .get("suggested_next_probes")
            .unwrap()
            .array()
            .unwrap()
            .iter()
            .filter_map(|item| item.text().ok().map(str::to_owned))
            .collect();
        assert!(!suggested.is_empty(), "the report says what to try next");
        assert!(
            suggested.iter().any(|line| line.contains("8443")),
            "a next step names the port that answered: {suggested:?}"
        );
        assert!(
            suggested.iter().any(|line| line.contains("record_prior_art")),
            "a next step names the prior art to record: {suggested:?}"
        );
        assert!(
            suggested.iter().any(|line| line.contains("save_device_map")),
            "a next step says where the option belongs: {suggested:?}"
        );
    }

    #[test]
    fn the_report_is_on_disk_under_the_map_store_and_a_second_call_keeps_its_first_timestamp() {
        let _root = FixtureRoot::new("disk");
        save_mystery_device();
        let first = report_unmapped_device(&obj(vec![("device", s("fixture-unknown-dev"))]))
            .expect("the report is written");
        let path = report_path("fixture-unknown-dev").expect("the report path resolves");
        assert_eq!(
            first.get("report_path").unwrap().text().unwrap(),
            path.display().to_string()
        );
        assert!(path.is_file(), "the report is a file under the unmapped-report store");
        assert!(
            path.display().to_string().contains("unmapped"),
            "the report lives in the unmapped-report directory: {}",
            path.display()
        );
        let saved = knowledge::read_document(&path, MAX_REPORT_BYTES).expect("the report reads back");
        assert_eq!(saved.get("format").unwrap().text().unwrap(), FORMAT);
        assert_eq!(saved.get("device").unwrap().text().unwrap(), "fixture-unknown-dev");
        let created = saved.get("created_at").unwrap().text().unwrap().to_owned();

        let second = report_unmapped_device(&obj(vec![
            ("device", s("fixture-unknown-dev")),
            ("reason", s("the vendor app could not be installed on this machine")),
        ]))
        .expect("the report is rewritten");
        assert_eq!(
            second.get("created_at").unwrap().text().unwrap(),
            created,
            "a repeated report keeps the first timestamp"
        );
        assert_eq!(
            second.get("failure_reason").unwrap().text().unwrap(),
            "the vendor app could not be installed on this machine",
            "a caller-supplied reason is recorded as given"
        );
    }

    #[test]
    fn a_report_for_a_device_with_no_observations_is_refused_by_name() {
        let _root = FixtureRoot::new("absent");
        let refusal = report_unmapped_device(&obj(vec![("device", s("fixture-never-probed"))]))
            .expect_err("a device with no observations is refused");
        assert!(refusal.contains("probe_device_ports"), "{refusal}");
        assert!(
            !report_path("fixture-never-probed").unwrap().exists(),
            "no empty report is written"
        );
        assert!(report_unmapped_device(&obj(Vec::new())).is_err(), "the device is required");
    }

    #[test]
    fn the_row_names_the_class_the_report_and_the_acceptance_and_never_edits_the_ledger() {
        let _root = FixtureRoot::new("row");
        save_mystery_device();
        report_unmapped_device(&obj(vec![("device", s("fixture-unknown-dev"))])).expect("the report is written");
        let answer = unmapped_report_to_row(&obj(vec![("device", s("fixture-unknown-dev"))]))
            .expect("the row is emitted");
        assert_eq!(answer.get("format").unwrap().text().unwrap(), ROW_FORMAT);
        assert_eq!(answer.get("validated").unwrap(), &Bool(true));
        assert_eq!(answer.get("id").unwrap().text().unwrap(), "rea_iot_unmapped_mystery_hub");
        assert!(answer.get("statement").unwrap().text().unwrap().contains("does not edit the ledger"));

        let row = answer.get("row").unwrap();
        assert_eq!(row.get("id").unwrap().text().unwrap(), "rea_iot_unmapped_mystery_hub");
        let source = row.get("source").unwrap().text().unwrap();
        assert!(source.contains("unmapped-device report"), "{source}");
        assert!(source.contains("fixture-unknown-dev"), "{source}");
        assert!(source.contains("10.0.0.9"), "{source}");
        assert!(source.contains("report digest sha256:"), "{source}");
        assert!(row
            .get("promised_capability")
            .unwrap()
            .text()
            .unwrap()
            .contains("mystery_hub"));
        let acceptance = row.get("acceptance_criteria").unwrap().array().unwrap();
        assert_eq!(acceptance.len(), 3);
        assert!(acceptance[0].text().unwrap().contains("maps from this report"));
        assert!(acceptance[1].text().unwrap().contains("no per-device branch"));
        assert!(acceptance[2].text().unwrap().contains("no control command"));
        assert_eq!(row.get("lifecycle").unwrap().text().unwrap(), "pending");
        assert_eq!(row.get("implementation_state").unwrap().text().unwrap(), "not-built");
        assert!(row.get("evidence").unwrap().text().unwrap().contains("report "));
        assert!(row.get("intended_files").unwrap().array().unwrap().len() == 1);
        assert!(row.get("depends_on").unwrap().array().unwrap().len() == 1);

        let path = row_path("fixture-unknown-dev").expect("the row path resolves");
        assert!(path.is_file(), "the row is written beside the report");
        let saved = knowledge::read_document(&path, MAX_ROW_BYTES).expect("the row reads back");
        assert_eq!(saved.get("id").unwrap().text().unwrap(), "rea_iot_unmapped_mystery_hub");
        // The row is checked against the fields a ledger item carries, and the
        // tool never writes a ledger file anywhere under the store.
        let mut ledger_files: Vec<String> = Vec::new();
        let root = device_map::unmapped_root();
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.contains("ledger") {
                    ledger_files.push(name);
                }
            }
        }
        assert!(ledger_files.is_empty(), "no ledger file is written: {ledger_files:?}");
    }

    #[test]
    fn a_row_from_a_file_that_is_not_a_report_is_refused() {
        let _root = FixtureRoot::new("notreport");
        let path = device_map::unmapped_root().join("fixture-other.json");
        knowledge::write_document(&path, &obj(vec![("device", s("fixture-other"))]), MAX_REPORT_BYTES)
            .expect("the file writes");
        let refusal = unmapped_report_to_row(&obj(vec![("report", s(&path.display().to_string()))]))
            .expect_err("a file that is not a report is refused");
        assert!(refusal.contains("not an unmapped-device report"), "{refusal}");

        let absent = unmapped_report_to_row(&obj(vec![("device", s("fixture-no-report"))]))
            .expect_err("a device with no report is refused by name");
        assert!(absent.contains("report_unmapped_device"), "{absent}");
        assert!(
            unmapped_report_to_row(&obj(Vec::new())).is_err(),
            "a device or a report path is required"
        );
    }

    #[test]
    fn a_device_with_an_eligible_option_reports_that_a_plan_can_be_built() {
        let _root = FixtureRoot::new("eligible");
        crate::device_map::save_device_map_for_test(&obj(vec![
            ("device", s("fixture-reachable")),
            ("kind", s("hub")),
            ("address", s("10.0.0.10")),
            (
                "protocols",
                Arr(vec![obj(vec![
                    ("name", s("hub-json")),
                    ("port", Num("9000".into())),
                    ("transport", s("tcp")),
                    ("secure", Bool(true)),
                    ("pairing_prompt", Bool(false)),
                ])]),
            ),
            (
                "ports",
                Arr(vec![obj(vec![
                    ("port", Num("9000".into())),
                    ("transport", s("tcp")),
                    ("state", s("open")),
                    ("banner", s("HUB/1.0")),
                ])]),
            ),
        ]))
        .expect("the fixture map saves");
        let answer = report_unmapped_device(&obj(vec![("device", s("fixture-reachable"))]))
            .expect("the report is written");
        assert_eq!(
            answer.get("mapped_access_available").unwrap(),
            &Bool(true),
            "the report never claims a device is unmapped when an eligible option is recorded"
        );
        assert_eq!(count_of(&answer, "eligible_option_count"), "1");
        assert!(answer
            .get("failure_reason")
            .unwrap()
            .text()
            .unwrap()
            .contains("a plan can be built"));
    }
}
