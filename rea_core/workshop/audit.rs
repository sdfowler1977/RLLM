//! G8.6 §1: the five deterministic audits every candidate must pass.
//!
//! 1. `audit_static` — the white-room check plus the literal censuses: no
//!    `/tmp`, no hard-coded home paths, no IPv4/MAC literals, no credential
//!    literals, no `todo!()`/`unimplemented!()`, no fixed round/turn/op
//!    caps, and no device literal used as a name.
//! 2. `audit_compile` — `rustc --edition 2021 -D warnings` into the run's
//!    scratch directory; exit 0 with zero warnings, and the warning count
//!    is carried for the cost delta.
//! 3. `audit_predictions` — the study ladder over the NON-control
//!    predictions only (a control command is never opened here: it stays
//!    NotRun); against a live target when one is named, otherwise full
//!    credit only when the offline replay fixtures passed.
//! 4. `audit_replay` — the offline wire replay: every sanitized fixture is
//!    replayed through the compiled tool against an in-process loopback
//!    wire mock, golden plus negative cases (malformed frame, truncated
//!    frame, early close with the auth field set). Golden cases assert the
//!    exact outbound frame shape and a structured JSON answer; negatives
//!    assert a non-zero exit, an honest structured error and never a panic.
//! 5. `audit_harness_contract` — `--describe` validates as a real manifest
//!    with reference-only input slots, and the usage document covers
//!    parameters, types, defaults and the required call sequence.
//!
//! Every audit is deterministic and pure std. No audit touches a live
//! device; the replay audit binds an ephemeral loopback port only.

use std::path::Path;
use std::process::Command;

use crate::Json;

use super::mock::WireMockServer;
use super::sanitize;
use crate::study::grammar::ProtocolGrammar;
use crate::study::spec;
use crate::study::verify;

/// The audit names, as they appear in the score vector and the ledger.
pub const STATIC: &str = "audit_static";
pub const COMPILE: &str = "audit_compile";
pub const PREDICTIONS: &str = "audit_predictions";
pub const REPLAY: &str = "audit_replay";
pub const HARNESS_CONTRACT: &str = "audit_harness_contract";

/// The deadline one live prediction gets. The verifier itself bounds the
/// check; this is the bound the workshop passes.
const PREDICTION_TIMEOUT_MS: u64 = 5_000;

/// One audit's result: a verdict and the evidence.
#[derive(Clone, Debug)]
pub struct AuditResult {
    pub audit: &'static str,
    pub ok: bool,
    pub detail: Json,
}

impl AuditResult {
    fn new(audit: &'static str, ok: bool, detail: Json) -> AuditResult {
        AuditResult { audit, ok, detail }
    }

    /// The result as one ledger/answer object.
    pub fn to_json(&self) -> Json {
        crate::obj(vec![
            ("audit", crate::Json::Str(self.audit.to_owned())),
            ("ok", crate::Json::Bool(self.ok)),
            ("detail", self.detail.clone()),
        ])
    }
}

// ---------------------------------------------------------------------------
// 1. audit_static
// ---------------------------------------------------------------------------

/// The literal censuses the generated source must survive. Each entry is
/// (finding name, needle, counted occurrences required to fail).
pub fn audit_static(source: &str, white_room: Option<(&spec::BuildSpec, &ProtocolGrammar)>) -> AuditResult {
    let mut findings: Vec<String> = Vec::new();
    let mut counts = crate::obj(vec![
        ("tmp_literals", crate::Json::Num(count_literal(source, "/tmp").to_string())),
        ("home_path_literals", crate::Json::Num((count_literal(source, "/home/") + count_literal(source, "/Users/") + count_literal(source, "C:\\Users") + count_literal(source, "C:/Users")).to_string())),
    ]);

    // The white-room check runs over the build spec when the caller carries
    // one; its forbidden terms are then also scanned over the candidate
    // source so a device literal cannot ride in as a name.
    let mut white_room_json = crate::Json::Null;
    let mut forbidden_terms: Vec<String> = Vec::new();
    if let Some((build_spec, grammar)) = white_room {
        let check = spec::white_room_check(build_spec, grammar);
        for (term, occurrences) in &check.hits {
            findings.push(format!("white-room hit: {term} used as a name x{occurrences}"));
        }
        forbidden_terms = check.forbidden_terms.clone();
        white_room_json = check.to_json();
    }
    for term in &forbidden_terms {
        if contains_as_word(source, term) {
            findings.push(format!("device literal {term:?} appears in the candidate source"));
        }
    }

    // Address literals: IPv4 and MAC shapes, counted without altering.
    let (ipv4, macs) = sanitize::count_address_literals(source);
    if ipv4 > 0 {
        findings.push(format!("{ipv4} hard-coded IPv4 literal(s) in the candidate source"));
    }
    if macs > 0 {
        findings.push(format!("{macs} hard-coded MAC literal(s) in the candidate source"));
    }

    // Credential literals inside quoted strings.
    let credential_literals: Vec<String> = string_literals(source)
        .iter()
        .filter(|literal| looks_like_credential(literal))
        .cloned()
        .collect();
    if !credential_literals.is_empty() {
        findings.push(format!("credential-shaped literal(s): {}", credential_literals.join(", ")));
    }

    // Stubs and fixed caps.
    for needle in ["todo!", "unimplemented!", "TODO", "FIXME"] {
        let occurrences = count_literal(source, needle);
        if occurrences > 0 {
            findings.push(format!("{occurrences} {needle:?} marker(s) in the candidate source"));
        }
    }
    let lowered = source.to_lowercase();
    for cap in ["max_round", "max_turn", "max_op", "max_step", "max_iteration", "max_attempt", "max_retries"] {
        if lowered.contains(cap) {
            findings.push(format!("fixed cap identifier {cap:?} in the candidate source"));
        }
    }

    // The census numbers join the evidence even when they pass.
    if let crate::Json::Obj(fields) = &mut counts {
        fields.insert(
            "ipv4_literals".to_owned(),
            crate::Json::Num(ipv4.to_string()),
        );
        fields.insert("mac_literals".to_owned(), crate::Json::Num(macs.to_string()));
        fields.insert("white_room_hits".to_owned(), crate::Json::Num(count_white_room_hits(&white_room_json).to_string()));
    }

    AuditResult::new(
        STATIC,
        findings.is_empty(),
        crate::obj(vec![
            ("findings", crate::Json::Arr(findings.into_iter().map(crate::Json::Str).collect())),
            ("censuses", counts),
            ("white_room", white_room_json),
        ]),
    )
}

fn count_white_room_hits(white_room: &Json) -> u64 {
    let Ok(hits) = white_room.get("hits") else {
        return 0;
    };
    let crate::Json::Arr(items) = hits else {
        return 0;
    };
    items
        .iter()
        .filter_map(|item| item.get("occurrences").ok())
        .filter_map(|item| match item {
            crate::Json::Num(raw) => raw.parse::<u64>().ok(),
            _ => None,
        })
        .sum()
}

/// Count the occurrences of one needle in one text.
fn count_literal(text: &str, needle: &str) -> u64 {
    let mut count = 0u64;
    let mut rest = text;
    while let Some(position) = rest.find(needle) {
        count += 1;
        rest = &rest[position + needle.len()..];
    }
    count
}

/// True when `term` appears in `text` as a whole word (no alphanumeric or
/// `_` immediately before or after it).
fn contains_as_word(text: &str, term: &str) -> bool {
    if term.is_empty() {
        return false;
    }
    let lowered = text.to_lowercase();
    let needle = term.to_lowercase();
    let source = lowered.as_bytes();
    let mut start = 0usize;
    while start < lowered.len() {
        let Some(found) = lowered[start..].find(&needle) else {
            return false;
        };
        let at = start + found;
        let before_ok = at == 0 || !(source[at - 1].is_ascii_alphanumeric() || source[at - 1] == b'_');
        let after = at + needle.len();
        let after_ok = after >= lowered.len() || !(source[after].is_ascii_alphanumeric() || source[after] == b'_');
        if before_ok && after_ok {
            return true;
        }
        start = at + 1;
    }
    false
}

/// Every double-quoted string literal in one Rust source, escapes kept
/// raw — enough shape for the credential classifier.
fn string_literals(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'"' {
            index += 1;
            continue;
        }
        let start = index + 1;
        let mut cursor = start;
        while cursor < bytes.len() {
            match bytes[cursor] {
                b'\\' => cursor += 2,
                b'"' => break,
                _ => cursor += 1,
            }
        }
        if cursor >= bytes.len() {
            break; // an unterminated literal ends the scan
        }
        out.push(String::from_utf8_lossy(&bytes[start..cursor]).into_owned());
        index = cursor + 1;
    }
    out
}

/// A quoted literal is credential-shaped when it carries a vendor key
/// prefix, or is a long opaque token with no structure.
fn looks_like_credential(literal: &str) -> bool {
    let trimmed = literal.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with("sk-")
        || trimmed.starts_with("eyJ")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("github_pat_")
        || trimmed.starts_with("xox")
        || trimmed.starts_with("AKIA")
        || trimmed.starts_with("rk_")
    {
        return true;
    }
    if trimmed.len() < 16 || trimmed.contains('/') || trimmed.chars().any(|item| item.is_whitespace()) {
        return false;
    }
    trimmed.len() >= 28 && trimmed.chars().all(|item| item.is_ascii_alphanumeric())
}

// ---------------------------------------------------------------------------
// 2. audit_compile
// ---------------------------------------------------------------------------

/// Compile the candidate with `rustc --edition 2021 -D warnings`. The
/// binary lands at `tool_bin` (the run's scratch `tool-bin`); the warning
/// count is carried in the detail for the cost delta.
pub fn audit_compile(tool_rs: &Path, tool_bin: &Path) -> AuditResult {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let output = Command::new(&rustc)
        .arg("--edition")
        .arg("2021")
        .arg("-D")
        .arg("warnings")
        .arg("-o")
        .arg(tool_bin)
        .arg(tool_rs)
        .output();
    match output {
        Err(error) => AuditResult::new(
            COMPILE,
            false,
            crate::obj(vec![
                ("exit", crate::Json::Null),
                ("warnings", crate::Json::Num("0".to_owned())),
                ("spawn_error", crate::Json::Str(error.to_string())),
            ]),
        ),
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            let warnings = stderr.lines().filter(|line| line.starts_with("warning")).count();
            let exit = output.status.code().unwrap_or(-1);
            let ok = output.status.success() && warnings == 0;
            let mut detail = vec![
                ("rustc", crate::Json::Str(rustc.clone())),
                ("exit", crate::Json::Num(exit.to_string())),
                ("warnings", crate::Json::Num(warnings.to_string())),
            ];
            if !ok {
                let tail: String = stderr.chars().rev().take(4000).collect::<Vec<char>>().into_iter().rev().collect();
                detail.push(("stderr_tail", crate::Json::Str(tail)));
            }
            AuditResult::new(COMPILE, ok, crate::obj(detail))
        }
    }
}

// ---------------------------------------------------------------------------
// 3. audit_predictions
// ---------------------------------------------------------------------------

/// Run the study ladder over the NON-control predictions. A control
/// prediction (a command the device carries out) is never opened here: it
/// is recorded as NotRun with the standing reason. Without a live target
/// the runnable predictions get full credit only when `offline_pass` says
/// the offline replay fixtures passed; otherwise they stay unconfirmed.
pub fn audit_predictions(predictions: &Json, live_target: Option<&str>, offline_pass: bool) -> AuditResult {
    let mut runnable: Vec<verify::Prediction> = Vec::new();
    let mut control: Vec<verify::Prediction> = Vec::new();
    let mut outcomes: Vec<Json> = Vec::new();
    if let crate::Json::Arr(items) = predictions {
        for item in items {
            match verify::Prediction::from_json(item) {
                Some(prediction) if prediction.kind.is_control() => control.push(prediction),
                Some(prediction) => runnable.push(prediction),
                None => outcomes.push(crate::obj(vec![
                    ("id", crate::Json::Str("<unparseable>".to_owned())),
                    ("verdict", crate::Json::Str(verify::Verdict::Unconfirmed.label().to_owned())),
                    ("strength", crate::Json::Str("unparseable".to_owned())),
                    ("discrepancy", crate::Json::Str("the prediction does not carry the study prediction shape".to_owned())),
                ])),
            }
        }
    }

    let mut confirmed = 0usize;
    let mut refuted = 0usize;
    let mut unconfirmed = 0usize;

    match live_target {
        Some(host) => {
            let results = verify::run_ladder(&runnable, host, PREDICTION_TIMEOUT_MS);
            for (prediction, result) in runnable.iter().zip(results.iter()) {
                match result.verdict {
                    verify::Verdict::Confirmed => confirmed += 1,
                    verify::Verdict::Refuted => refuted += 1,
                    _ => unconfirmed += 1,
                }
                outcomes.push(result.to_json());
                let _ = prediction;
            }
        }
        None => {
            for prediction in &runnable {
                let verdict = if offline_pass { verify::Verdict::Confirmed } else { verify::Verdict::Unconfirmed };
                match verdict {
                    verify::Verdict::Confirmed => confirmed += 1,
                    _ => unconfirmed += 1,
                }
                outcomes.push(crate::obj(vec![
                    ("id", crate::Json::Str(prediction.id.clone())),
                    ("verdict", crate::Json::Str(verdict.label().to_owned())),
                    ("observed", crate::obj(vec![("source", crate::Json::Str(
                        if offline_pass { "offline replay fixtures" } else { "no live target and no offline pass" }.to_owned(),
                    ))])),
                    ("strength", crate::Json::Str(prediction.expect.strength().to_owned())),
                    ("at", crate::Json::Str(crate::study::provenance::utc_timestamp())),
                    ("discrepancy", crate::Json::Null),
                ]));
            }
        }
    }

    // Control predictions never run: recorded, never opened.
    for prediction in &control {
        outcomes.push(crate::obj(vec![
            ("id", crate::Json::Str(prediction.id.clone())),
            ("verdict", crate::Json::Str(verify::Verdict::NotRun.label().to_owned())),
            ("observed", crate::Json::Null),
            ("strength", crate::Json::Str(prediction.expect.strength().to_owned())),
            ("at", crate::Json::Str(crate::study::provenance::utc_timestamp())),
            ("discrepancy", crate::Json::Str(verify::CONTROL_COMMAND_REASON.to_owned())),
        ]));
    }

    // The pass rate runs over the runnable predictions; with none, the
    // audit is vacuously passed and says so.
    let vacuous = runnable.is_empty();
    let rate = if vacuous { 1.0 } else { confirmed as f64 / runnable.len() as f64 };
    AuditResult::new(
        PREDICTIONS,
        rate == 1.0,
        crate::obj(vec![
            ("total", crate::Json::Num((runnable.len() + control.len()).to_string())),
            ("runnable", crate::Json::Num(runnable.len().to_string())),
            ("control_not_run", crate::Json::Num(control.len().to_string())),
            ("confirmed", crate::Json::Num(confirmed.to_string())),
            ("refuted", crate::Json::Num(refuted.to_string())),
            ("unconfirmed", crate::Json::Num(unconfirmed.to_string())),
            ("vacuous", crate::Json::Bool(vacuous)),
            ("pass_rate", crate::Json::Num(rate.to_string())),
            ("outcomes", crate::Json::Arr(outcomes)),
        ]),
    )
}

// ---------------------------------------------------------------------------
// 4. audit_replay
// ---------------------------------------------------------------------------

/// What one replay case expects from the tool.
struct ReplayExpect {
    exit: i32,
    status: &'static str,
    code: Option<&'static str>,
}

/// One wire frame: a 4-byte big-endian length and the body.
fn wire_frame(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// The offline wire replay over the run's sanitized fixtures. Every
/// fixture yields four deterministic cases against a fresh loopback wire
/// mock: golden (the fixture bytes as the answer frame), malformed (a
/// non-JSON body), truncated (a length prefix over-delivering nothing),
/// and early close with the auth field set. The golden case also asserts
/// the exact outbound frame shape: a consistent 4-byte length prefix and
/// a body whose probe is `identify`.
pub fn audit_replay(tool_bin: &Path, fixtures_dir: &Path) -> AuditResult {
    let mut fixtures: Vec<(String, Vec<u8>)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(fixtures_dir) {
        let mut names: Vec<String> = entries
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".json"))
            .collect();
        names.sort();
        for name in names {
            let path = fixtures_dir.join(&name);
            if let Ok(bytes) = std::fs::read(&path) {
                fixtures.push((name.trim_end_matches(".json").to_owned(), bytes));
            }
        }
    }

    if fixtures.is_empty() {
        return AuditResult::new(
            REPLAY,
            false,
            crate::obj(vec![
                ("note", crate::Json::Str("no fixtures ingested; the replay audit has nothing to replay".to_owned())),
                ("cases", crate::Json::Arr(Vec::new())),
            ]),
        );
    }

    let mut cases: Vec<Json> = Vec::new();
    let mut passed = 0usize;
    for (fixture_name, fixture_bytes) in &fixtures {
        let fixture_parses = crate::parse(String::from_utf8_lossy(fixture_bytes).as_ref()).is_ok();
        // The four deterministic cases of one fixture.
        let plan: Vec<(&str, Vec<u8>, bool, ReplayExpect)> = vec![
            (
                "golden",
                wire_frame(fixture_bytes),
                false,
                if fixture_parses {
                    ReplayExpect { exit: 0, status: "ok", code: None }
                } else {
                    ReplayExpect { exit: 1, status: "error", code: Some("protocol") }
                },
            ),
            (
                "malformed-frame",
                wire_frame(b"not-json{{{"),
                false,
                ReplayExpect { exit: 1, status: "error", code: Some("protocol") },
            ),
            (
                "truncated-frame",
                {
                    let mut frame = wire_frame(b"{\"status\":\"truncated\"");
                    frame.truncate(frame.len() - 1);
                    frame
                },
                false,
                ReplayExpect { exit: 1, status: "error", code: Some("framing") },
            ),
            (
                "early-close-with-auth",
                Vec::new(),
                true,
                ReplayExpect { exit: 1, status: "error", code: Some("framing") },
            ),
        ];
        for (case_name, response, with_auth, expect) in plan {
            let outcome = run_wire_case(tool_bin, response, with_auth, &expect, fixture_parses);
            cases.push(crate::obj(vec![
                ("fixture", crate::Json::Str(fixture_name.clone())),
                ("case", crate::Json::Str(case_name.to_owned())),
                ("ok", crate::Json::Bool(outcome.0)),
                ("detail", outcome.1),
            ]));
            if outcome.0 {
                passed += 1;
            }
        }
    }

    let rate = passed as f64 / cases.len() as f64;
    AuditResult::new(
        REPLAY,
        rate == 1.0,
        crate::obj(vec![
            ("fixtures", crate::Json::Num(fixtures.len().to_string())),
            ("cases", crate::Json::Num(cases.len().to_string())),
            ("passed", crate::Json::Num(passed.to_string())),
            ("pass_rate", crate::Json::Num(rate.to_string())),
            ("case_results", crate::Json::Arr(cases)),
        ]),
    )
}

/// Run the compiled tool against one scripted wire response and check the
/// exit code, the structured JSON answer, the error code, and the exact
/// outbound frame shape. A panic (exit 101) always fails the case.
fn run_wire_case(tool_bin: &Path, response: Vec<u8>, with_auth: bool, expect: &ReplayExpect, _fixture_parses: bool) -> (bool, Json) {
    let mut mock = WireMockServer::start(vec![response]);
    let port = mock.port;
    let mut command = Command::new(tool_bin);
    command.arg("--host").arg("127.0.0.1").arg("--port").arg(port.to_string());
    if with_auth {
        command.arg("--secret-env").arg("REPLAY_WIRE_SECRET");
        command.env("REPLAY_WIRE_SECRET", "replay-secret-value");
    }
    let output = command.output();
    let recorded = mock.requests();
    mock.stop();

    let mut failures: Vec<String> = Vec::new();
    let output = match output {
        Ok(output) => output,
        Err(error) => {
            return (
                false,
                crate::obj(vec![("failure", crate::Json::Str(format!("the tool could not run: {error}")))]),
            )
        }
    };
    let exit = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    if exit == 101 {
        failures.push("the tool panicked".to_owned());
    }
    if exit != expect.exit {
        failures.push(format!("exit {exit}, expected {}", expect.exit));
    }
    let answer = crate::parse(&stdout);
    match &answer {
        Ok(value) => match value.get("status") {
            Ok(crate::Json::Str(status)) if status == expect.status => {}
            other => failures.push(format!("stdout status is not {:?}: {other:?}", expect.status)),
        },
        Err(error) => failures.push(format!("stdout is not one JSON object: {error}")),
    }
    if let (Ok(value), Some(code)) = (&answer, expect.code) {
        match value.get("error").and_then(|error| error.get("code")) {
            Ok(crate::Json::Str(found)) if found == code => {}
            other => failures.push(format!("stdout error.code is not {code:?}: {other:?}")),
        }
    }

    // The outbound frame: one recorded connection, a consistent length
    // prefix, and a body whose probe is `identify`.
    let mut recorded_bytes = Vec::new();
    for request in &recorded {
        recorded_bytes.extend_from_slice(request);
    }
    if recorded_bytes.is_empty() {
        failures.push("the tool sent nothing".to_owned());
    } else {
        let mut framing_ok = false;
        if recorded_bytes.len() >= 4 {
            let claimed = u32::from_be_bytes([
                recorded_bytes[0],
                recorded_bytes[1],
                recorded_bytes[2],
                recorded_bytes[3],
            ]) as usize;
            if claimed == recorded_bytes.len() - 4 {
                let body = &recorded_bytes[4..];
                if let Ok(value) = crate::parse(String::from_utf8_lossy(body).as_ref()) {
                    if let Ok(crate::Json::Str(probe)) = value.get("probe") {
                        if probe == "identify" {
                            framing_ok = true;
                            if with_auth && value.get("auth").is_err() {
                                failures.push("the auth field is missing from the outbound probe".to_owned());
                            }
                        }
                    }
                }
            }
        }
        if !framing_ok && !failures.iter().any(|item| item.contains("outbound")) {
            failures.push("the outbound frame is not one consistent length-prefixed identify probe".to_owned());
        }
    }

    let mut detail = crate::obj(vec![
        ("exit", crate::Json::Num(exit.to_string())),
        ("stdout", crate::Json::Str(stdout)),
        ("failures", crate::Json::Arr(failures.iter().map(|item| crate::Json::Str(item.clone())).collect())),
    ]);
    if !failures.is_empty() && !stderr.is_empty() {
        let tail: String = stderr.chars().rev().take(2000).collect::<Vec<char>>().into_iter().rev().collect();
        if let crate::Json::Obj(fields) = &mut detail {
            fields.insert("stderr_tail".to_owned(), crate::Json::Str(tail));
        }
    }
    (failures.is_empty(), detail)
}

// ---------------------------------------------------------------------------
// 5. audit_harness_contract
// ---------------------------------------------------------------------------

/// The harness-contract audit: `--describe` validates as a real manifest
/// with reference-only input slots, and the usage document is complete.
pub fn audit_harness_contract(tool_bin: &Path, usage_md: &str, tool_source: &str) -> AuditResult {
    let mut failures: Vec<String> = Vec::new();
    let mut checks: Vec<Json> = Vec::new();

    let mut record = |checks: &mut Vec<Json>, name: &str, ok: bool, detail: &str| {
        checks.push(crate::obj(vec![
            ("check", crate::Json::Str(name.to_owned())),
            ("ok", crate::Json::Bool(ok)),
            ("detail", crate::Json::Str(detail.to_owned())),
        ]));
        if !ok {
            failures.push(format!("{name}: {detail}"));
        }
    };

    // 1. --describe answers with one parseable manifest.
    let described = match Command::new(tool_bin).arg("--describe").output() {
        Err(error) => {
            record(&mut checks, "describe-runs", false, &format!("the tool could not run: {error}"));
            None
        }
        Ok(output) if !output.status.success() => {
            record(
                &mut checks,
                "describe-runs",
                false,
                &format!("--describe exited {}", output.status.code().unwrap_or(-1)),
            );
            None
        }
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            match crate::parse(&stdout) {
                Ok(value) => {
                    record(&mut checks, "describe-runs", true, "one JSON object");
                    Some(value)
                }
                Err(error) => {
                    record(&mut checks, "describe-runs", false, &format!("stdout is not JSON: {error}"));
                    None
                }
            }
        }
    };

    let manifest = described.clone().unwrap_or(crate::Json::Null);
    // 2. The manifest carries real classes and reference-only slots.
    let class_ok = manifest.get("class").ok().and_then(|value| value.text().ok()).map(|value| !value.trim().is_empty()).unwrap_or(false);
    record(&mut checks, "manifest-class", class_ok, "the manifest names its class");
    for slot in ["host_ref", "port_ref", "secret_ref"] {
        let present = manifest
            .get("inputs")
            .and_then(|inputs| inputs.get(slot))
            .ok()
            .and_then(|reference| reference.get("env").ok())
            .and_then(|value| value.text().ok().map(|value| !value.trim().is_empty()))
            .unwrap_or(false);
        record(&mut checks, &format!("manifest-{slot}-reference"), present, "the slot resolves through a named environment reference, never a baked value");
    }
    let exit_codes = manifest
        .get("outputs")
        .and_then(|outputs| outputs.get("exit_codes"))
        .ok()
        .map(|codes| ["0", "1", "2"].iter().all(|code| codes.get(code).is_ok()))
        .unwrap_or(false);
    record(&mut checks, "manifest-exit-codes", exit_codes, "the manifest documents exit codes 0, 1 and 2");
    let framing = manifest
        .get("protocol")
        .and_then(|protocol| protocol.get("framing"))
        .ok()
        .and_then(|value| value.text().ok().map(|value| !value.trim().is_empty()))
        .unwrap_or(false);
    record(&mut checks, "manifest-framing", framing, "the manifest names its framing");

    // 3. The usage document is complete.
    let lowered = usage_md.to_lowercase();
    for (name, needle) in [
        ("usage-parameters", "parameter"),
        ("usage-types", "type"),
        ("usage-defaults", "default"),
        ("usage-call-sequence", "call sequence"),
    ] {
        record(&mut checks, name, lowered.contains(needle), "the usage document covers the contract section");
    }
    for flag in ["--host", "--port", "--secret-env"] {
        record(&mut checks, &format!("usage-mentions-{flag}"), usage_md.contains(flag), "the usage document names the flag");
    }
    if let Some(secret_env) = manifest
        .get("inputs")
        .and_then(|inputs| inputs.get("secret_ref"))
        .ok()
        .and_then(|reference| reference.get("env").ok())
        .and_then(|value| value.text().ok().map(|value| value.to_owned()))
    {
        record(
            &mut checks,
            "usage-names-secret-slot",
            usage_md.contains(&secret_env),
            "the usage document names the secret slot",
        );
    }

    // 4. The slots are resolved at run time, never baked.
    record(
        &mut checks,
        "source-resolves-slots",
        tool_source.contains("env::var"),
        "the source reads its slots from the environment at run time",
    );

    AuditResult::new(
        HARNESS_CONTRACT,
        failures.is_empty(),
        crate::obj(vec![
            ("checks", crate::Json::Arr(checks)),
            ("failures", crate::Json::Arr(failures.into_iter().map(crate::Json::Str).collect())),
        ]),
    )
}

#[cfg(test)]
mod inline_tests {
    use super::*;

    #[test]
    fn audit_static_passes_the_generated_baseline_and_fails_a_leaky_refinement() {
        let baseline = super::super::codegen::generate_baseline("test-class", "prove the census", None, &[]);
        let clean = audit_static(&baseline.tool_rs, None);
        assert!(clean.ok, "the generated baseline must pass the static census: {:?}", clean.detail);

        let leaky = format!("{}\nlet key = \"sk-live-abcdef123456\";\nlet addr = \"10.1.2.3\";\n", baseline.tool_rs);
        let dirty = audit_static(&leaky, None);
        assert!(!dirty.ok, "a credential plus an IPv4 literal must fail");
        let text = dirty.detail.string();
        assert!(text.contains("sk-live-abcdef123456"), "the finding must name the credential: {text}");
        assert!(text.contains("IPv4"), "the finding must name the address: {text}");
    }

    #[test]
    fn the_word_boundary_scan_does_not_match_a_substring() {
        assert!(contains_as_word("fn device_probe() {}", "device_probe"));
        assert!(contains_as_word("device_probe", "device_probe"));
        assert!(!contains_as_word("fn mydevice_probe_x() {}", "device_probe"));
        assert!(!contains_as_word("nothing here", "device_probe"));
    }

    #[test]
    fn the_credential_classifier_flags_vendor_shapes_only() {
        assert!(looks_like_credential("sk-live-abcdef"));
        assert!(looks_like_credential("eyJhbGciOiJIUzI1NiJ9.payload.signature"));
        assert!(looks_like_credential("0123456789abcdef0123456789abcdef"));
        assert!(!looks_like_credential("identify"));
        assert!(!looks_like_credential("application/json"));
        assert!(!looks_like_credential("the probe completed"));
    }

    #[test]
    fn the_frame_encoder_writes_a_big_endian_length_prefix() {
        let frame = wire_frame(b"abc");
        assert_eq!(frame, vec![0, 0, 0, 3, b'a', b'b', b'c']);
    }
}