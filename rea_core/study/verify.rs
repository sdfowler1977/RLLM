//! The verification leg: the ladder of predictions a study makes, checked
//! against what a device actually answers.
//!
//! Three rules hold here, and they are the rules the leg is for:
//!
//! 1. **A control command is never executed by the verifier.** A prediction
//!    about a control command is recorded and handed to the agent; the leg
//!    marks it `NotRun` and never opens a socket for it. REA does not turn
//!    the lights off to check a prediction.
//! 2. **A wrong study never blocks probing.** The output of this module is
//!    a report. It never gates a discovery or a plan: a refuted prediction
//!    downgrades a confidence, it does not remove a transport.
//! 3. **A shape-only prediction is recorded as weaker.** A prediction that
//!    only asks for "some well-formed answer" is confirmed more weakly than
//!    one that names the fields, and the report says so, so a reader sees
//!    "3 confirmed, 1 shape-only, 2 unconfirmed" instead of one boolean.

use crate::Json::*;
use crate::{obj, s, Json};
use crate::access_engine::probe;

/// What a prediction is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PredictionKind {
    PortOpen,
    Announces,
    TlsCommonName,
    SessionEstablishes,
    StateReadable,
    CommandAccepted,
    ConsentOutcome,
}

impl PredictionKind {
    pub fn label(&self) -> &'static str {
        match self {
            PredictionKind::PortOpen => "port-open",
            PredictionKind::Announces => "announces",
            PredictionKind::TlsCommonName => "tls-common-name",
            PredictionKind::SessionEstablishes => "session-establishes",
            PredictionKind::StateReadable => "state-readable",
            PredictionKind::CommandAccepted => "command-accepted",
            PredictionKind::ConsentOutcome => "consent-outcome",
        }
    }

    pub fn parse(label: &str) -> Option<PredictionKind> {
        match label.trim() {
            "port-open" => Some(PredictionKind::PortOpen),
            "announces" => Some(PredictionKind::Announces),
            "tls-common-name" => Some(PredictionKind::TlsCommonName),
            "session-establishes" => Some(PredictionKind::SessionEstablishes),
            "state-readable" => Some(PredictionKind::StateReadable),
            "command-accepted" => Some(PredictionKind::CommandAccepted),
            "consent-outcome" => Some(PredictionKind::ConsentOutcome),
            _ => None,
        }
    }

    /// True when the prediction is about a command the device carries out.
    /// Such a prediction is never executed by the verifier.
    pub fn is_control(&self) -> bool {
        matches!(self, PredictionKind::CommandAccepted)
    }
}

/// What the answer must carry for the prediction to count as confirmed.
#[derive(Clone, Debug)]
pub enum Expectation {
    /// The answer must carry these (field, value) pairs somewhere.
    Contains(Vec<(String, String)>),
    /// The answer must carry one of these statuses.
    Status(Vec<u16>),
    /// The answer must carry these (field, value) pairs with these values.
    FieldEquals(Vec<(String, String)>),
    /// Some well-formed answer will do. This is the weak prediction.
    ShapeOnly,
}

impl Expectation {
    /// The strength of the expectation: a shape-only prediction is weaker
    /// than one that names what it wants.
    pub fn strength(&self) -> &'static str {
        match self {
            Expectation::ShapeOnly => "shape-only",
            _ => "strong",
        }
    }

    pub fn to_json(&self) -> Json {
        match self {
            Expectation::Contains(pairs) => obj(vec![
                ("kind", s("contains")),
                ("pairs", Arr(pairs.iter().map(|(field, value)| obj(vec![("field", s(field)), ("value", s(value))])).collect())),
            ]),
            Expectation::Status(statuses) => obj(vec![
                ("kind", s("status")),
                ("statuses", Arr(statuses.iter().map(|status| Num(status.to_string())).collect())),
            ]),
            Expectation::FieldEquals(pairs) => obj(vec![
                ("kind", s("field-equals")),
                ("pairs", Arr(pairs.iter().map(|(field, value)| obj(vec![("field", s(field)), ("value", s(value))])).collect())),
            ]),
            Expectation::ShapeOnly => obj(vec![("kind", s("shape-only"))]),
        }
    }

    pub fn from_json(value: &Json) -> Option<Expectation> {
        match value.get("kind").ok()?.text().ok()? {
            "contains" => Some(Expectation::Contains(pairs_of(value))),
            "status" => {
                let mut statuses = Vec::new();
                if let Ok(items) = value.get("statuses").ok()?.array() {
                    for item in items {
                        // A status is a number; a document may carry it as a
                        // number or as its text, and both are read the same.
                        let raw = match item {
                            Num(raw) | Str(raw) => raw.clone(),
                            _ => continue,
                        };
                        if let Some(status) = raw.parse::<u16>().ok() {
                            statuses.push(status);
                        }
                    }
                }
                Some(Expectation::Status(statuses))
            }
            "field-equals" => Some(Expectation::FieldEquals(pairs_of(value))),
            "shape-only" => Some(Expectation::ShapeOnly),
            _ => None,
        }
    }
}

/// The (field, value) pairs of one expectation.
fn pairs_of(value: &Json) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    if let Some(items) = value.get("pairs").ok().and_then(|item| item.array().ok()) {
        for item in items {
            let field = item.get("field").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned();
            let text = item.get("value").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned();
            if !field.is_empty() {
                pairs.push((field, text));
            }
        }
    }
    pairs
}

/// One prediction the study makes about a device of its class.
#[derive(Clone, Debug)]
pub struct Prediction {
    /// The ladder id, e.g. "V-L2-001".
    pub id: String,
    pub kind: PredictionKind,
    /// The exact probe or message the study predicts.
    pub request: Json,
    pub expect: Expectation,
    /// The sources that predicted it.
    pub source_ids: Vec<String>,
}

impl Prediction {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("id", s(&self.id)),
            ("kind", s(self.kind.label())),
            ("request", self.request.clone()),
            ("expect", self.expect.to_json()),
            ("source_ids", Arr(self.source_ids.iter().map(|item| s(item)).collect())),
        ])
    }

    pub fn from_json(value: &Json) -> Option<Prediction> {
        Some(Prediction {
            id: value.get("id").ok()?.text().ok()?.to_owned(),
            kind: PredictionKind::parse(value.get("kind").ok()?.text().ok()?)?,
            request: value.get("request").ok()?.clone(),
            expect: Expectation::from_json(value.get("expect").ok()?)?,
            source_ids: super::grammar::texts_of(value, "source_ids"),
        })
    }

    /// The port the prediction is about, when it names one.
    pub fn port(&self) -> Option<u16> {
        match self.request.get("port") {
            Ok(Num(raw)) | Ok(Str(raw)) => raw.parse::<u16>().ok(),
            _ => None,
        }
    }

    /// The path the prediction is about, when it names one.
    pub fn path(&self) -> String {
        match self.request.get("path") {
            Ok(Str(path)) => path.to_owned(),
            _ => "/".to_owned(),
        }
    }

    /// Whether the prediction is over an encrypted channel.
    pub fn secure(&self) -> bool {
        matches!(self.request.get("secure"), Ok(Bool(true)))
    }
}

/// What the check found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The device answered as the study predicted.
    Confirmed,
    /// The device could not be checked: no answer came, or the check could
    /// not be made.
    Unconfirmed,
    /// The device answered and contradicted the study.
    Refuted,
    /// The check was not run, and the reason says why.
    NotRun,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Confirmed => "confirmed",
            Verdict::Unconfirmed => "unconfirmed",
            Verdict::Refuted => "refuted",
            Verdict::NotRun => "not-run",
        }
    }
}

/// The outcome of one prediction.
#[derive(Clone, Debug)]
pub struct PredictionOutcome {
    pub id: String,
    pub verdict: Verdict,
    /// What was observed.
    pub observed: Json,
    /// Why the outcome is what it is, when there is something to say.
    pub discrepancy: Option<String>,
    pub at: String,
    /// The strength of the expectation that was checked: "strong" or
    /// "shape-only". A shape-only prediction is confirmed more weakly.
    pub strength: String,
}

impl PredictionOutcome {
    pub fn to_json(&self) -> Json {
        let mut fields = vec![
            ("id", s(&self.id)),
            ("verdict", s(self.verdict.label())),
            ("observed", self.observed.clone()),
            ("strength", s(&self.strength)),
            ("at", s(&self.at)),
        ];
        match &self.discrepancy {
            Some(reason) => fields.push(("discrepancy", s(reason))),
            None => fields.push(("discrepancy", Null)),
        }
        obj(fields)
    }
}

/// The reason a control-command prediction is not run.
pub const CONTROL_COMMAND_REASON: &str = "control commands are agent-invoked (A3)";

/// Run one prediction against a device.
///
/// A control command is never executed here: the prediction is recorded as
/// `NotRun` and no socket is opened for it. Every other prediction is
/// checked with the engine's own probe helpers, so the check is the same
/// observation the plan is built from.
pub fn check_one(prediction: &Prediction, host: &str, timeout_ms: u64) -> PredictionOutcome {
    let at = super::provenance::utc_timestamp();
    if prediction.kind.is_control() {
        return PredictionOutcome {
            id: prediction.id.clone(),
            verdict: Verdict::NotRun,
            observed: obj(vec![
                ("executed", Bool(false)),
                ("statement", s("REA describes commands; the agent carries them out (A3)")),
            ]),
            discrepancy: Some(CONTROL_COMMAND_REASON.to_owned()),
            at,
            strength: prediction.expect.strength().to_owned(),
        };
    }
    let port = prediction.port().unwrap_or(0);
    match prediction.kind {
        PredictionKind::PortOpen => {
            let answer = probe::connect(host, port, timeout_ms);
            let verdict = match answer {
                probe::Connect::Open => Verdict::Confirmed,
                _ => Verdict::Unconfirmed,
            };
            PredictionOutcome {
                id: prediction.id.clone(),
                verdict,
                observed: obj(vec![
                    ("port", Num(port.to_string())),
                    ("state", s(answer.label())),
                    ("detail", s(&answer.detail())),
                ]),
                discrepancy: match answer {
                    probe::Connect::Open => None,
                    other => Some(format!("the port did not open: {}", other.detail())),
                },
                at,
                strength: prediction.expect.strength().to_owned(),
            }
        }
        PredictionKind::Announces => {
            match probe::banner(host, port, timeout_ms) {
                Some(bytes) => PredictionOutcome {
                    id: prediction.id.clone(),
                    verdict: Verdict::Confirmed,
                    observed: obj(vec![
                        ("port", Num(port.to_string())),
                        ("banner", s(&String::from_utf8_lossy(&bytes))),
                    ]),
                    discrepancy: None,
                    at,
                    strength: prediction.expect.strength().to_owned(),
                },
                None => PredictionOutcome {
                    id: prediction.id.clone(),
                    verdict: Verdict::Unconfirmed,
                    observed: obj(vec![("port", Num(port.to_string())), ("banner", Null)]),
                    discrepancy: Some("the device sent no announcement".to_owned()),
                    at,
                    strength: prediction.expect.strength().to_owned(),
                },
            }
        }
        PredictionKind::TlsCommonName => {
            let answer = probe::tls_probe(host, port, timeout_ms);
            PredictionOutcome {
                id: prediction.id.clone(),
                verdict: if answer.present { Verdict::Confirmed } else { Verdict::Unconfirmed },
                observed: obj(vec![
                    ("port", Num(port.to_string())),
                    ("tls", Bool(answer.present)),
                    ("version", s(&answer.version)),
                    ("detail", s(&answer.detail)),
                ]),
                discrepancy: if answer.present {
                    None
                } else {
                    Some("the service offered no tls handshake".to_owned())
                },
                at,
                strength: prediction.expect.strength().to_owned(),
            }
        }
        PredictionKind::SessionEstablishes
        | PredictionKind::StateReadable
        | PredictionKind::ConsentOutcome => {
            let path = prediction.path();
            match probe::http_exchange(host, port, &path, prediction.secure(), timeout_ms) {
                Ok(reply) => {
                    let (verdict, discrepancy) = evaluate(&prediction.expect, &reply);
                    PredictionOutcome {
                        id: prediction.id.clone(),
                        verdict,
                        observed: reply.to_json(),
                        discrepancy,
                        at,
                        strength: prediction.expect.strength().to_owned(),
                    }
                }
                Err(reason) => PredictionOutcome {
                    id: prediction.id.clone(),
                    verdict: Verdict::Unconfirmed,
                    observed: obj(vec![("port", Num(port.to_string())), ("path", s(&path))]),
                    discrepancy: Some(reason),
                    at,
                    strength: prediction.expect.strength().to_owned(),
                },
            }
        }
        PredictionKind::CommandAccepted => unreachable!("the control command was handled above"),
    }
}

/// Check one prediction against the answer the device gave.
///
/// A device that answered and said something else refutes the prediction; an
/// answer that carries what was asked for confirms it. A shape-only
/// expectation confirms any well-formed answer, and is recorded as weaker.
fn evaluate(expect: &Expectation, reply: &probe::HttpReply) -> (Verdict, Option<String>) {
    match expect {
        Expectation::ShapeOnly => (Verdict::Confirmed, None),
        Expectation::Status(statuses) => {
            if statuses.contains(&reply.status) {
                (Verdict::Confirmed, None)
            } else {
                (
                    Verdict::Refuted,
                    Some(format!(
                        "the answer carried status {}; the study expected one of {:?}",
                        reply.status, statuses
                    )),
                )
            }
        }
        Expectation::Contains(pairs) => {
            for (field, value) in pairs {
                if !answer_carries(reply, field, value) {
                    return (
                        Verdict::Refuted,
                        Some(format!("the answer did not carry {field}={value}")),
                    );
                }
            }
            (Verdict::Confirmed, None)
        }
        Expectation::FieldEquals(pairs) => {
            for (field, value) in pairs {
                let found = reply
                    .header(field)
                    .map(|header| header == value)
                    .unwrap_or_else(|| reply.body.contains(value.as_str()));
                if !found {
                    return (
                        Verdict::Refuted,
                        Some(format!("the answer did not carry {field}={value}")),
                    );
                }
            }
            (Verdict::Confirmed, None)
        }
    }
}

/// Whether the answer carries a field with a value, in the body or in a
/// header of that name.
fn answer_carries(reply: &probe::HttpReply, field: &str, value: &str) -> bool {
    if let Some(header) = reply.header(field) {
        if header.contains(value) {
            return true;
        }
    }
    reply.body.contains(value) && (field.is_empty() || reply.body.contains(field))
}

/// Run the ladder against a device and report every prediction.
///
/// The report is a report: it writes nothing, changes nothing, and gates
/// nothing. The caller decides what a refuted prediction means for the plan.
pub fn run_ladder(predictions: &[Prediction], host: &str, timeout_ms: u64) -> Vec<PredictionOutcome> {
    predictions
        .iter()
        .map(|prediction| check_one(prediction, host, timeout_ms))
        .collect()
}

/// The counts of a report: how many confirmed, how many refuted, how many
/// could not be checked, and how many were not run.
pub fn tally(outcomes: &[PredictionOutcome]) -> Json {
    let mut confirmed = 0usize;
    let mut refuted = 0usize;
    let mut unconfirmed = 0usize;
    let mut not_run = 0usize;
    let mut shape_only = 0usize;
    for outcome in outcomes {
        match outcome.verdict {
            Verdict::Confirmed => confirmed += 1,
            Verdict::Refuted => refuted += 1,
            Verdict::Unconfirmed => unconfirmed += 1,
            Verdict::NotRun => not_run += 1,
        }
        if outcome.strength == "shape-only" {
            shape_only += 1;
        }
    }
    obj(vec![
        ("confirmed", Num(confirmed.to_string())),
        ("refuted", Num(refuted.to_string())),
        ("unconfirmed", Num(unconfirmed.to_string())),
        ("not_run", Num(not_run.to_string())),
        ("shape_only", Num(shape_only.to_string())),
        (
            "statement",
            s("the report is a report: it gates nothing, a refuted prediction downgrades a confidence and never removes a transport, and a shape-only prediction is confirmed more weakly than a named one"),
        ),
    ])
}

/// Proofs for the verification leg.
///
/// A control command is never run by the verifier and never opens a socket
/// for it, and a refuted prediction writes nothing and changes no state:
/// the report is a report, and a refutation corrects the map and not the
/// record.
#[cfg(test)]
mod verification_proof {
    use super::{check_one, Expectation, Prediction, PredictionKind, Verdict, CONTROL_COMMAND_REASON};
    use crate::Json::*;
    use crate::{obj, s};

    /// One prediction of the fixture ladder.
    fn prediction(
        id: &str,
        kind: PredictionKind,
        port: u16,
        path: &str,
        expect: Expectation,
    ) -> Prediction {
        Prediction {
            id: id.to_owned(),
            kind,
            request: obj(vec![
                ("port", Num(port.to_string())),
                ("path", s(path)),
            ]),
            expect,
            source_ids: Vec::new(),
        }
    }

    /// A stub that answers one request with the given status and body.
    ///
    /// The stub is the test's own socket, not a program: it is a listener in
    /// this process that answers once and stops.
    fn stub(status: u16, body: &str) -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("the fixture listener was bound");
        listener
            .set_nonblocking(true)
            .expect("the fixture listener does not block");
        let port = listener
            .local_addr()
            .expect("the fixture listener has an address")
            .port();
        let answer = format!(
            "HTTP/1.1 {status} Stub\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut buffer = [0u8; 1024];
                        let _ = stream.read(&mut buffer);
                        let _ = stream.write_all(answer.as_bytes());
                        let _ = stream.flush();
                        return;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            }
        });
        (port, handle)
    }

    /// Every file under one data-root directory, with its size and its
    /// modification time: the state a check could change.
    fn listing_under(root: &std::path::Path) -> Vec<(String, u64, Option<std::time::SystemTime>)> {
        let mut out = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(directory) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(&directory) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path);
                    continue;
                }
                let meta = entry.metadata().ok();
                out.push((
                    path.display().to_string(),
                    meta.as_ref().map(|item| item.len()).unwrap_or(0),
                    meta.as_ref().and_then(|item| item.modified().ok()),
                ));
            }
        }
        out.sort();
        out
    }

    #[test]
    fn a_control_command_prediction_is_not_run_and_opens_no_socket() {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("the fixture listener was bound");
        listener
            .set_nonblocking(true)
            .expect("the fixture listener does not block");
        let port = listener
            .local_addr()
            .expect("the fixture listener has an address")
            .port();
        let outcome = check_one(
            &prediction(
                "V-L1-001",
                PredictionKind::CommandAccepted,
                port,
                "/command",
                Expectation::ShapeOnly,
            ),
            "127.0.0.1",
            250,
        );
        assert_eq!(
            outcome.verdict,
            Verdict::NotRun,
            "a control command is never run by the verifier"
        );
        assert_eq!(
            outcome.discrepancy.as_deref(),
            Some(CONTROL_COMMAND_REASON),
            "the outcome names why it was not run"
        );
        assert!(
            matches!(
                listener.accept(),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ),
            "the verifier opened no socket for a control command"
        );
    }

    #[test]
    fn a_refuted_prediction_writes_nothing_and_changes_no_state() {
        // REA_DATA_DIR is process-wide: parallel sweep, perf, lattice and CLI
        // tests point it at their own roots and write there, so listing the
        // process data root before and after compares other tests' writes.
        // Run the check in a child copy of the test binary with a private
        // data root, so only this test can write under the listed root.
        const CHILD: &str = "REA_STUDY_VERIFY_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let root = crate::root_hygiene::test_fixture_root("rea-study-verify");
            let exe = std::env::current_exe().expect("test binary path");
            let output = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "study::verify::verification_proof::a_refuted_prediction_writes_nothing_and_changes_no_state",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .env("REA_DATA_DIR", &root)
                .output()
                .expect("the child test binary ran");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let _ = std::fs::remove_dir_all(&root);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "the refuted-prediction check failed in its child process:\n{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let (port, stub) = stub(500, "the device said no");
        // Snapshot the path once: parallel tests flip REA_DATA_DIR between the
        // before and after listings, so both must list the same directory.
        let root = crate::access_engine::knowledge::data_root();
        let before = listing_under(&root);
        let outcome = check_one(
            &prediction(
                "V-L2-002",
                PredictionKind::StateReadable,
                port,
                "/state",
                Expectation::Status(vec![200]),
            ),
            "127.0.0.1",
            2000,
        );
        let after = listing_under(&root);
        stub.join().ok();
        // Another test owns this data root and may delete the whole directory
        // while the check runs (perf::bench_card_lease_wait removes its
        // rea-perf-lease-<pid> root when it ends). A directory that existed and
        // is gone afterwards was removed by its owner, not written by the
        // verifier, so there is nothing left to compare.
        let removed_by_owner = !before.is_empty() && !root.exists();
        assert_eq!(
            outcome.verdict,
            Verdict::Refuted,
            "an answer that contradicts the study refutes the prediction"
        );
        assert!(
            outcome
                .discrepancy
                .as_deref()
                .unwrap_or("")
                .contains("500"),
            "the refutation names the answer it was given: {:?}",
            outcome.discrepancy
        );
        assert!(
            before == after || removed_by_owner,
            "a refuted prediction writes nothing and changes no state: before {before:?} after {after:?}"
        );
    }
}
