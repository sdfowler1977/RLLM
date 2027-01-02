//! The five named GAP-8.7 tests.
//!
//! Every test drives the real production path: the engine entry points the
//! MCP dispatcher and the CLI table both reach, the real loopback mocks,
//! the real ledger chain, the real MCP wire session. Each test holds a
//! thread-local data root so parallel test threads never share a run, and
//! cleans its root up when it finishes.
//!
//! 1. `workshop_offline_replay_e2e` — start → ingest → resume → status →
//!    stop over one loopback replay mock, end to end.
//! 2. `workshop_keep_revert_and_negative_churn` — the churn classifier,
//!    the score vector, the cost delta, the stall flag and the keep/revert
//!    contract at unit level, plus the engine-level revert of a churn-only
//!    round and the engine-level keep of a substantive round.
//! 3. `workshop_crash_and_resume_persistence` — a torn ledger tail is
//!    quarantined and the chain survives; a corrupt mid-chain line is
//!    refused; the revision token refuses a stale resume with the
//!    structured `REA-WORKSHOP-STALE` envelope; the run persists across
//!    reads.
//! 4. `workshop_openai_schedule_and_fallback` — the OpenAI-compatible
//!    client against scripted mocks: retryable exhaustion falls through the
//!    chain, terminal statuses advance immediately, empty answers and SSE
//!    streams parse, the endpoint rule holds, the key never leaks into a
//!    recorded byte, and the fixed-EST schedule decides peak/off-peak with
//!    the peak-boundary handoff.
//! 5. `mcp_default_hot_cold_and_discover_tools` — the real MCP wire
//!    session serves the hot-cold default listing with the six workshop
//!    tools inside the 24-tool / 49152-byte budget, a cold tool is absent
//!    until discovered, and the `full` profile serves the whole catalog.

use super::engine;
use super::mock::{MockBehavior, MockServer};
use super::routing::{self, ClockSource};
use super::scoring::{self, AuditVerdicts, Churn};
use super::store;
use crate::Json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// The shared lock for every test that moves the process environment.
static ENV_LOCK: Mutex<()> = Mutex::new(());

static ROOT_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// One unique test root under the temp dir, named after the test.
fn unique_root(name: &str) -> PathBuf {
    let slot = ROOT_COUNTER.fetch_add(1, Ordering::Relaxed);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!("rea-g87ws-{name}-{}-{stamp}-{slot}", std::process::id()));
    std::fs::create_dir_all(&root).expect("the test root is created");
    root
}

fn args(text: &str) -> Json {
    crate::parse(text).expect("the test arguments parse")
}

/// The text of one scalar field. The engine writes its counts and rates as
/// `Num` and its labels as `Str`; both read back as text here, so a numeric
/// field never reads as absent.
fn scalar_at(value: &Json, key: &str) -> Option<String> {
    match value.get(key) {
        Ok(Json::Str(raw)) | Ok(Json::Num(raw)) => Some(raw.clone()),
        _ => None,
    }
}

fn text_at(value: &Json, key: &str) -> String {
    scalar_at(value, key).unwrap_or_default()
}

fn num_at(value: &Json, key: &str) -> f64 {
    scalar_at(value, key)
        .and_then(|raw| raw.parse::<f64>().ok())
        .unwrap_or(f64::NAN)
}

fn bool_at(value: &Json, key: &str) -> bool {
    matches!(value.get(key), Ok(Json::Bool(true)))
}

fn quoted(text: &str) -> Json {
    Json::Str(text.to_owned())
}

/// The per-root routing config: local_only over one loopback mock. The
/// engine resolves the config against the DATA root, so the file lives at
/// `<root>/workshop/llm_routing.json`.
fn write_routing_config(root: &Path, mock: &MockServer) {
    let config = crate::obj(vec![
        ("routing_mode", quoted("local_only")),
        (
            "providers",
            Json::Arr(vec![crate::obj(vec![
                ("id", quoted(routing::PROVIDER_LOCAL_QUEEN)),
                ("base_url", quoted(&mock.base_url())),
                ("model", quoted("TestQueen")),
            ])]),
        ),
    ]);
    let directory = root.join("workshop");
    std::fs::create_dir_all(&directory).expect("the workshop directory is created");
    std::fs::write(directory.join("llm_routing.json"), config.string()).expect("the routing config is written");
}

/// One OpenAI-compatible completion envelope whose `message.content` is
/// the supplied refinement text.
fn completion(content: &str) -> String {
    let message = crate::obj(vec![
        ("content", quoted(content)),
        ("finish_reason", quoted("stop")),
    ]);
    let usage = crate::obj(vec![
        ("prompt_tokens", Json::Num("11".to_owned())),
        ("completion_tokens", Json::Num("5".to_owned())),
        ("total_tokens", Json::Num("16".to_owned())),
    ]);
    crate::obj(vec![
        ("choices", Json::Arr(vec![crate::obj(vec![("message", message)])])),
        ("usage", usage),
    ])
    .string()
}

/// The refinement the mock answers with: one blueprint-data change. The
/// tool source stays put, so the churn classifier must call it
/// BlueprintData — substantive, keepable.
fn blueprint_refinement() -> String {
    crate::obj(vec![(
        "blueprint",
        crate::obj(vec![("workshop_note", quoted("round-1"))]),
    )])
    .string()
}

fn ledger_rows(ledger: &Path) -> Vec<Json> {
    store::scan_ledger(ledger)
        .expect("the ledger scans")
        .rows
}

fn body_text(row: &Json, key: &str) -> String {
    row.get("body")
        .ok()
        .and_then(|body| body.get(key).ok())
        .and_then(|value| value.text().ok())
        .unwrap_or("")
        .to_owned()
}

fn event_of(row: &Json) -> String {
    body_text(row, "event")
}

fn round_rows(ledger: &Path) -> Vec<Json> {
    ledger_rows(ledger)
        .into_iter()
        .filter(|row| event_of(row) == "round")
        .collect()
}

fn cleanup(root: &Path) {
    super::set_test_data_root(None);
    let _ = std::fs::remove_dir_all(root);
}

// ---------------------------------------------------------------------------
// 1. The offline end-to-end run.
// ---------------------------------------------------------------------------

#[test]
fn workshop_offline_replay_e2e() {
    let root = unique_root("e2e");
    super::set_test_data_root(Some(root.clone()));
    // The engine writes every persistent byte under the WORKSHOP root; the
    // store helpers take that root, never the data root.
    let wroot = super::workshop_root();

    let mut mock = MockServer::start(vec![MockBehavior::Json(completion(&blueprint_refinement()))]);
    write_routing_config(&root, &mock);

    // start: the run is created with its candidate and snapshot on disk.
    let started = engine::start(&args(
        "{\"class_slug\":\"e2e-offline\",\"goal\":\"prove the offline replay loop end to end\"}",
    ))
    .expect("the run starts");
    let run_id = text_at(&started, "run_id");
    assert!(run_id.starts_with("wsr-"), "the run id is minted: {run_id}");
    assert_eq!(text_at(&started, "status"), "created");
    assert!(matches!(started.get("matched_blueprint"), Ok(Json::Null)), "a fresh class matches no published blueprint");
    assert_eq!(text_at(&started, "next_action"), "workshop_resume");
    assert_eq!(num_at(&started, "revision"), 2.0, "start lands at revision 2");

    let ledger = store::ledger_path(&wroot, &run_id);
    let all_rows = ledger_rows(&ledger);
    let start_rows: Vec<&Json> = all_rows.iter().filter(|row| event_of(row) == "start").collect();
    assert_eq!(start_rows.len(), 1, "the start event is the first ledger row");
    assert_eq!(body_text(start_rows[0], "class_slug"), "e2e-offline");
    assert_eq!(body_text(start_rows[0], "routing_mode"), "local_only", "the run header records the resolved routing mode");

    // ingest: the capture is sanitized, stored, and idempotent.
    let capture = "{\"device\":\"e2e-unit\",\"token\":\"sk-e2e-secret-value\",\"addr\":\"10.4.5.6\"}";
    let ingest_args = format!(
        "{{\"run_id\":{},\"capture\":{}}}",
        quoted(&run_id).string(),
        quoted(capture).string()
    );
    let ingested = engine::ingest_capture(&args(&ingest_args)).expect("the capture ingests");
    let fixture_id = text_at(&ingested, "fixture_id");
    assert!(fixture_id.starts_with("fx-"), "the fixture id is the digest prefix: {fixture_id}");
    let redactions = ingested.get("sanitized_redactions").expect("the answer carries the redaction counts");
    assert_eq!(text_at(redactions, "secrets"), "1", "the token value is redacted");
    assert_eq!(text_at(redactions, "ipv4"), "1", "the IPv4 literal is redacted");
    let fixture_text = std::fs::read_to_string(store::fixtures_dir(&wroot, &run_id).join(format!("{fixture_id}.json")))
        .expect("the fixture is stored");
    assert!(fixture_text.contains("<redacted:secret>"), "the fixture carries the secret marker");
    assert!(fixture_text.contains("<redacted:ipv4>"), "the fixture carries the address marker");
    assert!(!fixture_text.contains("sk-e2e-secret-value"), "the secret VALUE never survives into the fixture");
    assert!(!fixture_text.contains("10.4.5.6"), "the address VALUE never survives into the fixture");
    let sha_first = text_at(&ingested, "sha256");
    let again = engine::ingest_capture(&args(&ingest_args)).expect("the re-ingest answers");
    assert_eq!(text_at(&again, "fixture_id"), fixture_id, "re-ingesting the same capture is idempotent");
    assert_eq!(text_at(&again, "sha256"), sha_first, "the fixture identity is stable");

    // resume: the round loop runs over the loopback replay mock.
    let resume_args = format!("{{\"run_id\":{}}}", quoted(&run_id).string());
    let resumed = engine::resume(&args(&resume_args)).expect("the run resumes");
    let rounds: u64 = text_at(&resumed, "rounds_completed").parse().expect("the round count parses");
    assert!(rounds >= 1, "the loop runs at least one round, ran {rounds}");
    let final_status = text_at(&resumed, "status");
    assert!(
        final_status == "verified_complete" || final_status == "awaiting_capture",
        "the run reaches a terminal status, reached {final_status}"
    );

    // The status tool reads the same truth the ledger carries.
    let status = engine::status(&args(&resume_args)).expect("the status answers");
    assert_eq!(text_at(&status, "run_id"), run_id);
    assert_eq!(
        text_at(&status, "rounds").parse::<u64>().expect("rounds parse") as usize,
        round_rows(&ledger).len(),
        "the status rounds equal the ledger's round rows"
    );
    assert!(!bool_at(&status, "torn_tail"), "the ledger tail is intact");
    assert_eq!(text_at(&status, "active_provider"), "local_queen", "the round records the provider it used");
    assert!(
        !text_at(&status, "ledger_head").is_empty(),
        "the ledger head digest is carried"
    );

    // A promoted run publishes the blueprint library entry.
    if final_status == "verified_complete" {
        let blueprint_path = text_at(&resumed, "blueprint_path");
        assert!(Path::new(&blueprint_path).is_file(), "the promoted blueprint is on disk");
        let listing = engine::list_blueprints(&args("{\"query\":\"e2e\"}")).expect("the listing answers");
        let Json::Arr(rows) = listing.get("blueprints").expect("the listing carries rows") else {
            panic!("the blueprints field is an array");
        };
        assert_eq!(rows.len(), 1, "exactly one blueprint for the class");
        let row = &rows[0];
        assert_eq!(text_at(row, "class_slug"), "e2e-offline");
        assert!(!text_at(row, "verified_at").is_empty(), "the provenance stamp is carried");
        assert!(!text_at(row, "artifact_sha256").is_empty(), "the artifact digest is carried");
    }

    // stop: the sentinel ends any later resume at once.
    let stopped = engine::stop(&args(&resume_args)).expect("the run stops");
    assert!(bool_at(&stopped, "stopped"), "the stop answers stopped");
    let after_stop = engine::resume(&args(&resume_args)).expect("the resume after the stop answers");
    assert_eq!(text_at(&after_stop, "status"), "stopped");
    assert_eq!(text_at(&after_stop, "stop_reason"), "the caller stopped the run");
    let rounds_after: u64 = text_at(&after_stop, "rounds_completed").parse().expect("rounds parse");
    assert_eq!(rounds_after, rounds, "the stopped resume runs no further round");

    mock.stop();
    cleanup(&root);
}

// ---------------------------------------------------------------------------
// 2. Keep, revert and negative churn.
// ---------------------------------------------------------------------------

#[test]
fn workshop_keep_revert_and_negative_churn() {
    // The churn classifier separates every kind of change.
    let base = "fn probe() -> u32 { 1 } // answer\n";
    assert_eq!(scoring::classify_churn(base, base, &args("{}"), &args("{}")), Churn::Same);
    assert_eq!(
        scoring::classify_churn("fn probe() -> u32 { 1 } // answer\n", "fn probe() -> u32 { 1 } // note\n", &args("{}"), &args("{}")),
        Churn::Comment,
        "a comment-only move is churn"
    );
    assert_eq!(
        scoring::classify_churn("fn probe() -> u32 { 1 }", "fn probe()\n-> u32 { 1 }", &args("{}"), &args("{}")),
        Churn::Format,
        "a whitespace-only move is churn"
    );
    assert_eq!(
        scoring::classify_churn("fn probe() -> u32 { 1 }", "fn probe_x() -> u32 { 1 }", &args("{}"), &args("{}")),
        Churn::Rename,
        "an identifier-only move is churn"
    );
    assert_eq!(
        scoring::classify_churn("let a = \"first\";", "let a = \"second\";", &args("{}"), &args("{}")),
        Churn::Wording,
        "a string-prose-only move is churn"
    );
    assert_eq!(
        scoring::classify_churn("let a = 1;", "let a = 2;", &args("{}"), &args("{}")),
        Churn::Code,
        "a real code change is substantive"
    );
    assert_eq!(
        scoring::classify_churn(base, base, &args("{}"), &args("{\"a\":1}")),
        Churn::BlueprintData,
        "a blueprint-data-only move is substantive"
    );
    for churn in [Churn::Code, Churn::BlueprintData] {
        assert!(churn.is_substantive(), "{churn:?} carries substance");
        assert_eq!(churn.penalty(), 0.0, "{churn:?} pays no penalty");
    }
    for churn in [Churn::Wording, Churn::Comment, Churn::Rename, Churn::Format, Churn::Same] {
        assert!(!churn.is_substantive(), "{churn:?} is churn");
        assert_eq!(churn.penalty(), -10.0, "{churn:?} pays -10.0");
    }

    // The score vector: perfect verdicts on the fixed weights.
    let perfect = AuditVerdicts {
        static_ok: true,
        compile_ok: true,
        prediction_pass_rate: 1.0,
        replay_pass_rate: 1.0,
        harness_contract_ok: true,
    };
    let clean = scoring::score(&perfect, Churn::Code);
    assert_eq!(clean.total, 100.0, "the perfect score is exactly 100.0");
    assert!(clean.can_promote, "a perfect substantive candidate promotes");
    assert!(clean.replay_hard_gate);
    let churned = scoring::score(&perfect, Churn::Same);
    assert_eq!(churned.total, 90.0, "the -10.0 churn penalty drops below the bar");
    assert!(!churned.can_promote, "a churn-only candidate never promotes");
    let partial = scoring::score(
        &AuditVerdicts {
            replay_pass_rate: 0.5,
            ..perfect
        },
        Churn::Code,
    );
    assert_eq!(partial.replay_points, 17.5, "the replay rate scales its 35.0 weight");
    assert!(!partial.replay_hard_gate, "a replay rate below 1.0 fails the hard gate");

    // The real cost delta: measured bytes, warnings and tokens.
    let delta = scoring::delta_c(2048, 1024, 5, 3, 1000);
    assert!((delta - 1.08).abs() < 1e-9, "delta_c(2048,1024,5,3,1000) = 1.08, got {delta}");
    assert!((scoring::delta_c(1024, 1024, 0, 0, 0)).abs() < 1e-9, "an unchanged candidate costs nothing");

    // The stall flag: three rounds without a 0.01 improvement.
    assert!(!scoring::stall_flag(&[0.0, 0.0]), "a partial window is never a stall");
    assert!(scoring::stall_flag(&[0.0, 0.0, 0.0]), "three flat rounds stall");
    assert!(!scoring::stall_flag(&[0.0, 0.005, 0.02]), "a 0.02 improvement is not a stall");

    // The keep/revert contract.
    let keep = scoring::decide_keep(&clean, Churn::Code, 0.0, 1.0, f64::INFINITY, &[], false);
    assert!(keep.keep, "a substantive improvement over zero is kept");
    assert!(keep.promote, "a perfect candidate promotes");
    let churn_only = scoring::decide_keep(&scoring::score(&perfect, Churn::Same), Churn::Same, 0.0, 0.0, f64::INFINITY, &[], false);
    assert!(!churn_only.keep, "a churn-only change is never kept");
    assert!(churn_only.reason.contains("churn-only"), "the reason names the churn: {}", churn_only.reason);
    let tie_lower = scoring::decide_keep(
        &scoring::score(&perfect, Churn::Code),
        Churn::Code,
        100.0,
        0.5,
        1.0,
        &[],
        false,
    );
    assert!(tie_lower.keep, "a tie with a lower cost delta and the gates holding is kept");
    let tie_higher = scoring::decide_keep(
        &scoring::score(&perfect, Churn::Code),
        Churn::Code,
        100.0,
        2.0,
        1.0,
        &[],
        false,
    );
    assert!(!tie_higher.keep, "a tie with a higher cost delta is reverted");
    let below = scoring::decide_keep(
        &partial,
        Churn::Code,
        100.0,
        0.0,
        1.0,
        &[],
        false,
    );
    assert!(!below.keep, "a score below the best is reverted");
    assert!(below.reason.contains("does not beat"), "the reason names the score: {}", below.reason);
    let usage_exception = scoring::decide_keep(
        &scoring::score(
            &AuditVerdicts {
                harness_contract_ok: false,
                ..perfect
            },
            Churn::Same,
        ),
        Churn::Same,
        0.0,
        0.0,
        f64::INFINITY,
        &[super::audit::HARNESS_CONTRACT],
        true,
    );
    assert!(usage_exception.keep, "the usage-document repair of the harness contract alone rides through");

    // Engine level: a churn-only round is reverted, every round of it.
    let revert_root = unique_root("revert");
    super::set_test_data_root(Some(revert_root.clone()));
    let revert_wroot = super::workshop_root();
    let mut revert_mock = MockServer::start(vec![MockBehavior::Status(400)]);
    write_routing_config(&revert_root, &revert_mock);
    let started = engine::start(&args("{\"class_slug\":\"revert-unit\",\"goal\":\"prove the revert path\"}")).expect("start");
    let run_id = text_at(&started, "run_id");
    let resumed = engine::resume(&args(&format!("{{\"run_id\":{}}}", quoted(&run_id).string()))).expect("resume");
    let rounds: u64 = text_at(&resumed, "rounds_completed").parse().expect("rounds parse");
    assert_eq!(rounds, 9, "the stalled run runs exactly the stall window of three times three rounds");
    assert_eq!(text_at(&resumed, "status"), "awaiting_capture", "the run stalls awaiting capture");
    let rounds = round_rows(&store::ledger_path(&revert_wroot, &run_id));
    assert_eq!(rounds.len(), 9);
    for row in &rounds {
        assert_eq!(body_text(row, "decision"), "rejected", "every churn-only round is rejected");
        assert!(body_text(row, "reason").contains("churn-only"), "the reason names the churn: {}", body_text(row, "reason"));
    }
    assert_eq!(num_at(&resumed, "best_score"), 0.0, "nothing was kept, the best stays zero");

    // Engine level: a substantive round is kept and recorded.
    let keep_root = unique_root("keep");
    super::set_test_data_root(Some(keep_root.clone()));
    let keep_wroot = super::workshop_root();
    let mut keep_mock = MockServer::start(vec![MockBehavior::Json(completion(&blueprint_refinement()))]);
    write_routing_config(&keep_root, &keep_mock);
    let started = engine::start(&args("{\"class_slug\":\"keep-unit\",\"goal\":\"prove the keep path\"}")).expect("start");
    let run_id = text_at(&started, "run_id");
    engine::ingest_capture(&args(&format!(
        "{{\"run_id\":{},\"capture\":{}}}",
        quoted(&run_id).string(),
        quoted("{\"probe\":\"identify\"}").string()
    )))
    .expect("ingest");
    let resumed = engine::resume(&args(&format!("{{\"run_id\":{}}}", quoted(&run_id).string()))).expect("resume");
    let accepted = round_rows(&store::ledger_path(&keep_wroot, &run_id))
        .into_iter()
        .filter(|row| body_text(row, "decision") == "accepted")
        .count();
    assert!(accepted >= 1, "the substantive round is accepted at least once");
    assert!(num_at(&resumed, "best_score") > 0.0, "the kept round lifts the best score above zero");
    let status = engine::status(&args(&format!("{{\"run_id\":{}}}", quoted(&run_id).string()))).expect("status");
    assert_eq!(text_at(&status, "active_provider"), "local_queen");

    revert_mock.stop();
    keep_mock.stop();
    super::set_test_data_root(None);
    let _ = std::fs::remove_dir_all(&revert_root);
    let _ = std::fs::remove_dir_all(&keep_root);
}

// ---------------------------------------------------------------------------
// 3. Crash, resume and persistence.
// ---------------------------------------------------------------------------

#[test]
fn workshop_crash_and_resume_persistence() {
    let root = unique_root("crash");
    super::set_test_data_root(Some(root.clone()));
    let wroot = super::workshop_root();
    let mut mock = MockServer::start(vec![MockBehavior::Status(400)]);
    write_routing_config(&root, &mock);

    // Run D: a torn ledger tail (the crash writes a partial row) is
    // quarantined and the run survives.
    let started = engine::start(&args("{\"class_slug\":\"crash-unit\",\"goal\":\"prove the crash recovery\"}")).expect("start");
    let run_id = text_at(&started, "run_id");
    let ledger = store::ledger_path(&wroot, &run_id);
    assert_eq!(ledger_rows(&ledger).len(), 1, "the start row is the only row");
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new().append(true).open(&ledger).expect("the ledger opens");
        file.write_all(b"{\"seq\":2,\"prev_sha256\":\"aa").expect("the torn tail is written");
    }
    let scan = store::scan_ledger(&ledger).expect("the torn ledger scans");
    assert!(scan.torn_tail, "the partial row reads as a torn tail");
    assert_eq!(scan.rows.len(), 1, "the torn row is not a row");

    let resumed = engine::resume(&args(&format!("{{\"run_id\":{}}}", quoted(&run_id).string()))).expect("the run survives the torn tail");
    assert!(text_at(&resumed, "status") == "awaiting_capture" || text_at(&resumed, "status") == "verified_complete");
    let quarantined: Vec<String> = std::fs::read_dir(store::run_dir(&wroot, &run_id))
        .expect("the run directory reads")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("ledger.ndjson.torn."))
        .collect();
    assert_eq!(quarantined.len(), 1, "the torn bytes are quarantined beside the ledger: {quarantined:?}");
    let quarantine_text = std::fs::read_to_string(store::run_dir(&wroot, &run_id).join(&quarantined[0])).expect("the quarantine reads");
    assert!(quarantine_text.contains("\"seq\":2"), "the quarantine preserves the torn bytes");

    let repaired = store::scan_ledger(&ledger).expect("the repaired ledger scans");
    assert!(!repaired.torn_tail, "the repaired ledger has no torn tail");
    assert!(repaired.corrupt_line.is_none(), "the repaired ledger has no corrupt line");
    let verified = store::verify_ledger_chain(&ledger, &run_id).expect("the chain verifies");
    assert_eq!(verified, repaired.rows.len(), "every row verifies against the chain");
    assert_eq!(
        repaired.rows.len(),
        round_rows(&ledger).len() + 2,
        "the chain is the start row, the nine round rows and the awaiting_capture row"
    );

    // The revision token refuses a stale resume.
    let status = engine::status(&args(&format!("{{\"run_id\":{}}}", quoted(&run_id).string()))).expect("status");
    let revision = num_at(&status, "revision");
    let stale = engine::resume(&args(&format!(
        "{{\"run_id\":{},\"expected_revision\":{}}}",
        quoted(&run_id).string(),
        (revision - 1.0) as u64
    )))
    .expect_err("the stale resume is refused");
    assert!(stale.contains("REA-WORKSHOP-STALE"), "the refusal carries the stale envelope: {stale}");
    assert!(stale.contains(&format!("\"actual_revision\":{}", revision as u64)), "the envelope names the actual revision: {stale}");
    let stale_digest = engine::resume(&args(&format!(
        "{{\"run_id\":{},\"expected_state_digest\":\"deadbeef\"}}",
        quoted(&run_id).string()
    )))
    .expect_err("the stale digest resume is refused");
    assert!(stale_digest.contains("REA-WORKSHOP-STALE"), "the digest refusal carries the stale envelope: {stale_digest}");

    // The run persists: the state on disk is the state the tools read.
    let header = store::read_state(&wroot, &run_id).expect("the state persists");
    assert_eq!(header.run_id, run_id);
    assert_eq!(header.revision as f64, revision);
    let candidate_digest = store::dir_digest(&store::candidate_dir(&wroot, &run_id)).expect("the candidate digests");
    let lkg_digest = store::dir_digest(&store::lkg_dir(&wroot, &run_id)).expect("the snapshot digests");
    assert_eq!(candidate_digest, lkg_digest, "the candidate never drifts from the snapshot");
    assert!(header.lkg_digest.is_empty() || header.lkg_digest == lkg_digest);

    // Run E: a corrupt mid-chain line is refused outright.
    let second = engine::start(&args("{\"class_slug\":\"corrupt-unit\",\"goal\":\"prove the corrupt refusal\"}")).expect("start");
    let second_id = text_at(&second, "run_id");
    let second_ledger = store::ledger_path(&wroot, &second_id);
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new().append(true).open(&second_ledger).expect("the ledger opens");
        // A line that parses but carries the wrong shape: corrupt, not a row.
        file.write_all(b"{\"seq\":2,\"prev_sha256\":7,\"at_ms\":\"x\",\"body\":{},\"row_sha256\":\"y\"}\n").expect("the corrupt line is written");
        // A valid-shaped line after it, so the corrupt line is mid-chain.
        file.write_all(b"{\"seq\":3,\"prev_sha256\":\"z\",\"at_ms\":1,\"body\":{\"event\":\"stop\"},\"row_sha256\":\"w\"}\n").expect("the trailing row is written");
    }
    let corrupt = engine::resume(&args(&format!("{{\"run_id\":{}}}", quoted(&second_id).string()))).expect_err("the corrupt chain is refused");
    assert!(corrupt.contains("corrupt line"), "the refusal names the corrupt line: {corrupt}");
    assert!(corrupt.contains("sequence 2"), "the refusal names the sequence: {corrupt}");

    mock.stop();
    cleanup(&root);
}

// ---------------------------------------------------------------------------
// 4. The OpenAI-compatible client and the routing schedule.
// ---------------------------------------------------------------------------

#[test]
fn workshop_openai_schedule_and_fallback() {
    // The endpoint rule.
    assert_eq!(
        super::llm_client::chat_completions_endpoint("https://api.unit.example/v1/"),
        Ok("https://api.unit.example/v1/chat/completions".to_owned())
    );
    assert_eq!(
        super::llm_client::chat_completions_endpoint("https://api.unit.example/v1/chat/completions"),
        Ok("https://api.unit.example/v1/chat/completions".to_owned())
    );
    // The endpoint rule trims trailing slashes and refuses only a base
    // URL that names nothing at all.
    assert!(super::llm_client::chat_completions_endpoint("").is_err(), "an empty base URL names no endpoint");
    assert!(super::llm_client::chat_completions_endpoint("///").is_err(), "a slash-only base URL names no endpoint");
    assert_eq!(
        super::llm_client::chat_completions_endpoint("https://api.unit.example"),
        Ok("https://api.unit.example/chat/completions".to_owned())
    );

    let envelope = routing::LlmEnvelope {
        connect_timeout_ms: 5_000,
        read_idle_timeout_ms: 10_000,
        total_timeout_ms: 30_000,
        retry_attempts: 1,
        retry_backoff_base_ms: 0,
        retry_after_cap_ms: 0,
    };
    let messages = Json::Arr(Vec::new());
    let tools = Json::Arr(Vec::new());

    // A retryable 503 exhausts the provider's ladder and the chain falls
    // through to the next provider.
    let mut failing = MockServer::start(vec![MockBehavior::Status(503)]);
    let mut answering = MockServer::start(vec![MockBehavior::Json(completion("{\"blueprint\":{\"note\":\"fallback\"}}"))]);
    let mut config = routing::RoutingConfig::default();
    config.providers[0].base_url = failing.base_url();
    config.providers[0].model = "UnitMini".to_owned();
    config.providers[2].base_url = answering.base_url();
    config.providers[2].model = "UnitQueen".to_owned();
    let outcome = super::llm_client::run_chain(
        &[routing::PROVIDER_MINIMAX.to_owned(), routing::PROVIDER_LOCAL_QUEEN.to_owned()],
        &config.providers,
        &envelope,
        &messages,
        &tools,
        false,
    );
    let response = outcome.response.expect("the chain answers");
    assert_eq!(response.content, "{\"blueprint\":{\"note\":\"fallback\"}}", "the fallback answer is the mock's refinement");
    assert_eq!(outcome.provider_used, routing::PROVIDER_LOCAL_QUEEN, "the fallback provider answers");
    assert_eq!(outcome.fallback_reason, format!("{}: HTTP 503", routing::PROVIDER_MINIMAX), "the fallback reason names the failed provider and status");
    assert_eq!(outcome.total_tokens, 16, "the usage of the answering provider is carried");
    assert_eq!(outcome.attempts.len(), 1, "one failed attempt is recorded");
    assert_eq!(outcome.attempts[0].provider, routing::PROVIDER_MINIMAX);
    assert_eq!(outcome.attempts[0].outcome, "retryable", "a 503 is retryable");
    assert_eq!(outcome.attempts[0].detail, "HTTP 503", "the attempt detail carries the status code, never the key");
    // The request shape the mock received.
    let recorded = answering.requests();
    assert_eq!(recorded.len(), 1);
    // The mock's base URL carries the /v1 path component, so the endpoint
    // rule appends to it and the recorded target is /v1/chat/completions.
    assert_eq!(recorded[0].target, "/v1/chat/completions", "the endpoint rule appends the path");
    assert!(recorded[0].body.contains("\"model\":\"UnitQueen\""), "the request names the model: {}", recorded[0].body);
    assert!(recorded[0].body.contains("\"tool_choice\":\"auto\""), "the request carries the tool choice");
    assert!(recorded[0].body.contains("\"stream\":false"), "the request carries the stream flag");
    failing.stop();
    answering.stop();

    // A terminal 400 advances immediately, without a retry.
    let mut rejecting = MockServer::start(vec![MockBehavior::Status(400)]);
    let mut second = MockServer::start(vec![MockBehavior::Json(completion("{\"blueprint\":{\"note\":\"second\"}}"))]);
    let mut config = routing::RoutingConfig::default();
    config.providers[0].base_url = rejecting.base_url();
    config.providers[2].base_url = second.base_url();
    let outcome = super::llm_client::run_chain(
        &[routing::PROVIDER_MINIMAX.to_owned(), routing::PROVIDER_LOCAL_QUEEN.to_owned()],
        &config.providers,
        &envelope,
        &messages,
        &tools,
        false,
    );
    assert!(outcome.response.is_some());
    assert_eq!(outcome.provider_used, routing::PROVIDER_LOCAL_QUEEN);
    assert_eq!(outcome.attempts.len(), 1);
    assert_eq!(outcome.attempts[0].outcome, "terminal", "a 400 is terminal");
    assert_eq!(rejecting.requests().len(), 1, "a terminal status is not retried");
    rejecting.stop();
    second.stop();

    // An empty answer is a retryable failure and falls through.
    let mut empty = MockServer::start(vec![MockBehavior::EmptyBody]);
    let mut real = MockServer::start(vec![MockBehavior::Json(completion("{\"blueprint\":{\"note\":\"empty\"}}"))]);
    let mut config = routing::RoutingConfig::default();
    config.providers[0].base_url = empty.base_url();
    config.providers[2].base_url = real.base_url();
    let outcome = super::llm_client::run_chain(
        &[routing::PROVIDER_MINIMAX.to_owned(), routing::PROVIDER_LOCAL_QUEEN.to_owned()],
        &config.providers,
        &envelope,
        &messages,
        &tools,
        false,
    );
    assert!(outcome.response.is_some());
    assert_eq!(outcome.provider_used, routing::PROVIDER_LOCAL_QUEEN, "the empty answer falls through the chain");
    assert_eq!(outcome.attempts.len(), 1);
    assert_eq!(outcome.attempts[0].outcome, "retryable", "the empty answer is a retryable failure: {}", outcome.attempts[0].detail);
    assert!(!outcome.attempts[0].detail.is_empty(), "the recorded failure names what happened");
    empty.stop();
    real.stop();

    // A streamed SSE answer accumulates and parses. The two content
    // deltas concatenate to one complete refinement object: the first
    // chunk opens it, the second closes both the inner note and the
    // outer object, so the accumulated text is valid JSON.
    let mut streamed = MockServer::start(vec![MockBehavior::Sse(vec![
        r#"{"choices":[{"delta":{"content":"{\"blueprint\":"}}]}"#.to_owned(),
        r#"{"choices":[{"delta":{"content":"{\"note\":\"sse\"}}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}"#.to_owned(),
    ])]);
    let mut config = routing::RoutingConfig::default();
    config.providers[0].base_url = streamed.base_url();
    let outcome = super::llm_client::run_chain(
        &[routing::PROVIDER_MINIMAX.to_owned()],
        &config.providers,
        &envelope,
        &messages,
        &tools,
        false,
    );
    let response = outcome.response.expect("the SSE answer parses");
    assert_eq!(response.content, "{\"blueprint\":{\"note\":\"sse\"}}", "the deltas accumulate in order");
    assert_eq!(response.total_tokens, 5, "the usage of the last chunk is kept");
    assert_eq!(outcome.provider_used, routing::PROVIDER_MINIMAX);
    streamed.stop();

    // The key is resolved from the environment, sent in the header, and
    // never appears in a recorded body.
    let _env = ENV_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    std::env::set_var("REA_WORKSHOP_UNIT_TEST_KEY", "unit-test-secret-value");
    let mut keyed = MockServer::start(vec![MockBehavior::Json(completion("{\"blueprint\":{\"note\":\"keyed\"}}"))]);
    let mut config = routing::RoutingConfig::default();
    config.providers[0].base_url = keyed.base_url();
    config.providers[0].api_key_env = "REA_WORKSHOP_UNIT_TEST_KEY".to_owned();
    let outcome = super::llm_client::run_chain(
        &[routing::PROVIDER_MINIMAX.to_owned()],
        &config.providers,
        &envelope,
        &messages,
        &tools,
        false,
    );
    assert!(outcome.response.is_some());
    let recorded = keyed.requests();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].header("authorization"), Some("Bearer unit-test-secret-value"), "the key rides in the header");
    assert!(!recorded[0].body.contains("unit-test-secret-value"), "the key value never rides in the body");
    std::env::remove_var("REA_WORKSHOP_UNIT_TEST_KEY");
    keyed.stop();

    // The fixed-EST schedule: the chains, the peak windows and the
    // peak-boundary handoff are a pure function of the injected clock.
    // 2026-12-22T00:00:00Z is Monday 19:00 EST — off-peak.
    const ANCHOR: i64 = 1_797_897_600;
    let off_peak = ClockSource::Fixed(std::time::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(ANCHOR as u64))
        .expect("the anchor is after the epoch"));
    let decision = routing::decide(&routing::RoutingConfig::default(), off_peak, None);
    assert!(!decision.peak, "Monday 19:00 EST is off-peak");
    assert_eq!(decision.chain, vec![
        routing::PROVIDER_DEEPSEEK.to_owned(),
        routing::PROVIDER_MINIMAX.to_owned(),
        routing::PROVIDER_LOCAL_QUEEN.to_owned(),
    ], "the off-peak chain is the binding schedule");
    assert_eq!(decision.primary, routing::PROVIDER_DEEPSEEK);
    assert!(!decision.handoff);

    // The same provider across the peak boundary: Monday 01:00 EST
    // (anchor + 6h) is peak and the head switches to minimax.
    let peak = ClockSource::Fixed(std::time::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs((ANCHOR + 6 * 3600) as u64))
        .expect("the peak instant is after the epoch"));
    let decision = routing::decide(&routing::RoutingConfig::default(), peak, Some(routing::PROVIDER_DEEPSEEK));
    assert!(decision.peak, "Monday 01:00 EST is peak");
    assert_eq!(decision.primary, routing::PROVIDER_MINIMAX);
    assert!(decision.handoff, "the peak boundary hands off");
    assert!(decision.handoff_reason.contains("peak began"), "the handoff reason names the boundary: {}", decision.handoff_reason);

    // An unclear clock is peak, never a silent cheap lane.
    let unclear = ClockSource::Fixed(std::time::UNIX_EPOCH - std::time::Duration::from_secs(1));
    let decision = routing::decide(&routing::RoutingConfig::default(), unclear, None);
    assert!(decision.peak, "an unclear clock is treated as peak");

    // A configured holiday forces off-peak inside a peak window.
    let mut holiday_config = routing::RoutingConfig::default();
    holiday_config.holidays = vec![routing::est_date((ANCHOR + 6 * 3600) * 1000)];
    let decision = routing::decide(&holiday_config, peak, None);
    assert!(!decision.peak, "the holiday forces off-peak");
}

// ---------------------------------------------------------------------------
// 5. The MCP default hot-cold surface and discovery.
// ---------------------------------------------------------------------------

#[test]
fn mcp_default_hot_cold_and_discover_tools() {
    let _exchange = crate::mcp_server::EXCHANGE_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _registry = crate::capability_loop::RegistryTestGuard::acquire();
    crate::capability_loop::reset_for_listing_test();
    {
        // The enabled set is process-global: a concurrent discovery window
        // in another module can leave tools enabled. Clear it so the
        // default listing below is the fresh-client surface.
        let mut enabled = crate::mcp_server::progressive_enabled()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        enabled.clear();
    }

    let root = unique_root("mcp-listing");
    let list_request = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}";

    // The default (hot-cold) listing carries the six workshop tools and
    // the discover head, inside the default budget.
    let response = crate::parse(&crate::mcp_server::exchange(&root, list_request)).expect("the listing parses");
    let result = response.get("result").expect("the reply carries a result");
    let Json::Arr(tools) = result.get("tools").expect("the result carries tools") else {
        panic!("the tools field is an array");
    };
    let names: Vec<String> = tools
        .iter()
        .map(|tool| tool.get("name").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned())
        .collect();
    for workshop in [
        "workshop_start",
        "workshop_resume",
        "workshop_status",
        "workshop_ingest_capture",
        "workshop_stop",
        "workshop_list_blueprints",
    ] {
        assert!(names.iter().any(|name| name == workshop), "the default listing carries {workshop}: {names:?}");
    }
    assert!(names.iter().any(|name| name == "discover_tools"), "the discover head is carried");
    assert!(!names.iter().any(|name| name == "inspect_pe_overlay"), "a cold tool is absent from the default listing");
    assert!(tools.len() <= 24, "the default listing carries {} tools, over the 24-tool budget", tools.len());
    let serialized = crate::Json::Arr(tools.clone()).string();
    assert!(serialized.len() <= 49_152, "the default listing serializes to {} bytes, over the 49152-byte budget", serialized.len());
    println!("g87ws default hot-cold listing: {} tools, {} bytes", tools.len(), serialized.len());
    for tool in tools {
        let name = tool.get("name").ok().and_then(|value| value.text().ok()).unwrap_or("");
        if name.starts_with("workshop_") {
            assert!(tool.get("title").ok().is_some(), "{name} carries its title");
            assert!(tool.get("description").ok().is_some(), "{name} carries its description");
            assert!(tool.get("inputSchema").ok().is_some(), "{name} carries its input schema");
        }
    }

    // A cold tool is discovered, then carried exactly once.
    let discover_request = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"discover_tools\",\"arguments\":{\"names\":[\"inspect_pe_overlay\"]}}}";
    let discovered = crate::parse(&crate::mcp_server::exchange(&root, discover_request)).expect("the discovery parses");
    let result = discovered.get("result").expect("the discovery carries a result");
    assert!(!matches!(result.get("isError"), Ok(Json::Bool(true))), "the discovery answers: {}", result.string());
    let discovery_text = result.string();
    assert!(discovery_text.contains("inspect_pe_overlay"), "the discovery names the tool: {discovery_text}");

    let response = crate::parse(&crate::mcp_server::exchange(&root, list_request)).expect("the second listing parses");
    let result = response.get("result").expect("the reply carries a result");
    let Json::Arr(tools) = result.get("tools").expect("the result carries tools") else {
        panic!("the tools field is an array");
    };
    let carried = tools
        .iter()
        .filter(|tool| tool.get("name").ok().and_then(|value| value.text().ok()) == Some("inspect_pe_overlay"))
        .count();
    assert_eq!(carried, 1, "the discovered tool is carried exactly once");
    for workshop in ["workshop_start", "workshop_stop"] {
        assert!(
            tools.iter().any(|tool| tool.get("name").ok().and_then(|value| value.text().ok()) == Some(workshop)),
            "the workshop tools survive the discovery"
        );
    }

    // The full profile serves the whole catalog.
    let _env = ENV_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    std::env::set_var("REA_MCP_TOOL_CATALOG_PROFILE", "full");
    let full_root = unique_root("mcp-full");
    let response = crate::parse(&crate::mcp_server::exchange(&full_root, list_request)).expect("the full listing parses");
    let result = response.get("result").expect("the reply carries a result");
    let Json::Arr(full) = result.get("tools").expect("the result carries tools") else {
        panic!("the tools field is an array");
    };
    let catalog_json = crate::parse(include_str!("../mcp_catalog.json")).expect("embedded catalog parses");
    let expected_full = catalog_json
        .get("tools")
        .and_then(|v| v.array())
        .map(|a| a.len())
        .expect("embedded catalog carries tools array");
    assert_eq!(
        full.len(),
        expected_full,
        "the full profile serves the whole catalog"
    );
    std::env::remove_var("REA_MCP_TOOL_CATALOG_PROFILE");
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&full_root);
}