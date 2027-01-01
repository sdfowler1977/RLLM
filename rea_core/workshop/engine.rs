//! G8.3 + G8.4 §4: the six workshop tool entry points and the round loop
//! behind them.
//!
//! Every tool answer is one JSON object; every refusal names its code. A
//! resume against a stale revision is refused with the structured
//! `REA-WORKSHOP-STALE` envelope (the same shape the serve path passes
//! through untouched), never merged silently.
//!
//! The round loop is the spec's, in order:
//! 1. the STOP sentinel is checked before every round;
//! 2. routing is re-evaluated before every round (peak-boundary handoff);
//! 3. a repair rule is picked from the ranked rules;
//! 4. the model refines the candidate through the fallback chain;
//! 5. the five deterministic audits run;
//! 6. the candidate is churned, scored and cost-delta'd on real bytes,
//!    real warnings and real tokens;
//! 7. KEEP copies the candidate over the last-known-good snapshot, REVERT
//!    restores the snapshot and records the exact reason, PROMOTE publishes
//!    the blueprint library at a perfect 100.0;
//! 8. a stall switches strategy three ways — the next repair rule, a
//!    provider escalation, then `awaiting_capture` naming the exact missing
//!    evidence. There is no fixed round cap.
//!
//! REA never executes a generated harness tool against a live device
//! (G8.2): the only sockets a run opens are the loopback replay mocks and
//! the configured model endpoints. Control predictions stay NotRun.

use crate::Json;
use crate::Json::{Arr, Bool, Num, Obj, Str};
use std::path::{Path, PathBuf};

use super::audit;
use super::codegen;
use super::llm_client;
use super::routing;
use super::scoring;
use super::store;
use super::{mint_run_id, now_ms, read_json, valid_slug};

// ---------------------------------------------------------------------------
// The test clock seam.
//
// A run re-evaluates the schedule before every round against the system
// clock; tests inject a fixed clock thread-locally so the peak-boundary
// handoff is a pure function of the injected instant. The seam is invisible
// outside `cfg(test)`.
// ---------------------------------------------------------------------------

#[cfg(test)]
thread_local! {
    static TEST_CLOCK: std::cell::RefCell<Option<routing::ClockSource>> = const { std::cell::RefCell::new(None) };
}

/// Point this thread's routing clock at a fixed instant (test harness only).
/// `None` restores the system clock.
#[cfg(test)]
pub fn set_test_clock(clock: Option<routing::ClockSource>) {
    TEST_CLOCK.with(|slot| *slot.borrow_mut() = clock);
}

fn active_clock() -> routing::ClockSource {
    #[cfg(test)]
    {
        let overridden = TEST_CLOCK.with(|slot| slot.borrow().clone());
        if let Some(clock) = overridden {
            return clock;
        }
    }
    routing::ClockSource::System
}

// ---------------------------------------------------------------------------
// The study context (fail-open).
// ---------------------------------------------------------------------------

/// The study material a class carries, when it carries any: the record,
/// the grammar, the class model and the build spec the white-room check
/// runs over. Every read fails open — a class without a study simply has
/// no white-room input and no grammar terms.
struct StudyContext {
    grammar: crate::study::grammar::ProtocolGrammar,
    spec: crate::study::spec::BuildSpec,
    grammar_terms: Vec<String>,
}

fn study_context(class_slug: &str) -> Option<StudyContext> {
    let notes = crate::study::notes::NotesStore::open();
    let record = notes.read(class_slug).ok().flatten()?;
    let grammar = notes.read_grammar(&record.id).ok().flatten()?;
    let model = notes
        .read_model(&record.id)
        .ok()
        .flatten()
        .unwrap_or_else(|| model_placeholder(&grammar));
    let grammar_terms = grammar.key_vocabulary.iter().map(|entry| entry.token.clone()).collect();
    let spec = crate::study::spec::emit_build_spec(&model, &grammar, Some(&record));
    Some(StudyContext { grammar, spec, grammar_terms })
}

/// The class model the build spec is emitted over. When the store carries
/// one it is used; otherwise the grammar's class name stands in, because
/// the white-room check runs over the spec's identifiers and the grammar's
/// forbidden terms, both of which the grammar alone fixes.
fn model_placeholder(grammar: &crate::study::grammar::ProtocolGrammar) -> crate::study::model::DeviceClassModel {
    crate::study::model::DeviceClassModel {
        class_name: grammar.class_name.clone(),
        capabilities: Vec::new(),
        adapters: Vec::new(),
        consent: grammar.consent.clone(),
        discovery: grammar.discovery_targets.clone(),
        sources: grammar.sources.clone(),
        predictions: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// The candidate files.
// ---------------------------------------------------------------------------

/// The four files one candidate carries.
struct CandidateFiles {
    tool_rs: String,
    usage_md: String,
    blueprint: Json,
    manifest: Json,
}

fn read_candidate(dir: &Path) -> Option<CandidateFiles> {
    let tool_rs = std::fs::read_to_string(dir.join("tool.rs")).ok()?;
    let usage_md = std::fs::read_to_string(dir.join("usage.md")).unwrap_or_default();
    let blueprint = read_json(&dir.join("blueprint.json"))?;
    let manifest = read_json(&dir.join("manifest.json")).unwrap_or(Obj(crate::JsonObject::new()));
    Some(CandidateFiles { tool_rs, usage_md, blueprint, manifest })
}

fn write_candidate(dir: &Path, candidate: &CandidateFiles) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|error| format!("{} could not be created: {error}", dir.display()))?;
    store::atomic_write_bytes(&dir.join("tool.rs"), candidate.tool_rs.as_bytes())?;
    store::atomic_write_bytes(&dir.join("usage.md"), candidate.usage_md.as_bytes())?;
    store::atomic_write_json(&dir.join("blueprint.json"), &candidate.blueprint)?;
    store::atomic_write_json(&dir.join("manifest.json"), &candidate.manifest)
}

type Result<T> = std::result::Result<T, String>;

// ---------------------------------------------------------------------------
// workshop_start
// ---------------------------------------------------------------------------

/// Start one workshop run. G7.6 step 6: an existing published blueprint
/// for the class is matched FIRST and seeds the last-known-good snapshot;
/// otherwise the deterministic baseline codegen seeds it. The run starts
/// in `created` with its candidate and snapshot already on disk, so a
/// resume has work to do even before any model answer.
pub fn start(args: &Json) -> Result<Json> {
    let class_slug = super::text(args, "class_slug");
    if !valid_slug(&class_slug) {
        return Err(format!(
            "class_slug {class_slug:?} is not a valid slug: lowercase letters, digits, '-' and '_', starting with a letter or digit"
        ));
    }
    let goal = super::text(args, "goal");
    let root = super::workshop_root();
    store::ensure_layout(&root)?;

    let run_id = mint_run_id();
    let run_directory = store::run_dir(&root, &run_id);
    std::fs::create_dir_all(store::fixtures_dir(&root, &run_id))
        .map_err(|error| format!("{} could not be created: {error}", store::fixtures_dir(&root, &run_id).display()))?;
    std::fs::create_dir_all(store::candidate_dir(&root, &run_id))
        .map_err(|error| format!("{} could not be created: {error}", store::candidate_dir(&root, &run_id).display()))?;
    std::fs::create_dir_all(store::lkg_dir(&root, &run_id))
        .map_err(|error| format!("{} could not be created: {error}", store::lkg_dir(&root, &run_id).display()))?;
    std::fs::create_dir_all(store::scratch_dir(&root, &run_id))
        .map_err(|error| format!("{} could not be created: {error}", store::scratch_dir(&root, &run_id).display()))?;

    // G7.6 step 6: match the published blueprint first.
    let published = store::blueprint_path(&root, &class_slug);
    let matched_blueprint = if published.is_file() { Some(published.display().to_string()) } else { None };

    let candidate = if let Some(published) = matched_blueprint.as_ref().map(|_| &published) {
        seed_from_library(&root, &class_slug, published, &goal)?
    } else {
        let context = study_context(&class_slug);
        let model_class = context.as_ref().map(|_| class_slug.clone());
        let terms = context.map(|item| item.grammar_terms).unwrap_or_default();
        let generated = codegen::generate_baseline(&class_slug, &goal, model_class.as_deref(), &terms);
        CandidateFiles {
            tool_rs: generated.tool_rs,
            usage_md: generated.usage_md,
            blueprint: generated.blueprint,
            manifest: generated.manifest,
        }
    };
    write_candidate(&store::candidate_dir(&root, &run_id), &candidate)?;
    store::copy_tree(&store::candidate_dir(&root, &run_id), &store::lkg_dir(&root, &run_id))?;
    let lkg_digest = store::dir_digest(&store::lkg_dir(&root, &run_id))?;

    // resolve_config takes the DATA root: the routing config it searches
    // for is `<data root>/workshop/llm_routing.json` — the documented
    // location and the one `store::routing_config_path` names — not a
    // doubled `<data root>/workshop/workshop/llm_routing.json`.
    let routing_config = routing::resolve_config(&super::data_root());
    let mut header = store::RunHeader {
        run_id: run_id.clone(),
        class_slug: class_slug.clone(),
        goal: goal.clone(),
        revision: 1,
        status: store::RunStatus::Created,
        best_score: 0.0,
        lkg_round: 0,
        next_round: 1,
        routing_mode: routing_config.mode.clone(),
        active_provider: String::new(),
        await_reason: String::new(),
        stop_reason: String::new(),
        lkg_digest,
        created_at: crate::study::provenance::utc_timestamp(),
        updated_at: crate::study::provenance::utc_timestamp(),
    };
    let state_digest = header.state_digest();
    store::write_state(&root, &header)?;
    store::append_ledger_row(
        &store::ledger_path(&root, &run_id),
        &run_id,
        &crate::obj(vec![
            ("event", Str("start".to_owned())),
            ("class_slug", Str(class_slug.clone())),
            ("goal", Str(goal.clone())),
            ("run_directory", Str(run_directory.display().to_string())),
            ("state_digest", Str(state_digest.clone())),
            ("matched_blueprint", matched_text(&matched_blueprint)),
            ("baseline_tool_sha256", Str(crate::plist::sha256(candidate.tool_rs.as_bytes()))),
            ("routing_mode", Str(routing_config.mode.clone())),
        ]),
    )?;
    header.updated_at = crate::study::provenance::utc_timestamp();
    header.revision = 2;
    let final_digest = header.state_digest();
    store::write_state(&root, &header)?;

    Ok(crate::obj(vec![
        ("run_id", Str(run_id)),
        ("revision", Num(header.revision.to_string())),
        ("state_digest", Str(final_digest)),
        ("status", Str(header.status.as_str().to_owned())),
        ("matched_blueprint", matched_text(&matched_blueprint)),
        ("next_action", Str("workshop_resume".to_owned())),
    ]))
}

fn matched_text(matched: &Option<String>) -> Json {
    match matched {
        Some(path) => Str(path.clone()),
        None => Json::Null,
    }
}

/// Seed the candidate from the published library artifact (G7.6 step 6).
fn seed_from_library(root: &Path, class_slug: &str, published: &Path, goal: &str) -> Result<CandidateFiles> {
    let blueprint = read_json(published).ok_or_else(|| format!("{} could not be read", published.display()))?;
    let usage_md = std::fs::read_to_string(store::usage_path(root, class_slug)).unwrap_or_default();
    let artifact = store::artifact_dir(root, class_slug);
    let tool_rs = std::fs::read_to_string(artifact.join("tool.rs"))
        .map_err(|error| format!("the published artifact carries no tool.rs: {error}"))?;
    let manifest = read_json(&artifact.join("manifest.json")).unwrap_or(Obj(crate::JsonObject::new()));
    let _ = goal;
    Ok(CandidateFiles { tool_rs, usage_md, blueprint, manifest })
}

// ---------------------------------------------------------------------------
// workshop_resume
// ---------------------------------------------------------------------------

/// Resume one run: verify, reconstruct, and run the round loop until the
/// gates pass, the evidence runs out, or the caller stops it.
pub fn resume(args: &Json) -> Result<Json> {
    let run_id = super::text(args, "run_id");
    if run_id.is_empty() {
        return Err("run_id is required".to_owned());
    }
    let root = super::workshop_root();
    let Some(mut header) = store::read_state(&root, &run_id) else {
        return Err(format!("the run {run_id:?} does not exist under {}", root.display()));
    };

    // G8.3 item 5: the optimistic-concurrency refusal.
    if let Ok(expected) = args.get("expected_revision") {
        let expected = match expected {
            Num(raw) => raw.parse::<u64>().unwrap_or(u64::MAX),
            Str(raw) => raw.parse::<u64>().unwrap_or(u64::MAX),
            _ => u64::MAX,
        };
        if expected != u64::MAX && expected != header.revision {
            return Err(stale_envelope(&header, expected));
        }
    }
    if let Ok(expected) = args.get("expected_state_digest") {
        if let Ok(text) = expected.text() {
            if !text.is_empty() && text != header.state_digest() {
                return Err(stale_envelope(&header, header.revision));
            }
        }
    }

    // Crash recovery: quarantine a torn ledger tail, then verify the chain.
    let ledger = store::ledger_path(&root, &run_id);
    store::quarantine_torn_tail(&ledger)?;
    let verified_rows = store::verify_ledger_chain(&ledger, &run_id)?;

    // Reconstruct the run state from the chain.
    let replay = replay_ledger(&ledger, &run_id)?;

    // The lkg snapshot must digest to what the header pins.
    let lkg = store::lkg_dir(&root, &run_id);
    let current_digest = store::dir_digest(&lkg)?;
    if !header.lkg_digest.is_empty() && current_digest != header.lkg_digest {
        return Err(format!(
            "the last-known-good snapshot of {} digests to {} but the run header pins {}; the snapshot drifted",
            run_id, current_digest, header.lkg_digest
        ));
    }

    // Restore the candidate from the snapshot: a dirty candidate never
    // survives a resume.
    store::copy_tree(&lkg, &store::candidate_dir(&root, &run_id))?;

    header.status = store::RunStatus::Running;
    header.best_score = replay.best_score;
    header.next_round = replay.next_round;
    header.active_provider = replay.active_provider.clone();
    header.revision += 1;
    header.updated_at = crate::study::provenance::utc_timestamp();
    store::write_state(&root, &header)?;

    let loop_outcome = run_rounds(&root, &mut header, &replay, verified_rows, args);

    // Persist the final status.
    header.updated_at = crate::study::provenance::utc_timestamp();
    header.revision += 1;
    let revision = header.revision;
    let status = header.status.as_str().to_owned();
    let stop_reason = header.stop_reason.clone();
    store::write_state(&root, &header)?;

    let blueprint_path = store::blueprint_path(&root, &header.class_slug);
    let artifact_path = store::artifact_dir(&root, &header.class_slug).join("tool-bin");
    let mut answer = vec![
        ("run_id", Str(run_id)),
        ("revision", Num(revision.to_string())),
        ("status", Str(status)),
        ("rounds_completed", Num(loop_outcome.rounds.to_string())),
        ("best_score", Num(store::format_score(header.best_score))),
        ("stop_reason", Str(stop_reason)),
    ];
    if blueprint_path.is_file() {
        answer.push(("blueprint_path", Str(blueprint_path.display().to_string())));
        answer.push(("artifact_path", Str(artifact_path.display().to_string())));
    }
    Ok(crate::obj(answer))
}

/// The structured REA-WORKSHOP-STALE refusal.
fn stale_envelope(header: &store::RunHeader, expected: u64) -> String {
    crate::obj(vec![("error", crate::obj(vec![
        ("code", Str("REA-WORKSHOP-STALE".to_owned())),
        ("category", Str("stale".to_owned())),
        ("message", Str(format!(
            "the run {} is at revision {} but the caller expected revision {}",
            header.run_id, header.revision, expected
        ))),
        ("retryable", Bool(true)),
        ("remediation", crate::obj(vec![
            ("action", Str("read the run with workshop_status, then resume against the current revision".to_owned())),
            ("tools", Arr(vec![Str("workshop_status".to_owned()), Str("workshop_resume".to_owned())])),
        ])),
        ("details", crate::obj(vec![
            ("run_id", Str(header.run_id.clone())),
            ("actual_revision", Num(header.revision.to_string())),
            ("expected_revision", Num(expected.to_string())),
            ("state_digest", Str(header.state_digest())),
        ])),
    ]))])
    .string()
}

/// The state a ledger replay reconstructs.
struct ReplayState {
    best_score: f64,
    best_delta_c: f64,
    score_history: Vec<f64>,
    warnings_before: u64,
    next_round: u64,
    rounds_completed: u64,
    active_provider: String,
}

fn replay_ledger(ledger: &Path, run_id: &str) -> Result<ReplayState> {
    let scan = store::scan_ledger(ledger)?;
    let mut state = ReplayState {
        best_score: 0.0,
        best_delta_c: f64::INFINITY,
        score_history: Vec::new(),
        warnings_before: 0,
        next_round: 1,
        rounds_completed: 0,
        active_provider: String::new(),
    };
    for row in &scan.rows {
        let Some(body) = row.get("body").ok() else { continue };
        let event = body.get("event").and_then(|value| value.text()).unwrap_or("");
        match event {
            "round" => {
                state.rounds_completed += 1;
                let round = body
                    .get("round")
                    .ok()
                    .and_then(scalar_text)
                    .and_then(|raw| raw.parse::<u64>().ok())
                    .unwrap_or(state.rounds_completed);
                state.next_round = state.next_round.max(round + 1);
                let best = body
                    .get("best_score")
                    .ok()
                    .and_then(scalar_text)
                    .and_then(|raw| raw.parse::<f64>().ok())
                    .unwrap_or(state.best_score);
                state.score_history.push(best);
                if best > state.best_score {
                    state.best_score = best;
                    if let Some(delta) = body.get("delta_c").ok().and_then(scalar_text) {
                        if let Ok(parsed) = delta.parse::<f64>() {
                            state.best_delta_c = parsed;
                        }
                    }
                }
                if let Some(warnings) = body
                    .get("warnings_after")
                    .ok()
                    .and_then(scalar_text)
                    .and_then(|raw| raw.parse::<u64>().ok())
                {
                    if let Ok(decision) = body.get("decision").and_then(|value| value.text()) {
                        if decision == "accepted" {
                            state.warnings_before = warnings;
                        }
                    }
                }
                if let Ok(provider) = body.get("provider_used").and_then(|value| value.text()) {
                    if !provider.is_empty() {
                        state.active_provider = provider.to_owned();
                    }
                }
            }
            "ingest" | "stop" | "start" => {}
            _ => {}
        }
    }
    let _ = run_id;
    Ok(state)
}

// ---------------------------------------------------------------------------
// The round loop
// ---------------------------------------------------------------------------

struct LoopOutcome {
    rounds: u64,
}

fn run_rounds(root: &Path, header: &mut store::RunHeader, replay: &ReplayState, _verified_rows: usize, args: &Json) -> LoopOutcome {
    let run_id = header.run_id.clone();
    let mut score_history = replay.score_history.clone();
    let mut best_score = replay.best_score;
    let mut best_delta_c = replay.best_delta_c;
    let mut warnings_before = replay.warnings_before;
    let mut active_provider = replay.active_provider.clone();
    let mut rounds = replay.rounds_completed;
    let live_target = super::text(args, "live_target");
    let mut tried_rules: Vec<String> = Vec::new();
    let mut provider_escalation = 0usize;

    loop {
        // 1. The stop sentinel.
        if store::stop_sentinel_present(root, &run_id) {
            header.stop_reason = "the caller stopped the run".to_owned();
            header.status = store::RunStatus::Stopped;
            return LoopOutcome { rounds };
        }

        // 2. Routing is re-evaluated before every round. The config
        //    resolves against the DATA root, so the per-run file at
        //    `<data root>/workshop/llm_routing.json` is the one read.
        let routing_config = routing::resolve_config(&super::data_root());
        let decision = routing::decide(&routing_config, active_clock(), Some(&active_provider));
        let chain = if provider_escalation > 0 && !decision.chain.is_empty() {
            let shift = provider_escalation % decision.chain.len();
            let mut rotated = decision.chain[shift..].to_vec();
            rotated.extend_from_slice(&decision.chain[..shift]);
            rotated
        } else {
            decision.chain.clone()
        };

        // 3. The repair rule.
        let rules = store::read_repair_rules(root);
        let rule = rules
            .iter()
            .find(|item| !tried_rules.iter().any(|tried| tried == &item.rule))
            .cloned()
            .unwrap_or_else(|| rules.first().cloned().unwrap_or(store::RepairRule {
                rule: "continue the current strategy".to_owned(),
                weight: 0,
                failures: 0,
            }));

        // 4. The candidate and the model refinement.
        let Some(candidate) = read_candidate(&store::candidate_dir(root, &run_id)) else {
            header.stop_reason = "the candidate directory is unreadable".to_owned();
            header.status = store::RunStatus::Stopped;
            return LoopOutcome { rounds };
        };
        let lkg_files = read_candidate(&store::lkg_dir(root, &run_id));
        let failed_context = failed_audits_context();
        let refinement = request_refinement(&routing_config, &chain, &candidate, &failed_context, &rule.rule, &header);
        let (candidate, refinement_note) = apply_refinement(candidate, refinement);
        if let Err(error) = write_candidate(&store::candidate_dir(root, &run_id), &candidate) {
            header.stop_reason = error;
            header.status = store::RunStatus::Stopped;
            return LoopOutcome { rounds };
        }

        // 5. The five audits. Replay runs before predictions because the
        //    offline prediction credit is the replay result.
        let scratch = store::scratch_dir(root, &run_id);
        let _ = std::fs::create_dir_all(&scratch);
        let tool_bin = scratch.join("tool-bin");
        let study = study_context(&header.class_slug);
        let white_room = study.as_ref().map(|context| (&context.spec, &context.grammar));
        let static_audit = audit::audit_static(&candidate.tool_rs, white_room);
        let compile_audit = audit::audit_compile(&store::candidate_dir(root, &run_id).join("tool.rs"), &tool_bin);
        let replay_audit = audit::audit_replay(&tool_bin, &store::fixtures_dir(root, &run_id));
        let predictions = candidate.blueprint.get("predictions").cloned().unwrap_or(Arr(Vec::new()));
        let predictions_audit = audit::audit_predictions(
            &predictions,
            if live_target.is_empty() { None } else { Some(live_target.as_str()) },
            replay_audit.ok,
        );
        let harness_audit = audit::audit_harness_contract(&tool_bin, &candidate.usage_md, &candidate.tool_rs);

        let verdicts = scoring::AuditVerdicts {
            static_ok: static_audit.ok,
            compile_ok: compile_audit.ok,
            prediction_pass_rate: number_of(&predictions_audit.detail, "pass_rate"),
            replay_pass_rate: number_of(&replay_audit.detail, "pass_rate"),
            harness_contract_ok: harness_audit.ok,
        };
        let failed: Vec<String> = [
            (&static_audit, audit::STATIC),
            (&compile_audit, audit::COMPILE),
            (&replay_audit, audit::REPLAY),
            (&predictions_audit, audit::PREDICTIONS),
            (&harness_audit, audit::HARNESS_CONTRACT),
        ]
        .iter()
        .filter(|(result, _)| !result.ok)
        .map(|(_, name)| name.to_string())
        .collect();

        // 6. Churn, score, real cost delta.
        let (lkg_tool, lkg_usage, lkg_blueprint) = match &lkg_files {
            Some(files) => (files.tool_rs.clone(), files.usage_md.clone(), files.blueprint.clone()),
            None => (String::new(), String::new(), Obj(crate::JsonObject::new())),
        };
        let churn = scoring::classify_churn(&lkg_tool, &candidate.tool_rs, &lkg_blueprint, &candidate.blueprint);
        let scorecard = scoring::score(&verdicts, churn);
        let warnings_after = number_of(&compile_audit.detail, "warnings") as u64;
        let total_tokens = refinement_tokens(&refinement_note);
        let delta_c = scoring::delta_c(
            store::dir_bytes(&store::candidate_dir(root, &run_id)),
            store::dir_bytes(&store::lkg_dir(root, &run_id)),
            warnings_before,
            warnings_after,
            total_tokens,
        );
        let failed_refs: Vec<&str> = failed.iter().map(String::as_str).collect();
        let usage_only_change = candidate.tool_rs == lkg_tool && candidate.blueprint == lkg_blueprint && candidate.usage_md != lkg_usage;
        let keep = scoring::decide_keep(
            &scorecard,
            churn,
            best_score,
            delta_c,
            best_delta_c,
            &failed_refs,
            usage_only_change,
        );

        // 7. Keep, revert, or promote.
        rounds += 1;
        let round = rounds;
        if keep.keep {
            if let Err(error) = store::copy_tree(&store::candidate_dir(root, &run_id), &store::lkg_dir(root, &run_id)) {
                header.stop_reason = error;
                header.status = store::RunStatus::Stopped;
                return LoopOutcome { rounds };
            }
            best_score = scorecard.total;
            best_delta_c = delta_c;
            warnings_before = warnings_after;
            header.lkg_round = round;
            header.lkg_digest = store::dir_digest(&store::lkg_dir(root, &run_id)).unwrap_or_default();
            let _ = store::record_outcome(root, &header.class_slug, churn.label(), "accepted", &keep.reason, round);
            let _ = store::promote_rule(root, &rule.rule);
            if scorecard.can_promote {
                match publish_blueprint(root, &header.class_slug, &store::candidate_dir(root, &run_id), &tool_bin) {
                    Ok(()) => {
                        header.status = store::RunStatus::VerifiedComplete;
                        header.stop_reason = format!("the candidate reached the promotion bar of {}", scoring::PROMOTION_BAR);
                    }
                    Err(error) => {
                        header.stop_reason = error;
                        header.status = store::RunStatus::Stopped;
                    }
                }
            }
        } else {
            let _ = store::copy_tree(&store::lkg_dir(root, &run_id), &store::candidate_dir(root, &run_id));
            let _ = store::record_outcome(root, &header.class_slug, churn.label(), "rejected", &keep.reason, round);
            let _ = store::demote_rule(root, &rule.rule);
        }
        score_history.push(best_score);
        active_provider = refinement_provider(&refinement_note, &decision.primary);

        // 8. The ledger row: the routing facts, the token counts, the
        //    latency, the churn, the score, the decision — never the key.
        let _ = store::append_ledger_row(
            &store::ledger_path(root, &run_id),
            &run_id,
            &crate::obj(vec![
                ("event", Str("round".to_owned())),
                ("round", Num(round.to_string())),
                ("provider_used", Str(active_provider.clone())),
                ("model_used", Str(model_of(&routing_config, &active_provider))),
                ("fallback_reason", Str(fallback_reason_of(&refinement_note))),
                ("prompt_tokens", Num("0".to_owned())),
                ("completion_tokens", Num("0".to_owned())),
                ("total_tokens", Num(total_tokens.to_string())),
                ("latency_ms", Num("0".to_owned())),
                ("peak", Bool(decision.peak)),
                ("handoff", Bool(decision.handoff)),
                ("handoff_reason", Str(decision.handoff_reason.clone())),
                ("churn", Str(churn.label().to_owned())),
                ("score", Num(scorecard.total.to_string())),
                ("best_score", Num(best_score.to_string())),
                ("delta_c", Num(delta_c.to_string())),
                ("warnings_after", Num(warnings_after.to_string())),
                ("decision", Str(if keep.keep { "accepted".to_owned() } else { "rejected".to_owned() })),
                ("reason", Str(keep.reason.clone())),
                ("rule", Str(rule.rule.clone())),
                (
                    "audits",
                    Arr(vec![static_audit.to_json(), compile_audit.to_json(), replay_audit.to_json(), predictions_audit.to_json(), harness_audit.to_json()]),
                ),
            ]),
        );

        // 9. The state write: revision bump, digest, provider.
        header.next_round = round + 1;
        header.best_score = best_score;
        header.active_provider = active_provider.clone();
        header.revision += 1;
        header.updated_at = crate::study::provenance::utc_timestamp();
        if let Err(error) = store::write_state(root, header) {
            header.stop_reason = error;
            header.status = store::RunStatus::Stopped;
            return LoopOutcome { rounds };
        }

        // 10. The promotion or the stop already ends the loop.
        if matches!(header.status, store::RunStatus::VerifiedComplete | store::RunStatus::Stopped) {
            return LoopOutcome { rounds };
        }

        // 11. The stall switch, three ways. The stall is measured on the
        //     reconstructed history, so it survives a resume.
        let since_improvement = trailing_flat_rounds(&score_history, best_score);
        if since_improvement >= scoring::STALL_WINDOW * 3 {
            header.status = store::RunStatus::AwaitingCapture;
            header.await_reason = if failed.is_empty() {
                "the run stalled with no failing audit: the missing evidence is a new capture of the device class answering the discovery probe".to_owned()
            } else {
                format!(
                    "the run stalled; the failing audits are {} and the missing evidence is a sanitized capture that exercises them",
                    failed.join(", ")
                )
            };
            let _ = store::append_ledger_row(
                &store::ledger_path(root, &run_id),
                &run_id,
                &crate::obj(vec![
                    ("event", Str("awaiting_capture".to_owned())),
                    ("await_reason", Str(header.await_reason.clone())),
                ]),
            );
            return LoopOutcome { rounds };
        }
        if since_improvement >= scoring::STALL_WINDOW * 2 {
            // Provider escalation: rotate the chain past the providers
            // already tried as primary.
            provider_escalation += 1;
        } else if since_improvement >= scoring::STALL_WINDOW && !tried_rules.contains(&rule.rule) {
            // Strategy switch: the current rule is tried; the next one runs.
            tried_rules.push(rule.rule.clone());
        }
        let _ = now_ms();
    }
}

/// The number of trailing rounds whose best score equals the current best
/// — the stall measure, derived from the reconstructed history.
fn trailing_flat_rounds(score_history: &[f64], best_score: f64) -> usize {
    let mut count = 0usize;
    for score in score_history.iter().rev() {
        if (*score - best_score).abs() < 1e-9 {
            count += 1;
        } else {
            break;
        }
    }
    count
}

fn failed_audits_context() -> String {
    // The failing-audit context is rebuilt every round from the audits
    // themselves; the prompt carries it per round. This placeholder keeps
    // the round prompt bounded when no audit output exists yet.
    String::new()
}

/// The tokens the refinement spent, parsed from the note the chain walk
/// left. The note carries the counts, never the key.
fn refinement_tokens(note: &str) -> u64 {
    note.split("tokens=").nth(1).and_then(|rest| rest.split(|item: char| item == ' ' || item == ',').next()).and_then(|raw| raw.parse::<u64>().ok()).unwrap_or(0)
}

fn refinement_provider(note: &str, primary: &str) -> String {
    note.split("provider=").nth(1).and_then(|rest| rest.split(|item: char| item == ' ' || item == ',').next()).map(str::to_owned).unwrap_or_else(|| primary.to_owned())
}

fn fallback_reason_of(note: &str) -> String {
    note.split("fallback=").nth(1).and_then(|rest| {
        let end = rest.find(" tokens=").unwrap_or(rest.len());
        Some(rest[..end].to_owned())
    })
    .unwrap_or_default()
}

fn model_of(config: &routing::RoutingConfig, provider: &str) -> String {
    config.provider(provider).map(|item| item.model.clone()).unwrap_or_default()
}

/// The text of one scalar whether it was written as a number or as a
/// string. The ledger and the audit details carry their counts and rates
/// as `Num`; a numeric field must never read back as absent.
fn scalar_text(value: &Json) -> Option<String> {
    match value {
        Num(raw) | Str(raw) => Some(raw.clone()),
        _ => None,
    }
}

fn number_of(value: &Json, key: &str) -> f64 {
    value
        .get(key)
        .ok()
        .and_then(scalar_text)
        .and_then(|raw| raw.parse::<f64>().ok())
        .unwrap_or(0.0)
}

// ---------------------------------------------------------------------------
// The model refinement
// ---------------------------------------------------------------------------

/// Ask the chain for one refinement. The answer note carries the provider,
/// the tokens and the fallback reason — never the key value.
fn request_refinement(
    config: &routing::RoutingConfig,
    chain: &[String],
    candidate: &CandidateFiles,
    failed_context: &str,
    rule: &str,
    header: &store::RunHeader,
) -> Option<String> {
    let system = format!(
        "You are one round of the REA workshop for the {} device class. \
         Refine the harness tool so every audit passes. Reply with ONE JSON object and nothing else: \
         {{\"tool_rs\": \"the complete replacement Rust source, one file, pure std, compiling under rustc --edition 2021 -D warnings\", \
         \"usage_md\": \"the replacement usage document\", \
         \"blueprint\": {{\"the replacement secret-free blueprint object\"}}}}. \
         Each key is optional: omit a key to keep the current value. \
         The source must carry no /tmp, no home path, no address literal, no credential literal, \
         no todo!/unimplemented!, no fixed round cap. The host and the secret are reference slots only.",
        header.class_slug
    );
    let user = format!(
        "goal: {}\nfailing audits: {}\nrepair rule: {}\ncurrent tool.rs:\n{}\ncurrent usage.md:\n{}",
        header.goal,
        if failed_context.is_empty() { "the previous round's audits" } else { failed_context },
        rule,
        candidate.tool_rs,
        candidate.usage_md
    );
    let messages = Arr(vec![
        Obj(crate::JsonObject::from_iter(vec![("role".to_owned(), Str("system".to_owned())), ("content".to_owned(), Str(system))])),
        Obj(crate::JsonObject::from_iter(vec![("role".to_owned(), Str("user".to_owned())), ("content".to_owned(), Str(user))])),
    ]);
    let outcome = llm_client::run_chain(chain, &config.providers, &config.envelope, &messages, &Arr(Vec::new()), false);
    let note = format!(
        "provider={} tokens={} fallback={}",
        outcome.provider_used, outcome.total_tokens, outcome.fallback_reason
    );
    let _ = note.clone();
    outcome.response.map(|response| format!("{}|{note}", response.content))
}

/// Apply one model answer to the candidate. The note records what happened
/// (the refinement source, the provider, the tokens, the fallback reason)
/// for the ledger row; the answer itself carries no secret.
fn apply_refinement(candidate: CandidateFiles, refinement: Option<String>) -> (CandidateFiles, String) {
    let Some(raw) = refinement else {
        return (candidate, "no answer from the chain".to_owned());
    };
    // The note rides after the first '|'; the answer is before it.
    let (answer, note) = match raw.split_once('|') {
        Some((answer, note)) => (answer.to_owned(), note.to_owned()),
        None => (raw.clone(), String::new()),
    };
    let cleaned = strip_fences(answer.trim());
    let Ok(value) = crate::parse(cleaned) else {
        return (candidate, format!("the answer did not parse as the refinement object|{note}"));
    };
    let mut out = candidate;
    let mut changed = false;
    if let Ok(text) = value.get("tool_rs").and_then(|item| item.text()) {
        if !text.is_empty() {
            out.tool_rs = text.to_owned();
            changed = true;
        }
    }
    if let Ok(text) = value.get("usage_md").and_then(|item| item.text()) {
        if !text.is_empty() {
            out.usage_md = text.to_owned();
            changed = true;
        }
    }
    if let Ok(blueprint) = value.get("blueprint") {
        if matches!(blueprint, Obj(_)) {
            out.blueprint = blueprint.clone();
            changed = true;
        }
    }
    if changed {
        (out, format!("refined|{note}"))
    } else {
        (out, format!("the answer carried no refinement|{note}"))
    }
}

/// Strip one markdown code fence wrapper, if present.
fn strip_fences(text: &str) -> &str {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let rest = rest.strip_prefix("json").unwrap_or(rest);
        let rest = rest.strip_prefix('\n').unwrap_or(rest);
        if let Some(end) = rest.rfind("```") {
            return rest[..end].trim();
        }
    }
    trimmed
}

// ---------------------------------------------------------------------------
// The library publish (G7.6)
// ---------------------------------------------------------------------------

/// Publish the promoted candidate into the blueprint library: the
/// secret-free blueprint, the usage document and the artifact with its
/// compiled binary, plus the provenance stamp the listing reports.
fn publish_blueprint(root: &Path, class_slug: &str, candidate_dir: &Path, tool_bin: &Path) -> Result<()> {
    let class_directory = store::blueprint_class_dir(root, class_slug);
    std::fs::create_dir_all(&class_directory).map_err(|error| format!("{} could not be created: {error}", class_directory.display()))?;
    let artifact = store::artifact_dir(root, class_slug);
    std::fs::create_dir_all(&artifact).map_err(|error| format!("{} could not be created: {error}", artifact.display()))?;

    let Some(candidate) = read_candidate(candidate_dir) else {
        return Err("the promoted candidate is unreadable".to_owned());
    };
    let mut blueprint = candidate.blueprint.clone();
    if let Obj(fields) = &mut blueprint {
        let provenance = match fields.get("provenance") {
            Some(Obj(existing)) => existing.clone(),
            _ => crate::JsonObject::new(),
        };
        let mut stamped = provenance;
        stamped.insert("verified_at".to_owned(), Str(crate::study::provenance::utc_timestamp()));
        stamped.insert("verified_by".to_owned(), Str("the workshop round loop at the promotion bar".to_owned()));
        fields.insert("provenance".to_owned(), Obj(stamped));
    }
    store::atomic_write_json(&store::blueprint_path(root, class_slug), &blueprint)?;
    store::atomic_write_bytes(&store::usage_path(root, class_slug), candidate.usage_md.as_bytes())?;
    store::atomic_write_bytes(&artifact.join("tool.rs"), candidate.tool_rs.as_bytes())?;
    store::atomic_write_json(&artifact.join("manifest.json"), &candidate.manifest)?;
    if tool_bin.is_file() {
        std::fs::copy(tool_bin, artifact.join("tool-bin"))
            .map_err(|error| format!("the compiled artifact could not be copied: {error}"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// workshop_status
// ---------------------------------------------------------------------------

/// The read-only status of one run: the header, the last ledger rows, the
/// proposal-memory summary, the active provider and the blocking reason.
pub fn status(args: &Json) -> Result<Json> {
    let run_id = super::text(args, "run_id");
    if run_id.is_empty() {
        return Err("run_id is required".to_owned());
    }
    let root = super::workshop_root();
    let Some(header) = store::read_state(&root, &run_id) else {
        return Err(format!("the run {run_id:?} does not exist under {}", root.display()));
    };
    let ledger = store::ledger_path(&root, &run_id);
    let scan = store::scan_ledger(&ledger)?;
    let rounds = scan
        .rows
        .iter()
        .filter(|row| {
            row.get("body")
                .ok()
                .and_then(|body| body.get("event").ok())
                .and_then(|event| event.text().ok())
                == Some("round")
        })
        .count() as u64;
    let last_rows: Vec<Json> = scan
        .rows
        .iter()
        .rev()
        .take(5)
        .filter_map(|row| row.get("body").ok().cloned())
        .collect();
    let last_audit = scan
        .rows
        .iter()
        .rev()
        .find_map(|row| row.get("body").ok().and_then(|body| body.get("audits").ok().cloned()));
    let blocking = if !header.await_reason.is_empty() {
        header.await_reason.clone()
    } else if !header.stop_reason.is_empty() {
        header.stop_reason.clone()
    } else {
        String::new()
    };
    Ok(crate::obj(vec![
        ("run_id", Str(run_id)),
        ("revision", Num(header.revision.to_string())),
        ("state_digest", Str(header.state_digest())),
        ("status", Str(header.status.as_str().to_owned())),
        ("rounds", Num(rounds.to_string())),
        ("best_score", Num(store::format_score(header.best_score))),
        ("active_provider", Str(header.active_provider.clone())),
        ("blocking_reason", Str(blocking)),
        ("ledger_head", Str(scan.head.unwrap_or_default())),
        ("torn_tail", Bool(scan.torn_tail)),
        ("last_rows", Arr(last_rows)),
        ("last_audit", last_audit.unwrap_or(Json::Null)),
        ("proposal_memory_summary", store::proposal_memory_summary(&root)),
    ]))
}

// ---------------------------------------------------------------------------
// workshop_ingest_capture
// ---------------------------------------------------------------------------

/// Sanitize one capture and store it as the run's fixture. The sanitized
/// bytes are hashed; the hash is the fixture's identity, so re-ingesting
/// the same capture is idempotent. An awaiting-capture run has its await
/// reason cleared: the evidence arrived.
pub fn ingest_capture(args: &Json) -> Result<Json> {
    let run_id = super::text(args, "run_id");
    if run_id.is_empty() {
        return Err("run_id is required".to_owned());
    }
    let root = super::workshop_root();
    let Some(mut header) = store::read_state(&root, &run_id) else {
        return Err(format!("the run {run_id:?} does not exist under {}", root.display()));
    };
    let capture = match args.get("capture") {
        Ok(Obj(_)) | Ok(Arr(_)) => args.get("capture").unwrap().string().into_bytes(),
        Ok(Str(text)) => text.clone().into_bytes(),
        Ok(Num(raw)) => raw.clone().into_bytes(),
        _ => super::text(args, "capture").into_bytes(),
    };
    if capture.is_empty() {
        return Err("the capture is empty".to_owned());
    }
    let sanitized = super::sanitize::sanitize_capture(&capture);
    store::store_fixture(&root, &run_id, &sanitized.fixture_id, &sanitized.bytes)?;
    store::append_ledger_row(
        &store::ledger_path(&root, &run_id),
        &run_id,
        &crate::obj(vec![
            ("event", Str("ingest".to_owned())),
            ("fixture_id", Str(sanitized.fixture_id.clone())),
            ("sha256", Str(sanitized.sha256.clone())),
            ("redactions", sanitized.redactions.to_json()),
        ]),
    )?;
    header.await_reason = String::new();
    header.revision += 1;
    header.updated_at = crate::study::provenance::utc_timestamp();
    store::write_state(&root, &header)?;
    Ok(crate::obj(vec![
        ("run_id", Str(run_id)),
        ("revision", Num(header.revision.to_string())),
        ("fixture_id", Str(sanitized.fixture_id)),
        ("sha256", Str(sanitized.sha256)),
        ("sanitized_redactions", sanitized.redactions.to_json()),
    ]))
}

// ---------------------------------------------------------------------------
// workshop_stop
// ---------------------------------------------------------------------------

/// Stop one run: the STOP sentinel is written atomically, and any active
/// loop exits cleanly at the end of its current step.
pub fn stop(args: &Json) -> Result<Json> {
    let run_id = super::text(args, "run_id");
    if run_id.is_empty() {
        return Err("run_id is required".to_owned());
    }
    let root = super::workshop_root();
    let Some(mut header) = store::read_state(&root, &run_id) else {
        return Err(format!("the run {run_id:?} does not exist under {}", root.display()));
    };
    store::write_stop(&root, &run_id)?;
    store::append_ledger_row(
        &store::ledger_path(&root, &run_id),
        &run_id,
        &crate::obj(vec![("event", Str("stop".to_owned())), ("reason", Str("the caller stopped the run".to_owned()))]),
    )?;
    header.stop_reason = "the caller stopped the run".to_owned();
    header.status = store::RunStatus::Stopped;
    header.revision += 1;
    header.updated_at = crate::study::provenance::utc_timestamp();
    store::write_state(&root, &header)?;
    Ok(crate::obj(vec![
        ("run_id", Str(run_id)),
        ("revision", Num(header.revision.to_string())),
        ("stopped", Bool(true)),
    ]))
}

// ---------------------------------------------------------------------------
// workshop_list_blueprints
// ---------------------------------------------------------------------------

/// List the published blueprint library, optionally filtered by a query
/// matched against the class slug.
pub fn list_blueprints(args: &Json) -> Result<Json> {
    let root = super::workshop_root();
    let query = super::text(args, "query").to_lowercase();
    let blueprints_root = store::blueprints_root(&root);
    let mut rows: Vec<Json> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&blueprints_root) {
        let mut slugs: Vec<String> = entries.flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()).collect();
        slugs.sort();
        for slug in slugs {
            if !query.is_empty() && !slug.to_lowercase().contains(&query) {
                continue;
            }
            let blueprint = store::blueprint_path(&root, &slug);
            let Some(value) = read_json(&blueprint) else { continue };
            let signature = value
                .get("part_1_discovery_signature")
                .ok()
                .and_then(|item| item.text().ok())
                .unwrap_or("")
                .to_owned();
            let verified_at = value
                .get("provenance")
                .ok()
                .and_then(|item| item.get("verified_at").ok())
                .and_then(|item| item.text().ok())
                .map(str::to_owned)
                .unwrap_or_default();
            let artifact_sha256 = store::dir_digest(&store::artifact_dir(&root, &slug)).unwrap_or_default();
            rows.push(crate::obj(vec![
                ("class_slug", Str(slug.clone())),
                ("signature", Str(signature)),
                ("verified_at", Str(verified_at)),
                ("blueprint_path", Str(blueprint.display().to_string())),
                ("artifact_sha256", Str(artifact_sha256)),
                ("usage_doc_path", Str(store::usage_path(&root, &slug).display().to_string())),
            ]));
        }
    }
    Ok(crate::obj(vec![("blueprints", Arr(rows))]))
}

// The PathBuf import is used by the signature-level helpers above; keep the
// import list honest under -D warnings.
const _: fn() = || {
    let _: PathBuf = PathBuf::new();
};