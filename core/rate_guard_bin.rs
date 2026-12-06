//! Proof driver for the incumbent rate veto. Compiled only with --cfg rllm_rate_proof.
//! Not a product entry. desktop.cmd does not build this file.
include!("lib.rs");

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const TASK: &str = "r5-rate-guard-task-marker";
const INCUMBENT: &str = "Porch lit.";
const PLAIN: &str = "Porch lit. tonight.";
const TOOL: &str = r#"{"tool":"list","args":{"path":"."}}"#;
const NORTH: &str = "north lamp";
const SOUTH: &str = "south lamp";
const EAST: &str = "east lamp";

fn put_field(value: &mut Json, key: &str, item: Json) {
    if let Obj(fields) = value {
        fields.insert(key.to_string(), item);
    }
}

fn text_of(value: &Json, key: &str) -> String {
    value.get(key).and_then(|item| item.text().map(|text| text.to_string())).unwrap_or_default()
}

fn num_of(value: &Json, key: &str) -> i64 {
    match value.get(key) {
        Ok(Num(text)) => text.parse().unwrap_or(0),
        _ => 0,
    }
}

fn flag_of(value: &Json, key: &str) -> bool {
    matches!(value.get(key), Ok(Bool(true)))
}

fn expect(failures: &mut Vec<String>, ok: bool, message: impl Into<String>) {
    let message = message.into();
    println!("{} {message}", if ok { "ok  " } else { "FAIL" });
    if !ok {
        failures.push(message);
    }
}

fn scratch(label: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let path = std::env::temp_dir().join(format!("rllm-r5-rate-{label}-{nanos}"));
    fs::create_dir_all(&path).expect("proof ledger directory");
    path
}

fn phrases(lines: &[&str]) -> Json {
    Arr(lines.iter().map(|line| s(line)).collect())
}

fn fresh(label: &str, checks: Json, incumbent: &str) -> (Json, PathBuf) {
    let root = scratch(label);
    let chat_id = "rate-guard-chat";
    let agent = obj(vec![
        ("name", s("General")),
        ("model", s("primary")),
        ("instructions", s(incumbent)),
        ("tools", s("list")),
    ]);
    let run = obj(vec![
        ("chat", s(chat_id)),
        ("mode", s("refine")),
        ("phase", s("baseline")),
        ("task", s(TASK)),
        ("agent", agent.clone()),
        ("response_checks", checks),
        ("observations", Arr(vec![])),
        ("edit_ledger", s("")),
        ("edit_ledger_root", s(&root.to_string_lossy())),
        ("edit_ledger_path", s("ledger.jsonl")),
        ("round_index", Num("0".into())),
        // Seventeen invariants make the contrast step refuse its candidate cap.
        // The composed text then stays the text complete_refinement_round judges.
        ("invariants", Arr((0..17).map(|index| s(&format!("keep shared behavior {index}"))).collect())),
    ]);
    let mut state = obj(vec![
        ("version", Num("1".into())),
        ("page", s("chat")),
        ("active", s(chat_id)),
        ("selected", Num("0".into())),
        ("request_index", Num("0".into())),
        ("request_model", s("rllm-test-model")),
        ("profiles", Arr(vec![obj(vec![
            ("name", s("loopback")),
            ("model", s("rllm-test-model")),
            ("endpoint", s("http://127.0.0.1:9/v1/chat/completions")),
            ("plain", Bool(true)),
            ("stream", Bool(false)),
            ("protocol", s("chat")),
        ])])),
        ("chats", Arr(vec![obj(vec![("id", s(chat_id)), ("messages", Arr(vec![]))])])),
        ("agents", Arr(vec![agent])),
        ("instructions", s("")),
        ("task_run", run),
    ]);
    let context = application::rate_guard_context(&state);
    if let Obj(fields) = &mut state {
        if let Some(run) = fields.get_mut("task_run") {
            put_field(run, "response_context", context);
        }
    }
    (state, root)
}

fn take_run(state: &mut Json) -> Json {
    let pending = state.get("refinement_pending").ok().cloned().unwrap_or(Null);
    if !matches!(pending, Null) {
        put_field(state, "refinement_pending", Null);
        put_field(state, "dialog", Null);
        put_field(state, "task_run", Null);
        return pending;
    }
    state.get("task_run").ok().cloned().unwrap_or(Null)
}

fn current(state: &Json) -> Json {
    match state.get("refinement_pending") {
        Ok(run) if !matches!(run, Null) => run.clone(),
        _ => state.get("task_run").ok().cloned().unwrap_or(Null),
    }
}

fn install(state: &mut Json, mut run: Json, phase: &str, checks: &Json) {
    put_field(&mut run, "phase", s(phase));
    put_field(&mut run, "response_checks", checks.clone());
    put_field(&mut run, "tool_trail", Arr(vec![]));
    put_field(state, "task_run", run);
    put_field(state, "refinement_pending", Null);
    put_field(state, "dialog", Null);
    put_field(state, "busy", Bool(false));
    put_field(state, "model_expected", Null);
    put_field(state, "agent_running", Bool(false));
    release_host_seat(state);
}

/// The host drops the route seat when the model result arrives, before the reply is applied.
fn release_host_seat(state: &mut Json) {
    put_field(state, "model_route_seat_id", Null);
    put_field(state, "harness_route_seats", Arr(vec![]));
    put_field(state, "harness_route_waiting", Null);
}

fn rows_of(run: &Json) -> Vec<Json> {
    rrsi::records_of(&text_of(run, "edit_ledger")).unwrap_or_default()
}

fn print_run(label: &str, state: &Json, run: &Json) {
    println!(
        "RUN {label} phase {} kept {} dialog {} composition {} note {}",
        text_of(run, "phase"),
        flag_of(run, "incumbent_kept"),
        text_of(state, "dialog"),
        text_of(run, "composition"),
        text_of(run, "round_note")
    );
    let ledger_error = text_of(run, "edit_ledger_error");
    if !ledger_error.is_empty() {
        println!("LEDGER_ERROR {label} {ledger_error}");
    }
    let file_error = text_of(run, "edit_ledger_file_error");
    if !file_error.is_empty() {
        println!("LEDGER_FILE {label} {file_error}");
    }
    for (index, row) in rows_of(run).iter().enumerate() {
        println!(
            "ROW {label} {index} verdict {} before {} after {} reason {} branch {} leakage {} decision {}",
            text_of(row, "verdict"),
            num_of(row, "score_before"),
            num_of(row, "score_after"),
            text_of(row, "accept_reason"),
            text_of(row, "branch"),
            text_of(row, "leakage"),
            text_of(row, "decision")
        );
    }
}

fn step(state: &mut Json, label: &str, phase: &str, body: &str, failures: &mut Vec<String>) -> Json {
    let actual = text_of(&current(state), "phase");
    if actual != phase {
        failures.push(format!("{label}: phase was {actual}, wanted {phase}"));
        println!("FAIL {label}: phase was {actual}, wanted {phase}");
        return current(state);
    }
    release_host_seat(state);
    match application::rate_guard_reply(state, body) {
        Ok(_) => println!("STEP {label} {phase} reply-bytes {}", body.len()),
        Err(error) => {
            failures.push(format!("{label}: {phase} model_reply: {error}"));
            println!("FAIL {label}: {phase} model_reply: {error}");
        }
    }
    let run = current(state);
    print_run(label, state, &run);
    run
}

fn direct_rates(failures: &mut Vec<String>) {
    println!("CASE direct-rates");
    let show = |inc: &str, can: &str| application::rate_guard_violations(inc, can).join(" | ");
    let quiet = show(INCUMBENT, PLAIN);
    let veto = show(INCUMBENT, TOOL);
    let backward = show(TOOL, PLAIN);
    let report = show(INCUMBENT, r#"{"harness_conflict":"sample"}"#);
    let empty = show("", "");
    println!("RATES plain-plain {quiet}");
    println!("RATES plain-tool {veto}");
    println!("RATES tool-plain {backward}");
    println!("RATES plain-report {report}");
    println!("RATES empty-empty {empty}");
    expect(failures, quiet.is_empty(), "plain text against plain text is quiet");
    expect(
        failures,
        veto.contains("well formed fell 1000 (limit 30)") && veto.contains("no submission rose 1000 (limit 20)"),
        "plain incumbent against a catalog tool names both rates",
    );
    expect(failures, backward.is_empty(), "a tool incumbent against plain text does not veto");
    expect(failures, report.contains("well formed fell 1000 (limit 30)"), "a report drops well-formed");
    expect(failures, empty.is_empty(), "empty texts are quiet");
    println!("LEN incumbent {} tool {} plain {} delta-tool {} delta-plain {}", INCUMBENT.len(), TOOL.len(), PLAIN.len(), TOOL.len() as i64 - INCUMBENT.len() as i64, PLAIN.len() as i64 - INCUMBENT.len() as i64);
}

fn catalog(failures: &mut Vec<String>) {
    println!("CASE catalog");
    let names = match application::rate_guard_catalog() {
        Ok(names) => names,
        Err(error) => {
            expect(failures, false, format!("catalog: {error}"));
            return;
        }
    };
    println!("CATALOG {}", names.join(","));
    expect(failures, names.first().map(String::as_str) == Some("service") && names.last().map(String::as_str) == Some("rea"), "catalog still starts at service and ends at rea");
    expect(failures, names.iter().any(|name| name == "list") && names.iter().any(|name| name == "inspect") && names.iter().any(|name| name == "compare"), "catalog still has list, inspect, and compare");
    let root = scratch("catalog");
    fs::write(root.join("rate-guard-marker.txt"), b"marker").expect("marker");
    match application::tool(&obj(vec![
        ("tool", s("list")),
        ("root", s(&root.to_string_lossy())),
        ("args", obj(vec![("path", s("."))])),
    ])) {
        Ok(result) => {
            let rendered = result.string();
            println!("LIST {rendered}");
            expect(failures, rendered.contains("rate-guard-marker.txt"), "list still dispatches and names the marker file");
        }
        Err(error) => expect(failures, false, format!("list dispatch: {error}")),
    }
}

fn review(label: &str, checks: Json, propose: &str, compose: &str, probe: &str, verify: &str, failures: &mut Vec<String>) -> (Json, Json) {
    let (mut state, _root) = fresh(label, checks, INCUMBENT);
    step(&mut state, label, "baseline", "seen north lamp", failures);
    step(&mut state, label, "propose", propose, failures);
    step(&mut state, label, "probe", probe, failures);
    step(&mut state, label, "compose", compose, failures);
    step(&mut state, label, "verify", verify, failures);
    let run = current(&state);
    (state, run)
}

fn guard_review(failures: &mut Vec<String>) {
    println!("CASE review-guard");
    let (state, run) = review(
        "review-guard",
        phrases(&[NORTH, SOUTH]),
        TOOL,
        TOOL,
        "seen north lamp",
        "seen north lamp and south lamp",
        failures,
    );
    let rows = rows_of(&run);
    let row = rows.last();
    let decision = row.map(|row| text_of(row, "decision")).unwrap_or_default();
    let before = row.map(|row| num_of(row, "score_before")).unwrap_or(0);
    let after = row.map(|row| num_of(row, "score_after")).unwrap_or(0);
    expect(failures, row.map(|row| text_of(row, "verdict")) == Some("rejected".into()), "review tool JSON verdict is rejected");
    expect(failures, after > before, format!("review tool JSON score rose {before} to {after}"));
    expect(failures, decision.contains("domain guard violated:"), "review decision names the domain guard");
    expect(failures, decision.contains("well formed fell 1000 (limit 30)"), "review decision names the well-formed drop");
    expect(failures, decision.contains("no submission rose 1000 (limit 20)"), "review decision names the no-submission rise");
    expect(failures, text_of(&run, "round_note").contains("domain guard violated:"), "review round_note carries the guard decision");
    expect(failures, flag_of(&run, "incumbent_kept"), "review incumbent_kept is true");
    expect(failures, text_of(&run, "composition") == INCUMBENT, "review composition stays the incumbent instructions");
    expect(failures, row.map(|row| text_of(row, "branch")).unwrap_or_default() != rrsi::EVOLVE_BRANCH, "review did not fast-forward the evolve branch");
    expect(failures, text_of(&state, "dialog").is_empty() || text_of(&state, "dialog") == "refinement_review", "review did not add a second dialog");
    println!("DIALOG review-guard {}", text_of(&state, "dialog"));
}

fn plain_admit(failures: &mut Vec<String>) {
    println!("CASE review-admit");
    let (state, run) = review(
        "review-admit",
        phrases(&[NORTH, SOUTH]),
        PLAIN,
        PLAIN,
        "seen north lamp",
        "seen north lamp and south lamp",
        failures,
    );
    let rows = rows_of(&run);
    let row = rows.last();
    let decision = row.map(|row| text_of(row, "decision")).unwrap_or_default();
    let before = row.map(|row| num_of(row, "score_before")).unwrap_or(0);
    let after = row.map(|row| num_of(row, "score_after")).unwrap_or(0);
    expect(failures, row.map(|row| text_of(row, "verdict")) == Some("accepted".into()), "plain gain verdict is accepted");
    expect(failures, after > before, format!("plain gain score rose {before} to {after}"));
    expect(failures, !decision.contains("domain guard violated"), "plain gain guard list stayed empty");
    expect(failures, decision.contains("score") || decision.contains("cost not recorded"), "plain gain kept the score arm");
    expect(failures, !flag_of(&run, "incumbent_kept"), "plain gain did not keep the incumbent");
    expect(failures, text_of(&run, "composition") == PLAIN, "plain gain composition is the new instructions");
    expect(failures, text_of(&state, "dialog") == "refinement_review", "finish_refinement still sets refinement_review");
    println!("DIALOG review-admit {}", text_of(&state, "dialog"));
}

fn iterative_guard(failures: &mut Vec<String>) {
    println!("CASE iterative-guard");
    let checks = phrases(&[NORTH, SOUTH, EAST]);
    let (mut state, _root) = fresh("iterative-guard", checks.clone(), INCUMBENT);
    step(&mut state, "iterative-guard", "baseline", "seen north lamp", failures);
    step(&mut state, "iterative-guard", "propose", PLAIN, failures);
    step(&mut state, "iterative-guard", "probe", "seen north lamp", failures);
    step(&mut state, "iterative-guard", "compose", PLAIN, failures);
    step(&mut state, "iterative-guard", "verify", "seen north lamp and south lamp", failures);
    let phase = text_of(&current(&state), "phase");
    println!("ITER phase-after-partial {phase}");
    if phase != "propose" {
        let run = take_run(&mut state);
        install(&mut state, run, "propose", &checks);
        println!("ITER forced propose from {phase}");
    }
    step(&mut state, "iterative-guard", "propose", TOOL, failures);
    step(&mut state, "iterative-guard", "probe", "seen north lamp and south lamp", failures);
    step(&mut state, "iterative-guard", "compose", TOOL, failures);
    step(&mut state, "iterative-guard", "verify", "seen north lamp and south lamp and east lamp", failures);
    let run = current(&state);
    let rows = rows_of(&run);
    let row = rows.last();
    let decision = row.map(|row| text_of(row, "decision")).unwrap_or_default();
    let before = row.map(|row| num_of(row, "score_before")).unwrap_or(0);
    let after = row.map(|row| num_of(row, "score_after")).unwrap_or(0);
    expect(failures, rows.iter().any(|row| text_of(row, "verdict") == "accepted"), "iterative run already accepted the plain gain");
    expect(failures, row.map(|row| text_of(row, "verdict")) == Some("rejected".into()), "iterative tool JSON verdict is rejected");
    expect(failures, after > before, format!("iterative tool JSON score rose {before} to {after}"));
    expect(failures, decision.contains("domain guard violated:") && decision.contains("well formed fell 1000 (limit 30)") && decision.contains("no submission rose 1000 (limit 20)"), "iterative decision names both rates");
    expect(failures, text_of(&run, "round_note").contains("domain guard violated:"), "iterative round_note carries the guard decision");
    expect(failures, text_of(&run, "composition") == PLAIN, "iterative branch restored the prior instructions");
    expect(failures, text_of(&run, "composition") != TOOL, "iterative branch did not adopt the tool JSON");
}

fn cost_keeps_its_arm(failures: &mut Vec<String>) {
    println!("CASE cost-bound");
    let checks = phrases(&[NORTH, SOUTH]);
    let (mut state, _root) = fresh("cost-bound", checks.clone(), INCUMBENT);
    step(&mut state, "cost-bound", "baseline", "seen north lamp", failures);
    step(&mut state, "cost-bound", "propose", PLAIN, failures);
    step(&mut state, "cost-bound", "probe", "seen north lamp", failures);
    step(&mut state, "cost-bound", "compose", PLAIN, failures);
    step(&mut state, "cost-bound", "verify", "seen north lamp and south lamp", failures);
    let accepted = rows_of(&current(&state)).iter().any(|row| text_of(row, "verdict") == "accepted");
    expect(failures, accepted, "cost case has an accepted row before the long candidate");
    let run = take_run(&mut state);
    install(&mut state, run, "propose", &checks);
    let long = format!(r#"{{"tool":"list","args":{{"path":".","note":"{}"}}}}"#, "x".repeat(400));
    println!("LEN long-tool {}", long.len());
    step(&mut state, "cost-bound", "propose", &long, failures);
    step(&mut state, "cost-bound", "probe", "seen north lamp", failures);
    step(&mut state, "cost-bound", "compose", &long, failures);
    step(&mut state, "cost-bound", "verify", "seen north lamp and south lamp", failures);
    let run = current(&state);
    let row = rows_of(&run).last().cloned().unwrap_or(Null);
    let decision = text_of(&row, "decision");
    expect(failures, text_of(&row, "verdict") == "rejected", "long tool JSON is rejected");
    expect(failures, decision.contains("cost bound"), "cost arm stayed the visible reason");
    expect(failures, !decision.contains("domain guard violated"), "guard did not replace the cost arm");
}

fn held_out_note(failures: &mut Vec<String>) {
    println!("CASE held-out");
    let checks = phrases(&[NORTH, SOUTH]);
    let (mut state, _root) = fresh("held-out", checks, INCUMBENT);
    if let Obj(fields) = &mut state {
        if let Some(run) = fields.get_mut("task_run") {
            put_field(run, "held_out_known", Bool(true));
            put_field(run, "held_out_before", Num("2".into()));
            put_field(run, "held_out_passed", Num("0".into()));
            put_field(run, "ood_known", Bool(true));
            put_field(run, "ood_before", Num("2".into()));
            put_field(run, "ood_passed", Num("0".into()));
            put_field(run, "held_out_task_key", s(&"a".repeat(64)));
            put_field(run, "held_out_verifier", s(&"b".repeat(64)));
            put_field(run, "ood_task_key", s(&"c".repeat(64)));
            put_field(run, "ood_verifier", s(&"d".repeat(64)));
        }
    }
    step(&mut state, "held-out", "baseline", "seen north lamp", failures);
    step(&mut state, "held-out", "propose", PLAIN, failures);
    step(&mut state, "held-out", "probe", "seen north lamp", failures);
    step(&mut state, "held-out", "compose", PLAIN, failures);
    step(&mut state, "held-out", "verify", "seen north lamp and south lamp", failures);
    let run = current(&state);
    let decision = rows_of(&run).last().map(|row| text_of(row, "decision")).unwrap_or_default();
    expect(failures, decision.contains("held-out score moved"), "held-out note still appears");
    expect(failures, decision.contains("ood score moved"), "ood note still appears");
    expect(failures, !decision.contains("domain guard violated"), "guard stayed quiet for the plain held-out candidate");
}

fn literal_pool(failures: &mut Vec<String>) {
    println!("CASE literal-pool");
    let checks = phrases(&[NORTH, SOUTH]);
    let (mut state, _root) = fresh("literal-pool", checks, INCUMBENT);
    step(&mut state, "literal-pool", "baseline", "seen north lamp", failures);
    let leaked_tool = r#"{"tool":"list","args":{"note":"north lamp south lamp"}}"#;
    let leaked_plain = "Porch lit. south lamp tonight";
    println!("LEN literal-tool {} literal-plain {} incumbent {}", leaked_tool.len(), leaked_plain.len(), INCUMBENT.len());
    let pool = format!("candidates: 2\n{leaked_tool}\n---\n{leaked_plain}");
    step(&mut state, "literal-pool", "propose", &pool, failures);
    let run = current(&state);
    let rows = rows_of(&run);
    expect(failures, rows.len() >= 2, "literal pool wrote both candidates");
    for row in &rows {
        let decision = text_of(row, "decision");
        expect(failures, decision.contains("recorded expected value"), format!("literal pool kept the leakage reason: {decision}"));
        expect(failures, !decision.contains("domain guard violated"), "guard did not replace the leakage arm");
    }
}

fn phrase_pool_without_phrases(failures: &mut Vec<String>) {
    println!("CASE pool-no-gain");
    let checks = phrases(&[NORTH, SOUTH]);
    let (mut state, _root) = fresh("pool-no-gain", checks, INCUMBENT);
    step(&mut state, "pool-no-gain", "baseline", "seen north lamp", failures);
    let pool = format!("candidates: 1\n{TOOL}");
    step(&mut state, "pool-no-gain", "propose", &pool, failures);
    let decision = rows_of(&current(&state)).last().map(|row| text_of(row, "decision")).unwrap_or_default();
    expect(failures, decision.contains("the score did not rise") || decision.contains("regression"), format!("pool tool without the phrases kept the score arm: {decision}"));
    expect(failures, !decision.contains("domain guard violated"), "guard did not replace a score that did not rise");
}

fn sha_pool(failures: &mut Vec<String>) {
    println!("CASE pool-guard");
    let digest = application::rate_guard_sha256(TOOL.as_bytes());
    let checks = obj(vec![("method", s("sha256")), ("expected", s(&digest))]);
    let (mut state, _root) = fresh("pool-guard", checks, INCUMBENT);
    step(&mut state, "pool-guard", "baseline", "porch note", failures);
    let pool = format!("candidates: 1\n{TOOL}");
    step(&mut state, "pool-guard", "propose", &pool, failures);
    let run = current(&state);
    let row = rows_of(&run).last().cloned().unwrap_or(Null);
    let decision = text_of(&row, "decision");
    let before = num_of(&row, "score_before");
    let after = num_of(&row, "score_after");
    expect(failures, text_of(&row, "verdict") == "rejected", "pool tool JSON verdict is rejected");
    expect(failures, after > before, format!("pool tool JSON score rose {before} to {after}"));
    expect(failures, decision.contains("domain guard violated:") && decision.contains("well formed fell 1000 (limit 30)") && decision.contains("no submission rose 1000 (limit 20)"), "pool decision names both rates");
    expect(failures, flag_of(&run, "incumbent_kept"), "pool incumbent_kept is true");
    expect(failures, text_of(&run, "composition") == INCUMBENT, "pool composition stays the incumbent");
    expect(failures, text_of(&row, "branch") != rrsi::EVOLVE_BRANCH, "pool did not fast-forward the evolve branch");
}

fn reserved_slot(failures: &mut Vec<String>) {
    println!("CASE reserved-slot");
    let checks = phrases(&[NORTH, SOUTH]);
    let (mut state, _root) = fresh("reserved-slot", checks.clone(), INCUMBENT);
    step(&mut state, "reserved-slot", "baseline", "seen north lamp", failures);
    let stalls = [
        ("skills", "stall skills a", "porch skills a"),
        ("memory", "stall memory a", "porch memory a"),
        ("guardrails", "stall guardrails a", "porch guardrails a"),
        ("skills", "stall skills b", "porch skills b"),
    ];
    for (index, (component, hypothesis, body)) in stalls.iter().enumerate() {
        if text_of(&current(&state), "phase") != "propose" {
            let run = take_run(&mut state);
            install(&mut state, run, "propose", &checks);
        }
        let pool = format!("candidates: 1\ncomponent: {component}\nhypothesis: {hypothesis}\n{body}");
        println!("STALL {index} {component}");
        step(&mut state, "reserved-slot", "propose", &pool, failures);
    }
    let decision = rows_of(&current(&state)).last().map(|row| text_of(row, "decision")).unwrap_or_default();
    expect(failures, decision.contains("was already tried while progress stayed inside the noise band"), format!("reserved slot kept its sentence: {decision}"));
    expect(failures, !decision.contains("domain guard violated"), "guard did not replace the reserved slot");
}

fn stop_file(failures: &mut Vec<String>) {
    println!("CASE stop");
    let checks = phrases(&[NORTH, SOUTH]);
    let (mut state, root) = fresh("stop", checks, INCUMBENT);
    fs::write(root.join(rrsi::STOP_FILE), b"stop\n").expect("STOP file");
    step(&mut state, "stop", "baseline", "seen north lamp", failures);
    step(&mut state, "stop", "propose", "candidates: 1\nplain stop candidate", failures);
    let note = text_of(&current(&state), "round_note");
    println!("STOP note {note}");
    expect(failures, note == rrsi::STOP_SENTENCE, "STOP file still refuses with its sentence");
    let _ = fs::remove_file(root.join(rrsi::STOP_FILE));
}

fn main() {
    println!("PROOF incumbent rate veto");
    let mut failures = Vec::new();
    direct_rates(&mut failures);
    catalog(&mut failures);
    guard_review(&mut failures);
    plain_admit(&mut failures);
    iterative_guard(&mut failures);
    cost_keeps_its_arm(&mut failures);
    held_out_note(&mut failures);
    literal_pool(&mut failures);
    phrase_pool_without_phrases(&mut failures);
    sha_pool(&mut failures);
    reserved_slot(&mut failures);
    stop_file(&mut failures);
    if failures.is_empty() {
        println!("ALL REQUIRED CHECKS PASSED");
    } else {
        println!("FAILURES {}", failures.len());
        for item in &failures {
            println!("FAIL {item}");
        }
        std::process::exit(1);
    }
}
