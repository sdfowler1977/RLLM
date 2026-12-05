//! Shared-evidence width: k invariant, k domain, and k aggregate proposals,
//! a recorded line-Jaccard, and an identity check. The group drives the
//! product over JSONL and calls the same schedule directly.
mod twin;

#[path = "../core/breadth.rs"]
mod breadth;

use twin::{b64_encode, n, obj, s, Controller, Value};

const SCOPE: &str = "Shared evidence width: k proposals of each role, full-pool aggregates, recorded line-Jaccard, and the identity check.";
const EVIDENCE: &str = "alpha-quartz-evidence\nbeta-marble-evidence\ngamma-flint-evidence\ndelta-basalt-evidence";
const INCUMBENT: &str = "agent instruction one\nagent instruction two";
const PRESET_COMPOSITION: &str = "PRESET_COMPOSITION_MARK";
const PRESET_SCORE: &str = "PRESET_SCORE_MARK";

fn main() {
    let root = std::env::current_dir().unwrap_or_else(|error| panic!("cwd: {error}"));
    let root_text = root.to_str().unwrap_or_else(|| panic!("project root is not UTF-8")).to_string();
    let scratch = twin::create_scratch(&root, "shared-evidence");
    let scratch_text = scratch.to_str().unwrap_or_else(|| panic!("scratch is not UTF-8")).to_string();
    let mut passed = Vec::new();
    direct_checks(&mut passed);
    let mut controller = start_controller(&root_text);
    product_checks(&mut controller, &scratch_text, &mut passed);
    controller.finish();
    let names: Vec<Value> = passed.iter().map(|name| s(name)).collect();
    twin::report_value(
        "shared_evidence",
        &obj(vec![
            ("passed".into(), Value::Arr(names)),
            ("scope".into(), s(SCOPE)),
        ]),
        true,
    );
    println!("{} shared_evidence checks passed", passed.len());
}

fn direct_checks(passed: &mut Vec<String>) {
    let low = breadth::run_width(0, EVIDENCE, INCUMBENT);
    keep(
        passed,
        "k=0 is not a positive width and does not start the schedule",
        low.contains("not a positive width")
            && low.contains("threads started: no")
            && !low.contains("1..=")
            && !low.lines().any(|line| line.starts_with("sessions ")),
        &low,
    );
    let wide = breadth::run_width_recorded(9, EVIDENCE, INCUMBENT, 1, "");
    println!("direct k=9 signature:\n{}", signature(&wide));
    keep(
        passed,
        "k=9 is honored with the full pool and the identity check",
        positive_width(&wide, 9) && full_pool(&wide, 9) && exact_line(&wide, "scope=no"),
        &signature(&wide),
    );
    let detected = breadth::usable_cores();
    keep(
        passed,
        "a width marker with no count uses the process core count",
        breadth::marker_width("width:") == Some(detected)
            && breadth::marker_width("width: ") == Some(detected)
            && breadth::marker_width("width: 2") == Some(2)
            && breadth::marker_width("width: 2\nignored") == Some(2)
            && breadth::marker_width("width:2").is_none()
            && breadth::marker_width("width: 08").is_none()
            && breadth::marker_width("width: 9") == Some(9)
            && breadth::marker_width("width: 0") == Some(0)
            && breadth::marker_width("candidates: 1\nbody").is_none(),
        "marker mismatch",
    );
    let open = breadth::run_width(detected, EVIDENCE, INCUMBENT);
    println!("direct default width signature:\n{}", signature(&open));
    keep(
        passed,
        "the default width is the process core count and has no fixed ceiling",
        detected >= 1 && positive_width(&open, detected) && !open.contains("1..="),
        &signature(&open),
    );

    let published = breadth::run_width_recorded(2, EVIDENCE, INCUMBENT, 8, "");
    println!("direct published report:\n{published}");
    keep(passed, "direct k=2 publishes the width ledger", published_ledger(&published), &published);
    let serial = breadth::run_width_recorded(2, EVIDENCE, INCUMBENT, 1, "");
    println!("direct one-core report:\n{serial}");
    keep(
        passed,
        "one core and many cores print the same labels and diversity",
        signature(&published) == signature(&serial) && exact_line(&serial, "scope=no") && exact_line(&serial, "threads started: no"),
        &format!("many:\n{published}\none:\n{serial}"),
    );
    let same = breadth::run_width_recorded(2, EVIDENCE, INCUMBENT, 8, "same-aggregate");
    println!("direct same-aggregate report:\n{same}");
    keep(
        passed,
        "identical aggregate text records jaccard 1.0000 and one distinct body",
        exact_line(&same, "identity held")
            && exact_line(&same, "n=2")
            && exact_line(&same, "n_distinct=1")
            && exact_line(&same, "mean_line_jaccard=1.0000")
            && exact_line(&same, "sessions inv1 dom1 inv2 dom2 agg1 agg2"),
        &same,
    );
    let repeated = breadth::run_width_recorded(2, EVIDENCE, INCUMBENT, 1, "repeat-session");
    println!("direct repeat-session report:\n{repeated}");
    keep(
        passed,
        "a repeated session label refuses identity",
        breadth::refused(&repeated)
            && exact_line(&repeated, "identity refused")
            && exact_line(&repeated, "sessions inv1 dom1 inv2 dom2 agg1 agg2 inv1")
            && exact_line(&repeated, "R=8")
            && exact_line(&repeated, "P=7"),
        &repeated,
    );
    let dropped = breadth::run_width_recorded(2, EVIDENCE, INCUMBENT, 8, "drop-rollout");
    println!("direct drop-rollout report:\n{dropped}");
    keep(
        passed,
        "a missing rollout refuses identity",
        breadth::refused(&dropped)
            && exact_line(&dropped, "identity refused")
            && exact_line(&dropped, "rollouts base1 inv1 dom1 inv2 dom2 agg1 agg2")
            && exact_line(&dropped, "R=7")
            && exact_line(&dropped, "P=6"),
        &dropped,
    );
    let single = breadth::run_width(1, EVIDENCE, INCUMBENT);
    keep(
        passed,
        "one aggregate records mean jaccard 1.0000",
        exact_line(&single, "identity held")
            && exact_line(&single, "n=1")
            && exact_line(&single, "n_distinct=1")
            && exact_line(&single, "mean_line_jaccard=1.0000")
            && exact_line(&single, "R=4")
            && exact_line(&single, "P=3")
            && exact_line(&single, "sessions inv1 dom1 agg1"),
        &single,
    );
    let broken = breadth::run_width_recorded(2, EVIDENCE, "agent\0instruction", 1, "");
    keep(
        passed,
        "an invalid body is rebuilt once and then keeps the incumbent",
        exact_line(&broken, "identity held") && kept_base_marks(&broken, "inv1") && !exact_line(&broken, "kept_base none"),
        &broken,
    );
}

fn product_checks(controller: &mut Controller, scratch: &str, passed: &mut Vec<String>) {
    let direct_many = breadth::run_width_recorded(2, EVIDENCE, INCUMBENT, 8, "");
    let direct_one = breadth::run_width_recorded(2, EVIDENCE, INCUMBENT, 1, "");
    let many = product_width(controller, scratch, "", "8", "width: 2");
    let many_report = width_report_of(&many);
    println!("product cores=8 width_report:\n{many_report}");
    keep(
        passed,
        "the product width reply records the published ledger and does not enter the pool",
        many_report == direct_many
            && phase_is(&many, "propose")
            && !has_pool_report(&many)
            && text_is(task_run(&many), "composition", PRESET_COMPOSITION)
            && text_is(task_run(&many), "selected_score", PRESET_SCORE)
            && effect_null(&many),
        &format!("report:\n{many_report}\nstate: {}", dump(&many)),
    );
    let one = product_width(controller, scratch, "", "1", "width: 2");
    let one_report = width_report_of(&one);
    println!("product cores=1 width_report:\n{one_report}");
    keep(
        passed,
        "the product one-core and many-core replies share labels and diversity",
        one_report == direct_one && signature(&one_report) == signature(&many_report),
        &format!("one:\n{one_report}\nmany:\n{many_report}"),
    );

    let same_direct = breadth::run_width_recorded(2, EVIDENCE, INCUMBENT, 8, "same-aggregate");
    let same = product_width(controller, scratch, "same-aggregate", "8", "width: 2");
    let same_report = width_report_of(&same);
    println!("product same-aggregate width_report:\n{same_report}");
    keep(
        passed,
        "the product same-aggregate case records jaccard 1.0000",
        same_report == same_direct && exact_line(&same_report, "n_distinct=1") && exact_line(&same_report, "mean_line_jaccard=1.0000"),
        &same_report,
    );

    let repeat_direct = breadth::run_width_recorded(2, EVIDENCE, INCUMBENT, 1, "repeat-session");
    let repeated = product_width(controller, scratch, "repeat-session", "1", "width: 2");
    let repeated_report = width_report_of(&repeated);
    println!("product repeat-session width_report:\n{repeated_report}");
    keep(
        passed,
        "identity refusal keeps the incumbent and leaves the process running",
        repeated_report == repeat_direct
            && breadth::refused(&repeated_report)
            && dialog_is(&repeated, "refinement_review")
            && pending_bool(&repeated, "incumbent_kept")
            && pending_text(&repeated, "composition") == INCUMBENT,
        &format!("report:\n{repeated_report}\nstate: {}", dump(&repeated)),
    );
    let catalog = controller.op(&obj(vec![
        ("op".into(), s("tool")),
        ("tool".into(), s("foldwidth")),
        ("args".into(), obj(vec![("text".into(), s("fold"))])),
        ("root".into(), s(scratch)),
    ]));
    let names = catalog_names(&catalog);
    println!("catalog after refusal: {}", names.join(" "));
    keep(
        passed,
        "catalog names still return after identity refusal",
        names.len() >= 54
            && names.iter().any(|name| name == "service")
            && names.iter().any(|name| name == "read")
            && names.iter().any(|name| name == "self_build")
            && names.iter().any(|name| name == "rea")
            && names.iter().any(|name| name == "foldwidth"),
        &names.join(" "),
    );

    let dropped_direct = breadth::run_width_recorded(2, EVIDENCE, INCUMBENT, 8, "drop-rollout");
    let dropped = product_width(controller, scratch, "drop-rollout", "8", "width: 2");
    let dropped_report = width_report_of(&dropped);
    println!("product drop-rollout width_report:\n{dropped_report}");
    keep(
        passed,
        "a dropped rollout keeps the incumbent",
        dropped_report == dropped_direct
            && breadth::refused(&dropped_report)
            && pending_bool(&dropped, "incumbent_kept")
            && pending_text(&dropped, "composition") == INCUMBENT
            && dialog_is(&dropped, "refinement_review"),
        &format!("report:\n{dropped_report}\nstate: {}", dump(&dropped)),
    );

    let pooled = product_text(controller, scratch, "candidates: 1\nshared pool candidate");
    let pool_report = pending_text(&pooled, "candidate_pool_report");
    let pool_note = pending_text(&pooled, "round_note");
    println!("candidates: 1 pool report:\n{pool_report}");
    println!("candidates: 1 incumbent_kept={} round_note={pool_note}", pending_bool(&pooled, "incumbent_kept"));
    keep(
        passed,
        "candidates: 1 still joins in memory and enters evaluation",
        pool_report.contains("no child process was started")
            && pool_report.contains("level2")
            && (pending_bool(&pooled, "incumbent_kept") || !pool_note.is_empty()),
        &format!("report:\n{pool_report}\nstate: {}", dump(&pooled)),
    );

    let rejected = product_fail(
        controller,
        scratch,
        "candidates: 4\none\n---\ntwo\n---\nthree\n---\nfour",
    );
    let rejected_notice = nested_string(&rejected, &["state", "notice"]).unwrap_or_else(|| {
        rejected.get("error").and_then(|value| match value {
            Value::Str(text) => Some(text.clone()),
            _ => None,
        }).unwrap_or_default()
    });
    let rejected_pool = pending_text(&rejected, "candidate_pool_report");
    println!("candidates: 4 notice: {rejected_notice}");
    keep(
        passed,
        "candidates: 4 is still rejected at three",
        rejected_notice.contains("a round carries at most 3 candidates")
            && task_run(&rejected) == &Value::Null
            && rejected_pool.is_empty(),
        &format!("notice: {rejected_notice}\nstate: {}", dump(&rejected)),
    );

    let legacy = product_text(controller, scratch, "width:2");
    println!("legacy width marker state: {}", dump(&legacy));
    keep(
        passed,
        "a width marker without the required space stays on the single-candidate path",
        width_report_of(&legacy).is_empty() && phase_is(&legacy, "probe") && !has_pool_report(&legacy),
        &dump(&legacy),
    );

    let reviewed = product_dialog(controller, scratch);
    let evidence = pending_text(&reviewed, "evidence");
    println!("review evidence excerpt: {}", excerpt(&evidence, 400));
    keep(
        passed,
        "an ordinary refinement still opens refinement_review and records the reward line",
        dialog_is(&reviewed, "refinement_review") && evidence.contains("Reward:"),
        &format!("dialog evidence: {}\nstate: {}", excerpt(&evidence, 500), dump(&reviewed)),
    );

    let wide_direct = breadth::run_width_recorded(9, EVIDENCE, INCUMBENT, 1, "");
    let wide = product_width(controller, scratch, "", "1", "width: 9");
    let wide_report = width_report_of(&wide);
    println!("product k=9 signature:\n{}", signature(&wide_report));
    keep(
        passed,
        "the product honors width 9 and does not enter the pool",
        wide_report == wide_direct
            && positive_width(&wide_report, 9)
            && phase_is(&wide, "propose")
            && !has_pool_report(&wide)
            && text_is(task_run(&wide), "composition", PRESET_COMPOSITION)
            && effect_null(&wide),
        &format!("signature:\n{}\nstate: {}", signature(&wide_report), dump(&wide)),
    );

    let absent = product_width(controller, scratch, "", "0", "width:");
    let absent_report = width_report_of(&absent);
    let detected = breadth::usable_cores();
    println!("product default width signature:\n{}", signature(&absent_report));
    keep(
        passed,
        "a product reply with no width count uses the process core count",
        positive_width(&absent_report, detected)
            && exact_line(&absent_report, &format!("cores={detected}"))
            && phase_is(&absent, "propose")
            && !has_pool_report(&absent)
            && text_is(task_run(&absent), "composition", PRESET_COMPOSITION),
        &format!("signature:\n{}\nstate: {}", signature(&absent_report), dump(&absent)),
    );

    let zero = product_width(controller, scratch, "", "0", "width: 0");
    let zero_report = width_report_of(&zero);
    println!("product k=0 report:\n{zero_report}");
    keep(
        passed,
        "width 0 stays on the width path and does not start the schedule",
        zero_report.contains("not a positive width")
            && zero_report.contains("threads started: no")
            && !zero_report.lines().any(|line| line.starts_with("sessions "))
            && phase_is(&zero, "propose")
            && !has_pool_report(&zero)
            && text_is(task_run(&zero), "composition", PRESET_COMPOSITION),
        &format!("report:\n{zero_report}\nstate: {}", dump(&zero)),
    );

    prove_worktree_apply(controller, scratch, passed);
}

fn positive_width(report: &str, k: usize) -> bool {
    exact_line(report, &format!("k={k}"))
        && exact_line(report, &format!("R={}", k.saturating_mul(4)))
        && exact_line(report, &format!("P={}", k.saturating_mul(3)))
        && exact_line(report, "identity held")
        && !breadth::refused(report)
        && exact_line(report, &format!("n={k}"))
        && exact_line(report, &format!("n_distinct={k}"))
        && label_count(report, "sessions ") == k.saturating_mul(3)
        && label_count(report, "rollouts ") == k.saturating_mul(4)
        && if k < 2 {
            exact_line(report, "mean_line_jaccard=1.0000")
        } else {
            jaccard_between(report)
        }
}

fn full_pool(report: &str, k: usize) -> bool {
    let Some(line) = report.lines().find(|line| line.starts_with("agg1 pool ")) else {
        return false;
    };
    (1..=k).all(|index| {
        line.split_whitespace().any(|token| token == format!("inv{index}"))
            && line.split_whitespace().any(|token| token == format!("dom{index}"))
    })
}

fn label_count(report: &str, prefix: &str) -> usize {
    report
        .lines()
        .find(|line| line.starts_with(prefix))
        .map(|line| line.split_whitespace().skip(1).count())
        .unwrap_or(0)
}

const APPLY_TASK: &str = "count the cedar posts";
const APPLY_BODY: &str = "lift the south brace";
const APPLY_DIGEST: &str = "8f1d81efa2abd1234781b60888d8edfa769d193793372faa3efae07445203e54";
const APPLY_INCUMBENT: &str = "hold the north rail\ncount the posts";

fn prove_worktree_apply(controller: &mut Controller, scratch: &str, passed: &mut Vec<String>) {
    let gitbox = prepare_gitbox(scratch);
    let gitbox_text = gitbox.to_str().unwrap_or_else(|| panic!("git box is not UTF-8")).to_string();
    let landed = product_apply(controller, &gitbox_text);
    let approval = nested_string(&landed, &["state", "approval_root"]).unwrap_or_default();
    let workspace = run_text(&landed, "workspace");
    let note = run_text(&landed, "round_note");
    let ledger_error = run_text(&landed, "edit_ledger_error");
    let kept = run_bool(&landed, "incumbent_kept");
    let composition = run_text(&landed, "composition");
    let file = std::fs::read(gitbox.join("rllm-harness.txt")).unwrap_or_default();
    let file_text = String::from_utf8_lossy(&file);
    println!("worktree approval_root: {approval}");
    println!("worktree workspace: {workspace}");
    println!("worktree round_note: {note}");
    println!("worktree edit_ledger_error: {ledger_error}");
    println!("worktree incumbent_kept: {kept}");
    println!("worktree composition: {composition}");
    println!("worktree harness file: {file_text}");
    keep(
        passed,
        "worktree apply lands on the caller harness file",
        approval.starts_with(r"\\?\")
            && file == APPLY_BODY.as_bytes()
            && !kept
            && composition == APPLY_BODY
            && ledger_error.is_empty()
            && note.contains("kept candidate"),
        &format!(
            "approval: {approval}\nworkspace: {workspace}\nnote: {note}\nerror: {ledger_error}\nfile: {file_text}\nstate: {}",
            dump(&landed)
        ),
    );
}

fn prepare_gitbox(scratch: &str) -> std::path::PathBuf {
    let dir = std::path::Path::new(scratch).join("gitbox");
    std::fs::create_dir_all(&dir).unwrap_or_else(|error| panic!("git box: {error}"));
    git_at(&dir, &["init", "-b", "trunk"]);
    std::fs::write(dir.join("rllm-harness.txt"), APPLY_INCUMBENT.as_bytes()).unwrap_or_else(|error| panic!("harness file: {error}"));
    git_at(&dir, &["-c", "core.autocrlf=false", "add", "--", "rllm-harness.txt"]);
    git_at(
        &dir,
        &["-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "commit", "-m", "incumbent"],
    );
    dir
}

fn git_at(dir: &std::path::Path, args: &[&str]) {
    let output = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "RLLM")
        .env("GIT_AUTHOR_EMAIL", "rllm@localhost")
        .env("GIT_COMMITTER_NAME", "RLLM")
        .env("GIT_COMMITTER_EMAIL", "rllm@localhost")
        .output()
        .unwrap_or_else(|error| panic!("git {}: {error}", args.join(" ")));
    if !output.status.success() {
        panic!(
            "git {} failed\n{}{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn product_apply(controller: &mut Controller, gitbox: &str) -> Value {
    let state = prepared_at(controller, gitbox);
    let started = controller.event(
        Some(&state),
        "refine",
        obj(vec![("task".into(), s(APPLY_TASK))]),
        gitbox,
    );
    if !phase_is(&started, "baseline") {
        panic!("refine did not reach baseline: {}", dump(&started));
    }
    let mut started = started;
    {
        let run = field_mut(field_mut(&mut started, "state"), "task_run");
        put(
            run,
            "response_checks",
            obj(vec![
                ("method".into(), s("sha256")),
                ("expected".into(), s(APPLY_DIGEST)),
            ]),
        );
    }
    let baselined = reply(
        controller,
        gitbox,
        &started,
        text_block("Baseline note without the landed body."),
        "end_turn",
        None,
    );
    if !phase_is(&baselined, "propose") {
        panic!("baseline did not reach propose: {}", dump(&baselined));
    }
    reply(
        controller,
        gitbox,
        &baselined,
        text_block(&format!("candidates: 1\n{APPLY_BODY}")),
        "end_turn",
        None,
    )
}

fn prepared_at(controller: &mut Controller, root: &str) -> Value {
    let resumed = controller.event(None, "resume", obj(vec![]), root);
    let mut state = state_of(&resumed).clone();
    put(&mut state, "profiles", Value::Arr(vec![controlled_profile()]));
    put(&mut state, "agents", Value::Arr(vec![general_agent()]));
    put(&mut state, "selected", n("0"));
    put(&mut state, "agent_selected", n("0"));
    state
}

fn published_ledger(report: &str) -> bool {
    exact_line(report, "sessions inv1 dom1 inv2 dom2 agg1 agg2")
        && exact_line(report, "rollouts base1 base2 inv1 dom1 inv2 dom2 agg1 agg2")
        && exact_line(report, "R=8")
        && exact_line(report, "P=6")
        && exact_line(report, "identity held")
        && !breadth::refused(report)
        && exact_line(report, "n=2")
        && exact_line(report, "n_distinct=2")
        && exact_line(report, "kept_base none")
        && exact_line(report, "agg1 pool inv1 dom1 inv2 dom2")
        && exact_line(report, "agg2 pool inv1 dom1 inv2 dom2")
        && exact_line(report, "probe base1 none")
        && exact_line(report, "probe base2 none")
        && exact_line(report, "probe inv1 1")
        && exact_line(report, "probe dom1 3")
        && exact_line(report, "probe inv2 2")
        && exact_line(report, "probe dom2 4")
        && exact_line(report, "probe agg1 1,2,3,4")
        && exact_line(report, "probe agg2 1,2,3,4")
        && jaccard_between(report)
        && unique_tokens(report, "sessions ")
        && unique_tokens(report, "rollouts ")
}

fn jaccard_between(report: &str) -> bool {
    let Some(line) = report.lines().find(|line| line.starts_with("mean_line_jaccard=")) else {
        return false;
    };
    let value = line.trim_start_matches("mean_line_jaccard=");
    let Some((whole, fraction)) = value.split_once('.') else {
        return false;
    };
    if whole.is_empty() || fraction.len() != 4 || !whole.bytes().all(|byte| byte.is_ascii_digit()) || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let Ok(number) = value.parse::<f64>() else {
        return false;
    };
    number > 0.0 && number < 1.0
}

fn unique_tokens(report: &str, prefix: &str) -> bool {
    let Some(line) = report.lines().find(|line| line.starts_with(prefix)) else {
        return false;
    };
    let mut seen = std::collections::BTreeSet::new();
    line.trim_start_matches(prefix).split_whitespace().all(|token| seen.insert(token))
}

fn kept_base_marks(report: &str, label: &str) -> bool {
    report.lines().any(|line| line.starts_with("kept_base ") && line.split_whitespace().skip(1).any(|token| token == label))
}

fn signature(report: &str) -> String {
    report
        .lines()
        .filter(|line| {
            line.starts_with("sessions ")
                || line.starts_with("rollouts ")
                || line.starts_with("R=")
                || line.starts_with("P=")
                || *line == "identity held"
                || *line == "identity refused"
                || line.starts_with("n=")
                || line.starts_with("n_distinct=")
                || line.starts_with("mean_line_jaccard=")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn exact_line(report: &str, expect: &str) -> bool {
    report.lines().any(|line| line == expect)
}

fn product_width(controller: &mut Controller, scratch: &str, case: &str, cores: &str, marker: &str) -> Value {
    let proposed = propose_ready(controller, scratch);
    if !phase_is(&proposed, "propose") {
        panic!("refine did not reach propose: {}", dump(&proposed));
    }
    let mut proposed = proposed;
    {
        let run = field_mut(field_mut(&mut proposed, "state"), "task_run");
        put(run, "width_case", s(case));
        put(run, "width_cores", n(cores));
        put(run, "composition", s(PRESET_COMPOSITION));
        put(run, "selected_score", s(PRESET_SCORE));
    }
    reply(controller, scratch, &proposed, text_block(marker), "end_turn", None)
}

fn product_text(controller: &mut Controller, scratch: &str, text: &str) -> Value {
    let proposed = propose_ready(controller, scratch);
    if !phase_is(&proposed, "propose") {
        panic!("refine did not reach propose: {}", dump(&proposed));
    }
    reply(controller, scratch, &proposed, text_block(text), "end_turn", None)
}

fn product_fail(controller: &mut Controller, scratch: &str, text: &str) -> Value {
    let proposed = propose_ready(controller, scratch);
    if !phase_is(&proposed, "propose") {
        panic!("refine did not reach propose: {}", dump(&proposed));
    }
    let state = state_of(&proposed).clone();
    let model_ticket = field(&state, "model_expected").clone();
    let reply = controller.send(&obj(vec![
        ("op".into(), s("event")),
        ("state".into(), state),
        ("action".into(), s("network_result")),
        (
            "inputs".into(),
            obj(vec![
                ("purpose".into(), s("model")),
                ("model_ticket".into(), model_ticket),
                ("data".into(), s(&wire_b64(&text_block(text), "end_turn"))),
            ]),
        ),
        ("root".into(), s(scratch)),
    ]));
    if let Some(value) = reply.get("value") {
        return value.clone();
    }
    if reply.get("error").is_some() {
        return reply;
    }
    panic!("candidates over the pool limit returned neither a value nor an error: {}", dump(&reply));
}

fn product_dialog(controller: &mut Controller, scratch: &str) -> Value {
    let mut step = propose_ready(controller, scratch);
    if !phase_is(&step, "propose") {
        panic!("refine did not reach propose: {}", dump(&step));
    }
    step = reply(controller, scratch, &step, text_block("Propose a clearer instruction for this task."), "end_turn", None);
    if !phase_is(&step, "probe") {
        panic!("ordinary proposal did not reach probe: {}", dump(&step));
    }
    step = reply(controller, scratch, &step, text_block("Probe note for this task."), "end_turn", None);
    if !phase_is(&step, "compose") {
        panic!("ordinary probe did not reach compose: {}", dump(&step));
    }
    reply(controller, scratch, &step, text_block("Compose a clearer instruction for this task."), "end_turn", None)
}

fn propose_ready(controller: &mut Controller, scratch: &str) -> Value {
    let state = prepared(controller, scratch);
    let started = controller.event(
        Some(&state),
        "refine",
        obj(vec![("task".into(), s(EVIDENCE))]),
        scratch,
    );
    reply(controller, scratch, &started, text_block("Baseline note for the shared evidence task."), "end_turn", None)
}

fn prepared(controller: &mut Controller, scratch: &str) -> Value {
    let resumed = controller.event(None, "resume", obj(vec![]), scratch);
    let mut state = state_of(&resumed).clone();
    put(&mut state, "profiles", Value::Arr(vec![controlled_profile()]));
    put(&mut state, "agents", Value::Arr(vec![general_agent()]));
    put(&mut state, "selected", n("0"));
    put(&mut state, "agent_selected", n("0"));
    state
}

fn start_controller(root: &str) -> Controller {
    #[cfg(windows)]
    {
        let exe = std::path::Path::new(root).join("output/headless/RLLM.exe");
        if exe.is_file() {
            return Controller::spawn_at(&exe, root);
        }
    }
    Controller::spawn(root)
}

fn general_agent() -> Value {
    obj(vec![
        ("name".into(), s("General")),
        ("builtin_id".into(), s("general")),
        ("model".into(), s("primary")),
        ("instructions".into(), s(INCUMBENT)),
        ("tools".into(), s("service,read")),
    ])
}

fn controlled_profile() -> Value {
    obj(vec![
        ("name".into(), s("Controlled")),
        ("endpoint".into(), s("http://provider.test/v1/messages?private=ENDPOINT_SECRET")),
        ("key".into(), s("PROFILE_SECRET")),
        ("protocol".into(), s("messages")),
        ("model".into(), s("controlled")),
        ("plain".into(), b(true)),
        ("stream".into(), b(false)),
        ("hosted_search".into(), s("messages_search")),
        ("tool_format".into(), s("structured")),
    ])
}

fn b(flag: bool) -> Value {
    Value::Bool(flag)
}

fn text_block(text: &str) -> Value {
    Value::Arr(vec![obj(vec![("type".into(), s("text")), ("text".into(), s(text))])])
}

fn wire_b64(blocks: &Value, stop: &str) -> String {
    let body = obj(vec![
        ("role".into(), s("assistant")),
        ("content".into(), blocks.clone()),
        ("stop_reason".into(), s(stop)),
        ("private_envelope".into(), s("ENVELOPE_SECRET")),
    ])
    .to_string();
    let raw = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    b64_encode(raw.as_bytes())
}

fn reply(controller: &mut Controller, scratch: &str, data: &Value, blocks: Value, stop: &str, ticket: Option<&Value>) -> Value {
    let state = state_of(data).clone();
    let model_ticket = ticket.cloned().unwrap_or_else(|| field(&state, "model_expected").clone());
    let mut inputs = vec![
        ("purpose".into(), s("model")),
        ("model_ticket".into(), model_ticket),
        ("data".into(), s(&wire_b64(&blocks, stop))),
    ];
    if let Some(effect) = data.get("effect") {
        if truthy(effect) {
            for key in ["child_ticket", "child_owner"] {
                if let Some(value) = effect.get(key) {
                    inputs.push((key.into(), value.clone()));
                }
            }
        }
    }
    controller.event(Some(&state), "network_result", obj(inputs), scratch)
}

fn keep(passed: &mut Vec<String>, name: &str, ok: bool, detail: &str) {
    if !ok {
        panic!("{name}\n{detail}");
    }
    passed.push(name.to_string());
    println!("{name}");
}

fn state_of(value: &Value) -> &Value {
    value.get("state").unwrap_or_else(|| panic!("event returned no state: {}", dump(value)))
}

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    value.get(key).unwrap_or_else(|| panic!("missing {key}"))
}

fn field_mut<'a>(value: &'a mut Value, key: &str) -> &'a mut Value {
    let Value::Obj(fields) = value else {
        panic!("expected object");
    };
    if let Some(index) = fields.iter().position(|(name, _)| name == key) {
        return &mut fields[index].1;
    }
    fields.push((key.to_string(), Value::Null));
    &mut fields.last_mut().unwrap().1
}

fn put(value: &mut Value, key: &str, next: Value) {
    *field_mut(value, key) = next;
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Num(text) => text.parse::<f64>().map(|number| number != 0.0).unwrap_or(true),
        Value::Str(text) => !text.is_empty(),
        Value::Arr(items) => !items.is_empty(),
        Value::Obj(fields) => !fields.is_empty(),
    }
}

fn text_is(value: &Value, key: &str, expect: &str) -> bool {
    matches!(value.get(key), Some(Value::Str(text)) if text == expect)
}

fn task_run(data: &Value) -> &Value {
    data.get("state").and_then(|state| state.get("task_run")).unwrap_or(&Value::Null)
}

fn phase_is(data: &Value, expect: &str) -> bool {
    matches!(task_run(data).get("phase"), Some(Value::Str(text)) if text == expect)
}

fn dialog_is(data: &Value, expect: &str) -> bool {
    matches!(data.get("state").and_then(|state| state.get("dialog")), Some(Value::Str(text)) if text == expect)
}

fn effect_null(data: &Value) -> bool {
    matches!(data.get("effect"), Some(Value::Null))
}

fn has_pool_report(data: &Value) -> bool {
    match task_run(data).get("candidate_pool_report") {
        None | Some(Value::Null) => false,
        Some(Value::Str(text)) => !text.is_empty(),
        Some(_) => true,
    }
}

fn width_report_of(data: &Value) -> String {
    nested_string(data, &["state", "task_run", "width_report"]).or_else(|| nested_string(data, &["state", "refinement_pending", "width_report"])).unwrap_or_default()
}

fn pending_text(data: &Value, key: &str) -> String {
    nested_string(data, &["state", "refinement_pending", key]).unwrap_or_default()
}

fn run_text(data: &Value, key: &str) -> String {
    let run = active_run(data);
    match run.and_then(|run| run.get(key)) {
        Some(Value::Str(text)) => text.clone(),
        _ => String::new(),
    }
}

fn run_bool(data: &Value, key: &str) -> bool {
    matches!(active_run(data).and_then(|run| run.get(key)), Some(Value::Bool(true)))
}

fn active_run(data: &Value) -> Option<&Value> {
    let state = data.get("state")?;
    match state.get("task_run") {
        Some(Value::Obj(_)) => state.get("task_run"),
        _ => state.get("refinement_pending"),
    }
}

fn pending_bool(data: &Value, key: &str) -> bool {
    matches!(
        data.get("state").and_then(|state| state.get("refinement_pending")).and_then(|run| run.get(key)),
        Some(Value::Bool(true))
    )
}

fn nested_string(value: &Value, keys: &[&str]) -> Option<String> {
    let mut current = value;
    for key in keys {
        current = current.get(key)?;
    }
    match current {
        Value::Str(text) => Some(text.clone()),
        _ => None,
    }
}

fn catalog_names(value: &Value) -> Vec<String> {
    let Some(Value::Arr(items)) = value.get("catalog") else {
        panic!("catalog tool returned no catalog: {}", dump(value));
    };
    items.iter().map(|item| item.str_().to_string()).collect()
}

fn dump(value: &Value) -> String {
    excerpt(&value.to_string(), 1800)
}

fn excerpt(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}
