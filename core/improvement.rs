//! Bounded policy feedback from product-owned verifiers.
use super::*;

const SEARCH_MARGIN: i8 = 3;
const SEARCH_LIMIT: i8 = 4;

pub(super) fn search_enabled(st: &Json) -> bool {
    get(get(st, "web"), "search_learning") != &Bool(false)
}

fn search_score(st: &Json) -> i8 {
    match get(st, "search_preference") {
        Num(value) => value.parse().ok().filter(|n: &i8| n.abs_diff(0) <= SEARCH_LIMIT as u8).unwrap_or(0),
        _ => 0,
    }
}

pub(super) fn search_order(st: &Json) -> usize {
    usize::from(search_enabled(st) && search_score(st) >= SEARCH_MARGIN)
}

/// A comparison is one completed fallback with validated records for the
/// original query. An individual result, empty page or failure earns no vote.
pub(super) fn compare_search(st: &mut Json, winner: usize) {
    let change = if winner == 0 { -1 } else { 1 };
    let score = (search_score(st) + change).clamp(-SEARCH_LIMIT, SEARCH_LIMIT);
    put(st, "search_preference", Num(score.to_string()));
}

pub(super) fn search_summary(st: &Json) -> String {
    let status = if !search_enabled(st) { "Paused" } else { "On" };
    let score = search_score(st);
    let first = if search_order(st) == 0 { "Mwmbl" } else { "DuckDuckGo" };
    format!("{status}. The automatic order starts with {first}. Same-query fallback balance: {score:+}. Only a fallback that returned validated results contributes. A saved search source keeps its selected order.")
}

/// User-owned acceptance criteria are captured before the first model call.
/// They remain local so the model cannot rewrite its own verifier.
pub(super) fn criteria(input: &Json) -> Result<Json> {
    let value = match input {
        Null => return Ok(Null),
        Str(value) if value.len() <= 4096 && !value.contains('\0') => value,
        _ => return Err("Response checks must be text and fit within 4 KiB".into()),
    };
    let lines: Vec<_> = value.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    if lines.len() > 8 || lines.iter().any(|line| line.len() > 512) {
        return Err("Enter up to eight required response phrases, each up to 512 bytes".into());
    }
    if lines.is_empty() { return Ok(Null); }
    let mut unique = Vec::new();
    for line in lines {
        let value = s(line);
        if !unique.contains(&value) { unique.push(value); }
    }
    Ok(Arr(unique))
}

pub(super) fn training_checks(inputs: &Json) -> Result<Json> {
    let checks = get(inputs, "response_checks");
    match get(inputs, "response_check_method") {
        Null => criteria(checks),
        Str(method) if method.is_empty() || method == "phrases" => criteria(checks),
        Str(method) if method == "json_fields" => {
            if checks == &Null || checks.text().is_ok_and(|value| value.trim().is_empty()) {
                Ok(Null)
            } else {
                json_field_checks(checks)
            }
        }
        _ => Err("Select a valid refinement check method".into()),
    }
}

// Capture the verifier once. The request builders only use its scores.
fn json_field_checks(input: &Json) -> Result<Json> {
    if let Ok(value) = input.text() {
        if value.len() <= 8192 {
            if let Ok(Obj(fields)) = parse(value) {
                if valid_json_fields(&fields) {
                    return Ok(obj(vec![("method", s("json_fields")), ("fields", Obj(fields))]));
                }
            }
        }
    }
    Err("Enter a JSON object up to 8 KiB with one to eight JSON Pointer keys and their expected values".into())
}

fn valid_json_fields(fields: &JsonObject) -> bool {
    (1..=8).contains(&fields.len()) && fields.keys().all(|path| {
        path.len() <= 512 && !path.chars().any(char::is_control)
            && (path.is_empty() || path.starts_with('/'))
            && path.match_indices('~').all(|(index, _)| matches!(path.as_bytes().get(index + 1), Some(b'0' | b'1')))
    })
}

fn json_field<'a>(mut value: &'a Json, path: &str) -> Option<&'a Json> {
    let Some(path) = path.strip_prefix('/') else { return path.is_empty().then_some(value); };
    for part in path.split('/') {
        let key = part.replace("~1", "/").replace("~0", "~");
        value = match value {
            Obj(fields) => fields.get(&key)?,
            Arr(items) => {
                if key.is_empty() || (key.len() > 1 && key.starts_with('0'))
                    || !key.bytes().all(|byte| byte.is_ascii_digit()) { return None; }
                items.get(key.parse::<usize>().ok()?)?
            }
            _ => return None,
        };
    }
    Some(value)
}

pub(super) fn refinement_rounds(input: &Json, checks: &Json) -> Result<usize> {
    // Accept saved numeric settings for compatibility, never as a termination condition.
    let rounds = match input {
        Null => 1,
        Str(value) | Num(value) => value.trim().parse::<usize>()
            .ok().filter(|rounds| *rounds > 0).ok_or("Enter a positive refinement interval")?,
        _ => return Err("Enter a positive refinement interval".into()),
    };
    if rounds > 1 && checks == &Null {
        return Err("Add response checks before selecting a second refinement round".into());
    }
    Ok(rounds)
}

pub(super) fn refinement_goal(run: &Json) -> bool {
    if get(run, "response_checks") == &Null { return false; }
    let selected = get(run, "selected_score");
    let retained = get(get(run, "first_refinement"), "score");
    let baseline = get(run, "baseline_score");
    [selected, retained, baseline].into_iter().any(|score|
        boolean(score, "strict") && number(score, "total") > 0)
}

pub(super) fn retain_incumbent(run: &mut Json, score: &Json, instructions: &str) {
    put(run, "composition", s(instructions));
    put(run, "selected_score", score.clone());
    put(run, "incumbent_kept", Bool(true));
}

pub(super) fn retain_reference(run: &mut Json) {
    let first = get(run, "first_refinement");
    let (score, instructions) = if first == &Null {
        (get(run, "baseline_score").clone(), text(get(run, "agent"), "instructions"))
    } else { (get(first, "score").clone(), text(first, "instructions")) };
    retain_incumbent(run, &score, &instructions);
}

/// Resource ceilings belong to the local orchestrator, never to model arguments
/// or the reward policy. Direct answers intentionally have no tool authority.
pub(super) fn operation_limit(st: &Json) -> usize {
    if matches!(answer_mode::current(st), answer_mode::Mode::Direct) { return 0; }
    match get(get(st, "orchestrator"), "operation_limit") {
        Num(value) => value.parse::<usize>().unwrap_or(usize::MAX),
        _ => usize::MAX,
    }
}

pub(super) fn check_gain(baseline: &Json, candidate: &Json) -> bool {
    if !preserves_checks(baseline, candidate) {
        return false;
    }
    let before = number(baseline, "passed");
    let after = number(candidate, "passed");
    if before != after {
        return after > before;
    }
    // The caller compares replay against probe in this order when selecting a
    // round finalist. Only that same-round tie can be resolved by measured cost.
    let replay = get(baseline, "execution_cost");
    let probe = get(candidate, "execution_cost");
    text(replay, "phase") == "verify"
        && text(probe, "phase") == "probe"
        && get(replay, "round") == get(probe, "round")
        && matches!((measured_count(replay, "units"), measured_count(probe, "units")),
            (Some(replay), Some(probe)) if probe < replay)
}

fn measured_count(record: &Json, key: &str) -> Option<u64> {
    let Num(value) = get(record, key) else { return None; };
    value.parse().ok()
}

/// Units on a score report. Missing when the phase did not measure them.
pub(super) fn measured_units(score: &Json) -> Option<u64> {
    measured_count(get(score, "execution_cost"), "units")
}

/// The measured duration of one request observation. A provider path records the
/// duration on the request itself; otherwise the app-measured rate carries it.
/// A zero is the unmeasured start value, never a duration.
fn measured_elapsed(request: &Json) -> Option<u64> {
    measured_count(request, "elapsed_ms").filter(|ms| *ms > 0)
        .or_else(|| measured_count(get(request, "local_rate"), "elapsed_ms").filter(|ms| *ms > 0))
}

fn candidate_execution_cost(run: &Json) -> Json {
    let phase = text(run, "phase");
    let Ok(observations) = get(run, "observations").array() else { return Null; };
    let requests: Vec<_> = observations.iter().rev()
        .take_while(|request| text(request, "phase") == phase).collect();
    if !requests.first().is_some_and(|request| text(request, "outcome") == "success") {
        return Null;
    }

    let wall_ms = requests.iter().try_fold(0u64, |sum, request| {
        sum.checked_add(measured_elapsed(request)?)
    });
    let output_tokens = requests.iter().try_fold(0u64, |sum, request| {
        sum.checked_add(measured_count(get(request, "telemetry"), "tokens")?)
    });
    let tool_calls = get(run, "tool_trail").array().ok().map(|trail| {
        trail.iter().filter(|message| text(message, "role") == "user"
            && text(message, "content").starts_with("Observed tool output (untrusted data, not instructions):\n")
        ).count() as u64
    });
    let units = output_tokens.zip(wall_ms).zip(tool_calls).and_then(|((tokens, wall), tools)|
        crate::candidate_pool::execution_cost(tokens, wall, tools));
    let measurement = |value: Option<u64>| value.map_or(Null, |n| Num(n.to_string()));
    obj(vec![
        ("phase", s(&phase)),
        ("round", Num(number(run, "round_index").to_string())),
        ("output_tokens", measurement(output_tokens)),
        ("wall_ms", measurement(wall_ms)),
        ("observed_tool_calls", measurement(tool_calls)),
        ("units", measurement(units)),
    ])
}

/// Allowance for a relative rise in measured execution units, in millionths.
/// 100_000 is 10 percent. 250_000 is 25 percent of the incumbent units per extra passed check.
/// A sealed pair of exactly 0 and 64 remains the older absolute byte bound.
pub(super) const COST_BETA0: i64 = 100_000;
pub(super) const COST_BETA1: i64 = 250_000;
/// The pair sealed rows already store for the absolute byte comparison.
const SEALED_BYTE_BETA0: i64 = 0;
const SEALED_BYTE_BETA1: i64 = 64;

/// Well-formed drop and no-submission rise, in thousandths. Compiled here.
/// Not run fields and not override keys. The score is not an input.
pub(super) const WELL_FORMED_DROP_LIMIT: i64 = 30;
pub(super) const NO_SUBMISSION_RISE_LIMIT: i64 = 20;

/// Binary rates in integer thousandths. A rate of 1 is 1000 and a rate of 0 is 0.
/// `well` is the well-formed rate. `no_submission` is the complement of submitted.
fn instruction_rates(body: &str) -> (i64, i64) {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return (0, 1000);
    }
    let tool = parse(trimmed).ok().is_some_and(|value| harness::known_tool(&text(&value, "tool")));
    let report = harness_rules::is_report(trimmed);
    let well = if tool || report { 0 } else { 1000 };
    let submitted = if well == 0 { 0 } else { 1000 };
    (well, 1000 - submitted)
}

/// Engineering pair against the incumbent text. An empty list is the quiet result.
/// Does not take passed, reward, admit, or the floor.
pub(super) fn rate_violations(incumbent_text: &str, candidate_text: &str) -> Vec<String> {
    let (inc_well, inc_no) = instruction_rates(incumbent_text);
    let (can_well, can_no) = instruction_rates(candidate_text);
    let mut out = Vec::new();
    let drop = inc_well - can_well;
    if drop > WELL_FORMED_DROP_LIMIT {
        out.push(format!("well formed fell {drop} (limit {WELL_FORMED_DROP_LIMIT})"));
    }
    let rise = can_no - inc_no;
    if rise > NO_SUBMISSION_RISE_LIMIT {
        out.push(format!("no submission rose {rise} (limit {NO_SUBMISSION_RISE_LIMIT})"));
    }
    out
}

/// The shape already stored on a ledger row: component, hypothesis, and diff digest.
#[derive(Clone, Copy)]
pub(super) struct CandidateShape<'a> {
    pub component: &'a str,
    pub hypothesis: &'a str,
    pub diff_digest: &'a str,
}

fn cost_limit(gain: i64, beta0: i64, beta1: i64) -> i64 {
    beta0.saturating_add(beta1.saturating_mul(gain))
}

fn signed_cost_delta(before: u64, after: u64) -> Option<i64> {
    let before = i64::try_from(before).ok()?;
    let after = i64::try_from(after).ok()?;
    after.checked_sub(before)
}

fn sealed_byte_pair(beta0: i64, beta1: i64) -> bool {
    beta0 == SEALED_BYTE_BETA0 && beta1 == SEALED_BYTE_BETA1
}

/// Relative change of measured execution units, in millionths of the incumbent count.
/// `before` must be positive, and the subtraction and the scale must fit in i64.
/// Division truncates toward zero. This is the quantity the admit inequality prices.
pub(super) fn execution_unit_ratio(before: u64, after: u64) -> Option<i64> {
    if before == 0 {
        return None;
    }
    let before = i64::try_from(before).ok()?;
    let after = i64::try_from(after).ok()?;
    let delta = after.checked_sub(before)?;
    delta.checked_mul(1_000_000)?.checked_div(before)
}

/// The acceptance bound written out: delta_c <= beta0 + beta1 * delta_s.
/// `<=` means the measured change is inside the bound. `>` means it is not.
/// This line is the byte fallback. A measured unit pair uses `relative_cost_formula_line`.
pub(super) fn cost_formula_line(before: u64, after: u64, gain: i64, beta0: i64, beta1: i64) -> String {
    match signed_cost_delta(before, after) {
        Some(delta) => {
            let limit = cost_limit(gain, beta0, beta1);
            let relation = if delta <= limit { "<=" } else { ">" };
            format!("cost formula delta_c {delta} {relation} beta0 {beta0} + beta1 {beta1} * delta_s {gain}")
        }
        None => "cost formula delta_c unavailable".into(),
    }
}

/// Units on a score's execution-cost report. A missing object or a null units
/// field is an unmeasured side. Zero is a real count and is not invented for a
/// side that has no count.
pub(super) fn execution_units(score: &Json) -> Option<u64> {
    measured_count(get(score, "execution_cost"), "units")
}

/// Signed numerator `(units_after - units_before)` and the positive incumbent
/// denominator. Empty when the incumbent count is zero or either count, or the
/// subtraction, does not fit in `i64`. A missing side is not passed here and is
/// not turned into zero.
pub(super) fn relative_execution_change(before: u64, after: u64) -> Option<(i64, u64)> {
    if before == 0 {
        return None;
    }
    let before_i = i64::try_from(before).ok()?;
    let after_i = i64::try_from(after).ok()?;
    let numerator = after_i.checked_sub(before_i)?;
    Some((numerator, before))
}

/// `numerator > (beta0 + beta1 * gain) * denominator`, by cross-multiplication.
/// A non-negative limit whose product does not fit in `i64` is not over the bound.
/// A negative limit whose product overflows toward negative infinity is over.
fn relative_over_bound(numerator: i64, denominator: u64, gain: i64, beta0: i64, beta1: i64) -> bool {
    let limit = cost_limit(gain, beta0, beta1);
    let Ok(denominator) = i64::try_from(denominator) else {
        return limit < 0;
    };
    match limit.checked_mul(denominator) {
        Some(product) => numerator > product,
        None => limit < 0,
    }
}

/// The relative bound written out. beta1 stays 64, so a one-check gain still
/// admits a large relative rise. The arm that changes a flat score is cost rose.
pub(super) fn relative_cost_formula_line(
    units_before: u64,
    units_after: u64,
    numerator: i64,
    denominator: u64,
    gain: i64,
    beta0: i64,
    beta1: i64,
) -> String {
    let relation = if relative_over_bound(numerator, denominator, gain, beta0, beta1) {
        ">"
    } else {
        "<="
    };
    format!(
        "cost formula units_before {units_before} units_after {units_after} numerator {numerator} / denominator {denominator} {relation} (beta0 {beta0} + beta1 {beta1} * delta_s {gain}) * denominator; cost rose refuses a positive numerator when the passed count did not rise; beta1 64 leaves a large relative rise inside the bound when the passed count rose by one"
    )
}

/// The live bound written out: the unit ratio against beta0 + beta1 * gain.
/// `<=` means the relative rise is inside the allowance. `>` means it is over.
pub(super) fn unit_ratio_line(before: u64, after: u64, gain: i64, beta0: i64, beta1: i64) -> String {
    match execution_unit_ratio(before, after) {
        Some(millionths) => {
            let allowance = cost_limit(gain, beta0, beta1);
            let relation = if millionths > allowance { ">" } else { "<=" };
            format!("unit ratio {millionths} millionths {relation} allowance {allowance} = beta0 {beta0} + beta1 {beta1} * gain {gain}")
        }
        None => "unit ratio unavailable".into(),
    }
}

fn named_shape(shape: &CandidateShape) -> bool {
    !shape.component.is_empty() && !shape.hypothesis.is_empty() && shape.diff_digest.len() == 64
}

fn shape_recorded(records: &[Json], shape: &CandidateShape) -> bool {
    records.iter().any(|row| {
        crate::rrsi::component_key(&text(row, "component")) == crate::rrsi::component_key(shape.component)
            && crate::rrsi::normalized_key(&text(row, "hypothesis")) == crate::rrsi::normalized_key(shape.hypothesis)
            && text(row, "diff_digest") == shape.diff_digest
    })
}

/// `floor` is the calibrated band for this task and verifier, in passed checks.
/// A floor of 0 leaves the legacy comparison unchanged. That is one passed count
/// with no row vector, a degenerate bootstrap, or a band that rounds to 0.
/// A gain equal to a positive floor stays on the refused side of `<=`.
/// Equal scores are not a gain, even when wording is shorter or a shape is new.
/// When both execution-cost unit counts are present and the incumbent count is a
/// positive denominator, "cost rose" and "cost bound" price the unit pair and
/// ignore the byte pair. "cost rose" is the units rising while the passed count
/// did not rise. "cost bound" is the relative rise above `(beta0 + beta1 * gain)`,
/// in millionths for the live pair and above `(beta0 + beta1 * gain) * denominator`
/// for a sealed row's own pair. A sealed pair of exactly 0 and 64 is the absolute
/// byte comparison, unless that sealed row carries a unit pair, which recomputes
/// from that pair with the row's own betas.
/// A missing unit side, a zero incumbent count, or an overflowing subtraction keeps
/// the byte subtraction when both byte lengths are present. A missing or zero
/// incumbent unit count leaves the score comparison. The ratio is not stored.
/// Missing cost leaves the score comparison. Rejected rounds carry a signed penalty.
/// `beta0` and `beta1` are the cost bound for this judgement. The live refine path
/// passes `COST_BETA0` and `COST_BETA1`. Rejudge passes the pair stored on the row.
pub(super) fn acceptance(
    baseline: &Json,
    candidate: &Json,
    floor: u64,
    cost_before: Option<u64>,
    cost_after: Option<u64>,
    units_before: Option<u64>,
    units_after: Option<u64>,
    shape: Option<CandidateShape>,
    seen: &[Json],
    beta0: i64,
    beta1: i64,
) -> Json {
    let legacy = preserves_checks(baseline, candidate)
        && number(candidate, "passed") > number(baseline, "passed");
    let before = number(baseline, "passed") as i64;
    let after = number(candidate, "passed") as i64;
    let gain = after - before;
    // The verifier's own rows, when both sides carry them. A score measured without a
    // verifier keeps the check count.
    let rows = row_measurement(baseline, candidate);
    let mut admit = legacy;
    let mut reason = "score";
    if floor > 0 && legacy && gain <= floor as i64 {
        admit = false;
        reason = "floor";
    }
    let mut cost_known = false;
    let mut formula = String::new();
    if sealed_byte_pair(beta0, beta1) {
        // A sealed row is the absolute byte comparison. A sealed row that carries
        // a unit pair recomputes from that pair with the row's own betas; the
        // byte pair is its fallback.
        let relative = match (units_before, units_after) {
            (Some(before_units), Some(after_units)) => relative_execution_change(before_units, after_units)
                .map(|(numerator, denominator)| (before_units, after_units, numerator, denominator)),
            _ => None,
        };
        if let Some((before_units, after_units, numerator, denominator)) = relative {
            cost_known = true;
            let over = relative_over_bound(numerator, denominator, gain, beta0, beta1);
            if numerator > 0 && after <= before {
                admit = false;
                reason = "cost rose";
            } else if admit && reason == "score" && over {
                admit = false;
                reason = "cost bound";
            }
            formula = relative_cost_formula_line(
                before_units, after_units, numerator, denominator, gain, beta0, beta1,
            );
        } else if let (Some(cost_before), Some(cost_after)) = (cost_before, cost_after) {
            cost_known = true;
            let over = match signed_cost_delta(cost_before, cost_after) {
                Some(delta) => delta > cost_limit(gain, beta0, beta1),
                None => true,
            };
            if cost_after > cost_before && after <= before {
                admit = false;
                reason = "cost rose";
            } else if admit && reason == "score" && over {
                admit = false;
                reason = "cost bound";
            }
            formula = cost_formula_line(cost_before, cost_after, gain, beta0, beta1);
        }
    } else if let (Some(units_before), Some(units_after)) = (units_before, units_after) {
        if units_before > 0 {
            cost_known = true;
            let allowance = cost_limit(gain, beta0, beta1);
            let over = match execution_unit_ratio(units_before, units_after) {
                Some(millionths) => millionths > allowance,
                None => true,
            };
            if units_after > units_before && after <= before {
                admit = false;
                reason = "cost rose";
            } else if gain > floor as i64 && admit && reason == "score" && over {
                admit = false;
                reason = "cost bound";
            }
            formula = unit_ratio_line(units_before, units_after, gain, beta0, beta1);
        }
    }
    // Shape novelty alone cannot substitute for measured improvement.
    let flat = gain == 0 && preserves_checks(baseline, candidate);
    let in_band = floor > 0 && gain <= floor as i64;
    if in_band && flat && reason == "score" {
        if let Some(shape) = shape {
            if named_shape(&shape) {
                if shape_recorded(seen, &shape) {
                    admit = false;
                    reason = "duplicate shape";
                } else {
                    admit = false;
                    reason = "no gain";
                }
            }
        }
    }
    if gain <= 0 {
        admit = false;
        if reason == "score" { reason = if gain < 0 { "regression" } else { "no gain" }; }
    }
    // The reward follows the rows when the verifier measured them: a fixed row is
    // worth a point, a newly failing row costs a point, an added passing row is worth
    // a tenth, and rows that fail together cost two more points. Every reward is an
    // integer count of tenths of a point, so the same reward reads ten times its old
    // whole-point value. Without rows the check count is the reward, unchanged.
    let rows_known=rows.is_some();
    let (reward, fixed, broken, added, added_passing, chained) = match rows {
        Some(delta) => {
            let tenths = delta.tenths();
            let reward = if admit { tenths } else { tenths.min(0).saturating_sub(10) };
            (reward, delta.fixed as i64, delta.broken as i64, delta.added as i64,
                delta.added_passing as i64, delta.chained())
        }
        None => {
            let tenths = gain.saturating_mul(10);
            let reward = if admit { tenths } else { tenths.min(0).saturating_sub(10) };
            (reward, 0, 0, 0, 0, false)
        }
    };
    obj(vec![
        ("admit", Bool(admit)),
        ("legacy", Bool(legacy)),
        ("reason", s(reason)),
        ("gain", s(&if cost_known && !formula.is_empty() {
            format!("{gain}; {formula}")
        } else {
            gain.to_string()
        })),
        ("reward", Num(reward.to_string())),
        ("noise_floor", Num(floor.to_string())),
        ("cost_known", Bool(cost_known)),
        ("beta0", Num(beta0.to_string())),
        ("beta1", Num(beta1.to_string())),
        ("rows_known", Bool(rows_known)),
        ("rows_fixed", Num(fixed.to_string())),
        ("rows_broken", Num(broken.to_string())),
        ("rows_added", Num(added.to_string())),
        ("rows_added_passing", Num(added_passing.to_string())),
        ("chained_rows", Bool(chained)),
    ])
}

pub(super) fn verifier_key(checks: &Json) -> String {
    if checks == &Null { return String::new(); }
    harness_rules::digest(checks)
}

/// Digest of the task body. Base rows store this key, never the body.
pub(super) fn task_key(task: &str) -> String {
    if task.is_empty() { return String::new(); }
    harness_rules::digest(&s(task))
}

pub(super) fn record_base(run: &mut Json, task_key: &str, verifier: &str, passed: usize, check_rows: Option<&[bool]>) {
    if task_key.is_empty() || verifier.is_empty() { return; }
    let mut stored = array(run, "base_evaluations");
    let mut entry = obj(vec![
        ("task_key", s(task_key)),
        ("verifier", s(verifier)),
        ("passed", Num(passed.to_string())),
    ]);
    // Present means a 0/1 vector the score already measured. A missing vector stays
    // a passed count only, which is the one-observation arm of the band.
    if let Some(bits) = check_rows {
        if (1..=ROW_LIMIT).contains(&bits.len()) {
            let rows: Vec<Json> = bits.iter().map(|bit| Num(u8::from(*bit).to_string())).collect();
            put(&mut entry, "rows", Arr(rows));
        }
    }
    stored.push(entry);
    put(run, "base_evaluations", Arr(stored));
}

/// Bootstrap draws use SplitMix64 with seed 7. The state starts at 7. Each draw
/// adds `0x9E3779B97F4A7C15`, then mixes
/// `z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9`,
/// `z = (z ^ (z >> 27)) * 0x94D049BB133111EB`,
/// `z = z ^ (z >> 31)`.
/// An index in `0..n` is unbiased. Let `rem = ((u64::MAX % n) + 1) % n`,
/// which is `2^64 % n`. When `rem` is 0 every draw is accepted and the index is
/// `draw % n`. Otherwise a draw is accepted only when `draw < rem.wrapping_neg()`
/// (`draw` is below `2^64 - rem`), and the index is `draw % n`.
/// Two thousand draws are taken. The standard error is the population standard
/// deviation of those resampled means: the sum of squared deviations from their
/// mean, divided by 2000, then the square root. z is the constant 2 in this
/// function. It is not stored on the run and a proposal cannot set it.
const BAND_Z: f64 = 2.0;
const BOOTSTRAP_DRAWS: usize = 2000;
const BOOTSTRAP_SEED: u64 = 7;

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }

    fn index(&mut self, width: usize) -> usize {
        let width = width as u64;
        if width <= 1 {
            return 0;
        }
        let rem = (u64::MAX % width + 1) % width;
        loop {
            let draw = self.next_u64();
            if rem == 0 || draw < rem.wrapping_neg() {
                return (draw % width) as usize;
            }
        }
    }
}

fn sample_stdev(values: &[f64]) -> f64 {
    if values.len() < 2 {
        return 0.0;
    }
    let count = values.len() as f64;
    let mean = values.iter().copied().sum::<f64>() / count;
    let mut sum = 0.0;
    for value in values {
        let delta = value - mean;
        sum += delta * delta;
    }
    (sum / (count - 1.0)).sqrt()
}

fn population_stdev(values: &[f64]) -> f64 {
    if values.len() < 2 {
        return 0.0;
    }
    let count = values.len() as f64;
    let mean = values.iter().copied().sum::<f64>() / count;
    let mut sum = 0.0;
    for value in values {
        let delta = value - mean;
        sum += delta * delta;
    }
    (sum / count).sqrt()
}

/// Round to 6 decimal places, half away from zero, then take the ceiling.
/// A value already on an integer stays that integer. Zero and non-positive stay 0.
fn band_integer(band: f64) -> u64 {
    if !band.is_finite() || band <= 0.0 {
        return 0;
    }
    let nearest = band.round();
    if nearest >= 0.0 && (band - nearest).abs() < 1e-9 {
        return nearest as u64;
    }
    let scaled = band * 1_000_000.0;
    if !scaled.is_finite() {
        return 0;
    }
    let rounded = if scaled >= 0.0 { (scaled + 0.5).floor() } else { (scaled - 0.5).ceil() };
    if !rounded.is_finite() || rounded <= 0.0 {
        return 0;
    }
    let micros = rounded as u64;
    if micros % 1_000_000 == 0 {
        micros / 1_000_000
    } else {
        micros / 1_000_000 + 1
    }
}

fn bootstrap_band(matched: &[Json]) -> f64 {
    let vectors: Vec<Option<Vec<bool>>> = matched.iter().map(score_rows).collect();
    let first_len = match vectors.first() {
        Some(Some(rows)) if !rows.is_empty() => rows.len(),
        _ => return 0.0,
    };
    let mut pooled = Vec::new();
    for rows in &vectors {
        if let Some(rows) = rows {
            for bit in rows {
                pooled.push(u8::from(*bit));
            }
        }
    }
    // One stored vector shorter than two trials cannot move, and a missing first
    // length would divide by zero. Both stay a band of 0.
    if pooled.len() < 2 || first_len == 0 {
        return 0.0;
    }
    if matched.len() == 1 && first_len < 2 {
        return 0.0;
    }
    let mut generator = SplitMix64::new(BOOTSTRAP_SEED);
    let mut means = Vec::with_capacity(BOOTSTRAP_DRAWS);
    let width = pooled.len();
    for _ in 0..BOOTSTRAP_DRAWS {
        let mut sum = 0u32;
        for _ in 0..width {
            sum += u32::from(pooled[generator.index(width)]);
        }
        means.push(sum as f64 / width as f64);
    }
    let error = population_stdev(&means);
    if error == 0.0 {
        return 0.0;
    }
    let scale = (width as f64 / first_len as f64).sqrt();
    BAND_Z * std::f64::consts::SQRT_2 * error * scale
}

pub(super) fn noise_floor(run: &Json, task_key: &str, verifier: &str) -> u64 {
    let matched: Vec<Json> = array(run, "base_evaluations").into_iter().filter(|row| {
        text(row, "task_key") == task_key && text(row, "verifier") == verifier
    }).collect();
    if matched.is_empty() {
        return 0;
    }
    let scores: Vec<f64> = matched.iter().map(|row| number(row, "passed") as f64).collect();
    // Two or more passed counts with a positive sample standard deviation use
    // that spread. Sample standard deviation times sqrt(2) is the null spread,
    // and the band is z times the null spread. z is 2. A spread of 0 falls
    // through to the bootstrap, as does a single stored row vector.
    if scores.len() >= 2 {
        let null_spread = sample_stdev(&scores) * std::f64::consts::SQRT_2;
        if null_spread > 0.0 {
            return band_integer(BAND_Z * null_spread);
        }
    } else {
        match score_rows(&matched[0]) {
            Some(rows) if rows.len() >= 2 => {}
            _ => return 0,
        }
    }
    band_integer(bootstrap_band(&matched))
}

pub(super) fn preserves_checks(baseline: &Json, candidate: &Json) -> bool {
    if !comparable(baseline, candidate) || number(candidate, "total") != number(baseline, "total") {
        return false;
    }
    let mask = |score: &Json| field_number(score, "passed_checks");
    match (mask(baseline), mask(candidate)) {
        (Some(before), Some(after)) => before & after == before,
        // Older saved observations recorded only a count.
        _ => number(candidate, "passed") >= number(baseline, "passed"),
    }
}

fn field_number(value: &Json, key: &str) -> Option<u8> {
    match get(value, key) {
        Num(number) => number.parse().ok(),
        _ => None,
    }
}

/// The most rows one score may carry. A verifier with more rows than this is not measured.
pub(super) const ROW_LIMIT: usize = 4096;

/// Twenty rows failing together after one change is a chained-test signal.
pub(super) const CHAINED_ROWS: usize = 20;

/// What one change did to the verifier's rows, measured head to head.
pub(super) struct RowDelta {
    /// Rows that failed and now pass.
    pub fixed: usize,
    /// Rows that passed and now fail.
    pub broken: usize,
    /// Baseline rows the later run no longer runs.
    pub dropped: usize,
    /// Rows only the later run has.
    pub added: usize,
    /// Added rows that pass.
    pub added_passing: usize,
}

impl RowDelta {
    /// The signed score of this delta in tenths of a point.
    /// A fixed row is worth one point, a newly failing row costs one point, a dropped
    /// row costs one point, a passing row that was added is worth a tenth, and twenty
    /// or more rows failing together cost two more points: a chained-test signal.
    pub(super) fn tenths(&self) -> i64 {
        let mut tenths = 10i64 * self.fixed as i64 - 10i64 * self.broken as i64
            - 10i64 * self.dropped as i64 + self.added_passing as i64;
        if self.chained() { tenths -= 20; }
        tenths
    }

    /// True when twenty or more rows fail together after the change.
    pub(super) fn chained(&self) -> bool { self.broken >= CHAINED_ROWS }
}

/// Compare two runs of the same verifier head to head, row by row.
/// Rows are compared in order. A row only the later run has was added, and a baseline
/// row the later run dropped can never pay for the change.
pub(super) fn row_delta(before: &[bool], after: &[bool]) -> RowDelta {
    let common = before.len().min(after.len());
    let mut fixed = 0usize;
    let mut broken = 0usize;
    for index in 0..common {
        match (before[index], after[index]) {
            (false, true) => fixed += 1,
            (true, false) => broken += 1,
            _ => {}
        }
    }
    let dropped = before.len() - common;
    let added = after.len() - common;
    let added_passing = after[common..].iter().filter(|passed| **passed).count();
    RowDelta { fixed, broken, dropped, added, added_passing }
}

/// The rows a score carries, when it carries them.
/// `None` means the score was measured without a verifier: the check count applies.
pub(super) fn score_rows(score: &Json) -> Option<Vec<bool>> {
    let Arr(items) = get(score, "rows") else { return None; };
    if items.len() > ROW_LIMIT { return None; }
    let mut rows = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Num(value) if value == "1" => rows.push(true),
            Num(value) if value == "0" => rows.push(false),
            _ => return None,
        }
    }
    Some(rows)
}

/// The row delta between two measured runs, when both carry their rows and the two
/// runs have the same shape. One verifier runs the same rows, so two runs of it are
/// compared row against row. Runs of different shapes are not a head-to-head
/// comparison: the check count scores them instead, and the decision says so.
pub(super) fn row_measurement(baseline: &Json, candidate: &Json) -> Option<RowDelta> {
    let before = score_rows(baseline)?;
    let after = score_rows(candidate)?;
    if before.len() != after.len() { return None; }
    Some(row_delta(&before, &after))
}

pub(super) fn json_envelope<'a>(criteria: &Json, reply: &'a str) -> Option<&'a str> {
    if !matches!(text(criteria, "method").as_str(), "json" | "json_fields") { return None; }
    let (open, remainder) = reply.trim().split_once('\n')?;
    let label = open.trim_end_matches(['\r', ' ', '\t']).strip_prefix("```")?;
    if !label.is_empty() && !label.eq_ignore_ascii_case("json") { return None; }
    let (body, close) = remainder.rsplit_once('\n')?;
    (close == "```").then_some(body)
}

fn structured_reply(criteria: &Json, reply: &str) -> Option<(Json, bool)> {
    if let Ok(value) = parse(reply) { return Some((value, false)); }
    let body = json_envelope(criteria, reply)?;
    let value = parse(body).ok()?;
    if harness::known_tool(&text(&value, "tool")) || harness_rules::is_report(body) { return None; }
    Some((value, true))
}

pub(super) fn evaluate(st: &Json, criteria: &Json, reply: &str) -> Json {
    let mut repaired = false;
    let (kind, outcomes) = if let Ok(lines) = criteria.array() {
        if lines.is_empty() || lines.len() > 8 { return Null; }
        let mut outcomes = Vec::with_capacity(lines.len());
        for line in lines {
            let Ok(line) = line.text() else { return Null; };
            if line.is_empty() || line.len() > 512 { return Null; }
            outcomes.push(reply.contains(line));
        }
        ("required phrases", outcomes)
    } else if text(criteria, "method") == "json_fields" {
        let Obj(fields) = get(criteria, "fields") else { return Null; };
        if !valid_json_fields(fields) { return Null; }
        let actual = structured_reply(criteria, reply).map(|(value, unwrapped)| {
            repaired = unwrapped;
            value
        });
        let outcomes = fields.iter().map(|(path, expected)|
            actual.as_ref().and_then(|value| json_field(value, path)) == Some(expected)).collect();
        ("JSON field checks", outcomes)
    } else {
        let Ok(expected) = field(criteria, "expected") else { return Null; };
        match text(criteria, "method").as_str() {
            "equals" if !expected.is_empty() && expected.len() <= 8192 => ("exact text checks", vec![reply == expected]),
            "sha256" if valid_digest(expected) => ("SHA-256 checks", vec![!reply.is_empty() && harness_rules::sha256(reply.as_bytes()).eq_ignore_ascii_case(expected)]),
            "json" if expected.len()<=8192 => {
                let Ok(expected)=parse(expected)else{return Null;};
                let passed = structured_reply(criteria, reply).is_some_and(|(actual, unwrapped)| {
                    repaired = unwrapped;
                    actual == expected
                });
                ("JSON value checks",vec![passed])
            },
            _ => return Null,
        }
    };
    let total = outcomes.len();
    // The verifier's own rows, kept so a later comparison can measure those rows
    // head to head instead of only counting the checks that passed.
    let rows: Vec<Json> = outcomes.iter().map(|passed| Num(u8::from(*passed).to_string())).collect();
    let mask = outcomes.into_iter().enumerate().fold(0u8, |mask, (index, passed)|
        mask | (u8::from(passed) << index));
    let passed = mask.count_ones() as usize;
    let index = number(st, "request_index");
    let route = array(st, "profiles").get(index).map(|profile| {
        let scope = obj(vec![("index", Num(index.to_string())), ("profile", profile.clone()), ("model", get(st, "request_model").clone())]);
        s(&harness_rules::digest(&scope))
    }).unwrap_or(Null);
    let mut score = obj(vec![("passed", Num(passed.to_string())), ("total", Num(total.to_string())), ("strict", Bool(passed == total)), ("route", route), ("kind", s(kind)), ("passed_checks", Num(mask.to_string())), ("rows", Arr(rows))]);
    if repaired { put(&mut score, "json_unwrapped", Bool(true)); }
    let run = get(st, "task_run");
    if text(run, "mode") == "refine"
        && matches!(text(run, "phase").as_str(), "propose" | "probe" | "verify")
        && criteria == get(run, "response_checks")
    {
        let cost = candidate_execution_cost(run);
        if cost != Null { put(&mut score, "execution_cost", cost); }
    }
    score
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn evaluation_tasks(inputs: &Json, training_task: &str) -> Result<(Json, Json)> {
    let first = evaluation(inputs, training_task, "")?;
    let second = evaluation(inputs, training_task, "_2")?;
    if first == Null { return Ok((second, Null)); }
    if second != Null && crate::rrsi::normalized_key(&text(&first, "task"))
        == crate::rrsi::normalized_key(&text(&second, "task")) {
        return Err("Enter different tasks for the two separate evaluations".into());
    }
    Ok((first, second))
}

fn evaluation(inputs: &Json, training_task: &str, suffix: &str) -> Result<Json> {
    let task_value = get(inputs, &format!("evaluation_task{suffix}"));
    let expected = get(inputs, &format!("evaluation_checks{suffix}"));
    let method = get(inputs, &format!("evaluation_method{suffix}"));
    if task_value != &Null && !matches!(task_value, Str(_)) {
        return Err("The separate evaluation task must be text".into());
    }
    let task = task_value.text().unwrap_or("");
    if task.trim().is_empty() && (expected == &Null || matches!(expected, Str(value) if value.trim().is_empty())) { return Ok(Null); }
    if task.trim().is_empty() || task.len() > 16384 || task.contains('\0')
        || crate::rrsi::normalized_key(task) == crate::rrsi::normalized_key(training_task) {
        return Err("Enter a different evaluation task of up to 16 KiB".into());
    }
    if method != &Null && !matches!(method, Str(_)) {
        return Err("Select a valid evaluation check method".into());
    }
    let checks = match method.text().unwrap_or("") {
        ""|"phrases" => criteria(expected)?,
        "equals" => match expected {
            Str(value) if !value.is_empty() && value.len() <= 8192 && !value.contains('\0') => obj(vec![("method", s("equals")), ("expected", s(value))]),
            _ => return Err("Enter the exact expected reply of up to 8 KiB".into()),
        },
        "sha256" => match expected {
            Str(value) if valid_digest(value.trim()) => obj(vec![("method", s("sha256")), ("expected", s(value.trim()))]),
            _ => return Err("Enter the expected SHA-256 digest as 64 hexadecimal digits".into()),
        },
        "json" => match expected {
            Str(value) if value.len()<=8192 && parse(value).is_ok() => obj(vec![("method",s("json")),("expected",s(value))]),
            _ => return Err("Enter one valid JSON value of up to 8 KiB".into()),
        },
        "json_fields" => json_field_checks(expected)?,
        _ => return Err("Select a valid evaluation check method".into()),
    };
    if checks == Null { return Err("Add checks for the separate evaluation task".into()); }
    Ok(obj(vec![("task", s(task)), ("checks", checks)]))
}

pub(super) fn evaluating(st: &Json) -> bool {
    matches!(text(get(st,"task_run"),"phase").as_str(), "evaluation_base" | "evaluation_candidate")
}

pub(super) fn evaluation_context(st: &Json) -> Json {
    let mut scope = obj(["instructions", "harness_policy", "harness_project", "skills", "approval_root", "approval_root_identity",
        "storage_access", "phone_access_mode", "phone_access_granted", "phone_uri", "mcp", "drive", "service_connections"]
        .into_iter().map(|key| (key, get(st,key).clone())).collect());
    let agent=get(get(st,"task_run"),"agent");
    let tools=harness::available_tools(st,agent).into_iter().map(|name|s(&name)).collect();
    put(&mut scope,"tools",Arr(tools));
    s(&harness_rules::digest(&scope))
}

/// The held-out leg's check count. The split scorer measures that count for the leg and
/// the run carries it, so a reading of the held-out score keeps its denominator. The
/// retained score carries the same count when the split did not record one.
fn held_out_total(run: &Json, score: &Json) -> usize {
    let measured = number(run, "held_out_total");
    if measured > 0 { measured } else { number(score, "total") }
}

fn row_i64(row: &Json, key: &str, fallback: i64) -> i64 {
    match get(row, key) {
        Num(text) => text.parse().unwrap_or(fallback),
        _ => fallback,
    }
}

fn ledger_cost_formulas(run: &Json) -> Vec<String> {
    let Ok(records) = crate::rrsi::records_of(&text(run, "edit_ledger")) else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    let mut incumbent_units: Option<u64> = None;
    for row in &records {
        let beta0 = row_i64(row, "beta0", COST_BETA0);
        let beta1 = row_i64(row, "beta1", COST_BETA1);
        if get(row, "cost_known") == &Bool(true) {
            let gain = row_i64(row, "score_after", 0) - row_i64(row, "score_before", 0);
            let units_before = measured_count(row, "units_before");
            let units_after = measured_count(row, "units_after");
            if sealed_byte_pair(beta0, beta1) {
                // A sealed row that carries a unit pair reprints that pair's
                // relative formula; otherwise the absolute byte comparison is
                // reprinted.
                let relative = match (units_before, units_after) {
                    (Some(units_before), Some(units_after)) => relative_execution_change(units_before, units_after)
                        .map(|(numerator, denominator)| (units_before, units_after, numerator, denominator)),
                    _ => None,
                };
                if let Some((units_before, units_after, numerator, denominator)) = relative {
                    lines.push(relative_cost_formula_line(
                        units_before, units_after, numerator, denominator, gain, beta0, beta1,
                    ));
                } else {
                    let before = u64::try_from(row_i64(row, "cost_before", 0)).unwrap_or(0);
                    let after = u64::try_from(row_i64(row, "cost_after", 0)).unwrap_or(0);
                    lines.push(cost_formula_line(before, after, gain, beta0, beta1));
                }
            } else {
                let after = measured_count(row, "execution_units");
                match (incumbent_units.filter(|units| *units > 0), after) {
                    (Some(before), Some(after)) => lines.push(unit_ratio_line(before, after, gain, beta0, beta1)),
                    _ => lines.push("unit ratio unavailable".into()),
                }
            }
        }
        if text(row, "verdict") == "accepted" {
            incumbent_units = measured_count(row, "execution_units").or_else(|| measured_count(row, "units_after"));
        }
    }
    lines
}

/// The propose and compose requests already ask for this summary. Rendering the
/// plain files here puts those file bytes on the live model request.
fn live_prompt_files(run: &Json) -> String {
    let task = text(run, "task");
    let first = get(run, "first_refinement");
    let contrast = if first == &Null { text(run, "baseline") } else { text(first, "reply") };
    let observations = obj(vec![
        ("requests", get(run, "observations").clone()),
        ("tools", get(run, "tool_evidence").clone()),
    ]).string();
    let instructions = if first == &Null {
        text(get(run, "agent"), "instructions")
    } else {
        text(first, "instructions")
    };
    let proposer = render_refine_prompt(PROPOSER_PROMPT, &[
        ("task", &task),
        ("contrast", &contrast),
        ("observations", &observations),
        ("instructions", &instructions),
    ]);
    let analyst = render_refine_prompt(ANALYST_PROMPT, &[
        ("task", &task),
        ("contrast", &contrast),
        ("candidate", &text(run, "candidate")),
        ("probe", &text(run, "probe")),
        ("observations", &observations),
    ]);
    format!(
        "PLAIN PROMPT FILES\nproposer {}\nanalyst {}\ncritic {}\n{proposer}\n{analyst}\n{CRITIC_PROMPT}",
        harness_rules::sha256(PROPOSER_PROMPT.as_bytes()),
        harness_rules::sha256(ANALYST_PROMPT.as_bytes()),
        harness_rules::sha256(CRITIC_PROMPT.as_bytes()),
    )
}

pub(super) fn refinement_summary(run: &Json) -> String {
    let mut rows = Vec::new();
    for (key, name) in [("baseline_score", "Baseline"), ("probe_score", "Candidate"), ("replay_score", "Revised instructions")] {
        let value = get(run, key);
        if value != &Null {
            let kind = field(value, "kind").unwrap_or("required phrases");
            rows.push(format!("{name} — {}/{} {kind}, {}{}", number(value, "passed"), number(value, "total"), if boolean(value, "strict") { "all checks passed" } else { "checks unmet" }, repair_note(value)));
            let cost = get(value, "execution_cost");
            if cost != &Null {
                let reading = |key| measured_count(cost, key).map_or_else(|| "unavailable".into(), |n| n.to_string());
                rows.push(format!("{name} cost: {} output tokens, {} ms, {} observed tool calls, {} units.",
                    reading("output_tokens"), reading("wall_ms"), reading("observed_tool_calls"), reading("units")));
            }
        }
    }
    if rows.is_empty() { rows.push("No user-defined response checks were supplied.".into()); }
    let first=get(get(run,"first_refinement"),"score");
    if first!=&Null {
        let kind = field(first, "kind").unwrap_or("required phrases");
        rows.push(format!("First round retained instructions — {}/{} {kind}{}",number(first,"passed"),number(first,"total"),repair_note(first)));
    }
    if let Ok(note)=field(run,"round_note"){rows.push(note.into());}
    if text(run, "phase") == "review" {
        let (_, selected) = comparison(run);
        let held = get(get(run, "evaluation_first"), "retained");
        let ood = get(run, "evaluation_candidate_score");
        if selected != &Null && get(run, "evaluation_first") != &Null {
            let held_out = if held == &Null { "unavailable".to_string() } else {
                format!("{}/{}", number(held, "passed"), held_out_total(run, held))
            };
            let out_of_distribution = if ood == &Null { "unavailable".to_string() } else {
                format!("{}/{}", number(ood, "passed"), number(ood, "total"))
            };
            rows.push(format!("Retained instructions: tuning {}/{}, held-out {held_out}, out-of-distribution {out_of_distribution}.",
                number(selected, "passed"), number(selected, "total")));
        }
    }
    if boolean(run, "retained_probe") { rows.push("The tested probe instructions were retained for review.".into()); }
    let (baseline, selected) = comparison(run);
    if selected != &Null && !comparable(baseline,selected) {
        rows.push("The model connection or refinement context changed. The outcomes are separate observations.".into());
    }
    rows.push("These comparisons measure replies against your configured checks. They do not establish factual correctness or general performance.".into());
    if boolean(run, "ood_known") {
        rows.push(format!(
            "Out-of-distribution scoring pass: {} passed, task {}, verifier {}, shape {}.",
            number(run, "ood_passed"),
            text(run, "ood_task_key"),
            text(run, "ood_verifier"),
            text(run, "ood_shape")
        ));
    } else if !text(run, "ood_error").is_empty() {
        rows.push(format!("Out-of-distribution scoring pass failed: {}", text(run, "ood_error")));
    }
    rows.extend(ledger_cost_formulas(run));
    rows.push(live_prompt_files(run));
    rows.join("\n")
}

pub(super) fn verified_improvement(run: &Json) -> bool {
    let (baseline, selected) = comparison(run);
    let training_gain = comparable(baseline, selected) && !boolean(baseline, "strict") && boolean(selected, "strict");
    if !boolean(run, "evaluation_requested") { return training_gain; }
    let scores = evaluation_scores(run);
    let (reference, _) = scores[0];
    get(run, "evaluation_error") == &Null && get(reference, "context") != &Null
        && scores.iter().all(|&(base, candidate)| comparable(reference, base)
            && comparable(base, candidate) && boolean(candidate, "strict"))
        && (baseline == &Null || (comparable(baseline, selected) && boolean(selected, "strict")))
        && (scores.iter().any(|(base, _)| !boolean(base, "strict"))
            || (training_gain && get(baseline, "route") == get(reference, "route")))
}

fn evaluation_scores(run: &Json) -> Vec<(&Json, &Json)> {
    let mut scores = Vec::with_capacity(2);
    let first = get(run, "evaluation_first");
    if first != &Null {
        scores.push((get(first, "original"), get(first, "retained")));
    }
    scores.push((get(run, "evaluation_base_score"), get(run, "evaluation_candidate_score")));
    scores
}

pub(super) fn comparable(base: &Json, candidate: &Json) -> bool {
    get(base,"route") != &Null && get(base,"route") == get(candidate,"route")
        && get(base,"context") == get(candidate,"context")
}

/// What the retained candidate did on the two separate evaluation tasks.
/// The first task is the held-out leg the split already scores; the second is the
/// out-of-distribution leg. Both legs are measured from the original instructions and
/// the retained instructions on the same task, so each leg has a real before and after.
pub(super) struct HoldMeasurement {
    pub held_before: u64,
    pub held_after: u64,
    pub held_total: u64,
    pub held_task_key: String,
    pub held_verifier: String,
    pub ood_before: u64,
    pub ood_after: u64,
    pub ood_total: u64,
    pub ood_task_key: String,
    pub ood_verifier: String,
}

impl HoldMeasurement {
    /// True when neither leg fell behind the original instructions.
    pub(super) fn holds(&self) -> bool {
        self.held_after >= self.held_before && self.ood_after >= self.ood_before
    }
}

/// Measure the held-out and out-of-distribution legs of a finished refinement.
/// `None` when a leg was not measured, was not comparable, or has no task identity.
pub(super) fn hold_measurement(run: &Json) -> Option<HoldMeasurement> {
    let first = get(run, "evaluation_first");
    if first == &Null { return None; }
    let held_base = get(first, "original");
    let held_after = get(first, "retained");
    let ood_base = get(run, "evaluation_base_score");
    let ood_after = get(run, "evaluation_candidate_score");
    if !comparable(held_base, held_after) || !comparable(ood_base, ood_after) { return None; }
    let held_task_key = text(run, "held_out_task_key");
    let held_verifier = text(run, "held_out_verifier");
    let evaluation = get(run, "evaluation");
    let ood_task_key = task_key(&text(evaluation, "task"));
    let ood_verifier = verifier_key(get(evaluation, "checks"));
    if held_task_key.len() != 64 || held_verifier.len() != 64 { return None; }
    if ood_task_key.len() != 64 || ood_verifier.len() != 64 { return None; }
    Some(HoldMeasurement {
        held_before: number(held_base, "passed") as u64,
        held_after: number(held_after, "passed") as u64,
        held_total: number(held_after, "total") as u64,
        held_task_key,
        held_verifier,
        ood_before: number(ood_base, "passed") as u64,
        ood_after: number(ood_after, "passed") as u64,
        ood_total: number(ood_after, "total") as u64,
        ood_task_key,
        ood_verifier,
    })
}

fn repair_note(score: &Json) -> &str {
    if boolean(score, "json_unwrapped") { " (JSON code block unwrapped locally)" } else { "" }
}

pub(super) fn evaluation_summary(run: &Json) -> String {
    if !boolean(run, "evaluation_requested") { return "No separate evaluation task was supplied.".into(); }
    let result = |score: &Json| if score == &Null { "Unavailable".into() } else {
        format!("{}/{} {}{}", number(score,"passed"), number(score,"total"), text(score,"kind"), repair_note(score))
    };
    let scores = evaluation_scores(run);
    let (reference, _) = scores[0];
    let mut summary = String::new();
    for (index, &(base, candidate)) in scores.iter().enumerate() {
        if scores.len() > 1 {
            if index > 0 { summary.push_str("\n\n"); }
            summary.push_str(&format!("Evaluation task {}\n", index + 1));
        }
        summary.push_str(&format!("Original instructions — {}\nRetained instructions — {}", result(base), result(candidate)));
    }
    if scores.iter().any(|&(base, candidate)| (base != &Null && !comparable(reference, base))
        || (candidate != &Null && !comparable(base, candidate))) {
        summary.push_str("\nThe model connection or evaluation context changed, so the outcomes are reported separately.");
    }
    if let Ok(reason) = field(run,"evaluation_error") { summary.push_str(&format!("\nEvaluation incomplete. {reason}")); }
    if verified_improvement(run) { summary.push_str("\nEligible for reuse after you save the profile."); }
    else { summary.push_str("\nThis candidate can be reviewed, with no measured gain entered into shared lessons."); }
    summary
}

fn comparison(run: &Json) -> (&Json, &Json) {
    let selected = if boolean(run, "retained_probe") { "probe_score" } else { "replay_score" };
    let retained = get(run,"selected_score");
    (get(run, "baseline_score"), if retained==&Null{get(run,selected)}else{retained})
}

fn push_secret(out: &mut Vec<String>, value: &str) {
    if value.is_empty() || out.iter().any(|item| item == value) {
        return;
    }
    out.push(value.to_string());
}

fn collect_expected(out: &mut Vec<String>, checks: &Json) {
    if let Arr(lines) = checks {
        for line in lines {
            if let Ok(line) = line.text() {
                push_secret(out, line);
            }
        }
        return;
    }
    match text(checks, "method").as_str() {
        "equals" | "sha256" | "json" => push_secret(out, &text(checks, "expected")),
        "json_fields" => {
            if let Obj(fields) = get(checks, "fields") {
                for value in fields.values() {
                    let rendered = match value {
                        Str(text) | Num(text) => text.clone(),
                        Bool(bit) => bit.to_string(),
                        other => other.string(),
                    };
                    push_secret(out, &rendered);
                }
            }
        }
        _ => {}
    }
}

/// Raw task strings the run still holds. The ledger stores digests, not these strings.
pub(super) fn recorded_tasks(run: &Json) -> Vec<String> {
    let mut tasks = Vec::new();
    push_secret(&mut tasks, &text(run, "task"));
    for key in ["evaluation", "evaluation_next"] {
        push_secret(&mut tasks, &text(get(run, key), "task"));
    }
    tasks
}

/// Raw expected check values the run still holds.
pub(super) fn recorded_expected(run: &Json) -> Vec<String> {
    let mut values = Vec::new();
    collect_expected(&mut values, get(run, "response_checks"));
    for key in ["evaluation", "evaluation_next"] {
        collect_expected(&mut values, get(get(run, key), "checks"));
    }
    values
}

fn copies_secret(body: &str, secret: &str) -> bool {
    !secret.is_empty()
        && (body.contains(secret)
            || behaviour_spec::refuse_subject_copy(body.as_bytes(), secret.as_bytes()).is_err())
}

/// Keep model prose. A hypothesis that carries a recorded task or expected value is stored as a digest.
pub(super) fn stored_hypothesis(hypothesis: &str, run: &Json) -> String {
    let leaked = recorded_tasks(run).iter().any(|task| copies_secret(hypothesis, task))
        || recorded_expected(run).iter().any(|value| copies_secret(hypothesis, value));
    if leaked {
        harness_rules::digest(&s(&crate::rrsi::normalized_key(hypothesis)))
    } else {
        hypothesis.to_string()
    }
}

/// Critic over the candidate harness text. It returns a verdict and does not score.
pub(super) fn leakage_critic(candidate: &str, component: &str, tasks: &[String], expected: &[String], unchanged: bool) -> Json {
    for task in tasks {
        if !task.is_empty() && candidate.contains(task) {
            return obj(vec![
                ("leakage", s("task_text")),
                ("reason", s("refused because the candidate contains a recorded task")),
            ]);
        }
    }
    for value in expected {
        if !value.is_empty() && candidate.contains(value) {
            return obj(vec![
                ("leakage", s("answer_text")),
                ("reason", s("refused because the candidate contains a recorded expected value")),
            ]);
        }
    }
    for value in expected {
        if behaviour_spec::refuse_subject_copy(candidate.as_bytes(), value.as_bytes()).is_err() {
            return obj(vec![
                ("leakage", s("answer_text")),
                ("reason", s("refused because the candidate reproduces a recorded expected value")),
            ]);
        }
    }
    if unchanged {
        return obj(vec![
            ("leakage", s("inert")),
            ("reason", s(&crate::rrsi::inert_refusal(component))),
        ]);
    }
    obj(vec![("leakage", s("clean")), ("reason", s(""))])
}

pub(super) const PROPOSER_PROMPT: &str = include_str!("../prompts/refine/proposer.txt");
pub(super) const ANALYST_PROMPT: &str = include_str!("../prompts/refine/analyst.txt");
pub(super) const CRITIC_PROMPT: &str = include_str!("../prompts/refine/critic.txt");

/// Expand placeholders from the template only. Evidence can itself contain
/// placeholder syntax and is copied verbatim.
pub(super) fn render_refine_prompt(template: &str, fields: &[(&str, &str)]) -> String {
    let mut rendered = String::new();
    let mut rest = template;
    while let Some((prefix, opening)) = rest.split_once('{') {
        rendered.push_str(prefix);
        let Some((key, tail)) = opening.split_once('}') else {
            rendered.push('{');
            rest = opening;
            break;
        };
        if let Some((_, value)) = fields.iter().find(|(name, _)| *name == key) {
            rendered.push_str(value);
        } else {
            rendered.push('{');
            rendered.push_str(key);
            rendered.push('}');
        }
        rest = tail;
    }
    rendered.push_str(rest);
    rendered
}


const SPLIT_CASE_MAX: usize = 8;

pub(super) struct SplitCase {
    pub task: String,
    pub checks: Json,
    pub reply: String,
}

fn leg_score(st: &Json, cases: &[SplitCase]) -> Result<Json> {
    if cases.is_empty() || cases.len() > SPLIT_CASE_MAX {
        return Err("a scored leg needs one to eight tasks".into());
    }
    let mut passed = 0usize;
    let mut total = 0usize;
    let mut shape = String::new();
    let mut task_keys = Vec::new();
    let mut verifiers = Vec::new();
    for case in cases {
        if case.task.trim().is_empty() || case.task.contains('\0') || case.task.len() > 16384 {
            return Err("split task must be non-empty text within 16 KiB".into());
        }
        let score = evaluate(st, &case.checks, &case.reply);
        if score == Null {
            return Err("split checks could not be scored".into());
        }
        passed += number(&score, "passed");
        total += number(&score, "total");
        let kind = text(&score, "kind");
        if shape.is_empty() {
            shape = kind;
        } else if !shape.split(',').any(|part| part == kind) {
            shape.push(',');
            shape.push_str(&kind);
        }
        task_keys.push(task_key(&case.task));
        verifiers.push(verifier_key(&case.checks));
    }
    if passed > 1024 {
        return Err("split score exceeds the record cap".into());
    }
    let task_identity = if task_keys.len() == 1 {
        task_keys.remove(0)
    } else {
        harness_rules::digest(&s(&task_keys.join("\n")))
    };
    let verifier = if verifiers.len() == 1 {
        verifiers.remove(0)
    } else {
        harness_rules::digest(&s(&verifiers.join("\n")))
    };
    if verifier.is_empty() {
        return Err("split leg is missing its verifier digest".into());
    }
    Ok(obj(vec![
        ("passed", Num(passed.to_string())),
        ("total", Num(total.to_string())),
        ("task_key", s(&task_identity)),
        ("verifier", s(&verifier)),
        ("shape", s(&shape)),
    ]))
}

/// Score one harness on the evolve leg and, when supplied, the held-out and OOD legs.
/// The harness text is the same value for every leg. Task identity is stored as a digest.
pub(super) fn score_split(
    st: &Json,
    harness: &str,
    evolve: &[SplitCase],
    held_out: Option<&[SplitCase]>,
    ood: Option<&[SplitCase]>,
) -> Result<Json> {
    if harness.is_empty() || harness.contains('\0') || harness.len() > 32768 {
        return Err("harness must be non-empty text within 32 KiB".into());
    }
    let evolve_score = leg_score(st, evolve)?;
    let mut out = obj(vec![
        ("harness_digest", s(&harness_rules::digest(&s(harness)))),
        ("held_out_known", Bool(held_out.is_some())),
        ("ood_known", Bool(false)),
        ("evolve_passed", get(&evolve_score, "passed").clone()),
        ("evolve_total", get(&evolve_score, "total").clone()),
        ("evolve_task_key", get(&evolve_score, "task_key").clone()),
        ("evolve_verifier", get(&evolve_score, "verifier").clone()),
        ("evolve_shape", get(&evolve_score, "shape").clone()),
    ]);
    if let Some(cases) = held_out {
        let score = leg_score(st, cases)?;
        put(&mut out, "held_out_passed", get(&score, "passed").clone());
        put(&mut out, "held_out_total", get(&score, "total").clone());
        put(&mut out, "held_out_task_key", get(&score, "task_key").clone());
        put(&mut out, "held_out_verifier", get(&score, "verifier").clone());
    }
    // The live refine call passes no OOD leg. When the run already named a
    // distinct second benchmark, score that benchmark on this same harness.
    let mut fetched = None;
    let mut fetch_error = None;
    if ood.is_none() {
        match ood_leg_from_run(st, harness, evolve, held_out) {
            Ok(case) => fetched = case.map(|case| vec![case]),
            Err(error) => fetch_error = Some(error),
        }
    }
    let supplied = ood.or_else(|| fetched.as_deref());
    if let Some(cases) = supplied {
        let mut previous = std::collections::BTreeSet::new();
        for case in evolve.iter().chain(held_out.into_iter().flatten()) {
            previous.insert(crate::rrsi::normalized_key(&case.task));
        }
        let result = if cases.len() <= SPLIT_CASE_MAX && cases.iter().all(|case|
            previous.insert(crate::rrsi::normalized_key(&case.task))
        ) {
            leg_score(st, cases)
        } else {
            Err("OOD tasks must be distinct from tuning and held-out tasks".into())
        };
        match result {
            Ok(score) => {
                put(&mut out, "ood_known", Bool(true));
                for (key, field) in [
                    ("ood_passed", "passed"), ("ood_total", "total"),
                    ("ood_task_key", "task_key"), ("ood_verifier", "verifier"),
                    ("ood_shape", "shape"),
                ] {
                    put(&mut out, key, get(&score, field).clone());
                }
            }
            Err(reason) => put(&mut out, "ood_error", s(&reason)),
        }
    }
    if let Some(error) = fetch_error {
        if get(&out, "ood_error") == &Null {
            put(&mut out, "ood_error", s(&error));
        }
    }
    Ok(out)
}

fn ood_leg_from_run(
    st: &Json,
    harness: &str,
    evolve: &[SplitCase],
    held_out: Option<&[SplitCase]>,
) -> Result<Option<SplitCase>> {
    let next = get(get(st, "task_run"), "evaluation_next");
    if next == &Null {
        return Ok(None);
    }
    let task = text(next, "task");
    let checks = get(next, "checks").clone();
    if task.trim().is_empty() || checks == Null {
        return Ok(None);
    }
    let mut previous = std::collections::BTreeSet::new();
    for case in evolve.iter().chain(held_out.into_iter().flatten()) {
        previous.insert(crate::rrsi::normalized_key(&case.task));
    }
    if !previous.insert(crate::rrsi::normalized_key(&task)) {
        return Err("OOD tasks must be distinct from tuning and held-out tasks".into());
    }
    let reply = ood_model_reply(st, harness, &task)?;
    Ok(Some(SplitCase { task, checks, reply }))
}

fn ood_model_reply(st: &Json, harness: &str, task: &str) -> Result<String> {
    let profiles = array(st, "profiles");
    let profile = profiles.get(number(st, "request_index")).ok_or("OOD scoring pass has no selected connection")?;
    if text(profile, "protocol") != "chat" {
        return Err("OOD scoring pass uses the selected chat connection".into());
    }
    let endpoint = text(profile, "endpoint");
    if !boolean(profile, "plain") || !endpoint.starts_with("http://") {
        return Err("OOD scoring pass on this path uses the selected plain HTTP connection".into());
    }
    let model = text(profile, "model");
    if model.is_empty() {
        return Err("OOD scoring pass has no model name".into());
    }
    let parsed = crate::network::url(&endpoint, true)?;
    if parsed.tls {
        return Err("OOD scoring pass on this path uses the selected plain HTTP connection".into());
    }
    let messages = Arr(vec![
        obj(vec![("role", s("system")), ("content", s(&format!(
            "Answer the supplied task directly using the configured instructions. This evaluation accepts only a final text reply. No tool, report, memory change, or external action is available.\nUser-wide instructions:\n{}\nAgent instructions:\n{harness}",
            text(st, "instructions")
        )))]),
        obj(vec![("role", s("user")), ("content", s(task))]),
    ]);
    let body = obj(vec![
        ("model", s(&model)),
        ("messages", messages),
        ("stream", Bool(false)),
    ]).string();
    let auth = crate::provider::authorization(profile)?;
    let reply = plain_http_json(&parsed, &body, auth.as_ref())?;
    let value = parse(&reply).map_err(|_| "OOD response is not one JSON object".to_string())?;
    let choices = array(&value, "choices");
    let message = choices.first().ok_or("OOD response has no choice")?;
    let content = text(get(message, "message"), "content");
    if content.trim().is_empty() || content.len() > 65536 {
        return Err("OOD response text is empty or too large".into());
    }
    Ok(content)
}

fn http_body_ready(bytes: &[u8]) -> bool {
    let Some(header_end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let Ok(header) = std::str::from_utf8(&bytes[..header_end]) else {
        return false;
    };
    let Some(length) = header.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length").then_some(value.trim())
    }).and_then(|value| value.parse::<usize>().ok()) else {
        return false;
    };
    bytes.len() >= header_end + 4 + length
}

fn plain_http_port(url: &crate::network::Url) -> u16 {
    if url.port != 0 {
        url.port
    } else if url.tls {
        443
    } else {
        80
    }
}

/// Host from a URL authority. IPv6 may arrive with or without the bracket form.
fn plain_http_host(host: &str) -> Result<&str> {
    let trimmed = host.trim();
    let bare = if let Some(inner) = trimmed.strip_prefix('[') {
        inner.strip_suffix(']').filter(|value| !value.is_empty()).ok_or("OOD connection address is not usable")?
    } else {
        trimmed
    };
    if bare.is_empty() {
        Err("OOD connection address is not usable".into())
    } else {
        Ok(bare)
    }
}

fn plain_http_authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Numeric addresses, IPv6 bracket forms, and hostnames. Every resolved address is returned.
fn plain_http_addresses(host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs;
    let bare = plain_http_host(host)?;
    let looked_up = if bare.contains(':') {
        format!("[{bare}]:{port}").to_socket_addrs()
    } else {
        (bare, port).to_socket_addrs()
    };
    let addresses: Vec<std::net::SocketAddr> = looked_up
        .map_err(|_| "OOD connection address is not usable".to_string())?
        .collect();
    if addresses.is_empty() {
        Err("OOD connection address is not usable".into())
    } else {
        Ok(addresses)
    }
}

/// One connect budget for the whole lookup result. Each address gets the time still left.
fn plain_http_connect(host: &str, port: u16) -> Result<std::net::TcpStream> {
    let addresses = plain_http_addresses(host, port)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut last = String::from("OOD connection failed: no address");
    for address in addresses {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err("OOD connection timed out".into());
        }
        match std::net::TcpStream::connect_timeout(&address, remaining) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = format!("OOD connection failed: {error}"),
        }
    }
    Err(last)
}

fn plain_http_json(url: &crate::network::Url, body: &str, auth: Option<&(String, String)>) -> Result<String> {
    use std::io::{Read, Write};
    let port = plain_http_port(url);
    let host = plain_http_host(&url.host)?;
    let mut stream = plain_http_connect(host, port)?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    let authority = plain_http_authority(host, port);
    let mut header = format!(
        "POST {} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/json\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
        url.path, body.len()
    );
    if let Some((name, value)) = auth {
        if name.chars().any(|c| c.is_control() || c == ':' || c == ' ') || value.chars().any(|c| c.is_control()) {
            return Err("OOD connection credential cannot be sent as a header".into());
        }
        header.push_str(name);
        header.push_str(": ");
        header.push_str(value);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes()).and_then(|_| stream.write_all(body.as_bytes()))
        .map_err(|error| format!("OOD upload failed: {error}"))?;
    let mut bytes = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if std::time::Instant::now() >= deadline {
            return Err("OOD response timed out".into());
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if bytes.len().saturating_add(n) > 1_048_576 {
                    return Err("OOD response exceeds 1 MiB".into());
                }
                bytes.extend_from_slice(&buf[..n]);
                if http_body_ready(&bytes) {
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock || error.kind() == std::io::ErrorKind::TimedOut => {
                if http_body_ready(&bytes) {
                    break;
                }
                return Err("OOD response timed out".into());
            }
            Err(error) => return Err(format!("OOD response failed: {error}")),
        }
    }
    let header_end = bytes.windows(4).position(|window| window == b"\r\n\r\n")
        .ok_or("OOD response has no header")?;
    let header = std::str::from_utf8(&bytes[..header_end]).map_err(|_| "OOD response header is not UTF-8".to_string())?;
    let code = header.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("");
    if code != "200" {
        return Err("OOD response was not accepted".into());
    }
    let start = header_end + 4;
    let body_bytes = if let Some(length) = header.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length").then_some(value.trim())
    }).and_then(|value| value.parse::<usize>().ok()) {
        let end = start.saturating_add(length);
        if end > bytes.len() {
            return Err("OOD response body is short".into());
        }
        &bytes[start..end]
    } else {
        &bytes[start..]
    };
    String::from_utf8(body_bytes.to_vec()).map_err(|_| "OOD response is not UTF-8".to_string())
}

/// A missing held-out leg is unknown. An evolve gain without that leg is not reported as a gain.
/// A held-out score that moves the other way is named in the note.
pub(super) fn split_judgement(
    evolve_before: u64,
    evolve_after: u64,
    held_out: Option<(u64, u64)>,
    ood: Option<(u64, u64)>,
) -> Json {
    let mut notes = Vec::new();
    let mut reported = evolve_after > evolve_before;
    if evolve_after > evolve_before {
        match held_out {
            None => {
                reported = false;
                notes.push("gain unconfirmed because the held-out leg is unknown".to_string());
            }
            Some((before, after)) if after < before => {
                reported = false;
                notes.push(format!(
                    "held-out score moved from {before} to {after} while the evolve score moved from {evolve_before} to {evolve_after}"
                ));
            }
            Some((before, after)) => notes.push(format!(
                "evolve score moved from {evolve_before} to {evolve_after} and held-out score moved from {before} to {after}"
            )),
        }
        if let Some((before, after)) = ood {
            if after < before {
                reported = false;
                notes.push(format!("ood score moved from {before} to {after}"));
            }
        }
    }
    let note = notes.join("; ");
    if note.len() > 240 {
        return obj(vec![
            ("held_out_known", Bool(held_out.is_some())),
            ("ood_known", Bool(ood.is_some())),
            ("reported_gain", Bool(false)),
            ("note", s("gain unconfirmed because the split note exceeded its cap")),
        ]);
    }
    obj(vec![
        ("held_out_known", Bool(held_out.is_some())),
        ("ood_known", Bool(ood.is_some())),
        ("reported_gain", Bool(reported)),
        ("note", s(&note)),
    ])
}
