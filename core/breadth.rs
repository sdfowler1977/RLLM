//! Shared-evidence width schedule.
//! One call records k incumbent rollouts, then k invariant bodies, k domain
//! bodies, and k aggregate bodies. Aggregates read the full invariant and
//! domain pool. Line-Jaccard and the identity check are stored on the report.
//! They do not change a score and they do not accept a candidate.
//! k is the width the reply asks for. Any positive k is honored. A reply that
//! names no width uses the process core count. That count is not a ceiling.
//! No child process is started.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

const BODY_LIMIT: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Published,
    SameAggregate,
    RepeatSession,
    DropRollout,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diversity {
    pub n: usize,
    pub n_distinct: usize,
    pub mean_line_jaccard: String,
}

/// The first line is `width:` with no count, or `width: N` for one canonical
/// integer. A missing count is the process core count. `width:2` (no space)
/// is not a marker. Leading zeros are not a count. There is no upper bound.
pub fn marker_width(reply: &str) -> Option<usize> {
    let first = reply.split('\n').next().unwrap_or(reply);
    let first = first.strip_suffix('\r').unwrap_or(first);
    let rest = first.strip_prefix("width:")?;
    if rest.is_empty() || rest.bytes().all(|byte| byte == b' ') {
        return Some(usable_cores());
    }
    let rest = rest.strip_prefix(' ')?;
    if rest.is_empty() {
        return Some(usable_cores());
    }
    if !rest.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if rest.len() > 1 && rest.starts_with('0') {
        return None;
    }
    rest.parse().ok()
}

/// Published schedule on the usable core count.
pub fn run_width(k: usize, evidence: &str, incumbent: &str) -> String {
    run_width_recorded(k, evidence, incumbent, 0, "")
}

/// A positive `cores` replaces the detected core count for this call.
/// Zero uses the detected count. There is no upper bound. `case` is empty
/// for the published schedule. The other recorded cases are `same-aggregate`,
/// `repeat-session`, and `drop-rollout`.
pub fn run_width_recorded(k: usize, evidence: &str, incumbent: &str, cores: usize, case: &str) -> String {
    if k == 0 {
        return format!("width error: k=0 is not a positive width\nthreads started: no\n");
    }
    let case = case_of(case);
    let cores = cores_of(cores);
    let lines = evidence_lines(evidence);
    let mut scope_used = false;
    let mut join_ok = true;

    let base_jobs: Vec<usize> = (1..=k).collect();
    let (base_notes, base_scope, base_join) = map_ordered(&base_jobs, cores, |index| {
        probe_note(incumbent, &lines)
            .map(|note| (*index, note))
            .unwrap_or((*index, "none".to_string()))
    });
    scope_used |= base_scope;
    join_ok &= base_join;
    let mut rollouts: Vec<String> = Vec::new();
    let mut probe_rows: Vec<(String, String)> = Vec::new();
    for (index, note) in base_notes {
        let label = format!("base{index}");
        rollouts.push(label.clone());
        probe_rows.push((label, note));
    }

    let proposal_jobs: Vec<(usize, bool)> = (1..=k).flat_map(|index| [(index, true), (index, false)]).collect();
    let (proposals, proposal_scope, proposal_join) = map_ordered(&proposal_jobs, cores, |(index, invariant)| {
        let role = if *invariant { "invariant" } else { "domain" };
        let prefix = if *invariant { "inv" } else { "dom" };
        let offset = if *invariant { 0 } else { k };
        let label = format!("{prefix}{index}");
        let (body, kept) = accept_body(&label, incumbent, || proposal_body(incumbent, &lines, *index, offset, role));
        (label, body, kept)
    });
    scope_used |= proposal_scope;
    join_ok &= proposal_join;

    let mut sessions: Vec<String> = Vec::new();
    let mut pool: Vec<(String, String)> = Vec::new();
    let mut kept: Vec<String> = Vec::new();
    for (label, body, marked) in &proposals {
        sessions.push(label.clone());
        pool.push((label.clone(), body.clone()));
        if *marked {
            kept.push(label.clone());
        }
    }

    let (proposal_notes, note_scope, note_join) = map_ordered(&pool, cores, |(label, body)| {
        (label.clone(), probe_note(body, &lines).unwrap_or_else(|| "none".to_string()))
    });
    scope_used |= note_scope;
    join_ok &= note_join;
    for (label, note) in &proposal_notes {
        rollouts.push(label.clone());
        probe_rows.push((label.clone(), note.clone()));
    }

    let forced = match case {
        Case::SameAggregate => Some(aggregate_text(&pool, 1)),
        _ => None,
    };
    let notes = proposal_notes;
    let aggregate_jobs: Vec<usize> = (1..=k).collect();
    let (aggregates, aggregate_scope, aggregate_join) = map_ordered(&aggregate_jobs, cores, |index| {
        let label = format!("agg{index}");
        let pool_line = pool.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>().join(" ");
        let notes_line = notes
            .iter()
            .map(|(name, note)| format!("{name}:{note}"))
            .collect::<Vec<_>>()
            .join(" ");
        let (body, marked) = match &forced {
            Some(text) => accept_body(&label, incumbent, || text.clone()),
            None => accept_body(&label, incumbent, || aggregate_text(&pool, *index)),
        };
        (label, body, marked, pool_line, notes_line)
    });
    scope_used |= aggregate_scope;
    join_ok &= aggregate_join;

    let mut aggregate_bodies: Vec<(String, String)> = Vec::new();
    let mut pool_lines: Vec<String> = Vec::new();
    let mut note_lines: Vec<String> = Vec::new();
    for (label, body, marked, pool_line, notes_line) in &aggregates {
        sessions.push(label.clone());
        aggregate_bodies.push((label.clone(), body.clone()));
        if *marked {
            kept.push(label.clone());
        }
        pool_lines.push(format!("{label} pool {pool_line}"));
        note_lines.push(format!("{label} notes {notes_line}"));
    }

    let (aggregate_notes, aggregate_note_scope, aggregate_note_join) =
        map_ordered(&aggregate_bodies, cores, |(label, body)| {
            (label.clone(), probe_note(body, &lines).unwrap_or_else(|| "none".to_string()))
        });
    scope_used |= aggregate_note_scope;
    join_ok &= aggregate_note_join;
    for (label, note) in &aggregate_notes {
        rollouts.push(label.clone());
        probe_rows.push((label.clone(), note.clone()));
    }

    match case {
        Case::RepeatSession => {
            if let Some(label) = sessions.iter().find(|label| label.starts_with("inv")).cloned() {
                sessions.push(label);
            }
        }
        Case::DropRollout => {
            if let Some(index) = rollouts.iter().position(|label| label == "base2") {
                rollouts.remove(index);
            } else {
                rollouts.pop();
            }
        }
        Case::Published | Case::SameAggregate => {}
    }

    let diversity = line_diversity(&aggregate_bodies);
    let identity = schedule_identity(k, &sessions, &rollouts);
    render(
        k,
        cores,
        scope_used,
        join_ok,
        lines.len(),
        &sessions,
        &rollouts,
        &identity,
        &diversity,
        &kept,
        &pool_lines,
        &note_lines,
        &probe_rows,
    )
}

/// Pairwise line-Jaccard over aggregate bodies.
/// A line key is `body:` plus the non-empty line text. The aggregate name is
/// not part of the key, so identical text has identical keys.
/// The numbers are a record of this call. They are not a score.
pub fn line_diversity(named_bodies: &[(String, String)]) -> Diversity {
    let mut names: Vec<&str> = named_bodies.iter().map(|(name, _)| name.as_str()).collect();
    names.sort_unstable();
    if names.len() < 2 {
        return Diversity {
            n: names.len(),
            n_distinct: names.len(),
            mean_line_jaccard: format_jaccard(1.0),
        };
    }
    let mut sets = std::collections::BTreeMap::<&str, BTreeSet<String>>::new();
    for (name, body) in named_bodies {
        sets.insert(name.as_str(), line_keys(body));
    }
    let mut sims = Vec::new();
    for (index, left_name) in names.iter().enumerate() {
        for right_name in names.iter().skip(index + 1) {
            let left = &sets[left_name];
            let right = &sets[right_name];
            let union = left.union(right).count();
            let value = if union == 0 {
                1.0
            } else {
                left.intersection(right).count() as f64 / union as f64
            };
            sims.push(value);
        }
    }
    let mean = if sims.is_empty() {
        1.0
    } else {
        sims.iter().sum::<f64>() / sims.len() as f64
    };
    let mut distinct = BTreeSet::new();
    for (_, body) in named_bodies {
        distinct.insert(body.as_str());
    }
    Diversity {
        n: names.len(),
        n_distinct: distinct.len(),
        mean_line_jaccard: format_jaccard(mean),
    }
}

/// Refuse a repeated label in either list, a rollout count other than 4k,
/// or a session count other than 3k. Repeats are checked first.
/// The `Err` stays with this call.
pub fn schedule_identity(k: usize, sessions: &[String], rollouts: &[String]) -> Result<(), String> {
    if let Some(label) = first_repeat(sessions) {
        return Err(format!("repeated session label {label}"));
    }
    if let Some(label) = first_repeat(rollouts) {
        return Err(format!("repeated rollout label {label}"));
    }
    let expected_rollouts = k.saturating_mul(4);
    if rollouts.len() != expected_rollouts {
        return Err(format!("rollout count {} != {expected_rollouts}", rollouts.len()));
    }
    let expected_sessions = k.saturating_mul(3);
    if sessions.len() != expected_sessions {
        return Err(format!("session count {} != {expected_sessions}", sessions.len()));
    }
    Ok(())
}

/// The report has its own line `identity refused`.
pub fn refused(report: &str) -> bool {
    report.lines().any(|line| line == "identity refused")
}

pub fn usable_cores() -> usize {
    std::thread::available_parallelism().map(|count| count.get()).unwrap_or(1)
}

fn case_of(case: &str) -> Case {
    match case {
        "same-aggregate" => Case::SameAggregate,
        "repeat-session" => Case::RepeatSession,
        "drop-rollout" => Case::DropRollout,
        _ => Case::Published,
    }
}

fn cores_of(requested: usize) -> usize {
    if requested == 0 {
        usable_cores()
    } else {
        requested
    }
}

fn evidence_lines(evidence: &str) -> Vec<String> {
    evidence
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

fn proposal_body(incumbent: &str, lines: &[String], index: usize, offset: usize, role: &str) -> String {
    format!("{incumbent}\n{}", role_line(lines, index, offset, role))
}

fn role_line(lines: &[String], index: usize, offset: usize, role: &str) -> String {
    if lines.is_empty() {
        return format!("{role} {index} evidence line none");
    }
    let slot = (index + offset - 1) % lines.len();
    format!("evidence line {}: {}", slot + 1, lines[slot])
}

fn aggregate_text(pool: &[(String, String)], index: usize) -> String {
    let mut text = String::new();
    for (offset, (_, body)) in pool.iter().enumerate() {
        if offset > 0 {
            text.push('\n');
        }
        text.push_str(body);
    }
    text.push('\n');
    text.push_str(&index.to_string());
    text
}

fn valid_body(body: &str) -> bool {
    !body.is_empty() && !body.contains('\0') && body.len() <= BODY_LIMIT
}

fn accept_body(_label: &str, incumbent: &str, build: impl Fn() -> String) -> (String, bool) {
    let first = build();
    if valid_body(&first) {
        return (first, false);
    }
    let second = build();
    if valid_body(&second) {
        return (second, false);
    }
    (incumbent.to_string(), true)
}

fn probe_note(body: &str, lines: &[String]) -> Option<String> {
    let mut hits = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if !line.is_empty() && body.contains(line) {
            hits.push((index + 1).to_string());
        }
    }
    if hits.is_empty() {
        Some("none".to_string())
    } else {
        Some(hits.join(","))
    }
}

fn line_keys(body: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for raw in body.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.trim().is_empty() {
            continue;
        }
        keys.insert(format!("body:{line}"));
    }
    keys
}

fn first_repeat(labels: &[String]) -> Option<&str> {
    let mut seen = BTreeSet::new();
    for label in labels {
        if !seen.insert(label.as_str()) {
            return Some(label.as_str());
        }
    }
    None
}

fn format_jaccard(value: f64) -> String {
    let scaled = value * 10000.0;
    let floor = scaled.floor();
    let fraction = scaled - floor;
    let mut whole = if fraction > 0.5 {
        floor + 1.0
    } else if fraction < 0.5 {
        floor
    } else if (floor as i64) % 2 == 0 {
        floor
    } else {
        floor + 1.0
    };
    if !whole.is_finite() || whole < 0.0 {
        whole = 0.0;
    }
    format!("{:.4}", whole / 10000.0)
}

fn render(
    k: usize,
    cores: usize,
    scope_used: bool,
    join_ok: bool,
    evidence_lines: usize,
    sessions: &[String],
    rollouts: &[String],
    identity: &Result<(), String>,
    diversity: &Diversity,
    kept: &[String],
    pool_lines: &[String],
    note_lines: &[String],
    probe_rows: &[(String, String)],
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("k={k}"));
    lines.push(format!("cores={cores}"));
    lines.push(format!("scope={}", if scope_used { "yes" } else { "no" }));
    lines.push(format!("evidence_lines={evidence_lines}"));
    lines.push(format!("sessions {}", sessions.join(" ")));
    lines.push(format!("rollouts {}", rollouts.join(" ")));
    lines.push(format!("R={}", rollouts.len()));
    lines.push(format!("P={}", sessions.len()));
    match identity {
        Ok(()) => lines.push("identity held".to_string()),
        Err(reason) => {
            lines.push("identity refused".to_string());
            lines.push(format!("identity reason: {reason}"));
        }
    }
    lines.push(format!("labels sessions {}", sessions.join(" ")));
    lines.push(format!("labels rollouts {}", rollouts.join(" ")));
    lines.push(format!("n={}", diversity.n));
    lines.push(format!("n_distinct={}", diversity.n_distinct));
    lines.push(format!("mean_line_jaccard={}", diversity.mean_line_jaccard));
    if kept.is_empty() {
        lines.push("kept_base none".to_string());
    } else {
        lines.push(format!("kept_base {}", kept.join(" ")));
    }
    lines.extend(pool_lines.iter().cloned());
    lines.extend(note_lines.iter().cloned());
    let live: BTreeSet<&str> = rollouts.iter().map(String::as_str).collect();
    for (label, note) in probe_rows {
        if live.contains(label.as_str()) {
            lines.push(format!("probe {label} {note}"));
        }
    }
    lines.push(format!("worker_join={}", if join_ok { "ok" } else { "fallback" }));
    lines.push(format!("threads started: {}", if scope_used { "yes" } else { "no" }));
    lines.join("\n")
}

fn map_ordered<T, R, F>(items: &[T], cores: usize, step: F) -> (Vec<R>, bool, bool)
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let count = items.len();
    if count == 0 {
        return (Vec::new(), false, true);
    }
    let workers = count.min(cores.max(1));
    if workers == 1 {
        return (items.iter().map(|item| step(item)).collect(), false, true);
    }
    let scoped = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut inline = Vec::new();
        for worker in 0..workers {
            let step_ref = &step;
            let items_ref = items;
            match std::thread::Builder::new().spawn_scoped(scope, move || {
                let mut part = Vec::new();
                for index in (worker..count).step_by(workers) {
                    part.push((index, step_ref(&items_ref[index])));
                }
                part
            }) {
                Ok(handle) => handles.push(handle),
                Err(_) => {
                    let mut part = Vec::new();
                    for index in (worker..count).step_by(workers) {
                        part.push((index, step(&items[index])));
                    }
                    inline.extend(part);
                }
            }
        }
        let mut pairs = inline;
        let mut join_ok = true;
        for handle in handles {
            match handle.join() {
                Ok(part) => pairs.extend(part),
                Err(_) => join_ok = false,
            }
        }
        if !join_ok {
            return Err(());
        }
        pairs.sort_by_key(|(index, _)| *index);
        Ok(pairs.into_iter().map(|(_, value)| value).collect())
    });
    match scoped {
        Ok(values) => (values, true, true),
        Err(()) => (items.iter().map(|item| step(item)).collect(), true, false),
    }
}
