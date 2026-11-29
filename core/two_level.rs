//! Two-level harness records.
//! Task level composes a successor from the baseline and probe contrast.
//! The selector sees anonymised deliverables and does not read a score.
//! The harness level seals the deliverable, the reflection, the invariant,
//! and the domain-scope into `two-level.jsonl`. A later task reads that file.
//! Resume rebuilds those notes from the file alone.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const SCHEMA: &str = "two-level-1";
const FILE_NAME: &str = "two-level.jsonl";
const FILE_MAX: u64 = 4 * 1024 * 1024;
const LINE_CAP: usize = 64;
const RECORD_MAX: usize = 48 * 1024;
const PATH_MAX: usize = 1024;
const TEXT_MAX: usize = 12288;
const STATEMENT_MAX: usize = 2048;
const NOTE_MAX: usize = 3072;
const LESSON_MAX: usize = 3072;
const LABEL_MAX: usize = 16;
const CLIP: usize = 480;
const LEDGER_MAX: usize = 240;
const K_MAX: usize = 3;
const LINE_LIMIT: usize = 64;
const LINE_WIDTH: usize = 240;
const COMPONENTS: &[&str] = &[
    "tool guidance",
    "system prompt",
    "subagents",
    "guardrails",
    "plugins",
    "scripts",
    "memory",
    "skills",
];
const KINDS: &[&str] = &[
    "deliverable",
    "reflection",
    "invariant",
    "domain-scope",
    "lesson",
];

pub struct Input {
    pub task: String,
    pub incumbent: String,
    pub baseline: String,
    pub probe: String,
    pub invariants: Vec<String>,
    pub domains: Vec<String>,
}

pub struct Step {
    pub successor: String,
    pub report: String,
    pub revision: String,
    pub deliverable: String,
    pub reflection: String,
    pub invariant: String,
    pub domain_scope: String,
}

#[derive(Clone)]
enum Value {
    Text(String),
    Bool(bool),
    Num(u64),
}

struct Row {
    kind: String,
    revision: String,
    round: u64,
    fields: Vec<(String, Value)>,
}

struct Choice {
    label: String,
    body: String,
    overlap: usize,
}

pub fn contrast_step(root: &Path, input: &Input) -> Result<Step, String> {
    let _gate = gate();
    check_text("task", &input.task, TEXT_MAX)?;
    check_text("incumbent", &input.incumbent, TEXT_MAX)?;
    check_text("baseline", &input.baseline, TEXT_MAX)?;
    check_text("probe", &input.probe, TEXT_MAX)?;
    if input.invariants.len() > 16 || input.domains.len() > 16 {
        return Err("candidate list exceeds its cap".into());
    }
    for (index, statement) in input.invariants.iter().enumerate() {
        check_text(&format!("invariant {}", index + 1), statement, STATEMENT_MAX)?;
    }
    for (index, statement) in input.domains.iter().enumerate() {
        check_text(&format!("domain {}", index + 1), statement, STATEMENT_MAX)?;
    }
    let directory = open_store(root, true)?;
    let path = store_file(&directory)?;
    let existing = match read_document(&path) {
        Ok(document) => document,
        Err(error) if error == "absent" => String::new(),
        Err(error) => return Err(error),
    };
    let prior = parse_document(&existing)?;
    let round = prior.iter().filter(|row| row.kind == "lesson").count() as u64 + 1;
    let task_key = sha256_hex(input.task.as_bytes());
    let (shared, added, dropped, capped) = contrast(&input.baseline, &input.probe);
    let (invariants, domains, omitted) = scoped_candidates(&input.invariants, &input.domains);
    let slots = invariants.len().max(domains.len()).max(1);
    let fallback_invariant = "Keep the behavior that the baseline and the probe shared.";
    let fallback_domain = "Domain scope is bound to this task key.";
    let mut built = Vec::new();
    let mut successors = Vec::new();
    for index in 0..slots {
        let invariant = invariants.get(index).map(String::as_str).unwrap_or(fallback_invariant);
        let domain = domains.get(index).map(String::as_str).unwrap_or(fallback_domain);
        let (successor, overlap) = compose_one(
            &input.incumbent,
            &shared,
            &dropped,
            &added,
            invariant,
            domain,
            &input.task,
        );
        let successor = bound_successor(&successor)?;
        let body = scrub_anonymised(&clip_text(&anonymise(&successor, &input.task), TEXT_MAX), &input.task)?;
        built.push((format!("D{}", index + 1), body, overlap));
        successors.push(successor);
    }
    let selected = select(&built);
    let successor = successors[selected].clone();
    let mut sealed_invariants = Vec::new();
    for index in 0..slots {
        let statement = invariants.get(index).map(String::as_str).unwrap_or(fallback_invariant);
        if !sealed_invariants.iter().any(|seen: &String| seen == statement) {
            sealed_invariants.push(statement.to_string());
        }
    }
    let mut sealed_domains = Vec::new();
    for index in 0..slots {
        let statement = domains.get(index).map(String::as_str).unwrap_or(fallback_domain);
        if !sealed_domains.iter().any(|seen: &String| seen == statement) {
            sealed_domains.push(statement.to_string());
        }
    }
    let mut previous = prior.last().map(|row| row.revision.clone()).unwrap_or_default();
    let first_previous = previous.clone();
    let mut lines = Vec::new();
    let mut invariant_revision = String::new();
    let mut invariant_clip = String::new();
    for statement in &sealed_invariants {
        let component = component_of(statement, "system prompt");
        let stored = clip_text(&anonymise(statement, &input.task), STATEMENT_MAX);
        let (line, revision) = seal(
            &previous,
            &[
                ("kind", Value::Text("invariant".into())),
                ("component", Value::Text(component)),
                ("statement", Value::Text(stored)),
                ("scope", Value::Text("invariant".into())),
                ("round", Value::Num(round)),
            ],
        )?;
        invariant_revision = revision.clone();
        invariant_clip = ledger_clip(&revision, statement);
        previous = revision;
        lines.push(line);
    }
    let mut domain_revision = String::new();
    let mut domain_clip = String::new();
    for statement in &sealed_domains {
        let component = component_of(statement, "skills");
        let stored = clip_text(&anonymise(statement, &input.task), STATEMENT_MAX);
        let (line, revision) = seal(
            &previous,
            &[
                ("kind", Value::Text("domain-scope".into())),
                ("component", Value::Text(component)),
                ("statement", Value::Text(stored.clone())),
                ("scope", Value::Text("domain".into())),
                ("task_key", Value::Text(task_key.clone())),
                ("round", Value::Num(round)),
            ],
        )?;
        domain_revision = revision.clone();
        domain_clip = ledger_clip(&revision, &format!("domain-scope {stored}"));
        previous = revision;
        lines.push(line);
    }
    let mut deliverable_revision = String::new();
    let mut deliverable_clip = String::new();
    let mut deliverable_lines = Vec::new();
    for (index, (label, body, overlap)) in built.iter().enumerate() {
        let chosen = index == selected;
        let (line, revision) = seal(
            &previous,
            &[
                ("kind", Value::Text("deliverable".into())),
                ("label", Value::Text(label.clone())),
                ("body", Value::Text(body.clone())),
                ("body_digest", Value::Text(sha256_hex(body.as_bytes()))),
                ("selected", Value::Bool(chosen)),
                ("overlap", Value::Num(*overlap as u64)),
                ("task_key", Value::Text(task_key.clone())),
                ("round", Value::Num(round)),
            ],
        )?;
        deliverable_lines.push(format!(
            "deliverable {label} selected {chosen} overlap {overlap} revision {revision}"
        ));
        if chosen {
            deliverable_revision = revision.clone();
            deliverable_clip = ledger_clip(&revision, &format!("{label} {body}"));
        }
        previous = revision;
        lines.push(line);
    }
    let adopted = adopted_lines(&added, invariants.get(selected).map(String::as_str).unwrap_or(fallback_invariant), &input.task);
    let reflection_note = format!(
        "The probe added {} lines and dropped {} lines. Shared lines kept: {}. Selected {} by contrast overlap {}. Invariant scope applies across tasks. Domain scope is bound to this task key.",
        added.len(),
        dropped.len(),
        shared.iter().filter(|line| !line.contains(&input.task)).count(),
        built[selected].0,
        built[selected].2
    );
    let reflection_note = clip_text(&reflection_note, NOTE_MAX);
    let (reflection_line, reflection_revision) = seal(
        &previous,
        &[
            ("kind", Value::Text("reflection".into())),
            ("note", Value::Text(reflection_note.clone())),
            ("deliverable_revision", Value::Text(deliverable_revision.clone())),
            ("task_key", Value::Text(task_key.clone())),
            ("round", Value::Num(round)),
        ],
    )?;
    previous = reflection_revision.clone();
    lines.push(reflection_line);
    let harness = anonymise(&successor, &input.task);
    let harness = clip_text(&harness, TEXT_MAX);
    let lesson = clip_text(
        &format!(
            "Lessons the contrast supports: {reflection_note} Adopted deliverable revision {deliverable_revision}."
        ),
        LESSON_MAX,
    );
    let (lesson_line, lesson_revision) = seal(
        &previous,
        &[
            ("kind", Value::Text("lesson".into())),
            ("task_key", Value::Text(task_key.clone())),
            ("harness", Value::Text(harness.clone())),
            ("harness_digest", Value::Text(sha256_hex(harness.as_bytes()))),
            ("lesson", Value::Text(lesson)),
            ("deliverable_revision", Value::Text(deliverable_revision.clone())),
            ("reflection_revision", Value::Text(reflection_revision.clone())),
            ("round", Value::Num(round)),
        ],
    )?;
    lines.push(lesson_line);
    if prior.len() + lines.len() > LINE_CAP {
        return Err("two-level line cap reached; history was kept and no line was dropped".into());
    }
    let mut chunk = String::new();
    for line in &lines {
        chunk.push_str(line);
        chunk.push('\n');
    }
    if existing.len().saturating_add(chunk.len()) as u64 > FILE_MAX {
        return Err("two-level store exceeds its size cap; history was kept and no line was dropped".into());
    }
    append_chunk(&path, &existing, &chunk)?;
    let reread = read_document(&path)?;
    if reread != format!("{existing}{chunk}") {
        return Err("two-level append did not preserve existing history".into());
    }
    let verified = parse_document(&reread)?;
    if verified.len() != prior.len() + lines.len() {
        return Err("two-level append did not preserve existing history".into());
    }
    let mut report = Vec::new();
    report.push("contrast successor composed".to_string());
    report.push(format!(
        "selected {} by contrast overlap {}",
        built[selected].0, built[selected].2
    ));
    report.push("selector input omitted the task text".to_string());
    report.push(format!("successor bytes {}", successor.len()));
    report.push(format!("harness_digest {}", sha256_hex(successor.as_bytes())));
    report.push(format!("stored harness digest {}", sha256_hex(harness.as_bytes())));
    report.push(format!("lesson revision {lesson_revision}"));
    report.push(format!("deliverable revision {deliverable_revision}"));
    report.push(format!("reflection revision {reflection_revision}"));
    report.push(format!("invariant revision {invariant_revision}"));
    report.push(format!("domain-scope revision {domain_revision}"));
    if first_previous.is_empty() {
        report.push("previous absent".to_string());
    } else {
        report.push(format!("previous {first_previous}"));
    }
    report.push(format!("round {round}"));
    report.push(format!("records {}", verified.len()));
    report.push(format!("shared {}", shared.len()));
    report.push(format!("added {}", added.len()));
    report.push(format!("dropped {}", dropped.len()));
    report.push(format!("adopted {}", adopted.len()));
    report.push(format!("k {slots}"));
    report.extend(deliverable_lines);
    if capped {
        report.push("observation lines were capped".to_string());
    }
    if omitted.is_empty() {
        report.push("every supplied candidate was stored".to_string());
    } else {
        report.push("later candidates were not stored".to_string());
        report.extend(omitted);
    }
    report.push("task text excluded from adopted contrast".to_string());
    report.push("chain verified".to_string());
    Ok(Step {
        successor,
        report: report.join("\n"),
        revision: lesson_revision,
        deliverable: deliverable_clip,
        reflection: ledger_clip(&reflection_revision, &reflection_note),
        invariant: invariant_clip,
        domain_scope: domain_clip,
    })
}

pub fn lesson_section(root: &Path, task: &str) -> Result<String, String> {
    let _gate = gate();
    check_text("task", task, TEXT_MAX)?;
    let directory = match open_store(root, false) {
        Ok(directory) => directory,
        Err(error) if error == "absent" => return Ok(String::new()),
        Err(error) => return Err(unchanged(error)),
    };
    let path = store_file(&directory)?;
    let document = match read_document(&path) {
        Ok(document) => document,
        Err(error) if error == "absent" => return Ok(String::new()),
        Err(error) => return Err(unchanged(error)),
    };
    if document.is_empty() {
        return Ok(String::new());
    }
    let rows = parse_document(&document).map_err(unchanged)?;
    Ok(render_lesson(&rows, task))
}

pub fn resume_notes(root: &Path) -> Result<String, String> {
    let _gate = gate();
    let directory = open_store(root, false).map_err(|error| {
        if error == "absent" {
            "resume needs the sealed two-level records; existing history was left unchanged".into()
        } else {
            unchanged(error)
        }
    })?;
    let path = store_file(&directory)?;
    let document = read_document(&path).map_err(|error| {
        if error == "absent" {
            "resume needs the sealed two-level records; existing history was left unchanged".into()
        } else {
            unchanged(error)
        }
    })?;
    if document.is_empty() {
        return Err("resume needs the sealed two-level records; existing history was left unchanged".into());
    }
    let rows = parse_document(&document).map_err(unchanged)?;
    let mut lines = Vec::new();
    for row in &rows {
        match row.kind.as_str() {
            "deliverable" => lines.push(format!(
                "deliverable {} selected {} revision {} round {}",
                text_field(row, "label")?,
                bool_field(row, "selected")?,
                row.revision,
                row.round
            )),
            "reflection" => lines.push(format!(
                "reflection revision {} round {} {}",
                row.revision,
                row.round,
                clip_text(&text_field(row, "note")?, CLIP)
            )),
            "invariant" => lines.push(format!(
                "invariant revision {} round {} {}",
                row.revision,
                row.round,
                clip_text(&text_field(row, "statement")?, CLIP)
            )),
            "domain-scope" => lines.push(format!(
                "domain-scope revision {} round {} {}",
                row.revision,
                row.round,
                clip_text(&text_field(row, "statement")?, CLIP)
            )),
            "lesson" => lines.push(format!(
                "adopted harness digest {} round {}",
                text_field(row, "harness_digest")?,
                row.round
            )),
            _ => return Err("two-level record kind is not a sealed lesson field".into()),
        }
    }
    Ok(lines.join("\n"))
}

fn scoped_candidates(invariants: &[String], domains: &[String]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut omitted = Vec::new();
    let (invariants, extra) = take_k(invariants);
    for name in extra {
        omitted.push(format!("omitted invariant {name}"));
    }
    let (domains, extra) = take_k(domains);
    for name in extra {
        omitted.push(format!("omitted domain {name}"));
    }
    (invariants, domains, omitted)
}

fn take_k(items: &[String]) -> (Vec<String>, Vec<String>) {
    let mut kept = Vec::new();
    let mut omitted = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if index < K_MAX {
            kept.push(item.clone());
        } else {
            omitted.push(format!("candidate {}", index + 1));
        }
    }
    (kept, omitted)
}

fn contrast(baseline: &str, probe: &str) -> (Vec<String>, Vec<String>, Vec<String>, bool) {
    let (base_lines, base_capped) = observation_lines(baseline);
    let (probe_lines, probe_capped) = observation_lines(probe);
    let shared: Vec<String> = probe_lines
        .iter()
        .filter(|line| base_lines.iter().any(|other| other == *line))
        .cloned()
        .collect();
    let added: Vec<String> = probe_lines
        .iter()
        .filter(|line| !base_lines.iter().any(|other| other == *line))
        .cloned()
        .collect();
    let dropped: Vec<String> = base_lines
        .iter()
        .filter(|line| !probe_lines.iter().any(|other| other == *line))
        .cloned()
        .collect();
    (shared, added, dropped, base_capped || probe_capped)
}

fn observation_lines(text: &str) -> (Vec<String>, bool) {
    let mut lines = Vec::new();
    let mut capped = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if lines.len() >= LINE_LIMIT {
            capped = true;
            break;
        }
        let mut owned = line.to_string();
        if owned.chars().count() > LINE_WIDTH {
            owned = clip_text(&owned, LINE_WIDTH);
            capped = true;
        }
        lines.push(owned);
    }
    (lines, capped)
}

fn compose_one(
    incumbent: &str,
    shared: &[String],
    dropped: &[String],
    added: &[String],
    invariant: &str,
    domain: &str,
    task: &str,
) -> (String, usize) {
    let mut lines = Vec::new();
    for raw in incumbent.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if dropped.iter().any(|item| item == line) {
            continue;
        }
        lines.push(line.to_string());
    }
    lines.push("Keep the behavior that the baseline and the probe shared.".into());
    let shared_kept: Vec<&String> = shared.iter().filter(|line| !line.contains(task)).take(8).collect();
    for line in &shared_kept {
        lines.push(format!("- {line}"));
    }
    lines.push("Adopt the probe behavior that the invariant names.".into());
    let adopted = matching(added, invariant, task);
    let adopted_kept: Vec<&String> = adopted.into_iter().take(8).collect();
    let overlap = shared_kept.len() + adopted_kept.len();
    for line in &adopted_kept {
        lines.push(format!("- {line}"));
    }
    lines.push("Domain scope stays on this task.".into());
    for line in matching(added, domain, task).into_iter().take(8) {
        lines.push(format!("- {line}"));
    }
    (lines.join("\n"), overlap)
}

fn matching<'a>(added: &'a [String], statement: &str, task: &str) -> Vec<&'a String> {
    added
        .iter()
        .filter(|line| !line.contains(task) && shares(line, statement))
        .collect()
}

fn adopted_lines(added: &[String], statement: &str, task: &str) -> Vec<String> {
    matching(added, statement, task).into_iter().take(8).cloned().collect()
}

fn shares(line: &str, statement: &str) -> bool {
    let keys = words(statement);
    words(line).iter().any(|word| keys.iter().any(|key| key == word))
}

fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            current.push(ch.to_ascii_lowercase());
        } else if current.len() >= 4 {
            out.push(std::mem::take(&mut current));
        } else {
            current.clear();
        }
    }
    if current.len() >= 4 {
        out.push(current);
    }
    out
}

fn select(built: &[(String, String, usize)]) -> usize {
    let choices: Vec<Choice> = built
        .iter()
        .map(|(label, body, overlap)| Choice {
            label: label.clone(),
            body: body.clone(),
            overlap: *overlap,
        })
        .collect();
    let mut best = 0usize;
    for index in 1..choices.len() {
        let better = choices[index].overlap > choices[best].overlap
            || (choices[index].overlap == choices[best].overlap && choices[index].body.len() < choices[best].body.len())
            || (choices[index].overlap == choices[best].overlap
                && choices[index].body.len() == choices[best].body.len()
                && choices[index].label < choices[best].label);
        if better {
            best = index;
        }
    }
    best
}

const PLACEHOLDER: &str = "[task]";

/// Redaction writes `[task]`. A task that is itself a piece of that marker
/// still matches afterwards, including inside the canned line
/// "Domain scope stays on this task." Those hits are the marker. A hit that
/// sits outside the marker is a leftover of the user's task text.
fn scrub_anonymised(body: &str, task: &str) -> Result<String, String> {
    if placeholder_holds(task) {
        let mut body = body.to_string();
        if task_leaks(&body, task) {
            body = clip_text(&redact_outside_placeholder(&body, task), TEXT_MAX);
        }
        if task_leaks(&body, task) {
            return Err("anonymised deliverable still contains the task text".into());
        }
        return Ok(body);
    }
    let mut body = body.to_string();
    if body.contains(task) {
        body = clip_text(&body.replace(task, PLACEHOLDER), TEXT_MAX);
    }
    if body.contains(task) {
        return Err("anonymised deliverable still contains the task text".into());
    }
    Ok(body)
}

fn placeholder_holds(task: &str) -> bool {
    !task.is_empty() && PLACEHOLDER.contains(task)
}

fn task_leaks(body: &str, task: &str) -> bool {
    if task.is_empty() {
        return false;
    }
    let mut index = 0;
    while index < body.len() {
        if body[index..].starts_with(task) && !inside_placeholder(body, index, index + task.len()) {
            return true;
        }
        let Some(ch) = body[index..].chars().next() else {
            break;
        };
        index += ch.len_utf8();
    }
    false
}

fn inside_placeholder(body: &str, start: usize, end: usize) -> bool {
    let marker = PLACEHOLDER.as_bytes();
    let bytes = body.as_bytes();
    let marker_len = marker.len();
    if end < start || end > bytes.len() {
        return false;
    }
    let mut at = start.saturating_sub(marker_len - 1);
    while at <= start && at + marker_len <= bytes.len() {
        if &bytes[at..at + marker_len] == marker && start >= at && end <= at + marker_len {
            return true;
        }
        at += 1;
    }
    false
}

fn redact_outside_placeholder(body: &str, task: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut index = 0;
    while index < body.len() {
        if body[index..].starts_with(task) && !inside_placeholder(body, index, index + task.len()) {
            out.push_str(PLACEHOLDER);
            index += task.len();
            continue;
        }
        let Some(ch) = body[index..].chars().next() else {
            break;
        };
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

fn anonymise(body: &str, task: &str) -> String {
    if task.is_empty() {
        return body.to_string();
    }
    body.replace(task, PLACEHOLDER)
}

fn bound_successor(text: &str) -> Result<String, String> {
    if text.contains('\0') {
        return Err("successor contains NUL".into());
    }
    if text.len() <= TEXT_MAX {
        return Ok(text.to_string());
    }
    Ok(clip_text(text, TEXT_MAX))
}

fn component_of(statement: &str, default: &str) -> String {
    let lower = statement.to_ascii_lowercase();
    for name in COMPONENTS {
        if lower.contains(name) {
            return (*name).to_string();
        }
    }
    default.to_string()
}

fn ledger_clip(revision: &str, body: &str) -> String {
    let prefix = format!("{revision} ");
    let room = LEDGER_MAX.saturating_sub(prefix.len());
    let body = body.replace(['\n', '\r'], " ");
    format!("{prefix}{}", clip_text(&body, room))
}

fn clip_text(text: &str, limit: usize) -> String {
    let mut end = text.len().min(limit);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

fn render_lesson(rows: &[Row], task: &str) -> String {
    let want = sha256_hex(task.as_bytes());
    let mut lessons: Vec<&Row> = rows.iter().filter(|row| row.kind == "lesson").collect();
    if lessons.is_empty() {
        return String::new();
    }
    lessons.reverse();
    lessons.truncate(4);
    let mut lines = vec![
        "TWO-LEVEL HARNESS".to_string(),
        "These records are a sealed lesson from an earlier task. They do not outrank the current task, its permissions, or the base harness.".to_string(),
    ];
    for lesson in lessons {
        let key = text_of(lesson, "task_key");
        let relation = if key == want {
            "indexed key matches this task"
        } else {
            "indexed key is from another task"
        };
        let round = lesson.round;
        lines.push(format!(
            "- historical entry · {relation} · key {key} · revision {}",
            lesson.revision
        ));
        lines.push(format!(
            "  Adopted harness (historical) · digest {}: {}",
            text_of(lesson, "harness_digest"),
            clip_text(&text_of(lesson, "harness"), CLIP)
        ));
        lines.push(format!(
            "  Evidence lesson: {}",
            clip_text(&text_of(lesson, "lesson"), CLIP)
        ));
        for row in rows.iter().filter(|row| row.kind == "deliverable" && row.round == round) {
            lines.push(format!(
                "  Deliverable {} revision {} selected {}: {}",
                text_of(row, "label"),
                row.revision,
                bool_of(row, "selected"),
                clip_text(&text_of(row, "body"), CLIP)
            ));
        }
        for row in rows.iter().filter(|row| row.kind == "reflection" && row.round == round) {
            lines.push(format!(
                "  Reflection revision {}: {}",
                row.revision,
                clip_text(&text_of(row, "note"), CLIP)
            ));
        }
        for row in rows.iter().filter(|row| row.kind == "invariant" && row.round == round) {
            lines.push(format!(
                "  Invariant scope: {}",
                clip_text(&text_of(row, "statement"), CLIP)
            ));
        }
        for row in rows.iter().filter(|row| row.kind == "domain-scope" && row.round == round) {
            let domain_relation = if text_of(row, "task_key") == want {
                "indexed key matches this task"
            } else {
                "indexed key is from another task"
            };
            lines.push(format!(
                "  Domain scope: {domain_relation}: {}",
                clip_text(&text_of(row, "statement"), CLIP)
            ));
        }
    }
    format!("\n{}", lines.join("\n"))
}

fn seal(previous: &str, body: &[(&str, Value)]) -> Result<(String, String), String> {
    let mut fields = vec![
        ("schema".to_string(), Value::Text(SCHEMA.into())),
        ("previous".to_string(), Value::Text(previous.into())),
    ];
    for (key, value) in body {
        fields.push(((*key).to_string(), value.clone()));
    }
    let revision = sha256_hex(canonical(&fields).as_bytes());
    fields.push(("revision".to_string(), Value::Text(revision.clone())));
    let line = canonical(&fields);
    if line.len() > RECORD_MAX || line.contains('\n') {
        return Err("two-level record exceeds the record cap; history was kept and no line was dropped".into());
    }
    Ok((line, revision))
}

fn canonical(fields: &[(String, Value)]) -> String {
    let mut out = String::from("{");
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&quote(key));
        out.push(':');
        out.push_str(&emit_value(value));
    }
    out.push('}');
    out
}

fn emit_value(value: &Value) -> String {
    match value {
        Value::Text(text) => quote(text),
        Value::Bool(bit) => bit.to_string(),
        Value::Num(number) => number.to_string(),
    }
}

fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{code:04x}", code = ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn parse_document(document: &str) -> Result<Vec<Row>, String> {
    if document.len() as u64 > FILE_MAX {
        return Err("two-level store exceeds its size cap".into());
    }
    if document.is_empty() {
        return Ok(Vec::new());
    }
    if !document.ends_with('\n') {
        return Err("two-level document is torn".into());
    }
    let lines: Vec<&str> = document.lines().collect();
    if lines.len() > LINE_CAP {
        return Err("two-level store exceeds its line cap; history was kept and no line was dropped".into());
    }
    let mut rows = Vec::new();
    let mut previous = String::new();
    for line in lines {
        if line.is_empty() {
            return Err("two-level store contains a blank line".into());
        }
        if line.len() > RECORD_MAX {
            return Err("two-level record exceeds the record cap".into());
        }
        let fields = parse_object(line)?;
        let revision = linked(&fields, &previous)?;
        let kind = text_in(&fields, "kind")?;
        let round = num_in(&fields, "round")?;
        previous = revision.clone();
        rows.push(Row { kind, revision, round, fields });
    }
    cross_check(&rows)?;
    Ok(rows)
}

fn linked(fields: &[(String, Value)], expected: &str) -> Result<String, String> {
    if text_in(fields, "schema")? != SCHEMA {
        return Err("two-level record schema is not two-level-1".into());
    }
    let previous = text_in(fields, "previous")?;
    if previous != expected {
        return Err("two-level previous link does not match the preceding record".into());
    }
    let revision = text_in(fields, "revision")?;
    if !hex64(&revision) {
        return Err("two-level record is missing its content digest".into());
    }
    let mut body = Vec::new();
    for (key, value) in fields {
        if key != "revision" {
            body.push((key.clone(), value.clone()));
        }
    }
    let actual = sha256_hex(canonical(&body).as_bytes());
    if actual != revision {
        return Err("two-level record digest does not match its body".into());
    }
    validate_kind(fields)?;
    Ok(revision)
}

fn validate_kind(fields: &[(String, Value)]) -> Result<(), String> {
    let kind = text_in(fields, "kind")?;
    if !KINDS.contains(&kind.as_str()) {
        return Err("two-level record kind is not a sealed lesson field".into());
    }
    let round = num_in(fields, "round")?;
    if round == 0 || round > 100_000 {
        return Err("two-level round is outside the record cap".into());
    }
    match kind.as_str() {
        "deliverable" => {
            let label = bounded(fields, "label", LABEL_MAX)?;
            if !label.starts_with('D') || !label[1..].bytes().all(|byte| byte.is_ascii_digit()) {
                return Err("deliverable label must be a D index".into());
            }
            let body = bounded(fields, "body", TEXT_MAX)?;
            let digest = text_in(fields, "body_digest")?;
            if !hex64(&digest) || digest != sha256_hex(body.as_bytes()) {
                return Err("deliverable digest does not match its body".into());
            }
            let _selected = bool_in(fields, "selected")?;
            let overlap = num_in(fields, "overlap")?;
            if overlap > 10_000 {
                return Err("deliverable overlap is outside the record cap".into());
            }
            hex_key(fields, "task_key")?;
        }
        "reflection" => {
            bounded(fields, "note", NOTE_MAX)?;
            hex_key(fields, "deliverable_revision")?;
            hex_key(fields, "task_key")?;
        }
        "invariant" => {
            component_field(fields)?;
            bounded(fields, "statement", STATEMENT_MAX)?;
            if text_in(fields, "scope")? != "invariant" {
                return Err("invariant scope must be invariant".into());
            }
        }
        "domain-scope" => {
            component_field(fields)?;
            bounded(fields, "statement", STATEMENT_MAX)?;
            if text_in(fields, "scope")? != "domain" {
                return Err("domain-scope must be domain".into());
            }
            hex_key(fields, "task_key")?;
        }
        "lesson" => {
            hex_key(fields, "task_key")?;
            let harness = bounded(fields, "harness", TEXT_MAX)?;
            let digest = text_in(fields, "harness_digest")?;
            if !hex64(&digest) || digest != sha256_hex(harness.as_bytes()) {
                return Err("lesson harness digest does not match the stored harness".into());
            }
            bounded(fields, "lesson", LESSON_MAX)?;
            hex_key(fields, "deliverable_revision")?;
            hex_key(fields, "reflection_revision")?;
        }
        _ => return Err("two-level record kind is not a sealed lesson field".into()),
    }
    Ok(())
}

fn cross_check(rows: &[Row]) -> Result<(), String> {
    for row in rows {
        if row.kind == "reflection" {
            let revision = text_field(row, "deliverable_revision")?;
            if !rows.iter().any(|item| item.kind == "deliverable" && item.revision == revision) {
                return Err("reflection names a deliverable that is not in the chain".into());
            }
        }
        if row.kind == "lesson" {
            let deliverable = text_field(row, "deliverable_revision")?;
            let reflection = text_field(row, "reflection_revision")?;
            if !rows.iter().any(|item| item.kind == "deliverable" && item.revision == deliverable) {
                return Err("lesson names a deliverable that is not in the chain".into());
            }
            if !rows.iter().any(|item| item.kind == "reflection" && item.revision == reflection) {
                return Err("lesson names a reflection that is not in the chain".into());
            }
        }
    }
    Ok(())
}

fn component_field(fields: &[(String, Value)]) -> Result<(), String> {
    let component = text_in(fields, "component")?;
    if !COMPONENTS.contains(&component.as_str()) {
        return Err("component must be one of the eight editable components".into());
    }
    Ok(())
}

fn bounded(fields: &[(String, Value)], key: &str, max: usize) -> Result<String, String> {
    let value = text_in(fields, key)?;
    if value.is_empty() || value.len() > max || value.contains('\0') {
        return Err(format!("{key} must be bounded text"));
    }
    Ok(value)
}

fn hex_key(fields: &[(String, Value)], key: &str) -> Result<(), String> {
    let value = text_in(fields, key)?;
    if !hex64(&value) {
        return Err(format!("{key} must be 64 lowercase hexadecimal characters"));
    }
    Ok(())
}

fn text_in(fields: &[(String, Value)], key: &str) -> Result<String, String> {
    match fields.iter().find(|(name, _)| name == key) {
        Some((_, Value::Text(value))) => Ok(value.clone()),
        Some(_) => Err(format!("{key} must be text")),
        None => Err(format!("missing {key}")),
    }
}

fn bool_in(fields: &[(String, Value)], key: &str) -> Result<bool, String> {
    match fields.iter().find(|(name, _)| name == key) {
        Some((_, Value::Bool(value))) => Ok(*value),
        Some(_) => Err(format!("{key} must be a boolean")),
        None => Err(format!("missing {key}")),
    }
}

fn num_in(fields: &[(String, Value)], key: &str) -> Result<u64, String> {
    match fields.iter().find(|(name, _)| name == key) {
        Some((_, Value::Num(value))) => Ok(*value),
        Some(_) => Err(format!("{key} must be a number")),
        None => Err(format!("missing {key}")),
    }
}

fn text_field(row: &Row, key: &str) -> Result<String, String> {
    text_in(&row.fields, key)
}

fn bool_field(row: &Row, key: &str) -> Result<bool, String> {
    bool_in(&row.fields, key)
}

fn text_of(row: &Row, key: &str) -> String {
    text_field(row, key).unwrap_or_default()
}

fn bool_of(row: &Row, key: &str) -> bool {
    bool_field(row, key).unwrap_or(false)
}

fn parse_object(line: &str) -> Result<Vec<(String, Value)>, String> {
    let mut parser = Parser { text: line, index: 0 };
    parser.skip();
    parser.eat('{')?;
    let mut fields = Vec::new();
    parser.skip();
    if parser.peek() == Some('}') {
        parser.index += 1;
        parser.skip();
        if parser.index != parser.text.len() {
            return Err("two-level record is not one JSON object".into());
        }
        return Ok(fields);
    }
    loop {
        parser.skip();
        let key = parser.parse_string()?;
        if fields.iter().any(|(seen, _)| seen == &key) {
            return Err(format!("duplicate two-level field {key}"));
        }
        parser.skip();
        parser.eat(':')?;
        parser.skip();
        let value = parser.parse_value()?;
        fields.push((key, value));
        parser.skip();
        match parser.peek() {
            Some(',') => parser.index += 1,
            Some('}') => {
                parser.index += 1;
                break;
            }
            _ => return Err("two-level record is not one JSON object".into()),
        }
    }
    parser.skip();
    if parser.index != parser.text.len() {
        return Err("two-level record is not one JSON object".into());
    }
    Ok(fields)
}

struct Parser<'a> {
    text: &'a str,
    index: usize,
}

impl<'a> Parser<'a> {
    fn skip(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.index += 1;
        }
    }
    fn peek(&self) -> Option<char> {
        self.text[self.index..].chars().next()
    }
    fn eat(&mut self, expected: char) -> Result<(), String> {
        if self.peek() == Some(expected) {
            self.index += expected.len_utf8();
            return Ok(());
        }
        Err("two-level record is not one JSON object".into())
    }
    fn next_char(&mut self) -> Result<char, String> {
        let ch = self.peek().ok_or_else(|| "unterminated two-level string".to_string())?;
        self.index += ch.len_utf8();
        Ok(ch)
    }
    fn parse_string(&mut self) -> Result<String, String> {
        self.eat('"')?;
        let mut out = String::new();
        loop {
            let ch = self.next_char()?;
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self.next_char()?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let mut hex = String::new();
                            for _ in 0..4 {
                                hex.push(self.next_char()?);
                            }
                            let code = u32::from_str_radix(&hex, 16).map_err(|_| "bad unicode escape".to_string())?;
                            let decoded = char::from_u32(code).ok_or_else(|| "bad unicode escape".to_string())?;
                            out.push(decoded);
                        }
                        _ => return Err("bad string escape".into()),
                    }
                }
                ch if (ch as u32) < 0x20 => return Err("raw control in string".into()),
                ch => out.push(ch),
            }
        }
    }
    fn parse_value(&mut self) -> Result<Value, String> {
        match self.peek() {
            Some('"') => Ok(Value::Text(self.parse_string()?)),
            Some('t') => {
                self.eat_word("true")?;
                Ok(Value::Bool(true))
            }
            Some('f') => {
                self.eat_word("false")?;
                Ok(Value::Bool(false))
            }
            Some('0'..='9') => {
                let start = self.index;
                if self.peek() == Some('0') {
                    self.index += 1;
                    if matches!(self.peek(), Some('0'..='9')) {
                        return Err("two-level number must not have a leading zero".into());
                    }
                } else {
                    while matches!(self.peek(), Some('0'..='9')) {
                        self.index += 1;
                    }
                }
                let number = self.text[start..self.index].parse::<u64>().map_err(|_| "invalid number".to_string())?;
                Ok(Value::Num(number))
            }
            _ => Err("two-level record is not one JSON object".into()),
        }
    }
    fn eat_word(&mut self, word: &str) -> Result<(), String> {
        if self.text[self.index..].starts_with(word) {
            self.index += word.len();
            return Ok(());
        }
        Err("two-level record is not one JSON object".into())
    }
}

fn open_store(root: &Path, create: bool) -> Result<PathBuf, String> {
    let text = root.to_str().ok_or("two-level store path is not UTF-8")?;
    if text.is_empty() || text.len() > PATH_MAX || text.contains('\0') {
        return Err("two-level store path is empty or over the path cap".into());
    }
    match fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            Err("two-level store must be a real directory".into())
        }
        Ok(_) => Ok(root.to_path_buf()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => {
            fs::create_dir_all(root).map_err(|err| err.to_string())?;
            let created = fs::symlink_metadata(root).map_err(|err| err.to_string())?;
            if created.file_type().is_symlink() || !created.is_dir() {
                return Err("two-level store must be a real directory".into());
            }
            Ok(root.to_path_buf())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err("absent".into()),
        Err(error) => Err(error.to_string()),
    }
}

fn store_file(directory: &Path) -> Result<PathBuf, String> {
    let path = directory.join(FILE_NAME);
    if path.parent() != Some(directory) {
        return Err("two-level file must stay inside its store".into());
    }
    Ok(path)
}

fn read_document(path: &Path) -> Result<String, String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err("absent".into()),
        Err(error) => return Err(error.to_string()),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err("two-level store must be a regular non-symlink file".into());
        }
        Ok(meta) if meta.len() > FILE_MAX => return Err("two-level store exceeds its size cap".into()),
        Ok(_) => {}
    }
    let bytes = fs::read(path).map_err(|error| error.to_string())?;
    if bytes.len() as u64 > FILE_MAX {
        return Err("two-level store exceeds its size cap".into());
    }
    String::from_utf8(bytes).map_err(|_| "two-level store is not UTF-8".to_string())
}

fn append_chunk(path: &Path, before: &str, chunk: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err("two-level store must be a regular non-symlink file".into());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(131072 | 524288);
    }
    let mut file = options.open(path).map_err(|error| error.to_string())?;
    file.write_all(chunk.as_bytes()).map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())?;
    let after = fs::read_to_string(path).map_err(|error| error.to_string())?;
    if after != format!("{before}{chunk}") {
        return Err("two-level append did not preserve existing history".into());
    }
    Ok(())
}

fn check_text(name: &str, value: &str, max: usize) -> Result<(), String> {
    if value.is_empty() || value.len() > max || value.contains('\0') {
        return Err(format!("{name} must be non-empty text within the record cap"));
    }
    Ok(())
}

fn unchanged(error: String) -> String {
    if error.contains("unchanged") || error.contains("kept") {
        error
    } else {
        format!("{error}; existing history was left unchanged")
    }
}

fn hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn gate() -> std::sync::MutexGuard<'static, ()> {
    static GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    GATE.lock().unwrap_or_else(|error| error.into_inner())
}

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut hash: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).saturating_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.chunks(64) {
        let mut words = [0u32; 64];
        for index in 0..16 {
            let start = index * 4;
            words[index] = u32::from_be_bytes([
                chunk[start],
                chunk[start + 1],
                chunk[start + 2],
                chunk[start + 3],
            ]);
        }
        for index in 16..64 {
            let small = words[index - 15].rotate_right(7) ^ words[index - 15].rotate_right(18) ^ (words[index - 15] >> 3);
            let large = words[index - 2].rotate_right(17) ^ words[index - 2].rotate_right(19) ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(small)
                .wrapping_add(words[index - 7])
                .wrapping_add(large);
        }
        let mut a = hash[0];
        let mut b = hash[1];
        let mut c = hash[2];
        let mut d = hash[3];
        let mut e = hash[4];
        let mut f = hash[5];
        let mut g = hash[6];
        let mut h = hash[7];
        for index in 0..64 {
            let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(sum1)
                .wrapping_add(choose)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = sum0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        hash[0] = hash[0].wrapping_add(a);
        hash[1] = hash[1].wrapping_add(b);
        hash[2] = hash[2].wrapping_add(c);
        hash[3] = hash[3].wrapping_add(d);
        hash[4] = hash[4].wrapping_add(e);
        hash[5] = hash[5].wrapping_add(f);
        hash[6] = hash[6].wrapping_add(g);
        hash[7] = hash[7].wrapping_add(h);
    }
    let mut out = String::with_capacity(64);
    for word in hash {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

#[cfg(two_level_bin)]
fn main() {
    let code = match run_cli() {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    };
    std::process::exit(code);
}

#[cfg(two_level_bin)]
fn run_cli() -> Result<(), String> {
    let abc = sha256_hex(b"abc");
    if abc != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
        return Err(format!("sha256 self-check failed: {abc}"));
    }
    let empty = sha256_hex(b"");
    if empty != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
        return Err(format!("sha256 empty self-check failed: {empty}"));
    }
    let mut args = std::env::args().skip(1);
    let action = args.next().ok_or("usage: two-level compose STORE INPUTS | read STORE TASKFILE | resume STORE")?;
    let store = args.next().ok_or("missing store directory")?;
    match action.as_str() {
        "compose" => {
            let inputs = args.next().ok_or("missing inputs directory")?;
            let input = load_input(Path::new(&inputs))?;
            let step = contrast_step(Path::new(&store), &input)?;
            fs::write(Path::new(&store).join("successor.txt"), step.successor.as_bytes()).map_err(|error| error.to_string())?;
            println!("{}", step.report);
            Ok(())
        }
        "read" => {
            let task_file = args.next().ok_or("missing task file")?;
            let task = read_text(Path::new(&task_file))?;
            let section = lesson_section(Path::new(&store), &task)?;
            if section.is_empty() {
                println!("no historical experience section");
            } else {
                println!("{section}");
            }
            Ok(())
        }
        "resume" => {
            println!("{}", resume_notes(Path::new(&store))?);
            Ok(())
        }
        _ => Err("usage: two-level compose STORE INPUTS | read STORE TASKFILE | resume STORE".into()),
    }
}

#[cfg(two_level_bin)]
fn load_input(dir: &Path) -> Result<Input, String> {
    Ok(Input {
        task: read_text(&dir.join("task.txt"))?,
        incumbent: read_text(&dir.join("incumbent.txt"))?,
        baseline: read_text(&dir.join("baseline.txt"))?,
        probe: read_text(&dir.join("probe.txt"))?,
        invariants: numbered(dir, "invariant-")?,
        domains: numbered(dir, "domain-")?,
    })
}

#[cfg(two_level_bin)]
fn numbered(dir: &Path, prefix: &str) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(prefix) && name.ends_with(".txt") {
            names.push(name);
        }
    }
    names.sort();
    let mut out = Vec::new();
    for name in names {
        out.push(read_text(&dir.join(name))?);
    }
    Ok(out)
}

#[cfg(two_level_bin)]
fn read_text(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if bytes.len() > TEXT_MAX {
        return Err(format!("{} exceeds the text cap", path.display()));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8", path.display()))?;
    Ok(text.trim_end_matches(['\r', '\n']).to_string())
}
