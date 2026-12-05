//! In-memory reader over one run's stored trace.
//! The line list never leaves this process. A fixed controller issues list, find,
//! and read against that list only. The brief is merged from lines a read returned.
//! A find hit is not a quote. Nothing here writes a host file, spawns a process,
//! or registers a catalog tool. The action log stores names, needles, and ranges.
use super::*;

const BRIEF_MAX: usize = 6000;

struct Action {
    name: &'static str,
    needle: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
    lines: Option<usize>,
    sections: Vec<String>,
    returned: Vec<usize>,
}

struct ReadLine {
    number: usize,
    text: String,
}

pub(crate) fn prepare(run: &mut Json) {
    let (brief, actions) = produce(run);
    put(run, "trace_brief", s(&brief));
    put(run, "trace_actions", actions);
}

pub(crate) fn produce(run: &Json) -> (String, Json) {
    let lines = render(run);
    let (actions, read) = investigate(&lines);
    // The merge receives only the lines read returned, not the rendered dump.
    let brief = merge(&read, !lines.is_empty());
    (brief, Arr(actions.into_iter().map(action_json).collect()))
}

fn render(run: &Json) -> Vec<String> {
    let mut lines = Vec::new();
    push_section(&mut lines, "checks", check_lines(run));
    push_section(&mut lines, "replies", reply_lines(run));
    push_section(&mut lines, "tools", tool_lines(run));
    push_section(&mut lines, "requests", request_lines(run));
    lines
}

fn push_section(lines: &mut Vec<String>, name: &str, body: Vec<String>) {
    if body.is_empty() {
        return;
    }
    lines.push(format!("# {name}"));
    lines.extend(body);
}

fn check_lines(run: &Json) -> Vec<String> {
    let criteria = get(run, "response_checks");
    let mut lines = Vec::new();
    for (key, phase) in [
        ("baseline_score", "baseline"),
        ("probe_score", "probe"),
        ("replay_score", "replay"),
    ] {
        push_score_lines(&mut lines, phase, get(run, key), criteria);
    }
    push_score_lines(&mut lines, "first", get(get(run, "first_refinement"), "score"), criteria);
    lines
}

fn push_score_lines(lines: &mut Vec<String>, phase: &str, score: &Json, criteria: &Json) {
    if score == &Null {
        return;
    }
    let rows = array(score, "rows");
    if rows.is_empty() {
        return;
    }
    let identities = check_identities(criteria);
    for (index, row) in rows.iter().enumerate() {
        let bit = match row {
            Num(value) if value == "0" => 0,
            Num(value) if value == "1" => 1,
            _ => continue,
        };
        let status = if bit == 0 { "failed" } else { "passed" };
        let identity = identities.get(index);
        let method = identity.map(|item| item.method).unwrap_or("stored");
        let mut line = format!("phase={phase} step={index} row={bit} method={method} {status}");
        if let Some(identity) = identity {
            if let Some(field) = &identity.field {
                line.push_str(" field=");
                line.push_str(field);
            }
            if let Some(phrase) = &identity.phrase {
                line.push_str(" phrase=");
                line.push_str(phrase);
            }
        }
        lines.push(one_line(&line));
    }
}

struct Identity {
    method: &'static str,
    field: Option<String>,
    phrase: Option<String>,
}

fn check_identities(criteria: &Json) -> Vec<Identity> {
    if let Arr(phrases) = criteria {
        return phrases
            .iter()
            .filter_map(|phrase| phrase.text().ok())
            .map(|phrase| Identity {
                method: "phrases",
                field: None,
                phrase: Some(one_line(phrase)),
            })
            .collect();
    }
    match text(criteria, "method").as_str() {
        "json_fields" => match get(criteria, "fields") {
            Obj(fields) => fields
                .iter()
                .map(|(path, _)| Identity {
                    method: "json_fields",
                    field: Some(one_line(path)),
                    phrase: None,
                })
                .collect(),
            _ => Vec::new(),
        },
        "equals" => vec![Identity { method: "equals", field: None, phrase: None }],
        "sha256" => vec![Identity { method: "sha256", field: None, phrase: None }],
        "json" => vec![Identity { method: "json", field: None, phrase: None }],
        _ => Vec::new(),
    }
}

fn reply_lines(run: &Json) -> Vec<String> {
    let mut lines = Vec::new();
    push_reply(&mut lines, "baseline", &text(run, "baseline"));
    push_reply(&mut lines, "probe", &text(run, "probe"));
    push_reply(&mut lines, "replay", &text(run, "replay"));
    push_reply(&mut lines, "first", &text(get(run, "first_refinement"), "reply"));
    lines
}

fn push_reply(lines: &mut Vec<String>, phase: &str, reply: &str) {
    if reply.is_empty() {
        return;
    }
    for (index, line) in split_lines(reply).into_iter().enumerate() {
        lines.push(format!("phase={phase} step={index} kind=reply {line}"));
    }
}

fn tool_lines(run: &Json) -> Vec<String> {
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    let mut lines = Vec::new();
    for item in array(run, "tool_evidence") {
        let phase = text(&item, "phase");
        let step = counts.entry(phase.clone()).or_insert(0);
        let index = *step;
        *step += 1;
        let output = text(&item, "output");
        let parts = split_lines(&output);
        if parts.is_empty() {
            lines.push(format!("phase={phase} step={index} kind=tool"));
            continue;
        }
        for line in parts {
            lines.push(format!("phase={phase} step={index} kind=tool {line}"));
        }
    }
    lines
}

fn request_lines(run: &Json) -> Vec<String> {
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    let mut lines = Vec::new();
    for item in array(run, "observations") {
        let phase = text(&item, "phase");
        let outcome = text(&item, "outcome");
        let step = counts.entry(phase.clone()).or_insert(0);
        let index = *step;
        *step += 1;
        let mark = if outcome != "success" { " unsuccessful" } else { "" };
        lines.push(format!("phase={phase} step={index} kind=request outcome={outcome}{mark}"));
    }
    lines
}

fn split_lines(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split('\n').map(|line| one_line(line.trim_end_matches('\r'))).collect()
}

fn one_line(text: &str) -> String {
    text.chars().filter(|ch| *ch != '\n' && *ch != '\r' && *ch != '\0').collect()
}

fn investigate(lines: &[String]) -> (Vec<Action>, Vec<ReadLine>) {
    if lines.is_empty() {
        return (
            vec![Action {
                name: "list",
                needle: None,
                offset: None,
                limit: None,
                lines: Some(0),
                sections: Vec::new(),
                returned: Vec::new(),
            }],
            Vec::new(),
        );
    }
    let mut actions = Vec::new();
    let headers = section_headers(lines);
    actions.push(Action {
        name: "list",
        needle: None,
        offset: None,
        limit: None,
        lines: Some(lines.len()),
        sections: headers.iter().map(|(name, _)| (*name).to_string()).collect(),
        returned: headers.iter().map(|(_, number)| *number).collect(),
    });
    // Fixed order: checks, then non-success and tool-name lines, then reply lines.
    // Every find finishes before the first read. There is no action ceiling.
    let mut hits = Vec::new();
    for needle in ["row=0", "unsuccessful", "kind=tool"] {
        hits.extend(find(lines, needle, &mut actions));
    }
    for name in super::harness::TOOLS {
        if lines.iter().any(|line| mentions_tool(line, name)) {
            hits.extend(find(lines, name, &mut actions));
        }
    }
    hits.extend(find(lines, "kind=reply", &mut actions));
    let mut read = Vec::new();
    // The check section is the first read. A missing section records an empty read.
    if let Some((start, end)) = section_bounds(lines, "checks") {
        read.extend(read_span(lines, start, end, &mut actions));
    } else {
        actions.push(Action {
            name: "read",
            needle: None,
            offset: Some(0),
            limit: Some(0),
            lines: None,
            sections: Vec::new(),
            returned: Vec::new(),
        });
    }
    // One slice around each hit: the whole section that holds it. A read is not
    // shortened. The walk stops when this order is finished, not at a count.
    for hit in hits {
        if let Some((start, end)) = section_containing(lines, hit) {
            read.extend(read_span(lines, start, end, &mut actions));
        }
    }
    (actions, read)
}

fn find(lines: &[String], needle: &str, actions: &mut Vec<Action>) -> Vec<usize> {
    let returned = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains(needle))
        .map(|(index, _)| index + 1)
        .collect::<Vec<_>>();
    actions.push(Action {
        name: "find",
        needle: Some(needle.to_string()),
        offset: None,
        limit: None,
        lines: None,
        sections: Vec::new(),
        returned: returned.clone(),
    });
    returned
}

fn mentions_tool(line: &str, name: &str) -> bool {
    line.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_').any(|token| token == name)
}

fn section_headers(lines: &[String]) -> Vec<(&'static str, usize)> {
    let mut headers = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if let Some(name) = section_name(line) {
            headers.push((name, index + 1));
        }
    }
    headers
}

fn section_name(line: &str) -> Option<&'static str> {
    match line {
        "# checks" => Some("checks"),
        "# replies" => Some("replies"),
        "# tools" => Some("tools"),
        "# requests" => Some("requests"),
        _ => None,
    }
}

fn section_bounds(lines: &[String], name: &str) -> Option<(usize, usize)> {
    let start = lines.iter().position(|line| section_name(line) == Some(name))?;
    let end = lines
        .iter()
        .enumerate()
        .skip(start + 1)
        .find(|(_, line)| section_name(line).is_some())
        .map(|(index, _)| index)
        .unwrap_or(lines.len());
    Some((start, end))
}

fn section_containing(lines: &[String], number: usize) -> Option<(usize, usize)> {
    if number == 0 || number > lines.len() {
        return None;
    }
    let index = number - 1;
    let start = lines[..=index].iter().rposition(|line| section_name(line).is_some())?;
    let end = lines
        .iter()
        .enumerate()
        .skip(start + 1)
        .find(|(_, line)| section_name(line).is_some())
        .map(|(at, _)| at)
        .unwrap_or(lines.len());
    Some((start, end))
}

fn read_span(lines: &[String], start: usize, end: usize, actions: &mut Vec<Action>) -> Vec<ReadLine> {
    let end = end.min(lines.len());
    let start = start.min(end);
    // `limit` is the span the order asked for. It is not clipped to a line budget.
    let returned = (start..end).map(|index| index + 1).collect::<Vec<_>>();
    let read = returned
        .iter()
        .map(|number| ReadLine {
            number: *number,
            text: lines[*number - 1].clone(),
        })
        .collect::<Vec<_>>();
    actions.push(Action {
        name: "read",
        needle: None,
        offset: Some(start + 1),
        limit: Some(end - start),
        lines: None,
        sections: Vec::new(),
        returned,
    });
    read
}

fn merge(read: &[ReadLine], stored: bool) -> String {
    if !stored {
        return "no trace lines were stored".to_string();
    }
    if read.is_empty() {
        return "TRACE BRIEF\nthe walk finished and no read returned a line".to_string();
    }
    let mut brief = String::from("TRACE BRIEF");
    let mut quoted = std::collections::BTreeSet::new();
    for line in read {
        let unmet = line.text.contains("row=0") && line.text.contains(" failed");
        if !unmet {
            continue;
        }
        if let Some(sentence) = unmet_sentence(&line.text) {
            push_brief(&mut brief, &sentence);
        }
    }
    for line in read {
        if !line.text.contains("kind=reply") && !line.text.contains("kind=tool") {
            continue;
        }
        if !quoted.insert(line.number) {
            continue;
        }
        push_brief(&mut brief, &format!("quote line={}", line.number));
        push_brief(&mut brief, &line.text);
    }
    for line in read {
        if !line.text.contains("unsuccessful") {
            continue;
        }
        push_brief(&mut brief, &format!("ending {}", line.text));
    }
    cap_brief(brief)
}

fn unmet_sentence(line: &str) -> Option<String> {
    let phase = field_value(line, "phase=")?;
    let step = field_value(line, "step=")?;
    let method = field_value(line, "method=").unwrap_or("stored");
    if let Some(phrase) = line.split_once(" phrase=").map(|(_, phrase)| phrase) {
        if !phrase.is_empty() {
            return Some(format!("unmet check: phrase {phrase} phase={phase} step={step}"));
        }
    }
    if let Some(field) = field_value(line, "field=") {
        return Some(format!("unmet check: field {field} method {method} failed phase={phase} step={step}"));
    }
    if line.contains(" failed") {
        return Some(format!("unmet check: method {method} failed phase={phase} step={step}"));
    }
    None
}

fn field_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let (_, tail) = line.split_once(key)?;
    Some(tail.split_whitespace().next().unwrap_or(""))
}

fn push_brief(brief: &mut String, line: &str) {
    brief.push('\n');
    brief.push_str(line);
}

fn cap_brief(brief: String) -> String {
    if brief.chars().count() <= BRIEF_MAX {
        return brief;
    }
    brief.chars().take(BRIEF_MAX).collect()
}

fn action_json(action: Action) -> Json {
    let mut fields = vec![
        ("action", s(action.name)),
        ("returned", Arr(action.returned.into_iter().map(|number| Num(number.to_string())).collect())),
    ];
    if let Some(lines) = action.lines {
        fields.push(("lines", Num(lines.to_string())));
    }
    if !action.sections.is_empty() {
        fields.push(("sections", Arr(action.sections.into_iter().map(|name| s(&name)).collect())));
    }
    if let Some(needle) = action.needle {
        fields.push(("needle", s(&needle)));
    }
    if let Some(offset) = action.offset {
        fields.push(("offset", Num(offset.to_string())));
    }
    if let Some(limit) = action.limit {
        fields.push(("limit", Num(limit.to_string())));
    }
    obj(fields)
}
