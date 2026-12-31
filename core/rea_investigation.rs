//! Starts an REA investigation inside RLLM and keeps the session the view uses.
//! The calls are the live REA core: open the subject, inspect it, then build
//! the analysis view later steps read. This module does not reimplement REA.
use super::{nested_text, obj, parse, s, state_put, state_text, Json, Result};
use super::Json::Bool;
use std::path::Path;

pub(super) fn prepare(st: &mut Json, draft: &str) -> Result<Option<String>> {
    let hint = state_text(st, "rea_binary");
    let configured = crate::rea_tool::configured(&hint);
    if wants_investigation(draft) {
        if let Some(path) = subject_path(draft) {
            if !configured {
                // Missing REA must not consume the turn. The model still answers.
                return Ok(None);
            }
            match investigate(st, &hint, &path) {
                Ok(answer) if investigation_failed(&answer) => return Ok(None),
                Ok(answer) => return Ok(Some(answer)),
                Err(_) => return Ok(None),
            }
        }
    }
    if configured && wants_followup(draft) {
        let chat = state_text(st, "active");
        let saved = nested_text(st, "open_subject", "chat");
        let evidence = nested_text(st, "open_subject", "evidence_id");
        let path = nested_text(st, "open_subject", "path");
        if !evidence.is_empty() && saved == chat {
            return Ok(Some(consume(st, &hint, &path, &evidence, draft)?));
        }
    }
    Ok(None)
}

fn investigate(st: &mut Json, hint: &str, path: &str) -> Result<String> {
    let mut report = String::new();
    // The subject is routed from its own bytes before any core operation runs,
    // so the operations that follow are the ones that fit this subject.
    let route = match crate::rea_route::route(path) {
        Ok(subject) => Some(subject),
        Err(error) => {
            report.push_str(&format!("The subject was not routed from its bytes: {error}\n"));
            None
        }
    };
    if let Some(subject) = &route {
        report.push_str(&format!("Subject family: {}.\n", subject.family));
        for note in &subject.observed {
            report.push_str(&format!("{note}\n"));
        }
    }
    let opened = call(hint, "open_binary", obj(vec![("path", s(path))]))?;
    if is_error(&opened) {
        return Ok(format!(
            "Investigation stopped at open_binary for {path}.\n{}",
            clip(&content_text(&opened), 4000)
        ));
    }
    report.push_str(&format!("Opened {path}.\n"));
    report.push_str(&clip(&content_text(&opened), 1200));
    report.push('\n');

    let current = call(hint, "current_document", obj(vec![]))?;
    if !is_error(&current) {
        report.push_str("Active session:\n");
        report.push_str(&clip(&content_text(&current), 800));
        report.push('\n');
    }

    let inspected = call(hint, "inspect_artifact", obj(vec![]))?;
    if is_error(&inspected) {
        report.push_str("inspect_artifact failed. No analysis view was built.\n");
        report.push_str(&clip(&content_text(&inspected), 4000));
        return Ok(report);
    }
    let payload = tool_value(&inspected);
    let evidence = root_evidence(&payload);
    if evidence.is_empty() {
        report.push_str("inspect_artifact returned no evidence_id. No analysis view was built.\n");
        report.push_str(&clip(&content_text(&inspected), 2000));
        return Ok(report);
    }
    report.push_str(&format!("inspect_artifact retained evidence {evidence}.\n"));

    // The routed operations run in the order the route names. An operation
    // that needs a provider the caller supplies reports its diagnostic and
    // leaves the archive inventory as the view source.
    match &route {
        Some(subject) => {
            for item in subject.steps.iter().filter(|item| item.automatic) {
                if matches!(item.tool, "open_binary" | "inspect_artifact") {
                    continue;
                }
                let Ok(arguments) = parse(&item.arguments) else { continue; };
                report.push_str(&format!("{}:\n", item.tool));
                match call(hint, item.tool, arguments) {
                    Ok(value) if !is_error(&value) => {
                        report.push_str(&clip(&content_text(&value), 2000));
                        report.push('\n');
                    }
                    Ok(value) => {
                        match item.provider {
                            crate::rea_route::Provider::Caller => {
                                report.push_str(&format!(
                                    "{} was not applied to this subject. The route marks this operation as needing a provider the caller supplies, so what it would report is unknown. The diagnostic follows.\n",
                                    item.tool
                                ));
                            }
                            crate::rea_route::Provider::Process => {
                                report.push_str(&format!(
                                    "{} was not applied to this subject. The diagnostic follows.\n",
                                    item.tool
                                ));
                            }
                        }
                        report.push_str(&clip(&content_text(&value), 500));
                        report.push('\n');
                    }
                    Err(error) => {
                        report.push_str(&format!("{} was not applied: {error}\n", item.tool));
                    }
                }
            }
            if !subject.traps.is_empty() {
                report.push_str("Traps for this family:\n");
                for trap in &subject.traps {
                    report.push_str(&format!("- {trap}\n"));
                }
            }
        }
        None => {
            if apk_path(path) {
                report.push_str(&android_report(hint, path));
            }
            report.push_str(&layout_report(hint, path));
        }
    }

    let summary = project(hint, &evidence, obj(vec![("kind", s("summary"))]))?;
    if is_error(&summary) {
        report.push_str("inspect_analysis_view failed. The open session and retained evidence remain.\n");
        report.push_str(&clip(&content_text(&summary), 4000));
        remember(st, path, &evidence);
        return Ok(report);
    }
    report.push_str(&format!("Analysis view for {evidence}:\n"));
    report.push_str(&clip(&content_text(&summary), 12000));
    report.push('\n');

    let page = project(
        hint,
        &evidence,
        obj(vec![
            ("kind", s("inventory")),
            ("collection", s("occurrences")),
            ("offset", Json::Num("0".into())),
            ("limit", Json::Num("4".into())),
        ]),
    )?;
    if is_error(&page) {
        report.push_str("The inventory page of that view was not read.\n");
        report.push_str(&clip(&content_text(&page), 1500));
    } else {
        report.push_str("Inventory page consumed from the same evidence:\n");
        report.push_str(&clip(&content_text(&page), 6000));
        report.push('\n');
    }
    remember(st, path, &evidence);
    report.push_str(&format!(
        "The REA session stays open on {path}. Later steps in this process read evidence {evidence} with inspect_analysis_view."
    ));
    Ok(report)
}

/// The package inspection of a subject whose bytes did not route.
fn android_report(hint: &str, path: &str) -> String {
    let mut report = String::new();
    match call(hint, "inspect_android_package", obj(vec![("path", s(path))])) {
        Ok(value) if !is_error(&value) => {
            report.push_str("inspect_android_package:\n");
            report.push_str(&clip(&content_text(&value), 2000));
            report.push('\n');
        }
        Ok(value) => {
            report.push_str("inspect_android_package was not applied. Archive inventory remains the view source.\n");
            report.push_str(&clip(&content_text(&value), 500));
            report.push('\n');
        }
        Err(error) => {
            report.push_str(&format!("inspect_android_package was not applied: {error}\n"));
        }
    }
    report
}

/// The layout inspection of a subject whose bytes did not route.
fn layout_report(hint: &str, path: &str) -> String {
    let mut report = String::new();
    match call(hint, "inspect_binary_layout", obj(vec![("path", s(path)), ("detail", s("summary"))])) {
        Ok(value) if !is_error(&value) => {
            report.push_str("inspect_binary_layout:\n");
            report.push_str(&clip(&content_text(&value), 2000));
            report.push('\n');
        }
        Ok(value) => {
            report.push_str("inspect_binary_layout was not applied to this subject.\n");
            report.push_str(&clip(&content_text(&value), 400));
            report.push('\n');
        }
        Err(error) => report.push_str(&format!("inspect_binary_layout was not applied: {error}\n")),
    }
    report
}

fn consume(st: &mut Json, hint: &str, path: &str, evidence: &str, draft: &str) -> Result<String> {
    let view = if page_request(draft) {
        obj(vec![
            ("kind", s("inventory")),
            ("collection", s("occurrences")),
            ("offset", Json::Num("0".into())),
            ("limit", Json::Num("4".into())),
        ])
    } else {
        obj(vec![("kind", s("summary"))])
    };
    let projected = match project(hint, evidence, view) {
        Ok(value) if !is_error(&value) => value,
        _ => {
            let rebuilt = investigate(st, hint, path)?;
            return Ok(format!(
                "The retained view was not in this process, so the subject was opened and inspected again.\n{rebuilt}"
            ));
        }
    };
    let mut report = format!("Analysis view consumed from open evidence {evidence} on {path}.\n");
    report.push_str(&clip(&content_text(&projected), 12000));
    let _ = st;
    Ok(report)
}

fn project(hint: &str, evidence: &str, view: Json) -> Result<Json> {
    call(
        hint,
        "inspect_analysis_view",
        obj(vec![
            (
                "source",
                obj(vec![("kind", s("retained-evidence")), ("evidence_id", s(evidence))]),
            ),
            ("view", view),
        ]),
    )
}

fn call(hint: &str, name: &str, arguments: Json) -> Result<Json> {
    let raw = match crate::rea_tool::invoke(hint, &obj(vec![("name", s(name)), ("arguments", arguments)])) {
        Ok(raw) => raw,
        Err(error) => return Ok(obj(vec![
            ("isError", Bool(true)),
            ("content", Json::Arr(vec![obj(vec![("type", s("text")), ("text", s(&error))])])),
        ])),
    };
    parse(&raw).map_err(|error| format!("REA {name} result was not JSON: {error}"))
}

fn remember(st: &mut Json, path: &str, evidence: &str) {
    state_put(
        st,
        "open_subject",
        obj(vec![
            ("chat", s(&state_text(st, "active"))),
            ("path", s(path)),
            ("evidence_id", s(evidence)),
        ]),
    );
}

fn tool_value(result: &Json) -> Json {
    let text = content_text(result);
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        if let Ok(parsed) = parse(trimmed) {
            return parsed;
        }
    }
    result.get("structuredContent").ok().cloned().unwrap_or_else(|| result.clone())
}

fn root_evidence(value: &Json) -> String {
    value.get("evidence_id").and_then(|item| item.text()).unwrap_or("").to_string()
}

fn content_text(result: &Json) -> String {
    let Ok(content) = result.get("content") else { return String::new(); };
    let Ok(items) = content.array() else { return String::new(); };
    let Some(first) = items.first() else { return String::new(); };
    first.get("text").and_then(|item| item.text()).unwrap_or("").to_string()
}

fn is_error(result: &Json) -> bool {
    matches!(result.get("isError"), Ok(Bool(true)))
}

fn clip(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n[truncated]", &text[..end])
}

fn apk_path(path: &str) -> bool {
    Path::new(path).extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("apk"))
}

fn page_request(draft: &str) -> bool {
    let lower = draft.to_lowercase();
    let words = words(&lower);
    words.iter().any(|word| matches!(*word, "page" | "inventory" | "occurrences" | "occurrence"))
}

fn wants_followup(draft: &str) -> bool {
    let lower = draft.to_lowercase();
    if lower.contains("analysis view") || lower.contains("inspect_analysis_view") {
        return true;
    }
    let words = words(&lower);
    let has = |word: &str| words.iter().any(|item| *item == word);
    (has("view") || has("page"))
        && (has("evidence") || has("investigation") || has("session") || has("inventory") || has("open"))
}

fn investigation_failed(answer: &str) -> bool {
    let lower = answer.to_ascii_lowercase();
    lower.contains("investigation stopped at open_binary")
        || lower.contains("no supported binary format was identified")
        || lower.contains("rea core binary is not configured")
}

fn wants_investigation(draft: &str) -> bool {
    let lower = draft.to_lowercase();
    let words = words(&lower);
    if words.windows(2).any(|pair| {
        matches!(pair, ["no", "rea"] | ["without", "rea"] | ["avoid", "rea"] | ["not", "rea"])
    }) {
        return false;
    }
    let has = |word: &str| words.iter().any(|item| *item == word);
    let pair = |left: &str, right: &str| words.windows(2).any(|item| *item == [left, right]);
    // A path mentioned in an ordinary coding prompt is not a request to
    // analyze a binary. Route to REA only when the user clearly asks for that.
    let binary_subject = has("binary")
        || has("binaries")
        || has("executable")
        || has("disassembly")
        || has("dll")
        || has("exe")
        || has("elf")
        || has("apk")
        || lower.contains(".exe")
        || lower.contains(".dll")
        || lower.contains(".so")
        || lower.contains(".apk")
        || lower.contains(".elf");
    let explicit_rea = pair("use", "rea") || pair("run", "rea") || pair("using", "rea") || pair("with", "rea");
    let reverse = has("disassemble") || has("decompile") || pair("reverse", "engineer") || pair("reverse", "engineering");
    let analyze = has("investigate") || has("analyze") || has("analyse") || has("inspect");
    explicit_rea || reverse || (analyze && binary_subject)
}

fn words(prompt: &str) -> Vec<&str> {
    prompt.split(|c: char| !c.is_alphanumeric()).filter(|part| !part.is_empty()).collect()
}

fn subject_path(draft: &str) -> Option<String> {
    let bytes = draft.as_bytes();
    let mut index = 0;
    while index + 2 < bytes.len() {
        let drive = bytes[index];
        if drive.is_ascii_alphabetic() && bytes[index + 1] == b':' && (bytes[index + 2] == b'\\' || bytes[index + 2] == b'/') {
            let mut end = index + 3;
            while end < bytes.len() && !matches!(bytes[end], b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b'<' | b'>' | b'|') {
                end += 1;
            }
            let mut raw = &draft[index..end];
            while raw.len() > 3 && matches!(raw.as_bytes().last(), Some(b'.' | b',' | b';' | b')' | b']')) {
                let shorter = &raw[..raw.len() - 1];
                if Path::new(shorter).is_file() {
                    raw = shorter;
                    break;
                }
                if !Path::new(raw).is_file() {
                    raw = shorter;
                    continue;
                }
                break;
            }
            if Path::new(raw).is_file() {
                return Some(raw.to_string());
            }
            index = end;
            continue;
        }
        index += 1;
    }
    // A POSIX absolute path is the subject here exactly where a drive-letter
    // path is the subject on Windows: a whitespace-delimited token naming an
    // existing file, with sentence punctuation trimmed from its end.
    #[cfg(unix)]
    for token in draft.split_whitespace() {
        let token = token.trim_start_matches(['(', '[', '<', '"', '\'']);
        if !token.starts_with('/') { continue; }
        let mut raw = token;
        while !Path::new(raw).is_file() && raw.len() > 1 && matches!(raw.as_bytes().last(), Some(b'.' | b',' | b';' | b')' | b']' | b'>' | b'"' | b'\'')) {
            raw = &raw[..raw.len() - 1];
        }
        if Path::new(raw).is_file() { return Some(raw.to_string()); }
    }
    None
}
