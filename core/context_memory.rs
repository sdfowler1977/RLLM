//! Retrieval, offload pointers, and automatic compaction over saved chat history.
//! Saved messages stay complete. Only the prompt view is shortened.
use super::*;

pub(super) const SEARCH: &str = "history_search";
pub(super) const EXPAND: &str = "history_expand";
pub(super) const OFFLOAD_BYTES: usize = 8 * 1024;
const EXCERPT_BYTES: usize = 1200;
const RETRIEVE_LIMIT: usize = 6;

pub(super) fn known(tool: &str) -> bool {
    tool == SEARCH || tool == EXPAND
}

pub(super) fn read_only(_args: &Json) -> bool {
    true
}

pub(super) fn validate(tool: &str, args: &Json) -> Result<()> {
    if tool == SEARCH {
        let query = text(args, "query");
        if query.trim().is_empty() {
            return Err("history_search needs a query".into());
        }
        return Ok(());
    }
    if tool == EXPAND {
        let index = text(args, "index");
        if index.trim().is_empty() || index.parse::<usize>().is_err() {
            return Err("history_expand needs a message index".into());
        }
        return Ok(());
    }
    Err("Unknown history tool".into())
}

pub(super) fn execute(st: &Json, tool: &str, args: &Json) -> Result<String> {
    let messages = array(&chat(st), "messages");
    if tool == EXPAND {
        let index = text(args, "index").parse::<usize>().map_err(|_| "history_expand needs a message index".to_string())?;
        let Some(message) = messages.get(index) else {
            return Err(format!("history index {index} is past the saved conversation of {} messages", messages.len()));
        };
        let mut body = text(message, "content");
        if let Some(path) = offload_path(message) {
            body = format!("{body}\nFull offloaded output: {path}");
        }
        return Ok(format!("history index {index} role {}\n{body}", text(message, "role")));
    }
    let query = text(args, "query");
    let ranked = rank(&messages, &query, messages.len());
    if ranked.is_empty() {
        return Ok(format!("No saved history matched: {query}"));
    }
    let mut out = format!("History matches for {query}. Use history_expand with the index to read the full saved message.\n");
    for (score, index) in ranked {
        let message = &messages[index];
        let content = text(message, "content");
        let excerpt = excerpt_around(&content, &query);
        out.push_str(&format!("\nindex {index} score {score} role {}\n{excerpt}\n", text(message, "role")));
        if let Some(path) = offload_path(message) {
            out.push_str(&format!("offloaded file: {path}\n"));
        }
    }
    Ok(out)
}

fn offload_path(message: &Json) -> Option<String> {
    let path = text(message, "offload_path");
    if path.is_empty() { None } else { Some(path) }
}

fn tokens(query: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in query.chars() {
        if ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | '\\' | ':') {
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            if current.len() >= 3 {
                out.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if current.len() >= 3 {
        out.push(current);
    }
    out.sort();
    out.dedup();
    out
}

fn rank(messages: &[Json], query: &str, before: usize) -> Vec<(usize, usize)> {
    let terms = tokens(query);
    if terms.is_empty() {
        return Vec::new();
    }
    let mut scored = Vec::new();
    for (index, message) in messages.iter().enumerate().take(before) {
        if boolean(message, "error") {
            continue;
        }
        let content = text(message, "content").to_ascii_lowercase();
        let mut score = 0usize;
        for term in &terms {
            if content.contains(term) {
                score += 2 + term.len().min(24);
            }
        }
        if score > 0 {
            scored.push((score, index));
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    scored
}

fn excerpt_around(content: &str, query: &str) -> String {
    let lower = content.to_ascii_lowercase();
    let mut at = None;
    for term in tokens(query) {
        if let Some(found) = lower.find(&term) {
            at = Some(found);
            break;
        }
    }
    let start = at.unwrap_or(0).saturating_sub(160);
    let mut start = start.min(content.len());
    while start > 0 && !content.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (start + EXCERPT_BYTES).min(content.len());
    while end < content.len() && !content.is_char_boundary(end) {
        end += 1;
    }
    content[start..end].to_string()
}

pub(super) fn current_step(messages: &[Json]) -> String {
    let mut parts = Vec::new();
    for message in messages.iter().rev().filter(|message| !boolean(message, "error")).take(4) {
        parts.push(text(message, "content"));
    }
    parts.join("\n")
}

pub(super) fn retrieve_into_prompt(st: &Json, messages: &mut Vec<Json>) {
    if text(get(st, "task_run"), "phase") == "compact" {
        return;
    }
    let saved = array(&chat(st), "messages");
    if saved.len() < 3 {
        return;
    }
    let query = current_step(&saved);
    let compacted = mcp_history::summary_count(&chat(st));
    let ranked = rank(&saved, &query, saved.len().saturating_sub(1));
    let mut chosen = Vec::new();
    for (_, index) in ranked {
        if boolean(&saved[index], "error") {
            continue;
        }
        let content = text(&saved[index], "content");
        let already = messages.iter().any(|message| text(message, "content") == content);
        if already && index >= compacted {
            continue;
        }
        if already && compacted == 0 {
            continue;
        }
        chosen.push(index);
        if chosen.len() >= RETRIEVE_LIMIT {
            break;
        }
    }
    if chosen.is_empty() {
        return;
    }
    chosen.sort();
    let mut block = String::from("Retrieved earlier conversation details (saved history, ranked by the current step):\n");
    for index in chosen {
        let message = &saved[index];
        let content = text(message, "content");
        block.push_str(&format!("\n[history index {index} role {}]\n", text(message, "role")));
        if content.len() <= OFFLOAD_BYTES {
            block.push_str(&content);
        } else {
            block.push_str(&excerpt_around(&content, &query));
            if let Some(path) = offload_path(message) {
                block.push_str(&format!("\nFull output saved at {path}. Open it with read."));
            } else {
                block.push_str(&format!("\nFull message is history index {index}. Use history_expand."));
            }
        }
        block.push('\n');
    }
    let insert_at = messages.iter().position(|message| text(message, "role") != "system").unwrap_or(messages.len());
    messages.insert(insert_at, obj(vec![("role", s("user")), ("content", s(&block))]));
}

const CURRENT_TURN_LIVE_BYTES: usize = 256 * 1024;

pub(super) fn project_offloads(messages: &mut [Json]) -> Vec<String> {
    // Keep the current user turn's tool results in full (newest first, up to
    // CURRENT_TURN_LIVE_BYTES) so multi-chunk reads of a diff or source files
    // stay visible together in the prompt without forcing scratch-file rereads.
    // Earlier turns — and any current-turn outputs exceeding the live budget —
    // compact to excerpt + scratch pointer and are returned as evicted so
    // read_tracker allows context recovery rereads for them.
    let turn_start = messages
        .iter()
        .rposition(|message| {
            text(message, "role") == "user"
                && !operation_result_message(message)
                && text(message, "web_result_label").is_empty()
        })
        .unwrap_or_else(|| {
            messages
                .iter()
                .rposition(|message| text(message, "role") == "assistant")
                .map(|index| index + 1)
                .unwrap_or_else(|| messages.len().saturating_sub(1))
        });

    let mut keep_live = vec![false; messages.len()];
    let mut live_bytes = 0usize;
    let mut kept_any_offload = false;
    for idx in (turn_start..messages.len()).rev() {
        if offload_path(&messages[idx]).is_none() {
            continue;
        }
        let len = text(&messages[idx], "content").len();
        if !kept_any_offload || live_bytes.saturating_add(len) <= CURRENT_TURN_LIVE_BYTES {
            keep_live[idx] = true;
            live_bytes = live_bytes.saturating_add(len);
            kept_any_offload = true;
        }
    }

    let mut evicted = Vec::new();
    for (idx, message) in messages.iter_mut().enumerate() {
        if keep_live[idx] {
            continue;
        }
        let Some(path) = offload_path(message) else { continue };
        evicted.push(path.clone());
        let content = text(message, "content");
        if content.contains("Full output saved at") {
            continue;
        }
        let excerpt = text_prefix(&content, EXCERPT_BYTES);
        put(
            message,
            "content",
            s(&format!(
                "Tool output is {} bytes. Full output saved at {path}. Open it with read.\nExcerpt:\n{excerpt}",
                content.len()
            )),
        );
    }
    evicted
}

pub(super) fn remember_offload(st: &mut Json, path: &str) {
    let mut current = chat(st);
    let mut messages = array(&current, "messages");
    if let Some(last) = messages.last_mut() {
        put(last, "offload_path", s(path));
    }
    put(&mut current, "messages", Arr(messages));
    replace_chat(st, current);
}

pub(super) fn spill_if_large(st: &Json, output: &str) -> Option<String> {
    if output.len() <= OFFLOAD_BYTES {
        return None;
    }
    write_tool_scratch(st, output.as_bytes()).ok()
}

pub(super) fn context_window_tokens(profile: &Json) -> usize {
    for key in ["context_tokens", "local_context_tokens"] {
        let value = number(profile, key);
        if value > 0 {
            return value as usize;
        }
        if let Ok(parsed) = text(profile, key).trim().parse::<usize>() {
            if parsed > 0 {
                return parsed;
            }
        }
    }
    262144
}

pub(super) fn estimated_tokens(messages: &[Json]) -> usize {
    let bytes: usize = messages
        .iter()
        .map(|message| {
            let text_bytes = text(message, "content").len();
            let attachment_bytes: usize = array(message, "attachments")
                .iter()
                .map(|attachment| text(attachment, "data").len())
                .sum();
            text_bytes.saturating_add(attachment_bytes)
        })
        .sum();
    bytes.saturating_add(3) / 4
}

pub(super) fn should_compact(st: &Json, profile: &Json, messages: &[Json]) -> bool {
    if get(st, "task_run") != &Null {
        return false;
    }
    if !array(st, "delegation_stack").is_empty()
        || boolean(st, "parallel_lane")
        || boolean(st, "consult_plain")
    {
        return false;
    }
    if boolean(st, "auto_compact_active") {
        return false;
    }
    let current = chat(st);
    let saved = array(&current, "messages");
    let already_compacted = mcp_history::summary_count(&current);
    let target_count = saved.len().saturating_sub(4);
    if saved.len() < 5 || target_count <= already_compacted {
        return false;
    }
    let window = context_window_tokens(profile);
    let uncompacted = saved.get(already_compacted..).unwrap_or(&[]);
    let estimated = estimated_tokens(messages).max(estimated_tokens(uncompacted));
    estimated.saturating_mul(100) >= window.saturating_mul(80)
}
