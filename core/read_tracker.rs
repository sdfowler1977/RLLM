//! Per-turn workspace file-range read tracking and reread deduplication.
//!
//! Tracks byte ranges already read from each normalized workspace file during
//! the current user turn, along with the mapping from spilled scratch files
//! (`.rllm-task-scratch/tool-output-N.txt`) back to their source file and
//! range. Exact or fully overlapping rereads are short-circuited with an
//! explicit note, while partially overlapping reads are narrowed to the unread
//! remainder. Legitimate rereads are automatically allowed whenever the file
//! changes on disk or earlier content was compacted/evicted out of the model's
//! active prompt context.

use super::*;
use std::path::{Path, PathBuf};

const RANGES_KEY: &str = "read_ranges";
const SCRATCH_ORIGINS_KEY: &str = "scratch_origins";
const EVICTED_OFFLOADS_KEY: &str = "context_evicted_offloads";
const MAX_RANGES: usize = 256;
const MAX_SCRATCH_ORIGINS: usize = 128;
const FULL_HASH_LIMIT: u64 = 4 * 1024 * 1024;
const SAMPLE_HASH_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ReadCheck {
    Allow,
    AlreadyRead {
        canonical_path: String,
        note: String,
    },
    PartialUnread {
        unread_start: usize,
        unread_end: usize,
        note: String,
    },
}

/// Clear all per-turn file-range tracking state at the start of a new user turn
/// or conversation boundary.
pub(super) fn reset_turn(st: &mut Json) {
    put(st, RANGES_KEY, Null);
    put(st, SCRATCH_ORIGINS_KEY, Null);
    put(st, EVICTED_OFFLOADS_KEY, Null);
    put(st, "active_read_prefix_note", Null);
}

/// Record which offload paths were compacted out of the active prompt by
/// `context_memory::project_offloads` so the read tracker allows context
/// recovery rereads for evicted content.
pub(super) fn set_evicted_offloads(st: &mut Json, evicted: &[String]) {
    if evicted.is_empty() {
        put(st, EVICTED_OFFLOADS_KEY, Null);
    } else {
        put(
            st,
            EVICTED_OFFLOADS_KEY,
            Arr(evicted.iter().map(|path| s(&collapse_relative(path))).collect()),
        );
    }
}

fn collapse_relative(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    let cleaned: Vec<&str> = normalized
        .split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect();
    if cleaned.is_empty() {
        ".".to_string()
    } else {
        cleaned.join("/")
    }
}

fn looks_windows_root(root: &str) -> bool {
    let bytes = root.as_bytes();
    (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || root.starts_with("\\\\")
        || root.starts_with("//")
}

/// Normalize a workspace-relative or absolute path inside `root` into a
/// `(canonical_key, display_path, resolved_disk_path)` tuple.
pub(super) fn normalize_workspace_path(root: &str, raw_path: &str) -> Option<(String, String, PathBuf)> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let root_path = Path::new(root);
    let relative = match workspace_relative_path(root_path, trimmed) {
        Ok(rel) => collapse_relative(&rel),
        Err(_) => {
            if root.is_empty() {
                collapse_relative(trimmed)
            } else {
                return None;
            }
        }
    };
    let mut disk_path = if root.is_empty() {
        PathBuf::from(&relative)
    } else {
        root_path.join(&relative)
    };
    let mut display = relative.clone();
    if !root.is_empty() {
        if let (Ok(canon_root), Ok(canon_file)) = (fs::canonicalize(root_path), fs::canonicalize(&disk_path)) {
            if let Ok(stripped) = canon_file.strip_prefix(&canon_root) {
                let rel_canon = collapse_relative(&stripped.to_string_lossy());
                if !rel_canon.is_empty() && rel_canon != "." {
                    display = rel_canon;
                }
            }
            disk_path = canon_file;
        }
    }
    let key = if cfg!(windows) || looks_windows_root(root) {
        display.to_ascii_lowercase()
    } else {
        display.clone()
    };
    Some((key, display, disk_path))
}

fn file_fingerprint(disk_path: &Path) -> Option<(u64, String)> {
    let meta = fs::metadata(disk_path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    let (mtime_secs, mtime_nanos) = meta
        .modified()
        .ok()
        .and_then(|ts| ts.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    let digest = if len <= FULL_HASH_LIMIT {
        match fs::read(disk_path) {
            Ok(bytes) => harness_rules::sha256(&bytes),
            Err(_) => String::new(),
        }
    } else {
        match fs::File::open(disk_path) {
            Ok(mut file) => {
                let mut sample = Vec::with_capacity(SAMPLE_HASH_BYTES * 2 + 8);
                sample.extend_from_slice(&len.to_le_bytes());
                let mut head = vec![0u8; SAMPLE_HASH_BYTES];
                if let Ok(n) = std::io::Read::read(&mut file, &mut head) {
                    sample.extend_from_slice(&head[..n]);
                }
                if std::io::Seek::seek(
                    &mut file,
                    std::io::SeekFrom::Start(len.saturating_sub(SAMPLE_HASH_BYTES as u64)),
                )
                .is_ok()
                {
                    let mut tail = vec![0u8; SAMPLE_HASH_BYTES];
                    if let Ok(n) = std::io::Read::read(&mut file, &mut tail) {
                        sample.extend_from_slice(&tail[..n]);
                    }
                }
                harness_rules::sha256(&sample)
            }
            Err(_) => String::new(),
        }
    };
    Some((len, format!("{len}:{mtime_secs}:{mtime_nanos}:{digest}")))
}

fn entry_in_active_context(st: &Json, entry: &Json, compacted_count: usize, evicted: &[String]) -> bool {
    let in_task = boolean(entry, "in_task_run");
    if in_task {
        // Active task runs keep their own tool_trail until the task finishes.
        if get(st, "task_run") == &Null {
            return false;
        }
    } else {
        let msg_idx = number(entry, "message_index");
        if msg_idx < compacted_count {
            return false;
        }
    }
    let offload = text(entry, "offload_path");
    if !offload.is_empty() && evicted.iter().any(|path| path == &offload) {
        return false;
    }
    true
}

fn merge_intervals(mut intervals: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    intervals.retain(|(start, end)| start < end);
    if intervals.is_empty() {
        return intervals;
    }
    intervals.sort_by_key(|&(start, end)| (start, end));
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

fn subtract_intervals(req_start: usize, req_end: usize, covered: &[(usize, usize)]) -> Vec<(usize, usize)> {
    if req_start >= req_end {
        return Vec::new();
    }
    let mut unread = Vec::new();
    let mut pos = req_start;
    for &(cov_start, cov_end) in covered {
        if cov_end <= pos {
            continue;
        }
        if cov_start >= req_end {
            break;
        }
        if cov_start > pos {
            unread.push((pos, cov_start.min(req_end)));
        }
        pos = pos.max(cov_end);
        if pos >= req_end {
            break;
        }
    }
    if pos < req_end {
        unread.push((pos, req_end));
    }
    unread
}

fn format_ranges(ranges: &[(usize, usize)]) -> String {
    ranges
        .iter()
        .map(|(start, end)| format!("{start}..{end}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn requested_range(args: &Json, file_len: u64) -> Option<(usize, usize)> {
    let offset = read_integer(args, "offset").ok().flatten().unwrap_or(0);
    let limit = read_integer(args, "limit").ok().flatten();
    let has_explicit_offset = args.get("offset").is_ok() && get(args, "offset") != &Null;
    if !has_explicit_offset && limit.is_none() {
        let end = if file_len <= 1024 * 1024 {
            file_len
        } else {
            (TOOL_RESULT_VIEW as u64).min(file_len)
        };
        return Some((0, end as usize));
    }
    if (offset as u64) > file_len {
        return None;
    }
    let effective_limit = limit.unwrap_or(TOOL_RESULT_VIEW).min(TOOL_RESULT_VIEW);
    let end = (offset as u64)
        .saturating_add(effective_limit as u64)
        .min(file_len) as usize;
    Some((offset, end))
}

/// Remove tracked entries for a workspace path (for example after `write`
/// modifies the file or when its on-disk fingerprint changes).
pub(super) fn invalidate_path(st: &mut Json, root: &str, raw_path: &str) {
    let Some((key, _, _)) = normalize_workspace_path(root, raw_path) else {
        return;
    };
    invalidate_key(st, &key);
}

fn invalidate_key(st: &mut Json, key: &str) {
    let mut ranges = array(st, RANGES_KEY);
    let before = ranges.len();
    ranges.retain(|entry| text(entry, "path") != key);
    if ranges.len() != before {
        put(st, RANGES_KEY, Arr(ranges));
    }
    if let Obj(mut map) = get(st, SCRATCH_ORIGINS_KEY).clone() {
        let before_map = map.len();
        map.retain(|scratch_key, value| scratch_key != key && text(value, "source_path") != key);
        if map.len() != before_map {
            put(st, SCRATCH_ORIGINS_KEY, Obj(map));
        }
    }
}

fn active_evicted_offloads(st: &Json) -> Vec<String> {
    array(st, EVICTED_OFFLOADS_KEY)
        .into_iter()
        .filter_map(|v| v.text().ok().map(str::to_string))
        .collect()
}

/// Inspect a proposed workspace `read` call against previously read ranges in
/// this user turn. Short-circuits exact or fully overlapping rereads (including
/// via `.rllm-task-scratch/tool-output-N.txt` copies) and narrows partial
/// overlaps to the unread remainder.
pub(super) fn check_read(st: &mut Json, root: &str, args: &Json) -> ReadCheck {
    let raw_path = text(args, "path");
    let Some((key, display, disk_path)) = normalize_workspace_path(root, &raw_path) else {
        return ReadCheck::Allow;
    };
    let compacted_count = mcp_history::summary_count(&chat(st));
    let evicted = active_evicted_offloads(st);

    // 1. Check whether this path is a spilled scratch copy of an earlier `read`
    //    whose content is still present in the model's active prompt context.
    if let Obj(map) = get(st, SCRATCH_ORIGINS_KEY) {
        if let Some(origin) = map.get(&key).cloned() {
            let source_key = text(&origin, "source_path");
            if text(&origin, "kind") == "read"
                && !source_key.is_empty()
                && source_key != key
                && entry_in_active_context(st, &origin, compacted_count, &evicted)
            {
                let source_display = text(&origin, "source_display");
                let orig_fp = text(&origin, "fingerprint");
                let source_disk = if root.is_empty() {
                    PathBuf::from(&source_display)
                } else {
                    Path::new(root).join(&source_display)
                };
                let unchanged = match file_fingerprint(&source_disk) {
                    Some((_, current_fp)) => !orig_fp.is_empty() && current_fp == orig_fp,
                    None => orig_fp.is_empty(),
                };
                if unchanged {
                    let src_start = number(&origin, "start");
                    let src_end = number(&origin, "end");
                    let src_len = number(&origin, "file_len");
                    let note = format!(
                        "Already read: {display} is a saved copy of {source_display} (bytes {src_start}..{src_end} of {src_len}), which is already in your current conversation context (unchanged). Do not reread it; read an unread range or write your final answer now using what you already have."
                    );
                    return ReadCheck::AlreadyRead {
                        canonical_path: source_key,
                        note,
                    };
                }
                // The source file changed on disk; invalidate stale records for it.
                invalidate_key(st, &source_key);
            }
        }
    }

    // 2. Check current file length & fingerprint on disk. If the file changed
    //    since previous reads in this turn, invalidate stale entries and allow.
    let disk_info = file_fingerprint(&disk_path);
    let current_fp = disk_info.as_ref().map(|(_, fp)| fp.clone()).unwrap_or_default();
    let ranges_all = array(st, RANGES_KEY);
    let has_stale_fp = !current_fp.is_empty()
        && ranges_all.iter().any(|entry| {
            text(entry, "path") == key && {
                let saved = text(entry, "fingerprint");
                !saved.is_empty() && saved != current_fp
            }
        });
    if has_stale_fp {
        invalidate_key(st, &key);
        return ReadCheck::Allow;
    }

    let mut covered_raw = Vec::new();
    let mut empty_file_already_read = false;
    let mut saved_file_len = 0u64;
    for entry in array(st, RANGES_KEY) {
        if text(&entry, "path") != key {
            continue;
        }
        if !entry_in_active_context(st, &entry, compacted_count, &evicted) {
            continue;
        }
        let f_len = number(&entry, "file_len") as u64;
        saved_file_len = saved_file_len.max(f_len);
        let start = number(&entry, "start");
        let end = number(&entry, "end");
        if f_len == 0 && start == 0 && end == 0 {
            empty_file_already_read = true;
        } else if start < end {
            covered_raw.push((start, end));
        }
    }

    let file_len = match disk_info {
        Some((len, _)) => len,
        None if saved_file_len > 0 || empty_file_already_read => saved_file_len,
        None => return ReadCheck::Allow,
    };

    if file_len == 0 {
        if empty_file_already_read {
            return ReadCheck::AlreadyRead {
                canonical_path: key,
                note: format!(
                    "Already read: {display} (0 bytes, empty file) was already read in this turn and is unchanged. Do not reread it; write your final answer now."
                ),
            };
        }
        return ReadCheck::Allow;
    }

    if covered_raw.is_empty() {
        return ReadCheck::Allow;
    }

    let Some((req_start, req_end)) = requested_range(args, file_len) else {
        return ReadCheck::Allow;
    };
    if req_start >= req_end {
        return ReadCheck::Allow;
    }

    let covered = merge_intervals(covered_raw);
    let unread = subtract_intervals(req_start, req_end, &covered);
    if unread.is_empty() {
        let remaining_in_file = subtract_intervals(0, file_len as usize, &covered);
        let note = if remaining_in_file.is_empty() {
            format!(
                "Already read: {display} bytes {req_start}..{req_end} of {file_len} are already in your current conversation context (unchanged). The entire file (bytes 0..{file_len}) has been read in this turn. Do not reread it; write your final answer now using what you already have."
            )
        } else {
            format!(
                "Already read: {display} bytes {req_start}..{req_end} of {file_len} are already in your current conversation context (unchanged). Already read range(s): {}. Unread range(s) in this file: {}. Read an unread range or write your final answer now.",
                format_ranges(&covered),
                format_ranges(&remaining_in_file),
            )
        };
        return ReadCheck::AlreadyRead {
            canonical_path: key,
            note,
        };
    }

    // If the entire requested range is unread, let the normal read run untouched.
    if unread.len() == 1 && unread[0] == (req_start, req_end) {
        return ReadCheck::Allow;
    }

    // Partial overlap: narrow the read to the first unread segment (leaving
    // headroom for the prefix note and page header) and explain which bytes
    // were skipped.
    let (seg_start, mut seg_end) = unread[0];
    let max_narrow = TOOL_RESULT_VIEW.saturating_sub(512).max(1024);
    if seg_end - seg_start > max_narrow {
        seg_end = seg_start + max_narrow;
    }
    let skipped = subtract_intervals(req_start, req_end, &unread);
    let extra = if unread.len() > 1 {
        let rest = format_ranges(&unread[1..]);
        format!(" Additional unread range(s) in the requested span: {rest}.")
    } else {
        String::new()
    };
    let note = format!(
        "[Already read] {display} bytes {} are already in your current conversation context (skipped). Returning only the unread remainder (bytes {seg_start}..{seg_end} of {file_len}).{extra}",
        format_ranges(&skipped),
    );
    ReadCheck::PartialUnread {
        unread_start: seg_start,
        unread_end: seg_end,
        note,
    }
}

/// Parse `(start, end, file_len)` from `read_workspace_page`'s header line
/// `bytes <start>..<end> of <len>`.
pub(super) fn parse_read_output_range(output: &str) -> Option<(usize, usize, u64)> {
    let first_line = output.lines().next()?.trim();
    let rest = first_line.strip_prefix("bytes ")?;
    let (span, len_str) = rest.split_once(" of ")?;
    let (start_str, end_str) = span.split_once("..")?;
    let start = start_str.trim().parse::<usize>().ok()?;
    let end = end_str.trim().parse::<usize>().ok()?;
    let len = len_str.trim().parse::<u64>().ok()?;
    Some((start, end, len))
}

/// Record a completed workspace `read` call's range and optional scratch file
/// origin so subsequent exact or overlapping rereads are detected.
pub(super) fn record_read(
    st: &mut Json,
    root: &str,
    args: &Json,
    raw_output: &str,
    delivered_raw_bytes: usize,
    message_index: usize,
    in_task_run: bool,
    offload_path: Option<&str>,
) {
    let raw_path = text(args, "path");
    let Some((key, display, disk_path)) = normalize_workspace_path(root, &raw_path) else {
        return;
    };
    let disk_info = file_fingerprint(&disk_path);
    let fingerprint = disk_info.as_ref().map(|(_, fp)| fp.clone()).unwrap_or_default();

    let shown_bytes = delivered_raw_bytes.min(raw_output.len());
    let truncated = shown_bytes < raw_output.len();

    let (start, end, file_len) = if let Some((s_off, e_off, len)) = parse_read_output_range(raw_output) {
        let capped_end = if truncated {
            let header_bytes = raw_output.find('\n').map(|i| i + 1).unwrap_or(0);
            let body_shown = shown_bytes.saturating_sub(header_bytes);
            e_off.min(s_off.saturating_add(body_shown))
        } else {
            e_off
        };
        (s_off, capped_end, len)
    } else if let Some((len, _)) = disk_info {
        let end = if truncated {
            shown_bytes.min(len as usize)
        } else {
            len as usize
        };
        (0, end, len)
    } else {
        let len = raw_output.len() as u64;
        (0, shown_bytes, len)
    };

    let offload_norm = offload_path.map(collapse_relative).unwrap_or_default();
    let mut entry = obj(vec![
        ("path", s(&key)),
        ("display", s(&display)),
        ("start", Num(start.to_string())),
        ("end", Num(end.to_string())),
        ("file_len", Num(file_len.to_string())),
        ("fingerprint", s(&fingerprint)),
        ("message_index", Num(message_index.to_string())),
        ("in_task_run", Bool(in_task_run)),
    ]);
    if !offload_norm.is_empty() {
        put(&mut entry, "offload_path", s(&offload_norm));
    }

    let mut ranges = array(st, RANGES_KEY);
    // Drop any outdated fingerprint rows for the same path before recording.
    if !fingerprint.is_empty() {
        ranges.retain(|row| {
            text(row, "path") != key || {
                let saved = text(row, "fingerprint");
                saved.is_empty() || saved == fingerprint
            }
        });
    }
    ranges.push(entry);
    while ranges.len() > MAX_RANGES {
        ranges.remove(0);
    }
    put(st, RANGES_KEY, Arr(ranges));

    if !offload_norm.is_empty() {
        let scratch_key = if cfg!(windows) || looks_windows_root(root) {
            offload_norm.to_ascii_lowercase()
        } else {
            offload_norm.clone()
        };
        if scratch_key == key {
            // Direct reads of a scratch file are already range-tracked in
            // RANGES_KEY; never record a self-referential scratch origin that
            // would block paging unread offsets of the same scratch file.
            return;
        }
        if truncated {
            // Only the inline preview bytes were shown; allow paging past shown_bytes.
            record_spilled_preview(
                st,
                root,
                &offload_norm,
                shown_bytes,
                raw_output.len(),
                message_index,
                in_task_run,
            );
            return;
        }
        let mut origins = match get(st, SCRATCH_ORIGINS_KEY) {
            Obj(map) => map.clone(),
            _ => JsonObject::new(),
        };
        while origins.len() >= MAX_SCRATCH_ORIGINS {
            let first = origins.keys().next().cloned();
            if let Some(first_key) = first {
                origins.remove(&first_key);
            } else {
                break;
            }
        }
        origins.insert(
            scratch_key,
            obj(vec![
                ("kind", s("read")),
                ("source_path", s(&key)),
                ("source_display", s(&display)),
                ("start", Num(start.to_string())),
                ("end", Num(end.to_string())),
                ("file_len", Num(file_len.to_string())),
                ("fingerprint", s(&fingerprint)),
                ("message_index", Num(message_index.to_string())),
                ("in_task_run", Bool(in_task_run)),
                ("offload_path", s(&offload_norm)),
            ]),
        );
        put(st, SCRATCH_ORIGINS_KEY, Obj(origins));
    }
}

/// When a non-`read` tool spills large output to a scratch file while showing
/// the first `shown_bytes` directly in the tool result, record `0..shown_bytes`
/// of that scratch file as already read so paging starts at `offset = shown_bytes`.
pub(super) fn record_spilled_preview(
    st: &mut Json,
    root: &str,
    scratch_path: &str,
    shown_bytes: usize,
    total_bytes: usize,
    message_index: usize,
    in_task_run: bool,
) {
    if shown_bytes == 0 || scratch_path.trim().is_empty() {
        return;
    }
    let Some((key, display, disk_path)) = normalize_workspace_path(root, scratch_path) else {
        return;
    };
    let disk_info = file_fingerprint(&disk_path);
    let fingerprint = disk_info.as_ref().map(|(_, fp)| fp.clone()).unwrap_or_default();
    let file_len = disk_info.map(|(len, _)| len).unwrap_or(total_bytes as u64);
    let end = shown_bytes.min(file_len as usize);
    let entry = obj(vec![
        ("path", s(&key)),
        ("display", s(&display)),
        ("start", Num("0".into())),
        ("end", Num(end.to_string())),
        ("file_len", Num(file_len.to_string())),
        ("fingerprint", s(&fingerprint)),
        ("message_index", Num(message_index.to_string())),
        ("in_task_run", Bool(in_task_run)),
        ("offload_path", s(&collapse_relative(scratch_path))),
    ]);
    let mut ranges = array(st, RANGES_KEY);
    ranges.push(entry);
    while ranges.len() > MAX_RANGES {
        ranges.remove(0);
    }
    put(st, RANGES_KEY, Arr(ranges));
}
