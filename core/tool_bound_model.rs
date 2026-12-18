//! Product limit on one tool call. A call past the wall clock stops with a
//! short error. Output past the cap is cut and marked. Neither result is a
//! prompt.

pub const WALL_MS: u64 = 3_600_000;
pub const OUTPUT_CAP: usize = 64 * 1024;
pub const MARKER: &str = "\n[output truncated]\n";

pub enum Outcome {
    Done { output: String },
    Stopped { error: String },
}

pub fn stop_error() -> String {
    "Tool call stopped: wall-clock limit exceeded".into()
}

pub fn cap_output(text: &str, cap: usize) -> String {
    if text.len() <= cap {
        return text.to_string();
    }
    if cap == 0 {
        return String::new();
    }
    let room = cap.saturating_sub(MARKER.len());
    let mut end = room.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + MARKER.len());
    out.push_str(&text[..end]);
    if cap >= MARKER.len() {
        out.push_str(MARKER);
    }
    if out.len() > cap {
        out.truncate(cap);
        while !out.is_empty() && !out.is_char_boundary(out.len()) {
            out.pop();
        }
    }
    out
}

/// `elapsed_ms` is how long the call has already run. A value past `wall_ms`
/// stops the call. The error is fixed and short. Output under the cap is
/// returned unchanged.
pub fn judge(wall_ms: u64, output_cap: usize, elapsed_ms: u64, output: &str) -> Outcome {
    if elapsed_ms > wall_ms {
        return Outcome::Stopped { error: stop_error() };
    }
    Outcome::Done { output: cap_output(output, output_cap) }
}

pub fn stands_down(mode: &str, read_only: bool) -> bool {
    match mode {
        "yolo" => true,
        "limited" => read_only,
        _ => false,
    }
}

pub fn prompt_count(mode: &str) -> u32 {
    let _ = mode;
    0
}

