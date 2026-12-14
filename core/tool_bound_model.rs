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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tool_call_exceeding_the_wall_clock_limit_is_stopped_and_reports_a_bounded_error() {
        let outcome = judge(10, 64, 11, "this output must not be returned as a prompt");
        match outcome {
            Outcome::Stopped { error } => {
                assert_eq!(error, stop_error());
                assert!(error.len() < 120);
                assert!(!error.to_ascii_lowercase().contains("approv"));
                assert!(!error.to_ascii_lowercase().contains("dialog"));
                assert!(!error.contains("this output"));
            }
            Outcome::Done { .. } => panic!("a call past the wall clock must stop"),
        }
        assert!(matches!(judge(10, 64, 10, "ok"), Outcome::Done { .. }));
    }

    #[test]
    fn output_over_the_cap_is_truncated_with_a_marker() {
        let output = "abcdefghijklmnopqrstuvwxyz0123456789";
        let capped = cap_output(output, 24);
        assert!(capped.contains("[output truncated]"));
        assert!(capped.len() <= 24);
        assert!(capped.len() < output.len());
        assert!(output.starts_with(capped.split("[output truncated]").next().unwrap().trim_end_matches('\n')));
        match judge(1_000, 24, 5, output) {
            Outcome::Done { output: text } => {
                assert!(text.contains("[output truncated]"));
                assert!(text.len() <= 24);
            }
            Outcome::Stopped { .. } => panic!("a call inside the wall clock must return the capped output"),
        }
    }

    #[test]
    fn yolo_stands_down() {
        assert!(stands_down("yolo", false));
        assert_eq!(prompt_count("yolo"), 0);
        assert!(stands_down("limited", true));
        assert!(!stands_down("review", true));
        let error = stop_error();
        assert!(!error.to_ascii_lowercase().contains("approv"));
        assert_eq!(prompt_count("yolo"), 0);
    }
}
