//! G8.6 §2: the churn classifier, the score vector, the real cost delta
//! and the keep/revert/promote contract.
//!
//! The classifier lexes the before/after candidate sources: a change that
//! only moves comments, whitespace, identifier names or string prose is
//! churn and carries a -10.0 penalty, so it can never be kept and never
//! reaches the 100.0 promotion bar. The score vector is the five audit
//! results on fixed weights (20/20/rate*15/rate*35/10); the replay audit
//! is a hard gate at 1.0. The cost delta is REAL: measured bytes, measured
//! warning counts, measured tokens — never a proxy.
//!
//! The keep contract: a candidate is kept (copied over the last-known-good
//! snapshot) iff the change is substantive and it beats the best score, or
//! ties it with a lower cost delta and the gates passing. A revert
//! restores the snapshot and records the exact reason. A stall is three
//! consecutive rounds without a 0.01 improvement.

use crate::Json;

use super::audit;

// ---------------------------------------------------------------------------
// The churn classifier
// ---------------------------------------------------------------------------

/// What kind of change a round made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Churn {
    /// The code changed substantively.
    Code,
    /// Only the blueprint data changed.
    BlueprintData,
    /// Only string prose changed (error messages, descriptions).
    Wording,
    /// Only comments changed.
    Comment,
    /// Only identifier names changed.
    Rename,
    /// Only whitespace changed.
    Format,
    /// Nothing changed at all.
    Same,
}

impl Churn {
    pub fn label(&self) -> &'static str {
        match self {
            Churn::Code => "Code",
            Churn::BlueprintData => "BlueprintData",
            Churn::Wording => "Wording",
            Churn::Comment => "Comment",
            Churn::Rename => "Rename",
            Churn::Format => "Format",
            Churn::Same => "Same",
        }
    }

    /// The score penalty: substantive changes pay nothing, churn pays -10.0.
    pub fn penalty(&self) -> f64 {
        match self {
            Churn::Code | Churn::BlueprintData => 0.0,
            _ => -10.0,
        }
    }

    /// True when the change carries substance (code or blueprint data).
    pub fn is_substantive(&self) -> bool {
        matches!(self, Churn::Code | Churn::BlueprintData)
    }
}

/// Classify one round's change. The tool sources are lexed; the blueprint
/// comparison is structural. A tool source that did not move while the
/// blueprint data did is `BlueprintData`; an unmoved pair is `Same`.
pub fn classify_churn(before_tool: &str, after_tool: &str, before_blueprint: &Json, after_blueprint: &Json) -> Churn {
    if before_tool == after_tool {
        if before_blueprint != after_blueprint {
            return Churn::BlueprintData;
        }
        return Churn::Same;
    }
    let before_stripped = strip_comments(before_tool);
    let after_stripped = strip_comments(after_tool);
    if before_stripped == after_stripped {
        return Churn::Comment;
    }
    let before_flat = collapse_ws(&before_stripped);
    let after_flat = collapse_ws(&after_stripped);
    // A whitespace-only move may add or remove whitespace BETWEEN tokens
    // (`probe()` -> `probe ( )`), which run-collapsing does not erase; the
    // Format test therefore compares the whitespace-free skeletons, so a
    // move that only shifts where whitespace sits is Format, not Code.
    if squeeze_ws(&before_flat) == squeeze_ws(&after_flat) {
        return Churn::Format;
    }
    if mask_idents(&before_flat) == mask_idents(&after_flat) {
        return Churn::Rename;
    }
    if mask_strings(&before_flat) == mask_strings(&after_flat) {
        return Churn::Wording;
    }
    Churn::Code
}

/// Remove every comment from one Rust source: `//` line comments and `/* */`
/// block comments. String literals are respected, so a `//` inside a string
/// survives.
fn strip_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut index = 0usize;
    while index < bytes.len() {
        // A string literal: copy it whole, escapes included.
        if bytes[index] == b'"' {
            out.push('"');
            index += 1;
            while index < bytes.len() {
                match bytes[index] {
                    b'\\' => {
                        if index + 1 < bytes.len() {
                            out.push(bytes[index] as char);
                            out.push(bytes[index + 1] as char);
                            index += 2;
                        } else {
                            index += 1;
                        }
                    }
                    b'"' => {
                        out.push('"');
                        index += 1;
                        break;
                    }
                    other => {
                        out.push(other as char);
                        index += 1;
                    }
                }
            }
            continue;
        }
        // A line comment: drop to the end of the line.
        if index + 1 < bytes.len() && bytes[index] == b'/' && bytes[index + 1] == b'/' {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        // A block comment: drop to the closing delimiter (flat scan; the
        // generated sources carry no nested blocks).
        if index + 1 < bytes.len() && bytes[index] == b'/' && bytes[index + 1] == b'*' {
            index += 2;
            while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/') {
                index += 1;
            }
            index = (index + 2).min(bytes.len());
            continue;
        }
        // Any other character: copy one UTF-8 character.
        let ch = source[index..].chars().next().unwrap_or('\0');
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

/// Collapse every whitespace run to a single space and trim the ends.
fn collapse_ws(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut in_ws = false;
    for ch in source.chars() {
        if ch.is_whitespace() {
            in_ws = true;
            continue;
        }
        if in_ws && !out.is_empty() {
            out.push(' ');
        }
        in_ws = false;
        out.push(ch);
    }
    out.trim().to_owned()
}

/// Drop every whitespace character, keeping the non-whitespace skeleton in
/// order. Two sources with equal skeletons differ only in where whitespace
/// sits — the honest test for a whitespace-only (`Format`) move, because
/// run-collapsing still tells `probe()` apart from `probe ( )`.
fn squeeze_ws(source: &str) -> String {
    source.chars().filter(|ch| !ch.is_whitespace()).collect()
}

/// Replace every identifier run OUTSIDE a string literal with `#`, keeping
/// string bodies and the rest of the source intact. The string-boundary
/// awareness is what keeps a string-prose move classifiable as `Wording`:
/// without it the masked string bodies erase the very difference the
/// Wording step must see, and every prose move collapses into `Rename`.
fn mask_idents(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut index = 0usize;
    while index < bytes.len() {
        // A string literal: copy it whole, escapes included.
        if bytes[index] == b'"' {
            out.push('"');
            index += 1;
            while index < bytes.len() {
                match bytes[index] {
                    b'\\' => {
                        if index + 1 < bytes.len() {
                            out.push(bytes[index] as char);
                            out.push(bytes[index + 1] as char);
                            index += 2;
                        } else {
                            index += 1;
                        }
                    }
                    b'"' => {
                        out.push('"');
                        index += 1;
                        break;
                    }
                    other => {
                        out.push(other as char);
                        index += 1;
                    }
                }
            }
            continue;
        }
        // An identifier run: mask it whole.
        if bytes[index].is_ascii_alphabetic() || bytes[index] == b'_' {
            out.push('#');
            index += 1;
            while index < bytes.len() {
                let next = bytes[index];
                if next.is_ascii_alphanumeric() || next == b'_' {
                    index += 1;
                } else {
                    break;
                }
            }
            continue;
        }
        let ch = source[index..].chars().next().unwrap_or('\0');
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

/// Replace every string-literal body with `@`, keeping identifiers intact.
fn mask_strings(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'"' {
            out.push('"');
            index += 1;
            while index < bytes.len() && bytes[index] != b'"' {
                if bytes[index] == b'\\' && index + 1 < bytes.len() {
                    index += 1;
                }
                index += 1;
            }
            out.push('@');
            if index < bytes.len() {
                out.push('"');
                index += 1;
            }
            continue;
        }
        let ch = source[index..].chars().next().unwrap_or('\0');
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

// ---------------------------------------------------------------------------
// The score vector
// ---------------------------------------------------------------------------

/// The five audit verdicts the score vector consumes.
pub struct AuditVerdicts {
    pub static_ok: bool,
    pub compile_ok: bool,
    pub prediction_pass_rate: f64,
    pub replay_pass_rate: f64,
    pub harness_contract_ok: bool,
}

/// The score of one candidate.
#[derive(Clone, Debug)]
pub struct Scorecard {
    pub static_points: f64,
    pub compile_points: f64,
    pub prediction_points: f64,
    pub replay_points: f64,
    pub contract_points: f64,
    pub churn_penalty: f64,
    pub total: f64,
    /// The replay audit is the hard gate: it must be exactly 1.0.
    pub replay_hard_gate: bool,
    /// Promotion requires a perfect 100.0.
    pub can_promote: bool,
}

impl Scorecard {
    pub fn to_json(&self) -> Json {
        crate::obj(vec![
            ("static_points", crate::Json::Num(self.static_points.to_string())),
            ("compile_points", crate::Json::Num(self.compile_points.to_string())),
            ("prediction_points", crate::Json::Num(self.prediction_points.to_string())),
            ("replay_points", crate::Json::Num(self.replay_points.to_string())),
            ("contract_points", crate::Json::Num(self.contract_points.to_string())),
            ("churn_penalty", crate::Json::Num(self.churn_penalty.to_string())),
            ("total", crate::Json::Num(self.total.to_string())),
            ("replay_hard_gate", crate::Json::Bool(self.replay_hard_gate)),
            ("can_promote", crate::Json::Bool(self.can_promote)),
        ])
    }
}

/// The fixed weights.
pub const STATIC_POINTS: f64 = 20.0;
pub const COMPILE_POINTS: f64 = 20.0;
pub const PREDICTION_POINTS: f64 = 15.0;
pub const REPLAY_POINTS: f64 = 35.0;
pub const CONTRACT_POINTS: f64 = 10.0;
pub const CHURN_PENALTY: f64 = -10.0;
/// The promotion bar: a perfect score.
pub const PROMOTION_BAR: f64 = 100.0;

/// Score one candidate: the audit verdicts on the fixed weights plus the
/// churn penalty.
pub fn score(verdicts: &AuditVerdicts, churn: Churn) -> Scorecard {
    let static_points = if verdicts.static_ok { STATIC_POINTS } else { 0.0 };
    let compile_points = if verdicts.compile_ok { COMPILE_POINTS } else { 0.0 };
    let prediction_points = verdicts.prediction_pass_rate.clamp(0.0, 1.0) * PREDICTION_POINTS;
    let replay_points = verdicts.replay_pass_rate.clamp(0.0, 1.0) * REPLAY_POINTS;
    let contract_points = if verdicts.harness_contract_ok { CONTRACT_POINTS } else { 0.0 };
    let churn_penalty = churn.penalty();
    let total = static_points + compile_points + prediction_points + replay_points + contract_points + churn_penalty;
    let replay_hard_gate = verdicts.replay_pass_rate == 1.0;
    Scorecard {
        static_points,
        compile_points,
        prediction_points,
        replay_points,
        contract_points,
        churn_penalty,
        total,
        replay_hard_gate,
        // A perfect 100.0 is exact here: every term is an integer-valued
        // float or a rate times an integer weight, and a churn penalty
        // only ever pulls the total below the bar.
        can_promote: total == PROMOTION_BAR,
    }
}

// ---------------------------------------------------------------------------
// The real cost delta
// ---------------------------------------------------------------------------

/// The real cost delta of one round, from measured bytes, measured
/// warning counts and measured tokens:
///
/// `delta_c = (candidate_bytes - lkg_bytes) / max(lkg_bytes, 1024)`
///         `+ 0.01 * (warnings_after - warnings_before)`
///         `+ 0.0001 * total_tokens_used`
pub fn delta_c(candidate_bytes: u64, lkg_bytes: u64, warnings_before: u64, warnings_after: u64, total_tokens_used: u64) -> f64 {
    let size_term = (candidate_bytes as f64 - lkg_bytes as f64) / (lkg_bytes.max(1024) as f64);
    let warning_term = 0.01 * (warnings_after as f64 - warnings_before as f64);
    let token_term = 0.0001 * (total_tokens_used as f64);
    size_term + warning_term + token_term
}

// ---------------------------------------------------------------------------
// The keep / revert / promote contract
// ---------------------------------------------------------------------------

/// The outcome of one round.
#[derive(Clone, Debug)]
pub enum Outcome {
    /// The candidate was kept: copied over the last-known-good snapshot.
    Accepted,
    /// The candidate was rejected, with the exact reason.
    Rejected(String),
}

/// Why a candidate was kept or reverted.
#[derive(Clone, Debug)]
pub struct KeepDecision {
    pub keep: bool,
    /// The exact reason, recorded in the ledger and the proposal memory.
    pub reason: String,
    /// True when the round promotes the candidate to the library.
    pub promote: bool,
}

/// Decide the keep/revert outcome of one audited candidate.
///
/// A candidate is kept iff the change is substantive (or the sole failing
/// audit is the harness contract and the only bytes that moved are the
/// usage document) AND it beats the best score, or ties it with a lower
/// cost delta while the gates hold. A churn-only change is never kept.
pub fn decide_keep(
    scorecard: &Scorecard,
    churn: Churn,
    best_score: f64,
    candidate_delta_c: f64,
    best_delta_c: f64,
    failed_audits: &[&str],
    usage_only_change: bool,
) -> KeepDecision {
    // 1. The substance gate.
    let usage_exception = usage_only_change
        && !churn.is_substantive()
        && failed_audits.len() == 1
        && failed_audits[0] == audit::HARNESS_CONTRACT;
    if !churn.is_substantive() && !usage_exception {
        return KeepDecision {
            keep: false,
            reason: format!(
                "churn-only change ({}): the -10.0 penalty keeps it out; only a usage-document repair of the harness contract alone may ride through",
                churn.label()
            ),
            promote: false,
        };
    }
    // 2. The score gate: beat the best, or tie with a lower cost delta and
    //    the hard gates holding.
    if scorecard.total > best_score {
        return KeepDecision {
            keep: true,
            reason: format!(
                "score {} beats best {} with a {} change",
                scorecard.total,
                best_score,
                churn.label()
            ),
            promote: scorecard.can_promote,
        };
    }
    if scorecard.total == best_score && candidate_delta_c < best_delta_c && scorecard.replay_hard_gate {
        return KeepDecision {
            keep: true,
            reason: format!(
                "score {} ties best {} with a lower cost delta ({candidate_delta_c} < {best_delta_c}) and the gates holding",
                scorecard.total, best_score
            ),
            promote: scorecard.can_promote,
        };
    }
    KeepDecision {
        keep: false,
        reason: format!(
            "score {} does not beat best {} (delta_c {candidate_delta_c} vs {best_delta_c})",
            scorecard.total, best_score
        ),
        promote: false,
    }
}

// ---------------------------------------------------------------------------
// The stall detector
// ---------------------------------------------------------------------------

/// The stall window and the improvement threshold, both pinned by the
/// spec: three consecutive rounds without a 0.01 improvement.
pub const STALL_WINDOW: usize = 3;
pub const STALL_DELTA: f64 = 0.01;

/// True when the best score has not improved by at least the threshold
/// across the last `STALL_WINDOW` rounds. The history is the per-round
/// best score; fewer than a full window is never a stall.
pub fn stall_flag(best_score_history: &[f64]) -> bool {
    if best_score_history.len() < STALL_WINDOW {
        return false;
    }
    let window = &best_score_history[best_score_history.len() - STALL_WINDOW..];
    let improvement = window.last().copied().unwrap_or(window[0]) - window.first().copied().unwrap_or(window[0]);
    improvement < STALL_DELTA
}

#[cfg(test)]
mod inline_tests {
    use super::*;

    fn blueprint(value: &str) -> Json {
        crate::parse(value).expect("the fixture parses")
    }

    #[test]
    fn the_classifier_separates_every_churn_kind() {
        let base = "fn probe() -> u32 { 1 } // answer\n";
        assert_eq!(classify_churn(base, base, &blueprint("{}"), &blueprint("{}")), Churn::Same);
        assert_eq!(
            classify_churn(base, "fn probe() -> u32 { 1 } // a different answer\n", &blueprint("{}"), &blueprint("{}")),
            Churn::Comment
        );
        assert_eq!(
            classify_churn(base, "fn  probe ( )  ->  u32 { 1 }\n// answer\n", &blueprint("{}"), &blueprint("{}")),
            Churn::Format
        );
        assert_eq!(
            classify_churn(base, "fn answer_fn() -> u32 { 1 } // answer\n", &blueprint("{}"), &blueprint("{}")),
            Churn::Rename
        );
        let word_base = "fn note() -> &str { \"original\" }\n";
        assert_eq!(
            classify_churn(word_base, "fn note() -> &str { \"reworded\" }\n", &blueprint("{}"), &blueprint("{}")),
            Churn::Wording
        );
        assert_eq!(
            classify_churn(base, "fn probe() -> u32 { 2 }\n", &blueprint("{}"), &blueprint("{}")),
            Churn::Code
        );
        assert_eq!(
            classify_churn(base, base, &blueprint("{\"a\":1}"), &blueprint("{\"a\":2}")),
            Churn::BlueprintData
        );
    }

    #[test]
    fn a_perfect_candidate_scores_one_hundred_and_a_churned_one_ninety() {
        let perfect = AuditVerdicts {
            static_ok: true,
            compile_ok: true,
            prediction_pass_rate: 1.0,
            replay_pass_rate: 1.0,
            harness_contract_ok: true,
        };
        let clean = score(&perfect, Churn::Code);
        assert_eq!(clean.total, 100.0);
        assert!(clean.can_promote);
        assert!(clean.replay_hard_gate);

        let churned = score(&perfect, Churn::Comment);
        assert_eq!(churned.total, 90.0);
        assert!(!churned.can_promote);

        let failing = AuditVerdicts {
            static_ok: false,
            compile_ok: true,
            prediction_pass_rate: 0.5,
            replay_pass_rate: 0.0,
            harness_contract_ok: true,
        };
        let partial = score(&failing, Churn::Code);
        assert_eq!(partial.total, 20.0 + 7.5 + 10.0);
        assert!(!partial.can_promote);
        assert!(!partial.replay_hard_gate);
    }

    #[test]
    fn the_cost_delta_is_real_and_signed() {
        // Smaller candidate, fewer warnings, zero tokens: negative delta.
        let shrinking = delta_c(900, 1000, 2, 0, 0);
        assert!(shrinking < 0.0, "a shrinking candidate must cost less: {shrinking}");
        // The floor: lkg_bytes never divides by zero.
        let floor = delta_c(1024, 0, 0, 0, 0);
        assert!(floor.is_finite());
        // Warning and token terms move it the right way.
        let with_tokens = delta_c(1000, 1000, 0, 0, 10_000);
        assert!((with_tokens - 1.0).abs() < 1e-9, "10k tokens must cost 1.0: {with_tokens}");
        let with_warnings = delta_c(1000, 1000, 0, 3, 0);
        assert!((with_warnings - 0.03).abs() < 1e-9, "three warnings must cost 0.03: {with_warnings}");
    }

    #[test]
    fn the_keep_contract_reverts_churn_and_keeps_substance() {
        let perfect = Scorecard {
            static_points: 20.0,
            compile_points: 20.0,
            prediction_points: 15.0,
            replay_points: 35.0,
            contract_points: 10.0,
            churn_penalty: -10.0,
            total: 90.0,
            replay_hard_gate: true,
            can_promote: false,
        };
        let churned = decide_keep(&perfect, Churn::Comment, 0.0, 0.0, 0.0, &[], false);
        assert!(!churned.keep, "a comment-only change is never kept");
        assert!(churned.reason.contains("Comment"), "the reason names the churn: {}", churned.reason);

        // The usage-document exception rides through when the harness
        // contract alone fails.
        let exception = decide_keep(&perfect, Churn::Comment, 0.0, 0.0, 0.0, &[audit::HARNESS_CONTRACT], true);
        assert!(exception.keep, "a usage-only harness-contract repair is kept: {}", exception.reason);

        // A substantive candidate that beats the best is kept.
        let full = Scorecard { churn_penalty: 0.0, total: 100.0, can_promote: true, ..perfect.clone() };
        let kept = decide_keep(&full, Churn::Code, 90.0, 0.0, 0.0, &[], false);
        assert!(kept.keep && kept.promote);

        // A tie with a higher cost delta is reverted.
        let tied = Scorecard { churn_penalty: 0.0, total: 100.0, can_promote: true, ..perfect.clone() };
        let reverted = decide_keep(&tied, Churn::Code, 100.0, 0.5, 0.1, &[], false);
        assert!(!reverted.keep, "a tie must pay a lower cost delta");
    }

    #[test]
    fn the_stall_flag_needs_a_window_and_a_flat_line() {
        assert!(!stall_flag(&[90.0, 90.0]), "two rounds are never a stall");
        assert!(stall_flag(&[90.0, 90.0, 90.0]), "a flat line over the window is a stall");
        assert!(!stall_flag(&[80.0, 85.0, 95.0]), "improvement past the threshold is not a stall");
        assert!(stall_flag(&[80.0, 80.0, 80.005]), "an improvement under the threshold is a stall");
    }
}