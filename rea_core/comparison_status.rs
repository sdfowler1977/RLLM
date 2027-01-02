//! One derivation of the overall status of a function comparison.
//!
//! The producer of a function comparison and the validator of that same
//! comparison used to derive the overall status from two different precedence
//! rules: the producer preferred a changed dimension over an unknown one, and
//! the validator preferred the unknown one. A comparison that held one changed
//! and one unknown dimension therefore carried a status its own validator
//! rejected, so the honest states of a comparison could disagree with each
//! other. Both sides now call the function below, so a comparison cannot
//! describe itself two ways.
//!
//! The precedence follows the one the process comparison already applies: a
//! change outranks an unresolved branch, and an unresolved branch outranks an
//! unchanged result. The process comparison's two higher tiers, a truncated
//! dimension and a contradicting dimension, have no counterpart here, because
//! a function comparison's own status vocabulary is unchanged, changed and
//! unknown. A dimension that is unknown stays in the dimension list and in the
//! change list, so the unresolved branch is never hidden by the change that
//! outranks it.

/// The overall status of a function comparison.
///
/// `match_status` is the status of the comparison's function match and
/// `dimension_statuses` holds the status of each of its dimensions.
pub(crate) fn function_comparison_status(match_status: &str, dimension_statuses: &[&str]) -> &'static str {
    match match_status {
        "mismatched" => "changed",
        "ambiguous" => "unknown",
        _ => {
            if dimension_statuses.contains(&"changed") {
                "changed"
            } else if dimension_statuses.contains(&"unknown") {
                "unknown"
            } else {
                "unchanged"
            }
        }
    }
}
