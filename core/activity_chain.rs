//! Hash-chained notes of settled calls. Verification reports a changed row.
//! The note does not refuse the call that was just settled, and it does not ask.

#[path = "activity_chain_model.rs"]
mod model;

// Product embedding always includes the tool host. Model-only unit cases live in
// activity_chain_model.rs and run under the product test binary as nested tests.
include!("activity_chain_host.rs");
