//! Hash-chained notes of settled calls. Verification reports a changed row.
//! The note does not refuse the call that was just settled, and it does not ask.

#[path = "activity_chain_model.rs"]
mod model;

// A direct test of this file runs the chain model. The product crate compiles
// the tool below against the application types, including during its own tests.
#[cfg(not(test))]
include!("activity_chain_host.rs");
