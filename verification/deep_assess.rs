//! Verification twin for the assessment journal.
//!
//! The permission probe matches the product decision for a tool that adds no
//! review-required path: YOLO stands down for every call, including a mutation.
//! Limited stands down only for the read. Any other mode does not.
#![allow(dead_code)]

fn yolo_probe(permission_mode: &str, action: &str) -> bool {
    let readonly = action == "list_graph";
    match permission_mode {
        "yolo" => true,
        "limited" => readonly,
        _ => false,
    }
}

#[path = "../core/deep_assess_model.rs"]
mod deep_assess_model;


fn main() {}
