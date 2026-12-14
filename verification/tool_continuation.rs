#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
extern crate self as rea_native;
#[path = "../core/rea_cabi_stub.rs"]
mod rea_cabi_stub;
include!("../core/lib.rs");
pub fn exchange(root: &std::path::Path, line: &str) -> String { rea_cabi_stub::exchange(root, line) }

#[path = "twin/check_report.rs"]
mod check_report;

fn main() {
    let mut passed: Vec<&str> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let mut check = |ok: bool, what: &'static str| { if ok { passed.push(what); } else { failed.push(what.to_string()); } };
    let empty = concat!("Checking the tool.\n\n", "```", "json\n\n", "```", "\n");
    check(application::tool_format::incomplete_tool_attempt(empty), "empty json fence is incomplete");
    let empty_obj = concat!("Calling now.\n\n", "```", "json\n{}\n", "```", "\n");
    check(application::tool_format::incomplete_tool_attempt(empty_obj), "empty object fence is incomplete");
    check(!application::tool_format::incomplete_tool_attempt("{\"tool\":\"rea\",\"args\":{\"name\":\"list\"}}"), "bare proposal is complete");
    let unclosed = concat!("I will use the tool.\n\n", "```", "json\n");
    check(application::tool_format::incomplete_tool_attempt(unclosed), "unclosed fence is incomplete");
    check(application::tool_format::user_punt_reply("Can you give me the IP address of the light?"), "asks for IP is punt");
    check(application::tool_format::user_punt_reply("Where can I find the instructions for pairing?"), "asks for instructions is punt");
    check(!application::tool_format::user_punt_reply("Scanning 192.168.4.0/24 for Tuya devices on TCP 6668."), "discovery prose is not punt");
    let announced = concat!("The tool needs target. Calling it now.\n\n", "```", "json\n\n", "```");
    check(application::tool_format::incomplete_tool_attempt(announced), "announced call + empty fence");
    println!("tool_continuation: {} checks passed, {} failed", passed.len(), failed.len());
    for line in &failed { println!("FAILED: {line}"); }
    if !failed.is_empty() { std::process::exit(1); }
    check_report::publish("tool_continuation", &passed);
}
