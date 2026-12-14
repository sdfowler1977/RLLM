#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
extern crate self as rea_native;
#[path = "../core/rea_cabi_stub.rs"]
mod rea_cabi_stub;
include!("../core/lib.rs");
pub fn exchange(root: &std::path::Path, line: &str) -> String { rea_cabi_stub::exchange(root, line) }

#[path = "twin/check_report.rs"]
mod check_report;

fn main() {
    let mut tmp = std::env::temp_dir();
    tmp.push(format!("rllm_explore_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    std::env::set_var("LOCALAPPDATA", &tmp);

    let mut passed: Vec<&str> = Vec::new();
    let mut failed: Vec<String> = Vec::new();

    let set = artex::run("exploration_set_goal", &parse("{\"goal\":\"Connect to the LAN lights and turn them off\"}").unwrap());
    if set.is_ok() { passed.push("set_goal succeeds"); } else { failed.push("set_goal succeeds".into()); }

    let mut saw_pivot = false;
    let mut pivot_mentions_phone = false;
    let mut exhausted_before_pivot = false;
    let mut exhausted_after_pivot = false;
    let mut punt_in_stream = false;
    for _ in 0..40 {
        let r = artex::run("exploration_next", &parse("{}").unwrap());
        let out = match r { Ok(j) => j.string(), Err(e) => { failed.push(format!("next errored: {e}")); break; } };
        if out.contains("companion") || out.contains("device_phone") {
            saw_pivot = true;
            if out.contains("device_phone") || out.contains("companion phone") || out.contains("companion devices") { pivot_mentions_phone = true; }
        }
        if application::tool_format::user_punt_reply(&out) { punt_in_stream = true; }
        if out.contains("frontier_exhausted") {
            if saw_pivot { exhausted_after_pivot = true; } else { exhausted_before_pivot = true; }
            break;
        }
        if out.contains("\"done\":true") { break; }
    }

    if saw_pivot { passed.push("planner injects a companion-phone pivot intent"); } else { failed.push("planner injects a companion-phone pivot intent".into()); }
    if pivot_mentions_phone { passed.push("pivot intent references the companion phone / device_phone"); } else { failed.push("pivot intent references the companion phone / device_phone".into()); }
    if !exhausted_before_pivot { passed.push("never declares frontier_exhausted before trying the companion-phone pivot"); } else { failed.push("never declares frontier_exhausted before trying the companion-phone pivot".into()); }
    if exhausted_after_pivot { passed.push("declares frontier_exhausted only after the companion-phone pivot is also drained"); } else { failed.push("declares frontier_exhausted only after the companion-phone pivot is also drained".into()); }
    if !punt_in_stream { passed.push("planner never emits a user-punt in its instruction stream"); } else { failed.push("planner never emits a user-punt in its instruction stream".into()); }

    let again = artex::run("exploration_next", &parse("{}").unwrap()).map(|j| j.string()).unwrap_or_default();
    if again.contains("frontier_exhausted") || again.contains("goal_verified") { passed.push("stays terminal after exhaustion (pivot not re-injected)"); } else { failed.push("stays terminal after exhaustion (pivot not re-injected)".into()); }

    let punt = artex::run("exploration_set_goal", &parse("{\"goal\":\"Can you give me the IP address and local key for the lights?\"}").unwrap());
    if punt.is_err() { passed.push("punting goal is rejected"); } else { failed.push("punting goal is rejected".into()); }

    let _ = artex::run("exploration_set_goal", &parse("{\"goal\":\"Verify the living room TV is powered on\"}").unwrap());
    if artex::goal_open() { passed.push("goal_open is true while a set goal is unverified"); } else { failed.push("goal_open is true while a set goal is unverified".into()); }
    let graph_file = tmp.join("rllm").join("exploration").join("graph.json");
    std::fs::write(&graph_file, "{\"goal\":\"Verify the living room TV is powered on\",\"verified\":true,\"nodes\":[],\"edges\":[],\"frontier\":[]}").unwrap();
    if !artex::goal_open() { passed.push("goal_open is false once the goal is verified"); } else { failed.push("goal_open is false once the goal is verified".into()); }
    std::fs::write(&graph_file, "{\"goal\":null,\"verified\":false,\"nodes\":[],\"edges\":[],\"frontier\":[]}").unwrap();
    if !artex::goal_open() { passed.push("goal_open is false with no goal"); } else { failed.push("goal_open is false with no goal".into()); }

    let _ = std::fs::remove_dir_all(&tmp);
    println!("exploration: {} checks passed, {} failed", passed.len(), failed.len());
    for line in &failed { println!("FAILED: {line}"); }
    if !failed.is_empty() { std::process::exit(1); }
    check_report::publish("exploration", &passed);
}
