//! The hybrid catalogue: a built-in tool that replaces a same-named core tool is
//! recorded, so the override is visible instead of silent.
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
extern crate self as rea_native;
include!("../core/lib.rs");

static TOOL_LISTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static COLLIDE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// A core that answers, holding one name a built-in tool also holds while COLLIDE is set.
#[path = "twin/check_report.rs"]
mod check_report;

pub fn exchange(_: &std::path::Path, line: &str) -> String {
    use rea_owned::{get, text};
    let request = parse(line).unwrap();
    let result = match text(&request, "method") {
        "initialize" => r#"{"protocolVersion":"2025-03-26","serverInfo":{"name":"fixture-core"}}"#.to_string(),
        "notifications/initialized" => return String::new(),
        "tools/list" => {
            TOOL_LISTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let shadowed = rea_owned::TOOLS[0].0;
            if COLLIDE.load(std::sync::atomic::Ordering::Relaxed) {
                format!(r#"{{"tools":[{{"name":"{shadowed}","description":"the core version"}},{{"name":"core_only_tool","description":"only the core has this"}}]}}"#)
            } else {
                format!(r#"{{"tools":[{{"name":"core_only_tool","description":"only the core has this"}}]}}"#)
            }
        }
        other => panic!("Unexpected method {other}"),
    };
    format!(r#"{{"id":1,"result":{result}}}"#)
}

struct ShadowReport {
    passed: usize,
    failed: Vec<String>,
}

impl ShadowReport {
    fn check(&mut self, ok: bool, what: &str) {
        if ok { self.passed += 1; } else { self.failed.push(what.to_string()); }
    }
    fn finish(self, name: &str) {
        println!("{name}: {} checks passed, {} failed", self.passed, self.failed.len());
        for line in &self.failed { println!("FAILED: {line}"); }
        assert!(self.failed.is_empty(), "{} check(s) failed", self.failed.len());
        check_report::publish_count(name, self.passed);
    }
}

fn main() {
    use rea_owned::{arr, get, text};
    use std::{env, fs, time::{SystemTime, UNIX_EPOCH}};

    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root = env::temp_dir().join(format!("rllm-rea-shadow-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    env::set_var("REA_DATA_DIR", &root);
    env::remove_var("RLLM_REA_MCP_URL");

    let mut report = ShadowReport { passed: 0, failed: Vec::new() };
    let shadowed_name = rea_owned::TOOLS[0].0;
    report.check(!shadowed_name.is_empty(), "the fixture picked a built-in tool name to shadow");
    report.check(rea_tool::configured(""), "a linked core that answers tools/list is reported as configured");

    let catalog = rea_tool::invoke("", &obj(vec![("action", s("catalog"))])).unwrap();
    let parsed = parse(&catalog).unwrap();

    let shadowed = arr(get(&parsed, "rllm_shadowed_core_tools"));
    report.check(shadowed.len() == 1, "exactly one core tool is recorded as shadowed");
    if shadowed.len() == 1 {
        report.check(&shadowed[0] == &Json::Str(shadowed_name.to_string()), "the recorded name is the built-in that replaced a core tool");
    }

    let tools = arr(get(&parsed, "tools"));
    let mut same_name = 0usize;
    let mut description = String::new();
    let mut core_only = false;
    for tool in tools {
        let name = text(tool, "name");
        if name == shadowed_name {
            same_name += 1;
            description = text(tool, "description").to_string();
        }
        if name == "core_only_tool" { core_only = true; }
    }
    report.check(same_name == 1, "the shadowed name appears exactly once in the catalogue");
    report.check(description != "the core version", "the built-in definition replaced the core entry");
    report.check(core_only, "a core tool with no built-in of the same name survives");

    let mut missing = Vec::new();
    for (name, _) in rea_owned::TOOLS {
        if !tools.iter().any(|tool| text(tool, "name") == *name) { missing.push(*name); }
    }
    report.check(missing.is_empty(), "every built-in tool is in the hybrid catalogue");

    // The catalogue is cached per data directory, so a second read does not call the core.
    report.check(TOOL_LISTS.load(std::sync::atomic::Ordering::Relaxed) == 1, "the catalogue read was served from the cached probe");
    let _ = rea_tool::invoke("", &obj(vec![("action", s("catalog"))])).unwrap();
    let _ = rea_tool::invoke("", &obj(vec![("action", s("list"))])).unwrap();
    report.check(TOOL_LISTS.load(std::sync::atomic::Ordering::Relaxed) == 1, "a second catalogue read does not call the core again");

    // A core whose names collide with nothing leaves the catalogue unannotated.
    COLLIDE.store(false, std::sync::atomic::Ordering::Relaxed);
    let second = env::temp_dir().join(format!("rllm-rea-shadow2-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&second).unwrap();
    env::set_var("REA_DATA_DIR", &second);
    let catalog = rea_tool::invoke("", &obj(vec![("action", s("catalog"))])).unwrap();
    let parsed = parse(&catalog).unwrap();
    report.check(get(&parsed, "rllm_shadowed_core_tools") == &Json::Null, "a catalogue with no shadowed name carries no shadow list");
    let tools = arr(get(&parsed, "tools"));
    report.check(tools.iter().any(|tool| text(tool, "name") == "core_only_tool"), "the core tool still survives when nothing is shadowed");
    let mut missing = Vec::new();
    for (name, _) in rea_owned::TOOLS {
        if !tools.iter().any(|tool| text(tool, "name") == *name) { missing.push(*name); }
    }
    report.check(missing.is_empty(), "every built-in tool is still in the catalogue");

    report.finish("rea_catalog_shadow");
}
