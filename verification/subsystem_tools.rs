//! The two analysis subsystems are registered as built-in REA tools: every name is
//! advertised, every schema is the focused one its own operation reads, and every
//! tool answers through the real dispatcher rather than only inside its own module.
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
extern crate self as rea_native;
include!("../core/lib.rs");

/// A core that answers, so the hybrid catalogue can be read.
#[path = "twin/check_report.rs"]
mod check_report;

pub fn exchange(_: &std::path::Path, line: &str) -> String {
    use rea_owned::{get, text};
    let request = parse(line).unwrap();
    let result = match text(&request, "method") {
        "initialize" => r#"{"protocolVersion":"2025-03-26","serverInfo":{"name":"fixture-core"}}"#.to_string(),
        "notifications/initialized" => return String::new(),
        "tools/list" => r#"{"tools":[]}"#.to_string(),
        other => panic!("Unexpected method {other}"),
    };
    format!(r#"{{"id":1,"result":{result}}}"#)
}

struct ToolReport {
    passed: usize,
    failed: Vec<String>,
}

impl ToolReport {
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
    use rea_owned::{arr, get, num, text};
    use std::{env, fs, time::{SystemTime, UNIX_EPOCH}};

    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root = env::temp_dir().join(format!("rllm-subsystem-tools-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    env::set_var("REA_DATA_DIR", &root);
    env::remove_var("RLLM_REA_MCP_URL");

    let mut report = ToolReport { passed: 0, failed: Vec::new() };
    let names = [
        "program_graph_build", "program_graph_query", "program_graph_slice",
        "binary_decode", "binary_demangle", "binary_pseudocode", "binary_functions", "binary_diff",
    ];

    // Every name is advertised by the built-in registry.
    for name in names {
        report.check(rea_owned::TOOLS.iter().any(|(owned, _)| *owned == name), &format!("{name} is in the built-in tool list"));
    }

    // The graph descriptions are the module's own, so the two lists cannot drift apart.
    for (name, description) in program_graph::TOOLS {
        let listed = rea_owned::TOOLS.iter().find(|(owned, _)| owned == name);
        report.check(listed.map(|(_, held)| *held == *description).unwrap_or(false), &format!("{name} keeps the description its module declares"));
    }

    // Every schema is the focused one its operation reads, never the shared fallback:
    // the shared schema has no isa, query, sink or symbols property at all.
    let schema_of = |name: &str| rea_owned::operation(&obj(vec![("action", s("schema")), ("name", s(name))])).unwrap();
    let has_property = |schema: &Json, key: &str| get(get(schema, "inputSchema"), "properties") != &Json::Null && {
        let properties = get(get(schema, "inputSchema"), "properties");
        match properties { Json::Obj(fields) => fields.get(key).is_some(), _ => false }
    };
    let required_of = |schema: &Json| arr(get(get(schema, "inputSchema"), "required")).iter().map(|item| item.text().unwrap_or("").to_string()).collect::<Vec<String>>();

    let build_schema = schema_of("program_graph_build");
    report.check(has_property(&build_schema, "text"), "program_graph_build declares the text source");
    report.check(has_property(&build_schema, "class_hex"), "program_graph_build declares the class_hex source");
    report.check(get(get(&build_schema, "inputSchema"), "anyOf") != &Json::Null, "program_graph_build requires one of its three sources");

    let query_schema = schema_of("program_graph_query");
    report.check(required_of(&query_schema) == vec!["query".to_string()], "program_graph_query requires query");
    report.check(has_property(&query_schema, "graph_id"), "program_graph_query declares graph_id");

    let slice_schema = schema_of("program_graph_slice");
    report.check(required_of(&slice_schema) == vec!["sink".to_string()], "program_graph_slice requires sink");
    report.check(has_property(&slice_schema, "edge_kinds"), "program_graph_slice declares edge_kinds");

    let decode_schema = schema_of("binary_decode");
    report.check(required_of(&decode_schema) == vec!["isa".to_string()], "binary_decode requires isa");
    report.check(has_property(&decode_schema, "hex") && has_property(&decode_schema, "bytes") && has_property(&decode_schema, "path"), "binary_decode declares its three byte sources");
    report.check(has_property(&decode_schema, "address") && has_property(&decode_schema, "limit"), "binary_decode declares address and limit");

    let pseudo_schema = schema_of("binary_pseudocode");
    report.check(required_of(&pseudo_schema) == vec!["isa".to_string()], "binary_pseudocode requires isa");
    report.check(has_property(&pseudo_schema, "name") && has_property(&pseudo_schema, "params"), "binary_pseudocode declares name and params");

    let functions_schema = schema_of("binary_functions");
    report.check(required_of(&functions_schema).is_empty(), "binary_functions requires no mandatory field");
    report.check(has_property(&functions_schema, "isa") && has_property(&functions_schema, "limit"), "binary_functions declares isa and limit");

    let demangle_schema = schema_of("binary_demangle");
    report.check(required_of(&demangle_schema).is_empty(), "binary_demangle requires no mandatory field");
    report.check(has_property(&demangle_schema, "symbols") && has_property(&demangle_schema, "symbol") && has_property(&demangle_schema, "name"), "binary_demangle declares its three symbol sources");

    let diff_schema = schema_of("binary_diff");
    report.check(get(get(&diff_schema, "inputSchema"), "allOf") != &Json::Null, "binary_diff requires a left and a right side");
    report.check(has_property(&diff_schema, "left_bytes") && has_property(&diff_schema, "right_path"), "binary_diff declares the flat side arguments");

    // Every tool answers through the built-in dispatcher.
    let decoded = rea_owned::run("binary_decode", &obj(vec![("isa", s("x86_64")), ("hex", s("554889e5c3"))])).unwrap().unwrap();
    report.check(num(&decoded, "count") >= 3, "binary_decode returns the decoded instructions");
    report.check(decoded.string().contains("mov"), "binary_decode names the decoded mnemonic");
    report.check(decoded.string().contains("ret"), "binary_decode names the return instruction");

    let demangled = rea_owned::run("binary_demangle", &obj(vec![("symbol", s("_ZN3foo3barEv"))])).unwrap().unwrap();
    report.check(num(&demangled, "count") == 1, "binary_demangle reports one symbol");
    report.check(demangled.string().contains("foo::bar"), "binary_demangle demangles an Itanium name");

    let pseudocode = rea_owned::run("binary_pseudocode", &obj(vec![
        ("isa", s("x86_64")), ("hex", s("554889e5c3")), ("name", s("probe")),
    ])).unwrap().unwrap();
    report.check(text(&pseudocode, "name") == "probe", "binary_pseudocode keeps the requested function name");
    report.check(!text(&pseudocode, "signature").is_empty(), "binary_pseudocode returns a typed signature");
    report.check(!text(&pseudocode, "text").is_empty(), "binary_pseudocode returns typed C text");

    let functions = rea_owned::run("binary_functions", &obj(vec![("isa", s("x86_64")), ("hex", s("554889e5c3"))])).unwrap().unwrap();
    report.check(get(&functions, "format") != &Json::Null, "binary_functions reports the container format");
    report.check(get(&functions, "functions") != &Json::Null, "binary_functions reports the discovered functions");

    let diff = rea_owned::run("binary_diff", &obj(vec![
        ("left_bytes", s("554889e5c3")), ("right_bytes", s("554889e5c3")), ("isa", s("x86_64")),
    ])).unwrap().unwrap();
    report.check(get(&diff, "identical") != &Json::Null, "binary_diff reports the identical count");
    report.check(get(&diff, "average_similarity") != &Json::Null, "binary_diff reports a similarity score");

    let graph = rea_owned::run("program_graph_build", &obj(vec![
        ("text", s("function probe(){ return fetch('https://example.com/x'); }")),
    ])).unwrap().unwrap();
    report.check(!arr(get(&graph, "nodes")).is_empty(), "program_graph_build returns graph nodes");
    report.check(!arr(get(&graph, "edges")).is_empty(), "program_graph_build returns graph edges");
    let graph_id = text(&graph, "graph_id").to_string();
    report.check(!graph_id.is_empty(), "program_graph_build names the graph it stored");

    let rejected = rea_owned::run("program_graph_query", &obj(vec![("graph_id", s(&graph_id)), ("query", s("MATCH"))]));
    report.check(rejected.is_some_and(|answer| answer.is_err()), "program_graph_query rejects a malformed query with the reason");

    let missing_sink = rea_owned::run("program_graph_slice", &obj(vec![("graph_id", s(&graph_id)), ("sink", s("no-such-node"))]));
    report.check(missing_sink.is_some_and(|answer| answer.is_err()), "program_graph_slice refuses a sink that is not in the graph");

    // The product path reaches the same tools.
    let listed = rea_tool::invoke("", &obj(vec![("action", s("list"))])).unwrap();
    for name in names {
        report.check(listed.contains(name), &format!("action list advertises {name}"));
    }
    let schema = rea_tool::invoke("", &obj(vec![("action", s("schema")), ("name", s("binary_decode"))])).unwrap();
    report.check(schema.contains("isa"), "action schema returns the focused schema of a subsystem tool");
    let called = rea_tool::invoke("", &obj(vec![
        ("name", s("binary_decode")),
        ("arguments", obj(vec![("isa", s("x86_64")), ("hex", s("554889e5c3"))])),
    ])).unwrap();
    report.check(called.contains("mov"), "a named tool call reaches the subsystem tool");

    report.finish("subsystem_tools");
}
