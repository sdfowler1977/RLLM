#![allow(dead_code, unused_imports)]
extern crate self as rea_native;
include!("../core/lib.rs");

use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
static CALLS: AtomicUsize = AtomicUsize::new(0);
static CHECKS: AtomicUsize = AtomicUsize::new(0);

#[path = "twin/check_report.rs"]
mod check_report;

pub fn exchange(_: &std::path::Path, line: &str) -> String {
    use rea_owned::{get, text};
    let request = parse(line).unwrap();
    let result = match text(&request, "method") {
        "initialize" => r#"{"protocolVersion":"2025-03-26"}"#,
        "notifications/initialized" => return String::new(),
        "tools/list" => r#"{"tools":[]}"#,
        "tools/call" => {
            CALLS.fetch_add(1, AtomicOrdering::Relaxed);
            match text(get(&request, "params"), "name") {
                "success" => r#"{"isError":false,"content":[{"text":"ok"}]}"#,
                "legacy" => {
                    assert_eq!(get(get(&request, "params"), "arguments"), &Json::Arr(vec![]));
                    CHECKS.fetch_add(1, AtomicOrdering::Relaxed);
                    r#"{"isError":false}"#
                }
                "blank" => r#"{"isError":true,"content":[{"type":"image"}]}"#,
                "workflow" => r#"{"workflow":{},"tool_result":{"isError":true,"content":[{"text":"nested failure"}]}}"#,
                "open_binary" | "failure" => r#"{"isError":true,"content":[{"text":"first"},{"type":"image"},{"text":"second"}],"rllm_execution":{"path":"local"}}"#,
                other => panic!("Unexpected tool {other}"),
            }
        }
        other => panic!("Unexpected method {other}"),
    };
    format!(r#"{{"id":1,"result":{result}}}"#)
}

fn main() {
    use rea_owned::{arr, get, text};
    use std::{env, fs, time::{SystemTime, UNIX_EPOCH}};
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root = env::temp_dir().join(format!("rllm-rea-{}-{stamp}", std::process::id()));
    fs::create_dir(&root).unwrap();
    env::set_var("REA_DATA_DIR", &root);
    env::remove_var("RLLM_REA_MCP_URL");

    let mut state = obj(vec![]);
    let mut checks = 0usize;
    assert!(rea_investigation::prepare(&mut state, "What time is it?").unwrap().is_none());
    checks += 1;
    let input = root.join("sample.txt");
    fs::write(&input, "fixture").unwrap();
    let prompt = format!("Please read {}", input.display());
    assert!(rea_investigation::prepare(&mut state, &prompt).unwrap().is_none());
    checks += 1;
    let schema_query = obj(vec![("action", s("schema")), ("name", s("usb_driver_lookup"))]);
    let schema = rea_owned::operation(&schema_query).unwrap();
    let desktop = parse(&rea_tool::invoke("", &schema_query).unwrap()).unwrap();
    assert_eq!(get(&schema, "inputSchema"), get(&desktop, "inputSchema"));
    checks += 1;
    let fields = get(&schema, "inputSchema");
    assert_eq!(arr(get(fields, "required")), &[s("vid"), s("pid"), s("path")]);
    checks += 1;
    assert_eq!(get(get(fields, "properties"), "frame"), &Json::Null);
    checks += 1;
    // Every owned tool carries a focused input schema with an explicit required list.
    // The five tools that previously fell through to the shared 31-property schema are
    // listed here with the fields their own run() branch refuses to proceed without.
    for (name, expected, absent) in [
        ("usb_mark", &["path", "action"][..], "hex"),
        ("usb_hid", &[][..], "poll_ms"),
        ("usb_driver_lookup", &["vid", "pid", "path"][..], "frame"),
        ("usb_analyze", &["path"][..], "subscribe"),
        ("inspect_web_network_capture", &["path"][..], "seconds"),
        ("usb_capture", &["path", "source", "seconds"][..], "poll_ms"),
        ("usb_replay", &["driver_binary"][..], "subscribe"),
        ("inspect_owned_software", &["path"][..], "hex"),
        ("discover_device_services", &["target"][..], "hex"),
        ("evaluate_device", &["target"][..], "hex"),
    ] {
        let query = obj(vec![("action", s("schema")), ("name", s(name))]);
        let schema_value = rea_owned::operation(&query).unwrap();
        let schema_fields = get(&schema_value, "inputSchema");
        let actual: Vec<Json> = arr(get(schema_fields, "required")).to_vec();
        let wanted: Vec<Json> = expected.iter().map(|key| s(key)).collect();
        assert_eq!(actual, wanted, "required list for {name}");
        checks += 1;
        assert_eq!(
            get(get(schema_fields, "properties"), absent),
            &Json::Null,
            "{name} must not advertise the unrelated property {absent}"
        );
        checks += 1;
    }
    // evaluate_device exposes the census output directory its restored executor reads.
    let evaluate_query = obj(vec![("action", s("schema")), ("name", s("evaluate_device"))]);
    let evaluate_value = rea_owned::operation(&evaluate_query).unwrap();
    let evaluate_schema = get(&evaluate_value, "inputSchema");
    assert_ne!(get(get(evaluate_schema, "properties"), "path"), &Json::Null);
    checks += 1;
    let missing = rea_tool::invoke("", &obj(vec![
        ("name", s("usb_driver_lookup")), ("vid", s("1234")), ("pid", s("5678")),
    ])).unwrap_err();
    assert!(missing.contains("path"));
    checks += 1;
    assert!(owner_software::inspect(&obj(vec![])).unwrap_err().contains("dump directory"));
    checks += 1;
    let bad = envelope(r#"{"op":"rea","name":"success","arguments":"{"}"#);
    assert!(bad.contains("error") && bad.contains("REA arguments"));
    checks += 1;
    assert_eq!(CALLS.load(AtomicOrdering::Relaxed), 0);
    checks += 1;
    let legacy = envelope(r#"{"op":"rea","name":"legacy","arguments":"[]"}"#);
    assert!(legacy.contains("value"));
    checks += 1;
    let call = |name| parse(&envelope(&obj(vec![("op", s("rea")), ("name", s(name))]).string())).unwrap();
    assert!(text(&call("success"), "value").contains("ok"));
    checks += 1;
    assert!(text(&call("blank"), "error").contains("reported failure"));
    checks += 1;
    assert_eq!(text(&call("workflow"), "error"), "nested failure");
    checks += 1;
    let failure = call("failure");
    assert_eq!(get(&failure, "value"), &Json::Null);
    checks += 1;
    assert!(text(&failure, "error").contains("first\nsecond"));
    checks += 1;
    assert!(text(&failure, "error").contains("local"));
    checks += 1;
    let request = format!("Diagnose {}", input.display());
    let answer = rea_investigation::prepare(&mut state, &request).unwrap().unwrap();
    assert!(answer.contains("stopped at open_binary") && answer.contains("second"));
    checks += 1;
    assert_eq!(CALLS.load(AtomicOrdering::Relaxed), 6);
    checks += 1;
    fs::remove_dir_all(root).unwrap();
    println!("Passed REA schemas, paths, error envelopes, investigation stop and ordinary prompts");
    check_report::publish_count("rea_diagnostics", checks + CHECKS.load(AtomicOrdering::Relaxed));
}
