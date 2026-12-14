//! The REA core gate and the REA subject families, exercised with no REA core linked.
//!
//! `headless.sh` and `tools/build-units.sh` link `core/rea_cabi_stub.rs` as the
//! crate `rea_native` when REA_CORE names no REA tree. This fixture links that same
//! stand-in, so every assertion here is what a build without the core reports: the
//! REA capability is unavailable, no catalogue is invented in its place, and the
//! route and offload behaviour that does not need the core still holds.
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
extern crate self as rea_native;
#[path = "../core/rea_cabi_stub.rs"]
mod rea_cabi_stub;
include!("../core/lib.rs");

/// The core entry point the application core calls, answering as the stand-in does.
pub fn exchange(root: &std::path::Path, line: &str) -> String {
    rea_cabi_stub::exchange(root, line)
}

#[path = "twin/check_report.rs"]
mod check_report;

struct GateReport {
    passed: usize,
    failed: Vec<String>,
}

impl GateReport {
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

/// The route text the product returns for one subject path.
fn route_subject_text(path: &str) -> Result<String> {
    rea_tool::invoke("", &obj(vec![("action", s("route")), ("path", s(path))]))
}

fn main() {
    use rea_owned::{arr, get, text};
    use std::{env, fs, time::{SystemTime, UNIX_EPOCH}};

    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root = env::temp_dir().join(format!("rllm-rea-gate-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    env::set_var("REA_DATA_DIR", &root);
    env::remove_var("RLLM_REA_MCP_URL");

    let mut report = GateReport { passed: 0, failed: Vec::new() };
    let route = |path: &std::path::Path| route_subject_text(path.to_str().unwrap()).unwrap_or_default();

    // The stand-in answers every request with a JSON-RPC error and echoes the id, so a
    // caller that pairs responses by id still pairs them.
    let reply = exchange(&root, r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#);
    let parsed = parse(&reply).unwrap();
    report.check(get(&parsed, "id") == &Json::Num("7".into()), "a numeric request id is echoed");
    report.check(get(&parsed, "result") == &Json::Null, "the stand-in returns no result");
    let error = get(&parsed, "error").string();
    report.check(error.contains("-32000"), "the stand-in reports a JSON-RPC error code");
    report.check(error.contains("not linked"), "the stand-in says no core is linked");

    let quoted = exchange(&root, r#"{"jsonrpc":"2.0","id":"call-1","method":"tools/list"}"#);
    let parsed = parse(&quoted).unwrap();
    report.check(get(&parsed, "id") == &Json::Str("call-1".into()), "a quoted request id is echoed");

    let notification = exchange(&root, r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    let parsed = parse(&notification).unwrap();
    report.check(get(&parsed, "id") == &Json::Null, "a request with no id is answered with a null id");

    // A build with no core linked must not advertise the REA core.
    report.check(!rea_tool::configured(""), "no linked core means the REA capability is not advertised");
    report.check(!rea_tool::configured(""), "the probe answer is stable across calls");

    // A core-backed action reports the failure instead of inventing a catalogue.
    for action in ["list", "catalog"] {
        match rea_tool::invoke("", &obj(vec![("action", s(action))])) {
            Err(message) => {
                report.check(message.contains("REA core rejected the call"), &format!("action {action} reports the core rejection"));
                report.check(message.contains("not linked"), &format!("action {action} names the missing core"));
            }
            Ok(_) => report.check(false, &format!("action {action} must not answer with an invented catalogue")),
        }
    }
    let schema = rea_tool::invoke("", &obj(vec![("action", s("schema")), ("name", s("usb_analyze"))]));
    report.check(schema.is_err(), "action schema reports the missing core instead of an invented schema");

    // A subject named by a URL is routed from the URL alone and says no byte was read.
    for (url, authority) in [
        ("https://example.com/app.bin", "example.com"),
        ("http://example.com/x", "example.com"),
        ("ftp://files.example.com/pub/x.zip", "files.example.com"),
        ("HTTPS://Example.COM/Path", "Example.COM"),
    ] {
        match route_subject_text(url) {
            Ok(rendered) => {
                report.check(rendered.contains("Family: Remote subject"), &format!("{url} routes as a remote subject"));
                report.check(rendered.contains("no byte of it was read"), &format!("{url} says no byte was read"));
                report.check(rendered.contains(&format!("Authority: {authority}")), &format!("{url} names its authority"));
                report.check(rendered.contains("no core operation was selected for this family"), &format!("{url} names no operation"));
            }
            Err(failure) => report.check(false, &format!("{url} must route: {failure}")),
        }
    }
    match route_subject_text("file:///C:/payload.bin") {
        Ok(rendered) => {
            report.check(rendered.contains("Family: Remote subject"), "a file URL routes as a remote subject");
            report.check(rendered.contains("names no authority"), "a file URL does not report an empty authority");
            report.check(!rendered.contains("- Authority:"), "a file URL leaves no blank authority line");
        }
        Err(failure) => report.check(false, &format!("a file URL must route: {failure}")),
    }
    report.check(route_subject_text("gopher://example.com/x").is_err(), "an unknown scheme is not reported as a remote subject");
    report.check(route_subject_text("relative.bin").is_err(), "a relative path is still refused");
    report.check(route_subject_text("   ").unwrap().contains("A route needs the path of the subject"), "an empty path still returns the route help");

    // An Electron asar archive: three little-endian 32-bit sizes and a JSON object header.
    let header = br#"{"files":{"main.js":{"size":12,"offset":"0"}}}"#;
    let mut asar = Vec::new();
    asar.extend_from_slice(&4u32.to_le_bytes());
    asar.extend_from_slice(&((header.len() + 8) as u32).to_le_bytes());
    asar.extend_from_slice(&(header.len() as u32).to_le_bytes());
    asar.extend_from_slice(header);
    let asar_path = root.join("app.asar");
    fs::write(&asar_path, &asar).unwrap();
    let rendered = route(&asar_path);
    report.check(rendered.contains("Family: Electron archive"), "an asar header routes as an Electron archive");
    report.check(rendered.contains("open_binary"), "an Electron archive names open_binary");
    report.check(rendered.contains("reads the header and no member"), "an Electron archive states that no member was read");

    let mut broken = asar.clone();
    broken[12] = b'x';
    let broken_path = root.join("broken.asar");
    fs::write(&broken_path, &broken).unwrap();
    report.check(!route(&broken_path).contains("Family: Electron archive"), "a header that is not a JSON object is not an Electron archive");

    let mut oversized = asar.clone();
    oversized[8..12].copy_from_slice(&(1u32 << 20).to_le_bytes());
    let oversized_path = root.join("oversized.asar");
    fs::write(&oversized_path, &oversized).unwrap();
    report.check(!route(&oversized_path).contains("Family: Electron archive"), "a JSON length beyond the read prefix is not an Electron archive");

    let mut tiny = asar.clone();
    tiny[8..12].copy_from_slice(&1u32.to_le_bytes());
    let tiny_path = root.join("tiny.asar");
    fs::write(&tiny_path, &tiny).unwrap();
    report.check(!route(&tiny_path).contains("Family: Electron archive"), "a JSON length below two bytes is not an Electron archive");

    // JavaScript and Electron application source.
    let plain_js = root.join("plain.js");
    fs::write(&plain_js, "const value = 1;").unwrap();
    let rendered = route(&plain_js);
    report.check(rendered.contains("Family: JavaScript source"), "a JavaScript file routes as JavaScript source");
    report.check(rendered.contains("does not execute it"), "JavaScript source states that it was not executed");

    let electron_js = root.join("main.js");
    fs::write(&electron_js, "const { app } = require('electron'); app.whenReady();").unwrap();
    let rendered = route(&electron_js);
    report.check(rendered.contains("Family: Electron application source"), "JavaScript that mentions Electron routes as Electron application source");
    report.check(rendered.contains("mentions Electron"), "Electron application source records the Electron observation");

    for extension in ["mjs", "cjs", "jsx", "ts", "tsx"] {
        let path = root.join(format!("module.{extension}"));
        fs::write(&path, "export const value = 1;").unwrap();
        report.check(route(&path).contains("Family: JavaScript source"), &format!("a .{extension} file routes as JavaScript source"));
    }

    let binary_js = root.join("bundle.js");
    fs::write(&binary_js, [0xff, 0xfe, 0x00, 0x41, 0x00, 0x42]).unwrap();
    report.check(!route(&binary_js).contains("Family: JavaScript source"), "a .js file that is not UTF-8 is not JavaScript source");

    let notes = root.join("notes.txt");
    fs::write(&notes, "plain text").unwrap();
    report.check(route(&notes).contains("Family: Text document"), "a text file still routes as a text document");

    let empty = root.join("empty.js");
    fs::write(&empty, b"").unwrap();
    let rendered = route(&empty);
    report.check(rendered.contains("The subject is empty"), "an empty subject still reports no format");
    report.check(!rendered.contains("Family: JavaScript source"), "an empty .js file is not JavaScript source");

    // Offload: a bearer token is never sent over plaintext http.
    let config_path = root.join("mcp-offload.json");
    let status = rea_tool::invoke("", &obj(vec![("action", s("offload_status"))])).unwrap();
    let parsed = parse(&status).unwrap();
    report.check(get(&parsed, "configured") == &Json::Bool(false), "no offload configuration reports standalone");
    report.check(text(&parsed, "mode") == "standalone", "no offload configuration reports the standalone mode");

    let refused = rea_tool::invoke("", &obj(vec![
        ("action", s("offload_configure")),
        ("url", s("http://127.0.0.1:9/mcp")),
        ("token", s("s3cret")),
    ])).unwrap();
    report.check(refused.contains("bearer token cannot be sent over plaintext http"), "a bearer token over plaintext http is refused");
    report.check(!config_path.exists(), "a refused configuration is not written");

    let accepted = rea_tool::invoke("", &obj(vec![
        ("action", s("offload_configure")),
        ("url", s("https://127.0.0.1:9/mcp")),
        ("token", s("s3cret")),
    ])).unwrap();
    let parsed = parse(&accepted).unwrap();
    report.check(get(&parsed, "configured") == &Json::Bool(true), "an https offload configuration is saved");
    report.check(text(&parsed, "url") == "https://127.0.0.1:9/mcp", "the saved configuration names the https url");
    report.check(get(&parsed, "token_set") == &Json::Bool(true), "the saved configuration holds the token");
    report.check(config_path.exists(), "an accepted configuration is written");

    // A saved plaintext configuration that carries a token is refused at the transport,
    // before any byte is sent.
    let saved = parse(&fs::read_to_string(&config_path).unwrap()).unwrap();
    let mut fields = vec![
        ("url", s("http://127.0.0.1:9/mcp")),
        ("token", s(text(&saved, "token"))),
        ("prefer", s(text(&saved, "prefer"))),
    ];
    if get(&saved, "timeout_s") != &Json::Null {
        fields.push(("timeout_s", get(&saved, "timeout_s").clone()));
    }
    fs::write(&config_path, obj(fields).string()).unwrap();
    let down = rea_tool::invoke("", &obj(vec![("action", s("offload_status"))])).unwrap();
    let parsed = parse(&down).unwrap();
    report.check(get(&parsed, "configured") == &Json::Bool(true), "a saved plaintext configuration is still read");
    report.check(get(&parsed, "available") == &Json::Bool(false), "a plaintext configuration that carries a token is not available");
    report.check(text(&parsed, "error").contains("bearer token cannot be sent over plaintext http"), "the transport refuses the token before any byte is sent");

    // Plaintext http without a token keeps working; the refusal is about the credential.
    let fields = vec![
        ("url", s("http://127.0.0.1:9/mcp")),
        ("token", s("")),
        ("prefer", s("auto")),
    ];
    fs::write(&config_path, obj(fields).string()).unwrap();
    let tokenless = rea_tool::invoke("", &obj(vec![("action", s("offload_status"))])).unwrap();
    let parsed = parse(&tokenless).unwrap();
    report.check(get(&parsed, "configured") == &Json::Bool(true), "plaintext http without a token is still configured");
    report.check(get(&parsed, "token_set") == &Json::Bool(false), "a tokenless configuration reports no token");
    report.check(!text(&parsed, "error").contains("bearer token"), "plaintext http without a token is still attempted");

    let cleared = rea_tool::invoke("", &obj(vec![("action", s("offload_clear"))])).unwrap();
    report.check(cleared.contains("configuration removed"), "offload_clear removes the saved configuration");
    report.check(!config_path.exists(), "the saved configuration file is gone");

    report.finish("rea_core_gate");
}
