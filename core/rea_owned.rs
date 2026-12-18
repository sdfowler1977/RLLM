use super::{Json, Json::*, obj, s, parse, Result};
use std::path::{Path, PathBuf};

pub fn get<'a>(v: &'a Json, k: &str) -> &'a Json {
    if let Obj(o) = v { o.get(k).unwrap_or(&Null) } else { &Null }
}
pub fn text<'a>(v: &'a Json, k: &str) -> &'a str { get(v,k).text().unwrap_or("") }
pub fn num(v: &Json, k: &str) -> u64 { match get(v,k) { Num(n)|Str(n)=>n.parse().unwrap_or(0), _=>0 } }
pub fn n(v: impl ToString) -> Json { Num(v.to_string()) }
pub fn arr(v: &Json) -> &[Json] { if let Arr(a)=v { a } else { &[] } }
pub fn read(path: impl AsRef<Path>) -> Result<Vec<u8>> { std::fs::read(path.as_ref()).map_err(|e|format!("{}: {e}",path.as_ref().display())) }
pub fn read_json(path: impl AsRef<Path>) -> Result<Json> { parse(&String::from_utf8(read(path)?).map_err(|e|e.to_string())?) }
pub fn write(path: impl AsRef<Path>, bytes: impl AsRef<[u8]>) -> Result<()> { std::fs::write(path.as_ref(),bytes).map_err(|e|format!("{}: {e}",path.as_ref().display())) }
pub fn hex(b: &[u8]) -> String { b.iter().map(|v|format!("{v:02x}")).collect() }
pub fn unhex(s: &str) -> Result<Vec<u8>> {
    let s:String=s.chars().filter(|c|!c.is_ascii_whitespace() && *c!=':').collect();
    if s.len()%2!=0 || !s.is_ascii() { return Err("Hex must contain pairs of ASCII digits".into()); }
    (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).map_err(|_|"Invalid hex".into())).collect()
}
pub fn digest(b: &[u8]) -> String { super::self_build::sha256(b) }
pub fn files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut pending=vec![root.to_path_buf()]; let mut out=Vec::new();
    while let Some(p)=pending.pop() {
        let m=std::fs::symlink_metadata(&p).map_err(|e|format!("{}: {e}",p.display()))?;
        if m.file_type().is_symlink() { continue; }
        if m.is_dir() {
            for entry in std::fs::read_dir(&p).map_err(|e|format!("{}: {e}",p.display()))? {
                let entry=entry.map_err(|e|format!("{}: {e}",p.display()))?;
                if matches!(entry.file_name().to_str(),Some(".git"|"node_modules"|"target")) { continue; }
                pending.push(entry.path());
            }
        } else if m.is_file() { out.push(p); }
    }
    out.sort(); Ok(out)
}
/// Owner metadata for REA library / analysis tools.
pub const OWNER_REA: &str = "rea";

/// Deprecated aliases: live device-control ownership now lives in `device_control`.
pub use crate::device_control::{
    is_rllm_device_tool, tool_owner, OWNER_RLLM_DEVICE, RLLM_DEVICE_TOOLS,
};

pub const TOOLS: &[(&str,&str)] = &[
    ("usb_capture","Capture USB using an installed USBPcapCMD or dumpcap backend; source/output/duration parameters. Example output path: captures/session.pcapng."),
    ("usb_mark","Append a timestamped or frame-anchored action/value observation to a marks JSON file."),
    ("usb_analyze","Decode USBPcap/usbmon pcap/pcapng, infer labelled fields, emit a frame-cited report and standalone Rust driver."),
    ("usb_hid","Decode HID report descriptor hex, including report offsets, usages and signed ranges."),
    ("usb_driver_lookup","Find VID:PID in a supplied existing open-source driver checkout, with source citations."),
    // Compatibility aliases: definitions/dispatch live in `device_control`. Kept in TOOLS so
    // application/answer_mode/harness/rea_tool membership checks stay identical to origin/main.
    ("usb_replay","Replay an inferred packet through a native generated Rust driver; retain transfer result and device response."),
    ("inspect_web_network_capture","Attribute HAR requests to source send calls and resolved dataflow or send-boundary traces, verifying request bytes and source digests."),
    ("inspect_owned_software","Census software, firmware, unwanted components and back-door indicators from a dump or live local/ADB/SSH device. action remove, disable, quarantine or enable executes changes derived from discoveries, then repeats census; select narrows the change to a discovered evidence path. No package-name input needed."),
    ("discover_device_services","Discover network device ports, software banners and SSDP descriptions. Accept hostname, IP or IPv4 CIDR and a ports list/range."),
    ("evaluate_device","Evaluate a device on the network and actually connect, hook, track and control it: SSDP/UPnP description and SCPD read, SOAP action invocation, GENA event subscription, HTTP session, ADB-over-TCP and SSH hooks, plus state tracking. No schematic or device table required."),
    ("program_graph_build","Build a typed program graph from a JVM .class file or a JavaScript source file. Emits functions, methods, parameters, locals, constants, call sites, calls, fields, types, interfaces, annotations, resources, statements and blocks, with containment, call, dataflow, read, write, declaration, annotation, resource and resolution edges. Reports the caps it reached instead of dropping data silently."),
    ("program_graph_query","Run a pattern query over a program graph: node and edge patterns with labelled variables, property equality and inequality filters, variable-length paths, projections, aggregation counts, ordering, limit and offset. A malformed query is rejected with the reason."),
    ("program_graph_slice","Compute a backward slice from a sink node over dataflow edges and report every node in the slice together with the edge that justifies its inclusion."),
    ("binary_decode","Decode machine code for x86_64, i386, arm32, thumb, riscv32, riscv64 or aarch64 into a normalized instruction list with operand kinds, widths, signedness and control flow. An encoding that cannot be decoded is reported as a data byte with the reason, never dropped."),
    ("binary_demangle","Demangle Itanium C++, MSVC, legacy Rust and Go symbol names. An unrecognised scheme is reported as such with the reason."),
    ("binary_pseudocode","Render decoded machine code as typed C: a typed signature, typed declarations and typed statements, plus the notes the decoder recorded."),
    ("binary_functions","Discover the functions of a whole binary from entry points, exports, harvested call targets and prologue scanning, merged by address, with the container regions and the caps it reached."),
    ("binary_diff","Compare two binaries structurally and report added, removed, changed and identical functions with a similarity score."),
    ("install_playbook","Install a previously figured-out device playbook into the recursive learned-tool registry so later turns can reuse it."),
    ("list_playbooks","List learned/installed device playbooks currently registered for this process."),
    ("peer_sync_status","Report the learned directory, a count for each synced registry file, whether a sync token is set, whether this harness is serving, and the last sync time. Sync is optional. The result never includes the token, local keys, or device records."),
    ("peer_sync_token","Create or set the shared peer-sync token. action create stores a new token and does not return it. action set stores the base64 32-byte token argument. The token is kept in the learned directory, owner-only where the platform supports it. The result reports only token_set."),
    ("peer_sync_serve","Serve this harness's learned playbooks and saved local devices over HTTP on a chosen port, bound to a loopback, private LAN, or Tailscale IPv4 address. A stored token is required. Every request must send Authorization: Bearer with that token. A missing or wrong token gets 401 and an empty body. The bundle body is sealed with the token, so local keys are not sent in cleartext. The listener runs on a background thread. Public addresses are refused. The result is the address and port only."),
    ("peer_sync_export","Write this harness's sync bundle to a file outside the learned directory. The file is sealed with the stored token and is not plaintext. The result is the path and the byte count."),
    ("peer_sync_stop","Stop the background peer-sync listener."),
    ("peer_sync_pull","Pull a sealed bundle from a peer URL (url plus token) or from an exported file (file plus token) and merge it into the local playbooks and device registries. Playbooks merge by name. Devices merge by device_id, or by name when there is no id. A newer updated timestamp wins. When timestamps are missing or equal, identical entries stay and a stable comparison picks one winner so both sides converge. A newer local entry is never replaced by an older remote one. Pulling the same bundle again changes nothing. A missing or wrong token is refused and changes nothing. The result never includes the token or local keys."),
    ("exploration_set_goal","Start an ARTEX-shaped persistent exploration goal. Seeds a frontier of discovery intents and refuses user-punt goals."),
    ("exploration_next","Planner step: return the next frontier intent, or report verified/exhausted. Continues until the goal is verified."),
    ("exploration_record","Record a fact/finding/hint on the exploration graph; set verified=true when the goal is proven."),
    ("exploration_status","Show the current exploration goal, verification flag, and frontier size.")
];
fn shared_schema() -> Json {
    obj(vec![
        ("type",s("object")),("additionalProperties",Bool(true)),("properties",obj(vec![
            ("path",obj(vec![("type",s("string")),("description",s("Capture, HAR, dump or collection output path (for example captures/session.pcapng)"))])),
            ("action",obj(vec![("type",s("string"))])),
            ("select",obj(vec![("type",s("string")),("description",s("Change only findings whose reported evidence path contains this string"))])),
            ("source",obj(vec![("type",s("string")),("description",s("USB capture interface, e.g. usbmon1 or USBPcap1"))])),
            ("backend",obj(vec![("type",s("string")),("description",s("dumpcap or USBPcapCMD installed backend"))])),
            ("seconds",obj(vec![("type",s("integer"))])),
            ("marks",obj(vec![("type",s("string"))])),
            ("frame",obj(vec![("type",s("integer"))])),
            ("timestamp",obj(vec![("type",s("number"))])),
            ("values",obj(vec![("description",s("Numeric observation array for marks; CSV string for replay"))])),
            ("report",obj(vec![("type",s("string"))])),
            ("driver",obj(vec![("type",s("string")),("description",s("Output standalone Rust source path"))])),
            ("hex",obj(vec![("type",s("string"))])),
            ("vid",obj(vec![("type",s("string"))])),
            ("pid",obj(vec![("type",s("string"))])),
            ("source_origin",obj(vec![("type",s("string"))])),
            ("driver_binary",obj(vec![("type",s("string"))])),
            ("transport",obj(vec![("type",s("string")),("description",s("Replay: usb or fixture. Owner collection: dump, local, adb or ssh"))])),
            ("target",obj(vec![("type",s("string"))])),
            ("serial",obj(vec![("type",s("string")),("description",s("Optional ADB serial; empty selects adb's default device"))])),
            ("ports",obj(vec![("type",s("string")),("description",s("Comma-separated TCP ports/ranges, e.g. 1-65535"))])),
            ("timeout_ms",obj(vec![("type",s("integer"))])),
            ("expect_hex",obj(vec![("type",s("string"))])),
            ("read_endpoint",obj(vec![("type",s("integer"))])),
            ("vid_pid",obj(vec![("type",s("string"))])),
            ("interface",obj(vec![("type",s("integer"))])),
            ("counter",obj(vec![("type",s("integer"))])),
            ("source_root",obj(vec![("type",s("string"))])),
            ("trace",obj(vec![("type",s("string")),("description",s("HTTP send-boundary events JSON with request bytes and source stack"))])),
            ("location",obj(vec![("type",s("string")),("description",s("UPnP description URL to evaluate directly"))])),
            ("poll_ms",obj(vec![("type",s("integer")),("description",s("Gap between the two control calls used for tracking, and how long a GENA subscription listens"))])),
            ("subscribe",obj(vec![("type",s("boolean")),("description",s("Set false to skip the GENA event subscription probe"))])),
        ]))])
}

fn required(keys: &[&str]) -> Json {
    Arr(keys.iter().map(|key| s(key)).collect())
}

/// The input schema of one binary analysis tool, written from the arguments its own
/// operation reads. The shared schema does not describe these arguments.
fn binary_schema(name: &str) -> Json {
    fn text_property(description: &str) -> Json {
        obj(vec![("type", s("string")), ("description", s(description))])
    }
    fn number_property(description: &str) -> Json {
        obj(vec![("type", s("integer")), ("description", s(description))])
    }
    fn isa_property() -> Json {
        text_property("Instruction set: x86_64, i386, arm32, thumb, riscv32, riscv64 or aarch64; x64, amd64, x86, i686, arm, armv7, aarch32, thumb2, rv32, rv64 and arm64 are accepted")
    }
    fn source_properties() -> Vec<(&'static str, Json)> {
        vec![
            ("hex", text_property("Hex-encoded machine code or file bytes")),
            ("bytes", text_property("Hex-encoded bytes; an alternative to hex")),
            ("path", text_property("Path of the file to read")),
        ]
    }
    fn source_any_of() -> Json {
        Arr(vec![
            obj(vec![("required", required(&["hex"]))]),
            obj(vec![("required", required(&["bytes"]))]),
            obj(vec![("required", required(&["path"]))]),
        ])
    }
    fn schema(properties: Vec<(&'static str, Json)>, mandatory: &[&str], any_of: Option<Json>) -> Json {
        let mut fields = vec![
            ("type", s("object")),
            ("additionalProperties", Bool(true)),
            ("properties", obj(properties)),
            ("required", required(mandatory)),
        ];
        if let Some(value) = any_of { fields.push(("anyOf", value)); }
        obj(fields)
    }
    fn side(label: &str) -> Json {
        obj(vec![
            ("type", s("object")),
            ("description", s(&format!("The {label} side, with bytes or path"))),
            ("properties", obj(vec![
                ("bytes", text_property("Hex-encoded bytes")),
                ("path", text_property("Path of the file to read")),
            ])),
        ])
    }
    match name {
        "binary_decode" => {
            let mut properties = source_properties();
            properties.push(("isa", isa_property()));
            properties.push(("address", number_property("Address the first instruction is decoded at; decimal or 0x text")));
            properties.push(("limit", number_property("Maximum instruction count; 0 uses the decode cap")));
            schema(properties, &["isa"], Some(source_any_of()))
        }
        "binary_pseudocode" => {
            let mut properties = source_properties();
            properties.push(("isa", isa_property()));
            properties.push(("address", number_property("Address the first instruction is decoded at; decimal or 0x text")));
            properties.push(("limit", number_property("Maximum instruction count; 0 uses the decode cap")));
            properties.push(("name", text_property("Function name; derived from the address when omitted")));
            properties.push(("params", obj(vec![("description", s("Parameter names, as an array or a comma-separated string"))])));
            schema(properties, &["isa"], Some(source_any_of()))
        }
        "binary_functions" => {
            let mut properties = source_properties();
            properties.push(("isa", text_property("Instruction set, or auto to read it from the container")));
            properties.push(("limit", number_property("Maximum reported functions; 0 reports every discovered function")));
            schema(properties, &[], Some(source_any_of()))
        }
        "binary_demangle" => {
            let properties = vec![
                ("symbols", obj(vec![
                    ("type", s("array")),
                    ("items", obj(vec![("type", s("string"))])),
                    ("description", s("Symbol names to demangle")),
                ])),
                ("symbol", text_property("One symbol name to demangle")),
                ("name", text_property("One symbol name to demangle; an alternative to symbol")),
            ];
            schema(properties, &[], Some(Arr(vec![
                obj(vec![("required", required(&["symbols"]))]),
                obj(vec![("required", required(&["symbol"]))]),
                obj(vec![("required", required(&["name"]))]),
            ])))
        }
        "binary_diff" => {
            let properties = vec![
                ("left", side("left")),
                ("right", side("right")),
                ("left_bytes", text_property("Hex-encoded bytes of the left side; an alternative to left")),
                ("left_path", text_property("Path of the left side; an alternative to left")),
                ("right_bytes", text_property("Hex-encoded bytes of the right side; an alternative to right")),
                ("right_path", text_property("Path of the right side; an alternative to right")),
                ("isa", text_property("Instruction set, or auto to read it from the containers")),
            ];
            obj(vec![
                ("type", s("object")),
                ("additionalProperties", Bool(true)),
                ("properties", obj(properties)),
                ("required", Arr(vec![])),
                ("allOf", Arr(vec![
                    obj(vec![("anyOf", Arr(vec![
                        obj(vec![("required", required(&["left"]))]),
                        obj(vec![("required", required(&["left_bytes"]))]),
                        obj(vec![("required", required(&["left_path"]))]),
                    ]))]),
                    obj(vec![("anyOf", Arr(vec![
                        obj(vec![("required", required(&["right"]))]),
                        obj(vec![("required", required(&["right_bytes"]))]),
                        obj(vec![("required", required(&["right_path"]))]),
                    ]))]),
                ])),
            ])
        }
        _ => obj(vec![("type", s("object"))]),
    }
}

fn input_schema(name: &str, shared: &Json) -> Json {
    if let Some(schema) = super::peer_sync::tool_schema(name) {
        return schema;
    }
    let (fields, mandatory): (&[&str], &[&str]) = match name {
        "usb_mark" => (&["path", "action", "values", "frame", "timestamp"], &["path", "action"]),
        "usb_hid" => (&["hex", "path"], &[]),
        "usb_driver_lookup" => (&["vid", "pid", "path", "source_origin"], &["vid", "pid", "path"]),
        "usb_analyze" => (&["path", "marks", "report", "driver"], &["path"]),
        "inspect_web_network_capture" => (&["path", "source_root", "trace"], &["path"]),
        // usb_capture refuses an empty path or source and a zero seconds duration.
        "usb_capture" => (&["path", "source", "backend", "seconds"], &["path", "source", "seconds"]),
        "discover_device_services" => (&["target", "ports", "timeout_ms"], &["target"]),
        // The two subsystems carry argument shapes the shared schema does not describe,
        // so each one answers with the schema its own operation reads.
        "program_graph_build" | "program_graph_query" | "program_graph_slice" => {
            return super::program_graph::input_schema(name).unwrap_or_else(|_| shared.clone());
        }
        "binary_decode" | "binary_demangle" | "binary_pseudocode" | "binary_functions" | "binary_diff" => {
            return binary_schema(name);
        }
        _ => return shared.clone(),
    };
    let properties = get(shared, "properties");
    let selected = fields.iter().map(|&key| {
        let property = match (name, key) {
            ("usb_driver_lookup", "path") => obj(vec![("type", s("string")), ("description", s("Existing driver checkout directory"))]),
            ("usb_mark", "values") => obj(vec![("description", s("Observed values for this mark"))]),
            _ => get(properties, key).clone(),
        };
        (key, property)
    }).collect();
    let mut schema = vec![
        ("type", s("object")),
        ("additionalProperties", Bool(true)),
        ("properties", obj(selected)),
        ("required", required(mandatory)),
    ];
    if name == "usb_hid" {
        schema.push(("anyOf", Arr(vec![
            obj(vec![("required", required(&["hex"]))]),
            obj(vec![("required", required(&["path"]))]),
        ])));
    }
    obj(schema)
}

pub fn definitions() -> Vec<Json> {
    let shared = shared_schema();
    // Same order as origin/main: TOOLS rows, then learned/vendor catalog.
    // Device-control-owned names take their catalog row from `device_control`
    // so inputSchema/owner stay authoritative there without duplicating entries.
    let mut tools: Vec<Json> = TOOLS
        .iter()
        .map(|(name, description)| {
            if let Some(row) = super::device_control::definition_for(name) {
                row
            } else {
                obj(vec![
                    ("name", s(name)),
                    ("description", s(description)),
                    ("inputSchema", input_schema(name, &shared)),
                    ("owner", s(tool_owner(name))),
                ])
            }
        })
        .collect();
    for entry in super::learned_tools::catalog() {
        let name = text(&entry, "name").to_string();
        let mut row = entry;
        if let Obj(fields) = &mut row {
            fields.insert("owner".into(), s(tool_owner(&name)));
        }
        tools.push(row);
    }
    tools
}
pub fn run(name: &str, a: &Json) -> Option<Result<Json>> {
    if let Some(result) = super::device_control::run(name, a) {
        return Some(result);
    }
    Some(match name {
        "usb_capture" | "usb_mark" | "usb_analyze" | "usb_hid" | "usb_driver_lookup" => {
            super::usb_protocol::run(name, a)
        }
        "inspect_web_network_capture" => super::har_sender::inspect(a),
        "discover_device_services" => super::owner_network::discover(a),
        "program_graph_build" | "program_graph_query" | "program_graph_slice" => {
            super::program_graph::run(name, a)
        }
        "binary_decode" => super::binary_decode::run(name, a),
        "binary_demangle" => super::binary_demangle::run(name, a),
        "binary_pseudocode" => super::binary_pseudocode::run(name, a),
        "binary_functions" => super::binary_functions::run(name, a),
        "binary_diff" => super::binary_diff::run(name, a),
        "exploration_set_goal" | "exploration_next" | "exploration_record" | "exploration_status" => {
            super::artex::run(name, a)
        }
        "peer_sync_status"
        | "peer_sync_token"
        | "peer_sync_serve"
        | "peer_sync_export"
        | "peer_sync_stop"
        | "peer_sync_pull" => super::peer_sync::tool(name, a),
        // Origin/main fell through to learned_tools for unmatched names (including
        // unknown vendor prefixes). device_control already covers owned names;
        // this keeps equivalence when device_control returns None.
        other => match super::learned_tools::run(other, a) {
            Some(result) => result,
            None => return None,
        },
    })
}

/// Describe the operation that the native dispatcher will actually perform.
pub(crate) fn core_query(args: &Json) -> bool {
    let action = text(args, "action");
    if get(args, "args") != &Null { return false; }
    matches!(action, "list" | "catalog" | "schema")
        || (matches!(action, "route" | "offload_status")
            && !TOOLS.iter().any(|(owned,_)| *owned==text(args,"name")))
}

pub fn operation(a:&Json)->Result<Json>{
    let args=if get(a,"args")==&Null{a}else{get(a,"args")};
    if matches!(text(args,"action"),"list"|"catalog"){return Ok(obj(vec![("tools",Arr(definitions()))]));}
    let name=text(args,"name");if text(args,"action")=="schema"{return definitions().into_iter().find(|d|text(d,"name")==name).ok_or_else(||format!("Unknown built-in REA tool {name}"));}
    let arguments=if get(args,"arguments")==&Null{args}else{get(args,"arguments")};
    run(name,arguments).unwrap_or_else(||Err(format!("Unknown built-in REA tool {name}")))
}

#[cfg(test)]
mod device_namespace_tests {
    use super::*;

    #[test]
    fn device_tools_are_tagged_rllm_device_and_analysis_stays_rea() {
        assert!(is_rllm_device_tool("evaluate_device"));
        assert!(is_rllm_device_tool("inspect_owned_software"));
        assert!(is_rllm_device_tool("usb_replay"));
        assert!(is_rllm_device_tool("install_playbook"));
        assert!(is_rllm_device_tool("list_playbooks"));
        assert!(is_rllm_device_tool("tuya_control"));
        assert!(is_rllm_device_tool("samsung_tv_key"));
        assert!(is_rllm_device_tool("lg_tv_power"));
        assert_eq!(tool_owner("evaluate_device"), OWNER_RLLM_DEVICE);
        assert_eq!(tool_owner("binary_decode"), OWNER_REA);
        assert!(!is_rllm_device_tool("binary_decode"));
        assert!(!is_rllm_device_tool("usb_analyze"));
        let capture = TOOLS.iter().find(|(name, _)| *name == "usb_capture").unwrap().1;
        assert!(capture.contains("captures/session.pcapng"));
        assert!(!capture.contains("/tmp"));
        let listed = definitions();
        let evaluate = listed.iter().find(|row| text(row, "name") == "evaluate_device").unwrap();
        assert_eq!(text(evaluate, "owner"), OWNER_RLLM_DEVICE);
        let decode = listed.iter().find(|row| text(row, "name") == "binary_decode").unwrap();
        assert_eq!(text(decode, "owner"), OWNER_REA);
    }

    #[test]
    fn legacy_aliases_forward_device_control_cleanly() {
        assert!(crate::device_control::owns("list_playbooks"));
        let via_device = crate::device_control::run("list_playbooks", &obj(vec![]))
            .expect("device_control owns list_playbooks")
            .expect("list_playbooks ok");
        let via_owned = run("list_playbooks", &obj(vec![]))
            .expect("rea_owned forwards list_playbooks")
            .expect("list_playbooks ok");
        assert_eq!(via_device, via_owned);
        assert!(matches!(get(&via_owned, "playbooks"), Arr(_)));
        assert!(run("totally_unknown_tool_xyz", &obj(vec![])).is_none());
        // Unknown vendor-prefixed names must stay None (origin/main learned_tools fallthrough),
        // not Some(Err(...)).
        assert!(run("tuya_not_a_real_tool", &obj(vec![])).is_none());
        assert!(run("samsung_tv_not_a_real_tool", &obj(vec![])).is_none());
        assert!(run("lg_tv_not_a_real_tool", &obj(vec![])).is_none());

        for row in crate::device_control::definitions() {
            let name = text(&row, "name");
            if !RLLM_DEVICE_TOOLS.contains(&name) {
                continue;
            }
            let from_owned = definitions()
                .into_iter()
                .find(|entry| text(entry, "name") == name)
                .expect("rea_owned catalog includes device tool");
            assert_eq!(text(&from_owned, "owner"), text(&row, "owner"));
            assert_eq!(text(&from_owned, "description"), text(&row, "description"));
            assert_eq!(get(&from_owned, "inputSchema"), get(&row, "inputSchema"));
        }
    }

    #[test]
    fn device_alias_tools_remain_in_tools_and_catalog_once() {
        const FIVE: &[&str] = &[
            "usb_replay",
            "inspect_owned_software",
            "evaluate_device",
            "install_playbook",
            "list_playbooks",
        ];
        for name in FIVE {
            assert!(
                TOOLS.iter().any(|(owned, _)| *owned == *name),
                "{name} must remain in rea_owned::TOOLS for membership callers"
            );
        }
        let listed = definitions();
        for name in FIVE {
            let hits: Vec<_> = listed
                .iter()
                .filter(|row| text(row, "name") == *name)
                .collect();
            assert_eq!(hits.len(), 1, "{name} must appear exactly once in definitions()");
            assert_eq!(text(hits[0], "owner"), OWNER_RLLM_DEVICE);
        }
        // Optional dump for baseline catalog compare (set RLLM_DUMP_CATALOG=path).
        if let Some(path) = std::env::var_os("RLLM_DUMP_CATALOG") {
            let body = Arr(listed).string();
            std::fs::write(&path, body).expect("write catalog dump");
        }
    }
}
