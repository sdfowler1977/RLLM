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
pub const TOOLS: &[(&str,&str)] = &[
    ("usb_capture","Capture USB using an installed USBPcapCMD or dumpcap backend; source/output/duration parameters."),
    ("usb_mark","Append a timestamped or frame-anchored action/value observation to a marks JSON file."),
    ("usb_analyze","Decode USBPcap/usbmon pcap/pcapng, infer labelled fields, emit a frame-cited report and standalone Rust driver."),
    ("usb_hid","Decode HID report descriptor hex, including report offsets, usages and signed ranges."),
    ("usb_driver_lookup","Find VID:PID in a supplied existing open-source driver checkout, with source citations."),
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
    ("samsung_tv_info","Read a Samsung Smart TV's own /api/v2/ description over the LAN: model, power state, resolution, MAC, token support and the full raw JSON. Sends nothing that changes the set and raises no prompt."),
    ("samsung_tv_app","Launch, stop or read a DIAL application on a Samsung Smart TV through its /api/v2/applications endpoint. No pairing token is involved."),
    ("samsung_tv_pair","Open the Samsung remote-control WebSocket channel and report what the set answers: a ms.channel.connect event carrying the pairing token, or a refusal. Sends no key."),
    ("samsung_tv_key","Send remote keys and text to a Samsung Smart TV over its remote-control WebSocket channel, reporting every frame sent and every frame received with their digests."),
    ("samsung_tv_upnp","Invoke one SOAP action on one service a Samsung Smart TV describes itself, over plain HTTP with no pairing token: RenderingControl for volume and mute, AVTransport for playback. Sends exactly the arguments given and never invents one."),
    ("tuya_discover","Discover Tuya-compatible devices on the local network with a UDP broadcast on ports 6666 and 6667. Returns every reply with its source address, the probed ports and the digest of each frame. Needs no device key."),
    ("tuya_status","Read the datapoint state of a Tuya-compatible device over the local TCP session on port 6668. Sends an encrypted DP_QUERY, decrypts the reply and returns the dps object with the digest of the bytes sent and received."),
    ("tuya_control","Set datapoints on a Tuya-compatible device over the local TCP session on port 6668. Sends an encrypted CONTROL carrying a dps object or a power on/off value and returns the device reply with the digest of the bytes sent and received."),
];
fn shared_schema() -> Json {
    obj(vec![
        ("type",s("object")),("additionalProperties",Bool(true)),("properties",obj(vec![
            ("path",obj(vec![("type",s("string")),("description",s("Capture, HAR, dump or collection output path"))])),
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
    let (fields, mandatory): (&[&str], &[&str]) = match name {
        "usb_mark" => (&["path", "action", "values", "frame", "timestamp"], &["path", "action"]),
        "usb_hid" => (&["hex", "path"], &[]),
        "usb_driver_lookup" => (&["vid", "pid", "path", "source_origin"], &["vid", "pid", "path"]),
        "usb_analyze" => (&["path", "marks", "report", "driver"], &["path"]),
        "inspect_web_network_capture" => (&["path", "source_root", "trace"], &["path"]),
        // usb_capture refuses an empty path or source and a zero seconds duration.
        "usb_capture" => (&["path", "source", "backend", "seconds"], &["path", "source", "seconds"]),
        // usb_replay launches driver_binary; an empty program cannot be executed. The
        // remaining arguments are forwarded to that driver, which decides what it needs.
        "usb_replay" => (&["driver_binary", "action", "values", "counter", "transport", "vid_pid", "target", "expect_hex", "read_endpoint", "interface"], &["driver_binary"]),
        // inspect_owned_software refuses an empty path for every transport.
        "inspect_owned_software" => (&["path", "transport", "target", "serial", "action", "select"], &["path"]),
        "discover_device_services" => (&["target", "ports", "timeout_ms"], &["target"]),
        // evaluate_device refuses an empty target. path selects the census output directory.
        "evaluate_device" => (&["target", "ports", "timeout_ms", "poll_ms", "subscribe", "location", "path"], &["target"]),
        // The two subsystems carry argument shapes the shared schema does not describe,
        // so each one answers with the schema its own operation reads.
        "program_graph_build" | "program_graph_query" | "program_graph_slice" => {
            return super::program_graph::input_schema(name).unwrap_or_else(|_| shared.clone());
        }
        "binary_decode" | "binary_demangle" | "binary_pseudocode" | "binary_functions" | "binary_diff" => {
            return binary_schema(name);
        }
        "samsung_tv_info" | "samsung_tv_app" | "samsung_tv_pair" | "samsung_tv_key" | "samsung_tv_upnp" => {
            return super::samsung_tv::input_schema(name).unwrap_or_else(|_| shared.clone());
        }
        "tuya_discover" | "tuya_status" | "tuya_control" => {
            return super::tuya_local::input_schema(name).unwrap_or_else(|_| shared.clone());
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
    TOOLS.iter().map(|(name, description)| obj(vec![
        ("name", s(name)), ("description", s(description)), ("inputSchema", input_schema(name, &shared)),
    ])).collect()
}
pub fn run(name: &str, a: &Json) -> Option<Result<Json>> {
    Some(match name {
        "usb_capture"|"usb_mark"|"usb_analyze"|"usb_hid"|"usb_driver_lookup"|"usb_replay"=>super::usb_protocol::run(name,a),
        "inspect_web_network_capture"=>super::har_sender::inspect(a),
        "inspect_owned_software"=>super::owner_software::inspect(a),
        "discover_device_services"=>super::owner_network::discover(a),
        "evaluate_device"=>super::owner_control::evaluate(a),
        "program_graph_build"|"program_graph_query"|"program_graph_slice"=>super::program_graph::run(name,a),
        "binary_decode"=>super::binary_decode::run(name,a),
        "binary_demangle"=>super::binary_demangle::run(name,a),
        "binary_pseudocode"=>super::binary_pseudocode::run(name,a),
        "binary_functions"=>super::binary_functions::run(name,a),
        "binary_diff"=>super::binary_diff::run(name,a),
        "samsung_tv_info"|"samsung_tv_app"|"samsung_tv_pair"|"samsung_tv_key"|"samsung_tv_upnp"=>super::samsung_tv::run(name,a),
        "tuya_discover"|"tuya_status"|"tuya_control"=>super::tuya_local::run(name,a),
        _=>return None,
    })
}

/// Describe the operation that the native dispatcher will actually perform.
pub(crate) fn core_query(args: &Json) -> bool {
    let action = text(args, "action");
    if get(args, "args") != &Null { return false; }
    matches!(action, "list" | "catalog" | "schema")
        || (cfg!(not(target_os="android"))
            && matches!(action, "route" | "offload_status")
            && !TOOLS.iter().any(|(owned,_)| *owned==text(args,"name")))
}

pub fn operation(a:&Json)->Result<Json>{
    let args=if get(a,"args")==&Null{a}else{get(a,"args")};
    if matches!(text(args,"action"),"list"|"catalog"){return Ok(obj(vec![("tools",Arr(definitions()))]));}
    let name=text(args,"name");if text(args,"action")=="schema"{return definitions().into_iter().find(|d|text(d,"name")==name).ok_or_else(||format!("Unknown built-in REA tool {name}"));}
    let arguments=if get(args,"arguments")==&Null{args}else{get(args,"arguments")};
    run(name,arguments).unwrap_or_else(||Err(format!("Unknown built-in REA tool {name}")))
}
