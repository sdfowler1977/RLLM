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
