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
fn prop<'a>(name:&'a str,kind:&str,description:&str)->(&'a str,Json){
    let mut fields=Vec::new();
    if !kind.is_empty(){fields.push(("type",s(kind)));}
    fields.push(("description",s(description)));
    (name,obj(fields))
}
fn required(names:&[&str])->Json{Arr(names.iter().map(|name|s(name)).collect())}
/// Each tool's own argument contract: the properties it actually reads, their
/// types, and the arguments it refuses to run without. Validation stays in the
/// tools themselves; the schemas exist so an autonomous caller can see what
/// each tool needs without reading the Rust.
fn input_schema(name:&str)->Json{
    let (properties,required_list): (Vec<(&str,Json)>,Vec<&str>)=match name{
        "usb_capture"=>(vec![
            prop("path","string","Output capture file the backend writes (for example /tmp/capture.pcapng)."),
            prop("source","string","Capture interface: a USBPcap interface (USBPcap1) or a usbmon interface (usbmon1)."),
            prop("seconds","integer","Capture duration in seconds; must be positive."),
            prop("backend","string","Capture backend program; default dumpcap, or a USBPcap backend when the name contains usbpcap."),
        ],vec!["path","source","seconds"]),
        "usb_mark"=>(vec![
            prop("path","string","Marks JSON file appended to; created when absent."),
            prop("action","string","Action label for the observation; required."),
            prop("values","","Numeric observation array recorded with the mark."),
            prop("frame","integer","USB frame the observation is anchored to."),
            prop("timestamp","number","Seconds since the epoch; defaults to now when absent."),
        ],vec!["path","action"]),
        "usb_analyze"=>(vec![
            prop("path","string","Existing USBPcap/usbmon capture file (pcap or pcapng) to decode."),
            prop("marks","string","Optional marks JSON file or array anchoring observations to frames."),
            prop("report","string","Optional path the markdown evidence report is written to."),
            prop("driver","string","Optional path the standalone Rust driver source is written to."),
        ],vec!["path"]),
        "usb_hid"=>(vec![
            prop("hex","string","HID report descriptor as hex."),
            prop("path","string","Or a capture file whose transfers carry the descriptor; supply hex or path."),
        ],vec![]),
        "usb_driver_lookup"=>(vec![
            prop("vid","string","USB vendor ID: four hex digits, 0x prefix allowed."),
            prop("pid","string","USB product ID: four hex digits, 0x prefix allowed."),
            prop("path","string","Existing driver checkout directory searched for the ID pair."),
            prop("source_origin","string","Label recorded with each match describing where the checkout came from."),
        ],vec!["vid","pid","path"]),
        "usb_replay"=>(vec![
            prop("driver_binary","string","Compiled standalone Rust driver binary generated from the capture."),
            prop("action","string","Action label passed to the driver."),
            prop("values","string","Values passed to the driver."),
            prop("counter","integer","Counter byte passed to the driver."),
            prop("transport","string","usb or fixture; inferred from vid_pid when absent."),
            prop("vid_pid","string","VID:PID for usb transport, e.g. 1234:abcd."),
            prop("target","string","Fixture target for fixture transport."),
            prop("interface","integer","Interface number for usb transport."),
            prop("expect_hex","string","Optional expected reply hex compared by the driver."),
            prop("read_endpoint","integer","Endpoint the driver reads the reply from."),
        ],vec!["driver_binary","action"]),
        "inspect_web_network_capture"=>(vec![
            prop("path","string","Existing HAR file whose requests are attributed to sending code."),
            prop("source_root","string","Optional source root; HAR stacks and URL leads are resolved against it."),
            prop("trace","string","Optional HTTP send-boundary events JSON (array or {events:[...]})."),
        ],vec!["path"]),
        "inspect_owned_software"=>(vec![
            prop("transport","string","dump (or empty) scans a dump directory; local, adb or ssh collect live."),
            prop("path","string","Dump directory to scan, or the output directory live collection writes into."),
            prop("target","string","Device host for ssh transport."),
            prop("serial","string","ADB serial; empty selects adb's default device."),
            prop("action","string","remove, disable, quarantine or enable; executes changes derived from discoveries."),
            prop("select","string","Narrows the change to findings whose evidence path contains this string."),
        ],vec!["path"]),
        "discover_device_services"=>(vec![
            prop("target","string","Hostname, IPv4 address or IPv4 CIDR; empty runs the SSDP multicast query only."),
            prop("ports","string","Comma-separated TCP ports or ranges, e.g. 1-1024; defaults to the well-known service list."),
            prop("timeout_ms","integer","Per-probe timeout in milliseconds; default 400."),
            prop("ssdp","boolean","Force the SSDP multicast query; by default it follows answered peers."),
        ],vec![]),
        "evaluate_device"=>(vec![
            prop("target","string","Hostname, IPv4 address or IPv4 CIDR to evaluate."),
            prop("ports","string","Comma-separated TCP ports or ranges to probe; defaults to the well-known service list."),
            prop("timeout_ms","integer","Per-probe timeout in milliseconds."),
            prop("poll_ms","integer","Gap between the two control calls used for state tracking."),
            prop("subscribe","boolean","Set false to skip the GENA event subscription probe."),
            prop("location","string","UPnP description URL to evaluate directly."),
            prop("action","string","SOAP action override for control attempts."),
            prop("path","string","Output root for the software census run on ssh and confirmed adb hooks; defaults to a temporary directory."),
        ],vec!["target"]),
        _=>(Vec::new(),Vec::new()),
    };
    let mut schema=obj(vec![("type",s("object")),("additionalProperties",Bool(true)),("properties",obj(properties)),("required",required(&required_list))]);
    if name=="usb_hid"{
        if let Json::Obj(fields)=&mut schema{fields.insert("anyOf".into(),Arr(vec![obj(vec![("required",required(&["hex"]))]),obj(vec![("required",required(&["path"]))])]));}
    }
    schema
}
pub fn definitions() -> Vec<Json> {
    TOOLS.iter().map(|(name,description)|obj(vec![("name",s(name)),("description",s(description)),("inputSchema",input_schema(name))])).collect()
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
