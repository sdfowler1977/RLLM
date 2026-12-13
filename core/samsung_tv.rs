//! Samsung Smart TV control over the LAN.
//!
//! Three surfaces the television exposes itself: the read-only `/api/v2/`
//! device description, the DIAL application endpoint, and the WebSocket
//! remote-control channel. Nothing here consults a device table: the model,
//! the power state, the pairing token and the accepted key names all come
//! from the set's own answers, and every row carries the bytes it came from.
use super::{Json, Json::*, Result, obj, parse, s};
use super::owner_control::request;
use super::rea_owned::*;
use super::websocket::{self, ByteStream, Socket};
use std::{net::TcpStream, time::Duration};

const API_PORT: u16 = 8001;
const REMOTE_CHANNEL: &str = "/api/v2/channels/samsung.remote.control";
const MAX_FRAMES: usize = 32;
const MAX_KEYS: usize = 32;
const MAX_TEXT: usize = 4096;

fn host_of(a: &Json) -> Result<String> {
    let host = text(a, "target").to_string();
    if host.is_empty() {
        return Err("target is required: the television's IPv4 address or host name".into());
    }
    if host.len() > 253 || host.chars().any(|c| c.is_control() || c == ' ') {
        return Err("target is not a usable host name".into());
    }
    Ok(host)
}

fn port_of(a: &Json, fallback: u16) -> u16 {
    let value = num(a, "port");
    if value == 0 || value > 65535 { fallback } else { value as u16 }
}

fn timeout_of(a: &Json, key: &str, fallback_ms: u64) -> Duration {
    Duration::from_millis(if num(a, key) == 0 { fallback_ms } else { num(a, key) })
}

fn client_name(a: &Json) -> String {
    let name = text(a, "name").to_string();
    if name.is_empty() { "RLLM".to_string() } else { name }
}

fn channel_path(name: &str, token: &str) -> String {
    let mut path = format!("{REMOTE_CHANNEL}?name={}", websocket::b64(name.as_bytes()));
    if !token.is_empty() {
        path.push_str("&token=");
        path.push_str(token);
    }
    path
}

fn open_channel(host: &str, port: u16, name: &str, token: &str, timeout: Duration) -> Result<Socket> {
    let stream = TcpStream::connect((host, port)).map_err(|e| format!("{host}:{port}: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let io: Box<dyn ByteStream> = Box::new(stream);
    let path = channel_path(name, token);
    Socket::open(io, host, port, &path, &[]).map_err(|e| format!("{host}:{port}: {e}"))
}

fn collect(socket: &mut Socket, wait: Duration) -> Vec<Json> {
    socket.set_pause(Some(wait));
    let mut rows = Vec::new();
    while rows.len() < MAX_FRAMES {
        match socket.recv() {
            Ok(Some(message)) => {
                let body = String::from_utf8_lossy(&message.data).to_string();
                rows.push(obj(vec![
                    ("opcode", n(message.opcode)),
                    ("text", s(&body)),
                    ("sha256", s(&digest(&message.data))),
                ]));
            }
            Ok(None) => break,
            Err(error) => {
                rows.push(obj(vec![("error", s(&error))]));
                break;
            }
        }
    }
    rows
}

fn token_of(rows: &[Json]) -> String {
    for row in rows {
        let body = text(row, "text");
        if body.is_empty() { continue; }
        let Ok(parsed) = parse(body) else { continue };
        let Ok(event) = parsed.get("event") else { continue };
        if event.text().unwrap_or("") != "ms.channel.connect" { continue; }
        if let Ok(data) = parsed.get("data") {
            if let Ok(token) = data.get("token") {
                let value = token.text().unwrap_or("").to_string();
                if !value.is_empty() { return value; }
            }
        }
    }
    String::new()
}

fn refusal_of(rows: &[Json]) -> String {
    for row in rows {
        let body = text(row, "text");
        for marker in ["ms.channel.unauthorized", "ms.channel.timeOut", "ms.channel.clientDenied"] {
            if body.contains(marker) { return marker.to_string(); }
        }
    }
    String::new()
}

fn key_frame(key: &str, cmd: &str) -> String {
    obj(vec![
        ("method", s("ms.remote.control")),
        ("params", obj(vec![
            ("Cmd", s(cmd)),
            ("DataOfCmd", s(key)),
            ("Option", s("false")),
            ("TypeOfRemote", s("SendRemoteKey")),
        ])),
    ]).string()
}

fn text_frame(value: &str) -> String {
    obj(vec![
        ("method", s("ms.remote.control")),
        ("params", obj(vec![
            ("Cmd", s(&websocket::b64(value.as_bytes()))),
            ("DataOfCmd", s("base64")),
            ("TypeOfRemote", s("SendInputString")),
        ])),
    ]).string()
}

/// Read the set's own description. No prompt, no pairing, no key press.
fn info(a: &Json) -> Result<Json> {
    let host = host_of(a)?;
    let port = port_of(a, API_PORT);
    let timeout = timeout_of(a, "timeout_ms", 4000);
    let url = format!("http://{host}:{port}/api/v2/");
    let reply = request("GET", &url, &[], b"", timeout)?;
    let body = String::from_utf8_lossy(&reply.body).to_string();
    Ok(obj(vec![
        ("url", s(&url)),
        ("http_status", n(reply.status)),
        ("response_bytes", n(reply.body.len())),
        ("response_sha256", s(&digest(&reply.body))),
        ("device", parse(&body).unwrap_or(Null)),
        ("raw", s(&body)),
    ]))
}

/// Launch, stop or read a DIAL application. No pairing token is involved.
fn app(a: &Json) -> Result<Json> {
    let host = host_of(a)?;
    let port = port_of(a, API_PORT);
    let timeout = timeout_of(a, "timeout_ms", 4000);
    let id = text(a, "app_id").to_string();
    if id.is_empty() { return Err("app_id is required".into()); }
    if id.len() > 64 || id.chars().any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')) {
        return Err("app_id must be alphanumeric with . _ - only".into());
    }
    let wanted = text(a, "action").to_string();
    let action = if wanted.is_empty() { "launch".to_string() } else { wanted };
    let method = match action.as_str() {
        "launch" => "POST",
        "stop" => "DELETE",
        "status" => "GET",
        other => return Err(format!("action must be launch, stop or status, not {other}")),
    };
    let url = format!("http://{host}:{port}/api/v2/applications/{id}");
    let payload = text(a, "payload").to_string();
    let headers: Vec<(&str, String)> = if payload.is_empty() {
        vec![]
    } else {
        vec![("content-type", "application/x-www-form-urlencoded".to_string())]
    };
    let reply = request(method, &url, &headers, payload.as_bytes(), timeout)?;
    let body = String::from_utf8_lossy(&reply.body).to_string();
    Ok(obj(vec![
        ("url", s(&url)),
        ("method", s(method)),
        ("action", s(&action)),
        ("http_status", n(reply.status)),
        ("response_bytes", n(reply.body.len())),
        ("response_sha256", s(&digest(&reply.body))),
        ("raw", s(&body)),
    ]))
}

/// Open the remote channel and read what the set says about this client.
fn channel(a: &Json, send: bool) -> Result<Json> {
    let host = host_of(a)?;
    let port = port_of(a, API_PORT);
    let connect_timeout = timeout_of(a, "timeout_ms", 8000);
    let wait = timeout_of(a, "wait_ms", 2500);
    let name = client_name(a);
    let token = text(a, "token").to_string();
    if matches!(a.get("secure"), Ok(Bool(true))) {
        return Err("This build frames the remote channel over a plaintext socket. The secure channel on port 8002 needs a TLS transport this host does not supply; refusing to downgrade silently.".into());
    }
    let mut socket = open_channel(&host, port, &name, &token, connect_timeout)?;
    let greeting = collect(&mut socket, wait);
    let refusal = refusal_of(&greeting);
    let received = token_of(&greeting);

    let mut sent: Vec<Json> = Vec::new();
    if send && refusal.is_empty() {
        let wanted = text(a, "cmd").to_string();
        let cmd = if wanted.is_empty() { "Click".to_string() } else { wanted };
        if !matches!(cmd.as_str(), "Click" | "Press" | "Release") {
            return Err(format!("cmd must be Click, Press or Release, not {cmd}"));
        }
        let mut keys: Vec<String> = Vec::new();
        let single = text(a, "key").to_string();
        if !single.is_empty() { keys.push(single); }
        if let Ok(Arr(list)) = a.get("keys") {
            for item in list {
                if let Str(value) = item { keys.push(value.clone()); }
            }
        }
        if keys.len() > MAX_KEYS { return Err(format!("at most {MAX_KEYS} keys per call")); }
        for key in keys.iter() {
            if key.is_empty() || key.len() > 64 || key.chars().any(|c| c.is_control()) {
                return Err(format!("key {key:?} is not usable"));
            }
            let frame = key_frame(key, &cmd);
            socket.send_binary(frame.as_bytes()).map_err(|e| format!("{host}:{port}: {e}"))?;
            sent.push(obj(vec![
                ("type", s("SendRemoteKey")),
                ("key", s(key)),
                ("cmd", s(&cmd)),
                ("frame", s(&frame)),
                ("frame_sha256", s(&digest(frame.as_bytes()))),
            ]));
        }
        let input = text(a, "text").to_string();
        if !input.is_empty() {
            if input.len() > MAX_TEXT { return Err(format!("text must be at most {MAX_TEXT} bytes")); }
            let frame = text_frame(&input);
            socket.send_binary(frame.as_bytes()).map_err(|e| format!("{host}:{port}: {e}"))?;
            sent.push(obj(vec![
                ("type", s("SendInputString")),
                ("bytes", n(input.len())),
                ("frame", s(&frame)),
                ("frame_sha256", s(&digest(frame.as_bytes()))),
            ]));
        }
        if sent.is_empty() {
            return Err("key, keys or text is required: this tool sends, and refuses to open a channel for nothing".into());
        }
    }

    let replies = if sent.is_empty() { Vec::new() } else { collect(&mut socket, wait) };
    Ok(obj(vec![
        ("target", s(&host)),
        ("port", n(port)),
        ("name", s(&name)),
        ("name_base64", s(&websocket::b64(name.as_bytes()))),
        ("token_supplied", Bool(!token.is_empty())),
        ("token_received", s(&received)),
        ("refusal", s(&refusal)),
        ("connect_frames", Arr(greeting)),
        ("sent", Arr(sent)),
        ("reply_frames", Arr(replies)),
    ]))
}

/// Resolve a reference against a base URL. Unlike a naive join this never
/// repeats the authority: a base path of `/nservice/` plus `dial.xml` yields
/// `/nservice/dial.xml`, not `/<host>/nservice/dial.xml`.
fn resolve(base: &str, reference: &str) -> String {
    if reference.starts_with("http://") || reference.starts_with("https://") {
        return reference.to_string();
    }
    let (scheme, rest) = base.split_once("://").unwrap_or(("http", base));
    let authority = rest.split('/').next().unwrap_or("");
    if reference.starts_with('/') {
        return format!("{scheme}://{authority}{reference}");
    }
    let path = match rest.find('/') { Some(i) => &rest[i..], None => "/" };
    let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    format!("{scheme}://{authority}{dir}/{reference}")
}

fn tag(block: &str, name: &str) -> String {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    match (block.find(&open), block.find(&close)) {
        (Some(a), Some(b)) if b > a + open.len() => block[a + open.len()..b].trim().to_string(),
        _ => String::new(),
    }
}

fn service_control(xml: &str, wanted: &str) -> Option<(String, String)> {
    let needle = wanted.to_ascii_lowercase();
    let mut at = 0usize;
    while let Some(start) = xml[at..].find("<service>") {
        let from = at + start;
        let Some(end) = xml[from..].find("</service>") else { break };
        let block = &xml[from..from + end];
        let kind = tag(block, "serviceType");
        let control = tag(block, "controlURL");
        if !kind.is_empty() && kind.to_ascii_lowercase().contains(&needle) {
            return Some((kind, control));
        }
        at = from + end + 10;
    }
    None
}

fn scalar(value: &Json) -> String {
    match value {
        Str(v) => v.clone(),
        Num(v) => v.clone(),
        Bool(v) => v.to_string(),
        Null => String::new(),
        other => other.string(),
    }
}

fn soap_body(service: &str, action: &str, args: &[(String, String)]) -> String {
    let mut body = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>");
    body.push_str(&format!("<u:{action} xmlns:u=\"{service}\">"));
    for (name, value) in args {
        body.push_str(&format!("<{name}>{value}</{name}>"));
    }
    body.push_str(&format!("</u:{action}></s:Body></s:Envelope>"));
    body
}

/// Invoke one SOAP action on one service the set describes itself.
fn upnp(a: &Json) -> Result<Json> {
    let host = host_of(a)?;
    let timeout = timeout_of(a, "timeout_ms", 6000);
    let supplied = text(a, "description_url").to_string();
    let description = if supplied.is_empty() { format!("http://{host}:9197/dmr") } else { supplied };
    let wanted = text(a, "service").to_string();
    let action = text(a, "action").to_string();
    if wanted.is_empty() { return Err("service is required, for example RenderingControl".into()); }
    if action.is_empty() { return Err("action is required, for example GetVolume".into()); }
    if action.len() > 64 || action.chars().any(|c| !(c.is_ascii_alphanumeric() || c == '_')) {
        return Err("action must be alphanumeric with _ only".into());
    }
    let doc = request("GET", &description, &[], b"", timeout)?;
    if doc.status >= 400 {
        return Err(format!("{description} answered {}", doc.status));
    }
    let xml = String::from_utf8_lossy(&doc.body).to_string();
    let Some((kind, control)) = service_control(&xml, &wanted) else {
        return Err(format!("{description} describes no service matching {wanted}"));
    };
    let control_url = resolve(&description, &control);
    // A parsed JSON object is stored in sorted key order, so it cannot express an
    // argument order. This set rejects a SOAP body whose arguments are out of SCPD
    // order with 402 Invalid Args, so the ordered array form is the reliable one.
    let mut args: Vec<(String, String)> = Vec::new();
    match a.get("arguments") {
        Ok(Arr(list)) => {
            for item in list {
                let name = text(item, "name").to_string();
                if name.is_empty() { return Err("every arguments entry needs a name".into()); }
                if name.len() > 64 || name.chars().any(|c| !(c.is_ascii_alphanumeric() || c == '_')) {
                    return Err(format!("argument name {name:?} is not usable"));
                }
                args.push((name, scalar(get(item, "value"))));
            }
        }
        Ok(Obj(fields)) => {
            for (name, value) in fields.iter() {
                args.push((name.clone(), scalar(value)));
            }
        }
        _ => {}
    }
    let body = soap_body(&kind, &action, &args);
    let headers: Vec<(&str, String)> = vec![
        ("content-type", "text/xml; charset=\"utf-8\"".to_string()),
        ("soapaction", format!("\"{kind}#{action}\"")),
    ];
    let reply = request("POST", &control_url, &headers, body.as_bytes(), timeout)?;
    let response = String::from_utf8_lossy(&reply.body).to_string();
    Ok(obj(vec![
        ("description_url", s(&description)),
        ("service_type", s(&kind)),
        ("control_url", s(&control_url)),
        ("action", s(&action)),
        ("arguments", Arr(args.iter().map(|(n, v)| obj(vec![("name", s(n)), ("value", s(v))])).collect())),
        ("request", s(&body)),
        ("request_sha256", s(&digest(body.as_bytes()))),
        ("http_status", n(reply.status)),
        ("response", s(&response)),
        ("response_sha256", s(&digest(&reply.body))),
    ]))
}

/// Tool names and descriptions.
pub const TOOLS: &[(&str, &str)] = &[
    ("samsung_tv_info", "Read a Samsung Smart TV's own /api/v2/ description over the LAN: model, power state, resolution, MAC, token support and the full raw JSON. Sends nothing that changes the set and raises no prompt."),
    ("samsung_tv_app", "Launch, stop or read a DIAL application on a Samsung Smart TV through its /api/v2/applications endpoint. No pairing token is involved."),
    ("samsung_tv_pair", "Open the Samsung remote-control WebSocket channel and report what the set answers: a ms.channel.connect event carrying the pairing token, or a refusal. Sends no key."),
    ("samsung_tv_key", "Send remote keys and text to a Samsung Smart TV over its remote-control WebSocket channel, reporting every frame sent and every frame received with their digests."),
    ("samsung_tv_upnp", "Invoke one SOAP action on one service a Samsung Smart TV describes itself, over plain HTTP with no pairing token: RenderingControl for volume and mute, AVTransport for playback. Sends exactly the arguments given and never invents one."),
];

fn properties() -> Json {
    obj(vec![
        ("target", obj(vec![("type", s("string")), ("description", s("IPv4 address or host name of the television"))])),
        ("port", obj(vec![("type", s("integer")), ("description", s("API port; defaults to 8001"))])),
        ("name", obj(vec![("type", s("string")), ("description", s("Client name shown in the set's pairing prompt and trusted-device list; defaults to RLLM"))])),
        ("token", obj(vec![("type", s("string")), ("description", s("Pairing token from an earlier ms.channel.connect event; omit to raise the prompt"))])),
        ("key", obj(vec![("type", s("string")), ("description", s("One remote key name, for example KEY_POWER or KEY_VOLUP"))])),
        ("keys", obj(vec![("type", s("array")), ("items", obj(vec![("type", s("string"))])), ("description", s("Several remote key names, sent in order"))])),
        ("cmd", obj(vec![("type", s("string")), ("description", s("Click, Press or Release; defaults to Click"))])),
        ("text", obj(vec![("type", s("string")), ("description", s("Text to type into the focused field, sent as SendInputString"))])),
        ("app_id", obj(vec![("type", s("string")), ("description", s("DIAL application id"))])),
        ("action", obj(vec![("type", s("string")), ("description", s("launch, stop or status; defaults to launch"))])),
        ("payload", obj(vec![("type", s("string")), ("description", s("Optional form body for a DIAL launch"))])),
        ("description_url", obj(vec![("type", s("string")), ("description", s("UPnP description URL; defaults to http://<target>:9197/dmr"))])),
        ("service", obj(vec![("type", s("string")), ("description", s("Service name to match in the description, for example RenderingControl or AVTransport"))])),
        ("action", obj(vec![("type", s("string")), ("description", s("SOAP action name, for example GetVolume, SetVolume or SetMute"))])),
        ("arguments", obj(vec![("type", s("array")), ("items", obj(vec![("type", s("object"))])), ("description", s("Ordered list of {name, value} pairs, sent exactly in that order; an object is accepted but its keys arrive sorted, which this set rejects"))])),
        ("timeout_ms", obj(vec![("type", s("integer")), ("description", s("Connect and request timeout; defaults to 8000"))])),
        ("wait_ms", obj(vec![("type", s("integer")), ("description", s("How long to read frames after connecting or sending; defaults to 2500"))])),
        ("secure", obj(vec![("type", s("boolean")), ("description", s("Refuses rather than downgrading: this build frames the channel over a plaintext socket"))])),
    ])
}

/// One input schema per tool.
pub fn input_schema(name: &str) -> Result<Json> {
    let required = match name {
        "samsung_tv_info" => vec![s("target")],
        "samsung_tv_app" => vec![s("target"), s("app_id")],
        "samsung_tv_pair" => vec![s("target")],
        "samsung_tv_key" => vec![s("target")],
        "samsung_tv_upnp" => vec![s("target"), s("service"), s("action")],
        _ => return Err(format!("Unknown Samsung TV operation {name}")),
    };
    Ok(obj(vec![
        ("type", s("object")),
        ("additionalProperties", Bool(true)),
        ("properties", properties()),
        ("required", Arr(required)),
    ]))
}

/// Tool definitions in the shape the tool registry expects.
pub fn definitions() -> Vec<Json> {
    TOOLS
        .iter()
        .map(|(name, description)| {
            obj(vec![
                ("name", s(name)),
                ("description", s(description)),
                ("inputSchema", input_schema(name).unwrap_or_else(|_| obj(vec![("type", s("object"))]))),
            ])
        })
        .collect()
}

pub fn run(name: &str, a: &Json) -> Result<Json> {
    match name {
        "samsung_tv_info" => info(a),
        "samsung_tv_app" => app(a),
        "samsung_tv_pair" => channel(a, false),
        "samsung_tv_key" => channel(a, true),
        "samsung_tv_upnp" => upnp(a),
        _ => Err(format!("Unknown Samsung TV operation {name}")),
    }
}
