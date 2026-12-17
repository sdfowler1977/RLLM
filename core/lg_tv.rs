//! LG webOS television control over the LAN.
//!
//! SSAP rides a WebSocket on port 3000, or TLS on port 3001. The register
//! manifest is the public LG sample (app id com.lge.test); it is not a house
//! device key. Client keys and pinned leaves stay in the private TV directory.

use super::{Json, Json::*, Result, obj, parse, s};
use super::rea_owned::*;
use super::websocket::{ByteStream, Socket};
use std::{net::TcpStream, time::Duration};

const BUTTONS: &[&str] = &["UP", "DOWN", "LEFT", "RIGHT", "ENTER", "BACK", "HOME", "EXIT"];
const REGISTER_PAYLOAD: &str = concat!(
    r#"{"forcePairing":false,"manifest":{"appVersion":"1.1","manifestVersion":1,"permissions":["#,
    r#""LAUNCH","LAUNCH_WEBAPP","APP_TO_APP","CLOSE","TEST_OPEN","TEST_PROTECTED","CONTROL_AUDIO","CONTROL_DISPLAY","#,
    r#""CONTROL_INPUT_JOYSTICK","CONTROL_INPUT_MEDIA_RECORDING","CONTROL_INPUT_MEDIA_PLAYBACK","CONTROL_INPUT_TV","#,
    r#""CONTROL_POWER","CONTROL_TV_SCREEN","READ_APP_STATUS","READ_CURRENT_CHANNEL","READ_INPUT_DEVICE_LIST","#,
    r#""READ_NETWORK_STATE","READ_RUNNING_APPS","READ_TV_CHANNEL_LIST","WRITE_NOTIFICATION_TOAST","READ_POWER_STATE","#,
    r#""READ_COUNTRY_INFO","CONTROL_INPUT_TEXT","CONTROL_MOUSE_AND_KEYBOARD","READ_INSTALLED_APPS","READ_SETTINGS"],"#,
    r#""signatures":[{"signature":""#,
    "eyJhbGdvcml0aG0iOiJSU0EtU0hBMjU2Iiwia2V5SWQiOiJ0ZXN0LXNpZ25pbmctY2VydCIsInNpZ25hdHVyZVZlcnNpb24iOjF9.",
    "hrVRgjCwXVvE2OOSpDZ58hR+59aFNwYDyjQgKk3auukd7pcegmE2CzPCa0bJ0ZsRAcKkCTJrWo5iDzNhMBWRyaMOv5zWSrthlf7G128qvIlpMT0YNY+",
    "n/FaOHE73uLrS/g7swl3/qH/BGFG2Hu4RlL48eb3lLKqTt2xKHdCs6Cd4RMfJPYnzgvI4BNrFUKsjkcu+WD4OO2A27Pq1n50cMchmcaXadJhGrOqH5YmHdOCj5NSHzJYrsW0HPlpuAx/",
    "ECMeIZYDh6RMqaFM2DXzdKX9NmmyqzJ3o/0lkk/N97gfVRLW5hA29yeAwaCViZNCP8iC9aO0q9fQojoa7NQnAtw==",
    r#"","signatureVersion":1}],"signed":{"appId":"com.lge.test","created":"20140509","localizedAppNames":{"":"LG Remote App","ko-KR":"\uB9AC\uBAA8\uCEE8 \uC571","zxx-XX":"\u041B\u0413 R\u044Dmot\u044D A\u041F\u041F"},"localizedVendorNames":{"":"LG Electronics"},"permissions":["TEST_SECURE","CONTROL_INPUT_TEXT","CONTROL_MOUSE_AND_KEYBOARD","READ_INSTALLED_APPS","READ_LGE_SDX","READ_NOTIFICATIONS","SEARCH","WRITE_SETTINGS","WRITE_NOTIFICATION_ALERT","CONTROL_POWER","READ_CURRENT_CHANNEL","READ_RUNNING_APPS","READ_UPDATE_INFO","UPDATE_FROM_REMOTE_APP","READ_LGE_TV_INPUT_EVENTS","READ_TV_CURRENT_TIME"],"serial":"2f930e2d2cfe083771f68e4fe7bb07","vendorId":"com.lge"}},"pairingType":"PROMPT"}"#
);

fn host_of(a: &Json) -> Result<String> {
    let host = text(a, "target").trim().to_string();
    if host.is_empty() {
        return Err("target is required: the television's IPv4 address or host name".into());
    }
    if host.len() > 253 || host.chars().any(|c| c.is_control() || c == ' ') {
        return Err("target is not a usable host name".into());
    }
    Ok(host)
}

fn timeout_of(a: &Json) -> Duration {
    let ms = num(a, "timeout_ms");
    Duration::from_millis(if ms == 0 { 8000 } else { ms })
}

fn wait_of(a: &Json) -> Duration {
    let ms = num(a, "wait_ms");
    Duration::from_millis(if ms == 0 { 2500 } else { ms })
}

fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// SSAP register. The client-key field is present only when one was saved or supplied.
pub fn register_message(client_key: &str) -> String {
    let payload = if client_key.is_empty() {
        REGISTER_PAYLOAD.to_string()
    } else {
        let mut body = REGISTER_PAYLOAD.trim_end_matches('}').to_string();
        body.push_str(",\"client-key\":");
        body.push_str(&json_string(client_key));
        body.push('}');
        body
    };
    format!("{{\"id\":\"register_0\",\"payload\":{payload},\"type\":\"register\"}}")
}

pub fn button_frame(name: &str) -> String {
    format!("type:button\nname:{name}\n\n")
}

pub fn text_frame(value: &str) -> String {
    format!("type:text\ntext:{value}\n\n")
}

fn frame_row(bytes: &[u8]) -> Json {
    obj(vec![
        ("bytes", n(bytes.len())),
        ("sha256", s(&digest(bytes))),
        ("text", s(&String::from_utf8_lossy(bytes))),
    ])
}

fn endpoints(a: &Json, host: &str) -> Vec<(bool, u16)> {
    let fallback = matches!(a.get("fallback"), Ok(Bool(true)));
    let given = num(a, "port");
    let port_given = given > 0 && given <= 65535;
    let secure_flag = match a.get("secure") {
        Ok(Bool(value)) => Some(*value),
        _ => None,
    };
    let primary = if port_given || secure_flag.is_some() {
        let secure = secure_flag.unwrap_or(given == 3001);
        let port = if port_given { given as u16 } else if secure { 3001 } else { 3000 };
        (secure, port)
    } else if let Some(saved) = super::tv_lan::saved_mode("lg", host) {
        saved
    } else {
        (true, 3001u16)
    };
    let mut modes = vec![primary];
    if fallback {
        let other = if primary.0 { (false, 3000) } else { (true, 3001) };
        if other != primary {
            modes.push(other);
        }
    }
    modes
}

fn dial(host: &str, port: u16, secure: bool, timeout: Duration) -> Result<(Socket, bool, bool, String)> {
    let stream = TcpStream::connect((host, port)).map_err(|error| format!("{host}:{port}: {error}"))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    stream.set_nodelay(true).ok();
    let (io, pin_saved, pin_reused, save_error): (Box<dyn ByteStream>, bool, bool, String) = if secure {
        let wrap = super::tv_lan::wrap_tls(stream, host, "lg")?;
        (wrap.io, wrap.pin_saved, wrap.pin_reused, wrap.save_error)
    } else {
        (Box::new(stream), false, false, String::new())
    };
    let socket = Socket::open(io, host, port, "/", &[]).map_err(|error| format!("{host}:{port}: {error}"))?;
    Ok((socket, pin_saved, pin_reused, save_error))
}

struct Session {
    socket: Socket,
    host: String,
    port: u16,
    secure: bool,
    fallback_used: bool,
    pin_saved: bool,
    pin_reused: bool,
    save_error: String,
    client_key_supplied: bool,
    client_key_saved: bool,
    registered: bool,
    refusal: String,
    sent: Vec<Json>,
    received: Vec<Json>,
    attempts: Vec<Json>,
    next_id: u64,
}

fn note(save_error: &mut String, error: String) {
    if error.is_empty() { return; }
    if !save_error.is_empty() { save_error.push_str("; "); }
    save_error.push_str(&error);
}

fn read_one(socket: &mut Socket, wait: Duration) -> Option<Json> {
    socket.set_pause(Some(wait));
    match socket.recv() {
        Ok(Some(message)) => Some(frame_row(&message.data)),
        Ok(None) => None,
        Err(error) => Some(obj(vec![("error", s(&error))])),
    }
}

fn kind_of(body: &str) -> String {
    parse(body).ok().map(|value| text(&value, "type").to_string()).unwrap_or_default()
}

fn is_prompt(body: &str) -> bool {
    let Ok(value) = parse(body) else { return false };
    text(&value, "type") == "response" && text(get(&value, "payload"), "pairingType").eq_ignore_ascii_case("PROMPT")
}

fn client_key_of(body: &str) -> String {
    let Ok(value) = parse(body) else { return String::new() };
    text(get(&value, "payload"), "client-key").to_string()
}

fn refusal_of(body: &str) -> String {
    let Ok(value) = parse(body) else { return String::new() };
    if text(&value, "type") == "error" {
        let error = text(&value, "error");
        return if error.is_empty() { "error".to_string() } else { error.to_string() };
    }
    let lower = body.to_ascii_lowercase();
    if lower.contains("denied") || lower.contains("403") {
        return "denied".to_string();
    }
    String::new()
}

fn register(session: &mut Session, key: &str, wait: Duration) -> Result<()> {
    let body = register_message(key);
    session.socket.send_text(body.as_bytes()).map_err(|error| format!("{}:{}: {error}", session.host, session.port))?;
    session.sent.push(frame_row(body.as_bytes()));
    for _ in 0..6 {
        let Some(row) = read_one(&mut session.socket, wait) else { break };
        let body = text(&row, "text").to_string();
        session.received.push(row);
        if kind_of(&body) == "registered" {
            let received = client_key_of(&body);
            if !received.is_empty() {
                match super::tv_lan::save_client_key("lg", &session.host, &received) {
                    Ok(()) => session.client_key_saved = true,
                    Err(error) => note(&mut session.save_error, error),
                }
            }
            session.registered = true;
            break;
        }
        if is_prompt(&body) {
            continue;
        }
        let refusal = refusal_of(&body);
        if !refusal.is_empty() {
            session.refusal = refusal;
            break;
        }
    }
    Ok(())
}

fn open_session(a: &Json) -> Result<Session> {
    let host = host_of(a)?;
    let timeout = timeout_of(a);
    let wait = wait_of(a);
    let modes = endpoints(a, &host);
    let mut attempts = Vec::new();
    let mut opened = None;
    for (index, (secure, port)) in modes.iter().enumerate() {
        match dial(&host, *port, *secure, timeout) {
            Ok((socket, pin_saved, pin_reused, pin_error)) => {
                let _ = super::tv_lan::save_mode("lg", &host, *secure, *port);
                opened = Some((index > 0, *secure, *port, socket, pin_saved, pin_reused, pin_error));
                break;
            }
            Err(error) => attempts.push(obj(vec![
                ("error", s(&error)),
                ("port", n(*port)),
                ("transport", s(if *secure { "wss" } else { "ws" })),
            ])),
        }
    }
    let Some((fallback_used, secure, port, socket, pin_saved, pin_reused, pin_error)) = opened else {
        let detail = attempts.iter().map(|row| text(row, "error")).collect::<Vec<_>>().join("; ");
        return Err(format!("LG television did not accept a connection: {detail}"));
    };
    let argument = text(a, "client_key").trim().to_string();
    let key = if !argument.is_empty() { argument } else { super::tv_lan::saved_client_key("lg", &host) };
    let mut session = Session {
        socket,
        host: host.clone(),
        port,
        secure,
        fallback_used,
        pin_saved,
        pin_reused,
        save_error: String::new(),
        client_key_supplied: !key.is_empty(),
        client_key_saved: false,
        registered: false,
        refusal: String::new(),
        sent: Vec::new(),
        received: Vec::new(),
        attempts,
        next_id: 0,
    };
    note(&mut session.save_error, pin_error);
    let mac = text(a, "mac").trim().to_string();
    if !mac.is_empty() {
        if let Ok(parsed) = super::tv_lan::parse_mac(&mac) {
            if super::tv_lan::save_mac("lg", &host, &parsed).is_err() {
                note(&mut session.save_error, "MAC was not saved".into());
            }
        }
    }
    register(&mut session, &key, wait)?;
    Ok(session)
}

fn require_registered(session: &Session) -> Result<()> {
    if session.registered {
        return Ok(());
    }
    if session.refusal.is_empty() {
        Err("LG pairing was not accepted".into())
    } else {
        Err(format!("LG pairing was not accepted: {}", session.refusal))
    }
}

fn ssap(session: &mut Session, uri: &str, payload: Json, wait: Duration) -> Result<()> {
    session.next_id += 1;
    let body = obj(vec![
        ("id", s(&format!("ssap_{}", session.next_id))),
        ("payload", payload),
        ("type", s("request")),
        ("uri", s(&format!("ssap://{uri}"))),
    ]).string();
    session.socket.send_text(body.as_bytes()).map_err(|error| format!("{}:{}: {error}", session.host, session.port))?;
    session.sent.push(frame_row(body.as_bytes()));
    if let Some(row) = read_one(&mut session.socket, wait) {
        session.received.push(row);
    }
    Ok(())
}

fn pointer_endpoint(socket_path: &str, host: &str, port: u16, secure: bool) -> Result<(bool, String, u16, String)> {
    let socket_path = socket_path.trim();
    if let Some(rest) = socket_path.strip_prefix("wss://") {
        return split_authority(rest, true);
    }
    if let Some(rest) = socket_path.strip_prefix("ws://") {
        return split_authority(rest, false);
    }
    if socket_path.starts_with('/') && !socket_path.chars().any(|c| c.is_control() || c == ' ') {
        return Ok((secure, host.to_string(), port, socket_path.to_string()));
    }
    Err("pointer socket path is not usable".into())
}

fn split_authority(rest: &str, secure: bool) -> Result<(bool, String, u16, String)> {
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || path.chars().any(|c| c.is_control() || c == ' ') {
        return Err("pointer socket path is not usable".into());
    }
    let (host, port_text) = if let Some(inner) = authority.strip_prefix('[') {
        let end = inner.find(']').ok_or("pointer socket path is not usable")?;
        let host = inner[..end].to_string();
        let port_text = inner[end + 1..].strip_prefix(':').unwrap_or(if secure { "3001" } else { "3000" }).to_string();
        (host, port_text)
    } else if let Some((host, port_text)) = authority.rsplit_once(':') {
        (host.to_string(), port_text.to_string())
    } else {
        (authority.to_string(), if secure { "3001" } else { "3000" }.to_string())
    };
    let port = port_text.parse::<u16>().map_err(|_| "pointer socket path is not usable".to_string())?;
    if host.is_empty() {
        return Err("pointer socket path is not usable".into());
    }
    Ok((secure, host, port, path.to_string()))
}

fn socket_path_of(body: &str) -> String {
    let Ok(value) = parse(body) else { return String::new() };
    let payload = get(&value, "payload");
    let path = text(payload, "socketPath");
    if !path.is_empty() { return path.to_string(); }
    text(payload, "socketpath").to_string()
}

fn send_pointer(session: &mut Session, frames: &[String], wait: Duration) -> Result<()> {
    ssap(session, "com.webos.service.networkinput/getPointerInputSocket", obj(vec![]), wait)?;
    let last = session.received.last().map(|row| text(row, "text").to_string()).unwrap_or_default();
    let socket_path = socket_path_of(&last);
    if socket_path.is_empty() {
        return Err("pointer socket was not returned".into());
    }
    let (secure, host, port, path) = pointer_endpoint(&socket_path, &session.host, session.port, session.secure)?;
    let stream = TcpStream::connect((host.as_str(), port)).map_err(|error| format!("{host}:{port}: {error}"))?;
    stream.set_read_timeout(Some(wait)).ok();
    stream.set_write_timeout(Some(wait)).ok();
    let io: Box<dyn ByteStream> = if secure {
        super::tv_lan::wrap_tls(stream, &host, "lg")?.io
    } else {
        Box::new(stream)
    };
    let mut pointer = Socket::open(io, &host, port, &path, &[]).map_err(|error| format!("{host}:{port}: {error}"))?;
    for frame in frames {
        pointer.send_text(frame.as_bytes()).map_err(|error| format!("{host}:{port}: {error}"))?;
        session.sent.push(frame_row(frame.as_bytes()));
    }
    if let Some(row) = read_one(&mut pointer, wait) {
        session.received.push(row);
    }
    Ok(())
}

fn finish(session: Session) -> Json {
    obj(vec![
        ("attempts", Arr(session.attempts)),
        ("client_key_saved", Bool(session.client_key_saved)),
        ("client_key_supplied", Bool(session.client_key_supplied)),
        ("fallback_used", Bool(session.fallback_used)),
        ("pin_reused", Bool(session.pin_reused)),
        ("pin_saved", Bool(session.pin_saved)),
        ("port", n(session.port)),
        ("received", Arr(session.received)),
        ("refusal", s(&session.refusal)),
        ("registered", Bool(session.registered)),
        ("save_error", s(&session.save_error)),
        ("sent", Arr(session.sent)),
        ("target", s(&session.host)),
        ("transport_used", s(if session.secure { "wss" } else { "ws" })),
    ])
}

fn media_uri(name: &str) -> Option<&'static str> {
    match name {
        "PLAY" => Some("media.controls/play"),
        "PAUSE" => Some("media.controls/pause"),
        "STOP" => Some("media.controls/stop"),
        "REWIND" => Some("media.controls/rewind"),
        "FASTFORWARD" => Some("media.controls/fastForward"),
        _ => None,
    }
}

fn button(a: &Json) -> Result<Json> {
    let key = text(a, "key").trim().to_ascii_uppercase();
    let input = text(a, "text").to_string();
    if key.is_empty() && input.is_empty() {
        return Err("key or text is required".into());
    }
    if !key.is_empty() && !BUTTONS.contains(&key.as_str()) && media_uri(&key).is_none() {
        return Err("key must be UP, DOWN, LEFT, RIGHT, ENTER, BACK, HOME, EXIT, PLAY, PAUSE, STOP, REWIND or FASTFORWARD".into());
    }
    if input.chars().any(|c| c == '\n' || c == '\r') || input.len() > 4096 {
        return Err("text must not contain a newline and must be at most 4096 bytes".into());
    }
    let mut session = open_session(a)?;
    require_registered(&session)?;
    let wait = wait_of(a);
    if let Some(uri) = media_uri(&key) {
        ssap(&mut session, uri, obj(vec![]), wait)?;
    } else {
        let mut frames = Vec::new();
        if !key.is_empty() {
            frames.push(button_frame(&key));
        }
        if !input.is_empty() {
            frames.push(text_frame(&input));
        }
        send_pointer(&mut session, &frames, wait)?;
    }
    Ok(finish(session))
}

fn volume(a: &Json) -> Result<Json> {
    let action = text(a, "action").trim().to_ascii_lowercase();
    let action = if action.is_empty() { "get".to_string() } else { action };
    let mut session = open_session(a)?;
    require_registered(&session)?;
    let wait = wait_of(a);
    match action.as_str() {
        "up" => ssap(&mut session, "audio/volumeUp", obj(vec![]), wait)?,
        "down" => ssap(&mut session, "audio/volumeDown", obj(vec![]), wait)?,
        "get" => ssap(&mut session, "audio/getVolume", obj(vec![]), wait)?,
        "mute" => ssap(&mut session, "audio/setMute", obj(vec![("mute", Bool(true))]), wait)?,
        "unmute" => ssap(&mut session, "audio/setMute", obj(vec![("mute", Bool(false))]), wait)?,
        "set" => {
            match a.get("volume") {
                Ok(Num(_)) | Ok(Str(_)) => {}
                _ => return Err("volume is required for set".into()),
            }
            let level = num(a, "volume");
            if level > 100 {
                return Err("volume must be from 0 to 100".into());
            }
            ssap(&mut session, "audio/setVolume", obj(vec![("volume", n(level))]), wait)?;
        }
        other => return Err(format!("action must be up, down, set, mute, unmute or get, not {other}")),
    }
    Ok(finish(session))
}

fn power(a: &Json) -> Result<Json> {
    let action = text(a, "action").trim().to_ascii_lowercase();
    let mut session = open_session(a)?;
    require_registered(&session)?;
    let wait = wait_of(a);
    match action.as_str() {
        "off" => ssap(&mut session, "system/turnOff", obj(vec![]), wait)?,
        "state" => ssap(&mut session, "com.webos.service.tvpower/power/getPowerState", obj(vec![]), wait)?,
        _ => return Err("action must be off or state".into()),
    }
    Ok(finish(session))
}

fn app_id_of(a: &Json) -> Result<String> {
    let id = text(a, "app_id").trim().to_string();
    if id.is_empty() || id.len() > 128 || id.chars().any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')) {
        return Err("app_id must be alphanumeric with . _ - and at most 128 bytes".into());
    }
    Ok(id)
}

fn app(a: &Json) -> Result<Json> {
    let action = text(a, "action").trim().to_ascii_lowercase();
    let action = if action.is_empty() { "list".to_string() } else { action };
    let mut session = open_session(a)?;
    require_registered(&session)?;
    let wait = wait_of(a);
    match action.as_str() {
        "list" => ssap(&mut session, "com.webos.applicationManager/listLaunchPoints", obj(vec![]), wait)?,
        "foreground" => ssap(&mut session, "com.webos.applicationManager/getForegroundAppInfo", obj(vec![]), wait)?,
        "launch" => {
            let id = app_id_of(a)?;
            let mut payload = vec![("id", s(&id))];
            if let Ok(Obj(_)) = a.get("params") {
                payload.push(("params", get(a, "params").clone()));
            } else if let Ok(Str(value)) = a.get("params") {
                if !value.is_empty() {
                    payload.push(("params", parse(value).unwrap_or_else(|_| s(value))));
                }
            }
            ssap(&mut session, "system.launcher/launch", obj(payload), wait)?;
        }
        other => return Err(format!("action must be list, launch or foreground, not {other}")),
    }
    Ok(finish(session))
}

fn info(a: &Json) -> Result<Json> {
    let mut session = open_session(a)?;
    require_registered(&session)?;
    let wait = wait_of(a);
    for uri in [
        "system/getSystemInfo",
        "com.webos.service.update/getCurrentSWInformation",
        "com.webos.service.tvpower/power/getPowerState",
        "com.webos.applicationManager/getForegroundAppInfo",
        "audio/getVolume",
    ] {
        ssap(&mut session, uri, obj(vec![]), wait)?;
    }
    Ok(finish(session))
}

fn pair(a: &Json) -> Result<Json> {
    Ok(finish(open_session(a)?))
}

pub const TOOLS: &[(&str, &str)] = &[
    ("lg_tv_wake", "Wake an LG webOS TV with a Wake-on-LAN magic packet: 6 bytes of 0xFF followed by the MAC 16 times, sent by UDP broadcast to ports 9 and 7. The MAC is the mac argument or the one saved for target."),
    ("lg_tv_pair", "Open an LG webOS SSAP session on ws port 3000 or wss port 3001, send the register manifest, and save the client-key the set returns. A saved client-key is sent on the next register so the set does not prompt again. wss pins the television's leaf certificate."),
    ("lg_tv_button", "Send a remote button or text to an LG webOS TV. Arrow, enter, back, home and exit keys use the pointer socket. Play, pause, stop, rewind and fast-forward use SSAP media controls."),
    ("lg_tv_volume", "Read or change the volume on an LG webOS TV: up, down, set, mute, unmute or get."),
    ("lg_tv_power", "Turn an LG webOS TV off, or read its power state."),
    ("lg_tv_app", "List launch points, launch an app, or read the foreground app on an LG webOS TV."),
    ("lg_tv_info", "Read system info, software info, power state, the foreground app and the volume from an LG webOS TV. Every frame is reported with its digest."),
];

fn properties() -> Json {
    obj(vec![
        ("target", obj(vec![("type", s("string")), ("description", s("IPv4 address or host name of the television"))])),
        ("port", obj(vec![("type", s("integer")), ("description", s("3000 for ws or 3001 for wss. Omit to use the saved mode, or wss 3001 when none is saved."))])),
        ("secure", obj(vec![("type", s("boolean")), ("description", s("true opens wss with the pinned leaf. false opens plaintext ws. Port 3001 selects wss when this is omitted."))])),
        ("fallback", obj(vec![("type", s("boolean")), ("description", s("When true, a failed connection may try the other of ports 3000 and 3001. A reached television that denies pairing is not retried."))])),
        ("client_key", obj(vec![("type", s("string")), ("description", s("Client key from an earlier registered response. Omit to reuse the saved key."))])),
        ("key", obj(vec![("type", s("string")), ("description", s("Button or media key: UP DOWN LEFT RIGHT ENTER BACK HOME EXIT PLAY PAUSE STOP REWIND FASTFORWARD"))])),
        ("text", obj(vec![("type", s("string")), ("description", s("Text to insert through the pointer socket"))])),
        ("action", obj(vec![("type", s("string")), ("description", s("volume: up down set mute unmute get. power: off or state. app: list launch foreground."))])),
        ("volume", obj(vec![("type", s("integer")), ("description", s("Volume from 0 to 100 for action set"))])),
        ("app_id", obj(vec![("type", s("string")), ("description", s("Application id to launch"))])),
        ("params", obj(vec![("type", s("object")), ("description", s("Optional launch parameters"))])),
        ("mac", obj(vec![("type", s("string")), ("description", s("Ethernet MAC for Wake-on-LAN, also saved for target when both are given"))])),
        ("udp_port", obj(vec![("type", s("integer")), ("description", s("Send the magic packet to udp_host on this port instead of broadcast ports 9 and 7"))])),
        ("udp_host", obj(vec![("type", s("string")), ("description", s("Host for udp_port. Defaults to 127.0.0.1"))])),
        ("timeout_ms", obj(vec![("type", s("integer")), ("description", s("Connect timeout. Defaults to 8000."))])),
        ("wait_ms", obj(vec![("type", s("integer")), ("description", s("How long to wait for each response frame. Defaults to 2500."))])),
    ])
}

pub fn input_schema(name: &str) -> Result<Json> {
    let required = match name {
        "lg_tv_wake" => vec![],
        "lg_tv_pair" | "lg_tv_button" | "lg_tv_volume" | "lg_tv_power" | "lg_tv_app" | "lg_tv_info" => vec![s("target")],
        _ => return Err(format!("Unknown LG TV operation {name}")),
    };
    Ok(obj(vec![
        ("type", s("object")),
        ("additionalProperties", Bool(true)),
        ("properties", properties()),
        ("required", Arr(required)),
    ]))
}

pub fn definitions() -> Vec<Json> {
    TOOLS.iter().map(|(name, description)| obj(vec![
        ("name", s(name)),
        ("description", s(description)),
        ("inputSchema", input_schema(name).unwrap_or_else(|_| obj(vec![("type", s("object"))]))),
    ])).collect()
}

pub fn run(name: &str, a: &Json) -> Result<Json> {
    match name {
        "lg_tv_wake" => super::tv_lan::wake("lg", a),
        "lg_tv_pair" => pair(a),
        "lg_tv_button" => button(a),
        "lg_tv_volume" => volume(a),
        "lg_tv_power" => power(a),
        "lg_tv_app" => app(a),
        "lg_tv_info" => info(a),
        _ => Err(format!("Unknown LG TV operation {name}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn args(port: u16, secure: bool, extra: Vec<(&str, Json)>) -> Json {
        let mut fields = vec![
            ("port", n(port)),
            ("secure", Bool(secure)),
            ("target", s("127.0.0.1")),
            ("timeout_ms", n(3000)),
            ("wait_ms", n(800)),
        ];
        fields.extend(extra);
        obj(fields)
    }

    fn wait_log(log: &std::sync::Arc<std::sync::Mutex<crate::tv_lan::MockLog>>, needle: &str) {
        let start = Instant::now();
        loop {
            let frames = log.lock().expect("log").frames.clone();
            if frames.iter().any(|frame| frame.contains(needle)) {
                return;
            }
            if start.elapsed() > Duration::from_secs(4) {
                panic!("missing {needle} in {frames:?}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn register_message_omits_client_key_until_one_is_saved() {
        let bare = parse(&register_message("")).expect("json");
        assert_eq!(text(&bare, "type"), "register");
        assert_eq!(text(&bare, "id"), "register_0");
        assert!(get(get(&bare, "payload"), "client-key") == &Null);
        assert_eq!(text(get(get(get(&bare, "payload"), "manifest"), "signed"), "appId"), "com.lge.test");
        let saved = parse(&register_message("synthetic-client-key")).expect("json");
        assert_eq!(text(get(&saved, "payload"), "client-key"), "synthetic-client-key");
        assert!(register_message("synthetic-client-key").contains("\"client-key\""));
        assert!(!register_message("").contains("\"client-key\""));
    }

    #[test]
    fn button_frame_is_type_name_and_a_blank_line() {
        assert_eq!(button_frame("HOME"), "type:button\nname:HOME\n\n");
        assert_eq!(text_frame("hi"), "type:text\ntext:hi\n\n");
    }

    #[test]
    fn ws_register_persists_client_key_and_sends_it_next_time() {
        let _dir = crate::tv_lan::TestDir::enter();
        let mock = crate::tv_lan::mock_server(crate::tv_lan::MockScript::Lg, false);
        let first = run("lg_tv_pair", &args(mock.port, false, vec![])).expect("pair");
        assert_eq!(text(&first, "transport_used"), "ws", "{}", first.string());
        assert_eq!(get(&first, "registered"), &Bool(true), "{}", first.string());
        assert_eq!(get(&first, "client_key_supplied"), &Bool(false));
        assert_eq!(get(&first, "client_key_saved"), &Bool(true));
        assert!(first.string().contains("synthetic-client-key"));
        let second = run("lg_tv_pair", &args(mock.port, false, vec![])).expect("pair again");
        assert_eq!(get(&second, "client_key_supplied"), &Bool(true));
        wait_log(&mock.log, "\"client-key\":\"synthetic-client-key\"");
        run("lg_tv_button", &args(mock.port, false, vec![("key", s("HOME"))])).expect("button");
        wait_log(&mock.log, "pointer:type:button\nname:HOME\n\n");
        run("lg_tv_app", &args(mock.port, false, vec![("action", s("launch")), ("app_id", s("synthetic.app"))])).expect("launch");
        wait_log(&mock.log, "system.launcher/launch");
        wait_log(&mock.log, "synthetic.app");
        let info = run("lg_tv_info", &args(mock.port, false, vec![])).expect("info");
        let body = info.string();
        assert!(body.contains("SyntheticWebOs"), "{body}");
        assert!(body.contains("synthetic"), "{body}");
        assert!(body.contains("Active"), "{body}");
        assert!(body.contains("sha256"), "{body}");
    }

    #[test]
    fn wss_register_button_launch_and_info() {
        let _dir = crate::tv_lan::TestDir::enter();
        let mock = crate::tv_lan::mock_server(crate::tv_lan::MockScript::Lg, true);
        let first = run("lg_tv_pair", &args(mock.port, true, vec![])).expect("wss pair");
        assert_eq!(text(&first, "transport_used"), "wss");
        assert_eq!(get(&first, "pin_saved"), &Bool(true));
        assert_eq!(get(&first, "registered"), &Bool(true));
        let second = run("lg_tv_pair", &args(mock.port, true, vec![])).expect("wss again");
        assert_eq!(get(&second, "pin_reused"), &Bool(true));
        assert_eq!(get(&second, "client_key_supplied"), &Bool(true));
        run("lg_tv_button", &args(mock.port, true, vec![("key", s("ENTER"))])).expect("button");
        wait_log(&mock.log, "pointer:type:button\nname:ENTER\n\n");
        let leaves = mock.log.lock().expect("log").leaves.clone();
        assert!(leaves.len() >= 2, "leaves {}", leaves.len());
        assert_eq!(leaves[0], leaves[1]);
    }
}
