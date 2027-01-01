thread_local! {
    pub(crate) static REMOTE_COMMAND: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

use super::*;
use std::net::Ipv4Addr;

pub(crate) const PORT: u16 = 38471;
pub(crate) const PATH: &str = "/rllm/tasks/v1";

pub(crate) fn address(value: &str) -> Result<Ipv4Addr> {
    let ip = value
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| "Enter a Tailscale or private LAN IPv4 address")?;
    if ip.is_private() || matches!(ip.octets(), [100, 64..=127, _, _]) {
        Ok(ip)
    } else {
        Err("Use a Tailscale or private LAN IPv4 address".into())
    }
}

pub(crate) fn key(code: &str) -> Result<[u8; 32]> {
    network::unbase64(code)?
        .try_into()
        .map_err(|_| "Invalid link key".into())
}

pub(crate) fn seal(data: &Json, key: &[u8; 32]) -> Result<String> {
    Ok(network::b64(&crate::state_crypto::seal(
        data.string().as_bytes(),
        key,
    )?))
}

pub(crate) fn open(data: &str, key: &[u8; 32]) -> Result<Json> {
    if data.len() > 196608 {
        return Err("Invalid linked message".into());
    }
    let bytes = crate::state_crypto::open(&network::unbase64(data)?, key)?;
    crate::parse(std::str::from_utf8(&bytes).map_err(|_| "Invalid linked message")?)
}

/// Derives an ephemeral 256-bit session key from a device's long-term key and
/// both sides' handshake challenges.
pub(crate) fn derive_session_key(
    device_key: &[u8; 32],
    client_challenge: &str,
    server_challenge: &str,
    session_id: &str,
) -> [u8; 32] {
    let mut info = Vec::with_capacity(64 + client_challenge.len() + server_challenge.len() + session_id.len());
    info.extend_from_slice(b"rllm-rc-v2-session\0");
    info.extend_from_slice(session_id.as_bytes());
    info.push(0);
    info.extend_from_slice(client_challenge.as_bytes());
    info.push(0);
    info.extend_from_slice(server_challenge.as_bytes());
    network::hmac_sha256(device_key, &info)
}

// Full remote control. A linked device renders the host's own UI tree and
// sends back the same events a local click would. The host runs each one
// through its normal dispatcher, so every setting and feature is reachable.
// The rules below are shared by the host and the controlling device.

/// Sharing administration stays on the host: a linked device cannot stop,
/// restart or reveal sharing, or pair and revoke devices.
pub(crate) fn remote_host_only(action: &str) -> bool {
    matches!(
        action,
        "link_start" | "link_stop" | "link_retry" | "link_codes" | "link_applied" | "link_devices"
    ) || action.starts_with("link_device_")
        || action.starts_with("link_remote_")
        || action.starts_with("__")
}

/// Platform callbacks carry results the host produced itself. A linked device
/// cannot forge them.
pub(crate) fn remote_callback(action: &str) -> bool {
    matches!(
        action,
        "failure"
            | "resume"
            | "rate_tick"
            | "turn_protection"
            | "viewport"
            | "capture"
            | "voice_suspend"
            | "oauth_return"
            | "oauth_cancel"
            | "cloud_cancel"
            | "document_cancel"
    ) || (action.ends_with("_result") && !action.starts_with("rc_"))
        || (action.ends_with("_failure") && !action.starts_with("rc_"))
        || (action.ends_with("_progress") && !action.starts_with("rc_"))
}

fn hosts(st: &Json) -> Vec<Json> {
    array(st, "linked_hosts")
}

pub(super) fn dialog(st: &Json) -> Json {
    let host = get(st, "task_host");
    match text(st, "dialog").as_str() {
        "link_share" => {
            let active = !text(host, "key").is_empty();
            let mut fields = vec![field_ui(
                "link_help",
                "Private task sharing",
                if active {
                    "Keep RLLM open. Stopping sharing revokes all link codes."
                } else {
                    "Enter this computer’s Tailscale IPv4, private LAN IPv4, or both. Leave unused addresses blank. Sharing restarts with RLLM."
                },
                "readonly",
            )];
            let status = text(st, "link_status");
            if !status.is_empty() {
                fields.push(field_ui("link_status", "Connection", &status, "readonly"));
            }
            if active {
                modal(
                    "Share this desktop",
                    fields,
                    vec![
                        button("Show link codes", "link_codes"),
                        button("Paired devices", "link_devices"),
                        button("Retry listeners", "link_retry"),
                        button("Stop sharing", "link_stop"),
                    ],
                )
            } else {
                fields.push(field_ui(
                    "tail",
                    "Tailscale IPv4",
                    &text(st, "link_suggestion"),
                    "text",
                ));
                fields.push(field_ui("lan_ip", "Private LAN IPv4", "", "text"));
                modal(
                    "Share this desktop",
                    fields,
                    vec![button("Start sharing", "link_start")],
                )
            }
        }
        "link_codes" => {
            let mut fields=vec![field_ui("link_help","Pair with QR or link","Scan the QR code from Android RLLM or paste the rllm://pair link on another desktop. Sharing and device pairing stay on this computer. Keep codes private.","readonly")];
            let host_name = std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")).unwrap_or_else(|_| "RLLM Host".into());
            for (field, label) in [("tail", "Tailscale"), ("lan_ip", "LAN")] {
                let ip = text(host, field);
                if !ip.is_empty() {
                    let uri = super::remote_controller::pair_uri(&ip, &text(host, "key"), &host_name);
                    if let Ok(mat) = crate::qr::encode(&uri) {
                        fields.push(field_ui(&format!("{field}_qr"), &format!("{label} QR"), &mat.to_grid_string(), "qr"));
                    }
                    fields.push(field_ui(&format!("{field}_uri"), &format!("{label} link"), &uri, "text"));
                    fields.push(field_ui(field, &format!("{label} code"), &format!("{ip}@{}", text(host, "key")), "text"));
                }
            }
            modal(
                "Link codes",
                fields,
                vec![button("Hide codes", "link_share")],
            )
        }
        "link_devices" => {
            let mut fields = vec![field_ui(
                "link_help",
                "Paired devices",
                "Each device gets its own key, access scope, and optional area restriction. Revoke a device to cut only that device off.",
                "readonly",
            )];
            fields.push(field_ui("link_device_name", "New device name", "", "text"));
            let mut scope_field = field_ui("link_device_scope", "Access scope", "admin", "choice");
            put(
                &mut scope_field,
                "options",
                Arr(super::remote_api::Scope::ALL
                    .iter()
                    .map(|sc| obj(vec![("value", s(sc.name())), ("label", s(sc.name()))]))
                    .collect()),
            );
            fields.push(scope_field);
            fields.push(field_ui(
                "link_device_areas",
                "Allowed areas (blank for all, or e.g. chats,turns,approvals)",
                "",
                "text",
            ));
            let mut buttons = vec![button("Pair new device", "link_device_add")];
            for device in array(host, "devices") {
                let id = text(&device, "id");
                let name = text(&device, "name");
                let sc = {
                    let v = text(&device, "scope");
                    if v.is_empty() { "admin".to_string() } else { v }
                };
                buttons.push(button(&format!("Edit scope · {name} ({sc})"), &format!("link_device_edit:{id}")));
                buttons.push(button(&format!("Revoke · {name}"), &format!("link_device_revoke:{id}")));
            }
            buttons.push(button("Back", "link_share"));
            modal("Paired devices", fields, buttons)
        }
        "link_device_edit" => {
            let target_id = text(st, "link_device_edit_id");
            let dev = array(host, "devices")
                .into_iter()
                .find(|d| text(d, "id") == target_id)
                .unwrap_or_else(|| obj(vec![]));
            let cur_scope = {
                let v = text(&dev, "scope");
                if v.is_empty() { "admin".to_string() } else { v }
            };
            let cur_areas: Vec<String> = array(&dev, "areas")
                .into_iter()
                .filter_map(|v| v.text().ok().map(|t| t.to_string()))
                .collect();
            let mut scope_field = field_ui("link_device_scope", "Access scope", &cur_scope, "choice");
            put(
                &mut scope_field,
                "options",
                Arr(super::remote_api::Scope::ALL
                    .iter()
                    .map(|sc| obj(vec![("value", s(sc.name())), ("label", s(sc.name()))]))
                    .collect()),
            );
            modal(
                &format!("Edit {}", text(&dev, "name")),
                vec![
                    scope_field,
                    field_ui(
                        "link_device_areas",
                        "Allowed areas (blank for all, or comma-separated area ids)",
                        &cur_areas.join(","),
                        "text",
                    ),
                ],
                vec![
                    button("Save scope", "link_device_save"),
                    button("Back", "link_devices"),
                ],
            )
        }
        "link_device_code" => {
            let device = get(st, "link_device_new");
            let dev_name = text(device, "name");
            let host_name = std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")).unwrap_or_else(|_| "RLLM Host".into());
            let mut fields = vec![field_ui(
                "link_help",
                &format!("Pairing for {dev_name} ({})", text(device, "scope")),
                "Scan the QR code from Android RLLM or paste the rllm://pair link into Remote → Link a desktop. Shown once; keep private.",
                "readonly",
            )];
            for (field, label) in [("tail", "Tailscale"), ("lan_ip", "LAN")] {
                let ip = text(host, field);
                if !ip.is_empty() {
                    let uri = super::remote_controller::pair_uri(&ip, &text(device, "key"), &host_name);
                    if let Ok(mat) = crate::qr::encode(&uri) {
                        fields.push(field_ui(&format!("{field}_qr"), &format!("{label} QR"), &mat.to_grid_string(), "qr"));
                    }
                    fields.push(field_ui(&format!("{field}_uri"), &format!("{label} link"), &uri, "text"));
                    fields.push(field_ui(field, &format!("{label} code"), &format!("{ip}@{}", text(device, "key")), "text"));
                }
            }
            modal("New device code", fields, vec![button("Done", "link_devices")])
        }
        "link_add" => {
            let mut buttons = vec![button("Connect", "link_connect")];
            if cfg!(target_os = "android") {
                buttons.push(button("Scan QR code", "rc_qr_scan"));
            }
            modal(
                "Link a desktop",
                vec![
                    field_ui("link_name", "Name (optional when pasting rllm://pair)", "", "text"),
                    field_ui(
                        "link_code",
                        "Paste rllm://pair link or ip@code from Share this desktop",
                        "",
                        "secret",
                    ),
                ],
                buttons,
            )
        }
        "link_settings" => {
            let mut fields = Vec::new();
            for (i, (key, label)) in VOICE.iter().enumerate() {
                let value = text(st, &format!("linked_{key}"));
                let fallback = array(get(st, "link_info"), "voice")
                    .get(i)
                    .and_then(|v| v.text().ok())
                    .unwrap_or("")
                    .to_string();
                fields.push(field_ui(
                    key,
                    label,
                    if value.is_empty() { &fallback } else { &value },
                    "number",
                ));
            }
            modal(
                "Desktop voice settings",
                fields,
                vec![
                    button("Save on desktop", "link_settings_save"),
                    button("Back", "link_back"),
                ],
            )
        }
        "link_view" => {
            let name = text(get(st, "link_peer"), "name");
            let info = get(st, "link_info");
            let state = text(info, "state");
            let live = matches!(state.as_str(), "Running" | "Paused" | "Pausing");
            let session = boolean(info, "session");
            let history = text(st, "link_panel") == "history";
            let viewing = !text(st, "link_chat").is_empty();
            let queued = boolean(info, "queued");
            let approval = text(info, "approval");
            let report = format!("{}\n{}", text(st, "link_report"), text(info, "note"));
            let mut fields = vec![field_ui(
                "link_report",
                "Desktop task",
                report.trim(),
                "readonly",
            )];
            let mut buttons = vec![button("Refresh", "link_refresh")];
            if session {
                if history {
                    for (i, c) in array(info, "list").iter().enumerate() {
                        buttons.push(button(&text(c, "title"), &format!("link_read:{i}")));
                    }
                } else {
                    let title = text(info, "title");
                    let transcript = text(info, "transcript");
                    if !transcript.is_empty() {
                        fields.push(field_ui(
                            "link_log",
                            if title.is_empty() {
                                "Conversation"
                            } else {
                                &title
                            },
                            &transcript,
                            "readonly",
                        ));
                    }
                    if viewing {
                        if !live && !queued && approval.is_empty() {
                            buttons.push(button("Continue on desktop", "link_open"));
                        }
                    } else if !approval.is_empty() {
                        fields.push(field_ui(
                            "link_review",
                            "Desktop approval",
                            &approval,
                            "readonly",
                        ));
                        if !queued {
                            if get(info, "review_older") != &Null {
                                buttons.push(button("Earlier details", "link_review_older"));
                            }
                            if get(info, "review_newer") != &Null {
                                buttons.push(button("Later details", "link_review_newer"));
                            }
                            buttons.push(button("Approve once", "link_approve"));
                            buttons.push(button("Reject", "link_reject"));
                        }
                    } else if !queued && state != "Cancelling" {
                        fields.push(field_ui(
                            "link_message",
                            if live {
                                "Additional instructions"
                            } else {
                                "Message the main agent"
                            },
                            &text(st, "linked_link_message"),
                            "multiline",
                        ));
                        buttons.push(button(
                            if live {
                                "Send instructions"
                            } else {
                                "Send message"
                            },
                            "link_send",
                        ));
                        if !live {
                            buttons.push(button("Start new task", "link_new"));
                        }
                    }
                }
                if get(info, "older") != &Null {
                    buttons.push(button("Older", "link_older"));
                }
                if get(info, "newer") != &Null {
                    buttons.push(button("Newer", "link_newer"));
                }
                if history || viewing {
                    buttons.push(button("Active chat", "link_back"));
                }
                if !history {
                    buttons.push(button("Chat history", "link_history"));
                }
            }
            if !history && !viewing && live {
                buttons.push(if state == "Running" {
                    button("Pause after step", "link_pause")
                } else {
                    button("Resume", "link_resume")
                });
                buttons.push(button("Cancel task", "link_cancel"));
            }
            if session && !live && !queued && approval.is_empty() && !history && !viewing {
                buttons.push(button("Voice settings", "link_preferences"));
            }
            if session {
                buttons.push(button("Full remote control", "link_remote_open"));
            }
            buttons.push(button("Forget desktop", "link_forget"));
            modal(&name, fields, buttons)
        }
        _ => {
            let mut buttons = hosts(st)
                .iter()
                .enumerate()
                .map(|(i, h)| button(&text(h, "name"), &format!("link_peer:{i}")))
                .collect::<Vec<_>>();
            buttons.push(button("Link a desktop", "link_add"));
            if !cfg!(target_os = "android") {
                buttons.push(button("Share this desktop", "link_share"));
            }
            menu("Linked tasks", buttons)
        }
    }
}

pub(crate) fn remember_draft(st: &mut Json, draft: &str) {
    let mut current = chat(st);
    if current != Null {
        put(&mut current, "draft", s(draft));
        replace_chat(st, current);
    }
}

const VOICE: [(&str, &str); 3] = [
    (
        "voice_silence_ms",
        "Pause before sending speech (300–3000 ms)",
    ),
    (
        "voice_threshold",
        "Microphone sensitivity threshold (100–5000)",
    ),
    ("voice_max_seconds", "Maximum utterance (5–30 seconds)"),
];

pub(crate) fn voice_values(state: &Json) -> [String; 3] {
    let cfg = voice::settings(state);
    VOICE.map(|(key, _)| number(&cfg, &key[6..]).to_string())
}

pub(crate) fn voice_inputs(req: &Json) -> Result<Json> {
    let mut inputs = obj(vec![]);
    for (key, _) in VOICE {
        let value = field(req, key)?;
        value.parse::<usize>().map_err(|_| "Use whole numbers")?;
        put(&mut inputs, key, s(value));
    }
    Ok(inputs)
}

pub(super) fn steer(st: &mut Json) -> Result<()> {
    let msg = text(st, "linked_instructions");
    if msg.is_empty() || !array(st, "delegation_stack").is_empty() || get(st, "pending") != &Null {
        return Ok(());
    }
    append(st, "user", &msg)?;
    if get(st, "task_run") != &Null {
        let mut run = get(st, "task_run").clone();
        let task = format!(
            "{}\nAdditional user instructions:\n{msg}",
            text(&run, "task")
        );
        put(&mut run, "task", s(&task));
        put(st, "task_run", run);
    }
    put(st, "linked_instructions", Null);
    Ok(())
}

fn reset_view(st: &mut Json) {
    for key in [
        "link_panel",
        "link_chat",
        "link_offset",
        "link_review_offset",
    ] {
        put(st, key, Null);
    }
}

fn request(st: &mut Json, command: &str) -> Result<Json> {
    let peer = get(st, "link_peer");
    let ip = address(&text(peer, "ip"))?;
    let key = key(&text(peer, "key"))?;
    let id = network::b64(&crate::state_crypto::random_bytes(16)?);
    let rev = text(get(st, "link_info"), "revision");
    let mut payload = obj(vec![
        ("request", s(&id)),
        ("command", s(command)),
        ("revision", s(&rev)),
    ]);
    put(&mut payload, "session", Bool(true));
    put(&mut payload, "view", s(&text(st, "link_panel")));
    put(&mut payload, "chat", s(&text(st, "link_chat")));
    put(&mut payload, "offset", get(st, "link_offset").clone());
    put(
        &mut payload,
        "review_offset",
        get(st, "link_review_offset").clone(),
    );
    if matches!(command, "send" | "new") {
        let message = text(st, "linked_link_message");
        if message.trim().is_empty() || message.len() > 16384 {
            return Err("Enter a message of up to 16 KiB".into());
        }
        put(&mut payload, "message", s(&message));
    }
    if command == "settings" {
        for (key, _) in VOICE {
            put(&mut payload, key, s(&text(st, &format!("linked_{key}"))));
        }
        voice_inputs(&payload)?;
    }
    put(st, "link_command", s(command));
    let body = seal(&payload, &key)?;
    if body.len() > 196608 {
        return Err("This input is too large to send to the desktop. Attach large files on the computer.".into());
    }
    let mut effect = network::wire(
        &format!("http://{ip}:{PORT}{PATH}"),
        true,
        "POST",
        &body,
        vec![("Content-Type", "application/octet-stream".into())],
    )?;
    put(&mut effect, "purpose", s(&format!("task_link:{id}")));
    put(&mut effect, "timeout_ms", Num("10000".into()));
    put(st, "link_retrying", Null);
    put(st, "link_pending", s(&id));
    put(st, "link_info", Null);
    put(st, "link_report", s("Contacting desktop…"));
    put(st, "dialog", s("link_view"));
    put(st, "busy", Bool(true));
    Ok(effect)
}

pub(super) fn callback(st: &mut Json, inputs: &Json, failed: bool) -> Result<Json> {
    let id = text(st, "link_pending");
    if id.is_empty() || text(inputs, "purpose") != format!("task_link:{id}") {
        return Ok(Null);
    }
    put(st, "link_pending", Null);
    put(st, "busy", Bool(false));
    let retrying = boolean(st, "link_retrying");
    put(st, "link_retrying", Null);
    let error = text(inputs, "error");
    let no_reply = if failed {
        !error.starts_with("HTTP ") || error == "HTTP response framing is incomplete"
    } else {
        matches!(get(inputs, "data"), Str(data) if data.is_empty())
    };
    if no_reply
        && !retrying
        && text(st, "link_command") == "status"
        && text(st, "dialog") == "link_view"
    {
        let mut effect = request(st, "status")?;
        put(&mut effect, "timeout_ms", Num("20000".into()));
        put(st, "link_retrying", Bool(true));
        put(st, "link_report", s("Desktop did not respond. Retrying connection…"));
        return Ok(effect);
    }
    let response = (|| -> Result<Json> {
        let raw = network::unbase64(field(inputs, "data")?)?;
        let (_, data) = network::decoded(&raw)?;
        let info = open(
            parse(&data)?.text()?,
            &key(&text(get(st, "link_peer"), "key"))?,
        )?;
        if text(&info, "response") != id {
            return Err("Unmatched desktop reply".into());
        }
        Ok(info)
    })();
    match response {
        Ok(info) => {
            if boolean(&info, "accepted") {
                match text(st, "link_command").as_str() {
                    "send" | "new" => put(st, "linked_link_message", Null),
                    "open" => reset_view(st),
                    _ => {}
                }
                put(st, "link_offset", Null);
                put(st, "link_review_offset", Null);
            }
            put(st, "link_report", s(&text(&info, "report")));
        }
        Err(e) => {
            let hint = if e.starts_with("HTTP 401") || error.starts_with("HTTP 401") {
                "Link code rejected. Copy a current code from the desktop."
            } else {
                "No verified reply. Check RLLM is open, sharing is on and TCP 38471 is reachable over Tailscale or your LAN. Refresh to check the task."
            };
            put(st, "link_report", s(hint));
        }
    }
    Ok(Null)
}

pub(super) fn action(st: &mut Json, action: &str, inputs: &Json) -> Result<Json> {
    match action {
        "link_home" | "link_add" | "link_share" | "link_codes" => {
            if action == "link_share" {
                put(st, "link_suggestion", s(&text(inputs, "link_suggestion")));
            }
            if action == "link_codes" && REMOTE_COMMAND.with(|flag| flag.get()) {
                let host = get(st, "task_host");
                let delivery = obj(vec![
                    ("key", s(&text(host, "key"))),
                    ("tail", s(&text(host, "tail"))),
                    ("lan_ip", s(&text(host, "lan_ip"))),
                ]);
                put(st, "dialog", Null);
                put(st, "remote_pairing_delivery", delivery);
            } else {
                put(st, "dialog", s(action));
            }
        }
        "link_start" if !cfg!(target_os = "android") => {
            let tail = text(inputs, "tail").trim().to_string();
            let lan = text(inputs, "lan_ip").trim().to_string();
            if tail.is_empty() && lan.is_empty() {
                return Err("Enter at least one address for this computer".into());
            }
            if !tail.is_empty() && address(&tail)?.is_private() {
                return Err("Use the LAN field for this address".into());
            }
            if !lan.is_empty() && !address(&lan)?.is_private() {
                return Err("Use the Tailscale field for this address".into());
            }
            let code = network::b64(&crate::state_crypto::random_bytes(32)?);
            put(
                st,
                "task_host",
                obj(vec![
                    ("key", s(&code)),
                    ("tail", s(&tail)),
                    ("lan_ip", s(&lan)),
                ]),
            );
            return Ok(obj(vec![("kind", s("link_apply"))]));
        }
        "link_retry" if !cfg!(target_os = "android") => {
            return Ok(obj(vec![("kind", s("link_apply"))]))
        }
        "link_stop" if !cfg!(target_os = "android") => {
            put(st, "task_host", Null);
            return Ok(obj(vec![("kind", s("link_apply"))]));
        }
        "link_devices" if !cfg!(target_os = "android") => {
            put(st, "link_device_new", Null);
            put(st, "dialog", s("link_devices"));
        }
        "link_device_add" if !cfg!(target_os = "android") => {
            let mut host = get(st, "task_host").clone();
            if text(&host, "key").is_empty() {
                return Err("Start sharing before pairing a device".into());
            }
            let name = text(inputs, "link_device_name");
            let name: String = name.trim().chars().take(64).collect();
            if name.is_empty() || name.chars().any(char::is_control) {
                return Err("Enter a name for the device".into());
            }
            let scope_raw = text(inputs, "link_device_scope");
            let scope = if scope_raw.trim().is_empty() {
                super::remote_api::Scope::Admin
            } else if ["read", "approve", "operate", "configure", "admin"].contains(&scope_raw.trim()) {
                super::remote_api::Scope::parse(scope_raw.trim())
            } else {
                return Err("Access scope must be read, approve, operate, configure, or admin".into());
            };
            let mut areas = Vec::new();
            for area in text(inputs, "link_device_areas").split(',').map(|a| a.trim()).filter(|a| !a.is_empty()) {
                if !super::remote_api::areas().iter().any(|ar| ar.id == area) {
                    return Err(format!("Unknown remote area {area}"));
                }
                areas.push(s(area));
            }
            let mut devices = array(&host, "devices");
            if devices.len() >= 16 {
                return Err("Maximum 16 paired devices. Revoke one first.".into());
            }
            let key = network::b64(&crate::state_crypto::random_bytes(32)?);
            let id = network::b64(&crate::state_crypto::random_bytes(9)?)
                .replace(['+', '/', '='], "");
            let device = obj(vec![
                ("id", s(&id)),
                ("name", s(&name)),
                ("key", s(&key)),
                ("scope", s(scope.name())),
                ("areas", Arr(areas)),
            ]);
            devices.push(device.clone());
            put(&mut host, "devices", Arr(devices));
            put(st, "task_host", host);
            put(st, "link_device_new", device.clone());
            if REMOTE_COMMAND.with(|flag| flag.get()) {
                let host_now = get(st, "task_host");
                let mut delivery = device.clone();
                put(&mut delivery, "tail", s(&text(host_now, "tail")));
                put(&mut delivery, "lan_ip", s(&text(host_now, "lan_ip")));
                put(st, "dialog", Null);
                put(st, "remote_pairing_delivery", delivery);
            } else {
                put(st, "dialog", s("link_device_code"));
            }
            return Ok(obj(vec![("kind", s("link_apply"))]));
        }
        _ if action.starts_with("link_device_edit:") && !cfg!(target_os = "android") => {
            let id = &action["link_device_edit:".len()..];
            put(st, "link_device_edit_id", s(id));
            put(st, "dialog", s("link_device_edit"));
        }
        "link_device_save" if !cfg!(target_os = "android") => {
            let areas_supplied = get(inputs, "link_device_areas") != &Null;
            let id = text(st, "link_device_edit_id");
            let mut host = get(st, "task_host").clone();
            let mut devices = array(&host, "devices");
            let scope_raw = text(inputs, "link_device_scope");
            let scope = if scope_raw.trim().is_empty() {
                return Err("Access scope must be read, approve, operate, configure, or admin".into());
            } else if ["read", "approve", "operate", "configure", "admin"].contains(&scope_raw.trim()) {
                super::remote_api::Scope::parse(scope_raw.trim())
            } else {
                return Err("Access scope must be read, approve, operate, configure, or admin".into());
            };
            let mut areas = Vec::new();
            for area in text(inputs, "link_device_areas").split(',').map(|a| a.trim()).filter(|a| !a.is_empty()) {
                if !super::remote_api::areas().iter().any(|ar| ar.id == area) {
                    return Err(format!("Unknown remote area {area}"));
                }
                areas.push(s(area));
            }
            let mut found = false;
            for d in &mut devices {
                if text(d, "id") == id {
                    put(d, "scope", s(scope.name()));
                    if areas_supplied {
                        put(d, "areas", Arr(areas.clone()));
                    }
                    found = true;
                    break;
                }
            }
            if !found {
                return Err("Device no longer paired".into());
            }
            put(&mut host, "devices", Arr(devices));
            put(st, "task_host", host);
            put(st, "dialog", s("link_devices"));
            return Ok(obj(vec![("kind", s("link_apply"))]));
        }
        _ if action.starts_with("link_device_revoke:") && !cfg!(target_os = "android") => {
            let id = &action["link_device_revoke:".len()..];
            let mut host = get(st, "task_host").clone();
            let mut devices = array(&host, "devices");
            let before = devices.len();
            devices.retain(|d| text(d, "id") != id);
            if devices.len() == before {
                return Err("Device no longer paired".into());
            }
            put(&mut host, "devices", Arr(devices));
            put(st, "task_host", host);
            put(st, "link_device_new", Null);
            put(st, "dialog", s("link_devices"));
            return Ok(obj(vec![("kind", s("link_apply"))]));
        }
        "link_applied" => {
            if !REMOTE_COMMAND.with(|flag| flag.get()) && !matches!(text(st, "dialog").as_str(), "link_devices" | "link_device_code" | "link_device_edit") {
                put(st, "dialog", s("link_share"));
            }
            put(st, "form_dialog", Null);
            put(st, "form_inputs", Null);
        }
        "link_connect" => {
            let code = text(inputs, "link_code");
            let (ip, k, uri_name) = super::remote_controller::parse_pair_code(&code)?;
            let entered = text(inputs, "link_name");
            let name = if !entered.trim().is_empty() {
                entered.trim().to_string()
            } else if let Some(n) = uri_name {
                n
            } else {
                return Err("Enter a name for this desktop".into());
            };
            let peer = obj(vec![("name", s(&name)), ("ip", s(&ip)), ("key", s(&k))]);
            let mut list = hosts(st);
            list.retain(|h| text(h, "ip") != ip);
            list.push(peer.clone());
            put(st, "linked_hosts", Arr(list));
            reset_view(st);
            put(st, "linked_link_message", Null);
            put(st, "link_peer", peer);
            return request(st, "status");
        }
        "link_open_view" => {
            if *get(st, "link_peer") == Null {
                return Err("Select a linked desktop first".into());
            }
            put(st, "dialog", s("link_view"));
        }
        "link_send" | "link_new" | "link_open" | "link_approve" | "link_reject" => {
            return request(st, &action[5..])
        }
        "link_preferences" => {
            for (key, _) in VOICE {
                put(st, &format!("linked_{key}"), Null);
            }
            put(st, "dialog", s("link_settings"));
        }
        "link_settings_save" => return request(st, "settings"),
        "link_remote_open" | "link_remote_exit" | "link_remote_refresh" => {}
        "link_history" | "link_back" => {
            reset_view(st);
            if action == "link_history" {
                put(st, "link_panel", s("history"));
            }
            return request(st, "status");
        }
        "link_review_older" | "link_review_newer" => {
            let offset = get(get(st, "link_info"), &action[5..]).clone();
            put(st, "link_review_offset", offset);
            return request(st, "status");
        }
        "link_older" | "link_newer" => {
            let offset = get(get(st, "link_info"), &action[5..]).clone();
            put(st, "link_offset", offset);
            return request(st, "status");
        }
        _ if action.starts_with("link_read:") => {
            let i = action[10..]
                .parse::<usize>()
                .map_err(|_| "Invalid conversation")?;
            let list = array(get(st, "link_info"), "list");
            let id = text(list.get(i).ok_or("Refresh chat history")?, "id");
            reset_view(st);
            put(st, "link_chat", s(&id));
            return request(st, "status");
        }
        _ if action.starts_with("link_forget_peer:") => {
            let i = action["link_forget_peer:".len()..]
                .parse::<usize>()
                .map_err(|_| "Invalid desktop")?;
            let peer = hosts(st).get(i).cloned().ok_or("Desktop no longer saved")?;
            let mut list = hosts(st);
            list.retain(|p| p != &peer);
            put(st, "linked_hosts", Arr(list));
            if get(st, "link_peer") == &peer {
                put(st, "link_peer", Null);
                put(st, "link_info", Null);
            }
            put(st, "dialog", s("link_home"));
        }
        "link_forget" => {
            reset_view(st);
            put(st, "link_remote", Null);
            put(st, "linked_link_message", Null);
            let mut list = hosts(st);
            list.retain(|p| p != get(st, "link_peer"));
            put(st, "linked_hosts", Arr(list));
            put(st, "link_peer", Null);
            put(st, "link_info", Null);
            put(st, "dialog", s("link_home"));
        }
        "link_pause" | "link_resume" | "link_cancel" | "link_refresh" => {
            return request(
                st,
                if action == "link_refresh" {
                    "status"
                } else {
                    &action[5..]
                },
            )
        }
        _ if action.starts_with("link_peer:") => {
            let i = action[10..]
                .parse::<usize>()
                .map_err(|_| "Invalid desktop")?;
            let peer = hosts(st).get(i).cloned().ok_or("Desktop no longer saved")?;
            reset_view(st);
            put(st, "link_remote", Null);
            put(st, "linked_link_message", Null);
            put(st, "link_peer", peer);
            return request(st, "status");
        }
        _ => return Err("Unknown linked task action".into()),
    }
    Ok(Null)
}

