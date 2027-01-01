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

/// Events the native shell sends without a matching control in the tree.
pub(crate) const REMOTE_CHROME: &[&str] = &[
    "back", "close", "cancel", "send", "new", "navigation", "chat", "history", "workspace",
    "config", "settings", "agent_settings", "chat_models", "chat_agents", "permission_modes",
    "profile_new", "profile_edit", "attachment_remove",
];

/// Inputs a platform adds about the device it runs on. They never travel to
/// the host, so the controlling phone cannot overwrite the host's own facts.
pub(crate) const REMOTE_PLATFORM_INPUTS: &[&str] = &[
    "device",
    "phone_access_granted",
    "gateway_status",
    "release_update_status",
    "link_suggestion",
    "connection_key",
    "root",
    "state",
];

/// Byte bound of one serialized UI chunk before escaping and sealing.
pub(crate) const REMOTE_UI_CHUNK: usize = 48_000;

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
    ) || action.ends_with("_result")
        || action.ends_with("_failure")
        || action.ends_with("_progress")
}

/// Every event a rendered UI tree offers.
pub(crate) fn remote_events(ui: &Json, out: &mut std::collections::BTreeSet<String>) {
    match ui {
        Obj(fields) => {
            for (key, value) in &fields.0 {
                if key == "event" {
                    if let Str(event) = value {
                        out.insert(event.clone());
                    }
                } else {
                    remote_events(value, out);
                }
            }
        }
        Arr(items) => {
            for item in items {
                remote_events(item, out);
            }
        }
        _ => {}
    }
}

/// Whether the host may run an event from a linked device: it must be shown in
/// the host's current UI (or be shell navigation) and be neither a platform
/// callback nor sharing administration.
pub(crate) fn remote_admissible(
    action: &str,
    shown: &std::collections::BTreeSet<String>,
) -> Result<()> {
    if action.is_empty() || action.len() > 256 || action.chars().any(char::is_control) {
        return Err("Invalid remote action".into());
    }
    if remote_host_only(action) {
        return Err("Sharing administration stays on the host computer".into());
    }
    if remote_callback(action) {
        return Err("That event belongs to the host platform".into());
    }
    if !REMOTE_CHROME.contains(&action) && !shown.contains(action) {
        return Err("That control is no longer shown on the desktop. Refresh and try again.".into());
    }
    Ok(())
}

/// The inputs of a forwarded event without platform-owned facts.
pub(crate) fn remote_inputs(inputs: &Json) -> Json {
    let mut out = match inputs {
        Obj(_) => inputs.clone(),
        _ => obj(vec![]),
    };
    if let Obj(fields) = &mut out {
        for key in REMOTE_PLATFORM_INPUTS {
            fields.remove(key);
        }
    }
    out
}

/// Whether this device is showing a linked host's full UI.
pub(crate) fn remote_active(st: &Json) -> bool {
    boolean(st, "link_remote") && get(st, "link_peer") != &Null
}

/// Whether an event belongs to the remote host while full control is open.
pub(crate) fn remote_forwards(st: &Json, action: &str) -> bool {
    if action.starts_with("link_remote_") || remote_callback(action) {
        return false;
    }
    if REMOTE_CHROME.contains(&action) {
        return true;
    }
    let mut shown = std::collections::BTreeSet::new();
    remote_events(get(st, "link_remote_ui"), &mut shown);
    shown.contains(action)
}

/// The UI shown while full control is open: the host's tree with a way back.
pub(crate) fn remote_ui(st: &Json, local: Json) -> Json {
    let name = text(get(st, "link_peer"), "name");
    let note = text(st, "link_remote_note");
    let remote = get(st, "link_remote_ui");
    let exit = button(&format!("Exit remote control · {name}"), "link_remote_exit");
    let refresh = button("Refresh from desktop", "link_remote_refresh");
    if !matches!(remote, Obj(_)) {
        let mut ui = local;
        let status = if note.is_empty() {
            text(st, "link_report")
        } else {
            note
        };
        put(
            &mut ui,
            "modal",
            modal(
                &format!("Remote control · {name}"),
                vec![field_ui("link_remote_state", "Status", &status, "readonly")],
                vec![refresh, exit],
            ),
        );
        return ui;
    }
    let mut ui = remote.clone();
    let mut rows = array(&ui, "rows");
    rows.insert(0, refresh.clone());
    rows.insert(0, exit.clone());
    put(&mut ui, "rows", Arr(rows));
    let mut tabs = array(&ui, "tabs");
    tabs.push(tab("Exit remote", "link_remote_exit", "remote"));
    put(&mut ui, "tabs", Arr(tabs));
    let mut menu = array(&ui, "composer_menu");
    menu.push(obj(vec![
        ("icon", s("remote")),
        ("label", s(&format!("Exit remote control · {name}"))),
        ("event", s("link_remote_exit")),
    ]));
    put(&mut ui, "composer_menu", Arr(menu));
    put(&mut ui, "config_status", s(&format!("Remote · {name}")));
    put(&mut ui, "compact_status", s("Remote"));
    if !note.is_empty() {
        put(&mut ui, "visible_status", s(&note));
        put(&mut ui, "status", s(&note));
    }
    if let Obj(_) = get(&ui, "modal") {
        let mut modal = get(&ui, "modal").clone();
        let mut buttons = array(&modal, "buttons");
        buttons.push(exit);
        put(&mut modal, "buttons", Arr(buttons));
        put(&mut ui, "modal", modal);
    }
    ui
}

fn remote_clear(st: &mut Json) {
    for key in [
        "link_remote_ui",
        "link_remote_job",
        "link_remote_queued",
        "link_remote_note",
        "link_ui_buf",
        "link_ui_rev",
        "link_ui_wait",
    ] {
        put(st, key, Null);
    }
}

/// Send one event, or keep it until the reply in flight arrives so a single
/// request is outstanding at a time.
fn remote_send(st: &mut Json, action: &str, inputs: &Json) -> Result<Json> {
    let job = obj(vec![
        ("action", s(action)),
        ("inputs", remote_inputs(inputs)),
    ]);
    if !text(st, "link_pending").is_empty() {
        put(st, "link_remote_queued", job);
        put(st, "link_remote_note", s("Sending after the current desktop update…"));
        return Ok(Null);
    }
    put(st, "link_remote_job", job);
    request(st, "action")
}

fn remote_fetch(st: &mut Json, wait: bool) -> Result<Json> {
    put(st, "link_ui_wait", Bool(wait));
    request(st, "ui")
}

/// Events while full control is open: local exit and refresh, everything
/// else forwarded to the host.
pub(crate) fn remote_event(st: &mut Json, action: &str, inputs: &Json) -> Result<Json> {
    match action {
        "link_remote_exit" => {
            remote_clear(st);
            put(st, "link_remote", Null);
            put(st, "link_pending", Null);
            put(st, "busy", Bool(false));
            put(st, "dialog", s("link_view"));
            Ok(Null)
        }
        "link_remote_refresh" => {
            put(st, "link_ui_buf", Null);
            put(st, "link_ui_rev", Null);
            if !text(st, "link_pending").is_empty() {
                return Ok(Null);
            }
            remote_fetch(st, false)
        }
        _ => remote_send(st, action, inputs),
    }
}

/// Continue full control after a verified reply.
fn remote_reply(st: &mut Json, info: &Json) -> Result<Json> {
    let note = text(info, "note");
    let command = text(st, "link_command");
    if command == "action" {
        put(st, "link_remote_note", s(&note));
        put(st, "link_remote_job", Null);
        return remote_fetch(st, false);
    }
    if command != "ui" {
        return Ok(Null);
    }
    let rev = text(info, "ui_rev");
    let from = number(info, "ui_from");
    let total = number(info, "ui_total");
    let mut buf = text(st, "link_ui_buf");
    if from == 0 || rev != text(st, "link_ui_rev") || from != buf.len() {
        buf.clear();
        if from != 0 {
            put(st, "link_ui_buf", Null);
            put(st, "link_ui_rev", Null);
            return remote_fetch(st, false);
        }
    }
    buf.push_str(&text(info, "ui_part"));
    put(st, "link_ui_rev", s(&rev));
    if total > buf.len() {
        put(st, "link_ui_buf", s(&buf));
        return remote_fetch(st, false);
    }
    put(st, "link_ui_buf", Null);
    if !buf.is_empty() {
        let tree = crate::parse(&buf)?;
        if !matches!(tree, Obj(_)) {
            return Err("Desktop returned an invalid view".into());
        }
        put(st, "link_remote_ui", tree);
        put(st, "link_ui_rev", s(&rev));
    }
    if !note.is_empty() {
        put(st, "link_remote_note", s(&note));
    }
    let queued = get(st, "link_remote_queued").clone();
    if queued != Null {
        put(st, "link_remote_queued", Null);
        put(st, "link_remote_job", queued);
        return request(st, "action");
    }
    let live = matches!(text(info, "state").as_str(), "Running" | "Paused" | "Pausing" | "Cancelling")
        || boolean(info, "queued");
    if live {
        return remote_fetch(st, true);
    }
    Ok(Null)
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
    if command == "action" {
        let job = get(st, "link_remote_job");
        put(&mut payload, "action", s(&text(job, "action")));
        put(&mut payload, "inputs", remote_inputs(get(job, "inputs")));
        put(&mut payload, "ui_rev", s(&text(st, "link_ui_rev")));
    }
    if command == "ui" {
        put(&mut payload, "ui_rev", s(&text(st, "link_ui_rev")));
        put(
            &mut payload,
            "ui_offset",
            Num(text(st, "link_ui_buf").len().to_string()),
        );
        put(&mut payload, "wait", Bool(boolean(st, "link_ui_wait")));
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
            let remote = remote_active(st);
            put(st, "link_info", info.clone());
            if remote {
                return remote_reply(st, &info);
            }
        }
        Err(e) => {
            let hint = if e.starts_with("HTTP 401") || error.starts_with("HTTP 401") {
                "Link code rejected. Copy a current code from the desktop."
            } else {
                "No verified reply. Check RLLM is open, sharing is on and TCP 38471 is reachable over Tailscale or your LAN. Refresh to check the task."
            };
            put(st, "link_report", s(hint));
            if remote_active(st) {
                put(st, "link_remote_note", s(hint));
            }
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
            put(st, "dialog", s(action));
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
            } else {
                super::remote_api::Scope::parse(scope_raw.trim())
            };
            let areas: Vec<Json> = text(inputs, "link_device_areas")
                .split(',')
                .map(|a| a.trim())
                .filter(|a| !a.is_empty() && super::remote_api::areas().iter().any(|ar| ar.id == *a))
                .map(s)
                .collect();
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
            put(st, "link_device_new", device);
            put(st, "dialog", s("link_device_code"));
            return Ok(obj(vec![("kind", s("link_apply"))]));
        }
        _ if action.starts_with("link_device_edit:") && !cfg!(target_os = "android") => {
            let id = &action["link_device_edit:".len()..];
            put(st, "link_device_edit_id", s(id));
            put(st, "dialog", s("link_device_edit"));
        }
        "link_device_save" if !cfg!(target_os = "android") => {
            let id = text(st, "link_device_edit_id");
            let mut host = get(st, "task_host").clone();
            let mut devices = array(&host, "devices");
            let scope_raw = text(inputs, "link_device_scope");
            let scope = super::remote_api::Scope::parse(scope_raw.trim());
            let areas: Vec<Json> = text(inputs, "link_device_areas")
                .split(',')
                .map(|a| a.trim())
                .filter(|a| !a.is_empty() && super::remote_api::areas().iter().any(|ar| ar.id == *a))
                .map(s)
                .collect();
            let mut found = false;
            for d in &mut devices {
                if text(d, "id") == id {
                    put(d, "scope", s(scope.name()));
                    put(d, "areas", Arr(areas.clone()));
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
            if !matches!(text(st, "dialog").as_str(), "link_devices" | "link_device_code" | "link_device_edit") {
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
        "link_remote_open" => {
            if get(st, "link_peer") == &Null {
                return Err("Choose a linked desktop first".into());
            }
            remote_clear(st);
            put(st, "link_remote", Bool(true));
            put(st, "link_remote_note", s("Loading the desktop view…"));
            return remote_fetch(st, false);
        }
        "link_remote_exit" | "link_remote_refresh" => return remote_event(st, action, inputs),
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
        "link_forget" => {
            reset_view(st);
            remote_clear(st);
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
            remote_clear(st);
            put(st, "link_remote", Null);
            put(st, "linked_link_message", Null);
            put(st, "link_peer", peer);
            return request(st, "status");
        }
        _ => return Err("Unknown linked task action".into()),
    }
    Ok(Null)
}

#[cfg(test)]
mod remote_tests {
    use super::*;
    use std::collections::BTreeSet;

    fn controller() -> Json {
        let key = network::b64(&[7u8; 32]);
        let mut st = obj(vec![]);
        put(
            &mut st,
            "link_peer",
            obj(vec![("name", s("Home PC")), ("ip", s("100.64.0.9")), ("key", s(&key))]),
        );
        put(&mut st, "link_remote", Bool(true));
        st
    }

    #[test]
    fn admission_requires_a_shown_control_and_refuses_host_administration() {
        let mut shown = BTreeSet::new();
        remote_events(
            &obj(vec![
                ("tabs", Arr(vec![button("App settings", "config")])),
                (
                    "modal",
                    modal("Connections", vec![], vec![button("Save", "profile_save"), button("Stop", "link_stop")]),
                ),
            ]),
            &mut shown,
        );
        assert!(shown.contains("profile_save"));
        assert!(remote_admissible("profile_save", &shown).is_ok());
        assert!(remote_admissible("back", &shown).is_ok());
        assert!(remote_admissible("agent_save", &shown).is_err());
        assert!(remote_admissible("link_stop", &shown).is_err());
        assert!(remote_admissible("link_device_revoke:x", &shown).is_err());
        assert!(remote_admissible("network_result", &shown).is_err());
        assert!(remote_admissible("tool_result", &shown).is_err());
        assert!(remote_admissible("__linked", &shown).is_err());
        assert!(remote_admissible("bad\nname", &shown).is_err());
    }

    #[test]
    fn forwarded_inputs_drop_platform_facts() {
        let inputs = obj(vec![
            ("model", s("m")),
            ("device", s("phone")),
            ("connection_key", s("k")),
            ("gateway_status", s("x")),
        ]);
        let out = remote_inputs(&inputs);
        assert_eq!(text(&out, "model"), "m");
        for key in REMOTE_PLATFORM_INPUTS {
            assert_eq!(get(&out, key), &Null);
        }
        assert_eq!(remote_inputs(&Null), obj(vec![]));
    }

    #[test]
    fn open_control_forwards_shown_events_and_keeps_local_callbacks() {
        let mut st = controller();
        put(
            &mut st,
            "link_remote_ui",
            obj(vec![("rows", Arr(vec![button("Agents", "agents")]))]),
        );
        assert!(remote_active(&st));
        assert!(remote_forwards(&st, "agents"));
        assert!(remote_forwards(&st, "back"));
        assert!(!remote_forwards(&st, "network_result"));
        assert!(!remote_forwards(&st, "link_remote_exit"));
        assert!(!remote_forwards(&st, "workspace_files"));
        let shown = remote_ui(&st, obj(vec![]));
        let mut events = BTreeSet::new();
        remote_events(&shown, &mut events);
        assert!(events.contains("link_remote_exit"));
        assert!(events.contains("agents"));
        assert_eq!(text(&shown, "compact_status"), "Remote");
    }

    #[test]
    fn exit_restores_the_local_view() {
        let mut st = controller();
        put(&mut st, "link_remote_ui", obj(vec![]));
        put(&mut st, "link_pending", s("id"));
        put(&mut st, "busy", Bool(true));
        assert_eq!(remote_event(&mut st, "link_remote_exit", &Null).unwrap(), Null);
        assert!(!remote_active(&st));
        assert_eq!(get(&st, "link_remote_ui"), &Null);
        assert!(!boolean(&st, "busy"));
        assert_eq!(text(&st, "dialog"), "link_view");
    }

    #[test]
    fn events_wait_for_the_reply_in_flight() {
        let mut st = controller();
        put(&mut st, "link_pending", s("id"));
        let effect = remote_event(&mut st, "agents", &obj(vec![("device", s("phone"))])).unwrap();
        assert_eq!(effect, Null);
        let queued = get(&st, "link_remote_queued");
        assert_eq!(text(queued, "action"), "agents");
        assert_eq!(get(get(queued, "inputs"), "device"), &Null);
    }

    #[test]
    fn chunked_view_is_reassembled_before_display() {
        let mut st = controller();
        let tree = obj(vec![("title", s("Desktop")), ("rows", Arr(vec![button("Agents", "agents")]))]).string();
        let (first, second) = tree.split_at(tree.len() / 2);
        put(&mut st, "link_command", s("ui"));
        let effect = remote_reply(
            &mut st,
            &obj(vec![
                ("ui_rev", s("r1")),
                ("ui_from", Num("0".into())),
                ("ui_total", Num(tree.len().to_string())),
                ("ui_part", s(first)),
                ("state", s("Idle")),
            ]),
        )
        .unwrap();
        assert_eq!(text(&effect, "kind"), "network");
        assert_eq!(get(&st, "link_remote_ui"), &Null);
        put(&mut st, "link_command", s("ui"));
        put(&mut st, "link_pending", Null);
        let effect = remote_reply(
            &mut st,
            &obj(vec![
                ("ui_rev", s("r1")),
                ("ui_from", Num(first.len().to_string())),
                ("ui_total", Num(tree.len().to_string())),
                ("ui_part", s(second)),
                ("state", s("Idle")),
            ]),
        )
        .unwrap();
        assert_eq!(effect, Null);
        assert_eq!(text(get(&st, "link_remote_ui"), "title"), "Desktop");
        // An unchanged view keeps the displayed tree.
        put(&mut st, "link_command", s("ui"));
        remote_reply(
            &mut st,
            &obj(vec![
                ("ui_rev", s("r1")),
                ("ui_from", Num("0".into())),
                ("ui_total", Num("0".into())),
                ("ui_part", s("")),
                ("state", s("Idle")),
            ]),
        )
        .unwrap();
        assert_eq!(text(get(&st, "link_remote_ui"), "title"), "Desktop");
    }

    #[test]
    fn forwarded_event_is_sealed_for_the_host() {
        let mut st = controller();
        put(&mut st, "link_remote_ui", obj(vec![("rows", Arr(vec![button("Agents", "agents")]))]));
        let effect = remote_event(&mut st, "agents", &obj(vec![("name", s("x"))])).unwrap();
        assert_eq!(text(&effect, "kind"), "network");
        assert_eq!(text(&st, "link_command"), "action");
    }
}

