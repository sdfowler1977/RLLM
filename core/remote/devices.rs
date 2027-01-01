//! Remote control area: device pairing, host sharing, linked desktops, phone storage access, and elevation.
use super::*;

const MAX_ITEMS: usize = 500;
const MAX_TEXT: usize = 64 * 1024;

fn bound_text(value: &str) -> (String, bool) {
    if value.len() <= MAX_TEXT {
        (value.to_string(), false)
    } else {
        let end = value.floor_char_boundary(MAX_TEXT);
        (value[..end].to_string(), true)
    }
}

fn clip_str(value: &str, max: usize) -> String {
    if value.len() <= max {
        value.to_string()
    } else {
        let end = value.floor_char_boundary(max);
        value[..end].to_string()
    }
}

fn paired_device_options(st: &Json) -> Vec<(String, String)> {
    array(get(st, "task_host"), "devices")
        .into_iter()
        .take(MAX_ITEMS)
        .map(|d| {
            let id = text(&d, "id");
            let name = text(&d, "name");
            let scope = Scope::parse(&text(&d, "scope")).name();
            let label = if name.is_empty() {
                format!("{id} ({scope})")
            } else {
                format!("{name} ({scope})")
            };
            (id, label)
        })
        .collect()
}

fn linked_host_options(st: &Json) -> Vec<(String, String)> {
    array(st, "linked_hosts")
        .iter()
        .enumerate()
        .take(MAX_ITEMS)
        .map(|(i, h)| {
            let name = text(h, "name");
            let ip = text(h, "ip");
            let label = if name.is_empty() {
                ip
            } else if ip.is_empty() {
                name
            } else {
                format!("{name} ({ip})")
            };
            (i.to_string(), label)
        })
        .collect()
}

fn peer_command_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("refresh".into(), "Refresh desktop status".into()),
        ("pause".into(), "Pause after current step".into()),
        ("resume".into(), "Resume paused task".into()),
        ("cancel".into(), "Cancel desktop task".into()),
        ("approve".into(), "Approve desktop operation".into()),
        ("reject".into(), "Reject desktop operation".into()),
        ("open".into(), "Continue selected chat on desktop".into()),
        ("history".into(), "List desktop chat history".into()),
        ("back".into(), "Return to active desktop chat".into()),
        ("older".into(), "Older transcript entries".into()),
        ("newer".into(), "Newer transcript entries".into()),
        ("review_older".into(), "Earlier approval details".into()),
        ("review_newer".into(), "Later approval details".into()),
    ]
}

fn phone_access_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("full".into(), "Broad device storage".into()),
        ("limited".into(), "Selected device folder only".into()),
        ("off".into(), "Disabled".into()),
    ]
}

fn plan_share_start(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let tail = param_text(params, "tail");
    let lan = param_text(params, "lan_ip");
    if tail.trim().is_empty() && lan.trim().is_empty() {
        return Err("Enter a Tailscale IPv4 address, a private LAN IPv4 address, or both".into());
    }
    Ok(vec![step(
        "link_start",
        inputs_from(params, &[("tail", "tail"), ("lan_ip", "lan_ip")]),
    )])
}

fn plan_share_stop(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("link_stop")])
}

fn plan_share_retry(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("link_retry")])
}

fn plan_show_codes(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("link_codes")])
}

fn plan_device_add(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![step(
        "link_device_add",
        inputs_from(
            params,
            &[
                ("name", "link_device_name"),
                ("scope", "link_device_scope"),
                ("areas", "link_device_areas"),
            ],
        ),
    )])
}

fn plan_device_edit(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "id");
    Ok(vec![
        bare(&format!("link_device_edit:{id}")),
        step(
            "link_device_save",
            inputs_from(
                params,
                &[
                    ("scope", "link_device_scope"),
                    ("areas", "link_device_areas"),
                ],
            ),
        ),
    ])
}

fn plan_device_revoke(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let id = param_text(params, "id");
    Ok(vec![bare(&format!("link_device_revoke:{id}"))])
}

fn plan_peer_connect(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![step(
        "link_connect",
        inputs_from(params, &[("name", "link_name"), ("code", "link_code")]),
    )])
}

fn plan_peer_select(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let idx = param_text(params, "peer_index");
    Ok(vec![bare(&format!("link_peer:{idx}"))])
}

fn plan_peer_forget(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let idx = param_text(params, "peer_index");
    if !idx.is_empty() {
        let i = idx
            .parse::<usize>()
            .map_err(|_| "Choose a saved desktop".to_string())?;
        let target = array(st, "linked_hosts")
            .get(i)
            .cloned()
            .ok_or("Desktop no longer saved")?;
        if get(st, "link_peer") != &target {
            return Ok(vec![bare(&format!("link_forget_peer:{i}"))]);
        }
    }
    Ok(vec![bare("link_forget")])
}

fn plan_peer_command(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let act = param_text(params, "action");
    Ok(vec![bare(&format!("link_{act}"))])
}

fn plan_peer_send(st: &Json, params: &Json) -> Result<Vec<Step>> {
    if *get(st, "link_peer") == Null {
        return Err("Select a linked desktop first".into());
    }
    let message = param_text(params, "message");
    let action = if boolean(params, "new_task") {
        "link_new"
    } else {
        "link_send"
    };
    let mut steps = Vec::new();
    if !matches!(text(st, "dialog").as_str(), "link_view" | "link_settings") {
        steps.push(bare("link_open_view"));
    }
    steps.push(step(action, obj(vec![("link_message", s(&message))])));
    Ok(steps)
}

fn plan_peer_read_chat(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let idx = number(params, "index");
    Ok(vec![bare(&format!("link_read:{idx}"))])
}

fn plan_peer_voice_settings(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let inputs = obj(vec![
        ("voice_silence_ms", s(&number(params, "silence_ms").to_string())),
        ("voice_threshold", s(&number(params, "threshold").to_string())),
        ("voice_max_seconds", s(&number(params, "max_seconds").to_string())),
    ]);
    Ok(vec![
        bare("link_preferences"),
        step("link_settings_save", inputs),
    ])
}

fn plan_remote_open(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("link_devices")])
}

fn plan_remote_refresh(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("link_refresh")])
}

fn plan_remote_exit(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("link_remote_exit")])
}

fn plan_phone_access(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let action = match param_text(params, "mode").as_str() {
        "full" => "phone_access_full",
        "limited" => "phone_access_limited",
        "off" => "phone_access_off",
        _ => return Err("Choose a supported device storage access mode".into()),
    };
    Ok(vec![bare(action)])
}

fn plan_phone_pairing_start(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("phone_pairing_manual")])
}

fn plan_phone_pairing_settings(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("phone_pairing_settings")])
}

fn plan_phone_pairing_apply(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![step(
        "phone_pairing_apply",
        inputs_from(params, &[("code", "phone_pairing_code")]),
    )])
}

fn plan_device_elevation(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("device_elevation")])
}

static COMMANDS: &[Command] = &[
    Command {
        id: "devices.share_start",
        title: "Start sharing this host",
        scope: Scope::Admin,
        params: &[
            Param {
                key: "tail",
                label: "Tailscale IPv4 address (100.64.0.0/10)",
                kind: Kind::Text,
                required: false,
            },
            Param {
                key: "lan_ip",
                label: "Private LAN IPv4 address",
                kind: Kind::Text,
                required: false,
            },
        ],
        plan: plan_share_start,
        covers: &["link_start"],
    },
    Command {
        id: "devices.share_stop",
        title: "Stop sharing this host",
        scope: Scope::Admin,
        params: &[],
        plan: plan_share_stop,
        covers: &["link_stop"],
    },
    Command {
        id: "devices.share_retry",
        title: "Retry sharing listeners",
        scope: Scope::Admin,
        params: &[],
        plan: plan_share_retry,
        covers: &["link_retry"],
    },
    Command {
        id: "devices.show_codes",
        title: "Display link codes on host screen",
        scope: Scope::Admin,
        params: &[],
        plan: plan_show_codes,
        covers: &["link_codes"],
    },
    Command {
        id: "devices.pair_device",
        title: "Pair new remote device",
        scope: Scope::Admin,
        params: &[
            Param {
                key: "name",
                label: "Device name",
                kind: Kind::Text,
                required: true,
            },
            Param {
                key: "scope",
                label: "Access scope",
                kind: Kind::Text,
                required: false,
            },
            Param {
                key: "areas",
                label: "Allowed areas",
                kind: Kind::Text,
                required: false,
            },
        ],
        plan: plan_device_add,
        covers: &["link_device_add"],
    },
    Command {
        id: "devices.edit_device",
        title: "Edit paired device scope",
        scope: Scope::Admin,
        params: &[
            Param { key: "id", label: "Paired device", kind: Kind::Choice(paired_device_options), required: true },
            Param { key: "scope", label: "Access scope", kind: Kind::Text, required: true },
            Param { key: "areas", label: "Allowed areas", kind: Kind::Text, required: false },
        ],
        plan: plan_device_edit,
        covers: &["link_device_edit:*", "link_device_save"],
    },
    Command {
        id: "devices.revoke_device",
        title: "Revoke paired device",
        scope: Scope::Admin,
        params: &[Param {
            key: "id",
            label: "Paired device",
            kind: Kind::Choice(paired_device_options),
            required: true,
        }],
        plan: plan_device_revoke,
        covers: &["link_device_revoke:*"],
    },
    Command {
        id: "devices.peer_connect",
        title: "Link another desktop",
        scope: Scope::Admin,
        params: &[
            Param {
                key: "name",
                label: "Desktop name",
                kind: Kind::Text,
                required: true,
            },
            Param {
                key: "code",
                label: "Private link code (ip@key)",
                kind: Kind::Secret,
                required: true,
            },
        ],
        plan: plan_peer_connect,
        covers: &["link_connect"],
    },
    Command {
        id: "devices.peer_select",
        title: "Connect to saved desktop",
        scope: Scope::Admin,
        params: &[Param {
            key: "peer_index",
            label: "Saved desktop",
            kind: Kind::Choice(linked_host_options),
            required: true,
        }],
        plan: plan_peer_select,
        covers: &["link_peer:*"],
    },
    Command {
        id: "devices.peer_forget",
        title: "Forget linked desktop",
        scope: Scope::Admin,
        params: &[Param {
            key: "peer_index",
            label: "Saved desktop (optional; defaults to active)",
            kind: Kind::Choice(linked_host_options),
            required: false,
        }],
        plan: plan_peer_forget,
        covers: &["link_forget", "link_peer:*"],
    },
    Command {
        id: "devices.peer_command",
        title: "Control linked desktop",
        scope: Scope::Admin,
        params: &[Param {
            key: "action",
            label: "Desktop action",
            kind: Kind::Choice(peer_command_options),
            required: true,
        }],
        plan: plan_peer_command,
        covers: &["link_*"],
    },
    Command {
        id: "devices.peer_send",
        title: "Send message to linked desktop",
        scope: Scope::Admin,
        params: &[
            Param {
                key: "message",
                label: "Message or instructions",
                kind: Kind::Multiline,
                required: true,
            },
            Param {
                key: "new_task",
                label: "Start a new conversation on desktop",
                kind: Kind::Check,
                required: false,
            },
        ],
        plan: plan_peer_send,
        covers: &["link_send", "link_new"],
    },
    Command {
        id: "devices.peer_read_chat",
        title: "Read linked desktop conversation",
        scope: Scope::Admin,
        params: &[Param {
            key: "index",
            label: "Desktop conversation index",
            kind: Kind::Number(0, 200),
            required: true,
        }],
        plan: plan_peer_read_chat,
        covers: &["link_read:*"],
    },
    Command {
        id: "devices.peer_voice_settings",
        title: "Update linked desktop voice settings",
        scope: Scope::Admin,
        params: &[
            Param {
                key: "silence_ms",
                label: "Pause before sending speech (300–3000 ms)",
                kind: Kind::Number(300, 3000),
                required: true,
            },
            Param {
                key: "threshold",
                label: "Microphone sensitivity threshold (100–5000)",
                kind: Kind::Number(100, 5000),
                required: true,
            },
            Param {
                key: "max_seconds",
                label: "Maximum utterance (5–30 seconds)",
                kind: Kind::Number(5, 30),
                required: true,
            },
        ],
        plan: plan_peer_voice_settings,
        covers: &["link_preferences", "link_settings_save"],
    },
    Command {
        id: "devices.remote_open",
        title: "Open remote desktop session",
        scope: Scope::Admin,
        params: &[],
        plan: plan_remote_open,
        covers: &["link_remote_*"],
    },
    Command {
        id: "devices.remote_refresh",
        title: "Refresh remote desktop session",
        scope: Scope::Admin,
        params: &[],
        plan: plan_remote_refresh,
        covers: &["link_remote_*"],
    },
    Command {
        id: "devices.remote_exit",
        title: "Exit remote desktop session",
        scope: Scope::Admin,
        params: &[],
        plan: plan_remote_exit,
        covers: &["link_remote_*"],
    },
    Command {
        id: "devices.set_phone_access",
        title: "Set device storage access mode",
        scope: Scope::Configure,
        params: &[Param {
            key: "mode",
            label: "Device browsing scope",
            kind: Kind::Choice(phone_access_options),
            required: true,
        }],
        plan: plan_phone_access,
        covers: &["phone_access_full", "phone_access_limited", "phone_access_off"],
    },
    Command {
        id: "devices.phone_pairing_start",
        title: "Start Android wireless pairing",
        scope: Scope::Admin,
        params: &[],
        plan: plan_phone_pairing_start,
        covers: &["phone_pairing_manual"],
    },
    Command {
        id: "devices.phone_pairing_settings",
        title: "Open Android pairing settings",
        scope: Scope::Admin,
        params: &[],
        plan: plan_phone_pairing_settings,
        covers: &["phone_pairing_settings"],
    },
    Command {
        id: "devices.phone_pairing_apply",
        title: "Submit Android pairing code",
        scope: Scope::Admin,
        params: &[Param {
            key: "code",
            label: "Six-digit Android pairing code",
            kind: Kind::Secret,
            required: true,
        }],
        plan: plan_phone_pairing_apply,
        covers: &["phone_pairing_apply"],
    },
    Command {
        id: "devices.request_elevation",
        title: "Request host administrator access",
        scope: Scope::Admin,
        params: &[],
        plan: plan_device_elevation,
        covers: &["device_elevation"],
    },
];

static VIEWS: &[&str] = &[
    "link_home",
    "link_share",
    "link_add",
    "link_devices",
    "phone_access",
    "phone_access_status",
];

static INTERNAL: &[(&str, &str)] = &[
    (
        "link_applied",
        "Host callback emitted after task_host::apply restarts or stops listeners",
    ),
    (
        "phone_pairing_result",
        "Android platform callback reporting the outcome of wireless pairing",
    ),
    (
        "device_elevation_result",
        "Host platform callback reporting the outcome of an administrator elevation request",
    ),
];

fn project(st: &Json) -> Json {
    let host = get(st, "task_host");
    let host_key_set = !text(host, "key").is_empty();
    let all_devices = array(host, "devices");
    let devices: Vec<Json> = all_devices
        .iter()
        .take(MAX_ITEMS)
        .map(|d| {
            let areas: Vec<Json> = array(d, "areas")
                .into_iter()
                .filter_map(|v| v.text().ok().map(s))
                .collect();
            obj(vec![
                ("id", s(&text(d, "id"))),
                ("name", s(&text(d, "name"))),
                ("scope", s(Scope::parse(&text(d, "scope")).name())),
                ("areas", Arr(areas)),
                ("key_set", Bool(!text(d, "key").is_empty())),
            ])
        })
        .collect();
    let all_hosts = array(st, "linked_hosts");
    let linked_hosts: Vec<Json> = all_hosts
        .iter()
        .enumerate()
        .take(MAX_ITEMS)
        .map(|(i, h)| {
            obj(vec![
                ("index", Num(i.to_string())),
                ("name", s(&text(h, "name"))),
                ("ip", s(&text(h, "ip"))),
                ("key_set", Bool(!text(h, "key").is_empty())),
            ])
        })
        .collect();
    let peer = get(st, "link_peer");
    let active_peer = if *peer == Null {
        Null
    } else {
        obj(vec![
            ("name", s(&text(peer, "name"))),
            ("ip", s(&text(peer, "ip"))),
            ("key_set", Bool(!text(peer, "key").is_empty())),
        ])
    };
    let info = get(st, "link_info");
    let link_info = if *info == Null {
        Null
    } else {
        obj(vec![
            ("state", s(&text(info, "state"))),
            ("report", s(&bound_text(&text(info, "report")).0)),
            ("note", s(&bound_text(&text(info, "note")).0)),
            ("title", s(&text(info, "title"))),
            ("session", Bool(boolean(info, "session"))),
            ("queued", Bool(boolean(info, "queued"))),
            ("has_approval", Bool(!text(info, "approval").is_empty())),
        ])
    };
    let new_dev = get(st, "link_device_new");
    let phone_mode = text(st, "phone_access_mode");
    obj(vec![
        ("sharing_active", Bool(host_key_set)),
        ("host_key_set", Bool(host_key_set)),
        ("tail", s(&text(host, "tail"))),
        ("lan_ip", s(&text(host, "lan_ip"))),
        ("link_status", s(&bound_text(&text(st, "link_status")).0)),
        ("link_suggestion", s(&text(st, "link_suggestion"))),
        ("devices", Arr(devices)),
        ("devices_total", Num(all_devices.len().to_string())),
        ("new_device_pending", Bool(*new_dev != Null)),
        ("new_device_name", s(&text(new_dev, "name"))),
        ("new_device_key_set", Bool(!text(new_dev, "key").is_empty())),
        ("linked_hosts", Arr(linked_hosts)),
        ("linked_hosts_total", Num(all_hosts.len().to_string())),
        ("active_peer", active_peer),
        (
            "link_remote_active",
            Bool(boolean(st, "link_remote") || boolean(get(st, "rc"), "active")),
        ),
        ("link_report", s(&bound_text(&text(st, "link_report")).0)),
        ("link_remote_note", s(&bound_text(&text(st, "link_remote_note")).0)),
        ("link_info", link_info),
        (
            "phone_access_mode",
            s(if phone_mode.is_empty() { "shared" } else { &phone_mode }),
        ),
        ("phone_access_granted", Bool(boolean(st, "phone_access_granted"))),
        ("phone_access_requested", Bool(boolean(st, "phone_access_requested"))),
        ("phone_storage_allowed", Bool(workspace::allowed(st, "phone"))),
        ("phone_uri", s(&text(st, "phone_uri"))),
        ("phone_pairing_active", Bool(*get(st, "phone_pairing") != Null)),
        (
            "phone_pairing_code_set",
            Bool(!text(st, "phone_pairing_code").is_empty()),
        ),
        ("process_access", s(&crate::host_fs::process_access())),
        ("notice", s(&text(st, "notice"))),
        ("notice_error", Bool(boolean(st, "notice_error"))),
    ])
}

fn screen(sc: &Screen) -> Json {
    let p = page(sc.view);
    let rec = record(sc.view);
    match p.as_str() {
        "device" => {
            let dev = array(sc.data, "devices")
                .into_iter()
                .find(|d| text(d, "id") == rec)
                .unwrap_or(Null);
            let id = text(&dev, "id");
            let name = text(&dev, "name");
            let areas_list = array(&dev, "areas")
                .into_iter()
                .filter_map(|v| v.text().ok().map(str::to_string))
                .collect::<Vec<_>>();
            let areas_text = if areas_list.is_empty() {
                "All areas allowed by scope".to_string()
            } else {
                areas_list.join(", ")
            };
            let details = vec![
                ("Name", name.clone()),
                ("ID", id.clone()),
                ("Scope", text(&dev, "scope")),
                ("Areas", areas_text),
                (
                    "Device key",
                    if boolean(&dev, "key_set") { "Configured".into() } else { "Not set".into() },
                ),
            ];
            let mut actions = Vec::new();
            if !id.is_empty() {
                let scope = text(&dev, "scope");
                let areas = areas_list.join(",");
                actions.push(form_button("Edit device scope", "devices.edit_device", &[("id", &id), ("scope", &scope), ("areas", &areas)]));
                actions.push(call("Revoke device", "devices.revoke_device", &[("id", &id)]));
            }
            card(if name.is_empty() { "Paired device" } else { &name }, &details, actions)
        }
        "peer" => {
            let peer = array(sc.data, "linked_hosts")
                .into_iter()
                .find(|h| number(h, "index").to_string() == rec)
                .unwrap_or(Null);
            let name = text(&peer, "name");
            let details = vec![
                ("Name", name.clone()),
                ("Address", text(&peer, "ip")),
                (
                    "Link key",
                    if boolean(&peer, "key_set") { "Configured".into() } else { "Not set".into() },
                ),
                ("Status", text(sc.data, "link_report")),
            ];
            let mut actions = Vec::new();
            if !rec.is_empty() {
                actions.push(call("Connect / refresh", "devices.peer_select", &[("peer_index", &rec)]));
                actions.push(form_button("Send message", "devices.peer_send", &[]));
                actions.push(form_button("Control linked desktop", "devices.peer_command", &[]));
                actions.push(form_button("Read desktop conversation", "devices.peer_read_chat", &[]));
                actions.push(form_button("Desktop voice settings", "devices.peer_voice_settings", &[]));
                actions.push(call("Open remote session", "devices.remote_open", &[]));
                actions.push(call("Forget desktop", "devices.peer_forget", &[("peer_index", &rec)]));
            }
            card(if name.is_empty() { "Linked desktop" } else { &name }, &details, actions)
        }
        "phone_access" => {
            let mode = text(sc.data, "phone_access_mode");
            let details = vec![
                ("Browsing scope", mode),
                (
                    "Workspace storage allowed",
                    if boolean(sc.data, "phone_storage_allowed") { "Yes".into() } else { "No".into() },
                ),
                (
                    "Broad file permission",
                    if boolean(sc.data, "phone_access_granted") { "Granted".into() } else { "Not granted".into() },
                ),
                ("Selected folder", text(sc.data, "phone_uri")),
                ("Process privilege", text(sc.data, "process_access")),
            ];
            let actions = vec![
                call("Broad device storage", "devices.set_phone_access", &[("mode", "full")]),
                call("Selected folder only", "devices.set_phone_access", &[("mode", "limited")]),
                call("Disable device tools", "devices.set_phone_access", &[("mode", "off")]),
                call("Request administrator access", "devices.request_elevation", &[]),
                call("Start Android pairing", "devices.phone_pairing_start", &[]),
                call("Open Android pairing settings", "devices.phone_pairing_settings", &[]),
                form_button("Enter Android pairing code", "devices.phone_pairing_apply", &[]),
            ];
            card("Device storage & pairing", &details, actions)
        }
        _ => {
            let sharing = boolean(sc.data, "sharing_active");
            let mut rows = Vec::new();
            if sharing {
                rows.push(form_button("Pair new device", "devices.pair_device", &[]));
                rows.push(call("Display link codes on host", "devices.show_codes", &[]));
                rows.push(call("Retry listeners", "devices.share_retry", &[]));
                rows.push(call("Stop sharing", "devices.share_stop", &[]));
            } else {
                let suggestion = text(sc.data, "link_suggestion");
                rows.push(form_button(
                    "Start sharing this host",
                    "devices.share_start",
                    &[("tail", &suggestion)],
                ));
            }
            for dev in array(sc.data, "devices") {
                let id = text(&dev, "id");
                let label = format!("{} · {}", text(&dev, "name"), text(&dev, "scope"));
                rows.push(view(&label, "devices", "device", &id));
            }
            rows.push(form_button("Link another desktop", "devices.peer_connect", &[]));
            for h in array(sc.data, "linked_hosts") {
                let idx = number(&h, "index").to_string();
                let label = format!("Desktop: {} ({})", text(&h, "name"), text(&h, "ip"));
                rows.push(view(&label, "devices", "peer", &idx));
            }
            if boolean(sc.data, "link_remote_active") {
                rows.push(call("Refresh remote session", "devices.remote_refresh", &[]));
                rows.push(call("Exit remote session", "devices.remote_exit", &[]));
            }
            rows.push(view("Device storage & pairing", "devices", "phone_access", ""));
            let status = text(sc.data, "link_status");
            let title = if status.is_empty() {
                "Devices".to_string()
            } else {
                format!("Devices · {}", clip_str(&status, 40))
            };
            pills(&title, rows)
        }
    }
}

pub(super) static AREA: Area = Area {
    id: "devices",
    title: "Devices",
    commands: COMMANDS,
    views: VIEWS,
    internal: INTERNAL,
    project,
    screen,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn test_link_key() -> String {
        network::b64(&[0x5Au8; 32])
    }

    #[test]
    fn sharing_and_paired_devices_lifecycle_works() {
        let mut st = super::super::coverage_tests::fresh_state();

        let (_, effects) = invoke_locally(
            &mut st,
            "devices.share_start",
            &obj(vec![("lan_ip", s("192.168.1.40"))]),
        )
        .unwrap();
        assert_eq!(text(&effects[0], "kind"), "link_apply");
        assert!(!text(get(&st, "task_host"), "key").is_empty());

        let (_, effects) = invoke_locally(&mut st, "devices.share_retry", &obj(vec![])).unwrap();
        assert_eq!(text(&effects[0], "kind"), "link_apply");

        invoke_locally(&mut st, "devices.show_codes", &obj(vec![])).unwrap();
        assert_eq!(text(&st, "dialog"), "link_codes");

        let (_, effects) = invoke_locally(
            &mut st,
            "devices.pair_device",
            &obj(vec![("name", s("Pixel Phone"))]),
        )
        .unwrap();
        assert_eq!(text(&effects[0], "kind"), "link_apply");
        let paired = array(get(&st, "task_host"), "devices");
        assert_eq!(paired.len(), 1);
        let dev_id = text(&paired[0], "id");

        let (_, effects) = invoke_locally(
            &mut st,
            "devices.revoke_device",
            &obj(vec![("id", s(&dev_id))]),
        )
        .unwrap();
        assert_eq!(text(&effects[0], "kind"), "link_apply");
        assert!(array(get(&st, "task_host"), "devices").is_empty());

        let (_, effects) = invoke_locally(&mut st, "devices.share_stop", &obj(vec![])).unwrap();
        assert_eq!(text(&effects[0], "kind"), "link_apply");
        assert_eq!(get(&st, "task_host"), &Null);
    }

    #[test]
    fn peer_connection_commands_and_remote_session_work() {
        let mut st = super::super::coverage_tests::fresh_state();
        let code = format!("100.64.0.10@{}", test_link_key());

        let (_, effects) = invoke_locally(
            &mut st,
            "devices.peer_connect",
            &obj(vec![("name", s("Workstation")), ("code", s(&code))]),
        )
        .unwrap();
        assert_eq!(text(&effects[0], "kind"), "network");
        assert_eq!(array(&st, "linked_hosts").len(), 1);

        // Clear busy so follow-up peer commands can run locally.
        put(&mut st, "busy", Bool(false));
        put(&mut st, "link_pending", Null);

        let (_, effects) = invoke_locally(
            &mut st,
            "devices.peer_select",
            &obj(vec![("peer_index", s("0"))]),
        )
        .unwrap();
        assert_eq!(text(&effects[0], "kind"), "network");

        put(&mut st, "busy", Bool(false));
        put(&mut st, "link_pending", Null);
        let (_, effects) = invoke_locally(
            &mut st,
            "devices.peer_command",
            &obj(vec![("action", s("refresh"))]),
        )
        .unwrap();
        assert_eq!(text(&effects[0], "kind"), "network");

        put(&mut st, "busy", Bool(false));
        put(&mut st, "link_pending", Null);
        put(&mut st, "dialog", s("link_view"));
        let (_, effects) = invoke_locally(
            &mut st,
            "devices.peer_send",
            &obj(vec![("message", s("Continue build")), ("new_task", Bool(false))]),
        )
        .unwrap();
        assert_eq!(text(&effects[0], "kind"), "network");

        put(&mut st, "busy", Bool(false));
        put(&mut st, "link_pending", Null);
        put(
            &mut st,
            "link_info",
            obj(vec![("list", Arr(vec![obj(vec![("id", s("c1")), ("title", s("Chat 1"))])]))]),
        );
        let (_, effects) = invoke_locally(
            &mut st,
            "devices.peer_read_chat",
            &obj(vec![("index", Num("0".into()))]),
        )
        .unwrap();
        assert_eq!(text(&effects[0], "kind"), "network");

        put(&mut st, "busy", Bool(false));
        put(&mut st, "link_pending", Null);
        let (_, effects) = invoke_locally(
            &mut st,
            "devices.peer_voice_settings",
            &obj(vec![
                ("silence_ms", Num("800".into())),
                ("threshold", Num("500".into())),
                ("max_seconds", Num("20".into())),
            ]),
        )
        .unwrap();
        assert_eq!(text(&effects[1], "kind"), "network");

        put(&mut st, "busy", Bool(false));
        put(&mut st, "link_pending", Null);
        let _ = invoke_locally(&mut st, "devices.remote_open", &obj(vec![])).unwrap();
        assert!(!boolean(get(&st, "rc"), "active"), "devices.remote_open must not brick host dispatcher");

        put(&mut st, "busy", Bool(false));
        put(&mut st, "link_pending", Null);
        let _ = invoke_locally(&mut st, "devices.remote_refresh", &obj(vec![])).unwrap();

        put(&mut st, "busy", Bool(false));
        put(&mut st, "link_pending", Null);
        invoke_locally(&mut st, "devices.remote_exit", &obj(vec![])).unwrap();
        assert!(!boolean(get(&st, "rc"), "active"));

        invoke_locally(&mut st, "devices.peer_forget", &obj(vec![])).unwrap();
        assert!(array(&st, "linked_hosts").is_empty());
    }

    #[test]
    fn phone_access_elevation_and_pairing_commands_work() {
        let mut st = super::super::coverage_tests::fresh_state();

        let (_, effects) = invoke_locally(
            &mut st,
            "devices.set_phone_access",
            &obj(vec![("mode", s("full"))]),
        )
        .unwrap();
        assert_eq!(text(&effects[0], "kind"), "phone_access_request");
        assert_eq!(text(&st, "phone_access_mode"), "shared");

        invoke_locally(
            &mut st,
            "devices.set_phone_access",
            &obj(vec![("mode", s("limited"))]),
        )
        .unwrap();
        assert_eq!(text(&st, "phone_access_mode"), "limited");

        invoke_locally(
            &mut st,
            "devices.set_phone_access",
            &obj(vec![("mode", s("off"))]),
        )
        .unwrap();
        assert_eq!(text(&st, "phone_access_mode"), "off");

        let (_, effects) = invoke_locally(&mut st, "devices.request_elevation", &obj(vec![])).unwrap();
        assert_eq!(text(&effects[0], "kind"), "device_elevation");

        // On non-Android hosts, phone pairing actions report core platform/state errors cleanly.
        let (r1, _) = invoke_locally(&mut st, "devices.phone_pairing_start", &obj(vec![])).unwrap();
        assert!(boolean(&r1, "error"));
        let (r2, _) = invoke_locally(&mut st, "devices.phone_pairing_settings", &obj(vec![])).unwrap();
        assert!(boolean(&r2, "error"));
        let (r3, _) = invoke_locally(
            &mut st,
            "devices.phone_pairing_apply",
            &obj(vec![("code", s("123456"))]),
        )
        .unwrap();
        assert!(boolean(&r3, "error"));
    }

    #[test]
    fn admin_scope_enforcement_and_zero_secret_leakage_hold() {
        let mut st = super::super::coverage_tests::fresh_state();
        let secret_host = "SECRET-HOST-KEY-XYZ";
        let secret_dev = "SECRET-DEV-KEY-XYZ";
        let secret_peer = "SECRET-PEER-KEY-XYZ";
        let secret_pair = "SECRET-PAIR-987654";
        put(
            &mut st,
            "task_host",
            obj(vec![
                ("key", s(secret_host)),
                ("tail", s("100.64.0.5")),
                (
                    "devices",
                    Arr(vec![obj(vec![
                        ("id", s("dev1")),
                        ("name", s("Tablet")),
                        ("scope", s("operate")),
                        ("areas", Arr(vec![s("chats"), s("turns")])),
                        ("key", s(secret_dev)),
                    ])]),
                ),
            ]),
        );
        put(
            &mut st,
            "linked_hosts",
            Arr(vec![obj(vec![
                ("name", s("Lab")),
                ("ip", s("10.0.0.9")),
                ("key", s(secret_peer)),
            ])]),
        );
        put(&mut st, "phone_pairing_code", s(secret_pair));

        // Lower scope is rejected for Admin commands.
        let err = invoke(
            &mut st,
            Scope::Configure,
            "devices.share_stop",
            &obj(vec![]),
            &mut |_, _, _| Ok(Null),
        )
        .unwrap_err();
        assert!(err.contains("admin"));

        let snap = project(&st);
        let serialized = snap.string();
        for secret in [secret_host, secret_dev, secret_peer, secret_pair] {
            assert!(!serialized.contains(secret), "leaked secret {secret}");
        }
        assert!(boolean(&snap, "host_key_set"));
        assert!(boolean(&snap, "phone_pairing_code_set"));
        let devs = array(&snap, "devices");
        assert_eq!(devs.len(), 1);
        assert_eq!(text(&devs[0], "id"), "dev1");
        assert_eq!(text(&devs[0], "name"), "Tablet");
        assert_eq!(text(&devs[0], "scope"), "operate");
        assert_eq!(array(&devs[0], "areas").len(), 2);
        assert!(boolean(&devs[0], "key_set"));
    }
}
