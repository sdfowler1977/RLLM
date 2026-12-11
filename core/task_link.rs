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
            let mut fields=vec![field_ui("link_help","Copy a code to your device","A linked device can read chats, send instructions, approve actions and change voice preferences. Keep codes private.","readonly")];
            for (field, label) in [("tail", "Tailscale code"), ("lan_ip", "LAN code")] {
                let ip = text(host, field);
                if !ip.is_empty() {
                    fields.push(field_ui(
                        field,
                        label,
                        &format!("{ip}@{}", text(host, "key")),
                        "text",
                    ));
                }
            }
            modal(
                "Link codes",
                fields,
                vec![button("Hide codes", "link_share")],
            )
        }
        "link_add" => modal(
            "Link a desktop",
            vec![
                field_ui("link_name", "Name (for example, Home PC)", "", "text"),
                field_ui(
                    "link_code",
                    "Paste the private code from Share this desktop",
                    "",
                    "secret",
                ),
            ],
            vec![button("Connect", "link_connect")],
        ),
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
            put(st, "link_info", info);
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
        "link_applied" => {
            put(st, "dialog", s("link_share"));
            put(st, "form_dialog", Null);
            put(st, "form_inputs", Null);
        }
        "link_connect" => {
            let code = text(inputs, "link_code");
            let (ip, k) = code
                .trim()
                .split_once('@')
                .ok_or("Paste the full desktop link code")?;
            let ip = address(ip)?.to_string();
            key(k)?;
            let name = text(inputs, "link_name");
            let name = name.trim();
            if name.is_empty() {
                return Err("Enter a name for this desktop".into());
            }
            let peer = obj(vec![("name", s(name)), ("ip", s(&ip)), ("key", s(k))]);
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
            put(st, "linked_link_message", Null);
            put(st, "link_peer", peer);
            return request(st, "status");
        }
        _ => return Err("Unknown linked task action".into()),
    }
    Ok(Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linked_state() -> Json {
        let peer = obj(vec![("ip", s("192.168.1.2")), ("key", s(&network::b64(&[7; 32])))]);
        obj(vec![("link_peer", peer)])
    }

    #[test]
    fn retry_status_once_and_ignore_late_callbacks() {
        let mut st = linked_state();
        let first = request(&mut st, "status").unwrap();
        let retry = callback(&mut st, &first, true).unwrap();
        assert_ne!(text(&first, "purpose"), text(&retry, "purpose"));
        assert_eq!(number(&retry, "timeout_ms"), 20000);
        assert_eq!(callback(&mut st, &first, true).unwrap(), Null);
        assert!(boolean(&st, "busy"));
        assert_eq!(callback(&mut st, &retry, true).unwrap(), Null);
        assert!(!boolean(&st, "busy"));
        assert!(text(&st, "link_report").starts_with("No verified reply"));
    }

    #[test]
    fn retry_empty_close_on_desktop_and_android() {
        for failed in [false, true] {
            let mut st = linked_state();
            let mut closed = request(&mut st, "status").unwrap();
            if failed {
                put(&mut closed, "error", s("HTTP response framing is incomplete"));
            } else {
                put(&mut closed, "data", s(""));
            }
            let retry = callback(&mut st, &closed, failed).unwrap();
            assert_eq!(text(&retry, "kind"), "network");
            assert!(boolean(&st, "busy"));
        }
    }

    #[test]
    fn no_retry_after_mutations_rejection_or_unverified_data() {
        let mut st = linked_state();
        put(&mut st, "linked_link_message", s("hello"));
        for command in ["send", "new", "approve", "reject", "pause", "resume", "cancel"] {
            let failed = request(&mut st, command).unwrap();
            assert_eq!(callback(&mut st, &failed, true).unwrap(), Null);
        }
        let mut denied = request(&mut st, "status").unwrap();
        put(&mut denied, "error", s("HTTP 401: Unauthorized"));
        assert_eq!(callback(&mut st, &denied, true).unwrap(), Null);
        assert!(text(&st, "link_report").starts_with("Link code rejected"));
        let mut invalid = request(&mut st, "status").unwrap();
        put(&mut invalid, "data", s(&network::b64(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")));
        assert_eq!(callback(&mut st, &invalid, false).unwrap(), Null);
        assert!(!boolean(&st, "busy"));
    }

    #[test]
    fn link_entry_survives_partial_form_refresh() {
        for (dialog, first, second) in [
            ("link_add", "link_name", "link_code"),
            ("link_share", "tail", "lan_ip"),
        ] {
            let mut st = obj(vec![("dialog", s(dialog))]);
            capture(&mut st, &obj(vec![(first, s("one"))]));
            capture(
                &mut st,
                &obj(vec![(second, s("two")), ("data", s("ignored"))]),
            );
            let form = get(&st, "form_inputs");
            assert_eq!(text(form, first), "one");
            assert_eq!(text(form, second), "two");
            assert_eq!(get(form, "data"), &Null);
        }
    }
}
