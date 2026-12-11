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
    if data.len() > 4096 {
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
            let mut fields=vec![field_ui("link_help","Copy a code to your device","Anyone with a code and network access can control the active task. Keep it private.","readonly")];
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
        "link_view" => {
            let name = text(get(st, "link_peer"), "name");
            let info = get(st, "link_info");
            let mut buttons = vec![button("Refresh", "link_refresh")];
            match text(info, "state").as_str() {
                "Running" => buttons.push(button("Pause after step", "link_pause")),
                "Paused" | "Pausing" => buttons.push(button("Resume", "link_resume")),
                _ => {}
            }
            if buttons.len() > 1 {
                buttons.push(button("Cancel task", "link_cancel"));
            }
            buttons.push(button("Forget desktop", "link_forget"));
            modal(
                &name,
                vec![field_ui(
                    "link_report",
                    "Desktop task",
                    &text(st, "link_report"),
                    "readonly",
                )],
                buttons,
            )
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

fn request(st: &mut Json, command: &str) -> Result<Json> {
    let peer = get(st, "link_peer");
    let ip = address(&text(peer, "ip"))?;
    let key = key(&text(peer, "key"))?;
    let id = network::b64(&crate::state_crypto::random_bytes(16)?);
    let rev = text(get(st, "link_info"), "revision");
    let payload = obj(vec![
        ("request", s(&id)),
        ("command", s(command)),
        ("revision", s(&rev)),
    ]);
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
    put(st, "link_pending", s(&id));
    put(st, "link_info", Null);
    put(st, "link_report", s("Contacting desktop…"));
    put(st, "dialog", s("link_view"));
    put(st, "busy", Bool(true));
    Ok(effect)
}

pub(super) fn callback(st: &mut Json, inputs: &Json) {
    let id = text(st, "link_pending");
    if id.is_empty() || text(inputs, "purpose") != format!("task_link:{id}") {
        return;
    }
    put(st, "link_pending", Null);
    put(st, "busy", Bool(false));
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
            put(st, "link_report", s(&text(&info, "report")));
            put(st, "link_info", info);
        }
        Err(e) => {
            let hint = if e.starts_with("HTTP 401") {
                "Link code rejected. Copy a current code from the desktop."
            } else {
                "No verified reply. Check RLLM is open, sharing is on and TCP 38471 is reachable over Tailscale or your LAN. Refresh to check the task."
            };
            put(st, "link_report", s(hint));
        }
    }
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
            put(st, "link_peer", peer);
            return request(st, "status");
        }
        "link_forget" => {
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

    #[test]
    fn link_entry_survives_partial_form_refresh() {
        for (dialog, first, second) in [
            ("link_add", "link_name", "link_code"),
            ("link_share", "tail", "lan_ip"),
        ] {
            let mut st = obj(vec![("dialog", s(dialog))]);
            capture(&mut st, &obj(vec![(first, s("one"))]));
            capture(&mut st, &obj(vec![(second, s("two")), ("data", s("ignored"))]));
            let form = get(&st, "form_inputs");
            assert_eq!(text(form, first), "one");
            assert_eq!(text(form, second), "two");
            assert_eq!(get(form, "data"), &Null);
        }
    }
}
