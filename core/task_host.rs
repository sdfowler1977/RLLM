use super::*;
use application::task_link as link;
#[path = "linked_session.rs"]
pub(crate) mod session;
use std::sync::atomic::Ordering;
use std::sync::Mutex;

static TAIL: ServiceSlot = Mutex::new(None);
static LAN: ServiceSlot = Mutex::new(None);
static ACTIVE: Mutex<Option<Running>> = Mutex::new(None);

pub(super) fn suggest() -> String {
    let ip = std::net::UdpSocket::bind("0.0.0.0:0")
        .ok()
        .and_then(|s| {
            s.connect("100.100.100.100:53").ok()?;
            Some(s.local_addr().ok()?.ip().to_string())
        })
        .unwrap_or_default();
    if link::address(&ip).is_ok_and(|addr| !addr.is_private()) {
        ip
    } else {
        String::new()
    }
}

pub(super) fn stop() {
    stop_service(&TAIL);
    stop_service(&LAN);
    session::reset();
}

pub(super) fn apply(state: &mut Json) {
    let keep_ids: Vec<String> = match get(get(state, "task_host"), "devices") {
        Arr(list) => list.iter().map(|d| text(d, "id")).filter(|id| !id.is_empty()).collect(),
        _ => Vec::new(),
    };
    stop_service(&TAIL);
    stop_service(&LAN);
    let host = get(state, "task_host");
    let mut report = Vec::new();
    let mut listening = false;
    if link::key(&text(host, "key")).is_ok() {
        let devices = match get(host, "devices") {
            Arr(list) => list.clone(),
            _ => Vec::new(),
        };
        for (name, slot) in [("tail", &TAIL), ("lan_ip", &LAN)] {
            let ip = text(host, name);
            if ip.is_empty() {
                continue;
            }
            let config = obj(vec![
                ("listen", s(&ip)),
                ("port", Num(link::PORT.to_string())),
                ("key", get(host, "key").clone()),
                ("devices", Arr(devices.clone())),
            ]);
            let status = start_service(&config, slot);
            listening |= status.starts_with("Listening on ");
            report.push(status);
        }
    }
    if listening {
        let devices = match get(get(state, "task_host"), "devices") {
            Arr(list) => list.clone(),
            _ => Vec::new(),
        };
        session::refresh_device_peers(&devices);
        session::retain_devices(&keep_ids);
    } else {
        session::reset();
    }
    if !listening && get(state, "task_host") != &Null {
        report.push("No active address. Check your network and retry.".into());
    }
    put(state, "link_status", s(&report.join("\n")));
}

struct Running {
    revision: String,
    started: std::time::Instant,
    phase: &'static str,
    steps: usize,
    paused: bool,
    waiting: bool,
    cancelling: bool,
}

#[derive(Default)]
pub(super) struct Task(bool);

impl Drop for Task {
    fn drop(&mut self) {
        if self.0 {
            let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
            if active.as_ref().is_some_and(|r| r.cancelling) {
                set_cancel_flag(false);
            }
            *active = None;
        }
    }
}

impl Task {
    pub(super) fn step(&mut self, state: &Json, effect: &Json) -> bool {
        let kind = text(effect, "kind");
        let model = text(effect, "purpose") == "model";
        if !self.0 {
            if get(state, "task_host") == &Null
                || !(model
                    || matches!(kind.as_str(), "tool" | "parallel" | "ondevice")
                    || boolean(state, "agent_running"))
            {
                return true;
            }
            let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
            if active.is_some() {
                return true;
            }
            let Ok(id) = crate::state_crypto::random_bytes(16) else {
                return true;
            };
            *active = Some(Running {
                revision: network::b64(&id),
                started: std::time::Instant::now(),
                phase: "Starting",
                steps: 0,
                paused: false,
                waiting: false,
                cancelling: false,
            });
            self.0 = true;
        }
        if !self.ready() {
            return false;
        }
        let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = active.as_mut() {
            r.steps += 1;
            r.phase = match kind.as_str() {
                "tool" => "Tool",
                "parallel" => "Parallel work",
                "network" if model => "Model response",
                "network" => "Network",
                "ondevice" => "Local model",
                _ => "Processing",
            };
        }
        true
    }

    pub(super) fn ready(&self) -> bool {
        while self.0 {
            let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
            let Some(r) = active.as_mut() else {
                break;
            };
            if r.cancelling || CANCEL.load(Ordering::Relaxed) {
                return false;
            }
            r.waiting = r.paused;
            if !r.waiting {
                break;
            }
            drop(active);
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        true
    }
}

fn answer(request: &Json, peer: &session::Peer, device_key: &[u8; 32]) -> Result<Json> {
    let id = field(request, "request")?;
    let command = field(request, "command")?;
    let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(r) = active.as_mut() else {
        return session::respond(
            request,
            obj(vec![
                ("response", s(id)),
                ("state", s("Idle")),
                ("report", s("Connected · No task running")),
            ]),
            None,
            peer,
            device_key,
        );
    };
    let mut prefix = "";
    if matches!(command, "pause" | "resume" | "cancel") {
        if peer.scope < application::remote_api::Scope::Operate {
            prefix = "This device does not have operate access.\n";
        } else if field(request, "revision")? != r.revision || r.cancelling {
            prefix = "Task changed. Command skipped.\n";
        } else {
            let next = network::b64(&crate::state_crypto::random_bytes(16)?);
            match command {
                "pause" => r.paused = true,
                "resume" => r.paused = false,
                "cancel" => {
                    r.cancelling = true;
                    set_cancel_flag(true);
                }
                _ => return Err("Unknown task command".into()),
            }
            r.revision = next;
        }
    }
    let state = if r.cancelling {
        "Cancelling"
    } else if r.paused {
        if r.waiting {
            "Paused"
        } else {
            "Pausing"
        }
    } else {
        "Running"
    };
    let report = format!(
        "{prefix}{state} · {} · Step {} · {}s",
        r.phase,
        r.steps,
        r.started.elapsed().as_secs()
    );
    session::respond(
        request,
        obj(vec![
            ("response", s(id)),
            ("state", s(state)),
            ("report", s(&report)),
            ("revision", s(&r.revision)),
        ]),
        Some(r),
        peer,
        device_key,
    )
}

fn peer_from_device(device: &Json) -> session::Peer {
    let areas = match get(device, "areas") {
        Arr(list) => list.iter().filter_map(|v| v.text().ok().map(|t| t.to_string())).collect(),
        _ => Vec::new(),
    };
    session::Peer {
        device: text(device, "id"),
        name: text(device, "name"),
        scope: application::remote_api::Scope::parse(&text(device, "scope")),
        areas,
    }
}

pub(super) fn exchange(stream: &mut TcpStream, config: &Json, header: &str) -> Result<()> {
    let mut body = Vec::new();
    let size = gateway::size(&obj(vec![("header", s(header))]))?;
    let Num(size) = size else {
        return Err("Missing size".into());
    };
    let count = size.parse::<usize>().map_err(|_| "Invalid length")?;
    let response = if header.lines().next() != Some(&format!("POST {} HTTP/1.1", link::PATH))
        || !(1..=196608).contains(&count)
    {
        gateway::reply(400, Null)
    } else {
        body.resize(count, 0);
        stream
            .read_exact(&mut body)
            .map_err(|_| "Incomplete task request")?;
        let packet = std::str::from_utf8(&body).map_err(|_| "Invalid packet")?;
        // 1. Try ephemeral negotiated session keys first (enforces expiry and monotonic seq).
        let opened: Result<(Json, session::Peer, [u8; 32])> = if let Some(res) = session::open_session(packet) {
            res
        } else {
            // 2. Otherwise match against the shared code or any paired device's long-term key.
            let mut entries: Vec<([u8; 32], session::Peer)> =
                vec![(link::key(field(config, "key")?)?, session::Peer::shared())];
            if let Arr(devices) = get(config, "devices") {
                for device in devices {
                    let key_text = match device {
                        Str(t) => Some(t.as_str()),
                        Obj(_) => get(device, "key").text().ok(),
                        _ => None,
                    };
                    if let Some(Ok(k)) = key_text.map(link::key) {
                        let peer = if matches!(device, Obj(_)) {
                            peer_from_device(device)
                        } else {
                            session::Peer::shared()
                        };
                        entries.push((k, peer));
                    }
                }
            }
            entries
                .into_iter()
                .find_map(|(k, p)| link::open(packet, &k).ok().map(|r| (r, p, k)))
                .ok_or_else(|| "Unknown link key".to_string())
        };
        match opened {
            Ok((r, peer, reply_key)) => {
                let processed = (|| -> Result<Json> {
                    if text(&r, "command") == "rc" && text(&r, "op") == "snapshot" && boolean(&r, "wait") {
                        let want = text(&r, "snapshot_rev");
                        if !want.is_empty() {
                            for _ in 0..30 {
                                if session::snapshot_revision() != want {
                                    break;
                                }
                                std::thread::sleep(std::time::Duration::from_millis(50));
                            }
                        }
                    }
                    if text(&r, "command") == "rc" && text(&r, "op") == "result" && boolean(&r, "wait") {
                        let req_id = text(&r, "request");
                        for _ in 0..30 {
                            if session::result_ready(&req_id).is_some() {
                                break;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(40));
                        }
                    }
                    let mut info = answer(&r, &peer, &reply_key)?;
                    if text(&r, "command") == "rc"
                        && text(&r, "op") == "invoke"
                        && boolean(&info, "accepted")
                        && boolean(&info, "queued")
                    {
                        let req_id = text(&r, "request");
                        for _ in 0..30 {
                            std::thread::sleep(std::time::Duration::from_millis(40));
                            if let Some(res) = session::result_ready(&req_id) {
                                put(&mut info, "result", res);
                                put(&mut info, "queued", Bool(false));
                                put(&mut info, "snapshot_rev", s(&session::snapshot_revision()));
                                break;
                            }
                        }
                    } else if text(&r, "command") != "rc"
                        && boolean(&info, "accepted")
                        && boolean(&info, "queued")
                    {
                        for _ in 0..15 {
                            std::thread::sleep(std::time::Duration::from_millis(40));
                            if session::delivered(&text(&info, "revision")) {
                                let mut update = answer(
                                    &obj(vec![
                                        ("request", get(&r, "request").clone()),
                                        ("session", Bool(true)),
                                        ("command", s("status")),
                                    ]),
                                    &peer,
                                    &reply_key,
                                )?;
                                put(&mut update, "accepted", Bool(true));
                                return Ok(update);
                            }
                        }
                    }
                    Ok(info)
                })();
                match processed {
                    Ok(info) => gateway::reply(200, s(&link::seal(&info, &reply_key)?)),
                    Err(_) => gateway::reply(401, Null),
                }
            }
            Err(_) => gateway::reply(401, Null),
        }
    };
    write_gateway_http(stream, &response)
}

#[cfg(test)]
mod e2e_tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    fn post_sealed(addr: std::net::SocketAddr, key: &[u8; 32], payload: &Json) -> Result<(u16, Option<Json>)> {
        let body = link::seal(payload, key)?;
        let mut stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            link::PATH,
            body.len(),
            body
        );
        stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
        let text_resp = String::from_utf8_lossy(&raw);
        let status: u16 = text_resp
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        if status != 200 {
            return Ok((status, None));
        }
        let body_part = text_resp.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
        let parsed = crate::parse(body_part.trim())?;
        let opened = link::open(parsed.text()?, key)?;
        Ok((status, Some(opened)))
    }

    fn rc_req(op: &str, extra: Vec<(&str, Json)>) -> Json {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let id = network::b64(&state_crypto::random_bytes(12).unwrap()).replace(['+', '/', '='], "");
        let nonce = network::b64(&state_crypto::random_bytes(16).unwrap()).replace(['+', '/', '='], "");
        let mut r = obj(vec![
            ("command", s("rc")),
            ("session", Bool(true)),
            ("op", s(op)),
            ("request", s(&id)),
            ("nonce", s(&nonce)),
            ("ts", Num(ts.to_string())),
        ]);
        for (k, v) in extra {
            put(&mut r, k, v);
        }
        r
    }

    #[test]
    fn loopback_handshake_catalog_snapshot_invoke_stream_transfers_scopes_and_audit() {
        session::reset();
        let shared_key_bytes = [0x11u8; 32];
        let admin_key_bytes = [0x22u8; 32];
        let reader_key_bytes = [0x33u8; 32];
        let chats_key_bytes = [0x44u8; 32];
        let secret_marker = "SECRET-e2e-loopback-99a";

        let host_config = obj(vec![
            ("key", s(&network::b64(&shared_key_bytes))),
            (
                "devices",
                Arr(vec![
                    obj(vec![
                        ("id", s("dev-admin")),
                        ("name", s("Pixel Admin")),
                        ("key", s(&network::b64(&admin_key_bytes))),
                        ("scope", s("admin")),
                        ("areas", Arr(vec![])),
                    ]),
                    obj(vec![
                        ("id", s("dev-read")),
                        ("name", s("Tablet Reader")),
                        ("key", s(&network::b64(&reader_key_bytes))),
                        ("scope", s("read")),
                        ("areas", Arr(vec![])),
                    ]),
                    obj(vec![
                        ("id", s("dev-chats")),
                        ("name", s("Chats Only")),
                        ("key", s(&network::b64(&chats_key_bytes))),
                        ("scope", s("admin")),
                        ("areas", Arr(vec![s("chats")])),
                    ]),
                ]),
            ),
        ]);

        // Start a real host state with seeded secrets + host worker loop draining session::waiting().
        let init = application::event(&obj(vec![
            ("state", Null),
            ("action", s("resume")),
            ("inputs", obj(vec![])),
            ("root", s("")),
        ]))
        .unwrap();
        let mut host_state = get(&init, "state").clone();
        put(&mut host_state, "task_host", host_config.clone());
        put(
            &mut host_state,
            "profiles",
            Arr(vec![obj(vec![
                ("name", s("Lab")),
                ("endpoint", s("https://api.example.test")),
                ("model", s("m1")),
                ("key", s(secret_marker)),
            ])]),
        );
        session::publish(&host_state, get(&init, "ui"));

        let stop = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        // TCP server thread calling real task_host::exchange.
        let srv_stop = stop.clone();
        let srv_cfg = host_config.clone();
        let srv_handle = std::thread::spawn(move || {
            while !srv_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let cfg = srv_cfg.clone();
                        std::thread::spawn(move || {
                            let mut head = Vec::new();
                            let mut byte = [0u8; 1];
                            while head.len() < 8192 {
                                if stream.read_exact(&mut byte).is_err() {
                                    return;
                                }
                                head.push(byte[0]);
                                if head.ends_with(b"\r\n\r\n") {
                                    break;
                                }
                            }
                            let header = String::from_utf8_lossy(&head).into_owned();
                            let _ = exchange(&mut stream, &cfg, &header);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        // Host event-loop worker draining queued remote jobs through advance_shown.
        let host_state_arc = Arc::new(Mutex::new(host_state));
        let wk_stop = stop.clone();
        let wk_state = host_state_arc.clone();
        let wk_handle = std::thread::spawn(move || {
            while !wk_stop.load(Ordering::Relaxed) {
                if session::waiting() {
                    let mut st = wk_state.lock().unwrap();
                    let _ = advance_shown(&mut st, "", "__linked", obj(vec![]), &mut |_| {});
                }
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
        });

        // 1. Challenge handshake -> ephemeral session key.
        let challenge = "e2e-client-challenge-0123456789abcdef";
        let (code, hello_opt) = post_sealed(
            addr,
            &admin_key_bytes,
            &rc_req("hello", vec![("client_challenge", s(challenge))]),
        )
        .unwrap();
        assert_eq!(code, 200);
        let hello = hello_opt.unwrap();
        assert_eq!(text(&hello, "scope"), "admin");
        let sid = text(&hello, "session_id");
        let sch = text(&hello, "server_challenge");
        let skey = link::derive_session_key(&admin_key_bytes, challenge, &sch, &sid);
        let mut seq: u64 = 0;
        let mut next_sess_req = |op: &str, mut extra: Vec<(&str, Json)>| -> Json {
            seq += 1;
            extra.push(("session_id", s(&sid)));
            extra.push(("seq", Num(seq.to_string())));
            rc_req(op, extra)
        };

        // 2. Fetch full catalog over ephemeral session key in parts; assert zero secrets and 12 areas.
        let mut cat_body = String::new();
        let mut key = String::new();
        loop {
            let req = next_sess_req("catalog", vec![("offset", Num(cat_body.len().to_string())), ("key", s(&key))]);
            let (c, r) = post_sealed(addr, &skey, &req).unwrap();
            assert_eq!(c, 200);
            let r = r.unwrap();
            key = text(&r, "key");
            cat_body.push_str(&text(&r, "part"));
            if cat_body.len().to_string() == get(&r, "total").string() {
                break;
            }
        }
        assert!(!cat_body.contains(secret_marker), "catalog leaked secret over TCP");
        let cat_json = crate::parse(&cat_body).unwrap();
        assert_eq!(get(&cat_json, "areas").array().unwrap().len(), 12);

        // 3. Fetch full snapshot then verify empty delta when digests match.
        let mut snap_body = String::new();
        let mut sk = String::new();
        loop {
            let req = next_sess_req(
                "snapshot",
                vec![("known", obj(vec![])), ("offset", Num(snap_body.len().to_string())), ("key", s(&sk))],
            );
            let (c, r) = post_sealed(addr, &skey, &req).unwrap();
            assert_eq!(c, 200);
            let r = r.unwrap();
            sk = text(&r, "key");
            snap_body.push_str(&text(&r, "part"));
            if snap_body.len().to_string() == get(&r, "total").string() {
                break;
            }
        }
        assert!(!snap_body.contains(secret_marker), "snapshot leaked secret over TCP");
        let snap_json = crate::parse(&snap_body).unwrap();
        let mut known = obj(vec![]);
        if let Obj(fields) = &snap_json {
            for (id, v) in fields.0.iter() {
                put(&mut known, id, get(v, "digest").clone());
            }
        }
        let (c, delta_r) = post_sealed(addr, &skey, &next_sess_req("snapshot", vec![("known", known)])).unwrap();
        assert_eq!(c, 200);
        assert_eq!(text(&delta_r.unwrap(), "part"), "{}");

        // 4. Invoke a real typed command over TCP and verify immediate result & host state change.
        let before_updates = boolean(&host_state_arc.lock().unwrap(), "auto_updates");
        let (c, inv_r) = post_sealed(
            addr,
            &skey,
            &next_sess_req(
                "invoke",
                vec![("id", s("system.toggle_auto_updates")), ("params", obj(vec![]))],
            ),
        )
        .unwrap();
        assert_eq!(c, 200);
        let inv = inv_r.unwrap();
        assert_eq!(get(&inv, "accepted"), &Bool(true));
        assert_eq!(get(get(&inv, "result"), "ok"), &Bool(true), "invoke result: {}", inv.string());
        assert_ne!(boolean(&host_state_arc.lock().unwrap(), "auto_updates"), before_updates);

        // 5. Long-poll streaming: spawn publish_progress while controller waits on snapshot_rev.
        let cur_rev = session::snapshot_revision();
        let pub_state = host_state_arc.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(120));
            let mut st = pub_state.lock().unwrap();
            put(&mut st, "stream_text", s("Live streamed token chunk!"));
            session::publish(&st, &obj(vec![]));
        });
        let (c, wait_r) = post_sealed(
            addr,
            &skey,
            &next_sess_req(
                "snapshot",
                vec![("known", obj(vec![])), ("wait", Bool(true)), ("snapshot_rev", s(&cur_rev))],
            ),
        )
        .unwrap();
        assert_eq!(c, 200);
        let wr = wait_r.unwrap();
        assert_ne!(text(&wr, "snapshot_rev"), cur_rev);

        // 6. Chunked upload (> 64 KiB) over TCP.
        let payload_bytes: Vec<u8> = (0..(70 * 1024)).map(|i| ((i * 7) % 251) as u8).collect();
        let (c1, u1) = post_sealed(
            addr,
            &skey,
            &next_sess_req(
                "upload",
                vec![
                    ("upload", s("e2e-up-001")),
                    ("name", s("sample.bin")),
                    ("total", Num(payload_bytes.len().to_string())),
                    ("offset", Num("0".into())),
                    ("data", s(&network::b64(&payload_bytes[..65536]))),
                ],
            ),
        )
        .unwrap();
        assert_eq!(c1, 200);
        assert_eq!(get(&u1.unwrap(), "complete"), &Bool(false));
        let (c2, u2) = post_sealed(
            addr,
            &skey,
            &next_sess_req(
                "upload",
                vec![
                    ("upload", s("e2e-up-001")),
                    ("offset", Num("65536".into())),
                    ("data", s(&network::b64(&payload_bytes[65536..]))),
                ],
            ),
        )
        .unwrap();
        assert_eq!(c2, 200);
        assert_eq!(get(&u2.unwrap(), "complete"), &Bool(true));

        // 7. Read-only device and chats-only device are refused system commands; audit records both.
        let (cr, rr) = post_sealed(
            addr,
            &reader_key_bytes,
            &rc_req("invoke", vec![("id", s("system.toggle_auto_updates")), ("params", obj(vec![]))]),
        )
        .unwrap();
        assert_eq!(cr, 200);
        assert_eq!(get(&rr.unwrap(), "accepted"), &Bool(false));

        let (cc, rc_area) = post_sealed(
            addr,
            &chats_key_bytes,
            &rc_req("invoke", vec![("id", s("system.toggle_auto_updates")), ("params", obj(vec![]))]),
        )
        .unwrap();
        assert_eq!(cc, 200);
        let rc_area = rc_area.unwrap();
        assert_eq!(get(&rc_area, "accepted"), &Bool(false));
        assert!(text(&rc_area, "error").contains("allowed areas"));

        // 8. Admin fetches audit log over TCP; sees recorded commands and denials.
        let (ca, ra) = post_sealed(addr, &skey, &next_sess_req("audit", vec![])).unwrap();
        assert_eq!(ca, 200);
        let audit_entries = get(&ra.unwrap(), "audit").array().unwrap().clone();
        assert!(audit_entries.iter().any(|e| text(e, "command") == "system.toggle_auto_updates" && text(e, "result") == "ok"));
        assert!(audit_entries.iter().any(|e| text(e, "result") == "denied: scope"));
        assert!(audit_entries.iter().any(|e| text(e, "result") == "denied: area"));

        // 9. Replayed session counter returns HTTP 401.
        let stale_seq_req = rc_req("hello", vec![("session_id", s(&sid)), ("seq", Num("1".into()))]);
        let (c_replay, _) = post_sealed(addr, &skey, &stale_seq_req).unwrap();
        assert_eq!(c_replay, 401);

        stop.store(true, Ordering::Relaxed);
        let _ = srv_handle.join();
        let _ = wk_handle.join();
        session::reset();
    }
}

