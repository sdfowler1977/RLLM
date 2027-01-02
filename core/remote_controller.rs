//! Native RLLM remote controller (protocol v2).
//!
//! Runs inside the shared Rust core on Android, Linux, and Windows. Connects
//! to one or more RLLM desktop/headless hosts using ephemeral challenge-derived
//! session keys, fetches the host's typed catalog and delta-compressed redacted
//! snapshots, renders native phone-first screens (Home, Conversation, Settings
//! hub across all 12 areas, Files, Activity), and executes typed commands,
//! task controls, chunked uploads, and chunked downloads.

use super::*;
use super::remote_api as api;
use super::task_link as link;

/// Chunk size for controller-to-host uploads (fits inside the 192 KiB sealed cap).
const UPLOAD_CHUNK: usize = 64 * 1024;

fn clear_commit_permit(rc: &mut Json) {
    put(rc, "commit_permit", Null);
    put(rc, "commit_permit_at", Null);
    let note = text(rc, "note");
    if note.contains("Commit permit:") {
        let cleaned = note
            .lines()
            .filter(|line| !line.starts_with("Commit permit:"))
            .collect::<Vec<_>>()
            .join("\n");
        put(rc, "note", s(&cleaned));
    }
}

fn expire_commit_permit(rc: &mut Json) -> bool {
    let issued = number(rc, "commit_permit_at");
    if issued > 0 && now_seconds().saturating_sub(issued as i64) >= 120 {
        clear_commit_permit(rc);
        return true;
    }
    false
}

fn visible_note(rc: &Json) -> String {
    let note = text(rc, "note");
    let issued = number(rc, "commit_permit_at");
    if issued > 0 && now_seconds().saturating_sub(issued as i64) >= 120 {
        note.lines()
            .filter(|line| !line.starts_with("Commit permit:"))
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        note
    }
}

fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn rand_token(bytes: usize) -> Result<String> {
    Ok(network::b64(&crate::state_crypto::random_bytes(bytes)?).replace(['+', '/', '='], ""))
}

fn rc_state(st: &Json) -> Json {
    let cur = get(st, "rc");
    if matches!(cur, Obj(_)) {
        cur.clone()
    } else {
        obj(vec![
            ("active", Bool(false)),
            ("locked", Bool(false)),
            ("lock_enabled", Bool(cfg!(target_os = "android"))),
            ("filter", s("all")),
            ("search", s("")),
            ("screen", s("home")),
            ("host_index", Num("9999".into())),
            ("hosts_status", obj(vec![])),
            ("snapshot", obj(vec![])),
            ("view", obj(vec![])),
        ])
    }
}

/// True while the user is operating the native remote controller surface.
pub(crate) fn active(st: &Json) -> bool {
    boolean(get(st, "rc"), "active")
}

/// Parses either `rllm://pair?host=<ip>&key=<b64>[&name=<name>]` or `<ip>@<key>`.
pub(crate) fn parse_pair_code(raw: &str) -> Result<(String, String, Option<String>)> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("rllm://pair") {
        let query = rest
            .strip_prefix('?')
            .or_else(|| rest.strip_prefix("/?"))
            .ok_or("Invalid rllm://pair link")?;
        let params = api::parse_query(query);
        let host = text(&params, "host");
        let k = text(&params, "key");
        let name = text(&params, "name");
        let ip = link::address(&host)?.to_string();
        link::key(&k)?;
        let opt_name = if name.trim().is_empty() { None } else { Some(name.trim().chars().take(64).collect()) };
        return Ok((ip, k, opt_name));
    }
    let (ip, k) = trimmed
        .split_once('@')
        .ok_or("Paste an rllm://pair link or ip@code from Share this desktop")?;
    let ip = link::address(ip)?.to_string();
    link::key(k)?;
    Ok((ip, k.to_string(), None))
}

/// Builds a copyable/scannable `rllm://pair?...` URI for a host address and key.
pub(crate) fn pair_uri(ip: &str, key: &str, name: &str) -> String {
    let mut pairs = vec![("host", ip), ("key", key)];
    if !name.trim().is_empty() {
        pairs.push(("name", name.trim()));
    }
    format!("rllm://pair?{}", api::query(&pairs))
}

fn current_host(st: &Json) -> Option<Json> {
    let rc = rc_state(st);
    let idx = number(&rc, "host_index");
    let hosts = array(st, "linked_hosts");
    hosts.get(idx).cloned().or_else(|| {
        let peer = get(st, "link_peer");
        if matches!(peer, Obj(_)) && !text(peer, "ip").is_empty() {
            Some(peer.clone())
        } else {
            hosts.first().cloned()
        }
    })
}

fn host_key_for_rc(rc: &Json, peer: &Json) -> Result<([u8; 32], Option<(String, u64)>)> {
    let sess = get(rc, "session");
    let sid = text(sess, "id");
    let skey = text(sess, "key");
    let exp = text(sess, "expires_at").parse::<i64>().unwrap_or(0);
    if !sid.is_empty() && !skey.is_empty() && (exp == 0 || now_seconds() + 30 < exp) {
        if let Ok(k) = link::key(&skey) {
            let next_seq = text(sess, "seq").parse::<u64>().unwrap_or(0).saturating_add(1);
            return Ok((k, Some((sid, next_seq))));
        }
    }
    Ok((link::key(&text(peer, "key"))?, None))
}

/// Builds an encrypted protocol-v2 HTTP request effect (`purpose: "rc:<id>"`).
fn send_rc(st: &mut Json, op: &str, extra: Vec<(&str, Json)>, use_session: bool) -> Result<Json> {
    let peer = current_host(st).ok_or("Link a desktop first")?;
    let ip = link::address(&text(&peer, "ip"))?;
    let mut rc = rc_state(st);
    let req_id = rand_token(12)?;
    let nonce = rand_token(18)?;
    let mut payload = obj(vec![
        ("command", s("rc")),
        ("session", Bool(true)),
        ("op", s(op)),
        ("request", s(&req_id)),
        ("nonce", s(&nonce)),
        ("ts", Num(now_seconds().to_string())),
    ]);
    for (k, v) in extra {
        put(&mut payload, k, v);
    }
    let (seal_key, used_session) = if use_session {
        host_key_for_rc(&rc, &peer)?
    } else {
        (link::key(&text(&peer, "key"))?, None)
    };
    if let Some((sid, seq)) = used_session {
        put(&mut payload, "session_id", s(&sid));
        put(&mut payload, "seq", Num(seq.to_string()));
        let mut sess = get(&rc, "session").clone();
        put(&mut sess, "seq", Num(seq.to_string()));
        put(&mut rc, "session", sess);
    }
    let body = link::seal(&payload, &seal_key)?;
    if body.len() > 196608 {
        return Err("Request exceeds 192 KiB limit".into());
    }
    let mut effect = network::wire(
        &format!("http://{}:{}{}", ip, link::PORT, link::PATH),
        true,
        "POST",
        &body,
        vec![("Content-Type", "application/octet-stream".into())],
    )?;
    put(&mut effect, "purpose", s(&format!("rc:{req_id}")));
    put(&mut effect, "timeout_ms", Num("12000".into()));
    put(&mut rc, "pending_id", s(&req_id));
    put(&mut rc, "pending_op", s(op));
    if op == "invoke" {
        put(&mut rc, "last_invoke_req", s(&req_id));
    }
    put(&mut rc, "pending_ip", s(&ip.to_string()));
    put(&mut rc, "pending_key", s(&network::b64(&seal_key)));
    put(&mut rc, "pending_used_session", Bool(use_session && get(&payload, "session_id") != &Null));
    put(st, "rc", rc);
    put(st, "busy", Bool(true));
    Ok(effect)
}

fn begin_hello(st: &mut Json) -> Result<Json> {
    let challenge = rand_token(24)?;
    let mut rc = rc_state(st);
    put(&mut rc, "client_challenge", s(&challenge));
    put(&mut rc, "session", Null);
    put(&mut rc, "part_key", Null);
    put(&mut rc, "part_buf", Null);
    put(&mut rc, "note", s("Connecting to host…"));
    put(&mut rc, "error", Bool(false));
    put(st, "rc", rc);
    send_rc(st, "hello", vec![("client_challenge", s(&challenge))], false)
}

fn begin_catalog(st: &mut Json) -> Result<Json> {
    let mut rc = rc_state(st);
    let offset = text(&rc, "part_buf").len();
    let key = text(&rc, "part_key");
    put(&mut rc, "part_kind", s("catalog"));
    put(st, "rc", rc);
    send_rc(st, "catalog", vec![("offset", Num(offset.to_string())), ("key", s(&key))], true)
}

fn known_digests(rc: &Json) -> Json {
    let mut out = obj(vec![]);
    if let Obj(fields) = get(rc, "snapshot") {
        for (id, area) in fields.0.iter() {
            let d = text(area, "digest");
            if !d.is_empty() {
                put(&mut out, id, s(&d));
            }
        }
    }
    out
}

fn begin_snapshot(st: &mut Json, wait: bool) -> Result<Json> {
    let mut rc = rc_state(st);
    let offset = text(&rc, "part_buf").len();
    let key = text(&rc, "part_key");
    let known = known_digests(&rc);
    let rev = text(&rc, "snapshot_rev");
    put(&mut rc, "part_kind", s("snapshot"));
    put(st, "rc", rc);
    send_rc(
        st,
        "snapshot",
        vec![
            ("known", known),
            ("offset", Num(offset.to_string())),
            ("key", s(&key)),
            ("wait", Bool(wait)),
            ("snapshot_rev", s(&rev)),
        ],
        true,
    )
}

fn update_host_status(rc: &mut Json, ip: &str, status: &str, detail: &str, needs_you: bool, running: bool, finished: bool) {
    let mut all = get(rc, "hosts_status").clone();
    if !matches!(all, Obj(_)) {
        all = obj(vec![]);
    }
    put(
        &mut all,
        ip,
        obj(vec![
            ("status", s(status)),
            ("detail", s(detail)),
            ("needs_you", Bool(needs_you)),
            ("running", Bool(running)),
            ("finished", Bool(finished)),
            ("seen", Num(now_seconds().to_string())),
        ]),
    );
    put(rc, "hosts_status", all);
}

fn area_data<'a>(rc: &'a Json, id: &str) -> &'a Json {
    get(get(get(rc, "snapshot"), id), "data")
}

fn area_catalog(rc: &Json, id: &str) -> Json {
    array(get(rc, "catalog"), "areas")
        .into_iter()
        .find(|a| text(a, "id") == id)
        .unwrap_or_else(|| obj(vec![("id", s(id)), ("commands", Arr(vec![]))]))
}

/// Handles `network_result` / `failure` callbacks for `purpose: "rc:<id>"`.
pub(crate) fn callback(st: &mut Json, inputs: &Json, failed: bool) -> Result<Option<Json>> {
    let rc = rc_state(st);
    let pending_id = text(&rc, "pending_id");
    if pending_id.is_empty() || text(inputs, "purpose") != format!("rc:{pending_id}") {
        return Ok(None);
    }
    let op = text(&rc, "pending_op");
    let ip = text(&rc, "pending_ip");
    let reply_key_b64 = text(&rc, "pending_key");
    let used_session = boolean(&rc, "pending_used_session");

    let mut rc = rc;
    let _ = expire_commit_permit(&mut rc);
    put(&mut rc, "pending_id", Null);
    put(&mut rc, "pending_op", Null);
    put(st, "busy", Bool(false));

    let error = text(inputs, "error");
    if failed || matches!(get(inputs, "data"), Str(d) if d.is_empty()) {
        // Automatic reconnect: if an ephemeral session expired (401), re-handshake once.
        if used_session && error.starts_with("HTTP 401") {
            put(&mut rc, "session", Null);
            put(st, "rc", rc);
            return Ok(Some(begin_hello(st)?));
        }
        let attempts = number(&rc, "reconnect_attempts");
        let status = if attempts < 2 { "Reconnecting" } else { "Offline" };
        let hint = if error.starts_with("HTTP 401") {
            "Host rejected this device's key or session. Check pairing on the host."
        } else {
            "Host unreachable. Check that RLLM is open with sharing enabled on TCP 38471."
        };
        put(&mut rc, "reconnect_attempts", Num((attempts + 1).to_string()));
        put(&mut rc, "note", s(hint));
        put(&mut rc, "error", Bool(true));
        update_host_status(&mut rc, &ip, status, hint, false, false, false);
        put(st, "rc", rc);
        return Ok(Some(Null));
    }

    let opened = (|| -> Result<Json> {
        let raw = network::unbase64(field(inputs, "data")?)?;
        let (_, data) = network::decoded(&raw)?;
        let key = link::key(&reply_key_b64)?;
        let info = link::open(parse(&data)?.text()?, &key)?;
        if text(&info, "response") != pending_id {
            return Err("Unmatched host reply".into());
        }
        Ok(info)
    })();

    let info = match opened {
        Ok(info) => info,
        Err(e) => {
            put(&mut rc, "note", s(&e));
            put(&mut rc, "error", Bool(true));
            update_host_status(&mut rc, &ip, "Offline", &e, false, false, false);
            put(st, "rc", rc);
            return Ok(Some(Null));
        }
    };

    put(&mut rc, "reconnect_attempts", Num("0".into()));
    let host_err = text(&info, "error");
    if !host_err.is_empty() {
        put(&mut rc, "note", s(&host_err));
        put(&mut rc, "error", Bool(true));
        put(st, "rc", rc);
        return Ok(Some(Null));
    }

    let running = boolean(&info, "running");
    let queued = boolean(&info, "queued");
    put(&mut rc, "running", Bool(running));
    put(&mut rc, "queued", Bool(queued));

    match op.as_str() {
        "hello" => {
            let sid = text(&info, "session_id");
            let server_challenge = text(&info, "server_challenge");
            let client_challenge = text(&rc, "client_challenge");
            if !sid.is_empty() && !server_challenge.is_empty() && !client_challenge.is_empty() {
                if let Some(peer) = current_host(st) {
                    if let Ok(dev_key) = link::key(&text(&peer, "key")) {
                        let skey = link::derive_session_key(&dev_key, &client_challenge, &server_challenge, &sid);
                        put(
                            &mut rc,
                            "session",
                            obj(vec![
                                ("id", s(&sid)),
                                ("key", s(&network::b64(&skey))),
                                ("expires_at", get(&info, "expires_at").clone()),
                                ("seq", Num("0".into())),
                                ("scope", get(&info, "scope").clone()),
                                ("areas", get(&info, "areas").clone()),
                                ("host", get(&info, "host").clone()),
                                ("device", get(&info, "device").clone()),
                            ]),
                        );
                    }
                }
            }
            let scope = text(&info, "scope");
            let host_name = text(&info, "host");
            put(&mut rc, "scope", s(&scope));
            put(&mut rc, "host_name", s(&host_name));
            put(&mut rc, "note", s(&format!("Connected ({scope} access)")));
            put(&mut rc, "error", Bool(false));
            update_host_status(&mut rc, &ip, if running { "Busy" } else { "Online" }, &scope, false, running, false);
            let want_cat = text(&info, "catalog_rev");
            let have_cat = text(&rc, "catalog_rev");
            put(&mut rc, "part_buf", s(""));
            put(&mut rc, "part_key", s(""));
            put(st, "rc", rc);
            if want_cat != have_cat || get(&rc_state(st), "catalog") == &Null {
                return Ok(Some(begin_catalog(st)?));
            }
            return Ok(Some(begin_snapshot(st, false)?));
        }
        "catalog" => {
            let key = text(&info, "key");
            let from = number(&info, "from");
            let total = number(&info, "total");
            let chunk = text(&info, "part");
            let mut buf = if from == 0 || text(&rc, "part_key") != key {
                String::new()
            } else {
                text(&rc, "part_buf")
            };
            buf.push_str(&chunk);
            put(&mut rc, "part_key", s(&key));
            if buf.len() < total {
                put(&mut rc, "part_buf", s(&buf));
                put(st, "rc", rc);
                return Ok(Some(begin_catalog(st)?));
            }
            put(&mut rc, "part_buf", s(""));
            put(&mut rc, "part_key", s(""));
            if let Ok(parsed) = parse(&buf) {
                put(&mut rc, "catalog", parsed);
                put(&mut rc, "catalog_rev", get(&info, "catalog_rev").clone());
            }
            put(st, "rc", rc);
            return Ok(Some(begin_snapshot(st, false)?));
        }
        "snapshot" => {
            let key = text(&info, "key");
            let from = number(&info, "from");
            let total = number(&info, "total");
            let chunk = text(&info, "part");
            let mut buf = if from == 0 || text(&rc, "part_key") != key {
                String::new()
            } else {
                text(&rc, "part_buf")
            };
            buf.push_str(&chunk);
            put(&mut rc, "part_key", s(&key));
            if buf.len() < total {
                put(&mut rc, "part_buf", s(&buf));
                put(st, "rc", rc);
                return Ok(Some(begin_snapshot(st, false)?));
            }
            put(&mut rc, "part_buf", s(""));
            put(&mut rc, "part_key", s(""));
            if let Ok(Obj(delta_fields)) = parse(&buf) {
                let mut snap = get(&rc, "snapshot").clone();
                if !matches!(snap, Obj(_)) {
                    snap = obj(vec![]);
                }
                for (area_id, area_val) in delta_fields.0 {
                    put(&mut snap, &area_id, area_val);
                }
                put(&mut rc, "snapshot", snap);
            }
            let new_rev = text(&info, "snapshot_rev");
            put(&mut rc, "snapshot_rev", s(&new_rev));
            let info_cat = text(&info, "catalog_rev");
            if !info_cat.is_empty() && info_cat != text(&rc, "catalog_rev") {
                put(st, "rc", rc);
                return Ok(Some(begin_catalog(st)?));
            }
            let needs_you = boolean(area_data(&rc, "approvals"), "needs_approval")
                || get(area_data(&rc, "approvals"), "pending") != &Null;
            let prev_needs = boolean(&rc, "prev_needs_you");
            let prev_run = boolean(&rc, "prev_running");
            let finished = prev_run && !running && !queued;
            put(&mut rc, "prev_needs_you", Bool(needs_you));
            put(&mut rc, "prev_running", Bool(running || queued));
            let status_badge = if needs_you {
                "Needs you"
            } else if running || queued {
                "Busy"
            } else if finished {
                "Finished"
            } else {
                "Online"
            };
            let detail = text(&info, "report");
            update_host_status(&mut rc, &ip, status_badge, &detail, needs_you, running || queued, finished);
            put(st, "rc", rc);
            let pending_req = text(get(st, "rc"), "pending_result_req");
            if !pending_req.is_empty() {
                return Ok(Some(send_rc(st, "result", vec![("request", s(&pending_req)), ("wait", Bool(true))], true)?));
            }
            // Emit redacted OS notification when approval appears or a run finishes.
            if needs_you && !prev_needs {
                return Ok(Some(obj(vec![
                    ("kind", s("remote_notify")),
                    ("channel", s("remote_needs_you")),
                    ("title", s("RLLM needs your approval")),
                    ("summary", s("Open RLLM to review the pending request on your host.")),
                ])));
            }
            if finished {
                return Ok(Some(obj(vec![
                    ("kind", s("remote_notify")),
                    ("channel", s("remote_finished")),
                    ("title", s("RLLM finished a run")),
                    ("summary", s("Your remote host completed its task.")),
                ])));
            }
            if running || queued {
                return Ok(Some(begin_snapshot(st, true)?));
            }
        }
        "invoke" => {
            let res = get(&info, "result").clone();
            if res != Null {
                if boolean(&res, "ok") {
                    let notice = text(&res, "notice");
                    let staged = text(&res, "remote_export_file");
                    if !staged.is_empty() {
                        put(&mut rc, "remote_export_file", s(&staged));
                    }
                    let permit = text(&res, "commit_permit");
                    if !permit.is_empty() && !boolean(&res, "error") {
                        put(&mut rc, "commit_permit", s(&permit));
                        put(&mut rc, "commit_permit_at", Num(now_seconds().to_string()));
                        let expires = match get(&res, "expires_in_seconds") { Num(n) => n.clone(), other => other.text().unwrap_or("").to_string() };
                        let shown = if expires.is_empty() {
                            format!("Commit permit: {permit}")
                        } else {
                            format!("Commit permit: {permit} (expires in {expires} seconds)")
                        };
                        put(&mut rc, "note", s(&shown));
                    } else {
                        put(&mut rc, "note", s(if notice.is_empty() { "Done." } else { &notice }));
                    }
                    let pairing = get(&res, "pairing");
                    if pairing != &Null {
                        let key = text(pairing, "key");
                        if !key.is_empty() {
                            let mut codes = Vec::new();
                            for field in ["tail", "lan_ip"] {
                                let ip = text(pairing, field);
                                if !ip.is_empty() {
                                    codes.push(format!("{ip}@{key}"));
                                }
                            }
                            let shown = if codes.is_empty() { key } else { codes.join(" ") };
                            let note = text(&rc, "note");
                            put(&mut rc, "note", s(&format!("{note}
Pairing code: {shown}")));
                        }
                    }
                    put(&mut rc, "error", Bool(boolean(&res, "error")));
                } else {
                    put(&mut rc, "note", s(&text(&res, "error")));
                    put(&mut rc, "error", Bool(true));
                }
                // Close form after a successful invoke.
                if matches!(text(&rc, "screen").as_str(), "form" | "area") && !boolean(&rc, "error") {
                    let area = text(get(&rc, "view"), "area");
                    put(&mut rc, "screen", s(if area.is_empty() { "chat" } else { "area" }));
                    let mut view = get(&rc, "view").clone();
                    if matches!(view, Obj(_)) {
                        put(&mut view, "form_values", Null);
                        put(&mut rc, "view", view);
                    }
                }
                put(&mut rc, "pending_result_req", Null);
            } else {
                let req_id = text(&rc, "last_invoke_req");
                put(&mut rc, "note", s("Command sent to host…"));
                put(&mut rc, "error", Bool(false));
                if !req_id.is_empty() {
                    put(&mut rc, "pending_result_req", s(&req_id));
                    put(st, "rc", rc);
                    return Ok(Some(send_rc(st, "result", vec![("request", s(&req_id)), ("wait", Bool(true))], true)?));
                }
            }
            put(st, "rc", rc);
            return Ok(Some(begin_snapshot(st, false)?));
        }
        "result" => {
            let res = get(&info, "result").clone();
            if res != Null {
                if boolean(&res, "ok") {
                    let notice = text(&res, "notice");
                    let staged = text(&res, "remote_export_file");
                    if !staged.is_empty() {
                        put(&mut rc, "remote_export_file", s(&staged));
                    }
                    let permit = text(&res, "commit_permit");
                    if !permit.is_empty() && !boolean(&res, "error") {
                        put(&mut rc, "commit_permit", s(&permit));
                        put(&mut rc, "commit_permit_at", Num(now_seconds().to_string()));
                        let expires = match get(&res, "expires_in_seconds") { Num(n) => n.clone(), other => other.text().unwrap_or("").to_string() };
                        let shown = if expires.is_empty() {
                            format!("Commit permit: {permit}")
                        } else {
                            format!("Commit permit: {permit} (expires in {expires} seconds)")
                        };
                        put(&mut rc, "note", s(&shown));
                    } else {
                        put(&mut rc, "note", s(if notice.is_empty() { "Done." } else { &notice }));
                    }
                    let pairing = get(&res, "pairing");
                    if pairing != &Null {
                        let key = text(pairing, "key");
                        if !key.is_empty() {
                            let mut codes = Vec::new();
                            for field in ["tail", "lan_ip"] {
                                let ip = text(pairing, field);
                                if !ip.is_empty() {
                                    codes.push(format!("{ip}@{key}"));
                                }
                            }
                            let shown = if codes.is_empty() { key } else { codes.join(" ") };
                            let note = text(&rc, "note");
                            put(&mut rc, "note", s(&format!("{note}
Pairing code: {shown}")));
                        }
                    }
                    put(&mut rc, "error", Bool(boolean(&res, "error")));
                } else {
                    put(&mut rc, "note", s(&text(&res, "error")));
                    put(&mut rc, "error", Bool(true));
                }
                if matches!(text(&rc, "screen").as_str(), "form" | "area") && !boolean(&rc, "error") {
                    let area = text(get(&rc, "view"), "area");
                    put(&mut rc, "screen", s(if area.is_empty() { "chat" } else { "area" }));
                    let mut view = get(&rc, "view").clone();
                    if matches!(view, Obj(_)) {
                        put(&mut view, "form_values", Null);
                        put(&mut rc, "view", view);
                    }
                }
                put(&mut rc, "pending_result_req", Null);
                put(st, "rc", rc);
                return Ok(Some(begin_snapshot(st, false)?));
            }
            if !boolean(&info, "pending") {
                put(&mut rc, "pending_result_req", Null);
            }
            put(st, "rc", rc);
            if boolean(&info, "pending") {
                return Ok(Some(begin_snapshot(st, true)?));
            }
            return Ok(Some(begin_snapshot(st, false)?));
        }
        "task" => {
            let state_label = text(&info, "state");
            let phase = text(&info, "phase");
            let steps = text(&info, "steps");
            put(&mut rc, "note", s(&format!("{state_label} · {phase} · Step {steps}")));
            put(&mut rc, "error", Bool(false));
            put(st, "rc", rc);
            return Ok(Some(begin_snapshot(st, running)?));
        }
        "upload" => {
            let complete = boolean(&info, "complete");
            let mut up = get(&rc, "upload").clone();
            let received = number(&info, "received");
            put(&mut up, "offset", Num(received.to_string()));
            if complete {
                let cmd = text(&up, "cmd");
                let key = text(&up, "key");
                let upload_id = text(&up, "id");
                let mut params = get(&up, "params").clone();
                if !matches!(params, Obj(_)) {
                    params = obj(vec![]);
                }
                put(&mut params, &key, s(&upload_id));
                let spool = text(&up, "spool");
                if Path::new(&spool).file_name().is_some_and(|name| {
                    let name = name.to_string_lossy();
                    name.starts_with("rllm-rc-") || name.starts_with("rllm-rc-upload-")
                }) {
                    let _ = std::fs::remove_file(&spool);
                }
                put(&mut rc, "upload", Null);
                put(&mut rc, "note", s("File uploaded; running command…"));
                put(st, "rc", rc);
                if !cmd.is_empty() {
                    return Ok(Some(send_rc(st, "invoke", vec![("id", s(&cmd)), ("params", params)], true)?));
                }
                return Ok(Some(Null));
            }
            put(&mut rc, "upload", up.clone());
            put(st, "rc", rc);
            return Ok(Some(next_upload_chunk(st)?));
        }
        "download" => {
            let mut dl = get(&rc, "download").clone();
            let path = text(&dl, "path");
            let mut spool = text(&dl, "spool");
            if spool.is_empty() {
                spool = std::env::temp_dir().join(format!("rllm-remote-download-{}", rand_token(8)?)).to_string_lossy().into_owned();
                put(&mut dl, "spool", s(&spool));
            }
            if let Ok(chunk) = network::unbase64(&text(&info, "data")) {
                use std::io::Write;
                let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&spool).map_err(|e| format!("Download spool: {e}"))?;
                file.write_all(&chunk).map_err(|e| format!("Download spool: {e}"))?;
            }
            let done = boolean(&info, "done");
            let offset = std::fs::metadata(&spool).map(|m| m.len() as usize).unwrap_or(0);
            put(&mut dl, "offset", Num(offset.to_string()));
            if done {
                let bytes = std::fs::read(&spool).unwrap_or_default();
                let _ = std::fs::remove_file(&spool);
                let name = path.rsplit(['/', '\\']).next().unwrap_or("download.bin").to_string();
                put(&mut rc, "download", Null);
                put(&mut rc, "note", s(&format!("Downloaded {name} ({offset} bytes)")));
                put(st, "rc", rc);
                return Ok(Some(obj(vec![
                    ("kind", s("remote_download_ready")),
                    ("name", s(&name)),
                    ("bytes", Num(offset.to_string())),
                    ("data_base64", s(&network::b64(&bytes))),
                ])));
            }
            put(&mut rc, "download", dl);
            put(st, "rc", rc);
            return Ok(Some(send_rc(st, "download", vec![("path", s(&path)), ("offset", Num(offset.to_string()))], true)?));
        }
        "audit" => {
            put(&mut rc, "audit", get(&info, "audit").clone());
            put(&mut rc, "screen", s("activity"));
            put(&mut rc, "note", s("Activity log refreshed."));
            put(&mut rc, "error", Bool(false));
            put(st, "rc", rc);
        }
        _ => {
            put(st, "rc", rc);
        }
    }
    Ok(Some(Null))
}

fn next_upload_chunk(st: &mut Json) -> Result<Json> {
    let rc = rc_state(st);
    let up = get(&rc, "upload");
    let id = text(up, "id");
    let name = text(up, "name");
    let total = number(up, "total");
    let offset = number(up, "offset");
    let spool = text(up, "spool");
    let chunk;
    let owned;
    if !spool.is_empty() {
        use std::io::{Read, Seek, SeekFrom};
        let mut file = std::fs::File::open(&spool).map_err(|e| format!("Upload spool: {e}"))?;
        file.seek(SeekFrom::Start(offset as u64)).map_err(|e| format!("Upload spool: {e}"))?;
        let mut buf = vec![0u8; UPLOAD_CHUNK];
        let n = file.read(&mut buf).map_err(|e| format!("Upload spool: {e}"))?;
        buf.truncate(n);
        if n == 0 && offset < total {
            return Err("The selected upload changed before it finished".into());
        }
        owned = buf;
        chunk = owned.as_slice();
    } else {
        owned = network::unbase64(&text(up, "data_b64"))?;
        let end = (offset + UPLOAD_CHUNK).min(owned.len());
        chunk = &owned[offset..end];
    }
    send_rc(
        st,
        "upload",
        vec![
            ("upload", s(&id)),
            ("name", s(&name)),
            ("total", Num(total.to_string())),
            ("offset", Num(offset.to_string())),
            ("data", s(&network::b64(chunk))),
        ],
        true,
    )
}

/// Intercepts remote controller events before local dispatch. Returns
/// `Some(effect)` if handled by the controller, `None` to fall through.
pub(crate) fn intercept(st: &mut Json, action: &str, inputs: &Json) -> Option<Result<Json>> {
    // Always handle explicit controller entry, unlock, QR result, and upload/dictation callbacks.
    if action == "link_remote_open" || action == "rc_open" {
        return Some(open_controller(st));
    }
    if action == "rc_qr_result" {
        return Some(handle_qr_result(st, inputs));
    }
    if action == "rc_pair_link" {
        return Some(handle_pair_link(st, inputs));
    }
    if action == "rc_pair_confirm" {
        return Some(confirm_pair_link(st));
    }
    if action == "rc_pair_cancel" {
        let mut rc = rc_state(st);
        clear_commit_permit(&mut rc);
        put(&mut rc, "pending_pair", Null);
        put(&mut rc, "active", Bool(false));
        put(&mut rc, "screen", s("home"));
        put(st, "rc", rc);
        return Some(Ok(Null));
    }
    if !active(st) {
        return None;
    }
    // Let local platform callbacks pass through to their normal handlers
    // (network_result/failure for `rc:` are handled in callback() before this).
    if link::remote_callback(action) {
        return None;
    }
    Some(handle_event(st, action, inputs))
}

fn open_controller(st: &mut Json) -> Result<Json> {
    let mut rc = rc_state(st);
    let hosts = array(st, "linked_hosts");
    if hosts.is_empty() {
        return Err("Link a desktop first".into());
    }
    // Match currently selected link_peer if present.
    let peer_ip = text(get(st, "link_peer"), "ip");
    let idx = hosts
        .iter()
        .position(|h| text(h, "ip") == peer_ip)
        .unwrap_or(0);
    clear_commit_permit(&mut rc);
    put(&mut rc, "active", Bool(true));
    put(&mut rc, "host_index", Num(idx.to_string()));
    put(&mut rc, "screen", s("chat"));
    put(&mut rc, "view", obj(vec![("area", s("chats"))]));
    if cfg!(target_os = "android") && boolean(&rc, "lock_enabled") && !boolean(&rc, "unlocked") {
        put(&mut rc, "locked", Bool(true));
        put(st, "rc", rc);
        return Ok(obj(vec![("kind", s("remote_unlock"))]));
    }
    put(&mut rc, "locked", Bool(false));
    put(st, "rc", rc);
    begin_hello(st)
}

fn handle_pair_link(st: &mut Json, inputs: &Json) -> Result<Json> {
    let code = text(inputs, "qr_text");
    let (ip, _key_str, opt_name) = parse_pair_code(&code)?;
    let name = opt_name.unwrap_or_else(|| format!("Host {ip}"));
    let mut rc = rc_state(st);
    let existing = array(st, "linked_hosts").iter().any(|h| text(h, "ip") == ip);
    if cfg!(target_os = "android") && boolean(&rc, "lock_enabled") && !boolean(&rc, "unlocked") {
        put(&mut rc, "active", Bool(true));
        put(&mut rc, "locked", Bool(true));
        put(&mut rc, "pending_pair", obj(vec![("code", s(&code)), ("ip", s(&ip)), ("name", s(&name)), ("replaces", Bool(existing))]));
        put(st, "rc", rc);
        return Ok(obj(vec![("kind", s("remote_unlock"))]));
    }
    put(&mut rc, "pending_pair", obj(vec![
        ("code", s(&code)),
        ("ip", s(&ip)),
        ("name", s(&name)),
        ("replaces", Bool(existing)),
    ]));
    put(&mut rc, "active", Bool(true));
    put(&mut rc, "screen", s("pair_confirm"));
    put(st, "rc", rc);
    Ok(Null)
}

fn confirm_pair_link(st: &mut Json) -> Result<Json> {
    let rc = rc_state(st);
    let code = text(get(&rc, "pending_pair"), "code");
    if code.is_empty() {
        return Err("No pending pairing link".into());
    }
    let mut rc2 = rc;
    put(&mut rc2, "pending_pair", Null);
    put(st, "rc", rc2);
    handle_qr_result(st, &obj(vec![("qr_text", s(&code))]))
}

fn handle_qr_result(st: &mut Json, inputs: &Json) -> Result<Json> {
    let code = text(inputs, "qr_text");
    let (ip, key_str, opt_name) = parse_pair_code(&code)?;
    let name = opt_name.unwrap_or_else(|| format!("Host {ip}"));
    let peer = obj(vec![("name", s(&name)), ("ip", s(&ip)), ("key", s(&key_str))]);
    let mut list = array(st, "linked_hosts");
    list.retain(|h| text(h, "ip") != ip);
    let idx = list.len();
    list.push(peer.clone());
    put(st, "linked_hosts", Arr(list));
    put(st, "link_peer", peer);
    let mut rc = rc_state(st);
    clear_commit_permit(&mut rc);
    put(&mut rc, "active", Bool(true));
    put(&mut rc, "host_index", Num(idx.to_string()));
    put(&mut rc, "screen", s("chat"));
    put(&mut rc, "note", s(&format!("Paired with {name}")));
    put(&mut rc, "error", Bool(false));
    put(st, "rc", rc);
    begin_hello(st)
}

fn handle_event(st: &mut Json, action: &str, inputs: &Json) -> Result<Json> {
    let mut rc = rc_state(st);
    if expire_commit_permit(&mut rc) {
        put(st, "rc", rc.clone());
    }
    if boolean(&rc, "locked") {
        if action == "rc_unlocked" {
            put(&mut rc, "locked", Bool(false));
            put(&mut rc, "unlocked", Bool(true));
            if get(&rc, "pending_pair") != &Null {
                put(&mut rc, "screen", s("pair_confirm"));
                put(st, "rc", rc);
                return Ok(Null);
            }
            put(st, "rc", rc);
            return begin_hello(st);
        }
        if matches!(action, "rc_exit" | "link_remote_exit") {
            clear_commit_permit(&mut rc);
            put(&mut rc, "active", Bool(false));
            put(st, "rc", rc);
            return Ok(Null);
        }
        return Ok(obj(vec![("kind", s("remote_unlock"))]));
    }

    match action {
        "rc_exit" | "link_remote_exit" => {
            clear_commit_permit(&mut rc);
            put(&mut rc, "active", Bool(false));
            put(&mut rc, "pending_id", Null);
            put(st, "rc", rc);
            put(st, "busy", Bool(false));
            Ok(Null)
        }
        "rc_home" => {
            put(&mut rc, "screen", s("home"));
            put(st, "rc", rc);
            Ok(Null)
        }
        "rc_chat" | "chat" => {
            put(&mut rc, "screen", s("chat"));
            put(&mut rc, "view", obj(vec![("area", s("chats"))]));
            put(st, "rc", rc);
            Ok(Null)
        }
        "rc_areas" | "config" | "settings" | "agent_settings" => {
            put(&mut rc, "screen", s("areas"));
            put(st, "rc", rc);
            Ok(Null)
        }
        "workspace" => {
            put(&mut rc, "screen", s("area"));
            put(&mut rc, "view", obj(vec![("area", s("workspace"))]));
            put(st, "rc", rc);
            Ok(Null)
        }
        "history" => {
            put(&mut rc, "screen", s("area"));
            put(&mut rc, "view", obj(vec![("area", s("chats")), ("page", s("history"))]));
            put(st, "rc", rc);
            Ok(Null)
        }
        "rc_activity" => {
            put(&mut rc, "screen", s("activity"));
            put(st, "rc", rc);
            send_rc(st, "audit", vec![], true)
        }
        "rc_refresh" | "link_remote_refresh" => {
            if !text(&rc, "pending_id").is_empty() {
                return Ok(Null);
            }
            if get(&rc, "session") == &Null {
                begin_hello(st)
            } else {
                begin_snapshot(st, false)
            }
        }
        "rc_poll" => begin_snapshot(st, true),
        "rc_lock_toggle" => {
            let next = !boolean(&rc, "lock_enabled");
            put(&mut rc, "lock_enabled", Bool(next));
            put(&mut rc, "note", s(if next { "Device unlock required before opening remote hosts." } else { "Device unlock disabled for remote hosts." }));
            put(st, "rc", rc);
            Ok(Null)
        }
        "rc_qr_scan" => Ok(obj(vec![("kind", s("remote_qr_scan"))])),
        "rc_dictate" => Ok(obj(vec![("kind", s("remote_dictate"))])),
        "rc_dictate_result" => {
            let spoken = text(inputs, "transcript");
            if !spoken.is_empty() {
                let mut draft = text(&rc, "draft");
                if !draft.is_empty() {
                    draft.push(' ');
                }
                draft.push_str(&spoken);
                put(&mut rc, "draft", s(&draft));
                put(st, "rc", rc);
            }
            Ok(Null)
        }
        "rc_search" => {
            put(&mut rc, "search", s(&text(inputs, "rc_search")));
            put(st, "rc", rc);
            Ok(Null)
        }
        "rc_back" | "back" | "close" => {
            let screen = text(&rc, "screen");
            let mut view = get(&rc, "view").clone();
            if matches!(view, Obj(_)) {
                put(&mut view, "form_values", Null);
                put(&mut rc, "view", view.clone());
            }
            match screen.as_str() {
                "form" => {
                    let area = text(&view, "area");
                    put(&mut rc, "screen", s(if area.is_empty() { "chat" } else { "area" }));
                }
                "area" => {
                    if !text(&view, "record").is_empty() {
                        let mut v = view;
                        put(&mut v, "record", s(""));
                        let cur_page = text(&v, "page");
                        let list_page = match cur_page.as_str() {
                            "project" => "projects",
                            "download" => "downloads",
                            "remote_entry" => "drive",
                            "job" => "jobs",
                            "svc_host" | "svc_route" => "svc",
                            "mcp_tool" => "mcp_tools",
                            "mcp_history_item" => "mcp_media",
                            "monitor_req" => "local_monitor",
                            "traffic_host" | "traffic_exchange" => "traffic",
                            _ => "",
                        };
                        if !list_page.is_empty() {
                            put(&mut v, "page", s(list_page));
                        }
                        put(&mut rc, "view", v);
                    } else if !text(&view, "page").is_empty() {
                        let mut v = view;
                        put(&mut v, "page", s(""));
                        put(&mut rc, "view", v);
                    } else {
                        put(&mut rc, "screen", s("areas"));
                    }
                }
                "areas" | "activity" => put(&mut rc, "screen", s("chat")),
                "chat" => put(&mut rc, "screen", s("home")),
                "pair_confirm" => {
                    put(&mut rc, "pending_pair", Null);
                    put(&mut rc, "screen", s("home"));
                }
                _ => { clear_commit_permit(&mut rc); put(&mut rc, "active", Bool(false)); }
            }
            put(st, "rc", rc);
            Ok(Null)
        }
        "send" | "rc_send" => {
            let msg = if get(inputs, "draft") == &Null {
                text(&rc, "draft")
            } else {
                text(inputs, "draft")
            };
            if msg.trim().is_empty() {
                return Err("Enter a message first".into());
            }
            put(&mut rc, "draft", s(""));
            let running = boolean(&rc, "running");
            put(st, "rc", rc);
            if running {
                send_rc(st, "task", vec![("action", s("guide")), ("text", s(&msg))], true)
            } else {
                send_rc(st, "invoke", vec![("id", s("turns.send")), ("params", obj(vec![("draft", s(&msg))]))], true)
            }
        }
        "cancel" => {
            if boolean(&rc, "running") {
                send_rc(st, "task", vec![("action", s("cancel"))], true)
            } else {
                send_rc(st, "invoke", vec![("id", s("turns.cancel")), ("params", obj(vec![]))], true)
            }
        }
        "new" => send_rc(st, "invoke", vec![("id", s("chats.new")), ("params", obj(vec![]))], true),
        "rc_deny_guide" => {
            let instructions = text(inputs, "deny_instructions");
            if instructions.trim().is_empty() {
                send_rc(st, "invoke", vec![("id", s("approvals.reject")), ("params", obj(vec![]))], true)
            } else {
                send_rc(
                    st,
                    "invoke",
                    vec![
                        ("id", s("approvals.deny_with_instructions")),
                        ("params", obj(vec![("instructions", s(&instructions))])),
                    ],
                    true,
                )
            }
        }
        "rc_pick_result" => {
            let picked_path = text(inputs, "path");
            let data_b64 = text(inputs, "data_base64");
            let mut picked_path = picked_path;
            let size = if !picked_path.is_empty() {
                std::fs::metadata(&picked_path).map_err(|e| format!("Could not read file: {e}"))?.len() as usize
            } else {
                let raw = network::unbase64(&data_b64)?;
                let spool = std::env::temp_dir().join(format!("rllm-rc-upload-{}", rand_token(8)?));
                std::fs::write(&spool, &raw).map_err(|e| format!("Could not stage upload: {e}"))?;
                picked_path = spool.to_string_lossy().into_owned();
                raw.len()
            };
            if size == 0 {
                return Err("Selected file is empty".into());
            }
            let name = text(inputs, "name");
            let cmd = text(inputs, "cmd");
            let key = text(inputs, "key");
            let up_id = rand_token(12)?;
            let params = get(get(&rc, "view"), "form_values").clone();
            put(
                &mut rc,
                "upload",
                obj(vec![
                    ("id", s(&up_id)),
                    ("name", s(if name.is_empty() { "upload.bin" } else { &name })),
                    ("total", Num(size.to_string())),
                    ("offset", Num("0".into())),
                    ("spool", s(&picked_path)),
                    ("data_b64", s(if picked_path.is_empty() { &data_b64 } else { "" })),
                    ("cmd", s(&cmd)),
                    ("key", s(&key)),
                    ("params", params),
                ]),
            );
            put(&mut rc, "note", s("Uploading file to host…"));
            put(st, "rc", rc);
            next_upload_chunk(st)
        }
        _ if action.starts_with("rc_filter:") => {
            let f = &action["rc_filter:".len()..];
            if matches!(f, "all" | "needs_you" | "finished") {
                put(&mut rc, "filter", s(f));
                put(st, "rc", rc);
            }
            Ok(Null)
        }
        _ if action.starts_with("rc_host:") => {
            let i = action["rc_host:".len()..].parse::<usize>().map_err(|_| "Invalid host")?;
            let hosts = array(st, "linked_hosts");
            let peer = hosts.get(i).cloned().ok_or("Host not found")?;
            put(st, "link_peer", peer);
            clear_commit_permit(&mut rc);
            put(&mut rc, "host_index", Num(i.to_string()));
            put(&mut rc, "screen", s("chat"));
            put(&mut rc, "snapshot", obj(vec![]));
            put(&mut rc, "snapshot_rev", s(""));
            put(&mut rc, "catalog", Null);
            put(&mut rc, "catalog_rev", s(""));
            put(st, "rc", rc);
            begin_hello(st)
        }
        _ if action.starts_with("rc_area:") => {
            let id = &action["rc_area:".len()..];
            put(&mut rc, "screen", s("area"));
            put(&mut rc, "view", obj(vec![("area", s(id)), ("page", s("")), ("record", s(""))]));
            put(st, "rc", rc);
            Ok(Null)
        }
        _ if action.starts_with("rc_view:") => {
            let rest = &action["rc_view:".len()..];
            let mut parts = rest.splitn(3, ':');
            let area = parts.next().unwrap_or("");
            let pg = api::decode(parts.next().unwrap_or(""));
            let rec = api::decode(parts.next().unwrap_or(""));
            put(&mut rc, "screen", s("area"));
            put(&mut rc, "view", obj(vec![("area", s(area)), ("page", s(&pg)), ("record", s(&rec))]));
            put(st, "rc", rc);
            Ok(Null)
        }
        _ if action.starts_with("rc_form:") => {
            let (cmd, prefill) = api::split_call(&action["rc_form:".len()..]);
            let area = cmd.split('.').next().unwrap_or("").to_string();
            let mut v = get(&rc, "view").clone();
            if !matches!(v, Obj(_)) {
                v = obj(vec![]);
            }
            if !area.is_empty() {
                put(&mut v, "area", s(&area));
            }
            put(&mut v, "form_cmd", s(&cmd));
            put(&mut v, "form_values", prefill);
            put(&mut rc, "view", v);
            put(&mut rc, "screen", s("form"));
            put(st, "rc", rc);
            Ok(Null)
        }
        _ if action.starts_with("rc_call:") => {
            let (cmd, params) = api::split_call(&action["rc_call:".len()..]);
            send_rc(st, "invoke", vec![("id", s(&cmd)), ("params", params)], true)
        }
        _ if action.starts_with("rc_invoke:") => {
            let cmd = &action["rc_invoke:".len()..];
            let mut params = get(get(&rc, "view"), "form_values").clone();
            if !matches!(params, Obj(_)) {
                params = obj(vec![]);
            }
            // Merge current form inputs for parameters declared by this command.
            if let Some((_, spec)) = api::find(cmd) {
                for p in spec.params {
                    let v = get(inputs, p.key);
                    if *v == Null {
                        continue;
                    }
                    // Blank secret means "keep saved value" — omit it.
                    if matches!(p.kind, api::Kind::Secret) && matches!(v, Str(t) if t.is_empty()) {
                        continue;
                    }
                    put(&mut params, p.key, v.clone());
                }
            }
            send_rc(st, "invoke", vec![("id", s(cmd)), ("params", params)], true)
        }
        _ if action.starts_with("rc_task:") => {
            let act = &action["rc_task:".len()..];
            send_rc(st, "task", vec![("action", s(act))], true)
        }
        _ if action.starts_with("rc_approve:") => {
            let cmd = match &action["rc_approve:".len()..] {
                "once" => "approvals.approve",
                "session" => "approvals.approve_session",
                "always" => "approvals.approve_always",
                "rule" => "approvals.approve_matching_rule",
                "deny" => "approvals.reject",
                _ => return Err("Unknown approval action".into()),
            };
            send_rc(st, "invoke", vec![("id", s(cmd)), ("params", obj(vec![]))], true)
        }
        _ if action.starts_with("rc_pick:") => {
            let rest = &action["rc_pick:".len()..];
            let (cmd, key) = rest.split_once(':').unwrap_or((rest, "file"));
            // Save current form inputs before opening the device file picker.
            let mut v = get(&rc, "view").clone();
            if !matches!(v, Obj(_)) {
                v = obj(vec![]);
            }
            put(&mut v, "form_values", inputs.clone());
            put(&mut rc, "view", v);
            put(st, "rc", rc);
            Ok(obj(vec![("kind", s("rc_file_pick")), ("cmd", s(cmd)), ("key", s(key))]))
        }
        _ if action.starts_with("rc_download:") => {
            let path = api::decode(&action["rc_download:".len()..]);
            put(&mut rc, "download", obj(vec![("path", s(&path)), ("offset", Num("0".into())), ("bytes_b64", s(""))]));
            put(&mut rc, "note", s("Downloading file from host…"));
            put(st, "rc", rc);
            send_rc(st, "download", vec![("path", s(&path)), ("offset", Num("0".into()))], true)
        }
        _ if action.starts_with("branch:") => {
            let idx = &action["branch:".len()..];
            send_rc(st, "invoke", vec![("id", s("chats.branch")), ("params", obj(vec![("index", s(idx))]))], true)
        }
        _ if action.starts_with("choice:") => {
            // Live choice pill tapped inside a remote form.
            if let Some((key, val)) = action["choice:".len()..].split_once(':') {
                let mut v = get(&rc, "view").clone();
                let mut vals = get(&v, "form_values").clone();
                if !matches!(vals, Obj(_)) {
                    vals = obj(vec![]);
                }
                put(&mut vals, key, s(val));
                put(&mut v, "form_values", vals);
                put(&mut rc, "view", v);
                put(st, "rc", rc);
            }
            Ok(Null)
        }
        _ if action.starts_with("check:") => {
            let key = &action["check:".len()..];
            let mut v = get(&rc, "view").clone();
            let mut vals = get(&v, "form_values").clone();
            if !matches!(vals, Obj(_)) {
                vals = obj(vec![]);
            }
            let source = if get(inputs, key) != &Null { inputs } else { &vals };
            let cur = matches!(get(source, key), Bool(true)) || text(source, key) == "true";
            put(&mut vals, key, Bool(!cur));
            put(&mut v, "form_values", vals);
            put(&mut rc, "view", v);
            put(st, "rc", rc);
            Ok(Null)
        }
        _ => Ok(Null),
    }
}

// ------------------------------------------------------------------ UI

fn rc_tabs() -> Json {
    Arr(vec![
        tab("Hosts", "rc_home", "remote"),
        tab("Chat", "rc_chat", "conversation"),
        tab("Settings", "rc_areas", "settings"),
        tab("Files", "rc_area:workspace", "directory"),
        tab("Activity", "rc_activity", "history"),
        tab("Exit", "rc_exit", "back"),
    ])
}

fn home_modal(st: &Json, rc: &Json) -> Json {
    let filter = text(rc, "filter");
    let query = text(rc, "search").to_lowercase();
    let hosts = array(st, "linked_hosts");
    let statuses = get(rc, "hosts_status");
    let mut fields = vec![field_ui("rc_search", "Search hosts", &text(rc, "search"), "text")];
    let mut buttons = vec![
        button("Search", "rc_search"),
        button(if filter == "all" { "All · active" } else { "All" }, "rc_filter:all"),
        button(if filter == "needs_you" { "Needs you · active" } else { "Needs you" }, "rc_filter:needs_you"),
        button(if filter == "finished" { "Finished · active" } else { "Finished" }, "rc_filter:finished"),
    ];
    for (i, h) in hosts.iter().enumerate() {
        let name = text(h, "name");
        let ip = text(h, "ip");
        let st_obj = get(statuses, &ip);
        let badge = {
            let b = text(st_obj, "status");
            if b.is_empty() { "Available".to_string() } else { b }
        };
        let needs = boolean(st_obj, "needs_you");
        let fin = boolean(st_obj, "finished");
        if filter == "needs_you" && !needs {
            continue;
        }
        if filter == "finished" && !fin {
            continue;
        }
        if !query.is_empty() && !name.to_lowercase().contains(&query) && !ip.contains(&query) {
            continue;
        }
        buttons.push(button(&format!("{name} · {badge} ({ip})"), &format!("rc_host:{i}")));
    }
    if cfg!(target_os = "android") {
        buttons.push(button("Scan pairing QR", "rc_qr_scan"));
        let locked_opt = boolean(rc, "lock_enabled");
        buttons.push(button(
            if locked_opt { "Device unlock · On" } else { "Device unlock · Off" },
            "rc_lock_toggle",
        ));
    }
    buttons.push(button("Refresh", "rc_refresh"));
    buttons.push(button("Exit remote", "rc_exit"));
    let note = visible_note(rc);
    if !note.is_empty() {
        fields.insert(0, field_ui("rc_note", "Status", &note, "readonly"));
    }
    modal("Remote hosts", fields, buttons)
}

fn areas_modal(rc: &Json) -> Json {
    let mut buttons = Vec::new();
    for area in api::areas() {
        let data = area_data(rc, area.id);
        let extra = match area.id {
            "chats" => format!("{} chats", array(data, "chats").len()),
            "connections" => format!("{} profiles", array(data, "profiles").len()),
            "agents" => format!("{} agents", array(data, "agents").len()),
            "approvals" => {
                let m = text(data, "permission_mode");
                if m.is_empty() { "Review".into() } else { m }
            }
            "workspace" => {
                let root = text(data, "approval_root");
                if root.is_empty() { "No workspace".into() } else { root }
            }
            _ => format!("{} commands", area.commands.len()),
        };
        buttons.push(button(&format!("{} · {extra}", area.title), &format!("rc_area:{}", area.id)));
    }
    let staged = text(rc, "remote_export_file");
    if !staged.is_empty() {
        buttons.push(button("Download staged export", &format!("rc_download:{}", api::encode(&staged))));
    }
    buttons.push(button("Back to chat", "rc_chat"));
    api::pills("Host controls (all areas)", buttons)
}

fn approval_modal(approvals: &Json) -> Json {
    let pending = get(approvals, "pending");
    let mut fields = vec![
        field_ui("approval_tool", "Requested action", &text(pending, "name"), "readonly"),
    ];
    for (k, label) in [
        ("summary", "Summary"),
        ("reason", "Reason"),
        ("command", "Command"),
        ("directory", "Directory"),
        ("path", "Path"),
        ("arguments", "Arguments"),
        ("diff", "Diff"),
    ] {
        let v = match get(pending, k) {
            Str(t) if !t.is_empty() => t.clone(),
            Null => continue,
            other => other.string(),
        };
        if !v.is_empty() {
            fields.push(field_ui(k, label, &v, "readonly"));
        }
    }
    fields.push(field_ui("deny_instructions", "Optional instructions if denying", "", "multiline"));
    modal(
        "Host needs your approval",
        fields,
        vec![
            button("Allow once", "rc_approve:once"),
            button("Allow for conversation", "rc_approve:session"),
            button("Always allow", "rc_approve:always"),
            button("Allow matching rule", "rc_approve:rule"),
            button("Deny", "rc_approve:deny"),
            button("Deny with instructions", "rc_deny_guide"),
        ],
    )
}

fn activity_modal(rc: &Json) -> Json {
    let items = array(rc, "audit");
    let mut fields = Vec::new();
    if items.is_empty() {
        fields.push(field_ui("empty", "Activity", "No host audit entries yet (requires admin scope).", "readonly"));
    } else {
        let lines: Vec<String> = items
            .iter()
            .take(40)
            .map(|e| {
                format!(
                    "[{}] {} ({}) · {} → {}",
                    text(e, "time"),
                    text(e, "name"),
                    text(e, "scope"),
                    text(e, "command"),
                    text(e, "result")
                )
            })
            .collect();
        fields.push(field_ui("audit_log", "Recent remote commands", &lines.join("\n"), "readonly"));
    }
    modal("Host activity log", fields, vec![button("Refresh", "rc_activity"), button("Back", "rc_back")])
}

/// Renders the native remote controller UI tree in place of the local UI.
pub(crate) fn ui(st: &Json, mut local: Json) -> Json {
    let rc = rc_state(st);
    let peer = current_host(st).unwrap_or_else(|| obj(vec![]));
    let host_label = {
        let n = text(&peer, "name");
        if n.is_empty() { "Remote".to_string() } else { n }
    };
    put(&mut local, "tabs", rc_tabs());
    put(&mut local, "title", s(&format!("Remote · {host_label}")));
    put(&mut local, "can_navigate_back", Bool(true));
    put(&mut local, "busy", Bool(boolean(st, "busy") || boolean(&rc, "running") || boolean(&rc, "queued")));

    let note = text(&rc, "note");
    let issued = number(&rc, "commit_permit_at");
    let permit = if issued > 0 && now_seconds().saturating_sub(issued as i64) >= 120 {
        String::new()
    } else {
        text(&rc, "commit_permit")
    };
    let expired = issued > 0 && now_seconds().saturating_sub(issued as i64) >= 120;
    let note = if expired {
        note.lines().filter(|line| !line.starts_with("Commit permit:")).collect::<Vec<_>>().join("\n")
    } else if permit.is_empty() || note.contains(&permit) {
        note
    } else if note.is_empty() {
        format!("Commit permit: {permit}")
    } else {
        format!("{note}
Commit permit: {permit}")
    };
    if !note.is_empty() {
        put(&mut local, "status", s(&note));
        put(&mut local, "visible_status", s(&note));
    }

    if boolean(&rc, "locked") {
        put(
            &mut local,
            "modal",
            modal(
                "Unlock remote control",
                vec![field_ui("lock", "Protected", "Confirm your device screen lock or biometrics to control linked hosts.", "readonly")],
                vec![button("Unlock", "rc_open"), button("Exit remote", "rc_exit")],
            ),
        );
        return local;
    }

    let screen = text(&rc, "screen");
    let view = get(&rc, "view");
    let chats_data = area_data(&rc, "chats");
    let turns_data = area_data(&rc, "turns");
    let approvals_data = area_data(&rc, "approvals");

    // Populate live conversation messages + streaming text on the underlying chat surface.
    let mut messages = array(chats_data, "messages");
    let stream_text = {
        let t = text(turns_data, "stream_text");
        if t.is_empty() { text(chats_data, "stream_text") } else { t }
    };
    if !stream_text.is_empty() {
        messages.push(obj(vec![
            ("role", s("assistant")),
            ("speaker", s("Streaming…")),
            ("content", s(&stream_text)),
            ("streaming", Bool(true)),
        ]));
    }
    put(&mut local, "messages", Arr(messages));
    put(&mut local, "draft", s(&text(&rc, "draft")));

    // Quick composer menu for conversation actions, pickers, /goal, /loop, attach, dictate.
    let mut menu_items = vec![
        tab("New chat", "new", "addition"),
        tab("Model picker", "rc_form:connections.select", "settings"),
        tab("Agent picker", "rc_form:agents.select_chat_agent", "settings"),
        tab("Answer mode", "rc_form:agents.set_answer_mode", "settings"),
        tab("Agent mode", "rc_form:agents.set_agent_mode", "settings"),
        tab("Permission mode", "rc_form:approvals.set_permission_mode", "settings"),
        tab("Goal (/goal)", "rc_form:turns.goal", "actions"),
        tab("Loop (/loop)", "rc_form:turns.loop", "actions"),
        tab("Attach file", "rc_pick:turns.send:file", "directory"),
        tab("All 12 host areas", "rc_areas", "settings"),
        tab("Refresh", "rc_refresh", "history"),
        tab("Exit remote", "rc_exit", "back"),
    ];
    if cfg!(target_os = "android") {
        menu_items.insert(7, tab("Dictate", "rc_dictate", "actions"));
    }
    put(&mut local, "composer_menu", Arr(menu_items));

    // Live task / subagent status bar rows above chat.
    let mut top_rows = Vec::new();
    let running = boolean(&rc, "running") || boolean(turns_data, "busy");
    if running {
        let del = array(turns_data, "delegation_stack").len();
        let active_tool = text(turns_data, "active_tool");
        let label = if del > 0 {
            format!("Running ({del} subagent(s)) · Tap to pause")
        } else if !active_tool.is_empty() {
            format!("Running {active_tool} · Tap to pause")
        } else {
            "Running on host · Pause".to_string()
        };
        top_rows.push(button(&label, "rc_task:pause"));
        top_rows.push(button("Resume", "rc_task:resume"));
        top_rows.push(button("Stop", "rc_task:cancel"));
    }
    put(&mut local, "rows", Arr(top_rows));

    let active_modal = match screen.as_str() {
        "home" => home_modal(st, &rc),
        "areas" => areas_modal(&rc),
        "activity" => activity_modal(&rc),
        "area" => {
            let area_id = text(view, "area");
            if let Some(area) = api::areas().into_iter().find(|a| a.id == area_id) {
                let data = area_data(&rc, area.id);
                let cat = area_catalog(&rc, area.id);
                (area.screen)(&api::Screen { data, catalog: &cat, view })
            } else {
                areas_modal(&rc)
            }
        }
        "pair_confirm" => {
            let pp = get(&rc, "pending_pair");
            let pname = text(pp, "name");
            let pip = text(pp, "ip");
            let replaces = boolean(pp, "replaces");
            let warn = if replaces {
                format!("Pair with {pname} ({pip})? This will replace your existing saved host at {pip}.")
            } else {
                format!("Pair with {pname} ({pip})?")
            };
            modal(
                "Confirm Host Pairing",
                vec![field_ui("rc_pair_warning", "Pairing", &warn, "readonly")],
                vec![
                    button("Confirm & Pair", "rc_pair_confirm"),
                    button("Cancel", "rc_pair_cancel"),
                ],
            )
        }
        "form" => {
            let cmd = text(view, "form_cmd");
            let area_id = cmd.split('.').next().unwrap_or("");
            let cat = area_catalog(&rc, area_id);
            let vals = get(view, "form_values");
            api::form(&cat, &cmd, vals, None)
        }
        // "chat"
        _ => {
            if boolean(approvals_data, "needs_approval") || get(approvals_data, "pending") != &Null {
                approval_modal(approvals_data)
            } else {
                Null
            }
        }
    };
    let mut active_modal = active_modal;
    let form_values = get(view, "form_values").clone();
    let overlay_ok = matches!(screen.as_str(), "area" | "form");
    if overlay_ok {
    if let Obj(fields) = &form_values {
        if let Arr(modal_fields) = get(&active_modal, "fields") {
            let mut next = modal_fields.clone();
            for field in &mut next {
                let key = text(field, "key");
                if let Some((_, value)) = fields.0.iter().find(|(k, _)| *k == key) {
                    let shown = match value {
                        Str(t) | Num(t) => t.clone(),
                        Bool(b) => b.to_string(),
                        _ => continue,
                    };
                    if text(field, "kind") == "readonly" {
                        continue;
                    }
                    put(field, "value", s(&shown));
                }
            }
            put(&mut active_modal, "fields", Arr(next));
        }
    }
    }
    put(&mut local, "modal", active_modal);
    local
}

#[cfg(test)]
mod controller_tests {
    use super::*;

    #[test]
    fn parses_both_pair_uri_and_legacy_code() {
        let key_b64 = network::b64(&[7u8; 32]);
        let uri = pair_uri("100.64.1.9", &key_b64, "Studio PC");
        assert!(uri.starts_with("rllm://pair?"));
        let (ip, k, name) = parse_pair_code(&uri).unwrap();
        assert_eq!(ip, "100.64.1.9");
        assert_eq!(k, key_b64);
        assert_eq!(name.as_deref(), Some("Studio PC"));

        let (ip2, k2, name2) = parse_pair_code(&format!("192.168.1.5@{key_b64}")).unwrap();
        assert_eq!(ip2, "192.168.1.5");
        assert_eq!(k2, key_b64);
        assert_eq!(name2, None);
    }

    #[test]
    fn controller_handshake_navigation_and_approval_card_render() {
        let key_b64 = network::b64(&[9u8; 32]);
        let mut st = obj(vec![
            ("version", Num("1".into())),
            ("linked_hosts", Arr(vec![obj(vec![("name", s("Lab")), ("ip", s("100.64.0.10")), ("key", s(&key_b64))])])),
        ]);
        let effect = intercept(&mut st, "rc_open", &obj(vec![])).unwrap().unwrap();
        assert_eq!(text(&effect, "kind"), "network");
        assert!(text(&effect, "purpose").starts_with("rc:"));
        assert!(active(&st));

        // Simulate switching to Home, Areas, Activity, and rendering an approval card.
        let _ = intercept(&mut st, "rc_home", &obj(vec![])).unwrap().unwrap();
        let home_ui = ui(&st, obj(vec![]));
        assert_eq!(text(get(&home_ui, "modal"), "title"), "Remote hosts");

        let _ = intercept(&mut st, "rc_areas", &obj(vec![])).unwrap().unwrap();
        let areas_ui = ui(&st, obj(vec![]));
        assert!(text(get(&areas_ui, "modal"), "title").contains("all areas"));

        // Inject a pending approval into the snapshot and verify approval card buttons.
        let mut rc = rc_state(&st);
        put(&mut rc, "screen", s("chat"));
        put(
            &mut rc,
            "snapshot",
            obj(vec![(
                "approvals",
                obj(vec![(
                    "data",
                    obj(vec![
                        ("needs_approval", Bool(true)),
                        ("pending", obj(vec![("name", s("shell")), ("command", s("cargo test"))])),
                    ]),
                )]),
            )]),
        );
        put(&mut st, "rc", rc);
        let chat_ui = ui(&st, obj(vec![]));
        let modal = get(&chat_ui, "modal");
        assert_eq!(text(modal, "title"), "Host needs your approval");
        let events: Vec<String> = array(modal, "buttons").iter().map(|b| text(b, "event")).collect();
        assert!(events.contains(&"rc_approve:once".to_string()));
        assert!(events.contains(&"rc_approve:session".to_string()));
        assert!(events.contains(&"rc_approve:always".to_string()));
        assert!(events.contains(&"rc_approve:rule".to_string()));
        assert!(events.contains(&"rc_approve:deny".to_string()));
        assert!(events.contains(&"rc_deny_guide".to_string()));

        // Exit restores local mode cleanly.
        let _ = intercept(&mut st, "rc_exit", &obj(vec![])).unwrap().unwrap();
        assert!(!active(&st));
    }
}
