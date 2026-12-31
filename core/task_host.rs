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
    stop();
    let host = get(state, "task_host");
    let mut report = Vec::new();
    let mut listening = false;
    if link::key(&text(host, "key")).is_ok() {
        for (name, slot) in [("tail", &TAIL), ("lan_ip", &LAN)] {
            let ip = text(host, name);
            if ip.is_empty() {
                continue;
            }
            let config = obj(vec![
                ("listen", s(&ip)),
                ("port", Num(link::PORT.to_string())),
                ("key", get(host, "key").clone()),
                (
                    "devices",
                    Arr(match get(host, "devices") {
                        Arr(list) => list.iter().map(|d| get(d, "key").clone()).collect(),
                        _ => Vec::new(),
                    }),
                ),
            ]);
            let status = start_service(&config, slot);
            listening |= status.starts_with("Listening on ");
            report.push(status);
        }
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

fn answer(request: &Json) -> Result<Json> {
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
        );
    };
    let mut prefix = "";
    if matches!(command, "pause" | "resume" | "cancel") {
        if field(request, "revision")? != r.revision || r.cancelling {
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
    )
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
        // The shared code and each paired device's own code. Revoking a device
        // removes its key from the listener configuration.
        let mut keys = vec![link::key(field(config, "key")?)?];
        if let Arr(devices) = get(config, "devices") {
            for device in devices {
                if let Ok(key) = device.text().map_err(|_| ()).and_then(|k| link::key(k).map_err(|_| ())) {
                    keys.push(key);
                }
            }
        }
        let mut key = keys[0];
        let opened = keys
            .iter()
            .find_map(|k| link::open(packet, k).ok().map(|r| (r, *k)))
            .map(|(r, k)| {
                key = k;
                r
            })
            .ok_or_else(|| "Unknown link key".to_string());
        match opened
        .and_then(|r| {
            if text(&r, "command") == "ui" && boolean(&r, "wait") {
                let want = text(&r, "ui_rev");
                for _ in 0..30 {
                    if session::ui_revision() != want {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            let info = answer(&r)?;
            if boolean(&info, "accepted") && boolean(&info, "queued") {
                for _ in 0..15 {
                    std::thread::sleep(std::time::Duration::from_millis(40));
                    if session::delivered(&text(&info, "revision")) {
                        let mut update = answer(&obj(vec![
                            ("request", get(&r, "request").clone()),
                            ("session", Bool(true)),
                            ("command", s("status")),
                        ]))?;
                        put(&mut update, "accepted", Bool(true));
                        return Ok(update);
                    }
                }
            }
            Ok(info)
        }) {
            Ok(info) => gateway::reply(200, s(&link::seal(&info, &key)?)),
            Err(_) => gateway::reply(401, Null),
        }
    };
    write_gateway_http(stream, &response)
}

