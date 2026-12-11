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
                CANCEL.store(false, Ordering::Relaxed);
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
                    CANCEL.store(true, Ordering::Relaxed);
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
        let key = link::key(field(config, "key")?)?;
        match link::open(
            std::str::from_utf8(&body).map_err(|_| "Invalid packet")?,
            &key,
        )
        .and_then(|r| {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_link() {
        for ip in [
            "10.0.0.1",
            "192.168.4.5",
            "172.16.0.1",
            "100.64.0.1",
            "100.127.255.254",
        ] {
            assert!(link::address(ip).is_ok());
        }
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "172.32.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "example.org",
            "1.1.1.1",
            "192.168.1.2/path",
        ] {
            assert!(link::address(ip).is_err());
        }
        let key = [7u8; 32];
        let packet = link::seal(&s("private"), &key).unwrap();
        assert_eq!(link::open(&packet, &key).unwrap(), s("private"));
        assert!(link::open(&packet, &[6u8; 32]).is_err());
        let mut raw = network::unbase64(&packet).unwrap();
        raw[14] ^= 1;
        assert!(link::open(&network::b64(&raw), &key).is_err());
    }

    #[test]
    fn task_controls() {
        let command = |name: &str, previous: &Json| {
            obj(vec![
                ("command", s(name)),
                ("request", s("abc")),
                ("revision", s(&text(previous, "revision"))),
            ])
        };
        let status = || answer(&command("status", &Null)).unwrap();
        let host = obj(vec![("task_host", obj(vec![]))]);
        let effect = obj(vec![("kind", s("network")), ("purpose", s("model"))]);
        assert_eq!(text(&status(), "state"), "Idle");
        let mut first = Task::default();
        assert!(first.step(&host, &effect));
        let running = status();
        let paused = answer(&command("pause", &running)).unwrap();
        assert_eq!(text(&paused, "state"), "Pausing");
        let worker = std::thread::spawn(move || {
            assert!(first.ready());
            first
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
        while text(&status(), "state") != "Paused" {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            text(&answer(&command("resume", &paused)).unwrap(), "state"),
            "Running"
        );
        let first = worker.join().unwrap();
        assert_eq!(
            text(&answer(&command("pause", &running)).unwrap(), "state"),
            "Running"
        );
        let old_cancel = command("cancel", &status());
        drop(first);
        let mut second = Task::default();
        assert!(second.step(&host, &effect));
        assert_eq!(text(&answer(&old_cancel).unwrap(), "state"), "Running");
        assert!(second.ready());
        answer(&command("cancel", &status())).unwrap();
        assert!(!second.ready());
        drop(second);
        assert!(!CANCEL.load(Ordering::Relaxed));
        assert_eq!(text(&status(), "state"), "Idle");
    }
}
