//! Roadmap Phase 2: the generic LAN wake primitive.
//!
//! One tool, one job: put a short wake packet on the local network so that a
//! host which is sitting in a low power state may leave it, and then report
//! whether the host answered at all.
//!
//! The packet layout is a published wire format and belongs to the protocol,
//! not to this product: six octets of 0xFF, then the six octet hardware
//! address of the target repeated sixteen times, and, when the caller
//! supplies the six octet activation password the target requires, those six
//! octets appended. The packet travels as user datagrams to the two discard
//! ports the format is defined for, and it is delivered twice: once to the
//! directed broadcast address of the target's own subnet and once to the
//! target's own address, so that a host which ignores broadcast datagrams
//! still receives one.
//!
//! Every address used here comes from the caller or from the operating
//! system's own routing data. The hardware address, the target address, the
//! subnet mask, the optional directed broadcast address and the optional
//! activation password are all arguments. When the caller does not name a
//! broadcast address, the directed broadcast address of the target's subnet
//! is computed from the address and the netmask the operating system reports
//! for the route towards that target. Nothing about a particular device,
//! vendor, site or network is compiled into this file.
//!
//! REA does not control devices. This lane is a transport primitive: it puts
//! bytes on the wire, waits for the network to answer, and reports exactly
//! what it observed. Whether a host should be woken, and the recipe that
//! carries its addresses, belongs to the caller.
//!
//! The reachability poll opens a TCP connection to one of the polled ports of
//! the target. A host that answers one of those ports is reported reachable
//! together with the number of milliseconds that passed between the wake
//! packet leaving and the answer arriving; a host that answers none of them
//! before the deadline is reported unreachable, and no answer is never
//! dressed up as one.

use crate::{obj, s, Json, Result};
use crate::Json::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

/// The names this lane answers to.
pub const TOOLS: &[&str] = &["wake_lan_host"];

/// The two discard ports the wake packet is defined to be delivered to.
const WAKE_PORTS: [u16; 2] = [9, 7];
/// The reachability poll budget when the caller names none.
const DEFAULT_DEADLINE_MS: u64 = 10_000;
/// The longest reachability poll budget a caller may ask for.
const MAX_DEADLINE_MS: u64 = 300_000;
/// The longest one connection attempt may hold the poll.
const DEFAULT_ATTEMPT_MS: u64 = 1_000;
/// The longest one connection attempt may hold the poll.
const MAX_ATTEMPT_MS: u64 = 5_000;
/// The pause between two rounds of the poll.
const POLL_INTERVAL_MS: u64 = 100;

/// What the reachability poll observed.
struct PollOutcome {
    reachable: bool,
    reachable_after_ms: Option<u64>,
    state: String,
}

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "wake_lan_host" => wake_host(args),
        _ => Err(format!("Unknown tool {tool}")),
    }
}

fn wake_host(args: &Json) -> Result<Json> {
    let mac_text = text(args, "mac").trim().to_string();
    if mac_text.is_empty() {
        return Err("mac must be the six octet hardware address of the target.".into());
    }
    let mac = parse_mac(&mac_text)?;
    let password = match value(args, "password") {
        None | Some(Json::Null) => None,
        Some(field) => {
            let raw = field.text().map_err(|_| "password must be text.".to_string())?;
            Some(parse_password(raw.trim())?)
        }
    };

    let host_text = text(args, "host").trim().to_string();
    if host_text.is_empty() {
        return Err("host must be the address of the target.".into());
    }
    let target = resolve_host(&host_text)?;

    let ports = ports_arg(args, "ports", &WAKE_PORTS)?;
    let poll_ports = ports_arg(args, "poll_ports", &ports)?;
    let deadline_ms = number_arg(args, "deadline_ms", DEFAULT_DEADLINE_MS).min(MAX_DEADLINE_MS);
    let attempt_ms = number_arg(args, "attempt_ms", DEFAULT_ATTEMPT_MS).clamp(1, MAX_ATTEMPT_MS);

    let packet = magic_packet(&mac, password.as_ref());
    let (broadcast, broadcast_source) = broadcast_for(&target, args)?;

    let socket = bind_socket(&target)?;
    let mut broadcast_error: Option<String> = None;
    if matches!(target, IpAddr::V4(_)) {
        if let Err(failure) = socket.set_broadcast(true) {
            broadcast_error = Some(format!("broadcast mode could not be enabled: {failure}"));
        }
    }

    let mut rows: Vec<Json> = Vec::new();
    let mut sent_count: u64 = 0;
    let mut failed_count: u64 = 0;

    if let Some(directed) = broadcast {
        for port in &ports {
            let address = directed.to_string();
            match &broadcast_error {
                Some(reason) => {
                    rows.push(send_row(&address, *port, "failed", reason, 0));
                    failed_count += 1;
                }
                None => match socket.send_to(&packet, SocketAddr::new(IpAddr::V4(directed), *port)) {
                    Ok(written) => {
                        rows.push(send_row(&address, *port, "sent", "", written));
                        sent_count += 1;
                    }
                    Err(failure) => {
                        rows.push(send_row(&address, *port, "failed", &format!("send failed: {failure}"), 0));
                        failed_count += 1;
                    }
                },
            }
        }
    }

    let target_address = target.to_string();
    for port in &ports {
        match socket.send_to(&packet, SocketAddr::new(target, *port)) {
            Ok(written) => {
                rows.push(send_row(&target_address, *port, "sent", "", written));
                sent_count += 1;
            }
            Err(failure) => {
                rows.push(send_row(&target_address, *port, "failed", &format!("send failed: {failure}"), 0));
                failed_count += 1;
            }
        }
    }

    let poll = poll_reachability(target, &poll_ports, deadline_ms, attempt_ms);

    let delivery_state = if sent_count == 0 {
        "failed"
    } else if failed_count == 0 {
        "sent"
    } else {
        "partial"
    };

    Ok(obj(vec![
        ("mac", s(&format_mac(&mac))),
        ("host", s(&host_text)),
        ("address", s(&target_address)),
        (
            "broadcast",
            match broadcast {
                Some(directed) => s(&directed.to_string()),
                None => Json::Null,
            },
        ),
        ("broadcast_source", s(&broadcast_source)),
        ("ports", port_list(&ports)),
        ("packet_bytes", Num(packet.len().to_string())),
        (
            "password_bytes",
            Num(password.as_ref().map_or(0, |value| value.len()).to_string()),
        ),
        ("sent", Json::Arr(rows)),
        ("sent_count", Num(sent_count.to_string())),
        ("failed_count", Num(failed_count.to_string())),
        ("delivery_state", s(delivery_state)),
        ("poll_ports", port_list(&poll_ports)),
        ("deadline_ms", Num(deadline_ms.to_string())),
        ("poll_state", s(&poll.state)),
        ("reachable", Json::Bool(poll.reachable)),
        (
            "reachable_after_ms",
            match poll.reachable_after_ms {
                Some(value) => Num(value.to_string()),
                None => Json::Null,
            },
        ),
    ]))
}

/// The wake packet itself: six octets of 0xFF, the hardware address sixteen
/// times over, and the six octet activation password when the caller names
/// one. The packet is 102 octets long, or 108 with a password.
fn magic_packet(mac: &[u8; 6], password: Option<&[u8; 6]>) -> Vec<u8> {
    let mut packet = Vec::with_capacity(102 + 6);
    packet.extend_from_slice(&[0xFF; 6]);
    for _ in 0..16 {
        packet.extend_from_slice(mac);
    }
    if let Some(password) = password {
        packet.extend_from_slice(password);
    }
    packet
}

/// The hardware address of the target, written as six hexadecimal octets.
fn parse_mac(raw: &str) -> Result<[u8; 6]> {
    parse_octets(raw, "mac")
}

/// The activation password of the target, written as six hexadecimal octets.
fn parse_password(raw: &str) -> Result<[u8; 6]> {
    parse_octets(raw, "password")
}

/// Six hexadecimal octets, with the separators left open to the caller.
fn parse_octets(raw: &str, field: &str) -> Result<[u8; 6]> {
    let digits: String = raw
        .trim()
        .chars()
        .filter(|character| !matches!(character, ':' | '-' | '.' | ' '))
        .collect();
    if digits.len() != 12 || !digits.chars().all(|character| character.is_ascii_hexdigit()) {
        return Err(format!(
            "{field} must be six hexadecimal octets, for example 00:11:22:33:44:55."
        ));
    }
    let mut octets = [0u8; 6];
    for (index, octet) in octets.iter_mut().enumerate() {
        *octet = u8::from_str_radix(&digits[index * 2..index * 2 + 2], 16).map_err(|_| {
            format!("{field} must be six hexadecimal octets, for example 00:11:22:33:44:55.")
        })?;
    }
    Ok(octets)
}

/// The hardware address written back in the canonical reading.
fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|octet| format!("{octet:02x}"))
        .collect::<Vec<String>>()
        .join(":")
}

/// The address of the target: an address, or a name the resolver answers.
fn resolve_host(raw: &str) -> Result<IpAddr> {
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(address) = trimmed.parse::<IpAddr>() {
        return Ok(address);
    }
    let mut resolved = (trimmed, 0u16)
        .to_socket_addrs()
        .map_err(|failure| format!("host address resolution failed: {failure}"))?;
    resolved
        .next()
        .map(|address| address.ip())
        .ok_or_else(|| "host has no address".to_string())
}

/// The directed broadcast address of the target's subnet, and where it came
/// from: the caller's own address, the caller's netmask, the netmask the
/// operating system reports for the route to the target, or the limited
/// broadcast address of the protocol.
fn broadcast_for(target: &IpAddr, args: &Json) -> Result<(Option<Ipv4Addr>, String)> {
    if let Some(field) = value(args, "broadcast") {
        let raw = field
            .text()
            .map_err(|_| "broadcast must be an IPv4 address.".to_string())?
            .trim()
            .to_string();
        if !raw.is_empty() {
            let address = raw
                .parse::<Ipv4Addr>()
                .map_err(|_| "broadcast must be an IPv4 address.".to_string())?;
            return Ok((Some(address), "argument".into()));
        }
    }
    let directed = match target {
        IpAddr::V4(address) => *address,
        IpAddr::V6(_) => return Ok((None, "not_applicable".into())),
    };
    if let Some(field) = value(args, "netmask") {
        let raw = field
            .text()
            .map_err(|_| "netmask must be an IPv4 address.".to_string())?
            .trim()
            .to_string();
        if !raw.is_empty() {
            let mask = raw
                .parse::<Ipv4Addr>()
                .map_err(|_| "netmask must be an IPv4 address.".to_string())?;
            return Ok((Some(directed_broadcast(directed, mask)), "netmask".into()));
        }
    }
    if let Some(mask) = route_netmask(directed) {
        return Ok((Some(directed_broadcast(directed, mask)), "route".into()));
    }
    Ok((
        Some(Ipv4Addr::new(255, 255, 255, 255)),
        "limited".into(),
    ))
}

/// The directed broadcast address of the subnet an address sits in.
fn directed_broadcast(address: Ipv4Addr, mask: Ipv4Addr) -> Ipv4Addr {
    let address = u32::from(address);
    let mask = u32::from(mask);
    Ipv4Addr::from(address & mask | !mask)
}

/// The netmask the operating system reports for the route towards an address.
#[cfg(target_os = "linux")]
fn route_netmask(target: Ipv4Addr) -> Option<Ipv4Addr> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    let target = u32::from(target);
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let destination = parse_route_word(fields[1])?;
        let mask = parse_route_word(fields[6])?;
        if mask == 0 {
            continue;
        }
        if target & mask != destination & mask {
            continue;
        }
        let bits = mask.count_ones();
        let better = match &best {
            Some((held_bits, _)) => bits > *held_bits,
            None => true,
        };
        if better {
            best = Some((bits, Ipv4Addr::from(mask)));
        }
    }
    best.map(|(_, mask)| mask)
}

/// The netmask the operating system reports for the route towards an address.
#[cfg(not(target_os = "linux"))]
fn route_netmask(_target: Ipv4Addr) -> Option<Ipv4Addr> {
    None
}

/// One address and mask as the route table writes them.
#[cfg(target_os = "linux")]
fn parse_route_word(raw: &str) -> Option<u32> {
    u32::from_str_radix(raw, 16).ok().map(|word| word.swap_bytes())
}

/// The datagram socket the wake packet leaves through.
fn bind_socket(target: &IpAddr) -> Result<UdpSocket> {
    match target {
        IpAddr::V4(_) => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .map_err(|failure| format!("the wake socket could not be opened: {failure}")),
        IpAddr::V6(_) => UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
            .map_err(|failure| format!("the wake socket could not be opened: {failure}")),
    }
}

/// The reachability poll: a TCP connection to one of the polled ports of the
/// target, retried until the deadline passes.
fn poll_reachability(
    target: IpAddr,
    ports: &[u16],
    deadline_ms: u64,
    attempt_ms: u64,
) -> PollOutcome {
    if ports.is_empty() || deadline_ms == 0 {
        return PollOutcome {
            reachable: false,
            reachable_after_ms: None,
            state: "skipped".into(),
        };
    }
    let targets: Vec<SocketAddr> = ports
        .iter()
        .map(|port| SocketAddr::new(target, *port))
        .collect();
    let started = Instant::now();
    let budget = Duration::from_millis(deadline_ms);
    loop {
        let elapsed = started.elapsed();
        if elapsed >= budget {
            break;
        }
        let remaining = budget - elapsed;
        let attempt = Duration::from_millis(
            attempt_ms
                .min(remaining.as_millis() as u64)
                .max(1),
        );
        for address in &targets {
            if TcpStream::connect_timeout(address, attempt).is_ok() {
                return PollOutcome {
                    reachable: true,
                    reachable_after_ms: Some(started.elapsed().as_millis() as u64),
                    state: "answered".into(),
                };
            }
        }
        let elapsed = started.elapsed();
        if elapsed >= budget {
            break;
        }
        let pause = Duration::from_millis(POLL_INTERVAL_MS).min(budget - elapsed);
        std::thread::sleep(pause);
    }
    PollOutcome {
        reachable: false,
        reachable_after_ms: None,
        state: "timeout".into(),
    }
}

/// One row of the delivery report.
fn send_row(target: &str, port: u16, state: &str, detail: &str, written: usize) -> Json {
    obj(vec![
        ("target", s(target)),
        ("port", Num(port.to_string())),
        ("transport", s("udp")),
        ("bytes", Num(written.to_string())),
        ("state", s(state)),
        ("detail", s(detail)),
    ])
}

/// A list of port numbers.
fn port_list(ports: &[u16]) -> Json {
    Json::Arr(
        ports
            .iter()
            .map(|port| Num(port.to_string()))
            .collect::<Vec<Json>>(),
    )
}

/// The value of one argument, when the arguments are an object.
fn value<'a>(args: &'a Json, key: &str) -> Option<&'a Json> {
    match args {
        Obj(map) => map.get(key),
        _ => None,
    }
}

/// The text of one argument, or the empty string.
fn text<'a>(args: &'a Json, key: &str) -> &'a str {
    value(args, key)
        .and_then(|field| field.text().ok())
        .unwrap_or("")
}

/// One unsigned argument, or the default.
fn number_arg(args: &Json, key: &str, default: u64) -> u64 {
    value(args, key)
        .and_then(|field| match field {
            Json::Num(raw) | Json::Str(raw) => raw.trim().parse::<u64>().ok(),
            _ => None,
        })
        .unwrap_or(default)
}

/// One list of port numbers: an array of numbers, or a comma separated text.
fn ports_arg(args: &Json, key: &str, default: &[u16]) -> Result<Vec<u16>> {
    let field = match value(args, key) {
        None => return Ok(default.to_vec()),
        Some(field) => field,
    };
    let refusal = || format!("{key} must be port numbers from 1 to 65535.");
    let mut ports: Vec<u16> = Vec::new();
    match field {
        Json::Arr(entries) => {
            for entry in entries {
                let raw = match entry {
                    Json::Num(raw) | Json::Str(raw) => raw.trim().to_string(),
                    _ => return Err(refusal()),
                };
                ports.push(parse_port(&raw).ok_or_else(refusal)?);
            }
        }
        Json::Str(raw) => {
            for part in raw.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                ports.push(parse_port(part).ok_or_else(refusal)?);
            }
        }
        _ => return Err(refusal()),
    }
    Ok(ports)
}

/// One port number, when it names one.
fn parse_port(raw: &str) -> Option<u16> {
    raw.parse::<u64>().ok().filter(|port| (1..=65535).contains(port)).map(|port| port as u16)
}

#[cfg(test)]
mod lan_wake_tests {
    use super::*;
    use std::net::TcpListener;

    fn sample_mac() -> [u8; 6] {
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]
    }

    #[test]
    fn the_packet_is_six_octets_of_ff_then_sixteen_copies_of_the_hardware_address() {
        let mac = sample_mac();
        let packet = magic_packet(&mac, None);
        assert_eq!(packet.len(), 102);
        assert!(
            packet[..6].iter().all(|octet| *octet == 0xFF),
            "the packet opens with six octets of 0xFF"
        );
        for copy in 0..16 {
            let start = 6 + copy * 6;
            assert_eq!(
                &packet[start..start + 6],
                &mac[..],
                "copy {copy} of the hardware address is the hardware address"
            );
        }
    }

    #[test]
    fn the_activation_password_is_appended_as_six_more_octets() {
        let mac = sample_mac();
        let password = [0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F];
        let packet = magic_packet(&mac, Some(&password));
        assert_eq!(packet.len(), 108);
        assert_eq!(&packet[102..108], &password[..]);
    }

    #[test]
    fn an_invalid_hardware_address_is_rejected() {
        for bad in [
            "",
            "00:11:22:33:44",
            "00:11:22:33:44:55:66",
            "00:11:22:33:44:5",
            "zz:11:22:33:44:55",
            "00:11:22:33:44:gg",
            "0x001122334455",
        ] {
            assert!(
                parse_mac(bad).is_err(),
                "{bad} is not a hardware address and must be refused"
            );
        }
        assert!(parse_mac("00:11:22:33:44:55").is_ok());
        assert!(parse_mac("00-11-22-33-44-55").is_ok());
        assert!(parse_mac("001122334455").is_ok());
    }

    #[test]
    fn an_invalid_activation_password_is_rejected() {
        assert!(parse_password("00:11:22:33:44").is_err());
        assert!(parse_password("00:11:22:33:44:55:66").is_err());
        assert!(parse_password("zz:11:22:33:44:55").is_err());
        assert!(parse_password("00:11:22:33:44:55").is_ok());
    }

    #[test]
    fn a_zero_deadline_returns_without_waiting() {
        let args = obj(vec![
            ("mac", s("00:11:22:33:44:55")),
            ("host", s("127.0.0.1")),
            ("broadcast", s("127.0.0.1")),
            ("deadline_ms", Num("0".into())),
        ]);
        let started = Instant::now();
        let answer = call("wake_lan_host", &args).expect("the wake call answers");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(1000),
            "a zero deadline returns at once, took {elapsed:?}"
        );
        assert_eq!(
            answer.get("poll_state").unwrap().text().unwrap(),
            "skipped",
            "a zero deadline skips the poll"
        );
        assert!(
            matches!(answer.get("reachable_after_ms").unwrap(), Json::Null),
            "a skipped poll reports no answer and never a zero"
        );
    }

    #[test]
    fn a_loopback_receiver_gets_the_packet_and_the_host_is_reported_reachable() {
        let receiver = UdpSocket::bind(("127.0.0.1", 0)).expect("the loopback receiver binds");
        receiver
            .set_read_timeout(Some(Duration::from_millis(5000)))
            .expect("the receiver timeout is set");
        let receiver_port = receiver.local_addr().expect("the receiver has an address").port();
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("the loopback listener binds");
        let listener_port = listener.local_addr().expect("the listener has an address").port();

        let args = obj(vec![
            ("mac", s("00:11:22:33:44:55")),
            ("host", s("127.0.0.1")),
            ("broadcast", s("127.0.0.1")),
            ("ports", Json::Arr(vec![Num(receiver_port.to_string())])),
            ("poll_ports", Json::Arr(vec![Num(listener_port.to_string())])),
            ("deadline_ms", Num("5000".into())),
        ]);
        let answer = call("wake_lan_host", &args).expect("the wake call answers");

        let expected = magic_packet(&sample_mac(), None);
        let mut buffer = [0u8; 256];
        let (count, source) = receiver.recv_from(&mut buffer).expect("the packet arrives");
        assert_eq!(&buffer[..count], &expected[..], "the receiver gets the packet");
        assert_eq!(
            source.ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "the packet left this host"
        );
        assert!(
            receiver_port > 0,
            "the receiver holds the port the packet was sent to"
        );
        let (count, _) = receiver.recv_from(&mut buffer).expect("the second packet arrives");
        assert_eq!(
            &buffer[..count],
            &expected[..],
            "the directed address and the broadcast address each carry the packet"
        );

        assert_eq!(answer.get("reachable").unwrap(), &Json::Bool(true));
        let reported = answer.get("reachable_after_ms").unwrap();
        assert!(
            matches!(reported, Json::Num(raw) if raw.parse::<u64>().is_ok()),
            "the answered poll reports the milliseconds that passed: {reported:?}"
        );
        assert_eq!(answer.get("poll_state").unwrap().text().unwrap(), "answered");
        assert!(
            matches!(answer.get("sent_count").unwrap(), Json::Num(raw) if raw == "2"),
            "the packet left for the directed address and for the broadcast address"
        );
        assert!(
            matches!(answer.get("failed_count").unwrap(), Json::Num(raw) if raw == "0"),
            "no delivery was refused"
        );
    }

    #[test]
    fn the_directed_broadcast_address_follows_the_netmask() {
        let address = Ipv4Addr::new(192, 168, 4, 34);
        let mask = Ipv4Addr::new(255, 255, 255, 0);
        assert_eq!(
            directed_broadcast(address, mask),
            Ipv4Addr::new(192, 168, 4, 255)
        );
    }

    #[test]
    fn the_lane_names_its_tool_and_refuses_another() {
        assert_eq!(TOOLS, &["wake_lan_host"]);
        assert!(call("wake_lan_other", &Json::Null).is_err());
    }
}
