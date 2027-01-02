// Wake-on-LAN magic packet primitive. Pure std: std::net::UdpSocket only.

use crate::{obj, s, Json, Result};
use Json::*;
use std::net::UdpSocket;

/// Parse a MAC address from standard textual forms:
/// - "AA:BB:CC:DD:EE:FF" (colon-separated, case-insensitive)
/// - "aa-bb-cc-dd-ee-ff" (hyphen-separated, case-insensitive)
/// - "AABBCCDDEEFF" (plain hex, case-insensitive)
/// - "aabb.ccdd.eeff" (dot-separated Cisco style, case-insensitive)
///
/// Returns Err with real context on bad MAC.
fn parse_mac(text: &str) -> Result<[u8; 6]> {
    let cleaned = text.replace(':', "").replace('-', "").replace('.', "");
    
    if cleaned.len() != 12 {
        return Err(format!(
            "invalid MAC address '{}': expected 12 hex digits after removing separators (:, -, .), got {}",
            text,
            cleaned.len()
        ));
    }

    let mut mac = [0u8; 6];
    for i in 0..6 {
        let hex_pair = &cleaned[i * 2..i * 2 + 2];
        mac[i] = u8::from_str_radix(hex_pair, 16).map_err(|_| {
            format!(
                "invalid MAC address '{}': non-hex digit in byte {} ('{}')",
                text,
                i + 1,
                hex_pair
            )
        })?;
    }

    Ok(mac)
}

/// Build the 102-byte WOL magic packet:
/// 6 bytes of 0xFF preamble + target MAC (6 bytes) repeated 16 times.
fn build_packet(mac: &[u8; 6]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(102);
    
    // 6-byte preamble of 0xFF
    packet.extend_from_slice(&[0xFFu8; 6]);
    
    // MAC repeated 16 times
    for _ in 0..16 {
        packet.extend_from_slice(mac);
    }
    
    debug_assert_eq!(packet.len(), 102);
    packet
}

/// Default WOL destination: the IPv4 limited broadcast address on port 9.
const DEFAULT_ADDRESS: &str = "255.255.255.255";
const DEFAULT_PORT: u16 = 9;

/// Build the UDP destination "address:port" string the magic packet is sent to.
fn destination(address: &str, port: u16) -> String {
    format!("{}:{}", address, port)
}

/// Report the main entry point for wake_on_lan tool.
///
/// Args:
/// - mac: target MAC address (required)
/// - address: broadcast address (optional, default "255.255.255.255")
/// - port: UDP port (optional, default 9)
pub fn report(args: &Json) -> Result<String> {
    let mac_text = match args {
        Obj(map) => {
            match map.get("mac") {
                Some(Str(t)) => t.as_str(),
                Some(other) => {
                    return Err(format!("argument 'mac' must be a string, got {}", describe_json(other)));
                }
                None => return Err("missing required argument 'mac'".to_string()),
            }
        }
        _ => return Err("arguments must be an object".to_string()),
    };

    let mac = parse_mac(mac_text)?;

    let address = match args {
        Obj(map) => {
            match map.get("address") {
                Some(Str(t)) => t.as_str().to_string(),
                Some(Null) | None => DEFAULT_ADDRESS.to_string(),
                Some(other) => {
                    return Err(format!("argument 'address' must be a string or null, got {}", describe_json(other)));
                }
            }
        }
        _ => unreachable!(),
    };

    let port = match args {
        Obj(map) => {
            match map.get("port") {
                Some(Num(n)) => {
                    let p: u16 = n.parse().map_err(|_| {
                        format!("argument 'port' must be a valid u16, got '{}'", n)
                    })?;
                    p
                }
                Some(Null) | None => DEFAULT_PORT,
                Some(other) => {
                    return Err(format!("argument 'port' must be a number or null, got {}", describe_json(other)));
                }
            }
        }
        _ => unreachable!(),
    };

    let packet = build_packet(&mac);

    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| {
        format!("failed to bind UDP socket: {}", e)
    })?;

    socket.set_broadcast(true).map_err(|e| {
        format!("failed to enable broadcast on UDP socket: {}", e)
    })?;

    let dest = destination(&address, port);
    socket.send_to(&packet, &dest).map_err(|e| {
        format!("failed to send WOL packet to {}: {}", dest, e)
    })?;

    let mac_str = mac.iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":");

    Ok(obj(vec![
        ("ok", Bool(true)),
        ("mac", s(&mac_str)),
        ("address", s(&address)),
        ("port", Num(port.to_string())),
        ("packet_bytes", Num("102".to_string())),
        ("sent", Bool(true)),
    ]).string())
}

/// Describe a Json value for error messages.
fn describe_json(value: &Json) -> String {
    match value {
        Null => "null".to_string(),
        Bool(b) => format!("bool({})", b),
        Num(n) => format!("number({})", n),
        Str(t) => format!("string('{}')", t),
        Arr(_) => "array".to_string(),
        Obj(_) => "object".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_mac_colon() {
        let mac = parse_mac("AA:BB:CC:DD:EE:FF").unwrap();
        assert_eq!(mac, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    }

    #[test]
    fn test_parse_mac_hyphen() {
        let mac = parse_mac("aa-bb-cc-dd-ee-ff").unwrap();
        assert_eq!(mac, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    }

    #[test]
    fn test_parse_mac_plain() {
        let mac = parse_mac("AABBCCDDEEFF").unwrap();
        assert_eq!(mac, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    }

    #[test]
    fn test_parse_mac_dot() {
        let mac = parse_mac("aabb.ccdd.eeff").unwrap();
        assert_eq!(mac, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    }

    #[test]
    fn test_parse_mac_short() {
        let result = parse_mac("AA:BB:CC:DD:EE");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("expected 12 hex digits"));
    }

    #[test]
    fn test_parse_mac_long() {
        let result = parse_mac("AA:BB:CC:DD:EE:FF:00");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("expected 12 hex digits"));
    }

    #[test]
    fn test_parse_mac_bad_hex() {
        let result = parse_mac("GG:HH:II:JJ:KK:LL");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("non-hex digit"));
    }

    #[test]
    fn test_build_packet_known_mac() {
        let mac = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB];
        let packet = build_packet(&mac);
        
        assert_eq!(packet.len(), 102);
        
        // Verify preamble
        assert_eq!(&packet[0..6], &[0xFF; 6]);
        
        // Verify MAC repeated 16 times
        for i in 0..16 {
            let offset = 6 + i * 6;
            assert_eq!(&packet[offset..offset + 6], &mac);
        }
    }

    #[test]
    fn test_build_packet_broadcast_mac() {
        let mac = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        let packet = build_packet(&mac);
        
        assert_eq!(packet.len(), 102);
        assert!(packet.iter().all(|&b| b == 0xFF));
    }

    #[test]
    fn test_broadcast_address_construction() {
        // The default destination is the IPv4 limited broadcast on port 9.
        assert_eq!(destination(DEFAULT_ADDRESS, DEFAULT_PORT), "255.255.255.255:9");
        assert_eq!(DEFAULT_ADDRESS, "255.255.255.255");
        assert_eq!(DEFAULT_PORT, 9);
        // A caller-supplied broadcast address and port build their own destination.
        assert_eq!(destination("192.0.2.255", 7), "192.0.2.255:7");
        assert_eq!(destination("198.51.100.255", 9), "198.51.100.255:9");
    }

    #[test]
    fn test_report_missing_mac() {
        let args = obj(vec![]);
        let result = report(&args);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("missing required argument 'mac'"));
    }

    #[test]
    fn test_report_bad_mac() {
        let args = obj(vec![("mac", s("NOT_A_MAC"))]);
        let result = report(&args);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("invalid MAC address"));
    }

    #[test]
    fn wake_on_lan_delivers_exact_magic_packet_over_mcp_loopback() {
        let _guard = crate::mcp_server::EXCHANGE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let recv = UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp receiver");
        recv.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .expect("set udp timeout");
        let port = recv.local_addr().expect("local addr").port();

        let dir = crate::root_hygiene::test_fixture_root("wol-mcp-proof");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create fixture dir");

        let req = obj(vec![
            ("jsonrpc", s("2.0")),
            ("id", Num("412".into())),
            ("method", s("tools/call")),
            (
                "params",
                obj(vec![
                    ("name", s("wake_on_lan")),
                    (
                        "arguments",
                        obj(vec![
                            ("mac", s("02:11:22:33:44:55")),
                            ("address", s("127.0.0.1")),
                            ("port", Num(port.to_string())),
                        ]),
                    ),
                ]),
            ),
        ]);
        let reply = crate::mcp_server::exchange(&dir, &req.string());
        let parsed = crate::parse(&reply).expect("parse MCP reply");
        let result = parsed.get("result").expect("result present");
        assert_ne!(result.get("isError").ok(), Some(&Bool(true)), "unexpected error: {reply}");

        let mut buf = [0u8; 256];
        let (n, _) = recv.recv_from(&mut buf).expect("receive magic packet on loopback");
        assert_eq!(n, 102, "magic packet must be exactly 102 bytes");
        assert_eq!(&buf[0..6], &[0xFF; 6]);
        let expected_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        for i in 0..16 {
            assert_eq!(&buf[6 + i * 6..12 + i * 6], &expected_mac);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}