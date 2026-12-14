#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
extern crate self as rea_native;
#[path = "../core/rea_cabi_stub.rs"]
mod rea_cabi_stub;
include!("../core/lib.rs");
#[path = "../core/tls_client.rs"]
mod tlsc;
pub fn exchange(root: &std::path::Path, line: &str) -> String { rea_cabi_stub::exchange(root, line) }

#[path = "twin/check_report.rs"]
mod check_report;

fn offline_checks() {
    let raw = r#"{"event":"ed.installedApp.get","token":"super-secret-token"}"#;
    let out = redact(raw);
    assert!(out.contains("\"token\":\"<redacted len="), "{out}");
    assert!(!out.contains("super-secret-token"), "{out}");
    assert!(out.contains("ed.installedApp.get"), "{out}");
    let plain = r#"{"event":"ms.channel.connect"}"#;
    assert_eq!(redact(plain), plain);
    check_report::publish("samsung_wss_live", &[
        "a token field is replaced",
        "the token value is not kept",
        "the surrounding payload stays",
        "a payload with no token is unchanged",
    ]);
}
use std::io::{Read as _R, Write as _W};
fn frame_text(c: &mut tlsc::Client) -> std::result::Result<String, String> {
    let mut h = [0u8; 2];
    c.read_exact(&mut h).map_err(|e| format!("read: {e}"))?;
    let mut len = (h[1] & 0x7f) as usize;
    if len == 126 { let mut b = [0u8; 2]; c.read_exact(&mut b).map_err(|e| e.to_string())?; len = u16::from_be_bytes(b) as usize; }
    else if len == 127 { let mut b = [0u8; 8]; c.read_exact(&mut b).map_err(|e| e.to_string())?; len = u64::from_be_bytes(b) as usize; }
    if len > 1 << 20 { return Err("frame too large".into()); }
    let mut body = vec![0u8; len];
    c.read_exact(&mut body).map_err(|e| e.to_string())?;
    Ok(format!("opcode={} {}", h[0] & 0x0f, String::from_utf8_lossy(&body)))
}
fn redact(s: &str) -> String {
    if let Some(i) = s.find("\"token\":\"") { let rest = &s[i + 9..]; let end = rest.find('"').unwrap_or(rest.len()); return format!("{}\"token\":\"<redacted len={}>\"{}", &s[..i], end, &rest[end..]); }
    s.to_string()
}
fn main() {
    let pem_arg = std::env::args().nth(2);
    let Some(pem_path) = pem_arg else {
        offline_checks();
        return;
    };
    let host = std::env::args().nth(1).unwrap_or_else(|| "192.168.4.28".into());
    let pem = std::fs::read(pem_path).expect("pem");
    let addr = format!("{host}:8002");
    let s = std::net::TcpStream::connect(&addr).expect("tcp");
    match tlsc::Client::open_with_anchor(s, &host, &pem) { Ok(_) => println!("OPEN_WITH_ANCHOR=ok"), Err(e) => println!("OPEN_WITH_ANCHOR=err: {e}") }
    let s = std::net::TcpStream::connect(&addr).expect("tcp");
    let mut c = match tlsc::Client::open_pinned_leaf(s, &host, &pem) { Ok(c) => { println!("OPEN_PINNED_LEAF=ok (exact leaf pin, CertificateVerify checked)"); c } Err(e) => { println!("OPEN_PINNED_LEAF=err: {e}"); return; } };
    let s2 = std::net::TcpStream::connect(&addr).expect("tcp");
    let bad = std::fs::read(std::env::args().nth(3).expect("wrong pem path")).expect("wrong pem");
    match tlsc::Client::open_pinned_leaf(s2, &host, &bad) { Ok(_) => println!("WRONG_PIN=accepted (BAD)"), Err(e) => println!("WRONG_PIN=rejected: {e}") }
    c.set_read_timeout(Some(std::time::Duration::from_secs(40)));
    let req = format!("GET /api/v2/channels/samsung.remote.control?name=UkxMTQ== HTTP/1.1\r\nHost: {host}:8002\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    c.write_all(req.as_bytes()).expect("write");
    let mut head = Vec::new(); let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 { if c.read(&mut b).unwrap_or(0) == 0 { break; } head.push(b[0]); }
    println!("WS_HANDSHAKE={}", String::from_utf8_lossy(&head).lines().next().unwrap_or(""));
    for _ in 0..3 { match frame_text(&mut c) { Ok(t) => println!("WS_FRAME={}", redact(&t)), Err(e) => { println!("WS_READ_END={e}"); break; } } }
}