mod state_crypto;
mod tls_client;

type Result<T> = std::result::Result<T, String>;

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

fn main() {
    dump_hello();
    let host: String = std::env::args().nth(1).unwrap_or("api.github.com".into());
    let address = match (host.as_str(), std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(443u16)).to_socket_addrs() {
        Ok(mut addrs) => match addrs.next() {
            Some(address) => address,
            None => { println!("no address"); return; }
        },
        Err(error) => { println!("dns: {error}"); return; }
    };
    println!("address: {address}");
    let stream = match TcpStream::connect(address) {
        Ok(stream) => stream,
        Err(error) => { println!("connect: {error}"); return; }
    };
    stream.set_read_timeout(Some(Duration::from_secs(120))).ok();
    let mut link = match tls_client::Client::open(stream, host.as_str()) {
        Ok(link) => link,
        Err(error) => { println!("handshake: {error}"); return; }
    };
    println!("handshake ok");
    let request = format!(
        "GET /repos/sdfowler1977/RLLM/releases/latest HTTP/1.1\r\nHost: {host}\r\nUser-Agent: RLLM-update\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    match link.write(request.as_bytes()) {
        Ok(count) => println!("wrote {count}"),
        Err(error) => { println!("write: {error}"); return; }
    }
    let mut raw = Vec::new();
    match link.read_to_end(&mut raw) {
        Ok(count) => println!("read {count}"),
        Err(error) => { println!("read: {error}"); return; }
    }
    println!("head: {}", String::from_utf8_lossy(&raw[..raw.len().min(300)]));
    if let Some(split) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
        let end = (split + 4 + 32).min(raw.len());
        println!("body hex: {}", raw[split + 4..end].iter().map(|b| format!("{b:02x}")).collect::<String>());
        std::fs::write("/tmp/body.json", &raw[split + 4..]).ok();
    }
    dump_hello();
}
#[allow(dead_code)]
fn dump_hello() {
    let random = [7u8; 32];
    let session = [9u8; 32];
    let xp = [1u8; 32];
    let pp = vec![4u8; 65];
    let hello = tls_client::client_hello("api.github.com", &random, &session, &xp, &pp, &[], None).unwrap();
    println!("{}", hello.iter().map(|b| format!("{b:02x}")).collect::<String>());
}
