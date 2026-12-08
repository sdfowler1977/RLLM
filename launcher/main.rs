// RLLM host command. Opens the product's standalone GUI window, reports the
// installed build, and updates the harness from the GitHub release feed.
// TLS, trust anchors and crypto come from the product's own tls_client/
// state_crypto modules; no external program carries product work.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

mod state_crypto;
mod tls_client;

type Result<T> = std::result::Result<T, String>;

extern "C" {
    fn isatty(fd: i32) -> i32;
}

fn on_tty(fd: i32) -> bool {
    unsafe { isatty(fd) != 0 }
}

fn fail(message: String) -> ! {
    eprintln!("RLLM: {message}");
    std::process::exit(1);
}

fn app_dir() -> PathBuf {
    let home = env::var("HOME").unwrap_or_else(|_| "/root".into());
    Path::new(&home).join(".local/lib/RLLM")
}

fn harness_path() -> PathBuf {
    app_dir().join("RLLM-Desktop")
}

fn gui_path() -> PathBuf {
    app_dir().join("RLLM-Gui")
}

fn stamp_path() -> PathBuf {
    app_dir().join("version")
}

fn arch_asset_name() -> String {
    let arch = env::consts::ARCH;
    let suffix = if arch == "aarch64" { "aarch64" } else { "x86_64" };
    format!("RLLM-Desktop-linux-{suffix}")
}

// ---------------------------------------------------------------- json

#[derive(Clone)]
enum Json {
    Null,
    Text(String),
    Items(Vec<Json>),
    Fields(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Fields(entries) => entries.iter().find(|(name, _)| name == key).map(|(_, value)| value),
            _ => None,
        }
    }
    fn text(&self) -> Option<&str> {
        match self {
            Json::Text(value) => Some(value),
            _ => None,
        }
    }
    fn items(&self) -> Option<&Vec<Json>> {
        match self {
            Json::Items(items) => Some(items),
            _ => None,
        }
    }
}

struct Cursor {
    bytes: Vec<u8>,
    at: usize,
}

impl Cursor {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }
    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }
    fn expect(&mut self, byte: u8) -> Option<()> {
        if self.peek() == Some(byte) {
            self.at += 1;
            Some(())
        } else {
            None
        }
    }
    fn string(&mut self) -> Option<String> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            let byte = self.peek()?;
            self.at += 1;
            match byte {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let escaped = self.peek()?;
                    self.at += 1;
                    match escaped {
                        b'u' => {
                            // only escape form needed for this feed: plain BMP text
                            let mut code = 0u32;
                            for _ in 0..4 {
                                let digit = self.peek()?;
                                self.at += 1;
                                code = code * 16 + u32::from((digit as char).to_digit(16)?);
                            }
                            out.push(char::from_u32(code).unwrap_or('?') as u8);
                        }
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        other => out.push(other),
                    }
                }
                _ => out.push(byte),
            }
        }
    }
    fn value(&mut self) -> Option<Json> {
        self.skip_space();
        match self.peek()? {
            b'{' => {
                self.at += 1;
                let mut entries = Vec::new();
                loop {
                    self.skip_space();
                    if self.peek() == Some(b'}') {
                        self.at += 1;
                        return Some(Json::Fields(entries));
                    }
                    if self.peek() == Some(b',') {
                        self.at += 1;
                    }
                    let key = self.string()?;
                    self.skip_space();
                    self.expect(b':')?;
                    let value = self.value()?;
                    entries.push((key, value));
                }
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_space();
                    if self.peek() == Some(b']') {
                        self.at += 1;
                        return Some(Json::Items(items));
                    }
                    items.push(self.value()?);
                    self.skip_space();
                    if self.peek() == Some(b',') {
                        self.at += 1;
                    }
                }
            }
            b'"' => Some(Json::Text(self.string()?)),
            b't' => {
                self.at += 4;
                Some(Json::Text(String::new()))
            }
            b'f' => {
                self.at += 5;
                Some(Json::Null)
            }
            b'n' => {
                self.at += 4;
                Some(Json::Null)
            }
            _ => {
                let start = self.at;
                while matches!(self.peek(), Some(b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')) {
                    self.at += 1;
                }
                if start == self.at {
                    return None;
                }
                Some(Json::Text(
                    String::from_utf8(self.bytes[start..self.at].to_vec()).ok()?,
                ))
            }
        }
    }
}

fn parse_json(text: &[u8]) -> Option<Json> {
    let mut cursor = Cursor { bytes: text.to_vec(), at: 0 };
    cursor.value()
}

// ---------------------------------------------------------------- sha256

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut padded = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for block in padded.chunks(64) {
        let mut words = [0u32; 64];
        for (index, word) in block.chunks(4).enumerate() {
            words[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7) ^ words[index - 15].rotate_right(18) ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17) ^ words[index - 2].rotate_right(19) ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let mut working: [u32; 8] = state;
        for index in 0..64 {
            let s1 = working[4].rotate_right(6) ^ working[4].rotate_right(11) ^ working[4].rotate_right(25);
            let ch = (working[4] & working[5]) ^ ((!working[4]) & working[6]);
            let temp1 = working[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA_K[index])
                .wrapping_add(words[index]);
            let s0 = working[0].rotate_right(2) ^ working[0].rotate_right(13) ^ working[0].rotate_right(22);
            let maj = (working[0] & working[1]) ^ (working[0] & working[2]) ^ (working[1] & working[2]);
            let temp2 = s0.wrapping_add(maj);
            working[7] = working[6];
            working[6] = working[5];
            working[5] = working[4];
            working[4] = working[3].wrapping_add(temp1);
            working[3] = working[2];
            working[2] = working[1];
            working[1] = working[0];
            working[0] = temp1.wrapping_add(temp2);
        }
        for (slot, value) in state.iter_mut().zip(working.iter()) {
            *slot = slot.wrapping_add(*value);
        }
    }
    let mut out = [0u8; 32];
    for index in 0..8 {
        out[index * 4..index * 4 + 4].copy_from_slice(&state[index].to_be_bytes());
    }
    out
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// ---------------------------------------------------------------- https

struct Response {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

struct Target {
    host: String,
    port: u16,
    path: String,
}

fn parse_target(url: &str) -> Option<Target> {
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = match rest.find('/') {
        Some(split) => (&rest[..split], &rest[split..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok()?),
        None => (authority, 443),
    };
    if host.is_empty() {
        return None;
    }
    Some(Target { host: host.to_string(), port, path: path.to_string() })
}

fn request_once(target: &Target) -> Option<Response> {
    let address = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .ok()?
        .next()?;
    let stream = TcpStream::connect(address).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(120))).ok();
    let mut link = tls_client::Client::open(stream, &target.host).ok()?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: RLLM-update\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        target.path, target.host
    );
    link.write(request.as_bytes()).ok()?;
    let mut raw = Vec::new();
    link.read_to_end(&mut raw).ok()?;
    let split = raw.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = raw[split + 4..].to_vec();
    let mut status = 0u16;
    let mut location = None;
    for line in head.lines() {
        if let Some(rest) = line.strip_prefix("HTTP/") {
            status = rest.split_whitespace().nth(1)?.parse().ok()?;
        } else if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("location") {
                location = Some(value.trim().to_string());
            }
        }
    }
    Some(Response { status, location, body })
}

fn https_get(url: &str) -> Option<Response> {
    let mut current = url.to_string();
    for _ in 0..6 {
        let target = parse_target(&current)?;
        let response = request_once(&target)?;
        match response.status {
            301 | 302 | 307 | 308 => match &response.location {
                Some(next) => {
                    if next.starts_with("http") {
                        current = next.clone();
                    } else {
                        current = format!("https://{}{}", target.host, next);
                    }
                }
                None => return Some(response),
            },
            200 => return Some(response),
            _ => return Some(response),
        }
    }
    None
}

// ---------------------------------------------------------------- commands

fn version() {
    match fs::read_to_string(stamp_path()) {
        Ok(text) => println!("RLLM {}", text.trim()),
        Err(_) if harness_path().is_file() => println!("RLLM installed (no version stamp)"),
        Err(_) => println!("RLLM: not installed"),
    }
}

fn update() -> i32 {
    let release = match https_get("https://api.github.com/repos/sdfowler1977/RLLM/releases/latest") {
        Some(response) if response.status == 200 => response.body,
        Some(response) => fail(format!("release feed returned status {}", response.status)),
        None => fail("could not reach the GitHub releases feed".into()),
    };
    let document = parse_json(&release).ok_or_else(|| "release feed is not readable JSON".to_string());
    let document = match document {
        Ok(document) => document,
        Err(message) => fail(message),
    };
    let tag = document.get("tag_name").and_then(Json::text).unwrap_or("unknown").to_string();
    let wanted = arch_asset_name();
    let asset = document
        .get("assets")
        .and_then(Json::items)
        .and_then(|items| items.iter().find(|entry| entry.get("name").and_then(Json::text) == Some(wanted.as_str())));
    let asset = match asset {
        Some(asset) => asset,
        None => fail(format!("release {tag} carries no {wanted} asset")),
    };
    let digest = asset.get("digest").and_then(Json::text).unwrap_or("").trim_start_matches("sha256:").to_string();
    let download = match asset.get("browser_download_url").and_then(Json::text) {
        Some(url) => url.to_string(),
        None => fail("release asset carries no download url".into()),
    };
    let installed = fs::read_to_string(stamp_path()).unwrap_or_default();
    if !digest.is_empty() && installed.contains(&format!(" {digest}")) {
        println!("RLLM is already up to date ({tag}).");
        return 0;
    }
    if digest.is_empty() && installed.starts_with(&tag) {
        println!("RLLM is already up to date ({tag}).");
        return 0;
    }
    println!("Downloading {wanted} from {tag} ...");
    let response = match https_get(&download) {
        Some(response) if response.status == 200 => response,
        Some(response) => fail(format!("download returned status {}", response.status)),
        None => fail("download failed".into()),
    };
    if !digest.is_empty() {
        let actual = hex_digest(&sha256(&response.body));
        if actual != digest {
            fail("downloaded build does not match the published digest".into());
        }
    }
    let directory = app_dir();
    fs::create_dir_all(&directory).ok();
    let temporary = directory.join("RLLM-Desktop.new");
    let mut file = fs::File::create(&temporary).unwrap_or_else(|error| fail(error.to_string()));
    file.write_all(&response.body).unwrap_or_else(|error| fail(error.to_string()));
    file.sync_all().ok();
    drop(file);
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755)).ok();
    fs::rename(&temporary, harness_path()).unwrap_or_else(|error| fail(error.to_string()));
    fs::write(stamp_path(), format!("{tag} {digest}\n")).ok();
    println!("RLLM updated to {tag}.");
    0
}

fn launch(arguments: &[String]) -> ! {
    if !arguments.is_empty() {
        // A piping caller owns the stdio: become the harness with its flags.
        let harness = harness_path();
        if !harness.is_file() {
            fail(format!("not installed at {} — run: RLLM update", harness.display()));
        }
        let error = Command::new(&harness).args(arguments).exec();
        fail(error.to_string());
    }
    // Standalone launch: the product window owns the screen. No terminal and
    // no shell carry it; the GUI is detached so the caller's session never
    // holds or owns the window.
    let gui = gui_path();
    if !gui.is_file() {
        fail(format!(
            "GUI is not installed at {} — rebuild from the repo with launcher/build.sh",
            gui.display()
        ));
    }
    match Command::new(&gui)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
    {
        Ok(_) => std::process::exit(0),
        Err(spawn_error) => fail(format!("GUI launch failed: {spawn_error}")),
    }
}

fn main() {
    let arguments: Vec<String> = env::args().skip(1).collect();
    match arguments.first().map(String::as_str) {
        Some("update") => {
            let outcome = update();
            std::process::exit(outcome);
        }
        Some("version") => version(),
        Some("console") => {
            // Explicit shell mode: the stdio harness on the current terminal.
            let harness = harness_path();
            if !harness.is_file() {
                fail(format!("not installed at {} — run: RLLM update", harness.display()));
            }
            let error = Command::new(&harness).exec();
            fail(error.to_string());
        }
        _ => launch(&arguments),
    }
}