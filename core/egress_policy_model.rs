//! Owner egress list. Record mode never refuses a dial. Enforce mode refuses
//! one unlisted host and leaves every other call alone.

pub const MAX_ENTRIES: usize = 64;
pub const MAX_LOG: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Record,
    Enforce,
}

impl Mode {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "record" => Some(Mode::Record),
            "enforce" => Some(Mode::Enforce),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Record => "record",
            Mode::Enforce => "enforce",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Host,
    Suffix,
    Cidr,
    Any,
}

impl Kind {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "host" => Some(Kind::Host),
            "suffix" => Some(Kind::Suffix),
            "cidr" => Some(Kind::Cidr),
            "any" => Some(Kind::Any),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Host => "host",
            Kind::Suffix => "suffix",
            Kind::Cidr => "cidr",
            Kind::Any => "any",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub kind: Kind,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub host: String,
    pub allowed: bool,
    pub refused: bool,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct Book {
    pub mode: Mode,
    pub entries: Vec<Entry>,
    pub log: Vec<Decision>,
}

impl Book {
    pub fn open() -> Self {
        Self { mode: Mode::Record, entries: Vec::new(), log: Vec::new() }
    }

    pub fn decide(&self, host: &str) -> Decision {
        let host = host.trim().to_ascii_lowercase();
        if host.is_empty() {
            return Decision { host, allowed: false, refused: self.mode == Mode::Enforce, reason: "host is empty".into() };
        }
        if loopback(&host) {
            return Decision { host, allowed: true, refused: false, reason: "loopback stays reachable".into() };
        }
        let listed = self.entries.iter().any(|entry| holds(entry, &host));
        if self.mode == Mode::Record || self.entries.is_empty() {
            let reason = if self.mode == Mode::Enforce {
                "enforce has no entries, so dials are not refused".into()
            } else if listed {
                "listed, record mode".into()
            } else {
                "not listed, record mode".into()
            };
            return Decision { host, allowed: true, refused: false, reason };
        }
        if listed {
            Decision { host, allowed: true, refused: false, reason: "listed".into() }
        } else {
            Decision {
                host,
                allowed: false,
                refused: true,
                reason: "Outbound host is outside the owner allow list".into(),
            }
        }
    }

    pub fn remember(&mut self, decision: &Decision) {
        self.log.push(decision.clone());
        while self.log.len() > MAX_LOG {
            self.log.remove(0);
        }
    }
}

pub fn accept_entry(kind: Kind, value: &str) -> Result<(), String> {
    let value = value.trim();
    match kind {
        Kind::Any => {
            if value == "*" {
                Ok(())
            } else {
                Err("any entry must be *".into())
            }
        }
        Kind::Host => {
            if valid_host(value) {
                Ok(())
            } else {
                Err("host must be a name or address".into())
            }
        }
        Kind::Suffix => {
            let rest = value.strip_prefix('.').unwrap_or("");
            if value.starts_with('.') && valid_host(rest) {
                Ok(())
            } else {
                Err("suffix must start with a dot and name a domain".into())
            }
        }
        Kind::Cidr => {
            if parse_cidr(value).is_some() {
                Ok(())
            } else {
                Err("cidr must be an IPv4 prefix".into())
            }
        }
    }
}

pub fn host_of(destination: &str) -> Result<Option<String>, String> {
    let destination = destination.trim();
    if destination.is_empty() {
        return Ok(None);
    }
    let rest = if let Some(rest) = destination.strip_prefix("https://") {
        rest
    } else if let Some(rest) = destination.strip_prefix("http://") {
        rest
    } else {
        return Ok(None);
    };
    if rest.contains('@') || rest.chars().any(char::is_control) {
        return Err("Address must not carry credentials".into());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("Address has no host".into());
    }
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("").to_string()
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) => host.to_string(),
            _ => authority.to_string(),
        }
    };
    if !valid_host(&host) {
        return Err("Address has no host".into());
    }
    Ok(Some(host))
}

fn holds(entry: &Entry, host: &str) -> bool {
    match entry.kind {
        Kind::Any => true,
        Kind::Host => host.eq_ignore_ascii_case(entry.value.trim()),
        Kind::Suffix => {
            let suffix = entry.value.trim().to_ascii_lowercase();
            let apex = suffix.trim_start_matches('.');
            host == apex || host.ends_with(&suffix)
        }
        Kind::Cidr => match (parse_v4(host), parse_cidr(&entry.value)) {
            (Some(ip), Some((base, bits))) => {
                let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                ip & mask == base & mask
            }
            _ => false,
        },
    }
}

fn loopback(host: &str) -> bool {
    host == "localhost" || host == "::1" || host == "0:0:0:0:0:0:0:1" || parse_v4(host).is_some_and(|ip| ip >> 24 == 127)
}

fn valid_host(value: &str) -> bool {
    let value = value.trim();
    (1..=253).contains(&value.len())
        && !value.starts_with('.')
        && !value.ends_with('.')
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'_'))
        && !value.contains("..")
}

fn parse_v4(host: &str) -> Option<u32> {
    let mut parts = host.split('.');
    let mut out = 0u32;
    for _ in 0..4 {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let octet: u32 = part.parse().ok()?;
        if octet > 255 {
            return None;
        }
        out = (out << 8) | octet;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn parse_cidr(value: &str) -> Option<(u32, u32)> {
    let (addr, bits) = value.trim().split_once('/')?;
    let bits: u32 = bits.parse().ok()?;
    if bits > 32 {
        return None;
    }
    Some((parse_v4(addr)?, bits))
}
