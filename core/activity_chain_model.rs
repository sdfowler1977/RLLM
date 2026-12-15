//! Hash-chained notes of settled calls. A changed row fails verification at its id.
//! The note stores a short redacted detail and a byte count. It does not keep a secret.

pub const MAX_EVENTS: usize = 256;
pub const MAX_DETAIL: usize = 160;
pub const MAX_NAME: usize = 64;
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub id: u64,
    pub kind: String,
    pub name: String,
    pub bytes: u64,
    pub detail: String,
    pub clock: u64,
    pub prior: String,
    pub digest: String,
}

pub fn digest_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h = [0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let blocks = (bytes.len() + 9 + 63) / 64;
    for block in 0..blocks {
        let mut data = [0u8; 64];
        for (i, value) in data.iter_mut().enumerate() {
            let index = block * 64 + i;
            *value = if index < bytes.len() {
                bytes[index]
            } else if index == bytes.len() {
                0x80
            } else if index >= blocks * 64 - 8 {
                ((bytes.len() as u64 * 8) >> ((blocks * 64 - 1 - index) * 8)) as u8
            } else {
                0
            };
        }
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut x] = h;
        for i in 0..64 {
            let t1 = x
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add((a & b) ^ (a & c) ^ (b & c));
            x = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (i, value) in [a, b, c, d, e, f, g, x].iter().enumerate() {
            h[i] = h[i].wrapping_add(*value);
        }
    }
    h.iter().map(|value| format!("{value:08x}")).collect()
}

pub fn accept_kind(kind: &str) -> Result<(), String> {
    if matches!(kind, "tool" | "model" | "export" | "note") {
        Ok(())
    } else {
        Err("kind must be tool, model, export, or note".into())
    }
}

pub fn accept_name(name: &str) -> Result<(), String> {
    if (1..=MAX_NAME).contains(&name.len()) && !name.chars().any(|ch| ch.is_control() || ch == '|' || ch == '\n') {
        Ok(())
    } else {
        Err(format!("name must be 1 to {MAX_NAME} characters without a bar or a control character"))
    }
}

fn scrub_assignment(input: &str) -> String {
    const KEYS: [&str; 6] = ["password", "token", "secret", "api_key", "authorization", "credential"];
    let bytes = input.as_bytes();
    let mut out = String::new();
    let mut index = 0;
    while index < bytes.len() {
        let rest = &input[index..];
        let lower = rest.to_ascii_lowercase();
        let mut taken = None;
        for key in KEYS {
            if !lower.starts_with(key) {
                continue;
            }
            let before_ok = index == 0 || !bytes[index - 1].is_ascii_alphanumeric();
            if !before_ok {
                continue;
            }
            let after = index + key.len();
            let tail = &input[after..];
            let trimmed = tail.trim_start();
            let spaces = tail.len() - trimmed.len();
            let marker = trimmed.as_bytes().first().copied();
            if marker != Some(b':') && marker != Some(b'=') {
                continue;
            }
            let mut value_at = 1;
            let value_bytes = trimmed.as_bytes();
            while value_at < value_bytes.len() && value_bytes[value_at].is_ascii_whitespace() {
                value_at += 1;
            }
            let start = value_at;
            while value_at < value_bytes.len()
                && !value_bytes[value_at].is_ascii_whitespace()
                && value_bytes[value_at] != b','
                && value_bytes[value_at] != b';'
            {
                value_at += 1;
            }
            if value_at == start {
                continue;
            }
            out.push_str(&input[index..after]);
            out.push(marker.unwrap() as char);
            out.push_str("[redacted]");
            taken = Some(after + spaces + value_at);
            break;
        }
        if let Some(next) = taken {
            index = next;
            continue;
        }
        if lower.starts_with("bearer ") {
            let token = rest[7..].split_whitespace().next().unwrap_or("");
            if token.len() >= 8 && token.bytes().all(|byte| byte.is_ascii_graphic()) {
                out.push_str("bearer [redacted]");
                index += 7 + token.len();
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

pub fn redact(detail: &str) -> String {
    let mut cleaned = scrub_assignment(detail).replace('|', "/");
    if cleaned.len() > MAX_DETAIL {
        let mut end = MAX_DETAIL;
        while !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        cleaned.truncate(end);
    }
    cleaned
}

fn canonical(event: &Event) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}",
        event.id, event.kind, event.name, event.bytes, event.detail, event.clock, event.prior
    )
}

pub fn seal(event: &Event) -> String {
    digest_hex(canonical(event).as_bytes())
}

pub fn append(chain: &mut Vec<Event>, kind: &str, name: &str, bytes: u64, detail: &str, clock: u64) -> Result<Event, String> {
    accept_kind(kind)?;
    accept_name(name)?;
    if chain.len() >= MAX_EVENTS {
        return Err("the note chain is full".into());
    }
    let prior = chain.last().map(|event| event.digest.clone()).unwrap_or_else(|| GENESIS.to_string());
    let mut event = Event {
        id: chain.last().map(|event| event.id.saturating_add(1)).unwrap_or(1),
        kind: kind.to_string(),
        name: name.to_string(),
        bytes,
        detail: redact(detail),
        clock,
        prior,
        digest: String::new(),
    };
    event.digest = seal(&event);
    chain.push(event.clone());
    Ok(event)
}

pub fn verify(chain: &[Event]) -> Result<(), String> {
    let mut previous = GENESIS.to_string();
    let mut expected_id = 1u64;
    for event in chain {
        if event.id != expected_id {
            return Err(format!("event {} does not follow the previous note", event.id));
        }
        if event.prior != previous || seal(event) != event.digest {
            return Err(format!("event {} digest does not match", event.id));
        }
        previous = event.digest.clone();
        expected_id = expected_id.saturating_add(1);
    }
    Ok(())
}

fn json_escape(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn export_jsonl(chain: &[Event]) -> String {
    let mut lines = Vec::new();
    for event in chain {
        lines.push(format!(
            "{{\"id\":{},\"kind\":\"{}\",\"name\":\"{}\",\"bytes\":{},\"detail\":\"{}\",\"clock\":{},\"prior\":\"{}\",\"digest\":\"{}\"}}",
            event.id,
            json_escape(&event.kind),
            json_escape(&event.name),
            event.bytes,
            json_escape(&event.detail),
            event.clock,
            event.prior,
            event.digest
        ));
    }
    lines.join("\n")
}

fn csv_field(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

pub fn export_csv(chain: &[Event]) -> String {
    let mut lines = vec!["id,kind,name,bytes,detail,clock,prior,digest".to_string()];
    for event in chain {
        lines.push(format!(
            "{},{},{},{},{},{},{},{}",
            event.id,
            csv_field(&event.kind),
            csv_field(&event.name),
            event.bytes,
            csv_field(&event.detail),
            event.clock,
            event.prior,
            event.digest
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_matches_the_empty_and_abc_vectors() {
        assert_eq!(
            digest_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            digest_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_chain_verifies_until_a_row_changes() {
        let mut chain = Vec::new();
        append(&mut chain, "tool", "list", 4, "token=super-secret-value", 10).unwrap();
        append(&mut chain, "model", "reply", 8, "plain note", 11).unwrap();
        assert!(verify(&chain).is_ok());
        assert!(!chain[0].detail.contains("super-secret-value"));
        assert!(chain[0].detail.contains("[redacted]"));
        chain[1].detail = "changed".into();
        let error = verify(&chain).unwrap_err();
        assert!(error.contains("event 2"));
    }

    #[test]
    fn bearer_text_and_a_broken_link_are_reported() {
        assert_eq!(redact("bearer abcdefghij next"), "bearer [redacted] next");
        let mut chain = Vec::new();
        append(&mut chain, "note", "owner", 0, "kept", 1).unwrap();
        chain[0].prior = "ffff".into();
        assert!(verify(&chain).unwrap_err().contains("event 1"));
    }

    #[test]
    fn export_lists_each_row_and_a_full_chain_refuses_another() {
        let mut chain = Vec::new();
        append(&mut chain, "export", "jsonl", 0, "page", 2).unwrap();
        let jsonl = export_jsonl(&chain);
        assert!(jsonl.contains(&chain[0].digest));
        assert!(export_csv(&chain).starts_with("id,kind,name,bytes,detail,clock,prior,digest\n"));
        for index in 0..MAX_EVENTS - 1 {
            append(&mut chain, "note", "n", index as u64, "", index as u64).unwrap();
        }
        assert!(append(&mut chain, "note", "n", 0, "", 9).unwrap_err().contains("full"));
        assert!(verify(&chain).is_ok());
    }
}
