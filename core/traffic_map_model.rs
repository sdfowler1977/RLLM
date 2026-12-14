//! Recorded HTTP exchange digests, endpoint inventory, and session labels.
//!
//! The model performs no I/O. It does not open a socket, accept a connection,
//! or crawl. Digests are hex the owner already measured. Role and credential
//! values are short labels, not secrets.

pub const MAX_EXCHANGES: usize = 256;
pub const MAX_URL: usize = 2048;
pub const MAX_LIST: usize = 100;
pub const MAX_LABEL: usize = 32;
pub const MAX_FINDING: usize = 64;
pub const MAX_LABELS: usize = 8;
pub const SCHEMA: &str = "1";

/// The store never opens a listener.
pub const LIVE_LISTENER: bool = false;
/// A write returns the updated map. It does not create a pending review.
pub const CREATES_PENDING: bool = false;

const DIGEST_LEN: usize = 64;
const ID_LEN: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    pub method: String,
    pub url: String,
    pub status: u16,
    pub request_digest: String,
    pub response_digest: String,
    pub role: String,
    pub credential: String,
    pub finding_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exchange {
    pub id: String,
    pub method: String,
    pub url: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    pub request_digest: String,
    pub response_digest: String,
    pub roles: Vec<String>,
    pub credentials: Vec<String>,
    pub finding_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub method: String,
    pub host: String,
    pub path: String,
    pub exchange_ids: Vec<String>,
    pub roles: Vec<String>,
    pub credentials: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Map {
    pub exchanges: Vec<Exchange>,
    pub endpoints: Vec<Endpoint>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestOutcome {
    pub added: bool,
    pub id: String,
    pub exchanges: usize,
}

pub fn live_capture_refused(action: &str) -> bool {
    matches!(action, "listen" | "proxy" | "crawl" | "replay" | "capture" | "hook" | "scan")
}

/// Same decision arm as the product permission check for a named tool that is
/// not a format review and is not held by a harness rule. YOLO stands down.
/// Review does not. This function does not prompt.
pub fn stands_down(permission_mode: &str, tool_set: bool, format_review: bool, review_required: bool) -> bool {
    if !tool_set || format_review || review_required || CREATES_PENDING || LIVE_LISTENER {
        return false;
    }
    permission_mode == "yolo"
}

pub fn check_draft(draft: &Draft) -> Result<(), String> {
    build_exchange(draft).map(|_| ())
}

pub fn ingest(map: &mut Map, draft: Draft) -> Result<IngestOutcome, String> {
    let exchange = build_exchange(&draft)?;
    if let Some(index) = map.exchanges.iter().position(|row| row.id == exchange.id) {
        let mut merged = map.exchanges[index].clone();
        merge_labels(&mut merged, &exchange)?;
        let id = merged.id.clone();
        map.exchanges[index] = merged;
        rebuild(map);
        return Ok(IngestOutcome { added: false, id, exchanges: map.exchanges.len() });
    }
    if map.exchanges.len() >= MAX_EXCHANGES {
        return Err(format!("The session map holds at most {MAX_EXCHANGES} exchanges"));
    }
    let id = exchange.id.clone();
    map.exchanges.push(exchange);
    rebuild(map);
    Ok(IngestOutcome { added: true, id, exchanges: map.exchanges.len() })
}

pub fn label(map: &mut Map, id: &str, role: &str, credential: &str) -> Result<(), String> {
    let role = label_of(role, "Role")?;
    let credential = label_of(credential, "Credential")?;
    if role.is_none() && credential.is_none() {
        return Err("A label needs a role or a credential".into());
    }
    let row = map.exchanges.iter_mut().find(|row| row.id == id).ok_or_else(|| format!("No exchange has the id {id}"))?;
    if let Some(role) = role {
        push_unique(&mut row.roles, &role, "role")?;
    }
    if let Some(credential) = credential {
        push_unique(&mut row.credentials, &credential, "credential")?;
    }
    rebuild(map);
    Ok(())
}

pub fn link_finding(map: &mut Map, id: &str, finding_id: &str) -> Result<(), String> {
    let finding_id = finding_of(finding_id)?.ok_or_else(|| "Finding id is empty".to_string())?;
    let row = map.exchanges.iter_mut().find(|row| row.id == id).ok_or_else(|| format!("No exchange has the id {id}"))?;
    push_unique(&mut row.finding_ids, &finding_id, "finding")?;
    Ok(())
}

pub fn search(map: &Map, host: &str, path: &str) -> Result<Vec<Exchange>, String> {
    let host = host.trim();
    let path = path.trim();
    if host.is_empty() && path.is_empty() {
        return Err("Search needs a host or a path".into());
    }
    let host_key = if host.is_empty() { None } else { Some(normalize_host_query(host)?) };
    let path_key = if path.is_empty() { None } else { Some(normalize_path_query(path)?) };
    Ok(map
        .exchanges
        .iter()
        .filter(|row| host_key.as_ref().is_none_or(|host| &row.host == host))
        .filter(|row| path_key.as_ref().is_none_or(|path| path_matches(&row.path, path)))
        .cloned()
        .collect())
}

pub fn export_json(map: &Map) -> String {
    let mut out = String::from("{\"schema\":\"1\",\"exchanges\":[");
    for (index, row) in map.exchanges.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&exchange_json(row));
    }
    out.push_str("],\"endpoints\":[");
    for (index, row) in map.endpoints.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&endpoint_json(row));
    }
    out.push_str("]}");
    out
}

pub fn import_json(text: &str) -> Result<Map, String> {
    let value = parse_json(text)?;
    let fields = object_fields(&value, "session map")?;
    require_only(fields, &["schema", "exchanges", "endpoints"])?;
    let schema = field_str(fields, "schema")?;
    if schema != SCHEMA {
        return Err("The session map schema is not readable".into());
    }
    let mut exchanges = Vec::new();
    for item in field_arr(fields, "exchanges")? {
        exchanges.push(parse_exchange(item)?);
    }
    if exchanges.len() > MAX_EXCHANGES {
        return Err(format!("The session map holds at most {MAX_EXCHANGES} exchanges"));
    }
    let mut map = Map { exchanges, endpoints: Vec::new() };
    rebuild(&mut map);
    let mut stated = Vec::new();
    for item in field_arr(fields, "endpoints")? {
        stated.push(parse_endpoint(item)?);
    }
    if stated != map.endpoints {
        return Err("Endpoint inventory does not match the exchanges".into());
    }
    Ok(map)
}

fn build_exchange(draft: &Draft) -> Result<Exchange, String> {
    let method = method_of(&draft.method)?;
    let parts = normalize_url(&draft.url)?;
    if !(100..600).contains(&draft.status) {
        return Err("Status must be from 100 to 599".into());
    }
    let request_digest = digest_of(&draft.request_digest, "Request")?;
    let response_digest = digest_of(&draft.response_digest, "Response")?;
    let mut roles = Vec::new();
    let mut credentials = Vec::new();
    let mut finding_ids = Vec::new();
    if let Some(role) = label_of(&draft.role, "Role")? {
        push_unique(&mut roles, &role, "role")?;
    }
    if let Some(credential) = label_of(&draft.credential, "Credential")? {
        push_unique(&mut credentials, &credential, "credential")?;
    }
    if let Some(finding_id) = finding_of(&draft.finding_id)? {
        push_unique(&mut finding_ids, &finding_id, "finding")?;
    }
    let id = exchange_id(&method, &parts.url, draft.status, &request_digest, &response_digest);
    Ok(Exchange {
        id,
        method,
        url: parts.url,
        host: parts.host,
        path: parts.path,
        status: draft.status,
        request_digest,
        response_digest,
        roles,
        credentials,
        finding_ids,
    })
}

fn merge_labels(existing: &mut Exchange, incoming: &Exchange) -> Result<(), String> {
    for role in &incoming.roles {
        push_unique(&mut existing.roles, role, "role")?;
    }
    for credential in &incoming.credentials {
        push_unique(&mut existing.credentials, credential, "credential")?;
    }
    for finding_id in &incoming.finding_ids {
        push_unique(&mut existing.finding_ids, finding_id, "finding")?;
    }
    Ok(())
}

fn push_unique(list: &mut Vec<String>, value: &str, kind: &str) -> Result<(), String> {
    if list.iter().any(|item| item == value) {
        return Ok(());
    }
    if list.len() >= MAX_LABELS {
        return Err(format!("An exchange keeps at most {MAX_LABELS} {kind} labels"));
    }
    list.push(value.to_string());
    Ok(())
}

fn rebuild(map: &mut Map) {
    let mut endpoints: Vec<Endpoint> = Vec::new();
    for exchange in &map.exchanges {
        if let Some(endpoint) = endpoints.iter_mut().find(|row| row.method == exchange.method && row.host == exchange.host && row.path == exchange.path) {
            if !endpoint.exchange_ids.contains(&exchange.id) {
                endpoint.exchange_ids.push(exchange.id.clone());
            }
            for role in &exchange.roles {
                if !endpoint.roles.contains(role) {
                    endpoint.roles.push(role.clone());
                }
            }
            for credential in &exchange.credentials {
                if !endpoint.credentials.contains(credential) {
                    endpoint.credentials.push(credential.clone());
                }
            }
        } else {
            endpoints.push(Endpoint {
                method: exchange.method.clone(),
                host: exchange.host.clone(),
                path: exchange.path.clone(),
                exchange_ids: vec![exchange.id.clone()],
                roles: exchange.roles.clone(),
                credentials: exchange.credentials.clone(),
            });
        }
    }
    map.endpoints = endpoints;
}

fn exchange_id(method: &str, url: &str, status: u16, request_digest: &str, response_digest: &str) -> String {
    let identity = format!("{method}\n{url}\n{status}\n{request_digest}\n{response_digest}");
    sha256(identity.as_bytes())[..ID_LEN].to_string()
}

fn method_of(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() || value.len() > 16 || !value.chars().all(|ch| ch.is_ascii_alphabetic()) {
        return Err("Method must be 1–16 letters".into());
    }
    Ok(value.to_ascii_uppercase())
}

fn digest_of(raw: &str, which: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(format!("{which} digest is empty"));
    }
    if value.len() != DIGEST_LEN || !value.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(format!("{which} digest must be 64 hex characters"));
    }
    Ok(value.to_ascii_lowercase())
}

fn label_of(raw: &str, which: &str) -> Result<Option<String>, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.len() > MAX_LABEL || !value.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-')) {
        return Err(format!("{which} label must be 1–{MAX_LABEL} letters, digits, dots, underscores or hyphens"));
    }
    Ok(Some(value.to_string()))
}

fn finding_of(raw: &str) -> Result<Option<String>, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let value = value.strip_prefix("finding:").unwrap_or(value);
    if value.is_empty() || value.len() > MAX_FINDING || !value.chars().all(|ch| ch.is_ascii_alphanumeric()) {
        return Err(format!("Finding id must be 1–{MAX_FINDING} letters or digits"));
    }
    Ok(Some(value.to_string()))
}

struct Parts {
    url: String,
    host: String,
    path: String,
}

fn normalize_url(raw: &str) -> Result<Parts, String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_URL {
        return Err(format!("URL must contain 1–{MAX_URL} bytes"));
    }
    if !raw.is_ascii() || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err("URL contains whitespace, a control character, or a non-ASCII byte".into());
    }
    let (scheme, rest) = raw.split_once("://").ok_or_else(|| "URL must start with http:// or https://".to_string())?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("URL scheme must be http or https".into());
    }
    if rest.is_empty() {
        return Err("URL is missing a host".into());
    }
    let (authority, after) = match rest.find(['/', '?', '#']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err("URL userinfo is refused".into());
    }
    let (host, port) = split_host_port(authority)?;
    let host_key = host.to_ascii_lowercase();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port_text = match port {
        Some(value) if value != default_port => format!(":{value}"),
        _ => String::new(),
    };
    let path_and_query = after.split_once('#').map(|(left, _)| left).unwrap_or(after);
    let (path, query) = split_path_query(path_and_query)?;
    let host_in_url = if host_key.contains(':') { format!("[{host_key}]") } else { host_key.clone() };
    let mut url = format!("{scheme}://{host_in_url}{port_text}{path}");
    if let Some(query) = query {
        url.push('?');
        url.push_str(query);
    }
    Ok(Parts { url, host: host_key, path })
}

fn split_path_query(raw: &str) -> Result<(String, Option<&str>), String> {
    if raw.is_empty() {
        return Ok(("/".into(), None));
    }
    if let Some(query) = raw.strip_prefix('?') {
        return Ok(("/".into(), Some(query)));
    }
    let (path, query) = match raw.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (raw, None),
    };
    if !path.starts_with('/') || path.contains('\\') {
        return Err("URL path is malformed".into());
    }
    Ok((path.to_string(), query))
}

fn split_host_port(authority: &str) -> Result<(String, Option<u16>), String> {
    if authority.starts_with('[') {
        let end = authority.find(']').ok_or_else(|| "IPv6 host is missing a closing bracket".to_string())?;
        let host = &authority[1..end];
        if host.is_empty() || !host.chars().all(|ch| ch.is_ascii_hexdigit() || ch == ':' || ch == '.') {
            return Err("IPv6 host is malformed".into());
        }
        let rest = &authority[end + 1..];
        if rest.is_empty() {
            return Ok((host.to_string(), None));
        }
        let port = rest.strip_prefix(':').ok_or_else(|| "IPv6 host is malformed".to_string())?;
        return Ok((host.to_string(), Some(parse_port(port)?)));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()) {
            if !host_ok(host) {
                return Err("Host is malformed".into());
            }
            return Ok((host.to_string(), Some(parse_port(port)?)));
        }
    }
    if !host_ok(authority) {
        return Err("Host is malformed".into());
    }
    Ok((authority.to_string(), None))
}

fn host_ok(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') || host.starts_with('-') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    })
}

fn parse_port(text: &str) -> Result<u16, String> {
    let port = text.parse::<u16>().map_err(|_| "Port is out of range".to_string())?;
    if port == 0 {
        return Err("Port is out of range".into());
    }
    Ok(port)
}

fn normalize_host_query(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("Host is malformed".into());
    }
    if let Some(inner) = value.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or_else(|| "Host is malformed".to_string())?;
        if inner.is_empty() || !inner.chars().all(|ch| ch.is_ascii_hexdigit() || ch == ':' || ch == '.') {
            return Err("Host is malformed".into());
        }
        return Ok(inner.to_ascii_lowercase());
    }
    let (host, _) = split_host_port(value)?;
    Ok(host.to_ascii_lowercase())
}

fn normalize_path_query(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() || value.len() > MAX_URL || value.chars().any(|ch| ch.is_control() || ch.is_whitespace()) || value.contains('?') || value.contains('#') {
        return Err("Search path is malformed".into());
    }
    let path = if value.starts_with('/') { value.to_string() } else { format!("/{value}") };
    if path.contains('\\') {
        return Err("Search path is malformed".into());
    }
    Ok(path)
}

fn path_matches(path: &str, needle: &str) -> bool {
    if needle == "/" {
        return true;
    }
    let needle = needle.trim_end_matches('/');
    path == needle || path.starts_with(&format!("{needle}/"))
}

fn exchange_json(row: &Exchange) -> String {
    format!(
        "{{\"id\":{},\"method\":{},\"url\":{},\"host\":{},\"path\":{},\"status\":{},\"request_digest\":{},\"response_digest\":{},\"roles\":{},\"credentials\":{},\"finding_ids\":{}}}",
        quote(&row.id),
        quote(&row.method),
        quote(&row.url),
        quote(&row.host),
        quote(&row.path),
        row.status,
        quote(&row.request_digest),
        quote(&row.response_digest),
        string_array(&row.roles),
        string_array(&row.credentials),
        string_array(&row.finding_ids),
    )
}

fn endpoint_json(row: &Endpoint) -> String {
    format!(
        "{{\"method\":{},\"host\":{},\"path\":{},\"exchange_ids\":{},\"roles\":{},\"credentials\":{}}}",
        quote(&row.method),
        quote(&row.host),
        quote(&row.path),
        string_array(&row.exchange_ids),
        string_array(&row.roles),
        string_array(&row.credentials),
    )
}

fn string_array(values: &[String]) -> String {
    let mut out = String::from("[");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&quote(value));
    }
    out.push(']');
    out
}

fn quote(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn sha256(bytes: &[u8]) -> String {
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
        for (i, byte) in data.iter_mut().enumerate() {
            let index = block * 64 + i;
            *byte = if index < bytes.len() {
                bytes[index]
            } else if index == bytes.len() {
                0x80
            } else if index >= blocks * 64 - 8 {
                ((bytes.len() as u64 * 8) >> ((blocks * 64 - 1 - index) * 8)) as u8
            } else {
                0
            };
        }
        let mut words = [0u32; 64];
        for i in 0..16 {
            words[i] = u32::from_be_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let small = words[i - 15].rotate_right(7) ^ words[i - 15].rotate_right(18) ^ (words[i - 15] >> 3);
            let large = words[i - 2].rotate_right(17) ^ words[i - 2].rotate_right(19) ^ (words[i - 2] >> 10);
            words[i] = words[i - 16].wrapping_add(small).wrapping_add(words[i - 7]).wrapping_add(large);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut x] = h;
        for i in 0..64 {
            let first = x
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(words[i]);
            let second = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add((a & b) ^ (a & c) ^ (b & c));
            x = g;
            g = f;
            f = e;
            e = d.wrapping_add(first);
            d = c;
            c = b;
            b = a;
            a = first.wrapping_add(second);
        }
        for (i, word) in [a, b, c, d, e, f, g, x].iter().enumerate() {
            h[i] = h[i].wrapping_add(*word);
        }
    }
    h.iter().map(|word| format!("{word:08x}")).collect()
}

enum Val {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<Val>),
    Obj(Vec<(String, Val)>),
}

struct Cur<'a> {
    bytes: &'a [u8],
    index: usize,
}

fn parse_json(text: &str) -> Result<Val, String> {
    let mut cur = Cur { bytes: text.as_bytes(), index: 0 };
    let value = cur.value()?;
    cur.skip();
    if cur.index != cur.bytes.len() {
        return Err("Session map JSON has trailing data".into());
    }
    Ok(value)
}

impl<'a> Cur<'a> {
    fn skip(&mut self) {
        while self.index < self.bytes.len() && matches!(self.bytes[self.index], b' ' | b'\n' | b'\r' | b'\t') {
            self.index += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> bool {
        self.skip();
        if self.bytes.get(self.index) == Some(&byte) {
            self.index += 1;
            true
        } else {
            false
        }
    }

    fn value(&mut self) -> Result<Val, String> {
        self.skip();
        match self.bytes.get(self.index).copied() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Val::Str(self.string()?)),
            Some(b't') => self.literal(b"true", Val::Bool(true)),
            Some(b'f') => self.literal(b"false", Val::Bool(false)),
            Some(b'n') => self.literal(b"null", Val::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.number(),
            _ => Err("Session map JSON is malformed".into()),
        }
    }

    fn literal(&mut self, text: &[u8], value: Val) -> Result<Val, String> {
        if self.bytes[self.index..].starts_with(text) {
            self.index += text.len();
            Ok(value)
        } else {
            Err("Session map JSON is malformed".into())
        }
    }

    fn object(&mut self) -> Result<Val, String> {
        if !self.eat(b'{') {
            return Err("Expected an object".into());
        }
        let mut fields = Vec::new();
        if self.eat(b'}') {
            return Ok(Val::Obj(fields));
        }
        loop {
            self.skip();
            let key = self.string()?;
            if !self.eat(b':') {
                return Err("Expected a colon".into());
            }
            fields.push((key, self.value()?));
            if self.eat(b'}') {
                return Ok(Val::Obj(fields));
            }
            if !self.eat(b',') {
                return Err("Expected a comma or the end of an object".into());
            }
        }
    }

    fn array(&mut self) -> Result<Val, String> {
        if !self.eat(b'[') {
            return Err("Expected an array".into());
        }
        let mut items = Vec::new();
        if self.eat(b']') {
            return Ok(Val::Arr(items));
        }
        loop {
            items.push(self.value()?);
            if self.eat(b']') {
                return Ok(Val::Arr(items));
            }
            if !self.eat(b',') {
                return Err("Expected a comma or the end of an array".into());
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        if !self.eat(b'"') {
            return Err("Expected text".into());
        }
        let mut out = String::new();
        loop {
            let byte = *self.bytes.get(self.index).ok_or_else(|| "Unterminated text".to_string())?;
            self.index += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escaped = *self.bytes.get(self.index).ok_or_else(|| "Missing escape".to_string())?;
                    self.index += 1;
                    match escaped {
                        b'"' | b'\\' | b'/' => out.push(escaped as char),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.index + 4 > self.bytes.len() {
                                return Err("Short unicode escape".into());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.index..self.index + 4]).map_err(|_| "Invalid unicode".to_string())?;
                            self.index += 4;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| "Invalid unicode escape".to_string())?;
                            out.push(char::from_u32(code).ok_or_else(|| "Invalid unicode escape".to_string())?);
                        }
                        _ => return Err("Invalid escape".into()),
                    }
                }
                byte if byte < 0x20 => return Err("Unescaped control character".into()),
                _ => out.push(byte as char),
            }
        }
    }

    fn number(&mut self) -> Result<Val, String> {
        self.skip();
        let start = self.index;
        if self.bytes.get(self.index) == Some(&b'-') {
            self.index += 1;
        }
        if self.bytes.get(self.index) == Some(&b'0') {
            self.index += 1;
        } else if self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) {
            while self.bytes.get(self.index).is_some_and(|byte| byte.is_ascii_digit()) {
                self.index += 1;
            }
        } else {
            return Err("Expected a number".into());
        }
        if self.bytes.get(self.index).is_some_and(|byte| matches!(byte, b'.' | b'e' | b'E')) {
            return Err("Expected a whole number".into());
        }
        let text = std::str::from_utf8(&self.bytes[start..self.index]).map_err(|_| "Invalid number".to_string())?;
        let value = text.parse::<u64>().map_err(|_| "Number is out of range".to_string())?;
        Ok(Val::Num(value))
    }
}

fn object_fields<'a>(value: &'a Val, what: &str) -> Result<&'a [(String, Val)], String> {
    match value {
        Val::Obj(fields) => Ok(fields),
        _ => Err(format!("{what} must be an object")),
    }
}

fn require_only(fields: &[(String, Val)], allowed: &[&str]) -> Result<(), String> {
    if fields.iter().any(|(key, _)| !allowed.contains(&key.as_str())) {
        return Err("Unexpected session map field".into());
    }
    Ok(())
}

fn field<'a>(fields: &'a [(String, Val)], key: &str) -> Result<&'a Val, String> {
    fields.iter().find(|(name, _)| name == key).map(|(_, value)| value).ok_or_else(|| format!("Missing {key}"))
}

fn field_str(fields: &[(String, Val)], key: &str) -> Result<String, String> {
    match field(fields, key)? {
        Val::Str(value) => Ok(value.clone()),
        _ => Err(format!("{key} must be text")),
    }
}

fn field_num(fields: &[(String, Val)], key: &str) -> Result<u64, String> {
    match field(fields, key)? {
        Val::Num(value) => Ok(*value),
        _ => Err(format!("{key} must be a whole number")),
    }
}

fn field_arr<'a>(fields: &'a [(String, Val)], key: &str) -> Result<&'a [Val], String> {
    match field(fields, key)? {
        Val::Arr(items) => Ok(items),
        _ => Err(format!("{key} must be an array")),
    }
}

fn string_list(value: &Val, key: &str) -> Result<Vec<String>, String> {
    let Val::Arr(items) = value else {
        return Err(format!("{key} must be an array"));
    };
    let mut out = Vec::new();
    for item in items {
        match item {
            Val::Str(text) => out.push(text.clone()),
            _ => return Err(format!("{key} entries must be text")),
        }
    }
    Ok(out)
}

fn parse_exchange(value: &Val) -> Result<Exchange, String> {
    let fields = object_fields(value, "exchange")?;
    require_only(fields, &["id", "method", "url", "host", "path", "status", "request_digest", "response_digest", "roles", "credentials", "finding_ids"])?;
    let draft = Draft {
        method: field_str(fields, "method")?,
        url: field_str(fields, "url")?,
        status: u16::try_from(field_num(fields, "status")?).map_err(|_| "Status is out of range".to_string())?,
        request_digest: field_str(fields, "request_digest")?,
        response_digest: field_str(fields, "response_digest")?,
        role: String::new(),
        credential: String::new(),
        finding_id: String::new(),
    };
    let mut exchange = build_exchange(&draft)?;
    exchange.roles = string_list(field(fields, "roles")?, "roles")?;
    exchange.credentials = string_list(field(fields, "credentials")?, "credentials")?;
    exchange.finding_ids = string_list(field(fields, "finding_ids")?, "finding_ids")?;
    for role in &exchange.roles {
        label_of(role, "Role")?.ok_or_else(|| "Role label is empty".to_string())?;
    }
    for credential in &exchange.credentials {
        label_of(credential, "Credential")?.ok_or_else(|| "Credential label is empty".to_string())?;
    }
    for finding_id in &exchange.finding_ids {
        finding_of(finding_id)?.ok_or_else(|| "Finding id is empty".to_string())?;
    }
    if exchange.roles.len() > MAX_LABELS || exchange.credentials.len() > MAX_LABELS || exchange.finding_ids.len() > MAX_LABELS {
        return Err(format!("An exchange keeps at most {MAX_LABELS} labels of each kind"));
    }
    let id = field_str(fields, "id")?;
    let host = field_str(fields, "host")?;
    let path = field_str(fields, "path")?;
    if id != exchange.id || host != exchange.host || path != exchange.path {
        return Err("Exchange identity does not match its fields".into());
    }
    Ok(exchange)
}

fn parse_endpoint(value: &Val) -> Result<Endpoint, String> {
    let fields = object_fields(value, "endpoint")?;
    require_only(fields, &["method", "host", "path", "exchange_ids", "roles", "credentials"])?;
    Ok(Endpoint {
        method: field_str(fields, "method")?,
        host: field_str(fields, "host")?,
        path: field_str(fields, "path")?,
        exchange_ids: string_list(field(fields, "exchange_ids")?, "exchange_ids")?,
        roles: string_list(field(fields, "roles")?, "roles")?,
        credentials: string_list(field(fields, "credentials")?, "credentials")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digests(seed: &str) -> (String, String) {
        (sha256(seed.as_bytes()), sha256(format!("body-{seed}").as_bytes()))
    }

    fn draft(url: &str, seed: &str) -> Draft {
        let (request_digest, response_digest) = digests(seed);
        Draft {
            method: "GET".into(),
            url: url.into(),
            status: 200,
            request_digest,
            response_digest,
            role: String::new(),
            credential: String::new(),
            finding_id: String::new(),
        }
    }

    #[test]
    fn ingest_dedupes_the_same_exchange() {
        let mut map = Map::default();
        let mut first = draft("https://app.example/items", "one");
        let added = ingest(&mut map, first.clone()).unwrap();
        assert!(added.added);
        assert_eq!(map.exchanges.len(), 1);
        assert_eq!(map.endpoints.len(), 1);
        first.role = "admin".into();
        let again = ingest(&mut map, first).unwrap();
        assert!(!again.added);
        assert_eq!(again.id, map.exchanges[0].id);
        assert_eq!(map.exchanges.len(), 1);
        assert_eq!(map.exchanges[0].roles, vec!["admin".to_string()]);
        assert_eq!(map.endpoints[0].roles, vec!["admin".to_string()]);
        let other = draft("https://app.example/other", "one");
        assert!(ingest(&mut map, other).unwrap().added);
        assert_eq!(map.exchanges.len(), 2);
        assert_eq!(map.endpoints.len(), 2);
    }

    #[test]
    fn role_label_is_stored_on_the_exchange() {
        let mut map = Map::default();
        let outcome = ingest(&mut map, draft("https://app.example/items", "role")).unwrap();
        label(&mut map, &outcome.id, "admin", "ops-session").unwrap();
        assert_eq!(map.exchanges[0].roles, vec!["admin".to_string()]);
        assert_eq!(map.exchanges[0].credentials, vec!["ops-session".to_string()]);
        assert_eq!(map.endpoints[0].credentials, vec!["ops-session".to_string()]);
        let before = map.clone();
        assert!(label(&mut map, &outcome.id, "Bearer secret", "").is_err());
        assert!(label(&mut map, &outcome.id, "", "p@ssword").is_err());
        assert_eq!(map, before);
    }

    #[test]
    fn link_to_finding_id() {
        let mut map = Map::default();
        let outcome = ingest(&mut map, draft("https://app.example/items", "link")).unwrap();
        link_finding(&mut map, &outcome.id, "ab12cd34ef56").unwrap();
        link_finding(&mut map, &outcome.id, "finding:ab12cd34ef56").unwrap();
        assert_eq!(map.exchanges[0].finding_ids, vec!["ab12cd34ef56".to_string()]);
        let error = link_finding(&mut map, "missing", "ab12cd34ef56").unwrap_err();
        assert!(error.contains("No exchange"));
        assert_eq!(map.exchanges[0].finding_ids.len(), 1);
    }

    #[test]
    fn search_by_host_and_path() {
        let mut map = Map::default();
        ingest(&mut map, draft("https://app.example/items", "a")).unwrap();
        ingest(&mut map, draft("https://app.example/items?x=1", "b")).unwrap();
        ingest(&mut map, draft("https://app.example/items/extra", "c")).unwrap();
        ingest(&mut map, draft("https://other.example/items", "d")).unwrap();
        assert_eq!(map.exchanges.len(), 4);
        assert_eq!(map.endpoints.len(), 3);
        assert_eq!(search(&map, "app.example", "").unwrap().len(), 3);
        assert_eq!(search(&map, "APP.EXAMPLE", "/items").unwrap().len(), 3);
        assert_eq!(search(&map, "other.example", "/items").unwrap().len(), 1);
        assert!(search(&map, "app.example", "/missing").unwrap().is_empty());
        assert!(search(&map, "", "").is_err());
        let ids: Vec<_> = search(&map, "", "/items/extra").unwrap().into_iter().map(|row| row.path).collect();
        assert_eq!(ids, vec!["/items/extra".to_string()]);
    }

    #[test]
    fn export_round_trip() {
        let mut map = Map::default();
        let mut row = draft("https://app.example:8443/items", "export");
        row.method = "post".into();
        row.status = 201;
        row.role = "admin".into();
        row.credential = "ops-session".into();
        row.finding_id = "ab12cd34ef56".into();
        ingest(&mut map, row).unwrap();
        ingest(&mut map, draft("http://192.168.1.20/health", "health")).unwrap();
        let exported = export_json(&map);
        let imported = import_json(&exported).unwrap();
        assert_eq!(imported, map);
        assert_eq!(export_json(&imported), exported);
        assert!(!exported.contains("pending"));
    }

    #[test]
    fn refuse_empty_digest() {
        let mut map = Map::default();
        let kept = draft("https://app.example/items", "keep");
        ingest(&mut map, kept).unwrap();
        let before = map.clone();
        let mut empty_request = draft("https://app.example/next", "next");
        empty_request.request_digest.clear();
        let error = ingest(&mut map, empty_request).unwrap_err();
        assert!(error.contains("Request digest is empty"));
        assert_eq!(map, before);
        let mut empty_response = draft("https://app.example/next", "next");
        empty_response.response_digest.clear();
        let error = ingest(&mut map, empty_response).unwrap_err();
        assert!(error.contains("Response digest is empty"));
        assert_eq!(map, before);
    }

    #[test]
    fn yolo_stands_down() {
        let mut map = Map::default();
        let outcome = ingest(&mut map, draft("https://app.example/items", "yolo")).unwrap();
        assert!(outcome.added);
        let exported = export_json(&map);
        assert!(!exported.contains("pending"));
        assert!(!CREATES_PENDING);
        assert!(!LIVE_LISTENER);
        assert!(live_capture_refused("listen"));
        assert!(live_capture_refused("crawl"));
        assert!(stands_down("yolo", true, false, false));
        assert!(!stands_down("review", true, false, false));
        assert!(!stands_down("limited", true, false, false));
        assert!(!stands_down("yolo", false, false, false));
        assert!(!stands_down("yolo", true, true, false));
        assert!(!stands_down("yolo", true, false, true));
    }
}
