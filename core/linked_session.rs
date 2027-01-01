use super::*;
use application::remote_api as api;
use std::collections::VecDeque;

#[derive(Default)]
struct Conversation {
    id: String,
    title: String,
    body: String,
}

/// A typed remote command queued for the host dispatcher.
struct Call {
    request: String,
    id: String,
    params: Json,
    peer: Peer,
}

struct Job {
    action: String,
    inputs: Json,
    target: String,
    decision: Json,
    /// A typed protocol-v2 command; `action`/`inputs` are unused for it.
    call: Option<Call>,
}

/// The paired device a request came from, resolved from the key that opened it.
#[derive(Clone, Debug)]
pub(crate) struct Peer {
    pub device: String,
    pub name: String,
    pub scope: api::Scope,
    /// Optional custom area allow-list. Empty means every area allowed by `scope`.
    pub areas: Vec<String>,
}

impl Peer {
    /// The shared sharing code carries full control across every area.
    pub(crate) fn shared() -> Peer {
        Peer { device: "shared".into(), name: "Shared code".into(), scope: api::Scope::Admin, areas: Vec::new() }
    }

    pub(crate) fn allows_area(&self, area: &str) -> bool {
        self.areas.is_empty() || self.areas.iter().any(|a| a == area)
    }
}

/// An ephemeral session negotiated by `hello` with a derived 256-bit key.
#[derive(Clone)]
struct Session {
    id: String,
    peer: Peer,
    key: [u8; 32],
    expires_at: i64,
    last_active: i64,
    last_seq: u64,
}

/// A controller-to-host file transfer in progress or complete.
struct Upload {
    id: String,
    device: String,
    path: std::path::PathBuf,
    total: usize,
    received: usize,
}

/// Bytes of one upload or download chunk before base64 and sealing. Keeps a
/// sealed request under the 192 KiB linked bound.
const CHUNK: usize = 64 * 1024;
/// Uploads stream in 64 KiB chunks to disk with no artificial file-size cap.
/// Accepted clock difference between controller and host.
const SKEW_SECONDS: i64 = 120;
/// Ephemeral session absolute and idle lifetimes.
const SESSION_TTL_SECONDS: i64 = 12 * 3600;
const SESSION_IDLE_SECONDS: i64 = 2 * 3600;
const SESSION_LIMIT: usize = 32;
const SEEN_LIMIT: usize = 4096;
const AUDIT_LIMIT: usize = 500;
const RESULT_LIMIT: usize = 64;
/// Serialized bytes per snapshot or catalog part before escaping.
const PART: usize = 48_000;

struct Desktop {
    revision: String,
    active: String,
    chats: Vec<Conversation>,
    review: String,
    decision: Option<Json>,
    voice: [String; 3],
    job: Option<Job>,
    guidance: Vec<String>,
    note: String,
    /// Protocol v2: typed, redacted snapshot of every area and its digest.
    snapshot: Json,
    snapshot_rev: String,
    /// Protocol v2: typed catalog with live options, serialized, and its digest.
    catalog: String,
    catalog_rev: String,
    /// Bodies being read in parts, by content key. Small, newest last.
    served: VecDeque<(String, String)>,
    /// Host files the workspace snapshot offers for download, with sizes.
    downloads: Vec<(String, u64)>,
    results: VecDeque<(String, Json)>,
    seen: VecDeque<String>,
    sessions: Vec<Session>,
    audit: VecDeque<Json>,
    audit_pending: Vec<Json>,
    uploads: Vec<Upload>,
    last_publish: Option<std::time::Instant>,
    executing_request: String,
}

impl Default for Desktop {
    fn default() -> Self {
        Self {
            revision: String::new(),
            active: String::new(),
            chats: Vec::new(),
            review: String::new(),
            decision: None,
            voice: Default::default(),
            job: None,
            guidance: Vec::new(),
            note: String::new(),
            snapshot: Null,
            snapshot_rev: String::new(),
            catalog: String::new(),
            catalog_rev: String::new(),
            served: VecDeque::new(),
            downloads: Vec::new(),
            results: VecDeque::new(),
            seen: VecDeque::new(),
            sessions: Vec::new(),
            audit: VecDeque::new(),
            audit_pending: Vec::new(),
            uploads: Vec::new(),
            last_publish: None,
            executing_request: String::new(),
        }
    }
}

static DESK: std::sync::LazyLock<Mutex<Desktop>> =
    std::sync::LazyLock::new(|| Mutex::new(Desktop::default()));

fn desk() -> std::sync::MutexGuard<'static, Desktop> {
    DESK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Digest of the published snapshot; changes whenever any area changes.
pub(super) fn snapshot_revision() -> String {
    desk().snapshot_rev.clone()
}

/// Finished result for a queued protocol-v2 invoke request, if ready.
pub(super) fn result_ready(request: &str) -> Option<Json> {
    if request.is_empty() {
        return None;
    }
    let d = desk();
    d.results.iter().find(|(r, _)| r == request).map(|(_, res)| res.clone())
}

/// Tries to decrypt `packet` with any active, non-expired ephemeral session key.
/// Checks monotonic `seq` counter and refreshes idle expiry on success.
pub(super) fn open_session(packet: &str) -> Option<Result<(Json, Peer, [u8; 32])>> {
    let now = now_seconds();
    let mut d = desk();
    d.sessions
        .retain(|s| now <= s.expires_at && now.saturating_sub(s.last_active) <= SESSION_IDLE_SECONDS);
    let mut matched = None;
    for (i, sess) in d.sessions.iter().enumerate() {
        if let Ok(req) = link::open(packet, &sess.key) {
            matched = Some((i, req));
            break;
        }
    }
    let (i, req) = matched?;
    let sess = &mut d.sessions[i];
    if text(&req, "session_id") != sess.id {
        return Some(Err("Session id mismatch".into()));
    }
    let seq = get(&req, "seq").string().trim_matches('"').parse::<u64>().unwrap_or(0);
    if seq == 0 || seq <= sess.last_seq {
        return Some(Err("Replayed or out-of-order session counter".into()));
    }
    sess.last_seq = seq;
    sess.last_active = now;
    Some(Ok((req, sess.peer.clone(), sess.key)))
}

/// Revokes all active sessions belonging to `device`.
pub(super) fn revoke_device(device: &str) {
    desk().sessions.retain(|s| s.peer.device != device);
}

/// Revokes any active sessions whose device is no longer in keep_ids.
pub(super) fn refresh_device_peers(devices: &[Json]) {
    let mut d = desk();
    d.sessions.retain(|s| {
        s.peer.device == "shared" || devices.iter().any(|dev| text(dev, "id") == s.peer.device)
    });
    for sess in &mut d.sessions {
        if sess.peer.device == "shared" {
            continue;
        }
        if let Some(dev) = devices.iter().find(|dev| text(dev, "id") == sess.peer.device) {
            let areas = match get(dev, "areas") {
                Arr(list) => list.iter().filter_map(|v| v.text().ok().map(|t| t.to_string())).collect(),
                _ => Vec::new(),
            };
            sess.peer.scope = api::Scope::parse(&text(dev, "scope"));
            sess.peer.areas = areas;
            sess.peer.name = text(dev, "name");
        }
    }
}

pub(super) fn retain_devices(keep_ids: &[String]) {
    let stale: Vec<String> = desk()
        .sessions
        .iter()
        .map(|s| s.peer.device.clone())
        .filter(|id| id != "shared" && !keep_ids.iter().any(|k| k == id))
        .collect();
    for id in stale {
        revoke_device(&id);
    }
}

fn revision() -> Result<String> {
    Ok(network::b64(&state_crypto::random_bytes(16)?))
}

fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(super) fn reset() {
    *desk() = Desktop::default();
}

pub(super) fn delivered(token: &str) -> bool {
    let d = desk();
    d.revision != token && d.job.is_none()
}

pub(crate) fn waiting() -> bool {
    desk().job.is_some()
}

fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    get(value, key).array().map(|a| a.as_slice()).unwrap_or(&[])
}

/// Host files listed under the workspace snapshot's `downloads`.
fn downloads_of(snapshot: &Json) -> Vec<(String, u64)> {
    rows(get(get(snapshot, "workspace"), "data"), "downloads")
        .iter()
        .filter_map(|d| {
            let path = text(d, "path");
            if path.is_empty() {
                return None;
            }
            let size = std::fs::metadata(&path).ok().filter(|m| m.is_file())?.len();
            Some((path, size))
        })
        .collect()
}

/// Publishes the host state to linked devices: the original task view and the
/// protocol-v2 snapshot and catalog.
pub(crate) fn publish(state: &Json, ui: &Json) {
    if get(state, "task_host") == &Null {
        return;
    }
    let _ = ui;
    let active = text(state, "active");
    let mut chats = Vec::new();
    for chat in rows(state, "chats") {
        let mut c = Conversation {
            id: text(chat, "id"),
            title: text(chat, "title").chars().take(72).collect(),
            body: String::new(),
        };
        for message in rows(chat, "messages") {
            if let Some(line) = application::linked_line(message) {
                c.body.push_str(&line);
                c.body.push_str("\n\n");
            }
        }
        chats.push(c);
    }
    let mut review = String::new();
    let mut decision = None;
    if text(state, "dialog") == "approval" && get(state, "pending") != &Null {
        let pending = get(state, "pending");
        review = format!("Approve {}", text(pending, "name"));
        for key in ["summary", "reason", "arguments", "command", "path"] {
            let value = match get(pending, key) {
                Str(t) => t.clone(),
                Null => continue,
                other => other.string(),
            };
            if !value.is_empty() {
                review.push_str(&format!("\n{key}\n{value}"));
            }
        }
        decision = Some(pending.clone());
    }
    let snapshot = api::snapshot(state);
    let snapshot_rev = api::digest(&snapshot.string());
    let catalog = api::catalog(state).string();
    let catalog_rev = api::digest(&catalog);
    let downloads = downloads_of(&snapshot);
    let mut d = desk();
    d.revision = revision().unwrap_or_default();
    d.active = active;
    d.chats = chats;
    d.review = review;
    d.decision = decision;
    d.voice = link::voice_values(state);
    d.snapshot = snapshot;
    d.snapshot_rev = snapshot_rev;
    d.catalog = catalog;
    d.catalog_rev = catalog_rev;
    d.downloads = downloads;
    d.last_publish = Some(std::time::Instant::now());
    if boolean(state, "notice_error") {
        d.note = text(state, "notice").chars().take(400).collect();
    }
}

/// Publishes live model output to linked devices at most four times a second.
pub(crate) fn publish_progress(state: &Json, ui: &Json) {
    if get(state, "task_host") == &Null {
        return;
    }
    let due = desk()
        .last_publish
        .is_none_or(|t| t.elapsed() >= std::time::Duration::from_millis(250));
    if due {
        publish(state, ui);
    }
}

fn page(body: &str, offset: usize, info: &mut Json, key: &str) {
    let end = body.len().saturating_sub(offset);
    let end = body.floor_char_boundary(end);
    let start = body.ceil_char_boundary(end.saturating_sub(2900));
    put(info, key, s(&body[start..end]));
    if start > 0 {
        put(info, "older", Num((body.len() - start).to_string()));
    }
    if end < body.len() {
        put(
            info,
            "newer",
            Num((body.len() - end.saturating_add(2900).min(body.len())).to_string()),
        );
    }
}

// ------------------------------------------------------------ protocol v2

fn audit(d: &mut Desktop, peer: &Peer, command: &str, result: &str) {
    let entry = obj(vec![
        ("time", Num(now_seconds().to_string())),
        ("device", s(&peer.device)),
        ("name", s(&peer.name)),
        ("scope", s(peer.scope.name())),
        ("command", s(command)),
        ("result", s(&result.chars().take(240).collect::<String>())),
    ]);
    d.audit.push_back(entry.clone());
    while d.audit.len() > AUDIT_LIMIT {
        d.audit.pop_front();
    }
    d.audit_pending.push(entry);
}

/// Moves new audit entries into host state (`remote_audit`, newest last).
fn flush_audit(d: &mut Desktop, state: &mut Json) {
    if d.audit_pending.is_empty() {
        return;
    }
    let mut list = rows(state, "remote_audit").to_vec();
    list.append(&mut d.audit_pending);
    let excess = list.len().saturating_sub(AUDIT_LIMIT);
    list.drain(..excess);
    put(state, "remote_audit", Arr(list));
}

/// Rejects replayed or stale requests.
fn fresh(d: &mut Desktop, req: &Json) -> Result<()> {
    let nonce = text(req, "nonce");
    if nonce.len() < 16 || nonce.len() > 64 || !nonce.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b)) {
        return Err("Request nonce missing".into());
    }
    let ts = get(req, "ts").string().trim_matches('"').parse::<i64>().map_err(|_| "Request time missing")?;
    if (now_seconds() - ts).abs() > SKEW_SECONDS {
        return Err("Request time is more than two minutes from the host clock. Check the clock on this device.".into());
    }
    if d.seen.iter().any(|n| *n == nonce) {
        return Err("Replayed request refused".into());
    }
    d.seen.push_back(nonce);
    while d.seen.len() > SEEN_LIMIT {
        d.seen.pop_front();
    }
    Ok(())
}

/// One part of a large body. A new `key` means the content moved on and the
/// controller must start again from offset 0.
fn part(d: &mut Desktop, peer_tag: &str, key: &str, body: String, req: &Json, info: &mut Json) {
    let scoped_key = format!("{peer_tag}:{key}");
    let key = scoped_key.as_str();
    let want = text(req, "key");
    let want = if want.starts_with(&format!("{peer_tag}:")) { want } else { String::new() };
    let mut offset = number(req, "offset").max(0) as usize;
    let body = if want == key || want.is_empty() {
        if !d.served.iter().any(|(k, _)| k == key) {
            d.served.push_back((key.to_string(), body));
            while d.served.len() > 4 {
                d.served.pop_front();
            }
        }
        if want.is_empty() {
            offset = 0;
        }
        d.served.iter().find(|(k, _)| k == key).map(|(_, b)| b.clone()).unwrap_or_default()
    } else if let Some((_, b)) = d.served.iter().find(|(k, _)| *k == want) {
        // Keep serving the body the controller started reading.
        put(info, "key", s(&want));
        let b = b.clone();
        return part_of(&b, offset, info);
    } else {
        offset = 0;
        d.served.push_back((key.to_string(), body.clone()));
        while d.served.len() > 4 {
            d.served.pop_front();
        }
        body
    };
    put(info, "key", s(key));
    part_of(&body, offset, info);
}

fn part_of(body: &str, offset: usize, info: &mut Json) {
    let offset = body.floor_char_boundary(offset.min(body.len()));
    let mut size = PART;
    let chunk = loop {
        let end = body.floor_char_boundary(offset.saturating_add(size).min(body.len()));
        let chunk = &body[offset..end];
        if s(chunk).string().len() <= 120_000 || size <= 1024 {
            break chunk;
        }
        size /= 2;
    };
    put(info, "from", Num(offset.to_string()));
    put(info, "total", Num(body.len().to_string()));
    put(info, "part", s(chunk));
}

fn need(peer: &Peer, scope: api::Scope, what: &str) -> Result<()> {
    if peer.scope < scope {
        return Err(format!("{what} needs {} access; this device has {} access", scope.name(), peer.scope.name()));
    }
    Ok(())
}

fn upload_dir(device: &str) -> std::path::PathBuf {
    let safe: String = device.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(40).collect();
    std::env::temp_dir().join("rllm-remote-uploads").join(if safe.is_empty() { "device".into() } else { safe })
}

fn upload(d: &mut Desktop, req: &Json, peer: &Peer, info: &mut Json) -> Result<()> {
    need(peer, api::Scope::Operate, "Uploading files")?;
    if !peer.allows_area("workspace") && !peer.allows_area("chats") && !peer.allows_area("media") && !peer.allows_area("connections") && !peer.allows_area("turns") {
        return Err("Uploading files is outside this device's allowed areas".into());
    }
    let id = text(req, "upload");
    if !(8..=40).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err("Invalid upload id".into());
    }
    let offset = number(req, "offset").max(0) as usize;
    let data = network::unbase64(&text(req, "data"))?;
    if data.len() > CHUNK {
        return Err("Upload chunk exceeds 64 KiB".into());
    }
    if offset == 0 && !d.uploads.iter().any(|u| u.id == id && u.device == peer.device) {
        let total = number(req, "total").max(0) as usize;
        if total == 0 {
            return Err("Upload is empty".into());
        }
        let raw = text(req, "name");
        let name: String = raw
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(120)
            .collect();
        let name = name.trim().trim_start_matches('.').to_string();
        if name.is_empty() {
            return Err("Name the file".into());
        }
        let dir = upload_dir(&peer.device).join(&id);
        std::fs::create_dir_all(&dir).map_err(|e| format!("Upload folder: {e}"))?;
        let path = dir.join(name);
        std::fs::File::create(&path).map_err(|e| format!("Upload file: {e}"))?;
        // Bounded history: forget the oldest finished transfers.
        while d.uploads.len() >= 64 {
            let old = d.uploads.remove(0);
            if let Some(parent) = old.path.parent() {
                let _ = std::fs::remove_dir_all(parent);
            }
        }
        d.uploads.push(Upload { id: id.clone(), device: peer.device.clone(), path, total, received: 0 });
    }
    let u = d
        .uploads
        .iter_mut()
        .find(|u| u.id == id && u.device == peer.device)
        .ok_or("Upload not started")?;
    if offset != u.received {
        put(info, "received", Num(u.received.to_string()));
        return Err(format!("Upload expected offset {}", u.received));
    }
    if u.received + data.len() > u.total {
        return Err("Upload exceeds its declared size".into());
    }
    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&u.path)
        .and_then(|mut f| f.write_all(&data))
        .map_err(|e| format!("Upload write: {e}"))?;
    u.received += data.len();
    put(info, "upload", s(&id));
    put(info, "received", Num(u.received.to_string()));
    put(info, "complete", Bool(u.received == u.total));
    Ok(())
}

fn download(d: &Desktop, req: &Json, peer: &Peer, info: &mut Json) -> Result<()> {
    need(peer, api::Scope::Read, "Downloading files")?;
    let path = text(req, "path");
    let remote_export = Path::new(&path).parent().is_some_and(|parent| parent.file_name().is_some_and(|name| name == "remote-exports"));
    if remote_export {
        let owner = d.downloads.iter().find(|(p, _)| *p == path);
        if owner.is_none() {
            return Err("That file is not offered for download".into());
        }
        let recorded = std::fs::read_to_string(format!("{path}.owner")).unwrap_or_default();
        if recorded.trim() != peer.device {
            return Err("That export belongs to another paired device".into());
        }
    } else if !peer.allows_area("workspace") {
        return Err("Downloading files requires the workspace area".into());
    }
    let (_, size) = d
        .downloads
        .iter()
        .find(|(p, _)| *p == path)
        .ok_or("That file is not offered for download")?;
    let offset = number(req, "offset").max(0) as u64;
    if offset > *size {
        return Err("Download offset past the end".into());
    }
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(&path).map_err(|e| format!("Download: {e}"))?;
    file.seek(SeekFrom::Start(offset)).map_err(|e| format!("Download: {e}"))?;
    let mut buf = vec![0u8; CHUNK.min((*size - offset) as usize)];
    file.read_exact(&mut buf).map_err(|e| format!("Download: {e}"))?;
    put(info, "path", s(&path));
    put(info, "size", Num(size.to_string()));
    put(info, "offset", Num(offset.to_string()));
    put(info, "data", s(&network::b64(&buf)));
    put(info, "done", Bool(offset + buf.len() as u64 >= *size));
    Ok(())
}

/// Replaces `Kind::File` upload ids with the staged host paths of this device's
/// completed uploads.
fn resolve_files(d: &Desktop, id: &str, params: &mut Json, peer: &Peer) -> Result<()> {
    let Some((_, command)) = api::find(id) else { return Ok(()) };
    for p in command.params {
        if !matches!(p.kind, api::Kind::File) {
            continue;
        }
        let upload = text(params, p.key);
        if upload.is_empty() {
            continue;
        }
        let u = d
            .uploads
            .iter()
            .find(|u| u.id == upload && u.device == peer.device && u.received == u.total)
            .ok_or_else(|| format!("{}: finish sending the file first", p.label))?;
        put(params, p.key, s(&u.path.to_string_lossy()));
    }
    Ok(())
}

/// Protocol v2. Every op answers for the device the request's key belongs to.
fn rc(
    d: &mut Desktop,
    req: &Json,
    peer: &Peer,
    device_key: &[u8; 32],
    running: Option<&mut Running>,
    mut info: Json,
) -> Result<Json> {
    fresh(d, req)?;
    let op = text(req, "op");
    put(&mut info, "session", Bool(true));
    put(&mut info, "version", Num(api::VERSION.to_string()));
    put(&mut info, "snapshot_rev", s(&d.snapshot_rev));
    put(&mut info, "catalog_rev", s(&d.catalog_rev));
    put(&mut info, "queued", Bool(d.job.is_some()));
    put(&mut info, "running", Bool(running.is_some()));
    let outcome: Result<()> = (|| {
        match op.as_str() {
            "hello" => {
                put(&mut info, "device", s(&peer.device));
                put(&mut info, "name", s(&peer.name));
                put(&mut info, "scope", s(peer.scope.name()));
                put(&mut info, "areas", Arr(peer.areas.iter().map(|a| s(a)).collect()));
                put(
                    &mut info,
                    "host",
                    s(&std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")).unwrap_or_default()),
                );
                let client_challenge = text(req, "client_challenge");
                if client_challenge.len() >= 16 && client_challenge.len() <= 128 {
                    let server_challenge = revision()?;
                    let session_id = revision()?.replace(['+', '/', '='], "");
                    let session_key = link::derive_session_key(
                        device_key,
                        &client_challenge,
                        &server_challenge,
                        &session_id,
                    );
                    let now = now_seconds();
                    let expires_at = now.saturating_add(SESSION_TTL_SECONDS);
                    d.sessions.retain(|s| now <= s.expires_at && now.saturating_sub(s.last_active) <= SESSION_IDLE_SECONDS);
                    while d.sessions.len() >= SESSION_LIMIT {
                        d.sessions.remove(0);
                    }
                    d.sessions.push(Session {
                        id: session_id.clone(),
                        peer: peer.clone(),
                        key: session_key,
                        expires_at,
                        last_active: now,
                        last_seq: 0,
                    });
                    put(&mut info, "session_id", s(&session_id));
                    put(&mut info, "server_challenge", s(&server_challenge));
                    put(&mut info, "expires_at", Num(expires_at.to_string()));
                    put(&mut info, "idle_timeout", Num(SESSION_IDLE_SECONDS.to_string()));
                }
                audit(d, peer, "hello", "connected");
            }
            "catalog" => {
                let (key, body) = if peer.areas.is_empty() {
                    (format!("c{}", d.catalog_rev), d.catalog.clone())
                } else {
                    let mut parsed = crate::parse(&d.catalog).unwrap_or_else(|_| obj(vec![]));
                    let filtered: Vec<Json> = match get(&parsed, "areas") { Arr(v) => v.clone(), _ => Vec::new() }
                        .into_iter()
                        .filter(|a| peer.allows_area(&text(a, "id")))
                        .collect();
                    put(&mut parsed, "areas", Arr(filtered));
                    let body = parsed.string();
                    (format!("c{}{}", d.catalog_rev, api::digest(&peer.areas.join(","))), body)
                };
                let peer_tag = api::digest(&peer.areas.join(","));
                part(d, &peer_tag, &key, body, req, &mut info);
            }
            "snapshot" => {
                let known = get(req, "known");
                let allowed_snap = if peer.areas.is_empty() {
                    d.snapshot.clone()
                } else if let Obj(fields) = &d.snapshot {
                    obj(fields.0.iter().filter(|(id, _)| peer.allows_area(id)).map(|(id, v)| (id.as_str(), v.clone())).collect())
                } else {
                    obj(vec![])
                };
                let body = api::delta(&allowed_snap, known).string();
                let key = format!("s{}{}{}", d.snapshot_rev, api::digest(&known.string()), api::digest(&peer.areas.join(",")));
                let peer_tag = api::digest(&peer.areas.join(","));
                part(d, &peer_tag, &key, body, req, &mut info);
            }
            "invoke" => {
                let id = text(req, "id");
                let request = text(req, "request");
                let (area, command) = api::find(&id).ok_or_else(|| format!("Unknown remote command {id}"))?;
                if let Err(e) = need(peer, command.scope, command.title) {
                    audit(d, peer, &id, "denied: scope");
                    return Err(e);
                }
                if !peer.allows_area(area.id) {
                    audit(d, peer, &id, "denied: area");
                    return Err(format!("{} is outside this device's allowed areas", command.title));
                }
                if d.job.is_some() {
                    return Err("The host is processing another command. Try again in a moment.".into());
                }
                let mut params = get(req, "params").clone();
                if params == Null {
                    params = obj(vec![]);
                }
                resolve_files(d, &id, &mut params, peer)?;
                d.revision = revision()?;
                d.job = Some(Job {
                    action: String::new(),
                    inputs: Null,
                    target: d.active.clone(),
                    decision: Null,
                    call: Some(Call { request: request.clone(), id: id.clone(), params, peer: peer.clone() }),
                });
                put(&mut info, "accepted", Bool(true));
                put(&mut info, "queued", Bool(true));
            }
            "result" => {
                let request = text(req, "request");
                match d.results.iter().find(|(r, _)| *r == request) {
                    Some((_, result)) => put(&mut info, "result", result.clone()),
                    None => put(&mut info, "pending", Bool(
                        d.executing_request == request
                            || d.job.as_ref().is_some_and(|j| j.call.as_ref().is_some_and(|c| c.request == request))
                    )),
                }
            }
            "task" => {
                let what = text(req, "action");
                need(peer, if what == "status" { api::Scope::Read } else { api::Scope::Operate }, "Task control")?;
                if !peer.allows_area("turns") {
                    return Err("Task control is outside this device's allowed areas".into());
                }
                let Some(r) = running else {
                    put(&mut info, "state", s("Idle"));
                    if what != "status" {
                        return Err("No task is running".into());
                    }
                    return Ok(());
                };
                match what.as_str() {
                    "status" => {}
                    "pause" => r.paused = true,
                    "resume" => r.paused = false,
                    "cancel" => {
                        r.cancelling = true;
                        set_cancel_flag(true);
                    }
                    "guide" => {
                        let msg = text(req, "text");
                        if msg.trim().is_empty() || msg.len() > 16384 {
                            return Err("Enter an instruction of up to 16 KiB".into());
                        }
                        if r.cancelling || d.guidance.len() >= 32 {
                            return Err("The host cannot take more instructions right now".into());
                        }
                        d.guidance.push(msg);
                    }
                    _ => return Err("Unknown task action".into()),
                }
                if what != "status" {
                    r.revision = revision()?;
                    audit(d, peer, &format!("task.{what}"), "ok");
                }
                let state = if r.cancelling { "Cancelling" } else if r.paused { if r.waiting { "Paused" } else { "Pausing" } } else { "Running" };
                put(&mut info, "state", s(state));
                put(&mut info, "phase", s(r.phase));
                put(&mut info, "steps", Num(r.steps.to_string()));
                put(&mut info, "seconds", Num(r.started.elapsed().as_secs().to_string()));
            }
            "upload" => upload(d, req, peer, &mut info)?,
            "download" => download(d, req, peer, &mut info)?,
            "audit" => {
                need(peer, api::Scope::Admin, "The activity log")?;
                put(&mut info, "audit", Arr(d.audit.iter().rev().take(200).cloned().collect()));
            }
            _ => return Err(format!("Unknown remote operation {op}")),
        }
        Ok(())
    })();
    if let Err(error) = outcome {
        put(&mut info, "accepted", Bool(false));
        put(&mut info, "error", s(&error));
    }
    Ok(info)
}

/// Scope each original task-view command needs.
fn legacy_scope(command: &str) -> api::Scope {
    match command {
        "status" => api::Scope::Read,
        "approve" | "reject" => api::Scope::Approve,
        "settings" => api::Scope::Configure,
        _ => api::Scope::Operate,
    }
}

pub(super) fn respond(
    req: &Json,
    mut info: Json,
    running: Option<&mut Running>,
    peer: &Peer,
    device_key: &[u8; 32],
) -> Result<Json> {
    let mut d = desk();
    if d.revision.is_empty() || !boolean(req, "session") {
        return Ok(info);
    }
    let command = field(req, "command")?;
    if command == "rc" {
        return rc(&mut d, req, peer, device_key, running, info);
    }
    let busy = running.is_some();
    let rev = running
        .as_deref()
        .map(|r| r.revision.clone())
        .unwrap_or_else(|| d.revision.clone());
    let mut note = d.note.clone();
    let mut current = rev.clone();
    let legacy_area = match command {
        "status" => None,
        "send" | "pause" | "resume" | "cancel" => Some("turns"),
        "new" | "open" => Some("chats"),
        "approve" | "reject" => Some("approvals"),
        "settings" => Some("media"),
        _ => Some("turns"),
    };
    if let Some(req_area) = legacy_area {
        if !peer.allows_area(req_area) {
            put(&mut info, "accepted", Bool(false));
            put(&mut info, "note", s("This action is outside this device's allowed areas."));
            return Ok(info);
        }
    }
    if !matches!(command, "status" | "pause" | "resume" | "cancel") {
        let msg = text(req, "message");
        let accepted = if peer.scope < legacy_scope(command) {
            note = format!("This device has {} access.", peer.scope.name());
            false
        } else if text(req, "revision") != rev || rev.is_empty() {
            note = "Desktop changed. Refresh before trying again.".into();
            false
        } else if matches!(command, "send" | "new") && (msg.trim().is_empty() || msg.len() > 16384)
        {
            note = "Enter a message of up to 16 KiB.".into();
            false
        } else if let Some(r) = running {
            if command == "send" && !r.cancelling && d.guidance.len() < 32 {
                current = revision()?;
                r.revision = current.clone();
                d.guidance.push(msg);
                note = "Instruction queued for the main agent.".into();
                true
            } else {
                note = "Desktop busy. Refresh before trying again.".into();
                false
            }
        } else if d.job.is_some() {
            note = "Desktop is processing your last action.".into();
            false
        } else {
            let action = match command {
                "send" | "new" | "settings" if d.decision.is_none() => Some(command.to_string()),
                "approve" | "reject" if d.decision.is_some() => Some(command.to_string()),
                "open" if d.decision.is_none() => d
                    .chats
                    .iter()
                    .find(|c| c.id == text(req, "chat"))
                    .map(|c| format!("history:{}", c.id)),
                _ => None,
            };
            if let Some(action) = action {
                let inputs = if command == "settings" {
                    link::voice_inputs(req)?
                } else if matches!(command, "new" | "send") {
                    obj(vec![("draft", s(&msg))])
                } else {
                    obj(vec![])
                };
                current = revision()?;
                d.revision = current.clone();
                d.job = Some(Job {
                    action,
                    inputs,
                    target: d.active.clone(),
                    decision: d.decision.clone().unwrap_or(Null),
                    call: None,
                });
                note = "Sent to desktop. Refresh for the result.".into();
                d.note.clear();
                true
            } else {
                note = "Action no longer available. Refresh the desktop view.".into();
                false
            }
        };
        put(&mut info, "accepted", Bool(accepted));
    }
    put(&mut info, "revision", s(&current));
    put(&mut info, "session", Bool(true));
    put(&mut info, "queued", Bool(d.job.is_some()));
    put(&mut info, "note", s(&note));
    put(&mut info, "active", s(&d.active));
    if peer.allows_area("media") {
        put(
            &mut info,
            "voice",
            Arr(d.voice.iter().map(|v| s(v)).collect()),
        );
    }
    let offset = number(req, "offset").max(0) as usize;
    if !peer.allows_area("chats") {
        if d.decision.is_some() && !busy && peer.allows_area("approvals") {
            let mut review = obj(vec![]);
            page(&d.review, number(req, "review_offset").max(0) as usize, &mut review, "text");
            put(&mut info, "review", review);
        }
    } else if text(req, "view") == "history" {
        let items = d
            .chats
            .iter()
            .skip(offset)
            .take(8)
            .map(|c| obj(vec![("id", s(&c.id)), ("title", s(&c.title))]))
            .collect();
        put(&mut info, "list", Arr(items));
        if d.chats.len() > offset.saturating_add(8) {
            put(&mut info, "older", Num((offset + 8).to_string()));
        }
        if offset > 0 {
            put(
                &mut info,
                "newer",
                Num(offset.saturating_sub(8).to_string()),
            );
        }
    } else {
        let chat = text(req, "chat");
        let target = if chat.is_empty() { &d.active } else { &chat };
        if let Some(c) = d.chats.iter().find(|c| &c.id == target) {
            put(&mut info, "chat", s(&c.id));
            put(&mut info, "title", s(&c.title));
            page(&c.body, offset, &mut info, "transcript");
        }
        if d.decision.is_some() && !busy && peer.allows_area("approvals") {
            let mut review = obj(vec![]);
            page(
                &d.review,
                number(req, "review_offset").max(0) as usize,
                &mut review,
                "approval",
            );
            for name in ["older", "newer"] {
                if get(&review, name) != &Null {
                    put(
                        &mut info,
                        &format!("review_{name}"),
                        get(&review, name).clone(),
                    );
                }
            }
            put(&mut info, "approval", get(&review, "approval").clone());
            put(&mut info, "report", s("Waiting for your decision"));
        }
    }
    Ok(info)
}

pub(crate) fn collect(state: &mut Json) {
    let mut d = desk();
    flush_audit(&mut d, state);
    if d.guidance.is_empty() || text(state, "active") != d.active {
        return;
    }
    let mut text = text(state, "linked_instructions");
    for item in d.guidance.drain(..) {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&item);
    }
    put(state, "linked_instructions", s(&text));
}

/// Runs a typed command through the host dispatcher and records its result.
fn run_call(
    state: &mut Json,
    root: &str,
    call: Call,
    shown: &mut dyn FnMut(&Json),
) -> Result<Json> {
    let mut last = Null;
    struct RemoteGuard;
    impl Drop for RemoteGuard {
        fn drop(&mut self) { link::REMOTE_COMMAND.with(|flag| flag.set(false)); }
    }
    link::REMOTE_COMMAND.with(|flag| flag.set(true));
    let _remote_guard = RemoteGuard;
    put(state, "remote_command_device", s(&call.peer.device));
    let outcome = api::invoke(state, call.peer.scope, &call.id, &call.params, &mut |st, action, inputs| {
        let ui = advance_inner(st, root, action, inputs, shown)?;
        last = ui.clone();
        Ok(ui)
    });
    let (result, summary) = match outcome {
        Ok(done) => {
            let mut r = done;
            let permit = get(state, "remote_commit_permit").clone();
            if permit != Null && call.id == "harness.self_commit_review" && call.peer.scope == api::Scope::Admin && !boolean(&r, "error") {
                put(&mut r, "commit_permit", get(&permit, "commit_permit").clone());
                put(&mut r, "expires_in_seconds", get(&permit, "expires_in_seconds").clone());
                put(state, "remote_commit_permit", Null);
            }
            let staged = text(state, "remote_export_delivery");
            if !staged.is_empty() {
                if !boolean(&r, "error") {
                    put(&mut r, "remote_export_file", s(&staged));
                }
                put(state, "remote_export_delivery", Null);
            }
            let delivery = get(state, "remote_pairing_delivery").clone();
            if delivery != Null && (call.id == "devices.show_codes" || call.id == "devices.pair_device") && call.peer.scope == api::Scope::Admin && !boolean(&r, "error") {
                put(&mut r, "pairing", delivery.clone());
            }
            if delivery != Null {
                put(state, "remote_pairing_delivery", Null);
            }
            put(&mut r, "ok", Bool(true));
            let summary = if boolean(&r, "error") { format!("error: {}", text(&r, "notice")) } else { "ok".to_string() };
            (r, summary)
        }
        Err(error) => {
            put(state, "notice", s(&error));
            put(state, "notice_error", Bool(true));
            (obj(vec![("ok", Bool(false)), ("command", s(&call.id)), ("error", s(&error))]), format!("error: {error}"))
        }
    };
    let mut d = desk();
    audit(&mut d, &call.peer, &call.id, &summary);
    flush_audit(&mut d, state);
    if !call.request.is_empty() {
        d.results.push_back((call.request, result));
        while d.results.len() > RESULT_LIMIT {
            d.results.pop_front();
        }
    }
    drop(d);
    Ok(if last == Null { application::linked_ui(state) } else { last })
}

pub(crate) fn run(
    state: &mut Json,
    root: &str,
    inputs: Json,
    shown: &mut dyn FnMut(&Json),
) -> Result<Json> {
    let mut job = desk().job.take().ok_or("No linked action queued")?;
    if let Some(call) = job.call.take() {
        desk().executing_request = call.request.clone();
        let out = run_call(state, root, call, shown);
        desk().executing_request.clear();
        return out;
    }
    if job.target != text(state, "active")
        || job.decision != *get(state, "pending")
        || (job.decision != Null && text(state, "dialog") != "approval")
    {
        desk().note = "Desktop changed before delivery. Action skipped.".into();
        return Ok(application::linked_ui(state));
    }
    let draft = text(&inputs, "draft");
    let mut action = job.action.as_str();
    let mut payload = job.inputs;
    if matches!(action, "new" | "send")
        && (rows(state, "chats")
            .iter()
            .any(|c| text(c, "id") == job.target && !rows(c, "draft_attachments").is_empty())
            && action == "send")
    {
        desk().note =
            "The desktop has unsent attachments. Start a new task to keep those private.".into();
        return Ok(application::linked_ui(state));
    }
    if action == "new" {
        link::remember_draft(state, &draft);
        let prev = text(state, "active");
        let ui = advance_inner(state, root, "new", obj(vec![("draft", s(&draft))]), shown)?;
        if text(state, "active") == prev {
            return Ok(ui);
        }
        action = "send";
    } else if action == "settings" {
        advance_inner(state, root, "voice_settings", obj(vec![]), shown)?;
        action = "voice_settings_save";
    } else if action.starts_with("history:") {
        put(&mut payload, "draft", s(&draft));
    }
    let mut ui = advance_inner(state, root, action, payload, shown)?;
    if matches!(
        job.action.as_str(),
        "send" | "settings" | "approve" | "reject"
    ) && !draft.is_empty()
    {
        put(state, "draft", s(&draft));
        put(&mut ui, "draft", s(&draft));
    }
    if job.action == "settings" && !boolean(state, "notice_error") {
        desk().note = "Voice preferences saved.".into();
    }
    Ok(ui)
}

#[cfg(test)]
mod remote_host_tests {
    use super::*;

    const TEST_KEY: [u8; 32] = [0x42u8; 32];

    fn peer(scope: api::Scope) -> Peer {
        Peer { device: "dev1".into(), name: "Phone".into(), scope, areas: Vec::new() }
    }

    fn req(op: &str, extra: Vec<(&str, Json)>) -> Json {
        let mut r = obj(vec![
            ("command", s("rc")),
            ("session", Bool(true)),
            ("op", s(op)),
            ("request", s(&revision().unwrap())),
            ("nonce", s(&revision().unwrap())),
            ("ts", Num(now_seconds().to_string())),
        ]);
        for (k, v) in extra {
            put(&mut r, k, v);
        }
        r
    }

    fn ask(r: &Json, p: &Peer) -> Json {
        let mut d = desk();
        rc(&mut d, r, p, &TEST_KEY, None, obj(vec![])).unwrap()
    }

    /// Reads a parted body to the end.
    fn read_all(op: &str, extra: Vec<(&str, Json)>, p: &Peer) -> String {
        let mut body = String::new();
        let mut key = String::new();
        loop {
            let mut e = extra.clone();
            e.push(("offset", Num(body.len().to_string())));
            e.push(("key", s(&key)));
            let r = ask(&req(op, e), p);
            assert_eq!(get(&r, "error"), &Null, "{}", r.string());
            key = text(&r, "key");
            body.push_str(&text(&r, "part"));
            if body.len().to_string() == get(&r, "total").string() {
                return body;
            }
        }
    }

    // One test: the host session is process-wide.
    #[test]
    fn typed_protocol_serves_scopes_replays_transfers_and_audit() {
        reset();
        let marker = "SECRET-host-9d1";
        let state = obj(vec![
            ("task_host", obj(vec![("key", s(marker))])),
            ("active", s("c1")),
            ("profiles", Arr(vec![obj(vec![("name", s("p")), ("key", s(marker))])])),
        ]);
        publish(&state, &obj(vec![]));
        let admin = peer(api::Scope::Admin);
        let reader = peer(api::Scope::Read);

        // Handshake negotiates an ephemeral session key and monotonic counter.
        let challenge = "client-challenge-0123456789abcdef";
        let hello = ask(&req("hello", vec![("client_challenge", s(challenge))]), &reader);
        assert_eq!(text(&hello, "scope"), "read");
        assert_eq!(text(&hello, "device"), "dev1");
        let sid = text(&hello, "session_id");
        let server_challenge = text(&hello, "server_challenge");
        assert!(!sid.is_empty() && !server_challenge.is_empty());
        let skey = link::derive_session_key(&TEST_KEY, challenge, &server_challenge, &sid);
        let p1 = link::seal(&req("hello", vec![("session_id", s(&sid)), ("seq", Num("1".into()))]), &skey).unwrap();
        let (_, p_opened, k_opened) = open_session(&p1).unwrap().unwrap();
        assert_eq!(p_opened.device, "dev1");
        assert_eq!(k_opened, skey);
        // Replaying seq=1 fails monotonic counter check.
        assert!(open_session(&p1).unwrap().is_err());
        // Advancing to seq=2 succeeds.
        let p2 = link::seal(&req("hello", vec![("session_id", s(&sid)), ("seq", Num("2".into()))]), &skey).unwrap();
        assert!(open_session(&p2).unwrap().is_ok());
        // Revoking the device immediately kills its ephemeral session.
        revoke_device("dev1");
        assert!(open_session(&p2).is_none());

        // Catalog and snapshot arrive whole, in parts, without secrets.
        let catalog = read_all("catalog", vec![], &reader);
        assert!(catalog.starts_with('{'));
        assert!(!catalog.contains(marker));
        let snap = read_all("snapshot", vec![("known", obj(vec![]))], &reader);
        assert!(!snap.contains(marker));
        let parsed = crate::parse(&snap).unwrap();
        // Known digests suppress unchanged areas.
        let mut known = obj(vec![]);
        if let Obj(fields) = &parsed {
            for (k, v) in fields.0.iter() {
                put(&mut known, k, get(v, "digest").clone());
            }
        }
        let none = read_all("snapshot", vec![("known", known)], &reader);
        assert_eq!(none, "{}");

        // Replays and stale clocks are refused at the protocol boundary (Err -> HTTP 401).
        let once = req("hello", vec![]);
        assert_eq!(get(&ask(&once, &reader), "error"), &Null);
        let replay_err = {
            let mut d = desk();
            rc(&mut d, &once, &reader, &TEST_KEY, None, obj(vec![])).unwrap_err()
        };
        assert!(replay_err.contains("Replayed"), "{replay_err}");
        let mut stale = req("hello", vec![]);
        put(&mut stale, "ts", Num((now_seconds() - 600).to_string()));
        let stale_err = {
            let mut d = desk();
            rc(&mut d, &stale, &reader, &TEST_KEY, None, obj(vec![])).unwrap_err()
        };
        assert!(stale_err.contains("clock"), "{stale_err}");

        // Scope: a read-only device cannot queue a command that needs more.
        if let Some(c) = api::areas().iter().flat_map(|a| a.commands.iter()).find(|c| c.scope > api::Scope::Read) {
            let r = ask(&req("invoke", vec![("id", s(c.id)), ("params", obj(vec![]))]), &reader);
            assert_eq!(get(&r, "accepted"), &Bool(false));
            assert!(desk().job.is_none());
            assert!(desk().audit.iter().any(|e| text(e, "result") == "denied: scope"));
        }
        // Custom area allow-list denies commands outside the allowed areas.
        let chats_only = Peer {
            device: "dev2".into(),
            name: "Limited".into(),
            scope: api::Scope::Admin,
            areas: vec!["chats".into()],
        };
        if let Some(c) = api::areas().iter().filter(|a| a.id != "chats").flat_map(|a| a.commands.iter()).next() {
            let r = ask(&req("invoke", vec![("id", s(c.id)), ("params", obj(vec![]))]), &chats_only);
            assert_eq!(get(&r, "accepted"), &Bool(false));
            assert!(text(&r, "error").contains("allowed areas"));
        }

        assert!(text(&ask(&req("audit", vec![]), &reader), "error").contains("admin"));
        assert!(!rows(&ask(&req("audit", vec![]), &admin), "audit").is_empty());

        // Upload in chunks; offsets must line up; the size is enforced.
        let bytes: Vec<u8> = (0..(CHUNK + 100)).map(|i| (i % 251) as u8).collect();
        let first = ask(&req("upload", vec![("upload", s("up-test-01")), ("name", s("../notes.txt")), ("total", Num(bytes.len().to_string())), ("offset", Num("0".into())), ("data", s(&network::b64(&bytes[..CHUNK])))]), &admin);
        assert_eq!(get(&first, "complete"), &Bool(false), "{}", first.string());
        let skipped = ask(&req("upload", vec![("upload", s("up-test-01")), ("offset", Num("5".into())), ("data", s(&network::b64(&bytes[..10])))]), &admin);
        assert!(text(&skipped, "error").contains("offset"));
        let last = ask(&req("upload", vec![("upload", s("up-test-01")), ("offset", Num(CHUNK.to_string())), ("data", s(&network::b64(&bytes[CHUNK..])))]), &admin);
        assert_eq!(get(&last, "complete"), &Bool(true));
        let staged = desk().uploads.iter().find(|u| u.id == "up-test-01").unwrap().path.clone();
        assert_eq!(staged.file_name().unwrap(), "notes.txt");
        assert_eq!(std::fs::read(&staged).unwrap(), bytes);
        assert!(text(&ask(&req("upload", vec![("upload", s("up-test-02")), ("name", s("big")), ("total", Num("0".into())), ("offset", Num("0".into())), ("data", s(""))]), &admin), "error").contains("empty"));
        assert!(text(&ask(&req("upload", vec![("upload", s("up-test-03")), ("name", s("x")), ("total", Num("3".into())), ("offset", Num("0".into())), ("data", s("AAAA"))]), &reader), "error").contains("operate"));

        // Only offered files download.
        assert!(text(&ask(&req("download", vec![("path", s(&staged.to_string_lossy()))]), &admin), "error").contains("not offered"));
        desk().downloads = vec![(staged.to_string_lossy().into_owned(), bytes.len() as u64)];
        let mut got = Vec::new();
        loop {
            let r = ask(&req("download", vec![("path", s(&staged.to_string_lossy())), ("offset", Num(got.len().to_string()))]), &reader);
            got.extend(network::unbase64(&text(&r, "data")).unwrap());
            if boolean(&r, "done") {
                break;
            }
        }
        assert_eq!(got, bytes);
        let _ = std::fs::remove_dir_all(upload_dir("dev1"));

        // Audit entries reach host state.
        let mut st = state.clone();
        collect(&mut st);
        assert!(!rows(&st, "remote_audit").is_empty());
        reset();
    }
}
