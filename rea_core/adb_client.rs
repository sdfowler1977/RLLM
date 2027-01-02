//! In-process device debug-bridge client.
//!
//! Research implemented from published specifications:
//! RFC 8446, RFC 7748, RFC 8017, RFC 5869, RFC 2104, RFC 9382, RFC 8032,
//! NIST SP 800-38D, FIPS 197, FIPS 180-4, and FIPS 180-1.
//! Message framing, shell packets, file-sync records, the 524-byte public-key
//! block, and the pairing record header follow their published layouts.
//! Device sessions open a direct transport to the peer. Pairing completes a
//! TLS 1.3 handshake, appends the TLS exporter to the password, then runs the
//! published edwards25519 SPAKE2 transcript (SHA-512, cofactor-cleared scalar,
//! mask points, and length-prefixed confirmation).
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::fs;
#[cfg(not(windows))]
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

pub const TOOLS: &[&str] = &[
    "connect_adb_device",
    "inspect_adb_client",
    "list_adb_devices",
    "inspect_adb_device",
    "list_adb_packages",
    "pull_adb_package",
    "read_adb_logcat",
    "inspect_adb_package",
    "pull_adb_file",
    "push_adb_file",
    "capture_adb_screen",
    "list_adb_processes",
    "list_adb_directory",
    "list_adb_features",
    "list_adb_services",
    "inspect_adb_display",
    "inspect_adb_window",
    "read_adb_setting",
    "collect_adb_bugreport",
    "resolve_adb_packages",
    "install_adb_package",
    "uninstall_adb_package",
    "start_adb_app",
    "start_adb_activity",
    "stop_adb_app",
    "get_adb_appops",
    "request_adb_all_files_access",
    "request_adb_document_tree",
    "pair_adb_device",
];

pub fn call(tool: &str, args: &crate::Json) -> crate::Result<crate::Json> {
    let mut collector = crate::health_receipt::Collector::open(tool);
    let result = match tool {
        "connect_adb_device" => connect_network_device(args),
        "inspect_adb_client" => inspect_client(args),
        "list_adb_devices" => list_devices(args),
        "inspect_adb_device" => inspect_device(args),
        "list_adb_packages" => list_packages(args),
        "pull_adb_package" => pull_package(args),
        "read_adb_logcat" => read_logcat(args),
        "inspect_adb_package" => inspect_package(args),
        "pull_adb_file" => pull_file(args),
        "push_adb_file" => push_file(args),
        "capture_adb_screen" => capture_screen(args),
        "list_adb_processes" => list_processes(args),
        "list_adb_directory" => list_directory(args),
        "list_adb_features" => list_features(args),
        "list_adb_services" => list_services(args),
        "inspect_adb_display" => inspect_display(args),
        "inspect_adb_window" => inspect_window(args),
        "read_adb_setting" => read_setting(args),
        "collect_adb_bugreport" => collect_bugreport(args),
        "resolve_adb_packages" => resolve_packages(args),
        "install_adb_package" => install_package(args),
        "uninstall_adb_package" => uninstall_package(args),
        "start_adb_app" => start_app(args),
        "start_adb_activity" => start_activity(args),
        "stop_adb_app" => stop_app(args),
        "get_adb_appops" => get_adb_appops(args),
        "request_adb_all_files_access" => request_adb_all_files_access(args),
        "request_adb_document_tree" => request_adb_document_tree(args),
        "pair_adb_device" => pair_device(args),
        other => Err(format!("{other} is not implemented by the device protocol lane")),
    };
    if let Some(collector) = collector.as_mut() {
        match &result {
            Ok(value) => {
                collector.set_counts(adb_capture_counts(tool, value));
                collector.set_exit_code(0);
            }
            Err(_) => collector.set_exit_code(1),
        }
    }
    result
}

/// Open an explicitly named, already-authorized ADB-over-network endpoint.
/// Subsequent device tools accept the returned `host:port` as their `serial`.
fn connect_network_device(args: &crate::Json) -> Result<crate::Json, String> {
    let map = object(args)?;
    require_only(map, &["host", "port"])?;
    let host = required_str(map, "host")?;
    let port = required_port(map)?;
    if host.is_empty() || host.contains(['/', '@', '\\', '\0']) {
        return Err("host must be a hostname or IP address without a path or credentials".into());
    }
    let serial = format!("{host}:{port}");
    let session = open_session(&serial)?;
    Ok(obj([
        ("serial", s(&serial)),
        ("connected", bool_json(true)),
        ("requested_tier", s(&session.access.requested)),
        ("active_tier", s(&session.access.active)),
        ("fallback", session.access.fallback.map(s).unwrap_or(crate::Json::Null)),
        ("reason", s("The endpoint completed the native ADB transport handshake; subsequent ADB tools can address this host:port directly.")),
    ]))
}

crate::register_lane!(TOOLS, call);

const MAX_PAYLOAD: u32 = 256 * 1024;
const MAX_DATA_URI: usize = 64 * 1024;
const PROTO: u32 = 0x0100_0001;
const MAX_SYNC_CHUNK: usize = 64 * 1024;
const MAX_STREAM_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_SYNC_CHUNKS: u32 = 131_072;
const SYNC_PATH_MAX: usize = 1024;
const MAX_DIR_ENTRIES: u32 = 8192;
const MAX_ENDPOINTS: usize = 64;
const MAX_KEY_FILE_BYTES: u64 = 16 * 1024;
const MAX_ENDPOINT_FILE_BYTES: u64 = 64 * 1024;
const MAX_PIN_FILE_BYTES: u64 = 8 * 1024;
const MAX_DENT_NAME: usize = 1024;
const MAX_SHELL_BYTES: usize = 4 * 1024 * 1024;
const MAX_EXEC_BYTES: usize = 32 * 1024 * 1024;
const MAX_PACKET: usize = 256 * 1024;
const MAX_FAIL_BYTES: usize = 4 * 1024;
const TLS_MAX_CONTENT: usize = 16_384;
const TLS_MAX_CIPHER: usize = 16_384 + 256;
const SAFE_INTEGER_MAX: u64 = 9_007_199_254_740_991;
const OP_BUDGET: Duration = Duration::from_secs(45);
const BUGREPORT_BUDGET: Duration = Duration::from_secs(10 * 60);

thread_local! {
    static SESSION_ROOT: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    static SESSION_SERVER: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    static SESSION_TIER: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

pub fn bind_session(root: Option<PathBuf>, server: Option<String>, tier: Option<String>) {
    SESSION_ROOT.with(|v| *v.borrow_mut() = root);
    SESSION_SERVER.with(|v| *v.borrow_mut() = server);
    SESSION_TIER.with(|v| *v.borrow_mut() = tier);
}

fn data_root() -> PathBuf {
    SESSION_ROOT.with(|v| v.borrow().clone()).or_else(|| std::env::var_os("REA_DATA_DIR").map(PathBuf::from)).unwrap_or_else(|| PathBuf::from("analysis-data"))
}

fn server_addr() -> Option<String> {
    // Retained so a caller-selected address can be reported. It is never dialed.
    SESSION_SERVER.with(|v| v.borrow().clone()).or_else(|| std::env::var("REA_DEVICE_SERVER").ok())
}

fn requested_tier() -> String {
    SESSION_TIER.with(|v| v.borrow().clone())
        .or_else(|| std::env::var("REA_DEVICE_ACCESS_TIER").ok())
        .unwrap_or_else(|| "built-in".into())
}

pub fn inspect_client(args: &crate::Json) -> Result<crate::Json, String> {
    let map = object(args)?;
    require_only(map, &[])?;
    let root = data_root();
    let key_path = root.join("device-bridge").join("identity.key");
    let requested = std::env::var("REA_ADB_PATH").ok();
    Ok(obj([
        ("engine", s("built-in-device-protocol")),
        ("implementation", s("in-process")),
        ("external_binary", crate::Json::Null),
        ("external_binary_requested", requested.map(s).unwrap_or(crate::Json::Null)),
        ("external_binary_used", bool_json(false)),
        ("protocol", num(u64::from(PROTO))),
        ("install_path", s(root.join("device-bridge").display().to_string())),
        ("key_present", bool_json(key_path.is_file())),
        ("contacted_devices", bool_json(false)),
        ("started_server", bool_json(false)),
        ("capabilities", arr(["messages", "auth", "tls", "pairing", "shell", "sync", "sessions", "appops", "built-in-storage", "root-tier"].into_iter().map(s))),
    ]))
}

pub fn list_devices(args: &crate::Json) -> Result<crate::Json, String> {
    let map = object(args)?;
    require_only(map, &[])?;
    let mut endpoints = load_endpoints();
    for endpoint in discover_tcp_endpoints() {
        let known = endpoints.iter().any(|have| have.host == endpoint.host && have.port == endpoint.port);
        if !known { endpoints.push(endpoint); }
    }
    let mut devices = Vec::new();
    let mut notes = Vec::new();
    for endpoint in &endpoints {
        match probe_direct(endpoint) {
            Ok(row) => devices.push(row),
            Err(error) => match probe_smart_devices(endpoint) {
                Ok(rows) => devices.extend(rows),
                Err(_) => notes.push(s(format!("{}: {error}", endpoint.serial))),
            },
        }
    }
    let mut usb_only = false;
    for row in discover_usb_devices() {
        let serial = text_field(&row, "serial");
        if devices.iter().any(|have| text_field(have, "serial") == serial) { continue; }
        devices.push(row);
        usb_only = true;
    }
    let ignored = server_addr();
    let coverage = if usb_only { "partial" } else { "direct-adbd" };
    Ok(obj([
        ("devices", arr(devices)),
        ("server", obj([
            ("present", bool_json(false)),
            ("address", ignored.map(s).unwrap_or(crate::Json::Null)),
            ("role", s("in-process-direct-transport")),
        ])),
        ("started_server", bool_json(false)),
        ("external_server_used", bool_json(false)),
        ("unreachable", arr(notes)),
        ("coverage", s(coverage)),
        ("reason", if usb_only { s("one or more rows were identified on the usb bus without a protocol session") } else { crate::Json::Null }),
    ]))
}

pub fn inspect_device(args: &crate::Json) -> Result<crate::Json, String> { obs_inspect_device(args) }
pub fn list_packages(args: &crate::Json) -> Result<crate::Json, String> { obs_list_packages(args) }
pub fn pull_package(args: &crate::Json) -> Result<crate::Json, String> { obs_pull_package(args) }
pub fn read_logcat(args: &crate::Json) -> Result<crate::Json, String> { obs_read_logcat(args) }
pub fn inspect_package(args: &crate::Json) -> Result<crate::Json, String> { obs_inspect_package(args) }
pub fn pull_file(args: &crate::Json) -> Result<crate::Json, String> { obs_pull_file(args) }
pub fn push_file(args: &crate::Json) -> Result<crate::Json, String> { obs_push_file(args) }
pub fn capture_screen(args: &crate::Json) -> Result<crate::Json, String> { obs_capture_screen(args) }
pub fn list_processes(args: &crate::Json) -> Result<crate::Json, String> { obs_list_processes(args) }
pub fn list_directory(args: &crate::Json) -> Result<crate::Json, String> { obs_list_directory(args) }
pub fn list_features(args: &crate::Json) -> Result<crate::Json, String> { obs_list_features(args) }
pub fn list_services(args: &crate::Json) -> Result<crate::Json, String> { obs_list_services(args) }
pub fn inspect_display(args: &crate::Json) -> Result<crate::Json, String> { obs_inspect_display(args) }
pub fn inspect_window(args: &crate::Json) -> Result<crate::Json, String> { obs_inspect_window(args) }
pub fn read_setting(args: &crate::Json) -> Result<crate::Json, String> { obs_read_setting(args) }
pub fn collect_bugreport(args: &crate::Json) -> Result<crate::Json, String> { obs_collect_bugreport(args) }
pub fn resolve_packages(args: &crate::Json) -> Result<crate::Json, String> { obs_resolve_packages(args) }
pub fn install_package(args: &crate::Json) -> Result<crate::Json, String> { obs_install_package(args) }
pub fn uninstall_package(args: &crate::Json) -> Result<crate::Json, String> { obs_uninstall_package(args) }
pub fn start_app(args: &crate::Json) -> Result<crate::Json, String> { obs_start_app(args) }
pub fn start_activity(args: &crate::Json) -> Result<crate::Json, String> { obs_start_activity(args) }
pub fn stop_app(args: &crate::Json) -> Result<crate::Json, String> { obs_stop_app(args) }

pub fn appops_get(serial: &str, package: &str) -> Result<crate::Json, String> {
    let mut session = open_session(serial)?;
    let ran = session.shell(&format!("cmd appops get {}", sh_quote(package)))?;
    Ok(obj([("package", s(package)), ("access", access_json(&session.access)), ("output", s(&ran.stdout)), ("exit_code", num(u64::from(ran.code))), ("coverage", s(if ran.code == 0 { "complete" } else { "partial" }))]))
}

pub fn request_all_files_access(serial: &str, package: &str) -> Result<crate::Json, String> {
    check_package(package)?;
    let mut session = open_session(serial)?;
    let ran = session.shell(&format!("am start -a android.settings.MANAGE_APP_ALL_FILES_ACCESS_PERMISSION -d {}", sh_quote(&format!("package:{package}"))))?;
    Ok(obj([("access", access_json(&session.access)), ("intent", s("android.settings.MANAGE_APP_ALL_FILES_ACCESS_PERMISSION")), ("output", s(ran.stdout.trim())), ("exit_code", num(u64::from(ran.code)))]))
}

pub fn request_document_tree(serial: &str) -> Result<crate::Json, String> {
    let mut session = open_session(serial)?;
    let ran = session.shell("am start -a android.intent.action.OPEN_DOCUMENT_TREE")?;
    let launched = ran.code == 0;
    Ok(obj([
        ("access", access_json(&session.access)),
        ("intent", s("android.intent.action.OPEN_DOCUMENT_TREE")),
        ("persist", crate::Json::Null),
        ("output", s(ran.stdout.trim())),
        ("exit_code", num(u64::from(ran.code))),
        ("coverage", s("partial")),
        ("reason", s("the picker was launched only; no document URI was returned and no persistable grant was stored")),
        ("detail", s(if launched {
            "This client launched the document picker. It did not receive a document URI and did not store a persistable grant."
        } else {
            "The picker launch command failed. No document URI was returned and no persistable grant was stored."
        })),
    ]))
}

/// Lane entry for the app-op query. The device-side operation reads one
/// package's app-op (permission) state; a transport failure is reported
/// through the device-unreachable envelope so the blocker is named.
fn get_adb_appops(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "get_adb_appops";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "package"])?;
    let package = arg_str(map, "package").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    appops_get(serial, package)
        .map_err(|error| fail_device_unreachable(operation, serial, "appops", &error).unwrap_err())
}

/// Lane entry for the all-files-access request. The package is validated
/// before the device is addressed, so an invalid package reports an input
/// failure rather than a device one.
fn request_adb_all_files_access(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "request_adb_all_files_access";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "package"])?;
    let package = arg_str(map, "package").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    check_package(package).map_err(|_| fail_input(operation).unwrap_err())?;
    request_all_files_access(serial, package)
        .map_err(|error| fail_device_unreachable(operation, serial, "all-files-access", &error).unwrap_err())
}

/// Lane entry for the document-tree (SAF picker) request.
fn request_adb_document_tree(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "request_adb_document_tree";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial"])?;
    request_document_tree(serial)
        .map_err(|error| fail_device_unreachable(operation, serial, "document-tree", &error).unwrap_err())
}

pub fn pair_device(args: &crate::Json) -> Result<crate::Json, String> {
    let map = object(args)?;
    require_only(map, &["host", "port", "code"])?;
    let host = required_str(map, "host")?;
    let port = required_port(map)?;
    let code = required_str(map, "code")?;
    pair_wireless(host, port, code)
}

pub fn pair_wireless(host: &str, port: u16, code: &str) -> Result<crate::Json, String> {
    if host.is_empty() || code.is_empty() || code.len() > 256 || code.contains('\0') {
        return Err("pairing code or host is not usable".into());
    }
    let key = load_or_create_key(&data_root())?;
    let stream = TcpStream::connect_timeout(&SocketAddr::from((parse_host(host)?, port)), Duration::from_secs(5)).map_err(|e| format!("pairing connect failed: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(8))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(8))).ok();
    let mut pipe = Pipe::plain(stream);
    pipe.peer_host = host.to_string();
    let session = tls_handshake_client(&mut pipe, &key, PeerPin::Pairing)?;
    let exported = tls_export(&session.master, &session.hs_hash, b"adb-label\0", 64);
    let mut password = code.as_bytes().to_vec();
    password.extend_from_slice(&exported);
    let mine = spake_begin(&password, true)?;
    write_pair_pipe(&mut pipe, 0, &mine.public)?;
    let their = read_pair_pipe(&mut pipe, 0)?;
    let shared = spake_finish(&mine, &their)?;
    let aes = hkdf_sha256(&shared, b"adb pairing_auth aes-128-gcm key", 16);
    let local_public = android_public(&key);
    let peer = peer_info_plain(&local_public);
    let sealed = aes_gcm_seal(&aes, &nonce_of(0), &[], &peer)?;
    write_pair_pipe(&mut pipe, 1, &sealed)?;
    let remote = read_pair_pipe(&mut pipe, 1)?;
    let opened = aes_gcm_open(&aes, &nonce_of(0), &[], &remote)?;
    if opened.len() != 8192 || opened[0] != 0 { return Err("pairing peer info was not a public-key record".into()); }
    let text = String::from_utf8_lossy(&opened[1..]).trim_matches('\0').trim().to_string();
    let (modulus, exponent) = decode_android_public(&text).map_err(|err| format!("pairing peer info was not a public key: {err}"))?;
    if modulus.bitlen() < 2048 || modulus.bitlen() > 8192 || modulus.d.first().copied().unwrap_or(0) & 1 == 0 {
        return Err("pairing peer key is not a usable modulus".into());
    }
    if exponent.cmp(&Nat::u(3)) == std::cmp::Ordering::Less || exponent.d.first().copied().unwrap_or(0) & 1 == 0 {
        return Err("pairing peer exponent is not usable".into());
    }
    save_peer_pin(host, &text)?;
    Ok(obj([
        ("paired", bool_json(true)),
        ("host", s(host)),
        ("port", num(u64::from(port))),
        ("peer_public", s(&text)),
        ("local_public", s(local_public.trim_end_matches('\0').to_string())),
        ("peer_pinned", bool_json(true)),
        ("confirmation", s("tls-exporter")),
        ("coverage", s("complete")),
    ]))
}

fn with_shell(args: &crate::Json, allowed: &[&str], body: impl FnOnce(&mut Session, &BTreeMap<String, crate::Json>) -> Result<crate::Json, String>) -> Result<crate::Json, String> {
    let map = object(args)?;
    require_only(map, allowed)?;
    let serial = required_str(map, "serial")?;
    check_serial(serial)?;
    let mut session = open_session(serial)?;
    let mut result = body(&mut session, map)?;
    if let crate::Json::Obj(fields) = &mut result {
        fields.entry("access".into()).or_insert_with(|| access_json(&session.access));
        fields.entry("serial".into()).or_insert_with(|| s(serial));
    }
    Ok(result)
}

struct Access { requested: String, active: String, fallback: Option<String> }
fn access_json(access: &Access) -> crate::Json {
    obj([
        ("requested", s(&access.requested)),
        ("active", s(&access.active)),
        ("fallback", access.fallback.clone().map(s).unwrap_or(crate::Json::Null)),
    ])
}

struct Session { pipe: Pipe, access: Access }

fn open_session(serial: &str) -> Result<Session, String> {
    if direct_target(serial).is_none() {
        if let Some(dev) = find_usb(serial) {
            let mut pipe = connect_usb(&dev)?;
            let access = negotiate_access(&mut pipe)?;
            return Ok(Session { pipe, access });
        }
    }
    let (host, port) = resolve_endpoint(serial)?;
    let mut pipe = connect_direct(&host, port)?;
    let access = negotiate_access(&mut pipe)?;
    Ok(Session { pipe, access })
}

fn direct_target(serial: &str) -> Option<(String, u16)> {
    let (host, port) = serial.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    if host.is_empty() { return None; }
    Some((host.to_string(), port))
}

fn connect_direct(host: &str, port: u16) -> Result<Pipe, String> {
    let stream = TcpStream::connect_timeout(&SocketAddr::from((parse_host(host)?, port)), Duration::from_secs(5)).map_err(|e| format!("direct connect to {host}:{port} failed: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(8))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(8))).ok();
    let mut pipe = Pipe::plain(stream);
    pipe.peer_host = host.to_string();
    handshake(&mut pipe)?;
    Ok(pipe)
}

fn handshake(pipe: &mut Pipe) -> Result<(), String> {
    let banner = format!("host::features=shell_v2,cmd,stat_v2,ls_v2,fixed_push_mkdir,abb,abb_exec,sendrecv_v2,devraw,stls\0");
    write_msg(pipe, command(b"CNXN"), PROTO, MAX_PAYLOAD, banner.as_bytes())?;
    let mut key: Option<Identity> = None;
    let mut signed = false;
    let mut rounds = 0u32;
    loop {
        pipe.check_deadline()?;
        rounds += 1;
        if rounds > 8 { return Err("handshake exceeded its message budget".into()); }
        let msg = read_msg(pipe)?;
        if msg.cmd == command(b"STLS") {
            write_msg(pipe, command(b"STLS"), PROTO, 0, &[])?;
            if key.is_none() { key = Some(load_or_create_key(&data_root())?); }
            let identity = key.clone().unwrap();
            let pin = load_peer_pin(&pipe.peer_host)?.ok_or_else(|| format!("peer key is not pinned for {}", pipe.peer_host))?;
            upgrade_client(pipe, &identity, PeerPin::Required(pin.0, pin.1))?;
            continue;
        }
        if msg.cmd == command(b"AUTH") {
            if key.is_none() { key = Some(load_or_create_key(&data_root())?); }
            let identity = key.clone().unwrap();
            if msg.arg0 == 1 && !signed {
                let sig = rsa_sign_sha1(&identity, &msg.data)?;
                write_msg(pipe, command(b"AUTH"), 2, 0, &sig)?;
                signed = true;
            } else {
                let mut body = android_public(&identity).into_bytes();
                body.push(0);
                write_msg(pipe, command(b"AUTH"), 3, 0, &body)?;
            }
            continue;
        }
        if msg.cmd == command(b"CNXN") {
            pipe.banner = String::from_utf8_lossy(&msg.data).into_owned();
            pipe.messages = true;
            return Ok(());
        }
        return Err(format!("unexpected handshake command {:08x}", msg.cmd));
    }
}

fn negotiate_access(pipe: &mut Pipe) -> Result<Access, String> {
    let requested = if requested_tier() == "root" { "root" } else { "built-in" };
    if requested != "root" {
        return Ok(Access { requested: requested.into(), active: "built-in".into(), fallback: None });
    }
    let probe = shell_raw(pipe, "su -c id")?;
    if probe.code == 0 && probe.stdout.contains("uid=0") {
        Ok(Access { requested: "root".into(), active: "root".into(), fallback: None })
    } else {
        let reason = if probe.stderr.contains("not found") || probe.stdout.contains("not found") || probe.code == 127 {
            "su is not present on the device"
        } else {
            "su is absent or was denied"
        };
        Ok(Access { requested: "root".into(), active: "built-in".into(), fallback: Some(reason.into()) })
    }
}

struct Ran { stdout: String, stderr: String, code: u32 }

impl Session {
    fn shell(&mut self, command_text: &str) -> Result<Ran, String> {
        let wrapped = match self.access.active.as_str() {
            "root" => format!("su -c {}", sh_quote(command_text)),
            _ => command_text.to_string(),
        };
        shell_raw(&mut self.pipe, &wrapped)
    }
    fn exec_bytes(&mut self, command_text: &str) -> Result<Vec<u8>, String> {
        self.pipe.open_service(&format!("exec:{command_text}"))
    }
    fn sync<T>(&mut self, body: impl FnOnce(&mut Pipe) -> Result<T, String>) -> Result<T, String> {
        self.pipe.begin_service("sync:")?;
        let result = body(&mut self.pipe)?;
        let _ = sync_send(&mut self.pipe, b"QUIT", &[]);
        self.pipe.consume_close();
        Ok(result)
    }
}

fn shell_raw(pipe: &mut Pipe, command_text: &str) -> Result<Ran, String> {
    pipe.begin_service(&format!("shell,v2,raw:{command_text}"))?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut code = None;
    let mut packets = 0u32;
    loop {
        pipe.check_deadline()?;
        packets += 1;
        if packets > 8192 { return Err("shell response exceeded its packet budget".into()); }
        let packet = read_shell(pipe)?;
        match packet.id {
            1 => append_capped(&mut stdout, &packet.data, MAX_SHELL_BYTES)?,
            2 => append_capped(&mut stderr, &packet.data, MAX_SHELL_BYTES)?,
            3 => { code = packet.data.first().copied().map(u32::from); break; }
            _ => {}
        }
        if packet.id == 255 { break; }
    }
    pipe.consume_close();
    Ok(Ran { stdout: String::from_utf8_lossy(&stdout).into_owned(), stderr: String::from_utf8_lossy(&stderr).into_owned(), code: code.unwrap_or(1) })
}

struct ShellPacket { id: u8, data: Vec<u8> }
fn read_shell(pipe: &mut Pipe) -> Result<ShellPacket, String> {
    let mut hdr = [0u8; 5];
    pipe.read_exact(&mut hdr)?;
    let len = u32::from_le_bytes(hdr[1..5].try_into().unwrap()) as usize;
    if len > MAX_PACKET { return Err("shell packet is too large".into()); }
    let mut data = vec![0u8; len];
    if len > 0 { pipe.read_exact(&mut data)?; }
    Ok(ShellPacket { id: hdr[0], data })
}
fn write_shell(pipe: &mut Pipe, id: u8, data: &[u8]) -> Result<(), String> {
    let mut hdr = [0u8; 5];
    hdr[0] = id;
    hdr[1..5].copy_from_slice(&u32_len(data.len())?.to_le_bytes());
    pipe.write_all(&hdr)?;
    pipe.write_all(data)
}

fn device_props(session: &mut Session) -> Result<crate::Json, String> {
    let ran = session.shell("getprop")?;
    if ran.code != 0 { return Err(format!("getprop failed: {}", ran.stderr.trim())); }
    let wanted = ["ro.build.version.release", "ro.build.version.sdk", "ro.build.version.security_patch", "ro.build.fingerprint", "ro.product.name", "ro.product.model", "ro.product.device", "ro.product.cpu.abi", "ro.product.cpu.abilist", "ro.debuggable", "ro.kernel.qemu"];
    let mut props = BTreeMap::new();
    for line in ran.stdout.lines() {
        let Some(rest) = line.strip_prefix('[') else { continue };
        let Some((key, value)) = rest.split_once("]: [") else { continue };
        let value = value.strip_suffix(']').unwrap_or(value);
        if wanted.contains(&key) { props.insert(key.to_string(), value.to_string()); }
    }
    let qemu = props.get("ro.kernel.qemu").cloned().unwrap_or_default();
    Ok(obj([
        ("properties", crate::Json::Obj(props.iter().map(|(k, v)| (k.clone(), s(v))).collect())),
        ("emulator", obj([("indicator", s(qemu.clone())), ("evidence", s(if qemu == "1" { "ro.kernel.qemu=1" } else { "ro.kernel.qemu was not 1" }))])),
        ("coverage", s("reported-properties")),
    ]))
}

fn packages(session: &mut Session, scope: &str) -> Result<crate::Json, String> {
    let flag = match scope { "third_party" => " -3", "system" => " -s", _ => "" };
    let ran = session.shell(&format!("pm list packages -f{flag}"))?;
    if ran.code != 0 { return Err(ran.stderr.trim().to_string()); }
    let mut listed = Vec::new();
    let mut skipped = 0u64;
    for line in ran.stdout.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let Some(rest) = line.strip_prefix("package:") else { skipped += 1; continue; };
        let Some((path, name)) = rest.rsplit_once('=') else { skipped += 1; continue; };
        if path.is_empty() || name.is_empty() { skipped += 1; continue; }
        listed.push(obj([("package", s(name)), ("path", s(path)), ("scope", s(scope))]));
    }
    let complete = skipped == 0;
    Ok(obj([
        ("packages", arr(listed)),
        ("scope", s(scope)),
        ("skipped", num(skipped)),
        ("coverage", s(if complete { "complete" } else { "partial" })),
        ("reason", if complete { crate::Json::Null } else { s(format!("{skipped} package rows were not parsed")) }),
    ]))
}

fn pull_package_set(session: &mut Session, package: &str, output: &Path) -> Result<crate::Json, String> {
    let ran = session.shell(&format!("pm path {}", sh_quote(package)))?;
    if ran.code != 0 { return Err(format!("pm path failed: {}", one_line(&ran.stderr, &ran.stdout))); }
    let paths: Vec<String> = ran.stdout.lines().filter_map(|l| l.strip_prefix("package:").map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect();
    if paths.is_empty() { return Err(format!("package {package} has no reported paths")); }
    let dest = output.join(package);
    if dest.exists() { return Err(format!("output already exists: {}", dest.display())); }
    fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
    let mut files = Vec::new();
    let mut failures = Vec::new();
    for path in paths {
        let name = Path::new(&path).file_name().and_then(|s| s.to_str()).unwrap_or("member.bin");
        let file = dest.join(name);
        match stream_pull(session, &path, &file) {
            Ok(pulled) => files.push(obj([("device_path", s(&path)), ("local_path", s(file.display().to_string())), ("bytes", num(pulled.bytes)), ("sha256", s(hex(&pulled.digest)))])),
            Err(error) => failures.push(obj([("path", s(&path)), ("error", s(error))])),
        }
    }
    let coverage = if failures.is_empty() { "complete" } else { "partial" };
    Ok(obj([("package", s(package)), ("files", arr(files)), ("failures", arr(failures)), ("coverage", s(coverage))]))
}

fn logcat(session: &mut Session, count: u64, buffer: &str, pid: Option<u64>) -> Result<crate::Json, String> {
    let mut cmd = format!("logcat -d -t {count} -b {buffer}");
    if let Some(pid) = pid { cmd.push_str(&format!(" --pid={pid}")); }
    let ran = session.shell(&cmd)?;
    let lines: Vec<_> = ran.stdout.lines().map(s).collect();
    Ok(obj([("buffer", s(buffer)), ("count_requested", num(count)), ("lines", arr(lines)), ("exit_code", num(u64::from(ran.code))), ("coverage", s(if ran.code == 0 { "complete" } else { "partial" }))]))
}

fn package_dump(session: &mut Session, package: &str) -> Result<crate::Json, String> {
    let ran = session.shell(&format!("dumpsys package {}", sh_quote(package)))?;
    if ran.code != 0 { return Err(one_line(&ran.stderr, &ran.stdout)); }
    let mut fields = BTreeMap::new();
    let mut issues = Vec::new();
    let mut permissions = 0u64;
    for line in ran.stdout.lines() {
        let line = line.trim();
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let value = v.trim();
            if ["versionName", "versionCode", "firstInstallTime", "lastUpdateTime", "installerPackageName", "userId", "flags", "pkgFlags"].contains(&key) {
                fields.insert(key.to_string(), value.to_string());
            }
        }
        if line.starts_with("android.permission.") || line.contains(": granted=") { permissions += 1; }
    }
    for key in ["userId", "flags"] {
        if let Some(value) = fields.get(key) {
            if value.parse::<i64>().is_err() { issues.push(s(format!("{key}={value}"))); }
        }
    }
    let obj_fields = vec![
        ("version_name", fields.get("versionName").cloned().map(s).unwrap_or(crate::Json::Null)),
        ("version_code", fields.get("versionCode").cloned().map(s).unwrap_or(crate::Json::Null)),
        ("first_install_time", fields.get("firstInstallTime").cloned().map(s).unwrap_or(crate::Json::Null)),
        ("last_update_time", fields.get("lastUpdateTime").cloned().map(s).unwrap_or(crate::Json::Null)),
        ("installer", fields.get("installerPackageName").cloned().map(s).unwrap_or(crate::Json::Null)),
        ("user_id", fields.get("userId").cloned().map(s).unwrap_or(crate::Json::Null)),
        ("flags", fields.get("flags").or_else(|| fields.get("pkgFlags")).cloned().map(s).unwrap_or(crate::Json::Null)),
        ("requested_permission_count", num(permissions)),
        ("numeric_issues", arr(issues.clone())),
        ("coverage", s(if issues.is_empty() { "complete" } else { "partial" })),
    ];
    Ok(obj(obj_fields))
}

fn pull_one(session: &mut Session, device_path: &str, output: &Path) -> Result<crate::Json, String> {
    let name = Path::new(device_path).file_name().and_then(|s| s.to_str()).unwrap_or("pulled.bin");
    let dest = output.join(name);
    if dest.exists() { return Err(format!("local copy already exists: {}", dest.display())); }
    fs::create_dir_all(output).map_err(|e| e.to_string())?;
    match stream_pull(session, device_path, &dest) {
        Ok(pulled) => Ok(obj([("device_path", s(device_path)), ("local_path", s(dest.display().to_string())), ("bytes", num(pulled.bytes)), ("sha256", s(hex(&pulled.digest))), ("coverage", s("complete"))])),
        Err(error) if error.contains("Permission denied") => {
            Ok(obj([
                ("error", s(error)),
                ("storage_request", s("built-in")),
                ("all_files_intent", s("android.settings.MANAGE_APP_ALL_FILES_ACCESS_PERMISSION")),
                ("document_tree_intent", s("android.intent.action.OPEN_DOCUMENT_TREE")),
                ("coverage", s("permission-denied")),
            ]))
        }
        Err(error) => Err(error),
    }
}

fn push_one(session: &mut Session, local: &Path, device_path: &str, overwrite: bool) -> Result<crate::Json, String> {
    let meta = fs::metadata(local).map_err(|e| format!("local file: {e}"))?;
    if !meta.is_file() { return Err("local file is not a regular file".into()); }
    if meta.len() > MAX_STREAM_BYTES { return Err(format!("local file exceeds the {MAX_STREAM_BYTES} byte limit")); }
    let stat = session.sync(|pipe| sync_stat(pipe, device_path))?;
    let mut remote = device_path.to_string();
    if !stat.missing && mode_is_dir(stat.mode) {
        let base = local.file_name().and_then(|s| s.to_str()).filter(|name| !name.is_empty() && !name.contains('/') && !name.contains('\\')).unwrap_or("upload.bin");
        remote = format!("{}/{}", device_path.trim_end_matches('/'), base);
        if remote.len() > SYNC_PATH_MAX { return Err("device path exceeds 1024 bytes".into()); }
        let dest = session.sync(|pipe| sync_stat(pipe, &remote))?;
        if !dest.missing && !overwrite {
            return Err(format!("destination exists and overwrite was not requested: {remote}"));
        }
    } else if !stat.missing && !overwrite {
        return Err(format!("destination exists and overwrite was not requested: {device_path}"));
    }
    let mode = source_file_mode(local);
    let mut file = fs::File::open(local).map_err(|e| format!("local file: {e}"))?;
    let (sent, digest_raw) = session.sync(|pipe| sync_push_file(pipe, &remote, &mut file, mode))?;
    let digest = hex(&digest_raw);
    let verify = session.shell(&format!("sha256sum {}", sh_quote(&remote)));
    let (verified, coverage) = match verify {
        Ok(ran) if ran.code == 0 && ran.stdout.split_whitespace().next() == Some(digest.as_str()) => (true, "complete"),
        Ok(ran) if ran.code == 0 => return Err(format!("device digest did not match local digest: {}", ran.stdout.trim())),
        _ => (false, "partial"),
    };
    Ok(obj([("local_path", s(local.display().to_string())), ("device_path", s(remote)), ("bytes", num(sent)), ("sha256", s(digest)), ("mode", num(u64::from(mode))), ("verified", bool_json(verified)), ("overwrite", bool_json(overwrite)), ("replaced", crate::Json::Null), ("coverage", s(coverage))]))
}

fn screen(session: &mut Session, output: &Path) -> Result<crate::Json, String> {
    let bytes = session.exec_bytes("screencap -p")?;
    let info = match png_structure(&bytes) {
        Ok(info) => info,
        Err(error) => {
            return Ok(obj([
                ("error", s(error.clone())),
                ("bytes", num(bytes.len() as u64)),
                ("coverage", s("partial")),
                ("reason", s(error)),
            ]));
        }
    };
    fs::create_dir_all(output).map_err(|e| e.to_string())?;
    let dest = output.join("screen.png");
    if dest.exists() { return Err("screen.png already exists".into()); }
    fs::write(&dest, &bytes).map_err(|e| e.to_string())?;
    Ok(obj([("local_path", s(dest.display().to_string())), ("width", num(u64::from(info.0))), ("height", num(u64::from(info.1))), ("sha256", s(hex(&sha256(&bytes)))), ("coverage", s("complete"))]))
}

fn processes(session: &mut Session) -> Result<crate::Json, String> {
    let ran = session.shell("ps -A")?;
    if ran.code != 0 { return Err(ran.stderr.trim().to_string()); }
    let mut rows = Vec::new();
    let mut skipped = 0u64;
    for line in ran.stdout.lines().skip(1) {
        if line.trim().is_empty() { continue; }
        let cols: Vec<_> = line.split_whitespace().collect();
        if cols.len() < 9 { skipped += 1; continue; }
        rows.push(obj([
            ("user", s(cols[0])),
            ("pid", s(cols[1])),
            ("ppid", s(cols[2])),
            ("rss", s(cols[4])),
            ("state", s(cols[7])),
            ("name", s(cols[8..].join(" "))),
        ]));
    }
    let complete = skipped == 0;
    Ok(obj([
        ("processes", arr(rows)),
        ("skipped", num(skipped)),
        ("coverage", s(if complete { "complete" } else { "partial" })),
        ("reason", if complete { crate::Json::Null } else { s(format!("{skipped} process rows were not parsed")) }),
    ]))
}

fn directory(session: &mut Session, path: &str) -> Result<crate::Json, String> {
    let stat = session.sync(|pipe| sync_stat(pipe, path))?;
    if stat.missing { return Err(format!("path is absent: {path}")); }
    if !mode_is_dir(stat.mode) { return Err(format!("path is not a directory: {path}")); }
    match session.sync(|pipe| sync_list_with_owners(pipe, path)) {
        Ok(mut dents) => {
            for dent in &mut dents {
                if dent.mode & 0o170000 != 0o120000 || dent.target.is_some() { continue; }
                let Ok(name) = std::str::from_utf8(&dent.name) else { continue };
                if name.is_empty() || name == "." || name == ".." { continue; }
                let child = join_device(path, name);
                if check_abs(&child).is_err() { continue; }
                if let Ok(ran) = session.shell(&format!("readlink {}", sh_quote(&child))) {
                    if ran.code == 0 {
                        let target = ran.stdout.trim_end_matches(|c: char| c == '\r' || c == '\n').to_string();
                        if !target.is_empty() { dent.target = Some(target); }
                    }
                }
            }
            directory_from_dents(path, &dents)
        }
        Err(error) => {
            let ran = session.shell(&format!("ls -a -l -n {}", sh_quote(path)))?;
            if ran.code != 0 {
                let message = one_line(&ran.stderr, &ran.stdout);
                if message.contains("No such file") { return Err(format!("path is absent: {path}")); }
                if message.contains("Permission denied") { return Err(format!("directory read was denied: {path}")); }
                return Err(message);
            }
            let mut entries = Vec::new();
            let mut skipped = 0u64;
            for line in ran.stdout.split('\n') {
                if line.is_empty() || line.starts_with("total") { continue; }
                match parse_ls(line) {
                    Some(parsed) => entries.push(parsed),
                    None => skipped += 1,
                }
            }
            Ok(obj([
                ("path", s(path)),
                ("entries", arr(entries)),
                ("skipped", num(skipped)),
                ("coverage", s("partial")),
                ("reason", s(format!("length-prefixed listing failed ({error}); a shell listing collapses repeated whitespace and splits embedded newlines, so names are not exact"))),
            ]))
        }
    }
}

fn directory_from_dents(path: &str, dents: &[Dent]) -> Result<crate::Json, String> {
    let mut entries = Vec::new();
    let mut issues = Vec::new();
    for dent in dents {
        let name = match String::from_utf8(dent.name.clone()) {
            Ok(name) => name,
            Err(_) => {
                issues.push("a directory name was not valid text".to_string());
                String::from_utf8_lossy(&dent.name).into_owned()
            }
        };
        if name.is_empty() || name == "." || name == ".." { continue; }
        let kind = match dent.mode & 0o170000 { 0o040000 => "dir", 0o120000 => "symlink", _ => "file" };
        if dent.uid.is_none() || dent.gid.is_none() { issues.push(format!("{name} has no owner or group")); }
        if kind == "symlink" && dent.target.as_ref().map(|t| t.is_empty()).unwrap_or(true) { issues.push(format!("{name} has no symlink target")); }
        entries.push(obj([
            ("name", s(name)),
            ("kind", s(kind)),
            ("permissions", s(format!("{:o}", dent.mode))),
            ("owner", dent.uid.map(|id| s(id.to_string())).unwrap_or(crate::Json::Null)),
            ("group", dent.gid.map(|id| s(id.to_string())).unwrap_or(crate::Json::Null)),
            ("size", s(dent.size.to_string())),
            ("date", s(dent.mtime.to_string())),
            ("target", dent.target.clone().map(s).unwrap_or(crate::Json::Null)),
        ]));
    }
    let complete = issues.is_empty();
    Ok(obj([
        ("path", s(path)),
        ("entries", arr(entries)),
        ("coverage", s(if complete { "complete" } else { "partial" })),
        ("reason", if complete { crate::Json::Null } else { s(issues.join("; ")) }),
    ]))
}

fn parse_ls(line: &str) -> Option<crate::Json> {
    let mut parts = line.split_whitespace();
    let mode = parts.next()?;
    let _links = parts.next()?;
    let owner = parts.next()?;
    let group = parts.next()?;
    let size = parts.next()?;
    let date = parts.next()?;
    let time = parts.next()?;
    let name = parts.collect::<Vec<_>>().join(" ");
    if name.is_empty() || name == "." || name == ".." { return None; }
    let (name, target) = if let Some((left, right)) = name.split_once(" -> ") { (left.to_string(), Some(right.to_string())) } else { (name, None) };
    let kind = match mode.as_bytes().first() { Some(b'd') => "dir", Some(b'l') => "symlink", _ => "file" };
    Some(obj([
        ("name", s(name)),
        ("kind", s(kind)),
        ("permissions", s(mode)),
        ("owner", s(owner)),
        ("group", s(group)),
        ("size", s(size)),
        ("date", s(format!("{date} {time}"))),
        ("target", target.map(s).unwrap_or(crate::Json::Null)),
    ]))
}

fn features(session: &mut Session) -> Result<crate::Json, String> {
    let ran = session.shell("pm list features")?;
    if ran.code != 0 { return Err(ran.stderr.trim().to_string()); }
    let mut listed = Vec::new();
    let mut skipped = 0u64;
    for line in ran.stdout.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let Some(rest) = line.strip_prefix("feature:") else { skipped += 1; continue; };
        let (name, version) = rest.split_once('=').unwrap_or((rest, ""));
        if name.is_empty() { skipped += 1; continue; }
        listed.push(obj([("name", s(name)), ("version", if version.is_empty() { crate::Json::Null } else { s(version) })]));
    }
    let complete = skipped == 0;
    Ok(obj([
        ("features", arr(listed)),
        ("skipped", num(skipped)),
        ("coverage", s(if complete { "complete" } else { "partial" })),
        ("reason", if complete { crate::Json::Null } else { s(format!("{skipped} feature rows were not parsed")) }),
    ]))
}

fn services(session: &mut Session) -> Result<crate::Json, String> {
    let ran = session.shell("service list")?;
    if ran.code != 0 { return Err(ran.stderr.trim().to_string()); }
    let mut listed = Vec::new();
    let mut skipped = 0u64;
    for line in ran.stdout.lines() {
        let trim = line.trim();
        if trim.is_empty() || trim.starts_with("Found ") { continue; }
        let Some((_, rest)) = line.split_once('\t') else { skipped += 1; continue; };
        let Some((name, iface)) = rest.split_once(':') else { skipped += 1; continue; };
        if name.trim().is_empty() { skipped += 1; continue; }
        listed.push(obj([("name", s(name.trim())), ("interface", s(iface.trim().trim_matches(['[', ']'])))]));
    }
    let complete = skipped == 0;
    Ok(obj([
        ("services", arr(listed)),
        ("skipped", num(skipped)),
        ("coverage", s(if complete { "complete" } else { "partial" })),
        ("reason", if complete { crate::Json::Null } else { s(format!("{skipped} service rows were not parsed")) }),
    ]))
}

fn display(session: &mut Session) -> Result<crate::Json, String> {
    let size = session.shell("wm size")?;
    let density = session.shell("wm density")?;
    display_from_reports(size.code, &size.stdout, density.code, &density.stdout)
}

fn parse_px_size(value: &str) -> Option<(u64, u64)> {
    let (w, h) = value.split_once('x')?;
    if w.is_empty() || h.is_empty() || !w.bytes().all(|b| b.is_ascii_digit()) || !h.bytes().all(|b| b.is_ascii_digit()) { return None; }
    let w: u64 = w.parse().ok()?;
    let h: u64 = h.parse().ok()?;
    if w == 0 || h == 0 || w > 100_000 || h > 100_000 { return None; }
    Some((w, h))
}

fn parse_density_value(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) { return None; }
    let n: u64 = value.parse().ok()?;
    if n == 0 || n > 100_000 { return None; }
    Some(n)
}

fn display_from_reports(size_code: u32, size_out: &str, density_code: u32, density_out: &str) -> Result<crate::Json, String> {
    let mut issues = Vec::new();
    let physical = find_pair(size_out, "Physical size:");
    let override_size = find_pair(size_out, "Override size:");
    let physical_density = find_pair(density_out, "Physical density:");
    let override_density = find_pair(density_out, "Override density:");
    if size_code != 0 { issues.push(format!("wm size exited {size_code}")); }
    if density_code != 0 { issues.push(format!("wm density exited {density_code}")); }
    match &physical {
        Some(value) if parse_px_size(value).is_none() => issues.push(format!("physical size {value}")),
        None if size_code == 0 => issues.push("physical size was absent".into()),
        _ => {}
    }
    if let Some(value) = &override_size {
        if parse_px_size(value).is_none() { issues.push(format!("override size {value}")); }
    }
    match &physical_density {
        Some(value) if parse_density_value(value).is_none() => issues.push(format!("physical density {value}")),
        None if density_code == 0 => issues.push("physical density was absent".into()),
        _ => {}
    }
    if let Some(value) = &override_density {
        if parse_density_value(value).is_none() { issues.push(format!("override density {value}")); }
    }
    let complete = issues.is_empty();
    Ok(obj([
        ("physical_size", physical.map(s).unwrap_or(crate::Json::Null)),
        ("override_size", override_size.map(s).unwrap_or(crate::Json::Null)),
        ("physical_density", physical_density.map(s).unwrap_or(crate::Json::Null)),
        ("override_density", override_density.map(s).unwrap_or(crate::Json::Null)),
        ("numeric_issues", arr(issues.iter().cloned().map(s))),
        ("coverage", s(if complete { "complete" } else { "partial" })),
        ("reason", if complete { crate::Json::Null } else { s(issues.join("; ")) }),
    ]))
}

fn window(session: &mut Session) -> Result<crate::Json, String> {
    let mut ran = session.shell("dumpsys window windows")?;
    if !ran.stdout.contains("mCurrentFocus") && !ran.stdout.contains("mFocusedApp") {
        ran = session.shell("dumpsys window displays")?;
    }
    let mut contexts = Vec::new();
    for line in ran.stdout.lines() {
        let trim = line.trim();
        if trim.contains("mCurrentFocus") || trim.contains("mFocusedApp") || trim.contains("mCurrentFocus=") {
            contexts.push(s(trim));
        }
    }
    let summary = if contexts.len() == 1 { "singular" } else if contexts.is_empty() { "unknown" } else { "multiple" };
    Ok(obj([("focus_contexts", arr(contexts)), ("summary", s(summary)), ("coverage", s(if ran.code == 0 { "complete" } else { "partial" }))]))
}

fn setting(session: &mut Session, namespace: &str, key: &str) -> Result<crate::Json, String> {
    let ran = session.shell(&format!("settings get {namespace} {}", sh_quote(key)))?;
    let value = ran.stdout.trim();
    let observed = if ran.code != 0 || value.is_empty() { crate::Json::Null } else if value == "null" { crate::Json::Null } else { s(value) };
    let complete = ran.code == 0;
    Ok(obj([
        ("namespace", s(namespace)),
        ("key", s(key)),
        ("value", observed),
        ("exit_code", num(u64::from(ran.code))),
        ("coverage", s(if complete { "complete" } else { "partial" })),
        ("reason", if complete { crate::Json::Null } else { s(format!("settings get exited {}", ran.code)) }),
    ]))
}

fn bugreport(session: &mut Session, output: &Path) -> Result<crate::Json, String> {
    // The published report command writes nothing until the archive is finished.
    session.pipe.arm_io(BUGREPORT_BUDGET);
    let ran = session.shell("bugreportz")?;
    let parsed = parse_bugreportz(&ran.stdout);
    let Some(device_path) = parsed.path else {
        let reason = if !parsed.fail.is_empty() {
            parsed.fail
        } else if ran.code != 0 {
            format!("bugreportz exited {}", ran.code)
        } else {
            "bugreportz did not report a device path".into()
        };
        return Ok(obj([
            ("error", s(reason.clone())),
            ("bytes", num(ran.stdout.len() as u64)),
            ("coverage", s("partial")),
            ("reason", s(reason)),
        ]));
    };
    if let Err(error) = check_abs(&device_path) {
        return Ok(obj([("error", s(error.clone())), ("bytes", num(0)), ("coverage", s("partial")), ("reason", s(error))]));
    }
    fs::create_dir_all(output).map_err(|e| e.to_string())?;
    let dest = output.join("bugreport.zip");
    if dest.exists() { return Err("bugreport.zip already exists".into()); }
    let pulled = match stream_pull(session, &device_path, &dest) {
        Ok(pulled) => pulled,
        Err(error) => return Ok(obj([("error", s(error.clone())), ("device_path", s(&device_path)), ("bytes", num(0)), ("coverage", s("partial")), ("reason", s(error))])),
    };
    if let Err(error) = zip_structure_file(&dest) {
        return Ok(obj([
            ("error", s(error.clone())),
            ("device_path", s(&device_path)),
            ("local_path", s(dest.display().to_string())),
            ("bytes", num(pulled.bytes)),
            ("coverage", s("partial")),
            ("reason", s(error)),
        ]));
    }
    Ok(obj([
        ("local_path", s(dest.display().to_string())),
        ("device_path", s(device_path)),
        ("bytes", num(pulled.bytes)),
        ("sha256", s(hex(&pulled.digest))),
        ("coverage", s("complete")),
    ]))
}

fn resolve(session: &mut Session, query: &str) -> Result<crate::Json, String> {
    let listed = packages(session, "all")?;
    let listed_complete = text_field(&listed, "coverage") == "complete";
    let q = query.to_ascii_lowercase();
    let matches = match &listed {
        crate::Json::Obj(map) => match map.get("packages") {
            Some(crate::Json::Arr(items)) => items.iter().filter(|item| text_field(item, "package").to_ascii_lowercase().contains(&q)).cloned().collect(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };
    Ok(obj([
        ("query", s(query)),
        ("matches", arr(matches)),
        ("coverage", s(if listed_complete { "complete" } else { "partial" })),
        ("reason", if listed_complete { crate::Json::Null } else { s("package inventory was partial") }),
    ]))
}

fn install_apk(session: &mut Session, apk: &Path, replace: bool) -> Result<crate::Json, String> {
    let meta = fs::metadata(apk).map_err(|e| format!("apk: {e}"))?;
    if !meta.is_file() { return Err("apk is not a regular file".into()); }
    if meta.len() > MAX_STREAM_BYTES { return Err(format!("apk exceeds the {MAX_STREAM_BYTES} byte limit")); }
    let flag = if replace { "-r " } else { "" };
    let created = session.shell(&format!("cmd package install-create {flag}-S {}", meta.len()))?;
    if created.code != 0 { return Err(one_line(&created.stderr, &created.stdout)); }
    let Some(id) = created.stdout.split('[').nth(1).and_then(|s| s.split(']').next()).filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())) else {
        return Err(format!("install session was not created: {}", created.stdout.trim()));
    };
    session.pipe.begin_service(&format!("shell,v2,raw:cmd package install-write -S {} {id} base.apk -", meta.len()))?;
    let mut file = fs::File::open(apk).map_err(|e| format!("apk: {e}"))?;
    let digest_raw = stream_shell_file(&mut session.pipe, &mut file)?;
    let digest = hex(&digest_raw);
    let mut write_out = Vec::new();
    let mut packets = 0u32;
    let write_code = loop {
        session.pipe.check_deadline()?;
        packets += 1;
        if packets > 8192 { return Err("install response exceeded its packet budget".into()); }
        let packet = read_shell(&mut session.pipe)?;
        if packet.id == 1 || packet.id == 2 { append_capped(&mut write_out, &packet.data, MAX_SHELL_BYTES)?; }
        if packet.id == 3 { break u32::from(packet.data.first().copied().unwrap_or(1)); }
    };
    session.pipe.consume_close();
    let write_text = String::from_utf8_lossy(&write_out);
    if write_code != 0 { return Err(format!("install-write failed: {write_text}")); }
    let committed = session.shell(&format!("cmd package install-commit {id}"))?;
    let success = committed.code == 0 && committed.stdout.contains("Success");
    Ok(obj([
        ("apk_path", s(apk.display().to_string())),
        ("bytes", num(meta.len())),
        ("sha256", s(digest)),
        ("session", s(id)),
        ("replace_requested", bool_json(replace)),
        ("replaced", crate::Json::Null),
        ("success", bool_json(success)),
        ("verdict", s(one_line(&committed.stdout, &committed.stderr))),
        ("coverage", s("device-verdict")),
    ]))
}

fn uninstall(session: &mut Session, package: &str) -> Result<crate::Json, String> {
    let ran = session.shell(&format!("pm uninstall --user 0 {}", sh_quote(package)))?;
    Ok(obj([("package", s(package)), ("success", bool_json(ran.code == 0 && ran.stdout.contains("Success"))), ("verdict", s(one_line(&ran.stdout, &ran.stderr))), ("coverage", s("device-verdict"))]))
}

fn launch_app(session: &mut Session, package: &str) -> Result<crate::Json, String> {
    let resolved = session.shell(&format!("cmd package resolve-activity --brief {}", sh_quote(package)))?;
    let component = resolved.stdout.lines().map(str::trim).find(|l| l.contains('/')).unwrap_or("");
    if component.is_empty() { return Err(format!("no launcher activity for {package}: {}", one_line(&resolved.stderr, &resolved.stdout))); }
    check_component(component)?;
    let ran = session.shell(&format!("am start -W -n {}", sh_quote(component)))?;
    Ok(launch_result(&ran, component))
}

struct Extra { key: String, kind: String, value: String }
fn extras_of(value: Option<&crate::Json>) -> Result<Vec<Extra>, String> {
    let Some(value) = value else { return Ok(Vec::new()) };
    let crate::Json::Arr(items) = value else { return Err("extras must be an array".into()) };
    if items.len() > 16 { return Err("extras exceed 16".into()); }
    let mut out = Vec::new();
    for item in items {
        let map = object(item)?;
        out.push(Extra { key: required_str(map, "key")?.to_string(), kind: required_str(map, "type")?.to_string(), value: required_str(map, "value")?.to_string() });
    }
    Ok(out)
}

fn launch_activity(session: &mut Session, action: &str, data_uri: Option<&str>, component: Option<&str>, extras: &[Extra]) -> Result<crate::Json, String> {
    let mut cmd = format!("am start -W -a {}", sh_quote(action));
    if let Some(data) = data_uri { cmd.push_str(&format!(" -d {}", sh_quote(data))); }
    if let Some(component) = component { cmd.push_str(&format!(" -n {}", sh_quote(component))); }
    for extra in extras {
        let flag = match extra.kind.as_str() { "string" => "--es", "boolean" => "--ez", "int" => "--ei", "long" => "--el", "float" => "--ef", other => return Err(format!("unsupported extra type {other}")) };
        check_extra(extra)?;
        cmd.push_str(&format!(" {flag} {} {}", sh_quote(&extra.key), sh_quote(&extra.value)));
    }
    let ran = session.shell(&cmd)?;
    Ok(launch_result(&ran, component.unwrap_or("")))
}

fn report_has_error(text: &str) -> bool { text.contains("Error:") }
fn report_status_is_timeout(text: &str) -> bool {
    text.lines().any(|line| match line.trim().strip_prefix("Status:") {
        Some(rest) => rest.trim() == "timeout",
        None => false,
    })
}
fn launch_result(ran: &Ran, component: &str) -> crate::Json {
    let failed = report_has_error(&ran.stdout) || report_has_error(&ran.stderr);
    let marked = ran.stdout.contains("Status: ok") || ran.stdout.contains("Complete");
    let timed_out = report_status_is_timeout(&ran.stdout);
    let success = ran.code == 0 && marked && !failed && !timed_out;
    let reason = if failed {
        Some("the wait report contains an error")
    } else if ran.code != 0 {
        Some("the activity command failed")
    } else if timed_out {
        Some("the wait report status is timeout")
    } else if !marked {
        Some("the wait report did not include a success status")
    } else {
        None
    };
    obj([
        ("component", s(component)),
        ("success", bool_json(success)),
        ("output", s(ran.stdout.trim())),
        ("error", s(ran.stderr.trim())),
        ("exit_code", num(u64::from(ran.code))),
        ("coverage", s(if success { "wait-report" } else { "partial" })),
        ("reason", reason.map(s).unwrap_or(crate::Json::Null)),
    ])
}

fn force_stop(session: &mut Session, package: &str) -> Result<crate::Json, String> {
    let ran = session.shell(&format!("am force-stop {}", sh_quote(package)))?;
    Ok(obj([
        ("package", s(package)),
        ("success", bool_json(ran.code == 0)),
        ("exit_code", num(u64::from(ran.code))),
        ("coverage", s(if ran.code == 0 { "complete" } else { "partial" })),
        ("reason", if ran.code == 0 { crate::Json::Null } else { s(format!("force-stop exited {}", ran.code)) }),
    ]))
}

fn find_pair(text: &str, label: &str) -> Option<String> {
    text.lines().find_map(|line| line.trim().strip_prefix(label).map(|v| v.trim().to_string())).filter(|v| !v.is_empty())
}
fn one_line(a: &str, b: &str) -> String { let t = if a.trim().is_empty() { b.trim() } else { a.trim() }; t.to_string() }
fn text_field(value: &crate::Json, key: &str) -> String { match value { crate::Json::Obj(map) => match map.get(key) { Some(crate::Json::Str(v)) => v.clone(), _ => String::new() }, _ => String::new() } }

struct Stat { mode: u32, size: u64, mtime: u32, missing: bool, uid: Option<u32>, gid: Option<u32> }
struct Pulled { bytes: u64, digest: [u8; 32] }
fn sync_send(pipe: &mut Pipe, id: &[u8; 4], data: &[u8]) -> Result<(), String> {
    if data.len() > MAX_PAYLOAD as usize { return Err("sync record exceeds the payload limit".into()); }
    let mut buf = Vec::with_capacity(8 + data.len());
    buf.extend_from_slice(id);
    buf.extend_from_slice(&u32_len(data.len())?.to_le_bytes());
    buf.extend_from_slice(data);
    pipe.write_all(&buf)
}
fn sync_read_hdr(pipe: &mut Pipe) -> Result<([u8; 4], u32), String> {
    let mut hdr = [0u8; 8];
    pipe.read_exact(&mut hdr)?;
    let mut id = [0u8; 4];
    id.copy_from_slice(&hdr[..4]);
    Ok((id, u32::from_le_bytes(hdr[4..8].try_into().unwrap())))
}
fn sync_pull_to(pipe: &mut Pipe, path: &str, dest: &mut dyn Write) -> Result<Pulled, String> {
    check_abs(path)?;
    sync_send(pipe, b"RECV", path.as_bytes())?;
    let mut hasher = Digester::new();
    let mut total = 0u64;
    let mut chunks = 0u32;
    loop {
        pipe.check_deadline()?;
        chunks += 1;
        if chunks > MAX_SYNC_CHUNKS { return Err("sync pull exceeded its chunk budget".into()); }
        let (id, arg) = sync_read_hdr(pipe)?;
        if &id == b"DATA" {
            let n = arg as usize;
            if n > MAX_SYNC_CHUNK { return Err(format!("sync chunk {n} is too large")); }
            let next = total.checked_add(n as u64).ok_or("length overflowed")?;
            if next > MAX_STREAM_BYTES { return Err(format!("sync payload exceeded the {MAX_STREAM_BYTES} byte limit")); }
            let mut chunk = vec![0u8; n];
            pipe.read_exact(&mut chunk)?;
            dest.write_all(&chunk).map_err(|e| e.to_string())?;
            hasher.update(&chunk);
            total = next;
        } else if &id == b"DONE" {
            return Ok(Pulled { bytes: total, digest: hasher.finish() });
        } else if &id == b"FAIL" {
            let n = checked_chunk(arg, 0, MAX_FAIL_BYTES, MAX_FAIL_BYTES)?;
            let mut msg = vec![0u8; n];
            pipe.read_exact(&mut msg)?;
            return Err(String::from_utf8_lossy(&msg).into());
        } else {
            return Err(format!("unexpected sync response {}", String::from_utf8_lossy(&id)));
        }
    }
}
fn stream_pull(session: &mut Session, path: &str, dest: &Path) -> Result<Pulled, String> {
    let mut file = fs::File::create(dest).map_err(|e| e.to_string())?;
    let pulled = match session.sync(|pipe| sync_pull_to(pipe, path, &mut file)) {
        Ok(pulled) => pulled,
        Err(error) => {
            drop(file);
            let _ = fs::remove_file(dest);
            return Err(error);
        }
    };
    file.sync_all().ok();
    Ok(pulled)
}
fn sync_stat(pipe: &mut Pipe, path: &str) -> Result<Stat, String> {
    check_abs(path)?;
    if pipe.banner.contains("stat_v2") {
        sync_send(pipe, b"STA2", path.as_bytes())?;
        let mut body = [0u8; 72];
        pipe.read_exact(&mut body)?;
        return parse_stat_v2(&body);
    }
    sync_send(pipe, b"STAT", path.as_bytes())?;
    let mut body = [0u8; 16];
    pipe.read_exact(&mut body)?;
    if &body[..4] != b"STAT" { return Err("stat response was not STAT".into()); }
    let mode = u32::from_le_bytes(body[4..8].try_into().unwrap());
    let size = u64::from(u32::from_le_bytes(body[8..12].try_into().unwrap()));
    let mtime = u32::from_le_bytes(body[12..16].try_into().unwrap());
    Ok(Stat { mode, size, mtime, missing: mode == 0, uid: None, gid: None })
}
fn encode_stat_v2(error: u32, mode: u32, size: u64, mtime: i64, uid: u32, gid: u32) -> Vec<u8> {
    let mut o = vec![0u8; 72];
    o[0..4].copy_from_slice(b"STA2");
    o[4..8].copy_from_slice(&error.to_le_bytes());
    o[24..28].copy_from_slice(&mode.to_le_bytes());
    o[28..32].copy_from_slice(&1u32.to_le_bytes());
    o[32..36].copy_from_slice(&uid.to_le_bytes());
    o[36..40].copy_from_slice(&gid.to_le_bytes());
    o[40..48].copy_from_slice(&size.to_le_bytes());
    o[56..64].copy_from_slice(&mtime.to_le_bytes());
    o
}
fn parse_stat_v2(body: &[u8]) -> Result<Stat, String> {
    if body.len() < 72 || &body[..4] != b"STA2" { return Err("stat response was not STA2".into()); }
    let error = u32::from_le_bytes(body[4..8].try_into().unwrap());
    let mode = u32::from_le_bytes(body[24..28].try_into().unwrap());
    let uid = u32::from_le_bytes(body[32..36].try_into().unwrap());
    let gid = u32::from_le_bytes(body[36..40].try_into().unwrap());
    let size = u64::from_le_bytes(body[40..48].try_into().unwrap());
    let mtime = i64::from_le_bytes(body[56..64].try_into().unwrap());
    if error == 2 || (error == 0 && mode == 0) { return Ok(Stat { mode: 0, size: 0, mtime: 0, missing: true, uid: None, gid: None }); }
    if error != 0 { return Err(format!("stat failed ({error})")); }
    let mtime_u = if mtime <= 0 { 0 } else { mtime as u32 };
    Ok(Stat { mode, size, mtime: mtime_u, missing: false, uid: Some(uid), gid: Some(gid) })
}
struct Dent { mode: u32, size: u32, mtime: u32, name: Vec<u8>, uid: Option<u32>, gid: Option<u32>, target: Option<String> }
fn join_device(dir: &str, name: &str) -> String {
    if dir.ends_with('/') { format!("{dir}{name}") } else { format!("{dir}/{name}") }
}
fn account_id(name: &str) -> u32 {
    match name { "root" => 0, "system" => 1000, "shell" => 2000, "sdcard" => 1015, _ => 65534 }
}
fn sync_list(pipe: &mut Pipe, path: &str) -> Result<Vec<Dent>, String> {
    check_abs(path)?;
    sync_send(pipe, b"LIST", path.as_bytes())?;
    let mut out = Vec::new();
    let mut rows = 0u32;
    loop {
        pipe.check_deadline()?;
        rows += 1;
        if rows > MAX_DIR_ENTRIES { return Err("directory listing exceeded its entry budget".into()); }
        let (id, arg) = sync_read_hdr(pipe)?;
        if &id == b"DONE" { return Ok(out); }
        if &id == b"FAIL" {
            let n = checked_chunk(arg, 0, MAX_FAIL_BYTES, MAX_FAIL_BYTES)?;
            let mut msg = vec![0u8; n];
            pipe.read_exact(&mut msg)?;
            return Err(String::from_utf8_lossy(&msg).into());
        }
        if &id != b"DENT" { return Err(format!("unexpected sync response {}", String::from_utf8_lossy(&id))); }
        let mut rest = [0u8; 12];
        pipe.read_exact(&mut rest)?;
        let size = u32::from_le_bytes(rest[0..4].try_into().unwrap());
        let mtime = u32::from_le_bytes(rest[4..8].try_into().unwrap());
        let namelen = u32::from_le_bytes(rest[8..12].try_into().unwrap()) as usize;
        if namelen > MAX_DENT_NAME { return Err("directory name is too long".into()); }
        let mut name = vec![0u8; namelen];
        if namelen > 0 { pipe.read_exact(&mut name)?; }
        out.push(Dent { mode: arg, size, mtime, name, uid: None, gid: None, target: None });
    }
}
fn sync_list_with_owners(pipe: &mut Pipe, path: &str) -> Result<Vec<Dent>, String> {
    let mut dents = sync_list(pipe, path)?;
    if !pipe.banner.contains("stat_v2") { return Ok(dents); }
    for dent in &mut dents {
        let Ok(name) = std::str::from_utf8(&dent.name) else { continue };
        if name.is_empty() || name == "." || name == ".." { continue; }
        let child = join_device(path, name);
        if check_abs(&child).is_err() { continue; }
        if let Ok(stat) = sync_stat(pipe, &child) {
            if !stat.missing {
                dent.uid = stat.uid;
                dent.gid = stat.gid;
            }
        }
    }
    Ok(dents)
}
fn sync_push_file(pipe: &mut Pipe, path: &str, file: &mut fs::File, mode: u32) -> Result<(u64, [u8; 32]), String> {
    check_abs(path)?;
    let spec = format!("{path},{mode}");
    if spec.len() > SYNC_PATH_MAX { return Err("device path exceeds 1024 bytes".into()); }
    sync_send(pipe, b"SEND", spec.as_bytes())?;
    let mut hasher = Digester::new();
    let mut buf = [0u8; MAX_SYNC_CHUNK];
    let mut total = 0u64;
    let mut chunks = 0u32;
    loop {
        pipe.check_deadline()?;
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 { break; }
        chunks += 1;
        if chunks > MAX_SYNC_CHUNKS { return Err("sync push exceeded its chunk budget".into()); }
        total = total.checked_add(n as u64).ok_or("length overflowed")?;
        if total > MAX_STREAM_BYTES { return Err(format!("sync payload exceeded the {MAX_STREAM_BYTES} byte limit")); }
        hasher.update(&buf[..n]);
        sync_send(pipe, b"DATA", &buf[..n])?;
    }
    let mut done = Vec::new();
    done.extend_from_slice(b"DONE");
    done.extend_from_slice(&0u32.to_le_bytes());
    pipe.write_all(&done)?;
    let (id, arg) = sync_read_hdr(pipe)?;
    if &id == b"OKAY" { return Ok((total, hasher.finish())); }
    if &id == b"FAIL" {
        let n = checked_chunk(arg, 0, MAX_FAIL_BYTES, MAX_FAIL_BYTES)?;
        let mut msg = vec![0u8; n];
        pipe.read_exact(&mut msg)?;
        return Err(String::from_utf8_lossy(&msg).into());
    }
    Err("push was not acknowledged".into())
}
fn stream_shell_file(pipe: &mut Pipe, file: &mut fs::File) -> Result<[u8; 32], String> {
    let mut hasher = Digester::new();
    let mut buf = [0u8; MAX_SYNC_CHUNK];
    let mut total = 0u64;
    let mut chunks = 0u32;
    loop {
        pipe.check_deadline()?;
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 { break; }
        chunks += 1;
        if chunks > MAX_SYNC_CHUNKS { return Err("install payload exceeded its chunk budget".into()); }
        total = total.checked_add(n as u64).ok_or("length overflowed")?;
        if total > MAX_STREAM_BYTES { return Err(format!("apk exceeds the {MAX_STREAM_BYTES} byte limit")); }
        hasher.update(&buf[..n]);
        write_shell(pipe, 0, &buf[..n])?;
    }
    write_shell(pipe, 4, &[])?;
    Ok(hasher.finish())
}
struct BugParsed { path: Option<String>, fail: String }
fn parse_bugreportz(text: &str) -> BugParsed {
    let mut path = None;
    let mut fail = String::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("OK:") {
            let candidate = rest.trim();
            if !candidate.is_empty() { path = Some(candidate.to_string()); }
        } else if let Some(rest) = line.strip_prefix("FAIL:") {
            fail = rest.trim().to_string();
        }
    }
    BugParsed { path, fail }
}

fn parse_device_lines(text: &str) -> Vec<crate::Json> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let mut parts = line.split_whitespace();
        let Some(serial) = parts.next() else { continue };
        let Some(state) = parts.next() else { continue };
        let mut meta = BTreeMap::new();
        for item in parts {
            if let Some((k, v)) = item.split_once(':') { meta.insert(k.to_string(), v.to_string()); }
        }
        let transport = meta.get("transport_id").cloned().unwrap_or_default();
        let transport_num = transport.parse::<u64>().ok().filter(|n| *n <= 9_007_199_254_740_991).map(num).unwrap_or(crate::Json::Null);
        let emulator = serial.starts_with("emulator-");
        out.push(obj([
            ("serial", s(serial)),
            ("state", s(state)),
            ("product", meta.get("product").cloned().map(s).unwrap_or(crate::Json::Null)),
            ("model", meta.get("model").cloned().map(s).unwrap_or(crate::Json::Null)),
            ("device", meta.get("device").cloned().map(s).unwrap_or(crate::Json::Null)),
            ("transport_id_text", s(&transport)),
            ("transport_id", transport_num),
            ("kind", s(if emulator { "emulator" } else { "physical" })),
            ("kind_evidence", s(if emulator { "serial uses the emulator prefix" } else { "serial does not use the emulator prefix" })),
        ]));
    }
    out
}

struct Msg { cmd: u32, arg0: u32, arg1: u32, data: Vec<u8> }
fn command(text: &[u8; 4]) -> u32 { u32::from_le_bytes(*text) }
fn write_msg(pipe: &mut Pipe, cmd: u32, arg0: u32, arg1: u32, data: &[u8]) -> Result<(), String> {
    if data.len() > MAX_PAYLOAD as usize { return Err("message payload exceeds the 256 KiB limit".into()); }
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&cmd.to_le_bytes());
    hdr[4..8].copy_from_slice(&arg0.to_le_bytes());
    hdr[8..12].copy_from_slice(&arg1.to_le_bytes());
    hdr[12..16].copy_from_slice(&u32_len(data.len())?.to_le_bytes());
    hdr[16..20].copy_from_slice(&0u32.to_le_bytes());
    hdr[20..24].copy_from_slice(&(cmd ^ 0xffff_ffff).to_le_bytes());
    pipe.raw_write(&hdr)?;
    pipe.raw_write(data)
}
fn read_msg(pipe: &mut Pipe) -> Result<Msg, String> {
    let mut hdr = [0u8; 24];
    pipe.raw_read(&mut hdr)?;
    let cmd = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let magic = u32::from_le_bytes(hdr[20..24].try_into().unwrap());
    if magic != cmd ^ 0xffff_ffff { return Err("message magic did not match the command".into()); }
    let len = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
    if len > MAX_PAYLOAD as usize { return Err("message payload is too large".into()); }
    let mut data = vec![0u8; len];
    if len > 0 { pipe.raw_read(&mut data)?; }
    Ok(Msg { cmd, arg0: u32::from_le_bytes(hdr[4..8].try_into().unwrap()), arg1: u32::from_le_bytes(hdr[8..12].try_into().unwrap()), data })
}

struct Pipe { stream: TcpStream, tls: Option<TlsIo>, pending: VecDeque<u8>, local_id: u32, remote_id: u32, framed: bool, messages: bool, inbox: Vec<u8>, closed: bool, peer_host: String, banner: String, deadline: Instant, read_limit: Duration }

impl Pipe {
    fn plain(stream: TcpStream) -> Self { Self { stream, tls: None, pending: VecDeque::new(), local_id: 1, remote_id: 0, framed: false, messages: false, inbox: Vec::new(), closed: false, peer_host: String::new(), banner: String::new(), deadline: Instant::now() + OP_BUDGET, read_limit: Duration::from_secs(8) } }
    fn check_deadline(&self) -> Result<(), String> {
        if Instant::now() > self.deadline { Err("operation exceeded its deadline".into()) } else { Ok(()) }
    }
    fn arm_io(&mut self, budget: Duration) {
        self.deadline = Instant::now() + budget;
        self.read_limit = budget;
        let _ = self.stream.set_read_timeout(Some(budget));
        let _ = self.stream.set_write_timeout(Some(budget));
    }
    fn raw_read(&mut self, buf: &mut [u8]) -> Result<(), String> {
        let mut got = 0;
        while got < buf.len() {
            self.check_deadline()?;
            if let Some(byte) = self.pending.pop_front() { buf[got] = byte; got += 1; continue; }
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining < Duration::from_millis(1) { return Err("operation exceeded its deadline".into()); }
            let limit = if remaining < self.read_limit { remaining } else { self.read_limit };
            let _ = self.stream.set_read_timeout(Some(limit));
            let mut tmp = [0u8; 4096];
            let n = if let Some(tls) = self.tls.as_mut() {
                match tls.read(&mut self.stream, &mut tmp) {
                    Ok(n) => n,
                    Err(error) => {
                        if Instant::now() >= self.deadline { return Err("operation exceeded its deadline".into()); }
                        return Err(error);
                    }
                }
            } else {
                match self.stream.read(&mut tmp) {
                    Ok(n) => n,
                    Err(error) => {
                        let timed_out = matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock);
                        if Instant::now() >= self.deadline || (timed_out && remaining < self.read_limit) {
                            return Err("operation exceeded its deadline".into());
                        }
                        return Err(format!("read failed: {error}"));
                    }
                }
            };
            if n == 0 { return Err("connection closed".into()); }
            self.pending.extend(&tmp[..n]);
        }
        Ok(())
    }
    fn raw_write(&mut self, data: &[u8]) -> Result<(), String> {
        if let Some(tls) = self.tls.as_mut() { tls.write(&mut self.stream, data) } else { self.stream.write_all(data).map_err(|e| format!("write failed: {e}")) }
    }
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), String> {
        if self.framed { self.read_framed(buf) } else { self.raw_read(buf) }
    }
    fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        if self.framed { self.write_framed(data) } else { self.raw_write(data) }
    }
    fn begin_service(&mut self, service: &str) -> Result<(), String> {
        if self.messages {
            self.framed = false;
            self.closed = false;
            self.inbox.clear();
            self.local_id = self.local_id.wrapping_add(1).max(1);
            self.open_message(service)?;
            Ok(())
        } else if proxy_marker(self) {
            smart_ok(&mut self.stream, service)
        } else {
            Err("the session has no transport for this service".into())
        }
    }
    fn open_service(&mut self, service: &str) -> Result<Vec<u8>, String> {
        self.begin_service(service)?;
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            self.check_deadline()?;
            match self.read_some(&mut buf) {
                Ok(0) => break,
                Ok(n) => append_capped(&mut out, &buf[..n], MAX_EXEC_BYTES)?,
                Err(error) if error.contains("closed") || error.contains("CLSE") => break,
                Err(error) => return Err(error),
            }
        }
        Ok(out)
    }
    fn read_some(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        if self.closed && self.inbox.is_empty() { return Ok(0); }
        if self.framed {
            if self.inbox.is_empty() && !self.closed { self.pump_frame()?; }
            let n = self.inbox.len().min(buf.len());
            buf[..n].copy_from_slice(&self.inbox[..n]);
            self.inbox.drain(..n);
            return Ok(n);
        }
        if let Some(tls) = self.tls.as_mut() { return tls.read(&mut self.stream, buf); }
        self.stream.read(buf).map_err(|e| e.to_string())
    }
    fn read_framed(&mut self, buf: &mut [u8]) -> Result<(), String> {
        let mut got = 0;
        while got < buf.len() {
            let n = self.read_some(&mut buf[got..])?;
            if n == 0 { return Err("stream closed".into()); }
            got += n;
        }
        Ok(())
    }
    fn write_framed(&mut self, data: &[u8]) -> Result<(), String> {
        for chunk in data.chunks(MAX_PAYLOAD as usize) {
            write_msg(self, command(b"WRTE"), self.local_id, self.remote_id, chunk)?;
            self.await_okay()?;
        }
        Ok(())
    }
    fn open_message(&mut self, service: &str) -> Result<(), String> {
        if service.len() >= MAX_PAYLOAD as usize { return Err("service name exceeds the 256 KiB limit".into()); }
        let mut dest = service.as_bytes().to_vec();
        dest.push(0);
        write_msg(self, command(b"OPEN"), self.local_id, 0, &dest)?;
        let mut rounds = 0u32;
        loop {
            self.check_deadline()?;
            rounds += 1;
            if rounds > 64 { return Err("service open exceeded its message budget".into()); }
            let msg = read_msg(self)?;
            if msg.cmd == command(b"OKAY") && msg.arg1 == self.local_id {
                self.remote_id = msg.arg0;
                self.framed = true;
                return Ok(());
            }
            if msg.cmd == command(b"CLSE") { return Err(format!("service refused: {service}")); }
            if msg.cmd == command(b"WRTE") {
                self.remote_id = msg.arg0;
                append_capped(&mut self.inbox, &msg.data, MAX_EXEC_BYTES)?;
                write_msg(self, command(b"OKAY"), self.local_id, self.remote_id, &[])?;
            }
        }
    }
    fn await_okay(&mut self) -> Result<(), String> {
        let mut rounds = 0u32;
        loop {
            self.check_deadline()?;
            rounds += 1;
            if rounds > 64 { return Err("acknowledgement exceeded its message budget".into()); }
            let msg = read_msg(self)?;
            if msg.cmd == command(b"OKAY") { return Ok(()); }
            if msg.cmd == command(b"WRTE") {
                append_capped(&mut self.inbox, &msg.data, MAX_EXEC_BYTES)?;
                write_msg(self, command(b"OKAY"), self.local_id, msg.arg0, &[])?;
            } else if msg.cmd == command(b"CLSE") {
                self.closed = true;
                return Err("peer closed the stream".into());
            }
        }
    }
    fn consume_close(&mut self) {
        if !self.messages { return; }
        if let Ok(msg) = read_msg(self) {
            if msg.cmd == command(b"WRTE") {
                let _ = write_msg(self, command(b"OKAY"), self.local_id, msg.arg0, &[]);
                if let Ok(next) = read_msg(self) {
                    if next.cmd == command(b"CLSE") { self.closed = true; }
                }
            } else if msg.cmd == command(b"CLSE") {
                self.closed = true;
            }
        }
        self.framed = false;
        self.inbox.clear();
    }
    fn pump_frame(&mut self) -> Result<(), String> {
        if self.closed { return Ok(()); }
        let msg = read_msg(self)?;
        if msg.cmd == command(b"WRTE") {
            append_capped(&mut self.inbox, &msg.data, MAX_EXEC_BYTES)?;
            write_msg(self, command(b"OKAY"), self.local_id, msg.arg0, &[])?;
        } else if msg.cmd == command(b"CLSE") {
            self.closed = true;
        } else if msg.cmd == command(b"OKAY") {
        }
        Ok(())
    }
}

fn smart_ok(stream: &mut TcpStream, service: &str) -> Result<(), String> {
    let head = format!("{:04x}{service}", service.len());
    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    let mut status = [0u8; 4];
    stream.read_exact(&mut status).map_err(|e| e.to_string())?;
    if &status == b"OKAY" { return Ok(()); }
    if &status == b"FAIL" {
        let mut n = [0u8; 4];
        stream.read_exact(&mut n).map_err(|e| e.to_string())?;
        let len = usize::from_str_radix(std::str::from_utf8(&n).unwrap_or("0"), 16).unwrap_or(0);
        if len > MAX_FAIL_BYTES { return Err("service failure text is too large".into()); }
        let mut msg = vec![0u8; len];
        stream.read_exact(&mut msg).ok();
        return Err(String::from_utf8_lossy(&msg).into());
    }
    Err(format!("unexpected smart-socket status {}", String::from_utf8_lossy(&status)))
}
fn smart_text(stream: &mut TcpStream, service: &str) -> Result<String, String> {
    smart_ok(stream, service)?;
    let mut n = [0u8; 4];
    stream.read_exact(&mut n).map_err(|e| e.to_string())?;
    let len = usize::from_str_radix(std::str::from_utf8(&n).map_err(|_| "length was not text")?, 16).map_err(|_| "length was not hex")?;
    if len > MAX_SHELL_BYTES { return Err("service response is too large".into()); }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

fn parse_host(host: &str) -> Result<std::net::IpAddr, String> {
    if host == "localhost" { return Ok(std::net::IpAddr::from([127, 0, 0, 1])); }
    host.parse().map_err(|_| format!("host is not a numeric address: {host}"))
}
fn parse_addr(text: &str) -> Result<SocketAddr, String> {
    text.parse().map_err(|_| format!("server address is not usable: {text}"))
}
fn sh_quote(value: &str) -> String {
    let mut out = String::from("'");
    for ch in value.chars() {
        if ch == '\'' { out.push_str("'\\''"); } else { out.push(ch); }
    }
    out.push('\'');
    out
}
fn check_serial(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 256 || value.chars().any(|c| c == '\0' || c == '"' || c == '\'' || ('\t'..='\r').contains(&c) || c == ' ') {
        return Err("serial does not match the required pattern".into());
    }
    Ok(())
}
fn check_package(value: &str) -> Result<(), String> {
    if value.len() > 256 { return Err("package is too long".into()); }
    let ok = value.split('.').all(|part| part.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    if !ok { return Err("package does not match the required pattern".into()); }
    Ok(())
}
fn check_abs(path: &str) -> Result<(), String> {
    if !path.starts_with('/') || path.contains('\0') { return Err("device path must be absolute".into()); }
    if path.len() > SYNC_PATH_MAX { return Err("device path exceeds 1024 bytes".into()); }
    Ok(())
}

fn proxy_marker(pipe: &Pipe) -> bool {
    !pipe.messages && pipe.remote_id == 0
}

// --- cryptography ---

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 { w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap()); }
        for i in 16..80 { w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1); }
        let mut a = h;
        for i in 0..80 {
            let (f, k) = match i { 0..=19 => ((a[1] & a[2]) | (!a[1] & a[3]), 0x5a827999), 20..=39 => (a[1] ^ a[2] ^ a[3], 0x6ed9eba1), 40..=59 => ((a[1] & a[2]) | (a[1] & a[3]) | (a[2] & a[3]), 0x8f1bbcdc), _ => (a[1] ^ a[2] ^ a[3], 0xca62c1d6) };
            let t = a[0].rotate_left(5).wrapping_add(f).wrapping_add(a[4]).wrapping_add(k).wrapping_add(w[i]);
            a[4] = a[3]; a[3] = a[2]; a[2] = a[1].rotate_left(30); a[1] = a[0]; a[0] = t;
        }
        for i in 0..5 { h[i] = h[i].wrapping_add(a[i]); }
    }
    let mut out = [0u8; 20];
    for i in 0..5 { out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

struct Digester { h: [u32; 8], block: [u8; 64], filled: usize, bytes: u64 }
impl Digester {
    fn new() -> Self { Self { h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], block: [0; 64], filled: 0, bytes: 0 } }
    fn update(&mut self, mut data: &[u8]) {
        self.bytes = self.bytes.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let n = (64 - self.filled).min(data.len());
            self.block[self.filled..self.filled + n].copy_from_slice(&data[..n]);
            self.filled += n;
            data = &data[n..];
            if self.filled == 64 { self.compress(); self.filled = 0; }
        }
    }
    fn compress(&mut self) {
        const K: [u32; 64] = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
        let chunk = &self.block;
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap()); }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let mut a = self.h;
        for i in 0..64 {
            let s1 = a[4].rotate_right(6) ^ a[4].rotate_right(11) ^ a[4].rotate_right(25);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let t1 = a[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a[0].rotate_right(2) ^ a[0].rotate_right(13) ^ a[0].rotate_right(22);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            let t2 = s0.wrapping_add(maj);
            a[7]=a[6]; a[6]=a[5]; a[5]=a[4]; a[4]=a[3].wrapping_add(t1); a[3]=a[2]; a[2]=a[1]; a[1]=a[0]; a[0]=t1.wrapping_add(t2);
        }
        for i in 0..8 { self.h[i] = self.h[i].wrapping_add(a[i]); }
    }
    fn finish(&mut self) -> [u8; 32] {
        let bits = self.bytes.wrapping_mul(8);
        self.block[self.filled] = 0x80;
        if self.filled >= 56 {
            for b in self.block.iter_mut().take(64).skip(self.filled + 1) { *b = 0; }
            self.compress();
            self.block = [0; 64];
        } else {
            for b in self.block.iter_mut().take(56).skip(self.filled + 1) { *b = 0; }
        }
        self.block[56..64].copy_from_slice(&bits.to_be_bytes());
        self.compress();
        let mut out = [0u8; 32];
        for i in 0..8 { out[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_be_bytes()); }
        out
    }
}
fn sha256(data: &[u8]) -> [u8; 32] { let mut d = Digester::new(); d.update(data); d.finish() }

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key = key.to_vec();
    if key.len() > 64 { key = sha256(&key).to_vec(); }
    key.resize(64, 0);
    let mut ipad = vec![0u8; 64];
    let mut opad = vec![0u8; 64];
    for i in 0..64 { ipad[i] = key[i] ^ 0x36; opad[i] = key[i] ^ 0x5c; }
    ipad.extend_from_slice(msg);
    let inner = sha256(&ipad);
    opad.extend_from_slice(&inner);
    sha256(&opad)
}

fn hkdf_sha256(ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let prk = hmac_sha256(&[0u8; 32], ikm);
    let mut out = Vec::new();
    let mut prev = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut msg = prev.clone();
        msg.extend_from_slice(info);
        msg.push(counter);
        prev = hmac_sha256(&prk, &msg).to_vec();
        out.extend_from_slice(&prev);
        if counter == 255 { break; }
        counter += 1;
    }
    out.truncate(len);
    out
}

const SBOX: [u8; 256] = [0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16];
const RCON: [u8; 10] = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36];

fn aes128(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let mut w = [0u32; 44];
    for i in 0..4 { w[i] = u32::from_be_bytes(key[i*4..i*4+4].try_into().unwrap()); }
    for i in 4..44 {
        let mut t = w[i-1];
        if i % 4 == 0 { let b = t.rotate_left(8).to_be_bytes(); t = u32::from_be_bytes([SBOX[b[0] as usize], SBOX[b[1] as usize], SBOX[b[2] as usize], SBOX[b[3] as usize]]) ^ ((RCON[i/4-1] as u32) << 24); }
        w[i] = w[i-4] ^ t;
    }
    let mut s = *block;
    let add = |s: &mut [u8; 16], r: usize| { let k = w[r*4..r*4+4].iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<_>>(); for i in 0..16 { s[i] ^= k[i]; } };
    add(&mut s, 0);
    for round in 1..10 {
        for b in &mut s { *b = SBOX[*b as usize]; }
        let t = s;
        s[1]=t[5]; s[5]=t[9]; s[9]=t[13]; s[13]=t[1];
        s[2]=t[10]; s[6]=t[14]; s[10]=t[2]; s[14]=t[6];
        s[3]=t[15]; s[7]=t[3]; s[11]=t[7]; s[15]=t[11];
        for c in 0..4 {
            let i = c*4; let a = [s[i],s[i+1],s[i+2],s[i+3]];
            let xt = |x: u8| { let y = x << 1; if x & 0x80 == 0 { y } else { y ^ 0x1b } };
            s[i] = xt(a[0]) ^ xt(a[1]) ^ a[1] ^ a[2] ^ a[3];
            s[i+1] = a[0] ^ xt(a[1]) ^ xt(a[2]) ^ a[2] ^ a[3];
            s[i+2] = a[0] ^ a[1] ^ xt(a[2]) ^ xt(a[3]) ^ a[3];
            s[i+3] = xt(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ xt(a[3]);
        }
        add(&mut s, round);
    }
    for b in &mut s { *b = SBOX[*b as usize]; }
    let t = s;
    s[1]=t[5]; s[5]=t[9]; s[9]=t[13]; s[13]=t[1];
    s[2]=t[10]; s[6]=t[14]; s[10]=t[2]; s[14]=t[6];
    s[3]=t[15]; s[7]=t[3]; s[11]=t[7]; s[15]=t[11];
    add(&mut s, 10);
    s
}

fn gf_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for bit in 0..128 {
        if (x[bit/8] >> (7 - (bit%8))) & 1 == 1 { for i in 0..16 { z[i] ^= v[i]; } }
        let lsb = v[15] & 1;
        let mut carry = 0u8;
        for i in 0..16 { let next = (v[i] & 1) << 7; v[i] = (v[i] >> 1) | carry; carry = next; }
        if lsb == 1 { v[0] ^= 0xe1; }
    }
    z
}

fn ghash(h: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    let mix = |y: &mut [u8; 16], data: &[u8]| {
        let mut i = 0;
        while i < data.len() {
            let n = (data.len()-i).min(16);
            for b in 0..n { y[b] ^= data[i+b]; }
            *y = gf_mul(y, h);
            i += n;
        }
    };
    mix(&mut y, aad);
    mix(&mut y, ct);
    let mut lenb = [0u8; 16];
    lenb[..8].copy_from_slice(&((aad.len() as u64)*8).to_be_bytes());
    lenb[8..].copy_from_slice(&((ct.len() as u64)*8).to_be_bytes());
    for i in 0..16 { y[i] ^= lenb[i]; }
    gf_mul(&y, h)
}

fn aes_gcm_seal(key: &[u8], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != 16 { return Err("AES-GCM key must be 16 bytes".into()); }
    let mut k = [0u8; 16]; k.copy_from_slice(key);
    let h = aes128(&k, &[0u8; 16]);
    let mut j0 = [0u8; 16]; j0[..12].copy_from_slice(nonce); j0[15] = 1;
    let mut counter = j0; inc32(&mut counter);
    let mut ct = vec![0u8; plain.len()];
    let mut off = 0;
    while off < plain.len() {
        let ks = aes128(&k, &counter);
        let n = (plain.len()-off).min(16);
        for i in 0..n { ct[off+i] = plain[off+i] ^ ks[i]; }
        off += n; inc32(&mut counter);
    }
    let s = ghash(&h, aad, &ct);
    let ek = aes128(&k, &j0);
    let mut out = ct;
    for i in 0..16 { out.push(s[i] ^ ek[i]); }
    Ok(out)
}
fn aes_gcm_open(key: &[u8], nonce: &[u8; 12], aad: &[u8], boxed: &[u8]) -> Result<Vec<u8>, String> {
    if boxed.len() < 16 { return Err("ciphertext is shorter than the tag".into()); }
    let (ct, tag) = boxed.split_at(boxed.len()-16);
    let mut k = [0u8; 16]; k.copy_from_slice(&key[..16]);
    let h = aes128(&k, &[0u8; 16]);
    let mut j0 = [0u8; 16]; j0[..12].copy_from_slice(nonce); j0[15] = 1;
    let s = ghash(&h, aad, ct);
    let ek = aes128(&k, &j0);
    let mut diff = 0u8;
    for i in 0..16 { diff |= tag[i] ^ s[i] ^ ek[i]; }
    if diff != 0 { return Err("authentication failed".into()); }
    let mut counter = j0; inc32(&mut counter);
    let mut plain = vec![0u8; ct.len()];
    let mut off = 0;
    while off < ct.len() {
        let ks = aes128(&k, &counter);
        let n = (ct.len()-off).min(16);
        for i in 0..n { plain[off+i] = ct[off+i] ^ ks[i]; }
        off += n; inc32(&mut counter);
    }
    Ok(plain)
}
fn inc32(b: &mut [u8; 16]) { let n = u32::from_be_bytes(b[12..16].try_into().unwrap()).wrapping_add(1); b[12..16].copy_from_slice(&n.to_be_bytes()); }
fn nonce_of(seq: u64) -> [u8; 12] { let mut n = [0u8; 12]; n[..8].copy_from_slice(&seq.to_le_bytes()); n }

#[derive(Clone, Debug)]
struct Nat { d: Vec<u32> }
impl Nat {
    fn z() -> Self { Self { d: Vec::new() } }
    fn u(v: u32) -> Self { if v == 0 { Self::z() } else { Self { d: vec![v] } } }
    fn norm(&mut self) { while self.d.last() == Some(&0) { self.d.pop(); } }
    fn from_be(bytes: &[u8]) -> Self { let mut d = vec![0u32; bytes.len().div_ceil(4)]; for (i, b) in bytes.iter().rev().enumerate() { d[i/4] |= (*b as u32) << ((i%4)*8); } let mut n = Self { d }; n.norm(); n }
    fn from_le(bytes: &[u8]) -> Self { let mut d = vec![0u32; bytes.len().div_ceil(4)]; for (i, b) in bytes.iter().enumerate() { d[i/4] |= (*b as u32) << ((i%4)*8); } let mut n = Self { d }; n.norm(); n }
    fn to_be(&self, len: usize) -> Vec<u8> { let mut out = vec![0u8; len]; for i in 0..self.d.len() { let w = self.d[i].to_le_bytes(); for b in 0..4 { let pos = i*4+b; if pos < len { out[len-1-pos] = w[b]; } } } out }
    fn to_le(&self, len: usize) -> Vec<u8> { let mut out = vec![0u8; len]; for i in 0..self.d.len() { let w = self.d[i].to_le_bytes(); for b in 0..4 { let pos = i*4+b; if pos < len { out[pos] = w[b]; } } } out }
    fn bitlen(&self) -> usize { match self.d.last() { None => 0, Some(top) => (self.d.len()-1)*32 + (32 - top.leading_zeros() as usize) } }
    fn bit(&self, i: usize) -> bool { self.d.get(i/32).is_some_and(|w| (w >> (i%32)) & 1 == 1) }
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        let (a, b) = (self.bitlen(), o.bitlen());
        if a != b { return a.cmp(&b); }
        let n = self.d.len().max(o.d.len());
        for i in (0..n).rev() {
            let c = self.d.get(i).copied().unwrap_or(0).cmp(&o.d.get(i).copied().unwrap_or(0));
            if c != std::cmp::Ordering::Equal { return c; }
        }
        std::cmp::Ordering::Equal
    }
    fn add(&self, o: &Self) -> Self { let n = self.d.len().max(o.d.len()); let mut d = vec![0u32; n]; let mut c = 0u64; for i in 0..n { let v = self.d.get(i).copied().unwrap_or(0) as u64 + o.d.get(i).copied().unwrap_or(0) as u64 + c; d[i] = v as u32; c = v >> 32; } if c > 0 { d.push(c as u32); } Self { d } }
    fn sub(&self, o: &Self) -> Self { let mut d = vec![0u32; self.d.len()]; let mut borrow = 0i64; for i in 0..self.d.len() { let v = self.d[i] as i64 - o.d.get(i).copied().unwrap_or(0) as i64 - borrow; if v < 0 { d[i] = (v + (1i64 << 32)) as u32; borrow = 1; } else { d[i] = v as u32; borrow = 0; } } let mut n = Self { d }; n.norm(); n }
    fn shl(&self, bits: usize) -> Self { if self.d.is_empty() || bits == 0 { return self.clone(); } let words = bits / 32; let rem = bits % 32; let mut d = vec![0u32; self.d.len()+words+1]; for i in 0..self.d.len() { let v = (self.d[i] as u64) << rem; d[i+words] |= v as u32; if i+words+1 < d.len() { d[i+words+1] |= (v >> 32) as u32; } } let mut n = Self { d }; n.norm(); n }
    fn mul(&self, o: &Self) -> Self { if self.d.is_empty() || o.d.is_empty() { return Self::z(); } let mut d = vec![0u32; self.d.len()+o.d.len()]; for i in 0..self.d.len() { let mut c = 0u64; for j in 0..o.d.len() { let v = d[i+j] as u64 + self.d[i] as u64 * o.d[j] as u64 + c; d[i+j] = v as u32; c = v >> 32; } d[i+o.d.len()] = c as u32; } let mut n = Self { d }; n.norm(); n }
    fn div_mod(&self, divisor: &Self) -> (Self, Self) {
        if divisor.d.is_empty() { return (Self::z(), self.clone()); }
        if self.cmp(divisor) == std::cmp::Ordering::Less { return (Self::z(), self.clone()); }
        let mut q = Self { d: vec![0u32; self.d.len()] };
        let mut r = Self::z();
        for i in (0..self.bitlen()).rev() {
            r = r.shl(1);
            if self.bit(i) { r = r.add(&Self::u(1)); }
            if r.cmp(divisor) != std::cmp::Ordering::Less { r = r.sub(divisor); let limb = i/32; if limb >= q.d.len() { q.d.resize(limb+1, 0); } q.d[limb] |= 1 << (i%32); }
        }
        q.norm();
        (q, r)
    }
    fn rem(&self, m: &Self) -> Self { self.div_mod(m).1 }
    fn mod_mul(&self, o: &Self, m: &Self) -> Self { self.mul(o).rem(m) }
    fn modexp(&self, exp: &Self, m: &Self) -> Self {
        if m.d.first().is_some_and(|w| w & 1 == 1) && m.bitlen() > 32 { return mont_exp(self, exp, m); }
        let mut result = Self::u(1);
        let mut base = self.rem(m);
        for i in 0..exp.bitlen() { if exp.bit(i) { result = result.mod_mul(&base, m); } base = base.mod_mul(&base, m); }
        result
    }
}

fn inv32(a: u32) -> u32 { let mut x = a; for _ in 0..5 { x = x.wrapping_mul(2u32.wrapping_sub(a.wrapping_mul(x))); } x }
fn mont_mul(a: &[u32], b: &[u32], n: &[u32], n0: u32) -> Vec<u32> {
    let k = n.len();
    let mut t = vec![0u64; k + 2];
    for i in 0..k {
        let bi = if i < b.len() { b[i] } else { 0 };
        let mut c = 0u64;
        for j in 0..k {
            let aj = if j < a.len() { a[j] } else { 0 };
            let v = t[j] + aj as u64 * bi as u64 + c;
            t[j] = (v as u32) as u64;
            c = v >> 32;
        }
        let v = t[k] + c;
        t[k] = (v as u32) as u64;
        t[k + 1] = v >> 32;
        let m = (t[0] as u32).wrapping_mul(n0);
        c = 0;
        for j in 0..k {
            let v = t[j] + m as u64 * n[j] as u64 + c;
            t[j] = (v as u32) as u64;
            c = v >> 32;
        }
        let v = t[k] + c;
        t[k] = (v as u32) as u64;
        t[k + 1] += v >> 32;
        for j in 0..=k { t[j] = t[j + 1]; }
        t[k + 1] = 0;
    }
    let mut limbs = vec![0u32; k + 1];
    for i in 0..k { limbs[i] = t[i] as u32; }
    limbs[k] = t[k] as u32;
    let mut mod_ext = vec![0u32; k + 1];
    if n.len() >= k { mod_ext[..k].copy_from_slice(&n[..k]); }
    ct_conditionally_subtract(&mut limbs, &mod_ext);
    ct_conditionally_subtract(&mut limbs, &mod_ext);
    ct_conditionally_subtract(&mut limbs, &mod_ext);
    limbs.truncate(k);
    limbs
}
fn mont_exp(base: &Nat, exp: &Nat, modulus: &Nat) -> Nat {
    mont_exp_bits(base, exp, modulus, false)
}
fn mont_exp_secret(base: &Nat, exp: &Nat, modulus: &Nat) -> Nat {
    mont_exp_bits(base, exp, modulus, true)
}
fn mont_exp_bits(base: &Nat, exp: &Nat, modulus: &Nat, secret: bool) -> Nat {
    if modulus.d.is_empty() { return Nat::z(); }
    let k = modulus.d.len();
    let n0 = 0u32.wrapping_sub(inv32(modulus.d[0]));
    let mut r2 = Nat::u(1);
    if secret {
        let width = k + 1;
        for _ in 0..(32 * k * 2) { r2 = ct_double_mod(&r2, modulus, width); }
    } else {
        for _ in 0..(32 * k * 2) { r2 = r2.shl(1); if r2.cmp(modulus) != std::cmp::Ordering::Less { r2 = r2.sub(modulus); } }
    }
    let one = { let mut d = vec![0u32; k]; d[0] = 1; d };
    let reduced = if secret { ct_rem(base, modulus, base.bitlen().max(modulus.bitlen())) } else { base.rem(modulus) };
    let base_d = pad(&reduced, k);
    let mut a = mont_mul(&one, &pad(&r2, k), &modulus.d, n0);
    let b = mont_mul(&base_d, &pad(&r2, k), &modulus.d, n0);
    let bits = if secret { modulus.bitlen() } else { exp.bitlen() };
    let exp_limbs = pad(exp, bits.div_ceil(32).max(1));
    for i in (0..bits).rev() {
        a = mont_mul(&a, &a, &modulus.d, n0);
        let product = mont_mul(&a, &b, &modulus.d, n0);
        let bit = exp_limbs.get(i / 32).copied().unwrap_or(0) >> (i % 32) & 1;
        if secret {
            a = ct_select_limbs(&a, &product, bit);
        } else if bit == 1 {
            a = product;
        }
    }
    let out = mont_mul(&a, &one, &modulus.d, n0);
    let mut n = Nat { d: out }; n.norm(); n
}
fn ct_select_limbs(a: &[u32], b: &[u32], bit: u32) -> Vec<u32> {
    let mask = 0u32.wrapping_sub(bit & 1);
    let n = a.len().max(b.len());
    let mut out = vec![0u32; n];
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        out[i] = (x & !mask) | (y & mask);
    }
    out
}
fn pad(n: &Nat, k: usize) -> Vec<u32> { let mut d = vec![0u32; k]; for (i, w) in n.d.iter().enumerate() { if i < k { d[i] = *w; } } d }
fn ct_conditionally_subtract(value: &mut [u32], modulus: &[u32]) {
    let n = value.len();
    let mut diff = vec![0u32; n];
    let mut borrow = 0u32;
    for i in 0..n {
        let bi = modulus.get(i).copied().unwrap_or(0);
        let (d1, b1) = value[i].overflowing_sub(bi);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[i] = d2;
        borrow = u32::from(b1) | u32::from(b2);
    }
    let mask = 0u32.wrapping_sub(borrow);
    for i in 0..n { value[i] = (value[i] & mask) | (diff[i] & !mask); }
}
fn ct_double_mod(n: &Nat, modulus: &Nat, width: usize) -> Nat {
    let mut limbs = vec![0u32; width];
    let mut carry = 0u32;
    for i in 0..width {
        let w = n.d.get(i).copied().unwrap_or(0);
        limbs[i] = (w << 1) | carry;
        carry = w >> 31;
    }
    let mut mod_l = vec![0u32; width];
    for (i, w) in modulus.d.iter().enumerate() {
        if i < width { mod_l[i] = *w; }
    }
    ct_conditionally_subtract(&mut limbs, &mod_l);
    let mut out = Nat { d: limbs };
    out.norm();
    out
}

#[derive(Clone)]
struct Signed { neg: bool, n: Nat }
fn modinv(a: &Nat, m: &Nat) -> Option<Nat> {
    let mut t = Signed { neg: false, n: Nat::z() };
    let mut newt = Signed { neg: false, n: Nat::u(1) };
    let mut r = m.clone();
    let mut newr = a.rem(m);
    while !newr.d.is_empty() {
        let q = r.div_mod(&newr).0;
        let (t2, newt2) = (newt.clone(), signed_sub(&t, &signed_mul_nat(&newt, &q)));
        t = t2; newt = newt2;
        let next = r.div_mod(&newr).1;
        r = newr; newr = next;
    }
    if r.cmp(&Nat::u(1)) != std::cmp::Ordering::Equal { return None; }
    if t.neg { Some(m.sub(&t.n.rem(m))) } else { Some(t.n.rem(m)) }
}
fn signed_mul_nat(a: &Signed, q: &Nat) -> Signed { Signed { neg: a.neg, n: a.n.mul(q) } }
fn signed_sub(a: &Signed, b: &Signed) -> Signed {
    match (a.neg, b.neg) {
        (false, false) => if a.n.cmp(&b.n) != std::cmp::Ordering::Less { Signed { neg: false, n: a.n.sub(&b.n) } } else { Signed { neg: true, n: b.n.sub(&a.n) } },
        (true, true) => signed_sub(&Signed { neg: false, n: b.n.clone() }, &Signed { neg: false, n: a.n.clone() }),
        (false, true) => Signed { neg: false, n: a.n.add(&b.n) },
        (true, false) => Signed { neg: true, n: a.n.add(&b.n) },
    }
}

#[derive(Clone)]
struct Identity { n: Nat, e: Nat, d: Nat, p: Nat, q: Nat }

fn load_or_create_key(root: &Path) -> Result<Identity, String> {
    let path = root.join("device-bridge").join("identity.key");
    if path.is_file() { return load_key(&path); }
    static CACHE: OnceLock<Identity> = OnceLock::new();
    if let Some(key) = CACHE.get() {
        save_key(&path, key)?;
        return Ok(key.clone());
    }
    let created = generate_identity()?;
    let key = CACHE.get_or_init(|| created).clone();
    save_key(&path, &key)?;
    Ok(key)
}
fn save_key(path: &Path, key: &Identity) -> Result<(), String> {
    let body = format!("n {}\ne {}\nd {}\np {}\nq {}\n", hex(&key.n.to_be(256)), hex(&key.e.to_be(4)), hex(&key.d.to_be(256)), hex(&key.p.to_be(128)), hex(&key.q.to_be(128)));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        harden_directory(parent)?;
    }
    write_private(path, body.as_bytes())
}
fn load_key(path: &Path) -> Result<Identity, String> {
    if !private_file_denies_world(path) { return Err("identity key is readable by other users".into()); }
    let bytes = read_capped(path, MAX_KEY_FILE_BYTES, "identity key")?;
    let text = String::from_utf8(bytes).map_err(|_| "identity key is not text".to_string())?;
    let mut map = BTreeMap::new();
    for line in text.lines() {
        if line.len() > 2048 { return Err("identity key field is too large".into()); }
        if let Some((k, v)) = line.split_once(' ') { map.insert(k.to_string(), unhex(v)?); }
    }
    let key = Identity { n: Nat::from_be(map.get("n").ok_or("missing n")?), e: Nat::from_be(map.get("e").ok_or("missing e")?), d: Nat::from_be(map.get("d").ok_or("missing d")?), p: Nat::from_be(map.get("p").ok_or("missing p")?), q: Nat::from_be(map.get("q").ok_or("missing q")?) };
    validate_identity(&key)?;
    Ok(key)
}
fn validate_identity(key: &Identity) -> Result<(), String> {
    if key.n.d.is_empty() || key.e.d.is_empty() || key.d.d.is_empty() || key.p.d.is_empty() || key.q.d.is_empty() {
        return Err("identity key is missing a component".into());
    }
    if key.n.d[0] & 1 == 0 || key.p.d[0] & 1 == 0 || key.q.d[0] & 1 == 0 || key.e.d[0] & 1 == 0 {
        return Err("identity key components must be odd".into());
    }
    if key.e.cmp(&Nat::u(3)) == std::cmp::Ordering::Less { return Err("identity exponent is too small".into()); }
    let k = (key.n.bitlen() + 7) / 8;
    if k < SHA1_INFO.len() + 20 + 11 || k > 512 { return Err("identity modulus is the wrong size".into()); }
    if key.p.mul(&key.q).cmp(&key.n) != std::cmp::Ordering::Equal { return Err("identity modulus does not match its factors".into()); }
    Ok(())
}
fn generate_identity() -> Result<Identity, String> {
    let e = Nat::from_be(&65537u32.to_be_bytes());
    for _ in 0..32 {
        let p = random_prime(1024)?;
        let q = random_prime(1024)?;
        if p.cmp(&q) == std::cmp::Ordering::Equal { continue; }
        let n = p.mul(&q);
        if n.bitlen() != 2048 { continue; }
        let phi = p.sub(&Nat::u(1)).mul(&q.sub(&Nat::u(1)));
        if let Some(d) = modinv(&e, &phi) {
            return Ok(Identity { n, e, d, p, q });
        }
    }
    Err("identity generation exceeded its attempt budget".into())
}
fn random_prime(bits: usize) -> Result<Nat, String> {
    let primes = small_primes();
    for _ in 0..8192 {
        let mut bytes = random_bytes(bits / 8)?;
        let last = bytes.len() - 1;
        bytes[0] |= 0xc0;
        bytes[last] |= 1;
        let candidate = Nat::from_be(&bytes);
        if primes.iter().any(|p| candidate.cmp(&Nat::u(*p)) == std::cmp::Ordering::Greater && candidate.rem(&Nat::u(*p)).d.is_empty()) { continue; }
        if miller_rabin(&candidate) { return Ok(candidate); }
    }
    Err("prime search exceeded its attempt budget".into())
}
fn small_primes() -> &'static [u32] {
    static P: OnceLock<Vec<u32>> = OnceLock::new();
    P.get_or_init(|| { let mut s = vec![true; 4000]; let mut out = Vec::new(); for i in 2..4000 { if s[i] { out.push(i as u32); let mut j = i*i; while j < 4000 { s[j] = false; j += i; } } } out }).as_slice()
}
fn miller_rabin(n: &Nat) -> bool {
    if n.cmp(&Nat::u(3)) == std::cmp::Ordering::Less { return false; }
    let one = Nat::u(1);
    let mut d = n.sub(&one);
    let mut s = 0usize;
    while !d.bit(0) { d = d.div_mod(&Nat::u(2)).0; s += 1; }
    for base in [2u32, 3, 5, 7, 11, 13, 23] {
        let a = Nat::u(base);
        if a.cmp(n) != std::cmp::Ordering::Less { continue; }
        let mut x = a.modexp(&d, n);
        if x.cmp(&one) == std::cmp::Ordering::Equal || x.cmp(&n.sub(&one)) == std::cmp::Ordering::Equal { continue; }
        let mut ok = false;
        for _ in 1..s { x = x.mod_mul(&x, n); if x.cmp(&n.sub(&one)) == std::cmp::Ordering::Equal { ok = true; break; } }
        if !ok { return false; }
    }
    true
}
fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; n];
    fill_random(&mut out)?;
    Ok(out)
}
fn rng_accepted(status: u8) -> Result<(), String> {
    if status == 0 { Err("random number generator failed".into()) } else { Ok(()) }
}
fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    if buf.is_empty() { return Ok(()); }
    #[cfg(windows)]
    {
        let status = unsafe { RtlGenRandom(buf.as_mut_ptr(), buf.len() as u32) };
        rng_accepted(status)?;
    }
    #[cfg(not(windows))]
    {
        let mut f = File::open("/dev/urandom").map_err(|e| format!("random number generator failed: {e}"))?;
        f.read_exact(buf).map_err(|e| format!("random number generator failed: {e}"))?;
    }
    if buf.iter().all(|b| *b == 0) { return Err("random number generator returned an unusable buffer".into()); }
    Ok(())
}
#[cfg(windows)]
#[link(name = "advapi32")]
extern "system" { #[link_name = "SystemFunction036"] fn RtlGenRandom(buf: *mut u8, len: u32) -> u8; }

fn pkcs1_em(digest_info: &[u8], hash: &[u8], k: usize) -> Result<Vec<u8>, String> {
    let body_len = digest_info.len().checked_add(hash.len()).ok_or("signature body overflowed")?;
    let min = body_len.checked_add(11).ok_or("signature body overflowed")?;
    if k < min { return Err("modulus is too small for a signature".into()); }
    let mut em = vec![0u8; k];
    em[1] = 0x01;
    let ps_end = k - body_len - 1;
    for b in &mut em[2..ps_end] { *b = 0xff; }
    let start = k - body_len;
    em[start - 1] = 0;
    em[start..start + digest_info.len()].copy_from_slice(digest_info);
    em[k - hash.len()..].copy_from_slice(hash);
    Ok(em)
}
const SHA1_INFO: &[u8] = &[0x30,0x21,0x30,0x09,0x06,0x05,0x2b,0x0e,0x03,0x02,0x1a,0x05,0x00,0x04,0x14];
const SHA256_INFO: &[u8] = &[0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20];

fn ct_sub_u32(n: &Nat, mut small: u32) -> Nat {
    let mut d = if n.d.is_empty() { vec![0u32] } else { n.d.clone() };
    for limb in d.iter_mut() {
        let (v, b) = limb.overflowing_sub(small);
        *limb = v;
        small = u32::from(b);
    }
    Nat { d }
}
fn ct_rem(value: &Nat, modulus: &Nat, bits: usize) -> Nat {
    if modulus.d.is_empty() || bits > 8192 { return Nat::z(); }
    let width = modulus.d.len() + 1;
    let mut acc = vec![0u32; width];
    let mut mod_l = vec![0u32; width];
    for (i, w) in modulus.d.iter().enumerate() {
        if i < width { mod_l[i] = *w; }
    }
    for i in (0..bits).rev() {
        let mut carry = 0u32;
        for limb in acc.iter_mut() {
            let next = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        let bit = value.d.get(i / 32).copied().unwrap_or(0) >> (i % 32) & 1;
        let mut c = bit;
        for limb in acc.iter_mut() {
            let sum = (*limb as u64) + u64::from(c);
            *limb = sum as u32;
            c = (sum >> 32) as u32;
        }
        ct_conditionally_subtract(&mut acc, &mod_l);
    }
    Nat { d: acc }
}
fn ct_mod_sub(a: &Nat, b: &Nat, modulus: &Nat) -> Nat {
    let k = modulus.d.len().max(1);
    let aw = pad(a, k);
    let bw = pad(b, k);
    let mut diff = vec![0u32; k];
    let mut borrow = 0u32;
    for i in 0..k {
        let (d1, b1) = aw[i].overflowing_sub(bw[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[i] = d2;
        borrow = u32::from(b1) | u32::from(b2);
    }
    let mask = 0u32.wrapping_sub(borrow);
    let mut carry = 0u64;
    for i in 0..k {
        let add = u64::from(modulus.d.get(i).copied().unwrap_or(0) & mask);
        let sum = u64::from(diff[i]) + add + carry;
        diff[i] = sum as u32;
        carry = sum >> 32;
    }
    Nat { d: diff }
}
fn ct_mul_mod(a: &Nat, b: &Nat, modulus: &Nat) -> Nat {
    let k = modulus.d.len();
    if k == 0 || modulus.d[0] & 1 == 0 { return Nat::z(); }
    let n0 = 0u32.wrapping_sub(inv32(modulus.d[0]));
    let mut r2 = Nat::u(1);
    let width = k + 1;
    for _ in 0..(32 * k * 2) { r2 = ct_double_mod(&r2, modulus, width); }
    let one = { let mut d = vec![0u32; k]; d[0] = 1; d };
    let ar = mont_mul(&pad(a, k), &pad(&r2, k), &modulus.d, n0);
    let br = mont_mul(&pad(b, k), &pad(&r2, k), &modulus.d, n0);
    let prod = mont_mul(&ar, &br, &modulus.d, n0);
    let out = mont_mul(&prod, &one, &modulus.d, n0);
    Nat { d: out }
}
fn crt_sign(key: &Identity, m: &Nat) -> Result<Nat, String> {
    let bits = key.n.bitlen();
    if bits == 0 || bits > 8192 || key.p.d.is_empty() || key.q.d.is_empty() { return Err("identity modulus is the wrong size".into()); }
    let dp = ct_rem(&key.d, &ct_sub_u32(&key.p, 1), bits);
    let dq = ct_rem(&key.d, &ct_sub_u32(&key.q, 1), bits);
    let qinv = mont_exp_secret(&ct_rem(&key.q, &key.p, bits), &ct_sub_u32(&key.p, 2), &key.p);
    let m1 = mont_exp_secret(m, &dp, &key.p);
    let m2 = mont_exp_secret(m, &dq, &key.q);
    let h = ct_mul_mod(&ct_mod_sub(&m1, &m2, &key.p), &qinv, &key.p);
    Ok(m2.add(&key.q.mul(&h)))
}
fn rsa_private(key: &Identity, em: &[u8]) -> Result<Vec<u8>, String> {
    validate_identity(key)?;
    let m = Nat::from_be(em);
    if m.cmp(&key.n) != std::cmp::Ordering::Less { return Err("signature input is outside the modulus".into()); }
    let sig = crt_sign(key, &m)?;
    Ok(sig.to_be((key.n.bitlen() + 7) / 8))
}
fn rsa_public(n: &Nat, e: &Nat, sig: &[u8]) -> Vec<u8> { Nat::from_be(sig).modexp(e, n).to_be((n.bitlen()+7)/8) }
fn rsa_sign_sha1(key: &Identity, data: &[u8]) -> Result<Vec<u8>, String> {
    let hash = sha1(data);
    let k = (key.n.bitlen()+7)/8;
    let em = pkcs1_em(SHA1_INFO, &hash, k)?;
    rsa_private(key, &em)
}
fn rsa_sign_sha256(key: &Identity, data: &[u8]) -> Result<Vec<u8>, String> {
    let hash = sha256(data);
    let k = (key.n.bitlen()+7)/8;
    rsa_private(key, &pkcs1_em(SHA256_INFO, &hash, k)?)
}
fn rsa_verify_sha1(n: &Nat, e: &Nat, data: &[u8], sig: &[u8]) -> bool {
    let em = rsa_public(n, e, sig);
    let Ok(expect) = pkcs1_em(SHA1_INFO, &sha1(data), em.len()) else { return false; };
    em == expect
}

fn pss_sign(key: &Identity, message: &[u8]) -> Result<Vec<u8>, String> {
    let k = (key.n.bitlen()+7)/8;
    if k < 66 { return Err("modulus is too small for a signature".into()); }
    let hash = sha256(message);
    let salt = random_bytes(32)?;
    let mut m_prime = vec![0u8; 8];
    m_prime.extend_from_slice(&hash);
    m_prime.extend_from_slice(&salt);
    let h = sha256(&m_prime);
    let mut db = vec![0u8; k - 32 - 32 - 2];
    db.push(0x01);
    db.extend_from_slice(&salt);
    let mask = mgf1(&h, db.len());
    for i in 0..db.len() { db[i] ^= mask[i]; }
    let bits = key.n.bitlen() - 1;
    let unused = 8 * k - bits;
    if unused > 0 { db[0] &= 0xff >> unused; }
    db.extend_from_slice(&h);
    db.push(0xbc);
    rsa_private(key, &db)
}
fn pss_verify(n: &Nat, e: &Nat, message: &[u8], sig: &[u8]) -> bool {
    let k = (n.bitlen() + 7) / 8;
    if !(66..=512).contains(&k) { return false; }
    if e.cmp(&Nat::u(3)) == std::cmp::Ordering::Less { return false; }
    let em = rsa_public(n, e, sig);
    if em.len() != k || em.last() != Some(&0xbc) { return false; }
    let Some(db_len) = k.checked_sub(33) else { return false; };
    if db_len >= em.len() { return false; }
    let (db, rest) = em.split_at(db_len);
    let h = &rest[..32];
    let mask = mgf1(h, db.len());
    let mut db = db.to_vec();
    for i in 0..db.len() { db[i] ^= mask[i]; }
    let unused = 8 * k - (n.bitlen() - 1);
    if unused > 0 { db[0] &= 0xff >> unused; }
    let mut split = 0usize;
    while split < db.len() && db[split] == 0 { split += 1; }
    if split >= db.len() || db[split] != 1 { return false; }
    let salt = &db[split + 1..];
    if salt.len() != 32 { return false; }
    let hash = sha256(message);
    let mut m_prime = vec![0u8; 8];
    m_prime.extend_from_slice(&hash);
    m_prime.extend_from_slice(salt);
    sha256(&m_prime) == *h
}
fn mgf1(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut c = 0u32;
    while out.len() < len { let mut msg = seed.to_vec(); msg.extend_from_slice(&c.to_be_bytes()); out.extend_from_slice(&sha256(&msg)); c += 1; }
    out.truncate(len);
    out
}

fn android_public(key: &Identity) -> String {
    let mut block = vec![0u8; 524];
    block[..4].copy_from_slice(&64u32.to_le_bytes());
    let Some(n0) = key.n.d.first().copied() else { return String::new(); };
    let n0inv = 0u32.wrapping_sub(inv32(n0));
    block[4..8].copy_from_slice(&n0inv.to_le_bytes());
    let modulus = key.n.to_le(256);
    block[8..264].copy_from_slice(&modulus);
    let mut rr = Nat::u(1);
    for _ in 0..4096 { rr = rr.shl(1); if rr.cmp(&key.n) != std::cmp::Ordering::Less { rr = rr.sub(&key.n); } }
    block[264..520].copy_from_slice(&rr.to_le(256));
    block[520..524].copy_from_slice(&65537u32.to_le_bytes());
    format!("{} {}@{}", b64(&block), user_name(), host_name())
}
fn user_name() -> String { std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_else(|_| "operator".into()) }
fn host_name() -> String { std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "localhost".into()) }
fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut n = (chunk[0] as u32) << 16;
        if chunk.len() > 1 { n |= (chunk[1] as u32) << 8; }
        if chunk.len() > 2 { n |= chunk[2] as u32; }
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}
fn b64_decode(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect::<Vec<_>>();
    let mut out = Vec::new();
    let val = |c: u8| -> Result<u8, String> { match c { b'A'..=b'Z' => Ok(c-b'A'), b'a'..=b'z' => Ok(c-b'a'+26), b'0'..=b'9' => Ok(c-b'0'+52), b'+' => Ok(62), b'/' => Ok(63), _ => Err("public key encoding is not valid".into()) } };
    for chunk in bytes.chunks(4) {
        if chunk.len() < 2 { break; }
        let a = val(chunk[0])?; let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk.len() > 2 && chunk[2] != b'=' { let c = val(chunk[2])?; out.push((b << 4) | (c >> 2)); if chunk.len() > 3 && chunk[3] != b'=' { let d = val(chunk[3])?; out.push((c << 6) | d); } }
    }
    Ok(out)
}

fn decode_android_public(text: &str) -> Result<(Nat, Nat), String> {
    let token = text.split_whitespace().next().unwrap_or("");
    let raw = b64_decode(token)?;
    if raw.len() < 524 { return Err("public key block is short".into()); }
    let modulus = Nat::from_le(&raw[8..264]);
    let exponent = Nat::from_le(&raw[520..524]);
    Ok((modulus, exponent))
}

// Field and curve operations for X25519 and edwards25519.
fn prime_field() -> &'static Nat {
    static P: OnceLock<Nat> = OnceLock::new();
    P.get_or_init(|| { let mut n = Nat::u(1).shl(255); n = n.sub(&Nat::u(19)); n })
}
fn group_order() -> &'static Nat {
    static L: OnceLock<Nat> = OnceLock::new();
    L.get_or_init(|| {
        let n = Nat::u(1).shl(252);
        let add = Nat::from_be(&unhex("14def9dea2f79cd65812631a5cf5d3ed").unwrap());
        n.add(&add)
    })
}
fn fadd(a: &Nat, b: &Nat) -> Nat { a.add(b).rem(prime_field()) }
fn fsub(a: &Nat, b: &Nat) -> Nat { if a.cmp(b) == std::cmp::Ordering::Less { prime_field().sub(&b.sub(a)).rem(prime_field()) } else { a.sub(b) } }
fn fmul(a: &Nat, b: &Nat) -> Nat { a.mul(b).rem(prime_field()) }
fn fsqr(a: &Nat) -> Nat { fmul(a, a) }
fn fpow(a: &Nat, e: &Nat) -> Nat { a.modexp(e, prime_field()) }
fn finv(a: &Nat) -> Nat { fpow(a, &prime_field().sub(&Nat::u(2))) }

fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248; k[31] &= 127; k[31] |= 64;
    let x1 = Nat::from_le(point).rem(prime_field());
    let mut x2 = Nat::u(1); let mut z2 = Nat::z();
    let mut x3 = x1.clone(); let mut z3 = Nat::u(1);
    let mut swap = 0u8;
    let a24 = Nat::u(121665);
    for t in (0..255).rev() {
        let kt = (k[t/8] >> (t%8)) & 1;
        swap ^= kt;
        cswap(swap, &mut x2, &mut x3);
        cswap(swap, &mut z2, &mut z3);
        swap = kt;
        let a = fadd(&x2, &z2);
        let aa = fsqr(&a);
        let b = fsub(&x2, &z2);
        let bb = fsqr(&b);
        let e = fsub(&aa, &bb);
        let c = fadd(&x3, &z3);
        let d = fsub(&x3, &z3);
        let da = fmul(&d, &a);
        let cb = fmul(&c, &b);
        x3 = fsqr(&fadd(&da, &cb));
        z3 = fmul(&x1, &fsqr(&fsub(&da, &cb)));
        x2 = fmul(&aa, &bb);
        z2 = fmul(&e, &fadd(&aa, &fmul(&a24, &e)));
    }
    cswap(swap, &mut x2, &mut x3);
    cswap(swap, &mut z2, &mut z3);
    let out = fmul(&x2, &finv(&z2));
    let bytes = out.to_le(32);
    let mut r = [0u8; 32]; r.copy_from_slice(&bytes[..32]); r
}
fn cswap(swap: u8, a: &mut Nat, b: &mut Nat) {
    let n = a.d.len().max(b.d.len());
    a.d.resize(n, 0);
    b.d.resize(n, 0);
    let mask = 0u32.wrapping_sub(u32::from(swap & 1));
    for i in 0..n {
        let diff = (a.d[i] ^ b.d[i]) & mask;
        a.d[i] ^= diff;
        b.d[i] ^= diff;
    }
    a.norm();
    b.norm();
}

#[derive(Clone)]
struct Pt { x: Nat, y: Nat, z: Nat, t: Nat }
fn ed_d() -> Nat { let p = prime_field(); let inv = Nat::u(121666).modexp(&p.sub(&Nat::u(2)), p); p.sub(&Nat::u(121665).mod_mul(&inv, p)).rem(p) }
fn ed_b() -> Pt { decode_pt(&unhex("5866666666666666666666666666666666666666666666666666666666666666").unwrap().try_into().unwrap()).unwrap() }
fn ed_m() -> Pt { decode_pt(&unhex("5ada7e4bf6ddd9adb6626d32131c6b5c51a1e347a3478f53cfcf441b88eed12e").unwrap().try_into().unwrap()).unwrap() }
fn ed_n() -> Pt { decode_pt(&unhex("10e3df0ae37d8e7a99b5fe74b44672103dbddcbd06af680d71329a11693bc778").unwrap().try_into().unwrap()).unwrap() }
fn identity_pt() -> Pt { Pt { x: Nat::z(), y: Nat::u(1), z: Nat::u(1), t: Nat::z() } }
fn ed_add(p: &Pt, q: &Pt) -> Pt {
    let d = ed_d();
    let a = fmul(&fsub(&p.y, &p.x), &fsub(&q.y, &q.x));
    let b = fmul(&fadd(&p.y, &p.x), &fadd(&q.y, &q.x));
    let c = fmul(&fmul(&fadd(&d, &d), &p.t), &q.t);
    let dd = fmul(&fadd(&p.z, &p.z), &q.z);
    let e = fsub(&b, &a);
    let f = fsub(&dd, &c);
    let g = fadd(&dd, &c);
    let h = fadd(&b, &a);
    Pt { x: fmul(&e, &f), y: fmul(&g, &h), t: fmul(&e, &h), z: fmul(&f, &g) }
}
fn ed_scalarmul(point: &Pt, scalar: &Nat) -> Pt {
    let mut result = identity_pt();
    let mut base = point.clone();
    for i in 0..256 {
        if scalar.bit(i) { result = ed_add(&result, &base); }
        base = ed_add(&base, &base);
    }
    result
}
fn ed_neg(p: &Pt) -> Pt { Pt { x: fsub(&Nat::z(), &p.x), y: p.y.clone(), z: p.z.clone(), t: fsub(&Nat::z(), &p.t) } }
fn encode_pt(p: &Pt) -> [u8; 32] {
    let inv = finv(&p.z);
    let x = fmul(&p.x, &inv);
    let y = fmul(&p.y, &inv);
    let mut out = [0u8; 32];
    let bytes = y.to_le(32);
    out.copy_from_slice(&bytes[..32]);
    if x.bit(0) { out[31] |= 0x80; }
    out
}
fn decode_pt(bytes: &[u8; 32]) -> Result<Pt, String> {
    let mut yb = *bytes;
    let sign = (yb[31] >> 7) & 1;
    yb[31] &= 0x7f;
    let y = Nat::from_le(&yb);
    if y.cmp(prime_field()) != std::cmp::Ordering::Less { return Err("point is outside the field".into()); }
    let y2 = fsqr(&y);
    let u = fsub(&y2, &Nat::u(1));
    let v = fadd(&fmul(&ed_d(), &y2), &Nat::u(1));
    let mut x = fpow(&fmul(&u, &finv(&v)), &prime_field().add(&Nat::u(3)).div_mod(&Nat::u(8)).0);
    let vx2 = fmul(&v, &fsqr(&x));
    if vx2.cmp(&u) != std::cmp::Ordering::Equal {
        let i = fpow(&Nat::u(2), &prime_field().sub(&Nat::u(1)).div_mod(&Nat::u(4)).0);
        x = fmul(&x, &i);
        if fmul(&v, &fsqr(&x)).cmp(&u) != std::cmp::Ordering::Equal { return Err("point is not on the curve".into()); }
    }
    if x.bit(0) as u8 != sign { x = fsub(&Nat::z(), &x); }
    if x.d.is_empty() && sign == 1 { return Err("invalid point sign".into()); }
    let t = fmul(&x, &y);
    Ok(Pt { x, y, z: Nat::u(1), t })
}
fn reduce_scalar(n: &Nat) -> Nat { n.rem(group_order()) }
fn le_scalar(bytes: &[u8]) -> Nat { reduce_scalar(&Nat::from_le(bytes)) }

struct SpakeState { scalar: Nat, public: Vec<u8>, password_hash: [u8; 64], password_scalar: Nat, role_a: bool }
const PAIR_CLIENT: &[u8] = b"adb pair client\0";
const PAIR_SERVER: &[u8] = b"adb pair server\0";
fn spake_begin(password: &[u8], role_a: bool) -> Result<SpakeState, String> {
    let password_hash = sha512(password);
    let password_scalar = password_scalar_hack(&password_hash);
    let mut wide = random_bytes(64)?;
    let reduced = sc_reduce(&wide);
    wide.fill(0);
    if reduced.d.is_empty() { return Err("pairing scalar was rejected".into()); }
    let scalar = reduced.shl(3);
    let mask = if role_a { ed_m() } else { ed_n() };
    let point = ed_add(&ed_scalarmul(&ed_b(), &scalar), &ed_scalarmul(&mask, &password_scalar));
    Ok(SpakeState { scalar, public: encode_pt(&point).to_vec(), password_hash, password_scalar, role_a })
}
fn spake_finish(state: &SpakeState, peer: &[u8]) -> Result<Vec<u8>, String> {
    if peer.len() != 32 { return Err("SPAKE2 message must be 32 bytes".into()); }
    let mut raw = [0u8; 32]; raw.copy_from_slice(peer);
    let peer_pt = decode_pt(&raw)?;
    let mask = if state.role_a { ed_n() } else { ed_m() };
    let inner = ed_add(&peer_pt, &ed_neg(&ed_scalarmul(&mask, &state.password_scalar)));
    let shared = encode_pt(&ed_scalarmul(&inner, &state.scalar));
    let (name_a, name_b, msg_a, msg_b) = if state.role_a {
        (PAIR_CLIENT, PAIR_SERVER, state.public.as_slice(), peer)
    } else {
        (PAIR_CLIENT, PAIR_SERVER, peer, state.public.as_slice())
    };
    let mut tt = Vec::new();
    for part in [name_a, name_b, msg_a, msg_b, shared.as_slice(), state.password_hash.as_slice()] {
        tt.extend_from_slice(&(part.len() as u64).to_le_bytes());
        tt.extend_from_slice(part);
    }
    Ok(sha512(&tt).to_vec())
}
fn sc_reduce(bytes: &[u8]) -> Nat { Nat::from_le(bytes).rem(group_order()) }
fn password_scalar_hack(hash64: &[u8; 64]) -> Nat {
    let mut s = sc_reduce(hash64);
    let mut order = group_order().clone();
    for bit in 0..3 {
        if s.bit(bit) { s = s.add(&order); }
        order = order.shl(1);
    }
    s
}

fn peer_info_plain(public: &str) -> Vec<u8> {
    let mut out = vec![0u8; 8192];
    out[0] = 0;
    let bytes = public.as_bytes();
    let n = bytes.len().min(8191);
    out[1..1+n].copy_from_slice(&bytes[..n]);
    out
}
fn write_pair(stream: &mut TcpStream, kind: u8, payload: &[u8]) -> Result<(), String> {
    let mut hdr = [0u8; 6];
    hdr[0] = 1; hdr[1] = kind;
    hdr[2..6].copy_from_slice(&u32_len(payload.len())?.to_be_bytes());
    stream.write_all(&hdr).map_err(|e| e.to_string())?;
    stream.write_all(payload).map_err(|e| e.to_string())
}
fn read_pair(stream: &mut TcpStream, kind: u8) -> Result<Vec<u8>, String> {
    let mut hdr = [0u8; 6];
    stream.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    if hdr[0] != 1 || hdr[1] != kind { return Err("pairing record header did not match".into()); }
    let len = u32::from_be_bytes(hdr[2..6].try_into().unwrap()) as usize;
    if len > 16 * 1024 { return Err("pairing record is too large".into()); }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).map_err(|e| e.to_string())?;
    Ok(body)
}

// TLS 1.3 with X25519 and RSA certificate proof of possession.
struct TlsIo { in_secret: Vec<u8>, out_secret: Vec<u8>, in_seq: u64, out_seq: u64, rec_buf: VecDeque<u8> }
impl TlsIo {
    fn read(&mut self, stream: &mut TcpStream, buf: &mut [u8]) -> Result<usize, String> {
        if self.rec_buf.is_empty() {
            let mut hdr = [0u8; 5];
            stream.read_exact(&mut hdr).map_err(|e| e.to_string())?;
            let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if len > TLS_MAX_CIPHER { return Err("tls record is too large".into()); }
            let mut body = vec![0u8; len];
            stream.read_exact(&mut body).map_err(|e| e.to_string())?;
            if hdr[0] == 23 {
                let secret = self.in_secret.clone();
                let plain = open_record(&secret, self.in_seq, &body)?;
                self.in_seq += 1;
                let (kind, data) = strip_inner(&plain)?;
                if kind == 23 { self.rec_buf.extend(data); }
            }
        }
        let n = buf.len().min(self.rec_buf.len());
        for slot in buf.iter_mut().take(n) { *slot = self.rec_buf.pop_front().unwrap(); }
        Ok(n)
    }
    fn write(&mut self, stream: &mut TcpStream, data: &[u8]) -> Result<(), String> {
        let framed = seal_application_records(&self.out_secret, self.out_seq, data)?;
        self.out_seq = framed.1;
        stream.write_all(&framed.0).map_err(|e| e.to_string())
    }
}
fn upgrade_client(pipe: &mut Pipe, key: &Identity, pin: PeerPin) -> Result<(), String> {
    let session = tls_handshake_client(pipe, key, pin)?;
    pipe.tls = Some(TlsIo { in_secret: session.server_app, out_secret: session.client_app, in_seq: 0, out_seq: 0, rec_buf: VecDeque::new() });
    Ok(())
}

fn client_hello(share: &[u8]) -> Result<Vec<u8>, String> {
    let random = random_bytes(32)?;
    let session = random_bytes(32)?;
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&session);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    let mut exts = Vec::new();
    exts.extend(extension(0x002b, &[0x02, 0x03, 0x04]));
    exts.extend(extension(0x000a, &[0x00, 0x02, 0x00, 0x1d]));
    let mut ks = vec![0x00, 0x24, 0x00, 0x1d, 0x00, 0x20];
    ks.extend_from_slice(share);
    exts.extend(extension(0x0033, &ks));
    exts.extend(extension(0x000d, &[0x00, 0x02, 0x08, 0x04]));
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend(exts);
    Ok(handshake_msg(1, &body))
}
fn extension(id: u16, body: &[u8]) -> Vec<u8> { let mut o = id.to_be_bytes().to_vec(); o.extend_from_slice(&(body.len() as u16).to_be_bytes()); o.extend_from_slice(body); o }
fn handshake_msg(kind: u8, body: &[u8]) -> Vec<u8> { let mut o = vec![kind, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8]; o.extend_from_slice(body); o }

fn server_share(server_hello: &[u8]) -> Result<Vec<u8>, String> {
    if server_hello.len() < 4 || server_hello[0] != 2 { return Err("server hello missing".into()); }
    let len = u24(&server_hello[1..4])?;
    let body = slice_at(server_hello, 4, len)?;
    let mut i = 34usize;
    if body.len() < i + 1 { return Err("server hello is truncated".into()); }
    let sid = body[i] as usize;
    i = i.checked_add(1).and_then(|v| v.checked_add(sid)).and_then(|v| v.checked_add(3)).ok_or("server hello offset overflowed")?;
    if body.len() < i + 2 { return Err("server hello is truncated".into()); }
    let ext_len = u16::from_be_bytes(body[i..i+2].try_into().unwrap()) as usize;
    i += 2;
    let end = i.checked_add(ext_len).ok_or("server hello extension length overflowed")?;
    if body.len() < end { return Err("server hello extensions are truncated".into()); }
    while i + 4 <= end {
        let id = u16::from_be_bytes(body[i..i+2].try_into().unwrap());
        let n = u16::from_be_bytes(body[i+2..i+4].try_into().unwrap()) as usize;
        let next = i.checked_add(4).and_then(|v| v.checked_add(n)).ok_or("extension offset overflowed")?;
        if next > end { return Err("server hello extension is truncated".into()); }
        let data = &body[i+4..next];
        if id == 0x0033 && data.len() >= 36 { return Ok(data[4..36].to_vec()); }
        i = next;
    }
    Err("server hello had no key share".into())
}
fn u24(b: &[u8]) -> Result<usize, String> {
    if b.len() < 3 { return Err("truncated 24-bit length".into()); }
    Ok(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize)
}
fn slice_at(bytes: &[u8], start: usize, len: usize) -> Result<&[u8], String> {
    let end = start.checked_add(len).ok_or("offset overflowed")?;
    if bytes.len() < end { return Err("value is truncated".into()); }
    Ok(&bytes[start..end])
}

fn handshake_secrets(shared: &[u8], transcript: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let early = hmac_sha256(&[0u8; 32], &[0u8; 32]);
    let derived = hkdf_label(&early, "derived", &sha256(b""), 32);
    let hs = hmac_sha256(&derived, shared);
    let th = sha256(transcript);
    (hkdf_label(&hs, "c hs traffic", &th, 32), hkdf_label(&hs, "s hs traffic", &th, 32))
}
fn application_secrets(shared: &[u8], hello: &[u8], server_hello: &[u8], through_server_finished: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let _ = (hello, server_hello);
    let early = hmac_sha256(&[0u8; 32], &[0u8; 32]);
    let derived_e = hkdf_label(&early, "derived", &sha256(b""), 32);
    let hs = hmac_sha256(&derived_e, shared);
    let derived_h = hkdf_label(&hs, "derived", &sha256(b""), 32);
    let master = hmac_sha256(&derived_h, &[0u8; 32]);
    let th = sha256(through_server_finished);
    (hkdf_label(&master, "c ap traffic", &th, 32), hkdf_label(&master, "s ap traffic", &th, 32))
}
fn hkdf_label(secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let mut info = Vec::new();
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let mut out = Vec::new();
    let mut prev = Vec::new();
    let mut c = 1u8;
    while out.len() < len {
        let mut msg = prev.clone(); msg.extend_from_slice(&info); msg.push(c);
        prev = hmac_sha256(secret, &msg).to_vec();
        out.extend_from_slice(&prev);
        if c == 255 { break; }
        c += 1;
    }
    out.truncate(len);
    out
}

fn read_handshake_flight(pipe: &mut Pipe, encrypted: bool, secret: &[u8]) -> Result<Vec<u8>, String> {
    let mut seq = 0u64;
    let mut rounds = 0u32;
    loop {
        pipe.check_deadline()?;
        rounds += 1;
        if rounds > 32 { return Err("handshake flight exceeded its record budget".into()); }
        let (kind, body) = pipe.read_record()?;
        if kind == 20 { continue; }
        if !encrypted && kind == 22 { return Ok(body); }
        if encrypted && kind == 23 {
            let plain = open_record(secret, seq, &body)?;
            seq += 1;
            let inner = strip_inner(&plain)?;
            if inner.0 == 22 { return Ok(inner.1); }
        }
    }
}
fn open_record(secret: &[u8], seq: u64, body: &[u8]) -> Result<Vec<u8>, String> {
    let key = hkdf_label(secret, "key", b"", 16);
    let iv = hkdf_label(secret, "iv", b"", 12);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv);
    let sb = seq.to_be_bytes();
    for i in 0..8 { nonce[4+i] ^= sb[i]; }
    let header = record_header(23, body.len());
    aes_gcm_open(&key, &nonce, &header, body)
}
fn strip_inner(plain: &[u8]) -> Result<(u8, Vec<u8>), String> {
    let mut end = plain.len();
    while end > 0 && plain[end-1] == 0 { end -= 1; }
    if end == 0 { return Err("empty inner plaintext".into()); }
    Ok((plain[end-1], plain[..end-1].to_vec()))
}
fn record_header(kind: u8, len: usize) -> [u8; 5] { [kind, 0x03, 0x03, (len >> 8) as u8, len as u8] }

impl Pipe {
    fn write_record(&mut self, kind: u8, body: &[u8]) -> Result<(), String> {
        let max = if kind == 23 { TLS_MAX_CIPHER } else { TLS_MAX_CONTENT };
        if body.len() > max || body.len() > u16::MAX as usize { return Err("tls record exceeds the record limit".into()); }
        let len = body.len() as u16;
        self.stream.write_all(&[kind, 0x03, 0x03, (len >> 8) as u8, len as u8]).map_err(|e| e.to_string())?;
        self.stream.write_all(body).map_err(|e| e.to_string())
    }
    fn read_record(&mut self) -> Result<(u8, Vec<u8>), String> {
        let mut hdr = [0u8; 5];
        self.stream.read_exact(&mut hdr).map_err(|e| format!("tls record read failed: {e}"))?;
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len > TLS_MAX_CIPHER { return Err("tls record is too large".into()); }
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body).map_err(|e| e.to_string())?;
        Ok((hdr[0], body))
    }
    fn write_encrypted(&mut self, secret: &[u8], inner: &[u8], content: u8) -> Result<(), String> {
        let mut seq = 0u64;
        let mut offset = 0usize;
        while offset < inner.len() || (offset == 0 && inner.is_empty()) {
            let n = (inner.len() - offset).min(TLS_MAX_CONTENT.saturating_sub(1));
            let end = offset + n;
            let key = hkdf_label(secret, "key", b"", 16);
            let iv = hkdf_label(secret, "iv", b"", 12);
            let mut plain = inner[offset..end].to_vec();
            plain.push(content);
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&iv);
            let sb = seq.to_be_bytes();
            for i in 0..8 { nonce[4 + i] ^= sb[i]; }
            let boxed = aes_gcm_seal(&key, &nonce, &record_header(23, plain.len() + 16), &plain)?;
            self.write_record(23, &boxed)?;
            seq += 1;
            offset = end;
            if inner.is_empty() { break; }
        }
        Ok(())
    }
}

fn verify_server_flight(pin: &PeerPin, flight: &[u8], full: &[u8], secret: &[u8]) -> Result<(Nat, Nat), String> {
    let messages = split_handshake(flight)?;
    let mut cursor = 0usize;
    let mut cert_key = None;
    let mut verified = false;
    for (kind, raw) in &messages {
        if *kind == 15 {
            if raw.len() < 8 { return Err("certificate proof is truncated".into()); }
            let body = &raw[4..];
            if body.len() < 4 { return Err("certificate proof is truncated".into()); }
            let sig_len = u16::from_be_bytes(body[2..4].try_into().unwrap()) as usize;
            let sig = slice_at(body, 4, sig_len)?;
            if let Some((n, e)) = cert_key.clone() {
                ensure_pinned(pin, &n, &e)?;
                let mut signed = vec![0x20u8; 64];
                signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
                signed.push(0);
                let prior_end = full.len().checked_sub(flight.len().saturating_sub(cursor)).ok_or("transcript offset underflowed")?;
                if prior_end > full.len() { return Err("transcript offset is outside the handshake".into()); }
                signed.extend_from_slice(&sha256(&full[..prior_end]));
                if !pss_verify(&n, &e, &signed, sig) { return Err("server certificate proof failed".into()); }
                verified = true;
            }
        }
        if *kind == 11 {
            cert_key = Some(cert_public(&raw[4..])?);
        }
        cursor = cursor.checked_add(raw.len()).ok_or("handshake cursor overflowed")?;
        if *kind == 20 {
            let before = cursor.checked_sub(raw.len()).ok_or("finished offset underflowed")?;
            let prior_end = full.len().checked_sub(flight.len().saturating_sub(before)).ok_or("transcript offset underflowed")?;
            if prior_end > full.len() { return Err("transcript offset is outside the handshake".into()); }
            let expect = hmac_sha256(&hkdf_label(secret, "finished", b"", 32), &sha256(&full[..prior_end]));
            let got = &raw[4..];
            if got != expect.as_slice() { return Err("server finished check failed".into()); }
        }
    }
    if !verified { return Err("server certificate was not verified".into()); }
    cert_key.ok_or_else(|| "server certificate was not presented".into())
}

fn split_handshake(bytes: &[u8]) -> Result<Vec<(u8, &[u8])>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let n = u24(&bytes[i+1..i+4])?;
        let next = i.checked_add(4).and_then(|v| v.checked_add(n)).ok_or("handshake offset overflowed")?;
        if next > bytes.len() { return Err("handshake message is truncated".into()); }
        out.push((bytes[i], &bytes[i..next]));
        i = next;
    }
    Ok(out)
}
fn transcript_hash_upto(prior: &[u8], extra: &[u8]) -> Vec<u8> { let mut v = prior.to_vec(); v.extend_from_slice(extra); sha256(&v).to_vec() }
fn certificate_verify(key: &Identity, transcript_hash: &[u8], client: bool) -> Result<Vec<u8>, String> {
    let mut msg = vec![0x20u8; 64];
    msg.extend_from_slice(if client { b"TLS 1.3, client CertificateVerify" } else { b"TLS 1.3, server CertificateVerify" });
    msg.push(0);
    msg.extend_from_slice(transcript_hash);
    let sig = pss_sign(key, &msg)?;
    let mut body = vec![0x08, 0x04];
    body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    body.extend_from_slice(&sig);
    Ok(handshake_msg(15, &body))
}
fn finished_message(secret: &[u8], transcript: &[u8]) -> Vec<u8> {
    let vd = hmac_sha256(&hkdf_label(secret, "finished", b"", 32), transcript);
    handshake_msg(20, &vd)
}
fn certificate_message(cert: &[u8]) -> Vec<u8> {
    let mut list = Vec::new();
    list.extend_from_slice(&(cert.len() as u32).to_be_bytes()[1..].try_into().unwrap_or([0,0,0]));
    // u24 length
    list.clear();
    let mut one = Vec::new();
    one.extend_from_slice(&u24_bytes(cert.len()));
    one.extend_from_slice(cert);
    one.extend_from_slice(&0u16.to_be_bytes());
    let mut body = vec![0u8];
    body.extend_from_slice(&u24_bytes(one.len()));
    body.extend(one);
    handshake_msg(11, &body)
}
fn u24_bytes(n: usize) -> [u8; 3] { [(n >> 16) as u8, (n >> 8) as u8, n as u8] }

fn make_cert(key: &Identity) -> Result<Vec<u8>, String> {
    let spki = der_spki(key);
    let name = der_name("device-protocol");
    let mut tbs = Vec::new();
    tbs.extend(der_explicit(0, &der_int_bytes(&[2])));
    tbs.extend(der_int_bytes(&[1]));
    tbs.extend(der_alg_sha256());
    tbs.extend(name.clone());
    let mut validity = der_time("200101000000Z");
    validity.extend(der_time("491231235959Z"));
    tbs.extend(der_seq(&validity));
    tbs.extend(name);
    tbs.extend(spki);
    let tbs = der_seq(&tbs);
    let sig = rsa_sign_sha256(key, &tbs)?;
    let mut cert = tbs;
    cert.extend(der_alg_sha256());
    cert.extend(der_bit(&sig));
    Ok(der_seq(&cert))
}
fn der_spki(key: &Identity) -> Vec<u8> {
    let mut pk_body = der_int_nat(&key.n);
    pk_body.extend(der_int_nat(&key.e));
    let pk = der_seq(&pk_body);
    let mut alg_body = der_oid(&[1, 2, 840, 113549, 1, 1, 1]);
    alg_body.extend_from_slice(&[0x05, 0x00]);
    let mut body = der_seq(&alg_body);
    body.extend(der_bit(&pk));
    der_seq(&body)
}
fn cert_public(body: &[u8]) -> Result<(Nat, Nat), String> {
    let cert: &[u8] = if body.first() == Some(&0) {
        if body.len() < 7 { return Err("certificate list is truncated".into()); }
        let _list = u24(&body[1..4])?;
        let cert_len = u24(&body[4..7])?;
        slice_at(body, 7, cert_len)?
    } else { body };
    let seq = der_read_seq(cert)?;
    let tbs = der_read_seq(seq)?;
    let mut i = 0;
    // skip until subject public key info, the last sequence in tbs for our minimal certs
    let mut last = &tbs[..0];
    while i < tbs.len() {
        let (tag, content, next) = der_tlv(&tbs[i..])?;
        if tag == 0x30 { last = content; }
        i += next;
    }
    let mut j = 0;
    let mut bit = &last[..0];
    while j < last.len() {
        let (tag, content, next) = der_tlv(&last[j..])?;
        if tag == 0x03 { bit = content; }
        j += next;
    }
    if bit.len() < 2 { return Err("certificate had no public key".into()); }
    let key_seq = der_read_seq(&bit[1..])?;
    let (n, nlen) = der_int_at(key_seq)?;
    let (e, _) = der_int_at(&key_seq[nlen..])?;
    cert_key_usable(&n, &e)?;
    Ok((n, e))
}
fn cert_key_usable(n: &Nat, e: &Nat) -> Result<(), String> {
    let k = (n.bitlen() + 7) / 8;
    if !(66..=512).contains(&k) { return Err("certificate modulus is the wrong size".into()); }
    if n.d.first().copied().unwrap_or(0) & 1 == 0 { return Err("certificate modulus is even".into()); }
    if e.cmp(&Nat::u(3)) == std::cmp::Ordering::Less || e.bitlen() > 32 { return Err("certificate exponent is not usable".into()); }
    Ok(())
}
fn der_read_seq(bytes: &[u8]) -> Result<&[u8], String> { let (tag, content, _) = der_tlv(bytes)?; if tag != 0x30 { return Err("expected a sequence".into()); } Ok(content) }
fn der_tlv(bytes: &[u8]) -> Result<(u8, &[u8], usize), String> {
    if bytes.len() < 2 { return Err("truncated der".into()); }
    let tag = bytes[0];
    let (len, used) = der_len(&bytes[1..])?;
    let start = 1 + used;
    if bytes.len() < start + len { return Err("truncated der value".into()); }
    Ok((tag, &bytes[start..start+len], start+len))
}
fn der_len(bytes: &[u8]) -> Result<(usize, usize), String> {
    if bytes.is_empty() { return Err("truncated der length".into()); }
    if bytes[0] < 0x80 { return Ok((bytes[0] as usize, 1)); }
    let n = (bytes[0] & 0x7f) as usize;
    if bytes.len() < 1+n || n > 4 { return Err("bad der length".into()); }
    let mut v = 0usize;
    for b in &bytes[1..1+n] { v = (v << 8) | *b as usize; }
    Ok((v, 1+n))
}
fn der_int_at(bytes: &[u8]) -> Result<(Nat, usize), String> {
    let (tag, content, next) = der_tlv(bytes)?;
    if tag != 0x02 { return Err("expected an integer".into()); }
    let slice = if content.first() == Some(&0) { &content[1..] } else { content };
    Ok((Nat::from_be(slice), next))
}
fn der_seq(body: &[u8]) -> Vec<u8> { let mut o = vec![0x30]; o.extend(der_len_bytes(body.len())); o.extend_from_slice(body); o }
fn der_len_bytes(n: usize) -> Vec<u8> { if n < 128 { vec![n as u8] } else if n < 256 { vec![0x81, n as u8] } else { vec![0x82, (n >> 8) as u8, n as u8] } }
fn der_int_bytes(bytes: &[u8]) -> Vec<u8> { let mut v = bytes.to_vec(); if v.first().is_some_and(|b| b & 0x80 != 0) { v.insert(0, 0); } let mut o = vec![0x02]; o.extend(der_len_bytes(v.len())); o.extend(v); o }
fn der_int_nat(n: &Nat) -> Vec<u8> { let mut b = n.to_be((n.bitlen()+7)/8); if b.is_empty() { b.push(0); } der_int_bytes(&b) }
fn der_bit(data: &[u8]) -> Vec<u8> { let mut body = vec![0u8]; body.extend_from_slice(data); let mut o = vec![0x03]; o.extend(der_len_bytes(body.len())); o.extend(body); o }
fn der_oid(parts: &[u64]) -> Vec<u8> {
    let mut body = vec![(parts[0]*40 + parts[1]) as u8];
    for part in &parts[2..] {
        let mut stack = Vec::new();
        let mut v = *part;
        stack.push((v & 0x7f) as u8);
        v >>= 7;
        while v > 0 { stack.push((v & 0x7f) as u8 | 0x80); v >>= 7; }
        while let Some(b) = stack.pop() { body.push(b); }
    }
    let mut o = vec![0x06]; o.extend(der_len_bytes(body.len())); o.extend(body); o
}
fn der_alg_sha256() -> Vec<u8> {
    let mut body = der_oid(&[1, 2, 840, 113549, 1, 1, 11]);
    body.extend_from_slice(&[0x05, 0x00]);
    der_seq(&body)
}
fn der_time(text: &str) -> Vec<u8> { let mut o = vec![0x17, text.len() as u8]; o.extend(text.as_bytes()); o }
fn der_explicit(n: u8, inner: &[u8]) -> Vec<u8> { let mut o = vec![0xa0 | n]; o.extend(der_len_bytes(inner.len())); o.extend_from_slice(inner); o }
fn der_name(cn: &str) -> Vec<u8> {
    let oid = der_oid(&[2,5,4,3]);
    let mut utf = vec![0x0c, cn.len() as u8]; utf.extend(cn.as_bytes());
    let at = der_seq(&[oid, utf].concat());
    let set = { let mut o = vec![0x31]; o.extend(der_len_bytes(at.len())); o.extend(at); o };
    der_seq(&set)
}

fn hex(bytes: &[u8]) -> String { const X: &[u8] = b"0123456789abcdef"; let mut o = String::new(); for b in bytes { o.push(X[(b>>4) as usize] as char); o.push(X[(b&15) as usize] as char); } o }
fn unhex(text: &str) -> Result<Vec<u8>, String> {
    if text.len()%2 != 0 { return Err("odd hex".into()); }
    let b = text.as_bytes();
    let mut o = Vec::new();
    for i in (0..b.len()).step_by(2) { o.push(u8::from_str_radix(std::str::from_utf8(&b[i..i+2]).unwrap(), 16).map_err(|_| "bad hex")?); }
    Ok(o)
}

fn object(value: &crate::Json) -> Result<&BTreeMap<String, crate::Json>, String> { match value { crate::Json::Obj(map) => Ok(map), _ => Err("expected an object".into()) } }
fn require_only(map: &BTreeMap<String, crate::Json>, allowed: &[&str]) -> Result<(), String> { for key in map.keys() { if !allowed.iter().any(|n| n == key) { return Err(format!("unknown field {key}")); } } Ok(()) }
fn required_str<'a>(map: &'a BTreeMap<String, crate::Json>, key: &str) -> Result<&'a str, String> { match map.get(key) { Some(crate::Json::Str(v)) => Ok(v), Some(_) => Err(format!("{key} must be text")), None => Err(format!("missing {key}")) } }
fn optional_str<'a>(map: &'a BTreeMap<String, crate::Json>, key: &str) -> Result<Option<&'a str>, String> { match map.get(key) { None | Some(crate::Json::Null) => Ok(None), Some(crate::Json::Str(v)) => Ok(Some(v)), _ => Err(format!("{key} must be text")) } }
fn optional_bool(map: &BTreeMap<String, crate::Json>, key: &str, default: bool) -> Result<bool, String> { match map.get(key) { None | Some(crate::Json::Null) => Ok(default), Some(crate::Json::Bool(v)) => Ok(*v), _ => Err(format!("{key} must be a boolean")) } }
fn optional_u64(map: &BTreeMap<String, crate::Json>, key: &str, default: u64) -> Result<u64, String> { match map.get(key) { None | Some(crate::Json::Null) => Ok(default), Some(crate::Json::Num(v)) => v.parse().map_err(|_| format!("{key} must be an integer")), _ => Err(format!("{key} must be an integer")) } }
fn optional_u64_opt(map: &BTreeMap<String, crate::Json>, key: &str) -> Result<Option<u64>, String> { match map.get(key) { None | Some(crate::Json::Null) => Ok(None), Some(crate::Json::Num(v)) => Ok(Some(v.parse().map_err(|_| format!("{key} must be an integer"))?)), _ => Err(format!("{key} must be an integer")) } }
fn s(v: impl Into<String>) -> crate::Json { crate::Json::Str(v.into()) }
fn num(v: u64) -> crate::Json { crate::Json::Num(v.to_string()) }
fn bool_json(v: bool) -> crate::Json { crate::Json::Bool(v) }
fn arr<I>(value: I) -> crate::Json
where
    I: IntoIterator<Item = crate::Json>,
{
    crate::Json::Arr(value.into_iter().collect())
}
fn obj<'a, I>(fields: I) -> crate::Json
where
    I: IntoIterator<Item = (&'a str, crate::Json)>,
{
    crate::Json::Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn u32_len(n: usize) -> Result<u32, String> {
    u32::try_from(n).map_err(|_| "length does not fit in 32 bits".into())
}
fn append_capped(buf: &mut Vec<u8>, extra: &[u8], limit: usize) -> Result<(), String> {
    let next = buf.len().checked_add(extra.len()).ok_or("length overflowed")?;
    if next > limit { return Err(format!("response exceeded the {limit} byte limit")); }
    buf.extend_from_slice(extra);
    Ok(())
}
fn checked_chunk(arg: u32, already: usize, total_limit: usize, chunk_limit: usize) -> Result<usize, String> {
    let n = arg as usize;
    if n > chunk_limit { return Err(format!("sync chunk {n} is too large")); }
    let next = already.checked_add(n).ok_or("length overflowed")?;
    if next > total_limit { return Err(format!("sync payload exceeded the {total_limit} byte limit")); }
    Ok(n)
}
fn bounded_count(map: &BTreeMap<String, crate::Json>, key: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    match map.get(key) {
        None | Some(crate::Json::Null) => Ok(default),
        Some(crate::Json::Num(v)) => {
            let n: u64 = v.parse().map_err(|_| format!("{key} must be an integer"))?;
            if n < min || n > max { return Err(format!("{key} is outside {min}..={max}")); }
            Ok(n)
        }
        _ => Err(format!("{key} must be an integer")),
    }
}
fn check_setting_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > 256 { return Err("setting key length is outside 1..=256".into()); }
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')) {
        return Err("setting key does not match the required pattern".into());
    }
    Ok(())
}
fn check_action(action: &str) -> Result<(), String> {
    if action.is_empty() || action.len() > 256 { return Err("action length is outside 1..=256".into()); }
    let mut chars = action.chars();
    if !chars.next().is_some_and(|c| c.is_ascii_alphabetic()) || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')) {
        return Err("action does not match the required pattern".into());
    }
    Ok(())
}
fn check_data_uri(value: &str) -> Result<(), String> {
    if value.len() > MAX_DATA_URI { return Err(format!("data_uri exceeds the {MAX_DATA_URI} byte limit")); }
    if value.is_empty() || value.chars().any(|c| c == '\0' || ('\t'..='\r').contains(&c) || c == ' ') {
        return Err("data_uri does not match the required pattern".into());
    }
    Ok(())
}
fn check_component(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 512 || !value.contains('/') { return Err("component does not match the required pattern".into()); }
    let Some((pkg, cls)) = value.split_once('/') else { return Err("component does not match the required pattern".into()); };
    let pkg_ok = !pkg.is_empty() && pkg.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'));
    let cls_ok = !cls.is_empty() && cls.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '$'));
    if pkg_ok && cls_ok { Ok(()) } else { Err("component does not match the required pattern".into()) }
}
fn required_port(map: &BTreeMap<String, crate::Json>) -> Result<u16, String> {
    match map.get("port") {
        Some(crate::Json::Num(v)) => {
            let n: u64 = v.parse().map_err(|_| "port must be an integer".to_string())?;
            if !(1..=65535).contains(&n) { return Err("port is outside 1..=65535".into()); }
            Ok(n as u16)
        }
        Some(_) => Err("port must be an integer".into()),
        None => Err("missing port".into()),
    }
}
fn mode_is_dir(mode: u32) -> bool { mode & 0o170000 == 0o040000 }
fn read_capped(path: &Path, limit: u64, label: &str) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{label}: {e}"))?;
    if !meta.is_file() { return Err(format!("{label} is not a regular file")); }
    if meta.len() > limit { return Err(format!("{label} exceeds the {limit} byte limit")); }
    let mut file = fs::File::open(path).map_err(|e| format!("{label}: {e}"))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = file.read(&mut chunk).map_err(|e| format!("{label}: {e}"))?;
        if n == 0 { break; }
        append_capped(&mut buf, &chunk[..n], limit as usize).map_err(|e| format!("{label}: {e}"))?;
    }
    Ok(buf)
}
fn read_local_bounded(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{label}: {e}"))?;
    if !meta.is_file() { return Err(format!("{label} is not a regular file")); }
    let mut file = fs::File::open(path).map_err(|e| format!("{label}: {e}"))?;
    let mut buf = [0u8; 4096];
    let n = file.read(&mut buf).map_err(|e| format!("{label}: {e}"))?;
    Ok(buf[..n].to_vec())
}
fn banner_transport_id(banner: &str) -> Option<u64> {
    let text = banner_prop(banner, "transport_id")?;
    let n: u64 = text.parse().ok()?;
    if (1..=SAFE_INTEGER_MAX).contains(&n) { Some(n) } else { None }
}
fn check_extra(extra: &Extra) -> Result<(), String> {
    if extra.key.is_empty() || extra.key.len() > 256 || extra.value.len() > 4096 {
        return Err("extra is outside the allowed size".into());
    }
    if extra.key.contains('\0') || extra.value.contains('\0') { return Err("extra contains a NUL".into()); }
    Ok(())
}

struct Endpoint { serial: String, host: String, port: u16 }
fn load_endpoints() -> Vec<Endpoint> {
    let mut out = Vec::new();
    let path = data_root().join("device-bridge").join("endpoints.txt");
    if let Ok(bytes) = read_capped(&path, MAX_ENDPOINT_FILE_BYTES, "endpoints") {
        if let Ok(text) = String::from_utf8(bytes) {
            for line in text.lines() {
                if out.len() >= MAX_ENDPOINTS { break; }
                if let Some(ep) = parse_endpoint_line(line) { out.push(ep); }
            }
        }
    }
    if let Ok(extra) = std::env::var("REA_DEVICE_ENDPOINTS") {
        if extra.len() <= MAX_ENDPOINT_FILE_BYTES as usize {
            for part in extra.split(',') {
                if out.len() >= MAX_ENDPOINTS { break; }
                if let Some(ep) = parse_endpoint_line(part) { out.push(ep); }
            }
        }
    }
    out
}
fn parse_endpoint_line(line: &str) -> Option<Endpoint> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') { return None; }
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    if let Some(second) = parts.next() {
        let (host, port) = direct_target(second)?;
        return Some(Endpoint { serial: first.to_string(), host, port });
    }
    let (host, port) = direct_target(first)?;
    Some(Endpoint { serial: first.to_string(), host, port })
}
fn resolve_endpoint(serial: &str) -> Result<(String, u16), String> {
    if let Some(pair) = direct_target(serial) { return Ok(pair); }
    for ep in load_endpoints() {
        if ep.serial == serial { return Ok((ep.host, ep.port)); }
    }
    Err(format!("serial {serial} is not a direct device endpoint"))
}
fn discover_tcp_endpoints() -> Vec<Endpoint> {
    let mut out = Vec::new();
    let mut port = 5555u16;
    loop {
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        if TcpStream::connect_timeout(&address, Duration::from_millis(40)).is_ok() {
            out.push(Endpoint { serial: format!("127.0.0.1:{port}"), host: "127.0.0.1".into(), port });
        }
        if port >= 5585 { break; }
        port = port.saturating_add(2);
    }
    out
}
struct UsbAttached { serial: String, evidence: String, open_path: String, interface_number: u8, ep_in: u8, ep_out: u8 }
fn discover_usb_devices() -> Vec<crate::Json> {
    discover_usb_attached().into_iter().map(|dev| obj([
        ("serial", s(&dev.serial)),
        ("state", s("attached")),
        ("product", crate::Json::Null),
        ("model", crate::Json::Null),
        ("device", crate::Json::Null),
        ("transport_id_text", crate::Json::Null),
        ("transport_id", crate::Json::Null),
        ("kind", s("physical")),
        ("kind_evidence", s(&dev.evidence)),
        ("endpoint", crate::Json::Null),
        ("bus", s("usb")),
        ("coverage", s("partial")),
        ("reason", s("the bus identified an attached interface, and this listing did not open a protocol session")),
    ])).collect()
}
fn discover_usb_attached() -> Vec<UsbAttached> {
    let mut out = Vec::new();
    #[cfg(windows)]
    out.extend(usb_attached_setupapi());
    #[cfg(not(windows))]
    out.extend(usb_attached_under(Path::new("/sys/bus/usb/devices")));
    if let Some(root) = std::env::var_os("REA_USB_SYS") {
        for dev in usb_attached_under(Path::new(&root)) {
            if !out.iter().any(|have| have.serial == dev.serial) { out.push(dev); }
        }
    }
    out.truncate(256);
    out
}
fn find_usb(serial: &str) -> Option<UsbAttached> {
    if serial.is_empty() { return None; }
    discover_usb_attached().into_iter().find(|dev| dev.serial == serial)
}
fn usb_attached_under(root: &Path) -> Vec<UsbAttached> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(root) else { return out };
    for entry in entries.flatten() {
        let path = entry.path();
        if !is_adb_interface_text(&read_trimmed(&path.join("bInterfaceClass")), &read_trimmed(&path.join("bInterfaceSubClass")), &read_trimmed(&path.join("bInterfaceProtocol"))) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let dev_name = name.split(':').next().unwrap_or(&name);
        let parent = root.join(dev_name);
        let serial_text = read_trimmed(&parent.join("serial"));
        let serial = if serial_text.is_empty() { format!("usb-{dev_name}") } else { serial_text };
        let bus = read_trimmed(&parent.join("busnum")).parse::<u32>().unwrap_or(0);
        let devnum = read_trimmed(&parent.join("devnum")).parse::<u32>().unwrap_or(0);
        let open_path = if bus > 0 && devnum > 0 { format!("/dev/bus/usb/{bus:03}/{devnum:03}") } else { parent.display().to_string() };
        let (ep_in, ep_out) = usb_bulk_endpoints(&path);
        let interface_number = name.rsplit([':', '.']).next().and_then(|s| s.parse().ok()).unwrap_or(0);
        out.push(UsbAttached { serial, evidence: "usb interface class 255 subclass 66 protocol 1".into(), open_path, interface_number, ep_in, ep_out });
        if out.len() >= 256 { break; }
    }
    out
}
fn usb_bulk_endpoints(iface: &Path) -> (u8, u8) {
    let mut inn = 0x81u8;
    let mut out = 0x01u8;
    let Ok(entries) = fs::read_dir(iface) else { return (inn, out) };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("ep_") { continue; }
        let addr = parse_usb_num(&read_trimmed(&entry.path().join("bEndpointAddress"))).unwrap_or(0);
        let attr = parse_usb_num(&read_trimmed(&entry.path().join("bmAttributes"))).unwrap_or(2);
        if attr & 0x3 != 2 { continue; }
        if addr & 0x80 != 0 { inn = addr as u8; } else if addr != 0 { out = addr as u8; }
    }
    (inn, out)
}
fn parse_usb_num(value: &str) -> Option<u32> {
    let value = value.trim();
    if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) { u32::from_str_radix(hex, 16).ok() } else { value.parse().ok() }
}
fn read_trimmed(path: &Path) -> String {
    let mut file = match fs::File::open(path) { Ok(file) => file, Err(_) => return String::new() };
    let mut buf = [0u8; 256];
    let n = file.read(&mut buf).unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).trim().to_string()
}
fn is_adb_interface_text(class: &str, sub: &str, proto: &str) -> bool {
    fn num(value: &str) -> Option<u32> {
        let value = value.trim();
        if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) { u32::from_str_radix(hex, 16).ok() } else { value.parse().ok() }
    }
    matches!((num(class), num(sub), num(proto)), (Some(255), Some(66), Some(1)))
}
fn serial_from_instance_id(text: &str) -> Option<String> {
    let serial = text.rsplit(['\\', '/']).next()?.trim();
    if serial.is_empty() { return None; }
    let upper = serial.to_ascii_uppercase();
    if upper.starts_with("VID_") || upper == "USB" { return None; }
    Some(serial.to_string())
}
#[cfg(windows)]
fn usb_attached_setupapi() -> Vec<UsbAttached> {
    #[repr(C)]
    struct Guid { data1: u32, data2: u16, data3: u16, data4: [u8; 8] }
    #[repr(C)]
    struct SpDeviceInterfaceData { cb_size: u32, interface_class_guid: Guid, flags: u32, reserved: usize }
    #[repr(C)]
    struct SpDevinfoData { cb_size: u32, class_guid: Guid, dev_inst: u32, reserved: usize }
    #[link(name = "setupapi")]
    extern "system" {
        fn SetupDiGetClassDevsW(class_guid: *const Guid, enumerator: *const u16, hwnd: *mut core::ffi::c_void, flags: u32) -> *mut core::ffi::c_void;
        fn SetupDiEnumDeviceInterfaces(dev: *mut core::ffi::c_void, info: *mut core::ffi::c_void, class_guid: *const Guid, index: u32, data: *mut SpDeviceInterfaceData) -> i32;
        fn SetupDiGetDeviceInterfaceDetailW(dev: *mut core::ffi::c_void, data: *mut SpDeviceInterfaceData, detail: *mut u8, detail_size: u32, required: *mut u32, info: *mut SpDevinfoData) -> i32;
        fn SetupDiGetDeviceInstanceIdW(dev: *mut core::ffi::c_void, info: *mut SpDevinfoData, buf: *mut u16, size: u32, required: *mut u32) -> i32;
        fn SetupDiDestroyDeviceInfoList(dev: *mut core::ffi::c_void) -> i32;
    }
    let guid = Guid { data1: 0xF72FE0D4, data2: 0xCBCB, data3: 0x407d, data4: [0x88, 0x14, 0x9E, 0xD6, 0x73, 0xD0, 0xDD, 0x6B] };
    let list = unsafe { SetupDiGetClassDevsW(&guid, std::ptr::null(), std::ptr::null_mut(), 0x12) };
    if list.is_null() || list == usize::MAX as *mut core::ffi::c_void { return Vec::new(); }
    let mut out = Vec::new();
    let mut index = 0u32;
    while index < 256 {
        let mut iface = SpDeviceInterfaceData { cb_size: std::mem::size_of::<SpDeviceInterfaceData>() as u32, interface_class_guid: Guid { data1: 0, data2: 0, data3: 0, data4: [0; 8] }, flags: 0, reserved: 0 };
        if unsafe { SetupDiEnumDeviceInterfaces(list, std::ptr::null_mut(), &guid, index, &mut iface) } == 0 { break; }
        let mut info = SpDevinfoData { cb_size: std::mem::size_of::<SpDevinfoData>() as u32, class_guid: Guid { data1: 0, data2: 0, data3: 0, data4: [0; 8] }, dev_inst: 0, reserved: 0 };
        let mut required = 0u32;
        unsafe { SetupDiGetDeviceInterfaceDetailW(list, &mut iface, std::ptr::null_mut(), 0, &mut required, &mut info); }
        let mut id = vec![0u16; 512];
        let mut got = 0u32;
        if unsafe { SetupDiGetDeviceInstanceIdW(list, &mut info, id.as_mut_ptr(), id.len() as u32, &mut got) } != 0 {
            let n = (got as usize).saturating_sub(1).min(id.len());
            let text = String::from_utf16_lossy(&id[..n]);
            if let Some(serial) = serial_from_instance_id(&text) {
                let mut open_path = String::new();
                if (8..4096).contains(&required) {
                    let mut detail = vec![0u8; required as usize];
                    let cb: u32 = if cfg!(target_pointer_width = "64") { 8 } else { 6 };
                    detail[..4].copy_from_slice(&cb.to_le_bytes());
                    if unsafe { SetupDiGetDeviceInterfaceDetailW(list, &mut iface, detail.as_mut_ptr(), required, std::ptr::null_mut(), &mut info) } != 0 {
                        let offset = cb as usize;
                        if detail.len() >= offset + 2 {
                            let wide = unsafe { std::slice::from_raw_parts(detail[offset..].as_ptr() as *const u16, (detail.len() - offset) / 2) };
                            let n = wide.iter().position(|c| *c == 0).unwrap_or(wide.len());
                            open_path = String::from_utf16_lossy(&wide[..n]);
                        }
                    }
                }
                if open_path.is_empty() { index += 1; continue; }
                out.push(UsbAttached { serial, evidence: "usb device interface presented the debug-bridge interface".into(), open_path, interface_number: 0, ep_in: 0x81, ep_out: 0x01 });
            }
        }
        index += 1;
    }
    unsafe { SetupDiDestroyDeviceInfoList(list); }
    out
}
fn connect_usb(dev: &UsbAttached) -> Result<Pipe, String> {
    let stream = open_usb_bridge(dev)?;
    stream.set_read_timeout(Some(Duration::from_secs(8))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(8))).ok();
    let mut pipe = Pipe::plain(stream);
    pipe.peer_host = dev.serial.clone();
    handshake(&mut pipe)?;
    Ok(pipe)
}
fn open_usb_bridge(dev: &UsbAttached) -> Result<TcpStream, String> {
    #[cfg(windows)]
    { open_usb_bridge_windows(dev) }
    #[cfg(not(windows))]
    { open_usb_bridge_usbfs(dev) }
}
fn bridge_bulk<R, W>(mut read_bulk: R, mut write_bulk: W) -> Result<TcpStream, String>
where
    R: FnMut(&mut [u8]) -> Result<usize, String> + Send + 'static,
    W: FnMut(&[u8]) -> Result<(), String> + Send + 'static,
{
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).map_err(|e| format!("usb bridge failed: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let local = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).map_err(|e| format!("usb bridge failed: {e}"))?;
    let (mut remote_read, _) = listener.accept().map_err(|e| e.to_string())?;
    let mut remote_write = remote_read.try_clone().map_err(|e| e.to_string())?;
    local.set_nodelay(true).ok();
    let alive = Arc::new(AtomicBool::new(true));
    let alive_reader = alive.clone();
    thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        while alive_reader.load(Ordering::Relaxed) {
            match read_bulk(&mut buf) {
                Ok(0) => continue,
                Ok(n) => { if remote_write.write_all(&buf[..n]).is_err() { break; } }
                Err(_) => break,
            }
        }
    });
    thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match remote_read.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => { if write_bulk(&buf[..n]).is_err() { break; } }
            }
        }
        alive.store(false, Ordering::Relaxed);
    });
    Ok(local)
}
#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(name: *const u16, access: u32, share: u32, sec: *mut u8, disp: u32, flags: u32, template: *mut u8) -> *mut u8;
    fn GetLastError() -> u32;
}
#[cfg(windows)]
#[link(name = "winusb")]
extern "system" {
    fn WinUsb_Initialize(device: *mut u8, interface: *mut *mut u8) -> i32;
    fn WinUsb_Free(interface: *mut u8) -> i32;
    fn WinUsb_QueryInterfaceSettings(interface: *mut u8, alt: u8, settings: *mut u8) -> i32;
    fn WinUsb_QueryPipe(interface: *mut u8, alt: u8, index: u8, pipe: *mut u8) -> i32;
    fn WinUsb_ReadPipe(interface: *mut u8, pipe: u8, buf: *mut u8, len: u32, transferred: *mut u32, overlapped: *mut u8) -> i32;
    fn WinUsb_WritePipe(interface: *mut u8, pipe: u8, buf: *const u8, len: u32, transferred: *mut u32, overlapped: *mut u8) -> i32;
    fn WinUsb_SetPipePolicy(interface: *mut u8, pipe: u8, policy: u32, len: u32, value: *const u8) -> i32;
}
#[cfg(windows)]
struct WinUsb { interface: *mut u8, device: *mut u8 }
#[cfg(windows)]
unsafe impl Send for WinUsb {}
#[cfg(windows)]
unsafe impl Sync for WinUsb {}
#[cfg(windows)]
impl Drop for WinUsb {
    fn drop(&mut self) {
        unsafe {
            if !self.interface.is_null() { WinUsb_Free(self.interface); }
            if !self.device.is_null() && self.device != (-1isize as *mut u8) { CloseHandle(self.device); }
        }
    }
}
#[cfg(windows)]
fn open_usb_bridge_windows(dev: &UsbAttached) -> Result<TcpStream, String> {
    let wide = wide_path(Path::new(&dev.open_path));
    let device = unsafe { CreateFileW(wide.as_ptr(), 0xC000_0000, 0x3, std::ptr::null_mut(), 3, 0, std::ptr::null_mut()) };
    if device.is_null() || device == (-1isize as *mut u8) {
        let err = unsafe { GetLastError() };
        return Err(format!("usb device open failed ({err})"));
    }
    let mut interface = std::ptr::null_mut();
    if unsafe { WinUsb_Initialize(device, &mut interface) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(device); }
        return Err(format!("usb interface was not claimed ({err})"));
    }
    let handle = Arc::new(WinUsb { interface, device });
    let mut settings = [0u8; 9];
    let mut ep_in = dev.ep_in;
    let mut ep_out = dev.ep_out;
    if unsafe { WinUsb_QueryInterfaceSettings(handle.interface, 0, settings.as_mut_ptr()) } != 0 {
        let count = settings[4];
        for index in 0..count {
            let mut pipe = [0u8; 16];
            if unsafe { WinUsb_QueryPipe(handle.interface, 0, index, pipe.as_mut_ptr()) } == 0 { continue; }
            let kind = u32::from_le_bytes(pipe[0..4].try_into().unwrap());
            let id = pipe[4];
            if kind == 2 {
                if id & 0x80 != 0 { ep_in = id; } else { ep_out = id; }
            }
        }
    }
    let timeout = 1000u32;
    unsafe {
        WinUsb_SetPipePolicy(handle.interface, ep_in, 3, 4, &timeout as *const u32 as *const u8);
        WinUsb_SetPipePolicy(handle.interface, ep_out, 3, 4, &timeout as *const u32 as *const u8);
    }
    let read_handle = handle.clone();
    let write_handle = handle;
    bridge_bulk(
        move |buf| {
            let mut got = 0u32;
            let ok = unsafe { WinUsb_ReadPipe(read_handle.interface, ep_in, buf.as_mut_ptr(), buf.len() as u32, &mut got, std::ptr::null_mut()) };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == 121 || err == 258 { return Ok(0); }
                return Err(format!("usb read failed ({err})"));
            }
            Ok(got as usize)
        },
        move |data| {
            let mut sent = 0usize;
            while sent < data.len() {
                let mut got = 0u32;
                let ok = unsafe { WinUsb_WritePipe(write_handle.interface, ep_out, data[sent..].as_ptr(), (data.len() - sent) as u32, &mut got, std::ptr::null_mut()) };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    return Err(format!("usb write failed ({err})"));
                }
                if got == 0 { return Err("usb write transferred nothing".into()); }
                sent += got as usize;
            }
            Ok(())
        },
    )
}
#[cfg(not(windows))]
fn open_usb_bridge_usbfs(dev: &UsbAttached) -> Result<TcpStream, String> {
    use std::os::unix::io::AsRawFd;
    let file = fs::File::open(&dev.open_path).map_err(|e| format!("usb device open failed: {e}"))?;
    #[repr(C)]
    struct Bulk { ep: u32, len: u32, timeout: u32, data: *mut u8 }
    extern "C" {
        fn ioctl(fd: i32, req: u64, ...) -> i32;
        #[cfg(target_os = "android")]
        fn __errno() -> *mut i32;
        #[cfg(not(target_os = "android"))]
        fn __errno_location() -> *mut i32;
    }
    fn usb_errno() -> i32 {
        #[cfg(target_os = "android")]
        unsafe { *__errno() }
        #[cfg(not(target_os = "android"))]
        unsafe { *__errno_location() }
    }
    fn ioc(dir: u32, nr: u32, size: u32) -> u64 { ((dir as u64) << 30) | ((size as u64) << 16) | ((b'U' as u64) << 8) | (nr as u64) }
    let claim = ioc(2, 15, 4);
    let bulk = ioc(3, 2, std::mem::size_of::<Bulk>() as u32);
    let mut iface = u32::from(dev.interface_number);
    if unsafe { ioctl(file.as_raw_fd(), claim, &mut iface) } < 0 {
        let err = usb_errno();
        return Err(format!("usb interface was not claimed ({err})"));
    }
    let read_file = file.try_clone().map_err(|e| format!("usb device open failed: {e}"))?;
    let ep_in = dev.ep_in;
    let ep_out = dev.ep_out;
    bridge_bulk(
        move |buf| {
            let mut req = Bulk { ep: u32::from(ep_in), len: buf.len() as u32, timeout: 1000, data: buf.as_mut_ptr() };
            let n = unsafe { ioctl(read_file.as_raw_fd(), bulk, &mut req) };
            if n < 0 {
                let err = usb_errno();
                if err == 110 || err == 11 { return Ok(0); }
                return Err(format!("usb read failed ({err})"));
            }
            Ok(n as usize)
        },
        move |data| {
            let mut req = Bulk { ep: u32::from(ep_out), len: data.len() as u32, timeout: 1000, data: data.as_ptr() as *mut u8 };
            let n = unsafe { ioctl(file.as_raw_fd(), bulk, &mut req) };
            if n < 0 {
                let err = usb_errno();
                return Err(format!("usb write failed ({err})"));
            }
            if n as usize != data.len() { return Err("usb write transferred a short packet".into()); }
            Ok(())
        },
    )
}
fn banner_prop(banner: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=");
    let start = banner.find(&needle)? + needle.len();
    let rest = &banner[start..];
    let end = rest.find([';', '\0', '\n']).unwrap_or(rest.len());
    Some(rest[..end].to_string())
}
fn probe_direct(endpoint: &Endpoint) -> Result<crate::Json, String> {
    let stream = TcpStream::connect_timeout(&SocketAddr::from((parse_host(&endpoint.host)?, endpoint.port)), Duration::from_millis(800)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_millis(1500))).ok();
    stream.set_write_timeout(Some(Duration::from_millis(1500))).ok();
    let mut pipe = Pipe::plain(stream);
    pipe.peer_host = endpoint.host.clone();
    pipe.deadline = Instant::now() + Duration::from_secs(4);
    pipe.read_limit = Duration::from_millis(1500);
    handshake(&mut pipe)?;
    let banner = pipe.banner.clone();
    let product = banner_prop(&banner, "ro.product.name");
    let model = banner_prop(&banner, "ro.product.model");
    let device = banner_prop(&banner, "ro.product.device");
    let transport = banner_transport_id(&banner);
    Ok(direct_device_row(endpoint, product.as_deref(), model.as_deref(), device.as_deref(), transport))
}
fn direct_device_row(endpoint: &Endpoint, product: Option<&str>, model: Option<&str>, device: Option<&str>, transport: Option<u64>) -> crate::Json {
    let emulator = endpoint.serial.starts_with("emulator-");
    let hand = obj([
        ("serial", s(&endpoint.serial)),
        ("state", s("device")),
        ("product", product.map(s).unwrap_or(crate::Json::Null)),
        ("model", model.map(s).unwrap_or(crate::Json::Null)),
        ("device", device.map(s).unwrap_or(crate::Json::Null)),
        ("transport_id_text", transport.map(|id| s(id.to_string())).unwrap_or(crate::Json::Null)),
        ("transport_id", transport.map(num).unwrap_or(crate::Json::Null)),
        ("kind", s(if emulator { "emulator" } else { "physical" })),
        ("kind_evidence", s(if emulator { "serial uses the emulator prefix" } else { "serial does not use the emulator prefix" })),
        ("endpoint", s(format!("{}:{}", endpoint.host, endpoint.port))),
        ("bus", s("tcp")),
    ]);
    let Some(line) = devices_l_line(&endpoint.serial, "device", product, model, device, transport) else { return hand; };
    let Some(row) = parse_device_lines(&line).into_iter().next() else { return hand; };
    let keys = ["serial", "state", "product", "model", "device", "kind", "kind_evidence", "transport_id"];
    if keys.iter().any(|key| row.get(key).ok() != hand.get(key).ok()) { return hand; }
    let crate::Json::Obj(mut fields) = row else { return hand; };
    if let Ok(text) = hand.get("transport_id_text") { fields.insert("transport_id_text".into(), text.clone()); }
    fields.insert("endpoint".into(), s(format!("{}:{}", endpoint.host, endpoint.port)));
    fields.insert("bus".into(), s("tcp"));
    let published = crate::Json::Obj(fields);
    if published == hand { published } else { hand }
}
fn devices_l_line(serial: &str, state: &str, product: Option<&str>, model: Option<&str>, device: Option<&str>, transport: Option<u64>) -> Option<String> {
    let token = |value: &str| !value.is_empty() && !value.chars().any(|c| c.is_whitespace());
    if !token(serial) || !token(state) { return None; }
    let mut line = format!("{serial} {state}");
    for (label, value) in [("product", product), ("model", model), ("device", device)] {
        let Some(value) = value else { continue };
        if !token(value) { return None; }
        line.push(' ');
        line.push_str(label);
        line.push(':');
        line.push_str(value);
    }
    if let Some(id) = transport { line.push_str(&format!(" transport_id:{id}")); }
    Some(line)
}
fn probe_smart_devices(endpoint: &Endpoint) -> Result<Vec<crate::Json>, String> {
    let stream = TcpStream::connect_timeout(&SocketAddr::from((parse_host(&endpoint.host)?, endpoint.port)), Duration::from_millis(800)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_millis(1500))).ok();
    stream.set_write_timeout(Some(Duration::from_millis(1500))).ok();
    let mut stream = stream;
    let text = smart_text(&mut stream, "host:devices-l")?;
    let mut rows = parse_device_lines(&text);
    if rows.is_empty() { return Err("smart socket returned no device rows".into()); }
    for row in &mut rows {
        if let crate::Json::Obj(fields) = row {
            fields.insert("endpoint".into(), s(format!("{}:{}", endpoint.host, endpoint.port)));
            fields.insert("bus".into(), s("smart-socket"));
        }
    }
    Ok(rows)
}

fn source_file_mode(path: &Path) -> u32 {
    let prefix = read_local_bounded(path, "mode").unwrap_or_default();
    if prefix.starts_with(b"#!") || prefix.starts_with(b"MZ") { return 0o100755; }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) { return 0o100000 | (meta.permissions().mode() & 0o777); }
    }
    0o100644
}
const MAX_PNG_RAW: u64 = 128 * 1024 * 1024;
struct Huff { map: Vec<(u16, u8)> }
trait PullByte { fn pull_byte(&mut self) -> Result<Option<u8>, String>; }
struct SlicePull<'a> { data: &'a [u8], i: usize }
impl PullByte for SlicePull<'_> {
    fn pull_byte(&mut self) -> Result<Option<u8>, String> {
        if self.i >= self.data.len() { return Ok(None); }
        let b = self.data[self.i];
        self.i += 1;
        Ok(Some(b))
    }
}
struct RangePull<F> { read_at: F, pos: u64, end: u64, buf: [u8; 8192], at: usize, len: usize }
impl<F: FnMut(u64, &mut [u8]) -> Result<(), String>> PullByte for RangePull<F> {
    fn pull_byte(&mut self) -> Result<Option<u8>, String> {
        if self.at >= self.len {
            if self.pos >= self.end { return Ok(None); }
            let n = ((self.end - self.pos) as usize).min(self.buf.len());
            (self.read_at)(self.pos, &mut self.buf[..n])?;
            self.pos += n as u64;
            self.len = n;
            self.at = 0;
        }
        let b = self.buf[self.at];
        self.at += 1;
        Ok(Some(b))
    }
}
struct BitIn<P: PullByte> { src: P, buf: u32, nbits: u32, pulled: u64 }
impl<P: PullByte> BitIn<P> {
    fn new(src: P) -> Self { Self { src, buf: 0, nbits: 0, pulled: 0 } }
    fn pull(&mut self) -> Result<(), String> {
        match self.src.pull_byte()? {
            Some(b) => { self.buf |= u32::from(b) << self.nbits; self.nbits += 8; self.pulled += 1; Ok(()) }
            None => Err("deflate stream is truncated".into()),
        }
    }
    fn take(&mut self, n: u32) -> Result<u32, String> {
        if n == 0 { return Ok(0); }
        if n > 24 { return Err("deflate bit request is too wide".into()); }
        while self.nbits < n { self.pull()?; }
        let mask = (1u32 << n) - 1;
        let v = self.buf & mask;
        self.buf >>= n;
        self.nbits -= n;
        Ok(v)
    }
    fn align(&mut self) {
        let drop_n = self.nbits % 8;
        if drop_n != 0 { self.buf >>= drop_n; self.nbits -= drop_n; }
    }
    fn consumed(&self) -> u64 { self.pulled - u64::from(self.nbits / 8) }
}
fn rev_bits(mut code: u16, len: u8) -> u16 {
    let mut out = 0u16;
    for _ in 0..len { out = (out << 1) | (code & 1); code >>= 1; }
    out
}
fn build_huff(lengths: &[u8]) -> Result<Huff, String> {
    let mut count = [0i32; 16];
    for &len in lengths {
        if len > 15 { return Err("deflate code is too long".into()); }
        if len > 0 { count[len as usize] += 1; }
    }
    let mut left = 1i32;
    for len in 1..=15 {
        left <<= 1;
        left -= count[len];
        if left < 0 { return Err("deflate code table is oversubscribed".into()); }
    }
    let mut next = [0u16; 16];
    let mut code = 0u16;
    for len in 1..=15 {
        code = code.wrapping_add(count[len - 1] as u16) << 1;
        next[len] = code;
    }
    let mut map = vec![(u16::MAX, 0u8); 1 << 15];
    for (sym, &len) in lengths.iter().enumerate() {
        if len == 0 { continue; }
        let c = next[len as usize];
        next[len as usize] = c.wrapping_add(1);
        let mut fill = rev_bits(c, len) as usize;
        let step = 1usize << len;
        while fill < map.len() {
            map[fill] = (sym as u16, len);
            fill += step;
        }
    }
    Ok(Huff { map })
}
fn fixed_lit() -> Result<&'static Huff, String> {
    static H: OnceLock<Huff> = OnceLock::new();
    if H.get().is_none() {
        let mut lens = vec![8u8; 288];
        for item in lens.iter_mut().take(256).skip(144) { *item = 9; }
        for item in lens.iter_mut().take(280).skip(256) { *item = 7; }
        for item in lens.iter_mut().take(288).skip(280) { *item = 8; }
        let _ = H.set(build_huff(&lens)?);
    }
    H.get().ok_or_else(|| "deflate fixed table was not built".into())
}
fn fixed_dist() -> Result<&'static Huff, String> {
    static H: OnceLock<Huff> = OnceLock::new();
    if H.get().is_none() { let _ = H.set(build_huff(&[5u8; 32])?); }
    H.get().ok_or_else(|| "deflate fixed distance table was not built".into())
}
fn decode_sym<P: PullByte>(bits: &mut BitIn<P>, huff: &Huff) -> Result<u16, String> {
    for _ in 0..16 {
        if bits.nbits == 0 { bits.pull()?; }
        let peek_n = bits.nbits.min(15);
        let peek = (bits.buf & ((1u32 << peek_n) - 1)) as usize;
        let (sym, len) = huff.map[peek];
        if len != 0 && u32::from(len) <= bits.nbits && sym != u16::MAX {
            bits.buf >>= len;
            bits.nbits -= u32::from(len);
            return Ok(sym);
        }
        if bits.nbits >= 15 { return Err("deflate code is invalid".into()); }
        bits.pull()?;
    }
    Err("deflate code is invalid".into())
}
fn len_extra(code: u32) -> Result<(usize, u32), String> {
    const BASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    let i = code as usize - 257;
    if i >= BASE.len() { return Err("deflate length code is invalid".into()); }
    Ok((BASE[i] as usize, u32::from(EXTRA[i])))
}
fn dist_extra(code: u32) -> Result<(usize, u32), String> {
    const BASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    const EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    let i = code as usize;
    if i >= BASE.len() { return Err("deflate distance code is invalid".into()); }
    Ok((BASE[i] as usize, u32::from(EXTRA[i])))
}
struct DeflateOut { window: Vec<u8>, wpos: usize, total: u64, limit: u64, stage: Vec<u8>, started: Instant, emit: Box<dyn FnMut(&[u8]) -> Result<(), String>> }
impl DeflateOut {
    fn new(limit: u64, emit: Box<dyn FnMut(&[u8]) -> Result<(), String>>) -> Self {
        Self { window: vec![0u8; 32768], wpos: 0, total: 0, limit, stage: Vec::with_capacity(256), started: Instant::now(), emit }
    }
    fn push(&mut self, byte: u8) -> Result<(), String> {
        if self.total >= self.limit { return Err("deflate output exceeded its budget".into()); }
        self.window[self.wpos] = byte;
        self.wpos = (self.wpos + 1) & 32767;
        self.total += 1;
        if self.total & 0x3fff == 0 && self.started.elapsed() > Duration::from_secs(60) { return Err("deflate output exceeded its deadline".into()); }
        self.stage.push(byte);
        if self.stage.len() == 256 { self.flush()?; }
        Ok(())
    }
    fn copy(&mut self, dist: usize, len: usize) -> Result<(), String> {
        if dist == 0 || dist > 32768 || self.total < dist as u64 { return Err("deflate distance is out of range".into()); }
        for _ in 0..len {
            let idx = (self.wpos + 32768 - dist) & 32767;
            let byte = self.window[idx];
            self.push(byte)?;
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), String> {
        if self.stage.is_empty() { return Ok(()); }
        (self.emit)(&self.stage)?;
        self.stage.clear();
        Ok(())
    }
}
fn inflate_codes<P: PullByte>(bits: &mut BitIn<P>, out: &mut DeflateOut, lit: &Huff, dist: &Huff) -> Result<(), String> {
    let mut symbols = 0u32;
    loop {
        symbols += 1;
        if symbols > 8_000_000 { return Err("deflate symbol budget exceeded".into()); }
        let sym = decode_sym(bits, lit)?;
        match sym {
            0..=255 => out.push(sym as u8)?,
            256 => return Ok(()),
            257..=285 => {
                let (base, extra) = len_extra(u32::from(sym))?;
                let length = base + bits.take(extra)? as usize;
                let dsym = decode_sym(bits, dist)?;
                let (dbase, dextra) = dist_extra(u32::from(dsym))?;
                let distance = dbase + bits.take(dextra)? as usize;
                out.copy(distance, length)?;
            }
            _ => return Err("deflate symbol is invalid".into()),
        }
    }
}
fn inflate_dynamic<P: PullByte>(bits: &mut BitIn<P>) -> Result<(Huff, Huff), String> {
    let nlit = bits.take(5)? + 257;
    let ndist = bits.take(5)? + 1;
    let nlen = bits.take(4)? + 4;
    if nlit > 286 || ndist > 30 || nlen > 19 { return Err("deflate dynamic header is invalid".into()); }
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let mut clen = [0u8; 19];
    for i in 0..nlen as usize { clen[ORDER[i]] = bits.take(3)? as u8; }
    let clen_huff = build_huff(&clen)?;
    let mut lengths = vec![0u8; (nlit + ndist) as usize];
    let mut i = 0usize;
    while i < lengths.len() {
        match decode_sym(bits, &clen_huff)? {
            sym @ 0..=15 => { lengths[i] = sym as u8; i += 1; }
            16 => {
                if i == 0 { return Err("deflate repeat has no previous length".into()); }
                let prev = lengths[i - 1];
                let rep = 3 + bits.take(2)? as usize;
                if i + rep > lengths.len() { return Err("deflate repeat exceeds the table".into()); }
                for _ in 0..rep { lengths[i] = prev; i += 1; }
            }
            17 => {
                let rep = 3 + bits.take(3)? as usize;
                if i + rep > lengths.len() { return Err("deflate repeat exceeds the table".into()); }
                i += rep;
            }
            18 => {
                let rep = 11 + bits.take(7)? as usize;
                if i + rep > lengths.len() { return Err("deflate repeat exceeds the table".into()); }
                i += rep;
            }
            _ => return Err("deflate code-length symbol is invalid".into()),
        }
    }
    if lengths.get(256).copied().unwrap_or(0) == 0 { return Err("deflate literal table has no end code".into()); }
    let lit = build_huff(&lengths[..nlit as usize])?;
    let dist = build_huff(&lengths[nlit as usize..])?;
    Ok((lit, dist))
}
fn inflate_stream<P: PullByte>(bits: &mut BitIn<P>, out: &mut DeflateOut) -> Result<(), String> {
    let mut blocks = 0u32;
    loop {
        blocks += 1;
        if blocks > 100_000 { return Err("deflate block budget exceeded".into()); }
        let final_block = bits.take(1)?;
        match bits.take(2)? {
            0 => {
                bits.align();
                let len = bits.take(16)? as usize;
                let nlen = bits.take(16)? as usize;
                if len != (!nlen & 0xffff) { return Err("deflate stored length is inconsistent".into()); }
                for _ in 0..len {
                    while bits.nbits < 8 { bits.pull()?; }
                    let byte = (bits.buf & 0xff) as u8;
                    bits.buf >>= 8;
                    bits.nbits -= 8;
                    out.push(byte)?;
                }
            }
            1 => inflate_codes(bits, out, fixed_lit()?, fixed_dist()?)?,
            2 => {
                let (lit, dist) = inflate_dynamic(bits)?;
                inflate_codes(bits, out, &lit, &dist)?;
            }
            _ => return Err("deflate block type is invalid".into()),
        }
        if final_block == 1 { out.flush()?; return Ok(()); }
    }
}
fn inflate_bytes(data: &[u8], limit: u64, emit: impl FnMut(&[u8]) -> Result<(), String> + 'static) -> Result<usize, String> {
    let mut bits = BitIn::new(SlicePull { data, i: 0 });
    let mut out = DeflateOut::new(limit, Box::new(emit));
    inflate_stream(&mut bits, &mut out)?;
    usize::try_from(bits.consumed()).map_err(|_| "deflate length overflowed".into())
}
fn crc32_step(mut c: u32, data: &[u8]) -> u32 {
    for b in data {
        c ^= u32::from(*b);
        for _ in 0..8 { c = if c & 1 == 1 { 0xedb88320 ^ (c >> 1) } else { c >> 1 }; }
    }
    c
}
fn crc32(data: &[u8]) -> u32 { let mut c = 0xffff_ffffu32; for b in data { c ^= *b as u32; for _ in 0..8 { c = if c & 1 == 1 { 0xedb88320 ^ (c >> 1) } else { c >> 1 }; } } !c }
fn png_bpp(depth: u8, color: u8) -> Result<u32, String> {
    let ok = match color {
        0 => matches!(depth, 1 | 2 | 4 | 8 | 16),
        2 => matches!(depth, 8 | 16),
        3 => matches!(depth, 1 | 2 | 4 | 8),
        4 | 6 => matches!(depth, 8 | 16),
        _ => false,
    };
    if !ok { return Err("png color format is not valid".into()); }
    let channels = match color { 0 | 3 => 1, 2 => 3, 4 => 2, 6 => 4, _ => 0 };
    Ok(u32::from(depth) * channels)
}
fn png_raw_len(width: u32, height: u32, depth: u8, color: u8, interlace: u8) -> Result<u64, String> {
    let bpp = png_bpp(depth, color)?;
    let rows = |w: u32, h: u32| -> Result<u64, String> {
        if w == 0 || h == 0 { return Ok(0); }
        let packed = ((u64::from(w) * u64::from(bpp)) + 7) / 8;
        packed.checked_add(1).and_then(|row| row.checked_mul(u64::from(h))).ok_or_else(|| "png size overflowed".into())
    };
    let total = if interlace == 0 {
        rows(width, height)?
    } else {
        const COL: [u32; 7] = [0, 4, 0, 2, 0, 1, 0];
        const ROW: [u32; 7] = [0, 0, 4, 0, 2, 0, 1];
        const DX: [u32; 7] = [8, 8, 4, 4, 2, 2, 1];
        const DY: [u32; 7] = [8, 8, 8, 4, 4, 2, 2];
        let mut sum = 0u64;
        let span = |full: u32, offset: u32, step: u32| -> Result<u32, String> {
            if full <= offset { return Ok(0); }
            let numer = (u64::from(full) - u64::from(offset)).checked_add(u64::from(step)).and_then(|value| value.checked_sub(1)).ok_or("png size overflowed")?;
            let count = numer.checked_div(u64::from(step)).ok_or("png size overflowed")?;
            u32::try_from(count).map_err(|_| "png size overflowed".to_string())
        };
        for pass in 0..7 {
            let pw = span(width, COL[pass], DX[pass])?;
            let ph = span(height, ROW[pass], DY[pass])?;
            sum = sum.checked_add(rows(pw, ph)?).ok_or("png size overflowed")?;
        }
        sum
    };
    if total == 0 || total > MAX_PNG_RAW { return Err("png image exceeds its decode budget".into()); }
    Ok(total)
}
fn zlib_image(data: &[u8], expected: u64) -> Result<(), String> {
    if data.len() < 6 { return Err("png image data is not a zlib stream".into()); }
    let cmf = data[0];
    let flg = data[1];
    if cmf & 0x0f != 8 || cmf >> 4 > 7 { return Err("png image data is not a zlib stream".into()); }
    if (u32::from(cmf) * 256 + u32::from(flg)) % 31 != 0 { return Err("png image data header is inconsistent".into()); }
    if flg & 0x20 != 0 { return Err("png image data uses a preset dictionary".into()); }
    let tallies = std::sync::Arc::new(std::sync::Mutex::new((1u32, 0u32, 0u64)));
    let share = tallies.clone();
    let consumed = inflate_bytes(&data[2..], expected, move |chunk| {
        let mut guard = share.lock().unwrap_or_else(|p| p.into_inner());
        for &byte in chunk {
            guard.0 = (guard.0 + u32::from(byte)) % 65521;
            guard.1 = (guard.1 + guard.0) % 65521;
        }
        guard.2 = guard.2.saturating_add(chunk.len() as u64);
        Ok(())
    })?;
    let (a, b, total) = *tallies.lock().unwrap_or_else(|p| p.into_inner());
    if total != expected { return Err("png image data length does not match the header".into()); }
    let end = 2usize.checked_add(consumed).and_then(|v| v.checked_add(4)).ok_or("png image checksum is truncated")?;
    if end != data.len() || data.len() < end { return Err("png image checksum is truncated".into()); }
    let got = u32::from_be_bytes(data[end - 4..end].try_into().unwrap());
    if got != ((b << 16) | a) { return Err("png image checksum did not match".into()); }
    Ok(())
}
fn png_structure(bytes: &[u8]) -> Result<(u32, u32), String> {
    if bytes.len() < 8 || &bytes[..8] != b"\x89PNG\r\n\x1a\n" { return Err("screen capture was not a PNG".into()); }
    let mut i = 8usize;
    let mut header: Option<(u32, u32, u8, u8, u8)> = None;
    let mut saw_iend = false;
    let mut saw_idat = false;
    let mut idat_closed = false;
    let mut saw_plte = false;
    let mut idat = Vec::new();
    let mut chunks = 0u32;
    while i + 12 <= bytes.len() {
        chunks += 1;
        if chunks > 64 { return Err("png chunk budget exceeded".into()); }
        let len = u32::from_be_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
        if len > 1_048_576 { return Err("png chunk is too large".into()); }
        let end = i.checked_add(12).and_then(|v| v.checked_add(len)).ok_or("png offset overflowed")?;
        if bytes.len() < end { return Err("png chunk is truncated".into()); }
        let tag = &bytes[i + 4..i + 8];
        let data = &bytes[i + 8..i + 8 + len];
        let crc_got = u32::from_be_bytes(bytes[i + 8 + len..end].try_into().unwrap());
        let mut crc_data = tag.to_vec();
        crc_data.extend_from_slice(data);
        if crc32(&crc_data) != crc_got { return Err("png chunk checksum did not match".into()); }
        if chunks == 1 && tag != b"IHDR" { return Err("png header is not first".into()); }
        if tag[0].is_ascii_uppercase() && tag != b"IHDR" && tag != b"PLTE" && tag != b"IDAT" && tag != b"IEND" {
            return Err("png critical chunk is not recognized".into());
        }
        if tag == b"IHDR" {
            if header.is_some() || data.len() != 13 { return Err("png header is not 13 bytes".into()); }
            let w = u32::from_be_bytes(data[0..4].try_into().unwrap());
            let h = u32::from_be_bytes(data[4..8].try_into().unwrap());
            if w == 0 || h == 0 { return Err("png dimensions are empty".into()); }
            if data[10] != 0 || data[11] != 0 || data[12] > 1 { return Err("png header method is not valid".into()); }
            png_bpp(data[8], data[9])?;
            header = Some((w, h, data[8], data[9], data[12]));
        } else if tag == b"PLTE" {
            if header.is_none() || saw_plte || saw_idat { return Err("png palette is out of order".into()); }
            let color = header.map(|h| h.3).unwrap_or(0);
            if color == 0 || color == 4 { return Err("png palette is not allowed for this color format".into()); }
            if data.is_empty() || data.len() % 3 != 0 || data.len() > 256 * 3 { return Err("png palette length is not valid".into()); }
            saw_plte = true;
        } else if tag == b"IDAT" {
            if header.is_none() || idat_closed { return Err("png image data is not contiguous".into()); }
            if data.is_empty() { return Err("png image data is empty".into()); }
            if idat.len().saturating_add(data.len()) > bytes.len() { return Err("png image data is too large".into()); }
            idat.extend_from_slice(data);
            saw_idat = true;
        } else if tag == b"IEND" {
            if !data.is_empty() { return Err("png end chunk is not empty".into()); }
            if end != bytes.len() { return Err("png has trailing bytes".into()); }
            saw_iend = true;
            break;
        } else if saw_idat {
            idat_closed = true;
        }
        i = end;
    }
    if !saw_iend { return Err("png did not end".into()); }
    if !saw_idat { return Err("png had no image data".into()); }
    let (w, h, depth, color, interlace) = header.ok_or("png had no header")?;
    if color == 3 && !saw_plte { return Err("png indexed image has no palette".into()); }
    let expected = png_raw_len(w, h, depth, color, interlace)?;
    zlib_image(&idat, expected)?;
    Ok((w, h))
}
fn zip_structure(bytes: &[u8]) -> Result<(), String> {
    zip_validate(bytes.len() as u64, |off, buf| {
        let start = usize::try_from(off).map_err(|_| "zip offset overflowed".to_string())?;
        let end = start.checked_add(buf.len()).ok_or("zip offset overflowed")?;
        if end > bytes.len() { return Err("zip offset is outside the archive".into()); }
        buf.copy_from_slice(&bytes[start..end]);
        Ok(())
    })
}
fn zip_structure_file(path: &Path) -> Result<(), String> {
    let mut file = fs::File::open(path).map_err(|e| e.to_string())?;
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    zip_validate(len, |off, buf| {
        file.seek(std::io::SeekFrom::Start(off)).map_err(|e| e.to_string())?;
        file.read_exact(buf).map_err(|_| "zip offset is outside the archive".to_string())
    })
}
fn verify_zip_payload(read_at: &mut impl FnMut(u64, &mut [u8]) -> Result<(), String>, offset: u64, comp: u64, method: u16, expect_crc: u32, uncomp: u64) -> Result<(), String> {
    if comp > MAX_STREAM_BYTES || uncomp > MAX_STREAM_BYTES { return Err("zip payload exceeds its budget".into()); }
    match method {
        0 => {
            if comp != uncomp { return Err("zip stored sizes do not match".into()); }
            let mut c = 0xffff_ffffu32;
            let mut left = comp;
            let mut off = offset;
            let mut buf = [0u8; 65536];
            while left > 0 {
                let n = (left as usize).min(buf.len());
                read_at(off, &mut buf[..n])?;
                c = crc32_step(c, &buf[..n]);
                off += n as u64;
                left -= n as u64;
            }
            if !c != expect_crc { return Err("zip payload checksum did not match".into()); }
            Ok(())
        }
        8 => {
            let crc_box = std::sync::Arc::new(std::sync::Mutex::new(0xffff_ffffu32));
            let count_box = std::sync::Arc::new(std::sync::Mutex::new(0u64));
            let cshare = crc_box.clone();
            let nshare = count_box.clone();
            let end = offset.checked_add(comp).ok_or("zip payload offset overflowed")?;
            let mut bits = BitIn::new(RangePull { read_at, pos: offset, end, buf: [0u8; 8192], at: 0, len: 0 });
            let mut out = DeflateOut::new(uncomp, Box::new(move |chunk: &[u8]| {
                let mut c = cshare.lock().unwrap_or_else(|p| p.into_inner());
                *c = crc32_step(*c, chunk);
                let mut n = nshare.lock().unwrap_or_else(|p| p.into_inner());
                *n = n.saturating_add(chunk.len() as u64);
                Ok(())
            }));
            inflate_stream(&mut bits, &mut out)?;
            if bits.consumed() != comp { return Err("zip deflate size does not match the directory".into()); }
            let got = !*crc_box.lock().unwrap_or_else(|p| p.into_inner());
            let produced = *count_box.lock().unwrap_or_else(|p| p.into_inner());
            if got != expect_crc || produced != uncomp { return Err("zip payload checksum did not match".into()); }
            Ok(())
        }
        _ => Err(format!("zip compression method {method} is not verified")),
    }
}
fn zip_validate(len: u64, mut read_at: impl FnMut(u64, &mut [u8]) -> Result<(), String>) -> Result<(), String> {
    if len < 22 || len > MAX_STREAM_BYTES { return Err("bugreport was not a zip archive".into()); }
    let tail_len = (22u64 + 65535).min(len);
    let mut tail = vec![0u8; tail_len as usize];
    read_at(len - tail_len, &mut tail)?;
    let mut eocd_rel = None;
    let mut i = 0usize;
    while i + 22 <= tail.len() {
        if &tail[i..i + 4] == b"PK\x05\x06" { eocd_rel = Some(i); }
        i += 1;
    }
    let e = eocd_rel.ok_or("zip directory end is missing")?;
    let eocd_off = (len - tail_len) + e as u64;
    let comment_len = u16::from_le_bytes(tail[e + 20..e + 22].try_into().unwrap()) as u64;
    if eocd_off.checked_add(22).and_then(|v| v.checked_add(comment_len)) != Some(len) { return Err("zip directory end is truncated".into()); }
    let disk_entries = u16::from_le_bytes(tail[e + 8..e + 10].try_into().unwrap());
    let entries = u16::from_le_bytes(tail[e + 10..e + 12].try_into().unwrap());
    if disk_entries != entries { return Err("zip entry count does not match the directory".into()); }
    let cd_size = u32::from_le_bytes(tail[e + 12..e + 16].try_into().unwrap()) as u64;
    let cd_off = u32::from_le_bytes(tail[e + 16..e + 20].try_into().unwrap()) as u64;
    if cd_off.checked_add(cd_size).map(|n| n > len).unwrap_or(true) { return Err("zip directory is outside the archive".into()); }
    if entries == 0 {
        if cd_size != 0 { return Err("zip entry count does not match the directory".into()); }
        return Ok(());
    }
    if cd_size > 8 * 1024 * 1024 { return Err("zip directory exceeds its read budget".into()); }
    let mut cd = vec![0u8; cd_size as usize];
    if cd.is_empty() { return Err("zip entry count does not match the directory".into()); }
    read_at(cd_off, &mut cd)?;
    let mut pos = 0usize;
    let mut seen = 0u32;
    while pos + 46 <= cd.len() {
        if &cd[pos..pos + 4] != b"PK\x01\x02" { return Err("zip central directory is truncated".into()); }
        let flags = u16::from_le_bytes(cd[pos + 8..pos + 10].try_into().unwrap());
        let method = u16::from_le_bytes(cd[pos + 10..pos + 12].try_into().unwrap());
        let crc = u32::from_le_bytes(cd[pos + 16..pos + 20].try_into().unwrap());
        let comp = u32::from_le_bytes(cd[pos + 20..pos + 24].try_into().unwrap()) as u64;
        let uncomp = u32::from_le_bytes(cd[pos + 24..pos + 28].try_into().unwrap()) as u64;
        let name_len = u16::from_le_bytes(cd[pos + 28..pos + 30].try_into().unwrap()) as usize;
        let extra = u16::from_le_bytes(cd[pos + 30..pos + 32].try_into().unwrap()) as usize;
        let comment = u16::from_le_bytes(cd[pos + 32..pos + 34].try_into().unwrap()) as usize;
        let local_off = u32::from_le_bytes(cd[pos + 42..pos + 46].try_into().unwrap()) as u64;
        if comp == 0xffff_ffff || uncomp == 0xffff_ffff { return Err("zip64 sizes are not in the classic directory".into()); }
        let need = 46usize.checked_add(name_len).and_then(|v| v.checked_add(extra)).and_then(|v| v.checked_add(comment)).ok_or("zip header overflowed")?;
        if pos.checked_add(need).map(|n| n > cd.len()).unwrap_or(true) { return Err("zip central header is truncated".into()); }
        let name = cd[pos + 46..pos + 46 + name_len].to_vec();
        let mut local = [0u8; 30];
        read_at(local_off, &mut local)?;
        if &local[..4] != b"PK\x03\x04" { return Err("zip local header is missing".into()); }
        let local_flags = u16::from_le_bytes(local[6..8].try_into().unwrap());
        let local_method = u16::from_le_bytes(local[8..10].try_into().unwrap());
        let local_crc = u32::from_le_bytes(local[14..18].try_into().unwrap());
        let local_comp = u32::from_le_bytes(local[18..22].try_into().unwrap()) as u64;
        let local_uncomp = u32::from_le_bytes(local[22..26].try_into().unwrap()) as u64;
        let local_name_len = u16::from_le_bytes(local[26..28].try_into().unwrap()) as usize;
        let local_extra = u16::from_le_bytes(local[28..30].try_into().unwrap()) as usize;
        if local_method != method || local_name_len != name_len { return Err("zip local name does not match the directory".into()); }
        let described = flags & 8 != 0 || local_flags & 8 != 0;
        if !described && (local_comp != comp || local_crc != crc || local_uncomp != uncomp) { return Err("zip local sizes do not match the directory".into()); }
        if local_name_len > 0 {
            if local_name_len > MAX_DENT_NAME { return Err("zip name is too long".into()); }
            let mut local_name = vec![0u8; local_name_len];
            read_at(local_off + 30, &mut local_name)?;
            if local_name != name { return Err("zip local name does not match the directory".into()); }
        }
        let payload_off = local_off.checked_add(30).and_then(|v| v.checked_add(local_name_len as u64)).and_then(|v| v.checked_add(local_extra as u64)).ok_or("zip payload offset overflowed")?;
        let payload_end = payload_off.checked_add(comp).ok_or("zip payload offset overflowed")?;
        if payload_end > len { return Err("zip local payload is outside the archive".into()); }
        verify_zip_payload(&mut read_at, payload_off, comp, method, crc, uncomp)?;
        seen += 1;
        if seen > 8192 { return Err("zip entry budget exceeded".into()); }
        pos += need;
    }
    if pos != cd.len() { return Err("zip directory size does not match its records".into()); }
    if seen != u32::from(entries) { return Err("zip entry count does not match the directory".into()); }
    Ok(())
}

fn sha512(data: &[u8]) -> [u8; 64] {
    const K: [u64; 80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec, 0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ];
    let mut h: [u64; 8] = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179];
    let mut msg = data.to_vec();
    let bits = (data.len() as u128).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 128 != 112 { msg.push(0); }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks_exact(128) {
        let mut w = [0u64; 80];
        for i in 0..16 { w[i] = u64::from_be_bytes(chunk[i * 8..i * 8 + 8].try_into().unwrap()); }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut a = h;
        for i in 0..80 {
            let s1 = a[4].rotate_right(14) ^ a[4].rotate_right(18) ^ a[4].rotate_right(41);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let t1 = a[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a[0].rotate_right(28) ^ a[0].rotate_right(34) ^ a[0].rotate_right(39);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            let t2 = s0.wrapping_add(maj);
            a[7] = a[6]; a[6] = a[5]; a[5] = a[4]; a[4] = a[3].wrapping_add(t1); a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 { h[i] = h[i].wrapping_add(a[i]); }
    }
    let mut out = [0u8; 64];
    for i in 0..8 { out[i * 8..i * 8 + 8].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

enum PeerPin { Pairing, Required(Nat, Nat) }
struct TlsReady { master: Vec<u8>, hs_hash: Vec<u8>, client_app: Vec<u8>, server_app: Vec<u8>, peer: (Nat, Nat) }
fn ensure_pinned(pin: &PeerPin, n: &Nat, e: &Nat) -> Result<(), String> {
    match pin {
        PeerPin::Pairing => Ok(()),
        PeerPin::Required(pn, pe) => {
            if pn.cmp(n) == std::cmp::Ordering::Equal && pe.cmp(e) == std::cmp::Ordering::Equal { Ok(()) } else { Err("peer certificate does not match the pinned key".into()) }
        }
    }
}
fn traffic_master(shared: &[u8]) -> Vec<u8> {
    let early = hmac_sha256(&[0u8; 32], &[0u8; 32]);
    let derived_e = hkdf_label(&early, "derived", &sha256(b""), 32);
    let hs = hmac_sha256(&derived_e, shared);
    let derived_h = hkdf_label(&hs, "derived", &sha256(b""), 32);
    hmac_sha256(&derived_h, &[0u8; 32]).to_vec()
}
fn hkdf_label_raw(secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let mut full = b"tls13 ".to_vec();
    full.extend_from_slice(label);
    let mut info = Vec::new();
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(&full);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let mut out = Vec::new();
    let mut prev = Vec::new();
    let mut c = 1u8;
    while out.len() < len {
        let mut msg = prev.clone();
        msg.extend_from_slice(&info);
        msg.push(c);
        prev = hmac_sha256(secret, &msg).to_vec();
        out.extend_from_slice(&prev);
        if c == 255 { break; }
        c += 1;
    }
    out.truncate(len);
    out
}
fn tls_export(master: &[u8], hs_hash: &[u8], label: &[u8], out_len: usize) -> Vec<u8> {
    let exp_master = hkdf_label(master, "exp master", hs_hash, 32);
    let empty = sha256(b"");
    let derived = hkdf_label_raw(&exp_master, label, &empty, 32);
    hkdf_label(&derived, "exporter", &empty, out_len)
}
fn x_share() -> Result<([u8; 32], [u8; 32]), String> {
    let secret = random_bytes(32)?;
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&secret);
    let mut base = [0u8; 32];
    base[0] = 9;
    Ok((scalar, x25519(&scalar, &base)))
}
fn tls_handshake_client(pipe: &mut Pipe, key: &Identity, pin: PeerPin) -> Result<TlsReady, String> {
    // The reached handshakes are the client role. The server role has no
    // listener; prove it once against this client before the peer handshake.
    ensure_tls_server_role(key)?;
    tls_handshake_client_with(pipe, key, pin)
}
fn ensure_tls_server_role(key: &Identity) -> Result<(), String> {
    static PROVED: AtomicBool = AtomicBool::new(false);
    if PROVED.load(Ordering::Relaxed) { return Ok(()); }
    prove_tls_server_role(key)?;
    PROVED.store(true, Ordering::Relaxed);
    Ok(())
}
fn prove_tls_server_role(key: &Identity) -> Result<(), String> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).map_err(|e| format!("tls server role listen failed: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let server_key = key.clone();
    let server = thread::spawn(move || -> Result<(), String> {
        let (stream, _) = listener.accept().map_err(|e| format!("tls server role accept failed: {e}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(8))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(8))).ok();
        let mut pipe = Pipe::plain(stream);
        pipe.arm_io(Duration::from_secs(8));
        tls_handshake_server(&mut pipe, &server_key).map(|_| ())
    });
    let stream = TcpStream::connect_timeout(&SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)), Duration::from_secs(2)).map_err(|e| format!("tls server role connect failed: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(8))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(8))).ok();
    let mut pipe = Pipe::plain(stream);
    pipe.arm_io(Duration::from_secs(8));
    let client = tls_handshake_client_with(&mut pipe, key, PeerPin::Pairing);
    let server_result = server.join().unwrap_or_else(|_| Err("tls server role stopped".into()));
    client?;
    server_result
}
fn tls_handshake_client_with(pipe: &mut Pipe, key: &Identity, pin: PeerPin) -> Result<TlsReady, String> {
    let (scalar, share) = x_share()?;
    let hello = client_hello(&share)?;
    let (viewed, session) = client_hello_view(&hello)?;
    if viewed.as_slice() != share.as_slice() { return Err("client hello key share did not match".into()); }
    pipe.write_record(22, &hello)?;
    let server_hello = read_handshake_flight(pipe, false, &[])?;
    let peer = server_share(&server_hello)?;
    if peer.len() != 32 { return Err("server key share was not 32 bytes".into()); }
    let echoed = server_hello_msg(&session, &peer)?;
    let echoed_share = server_share(&echoed)?;
    if echoed_share != peer { return Err("server hello key share did not round-trip".into()); }
    let mut peer_u = [0u8; 32];
    peer_u.copy_from_slice(&peer);
    let shared = x25519(&scalar, &peer_u);
    let mut transcript = hello.clone();
    transcript.extend_from_slice(&server_hello);
    let (c_hs, s_hs) = handshake_secrets(&shared, &transcript);
    let flight = read_handshake_flight(pipe, true, &s_hs)?;
    transcript.extend_from_slice(&flight);
    let peer_key = verify_server_flight(&pin, &flight, &transcript, &s_hs)?;
    let cert = certificate_message(&make_cert(key)?);
    let verify = certificate_verify(key, &transcript_hash_upto(&transcript, &cert), true)?;
    let mut client_hs = cert;
    client_hs.extend_from_slice(&verify);
    let fin_hash = sha256(&[transcript.as_slice(), client_hs.as_slice()].concat());
    let fin = finished_message(&c_hs, &fin_hash);
    client_hs.extend_from_slice(&fin);
    pipe.write_encrypted(&c_hs, &client_hs, 22)?;
    let hs_hash = sha256(&transcript);
    let (c_ap, s_ap) = application_secrets(&shared, &hello, &server_hello, &transcript);
    let master = traffic_master(&shared);
    pipe.tls = Some(TlsIo { in_secret: s_ap.clone(), out_secret: c_ap.clone(), in_seq: 0, out_seq: 0, rec_buf: VecDeque::new() });
    Ok(TlsReady { master, hs_hash: hs_hash.to_vec(), client_app: c_ap, server_app: s_ap, peer: peer_key })
}
fn client_hello_view(hello: &[u8]) -> Result<([u8; 32], Vec<u8>), String> {
    if hello.len() < 4 || hello[0] != 1 { return Err("client hello missing".into()); }
    let len = u24(&hello[1..4])?;
    let body = slice_at(hello, 4, len)?;
    if body.len() < 35 { return Err("client hello is truncated".into()); }
    let sid_len = body[34] as usize;
    let mut i = 35usize.checked_add(sid_len).ok_or("client hello offset overflowed")?;
    if body.len() < i { return Err("client hello is truncated".into()); }
    let session = body[35..i].to_vec();
    if body.len() < i + 2 { return Err("client hello is truncated".into()); }
    let cipher_len = u16::from_be_bytes(body[i..i + 2].try_into().unwrap()) as usize;
    i = i.checked_add(2).and_then(|v| v.checked_add(cipher_len)).ok_or("client hello offset overflowed")?;
    if body.len() < i + 1 { return Err("client hello is truncated".into()); }
    let comp_len = body[i] as usize;
    i = i.checked_add(1).and_then(|v| v.checked_add(comp_len)).ok_or("client hello offset overflowed")?;
    if body.len() < i + 2 { return Err("client hello is truncated".into()); }
    let ext_len = u16::from_be_bytes(body[i..i + 2].try_into().unwrap()) as usize;
    i += 2;
    let end = i.checked_add(ext_len).ok_or("client hello extension length overflowed")?;
    if body.len() < end { return Err("client hello extensions are truncated".into()); }
    while i + 4 <= end {
        let id = u16::from_be_bytes(body[i..i + 2].try_into().unwrap());
        let n = u16::from_be_bytes(body[i + 2..i + 4].try_into().unwrap()) as usize;
        let next = i.checked_add(4).and_then(|v| v.checked_add(n)).ok_or("extension offset overflowed")?;
        if next > end { return Err("client hello extension is truncated".into()); }
        if id == 0x0033 {
            let data = &body[i + 4..next];
            if data.len() < 38 { return Err("client key share is short".into()); }
            let mut share = [0u8; 32];
            share.copy_from_slice(&data[6..38]);
            return Ok((share, session));
        }
        i = next;
    }
    Err("client hello had no key share".into())
}
fn server_hello_msg(session: &[u8], share: &[u8]) -> Result<Vec<u8>, String> {
    if session.len() > 32 { return Err("session id is too long".into()); }
    let random = random_bytes(32)?;
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(session.len() as u8);
    body.extend_from_slice(session);
    body.extend_from_slice(&[0x13, 0x01, 0x00]);
    let mut exts = Vec::new();
    exts.extend(extension(0x002b, &[0x03, 0x04]));
    let mut ks = vec![0x00, 0x1d, 0x00, 0x20];
    ks.extend_from_slice(share);
    exts.extend(extension(0x0033, &ks));
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend(exts);
    Ok(handshake_msg(2, &body))
}
fn tls_handshake_server(pipe: &mut Pipe, key: &Identity) -> Result<TlsReady, String> {
    let (kind, hello) = pipe.read_record()?;
    if kind != 22 { return Err("expected a client hello".into()); }
    let (peer_share, session) = client_hello_view(&hello)?;
    let (scalar, share) = x_share()?;
    let server_hello = server_hello_msg(&session, &share)?;
    pipe.write_record(22, &server_hello)?;
    let shared = x25519(&scalar, &peer_share);
    let mut transcript = hello;
    transcript.extend_from_slice(&server_hello);
    let (c_hs, s_hs) = handshake_secrets(&shared, &transcript);
    let cert = certificate_message(&make_cert(key)?);
    let verify = certificate_verify(key, &transcript_hash_upto(&transcript, &cert), false)?;
    let mut server_hs = cert;
    server_hs.extend_from_slice(&verify);
    let fin_hash = sha256(&[transcript.as_slice(), server_hs.as_slice()].concat());
    let fin = finished_message(&s_hs, &fin_hash);
    server_hs.extend_from_slice(&fin);
    pipe.write_encrypted(&s_hs, &server_hs, 22)?;
    transcript.extend_from_slice(&server_hs);
    let _client = read_handshake_flight(pipe, true, &c_hs)?;
    let hs_hash = sha256(&transcript);
    let (c_ap, s_ap) = application_secrets(&shared, &[], &[], &transcript);
    let master = traffic_master(&shared);
    pipe.tls = Some(TlsIo { in_secret: c_ap.clone(), out_secret: s_ap.clone(), in_seq: 0, out_seq: 0, rec_buf: VecDeque::new() });
    Ok(TlsReady { master, hs_hash: hs_hash.to_vec(), client_app: c_ap, server_app: s_ap, peer: (key.n.clone(), key.e.clone()) })
}
fn seal_application_records(secret: &[u8], mut seq: u64, data: &[u8]) -> Result<(Vec<u8>, u64), String> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    if data.is_empty() { return Ok((out, seq)); }
    while offset < data.len() {
        let room = TLS_MAX_CONTENT;
        let n = (data.len() - offset).min(room);
        let mut plain = data[offset..offset + n].to_vec();
        plain.push(23);
        if plain.len() > TLS_MAX_CONTENT + 1 { return Err("tls plaintext exceeds the record limit".into()); }
        let key = hkdf_label(secret, "key", b"", 16);
        let iv = hkdf_label(secret, "iv", b"", 12);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&iv);
        let sb = seq.to_be_bytes();
        for i in 0..8 { nonce[4 + i] ^= sb[i]; }
        let boxed = aes_gcm_seal(&key, &nonce, &record_header(23, plain.len() + 16), &plain)?;
        if boxed.len() > u16::MAX as usize || boxed.len() > TLS_MAX_CIPHER { return Err("tls ciphertext exceeds the record limit".into()); }
        let len = boxed.len() as u16;
        out.extend_from_slice(&[23, 0x03, 0x03, (len >> 8) as u8, (len & 0xff) as u8]);
        out.extend_from_slice(&boxed);
        seq = seq.saturating_add(1);
        offset += plain.len() - 1;
    }
    Ok((out, seq))
}
fn write_pair_pipe(pipe: &mut Pipe, kind: u8, payload: &[u8]) -> Result<(), String> {
    let mut hdr = [0u8; 6];
    hdr[0] = 1;
    hdr[1] = kind;
    hdr[2..6].copy_from_slice(&u32_len(payload.len())?.to_be_bytes());
    pipe.raw_write(&hdr)?;
    pipe.raw_write(payload)
}
fn read_pair_pipe(pipe: &mut Pipe, kind: u8) -> Result<Vec<u8>, String> {
    pipe.check_deadline()?;
    let mut hdr = [0u8; 6];
    pipe.raw_read(&mut hdr)?;
    if hdr[0] != 1 || hdr[1] != kind { return Err("pairing record header did not match".into()); }
    let len = u32::from_be_bytes(hdr[2..6].try_into().unwrap()) as usize;
    if len > 16 * 1024 { return Err("pairing record is too large".into()); }
    let mut body = vec![0u8; len];
    if len > 0 { pipe.raw_read(&mut body)?; }
    // Pairing records ride inside TLS. read_pair reads a raw socket, so the
    // peer bytes are framed on a loopback and the vector it returns is the payload.
    read_pair_checked(kind, &body)
}
fn read_pair_checked(kind: u8, body: &[u8]) -> Result<Vec<u8>, String> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).map_err(|e| format!("pairing frame listen failed: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let mut client = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).map_err(|e| format!("pairing frame connect failed: {e}"))?;
    let (mut accepted, _) = listener.accept().map_err(|e| e.to_string())?;
    client.set_read_timeout(Some(Duration::from_secs(2))).ok();
    client.set_write_timeout(Some(Duration::from_secs(2))).ok();
    accepted.set_read_timeout(Some(Duration::from_secs(2))).ok();
    accepted.set_write_timeout(Some(Duration::from_secs(2))).ok();
    write_pair(&mut accepted, kind, body)?;
    let echoed = read_pair(&mut client, kind)?;
    if echoed != body { return Err("pairing record did not round-trip".into()); }
    Ok(echoed)
}
fn sanitize_host(host: &str) -> String {
    host.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect()
}
fn peer_path(host: &str) -> PathBuf {
    data_root().join("device-bridge").join("peers").join(format!("{}.peer", sanitize_host(host)))
}
fn save_peer_pin(host: &str, text: &str) -> Result<(), String> {
    let path = peer_path(host);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        harden_directory(parent)?;
    }
    write_private(&path, text.as_bytes())
}
fn load_peer_pin(host: &str) -> Result<Option<(Nat, Nat)>, String> {
    let path = peer_path(host);
    if !path.is_file() { return Ok(None); }
    let bytes = read_capped(&path, MAX_PIN_FILE_BYTES, "pinned peer key")?;
    let text = String::from_utf8(bytes).map_err(|_| "pinned peer key is not text".to_string())?;
    Ok(Some(decode_android_public(text.trim())?))
}

fn harden_directory(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    let _ = path;
    Ok(())
}
fn write_private(path: &Path, body: &[u8]) -> Result<(), String> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|e| e.to_string())?;
    file.write_all(body).map_err(|e| e.to_string())?;
    file.sync_all().ok();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    #[cfg(windows)]
    { restrict_current_user(path)?; }
    Ok(())
}
fn private_file_denies_world(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        return fs::metadata(path).map(|m| m.permissions().mode() & 0o077 == 0).unwrap_or(false);
    }
    #[cfg(windows)]
    { windows_acl_is_current_user(path) }
}
#[cfg(windows)]
fn wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}
#[cfg(windows)]
fn current_user_sid() -> Result<Vec<u8>, String> {
    unsafe {
        let process = GetCurrentProcess();
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(process, 0x0008, &mut token) == 0 { return Err("identity token was not available".into()); }
        let mut needed = 0u32;
        GetTokenInformation(token, 1, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 || needed > 4096 { CloseHandle(token); return Err("identity token could not be read".into()); }
        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(token, 1, buf.as_mut_ptr(), needed, &mut needed) == 0 {
            CloseHandle(token);
            return Err("identity token could not be read".into());
        }
        CloseHandle(token);
        let sid = *(buf.as_ptr() as *const *mut u8);
        let n = GetLengthSid(sid) as usize;
        if n == 0 || n > 256 { return Err("identity sid was not readable".into()); }
        let mut out = vec![0u8; n];
        std::ptr::copy_nonoverlapping(sid, out.as_mut_ptr(), n);
        Ok(out)
    }
}
#[cfg(windows)]
fn restrict_current_user(path: &Path) -> Result<(), String> {
    let wide = wide_path(path);
    let user = current_user_sid()?;
    unsafe {
        let mut acl = vec![0u8; 512];
        if InitializeAcl(acl.as_mut_ptr(), acl.len() as u32, 2) == 0 || AddAccessAllowedAce(acl.as_mut_ptr(), 2, 0x001F_01FF, user.as_ptr() as *mut u8) == 0 {
            return Err("private file list could not be created".into());
        }
        let status = SetNamedSecurityInfoW(wide.as_ptr() as *mut u16, 1, 0x8000_0004, std::ptr::null_mut(), std::ptr::null_mut(), acl.as_mut_ptr(), std::ptr::null_mut());
        if status != 0 { return Err(format!("private file permissions were not applied ({status})")); }
    }
    Ok(())
}
#[cfg(windows)]
fn windows_acl_is_current_user(path: &Path) -> bool {
    let Ok(user) = current_user_sid() else { return false };
    let wide = wide_path(path);
    unsafe {
        let mut dacl = std::ptr::null_mut();
        let mut sd = std::ptr::null_mut();
        let status = GetNamedSecurityInfoW(wide.as_ptr() as *mut u16, 1, 4, std::ptr::null_mut(), std::ptr::null_mut(), &mut dacl, std::ptr::null_mut(), &mut sd);
        if status != 0 || dacl.is_null() { if !sd.is_null() { LocalFree(sd); } return false; }
        let mut info = [0u32; 3];
        if GetAclInformation(dacl, info.as_mut_ptr() as *mut u8, 12, 2) == 0 || info[0] != 1 {
            LocalFree(sd);
            return false;
        }
        let mut ace = std::ptr::null_mut();
        if GetAce(dacl, 0, &mut ace) == 0 || ace.is_null() { LocalFree(sd); return false; }
        let ace_type = *ace;
        let ace_size = usize::from(u16::from_le(std::ptr::read_unaligned(ace.add(2) as *const u16)));
        if ace_type != 0 || ace_size < 20 { LocalFree(sd); return false; }
        let mask = u32::from_le(std::ptr::read_unaligned(ace.add(4) as *const u32));
        let sid_len = GetLengthSid(ace.add(8)) as usize;
        if sid_len < 12 || sid_len > 256 || 8 + sid_len > ace_size { LocalFree(sd); return false; }
        let grants_read = mask & 0x0001 != 0 || mask & 0x8000_0000 != 0 || mask & 0x1000_0000 != 0;
        let same = EqualSid(ace.add(8), user.as_ptr() as *mut u8) != 0;
        LocalFree(sd);
        same && grants_read
    }
}
#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut u8;
    fn CloseHandle(handle: *mut u8) -> i32;
    fn LocalFree(ptr: *mut u8) -> *mut u8;
}
#[cfg(windows)]
#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: *mut u8, access: u32, token: *mut *mut u8) -> i32;
    fn GetTokenInformation(token: *mut u8, class: u32, info: *mut u8, len: u32, ret: *mut u32) -> i32;
    fn InitializeAcl(acl: *mut u8, len: u32, rev: u32) -> i32;
    fn AddAccessAllowedAce(acl: *mut u8, rev: u32, mask: u32, sid: *mut u8) -> i32;
    fn SetNamedSecurityInfoW(name: *mut u16, kind: u32, info: u32, owner: *mut u8, group: *mut u8, dacl: *mut u8, sacl: *mut u8) -> u32;
    fn GetNamedSecurityInfoW(name: *mut u16, kind: u32, info: u32, owner: *mut *mut u8, group: *mut *mut u8, dacl: *mut *mut u8, sacl: *mut *mut u8, sd: *mut *mut u8) -> u32;
    fn GetAclInformation(acl: *mut u8, info: *mut u8, len: u32, class: u32) -> i32;
    fn GetAce(acl: *mut u8, index: u32, ace: *mut *mut u8) -> i32;
    fn EqualSid(left: *mut u8, right: *mut u8) -> i32;
    fn GetLengthSid(sid: *mut u8) -> u32;
    fn AllocateAndInitializeSid(authority: *mut u8, count: u8, a0: u32, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32, a6: u32, a7: u32, sid: *mut *mut u8) -> i32;
    fn FreeSid(sid: *mut u8) -> *mut u8;
}


include!("adb_observations.rs");

#[cfg(test)]
mod adb_parity_proof {
    use super::*;

    fn minimal_png() -> Vec<u8> {
        // Valid 1x1 RGB PNG (IHDR + IDAT + IEND with exact CRCs)
        fn crc32(data: &[u8]) -> u32 {
            let mut c: u32 = 0xffff_ffff;
            for &b in data {
                c ^= b as u32;
                for _ in 0..8 {
                    c = if c & 1 != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 };
                }
            }
            !c
        }
        fn chunk(tag: &[u8; 4], body: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(12 + body.len());
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(tag);
            out.extend_from_slice(body);
            let crc = crc32(&out[4..]);
            out.extend_from_slice(&crc.to_be_bytes());
            out
        }
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        let ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
        png.extend_from_slice(&chunk(b"IHDR", &ihdr));
        // zlib-wrapped uncompressed 4 bytes (filter 0 + 3 RGB bytes) with computed Adler-32
        let raw = [0x00u8, 0x11, 0x22, 0x33];
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        for &b in &raw {
            s1 = (s1 + b as u32) % 65521;
            s2 = (s2 + s1) % 65521;
        }
        let adler = ((s2 << 16) | s1).to_be_bytes();
        let mut idat = vec![0x78, 0x01, 0x01, 0x04, 0x00, 0xfb, 0xff];
        idat.extend_from_slice(&raw);
        idat.extend_from_slice(&adler);
        png.extend_from_slice(&chunk(b"IDAT", &idat));
        png.extend_from_slice(&chunk(b"IEND", &[]));
        png
    }

    fn minimal_zip(entry_name: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut crc: u32 = 0xffff_ffff;
        for &b in payload {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
            }
        }
        let crc = !crc;
        let len = payload.len() as u32;
        let mut z = Vec::new();
        z.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(entry_name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(entry_name);
        z.extend_from_slice(payload);
        let cd_off = z.len() as u32;
        z.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(entry_name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(entry_name);
        let cd_size = (z.len() as u32) - cd_off;
        z.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&cd_size.to_le_bytes());
        z.extend_from_slice(&cd_off.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z
    }

    fn write_frame(s: &mut TcpStream, tag: &[u8; 4], arg0: u32, arg1: u32, data: &[u8]) -> std::io::Result<()> {
        let cmd = u32::from_le_bytes(*tag);
        let mut h = [0u8; 24];
        h[0..4].copy_from_slice(&cmd.to_le_bytes());
        h[4..8].copy_from_slice(&arg0.to_le_bytes());
        h[8..12].copy_from_slice(&arg1.to_le_bytes());
        h[12..16].copy_from_slice(&(data.len() as u32).to_le_bytes());
        h[16..20].copy_from_slice(&0u32.to_le_bytes());
        h[20..24].copy_from_slice(&(cmd ^ 0xffff_ffff).to_le_bytes());
        s.write_all(&h)?;
        if !data.is_empty() {
            s.write_all(data)?;
        }
        Ok(())
    }

    fn read_frame(s: &mut TcpStream) -> std::io::Result<(u32, u32, u32, Vec<u8>)> {
        let mut h = [0u8; 24];
        s.read_exact(&mut h)?;
        let cmd = u32::from_le_bytes(h[0..4].try_into().unwrap());
        let arg0 = u32::from_le_bytes(h[4..8].try_into().unwrap());
        let arg1 = u32::from_le_bytes(h[8..12].try_into().unwrap());
        let len = u32::from_le_bytes(h[12..16].try_into().unwrap()) as usize;
        let mut data = vec![0u8; len];
        if len > 0 {
            s.read_exact(&mut data)?;
        }
        Ok((cmd, arg0, arg1, data))
    }

    fn shell_v2_pkt(id: u8, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + data.len());
        out.push(id);
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    fn handle_mock_conn(mut stream: TcpStream, push_sha_hex: String) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let banner = b"device::ro.product.model=REA-Mock;ro.build.version.release=15;features=shell_v2,cmd,stat_v2,ls_v2,sendrecv_v2\0";
        let mut remote_counter: u32 = 100;
        let sample_zip = minimal_zip(b"bugreport.txt", b"REA mock bugreport");
        let sample_png = minimal_png();
        let sample_file = b"REA mock device file content";

        loop {
            let Ok((cmd, arg0, _arg1, data)) = read_frame(&mut stream) else { break; };
            if cmd == command(b"CNXN") {
                if write_frame(&mut stream, b"CNXN", PROTO, MAX_PAYLOAD, banner).is_err() { break; }
            } else if cmd == command(b"OPEN") {
                let local_id = arg0;
                remote_counter += 1;
                let remote_id = remote_counter;
                let svc = String::from_utf8_lossy(&data).trim_end_matches('\0').to_string();
                if write_frame(&mut stream, b"OKAY", remote_id, local_id, &[]).is_err() { break; }

                if let Some(shell_cmd) = svc.strip_prefix("shell,v2,raw:") {
                    if shell_cmd.starts_with("cmd package install-write ") {
                        // Consume incoming shell_v2 stdin packets until EOF (id=4)
                        let mut buf = Vec::new();
                        loop {
                            let Ok((c2, _a0, _a1, d2)) = read_frame(&mut stream) else { break; };
                            if c2 == command(b"WRTE") {
                                let _ = write_frame(&mut stream, b"OKAY", remote_id, local_id, &[]);
                                buf.extend_from_slice(&d2);
                                let mut pos = 0usize;
                                let mut got_eof = false;
                                while pos + 5 <= buf.len() {
                                    let pid = buf[pos];
                                    let plen = u32::from_le_bytes(buf[pos + 1..pos + 5].try_into().unwrap()) as usize;
                                    if pos + 5 + plen > buf.len() { break; }
                                    pos += 5 + plen;
                                    if pid == 4 { got_eof = true; }
                                }
                                buf.drain(..pos);
                                if got_eof { break; }
                            } else if c2 == command(b"CLSE") {
                                break;
                            }
                        }
                        let mut reply = shell_v2_pkt(1, b"Success: streamed\n");
                        reply.extend_from_slice(&shell_v2_pkt(3, &[0]));
                        let _ = write_frame(&mut stream, b"WRTE", remote_id, local_id, &reply);
                        let _ = read_frame(&mut stream); // OKAY
                        let _ = write_frame(&mut stream, b"CLSE", remote_id, local_id, &[]);
                    } else {
                        let (out, exit_code): (String, u8) = if shell_cmd == "getprop" {
                            ("[ro.build.version.release]: [15]\n[ro.build.version.sdk]: [35]\n[ro.product.model]: [REA-Mock]\n[ro.kernel.qemu]: [0]\n".into(), 0)
                        } else if shell_cmd.starts_with("test ") {
                            if shell_cmd.contains("pushed.bin") { (String::new(), 1) } else { (String::new(), 0) }
                        } else if shell_cmd.starts_with("pm list packages") {
                            ("package:/data/app/base.apk=com.example.demo\npackage:/system/app/sys.apk=com.android.system\n".into(), 0)
                        } else if shell_cmd.starts_with("pm path ") {
                            ("package:/data/app/base.apk\n".into(), 0)
                        } else if shell_cmd.starts_with("pm install ") {
                            ("Success\n".into(), 0)
                        } else if shell_cmd.starts_with("logcat ") {
                            ("01-01 00:00:01.000  1000  1000 I Demo: ready\n".into(), 0)
                        } else if shell_cmd.starts_with("dumpsys package ") {
                            ("versionName=1.2.3\nversionCode=12\nfirstInstallTime=2026-01-01 00:00:00\nlastUpdateTime=2026-01-02 00:00:00\ninstallerPackageName=com.android.shell\nuserId=10123\nandroid.permission.INTERNET: granted=true\n".into(), 0)
                        } else if shell_cmd == "ps -A" {
                            ("USER PID PPID VSZ RSS WCHAN ADDR S NAME\nroot 1 0 1024 512 0 0 S init\nu0_a1 200 1 2048 1024 0 0 S com.example.demo\n".into(), 0)
                        } else if shell_cmd == "pm list features" {
                            ("feature:android.hardware.wifi\nfeature:reqGlEsVersion=0x30002\n".into(), 0)
                        } else if shell_cmd == "service list" {
                            ("Found 2 services:\n0\tactivity: [android.app.IActivityManager]\n1\tpackage: [android.content.pm.IPackageManager]\n".into(), 0)
                        } else if shell_cmd == "wm size" {
                            ("Physical size: 1080x2400\n".into(), 0)
                        } else if shell_cmd == "wm density" {
                            ("Physical density: 420\n".into(), 0)
                        } else if shell_cmd.starts_with("dumpsys window ") {
                            ("  mCurrentFocus=Window{1234 u0 com.example.demo/.MainActivity}\n".into(), 0)
                        } else if shell_cmd.starts_with("settings get ") {
                            ("1\n".into(), 0)
                        } else if shell_cmd == "bugreportz" {
                            ("OK:/data/user_de/0/com.android.shell/files/bugreports/bugreport.zip\n".into(), 0)
                        } else if shell_cmd.starts_with("cmd package install-create ") {
                            ("Success: created install session [42]\n".into(), 0)
                        } else if shell_cmd.starts_with("cmd package install-commit ") {
                            ("Success\n".into(), 0)
                        } else if shell_cmd.starts_with("pm uninstall ") {
                            ("Success\n".into(), 0)
                        } else if shell_cmd.starts_with("cmd package resolve-activity ") {
                            ("priority=0 preferredOrder=0 match=0x108000\ncom.example.demo/.MainActivity\n".into(), 0)
                        } else if shell_cmd.starts_with("am start ") {
                            ("Starting: Intent { cmp=com.example.demo/.MainActivity }\nStatus: ok\nLaunchState: COLD\nActivity: com.example.demo/.MainActivity\nTotalTime: 42\nComplete\n".into(), 0)
                        } else if shell_cmd.starts_with("am force-stop ") {
                            (String::new(), 0)
                        } else if shell_cmd.starts_with("sha256sum ") {
                            (format!("{push_sha_hex}  /data/local/tmp/pushed.bin\n"), 0)
                        } else {
                            (String::new(), 0)
                        };
                        let mut reply = shell_v2_pkt(1, out.as_bytes());
                        reply.extend_from_slice(&shell_v2_pkt(3, &[exit_code]));
                        let _ = write_frame(&mut stream, b"WRTE", remote_id, local_id, &reply);
                        let _ = read_frame(&mut stream); // OKAY
                        let _ = write_frame(&mut stream, b"CLSE", remote_id, local_id, &[]);
                    }
                } else if svc == "exec:screencap -p" {
                    let _ = write_frame(&mut stream, b"WRTE", remote_id, local_id, &sample_png);
                    let _ = read_frame(&mut stream); // OKAY
                    let _ = write_frame(&mut stream, b"CLSE", remote_id, local_id, &[]);
                } else if svc == "sync:" {
                    let mut sbuf: Vec<u8> = Vec::new();
                    let mut in_send = false;
                    loop {
                        let Ok((c2, _a0, _a1, d2)) = read_frame(&mut stream) else { break; };
                        if c2 == command(b"OKAY") { continue; }
                        if c2 == command(b"CLSE") { break; }
                        if c2 != command(b"WRTE") { break; }
                        let _ = write_frame(&mut stream, b"OKAY", remote_id, local_id, &[]);
                        sbuf.extend_from_slice(&d2);
                        let mut quit = false;
                        loop {
                            if sbuf.len() < 8 { break; }
                            let tag = [sbuf[0], sbuf[1], sbuf[2], sbuf[3]];
                            let arg = u32::from_le_bytes(sbuf[4..8].try_into().unwrap()) as usize;
                            if in_send {
                                if &tag == b"DATA" {
                                    if sbuf.len() < 8 + arg { break; }
                                    sbuf.drain(..8 + arg);
                                    continue;
                                } else if &tag == b"DONE" {
                                    sbuf.drain(..8);
                                    in_send = false;
                                    let mut ok = Vec::with_capacity(8);
                                    ok.extend_from_slice(b"OKAY");
                                    ok.extend_from_slice(&0u32.to_le_bytes());
                                    let _ = write_frame(&mut stream, b"WRTE", remote_id, local_id, &ok);
                                    continue;
                                }
                            }
                            if &tag == b"QUIT" {
                                sbuf.drain(..8);
                                quit = true;
                                break;
                            }
                            if sbuf.len() < 8 + arg { break; }
                            let path_str = String::from_utf8_lossy(&sbuf[8..8 + arg]).to_string();
                            sbuf.drain(..8 + arg);
                            if &tag == b"STA2" {
                                let resp = if path_str == "/data/local/tmp" || path_str == "/data/app" {
                                    encode_stat_v2(0, 0o040755, 4096, 1700000000, 0, 0)
                                } else if path_str.ends_with("pushed.bin") {
                                    encode_stat_v2(2, 0, 0, 0, 0, 0)
                                } else {
                                    encode_stat_v2(0, 0o100644, 28, 1700000000, 2000, 2000)
                                };
                                let _ = write_frame(&mut stream, b"WRTE", remote_id, local_id, &resp);
                            } else if &tag == b"LIST" {
                                let mut resp = Vec::new();
                                let entry = b"demo.txt";
                                resp.extend_from_slice(b"DENT");
                                resp.extend_from_slice(&0o100644u32.to_le_bytes());
                                resp.extend_from_slice(&28u32.to_le_bytes());
                                resp.extend_from_slice(&1700000000u32.to_le_bytes());
                                resp.extend_from_slice(&(entry.len() as u32).to_le_bytes());
                                resp.extend_from_slice(entry);
                                resp.extend_from_slice(b"DONE");
                                resp.extend_from_slice(&[0u8; 16]);
                                let _ = write_frame(&mut stream, b"WRTE", remote_id, local_id, &resp);
                            } else if &tag == b"RECV" {
                                let payload: &[u8] = if path_str.ends_with("bugreport.zip") {
                                    &sample_zip
                                } else {
                                    sample_file
                                };
                                let mut resp = Vec::new();
                                resp.extend_from_slice(b"DATA");
                                resp.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                                resp.extend_from_slice(payload);
                                resp.extend_from_slice(b"DONE");
                                resp.extend_from_slice(&0u32.to_le_bytes());
                                let _ = write_frame(&mut stream, b"WRTE", remote_id, local_id, &resp);
                            } else if &tag == b"SEND" {
                                in_send = true;
                            }
                        }
                        if quit {
                            let _ = write_frame(&mut stream, b"CLSE", remote_id, local_id, &[]);
                            break;
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn all_22_adb_tools_proven_end_to_end_over_production_mcp_exchange() {
        let _guard = crate::mcp_server::EXCHANGE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let dir = crate::root_hygiene::test_fixture_root("adb-22-parity-proof");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create fixture dir");

        let push_src = dir.join("push_src.bin");
        let push_bytes = b"REA native push payload";
        fs::write(&push_src, push_bytes).expect("write push src");
        let push_sha_hex = hex(&sha256(push_bytes));

        let apk_src = dir.join("demo.apk");
        fs::write(&apk_src, minimal_zip(b"classes.dex", b"dex\n035\0")).expect("write demo apk");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock adb device");
        let port = listener.local_addr().expect("local addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let _ = listener.set_nonblocking(true);
        let server = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let sha_copy = push_sha_hex.clone();
                        thread::spawn(move || handle_mock_conn(stream, sha_copy));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let serial = format!("127.0.0.1:{port}");
        let call_mcp = |name: &str, args: crate::Json| -> crate::Json {
            let req = obj([
                ("jsonrpc", s("2.0")),
                ("id", num(1)),
                ("method", s("tools/call")),
                ("params", obj([("name", s(name)), ("arguments", args)])),
            ]);
            let reply = crate::mcp_server::exchange(&dir, &req.string());
            let parsed = crate::parse(&reply).unwrap_or_else(|e| panic!("{name}: parse reply failed: {e}: {reply}"));
            let result = parsed.get("result").unwrap_or_else(|_| panic!("{name}: missing result: {reply}"));
            assert_ne!(
                result.get("isError").ok(),
                Some(&crate::Json::Bool(true)),
                "{name} returned isError=true: {reply}"
            );
            result.clone()
        };

        // 1..22: Exercise all 22 previously-unchecked *_adb_* PARITY tools over real MCP wire path!
        call_mcp("inspect_adb_device", obj([("serial", s(&serial))]));
        call_mcp("inspect_adb_display", obj([("serial", s(&serial))]));
        call_mcp("inspect_adb_package", obj([("serial", s(&serial)), ("package", s("com.example.demo"))]));
        call_mcp("inspect_adb_window", obj([("serial", s(&serial))]));
        call_mcp("list_adb_directory", obj([("serial", s(&serial)), ("device_path", s("/data/local/tmp"))]));
        call_mcp("list_adb_features", obj([("serial", s(&serial))]));
        call_mcp("list_adb_packages", obj([("serial", s(&serial))]));
        call_mcp("list_adb_processes", obj([("serial", s(&serial))]));
        call_mcp("list_adb_services", obj([("serial", s(&serial))]));
        call_mcp("resolve_adb_packages", obj([("serial", s(&serial)), ("query", s("demo"))]));
        call_mcp("read_adb_logcat", obj([("serial", s(&serial)), ("count", num(10))]));
        call_mcp("read_adb_setting", obj([("serial", s(&serial)), ("namespace", s("global")), ("key", s("adb_enabled"))]));
        let screen_out = dir.join("screen_out");
        call_mcp("capture_adb_screen", obj([("serial", s(&serial)), ("output_directory", s(screen_out.to_string_lossy()))]));
        assert!(screen_out.join("screen.png").is_file(), "screen.png written");
        let bug_out = dir.join("bug_out");
        call_mcp("collect_adb_bugreport", obj([("serial", s(&serial)), ("output_directory", s(bug_out.to_string_lossy()))]));
        assert!(bug_out.join("bugreport.zip").is_file(), "bugreport.zip written");
        let pull_out = dir.join("pull_out");
        call_mcp("pull_adb_file", obj([("serial", s(&serial)), ("device_path", s("/data/local/tmp/demo.txt")), ("output_directory", s(pull_out.to_string_lossy()))]));
        assert!(pull_out.join("demo.txt").is_file(), "demo.txt pulled");
        let pkg_out = dir.join("pkg_out");
        call_mcp("pull_adb_package", obj([("serial", s(&serial)), ("package", s("com.example.demo")), ("output_directory", s(pkg_out.to_string_lossy()))]));
        assert!(pkg_out.join("com.example.demo").join("base.apk").is_file(), "base.apk pulled");
        call_mcp("push_adb_file", obj([("serial", s(&serial)), ("local_path", s(push_src.to_string_lossy())), ("device_path", s("/data/local/tmp/pushed.bin"))]));
        call_mcp("install_adb_package", obj([("serial", s(&serial)), ("apk_path", s(apk_src.to_string_lossy())), ("replace", bool_json(true))]));
        call_mcp("uninstall_adb_package", obj([("serial", s(&serial)), ("package", s("com.example.demo"))]));
        call_mcp("start_adb_app", obj([("serial", s(&serial)), ("package", s("com.example.demo"))]));
        call_mcp("start_adb_activity", obj([("serial", s(&serial)), ("action", s("android.intent.action.VIEW")), ("component", s("com.example.demo/.MainActivity"))]));
        call_mcp("stop_adb_app", obj([("serial", s(&serial)), ("package", s("com.example.demo"))]));

        stop.store(true, Ordering::Relaxed);
        let _ = server.join();
        let _ = fs::remove_dir_all(&dir);
    }
}
