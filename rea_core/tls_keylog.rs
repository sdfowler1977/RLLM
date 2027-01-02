//! TLS 1.2 and TLS 1.3 record recovery from a key log, plus QUIC initial secrets.
//! Research: RFC 5246, RFC 5288, RFC 6066, RFC 6655, RFC 7905, RFC 8442, RFC 8446, RFC 9846,
//! RFC 5869, RFC 5116, RFC 3610, RFC 8439, RFC 9001, RFC 9369, RFC 2104,
//! FIPS 180-4, FIPS 197, NIST SP 800-38C, NIST SP 800-38D.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const MAX_KEYLOG_BYTES: usize = 16 * 1024 * 1024;
const MAX_KEYLOG_LINES: usize = 65_536;
const MAX_SECRET_BYTES: usize = 64;
const MAX_UNHEX_DIGITS: usize = 1_048_576;
const MAX_TLS_RECORDS: usize = 65_536;
const MAX_HANDSHAKE_BYTES: usize = 1024 * 1024;
const MAX_HANDSHAKE_MESSAGES: usize = 4_096;
const MAX_SNI_NAMES: usize = 32;
const MAX_AEAD_BYTES: usize = 1024 * 1024;
const MAX_TLS_RECORD_BYTES: usize = 18_432;
const MAX_TLS13_RECORD_BYTES: usize = 16_640;
const MAX_QUIC_DCID_BYTES: usize = 20;
const RECOVERY_BUDGET: Duration = Duration::from_secs(30);
const EXTERNAL_PSK: [u8; 32] = [0x0b; 32];
const EXTERNAL_IDENTITY: &[u8] = b"local-psk";

pub const TOOLS: &[&str] = &[
    "verify_quic_header_protection",
    "verify_tls13_external_psk",
];

pub fn call(tool: &str, args: &crate::Json) -> Result<crate::Json, String> {
    match tool {
        "verify_quic_header_protection" => verify_quic_header_protection(args),
        "verify_tls13_external_psk" => verify_tls13_external_psk(args),
        _ => Err(format!(
            "{tool} is not dispatched here. TLS recovery runs inside inspect_pcap_capture and inspect_packet_capture when keylog_path is set."
        )),
    }
}

fn json_object(fields: Vec<(&str, crate::Json)>) -> crate::Json {
    crate::Json::Obj(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<crate::JsonObject>())
}

fn json_text(value: impl AsRef<str>) -> crate::Json {
    crate::Json::Str(value.as_ref().to_owned())
}

fn json_bool(value: bool) -> crate::Json {
    crate::Json::Bool(value)
}

fn json_array(values: Vec<crate::Json>) -> crate::Json {
    crate::Json::Arr(values)
}

fn arg_text<'a>(args: &'a crate::Json, key: &str) -> Result<Option<&'a str>, String> {
    match args {
        crate::Json::Obj(map) => match map.get(key) {
            None | Some(crate::Json::Null) => Ok(None),
            Some(value) => value.text().map(Some).map_err(|e| format!("{key}: {e}")),
        },
        _ => Err(format!("{key}: expected an object of arguments.")),
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&sha256(data))
}

/// Remove QUIC header protection in place and return the packet-number length.
pub fn quic_protect_header(
    packet: &mut [u8], pn_offset: usize, dcid: &[u8], from_client: bool, version: u32,
) -> Result<usize, String> {
    let mask = quic_header_mask(packet, pn_offset, dcid, from_client, version)?;
    let pn_len = (packet[0] & 0x03) as usize + 1;
    apply_quic_header_mask(packet, pn_offset, &mask, pn_len)?;
    Ok(pn_len)
}

pub fn quic_unprotect_header(
    packet: &mut [u8], pn_offset: usize, dcid: &[u8], from_client: bool, version: u32,
) -> Result<usize, String> {
    let mask = quic_header_mask(packet, pn_offset, dcid, from_client, version)?;
    let long = packet[0] & 0x80 != 0;
    packet[0] ^= mask[0] & if long { 0x0f } else { 0x1f };
    let pn_len = (packet[0] & 0x03) as usize + 1;
    let Some(end) = pn_offset.checked_add(pn_len) else {
        return Err("QUIC packet number is truncated.".into());
    };
    if end > packet.len() {
        return Err("QUIC packet number is truncated.".into());
    }
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    Ok(pn_len)
}

fn quic_header_mask(
    packet: &[u8], pn_offset: usize, dcid: &[u8], from_client: bool, version: u32,
) -> Result<[u8; 16], String> {
    let sample_end = match pn_offset.checked_add(20) {
        Some(end) => end,
        None => return Err("QUIC header sample is outside the datagram.".into()),
    };
    if packet.is_empty() || sample_end > packet.len() {
        return Err("QUIC header sample is outside the datagram.".into());
    }
    let hp = quic_header_protection(dcid, from_client, version)?;
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&packet[pn_offset + 4..sample_end]);
    aes_encrypt(&hp, &sample)
}

fn apply_quic_header_mask(packet: &mut [u8], pn_offset: usize, mask: &[u8; 16], pn_len: usize) -> Result<(), String> {
    let Some(end) = pn_offset.checked_add(pn_len) else {
        return Err("QUIC packet number is truncated.".into());
    };
    if end > packet.len() {
        return Err("QUIC packet number is truncated.".into());
    }
    let long = packet[0] & 0x80 != 0;
    packet[0] ^= mask[0] & if long { 0x0f } else { 0x1f };
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    Ok(())
}

pub const QUIC_VERSION_1: u32 = 1;
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;

/// Initial secrets for one direction. `secret` is the client or server initial secret.
pub struct QuicInitialKeys {
    pub initial_secret: Vec<u8>,
    pub secret: Vec<u8>,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub hp: [u8; 16],
}

/// Key, IV, header-protection key, and the secret used after a key update.
pub struct QuicProtectionKeys {
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub hp: Vec<u8>,
    pub next_secret: Vec<u8>,
}

fn quic_version_label(version: u32, stem: &str) -> Result<String, String> {
    let prefix = match version {
        QUIC_VERSION_1 => "quic",
        QUIC_VERSION_2 => "quicv2",
        _ => return Err(format!("QUIC version {version:#x} has no header-protection salt.")),
    };
    Ok(format!("{prefix} {stem}"))
}

fn quic_initial_salt(version: u32) -> Result<Vec<u8>, String> {
    let published = match version {
        QUIC_VERSION_1 => "38762cf7f55934b34d179ae6a4c80cadccbb7f0a",
        QUIC_VERSION_2 => "0dede3def700a6db819381be6e269dcbf9bd2ed9",
        _ => return Err(format!("QUIC version {version:#x} has no header-protection salt.")),
    };
    unhex(published)
}

fn quic_expand(secret: &[u8], version: u32, stem: &str, len: usize) -> Result<Vec<u8>, String> {
    let hash = hash_for_secret_len(secret)?;
    hkdf_expand_label(hash, secret, &quic_version_label(version, stem)?, b"", len)
}

/// Expand a traffic or integrity secret with the version's key, iv, hp, and ku labels.
pub fn quic_protection_keys(secret: &[u8], version: u32, key_len: usize) -> Result<QuicProtectionKeys, String> {
    Ok(QuicProtectionKeys {
        key: quic_expand(secret, version, "key", key_len)?,
        iv: quic_expand(secret, version, "iv", 12)?,
        hp: quic_expand(secret, version, "hp", key_len)?,
        next_secret: quic_expand(secret, version, "ku", secret.len())?,
    })
}

/// Initial key, IV, and header-protection key. Version 2 uses its own salt and `quicv2` labels.
pub fn quic_initial_keys(dcid: &[u8], from_client: bool, version: u32) -> Result<QuicInitialKeys, String> {
    if dcid.len() > MAX_QUIC_DCID_BYTES {
        return Err(format!(
            "QUIC destination connection ID is {} bytes and a long header accepts at most {MAX_QUIC_DCID_BYTES}.",
            dcid.len()
        ));
    }
    let salt = quic_initial_salt(version)?;
    let initial_secret = hkdf_extract(Dig::Sha256, &salt, dcid);
    let direction = if from_client { "client in" } else { "server in" };
    let secret = hkdf_expand_label(Dig::Sha256, &initial_secret, direction, b"", 32)?;
    let keys = quic_protection_keys(&secret, version, 16)?;
    if keys.hp.len() != 16 {
        return Err("QUIC initial header protection is 16 bytes.".into());
    }
    let mut hp = [0u8; 16];
    hp.copy_from_slice(&keys.hp);
    Ok(QuicInitialKeys { initial_secret, secret, key: keys.key, iv: keys.iv, hp })
}

/// Header-protection key for a QUIC initial packet.
pub fn quic_header_protection(dcid: &[u8], from_client: bool, version: u32) -> Result<[u8; 16], String> {
    Ok(quic_initial_keys(dcid, from_client, version)?.hp)
}

/// Craft one deterministic QUIC packet for the header-protection round trip.
/// The long form follows the Initial layout dissect.rs parses (header byte, version,
/// connection ids, zero-length token, one-byte length varint); the short form carries
/// the destination connection id and starts the packet number at byte 1 plus its length.
/// The length field declares the sealed remainder so the 20-byte sample fits exactly.
fn craft_quic_round_trip_packet(version: u32, long: bool, pn_len: usize, dcid: &[u8], pn: &[u8]) -> (Vec<u8>, usize) {
    let mut packet = Vec::new();
    let pn_offset;
    if long {
        // Long header, fixed bit set, Initial type: 0b00 for version 1, 0b01 for version 2,
        // the mapping quic_number_space uses to place the packet in the Initial space.
        let long_type: u8 = if version == QUIC_VERSION_2 { 0b01 } else { 0b00 };
        packet.push(0x80 | 0x40 | (long_type << 4) | ((pn_len - 1) as u8));
        packet.extend_from_slice(&version.to_be_bytes());
        packet.push(dcid.len() as u8);
        packet.extend_from_slice(dcid);
        packet.push(8);
        packet.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        packet.push(0x00);
        packet.push(20);
        pn_offset = packet.len();
    } else {
        packet.push(0x40 | ((pn_len - 1) as u8));
        packet.extend_from_slice(dcid);
        pn_offset = packet.len();
    }
    packet.extend_from_slice(&pn[..pn_len]);
    while packet.len() < pn_offset + 20 {
        packet.push(0xa5);
    }
    (packet, pn_offset)
}

/// Deterministic connection id for one round-trip case, distinct per case so each
/// case derives its own header-protection key.
fn quic_round_trip_dcid(version: u32, long: bool, pn_len: usize, case: usize) -> Vec<u8> {
    (0u8..8).map(|i| {
        (case as u8)
            .wrapping_mul(0x11)
            .wrapping_add(i.wrapping_mul(0x37))
            .wrapping_add((version & 0xff) as u8)
            .wrapping_add(if long { 0x5a } else { 0xa5 })
            .wrapping_add((pn_len as u8).wrapping_mul(3))
    }).collect()
}

/// Prove the QUIC header-protection pair by round trip: craft a packet, protect it in
/// the encrypt direction with quic_protect_header, capture the protected bytes, then
/// unprotect them in the decrypt direction with quic_unprotect_header — the same call
/// inspect_pcap_capture and inspect_packet_capture make — and compare. Both QUIC
/// versions, both header forms, packet-number lengths 1 through 4, and both directions
/// are exercised. The header-protection sample never overlaps the packet-number bytes,
/// so every case must return the original header bytes and both directions must agree
/// on the packet-number length.
pub fn verify_quic_header_protection(_args: &crate::Json) -> Result<crate::Json, String> {
    let mut results: Vec<crate::Json> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    let mut case = 0usize;
    for version in [QUIC_VERSION_1, QUIC_VERSION_2] {
        for long in [true, false] {
            for pn_len in 1usize..=4 {
                for from_client in [true, false] {
                    case += 1;
                    let dcid = quic_round_trip_dcid(version, long, pn_len, case);
                    let pn: Vec<u8> = (0..pn_len)
                        .map(|i| ((case as u32).wrapping_mul(0x9e37_79b1) ^ ((i as u32).wrapping_mul(0x2545_f491)) ^ (version ^ (pn_len as u32))) as u8)
                        .collect();
                    let (packet, pn_offset) = craft_quic_round_trip_packet(version, long, pn_len, &dcid, &pn);
                    let original = packet.clone();
                    let mut protected = packet.clone();
                    let protected_pn_len = quic_protect_header(&mut protected, pn_offset, &dcid, from_client, version)?;
                    let mut captured = protected.clone();
                    let unprotected_pn_len = quic_unprotect_header(&mut captured, pn_offset, &dcid, from_client, version)?;
                    let header_restored = captured == original;
                    let lengths_agree = protected_pn_len == unprotected_pn_len && protected_pn_len == pn_len;
                    let protection_changed_header = protected != original;
                    let initial_keys = quic_initial_keys(&dcid, from_client, version)?;
                    let opposite_keys = quic_initial_keys(&dcid, !from_client, version)?;
                    let rotated_keys = quic_protection_keys(&initial_keys.secret, version, 16)?;
                    let initial_secret_derived = initial_keys.initial_secret.len() == 32
                        && initial_keys.initial_secret != initial_keys.secret;
                    let direction_secret_derived = initial_keys.secret.len() == 32;
                    let rotation_secret_derived =
                        rotated_keys.next_secret.len() == initial_keys.secret.len();
                    let directions_hold_distinct_keys = initial_keys.secret != opposite_keys.secret
                        && initial_keys.hp != opposite_keys.hp;
                    if !initial_secret_derived {
                        failures.push(format!(
                            "case {case}: the initial secret was not derived as a distinct 32-byte secret"
                        ));
                    }
                    if !direction_secret_derived {
                        failures.push(format!(
                            "case {case}: the direction secret was not derived as a 32-byte secret"
                        ));
                    }
                    if !rotation_secret_derived {
                        failures.push(format!(
                            "case {case}: the rotated secret is not the length of the direction secret"
                        ));
                    }
                    if !directions_hold_distinct_keys {
                        failures.push(format!(
                            "case {case}: the two directions do not hold distinct secrets"
                        ));
                    }
                    if !header_restored {
                        failures.push(format!(
                            "case {case}: the unprotected packet did not return the original bytes"
                        ));
                    }
                    if !lengths_agree {
                        failures.push(format!(
                            "case {case}: packet-number lengths disagree ({protected_pn_len} protected, {unprotected_pn_len} unprotected, {pn_len} crafted)"
                        ));
                    }
                    if !protection_changed_header {
                        failures.push(format!("case {case}: header protection left the packet unchanged"));
                    }
                    results.push(json_object(vec![
                        ("case", crate::Json::Num(case.to_string())),
                        ("version", json_text(format!("{version:#x}"))),
                        ("form", json_text(if long { "long" } else { "short" })),
                        ("direction", json_text(if from_client { "client-to-server" } else { "server-to-client" })),
                        ("packet_number_length", crate::Json::Num(pn_len.to_string())),
                        ("packet_number_length_agrees", json_bool(lengths_agree)),
                        ("header_bytes_restored", json_bool(header_restored)),
                        ("protection_changed_header", json_bool(protection_changed_header)),
                    ]));
                }
            }
        }
    }
    Ok(json_object(vec![
        ("verification", json_text(if failures.is_empty() { "complete" } else { "failed" })),
        ("encrypt_direction", json_text("quic_protect_header")),
        ("decrypt_direction", json_text("quic_unprotect_header")),
        ("cases", crate::Json::Num(case.to_string())),
        ("all_round_trips_matched", json_bool(failures.is_empty())),
        ("results", json_array(results)),
        ("failures", json_array(failures.into_iter().map(json_text).collect())),
    ]))
}

pub struct TlsRecovery {
    pub version: Option<&'static str>,
    pub sni: Vec<String>,
    pub client_data: Vec<u8>,
    pub server_data: Vec<u8>,
    pub limitations: Vec<String>,
    pub decrypted_records: u64,
}

pub struct Tls13Recording {
    pub client_to_server: Vec<u8>,
    pub server_to_client: Vec<u8>,
    pub keylog: String,
    pub sni: String,
    pub client_plaintext: Vec<u8>,
    pub server_plaintext: Vec<u8>,
    pub observations: Tls13Observations,
}

/// What the recorded exchange established, carried out of the run so the verifier
/// reports what was observed instead of asserting a constant.
pub struct Tls13Observations {
    /// The server verified the client's pre-shared-key binder.
    pub binder_verified: bool,
    /// The client verified the server's Finished against the transcript.
    pub server_finished_verified: bool,
    /// The server verified the client's Finished against the transcript.
    pub client_finished_verified: bool,
    /// Both peers observed byte-identical flights.
    pub peers_observed_same_flights: bool,
    /// The key-log recovery reproduced the offered plaintext.
    pub keylog_recovery_matched_plaintext: bool,
    /// The recovered session carried the requested server name.
    pub server_name_recovered: bool,
    /// The recovered handshake used TLS 1.3.
    pub tls13_recovered: bool,
}

/// What the client established about the server's flight.
pub struct Tls13ClientFacts {
    /// The client verified the server's Finished against the transcript.
    pub server_finished_verified: bool,
}

/// What the server established about the client's flight.
pub struct Tls13ServerFacts {
    /// The server verified the client's pre-shared-key binder.
    pub binder_verified: bool,
    /// The server verified the client's Finished against the transcript.
    pub client_finished_verified: bool,
}

/// Speak one TLS 1.3 external-PSK exchange on loopback and return the bytes each side received.
/// Each peer generates its own random, parses the peer's handshake, and checks Finished.
/// The pre-shared key and identity are the provisioned defaults.
pub fn record_tls13_loopback(
    sni: &str,
    client_plain: &[u8],
    server_plain: &[u8],
) -> Result<Tls13Recording, String> {
    record_tls13_loopback_with(sni, client_plain, server_plain, &EXTERNAL_PSK, EXTERNAL_IDENTITY)
}

/// The same exchange with a caller-supplied external pre-shared key and identity.
/// The key never travels on the wire: the client proves possession with a binder
/// computed over the key, and both sides derive their traffic keys from it alone.
pub fn record_tls13_loopback_with(
    sni: &str,
    client_plain: &[u8],
    server_plain: &[u8],
    psk: &[u8],
    identity: &[u8],
) -> Result<Tls13Recording, String> {
    if psk.is_empty() {
        return Err("The external pre-shared key is empty.".into());
    }
    if identity.is_empty() {
        return Err("The external PSK identity is empty.".into());
    }
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("Loopback listen failed: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let sni_for_server = sni.to_string();
    let expect_client = client_plain.to_vec();
    let server_plain_owned = server_plain.to_vec();
    let psk_owned = psk.to_vec();
    let identity_owned = identity.to_vec();
    let server = thread::spawn(move || {
        serve_tls13(
            listener,
            &sni_for_server,
            &expect_client,
            &server_plain_owned,
            &psk_owned,
            &identity_owned,
        )
    });
    let client_result = connect_tls13(port, sni, client_plain, server_plain, psk, identity);
    let server_result = server.join().map_err(|_| "Loopback server thread stopped".to_string())?;
    let (from_client, server_sent, server_facts) = server_result?;
    let (client_sent, from_server, keylog, client_facts) = client_result?;
    let peers_observed_same_flights = from_client == client_sent && from_server == server_sent;
    if !peers_observed_same_flights {
        return Err("Loopback peers did not observe the same TLS flights.".into());
    }
    let recovered = recover_tls(&from_client, &from_server, &keylog);
    let keylog_recovery_matched_plaintext =
        recovered.client_data == client_plain && recovered.server_data == server_plain;
    if !keylog_recovery_matched_plaintext {
        return Err(format!(
            "Loopback TLS 1.3 plaintext did not match the key log ({} / {})",
            recovered.limitations.join("; "),
            hex(&recovered.client_data)
        ));
    }
    let server_name_recovered = recovered.sni.iter().any(|name| name == sni);
    if !server_name_recovered {
        return Err("Loopback server name was not recovered".into());
    }
    let tls13_recovered = recovered.version == Some("1.3");
    if !tls13_recovered {
        return Err("Loopback recovery did not report a TLS 1.3 handshake.".into());
    }
    // The recorded flights must open with the hellos the exchange negotiated, so the
    // recovery is anchored to the same messages the peers verified.
    let (client_records, _) = split_records(&from_client);
    let (server_records, _) = split_records(&from_server);
    let client_hello_first = client_records
        .first()
        .map(|rec| rec.kind == 22 && record_has_client_hello(&rec.body))
        .unwrap_or(false);
    if !client_hello_first {
        return Err("The recorded client flight did not begin with a ClientHello.".into());
    }
    let server_hello_first = server_records
        .first()
        .map(|rec| rec.kind == 22 && record_has_server_hello(&rec.body))
        .unwrap_or(false);
    if !server_hello_first {
        return Err("The recorded server flight did not begin with a ServerHello.".into());
    }
    Ok(Tls13Recording {
        client_to_server: from_client,
        server_to_client: from_server,
        keylog,
        sni: sni.to_string(),
        client_plaintext: client_plain.to_vec(),
        server_plaintext: server_plain.to_vec(),
        observations: Tls13Observations {
            binder_verified: server_facts.binder_verified,
            server_finished_verified: client_facts.server_finished_verified,
            client_finished_verified: server_facts.client_finished_verified,
            peers_observed_same_flights,
            keylog_recovery_matched_plaintext,
            server_name_recovered,
            tls13_recovered,
        },
    })
}

const MAX_EXTERNAL_PSK_BYTES: usize = 64;
const MAX_EXTERNAL_IDENTITY_BYTES: usize = 200;
const MAX_LOOPBACK_SNI_BYTES: usize = 200;
const MAX_LOOPBACK_PLAINTEXT_BYTES: usize = 4096;

/// Run one TLS 1.3 external pre-shared key exchange and verify it end to end.
/// The pre-shared key is provisioned out of band and never travels on the wire:
/// the client proves possession with a binder computed over the key, and both
/// sides derive every traffic key from it alone. Without `pre_shared_key_hex`
/// the provisioned default key is used. The answer carries the recorded flights,
/// the key log, the recovered plaintexts, and the verification facts; every one
/// of them is only reported because the exchange itself checked it.
fn verify_tls13_external_psk(args: &crate::Json) -> Result<crate::Json, String> {
    let supplied_psk = arg_text(args, "pre_shared_key_hex")?;
    let (psk, psk_source) = match supplied_psk {
        Some(text) => {
            let bytes = unhex(text).map_err(|e| format!("pre_shared_key_hex: {e}"))?;
            if bytes.is_empty() {
                return Err("pre_shared_key_hex: the external pre-shared key is empty.".into());
            }
            if bytes.len() > MAX_EXTERNAL_PSK_BYTES {
                return Err(format!(
                    "pre_shared_key_hex: the external pre-shared key is {} bytes and at most {MAX_EXTERNAL_PSK_BYTES} are accepted.",
                    bytes.len()
                ));
            }
            (bytes, "caller-supplied")
        }
        None => (EXTERNAL_PSK.to_vec(), "provisioned default"),
    };
    let identity_owned: Vec<u8> = match arg_text(args, "external_identity")? {
        Some(text) => {
            if text.is_empty() {
                return Err("external_identity must not be empty.".into());
            }
            if text.len() > MAX_EXTERNAL_IDENTITY_BYTES {
                return Err(format!(
                    "external_identity is {} bytes and at most {MAX_EXTERNAL_IDENTITY_BYTES} are accepted.",
                    text.len()
                ));
            }
            text.as_bytes().to_vec()
        }
        None => EXTERNAL_IDENTITY.to_vec(),
    };
    let sni_owned: String = match arg_text(args, "server_name")? {
        Some(text) => {
            if text.is_empty() {
                return Err("server_name must not be empty.".into());
            }
            if text.len() > MAX_LOOPBACK_SNI_BYTES {
                return Err(format!(
                    "server_name is {} bytes and at most {MAX_LOOPBACK_SNI_BYTES} are accepted.",
                    text.len()
                ));
            }
            text.to_string()
        }
        None => "external-psk.localhost".to_string(),
    };
    let client_plain: Vec<u8> = match arg_text(args, "client_plaintext")? {
        Some(text) => {
            if text.len() > MAX_LOOPBACK_PLAINTEXT_BYTES {
                return Err(format!(
                    "client_plaintext is {} bytes and at most {MAX_LOOPBACK_PLAINTEXT_BYTES} are accepted.",
                    text.len()
                ));
            }
            text.as_bytes().to_vec()
        }
        None => b"client plaintext over an external pre-shared key".to_vec(),
    };
    let server_plain: Vec<u8> = match arg_text(args, "server_plaintext")? {
        Some(text) => {
            if text.len() > MAX_LOOPBACK_PLAINTEXT_BYTES {
                return Err(format!(
                    "server_plaintext is {} bytes and at most {MAX_LOOPBACK_PLAINTEXT_BYTES} are accepted.",
                    text.len()
                ));
            }
            text.as_bytes().to_vec()
        }
        None => b"server plaintext over an external pre-shared key".to_vec(),
    };
    let psk_is_default = psk.as_slice() == EXTERNAL_PSK.as_slice();
    let identity_is_default = identity_owned.as_slice() == EXTERNAL_IDENTITY;
    let recording = if psk_is_default && identity_is_default {
        record_tls13_loopback(&sni_owned, &client_plain, &server_plain)?
    } else {
        record_tls13_loopback_with(&sni_owned, &client_plain, &server_plain, &psk, &identity_owned)?
    };
    Ok(json_object(vec![
        ("verification", json_text("complete")),
        ("cipher_suite", json_text("TLS_AES_128_GCM_SHA256")),
        ("external_psk_source", json_text(psk_source)),
        ("external_psk_hex", json_text(hex(&psk))),
        ("external_identity", json_text(String::from_utf8_lossy(&identity_owned))),
        ("server_name", json_text(&recording.sni)),
        ("client_to_server_hex", json_text(hex(&recording.client_to_server))),
        ("server_to_client_hex", json_text(hex(&recording.server_to_client))),
        ("keylog", json_text(&recording.keylog)),
        ("client_plaintext", json_text(String::from_utf8_lossy(&recording.client_plaintext))),
        ("server_plaintext", json_text(String::from_utf8_lossy(&recording.server_plaintext))),
        ("checks", json_object(vec![
            ("external_psk_binder_verified", json_bool(recording.observations.binder_verified)),
            ("server_finished_verified", json_bool(recording.observations.server_finished_verified)),
            ("client_finished_verified", json_bool(recording.observations.client_finished_verified)),
            ("peers_observed_same_flights", json_bool(recording.observations.peers_observed_same_flights)),
            ("keylog_recovery_matched_plaintext", json_bool(recording.observations.keylog_recovery_matched_plaintext)),
            ("server_name_recovered", json_bool(recording.observations.server_name_recovered)),
            ("tls13_recovered", json_bool(recording.observations.tls13_recovered)),
        ])),
    ]))
}

pub fn recover_tls(client_to_server: &[u8], server_to_client: &[u8], keylog: &str) -> TlsRecovery {
    let keys = parse_keylog(keylog);
    let mut state = HsState::default();
    scan_clear(client_to_server, &mut state);
    scan_clear(server_to_client, &mut state);
    let mut out = TlsRecovery {
        version: state.version,
        sni: state.sni.clone(),
        client_data: Vec::new(),
        server_data: Vec::new(),
        limitations: keys.warnings,
        decrypted_records: 0,
    };
    out.limitations.extend(state.warnings.clone());
    if state.client_random.is_none() {
        if !client_to_server.is_empty() || !server_to_client.is_empty() {
            out.limitations.push("No client hello was read, so no key-log secret can be selected.".into());
        }
        return out;
    }
    let cr = hex(&state.client_random.unwrap());
    // The two directions use independent keys and sequence numbers, so they run together.
    let (client_side, server_side) = std::thread::scope(|scope| {
        let client = scope.spawn(|| open_side(client_to_server, true, &state, &keys.secrets, &cr));
        let server = scope.spawn(|| open_side(server_to_client, false, &state, &keys.secrets, &cr));
        (client.join(), server.join())
    });
    apply_side(&mut out, true, client_side);
    apply_side(&mut out, false, server_side);
    out
}

fn apply_side(
    out: &mut TlsRecovery,
    is_client: bool,
    joined: std::thread::Result<Result<SideOpen, String>>,
) {
    match joined {
        Ok(Ok(side)) => {
            out.decrypted_records = out.decrypted_records.saturating_add(side.opened);
            if is_client { out.client_data = side.data; } else { out.server_data = side.data; }
            out.limitations.extend(side.limitations);
        }
        Ok(Err(error)) => out.limitations.push(error),
        Err(_) => out.limitations.push(if is_client {
            "TLS recovery is partial: the client side stopped before it finished.".into()
        } else {
            "TLS recovery is partial: the server side stopped before it finished.".into()
        }),
    }
}

fn fresh_bytes() -> [u8; 32] {
    static NONCE: AtomicU64 = AtomicU64::new(1);
    let n = NONCE.fetch_add(1, Ordering::Relaxed);
    let tick = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut block = Vec::with_capacity(40);
    block.extend_from_slice(&n.to_le_bytes());
    block.extend_from_slice(&tick.to_le_bytes());
    block.extend_from_slice(&n.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
    sha256(&block)
}

fn configure_sock(sock: &TcpStream) -> Result<(), String> {
    sock.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    Ok(())
}

fn read_tls_record(sock: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut hdr = [0u8; 5];
    sock.read_exact(&mut hdr).map_err(|e| format!("TLS record header read failed: {e}"))?;
    if hdr[1] != 0x03 { return Err("TLS record version is not 3.x.".into()); }
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_TLS13_RECORD_BYTES { return Err("A TLS 1.3 record is larger than 16640 bytes.".into()); }
    let mut body = vec![0u8; len];
    sock.read_exact(&mut body).map_err(|e| format!("TLS record body read failed: {e}"))?;
    let mut out = Vec::with_capacity(5 + len);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&body);
    Ok(out)
}

fn write_tls(sock: &mut TcpStream, bytes: &[u8]) -> Result<(), String> {
    sock.write_all(bytes).map_err(|e| format!("TLS record write failed: {e}"))
}

fn tls_record_from_bytes(bytes: &[u8]) -> Result<TlsRecord, String> {
    if bytes.len() < 5 { return Err("TLS record is truncated.".into()); }
    let len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    if bytes.len() != 5 + len { return Err("TLS record length does not match its header.".into()); }
    Ok(TlsRecord {
        kind: bytes[0],
        version: u16::from_be_bytes([bytes[1], bytes[2]]),
        body: bytes[5..].to_vec(),
    })
}

fn external_binder(psk: &[u8], truncated_hello: &[u8]) -> Result<Vec<u8>, String> {
    let early = hkdf_extract(Dig::Sha256, &[0u8; 32], psk);
    let binder_key = derive_secret(&early, "ext binder", &sha256(b""))?;
    let finished_key = hkdf_expand_label(Dig::Sha256, &binder_key, "finished", b"", 32)?;
    Ok(hmac(Dig::Sha256, &finished_key, &sha256(truncated_hello)))
}

fn finished_verify(base: &[u8], transcript: &[u8]) -> Result<Vec<u8>, String> {
    let key = hkdf_expand_label(Dig::Sha256, base, "finished", b"", 32)?;
    Ok(hmac(Dig::Sha256, &key, &sha256(transcript)))
}

fn handshake_traffic(psk: &[u8], ch: &[u8], sh: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
    let early = hkdf_extract(Dig::Sha256, &[0u8; 32], psk);
    let ch_sh = sha256(&[ch, sh].concat());
    let derived_e = derive_secret(&early, "derived", &sha256(b""))?;
    let handshake_secret = hkdf_extract(Dig::Sha256, &derived_e, &[0u8; 32]);
    let client_hs = derive_secret(&handshake_secret, "c hs traffic", &ch_sh)?;
    let server_hs = derive_secret(&handshake_secret, "s hs traffic", &ch_sh)?;
    Ok((client_hs, server_hs, handshake_secret))
}

fn application_traffic(handshake_secret: &[u8], ch: &[u8], sh: &[u8], server_hs_plain: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let transcript = sha256(&[ch, sh, server_hs_plain].concat());
    let derived_h = derive_secret(handshake_secret, "derived", &sha256(b""))?;
    let master = hkdf_extract(Dig::Sha256, &derived_h, &[0u8; 32]);
    Ok((
        derive_secret(&master, "c ap traffic", &transcript)?,
        derive_secret(&master, "s ap traffic", &transcript)?,
    ))
}

fn keylog_text(client_random: &[u8], client_hs: &[u8], server_hs: &[u8], client_ap: &[u8], server_ap: &[u8]) -> String {
    let cr = hex(client_random);
    format!(
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET {cr} {}\nSERVER_HANDSHAKE_TRAFFIC_SECRET {cr} {}\nCLIENT_TRAFFIC_SECRET_0 {cr} {}\nSERVER_TRAFFIC_SECRET_0 {cr} {}\n",
        hex(client_hs), hex(server_hs), hex(client_ap), hex(server_ap)
    )
}

fn split_handshake(data: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, String> {
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < data.len() {
        if data.len().saturating_sub(i) < 4 { return Err("Handshake message is truncated.".into()); }
        let kind = data[i];
        let len = u24(&data[i + 1..i + 4]);
        let Some(header) = i.checked_add(4) else { return Err("Handshake message is truncated.".into()); };
        let Some(end) = header.checked_add(len) else { return Err("Handshake message is truncated.".into()); };
        if end > data.len() { return Err("Handshake message is truncated.".into()); }
        if out.len() >= MAX_HANDSHAKE_MESSAGES {
            return Err(format!("Handshake recovery is partial: the message budget is {MAX_HANDSHAKE_MESSAGES}."));
        }
        out.push((kind, data[i + 4..end].to_vec()));
        i = end;
    }
    Ok(out)
}

fn connect_tls13(
    port: u16,
    sni: &str,
    client_plain: &[u8],
    server_plain: &[u8],
    psk: &[u8],
    identity: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, String, Tls13ClientFacts), String> {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("Loopback connect failed: {e}"))?;
    configure_sock(&sock)?;
    let random = fresh_bytes();
    let sid = fresh_bytes();
    let (partial, binder_at) = client_hello_message(&random, &sid, sni, identity)?;
    let binder = external_binder(psk, &partial[..binder_at])?;
    let mut ch = partial;
    let binder_pos = ch.len() - 32;
    ch[binder_pos..].copy_from_slice(&binder);
    let mut sent = record(22, &ch);
    write_tls(&mut sock, &sent)?;
    let sh_rec = read_tls_record(&mut sock)?;
    let ccs = read_tls_record(&mut sock)?;
    let hs_rec = read_tls_record(&mut sock)?;
    if ccs.first() != Some(&20) { return Err("Server did not send ChangeCipherSpec.".into()); }
    if sh_rec.first() != Some(&22) { return Err("ServerHello record is missing.".into()); }
    let mut received = Vec::new();
    received.extend_from_slice(&sh_rec);
    received.extend_from_slice(&ccs);
    received.extend_from_slice(&hs_rec);
    let sh = sh_rec[5..].to_vec();
    accept_server_hello(&sh, &ch)?;
    let (client_hs, server_hs, handshake_secret) = handshake_traffic(psk, &ch, &sh)?;
    let (skey, siv) = traffic_key_iv(Dig::Sha256, &server_hs, 16)?;
    let hs_tls = tls_record_from_bytes(&hs_rec)?;
    let (content, server_hs_plain) = open_tls13(&skey, &siv, 0, &hs_tls, AeadKind::Aes128)?;
    if content != 22 { return Err("Server handshake flight was not handshake data.".into()); }
    if !loopback_handshake_is_expected(&server_hs_plain) {
        return Err("The server flight did not carry the handshake messages the loopback expects.".into());
    }
    let messages = split_handshake(&server_hs_plain)?;
    if messages.len() != 2 || messages[0].0 != 8 || messages[1].0 != 20 {
        return Err("Server flight was not EncryptedExtensions and Finished.".into());
    }
    let ee_end = 4 + messages[0].1.len();
    let expect_fin = finished_verify(&server_hs, &[&ch[..], &sh[..], &server_hs_plain[..ee_end]].concat())?;
    if !tags_equal(&expect_fin, &messages[1].1) {
        return Err("Server Finished did not match the transcript.".into());
    }
    let server_finished_verified = true;
    let (client_ap, server_ap) = application_traffic(&handshake_secret, &ch, &sh, &server_hs_plain)?;
    let client_verify = finished_verify(&client_hs, &[&ch[..], &sh[..], &server_hs_plain[..]].concat())?;
    let client_finished = handshake(20, &client_verify);
    if !loopback_handshake_is_expected(&client_finished) {
        return Err("The client Finished did not carry the handshake messages the loopback expects.".into());
    }
    let (ckey, civ) = traffic_key_iv(Dig::Sha256, &client_hs, 16)?;
    let (c_app_key, c_app_iv) = traffic_key_iv(Dig::Sha256, &client_ap, 16)?;
    let (s_app_key, s_app_iv) = traffic_key_iv(Dig::Sha256, &server_ap, 16)?;
    let client_fin_rec = seal_tls13(&ckey, &civ, 0, &client_finished, 22)?;
    let client_app_rec = seal_tls13(&c_app_key, &c_app_iv, 0, client_plain, 23)?;
    let ccs_rec = record(20, &[0x01]);
    write_tls(&mut sock, &ccs_rec)?;
    write_tls(&mut sock, &client_fin_rec)?;
    write_tls(&mut sock, &client_app_rec)?;
    sent.extend_from_slice(&ccs_rec);
    sent.extend_from_slice(&client_fin_rec);
    sent.extend_from_slice(&client_app_rec);
    let app_rec = read_tls_record(&mut sock)?;
    received.extend_from_slice(&app_rec);
    let app_tls = tls_record_from_bytes(&app_rec)?;
    let (app_content, app_plain) = open_tls13(&s_app_key, &s_app_iv, 0, &app_tls, AeadKind::Aes128)?;
    if app_content != 23 || app_plain != server_plain {
        return Err("Server application data did not match the offered plaintext.".into());
    }
    let keylog = keylog_text(&random, &client_hs, &server_hs, &client_ap, &server_ap);
    Ok((sent, received, keylog, Tls13ClientFacts { server_finished_verified }))
}

fn serve_tls13(
    listener: TcpListener,
    sni: &str,
    client_plain: &[u8],
    server_plain: &[u8],
    psk: &[u8],
    identity: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, Tls13ServerFacts), String> {
    let (mut sock, _) = listener.accept().map_err(|e| format!("Loopback accept failed: {e}"))?;
    configure_sock(&sock)?;
    let ch_rec = read_tls_record(&mut sock)?;
    if ch_rec.first() != Some(&22) { return Err("ClientHello record is missing.".into()); }
    let ch = ch_rec[5..].to_vec();
    validate_client_hello(&ch, sni, psk, identity)?;
    // validate_client_hello ends with the binder comparison, so the client's proof of
    // possession of the pre-shared key has been verified here.
    let binder_verified = true;
    let random = fresh_bytes();
    let sh = server_hello_message(&random, &ch);
    let (client_hs, server_hs, handshake_secret) = handshake_traffic(psk, &ch, &sh)?;
    let ee = handshake(8, &0u16.to_be_bytes());
    let server_verify = finished_verify(&server_hs, &[&ch[..], &sh[..], &ee[..]].concat())?;
    let server_finished = handshake(20, &server_verify);
    let mut server_hs_plain = ee;
    server_hs_plain.extend_from_slice(&server_finished);
    if !loopback_handshake_is_expected(&server_hs_plain) {
        return Err("The server flight did not carry the handshake messages the loopback expects.".into());
    }
    let (client_ap, server_ap) = application_traffic(&handshake_secret, &ch, &sh, &server_hs_plain)?;
    let (skey, siv) = traffic_key_iv(Dig::Sha256, &server_hs, 16)?;
    let server_hs_rec = seal_tls13(&skey, &siv, 0, &server_hs_plain, 22)?;
    let sh_rec = record(22, &sh);
    let ccs = record(20, &[0x01]);
    write_tls(&mut sock, &sh_rec)?;
    write_tls(&mut sock, &ccs)?;
    write_tls(&mut sock, &server_hs_rec)?;
    let mut sent = sh_rec;
    sent.extend_from_slice(&ccs);
    sent.extend_from_slice(&server_hs_rec);
    let client_ccs = read_tls_record(&mut sock)?;
    let fin_rec = read_tls_record(&mut sock)?;
    let app_rec = read_tls_record(&mut sock)?;
    if client_ccs.first() != Some(&20) { return Err("Client did not send ChangeCipherSpec.".into()); }
    let mut received = ch_rec;
    received.extend_from_slice(&client_ccs);
    received.extend_from_slice(&fin_rec);
    received.extend_from_slice(&app_rec);
    let (ckey, civ) = traffic_key_iv(Dig::Sha256, &client_hs, 16)?;
    let fin_tls = tls_record_from_bytes(&fin_rec)?;
    let (fin_content, fin_plain) = open_tls13(&ckey, &civ, 0, &fin_tls, AeadKind::Aes128)?;
    if fin_content != 22 { return Err("Client Finished was not handshake data.".into()); }
    if !loopback_handshake_is_expected(&fin_plain) {
        return Err("The client Finished flight did not carry the handshake messages the loopback expects.".into());
    }
    let expect = finished_verify(&client_hs, &[&ch[..], &sh[..], &server_hs_plain[..]].concat())?;
    let msgs = split_handshake(&fin_plain)?;
    if msgs.len() != 1 || msgs[0].0 != 20 || !tags_equal(&expect, &msgs[0].1) {
        return Err("Client Finished did not match the transcript.".into());
    }
    let client_finished_verified = true;
    let (cakey, caiv) = traffic_key_iv(Dig::Sha256, &client_ap, 16)?;
    let app_tls = tls_record_from_bytes(&app_rec)?;
    let (app_content, app_plain) = open_tls13(&cakey, &caiv, 0, &app_tls, AeadKind::Aes128)?;
    if app_content != 23 || app_plain != client_plain {
        return Err("Client application data did not match the offered plaintext.".into());
    }
    let (sakey, saiv) = traffic_key_iv(Dig::Sha256, &server_ap, 16)?;
    let server_app_rec = seal_tls13(&sakey, &saiv, 0, server_plain, 23)?;
    write_tls(&mut sock, &server_app_rec)?;
    sent.extend_from_slice(&server_app_rec);
    sock.shutdown(Shutdown::Both).ok();
    Ok((received, sent, Tls13ServerFacts { binder_verified, client_finished_verified }))
}

fn accept_server_hello(msg: &[u8], client_hello: &[u8]) -> Result<(), String> {
    if msg.len() < 4 || msg[0] != 2 { return Err("ServerHello is missing.".into()); }
    let blen = u24(&msg[1..4]);
    if msg.len() != 4 + blen { return Err("ServerHello length does not match its header.".into()); }
    let body = &msg[4..];
    if body.len() < 38 || client_hello.len() < 71 || client_hello[38] != 32 {
        return Err("ServerHello is truncated.".into());
    }
    let sid_len = body[34] as usize;
    if sid_len != 32 || 35 + sid_len + 3 > body.len() { return Err("ServerHello session id is truncated.".into()); }
    if &body[35..35 + sid_len] != &client_hello[39..71] {
        return Err("ServerHello did not echo the client session id.".into());
    }
    let mut i = 35 + sid_len;
    if u16::from_be_bytes([body[i], body[i + 1]]) != 0x1301 {
        return Err("ServerHello selected an unexpected cipher.".into());
    }
    i += 3;
    if i + 2 > body.len() { return Err("ServerHello extensions are truncated.".into()); }
    let ext_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    if i + ext_len != body.len() { return Err("ServerHello extension length does not match.".into()); }
    let end = body.len();
    let mut saw_version = false;
    let mut saw_psk = false;
    while i + 4 <= end {
        let kind = u16::from_be_bytes([body[i], body[i + 1]]);
        let len = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        i += 4;
        if i + len > end { return Err("ServerHello extension is truncated.".into()); }
        let data = &body[i..i + len];
        i += len;
        if kind == 0x002b && data == [0x03, 0x04] { saw_version = true; }
        if kind == 0x0029 && data == [0x00, 0x00] { saw_psk = true; }
    }
    if i != end { return Err("ServerHello extensions are not aligned.".into()); }
    if !saw_version { return Err("ServerHello did not select TLS 1.3.".into()); }
    if !saw_psk { return Err("ServerHello did not select the offered PSK.".into()); }
    Ok(())
}

fn validate_client_hello(hello: &[u8], expected_sni: &str, psk: &[u8], identity: &[u8]) -> Result<(), String> {
    if hello.len() < 4 || hello[0] != 1 { return Err("ClientHello is missing.".into()); }
    let blen = u24(&hello[1..4]);
    if hello.len() != 4 + blen { return Err("ClientHello length does not match its header.".into()); }
    let body = &hello[4..];
    if body.len() < 39 { return Err("ClientHello is truncated.".into()); }
    let mut i = 34usize;
    let sid = body[i] as usize;
    i += 1 + sid;
    if i + 2 > body.len() { return Err("ClientHello ciphers are truncated.".into()); }
    let cs_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    if i + cs_len + 1 > body.len() { return Err("ClientHello ciphers are truncated.".into()); }
    let offered = body[i..i + cs_len].chunks(2).any(|suite| suite == [0x13, 0x01]);
    if !offered { return Err("ClientHello does not offer the negotiated suite.".into()); }
    i += cs_len;
    let comp = body[i] as usize;
    i += 1 + comp;
    if i + 2 > body.len() { return Err("ClientHello extensions are truncated.".into()); }
    let ext_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    if i + ext_len != body.len() { return Err("ClientHello extension length does not match.".into()); }
    let exts_end = i + ext_len;
    let mut has_tls13 = false;
    let mut has_psk_ke = false;
    let mut sni_ok = false;
    let mut psk_at: Option<usize> = None;
    let mut psk_len = 0usize;
    while i + 4 <= exts_end {
        let kind = u16::from_be_bytes([body[i], body[i + 1]]);
        let len = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        i += 4;
        if i + len > exts_end { return Err("ClientHello extension is truncated.".into()); }
        let data = &body[i..i + len];
        let data_at = i;
        i += len;
        match kind {
            0 => {
                let listed = host_names_from_sni(data).ok_or_else(|| "ClientHello server name is malformed.".to_string())?;
                if listed.truncated {
                    return Err(format!("ClientHello server name list exceeds {MAX_SNI_NAMES} names."));
                }
                if listed.rejected {
                    return Err("ClientHello server name is not an ASCII DNS name.".into());
                }
                sni_ok = listed.names.iter().any(|name| name == expected_sni);
            }
            0x002b => {
                if !data.is_empty() {
                    let n = data[0] as usize;
                    if 1 + n == data.len() && data[1..].chunks(2).any(|v| v == [0x03, 0x04]) { has_tls13 = true; }
                }
            }
            0x002d => {
                if !data.is_empty() {
                    let n = data[0] as usize;
                    if 1 + n == data.len() && data[1..].contains(&0) { has_psk_ke = true; }
                }
            }
            0x0029 => { psk_at = Some(data_at); psk_len = len; }
            _ => {}
        }
    }
    if i != exts_end { return Err("ClientHello extensions are not aligned.".into()); }
    if !has_tls13 { return Err("ClientHello does not offer TLS 1.3.".into()); }
    if !has_psk_ke { return Err("ClientHello does not offer external PSK.".into()); }
    if !sni_ok { return Err("ClientHello server name did not match.".into()); }
    let data_at = psk_at.ok_or_else(|| "ClientHello has no external PSK.".to_string())?;
    if data_at + psk_len != exts_end { return Err("PreSharedKey must be the last ClientHello extension.".into()); }
    let data = &body[data_at..data_at + psk_len];
    if data.len() < 4 { return Err("ClientHello PSK is truncated.".into()); }
    let id_len_total = u16::from_be_bytes([data[0], data[1]]) as usize;
    if 2 + id_len_total + 2 > data.len() { return Err("ClientHello PSK identities are truncated.".into()); }
    let ids = &data[2..2 + id_len_total];
    let binders_len = u16::from_be_bytes([data[2 + id_len_total], data[3 + id_len_total]]) as usize;
    if 4 + id_len_total + binders_len != data.len() { return Err("ClientHello PSK binders do not fill the extension.".into()); }
    if ids.len() < 6 { return Err("ClientHello PSK identity is truncated.".into()); }
    let ident_len = u16::from_be_bytes([ids[0], ids[1]]) as usize;
    if 2 + ident_len + 4 != ids.len() { return Err("ClientHello PSK identity length does not match.".into()); }
    if &ids[2..2 + ident_len] != identity { return Err("ClientHello PSK identity was not accepted.".into()); }
    let binders = &data[4 + id_len_total..];
    if binders.first().copied() != Some(32) || binders.len() != 33 { return Err("ClientHello PSK binder must be 32 bytes.".into()); }
    let binders_at = 4 + data_at + 2 + id_len_total;
    let expect = external_binder(psk, &hello[..binders_at])?;
    if !tags_equal(&expect, &binders[1..]) { return Err("ClientHello PSK binder did not match the transcript.".into()); }
    Ok(())
}

fn client_hello_message(random: &[u8; 32], sid: &[u8; 32], sni: &str, identity: &[u8]) -> Result<(Vec<u8>, usize), String> {
    if sni.len() > 200 || identity.len() > 200 {
        return Err("Server name or identity is too long".into());
    }
    let mut sni_body = Vec::new();
    let host = sni.as_bytes();
    let list_len = (3 + host.len()) as u16;
    sni_body.extend_from_slice(&list_len.to_be_bytes());
    sni_body.push(0);
    sni_body.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(host);
    let versions = vec![2, 0x03, 0x04];
    let modes = vec![1, 0];
    let mut identities = Vec::new();
    identities.extend_from_slice(&(identity.len() as u16).to_be_bytes());
    identities.extend_from_slice(identity);
    identities.extend_from_slice(&0u32.to_be_bytes());
    let mut id_field = Vec::new();
    id_field.extend_from_slice(&(identities.len() as u16).to_be_bytes());
    id_field.extend(identities);
    let mut binders = vec![32u8];
    binders.extend_from_slice(&[0u8; 32]);
    let mut binder_field = Vec::new();
    binder_field.extend_from_slice(&33u16.to_be_bytes());
    binder_field.extend_from_slice(&binders);
    let mut psk = id_field.clone();
    psk.extend(&binder_field);
    let mut exts = Vec::new();
    exts.extend(extension(0, &sni_body));
    exts.extend(extension(0x002b, &versions));
    exts.extend(extension(0x002d, &modes));
    exts.extend(extension(0x0029, &psk));
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(sid);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend(exts);
    let msg = handshake(1, &body);
    let binder_at = msg.len() - binder_field.len();
    Ok((msg, binder_at))
}

fn server_hello_message(random: &[u8; 32], client_hello: &[u8]) -> Vec<u8> {
    let sid = &client_hello[39..71];
    let mut exts = Vec::new();
    exts.extend(extension(0x002b, &[0x03, 0x04]));
    exts.extend(extension(0x0029, &0u16.to_be_bytes()));
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(sid);
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend(exts);
    handshake(2, &body)
}

fn extension(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
    out.extend_from_slice(body);
    out
}

fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 0x03, 0x03, (body.len() >> 8) as u8, body.len() as u8];
    out.extend_from_slice(body);
    out
}

#[derive(Clone, Copy)]
pub(crate) enum Dig { Sha256, Sha384 }

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AeadKind { Aes128, Aes256, ChaCha, Aes128Ccm, Aes128Ccm8 }

#[derive(Clone, Copy)]
pub(crate) struct Suite {
    pub(crate) tls13: bool,
    pub(crate) aead: AeadKind,
    pub(crate) hash: Dig,
}

pub(crate) fn suite_of(cipher: u16) -> Option<Suite> {
    Some(match cipher {
        0x1301 => Suite { tls13: true, aead: AeadKind::Aes128, hash: Dig::Sha256 },
        0x1302 => Suite { tls13: true, aead: AeadKind::Aes256, hash: Dig::Sha384 },
        0x1303 => Suite { tls13: true, aead: AeadKind::ChaCha, hash: Dig::Sha256 },
        0x1304 => Suite { tls13: true, aead: AeadKind::Aes128Ccm, hash: Dig::Sha256 },
        0x1305 => Suite { tls13: true, aead: AeadKind::Aes128Ccm8, hash: Dig::Sha256 },
        0x009c | 0xc02b | 0xc02f | 0xd001 => Suite { tls13: false, aead: AeadKind::Aes128, hash: Dig::Sha256 },
        0x009d | 0xc02c | 0xc030 | 0xd002 => Suite { tls13: false, aead: AeadKind::Aes256, hash: Dig::Sha384 },
        0xcca8 | 0xcca9 | 0xccaa | 0xccac => Suite { tls13: false, aead: AeadKind::ChaCha, hash: Dig::Sha256 },
        0xd005 => Suite { tls13: false, aead: AeadKind::Aes128Ccm, hash: Dig::Sha256 },
        _ => return None,
    })
}

fn tls13_cipher(cipher: Option<u16>) -> bool {
    matches!(cipher, Some(0x1301..=0x1305))
}

pub(crate) fn hash_len(kind: Dig) -> usize { match kind { Dig::Sha256 => 32, Dig::Sha384 => 48 } }
fn hash_name(kind: Dig) -> &'static str { match kind { Dig::Sha256 => "SHA-256", Dig::Sha384 => "SHA-384" } }

fn hash_for_secret_len(secret: &[u8]) -> Result<Dig, String> {
    match secret.len() {
        32 => Ok(Dig::Sha256),
        48 => Ok(Dig::Sha384),
        n => Err(format!("HKDF secret is {n} bytes and a traffic secret is 32 or 48 bytes.")),
    }
}
pub(crate) fn key_len(kind: AeadKind) -> usize {
    match kind {
        AeadKind::Aes128 | AeadKind::Aes128Ccm | AeadKind::Aes128Ccm8 => 16,
        AeadKind::Aes256 | AeadKind::ChaCha => 32,
    }
}

pub(crate) fn tag_len(kind: AeadKind) -> usize {
    match kind {
        AeadKind::Aes128Ccm8 => 8,
        _ => 16,
    }
}

struct ParsedKeys {
    secrets: BTreeMap<(String, String), Vec<u8>>,
    warnings: Vec<String>,
}

fn parse_keylog(text: &str) -> ParsedKeys {
    let mut secrets = BTreeMap::new();
    let mut warnings = Vec::new();
    if text.len() > MAX_KEYLOG_BYTES {
        warnings.push(format!("Key log is {} bytes and the limit is {MAX_KEYLOG_BYTES}.", text.len()));
        return ParsedKeys { secrets, warnings };
    }
    let mut kept = 0usize;
    let started = Instant::now();
    for (number, raw) in text.lines().enumerate() {
        if started.elapsed() >= RECOVERY_BUDGET {
            warnings.push("Key log recovery is partial: the time budget was reached and later lines were left unread.".into());
            break;
        }
        if number >= MAX_KEYLOG_LINES {
            warnings.push(format!("Key log exceeds {MAX_KEYLOG_LINES} lines; later lines were ignored."));
            break;
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        let mut parts = line.split_whitespace();
        let Some(label) = parts.next() else { continue };
        let Some(client) = parts.next() else {
            warnings.push(format!("Key log line {} is missing a client random.", number + 1));
            continue;
        };
        let Some(secret) = parts.next() else {
            warnings.push(format!("Key log line {} is missing a secret.", number + 1));
            continue;
        };
        if parts.next().is_some() {
            warnings.push(format!("Key log line {} has extra fields.", number + 1));
            continue;
        }
        if client.len() != 64 || secret.len() > MAX_SECRET_BYTES * 2 {
            warnings.push(format!(
                "Key log line {} is not a 32-byte client random and a secret of at most {MAX_SECRET_BYTES} bytes.",
                number + 1
            ));
            continue;
        }
        match (unhex(client), unhex(secret)) {
            (Ok(cr), Ok(sec)) if cr.len() == 32 && matches!(sec.len(), 32 | 48) => {
                if kept >= MAX_KEYLOG_LINES {
                    warnings.push(format!("Key log exceeds {MAX_KEYLOG_LINES} secrets; later secrets were ignored."));
                    break;
                }
                secrets.insert((label.to_string(), hex(&cr)), sec);
                kept += 1;
            }
            (Ok(cr), Ok(sec)) if cr.len() == 32 => warnings.push(format!(
                "Key log line {} is partial: the secret is {} bytes and a traffic or master secret is 32 or 48 bytes.",
                number + 1,
                sec.len()
            )),
            _ => warnings.push(format!("Key log line {} is not a 32-byte client random and a hex secret.", number + 1)),
        }
    }
    ParsedKeys { secrets, warnings }
}

struct NameList {
    names: Vec<String>,
    truncated: bool,
    rejected: bool,
}

fn dns_hostname(raw: &[u8]) -> bool {
    if raw.is_empty() || raw.len() > 255 || raw.last() == Some(&b'.') {
        return false;
    }
    if raw.iter().any(|byte| !byte.is_ascii()) {
        return false;
    }
    let mut labels = 0usize;
    for label in raw.split(|byte| *byte == b'.') {
        labels += 1;
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let first = label[0];
        let last = label[label.len() - 1];
        if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
            return false;
        }
        if label.iter().any(|byte| !byte.is_ascii_alphanumeric() && *byte != b'-') {
            return false;
        }
    }
    if labels == 4 && raw.split(|byte| *byte == b'.').all(ipv4_label) {
        return false;
    }
    true
}

fn ipv4_label(label: &[u8]) -> bool {
    if label.is_empty() || label.len() > 3 || label.iter().any(|byte| !byte.is_ascii_digit()) {
        return false;
    }
    if label.len() > 1 && label[0] == b'0' {
        return false;
    }
    std::str::from_utf8(label).ok().and_then(|text| text.parse::<u16>().ok()).is_some_and(|value| value <= 255)
}

fn host_names_from_sni(data: &[u8]) -> Option<NameList> {
    if data.len() < 2 { return None; }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if list_len < 1 || list_len != data.len() - 2 { return None; }
    let list = &data[2..];
    let mut names = Vec::new();
    let mut i = 0usize;
    let mut truncated = false;
    let mut rejected = false;
    while i < list.len() {
        if names.len() >= MAX_SNI_NAMES {
            truncated = true;
            break;
        }
        let Some(header) = checked_end(i, 3, list.len()) else { return None; };
        let name_type = list[i];
        let name_len = u16::from_be_bytes([list[i + 1], list[i + 2]]) as usize;
        if name_len == 0 { return None; }
        let Some(next) = checked_end(header, name_len, list.len()) else { return None; };
        let raw = &list[header..next];
        i = next;
        if name_type != 0 { continue; }
        let Ok(name) = std::str::from_utf8(raw) else {
            rejected = true;
            continue;
        };
        if !dns_hostname(raw) {
            rejected = true;
            continue;
        }
        if !names.iter().any(|have: &String| have == name) {
            names.push(name.to_string());
        }
    }
    Some(NameList { names, truncated, rejected })
}

#[derive(Default, Clone)]
struct HsState {
    client_random: Option<[u8; 32]>,
    server_random: Option<[u8; 32]>,
    cipher: Option<u16>,
    version: Option<&'static str>,
    sni: Vec<String>,
    warnings: Vec<String>,
    client_offered_known: bool,
    client_offered_tls13: bool,
    saw_client_supported_versions: bool,
    offered_versions: Vec<&'static str>,
    server_version_invalid: bool,
}

fn scan_clear(payload: &[u8], state: &mut HsState) {
    let started = Instant::now();
    let (records, warning) = split_records(payload);
    if let Some(warning) = warning {
        state.warnings.push(warning);
    }
    let mut hs = Vec::new();
    let mut messages = 0usize;
    let mut protected = false;
    for rec in records {
        if started.elapsed() >= RECOVERY_BUDGET {
            state.warnings.push("Handshake recovery is partial: the time budget was reached and later messages were left unread.".into());
            return;
        }
        if rec.kind == 20 {
            protected = true;
            continue;
        }
        // After ChangeCipherSpec, a type-22 record is ciphertext. TLS 1.3 carries
        // the rest of the handshake inside application-data records.
        if rec.kind != 22 || protected { break; }
        if hs.len().saturating_add(rec.body.len()) > MAX_HANDSHAKE_BYTES {
            state.warnings.push(format!(
                "Handshake recovery is partial: the handshake budget is {MAX_HANDSHAKE_BYTES} bytes and later messages were left unread."
            ));
            return;
        }
        hs.extend_from_slice(&rec.body);
        while hs.len() >= 4 {
            if started.elapsed() >= RECOVERY_BUDGET {
                state.warnings.push("Handshake recovery is partial: the time budget was reached and later messages were left unread.".into());
                return;
            }
            let len = u24(&hs[1..4]);
            let Some(end) = len.checked_add(4) else {
                state.warnings.push("Handshake recovery is partial: a message length overflowed.".into());
                return;
            };
            if hs.len() < end { break; }
            if messages >= MAX_HANDSHAKE_MESSAGES {
                state.warnings.push(format!(
                    "Handshake recovery is partial: the message budget is {MAX_HANDSHAKE_MESSAGES} and later messages were left unread."
                ));
                return;
            }
            messages += 1;
            let kind = hs[0];
            let body = hs[4..end].to_vec();
            hs.drain(..end);
            if kind == 1 { parse_client_hello(&body, state); }
            if kind == 2 { parse_server_hello(&body, state); }
        }
        if state.version == Some("1.3") && state.cipher.is_some() && kind_seen_server(state) {
            // Later handshake messages on this side are encrypted.
        }
    }
    if !hs.is_empty() {
        state.warnings.push("Handshake recovery is partial: a handshake message was truncated and left unread.".into());
    }
}

fn kind_seen_server(state: &HsState) -> bool { state.server_random.is_some() }

fn note_partial(state: &mut HsState, text: String) {
    if !state.warnings.iter().any(|have| have == &text) {
        state.warnings.push(text);
    }
}

fn extension_block<'a>(body: &'a [u8], len_pos: usize, state: &mut HsState, which: &str) -> Option<&'a [u8]> {
    let Some(len_end) = checked_end(len_pos, 2, body.len()) else {
        note_partial(state, format!("{which} recovery is partial: the extension length does not fit the message."));
        return None;
    };
    let ext_len = u16::from_be_bytes([body[len_pos], body[len_pos + 1]]) as usize;
    match checked_end(len_end, ext_len, body.len()) {
        Some(ext_end) => {
            if ext_end != body.len() {
                note_partial(state, format!(
                    "{which} recovery is partial: bytes follow the declared extension block and were left unread."
                ));
            }
            Some(&body[len_end..ext_end])
        }
        None => {
            note_partial(state, format!(
                "{which} recovery is partial: the declared extension length {ext_len} does not fit the message and the extensions were left unread."
            ));
            None
        }
    }
}

fn note_client_tls13_extension(state: &mut HsState) {
    if state.client_offered_tls13 && !state.saw_client_supported_versions {
        note_partial(state, "ClientHello recovery is partial: a TLS 1.3 cipher suite was offered without the required supported_versions extension.".into());
    }
}

fn parse_client_hello(body: &[u8], state: &mut HsState) {
    state.saw_client_supported_versions = false;
    state.client_offered_tls13 = false;
    if body.len() < 39 {
        note_partial(state, "ClientHello recovery is partial: the message is shorter than a client hello.".into());
        return;
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&body[2..34]);
    state.client_random = Some(random);
    let Some(after_sid) = checked_end(35, body[34] as usize, body.len()) else {
        note_partial(state, "ClientHello recovery is partial: the session id length does not fit the message.".into());
        return;
    };
    let Some(cs_len_at) = checked_end(after_sid, 2, body.len()) else {
        note_partial(state, "ClientHello recovery is partial: the cipher suite length does not fit the message.".into());
        return;
    };
    let cs_len = u16::from_be_bytes([body[after_sid], body[after_sid + 1]]) as usize;
    let Some(after_cs) = checked_end(cs_len_at, cs_len, body.len()) else {
        note_partial(state, "ClientHello recovery is partial: the cipher suite list does not fit the message.".into());
        return;
    };
    if cs_len == 0 || cs_len % 2 != 0 {
        note_partial(state, "ClientHello recovery is partial: the cipher suite list is not a sequence of 2-byte suites.".into());
    }
    for pair in body[cs_len_at..after_cs].chunks_exact(2) {
        if tls13_cipher(Some(u16::from_be_bytes([pair[0], pair[1]]))) {
            state.client_offered_tls13 = true;
        }
    }
    if after_cs >= body.len() {
        note_partial(state, "ClientHello recovery is partial: the compression methods are missing.".into());
        note_client_tls13_extension(state);
        return;
    }
    let comp = body[after_cs] as usize;
    let Some(comp_at) = after_cs.checked_add(1) else {
        note_partial(state, "ClientHello recovery is partial: the compression methods do not fit the message.".into());
        note_client_tls13_extension(state);
        return;
    };
    let Some(after_comp) = checked_end(comp_at, comp, body.len()) else {
        note_partial(state, "ClientHello recovery is partial: the compression methods do not fit the message.".into());
        note_client_tls13_extension(state);
        return;
    };
    if comp == 0 {
        note_partial(state, "ClientHello recovery is partial: the compression method list is empty.".into());
    }
    if after_comp < body.len() && checked_end(after_comp, 2, body.len()).is_none() {
        note_partial(state, "ClientHello recovery is partial: the extensions length does not fit the message.".into());
        note_client_tls13_extension(state);
        return;
    }
    if checked_end(after_comp, 2, body.len()).is_some() {
        if let Some(exts) = extension_block(body, after_comp, state, "ClientHello") {
            parse_sni_and_version(exts, state, true);
        }
    }
    note_client_tls13_extension(state);
}

fn parse_server_hello(body: &[u8], state: &mut HsState) {
    if body.len() < 38 {
        note_partial(state, "ServerHello recovery is partial: the message is shorter than a server hello.".into());
        return;
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&body[2..34]);
    state.server_random = Some(random);
    let Some(after_sid) = checked_end(35, body[34] as usize, body.len()) else {
        note_partial(state, "ServerHello recovery is partial: the session id length does not fit the message.".into());
        return;
    };
    let Some(cipher_end) = checked_end(after_sid, 3, body.len()) else {
        note_partial(state, "ServerHello recovery is partial: the cipher suite does not fit the message.".into());
        return;
    };
    state.cipher = Some(u16::from_be_bytes([body[after_sid], body[after_sid + 1]]));
    if cipher_end < body.len() && checked_end(cipher_end, 2, body.len()).is_none() {
        note_partial(state, "ServerHello recovery is partial: the extensions length does not fit the message.".into());
    } else if checked_end(cipher_end, 2, body.len()).is_some() {
        if let Some(exts) = extension_block(body, cipher_end, state, "ServerHello") {
            parse_sni_and_version(exts, state, false);
        }
    }
    finish_server_version(body, state);
}

fn finish_server_version(body: &[u8], state: &mut HsState) {
    if state.server_version_invalid {
        state.version = None;
        return;
    }
    let suite_is_13 = tls13_cipher(state.cipher);
    if let Some(selected) = state.version {
        if state.cipher.is_some() && (selected == "1.3") != suite_is_13 {
            let cipher = state.cipher.unwrap_or(0);
            state.version = None;
            note_partial(state, format!(
                "ServerHello recovery is partial: TLS {selected} is incompatible with cipher suite {cipher:#06x}."
            ));
            return;
        }
        if selected == "1.3" && (body.len() < 2 || body[0] != 0x03 || body[1] != 0x03) {
            note_partial(state, "ServerHello recovery is partial: a TLS 1.3 ServerHello legacy version is not 0x0303.".into());
        }
        if state.client_offered_known && !state.offered_versions.iter().any(|offered| *offered == selected) {
            state.version = None;
            note_partial(state, format!(
                "ServerHello recovery is partial: TLS {selected} was not in the ClientHello offer."
            ));
        }
        return;
    }
    if suite_is_13 {
        if state.client_offered_known && !state.offered_versions.iter().any(|offered| *offered == "1.3") {
            let cipher = state.cipher.unwrap_or(0);
            note_partial(state, format!(
                "ServerHello recovery is partial: cipher suite {cipher:#06x} is TLS 1.3 and that version was not in the ClientHello offer."
            ));
            return;
        }
        let cipher = state.cipher.unwrap_or(0);
        note_partial(state, format!(
            "ServerHello recovery is partial: cipher suite {cipher:#06x} is TLS 1.3 and supported_versions is required to select it."
        ));
        return;
    }
    if let Some(name) = tls_version_name(&body[..2]) {
        state.version = Some(name);
    } else {
        note_partial(state, "ServerHello recovery is partial: the legacy version is not a known TLS version.".into());
    }
}

fn offered_versions(data: &[u8]) -> Result<Vec<&'static str>, String> {
    if data.is_empty() {
        return Err("supported_versions is empty.".into());
    }
    let list_len = data[0] as usize;
    if list_len < 2 || list_len % 2 != 0 || list_len != data.len() - 1 {
        return Err("supported_versions length does not match the extension.".into());
    }
    let mut out = Vec::new();
    let mut i = 1usize;
    while i + 1 < data.len() {
        if let Some(name) = tls_version_name(&data[i..i + 2]) {
            if !out.contains(&name) {
                out.push(name);
            }
        }
        i += 2;
    }
    if out.is_empty() {
        return Err("supported_versions has no recognized TLS version.".into());
    }
    Ok(out)
}

fn tls_version_name(data: &[u8]) -> Option<&'static str> {
    match data {
        [0x03, 0x04] => Some("1.3"),
        [0x03, 0x03] => Some("1.2"),
        [0x03, 0x02] => Some("1.1"),
        [0x03, 0x01] => Some("1.0"),
        _ => None,
    }
}

fn parse_sni_and_version(exts: &[u8], state: &mut HsState, client: bool) {
    let started = Instant::now();
    let mut i = 0usize;
    while exts.len().saturating_sub(i) >= 4 {
        if started.elapsed() >= RECOVERY_BUDGET {
            note_partial(state, "Hello extension recovery is partial: the time budget was reached and later extensions were left unread.".into());
            return;
        }
        let kind = u16::from_be_bytes([exts[i], exts[i + 1]]);
        let len = u16::from_be_bytes([exts[i + 2], exts[i + 3]]) as usize;
        let Some(header) = i.checked_add(4) else {
            note_partial(state, "Hello extension recovery is partial: an extension length does not fit and later extensions were left unread.".into());
            return;
        };
        let Some(next) = checked_end(header, len, exts.len()) else {
            note_partial(state, "Hello extension recovery is partial: an extension length does not fit and later extensions were left unread.".into());
            return;
        };
        let data = &exts[header..next];
        i = next;
        if kind == 0 && client {
            match host_names_from_sni(data) {
                Some(listed) => {
                    if listed.truncated {
                        note_partial(state, format!(
                            "Server name recovery is partial: the name budget is {MAX_SNI_NAMES} and later names were left unread."
                        ));
                    }
                    if listed.rejected {
                        note_partial(state, "Server name recovery is partial: a host name is not ASCII; internationalized names use A-labels.".into());
                    }
                    for name in listed.names {
                        if state.sni.len() >= MAX_SNI_NAMES {
                            note_partial(state, format!(
                                "Server name recovery is partial: the name budget is {MAX_SNI_NAMES} and later names were left unread."
                            ));
                            break;
                        }
                        if !state.sni.iter().any(|have| have == &name) {
                            state.sni.push(name);
                        }
                    }
                }
                None => note_partial(state, "Server name recovery is partial: the server name extension does not match its declared lengths.".into()),
            }
        }
        if kind == 0x002b && client {
            state.saw_client_supported_versions = true;
            match offered_versions(data) {
                Ok(list) => {
                    state.client_offered_known = true;
                    state.offered_versions = list;
                }
                Err(error) => note_partial(state, format!("ClientHello recovery is partial: {error}")),
            }
        }
        // Only the ServerHello selection is negotiated, and only when it matches the suite and the offer.
        if kind == 0x002b && !client {
            if state.version.is_some() || state.server_version_invalid {
                state.version = None;
                state.server_version_invalid = true;
                note_partial(state, "ServerHello recovery is partial: supported_versions appears more than once.".into());
            } else if data.len() != 2 {
                state.server_version_invalid = true;
                note_partial(state, "ServerHello recovery is partial: supported_versions is not a 2-byte selected version.".into());
            } else if let Some(selected) = tls_version_name(data) {
                state.version = Some(selected);
            } else {
                state.server_version_invalid = true;
                note_partial(state, "ServerHello recovery is partial: supported_versions is not a known TLS version.".into());
            }
        }
    }
    if i != exts.len() {
        note_partial(state, "Hello extension recovery is partial: trailing extension bytes were left unread.".into());
    }
}

struct TlsRecord { kind: u8, version: u16, body: Vec<u8> }

fn split_records(payload: &[u8]) -> (Vec<TlsRecord>, Option<String>) {
    split_records_until(payload, MAX_TLS_RECORDS, RECOVERY_BUDGET, MAX_TLS_RECORD_BYTES)
}

fn split_records_until(payload: &[u8], max_records: usize, budget: Duration, max_body: usize) -> (Vec<TlsRecord>, Option<String>) {
    let started = Instant::now();
    let mut out = Vec::new();
    let mut i = 0usize;
    while payload.len().saturating_sub(i) >= 5 {
        if started.elapsed() >= budget {
            return (out, Some("TLS recovery is partial: the time budget was reached and later records were left sealed.".into()));
        }
        if out.len() >= max_records {
            return (out, Some(format!(
                "TLS recovery is partial: the record budget is {max_records} and later records were left sealed."
            )));
        }
        let kind = payload[i];
        let version = u16::from_be_bytes([payload[i + 1], payload[i + 2]]);
        let len = u16::from_be_bytes([payload[i + 3], payload[i + 4]]) as usize;
        if len > max_body {
            return (out, Some(format!(
                "TLS recovery is partial: a TLS record is larger than {max_body} bytes and later records were left sealed."
            )));
        }
        let Some(end) = i.checked_add(5).and_then(|n| n.checked_add(len)) else {
            return (out, Some("A TLS record length overflows.".into()));
        };
        if end > payload.len() {
            return (out, Some("A TLS record is truncated.".into()));
        }
        if !(20..=23).contains(&kind) || payload[i + 1] != 0x03 {
            return (out, Some(
                "TLS recovery is partial: a record has an invalid type or version and later bytes were left sealed.".into(),
            ));
        }
        out.push(TlsRecord { kind, version, body: payload[i + 5..end].to_vec() });
        i = end;
    }
    (out, if i == payload.len() { None } else { Some("Trailing bytes are not a TLS record.".into()) })
}

#[derive(Default)]
struct SideOpen {
    data: Vec<u8>,
    limitations: Vec<String>,
    opened: u64,
}

fn open_side(
    payload: &[u8], is_client: bool, state: &HsState, secrets: &BTreeMap<(String, String), Vec<u8>>,
    client_random: &str,
) -> Result<SideOpen, String> {
    let Some(cipher) = state.cipher else { return Ok(SideOpen::default()) };
    let Some(suite) = suite_of(cipher) else {
        return Err(format!("Cipher suite {cipher:#06x} has no in-process AEAD recovery."));
    };
    let max_body = if suite.tls13 { MAX_TLS13_RECORD_BYTES } else { MAX_TLS_RECORD_BYTES };
    let (records, warning) = split_records_until(payload, MAX_TLS_RECORDS, RECOVERY_BUDGET, max_body);
    let mut side = SideOpen::default();
    if let Some(warning) = warning { side.limitations.push(warning); }
    let mut app_phase = !suite.tls13;
    let mut seq_hs = 0u64;
    let mut seq_app = 0u64;
    let mut seq_early = 0u64;
    let mut seen_protected = false;
    let hs_secret = secret(secrets, if is_client { "CLIENT_HANDSHAKE_TRAFFIC_SECRET" } else { "SERVER_HANDSHAKE_TRAFFIC_SECRET" }, client_random);
    let mut ap_secret = secret(secrets, if is_client { "CLIENT_TRAFFIC_SECRET_0" } else { "SERVER_TRAFFIC_SECRET_0" }, client_random);
    let early_secret = if is_client {
        secret(secrets, "CLIENT_EARLY_TRAFFIC_SECRET", client_random)
    } else {
        None
    };
    let mut early_open = early_secret.is_some();
    let mut hs_buf: Vec<u8> = Vec::new();
    let mut hs_msgs = 0usize;
    let master = secret(secrets, "CLIENT_RANDOM", client_random);
    let started = Instant::now();
    for rec in records {
        if started.elapsed() >= RECOVERY_BUDGET {
            side.limitations.push("TLS recovery is partial: decryption exceeded its time budget and later records were left sealed.".into());
            break;
        }
        if rec.kind == 20 {
            if !suite.tls13 { seen_protected = true; }
            continue;
        }
        let (plain, from_early) = if suite.tls13 {
            if rec.kind == 22 && !seen_protected { continue; }
            if rec.kind != 23 { continue; }
            seen_protected = true;
            match open_tls13_record(
                &rec, suite, cipher, is_client, &mut early_open, &early_secret, &mut seq_early,
                app_phase, &hs_secret, &ap_secret, &mut seq_hs, &mut seq_app,
            ) {
                Ok(opened) => opened,
                Err(error) => {
                    side.limitations.push(error);
                    break;
                }
            }
        } else if !seen_protected {
            continue;
        } else if rec.kind == 21 || rec.kind == 22 || rec.kind == 23 {
            let Some(master) = master.as_ref() else {
                side.limitations.push("No CLIENT_RANDOM master secret matched this client random.".into());
                break;
            };
            if master.len() != 48 {
                side.limitations.push(format!(
                    "TLS recovery is partial: cipher suite {cipher:#06x} requires a 48-byte master secret and the key log supplied {} bytes.",
                    master.len()
                ));
                break;
            }
            let Some(server_random) = state.server_random else {
                side.limitations.push("TLS 1.2 recovery needs the server random.".into());
                break;
            };
            let Some(client_random_bytes) = state.client_random else {
                side.limitations.push("TLS 1.2 recovery needs the client random.".into());
                break;
            };
            let (key, iv) = match tls12_write_key(master, &client_random_bytes, &server_random, is_client, suite) {
                Ok(pair) => pair,
                Err(error) => {
                    side.limitations.push(error);
                    break;
                }
            };
            if seq_app == u64::MAX {
                side.limitations.push("TLS recovery is partial: the record sequence does not fit.".into());
                break;
            }
            let plain = match open_tls12(&key, &iv, seq_app, &rec, suite.aead) {
                Ok(plain) => plain,
                Err(error) => {
                    side.limitations.push(error);
                    break;
                }
            };
            seq_app += 1;
            ((rec.kind, plain), false)
        } else {
            continue;
        };
        side.opened = side.opened.saturating_add(1);
        let (content, data) = plain;
        if suite.tls13 && !hs_buf.is_empty() && content != 22 {
            side.limitations.push(
                "TLS recovery is partial: a handshake message is split across records and another content type was interleaved.".into(),
            );
            break;
        }
        if content == 23 {
            side.data.extend_from_slice(&data);
        } else if content == 22 && suite.tls13 {
            if data.is_empty() {
                side.limitations.push("TLS recovery is partial: a handshake fragment is empty.".into());
                break;
            }
            if hs_buf.len().saturating_add(data.len()) > MAX_HANDSHAKE_BYTES {
                side.limitations.push(format!(
                    "TLS recovery is partial: the handshake budget is {MAX_HANDSHAKE_BYTES} bytes and later messages were left sealed."
                ));
                break;
            }
            hs_buf.extend_from_slice(&data);
            let messages = match take_handshake_messages(&mut hs_buf, &mut hs_msgs) {
                Ok(messages) => messages,
                Err(error) => {
                    side.limitations.push(error);
                    break;
                }
            };
            if let Err(error) = apply_tls13_handshake(
                &messages,
                hs_buf.is_empty(),
                from_early,
                &mut early_open,
                &mut app_phase,
                &mut ap_secret,
                &mut seq_app,
                suite,
            ) {
                side.limitations.push(error);
                break;
            }
        } else if content == 21 {
            side.limitations.push("A TLS alert was recovered; later records on that side were left sealed.".into());
            break;
        }
    }
    if !hs_buf.is_empty() {
        side.limitations.push(
            "TLS recovery is partial: a handshake message was split across records and left incomplete.".into(),
        );
    }
    Ok(side)
}

fn open_tls13_record(
    rec: &TlsRecord, suite: Suite, cipher: u16, is_client: bool, early_open: &mut bool, early_secret: &Option<Vec<u8>>,
    seq_early: &mut u64, app_phase: bool, hs_secret: &Option<Vec<u8>>, ap_secret: &Option<Vec<u8>>,
    seq_hs: &mut u64, seq_app: &mut u64,
) -> Result<((u8, Vec<u8>), bool), String> {
    if *early_open {
        if let Some(secret_now) = early_secret {
            match open_with_secret(secret_now, *seq_early, rec, suite, cipher) {
                Ok(opened) => {
                    if *seq_early == u64::MAX {
                        return Err("TLS recovery is partial: the early record sequence does not fit.".into());
                    }
                    *seq_early += 1;
                    return Ok((opened, true));
                }
                Err(early_error) => {
                    if !early_error.contains("authentication") {
                        return Err(early_error);
                    }
                    match open_tls13_phase(is_client, app_phase, hs_secret, ap_secret, seq_hs, seq_app, rec, suite, cipher) {
                        Ok(opened) => {
                            *early_open = false;
                            return Ok((opened, false));
                        }
                        Err(phase_error) => {
                            return Err(if phase_error.contains("authentication") { early_error } else { phase_error });
                        }
                    }
                }
            }
        }
    }
    open_tls13_phase(is_client, app_phase, hs_secret, ap_secret, seq_hs, seq_app, rec, suite, cipher)
        .map(|opened| (opened, false))
}

fn open_tls13_phase(
    is_client: bool, app_phase: bool, hs_secret: &Option<Vec<u8>>, ap_secret: &Option<Vec<u8>>,
    seq_hs: &mut u64, seq_app: &mut u64, rec: &TlsRecord, suite: Suite, cipher: u16,
) -> Result<(u8, Vec<u8>), String> {
    let (secret_now, seq) = if app_phase { (ap_secret, seq_app) } else { (hs_secret, seq_hs) };
    let Some(secret_now) = secret_now else {
        return Err(if is_client {
            "No client traffic secret matched this client random.".into()
        } else {
            "No server traffic secret matched this client random.".into()
        });
    };
    if *seq == u64::MAX {
        return Err("TLS recovery is partial: the record sequence does not fit.".into());
    }
    let opened = open_with_secret(secret_now, *seq, rec, suite, cipher)?;
    *seq += 1;
    Ok(opened)
}

fn open_with_secret(secret_now: &[u8], seq: u64, rec: &TlsRecord, suite: Suite, cipher: u16) -> Result<(u8, Vec<u8>), String> {
    let need = hash_len(suite.hash);
    if secret_now.len() != need {
        return Err(format!(
            "TLS recovery is partial: cipher suite {cipher:#06x} requires a {need}-byte {} secret and the key log supplied {} bytes.",
            hash_name(suite.hash),
            secret_now.len()
        ));
    }
    let (key, iv) = traffic_key_iv(suite.hash, secret_now, key_len(suite.aead))?;
    open_tls13(&key, &iv, seq, rec, suite.aead)
}

fn take_handshake_messages(buf: &mut Vec<u8>, msgs: &mut usize) -> Result<Vec<(u8, Vec<u8>)>, String> {
    let mut out = Vec::new();
    loop {
        if buf.len() < 4 { break; }
        let kind = buf[0];
        let len = u24(&buf[1..4]);
        let Some(end) = len.checked_add(4) else {
            return Err("TLS recovery is partial: a handshake message length overflowed.".into());
        };
        if buf.len() < end { break; }
        if *msgs >= MAX_HANDSHAKE_MESSAGES {
            return Err(format!(
                "TLS recovery is partial: the message budget is {MAX_HANDSHAKE_MESSAGES} and later messages were left sealed."
            ));
        }
        *msgs += 1;
        let body = buf[4..end].to_vec();
        buf.drain(..end);
        out.push((kind, body));
    }
    Ok(out)
}

fn apply_tls13_handshake(
    messages: &[(u8, Vec<u8>)],
    tail_empty: bool,
    from_early: bool,
    early_open: &mut bool,
    app_phase: &mut bool,
    ap_secret: &mut Option<Vec<u8>>,
    seq_app: &mut u64,
    suite: Suite,
) -> Result<(), String> {
    let last = messages.len().saturating_sub(1);
    for (index, (kind, body)) in messages.iter().enumerate() {
        let ends_record = tail_empty && index == last;
        match *kind {
            5 if from_early => {
                if !ends_record {
                    return Err("TLS recovery is partial: EndOfEarlyData does not end on a record boundary.".into());
                }
                *early_open = false;
            }
            20 if !from_early => {
                if !ends_record {
                    return Err("TLS recovery is partial: Finished does not end on a record boundary.".into());
                }
                *app_phase = true;
            }
            24 if from_early => {
                return Err("TLS recovery is partial: KeyUpdate was recovered under the early traffic secret.".into());
            }
            24 => {
                if !*app_phase {
                    return Err("TLS recovery is partial: KeyUpdate arrived before Finished.".into());
                }
                if body.len() != 1 || body[0] > 1 {
                    return Err(
                        "TLS recovery is partial: KeyUpdate request is not update_not_requested or update_requested.".into(),
                    );
                }
                if !ends_record {
                    return Err("TLS recovery is partial: KeyUpdate does not end on a record boundary.".into());
                }
                let Some(secret_now) = ap_secret.as_mut() else {
                    return Err("TLS recovery is partial: KeyUpdate has no application traffic secret.".into());
                };
                let next = hkdf_expand_label(suite.hash, secret_now, "traffic upd", b"", hash_len(suite.hash))?;
                *secret_now = next;
                *seq_app = 0;
            }
            _ => {}
        }
    }
    Ok(())
}

fn record_has_server_hello(body: &[u8]) -> bool { body.first() == Some(&2) }
fn record_has_client_hello(body: &[u8]) -> bool { body.first() == Some(&1) }

fn handshake_contains_finished(data: &[u8]) -> bool {
    handshake_contains(data, 20)
}

fn handshake_contains_end_of_early_data(data: &[u8]) -> bool {
    handshake_contains(data, 5)
}

fn handshake_contains_key_update(data: &[u8]) -> bool {
    handshake_contains(data, 24)
}

fn handshake_contains(data: &[u8], want: u8) -> bool {
    let mut i = 0usize;
    while data.len().saturating_sub(i) >= 4 {
        let kind = data[i];
        let len = u24(&data[i + 1..i + 4]);
        let Some(header) = i.checked_add(4) else { break; };
        let Some(end) = header.checked_add(len) else { break; };
        if end > data.len() { break; }
        if kind == want { return true; }
        i = end;
    }
    false
}

/// The handshake shape the loopback exchange produces: a Finished, and none of the
/// messages that would move the recorded secrets -- no EndOfEarlyData, because no
/// early data was accepted, and no KeyUpdate, because no traffic secret was ratcheted.
fn loopback_handshake_is_expected(framed: &[u8]) -> bool {
    handshake_contains_finished(framed)
        && !handshake_contains_end_of_early_data(framed)
        && !handshake_contains_key_update(framed)
}

fn secret(map: &BTreeMap<(String, String), Vec<u8>>, label: &str, client: &str) -> Option<Vec<u8>> {
    map.get(&(label.to_string(), client.to_string())).cloned()
}

fn traffic_key_iv(hash: Dig, secret: &[u8], key_len: usize) -> Result<(Vec<u8>, Vec<u8>), String> {
    Ok((
        hkdf_expand_label(hash, secret, "key", b"", key_len)?,
        hkdf_expand_label(hash, secret, "iv", b"", 12)?,
    ))
}

fn seal_tls13(key: &[u8], iv: &[u8], seq: u64, inner: &[u8], content: u8) -> Result<Vec<u8>, String> {
    let mut plain = inner.to_vec();
    plain.push(content);
    let nonce = tls13_nonce(iv, seq);
    let Some(total) = plain.len().checked_add(16) else {
        return Err("A TLS 1.3 record is larger than 16640 bytes.".into());
    };
    if total > MAX_TLS13_RECORD_BYTES {
        return Err("A TLS 1.3 record is larger than 16640 bytes.".into());
    }
    let len = total as u16;
    let header = [23, 0x03, 0x03, (len >> 8) as u8, len as u8];
    let (ct, tag) = aead_seal(AeadKind::Aes128, key, &nonce, &header, &plain)?;
    let mut out = header.to_vec();
    out.extend(ct);
    out.extend(tag);
    Ok(out)
}

fn tls13_inner_content(kind: u8) -> bool {
    matches!(kind, 21 | 22 | 23)
}

fn open_tls13(key: &[u8], iv: &[u8], seq: u64, rec: &TlsRecord, aead: AeadKind) -> Result<(u8, Vec<u8>), String> {
    if rec.body.len() > MAX_TLS13_RECORD_BYTES {
        return Err("TLS recovery is partial: a TLS 1.3 record is larger than 16640 bytes and later records were left sealed.".into());
    }
    let tags = tag_len(aead);
    if rec.body.len() < tags { return Err("TLS ciphertext is shorter than an authentication tag.".into()); }
    let (ct, tag) = rec.body.split_at(rec.body.len() - tags);
    let header = record_header(rec);
    let nonce = tls13_nonce(iv, seq);
    let plain = aead_open(aead, key, &nonce, &header, ct, tag)?;
    let mut end = plain.len();
    while end > 0 && plain[end - 1] == 0 { end -= 1; }
    if end == 0 { return Err("TLS inner plaintext has no content type.".into()); }
    let content = plain[end - 1];
    if !tls13_inner_content(content) {
        return Err(format!(
            "TLS recovery is partial: inner content type {content} is not a defined TLS content type and later records were left sealed."
        ));
    }
    Ok((content, plain[..end - 1].to_vec()))
}

fn tls13_nonce(iv: &[u8], seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv[..12]);
    let seqb = seq.to_be_bytes();
    for i in 0..8 { nonce[4 + i] ^= seqb[i]; }
    nonce
}

fn tls12_write_key(master: &[u8], client_random: &[u8], server_random: &[u8], is_client: bool, suite: Suite) -> Result<(Vec<u8>, Vec<u8>), String> {
    let k = key_len(suite.aead);
    let ivl = if matches!(suite.aead, AeadKind::ChaCha) { 12 } else { 4 };
    let block = prf(master, b"key expansion", &[server_random, client_random].concat(), (k + ivl) * 2, suite.hash)?;
    let (key, iv) = if is_client {
        (block[..k].to_vec(), block[2 * k..2 * k + ivl].to_vec())
    } else {
        (block[k..2 * k].to_vec(), block[2 * k + ivl..2 * k + 2 * ivl].to_vec())
    };
    Ok((key, iv))
}

fn open_tls12(key: &[u8], iv: &[u8], seq: u64, rec: &TlsRecord, aead: AeadKind) -> Result<Vec<u8>, String> {
    let (nonce, ct_and_tag, plain_len) = if matches!(aead, AeadKind::ChaCha) {
        if rec.body.len() < 16 { return Err("TLS ciphertext is shorter than an authentication tag.".into()); }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(iv);
        let seqb = seq.to_be_bytes();
        for i in 0..8 { nonce[4 + i] ^= seqb[i]; }
        (nonce, rec.body.clone(), rec.body.len() - 16)
    } else {
        if rec.body.len() < 24 { return Err("TLS record is shorter than its explicit nonce and tag.".into()); }
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(iv);
        nonce[4..].copy_from_slice(&rec.body[..8]);
        (nonce, rec.body[8..].to_vec(), rec.body.len() - 24)
    };
    let (ct, tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);
    let mut aad = seq.to_be_bytes().to_vec();
    aad.push(rec.kind);
    aad.extend_from_slice(&rec.version.to_be_bytes());
    aad.extend_from_slice(&(plain_len as u16).to_be_bytes());
    aead_open(aead, key, &nonce, &aad, ct, tag)
}

fn record_header(rec: &TlsRecord) -> [u8; 5] {
    let len = rec.body.len() as u16;
    [rec.kind, (rec.version >> 8) as u8, rec.version as u8, (len >> 8) as u8, len as u8]
}

fn derive_secret(secret: &[u8], label: &str, transcript_hash: &[u8]) -> Result<Vec<u8>, String> {
    hkdf_expand_label(Dig::Sha256, secret, label, transcript_hash, hash_len(Dig::Sha256))
}

pub(crate) fn hkdf_expand_label(hash: Dig, secret: &[u8], label: &str, context: &[u8], len: usize) -> Result<Vec<u8>, String> {
    let need = hash_len(hash);
    if secret.len() != need {
        return Err(format!(
            "HKDF secret is {} bytes and {} requires {need}.",
            secret.len(),
            hash_name(hash)
        ));
    }
    let full = format!("tls13 {label}");
    if full.len() > 255 || context.len() > 255 || len > 65535 {
        return Err("HKDF label is outside the record bounds.".into());
    }
    let mut info = Vec::new();
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(hash, secret, &info, len)
}

pub(crate) fn hkdf_extract(kind: Dig, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let salt = if salt.is_empty() { vec![0u8; hash_len(kind)] } else { salt.to_vec() };
    hmac(kind, &salt, ikm)
}

fn hkdf_expand(kind: Dig, prk: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>, String> {
    let n = hash_len(kind);
    let max = n.saturating_mul(255);
    if len > max {
        return Err(format!(
            "HKDF-Expand can produce at most {max} bytes for this hash, and {len} were requested."
        ));
    }
    let mut out = Vec::new();
    let mut prev = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut msg = prev.clone();
        msg.extend_from_slice(info);
        msg.push(counter);
        prev = hmac(kind, prk, &msg);
        out.extend_from_slice(&prev);
        if counter == 255 {
            break;
        }
        counter += 1;
    }
    if out.len() < len {
        return Err(format!("HKDF-Expand produced {} bytes and {len} were requested.", out.len()));
    }
    out.truncate(len);
    Ok(out)
}

fn prf(secret: &[u8], label: &[u8], seed: &[u8], len: usize, kind: Dig) -> Result<Vec<u8>, String> {
    let mut joined = label.to_vec();
    joined.extend_from_slice(seed);
    p_hash(kind, secret, &joined, len)
}

fn p_hash(kind: Dig, secret: &[u8], seed: &[u8], len: usize) -> Result<Vec<u8>, String> {
    let max = hash_len(kind).saturating_mul(255);
    if len > max {
        return Err(format!("PRF output can be at most {max} bytes for this hash, and {len} were requested."));
    }
    let mut out = Vec::new();
    let mut a = hmac(kind, secret, seed);
    let mut blocks = 0usize;
    while out.len() < len {
        if blocks >= 255 {
            return Err(format!("PRF output can be at most {max} bytes for this hash, and {len} were requested."));
        }
        blocks += 1;
        let mut msg = a.clone();
        msg.extend_from_slice(seed);
        out.extend(hmac(kind, secret, &msg));
        a = hmac(kind, secret, &a);
    }
    out.truncate(len);
    Ok(out)
}

pub(crate) fn hmac(kind: Dig, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let block = match kind { Dig::Sha256 => 64, Dig::Sha384 => 128 };
    let mut key = key.to_vec();
    if key.len() > block { key = digest(kind, &key); }
    key.resize(block, 0);
    let mut ipad = vec![0u8; block];
    let mut opad = vec![0u8; block];
    for i in 0..block {
        ipad[i] = key[i] ^ 0x36;
        opad[i] = key[i] ^ 0x5c;
    }
    ipad.extend_from_slice(msg);
    let inner = digest(kind, &ipad);
    opad.extend(inner);
    digest(kind, &opad)
}

fn digest(kind: Dig, data: &[u8]) -> Vec<u8> {
    match kind {
        Dig::Sha256 => sha256(data).to_vec(),
        Dig::Sha384 => sha512_var(data, true)[..48].to_vec(),
    }
}

fn aead_bounds(aad: &[u8], data: &[u8]) -> Result<(), String> {
    if aad.len() > MAX_AEAD_BYTES || data.len() > MAX_AEAD_BYTES {
        return Err(format!("AEAD input exceeds {MAX_AEAD_BYTES} bytes."));
    }
    Ok(())
}

pub(crate) fn aead_seal(kind: AeadKind, key: &[u8], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    aead_bounds(aad, plain)?;
    match kind {
        AeadKind::Aes128 | AeadKind::Aes256 => {
            let (ct, tag) = aes_gcm(key, nonce, aad, plain, false)?;
            Ok((ct, tag.to_vec()))
        }
        AeadKind::ChaCha => {
            let mut full = chacha_aead(key, nonce, aad, plain)?;
            let tag = full.split_off(full.len() - 16);
            Ok((full, tag))
        }
        AeadKind::Aes128Ccm => aes_ccm(key, nonce, aad, plain, 16),
        AeadKind::Aes128Ccm8 => aes_ccm(key, nonce, aad, plain, 8),
    }
}

pub(crate) fn aead_open(kind: AeadKind, key: &[u8], nonce: &[u8; 12], aad: &[u8], ct: &[u8], tag: &[u8]) -> Result<Vec<u8>, String> {
    aead_bounds(aad, ct)?;
    let expect = tag_len(kind);
    if tag.len() != expect {
        return Err(format!("Authentication tag must be {expect} bytes."));
    }
    match kind {
        AeadKind::Aes128 | AeadKind::Aes256 => {
            let tag16: [u8; 16] = tag.try_into().map_err(|_| "Authentication tag must be 16 bytes.".to_string())?;
            aes_gcm_open(key, nonce, aad, ct, &tag16)
        }
        AeadKind::ChaCha => {
            let mut boxed = ct.to_vec();
            boxed.extend_from_slice(tag);
            chacha_open(key, nonce, aad, &boxed)
        }
        AeadKind::Aes128Ccm | AeadKind::Aes128Ccm8 => aes_ccm_open(key, nonce, aad, ct, tag),
    }
}

fn checked_end(start: usize, len: usize, limit: usize) -> Option<usize> {
    let end = start.checked_add(len)?;
    if end > limit { None } else { Some(end) }
}

fn u24(b: &[u8]) -> usize { ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize }

pub fn hex(data: &[u8]) -> String {
    const X: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for b in data { out.push(X[(b >> 4) as usize] as char); out.push(X[(b & 15) as usize] as char); }
    out
}

pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let mut digits = Vec::new();
    for c in text.chars() {
        if c.is_ascii_whitespace() { continue; }
        if !c.is_ascii_hexdigit() { return Err("Expected an even number of hex digits.".into()); }
        if digits.len() >= MAX_UNHEX_DIGITS {
            return Err(format!("Hex value exceeds {MAX_UNHEX_DIGITS} digits."));
        }
        digits.push(c as u8);
    }
    if digits.len() % 2 != 0 { return Err("Expected an even number of hex digits.".into()); }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for i in (0..digits.len()).step_by(2) {
        let pair = std::str::from_utf8(&digits[i..i + 2]).unwrap();
        out.push(u8::from_str_radix(pair, 16).unwrap());
    }
    Ok(out)
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).saturating_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap()); }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut a: [u32; 8] = h;
        for i in 0..64 {
            let s1 = a[4].rotate_right(6) ^ a[4].rotate_right(11) ^ a[4].rotate_right(25);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let t1 = a[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a[0].rotate_right(2) ^ a[0].rotate_right(13) ^ a[0].rotate_right(22);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            let t2 = s0.wrapping_add(maj);
            a[7] = a[6]; a[6] = a[5]; a[5] = a[4]; a[4] = a[3].wrapping_add(t1);
            a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 { h[i] = h[i].wrapping_add(a[i]); }
    }
    let mut out = [0u8; 32];
    for i in 0..8 { out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

pub(crate) fn sha512_var(data: &[u8], sha384: bool) -> [u8; 64] {
    let mut h = if sha384 {
        [0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
         0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4]
    } else {
        [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
         0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]
    };
    let mut msg = data.to_vec();
    let bits = (data.len() as u128).saturating_mul(8);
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
        let mut a: [u64; 8] = h;
        for i in 0..80 {
            let s1 = a[4].rotate_right(14) ^ a[4].rotate_right(18) ^ a[4].rotate_right(41);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let t1 = a[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K512[i]).wrapping_add(w[i]);
            let s0 = a[0].rotate_right(28) ^ a[0].rotate_right(34) ^ a[0].rotate_right(39);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            let t2 = s0.wrapping_add(maj);
            a[7] = a[6]; a[6] = a[5]; a[5] = a[4]; a[4] = a[3].wrapping_add(t1);
            a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 { h[i] = h[i].wrapping_add(a[i]); }
    }
    let mut out = [0u8; 64];
    for i in 0..8 { out[i * 8..i * 8 + 8].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

struct AesRoundKeys {
    bytes: Vec<u8>,
    rounds: usize,
}

fn schedule_aes(key: &[u8]) -> Result<AesRoundKeys, String> {
    if !matches!(key.len(), 16 | 24 | 32) { return Err("AES key must be 16, 24, or 32 bytes.".into()); }
    let rounds = match key.len() { 16 => 10, 24 => 12, _ => 14 };
    Ok(AesRoundKeys { bytes: expand_key(key), rounds })
}

fn recovery_workers() -> usize {
    std::thread::available_parallelism().map(|count| count.get()).unwrap_or(1).clamp(1, 8)
}

fn ctr_workers(len: usize) -> usize {
    let blocks = len.saturating_add(15) / 16;
    if blocks < 32 { 1 } else { recovery_workers() }
}

fn aes_dispatch_label() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("aes") {
        return "hardware-aes";
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("aes") {
        return "hardware-aes";
    }
    "scalar"
}

fn aes_encrypt(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], String> {
    let sched = schedule_aes(key)?;
    Ok(aes_encrypt_scheduled(&sched, block))
}

fn aes_encrypt_scheduled(sched: &AesRoundKeys, block: &[u8; 16]) -> [u8; 16] {
    let dispatch = aes_dispatch_label();
    if dispatch == "hardware-aes" {
        #[cfg(target_arch = "x86_64")]
        return unsafe { aes_encrypt_ni(sched, block) };
        #[cfg(target_arch = "aarch64")]
        return unsafe { aes_encrypt_arm(sched, block) };
    }
    aes_encrypt_scalar(sched, block)
}

fn aes_encrypt_scalar(sched: &AesRoundKeys, block: &[u8; 16]) -> [u8; 16] {
    let nr = sched.rounds;
    let exp = &sched.bytes;
    let mut s = *block;
    add_round(&mut s, &exp[..16]);
    for round in 1..nr {
        sub_bytes(&mut s);
        shift_rows(&mut s);
        mix_columns(&mut s);
        add_round(&mut s, &exp[round * 16..(round + 1) * 16]);
    }
    sub_bytes(&mut s);
    shift_rows(&mut s);
    add_round(&mut s, &exp[nr * 16..(nr + 1) * 16]);
    s
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes,sse2")]
unsafe fn aes_encrypt_ni(sched: &AesRoundKeys, block: &[u8; 16]) -> [u8; 16] {
    use std::arch::x86_64::*;
    let mut state = _mm_loadu_si128(block.as_ptr() as *const __m128i);
    let first = _mm_loadu_si128(sched.bytes.as_ptr() as *const __m128i);
    state = _mm_xor_si128(state, first);
    for round in 1..sched.rounds {
        let round_key = _mm_loadu_si128(sched.bytes.as_ptr().add(round * 16) as *const __m128i);
        state = _mm_aesenc_si128(state, round_key);
    }
    let last = _mm_loadu_si128(sched.bytes.as_ptr().add(sched.rounds * 16) as *const __m128i);
    state = _mm_aesenclast_si128(state, last);
    let mut out = [0u8; 16];
    _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, state);
    out
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
unsafe fn aes_encrypt_arm(sched: &AesRoundKeys, block: &[u8; 16]) -> [u8; 16] {
    use std::arch::aarch64::*;
    let mut state = vld1q_u8(block.as_ptr());
    let first = vld1q_u8(sched.bytes.as_ptr());
    state = veorq_u8(state, first);
    let zero = vdupq_n_u8(0);
    for round in 1..sched.rounds {
        state = vaeseq_u8(state, zero);
        state = vaesmcq_u8(state);
        let round_key = vld1q_u8(sched.bytes.as_ptr().add(round * 16));
        state = veorq_u8(state, round_key);
    }
    state = vaeseq_u8(state, zero);
    let last = vld1q_u8(sched.bytes.as_ptr().add(sched.rounds * 16));
    state = veorq_u8(state, last);
    let mut out = [0u8; 16];
    vst1q_u8(out.as_mut_ptr(), state);
    out
}

fn counter_plus(block: [u8; 16], add: u32) -> [u8; 16] {
    let mut out = block;
    let n = u32::from_be_bytes(out[12..16].try_into().unwrap()).wrapping_add(add);
    out[12..16].copy_from_slice(&n.to_be_bytes());
    out
}

fn ctr_range(sched: &AesRoundKeys, mut counter: [u8; 16], input: &[u8], output: &mut [u8]) {
    let mut off = 0usize;
    while off < input.len() {
        let stream = aes_encrypt_scheduled(sched, &counter);
        let n = (input.len() - off).min(16);
        for i in 0..n {
            output[off + i] = input[off + i] ^ stream[i];
        }
        off += n;
        inc32(&mut counter);
    }
}

fn aes_ctr_xor(sched: &AesRoundKeys, counter0: [u8; 16], input: &[u8], output: &mut [u8], workers: usize) -> Result<(), String> {
    if input.len() != output.len() {
        return Err("AES counter output does not match the input length.".into());
    }
    let blocks = input.len().saturating_add(15) / 16;
    if blocks > u32::MAX as usize {
        return Err("AES counter does not fit.".into());
    }
    let workers = if blocks < 2 { 1 } else { workers.clamp(1, 8) };
    if workers == 1 {
        ctr_range(sched, counter0, input, output);
        return Ok(());
    }
    let per = (blocks + workers - 1) / workers;
    let mut parts = Vec::new();
    let mut offset = 0usize;
    let mut block_index = 0u32;
    while offset < input.len() {
        let remain = input.len() - offset;
        let remain_blocks = remain.saturating_add(15) / 16;
        let take_blocks = per.min(remain_blocks).max(1);
        let take = (take_blocks.saturating_mul(16)).min(remain);
        parts.push((block_index, input[offset..offset + take].to_vec()));
        block_index = block_index.wrapping_add(take_blocks as u32);
        offset += take;
    }
    let mut joined = Vec::with_capacity(parts.len());
    std::thread::scope(|scope| {
        let mut running = Vec::with_capacity(parts.len());
        for (index, chunk) in parts {
            let counter = counter_plus(counter0, index);
            running.push(scope.spawn(move || {
                let mut out = vec![0u8; chunk.len()];
                ctr_range(sched, counter, &chunk, &mut out);
                out
            }));
        }
        for job in running {
            joined.push(job.join());
        }
    });
    let mut at = 0usize;
    for job in joined {
        let part = job.map_err(|_| "AES recovery is partial: a worker stopped before the block range finished.".to_string())?;
        let Some(end) = at.checked_add(part.len()) else {
            return Err("AES block range does not fit.".into());
        };
        if end > output.len() {
            return Err("AES block range does not fit.".into());
        }
        output[at..end].copy_from_slice(&part);
        at = end;
    }
    if at != output.len() {
        return Err("AES block range does not fit.".into());
    }
    Ok(())
}

fn expand_key(key: &[u8]) -> Vec<u8> {
    let nk = key.len() / 4;
    let nr = match nk { 4 => 10, 6 => 12, _ => 14 };
    let words = 4 * (nr + 1);
    let mut w = vec![0u32; words];
    for i in 0..nk { w[i] = u32::from_be_bytes(key[i * 4..i * 4 + 4].try_into().unwrap()); }
    for i in nk..words {
        let mut t = w[i - 1];
        if i % nk == 0 { t = sub_word(t.rotate_left(8)) ^ ((RCON[i / nk - 1] as u32) << 24); }
        else if nk > 6 && i % nk == 4 { t = sub_word(t); }
        w[i] = w[i - nk] ^ t;
    }
    let mut out = Vec::with_capacity(words * 4);
    for word in w { out.extend_from_slice(&word.to_be_bytes()); }
    out
}

fn gf_mul8(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        a = xtime(a);
        b >>= 1;
    }
    p
}

fn gf_inv(x: u8) -> u8 {
    let x2 = gf_mul8(x, x);
    let x4 = gf_mul8(x2, x2);
    let x8 = gf_mul8(x4, x4);
    let x16 = gf_mul8(x8, x8);
    let x32 = gf_mul8(x16, x16);
    let x64 = gf_mul8(x32, x32);
    let x128 = gf_mul8(x64, x64);
    let mut acc = gf_mul8(x128, x64);
    acc = gf_mul8(acc, x32);
    acc = gf_mul8(acc, x16);
    acc = gf_mul8(acc, x8);
    acc = gf_mul8(acc, x4);
    gf_mul8(acc, x2)
}

fn aes_sbox(x: u8) -> u8 {
    let inv = gf_inv(x);
    inv ^ inv.rotate_right(4) ^ inv.rotate_right(5) ^ inv.rotate_right(6) ^ inv.rotate_right(7) ^ 0x63
}

fn sub_word(x: u32) -> u32 {
    let b = x.to_be_bytes();
    u32::from_be_bytes([aes_sbox(b[0]), aes_sbox(b[1]), aes_sbox(b[2]), aes_sbox(b[3])])
}
fn sub_bytes(s: &mut [u8; 16]) { for b in s.iter_mut() { *b = aes_sbox(*b); } }
fn add_round(s: &mut [u8; 16], key: &[u8]) { for i in 0..16 { s[i] ^= key[i]; } }
fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    s[1] = t[5]; s[5] = t[9]; s[9] = t[13]; s[13] = t[1];
    s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
    s[3] = t[15]; s[7] = t[3]; s[11] = t[7]; s[15] = t[11];
}
fn xtime(x: u8) -> u8 {
    let mask = 0u8.wrapping_sub(x >> 7);
    (x << 1) ^ (0x1b & mask)
}
fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let a = [s[i], s[i + 1], s[i + 2], s[i + 3]];
        s[i] = xtime(a[0]) ^ xtime(a[1]) ^ a[1] ^ a[2] ^ a[3];
        s[i + 1] = a[0] ^ xtime(a[1]) ^ xtime(a[2]) ^ a[2] ^ a[3];
        s[i + 2] = a[0] ^ a[1] ^ xtime(a[2]) ^ xtime(a[3]) ^ a[3];
        s[i + 3] = xtime(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ xtime(a[3]);
    }
}

fn aes_gcm(key: &[u8], nonce: &[u8; 12], aad: &[u8], plain: &[u8], _open: bool) -> Result<(Vec<u8>, [u8; 16]), String> {
    let sched = schedule_aes(key)?;
    let h = aes_encrypt_scheduled(&sched, &[0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let counter = counter_plus(j0, 1);
    let mut ct = vec![0u8; plain.len()];
    aes_ctr_xor(&sched, counter, plain, &mut ct, ctr_workers(plain.len()))?;
    let s = ghash(&h, aad, &ct)?;
    let ek = aes_encrypt_scheduled(&sched, &j0);
    let mut tag = [0u8; 16];
    for i in 0..16 { tag[i] = s[i] ^ ek[i]; }
    Ok((ct, tag))
}

fn aes_gcm_open(key: &[u8], nonce: &[u8; 12], aad: &[u8], ct: &[u8], tag: &[u8; 16]) -> Result<Vec<u8>, String> {
    let sched = schedule_aes(key)?;
    let h = aes_encrypt_scheduled(&sched, &[0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let s = ghash(&h, aad, ct)?;
    let ek = aes_encrypt_scheduled(&sched, &j0);
    let mut expect = [0u8; 16];
    for i in 0..16 { expect[i] = s[i] ^ ek[i]; }
    if !tags_equal(&expect, tag) { return Err("TLS record authentication failed.".into()); }
    let counter = counter_plus(j0, 1);
    let mut plain = vec![0u8; ct.len()];
    aes_ctr_xor(&sched, counter, ct, &mut plain, ctr_workers(ct.len()))?;
    Ok(plain)
}

fn aes_ccm(key: &[u8], nonce: &[u8], aad: &[u8], plain: &[u8], tag_len: usize) -> Result<(Vec<u8>, Vec<u8>), String> {
    if !matches!(key.len(), 16 | 24 | 32) { return Err("CCM key must be 16, 24, or 32 bytes.".into()); }
    if !(7..=13).contains(&nonce.len()) { return Err("CCM nonce must be 7 to 13 bytes.".into()); }
    if !matches!(tag_len, 4 | 6 | 8 | 10 | 12 | 14 | 16) { return Err("CCM tag length is not supported.".into()); }
    let q = 15 - nonce.len();
    let max_plain = (1usize << (8 * q.min(3))) - 1;
    if plain.len() > max_plain || plain.len() > MAX_AEAD_BYTES || aad.len() > MAX_AEAD_BYTES {
        return Err("CCM input exceeds the length that fits in the nonce.".into());
    }
    let mut mac = aes_encrypt(key, &ccm_b0(nonce, q, tag_len, plain.len(), !aad.is_empty()))?;
    for block in ccm_mac_blocks(aad, plain)? {
        for i in 0..16 { mac[i] ^= block[i]; }
        mac = aes_encrypt(key, &mac)?;
    }
    let s0 = aes_encrypt(key, &ccm_counter(nonce, q, 0))?;
    let mut tag = mac[..tag_len].to_vec();
    for i in 0..tag_len { tag[i] ^= s0[i]; }
    let ct = ccm_apply(key, nonce, q, plain)?;
    Ok((ct, tag))
}

fn aes_ccm_open(key: &[u8], nonce: &[u8], aad: &[u8], ct: &[u8], tag: &[u8]) -> Result<Vec<u8>, String> {
    if !(7..=13).contains(&nonce.len()) { return Err("CCM nonce must be 7 to 13 bytes.".into()); }
    let plain = ccm_apply(key, nonce, 15 - nonce.len(), ct)?;
    let (_, expect) = aes_ccm(key, nonce, aad, &plain, tag.len())?;
    if !tags_equal(&expect, tag) { return Err("TLS record authentication failed.".into()); }
    Ok(plain)
}

fn ccm_apply(key: &[u8], nonce: &[u8], q: usize, data: &[u8]) -> Result<Vec<u8>, String> {
    let sched = schedule_aes(key)?;
    let mut out = vec![0u8; data.len()];
    let mut off = 0usize;
    let mut counter = 1usize;
    while off < data.len() {
        if counter == usize::MAX {
            return Err("CCM counter does not fit.".into());
        }
        let stream = aes_encrypt_scheduled(&sched, &ccm_counter(nonce, q, counter));
        let n = (data.len() - off).min(16);
        for i in 0..n { out[off + i] = data[off + i] ^ stream[i]; }
        off += n;
        counter += 1;
    }
    Ok(out)
}

fn ccm_b0(nonce: &[u8], q: usize, tag_len: usize, plain_len: usize, has_aad: bool) -> [u8; 16] {
    let mut block = [0u8; 16];
    let adata = if has_aad { 1u8 } else { 0 };
    let m = ((tag_len - 2) / 2) as u8;
    block[0] = (adata << 6) | (m << 3) | ((q - 1) as u8);
    block[1..1 + nonce.len()].copy_from_slice(nonce);
    let mut len = plain_len;
    for i in (16 - q..16).rev() {
        block[i] = (len & 0xff) as u8;
        len >>= 8;
    }
    block
}

fn ccm_counter(nonce: &[u8], q: usize, counter: usize) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[0] = (q - 1) as u8;
    block[1..1 + nonce.len()].copy_from_slice(nonce);
    let mut value = counter;
    for i in (16 - q..16).rev() {
        block[i] = (value & 0xff) as u8;
        value >>= 8;
    }
    block
}

fn ccm_mac_blocks(aad: &[u8], plain: &[u8]) -> Result<Vec<[u8; 16]>, String> {
    let mut raw = Vec::new();
    if !aad.is_empty() {
        let a = aad.len();
        if a < 65_280 {
            raw.extend_from_slice(&(a as u16).to_be_bytes());
        } else if a <= u32::MAX as usize {
            raw.extend_from_slice(&[0xff, 0xfe]);
            raw.extend_from_slice(&(a as u32).to_be_bytes());
        } else {
            let wide = u64::try_from(a).map_err(|_| "CCM associated data is too large.".to_string())?;
            raw.extend_from_slice(&[0xff, 0xff]);
            raw.extend_from_slice(&wide.to_be_bytes());
        }
        raw.extend_from_slice(aad);
        while raw.len() % 16 != 0 { raw.push(0); }
    }
    raw.extend_from_slice(plain);
    if !plain.is_empty() {
        while raw.len() % 16 != 0 { raw.push(0); }
    }
    let mut blocks = Vec::with_capacity(raw.len() / 16);
    for chunk in raw.chunks(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        blocks.push(block);
    }
    Ok(blocks)
}

pub(crate) fn tags_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut d = 0u8;
    for i in 0..a.len() { d |= a[i] ^ b[i]; }
    d == 0
}

fn inc32(b: &mut [u8; 16]) {
    let n = u32::from_be_bytes(b[12..16].try_into().unwrap()).wrapping_add(1);
    b[12..16].copy_from_slice(&n.to_be_bytes());
}

fn bit_len(n: usize) -> Result<u64, String> {
    let n = u64::try_from(n).map_err(|_| "AEAD bit length does not fit.".to_string())?;
    n.checked_mul(8).ok_or_else(|| "AEAD bit length does not fit.".to_string())
}

fn ghash(h: &[u8; 16], aad: &[u8], ct: &[u8]) -> Result<[u8; 16], String> {
    let mut y = [0u8; 16];
    ghash_blocks(&mut y, h, aad);
    ghash_blocks(&mut y, h, ct);
    let mut lenb = [0u8; 16];
    lenb[..8].copy_from_slice(&bit_len(aad.len())?.to_be_bytes());
    lenb[8..].copy_from_slice(&bit_len(ct.len())?.to_be_bytes());
    for i in 0..16 { y[i] ^= lenb[i]; }
    Ok(gf_mul(&y, h))
}

fn ghash_blocks(y: &mut [u8; 16], h: &[u8; 16], data: &[u8]) {
    let mut i = 0;
    while i < data.len() {
        let n = (data.len() - i).min(16);
        for b in 0..n { y[b] ^= data[i + b]; }
        *y = gf_mul(y, h);
        i += n;
    }
}

fn gf_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for bit in 0..128 {
        let selector = (x[bit / 8] >> (7 - (bit % 8))) & 1;
        let mask = 0u8.wrapping_sub(selector);
        for i in 0..16 { z[i] ^= v[i] & mask; }
        let lsb = v[15] & 1;
        let reduce = 0u8.wrapping_sub(lsb);
        let mut carry = 0u8;
        for i in 0..16 {
            let next = (v[i] & 1) << 7;
            v[i] = (v[i] >> 1) | carry;
            carry = next;
        }
        v[0] ^= 0xe1 & reduce;
    }
    z
}

fn chacha_aead(key: &[u8], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != 32 { return Err("ChaCha20-Poly1305 needs a 32-byte key.".into()); }
    let mut key32 = [0u8; 32];
    key32.copy_from_slice(key);
    let otk = chacha_block(&key32, 0, nonce);
    let mut ct = vec![0u8; plain.len()];
    apply_chacha(&key32, nonce, 1, plain, &mut ct);
    let mut mac_data = Vec::new();
    mac_data.extend_from_slice(aad);
    mac_data.resize((aad.len() + 15) & !15, 0);
    let ct_len = ct.len();
    mac_data.extend_from_slice(&ct);
    mac_data.resize(mac_data.len() + ((16 - (ct_len % 16)) % 16), 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ct_len as u64).to_le_bytes());
    let mut poly = [0u8; 32];
    poly.copy_from_slice(&otk[..32]);
    ct.extend(poly1305(&poly, &mac_data));
    Ok(ct)
}

fn chacha_open(key: &[u8], nonce: &[u8; 12], aad: &[u8], boxed: &[u8]) -> Result<Vec<u8>, String> {
    if boxed.len() < 16 || key.len() != 32 { return Err("ChaCha20-Poly1305 ciphertext is incomplete.".into()); }
    let (ct, tag) = boxed.split_at(boxed.len() - 16);
    let mut key32 = [0u8; 32];
    key32.copy_from_slice(key);
    let otk = chacha_block(&key32, 0, nonce);
    let mut mac_data = Vec::new();
    mac_data.extend_from_slice(aad);
    mac_data.resize((aad.len() + 15) & !15, 0);
    mac_data.extend_from_slice(ct);
    mac_data.resize(mac_data.len() + ((16 - (ct.len() % 16)) % 16), 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    let mut poly = [0u8; 32];
    poly.copy_from_slice(&otk[..32]);
    let expect = poly1305(&poly, &mac_data);
    if !tags_equal(&expect, tag) { return Err("TLS record authentication failed.".into()); }
    let mut plain = vec![0u8; ct.len()];
    apply_chacha(&key32, nonce, 1, ct, &mut plain);
    Ok(plain)
}

fn apply_chacha(key: &[u8; 32], nonce: &[u8; 12], mut counter: u32, input: &[u8], output: &mut [u8]) {
    let mut off = 0;
    while off < input.len() {
        let block = chacha_block(key, counter, nonce);
        let n = (input.len() - off).min(64);
        for i in 0..n { output[off + i] = input[off + i] ^ block[i]; }
        off += n;
        counter = counter.wrapping_add(1);
    }
}

fn chacha_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut s = [0u32; 16];
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for i in 0..8 { s[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap()); }
    s[12] = counter;
    for i in 0..3 { s[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap()); }
    let init = s;
    for _ in 0..10 {
        quarter(&mut s, 0, 4, 8, 12); quarter(&mut s, 1, 5, 9, 13);
        quarter(&mut s, 2, 6, 10, 14); quarter(&mut s, 3, 7, 11, 15);
        quarter(&mut s, 0, 5, 10, 15); quarter(&mut s, 1, 6, 11, 12);
        quarter(&mut s, 2, 7, 8, 13); quarter(&mut s, 3, 4, 9, 14);
    }
    for i in 0..16 { s[i] = s[i].wrapping_add(init[i]); }
    let mut out = [0u8; 64];
    for i in 0..16 { out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes()); }
    out
}

fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(7);
}

/// Poly1305 with a fixed 26-bit limb schedule. Reduction and the final
/// comparison use masks, so the tag path does not branch on accumulator bits.
fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    const MASK: u64 = 0x3ff_ffff;
    let word = |i: usize| u32::from_le_bytes(key[i..i + 4].try_into().unwrap()) as u64;
    let t0 = word(0);
    let t1 = word(4);
    let t2 = word(8);
    let t3 = word(12);
    let r0 = t0 & MASK;
    let r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ff_ff03;
    let r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ff_c0ff;
    let r3 = ((t2 >> 14) | (t3 << 18)) & 0x3f0_3fff;
    let r4 = (t3 >> 8) & 0x00f_ffff;
    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;
    let mut h0 = 0u64;
    let mut h1 = 0u64;
    let mut h2 = 0u64;
    let mut h3 = 0u64;
    let mut h4 = 0u64;
    let mut offset = 0usize;
    while offset < msg.len() {
        let take = (msg.len() - offset).min(16);
        let mut block = [0u8; 16];
        block[..take].copy_from_slice(&msg[offset..offset + take]);
        let hibit = if take == 16 { 1u64 << 24 } else { 0 };
        if take < 16 {
            block[take] = 1;
        }
        let u0 = u32::from_le_bytes(block[0..4].try_into().unwrap()) as u64;
        let u1 = u32::from_le_bytes(block[4..8].try_into().unwrap()) as u64;
        let u2 = u32::from_le_bytes(block[8..12].try_into().unwrap()) as u64;
        let u3 = u32::from_le_bytes(block[12..16].try_into().unwrap()) as u64;
        h0 += u0 & MASK;
        h1 += ((u0 >> 26) | (u1 << 6)) & MASK;
        h2 += ((u1 >> 20) | (u2 << 12)) & MASK;
        h3 += ((u2 >> 14) | (u3 << 18)) & MASK;
        h4 += (u3 >> 8) | hibit;
        let d0 = h0 as u128 * r0 as u128 + h1 as u128 * s4 as u128 + h2 as u128 * s3 as u128 + h3 as u128 * s2 as u128 + h4 as u128 * s1 as u128;
        let mut d1 = h0 as u128 * r1 as u128 + h1 as u128 * r0 as u128 + h2 as u128 * s4 as u128 + h3 as u128 * s3 as u128 + h4 as u128 * s2 as u128;
        let mut d2 = h0 as u128 * r2 as u128 + h1 as u128 * r1 as u128 + h2 as u128 * r0 as u128 + h3 as u128 * s4 as u128 + h4 as u128 * s3 as u128;
        let mut d3 = h0 as u128 * r3 as u128 + h1 as u128 * r2 as u128 + h2 as u128 * r1 as u128 + h3 as u128 * r0 as u128 + h4 as u128 * s4 as u128;
        let mut d4 = h0 as u128 * r4 as u128 + h1 as u128 * r3 as u128 + h2 as u128 * r2 as u128 + h3 as u128 * r1 as u128 + h4 as u128 * r0 as u128;
        let mut c = (d0 >> 26) as u64;
        h0 = d0 as u64 & MASK;
        d1 += c as u128;
        c = (d1 >> 26) as u64;
        h1 = d1 as u64 & MASK;
        d2 += c as u128;
        c = (d2 >> 26) as u64;
        h2 = d2 as u64 & MASK;
        d3 += c as u128;
        c = (d3 >> 26) as u64;
        h3 = d3 as u64 & MASK;
        d4 += c as u128;
        c = (d4 >> 26) as u64;
        h4 = d4 as u64 & MASK;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= MASK;
        h1 += c;
        offset += take;
    }
    let mut c = h1 >> 26;
    h1 &= MASK;
    h2 += c;
    c = h2 >> 26;
    h2 &= MASK;
    h3 += c;
    c = h3 >> 26;
    h3 &= MASK;
    h4 += c;
    c = h4 >> 26;
    h4 &= MASK;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= MASK;
    h1 += c;
    let mut g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= MASK;
    let mut g1 = h1 + c;
    c = g1 >> 26;
    g1 &= MASK;
    let mut g2 = h2 + c;
    c = g2 >> 26;
    g2 &= MASK;
    let mut g3 = h3 + c;
    c = g3 >> 26;
    g3 &= MASK;
    let g4 = h4 + c;
    let g4_wrapped = g4.wrapping_sub(1 << 26);
    let mask = ((g4_wrapped as u32) >> 31).wrapping_sub(1) as u64;
    let keep = (!mask) & 0xffff_ffff;
    let pick = |h: u64, g: u64| (h & keep) | (g & mask);
    h0 = pick(h0, g0);
    h1 = pick(h1, g1);
    h2 = pick(h2, g2);
    h3 = pick(h3, g3);
    h4 = pick(h4, g4_wrapped & MASK);
    let mut f = h0 | (h1 << 26);
    let mut o0 = f as u32;
    f = (h1 >> 6) | (h2 << 20);
    let mut o1 = f as u32;
    f = (h2 >> 12) | (h3 << 14);
    let mut o2 = f as u32;
    f = (h3 >> 18) | (h4 << 8);
    let mut o3 = f as u32;
    let pad = |i: usize| u32::from_le_bytes(key[i..i + 4].try_into().unwrap()) as u64;
    f = o0 as u64 + pad(16);
    o0 = f as u32;
    f = o1 as u64 + pad(20) + (f >> 32);
    o1 = f as u32;
    f = o2 as u64 + pad(24) + (f >> 32);
    o2 = f as u32;
    f = o3 as u64 + pad(28) + (f >> 32);
    o3 = f as u32;
    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&o0.to_le_bytes());
    tag[4..8].copy_from_slice(&o1.to_le_bytes());
    tag[8..12].copy_from_slice(&o2.to_le_bytes());
    tag[12..16].copy_from_slice(&o3.to_le_bytes());
    tag
}

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const K512: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];
