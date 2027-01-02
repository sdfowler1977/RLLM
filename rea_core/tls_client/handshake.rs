//! The TLS 1.3 client handshake (RFC 8446 section 4).
//!
//! The module builds the client hello, drives the server's flight, derives
//! the handshake and application traffic secrets, verifies the server's
//! certificate chain, and verifies the server's signature over the
//! transcript. Research: RFC 8446, RFC 6066, RFC 7748, RFC 8447, RFC 8866.

use crate::x25519::x25519;
use crate::tls_client::certificate::{self, Certificate};
use crate::tls_client::encoding::{ecdsa_verify, hash_bytes, rsa_pss_verify, PublicKey};
use crate::tls_client::record::{Direction, Records, HANDSHAKE};
use crate::tls_client::Trust;
use crate::tls_keylog::{hash_len, hkdf_expand_label, hkdf_extract, hmac, suite_of, Dig, Suite};
use std::io::{self, Read};

/// The X25519 named group.
pub const GROUP_X25519: u16 = 0x001d;

/// The TLS 1.3 version number.
pub const TLS13: u16 = 0x0304;

const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const NEW_SESSION_TICKET: u8 = 4;
const ENCRYPTED_EXTENSIONS: u8 = 8;
const CERTIFICATE: u8 = 11;
const CERTIFICATE_REQUEST: u8 = 13;
const CERTIFICATE_VERIFY: u8 = 15;
const FINISHED: u8 = 20;

const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_COOKIE: u16 = 44;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;

/// The random that marks a hello retry request.
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c,
    0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// The cipher suites this client offers.
const CIPHER_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];

/// The signature schemes this client offers.
///
/// The PKCS#1 signature schemes are not offered because RFC 8446 section
/// 4.4.3 does not allow them in a TLS 1.3 certificate verify message.
const SIGNATURE_SCHEMES: [u16; 4] = [0x0403, 0x0503, 0x0804, 0x0805];

/// The largest handshake message this client accepts.
const MAX_HANDSHAKE_MESSAGE: usize = 1 << 20;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn failed(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, message.into())
}

/// Fill a buffer with bytes from the system random number generator.
fn random_bytes(length: usize) -> io::Result<Vec<u8>> {
    let mut file = std::fs::File::open("/dev/urandom").map_err(|error| {
        failed(format!("The system random number generator could not be opened: {error}"))
    })?;
    let mut out = vec![0u8; length];
    file.read_exact(&mut out).map_err(|error| {
        failed(format!("The system random number generator could not be read: {error}"))
    })?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Message helpers
// ---------------------------------------------------------------------------

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u24(out: &mut Vec<u8>, value: usize) {
    out.push(((value >> 16) & 0xff) as u8);
    out.push(((value >> 8) & 0xff) as u8);
    out.push((value & 0xff) as u8);
}

/// A reader over a byte slice that refuses to run past its end.
struct Cursor<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Cursor { data, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.position
    }

    fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    fn take(&mut self, length: usize) -> io::Result<&'a [u8]> {
        if length > self.remaining() {
            return Err(invalid("A TLS handshake message ends inside a field."));
        }
        let out = &self.data[self.position..self.position + length];
        self.position += length;
        Ok(out)
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> io::Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u24(&mut self) -> io::Result<usize> {
        let bytes = self.take(3)?;
        Ok((usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]))
    }

    fn vec8(&mut self) -> io::Result<&'a [u8]> {
        let length = self.u8()? as usize;
        self.take(length)
    }

    fn vec16(&mut self) -> io::Result<&'a [u8]> {
        let length = self.u16()? as usize;
        self.take(length)
    }

    fn vec24(&mut self) -> io::Result<&'a [u8]> {
        let length = self.u24()?;
        self.take(length)
    }
}

/// One extension of a handshake message.
struct Extension {
    extension_type: u16,
    data: Vec<u8>,
}

fn parse_extensions(data: &[u8]) -> io::Result<Vec<Extension>> {
    let mut cursor = Cursor::new(data);
    let mut extensions = Vec::new();
    while !cursor.is_empty() {
        let extension_type = cursor.u16()?;
        let body = cursor.vec16()?;
        extensions.push(Extension { extension_type, data: body.to_vec() });
    }
    Ok(extensions)
}

fn find_extension<'a>(extensions: &'a [Extension], extension_type: u16) -> Option<&'a Extension> {
    extensions.iter().find(|extension| extension.extension_type == extension_type)
}

/// Build a handshake message with its type and length header.
fn handshake_message(message_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(message_type);
    push_u24(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

/// Build the client hello.
fn build_client_hello(
    client_random: &[u8; 32],
    session_id: &[u8],
    key_share: &[u8; 32],
    cookie: Option<&[u8]>,
    server_name: Option<&str>,
) -> Vec<u8> {
    let mut body = Vec::new();
    push_u16(&mut body, 0x0303);
    body.extend_from_slice(client_random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    push_u16(&mut body, (CIPHER_SUITES.len() * 2) as u16);
    for suite in CIPHER_SUITES {
        push_u16(&mut body, suite);
    }
    body.push(1);
    body.push(0);

    let mut extensions = Vec::new();

    // The server name extension carries the host name only. RFC 6066 does
    // not allow an address literal in the host name field.
    if let Some(name) = server_name {
        let mut entry = Vec::new();
        entry.push(0u8);
        push_u16(&mut entry, name.len() as u16);
        entry.extend_from_slice(name.as_bytes());
        let mut body = Vec::new();
        push_u16(&mut body, entry.len() as u16);
        body.extend_from_slice(&entry);
        extensions.push((EXT_SERVER_NAME, body));
    }

    // The supported groups extension names the groups this client offers.
    {
        let mut body = Vec::new();
        push_u16(&mut body, 2);
        push_u16(&mut body, GROUP_X25519);
        extensions.push((EXT_SUPPORTED_GROUPS, body));
    }

    // The signature algorithms extension names the schemes this client offers.
    {
        let mut body = Vec::new();
        push_u16(&mut body, (SIGNATURE_SCHEMES.len() * 2) as u16);
        for scheme in SIGNATURE_SCHEMES {
            push_u16(&mut body, scheme);
        }
        extensions.push((EXT_SIGNATURE_ALGORITHMS, body));
    }

    // The supported versions extension names TLS 1.3.
    {
        let mut body = Vec::new();
        body.push(2);
        push_u16(&mut body, TLS13);
        extensions.push((EXT_SUPPORTED_VERSIONS, body));
    }

    // The key share extension carries the client's X25519 public key.
    {
        let mut entry = Vec::new();
        push_u16(&mut entry, GROUP_X25519);
        push_u16(&mut entry, key_share.len() as u16);
        entry.extend_from_slice(key_share);
        let mut body = Vec::new();
        push_u16(&mut body, entry.len() as u16);
        body.extend_from_slice(&entry);
        extensions.push((EXT_KEY_SHARE, body));
    }

    // The cookie extension carries the cookie a hello retry request asked
    // this client to repeat.
    if let Some(cookie) = cookie {
        let mut body = Vec::new();
        push_u16(&mut body, cookie.len() as u16);
        body.extend_from_slice(cookie);
        extensions.push((EXT_COOKIE, body));
    }

    let mut extension_bytes = Vec::new();
    for (extension_type, data) in &extensions {
        push_u16(&mut extension_bytes, *extension_type);
        push_u16(&mut extension_bytes, data.len() as u16);
        extension_bytes.extend_from_slice(data);
    }
    push_u16(&mut body, extension_bytes.len() as u16);
    body.extend_from_slice(&extension_bytes);
    handshake_message(CLIENT_HELLO, &body)
}

/// The contents of a server hello.
struct ServerHello {
    random: [u8; 32],
    cipher_suite: u16,
    extensions: Vec<Extension>,
}

fn parse_server_hello(body: &[u8]) -> io::Result<ServerHello> {
    let mut cursor = Cursor::new(body);
    let _legacy_version = cursor.u16()?;
    let random_bytes = cursor.take(32)?;
    let mut random = [0u8; 32];
    random.copy_from_slice(random_bytes);
    let _session_id_echo = cursor.vec8()?;
    let cipher_suite = cursor.u16()?;
    let _compression = cursor.u8()?;
    let extension_bytes = cursor.vec16()?;
    let extensions = parse_extensions(extension_bytes)?;
    Ok(ServerHello { random, cipher_suite, extensions })
}

/// The traffic secrets and the negotiated parameters of a finished handshake.
pub struct Outcome {
    pub suite: Suite,
    pub peer_certificates: Vec<Certificate>,
    pub client_application_secret: Vec<u8>,
    pub server_application_secret: Vec<u8>,
}

/// Read one handshake message from the record layer.
fn read_message(records: &mut Records, buffer: &mut Vec<u8>) -> io::Result<(u8, Vec<u8>, Vec<u8>)> {
    loop {
        if buffer.len() >= 4 {
            let length = (usize::from(buffer[1]) << 16) | (usize::from(buffer[2]) << 8) | usize::from(buffer[3]);
            if length > MAX_HANDSHAKE_MESSAGE {
                return Err(invalid("A TLS handshake message is larger than the message limit."));
            }
            if buffer.len() >= 4 + length {
                let message: Vec<u8> = buffer.drain(..4 + length).collect();
                let body = message[4..].to_vec();
                return Ok((message[0], body, message));
            }
        }
        let (content_type, payload) = records.read_record()?;
        if content_type != HANDSHAKE {
            return Err(invalid("A TLS record carries data where a handshake message was expected."));
        }
        if payload.len() > MAX_HANDSHAKE_MESSAGE {
            return Err(invalid("A TLS handshake record is larger than the message limit."));
        }
        buffer.extend_from_slice(&payload);
    }
}

/// Read the next server flight message. A session ticket the server
/// interleaved is consumed here: this client does not resume, so the
/// ticket is spent at the handshake that delivered it, and it is not
/// part of the transcript.
fn read_flight_message(records: &mut Records, buffer: &mut Vec<u8>) -> io::Result<(u8, Vec<u8>, Vec<u8>)> {
    loop {
        let message = read_message(records, buffer)?;
        if message.0 != NEW_SESSION_TICKET {
            return Ok(message);
        }
    }
}

/// Derive a secret from a label and a transcript hash.
fn derive_secret(hash: Dig, secret: &[u8], label: &str, transcript_hash: &[u8]) -> io::Result<Vec<u8>> {
    hkdf_expand_label(hash, secret, label, transcript_hash, hash_len(hash))
        .map_err(|reason| failed(format!("The TLS {label} secret could not be derived: {reason}")))
}

/// The transcript hash of the handshake messages so far.
fn transcript_hash(hash: Dig, transcript: &[u8]) -> Vec<u8> {
    hash_bytes(hash, transcript)
}

/// The verify data of a finished message.
fn finished_verify_data(hash: Dig, base_key: &[u8], transcript: &[u8]) -> io::Result<Vec<u8>> {
    let finished_key = hkdf_expand_label(hash, base_key, "finished", &[], hash_len(hash))
        .map_err(|reason| failed(format!("The TLS finished key could not be derived: {reason}")))?;
    Ok(hmac(hash, &finished_key, &transcript_hash(hash, transcript)))
}

/// The content a certificate verify message signs.
fn certificate_verify_content(transcript_hash: &[u8]) -> Vec<u8> {
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    content.push(0);
    content.extend_from_slice(transcript_hash);
    content
}

/// A signature scheme this client accepts.
enum VerifyScheme {
    EcdsaP256,
    EcdsaP384,
    RsaPssSha256,
    RsaPssSha384,
}

impl VerifyScheme {
    fn from_code(code: u16) -> Option<VerifyScheme> {
        Some(match code {
            0x0403 => VerifyScheme::EcdsaP256,
            0x0503 => VerifyScheme::EcdsaP384,
            0x0804 => VerifyScheme::RsaPssSha256,
            0x0805 => VerifyScheme::RsaPssSha384,
            _ => return None,
        })
    }
}

/// Verify the signature a server made over the transcript.
fn verify_server_signature(scheme: u16, key: &PublicKey, content: &[u8], signature: &[u8]) -> io::Result<()> {
    let scheme = VerifyScheme::from_code(scheme)
        .ok_or_else(|| invalid(format!("The server used the unsupported signature scheme {scheme}.")))?;
    let reason = match (&scheme, key) {
        (VerifyScheme::EcdsaP256, PublicKey::Ec { curve, point }) => {
            if curve.size != 32 {
                Some("the server signed with a curve this client did not offer.".to_owned())
            } else {
                ecdsa_verify(curve, point, &hash_bytes(Dig::Sha256, content), signature).err()
            }
        }
        (VerifyScheme::EcdsaP384, PublicKey::Ec { curve, point }) => {
            if curve.size != 48 {
                Some("the server signed with a curve this client did not offer.".to_owned())
            } else {
                ecdsa_verify(curve, point, &hash_bytes(Dig::Sha384, content), signature).err()
            }
        }
        (VerifyScheme::RsaPssSha256, PublicKey::Rsa(key)) => {
            rsa_pss_verify(key, Dig::Sha256, &hash_bytes(Dig::Sha256, content), signature).err()
        }
        (VerifyScheme::RsaPssSha384, PublicKey::Rsa(key)) => {
            rsa_pss_verify(key, Dig::Sha384, &hash_bytes(Dig::Sha384, content), signature).err()
        }
        _ => Some("the server signed with a key kind that does not match its signature scheme.".to_owned()),
    };
    match reason {
        Some(reason) => Err(invalid(format!("The server's certificate verify signature did not verify: {reason}"))),
        None => Ok(()),
    }
}

/// The certificate list of a certificate message.
fn parse_certificate_message(body: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    let mut cursor = Cursor::new(body);
    let _context = cursor.vec8()?;
    let list = cursor.vec24()?;
    let mut inner = Cursor::new(list);
    let mut certificates = Vec::new();
    while !inner.is_empty() {
        let entry = inner.vec24()?;
        let _extensions = inner.vec16()?;
        certificates.push(entry.to_vec());
    }
    Ok(certificates)
}

/// Perform the client handshake.
///
/// The trust decision is carried in the `trust` argument rather than in a
/// trust anchor list, so a caller can name an anchor set or an exact pinned
/// certificate and the handshake honours it. The system trust store is the
/// default and is read before the client hello goes out.
pub fn perform(records: &mut Records, server_name: &str, trust: &Trust) -> io::Result<Outcome> {
    let trust_anchors: &[certificate::Certificate] = match trust {
        Trust::System => super::trust_anchors()?,
        Trust::Anchors(anchors) => anchors.as_slice(),
        Trust::ExactLeaf(_) | Trust::CaptureOnly => &[],
    };
    let client_random_bytes = random_bytes(32)?;
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&client_random_bytes);
    let session_id = random_bytes(32)?;
    let private_bytes = random_bytes(32)?;
    let mut private = [0u8; 32];
    private.copy_from_slice(&private_bytes);
    let mut base_point = [0u8; 32];
    base_point[0] = 9;
    let mut public_key = x25519(&private, &base_point);

    let sni = if server_name.parse::<std::net::IpAddr>().is_ok() { None } else { Some(server_name) };

    let mut transcript: Vec<u8> = Vec::new();
    let mut cookie: Option<Vec<u8>> = None;
    let mut server_hello: ServerHello = ServerHello { random: [0u8; 32], cipher_suite: 0, extensions: Vec::new() };
    let shared_secret;

    for attempt in 0..2 {
        let hello = build_client_hello(&client_random, &session_id, &public_key, cookie.as_deref(), sni);
        transcript.extend_from_slice(&hello);
        records.write_record(HANDSHAKE, &hello)?;

        let mut buffer = Vec::new();
        let (message_type, body, raw) = read_message(records, &mut buffer)?;
        if message_type != SERVER_HELLO {
            return Err(invalid("The server did not send a hello."));
        }
        transcript.extend_from_slice(&raw);
        let hello = parse_server_hello(&body)?;

        if hello.random == HELLO_RETRY_RANDOM {
            if attempt > 0 {
                return Err(invalid("The server asked for a hello retry more than once."));
            }
            // The retry names the group it wants and may carry a cookie that
            // this client must repeat.
            let key_share = find_extension(&hello.extensions, EXT_KEY_SHARE)
                .ok_or_else(|| invalid("The hello retry request does not name a group."))?;
            let mut cursor = Cursor::new(&key_share.data);
            let group = cursor.u16()?;
            if group != GROUP_X25519 {
                return Err(invalid("The server asked for a group this client does not offer."));
            }
            if let Some(cookie_extension) = find_extension(&hello.extensions, EXT_COOKIE) {
                let mut cookie_cursor = Cursor::new(&cookie_extension.data);
                cookie = Some(cookie_cursor.vec16()?.to_vec());
            }
            // The retry carries a new random key share.
            let private_bytes = random_bytes(32)?;
            private.copy_from_slice(&private_bytes);
            public_key = x25519(&private, &base_point);
            continue;
        }

        server_hello = hello;
        break;
    }

    let suite = suite_of(server_hello.cipher_suite)
        .ok_or_else(|| invalid(format!("The server chose the unsupported cipher suite {}.", server_hello.cipher_suite)))?;
    if !suite.tls13 {
        return Err(invalid("The server chose a cipher suite that is not a TLS 1.3 suite."));
    }
    if !CIPHER_SUITES.contains(&server_hello.cipher_suite) {
        return Err(invalid("The server chose a cipher suite this client did not offer."));
    }

    // The server's key share carries its X25519 public key.
    let key_share = find_extension(&server_hello.extensions, EXT_KEY_SHARE)
        .ok_or_else(|| invalid("The server hello does not carry a key share."))?;
    let mut cursor = Cursor::new(&key_share.data);
    let group = cursor.u16()?;
    if group != GROUP_X25519 {
        return Err(invalid("The server chose a group this client did not offer."));
    }
    let server_public = cursor.vec16()?;
    if server_public.len() != 32 {
        return Err(invalid("The server's X25519 key share has the wrong length."));
    }
    let mut peer = [0u8; 32];
    peer.copy_from_slice(server_public);
    shared_secret = x25519(&private, &peer);
    if shared_secret.iter().all(|byte| *byte == 0) {
        return Err(invalid("The key exchange produced an all zero shared secret."));
    }

    let hash = suite.hash;
    let hash_size = hash_len(hash);
    let empty_hash = hash_bytes(hash, &[]);

    // RFC 8446 section 7.1: the early secret, the derived secret and the
    // handshake secret.
    let early_secret = hkdf_extract(hash, &[], &vec![0u8; hash_size]);
    let derived = derive_secret(hash, &early_secret, "derived", &empty_hash)?;
    let handshake_secret = hkdf_extract(hash, &derived, &shared_secret);

    let hello_hash = transcript_hash(hash, &transcript);
    let client_handshake_secret = derive_secret(hash, &handshake_secret, "c hs traffic", &hello_hash)?;
    let server_handshake_secret = derive_secret(hash, &handshake_secret, "s hs traffic", &hello_hash)?;

    records.set_write_direction(Direction::from_secret(suite, &client_handshake_secret)?);
    records.set_read_direction(Direction::from_secret(suite, &server_handshake_secret)?);

    // The server's flight: encrypted extensions, certificate, certificate
    // verify and finished.
    let mut buffer = Vec::new();
    let (message_type, _body, raw) = read_flight_message(records, &mut buffer)?;
    if message_type == CERTIFICATE_REQUEST {
        // The server asks for a client certificate. This client has none to
        // offer and answers with an empty certificate list.
        transcript.extend_from_slice(&raw);
        let mut empty = Vec::new();
        empty.push(0);
        push_u24(&mut empty, 0);
        let message = handshake_message(CERTIFICATE, &empty);
        records.write_record(HANDSHAKE, &message)?;
        transcript.extend_from_slice(&message);
        let (message_type, _body, raw) = read_flight_message(records, &mut buffer)?;
        if message_type != ENCRYPTED_EXTENSIONS {
            return Err(invalid("The server did not send its encrypted extensions."));
        }
        transcript.extend_from_slice(&raw);
    } else if message_type == ENCRYPTED_EXTENSIONS {
        transcript.extend_from_slice(&raw);
    } else {
        return Err(invalid("The server did not send its encrypted extensions."));
    }

    let (message_type, body, raw) = read_flight_message(records, &mut buffer)?;
    if message_type != CERTIFICATE {
        return Err(invalid("The server did not send its certificate."));
    }
    let certificate_entries = parse_certificate_message(&body)?;
    if certificate_entries.is_empty() {
        return Err(invalid("The server sent an empty certificate list."));
    }
    transcript.extend_from_slice(&raw);

    let mut peer_certificates = Vec::new();
    for entry in &certificate_entries {
        peer_certificates.push(
            certificate::parse_certificate(entry)
                .map_err(|reason| invalid(format!("A certificate the server sent could not be read: {reason}")))?,
        );
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0);
    // The trust decision decides which certificates this product accepts. It
    // never decides whether the server's signature is checked: the signature
    // over the transcript is verified below in every mode, so a peer still has
    // to hold the private key of the certificate it presented.
    match trust {
        Trust::ExactLeaf(pin) => {
            certificate::validate_pinned_leaf(&peer_certificates, pin, now)
                .map_err(|reason| invalid(format!("The server's pinned certificate was not accepted: {reason}")))?;
        }
        Trust::CaptureOnly => {
            // A capture decides nothing. The certificate is recorded, not
            // trusted, and the caller has to confirm it out of band before any
            // later connection treats it as an identity.
        }
        Trust::System | Trust::Anchors(_) => {
            certificate::validate_path(&peer_certificates, trust_anchors, server_name, now)
                .map_err(|reason| invalid(format!("The server's certificate chain was not accepted: {reason}")))?;
        }
    }

    let (message_type, body, raw) = read_flight_message(records, &mut buffer)?;
    if message_type != CERTIFICATE_VERIFY {
        return Err(invalid("The server did not send its certificate verify message."));
    }
    let mut cursor = Cursor::new(&body);
    let scheme = cursor.u16()?;
    let signature = cursor.vec16()?;
    if !cursor.is_empty() {
        return Err(invalid("The server's certificate verify message carries extra data."));
    }
    // The signature covers the transcript up to and including the
    // certificate message.
    let content = certificate_verify_content(&transcript_hash(hash, &transcript));
    verify_server_signature(scheme, &peer_certificates[0].public_key, &content, signature)?;
    transcript.extend_from_slice(&raw);

    let (message_type, body, raw) = read_flight_message(records, &mut buffer)?;
    if message_type != FINISHED {
        return Err(invalid("The server did not send its finished message."));
    }
    let expected = finished_verify_data(hash, &server_handshake_secret, &transcript)?;
    if !crate::tls_keylog::tags_equal(&expected, &body) {
        return Err(invalid("The server's finished message did not verify."));
    }
    transcript.extend_from_slice(&raw);

    // The application traffic secrets use the transcript up to and
    // including the server's finished message.
    // RFC 8446 section 7.1: the master secret is an extract whose salt is
    // the derived value of the handshake secret and whose input keying
    // material is a string of hash length zeros.
    let derived_from_handshake = derive_secret(hash, &handshake_secret, "derived", &empty_hash)?;
    let master_secret = hkdf_extract(hash, &derived_from_handshake, &vec![0u8; hash_size]);
    let flight_hash = transcript_hash(hash, &transcript);
    let client_application_secret = derive_secret(hash, &master_secret, "c ap traffic", &flight_hash)?;
    let server_application_secret = derive_secret(hash, &master_secret, "s ap traffic", &flight_hash)?;

    // The server switches to its application keys after its finished
    // message, so the read direction changes before this client answers.
    records.set_read_direction(Direction::from_secret(suite, &server_application_secret)?);

    let client_verify_data = finished_verify_data(hash, &client_handshake_secret, &transcript)?;
    let message = handshake_message(FINISHED, &client_verify_data);
    records.write_record(HANDSHAKE, &message)?;
    transcript.extend_from_slice(&message);

    records.set_write_direction(Direction::from_secret(suite, &client_application_secret)?);

    Ok(Outcome { suite, peer_certificates, client_application_secret, server_application_secret })
}

/// The hash a traffic secret update uses.
pub fn updated_secret(hash: Dig, secret: &[u8]) -> io::Result<Vec<u8>> {
    hkdf_expand_label(hash, secret, "traffic upd", &[], hash_len(hash))
        .map_err(|reason| failed(format!("The TLS traffic update secret could not be derived: {reason}")))
}
