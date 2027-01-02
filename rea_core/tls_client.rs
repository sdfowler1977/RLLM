//! The product's TLS 1.3 client.
//!
//! The module implements a TLS 1.3 client (RFC 8446) over a TCP stream, with
//! X.509 certificate parsing and path validation (RFC 5280), server name
//! matching (RFC 6125), the X25519 key exchange (RFC 7748), the AES-GCM and
//! ChaCha20-Poly1305 record ciphers (RFC 5288, RFC 8439), and an HTTP/1.1
//! client (RFC 9110). It replaces the platform TLS library that the client
//! used to bind to.

#[path = "tls_client/certificate.rs"]
pub mod certificate;
#[path = "tls_client/encoding.rs"]
pub mod encoding;
#[path = "tls_client/handshake.rs"]
pub mod handshake;
#[path = "tls_client/http.rs"]
pub mod http;
#[path = "tls_client/record.rs"]
pub mod record;

use crate::tls_client::handshake::Outcome;
use crate::tls_client::record::{Records, APPLICATION_DATA, HANDSHAKE};
use crate::tls_keylog::Suite;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The handshake message type of a key update.
const KEY_UPDATE: u8 = 24;
/// The handshake message type of a new session ticket.
const NEW_SESSION_TICKET: u8 = 4;
/// The largest handshake message this client accepts after the handshake.
const MAX_HANDSHAKE_MESSAGE: usize = 65_536;
/// The largest number of redirects a fetch follows.
const MAX_REDIRECTS: usize = 10;

/// Whether a status code names a redirect.
fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// The trust anchors of this host, read once.
fn trust_anchors() -> io::Result<&'static [certificate::Certificate]> {
    static ANCHORS: OnceLock<std::result::Result<Vec<certificate::Certificate>, String>> = OnceLock::new();
    let stored = ANCHORS.get_or_init(certificate::load_trust_anchors);
    match stored {
        Ok(anchors) => Ok(anchors),
        Err(reason) => Err(io::Error::new(
            io::ErrorKind::Other,
            format!("The trust store could not be read: {reason}"),
        )),
    }
}

/// How a connection decides that the peer's certificate is one to trust.
///
/// The system trust store is the default. A caller that talks to a device on
/// a private network names the anchors it holds, or the exact certificate the
/// device is allowed to present, instead of widening what is accepted.
#[derive(Clone)]
pub enum Trust {
    /// The system trust store.
    System,
    /// A private set of trust anchors. The certification path has to end at
    /// one of them, and the name is matched against the leaf as usual.
    Anchors(Vec<certificate::Certificate>),
    /// The exact bytes of the one end entity certificate the peer may present.
    ///
    /// The bytes replace the name match: they are the exact identity a peer
    /// that cannot supply a usable name is held to. The validity window, the
    /// key usage, the extended key usage and the server's signature over the
    /// transcript are still checked.
    ExactLeaf(Vec<u8>),
    /// Record the certificate the peer presents and decide nothing.
    ///
    /// This is the capture a trust on first use needs. The result is an
    /// observation and never an authenticated identity.
    CaptureOnly,
}

/// A TLS 1.3 connection that carries application data.
pub struct TlsStream {
    records: Records,
    /// Application data that was read but not yet handed to the caller.
    pending: Vec<u8>,
    suite: Suite,
    read_secret: Vec<u8>,
    write_secret: Vec<u8>,
    /// Handshake bytes that arrived after the handshake and do not yet make
    /// a whole message. A handshake message may span several records.
    handshake_buffer: Vec<u8>,
    /// The peer closed the connection.
    closed: bool,
    /// The peer certificate chain this connection verified, in the order
    /// the server sent it.
    peer_certificates: Vec<certificate::Certificate>,
}

/// Connect to a peer and complete the TLS 1.3 handshake.
pub fn connect(tcp: TcpStream, server_name: &str) -> io::Result<TlsStream> {
    connect_with_deadline(tcp, server_name, None)
}

/// Connect to a peer and complete the TLS 1.3 handshake before a deadline.
pub fn connect_with_deadline(tcp: TcpStream, server_name: &str, deadline: Option<Instant>) -> io::Result<TlsStream> {
    connect_with_trust(tcp, server_name, Trust::System, deadline)
}

/// Connect to a peer and complete the TLS 1.3 handshake with an explicit
/// trust decision.
///
/// The trust decision travels with the handshake, so the certificate the peer
/// presents is held to the caller's decision rather than to a default. The
/// deadline bounds every record the connection reads and writes.
pub fn connect_with_trust(
    tcp: TcpStream,
    server_name: &str,
    trust: Trust,
    deadline: Option<Instant>,
) -> io::Result<TlsStream> {
    let mut records = Records::new(tcp);
    records.set_deadline(deadline);
    let outcome: Outcome = handshake::perform(&mut records, server_name, &trust)?;
    Ok(TlsStream {
        records,
        pending: Vec::new(),
        suite: outcome.suite,
        read_secret: outcome.server_application_secret,
        write_secret: outcome.client_application_secret,
        handshake_buffer: Vec::new(),
        closed: false,
        peer_certificates: outcome.peer_certificates,
    })
}

/// Connect to a peer and validate its chain against a private anchor set.
///
/// The path has to end at one of the anchors and the name is matched against
/// the leaf, so this mode is for a device whose certificate a private
/// authority issued.
pub fn connect_with_anchor(
    tcp: TcpStream,
    server_name: &str,
    anchors: Vec<certificate::Certificate>,
    deadline: Option<Instant>,
) -> io::Result<TlsStream> {
    connect_with_trust(tcp, server_name, Trust::Anchors(anchors), deadline)
}

/// Connect to a peer and accept only the pinned end entity certificate.
///
/// The pin holds the exact bytes of the one certificate the peer may present.
/// Everything the product checks for a certificate stays on: the validity
/// window, the key usage, the extended key usage and the server's signature
/// over the transcript.
pub fn connect_pinned_leaf(
    tcp: TcpStream,
    server_name: &str,
    pin: Vec<u8>,
    deadline: Option<Instant>,
) -> io::Result<TlsStream> {
    connect_with_trust(tcp, server_name, Trust::ExactLeaf(pin), deadline)
}

/// Capture the certificate a host presents and its SHA-256 digest.
///
/// The capture is not a trust decision. The handshake runs so the peer has to
/// hold the private key of the certificate it presented, but the result says
/// only what was presented: the caller has to confirm the digest out of band
/// and record it before any later connection holds that certificate to be an
/// identity.
pub fn capture_leaf(host: &str, port: u16, deadline: Option<Instant>) -> io::Result<(Vec<u8>, [u8; 32])> {
    let stream = connect_to_host_with_trust(host, port, host, Trust::CaptureOnly, deadline)?;
    let leaf = stream
        .peer_certificates
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "The server sent no certificate to capture."))?;
    let der = leaf.der.clone();
    let digest = encoding::hash_bytes(crate::tls_keylog::Dig::Sha256, &der);
    if digest.len() != 32 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "The certificate digest is not a SHA-256 digest."));
    }
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&digest);
    Ok((der, sha256))
}

/// Connect to a peer whose certificate is pinned, not in the system trust
/// store. `pinned_der` is the DER of the one certificate this connection
/// accepts; it becomes the sole trust anchor for the connection, so the
/// caller's certificate is the only thing the handshake trusts.
///
/// The pinned certificate is an anchor, not an exact leaf pin: the handshake
/// builds the certification path to it and matches the server name against
/// the leaf, while a self-signed certificate the caller pinned is accepted on
/// the strength of its verified self-signature. A caller that holds the exact
/// bytes of the one end entity certificate the peer may present uses
/// `connect_pinned_leaf` instead.
pub fn connect_with_pinned_cert(
    tcp: TcpStream,
    server_name: &str,
    pinned_der: &[u8],
    deadline: Option<Instant>,
) -> io::Result<TlsStream> {
    let pinned = certificate::parse_certificate(pinned_der)
        .map_err(|reason| io::Error::new(io::ErrorKind::InvalidData, reason))?;
    connect_with_trust(tcp, server_name, Trust::Anchors(vec![pinned]), deadline)
}

/// Open a TCP connection to a host and complete the TLS 1.3 handshake.
pub fn connect_to_host(host: &str, port: u16, server_name: &str, deadline: Option<Instant>) -> io::Result<TlsStream> {
    connect_to_host_with_trust(host, port, server_name, Trust::System, deadline)
}

/// Open a TCP connection to a host and complete the TLS 1.3 handshake with an
/// explicit trust decision.
///
/// The deadline bounds the connect as well as every record the connection
/// reads and writes.
pub fn connect_to_host_with_trust(
    host: &str,
    port: u16,
    server_name: &str,
    trust: Trust,
    deadline: Option<Instant>,
) -> io::Result<TlsStream> {
    let connect_timeout = match deadline {
        Some(deadline) => {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "The connection reached its deadline."));
            }
            Some(deadline - now)
        }
        None => None,
    };
    let tcp = open_tcp(host, port, connect_timeout)?;
    connect_with_trust(tcp, server_name, trust, deadline)
}

/// Open a TCP connection to a host.
pub fn open_tcp(host: &str, port: u16, connect_timeout: Option<Duration>) -> io::Result<TcpStream> {
    let addresses = (host, port).to_socket_addrs()?;
    let mut last: Option<io::Error> = None;
    for address in addresses {
        let attempt = match connect_timeout {
            Some(timeout) => TcpStream::connect_timeout(&address, timeout),
            None => TcpStream::connect(address),
        };
        match attempt {
            Ok(stream) => {
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::AddrNotAvailable, format!("The host {host} has no address to connect to."))
    }))
}

/// Fetch a URL over TLS 1.3 and return the response.
///
/// Only the HTTPS scheme is used. A redirect is followed, up to
/// `MAX_REDIRECTS` times, and only to another HTTPS URL. The body is
/// never read past `max_bytes`: a body that is longer is an error rather
/// than a silent truncation. The connection timeout bounds the TCP
/// connection and the deadline bounds the whole transfer.
pub fn fetch_https(
    url: &str,
    max_bytes: u64,
    agent: &str,
    connect_timeout: Option<Duration>,
    deadline: Option<Instant>,
) -> io::Result<http::Response> {
    let mut current = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let parsed = http::parse_url(&current)
            .map_err(|reason| io::Error::new(io::ErrorKind::InvalidInput, reason))?;
        if parsed.scheme != "https" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "The native updater accepts HTTPS sources only.",
            ));
        }
        let authority = if parsed.port == 443 {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        let tcp = open_tcp(&parsed.host, parsed.port, connect_timeout)?;
        let mut stream = connect_with_deadline(tcp, &parsed.host, deadline)?;
        let response = http::send_get(&mut stream, &authority, &parsed.target, max_bytes, agent)?;
        if !is_redirect(response.status) {
            return Ok(response);
        }
        let location = match response.header("location") {
            Some(location) => location,
            None => return Ok(response),
        };
        let next = http::resolve_redirect(&parsed, location)
            .map_err(|reason| io::Error::new(io::ErrorKind::InvalidInput, reason))?;
        if next.scheme != "https" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "The native updater accepts HTTPS sources only.",
            ));
        }
        current = next.to_string();
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("The update server redirected more than {MAX_REDIRECTS} times."),
    ))
}

impl TlsStream {
    /// The peer certificate chain this connection verified, in the order
    /// the server sent it.
    pub fn peer_certificates(&self) -> &[certificate::Certificate] {
        &self.peer_certificates
    }

    /// Handle a handshake message that arrives after the handshake.
    ///
    /// A handshake message may span several records, so the bytes of a
    /// message that is not yet whole are kept until the rest of it
    /// arrives.
    fn handle_post_handshake(&mut self, payload: &[u8]) -> io::Result<()> {
        self.handshake_buffer.extend_from_slice(payload);
        if self.handshake_buffer.len() > MAX_HANDSHAKE_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "The peer sent a handshake message that is larger than this client accepts.",
            ));
        }
        while self.handshake_buffer.len() >= 4 {
            let length = (usize::from(self.handshake_buffer[1]) << 16)
                | (usize::from(self.handshake_buffer[2]) << 8)
                | usize::from(self.handshake_buffer[3]);
            if length > MAX_HANDSHAKE_MESSAGE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "The peer sent a handshake message that is larger than this client accepts.",
                ));
            }
            if self.handshake_buffer.len() < 4 + length {
                break;
            }
            let message: Vec<u8> = self.handshake_buffer.drain(..4 + length).collect();
            match message[0] {
                NEW_SESSION_TICKET => {}
                KEY_UPDATE => {
                    let request_update = message.get(4).copied().unwrap_or(0);
                    let secret = handshake::updated_secret(self.suite.hash, &self.read_secret)?;
                    self.read_secret = secret.clone();
                    self.records.set_read_direction(record::Direction::from_secret(self.suite, &secret)?);
                    if request_update == 1 {
                        let secret = handshake::updated_secret(self.suite.hash, &self.write_secret)?;
                        let update = [KEY_UPDATE, 0, 0, 1, 0];
                        self.records.write_record(HANDSHAKE, &update)?;
                        self.write_secret = secret.clone();
                        self.records.set_write_direction(record::Direction::from_secret(self.suite, &secret)?);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pending.is_empty() {
            if self.closed {
                return Ok(0);
            }
            let (content_type, payload) = self.records.read_record()?;
            match content_type {
                APPLICATION_DATA => self.pending.extend_from_slice(&payload),
                HANDSHAKE => self.handle_post_handshake(&payload)?,
                record::ALERT => {
                    self.closed = true;
                    return Ok(0);
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("A TLS record carries the unexpected content type {other}."),
                    ))
                }
            }
        }
        let count = self.pending.len().min(buf.len());
        buf[..count].copy_from_slice(&self.pending[..count]);
        self.pending.drain(..count);
        Ok(count)
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // A write past the deadline is refused with a timeout rather than
        // blocking, and a write before the handshake installed its write
        // keys is refused rather than sent unprotected.
        if let Some(deadline) = self.records.deadline() {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "A TLS application write arrived after the connection's deadline.",
                ));
            }
        }
        if !self.records.write_is_protected() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "A TLS application write arrived before the handshake installed its write keys.",
            ));
        }
        let count = buf.len().min(record::MAX_FRAGMENT);
        self.records.write_record(APPLICATION_DATA, &buf[..count])?;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.records.flush()
    }
}

impl Drop for TlsStream {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.records.write_alert(1, 0);
        }
    }
}

fn answer_object(fields: Vec<(&str, crate::Json)>) -> crate::Json {
    crate::Json::Obj(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<crate::JsonObject>())
}

fn answer_text(value: impl AsRef<str>) -> crate::Json {
    crate::Json::Str(value.as_ref().to_owned())
}

fn answer_number(value: impl ToString) -> crate::Json {
    crate::Json::Num(value.to_string())
}

fn answer_bool(value: bool) -> crate::Json {
    crate::Json::Bool(value)
}

/// The PEM block of one DER certificate, written with this product's own
/// base64 encoder and wrapped at 64 characters as PEM requires.
fn pem_block(der: &[u8]) -> String {
    let encoded = encoding::base64_encode(der);
    let mut out = String::with_capacity(encoded.len() + 54);
    out.push_str("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// One answer row per peer certificate: identity, names, validity, the
/// public key the certificate carries, and the PEM block. An elliptic-curve
/// row also names the curve the key size resolves to through `curve_for_size`
/// and reports whether it agrees with the curve the certificate's OID named.
pub fn peer_certificate_rows(certificates: &[certificate::Certificate]) -> Vec<crate::Json> {
    certificates
        .iter()
        .map(|cert| {
            let public_key = match &cert.public_key {
                encoding::PublicKey::Rsa(key) => answer_object(vec![
                    ("algorithm", answer_text("rsa")),
                    ("modulus_bits", answer_number(key.modulus.bit_length())),
                    ("modulus_bytes", answer_number(key.modulus.bit_length().div_ceil(8))),
                ]),
                encoding::PublicKey::Ec { curve, point } => {
                    let coordinate_size = match point.first() {
                        Some(0x04) => point.len().saturating_sub(1) / 2,
                        Some(0x02) | Some(0x03) => point.len().saturating_sub(1),
                        _ => 0,
                    };
                    let by_size = encoding::curve_for_size(coordinate_size);
                    let agrees = match &by_size {
                        Some(sized) => sized.name == curve.name,
                        None => false,
                    };
                    answer_object(vec![
                        ("algorithm", answer_text("ec")),
                        ("curve", answer_text(curve.name)),
                        (
                            "curve_from_key_size",
                            match &by_size {
                                Some(sized) => answer_text(sized.name),
                                None => crate::Json::Null,
                            },
                        ),
                        ("curve_matches_key_size", answer_bool(agrees)),
                    ])
                }
            };
            answer_object(vec![
                ("subject", answer_text(&cert.subject)),
                ("issuer", answer_text(&cert.issuer)),
                (
                    "common_name",
                    match &cert.subject_common_name {
                        Some(name) => answer_text(name),
                        None => crate::Json::Null,
                    },
                ),
                (
                    "dns_names",
                    crate::Json::Arr(cert.subject_alt_dns_names.iter().map(|name| answer_text(name)).collect()),
                ),
                ("not_before", answer_number(cert.not_before)),
                ("not_after", answer_number(cert.not_after)),
                ("is_ca", answer_bool(cert.is_ca)),
                ("public_key", public_key),
                ("pem", answer_text(pem_block(&cert.der))),
            ])
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The trust decision (tests)
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod trust_tests {
    //! The tests of the trust decision the client makes about a peer's
    //! certificate.
    //!
    //! Every test speaks a real TLS 1.3 handshake to a server that runs in
    //! this process over a loopback socket, and every certificate is built
    //! in the test, so no test reaches beyond the machine and no test carries
    //! a certificate that was made somewhere else.
    //!
    //! The certificates carry RSA keys. The product verifies a certificate
    //! signature and a handshake signature with the same modular arithmetic,
    //! and that arithmetic does not carry an elliptic curve signature, so the
    //! RSA path is the one the fixture can speak.

    use super::encoding::hash_bytes;
    use super::record::{Direction, Records, APPLICATION_DATA, HANDSHAKE};
    use super::{Trust, TlsStream};
    use crate::tls_keylog::{hash_len, hkdf_expand_label, hkdf_extract, hmac, suite_of, Dig};
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    /// The extended key usage that names server authentication.
    const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    /// The extended key usage that names client authentication.
    const OID_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
    /// The DigestInfo prefix of a PKCS#1 v1.5 signature over a SHA-256 digest.
    const SHA256_DIGEST_INFO: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
    ];

    // -----------------------------------------------------------------------
    // Randomness
    // -----------------------------------------------------------------------

    /// Random bytes from the host's random source.
    fn random_bytes(count: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; count];
        let mut source = std::fs::File::open("/dev/urandom").expect("the random source");
        source.read_exact(&mut bytes).expect("the random source");
        bytes
    }

    /// The current time in seconds since the Unix epoch.
    pub(crate) fn now_seconds() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs() as i64)
            .unwrap_or(0)
    }

    // -----------------------------------------------------------------------
    // A small DER writer
    // -----------------------------------------------------------------------

    /// A DER length in its definite form.
    fn der_length(length: usize) -> Vec<u8> {
        if length < 0x80 {
            return vec![length as u8];
        }
        let mut bytes = Vec::new();
        let mut value = length;
        while value > 0 {
            bytes.insert(0, (value & 0xff) as u8);
            value >>= 8;
        }
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend_from_slice(&bytes);
        out
    }

    /// A DER element with a tag and a content.
    fn der_element(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&der_length(content.len()));
        out.extend_from_slice(content);
        out
    }

    /// A DER sequence.
    fn der_sequence(items: &[Vec<u8>]) -> Vec<u8> {
        der_element(0x30, &items.concat())
    }

    /// A DER set.
    fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
        der_element(0x31, &items.concat())
    }

    /// A DER integer from a big endian magnitude.
    fn der_integer(magnitude: &[u8]) -> Vec<u8> {
        let mut bytes = magnitude.to_vec();
        while bytes.len() > 1 && bytes[0] == 0 {
            bytes.remove(0);
        }
        if bytes.first().map_or(false, |byte| byte & 0x80 != 0) {
            bytes.insert(0, 0);
        }
        der_element(0x02, &bytes)
    }

    /// A DER object identifier from its arcs.
    fn der_object_identifier(arcs: &[u32]) -> Vec<u8> {
        let mut content = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for arc in &arcs[2..] {
            let mut stack = Vec::new();
            let mut value = *arc;
            stack.push((value & 0x7f) as u8);
            value >>= 7;
            while value > 0 {
                stack.push(((value & 0x7f) as u8) | 0x80);
                value >>= 7;
            }
            stack.reverse();
            content.extend_from_slice(&stack);
        }
        der_element(0x06, &content)
    }

    /// A DER bit string with no unused bits.
    fn der_bit_string(content: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8];
        body.extend_from_slice(content);
        der_element(0x03, &body)
    }

    /// A DER octet string.
    fn der_octet_string(content: &[u8]) -> Vec<u8> {
        der_element(0x04, content)
    }

    /// A DER UTF-8 string.
    fn der_utf8_string(text: &str) -> Vec<u8> {
        der_element(0x0c, text.as_bytes())
    }

    /// A DER UTC time.
    fn der_utc_time(text: &str) -> Vec<u8> {
        der_element(0x17, text.as_bytes())
    }

    /// A DER boolean.
    fn der_boolean(value: bool) -> Vec<u8> {
        der_element(0x01, &[if value { 0xff } else { 0x00 }])
    }

    /// A DER explicit tag.
    fn der_explicit(number: u8, content: &[u8]) -> Vec<u8> {
        der_element(0xa0 | number, content)
    }

    /// A DER context specific tag.
    fn der_context(number: u8, content: &[u8]) -> Vec<u8> {
        der_element(0x80 | number, content)
    }

    /// A TLS handshake message with its type and length header.
    fn der_handshake(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        let length = body.len();
        out.push((length >> 16) as u8);
        out.push((length >> 8) as u8);
        out.push(length as u8);
        out.extend_from_slice(body);
        out
    }

    // -----------------------------------------------------------------------
    // Limb arithmetic
    // -----------------------------------------------------------------------
    //
    // The fixture signs with RSA, and the product's own big integers are
    // slow enough at these sizes to make a unit test pay for seconds, so
    // the fixture carries a little arithmetic of its own.

    /// A little-endian limb integer.
    type Limbs = Vec<u64>;

    /// The limbs of a big endian byte string.
    fn limbs_from_bytes(bytes: &[u8]) -> Limbs {
        let mut limbs = vec![0u64; bytes.len().div_ceil(8)];
        for (index, byte) in bytes.iter().rev().enumerate() {
            limbs[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
        }
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        limbs
    }

    /// The big endian bytes of a limb integer.
    fn limbs_to_bytes(limbs: &[u64], length: usize) -> Vec<u8> {
        let mut out = vec![0u8; length];
        for (index, limb) in limbs.iter().enumerate() {
            for byte in 0..8usize {
                let position = index * 8 + byte;
                if position >= length {
                    break;
                }
                out[length - 1 - position] = ((limb >> (byte * 8)) & 0xff) as u8;
            }
        }
        out
    }

    /// The comparison of two limb integers.
    fn limbs_compare(left: &[u64], right: &[u64]) -> std::cmp::Ordering {
        for index in (0..left.len().max(right.len())).rev() {
            let a = left.get(index).copied().unwrap_or(0);
            let b = right.get(index).copied().unwrap_or(0);
            match a.cmp(&b) {
                std::cmp::Ordering::Equal => continue,
                order => return order,
            }
        }
        std::cmp::Ordering::Equal
    }

    /// The difference of two limb integers, where the left is not smaller.
    fn limbs_subtract(left: &[u64], right: &[u64]) -> Limbs {
        let mut out = vec![0u64; left.len()];
        let mut borrow = 0i128;
        for index in 0..left.len() {
            let value = i128::from(left[index]) - i128::from(right.get(index).copied().unwrap_or(0)) - borrow;
            if value < 0 {
                out[index] = (value + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[index] = value as u64;
                borrow = 0;
            }
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        out
    }

    /// The sum of two limb integers.
    fn limbs_add(left: &[u64], right: &[u64]) -> Limbs {
        let mut out = Vec::with_capacity(left.len().max(right.len()) + 1);
        let mut carry = 0u128;
        for index in 0..left.len().max(right.len()) {
            let total = u128::from(left.get(index).copied().unwrap_or(0))
                + u128::from(right.get(index).copied().unwrap_or(0))
                + carry;
            out.push(total as u64);
            carry = total >> 64;
        }
        if carry != 0 {
            out.push(carry as u64);
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        out
    }

    /// The product of two limb integers.
    fn limbs_multiply(left: &[u64], right: &[u64]) -> Limbs {
        let mut out = vec![0u64; left.len() + right.len()];
        for (index, factor) in left.iter().enumerate() {
            let mut carry = 0u128;
            for (position, value) in right.iter().enumerate() {
                let total = u128::from(out[index + position]) + u128::from(*factor) * u128::from(*value) + carry;
                out[index + position] = total as u64;
                carry = total >> 64;
            }
            let mut position = index + right.len();
            while carry != 0 {
                let total = u128::from(out[position]) + carry;
                out[position] = total as u64;
                carry = total >> 64;
                position += 1;
            }
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        out
    }

    /// The bit length of a limb integer.
    fn limbs_bit_length(limbs: &[u64]) -> usize {
        match limbs.last() {
            None => 0,
            Some(top) => (limbs.len() - 1) * 64 + (64 - top.leading_zeros() as usize),
        }
    }

    /// The bit at an index.
    fn limbs_bit(limbs: &[u64], index: usize) -> bool {
        let limb = index / 64;
        if limb >= limbs.len() {
            return false;
        }
        (limbs[limb] >> (index % 64)) & 1 == 1
    }

    /// The integer with one bit set.
    fn limbs_set_bit(limbs: &mut Limbs, index: usize) {
        let limb = index / 64;
        if limb >= limbs.len() {
            limbs.resize(limb + 1, 0);
        }
        limbs[limb] |= 1u64 << (index % 64);
    }

    /// The integer shifted left by one bit.
    fn limbs_shift_left_one(limbs: &[u64]) -> Limbs {
        let mut out = vec![0u64; limbs.len() + 1];
        let mut carry = 0u64;
        for index in 0..limbs.len() {
            out[index] = (limbs[index] << 1) | carry;
            carry = limbs[index] >> 63;
        }
        out[limbs.len()] = carry;
        while out.last() == Some(&0) {
            out.pop();
        }
        out
    }

    /// The integer shifted right by one bit.
    fn limbs_shift_right_one(limbs: &[u64]) -> Limbs {
        let mut out = vec![0u64; limbs.len()];
        for index in 0..limbs.len() {
            let high = limbs.get(index + 1).copied().unwrap_or(0);
            out[index] = (limbs[index] >> 1) | (high << 63);
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        out
    }

    /// The quotient and remainder of a division.
    fn limbs_divide(dividend: &[u64], divisor: &[u64]) -> Option<(Limbs, Limbs)> {
        if divisor.is_empty() {
            return None;
        }
        let mut quotient = vec![0u64; dividend.len().max(1)];
        let mut remainder: Limbs = Vec::new();
        for index in (0..limbs_bit_length(dividend)).rev() {
            remainder = limbs_shift_left_one(&remainder);
            if limbs_bit(dividend, index) {
                if remainder.is_empty() {
                    remainder.push(1);
                } else {
                    remainder[0] |= 1;
                }
            }
            if limbs_compare(&remainder, divisor) != std::cmp::Ordering::Less {
                remainder = limbs_subtract(&remainder, divisor);
                limbs_set_bit(&mut quotient, index);
            }
        }
        while quotient.last() == Some(&0) {
            quotient.pop();
        }
        Some((quotient, remainder))
    }

    /// The remainder of a division.
    fn limbs_remainder(value: &[u64], modulus: &[u64]) -> Limbs {
        limbs_divide(value, modulus).map(|(_, remainder)| remainder).unwrap_or_default()
    }

    /// The inverse of an odd modulus modulo 2 to the 64th power, negated.
    fn montgomery_inverse(modulus: &[u64]) -> u64 {
        // Newton's iteration doubles the number of correct bits each round,
        // and one round starts with the single correct bit of the value one.
        let mut inverse = 1u64;
        for _ in 0..6 {
            inverse = inverse.wrapping_mul(2u64.wrapping_sub(modulus[0].wrapping_mul(inverse)));
        }
        inverse.wrapping_neg()
    }

    /// The Montgomery product of two integers modulo an odd modulus.
    ///
    /// The result is the product of the operands times the inverse of 2 to
    /// the power of 64 times the number of limbs, taken modulo the modulus.
    fn montgomery_multiply(left: &[u64], right: &[u64], modulus: &[u64], inverse: u64) -> Limbs {
        let count = modulus.len();
        let mut accumulator = vec![0u64; count + 2];
        for index in 0..count {
            let mut carry = 0u128;
            for position in 0..count {
                let total = u128::from(accumulator[position])
                    + u128::from(left.get(position).copied().unwrap_or(0))
                        * u128::from(right.get(index).copied().unwrap_or(0))
                    + carry;
                accumulator[position] = total as u64;
                carry = total >> 64;
            }
            let total = u128::from(accumulator[count]) + carry;
            accumulator[count] = total as u64;
            accumulator[count + 1] = (total >> 64) as u64;

            // The reduction step makes the lowest limb of the accumulator
            // zero and moves the value down one limb.
            let factor = accumulator[0].wrapping_mul(inverse);
            let total = u128::from(accumulator[0]) + u128::from(factor) * u128::from(modulus[0]);
            let mut carry = total >> 64;
            for position in 1..count {
                let total = u128::from(accumulator[position])
                    + u128::from(factor) * u128::from(modulus[position])
                    + carry;
                accumulator[position - 1] = total as u64;
                carry = total >> 64;
            }
            let total = u128::from(accumulator[count]) + carry;
            accumulator[count - 1] = total as u64;
            accumulator[count] = accumulator[count + 1].wrapping_add((total >> 64) as u64);
            accumulator[count + 1] = 0;
        }
        // The product is less than twice the modulus, so the modulus comes
        // off at most once. The value can carry one limb more than the
        // modulus, and that limb is the modulus taken off the top.
        let mut result = accumulator[..count].to_vec();
        if accumulator[count] != 0 {
            let mut radix = vec![0u64; count];
            radix.push(1);
            result = limbs_add(&result, &limbs_subtract(&radix, modulus));
        }
        while limbs_compare(&result, modulus) != std::cmp::Ordering::Less {
            result = limbs_subtract(&result, modulus);
        }
        result
    }

    /// The factor that puts an integer into Montgomery form.
    fn montgomery_factor(modulus: &[u64]) -> Limbs {
        let mut value = vec![1u64];
        for _ in 0..(128 * modulus.len()) {
            value = limbs_shift_left_one(&value);
            while limbs_compare(&value, modulus) != std::cmp::Ordering::Less {
                value = limbs_subtract(&value, modulus);
            }
        }
        value
    }

    /// The modular exponentiation of a base.
    fn montgomery_power(base: &[u64], exponent: &[u64], modulus: &[u64]) -> Limbs {
        let inverse = montgomery_inverse(modulus);
        let factor = montgomery_factor(modulus);
        // The Montgomery product carries an operand that is not larger than
        // the modulus, so the base is reduced before it enters.
        let reduced = limbs_remainder(base, modulus);
        let mut result = montgomery_multiply(&[1], &factor, modulus, inverse);
        let mut power = montgomery_multiply(&reduced, &factor, modulus, inverse);
        for index in 0..limbs_bit_length(exponent) {
            if limbs_bit(exponent, index) {
                result = montgomery_multiply(&result, &power, modulus, inverse);
            }
            power = montgomery_multiply(&power, &power, modulus, inverse);
        }
        montgomery_multiply(&result, &[1], modulus, inverse)
    }

    /// The modular inverse of a value, by the extended Euclidean algorithm.
    fn modular_inverse(value: &[u64], modulus: &[u64]) -> Option<Limbs> {
        let mut old_remainder = value.to_vec();
        let mut remainder = modulus.to_vec();
        let mut old_coefficient = vec![1u64];
        let mut coefficient = vec![0u64];
        while !remainder.is_empty() {
            let (quotient, rest) = limbs_divide(&old_remainder, &remainder)?;
            old_remainder = remainder;
            remainder = rest;
            // The coefficient of the new remainder is the coefficient of the
            // old remainder less the quotient times the coefficient of the
            // remainder, taken modulo the modulus so it stays positive.
            let product = limbs_remainder(&limbs_multiply(&quotient, &coefficient), modulus);
            let sum = limbs_add(&old_coefficient, modulus);
            let next = limbs_remainder(&limbs_subtract(&sum, &product), modulus);
            old_coefficient = coefficient;
            coefficient = next;
        }
        if limbs_compare(&old_remainder, &[1]) != std::cmp::Ordering::Equal {
            return None;
        }
        Some(limbs_remainder(&old_coefficient, modulus))
    }

    // -----------------------------------------------------------------------
    // The RSA key the fixture signs with
    // -----------------------------------------------------------------------

    /// The primes the candidate sieve rejects with.
    fn sieve_primes(limit: usize) -> Vec<u64> {
        let mut marked = vec![true; limit + 1];
        let mut primes = Vec::new();
        for value in 2..=limit {
            if !marked[value] {
                continue;
            }
            primes.push(value as u64);
            let mut index = value * value;
            while index <= limit {
                marked[index] = false;
                index += value;
            }
        }
        primes
    }

    /// Does the byte string divide by the small number?
    fn divides(bytes: &[u8], divisor: u64) -> bool {
        let mut remainder = 0u64;
        for byte in bytes {
            remainder = (remainder * 256 + u64::from(*byte)) % divisor;
        }
        remainder == 0
    }

    /// Is the odd number a probable prime?
    fn is_probable_prime(candidate: &[u64]) -> bool {
        let one = vec![1u64];
        let below = limbs_subtract(candidate, &one);
        let mut odd = below.clone();
        let mut shifts = 0usize;
        while limbs_bit(&odd, 0) {
            odd = limbs_shift_right_one(&odd);
            shifts += 1;
        }
        let inverse = montgomery_inverse(candidate);
        for base in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
            let mut value = montgomery_power(&[base], &odd, candidate);
            if limbs_compare(&value, &one) == std::cmp::Ordering::Equal
                || limbs_compare(&value, &below) == std::cmp::Ordering::Equal
            {
                continue;
            }
            let mut composite = true;
            for _ in 1..shifts {
                value = montgomery_multiply(&value, &value, candidate, inverse);
                if limbs_compare(&value, &below) == std::cmp::Ordering::Equal {
                    composite = false;
                    break;
                }
            }
            if composite {
                return false;
            }
        }
        true
    }

    /// A probable prime of the given bit length.
    fn probable_prime(bits: usize, primes: &[u64]) -> Limbs {
        loop {
            let mut bytes = random_bytes(bits / 8);
            // The top two bits make the product of two primes a full 1024
            // bits, and the last bit makes the candidate odd.
            bytes[0] |= 0xc0;
            bytes[bits / 8 - 1] |= 1;
            if primes.iter().any(|prime| divides(&bytes, *prime)) {
                continue;
            }
            let candidate = limbs_from_bytes(&bytes);
            if is_probable_prime(&candidate) {
                return candidate;
            }
        }
    }

    /// An RSA key pair the fixture signs with.
    pub(crate) struct RsaKey {
        /// The modulus, big endian.
        modulus: Vec<u8>,
        /// The public exponent, big endian.
        exponent: Vec<u8>,
        /// The private exponent.
        private: Limbs,
        /// The modulus size in bytes.
        size: usize,
    }

    /// A fresh RSA key pair.
    fn generate_rsa_key() -> RsaKey {
        let primes = sieve_primes(10_000);
        loop {
            let first = probable_prime(512, &primes);
            let second = probable_prime(512, &primes);
            if limbs_compare(&first, &second) == std::cmp::Ordering::Equal {
                continue;
            }
            let modulus = limbs_multiply(&first, &second);
            if limbs_bit_length(&modulus) != 1024 {
                continue;
            }
            let one = vec![1u64];
            let totient = limbs_multiply(&limbs_subtract(&first, &one), &limbs_subtract(&second, &one));
            let exponent = vec![65537u64];
            let private = match modular_inverse(&exponent, &totient) {
                Some(value) => value,
                None => continue,
            };
            return RsaKey {
                modulus: limbs_to_bytes(&modulus, 128),
                exponent: limbs_to_bytes(&exponent, 3),
                private,
                size: 128,
            };
        }
    }

    /// The key the end entity certificates carry.
    ///
    /// The key is made once, when the first test asks for it, so the tests
    /// do not each pay for a key search.
    pub(crate) fn test_key() -> &'static RsaKey {
        static KEY: OnceLock<RsaKey> = OnceLock::new();
        KEY.get_or_init(generate_rsa_key)
    }

    /// The key the certificate authority carries.
    fn authority_key() -> &'static RsaKey {
        static KEY: OnceLock<RsaKey> = OnceLock::new();
        KEY.get_or_init(generate_rsa_key)
    }

    /// The RSASSA-PKCS1-v1_5 signature over a message.
    fn rsa_sign_pkcs1(key: &RsaKey, message: &[u8]) -> Vec<u8> {
        let digest = hash_bytes(Dig::Sha256, message);
        let mut block = vec![0x00, 0x01];
        let padding = key.size - digest.len() - SHA256_DIGEST_INFO.len() - 3;
        block.extend(std::iter::repeat(0xffu8).take(padding));
        block.push(0x00);
        block.extend_from_slice(&SHA256_DIGEST_INFO);
        block.extend_from_slice(&digest);
        let signature = montgomery_power(&limbs_from_bytes(&block), &key.private, &limbs_from_bytes(&key.modulus));
        limbs_to_bytes(&signature, key.size)
    }

    /// The MGF1 mask generation function (RFC 8017 appendix B.2.1).
    fn mgf1(seed: &[u8], length: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(length + 32);
        let mut counter = 0u32;
        while out.len() < length {
            let mut block = seed.to_vec();
            block.extend_from_slice(&counter.to_be_bytes());
            out.extend_from_slice(&hash_bytes(Dig::Sha256, &block));
            counter += 1;
        }
        out.truncate(length);
        out
    }

    /// The RSASSA-PSS signature over a message.
    ///
    /// The salt carries the length of the hash, which is the salt length
    /// RFC 8017 section 9.1.1 names for this signature.
    fn rsa_sign_pss(key: &RsaKey, message: &[u8]) -> Vec<u8> {
        let hash_length = 32;
        let digest = hash_bytes(Dig::Sha256, message);
        let modulus = limbs_from_bytes(&key.modulus);
        let encoded_bits = limbs_bit_length(&modulus) - 1;
        let encoded_length = encoded_bits.div_ceil(8);
        let salt = random_bytes(hash_length);
        let mut prime = vec![0u8; 8];
        prime.extend_from_slice(&digest);
        prime.extend_from_slice(&salt);
        let masked_hash = hash_bytes(Dig::Sha256, &prime);
        let block_length = encoded_length - hash_length - 1;
        let mut block = vec![0u8; block_length - hash_length - 1];
        block.push(0x01);
        block.extend_from_slice(&salt);
        let mask = mgf1(&masked_hash, block_length);
        let mut masked_block: Vec<u8> = block.iter().zip(mask.iter()).map(|(a, b)| a ^ b).collect();
        // The bits of the encoded message that lie outside the modulus are
        // zero (RFC 8017 section 9.1.1 step 6).
        let unused = 8 * encoded_length - encoded_bits;
        if unused > 0 {
            masked_block[0] &= 0xffu8 >> unused;
        }
        let mut encoded = masked_block;
        encoded.extend_from_slice(&masked_hash);
        encoded.push(0xbc);
        let signature = montgomery_power(&limbs_from_bytes(&encoded), &key.private, &modulus);
        limbs_to_bytes(&signature, encoded_length)
    }

    // -----------------------------------------------------------------------
    // Certificates
    // -----------------------------------------------------------------------

    /// The shape of the end entity certificate a test builds.
    pub(crate) struct CertificateShape {
        common_name: String,
        dns_names: Vec<String>,
        /// The key usage bit string, with its count of unused bits.
        key_usage: Option<Vec<u8>>,
        extended_key_usage: Vec<&'static [u8]>,
        /// Whether the certificate is a certificate authority.
        is_ca: bool,
        not_before: i64,
        not_after: i64,
    }

    /// The shape of a certificate a device on a private network presents.
    pub(crate) fn device_shape(now: i64) -> CertificateShape {
        CertificateShape {
            common_name: "device.lan".to_owned(),
            dns_names: vec!["device.lan".to_owned()],
            key_usage: Some(vec![0x07, 0x80]),
            extended_key_usage: vec![OID_SERVER_AUTH],
            is_ca: false,
            not_before: now - 86_400,
            not_after: now + 86_400,
        }
    }

    /// The shape of the certificate authority that issues the device.
    fn authority_shape(now: i64) -> CertificateShape {
        CertificateShape {
            common_name: "test-ca.lan".to_owned(),
            dns_names: Vec::new(),
            // The key certification sign bit and the digital signature bit.
            key_usage: Some(vec![0x02, 0x84]),
            extended_key_usage: Vec::new(),
            is_ca: true,
            not_before: now - 86_400,
            not_after: now + 86_400,
        }
    }

    /// Build a certificate signed by the signing key.
    pub(crate) fn build_certificate(
        subject: &str,
        issuer: &str,
        public_key: &RsaKey,
        signing_key: &RsaKey,
        shape: &CertificateShape,
    ) -> Vec<u8> {
        let algorithm = der_sequence(&[der_object_identifier(&[1, 2, 840, 113549, 1, 1, 11])]);
        let name = |common_name: &str| {
            der_sequence(&[der_set(&[der_sequence(&[
                der_object_identifier(&[2, 5, 4, 3]),
                der_utf8_string(common_name),
            ])])])
        };
        let validity = der_sequence(&[
            der_utc_time(&utc_time(shape.not_before)),
            der_utc_time(&utc_time(shape.not_after)),
        ]);
        let key_info = der_sequence(&[
            der_sequence(&[
                der_object_identifier(&[1, 2, 840, 113549, 1, 1, 1]),
                der_element(0x05, &[]),
            ]),
            der_bit_string(&der_sequence(&[
                der_integer(&public_key.modulus),
                der_integer(&public_key.exponent),
            ])),
        ]);
        let mut extensions: Vec<Vec<u8>> = Vec::new();
        if !shape.dns_names.is_empty() {
            let names: Vec<Vec<u8>> = shape
                .dns_names
                .iter()
                .map(|name| der_context(2, name.as_bytes()))
                .collect();
            let value = der_sequence(&names);
            extensions.push(der_sequence(&[
                der_object_identifier(&[2, 5, 29, 17]),
                der_octet_string(&value),
            ]));
        }
        if let Some(bits) = &shape.key_usage {
            let value = der_element(0x03, bits);
            extensions.push(der_sequence(&[
                der_object_identifier(&[2, 5, 29, 15]),
                der_boolean(true),
                der_octet_string(&value),
            ]));
        }
        if !shape.extended_key_usage.is_empty() {
            let purposes: Vec<Vec<u8>> = shape
                .extended_key_usage
                .iter()
                .map(|purpose| der_element(0x06, purpose))
                .collect();
            let value = der_sequence(&purposes);
            extensions.push(der_sequence(&[
                der_object_identifier(&[2, 5, 29, 37]),
                der_octet_string(&value),
            ]));
        }
        if shape.is_ca {
            let value = der_sequence(&[der_boolean(true)]);
            extensions.push(der_sequence(&[
                der_object_identifier(&[2, 5, 29, 19]),
                der_boolean(true),
                der_octet_string(&value),
            ]));
        }
        let tbs = der_sequence(&[
            der_explicit(0, &der_integer(&[2])),
            der_integer(&random_bytes(8)),
            algorithm.clone(),
            name(issuer),
            validity,
            name(subject),
            key_info,
            der_explicit(3, &der_sequence(&extensions)),
        ]);
        let signature = rsa_sign_pkcs1(signing_key, &tbs);
        der_sequence(&[tbs, algorithm, der_bit_string(&signature)])
    }

    /// A UTC time field for a Unix timestamp.
    fn utc_time(timestamp: i64) -> String {
        let days = timestamp.div_euclid(86_400);
        let seconds = timestamp.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            seconds / 3600,
            (seconds % 3600) / 60,
            seconds % 60
        )
    }

    /// The civil date of a day count from the Unix epoch.
    fn civil_from_days(days: i64) -> (i64, u32, u32) {
        let shifted = days + 719_468;
        let era = if shifted >= 0 { shifted } else { shifted - 146_096 } / 146_097;
        let day_of_era = shifted - era * 146_097;
        let year_of_era =
            (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let year = year_of_era + era * 400;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_position = (5 * day_of_year + 2) / 153;
        let day = (day_of_year - (153 * month_position + 2) / 5 + 1) as u32;
        let month = if month_position < 10 { month_position + 3 } else { month_position - 9 } as u32;
        (if month <= 2 { year + 1 } else { year }, month, day)
    }

    // -----------------------------------------------------------------------
    // A TLS 1.3 server that runs in this process
    // -----------------------------------------------------------------------

    /// A server that answers one client with one certificate chain.
    pub(crate) struct TestServer {
        pub(crate) port: u16,
        thread: Option<std::thread::JoinHandle<Result<(), String>>>,
    }

    impl TestServer {
        /// Start a server that presents the chain.
        pub(crate) fn start(chain: Vec<Vec<u8>>, corrupt_certificate_verify: bool) -> TestServer {
            let listener = TcpListener::bind("127.0.0.1:0").expect("the loopback listener");
            let port = listener.local_addr().expect("the loopback address").port();
            let thread = std::thread::spawn(move || serve_one(listener, chain, corrupt_certificate_verify, None));
            TestServer { port, thread: Some(thread) }
        }

        /// Start a server that completes the handshake with the chain and
        /// then answers one application request with the given response
        /// bytes. The server drains the client's request before it answers,
        /// so a real HTTP exchange can run over the fixture.
        pub(crate) fn start_http(chain: Vec<Vec<u8>>, response: Vec<u8>) -> TestServer {
            let listener = TcpListener::bind("127.0.0.1:0").expect("the loopback listener");
            let port = listener.local_addr().expect("the loopback address").port();
            let thread = std::thread::spawn(move || serve_one(listener, chain, false, Some(response)));
            TestServer { port, thread: Some(thread) }
        }

        /// Wait for the server to end.
        ///
        /// The outer result reports a thread that stopped, the inner one the
        /// handshake the server saw.
        pub(crate) fn finish(mut self) -> Result<Result<(), String>, String> {
            self.thread
                .take()
                .expect("the server thread")
                .join()
                .map_err(|_| "the server thread stopped".to_string())
        }
    }

    /// What the server needs from the client hello.
    struct ClientHello {
        session_id: Vec<u8>,
        client_public: Vec<u8>,
    }

    /// Read the client hello and take the session id and the key share.
    fn parse_client_hello(message: &[u8]) -> Result<ClientHello, String> {
        if message.len() < 4 || message[0] != 1 {
            return Err("the client hello is malformed.".into());
        }
        let length = ((message[1] as usize) << 16) | ((message[2] as usize) << 8) | message[3] as usize;
        if message.len() != 4 + length {
            return Err("the client hello length does not match its header.".into());
        }
        let body = &message[4..];
        if body.len() < 39 {
            return Err("the client hello is too short.".into());
        }
        let mut cursor = 2 + 32;
        let session_length = body[cursor] as usize;
        cursor += 1;
        let session_id = body[cursor..cursor + session_length].to_vec();
        cursor += session_length;
        let suites = u16::from_be_bytes([body[cursor], body[cursor + 1]]) as usize;
        cursor += 2 + suites;
        let compression = body[cursor] as usize;
        cursor += 1 + compression;
        let extensions_length = u16::from_be_bytes([body[cursor], body[cursor + 1]]) as usize;
        cursor += 2;
        let extensions = &body[cursor..cursor + extensions_length];
        let mut position = 0usize;
        while position + 4 <= extensions.len() {
            let kind = u16::from_be_bytes([extensions[position], extensions[position + 1]]);
            let length = u16::from_be_bytes([extensions[position + 2], extensions[position + 3]]) as usize;
            position += 4;
            let data = &extensions[position..position + length];
            position += length;
            if kind != 51 {
                continue;
            }
            // The client hello carries a key share list, and the list holds
            // one entry.
            if data.len() < 6 {
                return Err("the key share is too short.".into());
            }
            let list = u16::from_be_bytes([data[0], data[1]]) as usize;
            if list + 2 != data.len() {
                return Err("the key share list length does not match the extension.".into());
            }
            let entry = &data[2..];
            let group = u16::from_be_bytes([entry[0], entry[1]]);
            if group != 0x001d {
                return Err("the client offered a group this server does not use.".into());
            }
            let key_length = u16::from_be_bytes([entry[2], entry[3]]) as usize;
            return Ok(ClientHello {
                session_id,
                client_public: entry[4..4 + key_length].to_vec(),
            });
        }
        Err("the client hello carries no key share.".into())
    }

    /// Build the server hello.
    fn build_server_hello(session_id: &[u8], server_public: &[u8; 32], cipher_suite: u16) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&random_bytes(32));
        body.push(session_id.len() as u8);
        body.extend_from_slice(session_id);
        body.extend_from_slice(&cipher_suite.to_be_bytes());
        body.push(0);
        let mut extensions: Vec<(u16, Vec<u8>)> = Vec::new();
        let mut versions = Vec::new();
        versions.extend_from_slice(&0x0304u16.to_be_bytes());
        extensions.push((43, versions));
        let mut key_share = Vec::new();
        key_share.extend_from_slice(&0x001du16.to_be_bytes());
        key_share.extend_from_slice(&(server_public.len() as u16).to_be_bytes());
        key_share.extend_from_slice(server_public);
        extensions.push((51, key_share));
        let mut extension_bytes = Vec::new();
        for (kind, data) in &extensions {
            extension_bytes.extend_from_slice(&kind.to_be_bytes());
            extension_bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
            extension_bytes.extend_from_slice(data);
        }
        body.extend_from_slice(&(extension_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(&extension_bytes);
        der_handshake(2, &body)
    }

    /// The content a certificate verify message signs.
    fn certificate_verify_content(transcript_hash: &[u8]) -> Vec<u8> {
        let mut content = vec![0x20u8; 64];
        content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        content.push(0);
        content.extend_from_slice(transcript_hash);
        content
    }

    /// Answer one client with one certificate chain. When `http_response`
    /// is present, the server completes the handshake and then serves one
    /// application-data exchange: it drains the client's request and
    /// answers with the given response bytes.
    fn serve_one(
        listener: TcpListener,
        chain: Vec<Vec<u8>>,
        corrupt_certificate_verify: bool,
        http_response: Option<Vec<u8>>,
    ) -> Result<(), String> {
        let (socket, _) = listener
            .accept()
            .map_err(|reason| format!("the loopback accept failed: {reason}"))?;
        socket.set_read_timeout(Some(Duration::from_secs(20))).ok();
        socket.set_write_timeout(Some(Duration::from_secs(20))).ok();
        let mut records = Records::new(socket);
        let (content_type, payload) = records
            .read_record()
            .map_err(|reason| format!("the client hello did not arrive: {reason}"))?;
        if content_type != HANDSHAKE || payload.first() != Some(&1) {
            return Err("the client hello is missing.".into());
        }
        let client_hello = payload;
        let hello = parse_client_hello(&client_hello)?;

        let suite = suite_of(0x1301).ok_or("the cipher suite is unknown")?;
        let hash = suite.hash;
        let hash_size = hash_len(hash);

        let mut private = [0u8; 32];
        private.copy_from_slice(&random_bytes(32));
        let mut base_point = [0u8; 32];
        base_point[0] = 9;
        let server_public = crate::x25519::x25519(&private, &base_point);
        let mut client_public = [0u8; 32];
        client_public.copy_from_slice(&hello.client_public);
        let shared = crate::x25519::x25519(&private, &client_public);

        let server_hello = build_server_hello(&hello.session_id, &server_public, 0x1301);
        let empty_hash = hash_bytes(hash, &[]);
        let early_secret = hkdf_extract(hash, &[], &vec![0u8; hash_size]);
        let derived = hkdf_expand_label(hash, &early_secret, "derived", &empty_hash, hash_size)
            .map_err(|reason| format!("the derived secret failed: {reason}"))?;
        let handshake_secret = hkdf_extract(hash, &derived, &shared);
        let hello_hash = hash_bytes(hash, &[client_hello.clone(), server_hello.clone()].concat());
        let client_secret = hkdf_expand_label(hash, &handshake_secret, "c hs traffic", &hello_hash, hash_size)
            .map_err(|reason| format!("the client handshake secret failed: {reason}"))?;
        let server_secret = hkdf_expand_label(hash, &handshake_secret, "s hs traffic", &hello_hash, hash_size)
            .map_err(|reason| format!("the server handshake secret failed: {reason}"))?;

        let mut transcript = client_hello;
        transcript.extend_from_slice(&server_hello);

        let encrypted_extensions = der_handshake(8, &[]);
        transcript.extend_from_slice(&encrypted_extensions);

        let mut certificate_body = vec![0u8];
        // The list holds one entry per certificate: the length of the
        // certificate, the certificate, and the length of its extensions.
        let mut entries = Vec::new();
        for certificate in &chain {
            let mut entry = Vec::new();
            entry.extend_from_slice(&(certificate.len() as u32).to_be_bytes()[1..]);
            entry.extend_from_slice(certificate);
            entry.extend_from_slice(&[0, 0]);
            entries.extend_from_slice(&entry);
        }
        let mut list = Vec::new();
        list.extend_from_slice(&(entries.len() as u32).to_be_bytes()[1..]);
        list.extend_from_slice(&entries);
        certificate_body.extend_from_slice(&list);
        let certificate_message = der_handshake(11, &certificate_body);
        transcript.extend_from_slice(&certificate_message);

        let content = certificate_verify_content(&hash_bytes(hash, &transcript));
        let mut signature = rsa_sign_pss(test_key(), &content);
        if corrupt_certificate_verify {
            let last = signature.len() - 1;
            signature[last] ^= 0xff;
        }
        let mut verify_body = Vec::new();
        verify_body.extend_from_slice(&0x0804u16.to_be_bytes());
        verify_body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
        verify_body.extend_from_slice(&signature);
        let verify_message = der_handshake(15, &verify_body);
        transcript.extend_from_slice(&verify_message);

        let finished_key = hkdf_expand_label(hash, &server_secret, "finished", &[], hash_size)
            .map_err(|reason| format!("the finished key failed: {reason}"))?;
        let verify_data = hmac(hash, &finished_key, &hash_bytes(hash, &transcript));
        let finished = der_handshake(20, &verify_data);
        let mut flight_transcript = transcript;
        flight_transcript.extend_from_slice(&finished);

        records
            .write_record(HANDSHAKE, &server_hello)
            .map_err(|reason| format!("the server hello did not go out: {reason}"))?;
        records
            .set_write_direction(Direction::from_secret(suite, &server_secret).map_err(|reason| reason.to_string())?);
        records
            .write_record(HANDSHAKE, &encrypted_extensions)
            .map_err(|reason| format!("the encrypted extensions did not go out: {reason}"))?;
        records
            .write_record(HANDSHAKE, &certificate_message)
            .map_err(|reason| format!("the certificate did not go out: {reason}"))?;
        records
            .write_record(HANDSHAKE, &verify_message)
            .map_err(|reason| format!("the certificate verify did not go out: {reason}"))?;
        records
            .write_record(HANDSHAKE, &finished)
            .map_err(|reason| format!("the finished did not go out: {reason}"))?;
        records.flush().map_err(|reason| format!("the flight did not flush: {reason}"))?;

        records
            .set_read_direction(Direction::from_secret(suite, &client_secret).map_err(|reason| reason.to_string())?);
        let (content_type, payload) = records
            .read_record()
            .map_err(|reason| format!("the client finished did not arrive: {reason}"))?;
        if content_type != HANDSHAKE || payload.first() != Some(&20) || payload.len() < 4 {
            return Err("the client finished is missing.".into());
        }
        let length = ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | payload[3] as usize;
        if payload.len() != 4 + length {
            return Err("the client finished is malformed.".into());
        }
        let expected_key = hkdf_expand_label(hash, &client_secret, "finished", &[], hash_size)
            .map_err(|reason| format!("the client finished key failed: {reason}"))?;
        let expected = hmac(hash, &expected_key, &hash_bytes(hash, &flight_transcript));
        if payload[4..] != expected[..] {
            return Err("the client finished did not verify.".into());
        }
        let Some(response) = http_response else {
            return Ok(());
        };
        // The application-data phase. The product's client reads with the
        // server's application secret and writes with the client's, so the
        // server mirrors that schedule: both secrets are derived over the
        // transcript up to and including the server's finished message, the
        // way the client derives them in the handshake.
        let derived_from_handshake =
            hkdf_expand_label(hash, &handshake_secret, "derived", &empty_hash, hash_size)
                .map_err(|reason| format!("the application derived secret failed: {reason}"))?;
        let master_secret = hkdf_extract(hash, &derived_from_handshake, &vec![0u8; hash_size]);
        let flight_hash = hash_bytes(hash, &flight_transcript);
        let client_application_secret =
            hkdf_expand_label(hash, &master_secret, "c ap traffic", &flight_hash, hash_size)
                .map_err(|reason| format!("the client application secret failed: {reason}"))?;
        let server_application_secret =
            hkdf_expand_label(hash, &master_secret, "s ap traffic", &flight_hash, hash_size)
                .map_err(|reason| format!("the server application secret failed: {reason}"))?;
        records
            .set_read_direction(
                Direction::from_secret(suite, &client_application_secret)
                    .map_err(|reason| reason.to_string())?,
            );
        records
            .set_write_direction(
                Direction::from_secret(suite, &server_application_secret)
                    .map_err(|reason| reason.to_string())?,
            );
        // Drain the client's request before answering: the request is whole
        // once its headers have ended and its Content-Length body has
        // arrived. A peer that closes early ends the drain; the answer then
        // goes to a closed peer and the exchange simply ends.
        let mut request: Vec<u8> = Vec::new();
        loop {
            let (content_type, payload) = match records.read_record() {
                Ok(pair) => pair,
                Err(_) => break,
            };
            if content_type == APPLICATION_DATA {
                request.extend_from_slice(&payload);
            }
            if let Some(needed) = request_end(&request) {
                if request.len() >= needed {
                    break;
                }
            }
        }
        records
            .write_record(APPLICATION_DATA, &response)
            .map_err(|reason| format!("the response did not go out: {reason}"))?;
        records.flush().map_err(|reason| format!("the response did not flush: {reason}"))?;
        Ok(())
    }

    /// The byte count at which an HTTP request is whole: the end of its
    /// headers plus its Content-Length body. None while the headers are
    /// still arriving or the request carries no Content-Length.
    fn request_end(request: &[u8]) -> Option<usize> {
        let end = request.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
        let headers = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
        let length = headers
            .lines()
            .skip(1)
            .find_map(|line| line.trim_start().strip_prefix("content-length:").map(|value| value.trim()))?
            .parse::<usize>()
            .ok()?;
        Some(end + length)
    }

    /// Connect to the test server with a trust decision.
    fn connect_to(server: &TestServer, server_name: &str, trust: Trust) -> std::io::Result<TlsStream> {
        let socket = TcpStream::connect(("127.0.0.1", server.port))?;
        socket.set_read_timeout(Some(Duration::from_secs(20))).ok();
        socket.set_write_timeout(Some(Duration::from_secs(20))).ok();
        super::connect_with_trust(
            socket,
            server_name,
            trust,
            Some(Instant::now() + Duration::from_secs(20)),
        )
    }

    /// The reason a connection was refused.
    fn refusal(server: &TestServer, server_name: &str, trust: Trust) -> String {
        match connect_to(server, server_name, trust) {
            Ok(_) => panic!("the connection was accepted"),
            Err(error) => error.to_string(),
        }
    }

    // -----------------------------------------------------------------------
    // The tests
    // -----------------------------------------------------------------------

    #[test]
    fn an_exact_pin_accepts_the_identical_leaf() {
        let now = now_seconds();
        let key = test_key();
        let certificate = build_certificate("device.lan", "device.lan", key, key, &device_shape(now));
        let server = TestServer::start(vec![certificate.clone()], false);
        let result = connect_to(&server, "device.lan", Trust::ExactLeaf(certificate));
        let error = result.err().map(|error| error.to_string());
        assert!(error.is_none(), "the pinned certificate was refused: {error:?}");
        let outcome = server.finish();
        assert!(
            matches!(outcome, Ok(Ok(()))),
            "the server did not finish the handshake: {outcome:?}"
        );
    }

    #[test]
    fn a_leaf_one_byte_different_from_the_pin_is_refused() {
        let now = now_seconds();
        let key = test_key();
        let certificate = build_certificate("device.lan", "device.lan", key, key, &device_shape(now));
        // The certificate the server presents differs from the pin in one
        // byte of its signature.
        let mut presented = certificate.clone();
        let last = presented.len() - 1;
        presented[last] ^= 0x01;
        let server = TestServer::start(vec![presented], false);
        let error = refusal(&server, "device.lan", Trust::ExactLeaf(certificate));
        assert!(
            error.contains("not the pinned certificate"),
            "the refusal did not name the pin: {error}"
        );
        let outcome = server.finish();
        assert!(outcome.is_ok(), "the server thread stopped: {outcome:?}");
    }

    #[test]
    fn an_expired_pinned_leaf_is_refused() {
        let now = now_seconds();
        let key = test_key();
        let mut shape = device_shape(now);
        shape.not_before = now - 2 * 86_400;
        shape.not_after = now - 86_400;
        let certificate = build_certificate("device.lan", "device.lan", key, key, &shape);
        let server = TestServer::start(vec![certificate.clone()], false);
        let error = refusal(&server, "device.lan", Trust::ExactLeaf(certificate));
        assert!(
            error.contains("expired"),
            "the refusal did not name the expiry: {error}"
        );
        let outcome = server.finish();
        assert!(outcome.is_ok(), "the server thread stopped: {outcome:?}");
    }

    #[test]
    fn a_pinned_leaf_without_the_digital_signature_key_usage_is_refused() {
        let now = now_seconds();
        let key = test_key();
        let mut shape = device_shape(now);
        // The key encipherment bit, and not the digital signature bit.
        shape.key_usage = Some(vec![0x05, 0x20]);
        let certificate = build_certificate("device.lan", "device.lan", key, key, &shape);
        let server = TestServer::start(vec![certificate.clone()], false);
        let error = refusal(&server, "device.lan", Trust::ExactLeaf(certificate));
        assert!(
            error.contains("does not allow digital signatures"),
            "the refusal did not name the key usage: {error}"
        );
        let outcome = server.finish();
        assert!(outcome.is_ok(), "the server thread stopped: {outcome:?}");
    }

    #[test]
    fn a_pinned_leaf_without_the_server_auth_extended_key_usage_is_refused() {
        let now = now_seconds();
        let key = test_key();
        let mut shape = device_shape(now);
        shape.extended_key_usage = vec![OID_CLIENT_AUTH];
        let certificate = build_certificate("device.lan", "device.lan", key, key, &shape);
        let server = TestServer::start(vec![certificate.clone()], false);
        let error = refusal(&server, "device.lan", Trust::ExactLeaf(certificate));
        assert!(
            error.contains("not usable for server authentication"),
            "the refusal did not name the extended key usage: {error}"
        );
        let outcome = server.finish();
        assert!(outcome.is_ok(), "the server thread stopped: {outcome:?}");
    }

    #[test]
    fn a_bad_certificate_verify_is_refused_with_a_matching_pin() {
        let now = now_seconds();
        let key = test_key();
        let certificate = build_certificate("device.lan", "device.lan", key, key, &device_shape(now));
        let server = TestServer::start(vec![certificate.clone()], true);
        let error = refusal(&server, "device.lan", Trust::ExactLeaf(certificate));
        assert!(
            error.contains("certificate verify signature did not verify"),
            "the refusal did not name the signature: {error}"
        );
        let outcome = server.finish();
        assert!(outcome.is_ok(), "the server thread stopped: {outcome:?}");
    }

    #[test]
    fn the_anchor_mode_still_matches_the_name() {
        let now = now_seconds();
        let key = test_key();
        let signer = authority_key();
        let authority = build_certificate("test-ca.lan", "test-ca.lan", signer, signer, &authority_shape(now));
        let leaf = build_certificate("device.lan", "test-ca.lan", key, signer, &device_shape(now));
        let anchor = super::certificate::parse_certificate(&authority).expect("the authority reads");

        // The anchor accepts the certificate, so the refusal below is the
        // name check and nothing else.
        let server = TestServer::start(vec![leaf.clone()], false);
        let accepted = connect_to(&server, "device.lan", Trust::Anchors(vec![anchor.clone()]));
        let error = accepted.err().map(|error| error.to_string());
        assert!(error.is_none(), "the anchor did not accept its own leaf: {error:?}");
        let outcome = server.finish();
        assert!(
            matches!(outcome, Ok(Ok(()))),
            "the server did not finish the handshake: {outcome:?}"
        );

        let server = TestServer::start(vec![leaf], false);
        let error = refusal(&server, "other.lan", Trust::Anchors(vec![anchor]));
        assert!(
            error.contains("does not carry the name"),
            "the refusal did not name the name check: {error}"
        );
        let outcome = server.finish();
        assert!(outcome.is_ok(), "the server thread stopped: {outcome:?}");
    }

    #[test]
    fn the_system_mode_keeps_the_behaviour_it_had() {
        let now = now_seconds();
        let key = test_key();
        let certificate = build_certificate("device.lan", "device.lan", key, key, &device_shape(now));
        let server = TestServer::start(vec![certificate.clone()], false);
        let with_decision = refusal(&server, "device.lan", Trust::System);
        let outcome = server.finish();
        assert!(outcome.is_ok(), "the server thread stopped: {outcome:?}");

        // The entry point that existed before the trust decision was added
        // refuses the same certificate the same way.
        let server = TestServer::start(vec![certificate.clone()], false);
        let socket = TcpStream::connect(("127.0.0.1", server.port)).expect("the loopback connection");
        let with_entry_point = match super::connect_with_deadline(
            socket,
            "device.lan",
            Some(Instant::now() + Duration::from_secs(20)),
        ) {
            Ok(_) => panic!("the connection was accepted"),
            Err(error) => error.to_string(),
        };
        let outcome = server.finish();
        assert!(outcome.is_ok(), "the server thread stopped: {outcome:?}");
        assert_eq!(
            with_entry_point, with_decision,
            "the system trust mode changed its behaviour"
        );
    }
}
