//! The TLS 1.3 record layer (RFC 8446 section 5).
//!
//! The module frames handshake, alert and application data records over a
//! TCP stream, and applies the AEAD protection of RFC 8446 section 5.3 once
//! the handshake has produced traffic keys.

use crate::tls_keylog::{aead_open, aead_seal, hkdf_expand_label, key_len, tag_len, Suite};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Instant;

/// The content type of a change cipher spec record.
pub const CHANGE_CIPHER_SPEC: u8 = 20;
/// The content type of an alert record.
pub const ALERT: u8 = 21;
/// The content type of a handshake record.
pub const HANDSHAKE: u8 = 22;
/// The content type of an application data record.
pub const APPLICATION_DATA: u8 = 23;

/// The largest plaintext fragment this client sends or accepts.
pub const MAX_FRAGMENT: usize = 16_384;
/// The largest ciphertext record this client accepts.
pub const MAX_RECORD: usize = 16_640;
/// The legacy record version this client writes.
pub const LEGACY_VERSION: [u8; 2] = [0x03, 0x03];

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn failed(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, message.into())
}

/// The cipher state for one direction of the record layer.
pub struct Direction {
    aead: crate::tls_keylog::AeadKind,
    key: Vec<u8>,
    iv: [u8; 12],
    sequence: u64,
}

impl Direction {
    /// Build the cipher state for a traffic secret.
    pub fn from_secret(suite: Suite, secret: &[u8]) -> io::Result<Self> {
        let key = hkdf_expand_label(suite.hash, secret, "key", &[], key_len(suite.aead))
            .map_err(|reason| failed(format!("The TLS traffic key could not be derived: {reason}")))?;
        let iv = hkdf_expand_label(suite.hash, secret, "iv", &[], 12)
            .map_err(|reason| failed(format!("The TLS traffic nonce could not be derived: {reason}")))?;
        let iv: [u8; 12] = iv
            .try_into()
            .map_err(|_| failed("The TLS traffic nonce has the wrong length."))?;
        Ok(Direction { aead: suite.aead, key, iv, sequence: 0 })
    }

    /// The nonce for the current record: the static nonce with the record
    /// sequence number exclusive-ored into its rightmost eight bytes.
    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        let sequence = self.sequence.to_be_bytes();
        for index in 0..8 {
            nonce[4 + index] ^= sequence[index];
        }
        nonce
    }

    /// Protect a plaintext fragment and return the whole record.
    pub fn seal(&mut self, content_type: u8, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        if self.sequence == u64::MAX {
            return Err(failed("The TLS record sequence number is exhausted."));
        }
        if plaintext.len() > MAX_FRAGMENT {
            return Err(invalid("A TLS plaintext fragment is larger than the record limit."));
        }
        let mut inner = plaintext.to_vec();
        inner.push(content_type);
        let tag = tag_len(self.aead);
        let length = inner.len() + tag;
        let mut header = [0u8; 5];
        header[0] = APPLICATION_DATA;
        header[1] = LEGACY_VERSION[0];
        header[2] = LEGACY_VERSION[1];
        header[3] = (length >> 8) as u8;
        header[4] = length as u8;
        let nonce = self.nonce();
        let (ciphertext, tag_bytes) = aead_seal(self.aead, &self.key, &nonce, &header, &inner)
            .map_err(|reason| failed(format!("A TLS record could not be protected: {reason}")))?;
        let mut out = header.to_vec();
        out.extend_from_slice(&ciphertext);
        out.extend_from_slice(&tag_bytes);
        self.sequence += 1;
        Ok(out)
    }

    /// Unprotect a record and return its content type and payload.
    pub fn open(&mut self, header: &[u8; 5], body: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        if self.sequence == u64::MAX {
            return Err(failed("The TLS record sequence number is exhausted."));
        }
        let tag = tag_len(self.aead);
        if body.len() < tag + 1 {
            return Err(invalid("A TLS record is too short to hold its authentication tag."));
        }
        let (ciphertext, tag_bytes) = body.split_at(body.len() - tag);
        let nonce = self.nonce();
        let plaintext = aead_open(self.aead, &self.key, &nonce, header, ciphertext, tag_bytes)
            .map_err(|_| invalid("A TLS record failed its authentication check."))?;
        self.sequence += 1;
        // RFC 8446 section 5.2: the content type is the last non-zero octet
        // of the plaintext and everything after it is padding.
        let mut end = plaintext.len();
        while end > 0 && plaintext[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(invalid("A TLS record carries no content type."));
        }
        let content_type = plaintext[end - 1];
        Ok((content_type, plaintext[..end - 1].to_vec()))
    }
}

/// The record layer over a TCP stream.
pub struct Records {
    stream: TcpStream,
    read: Option<Direction>,
    write: Option<Direction>,
    deadline: Option<Instant>,
}

impl Records {
    pub fn new(stream: TcpStream) -> Self {
        Records { stream, read: None, write: None, deadline: None }
    }

    /// The deadline the connection must finish by.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Set the deadline the connection must finish by.
    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    /// Apply the deadline to the socket timeouts.
    ///
    /// Without a deadline the socket keeps the timeouts its owner set, so
    /// a caller that bounds its own reads is not left waiting forever.
    fn apply_deadline(&self) -> io::Result<()> {
        if let Some(deadline) = self.deadline {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "The TLS operation reached its deadline."));
            }
            let remaining = deadline - now;
            self.stream.set_read_timeout(Some(remaining))?;
            self.stream.set_write_timeout(Some(remaining))?;
        }
        Ok(())
    }

    /// Install the cipher state for the direction the server reads.
    pub fn set_write_direction(&mut self, direction: Direction) {
        self.write = Some(direction);
    }

    /// Install the cipher state for the direction the server writes.
    pub fn set_read_direction(&mut self, direction: Direction) {
        self.read = Some(direction);
    }

    /// Whether the write direction is protected.
    pub fn write_is_protected(&self) -> bool {
        self.write.is_some()
    }

    /// Send one record.
    pub fn write_record(&mut self, content_type: u8, payload: &[u8]) -> io::Result<()> {
        self.apply_deadline()?;
        let record = match &mut self.write {
            Some(direction) => direction.seal(content_type, payload)?,
            None => {
                if payload.len() > MAX_FRAGMENT {
                    return Err(invalid("A TLS plaintext record is larger than the record limit."));
                }
                let mut record = Vec::with_capacity(payload.len() + 5);
                record.push(content_type);
                record.extend_from_slice(&LEGACY_VERSION);
                record.push((payload.len() >> 8) as u8);
                record.push((payload.len() & 0xff) as u8);
                record.extend_from_slice(payload);
                record
            }
        };
        self.stream.write_all(&record)
    }

    /// Flush the bytes that have been written.
    pub fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }

    /// Send an alert record.
    pub fn write_alert(&mut self, level: u8, description: u8) -> io::Result<()> {
        self.write_record(ALERT, &[level, description])
    }

    /// Read one record and return its content type and payload.
    ///
    /// A change cipher spec record is ignored, as RFC 8446 section 5
    /// requires, and an alert record is reported as an error.
    pub fn read_record(&mut self) -> io::Result<(u8, Vec<u8>)> {
        loop {
            self.apply_deadline()?;
            let mut header = [0u8; 5];
            self.stream.read_exact(&mut header)?;
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if length > MAX_RECORD {
                return Err(invalid("A TLS record is larger than the record limit."));
            }
            let mut body = vec![0u8; length];
            self.stream.read_exact(&mut body)?;
            if header[0] == CHANGE_CIPHER_SPEC {
                continue;
            }
            if header[0] != HANDSHAKE && header[0] != APPLICATION_DATA && header[0] != ALERT {
                return Err(invalid(format!("A TLS record carries the unknown content type {}.", header[0])));
            }
            let (content_type, payload) = match &mut self.read {
                Some(direction) => direction.open(&header, &body)?,
                None => {
                    if header[0] == APPLICATION_DATA {
                        return Err(invalid("A TLS application data record arrived before the handshake finished."));
                    }
                    (header[0], body)
                }
            };
            if content_type == ALERT {
                // A close notify alert is the orderly end of the stream.
                if let Some(error) = alert_error(&payload) {
                    return Err(error);
                }
                return Ok((ALERT, payload));
            }
            if content_type != HANDSHAKE && content_type != APPLICATION_DATA {
                return Err(invalid(format!("A TLS record carries the unknown content type {content_type}.")));
            }
            return Ok((content_type, payload));
        }
    }
}

/// Turn an alert record into an error that names the alert.
///
/// A close notify alert is the orderly end of the stream and is not an
/// error, so it produces no error at all.
fn alert_error(payload: &[u8]) -> Option<io::Error> {
    if payload.len() < 2 {
        return Some(invalid("A TLS alert record is too short."));
    }
    let level = match payload[0] {
        1 => "warning",
        2 => "fatal",
        other => return Some(invalid(format!("A TLS alert carries the unknown level {other}."))),
    };
    if payload[1] == 0 && payload[0] == 1 {
        return None;
    }
    let description = match payload[1] {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        21 => "decryption_failed",
        22 => "record_overflow",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        80 => "internal_error",
        90 => "user_canceled",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        120 => "no_application_protocol",
        other => return Some(invalid(format!("A TLS alert carries the unknown description {other}."))),
    };
    Some(io::Error::new(
        io::ErrorKind::Other,
        format!("The TLS peer sent a {level} alert: {description}."),
    ))
}
