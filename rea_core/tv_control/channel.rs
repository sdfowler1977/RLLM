//! The channel-surface client: the device's TLS listener (documented port
//! 8009). The Dec-3 documentary baseline records 8009 as TCP with no banner,
//! and the live refutation ladder (EVIDENCE.md) proved the surface answers
//! only inside a completed TLS 1.3 session, and inside that session only
//! after it has seen the CastV2 CONNECT. So one exchange is: open TCP,
//! complete the TLS 1.3 handshake against the pinned device certificate,
//! send the connection-handshake frame, send the caller's envelope frame —
//! one frame per message, a 4-byte big-endian length prefix followed by the
//! message bytes, unchanged from the plain-TCP codec — and read back exactly
//! one answer frame. Every phase shares one deadline (R16): connect,
//! handshake, write and the read phase are bounded by the caller's timeout;
//! the TLS layer enforces the deadline on every record, so a read that
//! outlives the deadline ends the exchange as a reported timeout state, not
//! an error.
//!
//! The framing is live-verified: the refutation ladder (options.md,
//! EVIDENCE.md) proved the surface answers only inside a completed TLS 1.3
//! session and only after it has seen the CastV2 CONNECT, and the 2026-12-17
//! probe confirmed the session end to end. The answer is passed through
//! uninterpreted: the product parses it as JSON when it can and reports the
//! raw bytes either way.
//!
//! R1: pure std only — the TLS primitive is core/tls_client.rs and the
//! CastV2 CONNECT encoder is core/tv_control/cast_connect.rs, both
//! hand-rolled against this product's own crypto.

use crate::Result;
use crate::tls_client::{connect_with_pinned_cert, open_tcp};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

use super::cast_connect::{build_connect_message, connect_payload_json, DEVICE_CERT_DER};

/// One answer frame never exceeds the product's existing exchange ceiling;
/// a larger declared frame is a structured failure.
pub const FRAME_MAX_BYTES: usize = 64 * 1024;

/// The source id this product speaks as on the CastV2 connection.
const CONNECT_SOURCE_ID: &str = "rea";

/// How the answer phase ended: a complete frame, the deadline, or the peer.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum AnswerState {
    Answered,
    Timeout,
    ReceiverClosed,
}

impl AnswerState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Answered => "answered",
            Self::Timeout => "timeout",
            Self::ReceiverClosed => "receiver_closed",
        }
    }
}

/// The outcome of one bounded channel exchange. `payload` carries the answer
/// frame's bytes when answered, and the partial frame bytes otherwise.
pub struct ChannelAnswer {
    pub address: String,
    pub answered: bool,
    pub state: AnswerState,
    pub payload: Vec<u8>,
}

/// One frame on the channel surface: a 4-byte big-endian length prefix
/// followed by the message bytes. The TLS wrap changed the transport only;
/// the codec is the same codec.
fn frame(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + message.len());
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(message);
    out
}

/// Connect to the channel surface over TLS, send the CastV2 CONNECT frame and
/// then the caller's envelope frame (the receiver sends no banner), and read
/// back one answer frame, all on one deadline. Connection, handshake and
/// write failures are structured errors; a deadline or peer close on the
/// answer is a reported state, not an error.
pub fn exchange(host: &str, port: u16, envelope: &[u8], timeout_ms: u64) -> Result<ChannelAnswer> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let tcp = open_tcp(host, port, Some(Duration::from_millis(timeout_ms)))
        .map_err(|e| format!("channel connection failed: {e}"))?;
    let mut stream = connect_with_pinned_cert(tcp, host, &DEVICE_CERT_DER, Some(deadline))
        .map_err(|e| format!("channel tls handshake failed: {e}"))?;
    // The device answers application data only after the CastV2 CONNECT
    // (EVIDENCE.md refutation ladder): one connection-namespace message,
    // then the envelope — both as length-prefixed frames.
    let connect = build_connect_message(CONNECT_SOURCE_ID, &connect_payload_json());
    stream
        .write_all(&frame(&connect))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("channel write failed: {e}"))?;
    stream
        .write_all(&frame(envelope))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("channel write failed: {e}"))?;
    let (state, payload) = read_answer(&mut stream, &deadline)?;
    Ok(ChannelAnswer {
        address: format!("{host}:{port}"),
        answered: state == AnswerState::Answered,
        state,
        payload,
    })
}

/// Read one answer frame under one deadline. Returns the state and the bytes
/// received; partial bytes are reported so a truncated exchange is
/// diagnosable. The deadline is terminal: the TLS layer enforces it on every
/// record, so a timed-out read ends the exchange as the timeout state rather
/// than re-arming a socket timer.
fn read_answer(stream: &mut impl Read, deadline: &Instant) -> Result<(AnswerState, Vec<u8>)> {
    let mut prefix = [0u8; 4];
    let mut filled = 0usize;
    while filled < prefix.len() {
        if Instant::now() >= *deadline {
            return Ok((AnswerState::Timeout, Vec::new()));
        }
        match stream.read(&mut prefix[filled..]) {
            Ok(0) => return Ok((AnswerState::ReceiverClosed, Vec::new())),
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                return Ok((AnswerState::Timeout, Vec::new()))
            }
            Err(error) => return Err(format!("channel response failed: {error}")),
        }
    }
    let length = u32::from_be_bytes(prefix) as usize;
    if length > FRAME_MAX_BYTES {
        return Err(format!("channel answer frame exceeds {FRAME_MAX_BYTES} bytes"));
    }
    let mut payload = vec![0u8; length];
    let mut have = 0usize;
    while have < length {
        if Instant::now() >= *deadline {
            payload.truncate(have);
            return Ok((AnswerState::Timeout, payload));
        }
        match stream.read(&mut payload[have..]) {
            Ok(0) => {
                payload.truncate(have);
                return Ok((AnswerState::ReceiverClosed, payload));
            }
            Ok(count) => have += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                payload.truncate(have);
                return Ok((AnswerState::Timeout, payload));
            }
            Err(error) => return Err(format!("channel response failed: {error}")),
        }
    }
    Ok((AnswerState::Answered, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A reader that reports the deadline: the TLS layer's terminal timeout,
    /// which the frame codec must classify as the timeout state, not retry.
    struct TimedOutReader;
    impl Read for TimedOutReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "deadline"))
        }
    }

    /// A reader that fails with a transport error the codec must not swallow.
    struct BrokenReader;
    impl Read for BrokenReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "reset",
            ))
        }
    }

    fn future() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn past() -> Instant {
        Instant::now() - Duration::from_secs(1)
    }

    #[test]
    fn frame_encodes_the_length_prefix_big_endian() {
        assert_eq!(frame(b"abc"), vec![0x00u8, 0x00, 0x00, 0x03, b'a', b'b', b'c']);
        assert_eq!(frame(b""), vec![0x00u8, 0x00, 0x00, 0x00]);
        let payload = vec![0xabu8; 300];
        let framed = frame(&payload);
        assert_eq!(framed.len(), 304);
        assert_eq!(&framed[..4], &[0x00u8, 0x00, 0x01, 0x2c]);
        assert_eq!(&framed[4..], &payload[..]);
    }

    #[test]
    fn the_connect_message_frames_inside_the_channel_codec() {
        let connect = build_connect_message(CONNECT_SOURCE_ID, &connect_payload_json());
        let framed = frame(&connect);
        let declared = u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
        assert_eq!(declared, connect.len());
        assert_eq!(framed.len(), declared + 4);
        assert_eq!(&framed[4..], &connect[..]);
    }

    #[test]
    fn read_answer_returns_one_complete_frame() {
        let wire = frame(b"{\"id\":1}");
        let mut stream = Cursor::new(wire);
        let (state, payload) = read_answer(&mut stream, &future()).unwrap();
        assert_eq!(state, AnswerState::Answered);
        assert_eq!(payload, b"{\"id\":1}");
    }

    #[test]
    fn read_answer_reports_receiver_closed_with_partial_bytes() {
        let mut stream = Cursor::new(vec![0x00u8, 0x00, 0x01, 0x00, b'h', b'i']);
        let (state, payload) = read_answer(&mut stream, &future()).unwrap();
        assert_eq!(state, AnswerState::ReceiverClosed);
        assert_eq!(payload, b"hi");
    }

    #[test]
    fn read_answer_classifies_a_timed_out_read_as_the_timeout_state() {
        let mut stream = TimedOutReader;
        let (state, payload) = read_answer(&mut stream, &future()).unwrap();
        assert_eq!(state, AnswerState::Timeout);
        assert!(payload.is_empty());
    }

    #[test]
    fn read_answer_reports_timeout_when_the_deadline_already_passed() {
        let mut stream = Cursor::new(frame(b"late"));
        let (state, payload) = read_answer(&mut stream, &past()).unwrap();
        assert_eq!(state, AnswerState::Timeout);
        assert!(payload.is_empty());
    }

    #[test]
    fn read_answer_rejects_a_frame_beyond_the_ceiling() {
        let mut stream = Cursor::new(vec![0x00u8, 0x01, 0x00, 0x01]);
        let error = read_answer(&mut stream, &future()).unwrap_err();
        assert!(error.contains("exceeds"), "{error}");
    }

    #[test]
    fn read_answer_classifies_a_transport_failure_as_an_error() {
        let mut stream = BrokenReader;
        let error = read_answer(&mut stream, &future()).unwrap_err();
        assert!(error.contains("channel response failed"), "{error}");
    }
}