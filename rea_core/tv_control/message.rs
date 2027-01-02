//! The resolved message envelope, white-room from the receiver's channel
//! protocol specification (roadmap B2, P2 OUTER-LOOP RULING): one message is
//! `{"id":N,"method":"...","args":{...}}` with a numeric id, a non-empty
//! method string passed through uninterpreted, and an object of arguments
//! (empty by default). The device's own method vocabulary is data, never an
//! enum here; the published set (LAUNCH, LOAD, PLAY, PAUSE, SEEK, STOP,
//! GET_STATUS) is cited in tool descriptions only.
//!
//! The writer emits the canonical key order id, method, args through the
//! crate's own JSON layer; the parser is the crate's bounded JSON reader with
//! the lane's byte cap enforced before parsing.

use crate::{obj, s, Json, Result};
use crate::Json::*;

/// One envelope never crosses the 64 KiB frame ceiling; a larger envelope
/// would not fit a single channel frame anyway.
pub const ENVELOPE_MAX_BYTES: usize = 64 * 1024;

/// One resolved envelope ready to cross a surface as UTF-8 JSON bytes.
pub struct Envelope {
    pub id: u64,
    pub method: String,
    pub args: Json,
}

impl Envelope {
    /// Build and validate one envelope. The method is required non-empty text
    /// and passes through uninterpreted; the arguments must be a JSON object.
    pub fn new(id: u64, method: &str, args: Json) -> Result<Self> {
        if method.trim().is_empty() {
            return Err("method must be non-empty text.".into());
        }
        if !matches!(args, Obj(_)) {
            return Err("args must be a JSON object.".into());
        }
        Ok(Self { id, method: method.to_owned(), args })
    }

    /// Serialize to the resolved envelope shape and enforce the byte cap.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let envelope = obj(vec![
            ("id", Num(self.id.to_string())),
            ("method", s(&self.method)),
            ("args", self.args.clone()),
        ]);
        let text = envelope.string();
        if text.len() > ENVELOPE_MAX_BYTES {
            return Err(format!("Envelope exceeds {ENVELOPE_MAX_BYTES} bytes."));
        }
        Ok(text.into_bytes())
    }
}

/// Validate one caller-supplied complete envelope without rewriting it: it
/// must parse inside the byte cap, be a JSON object, carry a numeric id of at
/// least 1, carry non-empty method text, and carry an object `args` or none.
/// Returns the envelope's id (for answer correlation) and the original text,
/// which the caller forwards verbatim — the product does not interpret it.
pub fn validate_forwarded(text: &str) -> Result<(u64, String)> {
    if text.trim().is_empty() {
        return Err("Provide the complete envelope JSON.".into());
    }
    if text.len() > ENVELOPE_MAX_BYTES {
        return Err(format!("Envelope exceeds {ENVELOPE_MAX_BYTES} bytes."));
    }
    let value = crate::parse_within(text, ENVELOPE_MAX_BYTES)?;
    let id = match value.get("id") {
        Ok(field) => match field {
            Num(raw) | Str(raw) => raw
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|id| *id >= 1)
                .ok_or("envelope id must be a positive integer")?,
            _ => return Err("envelope id must be numeric.".into()),
        },
        Err(_) => return Err("envelope is missing id.".into()),
    };
    match value.get("method") {
        Ok(Str(method)) if !method.trim().is_empty() => {}
        Ok(_) => return Err("envelope method must be non-empty text.".into()),
        Err(_) => return Err("envelope is missing method.".into()),
    }
    if let Ok(field) = value.get("args") {
        if !matches!(field, Obj(_)) {
            return Err("envelope args must be a JSON object.".into());
        }
    }
    Ok((id, text.to_owned()))
}