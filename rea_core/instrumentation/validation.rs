//! Cross-field input admission for the instrumentation tool contracts.
//!
//! The original refuses a target, device or script that disagrees with its
//! mode or source kind before any device is selected. These rules mirror that
//! admission order and its refusal messages.

use crate::Json;
use crate::Json::*;

/// The issue one refused cross-field rule reports.
pub struct Issue {
    pub path: Vec<String>,
    pub reason: &'static str,
    pub message: String,
}

impl Issue {
    fn whole(message: &str) -> Self {
        Self { path: Vec::new(), reason: "invalid_value", message: message.to_owned() }
    }

    fn at(path: &[&str], message: &str) -> Self {
        Self {
            path: path.iter().map(|part| (*part).to_owned()).collect(),
            reason: "invalid_value",
            message: message.to_owned(),
        }
    }
}

/// The message the original reports for a remote address its URL parser
/// refuses.
pub const REMOTE_ADDRESS_MESSAGE: &str =
    "Expected an instrumentation host address, optionally followed by a port";

/// An instrumentation host address, optionally followed by a TCP port.
///
/// This matches the original's prefilter and the host and port grammar of its
/// non-special `tcp://` URL.
pub fn is_valid_remote_address(address: &str) -> bool {
    if address.is_empty() || address.encode_utf16().count() > 2048 || address.ends_with(':') {
        return false;
    }
    if address.chars().any(|character| {
        // ECMAScript's \s, ASCII controls, and the original URL delimiter check.
        character.is_ascii_control()
            || matches!(
                character,
                '?' | '@' | '#' | '/' | ' ' | '\u{00a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}'
                    | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}'
            )
    }) {
        return false;
    }

    let port = if let Some(bracketed) = address.strip_prefix('[') {
        let Some((literal, suffix)) = bracketed.split_once(']') else {
            return false;
        };
        if literal.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if suffix.is_empty() {
            return true;
        }
        let Some(port) = suffix.strip_prefix(':') else {
            return false;
        };
        port
    } else {
        let (host, port) = address.split_once(':').unwrap_or((address, ""));
        // Opaque hosts keep percent escapes and numeric-looking names as supplied.
        if host.is_empty() || host.contains(['<', '>', '[', '\\', ']', '^', '|']) {
            return false;
        }
        if port.is_empty() {
            return true;
        }
        port
    };
    port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|number| number != 0)
}

/// The remote address the caller selected, when one was supplied.
pub fn remote_address(args: &Json) -> Option<String> {
    args.get("remote").ok()?
        .get("address").ok()?
        .text().ok()
        .map(str::to_owned)
}

/// Whether the caller named a device at all.
fn names_device(args: &Json) -> bool {
    args.get("device_id").ok().and_then(|value| value.text().ok()).is_some()
}

/// Whether the caller supplied a remote endpoint at all.
fn supplies_remote(args: &Json) -> bool {
    args.get("remote").ok().map(|value| !matches!(value, Null)).unwrap_or(false)
}

/// The caller selected both a named device and a remote endpoint.
pub fn selects_both_device_and_remote(args: &Json) -> bool {
    names_device(args) && supplies_remote(args)
}

/// The caller selected neither a named device nor a remote endpoint.
pub fn selects_neither_device_nor_remote(args: &Json) -> bool {
    !names_device(args) && !supplies_remote(args)
}

/// The remote endpoint's address disagrees with the address grammar.
///
/// The original reports this beside every other remote finding, so the
/// address issue precedes the device-selection issue.
pub fn remote_address_issue() -> Issue {
    Issue::at(&["remote", "address"], REMOTE_ADDRESS_MESSAGE)
}

/// The device selector names both a device and a remote endpoint.
pub fn both_device_and_remote_issue() -> Issue {
    Issue::whole("Choose either device_id or remote, not both")
}

/// The device selector names neither a device nor a remote endpoint.
pub fn neither_device_nor_remote_issue() -> Issue {
    Issue::whole("Select a device_id or a remote endpoint")
}

/// The session target agrees with its mode and one device is selected.
///
/// The original reports one combined object-level refusal for the session
/// contract, so the message names the device, the mode and the target rule.
pub fn start_session_issue(args: &Json) -> Option<Issue> {
    if session_target_agrees(args) && !selects_both_device_and_remote(args) {
        return None;
    }
    Some(Issue::whole("Select one device; attach requires pid; spawn requires program and rejects pid"))
}

/// The session target agrees with its mode.
pub fn session_target_agrees(args: &Json) -> bool {
    let mode = args.get("mode").ok().and_then(|value| value.text().ok()).unwrap_or("");
    let pid = args.get("pid").ok().filter(|value| !matches!(value, Null)).is_some();
    let program = args.get("program").ok().filter(|value| !matches!(value, Null)).is_some();
    let argv = args.get("argv").ok().filter(|value| !matches!(value, Null)).is_some();
    match mode {
        "attach" => pid && !program && !argv,
        "spawn" => program && !pid,
        _ => false,
    }
}

/// The script source agrees with its source kind.
pub fn script_source_issue(args: &Json) -> Option<Issue> {
    if script_source_agrees(args) {
        return None;
    }
    Some(Issue::whole("Inline source requires source; file source requires path"))
}

/// The script source agrees with its source kind.
pub fn script_source_agrees(args: &Json) -> bool {
    let kind = args.get("source_kind").ok().and_then(|value| value.text().ok()).unwrap_or("");
    let source = args.get("source").ok().filter(|value| !matches!(value, Null)).is_some();
    let path = args.get("path").ok().filter(|value| !matches!(value, Null)).is_some();
    match kind {
        "inline" => source && !path,
        "file" => path && !source,
        _ => false,
    }
}

/// The ephemeral experiment refuses one combined object-level mismatch.
///
/// The original states the device, mode and source rules together, so a
/// disagreement in any of them reports the same combined message.
pub fn instrument_issue(args: &Json) -> Option<Issue> {
    let agrees = !selects_both_device_and_remote(args)
        && session_target_agrees(args)
        && script_source_agrees(args);
    if agrees {
        return None;
    }
    Some(Issue::whole("Select one device and provide fields matching the mode and source_kind"))
}

/// The JSON projection of one issue, matching the original's issue shape.
pub fn issue_json(issue: &Issue) -> Json {
    obj(vec![
        ("path", arr(issue.path.iter().map(|part| s(part)).collect())),
        ("reason", s(issue.reason)),
        ("message", s(&issue.message)),
    ])
}

fn s(value: &str) -> Json {
    Str(value.to_owned())
}

fn arr(items: Vec<Json>) -> Json {
    Arr(items)
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}
