//! Stand-in for the REA core when no librea_native.rlib was built from the REA tree.
//!
//! core/rea_tool.rs reaches the REA core through rea_native::exchange. The real core
//! performs the JSON-RPC exchange in-process. This stand-in answers every request with
//! a JSON-RPC error that says no core is linked, so a build without the core reports
//! the capability as unavailable instead of failing to link or pretending the core
//! answered. Build the real core with REA_CORE and pass --extern rea_native=<rlib>.
use std::path::Path;

/// The REA core entry point. The real core performs the exchange; this reports that
/// no core is linked into this build.
pub fn exchange(_root: &Path, line: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32000,\"message\":\"The REA core is not linked into this build; build librea_native.rlib from the REA tree and pass --extern rea_native=<rlib>\"}}}}",
        request_id(line)
    )
}

/// Echo the request id, numeric or a quoted string, so a caller that pairs responses
/// by id still pairs them.
fn request_id(line: &str) -> String {
    let bytes = line.as_bytes();
    let needle = b"\"id\"";
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let mut j = i + needle.len();
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\n' | b'\r' | b'\t') { j += 1; }
            if j < bytes.len() && bytes[j] == b':' {
                j += 1;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\n' | b'\r' | b'\t') { j += 1; }
                let start = j;
                if j < bytes.len() && bytes[j] == b'"' {
                    let mut k = j + 1;
                    while k < bytes.len() && bytes[k] != b'"' {
                        if bytes[k] == b'\\' { k += 1; }
                        k += 1;
                    }
                    if k < bytes.len() { return line[start..=k].to_string(); }
                } else {
                    while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'-') { j += 1; }
                    if j > start { return line[start..j].to_string(); }
                }
            }
        }
        i += 1;
    }
    "null".to_string()
}
