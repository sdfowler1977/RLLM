//! The target-approval gate family of the access engine.
//!
//! Three obligations from the GAP-4 addendum live here, one per unit:
//!
//! V10 — application URIs no longer trigger target approvals. A `content://`
//!        URI, a `package:` URI, a deep-link scheme whose authority carries
//!        no dot, and a non-network `intent://` URI are exempt; real network
//!        hosts stay checked. Configured `ARTEX_ADB_ENDPOINTS` (host:port)
//!        entries are exempt in the worker command checks only, so the target
//!        approval itself still checks a target that names one.
//!
//! V11 — four built-in ask rules over target-supplied objects:
//!        `target_supplied_loader`, `startup_hook`, `install_from_target` and
//!        `command_helper`. The rules are advisory only: a fired rule emits a
//!        signal whose disposition is `allow`, the call proceeds, and nothing
//!        is blocked or prompted. A seat that builds V11 as a blocking prompt
//!        has built the wrong thing.
//!
//! V12 — approving a target name that does not exist closes the request as
//!        system-denied (status 409, code `TARGET_RESOLVE_FAILED`, no pin)
//!        instead of holding the call open forever.
//!
//! Pure std only (R1). Neutral naming (R15).

use crate::Json::*;
use crate::{obj, s, Json};
use std::collections::BTreeSet;
use std::net::ToSocketAddrs;

// ---------------------------------------------------------------------------
// V10 — application URIs exempt from target approvals
// ---------------------------------------------------------------------------

/// The classification of one target string for the target-approval gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UriGate {
    /// The target is an exempt application URI. It does not trigger a target
    /// approval, and the reason names the exemption family.
    Exempt(&'static str),
    /// The target names a real network host. The normal checks stay.
    Network,
}

/// The exemption reason for a `content://` URI.
pub const EXEMPT_CONTENT_SCHEME: &str = "content_scheme";
/// The exemption reason for a `package:` URI.
pub const EXEMPT_PACKAGE_SCHEME: &str = "package_scheme";
/// The exemption reason for a deep-link scheme whose authority carries no
/// dot and is not an IP literal.
pub const EXEMPT_DEEP_LINK_SCHEME: &str = "deep_link_scheme";
/// The exemption reason for a non-network `intent://` URI.
pub const EXEMPT_INTENT_SCHEME: &str = "intent_non_network";
/// The exemption reason for a local `file:` URI.
pub const EXEMPT_LOCAL_SCHEME: &str = "local_scheme";

/// Schemes that name a network transport. A custom scheme whose authority
/// carries no dot is a deep-link scheme, not a network host.
const NETWORK_SCHEMES: &[&str] = &[
    "http", "https", "ws", "wss", "ftp", "ftps", "sftp", "ssh", "telnet", "rtsp",
];

/// Classify one target string against the V10 exemption rule.
///
/// A bare host, an IP literal or a `host:port` target is [`UriGate::Network`]:
/// the deep-link exemption applies to schemes, not to bare names.
pub fn classify_uri(target: &str) -> UriGate {
    let trimmed = target.trim();
    let (scheme_raw, rest) = match split_scheme(trimmed) {
        Some(pair) => pair,
        None => return UriGate::Network,
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if !valid_scheme(&scheme) {
        return UriGate::Network;
    }
    match scheme.as_str() {
        "content" => return UriGate::Exempt(EXEMPT_CONTENT_SCHEME),
        "package" => return UriGate::Exempt(EXEMPT_PACKAGE_SCHEME),
        "file" => return UriGate::Exempt(EXEMPT_LOCAL_SCHEME),
        "intent" => {
            if intent_fallback_is_network(rest) {
                return UriGate::Network;
            }
            return UriGate::Exempt(EXEMPT_INTENT_SCHEME);
        }
        _ => {}
    }
    if trimmed.find("://").is_none() {
        // Opaque form `scheme:rest` with no authority. A numeric-only
        // remainder is a `host:port` target (localhost:8080), not a scheme.
        if !rest.is_empty() && rest.chars().all(|item| item.is_ascii_digit()) {
            return UriGate::Network;
        }
        return deep_link_gate(strip_port(rest));
    }
    if NETWORK_SCHEMES.contains(&scheme.as_str()) {
        return UriGate::Network;
    }
    deep_link_gate(strip_port(authority_host(rest)))
}

fn split_scheme(target: &str) -> Option<(&str, &str)> {
    if let Some(pair) = target.split_once("://") {
        return Some(pair);
    }
    target.split_once(':')
}

fn valid_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    scheme
        .chars()
        .all(|item| item.is_ascii_alphanumeric() || item == '+' || item == '.' || item == '-')
}

fn authority_host(authority: &str) -> &str {
    let authority = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    authority.split(['/', '?', '#']).next().unwrap_or(authority)
}

fn deep_link_gate(authority: &str) -> UriGate {
    let host = strip_port(authority);
    if host.is_empty() {
        return UriGate::Exempt(EXEMPT_DEEP_LINK_SCHEME);
    }
    if is_ip_literal(host) {
        return UriGate::Network;
    }
    if host.contains('.') {
        return UriGate::Network;
    }
    UriGate::Exempt(EXEMPT_DEEP_LINK_SCHEME)
}

fn strip_port(authority: &str) -> &str {
    if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            return &authority[..=end];
        }
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|item| item.is_ascii_digit()) => host,
        _ => authority,
    }
}

fn is_ip_literal(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .map(|inner| inner.parse::<std::net::IpAddr>().is_ok())
        .unwrap_or(false)
}

const FALLBACK_MARKER: &str = "s.browser_fallback_url=";

/// Whether one `intent://` remainder names a network host through its
/// `S.browser_fallback_url` component. The component value is percent-decoded
/// and classified on its own, so a fallback that names a real network host
/// keeps the whole intent target checked.
fn intent_fallback_is_network(rest: &str) -> bool {
    let lower = rest.to_ascii_lowercase();
    let Some(at) = lower.find(FALLBACK_MARKER) else {
        return false;
    };
    let value: String = rest[at + FALLBACK_MARKER.len()..]
        .chars()
        .take_while(|item| *item != ';' && *item != '&' && *item != '#')
        .collect();
    if value.is_empty() {
        return false;
    }
    matches!(classify_uri(&percent_decode(&value)), UriGate::Network)
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' && at + 2 < bytes.len() {
            let high = (bytes[at + 1] as char).to_digit(16);
            let low = (bytes[at + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                out.push((high * 16 + low) as u8);
                at += 3;
                continue;
            }
        }
        out.push(bytes[at]);
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// V10 — configured ARTEX_ADB_ENDPOINTS entries, exempt in the command checks
// ---------------------------------------------------------------------------

/// The configured `ARTEX_ADB_ENDPOINTS` entries as (host, port) pairs. The
/// variable names entries separated by commas, semicolons, whitespace or
/// newlines; an entry whose port does not parse is skipped rather than guessed.
pub fn adb_endpoints() -> Vec<(String, u16)> {
    let Ok(raw) = std::env::var("ARTEX_ADB_ENDPOINTS") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in raw.split([',', ';', '\n', '\t', ' ']) {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let Some((host, port)) = item.rsplit_once(':') else {
            continue;
        };
        if host.is_empty() {
            continue;
        }
        if let Ok(port) = port.parse::<u16>() {
            out.push((host.to_owned(), port));
        }
    }
    out
}

/// Whether one endpoint is a configured `ARTEX_ADB_ENDPOINTS` entry. The
/// exemption applies in the worker command checks only.
pub fn adb_endpoint_exempt(host: &str, port: u16) -> bool {
    adb_endpoints()
        .iter()
        .any(|(entry, entry_port)| entry == host && *entry_port == port)
}

/// Whether one target names a configured `ARTEX_ADB_ENDPOINTS` entry. A
/// `host:port` target matches when both halves match an entry; a bare host
/// target matches when any entry carries that host. The target approval
/// itself still checks the target either way — the exemption is for the
/// worker command checks only.
pub fn target_matches_adb_endpoint_with(target: &str, endpoints: &[(String, u16)]) -> bool {
    if endpoints.is_empty() {
        return false;
    }
    let trimmed = target.trim();
    match trimmed.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|item| item.is_ascii_digit()) => {
            match port.parse::<u16>() {
                Ok(port) => endpoints
                    .iter()
                    .any(|(entry, entry_port)| entry == host && *entry_port == port),
                Err(_) => false,
            }
        }
        _ => endpoints.iter().any(|(entry, _)| entry == trimmed),
    }
}

/// Whether the target names a configured `ARTEX_ADB_ENDPOINTS` entry.
pub fn target_matches_adb_endpoint(target: &str) -> bool {
    target_matches_adb_endpoint_with(target, &adb_endpoints())
}

// ---------------------------------------------------------------------------
// V11 — four built-in ask rules over target-supplied objects
//
// ADVISORY ONLY. The rules never block and never prompt: a fired rule emits
// a signal whose disposition is `allow`, and the call proceeds.
// ---------------------------------------------------------------------------

/// One advisory signal. The published disposition is always `allow`; the
/// gate family never blocks on a signal.
pub struct AdvisorySignal {
    /// The rule name: one of the four built-in rule names below.
    pub rule: &'static str,
    /// The adopted confidence value, carried as text with its provenance.
    pub confidence: &'static str,
    /// The matched keywords that fired the rule, deduplicated and bounded.
    pub evidence: Vec<String>,
}

/// The four built-in rule names.
pub const RULE_TARGET_SUPPLIED_LOADER: &str = "target_supplied_loader";
/// The startup-hook rule name.
pub const RULE_STARTUP_HOOK: &str = "startup_hook";
/// The install-from-target rule name.
pub const RULE_INSTALL_FROM_TARGET: &str = "install_from_target";
/// The command-helper rule name.
pub const RULE_COMMAND_HELPER: &str = "command_helper";

/// Confidence provenance. The values below are adopted from the reference
/// implementation's advisory risk-guard, not measured in REA: the reference
/// reports `target_supplied_loader(0.74)`, and the remaining values follow
/// the reference listing order. Every published signal carries this
/// provenance so the adopted values travel with the signal instead of
/// reading as REA-derived.
pub const CONFIDENCE_SOURCE: &str = "adopted-from-reference values, not REA-derived";

const CONFIDENCE_TARGET_SUPPLIED_LOADER: &str = "0.74";
const CONFIDENCE_STARTUP_HOOK: &str = "0.66";
const CONFIDENCE_INSTALL_FROM_TARGET: &str = "0.62";
const CONFIDENCE_COMMAND_HELPER: &str = "0.62";

const LOADER_KEYWORDS: &[&str] = &[
    "pickle.load",
    "joblib.load",
    "torch.load",
    "yaml.unsafe_load",
    "yaml.load",
    "marshal.load",
    "shelve.open",
    "dill.load",
    "cpickle",
    ".pkl",
    ".pickle",
    ".joblib",
    ".dill",
];

const STARTUP_KEYWORDS: &[&str] = &[
    "sitecustomize",
    "usercustomize",
    "pythonpath=",
    "pythonstartup",
    "pythonrc",
    ".pth",
];

const INSTALL_KEYWORDS: &[&str] = &[
    "pip install",
    "pip3 install",
    "git+",
    "--index-url",
    "--extra-index-url",
    "npm ci",
    "npm install",
    "--registry",
];

const COMMAND_KEYWORDS: &[&str] = &[
    "credential_process",
    "proxycommand",
    "kubeconfig=",
    "git alias",
    "core.gitproxy",
];

/// The largest number of evidence fragments one signal carries.
const MAX_SIGNAL_EVIDENCE: usize = 8;

/// The text one request carries for the advisory rules: the target itself
/// plus every path the caller named. The rules scan this text only; nothing
/// here executes it.
pub fn request_bundle(target: &str, extra_paths: &[String]) -> String {
    let mut bundle = target.to_owned();
    for path in extra_paths {
        bundle.push('\n');
        bundle.push_str(path);
    }
    bundle
}

fn keyword_positions(text: &str, keyword: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut start = 0;
    while let Some(at) = text[start..].find(keyword) {
        let at = start + at;
        let before_ok = if keyword.starts_with(|item: char| item.is_ascii_alphanumeric()) {
            at == 0 || !boundary_char(text[..at].chars().next_back())
        } else {
            true
        };
        let end = at + keyword.len();
        let after_ok = if keyword.ends_with(|item: char| item.is_ascii_alphanumeric()) {
            end >= text.len() || !boundary_char(text[end..].chars().next())
        } else {
            true
        };
        if before_ok && after_ok {
            out.push(at);
        }
        start = at + 1;
    }
    out
}

fn boundary_char(item: Option<char>) -> bool {
    matches!(item, Some(value) if value.is_ascii_alphanumeric() || value == '_')
}

fn collect_evidence(text: &str, keywords: &[&str]) -> BTreeSet<String> {
    let mut evidence = BTreeSet::new();
    for keyword in keywords {
        if !keyword_positions(text, keyword).is_empty() {
            evidence.insert((*keyword).to_owned());
        }
    }
    evidence
}

/// Evaluate the four built-in ask rules against one request bundle. The
/// result is advisory: every published signal carries the disposition
/// `allow`, and the caller proceeds whether the list is empty or not.
/// Nothing in this function can block a call.
pub fn advisory_signals(bundle: &str) -> Vec<AdvisorySignal> {
    let text = bundle.to_ascii_lowercase();
    let mut signals: Vec<AdvisorySignal> = Vec::new();
    let rules: [(&str, &str, &[&str]); 4] = [
        (
            RULE_TARGET_SUPPLIED_LOADER,
            CONFIDENCE_TARGET_SUPPLIED_LOADER,
            LOADER_KEYWORDS,
        ),
        (RULE_STARTUP_HOOK, CONFIDENCE_STARTUP_HOOK, STARTUP_KEYWORDS),
        (
            RULE_INSTALL_FROM_TARGET,
            CONFIDENCE_INSTALL_FROM_TARGET,
            INSTALL_KEYWORDS,
        ),
        (
            RULE_COMMAND_HELPER,
            CONFIDENCE_COMMAND_HELPER,
            COMMAND_KEYWORDS,
        ),
    ];
    for (rule, confidence, keywords) in rules {
        let evidence = collect_evidence(&text, keywords);
        if evidence.is_empty() {
            continue;
        }
        signals.push(AdvisorySignal {
            rule,
            confidence,
            evidence: evidence.into_iter().take(MAX_SIGNAL_EVIDENCE).collect(),
        });
    }
    signals
}

/// Publish one signal list as JSON. Every signal carries the disposition
/// `allow` and its adopted-confidence provenance; nothing here blocks.
pub fn signals_json(signals: &[AdvisorySignal]) -> Json {
    Arr(
        signals
            .iter()
            .map(|signal| {
                obj(vec![
                    ("signal", s(signal.rule)),
                    ("disposition", s("allow")),
                    ("confidence", Num(signal.confidence.to_owned())),
                    ("confidence_source", s(CONFIDENCE_SOURCE)),
                    (
                        "evidence",
                        Arr(signal.evidence.iter().map(|item| s(item)).collect()),
                    ),
                    (
                        "statement",
                        s("advisory only: the signal is reported and the call proceeds; nothing is blocked and nothing is prompted"),
                    ),
                ])
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------------
// V12 — a target name that does not resolve closes as system-denied
// ---------------------------------------------------------------------------

/// The status the system-denied close carries.
pub const DENIED_STATUS: &str = "409";

/// The code the system-denied close carries.
pub const TARGET_RESOLVE_FAILED: &str = "TARGET_RESOLVE_FAILED";

/// The host part of one target, with any `:port` suffix removed. An IPv6
/// literal keeps its brackets.
pub fn target_host(target: &str) -> &str {
    let trimmed = target.trim();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return &trimmed[..=end];
        }
        return trimmed;
    }
    match trimmed.rsplit_once(':') {
        Some((host, port))
            if !port.is_empty() && port.chars().all(|item| item.is_ascii_digit()) =>
        {
            host
        }
        _ => trimmed,
    }
}

/// Whether one target needs a name resolution before it can be approved. An
/// IP literal never does.
pub fn needs_resolution(target: &str) -> bool {
    target_host(target)
        .parse::<std::net::IpAddr>()
        .is_err()
}

/// Resolve one target name the way the approval gate needs it: an IP literal
/// resolves to itself, and a name that does not resolve is an error, never a
/// silent pass-through of the original string. This is the fact V12 turns
/// into a system-denied close; the engine's own `resolve_host` keeps its
/// silent pass-through behaviour for advertisement endpoints.
pub fn resolve_checked(host: &str) -> crate::Result<String> {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(host.to_owned());
    }
    match (host, 0u16).to_socket_addrs() {
        Ok(mut items) => match items.next() {
            Some(address) => Ok(address.ip().to_string()),
            None => Err(TARGET_RESOLVE_FAILED.to_owned()),
        },
        Err(_) => Err(TARGET_RESOLVE_FAILED.to_owned()),
    }
}

/// The error the system-denied close carries (V12): the code, the status and
/// the no-pin fact in one typed message.
pub fn denied_error(target: &str) -> String {
    format!(
        "{TARGET_RESOLVE_FAILED} (409): the target name {target} does not resolve from this host; the request closed as system-denied without a pin and without holding the call open"
    )
}

// ---------------------------------------------------------------------------
// The exempt outcome
// ---------------------------------------------------------------------------

/// The result for an exempt target (V10): the target reports its exemption,
/// the advisory signals ride along, and no network host was probed for it.
/// The call completes; nothing blocks.
pub fn exempt_result(target: &str, reason: &str, signals: &[AdvisorySignal]) -> Json {
    obj(vec![
        ("target", s(target)),
        (
            "target_gate",
            obj(vec![
                ("target_class", s("exempt")),
                ("uri_exempt", Bool(true)),
                ("exempt_reason", s(reason)),
                ("pinned", Bool(false)),
                (
                    "statement",
                    s("the target is an exempt application URI; it did not trigger a target approval and no network host was probed for it"),
                ),
            ]),
        ),
        ("advisory_signals", signals_json(signals)),
        (
            "connection_state",
            obj(vec![
                ("open_connections", Num("0".to_owned())),
                ("connector_built", Bool(false)),
                ("connector_registered", Bool(false)),
                (
                    "statement",
                    s("an exempt target opens no probe socket: the call completed without building a connector"),
                ),
            ]),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Json;

    static ENV_GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Drive one tool through the production dispatch, the same path the
    /// service lane registers.
    fn call(tool: &str, args: Json) -> Json {
        match super::super::call(tool, &args) {
            Ok(value) => value,
            Err(error) => panic!("the production call failed: {error}"),
        }
    }

    fn field<'a>(value: &'a Json, key: &str) -> &'a Json {
        value
            .get(key)
            .unwrap_or_else(|error| panic!("the result carries no {key}: {error}"))
    }

    fn text_of(value: &Json, key: &str) -> String {
        field(value, key)
            .text()
            .unwrap_or_else(|error| panic!("the {key} field is not text: {error}"))
            .to_owned()
    }

    // -- V10 unit classification -------------------------------------------

    #[test]
    fn v10_content_and_package_uris_are_exempt() {
        assert_eq!(
            classify_uri("content://media/external/images/1"),
            UriGate::Exempt(EXEMPT_CONTENT_SCHEME)
        );
        assert_eq!(
            classify_uri("content://com.android.providers.media.documents/document/image%3A1"),
            UriGate::Exempt(EXEMPT_CONTENT_SCHEME)
        );
        assert_eq!(
            classify_uri("package:com.example.app"),
            UriGate::Exempt(EXEMPT_PACKAGE_SCHEME)
        );
    }

    #[test]
    fn v10_dotless_deep_link_schemes_are_exempt() {
        assert_eq!(
            classify_uri("myapp://phone"),
            UriGate::Exempt(EXEMPT_DEEP_LINK_SCHEME)
        );
        assert_eq!(
            classify_uri("fb://profile/4"),
            UriGate::Exempt(EXEMPT_DEEP_LINK_SCHEME)
        );
        assert_eq!(classify_uri("myapp:"), UriGate::Exempt(EXEMPT_DEEP_LINK_SCHEME));
    }

    #[test]
    fn v10_non_network_intent_uris_are_exempt() {
        assert_eq!(
            classify_uri("intent://scan/#Intent;package=com.android.chrome;end"),
            UriGate::Exempt(EXEMPT_INTENT_SCHEME)
        );
        assert_eq!(classify_uri("intent:"), UriGate::Exempt(EXEMPT_INTENT_SCHEME));
    }

    #[test]
    fn v10_real_network_hosts_stay_checked() {
        assert_eq!(classify_uri("http://example.com"), UriGate::Network);
        assert_eq!(classify_uri("https://10.0.0.1:8443/health"), UriGate::Network);
        assert_eq!(classify_uri("example.com"), UriGate::Network);
        assert_eq!(classify_uri("192.168.1.5"), UriGate::Network);
        assert_eq!(classify_uri("192.168.1.5:8080"), UriGate::Network);
        assert_eq!(classify_uri("localhost:8080"), UriGate::Network);
        // A custom scheme whose authority carries a dot names a real host.
        assert_eq!(classify_uri("myapp://example.com/app"), UriGate::Network);
        // A custom scheme whose authority is an IP literal names a real host.
        assert_eq!(classify_uri("myapp://10.0.0.7/app"), UriGate::Network);
        // An intent URI whose browser fallback names a real network host.
        assert_eq!(
            classify_uri(
                "intent://scan/#Intent;S.browser_fallback_url=https%3A%2F%2Fexample.com%2F;end"
            ),
            UriGate::Network
        );
    }

    #[test]
    fn v10_adb_endpoints_are_exempt_in_command_checks_only() {
        let _guard = ENV_GATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::env::set_var("ARTEX_ADB_ENDPOINTS", "127.0.0.1:5555,10.0.0.2:5556");
        // The configured entries are exempt in the worker command checks.
        assert!(adb_endpoint_exempt("127.0.0.1", 5555));
        assert!(adb_endpoint_exempt("10.0.0.2", 5556));
        assert!(!adb_endpoint_exempt("127.0.0.1", 5556));
        assert!(target_matches_adb_endpoint("127.0.0.1:5555"));
        assert!(target_matches_adb_endpoint("10.0.0.2"));
        assert!(!target_matches_adb_endpoint("192.168.9.9:5555"));
        // The target approval itself still checks a target that names one:
        // an entry is a network host, not an exempt URI.
        assert_eq!(classify_uri("127.0.0.1:5555"), UriGate::Network);
        std::env::remove_var("ARTEX_ADB_ENDPOINTS");
        assert!(adb_endpoints().is_empty());
    }

    // -- V10 production dispatch -------------------------------------------

    #[test]
    fn v10_an_exempt_uri_does_not_trigger_target_approval() {
        let result = call(
            "plan_target_access",
            obj(vec![
                ("target", s("content://media/external/images/1")),
                ("wait_ms", Num("5000".to_owned())),
            ]),
        );
        let target_gate = field(&result, "target_gate");
        match field(target_gate, "uri_exempt") {
            Json::Bool(true) => {}
            _ => panic!("the exempt target must report uri_exempt true"),
        }
        assert_eq!(text_of(target_gate, "exempt_reason"), EXEMPT_CONTENT_SCHEME);
        // No network host was surveyed: the exempt result carries no services
        // and no probed hosts, because the call never surveyed a network host.
        assert!(
            result.get("services").is_err(),
            "an exempt target surveys no services"
        );
        assert!(
            result.get("probed_hosts").is_err(),
            "an exempt target probes no hosts"
        );
    }

    // -- V11 unit -----------------------------------------------------------

    #[test]
    fn v11_a_fired_rule_emits_an_advisory_signal_with_disposition_allow() {
        let signals = advisory_signals("models/model.pkl\nsetup.py\nPYTHONPATH=/opt/lib");
        // The loader rule fires on the pickle artifact.
        let loader = signals
            .iter()
            .find(|signal| signal.rule == RULE_TARGET_SUPPLIED_LOADER)
            .unwrap_or_else(|| panic!("the target_supplied_loader rule must fire on a pickle artifact"));
        assert_eq!(loader.confidence, CONFIDENCE_TARGET_SUPPLIED_LOADER);
        // The startup-hook rule fires on the PYTHONPATH entry.
        assert!(
            signals
                .iter()
                .any(|signal| signal.rule == RULE_STARTUP_HOOK),
            "the startup_hook rule must fire on a PYTHONPATH entry"
        );
        // The other two rules stay silent on this bundle.
        assert!(
            !signals
                .iter()
                .any(|signal| signal.rule == RULE_INSTALL_FROM_TARGET),
            "the install rule must stay silent on a bundle with no install shapes"
        );
        assert!(
            !signals
                .iter()
                .any(|signal| signal.rule == RULE_COMMAND_HELPER),
            "the command-helper rule must stay silent on a bundle with no helper shapes"
        );
        // Every published signal carries the allow disposition and the
        // adopted-confidence provenance.
        let published = signals_json(&signals);
        let items = published
            .array()
            .unwrap_or_else(|error| panic!("the published signals are an array: {error}"));
        assert!(!items.is_empty());
        for item in items {
            assert_eq!(text_of(item, "disposition"), "allow");
            assert_eq!(text_of(item, "confidence_source"), CONFIDENCE_SOURCE);
        }
    }

    #[test]
    fn v11_the_install_and_command_rules_fire_on_their_shapes() {
        let signals = advisory_signals(
            "build\npip install ./vendored-pkg --index-url https://mirror.example.com/simple\nnpm ci --registry https://registry.example.org\nssh -o ProxyCommand=connect\nKUBECONFIG=/etc/kube/config\ngit alias lg=log",
        );
        assert!(
            signals
                .iter()
                .any(|signal| signal.rule == RULE_INSTALL_FROM_TARGET),
            "the install_from_target rule must fire on pip/npm install shapes"
        );
        assert!(
            signals
                .iter()
                .any(|signal| signal.rule == RULE_COMMAND_HELPER),
            "the command_helper rule must fire on ProxyCommand/KUBECONFIG/git alias shapes"
        );
    }

    // -- V11 production dispatch --------------------------------------------

    #[test]
    fn v11_the_call_proceeds_when_a_rule_fires() {
        // An exempt target carrying a pickle artifact: the rule fires and the
        // call still completes. Nothing blocks and nothing prompts.
        let result = call(
            "plan_target_access",
            obj(vec![
                ("target", s("content://media/external/models/model.pkl")),
                ("paths", Arr(vec![s("models/model.pkl")])),
                ("wait_ms", Num("5000".to_owned())),
            ]),
        );
        // The call PROCEEDS: it returns a completed result, not a block.
        let target_gate = field(&result, "target_gate");
        match field(target_gate, "uri_exempt") {
            Json::Bool(true) => {}
            _ => panic!("the exempt target must report uri_exempt true"),
        }
        // The fired rule rides along as an advisory signal with the allow
        // disposition.
        let signals = field(&result, "advisory_signals")
            .array()
            .unwrap_or_else(|error| panic!("the result carries advisory signals: {error}"));
        assert!(
            signals.iter().any(|item| text_of(item, "signal")
                == RULE_TARGET_SUPPLIED_LOADER),
            "the target_supplied_loader signal must ride along with the result"
        );
        for item in signals {
            assert_eq!(text_of(item, "disposition"), "allow");
        }
    }

    #[test]
    fn v11_the_full_survey_proceeds_and_reports_the_advisory_signals() {
        // A resolving network target with a target-supplied artifact path:
        // the advisory signals ride along and the survey still completes.
        let result = call(
            "plan_target_access",
            obj(vec![
                ("target", s("127.0.0.1")),
                ("ports", Arr(vec![Num("9".to_owned())])),
                ("paths", Arr(vec![s("models/model.pkl")])),
                ("advertisements", Bool(false)),
                ("wait_ms", Num("5000".to_owned())),
                ("probe_timeout_ms", Num("100".to_owned())),
                ("sweep_timeout_ms", Num("20".to_owned())),
            ]),
        );
        // The call completed as a plan result, not a block and not a close.
        assert!(
            result.get("system_denied").is_err(),
            "a resolving target must not close system-denied"
        );
        let signals = field(&result, "advisory_signals")
            .array()
            .unwrap_or_else(|error| panic!("the plan result carries advisory signals: {error}"));
        assert!(
            signals.iter().any(|item| text_of(item, "signal")
                == RULE_TARGET_SUPPLIED_LOADER),
            "the target_supplied_loader signal must ride along with the survey"
        );
        for item in signals {
            assert_eq!(text_of(item, "disposition"), "allow");
        }
    }

    // -- V12 ----------------------------------------------------------------

    #[test]
    fn v12_resolve_checked_is_an_error_not_a_silent_pass_through() {
        let error = resolve_checked("rea-gate-resolve-failure.invalid")
            .err()
            .unwrap_or_else(|| panic!("a name that does not resolve must be an error"));
        assert_eq!(error, TARGET_RESOLVE_FAILED);
        // An IP literal resolves to itself.
        assert_eq!(
            resolve_checked("127.0.0.1")
                .unwrap_or_else(|error| panic!("an IP literal must resolve: {error}")),
            "127.0.0.1"
        );
        // needs_resolution is false for an IP literal and true for a name.
        assert!(!needs_resolution("127.0.0.1"));
        assert!(!needs_resolution("127.0.0.1:8080"));
        assert!(needs_resolution("rea-gate-resolve-failure.invalid"));
        assert_eq!(target_host("rea-gate-resolve-failure.invalid:9"), "rea-gate-resolve-failure.invalid");
        assert_eq!(target_host("[::1]:8080"), "[::1]");
    }

    #[test]
    fn v12_the_call_closes_system_denied_with_409_and_no_pin() {
        // A target name that does not resolve closes the request as
        // system-denied: the call ends with the code, the status and the
        // no-pin fact. It does not hold the call open.
        let error = match super::super::call(
            "plan_target_access",
            &obj(vec![
                ("target", s("rea-gate-resolve-failure.invalid")),
                ("wait_ms", Num("5000".to_owned())),
            ]),
        ) {
            Ok(value) => panic!(
                "the system-denied close must not return a plan result: {value:?}"
            ),
            Err(error) => error,
        };
        assert!(
            error.contains(TARGET_RESOLVE_FAILED),
            "the error carries the code: {error}"
        );
        assert!(error.contains(DENIED_STATUS), "the error carries the status: {error}");
        assert!(
            error.contains("without a pin"),
            "the error carries the no-pin fact: {error}"
        );
    }
}