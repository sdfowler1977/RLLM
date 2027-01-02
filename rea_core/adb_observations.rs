// Public ADB observations. Each tool shells out to the caller-selected adb
// binary, parses the same text the original provider parses, and returns an
// Evidence record. A missing PATH adb falls back to the in-process session.

use std::process::{Command, Stdio};

const UNPARSED_SAMPLE: usize = 10;
const DATA_URI_MAX: usize = 2048;
const EXTRA_VALUE_MAX: usize = 2048;
const EXTRA_MAX: usize = 16;
const SHELL_MS: u64 = 30_000;
const PACKAGE_LIST_MS: u64 = 60_000;
const PACKAGE_LIST_BYTES: usize = 8 * 1024 * 1024;
const GETPROP_BYTES: usize = 2 * 1024 * 1024;
const PM_PATH_MS: u64 = 30_000;
const PM_PATH_BYTES: usize = 64 * 1024;
const PULL_MS: u64 = 600_000;
const PULL_BYTES: usize = 1024 * 1024;
const LOGCAT_MS: u64 = 60_000;
const LOGCAT_BYTES: usize = 4 * 1024 * 1024;
const DUMPSYS_MS: u64 = 60_000;
const DUMPSYS_BYTES: usize = 8 * 1024 * 1024;
const WINDOW_BYTES: usize = 8 * 1024 * 1024;
const LISTING_MS: u64 = 30_000;
const LISTING_BYTES: usize = 4 * 1024 * 1024;
const SETTINGS_MS: u64 = 20_000;
const SETTINGS_BYTES: usize = 1024 * 1024;
const SCREEN_MS: u64 = 60_000;
const SCREEN_BYTES: usize = 32 * 1024 * 1024;
const BUGREPORT_MS: u64 = 600_000;
const BUGREPORT_BYTES: usize = 1024 * 1024;
const VERSION_MS: u64 = 10_000;
const VERSION_BYTES: usize = 64 * 1024;
const STDERR_EXCERPT: usize = 512;

const DIR_C: &str = "cd \"$1\" || exit\nexec find . -mindepth 1 -maxdepth 1 -exec sh -c \"$2\" rea-list-directory {} +";
const DIR_SCRIPT: &str = r#"metadata=$(stat -c '%A|%U|%G|%s|%y' "$@") || exit
printf '%s\n' "$metadata" | {
  while IFS= read -r metadata; do
    [ "$#" -gt 0 ] || exit 1
    path=$1
    shift
    printf '%s\000%s\000' "$metadata" "${path##*/}"
    case "$metadata" in
      l*) readlink -n "$path" || exit 1 ;;
    esac
    printf '\000'
  done
  [ "$#" -eq 0 ]
}"#;

const PROP_WHITELIST: &[&str] = &[
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.version.security_patch",
    "ro.build.id",
    "ro.build.fingerprint",
    "ro.build.characteristics",
    "ro.debuggable",
    "ro.kernel.qemu",
    "ro.product.brand",
    "ro.product.device",
    "ro.product.manufacturer",
    "ro.product.model",
    "ro.product.cpu.abilist",
];

const UNREADABLE: &str = "Analysis returned a result REA could not read. Review the reported details; repeating the unchanged request is not expected to succeed.";
const INPUT_MESSAGE: &str = "Analysis input is invalid. Check the arguments and try again.";
const UNSUPPORTED_ACTION: &str = "Select a target supported by this operation or choose an operation supporting the reported target format.";
const CHANGED_MESSAGE: &str = "The selected artifact changed during acquisition; no stable snapshot was decoded.";
const CHANGED_ACTION: &str = "Wait until the selected file is stable. For an active binary session, reopen the target with open_binary before retrying so REA acquires its current identity; for a CLI command or target-free tool, rerun the operation.";
const MEMORY_ACTION: &str = "Review the reported worker memory limits and available host memory. Retry with sufficient memory or a smaller artifact; REA retains tighter inherited limits.";

struct Host {
    binary: String,
    path_source: String,
    version: Option<String>,
    installed: Option<String>,
    direct: bool,
}

struct Captured {
    stdout: Vec<u8>,
    stderr: String,
    code: i32,
}

struct Limits {
    timeout_ms: u64,
    max_stdout: usize,
    volatile_output: bool,
}

struct ProcCtx<'a> {
    operation: &'a str,
    timeout_ms: u64,
    max_stdout: usize,
    volatile: bool,
    version_probe: bool,
}

struct Unparsed {
    sample: Vec<String>,
    total: usize,
}

impl Unparsed {
    fn new() -> Self { Self { sample: Vec::new(), total: 0 } }
    fn add(&mut self, line: impl Into<String>) {
        self.total += 1;
        if self.sample.len() < UNPARSED_SAMPLE { self.sample.push(line.into()); }
    }
}

struct Issue {
    command: String,
    field: String,
    reason: String,
    raw_line: String,
}

struct Issues {
    sample: Vec<Issue>,
    total: usize,
}

impl Issues {
    fn new() -> Self { Self { sample: Vec::new(), total: 0 } }
    fn add(&mut self, command: &str, field: &str, reason: &str, raw_line: &str) {
        self.total += 1;
        if self.sample.len() < UNPARSED_SAMPLE {
            self.sample.push(Issue { command: command.into(), field: field.into(), reason: reason.into(), raw_line: raw_line.into() });
        }
    }
    fn append(&mut self, other: Issues) {
        self.total += other.total;
        for issue in other.sample {
            if self.sample.len() == UNPARSED_SAMPLE { break; }
            self.sample.push(issue);
        }
    }
}

fn jnull() -> crate::Json { crate::Json::Null }
fn jbool(v: bool) -> crate::Json { bool_json(v) }
fn jint(v: i64) -> crate::Json { crate::Json::Num(v.to_string()) }
fn jopt_str(v: Option<&str>) -> crate::Json { match v { Some(text) => s(text), None => jnull() } }
fn jopt_i(v: Option<i64>) -> crate::Json { match v { Some(n) => jint(n), None => jnull() } }

fn fail(code: &str, category: &str, message: &str, retryable: bool, action: &str) -> Result<crate::Json, String> {
    Err(obj([
        ("error", obj([
            ("code", s(code)),
            ("category", s(category)),
            ("message", s(message)),
            ("retryable", jbool(retryable)),
            ("remediation", obj([("action", s(action))])),
        ])),
    ]).string())
}

fn input_action(operation: &str) -> String {
    format!("Read the declared input schema or CLI usage for {operation}; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.")
}

fn input_recovery(operation: &str) -> crate::Json {
    obj([("kind", s("inspect_input_contract")), ("operation", s(operation))])
}

fn timeout_recovery(operation: &str, timeout_ms: u64) -> crate::Json {
    obj([
        ("kind", s("inspect_timeout_state")),
        ("operation", s(operation)),
        ("timeout_ms", num(timeout_ms)),
    ])
}

fn fail_with(code: &str, category: &str, message: &str, retryable: bool, action: &str, details: Option<crate::Json>, recovery: Option<crate::Json>) -> Result<crate::Json, String> {
    let mut fields = Vec::new();
    fields.push(("category", s(category)));
    fields.push(("code", s(code)));
    if let Some(details) = details { fields.push(("details", details)); }
    fields.push(("message", s(message)));
    if let Some(recovery) = recovery { fields.push(("recovery", recovery)); }
    fields.push(("remediation", obj([("action", s(action))])));
    fields.push(("retryable", jbool(retryable)));
    Err(obj([("error", obj(fields))]).string())
}

fn fail_input(operation: &str) -> Result<crate::Json, String> {
    let action = input_action(operation);
    fail_with("invalid_request", "invalid_input", INPUT_MESSAGE, false, &action, None, Some(input_recovery(operation)))
}

fn fail_unreadable() -> Result<crate::Json, String> {
    fail("unreadable_output", "execution_failure", UNREADABLE, false, UNREADABLE)
}

fn captured_output_json(captured: &Captured) -> crate::Json {
    captured_fields(&captured.stdout, &captured.stderr, Some(captured.code as u32), None, false)
}

fn captured_fields(stdout: &[u8], stderr: &str, exit_code: Option<u32>, signal: Option<&str>, truncated: bool) -> crate::Json {
    obj([
        ("exit_code", match exit_code { Some(code) => jint(i64::from(code)), None => jnull() }),
        ("signal", match signal { Some(name) => s(name), None => jnull() }),
        ("stderr", s(stderr)),
        ("stderr_bytes", num(stderr.len() as u64)),
        ("stdout", s(String::from_utf8_lossy(stdout).into_owned())),
        ("stdout_bytes", num(stdout.len() as u64)),
        ("truncated", jbool(truncated)),
    ])
}

fn fail_detailed(code: &str, category: &str, message: &str, retryable: bool, action: &str, details: crate::Json) -> Result<crate::Json, String> {
    Err(obj([
        ("error", obj([
            ("category", s(category)),
            ("code", s(code)),
            ("details", details),
            ("message", s(message)),
            ("remediation", obj([("action", s(action))])),
            ("retryable", jbool(retryable)),
        ])),
    ]).string())
}

fn fail_unreadable_run(captured: &Captured) -> Result<crate::Json, String> {
    fail_detailed("unreadable_output", "execution_failure", UNREADABLE, false, UNREADABLE, obj([("captured_output", captured_output_json(captured))]))
}

fn fail_unsupported(operation: &str, path: &str, reason: &str) -> Result<crate::Json, String> {
    fail("unsupported_target", "unsupported_target", &format!("Unsupported target for {operation} at {path}: {reason}"), false, UNSUPPORTED_ACTION)
}

fn fail_unsupported_run(operation: &str, path: &str, reason: &str, captured: &Captured) -> Result<crate::Json, String> {
    let message = format!("Unsupported target for {operation} at {path}: {reason}");
    fail_detailed("unsupported_target", "unsupported_target", &message, false, UNSUPPORTED_ACTION, obj([
        ("captured_output", captured_output_json(captured)),
        ("operation", s(operation)),
        ("path", s(path)),
        ("reason", s(reason)),
    ]))
}

fn fail_changed() -> Result<crate::Json, String> {
    fail("artifact_changed", "integrity_mismatch", CHANGED_MESSAGE, true, CHANGED_ACTION)
}

fn fail_deadline(operation: &str, timeout_ms: u64, version_probe: bool, stdout: &[u8], stderr: &str) -> Result<crate::Json, String> {
    let (message, action) = if version_probe {
        (
            format!("adb version probe reached its {timeout_ms} ms deadline (deadlineExpired). This release has no runtime override."),
            format!("This {timeout_ms} ms adb version probe has no runtime override. Allow execution, cleanup and delivery headroom in the outer MCP client deadline. Confirm outstanding work and cleanup before retrying."),
        )
    } else {
        (
            format!("adb {operation} reached its {timeout_ms} ms deadline (deadlineExpired). This release has no runtime override."),
            format!("This {timeout_ms} ms adb deadline has no runtime override. Allow execution, cleanup and delivery headroom in the outer MCP client deadline. Confirm outstanding work and cleanup before retrying."),
        )
    };
    let details = obj([
        ("captured_output", captured_fields(stdout, stderr, None, Some("SIGTERM"), false)),
        ("operation", s(operation)),
        ("timeout_ms", num(timeout_ms)),
    ]);
    fail_with("provider_timeout", "timeout", &message, true, &action, Some(details), Some(timeout_recovery(operation, timeout_ms)))
}

fn fail_budget(operation: &str, limit: usize, volatile: bool, version_probe: bool) -> Result<crate::Json, String> {
    let reason = if version_probe {
        format!("adb version output exceeded the {limit}-byte capture budget")
    } else {
        format!("adb output exceeded the {limit}-byte capture budget")
    };
    let allowance = if version_probe {
        format!("The adb version-output capture allowance of {limit} bytes (this release has no runtime override)")
    } else {
        format!("The adb output capture allowance of {limit} bytes (this release has no runtime override)")
    };
    let kind = if volatile { "live" } else { "capture" };
    let action = if volatile {
        format!("{allowance} is a fixed capture allowance. Worker memory limits, inherited limits, and additional host memory do not raise it. Capturing the same output exceeds the allowance again; live output may change between requests. The allowance is {limit} bytes; this release has no runtime override.")
    } else {
        format!("{allowance} is a fixed capture allowance. Worker memory limits, inherited limits, and additional host memory do not raise it. Repeating the unchanged request fails the same way. The allowance is {limit} bytes; this release has no runtime override.")
    };
    let details = obj([
        ("operation", s(operation)),
        ("reason", s(&reason)),
        ("refusal", obj([
            ("allowance", s(&allowance)),
            ("allowance_kind", s(kind)),
            ("kind", s("fixed_ceiling")),
            ("limit", num(limit as u64)),
            ("operation", s(operation)),
            ("unit", s("bytes")),
        ])),
        ("reported_limits", obj([("max_output_bytes", num(limit as u64))])),
        ("resource", s("memory")),
    ]);
    fail_with("resource_constraint", "resource_constraint", &reason, volatile, &action, Some(details), None)
}

fn fail_config(operation: &str, message: &str, remediation: &str) -> Result<crate::Json, String> {
    let text = format!("{message}. {remediation}");
    let _ = operation;
    fail("capability_unavailable", "unsupported_provider", &text, false, &text)
}

/// The device that answers a row did not answer. The transport text the device
/// client produced is the blocker and is carried verbatim, so a caller can
/// tell "no device answered" from "the answer could not be parsed" - the two
/// are different failures and never share one envelope.
fn fail_device_unreachable(operation: &str, serial: &str, stage: &str, transport: &str) -> Result<crate::Json, String> {
    let message = format!("The device at {serial} did not answer the {operation} request: {transport}");
    let action = format!("Confirm that the device at {serial} is online and that its debug bridge accepts connections, then retry {operation}. The transport reported: {transport}");
    let details = obj([
        ("operation", s(operation)),
        ("serial", s(serial)),
        ("stage", s(stage)),
        ("transport", s(transport)),
    ]);
    fail_with("device_unreachable", "unavailable", &message, true, &action, Some(details), None)
}

/// Every device-contact site routes its failure through this one constructor,
/// so no site can publish a device failure under the output-unreadable
/// envelope and the transport text survives to the caller.
fn device_fault(operation: &str, serial: &str, stage: &str, error: String) -> String {
    fail_device_unreachable(operation, serial, stage, &error).unwrap_err()
}

/// The adb verb the built-in engine was asked to drive, named in the refusal
/// when the engine does not drive that verb.
fn direct_verb(args: &[String]) -> String {
    args.first().map(|verb| verb.as_str()).filter(|verb| !verb.is_empty()).unwrap_or("unknown").to_string()
}

/// The device answered but does not offer the capability the row needs. The
/// device's own text is the blocker.
fn fail_device_capability(operation: &str, serial: &str, capability: &str, detail: &str) -> Result<crate::Json, String> {
    let message = format!("The device at {serial} does not offer the {capability} capability: {detail}");
    let action = format!("Use a device that offers the {capability} capability for {operation}, or select an adb client that provides it. The device reported: {detail}");
    let details = obj([
        ("capability", s(capability)),
        ("operation", s(operation)),
        ("serial", s(serial)),
    ]);
    fail_with("device_capability_unavailable", "unsupported_provider", &message, false, &action, Some(details), None)
}

/// The device offered the capability and the capability failed. The device's
/// own output is the blocker.
fn fail_device_report(operation: &str, serial: &str, exit_code: i32, output: &str) -> Result<crate::Json, String> {
    let message = format!("The device at {serial} could not produce its report: {output}");
    let action = format!("Read the device's own report output above, then retry {operation} once the device's report service can run. The device reported: {output}");
    let details = obj([
        ("device_exit_code", jint(i64::from(exit_code))),
        ("device_output", s(output)),
        ("operation", s(operation)),
        ("serial", s(serial)),
    ]);
    fail_with("device_report_failed", "execution_failure", &message, true, &action, Some(details), None)
}

/// The selected engine cannot drive the requested verb. Named so a caller can
/// tell an engine gap from a device that did not answer.
fn fail_engine_capability(operation: &str, verb: &str) -> Result<crate::Json, String> {
    let message = format!("The built-in device protocol cannot drive the {verb} verb for {operation}.");
    let action = format!("Select an adb client that drives the {verb} verb for {operation}, or use an operation the built-in device protocol drives.");
    let details = obj([
        ("operation", s(operation)),
        ("verb", s(verb)),
    ]);
    fail_with("engine_capability_unavailable", "unsupported_provider", &message, false, &action, Some(details), None)
}

fn err_of<T>(failed: Result<crate::Json, String>) -> Result<T, String> {
    Err(failed.unwrap_err())
}

fn evidence(operation: &str, parameters: crate::Json, result: crate::Json, raw: crate::Json, limitations: Vec<String>, version: Option<&str>) -> crate::Json {
    let provider = obj([
        ("id", s("adb")),
        ("name", s("Android Debug Bridge")),
        ("version", jopt_str(version)),
    ]);
    let identity = obj([("kind", s("unknown")), ("reason", s("not-observed"))]);
    let limits = arr(limitations.iter().cloned().map(|item| s(item)));
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // that reads the record back on one derivation, so the record this
    // producer publishes is a record the canonical verifier accepts.
    crate::evidence_bundle::seal_evidence_record(obj([
        ("evidence_format", num(2)),
        ("subject", obj([("identity", identity), ("name", jnull()), ("local_path", jnull())])),
        ("provider", provider),
        ("analysis_profile", jnull()),
        ("predicate_type", s("rea.analysis")),
        ("operation", s(operation)),
        ("parameters", parameters),
        ("raw_result", raw),
        ("normalized_result", result),
        ("confidence", s("observed")),
        ("authority", s("external-service")),
        ("environment", jnull()),
        ("limitations", limits),
        ("relationship_coverage", jnull()),
        ("locations", arr(Vec::<crate::Json>::new())),
        ("evidence_links", arr(Vec::<crate::Json>::new())),
    ]))
}

fn strings_json(lines: &[String]) -> crate::Json { arr(lines.iter().cloned().map(|item| s(item))) }

fn issues_json(issues: &Issues) -> crate::Json {
    obj([
        ("sample", arr(issues.sample.iter().map(|issue| obj([
            ("command", s(&issue.command)),
            ("field", s(&issue.field)),
            ("reason", s(&issue.reason)),
            ("raw_line", s(&issue.raw_line)),
        ])))),
        ("total", num(issues.total as u64)),
    ])
}

fn listing_limits(base: &[&str], unparsed: &Unparsed) -> Vec<String> {
    let mut out: Vec<String> = base.iter().map(|line| (*line).to_string()).collect();
    if unparsed.total > unparsed.sample.len() {
        out.push(format!("unparsed_lines reports the first {} of {} unrecognized lines", unparsed.sample.len(), unparsed.total));
    }
    out
}

fn coverage_of(partial: bool) -> crate::Json { s(if partial { "partial" } else { "complete" }) }

fn client_json(host: &Host) -> crate::Json {
    obj([
        ("binary_path", s(&host.binary)),
        ("installed_path", jopt_str(host.installed.as_deref())),
        ("path_source", s(&host.path_source)),
        ("version", jopt_str(host.version.as_deref())),
    ])
}

fn only_keys(map: &BTreeMap<String, crate::Json>, allowed: &[&str]) -> bool {
    map.keys().all(|key| allowed.iter().any(|name| name == key))
}

fn arg_str<'a>(map: &'a BTreeMap<String, crate::Json>, key: &str) -> Result<&'a str, ()> {
    match map.get(key) { Some(crate::Json::Str(value)) => Ok(value), _ => Err(()) }
}

fn arg_missing(map: &BTreeMap<String, crate::Json>, key: &str) -> bool { !map.contains_key(key) }

fn serial_ok(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && value.chars().all(|c| c != '\0' && c != '"' && c != '\'' && !c.is_whitespace())
}

fn package_ok(value: &str) -> bool {
    if value.is_empty() || value.len() > 256 { return false; }
    value.split('.').all(|part| {
        let mut chars = part.chars();
        matches!(chars.next(), Some(c) if c.is_ascii_alphabetic()) && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn device_path_ok(value: &str) -> bool { !value.is_empty() && value.starts_with('/') && !value.contains('\0') }

fn key_ok(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn action_ok(value: &str) -> bool {
    if value.is_empty() || value.len() > 256 { return false; }
    let mut chars = value.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic()) && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn component_ok(value: &str) -> bool {
    if value.is_empty() || value.len() > 512 { return false; }
    let Some((pkg, cls)) = value.split_once('/') else { return false; };
    !pkg.is_empty() && !cls.is_empty()
        && pkg.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && cls.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '$'))
        && !value[pkg.len() + 1..].contains('/')
}

fn data_uri_ok(value: &str) -> bool {
    !value.is_empty() && value.len() <= DATA_URI_MAX && value.chars().all(|c| c != '\0' && !c.is_whitespace())
}

fn safe_u64(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) { return None; }
    let value: u64 = text.parse().ok()?;
    if value > SAFE_INTEGER_MAX { None } else { Some(value) }
}

fn js_number(text: &str) -> Option<i64> {
    let (radix, digits) = if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if rest.is_empty() { return None; }
        (16, rest)
    } else {
        (10, text)
    };
    if radix == 10 && digits.bytes().any(|b| !b.is_ascii_digit()) { return None; }
    if radix == 16 && digits.bytes().any(|b| !b.is_ascii_hexdigit()) { return None; }
    let value = i64::from_str_radix(digits, radix).ok()?;
    if value < 0 || value as u64 > SAFE_INTEGER_MAX { None } else { Some(value) }
}

fn excerpt(text: &str, maximum: usize) -> String {
    let mut end = 0usize;
    for (index, _) in text.char_indices().take(maximum) { end = index; }
    if text.chars().count() <= maximum { text.to_string() } else {
        let mut cut = text.to_string();
        if maximum == 0 { cut.clear(); } else {
            let boundary = text.char_indices().nth(maximum).map(|(index, _)| index).unwrap_or(text.len());
            cut.truncate(boundary);
            let _ = end;
        }
        format!("{cut}…")
    }
}

fn is_daemon_started(line: &str) -> bool {
    line == "* daemon started successfully" || line == "* daemon started successfully *"
}

fn is_daemon_starting(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("* daemon not running") else { return false; };
    if let Some(at) = rest.strip_prefix("; starting now at ") { return !at.contains('\n') && !at.contains('\r'); }
    if let Some(port) = rest.strip_prefix(". starting it now on port ") {
        let Some(digits) = port.strip_suffix(" *") else { return false; };
        return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn only_startup_notices(stderr: &str) -> bool {
    let mut started = false;
    let mut offset = 0usize;
    let bytes = stderr.as_bytes();
    if stderr.is_empty() { return false; }
    while offset < stderr.len() {
        let next = stderr[offset..].find('\n').map(|index| offset + index);
        let end = next.unwrap_or(stderr.len());
        let mut line = &stderr[offset..end];
        if line.ends_with('\r') { line = &line[..line.len() - 1]; }
        if is_daemon_started(line) { started = true; }
        else if is_daemon_starting(line) { started = false; }
        else { return false; }
        offset = next.map(|index| index + 1).unwrap_or(stderr.len());
        let _ = bytes;
    }
    started
}

fn recognized_probe_stderr(stderr: &str) -> bool { stderr.is_empty() || only_startup_notices(stderr) }

fn quote_shell_operand(value: &str) -> String {
    let plain = !value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | ':' | '=' | '@' | '+' | ',' | '-'));
    if plain { return value.to_string(); }
    let mut out = String::from("'");
    for ch in value.chars() {
        if ch == '\'' { out.push_str("'\\''"); } else { out.push(ch); }
    }
    out.push('\'');
    out
}

fn adb_argv(serial: &str, args: &[String]) -> Vec<String> {
    let mut out = vec!["-s".to_string(), serial.to_string()];
    if args.first().map(String::as_str) == Some("shell") {
        out.push("shell".into());
        for arg in &args[1..] { out.push(quote_shell_operand(arg)); }
    } else {
        out.extend(args.iter().cloned());
    }
    out
}

fn shell_line(args: &[String]) -> String {
    args.iter().skip(1).map(|arg| quote_shell_operand(arg)).collect::<Vec<_>>().join(" ")
}

fn env_var(name: &str) -> Option<String> {
    std::env::vars().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value)
}

fn qualified_windows_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/') { return true; }
    if path.starts_with("\\\\?\\") || path.starts_with("\\\\.\\") { return true; }
    if let Some(rest) = path.strip_prefix("\\\\") {
        let mut parts = rest.split(['\\', '/']).filter(|part| !part.is_empty());
        return parts.next().is_some() && parts.next().is_some();
    }
    false
}

fn win_resolve(input: &str) -> String {
    let cwd = std::env::current_dir().map(|path| path.display().to_string()).unwrap_or_else(|_| "C:\\".into());
    win_resolve_from(&cwd, input)
}

fn win_resolve_from(cwd: &str, input: &str) -> String {
    let mixed = input.replace('/', "\\");
    if qualified_windows_path(&mixed) || mixed.starts_with('\\') { normalize_windows(&mixed) } else { normalize_windows(&join_windows(cwd, &mixed)) }
}

fn join_windows(parent: &str, child: &str) -> String {
    if child.is_empty() { return parent.to_string(); }
    if qualified_windows_path(child) || child.starts_with('\\') { return child.to_string(); }
    let parent = parent.trim_end_matches('\\');
    format!("{parent}\\{child}")
}

fn normalize_windows(path: &str) -> String {
    let path = path.replace('/', "\\");
    let (prefix, rest) = if let Some(rest) = path.strip_prefix("\\\\?\\") {
        ("\\\\?\\", rest)
    } else if let Some(rest) = path.strip_prefix("\\\\.\\") {
        ("\\\\.\\", rest)
    } else if path.starts_with("\\\\") {
        ("\\\\", path.trim_start_matches('\\'))
    } else {
        ("", path.as_str())
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in rest.split('\\') {
        if part.is_empty() || part == "." { continue; }
        if part == ".." { parts.pop(); continue; }
        parts.push(part);
    }
    if prefix == "\\\\" {
        if parts.len() < 2 { return format!("\\\\{}", parts.join("\\")); }
        return format!("\\\\{}", parts.join("\\"));
    }
    if prefix.is_empty() {
        if let Some(drive) = parts.first().filter(|part| part.len() >= 2 && part.as_bytes()[1] == b':') {
            let mut out = (*drive).to_string();
            if parts.len() == 1 { out.push('\\'); return out; }
            return format!("{}\\{}", drive, parts[1..].join("\\"));
        }
    }
    if prefix.is_empty() { parts.join("\\") } else { format!("{prefix}{}", parts.join("\\")) }
}

fn win_basename(path: &str) -> String {
    let normalized = path.replace('/', "\\");
    let trimmed = normalized.trim_end_matches('\\');
    trimmed.rsplit('\\').next().unwrap_or(trimmed).to_string()
}

/// Host paths follow the running platform's own rules. Windows keeps the
/// Windows normalizer above; every other platform resolves the caller's path
/// with the platform's own path semantics, so a POSIX absolute path names the
/// file it names instead of a relative backslash name.
fn host_resolve(input: &str) -> String {
    if cfg!(windows) { win_resolve(input) } else { platform_resolve(input) }
}

/// Joins a host directory and a host child name with the running platform's
/// own separator.
fn host_join(parent: &str, child: &str) -> String {
    if cfg!(windows) { join_windows(parent, child) } else { platform_join(parent, child) }
}

/// The last component of a host path under the running platform's own rules.
fn host_basename(path: &str) -> String {
    if cfg!(windows) { win_basename(path) } else { platform_basename(path) }
}

fn platform_resolve(input: &str) -> String {
    let path = Path::new(input);
    if path.is_absolute() { return path.to_string_lossy().into_owned(); }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    if input.is_empty() { return cwd.to_string_lossy().into_owned(); }
    cwd.join(path).to_string_lossy().into_owned()
}

fn platform_join(parent: &str, child: &str) -> String {
    if child.is_empty() { return parent.to_string(); }
    Path::new(parent).join(child).to_string_lossy().into_owned()
}

fn platform_basename(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { return path.to_string(); }
    trimmed.rsplit('/').next().unwrap_or(trimmed).to_string()
}

fn windows_path_entries(value: &str) -> Vec<String> {
    let mut entries = Vec::new();
    let mut start = 0usize;
    let mut quoted = false;
    let chars: Vec<char> = value.chars().collect();
    for (index, ch) in chars.iter().enumerate() {
        if *ch == '"' && (quoted || index == start) { quoted = !quoted; }
        else if *ch == ';' && !quoted {
            entries.push(chars[start..index].iter().collect::<String>());
            start = index + 1;
        }
    }
    entries.push(chars[start..].iter().collect::<String>());
    entries.into_iter().filter_map(|entry| {
        if entry.is_empty() { return None; }
        if entry.starts_with('"') && entry.ends_with('"') && entry.len() >= 2 {
            return if entry.len() == 2 { None } else { Some(entry[1..entry.len() - 1].to_string()) };
        }
        if entry.contains('"') { None } else { Some(entry) }
    }).collect()
}

fn find_windows_adb() -> Option<String> {
    let path = env_var("PATH").unwrap_or_default();
    let pathext = env_var("PATHEXT").unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".into());
    let extensions: Vec<String> = pathext.split(';').filter(|ext| !ext.is_empty()).map(|ext| ext.to_string()).collect();
    if extensions.iter().any(|ext| !ext.starts_with('.') || ext.contains('\\') || ext.contains('/') || ext.contains(':') || ext.contains('\0')) {
        return None;
    }
    let names: Vec<String> = extensions.into_iter().filter(|ext| {
        let lower = ext.to_ascii_lowercase();
        lower == ".com" || lower == ".exe"
    }).map(|ext| format!("adb{ext}")).collect();
    let cwd = std::env::current_dir().map(|path| path.display().to_string()).unwrap_or_else(|_| "C:\\".into());
    for directory in windows_path_entries(&path) {
        let relative = !qualified_windows_path(&directory);
        for name in &names {
            let candidate = if relative {
                win_resolve_from(&cwd, &join_windows(&win_resolve_from(&cwd, &directory), name))
            } else {
                win_resolve_from(&directory, name)
            };
            if Path::new(&candidate).is_file() { return Some(candidate); }
        }
    }
    None
}

fn parse_version(stdout: &str) -> (Option<String>, Option<String>, bool) {
    let mut version = None;
    let mut installed = None;
    let mut protocol = false;
    for raw in stdout.split('\n') {
        let line = raw.trim_end_matches('\r');
        if version.is_none() {
            if let Some(rest) = line.trim_end().strip_prefix("Version") {
                let rest = rest.trim_start();
                if rest.split_whitespace().count() == 1 || !rest.contains(' ') {
                    let token = rest.trim();
                    if version_token(token) { version = Some(token.to_string()); }
                }
            }
        }
        if line.starts_with("Installed as ") {
            let path = line["Installed as ".len()..].trim_end_matches('\r');
            if !path.is_empty() { installed = Some(path.to_string()); }
        }
        let trimmed = line.trim_end();
        if let Some(rest) = trimmed.strip_prefix("Android Debug Bridge version") {
            let rest = rest.trim();
            if !rest.is_empty() && rest.split('.').count() == 3 && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.') && !rest.starts_with('.') && !rest.ends_with('.') {
                protocol = true;
            }
        }
    }
    (version, installed, protocol)
}

fn version_token(token: &str) -> bool {
    let mut parts = token.split('.');
    let Some(major) = parts.next() else { return false; };
    let Some(minor) = parts.next() else { return false; };
    let Some(rest) = parts.next() else { return false; };
    if parts.next().is_some() { return false; }
    if major.is_empty() || minor.is_empty() || !major.bytes().all(|b| b.is_ascii_digit()) || !minor.bytes().all(|b| b.is_ascii_digit()) { return false; }
    let patch_end = rest.find(|c: char| c == '-' || c == '+').unwrap_or(rest.len());
    let patch = &rest[..patch_end];
    if patch.is_empty() || !patch.bytes().all(|b| b.is_ascii_digit()) { return false; }
    rest[patch_end..].chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '.'))
}

fn load_host(operation: &str) -> Result<Host, String> {
    let configured = env_var("REA_ADB_PATH").unwrap_or_default();
    let configured = configured.trim();
    let (binary, path_source, direct) = if configured.is_empty() {
        match find_windows_adb() {
            Some(path) => (path, "path".to_string(), false),
            None => ("adb".to_string(), "path".to_string(), true),
        }
    } else if !qualified_windows_path(configured) {
        return err_of(fail_config(operation, "REA_ADB_PATH must be an absolute path to the adb binary", "Set REA_ADB_PATH to an absolute adb executable path, or unset it to use adb from PATH."));
    } else {
        (configured.to_string(), "environment".to_string(), false)
    };
    if direct {
        return Ok(Host { binary, path_source, version: None, installed: None, direct: true });
    }
    let captured = match run_process(&binary, &["version".into()], ProcCtx { operation: "inspect_adb_client", timeout_ms: VERSION_MS, max_stdout: VERSION_BYTES, volatile: false, version_probe: true }) {
        Ok(captured) => captured,
        Err(error) => return Err(error),
    };
    if captured.code != 0 {
        return err_of(fail_config(operation, &format!("The selected adb binary did not report a usable version: {binary}"), "Set REA_ADB_PATH to an Android SDK Platform-Tools adb binary whose `adb version` reports its version, or put one on PATH."));
    }
    let stdout = String::from_utf8_lossy(&captured.stdout);
    let (version, installed, protocol) = parse_version(&stdout);
    if version.is_none() && !protocol {
        return err_of(fail_config(operation, "The selected adb binary exited successfully but did not report a recognizable protocol or build version", "Set REA_ADB_PATH to an Android SDK Platform-Tools adb binary whose `adb version` reports its version, or put one on PATH."));
    }
    Ok(Host { binary, path_source, version, installed, direct: false })
}

fn run_process(program: &str, args: &[String], ctx: ProcCtx) -> Result<Captured, String> {
    let mut child = match Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(child) => child,
        Err(error) => {
            return err_of(fail_config("inspect_adb_client", &format!("The selected adb binary could not be started ({}): {program}", error), "Set REA_ADB_PATH to an absolute path to an existing adb binary."));
        }
    };
    let mut stdout = child.stdout.take().ok_or_else(|| fail_unreadable().unwrap_err())?;
    let mut stderr = child.stderr.take().ok_or_else(|| fail_unreadable().unwrap_err())?;
    let out_buf = Arc::new(Mutex::new(Vec::new()));
    let err_buf = Arc::new(Mutex::new(Vec::new()));
    let hit = Arc::new(AtomicBool::new(false));
    let out_copy = Arc::clone(&out_buf);
    let hit_copy = Arc::clone(&hit);
    let max_stdout = ctx.max_stdout;
    let out_thread = thread::spawn(move || read_stdout_capped(&mut stdout, max_stdout, &out_copy, &hit_copy));
    let err_copy = Arc::clone(&err_buf);
    let err_thread = thread::spawn(move || {
        let mut tmp = [0u8; 8192];
        let mut stored = Vec::new();
        loop {
            let n = stderr.read(&mut tmp).unwrap_or(0);
            if n == 0 { break; }
            if stored.len() < max_stdout.max(SETTINGS_BYTES) {
                let room = max_stdout.max(SETTINGS_BYTES) - stored.len();
                stored.extend_from_slice(&tmp[..n.min(room)]);
            }
        }
        *err_copy.lock().unwrap_or_else(|poison| poison.into_inner()) = stored;
    });
    let started = Instant::now();
    let timeout = Duration::from_millis(ctx.timeout_ms);
    let mut timed_out = false;
    let code = loop {
        if hit.load(Ordering::Relaxed) {
            let _ = child.kill();
            break child.wait().ok().and_then(|status| status.code()).unwrap_or(1);
        }
        if started.elapsed() > timeout {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break 1;
        }
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(1),
            Ok(None) => thread::sleep(Duration::from_millis(15)),
            Err(_) => {
                let _ = child.kill();
                break 1;
            }
        }
    };
    let _ = out_thread.join();
    let _ = err_thread.join();
    let stdout = out_buf.lock().unwrap_or_else(|poison| poison.into_inner()).clone();
    let stderr_bytes = err_buf.lock().unwrap_or_else(|poison| poison.into_inner()).clone();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    if timed_out { return err_of(fail_deadline(ctx.operation, ctx.timeout_ms, ctx.version_probe, &stdout, &stderr)); }
    if hit.load(Ordering::Relaxed) { return err_of(fail_budget(ctx.operation, max_stdout, ctx.volatile, ctx.version_probe)); }
    Ok(Captured { stdout, stderr, code })
}

fn read_stdout_capped(reader: &mut impl Read, limit: usize, buf: &Arc<Mutex<Vec<u8>>>, hit: &Arc<AtomicBool>) {
    let mut tmp = [0u8; 8192];
    loop {
        let n = reader.read(&mut tmp).unwrap_or(0);
        if n == 0 { break; }
        let mut guard = buf.lock().unwrap_or_else(|poison| poison.into_inner());
        let room = limit.saturating_sub(guard.len());
        if room == 0 { hit.store(true, Ordering::Relaxed); break; }
        if n > room {
            guard.extend_from_slice(&tmp[..room]);
            hit.store(true, Ordering::Relaxed);
            break;
        }
        guard.extend_from_slice(&tmp[..n]);
    }
}

fn classify_exit(operation: &str, serial: &str, path: Option<&str>, captured: &Captured) -> Result<(), String> {
    if captured.code == 0 { return Ok(()); }
    let stderr = captured.stderr.trim();
    let mut diagnostic_start = 0usize;
    while diagnostic_start < stderr.len() {
        let next = stderr[diagnostic_start..].find('\n').map(|index| diagnostic_start + index);
        let end = next.unwrap_or(stderr.len());
        let mut line = &stderr[diagnostic_start..end];
        if line.ends_with('\r') { line = &line[..line.len() - 1]; }
        let line = line.trim_end();
        if !is_daemon_started(line) && !is_daemon_starting(line) { break; }
        diagnostic_start = next.map(|index| index + 1).unwrap_or(stderr.len());
    }
    let mut diagnostic = stderr[diagnostic_start..].trim_start();
    for prefix in ["adb: ", "error: ", "failed to get feature set: ", "connect failed: "] {
        if let Some(rest) = diagnostic.strip_prefix(prefix) { diagnostic = rest; }
    }
    let lower = diagnostic.to_ascii_lowercase();
    let device_state = lower.starts_with("unauthorized")
        || lower.starts_with("still authorizing")
        || lower.starts_with("more than one device")
        || (lower.starts_with("device") && (lower.contains("unauthorized") || lower.contains("offline") || lower.contains("not found") || lower.contains("still authorizing")));
    if device_state { return err_of(fail_unsupported_run(operation, serial, &excerpt(stderr, STDERR_EXCERPT), captured)); }
    if lower.contains("no such file or directory") || lower.contains("permission denied") {
        return err_of(fail_unsupported_run(operation, path.unwrap_or(serial), &excerpt(stderr, STDERR_EXCERPT), captured));
    }
    if operation == "install_adb_package" || operation == "uninstall_adb_package" {
        let combined = format!("{}\n{}", String::from_utf8_lossy(&captured.stdout), captured.stderr);
        if let Some(reason) = failure_reason(&combined) { return err_of(fail_unsupported_run(operation, serial, reason, captured)); }
    }
    let _ = excerpt(stderr, STDERR_EXCERPT);
    err_of(fail_unreadable_run(captured))
}

fn run_adb(host: &Host, operation: &str, serial: &str, args: &[String], limits: Limits, path: Option<&str>) -> Result<Captured, String> {
    if host.direct { return run_direct(host, operation, serial, args, limits, path); }
    let argv = adb_argv(serial, args);
    let captured = run_process(&host.binary, &argv, ProcCtx { operation, timeout_ms: limits.timeout_ms, max_stdout: limits.max_stdout, volatile: limits.volatile_output, version_probe: false })?;
    classify_exit(operation, serial, path, &captured)?;
    Ok(captured)
}

fn run_direct(_host: &Host, operation: &str, serial: &str, args: &[String], limits: Limits, path: Option<&str>) -> Result<Captured, String> {
    let captured = run_direct_raw(_host, operation, serial, args, limits)?;
    classify_exit(operation, serial, path, &captured)?;
    Ok(captured)
}

fn run_direct_raw(_host: &Host, operation: &str, serial: &str, args: &[String], limits: Limits) -> Result<Captured, String> {
    if args.first().map(String::as_str) != Some("shell") && args.first().map(String::as_str) != Some("exec-out") {
        return err_of(fail_engine_capability(operation, &direct_verb(args)));
    }
    let mut session = open_session(serial).map_err(|error| device_fault(operation, serial, "connect", error))?;
    session.pipe.arm_io(Duration::from_millis(limits.timeout_ms));
    if args.first().map(String::as_str) == Some("exec-out") {
        let command = args.iter().skip(1).cloned().collect::<Vec<_>>().join(" ");
        let bytes = session.exec_bytes(&command).map_err(|error| device_fault(operation, serial, "exec", error))?;
        if bytes.len() > limits.max_stdout { return err_of(fail_budget(operation, limits.max_stdout, limits.volatile_output, false)); }
        return Ok(Captured { stdout: bytes, stderr: String::new(), code: 0 });
    }
    let command = shell_line(args);
    session.pipe.begin_service(&format!("shell,v2,raw:{command}")).map_err(|error| device_fault(operation, serial, "shell_service", error))?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code;
    loop {
        if session.pipe.check_deadline().is_err() {
            let stderr_text = String::from_utf8_lossy(&stderr);
            return err_of(fail_deadline(operation, limits.timeout_ms, false, &stdout, &stderr_text));
        }
        let packet = read_shell(&mut session.pipe).map_err(|error| device_fault(operation, serial, "shell_read", error))?;
        match packet.id {
            1 => {
                if stdout.len().saturating_add(packet.data.len()) > limits.max_stdout { return err_of(fail_budget(operation, limits.max_stdout, limits.volatile_output, false)); }
                stdout.extend_from_slice(&packet.data);
            }
            2 => stderr.extend_from_slice(&packet.data),
            3 => { code = u32::from(packet.data.first().copied().unwrap_or(1)); break; }
            _ => {}
        }
    }
    session.pipe.consume_close();
    Ok(Captured { stdout, stderr: String::from_utf8_lossy(&stderr).into_owned(), code: code as i32 })
}

fn text_stdout(captured: &Captured) -> (String, usize) {
    (String::from_utf8_lossy(&captured.stdout).into_owned(), captured.stdout.len())
}

fn shell_text(host: &Host, operation: &str, serial: &str, args: &[String], limits: Limits) -> Result<(String, String, usize), String> {
    let captured = run_adb(host, operation, serial, args, limits, None)?;
    let (stdout, bytes) = text_stdout(&captured);
    Ok((stdout, captured.stderr, bytes))
}

fn require_serial<'a>(operation: &str, map: &'a BTreeMap<String, crate::Json>, allowed: &[&str]) -> Result<&'a str, String> {
    if !only_keys(map, allowed) { return err_of(fail_input(operation)); }
    let serial = arg_str(map, "serial").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    if !serial_ok(serial) { return err_of(fail_input(operation)); }
    Ok(serial)
}

fn prepare_dir(operation: &str, directory: &str) -> Result<String, String> {
    let root = host_resolve(directory);
    if let Ok(meta) = fs::symlink_metadata(&root) {
        if !meta.is_dir() { return err_of(fail_input(operation)); }
    }
    fs::create_dir_all(&root).map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    if !Path::new(&root).is_dir() { return err_of(fail_input(operation)); }
    Ok(root)
}

fn hash_path(path: &Path) -> Result<(u64, String), String> {
    let mut file = fs::File::open(path).map_err(|_| fail_unreadable().unwrap_err())?;
    let mut hasher = Digester::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|_| fail_unreadable().unwrap_err())?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex(&hasher.finish())))
}

fn snapshot_input(operation: &str, source: &str) -> Result<(PathBuf, u64, String, PathBuf), String> {
    let absolute = host_resolve(source);
    let meta = fs::metadata(&absolute).map_err(|_| fail_input(operation).unwrap_err())?;
    if !meta.is_file() { return err_of(fail_input(operation)); }
    let root = crate::root_hygiene::runtime_scratch_root().join(format!("rea-adb-input-{}", std::process::id()));
    let _ = fs::create_dir_all(&root);
    let unique = root.join(format!("{}-{}", Instant::now().elapsed().as_nanos(), host_basename(source)));
    fs::create_dir_all(&unique).map_err(|_| fail_unreadable().unwrap_err())?;
    let dest = unique.join(host_basename(source));
    let mut input = fs::File::open(&absolute).map_err(|_| fail_input(operation).unwrap_err())?;
    let mut output = fs::File::create(&dest).map_err(|_| fail_unreadable().unwrap_err())?;
    let mut hasher = Digester::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = input.read(&mut buf).map_err(|_| fail_changed().unwrap_err())?;
        if n == 0 { break; }
        output.write_all(&buf[..n]).map_err(|_| fail_unreadable().unwrap_err())?;
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    output.sync_all().ok();
    Ok((dest, total, hex(&hasher.finish()), unique))
}

fn host_file_name(device_path: &str) -> Result<String, &'static str> {
    if device_path.is_empty() || device_path.ends_with('/') { return Err("empty_file_name"); }
    if device_path.contains('\0') { return Err("unsupported_character"); }
    if !device_path.starts_with('/') { return Err("not_absolute_path"); }
    let file_name = device_path.rsplit('/').next().unwrap_or("");
    if file_name == "." || file_name == ".." { return Err("dot_segment"); }
    if file_name.chars().any(|c| matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || (c as u32) < 0x20) { return Err("unsupported_character"); }
    let stem = file_name.split('.').next().unwrap_or(file_name).to_ascii_lowercase();
    if reserved_windows_stem(&stem) { return Err("reserved_name"); }
    if file_name.ends_with('.') || file_name.ends_with(' ') { return Err("trailing_dot_or_space"); }
    Ok(file_name.to_string())
}

fn reserved_windows_stem(stem: &str) -> bool {
    if matches!(stem, "con" | "prn" | "aux" | "nul") { return true; }
    let mut chars = stem.chars();
    let prefix = [chars.next(), chars.next(), chars.next()];
    let last = chars.next();
    if chars.next().is_some() { return false; }
    let device = matches!(prefix, [Some('c'), Some('o'), Some('m')] | [Some('l'), Some('p'), Some('t')]);
    device && matches!(last, Some('1'..='9') | Some('\u{00B9}') | Some('\u{00B2}') | Some('\u{00B3}'))
}

fn fs_error_code(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(2) | Some(3) => "ENOENT".into(),
        Some(5) => "EACCES".into(),
        Some(267) => "ENOTDIR".into(),
        _ => match error.kind() {
            std::io::ErrorKind::NotFound => "ENOENT".into(),
            std::io::ErrorKind::PermissionDenied => "EACCES".into(),
            _ => "UNKNOWN".into(),
        },
    }
}

fn file_input_error(operation: &str, field: &str, selected: &str, message: &str, code: Option<String>) -> Result<crate::Json, String> {
    let mut observed = vec![("path", s(selected))];
    if let Some(code) = code { observed.push(("code", s(code))); }
    let action = input_action(operation);
    let details = obj([
        ("issues", arr([obj([
            ("message", s(message)),
            ("observed", obj(observed)),
            ("path", arr([s(field)])),
            ("reason", s("invalid_value")),
        ])])),
        ("operation", s(operation)),
    ]);
    fail_with("invalid_request", "invalid_input", INPUT_MESSAGE, false, &action, Some(details), Some(input_recovery(operation)))
}

fn admit_input_file(operation: &str, field: &str, selected: &str) -> Result<String, String> {
    let absolute = host_resolve(selected);
    match fs::metadata(&absolute) {
        Ok(meta) if meta.is_file() => Ok(absolute),
        Ok(_) => err_of(file_input_error(operation, field, selected, "The selected path is not a regular file.", None)),
        Err(error) => {
            let code = fs_error_code(&error);
            let message = if code == "ENOENT" || code == "ENOTDIR" {
                "The selected file does not exist or a parent is not a directory."
            } else {
                "The selected file could not be inspected."
            };
            err_of(file_input_error(operation, field, selected, message, Some(code)))
        }
    }
}

fn lines_of(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    if rest.is_empty() { return out; }
    while let Some(index) = rest.find('\n') {
        let mut line = &rest[..index];
        if line.ends_with('\r') { line = &line[..line.len() - 1]; }
        out.push(line);
        rest = &rest[index + 1..];
    }
    if !rest.is_empty() {
        let line = rest.trim_end_matches('\r');
        out.push(line);
    }
    out
}

fn split_keep(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    if text.is_empty() { return out; }
    loop {
        if let Some(index) = rest.find('\n') {
            let mut line = &rest[..index];
            if line.ends_with('\r') { line = &line[..line.len() - 1]; }
            out.push(line.to_string());
            rest = &rest[index + 1..];
            if rest.is_empty() { out.push(String::new()); break; }
        } else {
            out.push(rest.trim_end_matches('\r').to_string());
            break;
        }
    }
    out
}

fn parse_packages(stdout: &str) -> (Vec<crate::Json>, Unparsed) {
    let mut packages = Vec::new();
    let mut unparsed = Unparsed::new();
    for raw in lines_of(stdout) {
        let line = raw.trim();
        if line.is_empty() { continue; }
        let Some(body) = line.strip_prefix("package:") else { unparsed.add(raw); continue; };
        let Some(eq) = body.rfind('=') else { unparsed.add(raw); continue; };
        let path = &body[..eq];
        let name = &body[eq + 1..];
        if path.is_empty() || name.is_empty() || name.chars().any(|c| c.is_whitespace() || c == '=') { unparsed.add(raw); continue; }
        packages.push(obj([("base_apk_device_path", s(path)), ("package_name", s(name))]));
    }
    (packages, unparsed)
}

fn parse_getprop(stdout: &str) -> (Vec<crate::Json>, Option<bool>) {
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    for raw in lines_of(stdout) {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix('[') else { continue; };
        let Some(end) = rest.find("]:") else { continue; };
        let name = &rest[..end];
        let after = rest[end + 2..].trim_start();
        let Some(value_body) = after.strip_prefix('[') else { continue; };
        let Some(value) = value_body.strip_suffix(']') else { continue; };
        if name.contains(']') { continue; }
        values.insert(name.to_string(), value.to_string());
    }
    let properties = PROP_WHITELIST.iter().filter_map(|name| values.get(*name).map(|value| obj([("name", s(*name)), ("value", s(value))]))).collect();
    let emulator = match values.get("ro.kernel.qemu").map(String::as_str) {
        None => None,
        Some("1") => Some(true),
        Some(_) => Some(false),
    };
    (properties, emulator)
}

fn parse_features(stdout: &str) -> (Vec<crate::Json>, Unparsed) {
    let mut features = Vec::new();
    let mut unparsed = Unparsed::new();
    for raw in lines_of(stdout) {
        let line = raw.trim();
        if line.is_empty() { continue; }
        let Some(body) = line.strip_prefix("feature:") else { unparsed.add(raw); continue; };
        if body.is_empty() || body.chars().any(|c| c.is_whitespace()) { unparsed.add(raw); continue; }
        let (name, version_text) = match body.split_once('=') {
            Some((name, version)) => (name, Some(version)),
            None => (body, None),
        };
        if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c == '=') { unparsed.add(raw); continue; }
        let version = match version_text {
            None => None,
            Some(text) => {
                let hex = text.starts_with("0x") && text.len() > 2 && text[2..].bytes().all(|b| b.is_ascii_hexdigit());
                let dec = text.bytes().all(|b| b.is_ascii_digit()) && !text.is_empty();
                if !hex && !dec { unparsed.add(raw); continue; }
                match js_number(text) {
                    Some(value) => Some(value),
                    None => { unparsed.add(raw); features.push(obj([("name", s(name)), ("version", jnull())])); continue; }
                }
            }
        };
        features.push(obj([("name", s(name)), ("version", jopt_i(version))]));
    }
    (features, unparsed)
}

fn parse_services(stdout: &str) -> (Vec<crate::Json>, Unparsed) {
    let mut services = Vec::new();
    let mut unparsed = Unparsed::new();
    for raw in lines_of(stdout) {
        let line = raw.trim_end();
        if line.trim().is_empty() { continue; }
        let trimmed = line.trim();
        if trimmed.starts_with("Found ") && trimmed.ends_with(" services:") {
            let middle = &trimmed["Found ".len()..trimmed.len() - " services:".len()];
            if !middle.is_empty() && middle.bytes().all(|b| b.is_ascii_digit()) { continue; }
        }
        let body = line.trim_start();
        let body = match body.find(' ') {
            Some(index) if body[..index].bytes().all(|b| b.is_ascii_digit()) && !body[..index].is_empty() => body[index..].trim_start(),
            _ => body,
        };
        let Some(colon) = body.find(':') else { if !trimmed.is_empty() { unparsed.add(trimmed); } continue; };
        let name = &body[..colon];
        let after = body[colon + 1..].trim_start();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '$' | '/' | '-')) || !after.starts_with('[') || !after.ends_with(']') || after[1..after.len() - 1].contains(']') {
            if !trimmed.is_empty() { unparsed.add(trimmed); }
            continue;
        }
        let interface = &after[1..after.len() - 1];
        services.push(obj([("interface", if interface.is_empty() { jnull() } else { s(interface) }), ("name", s(name))]));
    }
    (services, unparsed)
}

fn parse_processes(stdout: &str) -> (Option<String>, Vec<crate::Json>, Unparsed) {
    let mut processes = Vec::new();
    let mut unparsed = Unparsed::new();
    let mut columns = None;
    for raw in lines_of(stdout) {
        if raw.trim().is_empty() { continue; }
        if raw.starts_with("USER") && raw.split_whitespace().nth(1) == Some("PID") && raw.split_whitespace().nth(2).is_some_and(|word| word.starts_with("PPID") || word == "PPID") {
            columns = Some(raw.trim().to_string());
            continue;
        }
        let mut tokens = Vec::new();
        let mut rest = raw;
        for _ in 0..8 {
            rest = rest.trim_start();
            if rest.is_empty() { break; }
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            tokens.push(&rest[..end]);
            rest = &rest[end..];
        }
        if tokens.len() < 8 || !rest.starts_with(' ') || rest.trim().is_empty() {
            unparsed.add(raw);
            continue;
        }
        let name = &rest[1..];
        if name.is_empty() { unparsed.add(raw); continue; }
        let pid = js_number(tokens[1]);
        let ppid = js_number(tokens[2]);
        let rss = js_number(tokens[4]);
        if pid.is_none() || ppid.is_none() || rss.is_none() { unparsed.add(raw); }
        let Some(pid) = pid else { continue; };
        processes.push(obj([
            ("name", s(name)),
            ("pid", jint(pid)),
            ("ppid", jopt_i(ppid)),
            ("rss", jopt_i(rss)),
            ("state", s(tokens[7])),
            ("user", s(tokens[0])),
        ]));
    }
    (columns, processes, unparsed)
}

fn size_value(text: &str) -> Option<(u64, u64)> {
    let trimmed = text.strip_prefix(|c: char| c.is_whitespace())?;
    let (width, height) = trimmed.split_once('x')?;
    if text != format!(" {trimmed}") && !text.starts_with(char::is_whitespace) { return None; }
    if !text.chars().next().is_some_and(|c| c.is_whitespace()) { return None; }
    let width = safe_u64(width)?;
    let height = safe_u64(height)?;
    if width == 0 || height == 0 { return None; }
    Some((width, height))
}

fn parse_wm_size(stdout: &str) -> (Option<(u64, u64)>, Option<(u64, u64)>, bool, Issues) {
    let mut physical = None;
    let mut over = None;
    let mut declared = false;
    let mut issues = Issues::new();
    for raw in lines_of(stdout) {
        let trimmed = raw.trim();
        let (kind, rest) = if let Some(rest) = trimmed.strip_prefix("Physical size:") { ("physical_size", rest) }
            else if let Some(rest) = trimmed.strip_prefix("Override size:") { ("override_size", rest) }
            else { continue; };
        if kind == "physical_size" { declared = true; }
        let parsed = if rest.starts_with(char::is_whitespace) { size_pair(rest) } else { Err("invalid_format") };
        let value = match parsed {
            Ok(pair) => Some(pair),
            Err(reason) => { issues.add("wm size", kind, reason, raw); None }
        };
        if kind == "physical_size" { physical = value; } else { over = value; }
    }
    (physical, over, declared, issues)
}

fn size_pair(text: &str) -> Result<(u64, u64), &'static str> {
    if let Some(pair) = size_value(text) { return Ok(pair); }
    if !text.starts_with(char::is_whitespace) { return Err("invalid_format"); }
    let body = text.trim_start();
    if text.len() == body.len() { return Err("invalid_format"); }
    let Some((width, height)) = body.split_once('x') else { return Err("invalid_format"); };
    if width.is_empty() || height.is_empty() || width.bytes().any(|b| !b.is_ascii_digit()) || height.bytes().any(|b| !b.is_ascii_digit()) { return Err("invalid_format"); }
    let width_n = width.parse::<u64>().ok();
    let height_n = height.parse::<u64>().ok();
    if width_n.is_none() || height_n.is_none() || width_n.unwrap() > SAFE_INTEGER_MAX || height_n.unwrap() > SAFE_INTEGER_MAX { return Err("unsafe_integer"); }
    if width_n.unwrap() == 0 || height_n.unwrap() == 0 { return Err("nonpositive"); }
    Ok((width_n.unwrap(), height_n.unwrap()))
}

fn density_number(text: &str, labeled: bool) -> Result<u64, &'static str> {
    let body = if labeled {
        if !text.starts_with(char::is_whitespace) { return Err("invalid_format"); }
        let trimmed = text.trim_start();
        if trimmed.len() == text.len() { return Err("invalid_format"); }
        trimmed
    } else { text };
    if body.is_empty() || body.bytes().any(|b| !b.is_ascii_digit()) { return Err("invalid_format"); }
    let value = body.parse::<u64>().ok();
    if value.is_none() || value.unwrap() > SAFE_INTEGER_MAX { return Err("unsafe_integer"); }
    if value.unwrap() == 0 { return Err("nonpositive"); }
    Ok(value.unwrap())
}

fn parse_wm_density(stdout: &str) -> (Option<u64>, Option<u64>, Issues) {
    let mut physical = None;
    let mut over = None;
    let mut bare = None;
    let mut physical_declared = false;
    let mut bare_declared = false;
    let mut issues = Issues::new();
    for raw in lines_of(stdout) {
        let trimmed = raw.trim();
        let labeled = if let Some(rest) = trimmed.strip_prefix("Physical density:") { Some(("physical_density", rest, true)) }
            else if let Some(rest) = trimmed.strip_prefix("Override density:") { Some(("override_density", rest, true)) }
            else { None };
        if labeled.is_none() && bare_declared { continue; }
        if labeled.is_none() && (trimmed.is_empty() || trimmed.bytes().any(|b| !b.is_ascii_digit())) { continue; }
        let (field, rest, is_labeled) = labeled.unwrap_or(("physical_density", trimmed, false));
        let parsed = density_number(rest, is_labeled);
        let admitted = match parsed {
            Ok(value) => Some(value),
            Err(reason) => { issues.add("wm density", field, reason, raw); None }
        };
        if !is_labeled { bare_declared = true; bare = admitted; }
        else if field == "physical_density" { physical_declared = true; physical = admitted; }
        else { over = admitted; }
    }
    (if physical_declared { physical } else { bare }, over, issues)
}

fn size_json(value: Option<(u64, u64)>) -> crate::Json {
    match value {
        Some((width, height)) => obj([("height", num(height)), ("width", num(width))]),
        None => jnull(),
    }
}

fn parse_window(stdout: &str) -> (Vec<crate::Json>, String, crate::Json, crate::Json, Vec<String>) {
    let mut contexts: Vec<(String, Option<String>, Option<String>, Vec<crate::Json>)> = Vec::new();
    let mut observed = Vec::new();
    let mut current: Option<usize> = None;
    for raw in lines_of(stdout) {
        let trimmed = raw.trim();
        if trimmed.starts_with("Display:") {
            let display_id = display_id_of(trimmed);
            contexts.push(("display".into(), display_id, Some(raw.to_string()), Vec::new()));
            current = Some(contexts.len() - 1);
            observed.push(raw.to_string());
            continue;
        }
        let field = if trimmed.starts_with("mCurrentFocus=") { "mCurrentFocus" } else if trimmed.starts_with("mFocusedApp=") { "mFocusedApp" } else { continue; };
        if current.is_none() {
            contexts.push(("unscoped".into(), None, None, Vec::new()));
            current = Some(contexts.len() - 1);
        }
        let value = trimmed[field.len() + 1..].trim();
        let json_value = if value == "null" { jnull() } else { s(value) };
        if let Some(index) = current { contexts[index].3.push(obj([("field", s(field)), ("raw_line", s(raw)), ("value", json_value)])); }
        observed.push(raw.to_string());
    }
    let declared = contexts.iter().any(|context| !context.3.is_empty());
    let single = contexts.len() == 1;
    let windows: Vec<_> = if single { contexts[0].3.iter().filter(|item| item.get("field").ok().and_then(|v| v.text().ok()) == Some("mCurrentFocus")).cloned().collect() } else { Vec::new() };
    let apps: Vec<_> = if single { contexts[0].3.iter().filter(|item| item.get("field").ok().and_then(|v| v.text().ok()) == Some("mFocusedApp")).cloned().collect() } else { Vec::new() };
    let summary = if !declared { "unavailable" } else if single && windows.len() <= 1 && apps.len() <= 1 { "single_context" } else { "ambiguous" };
    let focused_window = if summary == "single_context" { windows.first().and_then(|item| item.get("value").ok()).cloned().unwrap_or(jnull()) } else { jnull() };
    let focused_app = if summary == "single_context" { apps.first().and_then(|item| item.get("value").ok()).cloned().unwrap_or(jnull()) } else { jnull() };
    let json_contexts = contexts.into_iter().map(|(scope, display_id, header, declarations)| obj([
        ("declarations", arr(declarations)),
        ("display_id", jopt_str(display_id.as_deref())),
        ("header_line", jopt_str(header.as_deref())),
        ("scope", s(scope)),
    ])).collect();
    (json_contexts, summary.into(), focused_window, focused_app, observed)
}

fn display_id_of(trimmed: &str) -> Option<String> {
    let rest = trimmed.trim_start_matches("Display:").trim_start();
    let rest = rest.strip_prefix("mDisplayId=")?;
    let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
    let token = &rest[..end];
    if token.is_empty() { return None; }
    let digits = token.strip_prefix('-').unwrap_or(token);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) { return None; }
    Some(token.to_string())
}

fn parse_settings(stdout: &str) -> (Option<String>, bool) {
    let mut trimmed = stdout.to_string();
    if let Some(stripped) = trimmed.strip_suffix("\r\n") { trimmed = stripped.to_string(); }
    else if let Some(stripped) = trimmed.strip_suffix('\n') { trimmed = stripped.to_string(); }
    else if trimmed.ends_with('\r') && stdout.ends_with("\r\n") { /* already handled */ }
    if trimmed == "null" { (None, true) } else { (Some(trimmed), false) }
}

fn parse_directory(stdout: &[u8]) -> (Vec<crate::Json>, Unparsed) {
    let mut entries = Vec::new();
    let mut unparsed = Unparsed::new();
    let mut offset = 0usize;
    while offset < stdout.len() {
        let Some(meta_end) = stdout[offset..].iter().position(|b| *b == 0).map(|index| offset + index) else {
            unparsed.add(describe_record(&stdout[offset..]));
            break;
        };
        let Some(name_end) = stdout[meta_end + 1..].iter().position(|b| *b == 0).map(|index| meta_end + 1 + index) else {
            unparsed.add(describe_record(&stdout[offset..]));
            break;
        };
        let Some(target_end) = stdout[name_end + 1..].iter().position(|b| *b == 0).map(|index| name_end + 1 + index) else {
            unparsed.add(describe_record(&stdout[offset..]));
            break;
        };
        let record = &stdout[offset..target_end + 1];
        if !std::str::from_utf8(record).is_ok() {
            unparsed.add(describe_record(record));
        } else {
            let metadata = std::str::from_utf8(&stdout[offset..meta_end]).unwrap_or("");
            let name = std::str::from_utf8(&stdout[meta_end + 1..name_end]).unwrap_or("");
            let target = std::str::from_utf8(&stdout[name_end + 1..target_end]).unwrap_or("");
            match parse_dir_entry(metadata, name, target) {
                Some(entry) => entries.push(entry),
                None => unparsed.add(String::from_utf8_lossy(record).into_owned()),
            }
        }
        offset = target_end + 1;
    }
    (entries, unparsed)
}

fn describe_record(record: &[u8]) -> String {
    match std::str::from_utf8(record) {
        Ok(text) => text.to_string(),
        Err(_) => format!("Invalid UTF-8 directory record (hex): {}", hex(record)),
    }
}

fn parse_dir_entry(metadata: &str, name: &str, target: &str) -> Option<crate::Json> {
    if name.is_empty() || name.contains('/') { return None; }
    let mut parts = metadata.splitn(5, '|');
    let perms = parts.next()?;
    let owner = parts.next()?;
    let group = parts.next()?;
    let bytes = parts.next()?;
    let date = parts.next()?;
    if perms.len() != 10 || owner.is_empty() || group.is_empty() || date.is_empty() || date.contains('\n') || owner.contains('\n') || group.contains('\n') { return None; }
    let kind_char = perms.chars().next()?;
    if !"bcdlps-".contains(kind_char) { return None; }
    if !perms.chars().skip(1).all(|c| "rwxstST-".contains(c)) { return None; }
    let size = safe_u64(bytes)?;
    let symlink = kind_char == 'l';
    if symlink { if target.is_empty() { return None; } } else if !target.is_empty() { return None; }
    let kind = match kind_char { 'd' => "directory", 'l' => "symlink", '-' => "file", _ => "other" };
    Some(obj([
        ("bytes", num(size)),
        ("date", s(date)),
        ("group", s(group)),
        ("kind", s(kind)),
        ("link_target", if symlink { s(target) } else { jnull() }),
        ("name", s(name)),
        ("owner", s(owner)),
        ("permissions", s(perms)),
    ]))
}

fn parse_pm_paths(stdout: &str) -> (Vec<(String, String, String)>, Vec<(String, String)>, Unparsed) {
    let mut paths = Vec::new();
    let mut rejected = Vec::new();
    let mut unparsed = Unparsed::new();
    for raw in stdout.split('\n') {
        if raw.is_empty() { continue; }
        let line = raw.trim_end_matches('\r');
        if line.is_empty() { continue; }
        let Some(device_path) = line.strip_prefix("package:") else { unparsed.add(line); continue; };
        match host_file_name(device_path) {
            Ok(file_name) => {
                let role = if file_name == "base.apk" { "base" } else if file_name.starts_with("split_") && file_name.ends_with(".apk") { "split" } else { "unknown" };
                paths.push((device_path.to_string(), file_name, role.to_string()));
            }
            Err(reason) => rejected.push((device_path.to_string(), reason.to_string())),
        }
    }
    (paths, rejected, unparsed)
}

fn failure_reason(output: &str) -> Option<&str> {
    let start = output.find("Failure [")?;
    let rest = &output[start + "Failure [".len()..];
    let end = rest.find(']')?;
    Some(&rest[..end])
}

fn parse_package_change(stdout: &str) -> (&'static str, Option<&str>) {
    let text = stdout.trim();
    if let Some(reason) = failure_reason(text) { return ("failure", Some(reason)); }
    if lines_of(text).iter().any(|line| *line == "Success") || text == "Success" { return ("success", None); }
    ("unknown", None)
}

fn parse_resolve_activity(stdout: &str) -> Option<String> {
    let lines: Vec<String> = lines_of(stdout).into_iter().map(|line| line.trim()).filter(|line| !line.is_empty() && !line.eq_ignore_ascii_case("No activity found")).map(|line| line.to_string()).collect();
    lines.last().cloned()
}

struct AmVerdict {
    status: &'static str,
    started: Option<String>,
    activity: Option<String>,
    reported: Option<String>,
    reason: Option<String>,
}

fn parse_am_start(stdout: &str, stderr: &str) -> AmVerdict {
    let stdout = stdout.replace("\r\n", "\n");
    let stderr = stderr.replace("\r\n", "\n");
    let started = line_capture(&stdout, "Starting:").and_then(|rest| {
        let rest = rest.trim_start();
        let rest = rest.strip_prefix("Intent")?.trim_start();
        let rest = rest.strip_prefix('{')?;
        let end = rest.rfind('}')?;
        let body = rest[..end].trim();
        if rest[end + 1..].trim().is_empty() { Some(body.to_string()) } else { None }
    });
    let activity = line_capture(&stdout, "Activity:").map(|rest| rest.trim().to_string()).filter(|text| !text.is_empty());
    let statuses: Vec<String> = stdout.lines().filter_map(|line| line.strip_prefix("Status:")).map(|rest| rest.trim().to_string()).collect();
    let non_ok = statuses.iter().find(|status| !status.eq_ignore_ascii_case("ok")).cloned();
    let reported = non_ok.clone().or_else(|| statuses.first().cloned());
    let mut throwable = None;
    let mut prefixed = None;
    let mut generic_prefixed = None;
    for line in stdout.lines().chain(stderr.lines()).map(str::trim).filter(|line| !line.is_empty()) {
        if throwable.is_none() && is_throwable(line) { throwable = Some(line.to_string()); }
        if let Some(rest) = error_prefix(line) {
            if !is_generic_error(line) && prefixed.is_none() { prefixed = Some(if rest.trim().is_empty() { line.to_string() } else { rest.trim().to_string() }); }
            if generic_prefixed.is_none() { generic_prefixed = Some(if rest.trim().is_empty() { line.to_string() } else { rest.trim().to_string() }); }
        }
    }
    let error_reason = throwable.clone().or(prefixed).or(generic_prefixed);
    let status_reason = match &non_ok {
        Some(status) if status.is_empty() => Some("am start reported an empty status".to_string()),
        Some(status) => Some(format!("am start reported status: {status}")),
        None => None,
    };
    let warning = stdout.trim().lines().any(|line| line.starts_with("Warning:"));
    let reason = error_reason.clone().or(status_reason).or_else(|| if warning { Some(excerpt(stdout.trim(), 512)) } else { None });
    if error_reason.is_some() || non_ok.is_some() {
        return AmVerdict { status: "refused", started, activity, reported, reason: Some(reason.unwrap_or_else(|| "am start did not report a successful launch".into())) };
    }
    if started.is_some() { return AmVerdict { status: "started", started, activity, reported, reason: None }; }
    let text = format!("{stdout}\n{stderr}").trim().to_string();
    AmVerdict {
        status: "refused",
        started,
        activity,
        reported,
        reason: Some(reason.unwrap_or_else(|| if text.is_empty() { "am start returned no activity".into() } else { excerpt(&text, 512) })),
    }
}

fn line_capture<'a>(text: &'a str, label: &str) -> Option<&'a str> {
    text.lines().find_map(|line| line.strip_prefix(label))
}

fn is_throwable(line: &str) -> bool {
    let (head, _) = match line.split_once(':') { Some((head, rest)) => (head.trim(), rest), None => (line, "") };
    let mut parts: Vec<&str> = head.split('.').collect();
    if parts.is_empty() || parts.iter().any(|part| !java_ident(part)) { return false; }
    let last = parts.pop().unwrap_or("");
    if parts.is_empty() { return last.ends_with("Exception") || last.ends_with("Error"); }
    last == "Exception" || last == "Error" || last.ends_with("Exception") || last.ends_with("Error")
}

fn java_ident(part: &str) -> bool {
    let mut chars = part.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn error_prefix(line: &str) -> Option<&str> {
    let lower = line.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("error") { return if line.len() >= 5 && (rest.starts_with(':') || rest.starts_with(' ') || rest.is_empty()) { Some(&line["error".len().min(line.len())..]) } else { None }; }
    if let Some(rest) = lower.strip_prefix("exception") { return if rest.starts_with(':') || rest.starts_with(char::is_alphanumeric) || rest.is_empty() || rest.starts_with(' ') { Some(&line["exception".len().min(line.len())..]) } else { None }; }
    None
}

fn is_generic_error(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.starts_with("error type ") && lower["error type ".len()..].chars().next().is_some_and(|c| c.is_ascii_digit())
        || lower.starts_with("exception occurred while executing")
}

fn sha256sum_digest(stdout: &str) -> Option<String> {
    let text = stdout.trim_start_matches('\\');
    let token = text.split_whitespace().next().unwrap_or("");
    if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        let after = text[token.len()..].as_bytes();
        if after.first() == Some(&b' ') && matches!(after.get(1), Some(b' ') | Some(b'*')) { return Some(token.to_string()); }
    }
    None
}

fn png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 8 + 12 + 13 || &bytes[..8] != b"\x89PNG\r\n\x1a\n" { return None; }
    let len = u32::from_be_bytes(bytes[8..12].try_into().ok()?) as usize;
    if len != 13 || bytes.len() < 8 + 12 + 13 { return None; }
    let tag = &bytes[12..16];
    if tag != b"IHDR" { return None; }
    let data = &bytes[16..29];
    let mut crc_data = tag.to_vec();
    crc_data.extend_from_slice(data);
    let stored = u32::from_be_bytes(bytes[29..33].try_into().ok()?);
    if crc32(&crc_data) != stored { return None; }
    let width = u32::from_be_bytes(data[0..4].try_into().ok()?);
    let height = u32::from_be_bytes(data[4..8].try_into().ok()?);
    if width == 0 || height == 0 || width > 0x7fff_ffff || height > 0x7fff_ffff { return None; }
    let depth = data[8];
    let color = data[9];
    let valid = matches!((color, depth), (0, 1 | 2 | 4 | 8 | 16) | (2, 8 | 16) | (3, 1 | 2 | 4 | 8) | (4, 8 | 16) | (6, 8 | 16));
    if !valid || data[10] != 0 || data[11] != 0 || data[12] > 1 { return None; }
    Some((width, height))
}

fn probe_unknown(fact: &str, captured: &Captured) -> Result<crate::Json, String> {
    fail_with("unreadable_output", "execution_failure", UNREADABLE, false, UNREADABLE, Some(obj([
        ("captured_output", captured_output_json(captured)),
        ("diagnostics", obj([(fact, s("unknown"))])),
    ])), None)
}

fn probe_path(host: &Host, operation: &str, serial: &str, path: &str, flag: &str) -> Result<bool, String> {
    let fact = if flag == "-d" { "destination_directory" } else { "destination_existence" };
    let args = vec!["shell".into(), "test".into(), flag.into(), path.to_string()];
    let captured = if host.direct {
        run_direct_raw(host, operation, serial, &args, Limits { timeout_ms: SETTINGS_MS, max_stdout: 1024, volatile_output: true })
    } else {
        let argv = adb_argv(serial, &args);
        run_process(&host.binary, &argv, ProcCtx { operation, timeout_ms: SETTINGS_MS, max_stdout: 1024, volatile: true, version_probe: false })
    }?;
    let stderr_ok = recognized_probe_stderr(&captured.stderr);
    if (captured.code == 0 || captured.code == 1) && captured.stdout.is_empty() && stderr_ok { return Ok(captured.code == 0); }
    if captured.code == 0 { return err_of(probe_unknown(fact, &captured)); }
    match classify_exit(operation, serial, Some(path), &captured) {
        Err(error) if error.contains("\"code\":\"unsupported_target\"") => Err(error),
        _ => err_of(probe_unknown(fact, &captured)),
    }
}

fn copy_exclusive(source: &Path, destination: &Path) -> Result<(), String> {
    let mut input = fs::File::open(source).map_err(|e| e.to_string())?;
    let mut output = fs::OpenOptions::new().write(true).create_new(true).open(destination).map_err(|e| e.to_string())?;
    std::io::copy(&mut input, &mut output).map_err(|e| e.to_string())?;
    output.sync_all().ok();
    Ok(())
}

fn publish_unique(source: &Path, directory: &str) -> Result<PathBuf, String> {
    let file_name = source.file_name().and_then(|n| n.to_str()).unwrap_or("bugreport.zip");
    let (stem, ext) = match file_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem.to_string(), format!(".{ext}")),
        _ => (file_name.to_string(), String::new()),
    };
    for suffix in 0..10_000 {
        let name = if suffix == 0 { file_name.to_string() } else { format!("{stem} ({suffix}){ext}") };
        let destination = PathBuf::from(host_join(directory, &name));
        if copy_exclusive(source, &destination).is_ok() { return Ok(destination); }
        if destination.exists() { continue; }
        return Err(format!("The reported bugreport archive could not be published: {}", source.display()));
    }
    Err("The reported bugreport archive could not be published".into())
}

fn same_directory(left: &Path, right: &Path) -> bool {
    let Ok(a) = fs::symlink_metadata(left) else { return false; };
    let Ok(b) = fs::symlink_metadata(right) else { return false; };
    if !a.is_dir() || !b.is_dir() { return false; }
    let left = host_resolve(&left.display().to_string());
    let right = host_resolve(&right.display().to_string());
    if cfg!(windows) { left.eq_ignore_ascii_case(&right) } else { left == right }
}

fn strip_int_zeros(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut index = usize::from(bytes.first() == Some(&b'-'));
    let mark = index;
    while index + 1 < bytes.len() && bytes[index] == b'0' && bytes[index + 1].is_ascii_digit() { index += 1; }
    if index == mark { return value.to_string(); }
    let mut out = String::new();
    if bytes.first() == Some(&b'-') { out.push('-'); }
    out.push_str(&value[index..]);
    out
}

fn decimal_extra_ok(value: &str, bits: u32) -> bool {
    if value.is_empty() || value.len() > EXTRA_VALUE_MAX { return false; }
    let body = value.strip_prefix('-').unwrap_or(value);
    if body.is_empty() || !body.bytes().all(|b| b.is_ascii_digit()) { return false; }
    if body.len() > 1 && body.starts_with('0') { return false; }
    let negative = value.starts_with('-');
    let magnitude = body.trim_start_matches('0');
    let magnitude = if magnitude.is_empty() { "0" } else { magnitude };
    let limit = if bits == 32 { "2147483648" } else { "9223372036854775808" };
    if magnitude.len() > limit.len() || (magnitude.len() == limit.len() && magnitude > limit) { return false; }
    if !negative && magnitude == limit { return false; }
    true
}

fn float_extra_ok(value: &str) -> bool {
    if value.is_empty() || value.len() > EXTRA_VALUE_MAX || value.contains('\0') { return false; }
    let bytes = value.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() && (1..0x21).contains(&bytes[index]) { index += 1; }
    if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') { index += 1; }
    let rest = &value[index..];
    let rest_trim = rest.trim_end_matches(|c: char| (1..0x21).contains(&(c as u8)));
    if rest_trim == "NaN" || rest_trim == "Infinity" { return rest[rest_trim.len()..].chars().all(|c| (1..0x21).contains(&(c as u8))); }
    float_numeric(rest)
}

fn float_numeric(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'0' && (bytes[1] == b'x' || bytes[1] == b'X') {
        return hex_float(&text[2..]);
    }
    let mut index = 0usize;
    let saw_digit;
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() { index += 1; }
        if index == start { return false; }
        saw_digit = true;
    } else {
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() { index += 1; }
        if index == start { return false; }
        saw_digit = true;
        if index < bytes.len() && bytes[index] == b'.' {
            index += 1;
            while index < bytes.len() && bytes[index].is_ascii_digit() { index += 1; }
        }
    }
    if !saw_digit { return false; }
    if index < bytes.len() && (bytes[index] == b'e' || bytes[index] == b'E') {
        index += 1;
        if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') { index += 1; }
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() { index += 1; }
        if index == start { return false; }
    }
    if index < bytes.len() && matches!(bytes[index], b'f' | b'F' | b'd' | b'D') { index += 1; }
    text[index..].chars().all(|c| (1..0x21).contains(&(c as u8)))
}

fn hex_float(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_hexdigit() { index += 1; }
        if index == start { return false; }
    } else {
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_hexdigit() { index += 1; }
        if index == start { return false; }
        if index < bytes.len() && bytes[index] == b'.' {
            index += 1;
            while index < bytes.len() && bytes[index].is_ascii_hexdigit() { index += 1; }
        }
    }
    if index >= bytes.len() || (bytes[index] != b'p' && bytes[index] != b'P') { return false; }
    index += 1;
    if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') { index += 1; }
    let start = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() { index += 1; }
    if index == start { return false; }
    if index < bytes.len() && matches!(bytes[index], b'f' | b'F' | b'd' | b'D') { index += 1; }
    text[index..].chars().all(|c| (1..0x21).contains(&(c as u8)))
}

struct ActivityExtra { key: String, kind: String, value: String }

fn parse_extras(operation: &str, value: Option<&crate::Json>) -> Result<Vec<ActivityExtra>, String> {
    let Some(value) = value else { return Ok(Vec::new()); };
    let crate::Json::Arr(items) = value else { return err_of(fail_input(operation)); };
    if items.len() > EXTRA_MAX { return err_of(fail_input(operation)); }
    let mut out = Vec::new();
    for item in items {
        let map = object(item).map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
        if !only_keys(map, &["key", "type", "value"]) { return err_of(fail_input(operation)); }
        let key = arg_str(map, "key").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?.to_string();
        let kind = arg_str(map, "type").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?.to_string();
        let extra_value = arg_str(map, "value").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?.to_string();
        if !key_ok(&key) || extra_value.contains('\0') || extra_value.len() > EXTRA_VALUE_MAX { return err_of(fail_input(operation)); }
        let ok = match kind.as_str() {
            "string" => true,
            "boolean" => extra_value == "true" || extra_value == "false",
            "int" => decimal_extra_ok(&extra_value, 32),
            "long" => decimal_extra_ok(&extra_value, 64),
            "float" => float_extra_ok(&extra_value),
            _ => false,
        };
        if !ok { return err_of(fail_input(operation)); }
        out.push(ActivityExtra { key, kind, value: extra_value });
    }
    Ok(out)
}

fn finish(operation: &str, parameters: crate::Json, result: crate::Json, raw: crate::Json, limitations: Vec<String>, host: &Host) -> Result<crate::Json, String> {
    Ok(evidence(operation, parameters, result, raw, limitations, host.version.as_deref()))
}

fn shell_limits(timeout_ms: u64, max_stdout: usize) -> Limits { Limits { timeout_ms, max_stdout, volatile_output: true } }

fn obs_inspect_device(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "inspect_adb_device";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial"])?;
    let host = load_host(operation)?;
    let (stdout, _, _) = shell_text(&host, operation, serial, &["shell".into(), "getprop".into()], shell_limits(SHELL_MS, GETPROP_BYTES))?;
    let (properties, emulator) = parse_getprop(&stdout);
    let result = obj([
        ("client", client_json(&host)),
        ("emulator_observed", match emulator { Some(v) => jbool(v), None => jnull() }),
        ("properties", arr(properties.clone())),
        ("property_count", num(properties.len() as u64)),
        ("serial", s(serial)),
    ]);
    finish(operation, obj([("serial", s(serial))]), result, jnull(), vec![
        "Properties are a fixed whitelist of build identity facts, not the full getprop dump".into(),
        "emulator_observed is null when the build does not report ro.kernel.qemu".into(),
    ], &host)
}

fn obs_list_packages(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "list_adb_packages";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "scope"])?;
    let scope = if arg_missing(map, "scope") { "all" } else { arg_str(map, "scope").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())? };
    if !matches!(scope, "all" | "third_party" | "system") { return err_of(fail_input(operation)); }
    let host = load_host(operation)?;
    let mut argv = vec!["shell".into(), "pm".into(), "list".into(), "packages".into(), "-f".into()];
    if scope == "third_party" { argv.push("-3".into()); }
    if scope == "system" { argv.push("-s".into()); }
    let (stdout, _, _) = shell_text(&host, operation, serial, &argv, shell_limits(PACKAGE_LIST_MS, PACKAGE_LIST_BYTES))?;
    let (packages, unparsed) = parse_packages(&stdout);
    let result = obj([
        ("client", client_json(&host)),
        ("coverage", coverage_of(unparsed.total > 0)),
        ("packages", arr(packages)),
        ("scope", s(scope)),
        ("serial", s(serial)),
        ("unparsed_lines", strings_json(&unparsed.sample)),
    ]);
    finish(operation, obj([("scope", s(scope)), ("serial", s(serial))]), result, jnull(), listing_limits(&["base_apk_device_path is a device filesystem path, not a host-local path"], &unparsed), &host)
}

fn obs_read_logcat(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "read_adb_logcat";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "count", "buffer", "pid"])?;
    let count = if matches!(map.get("count"), Some(crate::Json::Null)) {
        return err_of(fail_input(operation));
    } else {
        match bounded_count(map, "count", 500, 1, 10_000) {
            Ok(count) => count,
            Err(_) => return err_of(fail_input(operation)),
        }
    };
    let buffer = if arg_missing(map, "buffer") { "main" } else { arg_str(map, "buffer").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())? };
    if !matches!(buffer, "main" | "system" | "radio" | "events" | "crash") { return err_of(fail_input(operation)); }
    let pid = if arg_missing(map, "pid") { None } else {
        match map.get("pid") { Some(crate::Json::Num(text)) => Some(text.parse::<u64>().map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?), _ => return err_of(fail_input(operation) )}
    };
    if let Some(pid) = pid { if pid < 1 || pid > SAFE_INTEGER_MAX { return err_of(fail_input(operation)); } }
    let host = load_host(operation)?;
    let mut argv = vec!["shell".into(), "logcat".into(), "-d".into(), "-b".into(), buffer.into(), "-t".into(), count.to_string()];
    if let Some(pid) = pid { argv.push("--pid".into()); argv.push(pid.to_string()); }
    let (stdout, _, total_bytes) = shell_text(&host, operation, serial, &argv, shell_limits(LOGCAT_MS, LOGCAT_BYTES))?;
    let mut lines = split_keep(&stdout);
    if lines.last().is_some_and(|line| line.is_empty()) { lines.pop(); }
    let start = lines.len().saturating_sub(count as usize);
    let bounded: Vec<String> = lines[start..].to_vec();
    let partial = bounded.len() != lines.len() || bounded.len() == count as usize;
    let mut parameters = vec![("buffer", s(buffer)), ("count", num(count)), ("serial", s(serial))];
    if let Some(pid) = pid { parameters.push(("pid", num(pid))); }
    let result = obj([
        ("buffer", s(buffer)),
        ("client", client_json(&host)),
        ("count", num(count)),
        ("coverage", coverage_of(partial)),
        ("lines", arr(bounded.into_iter().map(|item| s(item)))),
        ("pid", match pid { Some(pid) => num(pid), None => jnull() }),
        ("serial", s(serial)),
        ("total_bytes", num(total_bytes as u64)),
    ]);
    finish(operation, obj(parameters), result, jnull(), vec![
        "Reads a bounded dump (logcat -d); the newest lines are kept when the count cap trims".into(),
        "coverage is partial when the requested count or capture budget truncated the dump".into(),
    ], &host)
}

fn obs_inspect_package(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "inspect_adb_package";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "package"])?;
    let package = arg_str(map, "package").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    if !package_ok(package) { return err_of(fail_input(operation)); }
    let host = load_host(operation)?;
    let (stdout, _, _) = shell_text(&host, operation, serial, &["shell".into(), "dumpsys".into(), "package".into(), package.into()], shell_limits(DUMPSYS_MS, DUMPSYS_BYTES))?;
    if stdout.contains("Unable to find package:") || stdout.trim().is_empty() {
        return err_of(fail_unsupported(operation, serial, &format!("Package Manager did not report details for {package}; it may not be installed for user 0")));
    }
    let details = parse_dumpsys(&stdout);
    let partial = details.issues.total > 0 || details.permissions.is_none() || (details.version_code.is_none() && details.version_name.is_none());
    let result = obj([
        ("client", client_json(&host)),
        ("coverage", coverage_of(partial)),
        ("first_install_time", jopt_str(details.first_install.as_deref())),
        ("installer_package_name", jopt_str(details.installer.as_deref())),
        ("last_update_time", jopt_str(details.last_update.as_deref())),
        ("numeric_issues", issues_json(&details.issues)),
        ("package_name", s(package)),
        ("pkg_flags", jopt_str(details.pkg_flags.as_deref())),
        ("requested_permissions_count", match details.permissions { Some(v) => num(v as u64), None => jnull() }),
        ("serial", s(serial)),
        ("user_id", jopt_i(details.user_id)),
        ("version_code", jopt_str(details.version_code.as_deref())),
        ("version_name", jopt_str(details.version_name.as_deref())),
    ]);
    finish(operation, obj([("package", s(package)), ("serial", s(serial))]), result, jnull(), vec![
        "Fields are a fixed projection of dumpsys package output; version-dependent sections are ignored rather than guessed".into(),
        "requested_permissions_count counts the listed requested permissions section; an absent section is zero only when dumpsys confirms a loaded parsed package".into(),
        "A null requested_permissions_count means dumpsys reported pkg=null or did not establish that an omitted permission section is an empty inventory".into(),
    ], &host)
}

struct DumpDetails {
    version_name: Option<String>,
    version_code: Option<String>,
    first_install: Option<String>,
    last_update: Option<String>,
    installer: Option<String>,
    user_id: Option<i64>,
    pkg_flags: Option<String>,
    permissions: Option<usize>,
    issues: Issues,
}

fn parse_dumpsys(stdout: &str) -> DumpDetails {
    let mut details = DumpDetails { version_name: None, version_code: None, first_install: None, last_update: None, installer: None, user_id: None, pkg_flags: None, permissions: None, issues: Issues::new() };
    let mut permissions_indent: Option<usize> = None;
    let mut has_section = false;
    let mut count = 0usize;
    let mut parsed_package: Option<bool> = None;
    for line in lines_of(stdout) {
        if line.trim() == "Hidden system packages:" && line.trim_start().starts_with("Hidden system packages:") { break; }
        if line.trim() == "Hidden system packages:" { break; }
        if let Some(indent) = permissions_header(line) {
            has_section = true;
            permissions_indent = Some(indent);
            continue;
        }
        if let Some(indent) = permissions_indent {
            let current = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();
            if line.trim().is_empty() && current > indent { continue; }
            if !line.trim().is_empty() && current > indent { count += 1; continue; }
            permissions_indent = None;
        }
        let trimmed_start = line.trim_start();
        if trimmed_start.len() == line.len() { continue; }
        let Some(eq) = trimmed_start.find('=') else { continue; };
        let key = &trimmed_start[..eq];
        if key.is_empty() || !key.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') { continue; }
        let raw_value = &trimmed_start[eq + 1..];
        let value = raw_value.trim();
        if key == "pkg" && parsed_package.is_none() {
            if value == "null" { parsed_package = Some(false); }
            else if value.starts_with("Package{") && value.ends_with('}') { parsed_package = Some(true); }
        } else if key == "versionName" && details.version_name.is_none() {
            details.version_name = Some(raw_value.to_string());
        } else if key == "versionCode" {
            let code = value.split_whitespace().next().unwrap_or("");
            let signed = code.strip_prefix('-').unwrap_or(code);
            if code.is_empty() || !signed.bytes().all(|b| b.is_ascii_digit()) || (code.starts_with('-') && signed.is_empty()) || value.find(code).unwrap_or(0) != 0 {
                details.issues.add("dumpsys package", "version_code", "invalid_format", line);
            } else if details.version_code.is_none() && (value.len() == code.len() || value[code.len()..].starts_with(char::is_whitespace)) {
                details.version_code = Some(code.to_string());
            } else if !(value.len() == code.len() || value[code.len()..].starts_with(char::is_whitespace)) {
                details.issues.add("dumpsys package", "version_code", "invalid_format", line);
            }
        } else if key == "firstInstallTime" && details.first_install.is_none() {
            details.first_install = if value.is_empty() { None } else { Some(value.to_string()) };
        } else if key == "lastUpdateTime" && details.last_update.is_none() {
            details.last_update = if value.is_empty() { None } else { Some(value.to_string()) };
        } else if key == "installerPackageName" && details.installer.is_none() {
            details.installer = if value.is_empty() || value == "null" { None } else { Some(value.to_string()) };
        } else if key == "userId" || key == "appId" {
            let token = value.split_whitespace().next().unwrap_or("");
            let clean = !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()) && (value.len() == token.len() || value[token.len()..].starts_with(char::is_whitespace));
            let admitted = if clean { safe_u64(token).map(|n| n as i64) } else { None };
            if admitted.is_none() { details.issues.add("dumpsys package", "user_id", if clean { "unsafe_integer" } else { "invalid_format" }, line); }
            else if details.user_id.is_none() { details.user_id = admitted; }
        } else if key == "pkgFlags" && details.pkg_flags.is_none() {
            details.pkg_flags = if value.is_empty() { None } else { Some(value.to_string()) };
        }
    }
    details.permissions = match parsed_package {
        Some(false) => None,
        _ if has_section => Some(count),
        Some(true) => Some(0),
        None => None,
    };
    details
}

fn permissions_header(line: &str) -> Option<usize> {
    let trimmed = line.trim_end();
    if !trimmed.trim_start().starts_with("requested permissions:") { return None; }
    if trimmed.trim() != "requested permissions:" { return None; }
    Some(line.len() - line.trim_start().len())
}

fn obs_list_processes(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "list_adb_processes";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial"])?;
    let host = load_host(operation)?;
    let (stdout, _, _) = shell_text(&host, operation, serial, &["shell".into(), "ps".into(), "-A".into()], shell_limits(LISTING_MS, LISTING_BYTES))?;
    let (columns, processes, unparsed) = parse_processes(&stdout);
    let result = obj([
        ("client", client_json(&host)),
        ("columns", jopt_str(columns.as_deref())),
        ("coverage", coverage_of(unparsed.total > 0)),
        ("processes", arr(processes)),
        ("serial", s(serial)),
        ("unparsed_lines", strings_json(&unparsed.sample)),
    ]);
    finish(operation, obj([("serial", s(serial))]), result, jnull(), listing_limits(&[], &unparsed), &host)
}

fn obs_list_features(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "list_adb_features";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial"])?;
    let host = load_host(operation)?;
    let (stdout, _, _) = shell_text(&host, operation, serial, &["shell".into(), "pm".into(), "list".into(), "features".into()], shell_limits(LISTING_MS, LISTING_BYTES))?;
    let (features, unparsed) = parse_features(&stdout);
    let result = obj([
        ("client", client_json(&host)),
        ("coverage", coverage_of(unparsed.total > 0)),
        ("features", arr(features)),
        ("serial", s(serial)),
        ("unparsed_lines", strings_json(&unparsed.sample)),
    ]);
    finish(operation, obj([("serial", s(serial))]), result, jnull(), listing_limits(&[], &unparsed), &host)
}

fn obs_list_services(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "list_adb_services";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial"])?;
    let host = load_host(operation)?;
    let (stdout, _, _) = shell_text(&host, operation, serial, &["shell".into(), "service".into(), "list".into()], shell_limits(LISTING_MS, LISTING_BYTES))?;
    let (services, unparsed) = parse_services(&stdout);
    let result = obj([
        ("client", client_json(&host)),
        ("coverage", coverage_of(unparsed.total > 0)),
        ("serial", s(serial)),
        ("services", arr(services)),
        ("unparsed_lines", strings_json(&unparsed.sample)),
    ]);
    finish(operation, obj([("serial", s(serial))]), result, jnull(), listing_limits(&[], &unparsed), &host)
}

fn obs_list_directory(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "list_adb_directory";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "device_path"])?;
    let device_path = arg_str(map, "device_path").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    if !device_path_ok(device_path) { return err_of(fail_input(operation)); }
    let host = load_host(operation)?;
    let captured = run_adb(&host, operation, serial, &[
        "shell".into(), "sh".into(), "-c".into(), DIR_C.into(), "rea-list-directory".into(), device_path.into(), DIR_SCRIPT.into(),
    ], shell_limits(LISTING_MS, LISTING_BYTES), Some(device_path))?;
    let (entries, unparsed) = parse_directory(&captured.stdout);
    let result = obj([
        ("client", client_json(&host)),
        ("coverage", coverage_of(unparsed.total > 0)),
        ("device_path", s(device_path)),
        ("entries", arr(entries)),
        ("serial", s(serial)),
        ("unparsed_lines", strings_json(&unparsed.sample)),
    ]);
    finish(operation, obj([("device_path", s(device_path)), ("serial", s(serial))]), result, jnull(), listing_limits(&["Entry kinds derive from stat permission mode; directory contents and link targets may change during capture"], &unparsed), &host)
}

fn obs_inspect_display(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "inspect_adb_display";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial"])?;
    let host = load_host(operation)?;
    let (size_out, _, _) = shell_text(&host, operation, serial, &["shell".into(), "wm".into(), "size".into()], shell_limits(SETTINGS_MS, SETTINGS_BYTES))?;
    let (density_out, _, _) = shell_text(&host, operation, serial, &["shell".into(), "wm".into(), "density".into()], shell_limits(SETTINGS_MS, SETTINGS_BYTES))?;
    let (physical, over, declared, size_issues) = parse_wm_size(&size_out);
    let (density, over_density, density_issues) = parse_wm_density(&density_out);
    let mut issues = size_issues;
    issues.append(density_issues);
    if physical.is_none() { return err_of(fail_unreadable()); }
    let partial = issues.total > 0 || density.is_none();
    let _ = declared;
    let result = obj([
        ("client", client_json(&host)),
        ("coverage", coverage_of(partial)),
        ("numeric_issues", issues_json(&issues)),
        ("override_density", match over_density { Some(v) => num(v), None => jnull() }),
        ("override_size", size_json(over)),
        ("physical_density", match density { Some(v) => num(v), None => jnull() }),
        ("physical_size", size_json(physical)),
        ("serial", s(serial)),
    ]);
    finish(operation, obj([("serial", s(serial))]), result, jnull(), vec![
        "Override fields are null when no declaration was reported or its value was malformed; numeric_issues retains malformed declarations".into(),
    ], &host)
}

fn obs_inspect_window(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "inspect_adb_window";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial"])?;
    let host = load_host(operation)?;
    let mut section = "windows";
    let (stdout, _, _) = shell_text(&host, operation, serial, &["shell".into(), "dumpsys".into(), "window".into(), section.into()], shell_limits(SHELL_MS, WINDOW_BYTES))?;
    let (mut contexts, mut summary, mut window, mut app, mut observed) = parse_window(&stdout);
    if summary == "unavailable" {
        section = "displays";
        let (stdout, _, _) = shell_text(&host, operation, serial, &["shell".into(), "dumpsys".into(), "window".into(), section.into()], shell_limits(SHELL_MS, WINDOW_BYTES))?;
        (contexts, summary, window, app, observed) = parse_window(&stdout);
    }
    let declared = summary != "unavailable";
    let mut limitations = vec![
        "Focus values are the window manager's declarations at read time; no interaction occurred".into(),
        if declared { format!("Focus declarations were read from `dumpsys window {section}`") } else { "Neither `dumpsys window windows` nor `dumpsys window displays` declared mCurrentFocus or mFocusedApp; focus is unknown, not absent".into() },
    ];
    if summary == "ambiguous" { limitations.push("Multiple focus contexts or repeated declarations prevent a singular focus summary; inspect focus_contexts for every declaration".into()); }
    let result = obj([
        ("client", client_json(&host)),
        ("focus_contexts", arr(contexts)),
        ("focus_summary", s(summary)),
        ("focused_app", app),
        ("focused_window", window),
        ("observed_lines", arr(observed.into_iter().map(|item| s(item)))),
        ("serial", s(serial)),
        ("source_section", s(section)),
    ]);
    finish(operation, obj([("serial", s(serial))]), result, jnull(), limitations, &host)
}

fn obs_read_setting(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "read_adb_setting";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "namespace", "key"])?;
    let namespace = arg_str(map, "namespace").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    let key = arg_str(map, "key").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    if !matches!(namespace, "system" | "secure" | "global") || !key_ok(key) { return err_of(fail_input(operation)); }
    let host = load_host(operation)?;
    let (stdout, _, _) = shell_text(&host, operation, serial, &["shell".into(), "settings".into(), "get".into(), namespace.into(), key.into()], shell_limits(SETTINGS_MS, SETTINGS_BYTES))?;
    let (value, device_null) = parse_settings(&stdout);
    let result = obj([
        ("client", client_json(&host)),
        ("device_reported_null", jbool(device_null)),
        ("key", s(key)),
        ("namespace", s(namespace)),
        ("serial", s(serial)),
        ("value", jopt_str(value.as_deref())),
    ]);
    finish(operation, obj([("key", s(key)), ("namespace", s(namespace)), ("serial", s(serial))]), result, jnull(), vec![
        "Android prints the literal string null for absent keys; that is reported as a device-side null observation".into(),
    ], &host)
}

fn obs_resolve_packages(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "resolve_adb_packages";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "query"])?;
    let query = arg_str(map, "query").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    if query.len() < 2 || query.len() > 256 { return err_of(fail_input(operation)); }
    let host = load_host(operation)?;
    let (stdout, _, _) = shell_text(&host, operation, serial, &["shell".into(), "pm".into(), "list".into(), "packages".into(), "-f".into()], shell_limits(PACKAGE_LIST_MS, PACKAGE_LIST_BYTES))?;
    let (packages, unparsed) = parse_packages(&stdout);
    let needle = query.to_lowercase();
    let matches: Vec<crate::Json> = packages.into_iter().filter(|item| item.get("package_name").ok().and_then(|v| v.text().ok()).unwrap_or("").to_lowercase().contains(&needle)).collect();
    let exact = matches.len() == 1 && matches[0].get("package_name").ok().and_then(|v| v.text().ok()).unwrap_or("").eq_ignore_ascii_case(query);
    let result = obj([
        ("client", client_json(&host)),
        ("coverage", coverage_of(unparsed.total > 0)),
        ("exact_match", jbool(exact)),
        ("matches", arr(matches)),
        ("query", s(query)),
        ("serial", s(serial)),
        ("unparsed_lines", strings_json(&unparsed.sample)),
    ]);
    finish(operation, obj([("query", s(query)), ("serial", s(serial))]), result, jnull(), listing_limits(&["Matching is a case-insensitive substring over package names; application display labels are not part of pm output"], &unparsed), &host)
}

fn obs_pull_file(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "pull_adb_file";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "device_path", "output_directory"])?;
    let device_path = arg_str(map, "device_path").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    let output = arg_str(map, "output_directory").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    if !device_path_ok(device_path) || host_file_name(device_path).is_err() { return err_of(fail_input(operation)); }
    let file_name = host_file_name(device_path).map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    let directory = prepare_dir(operation, output)?;
    let local = PathBuf::from(host_join(&directory, &file_name));
    if local.exists() { return err_of(fail_unreadable()); }
    let host = load_host(operation)?;
    if host.direct {
        let mut session = open_session(serial).map_err(|error| device_fault(operation, serial, "connect", error))?;
        session.pipe.arm_io(Duration::from_millis(PULL_MS));
        stream_pull(&mut session, device_path, &local).map_err(|error| device_fault(operation, serial, "pull", error))?;
    } else {
        let captured = run_adb(&host, operation, serial, &["pull".into(), device_path.into(), local.display().to_string()], Limits { timeout_ms: PULL_MS, max_stdout: PULL_BYTES, volatile_output: false }, Some(device_path))?;
        let _ = captured;
    }
    let (bytes, digest) = hash_path(&local)?;
    let result = obj([
        ("bytes", num(bytes)),
        ("client", client_json(&host)),
        ("device_path", s(device_path)),
        ("local_path", s(local.display().to_string())),
        ("serial", s(serial)),
        ("sha256", s(digest)),
    ]);
    finish(operation, obj([("device_path", s(device_path)), ("output_directory", s(output)), ("serial", s(serial))]), result, jnull(), vec![
        "The pulled file is a host-local copy; the device retains the original".into(),
    ], &host)
}

fn obs_pull_package(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "pull_adb_package";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "package", "output_directory"])?;
    let package = arg_str(map, "package").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    let output = arg_str(map, "output_directory").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    if !package_ok(package) { return err_of(fail_input(operation)); }
    let host = load_host(operation)?;
    let (stdout, stderr, _) = shell_text(&host, operation, serial, &["shell".into(), "pm".into(), "path".into(), package.into()], shell_limits(PM_PATH_MS, PM_PATH_BYTES))?;
    let (paths, rejected, unparsed) = parse_pm_paths(&stdout);
    if !rejected.is_empty() { return err_of(fail_unreadable()); }
    if paths.is_empty() && unparsed.total == 0 {
        return err_of(fail_unsupported(operation, serial, &format!("Package Manager reported no APK paths for {package}; it may not be installed for user 0")));
    }
    if unparsed.total > 0 { return err_of(fail_unreadable()); }
    let mut names = BTreeMap::new();
    for (device_path, file_name, _) in &paths {
        names.entry(file_name.clone()).or_insert_with(Vec::new).push(device_path.clone());
    }
    if names.values().any(|items| items.len() > 1) { return err_of(fail_unreadable()); }
    let directory = prepare_dir(operation, output)?;
    let package_dir = PathBuf::from(host_join(&directory, package));
    if package_dir.exists() { return err_of(fail_unreadable()); }
    fs::create_dir(&package_dir).map_err(|_| fail_unreadable().unwrap_err())?;
    let mut artifacts = Vec::new();
    let mut failures = Vec::new();
    let mut device_fault_text: Option<String> = None;
    for (device_path, file_name, role) in &paths {
        let local = package_dir.join(file_name);
        let pulled = if host.direct {
            let mut session = open_session(serial).map_err(|error| device_fault(operation, serial, "connect", error))?;
            session.pipe.arm_io(Duration::from_millis(PULL_MS));
            stream_pull(&mut session, device_path, &local).map(|_| ())
        } else {
            run_adb(&host, operation, serial, &["pull".into(), device_path.clone(), local.display().to_string()], Limits { timeout_ms: PULL_MS, max_stdout: PULL_BYTES, volatile_output: false }, Some(device_path)).map(|_| ())
        };
        if let Err(error) = pulled {
            if device_fault_text.is_none() { device_fault_text = Some(error.clone()); }
            failures.push(obj([("device_path", s(device_path)), ("message", s(error)), ("stage", s("pull"))]));
            continue;
        }
        match hash_path(&local) {
            Ok((bytes, digest)) => artifacts.push(obj([
                ("bytes", num(bytes)),
                ("device_path", s(device_path)),
                ("file_name", s(file_name)),
                ("local_path", s(local.display().to_string())),
                ("role", s(role)),
                ("role_basis", s("file_name")),
                ("sha256", s(digest)),
            ])),
            Err(error) => failures.push(obj([("device_path", s(device_path)), ("message", s(format!("The pulled file could not be read back after pulling: {}: {error}", local.display()))), ("stage", s("digest"))])),
        }
    }
    if artifacts.is_empty() && !failures.is_empty() {
        let _ = fs::remove_dir_all(&package_dir);
        // Every file failed. A device-side failure names the device blocker and
        // carries the device's own transport text; a host-side failure stays
        // the output-unreadable refusal.
        if let Some(transport) = &device_fault_text {
            return err_of(fail_device_unreachable(operation, serial, "pull", transport));
        }
        return err_of(fail_unreadable());
    }
    let _ = stderr;
    let result = obj([
        ("artifacts", arr(artifacts)),
        ("client", client_json(&host)),
        ("coverage", coverage_of(!failures.is_empty())),
        ("failures", arr(failures)),
        ("output_directory", s(&directory)),
        ("package_name", s(package)),
        ("serial", s(serial)),
    ]);
    finish(operation, obj([("output_directory", s(output)), ("package", s(package)), ("serial", s(serial))]), result, jnull(), vec![
        "APK role names derive from the pulled file names (base.apk, split_*.apk)".into(),
        "Pulled artifacts are host-local copies; the device retains the originals".into(),
    ], &host)
}

fn obs_push_file(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "push_adb_file";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "local_path", "device_path", "overwrite"])?;
    let local_path = arg_str(map, "local_path").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    let device_path = arg_str(map, "device_path").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    let overwrite = if arg_missing(map, "overwrite") { false } else { match map.get("overwrite") { Some(crate::Json::Bool(v)) => *v, _ => return err_of(fail_input(operation) )} };
    if !device_path_ok(device_path) { return err_of(fail_input(operation)); }
    let host = load_host(operation)?;
    let absolute = admit_input_file(operation, "local_path", local_path)?;
    let (snapshot, bytes, digest, root) = snapshot_input(operation, local_path)?;
    let is_dir = probe_path(&host, operation, serial, device_path, "-d")?;
    let joined = if is_dir {
        format!("{}{}{}", device_path, if device_path.ends_with('/') { "" } else { "/" }, host_basename(local_path))
    } else { device_path.to_string() };
    let exists = probe_path(&host, operation, serial, &joined, "-e")?;
    if exists && !overwrite {
        let _ = fs::remove_dir_all(&root);
        return err_of(fail_unreadable());
    }
    if host.direct {
        let mut session = open_session(serial).map_err(|error| { let _ = fs::remove_dir_all(&root); device_fault(operation, serial, "connect", error) })?;
        session.pipe.arm_io(Duration::from_millis(PULL_MS));
        let mut file = fs::File::open(&snapshot).map_err(|_| fail_unreadable().unwrap_err())?;
        let mode = source_file_mode(Path::new(&absolute));
        session.sync(|pipe| sync_push_file(pipe, &joined, &mut file, mode)).map_err(|error| device_fault(operation, serial, "push", error))?;
    } else {
        run_adb(&host, operation, serial, &["push".into(), snapshot.display().to_string(), device_path.into()], Limits { timeout_ms: PULL_MS, max_stdout: PULL_BYTES, volatile_output: false }, Some(device_path))?;
    }
    let digest_limit = 1024 + 2 * device_path.len();
    let summed = shell_text(&host, operation, serial, &["shell".into(), "sha256sum".into(), joined.clone()], shell_limits(SHELL_MS, digest_limit.max(SETTINGS_BYTES)));
    let (device_sha, source, raw, extra_limit) = match summed {
        Err(_) => (None, "unavailable", jnull(), Some("The device did not answer sha256sum, so the transfer is not device-side verified".to_string())),
        Ok((stdout, stderr, _)) => match sha256sum_digest(&stdout) {
            Some(value) => (Some(value), "device_sha256sum", jnull(), None),
            None => (None, "unavailable", obj([("device_sha256sum", obj([("stderr", s(stderr)), ("stdout", s(stdout))]))]), Some("The device's sha256sum output contained no recognizable digest, so the transfer is not device-side verified".into())),
        }
    };
    let mut limitations = vec!["Push writes a private snapshot of the caller's file to the device".to_string()];
    if let Some(reason) = &extra_limit { limitations.push(reason.clone()); }
    let result = obj([
        ("bytes", num(bytes)),
        ("client", client_json(&host)),
        ("device_digest_source", s(source)),
        ("device_path", s(&joined)),
        ("device_sha256", jopt_str(device_sha.as_deref())),
        ("local_path", s(&absolute)),
        ("overwritten", jbool(exists)),
        ("serial", s(serial)),
        ("sha256", s(&digest)),
    ]);
    let _ = fs::remove_dir_all(&root);
    if let Some(device_sha) = &device_sha {
        if device_sha != &digest { return err_of(fail_changed()); }
    }
    finish(operation, obj([("device_path", s(device_path)), ("local_path", s(local_path)), ("overwrite", jbool(overwrite)), ("serial", s(serial))]), result, raw, limitations, &host)
}

fn obs_install_package(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "install_adb_package";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "apk_path", "replace"])?;
    let apk_path = arg_str(map, "apk_path").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    let replace = if arg_missing(map, "replace") { false } else { match map.get("replace") { Some(crate::Json::Bool(v)) => *v, _ => return err_of(fail_input(operation) )} };
    let host = load_host(operation)?;
    let absolute = admit_input_file(operation, "apk_path", apk_path)?;
    let (snapshot, bytes, digest, root) = snapshot_input(operation, apk_path)?;
    let mut argv = vec!["install".into()];
    if replace { argv.push("-r".into()); }
    argv.push(snapshot.display().to_string());
    let ran = if host.direct {
        let mut session = open_session(serial).map_err(|error| device_fault(operation, serial, "connect", error))?;
        session.pipe.arm_io(Duration::from_millis(PULL_MS));
        let mut file = fs::File::open(&snapshot).map_err(|_| fail_unreadable().unwrap_err())?;
        let remote = format!("/data/local/tmp/{}", host_basename(apk_path));
        let mode = source_file_mode(Path::new(&absolute));
        session.sync(|pipe| sync_push_file(pipe, &remote, &mut file, mode)).map_err(|error| device_fault(operation, serial, "push", error))?;
        let flag = if replace { "-r " } else { "" };
        let command = format!("pm install {flag}{}", quote_shell_operand(&remote));
        let ran = session.shell(&command).map_err(|error| device_fault(operation, serial, "install_shell", error))?;
        Captured { stdout: ran.stdout.into_bytes(), stderr: ran.stderr, code: ran.code as i32 }
    } else {
        run_process(&host.binary, &adb_argv(serial, &argv), ProcCtx { operation, timeout_ms: PULL_MS, max_stdout: PULL_BYTES, volatile: false, version_probe: false })?
    };
    let _ = fs::remove_dir_all(&root);
    if ran.code != 0 {
        let combined = format!("{}\n{}", String::from_utf8_lossy(&ran.stdout), ran.stderr);
        if let Some(reason) = failure_reason(&combined) { return err_of(fail_unsupported(operation, serial, reason)); }
        classify_exit(operation, serial, Some(&absolute), &ran)?;
        return err_of(fail_unreadable());
    }
    let stdout = String::from_utf8_lossy(&ran.stdout);
    let (status, reason) = parse_package_change(&stdout);
    if status == "unknown" { return err_of(fail_unreadable()); }
    if status == "failure" { return err_of(fail_unsupported(operation, serial, reason.unwrap_or("install failed"))); }
    let result = obj([
        ("apk_path", s(&absolute)),
        ("bytes", num(bytes)),
        ("client", client_json(&host)),
        ("replace_requested", jbool(replace)),
        ("replaced", jnull()),
        ("serial", s(serial)),
        ("sha256", s(digest)),
    ]);
    finish(operation, obj([("apk_path", s(apk_path)), ("replace", jbool(replace)), ("serial", s(serial))]), result, jnull(), vec![
        "Install changes device state; the installed APK's digest identifies the private host snapshot".into(),
        "Whether an existing package was replaced is unknown; replace_requested records only the adb install mode".into(),
    ], &host)
}

fn obs_uninstall_package(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "uninstall_adb_package";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "package"])?;
    let package = arg_str(map, "package").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    if !package_ok(package) { return err_of(fail_input(operation)); }
    let host = load_host(operation)?;
    let args = ["shell".into(), "pm".into(), "uninstall".into(), "--user".into(), "0".into(), package.into()];
    let captured = if host.direct {
        run_direct_raw(&host, operation, serial, &args, shell_limits(PACKAGE_LIST_MS, PULL_BYTES))
    } else {
        let ran = run_process(&host.binary, &adb_argv(serial, &args), ProcCtx { operation, timeout_ms: PACKAGE_LIST_MS, max_stdout: PULL_BYTES, volatile: true, version_probe: false })?;
        Ok(ran)
    }?;
    if captured.code != 0 {
        let combined = format!("{}\n{}", String::from_utf8_lossy(&captured.stdout), captured.stderr);
        if let Some(reason) = failure_reason(&combined) { return err_of(fail_unsupported(operation, serial, reason)); }
        classify_exit(operation, serial, None, &captured)?;
        return err_of(fail_unreadable());
    }
    let stdout = String::from_utf8_lossy(&captured.stdout);
    let (status, reason) = parse_package_change(&stdout);
    if status == "unknown" { return err_of(fail_unreadable()); }
    if status == "failure" { return err_of(fail_unsupported(operation, serial, reason.unwrap_or("uninstall failed"))); }
    let result = obj([("client", client_json(&host)), ("package_name", s(package)), ("serial", s(serial))]);
    finish(operation, obj([("package", s(package)), ("serial", s(serial))]), result, jnull(), vec![
        "Uninstall explicitly requests user 0 without data retention (-k); device enforcement is not independently verified".into(),
    ], &host)
}

fn obs_start_app(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "start_adb_app";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "package"])?;
    let package = arg_str(map, "package").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    if !package_ok(package) { return err_of(fail_input(operation)); }
    let host = load_host(operation)?;
    let (stdout, _, _) = shell_text(&host, operation, serial, &[
        "shell".into(), "cmd".into(), "package".into(), "resolve-activity".into(), "--brief".into(), "-c".into(), "android.intent.category.LAUNCHER".into(), package.into(),
    ], shell_limits(SHELL_MS, PM_PATH_BYTES))?;
    let Some(component) = parse_resolve_activity(&stdout) else {
        return err_of(fail_unsupported(operation, serial, &format!("No launcher activity is declared for {package}")));
    };
    run_am(&host, operation, serial, &["-n".into(), component.clone()], obj([
        ("client", client_json(&host)),
        ("component", s(&component)),
        ("package_name", s(package)),
        ("serial", s(serial)),
    ]), obj([("package", s(package)), ("serial", s(serial))]))
}

fn obs_start_activity(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "start_adb_activity";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "action", "data_uri", "component", "extras"])?;
    let action = arg_str(map, "action").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    if !action_ok(action) { return err_of(fail_input(operation)); }
    let data_uri = if arg_missing(map, "data_uri") { None } else { Some(arg_str(map, "data_uri").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?) };
    if let Some(data) = data_uri { if !data_uri_ok(data) { return err_of(fail_input(operation)); } }
    let component = if arg_missing(map, "component") { None } else { Some(arg_str(map, "component").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?) };
    if let Some(component) = component { if !component_ok(component) { return err_of(fail_input(operation)); } }
    let extras = if arg_missing(map, "extras") { Vec::new() } else { parse_extras(operation, map.get("extras"))? };
    let host = load_host(operation)?;
    let mut argv = vec!["-a".into(), action.into()];
    if let Some(data) = data_uri { argv.push("-d".into()); argv.push(data.into()); }
    if let Some(component) = component { argv.push("-n".into()); argv.push(component.into()); }
    let mut extra_json = Vec::new();
    for extra in &extras {
        let flag = match extra.kind.as_str() { "string" => "--es", "boolean" => "--ez", "int" => "--ei", "long" => "--el", "float" => "--ef", _ => return err_of(fail_input(operation) )};
        let command_value = if extra.kind == "int" { strip_int_zeros(&extra.value) } else { extra.value.clone() };
        argv.push(flag.into());
        argv.push(extra.key.clone());
        argv.push(command_value);
        extra_json.push(obj([("key", s(&extra.key)), ("type", s(&extra.kind)), ("value", s(&extra.value))]));
    }
    let mut parameters = vec![("action", s(action)), ("extras", arr(extra_json)), ("serial", s(serial))];
    if let Some(data) = data_uri { parameters.push(("data_uri", s(data))); }
    if let Some(component) = component { parameters.push(("component", s(component))); }
    run_am(&host, operation, serial, &argv, obj([
        ("action", s(action)),
        ("client", client_json(&host)),
        ("component", jopt_str(component)),
        ("data_uri", jopt_str(data_uri)),
        ("extras", arr(extras.iter().map(|extra| obj([("key", s(&extra.key)), ("type", s(&extra.kind)), ("value", s(&extra.value))])).collect::<Vec<_>>())),
        ("serial", s(serial)),
    ]), obj(parameters))
}

fn run_am(host: &Host, operation: &str, serial: &str, flags: &[String], base: crate::Json, parameters: crate::Json) -> Result<crate::Json, String> {
    let mut argv = vec!["shell".into(), "am".into(), "start".into(), "-W".into()];
    argv.extend(flags.iter().cloned());
    let captured = if host.direct {
        let ran = run_direct_raw(host, operation, serial, &argv, shell_limits(SHELL_MS, PM_PATH_BYTES))?;
        if ran.code != 0 {
            let stdout = String::from_utf8_lossy(&ran.stdout);
            let verdict = parse_am_start(&stdout, "");
            if ran.code == 1 && verdict.status == "refused" && verdict.started.is_some() {
                return err_of(fail_unsupported(operation, serial, verdict.reason.as_deref().unwrap_or("am start refused the intent")));
            }
            classify_exit(operation, serial, None, &ran)?;
            return err_of(fail_unreadable());
        }
        ran
    } else {
        let ran = run_process(&host.binary, &adb_argv(serial, &argv), ProcCtx { operation, timeout_ms: SHELL_MS, max_stdout: PM_PATH_BYTES, volatile: true, version_probe: false })?;
        if ran.code != 0 {
            let stdout = String::from_utf8_lossy(&ran.stdout);
            let verdict = parse_am_start(&stdout, "");
            if ran.code == 1 && verdict.status == "refused" && verdict.started.is_some() {
                return err_of(fail_unsupported(operation, serial, verdict.reason.as_deref().unwrap_or("am start refused the intent")));
            }
            classify_exit(operation, serial, None, &ran)?;
            return err_of(fail_unreadable());
        }
        ran
    };
    let stdout = String::from_utf8_lossy(&captured.stdout).into_owned();
    let verdict = parse_am_start(&stdout, &captured.stderr);
    if verdict.status == "refused" {
        return err_of(fail_unsupported(operation, serial, verdict.reason.as_deref().unwrap_or("am start refused the intent")));
    }
    let mut result = base;
    if let crate::Json::Obj(fields) = &mut result {
        fields.insert("reported_activity".into(), jopt_str(verdict.activity.as_deref()));
        fields.insert("reported_status".into(), jopt_str(verdict.reported.as_deref()));
        fields.insert("started_activity".into(), jopt_str(verdict.started.as_deref()));
    }
    let raw = obj([("stderr", s(&captured.stderr)), ("stdout", s(stdout))]);
    finish(operation, parameters, result, raw, vec![
        "Starting an activity changes device state; am start -W waits for launch completion but no lifecycle observation is captured".into(),
    ], host)
}

fn obs_stop_app(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "stop_adb_app";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "package"])?;
    let package = arg_str(map, "package").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    if !package_ok(package) { return err_of(fail_input(operation)); }
    let host = load_host(operation)?;
    shell_text(&host, operation, serial, &["shell".into(), "am".into(), "force-stop".into(), package.into()], shell_limits(SHELL_MS, PM_PATH_BYTES))?;
    let result = obj([("client", client_json(&host)), ("package_name", s(package)), ("serial", s(serial))]);
    finish(operation, obj([("package", s(package)), ("serial", s(serial))]), result, jnull(), vec![
        "Force-stop succeeds even for packages with no running process; it reports completion, not prior state".into(),
    ], &host)
}

fn obs_capture_screen(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "capture_adb_screen";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "output_directory"])?;
    let output = arg_str(map, "output_directory").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    let directory = prepare_dir(operation, output)?;
    let local = PathBuf::from(host_join(&directory, "screen.png"));
    if local.exists() { return err_of(fail_unreadable()); }
    let host = load_host(operation)?;
    let captured = run_adb(&host, operation, serial, &["exec-out".into(), "screencap".into(), "-p".into()], Limits { timeout_ms: SCREEN_MS, max_stdout: SCREEN_BYTES, volatile_output: true }, None)?;
    // Android screencap can prefix its binary stdout with a multi-display warning.
    // Accept only that known diagnostic, and validate the PNG independently.
    let mut captured = captured;
    let mut display_warning = None;
    if !captured.stdout.starts_with(b"\x89PNG\r\n\x1a\n") {
        if let Some(offset) = captured.stdout.windows(8).position(|bytes| bytes == b"\x89PNG\r\n\x1a\n") {
            let prefix = std::str::from_utf8(&captured.stdout[..offset]).map_err(|_| fail_unreadable().unwrap_err())?;
            if prefix.starts_with("[Warning] Multiple displays were found,") && prefix.ends_with('\n') && !prefix.contains('\0') {
                display_warning = Some(prefix.trim().to_owned());
                captured.stdout.drain(..offset);
            }
        }
    }
    let ihdr = match png_dimensions(&captured.stdout) {
        Some(pair) => pair,
        None => return err_of(fail_unreadable()),
    };
    let (width, height) = match png_structure(&captured.stdout) {
        Ok(pair) => pair,
        Err(_) => return err_of(fail_unreadable()),
    };
    if (width, height) != ihdr { return err_of(fail_unreadable()); }
    let stage = directory_temp(&directory, ".rea-screen-")?;
    let staged = stage.join("screen.png");
    fs::write(&staged, &captured.stdout).map_err(|_| fail_unreadable().unwrap_err())?;
    let mut fallback = false;
    if fs::hard_link(&staged, &local).is_err() {
        fallback = true;
        fs::OpenOptions::new().write(true).create_new(true).open(&local).and_then(|mut file| file.write_all(&captured.stdout)).map_err(|_| fail_unreadable().unwrap_err())?;
    }
    let _ = fs::remove_dir_all(&stage);
    let digest = hex(&sha256(&captured.stdout));
    let mut limitations = vec![
        "The capture is one frame at read time; no recording or interaction occurred".into(),
        "PNG signature, chunk framing, checksums, dimensions, and the deflate stream length and checksum are validated. The inflated bytes are not interpreted as pixels".into(),
    ];
    if let Some(warning) = display_warning { limitations.push(warning); }
    if fallback { limitations.push("The exclusive-create fallback makes the output path visible while its bytes are being written".into()); }
    let result = obj([
        ("bytes", num(captured.stdout.len() as u64)),
        ("client", client_json(&host)),
        ("height", num(u64::from(height))),
        ("local_path", s(local.display().to_string())),
        ("serial", s(serial)),
        ("sha256", s(digest)),
        ("width", num(u64::from(width))),
    ]);
    finish(operation, obj([("output_directory", s(output)), ("serial", s(serial))]), result, jnull(), limitations, &host)
}

fn directory_temp(parent: &str, prefix: &str) -> Result<PathBuf, String> {
    for salt in 0..1000u32 {
        let path = PathBuf::from(host_join(parent, &format!("{prefix}{}-{salt}", std::process::id())));
        if fs::create_dir(&path).is_ok() { return Ok(path); }
    }
    fail_unreadable().map(|_| PathBuf::new())
}

/// The built-in engine drives the device's own bugreport. The device runs its
/// bugreport service over the shell service and reports the archive it wrote;
/// the engine pulls that archive over the sync service into the caller's
/// output directory and digests it. Both services belong to the raw device
/// protocol the engine already speaks, so the engine needs no device-side
/// service that the protocol does not expose. When the device does not offer
/// the service, or offers it and refuses, the refusal names that device.
fn direct_bugreport(operation: &str, serial: &str, output: &str, directory: &str, host: &Host) -> Result<crate::Json, String> {
    let mut session = open_session(serial).map_err(|error| device_fault(operation, serial, "connect", error))?;
    session.pipe.arm_io(Duration::from_millis(BUGREPORT_MS));
    let ran = session.shell("bugreportz").map_err(|error| device_fault(operation, serial, "bugreport", error))?;
    let parsed = parse_bugreportz(&ran.stdout);
    let Some(device_path) = parsed.path else {
        // The device answered without an archive. Its own words name the blocker.
        let reported = if !parsed.fail.is_empty() { parsed.fail.clone() } else { ran.stderr.trim().to_string() };
        let absent = ran.code == 127 || reported.contains("not found") || reported.contains("No such file");
        if absent {
            let detail = if reported.is_empty() { format!("the device ran no bugreport service (exit code {})", ran.code) } else { reported };
            return err_of(fail_device_capability(operation, serial, "bugreportz", &detail));
        }
        return err_of(fail_device_report(operation, serial, ran.code as i32, &reported));
    };
    if check_abs(&device_path).is_err() {
        return err_of(fail_device_report(operation, serial, ran.code as i32, &format!("the device reported a non-absolute archive path {device_path}")));
    }
    let stage = directory_temp(directory, ".rea-bugreport-")?;
    let archive_name = host_file_name(&device_path).unwrap_or_else(|_| "bugreport.zip".to_string());
    let archive = stage.join(&archive_name);
    if let Err(error) = stream_pull(&mut session, &device_path, &archive) {
        let _ = fs::remove_dir_all(&stage);
        return err_of(fail_device_unreachable(operation, serial, "pull", &error));
    }
    if let Err(error) = zip_structure_file(&archive) {
        let _ = fs::remove_dir_all(&stage);
        return err_of(fail_device_report(operation, serial, 0, &format!("the device's archive is not a readable zip: {error}")));
    }
    let published = match publish_unique(&archive, directory) {
        Ok(path) => path,
        Err(_) => { let _ = fs::remove_dir_all(&stage); return err_of(fail_unreadable()); }
    };
    let (bytes, digest) = hash_path(&published)?;
    let _ = fs::remove_dir_all(&stage);
    let result = obj([
        ("adb_reported_path", s(&device_path)),
        ("bytes", num(bytes)),
        ("client", client_json(host)),
        ("local_path", s(published.display().to_string())),
        ("serial", s(serial)),
        ("sha256", s(digest)),
    ]);
    let raw = obj([("bugreportz_stderr", s(&ran.stderr)), ("bugreportz_stdout", s(&ran.stdout))]);
    finish(operation, obj([("output_directory", s(output)), ("serial", s(serial))]), result, raw, vec![
        "The archive is device-generated: dumpstate, dumpsys, and logcat content is the device's own report".into(),
        "The built-in engine drives the device's bugreport service over the shell service and pulls the archive over the sync service; no external adb binary ran".into(),
    ], host)
}

fn obs_collect_bugreport(args: &crate::Json) -> Result<crate::Json, String> {
    let operation = "collect_adb_bugreport";
    let map = object(args).map_err(|_| fail_input(operation).unwrap_err())?;
    let serial = require_serial(operation, map, &["serial", "output_directory"])?;
    let output = arg_str(map, "output_directory").map_err(|_| err_of::<()>(fail_input(operation)).unwrap_err())?;
    let directory = prepare_dir(operation, output)?;
    let host = load_host(operation)?;
    if host.direct {
        return direct_bugreport(operation, serial, output, &directory, &host);
    }
    let stage = directory_temp(&directory, ".rea-bugreport-")?;
    let captured = run_adb(&host, operation, serial, &["bugreport".into(), stage.display().to_string()], Limits { timeout_ms: BUGREPORT_MS, max_stdout: BUGREPORT_BYTES, volatile_output: false }, None)?;
    let stdout = String::from_utf8_lossy(&captured.stdout);
    let reported = stdout.trim().lines().find_map(|line| line.trim_end_matches('\r').strip_prefix("Bug report copied to ").map(|path| path.to_string()));
    let Some(reported) = reported else {
        let _ = fs::remove_dir_all(&stage);
        return err_of(fail_unreadable());
    };
    let reported_path = PathBuf::from(if Path::new(&reported).is_absolute() { reported.clone() } else { host_resolve(&reported) });
    let Some(parent) = reported_path.parent() else {
        let _ = fs::remove_dir_all(&stage);
        return err_of(fail_unreadable());
    };
    if !same_directory(parent, &stage) {
        let _ = fs::remove_dir_all(&stage);
        return err_of(fail_unreadable());
    }
    let meta = fs::symlink_metadata(&reported_path).map_err(|_| fail_unreadable().unwrap_err())?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        let _ = fs::remove_dir_all(&stage);
        return err_of(fail_unreadable());
    }
    let published = match publish_unique(&reported_path, &directory) {
        Ok(path) => path,
        Err(_) => { let _ = fs::remove_dir_all(&stage); return err_of(fail_unreadable()); }
    };
    let (bytes, digest) = hash_path(&published)?;
    if fs::remove_dir_all(&stage).is_err() { return err_of(fail_unreadable()); }
    let result = obj([
        ("adb_reported_path", s(&reported)),
        ("bytes", num(bytes)),
        ("client", client_json(&host)),
        ("local_path", s(published.display().to_string())),
        ("serial", s(serial)),
        ("sha256", s(digest)),
    ]);
    finish(operation, obj([("output_directory", s(output)), ("serial", s(serial))]), result, jnull(), vec![
        "The archive is device-generated: dumpstate, dumpsys, and logcat content is the device's own report".into(),
    ], &host)
}

fn receipt_array_len(value: &crate::Json, key: &str) -> Option<u64> {
    value.get(key).ok()?.array().ok().map(|items| items.len() as u64)
}

fn receipt_u64(value: &crate::Json, key: &str) -> Option<u64> {
    match value.get(key).ok()? {
        crate::Json::Num(text) => text.parse().ok(),
        _ => None,
    }
}

fn receipt_sum_bytes(value: &crate::Json, array_key: &str) -> Option<u64> {
    let items = value.get(array_key).ok()?.array().ok()?;
    let mut total = 0u64;
    for item in items {
        total = total.saturating_add(receipt_u64(item, "bytes")?);
    }
    Some(total)
}

fn adb_capture_counts(tool: &str, value: &crate::Json) -> crate::health_receipt::CaptureCounts {
    let body = value.get("normalized_result").unwrap_or(value);
    let mut counts = crate::health_receipt::CaptureCounts::default();
    match tool {
        "inspect_adb_client" => counts.operations = receipt_array_len(body, "capabilities"),
        "list_adb_devices" => counts.operations = receipt_array_len(body, "devices"),
        "inspect_adb_device" => counts.operations = receipt_u64(body, "property_count"),
        "list_adb_packages" => counts.operations = receipt_array_len(body, "packages"),
        "read_adb_logcat" => {
            counts.events = receipt_array_len(body, "lines");
            counts.bytes = receipt_u64(body, "total_bytes");
        }
        "list_adb_processes" => counts.operations = receipt_array_len(body, "processes"),
        "list_adb_features" => counts.operations = receipt_array_len(body, "features"),
        "list_adb_services" => counts.operations = receipt_array_len(body, "services"),
        "list_adb_directory" => counts.operations = receipt_array_len(body, "entries"),
        "inspect_adb_window" => {
            counts.operations = receipt_array_len(body, "focus_contexts");
            counts.events = receipt_array_len(body, "observed_lines");
        }
        "resolve_adb_packages" => counts.operations = receipt_array_len(body, "matches"),
        "capture_adb_screen" => {
            counts.bytes = receipt_u64(body, "bytes");
            counts.frames = counts.bytes.map(|_| 1);
        }
        "pull_adb_file" | "push_adb_file" | "collect_adb_bugreport" | "install_adb_package" => {
            counts.bytes = receipt_u64(body, "bytes");
            counts.operations = Some(1);
        }
        "pull_adb_package" => {
            counts.operations = receipt_array_len(body, "artifacts");
            counts.bytes = receipt_sum_bytes(body, "artifacts");
        }
        "connect_adb_device"
        | "pair_adb_device"
        | "inspect_adb_package"
        | "inspect_adb_display"
        | "read_adb_setting"
        | "uninstall_adb_package"
        | "start_adb_app"
        | "start_adb_activity"
        | "stop_adb_app"
        | "get_adb_appops"
        | "request_adb_all_files_access"
        | "request_adb_document_tree" => counts.operations = Some(1),
        _ => {}
    }
    counts
}
