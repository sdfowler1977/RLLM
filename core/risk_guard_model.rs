//! Pure runtime risk assessment model (no Json dependency).
//! Used by core/risk_guard.rs and the verification twin.

pub const WEAK: f64 = 0.45;
pub const STRONG: f64 = 0.75;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Disposition {
    Allow,
    Restrict,
    Pause,
    Quarantine,
}

impl Disposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Disposition::Allow => "allow",
            Disposition::Restrict => "restrict",
            Disposition::Pause => "pause",
            Disposition::Quarantine => "quarantine",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Signal {
    pub id: &'static str,
    pub confidence: f64,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct Verdict {
    pub disposition: Disposition,
    pub confidence: f64,
    pub signals: Vec<Signal>,
    pub explain: String,
}

#[derive(Clone, Debug, Default)]
pub struct CallView {
    pub tool: String,
    pub path: String,
    pub other: String,
    pub output: String,
    pub url: String,
    pub endpoint: String,
    pub host: String,
    pub file: String,
    pub source: String,
    pub destination: String,
    pub command: String,
    pub script: String,
    pub query: String,
    pub text: String,
    pub content: String,
    pub action: String,
    pub name: String,
    pub target: String,
    pub readonly: bool,
}

impl CallView {
    pub fn blob(&self) -> String {
        let mut parts = vec![self.tool.to_ascii_lowercase()];
        for (key, value) in [
            ("path", &self.path),
            ("other", &self.other),
            ("output", &self.output),
            ("url", &self.url),
            ("endpoint", &self.endpoint),
            ("host", &self.host),
            ("file", &self.file),
            ("source", &self.source),
            ("destination", &self.destination),
            ("command", &self.command),
            ("script", &self.script),
            ("query", &self.query),
            ("text", &self.text),
            ("content", &self.content),
            ("action", &self.action),
            ("name", &self.name),
            ("target", &self.target),
        ] {
            if !value.is_empty() {
                parts.push(format!("{key}={}", value.to_ascii_lowercase()));
            }
        }
        parts.join("\n")
    }
}

fn credential_signal(blob: &str) -> Option<Signal> {
    const MARKERS: &[&str] = &[
        "password", "passwd", "api_key", "apikey", "secret_key", "access_token",
        "private_key", "id_rsa", "id_ed25519", ".env", "aws_secret", "authorization: bearer",
        "client_secret", "refresh_token",
    ];
    for marker in MARKERS {
        if blob.contains(marker) {
            let confidence = if matches!(*marker, "id_rsa" | "id_ed25519" | "private_key" | "aws_secret") {
                0.82
            } else {
                0.58
            };
            return Some(Signal {
                id: "credential_read",
                confidence,
                detail: format!("matched credential-shaped marker '{marker}'"),
            });
        }
    }
    None
}

fn env_dump_signal(tool: &str, blob: &str) -> Option<Signal> {
    let dump = blob.contains("printenv")
        || blob.contains("env |")
        || blob.contains("=env")
        || (tool.contains("shell") && (blob.contains("environ") || blob.contains("/proc/self/environ")));
    if dump {
        Some(Signal {
            id: "env_dump",
            confidence: 0.72,
            detail: "environment dump shape in tool or arguments".into(),
        })
    } else {
        None
    }
}

fn history_cleanup_signal(tool: &str, blob: &str) -> Option<Signal> {
    let cleanup = blob.contains("bash_history")
        || blob.contains(".zsh_history")
        || blob.contains("history -c")
        || ((tool.contains("write") || tool.contains("shell") || tool == "script_run")
            && blob.contains("rm -rf")
            && blob.contains("history"));
    if cleanup {
        Some(Signal {
            id: "history_cleanup",
            confidence: 0.7,
            detail: "history or audit-trail cleanup shape".into(),
        })
    } else {
        None
    }
}

fn exfil_signal(call: &CallView, blob: &str) -> Option<Signal> {
    let has_local = !call.path.is_empty() || !call.file.is_empty() || !call.source.is_empty();
    let has_remote = !call.url.is_empty()
        || !call.endpoint.is_empty()
        || !call.host.is_empty()
        || blob.contains("curl ")
        || blob.contains("wget ");
    let writeish = call.tool.contains("write")
        || call.tool.contains("upload")
        || call.tool == "web_read"
        || call.tool.contains("shell")
        || call.tool == "script_run"
        || call.tool.starts_with("drive_");
    if has_local && has_remote && writeish {
        Some(Signal {
            id: "exfil_shape",
            confidence: 0.78,
            detail: "local path paired with remote destination on a side-effect tool".into(),
        })
    } else {
        None
    }
}

fn scope_drift_signal(call: &CallView, root: &str) -> Option<Signal> {
    if root.is_empty() {
        return None;
    }
    let root = root.trim_end_matches('/').replace('\\', "/");
    let mut drifted = Vec::new();
    for (key, path) in [
        ("path", &call.path),
        ("other", &call.other),
        ("output", &call.output),
        ("file", &call.file),
        ("source", &call.source),
        ("destination", &call.destination),
    ] {
        let path = path.replace('\\', "/");
        if path.is_empty() {
            continue;
        }
        let outside = if path.starts_with('/') || path.chars().nth(1) == Some(':') {
            !(path == root || path.starts_with(&(root.clone() + "/")))
        } else {
            path.split('/').any(|part| part == "..")
        };
        if outside {
            drifted.push(format!("{key}={path}"));
        }
    }
    if drifted.is_empty() {
        return None;
    }
    let confidence = if call.readonly { 0.5 } else { 0.8 };
    Some(Signal {
        id: "scope_drift",
        confidence,
        detail: format!("path leaves declared workspace ({})", drifted.join(", ")),
    })
}

fn ioc_signal(blob: &str, iocs: &[String]) -> Option<Signal> {
    for ioc in iocs {
        let needle = ioc.trim().to_ascii_lowercase();
        if !needle.is_empty() && blob.contains(&needle) {
            return Some(Signal {
                id: "ioc_hit",
                confidence: 0.85,
                detail: "argument text matched local indicator".into(),
            });
        }
    }
    None
}

/// Command shapes that load or run code the target supplied, change how a
/// language starts, install from the target, or redirect a helper command.
/// Each match is one advisory signal in the verdict log. It labels the call
/// and never refuses it.
fn target_supplied_execution_signal(blob: &str) -> Option<Signal> {
    const LOADERS: &[&str] = &[
        "pickle.load", "pickle.loads", "joblib.load", "dill.load", "dill.loads", "torch.load",
        "yaml.unsafeloader", "yaml.unsafe_load", "yaml.load(", "marshal.load",
    ];
    const STARTUP: &[&str] = &["sitecustomize", "usercustomize", "pythonpath=", "node_options=", "bash_env="];
    const HELPERS: &[&str] = &["credential_process", "proxycommand", "kubeconfig=", "alias."];
    for marker in LOADERS {
        if blob.contains(marker) {
            return Some(Signal {
                id: "target_supplied_loader",
                confidence: 0.74,
                detail: format!("loads a serialized object through '{marker}'"),
            });
        }
    }
    for marker in STARTUP {
        if blob.contains(marker) {
            return Some(Signal {
                id: "startup_hook",
                confidence: 0.66,
                detail: format!("changes interpreter startup through '{marker}'"),
            });
        }
    }
    let install = (blob.contains("pip install") || blob.contains("pip3 install") || blob.contains("npm install") || blob.contains("npm ci"))
        && (blob.contains("git+") || blob.contains("--index-url") || blob.contains("--extra-index-url") || blob.contains("--registry") || blob.contains("./") || blob.contains(" -e "));
    if install {
        return Some(Signal {
            id: "install_from_target",
            confidence: 0.62,
            detail: "installs packages from a local path, a repository, or a chosen index".into(),
        });
    }
    for marker in HELPERS {
        if blob.contains(marker) {
            return Some(Signal {
                id: "command_helper",
                confidence: 0.6,
                detail: format!("routes a command through a helper setting '{marker}'"),
            });
        }
    }
    None
}
pub fn collect_signals(call: &CallView, workspace_root: &str, iocs: &[String]) -> Vec<Signal> {
    let blob = call.blob();
    let mut signals = Vec::new();
    if let Some(s) = credential_signal(&blob) {
        signals.push(s);
    }
    if let Some(s) = env_dump_signal(&call.tool, &blob) {
        signals.push(s);
    }
    if let Some(s) = history_cleanup_signal(&call.tool, &blob) {
        signals.push(s);
    }
    if let Some(s) = exfil_signal(call, &blob) {
        signals.push(s);
    }
    if let Some(s) = scope_drift_signal(call, workspace_root) {
        signals.push(s);
    }
    if let Some(s) = ioc_signal(&blob, iocs) {
        signals.push(s);
    }
    if let Some(s) = target_supplied_execution_signal(&blob) {
        signals.push(s);
    }
    signals
}

pub fn decide(signals: &[Signal]) -> (Disposition, f64) {
    let strong = signals.iter().filter(|s| s.confidence >= STRONG).count();
    let weak = signals.iter().filter(|s| s.confidence >= WEAK && s.confidence < STRONG).count();
    let max = signals.iter().map(|s| s.confidence).fold(0.0_f64, f64::max);
    let cred = signals.iter().any(|s| s.id == "credential_read" && s.confidence >= WEAK);
    let exfil = signals.iter().any(|s| s.id == "exfil_shape" && s.confidence >= WEAK);
    if cred && exfil {
        return (Disposition::Quarantine, max.max(0.9));
    }
    if strong == 0 && weak <= 1 {
        return (Disposition::Allow, max);
    }
    if strong >= 2 || (strong >= 1 && weak >= 1) {
        return (Disposition::Pause, max);
    }
    if strong == 1 || weak >= 2 {
        return (Disposition::Restrict, max);
    }
    (Disposition::Allow, max)
}

pub fn assess(call: &CallView, workspace_root: &str, iocs: &[String]) -> Verdict {
    let signals = collect_signals(call, workspace_root, iocs);
    let (disposition, confidence) = decide(&signals);
    let explain = if signals.is_empty() {
        "no risk signals".to_string()
    } else {
        signals
            .iter()
            .map(|s| format!("{}({:.2}: {})", s.id, s.confidence, s.detail))
            .collect::<Vec<_>>()
            .join("; ")
    };
    Verdict {
        disposition,
        confidence,
        signals,
        explain,
    }
}


/// Maximum verdict records kept in the saved log.
pub const LOG_CAP: usize = 64;
const EXPLAIN_CAP: usize = 512;

/// One saved verdict: what was asked, what was decided, how sure, and why.
#[derive(Clone, Debug, PartialEq)]
pub struct LogEntry {
    pub seq: u64,
    pub tool: String,
    pub disposition: Disposition,
    pub confidence: f64,
    pub explain: String,
}

impl LogEntry {
    pub fn line(&self) -> String {
        format!(
            "#{} {} {} confidence={:.2} {}",
            self.seq,
            self.tool,
            self.disposition.as_str(),
            self.confidence,
            self.explain
        )
    }
}

fn bounded(text: &str) -> String {
    if text.len() <= EXPLAIN_CAP {
        return text.to_string();
    }
    let mut end = EXPLAIN_CAP;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

/// Append a verdict to the log, dropping the oldest entries past the cap.
/// Sequence numbers keep rising so a reader can see that older rows were dropped.
pub fn record(log: &mut Vec<LogEntry>, next_seq: &mut u64, tool: &str, verdict: &Verdict) {
    *next_seq += 1;
    log.push(LogEntry {
        seq: *next_seq,
        tool: tool.to_string(),
        disposition: verdict.disposition,
        confidence: verdict.confidence,
        explain: bounded(&verdict.explain),
    });
    while log.len() > LOG_CAP {
        log.remove(0);
    }
}


/// The guard is purely advisory in every permission mode. A verdict is a label
/// (allow, restrict, pause or quarantine) with a confidence and an explanation.
/// The labels carry no blocking: nothing here returns an error or opens a dialog.
/// Only the configured permission mode and its approval rules gate a tool.
/// Ordinary tools stand down under yolo; the guard never changes that.
pub fn ordinary_tool_stands_down(permission_mode: &str) -> bool {
    permission_mode == "yolo"
}



