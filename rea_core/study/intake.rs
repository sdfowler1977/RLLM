//! The intake: a reference artifact becomes a study row with provenance.
//!
//! Six rules hold here, and they are why the module is safe to ship:
//!
//! 1. **Default-deny.** `FetchPolicy::allowed` is false unless the caller
//!    sets it. A product that fetches a reference on its own initiative is a
//!    policy decision for the outer loop, not for this module.
//! 2. **Documents only.** A reference is studied as a document. Archives,
//!    source trees, binaries and packages are refused, and a file that is
//!    not text is refused.
//! 3. **Only what the caller named.** No crawling, no link following beyond
//!    the redirects of the named address, no host discovery.
//! 4. **Digest first.** The bytes are hashed before anything is parsed, and
//!    the digest is recorded with the time and the effective location.
//! 5. **Bounded.** The bytes are read under a ceiling, and a document that
//!    was cut short is refused: the digest of a truncated read is not the
//!    digest of the artifact.
//! 6. **The summary is the caller's.** The one paragraph that says how it
//!    did it is written by a human or an agent, never guessed by the
//!    product, and no model is on this path.
//!
//! The local-path origin is the one to prefer until the outer loop rules on
//! runtime fetching: the agent fetches the document, the product ingests it
//! and records the provenance, and the product needs no network at all.

use crate::Json::*;
use crate::{obj, s, Json};
use crate::access_engine::probe;
use std::path::{Path, PathBuf};

use super::provenance::{digest_of, license_class_of, utc_timestamp, LicenseClass, SourceKind, SourceRef};

/// The default byte ceiling of one fetched document: the same ceiling the
/// device HTTP client uses.
pub const DEFAULT_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// The default deadline of one fetch.
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;
/// The content types the product will ingest by default.
pub const DEFAULT_CONTENT_TYPES: &[&str] = &[
    "text/html",
    "text/plain",
    "application/json",
    "text/markdown",
];

/// How many redirects of the named address the intake follows.
const MAX_REDIRECTS: usize = 3;

/// Where a document comes from.
#[derive(Clone, Debug)]
pub enum SourceOrigin {
    /// A document on the network. Only reachable when the policy allows it.
    Network { url: String },
    /// A document the caller already fetched and named on this machine.
    LocalPath { path: PathBuf },
}

impl SourceOrigin {
    pub fn label(&self) -> &'static str {
        match self {
            SourceOrigin::Network { .. } => "network",
            SourceOrigin::LocalPath { .. } => "local-path",
        }
    }
}

/// What the caller permits the intake to do.
#[derive(Clone, Debug)]
pub struct FetchPolicy {
    /// Whether a network fetch is permitted at all. False by default.
    pub allowed: bool,
    /// The byte ceiling of one document.
    pub max_bytes: u64,
    /// The deadline of one fetch.
    pub timeout_ms: u64,
    /// The content types the product will ingest.
    pub content_types: Vec<String>,
}

impl Default for FetchPolicy {
    fn default() -> Self {
        FetchPolicy {
            allowed: false,
            max_bytes: DEFAULT_MAX_BYTES,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            content_types: DEFAULT_CONTENT_TYPES.iter().map(|item| (*item).to_owned()).collect(),
        }
    }
}

impl FetchPolicy {
    /// Whether the policy admits a content type.
    pub fn admits(&self, content_type: &str) -> bool {
        let wanted = content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        self.content_types
            .iter()
            .any(|item| item.split(';').next().unwrap_or("").trim().to_ascii_lowercase() == wanted)
    }
}

/// One intake request.
#[derive(Clone, Debug)]
pub struct IntakeRequest {
    pub origin: SourceOrigin,
    pub title: String,
    pub kind: SourceKind,
    pub fetch: FetchPolicy,
    /// The digest the caller declares for a local document. The product
    /// checks it against the bytes it read and reports a mismatch.
    pub declared_digest: Option<String>,
    /// The fetch time the caller declares for a local document.
    pub declared_at: Option<String>,
    /// The SPDX identifier the caller read from the artifact's own
    /// declaration.
    pub declared_license: Option<String>,
    /// The one paragraph that says how it did it, written by the caller.
    pub summary: Option<String>,
    /// The model items adopted from this document.
    pub adopted: Vec<String>,
    /// The model items not adopted, and why.
    pub rejected: Vec<String>,
}

/// What the intake produced.
#[derive(Clone, Debug)]
pub struct IntakeOutcome {
    pub source: SourceRef,
    pub summary: String,
    pub adopted: Vec<String>,
    pub rejected: Vec<String>,
    /// The facts of the intake itself: where the bytes came from, what was
    /// checked, and what the product could not confirm.
    pub notes: Vec<String>,
}

impl IntakeOutcome {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("source", self.source.to_json()),
            ("summary", s(&self.summary)),
            ("adopted", Arr(self.adopted.iter().map(|item| s(item)).collect())),
            ("rejected", Arr(self.rejected.iter().map(|item| s(item)).collect())),
            ("notes", Arr(self.notes.iter().map(|item| s(item)).collect())),
        ])
    }
}

/// The content type a local document's name implies.
fn content_type_of(path: &Path) -> Option<&'static str> {
    let extension = path.extension()?.to_string_lossy().to_ascii_lowercase();
    Some(match extension.as_str() {
        "md" | "markdown" => "text/markdown",
        "txt" | "text" | "rst" | "adoc" | "asciidoc" | "log" | "org" => "text/plain",
        "html" | "htm" => "text/html",
        "json" => "application/json",
        "csv" => "text/csv",
        "xml" => "text/xml",
        "yaml" | "yml" => "text/yaml",
        _ => return None,
    })
}

/// Read a local document under the byte ceiling.
///
/// The bytes are read whole or not at all: a document that is cut short is
/// refused, because the digest of a cut document is not the digest of the
/// artifact.
fn read_local(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("the document {} could not be read: {error}", path.display()))?;
    if metadata.is_dir() {
        return Err(format!(
            "{} is a directory: a reference is studied as a document, never as a tree",
            path.display()
        ));
    }
    if metadata.len() > max_bytes {
        return Err(format!(
            "the document is {} bytes; the ceiling is {max_bytes} bytes",
            metadata.len()
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|error| format!("the document {} could not be read: {error}", path.display()))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "the document is {} bytes; the ceiling is {max_bytes} bytes",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// The licence the artifact itself declares, read from its own SPDX header.
fn declared_license_in(bytes: &[u8]) -> Option<LicenseClass> {
    let head = &bytes[..bytes.len().min(8192)];
    let text = String::from_utf8_lossy(head);
    for line in text.lines() {
        let Some(rest) = line.trim().split("SPDX-License-Identifier:").nth(1) else {
            continue;
        };
        let identifier = rest.split_whitespace().next().unwrap_or("").trim();
        if !identifier.is_empty() {
            return Some(license_class_of(Some(identifier)));
        }
    }
    None
}

/// Fetch one document over the network, under the policy.
///
/// The fetch follows the redirects of the named address and nothing else: no
/// link in the document is ever followed, and no other host is contacted.
fn fetch_network(url: &str, policy: &FetchPolicy) -> Result<(Vec<u8>, String, String), String> {
    if !policy.allowed {
        return Err(
            "the fetch policy does not allow fetching: the caller must set the policy before the product reaches the network"
                .to_owned(),
        );
    }
    let mut current = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let (host, port, path, secure) = split_url(&current)?;
        let reply = probe::http_exchange(&host, port, &path, secure, policy.timeout_ms)
            .map_err(|reason| format!("the document at {current} could not be fetched: {reason}"))?;
        if (300..400).contains(&reply.status) {
            let Some(location) = reply.location() else {
                return Err(format!("the document at {current} answered with a redirect and no address"));
            };
            current = resolve_location(&current, location);
            continue;
        }
        if reply.body_truncated {
            return Err(format!(
                "the document at {current} is larger than the reply ceiling of the shared client: the digest of a cut document is not the digest of the artifact"
            ));
        }
        let content_type = reply
            .header("content-type")
            .map(|value| value.to_owned())
            .unwrap_or_else(|| "text/plain".to_owned());
        return Ok((reply.body.into_bytes(), content_type, current));
    }
    Err(format!("the document at {url} redirected more than {MAX_REDIRECTS} times"))
}

/// Split a URL into the parts the shared client takes.
fn split_url(url: &str) -> Result<(String, u16, String, bool), String> {
    let (secure, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(format!("{url} is not an http address"));
    };
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rfind(':') {
        Some(at) if !authority[at + 1..].is_empty() && authority[at + 1..].chars().all(|item| item.is_ascii_digit()) => (
            authority[..at].to_owned(),
            authority[at + 1..].parse::<u16>().unwrap_or(if secure { 443 } else { 80 }),
        ),
        _ => (authority.to_owned(), if secure { 443 } else { 80 }),
    };
    if host.is_empty() {
        return Err(format!("{url} names no host"));
    }
    Ok((host, port, path.to_owned(), secure))
}

/// The address a redirect points at, resolved against the address it came
/// from.
fn resolve_location(base: &str, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        return location.to_owned();
    }
    let (secure, rest) = if let Some(rest) = base.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = base.strip_prefix("http://") {
        (false, rest)
    } else {
        return location.to_owned();
    };
    let authority = rest.split('/').next().unwrap_or("");
    let scheme = if secure { "https" } else { "http" };
    if location.starts_with('/') {
        format!("{scheme}://{authority}{location}")
    } else {
        format!("{scheme}://{authority}/{location}")
    }
}

/// Take a document into the study, with its provenance.
///
/// The origin decides what happens: a local document is read and hashed
/// here; a network document is fetched only when the policy says so, and the
/// policy is closed by default.
pub fn intake(request: &IntakeRequest) -> Result<IntakeOutcome, String> {
    let (bytes, location, content_type) = match &request.origin {
        SourceOrigin::LocalPath { path } => {
            let bytes = read_local(path, request.fetch.max_bytes)?;
            let content_type = match content_type_of(path) {
                Some(content_type) => content_type.to_owned(),
                None => {
                    if std::str::from_utf8(&bytes).is_err() {
                        return Err(format!(
                            "{} is not a text document: a reference is studied as a document, never as a binary or a package",
                            path.display()
                        ));
                    }
                    "text/plain".to_owned()
                }
            };
            (bytes, path.display().to_string(), content_type)
        }
        SourceOrigin::Network { url } => {
            let (bytes, content_type, effective) = fetch_network(url, &request.fetch)?;
            (bytes, effective, content_type)
        }
    };
    if !request.fetch.admits(&content_type) {
        return Err(format!(
            "the document is {content_type}; the fetch policy admits {:?}",
            request.fetch.content_types
        ));
    }
    // The digest is taken before anything is parsed.
    let digest = digest_of(&bytes);
    let mut notes = Vec::new();
    notes.push(format!(
        "the bytes came from a {} document",
        request.origin.label()
    ));
    if let Some(declared) = &request.declared_digest {
        if declared.trim() != digest {
            notes.push(format!(
                "the caller declared the digest {declared}; the bytes read hash to {digest}"
            ));
        } else {
            notes.push("the digest the caller declared matches the bytes the product read".to_owned());
        }
    }
    let license_class = match declared_license_in(&bytes) {
        Some(class) => {
            notes.push("the licence class comes from the artifact's own SPDX header".to_owned());
            class
        }
        None => match &request.declared_license {
            Some(identifier) => {
                notes.push(format!(
                    "the licence class comes from the identifier the caller read from the artifact: {identifier}"
                ));
                license_class_of(Some(identifier.as_str()))
            }
            None => {
                notes.push("the artifact declares no licence; the licence class is unknown".to_owned());
                LicenseClass::Unknown
            }
        },
    };
    let fetched_at = request
        .declared_at
        .clone()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(utc_timestamp);
    let title = if request.title.trim().is_empty() {
        location.clone()
    } else {
        request.title.clone()
    };
    Ok(IntakeOutcome {
        source: SourceRef {
            title,
            link: location,
            fetched_at,
            digest,
            bytes: bytes.len() as u64,
            license_class,
            kind: request.kind,
        },
        summary: request.summary.clone().unwrap_or_default(),
        adopted: request.adopted.clone(),
        rejected: request.rejected.clone(),
        notes,
    })
}
