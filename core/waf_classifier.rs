//! Passive WAF classification for already-recorded HTTP responses.
//!
//! Pure, deterministic, passive-only classifier (`policy_version = "waf-passive-v1"`).
//! Inspects only already-recorded response status, response headers, response cookie names,
//! and a bounded response body prefix (<= 64 KiB). Performs zero network or filesystem I/O
//! and NEVER copies dynamic header values, cookie values, or response body text into stored
//! signal evidence.

use std::collections::BTreeSet;

/// Fixed classification policy version.
pub const POLICY_VERSION: &str = "waf-passive-v1";

/// Maximum response body bytes scanned for passive signatures (64 KiB).
pub const MAX_BODY_PREFIX: usize = 64 * 1024;

/// Only these HTTP blocking/challenge/rate-limit statuses enter classification.
pub const ELIGIBLE_STATUSES: &[u16] = &[403, 405, 406, 429, 451, 503];

/// Known vendor family descriptor: `(stable vendor id, display name)`.
pub const VENDORS: &[(&str, &str)] = &[
    ("cloudflare", "Cloudflare"),
    ("aws-waf", "AWS WAF"),
    ("akamai", "Akamai"),
    ("imperva", "Imperva"),
    ("modsecurity-crs", "ModSecurity / CRS"),
    ("safeline", "SafeLine / 雷池"),
    ("alibaba-cloud-waf", "Alibaba Cloud WAF"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignalKind {
    /// Vendor identity header or cookie: corroborates a signature and adds weight,
    /// but can NEVER classify a response on its own.
    Identity,
    /// Authoritative interception/action header indicating a block.
    ActionBlock,
    /// Authoritative interception/action header indicating a challenge/captcha.
    ActionChallenge,
    /// Vendor-specific block-page body signature.
    SignatureBlock,
    /// Vendor-specific challenge/captcha body signature.
    SignatureChallenge,
}

impl SignalKind {
    fn is_interception(self) -> bool {
        !matches!(self, SignalKind::Identity)
    }

    fn is_challenge(self) -> bool {
        matches!(self, SignalKind::ActionChallenge | SignalKind::SignatureChallenge)
    }
}

#[derive(Clone, Copy, Debug)]
struct SignalSpec {
    id: &'static str,
    vendor: &'static str,
    evidence: &'static str,
    weight_bp: u16,
    kind: SignalKind,
}

/// Complete catalog of fixed passive WAF signals.
/// Every emitted or imported signal MUST match an entry here, guaranteeing that
/// dynamic header values, cookie values, and response text never enter stored evidence.
const SIGNAL_CATALOG: &[SignalSpec] = &[
    // Cloudflare
    SignalSpec {
        id: "cf_header_server",
        vendor: "cloudflare",
        evidence: "response server header indicates Cloudflare",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "cf_header_ray",
        vendor: "cloudflare",
        evidence: "response includes cf-ray header",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "cf_header_mitigated_block",
        vendor: "cloudflare",
        evidence: "response cf-mitigated header indicates block",
        weight_bp: 80,
        kind: SignalKind::ActionBlock,
    },
    SignalSpec {
        id: "cf_header_mitigated_challenge",
        vendor: "cloudflare",
        evidence: "response cf-mitigated header indicates challenge",
        weight_bp: 80,
        kind: SignalKind::ActionChallenge,
    },
    SignalSpec {
        id: "cf_body_attention_required",
        vendor: "cloudflare",
        evidence: "response body matches Cloudflare Attention Required block page",
        weight_bp: 70,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "cf_body_blocked",
        vendor: "cloudflare",
        evidence: "response body matches Cloudflare blocked request page",
        weight_bp: 70,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "cf_body_ray_id",
        vendor: "cloudflare",
        evidence: "response body includes Cloudflare Ray ID block footer",
        weight_bp: 65,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "cf_body_rate_limit",
        vendor: "cloudflare",
        evidence: "response body matches Cloudflare rate-limit block page",
        weight_bp: 70,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "cf_body_challenge_platform",
        vendor: "cloudflare",
        evidence: "response body includes Cloudflare challenge platform marker",
        weight_bp: 75,
        kind: SignalKind::SignatureChallenge,
    },
    SignalSpec {
        id: "cf_body_browser_verification",
        vendor: "cloudflare",
        evidence: "response body matches Cloudflare browser verification challenge",
        weight_bp: 75,
        kind: SignalKind::SignatureChallenge,
    },
    SignalSpec {
        id: "cf_body_just_a_moment",
        vendor: "cloudflare",
        evidence: "response body matches Cloudflare Just a moment challenge with Cloudflare identity",
        weight_bp: 65,
        kind: SignalKind::SignatureChallenge,
    },
    // AWS WAF
    SignalSpec {
        id: "aws_header_request_id",
        vendor: "aws-waf",
        evidence: "response includes x-amzn-requestid header",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "aws_header_cf_id",
        vendor: "aws-waf",
        evidence: "response includes x-amz-cf-id header",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "aws_header_waf_token",
        vendor: "aws-waf",
        evidence: "response includes x-aws-waf-token identity marker",
        weight_bp: 15,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "aws_header_waf_action_block",
        vendor: "aws-waf",
        evidence: "response x-amzn-waf-action header indicates block",
        weight_bp: 80,
        kind: SignalKind::ActionBlock,
    },
    SignalSpec {
        id: "aws_header_waf_action_challenge",
        vendor: "aws-waf",
        evidence: "response x-amzn-waf-action header indicates challenge",
        weight_bp: 80,
        kind: SignalKind::ActionChallenge,
    },
    SignalSpec {
        id: "aws_header_waf_action_captcha",
        vendor: "aws-waf",
        evidence: "response x-amzn-waf-action header indicates captcha challenge",
        weight_bp: 80,
        kind: SignalKind::ActionChallenge,
    },
    SignalSpec {
        id: "aws_body_challenge_script",
        vendor: "aws-waf",
        evidence: "response body matches AWS WAF challenge or captcha script",
        weight_bp: 75,
        kind: SignalKind::SignatureChallenge,
    },
    SignalSpec {
        id: "aws_body_challenge_page",
        vendor: "aws-waf",
        evidence: "response body matches AWS WAF challenge or captcha page",
        weight_bp: 70,
        kind: SignalKind::SignatureChallenge,
    },
    SignalSpec {
        id: "aws_body_block_page",
        vendor: "aws-waf",
        evidence: "response body matches AWS WAF block page",
        weight_bp: 65,
        kind: SignalKind::SignatureBlock,
    },
    // Akamai
    SignalSpec {
        id: "akamai_header_server",
        vendor: "akamai",
        evidence: "response server header indicates AkamaiGHost",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "akamai_header_grn",
        vendor: "akamai",
        evidence: "response includes akamai-grn header",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "akamai_header_request_id",
        vendor: "akamai",
        evidence: "response includes x-akamai-request-id header",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "akamai_body_url_rejected",
        vendor: "akamai",
        evidence: "response body matches Akamai URL rejection page",
        weight_bp: 75,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "akamai_body_access_denied_ref",
        vendor: "akamai",
        evidence: "response body matches Akamai Access Denied reference page",
        weight_bp: 70,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "akamai_body_challenge",
        vendor: "akamai",
        evidence: "response body matches Akamai challenge marker",
        weight_bp: 75,
        kind: SignalKind::SignatureChallenge,
    },
    // Imperva
    SignalSpec {
        id: "imperva_header_iinfo",
        vendor: "imperva",
        evidence: "response includes x-iinfo header",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "imperva_header_cdn",
        vendor: "imperva",
        evidence: "response x-cdn header indicates Incapsula",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "imperva_cookie_incap_ses",
        vendor: "imperva",
        evidence: "response sets incap_ses_ cookie",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "imperva_cookie_visid_incap",
        vendor: "imperva",
        evidence: "response sets visid_incap_ cookie",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "imperva_body_incapsula_resource",
        vendor: "imperva",
        evidence: "response body includes _Incapsula_Resource challenge marker",
        weight_bp: 75,
        kind: SignalKind::SignatureChallenge,
    },
    SignalSpec {
        id: "imperva_body_incident_id",
        vendor: "imperva",
        evidence: "response body includes Incapsula incident ID block marker",
        weight_bp: 75,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "imperva_body_request_unsuccessful",
        vendor: "imperva",
        evidence: "response body matches Imperva Incapsula block page",
        weight_bp: 75,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "imperva_body_powered_block",
        vendor: "imperva",
        evidence: "response body matches Imperva Incapsula block notice",
        weight_bp: 70,
        kind: SignalKind::SignatureBlock,
    },
    // ModSecurity / CRS
    SignalSpec {
        id: "modsec_header_identity",
        vendor: "modsecurity-crs",
        evidence: "response includes x-mod-security header",
        weight_bp: 15,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "modsec_body_block_signature",
        vendor: "modsecurity-crs",
        evidence: "response body matches ModSecurity block page",
        weight_bp: 75,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "modsec_body_not_acceptable",
        vendor: "modsecurity-crs",
        evidence: "response body matches ModSecurity Not Acceptable block page",
        weight_bp: 70,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "modsec_body_owasp_crs",
        vendor: "modsecurity-crs",
        evidence: "response body matches OWASP CRS block page",
        weight_bp: 70,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "modsec_body_with_identity",
        vendor: "modsecurity-crs",
        evidence: "response body matches ModSecurity interception with ModSecurity header",
        weight_bp: 65,
        kind: SignalKind::SignatureBlock,
    },
    // SafeLine / 雷池
    SignalSpec {
        id: "safeline_header_waf",
        vendor: "safeline",
        evidence: "response includes x-safeline-waf header",
        weight_bp: 15,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "safeline_cookie_session",
        vendor: "safeline",
        evidence: "response sets sl-session cookie",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "safeline_body_waf_challenge",
        vendor: "safeline",
        evidence: "response body matches SafeLine WAF challenge page",
        weight_bp: 75,
        kind: SignalKind::SignatureChallenge,
    },
    SignalSpec {
        id: "safeline_body_waf_block",
        vendor: "safeline",
        evidence: "response body matches SafeLine WAF block page",
        weight_bp: 70,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "safeline_body_leichi",
        vendor: "safeline",
        evidence: "response body matches SafeLine (雷池) interception page",
        weight_bp: 70,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "safeline_body_with_identity",
        vendor: "safeline",
        evidence: "response body matches SafeLine with SafeLine identity",
        weight_bp: 65,
        kind: SignalKind::SignatureBlock,
    },
    // Alibaba Cloud WAF
    SignalSpec {
        id: "alibaba_header_event_id",
        vendor: "alibaba-cloud-waf",
        evidence: "response includes x-waf-event-id header",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "alibaba_header_request_id",
        vendor: "alibaba-cloud-waf",
        evidence: "response includes x-waf-request-id header",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "alibaba_cookie_acw_tc",
        vendor: "alibaba-cloud-waf",
        evidence: "response sets acw_tc cookie",
        weight_bp: 10,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "alibaba_cookie_acw_sc_v2",
        vendor: "alibaba-cloud-waf",
        evidence: "response sets acw_sc__v2 cookie",
        weight_bp: 15,
        kind: SignalKind::Identity,
    },
    SignalSpec {
        id: "alibaba_body_errors_aliyun",
        vendor: "alibaba-cloud-waf",
        evidence: "response body references errors.aliyun.com block page",
        weight_bp: 75,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "alibaba_body_waf_challenge",
        vendor: "alibaba-cloud-waf",
        evidence: "response body matches Alibaba Cloud WAF challenge page",
        weight_bp: 75,
        kind: SignalKind::SignatureChallenge,
    },
    SignalSpec {
        id: "alibaba_body_waf_block",
        vendor: "alibaba-cloud-waf",
        evidence: "response body matches Alibaba Cloud WAF block page",
        weight_bp: 70,
        kind: SignalKind::SignatureBlock,
    },
    SignalSpec {
        id: "alibaba_body_blocked_with_identity",
        vendor: "alibaba-cloud-waf",
        evidence: "response body matches Alibaba Cloud WAF blocked request page",
        weight_bp: 70,
        kind: SignalKind::SignatureBlock,
    },
];

/// Fixed, static signal record. Never carries dynamic header values or response body text.
#[derive(Clone, Debug, PartialEq)]
pub struct WafSignal {
    pub id: String,
    pub evidence: String,
    pub weight: f64,
}

/// Structured passive WAF classification result.
#[derive(Clone, Debug, PartialEq)]
pub struct WafAssessment {
    pub vendor: String,
    pub vendor_name: String,
    pub confidence: f64,
    pub interception_type: String,
    pub signals: Vec<WafSignal>,
    pub policy_version: String,
}

pub fn is_eligible_status(status: u16) -> bool {
    ELIGIBLE_STATUSES.contains(&status)
}

pub fn vendor_display_name(vendor: &str) -> Option<&'static str> {
    VENDORS.iter().find(|(id, _)| *id == vendor).map(|(_, name)| *name)
}

fn spec_by_id(id: &str) -> Option<&'static SignalSpec> {
    SIGNAL_CATALOG.iter().find(|spec| spec.id == id)
}

/// Format a finite score in `(0.0, 1.0]` as a clean JSON number without binary float noise.
pub fn format_score(score: f64) -> String {
    let clamped = score.clamp(0.0, 1.0);
    let rounded = (clamped * 1000.0).round() as u64;
    if rounded == 1000 {
        return "1.0".into();
    }
    if rounded == 0 {
        return "0.0".into();
    }
    let whole = rounded / 1000;
    let frac = rounded % 1000;
    if frac % 100 == 0 {
        format!("{whole}.{}", frac / 100)
    } else if frac % 10 == 0 {
        format!("{whole}.{:02}", frac / 10)
    } else {
        format!("{whole}.{frac:03}")
    }
}

fn bp_to_score(bp: u16) -> f64 {
    f64::from(bp.clamp(1, 100)) / 100.0
}

fn extract_cookie_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let name = trimmed.split(';').next().unwrap_or(trimmed);
    let name = name.split('=').next().unwrap_or(name).trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_ascii_lowercase())
    }
}

fn extract_title_lower(body_lower: &str) -> Option<&str> {
    let start_tag = body_lower.find("<title")?;
    let after_open = body_lower[start_tag..].find('>')?;
    let content_start = start_tag + after_open + 1;
    let end = body_lower[content_start..].find("</title>")?;
    Some(body_lower[content_start..content_start + end].trim())
}

/// Heuristic guard preventing plain documentation, guides, or articles mentioning
/// WAF vendor names from being misclassified as live WAF block pages.
fn looks_like_documentation(body_lower: &str) -> bool {
    if body_lower.is_empty() {
        return false;
    }
    let vendor_mentions = [
        body_lower.contains("cloudflare"),
        body_lower.contains("aws waf") || body_lower.contains("awswaf"),
        body_lower.contains("akamai"),
        body_lower.contains("imperva") || body_lower.contains("incapsula"),
        body_lower.contains("modsecurity") || body_lower.contains("mod_security") || body_lower.contains("owasp crs"),
        body_lower.contains("safeline") || body_lower.contains("雷池"),
        body_lower.contains("alibaba cloud waf"),
    ]
    .into_iter()
    .filter(|seen| *seen)
    .count();
    if vendor_mentions >= 3 {
        return true;
    }
    if let Some(title) = extract_title_lower(body_lower) {
        if [
            "documentation",
            "docs",
            "guide",
            "tutorial",
            "manual",
            "reference",
            "wiki",
            "blog",
            "readme",
            "overview",
            "comparison",
            "cheat sheet",
        ]
        .iter()
        .any(|term| title.contains(term))
        {
            return true;
        }
    }
    if body_lower.contains("<article")
        || body_lower.contains("table of contents")
        || body_lower.contains("how to configure")
        || body_lower.contains("getting started")
        || body_lower.contains("installation guide")
        || body_lower.contains("this guide")
        || body_lower.contains("this document")
        || body_lower.contains("user guide")
        || body_lower.contains("developer guide")
        || body_lower.contains("api reference")
        || body_lower.contains("is a web application firewall")
        || body_lower.contains("is an open-source")
    {
        return true;
    }
    if body_lower.contains("documentation")
        && (body_lower.contains("configure")
            || body_lower.contains("example")
            || body_lower.contains("tutorial")
            || body_lower.contains("overview")
            || body_lower.contains("install")
            || body_lower.contains("rules"))
    {
        return true;
    }
    if body_lower.contains("\n## ") && body_lower.contains("```") {
        return true;
    }
    false
}

struct NormalizedResponse {
    headers: Vec<(String, String)>,
    cookies: BTreeSet<String>,
    body_lower: String,
    is_doc: bool,
}

impl NormalizedResponse {
    fn from_recorded(status: u16, headers: &[(String, String)], cookies: &[String], body_prefix: &[u8]) -> Option<Self> {
        if !is_eligible_status(status) {
            return None;
        }
        let mut norm_headers = Vec::with_capacity(headers.len());
        let mut norm_cookies = BTreeSet::new();
        for cookie in cookies {
            if let Some(name) = extract_cookie_name(cookie) {
                norm_cookies.insert(name);
            }
        }
        for (name, value) in headers {
            let name_l = name.trim().to_ascii_lowercase();
            let value_l = value.trim().to_ascii_lowercase();
            if name_l.is_empty() {
                continue;
            }
            if name_l == "set-cookie" {
                if let Some(cookie_name) = extract_cookie_name(value) {
                    norm_cookies.insert(cookie_name);
                }
            }
            norm_headers.push((name_l, value_l));
        }
        let bounded = &body_prefix[..body_prefix.len().min(MAX_BODY_PREFIX)];
        let body_lower = String::from_utf8_lossy(bounded).to_lowercase();
        let is_doc = looks_like_documentation(&body_lower);
        Some(Self {
            headers: norm_headers,
            cookies: norm_cookies,
            body_lower,
            is_doc,
        })
    }

    fn has_header(&self, name: &str) -> bool {
        self.headers.iter().any(|(key, _)| key == name)
    }

    fn header_contains(&self, name: &str, needle: &str) -> bool {
        self.headers.iter().any(|(key, value)| key == name && value.contains(needle))
    }

    fn has_cookie_exact(&self, name: &str) -> bool {
        self.cookies.contains(name)
    }

    fn has_cookie_prefix(&self, prefix: &str) -> bool {
        self.cookies.iter().any(|cookie| cookie.starts_with(prefix))
    }

    fn body_contains(&self, needle: &str) -> bool {
        self.body_lower.contains(needle)
    }
}

struct Candidate {
    vendor_order: usize,
    vendor: &'static str,
    vendor_name: &'static str,
    specs: Vec<&'static SignalSpec>,
    score_bp: u16,
    interception_count: usize,
    has_challenge: bool,
}

fn push_signal(out: &mut Vec<&'static SignalSpec>, id: &str) {
    if let Some(spec) = spec_by_id(id) {
        if !out.iter().any(|existing| existing.id == spec.id) {
            out.push(spec);
        }
    }
}

fn finalize_candidate(vendor_order: usize, vendor: &'static str, vendor_name: &'static str, specs: Vec<&'static SignalSpec>) -> Option<Candidate> {
    let interception_count = specs.iter().filter(|spec| spec.kind.is_interception()).count();
    if interception_count == 0 {
        return None;
    }
    let has_challenge = specs.iter().any(|spec| spec.kind.is_challenge());
    let raw_sum: u32 = specs.iter().map(|spec| u32::from(spec.weight_bp)).sum();
    let score_bp = raw_sum.clamp(1, 100) as u16;
    Some(Candidate {
        vendor_order,
        vendor,
        vendor_name,
        specs,
        score_bp,
        interception_count,
        has_challenge,
    })
}

fn eval_cloudflare(resp: &NormalizedResponse) -> Option<Candidate> {
    let mut specs = Vec::new();
    let has_server = resp.header_contains("server", "cloudflare");
    let has_ray = resp.has_header("cf-ray");
    let has_identity = has_server || has_ray;
    if has_server {
        push_signal(&mut specs, "cf_header_server");
    }
    if has_ray {
        push_signal(&mut specs, "cf_header_ray");
    }
    if resp.header_contains("cf-mitigated", "challenge") {
        push_signal(&mut specs, "cf_header_mitigated_challenge");
    }
    if resp.header_contains("cf-mitigated", "block") {
        push_signal(&mut specs, "cf_header_mitigated_block");
    }
    if resp.body_contains("attention required! | cloudflare") {
        push_signal(&mut specs, "cf_body_attention_required");
    }
    if !resp.is_doc
        && resp.body_contains("sorry, you have been blocked")
        && (resp.body_contains("cloudflare") || has_identity)
    {
        push_signal(&mut specs, "cf_body_blocked");
    }
    let has_cf_block_phrase = resp.body_contains("blocked")
        || resp.body_contains("access denied")
        || resp.body_contains("attention required")
        || resp.body_contains("error 1020")
        || resp.body_contains("error 1015")
        || resp.body_contains("cf-error-details");
    if !resp.is_doc
        && (resp.body_contains("cloudflare ray id:")
            || (resp.body_contains("cloudflare ray id") && (has_identity || has_cf_block_phrase)))
    {
        push_signal(&mut specs, "cf_body_ray_id");
    }
    if !resp.is_doc
        && ((resp.body_contains("error 1015")
            && (resp.body_contains("cloudflare") || resp.body_contains("rate limited") || has_identity))
            || (resp.body_contains("you are being rate limited")
                && (resp.body_contains("cloudflare") || has_identity)))
    {
        push_signal(&mut specs, "cf_body_rate_limit");
    }
    if resp.body_contains("/cdn-cgi/challenge-platform") {
        push_signal(&mut specs, "cf_body_challenge_platform");
    }
    if resp.body_contains("cf-browser-verification") || resp.body_contains("cf_chl_opt") {
        push_signal(&mut specs, "cf_body_browser_verification");
    }
    if !resp.is_doc && has_identity && resp.body_contains("just a moment...") {
        push_signal(&mut specs, "cf_body_just_a_moment");
    }
    finalize_candidate(0, "cloudflare", "Cloudflare", specs)
}

fn eval_aws_waf(resp: &NormalizedResponse) -> Option<Candidate> {
    let mut specs = Vec::new();
    let has_req_id = resp.has_header("x-amzn-requestid");
    let has_cf_id = resp.has_header("x-amz-cf-id");
    let has_waf_token = resp.has_header("x-aws-waf-token") || resp.has_cookie_exact("aws-waf-token");
    let has_identity = has_req_id || has_cf_id || has_waf_token;
    if has_req_id {
        push_signal(&mut specs, "aws_header_request_id");
    }
    if has_cf_id {
        push_signal(&mut specs, "aws_header_cf_id");
    }
    if has_waf_token {
        push_signal(&mut specs, "aws_header_waf_token");
    }
    if resp.header_contains("x-amzn-waf-action", "captcha") {
        push_signal(&mut specs, "aws_header_waf_action_captcha");
    }
    if resp.header_contains("x-amzn-waf-action", "challenge") {
        push_signal(&mut specs, "aws_header_waf_action_challenge");
    }
    if resp.header_contains("x-amzn-waf-action", "block") {
        push_signal(&mut specs, "aws_header_waf_action_block");
    }
    if resp.body_contains("awswafintegration")
        || resp.body_contains("awswafcaptcha")
        || resp.body_contains("captcha.awswaf.com")
        || resp.body_contains("token.awswaf.com")
        || resp.body_contains("aws-waf-captcha")
        || (resp.body_contains("awswaf")
            && (resp.body_contains("challenge.js")
                || resp.body_contains("captcha.js")
                || resp.body_contains("gokuprops")
                || resp.body_contains("<script")))
    {
        push_signal(&mut specs, "aws_body_challenge_script");
    }
    if !resp.is_doc
        && (resp.body_contains("awswaf") || resp.body_contains("aws waf"))
        && (resp.body_contains("captcha")
            || resp.body_contains("challenge")
            || resp.body_contains("human verification"))
    {
        push_signal(&mut specs, "aws_body_challenge_page");
    }
    if !resp.is_doc
        && (resp.body_contains("awswaf") || resp.body_contains("aws waf"))
        && (resp.body_contains("request blocked")
            || resp.body_contains("blocked by aws waf")
            || resp.body_contains("access denied")
            || (has_identity && resp.body_contains("forbidden")))
    {
        push_signal(&mut specs, "aws_body_block_page");
    }
    finalize_candidate(1, "aws-waf", "AWS WAF", specs)
}

fn eval_akamai(resp: &NormalizedResponse) -> Option<Candidate> {
    let mut specs = Vec::new();
    let has_server = resp.header_contains("server", "akamaighost");
    let has_grn = resp.has_header("akamai-grn");
    let has_req_id = resp.has_header("x-akamai-request-id");
    let has_identity = has_server || has_grn || has_req_id;
    if has_server {
        push_signal(&mut specs, "akamai_header_server");
    }
    if has_grn {
        push_signal(&mut specs, "akamai_header_grn");
    }
    if has_req_id {
        push_signal(&mut specs, "akamai_header_request_id");
    }
    if resp.body_contains("requested url was rejected by akamai")
        || (!resp.is_doc
            && resp.body_contains("the requested url was rejected")
            && (resp.body_contains("akamai") || (has_identity && resp.body_contains("support id"))))
    {
        push_signal(&mut specs, "akamai_body_url_rejected");
    }
    if !resp.is_doc
        && resp.body_contains("access denied")
        && resp.body_contains("reference #")
        && (has_identity || resp.body_contains("errors.edgesuite.net"))
    {
        push_signal(&mut specs, "akamai_body_access_denied_ref");
    }
    if resp.body_contains("/_sec/cp_challenge")
        || (!resp.is_doc
            && resp.body_contains("akamai")
            && resp.body_contains("bot manager")
            && resp.body_contains("challenge"))
    {
        push_signal(&mut specs, "akamai_body_challenge");
    }
    finalize_candidate(2, "akamai", "Akamai", specs)
}

fn eval_imperva(resp: &NormalizedResponse) -> Option<Candidate> {
    let mut specs = Vec::new();
    if resp.has_header("x-iinfo") {
        push_signal(&mut specs, "imperva_header_iinfo");
    }
    if resp.header_contains("x-cdn", "incapsula") || resp.header_contains("x-cdn", "imperva") {
        push_signal(&mut specs, "imperva_header_cdn");
    }
    if resp.has_cookie_prefix("incap_ses_") {
        push_signal(&mut specs, "imperva_cookie_incap_ses");
    }
    if resp.has_cookie_prefix("visid_incap_") {
        push_signal(&mut specs, "imperva_cookie_visid_incap");
    }
    if resp.body_contains("_incapsula_resource") {
        push_signal(&mut specs, "imperva_body_incapsula_resource");
    }
    if resp.body_contains("incapsula incident id") {
        push_signal(&mut specs, "imperva_body_incident_id");
    }
    if resp.body_contains("request unsuccessful. incapsula") {
        push_signal(&mut specs, "imperva_body_request_unsuccessful");
    }
    if !resp.is_doc
        && resp.body_contains("powered by incapsula")
        && (resp.body_contains("access denied")
            || resp.body_contains("blocked")
            || resp.body_contains("incident"))
    {
        push_signal(&mut specs, "imperva_body_powered_block");
    }
    finalize_candidate(3, "imperva", "Imperva", specs)
}

fn eval_modsecurity(resp: &NormalizedResponse) -> Option<Candidate> {
    let mut specs = Vec::new();
    let has_identity = resp.has_header("x-mod-security") || resp.has_header("x-modsecurity");
    if has_identity {
        push_signal(&mut specs, "modsec_header_identity");
    }
    if !resp.is_doc
        && (resp.body_contains("this error was generated by mod_security")
            || resp.body_contains("generated by mod_security")
            || resp.body_contains("generated by modsecurity")
            || resp.body_contains("modsecurity action")
            || resp.body_contains("modsecurity: access denied")
            || resp.body_contains("mod_security: access denied")
            || resp.body_contains("blocked by modsecurity")
            || resp.body_contains("rejected by modsecurity")
            || resp.body_contains("forbidden by modsecurity"))
    {
        push_signal(&mut specs, "modsec_body_block_signature");
    }
    if !resp.is_doc
        && resp.body_contains("not acceptable!")
        && (resp.body_contains("an appropriate representation of the requested resource")
            || resp.body_contains("mod_security")
            || resp.body_contains("modsecurity")
            || has_identity)
    {
        push_signal(&mut specs, "modsec_body_not_acceptable");
    }
    if !resp.is_doc
        && (resp.body_contains("owasp crs")
            || resp.body_contains("owasp_crs")
            || resp.body_contains("owasp core rule set"))
        && (resp.body_contains("blocked by owasp")
            || resp.body_contains("access denied")
            || resp.body_contains("not acceptable!")
            || resp.body_contains("request rejected")
            || resp.body_contains("request blocked")
            || resp.body_contains("inbound anomaly score")
            || has_identity)
    {
        push_signal(&mut specs, "modsec_body_owasp_crs");
    }
    if !resp.is_doc
        && has_identity
        && (resp.body_contains("modsecurity")
            || resp.body_contains("mod_security")
            || resp.body_contains("access denied")
            || resp.body_contains("not acceptable")
            || resp.body_contains("request blocked")
            || resp.body_contains("forbidden"))
    {
        push_signal(&mut specs, "modsec_body_with_identity");
    }
    finalize_candidate(4, "modsecurity-crs", "ModSecurity / CRS", specs)
}

fn eval_safeline(resp: &NormalizedResponse) -> Option<Candidate> {
    let mut specs = Vec::new();
    let has_header = resp.has_header("x-safeline-waf");
    let has_cookie = resp.has_cookie_exact("sl-session") || resp.has_cookie_prefix("sl-session");
    let has_identity = has_header || has_cookie;
    if has_header {
        push_signal(&mut specs, "safeline_header_waf");
    }
    if has_cookie {
        push_signal(&mut specs, "safeline_cookie_session");
    }
    let mentions_safeline = resp.body_contains("safeline waf")
        || resp.body_contains("雷池")
        || (has_identity && resp.body_contains("safeline"));
    if !resp.is_doc
        && mentions_safeline
        && (resp.body_contains("challenge")
            || resp.body_contains("captcha")
            || resp.body_contains("人机验证")
            || resp.body_contains("安全验证")
            || resp.body_contains("sl_challenge")
            || resp.body_contains("bot verification"))
    {
        push_signal(&mut specs, "safeline_body_waf_challenge");
    }
    if !resp.is_doc && resp.body_contains("safeline waf") {
        push_signal(&mut specs, "safeline_body_waf_block");
    }
    if !resp.is_doc
        && resp.body_contains("雷池")
        && (resp.body_contains("waf")
            || resp.body_contains("拦截")
            || resp.body_contains("阻断")
            || resp.body_contains("拒绝")
            || resp.body_contains("安全")
            || resp.body_contains("safeline")
            || resp.body_contains("chaitin")
            || resp.body_contains("长亭")
            || resp.body_contains("403")
            || has_identity)
    {
        push_signal(&mut specs, "safeline_body_leichi");
    }
    if !resp.is_doc && has_identity && resp.body_contains("safeline") {
        push_signal(&mut specs, "safeline_body_with_identity");
    }
    finalize_candidate(5, "safeline", "SafeLine / 雷池", specs)
}

fn eval_alibaba(resp: &NormalizedResponse) -> Option<Candidate> {
    let mut specs = Vec::new();
    let has_event_id = resp.has_header("x-waf-event-id");
    let has_req_id = resp.has_header("x-waf-request-id");
    let has_acw_tc = resp.has_cookie_exact("acw_tc");
    let has_acw_sc = resp.has_cookie_exact("acw_sc__v2");
    let has_identity = has_event_id || has_req_id || has_acw_tc || has_acw_sc;
    if has_event_id {
        push_signal(&mut specs, "alibaba_header_event_id");
    }
    if has_req_id {
        push_signal(&mut specs, "alibaba_header_request_id");
    }
    if has_acw_tc {
        push_signal(&mut specs, "alibaba_cookie_acw_tc");
    }
    if has_acw_sc {
        push_signal(&mut specs, "alibaba_cookie_acw_sc_v2");
    }
    if resp.body_contains("errors.aliyun.com") {
        push_signal(&mut specs, "alibaba_body_errors_aliyun");
    }
    if !resp.is_doc
        && ((resp.body_contains("alibaba cloud waf")
            && (resp.body_contains("challenge")
                || resp.body_contains("captcha")
                || resp.body_contains("slider")
                || resp.body_contains("verify")))
            || (resp.body_contains("acw_sc__v2")
                && (resp.body_contains("<script")
                    || resp.body_contains("arg1")
                    || resp.body_contains("challenge"))))
    {
        push_signal(&mut specs, "alibaba_body_waf_challenge");
    }
    if !resp.is_doc && resp.body_contains("alibaba cloud waf") {
        push_signal(&mut specs, "alibaba_body_waf_block");
    }
    if !resp.is_doc && has_identity && resp.body_contains("sorry, your request has been blocked") {
        push_signal(&mut specs, "alibaba_body_blocked_with_identity");
    }
    finalize_candidate(6, "alibaba-cloud-waf", "Alibaba Cloud WAF", specs)
}

/// Passively classify a single already-recorded HTTP response.
///
/// Returns `None` for non-blocking statuses, responses with only vendor identity headers/cookies,
/// documentation pages mentioning WAF names, or generic/unknown responses.
pub fn classify(
    status: u16,
    headers: &[(String, String)],
    cookies: &[String],
    body_prefix: &[u8],
) -> Option<WafAssessment> {
    let resp = NormalizedResponse::from_recorded(status, headers, cookies, body_prefix)?;
    let evaluators: [fn(&NormalizedResponse) -> Option<Candidate>; 7] = [
        eval_cloudflare,
        eval_aws_waf,
        eval_akamai,
        eval_imperva,
        eval_modsecurity,
        eval_safeline,
        eval_alibaba,
    ];
    let mut best: Option<Candidate> = None;
    for eval in evaluators {
        if let Some(candidate) = eval(&resp) {
            let replace = match &best {
                None => true,
                Some(current) => (
                    candidate.score_bp,
                    candidate.interception_count,
                    candidate.specs.len(),
                    usize::MAX - candidate.vendor_order,
                ) > (
                    current.score_bp,
                    current.interception_count,
                    current.specs.len(),
                    usize::MAX - current.vendor_order,
                ),
            };
            if replace {
                best = Some(candidate);
            }
        }
    }
    let winner = best?;
    let interception_type = if status == 429 {
        "rate_limit"
    } else if winner.has_challenge {
        "challenge"
    } else {
        "block"
    };
    let signals = winner
        .specs
        .into_iter()
        .map(|spec| WafSignal {
            id: spec.id.to_string(),
            evidence: spec.evidence.to_string(),
            weight: bp_to_score(spec.weight_bp),
        })
        .collect();
    Some(WafAssessment {
        vendor: winner.vendor.to_string(),
        vendor_name: winner.vendor_name.to_string(),
        confidence: bp_to_score(winner.score_bp),
        interception_type: interception_type.to_string(),
        signals,
        policy_version: POLICY_VERSION.to_string(),
    })
}

/// Strictly validate an assessment (including fixed-string evidence hygiene) against the
/// `waf-passive-v1` policy and optional HTTP status code.
pub fn validate_assessment(assessment: &WafAssessment, status: Option<u16>) -> Result<(), String> {
    if assessment.policy_version != POLICY_VERSION {
        return Err(format!("WAF policy_version must be {POLICY_VERSION}"));
    }
    let Some(expected_name) = vendor_display_name(&assessment.vendor) else {
        return Err("WAF vendor is not a recognized passive vendor family".into());
    };
    if assessment.vendor_name != expected_name {
        return Err("WAF vendor_name does not match vendor".into());
    }
    if !matches!(assessment.interception_type.as_str(), "block" | "challenge" | "rate_limit") {
        return Err("WAF interception_type must be block, challenge, or rate_limit".into());
    }
    if let Some(code) = status {
        if !is_eligible_status(code) {
            return Err("WAF assessment is only permitted on HTTP statuses 403, 405, 406, 429, 451, or 503".into());
        }
        if code == 429 && assessment.interception_type != "rate_limit" {
            return Err("HTTP 429 WAF assessment must have interception_type rate_limit".into());
        }
        if code != 429 && assessment.interception_type == "rate_limit" {
            return Err("WAF interception_type rate_limit requires HTTP 429".into());
        }
    }
    if !assessment.confidence.is_finite() || assessment.confidence <= 0.0 || assessment.confidence > 1.0 {
        return Err("WAF confidence must be in (0.0, 1.0]".into());
    }
    if assessment.signals.is_empty() {
        return Err("WAF assessment must contain at least one fixed signal".into());
    }
    let mut seen = BTreeSet::new();
    let mut has_interception = false;
    for signal in &assessment.signals {
        let Some(spec) = spec_by_id(&signal.id) else {
            return Err("WAF signal id is not in the fixed passive catalog".into());
        };
        if spec.vendor != assessment.vendor {
            return Err("WAF signal does not belong to the stated vendor".into());
        }
        if signal.evidence != spec.evidence {
            return Err("WAF signal evidence must match the fixed catalog string".into());
        }
        if !signal.weight.is_finite() || signal.weight <= 0.0 || signal.weight > 1.0 {
            return Err("WAF signal weight must be in (0.0, 1.0]".into());
        }
        if !seen.insert(signal.id.as_str()) {
            return Err("WAF signals must be deduplicated".into());
        }
        if spec.kind.is_interception() {
            has_interception = true;
        }
    }
    if !has_interception {
        return Err("WAF assessment requires a recognized interception header or block/challenge signature".into());
    }
    Ok(())
}

/// Convert a `WafAssessment` to the crate's `Json` value representation.
pub(crate) fn to_json(assessment: &WafAssessment) -> super::Json {
    use super::{obj, s, Json::*};
    let signals = assessment
        .signals
        .iter()
        .map(|sig| {
            obj(vec![
                ("id", s(&sig.id)),
                ("evidence", s(&sig.evidence)),
                ("weight", Num(format_score(sig.weight))),
            ])
        })
        .collect();
    obj(vec![
        ("vendor", s(&assessment.vendor)),
        ("vendor_name", s(&assessment.vendor_name)),
        ("confidence", Num(format_score(assessment.confidence))),
        ("interception_type", s(&assessment.interception_type)),
        ("signals", Arr(signals)),
        ("policy_version", s(&assessment.policy_version)),
    ])
}

/// Parse and validate a `WafAssessment` from the crate's `Json` representation.
pub(crate) fn from_json(value: &super::Json, status: Option<u16>) -> Result<WafAssessment, String> {
    use super::Json::*;
    let Obj(fields) = value else {
        return Err("WAF assessment must be an object".into());
    };
    const ALLOWED: &[&str] = &[
        "vendor",
        "vendor_name",
        "confidence",
        "interception_type",
        "signals",
        "policy_version",
    ];
    if fields.keys().any(|key| !ALLOWED.contains(&key.as_str())) {
        return Err("Unexpected WAF assessment field".into());
    }
    let str_field = |key: &str| -> Result<String, String> {
        match fields.get(key) {
            Some(Str(v)) => Ok(v.clone()),
            _ => Err(format!("WAF {key} must be text")),
        }
    };
    let num_field = |map: &super::JsonObject, key: &str| -> Result<f64, String> {
        match map.get(key) {
            Some(Num(raw)) => raw.parse::<f64>().map_err(|_| format!("WAF {key} must be a number")),
            _ => Err(format!("WAF {key} must be a number")),
        }
    };
    let vendor = str_field("vendor")?;
    let vendor_name = str_field("vendor_name")?;
    let confidence = num_field(fields, "confidence")?;
    let interception_type = str_field("interception_type")?;
    let policy_version = str_field("policy_version")?;
    let Some(Arr(raw_signals)) = fields.get("signals") else {
        return Err("WAF signals must be an array".into());
    };
    let mut signals = Vec::with_capacity(raw_signals.len());
    for item in raw_signals {
        let Obj(sig_fields) = item else {
            return Err("Each WAF signal must be an object".into());
        };
        if sig_fields
            .keys()
            .any(|key| !["id", "evidence", "weight"].contains(&key.as_str()))
        {
            return Err("Unexpected WAF signal field".into());
        }
        let id = match sig_fields.get("id") {
            Some(Str(v)) => v.clone(),
            _ => return Err("WAF signal id must be text".into()),
        };
        let evidence = match sig_fields.get("evidence") {
            Some(Str(v)) => v.clone(),
            _ => return Err("WAF signal evidence must be text".into()),
        };
        let weight = num_field(sig_fields, "weight")?;
        signals.push(WafSignal { id, evidence, weight });
    }
    let assessment = WafAssessment {
        vendor,
        vendor_name,
        confidence,
        interception_type,
        signals,
        policy_version,
    };
    validate_assessment(&assessment, status)?;
    Ok(assessment)
}

/// Human-readable one-line badge for lists/GUI labels (contains only fixed catalog terms).
pub fn badge(assessment: &WafAssessment) -> String {
    format!(
        "WAF: {} ({}, {})",
        assessment.vendor_name,
        assessment.interception_type,
        format_score(assessment.confidence)
    )
}

/// Multi-line readonly summary for native GUI detail panels (fixed strings only).
pub fn format_detail(assessment: &WafAssessment) -> String {
    let mut out = format!(
        "Vendor: {} ({})\nInterception: {}\nConfidence: {}\nPolicy: {}\nSignals:",
        assessment.vendor_name,
        assessment.vendor,
        assessment.interception_type,
        format_score(assessment.confidence),
        assessment.policy_version
    );
    for sig in &assessment.signals {
        out.push_str(&format!(
            "\n- {} ({}): {}",
            sig.id,
            format_score(sig.weight),
            sig.evidence
        ));
    }
    out
}

/// Parse recorded response headers, cookies, and body prefix from a JSON argument object
/// and classify passively. Used by CLI/JSONL, traffic_map, and MCP paths.
pub(crate) fn classify_from_json_args(args: &super::Json) -> Result<Option<WafAssessment>, String> {
    use super::Json::*;
    let status = match args.get("status") {
        Ok(Num(raw) | Str(raw)) => raw
            .parse::<u16>()
            .map_err(|_| "Status must be a whole number".to_string())?,
        _ => return Err("Status must be a whole number".into()),
    };
    if !(100..600).contains(&status) {
        return Err("Status must be from 100 to 599".into());
    }
    let headers = parse_headers_arg(args.get("response_headers").ok())?;
    let cookies = parse_cookies_arg(args.get("response_cookies").ok())?;
    let body = parse_body_arg(args.get("response_body").ok())?;
    Ok(classify(status, &headers, &cookies, body.as_bytes()))
}

pub(crate) fn parse_headers_arg(value: Option<&super::Json>) -> Result<Vec<(String, String)>, String> {
    use super::Json::*;
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    match value {
        Null => Ok(Vec::new()),
        Obj(map) => {
            let mut out = Vec::with_capacity(map.len());
            for (name, val) in map {
                match val {
                    Str(text) => out.push((name.clone(), text.clone())),
                    Arr(items) => {
                        for item in items {
                            let Str(text) = item else {
                                return Err("response_headers values must be text".into());
                            };
                            out.push((name.clone(), text.clone()));
                        }
                    }
                    _ => return Err("response_headers values must be text".into()),
                }
            }
            Ok(out)
        }
        Arr(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Obj(fields) => {
                        let Some(Str(name)) = fields.get("name") else {
                            return Err("Each response_headers object must contain text name and value".into());
                        };
                        let Some(Str(val)) = fields.get("value") else {
                            return Err("Each response_headers object must contain text name and value".into());
                        };
                        out.push((name.clone(), val.clone()));
                    }
                    Str(line) => {
                        let Some((name, val)) = line.split_once(':') else {
                            return Err("Each response_headers line must be 'Name: Value'".into());
                        };
                        out.push((name.trim().to_string(), val.trim().to_string()));
                    }
                    _ => {
                        return Err(
                            "response_headers entries must be {name,value} objects or 'Name: Value' lines".into(),
                        );
                    }
                }
            }
            Ok(out)
        }
        _ => Err("response_headers must be an object or array".into()),
    }
}

pub(crate) fn parse_cookies_arg(value: Option<&super::Json>) -> Result<Vec<String>, String> {
    use super::Json::*;
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    match value {
        Null => Ok(Vec::new()),
        Arr(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Str(name) => out.push(name.clone()),
                    Obj(fields) => {
                        let Some(Str(name)) = fields.get("name") else {
                            return Err("Each response_cookies object must contain text name".into());
                        };
                        out.push(name.clone());
                    }
                    _ => return Err("response_cookies entries must be cookie names or {name} objects".into()),
                }
            }
            Ok(out)
        }
        _ => Err("response_cookies must be an array".into()),
    }
}

pub(crate) fn parse_body_arg(value: Option<&super::Json>) -> Result<String, String> {
    use super::Json::*;
    let Some(value) = value else {
        return Ok(String::new());
    };
    match value {
        Null => Ok(String::new()),
        Str(text) => {
            if text.len() > 2 * 1024 * 1024 {
                return Err("response_body exceeds the 2 MiB input limit".into());
            }
            Ok(text.clone())
        }
        _ => Err("response_body must be text".into()),
    }
}

/// JSON-lines / C-ABI standalone operation handler for `op: "classify_waf"`.
pub(crate) fn operation(v: &super::Json) -> super::Result<super::Json> {
    use super::{obj, s, Json::*};
    let Obj(fields) = v else {
        return Err("classify_waf request must be an object".into());
    };
    const ALLOWED: &[&str] = &["op", "status", "response_headers", "response_cookies", "response_body"];
    if fields.keys().any(|key| !ALLOWED.contains(&key.as_str())) {
        return Err("Unexpected classify_waf field".into());
    }
    let assessment = classify_from_json_args(v)?;
    Ok(obj(vec![
        ("classified", Bool(assessment.is_some())),
        ("waf", assessment.as_ref().map(to_json).unwrap_or(Null)),
        ("policy_version", s(POLICY_VERSION)),
    ]))
}

#[cfg(test)]
mod waf_classifier_tests {
    use super::*;

    fn hdrs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect()
    }

    fn cookies(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_string()).collect()
    }

    fn assert_hygiene(waf: &WafAssessment, sentinels: &[&str]) {
        assert_eq!(waf.policy_version, POLICY_VERSION);
        assert!(waf.confidence > 0.0 && waf.confidence <= 1.0);
        assert!(!waf.signals.is_empty());
        assert!(validate_assessment(waf, None).is_ok());
        let mut seen = BTreeSet::new();
        for sig in &waf.signals {
            assert!(seen.insert(sig.id.as_str()), "duplicate signal id {}", sig.id);
            assert!(sig.weight > 0.0 && sig.weight <= 1.0);
            for sentinel in sentinels {
                assert!(!sig.id.contains(sentinel), "sentinel leaked into signal id");
                assert!(!sig.evidence.contains(sentinel), "sentinel leaked into signal evidence");
            }
        }
        for sentinel in sentinels {
            assert!(!waf.vendor.contains(sentinel));
            assert!(!waf.vendor_name.contains(sentinel));
            assert!(!waf.interception_type.contains(sentinel));
        }
    }

    #[test]
    fn classifies_all_seven_vendor_families() {
        // 1. Cloudflare block + challenge + rate_limit
        let cf_block = classify(
            403,
            &hdrs(&[
                ("Server", "cloudflare SECRET_CF_SRV"),
                ("CF-Ray", "8a1b2c3d-SECRET_RAY"),
                ("cf-mitigated", "block; detail=SECRET_MIT"),
            ]),
            &[],
            b"<title>Attention Required! | Cloudflare</title>SECRET_CF_BODY",
        )
        .expect("cloudflare block");
        assert_eq!(cf_block.vendor, "cloudflare");
        assert_eq!(cf_block.vendor_name, "Cloudflare");
        assert_eq!(cf_block.interception_type, "block");
        assert_hygiene(&cf_block, &["SECRET_CF_SRV", "SECRET_RAY", "SECRET_MIT", "SECRET_CF_BODY"]);

        let cf_challenge = classify(
            403,
            &hdrs(&[("Server", "cloudflare"), ("cf-ray", "99ff-IAD")]),
            &[],
            b"<html><head><title>Just a moment...</title></head><body><script src=\"/cdn-cgi/challenge-platform/h/b/orchestrate\"></script></body></html>",
        )
        .expect("cloudflare challenge");
        assert_eq!(cf_challenge.vendor, "cloudflare");
        assert_eq!(cf_challenge.interception_type, "challenge");
        assert_hygiene(&cf_challenge, &["99ff-IAD"]);

        let cf_rate = classify(
            429,
            &hdrs(&[("Server", "cloudflare"), ("cf-ray", "1234-SJC"), ("cf-mitigated", "challenge")]),
            &[],
            b"<h1>Error 1015</h1><p>You are being rate limited by Cloudflare</p>",
        )
        .expect("cloudflare 429 rate limit");
        assert_eq!(cf_rate.vendor, "cloudflare");
        assert_eq!(cf_rate.interception_type, "rate_limit");

        // 2. AWS WAF block + captcha/challenge
        let aws_block = classify(
            403,
            &hdrs(&[
                ("x-amzn-requestid", "req-SECRET_AWS_REQ"),
                ("x-amz-cf-id", "cf-SECRET_AWS_CF"),
                ("x-amzn-waf-action", "block"),
            ]),
            &[],
            b"<html><body>Blocked by AWS WAF SECRET_AWS_BODY</body></html>",
        )
        .expect("aws-waf block");
        assert_eq!(aws_block.vendor, "aws-waf");
        assert_eq!(aws_block.vendor_name, "AWS WAF");
        assert_eq!(aws_block.interception_type, "block");
        assert_hygiene(&aws_block, &["SECRET_AWS_REQ", "SECRET_AWS_CF", "SECRET_AWS_BODY"]);

        let aws_captcha = classify(
            405,
            &hdrs(&[("x-amzn-waf-action", "captcha"), ("x-aws-waf-token", "tok-SECRET")]),
            &[],
            b"<script src=\"https://captcha.awswaf.com/challenge.js\"></script>",
        )
        .expect("aws-waf captcha");
        assert_eq!(aws_captcha.vendor, "aws-waf");
        assert_eq!(aws_captcha.interception_type, "challenge");
        assert_hygiene(&aws_captcha, &["tok-SECRET"]);

        // 3. Akamai block + challenge
        let akamai_block = classify(
            403,
            &hdrs(&[
                ("Server", "AkamaiGHost"),
                ("akamai-grn", "0.SECRET_GRN"),
                ("x-akamai-request-id", "SECRET_AK_REQ"),
            ]),
            &[],
            b"<html><body><h1>Access Denied</h1>Reference #18.SECRET_REF</body></html>",
        )
        .expect("akamai block");
        assert_eq!(akamai_block.vendor, "akamai");
        assert_eq!(akamai_block.vendor_name, "Akamai");
        assert_eq!(akamai_block.interception_type, "block");
        assert_hygiene(&akamai_block, &["SECRET_GRN", "SECRET_AK_REQ", "SECRET_REF"]);

        let akamai_rejected = classify(
            403,
            &[],
            &[],
            b"<p>The requested URL was rejected by Akamai.</p>",
        )
        .expect("akamai url rejected");
        assert_eq!(akamai_rejected.vendor, "akamai");
        assert_eq!(akamai_rejected.interception_type, "block");

        // 4. Imperva block + challenge
        let imperva_chal = classify(
            503,
            &hdrs(&[
                ("x-iinfo", "10-SECRET_IINFO"),
                ("x-cdn", "Incapsula"),
                ("Set-Cookie", "incap_ses_123_456=SECRET_INCAP_COOKIE; Path=/"),
                ("Set-Cookie", "visid_incap_456=SECRET_VISID; Path=/"),
            ]),
            &[],
            b"<iframe src=\"/_Incapsula_Resource?SWJIYLWA=SECRET_PARAM\"></iframe>",
        )
        .expect("imperva challenge");
        assert_eq!(imperva_chal.vendor, "imperva");
        assert_eq!(imperva_chal.vendor_name, "Imperva");
        assert_eq!(imperva_chal.interception_type, "challenge");
        assert_hygiene(
            &imperva_chal,
            &["SECRET_IINFO", "SECRET_INCAP_COOKIE", "SECRET_VISID", "SECRET_PARAM"],
        );

        let imperva_block = classify(
            403,
            &[],
            &cookies(&["incap_ses_99"]),
            b"<p>Request unsuccessful. Incapsula incident ID: 999-SECRET_INC</p>",
        )
        .expect("imperva block");
        assert_eq!(imperva_block.vendor, "imperva");
        assert_eq!(imperva_block.interception_type, "block");
        assert_hygiene(&imperva_block, &["SECRET_INC"]);

        // 5. ModSecurity / CRS
        let modsec = classify(
            406,
            &hdrs(&[("x-mod-security", "SECRET_MODSEC_VER")]),
            &[],
            b"<html><head><title>406 Not Acceptable</title></head><body><h1>Not Acceptable!</h1><p>An appropriate representation of the requested resource could not be found on this server. This error was generated by Mod_Security. SECRET_MODSEC_BODY</p></body></html>",
        )
        .expect("modsecurity block");
        assert_eq!(modsec.vendor, "modsecurity-crs");
        assert_eq!(modsec.vendor_name, "ModSecurity / CRS");
        assert_eq!(modsec.interception_type, "block");
        assert_hygiene(&modsec, &["SECRET_MODSEC_VER", "SECRET_MODSEC_BODY"]);

        let owasp_crs = classify(
            403,
            &[],
            &[],
            b"<h1>403 Forbidden</h1><p>Access Denied - Inbound Anomaly Score Exceeded (OWASP CRS)</p>",
        )
        .expect("owasp crs block");
        assert_eq!(owasp_crs.vendor, "modsecurity-crs");
        assert_eq!(owasp_crs.interception_type, "block");

        // 6. SafeLine / 雷池
        let safeline_block = classify(
            403,
            &hdrs(&[
                ("x-safeline-waf", "SECRET_SL_HDR"),
                ("Set-Cookie", "sl-session=SECRET_SL_COOKIE; Path=/"),
            ]),
            &[],
            "<html><body><h1>您的访问已被雷池 WAF 拦截</h1><p>SafeLine WAF Event SECRET_SL_BODY</p></body></html>".as_bytes(),
        )
        .expect("safeline block");
        assert_eq!(safeline_block.vendor, "safeline");
        assert_eq!(safeline_block.vendor_name, "SafeLine / 雷池");
        assert_eq!(safeline_block.interception_type, "block");
        assert_hygiene(&safeline_block, &["SECRET_SL_HDR", "SECRET_SL_COOKIE", "SECRET_SL_BODY"]);

        let safeline_chal = classify(
            451,
            &hdrs(&[("x-safeline-waf", "1")]),
            &cookies(&["sl-session"]),
            "<html><body>SafeLine WAF 安全验证 challenge</body></html>".as_bytes(),
        )
        .expect("safeline challenge");
        assert_eq!(safeline_chal.vendor, "safeline");
        assert_eq!(safeline_chal.interception_type, "challenge");

        // 7. Alibaba Cloud WAF
        let alibaba_block = classify(
            405,
            &hdrs(&[
                ("x-waf-event-id", "evt-SECRET_ALI_EVT"),
                ("x-waf-request-id", "req-SECRET_ALI_REQ"),
                ("Set-Cookie", "acw_tc=SECRET_ACW_TC; path=/"),
                ("Set-Cookie", "acw_sc__v2=SECRET_ACW_SC; path=/"),
            ]),
            &[],
            b"<html><body>Sorry, your request has been blocked. Visit https://errors.aliyun.com/ SECRET_ALI_BODY</body></html>",
        )
        .expect("alibaba block");
        assert_eq!(alibaba_block.vendor, "alibaba-cloud-waf");
        assert_eq!(alibaba_block.vendor_name, "Alibaba Cloud WAF");
        assert_eq!(alibaba_block.interception_type, "block");
        assert_hygiene(
            &alibaba_block,
            &["SECRET_ALI_EVT", "SECRET_ALI_REQ", "SECRET_ACW_TC", "SECRET_ACW_SC", "SECRET_ALI_BODY"],
        );
    }

    #[test]
    fn identity_corroboration_increases_weight_and_deduplicates_signals() {
        let base = classify(
            403,
            &[],
            &[],
            b"<title>Attention Required! | Cloudflare</title>",
        )
        .expect("base cloudflare signature");
        let corroborated = classify(
            403,
            &hdrs(&[
                ("Server", "cloudflare"),
                ("Server", "cloudflare"),
                ("cf-ray", "1111-IAD"),
                ("cf-ray", "2222-IAD"),
            ]),
            &[],
            b"<title>Attention Required! | Cloudflare</title>",
        )
        .expect("corroborated cloudflare signature");
        assert!(corroborated.confidence > base.confidence);
        assert_eq!(corroborated.signals.len(), base.signals.len() + 2);
    }

    #[test]
    fn rejects_all_negative_boundaries() {
        // 1. Ordinary CDN 200 responses (even with headers or WAF text)
        assert!(classify(
            200,
            &hdrs(&[
                ("Server", "cloudflare"),
                ("cf-ray", "8a1b2c3d-IAD"),
                ("cf-mitigated", "block"),
            ]),
            &[],
            b"<title>Attention Required! | Cloudflare</title>",
        )
        .is_none());
        for non_eligible in [200u16, 201, 204, 301, 302, 400, 401, 404, 500, 502] {
            assert!(
                classify(
                    non_eligible,
                    &hdrs(&[("x-amzn-waf-action", "block")]),
                    &[],
                    b"Blocked by AWS WAF",
                )
                .is_none(),
                "status {non_eligible} must never classify"
            );
        }

        // 2. Generic application 403/429/503 behind CDNs/WAFs with ONLY identity headers/cookies
        assert!(classify(
            403,
            &hdrs(&[("Server", "cloudflare"), ("cf-ray", "8a1b2c-IAD")]),
            &[],
            b"{\"error\":\"Forbidden: insufficient role\"}",
        )
        .is_none());
        assert!(classify(
            429,
            &hdrs(&[("Server", "cloudflare"), ("cf-ray", "8a1b2c-IAD")]),
            &[],
            b"{\"error\":\"rate limit exceeded\"}",
        )
        .is_none());
        assert!(classify(
            403,
            &hdrs(&[("x-amzn-requestid", "abc"), ("x-amz-cf-id", "def"), ("x-aws-waf-token", "tok")]),
            &[],
            b"{\"message\":\"Access Denied\"}",
        )
        .is_none());
        assert!(classify(
            403,
            &hdrs(&[("Server", "AkamaiGHost"), ("akamai-grn", "0.abc"), ("x-akamai-request-id", "123")]),
            &[],
            b"<h1>403 Forbidden</h1><p>Application rejected request</p>",
        )
        .is_none());
        assert!(classify(
            403,
            &hdrs(&[
                ("x-iinfo", "1-2-3"),
                ("x-cdn", "Incapsula"),
                ("Set-Cookie", "incap_ses_1=abc"),
                ("Set-Cookie", "visid_incap_1=def"),
            ]),
            &[],
            b"{\"error\":\"forbidden\"}",
        )
        .is_none());
        assert!(classify(
            403,
            &hdrs(&[("x-mod-security", "3.0")]),
            &[],
            b"{\"error\":\"permission denied\"}",
        )
        .is_none());
        assert!(classify(
            403,
            &hdrs(&[("x-safeline-waf", "1"), ("Set-Cookie", "sl-session=xyz")]),
            &[],
            b"{\"error\":\"forbidden\"}",
        )
        .is_none());
        assert!(classify(
            403,
            &hdrs(&[
                ("x-waf-event-id", "evt-1"),
                ("x-waf-request-id", "req-1"),
                ("Set-Cookie", "acw_tc=abc"),
                ("Set-Cookie", "acw_sc__v2=def"),
            ]),
            &[],
            b"{\"error\":\"forbidden\"}",
        )
        .is_none());

        // 3. Documentation pages mentioning WAF names (both 200 and 403/406)
        let multi_vendor_doc = b"<html><head><title>WAF Documentation</title></head><body><h1>Comparing WAFs</h1><p>Cloudflare, AWS WAF, Akamai, Imperva, ModSecurity, OWASP CRS, SafeLine WAF, and Alibaba Cloud WAF can return 403 Forbidden or Not Acceptable! when requests are blocked.</p></body></html>";
        assert!(classify(200, &[], &[], multi_vendor_doc).is_none());
        assert!(classify(403, &[], &[], multi_vendor_doc).is_none());
        assert!(classify(406, &[], &[], multi_vendor_doc).is_none());

        let modsec_doc = b"<html><head><title>ModSecurity OWASP CRS Guide</title></head><body><article><h1>How to configure ModSecurity and OWASP CRS</h1><p>ModSecurity is an open-source firewall. When OWASP CRS triggers an inbound anomaly score, Apache returns 403 Access Denied or Not Acceptable!.</p></article></body></html>";
        assert!(classify(403, &[], &[], modsec_doc).is_none());
        assert!(classify(406, &[], &[], modsec_doc).is_none());

        let safeline_doc = b"<html><body><h1>SafeLine WAF User Guide</h1><p>This guide explains how SafeLine WAF (\xe9\x9b\xb7\xe6\xb1\xa0) protects web applications.</p></body></html>";
        assert!(classify(403, &[], &[], safeline_doc).is_none());

        // 4. Identity-conditional markers without identity
        assert!(classify(403, &[], &[], b"<title>Just a moment...</title>").is_none());
        assert!(classify(403, &[], &[], b"<h1>Access Denied</h1>Reference #18.1234").is_none());
        assert!(classify(403, &[], &[], b"<p>Sorry, your request has been blocked.</p>").is_none());

        // 5. Stripped / unknown 403/503 responses
        assert!(classify(403, &[], &[], b"").is_none());
        assert!(classify(503, &[], &[], b"Service Temporarily Unavailable").is_none());
    }

    #[test]
    fn enforces_64kib_body_prefix_bound() {
        let mut past_bound = vec![b'a'; MAX_BODY_PREFIX + 128];
        past_bound.extend_from_slice(b"<title>Attention Required! | Cloudflare</title>");
        assert!(classify(403, &[], &[], &past_bound).is_none());

        let mut inside_bound = vec![b'a'; MAX_BODY_PREFIX - 64];
        inside_bound.extend_from_slice(b"<title>Attention Required! | Cloudflare</title>");
        let found = classify(403, &[], &[], &inside_bound).expect("inside 64 KiB prefix");
        assert_eq!(found.vendor, "cloudflare");
    }

    #[test]
    fn validate_assessment_rejects_dynamic_evidence_and_invalid_status() {
        let valid = classify(
            403,
            &hdrs(&[("cf-mitigated", "block")]),
            &[],
            b"",
        )
        .unwrap();
        assert!(validate_assessment(&valid, Some(403)).is_ok());
        assert!(validate_assessment(&valid, Some(200)).is_err());
        assert!(validate_assessment(&valid, Some(429)).is_err());

        let mut tampered = valid.clone();
        tampered.signals[0].evidence = "dynamic header value SECRET".into();
        assert!(validate_assessment(&tampered, Some(403)).is_err());

        let mut identity_only = valid;
        identity_only.signals = vec![WafSignal {
            id: "cf_header_ray".into(),
            evidence: "response includes cf-ray header".into(),
            weight: 0.10,
        }];
        assert!(validate_assessment(&identity_only, Some(403)).is_err());
    }
}
